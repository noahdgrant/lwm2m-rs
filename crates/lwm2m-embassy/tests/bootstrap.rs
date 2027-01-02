//! Devices that get their servers from a bootstrap server, on another network stack.

mod common;

use std::{
    cell::{Cell, RefCell},
    convert::Infallible,
    rc::Rc,
};

use common::{
    BOOTSTRAP_PORT, DEVICE, LIFETIME, PORT, Provisioning, Random, SERVER, World, address,
    configuration, count,
};
use embassy_futures::select::select;
use embassy_net::{
    ConfigV4, IpEndpoint, Ipv4Address,
    udp::{PacketMetadata, UdpSocket},
};
use embassy_sync::{blocking_mutex::raw::NoopRawMutex, signal::Signal};
use embassy_time::{Duration, Instant, Timer};
use lwm2m_client::{
    Event as ClientEvent,
    bootstrap::{self, Failure, Inconsistency},
    objects::{AccessControl, Credentials, Device, Security, SecurityAccount, Server},
};
use lwm2m_core::{
    bootstrap::BootstrapRequest,
    data::{Node, Value},
    path::Path,
    registration::Register,
    status::StatusCode,
};
use lwm2m_embassy::{
    Bootstrap, BootstrapError, Bootstrapped, Buffers, Client, coap_server,
    default_bootstrap_config, default_client_config,
};
use lwm2m_server::{
    Content, Refusal, Request, RequestError,
    bootstrap::{Account, Configuration, Event, Step},
};

const TRIGGER: Path = Path::Resource(1, 0, 9);

type Objects = (Security, Server, Device, AccessControl);
type Ended<E> = Result<Bootstrapped, BootstrapError<E>>;

/// One whose client does not run, as each test has a device of its own.
fn world() -> World {
    let mut world = World::new();
    world.stop_client();
    world
}

fn objects() -> Objects {
    let uri = format!("coap://{SERVER}:{BOOTSTRAP_PORT}");
    let account = SecurityAccount::bootstrap(uri, Credentials::None);
    let security = Security::new(account);
    (
        security,
        Server::default(),
        Device::default(),
        AccessControl::default(),
    )
}

fn endpoint(account: &SecurityAccount) -> IpEndpoint {
    let (host, port) = coap_server(account).unwrap();
    (host.parse::<Ipv4Address>().unwrap(), port).into()
}

fn device() -> Bootstrap<Random> {
    let parameters = BootstrapRequest::new("device");
    Bootstrap::new(parameters, default_bootstrap_config(), count as Random).unwrap()
}

async fn stored(_: &Bootstrapped, _: &Objects) -> Result<(), Infallible> {
    Ok(())
}

/// What a task has when it is done.
type Slot<T> = Rc<RefCell<Option<T>>>;

/// Runs a bootstrap once.
fn run(world: &mut World) -> Slot<(Ended<Infallible>, Objects)> {
    let slot = Slot::default();
    let (done, stack) = (Rc::clone(&slot), world.device);
    world.spawn(async move {
        let mut objects = objects();
        let mut buffers = Buffers::<1280>::new();
        let server = endpoint(&objects.0.accounts[&0]);
        let mut device = device();
        let run = device.run(stack, server, &mut buffers, &mut objects, stored);
        let ended = run.await;
        *done.borrow_mut() = Some((ended, objects));
        std::future::pending().await
    });
    slot
}

#[track_caller]
fn wait<T>(world: &mut World, seconds: u64, slot: &Slot<T>) -> T {
    world.until(seconds, |_| slot.borrow().is_some());
    slot.take().unwrap()
}

#[test]
fn a_device_with_only_its_bootstrap_server_is_configured_and_registers() {
    let mut world = world();
    let provisioning = Provisioning::start(&mut world, || Ok(configuration()));
    let flash: Slot<(Bootstrapped, Objects)> = Slot::default();
    let written = Rc::new(Signal::<NoopRawMutex, ()>::new());
    let (to, wait_for, stack) = (Rc::clone(&flash), Rc::clone(&written), world.device);
    world.spawn(async move {
        let mut objects = objects();
        objects.0.accounts.get_mut(&0).unwrap().account_timeout = Some(1);
        let mut buffers = Buffers::<1280>::new();
        let server = endpoint(&objects.0.accounts[&0]);
        let store = async |done: &Bootstrapped, objects: &Objects| {
            let mut after = objects.clone();
            assert!(bootstrap::servers(&mut after).is_empty());
            done.changes.apply(&mut after).unwrap();
            *to.borrow_mut() = Some((done.clone(), after));
            wait_for.wait().await;
            Ok::<_, Infallible>(())
        };
        let mut device = device();
        let run = device.run(stack, server, &mut buffers, &mut objects, store);
        let done = run.await.unwrap();

        assert_eq!(bootstrap::servers(&mut objects), done.servers);
        // That is for the application to do, which has the objects.
        assert!(bootstrap::purge_account(&mut objects).is_some());
        let account = &done.servers[0];
        let server = endpoint(&objects.0.accounts[&account.security_instance]);
        let lifetime = objects.1.accounts[&account.server_instance].lifetime;
        let mut config = default_client_config();
        config.server_instance = account.server_instance;
        let parameters = Register::new("device", lifetime);
        let client = Client::new(parameters, objects, config, count as Random).unwrap();
        client.register();
        client.run(stack, server, &mut buffers).await
    });

    let (done, mut objects) = wait(&mut world, 5, &flash);
    assert_eq!(done.servers[0].short_server_id, 7);
    assert!(done.changes.of(0).is_some() && done.changes.of(1).is_some());
    let timeout = core::time::Duration::from_secs(1);
    assert_eq!(done.account_timeout, Some(timeout));
    // What is stored is what the device has from now on.
    assert_eq!(bootstrap::servers(&mut objects), done.servers);
    // The flash is slow, and the server waits until it is done.
    world.pass(8);
    assert!(!provisioning.has_finished());
    written.signal(());
    world.until(1, |_| provisioning.has_finished());
    world.until(7, |world| world.registration().is_some());
    let registration = world.registration().unwrap();
    assert_eq!(registration.parameters.lifetime, LIFETIME);
}

#[test]
fn the_last_answer_is_sent_again_when_it_is_lost() {
    let mut world = world();
    let provisioning = Provisioning::start(&mut world, || Ok(configuration()));
    // The Bootstrap-Request, and the answers to the delete and the two writes.
    provisioning.hears.set(Some(4));
    let ended = run(&mut world);
    world.pass(1);
    assert!(!provisioning.has_finished());
    provisioning.hears.set(None);
    let (ended, _) = wait(&mut world, 5, &ended);
    ended.unwrap();
    assert!(provisioning.has_finished());
}

#[test]
fn an_attempt_that_failed_is_made_again_in_time_over_a_new_socket_and_to_another_address() {
    let mut world = world();
    let refuses = |_| Err(Refusal::UnknownEndpoint);
    let first = Provisioning::start_at(&mut world, BOOTSTRAP_PORT, refuses);
    let answers = |asked| match asked {
        1 => Err(Refusal::UnknownEndpoint),
        _ => Ok(configuration()),
    };
    let second = Provisioning::start_at(&mut world, BOOTSTRAP_PORT + 1, answers);
    let failures = Rc::new(RefCell::new(Vec::new()));
    let ended: Slot<Objects> = Slot::default();
    let (failed, done, stack) = (Rc::clone(&failures), Rc::clone(&ended), world.device);
    world.spawn(async move {
        let mut objects = objects();
        let mut buffers = Buffers::<1280>::new();
        let mut device = device();
        for port in [BOOTSTRAP_PORT, BOOTSTRAP_PORT + 1, BOOTSTRAP_PORT + 1] {
            let server = (SERVER, port);
            let run = device.run(stack, server, &mut buffers, &mut objects, stored);
            if let Err(error) = run.await {
                assert!(bootstrap::servers(&mut objects).is_empty());
                failed.borrow_mut().push(error);
            }
        }
        *done.borrow_mut() = Some(objects);
        std::future::pending().await
    });
    let mut objects = wait(&mut world, 200, &ended);
    assert_eq!(bootstrap::servers(&mut objects).len(), 1);

    let failures = failures.take();
    let retries: Vec<Instant> = (failures.iter())
        .map(|failure| match failure {
            BootstrapError::Failed {
                failure: Failure::Refused { code, .. },
                inconsistency: None,
                retry_at,
                ..
            } if *code == StatusCode::BAD_REQUEST => retry_at.unwrap(),
            other => panic!("{other:?}"),
        })
        .collect();
    let (first, second) = (first.asked.take(), second.asked.take());
    let ([first], [second, third]) = (&first[..], &second[..]) else {
        panic!("{first:?} {second:?}");
    };
    // The specification leaves the time open. By default it is a minute, and then two.
    let waited = |from: Instant, to: Instant| (to - from).as_secs();
    assert_eq!(waited(first.1, second.1), 60);
    assert_eq!(waited(second.1, third.1), 120);
    assert_eq!(retries.len(), 2);
    assert!(second.1 >= retries[0] && third.1 >= retries[1]);
    assert!(first.0 != second.0 && second.0 != third.0);
}

#[test]
fn a_wait_that_is_dropped_goes_on_in_the_next_run() {
    let mut world = world();
    let provisioning = Provisioning::start(&mut world, || Err(Refusal::Forbidden));
    let stack = world.device;
    world.spawn(async move {
        let mut objects = objects();
        let mut buffers = Buffers::<1280>::new();
        let mut device = device();
        let server = (SERVER, BOOTSTRAP_PORT);
        loop {
            let run = device.run(stack, server, &mut buffers, &mut objects, stored);
            select(run, Timer::after_secs(7)).await;
        }
    });
    world.pass(59);
    assert_eq!(provisioning.asked.borrow().len(), 1);
    world.pass(3);
    assert_eq!(provisioning.asked.borrow().len(), 2);
}

#[test]
fn a_server_has_the_device_bootstrap_again() {
    let mut world = world();
    let provisioning = Provisioning::start(&mut world, || Ok(configuration()));
    let stack = world.device;
    let ended: Slot<Bootstrapped> = Slot::default();
    let done = Rc::clone(&ended);
    world.spawn(async move {
        let mut objects = objects();
        objects.1 = Server::new(3, 86_400);
        objects.1.can_bootstrap = true;
        let uri = format!("coap://{SERVER}:{PORT}");
        let account = SecurityAccount::server(3, uri, Credentials::None);
        objects.0.accounts.insert(1, account);
        let mut buffers = Buffers::<1280>::new();
        loop {
            let server = bootstrap::servers(&mut objects).swap_remove(0);
            let lifetime = objects.1.accounts[&server.server_instance].lifetime;
            let mut config = default_client_config();
            config.server_instance = server.server_instance;
            let parameters = Register::new("device", lifetime);
            let client = Client::new(parameters, objects, config, count as Random).unwrap();
            client.register();
            let triggered = async {
                while client.next_event().await != ClientEvent::Executed(TRIGGER) {}
                Timer::after_secs(5).await;
            };
            select(client.run(stack, (SERVER, PORT), &mut buffers), triggered).await;
            objects = client.into_objects();
            let server = (SERVER, BOOTSTRAP_PORT);
            let mut device = device();
            let run = device.run(stack, server, &mut buffers, &mut objects, stored);
            *done.borrow_mut() = Some(run.await.unwrap());
        }
    });
    world.until(1, |world| world.registration().is_some());
    let before = world.registration().unwrap();
    assert_eq!(before.parameters.lifetime, 86_400);

    let answer = world.ask(&Request::execute(TRIGGER, ""));
    assert_eq!(answer, Content::Done);
    let done = wait(&mut world, 15, &ended);
    assert_eq!(done.servers[0].short_server_id, 7);
    assert!(provisioning.has_finished());
    world.until(1, |world| {
        world.registration().unwrap().parameters.lifetime == LIFETIME
    });
    assert_ne!(world.registration().unwrap().id, before.id);
}

#[test]
fn it_waits_for_a_network() {
    let mut world = world();
    let provisioning = Provisioning::start(&mut world, || Ok(configuration()));
    world.device.set_config_v4(ConfigV4::None);
    let ended = run(&mut world);
    world.pass(1000);
    assert!(ended.borrow().is_none());
    world
        .device
        .set_config_v4(ConfigV4::Static(address(DEVICE)));
    let (ended, _) = wait(&mut world, 6, &ended);
    ended.unwrap();
    assert!(provisioning.has_finished());
}

#[test]
fn a_request_is_made_again_from_a_new_address() {
    let other = Ipv4Address::new(10, 0, 0, 77);
    let mut world = world();
    let provisioning = Provisioning::start(&mut world, || Ok(configuration()));
    provisioning.hears.set(Some(0));
    let ended = run(&mut world);
    world.pass(20);
    world.plug(false);
    // The attempt would have failed by then.
    world.pass(200);
    assert!(ended.borrow().is_none());
    provisioning.hears.set(None);
    world.device.set_config_v4(ConfigV4::Static(address(other)));
    world.plug(true);
    let (ended, _) = wait(&mut world, 6, &ended);
    ended.unwrap();
    let asked = provisioning.asked.borrow();
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0].0.addr, other.into());
}

#[test]
fn a_request_goes_on_when_the_network_is_back_at_the_same_address() {
    let mut world = world();
    let provisioning = Provisioning::start(&mut world, || Ok(configuration()));
    provisioning.hears.set(Some(0));
    let ended = run(&mut world);
    world.pass(1);
    world.plug(false);
    world.pass(10);
    provisioning.hears.set(None);
    world.plug(true);
    // The last pause between two transmissions is 48 seconds at most.
    let (ended, _) = wait(&mut world, 60, &ended);
    ended.unwrap();
    assert_eq!(provisioning.asked.borrow().len(), 1);
}

#[test]
fn a_run_waits_for_a_request_of_the_last_one_that_nobody_acknowledged() {
    let mut world = world();
    let provisioning = Provisioning::start(&mut world, || Ok(configuration()));
    provisioning.hears.set(Some(0));
    let stack = world.device;
    let failed: Slot<Instant> = Slot::default();
    let ended: Slot<Instant> = Slot::default();
    let (fails, ends) = (Rc::clone(&failed), Rc::clone(&ended));
    let began = Instant::now();
    world.spawn(async move {
        let mut objects = objects();
        let mut buffers = Buffers::<1280>::new();
        let mut device = device();
        let server = (SERVER, BOOTSTRAP_PORT);
        loop {
            let run = device.run(stack, server, &mut buffers, &mut objects, stored);
            if run.await.is_ok() {
                return *ends.borrow_mut() = Some(Instant::now());
            }
            *fails.borrow_mut() = Some(Instant::now());
        }
    });
    let failed = wait(&mut world, 94, &failed);
    assert!(failed - began >= Duration::from_secs(62));
    provisioning.hears.set(None);
    let ended = wait(&mut world, 200, &ended);
    assert!(ended - began >= Duration::from_secs(247));
    assert_eq!(provisioning.asked.borrow().len(), 1);
}

#[test]
fn a_run_does_not_wait_for_a_request_of_the_last_one_that_never_left() {
    let mut world = world();
    let provisioning = Provisioning::start(&mut world, || Ok(configuration()));
    let stack = world.device;
    let failed: Slot<Instant> = Slot::default();
    let fails = Rc::clone(&failed);
    let began = Instant::now();
    world.spawn(async move {
        let mut objects = objects();
        let mut device = device();
        let server = (SERVER, BOOTSTRAP_PORT);
        // The network stack has no room for any datagram.
        let mut buffers = Buffers::<1>::new();
        let run = device.run(stack, server, &mut buffers, &mut objects, stored);
        assert!(run.await.is_err());
        *fails.borrow_mut() = Some(Instant::now());
        let mut buffers = Buffers::<1280>::new();
        let run = device.run(stack, server, &mut buffers, &mut objects, stored);
        run.await.unwrap();
    });
    wait(&mut world, 94, &failed);
    assert!(provisioning.asked.borrow().is_empty());
    // It waits for the retry timer.
    world.until(62, |_| provisioning.has_finished());
    assert!(Instant::now() - began < Duration::from_secs(247));
}

#[test]
fn a_new_address_ends_an_attempt_that_the_server_had_begun() {
    let mut world = world();
    let provisioning = Provisioning::start(&mut world, || Ok(configuration()));
    provisioning.hears.set(Some(2));
    let ended = run(&mut world);
    world.pass(1);
    assert_eq!(provisioning.asked.borrow().len(), 1);
    // The same one goes on with it.
    world.plug(false);
    world.pass(1);
    world.plug(true);
    world.pass(1);
    assert!(ended.borrow().is_none());

    let other = Ipv4Address::new(10, 0, 0, 77);
    world.device.set_config_v4(ConfigV4::Static(address(other)));
    let (ended, mut after) = wait(&mut world, 1, &ended);
    let Err(BootstrapError::Failed {
        failure, retry_at, ..
    }) = ended
    else {
        panic!("{ended:?}");
    };
    assert_eq!(failure, Failure::Disconnected);
    assert!(retry_at.unwrap() > Instant::now() + Duration::from_secs(50));
    assert_eq!(after.0, objects().0);
    assert!(bootstrap::servers(&mut after).is_empty());
}

#[test]
fn it_says_what_was_wrong_with_the_configuration() {
    let mut world = world();
    let provisioning = Provisioning::start(&mut world, || Ok(Configuration::new()));
    let ended = run(&mut world);
    let (ended, after) = wait(&mut world, 300, &ended);
    let Err(BootstrapError::Failed {
        failure,
        inconsistency,
        ..
    }) = ended
    else {
        panic!("{ended:?}");
    };
    assert_eq!(failure, Failure::Unfinished);
    assert_eq!(inconsistency, Some(Inconsistency::NoServer));
    assert_eq!(after.0, objects().0);
    assert!(!provisioning.has_finished());
}

/// One server, and another account of the bootstrap server in place of what the device has.
fn moved() -> Configuration {
    let node = |id, value| Node::new(Path::Resource(0, 9, id), value);
    let uri = format!("coap://{SERVER}:{}", BOOTSTRAP_PORT + 1);
    let account = [
        node(0, Value::String(uri)),
        node(1, Value::Boolean(true)),
        node(2, Value::Integer(3)),
    ];
    configuration().write(Path::Instance(0, 9), account)
}

#[test]
fn changes_that_are_not_stored_are_not_made_and_the_next_attempt_waits() {
    let mut world = world();
    let provisioning = Provisioning::start(&mut world, || Ok(moved()));
    let ended: Slot<Vec<Ended<&str>>> = Slot::default();
    let (done, stack) = (Rc::clone(&ended), world.device);
    world.spawn(async move {
        let mut objects = objects();
        let before = objects.clone();
        let mut buffers = Buffers::<1280>::new();
        let server = (SERVER, BOOTSTRAP_PORT);
        let mut device = device();
        let mut all = Vec::new();
        for _ in 0..2 {
            let store = async |_: &Bootstrapped, _: &Objects| Err("the flash is worn out");
            let run = device.run(stack, server, &mut buffers, &mut objects, store);
            all.push(run.await);
            assert_eq!((&objects.0, &objects.1), (&before.0, &before.1));
        }
        let store = async |_: &Bootstrapped, _: &Objects| Ok(());
        let run = device.run(stack, server, &mut buffers, &mut objects, store);
        all.push(run.await);
        assert_eq!(objects.0.accounts.len(), 2);
        assert!(!objects.0.accounts.contains_key(&0));
        *done.borrow_mut() = Some(all);
        std::future::pending().await
    });
    world.pass(50);
    let events = provisioning.events.borrow().clone();
    let told = |event: &Event<_>| matches!(event, Event::Finished { .. });
    assert!(!events.iter().any(told), "{events:?}");
    let ended = wait(&mut world, 200, &ended);
    let asked = provisioning.asked.borrow();
    let asked: Vec<Instant> = asked.iter().map(|(_, at)| *at).collect();
    assert_eq!(asked.len(), 3);
    for (index, pause) in [(0, 60), (1, 120)] {
        let Err(BootstrapError::NotStored {
            error: "the flash is worn out",
            retry_at: Some(retry_at),
            ..
        }) = ended[index]
        else {
            panic!("{ended:?}");
        };
        assert!(retry_at <= asked[index + 1]);
        assert_eq!((asked[index + 1] - asked[index]).as_secs(), pause);
    }
    assert!(ended[2].is_ok());
}

#[test]
fn a_run_that_is_dropped_while_the_changes_are_stored_makes_none() {
    let mut world = world();
    let provisioning = Provisioning::start(&mut world, || Ok(moved()));
    let ended: Slot<Ended<Infallible>> = Slot::default();
    let (done, stack) = (Rc::clone(&ended), world.device);
    world.spawn(async move {
        let mut objects = objects();
        let before = objects.clone();
        let mut buffers = Buffers::<1280>::new();
        let server = (SERVER, BOOTSTRAP_PORT);
        let mut device = device();
        let called = Cell::new(false);
        let store = async |_: &Bootstrapped, _: &Objects| {
            called.set(true);
            std::future::pending::<Result<(), Infallible>>().await
        };
        let run = device.run(stack, server, &mut buffers, &mut objects, store);
        select(run, Timer::after_secs(1)).await;
        assert!(called.get());
        assert_eq!((&objects.0, &objects.1), (&before.0, &before.1));
        let run = device.run(stack, server, &mut buffers, &mut objects, stored);
        let ended = run.await;
        *done.borrow_mut() = Some(ended);
        std::future::pending().await
    });
    wait(&mut world, 70, &ended).unwrap();
    let asked = provisioning.asked.borrow();
    assert_eq!(asked.len(), 2);
    assert!(asked[1].1 - asked[0].1 >= Duration::from_secs(60));
}

#[test]
fn accounts_that_a_small_heap_has_no_room_for_are_refused() {
    for (there, refused) in [(2, false), (5, true)] {
        let mut world = world();
        // It deletes nothing, so the device would have more each time.
        let uri = format!("coap://{SERVER}:{PORT}");
        let account = Account::new(7, uri, Credentials::None);
        let configuration = Configuration::new().server(&account);
        let provisioning = Provisioning::start(&mut world, move || Ok(configuration.clone()));
        let stack = world.device;
        world.spawn(async move {
            let mut objects = objects();
            for id in 100..100 + there {
                let uri = format!("coap://{}", "h".repeat(100));
                let account = SecurityAccount::server(id, uri, Credentials::None);
                objects.0.accounts.insert(id, account);
                objects
                    .1
                    .accounts
                    .extend(Server::new(id, 60).accounts.remove(&0).map(|of| (id, of)));
            }
            let mut buffers = Buffers::<1280>::new();
            let server = (SERVER, BOOTSTRAP_PORT);
            let mut device = device();
            let run = device.run(stack, server, &mut buffers, &mut objects, stored);
            let _ = run.await;
            std::future::pending().await
        });
        world.pass(2);
        assert_eq!(provisioning.has_finished(), !refused);
        let events = provisioning.events.borrow();
        let told = events.iter().any(|event| {
            matches!(event, Event::Failed { error: RequestError::Refused { code, .. }, .. }
                if *code == StatusCode::NOT_ACCEPTABLE)
        });
        assert_eq!(told, refused, "{events:?}");
    }
}

#[test]
fn a_device_without_an_account_of_a_bootstrap_server_does_nothing() {
    let mut world = world();
    let ended: Slot<Ended<Infallible>> = Slot::default();
    let (done, stack) = (Rc::clone(&ended), world.device);
    world.spawn(async move {
        let mut objects: Objects = Default::default();
        let mut buffers = Buffers::<1280>::new();
        let server = (SERVER, BOOTSTRAP_PORT);
        let mut device = device();
        let run = device.run(stack, server, &mut buffers, &mut objects, stored);
        let ended = run.await;
        *done.borrow_mut() = Some(ended);
        std::future::pending().await
    });
    assert_eq!(wait(&mut world, 1, &ended), Err(BootstrapError::NoAccount));
}

#[test]
fn a_configuration_of_more_than_a_small_heap_has_room_for_is_refused() {
    // Most of the values are of resources that the object does not have.
    let values = |count: u16| {
        let path = |id| Path::Resource(1, 5, 100 + id);
        let nodes = (0..count).map(move |id| Node::new(path(id), Value::Boolean(true)));
        Configuration::new().write(Path::Instance(1, 5), nodes)
    };
    let bytes = |length| {
        let long = Node::new(Path::Resource(1, 5, 100), Value::Opaque(vec![1; length]));
        Configuration::new().write(Path::Instance(1, 5), [long])
    };
    for (configuration, refused) in [
        (values(64), false),
        (values(65), true),
        (bytes(1900), false),
        (bytes(2000), true),
    ] {
        let mut world = world();
        let provisioning = Provisioning::start(&mut world, move || Ok(configuration.clone()));
        let _ended = run(&mut world);
        world.pass(2);
        let events = provisioning.events.borrow();
        let Some(Event::Failed { step, error, .. }) = events.last() else {
            panic!("{events:?}");
        };
        let too_large = matches!(
            error,
            RequestError::Refused { code, .. } if *code == StatusCode::REQUEST_ENTITY_TOO_LARGE
        );
        // The rest is refused at the end, as there is no server in it.
        assert_eq!(*step == Step::Finish, !refused, "{error:?}");
        assert_eq!(too_large, refused, "{error:?}");
    }
}

#[test]
fn a_run_that_is_dropped_while_the_server_configures_the_device_is_a_failed_attempt() {
    let mut world = world();
    let provisioning = Provisioning::start(&mut world, || Ok(configuration()));
    provisioning.hears.set(Some(2));
    let ended: Slot<Ended<Infallible>> = Slot::default();
    let (done, stack) = (Rc::clone(&ended), world.device);
    let hears = Rc::clone(&provisioning.hears);
    world.spawn(async move {
        let mut objects = objects();
        let mut buffers = Buffers::<1280>::new();
        let server = (SERVER, BOOTSTRAP_PORT);
        let mut device = device();
        let run = device.run(stack, server, &mut buffers, &mut objects, stored);
        select(run, Timer::after_secs(1)).await;
        assert_eq!(objects.0.accounts.len(), 1);
        hears.set(None);
        let run = device.run(stack, server, &mut buffers, &mut objects, stored);
        let ended = run.await;
        *done.borrow_mut() = Some(ended);
        std::future::pending().await
    });
    wait(&mut world, 67, &ended).unwrap();
    let asked = provisioning.asked.borrow();
    assert_eq!(asked.len(), 2);
    assert!(asked[1].1 - asked[0].1 >= Duration::from_secs(60));
}

#[test]
fn datagrams_of_others_are_dropped() {
    let mut world = world();
    let provisioning = Provisioning::start(&mut world, || Ok(configuration()));
    // The device has all of it. The server does not know, and has not said that it is done.
    provisioning.hears.set(Some(3));
    let ended = run(&mut world);
    world.pass(1);
    let (device, stack) = (provisioning.asked.borrow()[0].0, world.server_stack);
    world.spawn(async move {
        let (mut rx, mut tx) = ([0; 64], [0; 64]);
        let (mut rx_meta, mut tx_meta) = ([PacketMetadata::EMPTY; 1], [PacketMetadata::EMPTY; 1]);
        let mut socket = UdpSocket::new(stack, &mut rx_meta, &mut rx, &mut tx_meta, &mut tx);
        socket.bind(BOOTSTRAP_PORT + 1).unwrap();
        // A Bootstrap-Finish.
        let finish = b"\x40\x02\x77\x77\xb2bs";
        socket.send_to(finish, device).await.unwrap();
        socket.flush().await;
    });
    world.pass(6);
    assert!(ended.borrow().is_none());
    provisioning.hears.set(None);
    let (ended, _) = wait(&mut world, 20, &ended);
    ended.unwrap();
}

/// An object that takes no more changes once it says so.
#[derive(Default)]
struct Fickle {
    is_closed: Cell<bool>,
}

impl lwm2m_client::Object for Fickle {
    fn definition(&self) -> lwm2m_client::Definition<'_> {
        const DEFINITION: lwm2m_client::Definition<'static> = lwm2m_client::Definition::new(
            3311,
            &[lwm2m_client::Resource::read_write(
                5850,
                lwm2m_core::data::ValueType::Boolean,
            )],
        )
        .configurable();
        DEFINITION
    }

    fn read(
        &mut self,
        _: u16,
        _: u16,
        _: &mut lwm2m_client::Request<lwm2m_client::Contents>,
    ) -> Result<lwm2m_client::Contents, lwm2m_client::Error> {
        Ok(true.into())
    }

    fn accepts(&self, _: &std::collections::BTreeMap<u16, bootstrap::Change>) -> bool {
        !self.is_closed.get()
    }

    fn delete(
        &mut self,
        _instance: u16,
        _request: &mut lwm2m_client::Request,
    ) -> Result<(), lwm2m_client::Error> {
        Err(lwm2m_client::Error::NotAllowed)
    }
}

#[test]
fn a_bootstrap_server_is_told_when_an_object_refuses_what_was_stored() {
    let mut world = world();
    let provisioning = Provisioning::start(&mut world, || {
        let on = Node::new(Path::Resource(3311, 0, 5850), Value::Boolean(true));
        Ok(configuration().write(Path::Instance(3311, 0), [on]))
    });
    let slot: Slot<Ended<Infallible>> = Slot::default();
    let (done, stack) = (Rc::clone(&slot), world.device);
    world.spawn(async move {
        let (security, server, about, _) = objects();
        let mut objects = (security, server, about, Fickle::default());
        let mut buffers = Buffers::<1280>::new();
        let server = endpoint(&objects.0.accounts[&0]);
        let mut device = device();
        let store = async |_: &Bootstrapped, objects: &(Security, Server, Device, Fickle)| {
            objects.3.is_closed.set(true);
            Ok(())
        };
        let ended = device
            .run(stack, server, &mut buffers, &mut objects, store)
            .await;
        *done.borrow_mut() = Some(ended);
        std::future::pending().await
    });
    let ended = wait(&mut world, 5, &slot);
    let Err(BootstrapError::Failed { failure, .. }) = ended else {
        panic!("{ended:?}");
    };
    assert!(matches!(failure, Failure::NotTaken(_)), "{failure:?}");
    world.settle();
    let events = provisioning.events.borrow();
    let told = |event: &Event<_>| {
        matches!(
            event,
            Event::Failed {
                step: Step::Finish,
                ..
            }
        )
    };
    assert!(events.iter().any(told), "{events:?}");
}

#[test]
fn a_refusal_that_comes_on_its_own_is_acknowledged() {
    let mut world = world();
    let acknowledged = Slot::default();
    let (done, stack) = (Rc::clone(&acknowledged), world.server_stack);
    world.spawn(async move {
        let (mut rx, mut tx) = ([0; 512], [0; 512]);
        let (mut rx_meta, mut tx_meta) = ([PacketMetadata::EMPTY; 4], [PacketMetadata::EMPTY; 4]);
        let mut socket = UdpSocket::new(stack, &mut rx_meta, &mut rx, &mut tx_meta, &mut tx);
        socket.bind(BOOTSTRAP_PORT).unwrap();
        let mut buffer = [0; 256];
        let (length, device) = socket.recv_from(&mut buffer).await.unwrap();
        let token = &buffer[4..4 + usize::from(buffer[0] & 0xF)];
        assert!(length > 4 + token.len());
        let id = [buffer[2], buffer[3]];
        // An empty acknowledgement, and then a confirmable 4.00.
        let empty = [&[0x60, 0], &id[..]].concat();
        let refusal = [&[0x40 | token.len() as u8, 0x80, 0x77, 0x77], token].concat();
        socket.send_to(&empty, device).await.unwrap();
        socket.send_to(&refusal, device).await.unwrap();
        let (length, _) = socket.recv_from(&mut buffer).await.unwrap();
        *done.borrow_mut() = Some(buffer[..length].to_vec());
    });
    let ended = run(&mut world);
    let (ended, _) = wait(&mut world, 5, &ended);
    assert!(matches!(
        ended,
        Err(BootstrapError::Failed {
            failure: Failure::Refused { .. },
            ..
        })
    ));
    world.settle();
    assert_eq!(acknowledged.take(), Some(vec![0x60, 0, 0x77, 0x77]));
}
