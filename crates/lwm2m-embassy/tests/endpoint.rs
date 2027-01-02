//! Devices with several servers, and a bootstrap server, on another network stack.

mod common;

use std::{
    cell::{Cell, RefCell},
    future::{pending, ready},
    rc::Rc,
    task::Poll,
};

use common::{
    BOOTSTRAP_PORT, DEVICE, LIFETIME, OtherServer, PORT, Provided, Provisioning, Random, SERVER,
    World, account, address, configuration, count, now,
};
use embassy_futures::{poll_once, select::select};
use embassy_net::{
    ConfigV4, IpEndpoint, Ipv4Address,
    udp::{PacketMetadata, UdpSocket},
};
use embassy_sync::{blocking_mutex::raw::NoopRawMutex, signal::Signal};
use embassy_time::{Duration, Instant};
use lwm2m_client::{
    Event as ClientSaid, Failure as ClientFailure,
    bootstrap::{self, Event as BootstrapSaid, Failure},
    endpoint::{Config, Event},
    objects::{AccessControl, Credentials, Device, Security, SecurityAccount, Server},
};
use lwm2m_core::{
    data::{DataFormat, Node, Value},
    path::Path,
    registration::Register,
    status::StatusCode,
};
use lwm2m_embassy::{Endpoint, EndpointBuffers, StartError, coap_server, default_endpoint_config};
use lwm2m_server::{
    Content, Request, RequestError,
    bootstrap::{Configuration, Event as Provisioned},
};

/// The bootstrap server and two others.
const SOCKETS: usize = 3;
const SECOND: u16 = PORT + 1;
const THIRD: u16 = PORT + 2;
const FOURTH: u16 = PORT + 3;

type Objects = (Security, Server, Device, AccessControl);
type TestEndpoint = Rc<Endpoint<Objects, Random, SOCKETS>>;
type Events = Rc<RefCell<Vec<Event>>>;

fn objects() -> Objects {
    let uri = format!("coap://{SERVER}:{BOOTSTRAP_PORT}");
    let account = SecurityAccount::bootstrap(uri, Credentials::None);
    let mut server = Server::default();
    server.can_bootstrap = true;
    (
        Security::new(account),
        server,
        Device::default(),
        AccessControl::default(),
    )
}

/// LwM2M Core 1.1.1, section 8.
#[test]
fn a_device_with_several_servers_and_no_access_control_object_does_not_start() {
    let (security, server, device, _) = with_accounts(objects(), &[(1, PORT), (2, SECOND)]);
    let endpoint = Endpoint::<_, _, SOCKETS>::new(
        Register::new("device", LIFETIME),
        (security, server, device),
        default_endpoint_config(),
        count as Random,
    );
    let started = endpoint.unwrap().start();
    assert_eq!(started, Err(StartError::NeedsAccessControl));
}

/// All of these servers, and no others.
fn servers(servers: &[(u16, u16)]) -> Provided {
    let configuration = Configuration::new().delete(Path::Root);
    let accounts = servers.iter().map(|(id, port)| account(*id, *port));
    Ok(accounts.fold(configuration, |configuration, account| {
        configuration.server(&account)
    }))
}

fn with_accounts(mut objects: Objects, ports: &[(u16, u16)]) -> Objects {
    for (id, port) in ports {
        let uri = format!("coap://{SERVER}:{port}");
        let account = SecurityAccount::server(*id, uri, Credentials::None);
        objects.0.accounts.insert(*id, account);
        let server = Server::new(*id, LIFETIME).accounts.remove(&0);
        objects
            .1
            .accounts
            .extend(server.map(|server| (*id, server)));
    }
    objects
}

fn endpoint(objects: Objects) -> TestEndpoint {
    endpoint_with(objects, default_endpoint_config())
}

fn endpoint_with(objects: Objects, config: Config) -> TestEndpoint {
    let parameters = Register::new("device", LIFETIME);
    Rc::new(Endpoint::new(parameters, objects, config, count as Random).unwrap())
}

fn server_address(objects: &Objects, instance: u16) -> Option<IpEndpoint> {
    let (host, port) = coap_server(objects.0.accounts.get(&instance)?)?;
    Some((host.parse::<Ipv4Address>().unwrap(), port).into())
}

/// One whose client does not run, as each test has a device of its own.
fn world() -> World {
    let mut world = World::new();
    world.stop_client();
    world
}

/// Has a task take the events.
fn listen(world: &mut World, endpoint: &TestEndpoint) -> Events {
    let events = Events::default();
    let (endpoint, to) = (Rc::clone(endpoint), Rc::clone(&events));
    world.spawn(async move {
        loop {
            let event = endpoint.next_event().await;
            to.borrow_mut().push(event);
        }
    });
    events
}

/// Runs an endpoint that stores nothing, with a task that takes the events.
fn run(world: &mut World, endpoint: &TestEndpoint) -> Events {
    let events = listen(world, endpoint);
    run_unheard(world, endpoint);
    events
}

/// Runs an endpoint that stores nothing, and leaves its events.
fn run_unheard(world: &mut World, endpoint: &TestEndpoint) {
    let (endpoint, stack) = (Rc::clone(endpoint), world.device);
    world.spawn(async move {
        let mut buffers = EndpointBuffers::<SOCKETS>::new();
        let store = |_: &_, _: &_, _| ready(Ok::<_, ()>(()));
        let run = endpoint.run(stack, &mut buffers, server_address, store);
        run.await
    });
}

/// Runs an endpoint whose flash is slow. The first says whether it stores, and the signal ends that.
fn run_with_slow_flash(
    world: &mut World,
    endpoint: &TestEndpoint,
) -> (Rc<Cell<bool>>, Rc<Signal<NoopRawMutex, ()>>) {
    let begun = Rc::new(Cell::new(false));
    let written = Rc::new(Signal::new());
    let (device, stack) = (Rc::clone(endpoint), world.device);
    let (begins, wait_for) = (Rc::clone(&begun), Rc::clone(&written));
    world.spawn(async move {
        let mut buffers = EndpointBuffers::<SOCKETS>::new();
        let store = |_: &_, _: &_, _| {
            begins.set(true);
            let wait_for = Rc::clone(&wait_for);
            async move {
                wait_for.wait().await;
                Ok::<_, ()>(())
            }
        };
        device.run(stack, &mut buffers, server_address, store).await
    });
    (begun, written)
}

/// A device that is registered with two servers.
fn registered() -> (World, TestEndpoint, Events, OtherServer) {
    let mut world = world();
    let second = OtherServer::start(&mut world, SECOND);
    let endpoint = endpoint(with_accounts(objects(), &[(1, PORT), (2, SECOND)]));
    let events = run(&mut world, &endpoint);
    endpoint.start().unwrap();
    world.until(1, |_| {
        endpoint.is_registered(1) && endpoint.is_registered(2)
    });
    (world, endpoint, events, second)
}

fn deregistered(events: &Events) -> Vec<(u16, bool)> {
    let said = |event: &Event| match event {
        Event::Server {
            short_server_id,
            event,
            ..
        } => match event {
            ClientSaid::Deregistered => Some((*short_server_id, true)),
            ClientSaid::DeregisterFailed(_) => Some((*short_server_id, false)),
            _ => None,
        },
        _ => None,
    };
    let mut all: Vec<_> = events.borrow().iter().filter_map(said).collect();
    all.sort_unstable();
    all
}

fn has_finished(events: &Events) -> bool {
    let finished =
        |event: &Event| matches!(event, Event::Bootstrap(BootstrapSaid::Finished { .. }));
    events.borrow().iter().any(finished)
}

#[test]
fn a_flood_of_requests_does_not_hide_that_the_device_registered() {
    let mut world = world();
    let endpoint = endpoint(with_accounts(objects(), &[(1, PORT)]));
    run_unheard(&mut world, &endpoint);
    endpoint.start().unwrap();
    world.until(1, |_| endpoint.is_registered(1));
    let timeout = Path::Resource(1, 1, 5);
    for _ in 0..20 {
        let node = Node::new(timeout, Value::Integer(60));
        let written = world.ask(&Request::write(timeout, vec![node]));
        assert_eq!(written, Content::Done);
    }
    endpoint.update();
    world.pass(1);

    let mut expected = vec![ClientSaid::Registered];
    expected.extend(vec![ClientSaid::Written(timeout); 14]);
    expected.push(ClientSaid::Updated);
    for said in expected {
        let next = poll_once(endpoint.next_event());
        let Poll::Ready(Event::Server { event, .. }) = next else {
            panic!("{next:?}");
        };
        assert_eq!(event, said);
    }
    assert!(poll_once(endpoint.next_event()).is_pending());
}

#[test]
fn a_device_stores_what_it_is_given_and_then_registers_with_all_its_servers() {
    let mut world = world();
    let second = OtherServer::start(&mut world, SECOND);
    let provisioning = Provisioning::start(&mut world, || {
        let offset = Path::Resource(3, 0, 14);
        let nodes = [Node::new(offset, "+01:00".into())];
        Ok(servers(&[(7, PORT), (8, SECOND)])?.write(offset, nodes))
    });
    let endpoint = endpoint(objects());
    let events = listen(&mut world, &endpoint);
    let written = Rc::new(Signal::<NoopRawMutex, ()>::new());
    let flash = Rc::new(RefCell::new(None));
    let (device, stack) = (Rc::clone(&endpoint), world.device);
    let (to, wait_for) = (Rc::clone(&flash), Rc::clone(&written));
    world.spawn(async move {
        let mut buffers = EndpointBuffers::<SOCKETS>::new();
        let run = device.run(
            stack,
            &mut buffers,
            server_address,
            |objects, changes, _| {
                // A copy of the accounts is enough, and what is not in it is known.
                let mut after = (objects.0.clone(), objects.1.clone());
                assert!(bootstrap::servers(&mut after).is_empty());
                assert_eq!(changes.missing(&mut after), [3]);
                changes.apply(&mut after).unwrap();
                *to.borrow_mut() = Some(after);
                let wait_for = Rc::clone(&wait_for);
                async move {
                    wait_for.wait().await;
                    Ok::<_, ()>(())
                }
            },
        );
        run.await
    });
    endpoint.start().unwrap();
    world.until(5, |_| flash.borrow().is_some());

    // The flash is slow, and nothing is done until it is.
    world.pass(8);
    assert!(!provisioning.has_finished() && !has_finished(&events));
    assert_eq!(endpoint.with_objects(|objects| objects.1.accounts.len()), 0);
    assert!(world.registration().is_none());
    written.signal(());
    world.until(1, |_| {
        endpoint.is_registered(7) && endpoint.is_registered(8)
    });
    assert!(has_finished(&events));
    world.until(7, |_| provisioning.has_finished());
    assert!(world.registration().is_some() && second.registration().is_some());
    // What is stored is what the device has from now on.
    let mut stored = flash.take().unwrap();
    let now = endpoint.with_objects(|objects| (objects.0.clone(), objects.1.clone()));
    assert_eq!((&stored.0, &stored.1), (&now.0, &now.1));
    let offset = endpoint.with_objects(|objects| objects.2.utc_offset.clone());
    assert_eq!(offset.as_deref(), Some("+01:00"));
    assert_eq!(bootstrap::servers(&mut stored).len(), 2);
}

#[test]
fn an_address_and_a_port_say_where_a_server_is() {
    let mut world = world();
    let endpoint = endpoint(with_accounts(objects(), &[(1, PORT)]));
    let (device, stack) = (Rc::clone(&endpoint), world.device);
    world.spawn(async move {
        let mut buffers = EndpointBuffers::<SOCKETS>::new();
        let store = |_: &_, _: &_, _| ready(Ok::<_, ()>(()));
        // The types of the parameters come from `run`.
        let run = device.run(
            stack,
            &mut buffers,
            |objects, instance| (objects.0.accounts.get(&instance)).map(|_| (SERVER, PORT)),
            store,
        );
        run.await
    });
    endpoint.start().unwrap();
    world.until(1, |_| endpoint.is_registered(1));
}

#[test]
fn changes_that_are_not_stored_are_not_made_and_the_next_attempt_waits() {
    let mut world = world();
    let provisioning = Provisioning::start(&mut world, || Ok(configuration()));
    let endpoint = endpoint(objects());
    let events = listen(&mut world, &endpoint);
    let (device, stack) = (Rc::clone(&endpoint), world.device);
    world.spawn(async move {
        let mut buffers = EndpointBuffers::<SOCKETS>::new();
        let mut results = [Err("the flash is worn out")].into_iter();
        let store = |_: &_, _: &_, _| ready(results.next().unwrap_or(Ok(())));
        let run = device.run(stack, &mut buffers, server_address, store);
        run.await
    });
    endpoint.start().unwrap();
    world.pass(50);
    let failed = |event: &Event| {
        matches!(event, Event::Bootstrap(BootstrapSaid::Failed { failure, .. })
            if *failure == Failure::NotStored)
    };
    assert!(events.borrow().iter().any(failed));
    assert!(!has_finished(&events) && !provisioning.has_finished());
    assert_eq!(endpoint.with_objects(|objects| objects.1.accounts.len()), 0);
    world.until(20, |_| endpoint.is_registered(7));
    let asked = provisioning.asked.borrow();
    assert_eq!(asked.len(), 2);
    assert_eq!((asked[1].1 - asked[0].1).as_secs(), 60);
}

#[test]
fn objects_that_do_not_take_the_changes_any_more_get_none_of_them() {
    let mut world = world();
    let provisioning = Provisioning::start(&mut world, || Ok(configuration()));
    let endpoint = endpoint(objects());
    let events = listen(&mut world, &endpoint);
    let (begun, written) = run_with_slow_flash(&mut world, &endpoint);
    endpoint.start().unwrap();
    world.until(5, |_| begun.get());
    // There is no more room for the new one.
    let accounts: Vec<_> = (100..200).map(|id| (id, PORT)).collect();
    endpoint.with_objects(|objects| *objects = with_accounts(objects.clone(), &accounts));
    let before = endpoint.with_objects(|objects| objects.0.clone());
    written.signal(());
    world.pass(1);
    let failed = |event: &Event| {
        matches!(event, Event::Bootstrap(BootstrapSaid::Failed { failure, .. })
            if matches!(failure, Failure::NotTaken(_)))
    };
    assert!(events.borrow().iter().any(failed), "{events:?}");
    assert!(!has_finished(&events) && !provisioning.has_finished());
    assert!(endpoint.with_objects(|objects| objects.0 == before));
}

#[test]
fn what_a_server_asks_while_the_changes_are_stored_is_answered_after_it() {
    let mut world = world();
    let _provisioning = Provisioning::start(&mut world, || {
        Ok(Configuration::new().server(&account(2, SECOND)))
    });
    let endpoint = endpoint(with_accounts(objects(), &[(5, PORT)]));
    let (_, written) = run_with_slow_flash(&mut world, &endpoint);
    endpoint.start().unwrap();
    world.until(1, |_| endpoint.is_registered(5));
    endpoint.bootstrap().unwrap();
    world.settle();
    world.send(&Request::execute(Path::Resource(1, 5, 8), ""));
    world.settle();
    // The endpoint has other things to do meanwhile.
    endpoint.values_changed(Path::Object(3));
    world.settle();
    assert!(world.answer().is_none());
    written.signal(());
    // No time passes, so the server does not ask again.
    world.settle();
    assert_eq!(endpoint.with_objects(|objects| objects.1.accounts.len()), 2);
    assert_eq!(world.answer(), Some(Content::Done));
}

#[test]
fn a_bootstrap_goes_on_when_the_device_is_back_and_fails_when_it_has_another_address() {
    for other in [None, Some(Ipv4Address::new(10, 0, 0, 77))] {
        let mut world = world();
        let provisioning = Provisioning::start(&mut world, || Ok(configuration()));
        // The request, and the first answer.
        provisioning.hears.set(Some(2));
        let endpoint = endpoint(objects());
        let events = run(&mut world, &endpoint);
        endpoint.start().unwrap();
        world.pass(1);
        assert_eq!(provisioning.asked.borrow().len(), 1);
        world.plug(false);
        world.pass(1);
        if let Some(other) = other {
            world.device.set_config_v4(ConfigV4::Static(address(other)));
        }
        provisioning.hears.set(None);
        world.plug(true);
        world.pass(20);
        let failed = |event: &Event| {
            matches!(event, Event::Bootstrap(BootstrapSaid::Failed { failure, .. })
                if *failure == Failure::Disconnected)
        };
        assert_eq!(events.borrow().iter().any(failed), other.is_some());
        assert_eq!(endpoint.is_registered(7), other.is_none());
    }
}

#[test]
fn a_bootstrap_server_gets_its_last_answer_when_the_link_was_gone_while_the_changes_were_stored() {
    // For how long the link stays away after the store has ended. `None` is when it is back before.
    for outage in [None, Some(0), Some(6), Some(20)] {
        let mut world = world();
        let provisioning = Provisioning::start(&mut world, || Ok(configuration()));
        let endpoint = endpoint(objects());
        let (begun, written) = run_with_slow_flash(&mut world, &endpoint);
        endpoint.start().unwrap();
        world.until(5, |_| begun.get());
        world.plug(false);
        world.pass(1);
        if let Some(outage) = outage {
            written.signal(());
            world.pass(outage);
            world.settle();
            world.plug(true);
        } else {
            world.plug(true);
            world.settle();
            written.signal(());
        }
        world.until(20, |_| provisioning.has_finished());
        assert!(endpoint.is_registered(7));
        assert_eq!(provisioning.asked.borrow().len(), 1);
    }
}

#[test]
fn datagrams_of_others_are_dropped() {
    let mut world = world();
    let provisioning = Provisioning::start(&mut world, || Ok(configuration()));
    // The device has all of it. The server does not know, and has not said that it is done.
    provisioning.hears.set(Some(3));
    let endpoint = endpoint(objects());
    let events = run(&mut world, &endpoint);
    endpoint.start().unwrap();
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
    assert!(!has_finished(&events));
    provisioning.hears.set(None);
    world.until(20, |_| endpoint.is_registered(7));
    assert!(has_finished(&events));
}

#[test]
fn a_run_that_is_dropped_while_the_changes_are_stored_makes_none() {
    let mut world = world();
    let provisioning = Provisioning::start(&mut world, || Ok(configuration()));
    let endpoint = endpoint(objects());
    let stop = Rc::new(Signal::<NoopRawMutex, ()>::new());
    let (device, stack, stopped) = (Rc::clone(&endpoint), world.device, Rc::clone(&stop));
    world.spawn(async move {
        let mut buffers = EndpointBuffers::<SOCKETS>::new();
        let never = |_: &_, _: &_, _| std::future::pending::<Result<(), ()>>();
        let run = device.run(stack, &mut buffers, server_address, never);
        select(run, stopped.wait()).await;
        let store = |_: &_, _: &_, _| ready(Ok::<_, ()>(()));
        let run = device.run(stack, &mut buffers, server_address, store);
        run.await
    });
    endpoint.start().unwrap();
    world.pass(5);
    stop.signal(());
    world.pass(1);
    assert_eq!(endpoint.with_objects(|objects| objects.1.accounts.len()), 0);
    assert!(!provisioning.has_finished());
    world.until(70, |_| endpoint.is_registered(7));
    assert_eq!(provisioning.asked.borrow().len(), 2);
}

/// A device whose bootstrap server may be kept for so many seconds.
fn kept_for(seconds: u32) -> Objects {
    let mut objects = objects();
    let account = objects.0.accounts.get_mut(&0).unwrap();
    account.account_timeout = Some(seconds);
    objects
}

fn is_purged(event: &Event) -> bool {
    matches!(event, Event::AccountPurged { .. })
}

#[test]
fn the_protections_of_a_configuration_count_and_are_off_by_default() {
    let config = default_endpoint_config;
    for (config, is_protected) in [(config(), false), (config().protected(), true)] {
        let mut world = world();
        let endpoint = endpoint_with(with_accounts(objects(), &[(1, PORT)]), config);
        run_unheard(&mut world, &endpoint);
        endpoint.start().unwrap();
        world.until(1, |_| endpoint.is_registered(1));
        let lifetime = Path::Resource(1, 1, 1);
        let short = vec![Node::new(lifetime, 10.into())];
        world.send(&Request::write(lifetime, short));
        let mut result = None;
        world.until(10, |world| {
            result = world.result();
            result.is_some()
        });
        let result = result.unwrap();
        assert_eq!(result.is_err(), is_protected, "{result:?}");
    }
}

#[test]
fn the_account_of_the_bootstrap_server_goes_by_itself_and_that_is_stored() {
    let mut world = world();
    let _provisioning = Provisioning::start(&mut world, || Ok(configuration()));
    let endpoint = endpoint(kept_for(100));
    let events = listen(&mut world, &endpoint);
    let stored = Rc::new(RefCell::new(Vec::new()));
    let (device, stack, to) = (Rc::clone(&endpoint), world.device, Rc::clone(&stored));
    world.spawn(async move {
        let mut buffers = EndpointBuffers::<SOCKETS>::new();
        let store = |objects: &Objects, changes: &bootstrap::Changes, timeout: Option<_>| {
            let mut after = objects.clone();
            changes.apply(&mut after).unwrap();
            to.borrow_mut().push((after.0.accounts.len(), timeout));
            // It is gone also when that cannot be stored.
            ready(timeout.map(|_| ()).ok_or(()))
        };
        device.run(stack, &mut buffers, server_address, store).await
    });
    endpoint.start().unwrap();
    world.until(5, |_| endpoint.is_registered(7));
    let timeout = core::time::Duration::from_secs(100);
    assert_eq!(*stored.borrow(), [(2, Some(timeout))]);
    world.pass(90);
    assert!(!events.borrow().iter().any(is_purged));
    world.until(11, |_| events.borrow().iter().any(is_purged));
    assert_eq!(*stored.borrow(), [(2, Some(timeout)), (1, None)]);
    assert_eq!(endpoint.with_objects(|objects| objects.0.accounts.len()), 1);
    assert!(endpoint.is_registered(7));
    assert_eq!(endpoint.bootstrap(), Err(StartError::NoAccount));
}

#[test]
fn after_a_restart_the_account_goes_when_the_application_says() {
    let mut world = world();
    let endpoint = endpoint(with_accounts(kept_for(100), &[(1, PORT)]));
    let events = run(&mut world, &endpoint);
    endpoint.keep_account_for(core::time::Duration::from_secs(30));
    endpoint.start().unwrap();
    world.pass(28);
    assert!(endpoint.is_registered(1));
    assert!(!events.borrow().iter().any(is_purged));
    world.until(3, |_| events.borrow().iter().any(is_purged));
}

#[test]
fn after_a_restart_the_initial_delay_is_over_when_the_application_says_so() {
    for is_kept in [true, false] {
        let mut world = world();
        let mut objects = with_accounts(objects(), &[(1, PORT)]);
        objects.1.accounts.get_mut(&1).unwrap().registration_delay = Some(60);
        let endpoint = endpoint(objects);
        run(&mut world, &endpoint);
        if is_kept {
            endpoint.keep_registered(&[1]);
        }
        endpoint.start().unwrap();
        world.pass(30);
        assert_eq!(endpoint.is_registered(1), is_kept);
        world.until(60, |_| endpoint.is_registered(1));
    }
}

#[test]
fn a_run_after_one_that_was_dropped_stores_that_the_account_is_gone() {
    let mut world = world();
    let endpoint = endpoint(with_accounts(kept_for(10), &[(1, PORT)]));
    let events = listen(&mut world, &endpoint);
    let begun = Rc::new(Cell::new(0));
    let stop = Rc::new(Signal::<NoopRawMutex, ()>::new());
    let (device, stack) = (Rc::clone(&endpoint), world.device);
    let (stopped, begins) = (Rc::clone(&stop), Rc::clone(&begun));
    world.spawn(async move {
        let mut buffers = EndpointBuffers::<SOCKETS>::new();
        let never = |_: &_, _: &_, _| {
            begins.set(1);
            std::future::pending::<Result<(), ()>>()
        };
        let run = device.run(stack, &mut buffers, server_address, never);
        select(run, stopped.wait()).await;
        let store = |_: &_, _: &_, _| {
            begins.set(2);
            ready(Ok::<_, ()>(()))
        };
        device.run(stack, &mut buffers, server_address, store).await
    });
    endpoint.start().unwrap();
    // It has the accounts from before a restart, and the time begins with the registration.
    world.until(12, |_| begun.get() == 1);
    world.pass(1);
    assert!(!events.borrow().iter().any(is_purged));
    stop.signal(());
    world.until(1, |_| events.borrow().iter().any(is_purged));
    assert_eq!(begun.get(), 2);
}

#[test]
fn a_run_after_one_that_was_dropped_registers_again() {
    let mut world = world();
    let endpoint = endpoint(with_accounts(objects(), &[(1, PORT)]));
    let stop = Rc::new(Signal::<NoopRawMutex, ()>::new());
    let (device, stack, stopped) = (Rc::clone(&endpoint), world.device, Rc::clone(&stop));
    world.spawn(async move {
        let mut buffers = EndpointBuffers::<SOCKETS>::new();
        loop {
            let store = |_: &_, _: &_, _| ready(Ok::<_, ()>(()));
            let run = device.run(stack, &mut buffers, server_address, store);
            select(run, stopped.wait()).await;
        }
    });
    endpoint.start().unwrap();
    world.until(1, |world| world.registration().is_some());
    let before = world.registration().unwrap().id;
    stop.signal(());
    world.until(1, |world| world.registration().unwrap().id != before);
    // The server reaches the device over the new socket.
    let content = world.ask(&Request::execute(Path::Resource(1, 1, 8), ""));
    assert_eq!(content, Content::Done);
}

#[test]
fn a_register_of_a_later_run_that_never_left_does_not_hold_up_the_next() {
    let mut world = world();
    let endpoint = endpoint(with_accounts(objects(), &[(1, PORT)]));
    let stop = Rc::new(Signal::<NoopRawMutex, ()>::new());
    let is_known = Rc::new(Cell::new(true));
    let (device, stack) = (Rc::clone(&endpoint), world.device);
    let (stopped, known) = (Rc::clone(&stop), Rc::clone(&is_known));
    world.spawn(async move {
        let mut buffers = EndpointBuffers::<SOCKETS>::new();
        loop {
            let store = |_: &_, _: &_, _| ready(Ok::<_, ()>(()));
            let address = |objects: &Objects, instance| {
                known.get().then(|| server_address(objects, instance))?
            };
            let run = device.run(stack, &mut buffers, address, store);
            select(run, stopped.wait()).await;
        }
    });
    endpoint.start().unwrap();
    world.until(1, |_| endpoint.is_registered(1));
    is_known.set(false);
    stop.signal(());
    // It gives up after 93 seconds at most, and waits for the retry timer.
    world.pass(94);
    assert!(!endpoint.is_registered(1));
    is_known.set(true);
    world.until(61, |_| endpoint.is_registered(1));
}

#[test]
fn a_device_with_accounts_of_more_servers_than_sockets_does_not_start() {
    let endpoint = endpoint(with_accounts(
        objects(),
        &[(1, PORT), (2, SECOND), (3, THIRD)],
    ));
    assert_eq!(endpoint.start(), Err(StartError::TooManyServers(2)));
    assert!(!endpoint.is_active());
    let nobody = Endpoint::<_, _, SOCKETS>::new(
        Register::new("device", LIFETIME),
        Objects::default(),
        default_endpoint_config(),
        count as Random,
    );
    assert_eq!(nobody.unwrap().start(), Err(StartError::NoAccount));
}

#[test]
fn a_device_without_a_mandatory_object_does_not_start() {
    let (security, server, ..) = objects();
    let endpoint = Endpoint::<_, _, SOCKETS>::new(
        Register::new("device", LIFETIME),
        (security, server),
        default_endpoint_config(),
        count as Random,
    );
    let endpoint = endpoint.unwrap();
    assert_eq!(endpoint.start(), Err(StartError::NoObject(3)));
    assert_eq!(endpoint.bootstrap(), Err(StartError::NoObject(3)));
}

#[test]
fn a_bootstrap_server_that_gives_more_servers_than_there_are_sockets_is_refused() {
    let mut world = world();
    let provisioning = Provisioning::start(&mut world, || {
        servers(&[(1, PORT), (2, SECOND), (3, THIRD)])
    });
    let endpoint = endpoint(objects());
    run(&mut world, &endpoint);
    endpoint.start().unwrap();
    world.pass(2);
    let events = provisioning.events.borrow();
    let told = |event: &Provisioned<_>| {
        matches!(event, Provisioned::Failed { error: RequestError::Refused { code, .. }, .. }
            if *code == StatusCode::NOT_ACCEPTABLE)
    };
    assert!(events.iter().any(told), "{events:?}");
    assert_eq!(endpoint.with_objects(|objects| objects.1.accounts.len()), 0);
}

#[test]
fn a_server_has_the_device_bootstrap_and_register_with_others_in_place_of_both() {
    for answers in [true, false] {
        let (mut world, endpoint, events, second) = registered();
        let third = OtherServer::start(&mut world, THIRD);
        let fourth = OtherServer::start(&mut world, FOURTH);
        let deaf = (Rc::clone(&world.deaf), Rc::clone(&second.deaf));
        let provisioning = Provisioning::start(&mut world, move || {
            deaf.0.set(!answers);
            deaf.1.set(!answers);
            servers(&[(3, THIRD), (4, FOURTH)])
        });
        let content = world.ask(&Request::execute(Path::Resource(1, 1, 9), ""));
        assert_eq!(content, Content::Done);
        world.until(2, |_| provisioning.has_finished());
        // All sockets are used. Those that do not answer give theirs up after a while.
        world.until(12, |_| {
            endpoint.is_registered(3) && endpoint.is_registered(4)
        });
        assert_eq!(deregistered(&events), [(1, answers), (2, answers)]);
        assert!(third.registration().is_some() && fourth.registration().is_some());
        assert_eq!(world.registration().is_none(), answers);
        assert_eq!(second.registration().is_none(), answers);
    }
}

#[test]
fn an_outage_is_no_failure_of_a_server() {
    let mut world = world();
    let provisioning = Provisioning::start(&mut world, || Ok(configuration()));
    world.device.set_config_v4(ConfigV4::None);
    let endpoint = endpoint(objects());
    let events = run(&mut world, &endpoint);
    endpoint.start().unwrap();
    // All attempts to bootstrap would have failed by then.
    world.pass(20_000);
    assert!(events.borrow().is_empty(), "{events:?}");
    world
        .device
        .set_config_v4(ConfigV4::Static(address(DEVICE)));
    world.until(6, |_| endpoint.is_registered(7));
    assert_eq!(provisioning.asked.borrow().len(), 1);

    // It does not answer when the link goes, so a Register is on its way.
    world.deaf.set(true);
    endpoint.start().unwrap();
    world.pass(1);
    events.borrow_mut().clear();
    world.plug(false);
    world.pass(20_000);
    assert!(events.borrow().is_empty(), "{events:?}");
    world.deaf.set(false);
    world.plug(true);
    world.until(1, |_| endpoint.is_registered(7));
    assert_eq!(provisioning.asked.borrow().len(), 1);
}

#[test]
fn a_device_that_is_back_tells_its_servers() {
    for other in [None, Some(Ipv4Address::new(10, 0, 0, 77))] {
        let (mut world, endpoint, _, second) = registered();
        let before = (
            world.registration().unwrap(),
            second.registration().unwrap(),
        );
        world.plug(false);
        world.pass(30);
        if let Some(other) = other {
            world.device.set_config_v4(ConfigV4::Static(address(other)));
        }
        world.plug(true);
        let back = Instant::now();
        world.until(3, |world| {
            let after = (
                world.registration().unwrap(),
                second.registration().unwrap(),
            );
            let address = other.unwrap_or(DEVICE).into();
            let is_told =
                |before: &lwm2m_server::Registration<IpEndpoint>,
                 after: &lwm2m_server::Registration<IpEndpoint>| {
                    (after.id == before.id) == other.is_none()
                        && after.expires_at > before.expires_at
                        && after.address.addr == address
                };
            is_told(&before.0, &after.0) && is_told(&before.1, &after.1)
        });
        assert!(Instant::now() - back < Duration::from_secs(3));
        assert!(endpoint.is_registered(1) && endpoint.is_registered(2));
    }
}

#[test]
fn an_update_that_is_due_waits_for_a_send_that_was_lost() {
    let (mut world, endpoint, events, _second) = registered();
    endpoint.with_objects(|objects| {
        objects.1.accounts.get_mut(&1).unwrap().mute_send = Some(false);
    });
    // The Update is due 93 seconds before the lifetime ends.
    world.pass(205);
    world.deaf.set(true);
    events.borrow_mut().clear();
    let nodes = [Node::new(Path::Resource(1, 1, 1), 300.into())];
    endpoint
        .send_values(1, &nodes, DataFormat::SenmlCbor)
        .unwrap();
    world.pass(9);
    world.deaf.set(false);
    let said = || {
        let events = events.borrow();
        let said = events.iter().filter_map(|event| match event {
            Event::Server {
                short_server_id: 1,
                event,
                ..
            } => Some(event.clone()),
            _ => None,
        });
        said.collect::<Vec<_>>()
    };
    world.until(42, |_| said().len() == 2);
    assert_eq!(said(), [ClientSaid::Sent, ClientSaid::Updated]);
}

#[test]
fn a_server_whose_address_is_not_known_yet_is_asked_for_again() {
    let mut world = world();
    let endpoint = endpoint(with_accounts(objects(), &[(1, PORT)]));
    let known = Rc::new(Cell::new(false));
    let (device, stack, is_known) = (Rc::clone(&endpoint), world.device, Rc::clone(&known));
    world.spawn(async move {
        let mut buffers = EndpointBuffers::<SOCKETS>::new();
        let address = |objects: &Objects, instance| {
            is_known.get().then(|| server_address(objects, instance))?
        };
        let store = |_: &_, _: &_, _| ready(Ok::<_, ()>(()));
        device.run(stack, &mut buffers, address, store).await
    });
    endpoint.start().unwrap();
    world.pass(1);
    assert!(!endpoint.is_registered(1));
    known.set(true);
    world.until(3, |_| endpoint.is_registered(1));
}

#[test]
fn a_register_that_never_left_does_not_hold_up_the_next() {
    let mut world = world();
    let endpoint = endpoint(with_accounts(objects(), &[(1, PORT)]));
    let (device, stack) = (Rc::clone(&endpoint), world.device);
    let began = Instant::now();
    world.spawn(async move {
        let mut buffers = EndpointBuffers::<SOCKETS>::new();
        let store = |_: &_, _: &_, _| ready(Ok::<_, ()>(()));
        // Nothing can be sent to port 0.
        let mut ports = [0, PORT].into_iter();
        let address = |_: &Objects, _| Some(IpEndpoint::from((SERVER, ports.next().unwrap())));
        device.run(stack, &mut buffers, address, store).await
    });
    endpoint.start().unwrap();
    // It gives up after 93 seconds at most, and waits for the retry timer.
    world.until(93 + 61, |_| endpoint.is_registered(1));
    assert!(Instant::now() - began >= Duration::from_secs(62));
}

#[test]
fn a_server_whose_address_nobody_has_does_not_use_up_the_sockets() {
    let mut world = world();
    let endpoint = endpoint(with_accounts(objects(), &[(1, PORT)]));
    let moved = Rc::new(Cell::new(false));
    let (device, stack, has_moved) = (Rc::clone(&endpoint), world.device, Rc::clone(&moved));
    world.spawn(async move {
        let mut buffers = EndpointBuffers::<SOCKETS>::new();
        let address = |objects: &Objects, instance| match has_moved.get() {
            true => server_address(objects, instance),
            // What is sent there waits in the socket for ever.
            false => Some((Ipv4Address::new(10, 0, 0, 99), PORT).into()),
        };
        let store = |_: &_, _: &_, _| ready(Ok::<_, ()>(()));
        device.run(stack, &mut buffers, address, store).await
    });
    endpoint.start().unwrap();
    // Three attempts, with a pause after each.
    world.pass(3 * 93 + 60 + 120);
    moved.set(true);
    world.until(600, |_| endpoint.is_registered(1));
}

#[test]
fn a_server_that_does_not_answer_has_the_device_go_on_with_the_others() {
    let mut world = world();
    let second = OtherServer::start(&mut world, SECOND);
    world.deaf.set(true);
    let endpoint = endpoint(with_accounts(objects(), &[(1, PORT), (2, SECOND)]));
    let events = run(&mut world, &endpoint);
    endpoint.start().unwrap();
    world.until(1, |_| endpoint.is_registered(2));
    world.pass(100);
    assert!(second.registration().is_some() && !endpoint.is_registered(1));
    let failed = |event: &Event| {
        matches!(
            event,
            Event::Server {
                short_server_id: 1,
                event: ClientSaid::RegisterFailed {
                    failure: ClientFailure::TimedOut,
                    ..
                },
                ..
            }
        )
    };
    assert!(events.borrow().iter().any(failed), "{events:?}");
    world.deaf.set(false);
    // The first Register counts for 247 seconds.
    world.pass(247 - 102);
    assert!(!endpoint.is_registered(1));
    world.until(5, |_| endpoint.is_registered(1));
}

#[test]
fn the_device_may_sleep_when_all_its_servers_let_it() {
    let mut world = world();
    let second = OtherServer::start(&mut world, SECOND);
    let mut parameters = Register::new("device", LIFETIME);
    parameters.queue_mode = true;
    let objects = with_accounts(objects(), &[(1, PORT), (2, SECOND)]);
    let config = default_endpoint_config();
    let endpoint = Endpoint::new(parameters, objects, config, count as Random);
    let endpoint = Rc::new(endpoint.unwrap());
    run(&mut world, &endpoint);
    endpoint.start().unwrap();
    world.until(1, |_| {
        endpoint.is_registered(1) && endpoint.is_registered(2)
    });
    let slept = Rc::new(Cell::new(None));
    let (device, to) = (Rc::clone(&endpoint), Rc::clone(&slept));
    world.spawn(async move {
        to.set(Some(device.may_sleep().await));
        std::future::pending().await
    });
    world.pass(50);
    // One of them has something to say, and the other goes on waiting too.
    let device = second.registration().unwrap().id;
    let read = Request::execute(Path::Resource(1, 2, 8), "");
    let sent = second.server.borrow_mut().send(&device, &read, now());
    sent.unwrap();
    second.poke.signal(());
    world.pass(92);
    assert!(slept.get().is_none());
    world.pass(2);
    let until = slept.get().expect("it may sleep").expect("it has to wake");
    assert!(until > Instant::now());

    // Not while it bootstraps.
    endpoint.bootstrap().unwrap();
    slept.set(None);
    let (device, to) = (Rc::clone(&endpoint), Rc::clone(&slept));
    world.spawn(async move {
        to.set(Some(device.may_sleep().await));
        std::future::pending().await
    });
    world.pass(20);
    assert!(slept.get().is_none());
}

#[test]
fn a_device_deregisters_from_all_its_servers() {
    let (mut world, endpoint, events, second) = registered();
    assert!(endpoint.is_active());
    endpoint.deregister();
    world.until(1, |_| !endpoint.is_active());
    assert_eq!(deregistered(&events), [(1, true), (2, true)]);
    assert!(world.registration().is_none() && second.registration().is_none());
}

#[test]
fn the_bootstrap_server_can_start_when_the_application_lets_it() {
    let mut world = world();
    let second = OtherServer::start(&mut world, SECOND);
    let mut count = 0;
    let provisioning = Provisioning::start(&mut world, move || {
        count += 1;
        servers(&[[(1, PORT)], [(2, SECOND)]][count - 1])
    });
    let mut config = default_endpoint_config();
    config.listen = true;
    let endpoint = endpoint_with(objects(), config);
    let _events = run(&mut world, &endpoint);
    endpoint.start().unwrap();
    world.until(5, |_| endpoint.is_registered(1));
    // Longer than the last answer may have to be sent again.
    world.pass(60);
    let (device, _) = provisioning.asked.borrow()[0];
    provisioning.start_with.signal(device);
    world.until(5, |_| endpoint.is_registered(2));
    assert!(!endpoint.is_registered(1));
    assert!(second.registration().is_some());
    let from = provisioning.asked.borrow()[1].0;
    assert_eq!(from, device);
}

#[test]
fn a_run_after_one_that_was_dropped_listens_again() {
    let mut world = world();
    let mut config = default_endpoint_config();
    config.listen = true;
    let endpoint = endpoint_with(with_accounts(objects(), &[(1, PORT)]), config);
    let asked = Rc::new(Cell::new(0));
    let stop = Rc::new(Signal::<NoopRawMutex, ()>::new());
    let (device, stack) = (Rc::clone(&endpoint), world.device);
    let (connects, stopped) = (Rc::clone(&asked), Rc::clone(&stop));
    world.spawn(async move {
        loop {
            let mut buffers = EndpointBuffers::<SOCKETS>::new();
            let store = |_: &_, _: &_, _| ready(Ok::<_, ()>(()));
            let address = |objects: &_, instance| {
                connects.update(|times| times + usize::from(instance == 0));
                server_address(objects, instance)
            };
            let run = device.run(stack, &mut buffers, address, store);
            select(run, stopped.wait()).await;
        }
    });
    endpoint.start().unwrap();
    // It has a socket for the bootstrap server, and one is enough.
    world.pass(60);
    assert_eq!(asked.get(), 1);
    stop.signal(());
    world.pass(60);
    assert_eq!(asked.get(), 2);
}

/// An object that takes its time to make an instance.
#[derive(Default)]
struct Slow {
    instances: Vec<u16>,
    asked: Option<lwm2m_client::Ticket<()>>,
}

impl lwm2m_client::Object for Slow {
    fn definition(&self) -> lwm2m_client::Definition<'_> {
        const DEFINITION: lwm2m_client::Definition<'static> = lwm2m_client::Definition::new(
            3311,
            &[lwm2m_client::Resource::read_write(
                5850,
                lwm2m_core::data::ValueType::Boolean,
            )],
        )
        .multiple()
        .configurable();
        DEFINITION
    }
    fn instances(&self) -> Vec<u16> {
        self.instances.clone()
    }
    fn read(
        &mut self,
        _: u16,
        _: u16,
        _: &mut lwm2m_client::Request<lwm2m_client::Contents>,
    ) -> Result<lwm2m_client::Contents, lwm2m_client::Error> {
        Ok(true.into())
    }
    fn delete(&mut self, _: u16, _: &mut lwm2m_client::Request) -> Result<(), lwm2m_client::Error> {
        Err(lwm2m_client::Error::NotAllowed)
    }
    fn create(
        &mut self,
        _: std::collections::BTreeMap<u16, lwm2m_client::Values>,
        request: &mut lwm2m_client::Request,
    ) -> Result<(), lwm2m_client::Error> {
        self.asked = Some(request.later()?);
        Err(lwm2m_client::Error::Later)
    }
    fn accepts(
        &self,
        _: &std::collections::BTreeMap<u16, lwm2m_client::bootstrap::Change>,
    ) -> bool {
        true
    }
    fn configure(
        &mut self,
        changes: std::collections::BTreeMap<u16, lwm2m_client::bootstrap::Change>,
    ) {
        let _ = changes;
        self.instances.clear();
    }
}

#[test]
fn a_first_change_that_waits_goes_on_when_the_device_is_back_at_the_same_address() {
    let mut world = world();
    let second = OtherServer::start(&mut world, SECOND);
    let provisioning = Provisioning::start(&mut world, || servers(&[(2, SECOND)]));
    let mut config = default_endpoint_config();
    config.listen = true;
    let (security, server, device, _) = with_accounts(objects(), &[(1, PORT)]);
    let objects = (security, server, device, Slow::default());
    let parameters = Register::new("device", LIFETIME);
    let endpoint = Endpoint::<_, _, SOCKETS>::new(parameters, objects, config, count as Random);
    let endpoint = Rc::new(endpoint.unwrap());
    let (runs, stack) = (Rc::clone(&endpoint), world.device);
    world.spawn(async move {
        let mut buffers = EndpointBuffers::<SOCKETS>::new();
        let store = |_: &_, _: &_, _| ready(Ok::<_, ()>(()));
        let address = |objects: &(Security, Server, Device, Slow), instance| {
            let (host, port) = coap_server(objects.0.accounts.get(&instance)?)?;
            Some(IpEndpoint::from((
                host.parse::<Ipv4Address>().unwrap(),
                port,
            )))
        };
        runs.run(stack, &mut buffers, address, store).await
    });
    endpoint.start().unwrap();
    world.until(5, |_| endpoint.is_registered(1));
    // The bootstrap server gets to know where the device is.
    endpoint.bootstrap().unwrap();
    world.until(5, |_| endpoint.is_registered(2));
    world.pass(60);
    let node = Node::new(Path::Resource(3311, 5, 5850), Value::Boolean(true));
    let id = second.registration().unwrap().id;
    let create = Request::create(3311, [node]);
    second
        .server
        .borrow_mut()
        .send(&id, &create, now())
        .unwrap();
    second.poke.signal(());
    world.until(1, |_| {
        endpoint.with_objects(|objects| objects.3.asked.is_some())
    });
    let device = provisioning.asked.borrow()[0].0;
    provisioning.start_with.signal(device);
    world.settle();
    world.plug(false);
    world.pass(1);
    world.plug(true);
    world.settle();
    let ticket = endpoint.with_objects(|objects| objects.3.asked.take());
    endpoint.answer(ticket.unwrap(), Ok(()));
    let finished = |event: &Provisioned<_>| matches!(event, Provisioned::Finished { .. });
    world.until(5, |_| {
        let events = provisioning.events.borrow();
        events.iter().filter(|event| finished(event)).count() == 2
    });
}

#[test]
fn a_device_that_moves_between_two_attempts_registers_when_the_next_is_due() {
    // The endpoint may also be run again only after the move.
    for is_running in [false, true] {
        let mut world = world();
        world.deaf.set(true);
        let endpoint = endpoint(with_accounts(objects(), &[(1, PORT)]));
        let stop = Rc::new(Signal::<NoopRawMutex, ()>::new());
        let (device, stack, stopped) = (Rc::clone(&endpoint), world.device, Rc::clone(&stop));
        world.spawn(async move {
            let mut buffers = EndpointBuffers::<SOCKETS>::new();
            let store = |_: &_, _: &_, _| ready(Ok::<_, ()>(()));
            let run = device.run(stack, &mut buffers, server_address, store);
            select(run, stopped.wait()).await;
            pending().await
        });
        let events = listen(&mut world, &endpoint);
        let began = Instant::now();
        endpoint.start().unwrap();
        world.until(94, |_| !events.borrow().is_empty());
        if !is_running {
            stop.signal(());
            world.pass(1);
        }
        world.deaf.set(false);
        let other = Ipv4Address::new(10, 0, 0, 77);
        world.device.set_config_v4(ConfigV4::Static(address(other)));
        world.pass(1);
        if !is_running {
            run_unheard(&mut world, &endpoint);
        }
        world.until(61, |_| endpoint.is_registered(1));
        let registration = world.registration().unwrap();
        assert_eq!(registration.address.addr, other.into());
        assert!(Instant::now() - began < Duration::from_secs(93 + 62));
    }
}
