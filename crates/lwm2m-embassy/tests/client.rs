//! The client on a network stack, against the server on another.

mod common;

use std::{cell::Cell, future::pending, rc::Rc};

use common::{DEVICE, LIFETIME, PORT, World, address, now};
use embassy_futures::poll_once;
use embassy_net::{
    ConfigV4, IpAddress, Ipv4Address,
    udp::{PacketMetadata, UdpSocket},
};
#[cfg(feature = "proto-ipv6")]
use embassy_net::{ConfigV6, Ipv6Address, Ipv6Cidr, StaticConfigV6};
use embassy_time::Instant;
use lwm2m_client::{Event, Failure, SendValuesError};
use lwm2m_core::{
    coap::{CoapOption, MessageClass, MessageType, Packet, RequestType},
    data::{DataFormat, Node, Value},
    path::Path,
    registration::{Register, Update},
    status::StatusCode,
};
use lwm2m_embassy::instant;
use lwm2m_server::{
    Content,
    Event::{Notified, Observed},
    Observe, Request, RequestError,
};

const ON: Path = Path::Resource(3311, 0, 5850);
const BRIGHTNESS: Path = Path::Resource(3311, 0, 5700);

#[test]
fn it_registers_and_its_objects_answer_the_server() {
    let mut world = World::registered();
    assert!(world.client.is_registered());
    let registration = world.registration().unwrap();
    assert_eq!(registration.address.addr, IpAddress::Ipv4(DEVICE));

    let on = Node::new(ON, Value::Boolean(true));
    let written = world.ask(&Request::write(ON, vec![on.clone()]));
    assert_eq!(written, Content::Done);
    assert_eq!(world.events(), [Event::Written(ON)]);
    assert!(world.client.with_objects(|(_, light, _)| light.on));
    assert_eq!(world.ask(&Request::read(ON)), Content::Nodes(vec![on]));
}

/// LwM2M Core 1.1.1, section 7.3.1. Over DTLS it does: see the tests of that.
#[test]
fn a_device_without_a_name_does_not_register_without_security() {
    // Whatever it was told of the server.
    for uri in [None, Some("coap://a"), Some("coaps://a")] {
        let mut world = World::new();
        let mut parameters = Register::new("device", LIFETIME);
        parameters.endpoint = None;
        world.replace_client(parameters);
        world.run_client();
        world.listen();
        world.settle();
        if let Some(uri) = uri {
            world.client.set_server_uri(uri);
        }
        world.client.register();
        let event = world.until_event(1);
        let failure = Failure::NoName;
        assert!(
            matches!(&event, Event::RegisterFailed { failure: why, .. } if *why == failure),
            "{uri:?} {event:?}"
        );
        assert!(world.registration().is_none());
    }
}

#[test]
fn a_request_that_was_sent_to_more_than_the_device_is_not_done() {
    let mut world = World::registered();
    let port = world.registration().unwrap().address.port;
    let everyone = [
        Ipv4Address::new(224, 0, 0, 1),
        Ipv4Address::BROADCAST,
        Ipv4Address::new(10, 0, 0, 255),
    ];
    for (id, to) in everyone.into_iter().chain([DEVICE]).enumerate() {
        world.send_as_the_server(write_on(id as u16), (to, port));
        world.settle();
        let is_on = world.client.with_objects(|(_, light, _)| light.on);
        assert_eq!(is_on, to == DEVICE, "{to}");
    }
}

/// A request to turn the light on, of which nobody waits for the answer.
fn write_on(id: u16) -> Packet {
    let mut request = Packet::new();
    request.header.message_id = id;
    request.header.set_type(MessageType::NonConfirmable);
    request.header.code = MessageClass::Request(RequestType::Put);
    for segment in ["3311", "0", "5850"] {
        request.add_option(CoapOption::UriPath, segment.into());
    }
    request.add_option(CoapOption::ContentFormat, vec![]);
    request.payload = b"1".to_vec();
    request
}

#[test]
fn a_server_that_observes_is_notified_of_a_change() {
    let mut world = World::registered();
    let device = world.registration().unwrap().id;
    let mut server = world.server.borrow_mut();
    server.observe(&device, &Observe::new(ON), now()).unwrap();
    drop(server);
    world.poke.signal(());

    for on in [false, true] {
        if on {
            world.client.with_objects(|(_, light, _)| light.on = true);
            world.client.values_changed(ON);
        }
        let mut got = None;
        world.until(10, |world| {
            got = world.server.borrow_mut().poll_event();
            matches!(got, Some(Observed { .. } | Notified { .. }))
        });
        let result = match got {
            Some(Observed { result, .. }) if !on => result,
            Some(Notified { result, .. }) if on => result,
            other => panic!("{other:?}"),
        };
        let node = Node::new(ON, Value::Boolean(on));
        assert_eq!(result.unwrap().content, Content::Nodes(vec![node]));
    }
}

#[test]
fn a_server_gets_the_values_that_the_client_sends() {
    let mut world = World::registered();
    let nodes = [Node::new(ON, Value::Boolean(true))];
    let muted = world.client.send_values(&nodes, DataFormat::SenmlCbor);
    assert_eq!(muted, Err(SendValuesError::Muted));

    world.client.with_objects(|(server, ..)| {
        server.accounts.get_mut(&0).unwrap().mute_send = Some(false);
    });
    let sent = world.client.send_values(&nodes, DataFormat::SenmlCbor);
    assert_eq!(sent, Ok(()));
    assert_eq!(world.until_event(10), Event::Sent);
    let mut server = world.server.borrow_mut();
    let mut events = std::iter::from_fn(|| server.poll_event());
    let got = events.find_map(|event| match event {
        lwm2m_server::Event::Sent { nodes, .. } => Some(nodes),
        _ => None,
    });
    assert_eq!(got.as_deref(), Some(&nodes[..]));
}

#[test]
fn an_update_that_is_due_waits_for_a_send_that_was_lost() {
    let mut world = World::registered();
    world.client.with_objects(|(server, ..)| {
        server.accounts.get_mut(&0).unwrap().mute_send = Some(false);
    });
    // The Update is due 93 seconds before the lifetime ends.
    world.pass(205);
    world.deaf.set(true);
    let nodes = [Node::new(ON, Value::Boolean(true))];
    let sent = world.client.send_values(&nodes, DataFormat::SenmlCbor);
    assert_eq!(sent, Ok(()));
    world.pass(9);
    world.deaf.set(false);
    // It is sent again, and only one may be on its way.
    assert_eq!(world.until_event(30), Event::Sent);
    assert_eq!(world.until_event(12), Event::Updated);
    let sent = world.client.send_values(&nodes, DataFormat::SenmlCbor);
    assert_eq!(sent, Ok(()));
    assert_eq!(world.until_event(12), Event::Sent);
}

#[test]
fn an_update_follows_when_sends_begin_to_time_out() {
    let mut world = World::registered();
    world.client.with_objects(|(server, ..)| {
        server.accounts.get_mut(&0).unwrap().mute_send = Some(false);
    });
    let nodes = [Node::new(ON, Value::Boolean(true))];
    let time_out = |world: &mut World| {
        world.deaf.set(true);
        let sent = world.client.send_values(&nodes, DataFormat::SenmlCbor);
        assert_eq!(sent, Ok(()));
        let failed = Event::SendFailed(Failure::TimedOut);
        assert_eq!(world.until_event(94), failed);
        world.deaf.set(false);
    };
    time_out(&mut world);
    // Nobody acknowledged the Send, which counts for 247 seconds from when it was first sent.
    world.pass(247 - 94);
    assert_eq!(world.until_event(33), Event::Updated);
    // The registration is still there, so there is no other for the next.
    time_out(&mut world);
    world.pass(12);
    assert_eq!(world.events(), []);
}

#[test]
fn a_device_in_queue_mode_sleeps_and_the_server_waits_for_it() {
    let mut world = World::registered();
    let mut change = Update::default();
    change.queue_mode = Some(true);
    world.client.change(&change).unwrap();
    assert_eq!(world.until_event(1), Event::Updated);

    let slept = Rc::new(Cell::new(None));
    let (client, until) = (Rc::clone(&world.client), Rc::clone(&slept));
    world.spawn(async move {
        until.set(Some(client.may_sleep().await));
        pending::<()>().await
    });
    // Half the time is over, and then it begins again.
    world.pass(50);
    let off = Node::new(ON, Value::Boolean(false));
    assert_eq!(world.ask(&Request::read(ON)), Content::Nodes(vec![off]));
    world.pass(92);
    assert_eq!(slept.get(), None);
    world.pass(2);
    let until = slept.get().expect("it may sleep").expect("it has to wake");
    assert!(world.registration().unwrap().is_asleep());

    // The radio is off, and the server waits.
    world.plug(false);
    world.send(&Request::read(ON));
    let client_runs = world.client_runs;
    world.pass((until - Instant::now()).as_secs() - 1);
    assert_eq!(world.client_runs, client_runs, "it woke for nothing");
    assert_eq!(world.result(), None);

    // It wakes, and the network takes a while to come back.
    world.client.update();
    let (client, until) = (Rc::clone(&world.client), Rc::clone(&slept));
    slept.set(None);
    world.spawn(async move {
        until.set(Some(client.may_sleep().await));
        pending::<()>().await
    });
    world.pass(20);
    assert_eq!(slept.get(), None);
    world.plug(true);
    assert_eq!(world.until_event(30), Event::Updated);
    world.until(1, |world| world.answer().is_some());
    world.pass(91);
    assert_eq!(slept.get(), None);
    world.pass(3);
    assert!(slept.get().is_some());

    // This time it does not come back. The device does not stay awake for it for ever.
    world.plug(false);
    world.client.update();
    let (client, until) = (Rc::clone(&world.client), Rc::clone(&slept));
    slept.set(None);
    world.spawn(async move {
        until.set(Some(client.may_sleep().await));
        pending::<()>().await
    });
    world.pass(90);
    assert_eq!(slept.get(), None);
    world.pass(100);
    let until = slept.get().expect("it may sleep").expect("it tries again");
    assert!(until > Instant::now());
}

#[test]
fn an_object_answers_later_from_another_task() {
    let mut world = World::registered();
    world.send(&Request::read(BRIGHTNESS));
    world.pass(3);
    assert_eq!(world.answer(), None);

    let ticket = world
        .client
        .with_objects(|(_, light, _)| light.asked.take());
    world.client.answer(ticket.unwrap(), Ok(0.5.into()));
    let mut answer = None;
    world.until(1, |world| {
        answer = world.answer();
        answer.is_some()
    });
    let half = Node::new(BRIGHTNESS, Value::Float(0.5));
    assert_eq!(answer, Some(Content::Nodes(vec![half])));
}

#[test]
fn it_stays_registered_and_sleeps_in_between() {
    let mut world = World::registered();
    let id = world.registration().unwrap().id;
    // Embassy still wakes the task once for the timer of the Register.
    world.pass(10);
    let runs = world.client_runs;
    world.pass(100);
    assert_eq!(world.client_runs, runs, "there was nothing to do");
    assert_eq!(world.until_event(LIFETIME.into()), Event::Updated);
    world.pass(1000);
    assert_eq!(world.registration().unwrap().id, id);
}

#[test]
fn a_lifetime_that_the_application_changes_is_told_to_the_server() {
    let mut world = World::registered();
    world.client.with_objects(|(server, ..)| {
        server.accounts.get_mut(&0).unwrap().lifetime = 600;
    });
    assert_eq!(world.until_event(1), Event::Updated);
    assert_eq!(world.registration().unwrap().parameters.lifetime, 600);
}

#[test]
fn a_link_that_comes_back_keeps_the_registration() {
    let mut world = World::registered();
    let before = world.registration().unwrap();
    world.plug(false);
    world.pass(30);
    assert!(world.client.is_registered());
    world.plug(true);
    assert_eq!(world.until_event(1), Event::Updated);
    let after = world.registration().unwrap();
    assert_eq!((after.id, after.address), (before.id, before.address));
}

#[test]
fn a_new_address_registers_again() {
    let mut world = World::registered();
    let before = world.registration().unwrap().id;
    let other = Ipv4Address::new(10, 0, 0, 77);
    world.device.set_config_v4(ConfigV4::Static(address(other)));
    assert_eq!(world.until_event(1), Event::Registered);
    let after = world.registration().unwrap();
    assert_ne!(after.id, before);
    assert_eq!(after.address.addr, IpAddress::Ipv4(other));
}

#[test]
fn it_waits_for_a_network_to_register() {
    let mut world = World::new();
    world.device.set_config_v4(ConfigV4::None);
    world.listen();
    world.client.register();
    world.pass(10);
    assert_eq!(world.events(), []);
    world
        .device
        .set_config_v4(ConfigV4::Static(address(DEVICE)));
    assert_eq!(world.until_event(1), Event::Registered);
}

#[test]
fn an_attempt_without_a_network_is_made_again_when_there_is_one() {
    let mut world = World::new();
    world.listen();
    world.plug(false);
    world.client.register();
    let failed = world.until_event(100);
    let Event::RegisterFailed {
        failure, retry_at, ..
    } = failed
    else {
        panic!("{failed:?}");
    };
    assert_eq!(failure, Failure::TimedOut);
    assert!(instant(retry_at.unwrap()) > Instant::now() + embassy_time::Duration::from_secs(50));
    world.plug(true);
    assert_eq!(world.until_event(1), Event::Registered);
}

#[test]
fn a_server_that_is_silent_is_tried_again_when_the_client_says() {
    let mut world = World::new();
    world.listen();
    world.deaf.set(true);
    let began = Instant::now();
    world.client.register();
    let failed = world.until_event(100);
    let Event::RegisterFailed { retry_at, .. } = failed else {
        panic!("{failed:?}");
    };
    // A link that comes and goes does not make it sooner.
    world.plug(false);
    world.pass(1);
    world.plug(true);
    world.deaf.set(false);
    // And the server may still acknowledge the first, until 247 seconds are over.
    assert_eq!(world.until_event(200), Event::Registered);
    assert!(Instant::now() >= instant(retry_at.unwrap()));
    assert!(Instant::now() - began >= embassy_time::Duration::from_secs(247));
}

#[test]
fn it_deregisters() {
    let mut world = World::registered();
    world.client.deregister();
    assert_eq!(world.until_event(1), Event::Deregistered);
    assert!(!world.client.is_registered());
    assert!(world.registration().is_none());
}

#[test]
fn deregistering_without_a_network_ends() {
    let mut world = World::registered();
    world.plug(false);
    world.client.deregister();
    let timed_out = Event::DeregisterFailed(Failure::TimedOut);
    assert_eq!(world.until_event(100), timed_out);
}

#[test]
fn it_registers_again_when_it_is_run_again() {
    let mut world = World::registered();
    let before = world.registration().unwrap();
    world.stop_client();
    world.pass(10);
    world.run_client();
    assert_eq!(world.until_event(1), Event::Registered);
    let after = world.registration().unwrap();
    assert_ne!((after.id, after.address), (before.id, before.address));
}

#[test]
fn datagrams_of_others_and_those_that_are_too_long_are_dropped() {
    let mut world = World::registered();
    let device = world.registration().unwrap().address;
    let stack = world.server_stack;
    world.spawn(async move {
        let (mut rx, mut tx) = ([0; 64], [0; 4096]);
        let (mut rx_meta, mut tx_meta) = ([PacketMetadata::EMPTY; 1], [PacketMetadata::EMPTY; 4]);
        let mut socket = UdpSocket::new(stack, &mut rx_meta, &mut rx, &mut tx_meta, &mut tx);
        socket.bind(PORT + 1).unwrap();
        // A PUT of 1 to the light.
        let write = b"\x41\x03\x00\x01\x01\xb43311\x010\x045850\x10\xff1";
        socket.send_to(write, device).await.unwrap();
        socket.send_to(&[0; 1400], device).await.unwrap();
        socket.flush().await;
    });
    world.pass(5);
    let off = Node::new(ON, Value::Boolean(false));
    assert_eq!(world.ask(&Request::read(ON)), Content::Nodes(vec![off]));
    assert_eq!(world.events(), []);
}

#[test]
fn the_oldest_events_are_lost_when_none_takes_them() {
    let mut world = World::new();
    world.client.register();
    world.until(1, |world| world.client.is_registered());
    for _ in 0..16 {
        world.client.update();
        world.pass(1);
    }
    for _ in 0..16 {
        let event = poll_once(world.client.next_event());
        assert_eq!(event, std::task::Poll::Ready(Event::Updated));
    }
    assert!(poll_once(world.client.next_event()).is_pending());
}

#[test]
fn a_flood_of_requests_does_not_hide_that_the_client_registered() {
    let mut world = World::new();
    world.client.register();
    world.until(1, |world| world.client.is_registered());
    for _ in 0..20 {
        let written = world.ask(&Request::write(
            ON,
            vec![Node::new(ON, Value::Boolean(true))],
        ));
        assert_eq!(written, Content::Done);
    }
    world.client.update();
    world.pass(1);

    let mut expected = vec![Event::Registered];
    expected.extend(vec![Event::Written(ON); 14]);
    expected.push(Event::Updated);
    for event in expected {
        let next = poll_once(world.client.next_event());
        assert_eq!(next, std::task::Poll::Ready(event));
    }
    assert!(poll_once(world.client.next_event()).is_pending());
}

#[test]
fn tasks_that_wait_together_sleep_and_one_gets_each_event() {
    let mut world = World::registered();
    world.listen();
    world.listen();
    world.settle();

    world.client.update();
    assert_eq!(world.until_event(1), Event::Updated);
    world.client.deregister();
    assert_eq!(world.until_event(1), Event::Deregistered);
    assert_eq!(world.events(), []);
}

#[test]
fn a_write_of_more_small_values_than_a_small_heap_has_room_for_is_refused() {
    let mut world = World::registered();
    let light = Path::Instance(3311, 0);
    for (count, refused) in [(32, false), (33, true)] {
        // Each of them takes 4 bytes, and most are of resources that the object does not have.
        let values: Vec<_> = (5850 - count + 1..=5850)
            .map(|id| Node::new(Path::Resource(3311, 0, id), Value::Boolean(true)))
            .collect();
        world.send(&Request::write(light, values));
        let mut result = None;
        world.until(1, |world| {
            result = world.result();
            result.is_some()
        });
        let too_large = matches!(
            result.unwrap(),
            Err(RequestError::Refused { code, .. })
                if code == StatusCode::REQUEST_ENTITY_TOO_LARGE
        );
        assert_eq!(too_large, refused, "{count} values");
    }
    assert!(world.client.is_registered());
}

#[test]
#[should_panic(expected = "no method of an object")]
fn an_object_that_calls_a_method_of_its_client_panics() {
    let mut world = World::registered();
    let client = Rc::clone(&world.client);
    let call = move || {
        client.is_registered();
    };
    world
        .client
        .with_objects(|(_, light, _)| light.on_write = Some(Box::new(call)));
    let on = Node::new(ON, Value::Boolean(true));
    world.ask(&Request::write(ON, vec![on]));
}

#[test]
#[cfg(feature = "proto-ipv6")]
fn it_registers_over_ipv6_and_again_with_a_new_address() {
    let address = |last| Ipv6Address::new(0xfd00, 0, 0, 0, 0, 0, 0, last);
    let config = |last| {
        ConfigV6::Static(StaticConfigV6 {
            address: Ipv6Cidr::new(address(last), 64),
            gateway: None,
            dns_servers: Default::default(),
        })
    };
    let mut world = World::new();
    world.server_stack.set_config_v6(config(1));
    world.remote = (address(1), PORT).into();
    world.run_client();
    world.listen();
    world.client.register();
    // It has no address of that kind yet, only one for IPv4.
    world.pass(1);
    assert_eq!(world.registration(), None);

    for last in [2, 77] {
        world.device.set_config_v6(config(last));
        assert_eq!(world.until_event(10), Event::Registered);
        let registration = world.registration().unwrap();
        assert_eq!(registration.address.addr, IpAddress::Ipv6(address(last)));
    }
    let on = Node::new(ON, Value::Boolean(false));
    assert_eq!(world.ask(&Request::read(ON)), Content::Nodes(vec![on]));
}
