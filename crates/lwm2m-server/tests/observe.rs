//! Observations, and the values that clients send by themselves.

mod common;

use std::time::Duration;

use common::{
    Address, Device, START, TestServer, content, count, events, response, seconds, server_with,
};
use lwm2m_core::{
    blockwise::{Event as Received, Failure},
    coap::{CoapOption, MessageClass, MessageType, Packet, RequestType, ResponseType},
    data::{DataFormat, Node, Value},
    observe::{self, Action},
    path::Path,
};
use lwm2m_server::{
    Access, Answer, Config, Content, Event, ObservationEnd, ObservationId, Observe, Refusal,
    Registration, RegistrationId, RequestError, Server, Unreadable,
};

const OBJECTS: &str = "</1/0>,</3/0>,</5/0>";
const V1_1: &str = "ep=dev&lt=600&lwm2m=1.1";
const BATTERY: Path = Path::Resource(3, 0, 9);

/// A server with a device that is registered at address 1.
fn registered(config: Config) -> (TestServer, Device, RegistrationId) {
    let mut server = server_with(config);
    let mut device = Device::new(1);
    let id = device.register(&mut server, V1_1, OBJECTS);
    events(&mut server);
    (server, device, id)
}

/// The same, with the battery level observed, which was 80. Also gives the request.
fn observed() -> (TestServer, Device, RegistrationId, ObservationId, Packet) {
    let (mut server, mut device, id) = registered(Config::default());
    let observation = server.observe(&id, &BATTERY.into(), START).unwrap();
    let request = device.asked(&mut server, START);
    device.respond(&mut server, &request, level(1, "80"), START);
    let [Event::Observed { id: of, result }] = &events(&mut server)[..] else {
        panic!("it is not observed");
    };
    assert_eq!((*of, value(result)), (observation, Ok(80)));
    (server, device, id, observation, request)
}

/// A battery level as text, with a sequence number.
fn level(sequence: u32, text: &str) -> Packet {
    let mut packet = content(0, text);
    observe::set_sequence(&mut packet, sequence);
    packet
}

fn value(result: &Result<Answer, RequestError>) -> Result<i64, RequestError> {
    let answer = result.as_ref().map_err(Clone::clone)?;
    match &answer.content {
        Content::Nodes(nodes) => match &nodes[..] {
            [
                Node {
                    path: BATTERY,
                    value: Value::Integer(level),
                    ..
                },
            ] => Ok(*level),
            other => panic!("{other:?}"),
        },
        other => panic!("{other:?}"),
    }
}

/// Has the device send one more response to a request.
fn notify(
    server: &mut TestServer,
    device: &mut Device,
    request: &Packet,
    mut packet: Packet,
    now: Duration,
) -> Vec<Received> {
    packet.set_token(request.get_token().to_vec());
    packet.header.set_type(MessageType::Confirmable);
    device.transfers.send(packet).unwrap();
    device.exchange(server, now)
}

/// The levels that came, which nothing else did.
fn levels(server: &mut TestServer, of: ObservationId) -> Vec<Result<i64, RequestError>> {
    let level = |event| match event {
        Event::Notified { id, result } if id == of => value(&result),
        other => panic!("{other:?}"),
    };
    events(server).into_iter().map(level).collect()
}

/// Whether the device was told that a notification is not wanted.
fn is_rejected(received: &[Received]) -> bool {
    matches!(received, [Received::Rejected(_)])
}

fn refused(code: ResponseType) -> MessageClass {
    MessageClass::Response(code)
}

#[test]
fn a_device_is_observed_until_the_application_stops() {
    let (mut server, mut device, id, observation, request) = observed();
    assert_eq!(request.header.code, MessageClass::Request(RequestType::Get));
    assert_eq!(observe::action(&request), Some(Action::Register));
    assert_eq!(request.get_option(CoapOption::UriPath).unwrap().len(), 3);

    for (sequence, text) in [(3, "79"), (2, "81"), (4, "78")] {
        let received = notify(
            &mut server,
            &mut device,
            &request,
            level(sequence, text),
            START,
        );
        assert!(matches!(received[..], [Received::Acknowledged(_)]));
    }
    assert_eq!(levels(&mut server, observation), [Ok(79), Ok(78)]);

    server.stop_observing(observation);
    let cancel = device.asked(&mut server, START);
    assert_eq!(observe::action(&cancel), Some(Action::Deregister));
    assert_eq!(cancel.get_token(), request.get_token());
    device.respond(&mut server, &cancel, content(0, "78"), START);
    let received = notify(&mut server, &mut device, &request, level(5, "77"), START);
    assert!(is_rejected(&received));
    assert_eq!(events(&mut server), []);
    // Nothing of it is left but the registration.
    let expires_at = server.by_id(&id).unwrap().expires_at;
    assert_eq!(server.poll_timeout(), expires_at);
}

#[test]
fn values_have_the_times_the_device_gives() {
    let (mut server, mut device, id) = registered(Config::default());
    let what = Observe::new(BATTERY).with_format(DataFormat::SenmlJson);
    let observation = server.observe(&id, &what, START).unwrap();
    let request = device.asked(&mut server, START);
    let accept = request.get_first_option(CoapOption::Accept).unwrap();
    assert_eq!(accept, &vec![110]);
    let packs = [
        r#"[{"n":"/3/0/9","v":80}]"#,
        r#"[{"bn":"/3/0/9","v":79,"t":-5},{"v":78,"t":-65}]"#,
    ];
    let [first, stored] = [1, 2].map(|sequence| {
        let mut packet = content(110, packs[sequence as usize - 1]);
        observe::set_sequence(&mut packet, sequence);
        packet
    });
    device.respond(&mut server, &request, first, START);
    notify(&mut server, &mut device, &request, stored, START);
    let nodes: Vec<_> = events(&mut server)
        .into_iter()
        .map(|event| match event {
            Event::Observed { id, result } | Event::Notified { id, result } => {
                assert_eq!(id, observation);
                result.unwrap().content
            }
            other => panic!("{other:?}"),
        })
        .collect();
    let level = |level| Node::new(BATTERY, Value::Integer(level));
    let expected = [
        vec![level(80)],
        vec![level(79).with_time(-5.0), level(78).with_time(-65.0)],
    ];
    assert_eq!(nodes, expected.map(Content::Nodes));
}

#[test]
fn a_device_that_does_not_observe_answers_once() {
    let (mut server, mut device, id) = registered(Config::default());
    let observation = server.observe(&id, &BATTERY.into(), START).unwrap();
    let request = device.asked(&mut server, START);
    device.respond(&mut server, &request, content(0, "80"), START);
    let [
        Event::Observed { result, .. },
        Event::ObservationEnded { id: ended, reason },
    ] = &events(&mut server)[..]
    else {
        panic!("it goes on");
    };
    assert_eq!(value(result), Ok(80));
    assert_eq!((*ended, reason), (observation, &ObservationEnd::Stopped));

    // Then it can be asked for again. An error is no first value.
    let observation = server.observe(&id, &BATTERY.into(), START).unwrap();
    let request = device.asked(&mut server, START);
    let missing = response(ResponseType::NotFound);
    device.respond(&mut server, &request, missing, START);
    let error = RequestError::Refused {
        code: refused(ResponseType::NotFound),
        diagnostic: String::new(),
    };
    let failed = Event::Observed {
        id: observation,
        result: Err(error),
    };
    assert_eq!(events(&mut server), [failed]);
    server.observe(&id, &BATTERY.into(), START).unwrap();
}

#[test]
fn the_device_can_end_an_observation() {
    let mut gone = response(ResponseType::NotFound);
    gone.payload = b"no battery".to_vec();
    let refusal = ObservationEnd::Refused {
        code: refused(ResponseType::NotFound),
        diagnostic: "no battery".into(),
    };
    for (last, values, reason) in [
        (gone, vec![], refusal),
        (content(0, "9"), vec![Ok(9)], ObservationEnd::Stopped),
    ] {
        let (mut server, mut device, _, observation, request) = observed();
        notify(&mut server, &mut device, &request, last, START);
        let mut happened = events(&mut server);
        let end = Event::ObservationEnded {
            id: observation,
            reason,
        };
        assert_eq!(happened.pop(), Some(end));
        let notified = happened.iter().map(|event| match event {
            Event::Notified { result, .. } => value(result),
            other => panic!("{other:?}"),
        });
        assert_eq!(notified.collect::<Vec<_>>(), values);
        let received = notify(&mut server, &mut device, &request, level(9, "1"), START);
        assert!(is_rejected(&received));
        server.stop_observing(observation);
        assert!(device.exchange(&mut server, START).is_empty());
    }
}

#[test]
fn an_observation_ends_with_the_registration() {
    type End = fn(&mut TestServer, &mut Device, &RegistrationId);
    let ends: [End; 4] = [
        |server, device, id| {
            let uri = format!("/rd/{id}");
            device.ask(server, RequestType::Delete, &uri, "", START);
        },
        |server, _, id| {
            let end = server.by_id(id).unwrap().expires_at.unwrap();
            server.handle_timeout(end);
        },
        |server, _, id| {
            server.remove(id, START);
        },
        |server, device, _| {
            device.register(server, V1_1, OBJECTS);
        },
    ];
    for end in ends {
        let (mut server, mut device, id, observation, request) = observed();
        // This one has no answer yet.
        let asked = server.observe(&id, &Path::Object(3).into(), START).unwrap();
        end(&mut server, &mut device, &id);
        let happened = events(&mut server);
        let failed = Event::Observed {
            id: asked,
            result: Err(RequestError::NotRegistered),
        };
        let ended = Event::ObservationEnded {
            id: observation,
            reason: ObservationEnd::NotRegistered,
        };
        assert_eq!(happened[..2], [failed, ended]);
        let received = notify(&mut server, &mut device, &request, level(9, "1"), START);
        assert!(is_rejected(&received), "{received:?}");
        assert_eq!(events(&mut server), []);
    }
}

#[test]
fn an_observation_goes_on_when_the_address_changes() {
    let (mut server, _, id, observation, request) = observed();
    let mut moved = Device::new(2);
    // The Update is on its way, or lost. The notification gets no answer, so it is sent again.
    let received = notify(&mut server, &mut moved, &request, level(2, "79"), START);
    assert!(received.is_empty());
    assert_eq!(events(&mut server), []);
    // Now the message ID of the next is another, as the device waits for that one.
    let mut moved = Device::new(2);
    moved.ask(
        &mut server,
        RequestType::Post,
        &format!("/rd/{id}"),
        "",
        START,
    );
    assert_eq!(events(&mut server), [Event::Updated(id)]);
    notify(&mut server, &mut moved, &request, level(2, "79"), START);
    assert_eq!(levels(&mut server, observation), [Ok(79)]);

    server.stop_observing(observation);
    let cancel = moved.asked(&mut server, START);
    assert_eq!(observe::action(&cancel), Some(Action::Deregister));
}

#[test]
fn a_first_answer_that_is_late_is_given_up() {
    let (mut server, mut device, id) = registered(Config::default());
    let what = Observe::new(BATTERY).with_timeout(seconds(10));
    let observation = server.observe(&id, &what, START).unwrap();
    let request = device.asked(&mut server, START);
    let end = START + seconds(10);
    server.handle_timeout(end);
    let failed = Event::Observed {
        id: observation,
        result: Err(RequestError::TimedOut),
    };
    assert_eq!(events(&mut server), [failed]);
    let received = notify(&mut server, &mut device, &request, level(1, "80"), end);
    assert!(is_rejected(&received));
}

#[test]
fn an_observation_that_is_given_up_early_is_cancelled_at_the_device() {
    let (mut server, mut device, id) = registered(Config::default());
    // Of these only the first is sent.
    let [first, second] =
        [BATTERY, Path::Object(3)].map(|path| server.observe(&id, &path.into(), START).unwrap());
    let request = device.asked(&mut server, START);
    server.stop_observing(second);
    server.stop_observing(first);
    let cancel = device.asked(&mut server, START);
    assert_eq!(observe::action(&cancel), Some(Action::Deregister));
    assert_eq!(cancel.get_token(), request.get_token());
    device.respond(&mut server, &cancel, content(0, "80"), START);
    assert_eq!(events(&mut server), []);
}

#[test]
fn what_cannot_be_read_does_not_end_an_observation() {
    let (mut server, mut device, id, observation, request) = observed();
    notify(&mut server, &mut device, &request, level(2, "full"), START);
    let [Event::Notified { result, .. }] = &events(&mut server)[..] else {
        panic!("it is not notified");
    };
    assert!(matches!(result, Err(RequestError::Unreadable { .. })));
    notify(&mut server, &mut device, &request, level(3, "79"), START);
    assert_eq!(levels(&mut server, observation), [Ok(79)]);

    // But when the first cannot be, the device has to stop.
    let what = Observe::new(Path::Object(3));
    server.observe(&id, &what, START).unwrap();
    let request = device.asked(&mut server, START);
    let mut unknown = content(65000, "{}");
    observe::set_sequence(&mut unknown, 1);
    device.transfers.respond(&request, unknown).unwrap();
    let cancel = device.asked(&mut server, START);
    assert_eq!(observe::action(&cancel), Some(Action::Deregister));
    let [Event::Observed { result, .. }] = &events(&mut server)[..] else {
        panic!("it is not answered");
    };
    let format = Unreadable::Format(Some(65000));
    assert!(matches!(result, Err(RequestError::Unreadable { reason, .. }) if *reason == format));
    server.observe(&id, &what, START).unwrap();
}

#[test]
fn large_values_come_whole_or_are_said_to_be_lost() {
    let (mut server, mut device, id) = registered(Config::default());
    let package = Path::Resource(5, 0, 0);
    let observation = server.observe(&id, &package.into(), START).unwrap();
    let request = device.asked(&mut server, START);
    let large = |sequence: u32| {
        let mut packet = content(42, vec![sequence as u8; 3000]);
        observe::set_sequence(&mut packet, sequence);
        packet
    };
    device.respond(&mut server, &request, large(1), START);

    let [Event::Observed { result, .. }] = &events(&mut server)[..] else {
        panic!("it is not observed");
    };
    let whole = |byte| Content::Nodes(vec![Node::new(package, Value::Opaque(vec![byte; 3000]))]);
    assert_eq!(result.as_ref().unwrap().content, whole(1));

    for (sequence, lost) in [(2, false), (3, true), (4, false)] {
        // A notification has only the first block (RFC 7959, section 2.6).
        let mut first = large(sequence);
        first.payload.truncate(1024);
        first.add_option(CoapOption::Block2, vec![0b1110]);
        let received = notify(&mut server, &mut device, &request, first, START);
        let [Received::Acknowledged(_), Received::Request(rest)] = &received[..] else {
            panic!("{received:?}");
        };
        assert_ne!(rest.get_token(), request.get_token());
        assert_eq!(observe::action(rest), None);
        let answer = if lost {
            response(ResponseType::NotFound)
        } else {
            content(42, vec![sequence as u8; 3000])
        };
        device.respond(&mut server, rest, answer, START);
        let [Event::Notified { id, result }] = &events(&mut server)[..] else {
            panic!("it is not notified");
        };
        assert_eq!(*id, observation);
        match result {
            Ok(answer) => assert_eq!(answer.content, whole(sequence as u8)),
            Err(error) => {
                assert!(lost);
                assert_eq!(*error, RequestError::Transfer(Failure::Changed));
            }
        }
    }
}

#[test]
fn a_device_has_a_limited_number_of_observations_and_one_of_each_thing() {
    let mut config = Config::default();
    config.max_observations = 2;
    config.max_all_observations = 3;
    let (mut server, _, id) = registered(config);
    let other = Device::new(2).register(&mut server, "ep=other&lt=600&lwm2m=1.1", OBJECTS);
    let mut observe = |id, what: Observe| server.observe(id, &what, START);
    let first = observe(&id, BATTERY.into()).unwrap();
    let same = observe(&id, Observe::new(BATTERY).with_timeout(seconds(1)));
    assert_eq!(same, Err(RequestError::AlreadyObserved(first)));
    let format = Observe::new(BATTERY).with_format(DataFormat::Tlv);
    observe(&id, format).unwrap();
    let device = Path::Instance(3, 0);
    let result = observe(&id, device.into());
    assert_eq!(result, Err(RequestError::TooManyObservations));
    observe(&other, BATTERY.into()).unwrap();
    let result = observe(&other, device.into());
    assert_eq!(result, Err(RequestError::TooManyObservations));
    server.stop_observing(first);
    server.observe(&other, &device.into(), START).unwrap();
    let root = server.observe(&id, &Path::Root.into(), START);
    assert!(root.is_err());
}

#[test]
fn an_observation_stays_when_another_gets_the_address_but_sends_nothing_there() {
    let (mut server, mut device, id, observation, request) = observed();
    let mut other = Device::new(1);
    // Not the message IDs the server remembers.
    other.transfers = lwm2m_core::blockwise::Transfers::new(Default::default(), 0x7000_0000);
    other.register(&mut server, "ep=other&lt=600&lwm2m=1.1", OBJECTS);
    events(&mut server);
    // The token says which device it is.
    notify(&mut server, &mut device, &request, level(2, "79"), START);
    assert_eq!(levels(&mut server, observation), [Ok(79)]);
    let result = server.observe(&id, &Path::Object(3).into(), START);
    assert_eq!(result, Err(RequestError::AddressTaken));
    server.stop_observing(observation);
    assert_eq!(server.poll_transmit(START), None);
}

#[test]
fn nothing_of_an_observation_is_sent_to_another_that_gets_the_address() {
    for stopped in [false, true] {
        let (mut server, mut device, _, observation, request) = observed();
        if stopped {
            server.stop_observing(observation);
            device.asked(&mut server, START);
        } else {
            let mut first = content(0, vec![b'1'; 1024]);
            observe::set_sequence(&mut first, 2);
            first.add_option(CoapOption::Block2, vec![0b1110]);
            notify(&mut server, &mut device, &request, first, START);
        }
        // The request to stop, or for the rest, is sent until there is an answer.
        let repeated = server.poll_timeout().unwrap();
        server.handle_timeout(repeated);
        assert!(server.poll_transmit(repeated).is_some());

        let mut other = Device::new(1);
        other.transfers = lwm2m_core::blockwise::Transfers::new(Default::default(), 0x7000_0000);
        other.register(&mut server, "ep=other&lt=0&lwm2m=1.1", OBJECTS);
        let events = events(&mut server);
        if stopped {
            assert!(matches!(events[..], [Event::Registered { .. }]));
        } else {
            let [Event::Notified { result, .. }, Event::Registered { .. }] = &events[..] else {
                panic!("{events:?}");
            };
            assert_eq!(*result, Err(RequestError::AddressTaken));
        }
        while let Some(at) = server.poll_timeout() {
            server.handle_timeout(at);
            assert_eq!(server.poll_transmit(at), None);
        }
    }
}

const PACKAGE: Path = Path::Resource(5, 0, 0);

/// A device with a small value observed that can be large. Also gives the request.
fn package_observed() -> (TestServer, Device, RegistrationId, ObservationId, Packet) {
    let (mut server, mut device, id) = registered(Config::default());
    let observation = server.observe(&id, &PACKAGE.into(), START).unwrap();
    let request = device.asked(&mut server, START);
    let mut first = content(42, vec![0; 10]);
    observe::set_sequence(&mut first, 1);
    device.respond(&mut server, &request, first, START);
    events(&mut server);
    (server, device, id, observation, request)
}

/// The first of more blocks.
fn first_block(mut packet: Packet) -> Packet {
    packet.payload = vec![7; 1024];
    packet.add_option(CoapOption::Block2, vec![0b1110]);
    packet
}

#[test]
fn a_last_notification_that_is_large_ends_the_observation() {
    let mut error = response(ResponseType::NotFound);
    error.payload = vec![b'7'; 1500];
    let value = content(42, vec![7; 1500]);
    let changed = RequestError::Transfer(Failure::Changed);
    let invalid = RequestError::Transfer(Failure::Invalid);
    for (last, rest, expected) in [
        (&value, value.clone(), Ok(())),
        (&value, response(ResponseType::NotFound), Err(changed)),
        (&error, response(ResponseType::NotFound), Ok(())),
        // It starts again with the first block.
        (&error, error.clone(), Err(invalid)),
    ] {
        let (mut server, mut device, id, observation, request) = package_observed();
        let first = first_block(last.clone());
        let received = notify(&mut server, &mut device, &request, first, START);
        let Some(Received::Request(get)) = received.last() else {
            panic!("{received:?}");
        };
        assert_eq!(events(&mut server), []);
        device.respond(&mut server, get, rest, START);
        let mut events = events(&mut server);
        let Some(Event::ObservationEnded { id: ended, reason }) = events.pop() else {
            panic!("it has not ended");
        };
        assert_eq!(ended, observation);
        match (&events[..], reason) {
            ([], ObservationEnd::Refused { code, .. }) => {
                assert_eq!(code, refused(ResponseType::NotFound));
                assert_eq!(last.header.code, code);
            }
            ([Event::Notified { result, .. }], ObservationEnd::Stopped) => {
                assert_eq!(result.as_ref().map(|_| &()), expected.as_ref());
            }
            other => panic!("{other:?}"),
        }
        server.observe(&id, &PACKAGE.into(), START).unwrap();
    }
}

#[test]
fn a_last_notification_whose_first_block_is_no_use_ends_the_observation() {
    let mut too_large = first_block(content(42, ""));
    // 70,000 bytes.
    too_large.add_option(CoapOption::Size2, vec![1, 0x11, 0x70]);
    let mut invalid = first_block(response(ResponseType::NotFound));
    invalid.payload.truncate(100);
    for (last, failure) in [(too_large, Failure::TooLarge), (invalid, Failure::Invalid)] {
        let (mut server, _, id, _, request) = package_observed();
        // As it is, with the options that say how large it is.
        let mut last = last;
        last.set_token(request.get_token().to_vec());
        last.header.set_type(MessageType::NonConfirmable);
        last.header.message_id = 0x3333;
        server.receive(1, &last.to_bytes().unwrap(), START);
        let events = events(&mut server);
        let [
            Event::Notified { result, .. },
            Event::ObservationEnded { reason, .. },
        ] = &events[..]
        else {
            panic!("{events:?}");
        };
        assert_eq!(*result, Err(RequestError::Transfer(failure)));
        assert_eq!(*reason, ObservationEnd::Stopped);
        server.observe(&id, &PACKAGE.into(), START).unwrap();
    }
}

#[test]
fn the_rest_of_an_only_answer_is_not_asked_for_once_the_application_stops() {
    let (mut server, mut device, id) = registered(Config::default());
    let observation = server.observe(&id, &PACKAGE.into(), START).unwrap();
    let request = device.asked(&mut server, START);
    // It has no Observe option, so the device does not observe.
    let mut answer = first_block(content(42, ""));
    answer.header.set_type(MessageType::Acknowledgement);
    answer.header.message_id = request.header.message_id;
    answer.set_token(request.get_token().to_vec());
    server.receive(1, &answer.to_bytes().unwrap(), START);
    let (_, next) = server.poll_transmit(START).unwrap();
    let next = Packet::from_bytes(&next).unwrap();
    assert_eq!(next.get_first_option(CoapOption::Block2).unwrap(), &[0x16]);

    // The device does not answer that, so it would be sent again.
    server.stop_observing(observation);
    while let Some(at) = server
        .poll_timeout()
        .filter(|at| *at < START + seconds(300))
    {
        server.handle_timeout(at);
        assert_eq!(server.poll_transmit(at), None);
    }
}

#[test]
fn a_last_notification_is_lost_when_another_gets_the_address() {
    let (mut server, mut device, _, _, request) = package_observed();
    let last = first_block(content(42, ""));
    notify(&mut server, &mut device, &request, last, START);
    let mut other = Device::new(1);
    other.transfers = lwm2m_core::blockwise::Transfers::new(Default::default(), 0x7000_0000);
    other.register(&mut server, "ep=other&lt=0&lwm2m=1.1", OBJECTS);
    let events = events(&mut server);
    let [
        Event::Notified { result, .. },
        Event::ObservationEnded { reason, .. },
        Event::Registered { .. },
    ] = &events[..]
    else {
        panic!("{events:?}");
    };
    assert_eq!(*result, Err(RequestError::AddressTaken));
    assert_eq!(*reason, ObservationEnd::Stopped);
    while let Some(at) = server.poll_timeout() {
        server.handle_timeout(at);
        assert_eq!(server.poll_transmit(at), None);
    }
}

#[test]
fn the_rest_of_a_late_notification_is_not_asked_of_another_at_the_address() {
    let (mut server, _, id, observation, request) = package_observed();
    let mut other = Device::new(1);
    other.transfers = lwm2m_core::blockwise::Transfers::new(Default::default(), 0x7000_0000);
    other.register(&mut server, "ep=other&lt=600&lwm2m=1.1", OBJECTS);
    events(&mut server);
    let mut late = first_block(content(42, ""));
    observe::set_sequence(&mut late, 2);
    late.set_token(request.get_token().to_vec());
    late.header.set_type(MessageType::NonConfirmable);
    late.header.message_id = 0x3333;
    server.receive(1, &late.to_bytes().unwrap(), START);
    assert_eq!(server.poll_transmit(START), None);
    let [Event::Notified { id: of, result }] = &events(&mut server)[..] else {
        panic!("it is not lost");
    };
    assert_eq!(*of, observation);
    assert_eq!(*result, Err(RequestError::AddressTaken));

    // The observation goes on.
    let mut small = content(42, vec![3; 3]);
    observe::set_sequence(&mut small, 3);
    small.set_token(request.get_token().to_vec());
    small.header.set_type(MessageType::NonConfirmable);
    small.header.message_id = 0x3334;
    server.receive(1, &small.to_bytes().unwrap(), START);
    let events = events(&mut server);
    assert!(matches!(
        events[..],
        [Event::Notified { result: Ok(_), .. }]
    ));
    assert!(server.by_id(&id).is_some());
}

#[test]
fn values_of_several_objects_are_observed_at_once() {
    const LIFETIME: Path = Path::Resource(1, 0, 1);
    let (mut server, mut device, id) = registered(Config::default());
    let what = Observe::composite([BATTERY, LIFETIME]).with_format(DataFormat::SenmlJson);
    let observation = server.observe(&id, &what, START).unwrap();
    let request = device.asked(&mut server, START);
    let fetch = MessageClass::Request(RequestType::Fetch);
    assert_eq!(request.header.code, fetch);
    assert_eq!(observe::action(&request), Some(Action::Register));
    assert_eq!(request.payload, br#"[{"n":"/3/0/9"},{"n":"/1/0/1"}]"#);

    let values = |sequence, level: i64| {
        let senml = format!(r#"[{{"n":"/3/0/9","v":{level}}},{{"n":"/1/0/1","v":600}}]"#);
        let mut packet = content(110, senml);
        observe::set_sequence(&mut packet, sequence);
        let nodes = [(BATTERY, level), (LIFETIME, 600)];
        (
            packet,
            Content::Nodes(Vec::from(
                nodes.map(|(path, value)| Node::new(path, Value::Integer(value))),
            )),
        )
    };
    let (first, expected) = values(1, 80);
    device.respond(&mut server, &request, first, START);
    match &events(&mut server)[..] {
        [
            Event::Observed {
                id,
                result: Ok(answer),
            },
        ] => {
            assert_eq!((*id, &answer.content), (observation, &expected));
        }
        other => panic!("{other:?}"),
    }
    let (next, expected) = values(2, 79);
    notify(&mut server, &mut device, &request, next, START);
    match &events(&mut server)[..] {
        [
            Event::Notified {
                id,
                result: Ok(answer),
            },
        ] => {
            assert_eq!((*id, &answer.content), (observation, &expected));
        }
        other => panic!("{other:?}"),
    }

    let again = server.observe(&id, &what, START);
    assert_eq!(again, Err(RequestError::AlreadyObserved(observation)));
    // One of the same paths alone is another.
    server.observe(&id, &BATTERY.into(), START).unwrap();
    let alone = device.asked(&mut server, START);
    device.respond(&mut server, &alone, level(1, "79"), START);

    // It is told to stop with the same paths (LwM2M Transport 1.1, table 6.4.5.-1).
    server.stop_observing(observation);
    let cancel = device.asked(&mut server, START);
    assert_eq!(cancel.header.code, fetch);
    assert_eq!(observe::action(&cancel), Some(Action::Deregister));
    assert_eq!(cancel.get_token(), request.get_token());
    assert_eq!(cancel.payload, request.payload);
}

#[test]
fn a_device_that_always_sends_the_option_is_not_told_to_stop_for_ever() {
    for (kind, count) in [
        (MessageType::Acknowledgement, 1),
        (MessageType::NonConfirmable, 4),
    ] {
        let (mut server, _, _, observation, _) = observed();
        server.stop_observing(observation);
        let mut asked = 0;
        while let Some((to, datagram)) = server.poll_transmit(START) {
            asked += 1;
            assert!(asked <= count);
            let cancel = Packet::from_bytes(&datagram).unwrap();
            let mut answer = level(9, "1");
            answer.set_token(cancel.get_token().to_vec());
            answer.header.set_type(kind);
            answer.header.message_id = match kind {
                MessageType::Acknowledgement => cancel.header.message_id,
                _ => 0x3333 + asked,
            };
            server.receive(to, &answer.to_bytes().unwrap(), START);
        }
        assert_eq!(asked, count);
    }
}

/// Sends values, and gives the code of the answer.
fn send(server: &mut TestServer, device: &mut Device, format: u16, payload: &[u8]) -> String {
    let mut packet = Packet::new();
    packet.header.code = MessageClass::Request(RequestType::Post);
    packet.add_option(CoapOption::UriPath, b"dp".to_vec());
    packet.add_option(CoapOption::ContentFormat, format.to_be_bytes().to_vec());
    packet.payload = payload.to_vec();
    ask(server, device, packet)
}

fn ask(server: &mut TestServer, device: &mut Device, mut packet: Packet) -> String {
    use std::sync::atomic::{AtomicU16, Ordering};
    static NEXT: AtomicU16 = AtomicU16::new(0x4000);
    let token = NEXT.fetch_add(1, Ordering::Relaxed);
    packet.set_token(token.to_be_bytes().to_vec());
    device.transfers.send(packet).unwrap();
    match &device.exchange(server, START)[..] {
        [Received::Response(response)] => response.header.get_code(),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_client_sends_values_of_what_it_registered() {
    let (mut server, mut device, id) = registered(Config::default());
    let nodes = [
        Node::new(BATTERY, Value::Integer(80)).with_time(-60.0),
        Node::new(Path::ResourceInstance(3, 0, 7, 1), Value::Integer(3800)),
        Node::new(Path::Resource(1, 0, 1), Value::Integer(600)),
    ];
    for format in [DataFormat::SenmlJson, DataFormat::SenmlCbor] {
        let payload = format.encode(Path::Root, None, &nodes).unwrap();
        let number = format.content_format();
        assert_eq!(send(&mut server, &mut device, number, &payload), "2.04");
        let sent = Event::Sent {
            id,
            nodes: nodes.to_vec(),
        };
        assert_eq!(events(&mut server), [sent]);
    }

    // Larger than one message, with one value at many times.
    let many: Vec<_> = (0..200)
        .map(|index| format!(r#"{{"n":"/3/0/9","v":{index},"t":-{index}}}"#))
        .collect();
    let payload = format!("[{}]", many.join(","));
    assert!(payload.len() > 4096);
    let answer = send(&mut server, &mut device, 110, payload.as_bytes());
    assert_eq!(answer, "2.04");
    let [Event::Sent { nodes, .. }] = &events(&mut server)[..] else {
        panic!("nothing was sent");
    };
    assert_eq!(nodes.len(), 200);
}

#[test]
fn a_send_with_too_many_values_is_refused() {
    let mut config = Config::default();
    config.max_values = 2;
    let (mut server, mut device, _) = registered(config);
    for (count, expected) in [(3, "4.13"), (2, "2.04")] {
        let payload = format!("[{}]", vec![r#"{"n":"/3/0/9","v":80}"#; count].join(","));
        let answer = send(&mut server, &mut device, 110, payload.as_bytes());
        assert_eq!(answer, expected);
    }
}

#[test]
fn a_send_that_is_wrong_is_refused() {
    let (mut server, mut device, _) = registered(Config::default());
    let battery = br#"[{"n":"/3/0/9","v":80}]"#;
    for (format, payload, expected) in [
        (110, &b"x"[..], "4.00"),
        // Not of the type of a battery level.
        (110, br#"[{"n":"/3/0/9","vs":"x"}]"#, "4.00"),
        // One of the two is not registered.
        (
            110,
            br#"[{"n":"/3/0/9","v":80},{"n":"/3303/0/5700","v":1}]"#,
            "4.04",
        ),
        (110, br#"[{"n":"/3/1/9","v":80}]"#, "4.04"),
        (0, b"80", "4.15"),
        (11542, b"", "4.15"),
        (11543, b"{}", "4.15"),
    ] {
        let answer = send(&mut server, &mut device, format, payload);
        assert_eq!(answer, expected, "{format} {}", payload.escape_ascii());
    }
    let mut no_format = Packet::new();
    no_format.header.code = MessageClass::Request(RequestType::Post);
    no_format.add_option(CoapOption::UriPath, b"dp".to_vec());
    no_format.payload = battery.to_vec();
    let mut get = no_format.clone();
    get.header.code = MessageClass::Request(RequestType::Get);
    assert_eq!(ask(&mut server, &mut device, no_format), "4.00");
    assert_eq!(ask(&mut server, &mut device, get), "4.05");
    let mut stranger = Device::new(9);
    assert_eq!(send(&mut server, &mut stranger, 110, battery), "4.04");
    assert_eq!(events(&mut server), []);
}

#[test]
fn a_send_has_the_alternate_path_of_the_client() {
    let mut server = server_with(Config::default());
    let mut device = Device::new(1);
    let objects = "</lwm2m>;rt=\"oma.lwm2m\",</lwm2m/3/0>";
    let id = device.register(&mut server, V1_1, objects);
    events(&mut server);
    let payload = br#"[{"n":"/lwm2m/3/0/9","v":80}]"#;
    assert_eq!(send(&mut server, &mut device, 110, payload), "2.04");
    let nodes = vec![Node::new(BATTERY, Value::Integer(80))];
    assert_eq!(events(&mut server), [Event::Sent { id, nodes }]);
}

/// Takes only what is not empty of battery.
struct Picky;

impl Access<Address> for Picky {
    fn register(
        &mut self,
        _: &Address,
        parameters: &lwm2m_core::registration::Register,
    ) -> Result<String, Refusal> {
        parameters.endpoint.clone().ok_or(Refusal::UnknownEndpoint)
    }

    fn owns(&mut self, _: &Address, _: &Registration<Address>) -> bool {
        true
    }

    fn takes(&mut self, registration: &Registration<Address>, nodes: &[Node]) -> bool {
        registration.endpoint == "dev" && nodes[0].value != Value::Integer(0)
    }
}

#[test]
fn the_application_can_refuse_a_send() {
    let mut server = Server::with_access(Config::default(), count, Picky);
    let mut exchange = |id: u8, uri: &[&str], query: &str, format: u8, payload: &str| {
        let mut packet = Packet::new();
        packet.header.set_type(MessageType::Confirmable);
        packet.header.code = MessageClass::Request(RequestType::Post);
        packet.header.message_id = id.into();
        for segment in uri {
            packet.add_option(CoapOption::UriPath, segment.as_bytes().to_vec());
        }
        for parameter in query.split('&').filter(|text| !text.is_empty()) {
            packet.add_option(CoapOption::UriQuery, parameter.into());
        }
        packet.add_option(CoapOption::ContentFormat, vec![format]);
        packet.payload = payload.into();
        server.receive(1, &packet.to_bytes().unwrap(), START);
        let (_, answer) = server.poll_transmit(START).unwrap();
        let answer = Packet::from_bytes(&answer).unwrap().header.get_code();
        let sent = std::iter::from_fn(|| server.poll_event())
            .filter(|event| matches!(event, Event::Sent { .. }))
            .count();
        (answer, sent)
    };
    assert_eq!(exchange(1, &["rd"], V1_1, 40, OBJECTS).0, "2.01");
    for (id, level, code, sent) in [(2, 0, "4.00", 0), (3, 1, "2.04", 1)] {
        let payload = format!(r#"[{{"n":"/3/0/9","v":{level}}}]"#);
        let result = exchange(id, &["dp"], "", 110, &payload);
        assert_eq!(result, (code.to_owned(), sent));
    }
}

#[test]
fn two_large_answers_of_a_device_that_keeps_one_are_not_mixed() {
    const PATHS: [Path; 2] = [Path::Resource(500, 0, 1), Path::Resource(600, 0, 1)];
    const LETTERS: [char; 2] = ['a', 'b'];
    let text = |index: usize| LETTERS[index].to_string().repeat(1500);
    let body = |index: usize| {
        let (path, text) = (PATHS[index], text(index));
        format!(r#"[{{"n":"{path}","vs":"{text}"}}]"#).into_bytes()
    };
    // A part of a body, with nothing to say of which.
    let block = |body: &[u8], num: u8| {
        let more = num == 0;
        let part = if more { &body[..1024] } else { &body[1024..] };
        let mut packet = content(110, part);
        packet.add_option(CoapOption::Block2, vec![num << 4 | u8::from(more) << 3 | 6]);
        packet
    };

    let (mut server, mut device, id) = registered(Config::default());
    let observations = PATHS.map(|path| {
        let what = Observe::composite([path]).with_format(DataFormat::SenmlJson);
        let observation = server.observe(&id, &what, START).unwrap();
        let request = device.asked(&mut server, START);
        let mut first = content(110, format!(r#"[{{"n":"{path}","vs":""}}]"#));
        observe::set_sequence(&mut first, 1);
        device.respond(&mut server, &request, first, START);
        (observation, request)
    });
    events(&mut server);

    // It begins both, so that it has only the second when it is asked for the rest.
    for (index, (_, request)) in observations.iter().enumerate() {
        let mut first = block(&body(index), 0);
        observe::set_sequence(&mut first, 2);
        first.set_token(request.get_token().to_vec());
        first.header.set_type(MessageType::Confirmable);
        first.header.message_id = 0x5550 + index as u16;
        server.receive(1, &first.to_bytes().unwrap(), START);
    }
    let mut kept = body(1);
    while let Some((_, datagram)) = server.poll_transmit(START) {
        let request = Packet::from_bytes(&datagram).unwrap();
        if request.header.code != MessageClass::Request(RequestType::Fetch) {
            continue;
        }
        let later = request.get_option(CoapOption::Block2).is_some();
        if !later {
            let asked =
                |path: &Path| request.payload == format!(r#"[{{"n":"{path}"}}]"#).as_bytes();
            kept = body(PATHS.iter().position(asked).unwrap());
        }
        let mut answer = block(&kept, u8::from(later));
        answer.set_token(request.get_token().to_vec());
        answer.header.set_type(MessageType::Acknowledgement);
        answer.header.message_id = request.header.message_id;
        server.receive(1, &answer.to_bytes().unwrap(), START);
    }
    assert_eq!(events(&mut server), []);
    server.handle_timeout(START + seconds(3));

    let events = events(&mut server);
    assert_eq!(events.len(), 2);
    for (index, event) in events.into_iter().enumerate() {
        let Event::Notified {
            id,
            result: Ok(answer),
        } = event
        else {
            panic!("{event:?}");
        };
        assert_eq!(id, observations[index].0);
        let expected = Node::new(PATHS[index], Value::String(text(index)));
        assert_eq!(answer.content, Content::Nodes(vec![expected]));
    }
}

#[test]
fn the_format_that_is_used_tells_whether_values_are_observed_already() {
    let (mut server, _, id) = registered(Config::default());
    let what = Observe::composite([BATTERY]);
    let first = server.observe(&id, &what, START).unwrap();
    // The one it is without.
    let explicit = what.clone().with_format(DataFormat::SenmlCbor);
    let again = server.observe(&id, &explicit, START);
    assert_eq!(again, Err(RequestError::AlreadyObserved(first)));
    let other = what.with_format(DataFormat::SenmlJson);
    server.observe(&id, &other, START).unwrap();
}
