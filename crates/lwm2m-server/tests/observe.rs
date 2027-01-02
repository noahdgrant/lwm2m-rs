//! Observations, and the values that clients send by themselves.

mod common;

use std::{cell::Cell, time::Duration};

use common::{
    Address, Device, START, TestServer, content, count, events, response, seconds, server_with,
};
use lwm2m_core::{
    blockwise::{Event as Received, Failure},
    coap::{CoapOption, MessageClass, MessageType, Packet, RequestType, ResponseType},
    data::{DataFormat, Node, Value},
    observe::{self, Action},
    path::Path,
    status::StatusCode,
};
use lwm2m_server::{
    Access, Answer, Config, Content, Event, ObservationEnd, ObservationId, Observe, Refusal,
    Registration, RegistrationId, Request, RequestError, Server, Unreadable,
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
    observed_with(Config::default())
}

fn observed_with(config: Config) -> (TestServer, Device, RegistrationId, ObservationId, Packet) {
    let (mut server, mut device, id) = registered(config);
    let observation = server.observe(&id, &BATTERY.into(), START).unwrap();
    let request = device.asked(&mut server, START);
    device.respond(&mut server, &request, level(1, "80"), START);
    let [Event::Observed { id: of, result, .. }] = &events(&mut server)[..] else {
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
        Event::Notified { id, result, .. } if id == of => value(&result),
        other => panic!("{other:?}"),
    };
    events(server).into_iter().map(level).collect()
}

/// Whether the device was told that a notification is not wanted.
fn is_rejected(received: &[Received]) -> bool {
    matches!(received, [Received::Rejected(_)])
}

/// LwM2M Core 1.1.1, appendix E.6.
#[test]
fn a_notification_says_which_protocols_the_device_has_for_a_package() {
    let protocols = |sequence, number: u16| {
        let text = format!(r#"[{{"n":"/5/0/8/0","v":{number}}}]"#);
        let mut packet = content(110, text);
        observe::set_sequence(&mut packet, sequence);
        packet
    };
    let (mut server, mut device, id) = registered(Config::default());
    let support = Path::Resource(5, 0, 8);
    server.observe(&id, &support.into(), START).unwrap();
    let request = device.asked(&mut server, START);
    device.respond(&mut server, &request, protocols(1, 0), START);
    let uri = Path::Resource(5, 0, 1);
    let value = Value::String("https://a/b".into());
    let write = Request::write(uri, [Node::new(uri, value)]);
    let refused = server.send(&id, &write, START);
    assert_eq!(refused, Err(RequestError::Protocol));
    notify(&mut server, &mut device, &request, protocols(2, 3), START);
    assert!(server.send(&id, &write, START).is_ok());
}

/// LwM2M Core 1.1.1, appendix E.6.
#[test]
fn a_device_can_send_which_protocols_it_has_for_a_package() {
    let (mut server, mut device, id) = registered(Config::default());
    let uri = Path::Resource(5, 0, 1);
    let write = |uri_of: &str| {
        let value = Value::String(uri_of.into());
        Request::write(uri, [Node::new(uri, value)])
    };
    // Another value of the object says nothing of it.
    let state = br#"[{"n":"/5/0/3","v":0}]"#;
    assert_eq!(send(&mut server, &mut device, 110, state), "2.04");
    let given = br#"[{"n":"/5/0/8/0","v":0}]"#;
    assert!(server.send(&id, &write("https://a/b"), START).is_ok());
    let asked = device.asked(&mut server, START);
    let changed = response(ResponseType::Changed);
    device.respond(&mut server, &asked, changed, START);
    assert_eq!(send(&mut server, &mut device, 110, given), "2.04");
    let refused = server.send(&id, &write("https://a/b"), START);
    assert_eq!(refused, Err(RequestError::Protocol));
    assert!(server.send(&id, &write("coap://a/b"), START).is_ok());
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
fn an_object_and_an_instance_are_observed_with_all_their_values() {
    let (mut server, mut device, id) = registered(Config::default());
    for (path, segments) in [(Path::Object(3), 1), (Path::Instance(3, 0), 2)] {
        let what = Observe::new(path).with_format(DataFormat::SenmlJson);
        let observation = server.observe(&id, &what, START).unwrap();
        let request = device.asked(&mut server, START);
        assert_eq!(observe::action(&request), Some(Action::Register));
        let uri = request.get_option(CoapOption::UriPath).unwrap();
        assert_eq!(uri.len(), segments);

        let values = |sequence, level| {
            let json = r#"[{"bn":"/3/0/","n":"0","vs":"Example"},{"n":"9","v":LEVEL}]"#;
            let mut packet = content(110, json.replace("LEVEL", level));
            observe::set_sequence(&mut packet, sequence);
            packet
        };
        let expected = |level: i64| {
            [
                Node::new(Path::Resource(3, 0, 0), "Example".into()),
                Node::new(BATTERY, level.into()),
            ]
        };
        device.respond(&mut server, &request, values(1, "80"), START);
        notify(&mut server, &mut device, &request, values(2, "79"), START);
        let events = events(&mut server);
        let nodes = events.iter().map(|event| {
            let (Event::Observed { id, result, .. } | Event::Notified { id, result, .. }) = event
            else {
                panic!("{event:?}");
            };
            assert_eq!(*id, observation);
            match &result.as_ref().unwrap().content {
                Content::Nodes(nodes) => &nodes[..],
                other => panic!("{other:?}"),
            }
        });
        assert_eq!(nodes.collect::<Vec<_>>(), [expected(80), expected(79)]);
    }
}

/// RFC 7641, section 4.4.
#[test]
fn the_numbers_of_notifications_may_come_round() {
    const LAST: u32 = 0xFF_FFFF;
    let (mut server, mut device, _, observation, request) = observed();
    let later = START + seconds(200);
    for (sequence, text) in [(LAST - 1, "79"), (0, "77"), (LAST, "78"), (1, "76")] {
        let packet = level(sequence, text);
        notify(&mut server, &mut device, &request, packet, later);
    }
    // The one that was late is left out.
    assert_eq!(levels(&mut server, observation), [Ok(79), Ok(77), Ok(76)]);
}

/// RFC 7641, section 3.3.1, and RFC 7252, section 5.10.5.
#[test]
fn max_age_says_until_when_a_notified_value_is_fresh() {
    let fresh_until = |server: &mut TestServer| match &events(server)[..] {
        [Event::Observed { result, .. } | Event::Notified { result, .. }] => {
            result.as_ref().unwrap().fresh_until
        }
        other => panic!("{other:?}"),
    };
    let (mut server, mut device, id) = registered(Config::default());
    server.observe(&id, &BATTERY.into(), START).unwrap();
    let request = device.asked(&mut server, START);
    let mut first = level(1, "80");
    first.add_option(CoapOption::MaxAge, vec![1, 0]);
    let now = START + seconds(3);
    device.respond(&mut server, &request, first, now);
    assert_eq!(fresh_until(&mut server), now + seconds(256));

    let longest = seconds(u32::MAX.into());
    for (sequence, max_age, expected) in [
        (2, None, seconds(60)),
        (3, Some(vec![7]), seconds(7)),
        (4, Some(vec![]), seconds(0)),
        (5, Some(vec![0xff; 4]), longest),
        // It is no Max-Age when it is too long, and is ignored (RFC 7252, section 5.4.3).
        (6, Some(vec![1; 5]), seconds(60)),
    ] {
        let now = START + seconds(10 * u64::from(sequence));
        let mut packet = level(sequence, "79");
        if let Some(max_age) = &max_age {
            packet.add_option(CoapOption::MaxAge, max_age.clone());
        }
        notify(&mut server, &mut device, &request, packet, now);
        assert_eq!(fresh_until(&mut server), now + expected, "{max_age:?}");
    }

    // So does the answer when the device registered again, and was asked once more.
    device.send(RequestType::Post, &format!("/rd?{V1_1}"), OBJECTS);
    let request = device.asked(&mut server, START + seconds(70));
    let mut again = level(1, "78");
    again.add_option(CoapOption::MaxAge, vec![9]);
    let now = START + seconds(71);
    device.respond(&mut server, &request, again, now);
    let mut events = events(&mut server);
    let Some(Event::Notified { result, .. }) = events.pop() else {
        panic!("{events:?}");
    };
    assert_eq!(result.unwrap().fresh_until, now + seconds(9));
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
            Event::Observed { id, result, .. } | Event::Notified { id, result, .. } => {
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
        Event::ObservationEnded {
            id: ended, reason, ..
        },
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
    let (not_made, error) = failed(&events(&mut server));
    assert_eq!(not_made, observation);
    assert!(matches!(error, RequestError::Refused { code, .. } if code == StatusCode::NOT_FOUND));
    server.observe(&id, &BATTERY.into(), START).unwrap();
}

/// The observation that is not made, and why, when that is all that happened.
fn failed(events: &[Event<Address>]) -> (ObservationId, RequestError) {
    match events {
        [
            Event::Observed {
                id,
                result: Err(error),
                ..
            },
        ] => (*id, error.clone()),
        other => panic!("{other:?}"),
    }
}

/// The observation that this ends, and why.
fn ended(event: &Event<Address>) -> (ObservationId, ObservationEnd) {
    match event {
        Event::ObservationEnded { id, reason, .. } => (*id, reason.clone()),
        other => panic!("{other:?}"),
    }
}

#[test]
fn the_device_can_end_an_observation() {
    let mut gone = response(ResponseType::NotFound);
    gone.payload = b"no battery".to_vec();
    for (last, values, expected) in [
        (gone, vec![], "the device ended it with 4.04: no battery"),
        (
            content(0, "9"),
            vec![Ok(9)],
            "the device does not notify any more",
        ),
    ] {
        let (mut server, mut device, _, observation, request) = observed();
        notify(&mut server, &mut device, &request, last, START);
        let mut happened = events(&mut server);
        let (id, reason) = ended(&happened.pop().unwrap());
        assert_eq!((id, &*reason.to_string()), (observation, expected));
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
    let mut without = Config::default();
    without.restart_observations = false;
    // When the device registers again, it only does so without that.
    let all = ends.map(|end| (end, without.clone()));
    let others = ends[..3].iter().map(|end| (*end, Config::default()));
    for (end, config) in all.into_iter().chain(others) {
        let (mut server, mut device, id, observation, request) = observed_with(config);
        // This one has no answer yet.
        let asked = server.observe(&id, &Path::Object(3).into(), START).unwrap();
        end(&mut server, &mut device, &id);
        let happened = events(&mut server);
        let error = RequestError::NotRegistered;
        assert_eq!(failed(&happened[..1]), (asked, error));
        let reason = ObservationEnd::NotRegistered;
        assert_eq!(ended(&happened[1]), (observation, reason));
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

/// RFC 7641, section 3.6.
#[test]
fn a_cancellation_has_the_options_of_the_request_that_observes() {
    let one = Observe::new(BATTERY).with_format(DataFormat::SenmlJson);
    let several = Observe::composite([BATTERY, Path::Object(5)]);
    for what in [one, several] {
        let (mut server, mut device, id) = registered(Config::default());
        let observation = server.observe(&id, &what, START).unwrap();
        let request = device.asked(&mut server, START);
        let mut value = content(110, r#"[{"n":"/3/0/9","v":80}]"#);
        observe::set_sequence(&mut value, 1);
        device.respond(&mut server, &request, value, START);

        server.stop_observing(observation);
        let mut cancel = device.asked(&mut server, START);
        assert_eq!(observe::action(&cancel), Some(Action::Deregister));
        assert_eq!(cancel.get_token(), request.get_token());
        assert_eq!(cancel.header.code, request.header.code);
        assert_eq!(cancel.payload, request.payload);
        assert!(cancel.get_option(CoapOption::Accept).is_some());
        observe::set_action(&mut cancel, Action::Register);
        assert!(cancel.options().eq(request.options()), "{cancel:?}");
    }
}

/// A Reset may be lost (RFC 7641, section 3.6).
#[test]
fn each_notification_of_what_is_not_observed_any_more_is_rejected() {
    let (mut server, mut device, _, observation, request) = observed();
    server.stop_observing(observation);
    let cancel = device.asked(&mut server, START);
    device.respond(&mut server, &cancel, content(0, "80"), START);
    for sequence in 2..6 {
        let packet = level(sequence, "79");
        let received = notify(&mut server, &mut device, &request, packet, START);
        assert!(is_rejected(&received), "{received:?}");
    }
    assert_eq!(events(&mut server), []);
}

#[test]
fn a_first_answer_that_is_late_is_given_up() {
    let (mut server, mut device, id) = registered(Config::default());
    let what = Observe::new(BATTERY).with_timeout(seconds(10));
    let observation = server.observe(&id, &what, START).unwrap();
    let request = device.asked(&mut server, START);
    let end = START + seconds(10);
    server.handle_timeout(end);
    let error = RequestError::TimedOut;
    assert_eq!(failed(&events(&mut server)), (observation, error));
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
    // Only once the device has the other (RFC 7252, section 4.7).
    assert_eq!(server.poll_transmit(START), None);
    device.transfers.acknowledge(&request);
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
        packet.add_option(CoapOption::ETag, vec![sequence as u8]);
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
            let mut answer = content(42, vec![sequence as u8; 3000]);
            answer.add_option(CoapOption::ETag, vec![sequence as u8]);
            answer
        };
        device.respond(&mut server, rest, answer, START);
        let [Event::Notified { id, result, .. }] = &events(&mut server)[..] else {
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

/// RFC 7641, section 3.1. The last notification may differ from the value, as attributes hold
/// notifications back.
#[test]
fn a_read_of_what_is_observed_goes_to_the_device() {
    let (mut server, mut device, id, observation, observes) = observed();
    let sent = server.send(&id, &Request::read(BATTERY), START).unwrap();
    let request = device.asked(&mut server, START);
    assert_eq!(request.header.code, MessageClass::Request(RequestType::Get));
    assert_eq!(observe::action(&request), None);
    let path = |request: &Packet| request.get_option(CoapOption::UriPath).cloned();
    assert_eq!(path(&request), path(&observes));
    device.respond(&mut server, &request, content(0, "79"), START);
    let [Event::Answered { id: of, result, .. }] = &events(&mut server)[..] else {
        panic!("it is not answered");
    };
    assert_eq!((*of, value(result)), (sent, Ok(79)));
    // The observation goes on.
    notify(&mut server, &mut device, &observes, level(2, "78"), START);
    assert_eq!(levels(&mut server, observation), [Ok(78)]);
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
fn nothing_new_of_an_observation_is_sent_to_another_that_gets_the_address() {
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
        assert_only_repeats(&mut server);
    }
}

/// Checks that the server only repeats one read, which does no harm at another device. Without that
/// the first request to that device would have to wait until the read does not count any more.
fn assert_only_repeats(server: &mut TestServer) {
    let mut sent = Vec::new();
    while let Some(at) = server.poll_timeout() {
        server.handle_timeout(at);
        sent.extend(server.poll_transmit(at));
    }
    assert!(sent.windows(2).all(|two| two[0] == two[1]));
    for (_, datagram) in &sent {
        let request = Packet::from_bytes(datagram).unwrap();
        assert_eq!(request.header.code, MessageClass::Request(RequestType::Get));
        assert_ne!(observe::action(&request), Some(Action::Register));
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
    let mut value = content(42, vec![7; 1500]);
    value.add_option(CoapOption::ETag, vec![1]);
    let changed = RequestError::Transfer(Failure::Changed);
    for (last, rest, expected) in [
        (&value, value.clone(), Ok(())),
        (
            &value,
            response(ResponseType::NotFound),
            Err(changed.clone()),
        ),
        (&error, response(ResponseType::NotFound), Ok(())),
        // It starts again with the first block.
        (&error, error.clone(), Err(changed)),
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
        let Some(Event::ObservationEnded {
            id: ended, reason, ..
        }) = events.pop()
        else {
            panic!("it has not ended");
        };
        assert_eq!(ended, observation);
        match (&events[..], reason) {
            ([], ObservationEnd::Refused { code, .. }) => {
                assert_eq!(code, StatusCode::NOT_FOUND);
                assert_eq!(last.header.get_code(), code.to_string());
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
    for last in [content(42, ""), response(ResponseType::NotFound)] {
        let (mut server, _, id, _, request) = package_observed();
        // It is shorter than it says.
        let mut last = first_block(last);
        last.payload.truncate(100);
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
        assert_eq!(*result, Err(RequestError::Transfer(Failure::Invalid)));
        assert_eq!(*reason, ObservationEnd::Stopped);
        server.observe(&id, &PACKAGE.into(), START).unwrap();
    }
}

#[test]
fn a_notification_that_is_not_understood_is_rejected_and_told() {
    let (mut server, mut device, id, observation, request) = observed();
    let mut critical = level(2, "79");
    critical.add_option(CoapOption::Unknown(65001), Vec::new());
    let received = notify(&mut server, &mut device, &request, critical, START);
    assert!(is_rejected(&received));
    let reason = Unreadable::Option(65001);
    let events = events(&mut server);
    let [
        Event::Notified { id: of, result, .. },
        Event::ObservationEnded { reason: why, .. },
    ] = &events[..]
    else {
        panic!("{events:?}");
    };
    assert_eq!(*of, observation);
    assert!(matches!(result, Err(RequestError::Unreadable { reason: it, .. }) if *it == reason));
    assert_eq!(*why, ObservationEnd::Stopped);
    // It can be observed again.
    server.observe(&id, &BATTERY.into(), START).unwrap();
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
    let block = Packet::from_bytes(&next).unwrap();
    assert_eq!(block.get_first_option(CoapOption::Block2).unwrap(), &[0x16]);

    // The device does not acknowledge that, so it is sent again until it is given up.
    server.stop_observing(observation);
    while let Some(at) = server
        .poll_timeout()
        .filter(|at| *at < START + seconds(300))
    {
        server.handle_timeout(at);
        assert!(
            server
                .poll_transmit(at)
                .is_none_or(|(_, sent)| sent == next)
        );
    }
    assert_eq!(events(&mut server), []);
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
    assert_only_repeats(&mut server);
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
    let [Event::Notified { id: of, result, .. }] = &events(&mut server)[..] else {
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
fn a_device_that_always_sends_the_option_is_not_told_to_stop_for_ever() {
    for kind in [MessageType::Acknowledgement, MessageType::NonConfirmable] {
        let (mut server, _, _, observation, _) = observed();
        server.stop_observing(observation);
        let mut asked = 0;
        while let Some((to, datagram)) = server.poll_transmit(START) {
            asked += 1;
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
        assert_eq!(asked, 1);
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
    std::thread_local!(static NEXT: Cell<u16> = const { Cell::new(0x4000) });
    let token = NEXT.replace(NEXT.get() + 1);
    packet.set_token(token.to_be_bytes().to_vec());
    device.transfers.send(packet).unwrap();
    match &device.exchange(server, START)[..] {
        [Received::Response(response)] => response.header.get_code(),
        other => panic!("{other:?}"),
    }
}

/// Who sent values, and which, when that is all that happened.
fn sent(events: &[Event<Address>]) -> (RegistrationId, Vec<Node>) {
    match events {
        [Event::Sent { id, nodes, .. }] => (*id, nodes.clone()),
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
        assert_eq!(sent(&events(&mut server)), (id, nodes.to_vec()));
    }

    // A resource that the server does not know is no error (LwM2M Core 1.1, section 6.4.6).
    let payload = br#"[{"n":"/3/0/99","vs":"x"},{"n":"/3/0/9","v":80}]"#;
    assert_eq!(send(&mut server, &mut device, 110, payload), "2.04");
    let nodes = [
        Node::new(Path::Resource(3, 0, 99), Value::String("x".into())),
        Node::new(BATTERY, Value::Integer(80)),
    ];
    assert_eq!(sent(&events(&mut server)), (id, nodes.to_vec()));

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

/// LwM2M Core 1.1, section 5.2.2, and LwM2M Transport 1.1, table 6.7.-4.
#[test]
fn a_send_loses_only_the_values_of_objects_with_versions_that_cannot_be_read() {
    let mut server = server_with(Config::default());
    let mut device = Device::new(1);
    let objects = "</9>;ver=x,</5>;ver=1,</3/0>,</9/0>,</5/0>,</26241/0>;ver=1.300";
    let id = device.register(&mut server, V1_1, objects);
    events(&mut server);
    let mut send = |payload: &str| {
        let answer = send(&mut server, &mut device, 110, payload.as_bytes());
        (answer, events(&mut server))
    };

    // The state of the firmware (5) is a number in the version that is known.
    let (answer, events) = send(
        r#"[{"n":"/9/0/1","v":1},{"n":"/3/0/9","v":80},{"n":"/5/0/3","vs":"x"},
            {"n":"/26241/0/1/0","vb":true}]"#,
    );
    assert_eq!(answer, "2.04");
    let battery = Node::new(BATTERY, Value::Integer(80));
    assert_eq!(sent(&events), (id, vec![battery]));

    // There is nothing to tell when that is all.
    let nothing = ("2.04".to_owned(), Vec::new());
    assert_eq!(send(r#"[{"n":"/9/0/1","v":1}]"#), nothing);

    // An instance that is not registered is still an error, of such an object too.
    let refused = ("4.04".to_owned(), Vec::new());
    for path in ["/9/1/1", "/3303/0/5700", "/3/1/9"] {
        let payload =
            format!(r#"[{{"n":"/3/0/9","v":80}},{{"n":"/9/0/1","v":1}},{{"n":"{path}","v":1}}]"#);
        assert_eq!(send(&payload), refused, "{path}");
    }
}

#[test]
fn a_send_without_values_is_told_to_the_application() {
    let (mut server, mut device, id) = registered(Config::default());
    assert_eq!(send(&mut server, &mut device, 110, b"[]"), "2.04");
    assert_eq!(sent(&events(&mut server)), (id, Vec::new()));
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
    assert_eq!(sent(&events(&mut server)), (id, nodes));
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
