//! What becomes of observations when a device registers again (LwM2M Core 1.1, section 6.4.1).

mod common;

use std::time::Duration;

use common::{
    Address, Device, START, TestServer, content, count, events, response, seconds, server_with,
};
use lwm2m_core::{
    blockwise::Event as Received,
    coap::{CoapOption, MessageClass, MessageType, Packet, RequestType, ResponseType},
    data::{DataFormat, Value},
    observe::{self, Action},
    path::Path,
    registration::Register,
    status::StatusCode,
};
use lwm2m_server::{
    Access, Answer, Config, Content, Event, ObservationEnd, ObservationId, Observe, Refusal,
    Registration, RegistrationId, Request, RequestError, Server,
};

const OBJECTS: &str = "</1/0>,</3/0>,</5/0>";
const NAME: &str = "ep=dev&lt=600&lwm2m=1.1";
const BATTERY: Path = Path::Resource(3, 0, 9);

/// A server with a device at address 1 whose battery is observed, at 80. Also gives the request.
fn observed_with(config: Config) -> (TestServer, Device, RegistrationId, ObservationId, Packet) {
    let mut server = server_with(config);
    let mut device = Device::new(1);
    let id = device.register(&mut server, NAME, OBJECTS);
    let observation = server.observe(&id, &BATTERY.into(), START).unwrap();
    let request = device.asked(&mut server, START);
    device.respond(&mut server, &request, level(9, 80), START);
    let events = events(&mut server);
    assert!(matches!(
        events[..],
        [
            Event::Registered { .. },
            Event::Observed { result: Ok(_), .. }
        ]
    ));
    (server, device, id, observation, request)
}

fn observed() -> (TestServer, Device, RegistrationId, ObservationId, Packet) {
    observed_with(Config::default())
}

/// A battery level as text, with a sequence number.
fn level(sequence: u32, level: u8) -> Packet {
    let mut packet = content(0, level.to_string());
    observe::set_sequence(&mut packet, sequence);
    packet
}

fn level_of(result: &Result<Answer, RequestError>) -> i64 {
    match &result.as_ref().unwrap().content {
        Content::Nodes(nodes) => match nodes[0].value {
            Value::Integer(level) => level,
            ref other => panic!("{other:?}"),
        },
        other => panic!("{other:?}"),
    }
}

/// The only thing that happened: a new level.
fn notified(events: &[Event<Address>]) -> (ObservationId, i64) {
    match events {
        [Event::Notified { id, result, .. }] => (*id, level_of(result)),
        other => panic!("{other:?}"),
    }
}

/// The observations that these end, and why. Nothing else is among them.
fn ended(events: &[Event<Address>]) -> Vec<(ObservationId, ObservationEnd)> {
    let ended = |event: &_| match event {
        Event::ObservationEnded { id, reason, .. } => (*id, reason.clone()),
        other => panic!("{other:?}"),
    };
    events.iter().map(ended).collect()
}

fn notify(
    server: &mut TestServer,
    device: &mut Device,
    token: &[u8],
    mut packet: Packet,
    now: Duration,
) -> Vec<Received> {
    packet.set_token(token.to_vec());
    packet.header.set_type(MessageType::Confirmable);
    device.transfers.send(packet).unwrap();
    device.exchange(server, now)
}

/// Has the device answer a request, and gives those that come after that.
fn answer(
    server: &mut TestServer,
    device: &mut Device,
    request: &Packet,
    answer: Packet,
    now: Duration,
) -> Vec<Packet> {
    device.transfers.respond(request, answer).unwrap();
    let received = device.exchange(server, now).into_iter();
    let requests = received.filter_map(|event| match event {
        Received::Request(request) => Some(request),
        _ => None,
    });
    requests.collect()
}

fn uri(request: &Packet) -> String {
    let segments = request.get_option(CoapOption::UriPath).unwrap().iter();
    let segments: Vec<_> = segments.map(|text| str::from_utf8(text).unwrap()).collect();
    segments.join("/")
}

/// Has the device send a Register, whose answer comes with [`Device::exchange`].
fn send_register(device: &mut Device, query: &str, objects: &str) {
    device.send(RequestType::Post, &format!("/rd?{query}"), objects);
}

#[test]
fn an_observation_goes_on_with_the_next_registration_and_takes_nothing_of_the_last() {
    let (mut server, _, old, observation, before) = observed();
    // It has another address, version, root and list of formats now.
    let mut device = Device::new(2);
    let objects = "</lwm2m>;rt=\"oma.lwm2m\";ct=60,</lwm2m/3/0>";
    send_register(&mut device, "ep=dev&lt=600&lwm2m=1.0", objects);
    let request = device.asked(&mut server, START);
    let happened = events(&mut server);
    let [Event::Registered { id, replaced, .. }] = &happened[..] else {
        panic!("{happened:?}");
    };
    assert_eq!(replaced.as_ref().unwrap().id, old);
    assert_ne!(*id, old);
    assert_eq!(uri(&request), "lwm2m/3/0/9");
    assert_eq!(observe::action(&request), Some(Action::Register));
    assert_ne!(request.get_token(), before.get_token());

    // The device still knows the last one too. That is rejected, before and after the answer.
    for answered in [false, true] {
        if answered {
            device.respond(&mut server, &request, level(1, 50), START);
            assert_eq!(notified(&events(&mut server)), (observation, 50));
        }
        for address in [1, 2] {
            let mut late = Device::new(address);
            let seed = 0x5000_0000 + u32::from(address) + (u32::from(answered) << 8);
            late.transfers = lwm2m_core::blockwise::Transfers::new(Default::default(), seed);
            let token = before.get_token();
            let received = notify(&mut server, &mut late, token, level(99, 79), START);
            assert!(matches!(received[..], [Received::Rejected(_)]));
            assert_eq!(events(&mut server), []);
        }
    }

    // The numbers of the new one are its own.
    let token = request.get_token();
    notify(&mut server, &mut device, token, level(2, 49), START);
    assert_eq!(notified(&events(&mut server)), (observation, 49));
    let twice = server.observe(id, &BATTERY.into(), START);
    assert_eq!(twice, Err(RequestError::AlreadyObserved(observation)));
    server.stop_observing(observation);
    let cancel = device.asked(&mut server, START);
    assert_eq!(observe::action(&cancel), Some(Action::Deregister));
    assert_eq!(cancel.get_token(), token);
}

#[test]
fn the_format_that_was_asked_for_is_asked_for_again() {
    let (mut server, mut device, id, ..) = observed();
    let what = Observe::new(Path::Instance(3, 0)).with_format(DataFormat::SenmlJson);
    let observation = server.observe(&id, &what, START).unwrap();
    let request = device.asked(&mut server, START);
    let mut first = content(110, r#"[{"n":"/3/0/9","v":80}]"#);
    observe::set_sequence(&mut first, 1);
    device.respond(&mut server, &request, first, START);

    send_register(&mut device, NAME, OBJECTS);
    let battery = device.asked(&mut server, START);
    let next = answer(&mut server, &mut device, &battery, level(1, 80), START);
    let [request] = &next[..] else {
        panic!("{next:?}");
    };
    let accept = request.get_first_option(CoapOption::Accept);
    assert_eq!(accept, Some(&vec![110]));
    events(&mut server);
    let refused = response(ResponseType::NotAcceptable);
    device.respond(&mut server, request, refused, START);
    let ended = ended(&events(&mut server));
    let [(id, ObservationEnd::Refused { code, .. })] = &ended[..] else {
        panic!("{ended:?}");
    };
    assert_eq!((*id, code.to_string().as_str()), (observation, "4.06"));
}

#[test]
fn a_device_that_cannot_observe_now_says_when_to_try_again() {
    let mut busy = response(ResponseType::ServiceUnavailable);
    busy.add_option(CoapOption::MaxAge, vec![30]);
    for registers_again in [false, true] {
        let (mut server, mut device, _, observation, mut request) = observed();
        if registers_again {
            send_register(&mut device, NAME, OBJECTS);
            request = device.asked(&mut server, START);
            events(&mut server);
            device.respond(&mut server, &request, busy.clone(), START);
        } else {
            let token = request.get_token();
            notify(&mut server, &mut device, token, busy.clone(), START);
        }
        let ended = ended(&events(&mut server));
        let [(id, ObservationEnd::Refused { retry_after, .. })] = &ended[..] else {
            panic!("{ended:?}");
        };
        assert_eq!((*id, *retry_after), (observation, Some(seconds(30))));
    }
}

/// Adds observations of these to a device that answers.
fn observe_more(server: &mut TestServer, device: &mut Device, id: &RegistrationId, paths: &[Path]) {
    for path in paths {
        server.observe(id, &(*path).into(), START).unwrap();
        let request = device.asked(server, START);
        let mut empty = content(110, "[]");
        observe::set_sequence(&mut empty, 1);
        device.respond(server, &request, empty, START);
    }
    events(server);
}

/// The requests that the server sends now, with the answers of others left out.
fn requests(server: &mut TestServer, now: Duration) -> Vec<(Address, Packet)> {
    std::iter::from_fn(|| server.poll_transmit(now))
        .map(|(to, datagram)| (to, Packet::from_bytes(&datagram).unwrap()))
        .filter(|(_, packet)| matches!(packet.header.code, MessageClass::Request(_)))
        .collect()
}

/// RFC 7252, section 4.7.
#[test]
fn a_device_is_asked_for_one_after_the_other_and_what_the_application_asks_first() {
    let mut config = Config::default();
    config.max_requests = 1;
    let (mut server, mut device, id, ..) = observed_with(config);
    let paths = [1, 2].map(|resource| Path::Resource(3, 0, resource));
    observe_more(&mut server, &mut device, &id, &paths);
    let new = device.register(&mut server, NAME, OBJECTS);

    // The device has the first, and has not answered. These do not count to the limit.
    server.send(&new, &Request::read(BATTERY), START).unwrap();
    assert_eq!(requests(&mut server, START), []);
    // It is sent again, as the device has not acknowledged it.
    let at = server.poll_timeout().unwrap();
    server.handle_timeout(at);
    let mut asked = Vec::new();
    for _ in 0..4 {
        let sent = requests(&mut server, at);
        let [(1, request)] = &sent[..] else {
            panic!("{sent:?}");
        };
        asked.push((uri(request), observe::action(request)));
        let mut answer = level(1, 1);
        answer.header.set_type(MessageType::Acknowledgement);
        answer.header.message_id = request.header.message_id;
        answer.set_token(request.get_token().to_vec());
        server.receive(1, &answer.to_bytes().unwrap(), at);
    }
    let again = Some(Action::Register);
    let expected = [("9", again), ("9", None), ("1", again), ("2", again)];
    let expected = expected.map(|(resource, action)| (format!("3/0/{resource}"), action));
    assert_eq!(asked, expected);
}

#[test]
fn one_with_no_values_yet_goes_on_and_keeps_its_time() {
    let (mut server, mut device, id, ..) = observed();
    let what = Observe::new(Path::Resource(3, 0, 1)).with_timeout(seconds(10));
    let limited = server.observe(&id, &what, START).unwrap();
    let path = Path::Resource(3, 0, 2);
    let waiting = server.observe(&id, &path.into(), START).unwrap();
    // The device never answers them.
    for _ in 0..2 {
        let request = device.asked(&mut server, START);
        device.transfers.acknowledge(&request);
    }
    device.exchange(&mut server, START);

    let later = START + seconds(6);
    send_register(&mut device, NAME, OBJECTS);
    let first = device.asked(&mut server, later);
    assert_eq!(uri(&first), "3/0/1");
    device.transfers.acknowledge(&first);
    let next = device.asked(&mut server, later);
    assert_eq!(uri(&next), "3/0/2");
    events(&mut server);
    let mut answer = content(0, "x");
    observe::set_sequence(&mut answer, 1);
    device.respond(&mut server, &next, answer, later);
    let happened = events(&mut server);
    let [Event::Observed { id, result, .. }] = &happened[..] else {
        panic!("{happened:?}");
    };
    assert_eq!((*id, result.is_ok()), (waiting, true));

    server.handle_timeout(START + seconds(10));
    let happened = events(&mut server);
    let [Event::Observed { id, result, .. }] = &happened[..] else {
        panic!("{happened:?}");
    };
    let timed_out = Err(RequestError::TimedOut);
    assert_eq!((*id, result), (limited, &timed_out));
}

#[test]
fn what_is_not_there_any_more_ends() {
    let (mut server, mut device, id, observation, _) = observed();
    let paths = [Path::Object(5), Path::Object(1), Path::Resource(4, 0, 1)];
    observe_more(&mut server, &mut device, &id, &paths);

    // It never listed object 4, so only the device can say.
    send_register(&mut device, NAME, "</1>,</3/0>");
    let request = device.asked(&mut server, START);
    let events_then = events(&mut server);
    let [ended_first @ .., Event::Registered { .. }] = &events_then[..] else {
        panic!("{events_then:?}");
    };
    let gone = ended(ended_first);
    assert!(matches!(gone[..], [(_, ObservationEnd::NotListed)]));

    let mut missing = response(ResponseType::NotFound);
    missing.payload = b"no battery".to_vec();
    let next = answer(&mut server, &mut device, &request, missing, START);
    let refused = ended(&events(&mut server));
    let [(id, ObservationEnd::Refused { code, .. })] = &refused[..] else {
        panic!("{refused:?}");
    };
    assert_eq!((*id, *code), (observation, StatusCode::NOT_FOUND));

    // A device that does not observe says so with its answer.
    assert_eq!(next.iter().map(uri).collect::<Vec<_>>(), ["1"]);
    let empty = content(110, "[]");
    let next = answer(&mut server, &mut device, &next[0], empty, START);
    let happened = events(&mut server);
    assert!(matches!(
        happened[..],
        [
            Event::Notified { .. },
            Event::ObservationEnded {
                reason: ObservationEnd::Stopped,
                ..
            }
        ]
    ));
    assert_eq!(next.iter().map(uri).collect::<Vec<_>>(), ["4/0/1"]);
}

#[test]
fn a_slow_device_has_time_for_all_and_one_that_is_gone_ends_them() {
    let (mut server, mut device, id, ..) = observed();
    let paths = [0, 1, 2, 3].map(|resource| Path::Resource(3, 0, resource));
    observe_more(&mut server, &mut device, &id, &paths);
    send_register(&mut device, NAME, OBJECTS);
    let mut request = device.asked(&mut server, START);
    let mut now = START;
    // Each takes most of the time that a transmission has.
    for _ in 0..4 {
        now += seconds(40);
        server.handle_timeout(now);
        let mut next = answer(&mut server, &mut device, &request, level(1, 1), now);
        request = next.pop().unwrap();
        assert!(!events(&mut server).iter().any(is_end));
    }
    // All of them answered, so this one starts from the first.
    device.respond(&mut server, &request, level(1, 1), now);
    send_register(&mut device, NAME, OBJECTS);
    device.exchange(&mut server, now);
    events(&mut server);

    let mut all = Vec::new();
    // Those behind the first have their time from when that does not count any more.
    let end = now + seconds(247 + 120);
    while let Some(at) = server.poll_timeout().filter(|at| *at <= end) {
        server.handle_timeout(at);
        requests(&mut server, at);
        all.extend(ended(&events(&mut server)));
    }
    assert_eq!(all.len(), 5);
    let timed_out = ObservationEnd::NotRestarted(RequestError::TimedOut);
    assert!(all.iter().all(|(_, reason)| *reason == timed_out));
}

fn is_end(event: &Event<Address>) -> bool {
    matches!(event, Event::ObservationEnded { .. })
}

#[test]
fn the_application_can_end_one_that_starts_again() {
    let (mut server, mut device, _, observation, _) = observed();
    send_register(&mut device, NAME, OBJECTS);
    let request = device.asked(&mut server, START);
    events(&mut server);
    server.stop_observing(observation);
    device.transfers.acknowledge(&request);
    let cancel = device.asked(&mut server, START);
    assert_eq!(observe::action(&cancel), Some(Action::Deregister));
    assert_eq!(cancel.get_token(), request.get_token());
    assert_eq!(events(&mut server), []);
}

#[test]
fn a_device_that_leaves_expires_or_is_removed_is_not_observed_again() {
    type End = fn(&mut TestServer, &mut Device, &RegistrationId);
    let ends: [End; 3] = [
        |server, device, id| {
            let uri = format!("/rd/{id}");
            device.ask(server, RequestType::Delete, &uri, "", START);
        },
        |server, _, id| {
            server.remove(id, START);
        },
        // It counts as a De-register (LwM2M Core 1.1, section 6.2).
        |server, _, id| {
            // Of a lifetime so short that the device is still asked.
            let end = server.by_id(id).unwrap().expires_at.unwrap();
            server.handle_timeout(end);
        },
    ];
    let mut config = Config::default();
    config.grace = Duration::ZERO;
    for end in ends {
        let (mut server, mut device, id, observation, _) = observed_with(config.clone());
        // While it starts again.
        let new = device.register(&mut server, "ep=dev&lt=5&lwm2m=1.1", OBJECTS);
        assert_ne!(new, id);
        events(&mut server);
        end(&mut server, &mut device, &new);
        let happened = events(&mut server);
        let expected = [(observation, ObservationEnd::NotRegistered)];
        assert_eq!(ended(&happened[..1]), expected);
        while device.transfers.poll_event().is_some() {}
        send_register(&mut device, NAME, OBJECTS);
        let received = device.exchange(&mut server, START);
        assert!(matches!(received[..], [Received::Response(_)]));
    }
}

#[test]
fn a_device_that_registers_all_the_time_gets_little_and_makes_nothing_grow() {
    let (mut server, mut device, id, ..) = observed();
    let paths = [0, 1, 2, 3].map(|resource| Path::Resource(3, 0, resource));
    observe_more(&mut server, &mut device, &id, &paths);
    for number in 0..500_u16 {
        let mut register = Packet::new();
        register.header.set_type(MessageType::Confirmable);
        register.header.code = MessageClass::Request(RequestType::Post);
        register.header.message_id = 0x7000 + number;
        register.add_option(CoapOption::UriPath, b"rd".to_vec());
        for parameter in NAME.split('&') {
            register.add_option(CoapOption::UriQuery, parameter.into());
        }
        register.payload = OBJECTS.into();
        server.receive(1, &register.to_bytes().unwrap(), START);
        // The answer, and one request, which the device never acknowledges.
        let sent = std::iter::from_fn(|| server.poll_transmit(START)).count();
        assert_eq!(sent, 1 + usize::from(number == 0));
        let happened = events(&mut server);
        assert!(matches!(happened[..], [Event::Registered { .. }]));
    }
    // All of them end, and nothing is sent any more.
    let mut sent = 0;
    let mut happened = Vec::new();
    while let Some(at) = server
        .poll_timeout()
        .filter(|at| *at < START + seconds(600))
    {
        server.handle_timeout(at);
        sent += requests(&mut server, at).len();
        happened.extend(events(&mut server));
    }
    assert_eq!(ended(&happened).len(), 5);
    assert!(sent <= 10, "{sent}");
}

/// Goes by the last digit of the address, as if that were an identity.
struct Known;

impl Access<Address> for Known {
    fn register(&mut self, _: &Address, parameters: &Register) -> Result<String, Refusal> {
        parameters.endpoint.clone().ok_or(Refusal::UnknownEndpoint)
    }

    fn owns(&mut self, from: &Address, registration: &Registration<Address>) -> bool {
        from % 10 == registration.address % 10
    }
}

#[test]
fn another_client_with_the_same_name_does_not_get_the_observations() {
    let mut server = Server::with_access(Config::default(), count, Known);
    // Gives what the server sends to the address.
    let receive = |server: &mut Server<_, _, _>, from, packet: Packet, now| {
        server.receive(from, &packet.to_bytes().unwrap(), now);
        let sent = std::iter::from_fn(|| server.poll_transmit(now));
        let sent = sent.map(|(_, datagram)| Packet::from_bytes(&datagram).unwrap());
        sent.collect::<Vec<_>>()
    };
    let register = |id: u16| {
        let mut packet = Packet::new();
        packet.header.set_type(MessageType::Confirmable);
        packet.header.code = MessageClass::Request(RequestType::Post);
        packet.header.message_id = id;
        packet.add_option(CoapOption::UriPath, b"rd".to_vec());
        for parameter in NAME.split('&') {
            packet.add_option(CoapOption::UriQuery, parameter.into());
        }
        packet.payload = OBJECTS.into();
        packet
    };
    receive(&mut server, 1, register(1), START);
    let id = server.by_endpoint("dev").unwrap().id;
    let observation = server.observe(&id, &BATTERY.into(), START).unwrap();
    let (_, request) = server.poll_transmit(START).unwrap();
    let request = Packet::from_bytes(&request).unwrap();
    let mut answer = level(1, 80);
    answer.header.set_type(MessageType::Acknowledgement);
    answer.header.message_id = request.header.message_id;
    answer.set_token(request.get_token().to_vec());
    receive(&mut server, 1, answer, START);
    // The same client does, until then.
    assert_eq!(receive(&mut server, 1, register(2), START).len(), 2);

    while server.poll_event().is_some() {}
    assert_eq!(receive(&mut server, 2, register(1), START).len(), 1);
    let happened: Vec<_> = std::iter::from_fn(|| server.poll_event()).collect();
    let expected = [(observation, ObservationEnd::NotRegistered)];
    assert_eq!(ended(&happened[..1]), expected);
    // Nor does the first get them back.
    assert_eq!(receive(&mut server, 1, register(3), START).len(), 1);
}

/// The device is awake when it registers (LwM2M Transport 1.1, section 6.5).
#[test]
fn a_device_in_queue_mode_is_asked_when_it_registers_and_the_rest_when_it_wakes() {
    let (mut server, mut device, id, ..) = observed();
    let paths = [Path::Resource(3, 0, 1)];
    observe_more(&mut server, &mut device, &id, &paths);
    send_register(&mut device, "ep=dev&lt=60000&lwm2m=1.1&Q", OBJECTS);
    let request = device.asked(&mut server, START);
    assert_eq!(uri(&request), "3/0/9");
    let new = server.by_endpoint("dev").unwrap().id;
    events(&mut server);

    // It goes to sleep, or out of reach.
    let mut happened = Vec::new();
    while let Some(at) = server
        .poll_timeout()
        .filter(|at| *at < START + seconds(1000))
    {
        server.handle_timeout(at);
        requests(&mut server, at);
        happened.extend(events(&mut server));
    }
    let [end, Event::FellAsleep(id)] = &happened[..] else {
        panic!("{happened:?}");
    };
    let timed_out = ObservationEnd::NotRestarted(RequestError::TimedOut);
    assert_eq!(ended(std::slice::from_ref(end))[0].1, timed_out);
    assert_eq!(*id, new);

    let morning = START + seconds(30_000);
    let mut device = Device::new(2);
    device.send(RequestType::Post, &format!("/rd/{new}"), "");
    let request = device.asked(&mut server, morning);
    assert_eq!(uri(&request), "3/0/1");
    assert_eq!(observe::action(&request), Some(Action::Register));
}

/// A device whose answer comes late sleeps when it does.
#[test]
fn a_late_answer_does_not_limit_what_waits_for_a_device_that_sleeps() {
    let mut config = Config::default();
    config.awake_time = seconds(5);
    let (mut server, mut device, id, ..) = observed_with(config);
    let paths = [1, 2].map(|resource| Path::Resource(3, 0, resource));
    observe_more(&mut server, &mut device, &id, &paths);
    let query = "ep=dev&lt=60000&lwm2m=1.1&Q";
    send_register(&mut device, query, OBJECTS);
    let request = device.asked(&mut server, START);
    let id = server.by_endpoint("dev").unwrap().id;
    server.handle_timeout(START + seconds(5));
    let late = START + seconds(7);
    let next = answer(&mut server, &mut device, &request, level(1, 80), late);
    assert!(next.is_empty());
    assert!(server.by_id(&id).unwrap().is_asleep());
    server.handle_timeout(START + seconds(1000));
    assert!(!events(&mut server).iter().any(is_end));

    let morning = START + seconds(30_000);
    device.send(RequestType::Post, &format!("/rd/{id}"), "");
    let request = device.asked(&mut server, morning);
    assert_eq!(uri(&request), "3/0/1");
}

#[test]
fn a_restart_has_the_time_that_the_application_gives() {
    let (mut server, mut device, id, ..) = observed();
    let what = Observe::new(Path::Resource(3, 0, 1)).with_timeout(seconds(10));
    let limited = server.observe(&id, &what, START).unwrap();
    let request = device.asked(&mut server, START);
    let mut first = content(0, "x");
    observe::set_sequence(&mut first, 1);
    device.respond(&mut server, &request, first, START);

    // The time of the first answer was over long ago, so this one is new.
    let later = START + seconds(100);
    send_register(&mut device, NAME, OBJECTS);
    device.exchange(&mut server, later);
    events(&mut server);
    server.handle_timeout(later + seconds(9));
    assert_eq!(events(&mut server), []);
    server.handle_timeout(later + seconds(10));
    let timed_out = ObservationEnd::NotRestarted(RequestError::TimedOut);
    assert_eq!(ended(&events(&mut server)), [(limited, timed_out)]);
}

#[test]
fn a_restart_follows_the_device_to_its_new_address_and_has_no_more_time_there() {
    for answers in [true, false] {
        let (mut server, mut device, _, observation, _) = observed();
        send_register(&mut device, NAME, OBJECTS);
        let before = device.asked(&mut server, START);
        let id = server.by_endpoint("dev").unwrap().id;
        events(&mut server);

        let later = START + seconds(60);
        let mut moved = Device::new(2);
        moved.send(RequestType::Post, &format!("/rd/{id}"), "");
        let request = moved.asked(&mut server, later);
        assert_eq!(uri(&request), "3/0/9");
        assert_ne!(request.get_token(), before.get_token());
        assert_eq!(events(&mut server), [Event::Updated(id)]);
        if answers {
            moved.respond(&mut server, &request, level(1, 70), later);
            assert_eq!(notified(&events(&mut server)), (observation, 70));
        } else {
            server.handle_timeout(START + seconds(119));
            assert_eq!(events(&mut server), []);
            server.handle_timeout(START + seconds(120));
            let timed_out = ObservationEnd::NotRestarted(RequestError::TimedOut);
            assert_eq!(ended(&events(&mut server)), [(observation, timed_out)]);
        }
    }
}

#[test]
fn a_restart_waits_while_another_client_has_the_address() {
    let (mut server, mut device, _, observation, _) = observed();
    send_register(&mut device, NAME, OBJECTS);
    device.asked(&mut server, START);
    let id = server.by_endpoint("dev").unwrap().id;
    let mut other = Device::new(1);
    other.transfers = lwm2m_core::blockwise::Transfers::new(Default::default(), 0x7000_0000);
    send_register(&mut other, "ep=other&lt=600&lwm2m=1.1", OBJECTS);
    let received = other.exchange(&mut server, START);
    assert!(matches!(received[..], [Received::Response(_)]));
    assert!(!events(&mut server).iter().any(is_end));

    let mut moved = Device::new(2);
    moved.send(RequestType::Post, &format!("/rd/{id}"), "");
    let request = moved.asked(&mut server, START);
    events(&mut server);
    moved.respond(&mut server, &request, level(1, 70), START);
    assert_eq!(notified(&events(&mut server)), (observation, 70));
}

#[test]
fn a_restart_is_sent_when_another_client_leaves_the_address() {
    let other = "ep=other&lt=600&lwm2m=1.1";
    let leaves = [
        (RequestType::Post, "", ""),
        (RequestType::Delete, "", ""),
        (RequestType::Post, other, OBJECTS),
    ];
    for (method, query, objects) in leaves {
        let (mut server, mut device, _, observation, _) = observed();
        send_register(&mut device, NAME, OBJECTS);
        let before = device.asked(&mut server, START);
        device.transfers.acknowledge(&before);
        device.exchange(&mut server, START);
        let mut other_device = Device::new(1);
        other_device.transfers =
            lwm2m_core::blockwise::Transfers::new(Default::default(), 0x7000_0000);
        let id = other_device.register(&mut server, other, OBJECTS);
        events(&mut server);

        let mut moved = Device::new(2);
        let uri_there = match query {
            "" => format!("/rd/{id}"),
            query => format!("/rd?{query}"),
        };
        moved.send(method, &uri_there, objects);
        let datagram = moved.transfers.poll_transmit(START).unwrap();
        server.receive(2, &datagram, START);
        let sent = requests(&mut server, START);
        let [(1, request)] = &sent[..] else {
            panic!("{sent:?}");
        };
        assert_eq!(uri(request), "3/0/9");
        assert_ne!(request.get_token(), before.get_token());
        events(&mut server);
        let mut answer = level(1, 70);
        answer.header.set_type(MessageType::Acknowledgement);
        answer.header.message_id = request.header.message_id;
        answer.set_token(request.get_token().to_vec());
        server.receive(1, &answer.to_bytes().unwrap(), START);
        assert_eq!(notified(&events(&mut server)), (observation, 70));
    }
}

/// The one that had the address may still be there when another client takes its name.
#[test]
fn a_restart_is_not_sent_where_a_client_may_be_whose_name_another_took() {
    let other = "ep=other&lt=600&lwm2m=1.1";
    // The same client from elsewhere, and another.
    for (from, is_same) in [(11, true), (2, false)] {
        let random = count as fn(&mut [u8]);
        let mut server = Server::with_access(Config::default(), random, Known);
        let mut device = Device::new(1);
        send_register(&mut device, NAME, OBJECTS);
        device.exchange(&mut server, START);
        let id = server.by_endpoint("dev").unwrap().id;
        let observation = server.observe(&id, &BATTERY.into(), START).unwrap();
        let request = device.asked(&mut server, START);
        device.respond(&mut server, &request, level(1, 80), START);
        send_register(&mut device, NAME, OBJECTS);
        let before = device.asked(&mut server, START);
        device.transfers.acknowledge(&before);
        device.exchange(&mut server, START);
        let mut second = Device::new(1);
        second.transfers = lwm2m_core::blockwise::Transfers::new(Default::default(), 0x7000_0000);
        send_register(&mut second, other, OBJECTS);
        second.exchange(&mut server, START);

        let mut third = Device::new(from);
        send_register(&mut third, other, OBJECTS);
        let datagram = third.transfers.poll_transmit(START).unwrap();
        server.receive(from, &datagram, START);
        let sent: Vec<_> = std::iter::from_fn(|| server.poll_transmit(START)).collect();
        assert_eq!(sent.iter().any(|(to, _)| *to == 1), is_same);
        assert_eq!(sent.len(), 1 + usize::from(is_same));
        assert!(!events(&mut server).iter().any(is_end));
        if is_same {
            continue;
        }

        // It is sent once its device is heard there.
        let id = server.by_endpoint("dev").unwrap().id;
        let mut device = Device::new(1);
        device.transfers = lwm2m_core::blockwise::Transfers::new(Default::default(), 0x6000_0000);
        device.send(RequestType::Post, &format!("/rd/{id}"), "");
        let request = device.asked(&mut server, START);
        events(&mut server);
        device.respond(&mut server, &request, level(1, 70), START);
        assert_eq!(notified(&events(&mut server)), (observation, 70));
    }
}

/// It was sent before the device slept, and has no limit from then on.
#[test]
fn a_restart_of_a_device_that_sleeps_waits_when_another_client_gets_the_address() {
    let mut config = Config::default();
    config.awake_time = seconds(5);
    let (mut server, mut device, _, observation, _) = observed_with(config);
    send_register(&mut device, "ep=dev&lt=60000&lwm2m=1.1&Q", OBJECTS);
    device.asked(&mut server, START);
    let id = server.by_endpoint("dev").unwrap().id;
    server.handle_timeout(START + seconds(5));
    assert!(server.by_id(&id).unwrap().is_asleep());
    let mut other = Device::new(1);
    other.transfers = lwm2m_core::blockwise::Transfers::new(Default::default(), 0x7000_0000);
    send_register(&mut other, "ep=other&lt=60000&lwm2m=1.1", OBJECTS);
    other.exchange(&mut server, START + seconds(6));
    server.handle_timeout(START + seconds(5000));
    assert!(!events(&mut server).iter().any(is_end));

    let morning = START + seconds(30_000);
    let mut moved = Device::new(2);
    moved.send(RequestType::Post, &format!("/rd/{id}"), "");
    let request = moved.asked(&mut server, morning);
    events(&mut server);
    moved.respond(&mut server, &request, level(1, 70), morning);
    assert_eq!(notified(&events(&mut server)), (observation, 70));
}

#[test]
fn one_with_no_values_yet_is_asked_for_whatever_is_listed() {
    let (mut server, mut device, id, ..) = observed();
    let object = server.observe(&id, &Path::Object(5).into(), START).unwrap();
    let first = device.asked(&mut server, START);
    device.transfers.acknowledge(&first);
    device.exchange(&mut server, START);
    events(&mut server);
    send_register(&mut device, NAME, "</3/0>");
    let request = device.asked(&mut server, START);
    assert_eq!(uri(&request), "5");
    let missing = response(ResponseType::NotFound);
    device.respond(&mut server, &request, missing, START);
    let happened = events(&mut server);
    let [Event::Registered { .. }, Event::Observed { id, result, .. }] = &happened[..] else {
        panic!("{happened:?}");
    };
    assert_eq!((*id, result.is_err()), (object, true));
}

#[test]
fn any_answer_gives_the_restarts_more_time_but_not_the_requests() {
    let (mut server, mut device, id, ..) = observed();
    observe_more(&mut server, &mut device, &id, &[Path::Resource(3, 0, 1)]);
    send_register(&mut device, NAME, OBJECTS);
    let mut request = device.asked(&mut server, START);
    let id = server.by_endpoint("dev").unwrap().id;
    let read = Request::read(BATTERY);
    let reads = [(); 3].map(|()| server.send(&id, &read, START).unwrap());
    events(&mut server);

    // The last of what the application asks is sent at 119 seconds, and has one left.
    for (time, sequence) in [(40, Some(1)), (80, None), (119, None)] {
        let now = START + seconds(time);
        server.handle_timeout(now);
        let level = sequence.map_or(content(0, "80"), |sequence| level(sequence, 80));
        let mut next = answer(&mut server, &mut device, &request, level, now);
        request = next.pop().unwrap();
        assert_eq!(observe::action(&request), None);
    }
    events(&mut server);
    let end = START + seconds(120);
    server.handle_timeout(end);
    let happened = events(&mut server);
    let [Event::Answered { id, result, .. }] = &happened[..] else {
        panic!("{happened:?}");
    };
    assert_eq!((*id, result), (reads[2], &Err(RequestError::TimedOut)));

    // Once the device has acknowledged the last.
    device.transfers.acknowledge(&request);
    let request = device.asked(&mut server, end);
    assert_eq!(uri(&request), "3/0/1");
    let later = START + seconds(165);
    server.handle_timeout(later);
    assert_eq!(events(&mut server), []);
    device.respond(&mut server, &request, level(1, 1), later);
    assert!(matches!(events(&mut server)[..], [Event::Notified { .. }]));
}
