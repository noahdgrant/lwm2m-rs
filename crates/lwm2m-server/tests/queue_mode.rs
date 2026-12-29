//! Devices that sleep, and the requests that wait for them.

mod common;

use std::time::Duration;

use common::{Address, Device, START, TestServer, content, count, events, seconds, server_with};
use lwm2m_core::{
    blockwise::{Params, Transfers},
    coap::{CoapOption, MessageClass, MessageType, Packet, RequestType, ResponseType},
    data::{Node, Value},
    observe::{self, Action},
    path::Path,
    registration::Register,
};
use lwm2m_server::{
    Access, Config, Content, Event, NamesByAddress, ObservationEnd, ObservationId, Observe,
    Refusal, Registration, RegistrationId, Request, RequestError, RequestId, Server,
};

const OBJECTS: &str = "</1/0>,</3/0>,</5/0>";
const V1_1: &str = "ep=dev&lt=86400&lwm2m=1.1&Q";
const MANUFACTURER: Path = Path::Resource(3, 0, 0);
const MODEL: Path = Path::Resource(3, 0, 1);
const BATTERY: Path = Path::Resource(3, 0, 9);
/// How long a device is awake.
const AWAKE: Duration = Duration::from_secs(93);
/// When the devices of these tests sleep.
const NIGHT: Duration = Duration::from_secs(1093);
/// When they wake.
const MORNING: Duration = Duration::from_secs(30_000);

/// A server with a device in Queue Mode, awake at address 1.
fn registered() -> (TestServer, Device, RegistrationId) {
    let mut server = server_with(Config::default());
    let mut device = Device::new(1);
    let id = device.register(&mut server, V1_1, OBJECTS);
    events(&mut server);
    (server, device, id)
}

/// The same, asleep.
fn asleep() -> (TestServer, Device, RegistrationId) {
    let (mut server, device, id) = registered();
    server.handle_timeout(NIGHT);
    assert_eq!(events(&mut server), [Event::FellAsleep(id)]);
    (server, device, id)
}

/// A Send of the battery level.
fn data() -> Packet {
    let mut data = Packet::new();
    data.header.set_type(MessageType::Confirmable);
    data.header.code = MessageClass::Request(RequestType::Post);
    data.set_token(vec![9, 9, 9]);
    data.add_option(CoapOption::UriPath, b"dp".to_vec());
    data.add_option(CoapOption::ContentFormat, vec![110]);
    data.payload = br#"[{"n":"/3/0/9","v":78}]"#.to_vec();
    data
}

/// The device sends an Update. Gives the paths of the requests that the server sends it then, each
/// of which it answers.
fn update(
    server: &mut TestServer,
    device: &mut Device,
    id: RegistrationId,
    now: Duration,
) -> Vec<String> {
    device.send(RequestType::Post, &format!("/rd/{id}"), "");
    answer_all(server, device, now)
}

fn answer_all<P: Access<Address>>(
    server: &mut TestServer<P>,
    device: &mut Device,
    now: Duration,
) -> Vec<String> {
    let mut paths = Vec::new();
    loop {
        let received = device.exchange(server, now);
        let requests = received.into_iter().filter_map(|event| match event {
            lwm2m_core::blockwise::Event::Request(request) => Some(request),
            _ => None,
        });
        let requests: Vec<_> = requests.collect();
        if requests.is_empty() {
            return paths;
        }
        for request in requests {
            paths.push(uri(&request));
            let answer = content(0, "80");
            device.transfers.respond(&request, answer).unwrap();
        }
    }
}

fn uri(request: &Packet) -> String {
    let segments = request.get_option(CoapOption::UriPath).unwrap().iter();
    let segments: Vec<_> = segments.map(|s| str::from_utf8(s).unwrap()).collect();
    segments.join("/")
}

fn read(server: &mut TestServer, id: &RegistrationId, path: Path) -> RequestId {
    server.send(id, &Request::read(path), NIGHT).unwrap()
}

/// How the requests ended, in that order.
fn ended(events: &[Event<Address>]) -> Vec<(RequestId, Option<RequestError>)> {
    let ended = events.iter().filter_map(|event| match event {
        Event::Answered { id, result, .. } => Some((*id, result.as_ref().err().cloned())),
        _ => None,
    });
    ended.collect()
}

#[test]
fn requests_wait_for_a_device_that_sleeps_and_go_in_order() {
    // LwM2M 1.0 has it in the binding.
    for query in [V1_1, "ep=dev&lt=86400&lwm2m=1.0&b=UQ"] {
        let mut server = server_with(Config::default());
        let mut device = Device::new(1);
        let id = device.register(&mut server, query, OBJECTS);
        assert!(!server.by_id(&id).unwrap().is_asleep());
        assert!(server.poll_timeout().unwrap() <= START + AWAKE);
        server.handle_timeout(NIGHT);
        assert!(server.by_id(&id).unwrap().is_asleep());
        events(&mut server);

        let requests = [MODEL, MANUFACTURER, MODEL].map(|path| read(&mut server, &id, path));
        assert_eq!(server.poll_transmit(NIGHT), None);
        // Its time is that of the registration.
        server.handle_timeout(MORNING);
        assert_eq!(events(&mut server), []);

        let asked = update(&mut server, &mut device, id, MORNING);
        assert_eq!(asked, ["3/0/1", "3/0/0", "3/0/1"]);
        let events = events(&mut server);
        assert_eq!(events[..2], [Event::Updated(id), Event::Awoke(id)]);
        assert_eq!(ended(&events), requests.map(|request| (request, None)));
        let registration = server.by_id(&id).unwrap();
        assert_eq!(registration.awake_until, Some(MORNING + AWAKE));
    }
}

#[test]
fn a_device_that_is_not_in_queue_mode_never_sleeps() {
    let mut server = server_with(Config::default());
    let mut device = Device::new(1);
    let id = device.register(&mut server, "ep=dev&lt=86400&lwm2m=1.1", OBJECTS);
    events(&mut server);
    server.handle_timeout(MORNING);
    assert_eq!(events(&mut server), []);
    read(&mut server, &id, MODEL);
    assert_eq!(answer_all(&mut server, &mut device, MORNING), ["3/0/1"]);
    let registration = server.by_id(&id).unwrap();
    assert!(!registration.is_asleep() && registration.awake_until.is_none());
}

#[test]
fn what_answers_a_request_keeps_the_device_awake() {
    let (mut server, _, id) = registered();
    let until = |server: &TestServer| server.by_id(&id).unwrap().awake_until;
    let mut now = START;
    // The next would wait for the answer after an acknowledgement.
    for kind in ["answer", "separate answer", "reset", "acknowledgement"] {
        now += seconds(20);
        let sent = now;
        let request = server.send(&id, &Request::read(MODEL), now).unwrap();
        let (_, asked) = server.poll_transmit(now).unwrap();
        let asked = Packet::from_bytes(&asked).unwrap();
        let [high, low] = asked.header.message_id.to_be_bytes();
        let mut answer = content(0, "80");
        answer.set_token(asked.get_token().to_vec());
        // The separate answer has an ID of its own.
        answer.header.message_id = match kind {
            "answer" => asked.header.message_id,
            _ => 0x5555,
        };
        answer.header.set_type(match kind {
            "answer" => MessageType::Acknowledgement,
            _ => MessageType::NonConfirmable,
        });
        let answer = match kind {
            "acknowledgement" => vec![0x60, 0, high, low],
            "reset" => vec![0x70, 0, high, low],
            _ => answer.to_bytes().unwrap(),
        };
        // It is sent again.
        now += seconds(3);
        server.handle_timeout(now);
        server.poll_transmit(now).unwrap();
        now += seconds(1);
        // Not one from another address.
        let before = until(&server);
        server.receive(2, &answer, now);
        assert_eq!(until(&server), before, "{kind}");
        server.receive(1, &answer, now);
        // The device may have acknowledged the first, and counts from then.
        let from = match kind {
            "separate answer" => now,
            _ => sent,
        };
        assert_eq!(until(&server), Some(from + AWAKE), "{kind}");
        server.cancel(request);
        events(&mut server);
    }
    let sleeps = until(&server).unwrap();
    server.handle_timeout(sleeps - seconds(1));
    assert!(!server.by_id(&id).unwrap().is_asleep());
    server.handle_timeout(sleeps);
    assert!(server.by_id(&id).unwrap().is_asleep());
}

#[test]
fn an_acknowledgement_that_took_as_long_as_a_device_is_awake_does_not_wake_it() {
    let mut config = Config::default();
    config.awake_time = seconds(20);
    let mut server = server_with(config);
    let mut device = Device::new(1);
    let id = device.register(&mut server, V1_1, OBJECTS);
    events(&mut server);
    let late = START + seconds(20);
    server.send(&id, &Request::read(MODEL), START).unwrap();
    let waiting = server.send(&id, &Request::read(BATTERY), START).unwrap();
    let asked = device.asked(&mut server, START);
    server.handle_timeout(late);
    assert_eq!(events(&mut server), [Event::FellAsleep(id)]);
    device.respond(&mut server, &asked, content(0, "x"), late);
    assert_eq!(ended(&events(&mut server)).len(), 1);
    assert!(server.by_id(&id).unwrap().is_asleep());
    // What waits is sent when it is heard again.
    assert_eq!(update(&mut server, &mut device, id, MORNING), ["3/0/9"]);
    assert_eq!(ended(&events(&mut server)), [(waiting, None)]);
}

#[test]
fn an_acknowledgement_does_not_shorten_the_time_a_device_is_awake() {
    let (mut server, mut device, id) = registered();
    server.send(&id, &Request::read(MODEL), START).unwrap();
    let asked = device.asked(&mut server, START);
    // The device sends something by itself before it answers, and that is acknowledged.
    let now = START + seconds(5);
    device.transfers.send(data()).unwrap();
    device.exchange(&mut server, now);
    device.respond(&mut server, &asked, content(0, "x"), now + seconds(1));
    let until = server.by_id(&id).unwrap().awake_until;
    assert_eq!(until, Some(now + AWAKE));
}

/// A device at address 1 with its battery observed. Another registered there after it, and sleeps
/// with a request waiting. Gives that one's registration, and first the other's with its request.
fn succeeded() -> (TestServer, Device, RegistrationId, Packet, RegistrationId) {
    let (mut server, device, before, _, observed) = observed();
    let mut other = Device::new(1);
    other.transfers = Transfers::new(Params::default(), 0x7000_0000);
    let query = V1_1.replace("dev", "other");
    let id = other.register(&mut server, &query, OBJECTS);
    server.handle_timeout(NIGHT);
    read(&mut server, &id, MODEL);
    events(&mut server);
    (server, device, before, observed, id)
}

#[test]
fn what_is_of_another_at_the_address_does_not_wake_a_device() {
    let (mut server, mut device, before, observed, id) = succeeded();
    let mut now = MORNING;
    let mut notification = content(0, "79");
    observe::set_sequence(&mut notification, 2);
    notification.set_token(observed.get_token().to_vec());
    notification.header.set_type(MessageType::Confirmable);
    device.transfers.send(notification).unwrap();
    assert!(answer_all(&mut server, &mut device, now).is_empty());

    let refused = "/rd?ep=new&lt=60&lwm2m=9.0".to_owned();
    for (path, payload, code) in [
        (refused, OBJECTS, "4.12"),
        ("/rd?lt=60&lwm2m=1.1".to_owned(), OBJECTS, "4.00"),
        (format!("/rd/{before}?lt=-1"), "", "4.00"),
        ("/dp".to_owned(), "", "4.00"),
        ("/3/0".to_owned(), "", "4.04"),
    ] {
        now += seconds(300);
        let answer = device.ask(&mut server, RequestType::Post, &path, payload, now);
        assert_eq!(answer.header.get_code(), code, "{path}");
    }
    // A ping, an acknowledgement of nothing, and what is no message.
    for datagram in [&[0x40, 0, 0, 9][..], &[0x60, 0, 0, 9], &[0xFF; 8], &[]] {
        server.receive(1, datagram, now);
        assert!(answer_all(&mut server, &mut device, now).is_empty());
    }
    assert!(server.by_id(&id).unwrap().is_asleep());
    assert!(!events(&mut server).contains(&Event::Awoke(id)));
}

#[test]
fn a_late_copy_of_an_update_does_not_wake_another_at_the_address() {
    let (mut server, mut device, _, _, id) = succeeded();
    let moving = server.by_endpoint("dev").unwrap().id;
    let mut packet = Packet::new();
    packet.header.set_type(MessageType::Confirmable);
    packet.header.code = MessageClass::Request(RequestType::Post);
    packet.header.message_id = 0x3333;
    for segment in ["rd".into(), moving.to_string()] {
        packet.add_option(CoapOption::UriPath, segment.into_bytes());
    }
    let update = packet.to_bytes().unwrap();
    // It was sent again from another address, and that one comes first.
    server.receive(2, &update, MORNING);
    assert_eq!(server.by_id(&moving).unwrap().address, 2);
    server.receive(1, &update, MORNING + seconds(1));
    assert_eq!(server.by_id(&moving).unwrap().address, 2);
    assert!(answer_all(&mut server, &mut device, MORNING + seconds(1)).is_empty());
    assert!(server.by_id(&id).unwrap().is_asleep());
}

#[test]
fn a_notification_of_what_is_not_wanted_any_more_wakes_its_device() {
    let (mut server, mut device, id, observation, request) = observed();
    server.stop_observing(observation);
    read(&mut server, &id, MODEL);
    let mut notification = content(0, "79");
    observe::set_sequence(&mut notification, 2);
    notification.set_token(request.get_token().to_vec());
    notification.header.set_type(MessageType::Confirmable);
    device.transfers.send(notification).unwrap();
    // First it is told to stop.
    let paths = answer_all(&mut server, &mut device, MORNING);
    assert_eq!(paths, ["3/0/9", "3/0/1"]);
    assert_eq!(events(&mut server)[0], Event::Awoke(id));
}

#[test]
fn a_send_and_a_notification_wake_a_device() {
    let (mut server, mut device, id) = registered();
    server.observe(&id, &BATTERY.into(), START).unwrap();
    let observed = device.asked(&mut server, START);
    let level = |sequence, text| {
        let mut level = content(0, text);
        observe::set_sequence(&mut level, sequence);
        level
    };
    device.respond(&mut server, &observed, level(1, "80"), START);
    events(&mut server);

    for (now, notifies) in [(MORNING, true), (MORNING * 2, false)] {
        server.handle_timeout(now - seconds(10));
        assert_eq!(events(&mut server), [Event::FellAsleep(id)]);
        server
            .send(&id, &Request::read(MODEL), now - seconds(10))
            .unwrap();
        if notifies {
            let mut notification = level(2, "79");
            notification.set_token(observed.get_token().to_vec());
            notification.header.set_type(MessageType::Confirmable);
            device.transfers.send(notification).unwrap();
        } else {
            let data = data();
            device.transfers.send(data).unwrap();
        }
        assert_eq!(answer_all(&mut server, &mut device, now), ["3/0/1"]);
        let events = events(&mut server);
        assert!(match &events[0] {
            Event::Notified { result, .. } => notifies && result.is_ok(),
            Event::Sent { .. } => !notifies,
            _ => false,
        });
        assert_eq!(events[1], Event::Awoke(id));
        assert_eq!(ended(&events).len(), 1);
    }
}

#[test]
fn a_request_has_all_its_time_whether_the_device_sleeps_or_not() {
    let (mut server, mut device, id) = asleep();
    let limited = Request::read(MODEL).with_timeout(seconds(60));
    let first = server.send(&id, &limited, NIGHT).unwrap();
    let long = limited.clone().with_timeout(MORNING - NIGHT + seconds(60));
    let second = server.send(&id, &long, NIGHT).unwrap();
    assert_eq!(server.poll_timeout(), Some(NIGHT + seconds(60)));
    server.handle_timeout(NIGHT + seconds(60));
    // It is no time-out of the network.
    let asleep = (first, Some(RequestError::Asleep));
    assert_eq!(ended(&events(&mut server)), [asleep]);

    // The other is sent, and has what is left.
    device.send(RequestType::Post, &format!("/rd/{id}"), "");
    let asked = device.asked(&mut server, MORNING);
    device.transfers.acknowledge(&asked);
    device.exchange(&mut server, MORNING);
    events(&mut server);
    server.handle_timeout(MORNING + seconds(59));
    assert_eq!(events(&mut server), []);
    server.handle_timeout(MORNING + seconds(60));
    let timed_out = (second, Some(RequestError::TimedOut));
    assert_eq!(ended(&events(&mut server)), [timed_out]);
}

#[test]
fn the_usual_time_counts_from_when_the_device_wakes() {
    let (mut server, mut device, id) = registered();
    // Two that are awake for: the second waits for the first, which has no answer.
    let start = START + seconds(80);
    let [first, second] =
        [MODEL, BATTERY].map(|path| server.send(&id, &Request::read(path), start).unwrap());
    server.poll_transmit(start).unwrap();
    server.handle_timeout(NIGHT);
    assert_eq!(events(&mut server), [Event::FellAsleep(id)]);
    // The one that was sent ends as ever, and the other goes on waiting.
    while server.poll_transmit(NIGHT).is_some() {}
    server.handle_timeout(start + seconds(120));
    let timed_out = (first, Some(RequestError::TimedOut));
    assert_eq!(ended(&events(&mut server)), [timed_out]);
    server.handle_timeout(MORNING - seconds(1));
    assert_eq!(events(&mut server), []);

    device.send(RequestType::Post, &format!("/rd/{id}"), "");
    let asked = device.asked(&mut server, MORNING);
    device.transfers.acknowledge(&asked);
    device.exchange(&mut server, MORNING);
    events(&mut server);
    server.handle_timeout(MORNING + seconds(119));
    assert_eq!(ended(&events(&mut server)), []);
    server.handle_timeout(MORNING + seconds(120));
    let timed_out = (second, Some(RequestError::TimedOut));
    assert_eq!(ended(&events(&mut server)), [timed_out]);
}

/// Has a device be asked for two things and not answer, and be heard at `heard`. Gives when the
/// first was given up, and the paths asked for until then.
fn unanswered(heard: Duration) -> (TestServer, Device, RegistrationId, Duration) {
    let (mut server, device, id) = registered();
    let time = seconds(500);
    let [first, _] = [MODEL, BATTERY].map(|path| {
        let request = Request::read(path).with_timeout(time);
        server.send(&id, &request, START).unwrap()
    });
    let mut now = START;
    let mut paths = Vec::new();
    loop {
        let events = events(&mut server);
        let is_heard = events
            .iter()
            .any(|event| matches!(event, Event::Sent { .. }));
        assert_eq!(is_heard, now == heard);
        let ended = ended(&events);
        if !ended.is_empty() {
            assert_eq!(ended, [(first, Some(RequestError::TimedOut))]);
            break;
        }
        while let Some((_, datagram)) = server.poll_transmit(now) {
            let packet = Packet::from_bytes(&datagram).unwrap();
            if packet.get_option(CoapOption::UriPath).is_some() {
                paths.push(uri(&packet));
            }
        }
        if now < heard && server.poll_timeout().unwrap() >= heard {
            now = heard;
            let data = data().to_bytes().unwrap();
            server.receive(1, &data, now);
        } else {
            now = server.poll_timeout().unwrap();
            server.handle_timeout(now);
        }
    }
    assert!(now < heard + AWAKE);
    assert_eq!(paths, ["3/0/1"; 5]);
    (server, device, id, now)
}

#[test]
fn a_device_that_does_not_acknowledge_is_asleep() {
    // The last transmission is after 14 seconds or more.
    let (mut server, mut device, id, now) = unanswered(START + seconds(10));
    assert!(server.by_id(&id).unwrap().is_asleep());
    // One that wakes soon is not sent the next before EXCHANGE_LIFETIME is over (RFC 7252, section
    // 4.7), and gets it by then if it is still awake.
    let soon = START + seconds(247 - 30);
    assert!(soon > now);
    assert!(update(&mut server, &mut device, id, soon).is_empty());
    let free = std::iter::from_fn(|| {
        let at = server.poll_timeout()?;
        server.handle_timeout(at);
        Some(at)
    });
    let free = free.take(10).find(|at| *at >= START + seconds(247));
    assert_eq!(free, Some(START + seconds(247)));
    assert_eq!(
        answer_all(&mut server, &mut device, free.unwrap()),
        ["3/0/9"]
    );
    assert_eq!(ended(&events(&mut server))[0].1, None);
}

#[test]
fn a_device_that_stops_during_a_large_first_value_is_asleep() {
    // The time counts from when the first block was asked for. The next is asked for a second later,
    // and for as long as `AWAKE` at most.
    let mut config = Config::default();
    config.awake_time = AWAKE + seconds(2);
    let awake_until = START + config.awake_time;
    let mut server = server_with(config);
    let mut device = Device::new(1);
    let id = device.register(&mut server, V1_1, OBJECTS);
    events(&mut server);
    let observe = Observe::new(BATTERY).with_timeout(seconds(500));
    let observation = server.observe(&id, &observe, START).unwrap();
    let request = device.asked(&mut server, START);
    let mut first = content(0, vec![b'7'; 1024]);
    observe::set_sequence(&mut first, 1);
    // Block 0 of 1024 bytes, and more follow.
    first.add_option(CoapOption::Block2, vec![0b1110]);
    first.header.set_type(MessageType::Acknowledgement);
    first.header.message_id = request.header.message_id;
    first.set_token(request.get_token().to_vec());
    // Later than the request was sent, so that only what asks for the next block is as late.
    let mut now = START + seconds(1);
    server.receive(1, &first.to_bytes().unwrap(), now);
    let waiting = server.send(&id, &Request::read(MODEL), now).unwrap();

    let mut blocks = 0;
    let lost = loop {
        while let Some((_, datagram)) = server.poll_transmit(now) {
            let packet = Packet::from_bytes(&datagram).unwrap();
            assert_eq!(uri(&packet), "3/0/9");
            assert_ne!(packet.get_token(), request.get_token());
            blocks += 1;
        }
        let events = events(&mut server);
        if !events.is_empty() {
            break events;
        }
        now = server.poll_timeout().unwrap();
        server.handle_timeout(now);
    };
    assert_eq!(blocks, 5);
    let [
        Event::Observed {
            id: failed, result, ..
        },
        Event::FellAsleep(asleep),
    ] = &lost[..]
    else {
        panic!("{lost:?}");
    };
    assert_eq!((*failed, *asleep), (observation, id));
    assert_eq!(result, &Err(RequestError::TimedOut));
    // It is not that the time is over.
    assert!(now < awake_until);

    assert_eq!(update(&mut server, &mut device, id, MORNING), ["3/0/1"]);
    assert_eq!(ended(&events(&mut server)), [(waiting, None)]);
}

#[test]
fn a_device_that_was_heard_since_it_was_asked_is_awake() {
    // The last transmission is within 45 seconds.
    let (mut server, mut device, id, now) = unanswered(START + seconds(50));
    let registration = server.by_id(&id).unwrap();
    assert_eq!(registration.awake_until, Some(START + seconds(50) + AWAKE));
    // The next waits for longer than that.
    assert!(answer_all(&mut server, &mut device, now).is_empty());
    let morning = now + seconds(1000);
    assert_eq!(update(&mut server, &mut device, id, morning), ["3/0/9"]);
}

#[test]
fn what_waits_goes_on_when_the_device_registers_again() {
    let (mut server, _, old) = asleep();
    let first = read(&mut server, &old, MODEL);
    let limited = Request::read(BATTERY).with_timeout(MORNING);
    let second = server.send(&old, &limited, NIGHT).unwrap();
    let observation = server.observe(&old, &BATTERY.into(), NIGHT).unwrap();

    // It has another address and another root now.
    let mut device = Device::new(2);
    let objects = "</lwm2m>;rt=\"oma.lwm2m\",</lwm2m/3/0>";
    device.send(RequestType::Post, &format!("/rd?{V1_1}"), objects);
    let asked = answer_all(&mut server, &mut device, MORNING);
    assert_eq!(asked, ["lwm2m/3/0/1", "lwm2m/3/0/9", "lwm2m/3/0/9"]);
    let new = server.by_endpoint("dev").unwrap().id;
    assert_ne!(new, old);
    let events = events(&mut server);
    assert!(matches!(&events[0], Event::Registered { id, replaced: Some(_), .. } if *id == new));
    // The observation is made too.
    let observed = events.iter().find_map(|event| match event {
        Event::Observed { id, result, .. } => Some((*id, result.is_ok())),
        _ => None,
    });
    assert_eq!(observed, Some((observation, true)));
    let ended = ended(&events);
    assert_eq!(ended, [(first, None), (second, None)]);
}

/// Lets any client have any name. The last digit of an address says who it is.
struct LastDigit;

impl Access<Address> for LastDigit {
    fn register(&mut self, _: &Address, parameters: &Register) -> Result<String, Refusal> {
        parameters.endpoint.clone().ok_or(Refusal::UnknownEndpoint)
    }

    fn owns(&mut self, from: &Address, registration: &Registration<Address>) -> bool {
        from % 10 == registration.address % 10
    }
}

#[test]
fn what_waits_goes_only_to_the_client_it_is_for() {
    // The same client from elsewhere, and another.
    for (address, is_same) in [(11, true), (2, false)] {
        let random = count as fn(&mut [u8]);
        let mut server = Server::with_access(Config::default(), random, LastDigit);
        let mut device = Device::new(1);
        let register = format!("/rd?{V1_1}");
        device.send(RequestType::Post, &register, OBJECTS);
        device.exchange(&mut server, START);
        let old = server.by_endpoint("dev").unwrap().id;
        server.handle_timeout(NIGHT);
        let write = Request::write(MODEL, [Node::new(MODEL, Value::String("secret".into()))]);
        let requests = [write, Request::read(BATTERY).with_timeout(MORNING)];
        let [first, second] = requests.map(|request| server.send(&old, &request, NIGHT).unwrap());
        events(&mut server);

        let mut next = Device::new(address);
        next.send(RequestType::Post, &register, OBJECTS);
        let asked = answer_all(&mut server, &mut next, MORNING);
        let happened = events(&mut server);
        let ended = ended(&happened);
        assert_eq!(ended.len(), 2);
        assert_eq!([ended[0].0, ended[1].0], [first, second]);
        if is_same {
            assert_eq!(asked, ["3/0/1", "3/0/9"]);
        } else {
            assert_eq!(asked, Vec::<String>::new());
            let error = Some(RequestError::NotRegistered);
            assert!(ended.iter().all(|(_, result)| *result == error));
            assert!(matches!(happened.last(), Some(Event::Registered { .. })));
            // The first does not get them back, and nothing more is said of them.
            device.send(RequestType::Post, &register, OBJECTS);
            let asked = answer_all(&mut server, &mut device, MORNING);
            assert_eq!(asked, Vec::<String>::new());
            let happened = events(&mut server);
            assert!(matches!(happened[..], [Event::Registered { .. }]));
        }
    }
}

#[test]
fn what_waits_goes_on_when_the_name_may_come_from_the_new_address() {
    let access = NamesByAddress::new(|from: &Address, name: &str| name == "dev" && *from != 3);
    let random = count as fn(&mut [u8]);
    let mut server = Server::with_access(Config::default(), random, access);
    let mut device = Device::new(1);
    let register = format!("/rd?{V1_1}");
    device.send(RequestType::Post, &register, OBJECTS);
    device.exchange(&mut server, START);
    let old = server.by_endpoint("dev").unwrap().id;
    server.handle_timeout(NIGHT);
    let request = server.send(&old, &Request::read(MODEL), NIGHT).unwrap();
    events(&mut server);

    // Refused, so nothing changes for the device.
    let mut other = Device::new(3);
    other.send(RequestType::Post, &register, OBJECTS);
    let asked = answer_all(&mut server, &mut other, MORNING);
    assert_eq!(asked, Vec::<String>::new());
    assert_eq!(events(&mut server), []);

    let mut moved = Device::new(2);
    moved.send(RequestType::Post, &register, OBJECTS);
    let asked = answer_all(&mut server, &mut moved, MORNING);
    assert_eq!(asked, ["3/0/1"]);
    assert_eq!(ended(&events(&mut server)), [(request, None)]);
}

/// A battery level with a sequence number, as the answer to one who observes it.
fn level() -> Packet {
    let mut level = content(0, "80");
    observe::set_sequence(&mut level, 1);
    level
}

/// The same with an observation, and one that is still to be made.
#[test]
fn requests_and_observations_go_on_together_or_end_together() {
    for (address, is_same) in [(11, true), (2, false)] {
        let random = count as fn(&mut [u8]);
        let mut server = Server::with_access(Config::default(), random, LastDigit);
        let mut device = Device::new(1);
        let register = format!("/rd?{V1_1}");
        device.send(RequestType::Post, &register, OBJECTS);
        device.exchange(&mut server, START);
        let old = server.by_endpoint("dev").unwrap().id;
        let observed = server.observe(&old, &BATTERY.into(), START).unwrap();
        let asked = device.asked(&mut server, START);
        device.respond(&mut server, &asked, level(), START);
        server.handle_timeout(NIGHT);
        let request = server.send(&old, &Request::read(MODEL), NIGHT).unwrap();
        let to_make = server.observe(&old, &MANUFACTURER.into(), NIGHT).unwrap();
        events(&mut server);

        let mut next = Device::new(address);
        next.send(RequestType::Post, &register, OBJECTS);
        let mut asked = Vec::new();
        for _ in 0..if is_same { 3 } else { 0 } {
            let request = next.asked(&mut server, MORNING);
            asked.push(uri(&request));
            next.transfers.respond(&request, level()).unwrap();
        }
        next.exchange(&mut server, MORNING);
        asked.sort();
        let happened = events(&mut server);
        let registered = |event: &_| matches!(event, Event::Registered { .. });
        let at = happened.iter().position(registered).unwrap();
        let mut ended = [0; 3];
        for event in &happened {
            match event {
                Event::Registered { .. } => {}
                Event::Answered { id, result, .. } if *id == request => {
                    assert_eq!(result.is_ok(), is_same);
                    ended[0] += 1;
                }
                Event::Observed { id, result, .. } if *id == to_make => {
                    assert_eq!(result.is_ok(), is_same);
                    ended[1] += 1;
                }
                Event::Notified { id, .. } if *id == observed && is_same => ended[2] += 1,
                Event::ObservationEnded { id, reason, .. } if *id == observed && !is_same => {
                    assert_eq!(*reason, ObservationEnd::NotRegistered);
                    ended[2] += 1;
                }
                other => panic!("{other:?}"),
            }
        }
        assert_eq!(ended, [1; 3]);
        if is_same {
            assert_eq!(asked, ["3/0/0", "3/0/1", "3/0/9"]);
        } else {
            assert_eq!(at, happened.len() - 1);
        }
    }
}

#[test]
fn what_waits_is_sent_and_read_in_the_format_the_device_has_when_it_wakes() {
    let (mut server, mut device, old) = asleep();
    let request = Request::read_composite([BATTERY]);
    server.send(&old, &request, NIGHT).unwrap();
    device.send(
        RequestType::Post,
        &format!("/rd?{V1_1}"),
        "</>;ct=110,</3/0>",
    );
    let asked = device.asked(&mut server, MORNING);
    assert_eq!(asked.payload, br#"[{"n":"/3/0/9"}]"#);
    // The answer does not say its format, so it is the one that was asked for.
    let mut answer = common::response(ResponseType::Content);
    answer.payload = br#"[{"n":"/3/0/9","v":80}]"#.to_vec();
    device.respond(&mut server, &asked, answer, MORNING);
    let Some(Event::Answered { result, .. }) = events(&mut server).pop() else {
        panic!("no answer");
    };
    let expected = Node::new(BATTERY, Value::Integer(80));
    assert_eq!(result.unwrap().content, Content::Nodes(vec![expected]));
}

#[test]
fn what_goes_on_with_a_new_registration_has_the_usual_time() {
    let (mut server, mut device, old) = asleep();
    let request = read(&mut server, &old, MODEL);
    let objects = format!("/rd?{V1_1}");
    device.send(RequestType::Post, &objects, OBJECTS);
    let asked = device.asked(&mut server, MORNING);
    // The device has it, and never answers.
    device.transfers.acknowledge(&asked);
    device.exchange(&mut server, MORNING);
    events(&mut server);
    server.handle_timeout(MORNING + seconds(119));
    assert_eq!(ended(&events(&mut server)), []);
    server.handle_timeout(MORNING + seconds(120));
    let timed_out = (request, Some(RequestError::TimedOut));
    assert_eq!(ended(&events(&mut server)), [timed_out]);
}

#[test]
fn what_waits_ends_with_the_registration() {
    let (mut server, _, id) = asleep();
    let request = read(&mut server, &id, MODEL);
    let expires_at = server.by_id(&id).unwrap().expires_at.unwrap();
    server.handle_timeout(expires_at);
    let events = events(&mut server);
    let not_registered = (request, Some(RequestError::NotRegistered));
    assert_eq!(ended(&events), [not_registered]);
    assert!(matches!(events.last(), Some(Event::Expired(_))));
}

#[test]
fn another_at_the_address_does_not_end_what_waits() {
    let (mut server, mut device, id) = asleep();
    let first = read(&mut server, &id, MODEL);
    let mut other = Device::new(1);
    other.transfers = lwm2m_core::blockwise::Transfers::new(Default::default(), 0x7000_0000);
    other.send(RequestType::Post, "/rd?ep=other&lt=0&lwm2m=1.1", OBJECTS);
    assert!(answer_all(&mut server, &mut other, NIGHT).is_empty());
    let second = read(&mut server, &id, BATTERY);
    assert_eq!(server.poll_transmit(NIGHT), None);
    assert_eq!(ended(&events(&mut server)), []);

    device.address = 2;
    let asked = update(&mut server, &mut device, id, MORNING);
    assert_eq!(asked, ["3/0/1", "3/0/9"]);
    let ended = ended(&events(&mut server));
    assert_eq!(ended, [(first, None), (second, None)]);
}

/// A device that sleeps, with its battery observed. Also gives the request.
fn observed() -> (TestServer, Device, RegistrationId, ObservationId, Packet) {
    let (mut server, mut device, id) = registered();
    let observation = server.observe(&id, &BATTERY.into(), START).unwrap();
    let request = device.asked(&mut server, START);
    let mut level = content(0, "80");
    observe::set_sequence(&mut level, 1);
    device.respond(&mut server, &request, level, START);
    server.handle_timeout(NIGHT);
    events(&mut server);
    (server, device, id, observation, request)
}

#[test]
fn a_device_is_told_to_stop_when_it_wakes() {
    for address in [1, 2] {
        let (mut server, mut device, id, observation, request) = observed();
        server.stop_observing(observation);
        assert_eq!(server.poll_transmit(NIGHT), None);
        // The same can be observed again at once, which waits behind it.
        server.observe(&id, &BATTERY.into(), NIGHT).unwrap();

        device.address = address;
        device.send(RequestType::Post, &format!("/rd/{id}"), "");
        let cancel = device.asked(&mut server, MORNING);
        assert_eq!(observe::action(&cancel), Some(Action::Deregister));
        assert_eq!(cancel.get_token(), request.get_token());
        device.transfers.respond(&cancel, content(0, "80")).unwrap();
        let again = device.asked(&mut server, MORNING);
        assert_eq!(observe::action(&again), Some(Action::Register));
        assert_ne!(again.get_token(), request.get_token());
    }
}

#[test]
fn a_request_behind_an_unacknowledged_cancel_is_not_sent_once_the_device_sleeps() {
    let (mut server, mut device, id, observation, _) = observed();
    assert!(update(&mut server, &mut device, id, MORNING).is_empty());
    events(&mut server);
    server.stop_observing(observation);
    // So late that the device sleeps when the cancel is given up.
    let mut now = MORNING + seconds(80);
    let request = server.send(&id, &Request::read(MODEL), now).unwrap();

    loop {
        while let Some((_, datagram)) = server.poll_transmit(now) {
            let packet = Packet::from_bytes(&datagram).unwrap();
            assert_eq!(observe::action(&packet), Some(Action::Deregister));
        }
        let next = server.poll_timeout().unwrap();
        if next > MORNING + seconds(1000) {
            break;
        }
        now = next;
        server.handle_timeout(now);
    }
    assert!(now > MORNING + AWAKE);
    assert_eq!(events(&mut server), [Event::FellAsleep(id)]);

    let now = MORNING + seconds(80 + 247);
    assert_eq!(update(&mut server, &mut device, id, now), ["3/0/1"]);
    assert_eq!(ended(&events(&mut server)), [(request, None)]);
}

#[test]
fn a_request_waits_for_the_answer_to_the_one_before_it() {
    // LwM2M Transport 1.1, section 6.5.
    for (query, waits) in [(V1_1, true), ("ep=dev&lt=86400&lwm2m=1.1", false)] {
        for is_answered in [true, false] {
            let mut server = server_with(Config::default());
            let mut device = Device::new(1);
            let id = device.register(&mut server, query, OBJECTS);
            let [first, _] = [MODEL, MANUFACTURER]
                .map(|path| server.send(&id, &Request::read(path), START).unwrap());
            let asked = device.asked(&mut server, START);
            device.transfers.acknowledge(&asked);
            let next = device.exchange(&mut server, START);
            assert_eq!(next.is_empty(), waits);
            if !waits {
                continue;
            }
            events(&mut server);
            if is_answered {
                device.transfers.respond(&asked, content(0, "80")).unwrap();
                assert_eq!(answer_all(&mut server, &mut device, START), ["3/0/0"]);
                continue;
            }
            // The answer never comes. That is known after a while, and the device sleeps by the time
            // that the next may go.
            server.handle_timeout(START + seconds(120));
            let timed_out = Some(RequestError::TimedOut);
            assert_eq!(ended(&events(&mut server)), [(first, timed_out)]);
            let awake = START + seconds(200);
            assert!(update(&mut server, &mut device, id, awake).is_empty());
            assert_eq!(server.poll_timeout(), Some(START + seconds(247)));
            server.handle_timeout(START + seconds(247));
            let later = START + seconds(247);
            assert_eq!(answer_all(&mut server, &mut device, later), ["3/0/0"]);
        }
    }
}

#[test]
fn an_observation_is_made_when_the_device_wakes_and_ends_with_its_registration() {
    let (mut server, mut device, id) = asleep();
    let observation = server.observe(&id, &BATTERY.into(), NIGHT).unwrap();
    device.send(RequestType::Post, &format!("/rd/{id}"), "");
    let request = device.asked(&mut server, MORNING);
    assert_eq!(observe::action(&request), Some(Action::Register));
    let mut level = content(0, "80");
    observe::set_sequence(&mut level, 1);
    device.respond(&mut server, &request, level, MORNING);
    let observed = events(&mut server).pop();
    assert!(matches!(
        observed,
        Some(Event::Observed { result: Ok(_), .. })
    ));

    server.remove(&id, MORNING);
    let ended = events(&mut server);
    let [Event::ObservationEnded { id, reason, .. }] = &ended[..] else {
        panic!("{ended:?}");
    };
    assert_eq!((*id, reason), (observation, &ObservationEnd::NotRegistered));
}

#[test]
fn an_update_can_turn_queue_mode_on_and_off() {
    let mut server = server_with(Config::default());
    let mut device = Device::new(1);
    // From LwM2M 1.1 on an Update cannot turn it off.
    let id = device.register(&mut server, "ep=dev&lt=86400&lwm2m=1.0&b=U", OBJECTS);
    let update = |server: &mut TestServer, device: &mut Device, binding, now| {
        let uri = format!("/rd/{id}?b={binding}");
        device.send(RequestType::Post, &uri, "");
        answer_all(server, device, now)
    };
    update(&mut server, &mut device, "UQ", START);
    events(&mut server);
    server.handle_timeout(NIGHT);
    assert_eq!(events(&mut server), [Event::FellAsleep(id)]);
    read(&mut server, &id, MODEL);

    let asked = update(&mut server, &mut device, "U", MORNING);
    assert_eq!(asked, ["3/0/1"]);
    let events = events(&mut server);
    assert_eq!(events[..2], [Event::Updated(id), Event::Awoke(id)]);
    server.handle_timeout(MORNING * 2);
    let is_asleep = server.by_id(&id).map(Registration::is_asleep);
    assert_eq!(is_asleep, Some(false));
}

#[test]
fn a_device_that_sleeps_has_a_limited_number_of_requests() {
    let (mut server, _, id) = asleep();
    for _ in 0..Config::default().max_requests {
        read(&mut server, &id, MODEL);
    }
    let result = server.send(&id, &Request::read(MODEL), NIGHT);
    assert_eq!(result, Err(RequestError::TooManyRequests));
}
