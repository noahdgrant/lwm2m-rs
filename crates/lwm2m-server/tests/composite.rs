//! Several paths in one observation. A device keeps one large answer to all composite operations,
//! so these are also about two that meet.

mod common;

use std::{collections::VecDeque, time::Duration};

use common::{Device, START, TestServer, content, events, response, seconds, server_with};
use lwm2m_core::{
    blockwise::{Event as Received, Failure},
    coap::{CoapOption, MessageClass, MessageType, Packet, RequestType, ResponseType},
    data::{DataFormat, DecodeOptions, Node, Value},
    observe::{self, Action},
    path::Path,
};
use lwm2m_server::{
    Answer, Config, Content, Event, ObservationEnd, ObservationId, Observe, RegistrationId,
    Request, RequestError,
};

const OBJECTS: &str = "</1/0>,</3/0>,</5/0>";
const NAME: &str = "ep=dev&lt=600&lwm2m=1.1";
const BATTERY: Path = Path::Resource(3, 0, 9);
const ZONE: Path = Path::Resource(3, 0, 14);
const LIFETIME: Path = Path::Resource(1, 0, 1);
const JSON: u16 = 110;
const LARGE: usize = 3000;

fn registered(config: Config) -> (TestServer, Device, RegistrationId) {
    let mut server = server_with(config);
    let mut device = Device::new(1);
    let id = device.register(&mut server, NAME, OBJECTS);
    events(&mut server);
    (server, device, id)
}

fn both() -> Observe {
    Observe::composite([ZONE, BATTERY]).with_format(DataFormat::SenmlJson)
}

/// A battery level, and a zone of this many letters.
fn values(level: u8, letter: char, length: usize) -> Packet {
    let zone = letter.to_string().repeat(length);
    let text = format!(r#"[{{"n":"/3/0/9","v":{level}}},{{"n":"/3/0/14","vs":"{zone}"}}]"#);
    content(JSON, text)
}

fn nodes(level: u8, letter: char, length: usize) -> Content {
    Content::Nodes(vec![
        Node::new(BATTERY, Value::Integer(level.into())),
        Node::new(ZONE, letter.to_string().repeat(length).into()),
    ])
}

fn numbered(mut packet: Packet, sequence: u32) -> Packet {
    observe::set_sequence(&mut packet, sequence);
    packet
}

/// Of a device whose battery and zone are observed. Also gives the request.
fn observed() -> (TestServer, Device, RegistrationId, ObservationId, Packet) {
    let (mut server, mut device, id) = registered(Config::default());
    let observation = server.observe(&id, &both(), START).unwrap();
    let request = device.asked(&mut server, START);
    let first = numbered(values(80, 'a', 1), 1);
    device.respond(&mut server, &request, first, START);
    assert_eq!(results(&mut server), [Ok(nodes(80, 'a', 1))]);
    (server, device, id, observation, request)
}

fn content_of(result: Result<Answer, RequestError>) -> Result<Content, RequestError> {
    result.map(|answer| answer.content)
}

/// What came of requests and observations, in order.
fn results(server: &mut TestServer) -> Vec<Result<Content, RequestError>> {
    let result = |event| match event {
        Event::Observed { result, .. }
        | Event::Notified { result, .. }
        | Event::Answered { result, .. } => content_of(result),
        other => panic!("{other:?}"),
    };
    events(server).into_iter().map(result).collect()
}

fn notify(server: &mut TestServer, device: &mut Device, request: &Packet, mut packet: Packet) {
    packet.set_token(request.get_token().to_vec());
    packet.header.set_type(MessageType::Confirmable);
    device.transfers.send(packet).unwrap();
    device.exchange(server, START);
}

fn requests(received: Vec<Received>) -> Vec<Packet> {
    let request = |event| match event {
        Received::Request(request) => Some(request),
        _ => None,
    };
    received.into_iter().filter_map(request).collect()
}

fn paths(request: &Packet) -> Vec<Path> {
    let options = DecodeOptions::default();
    let paths = DataFormat::SenmlJson.decode_paths(&request.payload, options);
    paths.unwrap()
}

#[test]
fn several_paths_are_observed_with_one_request_until_the_application_stops() {
    let (mut server, mut device, _, observation, request) = observed();
    let fetch = MessageClass::Request(RequestType::Fetch);
    assert_eq!(request.header.code, fetch);
    assert_eq!(observe::action(&request), Some(Action::Register));
    assert_eq!(paths(&request), [BATTERY, ZONE]);

    notify(
        &mut server,
        &mut device,
        &request,
        numbered(values(79, 'b', 1), 2),
    );
    // One that comes late is not the newest.
    notify(
        &mut server,
        &mut device,
        &request,
        numbered(values(80, 'a', 1), 1),
    );
    assert_eq!(results(&mut server), [Ok(nodes(79, 'b', 1))]);

    // LwM2M Core 1.1, section 6.4.5, and RFC 7641, section 3.6.
    server.stop_observing(observation);
    let cancel = device.asked(&mut server, START);
    assert_eq!(cancel.header.code, fetch);
    assert_eq!(observe::action(&cancel), Some(Action::Deregister));
    assert_eq!(cancel.get_token(), request.get_token());
    assert_eq!(paths(&cancel), [BATTERY, ZONE]);
    device.respond(&mut server, &cancel, values(79, 'b', 1), START);
    assert_eq!(results(&mut server), []);
}

#[test]
fn a_device_has_one_composite_observation_at_a_time() {
    let (mut server, mut device, id, first, _) = observed();
    let other = Observe::composite([LIFETIME]);
    let result = server.observe(&id, &other, START);
    assert_eq!(result, Err(RequestError::CompositeObserved(first)));
    let same = Observe::composite([BATTERY, ZONE, BATTERY]).with_format(DataFormat::SenmlJson);
    let result = server.observe(&id, &same, START);
    assert_eq!(result, Err(RequestError::AlreadyObserved(first)));
    assert_eq!(server.poll_transmit(START), None);

    // Those of one path are beside it, and those of other devices.
    server.observe(&id, &BATTERY.into(), START).unwrap();
    device.asked(&mut server, START);
    let next = Device::new(2).register(&mut server, "ep=next&lt=600&lwm2m=1.1", OBJECTS);
    server.observe(&next, &other, START).unwrap();

    server.stop_observing(first);
    server.observe(&id, &other, START).unwrap();
}

#[test]
fn an_observation_is_cancelled_once_no_composite_read_is_under_way() {
    let (mut server, mut device, id, observation, _) = observed();
    let read = Request::read_composite([ZONE]).with_format(DataFormat::SenmlJson);
    server.send(&id, &read, START).unwrap();
    let asked = device.asked(&mut server, START);
    server.stop_observing(observation);
    assert_eq!(device.exchange(&mut server, START), []);
    device.transfers.respond(&asked, values(2, 'c', 1)).unwrap();
    let cancel = requests(device.exchange(&mut server, START));
    assert_eq!(observe::action(&cancel[0]), Some(Action::Deregister));
}

#[test]
fn an_observation_ends_when_the_device_lists_none_of_its_paths() {
    let (mut server, mut device, id) = registered(Config::default());
    let what = Observe::composite([BATTERY, LIFETIME]).with_format(DataFormat::SenmlJson);
    let observation = server.observe(&id, &what, START).unwrap();
    let request = device.asked(&mut server, START);
    let answer = |sequence| numbered(content(JSON, r#"[{"n":"/3/0/9","v":80}]"#), sequence);
    device.respond(&mut server, &request, answer(9), START);
    events(&mut server);

    // It has another address, and one of the two objects.
    let mut device = Device::new(2);
    device.send(RequestType::Post, &format!("/rd?{NAME}"), "</3/0>");
    let again = device.asked(&mut server, START);
    assert_ne!(again.get_token(), request.get_token());
    assert_eq!(paths(&again), [LIFETIME, BATTERY]);
    device.respond(&mut server, &again, answer(1), START);
    let happened = events(&mut server);
    let [Event::Registered { .. }, Event::Notified { id, result, .. }] = &happened[..] else {
        panic!("{happened:?}");
    };
    assert!(*id == observation && result.is_ok());

    device.send(RequestType::Post, &format!("/rd?{NAME}"), "</5/0>");
    assert_eq!(requests(device.exchange(&mut server, START)), []);
    assert!(matches!(
        &events(&mut server)[..],
        [
            Event::ObservationEnded {
                reason: ObservationEnd::NotListed,
                ..
            },
            Event::Registered { .. }
        ]
    ));
}

#[derive(Clone, Copy, Debug)]
enum Kind {
    Observed,
    Read,
}
use Kind::{Observed, Read};

/// The letter of the zone in a body. The next body has another, and one of the other kind too.
fn letter(kind: Kind, body: u8) -> char {
    let first = match kind {
        Observed => b'A',
        Read => b'a',
    };
    char::from(first + body % 26)
}

/// What a [`Forgetful`] device says with this body.
fn said(kind: Kind, body: u8, length: usize) -> Result<Content, RequestError> {
    Ok(nodes(body, letter(kind, body), length))
}

/// A device that keeps the last large body of all composite operations and no other, as those of
/// Californium do. Leshan's client is one.
struct Forgetful {
    server: TestServer,
    id: RegistrationId,
    /// Whether its blocks have an ETag option.
    tags: bool,
    kept: Vec<u8>,
    /// The ETag of that.
    tag: u8,
    /// How many it has said.
    bodies: u8,
    /// The token of the request that observes it.
    token: Vec<u8>,
    /// What is on its way to the server.
    up: VecDeque<Vec<u8>>,
    message_id: u16,
}

impl Forgetful {
    fn new(tags: bool) -> Self {
        let (server, _, id) = registered(Config::default());
        Self {
            server,
            id,
            tags,
            kept: vec![],
            tag: 0,
            bodies: 0,
            token: vec![],
            up: VecDeque::new(),
            message_id: 0x5000,
        }
    }

    /// The first block of a new body, or all of it.
    fn begin(&mut self, kind: Kind, length: usize) -> Packet {
        self.bodies += 1;
        let packet = values(self.bodies, letter(kind, self.bodies), length);
        if packet.payload.len() <= 1024 {
            return packet;
        }
        self.kept = packet.payload;
        self.tag = self.bodies;
        self.block(0)
    }

    fn block(&self, num: usize) -> Packet {
        let Some(rest) = self.kept.get(num * 1024..) else {
            return response(ResponseType::BadOption);
        };
        let more = rest.len() > 1024;
        let mut packet = content(JSON, &rest[..rest.len().min(1024)]);
        packet.add_option(
            CoapOption::Block2,
            vec![(num as u8) << 4 | u8::from(more) << 3 | 6],
        );
        if self.tags {
            packet.add_option(CoapOption::ETag, vec![self.tag]);
        }
        packet
    }

    fn notify(&mut self, length: usize) {
        let packet = self.begin(Observed, length);
        let mut packet = numbered(packet, self.bodies.into());
        packet.set_token(self.token.clone());
        packet.header.set_type(MessageType::Confirmable);
        self.message_id += 1;
        packet.header.message_id = self.message_id;
        self.up.push_back(packet.to_bytes().unwrap());
    }

    fn observe(&mut self) -> ObservationId {
        self.server.observe(&self.id, &both(), START).unwrap()
    }

    fn read(&mut self) {
        let read = Request::read_composite([BATTERY, ZONE]).with_format(DataFormat::SenmlJson);
        self.server.send(&self.id, &read, START).unwrap();
    }

    /// Takes a datagram of the server and answers it. Returns whether there was one.
    fn answer(&mut self, length: usize, now: Duration) -> bool {
        let Some((_, datagram)) = self.server.poll_transmit(now) else {
            return false;
        };
        let request = Packet::from_bytes(&datagram).unwrap();
        if request.header.code == MessageClass::Request(RequestType::Fetch) {
            self.respond(&request, length);
        }
        true
    }

    /// The composite requests that the server sends now.
    fn asked(&mut self) -> Vec<Packet> {
        std::iter::from_fn(|| self.server.poll_transmit(START))
            .map(|(_, datagram)| Packet::from_bytes(&datagram).unwrap())
            .filter(|packet| packet.header.code == MessageClass::Request(RequestType::Fetch))
            .collect()
    }

    fn respond(&mut self, request: &Packet, length: usize) {
        let block = request.get_first_option(CoapOption::Block2);
        let num = block.map_or(0, |block| block.last().map_or(0, |byte| byte >> 4));
        let mut answer = match (num, observe::action(request)) {
            (0, Some(Action::Register)) => {
                self.token = request.get_token().to_vec();
                let first = self.begin(Observed, length);
                numbered(first, self.bodies.into())
            }
            (0, _) => self.begin(Read, length),
            (num, _) => self.block(num.into()),
        };
        answer.set_token(request.get_token().to_vec());
        answer.header.set_type(MessageType::Acknowledgement);
        answer.header.message_id = request.header.message_id;
        self.up.push_back(answer.to_bytes().unwrap());
    }

    fn deliver(&mut self, now: Duration) -> bool {
        let Some(datagram) = self.up.pop_front() else {
            return false;
        };
        self.server.receive(1, &datagram, now);
        true
    }

    /// Passes all there is, with the answers to new requests this long.
    fn exchange(&mut self, length: usize) -> Vec<Result<Content, RequestError>> {
        while self.deliver(START) || self.answer(length, START) {}
        results(&mut self.server)
    }
}

fn lost(failure: Failure) -> Result<Content, RequestError> {
    Err(RequestError::Transfer(failure))
}

#[test]
fn what_is_large_and_has_no_tag_is_said_to_be_lost() {
    let mut device = Forgetful::new(false);
    // While nothing is observed there is one large answer at a time.
    device.read();
    assert_eq!(device.exchange(LARGE), [said(Read, 1, LARGE)]);

    device.observe();
    assert_eq!(device.exchange(LARGE), [lost(Failure::Untagged)]);
    let observation = device.observe();
    assert_eq!(device.exchange(1).pop(), Some(said(Observed, 3, 1)));
    device.notify(LARGE);
    assert_eq!(device.exchange(1), [lost(Failure::Untagged)]);
    // It goes on.
    device.notify(1);
    assert_eq!(device.exchange(1), [said(Observed, 5, 1)]);
    device.read();
    assert_eq!(device.exchange(LARGE), [lost(Failure::Untagged)]);
    device.read();
    assert_eq!(device.exchange(1), [said(Read, 7, 1)]);

    // The device may not have heard of the end.
    device.server.stop_observing(observation);
    device.exchange(1);
    device.read();
    assert_eq!(device.exchange(LARGE), [lost(Failure::Untagged)]);
}

#[test]
fn a_device_that_was_observed_is_still_not_trusted_at_another_address() {
    let (mut server, _, id, observation, _) = observed();
    server.stop_observing(observation);
    let mut device = Device::new(2);
    let update = format!("/rd/{id}");
    let updated = device.ask(&mut server, RequestType::Post, &update, "", START);
    assert_eq!(updated.header.get_code(), "2.04");
    events(&mut server);

    let read = Request::read_composite([ZONE]).with_format(DataFormat::SenmlJson);
    server.send(&id, &read, START).unwrap();
    while let Some((to, datagram)) = server.poll_transmit(START) {
        let request = Packet::from_bytes(&datagram).unwrap();
        let mut first = values(1, 'b', LARGE);
        first.payload.truncate(1024);
        first.add_option(CoapOption::Block2, vec![0b1110]);
        first.header.set_type(MessageType::Acknowledgement);
        first.header.message_id = request.header.message_id;
        first.set_token(request.get_token().to_vec());
        server.receive(to, &first.to_bytes().unwrap(), START);
    }
    assert_eq!(results(&mut server), [lost(Failure::Untagged)]);
}

#[test]
fn a_composite_read_and_the_rest_of_a_large_notification_wait_for_each_other() {
    let mut device = Forgetful::new(true);
    device.observe();
    device.exchange(1);
    device.notify(LARGE);
    device.deliver(START);
    device.read();
    let rest = device.asked();
    assert!(matches!(&rest[..], [rest] if rest.get_first_option(CoapOption::Block2).is_some()));
    device.respond(&rest[0], LARGE);
    let expected = [said(Observed, 2, LARGE), said(Read, 3, LARGE)];
    assert_eq!(device.exchange(LARGE), expected);

    device.read();
    let read = device.asked();
    device.notify(LARGE);
    device.deliver(START);
    assert_eq!(device.asked(), []);
    assert_eq!(read.len(), 1);
    device.respond(&read[0], 1);
    let expected = [said(Read, 5, 1), said(Observed, 4, LARGE)];
    assert_eq!(device.exchange(LARGE), expected);
}

#[test]
fn a_large_notification_that_takes_the_place_of_a_composite_read_is_not_mixed_with_it() {
    let mut device = Forgetful::new(true);
    device.observe();
    device.exchange(1);
    device.read();
    // The server has the first block of the read, and asks for the next.
    assert!(device.answer(LARGE, START) && device.deliver(START));
    device.notify(LARGE);
    let results = device.exchange(LARGE);
    assert_eq!(results, [lost(Failure::Changed), said(Observed, 3, LARGE)]);
    // And both work when they do not meet.
    device.read();
    assert_eq!(device.exchange(LARGE), [said(Read, 4, LARGE)]);
}

/// Whatever is lost, late or repeated, the application has what the device said, or an error.
#[test]
fn values_are_never_put_together_from_two() {
    let mut whole = 0;
    let mut failed = 0;
    for seed in 1..400_u64 {
        let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        let mut below = |limit: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % limit
        };
        let mut device = Forgetful::new(seed % 4 != 0);
        let mut now = START;
        device.observe();
        for _ in 0..150 {
            let length = [1, 1500, LARGE][below(3) as usize];
            match below(12) {
                0 if !device.token.is_empty() && device.bodies < 250 => device.notify(length),
                1 => match device.server.send(
                    &device.id,
                    &Request::read_composite([BATTERY, ZONE]).with_format(DataFormat::SenmlJson),
                    now,
                ) {
                    Ok(_) | Err(RequestError::TooManyRequests) => {}
                    Err(error) => panic!("{error}"),
                },
                // Lost, late and repeated.
                2 => drop(device.up.pop_front()),
                3 => device.up.rotate_left(usize::from(device.up.len() > 1)),
                4 => device.up.extend(device.up.front().cloned()),
                5 => {
                    now += seconds(below(4));
                    device.server.handle_timeout(now);
                }
                6..9 => drop(device.answer(length, now)),
                _ => drop(device.deliver(now)),
            }
            for event in events(&mut device.server) {
                let (result, kind) = match event {
                    Event::Observed { result, .. } | Event::Notified { result, .. } => {
                        (content_of(result), Observed)
                    }
                    Event::Answered { result, .. } => (content_of(result), Read),
                    _ => continue,
                };
                let Ok(Content::Nodes(nodes)) = result else {
                    failed += 1;
                    continue;
                };
                let [
                    Node {
                        value: Value::Integer(body),
                        ..
                    },
                    Node {
                        value: Value::String(zone),
                        ..
                    },
                ] = &nodes[..]
                else {
                    panic!("{nodes:?}");
                };
                assert!([1, 1500, LARGE].contains(&zone.len()), "{}", zone.len());
                let letter = letter(kind, *body as u8);
                assert!(zone.chars().all(|own| own == letter), "seed {seed}");
                whole += usize::from(zone.len() > 1);
            }
        }
    }
    assert!(
        whole > 200 && failed > 200,
        "{whole} whole, {failed} failed"
    );
}
