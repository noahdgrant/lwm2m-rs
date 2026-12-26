//! Several paths in one observation. A device keeps one large answer to all composite operations,
//! so these are also about two that meet.

mod common;

use std::{
    collections::{BTreeMap, VecDeque},
    time::Duration,
};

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

/// The format is one that the device lists when it is asked, not when the application asks.
#[test]
fn values_without_a_content_format_are_in_the_one_that_was_asked_for() {
    let (mut server, mut device, id) = registered(Config::default());
    server.send(&id, &Request::read(LIFETIME), START).unwrap();
    let read = device.asked(&mut server, START);
    let what = Observe::composite([BATTERY, ZONE]);
    server.observe(&id, &what, START).unwrap();
    let objects = "</>;ct=110,</1/0>,</3/0>";
    device.send(RequestType::Post, &format!("/rd/{id}"), objects);
    device.exchange(&mut server, START);
    device.transfers.respond(&read, content(0, "600")).unwrap();
    let request = requests(device.exchange(&mut server, START)).remove(0);
    let format = request.get_first_option(CoapOption::ContentFormat);
    assert_eq!(format, Some(&vec![110]));
    events(&mut server);

    let bare = |level, sequence| {
        let mut packet = numbered(values(level, 'a', 1), sequence);
        packet.clear_option(CoapOption::ContentFormat);
        packet
    };
    device.respond(&mut server, &request, bare(80, 1), START);
    notify(&mut server, &mut device, &request, bare(79, 2));
    let expected = [Ok(nodes(80, 'a', 1)), Ok(nodes(79, 'a', 1))];
    assert_eq!(results(&mut server), expected);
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

/// What a [`Forgetful`] device answers an Observe-Composite with.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Says {
    /// The values, and it observes them.
    Observes,
    /// The values without the Observe option (RFC 7641, section 4.1).
    Reads,
    /// 4.05.
    Refuses,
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
    /// The tokens of the requests that observe it, the last first.
    tokens: Vec<Vec<u8>>,
    /// What is on its way to the server.
    up: VecDeque<Vec<u8>>,
    /// What it answered each message with, and the token of each notification it sent.
    answered: BTreeMap<u16, Vec<u8>>,
    notified: BTreeMap<u16, Vec<u8>>,
    /// What it does when it is asked to be observed.
    says: Says,
    message_id: u16,
}

impl Forgetful {
    fn new(tags: bool) -> Self {
        Self::with(tags, Config::default())
    }

    fn with(tags: bool, config: Config) -> Self {
        let (server, _, id) = registered(config);
        Self {
            server,
            id,
            tags,
            kept: vec![],
            tag: 0,
            bodies: 0,
            tokens: vec![],
            up: VecDeque::new(),
            answered: BTreeMap::new(),
            notified: BTreeMap::new(),
            says: Says::Observes,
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
        self.say(numbered(packet, self.bodies.into()));
    }

    /// Ends the observation with this, which has no sequence number (RFC 7641, section 4.2).
    fn end(&mut self, packet: Packet) {
        self.say(packet);
        self.tokens.remove(0);
    }

    fn say(&mut self, mut packet: Packet) {
        packet.set_token(self.tokens[0].clone());
        packet.header.set_type(MessageType::Confirmable);
        self.message_id += 1;
        packet.header.message_id = self.message_id;
        (self.notified).insert(self.message_id, self.tokens[0].clone());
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
        self.take(&datagram, length);
        true
    }

    fn take(&mut self, datagram: &[u8], length: usize) {
        let packet = Packet::from_bytes(datagram).unwrap();
        let id = packet.header.message_id;
        if packet.header.code == MessageClass::Request(RequestType::Fetch) {
            self.respond(&packet, length);
        } else if packet.header.get_type() == MessageType::Reset {
            let token = self.notified.get(&id);
            self.tokens.retain(|other| Some(other) != token);
        }
    }

    /// Whether what the server sends next ends the observation. That is lost.
    fn cancel_is_lost(&mut self) -> bool {
        let asked = self.asked();
        matches!(&asked[..], [cancel] if observe::action(cancel) == Some(Action::Deregister))
    }

    /// The composite requests that the server sends now.
    fn asked(&mut self) -> Vec<Packet> {
        std::iter::from_fn(|| self.server.poll_transmit(START))
            .map(|(_, datagram)| Packet::from_bytes(&datagram).unwrap())
            .filter(|packet| packet.header.code == MessageClass::Request(RequestType::Fetch))
            .collect()
    }

    fn respond(&mut self, request: &Packet, length: usize) {
        let id = request.header.message_id;
        if let Some(answer) = self.answered.get(&id) {
            return self.up.push_back(answer.clone());
        }
        let block = request.get_first_option(CoapOption::Block2);
        let num = block.map_or(0, |block| block.last().map_or(0, |byte| byte >> 4));
        let token = request.get_token().to_vec();
        let mut answer = match (num, observe::action(request)) {
            (0, Some(Action::Register)) => match self.says {
                Says::Observes => {
                    self.tokens.insert(0, token.clone());
                    let first = self.begin(Observed, length);
                    numbered(first, self.bodies.into())
                }
                Says::Reads => self.begin(Observed, length),
                Says::Refuses => response(ResponseType::MethodNotAllowed),
            },
            (0, action) => {
                if action.is_some() {
                    self.tokens.retain(|other| *other != token);
                }
                self.begin(Read, length)
            }
            (num, _) => self.block(num.into()),
        };
        answer.set_token(token);
        answer.header.set_type(MessageType::Acknowledgement);
        answer.header.message_id = id;
        let answer = answer.to_bytes().unwrap();
        self.answered.insert(id, answer.clone());
        self.up.push_back(answer);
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
    assert_eq!(device.exchange(1).pop(), Some(said(Observed, 4, 1)));
    device.notify(LARGE);
    assert_eq!(device.exchange(1), [lost(Failure::Untagged)]);
    // It goes on.
    device.notify(1);
    assert_eq!(device.exchange(1), [said(Observed, 6, 1)]);
    device.read();
    assert_eq!(device.exchange(LARGE), [lost(Failure::Untagged)]);
    device.read();
    assert_eq!(device.exchange(1), [said(Read, 8, 1)]);

    // Until the device confirms the end it may still notify.
    device.server.stop_observing(observation);
    assert!(device.cancel_is_lost());
    device.read();
    // The cancellation is sent again, and answered.
    let timeout = device.server.poll_timeout().unwrap();
    device.server.handle_timeout(timeout);
    while device.deliver(timeout) || device.answer(LARGE, timeout) {}
    assert_eq!(results(&mut device.server), [said(Read, 10, LARGE)]);
}

/// RFC 7641, sections 3.6 and 4.1.
#[test]
fn large_composite_reads_work_when_the_device_does_not_observe_or_not_any_more() {
    for says in [Says::Observes, Says::Reads, Says::Refuses] {
        let mut device = Forgetful::new(false);
        device.says = says;
        let observation = device.observe();
        let length = if says == Says::Observes { 1 } else { LARGE };
        let mut happened = Vec::new();
        while device.deliver(START) || device.answer(length, START) {}
        for event in events(&mut device.server) {
            if let Event::Observed { result, .. } = event {
                happened.push(content_of(result));
            }
        }
        match says {
            Says::Observes => {
                assert_eq!(happened, [said(Observed, 1, 1)]);
                device.server.stop_observing(observation);
                assert_eq!(device.exchange(LARGE), []);
                assert!(device.tokens.is_empty());
            }
            Says::Reads => assert_eq!(happened, [said(Observed, 1, LARGE)]),
            Says::Refuses => assert!(matches!(happened[..], [Err(RequestError::Refused { .. })])),
        }
        device.read();
        let read = device.exchange(LARGE);
        assert_eq!(read, [said(Read, device.bodies, LARGE)], "{says:?}");
    }
}

/// RFC 7641, section 4.2.
#[test]
fn large_composite_reads_work_when_the_device_has_ended_the_observation() {
    let mut device = Forgetful::new(false);
    device.observe();
    device.exchange(1);
    device.end(response(ResponseType::NotFound));
    device.deliver(START);
    let ended = events(&mut device.server);
    assert!(matches!(ended[..], [Event::ObservationEnded { .. }]));
    device.read();
    assert_eq!(device.exchange(LARGE), [said(Read, 2, LARGE)]);
}

/// The first block of its answer may be from before the last notifications, and the rest not.
#[test]
fn a_composite_read_is_not_mixed_when_the_device_ends_the_observation_meanwhile() {
    // The answer is lost, and then repeated.
    let mut device = Forgetful::new(false);
    device.observe();
    device.exchange(1);
    device.read();
    assert!(device.answer(LARGE, START));
    device.up.clear();
    device.notify(LARGE);
    device.end(response(ResponseType::NotFound));
    while device.deliver(START) {}
    events(&mut device.server);
    let timeout = device.server.poll_timeout().unwrap();
    device.server.handle_timeout(timeout);
    while device.deliver(timeout) || device.answer(LARGE, timeout) {}
    assert_eq!(results(&mut device.server), [lost(Failure::Untagged)]);

    // Nothing is lost, and the last notification has values.
    let mut device = Forgetful::new(false);
    device.observe();
    device.exchange(1);
    device.read();
    let read = device.asked();
    let last = device.begin(Observed, LARGE);
    device.end(last);
    device.respond(&read[0], LARGE);
    while device.deliver(START) || device.answer(LARGE, START) {}
    let mut happened = events(&mut device.server);
    happened.retain(|event| !matches!(event, Event::ObservationEnded { .. }));
    let untagged = RequestError::Transfer(Failure::Untagged);
    assert!(
        matches!(
            &happened[..],
            [
                Event::Notified { result: Err(last), .. },
                Event::Answered { result: Err(read), .. },
            ] if *last == untagged && *read == untagged
        ),
        "{happened:?}"
    );
}

/// Neither 4.13 nor 2.31 says whether it observes (RFC 7959, section 2.9).
#[test]
fn a_device_that_wants_the_request_in_blocks_may_still_notify() {
    let mut device = Forgetful::new(false);
    device.observe();
    let mut blocks = 0;
    while let Some(request) = device.asked().pop() {
        let block = request.get_first_option(CoapOption::Block1);
        let block = block.map(|block| block.last().copied().unwrap_or(0));
        let code = match block {
            None => ResponseType::RequestEntityTooLarge,
            Some(block) if block & 0b1000 != 0 => ResponseType::Continue,
            Some(_) => {
                device.respond(&request, 1);
                device.deliver(START);
                break;
            }
        };
        blocks += 1;
        let mut answer = response(code);
        // Blocks of 16 bytes.
        answer.add_option(CoapOption::Block1, vec![block.unwrap_or(0)]);
        answer.set_token(request.get_token().to_vec());
        answer.header.set_type(MessageType::Acknowledgement);
        answer.header.message_id = request.header.message_id;
        let answer = answer.to_bytes().unwrap();
        device.server.receive(1, &answer, START);
    }
    assert!(blocks > 1);
    assert_eq!(results(&mut device.server), [said(Observed, 1, 1)]);
    device.read();
    assert_eq!(device.exchange(LARGE), [lost(Failure::Untagged)]);
}

/// Its values are lost, so the device is told to stop, and then there is no doubt any more.
#[test]
fn a_device_whose_first_values_are_lost_is_told_to_stop() {
    let mut device = Forgetful::new(false);
    device.observe();
    assert_eq!(device.exchange(LARGE), [lost(Failure::Untagged)]);
    assert!(device.tokens.is_empty());
    device.read();
    assert_eq!(device.exchange(LARGE), [said(Read, 3, LARGE)]);
}

#[test]
fn an_end_that_is_not_confirmed_leaves_large_composite_reads_in_doubt() {
    for case in ["acknowledged", "refused", "before the request"] {
        let mut device = Forgetful::new(false);
        let observation = device.observe();
        let delayed = match case {
            "before the request" => device.asked(),
            _ => {
                device.exchange(1);
                vec![]
            }
        };
        device.server.stop_observing(observation);
        let cancel = device.asked();
        assert_eq!(observe::action(&cancel[0]), Some(Action::Deregister));
        if case == "before the request" {
            device.respond(&cancel[0], 1);
            // This makes the device observe, though it was told to stop.
            device.respond(&delayed[0], 1);
            device.up.pop_back();
        } else {
            let mut answer = Packet::new();
            answer.header.set_type(MessageType::Acknowledgement);
            answer.header.message_id = cancel[0].header.message_id;
            answer.header.code = MessageClass::Empty;
            if case == "refused" {
                answer.header.code = MessageClass::Response(ResponseType::ServiceUnavailable);
                answer.set_token(cancel[0].get_token().to_vec());
            }
            device.up.push_back(answer.to_bytes().unwrap());
        }
        while device.deliver(START) {}
        events(&mut device.server);
        assert_eq!(device.tokens.len(), 1, "{case}");
        device.read();
        assert_eq!(device.exchange(LARGE), [lost(Failure::Untagged)], "{case}");
    }
}

/// An Update from there, or a Register that takes the place of the one before.
#[test]
fn a_device_that_is_observed_may_notify_from_another_address_too() {
    for registers in [false, true] {
        let (mut server, _, mut id, _, _) = observed();
        let mut device = Device::new(2);
        if registers {
            device.send(RequestType::Post, &format!("/rd?{NAME}"), OBJECTS);
            let request = device.asked(&mut server, START);
            let refusal = response(ResponseType::MethodNotAllowed);
            device.respond(&mut server, &request, refusal, START);
            id = server.by_endpoint("dev").unwrap().id;
        } else {
            let update = format!("/rd/{id}");
            let updated = device.ask(&mut server, RequestType::Post, &update, "", START);
            assert_eq!(updated.header.get_code(), "2.04");
        }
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
}

/// An acknowledgement of a request, whose answer comes later.
fn acknowledgement(request: &Packet) -> Vec<u8> {
    let mut packet = Packet::new();
    packet.header.set_type(MessageType::Acknowledgement);
    packet.header.code = MessageClass::Empty;
    packet.header.message_id = request.header.message_id;
    packet.to_bytes().unwrap()
}

/// There is room for another message then, so only these rules keep the two apart.
#[test]
fn composite_requests_wait_for_one_that_is_only_acknowledged() {
    // The rest of a notification.
    let mut device = Forgetful::new(true);
    let observation = device.observe();
    device.exchange(1);
    device.read();
    let read = device.asked();
    device.up.push_back(acknowledgement(&read[0]));
    device.notify(LARGE);
    while device.deliver(START) {}
    assert_eq!(device.asked(), []);

    // A cancellation.
    device.server.stop_observing(observation);
    assert_eq!(device.asked(), []);
    device.respond(&read[0], 1);
    let mut answer = Packet::from_bytes(&device.up.pop_back().unwrap()).unwrap();
    answer.header.set_type(MessageType::Confirmable);
    answer.header.message_id = 0x7000;
    device.up.push_back(answer.to_bytes().unwrap());
    device.deliver(START);
    let cancel = device.asked();
    assert_eq!(observe::action(&cancel[0]), Some(Action::Deregister));
}

/// With two messages at a time a request could go beside the cancellation.
#[test]
fn a_composite_read_waits_for_a_cancellation() {
    let mut config = Config::default();
    config.transfers.exchange.nstart = 2;
    let mut device = Forgetful::with(true, config);
    let observation = device.observe();
    device.exchange(1);
    device.server.stop_observing(observation);
    device.read();
    let cancel = device.asked();
    assert_eq!(cancel.len(), 1);
    assert_eq!(observe::action(&cancel[0]), Some(Action::Deregister));
    device.respond(&cancel[0], 1);
    device.deliver(START);
    let read = device.asked();
    assert!(matches!(&read[..], [read] if observe::action(read).is_none()));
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
    // Of devices without tags, and with.
    let mut whole = [0, 0];
    let (mut failed, mut ended) = (0, 0);
    for seed in 1..400_u64 {
        let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        let mut below = |limit: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % limit
        };
        let tags = seed % 2 == 0;
        let mut device = Forgetful::new(tags);
        let mut now = START;
        let mut down = VecDeque::new();
        let mut observation = device.observe();
        for _ in 0..250 {
            let length = [1, 1500, LARGE][below(3) as usize];
            match below(20) {
                0 | 1 if !device.tokens.is_empty() && device.bodies < 200 => device.notify(length),
                2 | 3 => match device.server.send(
                    &device.id,
                    &Request::read_composite([BATTERY, ZONE]).with_format(DataFormat::SenmlJson),
                    now,
                ) {
                    Ok(_) | Err(RequestError::TooManyRequests) => {}
                    Err(error) => panic!("{error}"),
                },
                4 => {
                    device.server.stop_observing(observation);
                    device.says = [Says::Observes, Says::Reads, Says::Refuses][below(3) as usize];
                }
                5 => {
                    // It fails while there is one.
                    if let Ok(id) = device.server.observe(&device.id, &both(), now) {
                        observation = id;
                    }
                }
                // Lost, late and repeated, each way.
                6 => match below(6) {
                    0 => drop(device.up.pop_front()),
                    1 => drop(down.pop_front()),
                    2 => device.up.rotate_left(usize::from(device.up.len() > 1)),
                    3 => down.rotate_left(usize::from(down.len() > 1)),
                    4 => device.up.extend(device.up.front().cloned()),
                    _ => down.extend(down.front().cloned()),
                },
                7 => {
                    now += seconds(below(4));
                    device.server.handle_timeout(now);
                }
                8..14 => {
                    down.extend(
                        device
                            .server
                            .poll_transmit(now)
                            .map(|(_, datagram)| datagram),
                    );
                    if let Some(datagram) = down.pop_front() {
                        device.take(&datagram, length);
                    }
                }
                14 if !device.tokens.is_empty() && device.bodies < 200 && below(2) == 0 => {
                    ended += 1;
                    let last = match below(4) {
                        0 => device.begin(Observed, length),
                        _ => response(ResponseType::NotFound),
                    };
                    device.end(last);
                }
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
                whole[usize::from(tags)] += usize::from(zone.len() > 1);
            }
        }
    }
    assert!(
        whole.iter().all(|whole| *whole > 200) && failed > 200 && ended > 100,
        "{whole:?} whole, {failed} failed, {ended} ended by the device"
    );
}
