//! What the server of a registered client is notified of, and when, message by message.

use std::{cell::Cell, collections::BTreeMap, time::Duration};

use lwm2m_client::{
    Client, Config, Contents, Definition, Error, Event, Failure, Object, Request, Resource, Ticket,
    Values,
    objects::{Device, Server},
};
use lwm2m_core::{
    arguments::Arguments,
    blockwise::BlockSize,
    coap::{CoapOption, MessageClass, MessageType, Packet, RequestType, ResponseType},
    data::{DataFormat, DecodeOptions, Node, Value, ValueType},
    exchange::SendError,
    observe::{self, Action},
    path::Path,
    registration::{ProtocolVersion, Register},
};

const START: Duration = Duration::from_secs(1000);
const JSON: u8 = 110;
const VALUE: Path = Path::Resource(3300, 0, 0);

/// Instances with a number, a text and numbers.
struct Meters {
    meters: BTreeMap<u16, Meter>,
    /// What to answer in place of a value.
    error: Option<Error>,
    /// The same for the values at this path and below it.
    fails: Option<(Path, Error)>,
    /// Whether to answer later.
    busy: bool,
    tickets: Vec<Ticket<Contents>>,
    reads: usize,
}

#[derive(Clone, Default)]
struct Meter {
    value: f64,
    name: String,
    levels: BTreeMap<u16, i64>,
}

const METERS: Definition<'static> = Definition::new(
    3300,
    &[
        Resource::read(0, ValueType::Float).mandatory(),
        Resource::read_write(1, ValueType::String).mandatory(),
        Resource::read(2, ValueType::Integer).multiple(),
        Resource::execute(3),
        Resource::write(4, ValueType::String),
    ],
)
.multiple();

impl Object for Meters {
    fn definition(&self) -> Definition<'_> {
        METERS
    }

    fn instances(&self) -> Vec<u16> {
        self.meters.keys().copied().collect()
    }

    fn has(&self, instance: u16, resource: u16) -> bool {
        resource != 2 || !self.meters[&instance].levels.is_empty()
    }

    fn read(
        &mut self,
        instance: u16,
        resource: u16,
        request: &mut Request<Contents>,
    ) -> Result<Contents, Error> {
        self.reads += 1;
        assert_eq!(request.server(), 0);
        if self.busy {
            self.tickets.push(request.later()?);
            return Err(Error::Later);
        }
        if let Some(error) = &self.error {
            return Err(error.clone());
        }
        let path = Path::Resource(3300, instance, resource);
        if let Some((_, error)) = self.fails.as_ref().filter(|(of, _)| of.contains(&path)) {
            return Err(error.clone());
        }
        let meter = &self.meters[&instance];
        Ok(match resource {
            0 => meter.value.into(),
            1 => meter.name.clone().into(),
            _ => meter.levels.clone().into_iter().collect(),
        })
    }

    fn write(&mut self, instance: u16, values: Values, _: &mut Request) -> Result<(), Error> {
        if let Some(Contents::Single(Value::String(name))) = values.get(&1) {
            self.meters.get_mut(&instance).unwrap().name = name.clone();
        }
        Ok(())
    }

    fn execute(
        &mut self,
        instance: u16,
        _: u16,
        _: &Arguments,
        _: &mut Request,
    ) -> Result<(), Error> {
        self.meters.get_mut(&instance).unwrap().value = 0.0;
        Ok(())
    }

    fn delete(&mut self, instance: u16, _: &mut Request) -> Result<(), Error> {
        self.meters.remove(&instance);
        Ok(())
    }
}

/// A registered client, seen from its server.
struct Peer {
    client: Client<fn(&mut [u8])>,
    objects: (Server, Device, Meters),
    now: Duration,
    message_id: u16,
}

/// Not random, but different each time, and the same in every run of a test.
fn count(bytes: &mut [u8]) {
    std::thread_local!(static NEXT: Cell<u32> = const { Cell::new(1) });
    let next = NEXT.replace(NEXT.get() + 1).to_be_bytes();
    bytes[..4].copy_from_slice(&next);
}

fn seconds(seconds: u64) -> Duration {
    Duration::from_secs(seconds)
}

fn request(method: RequestType, uri: &str) -> Packet {
    let mut request = Packet::new();
    request.header.code = MessageClass::Request(method);
    let (path, query) = uri.split_once('?').unwrap_or((uri, ""));
    for segment in path.split('/').filter(|segment| !segment.is_empty()) {
        request.add_option(CoapOption::UriPath, segment.into());
    }
    for query in query.split('&').filter(|query| !query.is_empty()) {
        request.add_option(CoapOption::UriQuery, query.into());
    }
    request
}

fn observe_request(uri: &str, accept: Option<u8>) -> Packet {
    let mut request = request(RequestType::Get, uri);
    observe::set_action(&mut request, Action::Register);
    if let Some(accept) = accept {
        request.add_option(CoapOption::Accept, vec![accept]);
    }
    request
}

fn text(packet: &Packet) -> &str {
    std::str::from_utf8(&packet.payload).unwrap()
}

fn code(packet: &Packet) -> String {
    packet.header.get_code()
}

/// Whether the server has to ask for the next block.
fn has_more(packet: &Packet) -> bool {
    let block = packet.get_first_option(CoapOption::Block2);
    block.is_some_and(|block| block.last().is_some_and(|last| last & 8 != 0))
}

fn is_confirmable(packet: &Packet) -> bool {
    match packet.header.get_type() {
        MessageType::Confirmable => true,
        MessageType::NonConfirmable => false,
        other => panic!("{other:?}"),
    }
}

/// When the values were read that the server is known to have by now, all of [`VALUE`].
fn notified_at(events: &[Event]) -> Vec<Duration> {
    let at = |event: &Event| match event {
        Event::Notified {
            path: VALUE, at, ..
        } => *at,
        other => panic!("{other:?}"),
    };
    events.iter().map(at).collect()
}

fn path(text: &str) -> Path {
    text.parse().unwrap()
}

impl Peer {
    fn new() -> Self {
        Self::with(Config::default())
    }

    fn with(config: Config) -> Self {
        // A lifetime of 0 is without an end, so that no Update comes between.
        Self::registered(Register::new("dev", 0), config)
    }

    fn registered(parameters: Register, config: Config) -> Self {
        let meter = Meter {
            value: 20.0,
            name: "a".into(),
            levels: BTreeMap::new(),
        };
        let meters = Meters {
            meters: BTreeMap::from([(0, meter)]),
            error: None,
            fails: None,
            busy: false,
            tickets: vec![],
            reads: 0,
        };
        let mut objects = (Server::new(1, 0), Device::default(), meters);
        let random = count as fn(&mut [u8]);
        let client = Client::new(parameters, &mut objects, config, random);
        let mut peer = Self {
            client: client.unwrap(),
            objects,
            now: START,
            message_id: 0,
        };
        peer.client.register(START);
        peer.register();
        peer
    }

    /// Accepts the Register that is sent next.
    fn register(&mut self) {
        let register = self.only();
        assert_eq!(code(&register), "0.02");
        self.accept(&register, ResponseType::Created);
        assert_eq!(self.events(), [Event::Registered]);
    }

    fn sent(&mut self) -> Vec<Packet> {
        std::iter::from_fn(|| self.client.poll_transmit(self.now))
            .map(|datagram| Packet::from_bytes(&datagram).unwrap())
            .collect()
    }

    fn only(&mut self) -> Packet {
        let mut sent = self.sent();
        assert_eq!(sent.len(), 1, "{sent:?}");
        sent.remove(0)
    }

    fn events(&mut self) -> Vec<Event> {
        std::iter::from_fn(|| self.client.poll_event()).collect()
    }

    fn receive(&mut self, packet: &Packet) {
        let datagram = packet.to_bytes().unwrap();
        (self.client).receive(&datagram, &mut self.objects, self.now);
    }

    fn accept(&mut self, request: &Packet, code: ResponseType) {
        let mut response = Packet::new();
        response.header.set_type(MessageType::Acknowledgement);
        response.header.message_id = request.header.message_id;
        response.header.code = MessageClass::Response(code);
        response.set_token(request.get_token().to_vec());
        if code == ResponseType::Created {
            response.add_option(CoapOption::LocationPath, b"rd".to_vec());
        }
        if let Some(block) = request.get_first_option(CoapOption::Block1) {
            response.add_option(CoapOption::Block1, block.clone());
        }
        self.receive(&response);
    }

    fn give(&mut self, request: Packet, token: &[u8]) {
        self.give_as(MessageType::Confirmable, request, token);
    }

    fn give_unconfirmed(&mut self, request: Packet, token: &[u8]) {
        self.give_as(MessageType::NonConfirmable, request, token);
    }

    fn give_as(&mut self, kind: MessageType, mut request: Packet, token: &[u8]) {
        self.message_id += 1;
        request.header.message_id = self.message_id;
        request.header.set_type(kind);
        request.set_token(token.to_vec());
        self.receive(&request);
    }

    /// The answer to a request, in its acknowledgement.
    fn ask(&mut self, request: Packet, token: &[u8]) -> Packet {
        self.give(request, token);
        let answer = self.only();
        assert_eq!(answer.header.get_type(), MessageType::Acknowledgement);
        assert_eq!(answer.get_token(), token);
        answer
    }

    /// The same, while the client also sends a message again that nobody has acknowledged.
    fn ask_among(&mut self, request: Packet, token: &[u8]) -> Packet {
        self.give(request, token);
        let mut sent = self.sent().into_iter();
        (sent.find(|it| it.get_token() == token)).expect("an answer")
    }

    /// Observes a path, which works. Returns the first values.
    fn observe(&mut self, uri: &str, accept: Option<u8>, token: &[u8]) -> Packet {
        let answer = self.ask(observe_request(uri, accept), token);
        assert_eq!(code(&answer), "2.05");
        assert!(observe::sequence(&answer).is_some(), "{answer:?}");
        assert_eq!(self.events().last(), Some(&Event::Observed(path(uri))));
        answer
    }

    fn write_attributes(&mut self, uri: &str) {
        let answer = self.ask(request(RequestType::Put, uri), b"w");
        assert_eq!(code(&answer), "2.04", "{uri}");
    }

    fn empty(&mut self, kind: MessageType, to: &Packet) {
        let mut packet = Packet::new();
        packet.header.set_type(kind);
        packet.header.code = MessageClass::Empty;
        packet.header.message_id = to.header.message_id;
        self.receive(&packet);
    }

    fn acknowledge(&mut self, to: &Packet) {
        self.empty(MessageType::Acknowledgement, to);
    }

    fn meter(&mut self) -> &mut Meter {
        self.objects.2.meters.get_mut(&0).unwrap()
    }

    fn set(&mut self, value: f64) {
        self.meter().value = value;
        self.changed(VALUE);
    }

    fn changed(&mut self, path: Path) {
        (self.client).values_changed(path, &mut self.objects, self.now);
    }

    /// Lets time go by, and does what is due when it is.
    fn pass(&mut self, time: Duration) {
        let end = self.now + time;
        while let Some(at) = self.client.poll_timeout().filter(|at| *at <= end) {
            assert!(at >= self.now || self.now == end, "{at:?} is over");
            let before = self.now;
            self.now = at.max(self.now);
            self.client.handle_timeout(&mut self.objects, self.now);
            let next = self.client.poll_timeout();
            assert!(next.is_none_or(|next| next > before), "stuck at {next:?}");
        }
        self.now = end;
    }

    /// Lets time go by in which nothing is sent.
    fn quiet(&mut self, time: Duration) {
        self.pass(time);
        assert_eq!(self.sent(), []);
    }

    /// What the server gets when it asks for the second block of what is at the path.
    fn last_block(&mut self, uri: &str) -> Packet {
        let mut get = request(RequestType::Get, uri);
        get.add_option(CoapOption::Block2, vec![1 << 4 | 6]);
        self.ask(get, b"rest")
    }

    /// The notification that is sent now, which the server acknowledges.
    fn notified(&mut self) -> Packet {
        let notification = self.only();
        assert!(is_confirmable(&notification));
        self.acknowledge(&notification);
        notification
    }

    /// Fetches a block of a notification, or of a first answer. Returns whether more follow.
    fn fetch(&mut self, uri: &str, accept: Option<u8>, num: u16) -> (Vec<u8>, bool) {
        let mut get = request(RequestType::Get, uri);
        if let Some(accept) = accept {
            get.add_option(CoapOption::Accept, vec![accept]);
        }
        let block = (num << 4 | 6).to_be_bytes();
        let block = if num < 16 { &block[1..] } else { &block[..] };
        get.add_option(CoapOption::Block2, block.to_vec());
        self.give(get, b"rest");
        // What comes after the last block is for the test.
        let datagram = self.client.poll_transmit(self.now).unwrap();
        let block = Packet::from_bytes(&datagram).unwrap();
        assert_eq!(code(&block), "2.05");
        assert_eq!(block.get_token(), b"rest");
        (block.payload.clone(), has_more(&block))
    }

    /// Fetches the rest of a notification, or of a first answer. Returns it whole.
    fn whole(&mut self, uri: &str, accept: Option<u8>, first: &Packet) -> Packet {
        let mut whole = first.clone();
        let mut more = has_more(first);
        for num in 1.. {
            if !more {
                break;
            }
            let (payload, follows) = self.fetch(uri, accept, num);
            whole.payload.extend(payload);
            more = follows;
        }
        whole
    }

    fn reconnect(&mut self) {
        self.client.reconnected(self.now);
        self.events();
        self.register();
    }

    fn value(&mut self) -> String {
        let notification = self.notified();
        assert_eq!(code(&notification), "2.05");
        text(&notification).into()
    }
}

#[test]
fn a_change_is_notified_with_the_token_and_the_next_number() {
    let mut peer = Peer::new();
    let first = peer.observe("/3300/0/0", None, b"tok");
    assert_eq!(text(&first), "20");

    peer.set(21.5);
    let second = peer.only();
    assert_eq!(code(&second), "2.05");
    assert!(is_confirmable(&second));
    assert_eq!(second.get_token(), b"tok");
    assert_eq!(text(&second), "21.5");
    assert_eq!(
        second.get_first_option(CoapOption::ContentFormat),
        first.get_first_option(CoapOption::ContentFormat)
    );
    assert!(observe::sequence(&second) > observe::sequence(&first));
    assert_eq!(peer.events(), []);
    peer.now += seconds(1);
    peer.acknowledge(&second);
    assert_eq!(notified_at(&peer.events()), [START]);
    // The same value is no change.
    peer.changed(VALUE);
    peer.quiet(seconds(100_000));
}

#[test]
fn every_kind_of_path_is_observed() {
    let mut peer = Peer::new();
    peer.meter().levels = BTreeMap::from([(0, 1), (3, 2)]);
    for (index, uri) in ["/3300", "/3300/0", "/3300/0/2", "/3300/0/2/3"]
        .iter()
        .enumerate()
    {
        peer.observe(uri, Some(JSON), &[index as u8]);
    }
    peer.meter().levels.insert(3, 5);
    peer.changed(Path::ResourceInstance(3300, 0, 2, 3));
    let mut tokens = vec![];
    for _ in 0..4 {
        // One at a time.
        let notification = peer.notified();
        assert!(text(&notification).contains("\"v\":5"));
        tokens.extend(notification.get_token().to_vec());
    }
    tokens.sort_unstable();
    assert_eq!(tokens, [0, 1, 2, 3]);
    // Of this only the first three know.
    peer.meter().levels.remove(&0);
    peer.changed(Path::Object(3300));
    for _ in 0..3 {
        assert!(!text(&peer.notified()).contains("\"v\":1"));
    }
    assert_eq!(peer.sent(), []);
}

#[test]
fn what_cannot_be_read_cannot_be_observed() {
    let mut peer = Peer::new();
    for (uri, expected) in [
        ("/3300/0/3", "4.05"),
        ("/3300/0/4", "4.05"),
        ("/3300/0/2", "4.04"),
        // Not a resource of several instances (LwM2M Core 1.1, section 6.4.1).
        ("/3300/0/0/0", "4.05"),
        ("/3300/7", "4.04"),
        ("/9", "4.04"),
        ("/0", "4.01"),
        ("/0/0/0", "4.01"),
        ("/21", "4.01"),
        ("/21/0/0", "4.01"),
        ("/", "4.05"),
    ] {
        let answer = peer.ask(observe_request(uri, None), b"t");
        assert_eq!(code(&answer), expected, "{uri}");
        assert_eq!(observe::sequence(&answer), None);
    }
    // A Discover is not observed either.
    let answer = peer.ask(observe_request("/3300", Some(40)), b"t");
    assert_eq!(code(&answer), "2.05");
    assert_eq!(observe::sequence(&answer), None);
    assert_eq!(peer.events(), []);
}

#[test]
fn nothing_is_read_when_nothing_there_is_observed() {
    let mut peer = Peer::new();
    peer.set(1.0);
    assert_eq!(peer.objects.2.reads, 0);
    peer.observe("/3300/0/1", None, b"t");
    peer.objects.2.reads = 0;
    peer.set(2.0);
    peer.changed(path("/3300/1"));
    peer.changed(path("/3"));
    assert_eq!(peer.objects.2.reads, 0);
    peer.changed(Path::Root);
    assert_eq!(peer.objects.2.reads, 1);
}

#[test]
fn what_the_server_does_is_notified_too() {
    let mut peer = Peer::new();
    peer.observe("/3300/0", Some(JSON), b"t");
    let mut write = request(RequestType::Put, "/3300/0/1");
    write.add_option(CoapOption::ContentFormat, vec![]);
    write.payload = b"b".to_vec();
    peer.give(write, b"w");
    let sent = peer.sent();
    assert_eq!(sent.len(), 2);
    assert_eq!(code(&sent[0]), "2.04");
    assert!(text(&sent[1]).contains("\"vs\":\"b\""));
    peer.acknowledge(&sent[1]);

    peer.give(request(RequestType::Post, "/3300/0/3"), b"x");
    let sent = peer.sent();
    assert_eq!(code(&sent[0]), "2.04");
    assert!(text(&sent[1]).contains("\"v\":0.0}"), "{}", text(&sent[1]));
}

#[test]
fn a_change_waits_until_pmin_is_over_and_is_sent_then() {
    let mut peer = Peer::new();
    peer.write_attributes("/3300/0/0?pmin=10");
    peer.observe("/3300/0/0", None, b"t");
    peer.now += seconds(4);
    peer.set(21.0);
    peer.set(22.0);
    peer.quiet(seconds(6) - Duration::from_millis(1));
    // Also when it is as before (LwM2M Core 1.1, table 5.1.2.-2).
    peer.meter().value = 20.0;
    peer.pass(Duration::from_millis(1));
    assert_eq!(peer.value(), "20");
    // It counts from the last notification.
    peer.pass(seconds(11));
    peer.set(23.0);
    assert_eq!(peer.value(), "23");
}

#[test]
fn pmax_notifies_without_a_change() {
    let mut peer = Peer::new();
    peer.observe("/3300/0/0", None, b"t");
    // It may also come after the observation.
    peer.write_attributes("/3300/0?pmax=60");
    for _ in 0..3 {
        peer.quiet(seconds(59));
        peer.pass(seconds(1));
        assert_eq!(peer.value(), "20");
    }
    // A notification of a change starts it again.
    peer.pass(seconds(30));
    peer.set(21.0);
    assert_eq!(peer.value(), "21");
    peer.quiet(seconds(59));
    peer.pass(seconds(1));
    assert_eq!(peer.value(), "21");
    // One of 0 is ignored.
    peer.write_attributes("/3300/0?pmax=0");
    peer.quiet(seconds(1000));
}

/// LwM2M Core 1.1, table 5.1.2.-2, and LwM2M 1.0.2, table 4.
#[test]
fn a_pmax_that_is_the_same_as_pmin_counts_in_1_0_only() {
    // Whether each is set by a Write-Attributes, or is the default of the Server object.
    for (sets_min, sets_max) in [(true, true), (true, false), (false, true), (false, false)] {
        for (version, min, max, counts) in [
            (ProtocolVersion::V1_1, 60, 59, false),
            (ProtocolVersion::V1_1, 60, 60, false),
            (ProtocolVersion::V1_1, 60, 61, true),
            (ProtocolVersion::V1_0, 60, 59, false),
            (ProtocolVersion::V1_0, 60, 60, true),
        ] {
            let mut parameters = Register::new("dev", 0);
            parameters.version = version;
            let mut peer = Peer::registered(parameters, Config::default());
            let account = peer.objects.0.accounts.get_mut(&0).unwrap();
            account.default_min_period = (!sets_min).then_some(min);
            account.default_max_period = (!sets_max).then_some(max);
            if sets_min {
                peer.write_attributes(&format!("/3300/0/0?pmin={min}"));
            }
            if sets_max {
                peer.write_attributes(&format!("/3300/0/0?pmax={max}"));
            }
            peer.observe("/3300/0/0", None, b"t");
            if counts {
                peer.quiet(seconds(u64::from(max) - 1));
                peer.pass(seconds(1));
                assert_eq!(peer.value(), "20");
            } else {
                peer.quiet(seconds(1000));
            }
        }
    }
}

/// Neither the default of the Server object nor a level above gives another.
#[test]
fn a_pmax_that_is_ignored_leaves_none() {
    for ignored in ["pmin=60&pmax=60", "pmax=0"] {
        let mut peer = Peer::new();
        let account = peer.objects.0.accounts.get_mut(&0).unwrap();
        account.default_max_period = Some(100);
        peer.write_attributes("/3300?pmax=200");
        peer.write_attributes(&format!("/3300/0/0?{ignored}"));
        peer.observe("/3300/0/0", None, b"t");
        peer.quiet(seconds(1000));
    }
}

#[test]
fn max_age_says_until_when_a_value_is_good() {
    let mut peer = Peer::new();
    let max_age = |packet: &Packet| packet.get_first_option(CoapOption::MaxAge).cloned();
    let first = peer.observe("/3300/0/0", None, b"t");
    assert_eq!(max_age(&first), Some(vec![0xff; 4]));
    peer.write_attributes("/3300?pmax=60");
    peer.set(1.0);
    // That is what it is without the option, which is not sent then (RFC 7252, section 5.4.4).
    assert_eq!(max_age(&peer.notified()), None);
    peer.write_attributes("/3300?pmax=61");
    peer.set(2.0);
    assert_eq!(max_age(&peer.notified()), Some(vec![61]));
}

#[test]
fn the_nearest_level_sets_an_attribute_and_the_server_object_the_rest() {
    let mut peer = Peer::new();
    let account = peer.objects.0.accounts.get_mut(&0).unwrap();
    account.default_min_period = Some(5);
    account.default_max_period = Some(100);
    peer.observe("/3300/0/0", None, b"t");
    peer.set(1.0);
    peer.quiet(seconds(4));
    peer.pass(seconds(1));
    assert_eq!(peer.value(), "1");
    peer.quiet(seconds(99));
    peer.pass(seconds(1));
    assert_eq!(peer.value(), "1");

    for (attributes, expected) in [
        ("/3300?pmax=80", 80),
        ("/3300/0?pmax=60", 60),
        ("/3300/0/0?pmax=70", 70),
        ("/3300/0/0?pmax", 60),
        ("/3300/0?pmax", 80),
        ("/3300?pmax", 100),
    ] {
        peer.write_attributes(attributes);
        peer.quiet(seconds(expected - 1));
        peer.pass(seconds(1));
        assert_eq!(peer.value(), "1", "{attributes}");
    }
}

/// LwM2M Core 1.1, section 5.1.1.
#[test]
fn an_attribute_of_a_resource_instance_prevails_over_that_of_its_resource() {
    let mut peer = Peer::new();
    peer.meter().levels = BTreeMap::from([(4, 7)]);
    peer.observe("/3300/0/2/4", None, b"t");
    for (attributes, expected) in [
        ("/3300/0/2?pmax=80", 80),
        ("/3300/0/2/4?pmax=60", 60),
        ("/3300/0/2/4?pmax=90", 90),
        ("/3300/0/2/4?pmax", 80),
    ] {
        peer.write_attributes(attributes);
        peer.quiet(seconds(expected - 1));
        peer.pass(seconds(1));
        assert_eq!(peer.value(), "7", "{attributes}");
    }
}

#[test]
fn an_instance_is_notified_as_soon_as_one_of_its_resources_is_to_be() {
    let mut peer = Peer::new();
    peer.write_attributes("/3300/0/0?pmin=30&pmax=100&gt=50");
    peer.write_attributes("/3300/0/1?pmin=5");
    peer.observe("/3300/0", Some(JSON), b"t");
    peer.set(40.0);
    peer.quiet(seconds(50));
    // Its threshold is not crossed, so this is for the name. It has all the values.
    peer.meter().name = "b".into();
    peer.changed(path("/3300/0/1"));
    let notification = peer.notified();
    assert!(text(&notification).contains("\"v\":40"));
    peer.set(60.0);
    peer.quiet(seconds(10));
    peer.meter().name = "c".into();
    peer.changed(path("/3300/0/1"));
    assert!(text(&peer.notified()).contains("\"v\":60"));
    peer.quiet(seconds(99));
    peer.pass(seconds(1));
    peer.notified();
}

#[test]
fn thresholds_and_steps_decide_what_is_a_change() {
    // The examples of LwM2M Transport 1.1, section 6.4.4, and that a threshold is crossed both ways
    // (LwM2M Core 1.1, table 5.1.2.-2).
    for (attributes, old, new, expected) in [
        ("gt=45&st=10", 45.0, 50.0, true),
        ("gt=45&st=10", 38.0, 49.0, true),
        ("gt=45&st=10", 48.0, 42.0, true),
        ("gt=45&st=10", 48.0, 55.0, false),
        ("lt=20&gt=85&st=10", 75.0, 90.0, true),
        ("lt=20&gt=85&st=10", 50.0, 10.0, true),
        ("lt=20&gt=85&st=10", 87.0, 99.0, true),
        ("lt=20&gt=85&st=10", 17.0, 24.0, true),
        ("lt=20&gt=85&st=10", 17.0, 12.0, false),
        ("lt=20&gt=85&st=10", 50.0, 59.0, false),
        ("st=10", 50.0, 60.0, true),
        ("st=10", 50.0, 40.5, false),
        ("st=0.1", 50.0, 50.5, true),
        ("st=10", 50.0, f64::NAN, true),
        ("gt=-5", -6.0, -4.0, true),
        ("gt=-5", -6.0, -5.0, false),
        ("lt=20", 25.0, 20.0, false),
        ("lt=20", 20.0, 19.5, true),
        ("lt=20", 15.0, 20.0, true),
    ] {
        let mut peer = Peer::new();
        peer.write_attributes(&format!("/3300/0/0?{attributes}"));
        peer.meter().value = old;
        peer.observe("/3300/0/0", Some(112), b"t");
        peer.set(new);
        let notified = peer.sent().len() == 1;
        assert_eq!(notified, expected, "{attributes}: {old} to {new}");
    }
    // Two that do not fit together, from two requests, do not count.
    let mut peer = Peer::new();
    peer.write_attributes("/3300/0/0?gt=10");
    peer.write_attributes("/3300/0/0?lt=15");
    peer.observe("/3300/0/0", None, b"t");
    peer.set(20.5);
    assert_eq!(peer.value(), "20.5");

    // Nor when twice the step does not fit between the two. 10 more is a step, and 1 is none.
    for (step, notified) in [(4, 0), (5, 1), (10, 1)] {
        let mut peer = Peer::new();
        for attribute in ["lt=20".into(), "gt=30".into(), format!("st={step}")] {
            peer.write_attributes(&format!("/3300/0/0?{attribute}"));
        }
        peer.meter().value = 25.0;
        peer.observe("/3300/0/0", None, b"t");
        peer.set(26.0);
        assert_eq!(peer.sent().len(), notified, "{step}");
    }
}

#[test]
fn a_step_counts_from_the_last_value_notified() {
    let mut peer = Peer::new();
    peer.write_attributes("/3300/0/0?st=5");
    peer.observe("/3300/0/0", None, b"t");
    for value in [22.0, 24.0, 24.9] {
        peer.set(value);
        assert_eq!(peer.sent(), []);
    }
    peer.set(25.0);
    assert_eq!(peer.value(), "25");
    peer.set(29.0);
    assert_eq!(peer.sent(), []);
}

/// LwM2M Core 1.1, table 5.1.2.-2, and draft-ietf-core-dynlink-07, section 4.7.
#[test]
fn each_notification_begins_all_conditions_again() {
    let mut peer = Peer::new();
    peer.write_attributes("/3300/0/0?st=5&pmax=60");
    peer.observe("/3300/0/0", None, b"t");
    peer.set(23.0);
    peer.quiet(seconds(59));
    peer.pass(seconds(1));
    assert_eq!(peer.value(), "23");
    // The step is from the value that `pmax` had notified.
    peer.set(27.0);
    assert_eq!(peer.sent(), []);
    peer.set(28.0);
    assert_eq!(peer.value(), "28");

    let mut peer = Peer::new();
    peer.write_attributes("/3300/0/0?gt=25&pmin=10");
    peer.observe("/3300/0/0", None, b"t");
    // It crosses the threshold, and is back before `pmin` is over. The notification is still due,
    // and has the value of its own time.
    peer.set(30.0);
    peer.set(21.0);
    peer.quiet(seconds(9));
    peer.pass(seconds(1));
    assert_eq!(peer.value(), "21");
    // So the next crossing is another.
    peer.pass(seconds(10));
    peer.set(24.0);
    assert_eq!(peer.sent(), []);
    peer.set(26.0);
    assert_eq!(peer.value(), "26");
}

#[test]
fn the_evaluation_periods_say_when_to_look() {
    let mut peer = Peer::new();
    peer.write_attributes("/3300/0/0?epmin=10&epmax=60");
    peer.observe("/3300/0/0", None, b"t");
    peer.objects.2.reads = 0;
    peer.set(21.0);
    peer.set(22.0);
    peer.quiet(seconds(9));
    assert_eq!(peer.objects.2.reads, 0);
    peer.pass(seconds(1));
    assert_eq!(peer.value(), "22");
    // The application does not say that this changes.
    peer.meter().value = 23.0;
    peer.quiet(seconds(59));
    peer.pass(seconds(1));
    assert_eq!(peer.value(), "23");
}

#[test]
fn one_notification_is_outstanding_and_the_newest_value_wins() {
    let mut peer = Peer::new();
    // Without this what is late would be stored.
    peer.objects
        .0
        .accounts
        .get_mut(&0)
        .unwrap()
        .store_notifications = false;
    peer.observe("/3300/0/0", None, b"a");
    peer.observe("/3300/0/1", None, b"b");
    peer.set(21.0);
    let first = peer.only();
    for value in [22.0, 23.0] {
        peer.set(value);
    }
    peer.meter().name = "b".into();
    peer.changed(path("/3300/0/1"));
    assert_eq!(peer.sent(), []);
    // The message layer sends the first one again meanwhile.
    peer.pass(seconds(4));
    assert_eq!(peer.only(), first);
    peer.acknowledge(&first);
    let mut rest = [peer.value(), peer.value()];
    rest.sort();
    assert_eq!(rest, ["23", "b"]);
    assert_eq!(peer.sent(), []);
}

#[test]
fn notifications_may_be_confirmed_from_time_to_time_only() {
    let mut config = Config::default();
    config.confirm_every = seconds(60);
    let mut peer = Peer::with(config);
    peer.observe("/3300/0/0", None, b"t");
    peer.set(21.0);
    let unconfirmed = peer.only();
    assert!(!is_confirmable(&unconfirmed));
    // The next is 3 seconds after it at the soonest (RFC 7641, section 4.5.1).
    peer.set(22.0);
    peer.set(23.0);
    peer.quiet(seconds(2));
    peer.pass(seconds(1));
    let unconfirmed = peer.only();
    assert!(!is_confirmable(&unconfirmed));
    assert_eq!(text(&unconfirmed), "23");
    // It may have been lost, so it is said again.
    peer.quiet(seconds(56));
    peer.pass(seconds(1));
    assert_eq!(peer.value(), "23");
    peer.quiet(seconds(100_000));
    // One that comes after a long time is confirmable at once.
    peer.set(24.0);
    assert_eq!(peer.value(), "24");
}

#[test]
fn a_notification_is_confirmable_once_a_day_at_least() {
    let mut config = Config::default();
    config.confirm_every = Duration::MAX;
    let mut peer = Peer::with(config);
    peer.write_attributes("/3300/0/0?pmax=3600");
    peer.observe("/3300/0/0", None, b"t");
    let mut confirmable = vec![];
    for hour in 1..=48 {
        peer.pass(seconds(3600));
        let notification = peer.only();
        if is_confirmable(&notification) {
            confirmable.push(hour);
            peer.acknowledge(&notification);
        }
    }
    assert_eq!(confirmable, [23, 46]);
}

#[test]
fn a_long_pmin_leaves_no_day_without_a_confirmable_notification() {
    for (pmin, expected) in [(1, [23, 46, 69]), (10, [20, 40, 60]), (20, [20, 40, 60])] {
        let mut config = Config::default();
        config.confirm_every = Duration::MAX;
        let mut peer = Peer::with(config);
        peer.write_attributes(&format!("/3300/0/0?pmin={}", pmin * 3600));
        peer.observe("/3300/0/0", None, b"t");
        let mut confirmable = vec![];
        for hour in 1..=70 {
            peer.pass(seconds(3600));
            peer.set(hour.into());
            for notification in peer.sent() {
                if is_confirmable(&notification) {
                    confirmable.push(hour);
                    peer.acknowledge(&notification);
                }
            }
        }
        assert_eq!(confirmable, expected, "{pmin}");
    }
}

#[test]
fn a_pmin_that_got_longer_does_not_put_off_the_daily_confirmation() {
    for asks_again in [false, true] {
        let mut config = Config::default();
        config.confirm_every = Duration::MAX;
        let mut peer = Peer::with(config);
        peer.observe("/3300/0/0", None, b"t");
        peer.pass(seconds(3600));
        peer.set(1.0);
        assert!(!is_confirmable(&peer.only()));
        peer.write_attributes("/3300/0/0?pmin=172800");
        if asks_again {
            // The day goes on in the observation that takes its place.
            peer.observe("/3300/0/0", None, b"t");
        }
        peer.set(2.0);
        peer.quiet(seconds(22 * 3600 - 1));
        peer.pass(seconds(1));
        assert_eq!(peer.value(), "2");
        // From then on `pmin` counts.
        peer.set(3.0);
        peer.quiet(seconds(172_799));
        peer.pass(seconds(1));
        assert_eq!(peer.value(), "3");
        peer.quiet(seconds(1_000_000));
    }
}

#[test]
fn a_long_pmin_is_kept_when_every_notification_is_confirmed() {
    for was_lossy in [false, true] {
        let mut config = Config::default();
        config.confirm_every = seconds(if was_lossy { 3600 } else { 0 });
        let mut peer = Peer::with(config);
        peer.observe("/3300/0/0", None, b"t");
        if was_lossy {
            peer.set(0.5);
            assert!(!is_confirmable(&peer.only()));
            peer.pass(seconds(3600));
            assert_eq!(peer.value(), "0.5");
        }
        peer.write_attributes("/3300/0/0?pmin=86400");
        // The answer to the same request is a notification too.
        peer.quiet(seconds(60));
        peer.observe("/3300/0/0", None, b"t");
        peer.set(2.0);
        peer.quiet(seconds(86_399));
        peer.pass(seconds(1));
        assert_eq!(peer.value(), "2");
    }
}

/// One whose notifications are mostly not confirmable.
fn rarely_confirmed() -> Peer {
    let mut config = Config::default();
    config.confirm_every = seconds(3600);
    Peer::with(config)
}

#[test]
fn the_3_seconds_after_a_notification_outlast_its_observation() {
    fn cancel(peer: &mut Peer) {
        let mut cancel = request(RequestType::Get, "/3300/0/0");
        observe::set_action(&mut cancel, Action::Deregister);
        peer.ask(cancel, b"t");
    }
    let again: fn(&mut Peer) = |_| {};
    for (end, token) in [
        (cancel as fn(&mut Peer), b"t"),
        (again, b"t"),
        (again, b"u"),
    ] {
        let mut peer = rarely_confirmed();
        peer.observe("/3300/0/0", None, b"t");
        peer.set(1.0);
        assert!(!is_confirmable(&peer.only()));
        end(&mut peer);
        peer.observe("/3300/0/0", None, token);
        peer.set(2.0);
        peer.quiet(Duration::from_millis(2999));
        // It has the value of when it is sent.
        peer.meter().value = 3.0;
        peer.pass(Duration::from_millis(1));
        assert_eq!(text(&peer.only()), "3");
    }
}

#[test]
fn first_answers_that_are_not_confirmable_wait_for_each_other() {
    let mut peer = rarely_confirmed();
    let tokens = [b"a", b"b", b"c"];
    for (uri, token) in ["/3300/0/0", "/3300/0/1", "/3300/0"].iter().zip(tokens) {
        peer.give_unconfirmed(observe_request(uri, Some(JSON)), token);
    }
    for token in tokens {
        let first = peer.only();
        assert_eq!(first.get_token(), token);
        assert!(!is_confirmable(&first));
        peer.quiet(Duration::from_millis(2999));
        peer.pass(Duration::from_millis(1));
    }
}

/// Has it send a notification that is not confirmable, so that the next one has to wait.
fn make_wait(peer: &mut Peer) {
    peer.observe("/3300/0/1", None, b"n");
    peer.meter().name = "b".into();
    peer.changed(path("/3300/0/1"));
    assert!(!is_confirmable(&peer.only()));
}

#[test]
fn a_first_answer_that_waits_has_the_value_of_when_it_leaves() {
    let mut peer = rarely_confirmed();
    make_wait(&mut peer);
    peer.give_unconfirmed(observe_request("/3300/0/0", None), b"a");
    peer.give_unconfirmed(observe_request("/3300/0", Some(JSON)), b"b");
    peer.set(1.0);
    peer.quiet(Duration::from_millis(2999));
    // Nobody said that it has changed since.
    peer.meter().value = 2.0;
    peer.pass(Duration::from_millis(1));
    let first = peer.only();
    assert_eq!((first.get_token(), text(&first)), (&b"a"[..], "2"));

    // The server does not want the other any more, and gets no answer to what it asked before.
    let mut cancel = request(RequestType::Get, "/3300/0");
    observe::set_action(&mut cancel, Action::Deregister);
    peer.events();
    assert_eq!(observe::sequence(&peer.ask(cancel, b"b")), None);
    assert_eq!(peer.events(), [Event::ObservationEnded(path("/3300/0"))]);
    peer.quiet(seconds(1000));
}

/// As a Read does. In Queue Mode the device would never sleep otherwise.
#[test]
fn a_first_answer_that_waits_is_an_error_when_its_object_cannot_say_the_value_for_too_long() {
    for (is_silent, wait) in [(false, 93), (true, 2 + 93)] {
        let mut config = Config::default();
        config.confirm_every = seconds(3600);
        config.awake_time = seconds(5);
        let mut parameters = Register::new("dev", 0);
        parameters.queue_mode = true;
        let mut peer = Peer::registered(parameters, config);
        make_wait(&mut peer);
        peer.pass(seconds(1));
        peer.give_unconfirmed(observe_request("/3300/0/0", None), b"a");
        // It says so at once, or never says anything.
        peer.objects.2.busy = is_silent;
        peer.objects.2.error = Some(Error::Unavailable);
        peer.quiet(seconds(wait) - Duration::from_millis(1));
        assert_eq!(peer.client.may_sleep(), None);
        peer.pass(Duration::from_millis(1));
        let first = peer.only();
        assert_eq!(
            (first.get_token(), code(&first).as_str()),
            (&b"a"[..], "5.03")
        );
        assert_eq!(observe::sequence(&first), None);
        peer.acknowledge(&first);
        assert!(peer.client.may_sleep().is_some());

        peer.objects.2.busy = false;
        peer.objects.2.error = None;
        peer.set(2.0);
        peer.quiet(seconds(1000));
    }
}

#[test]
fn a_first_answer_that_waits_is_sent_when_its_object_can_say_the_value_again() {
    let mut peer = rarely_confirmed();
    make_wait(&mut peer);
    peer.give_unconfirmed(observe_request("/3300/0/0", None), b"a");
    peer.objects.2.error = Some(Error::Unavailable);
    peer.quiet(seconds(32));
    peer.objects.2.error = None;
    peer.meter().value = 2.0;
    peer.pass(seconds(1));
    let first = peer.only();
    assert_eq!((first.get_token(), text(&first)), (&b"a"[..], "2"));
}

/// The server could get the rest of the old answer with the first block of the new one.
#[test]
fn nothing_of_the_answer_before_is_left_while_a_first_answer_waits() {
    let mut config = Config::default();
    config.confirm_every = seconds(3600);
    config.transfers.block_size = BlockSize::B256;
    let mut peer = Peer::with(config);
    peer.observe("/3300/0/0", None, b"n");
    peer.set(1.0);
    assert!(!is_confirmable(&peer.only()));
    peer.meter().name = "x".repeat(300);
    peer.give(observe_request("/3300/0/1", None), b"t");
    assert!(has_more(&peer.only()));
    peer.give_unconfirmed(observe_request("/3300/0/1", None), b"t");
    assert_eq!(peer.sent(), []);

    peer.meter().name = "y".repeat(300);
    let mut get = request(RequestType::Get, "/3300/0/1");
    get.add_option(CoapOption::Block2, vec![1 << 4 | 4]);
    peer.give(get, b"rest");
    assert_eq!(text(&peer.only()), "y".repeat(44));
}

#[test]
fn a_notification_goes_before_an_answer_that_waits_for_less_time() {
    let mut peer = Peer::new();
    peer.observe("/3300/0/1", None, b"n");
    peer.observe("/3300/0/0", None, b"t");
    peer.objects.2.busy = true;
    peer.give(request(RequestType::Get, "/3300/0/0"), b"r");
    peer.pass(seconds(5));
    peer.sent();
    peer.objects.2.busy = false;
    peer.meter().name = "b".into();
    peer.changed(path("/3300/0/1"));
    let before = peer.only();
    peer.set(1.0);
    peer.pass(seconds(1));
    let ticket = peer.objects.2.tickets.remove(0);
    (peer.client).answer(ticket, Ok(1.0.into()), &mut peer.objects, peer.now);
    assert_eq!(peer.sent(), []);
    peer.acknowledge(&before);
    let notified = peer.only();
    assert_eq!(notified.get_token(), b"t");
    peer.acknowledge(&notified);
    assert_eq!(peer.only().get_token(), b"r");
}

#[test]
fn a_notification_goes_between_two_blocks_of_a_large_send() {
    let mut config = Config::default();
    config.transfers.block_size = BlockSize::B256;
    let mut peer = Peer::with(config);
    let account = peer.objects.0.accounts.get_mut(&0).unwrap();
    account.mute_send = Some(false);
    peer.observe("/3300/0/0", None, b"t");
    let nodes = (0..100).map(|value| Node::new(VALUE, f64::from(value).into()));
    let nodes: Vec<_> = nodes.collect();
    (peer.client)
        .send_values(&nodes, DataFormat::SenmlJson, &mut peer.objects, peer.now)
        .unwrap();
    let block = peer.only();
    peer.set(1.0);
    assert_eq!(peer.sent(), []);
    peer.pass(seconds(1));
    peer.accept(&block, ResponseType::Continue);
    let notified = peer.only();
    assert_eq!(notified.get_token(), b"t");
    peer.acknowledge(&notified);
    // It goes on then.
    let next = peer.only();
    assert_eq!(next.get_token(), block.get_token());
}

#[test]
fn a_newer_request_is_not_undone_by_one_whose_answer_waits() {
    // Another token for the same values. The server has given up on the first, and rejects it.
    let mut peer = rarely_confirmed();
    make_wait(&mut peer);
    peer.give_unconfirmed(observe_request("/3300/0/0", None), b"a");
    peer.observe("/3300/0/0", None, b"b");
    peer.pass(seconds(3));
    let first = peer.only();
    assert_eq!(first.get_token(), b"a");
    peer.empty(MessageType::Reset, &first);
    peer.quiet(seconds(10));
    peer.set(1.0);
    let notification = peer.only();
    assert_eq!(notification.get_token(), b"b");
    assert_eq!(text(&notification), "1");

    // The same token for others.
    let mut peer = rarely_confirmed();
    make_wait(&mut peer);
    peer.give_unconfirmed(observe_request("/3300/0/0", None), b"a");
    peer.observe("/3300/0", Some(JSON), b"a");
    peer.quiet(seconds(10));
    peer.set(1.0);
    let notification = peer.only();
    assert_eq!(notification.get_token(), b"a");
    assert!(text(&notification).contains("/3300/0/"), "{notification:?}");
}

#[test]
fn a_server_that_asks_again_gets_the_first_answer_no_later() {
    let mut peer = rarely_confirmed();
    make_wait(&mut peer);
    peer.give_unconfirmed(observe_request("/3300/0/0", None), b"a");
    peer.quiet(seconds(1));
    peer.give_unconfirmed(observe_request("/3300/0", Some(JSON)), b"b");
    peer.quiet(seconds(1));
    peer.give_unconfirmed(observe_request("/3300/0/0", None), b"a");
    for token in [b"a", b"b"] {
        peer.quiet(Duration::from_millis(999));
        peer.pass(Duration::from_millis(1));
        assert_eq!(peer.only().get_token(), token);
        peer.quiet(seconds(2));
    }
}

#[test]
fn a_first_answer_waits_also_when_no_paths_can_be_observed_together() {
    let mut config = Config::default();
    config.confirm_every = seconds(3600);
    config.max_composite_observations_size = 0;
    let mut peer = Peer::with(config);
    make_wait(&mut peer);
    peer.give_unconfirmed(observe_request("/3300/0/0", None), b"a");
    peer.pass(seconds(3));
    assert_eq!(text(&peer.only()), "20");
}

#[test]
fn no_more_first_answers_wait_than_there_may_be_observations() {
    let mut config = Config::default();
    config.confirm_every = seconds(3600);
    config.max_observations = 3;
    let mut peer = Peer::with(config);
    make_wait(&mut peer);
    peer.events();
    let ask = |peer: &mut Peer, uri: &str, token: u8| {
        peer.give_unconfirmed(observe_request(uri, Some(JSON)), &[token]);
        peer.events()
    };
    let observed = |it: &str| [Event::Observed(path(it))];
    assert_eq!(ask(&mut peer, "/3300/0/0", 0), observed("/3300/0/0"));
    assert_eq!(ask(&mut peer, "/3300/0", 1), observed("/3300/0"));
    // One more is a Read, and is answered at once, also when it is of the same.
    assert_eq!(ask(&mut peer, "/3300/0", 2), []);
    let read = peer.only();
    assert_eq!(
        (code(&read), observe::sequence(&read)),
        ("2.05".into(), None)
    );
    // Those that ask again take no more room, and have one answer.
    for number in 0..100 {
        let token = number % 2;
        let uri = ["/3300/0/0", "/3300/0"][usize::from(token)];
        assert_eq!(ask(&mut peer, uri, token), observed(uri));
        assert_eq!(peer.sent(), []);
    }
    for token in [0, 1] {
        peer.pass(seconds(3));
        assert_eq!(peer.only().get_token(), [token]);
    }
    peer.quiet(seconds(1000));
}

#[test]
fn the_same_message_again_while_its_answer_waits_is_no_other_request() {
    let mut peer = rarely_confirmed();
    make_wait(&mut peer);
    peer.events();
    for _ in 0..3 {
        peer.message_id = 700;
        peer.give_unconfirmed(observe_request("/3300/0/0", None), b"a");
        assert_eq!(peer.sent(), []);
    }
    assert_eq!(peer.events(), [Event::Observed(VALUE)]);
    peer.pass(seconds(3));
    assert_eq!(peer.only().get_token(), b"a");
    peer.quiet(seconds(1000));
}

#[test]
fn what_cannot_be_observed_is_refused_at_once_whatever_waits() {
    let mut peer = rarely_confirmed();
    make_wait(&mut peer);
    peer.give_unconfirmed(observe_request("/3300/0/0", None), b"a");
    peer.events();
    for (uri, accept, expected) in [
        ("/3300/7", None, "4.04"),
        ("/0", None, "4.01"),
        ("/3300/0/1", Some(42), "4.06"),
    ] {
        peer.give_unconfirmed(observe_request(uri, accept), b"b");
        let refused = peer.only();
        assert_eq!(
            (code(&refused).as_str(), refused.get_token()),
            (expected, &b"b"[..])
        );
    }
    assert_eq!(peer.events(), []);
}

#[test]
fn what_cannot_be_had_any_more_when_the_first_answer_leaves_ends_the_observation() {
    const OTHER: Path = Path::Resource(3300, 1, 0);
    let vanish = |peer: &mut Peer| drop(peer.objects.2.meters.remove(&1));
    let break_format =
        |peer: &mut Peer| peer.objects.2.meters.get_mut(&1).unwrap().value = f64::NAN;
    let refuse = |peer: &mut Peer| peer.objects.2.fails = Some((OTHER, Error::Unauthorized));
    for (change, expected) in [
        (vanish as fn(&mut Peer), "4.04"),
        (break_format, "4.06"),
        (refuse, "4.01"),
    ] {
        for is_told in [true, false] {
            let mut peer = rarely_confirmed();
            peer.objects.2.meters.insert(1, Meter::default());
            (peer.client).objects_changed(&mut peer.objects, peer.now);
            let update = peer.only();
            peer.accept(&update, ResponseType::Changed);
            make_wait(&mut peer);
            peer.events();
            peer.give_unconfirmed(observe_request("/3300/1/0", Some(JSON)), b"a");
            assert_eq!(peer.events(), [Event::Observed(OTHER)]);
            change(&mut peer);
            if is_told {
                peer.changed(OTHER);
            }
            // It is known by then, or when the answer is made.
            peer.pass(seconds(3));
            let mut ended = peer.events();
            let mut last = peer.only();
            if matches!(last.header.code, MessageClass::Request(_)) {
                // An Update, as an instance is gone.
                peer.accept(&last, ResponseType::Changed);
                assert_eq!(peer.events().pop(), Some(Event::Updated));
                last = peer.only();
            }
            assert!(is_confirmable(&last));
            peer.acknowledge(&last);
            assert_eq!(
                (code(&last).as_str(), last.get_token()),
                (expected, &b"a"[..])
            );
            assert_eq!(observe::sequence(&last), None);
            ended.extend(peer.events());
            assert_eq!(ended, [Event::ObservationEnded(OTHER)]);
            peer.pass(seconds(1000));
            let is_request = |it: &Packet| matches!(it.header.code, MessageClass::Request(_));
            assert!(peer.sent().iter().all(is_request));
        }
    }
}

#[test]
fn a_first_answer_that_waited_has_what_the_request_asked_for() {
    let mut peer = rarely_confirmed();
    make_wait(&mut peer);
    let mut composite = request(RequestType::Fetch, "/");
    let paths = [path("/3300/0/0"), path("/3/0/16")];
    composite.payload = DataFormat::SenmlJson.encode_paths(None, &paths).unwrap();
    composite.add_option(CoapOption::ContentFormat, vec![JSON]);
    observe::set_action(&mut composite, Action::Register);
    peer.give_unconfirmed(composite, b"a");
    peer.pass(seconds(1));
    let mut large = observe_request("/3300/0", Some(JSON));
    // Blocks of 64 bytes.
    large.add_option(CoapOption::Block2, vec![2]);
    peer.give_unconfirmed(large, b"b");

    peer.pass(seconds(2));
    let first = peer.only();
    assert_eq!(first.get_token(), b"a");
    let mut expected = ["/3/0/16", "/3300/0/0"].map(String::from).to_vec();
    let mut found = names(&first);
    found.sort_unstable();
    expected.sort_unstable();
    assert_eq!(found, expected);
    peer.meter().name = "y".repeat(150);
    peer.pass(seconds(3));
    let second = peer.only();
    assert_eq!((second.get_token(), second.payload.len()), (&b"b"[..], 64));
    assert_eq!(
        second.get_first_option(CoapOption::Block2),
        Some(&vec![8 | 2])
    );
}

#[test]
fn a_late_answer_that_has_to_wait_is_confirmed_with_the_time_of_its_values() {
    let mut peer = Peer::new();
    peer.objects.2.busy = true;
    peer.give(observe_request("/3300/0/0", None), b"a");
    peer.pass(seconds(5));
    assert_eq!(code(&peer.only()), "0.00");
    peer.objects.2.busy = false;
    peer.client.update(peer.now);
    let update = peer.only();
    let ticket = peer.objects.2.tickets.remove(0);
    (peer.client).answer(ticket, Ok(20.0.into()), &mut peer.objects, peer.now);
    assert_eq!(peer.sent(), []);
    peer.now += seconds(1);
    peer.meter().value = 21.0;
    peer.accept(&update, ResponseType::Changed);
    let read_at = peer.now;
    peer.events();
    let first = peer.only();
    assert!(is_confirmable(&first));
    assert_eq!(text(&first), "21");
    peer.now += seconds(1);
    peer.acknowledge(&first);
    assert_eq!(notified_at(&peer.events()), [read_at]);
    peer.quiet(seconds(1000));
}

/// Has the object give what it was asked for first.
fn give_value(peer: &mut Peer, value: f64) {
    let ticket = peer.objects.2.tickets.remove(0);
    (peer.client).answer(ticket, Ok(value.into()), &mut peer.objects, peer.now);
}

#[test]
fn a_late_value_that_waits_for_its_turn_is_confirmed_with_the_time_when_it_was_read() {
    let mut peer = Peer::new();
    peer.observe("/3300/0/1", None, b"n");
    peer.observe("/3300/0/0", None, b"t");
    peer.meter().name = "b".into();
    peer.changed(path("/3300/0/1"));
    let first = peer.only();
    peer.objects.2.busy = true;
    peer.set(21.0);
    // The turn comes, and the object takes its time. Another has the turn meanwhile.
    peer.acknowledge(&first);
    peer.objects.2.busy = false;
    peer.meter().name = "c".into();
    peer.changed(path("/3300/0/1"));
    let second = peer.only();
    peer.now += seconds(1);
    give_value(&mut peer, 21.0);
    assert_eq!(peer.sent(), []);
    let read_at = peer.now;
    // Nobody says that it has changed.
    peer.now += seconds(1);
    peer.meter().value = 22.0;
    peer.acknowledge(&second);
    peer.events();
    assert_eq!(text(&peer.notified()), "21");
    assert_eq!(notified_at(&peer.events()), [read_at]);
}

#[test]
fn a_change_while_an_object_takes_its_time_for_a_first_answer_is_notified() {
    let mut peer = Peer::new();
    peer.objects.2.busy = true;
    peer.give(observe_request("/3300/0/0", None), b"t");
    peer.pass(seconds(5));
    peer.sent();
    peer.objects.2.busy = false;
    peer.set(21.0);
    // The object had read it before.
    give_value(&mut peer, 20.0);
    assert_eq!(text(&peer.notified()), "20");
    peer.pass(seconds(3));
    assert_eq!(text(&peer.notified()), "21");
}

#[test]
fn of_values_that_come_one_after_the_other_the_first_says_when_they_were_read() {
    for is_first in [true, false] {
        let mut peer = with_two_observed(Config::default());
        peer.objects.2.busy = true;
        if is_first {
            let request = composite(&["/3300/0/0", "/3300/1/0"], Action::Register);
            peer.give(request, b"n");
        } else {
            peer.set(21.0);
        }
        peer.pass(seconds(5));
        peer.sent();
        let read_at = peer.now;
        give_value(&mut peer, 21.0);
        peer.pass(seconds(5));
        assert_eq!(peer.sent(), []);
        give_value(&mut peer, 31.0);
        peer.events();
        let sent = peer.notified();
        let told = text(&sent);
        assert!(told.contains(":21.0") && told.contains(":31.0"), "{told}");
        let [Event::CompositeNotified { at, .. }] = peer.events()[..] else {
            panic!("not told that the server has it");
        };
        assert_eq!(at, read_at);
    }
}

#[test]
fn a_server_that_still_fetches_the_notification_before_sees_that_there_is_another() {
    let mut peer = Peer::new();
    peer.observe("/3300/0/1", None, b"t");
    let size = BlockSize::B1024.bytes();
    let mut notified = vec![];
    for name in ["x", "y"] {
        peer.meter().name = name.repeat(size + 10);
        peer.changed(path("/3300/0/1"));
        let first = peer.notified();
        assert!(has_more(&first));
        notified.push(first);
        if name == "x" {
            // It asks for the last block, which is lost.
            let block = peer.last_block("/3300/0/1");
            assert_eq!(text(&block), "x".repeat(10));
            peer.events();
        }
    }
    // It asks again, and nothing in the request says that it is for the one before.
    let etag = |packet: &Packet| packet.get_first_option(CoapOption::ETag).cloned();
    let block = peer.last_block("/3300/0/1");
    assert_ne!(etag(&block), etag(&notified[0]));
    assert_eq!(etag(&block), etag(&notified[1]));
    assert_eq!(peer.events().len(), 1);
    // So it gets the value anew.
    let again = peer.last_block("/3300/0/1");
    assert_eq!(text(&again), "y".repeat(10));
    assert_eq!(peer.events(), []);
}

#[test]
fn answers_that_wait_leave_a_notification_its_turn() {
    for gap in [500, 1000, 2000, 2900] {
        let mut peer = rarely_confirmed();
        make_wait(&mut peer);
        let next_at = peer.now + seconds(3);
        peer.meter().name = "c".into();
        peer.changed(path("/3300/0/1"));
        let uris = ["/3300/0/0", "/3300/0", "/3300", "/3/0"];
        let mut told_at = None;
        for (uri, token) in uris.iter().cycle().zip(1..=7_u8) {
            peer.give_unconfirmed(observe_request(uri, Some(JSON)), &[token]);
            let end = peer.now + Duration::from_millis(gap);
            while let Some(at) = peer.client.poll_timeout().filter(|at| *at <= end) {
                peer.now = at;
                (peer.client).handle_timeout(&mut peer.objects, peer.now);
                for packet in peer.sent() {
                    if packet.get_token() == b"n" {
                        told_at.get_or_insert(peer.now);
                    }
                }
            }
            peer.now = end;
        }
        assert_eq!(told_at, Some(next_at), "{gap}");
    }
}

#[test]
fn a_late_answer_ends_with_the_registration() {
    let mut peer = Peer::new();
    let accounts = peer.objects.0.accounts.values_mut();
    accounts.for_each(|it| it.disable_timeout = Some(1000));
    peer.objects.2.busy = true;
    peer.give(request(RequestType::Get, "/3300/0/1"), b"l");
    peer.pass(seconds(5));
    peer.sent();
    peer.give(request(RequestType::Post, "/1/0/4"), b"d");
    // Nobody answers the De-register, which the answer has to wait for.
    assert!(peer.sent().iter().any(|it| code(it) == "0.04"));
    let ticket = peer.objects.2.tickets.remove(0);
    let name = Ok(Value::String("a".into()).into());
    (peer.client).answer(ticket, name, &mut peer.objects, peer.now);
    let mut is_registered = false;
    for _ in 0..1500 {
        for packet in peer.sent() {
            assert_ne!(packet.get_token(), b"l");
            if code(&packet) == "0.02" {
                is_registered = true;
                peer.accept(&packet, ResponseType::Created);
            }
        }
        peer.pass(seconds(1));
    }
    assert!(is_registered);
}

#[test]
fn a_long_pmin_does_not_put_off_the_confirmation_of_each_day_when_values_are_stored() {
    let mut config = Config::default();
    config.confirm_every = Duration::MAX;
    let mut peer = Peer::with(config);
    peer.observe("/3300/0/0", Some(JSON), b"t");
    peer.client.disconnected(peer.now);
    peer.set(1.0);
    peer.pass(seconds(10));
    peer.set(2.0);
    peer.client.reconnected(peer.now);
    peer.events();
    peer.register();
    let two_days = 48 * 60 * 60;
    peer.write_attributes(&format!("/3300/0/0?pmin={two_days}"));
    peer.give_unconfirmed(observe_request("/3300/0/0", Some(JSON)), b"u");
    assert!(!is_confirmable(&peer.only()));
    let mut waited = Duration::ZERO;
    let next = loop {
        waited += seconds(60);
        assert!(waited < seconds(24 * 60 * 60));
        peer.pass(seconds(60));
        let sent = peer.sent().into_iter();
        let mut sent = sent.filter(|it| it.get_token() == b"u");
        if let Some(next) = sent.next() {
            break next;
        }
    };
    assert!(is_confirmable(&next));
    assert!(waited > seconds(22 * 60 * 60));
}

#[test]
fn a_last_notification_that_never_left_is_not_in_the_way_on_the_next_registration() {
    let mut peer = Peer::new();
    peer.objects.0.accounts.get_mut(&0).unwrap().lifetime = 60;
    (peer.client).objects_changed(&mut peer.objects, peer.now);
    let update = peer.only();
    peer.accept(&update, ResponseType::Changed);
    peer.observe("/3300/0/0", None, b"a");
    // Nobody answers this until the registration is over.
    peer.client.update(peer.now);
    assert_eq!(peer.sent().len(), 1);
    peer.objects.2.fails = Some((VALUE, Error::Unauthorized));
    peer.set(1.0);
    assert_eq!(peer.events().last(), Some(&Event::ObservationEnded(VALUE)));
    let register = loop {
        peer.pass(seconds(1));
        let sent = peer.sent();
        assert!(sent.iter().all(|it| code(it) != "4.01"));
        if let Some(register) = sent.into_iter().find(|it| {
            let query = it.get_option(CoapOption::UriQuery);
            query.is_some_and(|query| query.contains(&b"ep=dev".to_vec()))
        }) {
            break register;
        }
    };
    peer.accept(&register, ResponseType::Created);
    peer.objects.2.fails = None;
    peer.observe("/3300/0/0", None, b"b");
    peer.set(2.0);
    assert_eq!(peer.value(), "2");
}

#[test]
fn no_first_answer_that_waits_outlives_its_registration() {
    let mut peer = rarely_confirmed();
    make_wait(&mut peer);
    peer.give_unconfirmed(observe_request("/3300/0/0", None), b"a");
    peer.reconnect();
    peer.quiet(seconds(100));
}

#[test]
fn a_first_answer_that_never_left_is_stored_as_any_value_that_the_server_does_not_have() {
    // Also when the value is the same by then.
    for (value, expected) in [(1.0, "20@-13 1"), (20.0, "20@-13 20")] {
        let mut peer = rarely_confirmed();
        make_wait(&mut peer);
        peer.give_unconfirmed(observe_request("/3300/0/0", Some(JSON)), b"a");
        peer.reconnect();
        peer.meter().value = value;
        peer.now += seconds(10);
        let first = peer.observe("/3300/0/0", Some(JSON), b"a");
        assert_eq!(history(&first), value.to_string());
        peer.pass(seconds(3));
        assert_eq!(history(&peer.notified()), expected);
    }
}

#[test]
fn pmin_counts_from_when_the_first_answer_left() {
    for attributes in ["/3300/0/0?pmin=10", "/3300/0/0?pmin=10&pmax=11"] {
        let mut peer = rarely_confirmed();
        peer.write_attributes(attributes);
        make_wait(&mut peer);
        peer.give_unconfirmed(observe_request("/3300/0/0", None), b"a");
        peer.pass(seconds(3));
        assert_eq!(text(&peer.only()), "20");
        peer.set(1.0);
        peer.quiet(Duration::from_millis(9999));
        peer.pass(Duration::from_millis(1));
        assert_eq!(text(&peer.only()), "1", "{attributes}");
    }
}

#[test]
fn a_server_that_asks_again_before_it_has_an_answer_gets_the_same_values_once() {
    let mut peer = rarely_confirmed();
    make_wait(&mut peer);
    for value in [20.0, 21.0] {
        peer.meter().value = value;
        peer.give_unconfirmed(observe_request("/3300/0/0", Some(JSON)), b"a");
        peer.pass(seconds(1));
    }
    peer.pass(seconds(1));
    assert_eq!(history(&peer.only()), "21");
    peer.quiet(seconds(1000));
}

#[test]
fn what_was_stored_follows_a_first_answer_that_waited_and_the_newest_value_is_last() {
    let mut peer = rarely_confirmed();
    peer.observe("/3300/0/0", Some(JSON), b"a");
    // Nobody confirms this for a while, and what comes after it is stored.
    peer.give(observe_request("/3300/0/1", None), b"n");
    peer.sent();
    peer.pass(seconds(3700));
    peer.set(21.0);
    let lost = peer.only();
    assert!(is_confirmable(&lost));
    for value in [22.0, 23.0] {
        peer.pass(seconds(10));
        peer.set(value);
        peer.sent();
    }
    // The server asks again, and the answer has to wait for that.
    peer.give_unconfirmed(observe_request("/3300/0/0", Some(JSON)), b"a");
    assert_eq!(peer.sent(), []);
    peer.pass(seconds(1));
    peer.meter().value = 24.0;
    peer.acknowledge(&lost);
    let first = peer.only();
    assert_eq!(
        (is_confirmable(&first), history(&first)),
        (false, "24".into())
    );
    peer.quiet(Duration::from_millis(2999));
    peer.pass(Duration::from_millis(1));
    let second = history(&peer.notified());
    assert!(second.ends_with(" 24"), "{second}");
    assert!(second.contains("22@") && second.contains("23@"), "{second}");
    peer.quiet(seconds(1000));
}

/// Has a confirmable request of the server get its first answer in a message of its own, which had to
/// wait. Returns that.
fn late_first_answer(peer: &mut Peer, in_the_way: &Packet, token: &[u8]) -> Packet {
    peer.objects.2.busy = true;
    peer.give(observe_request("/3300/0/0", Some(JSON)), token);
    peer.pass(seconds(2));
    peer.sent();
    peer.objects.2.busy = false;
    let ticket = peer.objects.2.tickets.remove(0);
    let value = Ok(peer.meter().value.into());
    (peer.client).answer(ticket, value, &mut peer.objects, peer.now);
    assert_eq!(peer.sent(), []);
    if matches!(in_the_way.header.code, MessageClass::Request(_)) {
        peer.accept(in_the_way, ResponseType::Changed);
    } else {
        peer.acknowledge(in_the_way);
    }
    let first = peer.only();
    assert!(is_confirmable(&first));
    assert_eq!(first.get_token(), token);
    first
}

#[test]
fn what_was_stored_follows_a_late_first_answer_after_3_seconds_also_when_that_is_confirmed_before()
{
    let mut peer = Peer::new();
    peer.observe("/3300/0/0", Some(JSON), b"a");
    peer.set(21.0);
    let lost = peer.only();
    for value in [22.0, 23.0] {
        peer.pass(seconds(10));
        peer.set(value);
        peer.sent();
    }
    let first = late_first_answer(&mut peer, &lost, b"a");
    assert_eq!(history(&first), "23");
    peer.acknowledge(&first);
    peer.quiet(Duration::from_millis(2999));
    peer.pass(Duration::from_millis(1));
    let second = history(&peer.notified());
    assert!(
        second.contains("22@") && second.ends_with(" 23"),
        "{second}"
    );
    peer.quiet(seconds(1000));
}

#[test]
fn a_late_first_answer_that_nobody_confirmed_is_stored() {
    let mut peer = Peer::new();
    peer.client.update(peer.now);
    let update = peer.only();
    late_first_answer(&mut peer, &update, b"a");
    peer.reconnect();
    peer.meter().value = 1.0;
    peer.now += seconds(10);
    assert_eq!(history(&peer.observe("/3300/0/0", Some(JSON), b"a")), "1");
    peer.pass(seconds(3));
    assert_eq!(history(&peer.notified()), "20@-13 1");
}

#[test]
fn a_notification_that_never_left_is_not_in_the_way_on_the_next_registration() {
    let mut peer = Peer::new();
    peer.observe("/3300/0/0", None, b"a");
    // This is made, but nobody asks for it.
    peer.set(1.0);
    peer.client.register(peer.now);
    peer.events();
    peer.register();
    peer.observe("/3300/0/0", None, b"b");
    peer.set(2.0);
    assert_eq!(peer.value(), "2");
}

#[test]
fn a_notification_that_waits_for_a_request_has_the_value_of_when_it_is_sent() {
    let mut peer = Peer::new();
    peer.observe("/3300/0/0", None, b"t");
    peer.client.update(peer.now);
    let update = peer.only();
    peer.set(1.0);
    assert_eq!(peer.sent(), []);
    peer.pass(seconds(1));
    peer.set(2.0);
    assert_eq!(peer.sent(), []);
    peer.accept(&update, ResponseType::Changed);
    assert_eq!(peer.value(), "2");
    peer.quiet(seconds(1000));
}

#[test]
fn what_is_due_while_a_request_is_in_the_way_is_stored() {
    let mut peer = Peer::new();
    peer.observe("/3300/0/0", Some(JSON), b"t");
    peer.client.update(peer.now);
    let update = peer.only();
    peer.pass(seconds(5));
    peer.set(1.0);
    peer.pass(seconds(5));
    peer.set(2.0);
    peer.sent();
    peer.accept(&update, ResponseType::Changed);
    assert_eq!(history(&peer.notified()), "1@-5 2@-0.00390625 2");
}

#[test]
fn a_value_that_came_late_waits_when_it_has_to_be_confirmed_by_then() {
    let mut config = Config::default();
    config.confirm_every = seconds(10);
    let mut peer = Peer::with(config);
    peer.observe("/3300/0/0", None, b"t");
    peer.pass(seconds(5));
    peer.client.update(peer.now);
    let update = peer.only();
    peer.pass(seconds(4));
    peer.objects.2.busy = true;
    peer.set(1.0);
    peer.pass(seconds(3));
    peer.sent();
    // It was due when it could still go without a confirmation, which the Update does not hold up.
    peer.objects.2.busy = false;
    let ticket = peer.objects.2.tickets.remove(0);
    let contents = Ok(Value::Float(1.0).into());
    (peer.client).answer(ticket, contents, &mut peer.objects, peer.now);
    assert_eq!(peer.sent(), []);
    // Nothing is due until the Update is acknowledged or sent again.
    peer.pass(seconds(1));
    peer.sent();
    peer.accept(&update, ResponseType::Changed);
    assert_eq!(peer.value(), "1");
}

#[test]
fn an_answer_that_an_older_notification_may_be_taken_for_is_said_again() {
    fn again(_: &mut Peer) {}
    fn cancel(peer: &mut Peer) {
        let mut cancel = request(RequestType::Get, "/3300/0/0");
        observe::set_action(&mut cancel, Action::Deregister);
        peer.ask(cancel, b"t");
    }
    for end in [again, cancel] {
        let mut peer = Peer::new();
        peer.observe("/3300/0/0", None, b"t");
        peer.set(1.0);
        let old = peer.only();
        peer.meter().value = 2.0;
        end(&mut peer);
        // The server gets the old one after it has asked, and never this answer.
        let lost = peer.observe("/3300/0/0", None, b"t");
        assert_eq!(text(&lost), "2");
        peer.acknowledge(&old);
        peer.quiet(Duration::from_millis(2999));
        peer.pass(Duration::from_millis(1));
        assert_eq!(peer.value(), "2");
        peer.quiet(seconds(1000));

        // Nothing from before can arrive any more.
        peer.observe("/3300/0/0", None, b"t");
        peer.quiet(seconds(1000));

        // A notification may arrive for 145 seconds (RFC 7252, section 4.8.2).
        for (after, is_said_again) in [(144, true), (145, false)] {
            peer.set(peer.objects.2.meters[&0].value + 1.0);
            peer.notified();
            peer.quiet(seconds(after));
            end(&mut peer);
            peer.observe("/3300/0/0", None, b"t");
            peer.pass(seconds(3));
            let again = peer.sent();
            assert_eq!(!again.is_empty(), is_said_again, "{after}");
            again.iter().for_each(|again| peer.acknowledge(again));
            peer.quiet(seconds(1000));
        }
    }
}

#[test]
fn an_answer_is_said_again_also_when_the_server_has_asked_twice_since_the_notification() {
    let mut peer = Peer::new();
    peer.observe("/3300/0/0", None, b"t");
    peer.set(1.0);
    peer.notified();
    for _ in 0..2 {
        peer.observe("/3300/0/0", None, b"t");
    }
    peer.pass(seconds(3));
    assert_eq!(peer.value(), "1");
    peer.quiet(seconds(1000));
}

#[test]
fn no_answer_is_taken_for_a_notification_of_another_connection() {
    let mut peer = Peer::new();
    peer.observe("/3300/0/0", None, b"t");
    peer.set(1.0);
    peer.notified();
    peer.reconnect();
    peer.observe("/3300/0/0", None, b"t");
    peer.quiet(seconds(1000));
}

#[test]
fn a_first_answer_that_may_be_lost_is_said_again() {
    let mut config = Config::default();
    config.confirm_every = seconds(60);
    let mut peer = Peer::with(config);
    peer.give_unconfirmed(observe_request("/3300/0/0", None), b"t");
    assert!(!is_confirmable(&peer.only()));
    peer.quiet(seconds(59));
    peer.pass(seconds(1));
    assert_eq!(peer.value(), "20");
    peer.quiet(seconds(100_000));
}

#[test]
fn a_notification_and_a_late_answer_are_not_outstanding_together() {
    let late_answer = |peer: &mut Peer| {
        peer.objects.2.busy = true;
        peer.give(request(RequestType::Get, "/3300/0/1"), b"late");
        peer.pass(seconds(5));
        assert_eq!(peer.only().header.code, MessageClass::Empty);
        peer.objects.2.busy = false;
    };
    let answer = |peer: &mut Peer| {
        let ticket = peer.objects.2.tickets.remove(0);
        let contents = Ok(Value::String("a".into()).into());
        (peer.client).answer(ticket, contents, &mut peer.objects, peer.now);
    };
    let mut peer = rarely_confirmed();
    peer.observe("/3300/0/0", None, b"t");
    late_answer(&mut peer);
    answer(&mut peer);
    let unacknowledged = peer.only();
    assert!(is_confirmable(&unacknowledged));
    peer.set(1.0);
    peer.quiet(seconds(1));
    peer.acknowledge(&unacknowledged);
    assert_eq!(text(&peer.only()), "1");

    // The other way round.
    peer.pass(seconds(5));
    late_answer(&mut peer);
    peer.set(2.0);
    assert_eq!(text(&peer.only()), "2");
    answer(&mut peer);
    // The answer has no Observe option, but is a response like others.
    peer.quiet(Duration::from_millis(2999));
    peer.pass(Duration::from_millis(1));
    assert_eq!(peer.notified().get_token(), b"late");
}

#[test]
fn a_reset_ends_an_observation() {
    for confirm_every in [seconds(0), seconds(3600)] {
        let mut config = Config::default();
        config.confirm_every = confirm_every;
        let mut peer = Peer::with(config);
        peer.observe("/3300/0/0", None, b"t");
        peer.set(21.0);
        let notification = peer.only();
        peer.empty(MessageType::Reset, &notification);
        assert_eq!(peer.events(), [Event::ObservationEnded(VALUE)]);
        peer.set(22.0);
        peer.quiet(seconds(100_000));
        assert!(peer.client.is_registered());
    }
}

#[test]
fn a_reset_leaves_the_turn_to_the_other_observations() {
    let mut peer = Peer::new();
    peer.observe("/3300/0/0", None, b"a");
    peer.observe("/3300/0/1", None, b"b");
    peer.set(21.0);
    let rejected = peer.only();
    // This one waits for its turn, which the reset gives it.
    peer.meter().name = "new".into();
    peer.changed(path("/3300/0/1"));
    assert_eq!(peer.sent(), []);
    peer.empty(MessageType::Reset, &rejected);
    assert_eq!(peer.value(), "new");
    // Also one that is made later.
    peer.events();
    peer.observe("/3300/0/0", None, b"c");
    peer.set(22.0);
    assert_eq!(peer.value(), "22");
}

#[test]
fn a_get_with_the_token_cancels() {
    let mut peer = Peer::new();
    peer.observe("/3300/0/0", None, b"t");
    peer.observe("/3300/0/1", None, b"u");
    let mut cancel = request(RequestType::Get, "/3300/0/0");
    observe::set_action(&mut cancel, Action::Deregister);
    let answer = peer.ask(cancel.clone(), b"t");
    assert_eq!(code(&answer), "2.05");
    assert_eq!(text(&answer), "20");
    assert_eq!(observe::sequence(&answer), None);
    assert_eq!(peer.events(), [Event::ObservationEnded(VALUE)]);
    // One with a token that is not known is a Read.
    assert_eq!(text(&peer.ask(cancel, b"x")), "20");
    assert_eq!(peer.events(), []);
    peer.set(22.0);
    assert_eq!(peer.sent(), []);
    peer.meter().name = "b".into();
    peer.changed(Path::Root);
    assert_eq!(peer.value(), "b");
}

#[test]
fn an_observation_takes_the_place_of_the_one_with_its_token() {
    let mut peer = Peer::new();
    let first = peer.observe("/3300/0/0", None, b"t");
    let again = peer.observe("/3300/0/0", None, b"t");
    assert!(observe::sequence(&again) > observe::sequence(&first));
    peer.set(1.0);
    assert_eq!(peer.notified().get_token(), b"t");
    assert_eq!(peer.sent(), []);

    // In another format it is another.
    peer.observe("/3300/0/0", Some(JSON), b"j");
    peer.set(2.0);
    let mut tokens = [peer.notified(), peer.notified()].map(|n| n.get_token().to_vec());
    tokens.sort();
    assert_eq!(tokens, [b"j", b"t"]);

    // The token is now for this.
    peer.observe("/3300/0/1", None, b"t");
    peer.set(3.0);
    assert_eq!(peer.notified().get_token(), b"j");
    assert_eq!(peer.sent(), []);
}

/// The tokens of the notifications that are sent now, which the server acknowledges.
fn told(peer: &mut Peer) -> Vec<Vec<u8>> {
    let mut tokens = vec![];
    while let [notification] = &peer.sent()[..] {
        peer.acknowledge(notification);
        tokens.push(notification.get_token().to_vec());
    }
    tokens.sort();
    tokens
}

#[test]
fn the_same_is_observed_with_two_tokens_and_each_ends_alone() {
    fn reset(peer: &mut Peer) {
        peer.set(100.0);
        // The least recent is first, which is the one before.
        let first = peer.only();
        assert_eq!(first.get_token(), b"a");
        peer.empty(MessageType::Reset, &first);
        assert_eq!(peer.value(), "100");
    }
    fn cancel(peer: &mut Peer, uri: &str) {
        let mut cancel = request(RequestType::Get, uri);
        observe::set_action(&mut cancel, Action::Deregister);
        peer.ask(cancel, b"a");
    }
    let ends: [fn(&mut Peer); 5] = [
        reset,
        |peer| cancel(peer, "/3300/0/0"),
        // It goes by the token, whatever it is of (RFC 7641, section 4.1).
        |peer| cancel(peer, "/3300/0/1"),
        |peer| {
            assert_eq!(
                code(&peer.ask(observe_request("/3300/7/0", None), b"a")),
                "4.04"
            )
        },
        |peer| drop(peer.ask(observe_request("/3300/0/1", None), b"a")),
    ];
    for end in ends {
        let mut peer = Peer::new();
        peer.observe("/3300/0/0", None, b"a");
        peer.pass(seconds(1));
        peer.observe("/3300/0/0", None, b"b");
        peer.set(1.0);
        assert_eq!(told(&mut peer), [b"a", b"b"]);
        peer.pass(seconds(10));
        peer.events();
        end(&mut peer);
        assert!(peer.events().contains(&Event::ObservationEnded(VALUE)));
        peer.set(2.0);
        assert_eq!(told(&mut peer), [b"b"]);
    }
}

#[test]
fn a_late_request_of_the_last_registration_does_not_end_the_observation() {
    let mut peer = Peer::new();
    peer.observe("/3300/0/0", None, b"new");
    peer.pass(seconds(1));
    peer.observe("/3300/0/0", None, b"old");
    peer.set(1.0);
    for _ in 0..2 {
        let notification = peer.only();
        // The server does not know that token any more.
        match notification.get_token() {
            b"old" => peer.empty(MessageType::Reset, &notification),
            _ => peer.acknowledge(&notification),
        }
    }
    peer.set(2.0);
    assert_eq!(told(&mut peer), [b"new"]);
}

#[test]
fn a_request_whose_value_comes_after_that_of_a_newer_one_does_not_end_it() {
    let mut peer = Peer::new();
    peer.objects.2.busy = true;
    // The server gives up on the first, and asks again with another token.
    for token in [b"a", b"b"] {
        peer.give(observe_request("/3300/0/0", None), token);
        peer.pass(seconds(2));
        peer.sent();
    }
    peer.objects.2.busy = false;
    for (index, token) in [(1, b"b"), (0, b"a")] {
        let ticket = peer.objects.2.tickets.remove(index);
        (peer.client).answer(ticket, Ok(20.0.into()), &mut peer.objects, peer.now);
        let answer = peer.only();
        assert_eq!(answer.get_token(), token);
        match token {
            b"b" => peer.acknowledge(&answer),
            _ => peer.empty(MessageType::Reset, &answer),
        }
    }
    peer.pass(seconds(10));
    peer.set(21.0);
    assert_eq!(peer.notified().get_token(), b"b");
}

#[test]
fn new_tokens_for_the_same_have_a_limit_and_end_no_other() {
    let mut peer = Peer::new();
    let limit = Config::default().max_observations;
    for token in 0..100u8 {
        let answer = peer.ask(observe_request("/3300/0/0", None), &[token]);
        assert_eq!(code(&answer), "2.05");
        let is_observed = observe::sequence(&answer).is_some();
        assert_eq!(is_observed, usize::from(token) < limit);
    }
    peer.set(1.0);
    let expected: Vec<_> = (0..limit as u8).map(|token| vec![token]).collect();
    assert_eq!(told(&mut peer), expected);
}

#[test]
fn a_notification_that_is_not_acknowledged_says_nothing_of_the_same_with_another_token() {
    let mut config = Config::default();
    config.transfers.exchange.nstart = 2;
    let mut peer = Peer::with(config);
    peer.observe("/3300/0/0", None, b"a");
    peer.observe("/3300/0/0", None, b"b");
    peer.set(1.0);
    let mut value = 1.0;
    while peer.client.is_registered() {
        for notification in peer.sent() {
            if notification.get_token() == b"b" {
                peer.acknowledge(&notification);
                assert_eq!(text(&notification), value.to_string());
            }
        }
        let at = peer.client.poll_timeout().unwrap();
        peer.pass(at - peer.now);
        if peer.client.is_registered() {
            value += 1.0;
            peer.set(value);
        }
    }
    // After the last time-out the server counts as gone, and with it the registration.
    assert!(value > 4.0, "{value}");
    let ended = Event::ObservationEnded(VALUE);
    assert!(!peer.events().contains(&ended));
}

#[test]
fn what_was_stored_is_told_once_after_the_same_was_observed_with_two_tokens() {
    for is_confirmed in [true, false] {
        let mut config = Config::default();
        config.transfers.exchange.nstart = 2;
        let mut peer = Peer::with(config);
        peer.observe("/3300/0/0", Some(JSON), b"a");
        peer.client.disconnected(peer.now);
        for value in [1.0, 2.0] {
            peer.now += seconds(10);
            peer.set(value);
        }
        peer.reconnect();
        // The first of the two takes over what is stored, and the server never gets that.
        peer.observe("/3300/0/0", Some(JSON), b"b");
        peer.pass(seconds(1));
        peer.observe("/3300/0/0", Some(JSON), b"c");
        peer.pass(seconds(9));
        peer.set(3.0);
        for notification in peer.sent() {
            if notification.get_token() == b"c" && is_confirmed {
                peer.acknowledge(&notification);
            }
        }
        peer.reconnect();
        peer.pass(seconds(10));
        peer.observe("/3300/0/0", Some(JSON), b"d");
        peer.pass(seconds(3));
        let told = history(&peer.notified());
        let expected = match is_confirmed {
            true => "1@-33 2@-23 3",
            false => "1@-33 2@-23 3@-13 3",
        };
        assert_eq!(told, expected);
        peer.quiet(seconds(1000));
    }
}

#[test]
fn what_several_of_the_same_have_stored_is_told_in_order_and_once() {
    let mut config = Config::default();
    config.max_stored_notifications = 100;
    let mut peer = Peer::with(config);
    let mut value = 0;
    let mut change = |peer: &mut Peer| {
        for _ in 0..6 {
            peer.pass(seconds(1));
            value += 1;
            peer.set(value.into());
        }
    };
    peer.observe("/3300/0/0", Some(JSON), b"a");
    // Nobody acknowledges it for 2 seconds, and from then on what changes is stored.
    peer.client.update(peer.now);
    peer.only();
    for token in [b"b", b"c"] {
        change(&mut peer);
        let answer = peer.ask_among(observe_request("/3300/0/0", Some(JSON)), token);
        assert!(observe::sequence(&answer).is_some());
    }
    peer.pass(seconds(1));
    peer.set(13.0);
    peer.pass(seconds(5));
    peer.reconnect();
    peer.observe("/3300/0/0", Some(JSON), b"d");
    peer.pass(seconds(3));
    let told = history(&peer.notified());
    // The answers to the second and the third had 6 and 12.
    let values = told.split(' ').map(|one| one.split('@').next().unwrap());
    assert_eq!(
        values.collect::<Vec<_>>(),
        ["2", "3", "4", "5", "7", "8", "9", "10", "11", "13", "13"]
    );
    peer.quiet(seconds(1000));
}

#[test]
fn an_answer_without_a_number_ends_the_observation_with_its_token() {
    let missing = "/3300/7/0";
    for (uri, error, expected) in [
        ("/3300/0/0", Some(Error::Unavailable), "5.03"),
        ("/3300/0/0", Some(Error::Internal), "5.00"),
        (missing, None, "4.04"),
    ] {
        let mut peer = Peer::new();
        peer.observe("/3300/0/0", None, b"t");
        peer.observe("/3300/0/1", None, b"u");
        peer.objects.2.error = error;
        let answer = peer.ask(observe_request(uri, None), b"t");
        assert_eq!(code(&answer), expected);
        assert_eq!(observe::sequence(&answer), None);
        assert_eq!(peer.events(), [Event::ObservationEnded(VALUE)]);
        peer.objects.2.error = None;
        peer.set(21.0);
        peer.quiet(seconds(100));
        // The other goes on.
        peer.meter().name = "b".into();
        peer.changed(path("/3300/0/1"));
        assert_eq!(peer.notified().get_token(), b"u");
    }
}

#[test]
fn an_observation_too_many_is_a_read() {
    let mut config = Config::default();
    config.max_observations = 1;
    let mut peer = Peer::with(config);
    peer.observe("/3300/0/0", None, b"t");
    let answer = peer.ask(observe_request("/3300/0/1", None), b"u");
    assert_eq!(text(&answer), "a");
    assert_eq!(observe::sequence(&answer), None);
    assert_eq!(peer.events(), []);
    // One of the same with another token is one more, and one with the same token is not.
    let answer = peer.ask(observe_request("/3300/0/0", None), b"v");
    assert_eq!(observe::sequence(&answer), None);
    assert_eq!(peer.events(), []);
    peer.observe("/3300/0/0", None, b"t");
    peer.meter().name = "b".into();
    peer.meter().value = 1.0;
    peer.changed(Path::Root);
    assert_eq!(peer.value(), "1");
    assert_eq!(peer.sent(), []);
}

#[test]
fn a_deleted_instance_ends_its_observations() {
    let mut peer = Peer::new();
    peer.observe("/3300/0/0", None, b"t");
    peer.observe("/3300", Some(JSON), b"all");
    peer.give(request(RequestType::Delete, "/3300/0"), b"d");
    let mut sent = peer.sent();
    assert_eq!(code(&sent.remove(0)), "2.02");
    while let Some(packet) = sent.pop() {
        if code(&packet) != "0.02" {
            peer.acknowledge(&packet);
            sent.extend(peer.sent());
        }
        if packet.get_token() == b"t" {
            assert_eq!(code(&packet), "4.04");
            assert!(is_confirmable(&packet));
            assert_eq!(observe::sequence(&packet), None);
        } else if packet.get_token() == b"all" {
            assert_eq!(code(&packet), "2.05");
            assert_eq!(text(&packet), "");
        } else {
            // The Update that says that the instance is gone.
            assert_eq!(code(&packet), "0.02");
            peer.accept(&packet, ResponseType::Changed);
            sent.extend(peer.sent());
        }
    }
    let events = peer.events();
    assert!(
        events.contains(&Event::ObservationEnded(VALUE)),
        "{events:?}"
    );
    // The object is still observed, with instances to come.
    peer.objects.2.meters.insert(4, Meter::default());
    (peer.client).objects_changed(&mut peer.objects, peer.now);
    let update = peer.only();
    peer.accept(&update, ResponseType::Changed);
    assert!(text(&peer.notified()).contains("4/0"));
    // The value that was observed is not, also when it is there again.
    peer.objects.2.meters.insert(0, Meter::default());
    (peer.client).objects_changed(&mut peer.objects, peer.now);
    let update = peer.only();
    peer.accept(&update, ResponseType::Changed);
    assert_eq!(peer.notified().get_token(), b"all");
    peer.set(30.0);
    assert_eq!(peer.notified().get_token(), b"all");
    peer.quiet(seconds(1000));
}

#[test]
fn a_value_that_comes_later_is_notified_then() {
    let mut peer = Peer::new();
    peer.objects.2.busy = true;
    // The first is also the answer to the request.
    peer.give(observe_request("/3300/0/0", None), b"t");
    assert_eq!(code(&peer.only()), "0.00");
    let answer = |peer: &mut Peer, value: f64| {
        let ticket = peer.objects.2.tickets.remove(0);
        let now = peer.now;
        (peer.client).answer(ticket, Ok(value.into()), &mut peer.objects, now);
    };
    answer(&mut peer, 1.0);
    let first = peer.notified();
    assert_eq!(text(&first), "1");
    assert!(observe::sequence(&first).is_some());

    peer.changed(VALUE);
    peer.changed(VALUE);
    assert_eq!(peer.objects.2.tickets.len(), 1);
    assert_eq!(peer.sent(), []);
    answer(&mut peer, 2.0);
    assert_eq!(peer.value(), "2");
    // It was told again while it waited, so it looks again. The value is the same.
    answer(&mut peer, 2.0);
    assert_eq!(peer.sent(), []);
    assert_eq!(peer.objects.2.tickets.len(), 0);
}

#[test]
fn a_value_that_is_not_to_be_had_is_tried_again() {
    let mut peer = Peer::new();
    peer.observe("/3300/0/0", None, b"t");
    for error in [Error::Unavailable, Error::Internal] {
        peer.objects.2.error = Some(error);
        peer.set(peer.objects.2.meters[&0].value + 1.0);
        peer.quiet(seconds(29));
    }
    peer.objects.2.error = None;
    peer.pass(seconds(30));
    assert_eq!(peer.value(), "22");
    // One that never comes is given up.
    peer.objects.2.busy = true;
    peer.set(23.0);
    peer.objects.2.busy = false;
    peer.quiet(seconds(93));
    peer.pass(seconds(30));
    assert_eq!(peer.value(), "23");
}

/// What a notification of the values in SenML JSON has: the ends of their paths.
fn names(packet: &Packet) -> Vec<String> {
    let nodes = DataFormat::SenmlJson
        .decode(
            Path::Root,
            &packet.payload,
            DecodeOptions::default(),
            |_, _| None,
        )
        .unwrap();
    nodes.iter().map(|node| node.path.to_string()).collect()
}

/// The client with two instances, and the server observes this.
fn with_two(uri: &str) -> Peer {
    let mut peer = Peer::new();
    let other = peer.meter().clone();
    peer.objects.2.meters.insert(1, other);
    (peer.client).objects_changed(&mut peer.objects, peer.now);
    let update = peer.only();
    peer.accept(&update, ResponseType::Changed);
    peer.observe(uri, Some(JSON), b"t");
    peer.events();
    peer
}

#[test]
fn a_notification_of_an_instance_or_object_leaves_out_what_cannot_be_read_now() {
    let all = ["/3300/0/0", "/3300/0/1", "/3300/1/0", "/3300/1/1"];
    for (uri, all) in [("/3300/0", &all[..2]), ("/3300", &all[..])] {
        for error in [Error::Unavailable, Error::Internal] {
            let mut peer = with_two(uri);
            peer.objects.2.fails = Some((VALUE, error));
            peer.meter().name = "b".into();
            peer.changed(path("/3300/0/1"));
            let notification = peer.notified();
            assert_eq!(names(&notification), all[1..]);
            assert!(text(&notification).contains(r#""vs":"b""#));
            // It asks again each half a minute, and says nothing while that is so.
            let reads = peer.objects.2.reads;
            peer.quiet(seconds(3599));
            assert_eq!(peer.objects.2.reads - reads, 119 * all.len());
            peer.objects.2.fails = None;
            peer.pass(seconds(1));
            assert_eq!(names(&peer.notified()), all);
            let reads = peer.objects.2.reads;
            peer.quiet(seconds(100));
            assert_eq!(peer.objects.2.reads, reads);
        }
    }
}

#[test]
fn an_instance_of_which_nothing_can_be_read_is_not_notified_as_empty() {
    let mut peer = with_two("/3300/0");
    peer.objects.2.fails = Some((path("/3300/0"), Error::Unavailable));
    peer.set(21.0);
    peer.quiet(seconds(3599));
    peer.objects.2.fails = None;
    peer.pass(seconds(1));
    assert!(peer.value().contains("21"));
    // One that is refused for good ends it.
    peer.events();
    peer.objects.2.fails = Some((path("/3300/0"), Error::NotAllowed));
    peer.set(22.0);
    assert_eq!(code(&peer.notified()), "4.05");
    assert_eq!(peer.events(), [Event::ObservationEnded(path("/3300/0"))]);
}

#[test]
fn a_value_that_is_refused_for_good_is_left_out_and_not_asked_for_again() {
    let mut peer = with_two("/3300/0");
    peer.objects.2.fails = Some((VALUE, Error::Unauthorized));
    peer.set(21.0);
    assert_eq!(names(&peer.notified()), ["/3300/0/1"]);
    let reads = peer.objects.2.reads;
    peer.quiet(seconds(3600));
    assert_eq!(peer.objects.2.reads, reads);
}

#[test]
fn a_value_that_never_comes_does_not_keep_the_rest_of_the_instance_from_the_server() {
    let mut peer = with_two("/3300/0");
    peer.objects.2.busy = true;
    peer.set(21.0);
    assert_eq!(peer.sent(), []);
    // The name is there, and nobody answers for the value.
    peer.objects.2.busy = false;
    peer.meter().name = "b".into();
    peer.pass(seconds(300));
    assert_eq!(names(&peer.sent()[0]), ["/3300/0/1"]);
}

#[test]
fn an_instance_is_not_observed_when_one_of_its_values_cannot_be_read() {
    let mut peer = Peer::new();
    peer.objects.2.fails = Some((VALUE, Error::Unavailable));
    let answer = peer.ask(observe_request("/3300/0", Some(JSON)), b"t");
    assert_eq!(code(&answer), "5.03");
    assert_eq!(observe::sequence(&answer), None);
    assert_eq!(peer.events(), []);
}

#[test]
fn a_value_that_the_format_cannot_hold_ends_the_observation() {
    let mut peer = Peer::new();
    peer.observe("/3300/0/0", Some(JSON), b"t");
    peer.set(f64::NAN);
    assert_eq!(code(&peer.notified()), "4.06");
    assert_eq!(peer.events(), [Event::ObservationEnded(VALUE)]);
}

#[test]
fn a_large_notification_goes_in_blocks_of_the_size_asked_for() {
    let mut peer = Peer::new();
    let mut get = observe_request("/3300/0/1", None);
    // Blocks of 64 bytes, from the first.
    get.add_option(CoapOption::Block2, vec![2]);
    peer.ask(get, b"t");
    let name: String = ('a'..='z').cycle().take(150).collect();
    peer.meter().name = name.clone();
    peer.changed(Path::Object(3300));
    let first = peer.notified();
    assert_eq!(first.payload.len(), BlockSize::B64.bytes());
    assert_eq!(
        first.get_first_option(CoapOption::Block2),
        Some(&vec![0x0a])
    );
    assert!(observe::sequence(&first).is_some());

    // Another waits until the server has it all.
    peer.meter().name = "short".into();
    peer.changed(Path::Object(3300));
    let mut whole = first.payload.clone();
    for num in 1..3 {
        assert_eq!(peer.sent(), []);
        let mut get = request(RequestType::Get, "/3300/0/1");
        get.add_option(CoapOption::Block2, vec![num << 4 | 2]);
        peer.give(get, b"rest");
        let sent = peer.sent();
        let block = &sent[0];
        assert_eq!(observe::sequence(block), None);
        assert_eq!(
            block.get_first_option(CoapOption::ETag),
            first.get_first_option(CoapOption::ETag)
        );
        whole.extend(&block.payload);
        if num == 2 {
            assert_eq!(text(&sent[1]), "short");
        }
    }
    assert_eq!(whole, name.as_bytes());
}

#[test]
fn a_large_notification_that_is_not_fetched_holds_up_the_next_for_a_while() {
    let mut peer = Peer::new();
    peer.observe("/3300/0/1", None, b"t");
    peer.meter().name = "x".repeat(3000);
    peer.changed(Path::Root);
    peer.notified();
    peer.meter().name = "short".into();
    peer.changed(Path::Root);
    peer.quiet(seconds(92));
    peer.pass(seconds(1));
    assert_eq!(peer.value(), "short");
}

#[test]
fn a_notification_that_is_never_acknowledged_has_the_client_register_again() {
    let mut peer = Peer::new();
    peer.observe("/3300/0/0", None, b"t");
    peer.set(21.0);
    let notification = peer.only();
    let mut sent = 1;
    while peer.client.is_registered() {
        let at = peer.client.poll_timeout().unwrap();
        peer.pass(at - peer.now);
        sent += peer.sent().iter().filter(|p| **p == notification).count();
    }
    assert_eq!(sent, 5);
    assert_eq!(peer.events(), [Event::RegistrationLost(Failure::TimedOut)]);
    assert!(peer.now - START <= seconds(93));
    // The Register was among what was sent. It is sent again.
    peer.pass(seconds(3));
    peer.register();
    // The server does not observe any more, nor does it know the token.
    peer.set(22.0);
    peer.quiet(seconds(100_000));
}

#[test]
fn an_update_leaves_the_observations() {
    let mut peer = Peer::new();
    peer.observe("/3300/0/0", None, b"t");
    peer.client.update(peer.now);
    let update = peer.only();
    peer.accept(&update, ResponseType::Changed);
    peer.set(21.0);
    assert_eq!(peer.value(), "21");
}

#[test]
fn a_new_registration_ends_the_observations() {
    let ways: [fn(&mut Peer); 4] = [
        |peer| peer.client.register(peer.now),
        |peer| peer.client.reconnected(peer.now),
        |peer| peer.client.disconnected(peer.now),
        |peer| {
            peer.client.deregister(peer.now);
            let deregister = peer.only();
            peer.accept(&deregister, ResponseType::Deleted);
            peer.client.register(peer.now);
        },
    ];
    for start in ways {
        let mut peer = Peer::new();
        peer.observe("/3300/0/0", None, b"t");
        start(&mut peer);
        peer.events();
        peer.set(21.0);
        peer.register();
        peer.set(22.0);
        peer.quiet(seconds(1000));
    }
}

/// RFC 7641, section 7.
#[test]
fn a_notification_does_not_go_on_over_the_next_connection() {
    let mut peer = Peer::new();
    peer.observe("/3300/0/0", None, b"t");
    // What this one stores is kept for when the server observes again.
    peer.observe("/3300/0/1", Some(JSON), b"u");
    // One is on its way, and the other waits for its turn.
    peer.set(21.0);
    peer.meter().name = "b".into();
    peer.changed(path("/3300/0/1"));
    assert!(is_confirmable(&peer.only()));
    peer.reconnect();
    peer.quiet(seconds(1000));
}

/// The values and the times of a notification in SenML JSON, such as `21@-5 22`.
fn history(packet: &Packet) -> String {
    let nodes =
        DataFormat::SenmlJson.decode(VALUE, &packet.payload, DecodeOptions::default(), |_, _| {
            Some(ValueType::Float)
        });
    let nodes = nodes.unwrap().into_iter().map(|node| {
        let Value::Float(value) = node.value else {
            panic!("{node:?}");
        };
        let time = node.time.map(|time| format!("@{time}")).unwrap_or_default();
        format!("{value}{time}")
    });
    nodes.collect::<Vec<_>>().join(" ")
}

#[test]
fn what_is_due_while_the_server_does_not_acknowledge_is_stored() {
    let mut peer = Peer::new();
    peer.observe("/3300/0/0", Some(JSON), b"t");
    peer.set(21.0);
    let lost = peer.only();
    // It is not out of reach yet, so this is left out.
    peer.set(21.5);
    peer.set(22.0);
    peer.pass(seconds(3));
    peer.sent();
    for value in [23.0, 24.0] {
        peer.pass(seconds(5));
        peer.set(value);
    }
    peer.pass(seconds(5));
    peer.sent();
    // What it has got need not be said again.
    peer.acknowledge(&lost);
    assert_eq!(notified_at(&peer.events()), [START]);
    assert_eq!(history(&peer.notified()), "22@-15 23@-10 24@-5 24");
    peer.quiet(seconds(1000));
    peer.set(25.0);
    assert_eq!(history(&peer.notified()), "25");
}

#[test]
fn what_is_due_while_a_late_answer_is_not_acknowledged_is_stored() {
    let mut peer = Peer::new();
    peer.observe("/3300/0/0", Some(JSON), b"t");
    peer.objects.2.busy = true;
    peer.give(request(RequestType::Get, "/3300/0/1"), b"late");
    peer.pass(seconds(5));
    peer.sent();
    peer.objects.2.busy = false;
    let ticket = peer.objects.2.tickets.remove(0);
    let contents = Ok(Value::String("a".into()).into());
    (peer.client).answer(ticket, contents, &mut peer.objects, peer.now);
    let lost = peer.only();
    peer.set(21.0);
    peer.pass(seconds(10));
    peer.set(22.0);
    peer.pass(seconds(5));
    peer.sent();
    peer.acknowledge(&lost);
    assert_eq!(history(&peer.notified()), "21@-12 22@-5 22");
}

#[test]
fn what_is_stored_is_for_the_next_registration_too() {
    let mut peer = Peer::new();
    peer.observe("/3300/0/0", Some(JSON), b"t");
    peer.observe("/3300/0/1", Some(JSON), b"u");
    peer.set(21.0);
    peer.sent();
    peer.now += seconds(1);
    peer.client.disconnected(peer.now);
    peer.now += seconds(10);
    peer.set(22.0);
    peer.client.reconnected(peer.now);
    peer.events();
    peer.register();
    peer.now += seconds(10);
    // While it is registered it is not observed.
    peer.set(23.0);
    peer.quiet(seconds(10));

    let first = peer.observe("/3300/0/0", Some(JSON), b"new");
    assert_eq!(history(&first), "23");
    peer.quiet(seconds(2));
    peer.pass(seconds(1));
    // The first of these was sent on the registration before, and may not have arrived.
    assert_eq!(history(&peer.notified()), "21@-34 22@-23 23");
    // Of this one there is nothing to tell.
    peer.events();
    peer.observe("/3300/0/1", Some(JSON), b"v");
}

#[test]
fn stored_notifications_follow_the_answer_to_the_new_observation() {
    let mut peer = Peer::new();
    peer.observe("/3300/0/0", Some(JSON), b"t");
    peer.client.disconnected(peer.now);
    for value in [21.0, 22.0] {
        peer.now += seconds(5);
        peer.set(value);
    }
    peer.client.reconnected(peer.now);
    peer.events();
    peer.register();
    let first = peer.observe("/3300/0/0", Some(JSON), b"new");
    assert_eq!(history(&first), "22");
    peer.pass(seconds(3));
    let second = peer.notified();
    assert_eq!(second.get_token(), b"new");
    assert_eq!(history(&second), "21@-8 22@-3 22");
}

/// The numbers in a notification of all of `/3300/0`, the oldest first.
fn values(packet: &Packet) -> Vec<f64> {
    let types = |_, resource| {
        Some(match resource {
            0 => ValueType::Float,
            _ => ValueType::String,
        })
    };
    let base = Path::Instance(3300, 0);
    let nodes =
        DataFormat::SenmlJson.decode(base, &packet.payload, DecodeOptions::default(), types);
    let nodes = nodes.unwrap().into_iter();
    nodes
        .filter_map(|node| match node.value {
            Value::Float(value) => Some(value),
            _ => None,
        })
        .collect()
}

const METER: &str = "/3300/0";

/// A client that has stored 1 to 16, which with this name takes several blocks, and is observed
/// again. The history is to be sent.
fn with_a_long_history() -> Peer {
    let mut peer = Peer::new();
    peer.meter().name = "x".repeat(130);
    peer.observe(METER, Some(JSON), b"t");
    peer.pass(seconds(1000));
    peer.client.disconnected(peer.now);
    for value in 1..=16 {
        peer.now += seconds(1);
        peer.set(f64::from(value));
    }
    peer.reconnect();
    peer.observe(METER, Some(JSON), b"new");
    peer.pass(seconds(3));
    peer
}

/// 1 to 16, and the value of now after it.
fn long_history(now: f64) -> Vec<f64> {
    (1..=16).map(f64::from).chain([now]).collect()
}

#[test]
fn a_history_in_blocks_is_kept_until_the_server_has_fetched_it() {
    let mut peer = with_a_long_history();
    let first = peer.notified();
    assert!(has_more(&first));
    peer.pass(seconds(1));
    let (_, more) = peer.fetch(METER, Some(JSON), 1);
    assert!(more, "the test needs three blocks");
    // It has not got it yet, and never does.
    assert_eq!(peer.events(), []);
    peer.pass(seconds(80));
    peer.client.disconnected(peer.now);
    peer.now += seconds(10);
    peer.reconnect();
    peer.observe(METER, Some(JSON), b"again");
    peer.pass(seconds(3));

    let first = peer.notified();
    let whole = peer.whole(METER, Some(JSON), &first);
    assert_eq!(values(&whole), long_history(16.0));
    let events = peer.events();
    assert!(
        matches!(events[..], [Event::Notified { at, .. }] if at == peer.now),
        "{events:?}"
    );
    peer.quiet(seconds(100_000));
    peer.set(20.0);
    assert_eq!(values(&peer.notified()), [20.0]);
}

#[test]
fn a_history_in_blocks_that_is_not_fetched_is_in_the_next_notification() {
    let mut peer = with_a_long_history();
    peer.notified();
    peer.pass(seconds(50));
    peer.fetch(METER, Some(JSON), 1);
    // As long as the server goes on with it, nothing takes its place.
    peer.quiet(seconds(92));
    peer.pass(seconds(1));
    let first = peer.notified();
    let whole = peer.whole(METER, Some(JSON), &first);
    assert_eq!(values(&whole), long_history(16.0));
    assert_eq!(peer.events().len(), 1);
}

#[test]
fn a_server_that_never_fetches_gets_the_newest_values_alone_in_the_end() {
    let mut peer = with_a_long_history();
    for _ in 0..3 {
        assert!(has_more(&peer.notified()));
        peer.quiet(seconds(92));
        peer.pass(seconds(1));
    }
    assert_eq!(values(&peer.notified()), [16.0]);
    assert_eq!(peer.events().len(), 1);
    // That has gone, and the next is stored again.
    peer.quiet(seconds(1000));
    peer.set(17.0);
    assert_eq!(values(&peer.notified()), [17.0]);

    // It is not sent large values again and again either.
    leave_four_large_ones(&mut peer);
    peer.pass(seconds(93));
    peer.quiet(seconds(100_000));
    assert_eq!(peer.events(), []);
    // Once it changes it gets the newest.
    peer.meter().name = "short".into();
    peer.changed(Path::Root);
    assert_eq!(values(&peer.notified()), [17.0]);
    assert_eq!(peer.events().len(), 1);
}

/// Sends four large notifications, and has the server fetch none so far. Returns the last.
fn leave_four_large_ones(peer: &mut Peer) -> Packet {
    peer.meter().name = "x".repeat(3000);
    peer.changed(Path::Root);
    peer.events();
    for _ in 0..3 {
        assert!(has_more(&peer.notified()));
        peer.pass(seconds(93));
    }
    let fourth = peer.notified();
    assert!(has_more(&fourth));
    fourth
}

#[test]
fn a_large_notification_that_is_fetched_after_three_that_were_not_has_an_event() {
    let mut peer = Peer::new();
    peer.observe(METER, Some(JSON), b"t");
    let fourth = leave_four_large_ones(&mut peer);
    let sent_at = peer.now;
    peer.quiet(seconds(10));
    assert_eq!(peer.events(), []);
    let whole = peer.whole(METER, Some(JSON), &fourth);
    assert_eq!(values(&whole), [20.0]);
    let events = peer.events();
    assert!(
        matches!(events[..], [Event::Notified { at, .. }] if at == sent_at),
        "{events:?}"
    );
    // It may lose the last block and ask for it again.
    let last = (whole.payload.len() - 1) / 1024;
    peer.fetch(METER, Some(JSON), last as u16);
    assert_eq!(peer.events(), []);
}

#[test]
fn what_changes_during_a_long_transfer_is_stored() {
    let mut peer = with_a_long_history();
    let first = peer.notified();
    peer.fetch(METER, Some(JSON), 1);
    peer.pass(seconds(20));
    for value in [50.0, 51.0] {
        peer.set(value);
        peer.quiet(seconds(1));
    }
    let whole = peer.whole(METER, Some(JSON), &first);
    assert_eq!(values(&whole), long_history(16.0));
    let next = peer.notified();
    assert_eq!(
        values(&peer.whole(METER, Some(JSON), &next)),
        [50.0, 51.0, 51.0]
    );
}

#[test]
fn what_is_stored_is_dropped_when_the_server_turns_that_off() {
    for is_observed in [false, true] {
        let mut peer = Peer::new();
        peer.observe("/3300/0/0", Some(JSON), b"t");
        peer.client.disconnected(peer.now);
        for value in [21.0, 22.0] {
            peer.now += seconds(5);
            peer.set(value);
        }
        peer.reconnect();
        if is_observed {
            peer.observe("/3300/0/0", Some(JSON), b"new");
        }
        for store in ["0", "1"] {
            let mut write = request(RequestType::Put, "/1/0/6");
            write.add_option(CoapOption::ContentFormat, Vec::new());
            write.payload = store.into();
            assert_eq!(code(&peer.ask(write, b"w")), "2.04");
        }
        if !is_observed {
            peer.observe("/3300/0/0", Some(JSON), b"new");
        }
        peer.quiet(seconds(1000));
    }
}

#[test]
fn what_is_stored_is_not_dropped_when_the_server_has_the_first_answer() {
    let mut peer = Peer::new();
    peer.meter().name = "x".repeat(3000);
    peer.observe(METER, Some(JSON), b"t");
    peer.client.disconnected(peer.now);
    peer.now += seconds(5);
    peer.set(21.0);
    peer.now += seconds(5);
    peer.set(22.0);
    peer.reconnect();
    let first = peer.observe(METER, Some(JSON), b"new");
    peer.whole(METER, Some(JSON), &first);
    // It has that, and not yet what was before, so nothing says that it has all.
    assert_eq!(peer.events(), []);
    peer.quiet(seconds(2));
    peer.pass(seconds(1));
    let first = peer.notified();
    let whole = peer.whole(METER, Some(JSON), &first);
    // The answer before was large too, and never fetched.
    assert_eq!(values(&whole), [20.0, 21.0, 22.0, 22.0]);
    let [Event::Notified { at, .. }] = peer.events()[..] else {
        panic!("not told that the server has all");
    };
    assert_eq!(at, peer.now);
}

#[test]
fn a_large_first_answer_that_is_not_fetched_is_notified() {
    let mut peer = Peer::new();
    peer.meter().name = "x".repeat(3000);
    let first = peer.observe("/3300/0/1", None, b"t");
    assert!(has_more(&first));
    peer.quiet(seconds(92));
    peer.pass(seconds(1));
    let again = peer.notified();
    assert_eq!(peer.events(), []);
    let whole = peer.whole("/3300/0/1", None, &again);
    assert_eq!(text(&whole), "x".repeat(3000));
    assert_eq!(peer.events().len(), 1);
    peer.quiet(seconds(100_000));
}

#[test]
fn what_is_stored_has_a_limit_and_the_oldest_goes() {
    let mut config = Config::default();
    config.max_stored_notifications = 2;
    let mut peer = Peer::with(config);
    peer.observe("/3300/0/0", Some(JSON), b"t");
    peer.client.disconnected(peer.now);
    for value in 1..=5 {
        peer.now += seconds(1);
        peer.set(f64::from(value));
    }
    peer.client.reconnected(peer.now);
    peer.events();
    peer.register();
    peer.now += Duration::from_millis(1300);
    peer.observe("/3300/0/0", Some(JSON), b"new");
    peer.pass(seconds(3));
    // Times go in whole 256ths of a second.
    let stored = "4@-5.296875 5@-4.296875 5";
    assert_eq!(history(&peer.notified()), stored);
}

#[test]
fn values_stored_at_nearly_the_same_time_have_times_of_their_own() {
    let mut peer = Peer::new();
    peer.observe("/3300/0/0", Some(JSON), b"t");
    peer.client.disconnected(peer.now);
    for value in 1..=3 {
        peer.set(f64::from(value));
    }
    peer.client.reconnected(peer.now);
    peer.events();
    peer.register();
    peer.observe("/3300/0/0", Some(JSON), b"new");
    peer.pass(seconds(3));
    let stored = "1@-3.0078125 2@-3.00390625 3@-3 3";
    assert_eq!(history(&peer.notified()), stored);
}

#[test]
fn the_json_of_1_0_has_a_history_too() {
    let mut parameters = Register::new("dev", 0);
    parameters.version = ProtocolVersion::V1_0;
    let mut peer = Peer::registered(parameters, Config::default());
    let mut get = observe_request("/3300/0/0", None);
    let json = DataFormat::Json.content_format().to_be_bytes();
    get.add_option(CoapOption::Accept, json.to_vec());
    peer.ask(get.clone(), b"t");
    peer.client.disconnected(peer.now);
    peer.set(1.0);
    peer.now += seconds(1);
    peer.client.reconnected(peer.now);
    peer.events();
    peer.register();
    peer.ask(get, b"new");
    peer.pass(seconds(3));
    let notified = peer.notified();
    let nodes = DataFormat::Json.decode(
        VALUE,
        &notified.payload,
        DecodeOptions::default(),
        |_, _| None,
    );
    let times: Vec<_> = nodes.unwrap().iter().map(|node| node.time).collect();
    assert_eq!(times, [Some(-4.0), None]);
}

#[test]
fn nothing_is_stored_when_the_server_does_not_want_it_or_the_format_has_no_times() {
    for (store, accept) in [(false, Some(JSON)), (true, None)] {
        let mut peer = Peer::new();
        peer.objects
            .0
            .accounts
            .get_mut(&0)
            .unwrap()
            .store_notifications = store;
        peer.observe("/3300/0/0", accept, b"t");
        peer.client.disconnected(peer.now);
        peer.objects.2.reads = 0;
        peer.set(21.0);
        assert_eq!(peer.objects.2.reads, 0);
        peer.client.reconnected(peer.now);
        peer.events();
        peer.register();
        peer.observe("/3300/0/0", accept, b"new");
        peer.quiet(seconds(1000));
    }
}

#[test]
fn a_disabled_server_gets_what_was_stored_once_it_observes_again() {
    let mut peer = Peer::new();
    peer.write_attributes("/3300/0/0?pmax=20000");
    peer.observe("/3300/0/0", Some(JSON), b"t");
    peer.give(request(RequestType::Post, "/1/0/4"), b"x");
    let sent = peer.sent();
    assert_eq!(code(&sent[1]), "0.04");
    peer.accept(&sent[1], ResponseType::Deleted);
    peer.quiet(seconds(24 * 60 * 60) - seconds(1));
    peer.events();
    peer.pass(seconds(1));
    peer.register();
    peer.observe("/3300/0/0", Some(JSON), b"new");
    peer.pass(seconds(3));
    assert_eq!(
        history(&peer.notified()),
        "20@-66403 20@-46403 20@-26403 20@-6403 20"
    );
}

#[test]
fn what_the_server_does_not_observe_again_is_dropped_in_the_end() {
    let mut peer = Peer::new();
    peer.observe("/3300/0/0", Some(JSON), b"t");
    peer.client.disconnected(peer.now);
    peer.set(21.0);
    for _ in 0..2 {
        peer.client.reconnected(peer.now);
        peer.events();
        peer.register();
    }
    peer.observe("/3300/0/0", Some(JSON), b"new");
    peer.quiet(seconds(1000));
}

#[test]
fn what_is_stored_because_of_another_observation_is_sent_after_it() {
    let mut peer = Peer::new();
    peer.observe("/3300/0/0", Some(JSON), b"a");
    peer.observe("/3300/0/1", Some(JSON), b"b");
    peer.set(21.0);
    let first = peer.only();
    peer.pass(Duration::from_millis(3500));
    peer.sent();
    peer.meter().name = "new".into();
    peer.changed(path("/3300/0/1"));
    assert_eq!(peer.sent(), []);
    peer.acknowledge(&first);
    let second = peer.notified();
    assert_eq!(second.get_token(), b"b");
    assert!(text(&second).contains("new"));
    peer.quiet(seconds(100_000));
}

#[test]
fn the_newest_value_is_sent_though_others_fill_the_store() {
    let mut peer = Peer::new();
    peer.observe("/3300/0/1", Some(JSON), b"b");
    peer.observe("/3300/0/0", Some(JSON), b"a");
    let rename = |peer: &mut Peer, name: &str| {
        peer.meter().name = name.into();
        peer.changed(path("/3300/0/1"));
    };
    rename(&mut peer, "one");
    let first = peer.only();
    peer.pass(seconds(4));
    peer.sent();
    rename(&mut peer, "two");
    for value in 0..20 {
        peer.now += Duration::from_millis(100);
        peer.set(value.into());
    }
    peer.sent();
    peer.acknowledge(&first);
    let mut rest = [peer.notified(), peer.notified()];
    rest.sort_by_key(|packet| packet.get_token().to_vec());
    // One of the 16 stored made room for "two", which is not known to have arrived. The last
    // report is not among them, and then there is the value of now.
    assert_eq!(history(&rest[0]).split(' ').count(), 15 + 1 + 1);
    assert!(history(&rest[0]).ends_with(" 19"));
    assert_eq!(rest[1].get_token(), b"b");
    assert!(text(&rest[1]).contains("two"));
    peer.quiet(seconds(100_000));
}

#[test]
fn observations_that_change_all_the_time_take_turns() {
    for confirm_every in [seconds(0), seconds(3600)] {
        let mut config = Config::default();
        config.confirm_every = confirm_every;
        let mut peer = Peer::with(config);
        for (uri, token) in [("/3300/0/0", b"a"), ("/3300/0/1", b"b"), ("/3300/0", b"c")] {
            peer.observe(uri, Some(JSON), token);
        }
        let mut counts = BTreeMap::<Vec<u8>, usize>::new();
        let mut unacknowledged: Option<Packet> = None;
        for turn in 0..600 {
            peer.pass(Duration::from_millis(500));
            if turn % 2 == 0
                && let Some(packet) = unacknowledged.take()
            {
                peer.acknowledge(&packet);
            }
            peer.meter().name = turn.to_string();
            peer.set(turn.into());
            peer.changed(path("/3300/0/1"));
            for packet in peer.sent() {
                *counts.entry(packet.get_token().to_vec()).or_default() += 1;
                if is_confirmable(&packet) {
                    unacknowledged = Some(packet);
                }
            }
        }
        let counts: Vec<_> = counts.into_values().collect();
        assert_eq!(counts.len(), 3);
        let (least, most) = (counts.iter().min().unwrap(), counts.iter().max().unwrap());
        assert!(most - least <= 1, "{counts:?}");
    }
}

#[test]
fn a_confirmation_waits_for_its_turn_and_is_not_stored() {
    let mut config = Config::default();
    config.confirm_every = seconds(10);
    let mut peer = Peer::with(config);
    peer.observe("/3300/0/0", Some(JSON), b"a");
    peer.pass(seconds(4));
    peer.observe("/3300/0/1", Some(JSON), b"b");
    peer.pass(seconds(1));
    peer.meter().name = "b".into();
    peer.changed(path("/3300/0/1"));
    assert!(!is_confirmable(&peer.only()));
    peer.pass(seconds(5));
    peer.set(1.0);
    let lost = peer.only();
    assert!(is_confirmable(&lost));
    // `pass` sees to it that time goes on.
    peer.pass(seconds(20));
    peer.sent();
    peer.acknowledge(&lost);
    let confirmation = peer.notified();
    assert_eq!(confirmation.get_token(), b"b");
    assert!(!text(&confirmation).contains("\"t\""));
    peer.quiet(seconds(1000));
}

#[test]
fn only_a_confirmed_notification_begins_the_time_to_the_next_that_is_confirmable_again() {
    fn again(peer: &mut Peer) {
        peer.observe("/3300/0/0", None, b"t");
    }
    fn cancel(peer: &mut Peer) {
        let mut cancel = request(RequestType::Get, "/3300/0/0");
        observe::set_action(&mut cancel, Action::Deregister);
        peer.ask(cancel, b"t");
        peer.observe("/3300/0/0", None, b"t");
    }
    fn another_token(peer: &mut Peer) {
        // One of the two in turn.
        let mut cancel = request(RequestType::Get, "/3300/0/0");
        observe::set_action(&mut cancel, Action::Deregister);
        for token in [b"u", b"v"] {
            peer.ask(cancel.clone(), token);
        }
        let token = [b'u' + (peer.message_id % 2) as u8];
        peer.observe("/3300/0/0", None, &token);
    }
    fn another_path(peer: &mut Peer) {
        peer.observe("/3300/0/1", None, b"t");
        peer.observe("/3300/0/0", None, b"t");
    }
    for ask in [again, cancel, another_token, another_path] {
        let mut config = Config::default();
        config.confirm_every = seconds(77);
        let mut peer = Peer::with(config);
        ask(&mut peer);
        let mut value = 0;
        let mut next = |peer: &mut Peer| {
            peer.pass(seconds(24));
            // The answer to the same request again may have been lost, so that is said again.
            let mut sent = peer.sent();
            let mut confirmable = sent.pop_if(|first| is_confirmable(first));
            assert_eq!(sent, []);
            confirmable.iter().for_each(|first| peer.acknowledge(first));
            value += 1;
            peer.set(value.into());
            let notification = peer.only();
            if is_confirmable(&notification) {
                peer.acknowledge(&notification);
                confirmable = Some(notification);
            }
            peer.pass(seconds(4));
            ask(peer);
            confirmable.is_some()
        };
        for _ in 0..3 {
            // More than 77 seconds have passed at the third.
            assert_eq!([(); 3].map(|()| next(&mut peer)), [false, false, true]);
        }
    }
}

#[test]
fn a_confirmed_notification_says_nothing_of_an_observation_that_is_over() {
    let mut config = Config::default();
    config.confirm_every = seconds(60);
    let mut peer = Peer::with(config);
    peer.observe("/3300/0/1", None, b"other");
    peer.pass(seconds(10));
    peer.observe("/3300/0/0", None, b"t");
    peer.pass(seconds(51));
    let mut cancel = request(RequestType::Get, "/3300/0/0");
    observe::set_action(&mut cancel, Action::Deregister);
    peer.ask(cancel, b"t");
    peer.meter().name = "b".into();
    peer.changed(path("/3300/0/1"));
    assert_eq!(peer.notified().get_token(), b"other");
    peer.observe("/3300/0/0", None, b"t");
    peer.pass(seconds(10));
    peer.set(1.0);
    assert_eq!(peer.notified().get_token(), b"t");
}

#[test]
fn a_confirmation_waits_until_pmin_is_over() {
    let mut config = Config::default();
    config.confirm_every = seconds(12);
    let mut peer = Peer::with(config);
    peer.write_attributes("/3300/0/0?pmin=10");
    peer.observe("/3300/0/0", None, b"t");
    peer.pass(seconds(10));
    peer.set(1.0);
    assert!(!is_confirmable(&peer.only()));
    peer.quiet(seconds(9));
    peer.pass(seconds(1));
    assert_eq!(peer.value(), "1");
}

#[test]
fn a_change_while_the_first_answer_is_awaited_is_notified() {
    let mut peer = Peer::new();
    peer.objects.2.busy = true;
    peer.give(observe_request("/3300/0", Some(JSON)), b"t");
    peer.sent();
    let answer = |peer: &mut Peer, contents: Contents| {
        let ticket = peer.objects.2.tickets.remove(0);
        (peer.client).answer(ticket, Ok(contents), &mut peer.objects, peer.now);
    };
    answer(&mut peer, 20.0.into());
    peer.set(30.0);
    answer(&mut peer, "a".into());
    assert!(text(&peer.notified()).contains("\"v\":20"));
    answer(&mut peer, 30.0.into());
    answer(&mut peer, "a".into());
    assert!(text(&peer.notified()).contains("\"v\":30"));
    assert_eq!(peer.objects.2.tickets.len(), 0);
}

#[test]
fn new_attributes_count_for_the_value_as_it_is() {
    for write in ["/3300/0/0?st=1", "/3300/0/0?st", "/3300/0/0?gt=22&st"] {
        let mut peer = Peer::new();
        peer.write_attributes("/3300/0/0?st=5");
        peer.observe("/3300/0/0", None, b"t");
        peer.set(24.0);
        assert_eq!(peer.sent(), []);
        peer.give(request(RequestType::Put, write), b"w");
        let sent = peer.sent();
        assert_eq!(code(&sent[0]), "2.04");
        assert_eq!(text(&sent[1]), "24", "{write}");
    }
}

#[test]
fn a_value_that_comes_later_does_not_lose_its_turn() {
    let mut peer = Peer::new();
    peer.observe("/3300/0/0", None, b"a");
    peer.observe("/3300/0/1", None, b"b");
    let rename = |peer: &mut Peer, name: &str| {
        peer.meter().name = name.into();
        peer.changed(path("/3300/0/1"));
    };
    peer.objects.2.busy = true;
    peer.changed(VALUE);
    peer.objects.2.busy = false;
    // The turn is taken before the value is there, and again when it is over.
    rename(&mut peer, "one");
    let first = peer.only();
    let ticket = peer.objects.2.tickets.remove(0);
    (peer.client).answer(ticket, Ok(5.0.into()), &mut peer.objects, peer.now);
    rename(&mut peer, "two");
    assert_eq!(peer.sent(), []);
    peer.objects.2.busy = true;
    peer.acknowledge(&first);
    // It is not asked again.
    let second = peer.notified();
    assert_eq!((second.get_token(), text(&second)), (&b"a"[..], "5"));
}

#[test]
fn a_message_of_an_observation_that_was_replaced_still_takes_a_turn() {
    let mut peer = Peer::new();
    peer.observe("/3300/0/0", None, b"t");
    peer.set(1.0);
    let first = peer.only();
    peer.observe("/3300/0/0", None, b"t");
    peer.set(2.0);
    peer.set(3.0);
    assert_eq!(peer.sent(), []);
    peer.acknowledge(&first);
    assert_eq!(peer.value(), "3");
    assert_eq!(peer.sent(), []);
}

#[test]
fn a_notification_of_an_observation_that_is_over_is_not_sent_again() {
    fn again(peer: &mut Peer) {
        peer.observe("/3300/0/0", None, b"t");
    }
    fn cancel(peer: &mut Peer) {
        let mut cancel = request(RequestType::Get, "/3300/0/0");
        observe::set_action(&mut cancel, Action::Deregister);
        peer.ask(cancel, b"t");
    }
    for end in [again, cancel] {
        let mut peer = Peer::new();
        peer.observe("/3300/0/0", None, b"t");
        peer.set(1.0);
        let old = peer.only();
        end(&mut peer);
        let mut sent = vec![];
        for _ in 0..200 {
            peer.pass(seconds(1));
            for packet in peer.sent() {
                peer.acknowledge(&packet);
                sent.push(packet);
            }
        }
        assert!(!sent.contains(&old), "{sent:?}");
        assert!(peer.client.is_registered());
    }
}

#[test]
fn only_a_newer_notification_that_is_never_acknowledged_ends_the_registration() {
    let mut peer = Peer::new();
    peer.observe("/3300/0/0", None, b"t");
    peer.set(1.0);
    let old = peer.only();
    peer.observe("/3300/0/0", None, b"t");
    peer.set(2.0);
    assert_eq!(peer.sent(), []);
    // The time for the acknowledgement of the old one is over after 2 to 3 seconds.
    peer.pass(seconds(3));
    let new = peer.only();
    assert_eq!(text(&new), "2");
    assert!(peer.client.is_registered());
    let since = peer.now;
    while peer.client.is_registered() {
        let at = peer.client.poll_timeout().unwrap();
        peer.pass(at - peer.now);
        assert!(!peer.sent().contains(&old));
    }
    let after = peer.now - since;
    assert!(seconds(59) <= after && after <= seconds(93), "{after:?}");
    let events = peer.events();
    assert!(events.contains(&Event::RegistrationLost(Failure::TimedOut)));
}

#[test]
fn a_repeated_request_to_observe_gets_no_value_that_is_older_than_the_last() {
    let mut peer = rarely_confirmed();
    peer.write_attributes("/3300/0/0?pmin=10");
    let get = || observe_request("/3300/0/0", None);
    let repeat = |peer: &mut Peer| {
        for _ in 0..100 {
            peer.message_id -= 1;
            peer.give(get(), b"t");
        }
    };
    let first = peer.observe("/3300/0/0", None, b"t");
    repeat(&mut peer);
    assert_eq!(peer.sent(), vec![first; 100]);
    peer.pass(seconds(10));
    peer.set(1.0);
    let newer = peer.only();
    assert!(!is_confirmable(&newer));
    repeat(&mut peer);
    let sent = peer.sent();
    assert_eq!(sent.len(), 100);
    assert!(sent.iter().all(|it| it.header.code == MessageClass::Empty));
    // The server may have got neither value, so there is one more message.
    peer.quiet(Duration::from_millis(9999));
    peer.pass(Duration::from_millis(1));
    let last = peer.notified();
    assert_eq!(text(&last), "1");
    assert!(observe::sequence(&last) > observe::sequence(&newer));
    repeat(&mut peer);
    assert_eq!(peer.sent().len(), 100);
    peer.quiet(seconds(1000));
}

#[test]
fn a_repeated_request_to_observe_gets_nothing_more_when_a_notification_is_confirmed() {
    for is_confirmed_before in [true, false] {
        let mut peer = Peer::new();
        peer.observe("/3300/0/0", None, b"t");
        peer.set(1.0);
        let notification = peer.only();
        if is_confirmed_before {
            peer.acknowledge(&notification);
        }
        peer.message_id -= 1;
        peer.give(observe_request("/3300/0/0", None), b"t");
        assert_eq!(peer.only().header.code, MessageClass::Empty);
        peer.acknowledge(&notification);
        peer.quiet(seconds(1000));
    }
}

#[test]
fn a_repeated_request_to_observe_does_not_begin_what_was_cancelled() {
    let mut peer = Peer::new();
    peer.observe("/3300/0/0", None, b"t");
    let id = peer.message_id;
    peer.set(1.0);
    peer.notified();
    let mut cancel = request(RequestType::Get, "/3300/0/0");
    observe::set_action(&mut cancel, Action::Deregister);
    peer.ask(cancel, b"t");
    peer.events();
    peer.message_id = id - 1;
    peer.give(observe_request("/3300/0/0", None), b"t");
    assert_eq!(peer.only().header.code, MessageClass::Empty);
    assert_eq!(peer.events(), []);
    peer.set(2.0);
    peer.quiet(seconds(1000));
}

#[test]
fn a_request_that_is_refused_before_it_is_looked_at_ends_the_observation_with_its_token() {
    // An option that has to be understood, the block size that is reserved, and a proxy.
    for (option, value, expected) in [
        (CoapOption::Unknown(2049), vec![1], "4.02"),
        (CoapOption::Block2, vec![7], "4.00"),
        (CoapOption::ProxyUri, b"coap://a".to_vec(), "5.05"),
    ] {
        let mut peer = Peer::new();
        peer.observe("/3300/0/0", None, b"t");
        peer.observe("/3300/0/1", None, b"u");
        let mut refused = observe_request("/3300/0/0", None);
        refused.add_option(option, value);
        let answer = peer.ask(refused, b"t");
        assert_eq!(code(&answer), expected);
        assert_eq!(peer.events(), [Event::ObservationEnded(VALUE)]);
        peer.set(21.0);
        peer.quiet(seconds(100));
        // The other goes on.
        peer.meter().name = "b".into();
        peer.changed(path("/3300/0/1"));
        assert_eq!(peer.notified().get_token(), b"u");
    }
}

#[test]
fn a_refused_request_that_is_not_one_to_observe_ends_nothing() {
    // The option counts neither in a request for a later block (RFC 7959, section 2.6) nor in a Write.
    let mut later = observe_request("/3300/0/0", None);
    later.add_option(CoapOption::Block2, vec![1 << 4]);
    let mut write = observe_request("/3300/0/0", None);
    write.header.code = MessageClass::Request(RequestType::Put);
    for mut refused in [later, write] {
        let mut peer = Peer::new();
        peer.observe("/3300/0/0", None, b"t");
        refused.add_option(CoapOption::Unknown(2049), vec![1]);
        assert_eq!(code(&peer.ask(refused, b"t")), "4.02");
        assert_eq!(peer.events(), []);
        peer.set(21.0);
        assert_eq!(peer.value(), "21");
    }
}

#[test]
fn a_value_that_the_format_cannot_hold_is_not_stored() {
    let mut peer = Peer::new();
    peer.observe("/3300/0/0", Some(JSON), b"t");
    peer.client.disconnected(peer.now);
    for value in [1.0, f64::NAN, 2.0] {
        peer.now += seconds(1);
        peer.set(value);
    }
    peer.client.reconnected(peer.now);
    peer.events();
    peer.register();
    peer.observe("/3300/0/0", Some(JSON), b"new");
    peer.pass(seconds(3));
    assert_eq!(history(&peer.notified()), "1@-5 2@-3 2");
}

#[test]
fn a_token_that_moves_to_another_path_ends_the_observation_before() {
    let mut peer = Peer::new();
    peer.observe("/3300/0/0", None, b"t");
    peer.ask(observe_request("/3300/0/1", None), b"t");
    let name = path("/3300/0/1");
    let expected = [Event::ObservationEnded(VALUE), Event::Observed(name)];
    assert_eq!(peer.events(), expected);
    // The same one again does not end.
    peer.ask(observe_request("/3300/0/1", None), b"t");
    assert_eq!(peer.events(), [Event::Observed(name)]);
}

#[test]
fn an_observation_is_cancelled_while_its_first_answer_is_awaited() {
    let mut peer = Peer::new();
    peer.objects.2.busy = true;
    peer.give(observe_request("/3300/0/0", None), b"t");
    peer.objects.2.busy = false;
    let mut cancel = request(RequestType::Get, "/3300/0/0");
    observe::set_action(&mut cancel, Action::Deregister);
    peer.give(cancel, b"t");
    peer.sent();
    let ticket = peer.objects.2.tickets.remove(0);
    (peer.client).answer(ticket, Ok(1.0.into()), &mut peer.objects, peer.now);
    for packet in peer.sent() {
        assert_eq!(observe::sequence(&packet), None);
        peer.acknowledge(&packet);
    }
    peer.set(9.0);
    peer.quiet(seconds(1000));
    assert_eq!(peer.events(), []);
}

#[test]
fn bytes_from_the_server_never_panic() {
    let mut peer = Peer::new();
    peer.observe("/3300/0/0", Some(JSON), b"t");
    peer.set(1.0);
    let mut seed = 0x2545_f491_u32;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        seed
    };
    for _ in 0..20_000 {
        let mut request = observe_request("/3300/0/0", None);
        request.header.message_id = next() as u16;
        request.set_token(vec![next() as u8 % 8]);
        let mut datagram = request.to_bytes().unwrap();
        for _ in 0..next() % 4 {
            let index = next() as usize % datagram.len();
            datagram[index] = next() as u8;
        }
        peer.now += Duration::from_millis(u64::from(next() % 5000));
        let now = peer.now;
        (peer.client).receive(&datagram, &mut peer.objects, now);
        if next() % 4 == 0 {
            peer.set(f64::from(next() % 9));
        }
        (peer.client).handle_timeout(&mut peer.objects, now);
        peer.sent();
        peer.events();
    }
}

const TWO: [Path; 2] = [VALUE, Path::Resource(3300, 1, 0)];

/// Asks for these paths in one request, to observe them or not to any more.
fn composite(paths: &[&str], action: Action) -> Packet {
    let paths: Vec<_> = paths.iter().copied().map(path).collect();
    let mut fetch = request(RequestType::Fetch, "/");
    observe::set_action(&mut fetch, action);
    fetch.add_option(CoapOption::ContentFormat, vec![JSON]);
    fetch.payload = DataFormat::SenmlJson.encode_paths(None, &paths).unwrap();
    fetch
}

/// The client with two instances, whose values the server observes with one request.
fn with_two_observed(config: Config) -> Peer {
    let mut peer = Peer::with(config);
    let other = peer.meter().clone();
    peer.objects.2.meters.insert(1, other);
    (peer.client).objects_changed(&mut peer.objects, peer.now);
    let update = peer.only();
    peer.accept(&update, ResponseType::Changed);
    peer.events();
    let paths = ["/3300/0/0", "/3300/1/0"];
    let answer = peer.ask(composite(&paths, Action::Register), b"t");
    assert_eq!(text(&answer), both(20.0, 20.0));
    assert!(observe::sequence(&answer).is_some());
    assert!(matches!(
        &peer.events()[..],
        [Event::CompositeObserved { paths, .. }] if *paths == TWO
    ));
    peer
}

fn both(one: f64, other: f64) -> String {
    format!(r#"[{{"bn":"/","n":"3300/0/0","v":{one:?}}},{{"n":"3300/1/0","v":{other:?}}}]"#)
}

#[test]
fn a_change_of_one_path_of_a_composite_notifies_all_of_them() {
    let mut peer = with_two_observed(Config::default());
    peer.set(21.0);
    let notification = peer.notified();
    assert_eq!(notification.get_token(), b"t");
    assert!(observe::sequence(&notification).is_some());
    assert_eq!(text(&notification), both(21.0, 20.0));
    assert!(matches!(
        &peer.events()[..],
        [Event::CompositeNotified { paths, at: START, .. }] if *paths == TWO
    ));
    // What is beside them is not observed.
    peer.meter().name = "b".into();
    peer.changed(path("/3300/0/1"));
    assert_eq!(peer.sent(), []);
}

#[test]
fn each_path_of_a_composite_has_attributes_of_its_own() {
    let mut peer = with_two_observed(Config::default());
    peer.write_attributes("/3300/0/0?gt=30");
    peer.write_attributes("/3300/1/0?pmin=10");
    peer.set(25.0);
    peer.quiet(seconds(100));
    peer.objects.2.meters.get_mut(&1).unwrap().value = 5.0;
    peer.changed(path("/3300/1"));
    assert_eq!(peer.value(), both(25.0, 5.0));
    peer.objects.2.meters.get_mut(&1).unwrap().value = 6.0;
    peer.changed(path("/3300/1"));
    peer.quiet(seconds(9));
    peer.set(31.0);
    assert_eq!(peer.value(), both(31.0, 6.0));
}

#[test]
fn a_composite_observation_is_cancelled_with_its_token() {
    let mut peer = with_two_observed(Config::default());
    let paths = ["/3300/0/0", "/3300/1/0"];
    let answer = peer.ask(composite(&paths, Action::Deregister), b"t");
    assert_eq!(text(&answer), both(20.0, 20.0));
    assert_eq!(observe::sequence(&answer), None);
    assert!(matches!(
        &peer.events()[..],
        [Event::CompositeObservationEnded { paths, .. }] if *paths == TWO
    ));
    peer.set(21.0);
    assert_eq!(peer.sent(), []);
}

#[test]
fn a_composite_goes_on_without_what_is_deleted() {
    let mut peer = with_two_observed(Config::default());
    peer.objects.2.meters.remove(&1);
    (peer.client).objects_changed(&mut peer.objects, peer.now);
    let sent = peer.sent();
    let update = sent.iter().find(|packet| code(packet) == "0.02").unwrap();
    peer.accept(update, ResponseType::Changed);
    let sent = [sent, peer.sent()].concat();
    let notification = sent.iter().find(|packet| code(packet) == "2.05");
    assert_eq!(
        text(notification.unwrap()),
        r#"[{"bn":"/","n":"3300/0/0","v":20.0}]"#
    );
}

#[test]
fn composites_of_other_paths_are_other_observations() {
    let mut peer = with_two_observed(Config::default());
    let one = composite(&["/3300/0/0"], Action::Register);
    peer.ask(one.clone(), b"v");
    // The same again takes the place of the one before.
    peer.ask(one, b"v");
    peer.events();
    peer.set(21.0);
    let mut tokens = vec![peer.notified().get_token().to_vec()];
    tokens.push(peer.notified().get_token().to_vec());
    tokens.sort();
    assert_eq!(tokens, [b"t", b"v"]);
    assert_eq!(peer.sent(), []);
}

#[test]
fn a_large_composite_notification_waits_for_another_that_is_fetched() {
    let mut peer = Peer::with({
        let mut config = Config::default();
        config.transfers.exchange.max_outstanding = 8;
        config
    });
    peer.ask(composite(&["/3300/0/1"], Action::Register), b"t");
    let paths = ["/3300/0/0", "/3300/0/1"];
    peer.ask(composite(&paths, Action::Register), b"u");
    peer.events();
    peer.meter().name = "x".repeat(1500);
    peer.changed(Path::Object(3300));
    for _ in 0..2 {
        // The blocks of both have the same URI, so there is one at a time.
        let first = peer.notified();
        assert!(has_more(&first));
        assert_eq!(peer.sent(), []);
        let mut rest = request(RequestType::Fetch, "/");
        rest.add_option(CoapOption::ContentFormat, vec![JSON]);
        rest.add_option(CoapOption::Block2, vec![1 << 4 | 6]);
        peer.give(rest, b"rest");
        let datagram = peer.client.poll_transmit(peer.now).unwrap();
        let rest = Packet::from_bytes(&datagram).unwrap();
        assert_eq!(
            rest.get_first_option(CoapOption::ETag),
            first.get_first_option(CoapOption::ETag)
        );
        let whole = [first.payload, rest.payload].concat();
        let nodes = DataFormat::SenmlJson
            .decode(Path::Root, &whole, DecodeOptions::default(), |_, _| None)
            .unwrap();
        assert!(nodes.contains(&lwm2m_core::data::Node::new(
            path("/3300/0/1"),
            "x".repeat(1500).into()
        )));
    }
    assert_eq!(peer.sent(), []);
}

#[test]
fn a_composite_is_not_observed_when_too_many_requests_wait() {
    let mut config = Config::default();
    config.max_waiting_requests = 1;
    let mut peer = Peer::with(config);
    peer.objects.2.busy = true;
    peer.give(request(RequestType::Get, "/3300/0/0"), b"w");
    peer.sent();
    let answer = peer.ask(composite(&["/3300/0/0"], Action::Register), b"t");
    assert_eq!(code(&answer), "5.03");
    assert_eq!(peer.events(), []);
}

#[test]
fn a_reset_ends_a_composite_observation() {
    let mut peer = with_two_observed(Config::default());
    peer.set(21.0);
    let notification = peer.only();
    peer.empty(MessageType::Reset, &notification);
    assert!(matches!(
        &peer.events()[..],
        [Event::CompositeObservationEnded { paths, .. }] if *paths == TWO
    ));
    peer.set(22.0);
    assert_eq!(peer.sent(), []);
}

/// The values of both, without that of the first.
fn other(value: f64) -> String {
    format!(r#"[{{"bn":"/","n":"3300/1/0","v":{value:?}}}]"#)
}

#[test]
fn a_value_that_cannot_be_read_now_does_not_keep_the_others_from_the_server() {
    for error in [Error::Unavailable, Error::Internal] {
        let mut peer = with_two_observed(Config::default());
        peer.objects.2.fails = Some((VALUE, error));
        peer.set(21.0);
        assert_eq!(peer.value(), other(20.0));
        // It looks again by itself, and says nothing while that is so.
        peer.quiet(seconds(3599));
        peer.objects.2.fails = None;
        peer.pass(seconds(1));
        assert_eq!(peer.value(), both(21.0, 20.0));
        let reads = peer.objects.2.reads;
        peer.quiet(seconds(100));
        assert_eq!(peer.objects.2.reads, reads);
    }
}

#[test]
fn a_composite_can_begin_without_a_value_that_comes_later() {
    let mut peer = Peer::new();
    peer.objects.2.fails = Some((VALUE, Error::Unavailable));
    let request = composite(&["/3300/0/0", "/3/0/16"], Action::Register);
    let answer = peer.ask(request, b"t");
    assert_eq!(text(&answer), r#"[{"bn":"/","n":"3/0/16","vs":"U"}]"#);
    assert!(observe::sequence(&answer).is_some());
    peer.objects.2.fails = None;
    peer.pass(seconds(30));
    assert!(peer.value().contains(r#"{"n":"3300/0/0","v":20.0}"#));
}

#[test]
fn a_value_that_never_comes_does_not_keep_the_others_from_the_server() {
    let mut peer = with_two_observed(Config::default());
    peer.objects.2.busy = true;
    peer.set(21.0);
    assert_eq!(peer.sent(), []);
    // The second is there, and nobody answers for the first.
    peer.objects.2.busy = false;
    peer.objects.2.meters.get_mut(&1).unwrap().value = 5.0;
    peer.pass(seconds(300));
    let sent = peer.sent();
    assert_eq!(text(&sent[0]), other(5.0));
}

fn limited(size: usize) -> Config {
    let mut config = Config::default();
    config.max_composite_observations_size = size;
    config
}

/// RFC 7641, section 4.1.
#[test]
fn a_composite_that_is_too_large_is_only_a_read() {
    for (size, length) in [(0, 1), (1000, 1000)] {
        let mut peer = Peer::with(limited(size));
        peer.meter().name = "x".repeat(length);
        let request = composite(&["/3300/0/1"], Action::Register);
        let answer = peer.ask(request.clone(), b"t");
        assert_eq!(code(&answer), "2.05");
        assert_eq!(observe::sequence(&answer), None);
        assert_eq!(peer.events(), []);
        // Those of one path do not count.
        peer.observe("/3300/0/1", None, b"one");
    }
}

#[test]
fn a_composite_that_grows_too_large_ends() {
    let mut peer = Peer::with(limited(2000));
    peer.ask(composite(&["/3300/0/1"], Action::Register), b"t");
    peer.events();
    peer.meter().name = "x".repeat(2000);
    peer.changed(path("/3300/0/1"));
    let last = peer.notified();
    assert_eq!(code(&last), "5.00");
    assert_eq!(last.get_token(), b"t");
    assert_eq!(observe::sequence(&last), None);
    assert!(matches!(
        &peer.events()[..],
        [Event::CompositeObservationEnded { .. }]
    ));
    // There is room for another then.
    peer.meter().name = "x".into();
    let answer = peer.ask(composite(&["/3300/0/1"], Action::Register), b"u");
    assert!(observe::sequence(&answer).is_some());
}

/// Has the network gone while the first of two observations stores something.
fn with_one_that_stores(size: usize) -> Peer {
    let mut peer = with_two_observed(limited(size));
    peer.client.disconnected(peer.now);
    for value in 1..=9 {
        peer.now += seconds(10);
        peer.set(value.into());
    }
    peer.reconnect();
    peer
}

/// The values of the first that the server gets when it observes that again.
fn stored_of_the_first(peer: &mut Peer) -> usize {
    let request = composite(&["/3300/0/0", "/3300/1/0"], Action::Register);
    peer.give(request, b"t");
    let mut sent = peer.sent();
    peer.pass(seconds(10));
    sent.extend(peer.sent());
    let all: String = sent.iter().map(text).collect();
    let is_there = |value: &i32| all.contains(&format!("\"v\":{value}.0"));
    (1..=9).filter(is_there).count()
}

#[test]
fn a_new_composite_takes_the_room_of_what_others_store_and_then_of_others() {
    let first = |length| {
        let mut peer = with_one_that_stores(2500);
        peer.meter().name = "x".repeat(length);
        let answer = peer.ask(composite(&["/3300/0/1"], Action::Register), b"n");
        let is_observed = observe::sequence(&answer).is_some();
        // It makes room at once, and not only when more is stored.
        peer.ask(composite(&["/3300/0/1"], Action::Deregister), b"n");
        (is_observed, stored_of_the_first(&mut peer))
    };
    let (is_observed, all) = first(1);
    assert!(is_observed && all > 2, "{all}");
    let (is_observed, some) = first(1500);
    assert!(is_observed && some < all, "{some} of {all}");
    // The first is gone, so only what is read now is there, and that does not fit beside it.
    assert_eq!(first(2250), (true, 1));
    // One that can never fit takes nothing from it.
    assert_eq!(first(2600), (false, all));
}

#[test]
fn a_composite_that_does_not_fit_beside_the_same_with_another_token_takes_nothing_from_others() {
    let stored = |tokens: &[&[u8]]| {
        let mut peer = with_one_that_stores(5000);
        peer.meter().name = "x".repeat(2500);
        let ask = |token: &&[u8]| {
            let answer = peer.ask(composite(&["/3300/0/1"], Action::Register), token);
            observe::sequence(&answer).is_some()
        };
        let observed: Vec<_> = tokens.iter().map(ask).collect();
        // Nothing large is in the way of what is stored then.
        peer.ask(composite(&["/3300/0/1"], Action::Deregister), b"n");
        (observed, stored_of_the_first(&mut peer))
    };
    let (observed, some) = stored(&[b"n"]);
    assert!(observed == [true] && some > 1, "{observed:?} {some}");
    assert_eq!(stored(&[b"n", b"m"]), (vec![true, false], some));
}

/// RFC 7641, section 4.1.
#[test]
fn a_composite_that_is_observed_again_and_does_not_fit_any_more_ends() {
    let mut peer = Peer::with(limited(2000));
    let request = composite(&["/3300/0/1"], Action::Register);
    peer.ask(request.clone(), b"t");
    peer.events();
    peer.meter().name = "x".repeat(2000);
    // The one that was there stays when the server asks with another token.
    let answer = peer.ask(request.clone(), b"u");
    assert_eq!(observe::sequence(&answer), None);
    assert_eq!(peer.events(), []);
    let answer = peer.ask(request, b"t");
    assert_eq!(observe::sequence(&answer), None);
    assert!(matches!(
        &peer.events()[..],
        [Event::CompositeObservationEnded { .. }]
    ));
    peer.changed(path("/3300/0/1"));
    peer.quiet(seconds(100));
}

/// The server keeps asking for the rest by the URI, so a notification would take its place (RFC
/// 7959, section 2.4).
#[test]
fn a_large_answer_that_was_just_sent_is_not_replaced_by_a_notification() {
    let mut peer = Peer::new();
    peer.meter().name = "a".repeat(1500);
    let first = peer.observe("/3300/0/1", None, b"t");
    peer.whole("/3300/0/1", None, &first);
    peer.events();
    peer.now += seconds(400);
    let read = peer.ask(request(RequestType::Get, "/3300/0/1"), b"r");
    assert!(has_more(&read));
    peer.meter().name = "b".repeat(1500);
    peer.changed(path("/3300/0/1"));
    assert_eq!(peer.sent(), []);

    let read = peer.whole("/3300/0/1", None, &read);
    assert_eq!(text(&read), "a".repeat(1500));
    peer.pass(seconds(100));
    let notification = peer.notified();
    assert_eq!(notification.get_token(), b"t");
    assert!(text(&notification).starts_with('b'));
}

/// How many values of the time without a network the server gets, with a limit.
fn stored(size: usize) -> usize {
    let mut peer = with_two_observed(limited(size));
    peer.client.disconnected(peer.now);
    for value in 1..=10 {
        peer.now += seconds(10);
        peer.set(value.into());
    }
    peer.reconnect();
    let request = composite(&["/3300/0/0", "/3300/1/0"], Action::Register);
    let first = peer.ask(request, b"t");
    assert!(text(&first).contains("10.0"));
    peer.pass(seconds(10));
    let mut all = text(&first).to_owned();
    all.extend(peer.sent().iter().map(|packet| text(packet).to_owned()));
    (1..=10)
        .filter(|value| all.contains(&format!("\"v\":{value}.0")))
        .count()
}

#[test]
fn what_a_composite_stores_is_within_the_limit_and_the_newest_stays() {
    let all = stored(16 * 1024);
    assert_eq!(all, 10);
    let some = stored(1000);
    assert!((1..10).contains(&some), "{some}");
}

/// The message IDs come round after 65536 messages (RFC 7252, section 4.4), and by then the one of
/// an old notification is that of another message.
mod when_the_message_ids_come_round {
    use super::*;

    /// Has the name notified every 10 seconds, until a message has this ID. Returns that,
    /// which is not acknowledged, and how long it took.
    fn notify_until(peer: &mut Peer, id: u16) -> (Packet, Duration) {
        let start = peer.now;
        for count in 0..70_000 {
            peer.now += seconds(10);
            peer.meter().name = count.to_string();
            peer.changed(path("/3300/0/1"));
            for notification in peer.sent() {
                if notification.header.message_id == id {
                    return (notification, peer.now - start);
                }
                peer.acknowledge(&notification);
            }
            peer.events();
        }
        panic!("the IDs did not come round")
    }

    /// The value and the name are observed. The value was notified once, in a message with
    /// the ID returned.
    fn observed() -> (Peer, u16) {
        let mut peer = Peer::new();
        peer.observe("/3300/0/0", None, b"value");
        peer.observe("/3300/0/1", None, b"name");
        peer.now += seconds(10);
        peer.set(21.0);
        let old = peer.notified();
        peer.events();
        (peer, old.header.message_id)
    }

    #[test]
    fn a_reset_ends_the_observation_whose_message_it_is_of() {
        let (mut peer, old) = observed();
        let (again, time) = notify_until(&mut peer, old);
        assert!(time > seconds(7 * 24 * 3600));
        assert_eq!(again.get_token(), b"name");
        peer.events();
        peer.empty(MessageType::Reset, &again);
        let name = path("/3300/0/1");
        assert_eq!(peer.events(), [Event::ObservationEnded(name)]);
        peer.now += seconds(10);
        peer.set(22.0);
        assert_eq!(text(&peer.only()), "22");
    }

    #[test]
    fn a_reset_of_an_update_ends_no_observation() {
        let (mut peer, old) = come_round();
        peer.client.update(peer.now);
        let update = peer.only();
        assert_eq!(update.header.message_id, old);
        peer.empty(MessageType::Reset, &update);
        // The client registers again, as it does when an Update fails.
        assert_eq!(peer.events(), [Event::RegistrationLost(Failure::Reset)]);
        assert_eq!(code(&peer.only()), "0.02");
    }

    /// Has the ID of the notification of the value be the next.
    fn come_round() -> (Peer, u16) {
        let (mut peer, old) = observed();
        let (before, _) = notify_until(&mut peer, old.wrapping_sub(1));
        peer.acknowledge(&before);
        peer.events();
        (peer, old)
    }

    /// The value is still observed.
    fn goes_on(mut peer: Peer) {
        peer.now += seconds(10);
        peer.set(22.0);
        assert_eq!(text(&peer.only()), "22");
    }

    #[test]
    fn a_reset_of_a_send_ends_no_observation() {
        let (mut peer, old) = come_round();
        let accounts = &mut peer.objects.0.accounts;
        accounts.get_mut(&0).unwrap().mute_send = Some(false);
        let values = [Node::new(VALUE, 21.0.into())];
        let format = DataFormat::SenmlCbor;
        (peer.client)
            .send_values(&values, format, &mut peer.objects, peer.now)
            .unwrap();
        let send = peer.only();
        assert_eq!(send.header.message_id, old);
        peer.empty(MessageType::Reset, &send);
        assert_eq!(peer.events(), [Event::SendFailed(Failure::Reset)]);
        goes_on(peer);
    }

    #[test]
    fn a_reset_of_a_separate_response_ends_no_observation() {
        let (mut peer, old) = come_round();
        peer.objects.2.busy = true;
        peer.give(request(RequestType::Get, "/3300/0/0"), b"read");
        assert_eq!(code(&peer.only()), "0.00");
        peer.objects.2.busy = false;
        let ticket = peer.objects.2.tickets.remove(0);
        (peer.client).answer(ticket, Ok(21.0.into()), &mut peer.objects, peer.now);
        let response = peer.only();
        assert_eq!(response.get_token(), b"read");
        assert_eq!(response.header.message_id, old);
        peer.empty(MessageType::Reset, &response);
        assert_eq!(peer.events(), []);
        goes_on(peer);
    }
}

/// None may be used twice in 247 seconds (RFC 7252, section 4.4).
mod when_the_message_ids_are_used_up {
    use super::*;

    /// The value is observed, and notified at once until that takes an ID that may not be used yet.
    fn used_up() -> Peer {
        let mut peer = Peer::new();
        peer.observe("/3300/0/0", None, b"value");
        for count in 0..=1 << 16 {
            peer.set(f64::from(count));
            let Some(notification) = peer.sent().pop() else {
                assert!(count >= 7 << 13, "{count}");
                peer.events();
                return peer;
            };
            peer.acknowledge(&notification);
            peer.events();
        }
        panic!("an ID was used twice")
    }

    #[test]
    fn a_change_after_a_long_silence_is_notified_at_once() {
        let mut peer = used_up();
        peer.now += seconds(250);
        peer.set(-1.0);
        assert_eq!(text(&peer.only()), "-1");
    }

    /// Has the client answer a request 200 seconds after the IDs were used up, once this much more
    /// time is over.
    fn answers_after(time: Duration) -> Peer {
        let mut peer = used_up();
        let mut cancel = request(RequestType::Get, "/3300/0/0");
        observe::set_action(&mut cancel, Action::Deregister);
        peer.ask(cancel, b"value");
        assert_eq!(peer.events(), [Event::ObservationEnded(VALUE)]);

        peer.now += seconds(200);
        peer.objects.2.busy = true;
        peer.give(request(RequestType::Get, "/3300/0/0"), b"read");
        assert_eq!(code(&peer.only()), "0.00");
        peer.objects.2.busy = false;
        peer.now += time;
        let ticket = peer.objects.2.tickets.remove(0);
        (peer.client).answer(ticket, Ok(21.0.into()), &mut peer.objects, peer.now);
        peer
    }

    #[test]
    fn an_answer_goes_by_the_time_that_it_is_given_at() {
        let mut peer = answers_after(seconds(50));
        let answer = peer.only();
        assert_eq!((answer.get_token(), text(&answer)), (&b"read"[..], "21"));
        assert_eq!(peer.events(), []);
    }

    #[test]
    fn an_answer_that_cannot_be_sent_is_told() {
        let mut peer = answers_after(seconds(10));
        assert_eq!(peer.sent(), []);
        assert_eq!(peer.events(), [Event::NotAnswered(SendError::TooFast)]);
    }
}
