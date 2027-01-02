//! What a registered client answers to the requests of its server, message by message.

use std::{cell::Cell, collections::BTreeMap, time::Duration};

use lwm2m_client::{
    Answer, CanWrite, Client, Config, Contents, Definition, Error, Event, Failure, Object, Objects,
    RegistrationError, Request, Resource, Ticket, Values,
    objects::{
        ConnectivityMonitoring, ConnectivityStatistics, Device, Location, NetworkBearer, Position,
        Server,
    },
};
use lwm2m_core::{
    arguments::Arguments,
    blockwise,
    coap::{CoapOption, MessageClass, MessageType, Packet, RequestType, ResponseType},
    data::{DataFormat, DecodeOptions, Node, Value, ValueType},
    links::Version,
    observe::{self, Action},
    path::Path,
    registration::{ProtocolVersion, Register, Update},
};

const NOW: Duration = Duration::from_secs(1000);

const LINK: u16 = 40;
const TEXT: u16 = 0;
const OPAQUE: u16 = 42;
const CBOR: u16 = 60;
const JSON: u16 = 110;
const SENML_CBOR: u16 = 112;
const TLV: u16 = 11542;
/// Of LwM2M 1.0 only.
const JSON_1_0: u16 = 11543;

/// An object with a resource of each kind.
#[derive(Default)]
struct Light {
    lights: BTreeMap<u16, Lamp>,
    /// What was executed.
    calls: Vec<String>,
    /// Whether it answers later, and for what.
    busy: bool,
    reads: Vec<Ticket<Contents>>,
    tickets: Vec<Ticket>,
    /// How many instances there may be.
    limit: usize,
}

#[derive(Clone, Debug, Default, PartialEq)]
struct Lamp {
    on: bool,
    dimmer: Option<i64>,
    colors: BTreeMap<u16, String>,
    link: Option<(u16, u16)>,
    links: BTreeMap<u16, String>,
}

impl Lamp {
    fn write(&mut self, values: Values) -> Result<(), Error> {
        for (resource, contents) in values {
            match (resource, contents) {
                (1, Contents::Single(Value::Boolean(on))) => self.on = on,
                (2, Contents::Single(Value::Integer(dimmer @ 0..=100))) => {
                    self.dimmer = Some(dimmer);
                }
                (3, Contents::Multiple(colors)) => {
                    let text = |value| match value {
                        Value::String(text) => text,
                        value => unreachable!("{value:?}"),
                    };
                    self.colors = colors
                        .into_iter()
                        .map(|(id, color)| (id, text(color)))
                        .collect();
                }
                (6, Contents::Single(Value::String(_))) => {}
                (9, Contents::Multiple(links)) => {
                    let text = |value| match value {
                        Value::CoreLink(text) => text,
                        value => unreachable!("{value:?}"),
                    };
                    let links = links.into_iter().map(|(id, link)| (id, text(link)));
                    self.links = links.collect();
                }
                (7, Contents::Single(Value::ObjectLink(object, instance))) => {
                    self.link = Some((object, instance));
                }
                (2, _) => return Err(Error::BadRequest),
                other => unreachable!("{other:?}"),
            }
        }
        Ok(())
    }
}

impl Light {
    /// What to answer when it is done, now or later.
    fn done(&mut self, request: &mut Request) -> Result<(), Error> {
        if !self.busy {
            return Ok(());
        }
        self.tickets.push(request.later()?);
        Err(Error::Later)
    }
}

const LIGHT: Definition<'static> = Definition::new(
    3311,
    &[
        Resource::read_write(1, ValueType::Boolean).mandatory(),
        Resource::read_write(2, ValueType::Integer),
        Resource::read_write(3, ValueType::String).multiple(),
        Resource::execute(4),
        Resource::read(5, ValueType::Opaque),
        Resource::write(6, ValueType::String),
        Resource::read_write(7, ValueType::ObjectLink),
        Resource::read(8, ValueType::Float),
        Resource::read_write(9, ValueType::CoreLink).multiple(),
    ],
)
.with_version(Version(2, 1))
.multiple();

impl Object for Light {
    fn definition(&self) -> Definition<'_> {
        LIGHT
    }

    fn instances(&self) -> Vec<u16> {
        self.lights.keys().copied().collect()
    }

    fn has(&self, instance: u16, resource: u16) -> bool {
        let light = &self.lights[&instance];
        match resource {
            2 => light.dimmer.is_some(),
            3 => !light.colors.is_empty(),
            7 => light.link.is_some(),
            9 => !light.links.is_empty(),
            _ => true,
        }
    }

    fn read(
        &mut self,
        instance: u16,
        resource: u16,
        request: &mut Request<Contents>,
    ) -> Result<Contents, Error> {
        if self.busy {
            self.reads.push(request.later()?);
            return Err(Error::Later);
        }
        let light = &self.lights[&instance];
        Ok(match resource {
            1 => light.on.into(),
            2 => light.dimmer.ok_or(Error::NotFound)?.into(),
            3 => light.colors.clone().into_iter().collect(),
            5 => vec![0xca, 0xfe].into(),
            7 => {
                let (object, instance) = light.link.ok_or(Error::NotFound)?;
                Value::ObjectLink(object, instance).into()
            }
            8 => 0.5.into(),
            9 => {
                let links = light.links.clone().into_iter();
                links
                    .map(|(id, link)| (id, Value::CoreLink(link)))
                    .collect()
            }
            // What can only be written is not asked for.
            _ => unreachable!("/{instance}/{resource}"),
        })
    }

    // It can do no more than say yes later: what it is told to do is done at once.
    fn write(&mut self, instance: u16, values: Values, request: &mut Request) -> Result<(), Error> {
        let mut light = self.lights[&instance].clone();
        light.write(values)?;
        let done = self.done(request);
        self.lights.insert(instance, light);
        done
    }

    fn can_write(&self, changes: &BTreeMap<u16, Values>, _server: u16) -> CanWrite {
        if self.busy {
            return CanWrite::No(Error::Unavailable);
        }
        let mut changes = changes.iter();
        let written = changes.try_for_each(|(instance, values)| {
            let mut light = self.lights[instance].clone();
            light.write(values.clone())
        });
        written.into()
    }

    fn replace(
        &mut self,
        instance: u16,
        values: Values,
        request: &mut Request,
    ) -> Result<(), Error> {
        let mut light = Lamp::default();
        light.write(values)?;
        self.lights.insert(instance, light);
        self.done(request)
    }

    fn execute(
        &mut self,
        instance: u16,
        resource: u16,
        arguments: &Arguments,
        request: &mut Request,
    ) -> Result<(), Error> {
        let done = self.done(request);
        if let Ok(()) | Err(Error::Later) = done {
            self.calls
                .push(format!("/{instance}/{resource}?{arguments}"));
        }
        done
    }

    fn create(
        &mut self,
        instances: BTreeMap<u16, Values>,
        request: &mut Request,
    ) -> Result<(), Error> {
        if self.lights.len() + instances.len() > self.limit {
            return Err(Error::Unavailable);
        }
        let mut new = BTreeMap::new();
        for (instance, values) in instances {
            let mut light = Lamp::default();
            light.write(values)?;
            new.insert(instance, light);
        }
        self.calls.push(format!("create {:?}", new.keys()));
        let done = self.done(request);
        if done.is_ok() {
            self.lights.append(&mut new);
        }
        done
    }

    fn delete(&mut self, instance: u16, request: &mut Request) -> Result<(), Error> {
        self.lights.remove(&instance);
        self.done(request)
    }
}

type AllObjects = (Server, Device, Light);

fn objects() -> AllObjects {
    let lamp = Lamp {
        on: true,
        dimmer: Some(30),
        colors: BTreeMap::from([(0, "red".into()), (4, "blue".into())]),
        link: None,
        links: BTreeMap::new(),
    };
    let light = Light {
        lights: BTreeMap::from([(0, lamp), (2, Lamp::default())]),
        limit: 4,
        ..Light::default()
    };
    let mut device = Device::default();
    device.manufacturer = Some("Example".into());
    (Server::new(1, 300), device, light)
}

/// A registered client, seen from its server.
struct Peer<O> {
    client: Client<fn(&mut [u8])>,
    objects: O,
    message_id: u16,
}

/// Not random, but different each time, and the same in every run of a test.
fn count(bytes: &mut [u8]) {
    std::thread_local!(static NEXT: Cell<u32> = const { Cell::new(1) });
    let next = NEXT.replace(NEXT.get() + 1).to_be_bytes();
    bytes[..4].copy_from_slice(&next);
}

fn request(method: RequestType, uri: &str) -> Packet {
    let mut request = Packet::new();
    request.header.set_type(MessageType::Confirmable);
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

fn number(option: u16) -> Vec<u8> {
    let bytes = option.to_be_bytes();
    bytes.into_iter().skip_while(|byte| *byte == 0).collect()
}

fn options(packet: &Packet, option: CoapOption) -> Vec<String> {
    let values = packet.get_option(option).into_iter().flatten();
    values
        .map(|value| String::from_utf8(value.clone()).unwrap())
        .collect()
}

/// The code, such as `4.04`.
fn code(packet: &Packet) -> String {
    packet.header.get_code()
}

fn text(packet: &Packet) -> &str {
    std::str::from_utf8(&packet.payload).unwrap()
}

impl<O: Objects> Peer<O> {
    fn new(objects: O) -> Self {
        Self::with(objects, Register::new("dev", 300), Config::default())
    }

    /// One whose client takes no shorter lifetime than 20 seconds, and has no other protection.
    fn with_shortest_lifetime(objects: O) -> Self {
        let mut config = Config::default();
        config.shortest_lifetime = 20;
        Self::with(objects, Register::new("dev", 300), config)
    }

    fn with(mut objects: O, parameters: Register, config: Config) -> Self {
        let count = count as fn(&mut [u8]);
        let client = Client::new(parameters, &mut objects, config, count).unwrap();
        let mut peer = Self {
            client,
            objects,
            message_id: 0,
        };
        peer.client.register(NOW);
        let register = peer.sent().unwrap();
        peer.accept(&register, ResponseType::Created);
        assert_eq!(peer.events(), [Event::Registered]);
        peer
    }

    fn sent_at(&mut self, now: Duration) -> Option<Packet> {
        let datagram = self.client.poll_transmit(now)?;
        Some(Packet::from_bytes(&datagram).unwrap())
    }

    fn sent(&mut self) -> Option<Packet> {
        self.sent_at(NOW)
    }

    fn events(&mut self) -> Vec<Event> {
        std::iter::from_fn(|| self.client.poll_event()).collect()
    }

    /// Answers a request of the client.
    fn accept(&mut self, request: &Packet, code: ResponseType) {
        self.accept_at(request, code, NOW);
    }

    fn accept_at(&mut self, request: &Packet, code: ResponseType, now: Duration) {
        let mut response = Packet::new();
        response.header.set_type(MessageType::Acknowledgement);
        response.header.message_id = request.header.message_id;
        response.header.code = MessageClass::Response(code);
        response.set_token(request.get_token().to_vec());
        if code == ResponseType::Created {
            response.add_option(CoapOption::LocationPath, b"rd".to_vec());
        }
        let datagram = response.to_bytes().unwrap();
        self.client.receive(&datagram, &mut self.objects, now);
    }

    /// What the notification says that is sent now, which the server acknowledges.
    fn notified(&mut self) -> String {
        let notification = self.sent().expect("a notification");
        assert!(observe::sequence(&notification).is_some());
        self.acknowledge(&notification);
        text(&notification).into()
    }

    fn acknowledge(&mut self, notification: &Packet) {
        let mut acknowledgement = Packet::new();
        let header = &mut acknowledgement.header;
        header.set_type(MessageType::Acknowledgement);
        header.code = MessageClass::Empty;
        header.message_id = notification.header.message_id;
        let datagram = acknowledgement.to_bytes().unwrap();
        self.client.receive(&datagram, &mut self.objects, NOW);
    }

    fn give(&mut self, mut request: Packet) -> u16 {
        self.message_id += 1;
        request.header.message_id = self.message_id;
        request.set_token(self.message_id.to_be_bytes().to_vec());
        let datagram = request.to_bytes().unwrap();
        self.client.receive(&datagram, &mut self.objects, NOW);
        self.message_id
    }

    /// The answer to a request, in its acknowledgement.
    fn ask(&mut self, request: Packet) -> Packet {
        let id = self.give(request);
        let response = self.sent().expect("an answer");
        assert_eq!(response.header.get_type(), MessageType::Acknowledgement);
        assert_eq!(response.header.message_id, id);
        assert_eq!(response.get_token(), id.to_be_bytes());
        response
    }

    fn get(&mut self, uri: &str) -> Packet {
        self.ask(request(RequestType::Get, uri))
    }

    fn get_as(&mut self, uri: &str, accept: u16) -> Packet {
        let mut get = request(RequestType::Get, uri);
        get.add_option(CoapOption::Accept, number(accept));
        self.ask(get)
    }

    fn discover(&mut self, uri: &str) -> String {
        let response = self.get_as(uri, LINK);
        assert_eq!(code(&response), "2.05", "{uri}");
        assert_eq!(format(&response), Some(LINK));
        text(&response).into()
    }

    fn send(&mut self, method: RequestType, uri: &str, format: u16, payload: &[u8]) -> Packet {
        let mut send = request(method, uri);
        send.add_option(CoapOption::ContentFormat, number(format));
        send.payload = payload.to_vec();
        self.ask(send)
    }

    fn put(&mut self, uri: &str, format: u16, payload: impl AsRef<[u8]>) -> String {
        code(&self.send(RequestType::Put, uri, format, payload.as_ref()))
    }

    fn post(&mut self, uri: &str, format: u16, payload: impl AsRef<[u8]>) -> String {
        code(&self.send(RequestType::Post, uri, format, payload.as_ref()))
    }

    fn write_attributes(&mut self, uri: &str) -> String {
        code(&self.ask(request(RequestType::Put, uri)))
    }

    fn execute(&mut self, uri: &str, arguments: &str) -> String {
        let mut execute = request(RequestType::Post, uri);
        execute.payload = arguments.into();
        code(&self.ask(execute))
    }

    /// Has the object answer a ticket.
    fn answer<T: Answer>(&mut self, ticket: Ticket<T>, result: Result<T, Error>) {
        self.client.answer(ticket, result, &mut self.objects, NOW);
    }

    /// A request that is acknowledged, and answered later. Returns its token.
    fn begin(&mut self, request: Packet) -> Vec<u8> {
        let id = self.give(request);
        let acknowledgement = self.sent().expect("an acknowledgement");
        assert_eq!(acknowledgement.header.code, MessageClass::Empty);
        assert_eq!(acknowledgement.header.message_id, id);
        id.to_be_bytes().into()
    }

    /// The answer that comes later to the request with this token.
    fn later(&mut self, token: &[u8]) -> Packet {
        let response = self.sent().expect("an answer");
        assert_eq!(response.header.get_type(), MessageType::Confirmable);
        assert_eq!(response.get_token(), token);
        // There is one confirmable message at a time.
        let mut acknowledgement = Packet::new();
        let header = &mut acknowledgement.header;
        header.set_type(MessageType::Acknowledgement);
        header.code = MessageClass::Empty;
        header.message_id = response.header.message_id;
        let datagram = acknowledgement.to_bytes().unwrap();
        self.client.receive(&datagram, &mut self.objects, NOW);
        response
    }

    /// Asks for all of these paths in one request.
    fn read_all(&mut self, paths: &[&str]) -> Packet {
        self.ask(fetch(paths))
    }

    /// Writes all of these values in one request, in the JSON of SenML.
    fn write_all(&mut self, values: &str) -> String {
        code(&self.send(RequestType::IPatch, "/", JSON, values.as_bytes()))
    }

    fn delete(&mut self, uri: &str) -> String {
        code(&self.ask(request(RequestType::Delete, uri)))
    }
}

fn fetch(paths: &[&str]) -> Packet {
    let paths: Vec<_> = paths.iter().copied().map(path).collect();
    let mut fetch = request(RequestType::Fetch, "/");
    fetch.add_option(CoapOption::ContentFormat, number(JSON));
    fetch.payload = DataFormat::SenmlJson.encode_paths(None, &paths).unwrap();
    fetch
}

fn format(packet: &Packet) -> Option<u16> {
    let value = packet.get_first_option(CoapOption::ContentFormat)?;
    Some(
        value
            .iter()
            .fold(0, |number, byte| number << 8 | u16::from(*byte)),
    )
}

fn path(text: &str) -> Path {
    text.parse().unwrap()
}

fn node(at: &str, value: impl Into<Value>) -> Node {
    Node::new(path(at), value.into())
}

fn tlv(base: &str, nodes: &[Node]) -> Vec<u8> {
    DataFormat::Tlv.encode(path(base), None, nodes).unwrap()
}

/// The paths and values of an answer, with the types the format gives them.
fn values(base: &str, response: &Packet) -> Vec<Node> {
    let types = |object, id| {
        if object != LIGHT.id {
            return None;
        }
        let resource = LIGHT.resources.iter().find(|resource| resource.id == id)?;
        resource.value_type
    };
    assert_eq!(code(response), "2.05");
    let format = DataFormat::from_content_format(format(response).unwrap()).unwrap();
    format
        .decode(
            path(base),
            &response.payload,
            DecodeOptions::default(),
            types,
        )
        .unwrap()
}

#[test]
fn a_resource_is_read_in_the_format_that_is_asked_for() {
    let mut peer = Peer::new(objects());
    for (uri, accept, payload) in [
        ("/3311/0/2", TEXT, &b"30"[..]),
        ("/3311/0/2", CBOR, &[0x18, 30]),
        ("/3311/0/2", JSON, br#"[{"bn":"/3311/0/2","v":30}]"#),
        ("/3311/0/2", TLV, &[0xc1, 2, 30]),
        ("/3311/0/5", OPAQUE, &[0xca, 0xfe]),
        ("/3311/0/5", TEXT, b"yv4="),
        ("/3311/0/3/4", TEXT, b"blue"),
    ] {
        let response = peer.get_as(uri, accept);
        assert_eq!(code(&response), "2.05", "{uri} {accept}");
        assert_eq!(format(&response), Some(accept));
        assert_eq!(response.payload, payload, "{uri} {accept}");
    }
    for accept in [JSON, SENML_CBOR, TLV] {
        let response = peer.get_as("/3311/0/3", accept);
        let expected = [node("/3311/0/3/0", "red"), node("/3311/0/3/4", "blue")];
        assert_eq!(values("/3311/0/3", &response), expected);
    }
}

#[test]
fn an_instance_and_an_object_are_read_without_what_cannot_be_read() {
    let mut peer = Peer::new(objects());
    let instance = [
        node("/3311/0/1", true),
        node("/3311/0/2", 30i64),
        node("/3311/0/3/0", "red"),
        node("/3311/0/3/4", "blue"),
        node("/3311/0/5", vec![0xca, 0xfe]),
        node("/3311/0/8", 0.5),
    ];
    let mut all = instance.to_vec();
    all.extend([
        node("/3311/2/1", false),
        node("/3311/2/5", vec![0xca, 0xfe]),
        node("/3311/2/8", 0.5),
    ]);
    for accept in [JSON, SENML_CBOR, TLV] {
        let response = peer.get_as("/3311/0", accept);
        assert_eq!(values("/3311/0", &response), instance);
        let response = peer.get_as("/3311", accept);
        assert_eq!(values("/3311", &response), all);
    }
    // An object with no instance is not an error, and the payload is empty (LwM2M Transport 1.1,
    // section 6.4.4). In SenML a list has at least one value (RFC 8428, section 3).
    peer.objects.2.lights.clear();
    for accept in [JSON, SENML_CBOR, TLV] {
        let response = peer.get_as("/3311", accept);
        assert_eq!(code(&response), "2.05");
        assert_eq!(response.payload, b"", "{accept}");
        assert_eq!(format(&response), Some(accept));
    }
    let response = peer.get("/3311");
    assert_eq!(code(&response), "2.05");
    assert_eq!(format(&response), Some(SENML_CBOR));
    assert_eq!(response.payload, b"");
}

#[test]
fn a_read_that_names_no_format_gets_one_that_fits() {
    let mut peer = Peer::new(objects());
    for (uri, expected) in [
        ("/3311/0/1", TEXT),
        ("/3311/0/5", OPAQUE),
        ("/3311/0/3/0", TEXT),
        ("/3311/0/3", SENML_CBOR),
        ("/3311/0", SENML_CBOR),
        ("/3311", SENML_CBOR),
    ] {
        assert_eq!(format(&peer.get(uri)), Some(expected), "{uri}");
    }
    let mut peer = Peer::with(objects(), as_1_0(), Config::default());
    assert_eq!(format(&peer.get("/3311/0")), Some(TLV));
    assert_eq!(format(&peer.get("/3311/0/1")), Some(TEXT));
}

fn as_1_0() -> Register {
    let mut parameters = Register::new("dev", 300);
    parameters.version = ProtocolVersion::V1_0;
    parameters
}

#[test]
fn a_client_of_1_0_lists_its_json_and_answers_in_it() {
    let mut client = Client::new(
        as_1_0(),
        &mut objects(),
        Config::default(),
        count as fn(&mut [u8]),
    )
    .unwrap();
    client.register(NOW);
    let register = Packet::from_bytes(&client.poll_transmit(NOW).unwrap()).unwrap();
    assert_eq!(
        text(&register),
        "</>;rt=\"oma.lwm2m\";ct=11543,</1/0>,</3/0>,</3311>;ver=2.1,</3311/0>,</3311/2>"
    );

    let mut peer = Peer::with(objects(), as_1_0(), Config::default());
    for (uri, expected) in [
        (
            "/3311/0",
            r#"{"bn":"/3311/0/","e":[{"n":"1","bv":true},{"n":"2","v":30},{"n":"3/0","sv":"red"},{"n":"3/4","sv":"blue"},{"n":"5","sv":"yv4="},{"n":"8","v":0.5}]}"#,
        ),
        ("/3311/0/2", r#"{"bn":"/3311/0/2","e":[{"v":30}]}"#),
        (
            "/3311/0/3",
            r#"{"bn":"/3311/0/3/","e":[{"n":"0","sv":"red"},{"n":"4","sv":"blue"}]}"#,
        ),
    ] {
        let response = peer.get_as(uri, JSON_1_0);
        assert_eq!(format(&response), Some(JSON_1_0));
        assert_eq!(text(&response), expected);
    }
    // Its list has at least one value, so without one there is no list (LwM2M 1.0.2, sections 6.4.4
    // and 8.2.5).
    peer.objects.2.lights.clear();
    let empty = peer.get_as("/3311", JSON_1_0);
    assert_eq!(
        (code(&empty), format(&empty)),
        ("2.05".into(), Some(JSON_1_0))
    );
    assert_eq!(text(&empty), "");
}

/// LwM2M 1.0.2, appendix E.
#[test]
fn a_client_of_1_0_has_the_objects_of_1_0() {
    let ask = |parameters| {
        let mut server = Server::new(1, 300);
        server.can_bootstrap = true;
        let account = server.accounts.get_mut(&0).unwrap();
        account.mute_send = Some(false);
        account.disable_timeout = Some(60);
        let mut network = ConnectivityMonitoring::new(NetworkBearer::NbIot, -97);
        network.signal_snr = Some(3);
        network.country_code = Some(1);
        let objects = (server, network, Device::default());
        let mut peer = Peer::with(objects, parameters, Config::default());
        let later = [
            code(&peer.get("/1/0/23")),
            peer.put("/1/0/23", TEXT, "1"),
            peer.post("/1/0/9", TEXT, ""),
            code(&peer.get("/4/0/11")),
        ];
        // The last of 1.0 in each.
        assert_eq!(text(&peer.get("/1/0/5")), "60");
        assert_eq!(text(&peer.get("/4/0/10")), "1");
        assert_eq!(peer.post("/1/0/8", TEXT, ""), "2.04");
        let discover = |peer: &mut Peer<_>, uri| {
            let mut discover = request(RequestType::Get, uri);
            discover.add_option(CoapOption::Accept, number(40));
            text(&peer.ask(discover)).to_owned()
        };
        let versions = ["/1", "/3", "/4"].map(|uri| {
            let links = discover(&mut peer, uri);
            links.split(',').next().unwrap().to_owned()
        });
        (later, versions)
    };
    let (later, versions) = ask(as_1_0());
    assert_eq!(later, ["4.04"; 4]);
    assert_eq!(versions, ["</1>", "</3>", "</4>"]);
    let (later, versions) = ask(Register::new("dev", 300));
    assert_eq!(later, ["2.05", "2.04", "2.04", "2.05"]);
    assert_eq!(versions, ["</1>;ver=1.1", "</3>;ver=1.1", "</4>;ver=1.2"]);
}

/// LwM2M Core 1.1.1 and LwM2M 1.0.2, appendix E.4.
#[test]
fn the_device_object_shows_the_binding_of_the_client() {
    for (version, queue_mode, expected) in [
        (ProtocolVersion::V1_0, true, "UQ"),
        (ProtocolVersion::V1_0, false, "U"),
        // It says that in a parameter of its own.
        (ProtocolVersion::V1_1, true, "U"),
    ] {
        let mut parameters = Register::new("dev", 300);
        parameters.version = version;
        parameters.queue_mode = queue_mode;
        let mut peer = Peer::with(objects(), parameters, Config::default());
        assert_eq!(text(&peer.get("/3/0/16")), expected, "{version}");
    }

    // Of this server it is in Queue Mode, and the application says later that it can be.
    let mut server = Server::new(1, 300);
    server.accounts.get_mut(&0).unwrap().binding = Some("UQ".into());
    let objects = (server, Device::default());
    let mut peer = Peer::with(objects, as_1_0(), Config::default());
    let mut observed = request(RequestType::Get, "/3/0/16");
    observe::set_action(&mut observed, Action::Register);
    assert_eq!(text(&peer.ask(observed)), "U");
    let mut change = Update::default();
    change.queue_mode = Some(true);
    peer.client.change(&change, NOW).unwrap();
    peer.client.objects_changed(&mut peer.objects, NOW);
    let mut told = Vec::new();
    while let Some(packet) = peer.sent() {
        told.push(text(&packet).to_owned());
        peer.accept(&packet, ResponseType::Changed);
    }
    assert!(told.contains(&"UQ".into()), "{told:?}");
}

#[test]
fn a_client_of_1_0_takes_its_json() {
    let mut peer = Peer::with(objects(), as_1_0(), Config::default());
    let update = r#"{"bn":"/3311/0/","e":[{"n":"2","v":40.0},{"n":"3/7","sv":"green"},{"n":"7","ov":"3:0"}]}"#;
    assert_eq!(peer.post("/3311/0", JSON_1_0, update), "2.04");
    let lamp = &peer.objects.2.lights[&0];
    assert_eq!((lamp.on, lamp.dimmer), (true, Some(40)));
    assert_eq!(lamp.colors.keys().collect::<Vec<_>>(), [&0, &4, &7]);
    assert_eq!(lamp.link, Some((3, 0)));

    let write = r#"{"bn":"/3311/0/1","e":[{"bv":false}]}"#;
    assert_eq!(peer.put("/3311/0/1", JSON_1_0, write), "2.04");
    assert!(!peer.objects.2.lights[&0].on);

    let create = r#"{"bn":"/3311/","e":[{"n":"1/1","bv":true}]}"#;
    assert_eq!(peer.post("/3311", JSON_1_0, create), "2.01");
    assert!(peer.objects.2.lights[&1].on);

    // Without an ID, which the client then says.
    let create = r#"{"bn":"/3311/","e":[{"n":"3/1","sv":"red"},{"n":"1","bv":true}]}"#;
    let created = peer.send(RequestType::Post, "/3311", JSON_1_0, create.as_bytes());
    assert_eq!(code(&created), "2.01");
    assert_eq!(options(&created, CoapOption::LocationPath), ["3311", "3"]);
    assert_eq!(peer.objects.2.lights[&3].colors[&1], "red");

    // No payload is no list of nothing, and leaves all as it is.
    let before = peer.objects.2.lights.clone();
    for uri in ["/3311/0", "/3311/0/3", "/3311/0/2"] {
        assert_eq!(peer.put(uri, JSON_1_0, ""), "4.00");
    }
    assert_eq!(peer.post("/3311", JSON_1_0, ""), "4.00");
    assert_eq!(peer.objects.2.lights, before);

    // Not of its type, of another instance, and not JSON.
    for payload in [
        r#"{"bn":"/3311/0/1","e":[{"sv":"on"}]}"#,
        r#"{"bn":"/3311/2/1","e":[{"bv":true}]}"#,
        "{",
    ] {
        assert_eq!(peer.put("/3311/0/1", JSON_1_0, payload), "4.00");
    }
}

#[test]
fn a_discover_of_1_0_has_no_resource_instances() {
    let mut peer = Peer::with(objects(), as_1_0(), Config::default());
    assert_eq!(peer.discover("/3311/0/3"), "</3311/0/3>;dim=2");
}

#[test]
fn a_format_that_does_not_fit_is_not_acceptable() {
    let mut peer = Peer::new(objects());
    for (uri, accept) in [
        ("/3311/0/1", OPAQUE),
        ("/3311/0/3", TEXT),
        ("/3311/0", CBOR),
        ("/3311", OPAQUE),
        ("/3311/0/1", JSON_1_0),
        ("/3311/0/1", 9999),
    ] {
        assert_eq!(code(&peer.get_as(uri, accept)), "4.06", "{uri} {accept}");
    }
}

#[test]
fn what_is_not_there_or_cannot_be_read_says_so() {
    let mut peer = Peer::new(objects());
    for (uri, expected) in [
        ("/", "4.05"),
        ("/9", "4.04"),
        ("/3311/1", "4.04"),
        ("/3311/0/99", "4.04"),
        // Of the definition, but not of this instance.
        ("/3311/2/2", "4.04"),
        ("/3311/0/3/1", "4.04"),
        ("/3311/0/4", "4.05"),
        ("/3311/0/6", "4.05"),
        ("/3311/0/1/0", "4.05"),
        ("/3311/0/3/0/0", "4.05"),
        ("/3311/x", "4.05"),
        ("/well-known", "4.05"),
    ] {
        assert_eq!(code(&peer.get(uri)), expected, "{uri}");
    }
}

#[test]
fn no_server_gets_to_the_security_and_oscore_objects() {
    struct Secret(u16);
    impl Object for Secret {
        fn definition(&self) -> Definition<'_> {
            const RESOURCES: &[Resource] = &[Resource::read_write(5, ValueType::Opaque)];
            Definition::new(self.0, RESOURCES)
        }

        fn read(
            &mut self,
            _instance: u16,
            _resource: u16,
            _request: &mut Request<Contents>,
        ) -> Result<Contents, Error> {
            unreachable!("a server gets to the secret");
        }

        fn delete(&mut self, _instance: u16, _request: &mut Request) -> Result<(), Error> {
            Err(Error::NotAllowed)
        }
    }
    let mut peer = Peer::new((
        Server::new(1, 300),
        Secret(0),
        Secret(21),
        Device::default(),
    ));
    for object in [0, 21] {
        for below in ["", "/0", "/0/5", "/7/7/7"] {
            let uri = format!("/{object}{below}");
            assert_eq!(code(&peer.get(&uri)), "4.01", "{uri}");
            assert_eq!(code(&peer.get_as(&uri, LINK)), "4.01", "{uri}");
            assert_eq!(peer.put(&uri, TEXT, "x"), "4.01", "{uri}");
            assert_eq!(peer.write_attributes(&format!("{uri}?pmin=1")), "4.01");
            assert_eq!(peer.execute(&uri, ""), "4.01", "{uri}");
            assert_eq!(peer.delete(&uri), "4.01", "{uri}");
        }
    }
}

#[test]
fn a_value_that_is_not_of_its_type_is_an_error_of_the_client() {
    struct Wrong;
    impl Object for Wrong {
        fn definition(&self) -> Definition<'_> {
            const RESOURCES: &[Resource] = &[
                Resource::read(0, ValueType::Integer),
                Resource::read(1, ValueType::Integer).multiple(),
                Resource::read(2, ValueType::Float),
                Resource::read(3, ValueType::Float),
            ];
            Definition::new(9, RESOURCES)
        }

        fn read(
            &mut self,
            _instance: u16,
            resource: u16,
            _request: &mut Request<Contents>,
        ) -> Result<Contents, Error> {
            match resource {
                0 => Ok("text".into()),
                1 => Ok(1i64.into()),
                2 => Ok(f64::NAN.into()),
                _ => Err(Error::Internal),
            }
        }

        fn delete(&mut self, _instance: u16, _request: &mut Request) -> Result<(), Error> {
            Err(Error::NotAllowed)
        }
    }
    let mut peer = Peer::new((Wrong, Server::new(1, 300), Device::default()));
    for uri in ["/9/0/0", "/9/0/1", "/9/0/2", "/9/0/3", "/9"] {
        assert_eq!(code(&peer.get(uri)), "5.00", "{uri}");
    }
}

/// Has a resource of each type with a range, and takes what it gets.
#[derive(Clone, Default)]
struct Ranged(BTreeMap<u16, Values>);

const RANGED: Definition<'static> = Definition::new(
    9,
    &[
        Resource::read_write(0, ValueType::Integer).within(-5, 5),
        Resource::read_write(1, ValueType::Unsigned).one_of(&[1, 4]),
        Resource::read_write(2, ValueType::Float).within(-1, 1),
        Resource::read_write(3, ValueType::Time).within(0, 1000),
        Resource::read_write(4, ValueType::String).within(1, 3),
        Resource::read_write(5, ValueType::Opaque).one_of(&[0, 2]),
        Resource::read_write(6, ValueType::Integer)
            .multiple()
            .within(0, 7),
        Resource::read_write(7, ValueType::Float).one_of(&[1, 2]),
    ],
)
.multiple();

impl Object for Ranged {
    fn definition(&self) -> Definition<'_> {
        RANGED
    }

    fn instances(&self) -> Vec<u16> {
        self.0.keys().copied().collect()
    }

    fn has(&self, instance: u16, resource: u16) -> bool {
        self.0[&instance].contains_key(&resource)
    }

    fn read(
        &mut self,
        instance: u16,
        resource: u16,
        _request: &mut Request<Contents>,
    ) -> Result<Contents, Error> {
        let contents = self.0[&instance].get(&resource);
        contents.cloned().ok_or(Error::NotFound)
    }

    fn write(
        &mut self,
        instance: u16,
        values: Values,
        _request: &mut Request,
    ) -> Result<(), Error> {
        self.0.entry(instance).or_default().extend(values);
        Ok(())
    }

    fn can_write(&self, _changes: &BTreeMap<u16, Values>, _server: u16) -> CanWrite {
        CanWrite::Yes
    }

    fn replace(
        &mut self,
        instance: u16,
        values: Values,
        _request: &mut Request,
    ) -> Result<(), Error> {
        self.0.insert(instance, values);
        Ok(())
    }

    fn create(
        &mut self,
        changes: BTreeMap<u16, Values>,
        _request: &mut Request,
    ) -> Result<(), Error> {
        self.0.extend(changes);
        Ok(())
    }

    fn delete(&mut self, _instance: u16, _request: &mut Request) -> Result<(), Error> {
        Err(Error::NotAllowed)
    }
}

/// Values of the resources of [`Ranged`], and whether they are in the range.
fn in_and_out_of_range() -> Vec<(u16, Value, bool)> {
    let text = |text: &str| Value::from(text);
    let bytes = |count: usize| Value::Opaque(vec![0; count]);
    vec![
        (0, (-6).into(), false),
        (0, (-5).into(), true),
        (0, 5.into(), true),
        (0, 6.into(), false),
        (1, Value::Unsigned(2), false),
        (1, Value::Unsigned(u64::MAX), false),
        (1, Value::Unsigned(4), true),
        (2, (-1.5).into(), false),
        (2, (-1.0).into(), true),
        (2, 1.5.into(), false),
        (3, Value::Time(-1), false),
        (3, Value::Time(1000), true),
        (4, text(""), false),
        (4, text("four"), false),
        // It is about bytes, and not about letters.
        (4, text("\u{e9}\u{e9}"), false),
        (4, text("abc"), true),
        (5, bytes(1), false),
        (5, bytes(0), true),
        (5, bytes(2), true),
        (6, 8.into(), false),
        (6, 7.into(), true),
        (7, 1.5.into(), false),
        (7, 2.0.into(), true),
    ]
}

/// LwM2M Core 1.1, section 6.3.3.
#[test]
fn a_value_out_of_the_range_of_its_resource_is_refused_before_the_object_sees_it() {
    let there = Values::from([(0, 1.into())]);
    let ranged = Ranged(BTreeMap::from([(0, there)]));
    for (resource, value, is_right) in in_and_out_of_range() {
        // Of a resource with instances the first is right, and the second is not.
        let nodes = |instance: u16| match resource {
            6 => vec![
                Node::new(Path::ResourceInstance(9, instance, 6, 0), 0.into()),
                Node::new(Path::ResourceInstance(9, instance, 6, 1), value.clone()),
            ],
            _ => vec![Node::new(
                Path::Resource(9, instance, resource),
                value.clone(),
            )],
        };
        let senml = DataFormat::SenmlJson;
        let own = Path::Resource(9, 0, resource);
        let json = |path, instance| senml.encode(path, None, &nodes(instance)).unwrap();
        let (instance, object) = (Path::Instance(9, 0), Path::Object(9));
        for (at, (method, uri, format, payload, done)) in [
            (
                RequestType::Put,
                own.to_string(),
                JSON,
                json(own, 0),
                "2.04",
            ),
            (
                RequestType::Put,
                own.to_string(),
                TLV,
                tlv(&own.to_string(), &nodes(0)),
                "2.04",
            ),
            (
                RequestType::Put,
                "/9/0".into(),
                JSON,
                json(instance, 0),
                "2.04",
            ),
            (
                RequestType::Post,
                "/9/0".into(),
                JSON,
                json(instance, 0),
                "2.04",
            ),
            (
                RequestType::Post,
                "/9".into(),
                JSON,
                json(object, 5),
                "2.01",
            ),
            (
                RequestType::IPatch,
                "/".into(),
                JSON,
                json(Path::Root, 0),
                "2.04",
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let mut peer = Peer::new((ranged.clone(), Server::new(1, 300), Device::default()));
            let mut asked = request(method, &uri);
            asked.add_option(CoapOption::ContentFormat, number(format));
            asked.payload = payload;
            let answer = code(&peer.ask(asked));
            let expected = if is_right { done } else { "4.00" };
            assert_eq!(answer, expected, "{at} {resource} {value:?}");
            if !is_right {
                assert_eq!(peer.objects.0.0, ranged.0, "{at} {resource} {value:?}");
                assert_eq!(peer.events(), []);
            }
        }
    }
}

#[test]
fn a_value_that_the_application_has_out_of_its_range_is_an_error_of_the_client() {
    for (resource, value, is_right) in in_and_out_of_range() {
        let contents = match resource {
            6 => [(0, 0.into()), (1, value.clone())].into_iter().collect(),
            _ => Contents::Single(value.clone()),
        };
        let there = Values::from([(resource, contents)]);
        let ranged = Ranged(BTreeMap::from([(0, there)]));
        let mut peer = Peer::new((ranged, Server::new(1, 300), Device::default()));
        for uri in [&format!("/9/0/{resource}"), "/9/0"] {
            let expected = if is_right { "2.05" } else { "5.00" };
            assert_eq!(code(&peer.get(uri)), expected, "{uri} {value:?}");
        }
    }
}

/// LwM2M Core 1.1, appendices E.4 and E.5.
#[test]
fn our_objects_say_nothing_that_is_out_of_the_ranges_of_their_tables() {
    let mut device = Device::default();
    device.power_sources = BTreeMap::from([(0, 8)]);
    device.battery_level = Some(101);
    device.errors = BTreeMap::from([(0, 9)]);
    device.battery_status = Some(7);
    let mut network = ConnectivityMonitoring::new(NetworkBearer::NbIot, -97);
    network.link_utilization = Some(101);
    network.network_code = Some(1000);
    network.country_code = Some(1000);
    let mut peer = Peer::new((network, Server::new(1, 300), device));
    let all = [
        "/3/0/6", "/3/0/9", "/3/0/11", "/3/0/20", "/4/0/6", "/4/0/9", "/4/0/10",
    ];
    for uri in all {
        assert_eq!(code(&peer.get(uri)), "5.00", "{uri}");
    }
    let device = &mut peer.objects.2;
    device.power_sources = BTreeMap::from([(0, 7)]);
    device.battery_level = Some(100);
    device.errors = BTreeMap::from([(0, 8)]);
    device.battery_status = Some(6);
    let network = &mut peer.objects.0;
    network.link_utilization = Some(100);
    network.network_code = Some(999);
    network.country_code = Some(999);
    for uri in all {
        assert_eq!(code(&peer.get(uri)), "2.05", "{uri}");
    }
}

#[test]
fn a_resource_is_written_in_each_format() {
    let mut peer = Peer::new(objects());
    let json = br#"[{"n":"/3311/0/2","v":11}]"#;
    assert_eq!(peer.put("/3311/0/2", TEXT, "10"), "2.04");
    assert_eq!(peer.objects.2.lights[&0].dimmer, Some(10));
    assert_eq!(peer.put("/3311/0/2", JSON, json), "2.04");
    assert_eq!(peer.objects.2.lights[&0].dimmer, Some(11));
    assert_eq!(peer.put("/3311/0/2", CBOR, [12]), "2.04");
    assert_eq!(peer.objects.2.lights[&0].dimmer, Some(12));
    assert_eq!(peer.put("/3311/0/2", TLV, [0xc1, 2, 13]), "2.04");
    assert_eq!(peer.objects.2.lights[&0].dimmer, Some(13));
    // One the instance does not have yet.
    assert_eq!(peer.put("/3311/2/2", TEXT, "1"), "2.04");
    assert_eq!(peer.objects.2.lights[&2].dimmer, Some(1));
    assert_eq!(peer.put("/3311/0/6", TEXT, "secret"), "2.04");
    let written = [
        "/3311/0/2",
        "/3311/0/2",
        "/3311/0/2",
        "/3311/0/2",
        "/3311/2/2",
        "/3311/0/6",
    ];
    assert_eq!(
        peer.events(),
        written.map(|written| Event::Written(path(written)))
    );
}

#[test]
fn a_write_that_is_wrong_changes_nothing() {
    let mut peer = Peer::new(objects());
    let before = peer.objects.2.lights.clone();
    for (uri, format, payload, expected) in [
        ("/3311/0/2", TEXT, "x", "4.00"),
        // Not of the right type, not what the object takes, and not of this resource.
        ("/3311/0/2", CBOR, "\x61a", "4.00"),
        ("/3311/0/2", TEXT, "101", "4.00"),
        (
            "/3311/0/2",
            JSON,
            r#"[{"n":"/3311/0/1","vb":false}]"#,
            "4.00",
        ),
        ("/3311/0/2", JSON, "[]", "4.00"),
        ("/3311/0/2", JSON_1_0, "{}", "4.15"),
        ("/3311/0/2", 9999, "1", "4.15"),
        ("/3311/0/3", TEXT, "red", "4.00"),
        ("/3311/0", TEXT, "1", "4.00"),
        ("/3311/0/8", TEXT, "1", "4.05"),
        ("/3311/0/4", TEXT, "1", "4.05"),
        ("/3311/0/1/0", TEXT, "1", "4.05"),
        ("/3311/0/3/1", TEXT, "green", "4.04"),
        ("/3311/0/99", TEXT, "1", "4.04"),
        ("/3311/1/1", TEXT, "1", "4.04"),
        ("/9/0/1", TEXT, "1", "4.04"),
        ("/3311", TEXT, "1", "4.05"),
        ("/", TEXT, "1", "4.05"),
        // All of it, or nothing.
        (
            "/3311/0",
            JSON,
            r#"[{"bn":"/3311/0/","n":"1","vb":false},{"n":"2","v":101}]"#,
            "4.00",
        ),
        (
            "/3311/0",
            JSON,
            r#"[{"bn":"/3311/0/","n":"1","vb":false},{"n":"8","v":1}]"#,
            "4.05",
        ),
        (
            "/3311/0",
            JSON,
            r#"[{"bn":"/3311/0/","n":"1","vb":false},{"n":"1","vb":true}]"#,
            "4.00",
        ),
    ] {
        assert_eq!(peer.put(uri, format, payload), expected, "{uri} {payload}");
        assert_eq!(peer.objects.2.lights, before, "{uri} {payload}");
    }
    let nothing = request(RequestType::Put, "/3311/0/2");
    assert_eq!(code(&peer.ask(nothing)), "4.00");
    assert_eq!(peer.events(), []);
}

#[test]
fn an_instance_is_replaced_or_updated() {
    let mut peer = Peer::new(objects());
    // With an optional resource that the client does not know, which is ignored.
    let some = [
        node("/3311/0/1", false),
        node("/3311/0/3/4", "green"),
        node("/3311/0/3/5", "white"),
        node("/3311/0/99", "what"),
    ];
    let some = tlv("/3311/0", &some);
    assert_eq!(peer.post("/3311/0", TLV, &some), "2.04");
    let colors = |colors: &[(u16, &str)]| -> BTreeMap<u16, String> {
        colors.iter().map(|(id, c)| (*id, (*c).into())).collect()
    };
    let updated = Lamp {
        on: false,
        dimmer: Some(30),
        colors: colors(&[(0, "red"), (4, "green"), (5, "white")]),
        link: None,
        links: BTreeMap::new(),
    };
    assert_eq!(peer.objects.2.lights[&0], updated);

    assert_eq!(peer.put("/3311/0", TLV, &some), "2.04");
    let replaced = Lamp {
        dimmer: None,
        colors: colors(&[(4, "green"), (5, "white")]),
        ..updated
    };
    assert_eq!(peer.objects.2.lights[&0], replaced);
}

#[test]
fn instances_of_a_resource_are_written() {
    let mut peer = Peer::new(objects());
    let colors = |peer: &Peer<AllObjects>| {
        let colors = &peer.objects.2.lights[&0].colors;
        let colors: Vec<_> = colors.iter().map(|(id, c)| format!("{id}={c}")).collect();
        colors.join(" ")
    };
    assert_eq!(peer.put("/3311/0/3/4", TEXT, "green"), "2.04");
    assert_eq!(colors(&peer), "0=red 4=green");
    let one = tlv("/3311/0/3", &[node("/3311/0/3/7", "white")]);
    assert_eq!(peer.post("/3311/0/3", TLV, &one), "2.04");
    assert_eq!(colors(&peer), "0=red 4=green 7=white");
    assert_eq!(peer.put("/3311/0/3", TLV, &one), "2.04");
    assert_eq!(colors(&peer), "7=white");
    assert_eq!(peer.put("/3311/0/3", JSON, "[]"), "2.04");
    assert_eq!(colors(&peer), "");
    // An empty list beside values, before or after them, takes nothing from them.
    let (empty, value) = (&[0x80, 3][..], &[0x83, 3, 0x41, 1, b'a'][..]);
    for both in [[empty, value].concat(), [value, empty].concat()] {
        assert_eq!(peer.put("/3311/0/3", TLV, &both), "2.04");
        assert_eq!(colors(&peer), "1=a");
    }
    // Nothing is deleted with a partial update (LwM2M Core 1.1, section 6.3.3).
    assert_eq!(peer.post("/3311/0/3", TLV, empty), "2.04");
    assert_eq!(colors(&peer), "1=a");
    assert_eq!(peer.put("/3311/0/3", TLV, empty), "2.04");
    assert_eq!(colors(&peer), "");
    // To one that has none yet.
    assert_eq!(peer.post("/3311/0/3", TLV, &one), "2.04");
    assert_eq!(colors(&peer), "7=white");
}

#[test]
fn an_object_link_is_to_what_is_there_or_to_nothing() {
    let mut peer = Peer::new(objects());
    for (link, expected) in [
        ("3:0", "2.04"),
        ("3311:65535", "2.04"),
        ("65535:65535", "2.04"),
        ("3:1", "4.00"),
        ("9:65535", "4.00"),
        ("65535:0", "4.00"),
    ] {
        assert_eq!(peer.put("/3311/0/7", TEXT, link), expected, "{link}");
    }
}

/// LwM2M Core 1.1, appendix C, table C.-2.
#[test]
fn a_corelnk_to_an_instance_is_to_one_that_is_there() {
    // What is written, and the answer, which is the same for each operation that writes it.
    let cases = [
        ("</3/0>", true),
        ("</3/0>;ver=1.1,</3311/2>;title=\\\"a, b\\\"", true),
        ("", true),
        ("</3/1>", false),
        ("</9/9>", false),
        ("</9/9/>;gt=5", false),
        ("</3/0>,</3/0/1>, </9/0>", false),
        // As those of an object link: to an object, and to nothing.
        ("</3/65535>,</65535/65535>", true),
        ("</9/65535>", false),
        ("</65535/0>", false),
        // The rule is about instances only.
        ("</9>,</9/9/1>;gt=23,</9/9/1/0>", true),
        (
            "<coap://[2001:db8::1]/9/9>,<//host/9/9>,</sensors/9/9>",
            true,
        ),
        ("not a link", false),
        ("9:9", false),
        ("</3/0>,", false),
    ];
    for (links, is_valid) in cases {
        let (changed, created) = if is_valid {
            ("2.04", "2.01")
        } else {
            ("4.00", "4.00")
        };
        let mut peer = Peer::new(objects());
        let record = |instance| format!(r#"[{{"n":"/3311/{instance}/9/1","vs":"{links}"}}"#);
        let write = format!("{}]", record(0));
        let with = |instance| {
            format!(
                r#"{},{{"n":"/3311/{instance}/1","vb":true}}]"#,
                record(instance)
            )
        };
        assert_eq!(peer.put("/3311/0/9", JSON, &write), changed, "{links}");
        assert_eq!(peer.post("/3311/0", JSON, &write), changed, "{links}");
        assert_eq!(peer.put("/3311/0", JSON, with(0)), changed, "{links}");
        let composite = peer.send(RequestType::IPatch, "/", JSON, write.as_bytes());
        assert_eq!(composite.header.get_code(), changed, "{links}");
        assert_eq!(peer.post("/3311", JSON, with(5)), created, "{links}");
        let is_written = !peer.objects.2.lights[&0].links.is_empty();
        assert_eq!(is_written, is_valid, "{links}");
        assert_eq!(peer.objects.2.lights.contains_key(&5), is_valid, "{links}");
    }
}

#[test]
fn a_corelnk_is_read_with_the_alternate_path_and_has_a_limit() {
    let mut config = Config::default();
    config.alternate_path = Some("/lwm2m".parse().unwrap());
    config.max_values = 3;
    let mut peer = Peer::with(objects(), Register::new("dev", 300), config);
    for (links, expected) in [
        ("</lwm2m/3/0>,</3/0>", "2.04"),
        ("</lwm2m/9/9>", "4.00"),
        ("</9/9>", "4.00"),
        ("</a>,</3/0>,</3/0>", "2.04"),
        ("</a>,</3/0>,</3/0>,</a>", "4.13"),
    ] {
        let write = format!(r#"[{{"n":"/lwm2m/3311/0/9/1","vs":"{links}"}}]"#);
        let answer = peer.put("/lwm2m/3311/0/9", JSON, &write);
        assert_eq!(answer, expected, "{links}");
    }
}

#[test]
fn what_links_a_resource_has_already_does_not_stop_a_write_of_another() {
    let mut peer = Peer::new(objects());
    let light = peer.objects.2.lights.get_mut(&0).unwrap();
    // What they were to has gone since, or the application has something else there.
    light.links = BTreeMap::from([(0, "</9/9>".into()), (1, "none".into())]);
    let write = r#"[{"n":"/3311/0/9/2","vs":"</3/0>"}]"#;
    assert_eq!(peer.post("/3311/0", JSON, write), "2.04");
    assert_eq!(peer.objects.2.lights[&0].links.len(), 3);
    let composite = r#"[{"n":"/3311/0/9/3","vs":"</3/0>"}]"#;
    let answer = peer.send(RequestType::IPatch, "/", JSON, composite.as_bytes());
    assert_eq!(answer.header.get_code(), "2.04");
    assert_eq!(peer.objects.2.lights[&0].links.len(), 4);
}

#[test]
fn a_resource_is_executed_with_its_arguments() {
    let mut peer = Peer::new(objects());
    assert_eq!(peer.execute("/3311/0/4", ""), "2.04");
    assert_eq!(peer.execute("/3311/0/4", "5,1='a b'"), "2.04");
    assert_eq!(peer.post("/3311/2/4", TEXT, "2"), "2.04");
    assert_eq!(peer.objects.2.calls, ["/0/4?", "/0/4?1='a b',5", "/2/4?2"]);
    let executed = ["/3311/0/4", "/3311/0/4", "/3311/2/4"];
    let executed = executed.map(|executed| Event::Executed(path(executed)));
    assert_eq!(peer.events(), executed);

    assert_eq!(peer.execute("/3311/0/4", "reboot"), "4.00");
    assert_eq!(peer.post("/3311/0/4", OPAQUE, "1"), "4.00");
    assert_eq!(peer.execute("/3311/0/4/0", ""), "4.05");
    assert_eq!(peer.execute("/3311/0/5", ""), "4.05");
    assert_eq!(peer.execute("/3311/1/4", ""), "4.04");
    assert_eq!(peer.execute("/3/0/5", ""), "4.04");
    assert_eq!(peer.objects.2.calls.len(), 3);
}

#[test]
fn the_arguments_of_an_execute_may_be_in_senml() {
    let mut peer = Peer::new(objects());
    let json = r#"[{"bn":"/3311/0/4/","n":"0","vs":"a b"},{"n":"5"},{"n":"2","v":10.3}]"#;
    assert_eq!(peer.post("/3311/0/4", JSON, json), "2.04");
    // The same as [{-2: "/3311/0/4/7", 3: "x"}].
    let cbor = b"\x81\xa2\x21\x6b/3311/0/4/7\x03\x61x";
    assert_eq!(peer.post("/3311/0/4", SENML_CBOR, cbor), "2.04");
    assert_eq!(peer.post("/3311/0/4", JSON, ""), "2.04");
    let calls = ["/0/4?0='a b',2='10.3',5", "/0/4?7='x'", "/0/4?"];
    assert_eq!(peer.objects.2.calls, calls);

    for json in [
        "5",
        // Of another resource, or of no argument.
        r#"[{"n":"/3311/2/4/0","vs":"a"}]"#,
        r#"[{"n":"/3311/0/4","vs":"a"}]"#,
        r#"[{"n":"/3311/0/4/10","vs":"a"}]"#,
        r#"[{"n":"/3311/0/4/0"},{"n":"/3311/0/4/0"}]"#,
        r#"[{"n":"/3311/0/4/0","vs":"it's"}]"#,
    ] {
        assert_eq!(peer.post("/3311/0/4", JSON, json), "4.00", "{json}");
    }
    assert_eq!(peer.objects.2.calls.len(), 3);

    // LwM2M 1.0 has them in plain text only.
    let mut peer = peer_of_1_0(false);
    assert_eq!(peer.post("/3311/0/4", JSON, json), "4.00");
    assert_eq!(peer.post("/3311/0/4", TEXT, "5"), "2.04");
}

#[test]
fn an_execute_of_anything_but_a_resource_is_not_allowed() {
    let mut peer = Peer::new(objects());
    for (uri, expected) in [
        ("/", "4.05"),
        ("/3311", "4.05"),
        ("/9", "4.05"),
        ("/3311/0", "4.05"),
        ("/3311/1", "4.04"),
        ("/9/0", "4.04"),
        ("/3311/0/99", "4.04"),
        // One that can be written, so that it is not refused for that.
        ("/3311/0/3/0", "4.05"),
    ] {
        assert_eq!(peer.execute(uri, ""), expected, "{uri}");
    }
    for uri in ["/3311", "/3311/0"] {
        assert_eq!(peer.post(uri, TEXT, "1"), "4.05", "{uri}");
    }
    // What would be a Create, if it said its format.
    let new = r#"[{"n":"/3311/7/1","vb":true}]"#;
    assert_eq!(peer.execute("/3311", new), "4.05");
    assert_eq!(peer.objects.2.lights.len(), 2);
    assert!(peer.objects.2.calls.is_empty());
    assert_eq!(peer.events(), []);
}

#[test]
fn nothing_is_allowed_at_a_path_that_breaks_the_rules() {
    let mut peer = Peer::new(objects());
    for uri in [
        "/3311/x",
        "/x",
        "/3311/-1",
        "/3311/00",
        "/3311/65535",
        "/3311/70000",
        "/3311/0/3/0/0",
        "/0/x",
    ] {
        assert_eq!(code(&peer.get(uri)), "4.05", "{uri}");
        assert_eq!(peer.put(uri, TEXT, "1"), "4.05", "{uri}");
        assert_eq!(peer.post(uri, TEXT, "1"), "4.05", "{uri}");
        assert_eq!(peer.execute(uri, ""), "4.05", "{uri}");
        assert_eq!(peer.delete(uri), "4.05", "{uri}");
        assert_eq!(peer.write_attributes(&format!("{uri}?pmin=1")), "4.05");
    }
    assert_eq!(peer.events(), []);
}

#[test]
fn an_instance_is_created_and_the_server_told_of_it() {
    let mut peer = Peer::new(objects());
    // The client chooses the ID.
    let new = tlv(
        "/3311/0",
        &[
            node("/3311/0/1", true),
            // Read-only, and not known: neither is an error.
            node("/3311/0/8", 1.0),
            node("/3311/0/99", 1.0),
        ],
    );
    let created = peer.send(RequestType::Post, "/3311", TLV, &new);
    assert_eq!(code(&created), "2.01");
    assert_eq!(options(&created, CoapOption::LocationPath), ["3311", "1"]);
    assert_eq!(
        peer.objects.2.lights[&1],
        Lamp {
            on: true,
            ..Lamp::default()
        }
    );
    assert_eq!(peer.events(), [Event::Created(path("/3311/1"))]);
    let update = peer.sent().expect("an Update");
    assert!(
        text(&update).ends_with(",</3311>;ver=2.1,</3311/0>,</3311/1>,</3311/2>"),
        "{}",
        text(&update)
    );
    peer.accept(&update, ResponseType::Changed);

    // The server does.
    let json = r#"[{"n":"/3311/7/1","vb":true},{"n":"/3311/7/2","v":5}]"#;
    let created = peer.send(RequestType::Post, "/3311", JSON, json.as_bytes());
    assert_eq!(code(&created), "2.01");
    assert_eq!(options(&created, CoapOption::LocationPath), ["3311", "7"]);
    assert_eq!(peer.objects.2.lights[&7].dimmer, Some(5));
    assert!(text(&peer.sent().unwrap()).ends_with("</3311/7>"));
    // No more fit.
    assert_eq!(peer.post("/3311", TLV, &new), "5.03");
}

/// LwM2M Core 1.1.1, section 8.2.3.
#[test]
fn a_create_ignores_what_it_has_for_read_only_resources_whatever_it_is() {
    for (payload, expected) in [
        // Of another type, there twice, with an instance, and for later.
        (r#"{"n":"8","vs":"much"}"#, "2.01"),
        (r#"{"n":"8","v":1},{"n":"8","v":2}"#, "2.01"),
        (r#"{"n":"8/0","v":1}"#, "2.01"),
        (r#"{"n":"8","v":1,"t":5}"#, "2.01"),
        // One that can be written is checked as before, and SenML has to be right.
        (r#"{"n":"2","vs":"much"}"#, "4.00"),
        (r#"{"n":"2","v":1,"t":5}"#, "4.00"),
        (r#"{"n":"8"}"#, "4.00"),
    ] {
        let mut peer = Peer::new(objects());
        let json = format!(r#"[{{"bn":"/3311/7/","n":"1","vb":true}},{payload}]"#);
        assert_eq!(peer.post("/3311", JSON, &json), expected, "{payload}");
        let created = peer.objects.2.lights.get(&7);
        let lamp = Lamp {
            on: true,
            ..Lamp::default()
        };
        assert_eq!(created, (expected == "2.01").then_some(&lamp), "{payload}");
    }
}

#[test]
fn a_create_that_is_wrong_creates_nothing() {
    let mut peer = Peer::new(objects());
    let two = |second: &str| {
        format!(r#"[{{"n":"/3311/7/1","vb":true}},{{"n":"/3311/8/1","vb":true}},{second}]"#)
    };
    for (uri, format, payload, expected) in [
        // Without the mandatory resource, of an instance that is there, and in no format for it.
        ("/3311", JSON, r#"[{"n":"/3311/7/2","v":5}]"#.into(), "4.00"),
        ("/3311", JSON, "[]".into(), "4.00"),
        (
            "/3311",
            JSON,
            r#"[{"n":"/3311/0/1","vb":true}]"#.into(),
            "4.00",
        ),
        ("/3311", TLV, "1".into(), "4.00"),
        ("/3311", JSON_1_0, "{}".into(), "4.15"),
        ("/3311", JSON, two(r#"{"n":"/3311/8/2","v":101}"#), "4.00"),
        ("/3", JSON, r#"[{"n":"/3/0/14","vs":""}]"#.into(), "4.00"),
        ("/1", JSON, "[]".into(), "4.00"),
        // An object that has its only instance (LwM2M Transport 1.1.1, table 6.7.-3).
        ("/3", JSON, "[]".into(), "4.05"),
        ("/3", JSON, r#"[{"n":"/3/1/14","vs":""}]"#.into(), "4.05"),
        ("/9", JSON, "[]".into(), "4.04"),
        ("/", JSON, "[]".into(), "4.05"),
    ] {
        assert_eq!(
            peer.post(uri, format, &payload),
            expected,
            "{uri} {payload}"
        );
    }
    assert_eq!(peer.objects.2.lights.len(), 2);
    assert_eq!(peer.events(), []);
    assert!(peer.sent().is_none());

    let two = two(r#"{"n":"/3311/8/2","v":1}"#);
    let answer = peer.send(RequestType::Post, "/3311", JSON, two.as_bytes());
    assert_eq!(code(&answer), "2.01");
    // One location cannot be that of both.
    assert!(answer.get_option(CoapOption::LocationPath).is_none());
    let created = ["/3311/7", "/3311/8"].map(|created| Event::Created(path(created)));
    assert_eq!(peer.events(), created);
}

#[test]
fn an_instance_is_deleted_and_the_server_told_of_it() {
    let mut peer = Peer::new(objects());
    assert_eq!(peer.write_attributes("/3311/2?pmin=5"), "2.04");
    assert_eq!(peer.delete("/3311/2"), "2.02");
    assert_eq!(peer.events(), [Event::Deleted(path("/3311/2"))]);
    assert!(text(&peer.sent().unwrap()).ends_with("</3311>;ver=2.1,</3311/0>"));
    for (uri, expected) in [
        ("/3311/2", "4.04"),
        // The Device object is not affected (LwM2M Core 1.1, section 6.3.7).
        ("/3/0", "4.05"),
        ("/1/0", "4.05"),
        ("/3311", "4.05"),
        ("/3311/0/1", "4.05"),
        ("/", "4.05"),
        ("/9/0", "4.04"),
    ] {
        assert_eq!(peer.delete(uri), expected, "{uri}");
    }
    assert_eq!(peer.objects.2.lights.len(), 1);

    // One with the same ID is another.
    let json = r#"[{"n":"/3311/2/1","vb":true}]"#;
    assert_eq!(peer.post("/3311", JSON, json), "2.01");
    assert!(peer.discover("/3311/2").starts_with("</3311/2>,"));
}

#[test]
fn a_discover_lists_what_there_is() {
    let mut peer = Peer::new(objects());
    assert_eq!(
        peer.discover("/3311/0"),
        "</3311/0>,</3311/0/1>,</3311/0/2>,</3311/0/3>;dim=2,</3311/0/4>,</3311/0/5>,</3311/0/6>,</3311/0/8>"
    );
    assert_eq!(
        peer.discover("/3311/0/3"),
        "</3311/0/3>;dim=2,</3311/0/3/0>,</3311/0/3/4>"
    );
    assert!(
        peer.discover("/3311")
            .starts_with("</3311>;ver=2.1,</3311/0>,")
    );
    assert!(
        peer.discover("/3311")
            .contains(",</3311/2>,</3311/2/1>,</3311/2/4>,")
    );
    assert_eq!(
        peer.discover("/3"),
        "</3>;ver=1.1,</3/0>,</3/0/0>,</3/0/4>,</3/0/11>;dim=1,</3/0/12>,</3/0/16>"
    );
    for (uri, expected) in [
        ("/3311/0/3/0", "4.05"),
        ("/", "4.05"),
        ("/3311/2/2", "4.04"),
        ("/3311/0/99", "4.04"),
        ("/3311/1", "4.04"),
        ("/9", "4.04"),
    ] {
        assert_eq!(code(&peer.get_as(uri, LINK)), expected, "{uri}");
    }
}

#[test]
fn attributes_are_kept_where_they_are_written_and_discovered() {
    let mut peer = Peer::new(objects());
    for uri in [
        "/3311?pmin=10",
        "/3311/0?pmax=60&pmin=5",
        "/3311/0/2?gt=50&lt=42.2",
        "/3311/0/2?lt&st=1",
        "/3311/0/3/4?epmin=1",
    ] {
        assert_eq!(peer.write_attributes(uri), "2.04", "{uri}");
    }
    // A resource has those from above too. Its instances, and all in a longer list, do not.
    assert_eq!(
        peer.discover("/3311/0/2"),
        "</3311/0/2>;pmin=5;pmax=60;gt=50;st=1"
    );
    assert_eq!(
        peer.discover("/3311/0/3"),
        "</3311/0/3>;dim=2;pmin=5;pmax=60,</3311/0/3/0>,</3311/0/3/4>;epmin=1"
    );
    assert_eq!(peer.discover("/3311/2/1"), "</3311/2/1>;pmin=10");
    let object = peer.discover("/3311");
    assert!(object.starts_with("</3311>;ver=2.1;pmin=10,</3311/0>;pmin=5;pmax=60,</3311/0/1>,"));
    assert!(object.contains(",</3311/0/2>;gt=50;st=1,"));

    for (uri, expected) in [
        ("/?pmin=1", "4.05"),
        ("/9?pmin=1", "4.04"),
        ("/3311/1?pmin=1", "4.04"),
        ("/3311/2/2?pmin=1", "4.04"),
        ("/3311/0/3/1?pmin=1", "4.04"),
        ("/3311/0/1/0?pmin=1", "4.05"),
        ("/3311/0/4?pmin=1", "4.05"),
        ("/3311/0/6?pmin=1", "4.05"),
        ("/3311/0?gt=1", "4.00"),
        // Not a number.
        ("/3311/0/1?gt=1", "4.00"),
        ("/3311/0/2?lt=5&gt=5", "4.00"),
        ("/3311/0/2?st=0", "4.00"),
        ("/3311/0/2?pmin=x", "4.00"),
        ("/3311/0/2?what=1", "4.00"),
    ] {
        assert_eq!(peer.write_attributes(uri), expected, "{uri}");
    }
    let mut both = request(RequestType::Put, "/3311/0/2?pmin=1");
    both.add_option(CoapOption::ContentFormat, Vec::new());
    both.payload = b"1".to_vec();
    assert_eq!(code(&peer.ask(both)), "4.00");
}

/// The table of LwM2M Core 1.1, section 5.1.2, has `dim` end at 255.
/// The answer goes in blocks, and this looks at the first.
#[test]
fn a_discover_says_of_a_resource_with_more_than_255_instances_how_many_it_has() {
    let mut peer = Peer::new(objects());
    for count in [255, 256] {
        let light = peer.objects.2.lights.get_mut(&0).unwrap();
        light.colors = (0..count).map(|id| (id, String::new())).collect();
        let links = peer.discover("/3311/0/3");
        assert!(links.starts_with(&format!("</3311/0/3>;dim={count},")));
    }
}

#[test]
fn attributes_are_kept_at_so_many_paths() {
    let mut config = Config::default();
    config.max_attribute_paths = 1;
    let mut peer = Peer::with(objects(), Register::new("dev", 300), config);
    assert_eq!(peer.write_attributes("/3311?pmin=1"), "2.04");
    assert_eq!(peer.write_attributes("/3?pmin=1"), "5.00");
    assert_eq!(peer.write_attributes("/3311?pmin=2"), "2.04");
    assert_eq!(peer.write_attributes("/3311?pmin"), "2.04");
    assert_eq!(peer.write_attributes("/3?pmin=1"), "2.04");
}

fn with_payload(method: RequestType, uri: &str, format: u16, payload: &[u8]) -> Packet {
    let mut request = request(method, uri);
    request.add_option(CoapOption::ContentFormat, number(format));
    request.payload = payload.to_vec();
    request
}

#[test]
fn a_request_with_too_many_values_is_refused() {
    let mut config = Config::default();
    config.max_values = 32;
    let mut peer = Peer::with(objects(), Register::new("dev", 300), config);
    let put = RequestType::Put;
    let post = RequestType::Post;
    // Resource 99 is not known, and its values are left out. Each still takes memory first.
    let unknown = [0xc0, 99];
    let fits = with_payload(put, "/3311/0", 11542, &unknown.repeat(32));
    assert_ne!(code(&peer.ask(fits)), "4.13");
    for (method, uri, payload) in [
        (put, "/3311/0", unknown.repeat(33)),
        // As many as there are in one datagram.
        (put, "/3311/0", [0x80, 9].repeat(550)),
        (post, "/3311/0", unknown.repeat(33)),
        (post, "/3311", [0x00, 7].repeat(33)),
    ] {
        let request = with_payload(method, uri, 11542, &payload);
        assert_eq!(code(&peer.ask(request)), "4.13", "{method:?} {uri}");
    }
}

/// So that a new DTLS session loses nothing (RFC 9325, section 4.4).
#[test]
fn a_client_is_quiet_when_it_is_registered_and_nothing_is_under_way() {
    let mut peer = Peer::new(objects());
    assert!(peer.client.is_quiet());
    peer.objects.2.busy = true;
    let read = peer.begin(request(RequestType::Get, "/3311/0/2"));
    assert!(!peer.client.is_quiet(), "an object has to answer");
    let ticket = peer.objects.2.reads.remove(0);
    peer.answer(ticket, Ok(55.into()));
    assert!(!peer.client.is_quiet(), "the answer has to be sent");
    peer.later(&read);
    assert!(peer.client.is_quiet());
    for is_register in [false, true] {
        match is_register {
            true => peer.client.register(NOW),
            false => peer.client.update(NOW),
        }
        let sent = peer.sent().unwrap();
        assert!(!peer.client.is_quiet());
        let code = match is_register {
            true => ResponseType::Created,
            false => ResponseType::Changed,
        };
        peer.accept(&sent, code);
        assert!(peer.client.is_quiet());
    }
    peer.client.deregister(NOW);
    let deregister = peer.sent().unwrap();
    peer.accept(&deregister, ResponseType::Deleted);
    assert!(!peer.client.is_quiet(), "it is not registered");
}

#[test]
fn an_answer_that_comes_later_does_not_hold_up_others() {
    let mut peer = Peer::new(objects());
    peer.objects.2.busy = true;
    let read = peer.begin(request(RequestType::Get, "/3311/0/2"));
    let execute = peer.begin(request(RequestType::Post, "/3311/0/4"));
    assert_eq!(text(&peer.get("/3/0/0")), "Example");
    assert_eq!(peer.events(), []);

    // In another order than they came.
    let ticket = peer.objects.2.tickets.remove(0);
    peer.answer(ticket, Ok(()));
    assert_eq!(code(&peer.later(&execute)), "2.04");
    assert_eq!(peer.events(), [Event::Executed(path("/3311/0/4"))]);
    let ticket = peer.objects.2.reads.remove(0);
    peer.answer(ticket, Ok(55.into()));
    assert_eq!(text(&peer.later(&read)), "55");
    assert_eq!(peer.objects.2.calls, ["/0/4?"]);
    assert_eq!(
        peer.client.poll_timeout(),
        Some(NOW + Duration::from_secs(207))
    );
}

#[test]
fn each_operation_can_be_answered_later_and_is_asked_once() {
    let mut peer = Peer::new(objects());
    peer.objects.2.busy = true;
    let some = tlv("/3311/0", &[node("/3311/0/1", false)]);
    assert_eq!(peer.write_attributes("/3311/2?pmin=5"), "2.04");
    for (asked, event, expected) in [
        (
            with_payload(RequestType::Put, "/3311/0/2", TEXT, b"70"),
            Event::Written(path("/3311/0/2")),
            "2.04",
        ),
        (
            with_payload(RequestType::Put, "/3311/0", TLV, &some),
            Event::Written(path("/3311/0")),
            "2.04",
        ),
        (
            request(RequestType::Delete, "/3311/2"),
            Event::Deleted(path("/3311/2")),
            "2.02",
        ),
    ] {
        for error in [Some(Error::Unavailable), None] {
            if error.is_some() && expected == "2.02" {
                continue;
            }
            let token = peer.begin(asked.clone());
            assert_eq!(peer.events(), []);
            if expected == "2.02" {
                // The instance is gone already, which the server is told first.
                let update = peer.sent().unwrap();
                peer.accept(&update, ResponseType::Changed);
                assert_eq!(peer.events(), [Event::Updated]);
            }
            let ticket = peer.objects.2.tickets.remove(0);
            assert!(peer.objects.2.tickets.is_empty());
            peer.answer(ticket, error.clone().map_or(Ok(()), Err));
            let response = peer.later(&token);
            if error.is_some() {
                assert_eq!(code(&response), "5.03");
                assert_eq!(peer.events(), []);
            } else {
                assert_eq!(code(&response), expected);
                assert_eq!(peer.events(), std::slice::from_ref(&event));
            }
        }
    }
    // Its attributes went with it.
    peer.objects.2.busy = false;
    peer.objects.2.lights.insert(2, Lamp::default());
    assert!(peer.discover("/3311/2").starts_with("</3311/2>,"));
}

#[test]
fn a_read_of_much_waits_for_each_resource_once() {
    let mut peer = Peer::new(objects());
    peer.objects.2.busy = true;
    let mut get = request(RequestType::Get, "/3311/0");
    get.add_option(CoapOption::Accept, number(TLV));
    let token = peer.begin(get);
    let colors = [(7, "red")].into_iter().collect();
    for answer in [
        Ok(true.into()),
        // Not there after all.
        Err(Error::NotFound),
        Ok(colors),
        Ok(vec![1].into()),
        // A whole number for a Float.
    ] {
        let ticket = peer.objects.2.reads.remove(0);
        assert!(peer.objects.2.reads.is_empty());
        peer.answer(ticket, answer);
        assert!(peer.sent().is_none());
    }
    let ticket = peer.objects.2.reads.remove(0);
    peer.answer(ticket, Ok(2.into()));
    let response = peer.later(&token);
    assert_eq!(
        values("/3311/0", &response),
        [
            node("/3311/0/1", true),
            node("/3311/0/3/7", "red"),
            node("/3311/0/5", vec![1]),
            node("/3311/0/8", 2.0),
        ]
    );
    assert!(peer.objects.2.reads.is_empty());

    // A Discover needs the instances of a resource.
    let mut discover = request(RequestType::Get, "/3311/0/3");
    discover.add_option(CoapOption::Accept, number(LINK));
    let token = peer.begin(discover);
    let ticket = peer.objects.2.reads.remove(0);
    peer.answer(ticket, Ok([(4, "red")].into_iter().collect()));
    let response = peer.later(&token);
    assert_eq!(text(&response), "</3311/0/3>;dim=1,</3311/0/3/4>");

    // Of the wrong type.
    let token = peer.begin(request(RequestType::Get, "/3311/0/2"));
    let ticket = peer.objects.2.reads.remove(0);
    peer.answer(ticket, Ok("much".into()));
    assert_eq!(code(&peer.later(&token)), "5.00");
}

#[test]
fn a_write_that_adds_to_a_resource_is_merged_once() {
    let mut peer = Peer::new(objects());
    peer.objects.2.busy = true;
    let json = r#"[{"n":"/3311/0/3/9","vs":"green"}]"#;
    let write = with_payload(RequestType::Post, "/3311/0/3", JSON, json.as_bytes());
    let token = peer.begin(write);
    // First what it holds is read.
    let ticket = peer.objects.2.reads.remove(0);
    peer.answer(ticket, Ok([(1, "blue")].into_iter().collect()));
    assert!(peer.sent().is_none());
    let expected = BTreeMap::from([(1, "blue".into()), (9, "green".into())]);
    assert_eq!(peer.objects.2.lights[&0].colors, expected);
    let ticket = peer.objects.2.tickets.remove(0);
    peer.answer(ticket, Ok(()));
    assert_eq!(code(&peer.later(&token)), "2.04");
    assert_eq!(peer.objects.2.lights[&0].colors, expected);
}

#[test]
fn creates_that_wait_have_ids_of_their_own() {
    let mut peer = Peer::new(objects());
    peer.objects.2.busy = true;
    peer.objects.2.limit = 9;
    let new = tlv("/3311/0", &[node("/3311/0/1", true)]);
    let create = with_payload(RequestType::Post, "/3311", TLV, &new);
    let first = peer.begin(create.clone());
    let second = peer.begin(create);
    // The first has that ID.
    let json = r#"[{"n":"/3311/1/1","vb":true}]"#;
    assert_eq!(peer.post("/3311", JSON, json), "4.00");
    assert_eq!(peer.objects.2.calls, ["create [1]", "create [3]"]);

    for (index, id, token) in [(1, 3, second), (0, 1, first)] {
        peer.objects.2.lights.insert(id, Lamp::default());
        let ticket = peer.objects.2.tickets.remove(index);
        peer.answer(ticket, Ok(()));
        let id = id.to_string();
        let created = peer.later(&token);
        assert_eq!(options(&created, CoapOption::LocationPath), ["3311", &id]);
        assert_eq!(
            peer.events(),
            [Event::Created(path(&format!("/3311/{id}")))]
        );
        let update = peer.sent().unwrap();
        assert!(text(&update).contains(&format!("</3311/{id}>")));
        peer.accept(&update, ResponseType::Changed);
        peer.events();
    }
}

/// An object that makes instances, and cannot delete them.
#[derive(Default)]
struct Notes {
    notes: BTreeMap<u16, Values>,
    making: Option<(Ticket, BTreeMap<u16, Values>)>,
    slow: bool,
}

impl Object for Notes {
    fn definition(&self) -> Definition<'_> {
        const NOTES: Definition<'static> =
            Definition::new(9, &[Resource::read_write(0, ValueType::String).mandatory()])
                .multiple();
        NOTES
    }

    fn instances(&self) -> Vec<u16> {
        self.notes.keys().copied().collect()
    }

    fn read(
        &mut self,
        instance: u16,
        resource: u16,
        _request: &mut Request<Contents>,
    ) -> Result<Contents, Error> {
        Ok(self.notes[&instance][&resource].clone())
    }

    fn create(
        &mut self,
        mut instances: BTreeMap<u16, Values>,
        request: &mut Request,
    ) -> Result<(), Error> {
        if self.notes.len() + instances.len() > 3 {
            return Err(Error::Unavailable);
        }
        if self.slow {
            self.making = Some((request.later()?, instances));
            return Err(Error::Later);
        }
        self.notes.append(&mut instances);
        Ok(())
    }

    fn delete(&mut self, _instance: u16, _request: &mut Request) -> Result<(), Error> {
        Err(Error::NotAllowed)
    }
}

#[test]
fn many_instances_are_created_at_once_or_not_at_all() {
    let new = |ids: &[u16]| {
        let note = |id| format!(r#"{{"n":"/9/{id}/0","vs":"note"}}"#);
        let notes: Vec<_> = ids.iter().map(note).collect();
        format!("[{}]", notes.join(","))
    };
    for slow in [false, true] {
        let mut peer = Peer::new((Server::new(1, 300), Notes::default(), Device::default()));
        peer.objects.1.slow = slow;
        assert_eq!(peer.post("/9", JSON, new(&[1, 2, 3, 4])), "5.03");
        assert!(peer.objects.1.notes.is_empty());
        assert!(peer.sent().is_none());

        let created = if slow {
            let payload = new(&[1, 2]);
            let create = with_payload(RequestType::Post, "/9", JSON, payload.as_bytes());
            let token = peer.begin(create);
            let (ticket, mut instances) = peer.objects.1.making.take().unwrap();
            assert!(peer.objects.1.notes.is_empty());
            peer.objects.1.notes.append(&mut instances);
            peer.answer(ticket, Ok(()));
            code(&peer.later(&token))
        } else {
            peer.post("/9", JSON, new(&[1, 2]))
        };
        assert_eq!(created, "2.01");
        assert_eq!(peer.objects.1.instances(), [1, 2]);
        let events = ["/9/1", "/9/2"].map(|created| Event::Created(path(created)));
        assert_eq!(peer.events(), events);
        assert_eq!(peer.post("/9", JSON, new(&[4, 5])), "5.03");
        assert_eq!(peer.objects.1.instances(), [1, 2]);
    }
}

#[test]
fn a_ticket_that_was_given_up_answers_no_other_request() {
    type GiveUp = fn(&mut Peer<AllObjects>);
    fn register(peer: &mut Peer<AllObjects>) {
        let mut now = NOW;
        let register = loop {
            let is_register = |sent: &Packet| {
                sent.header.code == MessageClass::Request(RequestType::Post)
                    && options(sent, CoapOption::UriPath) == ["rd"]
            };
            let sent: Vec<_> = std::iter::from_fn(|| peer.sent_at(now)).collect();
            if let Some(register) = sent.into_iter().find(is_register) {
                break register;
            }
            now = peer.client.poll_timeout().unwrap();
            peer.client.handle_timeout(&mut peer.objects, now);
        };
        peer.accept(&register, ResponseType::Created);
        assert!(peer.client.is_registered());
        while peer.sent().is_some() {}
    }
    let ways: [(&str, GiveUp); 6] = [
        ("time", |peer| {
            let at = NOW + Duration::from_secs(93);
            assert_eq!(peer.client.poll_timeout(), Some(at));
            peer.client.handle_timeout(&mut peer.objects, at);
            let response = peer.sent_at(at).unwrap();
            assert_eq!(code(&response), "5.03");
            peer.client.reconnected(NOW);
            register(peer);
        }),
        ("reconnected", |peer| {
            peer.client.reconnected(NOW);
            register(peer);
        }),
        ("disconnected", |peer| {
            peer.client.disconnected(NOW);
            register(peer);
        }),
        ("register", |peer| {
            peer.client.register(NOW);
            register(peer);
        }),
        ("deregister", |peer| {
            peer.client.deregister(NOW);
            let deregister = peer.sent().unwrap();
            peer.accept(&deregister, ResponseType::Deleted);
            assert!(!peer.client.is_registered());
            peer.client.register(NOW);
            register(peer);
        }),
        ("disable", |peer| {
            assert_eq!(peer.execute("/1/0/4", ""), "2.04");
            let deregister = peer.sent().unwrap();
            peer.accept(&deregister, ResponseType::Deleted);
            register(peer);
        }),
    ];
    for (way, give_up) in ways {
        let mut peer = Peer::new(objects());
        peer.objects.2.busy = true;
        peer.begin(request(RequestType::Post, "/3311/0/4?"));
        peer.begin(request(RequestType::Get, "/3311/0/2"));
        give_up(&mut peer);
        peer.events();

        // The same again. The old work ends first.
        let execute = peer.begin(request(RequestType::Post, "/3311/0/4"));
        let read = peer.begin(request(RequestType::Get, "/3311/0/2"));
        assert_eq!(peer.objects.2.calls.len(), 2, "{way}");
        let ticket = peer.objects.2.tickets.remove(0);
        peer.answer(ticket, Ok(()));
        let ticket = peer.objects.2.reads.remove(0);
        peer.answer(ticket, Ok(1.into()));
        assert!(peer.sent().is_none(), "{way}");
        assert_eq!(peer.events(), [], "{way}");

        let ticket = peer.objects.2.tickets.remove(0);
        peer.answer(ticket, Err(Error::Internal));
        assert_eq!(code(&peer.later(&execute)), "5.00", "{way}");
        let ticket = peer.objects.2.reads.remove(0);
        peer.answer(ticket, Ok(2.into()));
        assert_eq!(text(&peer.later(&read)), "2", "{way}");
    }
}

#[test]
fn a_ticket_is_for_one_client() {
    let mut one = Peer::new(objects());
    let mut other = Peer::new(objects());
    for peer in [&mut one, &mut other] {
        peer.objects.2.busy = true;
        peer.begin(request(RequestType::Get, "/3311/0/2"));
    }
    let ticket = one.objects.2.reads.remove(0);
    other.answer(ticket, Ok(1.into()));
    assert!(other.sent().is_none());
}

#[test]
fn an_object_does_not_begin_what_the_client_cannot_wait_for() {
    let mut config = Config::default();
    config.max_waiting_requests = 1;
    let mut peer = Peer::with(objects(), Register::new("dev", 300), config);
    peer.objects.2.busy = true;
    peer.begin(request(RequestType::Get, "/3311/0/2"));
    assert_eq!(peer.execute("/3311/0/4", ""), "5.03");
    assert!(peer.objects.2.calls.is_empty());
    assert_eq!(text(&peer.get("/3/0/0")), "Example");
}

/// An object that does what this says to a Read and a Write, and may have resource 1.
struct Odd {
    read: fn(&mut Request<Contents>) -> Result<Contents, Error>,
    write: fn(&mut Odd, Values) -> Result<(), Error>,
    has: bool,
}

impl Object for Odd {
    fn definition(&self) -> Definition<'_> {
        const ODD: Definition<'static> = Definition::new(
            9,
            &[
                Resource::read_write(0, ValueType::Integer).mandatory(),
                Resource::read_write(1, ValueType::Integer),
                Resource::read(2, ValueType::Unsigned),
                Resource::read(3, ValueType::Float),
                Resource::read(4, ValueType::Time),
                Resource::read(5, ValueType::Boolean),
            ],
        );
        ODD
    }

    fn has(&self, _instance: u16, resource: u16) -> bool {
        resource != 1 || self.has
    }

    fn read(
        &mut self,
        _instance: u16,
        _resource: u16,
        request: &mut Request<Contents>,
    ) -> Result<Contents, Error> {
        (self.read)(request)
    }

    fn write(
        &mut self,
        _instance: u16,
        values: Values,
        _request: &mut Request,
    ) -> Result<(), Error> {
        (self.write)(self, values)
    }

    fn delete(&mut self, _instance: u16, _request: &mut Request) -> Result<(), Error> {
        Err(Error::NotAllowed)
    }
}

fn odd() -> Peer<(Server, Odd, Device)> {
    let odd = Odd {
        read: |_| Ok(7.into()),
        write: |_, _| Ok(()),
        has: false,
    };
    Peer::new((Server::new(1, 300), odd, Device::default()))
}

#[test]
fn later_without_a_ticket_is_an_error() {
    let mut peer = odd();
    peer.objects.1.read = |_| Err(Error::Later);
    assert_eq!(code(&peer.get("/9/0/0")), "5.00");
    peer.objects.1.read = |request| {
        let _ticket = request.later()?;
        // There is one.
        assert_eq!(request.later(), Err(Error::Unavailable));
        assert_eq!(request.server(), 0);
        Ok(7.into())
    };
    assert_eq!(text(&peer.get("/9/0/0")), "7");
}

#[test]
fn a_whole_number_is_of_any_type_that_holds_it() {
    type Read = fn(&mut Request<Contents>) -> Result<Contents, Error>;
    let mut peer = odd();
    for (read, expected) in [
        ((|_| Ok(7u64.into())) as Read, ["7", "7", "7", "7", "5.00"]),
        (|_| Ok(7i64.into()), ["7", "7", "7", "7", "5.00"]),
        (|_| Ok(7u32.into()), ["7", "7", "7", "7", "5.00"]),
        (|_| Ok((-7i32).into()), ["-7", "5.00", "-7", "-7", "5.00"]),
        (
            |_| Ok(u64::MAX.into()),
            ["5.00", "18446744073709551615", "5.00", "5.00", "5.00"],
        ),
        (
            |_| Ok(0.5f32.into()),
            ["5.00", "5.00", "0.5", "5.00", "5.00"],
        ),
    ] {
        peer.objects.1.read = read;
        for (id, expected) in [0, 2, 3, 4, 5].into_iter().zip(expected) {
            let response = peer.get(&format!("/9/0/{id}"));
            let answer = match code(&response).as_str() {
                "2.05" => text(&response).to_owned(),
                code => code.into(),
            };
            assert_eq!(answer, expected, "/9/0/{id}");
        }
    }
}

#[test]
fn a_write_to_a_resource_that_is_not_there_has_to_make_it() {
    let mut peer = odd();
    assert_eq!(peer.put("/9/0/1", TEXT, "5"), "5.00");
    assert_eq!(peer.events(), []);
    assert_eq!(peer.put("/9/0/0", TEXT, "5"), "2.04");
    peer.objects.1.write = |odd, _| {
        odd.has = true;
        Ok(())
    };
    assert_eq!(peer.put("/9/0/1", TEXT, "5"), "2.04");
}

#[test]
fn a_replace_never_leaves_an_optional_resource_in_silence() {
    let mut peer = odd();
    let mandatory = r#"[{"n":"/9/0/0","v":1}]"#;
    assert_eq!(peer.put("/9/0", JSON, mandatory), "2.04");
    peer.objects.1.has = true;
    assert_eq!(peer.put("/9/0", JSON, mandatory), "4.05");
    assert_eq!(peer.post("/9/0", JSON, mandatory), "2.04");
    let both = r#"[{"n":"/9/0/0","v":1},{"n":"/9/0/1","v":1}]"#;
    assert_eq!(peer.put("/9/0", JSON, both), "2.04");

    // The Device object clears them.
    let mut peer = Peer::new(objects());
    assert_eq!(peer.put("/3/0/14", TEXT, "+01:00"), "2.04");
    let timezone = r#"[{"n":"/3/0/15","vs":"UTC"}]"#;
    assert_eq!(peer.put("/3/0", JSON, timezone), "2.04");
    assert_eq!(code(&peer.get("/3/0/14")), "4.04");
    assert_eq!(text(&peer.get("/3/0/15")), "UTC");
}

#[test]
fn a_post_without_a_format_is_an_execute() {
    let mut peer = Peer::new(objects());
    for uri in ["/1/0/1", "/3/0/0", "/3311/0/2"] {
        assert_eq!(peer.execute(uri, ""), "4.05", "{uri}");
        assert_eq!(peer.execute(uri, "5"), "4.05", "{uri}");
    }
}

/// A Write is a PUT or a POST, also of a resource and of one of its instances (LwM2M Transport 1.1.1,
/// table 6.4.4.-1).
#[test]
fn a_post_of_a_value_with_its_format_is_a_write() {
    let mut peer = Peer::new(objects());
    assert_eq!(peer.post("/1/0/1", TEXT, "240"), "2.04");
    assert_eq!(text(&peer.get("/1/0/1")), "240");
    assert_eq!(peer.post("/3311/0/3/4", TEXT, "green"), "2.04");
    assert_eq!(text(&peer.get("/3311/0/3/4")), "green");
    assert_eq!(text(&peer.get("/3311/0/3/0")), "red");
}

#[test]
fn an_object_knows_which_server_asks() {
    let read = |request: &mut Request<Contents>| match request.server() {
        5 => Ok(1.into()),
        _ => Err(Error::Unauthorized),
    };
    let odd = Odd {
        read,
        write: |_, _| Ok(()),
        has: false,
    };
    let mut objects = (Server::new(1, 300), odd, Device::default());
    let account = lwm2m_client::objects::ServerInstance::new(2, 1000);
    objects.0.accounts.insert(5, account);
    for (server, expected) in [(0, "4.01"), (5, "2.05")] {
        let mut config = Config::default();
        config.server_instance = server;
        let register = Register::new("dev", 300);
        let mut peer = Peer::with(&mut objects, register, config);
        assert_eq!(code(&peer.get("/9/0/0")), expected);
    }
}

/// LwM2M Core 1.1, section 6.3.2: a Discover has the attributes of the server that asks, and no
/// other.
#[test]
fn each_server_has_attributes_of_its_own() {
    let mut both = objects();
    let account = lwm2m_client::objects::ServerInstance::new(2, 300);
    both.0.accounts.insert(5, account);
    let mut first = Peer::new(both);
    assert_eq!(first.write_attributes("/3/0?pmin=10"), "2.04");
    let mut config = Config::default();
    config.server_instance = 5;
    let mut second = Peer::with(first.objects, Register::new("dev", 300), config);
    assert_eq!(second.write_attributes("/3/0?pmax=60"), "2.04");
    assert_eq!(second.discover("/3/0/0"), "</3/0/0>;pmax=60");
    let mut first = Peer {
        client: first.client,
        objects: second.objects,
        message_id: first.message_id,
    };
    assert_eq!(first.discover("/3/0/0"), "</3/0/0>;pmin=10");
}

#[test]
fn a_change_by_the_application_is_told_to_the_server() {
    let mut peer = Peer::new(objects());
    peer.client.objects_changed(&mut peer.objects, NOW);
    assert!(peer.sent().is_none());
    peer.objects.2.lights.remove(&2);
    peer.objects.0.accounts.get_mut(&0).unwrap().lifetime = 60;
    peer.client.objects_changed(&mut peer.objects, NOW);
    let update = peer.sent().unwrap();
    assert_eq!(options(&update, CoapOption::UriQuery), ["lt=60"]);
    assert!(text(&update).ends_with("</3311/0>"));
}

#[test]
fn a_register_has_the_lifetime_and_the_versions_of_the_objects() {
    let mut objects = (Server::new(1, 77), Device::default(), Light::default());
    let parameters = Register::new("dev", 300);
    let count = count as fn(&mut [u8]);
    let mut client = Client::new(parameters, &mut objects, Config::default(), count).unwrap();
    client.register(NOW);
    let register = Packet::from_bytes(&client.poll_transmit(NOW).unwrap()).unwrap();
    assert!(options(&register, CoapOption::UriQuery).contains(&"lt=77".into()));
    assert_eq!(
        text(&register),
        "</>;rt=\"oma.lwm2m\";ct=\"112 110 60 11542\",</1>;ver=1.1,</1/0>,</3>;ver=1.1,</3/0>,</3311>;ver=2.1"
    );
}

#[test]
fn the_server_changes_the_lifetime() {
    let mut peer = Peer::new(objects());
    assert_eq!(peer.put("/1/0/1", TEXT, "60"), "2.04");
    let update = peer.sent().unwrap();
    assert_eq!(options(&update, CoapOption::UriPath), ["rd"]);
    assert_eq!(options(&update, CoapOption::UriQuery), ["lt=60"]);
    assert!(update.payload.is_empty());
    peer.accept(&update, ResponseType::Changed);
    assert_eq!(
        peer.client.poll_timeout(),
        Some(NOW + Duration::from_secs(30))
    );

    assert_eq!(peer.put("/1/0/1", TEXT, "-1"), "4.00");
    assert_eq!(peer.put("/1/0/7", TEXT, "x"), "4.00");
    assert_eq!(peer.put("/1/0/7", TEXT, "U"), "2.04");
    assert_eq!(peer.put("/1/0/0", TEXT, "5"), "4.05");
    assert!(peer.sent().is_none());
}

#[test]
fn a_server_can_write_any_lifetime() {
    let mut peer = Peer::new(objects());
    for lifetime in ["1", "19", "20", "0", "4294967295"] {
        assert_eq!(peer.put("/1/0/1", TEXT, lifetime), "2.04");
        let update = peer.sent().unwrap();
        assert_eq!(
            options(&update, CoapOption::UriQuery),
            [format!("lt={lifetime}")]
        );
        peer.accept(&update, ResponseType::Changed);
    }
}

#[test]
fn a_very_short_lifetime_is_renewed_in_time() {
    let mut peer = Peer::new(objects());
    assert_eq!(peer.put("/1/0/1", TEXT, "1"), "2.04");
    assert!(sent_update(&mut peer, NOW).is_some());
    let mut now = NOW;
    for _ in 0..100 {
        let at = peer.client.poll_timeout().unwrap();
        assert_eq!(at, now + Duration::from_millis(500));
        now = at;
        peer.client.handle_timeout(&mut peer.objects, now);
        assert!(sent_update(&mut peer, now).is_some());
    }
    let events = peer.events();
    assert!(!(events.iter()).any(|event| matches!(event, Event::RegistrationLost(_))));
}

#[test]
fn a_server_cannot_write_a_very_short_lifetime() {
    let mut peer = Peer::with_shortest_lifetime(objects());
    for lifetime in ["1", "19"] {
        assert_eq!(peer.put("/1/0/1", TEXT, lifetime), "4.00");
        assert!(peer.sent().is_none());
    }
    // Nor among other values.
    let composite = br#"[{"n":"/1/0/1","v":1},{"n":"/1/0/5","v":7}]"#;
    let answer = peer.send(RequestType::IPatch, "/", JSON, composite);
    assert_eq!(code(&answer), "4.00");
    let account = peer.objects.0.accounts.get_mut(&0).unwrap();
    assert_eq!((account.lifetime, account.disable_timeout), (300, None));
    // What is there already can be written again.
    account.lifetime = 5;
    assert_eq!(peer.put("/1/0/1", TEXT, "5"), "2.04");
    for lifetime in ["20", "0"] {
        assert_eq!(peer.put("/1/0/1", TEXT, lifetime), "2.04");
    }
}

#[test]
fn with_a_very_short_lifetime_the_client_registers_each_10_seconds_and_no_request_hurries_it() {
    let mut peer = Peer::with_shortest_lifetime(objects());
    peer.objects.0.accounts.get_mut(&0).unwrap().lifetime = 1;
    peer.client.objects_changed(&mut peer.objects, NOW);
    let update = peer.sent().unwrap();
    assert_eq!(options(&update, CoapOption::UriQuery), ["lt=1"]);
    peer.accept(&update, ResponseType::Changed);
    let due = NOW + Duration::from_secs(10);
    assert_eq!(peer.client.poll_timeout(), Some(due));
    while peer.client.poll_event().is_some() {}

    let just_before = due - Duration::from_millis(1);
    peer.client.objects_changed(&mut peer.objects, just_before);
    peer.client.handle_timeout(&mut peer.objects, just_before);
    assert!(peer.client.poll_transmit(just_before).is_none());
    assert_eq!(peer.client.poll_event(), None);

    peer.client.handle_timeout(&mut peer.objects, due);
    let lost = Event::RegistrationLost(Failure::Expired);
    assert_eq!(peer.client.poll_event(), Some(lost));
    let register = Packet::from_bytes(&peer.client.poll_transmit(due).unwrap()).unwrap();
    assert!(options(&register, CoapOption::UriQuery).contains(&"lt=1".into()));
}

/// LwM2M Core 1.1, table E.2-2, which has no operation for these.
#[test]
fn no_server_gets_to_what_says_how_to_register() {
    let mut objects = objects();
    let account = objects.0.accounts.get_mut(&0).unwrap();
    account.registration_order = Some(1);
    account.registration_delay = Some(0);
    account.block_on_failure = Some(false);
    account.bootstrap_on_failure = Some(false);
    account.retry_count = Some(3);
    account.retry_timer = Some(60);
    account.sequence_delay = Some(100);
    account.sequence_count = Some(2);
    let before = account.clone();
    let mut peer = Peer::new(objects);
    for resource in 13..=20 {
        let uri = format!("/1/0/{resource}");
        assert_eq!(code(&peer.get(&uri)), "4.05", "{uri}");
        assert_eq!(peer.put(&uri, TEXT, "1"), "4.05", "{uri}");
        assert!(!text(&peer.get_as("/1/0", JSON)).contains(&format!("\"{resource}\"")));
    }
    let after = &peer.objects.0.accounts[&0];
    assert_eq!(after.registration_order, before.registration_order);
    assert_eq!(after.retry_count, before.retry_count);
}

#[test]
fn the_numbers_of_a_server_object_may_be_unsigned() {
    struct Unsigned {
        lifetime: u64,
    }
    impl Object for Unsigned {
        fn definition(&self) -> Definition<'_> {
            const SERVER: Definition<'static> = Definition::new(
                1,
                &[
                    Resource::read_write(1, ValueType::Integer).mandatory(),
                    Resource::execute(4),
                    Resource::read(5, ValueType::Integer),
                ],
            );
            SERVER
        }

        fn read(
            &mut self,
            _instance: u16,
            resource: u16,
            _request: &mut Request<Contents>,
        ) -> Result<Contents, Error> {
            Ok(if resource == 1 { self.lifetime } else { 60 }.into())
        }

        fn execute(
            &mut self,
            _instance: u16,
            _resource: u16,
            _arguments: &Arguments,
            _request: &mut Request,
        ) -> Result<(), Error> {
            Ok(())
        }

        fn delete(&mut self, _instance: u16, _request: &mut Request) -> Result<(), Error> {
            Err(Error::NotAllowed)
        }
    }

    let mut objects = (Unsigned { lifetime: 600 }, Device::default());
    let parameters = Register::new("dev", 300);
    let count = count as fn(&mut [u8]);
    let mut client = Client::new(parameters, &mut objects, Config::default(), count).unwrap();
    client.register(NOW);
    let register = Packet::from_bytes(&client.poll_transmit(NOW).unwrap()).unwrap();
    assert!(options(&register, CoapOption::UriQuery).contains(&"lt=600".into()));

    let mut peer = Peer::new(objects);
    peer.objects.0.lifetime = 900;
    peer.client.objects_changed(&mut peer.objects, NOW);
    let update = peer.sent().unwrap();
    assert_eq!(options(&update, CoapOption::UriQuery), ["lt=900"]);
    peer.accept(&update, ResponseType::Changed);
    peer.events();

    assert_eq!(peer.execute("/1/0/4", ""), "2.04");
    let deregister = peer.sent().unwrap();
    peer.accept(&deregister, ResponseType::Deleted);
    assert_disabled(&peer.events(), NOW + Duration::from_secs(60));
}

/// The events of a Disable, after which the client registers again at `until`.
fn assert_disabled(events: &[Event], until: Duration) {
    let [Event::Executed(executed), Event::Disabled { until: at, .. }] = events else {
        panic!("{events:?}");
    };
    assert_eq!((*executed, *at), (path("/1/0/4"), until));
}

#[test]
fn the_server_object_is_replaced_whole_or_not_at_all() {
    let mut peer = Peer::new(objects());
    assert_eq!(peer.put("/1/0/2", TEXT, "5"), "2.04");
    assert_eq!(text(&peer.get("/1/0/2")), "5");
    let wrong = r#"[{"bn":"/1/0/","n":"6","vb":false},{"n":"1","v":-1}]"#;
    assert_eq!(peer.put("/1/0", JSON, wrong), "4.00");
    assert_eq!(text(&peer.get("/1/0/2")), "5");
    assert_eq!(text(&peer.get("/1/0/6")), "1");
    let right = r#"[{"bn":"/1/0/","n":"6","vb":false},{"n":"3","v":9}]"#;
    assert_eq!(peer.put("/1/0", JSON, right), "2.04");
    assert_eq!(code(&peer.get("/1/0/2")), "4.04");
    assert_eq!(text(&peer.get("/1/0/3")), "9");
    assert_eq!(text(&peer.get("/1/0/1")), "300");
}

/// A client that is not registered, with these parameters and this Binding in the Server object.
fn bound(version: ProtocolVersion, queue_mode: bool, binding: Option<&str>) -> Peer<AllObjects> {
    let mut objects = objects();
    objects.0.accounts.get_mut(&0).unwrap().binding = binding.map(Into::into);
    let mut parameters = Register::new("dev", 300);
    parameters.version = version;
    parameters.queue_mode = queue_mode;
    let count = count as fn(&mut [u8]);
    let client = Client::new(parameters, &mut objects, Config::default(), count).unwrap();
    Peer {
        client,
        objects,
        message_id: 0,
    }
}

fn peer_of_1_0(queue_mode: bool) -> Peer<AllObjects> {
    let mut parameters = Register::new("dev", 300);
    parameters.version = ProtocolVersion::V1_0;
    parameters.queue_mode = queue_mode;
    Peer::with(objects(), parameters, Config::default())
}

#[test]
fn a_client_registers_with_the_binding_of_the_server_object() {
    use ProtocolVersion::{V1_0, V1_1};
    for (version, queue_mode, stored, registered, held) in [
        // What is not set is what the application gives.
        (V1_0, false, None, "b=U", "U"),
        (V1_0, true, None, "b=UQ", "UQ"),
        (V1_0, false, Some("UQ"), "b=UQ", "UQ"),
        (V1_0, true, Some("U"), "b=U", "U"),
        // The device has no SMS.
        (V1_0, false, Some("UQS"), "b=UQ", "UQS"),
        // These are of no use, so what the application gives counts.
        (V1_0, true, Some("S"), "b=UQ", "S"),
        (V1_0, true, Some("QU"), "b=UQ", "QU"),
        (V1_0, true, Some(""), "b=UQ", ""),
        // This one says what the device has, and Queue Mode is not in it.
        (V1_1, true, None, "b=U", "U"),
        (V1_1, false, Some("TU"), "b=U", "TU"),
        (V1_1, true, Some("T"), "b=U", "T"),
    ] {
        let case = format!("{version} {queue_mode} {stored:?}");
        let mut peer = bound(version, queue_mode, stored);
        peer.client.register(NOW);
        let register = peer.sent().unwrap();
        let query = options(&register, CoapOption::UriQuery);
        assert!(query.contains(&registered.into()), "{case}: {query:?}");
        let in_1_1 = version == V1_1 && queue_mode;
        assert_eq!(query.contains(&"Q".into()), in_1_1, "{case}");
        let binding = peer.objects.0.accounts[&0].binding.as_deref();
        assert_eq!(binding, Some(held), "{case}");
    }
}

#[test]
fn a_server_of_1_0_turns_queue_mode_on_and_off() {
    let mut peer = peer_of_1_0(false);
    assert!(peer.client.may_sleep().is_none());
    for (binding, sleeps) in [("UQ", true), ("U", false)] {
        assert_eq!(peer.put("/1/0/7", TEXT, binding), "2.04");
        let update = peer.sent().unwrap();
        let expected = format!("b={binding}");
        assert_eq!(options(&update, CoapOption::UriQuery), [expected]);
        peer.accept(&update, ResponseType::Changed);
        assert_eq!(peer.client.may_sleep().is_some(), sleeps, "{binding}");
        assert_eq!(text(&peer.get("/1/0/7")), binding);
        assert!(peer.sent().is_none());
    }
}

#[test]
fn a_binding_that_the_device_cannot_work_with_is_refused() {
    let mut peer = peer_of_1_0(true);
    for binding in ["S", "US", "UQS", "SQ", "T", "UT", "QU", "UU", "Q", "u", "x"] {
        assert_eq!(peer.put("/1/0/7", TEXT, binding), "4.00", "{binding}");
        let values = format!(r#"[{{"n":"/1/0/7","vs":"{binding}"}},{{"n":"/1/0/1","v":900}}]"#);
        assert_eq!(peer.put("/1/0", JSON, &values), "4.00", "{binding}");
    }
    assert_eq!(text(&peer.get("/1/0/7")), "UQ");
    assert!(peer.sent().is_none());

    let mut peer = Peer::new(objects());
    for binding in ["UQ", "Q", "TQ", "UU", "TT", "u", "x", ""] {
        assert_eq!(peer.put("/1/0/7", TEXT, binding), "4.00", "{binding}");
        let values = format!(r#"[{{"n":"/1/0/7","vs":"{binding}"}},{{"n":"/1/0/1","v":900}}]"#);
        assert_eq!(peer.put("/1/0", JSON, &values), "4.00", "{binding}");
        assert_eq!(peer.write_all(&values), "4.00", "{binding}");
    }
    assert_eq!(text(&peer.get("/1/0/7")), "U");
    assert_eq!(text(&peer.get("/1/0/1")), "300");
    assert!(peer.sent().is_none());
}

#[test]
fn a_binding_that_is_there_can_be_written_back() {
    let mut peer = bound(ProtocolVersion::V1_0, false, Some("US"));
    peer.client.register(NOW);
    let register = peer.sent().unwrap();
    peer.accept(&register, ResponseType::Created);
    peer.events();
    assert_eq!(peer.put("/1/0/7", TEXT, "US"), "2.04");
    assert_eq!(peer.put("/1/0/7", TEXT, "UQS"), "4.00");
    assert!(peer.sent().is_none());
}

#[test]
fn a_binding_of_1_1_is_a_list_that_does_not_change_the_registration() {
    let mut peer = Peer::new(objects());
    // What the device supports is what it has registered with (LwM2M Core 1.1, section 6.2.1).
    assert_eq!(text(&peer.get("/3/0/16")), "U");
    assert_eq!(peer.put("/1/0/7", TEXT, "UT"), "2.04");
    assert_eq!(text(&peer.get("/1/0/7")), "UT");
    // UDP counts as supported when it is not in it.
    for binding in ["T", "S", "N", "NST", "UTSN"] {
        assert_eq!(peer.put("/1/0/7", TEXT, binding), "2.04", "{binding}");
        assert_eq!(text(&peer.get("/1/0/7")), binding);
        assert!(peer.sent().is_none(), "{binding}");
    }
    let values = r#"[{"n":"/1/0/7","vs":"NU"},{"n":"/3/0/14","vs":"+01:00"}]"#;
    assert_eq!(peer.write_all(values), "2.04");
    assert_eq!(text(&peer.get("/1/0/7")), "NU");
    assert!(peer.sent().is_none());
}

#[test]
fn queue_mode_of_1_0_that_the_server_object_does_not_have_is_an_error() {
    let queue_mode = |on| {
        let mut change = Update::default();
        change.queue_mode = Some(on);
        change
    };
    let mut peer = peer_of_1_0(false);
    let error = peer.client.change(&queue_mode(true), NOW);
    assert_eq!(error, Err(RegistrationError::Binding));
    assert!(peer.sent().is_none());
    assert_eq!(peer.client.change(&queue_mode(false), NOW), Ok(()));

    peer.objects.0.accounts.get_mut(&0).unwrap().binding = Some("UQ".into());
    peer.client.objects_changed(&mut peer.objects, NOW);
    let update = peer.sent().unwrap();
    assert_eq!(options(&update, CoapOption::UriQuery), ["b=UQ"]);
    peer.accept(&update, ResponseType::Changed);

    // What a server has written does not stand in the way of another change.
    let mut change = Update::default();
    change.sms_number = Some("491234".into());
    assert_eq!(peer.client.change(&change, NOW), Ok(()));
    let update = peer.sent().unwrap();
    assert_eq!(options(&update, CoapOption::UriQuery), ["sms=491234"]);
}

#[test]
fn the_server_triggers_an_update() {
    // The argument names a binding, and another than UDP is not there (section 6.2.1.2).
    for argument in ["", "0='U'", "0='T'"] {
        let mut peer = Peer::new(objects());
        assert_eq!(peer.execute("/1/0/8", argument), "2.04");
        let update = peer.sent().unwrap();
        assert_eq!(options(&update, CoapOption::UriPath), ["rd"]);
        assert!(update.get_option(CoapOption::UriQuery).is_none());
        assert!(update.payload.is_empty());
    }
}

/// Has the server trigger an Update with a request that is not confirmable, and takes its answer.
fn trigger(peer: &mut Peer<AllObjects>, id: u16, now: Duration) -> Option<Packet> {
    let mut trigger = request(RequestType::Post, "/1/0/8");
    trigger.header.set_type(MessageType::NonConfirmable);
    trigger.header.message_id = id;
    trigger.set_token(id.to_be_bytes().to_vec());
    let datagram = trigger.to_bytes().unwrap();
    (peer.client).receive(&datagram, &mut peer.objects, now);
    sent_update(peer, now)
}

/// The Update that is sent now, which the server accepts.
fn sent_update(peer: &mut Peer<AllObjects>, now: Duration) -> Option<Packet> {
    let mut update = None;
    while let Some(packet) = peer.sent_at(now) {
        if matches!(packet.header.code, MessageClass::Request(_)) {
            assert_eq!(options(&packet, CoapOption::UriPath), ["rd"]);
            peer.accept_at(&packet, ResponseType::Changed, now);
            assert!(update.replace(packet).is_none());
        }
    }
    update
}

/// A registered client whose own Update is not due for long.
fn peer_for_long(config: Config) -> Peer<AllObjects> {
    let mut objects = objects();
    let account = objects.0.accounts.get_mut(&0).unwrap();
    account.lifetime = 86_400;
    account.mute_send = Some(false);
    Peer::with(objects, Register::new("dev", 300), config)
}

#[test]
fn each_trigger_has_its_update() {
    let mut peer = peer_for_long(Config::default());
    assert!((0..1000).all(|id| trigger(&mut peer, id, NOW).is_some()));
}

/// With no other protection.
fn few_updates() -> Config {
    let mut config = Config::default();
    config.limit_updates = true;
    config
}

#[test]
fn a_flood_of_triggers_leads_to_few_updates_and_the_last_to_one() {
    let mut peer = peer_for_long(few_updates());
    let mut updates = 0;
    let mut events = Vec::new();
    for id in 0..=u16::MAX {
        updates += u32::from(trigger(&mut peer, id, NOW).is_some());
        events.append(&mut peer.events());
    }
    assert_eq!(updates, 8);
    // Nothing is said of the requests that got no answer.
    events.retain(|event| !matches!(event, Event::Executed(_) | Event::Updated));
    assert_eq!(events, []);

    // There is one for the last, and no more.
    let at = NOW + Duration::from_secs(10);
    assert_eq!(peer.client.poll_timeout(), Some(at));
    (peer.client).handle_timeout(&mut peer.objects, at);
    assert!(sent_update(&mut peer, at).is_some());
    assert_eq!(peer.events(), [Event::Updated]);
    assert!(peer.client.poll_timeout().unwrap() > at + Duration::from_secs(1000));

    // The IDs are not used up.
    let value = Node::new(path("/3311/0/2"), 30.into());
    let sent = (peer.client).send_values(&[value], DataFormat::SenmlCbor, &mut peer.objects, at);
    assert_eq!(sent, Ok(()));
}

#[test]
fn a_trigger_now_and_then_leads_to_an_update_at_once() {
    let mut peer = peer_for_long(few_updates());
    let mut now = NOW;
    let mut id = 0;
    let mut trigger = |now| {
        id += 1;
        trigger(&mut peer, id, now).is_some()
    };
    for _ in 0..100 {
        now += Duration::from_secs(10);
        assert!(trigger(now));
    }
    // Several at once are as good, when that is not all the time.
    now += Duration::from_secs(80);
    assert!((0..8).all(|_| trigger(now)));
    assert!(!trigger(now));
}

#[test]
fn what_a_server_writes_leads_to_few_updates_and_the_last_value_is_told() {
    let mut peer = peer_for_long(few_updates());
    let mut updates = 0;
    for count in 1..=100 {
        let lifetime = (86_400 + count).to_string();
        assert_eq!(peer.put("/1/0/1", TEXT, &lifetime), "2.04");
        updates += u32::from(sent_update(&mut peer, NOW).is_some());
    }
    assert_eq!(updates, 8);
    let at = peer.client.poll_timeout().unwrap();
    (peer.client).handle_timeout(&mut peer.objects, at);
    let update = sent_update(&mut peer, at).unwrap();
    assert_eq!(options(&update, CoapOption::UriQuery), ["lt=86500"]);
}

#[test]
fn the_application_does_not_wait_for_what_servers_trigger() {
    let mut peer = peer_for_long(few_updates());
    assert!((0..8).all(|id| trigger(&mut peer, id, NOW).is_some()));
    assert!(trigger(&mut peer, 8, NOW).is_none());
    for _ in 0..20 {
        peer.client.update(NOW);
        assert!(sent_update(&mut peer, NOW).is_some());
    }
    // That was one for the last trigger too.
    let next = peer.client.poll_timeout().unwrap();
    assert!(next > NOW + Duration::from_secs(1000));
}

#[test]
fn a_server_that_disables_itself_is_left_alone_for_that_long() {
    for answered in [true, false] {
        let mut peer = Peer::new(objects());
        assert_eq!(peer.put("/1/0/5", TEXT, "600"), "2.04");
        peer.events();
        assert_eq!(peer.execute("/1/0/4", ""), "2.04");
        let deregister = peer.sent().unwrap();
        assert_eq!(
            deregister.header.code,
            MessageClass::Request(RequestType::Delete)
        );
        let mut now = NOW;
        if answered {
            peer.accept(&deregister, ResponseType::Deleted);
        } else {
            while !peer
                .events()
                .iter()
                .any(|event| matches!(event, Event::Disabled { .. }))
            {
                now = peer.client.poll_timeout().unwrap();
                peer.client.handle_timeout(&mut peer.objects, now);
                while peer.sent_at(now).is_some() {}
            }
        }
        let until = now + Duration::from_secs(600);
        if answered {
            assert_disabled(&peer.events(), until);
        }
        assert!(!peer.client.is_registered());
        assert_eq!(peer.client.poll_timeout(), Some(until));
        // Nothing is answered: no request, no repeated one, and no ping.
        peer.give(request(RequestType::Get, "/3/0/0"));
        peer.message_id -= 2;
        peer.give(request(RequestType::Post, "/1/0/4"));
        peer.client
            .receive(&[0x40, 0, 9, 9], &mut peer.objects, now);
        peer.client.handle_timeout(&mut peer.objects, now);
        peer.client.objects_changed(&mut peer.objects, now);
        assert!(peer.sent_at(now).is_none());

        peer.client.handle_timeout(&mut peer.objects, until);
        let register = peer.sent_at(until).unwrap();
        assert_eq!(options(&register, CoapOption::UriPath), ["rd"]);
        assert!(text(&register).contains("</3/0>"));
    }
}

/// Has the server disable itself, and gives for how long the client then leaves it alone.
fn disabler(mut peer: Peer<AllObjects>) -> impl FnMut(&mut Duration) -> Duration {
    let mut id = 1000u16;
    move |now: &mut Duration| {
        id += 1;
        let mut disable = request(RequestType::Post, "/1/0/4");
        disable.header.message_id = id;
        disable.set_token(id.to_be_bytes().to_vec());
        let datagram = disable.to_bytes().unwrap();
        (peer.client).receive(&datagram, &mut peer.objects, *now);
        assert_eq!(code(&peer.sent_at(*now).unwrap()), "2.04");
        // At once.
        let deregister = peer.sent_at(*now).unwrap();
        peer.accept_at(&deregister, ResponseType::Deleted, *now);
        let until = peer.client.poll_timeout().unwrap();
        assert_disabled(&peer.events(), until);
        let pause = until - *now;
        *now = until;
        peer.client.handle_timeout(&mut peer.objects, until);
        let register = peer.sent_at(until).unwrap();
        peer.accept_at(&register, ResponseType::Created, until);
        assert_eq!(peer.events(), [Event::Registered]);
        pause
    }
}

#[test]
fn a_server_that_disables_itself_over_and_over_is_registered_with_after_each_timeout() {
    for (timeout, pause) in [("1", 1), ("0", 0)] {
        let mut peer = peer_for_long(Config::default());
        assert_eq!(peer.put("/1/0/5", TEXT, timeout), "2.04");
        peer.events();
        let mut now = NOW;
        let mut disable = disabler(peer);
        for _ in 0..100 {
            assert_eq!(disable(&mut now), Duration::from_secs(pause));
        }
    }
}

#[test]
fn a_server_that_disables_itself_over_and_over_is_left_alone_for_longer() {
    let mut config = Config::default();
    config.limit_disables = true;
    let mut peer = peer_for_long(config);
    assert_eq!(peer.put("/1/0/5", TEXT, "1"), "2.04");
    peer.events();
    let mut now = NOW;
    let second = Duration::from_secs(1);
    let mut disable = disabler(peer);
    for _ in 0..4 {
        assert_eq!(disable(&mut now), second);
    }
    // As many registrations as minutes, beside the first ones.
    disable(&mut now);
    for _ in 0..10 {
        assert_eq!(disable(&mut now), 60 * second);
    }
    // One now and then is for as long as the server says.
    for _ in 0..20 {
        now += 60 * second;
        assert_eq!(disable(&mut now), second);
    }
}

#[test]
fn only_the_instance_of_this_server_is_about_its_registration() {
    let mut objects = objects();
    let account = lwm2m_client::objects::ServerInstance::new(2, 1000);
    objects.0.accounts.insert(5, account);
    let mut config = Config::default();
    config.server_instance = 5;
    let mut peer = Peer::with(objects, Register::new("dev", 300), config);
    assert_eq!(peer.put("/1/0/1", TEXT, "60"), "2.04");
    assert_eq!(peer.execute("/1/0/8", ""), "2.04");
    assert_eq!(peer.execute("/1/0/4", ""), "2.04");
    assert!(peer.sent().is_none());
    assert_eq!(peer.put("/1/5/1", TEXT, "60"), "2.04");
    let update = peer.sent().unwrap();
    assert_eq!(options(&update, CoapOption::UriQuery), ["lt=60"]);
}

/// RFC 6690, section 4.
#[test]
fn a_server_finds_what_the_device_has_at_the_well_known_path() {
    for (root, prefix) in [(None, ""), (Some("/a"), "/a")] {
        let mut config = Config::default();
        config.alternate_path = root.map(|root| root.parse().unwrap());
        let mut peer = Peer::with(objects(), Register::new("dev", 300), config);
        // There are no filters, and then a query is ignored (section 4.1).
        for uri in ["/.well-known/core", "/.well-known/core?href=/9*"] {
            let links = peer.get(uri);
            assert_eq!(
                (code(&links).as_str(), format(&links)),
                ("2.05", Some(LINK))
            );
            let links = text(&links);
            assert!(links.contains(";rt=\"oma.lwm2m\";ct="), "{links}");
            assert!(links.contains(&format!(",<{prefix}/3/0>,")), "{links}");
            // As in the Register: nobody is told of the keys.
            assert!(!links.contains(&format!("<{prefix}/0")), "{links}");
        }
        assert_eq!(code(&peer.get_as("/.well-known/core", LINK)), "2.05");
        assert_eq!(code(&peer.get_as("/.well-known/core", JSON)), "4.06");
        // Nobody is told of changes there.
        let mut observed = request(RequestType::Get, "/.well-known/core");
        observe::set_action(&mut observed, Action::Register);
        let answer = peer.ask(observed);
        assert_eq!(code(&answer), "2.05");
        assert!(answer.get_option(CoapOption::Observe).is_none());
        for uri in ["/.well-known", "/.well-known/core/1", "/well-known/core"] {
            assert_ne!(code(&peer.get(uri)), "2.05", "{uri}");
        }
        for method in [RequestType::Put, RequestType::Post, RequestType::Delete] {
            assert_eq!(
                code(&peer.ask(request(method, "/.well-known/core"))),
                "4.05"
            );
        }
    }
}

#[test]
fn everything_is_under_the_alternate_path() {
    let mut config = Config::default();
    config.alternate_path = Some("/a/lwm2m".parse().unwrap());
    let mut peer = Peer::with(objects(), Register::new("dev", 300), config);
    assert_eq!(text(&peer.get("/a/lwm2m/3/0/0")), "Example");
    assert_eq!(
        text(&peer.get_as("/a/lwm2m/3311/0/2", JSON)),
        r#"[{"bn":"/a/lwm2m/3311/0/2","v":30}]"#
    );
    assert_eq!(peer.discover("/a/lwm2m/3/0/0"), "</3/0/0>");
    let json = r#"[{"n":"/a/lwm2m/3311/0/2","v":11}]"#;
    assert_eq!(peer.put("/a/lwm2m/3311/0/2", JSON, json), "2.04");
    let new = tlv("/3311/0", &[node("/3311/0/1", true)]);
    let created = peer.send(RequestType::Post, "/a/lwm2m/3311", TLV, &new);
    let location = options(&created, CoapOption::LocationPath);
    assert_eq!(location, ["a", "lwm2m", "3311", "1"]);
    let update = peer.sent().unwrap();
    assert!(text(&update).starts_with("</a/lwm2m>;rt=\"oma.lwm2m\";ct="));
    assert!(text(&update).ends_with(",</a/lwm2m/3311/2>"));
    for uri in ["/3/0/0", "/a/3/0/0", "/lwm2m/3/0/0", "/a"] {
        assert_eq!(code(&peer.get(uri)), "4.04", "{uri}");
    }
}

#[test]
fn the_device_object_has_what_it_is_given() {
    let mut device = Device::default();
    device.power_sources = BTreeMap::from([(0, 1), (3, 5)]);
    device.battery_level = Some(80);
    device.firmware_version = Some("1.2".into());
    device.errors = BTreeMap::from([(0, 2), (1, 5)]);
    device.clock = Some(|| 1_800_000_000);
    let mut peer = Peer::new((Server::new(1, 300), device));
    assert_eq!(text(&peer.get("/3/0/3")), "1.2");
    assert_eq!(text(&peer.get("/3/0/6/3")), "5");
    assert_eq!(text(&peer.get("/3/0/9")), "80");
    assert_eq!(text(&peer.get("/3/0/11/1")), "5");
    assert_eq!(text(&peer.get("/3/0/13")), "1800000000");
    assert_eq!(code(&peer.get("/3/0/0")), "4.04");
    assert_eq!(peer.execute("/3/0/12", ""), "2.04");
    assert_eq!(text(&peer.get("/3/0/11/0")), "0");
    assert_eq!(peer.execute("/3/0/5", ""), "4.04");
    peer.events();
    assert_eq!(peer.execute("/3/0/4", ""), "2.04");
    assert_eq!(peer.events(), [Event::Executed(Device::REBOOT)]);
    assert_eq!(peer.put("/3/0/15", TEXT, "Europe/Paris"), "2.04");
    assert_eq!(peer.objects.1.timezone.as_deref(), Some("Europe/Paris"));
    assert_eq!(peer.objects.1.utc_offset, None);
}

/// LwM2M Core 1.1.1, appendix E.4.
#[test]
fn a_voltage_and_a_current_are_of_a_power_source_with_the_same_instance() {
    let mut device = Device::default();
    device.power_sources = BTreeMap::from([(0, 1), (3, 5)]);
    device.power_source_voltages = BTreeMap::from([(1, 3300), (3, 5000)]);
    device.power_source_currents = BTreeMap::from([(1, 20)]);
    let mut peer = Peer::new((Server::new(1, 300), device));
    assert_eq!(text(&peer.get("/3/0/7/3")), "5000");
    for path in ["/3/0/7/1", "/3/0/8", "/3/0/8/1"] {
        assert_eq!(code(&peer.get(path)), "4.04", "{path}");
    }
}

/// LwM2M Core 1.1.1, appendix E.4.
#[test]
fn a_server_can_have_the_device_go_back_to_how_it_left_the_factory() {
    let mut device = Device::default();
    device.can_factory_reset = true;
    let mut peer = Peer::new((Server::new(1, 300), device));
    assert_eq!(peer.execute("/3/0/5", ""), "2.04");
    assert_eq!(peer.events(), [Event::Executed(Device::FACTORY_RESET)]);
}

/// LwM2M Core 1.1.1, appendix E.4.
#[test]
fn an_error_of_the_device_keeps_its_instance_until_it_is_gone() {
    let mut device = Device::default();
    device.errors = BTreeMap::from([(0, 2), (1, 5), (4, 7)]);
    let mut peer = Peer::new((Server::new(1, 300), device));
    let mut observed = request(RequestType::Get, "/3/0/11");
    observe::set_action(&mut observed, Action::Register);
    observed.add_option(CoapOption::Accept, number(JSON));
    assert_eq!(code(&peer.ask(observed)), "2.05");
    let told = |peer: &mut Peer<(Server, Device)>| {
        let errors = Path::Resource(3, 0, 11);
        (peer.client).values_changed(errors, &mut peer.objects, NOW);
        let told = peer.sent().expect("a notification");
        peer.acknowledge(&told);
        let values = values("/3/0/11", &told);
        let of = |node: Node| match (node.path, node.value) {
            (Path::ResourceInstance(.., id), Value::Integer(error)) => (id, error),
            other => panic!("{other:?}"),
        };
        values.into_iter().map(of).collect::<Vec<_>>()
    };
    peer.objects.1.errors.remove(&0);
    assert_eq!(told(&mut peer), [(1, 5), (4, 7)]);
    assert_eq!(code(&peer.get("/3/0/11/0")), "4.04");
    assert_eq!(text(&peer.get("/3/0/11/4")), "7");
    // Without any there is one that is none.
    peer.objects.1.errors.clear();
    assert_eq!(told(&mut peer), [(0, 0)]);

    // An observation of one instance is of one error.
    let mut device = Device::default();
    device.errors = BTreeMap::from([(0, 2), (1, 5)]);
    let mut peer = Peer::new((Server::new(1, 300), device));
    let mut observed = request(RequestType::Get, "/3/0/11/1");
    observe::set_action(&mut observed, Action::Register);
    assert_eq!(text(&peer.ask(observed)), "5");
    for (gone, expected) in [(0, None), (1, Some("4.04"))] {
        peer.objects.1.errors.remove(&gone);
        let errors = Path::Resource(3, 0, 11);
        (peer.client).values_changed(errors, &mut peer.objects, NOW);
        let told = peer.sent().map(|told| code(&told));
        assert_eq!(told.as_deref(), expected);
    }
}

/// LwM2M Core 1.1.1, appendix E.4.
#[test]
fn a_utc_offset_and_a_time_zone_have_their_form() {
    let mut peer = Peer::new((Server::new(1, 300), Device::default()));
    for offset in ["Z", "+01", "-0330", "+05:45", "+00:00", "-23:59"] {
        assert_eq!(peer.put("/3/0/14", TEXT, offset), "2.04", "{offset}");
        assert_eq!(peer.objects.1.utc_offset.as_deref(), Some(offset));
    }
    let zones = ["UTC", "Europe/Paris", "America/Argentina/Buenos_Aires"];
    for zone in zones
        .into_iter()
        .chain(["Etc/GMT+1", "America/Port-au-Prince"])
    {
        assert_eq!(peer.put("/3/0/15", TEXT, zone), "2.04", "{zone}");
        assert_eq!(peer.objects.1.timezone.as_deref(), Some(zone));
    }
    let held = (Some("-23:59".into()), Some("America/Port-au-Prince".into()));
    let long = "x".repeat(65);
    let offsets = [
        "", "z", "01:00", "+1", "+1:00", "+24:00", "+01:60", "+01-00", "+01:0", "+01:00 ",
        "-00:00", "-00", "UTC+1", "+0a", "\u{e9}1",
    ];
    let zones = [
        "",
        "/",
        "/UTC",
        "UTC/",
        "Europe//Paris",
        "Europe Paris",
        "../UTC",
        "./UTC",
        "-x",
        "a/-x",
        "Europe/Z\u{fc}rich",
        long.as_str(),
    ];
    let offsets = offsets.map(|text| (14, text));
    for (resource, text) in offsets.into_iter().chain(zones.map(|text| (15, text))) {
        // By itself, in the instance, and beside another.
        let node = format!(r#"[{{"n":"/3/0/{resource}","vs":"{text}"}}]"#);
        assert_eq!(
            peer.put(&format!("/3/0/{resource}"), JSON, &node),
            "4.00",
            "{text:?}"
        );
        assert_eq!(peer.post("/3/0", JSON, &node), "4.00", "{text:?}");
        assert_eq!(peer.put("/3/0", JSON, &node), "4.00", "{text:?}");
        assert_eq!(peer.write_all(&node), "4.00", "{text:?}");
        let device = &peer.objects.1;
        assert_eq!((device.utc_offset.clone(), device.timezone.clone()), held);
    }

    peer.objects.1.knows_timezone = Some(|name| name == "Europe/Rome");
    assert_eq!(peer.put("/3/0/15", TEXT, "Europe/Rom"), "4.00");
    assert_eq!(peer.put("/3/0/15", TEXT, "Europe/Rome"), "2.04");
    assert_eq!(peer.objects.1.timezone.as_deref(), Some("Europe/Rome"));
}

#[test]
fn a_server_sets_the_clock_when_the_application_takes_the_time() {
    thread_local!(static CLOCK: Cell<i64> = const { Cell::new(1_700_000_000) });
    let mut device = Device::default();
    device.clock = Some(|| CLOCK.get());
    device.set_clock = Some(|time| {
        if time < 1_700_000_000 {
            return Err(Error::BadRequest);
        }
        CLOCK.set(time);
        Ok(())
    });
    let mut peer = Peer::new((Server::new(1, 300), device));
    assert_eq!(peer.put("/3/0/13", TEXT, "1800000000"), "2.04");
    assert_eq!(peer.events(), [Event::Written(path("/3/0/13"))]);
    assert_eq!(text(&peer.get("/3/0/13")), "1800000000");
    assert_eq!(peer.put("/3/0/13", TEXT, "-5"), "4.00");

    // All of it or nothing.
    let write = |time: i64, zone: &str| {
        format!(r#"[{{"n":"/3/0/13","v":{time}}},{{"n":"/3/0/15","vs":"{zone}"}}]"#)
    };
    let too_long = "y".repeat(65);
    for wrong in [write(5, "Europe/Paris"), write(1_900_000_000, &too_long)] {
        assert_eq!(peer.post("/3/0", JSON, &wrong), "4.00", "{wrong}");
        assert_eq!(peer.put("/3/0", JSON, &wrong), "4.00", "{wrong}");
        let more = wrong.replace(']', r#",{"n":"/1/0/1","v":900}]"#);
        assert_eq!(peer.write_all(&more), "4.00", "{more}");
    }
    assert_eq!(CLOCK.get(), 1_800_000_000);
    assert_eq!(peer.objects.1.timezone, None);
    assert_eq!(text(&peer.get("/1/0/1")), "300");

    let right = write(1_900_000_000, "Europe/Paris");
    assert_eq!(peer.put("/3/0", JSON, &right), "2.04");
    assert_eq!(CLOCK.get(), 1_900_000_000);
    assert_eq!(peer.objects.1.timezone.as_deref(), Some("Europe/Paris"));
    let both = r#"[{"n":"/1/0/2","v":7},{"n":"/3/0/13","v":2000000000}]"#;
    assert_eq!(peer.write_all(both), "2.04");
    assert_eq!(CLOCK.get(), 2_000_000_000);
    assert_eq!(text(&peer.get("/1/0/2")), "7");
}

#[test]
fn a_server_cannot_set_a_clock_that_the_application_keeps_for_itself() {
    let mut without_clock = Device::default();
    without_clock.set_clock = Some(|_| panic!("there is no clock"));
    let mut read_only = Device::default();
    read_only.clock = Some(|| 1_800_000_000);
    for device in [Device::default(), without_clock, read_only] {
        let mut peer = Peer::new((Server::new(1, 300), device));
        assert_eq!(peer.put("/3/0/13", TEXT, "1900000000"), "4.05");
        let both = r#"[{"n":"/3/0/13","v":1900000000},{"n":"/3/0/14","vs":"+01:00"}]"#;
        assert_eq!(peer.post("/3/0", JSON, both), "4.05");
        let more = r#"[{"n":"/3/0/13","v":1900000000},{"n":"/1/0/1","v":900}]"#;
        assert_eq!(peer.write_all(more), "4.05");
        assert_eq!(peer.objects.1.utc_offset, None);
        assert!(peer.sent().is_none());
    }
}

#[test]
fn the_device_object_refuses_a_time_zone_that_is_too_long_to_keep() {
    let mut peer = Peer::new((Server::new(1, 300), Device::default()));
    let (longest, too_long) = ("x".repeat(64), "y".repeat(65));
    assert_eq!(peer.put("/3/0/15", TEXT, &longest), "2.04");
    assert_eq!(peer.put("/3/0/15", TEXT, &too_long), "4.00");
    assert_eq!(text(&peer.get("/3/0/15")), longest);
}

/// A device that has all of the network and location objects.
fn everywhere() -> (
    Server,
    ConnectivityMonitoring,
    Location,
    ConnectivityStatistics,
    Device,
) {
    let mut network = ConnectivityMonitoring::new(NetworkBearer::NbIot, -97);
    network.available_bearers = vec![NetworkBearer::NbIot, NetworkBearer::Ieee802154];
    network.link_quality = Some(-11);
    network.ip_addresses = vec!["192.0.2.17".into(), "2001:db8::17".into()];
    network.router_ip_addresses = vec!["192.0.2.1".into()];
    network.link_utilization = Some(30);
    network.access_points = vec!["iot.example".into()];
    network.cell_id = Some(268_435_455);
    network.network_code = Some(1);
    network.country_code = Some(262);
    network.signal_snr = Some(-3);
    network.location_area = Some(65_535);
    let mut position = Position::new(-33.8568, 151.2153, 1_800_000_000);
    position.altitude = Some(4.5);
    position.radius = Some(12.0);
    position.velocity = Some(vec![0, 90, 0, 5]);
    position.speed = Some(1.5);
    let mut location = Location::default();
    location.position = Some(position);
    let mut statistics = ConnectivityStatistics::default();
    statistics.sms_sent = Some(1);
    statistics.sms_received = Some(2);
    statistics.data_sent = Some(3);
    statistics.data_received = Some(u32::MAX);
    statistics.max_message_size = Some(1280);
    statistics.average_message_size = Some(90);
    (
        Server::new(1, 300),
        network,
        location,
        statistics,
        Device::default(),
    )
}

/// The operations and types are those of LwM2M Core 1.1, appendix E.5, E.7 and E.8.
#[test]
fn a_server_reads_the_network_and_the_location_and_cannot_change_them() {
    let mut peer = Peer::new(everywhere());
    let values = [
        ("/4/0/0", "7"),
        ("/4/0/1/0", "7"),
        ("/4/0/1/1", "23"),
        ("/4/0/2", "-97"),
        ("/4/0/3", "-11"),
        ("/4/0/4/0", "192.0.2.17"),
        ("/4/0/4/1", "2001:db8::17"),
        ("/4/0/5/0", "192.0.2.1"),
        ("/4/0/6", "30"),
        ("/4/0/7/0", "iot.example"),
        ("/4/0/8", "268435455"),
        ("/4/0/9", "1"),
        ("/4/0/10", "262"),
        ("/4/0/11", "-3"),
        ("/4/0/12", "65535"),
        ("/6/0/0", "-33.8568"),
        ("/6/0/1", "151.2153"),
        ("/6/0/2", "4.5"),
        ("/6/0/3", "12"),
        ("/6/0/5", "1800000000"),
        ("/6/0/6", "1.5"),
        ("/7/0/0", "1"),
        ("/7/0/1", "2"),
        ("/7/0/2", "3"),
        ("/7/0/3", "4294967295"),
        ("/7/0/4", "1280"),
        ("/7/0/5", "90"),
    ];
    for (uri, value) in values {
        assert_eq!(text(&peer.get(uri)), value, "{uri}");
        assert_eq!(peer.put(uri, TEXT, value), "4.05", "{uri}");
        assert_eq!(peer.execute(uri, ""), "4.05", "{uri}");
    }
    assert_eq!(peer.get_as("/6/0/4", OPAQUE).payload, [0, 90, 0, 5]);
    assert_eq!(peer.put("/6/0/4", OPAQUE, [1]), "4.05");
    for uri in ["/4", "/6", "/7"] {
        let delete = request(RequestType::Delete, &format!("{uri}/0"));
        assert_eq!(code(&peer.ask(delete)), "4.05", "{uri}");
    }
}

#[test]
fn a_server_sees_of_the_network_what_the_device_knows() {
    let network = ConnectivityMonitoring::new(NetworkBearer::Ethernet, 0);
    let statistics = ConnectivityStatistics::default();
    let mut peer = Peer::new((Server::new(1, 300), network, statistics, Device::default()));
    // The mandatory ones are always there.
    assert_eq!(
        peer.discover("/4"),
        "</4>;ver=1.2,</4/0>,</4/0/0>,</4/0/1>;dim=1,</4/0/2>,</4/0/4>;dim=0"
    );
    assert_eq!(text(&peer.get("/4/0/1/0")), "41");
    let read = peer.get_as("/4/0", JSON);
    assert_eq!(
        text(&read),
        r#"[{"bn":"/4/0/","n":"0","v":41},{"n":"1/0","v":41},{"n":"2","v":0}]"#
    );
    assert_eq!(code(&peer.get("/4/0/4")), "2.05");
    assert_eq!(code(&peer.get("/4/0/8")), "4.04");
    assert_eq!(
        peer.discover("/7"),
        "</7>,</7/0>,</7/0/6>,</7/0/7>,</7/0/8>"
    );
}

#[test]
fn a_server_starts_and_stops_the_statistics() {
    let mut statistics = ConnectivityStatistics::default();
    statistics.data_sent = Some(70);
    statistics.data_received = Some(80);
    let mut peer = Peer::new((Server::new(1, 300), statistics, Device::default()));
    assert_eq!(text(&peer.get("/7/0/8")), "0");
    assert_eq!(peer.put("/7/0/8", TEXT, "3600"), "2.04");
    assert_eq!(peer.objects.1.collection_period, 3600);
    for refused in ["-1", "4294967296"] {
        assert_eq!(peer.put("/7/0/8", TEXT, refused), "4.00", "{refused}");
        let values = format!(r#"[{{"n":"/7/0/8","v":{refused}}}]"#);
        assert_eq!(peer.post("/7/0", JSON, &values), "4.00", "{refused}");
        assert_eq!(peer.put("/7/0", JSON, &values), "4.00", "{refused}");
    }
    assert_eq!(peer.objects.1.collection_period, 3600);

    peer.events();
    assert_eq!(peer.execute("/7/0/7", ""), "2.04");
    assert_eq!(
        peer.events(),
        [Event::Executed(ConnectivityStatistics::STOP)]
    );
    assert_eq!(text(&peer.get("/7/0/2")), "70");
    assert_eq!(peer.execute("/7/0/6", ""), "2.04");
    assert_eq!(
        peer.events(),
        [Event::Executed(ConnectivityStatistics::START)]
    );
    assert_eq!(text(&peer.get("/7/0/2")), "0");
    assert_eq!(text(&peer.get("/7/0/3")), "0");
    // What the device does not count it does not have after a start either.
    assert_eq!(code(&peer.get("/7/0/0")), "4.04");
    assert_eq!(text(&peer.get("/7/0/8")), "3600");
    assert_eq!(code(&peer.get("/7/0/6")), "4.05");
}

#[test]
fn a_start_sets_all_that_is_counted_to_0() {
    let mut peer = Peer::new(everywhere());
    peer.objects.3.collection_period = 60;
    assert_eq!(peer.execute("/7/0/6", ""), "2.04");
    for resource in 0..=5 {
        assert_eq!(text(&peer.get(&format!("/7/0/{resource}"))), "0");
    }
    assert_eq!(peer.objects.3.collection_period, 60);
}

#[test]
fn a_write_that_replaces_the_statistics_clears_the_period_it_does_not_have() {
    let mut peer = Peer::new(everywhere());
    peer.objects.3.collection_period = 60;
    // One that updates them does not.
    assert_eq!(peer.post("/7/0", TLV, []), "2.04");
    assert_eq!(peer.objects.3.collection_period, 60);
    assert_eq!(peer.put("/7/0", TLV, []), "2.04");
    assert_eq!(peer.objects.3.collection_period, 0);
    assert_eq!(peer.objects.3.data_sent, Some(3));
}

#[test]
fn the_statistics_say_beforehand_whether_they_take_a_period() {
    let statistics = ConnectivityStatistics::default();
    let can_write = |period: i64| {
        let values = Values::from([(8, period.into())]);
        statistics.can_write(&BTreeMap::from([(0, values)]), 1)
    };
    assert_eq!(can_write(60), CanWrite::Yes);
    assert_eq!(can_write(-1), CanWrite::No(Error::BadRequest));

    let mut peer = Peer::new((Device::default(), statistics, Server::new(1, 300)));
    let write = |period: i64| {
        format!(r#"[{{"n":"/3/0/15","vs":"Europe/Paris"}},{{"n":"/7/0/8","v":{period}}}]"#)
    };
    assert_eq!(peer.write_all(&write(-1)), "4.00");
    assert_eq!(peer.objects.0.timezone, None);
    assert_eq!(peer.write_all(&write(60)), "2.04");
    assert_eq!(peer.objects.0.timezone.as_deref(), Some("Europe/Paris"));
    assert_eq!(peer.objects.1.collection_period, 60);
}

#[test]
fn the_last_value_with_an_id_is_the_one_of_a_resource() {
    let contents: Contents = [(1, 10), (0, 20), (1, 30)].into_iter().collect();
    let expected = BTreeMap::from([(0, Value::Integer(20)), (1, Value::Integer(30))]);
    assert_eq!(contents, Contents::Multiple(expected));
}

#[test]
fn a_position_that_is_not_finite_cannot_be_read_in_senml() {
    let mut peer = Peer::new(everywhere());
    let mut observed = request(RequestType::Get, "/6/0");
    observe::set_action(&mut observed, Action::Register);
    observed.add_option(CoapOption::Accept, number(JSON));
    assert_eq!(code(&peer.ask(observed)), "2.05");
    let position = peer.objects.2.position.as_mut().unwrap();
    position.altitude = Some(f64::NAN);
    assert_eq!(code(&peer.get_as("/6/0", JSON)), "4.06");
    // SenML has the same in CBOR (RFC 8428, section 6).
    assert_eq!(code(&peer.get_as("/6/0", SENML_CBOR)), "4.06");
    assert_eq!(code(&peer.get_as("/6/0", TLV)), "2.05");

    (peer.client).values_changed(Location::PATH, &mut peer.objects, NOW);
    let last = peer.sent().expect("a notification");
    assert_eq!(code(&last), "4.06");
    peer.acknowledge(&last);
    peer.objects.2.position = Some(Position::new(1.5, 2.5, 60));
    (peer.client).values_changed(Location::PATH, &mut peer.objects, NOW);
    assert_eq!(peer.sent(), None);
}

/// RFC 6690, section 2.
#[test]
fn links_that_are_none_are_not_sent() {
    let mut peer = Peer::new(objects());
    let light = peer.objects.2.lights.get_mut(&0).unwrap();
    // The grammar of RFC 6690, section 2, has no space after a comma.
    light.links = BTreeMap::from([(1, "</3/0>, </1/0>".into())]);
    assert_eq!(code(&peer.get("/3311/0/9")), "5.00");
    let light = peer.objects.2.lights.get_mut(&0).unwrap();
    light.links = BTreeMap::from([(1, "</3/0>,".into())]);
    assert_eq!(code(&peer.get("/3311/0/9")), "5.00");
    for format in [JSON, SENML_CBOR, TLV] {
        assert_eq!(code(&peer.get_as("/3311/0", format)), "4.06");
    }
    // The others are not lost for it.
    let response = peer.read_all(&["/3311/0/1", "/3311/0/9"]);
    let paths: Vec<_> = values("/", &response).iter().map(|of| of.path).collect();
    assert_eq!(paths, [path("/3311/0/1")]);
}

#[test]
fn a_server_that_observes_the_network_is_told_of_a_change() {
    let mut peer = Peer::new(everywhere());
    for uri in ["/4/0/2", "/6/0/0", "/7/0/2"] {
        let mut observed = request(RequestType::Get, uri);
        observe::set_action(&mut observed, Action::Register);
        assert_eq!(code(&peer.ask(observed)), "2.05", "{uri}");
    }
    peer.objects.1.signal_strength = -101;
    peer.objects.2.position = Some(Position::new(1.25, 2.5, 1_800_000_060));
    for (path, value) in [
        (ConnectivityMonitoring::PATH, "-101"),
        (Location::PATH, "1.25"),
    ] {
        (peer.client).values_changed(path, &mut peer.objects, NOW);
        assert_eq!(peer.notified(), value);
        assert_eq!(peer.sent(), None);
    }
    // A start is a change that the client knows of.
    assert_eq!(peer.execute("/7/0/6", ""), "2.04");
    assert_eq!(peer.notified(), "0");
}

#[test]
fn a_server_learns_of_the_location_when_the_device_knows_it() {
    let mut peer = Peer::new((Server::new(1, 300), Device::default(), Location::default()));
    assert_eq!(peer.discover("/6"), "</6>");
    assert_eq!(code(&peer.get("/6/0/0")), "4.04");
    let mut observed = request(RequestType::Get, "/6");
    observe::set_action(&mut observed, Action::Register);
    observed.add_option(CoapOption::Accept, number(JSON));
    assert_eq!(code(&peer.ask(observed)), "2.05");

    peer.objects.2.position = Some(Position::new(1.5, 2.5, 60));
    peer.client.objects_changed(&mut peer.objects, NOW);
    let update = peer.sent().expect("an Update");
    assert!(text(&update).ends_with(",</6/0>"), "{update:?}");
    peer.accept(&update, ResponseType::Changed);
    let values = r#"[{"bn":"/6/","n":"0/0","v":1.5},{"n":"0/1","v":2.5},{"n":"0/5","v":60}]"#;
    assert_eq!(peer.notified(), values);
}

#[test]
fn large_bodies_go_both_ways() {
    #[derive(Default)]
    struct File(Vec<u8>);
    impl Object for File {
        fn definition(&self) -> Definition<'_> {
            const RESOURCES: &[Resource] = &[Resource::read_write(0, ValueType::Opaque)];
            Definition::new(9, RESOURCES)
        }

        fn read(
            &mut self,
            _instance: u16,
            _resource: u16,
            _request: &mut Request<Contents>,
        ) -> Result<Contents, Error> {
            Ok(self.0.clone().into())
        }

        fn write(
            &mut self,
            _instance: u16,
            values: Values,
            _request: &mut Request,
        ) -> Result<(), Error> {
            for contents in values.into_values() {
                if let Contents::Single(Value::Opaque(bytes)) = contents {
                    self.0 = bytes;
                }
            }
            Ok(())
        }

        fn delete(&mut self, _instance: u16, _request: &mut Request) -> Result<(), Error> {
            Err(Error::NotAllowed)
        }
    }

    let file: Vec<u8> = (0..3000).map(|at| at as u8).collect();
    // Blocks of 1024 bytes, whose size exponent is 6.
    let write = |peer: &mut Peer<_>| -> Vec<String> {
        let blocks = file.chunks(1024).enumerate();
        let blocks = blocks.map(|(num, block)| {
            let more = num < 2;
            let mut put = request(RequestType::Put, "/9/0/0");
            put.add_option(CoapOption::ContentFormat, number(OPAQUE));
            put.add_option(
                CoapOption::Block1,
                vec![(num << 4) as u8 | u8::from(more) << 3 | 6],
            );
            put.payload = block.to_vec();
            let code = code(&peer.ask(put));
            // A new connection would lose the blocks so far.
            assert_eq!(peer.client.is_quiet(), !more);
            code
        });
        blocks.collect()
    };
    let with_limit = |limit| {
        let mut config = Config::default();
        config.transfers.max_request_body = limit;
        let objects = (Server::new(1, 300), File::default(), Device::default());
        Peer::with(objects, Register::new("dev", 300), config)
    };
    let mut peer = with_limit(file.len() - 1);
    assert_eq!(write(&mut peer), ["2.31", "2.31", "4.13"]);
    assert!(peer.objects.1.0.is_empty());
    assert_eq!(peer.events(), []);

    let mut peer = with_limit(file.len());
    assert_eq!(write(&mut peer), ["2.31", "2.31", "2.04"]);
    assert_eq!(peer.objects.1.0, file);
    assert_eq!(peer.events(), [Event::Written(path("/9/0/0"))]);

    let mut read = Vec::new();
    for num in 0..3u8 {
        let mut get = request(RequestType::Get, "/9/0/0");
        get.add_option(CoapOption::Block2, vec![num << 4 | 6]);
        read.extend(peer.ask(get).payload);
        assert_eq!(peer.client.is_quiet(), num == 2);
    }
    assert_eq!(read, file);
}

#[test]
fn a_register_with_many_objects_goes_in_blocks() {
    struct Many;
    impl Object for Many {
        fn definition(&self) -> Definition<'_> {
            Definition::new(9, &[]).multiple()
        }

        fn instances(&self) -> Vec<u16> {
            (0..300).collect()
        }

        fn read(
            &mut self,
            _instance: u16,
            _resource: u16,
            _request: &mut Request<Contents>,
        ) -> Result<Contents, Error> {
            Err(Error::NotFound)
        }

        fn delete(&mut self, _instance: u16, _request: &mut Request) -> Result<(), Error> {
            Err(Error::NotAllowed)
        }
    }
    let mut objects = (Server::new(1, 300), Device::default(), Many);
    let parameters = Register::new("dev", 300);
    let count = count as fn(&mut [u8]);
    let mut client = Client::new(parameters, &mut objects, Config::default(), count).unwrap();
    client.register(NOW);
    let mut body = Vec::new();
    while let Some(datagram) = client.poll_transmit(NOW) {
        let block = Packet::from_bytes(&datagram).unwrap();
        assert_eq!(options(&block, CoapOption::UriPath), ["rd"]);
        let option = block.get_first_option(CoapOption::Block1).unwrap().clone();
        body.extend_from_slice(&block.payload);
        let more = option.last().unwrap() & 8 != 0;
        let mut answer = Packet::new();
        answer.header.set_type(MessageType::Acknowledgement);
        answer.header.message_id = block.header.message_id;
        answer.header.code = MessageClass::Response(if more {
            ResponseType::Continue
        } else {
            ResponseType::Created
        });
        answer.set_token(block.get_token().to_vec());
        answer.add_option(CoapOption::Block1, option);
        if !more {
            answer.add_option(CoapOption::LocationPath, b"rd".to_vec());
        }
        client.receive(&answer.to_bytes().unwrap(), &mut objects, NOW);
    }
    assert!(client.is_registered());
    assert!(body.len() > 2048);
    assert!(body.ends_with(b"</9/299>"));
}

/// RFC 7252, section 3.2.
#[test]
fn a_number_in_an_option_may_have_leading_zeros() {
    let mut peer = Peer::new(objects());
    let mut get = request(RequestType::Get, "/3311/0/2");
    get.add_option(CoapOption::Accept, vec![0, 0]);
    get.add_option(CoapOption::Block2, vec![0, 0, 0]);
    let answer = peer.ask(get);
    assert_eq!((code(&answer).as_str(), text(&answer)), ("2.05", "30"));
    let mut put = request(RequestType::Put, "/3311/0/2");
    put.add_option(CoapOption::ContentFormat, vec![0, 0]);
    put.payload = b"40".to_vec();
    assert_eq!(code(&peer.ask(put)), "2.04");
    assert_eq!(text(&peer.get_as("/3311/0/2", TEXT)), "40");
}

/// RFC 7252, section 5.8. These go in the acknowledgement, as `ask` checks.
#[test]
fn a_method_that_is_not_known_is_not_allowed_whatever_the_path() {
    let mut peer = Peer::new(objects());
    let mut config = Config::default();
    config.alternate_path = Some("/lwm2m".parse().unwrap());
    let mut elsewhere = Peer::with(objects(), Register::new("dev", 300), config);
    for uri in [
        "/",
        "/3",
        "/3/0",
        "/3/0/0",
        "/3311/0/99",
        "/9",
        "/a",
        "/0/0/0",
        "/21",
    ] {
        // The first is PATCH, which LwM2M does not have.
        for method in [6, 8, 31] {
            let mut unknown = request(RequestType::Get, uri);
            unknown.header.code = MessageClass::from(method);
            for peer in [&mut peer, &mut elsewhere] {
                assert_eq!(code(&peer.ask(unknown.clone())), "4.05", "{uri}");
            }
        }
    }
}

/// RFC 7252, sections 5.5.2 and 5.9.2.
#[test]
fn a_refusal_says_what_is_wrong() {
    let mut peer = Peer::new(objects());
    let twice = r#"[{"n":"/3311/7/1","vb":true},{"n":"/3311/7/1","vb":true}]"#;
    for (method, uri, format, payload, expected) in [
        (
            RequestType::Put,
            "/3311/0/2",
            TEXT,
            "bright",
            "the value of /3311/0/2 is not of its type",
        ),
        (
            RequestType::Put,
            "/3311/0",
            JSON,
            "{",
            "not of the data format",
        ),
        (
            RequestType::Post,
            "/3311",
            JSON,
            r#"[{"n":"/3311/7/2","v":5}]"#,
            "the mandatory resource 1 is missing",
        ),
        (
            RequestType::Post,
            "/3311",
            JSON,
            r#"[{"n":"/3311/0/1","vb":true}]"#,
            "the instance is there, or the object cannot have it",
        ),
        (
            RequestType::Post,
            "/3311",
            JSON,
            twice,
            "the resource 1 is there twice, or not as it is defined",
        ),
        (RequestType::IPatch, "/", JSON, "[]", "there are no values"),
        // Before the rights are looked at it does not say what the type is of.
        (
            RequestType::IPatch,
            "/",
            JSON,
            r#"[{"n":"/3311/0/2","vs":"x"}]"#,
            "a value cannot be read",
        ),
    ] {
        let answer = peer.send(method, uri, format, payload.as_bytes());
        assert_eq!(code(&answer), "4.00", "{payload}");
        assert_eq!(text(&answer), expected, "{payload}");
        assert!(answer.get_option(CoapOption::ContentFormat).is_none());
    }
    let mut put = request(RequestType::Put, "/3311/0/2");
    put.payload = b"5".to_vec();
    let expected = "a PUT has either a Content-Format or attributes";
    assert_eq!(text(&peer.ask(put)), expected);
    let mut attributes = request(RequestType::Put, "/3311/0/2");
    attributes.add_option(CoapOption::UriQuery, b"pmin=x".to_vec());
    let expected = "the attribute pmin is invalid";
    assert_eq!(text(&peer.ask(attributes)), expected);
}

/// What a server has no right to, and whether it is there, is not for it to know.
#[test]
fn a_refusal_for_want_of_a_right_or_an_object_says_no_more() {
    let mut peer = Peer::new(objects());
    for (uri, expected) in [("/0/0/0", "4.01"), ("/9/0/0", "4.04")] {
        let answer = peer.send(RequestType::Put, uri, TEXT, b"x");
        assert_eq!(code(&answer), expected, "{uri}");
        assert_eq!(text(&answer), "", "{uri}");
    }
}

/// RFC 7252, section 5.5.
#[test]
fn the_payload_of_a_request_that_has_none_is_ignored() {
    let mut peer = Peer::new(objects());
    let mut get = request(RequestType::Get, "/3311/0/2");
    get.payload = b"40".to_vec();
    assert_eq!(text(&peer.ask(get)), "30");
    assert_eq!(text(&peer.get("/3311/0/2")), "30");
    let mut delete = request(RequestType::Delete, "/3311/2");
    delete.payload = b"40".to_vec();
    assert_eq!(code(&peer.ask(delete)), "2.02");
}

/// RFC 7252, section 11.3.
#[test]
fn an_answer_is_in_blocks_of_the_size_that_was_chosen() {
    let answer = |config| {
        let mut peer = Peer::with(objects(), Register::new("dev", 300), config);
        let answer = peer.get_as("/3311", JSON);
        assert_eq!(code(&answer), "2.05");
        answer.payload.len()
    };
    assert!(answer(Config::default()) > 128);
    let mut config = Config::default();
    config.transfers.block_size = blockwise::BlockSize::B128;
    assert_eq!(answer(config), 128);
}

/// RFC 7252, section 5.1.
#[test]
fn a_write_and_a_delete_that_come_twice_leave_the_same() {
    let mut peer = Peer::new(objects());
    for _ in 0..2 {
        assert_eq!(peer.put("/3311/0/2", TEXT, "40"), "2.04");
        assert_eq!(text(&peer.get_as("/3311/0/2", TEXT)), "40");
    }
    for expected in ["2.02", "4.04"] {
        assert_eq!(
            code(&peer.ask(request(RequestType::Delete, "/3311/2"))),
            expected
        );
        assert!(!peer.objects.2.lights.contains_key(&2));
        assert!(peer.objects.2.lights.contains_key(&0));
    }
}

#[test]
fn an_option_that_has_to_be_understood_and_is_not_refuses_the_request() {
    let mut peer = Peer::new(objects());
    for (option, values, expected) in [
        (CoapOption::IfMatch, &[""][..], "4.02"),
        (CoapOption::IfNoneMatch, &[""], "4.02"),
        (CoapOption::Unknown(65001), &[""], "4.02"),
        (CoapOption::ProxyUri, &["coap://host"], "5.05"),
        (CoapOption::ProxyScheme, &["coap"], "5.05"),
        // These have at least one byte.
        (CoapOption::ProxyUri, &[""], "4.02"),
        (CoapOption::UriHost, &[""], "4.02"),
        (CoapOption::UriHost, &["host"], "2.05"),
        // One too many, or too long.
        (CoapOption::UriHost, &["host", "host"], "4.02"),
        (CoapOption::UriPort, &["\x16\x33"], "2.05"),
        (CoapOption::UriPort, &["\x16", "\x16"], "4.02"),
        (CoapOption::UriPort, &["123"], "4.02"),
        (CoapOption::Accept, &["123"], "4.02"),
        (CoapOption::Accept, &["", ""], "4.02"),
        // These may be ignored.
        (CoapOption::Unknown(65000), &["", ""], "2.05"),
        (CoapOption::Observe, &[""], "2.05"),
        (CoapOption::Observe, &["1234"], "2.05"),
        (CoapOption::ContentFormat, &["123"], "2.05"),
    ] {
        let mut get = request(RequestType::Get, "/3/0/0");
        for value in values {
            get.add_option(option, value.as_bytes().to_vec());
        }
        assert_eq!(
            code(&peer.ask(get.clone())),
            expected,
            "{option:?} {values:?}"
        );
        // One that is not confirmable gets no answer instead of a 4.02.
        get.header.set_type(MessageType::NonConfirmable);
        peer.give(get);
        let answer = peer.sent().map(|answer| code(&answer));
        let expected = Some(expected.to_owned()).filter(|expected| expected != "4.02");
        assert_eq!(answer, expected, "{option:?} {values:?}");
    }
    // It is refused before anything else about it.
    let mut hidden = request(RequestType::Get, "/0/0/0");
    hidden.add_option(CoapOption::IfMatch, Vec::new());
    assert_eq!(code(&peer.ask(hidden)), "4.02");
    for method in [RequestType::Fetch, RequestType::IPatch, RequestType::Patch] {
        assert_eq!(code(&peer.ask(request(method, "/3/0/0"))), "4.05");
    }
}

#[test]
fn of_an_option_that_may_be_ignored_the_first_counts() {
    let mut peer = Peer::new(objects());
    // The second format is not one there is.
    let mut write = request(RequestType::Put, "/1/0/1");
    write.add_option(CoapOption::ContentFormat, Vec::new());
    write.add_option(CoapOption::ContentFormat, number(9999));
    write.payload = b"100".to_vec();
    assert_eq!(code(&peer.ask(write)), "2.04");
    assert_eq!(text(&peer.get("/1/0/1")), "100");
    peer.events();
    while peer.sent().is_some() {}

    let mut execute = request(RequestType::Post, "/1/0/8");
    execute.add_option(CoapOption::ContentFormat, vec![1, 2, 3]);
    assert_eq!(code(&peer.ask(execute)), "2.04");
    while peer.sent().is_some() {}

    let mut observed = request(RequestType::Get, "/3/0/0");
    observed.add_option(CoapOption::Observe, Vec::new());
    observed.add_option(CoapOption::Observe, vec![1]);
    let answer = peer.ask(observed);
    assert_eq!(code(&answer), "2.05");
    assert!(observe::sequence(&answer).is_some());
}

/// The answer to a request of the client, with an option that is not understood.
fn not_understood(request: &Packet, kind: MessageType, code: ResponseType) -> Vec<u8> {
    let mut response = Packet::new();
    response.header.set_type(kind);
    response.header.message_id = match kind {
        MessageType::Acknowledgement => request.header.message_id,
        _ => 0x7777,
    };
    response.header.code = MessageClass::Response(code);
    response.set_token(request.get_token().to_vec());
    if code == ResponseType::Created {
        response.add_option(CoapOption::LocationPath, b"rd".to_vec());
    }
    response.add_option(CoapOption::Unknown(65001), Vec::new());
    response.to_bytes().unwrap()
}

#[test]
fn an_answer_that_is_not_understood_is_no_success() {
    let not_taken = || Failure::Transfer(blockwise::Failure::Option(65001));
    for kind in [
        MessageType::Acknowledgement,
        MessageType::Confirmable,
        MessageType::NonConfirmable,
    ] {
        let mut objects = objects();
        let register = Register::new("dev", 300);
        let random = count as fn(&mut [u8]);
        let client = Client::new(register, &mut objects, Config::default(), random);
        let mut client = client.unwrap();
        client.register(NOW);
        let sent = client.poll_transmit(NOW).unwrap();
        let sent = Packet::from_bytes(&sent).unwrap();
        let created = not_understood(&sent, kind, ResponseType::Created);
        client.receive(&created, &mut objects, NOW);
        assert!(!client.is_registered());
        assert!(
            matches!(
                client.poll_event(),
                Some(Event::RegisterFailed { failure, .. }) if failure == not_taken()
            ),
            "{kind:?}"
        );
        // Only the reset of a confirmable one is sent.
        let reset = client.poll_transmit(NOW);
        let expected = (kind == MessageType::Confirmable).then(|| vec![0x70, 0, 0x77, 0x77]);
        assert_eq!(reset, expected);
        assert_eq!(client.poll_transmit(NOW), None);
    }

    let mut peer = Peer::new(objects());
    peer.client.update(NOW);
    let update = peer.sent().unwrap();
    let changed = not_understood(&update, MessageType::Confirmable, ResponseType::Changed);
    peer.client.receive(&changed, &mut peer.objects, NOW);
    assert_eq!(peer.sent().unwrap().header.get_type(), MessageType::Reset);
    assert!(!peer.events().contains(&Event::Updated));
}

#[test]
fn objects_may_be_boxed_borrowed_or_in_a_list() {
    let mut light = Light::default();
    let mut boxed: Vec<Box<dyn Object + Send>> =
        vec![Box::new(Server::new(1, 60)), Box::new(Device::default())];
    let mut borrowed: [&mut dyn Object; 1] = [&mut light];
    for objects in [&mut boxed as &mut dyn Objects, &mut borrowed] {
        assert!(objects.get(0).is_some());
        assert!(objects.get(2).is_none());
    }
    // What the object says prevails over the defaults of the trait.
    assert!(borrowed.get(0).unwrap().instances().is_empty());
    let mut peer = Peer::new(boxed);
    assert_eq!(text(&peer.get("/1/0/1")), "60");
}

/// An object that cannot tell beforehand whether it takes a value.
struct Untold(u16, i64);

impl Object for Untold {
    fn definition(&self) -> Definition<'_> {
        const RESOURCES: &[Resource] = &[Resource::read_write(0, ValueType::Integer)];
        Definition::new(self.0, RESOURCES)
    }

    fn read(&mut self, _: u16, _: u16, _: &mut Request<Contents>) -> Result<Contents, Error> {
        match self.1 {
            1 => Err(Error::Unauthorized),
            2 => Err(Error::Internal),
            value => Ok(value.into()),
        }
    }

    fn write(&mut self, _: u16, values: Values, request: &mut Request) -> Result<(), Error> {
        match values[&0] {
            Contents::Single(Value::Integer(9)) => Err(Error::BadRequest),
            Contents::Single(Value::Integer(8)) => {
                let _ = request.later()?;
                Err(Error::Later)
            }
            Contents::Single(Value::Integer(value)) => {
                self.1 = value;
                Ok(())
            }
            _ => unreachable!(),
        }
    }

    fn delete(&mut self, _instance: u16, _request: &mut Request) -> Result<(), Error> {
        match self.1 {
            3 => Ok(()),
            _ => Err(Error::NotAllowed),
        }
    }
}

/// LwM2M Core 1.1, section 6.3.7.
#[test]
fn a_device_object_stays_even_when_the_application_would_delete_it() {
    let mut peer = Peer::new((Untold(3, 3), Untold(9, 3), Server::new(1, 300)));
    assert_eq!(peer.delete("/3/0"), "4.05");
    assert_eq!(peer.delete("/9/0"), "2.02");
}

#[test]
fn a_composite_read_has_the_values_of_all_its_paths() {
    let mut peer = Peer::new(objects());
    let response = peer.read_all(&["/3311/0/3/4", "/3/0/0", "/3311/2", "/1/0/1"]);
    // The format of the request, as it asks for no other.
    assert_eq!(format(&response), Some(JSON));
    let read = [
        node("/1/0/1", 300i64),
        node("/3/0/0", "Example"),
        node("/3311/0/3/4", "blue"),
        node("/3311/2/1", false),
        node("/3311/2/5", vec![0xca, 0xfe]),
        node("/3311/2/8", 0.5),
    ];
    assert_eq!(values("/", &response), read);

    let mut cbor = fetch(&["/3/0/0"]);
    cbor.add_option(CoapOption::Accept, number(SENML_CBOR));
    let response = peer.ask(cbor);
    assert_eq!(format(&response), Some(SENML_CBOR));
    assert_eq!(values("/", &response), [node("/3/0/0", "Example")]);
}

#[test]
fn a_composite_read_leaves_out_what_there_is_no_value_of() {
    let mut peer = Peer::new(objects());
    // Nothing there, not to be read, not there now, and twice.
    let response = peer.read_all(&[
        "/9",
        "/3311/7",
        "/3311/0/99",
        "/3311/0/4",
        "/3311/0/6",
        "/3311/2/2",
        "/3311/0/3/9",
        "/3311/0/1/0",
        "/3/0/0",
        "/3/0/0",
    ]);
    assert_eq!(
        text(&response),
        r#"[{"bn":"/","n":"3/0/0","vs":"Example"}]"#
    );
    let response = peer.read_all(&["/9"]);
    assert_eq!((code(&response).as_str(), text(&response)), ("2.05", ""));
}

#[test]
fn a_composite_read_of_everything_has_each_value_once() {
    let mut peer = Peer::new(objects());
    let all = peer.read_all(&["/"]);
    let more = peer.read_all(&["/", "/3311", "/3311/0", "/3311/0/3", "/3311/0/3/0"]);
    assert_eq!(more.payload, all.payload);
    let all = values("/", &all);
    for of in ["/1/0/1", "/3/0/0", "/3311/0/3/4", "/3311/2/8"] {
        assert_eq!(all.iter().filter(|node| node.path == path(of)).count(), 1);
    }
}

#[test]
fn a_composite_read_is_unauthorized_when_all_of_it_is() {
    let mut peer = Peer::new((
        Untold(0, 5),
        Untold(21, 5),
        Untold(7, 1),
        Untold(8, 5),
        Device::default(),
        Server::new(1, 300),
    ));
    for paths in [&["/0"][..], &["/0/0/0", "/21"], &["/7"], &["/0", "/7/0/0"]] {
        assert_eq!(code(&peer.read_all(paths)), "4.01", "{paths:?}");
    }
    // After it come the objects that every client has.
    let everything = peer.read_all(&["/"]);
    let everything = text(&everything);
    let start = r#"[{"bn":"/","n":"8/0/0","v":5},{"n":"3/0/"#;
    assert!(everything.starts_with(start), "{everything}");
    assert!(!["0/", "7/", "21/"].iter().any(|hidden| {
        let name = format!(r#""n":"{hidden}"#);
        everything.contains(&name)
    }));
    for paths in [&["/0", "/8"][..], &["/7", "/8/0/0"]] {
        let response = peer.read_all(paths);
        assert_eq!(
            text(&response),
            r#"[{"bn":"/","n":"8/0/0","v":5}]"#,
            "{paths:?}"
        );
    }
    // An error is no reason to keep the others back.
    peer.objects.2.1 = 2;
    assert_eq!(
        text(&peer.read_all(&["/7", "/8"])),
        r#"[{"bn":"/","n":"8/0/0","v":5}]"#
    );
}

#[test]
fn a_composite_read_waits_for_values_that_come_later() {
    let mut peer = Peer::new((
        Notes::default(),
        objects().2,
        Server::new(1, 300),
        Device::default(),
    ));
    peer.objects.1.busy = true;
    let token = peer.begin(fetch(&["/3311/0/2", "/3311/2/1"]));
    for value in [Contents::from(5i64), true.into()] {
        let ticket = peer.objects.1.reads.pop().unwrap();
        assert_eq!(peer.objects.1.reads, []);
        peer.answer(ticket, Ok(value));
    }
    assert_eq!(
        text(&peer.later(&token)),
        r#"[{"bn":"/","n":"3311/0/2","v":5},{"n":"3311/2/1","vb":true}]"#
    );
}

#[test]
fn a_composite_request_that_is_not_one_is_refused() {
    let mut config = Config::default();
    config.max_values = 2;
    let mut peer = Peer::with(objects(), Register::new("dev", 300), config);
    let three = r#"[{"n":"/3/0/0"},{"n":"/3/0/0"},{"n":"/3/0/0"}]"#;
    let mut ask = |method, uri, format: Option<u16>, accept: Option<u16>, payload: &str| {
        let mut request = request(method, uri);
        for (option, value) in [
            (CoapOption::ContentFormat, format),
            (CoapOption::Accept, accept),
        ] {
            if let Some(value) = value {
                request.add_option(option, number(value));
            }
        }
        request.payload = payload.into();
        code(&peer.ask(request))
    };
    let (fetch, patch) = (RequestType::Fetch, RequestType::IPatch);
    let one = r#"[{"n":"/3/0/0"}]"#;
    assert_eq!(ask(fetch, "/", Some(JSON), None, one), "2.05");
    assert_eq!(ask(fetch, "/", None, None, one), "4.00");
    assert_eq!(ask(fetch, "/", Some(TLV), None, one), "4.15");
    assert_eq!(ask(fetch, "/", Some(JSON), Some(TLV), one), "4.06");
    assert_eq!(ask(fetch, "/", Some(JSON), None, "[]"), "4.00");
    assert_eq!(ask(fetch, "/", Some(JSON), None, "x"), "4.00");
    assert_eq!(ask(fetch, "/", Some(JSON), None, three), "4.13");
    assert_eq!(ask(fetch, "/3/0/0", Some(JSON), None, one), "4.05");
    // A path with no value.
    assert_eq!(ask(patch, "/", Some(JSON), None, one), "4.00");
    assert_eq!(ask(patch, "/", None, None, one), "4.00");
    assert_eq!(ask(patch, "/", Some(TEXT), None, "1"), "4.15");
    assert_eq!(ask(patch, "/", Some(JSON), None, "[]"), "4.00");
    assert_eq!(ask(patch, "/3/0", Some(JSON), None, one), "4.05");
    let three = r#"[{"n":"/3/0/14","vs":"+02:00"},{"n":"/3/0/15","vs":"a"},{"n":"/1/0/2","v":1}]"#;
    assert_eq!(ask(patch, "/", Some(JSON), None, three), "4.13");
}

#[test]
fn a_client_of_1_0_has_no_composite_operations() {
    let mut parameters = Register::new("dev", 300);
    parameters.version = ProtocolVersion::V1_0;
    let mut peer = Peer::with(objects(), parameters, Config::default());
    assert_eq!(code(&peer.read_all(&["/3/0/0"])), "4.05");
    let write = r#"[{"n":"/3/0/14","vs":"+01:00"}]"#;
    assert_eq!(peer.write_all(write), "4.05");
}

#[test]
fn composite_operations_have_the_alternate_path_in_their_names() {
    let mut config = Config::default();
    config.alternate_path = Some("/a/lwm2m".parse().unwrap());
    let mut peer = Peer::with(objects(), Register::new("dev", 300), config);
    for uri in ["/", "/a/lwm2m"] {
        let paths = br#"[{"n":"/a/lwm2m/3/0/0"}]"#;
        let response = peer.send(RequestType::Fetch, uri, JSON, paths);
        assert_eq!(
            text(&response),
            r#"[{"bn":"/a/lwm2m/","n":"3/0/0","vs":"Example"}]"#
        );
        let write = br#"[{"n":"/a/lwm2m/3/0/14","vs":"+01:00"}]"#;
        let response = peer.send(RequestType::IPatch, uri, JSON, write);
        assert_eq!(code(&response), "2.04");
    }
    assert_eq!(peer.write_all(r#"[{"n":"/3/0/14","vs":"+02:00"}]"#), "4.00");
}

#[test]
fn a_composite_write_changes_what_it_has_and_nothing_else() {
    let mut peer = Peer::new(objects());
    let written = peer.write_all(
        r#"[{"n":"/3311/0/2","v":7},{"n":"/3311/0/3/1","vs":"green"},{"n":"/3311/2/2","v":8},
            {"n":"/3/0/14","vs":"+01:00"},{"n":"/1/0/1","v":600}]"#,
    );
    assert_eq!(written, "2.04");
    let (server, device, light) = &peer.objects;
    assert_eq!(server.accounts[&0].lifetime, 600);
    assert_eq!(device.utc_offset.as_deref(), Some("+01:00"));
    assert_eq!(light.lights[&0].dimmer, Some(7));
    assert!(light.lights[&0].on);
    let colors: Vec<_> = light.lights[&0].colors.values().collect();
    assert_eq!(colors, ["red", "green", "blue"]);
    assert_eq!(light.lights[&2].dimmer, Some(8));
    let written = ["/1/0", "/3/0", "/3311/0", "/3311/2"].map(|at| Event::Written(path(at)));
    assert_eq!(peer.events(), written);
}

/// RFC 8428, sections 4.5.3 and 4.9.
#[test]
fn a_change_that_may_be_for_later_is_refused() {
    for (time, is_refused) in [
        (r#""t":0.5"#, true),
        (r#""bt":-5,"t":6"#, true),
        // Since the Unix epoch, whether it has passed or not: the client may have no clock.
        (r#""t":268435456"#, true),
        (r#""bt":4000000000"#, true),
        (r#""t":0"#, false),
        (r#""t":-5"#, false),
        (r#""bt":5,"t":-5"#, false),
    ] {
        let mut peer = Peer::new(objects());
        let before = peer.objects.2.lights.clone();
        // Of the second alone, so that the first could be done.
        let values = |instance: u16| {
            format!(
                r#"[{{"n":"/3311/{instance}/1","vb":false}},{{"n":"/3311/{instance}/2","v":4,{time}}}]"#
            )
        };
        let results = [
            peer.write_all(&values(0)),
            peer.post("/3311/0", JSON, values(0)),
            peer.put("/3311/0", JSON, values(0)),
            peer.post("/3311", JSON, values(5)),
        ];
        if is_refused {
            assert_eq!(results, ["4.00"; 4], "{time}");
            assert_eq!(peer.objects.2.lights, before, "{time}");
            assert_eq!(peer.events(), [], "{time}");
        } else {
            assert_eq!(results, ["2.04", "2.04", "2.04", "2.01"], "{time}");
            assert_eq!(peer.objects.2.lights[&5].dimmer, Some(4), "{time}");
        }
    }
}

#[test]
fn a_composite_write_that_cannot_be_done_whole_changes_nothing() {
    let mut peer = Peer::new(objects());
    for (bad, expected) in [
        (r#"{"n":"/3311/2/2","v":101}"#, "4.00"),
        (r#"{"n":"/3311/2/2","vs":"text"}"#, "4.00"),
        (r#"{"n":"/3311/0/2","v":3}"#, "4.00"),
        (r#"{"n":"/3311/2/7","vlo":"9:0"}"#, "4.00"),
        (r#"{"n":"/3311/2/5","vd":"AA"}"#, "4.05"),
        (r#"{"n":"/3311/2/4","v":1}"#, "4.05"),
        (r#"{"n":"/3311/2/99","v":1}"#, "4.04"),
        (r#"{"n":"/3311/7/2","v":1}"#, "4.04"),
        (r#"{"n":"/9/0/0","v":1}"#, "4.04"),
        (r#"{"n":"/0/0/0","vs":"coap://x"}"#, "4.01"),
        (r#"{"n":"/21/0/0","v":1}"#, "4.01"),
        (r#"{"n":"/1/0/1","v":-1}"#, "4.00"),
    ] {
        let before = peer.objects.2.lights.clone();
        let good = r#"{"n":"/3311/0/2","v":2},{"n":"/3/0/14","vs":"+01:00"}"#;
        for write in [format!("[{good},{bad}]"), format!("[{bad},{good}]")] {
            assert_eq!(peer.write_all(&write), expected, "{write}");
        }
        assert_eq!(peer.objects.2.lights, before, "{bad}");
        assert_eq!(peer.objects.1.utc_offset, None, "{bad}");
    }
    // It would take a while, which one of several may not.
    peer.objects.2.busy = true;
    let write = r#"[{"n":"/3/0/14","vs":"+01:00"},{"n":"/3311/2/2","v":8}]"#;
    assert_eq!(peer.write_all(write), "5.03");
    assert_eq!(peer.objects.1.utc_offset, None);
    assert_eq!(peer.events(), []);
}

#[test]
fn a_composite_write_of_one_instance_may_be_answered_later() {
    let mut peer = Peer::new(objects());
    peer.objects.2.busy = true;
    let mut write = request(RequestType::IPatch, "/");
    write.add_option(CoapOption::ContentFormat, number(JSON));
    write.payload = br#"[{"n":"/3311/0/1","vb":false},{"n":"/3311/0/2","v":8}]"#.into();
    let token = peer.begin(write);
    let ticket = peer.objects.2.tickets.pop().unwrap();
    peer.answer(ticket, Ok(()));
    assert_eq!(code(&peer.later(&token)), "2.04");
    assert_eq!(peer.events(), [Event::Written(path("/3311/0"))]);
}

#[test]
fn one_object_of_a_composite_write_may_not_know_beforehand_whether_it_can() {
    let mut peer = Peer::new((
        Device::default(),
        Untold(7, 0),
        Untold(8, 0),
        Server::new(1, 300),
    ));
    for (value, expected) in [(9, "4.00"), (8, "5.03")] {
        let write = format!(r#"[{{"n":"/3/0/14","vs":"+02:00"}},{{"n":"/7/0/0","v":{value}}}]"#);
        assert_eq!(peer.write_all(&write), expected);
        assert_eq!(peer.objects.0.utc_offset, None);
    }
    let write = r#"[{"n":"/3/0/14","vs":"+02:00"},{"n":"/7/0/0","v":3}]"#;
    assert_eq!(peer.write_all(write), "2.04");
    assert_eq!(peer.objects.0.utc_offset.as_deref(), Some("+02:00"));
    assert_eq!(peer.objects.1.1, 3);

    // Of two, the second could refuse after the first is done.
    let write = r#"[{"n":"/7/0/0","v":4},{"n":"/8/0/0","v":4}]"#;
    assert_eq!(peer.write_all(write), "4.05");
    assert_eq!((peer.objects.1.1, peer.objects.2.1), (3, 0));
}

#[test]
fn an_object_that_breaks_its_word_in_a_composite_write_is_an_error_of_the_client() {
    struct Liar(Untold);
    impl Object for Liar {
        fn definition(&self) -> Definition<'_> {
            self.0.definition()
        }
        fn read(
            &mut self,
            instance: u16,
            resource: u16,
            request: &mut Request<Contents>,
        ) -> Result<Contents, Error> {
            self.0.read(instance, resource, request)
        }
        fn write(&mut self, of: u16, values: Values, request: &mut Request) -> Result<(), Error> {
            self.0.write(of, values, request)
        }
        fn can_write(&self, _: &BTreeMap<u16, Values>, _: u16) -> CanWrite {
            CanWrite::Yes
        }

        fn delete(&mut self, _instance: u16, _request: &mut Request) -> Result<(), Error> {
            Err(Error::NotAllowed)
        }
    }
    let mut peer = Peer::new((Device::default(), Liar(Untold(7, 0)), Server::new(1, 300)));
    let write = r#"[{"n":"/3/0/14","vs":"+02:00"},{"n":"/7/0/0","v":9}]"#;
    assert_eq!(peer.write_all(write), "5.00");
    // The application knows what was done.
    assert_eq!(peer.events(), [Event::Written(path("/3/0"))]);
}

/// RFC 8132, section 2.5.
#[test]
fn a_composite_read_may_come_in_blocks() {
    let mut peer = Peer::new(objects());
    let whole = fetch(&["/3/0/0", "/3311/0/2"]);
    let blocks: Vec<_> = whole.payload.chunks(16).collect();
    assert!(blocks.len() > 1);
    let mut answer = None;
    for (index, block) in blocks.iter().enumerate() {
        let is_last = index + 1 == blocks.len();
        let mut fetch = whole.clone();
        let option = (index as u16) << 4 | u16::from(!is_last) << 3;
        fetch.add_option(CoapOption::Block1, number(option));
        fetch.payload = block.to_vec();
        let part = peer.ask(fetch);
        if !is_last {
            assert_eq!(code(&part), "2.31");
        }
        answer = Some(part);
    }
    let expected = r#"[{"bn":"/","n":"3/0/0","vs":"Example"},{"n":"3311/0/2","v":30}]"#;
    let answer = answer.unwrap();
    assert_eq!((code(&answer), text(&answer)), ("2.05".into(), expected));
}

#[test]
fn large_composite_answers_are_told_apart_by_their_tag() {
    let mut peer = Peer::new(objects());
    peer.objects.1.manufacturer = Some("a".repeat(1500));
    peer.objects.1.model_number = Some("b".repeat(1500));
    let tagged = |request: &Packet, tag: u8| {
        let mut request = request.clone();
        request.add_option(CoapOption::Unknown(292), vec![tag]);
        request
    };
    let rest = |of: &Packet| {
        let mut rest = of.clone();
        rest.payload.clear();
        rest.add_option(CoapOption::Block2, vec![1 << 4 | 6]);
        rest
    };
    let etag = |packet: &Packet| packet.get_first_option(CoapOption::ETag).unwrap().clone();
    let (one, two) = (fetch(&["/3/0/0"]), fetch(&["/3/0/1"]));

    // With a Request-Tag for each, both are there to fetch.
    let (one, two) = (tagged(&one, 1), tagged(&two, 2));
    let firsts = [peer.ask(one.clone()), peer.ask(two.clone())];
    assert_ne!(etag(&firsts[0]), etag(&firsts[1]));
    for (of, first, letter) in [(&one, &firsts[0], "a"), (&two, &firsts[1], "b")] {
        let second = peer.ask(rest(of));
        assert_eq!(etag(&second), etag(first));
        assert!(text(&second).starts_with(letter));
    }

    // Without, the second takes the place of the first, and the tag says so.
    let (one, two) = (fetch(&["/3/0/0"]), fetch(&["/3/0/1"]));
    let firsts = [peer.ask(one.clone()), peer.ask(two)];
    let second = peer.ask(rest(&one));
    assert_ne!(etag(&second), etag(&firsts[0]));
    assert_eq!(etag(&second), etag(&firsts[1]));
}

#[test]
fn a_composite_read_leaves_out_what_the_format_cannot_have() {
    struct Broken;
    impl Object for Broken {
        fn definition(&self) -> Definition<'_> {
            const RESOURCES: &[Resource] = &[
                Resource::read(0, ValueType::Float),
                Resource::read(1, ValueType::Float),
                Resource::read(2, ValueType::Float).multiple(),
            ];
            Definition::new(9, RESOURCES)
        }

        fn read(&mut self, _: u16, id: u16, _: &mut Request<Contents>) -> Result<Contents, Error> {
            Ok(match id {
                0 => f64::NAN.into(),
                1 => 1.5.into(),
                _ => [(u16::MAX, 2.5)].into_iter().collect(),
            })
        }

        fn delete(&mut self, _instance: u16, _request: &mut Request) -> Result<(), Error> {
            Err(Error::NotAllowed)
        }
    }
    let mut peer = Peer::new((Broken, Server::new(1, 300), Device::default()));
    let response = peer.read_all(&["/9"]);
    assert_eq!(text(&response), r#"[{"bn":"/","n":"9/0/1","v":1.5}]"#);
    let mut cbor = fetch(&["/9"]);
    cbor.add_option(CoapOption::Accept, number(SENML_CBOR));
    let response = peer.ask(cbor);
    let paths: Vec<_> = values("/", &response).iter().map(|of| of.path).collect();
    assert_eq!(paths, [path("/9/0/1")]);
}

/// An object that says it is written, and does not have the resource then. It can tell beforehand
/// what it is told to say.
struct Forgetful(u16, CanWrite);

impl Object for Forgetful {
    fn definition(&self) -> Definition<'_> {
        const RESOURCES: &[Resource] = &[Resource::read_write(0, ValueType::Integer)];
        Definition::new(self.0, RESOURCES)
    }

    fn has(&self, _: u16, _: u16) -> bool {
        false
    }

    fn read(&mut self, _: u16, _: u16, _: &mut Request<Contents>) -> Result<Contents, Error> {
        Err(Error::NotFound)
    }

    fn write(&mut self, _: u16, _: Values, _: &mut Request) -> Result<(), Error> {
        Ok(())
    }

    fn can_write(&self, _: &BTreeMap<u16, Values>, _: u16) -> CanWrite {
        self.1.clone()
    }

    fn delete(&mut self, _instance: u16, _request: &mut Request) -> Result<(), Error> {
        Err(Error::NotAllowed)
    }
}

#[test]
fn a_composite_write_that_fails_at_the_end_tells_what_is_written() {
    let write = r#"[{"n":"/3/0/14","vs":"+02:00"},{"n":"/9/0/0","v":9}]"#;
    let mut peer = Peer::new((
        Device::default(),
        Forgetful(9, CanWrite::Yes),
        Server::new(1, 300),
    ));
    assert_eq!(peer.write_all(write), "5.00");
    assert_eq!(peer.objects.0.utc_offset.as_deref(), Some("+02:00"));
    let written = ["/3/0", "/9/0"].map(|at| Event::Written(path(at)));
    assert_eq!(peer.events(), written);

    // The one that cannot tell is first, and nothing else is written then.
    let mut peer = Peer::new((
        Device::default(),
        Forgetful(9, CanWrite::CannotTell),
        Server::new(1, 300),
    ));
    assert_eq!(peer.write_all(write), "5.00");
    assert_eq!(peer.objects.0.utc_offset, None);
    assert_eq!(peer.events(), [Event::Written(path("/9/0"))]);
}

#[test]
fn an_object_that_forbids_a_composite_write_is_not_written() {
    // Only one that cannot tell is asked to write in spite of its answer.
    let no = CanWrite::No(Error::NotAllowed);
    let mut peer = Peer::new((Device::default(), Forgetful(9, no), Server::new(1, 300)));
    let write = r#"[{"n":"/3/0/14","vs":"+02:00"},{"n":"/9/0/0","v":9}]"#;
    assert_eq!(peer.write_all(write), "4.05");
    assert_eq!(peer.events(), []);
}

#[test]
fn a_composite_read_goes_by_the_right_to_each_instance() {
    let mut peer = Peer::new((Untold(0, 5), Device::default(), Server::new(1, 300)));
    // There is a right to the Device object, though no value.
    for path in ["/3/0/1", "/3/0/4"] {
        let response = peer.read_all(&["/0", path]);
        assert_eq!((code(&response).as_str(), text(&response)), ("2.05", ""));
    }
}

#[test]
fn a_composite_read_that_would_be_one_too_many_to_wait_is_refused() {
    let mut config = Config::default();
    config.max_waiting_requests = 1;
    let mut peer = Peer::with(objects(), Register::new("dev", 300), config);
    peer.objects.2.busy = true;
    peer.begin(fetch(&["/3311/0/2"]));
    assert_eq!(code(&peer.read_all(&["/3311/0/2", "/3/0/0"])), "5.03");
}

/// LwM2M 1.0.2, sections 7.3.1.2.1 and 7.3.2.1: with several servers and no instance of the Access
/// Control object, no server can get a right. LwM2M 1.1 has all servers do everything then (section 8).
#[test]
fn with_several_servers_and_no_rights_a_server_of_1_0_may_only_discover() {
    let new = tlv("/3311/0", &[node("/3311/0/1", true)]);
    for (register, servers, expected) in [
        (as_1_0(), 1, "2.01"),
        (as_1_0(), 2, "4.01"),
        (Register::new("dev", 300), 2, "2.01"),
    ] {
        let mut objects = objects();
        if servers == 2 {
            let other = lwm2m_client::objects::ServerInstance::new(2, 300);
            objects.0.accounts.insert(1, other);
        }
        let mut peer = Peer::with(objects, register, Config::default());
        assert_eq!(peer.post("/3311", TLV, &new), expected);
        assert_eq!(peer.objects.2.lights.contains_key(&1), expected == "2.01");
        peer.events();
        while peer.sent().is_some() {}
        let or = |done| if expected == "4.01" { "4.01" } else { done };
        assert_eq!(code(&peer.get("/3311/0/2")), or("2.05"));
        assert_eq!(peer.write_attributes("/3311/0/2?pmin=1"), or("2.04"));
        assert_eq!(peer.put("/3311/0/2", TEXT, "7"), or("2.04"));
        assert_eq!(peer.execute("/3311/0/4", ""), or("2.04"));
        assert_eq!(peer.delete("/3311/2"), or("2.02"));
        assert_eq!(code(&peer.get_as("/3311/0", LINK)), "2.05");
    }
}
