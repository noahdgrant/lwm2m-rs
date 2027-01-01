//! Which server may do what, with the Access Control object: a client for each server, and one set
//! of objects.

use std::{
    cell::{Cell, RefCell},
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

use lwm2m_client::{
    CanWrite, Client, Config, Contents, Definition, Error, Event, Object, Objects, Request,
    Resource, SendValuesError, Ticket, Values,
    objects::{
        AccessControl, AccessControlInstance as Rights, AccessRights, Device, Server,
        ServerInstance,
    },
};
use lwm2m_core::{
    arguments::Arguments,
    coap::{CoapOption, MessageClass, MessageType, Packet, RequestType, ResponseType},
    data::{DataFormat, DecodeOptions, Node, Value, ValueType},
    observe::{self, Action},
    path::Path,
    registration::{ProtocolVersion, Register},
};

const START: Duration = Duration::from_secs(1000);

const LINK: u16 = 40;
const TEXT: u16 = 0;
const JSON: u16 = 110;
const TLV: u16 = 11542;

const READ: AccessRights = AccessRights::READ;
const WRITE: AccessRights = AccessRights::WRITE;
const EXECUTE: AccessRights = AccessRights::EXECUTE;
const DELETE: AccessRights = AccessRights::DELETE;
const CREATE: AccessRights = AccessRights::CREATE;
const NONE: AccessRights = AccessRights::NONE;

/// Lights, which note what gets to them.
#[derive(Default)]
struct Lights {
    levels: BTreeMap<u16, i64>,
    calls: RefCell<BTreeSet<&'static str>>,
    /// Whether a Create is answered later.
    busy: bool,
    tickets: Vec<Ticket>,
    reads: Vec<Ticket<Contents>>,
}

#[cfg(feature = "firmware-update")]
const IMAGE: u16 = 6;

const LIGHTS: Definition<'static> = Definition::new(
    3311,
    &[
        Resource::read_write(1, ValueType::Integer).mandatory(),
        Resource::execute(2),
        Resource::read(3, ValueType::Integer),
        Resource::read_write(4, ValueType::Integer).multiple(),
        #[cfg(feature = "firmware-update")]
        Resource::write(IMAGE, ValueType::Opaque).in_pieces(),
    ],
)
.multiple();

impl Lights {
    fn note(&self, call: &'static str) {
        self.calls.borrow_mut().insert(call);
    }

    fn take(&mut self, instance: u16, mut values: Values) {
        if let Some(Contents::Single(Value::Integer(level))) = values.remove(&1) {
            self.levels.insert(instance, level);
        }
    }
}

impl Object for Lights {
    fn definition(&self) -> Definition<'_> {
        LIGHTS
    }

    fn instances(&self) -> Vec<u16> {
        self.levels.keys().copied().collect()
    }

    fn has(&self, _: u16, resource: u16) -> bool {
        resource <= 4
    }

    #[cfg(feature = "firmware-update")]
    fn write_piece(
        &mut self,
        _: u16,
        _: u16,
        _: lwm2m_client::Piece,
        _: &mut Request,
    ) -> Result<(), Error> {
        self.note("write_piece");
        Ok(())
    }

    #[cfg(feature = "firmware-update")]
    fn write_ended(&mut self, _: u16, _: u16, _: u16) {
        self.note("write_ended");
    }

    // For a Discover, which takes no right.
    fn resource_instances(
        &mut self,
        _: u16,
        _: u16,
        _: &mut Request<Contents>,
    ) -> Result<Vec<u16>, Error> {
        Ok(vec![0])
    }

    fn read(
        &mut self,
        instance: u16,
        resource: u16,
        request: &mut Request<Contents>,
    ) -> Result<Contents, Error> {
        self.note("read");
        if self.busy {
            self.reads.push(request.later()?);
            return Err(Error::Later);
        }
        Ok(match resource {
            4 => Contents::Multiple(BTreeMap::from([(0, 7.into())])),
            _ => self.levels[&instance].into(),
        })
    }

    fn write(&mut self, instance: u16, values: Values, _: &mut Request) -> Result<(), Error> {
        self.note("write");
        self.take(instance, values);
        Ok(())
    }

    fn can_write(&self, _: &BTreeMap<u16, Values>, _: u16) -> CanWrite {
        self.note("can_write");
        CanWrite::Yes
    }

    fn replace(&mut self, instance: u16, values: Values, _: &mut Request) -> Result<(), Error> {
        self.note("replace");
        self.take(instance, values);
        Ok(())
    }

    fn execute(&mut self, _: u16, _: u16, _: &Arguments, _: &mut Request) -> Result<(), Error> {
        self.note("execute");
        Ok(())
    }

    fn create(
        &mut self,
        instances: BTreeMap<u16, Values>,
        request: &mut Request,
    ) -> Result<(), Error> {
        self.note("create");
        for (instance, values) in instances {
            self.levels.insert(instance, 0);
            self.take(instance, values);
        }
        if self.busy {
            self.tickets.push(request.later()?);
            return Err(Error::Later);
        }
        Ok(())
    }

    fn delete(&mut self, instance: u16, _: &mut Request) -> Result<(), Error> {
        self.note("delete");
        self.levels.remove(&instance);
        Ok(())
    }
}

/// The objects of a device that has an account of each of three servers.
struct Things {
    server: Server,
    device: Device,
    lights: Lights,
    /// An application need not have it.
    access: Option<AccessControl>,
}

impl Objects for Things {
    fn get(&mut self, index: usize) -> Option<&mut dyn Object> {
        match index {
            0 => Some(&mut self.server),
            1 => Some(&mut self.device),
            2 => Some(&mut self.lights),
            3 => Some(self.access.as_mut()?),
            _ => None,
        }
    }
}

/// Not random, but different each time, and the same in every run of a test.
fn count(bytes: &mut [u8]) {
    std::thread_local!(static NEXT: Cell<u32> = const { Cell::new(1) });
    let next = NEXT.replace(NEXT.get() + 1).to_be_bytes();
    bytes[..4].copy_from_slice(&next);
}

type TestClient = Client<fn(&mut [u8])>;

/// A device with a client for each of its servers, seen from these. A server is called by its Short
/// Server ID here, from 1 on.
struct World {
    things: Things,
    clients: Vec<TestClient>,
    now: Duration,
    message_id: u16,
    /// What a server got with an answer and is no part of it.
    others: Vec<Packet>,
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

/// The code, such as `4.04`.
fn code(packet: &Packet) -> String {
    packet.header.get_code()
}

fn path(text: &str) -> Path {
    text.parse().unwrap()
}

/// The paths and the numbers in an answer, as in `/3311/0/1=5`.
fn values(answer: &Packet) -> Vec<String> {
    // Without a value.
    if answer.payload.is_empty() {
        return Vec::new();
    }
    let kind = |_, _| Some(ValueType::Integer);
    let format = DataFormat::SenmlJson;
    let nodes = format.decode(Path::Root, &answer.payload, DecodeOptions::default(), kind);
    let text = |node: Node| match node.value {
        Value::Integer(number) => format!("{}={number}", node.path),
        other => format!("{}={other:?}", node.path),
    };
    nodes.unwrap().into_iter().map(text).collect()
}

/// Lights 0, 1 and 2, and what `access` says of them.
fn things(access: impl IntoIterator<Item = Rights>) -> Things {
    let mut server = Server::default();
    for id in 1..=3 {
        // A lifetime of 0 is without an end, so that no Update comes between.
        let mut account = ServerInstance::new(id, 0);
        account.mute_send = Some(false);
        server.accounts.insert(id - 1, account);
    }
    let mut control = AccessControl::default();
    for rights in access {
        control.put(rights);
    }
    let lights = Lights {
        levels: BTreeMap::from([(0, 10), (1, 11), (2, 12)]),
        ..Lights::default()
    };
    Things {
        server,
        device: Device::default(),
        lights,
        access: Some(control),
    }
}

impl World {
    fn new(access: impl IntoIterator<Item = Rights>) -> Self {
        Self::with(things(access), ProtocolVersion::V1_1)
    }

    fn with(things: Things, version: ProtocolVersion) -> Self {
        Self::configured(things, version, Config::default())
    }

    fn configured(mut things: Things, version: ProtocolVersion, config: Config) -> Self {
        let mut clients = Vec::new();
        for instance in things.server.accounts.clone().into_keys() {
            let mut config = config.clone();
            config.server_instance = instance;
            let mut parameters = Register::new("dev", 0);
            parameters.version = version;
            let random = count as fn(&mut [u8]);
            let client = Client::new(parameters, &mut things, config, random);
            clients.push(client.unwrap());
        }
        let mut world = Self {
            things,
            clients,
            now: START,
            message_id: 0,
            others: Vec::new(),
        };
        for server in 1..=world.clients.len() {
            world.client(server).register(START);
            assert_eq!(world.sent(server).len(), 0);
            assert_eq!(world.events(server), [Event::Registered]);
        }
        world
    }

    fn client(&mut self, server: usize) -> &mut TestClient {
        &mut self.clients[server - 1]
    }

    fn access(&mut self) -> &mut AccessControl {
        self.things.access.as_mut().unwrap()
    }

    fn receive(&mut self, server: usize, packet: &Packet) {
        let datagram = packet.to_bytes().unwrap();
        self.clients[server - 1].receive(&datagram, &mut self.things, self.now);
    }

    /// What a server gets, but for the requests of the interface it registers with, which it
    /// accepts, and acknowledgements.
    fn sent(&mut self, server: usize) -> Vec<Packet> {
        let mut sent = Vec::new();
        while let Some(datagram) = self.clients[server - 1].poll_transmit(self.now) {
            let packet = Packet::from_bytes(&datagram).unwrap();
            let is_request = matches!(packet.header.code, MessageClass::Request(_));
            if packet.header.get_type() == MessageType::Confirmable {
                let mut reply = Packet::new();
                reply.header.set_type(MessageType::Acknowledgement);
                reply.header.message_id = packet.header.message_id;
                reply.header.code = MessageClass::Empty;
                if is_request {
                    let created = code(&packet) == "0.02"
                        && packet.get_option(CoapOption::UriQuery).is_some();
                    reply.set_token(packet.get_token().to_vec());
                    reply.header.code = MessageClass::Response(if created {
                        reply.add_option(CoapOption::LocationPath, b"rd".to_vec());
                        ResponseType::Created
                    } else {
                        ResponseType::Changed
                    });
                }
                self.receive(server, &reply);
            }
            if !is_request && packet.header.code != MessageClass::Empty {
                sent.push(packet);
            }
        }
        sent
    }

    fn events(&mut self, server: usize) -> Vec<Event> {
        let client = self.client(server);
        std::iter::from_fn(|| client.poll_event()).collect()
    }

    /// Tells the clients of the other servers what this one did, as an `Endpoint` does. Returns
    /// what there was but for its registration.
    fn tell(&mut self, server: usize) -> Vec<Event> {
        let mut events = self.events(server);
        events.retain(|event| *event != Event::Updated);
        for event in &events {
            if let Event::Written(path) | Event::Created(path) | Event::Deleted(path) = event {
                for (index, other) in self.clients.iter_mut().enumerate() {
                    if index + 1 != server {
                        other.values_changed(*path, &mut self.things, self.now);
                        other.objects_changed(&mut self.things, self.now);
                    }
                }
            }
        }
        events
    }

    fn ask(&mut self, server: usize, mut request: Packet) -> Packet {
        self.message_id += 1;
        request.header.message_id = self.message_id;
        request.set_token(self.message_id.to_be_bytes().to_vec());
        self.receive(server, &request);
        let mut sent = self.sent(server);
        assert!(!sent.is_empty(), "no answer to {request:?}");
        let answer = sent.remove(0);
        self.others = sent;
        assert_eq!(answer.get_token(), request.get_token());
        answer
    }

    fn get(&mut self, server: usize, uri: &str) -> Packet {
        let mut get = request(RequestType::Get, uri);
        get.add_option(CoapOption::Accept, number(JSON));
        self.ask(server, get)
    }

    fn send(&mut self, server: usize, method: RequestType, uri: &str, json: &str) -> String {
        let mut send = request(method, uri);
        send.add_option(CoapOption::ContentFormat, number(JSON));
        send.payload = json.into();
        code(&self.ask(server, send))
    }

    fn put(&mut self, server: usize, uri: &str, json: &str) -> String {
        self.send(server, RequestType::Put, uri, json)
    }

    fn post(&mut self, server: usize, uri: &str, json: &str) -> String {
        self.send(server, RequestType::Post, uri, json)
    }

    fn plain(&mut self, server: usize, method: RequestType, uri: &str) -> String {
        code(&self.ask(server, request(method, uri)))
    }

    fn fetch(&mut self, server: usize, paths: &[&str]) -> Packet {
        let paths: Vec<_> = paths.iter().copied().map(path).collect();
        let mut fetch = request(RequestType::Fetch, "/");
        fetch.add_option(CoapOption::ContentFormat, number(JSON));
        fetch.payload = DataFormat::SenmlJson.encode_paths(None, &paths).unwrap();
        self.ask(server, fetch)
    }

    /// Observes a path, and gives the first answer.
    fn observe(&mut self, server: usize, uri: &str) -> Packet {
        let mut get = request(RequestType::Get, uri);
        get.add_option(CoapOption::Accept, number(JSON));
        observe::set_action(&mut get, Action::Register);
        let answer = self.ask(server, get);
        self.events(server);
        answer
    }

    /// The same for several paths in one observation.
    fn observe_composite(&mut self, server: usize, paths: &[&str]) -> Packet {
        let paths: Vec<_> = paths.iter().copied().map(path).collect();
        let mut fetch = request(RequestType::Fetch, "/");
        fetch.add_option(CoapOption::ContentFormat, number(JSON));
        observe::set_action(&mut fetch, Action::Register);
        fetch.payload = DataFormat::SenmlJson.encode_paths(None, &paths).unwrap();
        let answer = self.ask(server, fetch);
        self.events(server);
        answer
    }

    /// Has the device change a light, and gives what a server is notified of.
    fn light(&mut self, instance: u16, level: i64, server: usize) -> Vec<Packet> {
        // What is sent leaves room for the next.
        self.light_after(Duration::from_secs(300), instance, level, server)
    }

    fn light_after(
        &mut self,
        time: Duration,
        instance: u16,
        level: i64,
        server: usize,
    ) -> Vec<Packet> {
        self.now += time;
        self.things.lights.levels.insert(instance, level);
        let changed = Path::Resource(3311, instance, 1);
        for client in &mut self.clients {
            client.handle_timeout(&mut self.things, self.now);
            client.values_changed(changed, &mut self.things, self.now);
        }
        self.sent(server)
    }
}

/// A light that server 1 owns, and server 2 has these rights to.
fn shared(instance: u16, rights: AccessRights) -> Rights {
    Rights::new(3311, instance, 1).grant(2, rights)
}

const LEVEL: &str = r#"[{"n":"/3311/0/1","v":50}]"#;

/// Everything there is but `without`.
fn all_but(without: AccessRights) -> AccessRights {
    let all = READ | WRITE | EXECUTE | DELETE | CREATE;
    AccessRights::from_bits(all.bits() & !without.bits())
}

#[test]
fn each_operation_on_an_instance_takes_its_right_and_no_other() {
    use RequestType::{Delete, Get, Post, Put};
    type Operation = fn(&mut World) -> String;
    let operations: [(&str, AccessRights, Operation); 14] = [
        ("Read of an instance", READ, |w| code(&w.get(2, "/3311/0"))),
        ("Read of a resource", READ, |w| code(&w.get(2, "/3311/0/1"))),
        ("Read of a resource instance", READ, |w| {
            code(&w.get(2, "/3311/0/4/0"))
        }),
        ("Read with no format", READ, |w| {
            w.plain(2, Get, "/3311/0/1")
        }),
        ("Observe", READ, |w| code(&w.observe(2, "/3311/0/1"))),
        ("Write-Attributes", READ, |w| {
            w.plain(2, Put, "/3311/0?pmin=5")
        }),
        ("Write-Attributes of a resource", READ, |w| {
            w.plain(2, Put, "/3311/0/1?pmin=5")
        }),
        ("Read-Composite", READ, |w| {
            code(&w.fetch(2, &["/3311/0/1"]))
        }),
        ("Replace of an instance", WRITE, |w| {
            w.put(2, "/3311/0", LEVEL)
        }),
        ("Replace of a resource", WRITE, |w| {
            w.put(2, "/3311/0/1", LEVEL)
        }),
        ("Partial update", WRITE, |w| w.post(2, "/3311/0", LEVEL)),
        ("Write-Composite", WRITE, |w| {
            w.send(2, RequestType::IPatch, "/", LEVEL)
        }),
        ("Execute", EXECUTE, |w| w.plain(2, Post, "/3311/0/2")),
        ("Delete", DELETE, |w| w.plain(2, Delete, "/3311/0")),
    ];
    for (name, right, operation) in operations {
        let mut world = World::new([shared(0, right)]);
        let answer = operation(&mut world);
        assert!(answer.starts_with("2."), "{name} with the right: {answer}");

        let mut world = World::new([shared(0, all_but(right))]);
        assert_eq!(operation(&mut world), "4.01", "{name} without the right");
        assert_eq!(world.things.lights.calls.take(), BTreeSet::new(), "{name}");
        assert_eq!(world.events(2), [], "{name}");
    }
}

#[test]
fn rights_are_those_of_the_server_then_those_of_the_owner_then_the_default() {
    let level = |rights: Rights, server| {
        let mut world = World::new([rights]);
        code(&world.get(server, "/3311/0/1"))
    };
    let of = |owner| Rights::new(3311, 0, owner);
    // Its own count, also when they are none.
    assert_eq!(level(of(1).grant(2, READ), 2), "2.05");
    assert_eq!(level(of(1).grant(2, NONE).grant(0, READ), 2), "4.01");
    // The owner has all unless it has its own.
    assert_eq!(level(of(2), 2), "2.05");
    assert_eq!(level(of(2).grant(0, NONE), 2), "2.05");
    assert_eq!(level(of(2).grant(2, WRITE), 2), "4.01");
    // The default is for all others.
    assert_eq!(level(of(1).grant(0, READ), 2), "2.05");
    assert_eq!(level(of(1).grant(0, WRITE), 2), "4.01");
    assert_eq!(level(of(1).grant(3, READ), 2), "4.01");
    // An instance that nothing is said of is nobody's.
    let other = Rights::new(3311, 1, 1);
    assert_eq!(level(other.clone(), 1), "4.01");
    assert_eq!(level(other.grant(1, READ), 1), "4.01");
}

#[test]
fn a_server_without_the_right_learns_whether_there_is_an_instance_and_no_more() {
    let mut world = World::new([shared(0, NONE)]);
    assert_eq!(code(&world.get(2, "/3311/9")), "4.04");
    assert_eq!(code(&world.get(2, "/3311/0/9")), "4.01");
    // It is refused before the object is asked whether that can be done at all.
    assert_eq!(world.put(2, "/3311/0/3", "[]"), "4.01");
    // An Execute of what cannot be executed too.
    assert_eq!(world.plain(2, RequestType::Post, "/3311/0/1"), "4.01");
    let mut discover = request(RequestType::Get, "/3311/0");
    discover.add_option(CoapOption::Accept, number(LINK));
    let answer = world.ask(2, discover);
    let links = "</3311/0>,</3311/0/1>,</3311/0/2>,</3311/0/3>,</3311/0/4>;dim=1";
    assert_eq!(std::str::from_utf8(&answer.payload).unwrap(), links);
}

#[test]
fn an_execute_of_an_instance_is_refused_for_the_right_before_it_is_for_the_target() {
    let mut world = World::new([shared(0, all_but(EXECUTE)), shared(1, EXECUTE)]);
    for (uri, expected) in [
        ("/3311/0", "4.01"),
        ("/3311/0/4/0", "4.01"),
        // Whether the object has such a resource.
        ("/3311/0/9", "4.01"),
        ("/3311/1", "4.05"),
        ("/3311/1/4/0", "4.05"),
        ("/3311/1/9", "4.04"),
        // It is never allowed, so no right is looked at.
        ("/3311", "4.05"),
    ] {
        assert_eq!(world.plain(2, RequestType::Post, uri), expected, "{uri}");
    }
}

#[test]
fn a_read_of_an_object_leaves_out_what_the_server_may_not_read() {
    let mut world = World::new([shared(0, READ), shared(1, WRITE), shared(2, READ)]);
    let of = |instance: u16, level: i64| {
        [
            format!("/3311/{instance}/1={level}"),
            format!("/3311/{instance}/3={level}"),
            format!("/3311/{instance}/4/0=7"),
        ]
    };
    let expected = [of(0, 10), of(2, 12)].concat();
    assert_eq!(values(&world.get(2, "/3311")), expected);
    assert_eq!(values(&world.observe(2, "/3311")), expected);
    // Server 3 may read none of them, which is no mistake of its own.
    let answer = world.get(3, "/3311");
    assert_eq!(code(&answer), "2.05");
    assert_eq!(values(&answer), Vec::<String>::new());
    // Nor is this, for which there is no right.
    assert_eq!(world.plain(3, RequestType::Put, "/3311?pmin=5"), "2.04");
}

#[test]
fn a_read_composite_leaves_out_what_the_server_may_not_read_unless_that_is_all() {
    let mut world = World::new([shared(0, READ), shared(1, WRITE)]);
    let answer = world.fetch(2, &["/3311/1/1", "/3311/0/1", "/3311/9/1"]);
    assert_eq!(code(&answer), "2.05");
    assert_eq!(values(&answer), ["/3311/0/1=10"]);
    assert_eq!(code(&world.fetch(2, &["/3311/1/1", "/3311/2"])), "4.01");
    assert_eq!(code(&world.fetch(3, &["/3311"])), "4.01");
    assert_eq!(
        values(&world.fetch(2, &["/3311/0/1", "/3311"]))[0],
        "/3311/0/1=10"
    );
    // All the device has, of which server 3 has no right to anything.
    assert_eq!(code(&world.fetch(3, &["/"])), "4.01");
}

#[test]
fn a_write_composite_writes_all_or_nothing() {
    let mut world = World::new([
        shared(0, WRITE),
        shared(1, all_but(WRITE)),
        shared(2, WRITE),
    ]);
    let write = |first, second| {
        format!(r#"[{{"n":"/3311/{first}/1","v":1}},{{"n":"/3311/{second}/1","v":2}}]"#)
    };
    let patch = RequestType::IPatch;
    for refused in [write(0, 1), write(1, 0)] {
        assert_eq!(world.send(2, patch, "/", &refused), "4.01");
        assert_eq!(world.things.lights.calls.take(), BTreeSet::new());
    }
    assert_eq!(world.send(2, patch, "/", &write(0, 9)), "4.04");
    assert_eq!(world.send(2, patch, "/", &write(0, 2)), "2.04");
    let levels = BTreeMap::from([(0, 1), (1, 11), (2, 2)]);
    assert_eq!(world.things.lights.levels, levels);
}

#[test]
fn a_write_composite_that_gives_away_a_right_is_still_done_as_a_whole() {
    let mut world = World::new([Rights::new(3311, 0, 1)]);
    let write = r#"[{"n":"/2/0/3","v":2},{"n":"/3311/0/1","v":5}]"#;
    assert_eq!(world.send(1, RequestType::IPatch, "/", write), "2.04");
    assert_eq!(world.things.lights.levels[&0], 5);
    assert_eq!(world.put(1, "/3311/0/1", LEVEL), "4.01");
    assert_eq!(world.put(2, "/3311/0/1", LEVEL), "2.04");
}

const NEW: &str = r#"[{"n":"/3311/7/1","v":70}]"#;

#[test]
fn only_a_right_of_its_own_lets_a_server_create() {
    let create = |rights: &[Rights]| {
        let mut world = World::new(rights.iter().cloned());
        let answer = world.post(2, "/3311", NEW);
        assert_eq!(
            world.things.lights.levels.contains_key(&7),
            answer == "2.01"
        );
        answer
    };
    let to_create = Rights::to_create(3311);
    assert_eq!(create(&[to_create.clone().grant(2, CREATE)]), "2.01");
    assert_eq!(
        create(&[to_create.clone().grant(2, all_but(CREATE))]),
        "4.01"
    );
    assert_eq!(create(&[to_create.clone().grant(1, CREATE)]), "4.01");
    // Neither the default nor the owner counts, nor rights to an instance.
    assert_eq!(create(&[to_create.grant(0, CREATE)]), "4.01");
    let mut owned = Rights::to_create(3311);
    owned.owner = 2;
    assert_eq!(create(&[owned]), "4.01");
    assert_eq!(create(&[shared(0, all_but(NONE))]), "4.01");
}

#[test]
fn a_server_owns_what_it_creates_until_it_is_deleted() {
    let mut world = World::new([Rights::to_create(3311).grant(2, CREATE), shared(0, READ)]);
    assert_eq!(world.post(2, "/3311", NEW), "2.01");
    let created = ["/3311/7", "/2/2"].map(|at| Event::Created(path(at)));
    assert_eq!(world.tell(2), created);
    assert_eq!(world.access().instances[&2], Rights::new(3311, 7, 2));

    assert_eq!(code(&world.get(2, "/3311/7/1")), "2.05");
    assert_eq!(code(&world.get(1, "/3311/7/1")), "4.01");
    // The owner lets another in, with rights that are not there yet.
    let grant = r#"[{"n":"/2/2/2/1","v":9}]"#;
    assert_eq!(world.post(1, "/2/2", grant), "4.01");
    assert_eq!(world.post(2, "/2/2", grant), "2.04");
    assert_eq!(code(&world.get(1, "/3311/7/1")), "2.05");
    assert_eq!(
        world.put(1, "/3311/7/1", r#"[{"n":"/3311/7/1","v":1}]"#),
        "4.01"
    );
    // It has the right to delete it. The rights to it go too, whoever does it.
    world.events(1);
    assert_eq!(world.plain(1, RequestType::Delete, "/3311/7"), "2.02");
    let deleted = ["/3311/7", "/2/2"].map(|at| Event::Deleted(path(at)));
    assert_eq!(world.tell(1), deleted);
    assert_eq!(world.access().instances.len(), 2);

    // The next with this ID has nothing of it.
    assert_eq!(world.post(2, "/3311", NEW), "2.01");
    assert_eq!(code(&world.get(1, "/3311/7/1")), "4.01");
}

#[test]
fn an_instance_that_is_created_later_gets_its_owner_when_it_is_there() {
    let mut world = World::new([Rights::to_create(3311).grant(2, CREATE)]);
    world.things.lights.busy = true;
    let mut create = request(RequestType::Post, "/3311");
    create.header.message_id = 900;
    create.add_option(CoapOption::ContentFormat, number(JSON));
    create.payload = NEW.into();
    world.receive(2, &create);
    assert_eq!(world.sent(2), []);
    assert_eq!(world.access().instances.len(), 1);

    let ticket = world.things.lights.tickets.remove(0);
    world.clients[1].answer(ticket, Ok(()), &mut world.things, world.now);
    assert_eq!(code(&world.sent(2)[0]), "2.01");
    assert_eq!(world.access().instances[&1], Rights::new(3311, 7, 2));
}

#[test]
fn servers_can_make_no_more_instances_than_there_is_room_for() {
    let mut world = World::new([Rights::to_create(3311).grant(2, CREATE)]);
    world.access().max_instances = 2;
    assert_eq!(world.post(2, "/3311", NEW), "2.01");
    let next = r#"[{"n":"/3311/8/1","v":80}]"#;
    assert_eq!(world.post(2, "/3311", next), "5.00");
    assert_eq!(world.things.lights.levels.len(), 4);
    assert_eq!(world.plain(2, RequestType::Delete, "/3311/7"), "2.02");
    assert_eq!(world.post(2, "/3311", next), "2.01");
}

#[test]
fn the_last_rights_go_too_with_what_they_are_about() {
    let mut world = World::new([Rights::new(3311, 0, 1)]);
    assert_eq!(code(&world.get(2, "/3311/1/1")), "4.01");
    world.events(1);
    assert_eq!(world.plain(1, RequestType::Delete, "/3311/0"), "2.02");
    let deleted = ["/3311/0", "/2/0"].map(|at| Event::Deleted(path(at)));
    assert_eq!(world.tell(1), deleted);
    assert!(world.access().instances.is_empty());
    // Without any, each server can do everything.
    assert_eq!(code(&world.get(2, "/3311/1/1")), "2.05");
}

#[test]
fn the_last_rights_stay_when_what_they_are_about_is_deleted() {
    let things = things([Rights::new(3311, 0, 1)]);
    let mut config = Config::default();
    config.keep_last_rights = true;
    let mut world = World::configured(things, ProtocolVersion::V1_1, config);
    assert_eq!(world.plain(1, RequestType::Delete, "/3311/0"), "2.02");
    // Without any, server 2 could do everything.
    assert_eq!(world.access().instances.len(), 1);
    assert_eq!(code(&world.get(2, "/3311/1/1")), "4.01");
}

#[test]
fn a_server_that_does_not_own_the_last_rights_cannot_take_them_away() {
    for config in [Config::default(), Config::default().protected()] {
        let last = Rights::new(3311, 0, 1).grant(2, DELETE);
        // Of an owner that may not manage them, and one that nobody is.
        for owner in [last.owner, 9] {
            let mut rights = last.clone();
            rights.owner = owner;
            let mut world = World::configured(
                things([rights.clone()]),
                ProtocolVersion::V1_1,
                config.clone(),
            );
            assert_eq!(world.plain(2, RequestType::Delete, "/3311/0"), "2.02");
            assert_eq!(code(&world.get(2, "/3311/1/1")), "4.01");
            assert!(world.access().instances.values().eq([&rights]));
        }
        // Others go.
        let rights = [
            Rights::new(3311, 0, 1).grant(2, DELETE),
            Rights::new(3311, 1, 1),
        ];
        let mut world = World::configured(things(rights.clone()), ProtocolVersion::V1_1, config);
        assert_eq!(world.plain(2, RequestType::Delete, "/3311/0"), "2.02");
        assert!(world.access().instances.values().eq([&rights[1]]));
    }
}

#[test]
fn an_owner_manages_the_rights_to_what_it_owns() {
    let about = Rights::new(2, 1, 9).grant(3, all_but(NONE));
    let mut world = World::new([shared(0, READ), Rights::new(3311, 1, 2), about]);
    // It reads its own, and none of others.
    assert_eq!(code(&world.get(2, "/2/1")), "2.05");
    assert_eq!(code(&world.get(2, "/2/0")), "4.01");
    assert_eq!(values(&world.get(1, "/2"))[0], "/2/0/0=3311");
    assert_eq!(code(&world.get(1, "/2/1")), "4.01");
    // Another may be given the right to read it, and no more.
    assert_eq!(code(&world.get(3, "/2/1/3")), "2.05");
    assert_eq!(world.put(3, "/2/1/3", r#"[{"n":"/2/1/3","v":3}]"#), "4.01");

    // It gives it away, and has nothing of it any more.
    assert_eq!(world.put(2, "/2/1/3", r#"[{"n":"/2/1/3","v":3}]"#), "2.04");
    assert_eq!(world.access().instances[&1], Rights::new(3311, 1, 3));
    assert_eq!(world.put(2, "/2/1/3", r#"[{"n":"/2/1/3","v":2}]"#), "4.01");
    assert_eq!(code(&world.get(2, "/3311/1")), "4.01");
    assert_eq!(code(&world.get(3, "/3311/1")), "2.05");

    // What the rights are about cannot be changed, and there are none but for what there is.
    assert_eq!(world.put(1, "/2/0/1", r#"[{"n":"/2/0/1","v":2}]"#), "4.05");
    assert_eq!(world.plain(1, RequestType::Delete, "/2/0"), "4.05");
    assert_eq!(world.post(1, "/2", r#"[{"n":"/2/9/0","v":3311}]"#), "4.01");
}

#[test]
fn only_a_bootstrap_server_says_who_may_create() {
    let mut owned = Rights::to_create(3311);
    owned.owner = 1;
    let mut world = World::new([owned.clone(), Rights::to_create(3300)]);
    for uri in ["/2/0", "/2/1"] {
        let grant = format!(r#"[{{"n":"{uri}/2/1","v":16}}]"#);
        assert_eq!(world.post(1, uri, &grant), "4.01");
    }
    // The number of a server is not that of the owner here, so it cannot read it either.
    assert_eq!(code(&world.get(1, "/2/0")), "4.01");
    assert_eq!(world.access().instances[&0], owned);
}

#[test]
fn no_server_changes_the_rights_that_nobody_owns() {
    // LwM2M Core 1.1, table E.3-2.
    let about = Rights::new(2, 0, 9).grant(1, all_but(NONE));
    let mut world = World::new([Rights::new(3311, 0, 65535).grant(1, all_but(NONE)), about]);
    let before = world.things.access.clone();
    assert_eq!(world.put(1, "/3311/0/1", LEVEL), "2.04");
    assert_eq!(code(&world.get(1, "/2/0/3")), "2.05");
    for server in 1..=3 {
        for (uri, json) in [
            ("/2/0/2", r#"[{"n":"/2/0/2/1","v":1}]"#),
            ("/2/0/3", r#"[{"n":"/2/0/3","v":1}]"#),
        ] {
            assert_eq!(world.put(server, uri, json), "4.01", "{server} {uri}");
        }
    }
    assert_eq!(world.things.access, before);
}

/// LwM2M Core 1.1, table E.3-2.
#[test]
fn each_right_has_its_bit() {
    let rights = [READ, WRITE, EXECUTE, DELETE, CREATE];
    assert_eq!(rights.map(AccessRights::bits), [1, 2, 4, 8, 16]);
    // The others are for later, and give nothing.
    let later = AccessRights::from_bits(!0b11111);
    let mut world = World::new([shared(0, later)]);
    assert_eq!(code(&world.get(2, "/3311/0/1")), "4.01");
    assert_eq!(world.put(2, "/3311/0/1", LEVEL), "4.01");
}

#[test]
fn rights_that_cannot_be_are_refused() {
    let mut world = World::new([Rights::new(3311, 0, 1)]);
    let before = world.things.access.clone();
    assert_eq!(
        world.put(1, "/2/0/3", r#"[{"n":"/2/0/3","v":70000}]"#),
        "4.00"
    );
    assert_eq!(
        world.post(1, "/2/0", r#"[{"n":"/2/0/2/1","v":-1}]"#),
        "4.00"
    );
    let of = |servers: u16| {
        let rights = (0..servers).map(|server| format!(r#"{{"n":"/2/0/2/{server}","v":1}}"#));
        format!("[{}]", rights.collect::<Vec<_>>().join(","))
    };
    assert_eq!(world.put(1, "/2/0/2", &of(18)), "4.00");
    assert_eq!(world.things.access, before);
    assert_eq!(world.put(1, "/2/0/2", &of(17)), "2.04");

    // The client itself can have added those of a new owner. As many as there are can be written back.
    let rights = &mut world.access().instances.get_mut(&0).unwrap().rights;
    rights.insert(17, READ);
    assert_eq!(world.put(1, "/2/0/2", &of(19)), "4.00");
    // But no other in the place of one.
    let other = of(18).replace("/2/0/2/17", "/2/0/2/99");
    assert_eq!(world.put(1, "/2/0/2", &other), "4.00");
    assert_eq!(world.put(1, "/2/0/2", &of(18)), "2.04");
}

#[test]
fn a_server_is_not_notified_of_what_it_may_not_read_any_more() {
    let mut world = World::new([shared(0, READ), shared(1, READ)]);
    let answer = world.observe(2, "/3311/0/1");
    let token = answer.get_token().to_vec();
    world.observe(2, "/3311");
    assert_eq!(world.light(0, 20, 2).len(), 2);

    world.now += Duration::from_secs(300);
    let nothing = r#"[{"n":"/2/0/2/2","v":0}]"#;
    assert_eq!(world.put(1, "/2/0/2", nothing), "2.04");
    world.tell(1);
    let sent = world.sent(2);
    let ended = sent.iter().find(|packet| packet.get_token() == token);
    let ended = ended.expect("it is told");
    assert_eq!(code(ended), "4.01");
    assert_eq!(observe::sequence(ended), None);
    let ended = Event::ObservationEnded(path("/3311/0/1"));
    assert!(world.events(2).contains(&ended));

    // The object is still observed, without this one.
    assert_eq!(world.light(0, 30, 2), []);
    let sent = world.light(1, 31, 2);
    assert_eq!(sent.len(), 1);
    assert_eq!(values(&sent[0])[0], "/3311/1/1=31");
}

/// LwM2M Core 1.1, sections 6.4.4 and 8.2.1.
#[test]
fn a_composite_observation_leaves_out_what_the_server_may_not_read_until_that_is_all() {
    let mut world = World::new([shared(0, READ), shared(1, READ), shared(2, WRITE)]);
    let paths = ["/3311/0/1", "/3311/1/1", "/3311/2/1"];
    let answer = world.observe_composite(2, &paths);
    let token = answer.get_token().to_vec();
    assert_eq!(values(&answer).len(), 2);
    assert_eq!(code(&world.observe_composite(3, &paths)), "4.01");
    let sent = world.light(0, 20, 2);
    assert_eq!(values(&sent[0])[0], "/3311/0/1=20");

    let nothing = r#"[{"n":"/2/0/2/2","v":0}]"#;
    assert_eq!(world.put(1, "/2/0/2", nothing), "2.04");
    let sent = world.light(1, 30, 2);
    assert_eq!(values(&sent[0]), ["/3311/1/1=30"]);
    assert_eq!(world.light(0, 40, 2), []);

    assert_eq!(
        world.put(1, "/2/1/2", nothing.replace("/2/0", "/2/1").as_str()),
        "2.04"
    );
    let sent = world.light(1, 50, 2);
    assert_eq!(code(&sent[0]), "4.01");
    assert_eq!(sent[0].get_token(), token);
    assert!(matches!(
        &world.events(2)[..],
        [.., Event::CompositeObservationEnded { .. }]
    ));
}

#[test]
fn a_value_that_was_stored_is_not_sent_once_the_right_to_it_is_gone() {
    for paths in [&["/3311"][..], &["/3311/0/1", "/3311/1/1"]] {
        stored_without_the_right(paths);
    }
}

fn stored_without_the_right(paths: &[&str]) {
    let mut world = World::new([shared(0, READ), shared(1, READ)]);
    match paths {
        [path] => world.observe(2, path),
        paths => world.observe_composite(2, paths),
    };
    // The server does not acknowledge what it is sent for a while.
    for level in [90, 91, 92] {
        world.now += Duration::from_secs(20);
        world.things.lights.levels.insert(0, level);
        world.things.lights.levels.insert(1, level + 100);
        let client = &mut world.clients[1];
        client.handle_timeout(&mut world.things, world.now);
        client.values_changed(path("/3311"), &mut world.things, world.now);
        while client.poll_transmit(world.now).is_some() {}
    }
    let rights = world.access().instances.get_mut(&0).unwrap();
    rights.rights.insert(2, NONE);
    let client = &mut world.clients[1];
    client.values_changed(path("/2"), &mut world.things, world.now);
    let mut got = Vec::new();
    for _ in 0..200 {
        world.now += Duration::from_secs(5);
        world.clients[1].handle_timeout(&mut world.things, world.now);
        got.extend(world.sent(2));
    }
    let got: Vec<_> = got.iter().flat_map(values).collect();
    assert!(got.contains(&"/3311/1/1=191".into()), "{got:?}");
    assert!(got.contains(&"/3311/1/1=192".into()), "{got:?}");
    // The first was on its way before.
    let light = got.iter().filter(|it| it.starts_with("/3311/0/1"));
    assert_eq!(light.collect::<Vec<_>>(), ["/3311/0/1=90"]);
}

#[test]
fn a_value_that_is_read_too_late_is_not_sent() {
    let mut world = World::new([shared(0, READ)]);
    world.observe(2, "/3311/0/1");
    world.things.lights.busy = true;
    assert_eq!(world.light(0, 20, 2), []);
    let rights = world.access().instances.get_mut(&0).unwrap();
    rights.rights.insert(2, NONE);
    let ticket = world.things.lights.reads.remove(0);
    world.clients[1].answer(ticket, Ok(20.into()), &mut world.things, world.now);
    let sent: Vec<_> = world.sent(2).iter().map(code).collect();
    assert_eq!(sent, ["4.01"]);
}

#[test]
fn a_first_answer_that_waits_has_nothing_that_the_server_lost_the_right_to() {
    for uri in ["/3311/0/1", "/3311", "composite"] {
        for is_told in [true, false] {
            let mut world = World::new([shared(0, READ), shared(1, READ), Rights::new(3, 0, 2)]);
            world.things.device.utc_offset = Some("+01:00".into());
            let mut others = request(RequestType::Get, "/3/0/14");
            let mut observe = match uri {
                "composite" => {
                    let paths = [path("/3311/0/1"), path("/3311/1/1")];
                    let mut fetch = request(RequestType::Fetch, "/");
                    fetch.add_option(CoapOption::ContentFormat, number(JSON));
                    fetch.payload = DataFormat::SenmlJson.encode_paths(None, &paths).unwrap();
                    fetch
                }
                uri => request(RequestType::Get, uri),
            };
            observe.add_option(CoapOption::Accept, number(JSON));
            for (id, request) in [(1000, &mut others), (1001, &mut observe)] {
                observe::set_action(request, Action::Register);
                request.header.set_type(MessageType::NonConfirmable);
                request.header.message_id = id;
                request.set_token(id.to_be_bytes().to_vec());
                world.receive(2, request);
            }
            // The other has to wait for 3 seconds.
            assert_eq!(world.sent(2).len(), 1);
            let rights = world.access().instances.get_mut(&0).unwrap();
            rights.rights.insert(2, NONE);
            let mut sent = Vec::new();
            if is_told {
                let client = &mut world.clients[1];
                client.values_changed(path("/2"), &mut world.things, world.now);
                sent.extend(world.sent(2));
            }
            world.now += Duration::from_secs(3);
            world.clients[1].handle_timeout(&mut world.things, world.now);
            sent.extend(world.sent(2));
            // The one that came first may be said again.
            sent.retain(|packet| packet.get_token() == 1001_u16.to_be_bytes());
            let [answer] = &sent[..] else {
                panic!("{sent:?}");
            };
            if uri == "/3311/0/1" {
                assert_eq!(code(answer), "4.01");
                let ended = Event::ObservationEnded(path(uri));
                assert!(world.events(2).contains(&ended));
            } else {
                let values = values(answer);
                assert!(values.contains(&"/3311/1/1=11".into()), "{values:?}");
                assert!(
                    !values.iter().any(|it| it.starts_with("/3311/0")),
                    "{values:?}"
                );
            }
        }
    }
}

/// Two observations are due, and only one message may be on its way. So what is read for the other
/// waits for its turn, and is not read again.
#[test]
fn a_value_that_waits_for_its_turn_is_not_sent_once_the_right_to_it_is_gone() {
    for uri in ["/3311/0/1", "/3311", "composite"] {
        let mut world = World::new([shared(0, READ), shared(1, READ), Rights::new(3, 0, 2)]);
        world.things.device.utc_offset = Some("+01:00".into());
        match uri {
            "composite" => world.observe_composite(2, &["/3311/0/1", "/3311/1/1"]),
            uri => world.observe(2, uri),
        };
        world.observe(2, "/3/0/14");
        world.now += Duration::from_secs(300);
        world.things.lights.busy = true;
        world.things.lights.levels.insert(0, 90);
        let tell = |world: &mut World, at: &str| {
            let client = &mut world.clients[1];
            client.values_changed(path(at), &mut world.things, world.now);
        };
        let answer = |world: &mut World, value: Contents| {
            let ticket = world.things.lights.reads.remove(0);
            world.clients[1].answer(ticket, Ok(value), &mut world.things, world.now);
        };
        tell(&mut world, "/3311/0/1");
        world.things.device.utc_offset = Some("+02:00".into());
        tell(&mut world, "/3/0/14");
        let first = world.clients[1].poll_transmit(world.now).unwrap();
        // Each resource that can be read, one after the other. The third has instances.
        for value in [90, 90, 7, 91, 91, 7] {
            if world.things.lights.reads.is_empty() {
                break;
            }
            let value = match value {
                7 => Contents::Multiple(BTreeMap::from([(0, 7.into())])),
                level => level.into(),
            };
            answer(&mut world, value);
        }
        assert!(world.things.lights.reads.is_empty());
        world.things.lights.calls.take();
        let rights = world.access().instances.get_mut(&0).unwrap();
        rights.rights.insert(2, NONE);

        // The other has its turn. The client was not told of the rights.
        let first = Packet::from_bytes(&first).unwrap();
        let mut acknowledgement = Packet::new();
        acknowledgement
            .header
            .set_type(MessageType::Acknowledgement);
        acknowledgement.header.code = MessageClass::Empty;
        acknowledgement.header.message_id = first.header.message_id;
        world.receive(2, &acknowledgement);
        let sent = world.sent(2);
        assert_eq!(world.things.lights.calls.take(), BTreeSet::new(), "{uri}");
        for packet in &sent {
            let is_secret = |value: &String| value.starts_with("/3311/0");
            let is_refused = code(packet) == "4.01";
            assert!(is_refused || !values(packet).iter().any(is_secret), "{uri}");
        }
        assert_eq!(sent.len(), 1, "{uri}");
    }
}

/// Asks for a block of 16 bytes.
fn get_block(uri: &str, number_of: u16) -> Packet {
    let mut get = request(RequestType::Get, uri);
    get.add_option(CoapOption::Accept, number(JSON));
    get.add_option(CoapOption::Block2, number(number_of << 4));
    get
}

#[test]
fn the_rest_of_a_large_answer_is_not_to_be_had_once_the_right_to_it_is_gone() {
    let block = |number_of| get_block("/3311/0", number_of);
    let mut world = World::new([shared(0, READ), shared(1, READ)]);
    assert_eq!(code(&world.ask(2, block(0))), "2.05");
    // Rights to something else leave it.
    assert_eq!(
        world.put(1, "/2/1/2", r#"[{"n":"/2/1/2/2","v":0}]"#),
        "2.04"
    );
    world.tell(1);
    assert_eq!(code(&world.ask(2, block(1))), "2.05");
    assert_eq!(
        world.put(1, "/2/0/2", r#"[{"n":"/2/0/2/2","v":0}]"#),
        "2.04"
    );
    world.tell(1);
    assert_eq!(code(&world.ask(2, block(2))), "4.01");
}

#[test]
fn the_rest_is_gone_too_when_the_client_is_only_told_that_something_has_changed() {
    let mut world = World::new([shared(0, READ), shared(1, READ)]);
    assert_eq!(code(&world.ask(2, get_block("/3311/0", 0))), "2.05");
    let rights = world.access().instances.get_mut(&0).unwrap();
    rights.rights.insert(2, NONE);
    let now = world.now;
    world.clients[1].values_changed(Path::Root, &mut world.things, now);
    assert_eq!(code(&world.ask(2, get_block("/3311/0", 1))), "4.01");
}

#[test]
fn rights_that_others_change_do_not_disturb_what_a_server_fetches() {
    let block = |number_of: u16| {
        let mut fetch = request(RequestType::Fetch, "/");
        fetch.add_option(CoapOption::ContentFormat, number(JSON));
        fetch.add_option(CoapOption::Block2, number(number_of << 4));
        let paths = [path("/3311/0")];
        fetch.payload = DataFormat::SenmlJson.encode_paths(None, &paths).unwrap();
        fetch
    };
    let mut world = World::new([shared(0, READ), shared(1, READ)]);
    assert_eq!(code(&world.ask(2, block(0))), "2.05");
    let taken = r#"[{"n":"/2/1/2/2","v":0}]"#;
    assert_eq!(world.put(1, "/2/1/2", taken), "2.04");
    world.tell(1);
    assert_eq!(code(&world.ask(2, block(1))), "2.05");
    let taken = r#"[{"n":"/2/0/2/2","v":0}]"#;
    assert_eq!(world.put(1, "/2/0/2", taken), "2.04");
    world.tell(1);
    // Another request would be read again. This one has to begin again (RFC 7959, section 2.9.2).
    assert_eq!(code(&world.ask(2, block(2))), "4.08");
}

#[test]
fn the_rest_of_a_notification_is_not_to_be_had_once_the_right_to_it_is_gone() {
    let mut world = World::new([shared(0, READ), shared(1, NONE)]);
    // The next notification, which would take its place, has to wait.
    assert_eq!(world.plain(2, RequestType::Put, "/3311?pmin=200"), "2.04");
    let mut observe = get_block("/3311", 0);
    observe::set_action(&mut observe, Action::Register);
    world.ask(2, observe);
    // It gets the right only after the first answer, which so has nothing of it.
    world.things.lights.levels.insert(1, 7777);
    let rights = world.access().instances.get_mut(&1).unwrap();
    rights.rights.insert(2, READ);
    assert_eq!(world.light(0, 50, 2).len(), 1);
    let taken = r#"[{"n":"/2/1/2/2","v":0}]"#;
    assert_eq!(world.put(1, "/2/1/2", taken), "2.04");
    world.tell(1);
    let mut rest = Vec::new();
    for number_of in 1.. {
        let block = world.ask(2, get_block("/3311", number_of));
        assert_eq!(code(&block), "2.05");
        rest.extend(&block.payload);
        let more = block.get_first_option(CoapOption::Block2).unwrap();
        if more[more.len() - 1] & 8 == 0 {
            break;
        }
    }
    assert!(!String::from_utf8(rest).unwrap().contains("7777"));
}

/// The levels that a server learns of a light, which it is slow to fetch the notifications of,
/// while server 1 changes a right after each: to which other light, of which server, and to what.
fn levels_of_a_slow_server(change: impl Fn(u16) -> Option<(u16, u16, u16)>) -> Vec<i64> {
    let rest = |world: &mut World, first: &Packet| {
        let mut payload = first.payload.clone();
        let mut last = first.clone();
        let mut next = 1;
        // Whether there are more.
        while last
            .get_first_option(CoapOption::Block2)
            .is_some_and(|it| it[it.len() - 1] & 8 > 0)
        {
            last = world.ask(2, get_block("/3311", next));
            assert_eq!(code(&last), "2.05");
            payload.extend(&last.payload);
            next += 1;
        }
        let mut whole = first.clone();
        whole.payload = payload;
        values(&whole)
    };
    let mut things = things((0..6).map(|instance| shared(instance, READ)));
    things.lights.levels = (0..6).map(|instance| (instance, 10)).collect();
    let mut world = World::with(things, ProtocolVersion::V1_1);
    let mut observe = get_block("/3311", 0);
    observe::set_action(&mut observe, Action::Register);
    let first = world.ask(2, observe);
    rest(&mut world, &first);
    let mut notified = Vec::new();
    for level in 50_u16..58 {
        notified.extend(world.light_after(Duration::from_secs(10), 0, level.into(), 2));
        if let Some((instance, server, bits)) = change(level - 50) {
            let rights = world.access().instances[&instance].clone();
            let rights = rights.grant(server, AccessRights::from_bits(bits));
            let nodes = rights.rights.iter().map(|(id, rights)| {
                format!(r#"{{"n":"/2/{instance}/2/{id}","v":{}}}"#, rights.bits())
            });
            let json = format!("[{}]", nodes.collect::<Vec<_>>().join(","));
            assert_eq!(world.put(1, &format!("/2/{instance}/2"), &json), "2.04");
            world.tell(1);
        }
        notified.extend(world.sent(2));
    }
    // Now it is quick.
    let mut learned = Vec::new();
    for _ in 0..4 {
        if let Some(last) = notified.pop() {
            learned.extend(rest(&mut world, &last));
            while let Some(next) = world.others.pop() {
                learned.extend(rest(&mut world, &next));
            }
        }
        notified = world.light_after(Duration::from_secs(10), 1, 90, 2);
    }
    let levels = (50..58).filter(|level| learned.contains(&format!("/3311/0/1={level}")));
    levels.collect()
}

#[test]
fn rights_that_others_change_do_not_cost_a_server_what_is_stored_for_it() {
    let undisturbed = levels_of_a_slow_server(|_| None);
    assert_eq!(undisturbed, Vec::from_iter(50..58));
    // A right of another server, given and taken away.
    let of_another = levels_of_a_slow_server(|round| Some((1, 3, round % 2)));
    assert_eq!(of_another, undisturbed);
    // Its own rights to the other lights, one after another. Each time it has to begin again.
    let own = levels_of_a_slow_server(|round| (round < 5).then_some((round + 1, 2, 0)));
    assert_eq!(own, undisturbed);
}

#[cfg(feature = "firmware-update")]
#[test]
fn each_piece_of_a_large_write_takes_the_right() {
    let piece = |number_of: u16| {
        let mut put = request(RequestType::Put, &format!("/3311/0/{IMAGE}"));
        put.add_option(CoapOption::ContentFormat, number(42));
        // One of 64 bytes, and there are more.
        put.add_option(CoapOption::Block1, number(number_of << 4 | 0b1010));
        put.payload = vec![7; 64];
        put
    };
    let mut world = World::new([shared(0, all_but(WRITE))]);
    assert_eq!(code(&world.ask(2, piece(0))), "4.01");
    assert_eq!(world.things.lights.calls.take(), BTreeSet::new());

    let mut world = World::new([shared(0, WRITE)]);
    assert_eq!(code(&world.ask(2, piece(0))), "2.31");
    assert_eq!(code(&world.ask(2, piece(1))), "2.31");
    assert_eq!(
        world.things.lights.calls.take(),
        BTreeSet::from(["write_piece"])
    );
    let rights = world.access().instances.get_mut(&0).unwrap();
    rights.rights.insert(2, NONE);
    assert_eq!(code(&world.ask(2, piece(2))), "4.01");
    // The object learns that no more comes.
    assert_eq!(
        world.things.lights.calls.take(),
        BTreeSet::from(["write_ended"])
    );
}

#[test]
fn only_what_the_server_may_read_is_sent_to_it() {
    let mut world = World::new([shared(0, READ), shared(1, all_but(READ))]);
    let mut send = |instance: u16| {
        let at = Path::Resource(3311, instance, 1);
        let values = [Node::new(at, 5.into())];
        let client = &mut world.clients[1];
        client.send_values(&values, DataFormat::SenmlJson, &mut world.things, world.now)
    };
    assert_eq!(send(1), Err(SendValuesError::Path(path("/3311/1/1"))));
    assert_eq!(send(2), Err(SendValuesError::Path(path("/3311/2/1"))));
    assert_eq!(send(0), Ok(()));
}

#[test]
fn a_device_without_rights_gives_each_server_all() {
    let mut without = things([]);
    without.access = None;
    for things in [things([]), without] {
        let had = things.access.clone();
        let mut world = World::with(things, ProtocolVersion::V1_1);
        for server in 1..=3 {
            let of_server = format!(r#"[{{"n":"/3311/{server}7/1","v":1}}]"#);
            assert_eq!(world.post(server, "/3311", &of_server), "2.01");
            let created = Event::Created(Path::Instance(3311, server as u16 * 10 + 7));
            assert_eq!(world.tell(server), [created]);
            assert_eq!(world.put(server, "/3311/0/1", LEVEL), "2.04");
            assert_eq!(world.plain(server, RequestType::Post, "/3311/0/2"), "2.04");
            assert_eq!(code(&world.fetch(server, &["/"])), "2.05");
        }
        assert_eq!(world.plain(3, RequestType::Delete, "/3311/17"), "2.02");
        // That there are any is not for a server to begin.
        assert_eq!(world.things.access, had);
    }
}

#[test]
fn the_only_server_has_all_rights_in_1_0() {
    let of_nobody = Rights::new(3311, 0, 9);
    for (version, expected) in [
        (ProtocolVersion::V1_0, "2.05"),
        (ProtocolVersion::V1_1, "4.01"),
    ] {
        let mut things = things([of_nobody.clone()]);
        things.server.accounts.retain(|instance, _| *instance == 0);
        let mut world = World::with(things, version);
        assert_eq!(world.plain(1, RequestType::Get, "/3311/0/1"), expected);
    }
    // One of several has not.
    let mut world = World::with(things([of_nobody]), ProtocolVersion::V1_0);
    assert_eq!(world.plain(1, RequestType::Get, "/3311/0/1"), "4.01");
}

/// LwM2M 1.0.2, sections 7.3.1.2.1, 7.3.1.2.2 and 7.3.2.1.
#[test]
fn the_only_server_in_1_0_creates_and_changes_rights_only_as_the_instances_say() {
    let new = r#"[{"n":"/3311/9/1","v":1}]"#;
    let world = |rights: Vec<Rights>| {
        let mut things = things(rights);
        things.server.accounts.retain(|instance, _| *instance == 0);
        World::with(things, ProtocolVersion::V1_0)
    };
    // Without any it does what it wants.
    assert_eq!(world(vec![]).post(1, "/3311", new), "2.01");

    let to_create = Rights::to_create(3311);
    let others = Rights::new(3311, 0, 9);
    let own = Rights::new(3311, 1, 1);
    let mut world_with = world(vec![to_create.clone(), others.clone(), own]);
    assert_eq!(world_with.post(1, "/3311", new), "4.01");
    for (instance, expected) in [(0, "4.01"), (1, "4.01"), (2, "2.04")] {
        let uri = format!("/2/{instance}/3");
        let owner = format!(r#"[{{"n":"{uri}","v":7}}]"#);
        assert_eq!(world_with.put(1, &uri, &owner), expected, "{uri}");
    }
    assert_eq!(world_with.access().instances[&0], to_create);
    assert_eq!(world_with.access().instances[&1], others);
    // All else it may do.
    assert_eq!(world_with.plain(1, RequestType::Get, "/2/1/3"), "2.05");
    assert_eq!(world_with.plain(1, RequestType::Get, "/3311/0/1"), "2.05");
    assert_eq!(world_with.plain(1, RequestType::Post, "/3311/0/2"), "2.04");
    assert_eq!(world_with.put(1, "/3311/0/1", LEVEL), "2.04");
    assert_eq!(world_with.plain(1, RequestType::Delete, "/3311/0"), "2.02");

    let mut may = world(vec![to_create.grant(1, CREATE)]);
    assert_eq!(may.post(1, "/3311", new), "2.01");
}

/// LwM2M 1.0.2, sections 7.3.1.2.1 and 7.3.2.1.
#[test]
fn several_servers_of_1_0_have_no_right_while_there_are_no_instances() {
    let new = r#"[{"n":"/3311/9/1","v":1}]"#;
    for (version, expected) in [
        (ProtocolVersion::V1_0, "4.01"),
        (ProtocolVersion::V1_1, "2.01"),
    ] {
        let mut world = World::with(things([]), version);
        assert_eq!(world.post(1, "/3311", new), expected);
        let is_1_0 = version == ProtocolVersion::V1_0;
        let or = |expected| if is_1_0 { "4.01" } else { expected };
        assert_eq!(world.plain(1, RequestType::Get, "/3311/0/1"), or("2.05"));
        assert_eq!(world.put(1, "/3311/0/1", LEVEL), or("2.04"));
    }
    let to_create = Rights::new(3311, 65535, 65535).grant(1, CREATE);
    let mut world = World::with(things([to_create]), ProtocolVersion::V1_0);
    assert_eq!(world.post(1, "/3311", new), "2.01");
}

#[test]
fn a_server_whose_account_has_no_number_has_no_rights() {
    let mut world = World::new([Rights::new(3311, 0, 1).grant(0, READ)]);
    assert_eq!(code(&world.get(3, "/3311/0/1")), "2.05");
    world.things.server.accounts.remove(&2);
    assert_eq!(code(&world.get(3, "/3311/0/1")), "4.01");
}

/// Every method there is, and those that there are not, with each kind of path, option and payload.
/// So this also asks for what is not there yet, and a new operation cannot be without a check.
#[test]
fn no_request_gets_to_an_object_without_a_right() {
    let everything = |rights: &[Rights]| {
        let mut world = World::new(rights.iter().cloned());
        let mut called = BTreeSet::new();
        let json = |uri: &str| {
            let at = path(uri);
            let at = match at {
                Path::Root | Path::Object(_) => Path::Resource(3311, 7, 1),
                Path::Instance(object, instance) => Path::Resource(object, instance, 1),
                at => at,
            };
            format!(r#"[{{"n":"{at}","v":1}}]"#).into_bytes()
        };
        let named = br#"[{"n":"/3311"},{"n":"/3311/0/1"}]"#.to_vec();
        let two = br#"[{"n":"/3311/0/1","v":1},{"n":"/3311/1/1","v":1}]"#.to_vec();
        let uris = [
            "/",
            "/3311",
            "/3311/0",
            "/3311/0/1",
            "/3311/0/2",
            "/3311/0/4",
            "/3311/0/4/0",
        ];
        for uri in uris {
            let payloads = [
                (None, Vec::new()),
                (Some(TEXT), b"1".to_vec()),
                (Some(TLV), vec![0xc1, 1, 1]),
                (Some(JSON), json(uri)),
                (Some(JSON), named.clone()),
                (Some(JSON), two.clone()),
            ];
            for method in 0x01..0x20_u8 {
                for (format, payload) in &payloads {
                    for accept in [None, Some(LINK), Some(JSON), Some(TLV)] {
                        for (query, observed) in [("", false), ("?pmin=1", false), ("", true)] {
                            let mut ask = request(RequestType::Get, &format!("{uri}{query}"));
                            if observed {
                                observe::set_action(&mut ask, Action::Register);
                            }
                            ask.header.code = method.into();
                            for (option, number_of) in [
                                (CoapOption::ContentFormat, format),
                                (CoapOption::Accept, &accept),
                            ] {
                                if let Some(it) = number_of {
                                    ask.add_option(option, number(*it));
                                }
                            }
                            ask.payload.clone_from(payload);
                            world.message_id += 1;
                            ask.header.message_id = world.message_id;
                            world.receive(2, &ask);
                            world.sent(2);
                            called.append(&mut world.things.lights.calls.take());
                            let levels = BTreeMap::from([(0, 10), (1, 11), (2, 12)]);
                            if world.things.lights.levels != levels {
                                world.things.lights.levels = levels;
                                *world.access() = things(rights.iter().cloned()).access.unwrap();
                            }
                        }
                    }
                }
            }
        }
        called
    };
    let all = [
        shared(0, all_but(NONE)),
        shared(1, all_but(NONE)),
        Rights::to_create(3311).grant(2, CREATE),
    ];
    let every_call = BTreeSet::from([
        "read",
        "write",
        "can_write",
        "replace",
        "execute",
        "create",
        "delete",
    ]);
    assert_eq!(everything(&all), every_call);
    let none = [
        shared(0, NONE),
        shared(1, NONE),
        Rights::to_create(3311).grant(1, CREATE),
    ];
    assert_eq!(everything(&none), BTreeSet::new());
}

/// What an object around the one of the crate says of it.
#[derive(Clone, Copy, PartialEq)]
enum Says {
    /// It passes it on.
    Which,
    /// It has not thought of it.
    Nothing,
    /// That the application checks by itself.
    ItChecks,
}

/// The object as part of another, which an application may have to store it.
struct Stored(AccessControl);

/// One that passes on everything but that there is ours inside.
struct Forgetful(Stored);

/// An application's own.
struct Own(Stored);

macro_rules! passes_on {
    () => {
        fn definition(&self) -> Definition<'_> {
            self.0.definition()
        }

        fn instances(&self) -> Vec<u16> {
            self.0.instances()
        }

        fn has(&self, instance: u16, resource: u16) -> bool {
            self.0.has(instance, resource)
        }

        fn read(
            &mut self,
            instance: u16,
            resource: u16,
            request: &mut Request<Contents>,
        ) -> Result<Contents, Error> {
            self.0.read(instance, resource, request)
        }

        fn write(
            &mut self,
            instance: u16,
            values: Values,
            request: &mut Request,
        ) -> Result<(), Error> {
            self.0.write(instance, values, request)
        }
    };
}

impl Object for Stored {
    passes_on!();

    fn access_control(&mut self) -> Option<&mut AccessControl> {
        self.0.access_control()
    }

    fn delete(&mut self, _instance: u16, _request: &mut Request) -> Result<(), Error> {
        Err(Error::NotAllowed)
    }
}

impl Object for Forgetful {
    passes_on!();

    fn delete(&mut self, _instance: u16, _request: &mut Request) -> Result<(), Error> {
        Err(Error::NotAllowed)
    }
}

impl Object for Own {
    passes_on!();

    fn checks_access(&self) -> bool {
        true
    }

    fn delete(&mut self, _instance: u16, _request: &mut Request) -> Result<(), Error> {
        Err(Error::NotAllowed)
    }
}

/// What server 1 gets for these requests, when the object is inside of another that says this.
fn answers_around(access: AccessControl, says: Says) -> Vec<String> {
    let access = Stored(access);
    let access: Box<dyn Object> = match says {
        Says::Which => Box::new(access),
        Says::Nothing => Box::new(Forgetful(access)),
        Says::ItChecks => Box::new(Own(access)),
    };
    let mut objects: Vec<Box<dyn Object>> = vec![
        Box::new(Server::new(1, 300)),
        Box::new(Device::default()),
        access,
    ];
    let random = count as fn(&mut [u8]);
    let parameters = Register::new("dev", 300);
    let mut client = Client::new(parameters, &mut objects, Config::default(), random).unwrap();
    client.register(START);
    let sent = client.poll_transmit(START).unwrap();
    let register = Packet::from_bytes(&sent).unwrap();
    let mut reply = Packet::new();
    reply.header.set_type(MessageType::Acknowledgement);
    reply.header.message_id = register.header.message_id;
    reply.header.code = MessageClass::Response(ResponseType::Created);
    reply.set_token(register.get_token().to_vec());
    reply.add_option(CoapOption::LocationPath, b"rd".to_vec());
    client.receive(&reply.to_bytes().unwrap(), &mut objects, START);

    let mut own = request(RequestType::Put, "/2/0/3");
    own.add_option(CoapOption::ContentFormat, number(JSON));
    own.payload = br#"[{"n":"/2/0/3","v":1}]"#.to_vec();
    let requests = [request(RequestType::Get, "/3/0/16"), own];
    let answers = requests
        .into_iter()
        .enumerate()
        .map(|(index, mut request)| {
            request.header.message_id = 100 + index as u16;
            client.receive(&request.to_bytes().unwrap(), &mut objects, START);
            let answer = client.poll_transmit(START).unwrap();
            code(&Packet::from_bytes(&answer).unwrap())
        });
    answers.collect()
}

#[test]
fn an_object_around_this_one_cannot_turn_the_checks_off_by_mistake() {
    let mut access = AccessControl::default();
    access.put(Rights::new(3, 0, 1));
    let of_server = access.clone();
    access.put(Rights::new(3, 0, 9));
    assert_eq!(
        answers_around(of_server.clone(), Says::Which),
        ["2.05", "2.04"]
    );
    assert_eq!(
        answers_around(access.clone(), Says::Which),
        ["4.01", "4.01"]
    );
    // It gives nothing to anybody, also not what the instances do.
    assert_eq!(answers_around(of_server, Says::Nothing), ["4.01", "4.01"]);
    assert_eq!(
        answers_around(access.clone(), Says::Nothing),
        ["4.01", "4.01"]
    );
    // Without instances there is nothing to check.
    let empty = AccessControl::default();
    assert_eq!(answers_around(empty, Says::Nothing), ["2.05", "4.04"]);
    // An application can say that it checks by itself.
    assert_eq!(answers_around(access, Says::ItChecks), ["2.05", "2.04"]);
}
