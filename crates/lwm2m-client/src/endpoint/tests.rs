extern crate std;

use alloc::{
    boxed::Box,
    collections::{BTreeMap, BTreeSet},
    format,
    string::{String, ToString},
    vec,
};
use core::cell::Cell;

use lwm2m_core::{
    coap::{
        CoapOption, MessageClass, MessageType, RequestType, ResponseType,
        option_value::OptionValueU16,
    },
    data::Value,
};

#[cfg(feature = "access-control")]
mod rights;

use super::*;
use crate::{
    Contents, Definition, Object, Request, Resource, Values,
    objects::{Credentials, Security, SecurityAccount, Server as ServerObject, ServerInstance},
};

const MINUTE: u64 = 60;
const DAY: u64 = 24 * 60;

/// What a server does with a Register, or a bootstrap server with a Bootstrap-Request.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Answers {
    Accept,
    Refuse(ResponseType),
    /// It answers nothing at all.
    Nothing,
    /// It says that it has the request, and never answers it.
    Acknowledge,
    /// It ends the connection.
    HangUp,
    /// It ends the connection with this DTLS alert.
    Alert(u8),
}

use Answers::{Accept, Acknowledge, Alert, HangUp, Nothing, Refuse};

/// One that fails at once, and not only once all transmissions are over.
const BUSY: Answers = Refuse(ResponseType::ServiceUnavailable);
const FORBIDDEN: Answers = Refuse(ResponseType::Forbidden);

std::thread_local! {
    /// What [`count`] gives next. Each [`World`] begins anew, so that every run of a test is the same.
    static NEXT: Cell<u32> = const { Cell::new(1) };
}

/// Counts, so that no two tokens are the same.
fn count(bytes: &mut [u8]) {
    let next = NEXT.replace(NEXT.get() + 1).to_be_bytes();
    bytes[..4].copy_from_slice(&next);
}

/// Asks to answer each read later.
#[derive(Default)]
struct Slow {
    ticket: Option<Ticket<Contents>>,
    action: Option<Ticket>,
    changes: i64,
    /// Which server is writing the value that comes in pieces.
    writer: Option<u16>,
    /// The servers whose values did not come to their end.
    #[cfg(feature = "firmware-update")]
    ended: Vec<u16>,
}

const SLOW: Definition<'static> = Definition::new(
    9,
    &[
        Resource::read(0, lwm2m_core::data::ValueType::Integer),
        // Whether there is a writer.
        Resource::read(1, lwm2m_core::data::ValueType::Boolean),
        // How often something was done to one of those below.
        Resource::read(3, lwm2m_core::data::ValueType::Integer),
        Resource::write(4, lwm2m_core::data::ValueType::Integer),
        Resource::read_write(5, lwm2m_core::data::ValueType::Integer).multiple(),
        Resource::execute(6),
        // It is refused, but only once something has changed.
        Resource::write(7, lwm2m_core::data::ValueType::Integer),
        // It is answered later.
        Resource::write(8, lwm2m_core::data::ValueType::Integer),
        #[cfg(feature = "firmware-update")]
        Resource::write(2, lwm2m_core::data::ValueType::Opaque).in_pieces(),
    ],
);

impl Object for Slow {
    fn definition(&self) -> Definition<'_> {
        SLOW
    }

    fn read(
        &mut self,
        _: u16,
        resource: u16,
        request: &mut Request<Contents>,
    ) -> Result<Contents, Error> {
        if resource == 1 {
            return Ok(self.writer.is_some().into());
        }
        if resource == 3 {
            return Ok(self.changes.into());
        }
        if resource == 5 {
            return Ok([(0, self.changes)].into_iter().collect());
        }
        self.ticket = Some(request.later()?);
        Err(Error::Later)
    }

    fn write(&mut self, _: u16, values: Values, request: &mut Request) -> Result<(), Error> {
        self.changes += 1;
        if values.contains_key(&8) {
            self.action = Some(request.later()?);
            return Err(Error::Later);
        }
        match values.contains_key(&7) {
            true => Err(Error::Internal),
            false => Ok(()),
        }
    }

    fn execute(
        &mut self,
        _: u16,
        _: u16,
        _: &lwm2m_core::arguments::Arguments,
        _: &mut Request,
    ) -> Result<(), Error> {
        self.changes += 1;
        Ok(())
    }

    #[cfg(feature = "firmware-update")]
    fn write_piece(
        &mut self,
        _: u16,
        _: u16,
        piece: crate::Piece,
        request: &mut Request,
    ) -> Result<(), Error> {
        let expected = (piece.offset > 0).then_some(request.server());
        if self.writer != expected {
            return Err(Error::NotAllowed);
        }
        self.writer = (!piece.is_last).then_some(request.server());
        Ok(())
    }

    #[cfg(feature = "firmware-update")]
    fn write_ended(&mut self, _: u16, _: u16, server: u16) {
        // It is also told of the one that it has refused.
        if self.writer == Some(server) {
            self.writer = None;
            self.ended.push(server);
        }
    }

    fn delete(&mut self, _instance: u16, _request: &mut Request) -> Result<(), Error> {
        Err(Error::NotAllowed)
    }
}

/// Has an instance for each value.
#[derive(Default)]
struct Many {
    values: BTreeMap<u16, i64>,
    /// The instance that refuses what is written, but has changed by then.
    refuses: Option<u16>,
    /// Whether an instance can be deleted, unless it refuses.
    can_delete: bool,
    reads: usize,
}

const MANY: Definition<'static> = Definition::new(
    10,
    &[Resource::read_write(
        0,
        lwm2m_core::data::ValueType::Integer,
    )],
)
.multiple();

impl Object for Many {
    fn definition(&self) -> Definition<'_> {
        MANY
    }

    fn instances(&self) -> Vec<u16> {
        self.values.keys().copied().collect()
    }

    fn read(
        &mut self,
        instance: u16,
        _: u16,
        _: &mut Request<Contents>,
    ) -> Result<Contents, Error> {
        self.reads += 1;
        Ok(self.values[&instance].into())
    }

    fn write(&mut self, instance: u16, _: Values, _: &mut Request) -> Result<(), Error> {
        *self.values.get_mut(&instance).unwrap() += 1;
        match self.refuses == Some(instance) {
            true => Err(Error::Internal),
            false => Ok(()),
        }
    }

    fn can_write(&self, _: &BTreeMap<u16, Values>, _: u16) -> crate::CanWrite {
        crate::CanWrite::Yes
    }

    fn delete(&mut self, instance: u16, _: &mut Request) -> Result<(), Error> {
        if !self.can_delete || self.refuses == Some(instance) {
            return Err(Error::NotAllowed);
        }
        self.values.remove(&instance);
        Ok(())
    }
}

/// An Access Control object of the application's own, without which a device can have only one server when
/// the feature is not there.
#[cfg(not(feature = "access-control"))]
struct OwnRights;

#[cfg(not(feature = "access-control"))]
impl Object for OwnRights {
    fn definition(&self) -> Definition<'_> {
        Definition::new(2, &[]).multiple()
    }

    fn instances(&self) -> Vec<u16> {
        Vec::new()
    }

    fn read(&mut self, _: u16, _: u16, _: &mut Request<Contents>) -> Result<Contents, Error> {
        Err(Error::Internal)
    }

    fn delete(&mut self, _: u16, _: &mut Request) -> Result<(), Error> {
        Err(Error::NotAllowed)
    }
}

#[cfg(not(feature = "access-control"))]
type Things = (Security, ServerObject, Device, Slow, Many, OwnRights);
#[cfg(feature = "access-control")]
type Things = (
    Security,
    ServerObject,
    Device,
    Slow,
    Many,
    crate::objects::AccessControl,
    rights::Parts,
    crate::objects::ConnectivityMonitoring,
);

/// A device with its servers, whose clock only goes forward when there is nothing to do.
struct World {
    endpoint: Endpoint<fn(&mut [u8])>,
    objects: Things,
    now: Duration,
    /// By short server ID. The bootstrap server is 0.
    answers: BTreeMap<u16, Answers>,
    /// What the bootstrap server asks for before it is done.
    configuration: Vec<(RequestType, String, Vec<Node>)>,
    /// What it asks for in every other bootstrap, if that is not the same.
    other_configuration: Vec<(RequestType, String, Vec<Node>)>,
    /// What the servers got, with when in seconds. No message is there twice.
    log: Vec<(u64, String)>,
    /// How many bytes of requests they got.
    bytes: usize,
    /// The last of those.
    last: Option<Packet>,
    /// The Uri-Host option of each of those.
    hosts: Vec<Option<Vec<u8>>>,
    seen: BTreeSet<(Peer, u16)>,
    /// Over which connection each Register came, also one that was sent again.
    registers: Vec<Peer>,
    connected: BTreeMap<Peer, Option<u16>>,
    /// What the servers got that is no request, by their IDs.
    answered: Vec<(u16, Packet)>,
    next_id: Cell<u16>,
    events: Vec<Event>,
    /// Whether the test says when the changes of a bootstrap are stored, and those that are not.
    stores_later: bool,
    changes: Option<Changes>,
    /// Whether a connection can be made for the bootstrap server to start.
    is_reachable: bool,
    /// Whether the test does itself what the bootstrap server does once it is asked, and over which
    /// connection it was.
    is_by_hand: bool,
    asked_by: Option<Peer>,
}

fn uri(id: u16) -> String {
    format!("coap://server-{id}.example.com")
}

fn listening() -> Config {
    Config {
        listen: true,
        ..Config::default()
    }
}

impl World {
    /// One with an account of the bootstrap server, as instance 0 of the Security object.
    fn new() -> Self {
        Self::with(Config::default())
    }

    fn with(config: Config) -> Self {
        NEXT.set(1);
        let account = SecurityAccount::bootstrap(uri(0), Credentials::None);
        let endpoint = Endpoint::new(Register::new("dev", 300), config, count as fn(&mut [u8]));
        Self {
            endpoint: endpoint.unwrap(),
            objects: (
                Security::new(account),
                ServerObject::default(),
                Device::default(),
                Slow::default(),
                Many::default(),
                #[cfg(not(feature = "access-control"))]
                OwnRights,
                #[cfg(feature = "access-control")]
                crate::objects::AccessControl::default(),
                #[cfg(feature = "access-control")]
                rights::Parts::default(),
                #[cfg(feature = "access-control")]
                rights::network(),
            ),
            now: Duration::ZERO,
            answers: BTreeMap::new(),
            configuration: Vec::new(),
            other_configuration: Vec::new(),
            log: Vec::new(),
            bytes: 0,
            last: None,
            hosts: Vec::new(),
            seen: BTreeSet::new(),
            registers: Vec::new(),
            connected: BTreeMap::new(),
            answered: Vec::new(),
            next_id: Cell::new(1000),
            events: Vec::new(),
            stores_later: false,
            changes: None,
            is_reachable: true,
            is_by_hand: false,
            asked_by: None,
        }
    }

    /// One that lets the bootstrap server start.
    fn listening() -> Self {
        Self::with(listening())
    }

    /// One with a limit to the bootstraps that servers trigger, and no other protection.
    fn with_few_triggers() -> Self {
        Self::with(Config {
            limit_triggers: true,
            ..Config::default()
        })
    }

    /// The connection to the bootstrap server.
    fn bootstrap_peer(&self) -> Option<Peer> {
        let mut peers = self.connected.iter();
        peers.find(|(_, server)| server.is_none()).map(|it| *it.0)
    }

    /// Has the bootstrap server configure the device without being asked.
    fn configure_now(&mut self) {
        let peer = self.bootstrap_peer().unwrap();
        for (method, path, nodes) in self.configuration.clone() {
            self.ask(peer, method, &path, &nodes);
        }
        self.ask(peer, RequestType::Post, "/bs", &[]);
        self.settle();
    }

    /// What the bootstrap said since the last time.
    fn bootstrap_events(&mut self) -> Vec<bootstrap::Event> {
        let events = mem::take(&mut self.events).into_iter();
        let events = events.filter_map(|event| match event {
            Event::Bootstrap(event) => Some(event),
            Event::Server { .. } | Event::AccountPurged { .. } => None,
        });
        events.collect()
    }

    /// With the account of a server, as the instance with its ID in both objects.
    fn server(mut self, id: u16, answers: Answers, set: impl FnOnce(&mut ServerInstance)) -> Self {
        let account = SecurityAccount::server(id, uri(id), Credentials::None);
        self.objects.0.accounts.insert(id, account);
        let mut instance = ServerInstance::new(id, 86_400);
        set(&mut instance);
        self.objects.1.accounts.insert(id, instance);
        self.answers.insert(id, answers);
        self
    }

    fn without_bootstrap_server(mut self) -> Self {
        self.objects.0.accounts.remove(&0);
        self
    }

    fn start(mut self) -> Self {
        self.endpoint.start(&mut self.objects, self.now).unwrap();
        self.settle();
        self
    }

    /// Has the bootstrap server write the accounts of these servers.
    fn configure(&mut self, servers: &[(u16, &[(u16, Value)])]) {
        for (id, more) in servers {
            let of =
                |object, resource, value| Node::new(Path::Resource(object, *id, resource), value);
            let security = vec![
                of(0, 0, Value::String(uri(*id))),
                of(0, 1, false.into()),
                of(0, 2, 3.into()),
                of(0, 3, Value::Opaque(Vec::new())),
                of(0, 4, Value::Opaque(Vec::new())),
                of(0, 5, Value::Opaque(Vec::new())),
                of(0, 10, u32::from(*id).into()),
            ];
            let mut server = vec![
                of(1, 0, u32::from(*id).into()),
                of(1, 1, 600.into()),
                of(1, 6, true.into()),
                of(1, 7, "U".into()),
            ];
            server.extend((more.iter()).map(|(resource, value)| of(1, *resource, value.clone())));
            for (object, nodes) in [(0, security), (1, server)] {
                let path = format!("/{object}/{id}");
                self.configuration.push((RequestType::Put, path, nodes));
            }
        }
    }

    /// Has it write the accounts of the Security object as this instance.
    fn move_to(&mut self, instance: u16) {
        for (_, path, nodes) in &mut self.configuration {
            if path.starts_with("/0/") && !nodes.is_empty() {
                *path = format!("/0/{instance}");
                for node in nodes {
                    let Path::Resource(object, _, resource) = node.path else {
                        panic!("{node:?}");
                    };
                    node.path = Path::Resource(object, instance, resource);
                }
            }
        }
    }

    fn delete(&mut self, path: &str) {
        let delete = (RequestType::Delete, path.to_string(), Vec::new());
        self.configuration.push(delete);
    }

    fn receive(&mut self, peer: Peer, packet: &Packet) {
        let datagram = packet.to_bytes().unwrap();
        (self.endpoint).receive(peer, &datagram, &mut self.objects, self.now);
    }

    fn stored(&mut self) -> Result<(), StoredError> {
        let changes = self.changes.take().unwrap();
        (self.endpoint).stored(&changes, &mut self.objects, self.now)
    }

    /// Lets everybody do what there is to do at this time.
    fn settle(&mut self) {
        loop {
            while let Some(event) = self.endpoint.poll_event() {
                if let Event::Bootstrap(bootstrap::Event::Finished { changes, .. }) = &event {
                    self.changes = Some(changes.clone());
                    if !self.stores_later {
                        self.stored().unwrap();
                    }
                }
                if let Event::AccountPurged { changes, .. } = &event {
                    let gone = Changes::of(changes, 0).unwrap();
                    assert!(gone.values().eq([&bootstrap::Change::Delete]));
                    assert_eq!(bootstrap::first_account(&mut self.objects), None);
                    self.log.push((self.now.as_secs(), "purged".to_string()));
                }
                self.events.push(event);
            }
            match self.endpoint.poll_transmit(self.now) {
                Some(Transmit::Datagram(peer, datagram)) => {
                    let packet = Packet::from_bytes(&datagram).unwrap();
                    if self.connected.contains_key(&peer) {
                        self.serve(peer, &packet);
                    } else if let Some(instance) = self.endpoint.security_instance(peer) {
                        let account = &self.objects.0.accounts[&instance];
                        assert_eq!(account.short_server_id, peer.short_server_id());
                        let server = account.short_server_id;
                        self.connects(peer, server);
                        (self.endpoint).connected(peer, &mut self.objects, self.now);
                    }
                }
                Some(Transmit::Connect(peer)) => {
                    assert!(!self.connected.contains_key(&peer));
                    self.log.push((self.now.as_secs(), "connect".to_string()));
                    if self.is_reachable {
                        self.connects(peer, None);
                        (self.endpoint).connected(peer, &mut self.objects, self.now);
                    }
                }
                Some(Transmit::Close(peer)) => drop(self.connected.remove(&peer)),
                None => return,
            }
        }
    }

    /// Has a new connection. Its message IDs begin anew, and one may be as one from before.
    fn connects(&mut self, peer: Peer, server: Option<u16>) {
        self.seen.retain(|(other, _)| *other != peer);
        self.connected.insert(peer, server);
    }

    fn acknowledge(&mut self, peer: Peer, packet: &Packet) {
        let mut acknowledgement = Packet::new();
        let header = &mut acknowledgement.header;
        header.set_type(MessageType::Acknowledgement);
        header.code = MessageClass::Empty;
        header.message_id = packet.header.message_id;
        self.receive(peer, &acknowledgement);
    }

    /// Does what a server does with a message.
    fn serve(&mut self, peer: Peer, packet: &Packet) {
        let id = self.connected[&peer].unwrap_or(0);
        let MessageClass::Request(method) = packet.header.code else {
            self.answered.push((id, packet.clone()));
            if packet.header.get_type() == MessageType::Confirmable {
                self.acknowledge(peer, packet);
            }
            return;
        };
        self.bytes += packet.to_bytes().unwrap().len();
        self.last = Some(packet.clone());
        let path = packet.get_option(CoapOption::UriPath).unwrap();
        let path: Vec<_> = path
            .iter()
            .map(|it| core::str::from_utf8(it).unwrap())
            .collect();
        let (what, code) = match (method, path.as_slice()) {
            (RequestType::Post, ["bs"]) => ("bootstrap".to_string(), ResponseType::Changed),
            (RequestType::Post, ["rd"]) => (format!("register {id}"), ResponseType::Created),
            (RequestType::Post, ["rd", _]) => (format!("update {id}"), ResponseType::Changed),
            (RequestType::Delete, ["rd", _]) => (format!("deregister {id}"), ResponseType::Deleted),
            other => panic!("{other:?}"),
        };
        if path == ["rd"] {
            self.registers.push(peer);
        }
        if self.seen.insert((peer, packet.header.message_id)) {
            self.log.push((self.now.as_secs(), what));
            let host = packet.get_first_option(CoapOption::UriHost);
            self.hosts.push(host.cloned());
        }
        let code = match self.answers.get(&id).copied().unwrap_or(Accept) {
            Accept => code,
            Refuse(code) => code,
            Nothing => return,
            Acknowledge => return self.acknowledge(peer, packet),
            HangUp => {
                self.connected.remove(&peer);
                return (self.endpoint).disconnected(peer, &mut self.objects, self.now);
            }
            Alert(alert) => {
                self.connected.remove(&peer);
                (self.endpoint).alert_received(peer, alert, &mut self.objects, self.now);
                return (self.endpoint).disconnected(peer, &mut self.objects, self.now);
            }
        };
        let mut answer = Packet::new();
        answer.header.set_type(MessageType::Acknowledgement);
        answer.header.message_id = packet.header.message_id;
        answer.header.code = MessageClass::Response(code);
        answer.set_token(packet.get_token().to_vec());
        if code == ResponseType::Created {
            answer.add_option(CoapOption::LocationPath, "rd".into());
            answer.add_option(CoapOption::LocationPath, "1".into());
        }
        if code == ResponseType::ServiceUnavailable {
            // So the times of the device count.
            answer.add_option(CoapOption::MaxAge, Vec::new());
        }
        self.receive(peer, &answer);
        if path == ["bs"] && self.is_by_hand {
            self.asked_by = Some(peer);
        } else if path == ["bs"] && code == ResponseType::Changed {
            for (method, path, nodes) in self.configuration.clone() {
                self.ask(peer, method, &path, &nodes);
            }
            self.ask(peer, RequestType::Post, "/bs", &[]);
            if !self.other_configuration.is_empty() {
                mem::swap(&mut self.configuration, &mut self.other_configuration);
            }
        }
    }

    /// Sends a request of a server.
    fn ask(&mut self, peer: Peer, method: RequestType, path: &str, nodes: &[Node]) {
        let request = self.request_with(method, path, nodes);
        self.receive(peer, &request);
    }

    /// The code of the answer to a request of a server.
    fn answer(&mut self, peer: Peer) -> ResponseType {
        match self.endpoint.poll_transmit(self.now) {
            Some(Transmit::Datagram(to, datagram)) if to == peer => {
                match Packet::from_bytes(&datagram).unwrap().header.code {
                    MessageClass::Response(code) => code,
                    other => panic!("{other:?}"),
                }
            }
            other => panic!("{other:?}"),
        }
    }

    fn peer(&self, id: u16) -> Peer {
        let mut peers = self.connected.iter();
        *peers.find(|(_, server)| **server == Some(id)).unwrap().0
    }

    /// Goes on for so many minutes.
    fn run(&mut self, minutes: u64) {
        self.run_until(self.now + Duration::from_secs(minutes * MINUTE));
    }

    fn run_until(&mut self, end: Duration) {
        while let Some(at) = self.endpoint.poll_timeout().filter(|at| *at <= end) {
            assert!(at >= self.now, "it goes back in time");
            self.now = at;
            self.endpoint.handle_timeout(&mut self.objects, self.now);
            self.settle();
        }
        self.now = end;
    }

    /// What the servers got since this was called last, without the Updates.
    fn log(&mut self) -> Vec<String> {
        let log = mem::take(&mut self.log).into_iter();
        (log.filter(|(_, what)| !what.starts_with("update")))
            .map(|(at, what)| format!("{at} {what}"))
            .collect()
    }

    /// The same with the Updates.
    fn whole_log(&mut self) -> Vec<String> {
        let log = mem::take(&mut self.log).into_iter();
        log.map(|(at, what)| format!("{at} {what}")).collect()
    }

    /// When the bootstrap server was asked.
    fn bootstraps(&mut self) -> Vec<u64> {
        let log = mem::take(&mut self.log).into_iter();
        let bootstraps = log.filter(|(_, what)| what == "bootstrap");
        bootstraps.map(|(at, _)| at).collect()
    }

    fn request(&self, method: RequestType, path: &str) -> Packet {
        let mut request = Packet::new();
        self.next_id.set(self.next_id.get() + 1);
        request.header.message_id = self.next_id.get();
        request.header.set_type(MessageType::Confirmable);
        request.header.code = MessageClass::Request(method);
        request.set_token(self.next_id.get().to_be_bytes().to_vec());
        for segment in path.split('/').filter(|segment| !segment.is_empty()) {
            request.add_option(CoapOption::UriPath, segment.into());
        }
        request
    }

    fn request_with(&self, method: RequestType, path: &str, nodes: &[Node]) -> Packet {
        let mut request = self.request(method, path);
        if !nodes.is_empty() {
            let format = DataFormat::SenmlCbor;
            request.payload = format.encode(path.parse().unwrap(), None, nodes).unwrap();
            let format = OptionValueU16(format.content_format());
            request.add_option_as(CoapOption::ContentFormat, format);
        }
        request
    }

    /// Has a server observe a resource.
    fn observe(&mut self, server: u16, path: &str) {
        let mut observe = self.request(RequestType::Get, path);
        observe.add_option(CoapOption::Observe, Vec::new());
        self.receive(self.peer(server), &observe);
        self.settle();
    }

    /// How many notifications a server got since the last call for any.
    fn notifications<const N: usize>(&mut self, servers: [u16; N]) -> [usize; N] {
        let answered = mem::take(&mut self.answered);
        servers.map(|server| {
            let told = answered.iter().filter(|(id, packet)| {
                *id == server
                    && packet.header.get_type() != MessageType::Acknowledgement
                    && packet.get_option(CoapOption::Observe).is_some()
            });
            told.count()
        })
    }

    fn is_registered(&self, id: u16) -> bool {
        (self.endpoint.client(id)).is_some_and(|client| client.is_registered())
    }
}

fn ordered(order: u64) -> impl Fn(&mut ServerInstance) {
    move |server| server.registration_order = Some(order)
}

fn blocking(order: u64) -> impl Fn(&mut ServerInstance) {
    move |server| {
        server.registration_order = Some(order);
        server.block_on_failure = Some(true);
    }
}

/// One that does not make the device bootstrap.
fn patient(set: impl Fn(&mut ServerInstance)) -> impl Fn(&mut ServerInstance) {
    move |server| {
        set(server);
        server.bootstrap_on_failure = Some(false);
    }
}

fn any(_: &mut ServerInstance) {}

fn order(value: u64) -> (u16, Value) {
    (13, Value::Unsigned(value))
}

#[test]
fn servers_register_in_their_order_and_those_without_one_at_once() {
    let mut world = World::new()
        .server(1, Accept, |server| {
            ordered(7)(server);
            server.registration_delay = Some(5);
        })
        .server(2, Accept, any)
        .server(3, Accept, ordered(1))
        .server(4, Accept, |server| server.registration_delay = Some(3))
        .server(5, Accept, ordered(7))
        .start();
    world.run(1);
    let expected = [
        "0 register 2",
        "0 register 3",
        "3 register 4",
        "5 register 1",
        "5 register 5",
    ];
    assert_eq!(world.log(), expected);
    let servers = world.endpoint.servers();
    let servers: Vec<_> = servers.map(|server| server.short_server_id).collect();
    assert_eq!(servers, [2, 4, 3, 1, 5]);
}

#[test]
fn each_request_names_the_host_of_its_server() {
    let mut world = World::new();
    world.configure(&[(1, &[]), (2, &[]), (3, &[])]);
    for (id, host) in [(2, "SERVER-2.Example%2ecom:5683/"), (3, "192.0.2.3")] {
        let mut nodes = world.configuration.iter_mut().flat_map(|(_, _, it)| it);
        let node = nodes.find(|it| it.path == Path::Resource(0, id, 0));
        node.unwrap().value = format!("coap://{host}").into();
    }
    let mut world = world.start();
    world.run(1);
    (world.endpoint).update(&mut world.objects, world.now);
    world.settle();
    (world.endpoint).deregister(&mut world.objects, world.now);
    world.settle();
    let log = world.log.iter().map(|(_, what)| what.as_str());
    let all: BTreeSet<_> = log.zip(&world.hosts).collect();
    let mut expected = vec![("bootstrap", Some("server-0.example.com"))];
    for (id, host) in [
        (1, Some("server-1.example.com")),
        (2, Some("server-2.example.com")),
        (3, None),
    ] {
        expected.extend(match id {
            1 => ["register 1", "update 1", "deregister 1"].map(|what| (what, host)),
            2 => ["register 2", "update 2", "deregister 2"].map(|what| (what, host)),
            _ => ["register 3", "update 3", "deregister 3"].map(|what| (what, host)),
        });
    }
    let expected: Vec<_> = (expected.into_iter())
        .map(|(what, host)| (what, host.map(|host| host.as_bytes().to_vec())))
        .collect();
    let expected: BTreeSet<_> = expected.iter().map(|(what, host)| (*what, host)).collect();
    assert_eq!(all, expected);
}

#[test]
fn a_server_that_does_not_block_holds_up_the_next_for_one_sequence() {
    let mut world = World::new()
        .server(1, BUSY, |server| {
            patient(ordered(1))(server);
            server.retry_count = Some(2);
            server.retry_timer = Some(10);
            server.sequence_delay = Some(100);
            server.sequence_count = Some(2);
        })
        .server(2, Accept, ordered(2))
        .start();
    world.run(3);
    let expected = [
        "0 register 1",
        "10 register 1",
        "10 register 2",
        "110 register 1",
        "120 register 1",
    ];
    assert_eq!(world.log(), expected);
    assert!(world.is_registered(2));
}

#[test]
fn a_register_that_was_not_sent_is_no_failure_of_the_server() {
    let mut world = World::new()
        .server(1, Nothing, |server| {
            ordered(1)(server);
            server.retry_count = Some(1);
        })
        .start();
    world.run(0);
    let server = &mut world.endpoint.servers[0];
    let now = Duration::from_secs(1);
    server.failed(&Failure::NotSent(SendError::TooFast), false, now);
    assert!(server.stage == Stage::Trying && server.failures == 0);
    server.failed(&Failure::TimedOut, false, now);
    assert!(server.stage == Stage::Settled && server.failures == 1);
}

#[test]
fn a_server_that_blocks_holds_up_those_after_it_until_it_is_registered() {
    let mut world = World::new()
        .server(1, BUSY, |server| {
            patient(blocking(1))(server);
            server.retry_count = Some(1);
            server.sequence_delay = Some(100);
            server.sequence_count = Some(2);
        })
        .server(2, Accept, ordered(2))
        .server(3, Accept, any)
        .start();
    world.run(10);
    let expected = ["0 register 3", "0 register 1", "100 register 1"];
    // As one server is registered, not all have failed.
    assert_eq!(world.log(), expected);
    let peer = world.peer(3);
    world.answers.insert(3, BUSY);
    world.answers.insert(1, Accept);
    (world.endpoint).disconnected(peer, &mut world.objects, world.now);
    world.connected.remove(&peer);
    world.settle();
    world.answers.insert(0, Nothing);
    world.run(2 * DAY);
    // Now they have, and it begins again.
    let log = world.log();
    let of_2 = log.iter().position(|what| what.ends_with("register 2"));
    let of_2 = of_2.unwrap();
    assert_eq!(
        log[of_2 - 1..=of_2],
        ["86500 register 1", "86500 register 2"]
    );
}

#[test]
fn a_failure_makes_the_device_bootstrap_unless_the_server_says_not_to() {
    let mut world = World::new()
        .server(1, BUSY, any)
        .server(2, Accept, any)
        .start();
    world.answers.insert(0, Nothing);
    world.run(16);
    let attempts = [0, 60, 180, 420, 900].map(|at| format!("{at} register 1"));
    let mut log = world.log();
    assert_eq!(log.remove(1), "0 register 2");
    assert_eq!(log.pop().unwrap(), "900 bootstrap");
    assert_eq!(log, attempts);

    let mut world = World::new()
        .server(1, BUSY, patient(any))
        .server(2, Accept, any)
        .start();
    world.run(16);
    assert!(!world.log().contains(&"900 bootstrap".into()));
}

#[test]
fn a_device_of_1_0_bootstraps_only_when_all_servers_fail() {
    let of_1_0 = |set: fn(&mut ServerInstance), second| {
        let mut world = World::new();
        let mut parameters = Register::new("dev", 300);
        parameters.version = ProtocolVersion::V1_0;
        world.endpoint = Endpoint::new(parameters, Config::default(), count as _).unwrap();
        let mut world = world.server(1, BUSY, set).server(2, second, any).start();
        world.answers.insert(0, Nothing);
        world.run(16);
        world.log().contains(&"900 bootstrap".into())
    };
    assert!(!of_1_0(any, Accept));
    assert!(of_1_0(any, BUSY));
    // It does not have the resource, whatever the application sets.
    let eager = |server: &mut ServerInstance| server.bootstrap_on_failure = Some(true);
    assert!(!of_1_0(eager, Accept));
}

#[test]
fn a_refusal_does_not_make_a_device_of_1_0_bootstrap() {
    let mut world = World::new();
    let mut parameters = Register::new("dev", 300);
    parameters.version = ProtocolVersion::V1_0;
    world.endpoint = Endpoint::new(parameters, Config::default(), count as _).unwrap();
    let mut world = world.server(1, FORBIDDEN, any).server(2, Accept, any);
    world = world.start();
    world.run(1);
    assert!(!world.log().iter().any(|what| what.ends_with("bootstrap")));
}

#[test]
fn the_device_bootstraps_when_all_servers_fail_whatever_they_say() {
    let mut world = World::new()
        .server(1, BUSY, patient(any))
        .server(2, BUSY, |server| {
            patient(blocking(1))(server);
            server.retry_timer = Some(120);
        })
        // It never has its turn.
        .server(3, Accept, patient(ordered(2)))
        .start();
    world.answers.insert(0, Nothing);
    world.run(29);
    let is_bootstrap = |what: &String| what.ends_with("bootstrap");
    assert!(!world.log().iter().any(is_bootstrap));
    world.run(1);
    assert_eq!(world.log(), ["1800 register 2", "1800 bootstrap"]);
}

#[test]
fn a_refusal_makes_the_device_bootstrap_at_once_and_the_attempts_go_on() {
    let mut world = World::new().server(1, FORBIDDEN, any).start();
    // The bootstrap server leaves the account as it is, so it does not begin again.
    world.run(16);
    let expected = [
        "0 register 1",
        "0 bootstrap",
        "60 register 1",
        "180 register 1",
        "420 register 1",
        "900 register 1",
        "900 bootstrap",
    ];
    assert_eq!(world.log(), expected);

    // It has helped as much as it can.
    world.run(DAY - 2);
    assert!(world.log().is_empty());

    // When it is given the account again, it does.
    let mut world = World::new().server(1, FORBIDDEN, any);
    world.configure(&[(1, &[])]);
    let mut world = world.start();
    world.run(1);
    let expected = ["0 register 1", "0 bootstrap", "0 register 1"];
    assert_eq!(world.log()[..3], expected);
}

#[test]
fn a_device_registers_over_udp_with_a_server_whose_binding_does_not_have_it() {
    let mut world = World::new();
    world.answers.insert(1, Accept);
    world.configure(&[(1, &[])]);
    let binding = Node::new(Path::Resource(1, 1, 7), "T".into());
    let written = (RequestType::Put, "/1/1/7".to_string(), vec![binding]);
    world.configuration.push(written);
    let mut world = world.start();
    world.run(1);
    assert_eq!(world.log(), ["0 bootstrap", "0 register 1"]);
    assert!(world.is_registered(1));
    let binding = world.objects.1.accounts[&1].binding.as_deref();
    assert_eq!(binding, Some("T"));
}

/// The server does not know the identity (`unknown_psk_identity`).
const UNKNOWN: u8 = 115;

#[test]
fn an_alert_about_the_credentials_makes_the_device_bootstrap_at_once_and_the_attempts_go_on() {
    let mut world = World::new().server(1, Alert(UNKNOWN), any).start();
    // The bootstrap server leaves the account as it is.
    world.run(16);
    let expected = [
        "0 register 1",
        "0 bootstrap",
        "60 register 1",
        "180 register 1",
        "420 register 1",
        "900 register 1",
        "900 bootstrap",
    ];
    assert_eq!(world.log(), expected);

    // The new key works.
    let mut world = World::new().server(1, Alert(UNKNOWN), any);
    world.configure(&[(1, &[])]);
    let mut world = world.start();
    world.answers.insert(1, Accept);
    world.run(16);
    let expected = ["0 register 1", "0 bootstrap", "0 register 1"];
    assert_eq!(world.log()[..3], expected);
    world.run(DAY);
    assert!(world.is_registered(1));
}

#[test]
fn after_an_alert_that_can_pass_the_attempts_are_as_after_any_failure() {
    let courses = [
        HangUp,
        Alert(0),
        Alert(40),
        Alert(51),
        Alert(110),
        Alert(255),
    ]
    .map(|answers| {
        let mut world = World::new().server(1, answers, any).start();
        world.run(2 * DAY);
        world.log()
    });
    assert_eq!(courses[0][5], "900 bootstrap");
    assert!(courses.iter().all(|course| *course == courses[0]));
}

#[test]
fn an_alert_about_the_credentials_never_ends_the_attempts() {
    let courses = [HangUp, Alert(UNKNOWN)].map(|answers| {
        // The server says not to bootstrap for it.
        let mut world = World::new()
            .server(1, answers, patient(any))
            .server(2, Accept, any)
            .start();
        world.run(3 * DAY);
        let patient = world.log();
        assert!(!patient.iter().any(|what| what.ends_with("bootstrap")));

        // There is nobody to ask.
        let world = World::new().server(1, answers, any);
        let mut world = world.without_bootstrap_server().start();
        world.run(3 * DAY);
        let alone = world.log();
        assert_eq!(alone.len(), 3 * 5);
        world.answers.insert(1, Accept);
        world.run(DAY);
        assert!(world.is_registered(1));
        [patient, alone]
    });
    assert_eq!(courses[0], courses[1]);
}

#[test]
fn alerts_that_somebody_forges_change_neither_the_accounts_nor_the_attempts() {
    let mut courses = [None, Some(UNKNOWN)].map(|forged| {
        let mut world = World::new().server(1, HangUp, any).start();
        let accounts = world.objects.0.clone();
        for _ in 0..5 * DAY {
            if let Some(alert) = forged {
                // No handshake is ever done.
                let peer = world.endpoint.servers[0].peer;
                (world.endpoint).alert_received(peer, alert, &mut world.objects, world.now);
                world.settle();
            }
            world.run(1);
        }
        assert_eq!(world.objects.0, accounts);
        let log = mem::take(&mut world.log).into_iter();
        let (bootstraps, registers): (Vec<_>, Vec<_>) =
            log.partition(|(_, what)| what == "bootstrap");
        // The server is there after all.
        world.answers.insert(1, Accept);
        world.run(DAY);
        assert!(world.is_registered(1));
        let bootstraps: Vec<_> = bootstraps.into_iter().map(|(at, _)| at / 60).collect();
        (registers, bootstraps)
    });
    assert_eq!(courses[0].0, courses[1].0);
    // However many there are, each bootstrap waits twice as long as the one before, up to a day.
    let waits: Vec<_> = (courses[1].1).windows(2).map(|at| at[1] - at[0]).collect();
    assert_eq!(waits, [15, 30, 60, 120, 240, 480, 960, DAY, DAY, DAY]);
    assert_eq!(courses[1].1.remove(0), 0);
}

#[test]
fn a_bootstrap_after_a_forged_alert_costs_what_any_does() {
    let courses = [None, Some(UNKNOWN)].map(|forged| {
        let mut world = World::new()
            .server(1, Accept, any)
            .server(2, Accept, any)
            .start();
        world.configure(&[(1, &[(14, Value::Unsigned(3600))]), (2, &[])]);
        world.log();
        // A short outage of the first.
        let peer = world.peer(1);
        world.answers.insert(1, HangUp);
        world.connected.remove(&peer);
        if let Some(alert) = forged {
            (world.endpoint).alert_received(peer, alert, &mut world.objects, world.now);
        }
        (world.endpoint).disconnected(peer, &mut world.objects, world.now);
        world.settle();
        world.run(1);
        world.answers.insert(1, Accept);
        world.run(2 * 60);
        assert!(world.is_registered(1) && world.is_registered(2));
        world.log()
    });
    assert_eq!(
        courses[0],
        ["0 register 1", "60 register 1", "180 register 1"]
    );
    let registers = |id| {
        let what = format!("register {id}");
        let course = courses[1].iter().filter(move |at| at.ends_with(&what));
        course.cloned().collect::<Vec<_>>()
    };
    assert!(courses[1].contains(&"0 bootstrap".to_string()));
    assert_eq!(registers(1).last().unwrap(), "3600 register 1");
    assert!(!registers(1).contains(&"180 register 1".to_string()));
    // This one had no outage.
    assert_eq!(registers(2), ["0 register 2"]);
}

#[test]
fn forged_alerts_in_outages_at_the_worst_times_have_the_device_bootstrap_40_times_a_day() {
    let mut world = World::new().server(1, Accept, any).start();
    world.configure(&[(1, &[])]);
    world.run(1);
    let end = world.now + Duration::from_secs(10 * DAY * MINUTE);
    while world.now < end {
        // Three bootstraps, and then an hour in which the registration lasts.
        world.answers.insert(1, HangUp);
        let peer = world.peer(1);
        world.connected.remove(&peer);
        (world.endpoint).disconnected(peer, &mut world.objects, world.now);
        for minute in 0..=45 {
            if minute == 45 {
                world.answers.insert(1, Accept);
            }
            let peer = world.endpoint.servers[0].peer;
            (world.endpoint).alert_received(peer, UNKNOWN, &mut world.objects, world.now);
            world.settle();
            world.run(1);
        }
        world.run(60);
        assert!(world.is_registered(1));
    }
    let a_day = world.bootstraps().len() / 10;
    assert!((36..=42).contains(&a_day), "{a_day}");
}

#[test]
fn an_alert_of_a_server_that_wants_no_bootstrap_does_not_bring_one_forward() {
    let courses = [HangUp, Alert(UNKNOWN)].map(|answers| {
        let mut world = World::new().server(1, answers, patient(any)).start();
        world.run(3 * DAY);
        world.log()
    });
    // There is one once all attempts have failed, also when they begin again after a day.
    assert!(courses[0].contains(&"900 bootstrap".to_string()));
    assert_eq!(courses[0], courses[1]);
}

#[test]
fn a_server_is_told_of_its_own_alert() {
    let mut world = World::new().server(1, Accept, any).start();
    world.objects.1.accounts.get_mut(&1).unwrap().tls_alert = Some(0);
    world.observe(1, "/1/1/11");
    world.notifications([1]);
    let peer = world.peer(1);
    (world.endpoint).alert_received(peer, 40, &mut world.objects, world.now);
    world.settle();
    assert_eq!(world.notifications([1]), [1]);
}

/// Such as a warning, which says 115 as well as any.
#[test]
fn an_alert_that_ended_nothing_is_noted_and_never_leads_to_a_bootstrap() {
    let courses = [None, Some(UNKNOWN)].map(|noted| {
        let mut world = World::new().server(1, HangUp, any).start();
        for _ in 0..3 * DAY {
            if let Some(alert) = noted {
                let peer = world.endpoint.servers[0].peer;
                (world.endpoint).alert_noted(peer, alert, &mut world.objects, world.now);
                world.settle();
                assert_eq!(world.objects.1.accounts[&1].tls_alert, Some(alert));
            }
            world.run(1);
        }
        world.log()
    });
    assert_eq!(courses[0], courses[1]);
}

#[test]
fn a_server_that_observes_the_alerts_is_told_as_often_as_it_asked_and_of_the_last() {
    let mut world = World::new().server(1, Accept, any).start();
    world.objects.1.accounts.get_mut(&1).unwrap().tls_alert = Some(0);
    let peer = world.peer(1);
    let mut write = world.request(RequestType::Put, "/1/1/11");
    write.add_option(CoapOption::UriQuery, b"pmin=10".to_vec());
    world.receive(peer, &write);
    world.settle();
    world.observe(1, "/1/1/11");
    world.notifications([1]);
    // One hundred each second, for half a minute, and never the same twice in a row.
    for number in 0..3000 {
        let alert = if number % 2 == 0 { 90 } else { 100 };
        (world.endpoint).alert_noted(peer, alert, &mut world.objects, world.now);
        world.settle();
        world.now += Duration::from_millis(10);
        world.endpoint.handle_timeout(&mut world.objects, world.now);
        world.settle();
    }
    (world.endpoint).alert_noted(peer, 48, &mut world.objects, world.now);
    world.settle();
    world.run(1);
    let last = world.answered.last().unwrap().1.clone();
    let [told] = world.notifications([1]);
    assert!((3..=4).contains(&told), "{told}");
    assert_eq!(last.payload, b"48");
}

#[test]
fn an_alert_gets_to_an_object_behind_a_pointer() {
    let mut boxed: Box<dyn Object> = Box::new(ServerObject::new(1, 300));
    assert!(!boxed.has(0, 11));
    Object::alert_received(&mut boxed, 0, 40);
    assert!(boxed.has(0, 11));
    let mut server = ServerObject::new(1, 300);
    let mut borrowed: &mut dyn Object = &mut server;
    Object::alert_received(&mut borrowed, 0, 40);
    assert_eq!(server.accounts[&0].tls_alert, Some(40));
}

#[test]
fn updates_that_one_server_triggers_for_another_have_a_limit() {
    let mut config = Config::default();
    config.client.limit_updates = true;
    let mut world = World::with(config)
        .server(1, Accept, any)
        .server(2, Accept, any);
    world.objects.1.accounts.get_mut(&2).unwrap().lifetime = 86_400;
    let mut world = world.start();
    world.log.clear();
    let updates = |world: &World| -> Vec<u64> {
        let updates = world.log.iter().filter(|(_, what)| what == "update 2");
        updates.map(|(at, _)| *at).collect()
    };
    for _ in 0..100 {
        world.ask(world.peer(1), RequestType::Post, "/1/2/8", &[]);
        world.settle();
    }
    assert_eq!(updates(&world), [0; 8]);
    world.run(1);
    assert_eq!(updates(&world), [0, 0, 0, 0, 0, 0, 0, 0, 10]);
}

#[test]
fn a_binding_gets_to_an_object_behind_a_pointer_and_only_where_there_is_none() {
    let mut server = ServerObject::new(1, 300);
    for binding in ["UQ", "U"] {
        let mut borrowed: &mut dyn Object = &mut server;
        let mut boxed: Box<dyn Object + '_> = Box::new(&mut borrowed);
        Object::default_binding(&mut boxed, 0, binding);
        drop(boxed);
        assert_eq!(server.accounts[&0].binding.as_deref(), Some("UQ"));
    }
}

/// It is told before anything goes by the objects, also when there is no client yet.
#[test]
fn an_object_behind_a_pointer_is_told_what_the_client_is_before_a_bootstrap() {
    for (version, queue_mode, expected) in [
        (ProtocolVersion::V1_0, true, ((1, 0), "UQ")),
        (ProtocolVersion::V1_0, false, ((1, 0), "U")),
        (ProtocolVersion::V1_1, true, ((1, 1), "U")),
    ] {
        let mut parameters = Register::new("dev", 300);
        parameters.version = version;
        parameters.queue_mode = queue_mode;
        let mut endpoint = Endpoint::new(parameters, Config::default(), count as fn(&mut [u8]));
        let endpoint = endpoint.as_mut().unwrap();
        let account = SecurityAccount::bootstrap("coap://192.0.2.1", Credentials::None);
        let mut objects: Vec<Box<dyn Object>> = vec![
            Box::new(Security::new(account)),
            Box::new(ServerObject::default()),
            Box::new(Box::new(Device::default())),
        ];
        endpoint.start(&mut objects, Duration::ZERO).unwrap();
        let held = objects[2].read(0, 16, &mut Request::new(1, None)).unwrap();
        let Contents::Single(Value::String(binding)) = held else {
            panic!("{held:?}");
        };
        let version = objects[2].definition().version;
        assert_eq!(((version.0, version.1), &*binding), expected);
    }
}

#[test]
fn the_server_object_has_the_last_alert_and_other_servers_are_told() {
    let mut world = World::new()
        .server(1, HangUp, patient(any))
        .server(2, Accept, any)
        .start();
    let peer = world.peer(2);
    let read = world.request(RequestType::Get, "/1/1/11");
    world.receive(peer, &read);
    assert_eq!(world.answer(peer), ResponseType::NotFound);

    world.answers.insert(1, Alert(40));
    world.run(2);
    assert_eq!(world.objects.1.accounts[&1].tls_alert, Some(40));
    world.observe(2, "/1/1/11");
    assert_eq!(world.notifications([2]), [0]);
    world.answers.insert(1, Alert(UNKNOWN));
    world.run(10);
    assert_eq!(world.objects.1.accounts[&1].tls_alert, Some(UNKNOWN));
    assert_eq!(world.notifications([2]), [1]);
    assert_eq!(world.objects.1.accounts[&2].tls_alert, None);

    // It is for whoever looks for the cause, also once it works again.
    world.answers.insert(1, Accept);
    world.run(DAY);
    assert!(world.is_registered(1));
    assert_eq!(world.objects.1.accounts[&1].tls_alert, Some(UNKNOWN));
}

#[test]
fn an_alert_gets_to_the_server_object_only_once_a_bootstrap_is_stored() {
    let mut world = World::new()
        .server(1, Alert(UNKNOWN), any)
        .server(2, Accept, any);
    world.configure(&[(2, &[])]);
    world.stores_later = true;
    world.objects.1.accounts.get_mut(&1).unwrap().retry_timer = Some(10);
    let mut world = world.start();
    assert!(world.changes.is_some());
    let before = world.objects.1.clone();
    world.answers.insert(1, Alert(49));
    world.run(1);
    assert_eq!(world.objects.1, before);
    world.stored().unwrap();
    assert_eq!(world.objects.1.accounts[&1].tls_alert, Some(49));
}

#[test]
fn an_alert_of_the_bootstrap_server_is_as_any_end_of_the_connection() {
    let courses = [HangUp, Alert(UNKNOWN)].map(|answers| {
        let mut world = World::new();
        world.answers.insert(0, answers);
        let mut world = world.start();
        world.run(DAY);
        world.log()
    });
    assert!(courses[0].len() > 5);
    assert_eq!(courses[0], courses[1]);
}

#[test]
fn a_bootstrap_server_can_write_back_the_alert_that_it_has_read() {
    for (alert, expected) in [(255, Some(255)), (256, None)] {
        let mut world = World::new();
        world.configure(&[(1, &[(11, Value::Unsigned(alert))])]);
        let mut world = world.start();
        world.run(1);
        let instance = world.objects.1.accounts.get(&1);
        assert_eq!(instance.and_then(|instance| instance.tls_alert), expected);
        // What is no alert is refused with all else.
        assert_eq!(world.is_registered(1), expected.is_some());
    }
}

#[test]
fn a_server_that_cannot_do_it_now_has_not_refused() {
    let codes = [
        ResponseType::RequestEntityIncomplete,
        ResponseType::TooManyRequests,
        ResponseType::ServiceUnavailable,
    ];
    for code in codes {
        let mut world = World::new().server(1, Refuse(code), any).start();
        world.run(14);
        assert_eq!(world.bootstraps(), [0; 0], "{code:?}");
        world.run(1);
        assert_eq!(world.bootstraps(), [900], "{code:?}");
    }
}

#[test]
fn bootstraps_that_do_not_help_are_less_and_less_often() {
    let once = &[(17, Value::Unsigned(1))][..];
    let once_and_patient = &[(17, Value::Unsigned(1)), (16, false.into())][..];
    let at_once = &[(18, Value::Unsigned(0))][..];
    let expected = [
        0, 900, 1800, 3600, 7200, 14_400, 28_800, 57_600, 115_200, 201_600, 288_000,
    ];
    for (settings, answers, other) in [
        (once, BUSY, 1),
        (once, FORBIDDEN, 1),
        (once, HangUp, 1),
        (once_and_patient, BUSY, 1),
        (at_once, BUSY, 1),
        // The other bootstraps give it another server.
        (&[], FORBIDDEN, 2),
    ] {
        let mut world = World::new();
        world.answers.extend([(1, answers), (2, answers)]);
        world.configure(&[(other, settings)]);
        if other != 1 {
            world
                .configuration
                .insert(0, (RequestType::Delete, "/0".to_string(), Vec::new()));
            world.other_configuration = mem::take(&mut world.configuration);
            world.delete("/0");
            world.configure(&[(1, settings)]);
        }
        let mut world = world.start();
        world.run(4 * DAY);
        let what = format!("{settings:?} {answers:?} {other}");
        assert_eq!(world.bootstraps(), expected, "{what}");
    }
}

#[test]
fn a_bootstrap_waits_whether_the_last_one_succeeded_or_not() {
    let mut config = Config::default();
    config.bootstrap.retry.count = 1;
    config.bootstrap_pause = Duration::ZERO;
    let mut world = World::with(config);
    world.answers.insert(0, BUSY);
    let mut world = world.start();
    world.run(1);
    // The least there is, and then twice as long each time.
    assert_eq!(world.bootstraps(), [0, 1, 3, 7, 15, 31]);

    let mut config = Config::default();
    config.bootstrap.retry.count = 3;
    config.bootstrap.retry.timer = Duration::ZERO;
    let mut world = World::with(config);
    world.answers.insert(0, BUSY);
    let mut world = world.start();
    world.run(1);
    // These are the attempts of one bootstrap.
    assert_eq!(world.bootstraps(), [0, 1, 3]);
}

#[test]
fn only_a_registration_that_lasts_has_the_next_bootstrap_not_wait() {
    // For how many minutes the server keeps the registration, and when the next two
    // bootstraps are.
    for (minutes, expected) in [
        (20, [6300, 13_500]),
        (59, [6300, 13_500]),
        (60, [6300, 7200]),
        (70, [6900, 7800]),
    ] {
        let mut world = World::new().server(1, FORBIDDEN, any);
        world.configure(&[(1, &[])]);
        let mut world = world.start();
        world.run(15);
        assert_eq!(world.bootstraps(), [0, 900]);
        // The next would be at 2700, and the one after it an hour later.
        world.run(29);
        world.answers.insert(1, Accept);
        world.run(1);
        assert_eq!(world.bootstraps(), [2700]);
        assert!(world.is_registered(1));
        world.run(minutes);
        world.answers.insert(1, FORBIDDEN);
        world.endpoint.update(&mut world.objects, world.now);
        world.settle();
        world.run(3 * 60);
        assert_eq!(world.bootstraps()[..2], expected, "{minutes}");
    }
}

#[test]
fn registrations_that_end_do_not_add_up_to_one_that_lasts() {
    let hang_up = |world: &mut World| {
        let peer = world.peer(1);
        world.connected.remove(&peer);
        (world.endpoint).disconnected(peer, &mut world.objects, world.now);
    };
    let refuse_once = |world: &mut World| {
        let peer = world.peer(1);
        world.answers.insert(1, BUSY);
        (world.endpoint).connected(peer, &mut world.objects, world.now);
        world.settle();
        world.answers.insert(1, Accept);
    };
    let disable = |world: &mut World| {
        world
            .objects
            .1
            .accounts
            .get_mut(&1)
            .unwrap()
            .disable_timeout = Some(1);
        let peer = world.peer(1);
        world.ask(peer, RequestType::Post, "/1/1/4", &[]);
    };
    for end in [hang_up, refuse_once, disable] as [fn(&mut World); 3] {
        let mut world = World::new().server(1, FORBIDDEN, any);
        world.configure(&[(1, &[])]);
        let mut world = world.start();
        world.run(44);
        world.answers.insert(1, Accept);
        world.run(1);
        assert_eq!(world.bootstraps(), [0, 900, 2700]);
        for _ in 0..5 {
            world.run(30);
            assert!(world.is_registered(1));
            end(&mut world);
            world.settle();
        }
        world.run(5);
        assert!(world.is_registered(1));
        world.answers.insert(1, FORBIDDEN);
        world.endpoint.update(&mut world.objects, world.now);
        world.settle();
        let now = world.now.as_secs();
        world.run(60);
        assert_eq!(world.bootstraps(), [now]);
    }
}

#[test]
fn a_server_that_works_does_not_lift_the_limit_for_one_that_does_not() {
    for answers in [FORBIDDEN, BUSY, HangUp] {
        let mut world = World::new();
        world.answers.extend([(1, Accept), (2, answers)]);
        world.configure(&[(1, &[]), (2, &[])]);
        let mut world = world.start();
        world.run(10 * DAY);
        let bootstraps = world.bootstraps().len();
        assert!((10..20).contains(&bootstraps), "{answers:?} {bootstraps}");
        // Once it works too, the next one is soon.
        world.answers.insert(2, Accept);
        world.run(2 * DAY);
        assert!(world.is_registered(2));
        world.bootstraps();
        world.answers.insert(2, FORBIDDEN);
        world.endpoint.update(&mut world.objects, world.now);
        world.settle();
        let now = world.now.as_secs();
        world.run(DAY / 2);
        assert_eq!(world.bootstraps()[..2], [now, now + 900], "{answers:?}");
    }
}

#[test]
fn bootstraps_that_went_well_do_not_hold_up_a_later_one() {
    let mut world = World::new().server(1, Accept, any);
    world.objects.1.can_bootstrap = true;
    let mut world = world.start();
    let peer = world.peer(1);
    for _ in 0..8 {
        world.ask(peer, RequestType::Post, "/1/1/9", &[]);
        world.settle();
        world.run(7 * DAY);
        assert!(world.is_registered(1));
    }
    world.bootstraps();
    world.configure(&[(1, &[])]);
    world.answers.insert(1, FORBIDDEN);
    let now = world.now.as_secs();
    world.ask(peer, RequestType::Post, "/1/1/9", &[]);
    world.settle();
    world.run(DAY + 1);
    assert_eq!(world.bootstraps()[..2], [now, now + 900]);
}

#[test]
fn a_registration_that_stays_through_a_bootstrap_goes_on_to_show_that_it_works() {
    let mut world = World::new().server(1, FORBIDDEN, any);
    world.configure(&[(1, &[])]);
    let mut world = world.start();
    world.run(44);
    world.answers.insert(1, Accept);
    world.run(31);
    assert_eq!(world.bootstraps(), [0, 900, 2700]);
    assert!(world.is_registered(1));
    world.configuration.clear();
    (world.endpoint)
        .bootstrap(&mut world.objects, world.now)
        .unwrap();
    world.settle();
    world.run(30);
    world.bootstraps();
    world.configure(&[(1, &[])]);
    world.answers.insert(1, FORBIDDEN);
    world.endpoint.update(&mut world.objects, world.now);
    world.settle();
    world.run(60);
    // An hour since it was registered, and not since the last bootstrap.
    assert_eq!(world.bootstraps(), [6300, 7200, 9000]);
}

#[test]
fn an_account_that_others_change_is_no_reason_to_wait_any_more() {
    // What the bootstrap that a server triggers does to the account of the other, which refuses.
    for (does, expected) in [
        ("replaces", 900),
        ("moves", 900),
        ("repeats", 86_400),
        ("leaves", 86_400),
    ] {
        let mut world = World::new()
            .server(1, Accept, any)
            .server(2, FORBIDDEN, any);
        world.objects.1.can_bootstrap = true;
        world.configure(&[(2, &[])]);
        let mut world = world.start();
        world.run(6 * DAY);
        world.bootstraps();
        match does {
            "moves" => {
                world.delete("/0/2");
                world.configuration.rotate_right(1);
                world.move_to(5);
            }
            "replaces" => {
                world.answers.insert(3, FORBIDDEN);
                world.configuration.clear();
                world.delete("/0/2");
                world.delete("/1/2");
                world.configure(&[(3, &[])]);
            }
            "leaves" => world.configuration.clear(),
            _ => {}
        }
        let peer = world.peer(1);
        let now = world.now.as_secs();
        world.ask(peer, RequestType::Post, "/1/1/9", &[]);
        world.settle();
        world.run(2 * DAY);
        let bootstraps = world.bootstraps();
        assert_eq!(bootstraps[0], now);
        assert_eq!(bootstraps[1], now + expected, "{does}");
    }
}

#[test]
fn an_account_that_a_bootstrap_took_away_is_forgotten_after_two_days() {
    for (days, expected) in [(1, 1800), (3, 900)] {
        let mut world = World::new()
            .server(1, FORBIDDEN, any)
            .server(2, Accept, any);
        world.delete("/0/1");
        let mut world = world.start();
        assert_eq!(world.bootstraps(), [0]);
        world.run(days * DAY);
        world.answers.insert(2, FORBIDDEN);
        world.configuration.clear();
        world.configure(&[(2, &[])]);
        world.endpoint.update(&mut world.objects, world.now);
        world.settle();
        let now = world.now.as_secs();
        world.run(60);
        assert_eq!(world.bootstraps()[..2], [now, now + expected], "{days}");
    }
}

#[test]
fn a_reason_to_bootstrap_that_is_gone_does_not_make_it_do_so_later() {
    let mut world = World::new().server(1, FORBIDDEN, any).start();
    assert_eq!(world.bootstraps(), [0]);
    world.run(2);
    world.answers.insert(1, Accept);
    world.run(DAY);
    assert!(world.is_registered(1));
    assert_eq!(world.bootstraps(), [0; 0]);
}

#[test]
fn what_a_server_triggers_has_a_limit_of_its_own() {
    let mut world = World::with_few_triggers().server(1, Accept, any);
    world.objects.1.can_bootstrap = true;
    let mut world = world.start();
    let peer = world.peer(1);
    let mut end = 24 * 60;
    while end > 0 {
        world.ask(peer, RequestType::Post, "/1/1/9", &[]);
        world.settle();
        world.run(1);
        end -= 1;
    }
    let bootstraps = world.bootstraps();
    let expected = [0, 60, 180, 420, 900, 1860, 3780, 7380, 10_980];
    assert_eq!(bootstraps[..9], expected);
    assert_eq!(bootstraps.len(), 29);

    // After a day without any it begins again.
    world.run(DAY);
    world.bootstraps();
    for _ in 0..3 {
        world.ask(peer, RequestType::Post, "/1/1/9", &[]);
        world.settle();
        world.run(1);
    }
    assert_eq!(world.bootstraps(), [172_800, 172_860, 172_980]);

    // It does not have to wait for the others.
    let mut world = World::with_few_triggers();
    world.objects.1.can_bootstrap = true;
    world.configure(&[(1, &[])]);
    let mut world = world.start();
    let peer = world.peer(1);
    world.ask(peer, RequestType::Post, "/1/1/9", &[]);
    world.settle();
    assert_eq!(world.bootstraps(), [0, 0]);
}

/// Has each server trigger a bootstrap each minute that it is registered.
fn trigger_for(world: &mut World, days: u64) {
    for _ in 0..days * DAY {
        for id in 1..5 {
            if world.is_registered(id) {
                let peer = world.peer(id);
                world.ask(peer, RequestType::Post, &format!("/1/{id}/9"), &[]);
                world.settle();
            }
        }
        world.run(1);
    }
}

#[test]
fn a_server_can_have_the_device_bootstrap_as_often_as_it_wants() {
    let mut world = World::new().server(1, Accept, any);
    world.objects.1.can_bootstrap = true;
    let mut world = world.start();
    let peer = world.peer(1);
    for _ in 0..30 {
        world.ask(peer, RequestType::Post, "/1/1/9", &[]);
        world.settle();
        world.run(1);
    }
    let each_minute: Vec<_> = (0..30).map(|minute| minute * 60).collect();
    assert_eq!(world.bootstraps(), each_minute);
}

#[test]
fn a_new_registration_does_not_lift_the_limit_of_what_a_server_triggers() {
    // The bootstrap server writes the account each time, or gives it to another server.
    for others in [vec![1], vec![1, 2]] {
        let mut world = World::with_few_triggers();
        world.objects.1.can_bootstrap = true;
        world.delete("/0");
        world.configure(&[(1, &[])]);
        if others.len() > 1 {
            world.other_configuration = mem::take(&mut world.configuration);
            world.delete("/0");
            world.configure(&[(2, &[])]);
        }
        let mut world = world.start();
        trigger_for(&mut world, 3);
        let bootstraps = world.bootstraps().len();
        assert!((70..80).contains(&bootstraps), "{others:?} {bootstraps}");
    }
}

#[test]
fn a_new_server_waits_as_the_one_that_has_triggered_the_bootstrap_would() {
    let mut world = World::with_few_triggers()
        .server(1, Accept, any)
        .server(2, Accept, any);
    world.objects.1.can_bootstrap = true;
    let mut world = world.start();
    let [first, second] = [1, 2].map(|id| world.peer(id));
    for _ in 0..60 {
        world.ask(first, RequestType::Post, "/1/1/9", &[]);
        world.settle();
        world.run(1);
    }
    world.run(60);
    world.configure(&[(3, &[])]);
    world.bootstraps();
    let now = world.now.as_secs();
    world.ask(second, RequestType::Post, "/1/2/9", &[]);
    world.settle();
    let third = world.peer(3);
    world.ask(third, RequestType::Post, "/1/3/9", &[]);
    world.settle();
    world.run(60);
    assert_eq!(world.bootstraps(), [now, now + 60]);
}

#[test]
fn a_new_start_does_not_lift_the_limits() {
    let mut world = World::with_few_triggers()
        .server(1, Accept, any)
        .server(2, FORBIDDEN, any);
    world.objects.1.can_bootstrap = true;
    world.configure(&[(2, &[])]);
    let mut world = world.start();
    world.run(6 * DAY);
    let last = *world.bootstraps().last().unwrap();
    for deregisters in [false, false, true] {
        if deregisters {
            world.endpoint.deregister(&mut world.objects, world.now);
            world.settle();
        }
        world.endpoint.start(&mut world.objects, world.now).unwrap();
        world.settle();
        world.run(1);
    }
    world.run(2 * DAY);
    assert_eq!(world.bootstraps()[0], last + 86_400);

    // The application gives it another account.
    let mut account = world.objects.0.accounts.remove(&2).unwrap();
    account.uri = uri(3);
    world.objects.0.accounts.insert(2, account);
    world.configuration.clear();
    world.endpoint.start(&mut world.objects, world.now).unwrap();
    world.settle();
    world.bootstraps();
    let now = world.now.as_secs();
    world.run(DAY);
    assert_eq!(world.bootstraps(), [now + 900]);

    let mut world = World::with_few_triggers().server(1, Accept, any);
    world.objects.1.can_bootstrap = true;
    let mut world = world.start();
    trigger_for(&mut world, 1);
    let last = *world.bootstraps().last().unwrap();
    world.endpoint.deregister(&mut world.objects, world.now);
    world.settle();
    world.endpoint.start(&mut world.objects, world.now).unwrap();
    world.settle();
    let peer = world.peer(1);
    world.ask(peer, RequestType::Post, "/1/1/9", &[]);
    world.settle();
    world.run(60);
    assert_eq!(world.bootstraps(), [last + 3600]);
}

#[test]
fn a_device_that_gets_its_first_servers_starts_from_the_shortest_wait() {
    let mut world = World::new();
    world.answers.insert(0, FORBIDDEN);
    world.answers.insert(1, FORBIDDEN);
    world.configure(&[(1, &[])]);
    let mut world = world.start();
    world.run(6 * DAY);
    world.answers.insert(0, Accept);
    world.bootstraps();
    world.run(2 * DAY);
    let bootstraps = world.bootstraps();
    let waits: Vec<_> = bootstraps.windows(2).map(|at| at[1] - at[0]).collect();
    assert_eq!(waits[..3], [900, 900, 1800]);
}

#[test]
fn a_server_that_was_no_reason_for_a_bootstrap_does_not_hold_up_a_later_one() {
    let mut world = World::new()
        .server(1, Accept, any)
        .server(2, FORBIDDEN, any)
        .start();
    world.run(3 * DAY);
    world.answers.insert(2, Accept);
    world.run(2 * DAY);
    assert!(world.is_registered(2));
    world.bootstraps();
    // Both have been registered with for long, and one has a short break.
    world.answers.insert(1, FORBIDDEN);
    world.endpoint.update(&mut world.objects, world.now);
    world.settle();
    let now = world.now.as_secs();
    world.run(DAY);
    assert_eq!(world.bootstraps()[..1], [now]);
}

#[test]
fn a_bootstrap_server_that_moves_an_account_each_time_does_not_lift_the_limit() {
    let mut world = World::new().server(1, Accept, any);
    world.answers.insert(2, FORBIDDEN);
    world.delete("/0/5");
    world.configure(&[(2, &[])]);
    world.other_configuration = world.configuration.clone();
    world.configuration.clear();
    world.delete("/0/2");
    world.configure(&[(2, &[])]);
    world.move_to(5);
    let mut world = world.server(2, FORBIDDEN, any).start();
    world.run(10 * DAY);
    let bootstraps = world.bootstraps();
    assert!((10..20).contains(&bootstraps.len()), "{bootstraps:?}");
}

#[test]
fn what_one_server_triggers_does_not_hold_up_another() {
    let mut world = World::new().server(1, Accept, any).server(2, Accept, any);
    world.objects.1.can_bootstrap = true;
    let mut world = world.start();
    let [first, second] = [1, 2].map(|id| world.peer(id));
    for _ in 0..60 {
        world.ask(first, RequestType::Post, "/1/1/9", &[]);
        world.settle();
        world.run(1);
    }
    world.bootstraps();
    world.ask(second, RequestType::Post, "/1/2/9", &[]);
    world.settle();
    assert_eq!(world.bootstraps(), [3600]);
}

#[test]
fn a_bootstrap_that_the_application_wants_does_not_wait() {
    let mut world = World::new().server(1, Accept, any).start();
    for _ in 0..3 {
        (world.endpoint)
            .bootstrap(&mut world.objects, world.now)
            .unwrap();
        world.settle();
    }
    assert_eq!(world.bootstraps(), [0, 0, 0]);
    // But the next one of the device does.
    world.answers.insert(1, FORBIDDEN);
    world.endpoint.update(&mut world.objects, world.now);
    world.settle();
    world.run(DAY);
    assert_eq!(world.bootstraps(), [900]);
}

#[test]
fn there_is_a_pause_between_attempts_when_every_resource_is_zero() {
    let zeros = |server: &mut ServerInstance| {
        patient(any)(server);
        server.registration_delay = Some(0);
        server.retry_count = Some(0);
        server.retry_timer = Some(0);
        server.sequence_delay = Some(0);
        server.sequence_count = Some(0);
    };
    for answers in [BUSY, HangUp] {
        let mut world = World::new()
            .without_bootstrap_server()
            .server(1, answers, zeros)
            .start();
        world.run(DAY - 1);
        assert_eq!(world.log(), ["0 register 1"]);

        let mut world = World::new()
            .without_bootstrap_server()
            .server(1, answers, |server| {
                zeros(server);
                server.retry_count = Some(3);
                server.sequence_count = Some(2);
            })
            .start();
        world.run(DAY - 1);
        let expected = [0, 1, 3, 4, 5, 7].map(|at| format!("{at} register 1"));
        assert_eq!(world.log(), expected);
    }
}

#[test]
fn a_server_that_has_failed_is_tried_again_only_as_the_last_resort() {
    let day = Some(Duration::from_secs(86_400));
    for (last_resort, delay, count, expected) in [
        (None, Some(u32::MAX), Some(9), &[0][..]),
        (None, Some(86_400), Some(2), &[0, 86_400][..]),
        (None, None, None, &[0][..]),
        (day, Some(u32::MAX - 1), None, &[0][..]),
        // It asks for no other sequence.
        (day, Some(u32::MAX), Some(9), &[0][..]),
        // An outage does not lose it for good.
        (day, Some(100_000), None, &[0, 100_000, 200_000][..]),
        (day, None, None, &[0, 86_400, 172_800][..]),
    ] {
        let config = Config {
            last_resort,
            ..Config::default()
        };
        let mut world = World::with(config)
            .server(1, BUSY, |server| {
                patient(any)(server);
                server.retry_count = Some(1);
                server.sequence_delay = delay;
                server.sequence_count = count;
            })
            .server(2, Accept, any)
            .start();
        world.run(3 * DAY - 1);
        let log = world.log.iter().filter(|(_, what)| what == "register 1");
        let log: Vec<_> = log.map(|(at, _)| *at).collect();
        assert_eq!(log, expected);
        // It does not keep a connection for that.
        assert_eq!(world.connected.len(), 1);
    }
}

#[test]
fn a_bootstrap_leaves_the_attempts_alone_with_servers_that_it_does_not_change() {
    let mut world = World::new()
        .server(1, BUSY, |server| {
            patient(any)(server);
            server.retry_count = Some(1);
            server.sequence_delay = Some(86_400);
            server.sequence_count = Some(3);
        })
        .server(2, BUSY, |server| {
            server.retry_count = Some(1);
        })
        .server(3, BUSY, |server| {
            patient(any)(server);
            server.retry_count = Some(1);
        });
    world.configure(&[(2, &[(17, Value::Unsigned(1))])]);
    let mut world = world.start();
    world.run(DAY / 2);
    let log = world.log();
    let count = |what: &str| log.iter().filter(|it| it.ends_with(what)).count();
    assert_eq!(count("bootstrap"), 6);
    assert_eq!(count("register 2"), 7);
    assert_eq!(count("register 1"), 1);
    assert_eq!(count("register 3"), 1);
    world.run(DAY / 2);
    assert!(world.log().contains(&"86400 register 1".to_string()));

    // What is written to the Server object changes when to try.
    let count = Node::new(Path::Resource(1, 3, 17), 2.into());
    world.configuration = vec![(RequestType::Put, "/1/3/17".to_string(), vec![count])];
    (world.endpoint)
        .bootstrap(&mut world.objects, world.now)
        .unwrap();
    world.settle();
    assert_eq!(world.log(), ["86400 bootstrap", "86400 register 3"]);
}

#[test]
fn when_all_have_failed_it_begins_again_after_a_day_unless_the_application_wants_otherwise() {
    let once = |server: &mut ServerInstance| server.retry_count = Some(1);
    let week = |server: &mut ServerInstance| {
        once(server);
        server.sequence_delay = Some(7 * 86_400);
    };
    let never = |server: &mut ServerInstance| {
        once(server);
        server.sequence_delay = Some(u32::MAX);
    };
    let mut world = World::new()
        .without_bootstrap_server()
        .server(1, BUSY, once)
        .server(2, BUSY, week)
        .server(3, BUSY, never)
        .start();
    world.log();
    world.run(7 * DAY - 1);
    let log = world.log();
    assert_eq!(log[0], "86400 register 1");
    assert_eq!(log.len(), 6);
    world.run(1);
    assert!(world.log().contains(&"604800 register 2".to_string()));

    // The third has said that it is not to, until the application begins again.
    world.run(8 * DAY);
    assert!(!world.log().iter().any(|it| it.ends_with("register 3")));
    world.endpoint.start(&mut world.objects, world.now).unwrap();
    world.settle();
    assert!(world.log().iter().any(|it| it.ends_with("register 3")));

    // It does so also while the bootstrap server is there but does not answer.
    let mut world = World::new().server(1, BUSY, once);
    world.answers.insert(0, Nothing);
    let mut world = world.start();
    world.run(DAY - 1);
    assert!(!world.log()[1..].contains(&"0 register 1".to_string()));
    world.answers.insert(1, Accept);
    world.run(DAY);
    assert!(world.is_registered(1));

    let mut config = Config {
        last_resort: None,
        ..Config::default()
    };
    let mut world = World::with(config.clone())
        .without_bootstrap_server()
        .server(1, BUSY, once)
        .start();
    world.run(1);
    assert_eq!(world.log(), ["0 register 1"]);
    assert_eq!(world.endpoint.poll_timeout(), None);
    assert!(world.endpoint.is_active());
    // Less than a day is a day.
    config.last_resort = Some(Duration::ZERO);
    let mut world = World::with(config)
        .without_bootstrap_server()
        .server(1, BUSY, once)
        .start();
    world.run(DAY);
    assert_eq!(world.log(), ["0 register 1", "86400 register 1"]);
}

#[test]
fn a_server_that_is_registered_with_again_has_not_failed_any_more() {
    let once = |server: &mut ServerInstance| {
        patient(any)(server);
        server.retry_count = Some(1);
    };
    let mut world = World::new()
        .server(1, BUSY, once)
        .server(2, BUSY, once)
        .start();
    world.answers.insert(0, BUSY);
    world.run(DAY - 1);
    world.answers.insert(1, Accept);
    world.run(2);
    assert!(world.is_registered(1) && !world.is_registered(2));
    // The second has failed again, but the first has not.
    world.log();
    world.run(3 * DAY);
    assert_eq!(world.bootstraps(), [0; 0]);
}

#[test]
fn the_initial_delay_is_over_with_the_first_registration() {
    let mut world = World::new()
        .without_bootstrap_server()
        .server(1, Accept, |server| {
            server.registration_delay = Some(30);
            server.retry_count = Some(1);
        })
        .start();
    world.run(1);
    assert_eq!(world.log(), ["30 register 1"]);
    world.answers.insert(1, BUSY);
    world.endpoint.update(&mut world.objects, world.now);
    world.settle();
    assert_eq!(world.log(), ["60 register 1"]);
    world.run(DAY);
    assert_eq!(world.log(), ["86460 register 1"]);
}

#[test]
fn the_initial_delay_counts_after_a_restart_only_for_servers_not_registered_with_since_the_bootstrap()
 {
    let after = |registered: Option<&[u16]>| {
        let mut world = World::new().without_bootstrap_server();
        for id in 1..=2 {
            world = world.server(id, Accept, |server| server.registration_delay = Some(30));
        }
        if let Some(registered) = registered {
            world.endpoint.keep_registered(registered);
        }
        let mut world = world.start();
        world.run(1);
        world.log()
    };
    // What comes from the factory was never registered with.
    assert_eq!(after(None), ["30 register 1", "30 register 2"]);
    assert_eq!(after(Some(&[])), ["30 register 1", "30 register 2"]);
    assert_eq!(after(Some(&[2])), ["0 register 2", "30 register 1"]);
    assert_eq!(after(Some(&[1, 2, 9])), ["0 register 1", "0 register 2"]);
}

#[test]
fn the_initial_delay_does_not_count_when_the_application_starts_it_again() {
    let mut world = World::new()
        .without_bootstrap_server()
        .server(1, Accept, |server| server.registration_delay = Some(30))
        .start();
    world.run(1);
    world.log();
    (world.endpoint.start(&mut world.objects, world.now)).unwrap();
    world.settle();
    assert_eq!(world.log(), ["60 register 1"]);
    // It has given the device other accounts.
    world.endpoint.keep_registered(&[]);
    (world.endpoint.start(&mut world.objects, world.now)).unwrap();
    world.settle();
    world.run(1);
    assert_eq!(world.log(), ["90 register 1"]);
}

#[test]
fn the_initial_delay_counts_again_after_a_bootstrap_that_succeeds() {
    for succeeds in [true, false] {
        let mut world = World::new();
        world.configure(&[(1, &[(14, Value::Unsigned(30))])]);
        world.stores_later = true;
        world.endpoint.keep_registered(&[1]);
        let mut world = world
            .server(1, Accept, |server| server.registration_delay = Some(30))
            .start();
        assert_eq!(world.log(), ["0 register 1"]);
        (world.endpoint)
            .bootstrap(&mut world.objects, world.now)
            .unwrap();
        world.settle();
        match succeeds {
            true => world.stored().unwrap(),
            false => (world.endpoint).not_stored(&mut world.objects, world.now),
        }
        (world.endpoint.start(&mut world.objects, world.now)).unwrap();
        world.settle();
        world.run(1);
        let at = if succeeds { 30 } else { 0 };
        assert_eq!(
            world.log(),
            ["0 bootstrap".into(), format!("{at} register 1")]
        );
    }
}

#[test]
fn a_registration_that_stays_through_a_bootstrap_has_its_new_settings() {
    let mut world = World::new().server(1, Accept, any).start();
    let written = [
        (16, Value::Boolean(false)),
        (17, 3.into()),
        (18, 7.into()),
        (13, 5.into()),
    ];
    for (resource, value) in written {
        let path = Path::Resource(1, 1, resource);
        let node = Node::new(path, value);
        (world.configuration).push((RequestType::Put, path.to_string(), vec![node]));
    }
    (world.endpoint)
        .bootstrap(&mut world.objects, world.now)
        .unwrap();
    world.settle();
    world.log();
    world.answers.insert(1, FORBIDDEN);
    world.endpoint.update(&mut world.objects, world.now);
    world.settle();
    world.run(1);
    // It is refused, and does not bootstrap until all has failed.
    let expected = ["0 register 1", "7 register 1", "21 register 1"];
    assert_eq!(world.log(), expected);
}

#[test]
fn a_server_that_disabled_itself_is_left_alone_through_a_bootstrap() {
    let mut world = World::new()
        .server(1, Accept, |server| server.disable_timeout = Some(1000))
        .server(2, Accept, any)
        .start();
    let peer = world.peer(1);
    world.ask(peer, RequestType::Post, "/1/1/4", &[]);
    world.settle();
    let lifetime = Node::new(Path::Resource(1, 1, 1), 700.into());
    let written = (RequestType::Put, "/1/1/1".to_string(), vec![lifetime]);
    world.configuration.push(written);
    (world.endpoint)
        .bootstrap(&mut world.objects, world.now)
        .unwrap();
    world.settle();
    world.log();
    world.run(30);
    assert_eq!(world.log(), ["1000 register 1"]);
}

#[test]
fn a_server_that_disables_itself_for_no_time_gets_the_register_over_a_new_connection() {
    let mut world = World::new()
        .server(1, Accept, |server| server.disable_timeout = Some(0))
        .start();
    let peer = world.peer(1);
    world.log();
    // The Deregister and its answer.
    world.ask(peer, RequestType::Post, "/1/1/4", &[]);
    let is_disabled = |event: &Event| {
        let Event::Server { event, .. } = event else {
            return false;
        };
        matches!(event, crate::Event::Disabled { .. })
    };
    loop {
        let endpoint = &mut world.endpoint;
        if std::iter::from_fn(|| endpoint.poll_event()).any(|event| is_disabled(&event)) {
            break;
        }
        let Some(Transmit::Datagram(peer, datagram)) = endpoint.poll_transmit(world.now) else {
            panic!("the De-register is sent");
        };
        world.serve(peer, &Packet::from_bytes(&datagram).unwrap());
    }
    // Also when it is told the time before the connection is closed.
    let now = world.now + Duration::from_secs(1);
    (world.endpoint).handle_timeout(&mut world.objects, now);
    assert_eq!(
        world.endpoint.poll_transmit(now),
        Some(Transmit::Close(peer))
    );
    (world.endpoint).handle_timeout(&mut world.objects, now);
    let next = world.endpoint.poll_transmit(now);
    assert!(matches!(next, Some(Transmit::Datagram(to, _)) if to == peer));
}

#[test]
fn the_bootstrap_server_gets_the_last_answer_again_if_it_was_lost() {
    let mut world = World::new().server(1, Accept, any).start();
    (world.endpoint)
        .bootstrap(&mut world.objects, world.now)
        .unwrap();
    world.settle();
    let mut peers = world.connected.iter();
    let (&peer, _) = peers.find(|(_, id)| id.is_none()).unwrap();
    // The message with the Bootstrap-Finish was the last one.
    world.now += Duration::from_secs(4);
    (world.endpoint).handle_timeout(&mut world.objects, world.now);
    world.next_id.set(world.next_id.get() - 1);
    world.ask(peer, RequestType::Post, "/bs", &[]);
    assert_eq!(world.answer(peer), ResponseType::Changed);
    world.run(1);
    assert!(!world.connected.contains_key(&peer));
}

#[test]
fn the_bootstrap_speaks_the_version_of_the_register() {
    use lwm2m_core::registration::ProtocolVersion::{V1_0, V1_1};
    for (version, expected) in [(V1_1, 2), (V1_0, 1)] {
        let mut parameters = Register::new("dev", 300);
        parameters.version = version;
        let config = Config {
            preferred_format: Some(DataFormat::SenmlCbor),
            ..Config::default()
        };
        let mut endpoint = Endpoint::new(parameters, config, count).unwrap();
        let account = SecurityAccount::bootstrap(uri(0), Credentials::None);
        let mut objects = (
            Security::new(account),
            ServerObject::default(),
            Device::default(),
        );
        endpoint.start(&mut objects, Duration::ZERO).unwrap();
        let Some(Transmit::Datagram(_, request)) = endpoint.poll_transmit(Duration::ZERO) else {
            panic!("no request");
        };
        // LwM2M 1.0 cannot say which format it prefers.
        let request = Packet::from_bytes(&request).unwrap();
        let queries = request.get_option(CoapOption::UriQuery).unwrap();
        assert_eq!(queries.len(), expected);
    }
}

#[test]
fn a_device_that_slept_past_its_lifetime_makes_a_new_connection() {
    let mut world = World::new().server(1, Accept, any).start();
    let peer = world.peer(1);
    world.now += Duration::from_secs(10 * 86_400);
    (world.endpoint).handle_timeout(&mut world.objects, world.now);
    let closed = world.endpoint.poll_transmit(world.now);
    assert_eq!(closed, Some(Transmit::Close(peer)));
}

#[test]
fn a_device_without_servers_bootstraps_and_registers_in_the_order_it_is_given() {
    let mut world = World::new();
    world.configure(&[(1, &[order(2)]), (2, &[order(1), (14, Value::Unsigned(9))])]);
    let mut world = world.start();
    assert_eq!(world.log(), ["0 bootstrap"]);
    assert!(matches!(
        world.events.last(),
        Some(Event::Bootstrap(bootstrap::Event::Finished { .. }))
    ));
    world.run(1);
    assert_eq!(world.log(), ["9 register 2", "9 register 1"]);
    // The last answer had its time, and the connection is closed.
    assert_eq!(world.connected.len(), 2);
}

/// A device that is registered with 1, whose bootstrap server has given it 2 as well. The changes
/// are being stored.
fn storing() -> World {
    let mut world = World::new().server(1, Accept, any);
    world.stores_later = true;
    world.configure(&[(2, &[])]);
    let mut world = world.start();
    (world.endpoint)
        .bootstrap(&mut world.objects, world.now)
        .unwrap();
    world.settle();
    assert!(world.changes.is_some());
    assert_eq!(world.log(), ["0 register 1", "0 bootstrap"]);
    world
}

#[test]
fn nobody_changes_the_objects_while_the_changes_of_a_bootstrap_are_stored() {
    let mut world = storing();
    let first = world.peer(1);
    let lifetime = [Node::new(Path::Resource(1, 1, 1), 700.into())];
    world.ask(first, RequestType::Put, "/1/1/1", &lifetime);
    world.settle();
    assert_eq!(world.objects.1.accounts[&1].lifetime, 86_400);
    assert_eq!(world.objects.1.accounts.len(), 1);
    assert_eq!(world.endpoint.may_sleep(), None);
    // The bootstrap server is not told either, however long that takes.
    world.run(60);
    assert_eq!(world.log(), [""; 0]);

    world.stored().unwrap();
    world.settle();
    assert_eq!(world.log(), ["3600 register 2"]);
    world.ask(first, RequestType::Put, "/1/1/1", &lifetime);
    world.settle();
    assert_eq!(world.objects.1.accounts[&1].lifetime, 700);
    // That is done.
    let again = (world.endpoint).stored(&Changes::default(), &mut world.objects, world.now);
    assert_eq!(again, Err(StoredError::NotWaiting));
}

#[test]
fn what_is_stored_gets_to_the_objects_whatever_happens_meanwhile() {
    for what in ["disconnected", "start", "deregister", "deregister, start"] {
        let mut world = storing();
        let (now, objects) = (world.now, &mut world.objects);
        if what == "disconnected" {
            let mut peers = world.connected.keys();
            let peer = *peers.find(|it| it.short_server_id().is_none()).unwrap();
            world.connected.remove(&peer);
            world.endpoint.disconnected(peer, objects, now);
        }
        if what.starts_with("deregister") {
            world.endpoint.deregister(objects, now);
        }
        if what.ends_with("start") {
            world.endpoint.start(objects, now).unwrap();
        }
        world.settle();
        assert_eq!(world.stored(), Ok(()), "{what}");
        assert_eq!(world.objects.1.accounts.len(), 2, "{what}");
        world.settle();
        world.run(1);
        let is_on = what != "deregister";
        assert_eq!(world.is_registered(1), is_on, "{what}");
        assert_eq!(world.is_registered(2), is_on, "{what}");
        assert_eq!(world.endpoint.is_active(), is_on, "{what}");
    }
}

#[test]
fn a_bootstrap_that_a_server_has_triggered_counts_when_the_application_starts_again_meanwhile() {
    for what in [
        "store",
        "start, store",
        "deregister, start, store",
        "deregister, store, start",
    ] {
        let mut world = World::with_few_triggers().server(1, Accept, any);
        world.objects.1.can_bootstrap = true;
        world.stores_later = true;
        let mut world = world.start();
        let peer = world.peer(1);
        world.ask(peer, RequestType::Post, "/1/1/9", &[]);
        world.settle();
        assert!(world.changes.is_some());
        for what in what.split(", ") {
            let (now, objects) = (world.now, &mut world.objects);
            match what {
                "start" => world.endpoint.start(objects, now).unwrap(),
                "deregister" => world.endpoint.deregister(objects, now),
                _ => world.stored().unwrap(),
            }
            world.settle();
        }
        assert_eq!(world.bootstraps(), [0], "{what}");
        // The answer to a Register was dropped, so it is sent again. That of a client that has made
        // place for another counts as outstanding (RFC 7252, section 4.7).
        while !world.is_registered(1) {
            world.now = world.endpoint.poll_timeout().unwrap();
            (world.endpoint).handle_timeout(&mut world.objects, world.now);
            world.settle();
        }
        assert!(world.now <= Duration::from_secs(247), "{what}");
        let peer = world.peer(1);
        world.ask(peer, RequestType::Post, "/1/1/9", &[]);
        world.settle();
        world.run(1);
        let due = world.now.as_secs().saturating_sub(60).max(60);
        assert_eq!(world.bootstraps(), [due], "{what}");
    }
}

#[test]
fn the_wait_after_a_bootstrap_begins_when_it_is_stored_however_late_that_is() {
    let mut world = World::with_few_triggers().server(1, Accept, any);
    world.objects.1.can_bootstrap = true;
    world.stores_later = true;
    let mut world = world.start();
    let peer = world.peer(1);
    world.ask(peer, RequestType::Post, "/1/1/9", &[]);
    world.settle();
    let stored_at = (DAY + 1) * MINUTE;
    // Nothing that the servers send gets to the device until then.
    world.now = Duration::from_secs(stored_at);
    world.stored().unwrap();
    world.settle();
    world.bootstraps();
    world.ask(peer, RequestType::Post, "/1/1/9", &[]);
    world.settle();
    world.run(1);
    assert_eq!(world.bootstraps(), [stored_at + 60]);
}

#[test]
fn changes_that_the_objects_do_not_take_any_more_are_an_error() {
    let mut world = storing();
    // More than it can have.
    let account = world.objects.0.accounts[&1].clone();
    for instance in 10..40 {
        world.objects.0.accounts.insert(instance, account.clone());
    }
    let what = bootstrap::Inconsistency::Object(0);
    assert_eq!(world.stored(), Err(StoredError::NotTaken(what.clone())));
    world.settle();
    assert_eq!(world.objects.1.accounts.len(), 1);
    let Some(Event::Bootstrap(bootstrap::Event::Failed { failure, .. })) = world.events.last()
    else {
        panic!("{:?}", world.events);
    };
    assert_eq!(*failure, bootstrap::Failure::NotTaken(what));
    assert!(world.is_registered(1));
}

/// Those that did what was asked before another one refused stay changed.
#[test]
fn the_servers_are_told_of_what_a_refused_bootstrap_has_changed_all_the_same() {
    for is_deleted in [true, false] {
        let mut world = World::new().server(1, Accept, any);
        world.objects.4 = Many {
            values: BTreeMap::from([(0, 5), (1, 5)]),
            refuses: Some(1),
            can_delete: true,
            reads: 0,
        };
        world.stores_later = true;
        if is_deleted {
            world.delete("/10");
        } else {
            for instance in [0, 1] {
                let path = format!("/10/{instance}/0");
                let value = Node::new(Path::Resource(10, instance, 0), 1.into());
                let write = (RequestType::Put, path, vec![value]);
                world.configuration.push(write);
            }
        }
        let mut world = world.start();
        world.observe(1, "/10/0/0");
        world.settle();
        world.answered.clear();
        world.log();

        let (now, objects) = (world.now, &mut world.objects);
        world.endpoint.bootstrap(objects, now).unwrap();
        world.settle();
        let what = bootstrap::Inconsistency::Object(10);
        assert_eq!(world.stored(), Err(StoredError::NotTaken(what)));
        world.settle();
        world.run(1);
        assert!(world.is_registered(1));
        // The end of the observation, or the new value.
        let mut to_server = world.answered.iter().filter(|(id, _)| *id == 1);
        let answer = &to_server.next().expect("it is told").1;
        let expected = match is_deleted {
            true => ResponseType::NotFound,
            false => ResponseType::Content,
        };
        assert_eq!(answer.header.code, MessageClass::Response(expected));
        let updates = world.log.iter().any(|(_, what)| what == "update 1");
        assert_eq!(updates, is_deleted);
    }
}

#[test]
fn a_bootstrap_whose_changes_are_not_stored_is_tried_again_unless_the_application_has_ended_it() {
    for is_ended in [false, true] {
        let mut world = storing();
        if is_ended {
            world.endpoint.deregister(&mut world.objects, world.now);
        }
        (world.endpoint).not_stored(&mut world.objects, world.now);
        world.settle();
        assert_eq!(world.objects.1.accounts.len(), 1);
        world.log();
        world.run(3);
        let expected: &[&str] = if is_ended { &[] } else { &["60 bootstrap"] };
        assert_eq!(world.log(), expected);
    }
}

#[test]
fn the_retry_resources_say_when_a_server_has_failed() {
    let mut world = World::new().server(1, BUSY, |server| {
        server.retry_count = Some(3);
        server.retry_timer = Some(7);
        // There is to be no other sequence.
        server.sequence_delay = Some(u32::MAX);
        server.sequence_count = Some(9);
    });
    world.answers.insert(0, Nothing);
    let mut world = world.start();
    world.run(1);
    let expected = [
        "0 register 1",
        "7 register 1",
        "21 register 1",
        "21 bootstrap",
    ];
    assert_eq!(world.log(), expected);
}

#[test]
fn a_bootstrap_leaves_registrations_alone_when_their_accounts_stay() {
    let mut world = World::new()
        .server(1, Accept, any)
        .server(2, Accept, any)
        .server(3, Accept, any)
        .server(4, BUSY, any)
        .start();
    world.log();
    let kept = world.peer(1);
    // Of 1 only the lifetime changes, and of 4 nothing. 2 is gone, 3 gets its account again, and 5
    // is new.
    let lifetime = Node::new(Path::Resource(1, 1, 1), 700.into());
    let path = "/1/1/1".to_string();
    let written = (RequestType::Put, path, vec![lifetime]);
    world.configuration.push(written);
    world.delete("/0/2");
    world.delete("/1/2");
    world.configure(&[(3, &[]), (5, &[])]);
    (world.endpoint)
        .bootstrap(&mut world.objects, world.now)
        .unwrap();
    world.settle();
    let updates: Vec<_> = world.log.iter().filter(|it| it.1 == "update 1").collect();
    assert_eq!(updates.len(), 1);
    let expected = [
        "0 bootstrap",
        "0 register 3",
        "0 register 5",
        "0 deregister 2",
    ];
    assert_eq!(world.log(), expected);
    assert_eq!(world.peer(1), kept);
    assert!(world.is_registered(1) && world.endpoint.client(2).is_none());
    world.run(1);
    let open: Vec<_> = world.connected.values().flatten().copied().collect();
    assert_eq!(open.len(), 4);
    assert!(!open.contains(&2));
}

#[cfg(feature = "access-control")]
#[test]
fn a_server_that_loses_a_right_in_a_bootstrap_is_not_notified_any_more() {
    let mut world = World::new().server(1, Accept, any).server(2, Accept, any);
    let read = crate::objects::AccessRights::READ;
    let rights = crate::objects::AccessControlInstance::new(3, 0, 1).grant(2, read);
    world.objects.5.put(rights);
    let mut world = world.start();
    let mut observe = Packet::new();
    observe.header.message_id = 7;
    observe.header.code = MessageClass::Request(RequestType::Get);
    for segment in ["3", "0", "16"] {
        observe.add_option(CoapOption::UriPath, segment.into());
    }
    let register = lwm2m_core::observe::Action::Register;
    lwm2m_core::observe::set_action(&mut observe, register);
    let peers = [1, 2].map(|id| world.peer(id));
    for peer in peers {
        world.receive(peer, &observe);
        assert_eq!(world.answer(peer), ResponseType::Content);
    }
    // From now on only server 1 may read it. Nothing else changes, nor which instances there are.
    let of = |resource, value: u32| Node::new(Path::Resource(2, 0, resource), value.into());
    let nodes = vec![of(0, 3), of(1, 0), of(3, 1)];
    let write = (RequestType::Put, "/2/0".into(), nodes);
    world.configuration.push(write);
    world.log();
    (world.endpoint)
        .bootstrap(&mut world.objects, world.now)
        .unwrap();
    world.settle();
    let ended = world.events.iter().filter_map(|event| match event {
        Event::Server {
            short_server_id,
            event: crate::Event::ObservationEnded(path),
        } => Some((*short_server_id, *path)),
        _ => None,
    });
    assert_eq!(ended.collect::<Vec<_>>(), [(2, Path::Resource(3, 0, 16))]);
    assert!(world.is_registered(1) && world.is_registered(2));
}

#[test]
fn a_server_whose_key_a_bootstrap_changes_gets_a_new_connection() {
    let mut world = World::new().server(1, Accept, any).start();
    world.log();
    let before = world.peer(1);
    let key = Node::new(
        Path::Resource(0, 1, 5),
        Value::Opaque(b"another key".into()),
    );
    let written = (RequestType::Put, "/0/1/5".to_string(), vec![key]);
    world.configuration.push(written);
    (world.endpoint)
        .bootstrap(&mut world.objects, world.now)
        .unwrap();
    world.settle();
    // LwM2M 1.0.2, section 5.2.5.
    assert_eq!(world.log(), ["0 bootstrap", "0 register 1"]);
    assert_ne!(world.peer(1), before);
    assert!(!world.connected.contains_key(&before));
    assert_eq!(world.endpoint.security_instance(before), None);
}

#[test]
fn a_server_whose_account_is_gone_gets_to_nothing_any_more() {
    let mut world = World::new().server(1, Accept, any);
    world.objects.4.values.insert(0, 0);
    let mut world = world.start();
    world.observe(1, "/10/0/0");
    let peer = world.peer(1);
    // It does not answer the De-register.
    world.answers.insert(1, Nothing);
    world.delete("/0/1");
    world.delete("/1/1");
    world.configure(&[(2, &[])]);
    (world.endpoint)
        .bootstrap(&mut world.objects, world.now)
        .unwrap();
    world.settle();
    // It is not told of what it has observed.
    world.answered.clear();
    let write = write_many(&world, 1);
    world.receive(world.peer(2), &write);
    world.settle();
    assert_eq!(world.objects.4.values[&0], 1);
    assert!(world.answered.iter().all(|(id, _)| *id != 1));
    world.ask(peer, RequestType::Get, "/3/0/16", &[]);
    assert_eq!(world.answer(peer), ResponseType::NotFound);
    assert!(world.is_registered(2));
    assert_eq!(world.endpoint.security_instance(peer), None);
    // The De-register may be acknowledged for 247 seconds.
    world.run(5);
    assert!(!world.connected.contains_key(&peer));
}

#[test]
fn a_send_to_a_server_that_goes_away_has_an_end() {
    let world = World::new().server(1, Accept, |server| server.mute_send = Some(false));
    let mut world = world.start();
    let value = Node::new(Path::Resource(3, 0, 16), "U".into());
    let format = DataFormat::SenmlCbor;
    let sent = (world.endpoint).send_values(1, &[value], format, &mut world.objects, world.now);
    assert_eq!(sent, Ok(()));
    world.endpoint.start(&mut world.objects, world.now).unwrap();
    let event = Event::Server {
        short_server_id: 1,
        event: crate::Event::SendFailed(Failure::Unregistered),
    };
    assert_eq!(world.endpoint.poll_event(), Some(event));
}

#[test]
fn a_bootstrap_that_fails_changes_nothing_and_is_tried_again() {
    let mut config = Config::default();
    config.bootstrap.retry.count = 2;
    config.client.retry.count = 1;
    let mut world = World::with(config).server(1, BUSY, any);
    world.answers.insert(0, FORBIDDEN);
    let mut objects = (world.objects.0.clone(), world.objects.1.clone());
    // The client fills it in.
    objects.1.accounts.get_mut(&1).unwrap().binding = Some("U".into());
    let mut world = world.start();
    world.run(14);
    let expected = ["0 register 1", "0 bootstrap", "60 bootstrap"];
    assert_eq!(world.log(), expected);
    assert_eq!(
        (&world.objects.0, &world.objects.1),
        (&objects.0, &objects.1)
    );
    world.answers.insert(1, Accept);
    world.answers.insert(0, Accept);
    world.configure(&[(1, &[])]);
    world.run(15);
    assert_eq!(world.log(), ["960 bootstrap", "960 register 1"]);
}

#[test]
fn a_device_without_servers_never_gives_up_on_the_bootstrap_server() {
    let mut config = Config::default();
    config.bootstrap.retry.count = 1;
    let mut world = World::with(config);
    world.answers.insert(0, BUSY);
    let mut world = world.start();
    world.run(60);
    let expected = ["0 bootstrap", "900 bootstrap", "2700 bootstrap"];
    assert_eq!(world.log(), expected);
    assert!(world.endpoint.is_active());
}

#[test]
fn a_device_without_a_mandatory_object_does_not_start() {
    let mut world = World::new().server(1, Accept, any);
    let (security, server, now) = (world.objects.0.clone(), world.objects.1.clone(), world.now);
    let endpoint = &mut world.endpoint;
    let mut objects = (security.clone(), server);
    assert_eq!(
        endpoint.start(&mut objects, now),
        Err(StartError::NoObject(3))
    );
    assert_eq!(
        endpoint.bootstrap(&mut objects, now),
        Err(StartError::NoObject(3))
    );
    let mut objects = (security, Device::default());
    assert_eq!(
        endpoint.start(&mut objects, now),
        Err(StartError::NoObject(1))
    );
    assert!(!endpoint.is_active());
}

/// LwM2M Core 1.1.1, section 8.
#[test]
fn a_device_that_can_give_no_rights_has_one_server() {
    for (servers, can_start) in [(1, true), (2, cfg!(feature = "access-control"))] {
        let mut world = World::new();
        for id in 1..=servers {
            world = world.server(id, Accept, any);
        }
        let objects = &mut world.objects;
        let mut objects = (&mut objects.0, &mut objects.1, &mut objects.2);
        let started = world.endpoint.start(&mut objects, world.now);
        let refused = Err(StartError::NeedsAccessControlFeature);
        assert_eq!(started, if can_start { Ok(()) } else { refused });
        assert_eq!(world.endpoint.is_active(), can_start);
    }
    let why = StartError::NeedsAccessControlFeature.to_string();
    assert!(why.contains("access-control"), "{why}");
}

#[test]
fn a_device_without_a_bootstrap_server_tries_its_servers_again() {
    let mut world = World::new().without_bootstrap_server();
    let started = world.endpoint.start(&mut world.objects, world.now);
    assert_eq!(started, Err(StartError::NoAccount));
    assert!(!world.endpoint.is_active());

    let mut world = world.server(1, FORBIDDEN, |server| server.retry_count = Some(1));
    world.endpoint.start(&mut world.objects, world.now).unwrap();
    world.settle();
    world.run(DAY);
    assert_eq!(world.log(), ["0 register 1", "86400 register 1"]);
    let asked = (world.endpoint).bootstrap(&mut world.objects, world.now);
    assert_eq!(asked, Err(StartError::NoAccount));
}

#[test]
fn a_server_can_have_the_device_bootstrap() {
    let mut world = World::new()
        .server(1, Accept, any)
        .server(2, Accept, any)
        .start();
    world.log();
    let peer = world.peer(1);
    world.ask(peer, RequestType::Post, "/1/1/9", &[]);
    world.settle();
    // Not unless the application lets it.
    assert!(world.log().is_empty());

    world.objects.1.can_bootstrap = true;
    world.answers.insert(0, Nothing);
    world.ask(peer, RequestType::Post, "/1/1/9", &[]);
    assert_eq!(world.answer(peer), ResponseType::Changed);
    world.settle();
    assert_eq!(world.log(), ["0 bootstrap"]);
    // One more while it is under way changes nothing.
    world.ask(peer, RequestType::Post, "/1/1/9", &[]);
    world.settle();
    assert!(world.log().is_empty());
    world.answers.insert(0, Accept);
    world.run(60);
    let finished =
        |event: &Event| matches!(event, Event::Bootstrap(bootstrap::Event::Finished { .. }));
    assert_eq!(world.events.iter().filter(|it| finished(it)).count(), 1);
    assert!(world.is_registered(1) && world.is_registered(2));
}

#[test]
fn what_a_server_does_to_the_account_of_another_the_other_client_does() {
    let mut world = World::new()
        .server(1, Accept, any)
        .server(2, Accept, |server| server.disable_timeout = Some(30))
        .start();
    let peer = world.peer(1);
    let updated = |world: &mut World| {
        let log = mem::take(&mut world.log).into_iter();
        log.map(|(_, what)| what).collect::<Vec<_>>()
    };
    updated(&mut world);
    world.ask(peer, RequestType::Post, "/1/2/8", &[]);
    world.settle();
    assert_eq!(updated(&mut world), ["update 2"]);
    let lifetime = Node::new(Path::Resource(1, 2, 1), 700.into());
    world.ask(peer, RequestType::Put, "/1/2/1", &[lifetime]);
    world.settle();
    assert_eq!(updated(&mut world), ["update 2"]);
    world.ask(peer, RequestType::Post, "/1/2/4", &[]);
    world.settle();
    assert_eq!(updated(&mut world), ["deregister 2"]);
    // The connection is closed while the server is left alone.
    assert_eq!(world.connected.len(), 1);
    world.run(1);
    assert_eq!(updated(&mut world), ["register 2"]);
}

#[test]
fn an_answer_goes_to_the_server_that_asked() {
    let mut world = World::new()
        .server(1, Accept, any)
        .server(2, Accept, any)
        .start();
    let peer = world.peer(2);
    world.ask(peer, RequestType::Get, "/9/0/0", &[]);
    let ticket = world.objects.3.ticket.take().unwrap();
    // The acknowledgement.
    assert!(world.endpoint.poll_transmit(world.now).is_some());
    let result = Ok(Contents::from(5));
    (world.endpoint).answer(ticket, result, &mut world.objects, world.now);
    assert_eq!(world.answer(peer), ResponseType::Content);
}

#[test]
fn a_new_connection_is_made_after_a_server_did_not_answer() {
    let mut world = World::new().server(1, Nothing, any).start();
    let first = world.peer(1);
    world.run(2);
    assert!(world.connected.is_empty());
    assert_eq!(world.endpoint.security_instance(first), Some(1));
    world.answers.insert(1, Accept);
    // EXCHANGE_LIFETIME after the first Register (RFC 7252, section 4.7).
    world.run(3);
    assert!(world.is_registered(1));
    assert_eq!(world.peer(1), first);
    assert_eq!(world.log(), ["0 register 1", "247 register 1"]);

    // And when it ends.
    world.connected.clear();
    (world.endpoint).disconnected(first, &mut world.objects, world.now);
    world.settle();
    assert_eq!(world.log(), ["300 register 1"]);
}

#[test]
fn over_dtls_the_next_register_does_not_wait_for_the_last() {
    let mut world = World::new().server(1, Nothing, any);
    let account = world.objects.0.accounts.get_mut(&1).unwrap();
    account.uri = "COAPS://server-1.example.com".into();
    let mut world = world.start();
    world.run(4);
    // The last transmission fails after 62 to 93 seconds, and the next attempt is a minute later.
    let log = world.log();
    assert_eq!(log.len(), 2, "{log:?}");
    let second = log[1].strip_suffix(" register 1").unwrap();
    assert!((122..=153).contains(&second.parse::<u32>().unwrap()));
}

#[test]
fn another_client_of_the_same_server_waits_for_the_request_of_the_last() {
    let mut world = World::new().server(1, Nothing, any).start();
    world.run(1);
    world.answers.insert(1, Accept);
    (world.endpoint.start(&mut world.objects, world.now)).unwrap();
    world.settle();
    world.run(4);
    assert_eq!(world.log(), ["0 register 1", "247 register 1"]);
}

#[test]
fn another_client_goes_on_once_the_request_of_the_last_is_acknowledged() {
    let mut world = World::new().server(1, Accept, any).start();
    world.log();
    let old = *world.connected.keys().next().unwrap();
    // An Update is on its way when the application starts anew.
    (world.endpoint).update(&mut world.objects, world.now);
    let Some(Transmit::Datagram(peer, update)) = world.endpoint.poll_transmit(world.now) else {
        panic!("there is no Update");
    };
    assert_eq!(peer, old);
    (world.endpoint.start(&mut world.objects, world.now)).unwrap();
    world.settle();
    assert_eq!(world.log(), [""; 0]);
    assert!(world.endpoint.is_spare(old) && world.connected.contains_key(&old));

    let mut acknowledgement = Packet::new();
    acknowledgement
        .header
        .set_type(MessageType::Acknowledgement);
    let update = Packet::from_bytes(&update).unwrap();
    acknowledgement.header.message_id = update.header.message_id;
    acknowledgement.header.code = MessageClass::Empty;
    world.receive(old, &acknowledgement);
    world.settle();
    assert_eq!(world.log(), ["0 register 1"]);
    assert!(!world.endpoint.is_spare(old) && !world.connected.contains_key(&old));
}

#[test]
fn a_connection_that_waits_for_an_acknowledgement_is_closed_in_the_end() {
    let mut world = World::new().server(1, Accept, any).start();
    world.log();
    let old = *world.connected.keys().next().unwrap();
    (world.endpoint).update(&mut world.objects, world.now);
    assert!(world.endpoint.poll_transmit(world.now).is_some());
    (world.endpoint.start(&mut world.objects, world.now)).unwrap();
    world.answers.insert(1, Nothing);
    world.settle();
    world.run(3);
    world.answers.insert(1, Accept);
    world.run(2);
    // The Update was sent again meanwhile, and not answered.
    assert_eq!(world.whole_log(), ["2 update 1", "247 register 1"]);
    assert!(!world.connected.contains_key(&old));
}

#[test]
fn a_lost_request_of_the_last_client_is_sent_again_and_the_next_does_not_wait_for_long() {
    let mut world = World::new().server(1, Accept, any).start();
    world.log();
    (world.endpoint).update(&mut world.objects, world.now);
    // The only transmission is lost.
    assert!(world.endpoint.poll_transmit(world.now).is_some());
    (world.endpoint.start(&mut world.objects, world.now)).unwrap();
    world.settle();
    assert_eq!(world.log(), [""; 0]);
    world.run(1);
    assert_eq!(world.whole_log(), ["2 update 1", "2 register 1"]);
}

#[test]
fn a_new_address_after_a_start_does_not_wait_for_a_request_from_the_last() {
    let mut world = World::new().server(1, Accept, any).start();
    world.log();
    let old = *world.connected.keys().next().unwrap();
    (world.endpoint).update(&mut world.objects, world.now);
    assert!(world.endpoint.poll_transmit(world.now).is_some());
    (world.endpoint.start(&mut world.objects, world.now)).unwrap();
    (world.endpoint).connected(old, &mut world.objects, world.now);
    world.settle();
    assert_eq!(world.log(), ["0 register 1"]);
    assert!(!world.connected.contains_key(&old));
}

/// The device has moved, but only its new connection says so.
#[test]
fn a_new_connection_after_a_start_does_not_say_that_the_device_has_moved() {
    let mut world = World::new().server(1, Accept, any).start();
    world.log();
    let old = world.peer(1);
    (world.endpoint).update(&mut world.objects, world.now);
    assert!(world.endpoint.poll_transmit(world.now).is_some());
    (world.endpoint.start(&mut world.objects, world.now)).unwrap();
    let new = world.endpoint.servers[0].peer;
    world.connects(new, Some(1));
    (world.endpoint).connected(new, &mut world.objects, world.now);
    world.settle();
    assert_eq!(world.log(), [""; 0]);
    (world.endpoint).connected(old, &mut world.objects, world.now);
    world.settle();
    assert_eq!(world.log(), ["0 register 1"]);
}

#[test]
fn an_unanswered_register_is_sent_again_only_to_a_server_that_the_device_still_has() {
    for (stays, starts, expected) in [
        (true, 1, &["0 register 1", "2 register 1"][..]),
        (false, 1, &["0 register 1", "0 register 2"]),
        // It is on a spare connection already.
        (false, 2, &["0 register 1", "0 register 2"]),
    ] {
        let mut world = World::new().server(1, Nothing, any).start();
        for _ in 1..starts {
            (world.endpoint.start(&mut world.objects, world.now)).unwrap();
            world.settle();
        }
        if !stays {
            world.objects.0.accounts.remove(&1);
            world.objects.1.accounts.remove(&1);
            world = world.server(2, Accept, any);
        }
        // From now on each that is sent again shows.
        world.seen.clear();
        (world.endpoint.start(&mut world.objects, world.now)).unwrap();
        world.answers.insert(1, Accept);
        world.settle();
        world.run(5);
        let log = world.log();
        assert!(log.starts_with(&expected.iter().map(|it| it.to_string()).collect::<Vec<_>>()));
        assert_eq!(log.len(), if stays { 3 } else { 2 }, "{log:?}");
        assert!(
            !world
                .endpoint
                .peers()
                .any(|peer| world.endpoint.is_spare(peer))
        );
    }
}

/// Has this many requests outstanding at a time.
fn with_nstart(nstart: usize) -> Config {
    let mut config = Config::default();
    config.client.transfers.exchange.nstart = nstart;
    config.bootstrap.transfers.exchange.nstart = nstart;
    config
}

#[test]
fn no_register_is_sent_again_after_a_newer_one_to_the_same_server() {
    for nstart in 1..4 {
        let mut world = World::with(with_nstart(nstart)).server(1, Nothing, any);
        for at in 0..3 {
            world.run_until(Duration::from_secs(at));
            (world.endpoint.start(&mut world.objects, world.now)).unwrap();
            world.settle();
        }
        world.run(1);
        // Each connection has a number that is one more.
        let mut registers = mem::take(&mut world.registers);
        assert!(registers.is_sorted(), "{nstart}: {registers:?}");
        assert!(registers.len() > nstart, "{registers:?}");
        registers.dedup();
        assert_eq!(registers.len(), nstart);
    }
}

#[test]
fn a_server_whose_account_a_bootstrap_replaces_gets_no_register_of_the_old_one_after_the_new() {
    let mut world = World::with(with_nstart(2)).server(1, Nothing, any).start();
    world.configure(&[(2, &[])]);
    // It is the same server with another number, and written in another way.
    for (_, _, nodes) in &mut world.configuration {
        for node in nodes.iter_mut().filter(|it| it.value == uri(2).into()) {
            node.value = format!("{}:5683/", uri(1)).into();
        }
    }
    world.delete("/0/1");
    world.delete("/1/1");
    (world.endpoint)
        .bootstrap(&mut world.objects, world.now)
        .unwrap();
    world.settle();
    let first = world.registers[0];
    assert!(world.is_registered(2));
    assert!(world.endpoint.is_spare(first));
    world.run(1);
    assert_eq!(world.registers.len(), 2);
    assert_ne!(world.registers[1], first);
}

#[test]
fn a_request_counts_from_when_its_message_was_first_sent() {
    // The same one that is sent again is no other message. One over a new connection is.
    for (moves, expected) in [(false, 247), (true, 10 + 247)] {
        let mut world = World::new().server(1, Nothing, any).start();
        world.run_until(Duration::from_secs(10));
        assert!(world.registers.len() > 1);
        let old = world.peer(1);
        if moves {
            (world.endpoint).connected(old, &mut world.objects, world.now);
            world.connects(old, Some(1));
            world.settle();
        }
        world.run_until(Duration::from_secs(20));
        world.log();
        (world.endpoint.start(&mut world.objects, world.now)).unwrap();
        // The last one can be acknowledged no more, but still counts.
        world.connected.remove(&old);
        (world.endpoint).disconnected(old, &mut world.objects, world.now);
        world.answers.insert(1, Accept);
        world.run(5);
        assert_eq!(world.log(), [format!("{expected} register 1")]);
    }
}

#[test]
fn a_request_over_a_closed_connection_does_not_count_once_the_device_has_moved() {
    for (moves, expected) in [(false, 247), (true, 160)] {
        let mut world = World::new().server(1, Nothing, any).start();
        world.log();
        // The first attempt has failed by then, and the next is not due yet.
        world.run_until(Duration::from_secs(100));
        assert!(world.connected.is_empty());
        if moves {
            world.endpoint.moved(world.now);
        }
        world.run(3);
        let log = world.log();
        let at: u64 = log[0].split(' ').next().unwrap().parse().unwrap();
        assert!(at <= expected && (moves || at == expected), "{log:?}");
    }
}

#[test]
fn an_account_over_dtls_that_is_written_in_another_way_gets_no_old_register_after_the_new() {
    let mut world = World::new().server(1, Nothing, any);
    world.objects.0.accounts.get_mut(&1).unwrap().uri = "coaps://a.example.com".into();
    let mut world = world.start();
    world.configure(&[(2, &[])]);
    for (_, _, nodes) in &mut world.configuration {
        for node in nodes.iter_mut().filter(|it| it.value == uri(2).into()) {
            node.value = "coaps://A.example.com:5684/".into();
        }
    }
    world.delete("/0/1");
    world.delete("/1/1");
    (world.endpoint)
        .bootstrap(&mut world.objects, world.now)
        .unwrap();
    world.settle();
    world.answers.insert(1, Accept);
    world.run(1);
    let expected = ["0 register 1", "0 bootstrap", "0 register 2"];
    assert_eq!(world.log(), expected);
    assert_eq!(world.registers.len(), 2);
}

#[test]
fn two_uris_are_of_one_server_when_the_scheme_the_host_and_the_port_are_the_same() {
    for (one, other, is_same) in [
        ("coaps://a", "COAPS://A:5684/", true),
        ("coaps://a", "coaps://a:", true),
        ("coap://a", "coap://a:5683", true),
        ("coaps://[::1]", "coaps://[::1]:5684", true),
        ("coaps://a", "coaps://%61/b?c", true),
        ("coaps://a", "coaps://a:5683", false),
        ("coaps://a", "coaps://b", false),
        ("coaps://a:5683", "coap://a", false),
    ] {
        assert_eq!(server_at(one) == server_at(other), is_same, "{one} {other}");
    }
}

#[test]
fn a_register_that_could_not_be_sent_is_newer_than_one_that_left_before_it() {
    let mut world = World::with(with_nstart(2))
        .server(1, Nothing, any)
        .server(2, Nothing, any);
    world.objects.0.accounts.get_mut(&2).unwrap().uri = uri(1);
    (world.endpoint.start(&mut world.objects, world.now)).unwrap();
    let peers: Vec<_> = world.endpoint.servers.iter().map(|it| it.peer).collect();
    for (peer, id) in peers.iter().zip([1, 2]) {
        world.connects(*peer, Some(id));
        (world.endpoint).connected(*peer, &mut world.objects, world.now);
    }
    let Some(Transmit::Datagram(first, datagram)) = world.endpoint.poll_transmit(world.now) else {
        panic!("there is no Register");
    };
    world.endpoint.not_sent(first, &datagram);
    // That of the other leaves now, and the first when it is due.
    world.settle();
    assert!(!world.registers.contains(&first));
    while !world.registers.contains(&first) {
        world.now = world.endpoint.poll_timeout().unwrap();
        (world.endpoint).handle_timeout(&mut world.objects, world.now);
        world.settle();
    }
    world.registers.clear();
    (world.endpoint.start(&mut world.objects, world.now)).unwrap();
    world.run(1);
    assert!(world.registers.contains(&first));
    let other = peers.into_iter().find(|peer| *peer != first).unwrap();
    assert!(!world.registers.contains(&other));
}

#[test]
fn of_the_registers_of_two_accounts_of_a_server_only_the_last_goes_on_after_a_start() {
    let mut world = World::with(with_nstart(2))
        .server(1, Nothing, any)
        .server(2, Nothing, any);
    world.objects.0.accounts.get_mut(&2).unwrap().uri = uri(1);
    let mut world = world.start();
    let last = *world.registers.last().unwrap();
    assert_eq!(mem::take(&mut world.registers).len(), 2);
    (world.endpoint.start(&mut world.objects, world.now)).unwrap();
    world.run_until(Duration::from_secs(10));
    assert!(!world.registers.is_empty());
    assert!(world.registers.iter().all(|peer| *peer == last));
}

#[test]
fn a_new_connection_is_not_closed_in_place_of_the_last() {
    let mut world = World::new().server(1, Nothing, any).start();
    let peer = world.peer(1);
    while !(world.endpoint.closing).contains(&peer) {
        assert!(sends_only(&mut world));
        world.now = world.endpoint.poll_timeout().unwrap();
        (world.endpoint).handle_timeout(&mut world.objects, world.now);
    }
    (world.endpoint).connected(peer, &mut world.objects, world.now);
    assert!(sends_only(&mut world));
}

/// Sends what is due. Returns whether that was all there was to do with a connection.
fn sends_only(world: &mut World) -> bool {
    let mut transmits = core::iter::from_fn(|| world.endpoint.poll_transmit(world.now));
    transmits.all(|it| matches!(it, Transmit::Datagram(..)))
}

/// How many Registers leave, with what else there is to do now.
fn registers_that_leave(world: &mut World) -> usize {
    let transmits = core::iter::from_fn(|| world.endpoint.poll_transmit(world.now));
    let is_one = |transmit: &Transmit| match transmit {
        Transmit::Datagram(_, datagram) => is_register(&Packet::from_bytes(datagram).unwrap()),
        _ => false,
    };
    transmits.filter(is_one).count()
}

/// One whose Register was not acknowledged, and is just due to be sent again.
fn with_a_register_that_is_due() -> World {
    let mut world = World::new()
        .without_bootstrap_server()
        .server(1, Nothing, any)
        .start();
    world.now = world.endpoint.poll_timeout().unwrap();
    (world.endpoint).handle_timeout(&mut world.objects, world.now);
    world
}

#[test]
fn a_register_that_was_due_does_not_go_to_a_server_that_the_device_has_no_more() {
    let mut world = with_a_register_that_is_due();
    world.objects.0.accounts.clear();
    world.objects.1.accounts.clear();
    assert!((world.endpoint.start(&mut world.objects, world.now)).is_err());
    assert_eq!(registers_that_leave(&mut world), 0);

    // The De-register from that server ends at that moment.
    let mut world = with_a_register_that_is_due();
    (world.endpoint.start(&mut world.objects, world.now)).unwrap();
    let new = world.endpoint.servers[0].peer;
    (world.endpoint).connected(new, &mut world.objects, world.now);
    world.endpoint.deregister(&mut world.objects, world.now);
    assert_eq!(world.endpoint.leaving.len(), 1);
    (world.endpoint).disconnected(new, &mut world.objects, world.now);
    assert_eq!(registers_that_leave(&mut world), 0);
}

#[test]
fn no_more_leave_than_may_when_nobody_asked_for_them_for_long() {
    let mut world = World::new().server(1, Nothing, any).server(2, Nothing, any);
    world.objects.0.accounts.get_mut(&2).unwrap().uri = uri(1);
    (world.endpoint.start(&mut world.objects, world.now)).unwrap();
    for id in [1, 2] {
        let servers = &world.endpoint.servers;
        let is_it = |it: &&Server<_>| it.account.short_server_id == id;
        let peer = servers.iter().find(is_it).unwrap().peer;
        (world.endpoint).connected(peer, &mut world.objects, world.now);
    }
    // There is no network.
    while let Some(transmit) = world.endpoint.poll_transmit(world.now) {
        if let Transmit::Datagram(peer, datagram) = transmit {
            world.endpoint.not_sent(peer, &datagram);
        }
    }
    world.now = Duration::from_secs(3);
    (world.endpoint).handle_timeout(&mut world.objects, world.now);
    world.now = Duration::from_secs(98);
    assert!(registers_that_leave(&mut world) <= 1);
}

#[test]
fn a_spare_connection_closes_also_when_its_request_expires_as_something_is_sent() {
    let mut world = World::new().server(1, Nothing, any).start();
    let old = world.peer(1);
    (world.endpoint.start(&mut world.objects, world.now)).unwrap();
    world.settle();
    world.now = Duration::from_secs(300);
    let transmit = world.endpoint.poll_transmit(world.now);
    assert!(matches!(transmit, Some(Transmit::Close(peer)) if peer == old));
}

#[test]
fn a_register_that_is_not_sent_again_still_counts() {
    let mut world = World::new().server(1, Nothing, any).start();
    let account = world.objects.0.accounts.remove(&1).unwrap();
    (world.endpoint.start(&mut world.objects, world.now)).unwrap();
    world.settle();
    world.objects.0.accounts.insert(1, account);
    world.answers.insert(1, Accept);
    (world.endpoint.start(&mut world.objects, world.now)).unwrap();
    world.run(5);
    let log = world.log();
    let registers: Vec<_> = log.iter().filter(|it| it.ends_with("register 1")).collect();
    assert_eq!(registers, ["0 register 1", "247 register 1"]);
}

#[test]
fn a_spare_connection_that_ends_leaves_its_request_outstanding() {
    let mut world = World::new().server(1, Accept, any).start();
    world.log();
    let old = *world.connected.keys().next().unwrap();
    (world.endpoint).update(&mut world.objects, world.now);
    assert!(world.endpoint.poll_transmit(world.now).is_some());
    (world.endpoint.start(&mut world.objects, world.now)).unwrap();
    // Such as for want of sockets.
    world.connected.remove(&old);
    (world.endpoint).disconnected(old, &mut world.objects, world.now);
    world.run(5);
    assert_eq!(world.log(), ["247 register 1"]);
}

#[test]
fn a_request_that_could_not_be_sent_keeps_none_waiting() {
    let mut world = World::new().server(1, Accept, any).start();
    world.log();
    (world.endpoint).update(&mut world.objects, world.now);
    let Some(Transmit::Datagram(peer, update)) = world.endpoint.poll_transmit(world.now) else {
        panic!("there is no Update");
    };
    (world.endpoint).not_sent(peer, &update);
    (world.endpoint.start(&mut world.objects, world.now)).unwrap();
    world.settle();
    assert_eq!(world.log(), ["0 register 1"]);
}

#[test]
fn accounts_of_the_same_server_have_one_request_outstanding_together() {
    // The case, the path and the port that is meant anyway make no difference.
    for (uri, is_same) in [
        ("COAP://Server-1.example.com:5683/", true),
        ("coap://server-1.example.com:", true),
        ("coap://server-1.example.com:5685", false),
        ("coaps://server-1.example.com", false),
    ] {
        let mut world = World::new().server(1, Nothing, any).server(2, Nothing, any);
        let accounts = &mut world.objects.0.accounts;
        accounts.get_mut(&1).unwrap().uri = "coap://server-1.example.com".into();
        accounts.get_mut(&2).unwrap().uri = uri.into();
        let mut world = world.start();
        world.answers.insert(1, Accept);
        world.answers.insert(2, Accept);
        let expected: &[_] = match is_same {
            true => &["0 register 1"],
            false => &["0 register 1", "0 register 2"],
        };
        assert_eq!(world.log(), expected, "{uri}");
        world.run(1);
        assert!(world.is_registered(1) && world.is_registered(2), "{uri}");
    }
}

#[test]
fn a_server_that_acknowledges_and_does_not_respond_gets_a_byte_a_second_of_all_accounts() {
    // RFC 7252, section 4.7. The device registers and bootstraps again and again, each time over a new
    // connection. Over DTLS that is another session with the same server.
    let hours = 5;
    for uri in [uri(1), uri(1).replace("coap:", "coaps:")] {
        let mut world = World::new();
        for id in 1..=3 {
            world = world.server(id, Acknowledge, |it| {
                it.retry_count = Some(1000);
                it.retry_timer = Some(1);
                it.sequence_delay = Some(1);
            });
        }
        for account in world.objects.0.accounts.values_mut() {
            account.uri = uri.clone();
        }
        world.answers.insert(0, Acknowledge);
        // So that a Register is large.
        world.objects.4.values = (0..80).map(|id| (id, 0)).collect();
        let mut world = world.start();
        world.run(hours * 60);
        let seconds = usize::try_from(hours * 3600).unwrap();
        assert!(world.bytes > seconds / 10, "{uri}: {}", world.bytes);
        assert!(world.bytes < seconds + 247 + 1000, "{uri}: {}", world.bytes);
    }
}

#[test]
fn a_device_that_starts_again_knows_of_a_server_that_does_not_respond() {
    // Over DTLS the last request does not count as outstanding in the new session (RFC 7252, section
    // 9.1.1), but the server is still the one that was asked and did not respond (section 4.7).
    for uri in [uri(1), uri(1).replace("coap:", "coaps:")] {
        let mut world = World::new()
            .without_bootstrap_server()
            .server(1, Acknowledge, any);
        world.objects.0.accounts.get_mut(&1).unwrap().uri = uri.clone();
        world.objects.4.values = (0..80).map(|id| (id, 0)).collect();
        let mut world = world.start();
        assert_eq!(world.log(), ["0 register 1"]);
        (world.endpoint.start(&mut world.objects, world.now)).unwrap();
        world.settle();
        world.run(5);
        assert_eq!(world.log(), [""; 0], "{uri}");
        world.run(60);
        assert!(!world.log().is_empty(), "{uri}");
    }
}

#[test]
fn a_response_to_one_account_of_a_server_is_one_for_all() {
    for uri in [uri(1), uri(1).replace("coap:", "coaps:")] {
        let mut world = World::new()
            .server(1, Acknowledge, any)
            .server(2, Acknowledge, any);
        for id in [1, 2] {
            let account = world.objects.0.accounts.get_mut(&id).unwrap();
            account.uri = uri.clone();
        }
        world.objects.4.values = (0..80).map(|id| (id, 0)).collect();
        let mut world = world.start();
        // Each has a second for each of some 1000 bytes to wait, but for 247 that go at once.
        assert_eq!(world.log(), ["0 register 1"], "{uri}");
        world.run(1);
        assert_eq!(world.log(), [""; 0]);
        let peer = world.peer(1);
        let mut answer = Packet::new();
        answer.header.set_type(MessageType::NonConfirmable);
        answer.header.code = MessageClass::Response(ResponseType::Changed);
        answer.set_token(vec![1]);
        world.receive(peer, &answer);
        world.settle();
        assert_eq!(world.log(), ["60 register 2"], "{uri}");
    }
}

#[test]
fn a_refusal_that_ends_a_bootstrap_says_that_the_server_responds() {
    // RFC 7252, section 4.7. Nothing else remembers it, as the bootstrap is gone at once.
    for responds in [false, true] {
        let mut world = World::new();
        // So that a Bootstrap-Request is large.
        let parameters = Register::new("d".repeat(250), 300);
        let mut config = Config::default();
        // One that fails is over.
        config.bootstrap.retry.count = 1;
        world.endpoint = Endpoint::new(parameters, config, count as _).unwrap();
        world.answers.insert(0, Acknowledge);
        let mut world = world.start();
        assert_eq!(world.log(), ["0 bootstrap"]);
        if responds {
            let peer = *world.connected.keys().next().unwrap();
            let mut refusal = Packet::new();
            refusal.header.set_type(MessageType::NonConfirmable);
            refusal.header.code = MessageClass::Response(ResponseType::BadRequest);
            refusal.set_token(world.last.as_ref().unwrap().get_token().to_vec());
            world.receive(peer, &refusal);
        }
        (world.endpoint)
            .bootstrap(&mut world.objects, world.now)
            .unwrap();
        world.settle();
        // Only a server that does not respond makes the next request wait.
        let expected: &[&str] = if responds { &["0 bootstrap"] } else { &[] };
        assert_eq!(world.log(), expected);
    }
}

#[test]
fn a_bootstrap_server_that_is_a_server_has_one_request_outstanding() {
    let mut world = World::new().server(1, Accept, any);
    let uri = world.objects.0.accounts[&1].uri.clone();
    let mut accounts = world.objects.0.accounts.values_mut();
    accounts.find(|it| it.is_bootstrap).unwrap().uri = uri;
    let mut world = world.start();
    world.log();
    world.answers.insert(1, Nothing);
    (world.endpoint).update(&mut world.objects, world.now);
    world.settle();
    (world.endpoint)
        .bootstrap(&mut world.objects, world.now)
        .unwrap();
    world.settle();
    assert_eq!(world.whole_log(), ["0 update 1"]);
    // It is sent again after 2 seconds, and answered.
    world.answers.insert(1, Accept);
    world.run(1);
    assert_eq!(world.log()[0], "2 bootstrap");
}

#[test]
fn accounts_of_the_same_server_share_the_limit_to_notifications() {
    // RFC 7641, section 4.5.1.
    for is_same in [true, false] {
        let mut config = Config::default();
        config.client.confirm_every = Duration::from_secs(3600);
        let mut world = World::with(config)
            .server(1, Accept, any)
            .server(2, Accept, any)
            .server(3, Accept, any);
        world.objects.4.values.insert(0, 0);
        if is_same {
            let accounts = &mut world.objects.0.accounts;
            accounts.get_mut(&3).unwrap().uri = accounts[&1].uri.clone();
        }
        let mut world = world.start();
        world.run(1);
        for server in [1, 3] {
            world.observe(server, "/10/0/0");
        }
        world.notifications([]);
        let value = Node::new(Path::Resource(10, 0, 0), 7.into());
        world.ask(world.peer(2), RequestType::Put, "/10/0/0", &[value]);
        world.settle();
        let told: usize = world.notifications([1, 3]).iter().sum();
        assert_eq!(told, if is_same { 1 } else { 2 });
        world.run_until(world.now + Duration::from_millis(2999));
        assert_eq!(world.notifications([1, 3]), [0, 0]);
        world.run_until(world.now + Duration::from_millis(1));
        let told: usize = world.notifications([1, 3]).iter().sum();
        assert_eq!(told, usize::from(is_same));
    }
}

#[test]
fn accounts_of_the_same_server_take_turns_to_notify_it_of_the_values_there_are() {
    let mut world = sharing();
    for server in [1, 3] {
        world.observe(server, "/9/0/3");
    }
    let change = |world: &mut World| {
        world.ask(world.peer(2), RequestType::Post, "/9/0/6", &[]);
    };
    world.now += Duration::from_millis(1);
    let mut told = Vec::new();
    change(&mut world);
    for changes in 1..=6 {
        let mut sent = Vec::new();
        while let Some(transmit) = world.endpoint.poll_transmit(world.now) {
            if let Transmit::Datagram(peer, datagram) = transmit
                && peer != world.peer(2)
            {
                sent.push((peer, Packet::from_bytes(&datagram).unwrap()));
            }
        }
        let [(peer, notification)] = &sent[..] else {
            panic!("{sent:?}");
        };
        // Those that changed before it was sent are in it.
        assert_eq!(notification.payload, changes.to_string().as_bytes());
        told.push(world.connected[peer].unwrap());
        world.now += Duration::from_millis(1);
        change(&mut world);
        world.serve(*peer, notification);
    }
    assert!(told.windows(2).all(|two| two[0] != two[1]), "{told:?}");
}

#[test]
fn values_are_stored_while_another_account_of_the_server_has_a_request_in_the_way() {
    let mut world = sharing();
    let mut observe = world.request(RequestType::Get, "/9/0/3");
    observe.add_option(CoapOption::Observe, Vec::new());
    observe.add_option_as(CoapOption::Accept, OptionValueU16(110));
    world.receive(world.peer(3), &observe);
    world.settle();
    world.answered.clear();
    world.answers.insert(1, Nothing);
    world.endpoint.servers[0].client.update(world.now);
    world.settle();
    for _ in 0..4 {
        world.run_until(world.now + Duration::from_secs(5));
        world.ask(world.peer(2), RequestType::Post, "/9/0/6", &[]);
        world.settle();
    }
    assert_eq!(world.notifications([3]), [0]);
    world.answers.insert(1, Accept);
    world.run(1);
    let mut told = String::new();
    for (server, packet) in &world.answered {
        if *server == 3 {
            told += core::str::from_utf8(&packet.payload).unwrap();
        }
    }
    let values = (1..=4).filter(|value| told.contains(&format!("\"v\":{value}")));
    assert_eq!(values.count(), 4, "{told}");
}

#[test]
fn an_account_whose_values_change_all_the_time_leaves_the_first_answer_of_another_its_turn() {
    let mut world = sharing();
    world.observe(1, "/9/0/3");
    let change = |world: &mut World| {
        world.ask(world.peer(2), RequestType::Post, "/9/0/6", &[]);
    };
    change(&mut world);
    let mut told = Vec::new();
    // The other also asks for more all the time.
    let mut paths = ["/9/0/3", "/3/0", "/3/0/16", "/3/0/11", "/3"].iter();
    for _ in 0..10 {
        let mut sent = Vec::new();
        while let Some(transmit) = world.endpoint.poll_transmit(world.now) {
            if let Transmit::Datagram(peer, datagram) = transmit
                && peer != world.peer(2)
            {
                told.push(world.connected[&peer].unwrap());
                sent.push((peer, Packet::from_bytes(&datagram).unwrap()));
            }
        }
        // While a notification of the first is not acknowledged.
        if let Some(path) = paths.next() {
            let mut observe = world.request(RequestType::Get, path);
            observe.header.set_type(MessageType::NonConfirmable);
            observe.add_option(CoapOption::Observe, Vec::new());
            world.receive(world.peer(3), &observe);
        }
        world.now += Duration::from_millis(100);
        change(&mut world);
        for (peer, packet) in sent {
            world.serve(peer, &packet);
        }
        world.endpoint.handle_timeout(&mut world.objects, world.now);
    }
    // The first may have one more, for what was due before the other asked.
    assert!(told.iter().take(3).any(|id| *id == 3), "{told:?}");
}

#[test]
fn an_observation_that_ends_in_its_turn_is_told_of_at_once() {
    let mut world = sharing();
    world.objects.4.values.insert(0, 0);
    let changed = Path::Object(10);
    world
        .endpoint
        .objects_changed(&mut world.objects, world.now);
    world.settle();
    world.observe(3, "/10/0/0");
    while world.endpoint.poll_event().is_some() {}
    world.objects.4.values.clear();
    (world.endpoint).values_changed(changed, &mut world.objects, world.now);
    let event = world.endpoint.poll_event();
    let is_ended = |event: &Event| {
        let ended = crate::Event::ObservationEnded(Path::Resource(10, 0, 0));
        matches!(event, Event::Server { short_server_id: 3, event, .. } if *event == ended)
    };
    assert!(event.as_ref().is_some_and(is_ended), "{event:?}");
}

/// Has a server observe with requests that are not confirmable, and does not look at what comes.
fn observe_unconfirmed(world: &mut World, server: u16, paths: &[&str]) {
    for path in paths {
        let mut observe = world.request(RequestType::Get, path);
        observe.header.set_type(MessageType::NonConfirmable);
        observe.add_option(CoapOption::Observe, Vec::new());
        world.receive(world.peer(server), &observe);
    }
}

#[test]
fn an_account_with_many_answers_that_wait_leaves_another_its_turn() {
    let mut world = sharing_rarely_confirmed();
    world.observe(3, "/9/0/3");
    world.run(1);
    world.answered.clear();
    let paths = [
        "/3/0", "/3/0/0", "/3/0/11", "/3/0/16", "/3", "/1/1", "/1/1/0", "/1/1/1", "/1/1/6",
    ];
    observe_unconfirmed(&mut world, 1, &paths);
    world.ask(world.peer(2), RequestType::Post, "/9/0/6", &[]);
    world.settle();
    world.run_until(world.now + Duration::from_secs(4));
    assert_eq!(world.notifications([3]), [1]);
}

#[test]
fn an_account_that_goes_leaves_nothing_in_the_way_of_another() {
    for goes in ["disabled", "deregistered"] {
        for answers in [Accept, Nothing] {
            let mut world = sharing_rarely_confirmed();
            world.observe(3, "/9/0/3");
            world.run(1);
            observe_unconfirmed(&mut world, 1, &["/3/0/0", "/3/0/16", "/3/0"]);
            world.settle();
            world.answered.clear();
            world.answers.insert(1, answers);
            match goes {
                "disabled" => {
                    let disable = world.request(RequestType::Post, "/1/1/4");
                    world.receive(world.peer(1), &disable);
                }
                _ => {
                    let server = &mut world.endpoint.servers[0];
                    assert_eq!(server.account.short_server_id, 1);
                    server.client.deregister(world.now);
                    (world.endpoint).objects_changed(&mut world.objects, world.now);
                }
            }
            world.settle();
            for wait in [20, 1000] {
                world.ask(world.peer(2), RequestType::Post, "/9/0/6", &[]);
                world.settle();
                world.run_until(world.now + Duration::from_secs(wait));
            }
            assert_eq!(world.notifications([1, 3]), [0, 2], "{goes}");
        }
    }
}

fn sharing_rarely_confirmed() -> World {
    let mut config = Config::default();
    config.client.confirm_every = Duration::from_secs(3600);
    sharing_with(config)
}

#[test]
fn an_account_that_asks_to_observe_all_the_time_leaves_turns_for_another_of_its_server() {
    let mut world = sharing_rarely_confirmed();
    world.observe(3, "/9/0/3");
    world.notifications([]);
    for changes in 1..=10 {
        world.ask(world.peer(2), RequestType::Post, "/9/0/6", &[]);
        for _ in 0..10 {
            let mut observe = world.request(RequestType::Get, "/3/0/11");
            observe.header.set_type(MessageType::NonConfirmable);
            observe.add_option(CoapOption::Observe, Vec::new());
            world.receive(world.peer(1), &observe);
            world.settle();
            world.run_until(world.now + Duration::from_secs(2));
        }
        assert_eq!(world.notifications([3]), [1], "{changes}");
    }
}

/// The accounts 1 and 3 have the same server.
fn sharing() -> World {
    sharing_with(Config::default())
}

fn sharing_with(config: Config) -> World {
    let mut world = World::with(config)
        .server(1, Accept, any)
        .server(2, Accept, any)
        .server(3, Accept, any);
    let accounts = &mut world.objects.0.accounts;
    accounts.get_mut(&3).unwrap().uri = accounts[&1].uri.clone();
    let mut world = world.start();
    assert!((1..=3).all(|id| world.is_registered(id)));
    world.log();
    world
}

#[test]
fn a_client_that_always_has_something_to_send_leaves_room_for_another_of_its_server() {
    // Nor do the answers to a server that asks all the time count, of whichever account it is.
    for reader in [None, Some(1), Some(2), Some(3)] {
        let mut world = sharing();
        for _ in 0..3 {
            (world.endpoint).update(&mut world.objects, world.now);
            if let Some(reader) = reader {
                world.ask(world.peer(reader), RequestType::Get, "/3/0/11", &[]);
            }
            for _ in 0..3 {
                let transmit = world.endpoint.poll_transmit(world.now);
                let Some(Transmit::Datagram(peer, datagram)) = transmit else {
                    break;
                };
                world.serve(peer, &Packet::from_bytes(&datagram).unwrap());
                // The first has another at once.
                world.endpoint.servers[0].client.update(world.now);
            }
        }
        let log = world.whole_log();
        assert!(log.contains(&"0 update 3".into()), "{reader:?}: {log:?}");
    }
}

#[test]
fn a_new_bootstrap_does_not_go_before_a_client_of_its_server_that_waits() {
    let mut config = Config::default();
    config.bootstrap.retry.count = 1;
    config.bootstrap.retry.sequence_count = 1;
    let mut world = World::with(config).server(1, Accept, any);
    let accounts = &mut world.objects.0.accounts;
    accounts.get_mut(&0).unwrap().uri = accounts[&1].uri.clone();
    world.answers.insert(0, Nothing);
    let mut world = world.start();
    world.log();
    let bootstrap = |world: &mut World| {
        (world.endpoint)
            .bootstrap(&mut world.objects, world.now)
            .unwrap();
        world.settle();
    };
    bootstrap(&mut world);
    (world.endpoint).update(&mut world.objects, world.now);
    world.settle();
    // The first has failed, and still counts.
    world.run(2);
    bootstrap(&mut world);
    world.run(3);
    let expected = ["0 bootstrap", "247 update 1", "247 bootstrap"];
    assert_eq!(world.whole_log(), expected);
}

#[test]
fn a_request_that_could_not_be_sent_keeps_its_place() {
    let mut world = sharing();
    (world.endpoint).update(&mut world.objects, world.now);
    let mut ids = BTreeSet::new();
    let end = world.now + Duration::from_secs(90);
    for round in 0.. {
        while let Some(transmit) = world.endpoint.poll_transmit(world.now) {
            let Transmit::Datagram(peer, datagram) = transmit else {
                continue;
            };
            if peer.short_server_id() == Some(2) {
                continue;
            }
            if round < 2 {
                (world.endpoint).not_sent(peer, &datagram);
            } else {
                // Nobody answers.
                ids.insert((peer, datagram[2..4].to_vec()));
            }
        }
        let next = world.endpoint.poll_timeout().unwrap();
        if next > end {
            break;
        }
        world.now = next;
        (world.endpoint).handle_timeout(&mut world.objects, next);
    }
    assert_eq!(ids.len(), 1, "{ids:?}");
}

/// The accounts 1 and 3 have the same server, which may have two requests outstanding. It has not
/// acknowledged an Update of the first, and has disabled it for 10 seconds.
fn disabled_with_a_lost_update() -> World {
    let mut config = Config::default();
    config.client.transfers.exchange.nstart = 2;
    config.bootstrap.transfers.exchange.nstart = 2;
    let mut world = World::with(config)
        .server(1, Accept, |server| server.disable_timeout = Some(10))
        .server(3, Accept, any);
    let accounts = &mut world.objects.0.accounts;
    accounts.get_mut(&3).unwrap().uri = accounts[&1].uri.clone();
    let mut world = world.start();
    let peer = world.peer(1);
    world.endpoint.servers[0].client.update(world.now);
    assert!(world.endpoint.poll_transmit(world.now).is_some());
    world.ask(peer, RequestType::Post, "/1/1/4", &[]);
    world.settle();
    assert_eq!(world.log().last().unwrap(), "0 deregister 1");
    assert!(!world.connected.contains_key(&peer));
    world
}

#[test]
fn a_request_from_before_a_server_was_disabled_counts_once() {
    let mut world = disabled_with_a_lost_update();
    world.run(1);
    assert_eq!(world.log(), ["10 register 1"]);

    let mut world = disabled_with_a_lost_update();
    world.answers.insert(3, Nothing);
    (world.endpoint).update(&mut world.objects, world.now);
    world.settle();
    world.run(1);
    assert_eq!(world.log(), [""; 0]);
}

#[test]
fn a_new_address_ends_the_wait_for_requests_of_connections_that_are_closed() {
    let mut world = disabled_with_a_lost_update();
    world.answers.insert(3, Nothing);
    (world.endpoint).update(&mut world.objects, world.now);
    world.settle();
    world.now += Duration::from_secs(11);
    (world.endpoint).handle_timeout(&mut world.objects, world.now);
    world.settle();
    assert_eq!(world.log(), [""; 0]);
    world.answers.insert(1, Nothing);
    let peer = world.peer(3);
    (world.endpoint).connected(peer, &mut world.objects, world.now);
    world.settle();
    assert_eq!(world.log(), ["11 register 1", "11 register 3"]);
}

#[test]
fn a_request_that_got_no_connection_does_not_hold_up_the_next() {
    for is_bootstrap in [false, true] {
        let mut world = World::new();
        if !is_bootstrap {
            world = world.server(1, Accept, any);
        }
        (world.endpoint)
            .start(&mut world.objects, world.now)
            .unwrap();
        // It is unreachable until the first request has failed.
        let mut has_failed = false;
        while !has_failed {
            while let Some(transmit) = world.endpoint.poll_transmit(world.now) {
                let Transmit::Datagram(peer, _) = transmit else {
                    continue;
                };
                (world.endpoint).disconnected(peer, &mut world.objects, world.now);
            }
            world.now = world.endpoint.poll_timeout().unwrap();
            (world.endpoint).handle_timeout(&mut world.objects, world.now);
            has_failed =
                std::iter::from_fn(|| world.endpoint.poll_event()).any(|event| match event {
                    Event::Server { event, .. } => {
                        matches!(event, crate::Event::RegisterFailed { .. })
                    }
                    Event::Bootstrap(event) => matches!(event, bootstrap::Event::Failed { .. }),
                    Event::AccountPurged { .. } => false,
                });
        }
        world.settle();
        world.run(3);
        let log = world.log();
        let (at, _) = log[0].split_once(' ').unwrap();
        assert!(at.parse::<u64>().unwrap() < 93 + 61, "{log:?}");
    }
}

#[test]
fn a_device_that_deregisters_and_then_cannot_bootstrap_registers_again() {
    let mut world = kept_for(100, Config::default());
    world.configure(&[(1, &[])]);
    let mut world = world.start();
    world.run(1);
    (world.endpoint).deregister(&mut world.objects, world.now);
    world.settle();
    world.answers.insert(0, BUSY);
    (world.endpoint)
        .bootstrap(&mut world.objects, world.now)
        .unwrap();
    world.settle();
    world.run(DAY);
    let log = world.log();
    let purged = log.iter().position(|it| it.ends_with(" purged")).unwrap();
    assert!(log[purged + 1].ends_with(" register 1"), "{log:?}");
    assert!(world.is_registered(1));
}

#[test]
fn the_smaller_limit_goes_for_the_clients_and_the_bootstrap() {
    for (clients, bootstrap) in [(3, 2), (2, 3)] {
        let mut config = Config::default();
        config.client.transfers.exchange.nstart = clients;
        config.bootstrap.transfers.exchange.nstart = bootstrap;
        let endpoint = World::with(config).endpoint;
        let limits = [
            endpoint.config.client.transfers.exchange.nstart,
            endpoint.config.bootstrap.transfers.exchange.nstart,
        ];
        assert_eq!(limits, [2, 2]);
    }
}

#[test]
fn another_bootstrap_waits_for_the_request_of_the_last() {
    let mut world = World::new();
    world.answers.insert(0, Nothing);
    let mut world = world.start();
    world.run(1);
    (world.endpoint.start(&mut world.objects, world.now)).unwrap();
    world.settle();
    world.run(4);
    assert_eq!(world.log(), ["0 bootstrap", "247 bootstrap"]);
}

#[test]
fn it_ends_all_registrations_and_can_start_again() {
    let mut world = World::new()
        .server(1, Accept, any)
        .server(2, Accept, ordered(1))
        .server(3, BUSY, ordered(2))
        .server(4, Accept, ordered(3))
        .start();
    world.log();
    (world.endpoint).deregister(&mut world.objects, world.now);
    assert!(world.endpoint.is_active());
    world.settle();
    assert_eq!(world.log(), ["0 deregister 1", "0 deregister 2"]);
    assert!(!world.endpoint.is_active());
    assert!(world.connected.is_empty());
    assert_eq!(world.endpoint.poll_timeout(), None);

    world.endpoint.start(&mut world.objects, world.now).unwrap();
    world.settle();
    let expected = ["0 register 1", "0 register 2", "0 register 3"];
    assert_eq!(world.log(), expected);
}

#[test]
fn the_device_sleeps_when_all_servers_let_it() {
    let mut world = World::new()
        .server(1, Accept, any)
        .server(2, Accept, |server| server.registration_delay = Some(40))
        .start();
    // The first is not in Queue Mode.
    assert_eq!(world.endpoint.may_sleep(), None);

    world.endpoint.parameters.queue_mode = true;
    let mut world = world.start();
    // It has to wake before the first server lets it sleep.
    assert_eq!(world.endpoint.may_sleep(), None);
    world.run(1);
    let sleep = world.endpoint.may_sleep().unwrap();
    assert_eq!(sleep.from, Duration::from_secs(40 + 93));
    assert_eq!(sleep.until, world.endpoint.poll_timeout());

    world.answers.insert(0, Nothing);
    (world.endpoint)
        .bootstrap(&mut world.objects, world.now)
        .unwrap();
    world.settle();
    assert_eq!(world.endpoint.may_sleep(), None);
}

#[test]
fn the_device_wakes_for_a_large_write_of_the_bootstrap_server_that_has_stopped() {
    let mut config = Config::default();
    config.bootstrap.retry.timer = Duration::from_secs(MINUTE);
    config.bootstrap.transfers.idle_timeout = Duration::from_secs(50);
    let mut world = World::with(config);
    world.answers.insert(0, Nothing);
    let mut world = world.start();
    let peer = *world.connected.keys().next().unwrap();
    let mut request = Packet::new();
    request.header.message_id = 1;
    request.header.set_type(MessageType::Confirmable);
    request.header.code = MessageClass::Request(RequestType::Put);
    request.add_option(CoapOption::UriPath, "0".into());
    let format = OptionValueU16(DataFormat::SenmlCbor.content_format());
    request.add_option_as(CoapOption::ContentFormat, format);
    // The first 16 bytes, and more to come.
    request.add_option(CoapOption::Block1, vec![1 << 3]);
    request.payload = vec![0; 16];
    world.receive(peer, &request);
    assert_eq!(world.answer(peer), ResponseType::Continue);
    // It refuses the request once that is sent again.
    world.answers.insert(0, BUSY);
    while world.endpoint.may_sleep().is_none() {
        world.now = world.endpoint.poll_timeout().unwrap();
        (world.endpoint).handle_timeout(&mut world.objects, world.now);
        world.settle();
    }
    let until = Some(Duration::from_secs(50));
    assert_eq!(world.endpoint.may_sleep().unwrap().until, until);
    assert_eq!(world.endpoint.poll_timeout(), until);
}

#[test]
fn a_registration_that_cannot_be_sent_is_an_error_from_the_start() {
    let parameters = Register::new("x".repeat(2000), 300);
    assert!(Endpoint::new(parameters, Config::default(), count).is_err());
}

#[test]
fn every_server_is_told_of_what_an_operation_changes_beside_it() {
    let mut world = World::new()
        .server(1, Accept, any)
        .server(2, Accept, any)
        .start();
    world.observe(1, "/9/0/3");
    world.observe(2, "/9/0/3");
    world.notifications([]);
    let one = |path: &str| vec![Node::new(path.parse().unwrap(), 1.into())];
    for (method, path, nodes) in [
        (RequestType::Put, "/9/0/4", one("/9/0/4")),
        (RequestType::Put, "/9/0/5/0", one("/9/0/5/0")),
        (RequestType::Post, "/9/0", one("/9/0/4")),
        (RequestType::Post, "/9/0/6", Vec::new()),
        (RequestType::Put, "/9/0/7", one("/9/0/7")),
        (RequestType::Put, "/9/0/8", one("/9/0/8")),
    ] {
        let before = world.objects.3.changes;
        world.ask(world.peer(1), method, path, &nodes);
        world.settle();
        assert_eq!(world.objects.3.changes, before + 1, "{path}");
        assert_eq!(world.notifications([1, 2]), [1, 1], "{path}");
    }
    // And of what has changed by the time that it is answered, whatever that says.
    for answer in [Ok(()), Err(Error::Internal)] {
        if world.objects.3.action.is_none() {
            let nodes = one("/9/0/8");
            world.ask(world.peer(1), RequestType::Put, "/9/0/8", &nodes);
            world.settle();
            world.notifications([]);
        }
        let ticket = world.objects.3.action.take().unwrap();
        world.objects.3.changes += 1;
        (world.endpoint).answer(ticket, answer, &mut world.objects, world.now);
        world.settle();
        assert_eq!(world.notifications([1, 2]), [1, 1]);
    }
}

/// Two servers, the second of which observes something of an object with this many instances.
fn with_many(instances: u16, observed: &str) -> World {
    let mut world = World::new().server(1, Accept, any).server(2, Accept, any);
    world.objects.4.values = (0..instances).map(|instance| (instance, 0)).collect();
    let mut world = world.start();
    world.observe(2, observed);
    world.notifications([]);
    world.objects.4.reads = 0;
    world
}

/// What writes all of these instances in one request.
fn write_many(world: &World, instances: u16) -> Packet {
    let node = |instance| Node::new(Path::Resource(10, instance, 0), 1.into());
    let nodes: Vec<_> = (0..instances).map(node).collect();
    world.request_with(RequestType::IPatch, "/", &nodes)
}

#[test]
fn every_server_is_told_of_each_instance_that_one_request_writes() {
    // Around the limit of the paths that are kept apart, and past it.
    for instances in [2, 15, 16, 17, 40] {
        for observed in [0, instances - 1] {
            let mut world = with_many(instances, &format!("/10/{observed}/0"));
            let write = write_many(&world, instances);
            world.receive(world.peer(1), &write);
            world.settle();
            assert!(world.objects.4.values.values().all(|value| *value == 1));
            assert_eq!(world.notifications([2]), [1], "{observed} of {instances}");
        }
    }
}

#[test]
fn a_server_that_observes_an_object_has_it_read_once_for_each_request() {
    for instances in [2, 16, 17, 40] {
        let mut world = with_many(instances, "/10");
        let write = write_many(&world, instances);
        world.receive(world.peer(1), &write);
        world.settle();
        assert_eq!(world.notifications([2]), [1], "{instances}");
        assert_eq!(world.objects.4.reads, usize::from(instances));
    }
}

#[test]
fn every_server_is_told_of_an_instance_that_refuses_only_once_it_has_changed() {
    let mut world = with_many(3, "/10/1/0");
    world.objects.4.refuses = Some(1);
    let write = write_many(&world, 3);
    world.receive(world.peer(1), &write);
    world.settle();
    let values: Vec<_> = world.objects.4.values.values().copied().collect();
    assert_eq!(values, [1, 1, 0]);
    assert_eq!(world.notifications([2]), [1]);
}

#[test]
fn the_paths_that_a_client_keeps_for_the_others_have_a_limit() {
    for (instances, kept) in [(16, 16), (17, 1), (40, 1)] {
        let mut world = with_many(instances, "/10");
        let write = write_many(&world, instances).to_bytes().unwrap();
        // Past the endpoint, which takes them at once.
        let client = &mut world.endpoint.servers[0].client;
        client.receive(&write, &mut world.objects, world.now);
        let paths = client.take_touched(&mut world.objects);
        assert_eq!(paths.len(), kept, "{instances}");
        assert_eq!(paths.contains(&Path::Root), instances > 16);
    }
}

/// Values that come in pieces, whose server goes away before the last one.
#[cfg(feature = "firmware-update")]
mod pieces {
    use super::*;

    const VALUE: &str = "/9/0/2";

    /// One where server 1 has begun to write, and server 2 observes whether anybody does.
    fn writing() -> World {
        let mut world = World::new()
            .server(1, Accept, any)
            .server(2, Accept, any)
            .start();
        world.observe(2, "/9/0/1");
        assert_eq!(world.write(1, 0), ResponseType::Continue);
        assert_eq!(world.write(2, 0), ResponseType::MethodNotAllowed);
        assert_eq!(world.notifications([2]), [1]);
        world
    }

    impl World {
        /// Has a server write a block of 16 bytes, with more to come.
        fn write(&mut self, server: u16, block: u8) -> ResponseType {
            self.write_block(server, block, true)
        }

        fn write_block(&mut self, server: u16, block: u8, more: bool) -> ResponseType {
            let mut request = self.request(RequestType::Put, VALUE);
            let format = OptionValueU16(DataFormat::Opaque.content_format());
            request.add_option_as(CoapOption::ContentFormat, format);
            request.add_option(CoapOption::Block1, vec![block << 4 | u8::from(more) << 3]);
            request.payload = vec![block; 16];
            self.receive(self.peer(server), &request);
            self.settle();
            let token = request.get_token();
            let mut answered = self.answered.iter();
            let answer = answered.find(|(id, packet)| *id == server && packet.get_token() == token);
            match answer.expect("an answer").1.header.code {
                MessageClass::Response(code) => code,
                other => panic!("{other:?}"),
            }
        }

        fn bootstrap(&mut self) {
            (self.endpoint)
                .bootstrap(&mut self.objects, self.now)
                .unwrap();
        }
    }

    #[test]
    fn a_value_ends_with_its_server_and_the_next_server_begins_at_once() {
        type Way = (&'static str, fn(&mut World));
        let ways: [Way; 6] = [
            ("the connection ends", |world| {
                let peer = world.peer(1);
                world.connected.remove(&peer);
                (world.endpoint).disconnected(peer, &mut world.objects, world.now);
            }),
            ("the registration is lost", |world| {
                world.answers.insert(1, Refuse(ResponseType::NotFound));
                world.endpoint.update(&mut world.objects, world.now);
                let sent = world.endpoint.poll_transmit(world.now);
                let Some(Transmit::Datagram(peer, update)) = sent else {
                    panic!("{sent:?}");
                };
                world.serve(peer, &Packet::from_bytes(&update).unwrap());
            }),
            ("a bootstrap takes the account away", |world| {
                world.delete("/0/1");
                world.delete("/1/1");
                world.bootstrap();
            }),
            ("a bootstrap takes it away, and nobody answers", |world| {
                world.answers.insert(1, Nothing);
                world.delete("/0/1");
                world.delete("/1/1");
                world.bootstrap();
            }),
            ("a bootstrap replaces the account", |world| {
                world.configure(&[(1, &[])]);
                world.bootstrap();
            }),
            ("the endpoint starts again", |world| {
                (world.endpoint)
                    .start(&mut world.objects, world.now)
                    .unwrap();
            }),
        ];
        for (index, (way, goes_away)) in ways.into_iter().enumerate() {
            let mut world = writing();
            goes_away(&mut world);
            world.settle();
            assert_eq!(world.objects.3.ended, [1], "{way}");
            // The last way ends the observation too.
            let expected = usize::from(index < 5);
            assert_eq!(world.notifications([2]), [expected], "{way}");
            assert_eq!(world.write(2, 0), ResponseType::Continue, "{way}");
            assert_eq!(world.write(2, 1), ResponseType::Continue, "{way}");
        }
    }

    #[test]
    fn the_other_servers_are_told_of_what_the_last_piece_changes() {
        let mut world = writing();
        assert_eq!(world.write_block(1, 1, false), ResponseType::Changed);
        assert_eq!(world.objects.3.writer, None);
        assert_eq!(world.notifications([2]), [1]);
    }

    #[test]
    fn a_value_ends_when_the_endpoint_deregisters() {
        let mut world = writing();
        world.endpoint.deregister(&mut world.objects, world.now);
        // Before any server has answered.
        assert_eq!(world.objects.3.ended, [1]);
        world.settle();
        let mut world = world.start();
        assert_eq!(world.write(2, 0), ResponseType::Continue);
    }

    #[test]
    fn a_value_ends_when_the_endpoint_does() {
        let World {
            endpoint,
            mut objects,
            ..
        } = writing();
        endpoint.close(&mut objects);
        assert_eq!(objects.3.ended, [1]);
    }
}

#[test]
fn the_bootstrap_server_can_start_only_when_the_application_lets_it() {
    let mut world = World::new().server(1, Accept, any).start();
    world.run(24 * 60);
    assert_eq!(world.bootstrap_peer(), None);

    let mut world = World::listening().server(1, Accept, any).start();
    assert_eq!(world.log(), ["0 register 1", "0 connect"]);
    let peer = world.bootstrap_peer().unwrap();
    assert!(world.endpoint.is_listening(peer));
    world.configure(&[(1, &[]), (2, &[])]);
    // The connection stays, and it can do so again.
    for _ in 0..2 {
        world.configure_now();
        assert!(!world.endpoint.is_listening(world.peer(1)));
        world.run(1);
        assert!(world.is_registered(1) && world.is_registered(2));
        let said = world.bootstrap_events();
        assert!(
            matches!(
                said[..],
                [bootstrap::Event::Started, bootstrap::Event::Finished { .. }]
            ),
            "{said:?}"
        );
        assert_eq!(world.bootstrap_peer(), Some(peer));
    }
    assert!(!world.log().iter().any(|what| what.contains("connect")));
}

/// One that lets the bootstrap server start, over DTLS.
fn listening_over_dtls() -> World {
    let mut world = World::listening().server(1, Accept, any);
    let account = world.objects.0.accounts.get_mut(&0).unwrap();
    account.uri = "COAPS://server-0.example.com".to_string();
    world
}

#[test]
fn over_dtls_each_bootstrap_has_a_connection_of_its_own() {
    let mut world = listening_over_dtls().start();
    assert_eq!(world.log(), ["0 register 1", "0 connect"]);
    world.configure(&[(1, &[])]);
    for _ in 0..3 {
        let peer = world.bootstrap_peer().unwrap();
        let done_at = world.now.as_secs();
        world.configure_now();
        // Its last answer may have to be sent again.
        assert_eq!(world.bootstrap_peer(), Some(peer));
        world.run(0);
        assert_eq!(world.log(), [format!("{done_at} register 1")]);
        world.run(1);
        assert_eq!(world.log(), [format!("{} connect", done_at + 6)]);
        assert!(world.endpoint.is_listening(world.bootstrap_peer().unwrap()));
        world.run(24 * 60);
        assert!(world.log().is_empty());
    }

    // One that the device asks for does not go over the one that waits.
    let waits = world.bootstrap_peer().unwrap();
    (world.endpoint)
        .bootstrap(&mut world.objects, world.now)
        .unwrap();
    world.settle();
    assert!(!world.connected.contains_key(&waits));
    assert!(
        world
            .log()
            .contains(&format!("{} bootstrap", world.now.as_secs()))
    );
}

#[test]
fn over_dtls_a_bootstrap_that_fails_leaves_its_connection_to_no_other() {
    // One that the server has started, and does not finish.
    let mut world = listening_over_dtls().start();
    world.log();
    let peer = world.bootstrap_peer().unwrap();
    world.ask(peer, RequestType::Delete, "/1", &[]);
    world.settle();
    world.run(30);
    let log = world.log();
    assert!(
        matches!(&log[..], [what] if what.ends_with("connect")),
        "{log:?}"
    );
    world.configure(&[(2, &[])]);
    world.configure_now();
    assert!(world.is_registered(2));

    // The same while the device waits to ask by itself, which then has a new one.
    let mut world = World::listening();
    let account = world.objects.0.accounts.get_mut(&0).unwrap();
    account.uri = "coaps://server-0.example.com".to_string();
    account.hold_off = Some(3600);
    let mut world = world.start();
    world.log();
    let peer = world.bootstrap_peer().unwrap();
    world.ask(peer, RequestType::Delete, "/1", &[]);
    world.settle();
    world.configure(&[(1, &[])]);
    world.run(61);
    let log = world.log();
    assert!(
        matches!(&log[..], [connect, asks, _, ..]
            if connect.ends_with("connect") && asks == "3600 bootstrap"),
        "{log:?}"
    );
    assert!(world.is_registered(1));
}

#[test]
fn over_dtls_a_start_that_is_refused_leaves_its_connection_to_no_other() {
    let mut world = listening_over_dtls();
    world.endpoint.parameters.queue_mode = true;
    let mut world = world.start();
    world.log();
    world.run(10);
    assert!(world.endpoint.may_sleep().is_some());
    let peer = world.bootstrap_peer().unwrap();
    // There is no such object.
    let nothing = Node::new(Path::Resource(4242, 0, 0), 1.into());
    world.ask(peer, RequestType::Put, "/4242/0", &[nothing]);
    assert_eq!(world.answer(peer), ResponseType::BadRequest);
    assert!(world.bootstrap_events().is_empty());
    // The answer may have to be sent again.
    assert_eq!(world.endpoint.may_sleep(), None);
    world.run(1);
    assert!(world.endpoint.may_sleep().is_some());
    assert_eq!(world.log(), ["606 connect"]);
    // Only once.
    world.run(24 * 60);
    assert!(world.log().is_empty());

    // A server that corrects itself in time goes on, and the connection is not closed under it.
    world.receive(peer, &Packet::new());
    world.ask(peer, RequestType::Delete, "/1", &[]);
    world.settle();
    world.now += Duration::from_secs(5);
    (world.endpoint).handle_timeout(&mut world.objects, world.now);
    world.settle();
    assert_eq!(world.bootstrap_peer(), Some(peer));
    world.configure(&[(1, &[])]);
    let now = world.now.as_secs();
    world.configure_now();
    assert_eq!(world.log(), [format!("{now} register 1")]);
}

/// How often the device connects to a bootstrap server in the first hour and in the first day, when that
/// `acts` each second.
fn connections(world: &mut World, mut acts: impl FnMut(&mut World)) -> [usize; 2] {
    world.log();
    let start = world.now.as_secs();
    for second in 1..=24 * 3600 {
        acts(world);
        let now = Duration::from_secs(start + second);
        while let Some(at) = world.endpoint.poll_timeout().filter(|at| *at <= now) {
            world.now = at;
            (world.endpoint).handle_timeout(&mut world.objects, at);
            world.settle();
        }
        world.now = now;
    }
    let connects = mem::take(&mut world.log).into_iter();
    let connects = connects.filter(|(_, what)| what == "connect");
    let at: Vec<_> = connects.map(|(at, _)| at - start).collect();
    [at.iter().filter(|at| **at <= 3600).count(), at.len()]
}

/// A bootstrap has the next connection come soon again.
fn is_soon_again(world: &mut World) {
    while world.bootstrap_peer().is_none() {
        world.run(1);
        assert!(world.now < Duration::from_secs(48 * 3600));
    }
    world.configure(&[(1, &[])]);
    world.configure_now();
    world.log();
    let done_at = world.now.as_secs();
    world.run(1);
    assert_eq!(world.log(), [format!("{} connect", done_at + 6)]);
}

#[test]
fn over_dtls_a_server_whose_starts_are_all_refused_does_not_cause_many_handshakes() {
    for ends_session in [true, false] {
        let mut world = listening_over_dtls().start();
        let mut refused_in = 0;
        let [hour, day] = connections(&mut world, |world| {
            let connects = world.log.iter().filter(|(_, what)| what == "connect");
            let number = connects.count() + 1;
            let Some(peer) = world.bootstrap_peer().filter(|_| refused_in < number) else {
                return;
            };
            refused_in = number;
            // There is no such object.
            let nothing = Node::new(Path::Resource(4242, 0, 0), 1.into());
            world.ask(peer, RequestType::Put, "/4242/0", &[nothing]);
            world.settle();
            if ends_session {
                world.connected.remove(&peer);
                (world.endpoint).disconnected(peer, &mut world.objects, world.now);
                world.settle();
            }
        });
        assert!((5..=13).contains(&hour), "{hour}");
        assert!((20..=40).contains(&day), "{day}");
        is_soon_again(&mut world);
    }
}

#[test]
fn over_dtls_a_server_that_only_pings_does_not_cause_many_handshakes() {
    let mut world = listening_over_dtls().start();
    let [hour, day] = connections(&mut world, |world| {
        if !world.now.as_secs().is_multiple_of(60) {
            return;
        }
        if let Some(peer) = world.bootstrap_peer() {
            let mut ping = Packet::new();
            ping.header.set_type(MessageType::Confirmable);
            ping.header.code = MessageClass::Empty;
            ping.header.message_id = world.request(RequestType::Get, "").header.message_id;
            world.receive(peer, &ping);
            world.settle();
        }
    });
    assert!((5..=13).contains(&hour), "{hour}");
    assert!((20..=40).contains(&day), "{day}");
    is_soon_again(&mut world);
}

#[test]
fn over_dtls_there_is_a_connection_only_while_the_bootstrap_server_may_start() {
    let mut world = listening_over_dtls().start();
    world.log();
    let mut waits = Vec::new();
    for _ in 0..4 {
        world.bootstrap_events();
        begin(&mut world);
        // It does not finish, and is over after 247 seconds.
        world.run(4);
        let mut until = |is_there| {
            let minutes = (0..60).find(|_| {
                let is_so = world.bootstrap_peer().is_some() == is_there;
                if !is_so {
                    world.run(1);
                }
                is_so
            });
            minutes.expect("the connection should have been closed, or made again")
        };
        until(false);
        waits.push(until(true));
    }
    // As long as the bootstrap has lasted, less the minute that this is seen late. The start that
    // comes at once is not refused.
    assert_eq!(waits, [4, 4, 4, 8]);
    world.bootstrap_events();
    begin(&mut world);
}

#[test]
fn over_dtls_a_new_connection_soon_after_a_bootstrap_stays() {
    let mut world = listening_over_dtls().start();
    world.configure(&[(1, &[])]);
    world.configure_now();
    world.log();
    let peer = world.bootstrap_peer().unwrap();
    // The bootstrap server makes it, or it is made again because the one before has ended.
    world.connects(peer, None);
    (world.endpoint).connected(peer, &mut world.objects, world.now);
    world.settle();
    world.run(24 * 60);
    assert!(world.log().is_empty());

    world.configure_now();
    world.log();
    let ended_at = world.now.as_secs();
    world.connected.remove(&peer);
    (world.endpoint).disconnected(peer, &mut world.objects, world.now);
    world.settle();
    world.run(24 * 60);
    assert_eq!(world.log(), [format!("{} connect", ended_at + 1)]);
}

#[test]
fn a_bootstrap_that_the_device_begins_has_a_connection_of_its_own() {
    // The device has one to its bootstrap server already, so that this can start a bootstrap.
    let mut world = World::listening().server(1, Accept, any).start();
    assert_eq!(world.log(), ["0 register 1", "0 connect"]);
    let before = world.bootstrap_peer().unwrap();
    world.is_by_hand = true;
    (world.endpoint)
        .bootstrap(&mut world.objects, world.now)
        .unwrap();
    world.settle();
    assert_eq!(world.log(), ["0 bootstrap"]);
    assert_ne!(world.asked_by.unwrap(), before);
    assert!(!world.connected.contains_key(&before));
}

#[test]
fn the_bootstrap_server_cannot_start_before_the_device_has_tried_its_accounts() {
    // It has no connection to it until a server has accepted it,
    let mut world = World::listening().server(1, Accept, |server| {
        server.registration_delay = Some(30);
    });
    world = world.start();
    world.run(0);
    assert_eq!(world.bootstrap_peer(), None);
    world.run(1);
    assert_eq!(world.log(), ["30 register 1", "30 connect"]);

    // or all have failed.
    let once = |server: &mut ServerInstance| {
        server.retry_count = Some(1);
        server.sequence_count = Some(1);
        server.bootstrap_on_failure = Some(false);
    };
    let mut world = World::listening()
        .server(1, BUSY, once)
        .server(2, Nothing, once)
        .start();
    assert_eq!(world.bootstrap_peer(), None);
    world.answers.insert(0, Nothing);
    // Two messages that nobody answers, each for 93 seconds at most.
    world.run(4);
    assert!(world.bootstrap_peer().is_some());
}

#[test]
fn the_bootstrap_server_can_be_first_during_the_hold_off_time() {
    let mut world = World::listening();
    world.objects.0.accounts.get_mut(&0).unwrap().hold_off = Some(600);
    let mut world = world.start();
    assert_eq!(world.log(), ["0 connect"]);
    world.configure(&[(1, &[])]);
    world.configure_now();
    world.run(60);
    assert_eq!(world.log(), ["0 register 1"]);
    assert!(world.is_registered(1));
}

#[test]
fn the_bootstrap_server_is_only_awaited_while_it_may_start() {
    let mut world = World::new().server(1, Accept, any).start();
    world.settle();
    assert_eq!(world.endpoint.listening(), None);

    let mut world = World::listening().server(1, Accept, any).start();
    world.log();
    let peer = world.bootstrap_peer().unwrap();
    assert_eq!(world.endpoint.listening(), Some(peer));
    world.ask(peer, RequestType::Delete, "/1", &[]);
    world.settle();
    // Another connection would end what is under way.
    assert_eq!(world.endpoint.listening(), None);
}

#[test]
fn a_bootstrap_server_that_has_replaced_itself_cannot_start_again() {
    for is_replaced in [false, true] {
        let mut world = World::listening().server(1, Accept, any).start();
        world.configure(&[(1, &[])]);
        if is_replaced {
            let of = |resource, value| Node::new(Path::Resource(0, 0, resource), value);
            let account = vec![
                of(0, "coap://192.0.2.9".into()),
                of(1, true.into()),
                of(2, 3.into()),
                of(3, Value::Opaque(Vec::new())),
                of(4, Value::Opaque(Vec::new())),
                of(5, Value::Opaque(Vec::new())),
            ];
            let write = (RequestType::Put, "/0/0".into(), account);
            world.configuration.push(write);
        }
        let peer = world.bootstrap_peer().unwrap();
        world.configure_now();
        let said = world.bootstrap_events();
        assert!(
            matches!(said[..], [_, bootstrap::Event::Finished { .. }]),
            "{said:?}"
        );
        // The device still listens there, to send its last answer again.
        world.ask(peer, RequestType::Delete, "/1", &[]);
        let code = match is_replaced {
            true => ResponseType::Unauthorized,
            false => ResponseType::Deleted,
        };
        assert_eq!(world.answer(peer), code);
    }
}

#[test]
fn a_bootstrap_that_the_server_started_and_that_fails_leaves_all_as_it_was() {
    let mut world = World::listening().server(1, Accept, any).start();
    world.log();
    let peer = world.bootstrap_peer().unwrap();
    world.ask(peer, RequestType::Delete, "/1", &[]);
    world.settle();
    world.run(30);
    let said = world.bootstrap_events();
    assert!(
        matches!(
            said[..],
            [
                bootstrap::Event::Started,
                bootstrap::Event::Failed {
                    failure: bootstrap::Failure::Unfinished,
                    retry_at: None,
                    ..
                }
            ]
        ),
        "{said:?}"
    );
    assert!(world.is_registered(1));
    assert!(world.log().is_empty());
    // The server knows the device by this connection.
    assert_eq!(world.bootstrap_peer(), Some(peer));
    world.configure(&[(2, &[])]);
    world.configure_now();
    assert!(world.is_registered(2));
}

#[test]
fn the_connection_for_the_bootstrap_server_is_made_again_less_and_less_often() {
    let mut world = World::listening().server(1, Accept, any);
    world.is_reachable = false;
    let mut world = world.start();
    world.run(5);
    let connects = |world: &mut World| {
        let log = mem::take(&mut world.log).into_iter();
        let connects = log.filter(|(_, what)| what == "connect");
        connects.map(|(at, _)| at).collect::<Vec<_>>()
    };
    assert_eq!(connects(&mut world), [0, 1, 2, 4, 8, 16, 32, 64, 128, 256]);
    world.run(DAY);
    assert!(connects(&mut world).len() < 30);

    // One that ends is made again, and what the server sends has the wait be short.
    world.is_reachable = true;
    world.run(61);
    assert_eq!(connects(&mut world).len(), 1);
    world.configure(&[(1, &[])]);
    world.configure_now();
    let peer = world.bootstrap_peer().unwrap();
    world.connected.remove(&peer);
    (world.endpoint).disconnected(peer, &mut world.objects, world.now);
    let ended_at = world.now.as_secs();
    world.settle();
    world.run(1);
    assert_eq!(connects(&mut world), [ended_at + 1]);
}

#[test]
fn a_bootstrap_server_with_another_account_gets_a_new_connection() {
    let mut world = World::listening().server(1, Accept, any).start();
    let peer = world.bootstrap_peer().unwrap();
    let account = [
        (0, Value::String("coap://new.example.com".into())),
        (1, true.into()),
        (2, 3.into()),
        (3, Value::Opaque(Vec::new())),
        (4, Value::Opaque(Vec::new())),
        (5, Value::Opaque(Vec::new())),
    ];
    let account = account.map(|(id, value)| Node::new(Path::Resource(0, 0, id), value));
    let write = (RequestType::Put, "/0/0".to_string(), account.to_vec());
    world.configuration.push(write);
    world.configure_now();
    // Not before the last answer has had its time.
    assert_eq!(world.bootstrap_peer(), Some(peer));
    world.run(1);
    let next = world.bootstrap_peer().unwrap();
    assert_ne!(next, peer);
    assert_eq!(world.objects.0.accounts[&0].uri, "coap://new.example.com");

    // And none when the application has purged the account.
    world.objects.0.accounts.remove(&0);
    (world.endpoint).objects_changed(&mut world.objects, world.now);
    world.settle();
    world.run(DAY);
    assert_eq!(world.bootstrap_peer(), None);
}

#[test]
fn a_device_that_lets_the_bootstrap_server_start_can_still_ask_and_sleep() {
    let mut world = World::listening().server(1, Accept, any);
    world.endpoint.parameters.queue_mode = true;
    let mut world = world.start();
    assert!(world.endpoint.may_sleep().is_some());
    world.configure(&[(1, &[])]);
    world.log();
    (world.endpoint)
        .bootstrap(&mut world.objects, world.now)
        .unwrap();
    world.settle();
    assert_eq!(world.log(), ["0 bootstrap", "0 register 1"]);
    // Its last answer may have to be sent again.
    assert_eq!(world.endpoint.may_sleep(), None);
    world.run(1);
    assert!(world.endpoint.may_sleep().is_some());
    // The server can go on over the connection that the device asked over.
    assert!(world.log().is_empty());
    world.configure_now();
    assert_eq!(world.bootstrap_events().len(), 4);

    // It ends with the rest.
    (world.endpoint).deregister(&mut world.objects, world.now);
    world.settle();
    assert_eq!(world.bootstrap_peer(), None);
    assert!(!world.endpoint.is_active());
}

/// Has the bootstrap server start, and not finish.
fn begin(world: &mut World) {
    let peer = world.bootstrap_peer().unwrap();
    world.ask(peer, RequestType::Delete, "/1", &[]);
    world.settle();
    assert_eq!(world.bootstrap_events(), [bootstrap::Event::Started]);
}

/// Whether a server gets an answer.
fn answers(world: &mut World, id: u16) -> bool {
    let peer = world.peer(id);
    world.ask(peer, RequestType::Get, "/1/1/1", &[]);
    let mut answered = false;
    while let Some(transmit) = world.endpoint.poll_transmit(world.now) {
        answered |= matches!(transmit, Transmit::Datagram(to, _) if to == peer);
    }
    answered
}

#[test]
fn other_servers_are_ignored_while_the_bootstrap_server_configures_the_device() {
    let mut world = World::listening()
        .server(1, Accept, |server| server.lifetime = 100)
        .start();
    assert!(answers(&mut world, 1));
    begin(&mut world);
    let peer = world.peer(1);
    let lifetime = Node::new(Path::Resource(1, 1, 1), 77.into());
    world.ask(peer, RequestType::Put, "/1/1/1", &[lifetime]);
    assert!(!answers(&mut world, 1));
    assert_eq!(world.objects.1.accounts[&1].lifetime, 100);

    // What answers the device's own requests is no request, so it stays registered.
    world.run(4);
    assert!(!answers(&mut world, 1));
    let updates = world.log.iter().filter(|(_, what)| what == "update 1");
    assert!(updates.count() > 1);
    assert!(world.is_registered(1));
    world.run(1);
    assert!(answers(&mut world, 1));

    // As one that is finished does.
    world.run(10);
    world.bootstrap_events();
    begin(&mut world);
    assert!(!answers(&mut world, 1));
    world.configure(&[(1, &[])]);
    world.configure_now();
    assert!(answers(&mut world, 1));

    // Also when it starts while the last answer may have to be sent again.
    world.bootstrap_events();
    begin(&mut world);
    assert!(!answers(&mut world, 1));
    world.run(1);
    assert!(!answers(&mut world, 1));

    // In one that the device has asked for they are not.
    let mut world = World::listening().server(1, Accept, any).start();
    world.answers.insert(0, Nothing);
    (world.endpoint)
        .bootstrap(&mut world.objects, world.now)
        .unwrap();
    world.settle();
    assert!(answers(&mut world, 1));
}

#[test]
fn starts_that_never_finish_leave_the_servers_most_of_the_time() {
    let mut world = World::listening().server(1, Accept, any).start();
    let before = (world.objects.0.clone(), world.objects.1.clone());
    let mut answered = 0;
    for _ in 0..24 * 60 {
        // One forged request after the other.
        let peer = world.bootstrap_peer().unwrap();
        world.ask(peer, RequestType::Delete, "/1", &[]);
        world.settle();
        world.run(1);
        answered += usize::from(answers(&mut world, 1));
    }
    assert!(answered > 24 * 60 * 3 / 4, "{answered}");
    assert!(world.is_registered(1));
    assert!((&world.objects.0, &world.objects.1) == (&before.0, &before.1));
}

/// A device whose server may have it bootstrap.
fn triggered(world: World) -> World {
    let mut world = world.server(1, Accept, any);
    world.objects.1.can_bootstrap = true;
    world.configure(&[(1, &[])]);
    let mut world = world.start();
    world.log();
    world
}

fn trigger(world: &mut World) {
    let peer = world.peer(1);
    world.ask(peer, RequestType::Post, "/1/1/9", &[]);
    world.settle();
}

#[test]
fn a_trigger_that_waits_outlives_a_bootstrap_of_the_server_that_fails() {
    let mut world = triggered(World::with(listening().protected()));
    trigger(&mut world);
    assert_eq!(world.bootstraps(), [0]);
    // The next one waits for a minute.
    trigger(&mut world);
    world.bootstrap_events();
    begin(&mut world);
    world.run(4);
    assert!(world.bootstraps().is_empty());
    world.run(1);
    assert_eq!(world.bootstraps(), [247]);

    // One that finishes is what the server wanted.
    world.run(60);
    trigger(&mut world);
    assert_eq!(world.bootstraps().len(), 1);
    trigger(&mut world);
    world.configuration.clear();
    world.configure(&[(2, &[])]);
    world.configure_now();
    world.run(DAY);
    assert!(world.bootstraps().is_empty());
}

#[test]
fn a_trigger_during_a_bootstrap_of_the_server_is_not_taken_and_lost() {
    let mut world = triggered(World::listening());
    begin(&mut world);
    // It gets no answer, so the server asks again.
    trigger(&mut world);
    assert!(
        !world
            .events
            .iter()
            .any(|event| matches!(event, Event::Server { .. }))
    );
    world.run(5);
    assert!(world.bootstraps().is_empty());
    trigger(&mut world);
    assert_eq!(world.bootstraps(), [300]);
}

#[test]
fn a_bootstrap_that_the_application_wants_comes_after_one_of_the_server_that_fails() {
    let mut world = triggered(World::listening());
    begin(&mut world);
    (world.endpoint)
        .bootstrap(&mut world.objects, world.now)
        .unwrap();
    world.settle();
    assert!(world.bootstraps().is_empty());
    world.run(DAY);
    assert_eq!(world.bootstraps(), [247]);
}

#[test]
fn a_bootstrap_of_the_server_that_fails_does_not_hold_up_the_devices_own() {
    let start = || {
        let mut world = World::listening();
        world.answers.insert(1, BUSY);
        world.configure(&[(1, &[(17, Value::Unsigned(1))])]);
        let mut world = world.start();
        world.run(5);
        assert_eq!(world.bootstraps(), [0]);
        world.bootstrap_events();
        world
    };
    let mut world = start();
    begin(&mut world);
    world.run(30);
    assert_eq!(world.bootstraps(), [900, 1800]);

    // Also when the connection ends.
    let mut world = start();
    begin(&mut world);
    let peer = world.bootstrap_peer().unwrap();
    world.connected.remove(&peer);
    (world.endpoint).disconnected(peer, &mut world.objects, world.now);
    world.settle();
    world.run(30);
    assert_eq!(world.bootstraps(), [900, 1800]);

    // One that finishes does, but does not make the wait longer.
    let mut world = start();
    world.run(15);
    assert_eq!(world.bootstraps(), [900]);
    world.configure_now();
    world.run(30);
    assert_eq!(world.bootstraps(), [2100]);
}

#[test]
fn a_start_that_fails_during_the_hold_off_time_leaves_the_connection() {
    let mut world = World::listening();
    world.objects.0.accounts.get_mut(&0).unwrap().hold_off = Some(600);
    let mut world = world.start();
    let peer = world.bootstrap_peer();
    begin(&mut world);
    world.run(9);
    assert_eq!(world.bootstrap_peer(), peer);
    assert_eq!(world.log(), ["0 connect"]);
    world.configure(&[(1, &[])]);
    world.run(2);
    assert_eq!(world.log(), ["600 bootstrap", "600 register 1"]);
}

/// A device whose own bootstrap was refused, and is tried again after ten minutes.
fn refused() -> World {
    let mut config = Config {
        listen: true,
        ..Config::default()
    };
    config.bootstrap.retry.count = 2;
    config.bootstrap.retry.timer = Duration::from_secs(600);
    config.client.retry.count = 1;
    let mut world = World::with(config).server(1, BUSY, any);
    world.answers.insert(0, FORBIDDEN);
    let mut world = world.start();
    world.run(2);
    assert_eq!(world.bootstraps(), [0]);
    world.bootstrap_events();
    world
}

#[test]
fn a_bootstrap_that_the_application_wants_is_the_devices_own_that_goes_on() {
    let mut world = refused();
    begin(&mut world);
    (world.endpoint)
        .bootstrap(&mut world.objects, world.now)
        .unwrap();
    world.answers.insert(0, Accept);
    world.answers.insert(1, Accept);
    world.configure(&[(1, &[])]);
    world.run(DAY);
    assert_eq!(world.bootstraps(), [600]);
}

#[test]
fn a_bootstrap_of_the_server_does_not_hide_the_devices_own_from_the_limit() {
    let mut world = refused();
    begin(&mut world);
    (world.endpoint)
        .start(&mut world.objects, world.now)
        .unwrap();
    world.settle();
    world.run(20);
    assert_eq!(world.bootstraps(), [120 + 900]);
}

#[test]
fn the_device_does_not_sleep_while_the_bootstrap_server_configures_it() {
    let mut world = World::listening().server(1, Accept, any);
    world.endpoint.parameters.queue_mode = true;
    let mut world = world.start();
    assert!(world.endpoint.may_sleep().is_some());
    begin(&mut world);
    assert_eq!(world.endpoint.may_sleep(), None);
    world.run(5);
    assert!(world.endpoint.may_sleep().is_some());
}

/// Whether the bootstrap server can start. It does not finish.
fn can_begin(world: &mut World) -> bool {
    world.bootstrap_events();
    let peer = world.bootstrap_peer().unwrap();
    world.ask(peer, RequestType::Delete, "/1", &[]);
    world.settle();
    let events = world.bootstrap_events();
    events.contains(&bootstrap::Event::Started)
}

/// Has the bootstrap server start five times and never finish, so that the next one has to wait
/// until 1207 seconds after the last one began. That was 300 seconds ago.
fn after_failed_starts() -> World {
    let mut world = triggered(World::listening());
    for minutes in [10, 10, 10, 15, 5] {
        world.bootstrap_events();
        begin(&mut world);
        world.run(minutes);
    }
    world
}

#[test]
fn nothing_shortens_the_wait_for_the_next_start_of_the_bootstrap_server() {
    let acts: [fn(&mut World); 5] = [
        |_| {},
        |world| {
            (world.endpoint)
                .bootstrap(&mut world.objects, world.now)
                .unwrap();
        },
        |world| {
            (world.endpoint)
                .start(&mut world.objects, world.now)
                .unwrap();
        },
        |world| {
            (world.endpoint).deregister(&mut world.objects, world.now);
            world.settle();
            assert!(!world.endpoint.is_active());
            (world.endpoint)
                .start(&mut world.objects, world.now)
                .unwrap();
        },
        |world| {
            let peer = world.bootstrap_peer().unwrap();
            world.connected.remove(&peer);
            (world.endpoint).disconnected(peer, &mut world.objects, world.now);
        },
    ];
    for (index, act) in acts.into_iter().enumerate() {
        let mut world = after_failed_starts();
        act(&mut world);
        world.settle();
        world.run(1);
        assert!(!can_begin(&mut world), "{index}");
        world.run(14);
        assert!(!can_begin(&mut world), "{index}");
        world.run(1);
        assert!(can_begin(&mut world), "{index}");
    }
}

#[test]
fn a_start_that_finishes_makes_the_waits_short_again() {
    let mut world = after_failed_starts();
    world.run(16);
    world.configure_now();
    world.bootstrap_events();
    begin(&mut world);
    world.run(10);
    assert!(can_begin(&mut world));
}

#[test]
fn a_bootstrap_that_the_application_wants_is_not_needed_after_one_of_the_server() {
    let wanted = || {
        let mut world = triggered(World::listening());
        begin(&mut world);
        (world.endpoint)
            .bootstrap(&mut world.objects, world.now)
            .unwrap();
        world.settle();
        world
    };
    let mut world = wanted();
    world.configure_now();
    world.run(DAY);
    assert!(world.bootstraps().is_empty());

    // Nor when the application ends it all.
    let mut world = wanted();
    (world.endpoint).deregister(&mut world.objects, world.now);
    world.settle();
    world.run(DAY);
    assert!(world.bootstraps().is_empty());
}

#[test]
fn other_servers_get_answers_when_the_devices_own_bootstrap_goes_on() {
    let mut config = Config {
        listen: true,
        ..Config::default()
    };
    config.bootstrap.retry.count = 2;
    config.bootstrap.retry.timer = Duration::from_secs(600);
    let mut world = World::with(config).server(1, Accept, any);
    world.answers.insert(0, FORBIDDEN);
    let mut world = world.start();
    (world.endpoint)
        .bootstrap(&mut world.objects, world.now)
        .unwrap();
    world.settle();
    world.run(2);
    world.bootstrap_events();
    begin(&mut world);
    assert!(!answers(&mut world, 1));
    world.answers.insert(0, Nothing);
    world.log();
    world.run(8);
    assert_eq!(world.bootstraps(), [600]);
    assert!(answers(&mut world, 1));
}

#[test]
fn a_server_that_stays_is_told_what_a_bootstrap_wrote() {
    let mut world = World::new().server(1, Accept, any).start();
    world.objects.2.timezone = Some("Europe/Paris".into());
    world.observe(1, "/3/0/15");
    world.notifications([1]);
    let node = Node::new(Path::Resource(3, 0, 15), "Europe/Rome".into());
    let write = (RequestType::Put, "/3/0/15".to_string(), vec![node]);
    world.configuration.push(write);
    (world.endpoint)
        .bootstrap(&mut world.objects, world.now)
        .unwrap();
    world.settle();
    assert_eq!(world.objects.2.timezone.as_deref(), Some("Europe/Rome"));
    assert!(world.is_registered(1));
    assert_eq!(world.notifications([1]), [1]);
}

/// A device whose bootstrap server may be kept for so many seconds after a bootstrap.
fn kept_for(seconds: u32, config: Config) -> World {
    let mut world = World::with(config);
    let account = world.objects.0.accounts.get_mut(&0).unwrap();
    account.account_timeout = Some(seconds);
    world
}

#[test]
fn the_account_of_the_bootstrap_server_goes_when_its_time_is_over() {
    for listen in [false, true] {
        let config = Config {
            listen,
            ..Config::default()
        };
        let mut world = kept_for(150, config);
        world.configure(&[(1, &[])]);
        let mut world = world.start();
        assert_eq!(world.log(), ["0 bootstrap", "0 register 1"]);
        world.run(1);
        assert_eq!(world.bootstrap_peer().is_some(), listen);
        assert!(world.objects.0.accounts.contains_key(&0));
        world.run(2);
        assert_eq!(world.log(), ["150 purged"]);
        assert_eq!(world.bootstrap_peer(), None);
        // The other server is as it was, and nothing more is due but its Update.
        assert!(world.is_registered(1));
        assert_eq!(world.objects.0.accounts.len(), 1);
        world.run(2 * DAY);
        assert_eq!(world.log(), [""; 0]);
        let started = (world.endpoint).bootstrap(&mut world.objects, world.now);
        assert_eq!(started, Err(StartError::NoAccount));
    }
}

#[test]
fn an_account_without_a_timeout_stays() {
    for timeout in [None, Some(0)] {
        let mut world = World::new();
        world.configure(&[(1, &[])]);
        let account = world.objects.0.accounts.get_mut(&0).unwrap();
        account.account_timeout = timeout;
        let mut world = world.start();
        world.run(10 * DAY);
        assert_eq!(world.log(), ["0 bootstrap", "0 register 1"]);
        assert!(world.objects.0.accounts.contains_key(&0));
    }
}

#[test]
fn the_last_answer_can_be_sent_again_after_the_account_is_gone() {
    let config = Config {
        listen: true,
        ..Config::default()
    };
    let mut world = kept_for(1, config);
    world.configure(&[(1, &[])]);
    let mut world = world.start();
    world.log();
    let peer = world.bootstrap_peer().unwrap();
    world.now += Duration::from_secs(1);
    (world.endpoint).handle_timeout(&mut world.objects, world.now);
    world.settle();
    assert_eq!(world.log(), ["1 purged"]);
    assert_eq!(world.bootstrap_peer(), Some(peer));
    // There is nothing to connect to any more.
    assert_eq!(world.endpoint.security_instance(peer), None);
    world.run(1);
    assert_eq!(world.bootstrap_peer(), None);
}

#[test]
fn an_account_does_not_go_during_a_bootstrap_and_its_time_begins_again_after_it() {
    for finishes in [true, false] {
        let mut world = kept_for(100, Config::default());
        world.configure(&[(1, &[])]);
        let mut world = world.start();
        world.now += Duration::from_secs(90);
        world.is_by_hand = true;
        (world.endpoint)
            .bootstrap(&mut world.objects, world.now)
            .unwrap();
        world.settle();
        world.log();
        world.now += Duration::from_secs(20);
        (world.endpoint).handle_timeout(&mut world.objects, world.now);
        world.settle();
        assert!(world.objects.0.accounts.contains_key(&0));
        if finishes {
            let peer = world.asked_by.unwrap();
            world.ask(peer, RequestType::Post, "/bs", &[]);
            world.settle();
        }
        world.run(10);
        let log = world.log();
        if finishes {
            assert_eq!(log, ["210 purged"]);
        } else {
            // Once that server has not gone on for as long as it may. There is no other attempt.
            assert_eq!(log, ["337 purged"]);
        }
        assert!(!world.objects.0.accounts.contains_key(&0));
        assert!(world.is_registered(1));
    }
}

#[test]
fn an_account_does_not_go_while_the_changes_of_a_bootstrap_are_stored() {
    let mut world = kept_for(100, Config::default());
    world.configure(&[(1, &[])]);
    let mut world = world.start();
    world.stores_later = true;
    (world.endpoint)
        .bootstrap(&mut world.objects, world.now)
        .unwrap();
    world.settle();
    world.log();
    world.run(3);
    assert_eq!(world.log(), [""; 0]);
    (world.endpoint).not_stored(&mut world.objects, world.now);
    world.settle();
    // It would be tried again, but the time is over.
    assert_eq!(world.log(), ["180 purged"]);
}

#[test]
fn an_account_goes_while_a_bootstrap_waits_for_its_next_attempt() {
    let mut config = Config::default();
    // It never ends by itself.
    config.bootstrap.retry.count = u32::MAX;
    config.bootstrap.retry.timer = Duration::from_secs(60);
    let mut world = kept_for(100, config);
    world.configure(&[(1, &[])]);
    let mut world = world.start();
    world.answers.insert(0, BUSY);
    (world.endpoint)
        .bootstrap(&mut world.objects, world.now)
        .unwrap();
    world.settle();
    world.run(60);
    assert_eq!(world.log().last().unwrap(), "100 purged");
    assert!(world.is_registered(1));
    assert!(
        world
            .endpoint
            .may_sleep()
            .is_none_or(|sleep| sleep.until > Some(world.now))
    );
}

#[test]
fn after_a_restart_the_time_begins_once_a_server_has_accepted_the_device() {
    let mut world = kept_for(100, Config::default())
        .server(1, BUSY, patient(any))
        .start();
    world.run(1);
    // Such as from the factory, with an account that does not work.
    world.run(10);
    assert!(world.objects.0.accounts.contains_key(&0));
    world.answers.insert(1, Accept);
    (world.endpoint)
        .start(&mut world.objects, world.now)
        .unwrap();
    world.settle();
    world.log();
    // To start again does not have it begin again.
    world.run(1);
    (world.endpoint)
        .start(&mut world.objects, world.now)
        .unwrap();
    world.settle();
    world.run(10);
    assert_eq!(world.log(), ["720 register 1", "760 purged"]);
}

#[test]
fn the_time_goes_on_over_a_restart_when_the_application_says_how_much_is_left() {
    let after = |left: u64, kept: Option<u32>| {
        let mut world = World::new().server(1, Accept, any);
        world
            .objects
            .0
            .accounts
            .get_mut(&0)
            .unwrap()
            .account_timeout = kept;
        let left = Duration::from_secs(left);
        (world.endpoint).keep_account_for(left, &mut world.objects, world.now);
        let mut world = world.start();
        world.run(10);
        world.log()
    };
    assert_eq!(after(30, Some(100)), ["0 register 1", "30 purged"]);
    assert_eq!(after(0, Some(100)), ["0 purged", "0 register 1"]);
    // It is not kept for longer than it says itself.
    assert_eq!(after(900, Some(100)), ["0 register 1", "100 purged"]);
    assert_eq!(after(30, None), ["0 register 1"]);
}

#[test]
fn the_time_goes_on_when_the_device_has_deregistered() {
    let mut world = kept_for(100, Config::default());
    world.configure(&[(1, &[])]);
    let mut world = world.start();
    (world.endpoint).deregister(&mut world.objects, world.now);
    world.settle();
    world.log();
    world.run(10);
    assert_eq!(world.log(), ["100 purged"]);
    assert!(!world.endpoint.is_active());
}

/// With no other protection.
fn keeps_last_account() -> Config {
    let mut config = Config::default();
    config.bootstrap.keep_last_account = true;
    config
}

#[test]
fn what_the_application_does_to_the_account_counts() {
    let start = || {
        let mut world = kept_for(100, keeps_last_account());
        world.configure(&[(1, &[])]);
        let mut world = world.start();
        world.log();
        world
    };
    // It may stay after all, or for longer.
    let mut world = start();
    (world.objects.0.accounts.get_mut(&0).unwrap()).account_timeout = None;
    world.run(DAY);
    assert_eq!(world.log(), [""; 0]);
    let mut world = start();
    (world.objects.0.accounts.get_mut(&0).unwrap()).account_timeout = Some(200);
    world.run(DAY);
    assert_eq!(world.log(), ["300 purged"]);
    // It has deleted it itself.
    let mut world = start();
    assert!(bootstrap::purge_account(&mut world.objects).is_some());
    (world.endpoint).objects_changed(&mut world.objects, world.now);
    world.run(DAY);
    assert_eq!(world.log(), [""; 0]);
    // It has deleted the other, and the device would have none left.
    let mut world = start();
    world.objects.0.accounts.remove(&1);
    world.objects.1.accounts.clear();
    world.run(5);
    assert_eq!(world.log(), [""; 0]);
    assert!(world.objects.0.accounts.contains_key(&0));
}

#[test]
fn the_account_of_the_bootstrap_server_goes_also_when_there_is_no_other() {
    for (config, stays) in [(Config::default(), false), (keeps_last_account(), true)] {
        let mut world = kept_for(100, config);
        world.configure(&[(1, &[])]);
        let mut world = world.start();
        world.log();
        world.objects.0.accounts.remove(&1);
        world.objects.1.accounts.clear();
        world.run(5);
        assert_eq!(world.log().contains(&"100 purged".to_string()), !stays);
        assert_eq!(world.objects.0.accounts.contains_key(&0), stays);
    }
}

#[test]
fn the_protections_of_an_endpoint_are_those_of_all_it_has() {
    let config = Config::default();
    assert!(!config.limit_triggers);
    let config = config.protected();
    assert!(config.limit_triggers);
    assert_eq!(config.client, crate::Config::default().protected());
    let bootstrap = bootstrap::Config::default().protected();
    assert_eq!(config.bootstrap, bootstrap);
}

#[test]
fn a_bootstrap_that_the_application_wants_does_not_come_once_the_account_is_gone() {
    let config = Config {
        listen: true,
        ..Config::default()
    };
    let mut world = kept_for(100, config);
    world.configure(&[(1, &[])]);
    let mut world = world.start();
    world.run(1);
    world.bootstrap_events();
    begin(&mut world);
    (world.endpoint)
        .bootstrap(&mut world.objects, world.now)
        .unwrap();
    world.log();
    world.run(10);
    // The one of the bootstrap server has failed, and the time was over by then.
    assert_eq!(world.log(), ["307 purged"]);
    assert_eq!(world.bootstrap_peer(), None);
    let next = world.endpoint.poll_timeout();
    assert!(next.is_none_or(|at| at > world.now), "{next:?}");
}

/// With so many servers of which none answers, but for those with one of these IDs.
fn with_silent_servers(count: u16, answering: &[u16]) -> World {
    let mut world = World::new().without_bootstrap_server();
    for id in 1..=count {
        let answers = if answering.contains(&id) {
            Accept
        } else {
            Nothing
        };
        world = world.server(id, answers, |instance| {
            instance.bootstrap_on_failure = Some(false);
        });
    }
    world.start()
}

/// Goes on for so long. No Register may follow another to a silent server that still counts, and no more
/// may be outstanding to all of them than there is room for. Returns how often each has got one.
fn registers_in(world: &mut World, minutes: u64) -> BTreeMap<String, u32> {
    world.run(minutes);
    let mut sent = Vec::new();
    let mut counts = BTreeMap::new();
    for (at, what) in mem::take(&mut world.log) {
        let id = what.rsplit_once(' ').unwrap().1.parse().unwrap();
        if !what.starts_with("register") || !matches!(world.answers[&id], Nothing) {
            continue;
        }
        sent.retain(|(before, _)| before + 247 > at);
        assert!(sent.iter().all(|(_, to)| *to != what), "{at} {what}");
        sent.push((at, what.clone()));
        assert!(sent.len() <= 64, "{} at {at}", sent.len());
        *counts.entry(what).or_default() += 1;
    }
    counts
}

#[test]
fn no_request_that_still_counts_is_forgotten_however_many_servers_are_silent() {
    for count in [16, 17, 20, 40, 64, 65, 100] {
        let mut world = with_silent_servers(count, &[]);
        let counts = registers_in(&mut world, 60);
        // None is passed over.
        assert_eq!(counts.len(), usize::from(count));
    }
}

#[test]
fn starting_again_forgets_no_request_that_still_counts() {
    let mut world = with_silent_servers(40, &[]);
    for _ in 0..3 {
        world.run_until(world.now + Duration::from_secs(10));
        (world.endpoint)
            .start(&mut world.objects, world.now)
            .unwrap();
        world.settle();
    }
    // Only so many connections stay open for them.
    let peers = world.endpoint.peers();
    assert_eq!(peers.filter(|it| world.endpoint.is_spare(*it)).count(), 16);
    assert_eq!(registers_in(&mut world, 20).len(), 40);
}

#[test]
fn a_server_that_answers_has_its_turn_among_more_silent_ones_than_there_is_room_for() {
    let mut world = with_silent_servers(100, &[100]);
    world.run(10);
    assert!(world.is_registered(100));
    for _ in 0..10 {
        world.log.clear();
        (world.endpoint).update(&mut world.objects, world.now);
        world.settle();
        world.run(5);
        assert!(world.log.iter().any(|(_, what)| what == "update 100"));
    }
    world.log.clear();
    (world.endpoint).deregister(&mut world.objects, world.now);
    world.settle();
    world.run(8);
    let what: Vec<_> = world.log.iter().map(|(_, what)| what.as_str()).collect();
    assert_eq!(what, ["deregister 100"]);
}

#[test]
fn a_request_is_sent_again_also_when_there_is_no_room_for_another() {
    let mut world = with_silent_servers(100, &[]);
    world.run(2);
    let mut counts: BTreeMap<Peer, u32> = BTreeMap::new();
    for peer in &world.registers {
        *counts.entry(*peer).or_default() += 1;
    }
    // Each is sent once and 4 times again (RFC 7252, section 4.8).
    assert_eq!(counts.into_values().collect::<Vec<_>>(), [5; 64]);
    // A server that waits for room is not one that has a request outstanding.
    let waiting = world.endpoint.servers.last().unwrap().peer;
    assert!(!world.endpoint.has_outstanding(waiting, world.now));
}

#[test]
fn servers_without_a_connection_do_not_keep_the_turn_of_others() {
    let mut world = World::new().without_bootstrap_server();
    for id in 1..=200 {
        world = world.server(id, Accept, |instance| {
            instance.bootstrap_on_failure = Some(false);
            // They are back at once after each attempt.
            instance.retry_count = Some(1);
            instance.retry_timer = Some(1);
            instance.sequence_delay = Some(1);
            instance.sequence_count = Some(1000);
        });
    }
    (world.endpoint)
        .start(&mut world.objects, world.now)
        .unwrap();
    // Only the last can be reached.
    while !world.is_registered(200) {
        assert!(world.now < Duration::from_secs(10 * MINUTE));
        while world.endpoint.poll_event().is_some() {}
        match world.endpoint.poll_transmit(world.now) {
            Some(Transmit::Datagram(peer, datagram)) if peer.short_server_id() == Some(200) => {
                if world.connected.contains_key(&peer) {
                    world.serve(peer, &Packet::from_bytes(&datagram).unwrap());
                } else {
                    world.connects(peer, Some(200));
                    (world.endpoint).connected(peer, &mut world.objects, world.now);
                }
            }
            Some(_) => {}
            None => {
                world.now = world.endpoint.poll_timeout().unwrap();
                (world.endpoint).handle_timeout(&mut world.objects, world.now);
            }
        }
    }
}
