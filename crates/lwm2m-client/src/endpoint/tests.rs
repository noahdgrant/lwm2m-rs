use alloc::{
    collections::{BTreeMap, BTreeSet},
    format,
    string::{String, ToString},
    vec,
};
use core::{
    cell::Cell,
    sync::atomic::{AtomicU32, Ordering},
};

use lwm2m_core::{
    coap::{
        CoapOption, MessageClass, MessageType, RequestType, ResponseType,
        option_value::OptionValueU16,
    },
    data::Value,
};

use super::*;
use crate::{
    Contents, Definition, Object, Request, Resource,
    objects::{Credentials, Security, SecurityAccount, Server as ServerObject, ServerInstance},
};

const MINUTE: u64 = 60;

/// What a server does with a Register, or a bootstrap server with a Bootstrap-Request.
#[derive(Clone, Copy, PartialEq)]
enum Answers {
    Accept,
    Refuse(ResponseType),
    /// It answers nothing at all.
    Nothing,
}

use Answers::{Accept, Nothing, Refuse};

/// One that fails at once, and not only once all transmissions are over.
const BUSY: Answers = Refuse(ResponseType::ServiceUnavailable);
const FORBIDDEN: Answers = Refuse(ResponseType::Forbidden);

/// Counts, so that no two tokens are the same.
fn count(bytes: &mut [u8]) {
    static NEXT: AtomicU32 = AtomicU32::new(1);
    let next = NEXT.fetch_add(1, Ordering::Relaxed).to_be_bytes();
    bytes[..4].copy_from_slice(&next);
}

/// Asks to answer each read later.
#[derive(Default)]
struct Slow {
    ticket: Option<Ticket<Contents>>,
}

const SLOW: Definition<'static> = Definition::new(
    9,
    &[Resource::read(0, lwm2m_core::data::ValueType::Integer)],
);

impl Object for Slow {
    fn definition(&self) -> Definition<'_> {
        SLOW
    }

    fn read(&mut self, _: u16, _: u16, request: &mut Request<Contents>) -> Result<Contents, Error> {
        self.ticket = Some(request.later()?);
        Err(Error::Later)
    }
}

/// A device with its servers, whose clock only goes forward when there is nothing to do.
struct World {
    endpoint: Endpoint<fn(&mut [u8])>,
    objects: (Security, ServerObject, Device, Slow),
    now: Duration,
    /// By short server ID. The bootstrap server is 0.
    answers: BTreeMap<u16, Answers>,
    /// What the bootstrap server asks for before it is done.
    configuration: Vec<(RequestType, String, Vec<Node>)>,
    /// What the servers got, with when in seconds. No message is there twice.
    log: Vec<(u64, String)>,
    seen: BTreeSet<(Peer, u16)>,
    connected: BTreeMap<Peer, Option<u16>>,
    next_id: Cell<u16>,
    events: Vec<Event>,
}

fn uri(id: u16) -> String {
    format!("coap://server-{id}.example.com")
}

impl World {
    /// One with an account of the bootstrap server, as instance 0 of the Security object.
    fn new() -> Self {
        Self::with(Config::default())
    }

    fn with(config: Config) -> Self {
        let account = SecurityAccount::bootstrap(uri(0), Credentials::None);
        let endpoint = Endpoint::new(Register::new("dev", 300), config, count as fn(&mut [u8]));
        Self {
            endpoint: endpoint.unwrap(),
            objects: (
                Security::new(account),
                ServerObject::default(),
                Device::default(),
                Slow::default(),
            ),
            now: Duration::ZERO,
            answers: BTreeMap::new(),
            configuration: Vec::new(),
            log: Vec::new(),
            seen: BTreeSet::new(),
            connected: BTreeMap::new(),
            next_id: Cell::new(1000),
            events: Vec::new(),
        }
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

    fn delete(&mut self, path: &str) {
        let delete = (RequestType::Delete, path.to_string(), Vec::new());
        self.configuration.push(delete);
    }

    fn receive(&mut self, peer: Peer, packet: &Packet) {
        let datagram = packet.to_bytes().unwrap();
        (self.endpoint).receive(peer, &datagram, &mut self.objects, self.now);
    }

    /// Lets everybody do what there is to do at this time.
    fn settle(&mut self) {
        loop {
            self.events
                .extend(core::iter::from_fn(|| self.endpoint.poll_event()));
            match self.endpoint.poll_transmit(self.now) {
                Some(Transmit::Datagram(peer, datagram)) => {
                    let packet = Packet::from_bytes(&datagram).unwrap();
                    if self.connected.contains_key(&peer) {
                        self.serve(peer, &packet);
                    } else if let Some(instance) = self.endpoint.security_instance(peer) {
                        let account = &self.objects.0.accounts[&instance];
                        assert_eq!(account.short_server_id, peer.short_server_id());
                        self.connected.insert(peer, account.short_server_id);
                        (self.endpoint).connected(peer, &mut self.objects, self.now);
                    }
                }
                Some(Transmit::Close(peer)) => drop(self.connected.remove(&peer)),
                None => return,
            }
        }
    }

    /// Does what a server does with a message.
    fn serve(&mut self, peer: Peer, packet: &Packet) {
        let MessageClass::Request(method) = packet.header.code else {
            return;
        };
        let id = self.connected[&peer].unwrap_or(0);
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
        if self.seen.insert((peer, packet.header.message_id)) {
            self.log.push((self.now.as_secs(), what));
        }
        let code = match self.answers.get(&id).copied().unwrap_or(Accept) {
            Accept => code,
            Refuse(code) => code,
            Nothing => return,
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
        self.receive(peer, &answer);
        if path == ["bs"] && code == ResponseType::Changed {
            for (method, path, nodes) in self.configuration.clone() {
                self.ask(peer, method, &path, &nodes);
            }
            self.ask(peer, RequestType::Post, "/bs", &[]);
        }
    }

    /// Sends a request of a server.
    fn ask(&mut self, peer: Peer, method: RequestType, path: &str, nodes: &[Node]) {
        let mut request = Packet::new();
        self.next_id.set(self.next_id.get() + 1);
        request.header.message_id = self.next_id.get();
        request.header.set_type(MessageType::Confirmable);
        request.header.code = MessageClass::Request(method);
        request.set_token(self.next_id.get().to_be_bytes().to_vec());
        for segment in path.split('/').skip(1) {
            request.add_option(CoapOption::UriPath, segment.into());
        }
        if !nodes.is_empty() {
            let format = DataFormat::SenmlCbor;
            request.payload = format.encode(path.parse().unwrap(), None, nodes).unwrap();
            let format = OptionValueU16(format.content_format());
            request.add_option_as(CoapOption::ContentFormat, format);
        }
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
        let end = self.now + Duration::from_secs(minutes * MINUTE);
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
    // It begins again later, and does not disturb the other.
    world.run(15);
    assert_eq!(world.log(), ["1020 register 1", "1030 register 1"]);
    assert!(world.is_registered(2));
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
    world.answers.insert(1, Accept);
    world.run(10);
    assert_eq!(world.log(), ["1000 register 1", "1000 register 2"]);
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
fn the_device_bootstraps_when_all_servers_fail_whatever_they_say() {
    let mut world = World::new()
        .server(1, BUSY, patient(any))
        .server(2, BUSY, |server| {
            patient(blocking(1))(server);
            server.retry_timer = Some(120);
        })
        // It never has its turn. The first begins again just when the second has failed.
        .server(3, Accept, patient(ordered(2)))
        .start();
    world.answers.insert(0, Nothing);
    world.run(29);
    let is_bootstrap = |what: &String| what.ends_with("bootstrap");
    assert!(!world.log().iter().any(is_bootstrap));
    world.run(1);
    assert_eq!(
        world.log(),
        ["1800 register 1", "1800 register 2", "1800 bootstrap"]
    );
}

#[test]
fn a_refusal_makes_the_device_bootstrap_at_once_but_only_once() {
    let mut world = World::new().server(1, FORBIDDEN, any).start();
    world.configure(&[(1, &[])]);
    // What it is given does not help.
    world.run(14);
    let expected = [
        "0 register 1",
        "0 bootstrap",
        "0 register 1",
        "60 register 1",
        "180 register 1",
        "420 register 1",
    ];
    assert_eq!(world.log(), expected);
    world.run(1);
    let expected = ["900 register 1", "900 bootstrap", "900 register 1"];
    assert_eq!(world.log(), expected);

    // Once it was accepted, the next refusal counts again.
    world.answers.insert(1, Accept);
    world.run(2);
    assert_eq!(world.log(), ["960 register 1"]);
    world.answers.insert(1, FORBIDDEN);
    world.endpoint.update(&mut world.objects, world.now);
    world.settle();
    let expected = ["1020 register 1", "1020 bootstrap", "1020 register 1"];
    assert_eq!(world.log(), expected);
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
    // Of 1 only the lifetime changes. 2 is gone, 3 gets its account again, and 5 is new.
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
        "0 register 4",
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

#[test]
fn a_server_whose_account_is_gone_gets_to_nothing_any_more() {
    let mut world = World::new().server(1, Accept, any).start();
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
    world.ask(peer, RequestType::Get, "/3/0/16", &[]);
    assert_eq!(world.answer(peer), ResponseType::NotFound);
    assert!(world.is_registered(2));
    assert_eq!(world.endpoint.security_instance(peer), None);
    world.run(2);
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
fn a_bootstrap_that_fails_changes_nothing_and_the_servers_have_their_turn_again() {
    let mut config = Config::default();
    config.bootstrap.retry.count = 2;
    config.client.retry.count = 1;
    let mut world = World::with(config).server(1, BUSY, any);
    world.answers.insert(0, FORBIDDEN);
    let objects = (world.objects.0.clone(), world.objects.1.clone());
    let mut world = world.start();
    world.run(14);
    let expected = ["0 register 1", "0 bootstrap", "60 bootstrap"];
    assert_eq!(world.log(), expected);
    assert_eq!(
        (&world.objects.0, &world.objects.1),
        (&objects.0, &objects.1)
    );
    world.answers.insert(1, Accept);
    world.run(15);
    assert_eq!(world.log(), ["900 register 1"]);
}

#[test]
fn a_device_without_servers_never_gives_up_on_the_bootstrap_server() {
    let mut config = Config::default();
    config.bootstrap.retry.count = 1;
    let mut world = World::with(config);
    world.answers.insert(0, BUSY);
    let mut world = world.start();
    world.run(31);
    let expected = ["0 bootstrap", "900 bootstrap", "1800 bootstrap"];
    assert_eq!(world.log(), expected);
    assert!(world.endpoint.is_active());
}

#[test]
fn a_device_without_a_bootstrap_server_tries_its_servers_again() {
    let mut world = World::new().without_bootstrap_server();
    let started = world.endpoint.start(&mut world.objects, world.now);
    assert_eq!(started, Err(NoAccount));
    assert!(!world.endpoint.is_active());

    let mut world = world.server(1, FORBIDDEN, |server| server.retry_count = Some(1));
    world.endpoint.start(&mut world.objects, world.now).unwrap();
    world.settle();
    world.run(16);
    assert_eq!(world.log(), ["0 register 1", "900 register 1"]);
    let asked = (world.endpoint).bootstrap(&mut world.objects, world.now);
    assert_eq!(asked, Err(NoAccount));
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
    world.run(2);
    assert!(world.is_registered(1));
    assert_eq!(world.peer(1), first);

    // And when it ends.
    world.log();
    world.connected.clear();
    (world.endpoint).disconnected(first, &mut world.objects, world.now);
    world.settle();
    assert_eq!(world.log(), ["240 register 1"]);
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
fn a_registration_that_cannot_be_sent_is_an_error_from_the_start() {
    let parameters = Register::new("x".repeat(2000), 300);
    assert!(Endpoint::new(parameters, Config::default(), count).is_err());
}
