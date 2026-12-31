//! A client with a few objects, and a server that asks it anything.

use std::{collections::BTreeMap, collections::HashMap, time::Duration};

use lwm2m_client::{
    CanWrite, Client, Config, Contents, Definition, Error, Event, Object, Piece, Request, Resource,
    Ticket, Values,
    objects::{Device, Server, ServerInstance},
};
use lwm2m_core::{
    arguments::Arguments,
    blockwise::{self, ECHO, Params, Transfers},
    coap::{CoapOption, MessageClass, MessageType, Packet, RequestType, ResponseType},
    data::{DataFormat, DecodeOptions, Node, Value, ValueType},
    discover,
    links::AlternatePath,
    observe::{self, Action},
    path::Path,
    registration::{ProtocolVersion, Register},
};
use lwm2m_server::well_known_type;

use crate::{
    Target,
    case::{Case, memory},
    data::hex,
    generate::{FORMATS, distinct, is_multiple, value_type},
    link::{self, Link, Outstanding, Quality, any_request, params, set, transfers_limit},
    rng::{Random, Rng},
    text::{argument_text, attribute_changes, update},
};

pub const TARGET: Target = Target {
    name: "client",
    run,
    cases: 12_000,
    reaches: &[
        "registered",
        "updated",
        "read",
        "read together",
        "discovered",
        "written",
        "written together",
        "written in pieces",
        "pieces that ended",
        "executed",
        "created",
        "deleted",
        "attributes written",
        "attributes at the limit",
        "waiting at the limit",
        "answered later",
        "observed",
        "observed together",
        "notified together",
        "observations together ended",
        "notified",
        "notifications acknowledged",
        "observations ended",
        "values sent",
        "values taken",
        "values not taken",
        "slept",
        "disabled",
        "refused",
        "timeouts",
    ],
};

/// The object that has a resource of each type.
const STORE: u16 = 5;

const RESOURCES: &[Resource] = &[
    Resource::read_write(0, ValueType::String).multiple(),
    Resource::read_write(1, ValueType::Integer).mandatory(),
    Resource::read_write(2, ValueType::Unsigned),
    Resource::read_write(3, ValueType::Float).multiple(),
    Resource::write(4, ValueType::Boolean),
    Resource::read(5, ValueType::Opaque),
    Resource::read(6, ValueType::Time).multiple(),
    Resource::read_write(7, ValueType::ObjectLink),
    Resource::read_write(8, ValueType::CoreLink),
    Resource::execute(9),
    Resource::read_write(10, ValueType::String),
    Resource::read_write(15, ValueType::Opaque).multiple(),
    Resource::write(LARGE, ValueType::Opaque).in_pieces(),
];

/// The resource that is written in pieces.
const LARGE: u16 = 25;

const MAX_INSTANCES: usize = 6;

/// How many instances of a resource the store takes, as each write may add some.
const MAX_RESOURCE_INSTANCES: usize = 12;

/// It does what it is asked, or not, or later.
struct Store {
    rng: Rng,
    instances: BTreeMap<u16, Values>,
    reads: Vec<(u16, Ticket<Contents>)>,
    actions: Vec<Ticket>,
    /// Whether each Execute is answered later.
    is_slow: bool,
    /// The values that come in pieces, by instance: where the next piece begins, and whether there
    /// is none.
    uploads: BTreeMap<u16, (usize, bool)>,
    /// How many of them were whole, and how many ended before.
    whole: usize,
    ended: usize,
}

fn types(object: u16, resource: u16) -> Option<ValueType> {
    match object {
        STORE => value_type(object, resource),
        _ => well_known_type(object, resource),
    }
}

/// What a resource of the store may hold.
fn contents(rng: &mut Rng, resource: u16) -> Contents {
    let value_type = value_type(STORE, resource);
    if !is_multiple(resource) {
        return Contents::Single(rng.value(value_type));
    }
    (0..rng.below(4))
        .map(|_| (rng.id(), rng.value(value_type)))
        .collect()
}

impl Store {
    /// Whether to do it: now, later, or not at all.
    fn decide(&mut self, request: &mut Request) -> Result<(), Error> {
        match self.rng.below(20) {
            0 if !self.is_slow => Err(error(&mut self.rng)),
            roll if self.is_slow || roll < 4 => {
                self.actions.push(request.later()?);
                Err(Error::Later)
            }
            _ => Ok(()),
        }
    }

    fn has_room(values: &Values) -> bool {
        values.values().all(|contents| match contents {
            Contents::Single(_) => true,
            Contents::Multiple(values) => values.len() <= MAX_RESOURCE_INSTANCES,
        })
    }

    /// The client promises that the values fit the definition.
    fn check(values: &Values) {
        for (id, contents) in values {
            let resource = RESOURCES.iter().find(|resource| resource.id == *id);
            let resource = resource.expect("a resource of the definition");
            let of_type = |value: &Value| value.value_type() == resource.value_type;
            let fits = match contents {
                Contents::Single(value) => !resource.multiple && of_type(value),
                Contents::Multiple(values) => resource.multiple && values.values().all(of_type),
            };
            assert!(fits, "{resource:?} is written {contents:?}");
            assert!(!matches!(id, 5 | 6 | 9), "{id} cannot be written");
        }
    }
}

fn error(rng: &mut Rng) -> Error {
    rng.pick(&[
        Error::Later,
        Error::BadRequest,
        Error::Unauthorized,
        Error::NotFound,
        Error::NotAllowed,
        Error::Internal,
        Error::Unavailable,
    ])
}

impl Object for Store {
    fn definition(&self) -> Definition<'_> {
        Definition::new(STORE, RESOURCES).multiple()
    }

    fn instances(&self) -> Vec<u16> {
        self.instances.keys().copied().collect()
    }

    fn has(&self, instance: u16, resource: u16) -> bool {
        let values = &self.instances[&instance];
        matches!(resource, 1 | 4 | 5 | 6 | 9 | LARGE) || values.contains_key(&resource)
    }

    fn read(
        &mut self,
        instance: u16,
        resource: u16,
        request: &mut Request<Contents>,
    ) -> Result<Contents, Error> {
        assert!(
            !matches!(resource, 4 | 9 | LARGE),
            "{resource} cannot be read"
        );
        match self.rng.below(60) {
            0 => return Err(error(&mut self.rng)),
            // Not of its type.
            1 => return Ok(contents(&mut self.rng, resource + 1)),
            2..5 => {
                self.reads.push((resource, request.later()?));
                return Err(Error::Later);
            }
            _ => {}
        }
        let held = self.instances[&instance].get(&resource).cloned();
        Ok(held.unwrap_or_else(|| contents(&mut self.rng, resource)))
    }

    fn write(&mut self, instance: u16, values: Values, request: &mut Request) -> Result<(), Error> {
        Self::check(&values);
        if !Self::has_room(&values) {
            return Err(Error::Unavailable);
        }
        let done = self.decide(request);
        if matches!(done, Ok(()) | Err(Error::Later)) {
            let held = self.instances.get_mut(&instance).expect("an instance");
            held.extend(values);
        }
        done
    }

    fn write_piece(
        &mut self,
        instance: u16,
        resource: u16,
        piece: Piece,
        request: &mut Request,
    ) -> Result<(), Error> {
        assert_eq!(resource, LARGE);
        assert!(self.instances.contains_key(&instance), "no {instance}");
        let before = self.uploads.get(&instance).copied();
        match before.filter(|(_, is_whole)| !is_whole) {
            Some((next, _)) => assert_eq!(piece.offset, next, "it is not the next"),
            None => assert_eq!(piece.offset, 0, "there is none before it"),
        }
        assert!(piece.offset == 0 || before.is_some_and(|(next, _)| next > 0));
        let next = piece.offset + piece.bytes.len();
        self.uploads.insert(instance, (next, piece.is_last));
        self.whole += usize::from(piece.is_last);
        self.decide(request)
    }

    fn write_ended(&mut self, instance: u16, resource: u16, _server: u16) {
        assert_eq!(resource, LARGE);
        let ended = self.uploads.remove(&instance);
        assert!(ended.is_some(), "nothing came of what ended");
        self.ended += 1;
    }

    fn can_write(&self, changes: &BTreeMap<u16, Values>, _server: u16) -> CanWrite {
        for (instance, values) in changes {
            assert!(self.instances.contains_key(instance), "no {instance}");
            Self::check(values);
        }
        if !changes.values().all(Self::has_room) {
            return CanWrite::No(Error::Unavailable);
        }
        // At times it says yes, and then refuses.
        match changes.values().map(BTreeMap::len).sum::<usize>() % 3 {
            0 => CanWrite::CannotTell,
            _ => CanWrite::Yes,
        }
    }

    fn replace(
        &mut self,
        instance: u16,
        values: Values,
        request: &mut Request,
    ) -> Result<(), Error> {
        self.instances
            .get_mut(&instance)
            .expect("an instance")
            .clear();
        self.write(instance, values, request)
    }

    fn execute(
        &mut self,
        _instance: u16,
        resource: u16,
        _arguments: &Arguments,
        request: &mut Request,
    ) -> Result<(), Error> {
        assert_eq!(resource, 9);
        self.decide(request)
    }

    fn create(
        &mut self,
        instances: BTreeMap<u16, Values>,
        request: &mut Request,
    ) -> Result<(), Error> {
        if self.instances.len() + instances.len() > MAX_INSTANCES {
            return Err(Error::Unavailable);
        }
        for (instance, values) in &instances {
            assert!(
                !self.instances.contains_key(instance),
                "{instance} is there"
            );
            assert!(values.contains_key(&1), "a mandatory resource is missing");
            Self::check(values);
        }
        let done = self.decide(request);
        if matches!(done, Ok(()) | Err(Error::Later)) {
            self.instances.extend(instances);
        }
        done
    }

    fn delete(&mut self, instance: u16, request: &mut Request) -> Result<(), Error> {
        let done = self.decide(request);
        if matches!(done, Ok(()) | Err(Error::Later)) {
            self.instances.remove(&instance).expect("an instance");
        }
        done
    }
}

/// The most that the values of the other objects take, as nodes.
const OTHERS: usize = 30 * 64;

/// What the values take, as nodes.
fn size(values: &Values) -> usize {
    let of = |value: &Value| match value {
        Value::String(text) | Value::CoreLink(text) => 64 + text.len(),
        Value::Opaque(bytes) => 64 + bytes.len(),
        _ => 64,
    };
    let contents = values.values().map(|contents| match contents {
        Contents::Single(value) => of(value),
        Contents::Multiple(values) => values.values().map(of).sum(),
    });
    contents.sum()
}

/// What the client runs with.
struct End {
    client: Client<Random>,
    objects: (Server, Device, Store),
}

/// The most memory for the values of what is observed, once.
const OBSERVED: usize = 64 * 1024;

/// The most memory held when all is done: what is empty, but keeps its room.
const LEFT: usize = 64 * 1024;

struct Sim {
    end: End,
    root: Option<AlternatePath>,
    /// The server's side.
    peer: Transfers,
    params: Params,
    link: Link,
    /// The requests that the client sent.
    outstanding: Outstanding,
    now: Duration,
    tokens: u64,
    /// What the server asked, by token.
    asked: HashMap<Vec<u8>, Packet>,
    /// The requests that observe, by token.
    observed: HashMap<Vec<u8>, Packet>,
    locations: usize,
    max_attribute_paths: usize,
    max_values: usize,
    max_waiting_requests: usize,
    /// How many times the values may be in one notification, and as they are now.
    max_reports: usize,
    /// The most memory for the values that are kept for observations.
    observations_limit: usize,
    started: usize,
}

const CLIENT: usize = 0;
const PEER: usize = 1;

fn run(case: &mut Case) {
    let started = memory();
    let rng = &mut case.rng;
    let mut config = Config::default();
    config.transfers = params(rng);
    config.retry.count = rng.below(4) as u32;
    config.retry.sequence_count = rng.below(3) as u32;
    config.server_instance = rng.below(3) as u16;
    config.alternate_path = rng.maybe(20, Rng::alternate_path);
    config.max_attribute_paths = rng.below(6);
    config.max_waiting_requests = rng.below(5);
    config.max_values = rng.pick(&[10, 100]);
    let (max_attribute_paths, max_values) = (config.max_attribute_paths, config.max_values);
    let max_waiting_requests = config.max_waiting_requests;
    config.max_observations = rng.below(5);
    config.max_composite_observations_size = rng.pick(&[0, 2048, 16 * 1024]);
    config.max_stored_notifications = rng.below(4);
    config.awake_time = Duration::from_secs(rng.pick(&[0, 5, 93]));
    config.fresh_within = rng
        .pick(&[None, Some(0), Some(10), Some(1000)])
        .map(Duration::from_secs);
    config.confirm_every = Duration::from_secs(rng.pick(&[0, 0, 100]));
    if rng.percent(50) {
        config = config.protected();
    }
    // Each has the values it was sent, those to send, and those that are stored.
    let copies = config.max_observations * (config.max_stored_notifications + 2);
    let observations_limit = copies * OBSERVED;
    let max_reports = config.max_stored_notifications + 2;
    let mut parameters = Register::new("device", 300);
    if rng.percent(30) {
        parameters.version = ProtocolVersion::V1_0;
    }
    parameters.apply(&update(rng));
    parameters.queue_mode |= rng.percent(40);
    let mut servers = Server::default();
    // With two and no Access Control object no server of a client of 1.0 has a right to anything.
    let is_alone = parameters.version == ProtocolVersion::V1_0 && rng.percent(90);
    for instance in 0..if is_alone { 1 } else { 2 } {
        let mut account = ServerInstance::new(101, 300);
        account.mute_send = rng.pick(&[None, Some(true), Some(false), Some(false), Some(false)]);
        servers.accounts.insert(instance, account);
    }
    let mut device = Device::default();
    device.clock = Some(|| 1_800_000_000);
    device.set_clock = Some(|_| Ok(()));
    let mut objects = (
        servers,
        device,
        Store {
            rng: Rng::new(rng.next()),
            instances: BTreeMap::from([(0, Values::new())]),
            reads: Vec::new(),
            actions: Vec::new(),
            is_slow: false,
            uploads: BTreeMap::new(),
            whole: 0,
            ended: 0,
        },
    );
    let root = config.alternate_path.clone();
    let peer_params = params(rng);
    let quality = rng.pick(&[
        Quality::Good,
        Quality::Poor,
        Quality::Hostile,
        Quality::Hostile,
    ]);
    let steps = rng.pick(&[50, 200, 200, 1000]);
    let transfers = config.transfers;
    let Ok(client) = Client::new(parameters, &mut objects, config, rng.source()) else {
        case.count("parameters refused");
        return;
    };
    let mut sim = Sim {
        end: End { client, objects },
        root,
        peer: Transfers::new(peer_params, rng.next() as u32),
        params: transfers,
        link: Link::new(quality),
        outstanding: Outstanding::default(),
        now: link::start(rng),
        tokens: 0,
        asked: HashMap::new(),
        observed: HashMap::new(),
        observations_limit,
        locations: 0,
        max_attribute_paths,
        max_values,
        max_waiting_requests,
        max_reports,
        started,
    };
    case.note(|| format!("{quality:?} {transfers:?} {peer_params:?} {:?}", sim.root));
    sim.end.client.register(sim.now);
    for _ in 0..steps {
        sim.step(case);
    }
    if case.rng.percent(80) {
        return sim.finish(case);
    }
    // The objects go on without it.
    let End {
        client,
        mut objects,
    } = sim.end;
    client.close(&mut objects);
    let mut uploads = objects.2.uploads.values();
    assert!(
        uploads.all(|(_, is_whole)| *is_whole),
        "an object still waits"
    );
}

impl Sim {
    fn step(&mut self, case: &mut Case) {
        let rng = &mut case.rng;
        match rng.below(20) {
            0..5 => {
                let request = self.request(&mut case.rng);
                self.ask(case, request);
            }
            5..7 => {
                let due = [self.end.client.poll_timeout(), self.peer.poll_timeout()];
                self.now = link::pass(rng, self.now, due.into_iter().flatten().min());
            }
            7 if rng.percent(30) => self.act(case),
            7 if rng.percent(40) => self.send_values(case),
            7 if rng.percent(40) => self.sleep(case),
            7 => {
                let path = self.path(rng);
                let End { client, objects } = &mut self.end;
                client.values_changed(path, objects, self.now);
            }
            8..10 => self.answer_later(case),
            _ => {
                if let Some((to, datagram)) = self.link.arrive(rng) {
                    self.receive(case, to, &datagram);
                }
            }
        }
        self.settle(case);
    }

    fn receive(&mut self, case: &mut Case, to: usize, datagram: &[u8]) {
        case.note(|| format!("{to} receives {} at {:?}", hex(datagram), self.now));
        if to == CLIENT {
            self.outstanding.received(datagram);
            let End { client, objects } = &mut self.end;
            // It may have the client read all there is and send that, with what it has stored of it.
            let held: usize = objects.2.instances.values().map(size).sum();
            let reports = 2 * self.max_reports * (held + OTHERS);
            let limit = link::receive_limit(&self.params, datagram.len());
            let limit = limit + 600 * self.max_values + reports;
            let now = self.now;
            case.within("memory to receive", limit, || {
                client.receive(datagram, objects, now);
            });
        } else {
            self.peer.receive(datagram, self.now);
        }
    }

    /// Something the application does.
    fn act(&mut self, case: &mut Case) {
        let action = case.rng.below(12);
        case.note(|| format!("the application does {action}"));
        let rng = &mut case.rng;
        let now = self.now;
        let End { client, objects } = &mut self.end;
        match action {
            0 => client.register(now),
            1 => client.deregister(now),
            2 | 3 => client.update(now),
            4 | 5 => {
                // Not every change can be sent.
                let _ = client.change(&update(rng), now);
            }
            6 => {
                let store = &mut objects.2.instances;
                let gone = store.keys().next().copied();
                gone.and_then(|instance| store.remove(&instance));
                client.objects_changed(objects, now);
            }
            7 => {
                let store = &mut objects.2.instances;
                if store.len() < MAX_INSTANCES {
                    store.entry(rng.id()).or_default();
                }
                client.objects_changed(objects, now);
            }
            8 => {
                let account = objects.0.accounts.get_mut(&0).expect("an account");
                account.lifetime = rng.pick(&[0, 1, 60, 300, 86400, u32::MAX]);
                account.disable_timeout = rng.pick(&[None, Some(0), Some(100), Some(u32::MAX)]);
                client.objects_changed(objects, now);
            }
            9 => {
                client.disconnected(now);
                self.outstanding.clear();
            }
            _ => self.reconnect(rng.next() as u32),
        }
    }

    /// The device sleeps as long as it may, if it may. Nothing arrives, and the client does not miss
    /// a time at which it had something to send.
    fn sleep(&mut self, case: &mut Case) {
        let Some(sleep) = self.end.client.may_sleep() else {
            return;
        };
        case.note(|| format!("it sleeps: {sleep:?}"));
        assert!(sleep.until.is_none_or(|until| until > sleep.from));
        self.link = Link::new(self.link.quality);
        let from = sleep.from.max(self.now);
        let until = sleep.until.unwrap_or(from + Duration::from_secs(100_000));
        assert!(until > self.now, "what is due was not done");
        for now in [from.max(until - Duration::from_nanos(1)), until] {
            assert_eq!(self.end.client.poll_transmit(self.now), None);
            self.now = now;
            let End { client, objects } = &mut self.end;
            client.handle_timeout(objects, now);
        }
        case.count("slept");
    }

    /// Sends values that the server did not ask for.
    fn send_values(&mut self, case: &mut Case) {
        let rng = &mut case.rng;
        let End { client, objects } = &mut self.end;
        let instances: Vec<_> = objects.2.instances.keys().copied().collect();
        let instance = match instances.is_empty() {
            true => rng.id(),
            false => rng.pick(&instances),
        };
        let mut nodes = rng.nodes(Path::Instance(STORE, instance), 4);
        if rng.percent(90) {
            // Those that can be read.
            nodes.retain(|node| {
                let (Path::Resource(.., resource) | Path::ResourceInstance(.., resource, _)) =
                    node.path
                else {
                    return false;
                };
                types_agree(&node.path) && !matches!(resource, 4 | 9 | LARGE)
            });
        }
        if rng.percent(20) {
            // A history, which is large.
            let path = Path::Resource(STORE, instance, 1);
            nodes = (0..rng.below(300))
                .map(|age| Node::new(path, 1.into()).with_age(Duration::from_secs(age as u64)))
                .collect();
        }
        let format = rng.pick(&FORMATS);
        if client
            .send_values(&nodes, format, objects, self.now)
            .is_ok()
        {
            case.count("values sent");
        }
    }

    /// A new connection, to a server that knows nothing of the one before.
    fn reconnect(&mut self, seed: u32) {
        self.peer = Transfers::new(self.params, seed);
        self.link = Link::new(self.link.quality);
        self.asked.clear();
        self.observed.clear();
        self.end.client.reconnected(self.now);
        self.outstanding.clear();
    }

    fn answer_later(&mut self, case: &mut Case) {
        let rng = &mut case.rng;
        let End { client, objects } = &mut self.end;
        let refuse = rng.percent(20);
        let store = &mut objects.2;
        let (reads, actions) = (store.reads.len(), store.actions.len());
        if reads > 0 && (actions == 0 || rng.percent(50)) {
            let (resource, ticket) = store.reads.swap_remove(rng.below(reads));
            let result = match refuse {
                true => Err(error(rng)),
                false => Ok(contents(rng, resource)),
            };
            client.answer(ticket, result, objects, self.now);
        } else if actions > 0 {
            let ticket = store.actions.swap_remove(rng.below(actions));
            let result = if refuse { Err(error(rng)) } else { Ok(()) };
            client.answer(ticket, result, objects, self.now);
        } else {
            return;
        }
        case.count("answered later");
    }

    /// The path of something that the client has, or nearly.
    fn path(&self, rng: &mut Rng) -> Path {
        let (object, instance, resource) = self.ids(rng);
        match rng.below(10) {
            0 | 1 => Path::Object(object),
            2..5 => Path::Instance(object, instance),
            5..9 => Path::Resource(object, instance, resource),
            _ => Path::ResourceInstance(object, instance, resource, rng.id()),
        }
    }

    fn ids(&self, rng: &mut Rng) -> (u16, u16, u16) {
        let object = rng.pick(&[STORE, STORE, STORE, STORE, 1, 3, 0, 9]);
        let instances: Vec<_> = self.end.objects.2.instances.keys().copied().collect();
        let instance = match rng.percent(80) {
            true if object == STORE && !instances.is_empty() => rng.pick(&instances),
            true => 0,
            false => rng.id(),
        };
        let resource = match rng.percent(70) {
            true => RESOURCES[rng.below(RESOURCES.len())].id,
            false => rng.id(),
        };
        (object, instance, resource)
    }

    /// A request that a server may send, or nearly.
    fn request(&self, rng: &mut Rng) -> Packet {
        let path = self.path(rng);
        let (object, instance, _) = self.ids(rng);
        let mut request = match rng.below(23) {
            0..4 => {
                let mut request = rng.request(RequestType::Get, path);
                if rng.percent(60) {
                    let format = rng.pick(&FORMATS).content_format();
                    set(&mut request, CoapOption::Accept, format);
                }
                if rng.percent(60) {
                    observe::set_action(&mut request, Action::Register);
                }
                request
            }
            4 if rng.percent(60) => {
                // More than the client takes at once. Some are cut off or have too much.
                let path = Path::Resource(object, instance, LARGE);
                let mut request = rng.request(RequestType::Put, path);
                let format = rng.pick(&[DataFormat::Opaque, DataFormat::Tlv]);
                let value = Value::Opaque(vec![7; rng.below(9000)]);
                let payload = format.encode(path, None, &[Node::new(path, value)]);
                request.payload = payload.expect("a value of its type");
                if rng.percent(20) {
                    let length = rng.below(9000);
                    request.payload.resize(length, 7);
                }
                set(
                    &mut request,
                    CoapOption::ContentFormat,
                    format.content_format(),
                );
                request
            }
            4 => {
                // In blocks, and by chance more than the client takes.
                let path = Path::Resource(object, instance, 10);
                let mut request = rng.request(RequestType::Put, path);
                set(&mut request, CoapOption::ContentFormat, 0);
                request.payload = vec![b'a'; rng.below(9000)];
                request
            }
            5..7 => {
                let mut request = rng.request(RequestType::Get, path);
                set(&mut request, CoapOption::Accept, 40);
                request
            }
            7 | 8 => self.write(rng, RequestType::Put, path),
            9 | 10 => self.write(rng, RequestType::Post, Path::Instance(object, instance)),
            11 | 12 => self.write(rng, RequestType::Post, Path::Object(object)),
            13 | 14 => {
                let resource = match object {
                    1 => rng.pick(&[4, 8, 9]),
                    3 => rng.pick(&[4, 5, 12]),
                    _ => 9,
                };
                let path = Path::Resource(object, instance, resource);
                let mut request = rng.request(RequestType::Post, path);
                if rng.percent(40) {
                    set(&mut request, CoapOption::ContentFormat, 0);
                    request.payload = argument_text(rng).into_bytes();
                }
                request
            }
            15 | 16 => {
                let mut request = rng.request(RequestType::Put, path);
                // Those that do not fit together are not written.
                let _ = attribute_changes(rng).write(&mut request);
                request
            }
            17 => rng.request(RequestType::Delete, Path::Instance(object, instance)),
            18 => {
                // The lifetime, which the client acts on.
                let path = Path::Resource(1, instance, 1);
                let mut request = rng.request(RequestType::Put, path);
                set(&mut request, CoapOption::ContentFormat, 0);
                request.payload = rng.pick(&["0", "1", "100", "4294967295", "-1"]).into();
                request
            }
            19 | 20 => self.composite_read(rng),
            21 => self.composite_write(rng),
            _ => any_request(rng),
        };
        self.to_root(&mut request);
        request
    }

    fn composite_read(&self, rng: &mut Rng) -> Packet {
        let format = rng.pick(&[DataFormat::SenmlCbor, DataFormat::SenmlJson]);
        let mut paths: Vec<_> = (0..rng.below(6)).map(|_| self.path(rng)).collect();
        if rng.percent(5) {
            paths.push(Path::Root);
        }
        if rng.percent(3) {
            // More than it takes, by chance.
            let path = self.path(rng);
            paths = vec![path; rng.pick(&[90, 400])];
        }
        let mut payload = format
            .encode_paths(self.root.as_ref(), &paths)
            .expect("the paths are valid");
        if rng.percent(10) {
            rng.mutate(&mut payload, &[]);
        }
        let mut request = rng.request(RequestType::Fetch, Path::Root);
        set(
            &mut request,
            CoapOption::ContentFormat,
            format.content_format(),
        );
        request.payload = payload;
        if rng.percent(40) {
            let format = rng.pick(&FORMATS).content_format();
            set(&mut request, CoapOption::Accept, format);
        }
        if rng.percent(40) {
            observe::set_action(&mut request, Action::Register);
        }
        request
    }

    fn composite_write(&self, rng: &mut Rng) -> Packet {
        let format = rng.pick(&[DataFormat::SenmlCbor, DataFormat::SenmlJson]);
        let instances: Vec<_> = self.end.objects.2.instances.keys().copied().collect();
        let mut nodes = Vec::new();
        for _ in 0..rng.below(5) {
            let instance = match instances.is_empty() || rng.percent(3) {
                true => rng.id(),
                false => rng.pick(&instances),
            };
            let resource = rng.pick(&[0, 1, 2, 3, 8, 10, 15]);
            let path = match is_multiple(resource) {
                true => Path::ResourceInstance(STORE, instance, resource, rng.id()),
                false => Path::Resource(STORE, instance, resource),
            };
            nodes.push(Node::new(path, rng.value(value_type(STORE, resource))));
        }
        if rng.percent(40) {
            let path = Path::Resource(3, 0, 14);
            let offset = match rng.percent(50) {
                true => "+01:00".into(),
                false => rng.text(40),
            };
            nodes.push(Node::new(path, Value::String(offset)));
        }
        if rng.percent(10) {
            let path = self.path(rng);
            nodes.extend(rng.nodes(path, 2));
        }
        let payload = format.encode(Path::Root, self.root.as_ref(), &distinct(nodes));
        let mut request = rng.request(RequestType::IPatch, Path::Root);
        set(
            &mut request,
            CoapOption::ContentFormat,
            format.content_format(),
        );
        // It fails for a number that is not finite.
        request.payload = payload.unwrap_or_default();
        if rng.percent(10) {
            rng.mutate(&mut request.payload, &[]);
        }
        if rng.percent(3) {
            request.payload = rng.repeated(format, Path::Object(STORE), 6000);
        }
        request
    }

    /// Has a request go to where the client has its objects.
    fn to_root(&self, request: &mut Packet) {
        if let Some(root) = &self.root {
            let segments = root.as_str().split('/').skip(1).map(|text| text.into());
            let path = request.get_option(CoapOption::UriPath).cloned();
            let path = segments.chain(path.into_iter().flatten()).collect();
            request.set_option(CoapOption::UriPath, path);
        }
    }

    fn write(&self, rng: &mut Rng, method: RequestType, path: Path) -> Packet {
        let mut request = rng.request(method, path);
        let format = rng.pick(&FORMATS);
        let mut base = path;
        if let (Path::Object(object), true) = (path, rng.percent(30)) {
            // It leaves the choice of the instance to the client.
            base = Path::Instance(object, 0);
        }
        // One of the many that may be tried has values for the format, and all that is mandatory.
        for _ in 0..8 {
            let mut nodes = rng.nodes(base, 4);
            nodes.retain(|node| types_agree(&node.path));
            if let Ok(payload) = format.encode(base, self.root.as_ref(), &nodes) {
                request.payload = payload;
                if !nodes.is_empty() {
                    break;
                }
            }
        }
        if matches!(path, Path::Object(_)) && rng.percent(70) {
            let instance = rng.id();
            let nodes: Vec<_> = [1, 2, 10]
                .map(|resource| {
                    let path = Path::Resource(STORE, instance, resource);
                    Node::new(path, rng.value(value_type(STORE, resource)))
                })
                .into();
            let format = rng.pick(&[
                DataFormat::Tlv,
                DataFormat::SenmlCbor,
                DataFormat::SenmlJson,
            ]);
            let payload = format.encode(path, self.root.as_ref(), &nodes);
            request.payload = payload.unwrap_or_default();
            set(
                &mut request,
                CoapOption::ContentFormat,
                format.content_format(),
            );
        } else {
            set(
                &mut request,
                CoapOption::ContentFormat,
                format.content_format(),
            );
        }
        if rng.percent(20) {
            rng.mutate(&mut request.payload, &[]);
        }
        if rng.percent(3) {
            request.payload = rng.repeated(format, path, 6000);
            set(
                &mut request,
                CoapOption::ContentFormat,
                format.content_format(),
            );
        }
        request
    }

    fn ask(&mut self, case: &mut Case, mut request: Packet) {
        self.tokens += 1;
        request.set_token(self.tokens.to_be_bytes().to_vec());
        if case.rng.percent(10) {
            request.header.set_type(MessageType::NonConfirmable);
        }
        // Without its payload, which nothing looks at again.
        let mut asked = request.clone();
        if self.peer.send(request).is_ok() {
            asked.payload = Vec::new();
            self.asked.insert(asked.get_token().to_vec(), asked);
        }
        if self.asked.len() > 8 {
            // The server gives up on some.
            for token in self.asked.keys().cloned().collect::<Vec<_>>() {
                self.peer.forget(&token);
            }
            self.asked.clear();
        }
        if self.observed.len() > 4 {
            // It rejects the next notification of each.
            for (token, _) in self.observed.drain() {
                self.peer.take_observation(&token);
            }
        }
    }

    fn settle(&mut self, case: &mut Case) {
        while let Some(event) = self.peer.poll_event() {
            match event {
                blockwise::Event::Request(request) => self.serve(case, &request),
                blockwise::Event::Response(response) => {
                    let token = response.get_token();
                    if response.get_option(CoapOption::Observe).is_some()
                        && let Some(request) = self.asked.get(token)
                    {
                        self.observed.insert(token.to_vec(), request.clone());
                    }
                    self.check(case, &response);
                }
                blockwise::Event::Notification(notification) => {
                    let token = notification.get_token();
                    if let Some(request) = self.observed.get(token) {
                        case.count("notified");
                        self.asked.insert(token.to_vec(), request.clone());
                        self.check(case, &notification);
                    }
                }
                _ => {}
            }
        }
        let now = self.now;
        let link = &mut self.link;
        let outstanding = &mut self.outstanding;
        let nstart = self.params.exchange.nstart;
        link::settle(
            case,
            &mut self.end,
            now,
            |end| end.client.poll_timeout(),
            |end| end.client.handle_timeout(&mut end.objects, now),
            |case, end| {
                while let Some(datagram) = end.client.poll_transmit(now) {
                    outstanding.sent(case, &datagram, nstart, now);
                    link.send(&mut case.rng, PEER, datagram);
                }
            },
        );
        link::settle(
            case,
            &mut self.peer,
            now,
            Transfers::poll_timeout,
            |peer| peer.handle_timeout(now),
            |case, peer| {
                while let Some(datagram) = peer.poll_transmit(now) {
                    link.send(&mut case.rng, CLIENT, datagram);
                }
            },
        );
        while let Some(event) = self.end.client.poll_event() {
            case.note(|| format!("{event:?}"));
            case.count(match event {
                Event::Registered => "registered",
                Event::Updated => "updated",
                Event::Written(_) => "written",
                Event::Executed(_) => "executed",
                Event::Created(_) => "created",
                Event::Deleted(_) => "deleted",
                Event::Disabled { .. } => "disabled",
                Event::Observed(_) => "observed",
                Event::Notified { .. } => "notifications acknowledged",
                Event::ObservationEnded(_) => "observations ended",
                Event::CompositeObserved { .. } => "observed together",
                Event::CompositeNotified { .. } => "notified together",
                Event::CompositeObservationEnded { .. } => "observations together ended",
                Event::Sent => "values taken",
                Event::SendFailed(_) => "values not taken",
                _ => "other events",
            });
        }
        let limit = transfers_limit(&self.params) + self.observations_limit + 128 * 1024;
        case.check_memory("memory", memory().saturating_sub(self.started), limit);
        let store = &mut self.end.objects.2;
        for _ in 0..std::mem::take(&mut store.whole) {
            case.count("written in pieces");
        }
        for _ in 0..std::mem::take(&mut store.ended) {
            case.count("pieces that ended");
        }
        // What is left of requests that the client gave up on.
        store.reads.truncate(20);
        store.actions.truncate(20);
    }

    /// Answers a request of the client, mostly as a server does.
    fn serve(&mut self, case: &mut Case, request: &Packet) {
        let rng = &mut case.rng;
        let good = self.link.quality == Quality::Good || rng.percent(85);
        let segments = request.get_option(CoapOption::UriPath);
        let is_send = segments.is_some_and(|path| path.iter().eq([b"dp"]));
        let segments = segments.map_or(0, |segments| segments.len());
        if is_send && self.link.quality != Quality::Hostile {
            let format = request.get_first_option(CoapOption::ContentFormat);
            let format = format.expect("a format").iter();
            let format = format.fold(0, |number, byte| number << 8 | u16::from(*byte));
            let format = DataFormat::from_content_format(format).expect("a format there is");
            let options = DecodeOptions::default().with_root(self.root.as_ref());
            let nodes = format.decode(Path::Root, &request.payload, options, types);
            assert!(nodes.is_ok(), "{nodes:?}: {}", hex(&request.payload));
        }
        let mut response = Packet::new();
        response.header.code = MessageClass::Response(match request.header.code {
            _ if !good => rng.pick(&[
                ResponseType::Created,
                ResponseType::Changed,
                ResponseType::NotFound,
                ResponseType::BadRequest,
                ResponseType::ServiceUnavailable,
            ]),
            MessageClass::Request(RequestType::Post) if segments == 1 && !is_send => {
                ResponseType::Created
            }
            MessageClass::Request(RequestType::Post) => ResponseType::Changed,
            MessageClass::Request(RequestType::Delete) => ResponseType::Deleted,
            _ => ResponseType::BadRequest,
        });
        if !good && rng.percent(20) {
            response.header.code = MessageClass::Response(ResponseType::Unauthorized);
            response.add_option(ECHO, rng.bytes(50));
        }
        if good && segments == 1 && !is_send {
            self.locations += 1;
            for segment in ["rd".to_owned(), self.locations.to_string()] {
                response.add_option(CoapOption::LocationPath, segment.into());
            }
        } else if !good && rng.percent(50) {
            for _ in 0..rng.below(4) {
                let limit = rng.pick(&[4, 300]);
                response.add_option(CoapOption::LocationPath, rng.bytes(limit));
            }
        }
        if good || rng.percent(70) {
            // It fails when the client takes no more, as if it were lost.
            let _ = self.peer.respond(request, response);
        }
    }

    /// Checks that what the client answers can be read.
    fn check(&mut self, case: &mut Case, response: &Packet) {
        let Some(request) = self.asked.remove(response.get_token()) else {
            return;
        };
        if self.link.quality == Quality::Hostile {
            return;
        }
        let MessageClass::Response(code) = response.header.code else {
            panic!("{:?} is no response", response.header.code);
        };
        if u8::from(response.header.code) >= 128 {
            return case.count("refused");
        }
        if code != ResponseType::Content {
            let has_query = request.get_option(CoapOption::UriQuery).is_some();
            if has_query && code == ResponseType::Changed {
                case.count("attributes written");
            }
            if request.header.code == MessageClass::Request(RequestType::IPatch) {
                case.count("written together");
            }
            return;
        }
        let root = self.root.as_ref().map_or("", AlternatePath::as_str);
        let segments = request.get_option(CoapOption::UriPath);
        let segments = segments.into_iter().flatten();
        let path: String = segments
            .map(|segment| format!("/{}", String::from_utf8_lossy(segment)))
            .collect();
        let path = path.strip_prefix(root).expect("the alternate path");
        let path: Path = match path {
            "" => Path::Root,
            path => path.parse().expect("a path"),
        };
        let format = response.get_first_option(CoapOption::ContentFormat);
        let format = format.expect("a format").iter();
        let format = format.fold(0, |number, byte| number << 8 | u16::from(*byte));
        if format == 40 {
            let text = String::from_utf8(response.payload.clone()).expect("text");
            let links = discover::decode(&text, DecodeOptions::default());
            assert!(links.is_ok(), "{links:?}: {text}");
            case.count("discovered");
        } else {
            let format = DataFormat::from_content_format(format).expect("a format there is");
            let nodes = {
                let options = DecodeOptions::default().with_root(self.root.as_ref());
                format.decode(path, &response.payload, options, types)
            };
            // Without a value it is no list, as that has at least one.
            let has_none = format != DataFormat::Text && response.payload.is_empty();
            assert!(
                nodes.is_ok() || has_none,
                "{nodes:?} of {path}: {}",
                hex(&response.payload)
            );
            case.count(match path {
                Path::Root => "read together",
                _ => "read",
            });
        }
    }

    /// Whatever came before, the client registers with a server that answers, does what that
    /// asks, and in the end holds nothing.
    fn finish(&mut self, case: &mut Case) {
        case.note(|| "the network works from now on".to_owned());
        self.link.quality = Quality::Good;
        self.reconnect(1);
        // The only server may read in each version.
        (self.end.objects.0.accounts).retain(|instance, _| *instance == 0);
        let store = &mut self.end.objects.2;
        store.reads.clear();
        store.actions.clear();
        store.instances.entry(0).or_default();
        self.end.client.register(self.now);
        self.exchange(case);
        assert!(self.end.client.is_registered(), "it cannot register");

        let path = Path::Resource(3, 0, 16);
        let mut request = case.rng.request(RequestType::Get, path);
        self.to_root(&mut request);
        self.ask(case, request);
        let before = case.counted("read");
        self.exchange(case);
        assert_eq!(case.counted("read"), before + 1, "it does not answer");

        // At more paths than may have attributes.
        let before = case.counted("attributes written");
        for path in ["/1", "/3", "/3/0", "/3/0/11", "/3/0/16", "/5"] {
            let path = path.parse().expect("a path");
            let mut request = case.rng.request(RequestType::Put, path);
            request.add_option(CoapOption::UriQuery, "pmin=1".into());
            self.to_root(&mut request);
            self.ask(case, request);
            self.exchange(case);
        }
        let written = case.counted("attributes written") - before;
        assert!(
            written <= self.max_attribute_paths as u64,
            "too many attributes"
        );
        if written > 0 {
            case.count("attributes at the limit");
        }

        // More that are answered later than may wait.
        self.end.objects.2.is_slow = true;
        for _ in 0..6 {
            let path = Path::Resource(STORE, 0, 9);
            let mut request = case.rng.request(RequestType::Post, path);
            self.to_root(&mut request);
            self.ask(case, request);
            self.exchange(case);
        }
        let End { client, objects } = &mut self.end;
        let waiting = std::mem::take(&mut objects.2.actions);
        assert!(waiting.len() <= self.max_waiting_requests, "too many wait");
        if !waiting.is_empty() {
            case.count("waiting at the limit");
        }
        for ticket in waiting {
            client.answer(ticket, Ok(()), objects, self.now);
        }
        self.exchange(case);

        self.end.client.deregister(self.now);
        self.exchange(case);
        assert!(!self.end.client.is_registered(), "it is still registered");
        for _ in 0..10 {
            self.now += Duration::from_secs(100);
            self.exchange(case);
        }
        assert_eq!(self.end.client.poll_timeout(), None, "something is left");
        let mut uploads = self.end.objects.2.uploads.values();
        assert!(
            uploads.all(|(_, is_whole)| *is_whole),
            "an object still waits"
        );
        let held = memory().saturating_sub(self.started);
        case.check_memory("memory left", held, LEFT);
    }

    /// Passes datagrams until there are none.
    fn exchange(&mut self, case: &mut Case) {
        for _ in 0..1000 {
            self.settle(case);
            let Some((to, datagram)) = self.link.arrive(&mut case.rng) else {
                return;
            };
            self.receive(case, to, &datagram);
        }
        panic!("the messages do not end");
    }
}

/// Whether the values that are made for this path are of the type it has.
fn types_agree(path: &Path) -> bool {
    match *path {
        Path::Resource(object, _, resource) | Path::ResourceInstance(object, _, resource, _) => {
            types(object, resource) == value_type(object, resource)
        }
        _ => true,
    }
}
