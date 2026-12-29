//! A bootstrap server and a device that it configures, with others that send both anything. Half of the
//! devices have the protections. The others also give it their firmware and an object of the application.

use std::{
    cell::Cell,
    collections::{BTreeMap, BTreeSet},
    rc::Rc,
    time::Duration,
};

use lwm2m_client::{
    CanWrite, Contents, Definition, Error, Object, Objects as _, Piece, Request, Resource, Values,
    bootstrap::{self, Bootstrap, Change, Changes},
    firmware::{Firmware, FirmwareUpdate, Progress, Protocol, State, Work},
    objects::{
        AccessControl, AccessControlInstance, AccessRights, ConnectivityMonitoring,
        ConnectivityStatistics, Device, Location, NetworkBearer, Position, Security,
        SecurityAccount, Server, ServerInstance,
    },
};
use lwm2m_core::{
    blockwise::{ECHO, Transfers},
    bootstrap::{BOOTSTRAP_PATH, BootstrapRequest, Credentials},
    coap::{CoapOption, MessageClass, MessageType, Packet, RequestType, ResponseType},
    data::{DataFormat, Node, Value, ValueType},
    discover,
    path::Path,
};
use lwm2m_server::{
    AnyNameFromAnywhere, Refusal,
    bootstrap::{
        self as server, Answers, BootstrapServer, Configuration, Event as ServerEvent, Provider,
    },
};

use crate::{
    Target,
    case::{Case, memory},
    data::hex,
    link::{
        self, Link, Outstanding, Quality, any_request, fresh_within, params, set, transfers_limit,
    },
    rng::{Random, Rng},
};

pub const TARGET: Target = Target {
    name: "bootstrap",
    run,
    cases: 20_000,
    reaches: &[
        "started",
        "finished",
        "inconsistent",
        "failed",
        "server started",
        "server finished",
        "server failed",
        "started by the server",
        "accepted from the server",
        "asked",
        "refused after answers",
        "sessions at the limit",
        "abandoned",
        "answers",
        "timeouts",
        "asked to show that it is new",
        "written in a flood",
        "an object with one instance written",
        "an object with one instance deleted",
        "an object of the application changed",
        "a package stored",
        "a download begun",
        "left without rights",
        "purged its account",
        "a first change waited",
    ],
};

/// The address of the device at the server.
const DEVICE: usize = 0;
/// Where a datagram goes: to the device, to the server from it, and to the one that asks the
/// device anything.
const TO_DEVICE: usize = 0;
const TO_SERVER: usize = 1;

/// The most memory held when all is done: what is empty, but keeps its room.
const LEFT: usize = 64 * 1024;

/// Gives by chance anything, or without any an account.
struct Chance {
    /// What the server is told to take at most.
    max_values: usize,
    choices: Option<Rng>,
    /// How many times a device has answered all it was asked.
    answered: Rc<Cell<usize>>,
}

impl Provider<usize> for Chance {
    fn configuration(&mut self, _: &usize, _: &BootstrapRequest) -> Result<Configuration, Refusal> {
        match &mut self.choices {
            Some(choices) => match choices.below(20) {
                0 => Err(Refusal::Forbidden),
                _ => Ok(configuration(choices)),
            },
            None => {
                let account = server::Account::new(101, "coap://example.com", Credentials::None);
                Ok(Configuration::new()
                    .discover(Path::Root)
                    .read(Path::Object(1))
                    .delete(Path::Object(1))
                    .server(&account))
            }
        }
    }

    fn answered(
        &mut self,
        _: &usize,
        _: &BootstrapRequest,
        answers: &Answers,
    ) -> Result<Configuration, Refusal> {
        self.answered.update(|times| times + 1);
        assert!(answers.links.len() + answers.nodes.len() <= self.max_values);
        match &mut self.choices {
            Some(choices) => match choices.below(20) {
                0 => Err(Refusal::Forbidden),
                _ => Ok(configuration(choices)),
            },
            None => Ok(Configuration::new()),
        }
    }
}

/// How many links and values the server takes from a device.
const MAX_ANSWERS: usize = 100;

type Objects = (
    Security,
    Server,
    Device,
    AccessControl,
    ConnectivityMonitoring,
    Location,
    ConnectivityStatistics,
    FirmwareUpdate<Asked>,
    Notes,
);

/// Firmware that says what it was asked to do. No bootstrap may do anything with that of a device with
/// protections.
#[derive(Default)]
struct Asked {
    is_protected: bool,
    stored: usize,
    fetched: usize,
}

impl Firmware for Asked {
    fn store(&mut self, _: Piece, _: Work) -> Progress {
        assert!(!self.is_protected, "a bootstrap stores a package");
        self.stored += 1;
        Progress::Done
    }

    fn fetch(&mut self, _: &str, _: Work) -> Progress {
        assert!(!self.is_protected, "a bootstrap fetches a package");
        self.fetched += 1;
        Progress::Later
    }

    fn install(&mut self, _: Work) -> Progress {
        panic!("a bootstrap installs a package");
    }
}

/// Texts of an application that has written nothing for a bootstrap server.
#[derive(Clone, Default, PartialEq)]
struct Notes(BTreeMap<u16, Values>);

const NOTES: u16 = 3400;
const MAX_NOTES: usize = 10;

impl Object for Notes {
    fn definition(&self) -> Definition<'_> {
        const RESOURCES: &[Resource] = &[
            Resource::read_write(0, ValueType::String).mandatory(),
            Resource::read_write(1, ValueType::Integer),
            Resource::read(2, ValueType::Integer).mandatory(),
        ];
        Definition::new(NOTES, RESOURCES).multiple()
    }

    fn instances(&self) -> Vec<u16> {
        self.0.keys().copied().collect()
    }

    fn has(&self, instance: u16, resource: u16) -> bool {
        resource == 2 || self.0[&instance].contains_key(&resource)
    }

    fn read(
        &mut self,
        instance: u16,
        resource: u16,
        _: &mut Request<Contents>,
    ) -> Result<Contents, Error> {
        match resource {
            2 => Ok(1.into()),
            _ => Ok(self.0[&instance][&resource].clone()),
        }
    }

    fn write(&mut self, instance: u16, values: Values, _: &mut Request) -> Result<(), Error> {
        assert!(!values.contains_key(&2), "it is for the device to say");
        self.0
            .get_mut(&instance)
            .expect("it is there")
            .extend(values);
        Ok(())
    }

    fn can_write(&self, values: &BTreeMap<u16, Values>, _: u16) -> CanWrite {
        match values.values().any(|values| values.len() > 1) {
            true => CanWrite::No(Error::BadRequest),
            false => CanWrite::Yes,
        }
    }

    fn create(&mut self, new: BTreeMap<u16, Values>, _: &mut Request) -> Result<(), Error> {
        assert!(new.values().all(|values| values.contains_key(&0)));
        if self.0.len() + new.len() > MAX_NOTES {
            return Err(Error::Internal);
        }
        self.0.extend(new);
        Ok(())
    }

    fn delete(&mut self, instance: u16, _: &mut Request) -> Result<(), Error> {
        self.0.remove(&instance).expect("it is there");
        Ok(())
    }
}

/// What the other objects have.
#[derive(PartialEq)]
struct Held {
    device: String,
    network: ConnectivityMonitoring,
    location: Location,
    statistics: ConnectivityStatistics,
    firmware: (State, bool),
    notes: Notes,
}

impl Held {
    fn of(objects: &Objects) -> Self {
        Self {
            device: format!("{:?}", objects.2),
            network: objects.4.clone(),
            location: objects.5.clone(),
            statistics: objects.6.clone(),
            firmware: (objects.7.state(), objects.7.is_deleted),
            notes: objects.8.clone(),
        }
    }
}

struct End {
    bootstrap: Bootstrap<Random>,
    objects: Objects,
}

struct Sim {
    device: End,
    /// The accounts as they were when the last bootstrap finished.
    accounts: (Security, Server, AccessControl),
    held: Held,
    server: BootstrapServer<usize, Random, Chance, AnyNameFromAnywhere>,
    answered: Rc<Cell<usize>>,
    /// What asks the device in the place of the server.
    other: Transfers,
    link: Link,
    /// The requests that the device sent, and those that the server sent it.
    outstanding: [Outstanding; 2],
    /// How many may be.
    nstart: [usize; 2],
    now: Duration,
    tokens: u64,
    /// How many sessions the server says there are at each address.
    sessions: BTreeMap<usize, usize>,
    limit: usize,
    server_config: server::Config,
    /// The most memory for the device to receive a datagram.
    to_receive: usize,
    started: usize,
    /// What may leave the device without rights.
    asked_for: AskedFor,
    is_protected: bool,
    /// Whether the device has sent a Bootstrap-Request since the last bootstrap began.
    asks: bool,
    /// Until when an object may still answer what another server has asked.
    open_until: Option<Duration>,
}

fn credentials(rng: &mut Rng) -> Credentials {
    let mut part = || {
        let limit = rng.pick(&[30, 600]);
        rng.bytes(limit)
    };
    let parts = [part(), part(), part()];
    let [public, server, secret] = parts;
    let mode = rng.below(4) as i64;
    Credentials::from_resources(mode, public, server, secret).unwrap_or(Credentials::None)
}

/// Something for one of the objects with one instance, mostly of its type and in its range.
fn written(rng: &mut Rng) -> (Path, Vec<Node>) {
    let mut objects = (
        Device::default(),
        ConnectivityMonitoring::new(NetworkBearer::Wlan, -50),
        Location::default(),
        ConnectivityStatistics::default(),
        FirmwareUpdate::new(Asked::default()),
        Notes::default(),
    );
    let index = rng.pick(&[0, 1, 2, 3, 4, 5]);
    let object = objects.get(index).expect("there are six");
    let definition = object.definition();
    let id = match definition.multiple {
        true => rng.below(12) as u16,
        false => 0,
    };
    let instance = Path::Instance(definition.id, id);
    let one = match definition.id {
        // The package or its address: of the others few can be written.
        5 if rng.percent(80) => Some(definition.resources[rng.below(2)]),
        _ => rng.percent(30).then(|| rng.pick(definition.resources)),
    };
    let mut nodes = Vec::new();
    for resource in definition.resources {
        let is_left_out = match one {
            Some(one) => one.id != resource.id,
            None => !resource.mandatory && rng.percent(60),
        };
        if is_left_out {
            continue;
        }
        let value = match resource.value_type {
            _ if rng.percent(3) => rng.value(resource.value_type),
            Some(ValueType::Integer) => Value::Integer(rng.below(8) as i64),
            Some(ValueType::Float) => Value::Float(rng.below(90) as f64),
            // Where to get a package, as another text is refused.
            Some(ValueType::String) if definition.id == 5 => "coap://example.com/a".into(),
            Some(ValueType::String) => Value::String("U".to_owned()),
            other => rng.value(other),
        };
        let path = Path::Resource(definition.id, id, resource.id);
        let path = match resource.multiple {
            true => rng.below_path(path, 4),
            false => path,
        };
        nodes.push(Node::new(path, value));
    }
    let path = one.map(|one| Path::Resource(definition.id, id, one.id));
    (path.unwrap_or(instance), nodes)
}

/// What the server gives a device: mostly a server or two, and by chance what makes no sense.
fn configuration(rng: &mut Rng) -> Configuration {
    let mut configuration = Configuration::new();
    if rng.percent(60) {
        let path = rng.pick(&[
            Path::Root,
            Path::Object(0),
            Path::Object(1),
            Path::Object(9),
        ]);
        configuration = configuration.delete(path);
    }
    if rng.percent(30) {
        let path = rng.pick(&[
            Path::Root,
            Path::Object(0),
            Path::Object(1),
            Path::Object(9),
        ]);
        configuration = configuration.discover(path);
    }
    if rng.percent(20) {
        let path = rng.pick(&[Path::Object(1), Path::Instance(1, 1), Path::Object(2)]);
        configuration = configuration.read(path);
    }
    for _ in 0..rng.pick(&[0, 1, 1, 1, 2]) {
        let id = rng.pick(&[1, 1, 2, 101, 0]);
        let mut account = server::Account::new(id, "coap://example.com", credentials(rng));
        account.instance = rng.pick(&[0, 1, 1, 2, 3]);
        account.lifetime = rng.pick(&[0, 300, u32::MAX]);
        configuration = configuration.server(&account);
    }
    if rng.percent(20) {
        let path = rng.path();
        configuration = configuration.write(path, rng.nodes(path, 3));
    }
    if rng.percent(40) {
        let (path, nodes) = written(rng);
        configuration = configuration.write(path, nodes);
    }
    if rng.percent(20) {
        // To change one that is there.
        let path = Path::Resource(1, rng.pick(&[0, 1]), rng.pick(&[0, 1, 7]));
        let number = rng.number() as i64;
        configuration = configuration.write(path, [Node::new(path, Value::Integer(number))]);
    }
    if rng.percent(30) {
        configuration = configuration.with_format(rng.pick(&[
            DataFormat::Tlv,
            DataFormat::SenmlCbor,
            DataFormat::SenmlJson,
        ]));
    }
    configuration
}

fn run(case: &mut Case) {
    if case.rng.percent(5) {
        return flood(case);
    }
    let started = memory();
    let rng = &mut case.rng;
    let mut config = bootstrap::Config::default();
    config.transfers = params(rng);
    config.retry.count = rng.below(4) as u32;
    config.max_configuration_size = rng.pick(&[1000, 10_000]);
    config.max_values = rng.pick(&[100, 300]);
    config.fresh_within = fresh_within(rng);
    let is_protected = rng.percent(50);
    if is_protected {
        config = config.protected();
    }
    let mut server_config = server::Config::default();
    server_config.transfers = params(rng);
    server_config.max_sessions = 1 + rng.below(3);
    server_config.max_rounds = 1 + rng.below(4);
    server_config.max_values = rng.pick(&[5, MAX_ANSWERS]);
    server_config.max_unregistered_addresses = rng.pick(&[0, 1, 3, 25]);
    server_config.fresh_within = fresh_within(rng);
    let mut parameters = BootstrapRequest::new("device");
    parameters.preferred_format = rng.pick(&[
        None,
        Some(DataFormat::Tlv),
        Some(DataFormat::SenmlCbor),
        Some(DataFormat::SenmlJson),
    ]);
    let mut account = SecurityAccount::bootstrap("coap://bootstrap.example.com", Credentials::None);
    account.hold_off = rng.pick(&[None, Some(5)]);
    account.account_timeout = rng.pick(&[None, Some(60)]);
    let position = Position::new(1.0, 2.0, 3);
    let mut objects = (
        Security::new(account),
        Server::default(),
        Device::default(),
        AccessControl::default(),
        ConnectivityMonitoring::new(NetworkBearer::Wlan, -50),
        Location::default(),
        ConnectivityStatistics::default(),
        FirmwareUpdate::new(Asked {
            is_protected,
            ..Asked::default()
        })
        .with_pull([Protocol::Coap]),
        Notes::default(),
    );
    let note = Values::from([(0, "one".into())]);
    objects.8.0.insert(0, note);
    objects.5.position = rng.pick(&[None, Some(position)]);
    if rng.percent(50) {
        objects.7 = objects.7.with_package();
    }
    for id in 0..rng.below(4) as u16 {
        let owner = rng.pick(&[7, 8, u16::MAX]);
        let rights = AccessControlInstance::new(rng.pick(&[1, 3, 3303]), id, owner);
        let bits = AccessRights::from_bits(rng.below(32) as u16);
        objects.3.put(rights.grant(rng.pick(&[0, 7, 8]), bits));
    }
    if rng.percent(30) {
        let account = SecurityAccount::server(7, "coap://old.example.com", Credentials::None);
        objects.0.accounts.insert(1, account);
        objects.1.accounts.insert(0, ServerInstance::new(7, 300));
    }
    let accounts = (objects.0.clone(), objects.1.clone(), objects.3.clone());
    let answered = Rc::new(Cell::new(0));
    let provider = Chance {
        max_values: server_config.max_values,
        choices: Some(Rng::new(rng.next())),
        answered: answered.clone(),
    };
    let device =
        Bootstrap::new(parameters, config.clone(), rng.source()).expect("valid parameters");
    let quality = rng.pick(&[
        Quality::Good,
        Quality::Poor,
        Quality::Hostile,
        Quality::Hostile,
    ]);
    let peers = server_config.max_sessions + server_config.max_unregistered_addresses.max(1) + 2;
    let mut sim = Sim {
        held: Held::of(&objects),
        device: End {
            bootstrap: device,
            objects,
        },
        accounts,
        server: BootstrapServer::with_access(
            server_config.clone(),
            rng.source(),
            provider,
            AnyNameFromAnywhere,
        ),
        answered,
        other: Transfers::new(config.transfers, rng.next() as u32),
        link: Link::new(quality),
        outstanding: Default::default(),
        nstart: [&config.transfers, &server_config.transfers].map(|it| it.exchange.nstart),
        now: link::start(rng),
        tokens: 0,
        sessions: BTreeMap::new(),
        to_receive: link::receive_limit(&config.transfers, Packet::MAX_SIZE)
            + 4 * config.max_configuration_size
            + 600 * config.max_values,
        limit: 2 * transfers_limit(&config.transfers)
            + 4 * config.max_configuration_size
            + 600 * config.max_values
            + peers * (transfers_limit(&server_config.transfers) / 4 + 16 * 1024)
            + server_config.max_sessions * 2 * size_of::<discover::Link>() * MAX_ANSWERS
            + 64 * 1024,
        server_config: server_config.clone(),
        started,
        asks: false,
        open_until: None,
        asked_for: AskedFor::default(),
        is_protected,
    };
    if case.rng.percent(50) {
        let End { bootstrap, objects } = &mut sim.device;
        bootstrap.listen(objects).expect("there is an account");
    }
    case.note(|| format!("{quality:?} {config:?} {server_config:?}"));
    for _ in 0..case.rng.pick(&[100, 300]) {
        sim.step(case);
    }
    sim.finish(case);
}

/// What a device was asked in a bootstrap that may leave it without any rights, taken from the
/// messages alone.
#[derive(Default)]
struct AskedFor {
    /// The requests that have no answer yet, and all there were, by token.
    waiting: BTreeMap<Vec<u8>, (RequestType, Vec<String>)>,
    seen: BTreeSet<Vec<u8>>,
    /// The tokens of the requests to delete all rights.
    all_tokens: BTreeSet<Vec<u8>>,
    /// To delete all rights, or these.
    all: bool,
    rights: BTreeSet<u16>,
    /// To delete an account.
    accounts: bool,
    /// Whether rights were refused since the last time that all were deleted.
    is_refused: bool,
}

impl AskedFor {
    fn hears(&mut self, datagram: &[u8]) {
        let Ok(packet) = Packet::from_bytes(datagram) else {
            return;
        };
        let MessageClass::Request(method) = packet.header.code else {
            return;
        };
        let segments = packet.get_option(CoapOption::UriPath).into_iter().flatten();
        let path: Vec<_> = (segments.map(|it| String::from_utf8_lossy(it).into_owned())).collect();
        let token = packet.get_token().to_vec();
        if method == RequestType::Delete {
            // Also when it is refused, which only makes this less strict.
            let path = Path::from_segments(path.iter().map(String::as_str));
            match path {
                Ok(Path::Root | Path::Object(2)) => {
                    self.all = true;
                    self.all_tokens.insert(token.clone());
                }
                Ok(Path::Instance(2, id)) => drop(self.rights.insert(id)),
                _ => {}
            }
            let is_account = matches!(path, Ok(Path::Object(0) | Path::Instance(0, _)));
            self.accounts |= is_account;
        }
        let asked = (method, path);
        if self.seen.insert(token.clone()) {
            self.waiting.insert(token, asked);
        } else if self.waiting.get(&token).is_some_and(|it| *it != asked) {
            // One of the two was changed on its way, and nobody can tell which is answered.
            self.waiting.remove(&token);
        }
    }

    fn is_answered(&mut self, answer: &Packet) {
        let MessageClass::Response(code) = answer.header.code else {
            return;
        };
        // It is asked for once more, or for the next block.
        if answer.get_option(ECHO).is_some() || code == ResponseType::Continue {
            return;
        }
        // Also when the request was seen before: a changed or late copy of it is carried out as a
        // new one, and from here that looks the same as an answer sent once more.
        if code == ResponseType::Deleted && self.all_tokens.contains(answer.get_token()) {
            self.is_refused = false;
        }
        let Some((method, path)) = self.waiting.remove(answer.get_token()) else {
            return;
        };
        let is_error = u8::from(answer.header.code) >= 0x80;
        let is_rights = path.first().is_some_and(|first| first == "2");
        if method == RequestType::Put && is_error && is_rights {
            self.is_refused = true;
        }
    }

    /// What there was in the bootstrap that is over. A request of it that comes once more gets the
    /// answer it had, and says nothing about the next.
    fn take(&mut self) -> Self {
        let next = Self {
            seen: self.seen.clone(),
            all_tokens: self.all_tokens.clone(),
            ..Self::default()
        };
        std::mem::replace(self, next)
    }

    /// Checks that a device may be without rights now, which had these accounts and rights before.
    fn check(&self, is_protected: bool, security: &Security, before: &AccessControl) {
        assert!(!self.is_refused, "rights were refused, and there are none");
        let accounts = security.accounts.values();
        let may_go = |(id, rights): (&u16, &AccessControlInstance)| {
            let is_owned = accounts
                .clone()
                .any(|it| it.short_server_id == Some(rights.owner));
            !is_protected && (self.rights.contains(id) || self.accounts && is_owned)
        };
        assert!(
            self.all || before.instances.iter().all(may_go),
            "the rights are gone, and nobody asked for that"
        );
    }
}

impl Sim {
    fn step(&mut self, case: &mut Case) {
        let End { bootstrap, objects } = &mut self.device;
        let rng = &mut case.rng;
        match rng.below(20) {
            0 | 1 if !bootstrap.is_active() || rng.percent(5) => {
                case.count("started");
                // There is no account when the last bootstrap has purged it.
                let _ = bootstrap.start(objects, self.now);
            }
            2 if rng.percent(10) => {
                bootstrap.disconnected(self.now);
                self.outstanding[0].clear();
            }
            3 if rng.percent(10) => {
                bootstrap.reconnected(self.now);
                self.outstanding[0].clear();
            }
            4..6 => {
                let due = [
                    bootstrap.poll_timeout(),
                    self.server.poll_timeout(),
                    self.other.poll_timeout(),
                ];
                self.now = link::pass(rng, self.now, due.into_iter().flatten().min());
            }
            6 | 7 => {
                let mut request = request(rng);
                self.tokens += 1;
                request.set_token(self.tokens.to_be_bytes().to_vec());
                if self.other.send(request).is_err() {
                    let seed = rng.next() as u32;
                    self.other = Transfers::new(params(rng), seed);
                }
            }
            8 if rng.percent(30) => {
                // Another device, which only asks.
                let from = 1 + rng.below(20);
                let mut request = match rng.percent(80) {
                    // Mostly each has a name, and by chance that of another.
                    true => bootstrap_request(match rng.percent(80) {
                        true => from,
                        false => rng.below(3),
                    }),
                    false => any_request(rng),
                };
                request.header.message_id = rng.next() as u16;
                request.set_token(rng.bytes(9));
                if let Ok(datagram) = request.to_bytes() {
                    self.serve(case, from, &datagram);
                }
            }
            9 if rng.percent(20) => {
                let asked = BootstrapRequest::new("device");
                if self.server.start(DEVICE, &asked, self.now).is_ok() {
                    case.count("started by the server");
                }
            }
            10 if rng.percent(40) => {
                // Another server has asked an object for something that it is still at, or no longer.
                let seconds = rng.below(94) as u64;
                self.open_until = rng
                    .percent(70)
                    .then(|| self.now + Duration::from_secs(seconds));
                bootstrap.wait_for_rights(self.open_until, objects, self.now);
            }
            _ => {
                self.deliver(case);
            }
        }
        self.settle(case);
    }

    fn deliver(&mut self, case: &mut Case) -> bool {
        let Some((to, datagram)) = self.link.arrive(&mut case.rng) else {
            return false;
        };
        case.note(|| format!("{to} receives {} at {:?}", hex(&datagram), self.now));
        if to == TO_DEVICE {
            let End { bootstrap, objects } = &mut self.device;
            let now = self.now;
            self.asked_for.hears(&datagram);
            self.outstanding[0].received(&datagram);
            let was_held = bootstrap.holds_rights_until().is_some();
            case.within("memory to receive", self.to_receive, || {
                bootstrap.receive(&datagram, objects, now);
            });
            let is_open = self.open_until.is_some_and(|until| until > now);
            if is_open && !was_held && bootstrap.holds_rights_until().is_some() {
                case.count("a first change waited");
            }
        } else {
            // The device has one server, so the other hears what is for that too.
            self.serve(case, DEVICE, &datagram);
            self.other.receive(&datagram, self.now);
        }
        true
    }

    /// The server receives a datagram.
    fn serve(&mut self, case: &mut Case, from: usize, datagram: &[u8]) {
        // The configuration that the provider makes is in it too, and what the device answers.
        if from == DEVICE {
            self.outstanding[1].received(datagram);
        }
        let limit = link::receive_limit(&self.server_config.transfers, datagram.len())
            + 16 * 1024
            + 4 * 128 * MAX_ANSWERS;
        let (server, now) = (&mut self.server, self.now);
        case.within("memory for the server to receive", limit, || {
            server.receive(from, datagram, now);
        });
    }

    fn settle(&mut self, case: &mut Case) {
        let now = self.now;
        let link = &mut self.link;
        let [asked, asked_back] = &mut self.outstanding;
        let nstart = self.nstart;
        // An address that the server had to forget is a new one.
        let remembers = self.server_config.max_unregistered_addresses > 20;
        let asks = &mut self.asks;
        let asked_for = &mut self.asked_for;
        link::settle(
            case,
            &mut self.device,
            now,
            |end| end.bootstrap.poll_timeout(),
            |end| end.bootstrap.handle_timeout(&mut end.objects, now),
            |case, end| {
                while let Some(datagram) = end.bootstrap.poll_transmit(now) {
                    let packet = Packet::from_bytes(&datagram).expect("a message");
                    *asks |= matches!(packet.header.code, MessageClass::Request(_));
                    asked_for.is_answered(&packet);
                    link::count_challenge(case, &datagram);
                    asked.sent(case, &datagram, nstart[0], now);
                    link.send(&mut case.rng, TO_SERVER, datagram);
                }
            },
        );
        link::settle(
            case,
            &mut self.server,
            now,
            BootstrapServer::poll_timeout,
            |server| server.handle_timeout(now),
            |case, server| {
                while let Some((to, datagram)) = server.poll_transmit(now) {
                    link::count_challenge(case, &datagram);
                    if to == DEVICE {
                        if remembers {
                            asked_back.sent(case, &datagram, nstart[1], now);
                        }
                        link.send(&mut case.rng, TO_DEVICE, datagram);
                    }
                }
            },
        );
        link::settle(
            case,
            &mut self.other,
            now,
            Transfers::poll_timeout,
            |other| other.handle_timeout(now),
            |case, other| {
                while let Some(datagram) = other.poll_transmit(now) {
                    link.send(&mut case.rng, TO_DEVICE, datagram);
                }
            },
        );
        for _ in 0..self.answered.take() {
            case.count("asked");
        }
        while self.other.poll_event().is_some() {
            case.count("answers");
        }
        while let Some(event) = self.device.bootstrap.poll_event() {
            self.device_event(case, event);
        }
        while let Some(event) = self.server.poll_event() {
            self.server_event(case, event);
        }
        let sessions = self.server.sessions();
        assert_eq!(sessions, self.sessions.len(), "sessions with no event");
        assert!(sessions <= self.server_config.max_sessions);
        if sessions == self.server_config.max_sessions {
            case.count("sessions at the limit");
        }
        let objects = &self.device.objects;
        assert!(
            (&objects.0, &objects.1, &objects.3)
                == (&self.accounts.0, &self.accounts.1, &self.accounts.2),
            "a bootstrap that has not finished changed something"
        );
        assert!(
            Held::of(objects) == self.held,
            "a bootstrap that has not finished changed an object with one instance"
        );
        let held = memory().saturating_sub(self.started);
        case.check_memory("memory", held, self.limit);
    }

    fn device_event(&mut self, case: &mut Case, event: bootstrap::Event) {
        if event == bootstrap::Event::Started && !std::mem::take(&mut self.asks) {
            case.count("accepted from the server");
        }
        case.note(|| format!("the device: {event:?}"));
        match &event {
            // What came before was not for this one, or is not known to be.
            bootstrap::Event::Started => self.asked_for.is_refused = false,
            bootstrap::Event::Failed { .. } => drop(self.asked_for.take()),
            bootstrap::Event::Finished { .. } => {
                let asked_for = self.asked_for.take();
                if self.device.objects.3.instances.is_empty() {
                    let (security, _, rights) = &self.accounts;
                    asked_for.check(self.is_protected, security, rights);
                    if !rights.instances.is_empty() {
                        case.count("left without rights");
                    }
                }
            }
            _ => {}
        }
        if let bootstrap::Event::Finished { changes, .. } = &event {
            check(case, changes, &mut self.device.objects);
            self.held = Held::of(&self.device.objects);
        }
        case.count(match event {
            bootstrap::Event::Finished { servers, .. } => {
                assert!(!servers.is_empty(), "there is no server");
                let objects = &mut self.device.objects;
                assert_eq!(bootstrap::servers(objects), servers);
                self.accounts = (objects.0.clone(), objects.1.clone(), objects.3.clone());
                assert!(objects.3.instances.len() <= objects.3.max_instances);
                "finished"
            }
            bootstrap::Event::AccountPurged { .. } => {
                let objects = &self.device.objects;
                self.accounts = (objects.0.clone(), objects.1.clone(), objects.3.clone());
                "purged its account"
            }
            bootstrap::Event::Inconsistent(_) => "inconsistent",
            bootstrap::Event::Failed { .. } => "failed",
            _ => "accepted",
        });
    }

    /// Each session that starts has to end once.
    fn server_event(&mut self, case: &mut Case, event: ServerEvent<usize>) {
        case.note(|| format!("the server: {event:?}"));
        let (address, what) = match event {
            ServerEvent::Started { address, .. } => {
                let sessions = self.sessions.entry(address).or_default();
                *sessions += 1;
                assert_eq!(*sessions, 1, "a session starts before the last has ended");
                return case.count("server started");
            }
            ServerEvent::Finished { address, .. } => (address, "server finished"),
            ServerEvent::Refused { address, .. } => (address, "refused after answers"),
            ServerEvent::Abandoned { address, .. } => (address, "abandoned"),
            // One that cannot be sent at all has not started.
            ServerEvent::Failed { address, .. } if !self.sessions.contains_key(&address) => return,
            ServerEvent::Failed { address, .. } => (address, "server failed"),
            other => panic!("{other:?}"),
        };
        assert_eq!(
            self.sessions.remove(&address),
            Some(1),
            "a session ends twice"
        );
        case.count(what);
    }

    /// Whatever came before, all of it ends, and then a device can be configured.
    fn finish(&mut self, case: &mut Case) {
        case.note(|| "the network works from now on".to_owned());
        self.link.heal();
        self.other = Transfers::new(params(&mut case.rng), 1);
        self.device.bootstrap.reconnected(self.now);
        self.outstanding[0].clear();
        let End { bootstrap, objects } = &mut self.device;
        bootstrap.wait_for_rights(None, objects, self.now);
        for _ in 0..40 {
            self.now += Duration::from_secs(100);
            self.settle(case);
            self.link.heal();
        }
        assert_eq!(self.server.sessions(), 0);
        assert!(self.sessions.is_empty(), "a session has not ended");
        assert_eq!(self.server.poll_timeout(), None, "something is left");
        let held = memory().saturating_sub(self.started);
        case.check_memory("memory left", held, LEFT);

        let account = SecurityAccount::bootstrap("coap://bootstrap.example.com", Credentials::None);
        self.device.objects.0 = Security::new(account);
        self.accounts.0 = self.device.objects.0.clone();
        let config = server::Config::default();
        self.server_config = config.clone();
        let provider = Chance {
            max_values: config.max_values,
            choices: None,
            answered: self.answered.clone(),
        };
        self.outstanding[1].clear();
        self.nstart[1] = config.transfers.exchange.nstart;
        self.server =
            BootstrapServer::with_access(config, case.rng.source(), provider, AnyNameFromAnywhere);
        // The last connection, and what the device remembers of it, is over.
        self.device.bootstrap.reconnected(self.now);
        self.outstanding[0].clear();
        let End { bootstrap, objects } = &mut self.device;
        bootstrap
            .start(objects, self.now)
            .expect("there is an account");
        let before = [case.counted("finished"), case.counted("server finished")];
        for _ in 0..1000 {
            self.settle(case);
            if !self.deliver(case) {
                break;
            }
        }
        let after = [case.counted("finished"), case.counted("server finished")];
        assert_eq!(after, before.map(|count| count + 1), "it does not finish");
    }
}

/// Each instance is there or not as the changes say, and the firmware has none that is not idle.
fn check(case: &mut Case, changes: &Changes, objects: &mut Objects) {
    for (path, change) in changes.iter() {
        let Path::Instance(object, instance) = path else {
            panic!("{path} changed");
        };
        let is_deleted = *change == Change::Delete;
        assert!(object != 3 || !is_deleted, "the Device object is deleted");
        let mut index = 0;
        let found = loop {
            let found = objects.get(index).expect("the object is there");
            if found.definition().id == object {
                break found;
            }
            index += 1;
        };
        let is_there = found.instances().contains(&instance);
        if object == NOTES {
            case.count("an object of the application changed");
        }
        assert_eq!(is_there, !is_deleted, "{path} after {change:?}");
        if object > 2 && object != NOTES {
            case.count(match is_deleted {
                true => "an object with one instance deleted",
                false => "an object with one instance written",
            });
        }
    }
    let firmware = std::mem::take(&mut objects.7.firmware);
    for (what, times) in [
        ("a package stored", firmware.stored),
        ("a download begun", firmware.fetched),
    ] {
        if times > 0 {
            case.count(what);
        }
    }
    objects.7.firmware.is_protected = firmware.is_protected;
    if firmware.is_protected && changes.of(5).is_some() {
        assert_eq!(objects.7.state(), State::Idle);
    }
}

/// A server that writes one key after another, and does not finish.
fn flood(case: &mut Case) {
    let mut config = bootstrap::Config::default();
    config.transfers = params(&mut case.rng);
    config.max_configuration_size = case.rng.pick(&[1000, 10_000]);
    let account = SecurityAccount::bootstrap("coap://bootstrap.example.com", Credentials::None);
    let mut objects = (Security::new(account), Server::default(), Device::default());
    let now = Duration::from_secs(1);
    let started = memory();
    let parameters = BootstrapRequest::new("device");
    let mut device =
        Bootstrap::new(parameters, config.clone(), case.rng.source()).expect("valid parameters");
    device
        .start(&mut objects, now)
        .expect("there is an account");
    let request = device.poll_transmit(now).expect("a request");
    let request = Packet::from_bytes(&request).expect("a message");
    let mut accepted = Packet::new();
    accepted.header.set_type(MessageType::Acknowledgement);
    accepted.header.code = MessageClass::Response(ResponseType::Changed);
    accepted.header.message_id = request.header.message_id;
    accepted.set_token(request.get_token().to_vec());
    let accepted = accepted.to_bytes().expect("a small message");
    device.receive(&accepted, &mut objects, now);
    for id in 0..400 {
        let path = Path::Instance(0, 1 + id);
        let mut write = case.rng.request(RequestType::Put, path);
        write.header.message_id = id;
        write.set_token(id.to_be_bytes().to_vec());
        let key = Node::new(Path::Resource(0, 1 + id, 5), Value::Opaque(vec![7; 900]));
        let payload = DataFormat::Tlv.encode(path, None, &[key]);
        write.payload = payload.expect("a small value");
        let format = DataFormat::Tlv.content_format();
        set(&mut write, CoapOption::ContentFormat, format);
        let datagram = write.to_bytes().expect("a small message");
        device.receive(&datagram, &mut objects, now);
        while let Some(answer) = device.poll_transmit(now) {
            let answer = Packet::from_bytes(&answer).expect("a message");
            if answer.header.get_code() == "2.04" {
                case.count("written in a flood");
            }
        }
        let limit = transfers_limit(&config.transfers) + 2 * config.max_configuration_size;
        let held = memory().saturating_sub(started);
        case.check_memory("memory in a flood", held, limit);
    }
}

fn bootstrap_request(name: usize) -> Packet {
    let mut request = Rng::new(0).request(RequestType::Post, Path::Root);
    request.add_option(CoapOption::UriPath, BOOTSTRAP_PATH.into());
    request.add_option(CoapOption::UriQuery, format!("ep=other-{name}").into());
    request
}

/// What a bootstrap server may ask a device.
fn request(rng: &mut Rng) -> Packet {
    let mut path = rng.path();
    if rng.percent(70) {
        let object = rng.pick(&[0, 0, 1, 1, 2, 2, 3, 4, 5, 6, 7, NOTES]);
        let ids = 1 + rng.below(3);
        path = rng.below_path(Path::Object(object), ids);
    }
    match rng.below(10) {
        0..2 => {
            let path = rng.pick(&[Path::Root, Path::Object(0), Path::Object(1), path]);
            let mut request = rng.request(RequestType::Get, path);
            set(&mut request, CoapOption::Accept, 40);
            request
        }
        2..4 => rng.request(RequestType::Get, path),
        4..7 => {
            let mut request = rng.request(RequestType::Put, path);
            let format = rng.pick(&[
                DataFormat::Tlv,
                DataFormat::SenmlCbor,
                DataFormat::SenmlJson,
            ]);
            set(
                &mut request,
                CoapOption::ContentFormat,
                format.content_format(),
            );
            let nodes = rng.nodes(path, 5);
            request.payload = format.encode(path, None, &nodes).unwrap_or_default();
            if rng.percent(20) {
                rng.mutate(&mut request.payload, &[]);
            }
            if rng.percent(3) {
                request.payload = rng.repeated(format, path, 6000);
            }
            request
        }
        7 => rng.request(RequestType::Delete, path),
        8 => {
            let mut finish = rng.request(RequestType::Post, Path::Root);
            finish.add_option(CoapOption::UriPath, BOOTSTRAP_PATH.into());
            finish
        }
        _ => any_request(rng),
    }
}
