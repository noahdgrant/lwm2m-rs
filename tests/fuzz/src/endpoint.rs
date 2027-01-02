//! A device with several servers and a bootstrap server, that take it, refuse it, say nothing or hang
//! up, and ask it anything. What it is configured with is random too.
//!
//! The application takes its time to store what a bootstrap changes, and may fail to.
//!
//! The servers also write a value in pieces, which only one of them can at a time. When one goes away
//! before the last piece, the object has to be told, or no other could.
//!
//! The account of the bootstrap server may have a time after which it has to go. It may not go before,
//! nor while that server configures the device, and has to go then.
//!
//! It checks that the device never goes round without a pause, and how many bootstraps there are in
//! any ten days. That does not follow the rules by which the endpoint has a bootstrap wait longer
//! and shorter. It is only what must not be exceeded, whatever those rules are.
//!
//! Half of the devices have the protections. Those that a server triggers have no limit without.

use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    rc::Rc,
    time::Duration,
};

use lwm2m_client::{
    Contents, Definition, Error, Event as ClientEvent, Failure, Object, Piece, Request, Resource,
    Values,
    bootstrap::{self, Change, Inconsistency, StoredError},
    endpoint::{Config, Endpoint, Event, Peer, Transmit},
    objects::{
        AccessControl, Credentials, Device, Security, SecurityAccount, Server, ServerInstance,
    },
};
use lwm2m_core::{
    blockwise::Params,
    coap::{CoapOption, MessageClass, MessageType, Packet, RequestType, ResponseType},
    data::{DataFormat, Node, Value, ValueType},
    path::Path,
    random::Random,
    registration::Register,
};

use crate::{
    Target,
    case::{Case, memory},
    data::hex,
    link::{self, Link, Outstanding, Quality, any_request, params, set, transfers_limit},
    rng::Rng,
};

pub const TARGET: Target = Target {
    name: "endpoint",
    run,
    cases: 6000,
    reaches: &[
        "registered",
        "refused or failed",
        "ended with an alert",
        "gave up on a server",
        "began again after a day",
        "disabled",
        "bootstraps by itself",
        "ten days with steady servers",
        "ten days with fickle servers",
        "ten days with servers that trigger",
        "bootstraps triggered",
        "bootstraps for the application",
        "bootstraps that the bootstrap server starts",
        "started by the bootstrap server and failed",
        "bootstraps finished",
        "stored later",
        "started while it was stored",
        "not stored",
        "bootstraps failed",
        "too many servers",
        "deregistered",
        "slept",
        "nothing more to do",
        "outstanding on another connection to the server",
        "not sent",
        "values sent",
        "waited for others of the same server",
        "timeouts",
        "written in pieces",
        "pieces that ended",
        "refused, as another writes",
        "purged the account of the bootstrap server",
    ],
};

const SECOND: Duration = Duration::from_secs(1);
const MINUTE: Duration = Duration::from_secs(60);
const HOUR: Duration = Duration::from_secs(3600);
const DAY: Duration = Duration::from_secs(86_400);

/// More than there is ever to do at one time, for all servers.
const PATIENCE: usize = 2000;

/// What a server does with a request of the device.
#[derive(Clone, Copy, Debug)]
enum Answers {
    Accept,
    Refuse(ResponseType),
    Nothing,
    HangUp,
}

/// Mostly one that says that the credentials are wrong.
fn alert(rng: &mut Rng) -> u8 {
    match rng.percent(70) {
        true => rng.pick(&[48, 49, 115]),
        false => rng.below(256) as u8,
    }
}

/// All clients of an endpoint draw from the same source.
#[derive(Clone)]
pub struct Shared(Rc<RefCell<Rng>>);

impl Shared {
    pub fn new(rng: &mut Rng) -> Self {
        Self(Rc::new(RefCell::new(Rng::new(rng.next()))))
    }
}

impl Random for Shared {
    fn fill(&mut self, bytes: &mut [u8]) {
        self.0.borrow_mut().fill(bytes);
    }
}

/// An object with a value that comes in pieces, from one server at a time.
#[derive(Debug, Default)]
struct Large {
    /// The instance of the Server object of who writes it, and where the next piece begins.
    writer: Option<(u16, usize)>,
    whole: u64,
    ended: u64,
    refused: u64,
    is_deleted: bool,
}

const LARGE: u16 = 33000;

impl Object for Large {
    fn definition(&self) -> Definition<'_> {
        const RESOURCES: &[Resource] = &[Resource::write(0, ValueType::Opaque).in_pieces()];
        Definition::new(LARGE, RESOURCES)
    }

    fn instances(&self) -> Vec<u16> {
        (!self.is_deleted).then_some(0).into_iter().collect()
    }

    fn read(&mut self, _: u16, _: u16, _: &mut Request<Contents>) -> Result<Contents, Error> {
        unreachable!("nothing of it can be read")
    }

    fn write_piece(
        &mut self,
        _instance: u16,
        _resource: u16,
        piece: Piece,
        request: &mut Request,
    ) -> Result<(), Error> {
        let server = request.server();
        match self.writer {
            Some((writer, next)) if writer == server => assert_eq!(piece.offset, next),
            Some(_) => {
                self.refused += 1;
                return Err(Error::NotAllowed);
            }
            None => assert_eq!(piece.offset, 0, "there is none before it"),
        }
        self.writer = Some((server, piece.offset + piece.bytes.len()));
        if piece.is_last {
            self.writer = None;
            self.whole += 1;
        }
        Ok(())
    }

    fn write_ended(&mut self, _instance: u16, _resource: u16, server: u16) {
        // It is also told of one that it has refused.
        if self
            .writer
            .take_if(|(writer, _)| *writer == server)
            .is_some()
        {
            self.ended += 1;
        }
    }

    // For a bootstrap server, which can bring back what it has deleted.
    fn create(&mut self, new: BTreeMap<u16, Values>, _: &mut Request) -> Result<(), Error> {
        if new.values().any(|values| !values.is_empty()) {
            return Err(Error::NotAllowed);
        }
        self.is_deleted = false;
        Ok(())
    }

    fn delete(&mut self, _instance: u16, _request: &mut Request) -> Result<(), Error> {
        self.is_deleted = true;
        Ok(())
    }
}

struct End {
    endpoint: Endpoint<Shared>,
    objects: (Security, Server, Device, Large, AccessControl),
}

/// How the servers are in a case of more than ten days. Each has its limit for the bootstraps that
/// the device starts by itself in any ten days.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Style {
    /// Each always takes the device, or never does.
    Steady,
    /// They change their mind.
    Fickle,
    /// Each always takes the device or never does, and those that do trigger all the time. When the
    /// device has no limit for that, they do so for a day, and then once an hour.
    Eager,
}

impl Style {
    fn most(self) -> usize {
        match self {
            // A wait that doubles from 15 minutes to a day, twice over.
            Self::Steady => 30,
            // Three each time that a server is registered with for an hour, and then refuses.
            Self::Fickle => 430,
            // As with steady ones, as those that take the device ask for all the others.
            Self::Eager => 60,
        }
    }
}

/// How many bootstraps one server may trigger in any ten days: one an hour, and some at first.
const MOST_TRIGGERED: usize = 260;

/// The most of these times that are in any ten days.
fn most_in_ten_days(times: &[Duration]) -> usize {
    let mut from = 0;
    let within = times.iter().enumerate().map(|(index, at)| {
        while times[from] + 10 * DAY <= *at {
            from += 1;
        }
        index + 1 - from
    });
    within.max().unwrap_or(0)
}

/// Whether these write a value that [`Large`] only takes in pieces, which a bootstrap has as a whole.
fn is_refused(changes: &bootstrap::Changes) -> bool {
    let mut changes = changes.of(LARGE).into_iter().flat_map(BTreeMap::values);
    changes.any(|change| match change {
        Change::Replace(values) | Change::Update(values) => !values.is_empty(),
        Change::Delete => false,
    })
}

struct Storing {
    changes: bootstrap::Changes,
    servers: Vec<bootstrap::ServerAccount>,
    objects: (Security, Server),
}

/// Who wanted a bootstrap.
#[derive(Clone, Copy, PartialEq)]
enum Cause {
    Device,
    Server,
    Application,
}

/// The host, and which one of all connections it is.
type Connection = (String, usize);

struct Sim {
    device: End,
    config: Config,
    link: Link,
    /// The requests that the device sent, by the server and the connection.
    outstanding: BTreeMap<Connection, Outstanding>,
    /// The last connection to each peer.
    links: BTreeMap<Peer, Connection>,
    /// How many connections there were.
    connections: usize,
    /// Out of a hundred datagrams, how many cannot be sent.
    unsent: usize,
    /// Those whose last request could not be sent, or whose answer may have been dropped.
    untold: BTreeSet<Peer>,
    /// The ID of the last new request to each peer.
    last_ids: BTreeMap<Peer, u16>,
    /// The place of the last request to each peer among all requests, also of one that was sent again.
    last_turns: BTreeMap<Peer, usize>,
    /// How many requests there were.
    turns: usize,
    /// The server that much is sent to, one value after another, and how many are left.
    sends: (u16, usize),
    /// Those that have an Update to send, and how many requests others have sent since to the same
    /// server.
    waiting: BTreeMap<Peer, usize>,
    /// When the device last sent a request to the bootstrap server, or to a server that is the same.
    requested_at: Option<Duration>,
    now: Duration,
    /// Each that there was. Its place says where a datagram goes: twice that to the device, and
    /// one more to the server.
    peers: Vec<Peer>,
    /// Whether the device has asked the bootstrap server over each.
    asked_over: Vec<bool>,
    connected: BTreeSet<Peer>,
    /// By short server ID, and 0 for the bootstrap server.
    answers: BTreeMap<u16, Answers>,
    next_id: u16,
    /// Before when there may be no Register, after one that failed, and whether that was the last.
    /// By short server ID, as a bootstrap that does not change the account changes nothing here.
    not_before: BTreeMap<u16, (Duration, bool)>,
    /// Those that were too busy for an Update. The Register that follows waits for what they say, and
    /// is the first.
    were_busy: BTreeSet<u16>,
    style: Option<Style>,
    /// When the last bootstrap has ended, and the last that each server had triggered.
    ended: Option<Duration>,
    triggered_ended: BTreeMap<u16, Duration>,
    /// When there was one that the device has started by itself, and that each server has triggered.
    own: Vec<Duration>,
    triggered: BTreeMap<u16, Vec<Duration>>,
    /// The bootstrap that is under way.
    bootstrap: Option<Cause>,
    /// The servers that have triggered one that has not begun, and the one that is under way.
    asking: BTreeSet<u16>,
    /// Those of them that a bootstrap which waited to be sent may have done for already: it does not
    /// count as theirs.
    covered: BTreeSet<u16>,
    /// Whether the bootstrap server configures the device without having been asked.
    by_server: bool,
    /// Whether the application wants a bootstrap if that fails.
    is_wanted: bool,
    asked: BTreeSet<u16>,
    is_asked: bool,
    /// Whether the account of the bootstrap server has been changed to one that has it wait, so
    /// that when a bootstrap begins does not show.
    is_blind: bool,
    /// What the application stores: the changes, the servers there are then, and the objects as they
    /// have to stay until it is done.
    storing: Option<Storing>,
    /// When the account of the bootstrap server has to go, if that is known.
    purge_at: Option<Duration>,
    /// Whether the application has ended all registrations.
    is_stopped: bool,
    /// Whether the bootstrap server gives the device what works.
    is_sensible: bool,
    /// What it does in more than ten days.
    habit: usize,
    limit: usize,
    started: usize,
}

/// The resources of the Server object that say when to register.
fn settings(rng: &mut Rng, instance: &mut ServerInstance) {
    let number = |rng: &mut Rng, of: &[u32]| rng.maybe(50, |rng| rng.pick(of));
    instance.registration_order = number(rng, &[0, 1, 2]).map(u64::from);
    instance.registration_delay = number(rng, &[0, 5, 3600]);
    instance.block_on_failure = rng.maybe(30, |rng| rng.percent(70));
    instance.bootstrap_on_failure = rng.maybe(50, |rng| rng.percent(30));
    instance.retry_count = number(rng, &[0, 1, 1, 2, 6]);
    instance.retry_timer = number(rng, &[0, 1, 60, 3600]);
    instance.sequence_delay = number(rng, &[0, 60, 86_400, 100_000, u32::MAX]);
    instance.sequence_count = number(rng, &[0, 1, 2, u32::MAX]);
    instance.disable_timeout = number(rng, &[0, 10, 4000]);
}

/// Some have the same server, also the bootstrap server, which is written in more than one way.
fn uri(id: u16) -> String {
    match id {
        3 => "coap://server-0.example.com/".into(),
        4 => "coap://Server-1.example.com:5683".into(),
        id => format!("coap://server-{id}.example.com"),
    }
}

/// The server that a URI of [`uri`] is of, also when the network has changed that.
fn host(uri: &str) -> String {
    let rest = uri.split_once("://").map_or(uri, |(_, rest)| rest);
    let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host = host.to_ascii_lowercase();
    let without_port = host.strip_suffix(":5683").or(host.strip_suffix(':'));
    without_port.unwrap_or(&host).into()
}

fn security_nodes(instance: u16, id: u16) -> Vec<Node> {
    let of = |resource, value| Node::new(Path::Resource(0, instance, resource), value);
    vec![
        of(0, Value::String(uri(id))),
        of(1, false.into()),
        of(2, 3.into()),
        of(3, Value::Opaque(Vec::new())),
        of(4, Value::Opaque(Vec::new())),
        of(5, Value::Opaque(Vec::new())),
        of(10, u32::from(id).into()),
    ]
}

fn server_nodes(rng: &mut Rng, instance: u16, id: u16) -> Vec<Node> {
    let mut account = ServerInstance::new(id, 600);
    settings(rng, &mut account);
    let numbers = [
        (0, Some(u64::from(id))),
        (1, Some(rng.pick(&[30, 600, 86_400]))),
        (5, account.disable_timeout.map(u64::from)),
        (13, account.registration_order),
        (14, account.registration_delay.map(u64::from)),
        (17, account.retry_count.map(u64::from)),
        (18, account.retry_timer.map(u64::from)),
        (19, account.sequence_delay.map(u64::from)),
        (20, account.sequence_count.map(u64::from)),
    ];
    let flags = [
        (6, Some(true)),
        (15, account.block_on_failure),
        (16, account.bootstrap_on_failure),
    ];
    let of = |resource, value| Node::new(Path::Resource(1, instance, resource), value);
    let numbers = numbers.into_iter();
    let mut nodes: Vec<_> = numbers
        .filter_map(|(resource, number)| Some(of(resource, Value::Unsigned(number?))))
        .collect();
    let flags = flags.into_iter();
    nodes.extend(flags.filter_map(|(resource, flag)| Some(of(resource, flag?.into()))));
    nodes.push(of(7, "U".into()));
    nodes
}

type Asked = (RequestType, Path, Vec<Node>);

/// Writes the account of a server, as the instance with its ID in both objects.
fn account(rng: &mut Rng, id: u16) -> [Asked; 2] {
    let server = server_nodes(rng, id, id);
    [
        (
            RequestType::Put,
            Path::Instance(0, id),
            security_nodes(id, id),
        ),
        (RequestType::Put, Path::Instance(1, id), server),
    ]
}

/// What the bootstrap server asks for: often an account that is there already, once more.
fn configuration(rng: &mut Rng) -> Vec<Asked> {
    let mut asked = Vec::new();
    if rng.percent(40) {
        let path = rng.pick(&[Path::Root, Path::Object(0), Path::Instance(0, 1)]);
        asked.push((RequestType::Delete, path, Vec::new()));
    }
    for _ in 0..rng.pick(&[0, 1, 1, 2, 3]) {
        let id = 1 + rng.below(4) as u16;
        asked.extend(account(rng, id));
    }
    if rng.percent(30) {
        // One value of an account that may be there.
        let id = 1 + rng.below(4) as u16;
        let resource = rng.pick(&[1, 14, 17, 18, 19, 20]);
        let path = Path::Resource(1, id, resource);
        let value = Value::Unsigned(rng.pick(&[0, 1, 5, 60, 86_400]));
        asked.push((RequestType::Put, path, vec![Node::new(path, value)]));
    }
    asked
}

fn answers(rng: &mut Rng) -> Answers {
    match rng.below(12) {
        0..6 => Answers::Accept,
        6..10 => Answers::Refuse(rng.pick(&[
            ResponseType::BadRequest,
            ResponseType::Forbidden,
            ResponseType::TooManyRequests,
            ResponseType::ServiceUnavailable,
            ResponseType::ServiceUnavailable,
        ])),
        10 => Answers::Nothing,
        _ => Answers::HangUp,
    }
}

/// An account for more than ten days: mostly the defaults, so that a failure is a reason to bootstrap
/// each time.
fn plain_nodes(rng: &mut Rng, id: u16) -> [Asked; 2] {
    let mut asked = account(rng, id);
    let of = |resource, value| Node::new(Path::Resource(1, id, resource), value);
    let nodes = &mut asked[1].2;
    nodes.retain(|node| matches!(node.path, Path::Resource(_, _, 0 | 6 | 7 | 13)));
    nodes.push(of(1, Value::Unsigned(86_400)));
    if rng.percent(50) {
        nodes.push(of(17, Value::Unsigned(1)));
    }
    asked
}

/// What a bootstrap server asks for in more than ten days, by its habit: it writes all accounts each
/// time, any of them, or one in the place of the others, or it changes nothing.
fn plain_configuration(rng: &mut Rng, habit: usize) -> Vec<Asked> {
    let ids: Vec<u16> = match habit {
        0 => vec![1, 2, 3],
        1 => (1..4).filter(|_| rng.percent(50)).collect(),
        2 => vec![1 + rng.below(3) as u16],
        _ => Vec::new(),
    };
    let mut asked = Vec::new();
    if habit == 2 {
        asked.push((RequestType::Delete, Path::Object(0), Vec::new()));
    }
    asked.extend(ids.into_iter().flat_map(|id| plain_nodes(rng, id)));
    asked
}

fn run(case: &mut Case) {
    let started = memory();
    let rng = &mut case.rng;
    let mut config = Config::default();
    config.client.transfers = params(rng);
    config.client.retry.count = rng.below(4) as u32;
    config.client.retry.timer = rng.pick(&[Duration::ZERO, MINUTE]);
    config.client.retry.sequence_count = rng.below(3) as u32;
    config.client.retry.sequence_delay = rng.pick(&[Duration::ZERO, HOUR, DAY]);
    config.bootstrap.transfers = params(rng);
    config.bootstrap.retry.count = rng.below(3) as u32;
    config.bootstrap.retry.timer = rng.pick(&[Duration::ZERO, MINUTE]);
    config.bootstrap.max_configuration_size = 4000;
    config.bootstrap.max_values = 200;
    config.bootstrap.max_servers = rng.pick(&[1, 2, usize::MAX]);
    config.listen = rng.percent(40);
    config.preferred_format = rng.pick(&[None, Some(DataFormat::SenmlCbor)]);
    config.bootstrap_pause = rng.pick(&[Duration::ZERO, MINUTE, 15 * MINUTE]);
    config.last_resort = rng.pick(&[None, Some(Duration::ZERO), Some(DAY), Some(2 * DAY)]);
    let style = rng.maybe(4, |rng| {
        rng.pick(&[Style::Steady, Style::Fickle, Style::Eager])
    });
    if style.is_some() {
        config.client.retry = Config::default().client.retry;
        config.bootstrap.retry = Config::default().bootstrap.retry;
        config.bootstrap.max_servers = usize::MAX;
        config.bootstrap_pause = 15 * MINUTE;
        config.last_resort = Some(DAY);
    }
    if rng.percent(50) {
        config = config.protected();
    }
    let mut parameters = Register::new("device", 300);
    parameters.queue_mode = rng.percent(40);

    let mut objects = (
        Security::default(),
        Server::default(),
        Device::default(),
        Large::default(),
        AccessControl::default(),
    );
    objects.1.can_bootstrap = style.map_or(rng.percent(70), |style| style == Style::Eager);
    if style.is_some() || rng.percent(85) {
        let mut account = SecurityAccount::bootstrap(uri(0), Credentials::None);
        if style.is_none() {
            account.account_timeout = rng.maybe(30, |rng| rng.pick(&[0, 1, 60, 3600, 86_400]));
        }
        objects.0.accounts.insert(0, account);
    }
    let count = rng.pick(&[0, 1, 1, 2, 3]);
    // The last has the server of the first.
    let another = (count > 0 && style.is_none() && rng.percent(40)).then_some(4);
    for id in (1..=count).chain(another) {
        let account = SecurityAccount::server(id, uri(id), Credentials::None);
        objects.0.accounts.insert(id, account);
        let mut instance = ServerInstance::new(id, rng.pick(&[30, 600, 86_400]));
        if style.is_some() {
            instance.lifetime = 86_400;
        } else {
            settings(rng, &mut instance);
        }
        objects.1.accounts.insert(id, instance);
    }
    let random = Shared::new(rng);
    let endpoint = Endpoint::new(parameters, config.clone(), random).expect("valid parameters");
    let quality = match style {
        Some(_) => Quality::Good,
        None => rng.pick(&[
            Quality::Good,
            Quality::Good,
            Quality::Poor,
            Quality::Hostile,
        ]),
    };
    let habit = rng.below(4);
    case.note(|| format!("{quality:?} {style:?} {habit} {config:?} {objects:?}"));
    let transfers =
        transfers_limit(&config.client.transfers).max(transfers_limit(&config.bootstrap.transfers));
    let mut sim = Sim {
        device: End { endpoint, objects },
        link: Link::new(quality),
        outstanding: BTreeMap::new(),
        links: BTreeMap::new(),
        connections: 0,
        // The limits to the bootstraps in ten days are for a network that works.
        unsent: match style {
            Some(_) => 0,
            None => case.rng.pick(&[0, 0, 10, 50]),
        },
        untold: BTreeSet::new(),
        last_ids: BTreeMap::new(),
        last_turns: BTreeMap::new(),
        turns: 0,
        sends: (0, 0),
        waiting: BTreeMap::new(),
        requested_at: None,
        now: link::start(&mut case.rng),
        peers: Vec::new(),
        asked_over: Vec::new(),
        connected: BTreeSet::new(),
        answers: (0..5).map(|id| (id, answers(&mut case.rng))).collect(),
        next_id: 0,
        not_before: BTreeMap::new(),
        were_busy: BTreeSet::new(),
        style,
        ended: None,
        triggered_ended: BTreeMap::new(),
        own: Vec::new(),
        triggered: BTreeMap::new(),
        bootstrap: None,
        asking: BTreeSet::new(),
        covered: BTreeSet::new(),
        by_server: false,
        is_wanted: false,
        asked: BTreeSet::new(),
        is_asked: false,
        is_blind: false,
        storing: None,
        purge_at: None,
        is_stopped: false,
        is_sensible: false,
        habit,
        // Those that it registers with, as many that it leaves, and the bootstrap server. Each
        // client also has room for what it does not hold any more.
        limit: 9 * (transfers + 16 * 1024) + 256 * 1024,
        started,
        config,
    };
    sim.ask(case, |sim| {
        // Without any account it is an error.
        (sim.device.endpoint)
            .start(&mut sim.device.objects, sim.now)
            .is_ok()
    });
    match style {
        Some(style) => sim.run_for_days(case, style),
        None => {
            for _ in 0..case.rng.pick(&[50, 200, 400]) {
                sim.step(case);
            }
        }
    }
    if case.rng.percent(80) {
        sim.finish(case);
    }
    let End {
        endpoint,
        mut objects,
    } = sim.device;
    endpoint.close(&mut objects);
    let large = objects.3;
    assert_eq!(large.writer, None, "an object still waits");
    for (what, times) in [
        ("written in pieces", large.whole),
        ("pieces that ended", large.ended),
        ("refused, as another writes", large.refused),
    ] {
        if times > 0 {
            case.count(what);
        }
    }
}

impl Sim {
    fn step(&mut self, case: &mut Case) {
        if self.storing.is_some() && case.rng.percent(20) {
            case.count("stored later");
            self.store(case);
            self.settle(case);
        }
        let rng = &mut case.rng;
        match rng.below(40) {
            0 if rng.percent(30) => self.start(case),
            1 if rng.percent(50) => self.ask(case, |sim| {
                (sim.device.endpoint)
                    .bootstrap(&mut sim.device.objects, sim.now)
                    .is_ok()
            }),
            2 if rng.percent(15) => {
                self.leave();
                let End { endpoint, objects } = &mut self.device;
                endpoint.deregister(objects, self.now);
                self.is_stopped = true;
            }
            3 if !self.connected.is_empty() => {
                let peers: Vec<_> = self.connected.iter().copied().collect();
                let peer = rng.pick(&peers);
                // Each notes it with the call that tells the device. A request that the device goes on
                // with is the same message, and counts from when it was first sent.
                if rng.percent(50) {
                    self.connected.remove(&peer);
                    let End { endpoint, objects } = &mut self.device;
                    if rng.percent(50) {
                        endpoint.alert_received(peer, alert(rng), objects, self.now);
                    }
                    if rng.percent(50) {
                        endpoint.alert_noted(peer, alert(rng), objects, self.now);
                    }
                    self.forget_outstanding(peer, true);
                    let End { endpoint, objects } = &mut self.device;
                    endpoint.disconnected(peer, objects, self.now);
                } else if rng.percent(50) {
                    let End { endpoint, objects } = &mut self.device;
                    endpoint.alert_noted(peer, alert(rng), objects, self.now);
                } else {
                    self.forget_outstanding(peer, false);
                    let End { endpoint, objects } = &mut self.device;
                    endpoint.connected(peer, objects, self.now);
                }
            }
            4 => self.update(case),
            5..8 => {
                let id = rng.below(5) as u16;
                self.answers.insert(id, answers(rng));
            }
            8..11 => self.request(case),
            11 => self.write_block(case),
            12..26 => {
                // Mostly what is on its way arrives first.
                if rng.percent(80) {
                    self.deliver_all(case);
                }
                let rng = &mut case.rng;
                let due = self.device.endpoint.poll_timeout();
                self.now = match rng.below(10) {
                    0 => link::pass(rng, self.now, due),
                    1 => self.now + HOUR,
                    _ => due.map_or(self.now, |due| due.max(self.now)),
                };
            }
            _ => {
                self.deliver(case);
            }
        }
        self.settle(case);
    }

    /// All send an Update, and one of them has much more to send.
    fn update(&mut self, case: &mut Case) {
        let End { endpoint, objects } = &mut self.device;
        // While changes are stored the objects have to stay as they are.
        if self.storing.is_none() && case.rng.percent(50) {
            for account in objects.1.accounts.values_mut() {
                account.mute_send = Some(false);
            }
            self.sends = (1 + case.rng.below(4) as u16, 20);
        }
        endpoint.update(objects, self.now);
        self.send_value(case);
        let End { endpoint, .. } = &self.device;
        // Of one that has something under way it is not known whether it sends another.
        self.waiting.clear();
        if self.link.quality == Quality::Hostile || self.storing.is_some() {
            return;
        }
        for (peer, link) in &self.links {
            let client = peer.short_server_id().and_then(|id| endpoint.client(id));
            let outstanding = self.outstanding.get(link);
            if endpoint.security_instance(*peer).is_some()
                && client.is_some_and(lwm2m_client::Client::is_registered)
                && outstanding.is_none_or(|it| it.count(self.now) == 0)
                && !self.untold.contains(peer)
            {
                self.waiting.insert(*peer, 0);
            }
        }
    }

    /// The server that much is sent to gets the next value.
    fn send_value(&mut self, case: &mut Case) {
        let (id, left) = &mut self.sends;
        if *left == 0 {
            return;
        }
        let End { endpoint, objects } = &mut self.device;
        let values = [Node::new(Path::Resource(3, 0, 16), "U".into())];
        // It fails when that one is not registered with, or still sends the last.
        let sent = endpoint.send_values(*id, &values, DataFormat::SenmlCbor, objects, self.now);
        if sent.is_ok() {
            *left -= 1;
            case.count("values sent");
        }
    }

    /// How many requests may be outstanding: the smaller limit goes for all.
    fn nstart(&self) -> usize {
        let nstart = |params: &Params| params.exchange.nstart;
        nstart(&self.config.client.transfers).min(nstart(&self.config.bootstrap.transfers))
    }

    /// Checks that none waits for more requests to its server than one of each other connection, and
    /// that the one goes first whose last request is the longest ago.
    fn take_turns(&mut self, case: &mut Case, peer: Peer, message_id: u16) {
        self.turns += 1;
        let last_turn = self.last_turns.insert(peer, self.turns);
        let last = self.last_ids.insert(peer, message_id);
        if last.is_some_and(|last| !(1..0x8000).contains(&message_id.wrapping_sub(last))) {
            self.last_ids.extend(last.map(|last| (peer, last)));
            // One that is sent again is its last request too.
            self.waiting.entry(peer).and_modify(|since| *since = 0);
            return;
        }
        self.waiting.remove(&peer);
        // With more than one at a time, the one that could not be sent may still be there.
        if self.nstart() == 1 {
            self.untold.remove(&peer);
        }
        let End { endpoint, .. } = &self.device;
        let is_registered = |peer: &Peer| {
            let client = peer.short_server_id().and_then(|id| endpoint.client(id));
            endpoint.security_instance(*peer).is_some()
                && client.is_some_and(lwm2m_client::Client::is_registered)
        };
        let (links, connected) = (&self.links, &self.connected);
        (self.waiting).retain(|peer, _| connected.contains(peer) && is_registered(peer));
        let host = &links[&peer].0;
        let others = links.values().filter(|link| link.0 == *host).count() - 1;
        // The first over a connection may be one that is sent again, as nothing was sent without it.
        let last_turn = last.and(last_turn);
        for (peer, since) in &mut self.waiting {
            if links[peer].0 == *host {
                assert!(
                    last_turn.is_none_or(|turn| turn < self.last_turns[peer]),
                    "{peer:?} waited longer than the one that goes first"
                );
                *since += 1;
                case.count("waited for others of the same server");
                assert!(*since <= others, "{peer:?} waited for {since} others");
            }
        }
    }

    /// Goes on for more than ten days, and counts the bootstraps.
    fn run_for_days(&mut self, case: &mut Case, style: Style) {
        if case.rng.percent(80) {
            self.answers.insert(0, Answers::Accept);
        }
        let end = self.now + case.rng.pick(&[11, 15]) * DAY;
        // Without a limit a day has thousands of bootstraps, each with all registrations anew.
        let first_day = self.now + DAY;
        let mut trigger_at = self.now;
        while self.now < end {
            self.deliver_all(case);
            match style {
                Style::Steady => {}
                Style::Fickle => {
                    if case.rng.percent(20) {
                        let id = 1 + case.rng.below(3) as u16;
                        self.answers.insert(id, answers(&mut case.rng));
                    }
                }
                Style::Eager if self.now < trigger_at => {}
                Style::Eager => {
                    if !self.config.limit_triggers && self.now >= first_day {
                        trigger_at = self.now + HOUR;
                    }
                    for index in 0..self.peers.len() {
                        let peer = self.peers[index];
                        if self.connected.contains(&peer)
                            && let Some(id) = peer.short_server_id()
                        {
                            let path = Path::Resource(1, id, 9);
                            let mut request = case.rng.request(RequestType::Post, path);
                            self.send(case, index, &mut request);
                        }
                    }
                    self.deliver_all(case);
                }
            }
            let next = match style {
                Style::Steady => end,
                Style::Fickle | Style::Eager => self.now + 10 * MINUTE,
            };
            let due = self.device.endpoint.poll_timeout();
            self.now = due.map_or(next, |due| due.max(self.now).min(next));
            self.settle(case);
        }
        case.count(match style {
            Style::Steady => "ten days with steady servers",
            Style::Fickle => "ten days with fickle servers",
            Style::Eager => "ten days with servers that trigger",
        });
        let own = most_in_ten_days(&self.own);
        assert!(own <= style.most(), "{own} bootstraps in ten days");
        for (id, times) in &self.triggered {
            let triggered = most_in_ten_days(times);
            assert!(
                triggered <= MOST_TRIGGERED || !self.config.limit_triggers,
                "server {id} has triggered {triggered} bootstraps in ten days"
            );
        }
    }

    /// Has the application do something that may bootstrap.
    fn ask(&mut self, case: &mut Case, act: impl FnOnce(&mut Self) -> bool) {
        self.is_asked = self.bootstrap.is_none();
        self.is_wanted = self.by_server;
        self.is_stopped &= !act(self);
        self.settle(case);
        self.is_wanted |= std::mem::take(&mut self.is_asked) && self.may_wait();
    }

    /// Whether a bootstrap may have to wait for a request that nobody acknowledged.
    fn may_wait(&self) -> bool {
        (self.requested_at).is_some_and(|at| at + link::COUNTS > self.now)
    }

    fn start(&mut self, case: &mut Case) {
        if self.storing.is_some() {
            case.count("started while it was stored");
        }
        self.leave();
        self.ask(case, |sim| {
            (sim.device.endpoint)
                .start(&mut sim.device.objects, sim.now)
                .is_ok()
        });
    }

    /// Takes note that the endpoint is about to forget what is under way.
    fn leave(&mut self) {
        // What is being stored comes to its end.
        if self.storing.is_none() && self.bootstrap.is_some() {
            self.bootstrap_ended();
        }
        self.take_asking();
        self.is_wanted = false;
        if self.storing.is_none() {
            self.by_server = false;
        }
        // The application may have changed the accounts.
        self.not_before.clear();
    }

    /// The application has stored what a bootstrap changes, or has failed to.
    fn store(&mut self, case: &mut Case) {
        let Some(storing) = self.storing.take() else {
            return;
        };
        let End { endpoint, objects } = &mut self.device;
        let is_same = (&objects.0, &objects.1) == (&storing.objects.0, &storing.objects.1);
        assert!(is_same, "a server has changed what is being stored");
        if self.style.is_none() && !self.is_sensible && case.rng.percent(10) {
            case.count("not stored");
            return endpoint.not_stored(objects, self.now);
        }
        let stored = endpoint.stored(&storing.changes, objects, self.now);
        if is_refused(&storing.changes) {
            let refused = StoredError::NotTaken(Inconsistency::Object(LARGE));
            assert_eq!(stored, Err(refused), "nobody can write that");
            return case.count("not taken");
        }
        assert_eq!(stored, Ok(()), "nobody has changed the objects");
        let servers = bootstrap::servers(objects);
        assert_eq!(servers, storing.servers, "they have what was stored");
        let mut accounts = objects.0.accounts.values();
        self.is_blind |= accounts.any(|account| account.is_bootstrap && account.hold_off.is_some());
        if std::mem::take(&mut self.by_server) {
            let mut asked = self.take_asking();
            self.asked.append(&mut asked);
            self.is_wanted = false;
        }
        self.purge_at = self.timeout().map(|timeout| self.now + timeout);
        self.bootstrap_ended();
        self.configured(&storing.changes, &storing.servers);
    }

    /// For how long the account of the bootstrap server may be kept.
    fn timeout(&self) -> Option<Duration> {
        let mut accounts = self.device.objects.0.accounts.values();
        let account = accounts.find(|account| account.is_bootstrap)?;
        let seconds = account.account_timeout.filter(|seconds| *seconds > 0)?;
        Some(Duration::from_secs(seconds.into()))
    }

    /// The device has deleted the account of the bootstrap server.
    fn purged(&mut self, case: &mut Case) {
        case.count("purged the account of the bootstrap server");
        let at = self.purge_at.take().expect("nobody has said when");
        assert!(at <= self.now, "it had until {at:?}");
        assert!(self.storing.is_none() && !self.by_server, "it is in use");
        let accounts = &self.device.objects.0.accounts;
        assert!(accounts.values().all(|account| !account.is_bootstrap));
        let keeps = self.config.bootstrap.keep_last_account;
        assert!(!accounts.is_empty() || !keeps, "it has no server left");
        self.take_asking();
        if self.bootstrap.is_some() {
            self.bootstrap_ended();
        }
    }

    /// Those that have triggered the bootstrap that begins, for sure.
    fn take_asking(&mut self) -> BTreeSet<u16> {
        let covered = std::mem::take(&mut self.covered);
        let asking = std::mem::take(&mut self.asking);
        asking.difference(&covered).copied().collect()
    }

    fn bootstrap_ended(&mut self) {
        self.bootstrap = None;
        self.ended = Some(self.now);
        for id in std::mem::take(&mut self.asked) {
            self.triggered_ended.insert(id, self.now);
        }
    }

    /// The attempts begin again with the servers that a bootstrap has changed, and only with those.
    fn configured(&mut self, changes: &bootstrap::Changes, servers: &[bootstrap::ServerAccount]) {
        let is_written = |object, instance: &u16| {
            let instances = changes.of(object);
            instances.is_some_and(|instances| instances.contains_key(instance))
        };
        let is_untouched = |id: &u16| {
            let server = servers.iter().find(|server| server.short_server_id == *id);
            server.is_some_and(|server| {
                !is_written(0, &server.security_instance) && !is_written(1, &server.server_instance)
            })
        };
        self.not_before.retain(|id, _| is_untouched(id));
        let has = |id: &u16| servers.iter().any(|server| server.short_server_id == *id);
        self.triggered_ended.retain(|id, _| has(id));
    }

    /// A server asks something, also one that is not registered with.
    fn request(&mut self, case: &mut Case) {
        let rng = &mut case.rng;
        if self.peers.is_empty() {
            return;
        }
        let connected: Vec<_> = (0..self.peers.len())
            .filter(|index| self.connected.contains(&self.peers[*index]))
            .collect();
        let index = match connected.is_empty() {
            true => rng.below(self.peers.len()),
            false => rng.pick(&connected),
        };
        let peer = self.peers[index];
        if self.device.endpoint.is_listening(peer) && rng.percent(50) {
            for (method, path, nodes) in configuration(rng) {
                self.write(case, index, method, path, &nodes);
            }
            if case.rng.percent(80) {
                self.finish_bootstrap(case, index);
            }
            return;
        }
        let id = 1 + rng.below(4) as u16;
        let own = self.peers[index].short_server_id().unwrap_or(id);
        let id = rng.pick(&[own, own, id]);
        let mut request = match rng.below(10) {
            0..4 => rng.request(RequestType::Post, Path::Resource(1, id, 9)),
            4 => rng.request(RequestType::Post, Path::Resource(1, id, 4)),
            5 => rng.request(RequestType::Post, Path::Resource(1, id, 8)),
            6 => {
                let path = Path::Resource(1, id, 1);
                let value = Node::new(path, Value::Unsigned(rng.pick(&[1, 60, 600])));
                return self.write(case, index, RequestType::Put, path, &[value]);
            }
            _ => any_request(rng),
        };
        self.send(case, index, &mut request);
    }

    /// A server writes the next block of the large value, or one that is not the next.
    fn write_block(&mut self, case: &mut Case) {
        let rng = &mut case.rng;
        let connected: Vec<_> = (0..self.peers.len())
            .filter(|index| self.connected.contains(&self.peers[*index]))
            .collect();
        if connected.is_empty() {
            return;
        }
        let mut index = rng.pick(&connected);
        let writer = self.device.objects.3.writer;
        let next = writer.map_or(0, |(_, next)| next / 16);
        if let Some((writer, _)) = writer
            && rng.percent(70)
        {
            // Mostly the one that has begun.
            let accounts = &self.device.objects.1.accounts;
            let id = accounts.get(&writer).map(|account| account.short_server_id);
            let is_writer = |index: &&usize| self.peers[**index].short_server_id() == id;
            index = *connected.iter().find(is_writer).unwrap_or(&index);
        }
        let block = rng.pick(&[0, next, next, next, next, next + 1]) as u16;
        let more = u16::from(rng.percent(80));
        let mut request = rng.request(RequestType::Put, Path::Resource(LARGE, 0, 0));
        request.payload = vec![7; 16];
        let format = DataFormat::Opaque.content_format();
        set(&mut request, CoapOption::ContentFormat, format);
        set(&mut request, CoapOption::Block1, block << 4 | more << 3);
        self.send(case, index, &mut request);
    }

    fn write(
        &mut self,
        case: &mut Case,
        index: usize,
        method: RequestType,
        path: Path,
        nodes: &[Node],
    ) {
        let mut request = case.rng.request(method, path);
        if !nodes.is_empty() {
            let format = DataFormat::SenmlCbor;
            request.payload = format.encode(path, None, nodes).expect("a payload");
            let number = format.content_format();
            set(&mut request, CoapOption::ContentFormat, number);
        }
        self.send(case, index, &mut request);
    }

    /// Sends a request of a server.
    fn send(&mut self, case: &mut Case, index: usize, request: &mut Packet) {
        self.next_id = self.next_id.wrapping_add(1);
        request.header.message_id = self.next_id;
        request.header.set_type(MessageType::Confirmable);
        request.set_token(self.next_id.to_be_bytes().to_vec());
        if let Ok(datagram) = request.to_bytes() {
            self.link.send(&mut case.rng, 2 * index, datagram);
        }
    }

    /// A connection ends, or has another address. When a [spare](Endpoint::is_spare) one ends, what was
    /// sent over it still counts. When a device has another address, nothing counts that was sent over
    /// this connection and over those that have ended.
    fn forget_outstanding(&mut self, peer: Peer, ends: bool) {
        let link = self.links[&peer].clone();
        if !ends || !self.device.endpoint.is_spare(peer) {
            self.outstanding.remove(&link);
        }
        if !ends {
            let others = self.connected.iter().filter(|other| **other != peer);
            let others: Vec<_> = others.map(|other| &self.links[other]).collect();
            (self.outstanding).retain(|at, _| at.0 != link.0 || others.contains(&at));
            self.link(peer, link.0);
        }
    }

    /// There is a new connection to this host.
    fn link(&mut self, peer: Peer, host: String) {
        self.connections += 1;
        self.untold.remove(&peer);
        self.last_ids.remove(&peer);
        self.waiting.remove(&peer);
        self.links.insert(peer, (host, self.connections));
    }

    fn deliver(&mut self, case: &mut Case) -> bool {
        let Some((to, datagram)) = self.link.arrive(&mut case.rng) else {
            return false;
        };
        let peer = self.peers[to / 2];
        case.note(|| format!("{peer:?} {} {} at {:?}", to % 2, hex(&datagram), self.now));
        // What was sent over a connection is lost with it.
        if self.connected.contains(&peer) {
            if to % 2 == 0 {
                let at = self.links[&peer].clone();
                self.outstanding.entry(at).or_default().received(&datagram);
                if self.storing.is_some() {
                    // The endpoint drops it, so the request may still wait for its answer.
                    self.untold.insert(peer);
                }
                let End { endpoint, objects } = &mut self.device;
                endpoint.receive(peer, &datagram, objects, self.now);
            } else if let Ok(packet) = Packet::from_bytes(&datagram) {
                self.serve(case, to / 2, &packet);
            }
        }
        true
    }

    fn deliver_all(&mut self, case: &mut Case) {
        for _ in 0..PATIENCE {
            if !self.deliver(case) {
                break;
            }
            self.settle(case);
        }
    }

    /// Does what a server does with a message of the device.
    fn serve(&mut self, case: &mut Case, index: usize, packet: &Packet) {
        let MessageClass::Request(method) = packet.header.code else {
            return;
        };
        let peer = self.peers[index];
        let answers = self.answers[&peer.short_server_id().unwrap_or(0)];
        let path = packet.get_option(CoapOption::UriPath);
        let is_register = path.is_some_and(|path| path.iter().eq([b"rd"]));
        let code = match answers {
            Answers::Refuse(code) => code,
            Answers::Nothing => return,
            Answers::HangUp => {
                self.connected.remove(&peer);
                let End { endpoint, objects } = &mut self.device;
                if case.rng.percent(50) {
                    case.count("ended with an alert");
                    endpoint.alert_received(peer, alert(&mut case.rng), objects, self.now);
                }
                self.forget_outstanding(peer, true);
                let End { endpoint, objects } = &mut self.device;
                return endpoint.disconnected(peer, objects, self.now);
            }
            Answers::Accept => match method {
                RequestType::Delete => ResponseType::Deleted,
                RequestType::Post if is_register && peer.short_server_id().is_some() => {
                    ResponseType::Created
                }
                _ => ResponseType::Changed,
            },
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
        let datagram = answer.to_bytes().expect("a small message");
        self.link.send(&mut case.rng, 2 * index, datagram);
        if peer.short_server_id().is_none() && code == ResponseType::Changed {
            let asked = match self.is_sensible {
                true => {
                    let mut asked = vec![(RequestType::Delete, Path::Root, Vec::new())];
                    asked.extend(account(&mut case.rng, 1));
                    asked
                }
                false if self.style.is_some() => plain_configuration(&mut case.rng, self.habit),
                false => configuration(&mut case.rng),
            };
            for (method, path, nodes) in asked {
                self.write(case, index, method, path, &nodes);
            }
            if self.is_sensible || case.rng.percent(90) {
                self.finish_bootstrap(case, index);
            }
        }
    }

    fn finish_bootstrap(&mut self, case: &mut Case, index: usize) {
        let mut finish = case.rng.request(RequestType::Post, Path::Root);
        finish.add_option(CoapOption::UriPath, "bs".into());
        self.send(case, index, &mut finish);
    }

    /// Lets the device do all there is to do now.
    fn settle(&mut self, case: &mut Case) {
        for _ in 0..PATIENCE {
            let End { endpoint, objects } = &mut self.device;
            if endpoint.poll_timeout().is_some_and(|due| due <= self.now) {
                case.count("timeouts");
                endpoint.handle_timeout(objects, self.now);
                // Another may be due at once, but not for ever.
            }
            let mut is_done = true;
            while let Some(event) = self.device.endpoint.poll_event() {
                is_done = false;
                self.event(case, event);
            }
            if let Some(transmit) = self.device.endpoint.poll_transmit(self.now) {
                is_done = false;
                self.transmit(case, transmit);
            }
            let due = self.device.endpoint.poll_timeout();
            if is_done && due.is_none_or(|due| due > self.now) {
                return self.check(case, due);
            }
        }
        panic!("it goes round without a pause");
    }

    /// What is to be so whenever the device is done.
    fn check(&mut self, case: &mut Case, due: Option<Duration>) {
        // It keeps the account for one that has begun, which shows once its request is sent.
        let begins = self.may_wait();
        if self.bootstrap.is_none()
            && !self.by_server
            && !begins
            && self.purge_at.is_some_and(|at| at <= self.now)
        {
            let servers = bootstrap::servers(&mut self.device.objects);
            let keeps = self.config.bootstrap.keep_last_account;
            assert!(
                servers.is_empty() && keeps,
                "the bootstrap server is still there"
            );
            self.purge_at = None;
        }
        let endpoint = &self.device.endpoint;
        if self.storing.is_some() {
            assert_eq!(endpoint.may_sleep(), None, "it sleeps before it is stored");
        }
        if let Some(sleep) = endpoint.may_sleep() {
            case.count("slept");
            assert_eq!(sleep.until, due, "it does not wake for what is due");
        }
        let ids = endpoint.servers().map(|server| server.short_server_id);
        let ids: Vec<_> = ids.collect();
        if let Some((writer, _)) = self.device.objects.3.writer {
            let mut servers = endpoint.servers();
            let server = servers.find(|server| server.server_instance == writer);
            let server = server.expect("an object waits for a server that is gone");
            let peers = endpoint.peers().filter_map(|peer| peer.short_server_id());
            assert!(
                peers.into_iter().any(|id| id == server.short_server_id),
                "an object waits for a server without a connection"
            );
        }
        let is_registered = |id: &u16| {
            let client = endpoint.client(*id).expect("the client of a server");
            client.is_registered()
        };
        if due.is_none() && endpoint.is_active() && self.storing.is_none() {
            case.count("nothing more to do");
            let mut accounts = self.device.objects.0.accounts.values();
            let can_bootstrap = accounts.any(|account| account.is_bootstrap);
            assert!(!ids.is_empty() || !can_bootstrap, "it does not bootstrap");
            // It has said that there is to be no other sequence, or waits for one that has, and that
            // blocks those after it.
            let accounts = &self.device.objects.1.accounts;
            let is_over = |it: &&ServerInstance| {
                it.sequence_delay == Some(u32::MAX) && !is_registered(&it.short_server_id)
            };
            let over = || accounts.values().filter(is_over);
            let mut blocking = over().filter(|it| it.block_on_failure == Some(true));
            let is_blocked = blocking.any(|it| it.registration_order.is_some());
            let is_given_up = |id: &u16| {
                let is_it = |it: &&ServerInstance| it.short_server_id == *id;
                let mut own = accounts.values().filter(is_it);
                over().any(|it| it.short_server_id == *id)
                    || is_blocked && own.any(|it| it.registration_order.is_some())
            };
            assert!(
                (ids.iter()).all(|id| is_registered(id) || is_given_up(id))
                    || self.config.last_resort.is_none(),
                "a server is lost, and nothing says so"
            );
        }
        let held = memory().saturating_sub(self.started + self.noted());
        case.check_memory("memory", held, self.limit);
    }

    /// The memory for what this takes note of itself. Without protections there can be ten
    /// thousand connections in ten days.
    fn noted(&self) -> usize {
        let times = self.triggered.values().map(Vec::capacity).sum::<usize>() + self.own.capacity();
        self.peers.capacity() * size_of::<Peer>()
            + self.asked_over.capacity()
            + times * size_of::<Duration>()
    }

    fn event(&mut self, case: &mut Case, event: Event) {
        case.note(|| format!("{event:?} at {:?}", self.now));
        match event {
            Event::Server {
                short_server_id,
                event,
                ..
            } => self.client_event(case, short_server_id, &event),
            Event::Bootstrap(event) => match event {
                bootstrap::Event::Finished {
                    servers, changes, ..
                } => {
                    case.count("bootstraps finished");
                    assert!(servers.len() <= self.config.bootstrap.max_servers);
                    let objects = &self.device.objects;
                    self.storing = Some(Storing {
                        changes,
                        servers,
                        objects: (objects.0.clone(), objects.1.clone()),
                    });
                    if self.style.is_some() || self.is_sensible || case.rng.percent(60) {
                        self.store(case);
                    }
                }
                bootstrap::Event::Failed { retry_at, .. } => {
                    let by_server = std::mem::take(&mut self.by_server);
                    if by_server {
                        case.count("started by the bootstrap server and failed");
                        // The device's own goes on, which is what the application wants.
                        self.is_wanted &= retry_at.is_none();
                    } else if retry_at.is_none() {
                        case.count("bootstraps failed");
                        self.bootstrap_ended();
                    }
                }
                bootstrap::Event::Started if self.bootstrap.is_none() => {
                    assert!(self.config.listen, "nobody has asked for it");
                    case.count("bootstraps that the bootstrap server starts");
                    self.by_server = true;
                }
                bootstrap::Event::Inconsistent(Inconsistency::TooManyServers) => {
                    case.count("too many servers");
                }
                _ => {}
            },
            Event::AccountPurged { .. } => self.purged(case),
            other => panic!("{other:?}"),
        }
    }

    fn client_event(&mut self, case: &mut Case, id: u16, event: &ClientEvent) {
        match event {
            ClientEvent::Registered => {
                case.count("registered");
                self.not_before.remove(&id);
                if self.purge_at.is_none() {
                    self.purge_at = self.timeout().map(|timeout| self.now + timeout);
                }
            }
            ClientEvent::RegisterFailed { retry_at, .. } => {
                case.count("refused or failed");
                let least = match self.were_busy.remove(&id) {
                    true => Duration::ZERO,
                    false => self.pause(id, retry_at.is_none()),
                };
                if let Some(at) = retry_at {
                    assert!(*at >= self.now + least, "it tries again too soon");
                } else {
                    case.count("gave up on a server");
                }
                let until = retry_at.unwrap_or(self.now + least);
                self.not_before.insert(id, (until, retry_at.is_none()));
            }
            ClientEvent::RegistrationLost(Failure::Refused {
                retry_after: Some(wait),
                ..
            }) if !wait.is_zero() => {
                case.count("too busy for an Update");
                self.were_busy.insert(id);
            }
            ClientEvent::Disabled { .. } => case.count("disabled"),
            ClientEvent::Executed(Path::Resource(1, _, 9)) => {
                // One that the application wants, and that waits to be sent, will do.
                let will_do = self.bootstrap.is_some() || (self.is_wanted && !self.by_server);
                if !will_do && self.asking.insert(id) && self.may_wait() {
                    self.covered.insert(id);
                }
            }
            ClientEvent::Deregistered => case.count("deregistered"),
            ClientEvent::Sent => self.send_value(case),
            _ => {}
        }
    }

    /// The least there has to be between an attempt with this server and the next.
    fn pause(&self, id: u16, is_last: bool) -> Duration {
        let mut accounts = self.device.objects.1.accounts.values();
        let account = accounts.find(|account| account.short_server_id == id);
        let retry = &self.config.client.retry;
        let seconds = |seconds: u32| Duration::from_secs(seconds.into());
        let timer = account.and_then(|account| account.retry_timer);
        let timer = timer.map_or(retry.timer, seconds);
        let delay = account.and_then(|account| account.sequence_delay);
        if is_last {
            // With none it is never, and with the greatest value neither.
            if delay == Some(u32::MAX) {
                return 1000 * DAY;
            }
            let resort = (self.config.last_resort).map_or(1000 * DAY, |resort| resort.max(DAY));
            return delay.map_or(resort, |delay| seconds(delay).max(resort));
        }
        let delay = delay.map_or(retry.sequence_delay, seconds);
        timer.min(delay).max(SECOND)
    }

    fn transmit(&mut self, case: &mut Case, transmit: Transmit) {
        let (peer, datagram) = match transmit {
            Transmit::Connect(peer) => {
                assert!(self.config.listen && !self.connected.contains(&peer));
                assert!(self.device.endpoint.security_instance(peer).is_some());
                if !self.peers.contains(&peer) {
                    self.peers.push(peer);
                }
                return self.connect(case, peer);
            }
            Transmit::Close(peer) => {
                self.connected.remove(&peer);
                self.links.remove(&peer);
                return;
            }
            Transmit::Datagram(peer, datagram) => (peer, datagram),
            other => panic!("{other:?}"),
        };
        let index = self.peers.iter().position(|known| *known == peer);
        let index = index.unwrap_or_else(|| {
            self.peers.push(peer);
            self.peers.len() - 1
        });
        let packet = Packet::from_bytes(&datagram).expect("a message");
        let is_request = matches!(packet.header.code, MessageClass::Request(_));
        let request_id = is_request.then_some(packet.header.message_id);
        self.asked_over.resize(self.peers.len(), false);
        if peer.short_server_id().is_none()
            && is_request
            && !std::mem::replace(&mut self.asked_over[index], true)
        {
            self.bootstrap_began(case);
        }
        // Also one that cannot be sent keeps its place.
        let instance = self.device.endpoint.security_instance(peer);
        let is_there = instance.is_some_and(|instance| {
            host(&self.device.objects.0.accounts[&instance].uri) == host(&uri(0))
        });
        let is_linked = self.links.get(&peer);
        if is_request && (is_there || is_linked.is_some_and(|link| link.0 == host(&uri(0)))) {
            self.requested_at = Some(self.now);
        }
        self.check_register(case, peer, &datagram);
        if self.connected.contains(&peer) {
            let nstart = self.nstart();
            let at = self.links[&peer].clone();
            if let Some(id) = request_id {
                self.take_turns(case, peer, id);
            }
            if case.rng.percent(self.unsent) {
                case.count("not sent");
                if is_request {
                    self.untold.insert(peer);
                }
                return self.device.endpoint.not_sent(peer, &datagram);
            }
            // Over a connection that is there it may be sent again also when an answer came.
            let links: Vec<_> = self.links.values().collect();
            (self.outstanding).retain(|other, it| links.contains(&other) || it.count(self.now) > 0);
            let others = self.outstanding.iter();
            let others = others.filter(|(other, _)| other.0 == at.0 && **other != at);
            let others = others.map(|(_, it)| it.count(self.now)).sum::<usize>();
            if others > 0 {
                case.count("outstanding on another connection to the server");
            }
            let outstanding = self.outstanding.entry(at).or_default();
            outstanding.sent_with(case, &datagram, nstart, others, self.now);
            return self.link.send(&mut case.rng, 2 * index + 1, datagram);
        }
        self.connect(case, peer);
    }

    fn connect(&mut self, case: &mut Case, peer: Peer) {
        let End { endpoint, objects } = &mut self.device;
        if let Some(instance) = endpoint.security_instance(peer) {
            let account = &objects.0.accounts[&instance];
            assert_eq!(account.short_server_id, peer.short_server_id());
            if case.rng.percent(95) {
                self.connected.insert(peer);
                let host = host(&account.uri);
                self.link(peer, host);
                let End { endpoint, objects } = &mut self.device;
                endpoint.connected(peer, objects, self.now);
            } else {
                // It may be forged.
                if case.rng.percent(50) {
                    endpoint.alert_received(peer, alert(&mut case.rng), objects, self.now);
                }
                endpoint.disconnected(peer, objects, self.now);
            }
        }
    }

    /// Never two attempts to a server closer than its pause.
    fn check_register(&mut self, case: &mut Case, peer: Peer, datagram: &[u8]) {
        let packet = Packet::from_bytes(datagram).expect("a message");
        let path = packet.get_option(CoapOption::UriPath);
        let is_register = packet.header.code == MessageClass::Request(RequestType::Post)
            && path.is_some_and(|path| path.iter().eq([b"rd"]))
            && peer.short_server_id().is_some();
        let endpoint = &self.device.endpoint;
        if is_register && endpoint.is_spare(peer) {
            // The server would hold a registration that nothing ends.
            let server = &self.links[&peer].0;
            let mut servers = endpoint.servers();
            let mut leaving = endpoint.peers().filter(|peer| !endpoint.is_spare(*peer));
            assert!(
                servers.any(|account| host(&account.uri) == *server)
                    || leaving.any(|peer| self.links[&peer].0 == *server),
                "a Register is sent again to a server that is gone"
            );
            case.count("registers sent again over a spare connection");
        }
        // One that the device is about to deregister from may send again a Register that was on its
        // way, while there is another account with its ID.
        let is_leaving = self.device.endpoint.security_instance(peer).is_none();
        if is_register
            && !is_leaving
            && let Some(id) = peer.short_server_id()
            && let Some((until, was_last)) = self.not_before.remove(&id)
        {
            assert!(
                self.now >= until,
                "it registers at {:?} and not {until:?}",
                self.now
            );
            if was_last {
                case.count("began again after a day");
            }
        }
    }

    /// Never two bootstraps closer than the limit.
    fn bootstrap_began(&mut self, case: &mut Case) {
        let cause = if self.is_asked || std::mem::take(&mut self.is_wanted) {
            Cause::Application
        } else if self.asking.is_empty() {
            Cause::Device
        } else {
            Cause::Server
        };
        let is_over =
            |ended: Option<Duration>, least| ended.is_none_or(|at| self.now >= at + least);
        let own_is_over = is_over(self.ended, self.config.bootstrap_pause.max(SECOND));
        let mut asking = self.asking.iter();
        let is_allowed = match cause {
            Cause::Application => true,
            // It may also be the device's own turn.
            Cause::Server => {
                own_is_over
                    || !self.config.limit_triggers
                    || asking.any(|id| is_over(self.triggered_ended.get(id).copied(), MINUTE))
            }
            Cause::Device => own_is_over,
        };
        assert!(
            self.is_blind || is_allowed,
            "it bootstraps again at {:?}, too soon",
            self.now
        );
        case.count(match cause {
            Cause::Application => "bootstraps for the application",
            Cause::Server => "bootstraps triggered",
            Cause::Device => "bootstraps by itself",
        });
        if cause == Cause::Device {
            self.own.push(self.now);
        }
        for id in &self.asking {
            self.triggered.entry(*id).or_default().push(self.now);
        }
        self.bootstrap = Some(cause);
        self.asked = self.take_asking();
        self.is_asked = false;
    }

    /// Whatever came before, once all servers accept the device it registers with one by itself.
    fn finish(&mut self, case: &mut Case) {
        case.note(|| "all works from now on".to_owned());
        self.link.heal();
        self.unsent = 0;
        self.is_sensible = true;
        self.store(case);
        // When it fails, the pause before the next bootstrap begins now.
        self.settle(case);
        for answers in self.answers.values_mut() {
            *answers = Answers::Accept;
        }
        // Each wait between attempts is twice as long as the last, so some values, and those that the
        // network has changed, have a server left alone for years. That is what was asked for.
        let mut waits_for_years = false;
        for account in self.device.objects.1.accounts.values_mut() {
            let count = account.retry_count.unwrap_or(1).max(1);
            let timer = account.retry_timer.unwrap_or(60).max(1);
            let longest = u64::from(timer) << (count - 1).min(31);
            let delays = [
                account.registration_delay,
                account.sequence_delay,
                account.disable_timeout,
            ];
            let delays = delays.into_iter().flatten().map(u64::from);
            if delays
                .chain([longest])
                .any(|delay| delay > 2 * DAY.as_secs())
            {
                *account = ServerInstance::new(account.short_server_id, 600);
                waits_for_years = true;
            }
        }
        // An application that wants no last resort has to do this. And without an account of
        // any server there is nothing it could do.
        if waits_for_years
            || self.is_stopped
            || !self.device.endpoint.is_active()
            || self.config.last_resort.is_none()
        {
            self.start(case);
            if !self.device.endpoint.is_active() {
                return case.count("without any account");
            }
        }
        let end = self.now + 5 * DAY;
        loop {
            self.deliver_all(case);
            let endpoint = &self.device.endpoint;
            let is_registered = |id| {
                let client = endpoint.client(id);
                client.is_some_and(lwm2m_client::Client::is_registered)
            };
            if (0..5).any(is_registered) {
                return;
            }
            let due = endpoint.poll_timeout().expect("it is lost for ever");
            assert!(due <= end, "it takes until {due:?}");
            self.now = due.max(self.now);
            self.settle(case);
        }
    }
}
