//! Two accounts of one server, which have one limit together to what is outstanding.
//!
//! Each value is there once, as they only grow, so that a value that is missing can be told. The
//! server has it confirmed when it does not fit in one message, so in the runs with many changes
//! nothing is stored.
//!
//! In some runs an account is disabled for a while, has a `pmin`, or loses its right to the values, or
//! the server cancels an observation. It does not cover other attributes, late answers, an account that
//! is deleted, or instances that go.

use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    rc::Rc,
    time::Duration,
};

#[cfg(not(feature = "access-control"))]
use lwm2m_client::{Contents, Definition, Error, Request};
use lwm2m_client::{
    Object, Objects,
    endpoint::{Config, Endpoint, Event, Peer, Transmit},
    objects::{Credentials, Device, Security, SecurityAccount, Server, ServerInstance},
};
use lwm2m_core::{
    coap::{CoapOption, MessageClass, MessageType, Packet, RequestType, ResponseType},
    data::{DataFormat, DecodeOptions, Value, ValueType},
    observe::{self, Action, Order},
    path::Path,
    random::Random,
    registration::Register,
};

use super::{
    ACK_TIMEOUT, ASK_AGAIN, COUNTS, Dice, Fault, GOES_ON, LEAVES, Meters, SPACING, accept,
    has_more, is_register, seconds,
};

/// What a server may lose the right to, which is all that is observed.
const LOSABLE: Path = Path::Instance(3300, 0);

/// The two accounts.
const ACCOUNTS: [u16; 2] = [1, 3];

/// From when on what is not acknowledged has the client store values: when it is sent again at the
/// latest, and some more.
const GRACE: Duration = Duration::from_millis(3100);

/// How long the client may take at most when nothing is lost, for each of the observations.
const TURN: Duration = Duration::from_secs(8);

const QUIET: Duration = Duration::from_secs(900);

/// The numbers of the device, which all its clients take from.
#[derive(Clone)]
struct Shared(Rc<RefCell<Dice>>);

impl Random for Shared {
    fn fill(&mut self, bytes: &mut [u8]) {
        bytes.fill_with(|| self.0.borrow_mut().next() as u8);
    }
}

enum Next {
    ToClient(Peer, Vec<u8>),
    ToServer(Peer, Vec<u8>),
    Change,
    Update,
    /// The server gives up on a request to observe that is not answered, or sends it again.
    Ask(usize, u16),
    /// The server does not want this any more, and says so or only rejects the next notification.
    Cancel(usize, bool),
    /// It wants it again, unless it has it already.
    Observe(usize),
    /// The server disables this account.
    Disable(u16),
    /// This account has no right to the values from now on, or has it again.
    Lose(u16),
    Regain(u16),
    /// The server has heard nothing of this for long, and asks again if it has the same token still.
    Refresh(usize, Vec<u8>),
}

struct Things {
    security: Security,
    server: Server,
    meters: Meters,
    device: Device,
    /// Only in the runs where an account loses a right.
    #[cfg(feature = "access-control")]
    access: Option<lwm2m_client::objects::AccessControl>,
    /// Without the feature a device can have several servers only with one of its own.
    #[cfg(not(feature = "access-control"))]
    access: OwnRights,
}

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

impl Objects for Things {
    fn get(&mut self, index: usize) -> Option<&mut dyn Object> {
        match index {
            0 => Some(&mut self.security),
            1 => Some(&mut self.server),
            2 => Some(&mut self.meters),
            3 => Some(&mut self.device),
            #[cfg(feature = "access-control")]
            4 => Some(self.access.as_mut()?),
            #[cfg(not(feature = "access-control"))]
            4 => Some(&mut self.access),
            _ => None,
        }
    }
}

impl Things {
    /// Has the Access Control object say what these accounts may do.
    #[cfg(feature = "access-control")]
    fn permit(&mut self, lost: &BTreeSet<u16>) {
        use lwm2m_client::objects::{AccessControlInstance as Rights, AccessRights};

        let access = self.access.get_or_insert_default();
        for (object, instance) in [(1, 1), (1, 3), (3, 0), (3300, 0), (3300, 1)] {
            let mut rights = Rights::new(object, instance, ACCOUNTS[0]);
            for id in ACCOUNTS {
                let may = match object == 3300 && lost.contains(&id) {
                    true => AccessRights::NONE,
                    false => AccessRights::READ | AccessRights::EXECUTE,
                };
                rights.rights.insert(id, may);
            }
            access.put(rights);
        }
    }

    #[cfg(not(feature = "access-control"))]
    fn permit(&mut self, _: &BTreeSet<u16>) {}
}

/// What the server observes with one account.
struct Watch {
    account: u16,
    leaf: Path,
    is_wanted: bool,
    /// Empty while it is not observed.
    token: Vec<u8>,
    /// The request that is not answered, and whether it was sent.
    asked: Option<(Packet, bool)>,
    /// Since when the client has a request that it has not answered.
    to_answer: Option<Duration>,
    /// Whether the client has answered since it registered.
    is_observed: bool,
    /// Since when it has a value that the client has not sent.
    owed: Option<Duration>,
    /// When the client last sent one of its values.
    sent_at: Option<Duration>,
    order: Order,
    got: Option<f64>,
    /// The values that are to be stored, and those that came.
    expected: Vec<(Duration, f64)>,
    received: Vec<f64>,
}

impl Watch {
    /// Notes that the observation is over.
    fn forget(&mut self) {
        self.token.clear();
        self.asked = None;
        self.to_answer = None;
        self.is_observed = false;
        self.owed = None;
        self.sent_at = None;
        self.got = None;
        self.expected.clear();
    }
}

struct Outstanding {
    peer: Peer,
    id: u16,
    token: Vec<u8>,
    first_sent: Duration,
    is_request: bool,
    /// Until when at least the client waits for the acknowledgement of the last transmission, and how
    /// long that is.
    attempt_until: Duration,
    timeout: Duration,
    /// Whether its observation may have ended or begun again, so that it is not sent again (RFC 7641,
    /// section 4.5.2).
    may_be_over: bool,
}

impl Outstanding {
    /// Whether it is certain to be outstanding still.
    fn counts(&self, now: Duration) -> bool {
        let limit = if self.is_request { COUNTS } else { GOES_ON };
        now < self.first_sent + limit && !(self.may_be_over && self.attempt_until <= now)
    }
}

struct World {
    dice: Dice,
    endpoint: Endpoint<Shared>,
    objects: Things,
    now: Duration,
    next: BTreeMap<(Duration, u64), Next>,
    count: u64,
    loss: u64,
    calm: bool,
    delay: Duration,
    unconfirmed: u64,
    /// Whether each value is to be stored that cannot be sent.
    stores: bool,
    /// When the server does not answer an Update.
    mute: std::ops::Range<Duration>,
    nstart: usize,
    connected: BTreeSet<Peer>,
    /// The Register that each account is registered by.
    registered_by: BTreeMap<u16, (Peer, u16)>,
    /// The last Register of each, also of one that is over.
    last_register: BTreeMap<u16, (Peer, u16)>,
    /// The accounts without a right to the values, and those that had none for a while.
    lost: BTreeSet<u16>,
    had_none: BTreeSet<u16>,
    /// The `pmin` of each.
    min_period: BTreeMap<u16, Duration>,
    /// Looks at any time whether there is something to send that `poll_timeout` did not tell of.
    looks: Option<Dice>,
    watches: Vec<Watch>,
    message_id: u16,
    outstanding: Vec<Outstanding>,
    spaced: Vec<(Peer, Duration)>,
    /// The messages that were seen, of the connections there are.
    seen: BTreeSet<(Peer, bool, u16)>,
    /// The values of each, and since when.
    past: BTreeMap<Path, Vec<(Duration, f64)>>,
    course: Option<Vec<String>>,
}

impl World {
    fn new(run: u64, tell: bool) -> Self {
        let mut dice = Dice((run + 1).wrapping_mul(0xa076_1d64_78bd_642f));
        for _ in 0..4 {
            dice.next();
        }
        let calm = dice.percent(40);
        let stores = dice.percent(60);
        let nstart = dice.pick(&[1, 1, 2]);
        let mut config = Config::default();
        config.client.confirm_every = seconds(if stores {
            0.0
        } else {
            dice.pick(&[0.0, 7.0, 60.0])
        });
        config.client.max_stored_notifications = if stores { super::ROOM } else { 0 };
        config.client.transfers.exchange.nstart = nstart;
        config.bootstrap.transfers.exchange.nstart = nstart;
        config.client.max_waiting_requests = 64;

        let mut objects = Things {
            security: Security::new(SecurityAccount::server(
                ACCOUNTS[0],
                "coap://server.example.com",
                Credentials::None,
            )),
            server: Server::default(),
            meters: Meters {
                values: LEAVES.map(|leaf| (leaf, 0.0)).into(),
                is_gone: false,
                slow: BTreeSet::new(),
                asked: vec![],
            },
            device: Device::default(),
            #[cfg(feature = "access-control")]
            access: None,
            #[cfg(not(feature = "access-control"))]
            access: OwnRights,
        };
        let mut fate = Dice(run.wrapping_mul(0x9e37_79b9_7f4a_7c15) + 5);
        fate.next();
        let mut min_period = BTreeMap::new();
        for id in ACCOUNTS {
            let account =
                SecurityAccount::server(id, "coap://server.example.com", Credentials::None);
            objects.security.accounts.insert(id, account);
            let min: u32 = if stores { 0 } else { fate.pick(&[0, 0, 2, 10]) };
            min_period.insert(id, Duration::from_secs(min.into()));
            let mut server = ServerInstance::new(id, 86_400);
            server.default_min_period = (min > 0).then_some(min);
            server.disable_timeout = Some(fate.pick(&[1, 30]));
            objects.server.accounts.insert(id, server);
        }
        objects
            .security
            .accounts
            .retain(|id, _| ACCOUNTS.contains(id));

        let watches = [0, 1].into_iter().flat_map(|side| {
            LEAVES[..2].iter().map(move |leaf| Watch {
                account: ACCOUNTS[side],
                leaf: *leaf,
                is_wanted: true,
                token: vec![],
                asked: None,
                to_answer: None,
                is_observed: false,
                owed: None,
                sent_at: None,
                order: Order::default(),
                got: None,
                expected: vec![],
                received: vec![],
            })
        });
        let watches = watches.filter(|_| dice.percent(75)).collect();
        let random = Shared(Rc::new(RefCell::new(Dice(run + 77))));
        let endpoint = Endpoint::new(Register::new("dev", 0), config, random).unwrap();
        let start = seconds(1000.0);
        let mute = start + dice.up_to(seconds(60.0));
        let mute = mute..mute + dice.up_to(seconds(if calm { 0.0 } else { 40.0 }));
        let mut world = Self {
            endpoint,
            objects,
            now: start,
            next: BTreeMap::new(),
            count: 0,
            loss: if calm { 0 } else { dice.pick(&[0, 10, 30]) },
            calm,
            delay: seconds(dice.pick(&[0.05, 0.5])),
            unconfirmed: dice.pick(&[0, 50, 100]),
            stores,
            mute,
            nstart,
            connected: BTreeSet::new(),
            registered_by: BTreeMap::new(),
            last_register: BTreeMap::new(),
            lost: BTreeSet::new(),
            had_none: BTreeSet::new(),
            min_period,
            looks: fate.percent(50).then(|| Dice(fate.next())),
            watches,
            message_id: 0,
            outstanding: vec![],
            spaced: vec![],
            seen: BTreeSet::new(),
            past: LEAVES
                .map(|leaf| (leaf, vec![(Duration::ZERO, 0.0)]))
                .into(),
            course: tell.then(Vec::new),
            dice,
        };
        // All that is stored has to fit in one message.
        let mean = match stores {
            true => seconds(6.0),
            false => seconds(world.dice.pick(&[0.05, 0.5, 5.0])),
        };
        let mut at = Duration::ZERO;
        while at < seconds(90.0) {
            at += world.dice.up_to(2 * mean);
            world.after(at, Next::Change);
        }
        for _ in 0..world.dice.below(12) {
            let at = world.dice.up_to(seconds(90.0));
            world.after(at, Next::Update);
        }
        world.plan(&mut fate);
        world
    }

    /// Has some of the observations and accounts end, and rights go, for a while.
    fn plan(&mut self, fate: &mut Dice) {
        let length = seconds(90.0);
        if !self.watches.is_empty() && fate.percent(40) {
            for _ in 0..1 + fate.below(4) {
                let index = fate.below(self.watches.len() as u64) as usize;
                let at = fate.up_to(length);
                self.after(at, Next::Cancel(index, fate.percent(50)));
                let again = at + 2 * self.delay + fate.up_to(seconds(10.0));
                self.after(again, Next::Observe(index));
            }
        }
        if fate.percent(30) {
            for _ in 0..1 + fate.below(2) {
                let at = fate.up_to(length);
                self.after(at, Next::Disable(fate.pick(&ACCOUNTS)));
            }
        }
        if cfg!(feature = "access-control") && fate.percent(40) {
            self.objects.permit(&self.lost);
            for account in ACCOUNTS {
                let mut at = Duration::ZERO;
                for _ in 0..fate.below(6) {
                    at += fate.up_to(seconds(20.0));
                    self.after(at, Next::Lose(account));
                    let most = seconds(fate.pick(&[2.0, 15.0]));
                    at += fate.up_to(most);
                    self.after(at, Next::Regain(account));
                }
            }
        }
    }

    fn after(&mut self, wait: Duration, next: Next) {
        self.count += 1;
        self.next.insert((self.now + wait, self.count), next);
    }

    fn note(&mut self, what: impl FnOnce() -> String) {
        if let Some(course) = &mut self.course {
            course.push(format!("{:9.3} {}", self.now.as_secs_f64(), what()));
        }
    }

    fn run(&mut self) -> Result<(), Fault> {
        self.endpoint.start(&mut self.objects, self.now).unwrap();
        self.settle()?;
        let changes_end = self.next.last_key_value().unwrap().0.0;
        let end = changes_end + QUIET;
        let mut at_once = 0;
        while self.now < end {
            let planned = self.next.first_key_value().map(|((at, _), _)| *at);
            let due = self.endpoint.poll_timeout();
            let at = planned.into_iter().chain(due).min().unwrap_or(end).min(end);
            at_once = if at <= self.now && planned != Some(at) {
                at_once + 1
            } else {
                0
            };
            if at_once > 3 {
                return Err("poll_timeout does not move forward".into());
            }
            self.look_before(at)?;
            self.now = at.max(self.now);
            if self.now >= changes_end {
                self.loss = 0;
            }
            if planned == Some(at) {
                let (_, next) = self.next.pop_first().unwrap();
                self.happen(next)?;
            } else {
                self.endpoint.handle_timeout(&mut self.objects, self.now);
            }
            self.settle()?;
            self.check_turns()?;
        }
        self.check_end()
    }

    /// Checks that there is nothing to send at some time before this one, which is the next that
    /// something is to happen at.
    fn look_before(&mut self, at: Duration) -> Result<(), Fault> {
        let wait = at.saturating_sub(self.now).min(seconds(4.0));
        let Some(looks) = self.looks.as_mut().filter(|_| wait > seconds(0.002)) else {
            return Ok(());
        };
        self.now += looks.up_to(wait - seconds(0.001));
        (self.endpoint).handle_timeout(&mut self.objects, self.now);
        match self.endpoint.poll_transmit(self.now) {
            Some(it) => Err(format!("{it:?} is there before {at:?}")),
            None => Ok(()),
        }
    }

    fn happen(&mut self, next: Next) -> Result<(), Fault> {
        let now = self.now;
        match next {
            Next::ToClient(peer, datagram) => {
                let packet = Packet::from_bytes(&datagram).unwrap();
                let id = packet.header.message_id;
                let kind = packet.header.get_type();
                if matches!(kind, MessageType::Acknowledgement | MessageType::Reset) {
                    (self.outstanding).retain(|one| (one.peer, one.id) != (peer, id));
                }
                let client = peer
                    .short_server_id()
                    .and_then(|id| self.endpoint.client(id));
                let mut watches = self.watches.iter_mut();
                if observe::action(&packet) == Some(Action::Register)
                    && client.is_some_and(|client| client.is_registered())
                    && let Some(watch) = watches.find(|it| it.token == packet.get_token())
                {
                    watch.to_answer.get_or_insert(now);
                }
                let disables = packet.header.code == MessageClass::Request(RequestType::Post);
                if disables && client.is_some_and(|client| client.is_registered()) {
                    self.note(|| format!("{peer:?} is disabled"));
                    let account = peer.short_server_id().unwrap();
                    self.registered_by.remove(&account);
                    let watches = self.watches.iter_mut();
                    watches
                        .filter(|it| it.account == account)
                        .for_each(Watch::forget);
                }
                (self.endpoint).receive(peer, &datagram, &mut self.objects, now);
            }
            Next::ToServer(peer, datagram) => {
                self.serve(peer, &Packet::from_bytes(&datagram).unwrap())?;
            }
            Next::Change => {
                let leaf = self.dice.pick(&LEAVES[..2]);
                let past = self.past.get_mut(&leaf).unwrap();
                let value = past.last().unwrap().1 + 1.0;
                past.push((now, value));
                self.objects.meters.values.insert(leaf, value);
                self.note(|| format!("{leaf} is {value}"));
                let is_blocked = self.stores && self.is_blocked();
                for watch in &mut self.watches {
                    let has_right = !self.lost.contains(&watch.account);
                    if watch.leaf == leaf && watch.is_observed && has_right {
                        watch.owed.get_or_insert(now);
                        if is_blocked {
                            watch.expected.push((now, value));
                        }
                    }
                }
                (self.endpoint).values_changed(leaf, &mut self.objects, now);
            }
            Next::Update => {
                self.note(|| "the device asks for an Update".into());
                self.endpoint.update(&mut self.objects, now);
            }
            Next::Ask(index, id) => self.ask(index, id),
            Next::Cancel(index, says_so) => self.cancel(index, says_so),
            Next::Observe(index) => {
                let watch = &mut self.watches[index];
                watch.is_wanted = true;
                if watch.token.is_empty() && self.registered_by.contains_key(&watch.account) {
                    self.observe(index, true);
                }
            }
            Next::Refresh(index, token) => {
                let watch = &self.watches[index];
                let is_over = watch.token == token && !watch.is_observed;
                if is_over && self.registered_by.contains_key(&watch.account) {
                    self.observe(index, true);
                }
            }
            Next::Disable(account) => {
                if let Some((peer, _)) = self.registered_by.get(&account).copied() {
                    let uri = format!("/1/{account}/4");
                    let packet = self.request(RequestType::Post, &uri, vec![0xff]);
                    self.send(Next::ToClient(peer, packet.to_bytes().unwrap()));
                }
            }
            Next::Lose(account) => {
                self.note(|| format!("{account} has no right"));
                self.lost.insert(account);
                self.objects.permit(&self.lost);
                for watch in &mut self.watches {
                    if watch.account == account {
                        watch.owed = None;
                        watch.expected.clear();
                    }
                }
                // Another server that takes a right away need not be known of at once.
                if self.dice.percent(50) {
                    (self.endpoint).values_changed(LOSABLE, &mut self.objects, now);
                    self.endpoint.objects_changed(&mut self.objects, now);
                }
            }
            Next::Regain(account) => {
                self.note(|| format!("{account} has the right again"));
                self.lost.remove(&account);
                self.had_none.insert(account);
                self.objects.permit(&self.lost);
                (self.endpoint).values_changed(LOSABLE, &mut self.objects, now);
                self.endpoint.objects_changed(&mut self.objects, now);
                for index in 0..self.watches.len() {
                    let watch = &self.watches[index];
                    if watch.account == account && watch.is_wanted {
                        self.after(2 * self.delay, Next::Observe(index));
                    }
                }
            }
        }
        Ok(())
    }

    /// Whether the server has not acknowledged something for so long that values are to be stored.
    fn is_blocked(&self) -> bool {
        let late = |one: &&Outstanding| one.first_sent + GRACE <= self.now && one.counts(self.now);
        let late: Vec<_> = self.outstanding.iter().filter(late).collect();
        // One that was given up may be forgotten with its connection.
        let recent = late.iter().all(|one| self.now < one.first_sent + GOES_ON);
        recent && (late.len() >= self.nstart || late.iter().any(|one| !one.is_request))
    }

    fn send(&mut self, next: Next) {
        if !self.dice.percent(self.loss) {
            let delay = self.dice.up_to(self.delay);
            self.after(delay, next);
        }
    }

    fn settle(&mut self) -> Result<(), Fault> {
        self.take_events();
        for account in ACCOUNTS {
            let client = self.endpoint.client(account);
            if !client.is_some_and(|client| client.is_registered()) {
                self.note_over(account, None);
            }
        }
        while let Some(transmit) = self.endpoint.poll_transmit(self.now) {
            match transmit {
                Transmit::Datagram(peer, datagram) if self.connected.contains(&peer) => {
                    self.check_sent(peer, &Packet::from_bytes(&datagram).unwrap())?;
                    self.send(Next::ToServer(peer, datagram));
                }
                Transmit::Datagram(peer, _) | Transmit::Connect(peer) => {
                    self.note(|| format!("a connection for {peer:?}"));
                    self.connected.insert(peer);
                    (self.endpoint).connected(peer, &mut self.objects, self.now);
                }
                Transmit::Close(peer) => {
                    self.note(|| format!("no connection for {peer:?}"));
                    self.connected.remove(&peer);
                    self.seen.retain(|(of, ..)| *of != peer);
                    self.spaced.retain(|(of, _)| *of != peer);
                    (self.outstanding).retain(|one| one.peer != peer || one.is_request);
                    self.next.retain(|_, next| {
                        !matches!(next, Next::ToClient(of, _) | Next::ToServer(of, _) if *of == peer)
                    });
                }
                other => return Err(format!("{other:?}")),
            }
        }
        self.take_events();
        Ok(())
    }

    fn take_events(&mut self) {
        while let Some(event) = self.endpoint.poll_event() {
            self.note(|| format!("{event:?}"));
            if let Event::Server {
                short_server_id,
                event:
                    lwm2m_client::Event::Observed(path) | lwm2m_client::Event::ObservationEnded(path),
                ..
            } = &event
            {
                self.note_over(*short_server_id, Some(*path));
            }
            if let Event::Server {
                short_server_id,
                event: lwm2m_client::Event::ObservationEnded(path),
                ..
            } = event
            {
                // The server rejected a message of it, with a token that it had given up on. Or it has no
                // right any more, and may never get the message that says so.
                for index in 0..self.watches.len() {
                    let watch = &mut self.watches[index];
                    if watch.account == short_server_id && watch.leaf == path {
                        watch.expected.clear();
                        watch.is_observed = false;
                        let token = watch.token.clone();
                        self.after(seconds(200.0), Next::Refresh(index, token));
                    }
                }
            }
        }
    }

    /// Notes that the observation of this path has ended or begun again, or that all have ended.
    fn note_over(&mut self, account: u16, path: Option<Path>) {
        for one in self.outstanding.iter_mut().filter(|one| !one.is_request) {
            let mut watches = self.watches.iter();
            let is_it = |watch: &Watch| {
                watch.token == one.token && path.is_none_or(|path| path == watch.leaf)
            };
            // One with a token that the server has given up on is not known any more.
            let is_known = self.watches.iter().any(|watch| watch.token == one.token);
            one.may_be_over |=
                one.peer.short_server_id() == Some(account) && (!is_known || watches.any(is_it));
        }
    }

    // The server.

    fn reply(&mut self, kind: MessageType, peer: Peer, to: &Packet, code: MessageClass) {
        let mut reply = Packet::new();
        reply.header.set_type(kind);
        reply.header.code = code;
        reply.header.message_id = to.header.message_id;
        if code != MessageClass::Empty {
            reply.set_token(to.get_token().to_vec());
        }
        if code == MessageClass::Response(ResponseType::Created) {
            reply.add_option(CoapOption::LocationPath, b"rd".to_vec());
            reply.add_option(CoapOption::LocationPath, b"1".to_vec());
        }
        self.send(Next::ToClient(peer, reply.to_bytes().unwrap()));
    }

    fn serve(&mut self, peer: Peer, packet: &Packet) -> Result<(), Fault> {
        let account = peer.short_server_id().unwrap();
        match packet.header.code {
            MessageClass::Request(RequestType::Post) => {
                let code = if is_register(packet) {
                    let by = (peer, packet.header.message_id);
                    if self.last_register.insert(account, by) != Some(by) {
                        self.registered_by.insert(account, by);
                        self.note(|| format!("the server has a registration of {account}"));
                        for index in 0..self.watches.len() {
                            if self.watches[index].account == account {
                                let watch = &mut self.watches[index];
                                if !std::mem::take(&mut watch.is_observed) {
                                    // It was passed over on the registration before.
                                    watch.expected.clear();
                                }
                                if watch.is_wanted {
                                    self.observe(index, true);
                                }
                            }
                        }
                    }
                    ResponseType::Created
                } else if self.mute.contains(&self.now) {
                    return Ok(());
                } else {
                    ResponseType::Changed
                };
                let code = MessageClass::Response(code);
                self.reply(MessageType::Acknowledgement, peer, packet, code);
            }
            MessageClass::Request(RequestType::Delete) => {
                let code = MessageClass::Response(ResponseType::Deleted);
                self.reply(MessageType::Acknowledgement, peer, packet, code);
            }
            MessageClass::Request(other) => return Err(format!("a request with {other:?}")),
            MessageClass::Response(code) => {
                let is_ack = packet.header.get_type() == MessageType::Acknowledgement;
                let mut watches = self.watches.iter_mut().enumerate();
                let Some((index, watch)) = watches.find(|(_, it)| it.token == packet.get_token())
                else {
                    if !is_ack {
                        self.reply(MessageType::Reset, peer, packet, MessageClass::Empty);
                    }
                    return Ok(());
                };
                if code == ResponseType::Unauthorized {
                    // What was sent may be told so only once the right is there again.
                    watch.forget();
                    self.note(|| format!("{account} has {index} no more"));
                    if packet.header.get_type() == MessageType::Confirmable {
                        let empty = MessageClass::Empty;
                        self.reply(MessageType::Acknowledgement, peer, packet, empty);
                    }
                    if !self.lost.contains(&account) {
                        self.after(2 * self.delay, Next::Observe(index));
                    }
                    return Ok(());
                }
                let Some(sequence) = observe::sequence(packet) else {
                    return Err(format!("a request to observe is answered with {code:?}"));
                };
                watch.asked = None;
                let values = values(watch.leaf, packet)?;
                if watch.order.accept(sequence, self.now) {
                    watch.got = values.last().copied();
                }
                watch.received.extend(&values);
                let leaf = watch.leaf;
                self.note(|| format!("{account} has {values:?} of {leaf}"));
                if packet.header.get_type() == MessageType::Confirmable {
                    let empty = MessageClass::Empty;
                    self.reply(MessageType::Acknowledgement, peer, packet, empty);
                }
            }
            MessageClass::Empty => {}
            MessageClass::Reserved(_) => return Err("not a message".into()),
        }
        Ok(())
    }

    /// Asks to observe, with another token if that is `new`.
    fn observe(&mut self, index: usize, new: bool) {
        let watch = &mut self.watches[index];
        if new {
            let [high, low] = (self.message_id + 1).to_be_bytes();
            watch.token = vec![index as u8, high, low];
            watch.order = Order::default();
            watch.to_answer = None;
            watch.sent_at = None;
        }
        let (uri, token) = (watch.leaf.to_string(), watch.token.clone());
        let mut packet = self.request(RequestType::Get, &uri, token);
        packet
            .header
            .set_type(match self.dice.percent(self.unconfirmed) {
                true => MessageType::NonConfirmable,
                false => MessageType::Confirmable,
            });
        observe::set_action(&mut packet, Action::Register);
        accept(&mut packet, DataFormat::SenmlCbor);
        self.watches[index].asked = Some((packet, false));
        self.after(Duration::ZERO, Next::Ask(index, self.message_id));
    }

    fn request(&mut self, method: RequestType, uri: &str, token: Vec<u8>) -> Packet {
        self.message_id += 1;
        let mut packet = Packet::new();
        packet.header.set_type(MessageType::Confirmable);
        packet.header.message_id = self.message_id;
        packet.header.code = MessageClass::Request(method);
        packet.set_token(token);
        for segment in uri.split('/').skip(1) {
            packet.add_option(CoapOption::UriPath, segment.into());
        }
        packet
    }

    fn cancel(&mut self, index: usize, says_so: bool) {
        let watch = &mut self.watches[index];
        let peer = self
            .registered_by
            .get(&watch.account)
            .map(|(peer, _)| *peer);
        let Some(peer) = peer.filter(|_| watch.asked.is_none() && watch.got.is_some()) else {
            // An answer to this that comes after that to the next Observe would take its place, and be
            // rejected.
            return;
        };
        let (uri, token) = (watch.leaf.to_string(), watch.token.clone());
        watch.is_wanted = false;
        watch.forget();
        self.note(|| format!("the server cancels {index}, and says so: {says_so}"));
        if says_so {
            let mut packet = self.request(RequestType::Get, &uri, token);
            observe::set_action(&mut packet, Action::Deregister);
            accept(&mut packet, DataFormat::SenmlCbor);
            self.send(Next::ToClient(peer, packet.to_bytes().unwrap()));
        }
    }

    fn ask(&mut self, index: usize, id: u16) {
        let watch = &mut self.watches[index];
        let Some((packet, is_sent)) = &mut watch.asked else {
            return;
        };
        if packet.header.message_id != id {
            return;
        }
        let account = watch.account;
        let confirmable = packet.header.get_type() == MessageType::Confirmable;
        if std::mem::replace(is_sent, true) && !confirmable {
            let new = self.dice.percent(50);
            self.note(|| format!("the server gives up on {index}, with a new token: {new}"));
            return self.observe(index, new);
        }
        let datagram = packet.to_bytes().unwrap();
        let Some((peer, _)) = self.registered_by.get(&account).copied() else {
            return;
        };
        self.note(|| format!("the server asks {account} for {index} with {id}"));
        self.send(Next::ToClient(peer, datagram));
        let more = match confirmable {
            true => Duration::ZERO,
            false => self.dice.up_to(seconds(20.0)),
        };
        self.after(ASK_AGAIN + more, Next::Ask(index, id));
    }

    // The model.

    fn check_sent(&mut self, peer: Peer, packet: &Packet) -> Result<(), Fault> {
        let now = self.now;
        let id = packet.header.message_id;
        let kind = packet.header.get_type();
        let is_ack = kind == MessageType::Acknowledgement;
        if packet.header.code == MessageClass::Empty {
            return Ok(());
        }
        if !self.seen.insert((peer, is_ack, id)) {
            let mut outstanding = self.outstanding.iter_mut();
            if !is_ack && let Some(one) = outstanding.find(|one| (one.peer, one.id) == (peer, id)) {
                one.timeout *= 2;
                one.attempt_until = now + one.timeout;
                // One that counted as ended has not, so nothing may have gone out in its place.
                return self.check_count();
            }
            return Ok(());
        }
        let is_request = matches!(packet.header.code, MessageClass::Request(_));
        if !is_ack {
            self.outstanding
                .retain(|one| now < one.first_sent + if one.is_request { COUNTS } else { GOES_ON });
            self.spaced.retain(|(_, until)| *until > now);
            let responses = self.outstanding.iter();
            let responses = responses.filter(|one| !one.is_request && one.counts(now));
            let responses = responses.count() + self.spaced.len();
            let counts = kind == MessageType::Confirmable || observe::sequence(packet).is_some();
            if !is_request && counts && responses >= self.nstart {
                return Err(format!("{responses} are outstanding when {id} is sent"));
            }
            if kind == MessageType::NonConfirmable {
                // An answer that nothing follows does not count.
                let notifies = observe::sequence(packet).is_some();
                self.spaced
                    .extend(notifies.then_some((peer, now + SPACING)));
            } else {
                self.outstanding.push(Outstanding {
                    peer,
                    id,
                    token: packet.get_token().to_vec(),
                    first_sent: now,
                    is_request,
                    attempt_until: now + ACK_TIMEOUT,
                    timeout: ACK_TIMEOUT,
                    may_be_over: false,
                });
                self.check_count()?;
            }
        }
        let account = peer.short_server_id();
        let of = account.unwrap();
        self.note(|| {
            format!(
                "{account:?} is sent {id}, {kind:?} {}",
                packet.header.get_code()
            )
        });
        let mut watches = self.watches.iter_mut();
        if !is_request && let Some(watch) = watches.find(|it| it.token == packet.get_token()) {
            let has_right = !self.lost.contains(&of);
            if packet.header.get_code() == "4.01" {
                // It may have waited for its turn since the observation ended.
                if has_right && !self.had_none.contains(&of) {
                    return Err(format!("{of} has a right, and is told that it has none"));
                }
                watch.to_answer = None;
                watch.is_observed = false;
                watch.owed = None;
                watch.expected.clear();
                return Ok(());
            }
            if !has_right {
                return Err(format!("{of} is sent what it has no right to"));
            }
            let asked = watch.to_answer.take();
            let too_soon = |at: Duration| now < at + self.min_period[&of];
            if asked.is_none() && watch.sent_at.is_some_and(too_soon) {
                return Err(format!("{of} is told within pmin"));
            }
            watch.sent_at = Some(now);
            let values = values(watch.leaf, packet)?;
            let newest = self.past[&watch.leaf].last().unwrap().1;
            if values.last() != Some(&newest) {
                return Err(format!("{account:?} is sent {values:?}, which is old"));
            }
            watch.is_observed = true;
            watch.owed = None;
        }
        Ok(())
    }

    fn check_count(&self) -> Result<(), Fault> {
        let counted = self.outstanding.iter().filter(|one| one.counts(self.now));
        match counted.count() {
            count if count > self.nstart => Err(format!("{count} are outstanding")),
            _ => Ok(()),
        }
    }

    /// Checks that each has its turn while nothing is lost.
    fn check_turns(&self) -> Result<(), Fault> {
        let patience = TURN * u32::try_from(self.watches.len()).unwrap();
        for watch in self.watches.iter().filter(|_| self.calm) {
            let (leaf, account) = (watch.leaf, watch.account);
            if watch.to_answer.is_some_and(|at| at + patience < self.now) {
                return Err(format!("{account} gets no answer for {leaf}"));
            }
            let patience = patience + self.min_period[&account];
            if watch.owed.is_some_and(|at| at + patience < self.now) {
                return Err(format!("{account} is not told of {leaf}"));
            }
        }
        Ok(())
    }

    fn check_end(&self) -> Result<(), Fault> {
        for watch in self.watches.iter().filter(|it| it.is_wanted) {
            let (leaf, account) = (watch.leaf, watch.account);
            let newest = self.past[&leaf].last().unwrap().1;
            if watch.got != Some(newest) {
                let got = watch.got;
                return Err(format!("{account} has {got:?} of {leaf} and not {newest}"));
            }
            let mut expected = watch.expected.iter();
            if let Some((at, value)) = expected.find(|(_, it)| !watch.received.contains(it)) {
                let at = at.as_secs_f64();
                return Err(format!(
                    "{account} never got {value} of {leaf}, from {at:.3}"
                ));
            }
        }
        Ok(())
    }
}

/// The values of a notification, the oldest first.
fn values(leaf: Path, packet: &Packet) -> Result<Vec<f64>, Fault> {
    if has_more(packet) {
        return Err("a notification has more than one block".into());
    }
    let types = |_, _| Some(ValueType::Float);
    let nodes = DataFormat::SenmlCbor
        .decode(leaf, &packet.payload, DecodeOptions::default(), types)
        .map_err(|error| format!("{} cannot be read: {error:?}", packet.header.get_code()))?;
    let values = nodes.into_iter().map(|node| match node.value {
        Value::Float(value) => Ok(value),
        other => Err(format!("not a number: {other:?}")),
    });
    values.collect()
}

#[test]
fn two_accounts_of_a_server_get_what_they_have_to_whatever_happens() {
    super::run_all(|run, tell| {
        let mut world = World::new(run, tell);
        let result = world.run();
        let result = result.map_err(|fault| (world.now, fault));
        (result, world.course.unwrap_or_default())
    });
}
