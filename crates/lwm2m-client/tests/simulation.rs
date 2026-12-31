//! A client that a server observes, over a network that delays and loses messages, for many random
//! courses of events. A simple model of the attributes says what the server has to get, and when.
//! In the runs with room for a long history it also says which values of before must not be missing.
//! In some with loss the client also has to send Updates, and has values of its own to send. In some
//! the server's requests to observe are not confirmable, and it asks again when no answer comes.
//! In some an instance is gone for a while, or the server has no right to it.
//! `accounts.rs` has two accounts of one server.
//!
//! It does not cover the default periods and resource 6 changing, which of the stored values are there
//! when an instance or a right to it was gone, objects that fail, a limit of observations or of answers
//! that wait, which of the stored values the limit drops, or a server that never fetches a large
//! notification.
//!
//! Each run is given by its number alone. `SIMULATION_RUNS=5000` has that many, and
//! `SIMULATION_RUNS=17..18` only the one that failed.

use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

use lwm2m_client::{
    Client, Config, Contents, Definition, Error, Event, Failure, Object, Objects, Request,
    Resource, SendValuesError, Ticket,
    objects::{Device, Server},
};
use lwm2m_core::{
    blockwise::BlockSize,
    coap::{
        CoapOption, MessageClass, MessageType, Packet, RequestType, ResponseType,
        option_value::OptionValueU32,
    },
    data::{DataFormat, DecodeOptions, Node, Value, ValueType},
    observe::{self, Action, Order},
    path::Path,
    registration::Register,
};

#[path = "simulation/accounts.rs"]
mod accounts;

const RUNS: u64 = 400;

/// Runs that have shown a fault which none of the first do: a request to observe whose values come late
/// took the place of a newer one.
const SHOWN: [u64; 2] = [705_906, 709_676];

/// The number resources of two instances, and one with instances of its own.
const LEAVES: [Path; 6] = [
    Path::Resource(3300, 0, 0),
    Path::Resource(3300, 0, 1),
    Path::ResourceInstance(3300, 0, 2, 0),
    Path::ResourceInstance(3300, 0, 2, 5),
    Path::Resource(3300, 1, 0),
    Path::Resource(3300, 1, 1),
];

/// What can be observed, and in which format. Without one it is text.
const OBSERVED: [(&str, Option<DataFormat>); 7] = [
    ("/3300/0/0", Some(DataFormat::SenmlJson)),
    ("/3300/0/1", Some(DataFormat::SenmlCbor)),
    ("/3300/0/1", None),
    ("/3300/0/2", Some(DataFormat::SenmlCbor)),
    ("/3300/0", Some(DataFormat::SenmlJson)),
    ("/3300/1", Some(DataFormat::SenmlCbor)),
    ("/3300", Some(DataFormat::SenmlCbor)),
];

/// Where attributes are written.
const LEVELS: [&str; 6] = [
    "/3300",
    "/3300/0",
    "/3300/1",
    "/3300/0/0",
    "/3300/0/1",
    "/3300/0/2",
];

/// How long a datagram takes at most.
const DELAY: Duration = Duration::from_millis(1000);

/// How long an object takes at most to say what it holds later.
const LATER: Duration = Duration::from_secs(3);

/// How long the server waits for an answer before it asks again.
const ASK_AGAIN: Duration = Duration::from_secs(4);

/// How long the network has no faults and nothing changes, before the server has to have it all.
/// It is enough for a message that is never acknowledged, the attempts to register after it, and
/// an object that could not say what it holds.
const QUIET: Duration = Duration::from_secs(600);

/// The same when the network had none before either.
const CALM_QUIET: Duration = Duration::from_secs(100);

/// How long the client goes on at least with a notification or an answer that is never
/// acknowledged: 31 times ACK_TIMEOUT (RFC 7252, section 4.2). Then it does not count any more (RFC
/// 7641, section 4.5.1).
const GOES_ON: Duration = Duration::from_secs(62);

/// How long the client waits at least for an acknowledgement before it sends a message again, which
/// doubles each time (RFC 7252, section 4.2).
const ACK_TIMEOUT: Duration = Duration::from_secs(2);

/// How long a notification counts that is not to be acknowledged (RFC 7641, section 4.5.1).
const SPACING: Duration = Duration::from_secs(3);

/// How long a request that is never acknowledged counts, whatever the client says of it:
/// EXCHANGE_LIFETIME (RFC 7252, sections 4.7 and 4.8.2).
const COUNTS: Duration = Duration::from_secs(247);

/// A limit of stored notifications that no run reaches.
const ROOM: usize = 100_000;

/// How far apart the times of a value may be that is one and the same: they are in 256ths of a
/// second, and no two are the same.
const SAME_TIME: Duration = Duration::from_millis(100);

/// What a token of the server is for. It has the number of the registration, one of these, and
/// two bytes that tell it from others.
const OBSERVES: u8 = 0;
const FETCHES: u8 = 1;
const DOES: u8 = 2;

type Values = BTreeMap<Path, f64>;

/// What each value was, and since when.
type Past = BTreeMap<Path, Vec<(Duration, f64)>>;

/// Values of before, each with how long ago it was so.
type History = Vec<(Duration, Path, f64)>;

/// Numbers that are the same for the same seed.
struct Dice(u64);

impl Dice {
    /// One of xorshift64*.
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 16
    }

    fn below(&mut self, end: u64) -> u64 {
        self.next() % end
    }

    fn percent(&mut self, chance: u64) -> bool {
        self.below(100) < chance
    }

    fn pick<T: Clone>(&mut self, from: &[T]) -> T {
        from[usize::try_from(self.below(from.len() as u64)).unwrap()].clone()
    }

    fn up_to(&mut self, most: Duration) -> Duration {
        Duration::from_millis(self.below(u64::try_from(most.as_millis()).unwrap() + 1))
    }
}

/// The attributes at each level, by the rules of LwM2M Core 1.1, section 5.1.2.
#[derive(Default)]
struct Attributes(BTreeMap<(String, &'static str), Option<f64>>);

impl Attributes {
    /// The attribute of the nearest level that has it.
    fn of(&self, leaf: Path, name: &'static str) -> Option<f64> {
        let mut level = leaf.to_string();
        while !level.is_empty() {
            if let Some(Some(value)) = self.0.get(&(level.clone(), name)) {
                return Some(*value);
            }
            level.truncate(level.rfind('/').unwrap());
        }
        None
    }

    fn min_period(&self, leaf: Path) -> Duration {
        seconds(self.of(leaf, "pmin").unwrap_or(0.0))
    }

    fn max_period(&self, leaf: Path) -> Option<Duration> {
        let max = self.of(leaf, "pmax").filter(|max| *max > 0.0).map(seconds);
        max.filter(|max| *max > self.min_period(leaf))
    }

    fn min_evaluation(&self, leaf: Path) -> Duration {
        seconds(self.of(leaf, "epmin").unwrap_or(0.0))
    }

    /// Whether the server has to know that a value it has is another now.
    fn reports(&self, leaf: Path, old: f64, new: f64) -> bool {
        let [high, low, step] = ["gt", "lt", "st"].map(|name| self.of(leaf, name));
        let fit = match (low, high) {
            (Some(low), Some(high)) => low + 2.0 * step.unwrap_or(0.0) < high && low < high,
            _ => true,
        };
        if !fit || (high, low, step) == (None, None, None) {
            return old != new;
        }
        let crossed = |limit: Option<f64>, over: fn(f64, f64) -> bool| {
            limit.is_some_and(|limit| over(old, limit) != over(new, limit))
        };
        crossed(high, |value, limit| value > limit)
            || crossed(low, |value, limit| value < limit)
            || step.is_some_and(|step| old != new && (old - new).abs() >= step)
    }
}

fn seconds(seconds: f64) -> Duration {
    Duration::from_secs_f64(seconds)
}

/// The instance that is gone at times, or that the server has no right to then.
const LOSABLE: Path = Path::Instance(3300, 1);

/// Why the server cannot have what is in that instance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Lost {
    Instance,
    Right,
}

struct Things {
    server: Server,
    meters: Meters,
    device: Device,
    /// Only in the runs where the server loses a right.
    #[cfg(feature = "access-control")]
    access: Option<lwm2m_client::objects::AccessControl>,
}

impl Objects for Things {
    fn get(&mut self, index: usize) -> Option<&mut dyn Object> {
        match index {
            0 => Some(&mut self.server),
            1 => Some(&mut self.meters),
            2 => Some(&mut self.device),
            #[cfg(feature = "access-control")]
            3 => Some(self.access.as_mut()?),
            _ => None,
        }
    }
}

impl Things {
    /// Has the Access Control object say whose [`LOSABLE`] is. All else is the server's.
    #[cfg(feature = "access-control")]
    fn give_to(&mut self, owner: u16) {
        use lwm2m_client::objects::AccessControlInstance as Rights;

        let access = self.access.get_or_insert_default();
        for (object, instance) in [(1, 0), (3, 0), (3300, 0)] {
            access.put(Rights::new(object, instance, 1));
        }
        access.put(Rights::new(3300, 1, owner));
    }
}

/// The device's values.
struct Meters {
    values: Values,
    is_gone: bool,
    /// The resources that say what they hold later.
    slow: BTreeSet<u16>,
    /// Those that were asked, and what they held then.
    asked: Vec<(Ticket<Contents>, Contents)>,
}

impl Object for Meters {
    fn definition(&self) -> Definition<'_> {
        const RESOURCES: &[Resource] = &[
            Resource::read(0, ValueType::Float),
            Resource::read(1, ValueType::Float),
            Resource::read(2, ValueType::Float).multiple(),
        ];
        Definition::new(3300, RESOURCES).multiple()
    }

    fn instances(&self) -> Vec<u16> {
        match self.is_gone {
            true => vec![0],
            false => vec![0, 1],
        }
    }

    fn has(&self, instance: u16, resource: u16) -> bool {
        (instance, resource) != (1, 2)
    }

    fn read(
        &mut self,
        instance: u16,
        resource: u16,
        request: &mut Request<Contents>,
    ) -> Result<Contents, Error> {
        if self.is_gone && instance == 1 {
            return Err(Error::NotFound);
        }
        let value = |leaf| Value::Float(self.values[&leaf]);
        let contents = match resource {
            2 => [0, 5]
                .map(|id| (id, value(Path::ResourceInstance(3300, instance, 2, id))))
                .into_iter()
                .collect(),
            _ => value(Path::Resource(3300, instance, resource)).into(),
        };
        if self.slow.contains(&resource) {
            self.asked.push((request.later()?, contents));
            return Err(Error::Later);
        }
        Ok(contents)
    }

    fn delete(&mut self, _instance: u16, _request: &mut Request) -> Result<(), Error> {
        Err(Error::NotAllowed)
    }
}

/// What comes at a time.
enum Next {
    ToClient(Vec<u8>),
    ToServer(Vec<u8>),
    /// The object says what it held.
    Answer(Ticket<Contents>, Contents),
    Change,
    WriteAttributes,
    ObserveAgain,
    Reconnect,
    /// The server does not want one of the observations any more, and says so or only rejects the
    /// next notification.
    Cancel(usize, bool),
    /// It wants it again.
    Observe(usize),
    /// The server disables itself.
    Disable,
    Deregister,
    Register,
    /// The device has values to send, that many times each.
    Send(u64),
    /// The device asks for an Update.
    Update,
    /// The server cannot have an instance from now on, or can again.
    Lose(Lost),
    Regain,
    /// The server has heard nothing of this observation for long, and asks again with another token if
    /// this is still the one, and the client has ended it.
    Refresh(usize, Vec<u8>),
    /// The server asks again if there is no answer to the request with this ID.
    Ask(u16),
}

/// A request of the server.
struct Asked {
    packet: Packet,
    what: What,
    /// Whether it was sent, and is not sent again as it is not confirmable.
    is_done: bool,
}

#[derive(Clone)]
enum What {
    Observe(usize),
    /// The next block of what this message starts.
    Fetch(usize, Message),
    Other,
}

/// What the values were when a notification was sent.
struct Snapshot {
    at: Duration,
    values: Values,
    /// What of them the server could not have then.
    lost: Option<Lost>,
}

/// Where attributes are written, and which.
type Written = (String, Vec<(&'static str, Option<f64>)>);

/// A message of the client: whether it is an acknowledgement, and its ID.
type Message = (bool, u16);

/// A confirmable message of the client that the client was given no acknowledgement of.
struct Outstanding {
    id: u16,
    token: Vec<u8>,
    first_sent: Duration,
    is_request: bool,
    is_notification: bool,
    /// Until when at least the client waits for the acknowledgement of the last transmission, and how
    /// long that is.
    attempt_until: Duration,
    timeout: Duration,
    /// Whether its observation has ended or begun again, so that it is not sent again (RFC 7641,
    /// section 4.5.2).
    is_over: bool,
    /// The same, or that of another observation of the path. The events do not say which.
    may_be_over: bool,
}

impl Outstanding {
    /// Whether it is certain to be outstanding still.
    fn counts(&self, now: Duration) -> bool {
        let limit = if self.is_request { COUNTS } else { GOES_ON };
        now < self.first_sent + limit && !(self.may_be_over && self.attempt_until <= now)
    }
}

/// A large notification that the server fetches.
struct Fetching {
    message: Message,
    first: Packet,
    sent_at: Duration,
    /// Whether the client has sent the last block, which may be lost.
    last_sent: bool,
}

/// A report that the server has to get, and between which times it may have been made.
struct Expected {
    after: Duration,
    until: Duration,
    values: Values,
}

/// An observation, as the server has it and as the model says it has to be.
struct Watch {
    leaves: Vec<Path>,
    path: Path,
    format: Option<DataFormat>,
    /// Whether the server wants it now, and how often it began to, which is part of the token.
    wanted: bool,
    times_wanted: u8,
    /// Whether the client has ended it, which the server may not know.
    is_over: bool,
    /// What the server has, from this registration.
    got: Option<Values>,
    order: Order,
    newest: Option<Message>,
    fetching: Vec<Fetching>,
    /// What the client last sent, and when. `None` until it has answered.
    sent: Option<(Duration, Values)>,
    /// The least time until it may send again, by all attributes there were since.
    min_period: Duration,
    /// Since when each value is one that the server has to know of.
    owed: BTreeMap<Path, Duration>,
    /// What the client last reported or stored, as long as it goes on with the observation.
    reported: Option<Values>,
    /// Whether that was in a message that is not to be acknowledged.
    unconfirmed: bool,
    /// Whether the client answered it since it registered.
    observed: bool,
    /// The reports that the server has to get in the end, and those that it got.
    expected: Vec<Expected>,
    received: Vec<(Duration, Values)>,
}

type RandomSource = Box<dyn FnMut(&mut [u8])>;

struct World {
    dice: Dice,
    /// Looks at any time whether there is something to send that `poll_timeout` did not tell of.
    looks: Option<Dice>,
    client: Client<RandomSource>,
    objects: Things,
    now: Duration,
    /// By when it comes, and then in order.
    next: BTreeMap<(Duration, u64), Next>,
    count: u64,
    /// The chance that a datagram is lost, in percent.
    loss: u64,
    /// Whether to check when notifications come: nothing is lost, and nobody reconnects.
    calm: bool,
    max_stored: usize,
    /// Whether a notification may have values of before it is sent: an object says later what it
    /// holds, or a Send or an Update is ahead of it.
    late: bool,
    /// Whether to check that nothing that is to be stored is missing.
    complete: bool,
    /// How long one turn may take.
    turn: Duration,
    attributes: Attributes,
    attributes_since: Duration,
    watches: Vec<Watch>,
    /// Counts the registrations, which are part of the tokens.
    registration: u8,
    registered_by: Option<u16>,
    /// Whether that registration was to end since, so that nothing can be observed.
    leaving: bool,
    message_id: u16,
    asked: BTreeMap<u16, Asked>,
    /// The IDs of the requests to observe that the client got, and the tokens of those that it has not
    /// answered.
    heard: BTreeSet<u16>,
    to_answer: Vec<Vec<u8>>,
    /// The attributes that it writes, by the ID of the request, until the client has them.
    written: BTreeMap<u16, Written>,
    /// The messages of the client that were seen, and whether each is an acknowledgement.
    seen: BTreeSet<Message>,
    snapshots: BTreeMap<Message, Snapshot>,
    /// Those that the server has.
    taken: BTreeSet<Message>,
    /// What each value was, and since when.
    past: Past,
    /// How many messages may be outstanding at a time, those that are, and those that were.
    nstart: usize,
    outstanding: Vec<Outstanding>,
    /// Until when each notification counts that is not to be acknowledged.
    spaced: Vec<Duration>,
    ended: BTreeSet<u16>,
    /// Until when the client takes nothing, as the server disabled itself.
    disabled_until: Duration,
    /// Whether there is a Send that nothing was said of yet.
    sending: bool,
    /// How many requests counted for as long as that.
    unheard: usize,
    /// With numbers of its own too, and the chance that a request to observe is not confirmable.
    wire: Dice,
    unconfirmed: u64,
    /// Whether an instance is lost at times, and whether it is now.
    loses: bool,
    lost: Option<Lost>,
    /// What happened, if it is to be told.
    course: Option<Vec<String>>,
}

/// What is wrong.
type Fault = String;

impl World {
    fn new(run: u64, tell: bool) -> Self {
        let mut dice = Dice((run + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15));
        for _ in 0..4 {
            dice.next();
        }
        let calm = dice.percent(50);
        let mut config = Config::default();
        config.confirm_every = seconds(dice.pick(&[0.0, 0.0, 7.0, 20.0, 60.0]));
        config.max_stored_notifications = dice.pick(&[0, 1, 3, 5, ROOM, ROOM, ROOM]);
        config.transfers.exchange.nstart = dice.pick(&[1, 1, 1, 2]);
        config.max_waiting_requests = 64;
        config.retry.sequence_count = u32::MAX;
        config.retry.timer = seconds(5.0);
        config.retry.sequence_delay = seconds(60.0);
        let max_stored = config.max_stored_notifications;
        let nstart = config.transfers.exchange.nstart;

        let slow = if dice.percent(35) {
            [0, 1, 2].into_iter().filter(|_| dice.percent(60)).collect()
        } else {
            BTreeSet::new()
        };
        let small_blocks = slow.is_empty() && dice.percent(50);
        if small_blocks {
            // A long history in the smallest would take longer than the end of the run.
            let sizes = [BlockSize::B256, BlockSize::B64];
            let sizes = if max_stored == ROOM {
                &sizes[..1]
            } else {
                &sizes
            };
            config.transfers.block_size = dice.pick(sizes);
        }
        let values: Values = LEAVES.map(|leaf| (leaf, dice.below(50) as f64)).into();
        let past = values.iter();
        let past = past.map(|(leaf, value)| (*leaf, vec![(Duration::ZERO, *value)]));
        let past = past.collect();
        let meters = Meters {
            values,
            is_gone: false,
            slow,
            asked: vec![],
        };
        let mut objects = Things {
            server: Server::new(1, 0),
            meters,
            device: Device::default(),
            #[cfg(feature = "access-control")]
            access: None,
        };
        let stores = dice.percent(80);
        let account = objects.server.accounts.get_mut(&0).unwrap();
        account.store_notifications = stores;
        account.disable_timeout = Some(20);
        // With numbers of its own, so that the rest of the run is as without it.
        let mut own = Dice(run + 991);
        own.next();
        let sends = !calm && own.percent(60);
        if sends {
            account.lifetime = own.pick(&[20, 60, 200]);
            account.mute_send = Some(false);
        }
        let mut wire = Dice((run + 1).wrapping_mul(0xd134_2543_de82_ef95));
        wire.next();
        let mut fate = Dice((run + 1).wrapping_mul(0xa076_1d64_78bd_642f));
        fate.next();
        let loses = fate.percent(30);
        let late = sends || !objects.meters.slow.is_empty();
        let complete = stores && max_stored == ROOM && !late && !loses;

        let mut watches = vec![];
        for (path, format) in OBSERVED {
            if dice.percent(60) {
                let path: Path = path.parse().unwrap();
                let mut leaves = LEAVES.to_vec();
                leaves.retain(|leaf| path.contains(leaf));
                leaves.sort();
                watches.push(Watch {
                    leaves,
                    path,
                    format,
                    wanted: true,
                    times_wanted: 0,
                    is_over: false,
                    got: None,
                    order: Order::default(),
                    newest: None,
                    fetching: vec![],
                    sent: None,
                    min_period: Duration::ZERO,
                    owed: BTreeMap::new(),
                    reported: None,
                    unconfirmed: false,
                    observed: false,
                    expected: vec![],
                    received: vec![],
                });
            }
        }
        // A lifetime of 0 has no end, so that no Update comes between. The Server object has
        // another where that may be.
        let mut random = Dice(run + 77);
        let random: RandomSource = Box::new(move |bytes| bytes.fill_with(|| random.next() as u8));
        #[cfg(feature = "access-control")]
        if loses {
            objects.give_to(1);
        }
        let client = Client::new(Register::new("dev", 0), &mut objects, config, random);
        let mut world = Self {
            loss: if calm { 0 } else { dice.pick(&[5, 20, 40]) },
            looks: run.is_multiple_of(2).then(|| Dice(run * 7 + 12_345)),
            dice,
            client: client.unwrap(),
            objects,
            now: seconds(1000.0),
            next: BTreeMap::new(),
            count: 0,
            calm,
            max_stored,
            late,
            complete,
            // An acknowledgement, or the 3 seconds after a message that is not to be acknowledged
            // (RFC 7641, section 4.5.1), and with small blocks a history of several of them.
            turn: seconds(if small_blocks { 40.0 } else { 3.0 }),
            attributes: Attributes::default(),
            attributes_since: Duration::ZERO,
            watches,
            registration: 0,
            registered_by: None,
            leaving: false,
            message_id: 0,
            asked: BTreeMap::new(),
            heard: BTreeSet::new(),
            to_answer: vec![],
            written: BTreeMap::new(),
            seen: BTreeSet::new(),
            snapshots: BTreeMap::new(),
            taken: BTreeSet::new(),
            past,
            nstart,
            outstanding: vec![],
            spaced: vec![],
            ended: BTreeSet::new(),
            disabled_until: Duration::ZERO,
            sending: false,
            unheard: 0,
            unconfirmed: wire.pick(&[0, 0, 30, 100]),
            wire,
            loses,
            lost: None,
            course: tell.then(Vec::new),
        };
        world.client.register(world.now);
        world.plan();
        if loses {
            world.plan_losses(&mut fate);
        }
        if sends {
            for _ in 0..40 {
                let at = own.up_to(seconds(120.0));
                let next = match own.below(10) {
                    0 => Next::Update,
                    1..4 => Next::Send(20),
                    _ => Next::Send(1),
                };
                world.after(at, next);
            }
        }
        world
    }

    /// Everything that the application, the server and the network do by themselves.
    fn plan(&mut self) {
        let length = seconds(20.0 + self.dice.below(100) as f64);
        // Some change all the time, and some now and then.
        let mean = seconds(self.dice.pick(&[0.2, 1.0, 5.0, 20.0]));
        let mut at = Duration::ZERO;
        loop {
            at += self.dice.up_to(2 * mean);
            if at > length {
                break;
            }
            self.after(at, Next::Change);
        }
        for _ in 0..self.dice.below(8) {
            let at = self.dice.up_to(length);
            self.after(at, Next::WriteAttributes);
        }
        // After these no change comes that would have the client look anyway.
        for _ in 0..self.dice.below(4) {
            let at = length + self.dice.up_to(seconds(60.0));
            self.after(at, Next::WriteAttributes);
        }
        for _ in 0..self.dice.below(3) {
            let at = self.dice.up_to(length);
            self.after(at, Next::ObserveAgain);
        }
        // The last changes come while the answers to these are awaited.
        for _ in 0..self.objects.meters.slow.len() {
            let at = length - self.dice.up_to(2 * LATER);
            self.after(at, Next::ObserveAgain);
        }
        if !self.watches.is_empty() {
            for _ in 0..self.dice.below(3) {
                let index = self.dice.below(self.watches.len() as u64) as usize;
                let at = self.dice.up_to(length);
                let says_so = self.dice.percent(50);
                self.after(at, Next::Cancel(index, says_so));
                let again = at + self.dice.up_to(seconds(20.0));
                self.after(again, Next::Observe(index));
            }
        }
        if !self.calm {
            for _ in 0..self.dice.below(4) {
                let at = self.dice.up_to(length);
                self.after(at, Next::Reconnect);
            }
            if self.dice.percent(30) {
                let at = self.dice.up_to(length);
                self.after(at, Next::Disable);
            }
            if self.dice.percent(20) {
                let at = self.dice.up_to(length);
                self.after(at, Next::Deregister);
                let again = at + self.dice.up_to(seconds(20.0));
                self.after(again, Next::Register);
            }
        }
    }

    /// Some are over before an answer that waits has left, and some are not.
    fn plan_losses(&mut self, fate: &mut Dice) {
        let mut at = Duration::ZERO;
        for _ in 0..1 + fate.below(8) {
            at += fate.up_to(seconds(20.0));
            let why = match cfg!(feature = "access-control") && fate.percent(50) {
                true => Lost::Right,
                false => Lost::Instance,
            };
            self.after(at, Next::Lose(why));
            if fate.percent(70) {
                // What the server asks for just before may have to wait.
                let before = at.saturating_sub(fate.up_to(seconds(3.0)));
                self.after(before, Next::ObserveAgain);
                self.after(before, Next::ObserveAgain);
            }
            let most = seconds(fate.pick(&[2.0, 15.0]));
            at += fate.up_to(most);
            self.after(at, Next::Regain);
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
        self.settle()?;
        let last = |next: &BTreeMap<_, _>| next.last_key_value().map(|((at, _), _)| *at);
        let changes_end = last(&self.next).unwrap_or(self.now);
        let end = changes_end
            + if self.calm && self.turn < seconds(10.0) {
                CALM_QUIET
            } else {
                QUIET
            };
        let mut at_once = 0;
        while self.now < end {
            let planned = self.next.first_key_value().map(|((at, _), _)| *at);
            let due = self.client.poll_timeout();
            let at = planned.into_iter().chain(due).min().unwrap_or(end).min(end);
            at_once = if at <= self.now && planned != Some(at) {
                at_once + 1
            } else {
                0
            };
            if at_once > 3 {
                return Err("poll_timeout does not move forward".into());
            }
            self.check_owed(at)?;
            self.look_before(at)?;
            self.now = at.max(self.now);
            if self.now >= changes_end {
                self.loss = 0;
            }
            if planned == Some(at) {
                let (_, next) = self.next.pop_first().unwrap();
                self.happen(next)?;
            } else {
                self.client.handle_timeout(&mut self.objects, self.now);
            }
            self.settle()?;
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
        self.client.handle_timeout(&mut self.objects, self.now);
        match self.client.poll_transmit(self.now) {
            Some(it) => Err(format!("{it:?} is there before {at:?}")),
            None => Ok(()),
        }
    }

    fn happen(&mut self, next: Next) -> Result<(), Fault> {
        let now = self.now;
        match next {
            Next::ToClient(datagram) => {
                let packet = Packet::from_bytes(&datagram).unwrap();
                let answers = matches!(packet.header.code, MessageClass::Response(_));
                let ends = matches!(
                    packet.header.get_type(),
                    MessageType::Acknowledgement | MessageType::Reset
                );
                let taken = self.disabled_until <= now;
                let id = packet.header.message_id;
                let observes = observe::action(&packet) == Some(Action::Register);
                if observes && self.client.is_registered() && self.heard.insert(id) {
                    self.to_answer.push(packet.get_token().to_vec());
                }
                self.end(|one| {
                    taken && ends && one.id == packet.header.message_id
                        || taken && answers && one.is_request && one.token == packet.get_token()
                });
                self.client.receive(&datagram, &mut self.objects, now);
            }
            Next::ToServer(datagram) => self.serve(&Packet::from_bytes(&datagram).unwrap())?,
            Next::Answer(ticket, contents) => {
                (self.client).answer(ticket, Ok(contents), &mut self.objects, now);
            }
            Next::Change => {
                let leaf = self.dice.pick(&LEAVES);
                let value = self.dice.below(100) as f64 / 2.0;
                self.note(|| format!("{leaf} is {value}"));
                if self.objects.meters.values.insert(leaf, value) != Some(value) {
                    self.past.get_mut(&leaf).unwrap().push((now, value));
                }
                self.look_for_owed();
                (self.client).values_changed(leaf, &mut self.objects, now);
            }
            Next::WriteAttributes => self.write_attributes(),
            Next::ObserveAgain => {
                if self.registered_by.is_some() && !self.watches.is_empty() {
                    let index = self.dice.below(self.watches.len() as u64) as usize;
                    if self.watches[index].wanted {
                        self.observe(index);
                    }
                }
            }
            Next::Reconnect => {
                self.note(|| "a new connection".into());
                self.client.reconnected(now);
                // What is on its way belongs to the one before.
                self.next.retain(|_, next| {
                    !matches!(next, Next::ToClient(_) | Next::ToServer(_) | Next::Ask(_))
                });
                self.registered_by = None;
                self.seen.clear();
                self.snapshots.clear();
                self.taken.clear();
                self.outstanding.clear();
                self.spaced.clear();
                self.ended.clear();
                self.forget_observations();
            }
            Next::Cancel(index, says_so) => {
                let token = self.watches[index].token(self.registration, index);
                let mut asked = self.asked.values();
                let awaited = asked.any(|asked| asked.packet.get_token() == token);
                if awaited || self.watches[index].newest.is_none() {
                    // An answer to this that comes after that to the next Observe would take its
                    // place, and be rejected.
                    return Ok(());
                }
                self.note(|| format!("the server cancels {index}, and says so: {says_so}"));
                let watch = &mut self.watches[index];
                let uri = watch.path.to_string();
                watch.wanted = false;
                watch.forget();
                watch.drop_history();
                if says_so && self.registered_by.is_some() {
                    self.ask(What::Other, RequestType::Get, &uri, token);
                    let asked = self.asked.get_mut(&self.message_id).unwrap();
                    observe::set_action(&mut asked.packet, Action::Deregister);
                    if let Some(format) = self.watches[index].format {
                        accept(&mut asked.packet, format);
                    }
                }
            }
            Next::Observe(index) => {
                let watch = &mut self.watches[index];
                if !watch.wanted {
                    watch.wanted = true;
                    watch.times_wanted += 1;
                    if self.registered_by.is_some() {
                        self.observe(index);
                    }
                }
            }
            Next::Disable => {
                if self.registered_by.is_some() {
                    self.note(|| "the server disables itself".into());
                    let token = self.new_token(DOES);
                    self.ask(What::Other, RequestType::Post, "/1/0/4", token);
                }
            }
            Next::Deregister => {
                self.note(|| "the device deregisters".into());
                self.disabled_until = now;
                self.client.deregister(now);
                self.leaving = true;
                self.watches.iter_mut().for_each(Watch::drop_history);
            }
            Next::Register => {
                self.note(|| "the device registers".into());
                self.disabled_until = now;
                self.client.register(now);
            }
            Next::Send(times) => {
                let node = |ago| {
                    let values = self.objects.meters.values.iter();
                    let ago = Duration::from_secs(ago);
                    values.map(move |(path, value)| Node::new(*path, (*value).into()).with_age(ago))
                };
                let nodes: Vec<_> = (0..times).flat_map(node).collect();
                let format = DataFormat::SenmlCbor;
                let sent = (self.client).send_values(&nodes, format, &mut self.objects, now);
                self.note(|| format!("the device sends {} values: {sent:?}", nodes.len()));
                // The call may first find that the registration is over, and end the one before.
                self.take_events()?;
                if sent.is_ok() && self.sending {
                    return Err("a Send begins before the one before has ended".into());
                }
                let in_progress = sent == Err(SendValuesError::InProgress);
                if in_progress && !self.sending {
                    return Err("a Send that has ended is in progress".into());
                }
                self.sending |= sent.is_ok();
            }
            Next::Update => {
                self.note(|| "the device asks for an Update".into());
                self.client.update(now);
            }
            Next::Lose(why) => {
                self.note(|| format!("{LOSABLE} is lost: {why:?}"));
                self.lose(Some(why));
            }
            Next::Regain => {
                self.note(|| format!("{LOSABLE} is there again"));
                self.lose(None);
                for index in 0..self.watches.len() {
                    if self.watches[index].path == LOSABLE {
                        self.after(DELAY, Next::Observe(index));
                    }
                }
            }
            Next::Refresh(index, token) => {
                let watch = &mut self.watches[index];
                let is_same = watch.wanted && token == watch.token(self.registration, index);
                if is_same && watch.is_over && self.registered_by.is_some() {
                    watch.times_wanted += 1;
                    watch.forget();
                    self.observe(index);
                }
            }
            Next::Ask(id) => {
                if self.asked.get(&id).is_some_and(|asked| asked.is_done) {
                    self.give_up(id);
                } else if let Some(asked) = self.asked.get_mut(&id) {
                    let confirmable = asked.packet.header.get_type() == MessageType::Confirmable;
                    asked.is_done = !confirmable;
                    let datagram = asked.packet.to_bytes().unwrap();
                    self.transmit(Next::ToClient(datagram));
                    let more = match confirmable {
                        true => Duration::ZERO,
                        false => self.wire.up_to(seconds(20.0)),
                    };
                    self.after(ASK_AGAIN + more, Next::Ask(id));
                }
            }
        }
        Ok(())
    }

    /// Has the instance be lost, or there again.
    fn lose(&mut self, lost: Option<Lost>) {
        let before = std::mem::replace(&mut self.lost, lost);
        let why = lost.or(before);
        self.objects.meters.is_gone = lost == Some(Lost::Instance);
        #[cfg(feature = "access-control")]
        self.objects
            .give_to(if lost == Some(Lost::Right) { 2 } else { 1 });
        if lost == Some(Lost::Instance) {
            // A new one has none of its attributes.
            let of = |level: &str| level.starts_with("/3300/1");
            self.attributes.0.retain(|(level, _), _| !of(level));
        }
        self.look_for_owed();
        // Another server that takes a right away need not be known of at once.
        if why == Some(Lost::Instance) || lost.is_none() || self.wire.percent(50) {
            let now = self.now;
            (self.client).values_changed(LOSABLE, &mut self.objects, now);
            self.client.objects_changed(&mut self.objects, now);
        }
    }

    /// The values that the server can have now.
    fn values(&self, index: usize) -> Values {
        let mut values = values_of(&self.watches[index].leaves, &self.objects.meters.values);
        values.retain(|leaf, _| self.lost.is_none() || !LOSABLE.contains(leaf));
        values
    }

    /// The server takes a request to observe for lost that is not confirmable, and makes another. Some
    /// servers use a new token then.
    fn give_up(&mut self, id: u16) {
        if let Some(Asked {
            what: What::Observe(index),
            ..
        }) = self.asked.remove(&id)
            && self.watches[index].wanted
        {
            if self.wire.percent(50) {
                self.note(|| format!("the server gives up on the token of {index}"));
                let watch = &mut self.watches[index];
                watch.times_wanted += 1;
                watch.forget();
            }
            self.observe(index);
        }
    }

    fn transmit(&mut self, datagram: Next) {
        if !self.dice.percent(self.loss) {
            let delay = self.dice.up_to(DELAY);
            self.after(delay, datagram);
        }
    }

    /// Takes what the client has to give.
    fn settle(&mut self) -> Result<(), Fault> {
        let mut counted = vec![];
        while let Some(datagram) = self.client.poll_transmit(self.now) {
            let packet = Packet::from_bytes(&datagram).unwrap();
            self.check_sent(&packet)?;
            self.transmit(Next::ToServer(datagram));
            let kind = packet.header.get_type();
            let notifies = observe::sequence(&packet).is_some();
            if kind == MessageType::Confirmable || kind == MessageType::NonConfirmable && notifies {
                counted.push(packet);
            }
        }
        self.take_events()?;
        if !self.client.is_registered() {
            self.note_over(None);
        }
        for packet in counted {
            self.check_outstanding(&packet)?;
        }
        self.expect_stored();
        for (ticket, contents) in std::mem::take(&mut self.objects.meters.asked) {
            let wait = self.dice.up_to(LATER);
            self.after(wait, Next::Answer(ticket, contents));
        }
        Ok(())
    }

    /// Notes that the observation of this path has ended or begun again, or that all have ended.
    fn note_over(&mut self, path: Option<Path>) {
        for one in self.outstanding.iter_mut().filter(|it| it.is_notification) {
            let watch = &self.watches[usize::from(one.token[2])];
            let is_it = path.is_none_or(|path| path == watch.path);
            one.may_be_over |= is_it;
            // A late request of the last registration may observe the path too.
            one.is_over |= path.is_none();
        }
    }

    /// Notes that some messages do not wait for an acknowledgement any more.
    fn end(&mut self, which: impl Fn(&Outstanding) -> bool) {
        let ended = self.outstanding.extract_if(.., |one| which(one));
        self.ended.extend(ended.map(|one| one.id));
    }

    /// Checks that no more messages are outstanding than may be (RFC 7252, section 4.7, and RFC 7641,
    /// section 4.5.1), and that one that has ended is not sent again.
    fn check_outstanding(&mut self, packet: &Packet) -> Result<(), Fault> {
        let id = packet.header.message_id;
        if self.ended.contains(&id) {
            return Err(format!("{id} is sent after it has ended"));
        }
        let now = self.now;
        if let Some(one) = self.outstanding.iter_mut().find(|one| one.id == id) {
            if one.is_over {
                return Err(format!("{id} is sent again after its observation"));
            }
            one.timeout *= 2;
            one.attempt_until = now + one.timeout;
            // One that counted as ended has not, so nothing may have gone out in its place.
            return self.check_count();
        }
        // What the client says of a request does not matter, and nothing tells when it gives up on a
        // late answer.
        let before = self.outstanding.len();
        self.end(|one| one.is_request && one.first_sent + COUNTS <= now);
        self.unheard += before - self.outstanding.len();
        self.end(|one| !one.is_request && one.first_sent + GOES_ON <= now);
        self.end(|one| one.is_over && one.attempt_until <= now);
        self.spaced.retain(|until| *until > now);
        let path = packet.get_first_option(CoapOption::UriPath);
        if path.is_none() {
            let responses = self.outstanding.iter().filter(|one| !one.is_request);
            let responses = responses.filter(|one| one.counts(now));
            let others = responses.count() + self.spaced.len();
            if others >= self.nstart {
                return Err(format!(
                    "{id} is sent while {others} others are outstanding"
                ));
            }
        }
        if packet.header.get_type() == MessageType::NonConfirmable {
            self.spaced.push(now + SPACING);
            return Ok(());
        }
        self.outstanding.push(Outstanding {
            id,
            token: packet.get_token().to_vec(),
            first_sent: now,
            is_request: path.is_some(),
            is_notification: observe::sequence(packet).is_some(),
            attempt_until: now + ACK_TIMEOUT,
            timeout: ACK_TIMEOUT,
            is_over: false,
            may_be_over: false,
        });
        self.check_count()
    }

    fn check_count(&mut self) -> Result<(), Fault> {
        let counted = self.outstanding.iter().filter(|one| one.counts(self.now));
        let ids: Vec<_> = counted.map(|one| one.id).collect();
        self.note(|| format!("outstanding are {ids:?}"));
        if ids.len() > self.nstart {
            return Err(format!("{ids:?} are outstanding at a time"));
        }
        Ok(())
    }

    fn take_events(&mut self) -> Result<(), Fault> {
        while let Some(event) = self.client.poll_event() {
            self.note(|| format!("{event:?}"));
            if let Event::Disabled { until, .. } = event {
                self.disabled_until = until;
            }
            match &event {
                Event::Sent | Event::SendFailed(_) => {
                    if !std::mem::take(&mut self.sending) {
                        return Err(format!("{event:?} of a Send that has ended"));
                    }
                    if event == Event::SendFailed(Failure::GivenUp) {
                        return Err("a Send is given up for nothing".into());
                    }
                }
                _ => {}
            }
            self.leaving |= event == Event::Executed(Path::Resource(1, 0, 4));
            if let Event::ObservationEnded(path) | Event::Observed(path) = event {
                self.note_over(Some(path));
            }
            if let Event::ObservationEnded(path) = event {
                // The server rejected a message of it, such as the answer to a request to observe
                // from before a new registration.
                for index in 0..self.watches.len() {
                    let watch = &mut self.watches[index];
                    if watch.path == path {
                        watch.drop_history();
                        watch.is_over = true;
                        // The message that says so may get lost each time that it is sent.
                        let token = watch.token(self.registration, index);
                        if self.loses && path == LOSABLE {
                            self.after(seconds(200.0), Next::Refresh(index, token));
                        }
                    }
                }
            } else if let Event::Observed(path) = event {
                let begun = self.watches.iter_mut().filter(|watch| watch.path == path);
                begun.for_each(|watch| watch.is_over = false);
            }
            if event == Event::Registered {
                self.leaving = false;
                for watch in &mut self.watches {
                    if !std::mem::take(&mut watch.observed) {
                        // The server passed it over on the registration before.
                        watch.drop_history();
                    }
                }
            }
        }
        Ok(())
    }

    fn forget_observations(&mut self) {
        self.asked.clear();
        self.watches.iter_mut().for_each(Watch::forget);
    }

    // The server.

    fn reply(&mut self, kind: MessageType, to: &Packet, code: MessageClass) {
        let mut reply = Packet::new();
        reply.header.set_type(kind);
        reply.header.code = code;
        reply.header.message_id = to.header.message_id;
        if code != MessageClass::Empty {
            reply.set_token(to.get_token().to_vec());
            if let Some(block) = to.get_first_option(CoapOption::Block1) {
                reply.add_option(CoapOption::Block1, block.clone());
            }
        }
        if code == MessageClass::Response(ResponseType::Created) {
            reply.add_option(CoapOption::LocationPath, b"rd".to_vec());
            let number = self.registration.to_string().into_bytes();
            reply.add_option(CoapOption::LocationPath, number);
        }
        self.transmit(Next::ToClient(reply.to_bytes().unwrap()));
    }

    fn serve(&mut self, packet: &Packet) -> Result<(), Fault> {
        let id = packet.header.message_id;
        match packet.header.code {
            MessageClass::Request(RequestType::Post) if goes_on(packet) => {
                let next = MessageClass::Response(ResponseType::Continue);
                self.reply(MessageType::Acknowledgement, packet, next);
            }
            MessageClass::Request(RequestType::Post) if !is_register(packet) => {
                let path = packet.get_option(CoapOption::UriPath).unwrap();
                let number = self.registration.to_string().into_bytes();
                let known = path.front().is_some_and(|first| first == b"dp")
                    || path.back() == Some(&number);
                let code = if known && self.registered_by.is_some() {
                    ResponseType::Changed
                } else {
                    ResponseType::NotFound
                };
                let code = MessageClass::Response(code);
                self.reply(MessageType::Acknowledgement, packet, code);
            }
            MessageClass::Request(RequestType::Post) => {
                if self.registered_by.replace(id) != Some(id) {
                    self.note(|| "the server has a registration".into());
                    self.registration += 1;
                    self.forget_observations();
                    for index in 0..self.watches.len() {
                        if self.watches[index].wanted {
                            self.observe(index);
                        }
                    }
                }
                let created = MessageClass::Response(ResponseType::Created);
                self.reply(MessageType::Acknowledgement, packet, created);
            }
            MessageClass::Request(RequestType::Delete) => {
                let deleted = MessageClass::Response(ResponseType::Deleted);
                self.reply(MessageType::Acknowledgement, packet, deleted);
                let path = packet.get_option(CoapOption::UriPath).unwrap();
                let is_last = path.back() == Some(&self.registration.to_string().into_bytes());
                if is_last && self.registered_by.take().is_some() {
                    self.note(|| "the server has no registration".into());
                    self.forget_observations();
                }
            }
            MessageClass::Request(other) => return Err(format!("a request with {other:?}")),
            MessageClass::Empty => {
                // The answer comes later, and the client sees to that.
                if let Some(asked) = self.asked.get_mut(&id)
                    && let What::Observe(_) = asked.what
                {
                    self.next
                        .retain(|_, next| !matches!(next, Next::Ask(again) if *again == id));
                }
            }
            MessageClass::Response(code) => self.take_response(packet, code)?,
            MessageClass::Reserved(_) => return Err("not a message".into()),
        }
        Ok(())
    }

    fn take_response(&mut self, packet: &Packet, code: ResponseType) -> Result<(), Fault> {
        let token = packet.get_token();
        let confirmable = packet.header.get_type() == MessageType::Confirmable;
        if self.taken.contains(&message(packet)) {
            // It is not the answer to a request that came after it.
            if confirmable {
                self.reply(MessageType::Acknowledgement, packet, MessageClass::Empty);
            }
            return Ok(());
        }
        let mut asked = None;
        self.asked.retain(|_, one| {
            let answered = one.packet.get_token() == token;
            if answered {
                asked = Some(one.what.clone());
            }
            !answered
        });
        let index = usize::from(token[2]);
        let known = self.registered_by.is_some()
            && token[1] == OBSERVES
            && self.watches[index].wanted
            && token == self.watches[index].token(self.registration, index);
        if !known {
            if let Some(What::Fetch(index, message)) = asked {
                return self.take_block(index, message, packet);
            }
            // An answer to something else, or of a registration or an observation before.
            if packet.header.get_type() != MessageType::Acknowledgement {
                self.reply(MessageType::Reset, packet, MessageClass::Empty);
            }
            return Ok(());
        }
        if confirmable {
            self.reply(MessageType::Acknowledgement, packet, MessageClass::Empty);
        }
        let Some(sequence) = observe::sequence(packet) else {
            if self.leaving {
                return Ok(());
            }
            let is_lost = matches!(code, ResponseType::NotFound | ResponseType::Unauthorized);
            if self.loses && is_lost && self.watches[index].path == LOSABLE {
                self.note(|| format!("{index} is over: {code:?}"));
                let watch = &mut self.watches[index];
                watch.wanted = false;
                watch.forget();
                watch.drop_history();
                // An older request that is on its way still could take the place of the next.
                if self.lost.is_none() {
                    self.after(DELAY, Next::Observe(index));
                }
                return Ok(());
            }
            return Err(format!("observation {index} is answered with {code:?}"));
        };
        let message = message(packet);
        self.taken.insert(message);
        let watch = &mut self.watches[index];
        if watch.order.accept(sequence, self.now) {
            watch.newest = Some(message);
        }
        if has_more(packet) {
            watch.fetching.push(Fetching {
                message,
                first: packet.clone(),
                sent_at: self.snapshots[&message].at,
                last_sent: false,
            });
            self.fetch(index, message);
            return Ok(());
        }
        self.take_whole(index, message, packet)
    }

    /// Asks for the next block.
    fn fetch(&mut self, index: usize, message: Message) {
        if self.loss > 0 && self.dice.percent(5) {
            // The connection ends half-way.
            let at = self.dice.up_to(2 * DELAY);
            self.after(at, Next::Reconnect);
        }
        let watch = &self.watches[index];
        let fetching = watch.fetching.iter().find(|one| one.message == message);
        let first = &fetching.unwrap().first;
        let size = block(first) & 7;
        let num = first.payload.len() >> (size + 4);
        let option = u32::try_from(num << 4).unwrap() | size;
        let uri = watch.path.to_string();
        let format = watch.format;
        let token = self.new_token(FETCHES);
        self.ask(What::Fetch(index, message), RequestType::Get, &uri, token);
        let packet = &mut self.asked.get_mut(&self.message_id).unwrap().packet;
        if let Some(format) = format {
            accept(packet, format);
        }
        packet.add_option_as(CoapOption::Block2, OptionValueU32(option));
    }

    fn take_block(&mut self, index: usize, message: Message, packet: &Packet) -> Result<(), Fault> {
        let watch = &mut self.watches[index];
        let mut all = watch.fetching.iter();
        let Some(at) = all.position(|one| one.message == message) else {
            return Ok(());
        };
        let first = &mut watch.fetching[at].first;
        let same = |option| packet.get_first_option(option) == first.get_first_option(option);
        if packet.header.get_code() != "2.05" || !same(CoapOption::ETag) {
            // The client has no more of it. It has to send it again.
            watch.fetching.remove(at);
            return Ok(());
        }
        first.payload.extend(&packet.payload);
        if has_more(packet) {
            self.fetch(index, message);
            return Ok(());
        }
        let whole = watch.fetching.remove(at).first;
        self.take_whole(index, message, &whole)
    }

    /// The server has all of a notification.
    fn take_whole(&mut self, index: usize, message: Message, packet: &Packet) -> Result<(), Fault> {
        let sent_at = self.snapshots[&message].at;
        let (values, history) = self.check_content(index, message, packet)?;
        self.note(|| format!("{index} has {values:?} after {history:?}"));
        let watch = &mut self.watches[index];
        let mut before: BTreeMap<Duration, Values> = BTreeMap::new();
        for (ago, leaf, value) in history {
            let at = sent_at.saturating_sub(ago);
            before.entry(at).or_default().insert(leaf, value);
        }
        watch.received.extend(before);
        watch.received.push((sent_at, values.clone()));
        if watch.newest == Some(message) {
            watch.got = Some(values);
        }
        Ok(())
    }

    fn new_token(&self, what: u8) -> Vec<u8> {
        let [high, low] = (self.message_id + 1).to_be_bytes();
        vec![self.registration, what, high, low]
    }

    fn ask(&mut self, what: What, method: RequestType, uri: &str, token: Vec<u8>) {
        self.message_id += 1;
        let mut packet = Packet::new();
        let unconfirmed = matches!(what, What::Observe(_)) && self.wire.percent(self.unconfirmed);
        packet.header.set_type(match unconfirmed {
            true => MessageType::NonConfirmable,
            false => MessageType::Confirmable,
        });
        packet.header.message_id = self.message_id;
        packet.header.code = MessageClass::Request(method);
        packet.set_token(token);
        let (path, query) = uri.split_once('?').unwrap_or((uri, ""));
        for segment in path.split('/').skip(1) {
            packet.add_option(CoapOption::UriPath, segment.into());
        }
        for query in query.split('&').filter(|query| !query.is_empty()) {
            packet.add_option(CoapOption::UriQuery, query.into());
        }
        if let What::Observe(index) = what {
            observe::set_action(&mut packet, Action::Register);
            if let Some(format) = self.watches[index].format {
                accept(&mut packet, format);
            }
        }
        let asked = Asked {
            packet,
            what,
            is_done: false,
        };
        self.asked.insert(self.message_id, asked);
        self.after(Duration::ZERO, Next::Ask(self.message_id));
    }

    fn observe(&mut self, index: usize) {
        let uri = self.watches[index].path.to_string();
        self.note(|| format!("the server observes {uri} as {index}"));
        let token = self.watches[index].token(self.registration, index);
        let asked_already = (self.asked.values()).any(|asked| asked.packet.get_token() == token);
        if !asked_already {
            self.ask(What::Observe(index), RequestType::Get, &uri, token);
        }
    }

    fn write_attributes(&mut self) {
        if self.registered_by.is_none() {
            return;
        }
        let level = self.dice.pick(&LEVELS).to_owned();
        let mut written = vec![];
        let number = |dice: &mut Dice, end| dice.percent(75).then(|| dice.below(end) as f64);
        match self.dice.below(5) {
            0 => {
                let min = number(&mut self.dice, 15);
                written.push(("pmin", min));
                let max = min.unwrap_or(0.0) + 1.0 + self.dice.below(20) as f64;
                written.push(("pmax", self.dice.percent(60).then_some(max)));
            }
            1 => written.push(("pmin", number(&mut self.dice, 15))),
            2 => {
                let step = number(&mut self.dice, 20);
                written.push(("st", step.map(|step| step + 1.0)));
            }
            3 => written.push((self.dice.pick(&["gt", "lt"]), number(&mut self.dice, 50))),
            _ => written.push(("epmin", number(&mut self.dice, 5))),
        }
        let query = written.iter().map(|(name, value)| match value {
            Some(value) => format!("{name}={value}"),
            None => (*name).to_string(),
        });
        let uri = format!("{level}?{}", query.collect::<Vec<_>>().join("&"));
        self.note(|| format!("the server writes {uri}"));
        self.written.insert(self.message_id + 1, (level, written));
        let token = self.new_token(DOES);
        self.ask(What::Other, RequestType::Put, &uri, token);
    }

    // The model.

    /// Notes which values the server has to be told of from now on.
    fn look_for_owed(&mut self) {
        for watch in &mut self.watches {
            let Some((_, sent)) = &watch.sent else {
                continue;
            };
            for leaf in &watch.leaves {
                let is_lost = self.lost.is_some() && LOSABLE.contains(leaf);
                let value = self.objects.meters.values[leaf];
                let is_owed = |sent: &f64| self.attributes.reports(*leaf, *sent, value);
                if !is_lost && sent.get(leaf).is_none_or(is_owed) {
                    watch.owed.entry(*leaf).or_insert(self.now);
                } else {
                    // It is told of this if it was held back, and need not be.
                    watch.owed.remove(leaf);
                }
                watch.min_period = (watch.min_period).min(self.attributes.min_period(*leaf));
            }
        }
    }

    /// Checks that nothing should have been sent before this time.
    fn check_owed(&self, until: Duration) -> Result<(), Fault> {
        if !self.calm || self.registered_by.is_none() || self.loses {
            return Ok(());
        }
        // Others may be ahead, and an answer that had to wait.
        let mut turns = u32::try_from(self.watches.len()).unwrap() + 2;
        if self.unconfirmed > 0 {
            // The server asks again for some before their turn.
            turns *= 2;
        }
        let mut patience = turns * self.turn;
        if !self.objects.meters.slow.is_empty() {
            // Several resources of one path are asked one after another.
            patience += 8 * LATER;
        }
        for (index, watch) in self.watches.iter().enumerate() {
            let Some((at, _)) = watch.sent else {
                continue;
            };
            for leaf in &watch.leaves {
                let change = watch.owed.get(leaf).map(|since| {
                    let looked_at = *since + self.attributes.min_evaluation(*leaf);
                    looked_at.max(at + self.attributes.min_period(*leaf))
                });
                let period = self.attributes.max_period(*leaf).map(|max| at + max);
                for (what, due) in [("a change", change), ("pmax", period)] {
                    if due.is_some_and(|due| due.max(self.attributes_since) + patience < until) {
                        return Err(format!(
                            "{what} of {leaf} is not sent to observation {index}"
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    /// Notes the reports that the client stores while it is not registered, of the observations
    /// whose attributes leave no doubt when that is.
    fn expect_stored(&mut self) {
        if !self.complete || self.client.is_registered() {
            return;
        }
        for watch in &mut self.watches {
            let at_once = watch.leaves.iter().all(|leaf| {
                self.attributes.min_period(*leaf) == Duration::ZERO
                    && self.attributes.min_evaluation(*leaf) == Duration::ZERO
                    && self.attributes.max_period(*leaf).is_none()
                    && ["gt", "lt", "st"].map(|name| self.attributes.of(*leaf, name)) == [None; 3]
            });
            let Some(reported) = watch.reported.as_mut().filter(|_| at_once) else {
                continue;
            };
            let values = &self.objects.meters.values;
            let is_reported =
                |leaf: &Path| (self.attributes).reports(*leaf, reported[leaf], values[leaf]);
            if watch.leaves.iter().any(is_reported) {
                *reported = values_of(&watch.leaves, values);
                let values = reported.clone();
                watch.expect(values, &self.past, self.now);
                watch.unconfirmed = false;
            }
        }
    }

    /// Checks a message of the client, the first time it is sent.
    fn check_sent(&mut self, packet: &Packet) -> Result<(), Fault> {
        let MessageClass::Response(code) = packet.header.code else {
            return Ok(());
        };
        let message = message(packet);
        let (acknowledges, id) = message;
        let token = packet.get_token();
        if !self.seen.insert(message) {
            return Ok(());
        }
        // The client has them even if the server has begun another registration.
        if code == ResponseType::Changed
            && let Some((level, written)) = self.written.remove(&id)
        {
            self.note(|| format!("the client has {level} {written:?}"));
            for (name, value) in written {
                self.attributes.0.insert((level.clone(), name), value);
            }
            self.attributes_since = self.now;
            self.look_for_owed();
        }
        if token[0] != self.registration {
            return Ok(());
        }
        if token[1] != OBSERVES {
            match self.asked.get(&id).map(|asked| asked.what.clone()) {
                Some(What::Fetch(index, of)) if !has_more(packet) => {
                    let mut all = self.watches[index].fetching.iter_mut();
                    if let Some(fetching) = all.find(|one| one.message == of) {
                        let tag =
                            |packet: &Packet| packet.get_first_option(CoapOption::ETag).cloned();
                        fetching.last_sent |= tag(&fetching.first) == tag(packet);
                    }
                }
                _ => {}
            }
            return Ok(());
        }
        let index = usize::from(token[2]);
        let watch = &self.watches[index];
        let current = watch.wanted && token == watch.token(self.registration, index);
        // Without a number it is the answer to a Read, as there is no registration any more.
        if !current || observe::sequence(packet).is_none() {
            return Ok(());
        }
        let mut values = self.values(index);
        let awaited = self.to_answer.len();
        self.to_answer.retain(|of| of != token);
        let answers = acknowledges || self.to_answer.len() < awaited;
        let snapshot = Snapshot {
            at: self.now,
            values: values.clone(),
            lost: self.lost,
        };
        self.snapshots.insert(message, snapshot);
        let large = has_more(packet);
        if !large {
            let (held, history) = self.check_content(index, message, packet)?;
            self.note(|| format!("{index} gets {held:?} after {history:?}"));
            values = held;
        } else {
            self.note(|| format!("{index} gets the first block with {values:?}"));
        }
        let watch = &mut self.watches[index];
        if let Some((at, _)) = watch.sent
            && !answers
            && !self.late
            && self.now < at + watch.min_period
        {
            return Err(format!("{index} gets {values:?} before pmin is over"));
        }
        if self.complete
            && watch.format.is_some()
            && packet.header.get_type() == MessageType::Confirmable
            // It may only say again what it said before.
            && (watch.unconfirmed || watch.reported.as_ref() != Some(&values))
        {
            watch.expect(values.clone(), &self.past, self.now);
        }
        watch.unconfirmed = packet.header.get_type() == MessageType::NonConfirmable;
        watch.observed = true;
        watch.reported = watch.format.and(Some(values.clone()));
        watch.sent = Some((self.now, values));
        // One that has ended was of another token then.
        watch.is_over = false;
        watch.owed.clear();
        watch.min_period = Duration::MAX;
        self.look_for_owed();
        Ok(())
    }

    /// Checks what a notification says, which has all its blocks here.
    fn check_content(
        &self,
        index: usize,
        message: Message,
        packet: &Packet,
    ) -> Result<(Values, History), Fault> {
        let Snapshot {
            at: sent_at,
            values: newest,
            lost,
        } = &self.snapshots[&message];
        let (values, history) = self.watches[index].values(packet)?;
        let shown = || format!("{index} gets {values:?} after {history:?}");
        let mut old = history.iter().map(|(_, leaf, _)| leaf);
        let has_lost = values.keys().any(|leaf| !newest.contains_key(leaf));
        // The values of an instance that is gone were for the server.
        let has_lost = has_lost || old.any(|leaf| !newest.contains_key(leaf));
        if has_lost && *lost == Some(Lost::Right) {
            return Err(shown() + ", which it has no right to");
        }
        if !self.late {
            if values != *newest {
                return Err(shown() + ", which is not the newest");
            }
            for (ago, leaf, value) in &history {
                let at = (*sent_at - *ago).as_secs_f64();
                let was = &self.past[leaf];
                // It is in whole 256ths of a second.
                let was_so = was.iter().enumerate().any(|(index, (since, was))| {
                    let until = (was_until(&self.past[leaf], index)).unwrap_or(f64::INFINITY);
                    was == value && since.as_secs_f64() <= at + 0.1 && at - 0.1 <= until
                });
                if !was_so {
                    return Err(shown() + ", which never was so");
                }
            }
        }
        let mut times: Vec<_> = history.iter().map(|(ago, ..)| *ago).collect();
        if !times.is_sorted_by(|a, b| a >= b) {
            return Err(shown() + ", out of order");
        }
        times.dedup();
        if times.len() > self.max_stored + 1 || (self.max_stored == 0 && !times.is_empty()) {
            return Err(shown() + ", more than is to be stored");
        }
        Ok((values, history))
    }

    /// Checks that the server has all it has to have.
    fn check_end(&self) -> Result<(), Fault> {
        if !self.client.is_registered() {
            return Err("the client is not registered in the end".into());
        }
        if self.sending {
            return Err("nothing says what came of a Send".into());
        }
        for (index, watch) in self.watches.iter().enumerate() {
            let Some(got) = &watch.got else {
                return Err(format!("observation {index} is not made in the end"));
            };
            for leaf in &watch.leaves {
                let value = self.objects.meters.values[leaf];
                if !got.contains_key(leaf) {
                    return Err(format!("observation {index} lacks {leaf} in the end"));
                }
                if self.attributes.reports(*leaf, got[leaf], value) {
                    return Err(format!(
                        "observation {index} has {} for {leaf} in the end, which is {value}",
                        got[leaf]
                    ));
                }
            }
            // The last may still be on its way.
            let expected = watch
                .expected
                .iter()
                .filter(|one| one.until + self.turn <= self.now);
            for one in expected {
                let is_it = |(when, received): &(Duration, Values)| {
                    let times = one.after.saturating_sub(SAME_TIME)..=one.until + SAME_TIME;
                    *received == one.values && times.contains(when)
                };
                if !watch.received.iter().any(is_it) {
                    return Err(format!(
                        "observation {index} never got {:?} of {:.3}",
                        one.values,
                        one.until.as_secs_f64()
                    ));
                }
            }
        }
        Ok(())
    }
}

/// Until when a value was so.
fn was_until(past: &[(Duration, f64)], index: usize) -> Option<f64> {
    past.get(index + 1).map(|(until, _)| until.as_secs_f64())
}

fn values_of(leaves: &[Path], values: &Values) -> Values {
    leaves.iter().map(|leaf| (*leaf, values[leaf])).collect()
}

fn message(packet: &Packet) -> Message {
    let acknowledges = packet.header.get_type() == MessageType::Acknowledgement;
    (acknowledges, packet.header.message_id)
}

fn block(packet: &Packet) -> u32 {
    let block = packet.get_first_option_as::<OptionValueU32>(CoapOption::Block2);
    block.map_or(0, |block| block.unwrap().0)
}

/// Whether there is another block after this one.
fn has_more(packet: &Packet) -> bool {
    block(packet) & 8 != 0
}

/// Whether a request has more blocks after this one.
fn goes_on(packet: &Packet) -> bool {
    let block = packet.get_first_option_as::<OptionValueU32>(CoapOption::Block1);
    block.is_some_and(|block| block.unwrap().0 & 8 != 0)
}

/// Whether a POST is a Register, and neither an Update nor a Send.
fn is_register(packet: &Packet) -> bool {
    let path = packet.get_option(CoapOption::UriPath).unwrap();
    path.iter().eq([b"rd"])
}

fn accept(packet: &mut Packet, format: DataFormat) {
    let format = format.content_format().to_be_bytes()[1];
    packet.add_option(CoapOption::Accept, vec![format]);
}

impl Watch {
    /// The token that the server observes with now.
    fn token(&self, registration: u8, index: usize) -> Vec<u8> {
        vec![registration, OBSERVES, index as u8, self.times_wanted]
    }

    /// The server has no observation any more.
    fn forget(&mut self) {
        self.got = None;
        self.order = Order::default();
        self.newest = None;
        self.sent = None;
        self.owed.clear();
        for fetching in self.fetching.drain(..) {
            if fetching.last_sent {
                // Nothing tells the client that the last block did not arrive.
                self.expected.retain(|one| one.until > fetching.sent_at);
            }
        }
    }

    /// Notes that the client reports these values, which are those of now. It may have stored them
    /// before, when the server did not acknowledge, and then says them again.
    fn expect(&mut self, values: Values, past: &Past, now: Duration) {
        let since = self.leaves.iter().filter_map(|leaf| past[leaf].last());
        self.expected.push(Expected {
            after: since.map(|(since, _)| *since).max().unwrap_or(now),
            until: now,
            values,
        });
    }

    /// The client need not keep what the server has not got.
    fn drop_history(&mut self) {
        self.reported = None;
        self.expected.clear();
    }

    /// The values of now in a notification, and those before, each with how long ago it was so.
    fn values(&self, packet: &Packet) -> Result<(Values, History), Fault> {
        let format = self.format.unwrap_or(DataFormat::Text);
        let code = packet.header.get_code();
        if code != "2.05" {
            return Err(format!("a notification is {code}"));
        }
        let types = |_, _| Some(ValueType::Float);
        let nodes = format
            .decode(self.path, &packet.payload, DecodeOptions::default(), types)
            .map_err(|error| format!("a notification cannot be read: {error:?}"))?;
        let mut values = Values::new();
        let mut history = vec![];
        for node in nodes {
            let Value::Float(value) = node.value else {
                return Err(format!("not a number: {node:?}"));
            };
            match node.time {
                Some(time) => history.push((seconds(-time), node.path, value)),
                None => drop(values.insert(node.path, value)),
            }
        }
        let all = self.leaves.iter();
        let can_lack = self.path == Path::Object(3300);
        let mut all = all.filter(|leaf| !can_lack || values.contains_key(leaf));
        if !values.keys().eq(all.by_ref()) {
            return Err(format!("a notification has {values:?}"));
        }
        Ok((values, history))
    }
}

fn runs() -> Vec<u64> {
    let Ok(runs) = std::env::var("SIMULATION_RUNS") else {
        return (0..RUNS).chain(SHOWN).collect();
    };
    let number = |text: &str| text.parse().expect("SIMULATION_RUNS has a number");
    match runs.split_once("..") {
        Some((start, end)) => (number(start)..number(end)).collect(),
        None => (0..number(&runs)).collect(),
    }
}

/// What comes of a run, with when it went wrong, and what happened if that is to be told.
type Outcome = (Result<(), (Duration, Fault)>, Vec<String>);

/// Has each run done, and tells what happened in the first that fails.
fn run_all(mut world: impl FnMut(u64, bool) -> Outcome) {
    let faults = runs().into_iter().filter_map(|run| {
        let (at, fault) = world(run, false).0.err()?;
        Some((run, format!("run {run}, at {at:?}: {fault}")))
    });
    let faults: Vec<_> = faults.collect();
    let Some((first, _)) = faults.first() else {
        return;
    };
    let (_, course) = world(*first, true);
    // One run alone is told in full.
    let length = if runs().len() == 1 { usize::MAX } else { 60 };
    let faults: Vec<_> = faults.into_iter().map(|(_, fault)| fault).collect();
    panic!(
        "{} runs failed:\n{}\n\nThe first ended with:\n{}",
        faults.len(),
        faults.join("\n"),
        course[course.len().saturating_sub(length)..].join("\n")
    );
}

#[test]
fn the_server_gets_what_it_has_to_whatever_happens() {
    let mut unheard = 0;
    run_all(|run, tell| {
        let mut world = World::new(run, tell);
        let result = world.run();
        unheard += world.unheard;
        let result = result.map_err(|fault| (world.now, fault));
        (result, world.course.unwrap_or_default())
    });
    // Otherwise the runs do not show what happens then.
    assert!(unheard > 0 || std::env::var("SIMULATION_RUNS").is_ok());
}
