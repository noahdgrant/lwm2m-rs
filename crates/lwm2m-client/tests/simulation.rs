//! A client that a server observes, over a network that delays and loses messages, for many random
//! courses of events. A simple model of the attributes says what the server has to get, and when.
//!
//! Each run is given by its number alone. `SIMULATION_RUNS=5000` has that many, and
//! `SIMULATION_RUNS=17..18` only the one that failed.

use std::{
    collections::{BTreeMap, BTreeSet},
    ops::Range,
    time::Duration,
};

use lwm2m_client::{
    Client, Config, Contents, Definition, Error, Object, Request, Resource, Ticket, objects::Server,
};
use lwm2m_core::{
    coap::{CoapOption, MessageClass, MessageType, Packet, RequestType, ResponseType},
    data::{DataFormat, Value, ValueType},
    observe::{self, Action, Order},
    path::Path,
    registration::Register,
};

const RUNS: u64 = 400;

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

type Values = BTreeMap<Path, f64>;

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
        max.filter(|max| *max >= self.min_period(leaf))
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

/// The device's values.
struct Meters {
    values: Values,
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
        vec![0, 1]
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
    /// The server asks again if there is no answer to the request with this ID.
    Ask(u16),
}

/// A request of the server.
struct Asked {
    packet: Packet,
    what: What,
}

#[derive(Clone)]
enum What {
    Observe(usize),
    Attributes(String, Vec<(&'static str, Option<f64>)>),
}

/// An observation, as the server has it and as the model says it has to be.
struct Watch {
    leaves: Vec<Path>,
    path: Path,
    format: Option<DataFormat>,
    /// What the server has, from this registration.
    got: Option<(Order, Values)>,
    /// What the client last sent, and when. `None` until it has answered.
    sent: Option<(Duration, Values)>,
    /// The least time until it may send again, by all attributes there were since.
    min_period: Duration,
    /// Since when each value is one that the server has to know of.
    owed: BTreeMap<Path, Duration>,
}

type RandomSource = Box<dyn FnMut(&mut [u8])>;

struct World {
    dice: Dice,
    client: Client<RandomSource>,
    objects: (Server, Meters),
    now: Duration,
    /// By when it comes, and then in order.
    next: BTreeMap<(Duration, u64), Next>,
    count: u64,
    /// The chance that a datagram is lost, in percent.
    loss: u64,
    /// Whether to check when notifications come: nothing is lost, and nobody reconnects.
    calm: bool,
    max_stored: usize,
    attributes: Attributes,
    attributes_since: Duration,
    watches: Vec<Watch>,
    /// Counts the registrations, which are part of the tokens.
    registration: u8,
    registered_by: Option<u16>,
    message_id: u16,
    asked: BTreeMap<u16, Asked>,
    /// The messages of the client that were seen, and whether each is an acknowledgement.
    seen: BTreeSet<(bool, u16)>,
    /// What each value was, and since when.
    past: BTreeMap<Path, Vec<(Duration, f64)>>,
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
        // With more, a notification may take more than one block.
        config.max_stored_notifications = dice.pick(&[0, 1, 3, 5]);
        config.transfers.exchange.nstart = dice.pick(&[1, 1, 1, 2]);
        config.max_waiting = 64;
        config.retry.sequence_count = u32::MAX;
        config.retry.timer = seconds(5.0);
        config.retry.sequence_delay = seconds(60.0);
        let max_stored = config.max_stored_notifications;

        let slow = if dice.percent(35) {
            [0, 1, 2].into_iter().filter(|_| dice.percent(60)).collect()
        } else {
            BTreeSet::new()
        };
        let values: Values = LEAVES.map(|leaf| (leaf, dice.below(50) as f64)).into();
        let past = values.iter();
        let past = past.map(|(leaf, value)| (*leaf, vec![(Duration::ZERO, *value)]));
        let past = past.collect();
        let meters = Meters {
            values,
            slow,
            asked: vec![],
        };
        let mut objects = (Server::new(1, 0), meters);
        objects.0.accounts.get_mut(&0).unwrap().store_notifications = dice.percent(80);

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
                    got: None,
                    sent: None,
                    min_period: Duration::ZERO,
                    owed: BTreeMap::new(),
                });
            }
        }
        // A lifetime of 0 has no end, so that no Update comes between.
        let mut random = Dice(run + 77);
        let random: RandomSource = Box::new(move |bytes| bytes.fill_with(|| random.next() as u8));
        let client = Client::new(Register::new("dev", 0), &mut objects, config, random);
        let mut world = Self {
            loss: if calm { 0 } else { dice.pick(&[5, 20, 40]) },
            dice,
            client: client.unwrap(),
            objects,
            now: seconds(1000.0),
            next: BTreeMap::new(),
            count: 0,
            calm,
            max_stored,
            attributes: Attributes::default(),
            attributes_since: Duration::ZERO,
            watches,
            registration: 0,
            registered_by: None,
            message_id: 0,
            asked: BTreeMap::new(),
            seen: BTreeSet::new(),
            past,
            course: tell.then(Vec::new),
        };
        world.client.register(world.now);
        world.plan();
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
        for _ in 0..self.objects.1.slow.len() {
            let at = length - self.dice.up_to(2 * LATER);
            self.after(at, Next::ObserveAgain);
        }
        if !self.calm {
            for _ in 0..self.dice.below(3) {
                let at = self.dice.up_to(length);
                self.after(at, Next::Reconnect);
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
        self.settle()?;
        let last = |next: &BTreeMap<_, _>| next.last_key_value().map(|((at, _), _)| *at);
        let changes_end = last(&self.next).unwrap_or(self.now);
        let end = changes_end + if self.calm { CALM_QUIET } else { QUIET };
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

    fn happen(&mut self, next: Next) -> Result<(), Fault> {
        let now = self.now;
        match next {
            Next::ToClient(datagram) => self.client.receive(&datagram, &mut self.objects, now),
            Next::ToServer(datagram) => self.serve(&Packet::from_bytes(&datagram).unwrap())?,
            Next::Answer(ticket, contents) => {
                (self.client).answer(ticket, Ok(contents), &mut self.objects, now);
            }
            Next::Change => {
                let leaf = self.dice.pick(&LEAVES);
                let value = self.dice.below(100) as f64 / 2.0;
                self.note(|| format!("{leaf} is {value}"));
                self.objects.1.values.insert(leaf, value);
                self.past.get_mut(&leaf).unwrap().push((now, value));
                self.look_for_owed();
                (self.client).values_changed(leaf, &mut self.objects, now);
            }
            Next::WriteAttributes => self.write_attributes(),
            Next::ObserveAgain => {
                if self.registered_by.is_some() && !self.watches.is_empty() {
                    let index = self.dice.below(self.watches.len() as u64);
                    self.observe(usize::try_from(index).unwrap());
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
                self.asked.clear();
                self.seen.clear();
                self.forget_observations();
            }
            Next::Ask(id) => {
                if let Some(asked) = self.asked.get(&id) {
                    let datagram = asked.packet.to_bytes().unwrap();
                    self.transmit(Next::ToClient(datagram));
                    self.after(ASK_AGAIN, Next::Ask(id));
                }
            }
        }
        Ok(())
    }

    fn transmit(&mut self, datagram: Next) {
        if !self.dice.percent(self.loss) {
            let delay = self.dice.up_to(DELAY);
            self.after(delay, datagram);
        }
    }

    /// Takes what the client has to give.
    fn settle(&mut self) -> Result<(), Fault> {
        while let Some(datagram) = self.client.poll_transmit(self.now) {
            let packet = Packet::from_bytes(&datagram).unwrap();
            self.check_sent(&packet)?;
            self.transmit(Next::ToServer(datagram));
        }
        while let Some(event) = self.client.poll_event() {
            self.note(|| format!("{event:?}"));
        }
        for (ticket, contents) in std::mem::take(&mut self.objects.1.asked) {
            let wait = self.dice.up_to(LATER);
            self.after(wait, Next::Answer(ticket, contents));
        }
        Ok(())
    }

    fn forget_observations(&mut self) {
        for watch in &mut self.watches {
            watch.got = None;
            watch.sent = None;
            watch.owed.clear();
        }
    }

    // The server.

    fn reply(&mut self, kind: MessageType, to: &Packet, code: MessageClass) {
        let mut reply = Packet::new();
        reply.header.set_type(kind);
        reply.header.code = code;
        reply.header.message_id = to.header.message_id;
        if code == MessageClass::Response(ResponseType::Created) {
            reply.set_token(to.get_token().to_vec());
            reply.add_option(CoapOption::LocationPath, b"rd".to_vec());
        }
        self.transmit(Next::ToClient(reply.to_bytes().unwrap()));
    }

    fn serve(&mut self, packet: &Packet) -> Result<(), Fault> {
        let id = packet.header.message_id;
        match packet.header.code {
            MessageClass::Request(RequestType::Post) => {
                let created = MessageClass::Response(ResponseType::Created);
                self.reply(MessageType::Acknowledgement, packet, created);
                if self.registered_by.replace(id) != Some(id) {
                    self.note(|| "the server has a registration".into());
                    self.registration += 1;
                    self.asked.clear();
                    for watch in &mut self.watches {
                        watch.got = None;
                    }
                    for index in 0..self.watches.len() {
                        self.observe(index);
                    }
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
        let known = token[0] == self.registration;
        let confirmable = packet.header.get_type() == MessageType::Confirmable;
        let index = usize::from(token[1]);
        if token.len() == 3 || !known {
            // An answer to attributes, or of a registration before.
            self.asked
                .retain(|_, asked| asked.packet.get_token() != token);
            if confirmable || !known {
                self.reply(MessageType::Reset, packet, MessageClass::Empty);
            }
            return Ok(());
        }
        if confirmable {
            self.reply(MessageType::Acknowledgement, packet, MessageClass::Empty);
        }
        self.asked
            .retain(|_, asked| asked.packet.get_token() != token);
        let Some(sequence) = observe::sequence(packet) else {
            return Err(format!("observation {index} is answered with {code:?}"));
        };
        let watch = &mut self.watches[index];
        let (values, _) = watch.values(packet)?;
        let (order, got) = watch.got.get_or_insert_default();
        if order.accept(sequence, self.now) {
            *got = values;
        }
        Ok(())
    }

    fn ask(&mut self, what: What, method: RequestType, uri: &str, token: Vec<u8>) {
        self.message_id += 1;
        let mut packet = Packet::new();
        packet.header.set_type(MessageType::Confirmable);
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
                let accept = format.content_format().to_be_bytes()[1];
                packet.add_option(CoapOption::Accept, vec![accept]);
            }
        }
        self.asked.insert(self.message_id, Asked { packet, what });
        self.after(Duration::ZERO, Next::Ask(self.message_id));
    }

    fn observe(&mut self, index: usize) {
        let uri = self.watches[index].path.to_string();
        self.note(|| format!("the server observes {uri} as {index}"));
        let token = vec![self.registration, index as u8];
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
            2 => written.push(("st", number(&mut self.dice, 20))),
            3 => written.push((self.dice.pick(&["gt", "lt"]), number(&mut self.dice, 50))),
            _ => written.push(("epmin", number(&mut self.dice, 5))),
        }
        let query = written.iter().map(|(name, value)| match value {
            Some(value) => format!("{name}={value}"),
            None => (*name).to_string(),
        });
        let uri = format!("{level}?{}", query.collect::<Vec<_>>().join("&"));
        self.note(|| format!("the server writes {uri}"));
        let id = (self.message_id + 1).to_be_bytes();
        let token = vec![self.registration, id[0], id[1]];
        self.ask(
            What::Attributes(level, written),
            RequestType::Put,
            &uri,
            token,
        );
    }

    // The model.

    /// Notes which values the server has to be told of from now on.
    fn look_for_owed(&mut self) {
        for watch in &mut self.watches {
            let Some((_, sent)) = &watch.sent else {
                continue;
            };
            for leaf in &watch.leaves {
                let value = self.objects.1.values[leaf];
                if self.attributes.reports(*leaf, sent[leaf], value) {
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
        if !self.calm || self.registered_by.is_none() {
            return Ok(());
        }
        // One turn is until the acknowledgement, or the 3 seconds after a message that is not to
        // be acknowledged (RFC 7641, section 4.5.1). Others may be ahead by that and by an answer
        // that had to wait.
        let turns = u32::try_from(self.watches.len()).unwrap() + 2;
        let mut patience = turns * seconds(3.0);
        if !self.objects.1.slow.is_empty() {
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

    /// Checks a message of the client, the first time it is sent.
    fn check_sent(&mut self, packet: &Packet) -> Result<(), Fault> {
        let id = packet.header.message_id;
        let MessageClass::Response(code) = packet.header.code else {
            return Ok(());
        };
        let acknowledges = packet.header.get_type() == MessageType::Acknowledgement;
        let token = packet.get_token();
        if token[0] != self.registration || !self.seen.insert((acknowledges, id)) {
            return Ok(());
        }
        if token.len() == 3 {
            if let Some(asked) = self.asked.get(&id)
                && let What::Attributes(level, written) = asked.what.clone()
                && code == ResponseType::Changed
            {
                for (name, value) in written {
                    self.attributes.0.insert((level.clone(), name), value);
                }
                self.attributes_since = self.now;
                self.look_for_owed();
            }
            return Ok(());
        }
        let index = usize::from(token[1]);
        let slow = !self.objects.1.slow.is_empty();
        let watch = &mut self.watches[index];
        let (values, history) = watch.values(packet)?;
        let shown = || format!("{index} gets {values:?} after {history:?}");
        if !slow {
            for (leaf, value) in &values {
                if self.objects.1.values[leaf] != *value {
                    return Err(shown() + ", which is not the newest");
                }
            }
            for (ago, leaf, value) in &history {
                let at = (self.now - *ago).as_secs_f64();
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
        if let Some((at, _)) = watch.sent
            && !acknowledges
            && !slow
            && self.now < at + watch.min_period
        {
            return Err(shown() + ", before pmin is over");
        }
        watch.sent = Some((self.now, values.clone()));
        watch.owed.clear();
        watch.min_period = Duration::MAX;
        self.note(shown);
        self.look_for_owed();
        Ok(())
    }

    /// Checks that the server has all it has to have.
    fn check_end(&self) -> Result<(), Fault> {
        if !self.client.is_registered() {
            return Err("the client is not registered in the end".into());
        }
        for (index, watch) in self.watches.iter().enumerate() {
            let Some((_, got)) = &watch.got else {
                return Err(format!("observation {index} is not made in the end"));
            };
            for leaf in &watch.leaves {
                let value = self.objects.1.values[leaf];
                if self.attributes.reports(*leaf, got[leaf], value) {
                    return Err(format!(
                        "observation {index} has {} for {leaf} in the end, which is {value}",
                        got[leaf]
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

impl Watch {
    /// The values of now in a notification, and those before, each with how long ago it was so.
    fn values(&self, packet: &Packet) -> Result<(Values, History), Fault> {
        let format = self.format.unwrap_or(DataFormat::Text);
        let code = packet.header.get_code();
        if code != "2.05" {
            return Err(format!("a notification is {code}"));
        }
        let types = |_, _| Some(ValueType::Float);
        let nodes = format
            .decode(self.path, None, &packet.payload, types)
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
        if !values.keys().eq(&self.leaves) {
            return Err(format!("a notification has {values:?}"));
        }
        Ok((values, history))
    }
}

fn runs() -> Range<u64> {
    let Ok(runs) = std::env::var("SIMULATION_RUNS") else {
        return 0..RUNS;
    };
    let number = |text: &str| text.parse().expect("SIMULATION_RUNS has a number");
    match runs.split_once("..") {
        Some((start, end)) => number(start)..number(end),
        None => 0..number(&runs),
    }
}

#[test]
fn the_server_gets_what_it_has_to_whatever_happens() {
    let mut faults = vec![];
    for run in runs() {
        let mut world = World::new(run, false);
        if let Err(fault) = world.run() {
            faults.push((run, format!("run {run}, at {:?}: {fault}", world.now)));
        }
    }
    let Some((first, _)) = faults.first() else {
        return;
    };
    let mut world = World::new(*first, true);
    let _ = world.run();
    let course = world.course.unwrap();
    let faults: Vec<_> = faults.into_iter().map(|(_, fault)| fault).collect();
    panic!(
        "{} runs failed:\n{}\n\nThe first ended with:\n{}",
        faults.len(),
        faults.join("\n"),
        course[course.len().saturating_sub(60)..].join("\n")
    );
}
