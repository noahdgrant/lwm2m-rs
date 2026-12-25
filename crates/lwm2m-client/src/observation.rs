//! What the server observes, and when it is notified (RFC 7641, and LwM2M Core 1.1, sections
//! 5.1.2 and 6.4).

use alloc::{
    collections::{BTreeMap, VecDeque},
    vec::Vec,
};
use core::time::Duration;

use lwm2m_core::{
    attributes::Attributes,
    blockwise::{Observer, Transfers},
    coap::{CoapOption, MessageClass, MessageType, Packet, ResponseType, option_value},
    data::{DataFormat, Node, Value},
    exchange::SendError,
    observe,
    path::Path,
};

use crate::{
    Event,
    dispatch::{self, Asking, Dispatcher, Later, Reading, Refusal, Then},
    later::TicketId,
    object::{Contents, Error, Objects},
};

/// A notification that is mostly not confirmable is so at least this often (RFC 7641, section
/// 4.5).
const LONGEST_UNCONFIRMED: Duration = Duration::from_secs(24 * 60 * 60);

/// The time between two notifications that are not confirmable, when the round-trip time is not
/// known (RFC 7641, section 4.5.1).
const SPACING: Duration = Duration::from_secs(3);

/// How long to leave an object alone that could not say what it holds.
const RETRY: Duration = Duration::from_secs(30);

/// How many message IDs an observation remembers, to know which one a reset is for.
const MAX_RECENT: usize = 8;

/// What a client allows.
#[derive(Clone, Copy)]
pub(crate) struct Limits {
    pub(crate) observations: usize,
    pub(crate) stored: usize,
    /// How often a notification is confirmable.
    pub(crate) confirm_every: Duration,
    /// How many notifications may be outstanding.
    pub(crate) outstanding: usize,
    /// After how long without an acknowledgement the server counts as out of reach.
    pub(crate) grace: Duration,
    /// How long to wait for the server to fetch a large notification, or for an object.
    pub(crate) patience: Duration,
}

/// What the Server object says of notifications.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Defaults {
    pub(crate) min_period: u32,
    pub(crate) max_period: Option<u32>,
    /// Whether to store what the server cannot be told.
    pub(crate) store: bool,
}

/// What it takes to look at the objects and to notify.
pub(crate) struct Context<'a> {
    pub(crate) now: Duration,
    pub(crate) server: u16,
    pub(crate) dispatcher: &'a Dispatcher,
    pub(crate) transfers: &'a mut Transfers,
    pub(crate) next_ticket: &'a mut TicketId,
    pub(crate) objects: &'a mut dyn Objects,
    pub(crate) events: &'a mut VecDeque<Event>,
}

/// What an object said later, by instance and resource.
type Answers = BTreeMap<(u16, u16), Result<Contents, Error>>;

/// A look at the objects that waits for one of them.
struct Look {
    ticket: TicketId,
    place: (u16, u16),
    read: Answers,
    expires: Duration,
}

/// A message to the server that has the values.
struct Sent {
    at: Duration,
    /// Its ID, until it is acknowledged if it is to be.
    id: Option<u16>,
    /// Until when nothing more is sent, once it is acknowledged.
    until: Duration,
}

impl Sent {
    /// What was sent now, in the message with this ID, and whether that is confirmable. Without
    /// one it went in an acknowledgement.
    fn new(at: Duration, message: Option<(u16, bool)>) -> Self {
        let spaced = message.is_some_and(|(_, confirmable)| !confirmable);
        Self {
            at,
            id: message.and_then(|(id, confirmable)| confirmable.then_some(id)),
            until: at.saturating_add(if spaced { SPACING } else { Duration::ZERO }),
        }
    }
}

/// The server's side of an observation.
struct Link {
    observer: Observer,
    /// The IDs of the last messages.
    recent: VecDeque<u16>,
    outstanding: Option<Sent>,
    /// When the server last showed that it still observes.
    confirmed_at: Duration,
    /// Whether the last notification was not confirmable, so that it may have been lost.
    unconfirmed: bool,
}

struct Observation {
    path: Path,
    format: DataFormat,
    /// What the server was told last, or would have been, and when.
    nodes: Vec<Node>,
    at: Duration,
    /// `None` when the registration it was made on has ended. It is kept then for what it
    /// stores, until the server observes the same again.
    link: Option<Link>,
    /// Whether the server registered the client again since, and did not observe this.
    passed_over: bool,
    /// Whether it may have changed since the last look, and when that was.
    told: bool,
    looked_at: Duration,
    /// When to look again, after an object could not say what it holds.
    not_before: Duration,
    look: Option<Look>,
    /// What has changed so that the server is to be told as soon as its `pmin` allows.
    owed: Option<Path>,
    periods: Periods,
    /// What the server is not known to have got, the oldest first.
    stored: VecDeque<(Duration, Vec<Node>)>,
}

/// The times that the attributes give an observation.
#[derive(Clone, Copy, Default)]
struct Periods {
    /// The `pmin` of what is owed.
    min: Duration,
    /// The least `pmax` of all that is observed.
    max: Option<Duration>,
    min_evaluation: Duration,
    max_evaluation: Option<Duration>,
}

impl Periods {
    /// Those of all that is observed at this path.
    fn of(path: Path, nodes: &[Node], dispatcher: &Dispatcher, defaults: Defaults) -> Self {
        let seconds = |seconds: u32| Duration::from_secs(seconds.into());
        let least = |a: Option<Duration>, b: Option<Duration>| a.into_iter().chain(b).min();
        let mut periods = Self::default();
        let mut min_evaluation = None;
        let own = nodes.is_empty().then_some(path);
        for path in own.into_iter().chain(nodes.iter().map(|node| node.path)) {
            let attributes = dispatcher.applying(&path);
            let max = attributes.max_period.or(defaults.max_period);
            // One that is 0, or less than `pmin`, is ignored.
            let max = max.filter(|max| *max > 0).map(seconds);
            let max = max.filter(|max| *max >= min_period(&attributes, defaults));
            periods.max = least(periods.max, max);

            let min = attributes
                .min_evaluation_period
                .map_or(Duration::ZERO, seconds);
            let max = attributes.max_evaluation_period.filter(|max| *max > 0);
            let max = max.map(seconds);
            // They do not count if they do not fit together.
            let fit = max.is_none_or(|max| min < max);
            min_evaluation = least(min_evaluation, Some(if fit { min } else { Duration::ZERO }));
            periods.max_evaluation = least(periods.max_evaluation, max.filter(|_| fit));
        }
        periods.min_evaluation = min_evaluation.unwrap_or_default();
        periods
    }
}

/// What becomes of a value that is to be reported.
#[derive(PartialEq, Eq)]
enum Way {
    Send,
    Store,
}

/// All that one server observes.
pub(crate) struct Observations {
    limits: Limits,
    defaults: Defaults,
    /// That of the dispatcher when the periods were taken from its attributes.
    revision: u32,
    /// Of the last notification of any of them.
    sequence: u32,
    list: Vec<Observation>,
}

impl Observations {
    pub(crate) fn new(limits: Limits) -> Self {
        Self {
            limits,
            defaults: Defaults {
                min_period: 0,
                max_period: None,
                store: true,
            },
            revision: 0,
            sequence: 0,
            list: Vec::new(),
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.list.is_empty()
    }

    /// Notes that what is at this path, above it or below it may have changed.
    pub(crate) fn changed(&mut self, path: Path) {
        for observation in &mut self.list {
            let of = observation.path;
            observation.told |= path.contains(&of) || of.contains(&path);
        }
    }

    /// Notes what the Server object says, and which attributes there are.
    pub(crate) fn adjust(&mut self, defaults: Defaults, dispatcher: &Dispatcher) {
        if !defaults.store && self.defaults.store {
            self.list.retain(|observation| observation.link.is_some());
            self.list.iter_mut().for_each(|o| o.stored.clear());
        }
        if (self.defaults, self.revision) != (defaults, dispatcher.revision()) {
            self.defaults = defaults;
            self.revision = dispatcher.revision();
            for observation in &mut self.list {
                observation.take_periods(dispatcher, defaults);
            }
        }
    }

    /// Makes the answer to a request to observe the first notification, if there is room for one
    /// more. Otherwise the answer is that to a Read (RFC 7641, section 4.1).
    pub(crate) fn accept(
        &mut self,
        observer: &Observer,
        reading: &Reading,
        dispatcher: &Dispatcher,
        response: &mut Packet,
    ) -> bool {
        // The server has one for each token, and is not to have two of the same (RFC 7641, sections
        // 4.1 and 3.1).
        let with_token = |link: &Link| link.observer.token() == observer.token();
        self.list.retain_mut(|other| {
            if other.is_of(reading) {
                // What it stores is for the one in its place.
                other.link = None;
            }
            !other.link.as_ref().is_some_and(with_token)
        });
        let others = |list: &[Observation]| list.iter().filter(|o| !o.is_of(reading)).count();
        while others(&self.list) >= self.limits.observations {
            let unused = |other: &Observation| other.link.is_none() && !other.is_of(reading);
            let Some(unused) = self.list.iter().position(unused) else {
                return false;
            };
            self.list.remove(unused);
        }
        let periods = Periods::of(reading.path, &reading.nodes, dispatcher, self.defaults);
        self.mark(response, periods.max);
        true
    }

    /// Adds the observation whose answer was [`accept`](Self::accept)ed and sent. If that went in a
    /// message of its own, this is its ID, and whether it is confirmable.
    pub(crate) fn add(
        &mut self,
        observer: Observer,
        reading: Reading,
        message: Option<(u16, bool)>,
        dispatcher: &Dispatcher,
        now: Duration,
    ) {
        let before = self.list.iter().position(|other| other.is_of(&reading));
        let before = before.map(|before| self.list.remove(before).stored);
        let stored = before.unwrap_or_default();
        let link = Link {
            observer,
            recent: message.map(|(id, _)| id).into_iter().collect(),
            outstanding: Some(Sent::new(now, message)),
            confirmed_at: now,
            unconfirmed: false,
        };
        let mut observation = Observation {
            path: reading.path,
            format: reading.format,
            nodes: reading.nodes,
            at: now,
            link: Some(link),
            passed_over: false,
            told: false,
            looked_at: now,
            // What is stored does not follow the answer at once (RFC 7641, section 4.5.1). Leshan
            // would take it for the answer.
            not_before: if stored.is_empty() {
                Duration::ZERO
            } else {
                now.saturating_add(SPACING)
            },
            look: None,
            owed: (!stored.is_empty()).then_some(reading.path),
            periods: Periods::default(),
            stored,
        };
        observation.take_periods(dispatcher, self.defaults);
        self.list.push(observation);
    }

    /// Ends the observation made with this token, if there is one. Returns its path.
    pub(crate) fn cancel(&mut self, token: &[u8]) -> Option<Path> {
        self.remove(|link| link.observer.token() == token)
    }

    /// The server rejected a message. Returns the path of the observation that it ends (RFC 7641,
    /// section 4.5).
    pub(crate) fn rejected(&mut self, id: u16) -> Option<Path> {
        self.remove(|link| link.recent.contains(&id))
    }

    fn remove(&mut self, wanted: impl Fn(&Link) -> bool) -> Option<Path> {
        let wanted = |observation: &Observation| observation.link.as_ref().is_some_and(&wanted);
        let index = self.list.iter().position(wanted)?;
        Some(self.list.remove(index).path)
    }

    /// The server acknowledged a message. Returns what it has got by that, and when that was so.
    pub(crate) fn acknowledged(
        &mut self,
        id: u16,
        dispatcher: &Dispatcher,
        now: Duration,
    ) -> Option<(Path, Duration)> {
        let defaults = self.defaults;
        let observation = self.list.iter_mut().find(|o| o.waits_for(id))?;
        let link = observation.link.as_mut()?;
        let sent = link.outstanding.as_mut()?;
        sent.id = None;
        link.confirmed_at = now;
        let at = sent.at;
        observation.stored.retain(|(stored, _)| *stored > at);
        if !observation.stored.is_empty() {
            observation.owed = Some(observation.path);
            observation.take_periods(dispatcher, defaults);
        }
        Some((observation.path, at))
    }

    /// Whether this message is one that the server never acknowledged. It ends the observation,
    /// which the server does not know of.
    pub(crate) fn is_waiting_for(&self, id: u16) -> bool {
        self.list
            .iter()
            .any(|observation| observation.waits_for(id))
    }

    /// Notes that the registration is over, and with it what the server observes. If it is to be
    /// told later, the observations go on without it.
    pub(crate) fn suspend(&mut self) {
        let store = self.defaults.store;
        self.list.retain_mut(|observation| {
            observation.link = None;
            store && observation.has_times() && !observation.passed_over
        });
    }

    /// Notes that there is a new registration.
    pub(crate) fn registered(&mut self) {
        for observation in &mut self.list {
            observation.passed_over = observation.link.is_none();
        }
    }

    pub(crate) fn clear(&mut self) {
        self.list.clear();
    }

    /// When to call [`report`](Self::report), if nothing happens before.
    pub(crate) fn poll_timeout(&self, registered: bool, transfers: &Transfers) -> Option<Duration> {
        let list = self.list.iter();
        list.filter_map(|observation| self.due(observation, registered, transfers))
            .min()
    }

    /// Looks at what is due, and notifies the server if it is to know.
    pub(crate) fn report(&mut self, registered: bool, context: &mut Context<'_>) {
        // Each once: whatever is due again at once is so at the next call.
        let mut due: Vec<_> = (self.list.iter())
            .filter_map(|o| {
                Some((
                    self.due(o, registered, context.transfers)?,
                    o.path,
                    o.format,
                ))
            })
            .filter(|(at, ..)| *at <= context.now)
            .collect();
        due.sort_by_key(|(at, ..)| *at);
        for (_, path, format) in due {
            let found = self
                .list
                .iter()
                .position(|o| (o.path, o.format) == (path, format));
            // One before it may have taken the turn of this one.
            if let Some(index) = found
                && let Some(observation) = self.list.get(index)
                && let Some(at) = self.due(observation, registered, context.transfers)
                && at <= context.now
            {
                self.look(index, registered, context);
            }
        }
    }

    /// Takes a later answer of an object, if it is to a look at what is observed.
    pub(crate) fn answer(
        &mut self,
        ticket: TicketId,
        result: Result<Contents, Error>,
        registered: bool,
        context: &mut Context<'_>,
    ) {
        for index in 0..self.list.len() {
            if let Some(observation) = self.list.get_mut(index)
                && let Some(look) = &mut observation.look
                && look.ticket == ticket
            {
                look.read.insert(look.place, result);
                return self.look(index, registered, context);
            }
        }
    }

    /// When something is to be done about an observation.
    fn due(
        &self,
        observation: &Observation,
        registered: bool,
        transfers: &Transfers,
    ) -> Option<Duration> {
        if registered && observation.link.is_none() {
            return None;
        }
        if let Some(look) = &observation.look {
            return Some(look.expires);
        }
        let ready = [
            self.ready(observation, transfers),
            self.out_of_reach(observation),
        ];
        let ready = ready.into_iter().flatten().min();
        let report = observation.report_at(&self.limits).zip(ready);
        let report = report.map(|(report, ready)| report.max(ready));
        let due = [report, observation.look_at()]
            .into_iter()
            .flatten()
            .min()?;
        Some(due.max(observation.not_before))
    }

    /// From when on another notification can be sent (RFC 7641, section 4.5.1). `None` when that
    /// is for the server to say.
    fn ready(&self, observation: &Observation, transfers: &Transfers) -> Option<Duration> {
        let own = observation.link.as_ref()?;
        let release = |link: &Link| match &link.outstanding {
            None => Some(Duration::ZERO),
            Some(sent) if sent.id.is_some() => None,
            // A large one is on its way until the server has fetched it.
            Some(sent) if transfers.is_kept(&link.observer) => {
                Some(sent.at.saturating_add(self.limits.patience))
            }
            Some(sent) => Some(sent.until),
        };
        let links = self.list.iter().filter_map(|other| other.link.as_ref());
        let mut releases: Vec<_> = links
            .map(|link| release(link).unwrap_or(Duration::MAX))
            .collect();
        releases.sort_unstable();
        // Once this one is over, few enough are left.
        let last = releases.len().checked_sub(self.limits.outstanding);
        let room = last.and_then(|last| releases.get(last)).copied();
        let ready = release(own)?.max(room.unwrap_or_default());
        (ready < Duration::MAX).then_some(ready)
    }

    /// From when on to store, as the server does not acknowledge what it is sent. `None` when it
    /// does, or nothing is to be stored.
    fn out_of_reach(&self, observation: &Observation) -> Option<Duration> {
        if !self.defaults.store || self.limits.stored == 0 || !observation.has_times() {
            return None;
        }
        if observation.link.is_none() {
            return Some(Duration::ZERO);
        }
        let sent = self.list.iter().filter_map(|other| {
            let sent = other.link.as_ref()?.outstanding.as_ref()?;
            sent.id.map(|_| sent.at)
        });
        Some(sent.min()?.saturating_add(self.limits.grace))
    }

    fn way(&self, observation: &Observation, context: &Context<'_>) -> Option<Way> {
        let reached = |at: Option<Duration>| at.is_some_and(|at| at <= context.now);
        if reached(self.ready(observation, context.transfers)) {
            Some(Way::Send)
        } else {
            reached(self.out_of_reach(observation)).then_some(Way::Store)
        }
    }

    /// Reads what is observed, or goes on with that, and reports it if it is time.
    fn look(&mut self, index: usize, registered: bool, context: &mut Context<'_>) {
        let now = context.now;
        let Some(observation) = self.list.get_mut(index) else {
            return;
        };
        let (read, expires) = match observation.look.take() {
            Some(look) if look.expires <= now => return observation.put_off(now),
            Some(look) => (look.read, look.expires),
            None => {
                observation.told = false;
                let expires = now.saturating_add(self.limits.patience);
                (Answers::new(), expires)
            }
        };
        let mut asking = Asking {
            server: context.server,
            next: Some(context.next_ticket),
            read: &read,
            reserved: &|_| false,
        };
        let (path, format) = (observation.path, observation.format);
        let nodes = (context.dispatcher).read_again(path, format, &mut asking, context.objects);
        let nodes = match nodes {
            Ok(nodes) => nodes,
            Err(Refusal::Later(Later {
                id: ticket,
                then: Then::Read(place),
            })) => {
                observation.look = Some(Look {
                    ticket,
                    place,
                    read,
                    expires,
                });
                return;
            }
            // It is gone, or cannot be read any more.
            Err(Refusal::Code(code)) if u8::from(MessageClass::Response(code)) >> 5 == 4 => {
                return self.end(index, code, context);
            }
            // The object does not know now, and may later.
            Err(_) => return observation.put_off(now),
        };
        observation.looked_at = now;
        observation.compare(&nodes, context.dispatcher, self.defaults);

        let Some(observation) = self.list.get(index) else {
            return;
        };
        let due = observation.report_at(&self.limits);
        if due.is_none_or(|due| due > now) || (registered && observation.link.is_none()) {
            return;
        }
        match self.way(observation, context) {
            Some(Way::Send) => self.send(index, nodes, context),
            Some(Way::Store) => {
                self.store(index, now, nodes.clone());
                self.note(index, nodes, context);
            }
            None => {}
        }
    }

    /// Notes what was reported.
    fn note(&mut self, index: usize, nodes: Vec<Node>, context: &Context<'_>) {
        if let Some(observation) = self.list.get_mut(index) {
            observation.nodes = nodes;
            observation.at = context.now;
            observation.owed = None;
            observation.take_periods(context.dispatcher, self.defaults);
        }
    }

    /// Keeps values until the server is known to have them. The oldest make room for them.
    fn store(&mut self, index: usize, at: Duration, nodes: Vec<Node>) {
        let limit = self.limits.stored;
        if limit == 0 {
            return;
        }
        while self.list.iter().map(|o| o.stored.len()).sum::<usize>() >= limit {
            let with = self.list.iter_mut().filter(|o| !o.stored.is_empty());
            let oldest = with.min_by_key(|o| o.stored.front().map(|(at, _)| *at));
            oldest.and_then(|observation| observation.stored.pop_front());
        }
        if let Some(observation) = self.list.get_mut(index) {
            observation.stored.push_back((at, nodes));
        }
    }

    /// Notifies the server of these values, and of those stored.
    fn send(&mut self, index: usize, nodes: Vec<Node>, context: &mut Context<'_>) {
        let now = context.now;
        let store = self.defaults.store;
        let confirm_every = self.limits.confirm_every.min(LONGEST_UNCONFIRMED);
        let Some(observation) = self.list.get_mut(index) else {
            return;
        };
        let content = |nodes: &[Node]| {
            context
                .dispatcher
                .content(observation.path, observation.format, nodes)
        };
        let mut message = Err(());
        if !observation.stored.is_empty() {
            message = content(&observation.with_stored(&nodes, now)).map_err(drop);
            if message.is_err() {
                // It has something that the format cannot hold.
                observation.stored.clear();
            }
        }
        let Ok(mut message) = message.or_else(|()| content(&nodes)) else {
            // RFC 7641, section 4.2.
            return self.end(index, ResponseType::NotAcceptable, context);
        };
        let Some(link) = &observation.link else {
            return;
        };
        let confirm = !observation.stored.is_empty()
            || link.confirmed_at.saturating_add(confirm_every) <= now;
        let observer = link.observer.clone();
        let (max_period, has_times) = (observation.periods.max, observation.has_times());
        message.header.set_type(if confirm {
            MessageType::Confirmable
        } else {
            MessageType::NonConfirmable
        });
        self.mark(&mut message, max_period);
        let id = match context.transfers.notify(&observer, message) {
            Ok(id) => id,
            Err(SendError::TooLarge) => {
                return self.end(index, ResponseType::InternalServerError, context);
            }
            // Too much waits to be sent.
            Err(_) => {
                if let Some(observation) = self.list.get_mut(index) {
                    observation.not_before = now.saturating_add(SPACING);
                    observation.told = true;
                }
                return;
            }
        };
        if confirm && store && has_times {
            self.store(index, now, nodes.clone());
        }
        self.note(index, nodes, context);
        let link = self.list.get_mut(index).and_then(|o| o.link.as_mut());
        if let Some(link) = link {
            if link.recent.len() >= MAX_RECENT {
                link.recent.pop_front();
            }
            link.recent.push_back(id);
            link.unconfirmed = !confirm;
            link.outstanding = Some(Sent::new(now, Some((id, confirm))));
        }
    }

    /// Makes a response a notification.
    fn mark(&mut self, response: &mut Packet, max_period: Option<Duration>) {
        self.sequence = self.sequence.wrapping_add(1);
        observe::set_sequence(response, self.sequence);
        // It is good until the next, which without a `pmax` is when it changes (RFC 7641, section
        // 4.3.1).
        let max_age = max_period.and_then(|period| u32::try_from(period.as_secs()).ok());
        let max_age = option_value::OptionValueU32(max_age.unwrap_or(u32::MAX));
        response.clear_option(CoapOption::MaxAge);
        response.add_option_as(CoapOption::MaxAge, max_age);
    }

    /// Ends an observation, and tells the server why (RFC 7641, section 4.2).
    fn end(&mut self, index: usize, code: ResponseType, context: &mut Context<'_>) {
        let observation = self.list.remove(index);
        if let Some(link) = observation.link {
            // If it cannot be sent, the server gets no more notifications and that is all.
            let mut last = dispatch::response(code);
            last.header.set_type(MessageType::Confirmable);
            let _ = context.transfers.notify(&link.observer, last);
            let ended = Event::ObservationEnded(observation.path);
            context.events.push_back(ended);
        }
    }
}

impl Observation {
    fn is_of(&self, reading: &Reading) -> bool {
        (self.path, self.format) == (reading.path, reading.format)
    }

    fn waits_for(&self, id: u16) -> bool {
        let sent = self
            .link
            .as_ref()
            .and_then(|link| link.outstanding.as_ref());
        sent.is_some_and(|sent| sent.id == Some(id))
    }

    /// Whether the format can say when a value was so. A value that cannot say it is old is no
    /// good later, so others are not stored.
    fn has_times(&self) -> bool {
        matches!(self.format, DataFormat::SenmlJson | DataFormat::SenmlCbor)
    }

    /// Looks again in a while.
    fn put_off(&mut self, now: Duration) {
        self.told = true;
        self.not_before = now.saturating_add(RETRY);
    }

    /// When the conditions for a notification are met (LwM2M Core 1.1, section 5.1.2).
    fn report_at(&self, limits: &Limits) -> Option<Duration> {
        let owed = self.owed.map(|_| self.periods.min);
        let unconfirmed = self.link.as_ref().filter(|link| link.unconfirmed);
        let confirm = unconfirmed.map(|link| {
            let every = limits.confirm_every.min(LONGEST_UNCONFIRMED);
            link.confirmed_at.saturating_add(every)
        });
        let periods = [owed, self.periods.max].into_iter().flatten().min();
        let report = periods.map(|period| self.at.saturating_add(period));
        [report, confirm].into_iter().flatten().min()
    }

    /// When to look whether something has changed.
    fn look_at(&self) -> Option<Duration> {
        let told = self.told.then_some(self.periods.min_evaluation);
        let wait = [told, self.periods.max_evaluation]
            .into_iter()
            .flatten()
            .min()?;
        Some(self.looked_at.saturating_add(wait))
    }

    /// Notes which change the server is to know of.
    fn compare(&mut self, new: &[Node], dispatcher: &Dispatcher, defaults: Defaults) {
        fn at(nodes: &[Node], index: usize, path: Path) -> Option<&Value> {
            // It is nearly always at the same index.
            let same = nodes.get(index).filter(|node| node.path == path);
            let found = same.or_else(|| nodes.iter().find(|node| node.path == path));
            found.map(|node| &node.value)
        }
        let changed = new.iter().enumerate().filter_map(|(index, node)| {
            let attributes = dispatcher.applying(&node.path);
            let changed = at(&self.nodes, index, node.path)
                .is_none_or(|old| is_reported(old, &node.value, &attributes));
            changed.then_some((node.path, attributes))
        });
        let gone = self.nodes.iter().enumerate().filter_map(|(index, node)| {
            let gone = at(new, index, node.path).is_none();
            gone.then(|| (node.path, dispatcher.applying(&node.path)))
        });
        let first = changed
            .chain(gone)
            .map(|(path, attributes)| (min_period(&attributes, defaults), path))
            .min();
        if let Some((period, path)) = first
            && (self.owed.is_none() || period < self.periods.min)
        {
            self.owed = Some(path);
            self.periods.min = period;
        }
    }

    /// Takes the periods from the attributes as they are now.
    fn take_periods(&mut self, dispatcher: &Dispatcher, defaults: Defaults) {
        let owed = self.owed.map(|path| dispatcher.applying(&path));
        let owed = owed.map(|attributes| min_period(&attributes, defaults));
        self.periods = Periods {
            min: owed.unwrap_or_default(),
            ..Periods::of(self.path, &self.nodes, dispatcher, defaults)
        };
    }

    /// The values stored, each with how long ago it was so, and then those of now.
    fn with_stored(&self, nodes: &[Node], now: Duration) -> Vec<Node> {
        // In whole 256ths of a second, which a float has exactly and in 8 decimals. Leshan refuses
        // a time with more than 9. No two are of the same time, which would make them two values of
        // one resource at once.
        let mut times: Vec<u128> = Vec::with_capacity(self.stored.len());
        for (at, _) in self.stored.iter().rev() {
            let ago = now.saturating_sub(*at).as_nanos() * 256 / 1_000_000_000;
            let later = times.last().copied().unwrap_or(0);
            times.push(ago.max(later + 1));
        }
        let stored = self.stored.iter().zip(times.into_iter().rev());
        let stored = stored.flat_map(|((_, nodes), ago)| {
            let time = -(ago as f64) / 256.0;
            nodes.iter().map(move |node| node.clone().with_time(time))
        });
        stored.chain(nodes.iter().cloned()).collect()
    }
}

fn min_period(attributes: &Attributes, defaults: Defaults) -> Duration {
    let seconds = attributes.min_period.unwrap_or(defaults.min_period);
    Duration::from_secs(seconds.into())
}

/// Whether a value that was `old` when the server was last told is to be reported, as far as the
/// value goes (LwM2M Core 1.1, section 5.1.2).
fn is_reported(old: &Value, new: &Value, attributes: &Attributes) -> bool {
    let (high, low, step) = (
        attributes.greater_than,
        attributes.less_than,
        attributes.step,
    );
    let is_valid = match (low, high) {
        (Some(low), Some(high)) => low < high && low + 2.0 * step.unwrap_or(0.0) < high,
        _ => true,
    };
    let has_condition = high.is_some() || low.is_some() || step.is_some();
    match (number(old), number(new)) {
        // Not a number is the same as itself here.
        (Some(old), Some(new)) if old.is_nan() || new.is_nan() => old.is_nan() != new.is_nan(),
        (Some(old), Some(new)) if is_valid && has_condition => {
            high.is_some_and(|high| (old > high) != (new > high))
                || low.is_some_and(|low| (old < low) != (new < low))
                || step.is_some_and(|step| old != new && (new - old).abs() >= step)
        }
        _ => old != new,
    }
}

fn number(value: &Value) -> Option<f64> {
    match *value {
        Value::Integer(number) | Value::Time(number) => Some(number as f64),
        Value::Unsigned(number) => Some(number as f64),
        Value::Float(number) => Some(number),
        _ => None,
    }
}
