//! What the server observes, and when it is notified (RFC 7641, and LwM2M Core 1.1, sections
//! 5.1.2 and 6.4).
//!
//! # Turns
//!
//! A *report* is what an observation held when the conditions for a notification were met. It is
//! sent, or, when the server is out of reach, stored to be sent later. Each observation has its
//! last report, which the conditions count from, and whether the server is known to have it. The
//! reports before that one which the server is not known to have are its history, with a limit.
//! So whatever becomes of the history, the last report and that it is owed are never lost.
//!
//! Two things make an observation want to send, each at its time:
//!
//! - A new report: a change once its `pmin` is over, or `pmax`. This can be stored instead.
//! - A repetition: the server is not known to have the last report, or the history. This only
//!   waits for its turn. To store it would change nothing.
//!
//! The server has a report when it has acknowledged the message and, if that is large, asked for its
//! last block. Until then the report stays.
//!
//! Few messages may be outstanding, so the observations take turns, and the one that was sent
//! least recently is first. Values are read when it is its turn. When an object says them later,
//! they are kept until the next turn if this one is over by then.

use alloc::{
    collections::{BTreeMap, VecDeque},
    vec::Vec,
};
use core::{cmp::Reverse, mem, time::Duration};

use lwm2m_core::{
    attributes::Attributes,
    blockwise::{Observer, Transfers},
    coap::{MessageType, Packet, ResponseType},
    data::{DataFormat, Node, Value},
    exchange::{SPACING, SendError},
    observe,
    path::Path,
    registration::ProtocolVersion,
};

use crate::{
    Event,
    access::Permitted,
    dispatch::{self, Asking, Dispatcher, Later, Place, Reading, Refusal, Scope, Then},
    later::TicketId,
    object::{Contents, Error, Objects},
};

/// How long after the last confirmation a notification has to be confirmable. At least one is to be
/// sent each 24 hours (RFC 7641, section 4.5). The hour before that is for its turn, for an object
/// that takes its time, and for the acknowledgement that this counts from.
const LONGEST_UNCONFIRMED: Duration = Duration::from_secs(23 * 60 * 60);

/// How long to leave an object alone that could not say what it holds.
const RETRY: Duration = Duration::from_secs(30);

/// How many times the server may leave the rest of a large notification, one after another. Then
/// it gets the newest values alone, and what was stored is dropped.
const MAX_UNFETCHED: u8 = 3;

/// How many message IDs an observation remembers, to know which one a reset is for.
const MAX_RECENT: usize = 8;

/// What a client allows.
#[derive(Clone, Copy)]
pub(crate) struct Limits {
    pub(crate) observations: usize,
    pub(crate) stored: usize,
    /// How many bytes the composite ones may take together: see [`Observation::size`].
    pub(crate) composite: usize,
    /// How often a notification is confirmable.
    pub(crate) confirm_every: Duration,
    /// How many notifications may be outstanding.
    pub(crate) outstanding: usize,
    /// After how long without an acknowledgement the server counts as out of reach.
    pub(crate) grace: Duration,
    /// How long to wait for the server to fetch a large notification, or for an object.
    pub(crate) patience: Duration,
    /// For how long after it was first sent a message may still arrive.
    pub(crate) lifetime: Duration,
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
    pub(crate) registered: bool,
    /// Whether an Update has to come before anything that is sent.
    pub(crate) is_away: bool,
    pub(crate) server: u16,
    pub(crate) dispatcher: &'a Dispatcher,
    pub(crate) transfers: &'a mut Transfers,
    #[cfg(feature = "access-control")]
    pub(crate) kept: &'a mut crate::access::Kept,
    pub(crate) next_ticket: &'a mut TicketId,
    pub(crate) objects: &'a mut dyn Objects,
    pub(crate) events: &'a mut VecDeque<Event>,
}

/// What the objects said later.
pub(crate) type Answers = BTreeMap<Place, Result<Contents, Error>>;

/// A look at the objects that waits for one of them.
struct Look {
    ticket: TicketId,
    place: Place,
    read: Answers,
    /// When the first of those came.
    read_at: Option<Duration>,
    expires: Duration,
}

/// What was reported, or would have been if the server could be reached.
struct Report {
    /// Counts those of an observation.
    number: u64,
    at: Duration,
    nodes: Vec<Node>,
    /// Whether it only says the one before again. The server has that, or it is in the history.
    repeats: bool,
}

/// The last message to the server that has values.
pub(crate) struct Sent {
    at: Duration,
    /// When its values were read, the first of them.
    read_at: Duration,
    /// The number of the last report in it.
    report: u64,
    /// Whether it has all that were owed before, too. The answer that starts an observation does
    /// not.
    has_history: bool,
    /// Its ID, until it is acknowledged if it is to be.
    id: Option<u16>,
    /// Whether there is no more of it to fetch, or it does not matter: one that is not confirmable
    /// may be lost as well.
    whole: bool,
    /// Whether to say so once the server has it.
    is_awaited: bool,
    /// Until when nothing more is sent, once it is acknowledged.
    until: Duration,
}

impl Sent {
    /// What was sent now, in the message with this ID, and whether that is confirmable. Without
    /// one it went in an acknowledgement. `large` is whether the server is to fetch the rest.
    pub(crate) fn new(
        at: Duration,
        read_at: Duration,
        message: Option<(u16, bool)>,
        large: bool,
    ) -> Self {
        let spaced = message.is_some_and(|(_, confirmable)| !confirmable);
        Self {
            at,
            read_at,
            report: 0,
            has_history: false,
            id: message.and_then(|(id, confirmable)| confirmable.then_some(id)),
            whole: !large || spaced,
            is_awaited: !spaced && (message.is_some() || large),
            until: at.saturating_add(if spaced { SPACING } else { Duration::ZERO }),
        }
    }
}

/// The server's side of an observation.
struct Link {
    observer: Observer,
    /// The IDs of the last messages.
    recent: VecDeque<u16>,
    sent: Sent,
    /// When the last message with its token was sent that was no acknowledgement, also for one that it
    /// took the place of.
    notified_at: Option<Duration>,
    /// When the server last confirmed a notification, or began to observe if it never has.
    confirmed_at: Duration,
    /// Whether one that is not confirmable was sent since then.
    is_lossy: bool,
    /// Whether the last notification may have been lost, and nothing would tell.
    unconfirmed: bool,
    /// How many large ones it did not fetch, since the last that it has.
    unfetched: u8,
    /// When it confirmed a notification last.
    heard_at: Option<Duration>,
    /// Whether it has repeated its request and may have no response to it, so that another
    /// notification is to be sent now.
    asked_again: bool,
}

/// A first notification that could not leave when the server asked for it.
#[derive(Clone, Copy)]
struct Owed {
    /// Since when the server waits, also when it has asked again since.
    since: Duration,
    /// Whether it is to be confirmable, as the request was.
    confirmable: bool,
    /// The number of the report with the values that were read for the request. The server is not told
    /// those, but the ones there are when the answer leaves.
    report: u64,
}

/// An entry in the list of observers, which goes by its token (RFC 7641, section 4.1), or what is left
/// of one, which goes by what it is of.
struct Observation {
    /// Tells it from the others here.
    number: u64,
    /// When the server was told its first values.
    since: Duration,
    scope: Scope,
    format: DataFormat,
    last: Report,
    /// Whether the server has the last report, as far as is known.
    known: bool,
    /// The answer to the request that began it, until there is one.
    owed: Option<Owed>,
    /// The reports before it that the server is not known to have, the oldest first.
    stored: VecDeque<Report>,
    /// `None` when the registration it was made on has ended. It is kept then for what it
    /// stores, until the server observes the same again.
    link: Option<Link>,
    /// Whether the server registered the client again since, and did not observe this.
    passed_over: bool,
    /// Whether it may have changed since the last look, and when that was.
    told: bool,
    looked_at: Duration,
    /// Whether an object could not say all of it at the last look. It is asked again in a while.
    lacks_some: bool,
    /// Nothing is done before this, such as after an object could not say what it holds.
    not_before: Duration,
    look: Option<Look>,
    /// What an object said later, when the turn to send it was over, and when that was read.
    fresh: Option<(Duration, Vec<Node>)>,
    /// What has changed so that it is to be reported as soon as its `pmin` allows.
    change: Option<Path>,
    periods: Periods,
}

/// The times that the attributes give an observation.
#[derive(Clone, Copy, Default)]
struct Periods {
    /// The `pmin` of the change that is to be reported.
    min: Duration,
    /// The least `pmin` of all that is observed.
    least_min: Duration,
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
        let mut least_min = None;
        let own = nodes.is_empty().then_some(path);
        let counts_same = dispatcher.version() == ProtocolVersion::V1_0;
        for path in own.into_iter().chain(nodes.iter().map(|node| node.path)) {
            let attributes = dispatcher.applying(&path);
            let max = attributes.max_period.or(defaults.max_period);
            // One that is 0 is ignored, and so is one that is not greater than `pmin` (LwM2M Core 1.1,
            // table 5.1.2.-2). In LwM2M 1.0 one that is the same counts (LwM2M 1.0.2, table 4).
            let max = max.filter(|max| *max > 0).map(seconds);
            let min = min_period(&attributes, defaults);
            let max = max.filter(|max| *max > min || counts_same && *max == min);
            least_min = least(least_min, Some(min));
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
        periods.least_min = least_min.unwrap_or_default();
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
    /// The [`Observation::number`] of the next.
    next: u64,
    list: Vec<Observation>,
    over: Over,
    /// When it was last seen to what is due.
    clock: Duration,
    /// When the last message of any of them left, also of one that is over.
    sent_at: Option<Duration>,
    /// Whether something waits for an Update, as the device was away.
    needs_update: bool,
}

/// What is left of the observations that are over.
#[derive(Default)]
struct Over {
    /// The messages still to be acknowledged, by ID, and when they were sent. They take up turns
    /// until then.
    adrift: Vec<(u16, Duration)>,
    /// The token of each, and [`Link::notified_at`], for as long as that message may still arrive. No
    /// more than there may be observations.
    notified: VecDeque<(Vec<u8>, Duration)>,
    /// The last messages of those that ended since [`Observations::stop`].
    ended: Vec<u16>,
    /// The earliest [`Link::confirmed_at`] of them. A new observation goes on from it, as a request
    /// confirms nothing (RFC 7641, sections 4.5 and 7), until the server confirms a notification of
    /// one that did.
    confirmed_at: Option<Duration>,
    /// Whether one that is not confirmable was sent since then.
    is_lossy: bool,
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
            next: 0,
            list: Vec::new(),
            over: Over::default(),
            clock: Duration::ZERO,
            sent_at: None,
            needs_update: false,
        }
    }

    /// Whether to send an Update now, as the device was away and has something for the server.
    pub(crate) fn take_needs_update(&mut self) -> bool {
        mem::take(&mut self.needs_update)
    }

    /// Whether the server is still to get a first answer.
    pub(crate) fn owes(&self) -> bool {
        self.list.iter().any(|it| it.owed.is_some())
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.list.is_empty()
    }

    /// When the last message of any of them was sent, whatever is owed now: a server that asks again
    /// and again would have the turn of others each time otherwise.
    pub(crate) fn notified_at(&self) -> Option<Duration> {
        self.sent_at
    }

    /// Whether an object is still to say what it holds, or the server is still to get a first answer.
    pub(crate) fn is_busy(&self) -> bool {
        let is_busy = |it: &Observation| it.look.is_some() || it.owed.is_some();
        self.list.iter().any(is_busy)
    }

    /// Notes that what is at this path, above it or below it may have changed.
    pub(crate) fn changed(&mut self, path: Path) {
        for observation in &mut self.list {
            observation.told |= observation.scope.touches(&path);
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
                // What was held back may be to be reported now.
                observation.told = true;
            }
        }
    }

    /// Makes the answer to a request to observe the first notification, if there is room for one
    /// more. Otherwise the answer is that to a Read (RFC 7641, section 4.1). Returns whether there
    /// is, and the event of the observation that had the token and is over.
    pub(crate) fn accept(
        &mut self,
        observer: &Observer,
        reading: &Reading,
        dispatcher: &Dispatcher,
        response: &mut Packet,
    ) -> (bool, Option<Event>) {
        // The server has one for each token (RFC 7641, section 4.1).
        let with_token = |link: &Link| link.observer.token() == observer.token();
        let mut ended = None;
        let mut before = None;
        let left = &mut self.over;
        self.list.retain_mut(|other| {
            if !other.link.as_ref().is_some_and(with_token) {
                return true;
            }
            other.unlink(left);
            if other.is_of(reading) {
                // What it stores is for the one in its place.
                before = Some(other.number);
                return true;
            }
            ended = Some(other.scope.ended());
            false
        });
        let own = size_of_values(&reading.scope, &reading.values.nodes);
        // Those that the server observes stay, and nothing makes room for one that does not fit
        // beside them.
        let stay = self.list.iter();
        let stay = stay.filter(|other| other.link.is_some());
        let size = (stay.clone()).fold(own, |size, other| size.saturating_add(other.last_size()));
        let can_fit =
            stay.count() < self.limits.observations && (own == 0 || size <= self.limits.composite);
        loop {
            let others = self.list.iter().filter(|other| !other.is_left_of(reading));
            let is_full = others.clone().count() >= self.limits.observations;
            // Without what they store, which makes room.
            let size = others.fold(own, |size, other| size.saturating_add(other.last_size()));
            if !is_full && (own == 0 || size <= self.limits.composite) {
                break;
            }
            let unused = |other: &Observation| {
                let helps = is_full || other.scope.is_composite();
                helps && other.link.is_none() && !other.is_left_of(reading)
            };
            if can_fit && let Some(unused) = self.list.iter().position(unused) {
                self.list.remove(unused);
                continue;
            }
            // The server takes the one before for over, if there was one.
            let is_before = |other: &Observation| Some(other.number) == before;
            if let Some(same) = self.list.iter().position(is_before) {
                ended = Some(self.list.remove(same).scope.ended());
            }
            return (false, ended);
        }
        let (path, nodes) = (reading.scope.base(), &reading.values.nodes);
        let periods = Periods::of(path, nodes, dispatcher, self.defaults);
        self.mark(response, periods.max);
        (true, ended)
    }

    /// Adds the observation whose answer was [`accept`](Self::accept)ed and cannot be sent yet. It is made
    /// as a notification is, when it can.
    pub(crate) fn add_owed(
        &mut self,
        observer: Observer,
        reading: Reading,
        confirmable: bool,
        told: bool,
        now: Duration,
        dispatcher: &Dispatcher,
    ) {
        let before = self.list.iter().find(|other| other.is_left_of(&reading));
        let before = before.and_then(|before| before.owed);
        let since = before.map_or(now, |before| before.since);
        self.insert(
            observer,
            reading,
            None,
            Sent::new(now, now, None, false),
            told,
            dispatcher,
        );
        if let Some(observation) = self.list.last_mut()
            && let Some(link) = &mut observation.link
        {
            observation.owed = Some(Owed {
                since,
                confirmable,
                report: observation.last.number,
            });
            observation.known = false;
            link.sent.at = since;
        }
    }

    /// Adds the observation whose answer was [`accept`](Self::accept)ed and sent, with this ID if that
    /// was a message of its own. `told` is whether the values may have changed since they were read.
    pub(crate) fn add(
        &mut self,
        observer: Observer,
        reading: Reading,
        id: Option<u16>,
        sent: Sent,
        told: bool,
        dispatcher: &Dispatcher,
    ) {
        self.sent_at = Some(sent.at);
        self.insert(observer, reading, id, sent, told, dispatcher);
    }

    fn insert(
        &mut self,
        observer: Observer,
        reading: Reading,
        id: Option<u16>,
        sent: Sent,
        told: bool,
        dispatcher: &Dispatcher,
    ) {
        let now = sent.at;
        let before = self
            .list
            .iter()
            .position(|other| other.is_left_of(&reading));
        let before = before.map(|before| self.list.remove(before));
        let number = before.as_ref().map_or(0, |before| before.last.number + 1);
        // The server may have taken a notification from before for the answer to its request, and then
        // does not ask again when it misses this one.
        let lifetime = self.limits.lifetime;
        let over = &mut self.over.notified;
        over.retain(|(_, at)| now < at.saturating_add(lifetime));
        let of_token = over.iter().filter(|(token, _)| token == observer.token());
        let notified_at = of_token.map(|(_, at)| *at).max();
        over.retain(|(token, _)| token != observer.token());
        while over.len() > self.limits.observations {
            over.pop_front();
        }
        let may_cross = notified_at.is_some();
        let unconfirmed = match id {
            Some(_) => sent.id.is_none(),
            None => may_cross,
        };
        let link = Link {
            observer,
            recent: id.into_iter().collect(),
            sent: Sent {
                report: number,
                ..sent
            },
            confirmed_at: self.over.confirmed_at.unwrap_or(now),
            is_lossy: self.over.is_lossy || id.is_some() && sent.id.is_none(),
            notified_at: id.map(|_| now).or(notified_at),
            unconfirmed,
            unfetched: 0,
            heard_at: None,
            asked_again: false,
        };
        self.next += 1;
        let mut observation = Observation {
            number: self.next,
            since: now,
            scope: reading.scope,
            format: reading.format,
            last: Report {
                number,
                at: now,
                nodes: reading.values.nodes,
                repeats: false,
            },
            known: link.sent.id.is_none() && link.sent.whole,
            owed: None,
            stored: VecDeque::new(),
            link: Some(link),
            passed_over: false,
            told,
            looked_at: now,
            lacks_some: reading.values.lacks_some,
            not_before: Duration::ZERO,
            look: None,
            fresh: None,
            change: None,
            periods: Periods::default(),
        };
        observation.take_periods(dispatcher, self.defaults);
        self.list.push(observation);
        self.make_room();

        let Some(before) = before else {
            return;
        };
        let index = self.list.len() - 1;
        let is_owed = before.is_only_owed();
        let last = (!before.known && !before.last.repeats && !is_owed).then_some(before.last);
        for report in before.stored.into_iter().chain(last) {
            self.store(index, report, dispatcher);
        }
        if let Some(observation) = self.list.get_mut(index)
            && !observation.stored.is_empty()
            && let Some(link) = &mut observation.link
        {
            // What is stored does not follow the answer at once (RFC 7641, section 4.5.1). Leshan
            // would take it for the answer.
            link.sent.until = now.saturating_add(SPACING);
        }
    }

    /// Ends the observation made with this token, if there is one. Returns the event of that.
    pub(crate) fn cancel(&mut self, token: &[u8]) -> Option<Event> {
        self.remove(|link| link.observer.token() == token)
    }

    /// Notes that a message was given this ID. IDs come round (RFC 7252, section 4.4), and a reset
    /// is for the last message that had it, not for an old notification.
    pub(crate) fn id_used(&mut self, id: u16) {
        for link in self.list.iter_mut().filter_map(|o| o.link.as_mut()) {
            link.recent.retain(|recent| *recent != id);
        }
    }

    /// The server rejected a message. Returns the event of the observation that it ends (RFC 7641,
    /// section 4.5).
    pub(crate) fn rejected(&mut self, id: u16) -> Option<Event> {
        let ended = self.remove(|link| link.recent.contains(&id));
        // It is not on its way any more. One that was sent after it still is.
        self.settled(id);
        ended
    }

    fn remove(&mut self, wanted: impl Fn(&Link) -> bool) -> Option<Event> {
        let wanted = |observation: &Observation| observation.link.as_ref().is_some_and(&wanted);
        let index = self.list.iter().position(wanted)?;
        let mut observation = self.list.remove(index);
        observation.unlink(&mut self.over);
        Some(observation.scope.ended())
    }

    /// The server acknowledged a message. Returns whether it is one of an observation.
    pub(crate) fn acknowledged(
        &mut self,
        id: u16,
        now: Duration,
        events: &mut VecDeque<Event>,
    ) -> bool {
        let Some(observation) = self.list.iter_mut().find(|o| o.waits_for(id)) else {
            return false;
        };
        if let Some(link) = &mut observation.link {
            link.sent.id = None;
            // This one has gone on from there. Another says nothing of those that are over.
            if self.over.confirmed_at == Some(link.confirmed_at) {
                self.over.confirmed_at = None;
                self.over.is_lossy = false;
            }
            link.confirmed_at = now;
            link.is_lossy = false;
            link.heard_at = Some(now);
            if !link.sent.whole && link.unfetched >= MAX_UNFETCHED {
                // These are the newest values alone, and it has left as many before. It is not
                // sent them again and again.
                observation.known |= observation.last.number <= link.sent.report;
            }
        }
        observation.arrived(events);
        true
    }

    /// Takes that the client has dropped the rest of what this observer was to fetch. That it does
    /// not is no fault of the server then.
    #[cfg(feature = "access-control")]
    pub(crate) fn dropped(&mut self, observer: &Observer) {
        let links = self.list.iter_mut().filter_map(|it| it.link.as_mut());
        for link in links.filter(|link| link.observer.is_same(observer)) {
            link.unfetched = link.unfetched.saturating_sub(1);
        }
    }

    /// The server asked for the last block of what was sent with this token.
    pub(crate) fn fetched(&mut self, token: &[u8], events: &mut VecDeque<Event>) {
        for observation in &mut self.list {
            if let Some(link) = &mut observation.link
                && link.observer.token() == token
            {
                link.sent.whole = true;
                observation.arrived(events);
            }
        }
    }

    /// Takes that a message was never acknowledged. Returns whether that is one of an observation,
    /// which it ends, and the server does not know.
    pub(crate) fn timed_out(&mut self, id: u16) -> bool {
        let observation = self.list.iter_mut().find(|o| o.waits_for(id));
        let link = observation.and_then(|observation| observation.link.as_mut());
        link.map(|link| link.sent.id = None).is_some()
    }

    /// Takes that a message never left, and nothing more comes of it.
    pub(crate) fn dropped_before_sent(&mut self, id: u16) {
        if !self.settled(id) {
            self.timed_out(id);
        }
    }

    /// Takes that a message is not on its way any more. Returns whether it was one of an
    /// observation that is over.
    pub(crate) fn settled(&mut self, id: u16) -> bool {
        let index = self
            .over
            .adrift
            .iter()
            .position(|(adrift, _)| *adrift == id);
        index.map(|index| self.over.adrift.remove(index)).is_some()
    }

    /// Has no message of the observations that are over sent again, or for the first time, as what
    /// comes next with their tokens is newer (RFC 7641, sections 4.4 and 4.5.2). One that was sent
    /// takes up its turn until it is acknowledged, or the time for that is over.
    pub(crate) fn stop(&mut self, transfers: &mut Transfers) {
        for id in mem::take(&mut self.over.ended) {
            if !transfers.supersede(id) {
                self.settled(id);
            }
        }
    }

    /// The server has repeated the request that began the observation with this token, and got only an
    /// acknowledgement. When it has not confirmed any notification, and none is on its way that it has
    /// to, it may wait for its response still, so it is sent one more, once `pmin` is over.
    pub(crate) fn asked_again(&mut self, token: &[u8]) {
        let mut links = self.list.iter_mut().filter_map(|it| it.link.as_mut());
        if let Some(link) = links.find(|link| link.observer.token() == token) {
            link.asked_again = link.heard_at.is_none() && link.sent.id.is_none();
        }
    }

    /// Notes that the messages before are of a connection that is no more.
    pub(crate) fn disconnected(&mut self) {
        for observation in &mut self.list {
            observation.unlink(&mut self.over);
        }
        self.over.adrift.clear();
        self.over.notified.clear();
        self.over.ended.clear();
    }

    /// Notes that the registration is over, and with it what the server observes. If it is to be
    /// told later, the observations go on without it.
    pub(crate) fn suspend(&mut self) {
        let store = self.defaults.store && self.limits.stored > 0;
        // The one that the server has confirmed last is first of those of the same, and then the
        // newest: it is not one of a late request.
        let heard_at = |it: &Observation| it.link.as_ref().and_then(|link| link.heard_at);
        (self.list).sort_by_key(|it| Reverse((heard_at(it), it.number)));
        let left = &mut self.over;
        self.list.retain_mut(|observation| {
            observation.unlink(left);
            observation.owed = None;
            store && observation.has_times() && !observation.passed_over
        });
        let mut kept: Vec<Observation> = Vec::with_capacity(self.list.len());
        for observation in mem::take(&mut self.list) {
            let same = |other: &&mut Observation| {
                (&other.scope, other.format) == (&observation.scope, observation.format)
            };
            match kept.iter_mut().find(same) {
                Some(other) => other.take_older(observation),
                None => kept.push(observation),
            }
        }
        self.list = kept;
        self.make_room();
    }

    /// Notes that there is a new registration.
    pub(crate) fn registered(&mut self) {
        for observation in &mut self.list {
            observation.passed_over = observation.link.is_none();
        }
    }

    /// Drops all observations, and what they store.
    pub(crate) fn clear(&mut self) {
        self.suspend();
        self.list.clear();
    }

    /// When to call [`report`](Self::report), if nothing happens before.
    pub(crate) fn poll_timeout(&self, registered: bool, transfers: &Transfers) -> Option<Duration> {
        let list = self.list.iter();
        list.filter_map(|observation| self.due(observation, registered, transfers))
            .min()
    }

    /// Looks at what is due, and notifies the server if it is to know.
    pub(crate) fn report(&mut self, context: &mut Context<'_>) {
        self.clock = context.now;
        // Each once: whatever is due again at once is so at the next call.
        let mut due: Vec<_> = (self.list.iter())
            .filter(|o| self.is_due(o, context))
            .map(|o| {
                let sent_at = o.link.as_ref().map(|link| link.sent.at);
                (sent_at, o.number)
            })
            .collect();
        // Who was sent least recently is first, so that each has a turn.
        due.sort_unstable();
        for (_, number) in due {
            let found = self.list.iter().position(|o| o.number == number);
            // One before it may have taken the turn of this one.
            if let Some(index) = found
                && let Some(observation) = self.list.get(index)
                && self.is_due(observation, context)
            {
                self.take_turn(index, context);
            }
        }
    }

    fn is_due(&self, observation: &Observation, context: &Context<'_>) -> bool {
        let due = self.due(observation, context.registered, context.transfers);
        due.is_some_and(|at| at <= context.now)
    }

    fn take_turn(&mut self, index: usize, context: &mut Context<'_>) {
        let Some(observation) = self.list.get(index) else {
            return;
        };
        let can_act = observation.not_before <= context.now;
        let can_act = can_act && self.way(observation, context).is_some();
        let fresh = self.list.get_mut(index).map(|o| &mut o.fresh);
        match fresh.filter(|_| can_act).and_then(Option::take) {
            Some((read_at, nodes)) => self.act(index, nodes, read_at, context),
            None => self.look(index, context),
        }
    }

    /// Takes a later answer of an object, if it is to a look at what is observed.
    pub(crate) fn answer(
        &mut self,
        ticket: TicketId,
        result: Result<Contents, Error>,
        context: &mut Context<'_>,
    ) {
        for index in 0..self.list.len() {
            if let Some(observation) = self.list.get_mut(index)
                && let Some(look) = &mut observation.look
                && look.ticket == ticket
            {
                look.read.insert(look.place, result);
                look.read_at.get_or_insert(context.now);
                return self.look(index, context);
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
        let act = self.act_at(observation, registered, transfers);
        if let Some(look) = &observation.look {
            // What an earlier look has found does not wait for this one.
            let act = act.filter(|_| observation.fresh.is_some());
            let act = act.map(|at| at.max(observation.not_before));
            return earliest([Some(look.expires), act]);
        }
        let due = earliest([act, observation.look_at()])?;
        Some(due.max(observation.not_before))
    }

    /// When to send or store what is observed.
    fn act_at(
        &self,
        observation: &Observation,
        registered: bool,
        transfers: &Transfers,
    ) -> Option<Duration> {
        let out_of_reach = self.out_of_reach(observation, registered, transfers);
        let report = observation.report_at().and_then(|due| {
            let ready = self.ready(observation, transfers, due);
            earliest([ready, out_of_reach]).map(|possible| due.max(possible))
        });
        let repeat = observation.repeat_at(&self.limits);
        let repeat = repeat.and_then(|due| self.ready(observation, transfers, due));
        earliest([report, repeat])
    }

    /// When a notification that is due at `due` can be sent (RFC 7641, section 4.5.1). `None` when that
    /// is for the server to say.
    fn ready(
        &self,
        observation: &Observation,
        transfers: &Transfers,
        due: Duration,
    ) -> Option<Duration> {
        let own = observation.link.as_ref()?;
        let release = |link: &Link, is_owed: bool| match &link.sent {
            _ if is_owed => Some(Duration::ZERO),
            sent if sent.id.is_some() => None,
            // A large one is on its way until the server has fetched it.
            sent if transfers.is_kept(&link.observer) => {
                let active_at = transfers.fetched_at(&link.observer).unwrap_or(sent.at);
                Some(active_at.max(sent.at).saturating_add(self.limits.patience))
            }
            sent => Some(sent.until),
        };
        let links = self.list.iter();
        let links = links.filter_map(|other| Some((other.link.as_ref()?, other.owed.is_some())));
        let mut releases: Vec<_> = links
            .map(|(link, is_owed)| release(link, is_owed).unwrap_or(Duration::MAX))
            .chain(self.over.adrift.iter().map(|_| Duration::MAX))
            .collect();
        releases.sort_unstable();
        // Once this one is over, few enough are left.
        let last = releases.len().checked_sub(self.limits.outstanding);
        let room = last.and_then(|last| releases.get(last)).copied();
        let ready = release(own, observation.owed.is_some())?.max(room.unwrap_or_default());
        let ready = ready.max(due).max(self.clock);
        // There are other messages than those of the observations there are.
        let ready = ready.max(transfers.notify_at(false, due)?);
        let ready = match observation.has_to_confirm(own, &self.limits, ready) {
            true => ready.max(transfers.notify_at(true, due)?),
            false => ready,
        };
        (ready < Duration::MAX).then_some(ready)
    }

    /// From when on to store, as the server does not acknowledge what it is sent, or has not fetched
    /// it yet. `None` when it has, or nothing is to be stored.
    fn out_of_reach(
        &self,
        observation: &Observation,
        registered: bool,
        transfers: &Transfers,
    ) -> Option<Duration> {
        if !self.stores(observation) {
            return None;
        }
        if observation.link.is_none() {
            return (!registered).then_some(Duration::ZERO);
        }
        let sent = self.list.iter().filter_map(|other| {
            let link = other.link.as_ref()?;
            let fetching = !link.sent.whole && transfers.is_kept(&link.observer);
            (link.sent.id.is_some() || fetching).then_some(link.sent.at)
        });
        let sent = sent
            .chain(self.over.adrift.iter().map(|(_, at)| *at))
            .chain(transfers.unacknowledged_since());
        Some(sent.min()?.saturating_add(self.limits.grace))
    }

    /// Whether what this one reports is stored when the server is out of reach.
    fn stores(&self, observation: &Observation) -> bool {
        self.defaults.store && self.limits.stored > 0 && observation.has_times()
    }

    fn way(&self, observation: &Observation, context: &Context<'_>) -> Option<Way> {
        let reached = |at: Option<Duration>| at.is_some_and(|at| at <= context.now);
        let ready = |due| self.ready(observation, context.transfers, due);
        let report_at = observation.report_at();
        let repeat_at = observation.repeat_at(&self.limits);
        let report = reached(report_at);
        if reached(report_at.and_then(ready)) || reached(repeat_at.and_then(ready)) {
            Some(Way::Send)
        } else {
            let out_of_reach =
                self.out_of_reach(observation, context.registered, context.transfers);
            (report && reached(out_of_reach)).then_some(Way::Store)
        }
    }

    /// Reads what is observed, or goes on with that, and reports it if it is time.
    fn look(&mut self, index: usize, context: &mut Context<'_>) {
        let now = context.now;
        let Some(observation) = self.list.get_mut(index) else {
            return;
        };
        let is_composite = observation.scope.is_composite();
        let can_lack_some = observation.scope.can_lack_some();
        let (read, read_at, expires) = match observation.look.take() {
            Some(mut look) if look.expires <= now && can_lack_some => {
                // One that says nothing does not keep the others from the server.
                look.read.insert(look.place, Err(Error::Unavailable));
                (
                    look.read,
                    look.read_at,
                    now.saturating_add(self.limits.patience),
                )
            }
            Some(look) if look.expires <= now => return self.put_off(index, context),
            Some(look) => (look.read, look.read_at, look.expires),
            None => {
                observation.told = false;
                let expires = now.saturating_add(self.limits.patience);
                (Answers::new(), None, expires)
            }
        };
        let waited = !read.is_empty();
        let mut asking = Asking {
            server: context.server,
            next: Some(context.next_ticket),
            read: &read,
            reserved: &|_| false,
            held: None,
            touched: Vec::new(),
        };
        let (scope, format) = (&observation.scope, observation.format);
        let found = (context.dispatcher).read_again(scope, format, &mut asking, context.objects);
        let nodes = match found {
            Ok(found) => {
                observation.lacks_some = found.lacks_some;
                found.nodes
            }
            Err(Refusal::Later(Later {
                id: ticket,
                then: Then::Read(place),
            })) => {
                observation.look = Some(Look {
                    ticket,
                    place,
                    read,
                    read_at,
                    expires,
                });
                return;
            }
            // It is gone, or cannot be read any more.
            Err(Refusal::Code(code) | Refusal::Because(code, _)) if !dispatch::is_for_now(code) => {
                if context.is_away {
                    // It looks again after the Update.
                    observation.told = true;
                    self.needs_update = true;
                    return;
                }
                return self.end(index, code, context);
            }
            // The object does not know now, and may later.
            Err(_) => return self.put_off(index, context),
        };
        let read_at = read_at.unwrap_or(now);
        observation.looked_at = now;
        if is_composite && !self.fits(index, &nodes) {
            // It has grown. The server is told that it gets no more.
            return self.end(index, ResponseType::InternalServerError, context);
        }
        let Some(observation) = self.list.get_mut(index) else {
            return;
        };
        observation.compare(&nodes, context.dispatcher, self.defaults);
        observation.fresh = None;

        let Some(observation) = self.list.get(index) else {
            return;
        };
        if self.way(observation, context).is_some() {
            return self.act(index, nodes, read_at, context);
        }
        // Others had the turn while an object took its time. It would take it again at the next.
        let wanted = [observation.report_at(), observation.repeat_at(&self.limits)];
        if waited
            && earliest(wanted).is_some_and(|at| at <= now)
            && let Some(observation) = self.list.get_mut(index)
        {
            observation.fresh = Some((read_at, nodes));
        }
    }

    /// Looks again in a while, as an object cannot say now what it holds. The answer to a request does
    /// not wait for longer than that to a Read does: then it is a 5.03, and there is no observation.
    fn put_off(&mut self, index: usize, context: &mut Context<'_>) {
        let Some(observation) = self.list.get_mut(index) else {
            return;
        };
        let mut again = context.now.saturating_add(RETRY);
        if let Some(owed) = observation.owed {
            let last = owed.since.saturating_add(self.limits.patience);
            if last <= context.now {
                return self.end(index, ResponseType::ServiceUnavailable, context);
            }
            again = again.min(last);
        }
        observation.told = true;
        observation.not_before = again;
    }

    /// Sends or stores these values, as it is time.
    fn act(
        &mut self,
        index: usize,
        mut nodes: Vec<Node>,
        read_at: Duration,
        context: &mut Context<'_>,
    ) {
        // They may have been read before the server lost the right to (LwM2M Core 1.1, section
        // 8.2.4).
        match self.list.get(index).map(|observation| &observation.scope) {
            Some(Scope::One(Path::Object(_)) | Scope::Composite(_)) => {
                keep_readable(&mut nodes, context);
            }
            Some(Scope::One(path)) if !is_readable(*path, context) => {
                return self.end(index, ResponseType::Unauthorized, context);
            }
            _ => {}
        }
        let way = self.list.get(index).and_then(|o| self.way(o, context));
        match way {
            // It stays due, and has the values of when it is sent.
            Some(Way::Send) if context.is_away => self.needs_update = true,
            Some(Way::Send) => self.send(index, nodes, read_at, context),
            Some(Way::Store) => drop(self.note(index, nodes, false, context)),
            None => {}
        }
    }

    /// Takes these values for the last report, and stores the one before if the server is not
    /// known to have it. Returns the number of the new one.
    fn note(
        &mut self,
        index: usize,
        nodes: Vec<Node>,
        known: bool,
        context: &Context<'_>,
    ) -> Option<u64> {
        let observation = self.list.get_mut(index)?;
        let number = observation.last.number + 1;
        let is_due = observation.report_at().is_some_and(|at| at <= context.now);
        // One that was not confirmable may be lost, and is not in the history.
        let link = observation.link.as_ref();
        let may_be_lost = observation.known && link.is_some_and(|link| link.unconfirmed);
        let report = Report {
            number,
            at: context.now,
            repeats: !is_due && !may_be_lost && observation.last.nodes == nodes,
            nodes,
        };
        let before = mem::replace(&mut observation.last, report);
        let was_known = mem::replace(&mut observation.known, known);
        observation.change = None;
        observation.take_periods(context.dispatcher, self.defaults);
        if !was_known && !before.repeats {
            self.store(index, before, context.dispatcher);
        }
        // The new values may be larger than those before.
        self.make_room();
        Some(number)
    }

    /// Keeps a report until the server is known to have it, if it is to be kept. The oldest make
    /// room for it.
    fn store(&mut self, index: usize, report: Report, dispatcher: &Dispatcher) {
        let kept = self.list.get(index).is_some_and(|observation| {
            self.stores(observation) && observation.can_hold(&report.nodes, dispatcher)
        });
        if !kept {
            return;
        }
        self.keep_newest(self.limits.stored.saturating_sub(1));
        if let Some(observation) = self.list.get_mut(index) {
            observation.stored.push_back(report);
        }
        self.make_room();
    }

    /// Whether a composite observation may hold these values, beside the last of the others.
    fn fits(&self, index: usize, nodes: &[Node]) -> bool {
        let sizes = self.list.iter().enumerate().map(|(at, other)| match at {
            at if at == index => size_of_values(&other.scope, nodes),
            _ => other.last_size(),
        });
        sizes.fold(0, usize::saturating_add) <= self.limits.composite
    }

    /// Drops the oldest of what is stored until there are no more than this.
    fn keep_newest(&mut self, most: usize) {
        while self.list.iter().map(|o| o.stored.len()).sum::<usize>() > most {
            let with = self.list.iter_mut().filter(|o| !o.stored.is_empty());
            let oldest = with.min_by_key(|o| o.stored.front().map(|report| report.at));
            oldest.and_then(|observation| observation.stored.pop_front());
        }
    }

    /// Drops the oldest of what is stored, until all have no more than they may, and the composite
    /// observations take no more than they may.
    fn make_room(&mut self) {
        self.keep_newest(self.limits.stored);
        while (self.list.iter().map(Observation::size)).fold(0, usize::saturating_add)
            > self.limits.composite
        {
            let list = self.list.iter_mut();
            let with = list.filter(|o| o.scope.is_composite() && !o.stored.is_empty());
            let oldest = with.min_by_key(|o| o.stored.front().map(|report| report.at));
            if oldest.and_then(|o| o.stored.pop_front()).is_none() {
                return;
            }
        }
    }

    /// Notifies the server of these values, and of the reports that it is not known to have.
    fn send(
        &mut self,
        index: usize,
        nodes: Vec<Node>,
        read_at: Duration,
        context: &mut Context<'_>,
    ) {
        let now = context.now;
        let dispatcher = context.dispatcher;
        let Some(observation) = self.list.get(index) else {
            return;
        };
        let Some(link) = &observation.link else {
            return;
        };
        let left = link.sent.id.is_none() && !link.sent.whole;
        let unfetched = link.unfetched.saturating_add(left.into());
        let alone = unfetched >= MAX_UNFETCHED;
        let base = observation.scope.base();
        let content = |nodes: &[Node]| dispatcher.content(base, observation.format, nodes);
        let mut message = None;
        #[cfg(feature = "access-control")]
        let mut origins = crate::access::Origins::of(&nodes);
        // What is stored follows the first one. Leshan would take it for the answer.
        let is_first = observation.owed.is_some();
        if self.stores(observation) && !alone && !is_first {
            let mut history = observation.history(&nodes, dispatcher, now);
            if let Some(history) = &mut history {
                keep_readable(history, context);
            }
            message = history.and_then(|history| {
                let message = content(&history).ok()?;
                #[cfg(feature = "access-control")]
                {
                    origins = crate::access::Origins::of(&history);
                }
                Some(message)
            });
        }
        let Some(mut message) = message.or_else(|| content(&nodes).ok()) else {
            // RFC 7641, section 4.2.
            return self.end(index, ResponseType::NotAcceptable, context);
        };
        let confirm = observation.has_to_confirm(link, &self.limits, now);
        let observer = link.observer.clone();
        let max_period = observation.periods.max;
        message.header.set_type(if confirm {
            MessageType::Confirmable
        } else {
            MessageType::NonConfirmable
        });
        self.mark(&mut message, max_period);
        context.transfers.note_time(now);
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
        if alone && let Some(observation) = self.list.get_mut(index) {
            observation.stored.clear();
            observation.known = true;
        }
        if let Some(observation) = self.list.get_mut(index) {
            observation.known |= observation.is_only_owed();
            observation.owed = None;
        }
        self.id_used(id);
        self.sent_at = Some(now);
        let large = context.transfers.is_kept(&observer);
        #[cfg(feature = "access-control")]
        (context.kept).note(observer, origins, context.transfers);
        let number = self.note(index, nodes, !confirm, context);
        if let Some(observation) = self.list.get_mut(index)
            && let Some((link, number)) = observation.link.as_mut().zip(number)
        {
            observation.last.repeats &= !is_first;
            if link.recent.len() >= MAX_RECENT {
                link.recent.pop_front();
            }
            link.recent.push_back(id);
            link.unconfirmed = !confirm;
            link.is_lossy |= !confirm;
            link.notified_at = Some(now);
            link.asked_again = false;
            link.unfetched = unfetched;
            link.sent = Sent {
                report: number,
                has_history: !is_first,
                ..Sent::new(now, read_at, Some((id, confirm)), large)
            };
            if is_first && !observation.stored.is_empty() {
                link.sent.until = now.saturating_add(SPACING);
            }
        }
    }

    /// Makes a response a notification.
    fn mark(&mut self, response: &mut Packet, max_period: Option<Duration>) {
        self.sequence = self.sequence.wrapping_add(1);
        observe::set_sequence(response, self.sequence);
        // It is good until the next, which without a `pmax` is when it changes (RFC 7641, section
        // 4.3.1).
        let max_age = max_period.and_then(|period| u32::try_from(period.as_secs()).ok());
        dispatch::set_max_age(response, max_age.unwrap_or(u32::MAX));
    }

    /// Ends an observation, and tells the server why (RFC 7641, section 4.2).
    fn end(&mut self, index: usize, code: ResponseType, context: &mut Context<'_>) {
        let mut observation = self.list.remove(index);
        let observer = observation.link.as_ref().map(|link| link.observer.clone());
        observation.unlink(&mut self.over);
        self.stop(context.transfers);
        if let Some(observer) = observer {
            // If it cannot be sent, the server gets no more notifications and that is all.
            let mut last = dispatch::response(code);
            last.header.set_type(MessageType::Confirmable);
            if let Ok(id) = context.transfers.notify(&observer, last) {
                self.id_used(id);
                self.sent_at = Some(context.now);
                self.over.adrift.push((id, context.now));
            }
            context.events.push_back(observation.scope.ended());
        }
    }
}

/// Whether what is at this path is of an instance that is permitted.
fn is_permitted(path: &Path, permitted: &Permitted) -> bool {
    permitted.is_all()
        || match *path {
            Path::Root | Path::Object(_) => false,
            Path::Instance(_, instance)
            | Path::Resource(_, instance, _)
            | Path::ResourceInstance(_, instance, ..) => permitted.has(instance),
        }
}

/// Whether the server may read what is at this path now.
fn is_readable(path: Path, context: &mut Context<'_>) -> bool {
    dispatch::object_id(&path).is_none_or(|object| {
        let (server, objects) = (context.server, &mut *context.objects);
        let permitted = (context.dispatcher).readable_instances(object, server, objects);
        is_permitted(&path, &permitted)
    })
}

/// Leaves out the values of instances that the server may not read now.
fn keep_readable(nodes: &mut Vec<Node>, context: &mut Context<'_>) {
    // Those of one object follow each other.
    let mut last: Option<(u16, Permitted)> = None;
    nodes.retain(|node| {
        let Some(object) = dispatch::object_id(&node.path) else {
            return true;
        };
        let (_, permitted) = match last.take().filter(|(of, _)| *of == object) {
            Some(same) => last.insert(same),
            None => {
                let (server, objects) = (context.server, &mut *context.objects);
                let permitted = (context.dispatcher).readable_instances(object, server, objects);
                last.insert((object, permitted))
            }
        };
        is_permitted(&node.path, permitted)
    });
}

/// How many bytes a composite observation takes for its paths and these values. It is 0 for one of a
/// single path, which has no such limit.
fn size_of_values(scope: &Scope, nodes: &[Node]) -> usize {
    let Scope::Composite(paths) = scope else {
        return 0;
    };
    // A set has some room to spare.
    let paths = paths.len().saturating_mul(2 * size_of::<Path>());
    nodes.iter().fold(paths, |size, node| {
        let own = match &node.value {
            Value::String(text) | Value::CoreLink(text) => text.len(),
            Value::Opaque(bytes) => bytes.len(),
            _ => 0,
        };
        size.saturating_add(size_of::<Node>()).saturating_add(own)
    })
}

impl Observation {
    /// What its last values take, if it is composite.
    fn last_size(&self) -> usize {
        size_of_values(&self.scope, &self.last.nodes)
    }

    /// The same with what it stores.
    fn size(&self) -> usize {
        let stored = self.stored.iter();
        stored.fold(self.last_size(), |size, report| {
            size.saturating_add(size_of_values(&self.scope, &report.nodes))
        })
    }

    fn is_of(&self, reading: &Reading) -> bool {
        (&self.scope, self.format) == (&reading.scope, reading.format)
    }

    /// The same, when it has no observer any more. The next one takes over what it stores.
    fn is_left_of(&self, reading: &Reading) -> bool {
        self.link.is_none() && self.is_of(reading)
    }

    /// Takes over what another of the same has not told the server from before this one began. What
    /// came after that this one has told or stored itself.
    fn take_older(&mut self, other: Self) {
        let last = (!other.known && !other.last.repeats).then_some(other.last);
        let older = other.stored.into_iter().chain(last);
        // Each goes to its place, the last one first, as a sort takes kilobytes of flash.
        for report in older.rev().filter(|report| report.at < self.since) {
            let before = self.stored.partition_point(|other| other.at < report.at);
            self.stored.insert(before, report);
        }
        self.since = self.since.min(other.since);
        // Each has the numbers of its own, and they say which came first.
        let all = self.stored.iter_mut().chain([&mut self.last]);
        for (number, report) in (0..).zip(all) {
            report.number = number;
        }
    }

    fn waits_for(&self, id: u16) -> bool {
        self.link
            .as_ref()
            .is_some_and(|link| link.sent.id == Some(id))
    }

    /// Takes that the server has the last message, if it has acknowledged it and fetched it all.
    fn arrived(&mut self, events: &mut VecDeque<Event>) {
        let Some(link) = &mut self.link else {
            return;
        };
        if link.sent.id.is_some() || !link.sent.whole {
            return;
        }
        link.unfetched = 0;
        let Sent {
            read_at,
            report,
            has_history,
            ..
        } = link.sent;
        self.stored
            .retain(|stored| stored.number > report || !has_history);
        self.known |= self.last.number <= report;
        let lacks_older = self.stored.iter().any(|stored| stored.number < report);
        // Once for each message.
        if mem::take(&mut link.sent.is_awaited) && !lacks_older {
            events.push_back(self.scope.notified(read_at));
        }
    }

    /// Ends the server's side of it, and notes what is left of that.
    fn unlink(&mut self, left: &mut Over) {
        if let Some(Link {
            sent,
            confirmed_at,
            is_lossy,
            observer,
            notified_at,
            recent,
            ..
        }) = self.link.take()
        {
            let token = observer.token().to_vec();
            (left.notified).extend(notified_at.map(|at| (token, at)));
            left.ended.extend(recent.back());
            left.adrift.extend(sent.id.map(|id| (id, sent.at)));
            left.confirmed_at = earliest([left.confirmed_at, Some(confirmed_at)]);
            left.is_lossy |= is_lossy;
        }
    }

    /// Whether the format can say when a value was so. A value that cannot say it is old is no
    /// good later, so others are not stored.
    fn has_times(&self) -> bool {
        matches!(
            self.format,
            DataFormat::SenmlJson | DataFormat::SenmlCbor | DataFormat::Json
        )
    }

    /// When the conditions for a notification are met (LwM2M Core 1.1, section 5.1.2).
    fn report_at(&self) -> Option<Duration> {
        let change = self.change.map(|_| self.periods.min);
        let period = earliest([change, self.periods.max])?;
        Some(self.last.at.saturating_add(period))
    }

    /// When to tell the server again what it may not have got. `None` when it has all, or that is
    /// on its way.
    fn repeat_at(&self, limits: &Limits) -> Option<Duration> {
        let link = self.link.as_ref().filter(|link| link.sent.id.is_none())?;
        if let Some(owed) = self.owed {
            return Some(owed.since);
        }
        // This is a notification too (LwM2M Core 1.1, table 5.1.2.-2).
        let allowed = link.sent.at.saturating_add(self.periods.least_min);
        // Not even a `pmin` that got longer puts off the confirmation of each day, which is for those
        // that send some that are not confirmable. But it does not follow the last message at once either.
        let spaced = link.sent.at.saturating_add(SPACING);
        let latest = match link.is_lossy {
            true => link.confirm_by().max(spaced),
            false => Duration::MAX,
        };
        if link.asked_again || !self.known || !self.stored.is_empty() {
            Some(allowed.min(latest))
        } else {
            let confirm = link.unconfirmed.then(|| link.confirm_at(limits))?;
            Some(allowed.max(confirm).max(spaced).min(latest))
        }
    }

    /// Whether the last report is that of a request that has no answer yet.
    fn is_only_owed(&self) -> bool {
        self.owed
            .is_some_and(|owed| owed.report == self.last.number)
    }

    /// Whether a notification that is sent at this time has to be confirmable.
    fn has_to_confirm(&self, link: &Link, limits: &Limits, at: Duration) -> bool {
        if let Some(owed) = self.owed {
            return owed.confirmable;
        }
        let owed = !self.known || !self.stored.is_empty() || link.asked_again;
        // The next can be sent only when `pmin` is over, which may be too late.
        let next_at = at.saturating_add(self.periods.least_min);
        owed || link.confirm_at(limits) <= at || link.confirm_by() < next_at
    }

    /// When to look whether something has changed.
    fn look_at(&self) -> Option<Duration> {
        let told = self.told.then_some(self.periods.min_evaluation);
        let again = self.lacks_some.then_some(RETRY);
        let wait = earliest([told, again, self.periods.max_evaluation])?;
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
            let changed = at(&self.last.nodes, index, node.path)
                .is_none_or(|old| is_reported(old, &node.value, &attributes));
            changed.then_some((node.path, attributes))
        });
        let gone = self
            .last
            .nodes
            .iter()
            .enumerate()
            .filter_map(|(index, node)| {
                let gone = at(new, index, node.path).is_none();
                gone.then(|| (node.path, dispatcher.applying(&node.path)))
            });
        let first = changed
            .chain(gone)
            .map(|(path, attributes)| (min_period(&attributes, defaults), path))
            .min();
        if let Some((period, path)) = first
            && (self.change.is_none() || period < self.periods.min)
        {
            self.change = Some(path);
            self.periods.min = period;
        }
    }

    /// Takes the periods from the attributes as they are now.
    fn take_periods(&mut self, dispatcher: &Dispatcher, defaults: Defaults) {
        let change = self.change.map(|path| dispatcher.applying(&path));
        let change = change.map(|attributes| min_period(&attributes, defaults));
        self.periods = Periods {
            min: change.unwrap_or_default(),
            ..Periods::of(self.scope.base(), &self.last.nodes, dispatcher, defaults)
        };
    }

    fn can_hold(&self, nodes: &[Node], dispatcher: &Dispatcher) -> bool {
        (dispatcher.content(self.scope.base(), self.format, nodes)).is_ok()
    }

    /// The reports that the server is not known to have, each with how long ago it was so, and then
    /// these values, of now. `None` when there are no such reports.
    fn history(&self, nodes: &[Node], dispatcher: &Dispatcher, now: Duration) -> Option<Vec<Node>> {
        let last = Some(&self.last).filter(|last| {
            // Those stored were checked.
            !self.known && !last.repeats && self.can_hold(&last.nodes, dispatcher)
        });
        let reports: Vec<_> = self.stored.iter().chain(last).collect();
        // In whole 256ths of a second, which a float has exactly and in 8 decimals. Leshan refuses
        // a time with more than 9. No two are of the same time, which would make them two values of
        // one resource at once.
        let mut times: Vec<u128> = Vec::with_capacity(reports.len());
        for report in reports.iter().rev() {
            let ago = now.saturating_sub(report.at).as_nanos() * 256 / 1_000_000_000;
            let later = times.last().copied().unwrap_or(0);
            times.push(ago.max(later + 1));
        }
        let timed = reports.iter().zip(times.into_iter().rev());
        let timed = timed.flat_map(|(report, ago)| {
            let time = -(ago as f64) / 256.0;
            (report.nodes.iter()).map(move |node| node.clone().with_time(time))
        });
        (!reports.is_empty()).then(|| timed.chain(nodes.iter().cloned()).collect())
    }
}

impl Link {
    /// From when on the next notification is confirmable.
    fn confirm_at(&self, limits: &Limits) -> Duration {
        let at = self.confirmed_at.saturating_add(limits.confirm_every);
        at.min(self.confirm_by())
    }

    /// When a confirmable one has to be sent, however often the application wants them (RFC 7641,
    /// section 4.5).
    fn confirm_by(&self) -> Duration {
        self.confirmed_at.saturating_add(LONGEST_UNCONFIRMED)
    }
}

fn earliest<const N: usize>(times: [Option<Duration>; N]) -> Option<Duration> {
    times.into_iter().flatten().min()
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

#[cfg(test)]
mod tests {
    use super::*;
    use lwm2m_core::observe::Order;

    /// RFC 7641, section 4.4. It takes years to get there.
    #[test]
    fn the_numbers_of_notifications_go_on_when_they_come_round() {
        let limits = Limits {
            observations: 1,
            stored: 0,
            composite: 0,
            confirm_every: Duration::ZERO,
            outstanding: 1,
            grace: Duration::ZERO,
            patience: Duration::ZERO,
            lifetime: Duration::ZERO,
        };
        // The end of the 24 bits that are sent, and of the number that is kept.
        for before in [0xFF_FFFD, u32::MAX - 2] {
            let mut observations = Observations::new(limits);
            observations.sequence = before;
            let mut order = Order::default();
            let numbers = [0; 4].map(|_| {
                let mut response = Packet::new();
                observations.mark(&mut response, None);
                let number = observe::sequence(&response).unwrap();
                assert!(order.accept(number, Duration::ZERO), "{number}");
                number
            });
            assert_eq!(numbers, [0xFF_FFFE, 0xFF_FFFF, 0, 1]);
        }
    }
}
