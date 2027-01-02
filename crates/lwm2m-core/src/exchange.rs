//! The CoAP message layer (RFC 7252, sections 4 and 5.3): what gets a message to a peer once
//! and its answer back, over datagrams that are lost, repeated and reordered.
//!
//! [`Exchanges`] is a state machine for one peer. The caller gives it each datagram and the
//! time, and after each call takes what it has to give until there is no more:
//!
//! - [`poll_transmit`](Exchanges::poll_transmit), the datagrams to send,
//! - [`poll_event`](Exchanges::poll_event), what happened,
//! - [`poll_timeout`](Exchanges::poll_timeout), when to call
//!   [`handle_timeout`](Exchanges::handle_timeout).
//!
//! The time is how long it has been since any moment the caller picks, and never goes back.

use alloc::{collections::VecDeque, vec::Vec};
use core::{fmt, time::Duration};

use coap_lite::{MessageClass, MessageType, Packet};

use crate::{
    observe::{self, Action},
    options,
};

/// For how long a notification that is not confirmable is outstanding, when the round-trip time is not
/// known (RFC 7641, section 4.5.1).
#[doc(hidden)]
pub const SPACING: Duration = Duration::from_secs(3);

/// The most bytes that a message has, which fits in an IP packet of 1280 bytes with the headers of UDP
/// and DTLS (RFC 7252, section 4.6). A message that is received may be larger.
pub const MAX_MESSAGE: usize = 1152;

/// How messages are sent again and how much is remembered (RFC 7252, section 4.8).
///
/// The defaults are those of the RFC. **They are safe in the Internet, and other values may not be**:
/// whoever sets them has to see to it that the device and its server do not overload the network
/// between them (section 4.8.1). `ack_timeout` and `nstart` have a rule of their own there.
///
/// Set the same on both sides. LwM2M has no message that tells the other what they are, and it has
/// to know them: each side remembers a message for as long as its own values say
/// ([`exchange_lifetime`](Self::exchange_lifetime)), and gives up on the other by them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Params {
    /// The least time to wait for an acknowledgement before the first retransmission
    /// (ACK_TIMEOUT).
    ///
    /// **It may not be shorter than the default**, 2 seconds, unless something else sees to it that
    /// the network is not overloaded, such as a measurement of how long a round trip takes (RFC 7252,
    /// section 4.8.1). This crate has nothing of the kind. A longer one is always good.
    pub ack_timeout: Duration,
    /// How much longer than `ack_timeout` that first wait may be, picked at random, in
    /// percent of it. ACK_RANDOM_FACTOR is this over 100, plus 1.
    pub ack_random_percent: u32,
    /// How many times a message is sent again (MAX_RETRANSMIT).
    pub max_retransmit: u32,
    /// How many confirmable messages may be outstanding at a time (NSTART), at least 1.
    /// Non-confirmable ones are not counted, and are sent at once.
    ///
    /// A non-confirmable response with an Observe option is different, as nobody asks for each: no more
    /// notifications and responses may be outstanding than this either, and such a one is for 3 seconds
    /// (RFC 7641, section 4.5.1). It waits for others, and other responses for it. Requests do not.
    ///
    /// **It may not be more than the default**, 1, without what is said at
    /// [`ack_timeout`](Self::ack_timeout) (RFC 7252, section 4.8.1).
    ///
    /// A request that the peer has neither acknowledged nor answered is outstanding until
    /// [`exchange_lifetime`](Self::exchange_lifetime) after it was first sent, also once it was given
    /// up (RFC 7252, section 4.7). Any other message is until it was given up (RFC 7641, section
    /// 4.5.1).
    pub nstart: usize,
    /// Whether a request that was given up makes room for the next at once.
    ///
    /// **This breaks a rule**, so it is off by default: such a request is outstanding for
    /// [`exchange_lifetime`](Self::exchange_lifetime), 247 seconds, and only
    /// [`nstart`](Self::nstart) may be (RFC 7252, section 4.7). In Queue Mode a server also has to wait
    /// for the response to a request that was acknowledged (LwM2M Transport 1.1, section 6.5), and
    /// then does so only until that is given up.
    ///
    /// With it a device or a server that nobody answered tries again after some 1 to 2 minutes, in
    /// place of 4. It adds to the load of a network that may already have too much.
    ///
    /// A server meets this in one ordinary case: a device restarts, or registers anew, without having
    /// acknowledged a request. If that was a plain read it is sent again, and the device acknowledges it.
    /// Any other is given up then, as the device could do it a second time, and the application is told at
    /// once. The next request to the device waits until 247 seconds after that one was first sent, unless
    /// this is on, or its acknowledgement was only late.
    pub free_slot_early: bool,
    /// How many bytes a second go on average, at most, in requests to a peer that does not respond
    /// (PROBING_RATE), at least 1. It is 1 by default, and may be set to what the network can bear (RFC
    /// 7252, section 4.8).
    ///
    /// The bytes of each request that the peer has acknowledged count, from its last response on, until
    /// it responds again to anything. The next request then waits until they are within this rate. The
    /// time from [`exchange_lifetime`](Self::exchange_lifetime) before the first of them counts too, so
    /// a few small ones go without a wait. One of 1000 bytes that is never answered holds up the next
    /// for some 12 minutes, also when the peer has restarted. Responses and notifications do not wait
    /// for this.
    pub probing_rate: u32,
    /// The longest a datagram is expected to take to arrive (MAX_LATENCY).
    pub max_latency: Duration,
    /// How many messages may wait to be sent or acknowledged, and how many requests for a
    /// response, up to 32768. [`Exchanges::send`] fails past it.
    pub max_outstanding: usize,
    /// How many received messages are remembered with their answer, which one that is repeated gets
    /// again. Each can take as much as the largest datagram sent. For a heap of 64 KiB, 8 is a good
    /// limit, which is some 10 KiB.
    ///
    /// The first to go is the oldest that has its answer. One that still waits for it goes only when all of
    /// them do.
    ///
    /// Of those that went only the IDs are remembered: see [`max_remembered_ids`](Self::max_remembered_ids).
    pub max_remembered: usize,
    /// How many IDs are remembered of the messages before the last
    /// [`max_remembered`](Self::max_remembered), until up to 3 seconds before
    /// [`exchange_lifetime`](Self::exchange_lifetime) is over. Such a message is not handed over again. It
    /// gets an empty acknowledgement if that is what it got, and a Reset if it got an answer.
    ///
    /// Past this the oldest ID is forgotten, and its message is handed over again if it is sent again. So it
    /// goes too when there are 16 records for each of `max_remembered`. A record has 16 bytes, and the IDs of 3
    /// seconds that follow each other, or one. With the default of 64 that is up to 16 KiB for a peer, and
    /// 2 KiB with 8.
    pub max_remembered_ids: usize,
    /// How many options a received message may have, those that are there again included. One with
    /// more is rejected as one that is malformed is, with a Reset if it is confirmable (RFC 7252,
    /// section 4.2).
    ///
    /// An option can come in one byte, and takes many times that in memory. The default is good
    /// for a small device too.
    pub max_options: usize,
    /// The most bytes that a message may have that is sent, up to [`MAX_MESSAGE`]. A longer one is
    /// [`SendError::TooLarge`]. Set it with
    /// [`limit_messages`](crate::blockwise::Params::limit_messages), which sees to the blocks too.
    pub max_message: usize,
}

impl Default for Params {
    /// The RFC's values, 64 for the limits it does not set, 4096 IDs, and 32 options. A Register with every
    /// parameter, sent in blocks, has fewer than 20.
    fn default() -> Self {
        Self {
            ack_timeout: Duration::from_secs(2),
            ack_random_percent: 50,
            max_retransmit: 4,
            nstart: 1,
            free_slot_early: false,
            probing_rate: 1,
            max_latency: Duration::from_secs(100),
            max_outstanding: 64,
            max_remembered: 64,
            max_remembered_ids: 4096,
            max_options: 32,
            max_message: MAX_MESSAGE,
        }
    }
}

impl Params {
    /// The most that `ack_random_percent` adds to `ack_timeout`.
    fn ack_random(&self) -> Duration {
        self.ack_timeout.saturating_mul(self.ack_random_percent) / 100
    }

    /// From the first transmission of a message to its last (MAX_TRANSMIT_SPAN).
    fn max_transmit_span(&self) -> Duration {
        self.waits(self.max_retransmit)
    }

    /// From the first transmission of a message to giving up on it, at most (MAX_TRANSMIT_WAIT).
    pub fn max_transmit_wait(&self) -> Duration {
        self.waits(self.max_retransmit.saturating_add(1))
    }

    /// When to act on a message last sent at `now` and first at `first_sent`.
    fn deadline(
        &self,
        first_sent: Duration,
        now: Duration,
        timeout: Duration,
        retransmits: u32,
    ) -> Duration {
        let next = now.saturating_add(timeout);
        // The last retransmission is due a little before MAX_TRANSMIT_SPAN ends, so that a timer
        // that is a little late does not lose it. It is never less than ACK_TIMEOUT after the
        // one before (RFC 7252, section 4.2).
        let last = (first_sent.saturating_add(self.max_transmit_span()))
            .saturating_sub(self.ack_timeout / 4);
        let soonest = now.saturating_add(self.ack_timeout);
        if retransmits < self.max_retransmit && last >= soonest {
            next.min(last)
        } else {
            next.min(first_sent.saturating_add(self.max_transmit_wait()))
        }
    }

    /// The most that the first `count` waits for an acknowledgement take.
    fn waits(&self, count: u32) -> Duration {
        let first = self.ack_timeout.saturating_add(self.ack_random());
        first.saturating_mul(1u32.checked_shl(count).unwrap_or(u32::MAX) - 1)
    }

    /// How long a confirmable message may be repeated for, and an acknowledgement of it may still come
    /// (EXCHANGE_LIFETIME).
    pub fn exchange_lifetime(&self) -> Duration {
        // PROCESSING_DELAY is ACK_TIMEOUT.
        self.non_lifetime()
            .saturating_add(self.max_latency)
            .saturating_add(self.ack_timeout)
            // Longer than the rest when the last wait is longer than MAX_LATENCY.
            .max(self.max_transmit_wait())
    }

    /// How long it takes until this many bytes are within [`probing_rate`](Self::probing_rate).
    fn time_to_probe(&self, bytes: usize) -> Duration {
        let micros = u64::try_from(bytes)
            .unwrap_or(u64::MAX)
            .saturating_mul(1_000_000);
        Duration::from_micros(micros.div_ceil(self.probing_rate.max(1).into()))
    }

    /// The most bytes that a message may have that is sent.
    pub(crate) fn message_limit(&self) -> usize {
        self.max_message.min(MAX_MESSAGE)
    }

    fn outstanding_limit(&self) -> usize {
        self.max_outstanding.min(1 << 15)
    }

    /// How long a non-confirmable message may be repeated for, and any may still arrive after it was
    /// first sent (NON_LIFETIME).
    #[doc(hidden)]
    pub fn non_lifetime(&self) -> Duration {
        self.max_transmit_span().saturating_add(self.max_latency)
    }
}

/// What happened.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub enum Event {
    /// The peer asks for something. Answer with [`Exchanges::respond`].
    ///
    /// Its options are as they came: only those of responses are checked here.
    /// [`Transfers`](crate::blockwise::Transfers) checks those of a request too, and refuses one
    /// with a critical option that is not understood.
    Request(Packet),
    /// The answer to a request that was sent, which has the same token.
    Response(Packet),
    /// One more response with a token given to [`Exchanges::expect`]. The peer was told that it
    /// arrived.
    Notification(Packet),
    /// A response or a notification was rejected, as it has a critical option that is not understood
    /// (RFC 7252, section 5.4.1). A confirmable one got a Reset.
    #[non_exhaustive]
    BadOption {
        /// The message, which must not be used but to know what it was for.
        response: Packet,
        /// The number of the first such option.
        option: u16,
        /// Whether it is to a request, which gets no other answer. If not, it is a notification.
        answers: bool,
    },
    /// The peer has the message with this ID. The answer to a request is still to come.
    Acknowledged(u16),
    /// The peer has no use for the message with this ID. A request gets no answer.
    Rejected(u16),
    /// The peer acknowledged no transmission of the message with this ID. A request gets no
    /// answer.
    TimedOut(u16),
    /// The peer has repeated the request with this token that began an observation, after a newer
    /// message went out with the token. It got an empty acknowledgement, as the first response must
    /// not follow a newer one (RFC 7641, section 4.4), and may have got neither. This comes once for
    /// each request at most.
    Repeated(Vec<u8>),
}

/// A message that was not sent.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SendError {
    /// It is not a request or a response, or not confirmable or non-confirmable.
    Kind,
    /// Another request with its token still waits for its response.
    TokenInUse,
    /// Its token is longer than 8 bytes (RFC 7252, section 3).
    TokenLength,
    /// It is larger than [`Params::max_message`], 1152 bytes by default. Of one whose payload can go in
    /// blocks, the rest leaves no room for the smallest.
    TooLarge,
    /// The request was already answered.
    Answered,
    /// [`Params::max_outstanding`] is reached.
    Full,
    /// Its message ID was used less than [`Params::exchange_lifetime`] ago, and may not be used
    /// again for the same peer until then (RFC 7252, section 4.4). It can be sent at
    /// [`Exchanges::poll_timeout`]. See [`Exchanges::send`] for how many messages that allows, and
    /// [`Exchanges::respond`] for the responses that are refused earlier.
    TooFast,
    /// A large request to the same URI, whatever its method, is being sent in blocks, and this one
    /// would end that (RFC 7959, section 2.5). A GET does not. Or both are FETCH requests, and the
    /// peer keeps only one large response to them. Only
    /// [`Transfers`](crate::blockwise::Transfers) has it.
    InProgress,
}

fn encode(packet: &Packet, params: &Params) -> Result<Vec<u8>, SendError> {
    let datagram = packet.to_bytes_with_limit(params.message_limit());
    datagram.map_err(|_| SendError::TooLarge)
}

impl fmt::Display for SendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Kind => "not a message that can be sent",
            Self::TokenInUse => "a request with the same token waits for its response",
            Self::TokenLength => "a token is at most 8 bytes",
            Self::TooLarge => "too large for a message, also in the smallest blocks",
            Self::Answered => "the request was already answered",
            Self::Full => "too many messages are outstanding",
            Self::TooFast => "too many messages were sent to the peer in a short time",
            Self::InProgress => "another request to the same URI is in progress",
        })
    }
}

impl core::error::Error for SendError {}

/// What a message is, by its code (RFC 7252, section 12.1).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Empty,
    Request,
    Response,
    Reserved,
}

impl Kind {
    fn of(packet: &Packet) -> Self {
        // Not the variants of MessageClass, which has no names for newer codes.
        match u8::from(packet.header.code) {
            0 => Self::Empty,
            1..=31 => Self::Request,
            64..=191 => Self::Response,
            _ => Self::Reserved,
        }
    }
}

/// When message IDs may be used again (RFC 7252, section 4.4). They are given out in order, so it is
/// enough to know that for each eighth of them. All times are in whole seconds, and never too early.
#[derive(Default)]
struct Reuse {
    /// The last time that was told.
    clock: u32,
    /// When all the IDs of each part may be used again.
    free_at: [u32; Self::PARTS],
    /// The part of the last ID given out.
    current: usize,
    /// When the next ID may be used, once a message was refused for it.
    wait: Option<u32>,
}

impl Reuse {
    const PARTS: usize = 8;
    /// How many parts after the current one are kept back from responses to requests that are not
    /// confirmable. The peer decides how many of those there are.
    const KEPT: usize = 2;

    fn part(id: u16) -> usize {
        usize::from(id >> 13)
    }

    fn note_time(&mut self, now: Duration) {
        let now = u32::try_from(now.as_secs()).unwrap_or(u32::MAX);
        self.clock = self.clock.max(now);
        self.wait = self.wait.filter(|wait| *wait > self.clock);
    }

    /// Notes that a message with this ID is sent now, or is about to be.
    fn note_sent(&mut self, id: u16, lifetime: Duration) {
        // Both are rounded up.
        let lifetime = u32::try_from(lifetime.as_secs()).unwrap_or(u32::MAX);
        let free_at = self.clock.saturating_add(lifetime).saturating_add(2);
        if let Some(part) = self.free_at.get_mut(Self::part(id)) {
            *part = free_at.max(*part);
        }
    }

    /// Whether the next message may have this ID. If not, notes when.
    fn allows(&mut self, id: u16) -> bool {
        let part = Self::part(id);
        let free_at = self.free_at.get(part).copied().unwrap_or_default();
        let allowed = part == self.current || free_at <= self.clock;
        self.wait = (!allowed).then_some(free_at);
        allowed
    }

    /// Whether there are enough left for a message to have this ID that others go before.
    fn has_spare(&self, id: u16) -> bool {
        let part = Self::part(id);
        let is_free = |part: usize| {
            let free_at = self.free_at.get(part % Self::PARTS);
            free_at.is_some_and(|free_at| *free_at <= self.clock)
        };
        (part == self.current || is_free(part))
            && (1..=Self::KEPT).all(|ahead| is_free(part + ahead))
    }
}

/// What tells a request from others.
#[derive(Clone)]
struct Asked {
    token: Vec<u8>,
    /// Whether it begins an observation.
    registers: bool,
    /// Whether it ends an observation, so that a notification with its token does not answer it.
    deregisters: bool,
}

impl Asked {
    /// Whether a response with this token answers it.
    fn is_answered_by(&self, token: &[u8], is_notification: bool) -> bool {
        self.token == token && !(self.deregisters && is_notification)
    }
}

/// A message that is outstanding once it is sent: a confirmable one not yet acknowledged, or a
/// notification.
struct Outgoing {
    id: u16,
    confirmable: bool,
    /// Since when it waits, but [`Duration::ZERO`] for a notification with values, also when it is the
    /// answer to a request to observe: that is only made when it can go at once.
    since: Duration,
    /// Set if it is a request.
    request: Option<Asked>,
    datagram: Vec<u8>,
    /// Whether nobody waits for what comes of it, and there is no event.
    is_let_go: bool,
}

/// A request that was sent and has no response.
struct Open {
    id: u16,
    asked: Asked,
    /// How many bytes were sent for it, with each transmission.
    size: usize,
    /// Until when an acknowledgement may still come.
    until: Duration,
}

impl Open {
    fn is(&self, wanted: impl Fn(u16, &Asked) -> bool) -> bool {
        wanted(self.id, &self.asked)
    }
}

/// What a peer was sent that has not responded since (RFC 7252, section 4.7). Of two that are of the same
/// peer the greater one is newer, or knows more.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Probing {
    /// How many responses have come.
    heard: u64,
    /// Until when what was sent since then counts, at [`Params::probing_rate`].
    until: Duration,
}

impl Probing {
    /// Whether it says nothing any more that one which begins anew does not.
    pub fn is_over(&self, now: Duration) -> bool {
        self.until <= now
    }

    pub fn until(&self) -> Duration {
        self.until
    }
}

/// A message on one connection that those on others to the same peer may have to wait for.
#[doc(hidden)]
#[derive(Clone, Copy, Debug)]
pub enum OpenMessage {
    /// It is confirmable, was sent at `since`, and counts until `until` at most.
    Unacknowledged {
        is_request: bool,
        since: Duration,
        until: Duration,
    },
    /// A notification that is not confirmable, and counts until then (RFC 7641, section 4.5.1).
    Spaced(Duration),
    /// It is to be sent: see [`Outgoing::since`].
    Waiting {
        is_request: bool,
        confirmable: bool,
        since: Duration,
    },
}

impl OpenMessage {
    /// A request that nobody has acknowledged, which counts until then.
    pub fn request(until: Duration, params: &Params) -> Self {
        Self::Unacknowledged {
            is_request: true,
            since: until.saturating_sub(params.exchange_lifetime()),
            until,
        }
    }

    /// What it is for messages to another peer, when there is no room for more to any: only those that
    /// are confirmable and were sent count.
    pub fn for_others(self) -> Option<Self> {
        match self {
            Self::Unacknowledged { since, until, .. } => Some(Self::Unacknowledged {
                is_request: true,
                since,
                until,
            }),
            Self::Spaced(_) | Self::Waiting { .. } => None,
        }
    }

    /// Until when it counts, if it was sent.
    pub fn until(&self) -> Option<Duration> {
        match *self {
            Self::Unacknowledged { until, .. } | Self::Spaced(until) => Some(until),
            Self::Waiting { .. } => None,
        }
    }

    pub fn is_confirmable(&self) -> bool {
        match *self {
            Self::Unacknowledged { .. } => true,
            Self::Spaced(_) => false,
            Self::Waiting { confirmable, .. } => confirmable,
        }
    }

    fn is_request(&self) -> bool {
        match *self {
            Self::Unacknowledged { is_request, .. } | Self::Waiting { is_request, .. } => {
                is_request
            }
            Self::Spaced(_) => false,
        }
    }

    /// Until when one that has waited since then has to wait for it at most. [`Duration::MAX`] when
    /// that is for the peer to say, and `None` when it goes first.
    fn holds_up(&self, waits_since: Duration) -> Option<Duration> {
        match *self {
            Self::Waiting { since, .. } => (since <= waits_since).then_some(Duration::MAX),
            _ => self.until(),
        }
    }
}

struct InFlight {
    message: Outgoing,
    /// When it was given to be sent for the first time.
    first_sent: Duration,
    /// How many transmissions have left the device, and when the first of them did.
    left: u32,
    left_at: Duration,
    last_sent: Duration,
    timeout: Duration,
    deadline: Duration,
    retransmits: u32,
    /// Whether it is to be sent again now.
    is_due: bool,
    /// Whether it is not to be sent again: it only waits for the acknowledgement of what was sent.
    is_last: bool,
}

impl InFlight {
    /// How many bytes were sent, with each transmission.
    fn size(&self) -> usize {
        let count = usize::try_from(self.left).unwrap_or(usize::MAX);
        self.message.datagram.len().saturating_mul(count)
    }
}

/// A message received, remembered to recognise a repeated one (RFC 7252, section 4.5).
struct Received {
    id: u16,
    is_request: bool,
    confirmable: bool,
    token: Vec<u8>,
    expires: Duration,
    /// The acknowledgement or the reset it was answered with, which a repeated one is answered with
    /// again.
    reply: Option<Vec<u8>>,
    /// Whether it is a request that was answered, by `reply` or in a message of its own.
    answered: bool,
    observed: Observed,
}

impl Received {
    /// Whether it waits for a response that is to go in a message of its own, or in the acknowledgement.
    fn is_open(&self) -> bool {
        self.is_request && self.confirmable && !self.answered
    }
}

/// Messages received one after another, of which only the IDs are remembered.
struct Older {
    first: u16,
    last: u16,
    /// What each is answered with when it comes again, if it is confirmable. A reset when it had an
    /// answer, which is not kept: the peer then knows at once that it gets none.
    reply: Option<MessageType>,
    /// When the peer may use the first ID again, in milliseconds. All are forgotten then, as no ID may be
    /// taken for an old one once it is new.
    expires: u64,
}

impl Older {
    /// How many there may be for each message that is remembered as a whole.
    const PER_RECEIVED: usize = 16;
    /// How much later than the first the last may have come, in milliseconds. It is forgotten that much too
    /// early.
    const SPREAD: u64 = 3000;

    fn of(received: &Received) -> Self {
        let reply = match (received.reply.as_deref(), received.confirmable) {
            (_, false) => None,
            // An empty acknowledgement, or none yet as it is at work on it.
            (None | Some([0x60, 0, _, _]), true) => Some(MessageType::Acknowledgement),
            (Some(_), true) => Some(MessageType::Reset),
        };
        Self {
            first: received.id,
            last: received.id,
            reply,
            expires: millis(received.expires),
        }
    }

    /// How many there are after the first.
    fn others(&self) -> u16 {
        self.last.wrapping_sub(self.first)
    }

    fn has(&self, id: u16) -> bool {
        id.wrapping_sub(self.first) <= self.others()
    }

    /// Takes the next one in, if it is like these.
    fn take(&mut self, next: &Self) -> bool {
        let in_time = self.expires..=self.expires.saturating_add(Self::SPREAD);
        let is_next = self.last.wrapping_add(1) == next.first
            && self.reply == next.reply
            && in_time.contains(&next.expires);
        if is_next {
            self.last = next.last;
        }
        is_next
    }
}

fn millis(time: Duration) -> u64 {
    u64::try_from(time.as_millis()).unwrap_or(u64::MAX)
}

/// What `reply` is to a request to observe (RFC 7641, section 4.4).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Observed {
    /// Nothing with a sequence number.
    No,
    /// The first notification, which nothing newer with the token has followed.
    Newest,
    /// It was, and is an empty acknowledgement now.
    Followed,
    /// The same, and [`Event::Repeated`] has told of a repeated request.
    Told,
}

/// The messages exchanged with one peer.
pub struct Exchanges {
    params: Params,
    next_id: u16,
    reuse: Reuse,
    /// The last time that it was told.
    now: Duration,
    random: u32,
    /// Sent whatever is in flight: acknowledgements, resets and non-confirmable messages that are no
    /// notifications. No other, so that none goes out that is not counted.
    ready: VecDeque<Vec<u8>>,
    /// Confirmable messages and notifications that wait for one that is outstanding to end.
    waiting: VecDeque<Outgoing>,
    in_flight: Vec<InFlight>,
    /// Requests that were given up, and that the peer neither acknowledged nor answered. They count as
    /// those in flight do (RFC 7252, section 4.7), so there are at most NSTART of both.
    unheard: Vec<Open>,
    /// Requests that were acknowledged, also those that were given up since. At most
    /// `max_outstanding`.
    acknowledged: Vec<Open>,
    /// What is outstanding on other connections to the same peer, or was on earlier ones, or waits there.
    elsewhere: Vec<OpenMessage>,
    probing: Probing,
    /// Until when each notification counts that was sent and is not confirmable.
    spaced: Vec<Duration>,
    /// The last non-confirmable messages sent, as many as `max_remembered`, to know which one a
    /// reset is for: the ID, and the token of a request.
    unconfirmed: VecDeque<(u16, Option<Vec<u8>>)>,
    /// The tokens of the requests sent that have no response yet.
    unanswered: Vec<Asked>,
    /// The tokens that any number of responses may come with.
    expected: Vec<Vec<u8>>,
    /// The oldest first.
    received: VecDeque<Received>,
    /// What was received before those, the oldest first.
    older: VecDeque<Older>,
    events: VecDeque<Event>,
}

impl Exchanges {
    /// With no message sent or received. `seed` should be random, so that the message IDs and
    /// the retransmission times are not the same after each restart. It protects nothing: a
    /// request's token has to be hard to guess (RFC 7252, section 5.3.1), and is the caller's.
    pub fn new(params: Params, seed: u32) -> Self {
        let next_id = (seed >> 16) as u16;
        Self {
            params,
            next_id,
            reuse: Reuse {
                current: Reuse::part(next_id),
                ..Reuse::default()
            },
            // The generator never leaves zero.
            random: seed | 1,
            ready: VecDeque::new(),
            waiting: VecDeque::new(),
            in_flight: Vec::new(),
            unheard: Vec::new(),
            acknowledged: Vec::new(),
            elsewhere: Vec::new(),
            probing: Probing::default(),
            spaced: Vec::new(),
            now: Duration::ZERO,
            unconfirmed: VecDeque::new(),
            unanswered: Vec::new(),
            expected: Vec::new(),
            received: VecDeque::new(),
            older: VecDeque::new(),
            events: VecDeque::new(),
        }
    }

    /// Sends a request, or a response with no request to answer, such as a notification.
    /// Returns the message ID it was given, which the events about it carry.
    ///
    /// A request that is not confirmable, or that the peer acknowledges, may never be answered,
    /// and no event says so. Give up on it with [`forget`](Self::forget).
    ///
    /// There are 65,536 message IDs, and none is used twice within
    /// [`Params::exchange_lifetime`], 247 seconds by default. One that would be too soon is refused
    /// with [`SendError::TooFast`]. In that time 57,344 messages can be sent, which is some 230 a
    /// second, and never more than 65,536. It can be far fewer while confirmable messages wait to be
    /// sent, as when the peer acknowledges nothing: the time counts from when a message is sent, for
    /// up to 8,192 IDs at once. With 64 that wait it was measured to be 13 to 25 a second.
    /// Acknowledgements and resets, and the responses that go in an acknowledgement, do not count.
    ///
    /// The time is the last that another call was given. When that may be long ago, tell it with
    /// [`note_time`](Self::note_time) first.
    pub fn send(&mut self, mut packet: Packet) -> Result<u16, SendError> {
        if packet.get_token().len() > 8 {
            return Err(SendError::TokenLength);
        }
        let request = match Kind::of(&packet) {
            Kind::Request => Some(Asked {
                token: packet.get_token().to_vec(),
                registers: observe::action(&packet) == Some(Action::Register),
                deregisters: observe::action(&packet) == Some(Action::Deregister),
            }),
            Kind::Response => None,
            Kind::Empty | Kind::Reserved => return Err(SendError::Kind),
        };
        if let Some(asked) = &request {
            if self.is_unanswered(&asked.token) {
                return Err(SendError::TokenInUse);
            }
            if self.unanswered.len() >= self.params.outstanding_limit() {
                return Err(SendError::Full);
            }
        }
        let confirmable = match packet.header.get_type() {
            MessageType::Confirmable => true,
            MessageType::NonConfirmable => false,
            MessageType::Acknowledgement | MessageType::Reset => return Err(SendError::Kind),
        };
        let notifies = request.is_none() && observe::sequence(&packet).is_some();
        let waits = confirmable || notifies || request.is_some();
        if waits && self.waiting.len() + self.in_flight.len() >= self.params.outstanding_limit() {
            return Err(SendError::Full);
        }

        let id = self.free_id();
        packet.header.message_id = id;
        let datagram = encode(&packet, &self.params)?;
        if !self.reuse.allows(id) {
            return Err(SendError::TooFast);
        }
        self.reuse.current = Reuse::part(id);
        self.reuse.note_sent(id, self.params.exchange_lifetime());
        self.next_id = id.wrapping_add(1);
        self.unanswered.extend(request.clone());
        if !confirmable {
            if self.unconfirmed.len() >= self.params.max_remembered {
                self.unconfirmed.pop_front();
            }
            let token = request.as_ref().map(|asked| asked.token.clone());
            self.unconfirmed.push_back((id, token));
        }
        if waits {
            let mut waiting = self.waiting.iter();
            // A notification has the values of now, so it goes before all else.
            let other = waiting.position(|it| it.since > Duration::ZERO);
            let other = other.filter(|_| notifies);
            let since = match notifies {
                true => Duration::ZERO,
                // Only a notification has zero.
                false => self.now.max(Duration::from_nanos(1)),
            };
            let message = Outgoing {
                id,
                confirmable,
                since,
                request,
                datagram,
                is_let_go: false,
            };
            let index = other.unwrap_or(self.waiting.len());
            self.waiting.insert(index, message);
        } else {
            if request.is_none() {
                self.note_newer(packet.get_token());
            }
            self.ready.push_back(datagram);
        }
        Ok(id)
    }

    /// Answers a request, with its token. Returns the message ID when the response goes in a
    /// message of its own, whose events carry it, and `None` when it goes in the request's
    /// acknowledgement, which has none.
    ///
    /// The response to a request that is not confirmable takes a message ID of ours, and the peer
    /// decides how many of those there are. So that it cannot use up the IDs, the last 16,384 are kept
    /// for other messages, and such a response is refused with [`SendError::TooFast`] before that. This
    /// leaves some 165 a second, and 66 for the others however many requests there are. As with
    /// [`send`](Self::send), both can be far fewer while confirmable messages wait to be sent, as when
    /// the peer acknowledges nothing.
    /// [`poll_timeout`](Self::poll_timeout) does not say when the next can be sent.
    pub fn respond(
        &mut self,
        request: &Packet,
        mut response: Packet,
    ) -> Result<Option<u16>, SendError> {
        if Kind::of(&response) != Kind::Response {
            return Err(SendError::Kind);
        }
        response.set_token(request.get_token().to_vec());
        let confirmable = request.header.get_type() == MessageType::Confirmable;
        let index = self.record(request);
        if index.is_some_and(|index| self.received[index].answered) {
            return Err(SendError::Answered);
        }
        let id = match index {
            Some(index) if confirmable && self.received[index].reply.is_none() => {
                response.header.set_type(MessageType::Acknowledgement);
                response.header.message_id = request.header.message_id;
                let datagram = encode(&response, &self.params)?;
                self.note_newer(request.get_token());
                let received = &mut self.received[index];
                received.reply = Some(datagram.clone());
                if observe::sequence(&response).is_some() {
                    received.observed = Observed::Newest;
                }
                self.ready.push_back(datagram);
                None
            }
            _ => {
                response.header.set_type(if confirmable {
                    MessageType::Confirmable
                } else {
                    MessageType::NonConfirmable
                });
                if !confirmable && !self.reuse.has_spare(self.free_id()) {
                    return Err(SendError::TooFast);
                }
                Some(self.send(response)?)
            }
        };
        if let Some(index) = index {
            self.received[index].answered = true;
        }
        Ok(id)
    }

    /// When the response to this request can leave, as [`notify_at`](Self::notify_at) says it of a
    /// notification that is due now. One that goes in the acknowledgement always can.
    #[doc(hidden)]
    pub fn respond_at(&self, request: &Packet) -> Option<Duration> {
        let confirmable = request.header.get_type() == MessageType::Confirmable;
        let received = self.record(request).and_then(|at| self.received.get(at));
        match confirmable && received.is_some_and(|it| it.reply.is_none()) {
            true => Some(Duration::ZERO),
            false => self.notify_at(confirmable, self.now),
        }
    }

    /// Takes that a request will be answered with a notification, so that nothing else answers it.
    #[doc(hidden)]
    pub fn respond_later(&mut self, request: &Packet) {
        let index = self.record(request);
        if let Some(received) = index.and_then(|at| self.received.get_mut(at)) {
            received.answered = true;
        }
    }

    /// Drops the responses that wait to be sent, and gives their message IDs. No event comes of them.
    #[doc(hidden)]
    pub fn drop_responses(&mut self) -> Vec<u16> {
        let dropped = self.waiting.iter().filter(|it| it.request.is_none());
        let dropped = dropped.map(|it| it.id).collect();
        self.waiting.retain(|it| it.request.is_some());
        dropped
    }

    /// Tells the peer its request arrived, when the response will take a while, so that it
    /// does not send the request again.
    pub fn acknowledge(&mut self, request: &Packet) {
        if request.header.get_type() == MessageType::Confirmable
            && let Some(index) = self.record(request)
            && self.received[index].reply.is_none()
        {
            let datagram = empty(MessageType::Acknowledgement, request.header.message_id);
            self.received[index].reply = Some(datagram.clone());
            self.ready.push_back(datagram);
        }
    }

    /// Notes that a response with this token goes out. An earlier one that has a sequence number must
    /// not go out again after it (RFC 7641, section 4.4), so a repeated request is only acknowledged
    /// from now on.
    fn note_newer(&mut self, token: &[u8]) {
        for received in &mut self.received {
            if received.observed == Observed::Newest && received.token == token {
                received.reply = Some(empty(MessageType::Acknowledgement, received.id));
                received.observed = Observed::Followed;
            }
        }
    }

    /// Does not send the response with this ID again, as another is to take its place (RFC 7641,
    /// section 4.5.2). Gives whether it is still outstanding, until the peer acknowledges it or the
    /// time for that is over, which an event tells. One that never went out is dropped, without one.
    #[doc(hidden)]
    pub fn supersede(&mut self, id: u16) -> bool {
        let is_it = |message: &Outgoing| message.id == id && message.request.is_none();
        if let Some(index) = self.waiting.iter().position(is_it) {
            self.waiting.remove(index);
            self.unconfirmed.retain(|(of, _)| *of != id);
            return false;
        }
        let mut in_flight = self.in_flight.iter_mut();
        let Some(index) = in_flight.position(|sent| is_it(&sent.message)) else {
            return false;
        };
        // When it is due again, the time of the last transmission is over.
        if self.in_flight[index].is_due {
            self.in_flight.remove(index);
            return false;
        }
        self.in_flight[index].is_last = true;
        true
    }

    /// Forgets that a request arrived, for one that is not answered now but may be when the peer
    /// sends it again: the repeated one is another [`Event::Request`].
    pub fn ignore(&mut self, request: &Packet) {
        self.received.retain(|received| {
            received.id != request.header.message_id || received.token != request.get_token()
        });
    }

    /// Takes any number of responses with this token, until [`forget`](Self::forget): the
    /// notifications of an observation (RFC 7641, section 3.2). Each that does not answer a
    /// request is an [`Event::Notification`], in the order they arrive. They are remembered until
    /// then, so the caller limits how many there are.
    pub fn expect(&mut self, token: &[u8]) {
        if !self.expected.iter().any(|expected| expected == token) {
            self.expected.push(token.to_vec());
        }
    }

    /// Gives up on the request with this token: it is not sent again, and a response to it is
    /// rejected.
    ///
    /// Once sent it stays outstanding, and may keep others waiting: see [`Params::nstart`].
    pub fn forget(&mut self, token: &[u8]) {
        self.expected.retain(|expected| expected != token);
        self.end_request(token, false);
    }

    /// The same, but one that was sent is sent again until the peer acknowledges it. So one that was
    /// lost does not keep others waiting for long.
    #[doc(hidden)]
    pub fn let_go(&mut self, token: &[u8]) {
        self.expected.retain(|expected| expected != token);
        self.end_request(token, !self.params.free_slot_early);
    }

    /// Gives up those that were [let go](Self::let_go) now, but for plain reads, as the device they were
    /// for has registered anew, has moved or is gone. It could do the others again, such as restart
    /// once more, or do them after what it was asked since.
    #[doc(hidden)]
    pub fn keep_reads(&mut self) {
        // GET and FETCH change nothing (RFC 7252, section 5.1; RFC 8132, section 2), unless they begin
        // an observation.
        let is_read = |message: &Outgoing| {
            let observes = (message.request.as_ref()).is_some_and(|asked| asked.registers);
            matches!(message.datagram.get(1), Some(1 | 5)) && !observes
        };
        self.give_up_where(|message| message.is_let_go && !is_read(message));
    }

    /// Does not send again the requests that were sent and that this is so of. They stay outstanding.
    #[doc(hidden)]
    pub fn give_up_requests(&mut self, is_it: impl Fn(&Packet) -> bool) {
        self.give_up_where(|message| {
            message.request.is_some()
                && Packet::from_bytes(&message.datagram).is_ok_and(|packet| is_it(&packet))
        });
    }

    fn give_up_where(&mut self, is_it: impl Fn(&Outgoing) -> bool) {
        let given_up = (self.in_flight).extract_if(.., |sent| is_it(&sent.message));
        for sent in given_up.collect::<Vec<_>>() {
            self.give_up(sent);
        }
    }

    fn end_request(&mut self, token: &[u8], goes_on: bool) {
        self.stop_waiting_for(token);
        // A late reset of it must not end a later request with the same token.
        self.unconfirmed
            .retain(|(_, request)| request.as_deref() != Some(token));
        let is_it =
            |message: &Outgoing| (message.request.as_ref()).is_some_and(|it| it.token == token);
        self.waiting.retain(|message| !is_it(message));
        if goes_on {
            let mut in_flight = self.in_flight.iter_mut();
            if let Some(sent) = in_flight.find(|sent| is_it(&sent.message)) {
                sent.message.is_let_go = true;
            }
            return;
        }
        self.give_up_where(is_it);
        if self.params.free_slot_early {
            (self.acknowledged).retain(|open| !open.is(|_, asked| asked.token == token));
        }
    }

    /// What is left of it when only the requests matter that the peer has not acknowledged. They are
    /// all [let go](Self::let_go).
    pub(crate) fn into_unheard(self) -> Self {
        let mut in_flight = self.in_flight;
        let leaves = |sent: &InFlight| sent.left == 0 || sent.message.request.is_none();
        in_flight.retain(|sent| !leaves(sent) && !self.params.free_slot_early);
        for sent in &mut in_flight {
            sent.message.is_let_go = true;
        }
        Self {
            in_flight,
            unheard: self.unheard,
            probing: self.probing,
            now: self.now,
            ready: self.ready,
            received: self.received,
            older: self.older,
            ..Self::new(self.params, 0)
        }
    }

    /// Notes that a message is not sent again, though nothing says that the peer has it.
    fn give_up(&mut self, sent: InFlight) {
        let size = sent.size();
        if let Some(until) = self.counts_until(&sent)
            && let Some(asked) = sent.message.request
        {
            self.unheard.push(Open {
                id: sent.message.id,
                asked,
                size,
                until,
            });
        }
    }

    /// Until when a request counts that nobody acknowledges, if it does once it is given up. One that
    /// never left the device does not.
    fn counts_until(&self, sent: &InFlight) -> Option<Duration> {
        let counts =
            sent.message.request.is_some() && sent.left > 0 && !self.params.free_slot_early;
        counts.then(|| (sent.left_at).saturating_add(self.params.exchange_lifetime()))
    }

    /// Takes that the peer has answered the requests that a response with this token is to, also
    /// those that nobody waits for any more.
    fn note_answered(&mut self, token: &[u8], is_notification: bool) {
        let is_answered = |asked: &Asked| asked.is_answered_by(token, is_notification);
        let is_other = |message: &Outgoing| !message.request.as_ref().is_some_and(is_answered);
        if self.unanswered.iter().any(is_answered) {
            // A late reset of it must not end a later request with the same token.
            self.unconfirmed
                .retain(|(_, request)| request.as_deref() != Some(token));
        }
        self.unanswered.retain(|asked| !is_answered(asked));
        self.waiting.retain(is_other);
        self.in_flight.retain(|sent| is_other(&sent.message));
        let is_open = |open: &Open| !open.is(|_, asked| is_answered(asked));
        self.unheard.retain(is_open);
        self.acknowledged.retain(is_open);
    }

    /// Notes that a request was acknowledged, and that its response is still to come.
    fn note_acknowledged(&mut self, open: Open) {
        let lifetime = self.params.exchange_lifetime();
        self.note_probe(open.size, open.until.saturating_sub(lifetime));
        if self.acknowledged.len() >= self.params.outstanding_limit() {
            // There are fewer that somebody waits for, as this one is another.
            let mut acknowledged = self.acknowledged.iter();
            let oldest = acknowledged.position(|open| !self.is_waited_for(open));
            self.acknowledged.remove(oldest.unwrap_or(0));
        }
        self.acknowledged.push(open);
    }

    /// Notes that the peer had this much of a request that was sent first at this time, and has not
    /// responded to it.
    fn note_probe(&mut self, size: usize, sent_at: Duration) {
        let from = self.probing.until.max(sent_at);
        self.probing.until = from.saturating_add(self.params.time_to_probe(size));
    }

    /// From when on another request may go out after those that the peer has not responded to, if that is
    /// not yet.
    fn probes_at(&self) -> Option<Duration> {
        let lifetime = self.params.exchange_lifetime();
        let at = self.probing.until.checked_sub(lifetime);
        at.filter(|at| *at > self.now)
    }

    fn is_unanswered(&self, token: &[u8]) -> bool {
        self.unanswered.iter().any(|asked| asked.token == token)
    }

    /// Whether the request was not given up.
    fn is_waited_for(&self, open: &Open) -> bool {
        open.is(|_, asked| self.is_unanswered(&asked.token))
    }

    /// Tells the time, as each call that takes it does.
    pub fn note_time(&mut self, now: Duration) {
        self.reuse.note_time(now);
        self.now = self.now.max(now);
        self.unheard.retain(|open| open.until > now);
        (self.elsewhere).retain(|open| open.until().is_none_or(|until| until > now));
        self.spaced.retain(|until| *until > now);
        let mut acknowledged = core::mem::take(&mut self.acknowledged);
        acknowledged.retain(|open| open.until > now || self.is_waited_for(open));
        self.acknowledged = acknowledged;
    }

    /// Takes a datagram from the peer. Gives whether it acknowledges, rejects or answers a request
    /// that was sent and has not ended, so that it is from the one the request went to. A
    /// notification does not.
    pub fn receive(&mut self, datagram: &[u8], now: Duration) -> bool {
        self.note_time(now);
        let Some(&[first, _, id_high, id_low]) = datagram.first_chunk() else {
            return false;
        };
        // An unknown version is ignored (RFC 7252, section 3).
        if first >> 6 != 1 {
            return false;
        }
        let id = u16::from_be_bytes([id_high, id_low]);
        // Before the message is parsed, which allocates several times for each option.
        let few = count_options(datagram).is_some_and(|count| count <= self.params.max_options);
        let packet = few.then(|| Packet::from_bytes(datagram).ok()).flatten();
        // Not checked by coap-lite: an empty message is a header and nothing else (section 4.1).
        let packet = packet.filter(|packet| Kind::of(packet) != Kind::Empty || datagram.len() == 4);
        let Some(packet) = packet else {
            if (first >> 4) & 0b11 == 0 {
                self.reset(id);
            }
            return false;
        };
        if Kind::of(&packet) == Kind::Response {
            // Whatever it answers, the peer responds. An acknowledgement alone, a reset or a request of
            // the peer is no response.
            self.probing.heard += 1;
            self.probing.until = Duration::ZERO;
        }
        match packet.header.get_type() {
            MessageType::Acknowledgement => self.receive_acknowledgement(packet),
            MessageType::Reset => {
                if Kind::of(&packet) != Kind::Empty {
                    return false;
                }
                if let Some(sent) = self.take_in_flight(id) {
                    if sent.message.is_let_go {
                        return false;
                    }
                    if let Some(asked) = &sent.message.request {
                        self.stop_waiting_for(&asked.token);
                    }
                    self.events.push_back(Event::Rejected(id));
                    return sent.message.request.is_some();
                }
                if let Some(request) = self.take_unconfirmed(id) {
                    if let Some(token) = &request {
                        self.stop_waiting_for(token);
                    }
                    self.events.push_back(Event::Rejected(id));
                    return request.is_some();
                }
                self.unheard.retain(|open| !open.is(|of, _| of == id));
                false
            }
            MessageType::Confirmable => self.receive_message(packet, true, now),
            MessageType::NonConfirmable => self.receive_message(packet, false, now),
        }
    }

    /// Sends again what was not acknowledged in time, or gives up on it.
    ///
    /// A call that comes late can miss a retransmission: none is made once the peer may have
    /// forgotten the first (RFC 7252, section 4.2).
    pub fn handle_timeout(&mut self, now: Duration) {
        self.note_time(now);
        let mut given_up = Vec::new();
        for sent in &mut self.in_flight {
            if sent.deadline > now {
                continue;
            }
            let elapsed = now.saturating_sub(sent.first_sent);
            let wait = self.params.max_transmit_wait();
            let is_last = sent.is_last || sent.retransmits >= self.params.max_retransmit;
            if is_last || elapsed >= wait {
                given_up.push(sent.message.id);
                continue;
            }
            sent.retransmits += 1;
            sent.timeout = sent.timeout.saturating_mul(2);
            sent.deadline =
                (self.params).deadline(sent.first_sent, now, sent.timeout, sent.retransmits);
            sent.is_due = elapsed <= self.params.max_transmit_span();
            if sent.is_due {
                sent.last_sent = now;
            }
        }
        for id in given_up {
            if let Some(sent) = self.take_in_flight(id) {
                if !sent.message.is_let_go {
                    if let Some(asked) = &sent.message.request {
                        self.stop_waiting_for(&asked.token);
                    }
                    self.events.push_back(Event::TimedOut(id));
                }
                self.give_up(sent);
            }
        }
        // This can be late.
        self.note_time(now);
    }

    /// Whether a message given to [`send`](Self::send) now goes out at once. Otherwise it waits for
    /// others that are outstanding: see [`Params::nstart`].
    pub fn has_room(&self) -> bool {
        self.waiting() + self.outstanding() < self.params.nstart.max(1)
            && self.probes_at().is_none()
    }

    /// The same for a server and a device in Queue Mode, where a request that was acknowledged is
    /// outstanding until its response comes (LwM2M Transport 1.1, section 6.5). One that never comes
    /// counts until the request was given up, and [`Params::exchange_lifetime`] after it was first
    /// sent.
    #[doc(hidden)]
    pub fn has_room_in_queue_mode(&self) -> bool {
        self.has_room()
            && self.waiting() + self.outstanding() + self.acknowledged.len()
                < self.params.nstart.max(1)
    }

    /// How many messages wait that are confirmable or requests.
    fn waiting(&self) -> usize {
        let waiting = self.waiting.iter();
        waiting
            .filter(|it| it.confirmable || it.request.is_some())
            .count()
    }

    fn outstanding(&self) -> usize {
        let elsewhere = self.elsewhere.iter();
        let elsewhere = elsewhere.filter(|open| open.is_confirmable() && open.until().is_some());
        self.in_flight.len() + self.unheard.len() + elsewhere.count()
    }

    /// The confirmable notifications and responses that are not acknowledged.
    fn responses(&self) -> impl Iterator<Item = &InFlight> {
        (self.in_flight.iter()).filter(|sent| sent.message.request.is_none())
    }

    /// The same elsewhere, with those that are not confirmable and those that wait.
    fn responses_elsewhere(&self) -> impl Iterator<Item = &OpenMessage> {
        self.elsewhere.iter().filter(|open| !open.is_request())
    }

    /// Which of those that wait is to be sent now.
    fn next_to_send(&self) -> Option<usize> {
        let limit = self.params.nstart.max(1);
        let has_room = self.outstanding() < limit;
        let elsewhere = self.responses_elsewhere();
        let elsewhere = elsewhere.filter(|open| open.until().is_some()).count();
        let responses = self.responses().count() + self.spaced.len() + elsewhere;
        self.waiting.iter().position(|message| {
            let is_request = message.request.is_some();
            // A response that has waited for longer goes first on whatever connection it is, and a
            // notification before a request, as it has the values of now.
            let is_ahead = |other: &OpenMessage| match *other {
                OpenMessage::Waiting {
                    is_request: false,
                    confirmable,
                    since,
                } => match is_request {
                    true => confirmable && since == Duration::ZERO && responses < limit,
                    false => since < message.since,
                },
                _ => false,
            };
            (has_room || !message.confirmable)
                && match is_request {
                    true => self.probes_at().is_none(),
                    false => responses < limit,
                }
                && !self.elsewhere.iter().any(is_ahead)
        })
    }

    /// From when on a notification goes out at once (RFC 7641, section 4.5.1) that was due at `due`, so
    /// that its values are to be taken no sooner. One that is confirmable needs the room of a request
    /// too. `None` when that is for the peer to say, or when others are still to be sent. An answer or a
    /// request that waits only counts when it has done so for longer, so that one goes between two
    /// blocks of a large request. A confirmable one that has no room itself is not in the way of one
    /// that is not confirmable.
    #[doc(hidden)]
    pub fn notify_at(&self, confirmable: bool, due: Duration) -> Option<Duration> {
        let limit = self.params.nstart.max(1);
        let after = |until: &mut Vec<Duration>, unknown: usize| {
            // Once this one is over, few enough are left.
            let last = (until.len() + unknown).checked_sub(limit);
            until.sort_unstable();
            let at = last.map_or(Some(Duration::ZERO), |last| until.get(last).copied());
            at.filter(|at| *at < Duration::MAX)
        };
        // A request that waits because the peer does not respond leaves the turn to others.
        let probes = self.probes_at().is_none();
        let ahead = |it: &&Outgoing| it.since <= due && (probes || it.request.is_none());
        let queued = self.waiting.iter().filter(ahead);
        let has_room = self.outstanding() < limit;
        let responses = queued.clone().filter(|it| it.request.is_none());
        let responses = responses.filter(|it| has_room || !it.confirmable).count();
        let elsewhere = self.responses_elsewhere();
        let elsewhere =
            elsewhere.filter(|it| has_room || !it.is_confirmable() || it.until().is_some());
        let elsewhere = elsewhere.filter_map(|open| open.holds_up(due));
        let mut until: Vec<_> = self.spaced.iter().copied().chain(elsewhere).collect();
        let responses = after(&mut until, self.responses().count() + responses)?;
        if !confirmable {
            return Some(responses);
        }
        let elsewhere = self.elsewhere.iter().filter(|open| open.is_confirmable());
        let elsewhere = elsewhere.filter_map(|open| open.holds_up(due));
        let unheard = self.unheard.iter().map(|open| open.until);
        let mut until: Vec<_> = unheard.chain(elsewhere).collect();
        let queued = queued.filter(|it| it.confirmable).count();
        let room = after(&mut until, self.in_flight.len() + queued)?;
        Some(responses.max(room))
    }

    /// Since when the peer has not acknowledged a notification or a response, on whatever connection, or
    /// what leaves no room for one.
    #[doc(hidden)]
    pub fn unacknowledged_since(&self) -> Option<Duration> {
        let elsewhere = self.elsewhere.iter().copied();
        let all = self.unacknowledged().chain(elsewhere).filter_map(|open| {
            let since = match open {
                OpenMessage::Unacknowledged { since, .. } => since,
                _ => return None,
            };
            Some((since, open.is_request()))
        });
        let is_full = all.clone().count() >= self.params.nstart.max(1);
        let all = all.filter(|(_, is_request)| is_full || !is_request);
        all.map(|(since, _)| since).min()
    }

    /// When the first of the requests that were given up, or are outstanding elsewhere, does not count
    /// any more, if there is one, and what the peer has not responded to is within
    /// [`Params::probing_rate`].
    #[doc(hidden)]
    pub fn room_at(&self, in_queue_mode: bool) -> Option<Duration> {
        let acknowledged = self.acknowledged.iter();
        let acknowledged = acknowledged.filter(|open| in_queue_mode && !self.is_waited_for(open));
        let given_up = self.unheard.iter().chain(acknowledged);
        let given_up = given_up.map(|open| open.until);
        let first = given_up.chain(self.confirmable_elsewhere()).min();
        let acknowledged = self.acknowledged.len() * usize::from(in_queue_mode);
        let is_full = self.outstanding() + acknowledged >= self.params.nstart.max(1);
        let probes_at = self.probes_at();
        // Both have to be over.
        first
            .filter(|_| is_full || probes_at.is_none())
            .max(probes_at)
    }

    /// The same, when all there is to do is to wait for that before a message can be sent.
    #[doc(hidden)]
    pub fn waits_until(&self) -> Option<Duration> {
        let waits = self.ready.is_empty() && self.in_flight.is_empty() && !self.waiting.is_empty();
        self.room_at(false).filter(|_| waits)
    }

    /// Whether the request with this token was never sent, as it waits for others.
    #[doc(hidden)]
    pub fn is_waiting(&self, token: &[u8]) -> bool {
        let mut requests = self.waiting.iter().filter_map(|it| it.request.as_ref());
        requests.any(|asked| asked.token == token)
    }

    /// Whether a request is outstanding that has left the device, also if it was given up.
    #[doc(hidden)]
    pub fn has_outstanding(&self, now: Duration) -> bool {
        let mut elsewhere = self.confirmable_elsewhere();
        self.requests_until().any(|until| until > now) || elsewhere.any(|until| until > now)
    }

    /// Until when at most each request counts that is outstanding and has left the device, on whatever
    /// connection to the peer. Not those that are outstanding elsewhere already.
    #[doc(hidden)]
    pub fn requests_until(&self) -> impl Iterator<Item = Duration> {
        let in_flight = self.in_flight.iter();
        (in_flight.filter_map(|sent| self.counts_until(sent)))
            .chain(self.unheard.iter().map(|open| open.until))
    }

    /// Until when those count that are confirmable and outstanding elsewhere.
    fn confirmable_elsewhere(&self) -> impl Iterator<Item = Duration> {
        let elsewhere = self.elsewhere.iter().filter(|open| open.is_confirmable());
        elsewhere.filter_map(OpenMessage::until)
    }

    /// The confirmable messages that are outstanding here, for as long as this connection is there.
    fn unacknowledged(&self) -> impl Iterator<Item = OpenMessage> + Clone {
        let wait = self.params.max_transmit_wait();
        let in_flight = self.in_flight.iter().map(move |sent| {
            let counts_until = self.counts_until(sent);
            // Also a request that has not left yet: it keeps its place, and may leave when it is due.
            let last = match sent.is_last {
                true => sent.deadline,
                false => sent.first_sent.saturating_add(wait),
            };
            OpenMessage::Unacknowledged {
                is_request: sent.message.request.is_some(),
                since: sent.first_sent,
                until: counts_until.unwrap_or(last),
            }
        });
        let unheard = self.unheard.iter();
        in_flight.chain(unheard.map(|open| OpenMessage::request(open.until, &self.params)))
    }

    /// All that others to the same peer may have to wait for.
    #[doc(hidden)]
    pub fn open_messages(&self) -> impl Iterator<Item = OpenMessage> {
        let spaced = self.spaced.iter().copied().map(OpenMessage::Spaced);
        let probes = self.probes_at().is_none();
        let waiting = self.waiting.iter();
        let waiting = waiting.filter(move |it| probes || it.request.is_none());
        let waiting = waiting.map(|it| OpenMessage::Waiting {
            is_request: it.request.is_some(),
            confirmable: it.confirmable,
            since: it.since,
        });
        self.unacknowledged().chain(spaced).chain(waiting)
    }

    /// Takes that these are there on other connections to the same peer, or were on earlier ones.
    #[doc(hidden)]
    pub fn set_elsewhere(&mut self, open: Vec<OpenMessage>) {
        self.elsewhere = open;
    }

    /// What is known of whether the peer responds, for other connections to it.
    #[doc(hidden)]
    pub fn probing(&self) -> Probing {
        self.probing
    }

    /// Takes that this is known of whether the peer responds, from this and other connections.
    #[doc(hidden)]
    pub fn set_probing(&mut self, probing: Probing) {
        self.probing = probing;
    }

    /// Until when at most another request may have to wait for those before.
    #[doc(hidden)]
    pub fn free_by(&self) -> Option<Duration> {
        let here = self.unacknowledged().filter_map(|open| open.until());
        let all = here.chain(self.confirmable_elsewhere());
        all.chain(self.probes_at()).max()
    }

    /// Takes that a datagram that [`poll_transmit`](Self::poll_transmit) has just given could not be
    /// sent, such as without a network. A request of which no transmission has left the device is not
    /// outstanding once it is given up. It is sent again when it is due, as one that was lost is.
    pub fn not_sent(&mut self, datagram: &[u8]) {
        if let Some(sent) = self.transmitted(datagram) {
            sent.left = sent.left.saturating_sub(1);
        }
    }

    /// The confirmable message that this is a transmission of.
    fn transmitted(&mut self, datagram: &[u8]) -> Option<&mut InFlight> {
        let &[first, _, high, low] = datagram.first_chunk()?;
        let id = u16::from_be_bytes([high, low]);
        let mut in_flight = self.in_flight.iter_mut();
        in_flight.find(|sent| (first >> 4) & 0b11 == 0 && sent.message.id == id)
    }

    /// When the request with this token was last sent, while it waits for its acknowledgement.
    #[doc(hidden)]
    pub fn last_sent(&self, token: &[u8]) -> Option<Duration> {
        let mut in_flight = self.in_flight.iter();
        let sent = in_flight.find(|sent| {
            let request = sent.message.request.as_ref();
            request.is_some_and(|asked| asked.token == token)
        });
        sent.map(|sent| sent.last_sent)
    }

    /// Whether no message waits to be sent, or to be acknowledged.
    #[doc(hidden)]
    pub fn is_idle(&self) -> bool {
        self.ready.is_empty() && self.waiting.is_empty() && self.in_flight.is_empty()
    }

    /// When to call [`handle_timeout`](Self::handle_timeout), if nothing happens before.
    pub fn poll_timeout(&self) -> Option<Duration> {
        let wait = self.reuse.wait.map(|at| Duration::from_secs(at.into()));
        let deadlines = self.in_flight.iter().map(|sent| sent.deadline);
        let room = self.room_at(false).filter(|_| self.waiting() > 0);
        let has_responses = self.waiting.iter().any(|it| it.request.is_none());
        let elsewhere = self.responses_elsewhere().filter_map(OpenMessage::until);
        let responses = self.spaced.iter().copied().chain(elsewhere);
        let responses = responses.filter(|_| has_responses);
        deadlines.chain(wait).chain(room).chain(responses).min()
    }

    /// The next datagram to send now.
    pub fn poll_transmit(&mut self, now: Duration) -> Option<Vec<u8>> {
        self.note_time(now);
        let lifetime = self.params.exchange_lifetime();
        if let Some(datagram) = self.ready.pop_front() {
            // The IDs of acknowledgements and resets are the peer's.
            if let Some(&[first, _, high, low]) = datagram.first_chunk()
                && (first >> 4) & 0b11 == 1
            {
                self.reuse
                    .note_sent(u16::from_be_bytes([high, low]), lifetime);
            }
            return Some(datagram);
        }
        let span = self.params.max_transmit_span();
        for sent in &mut self.in_flight {
            // This can be long after `handle_timeout`, and none may leave then (RFC 7252, section 4.2).
            // Others do not count one for long that has never left.
            sent.is_due &= now <= sent.first_sent.saturating_add(span);
        }
        if let Some(sent) = self.in_flight.iter_mut().find(|sent| sent.is_due) {
            sent.is_due = false;
            if sent.left == 0 {
                sent.left_at = now;
            }
            sent.left = sent.left.saturating_add(1);
            return Some(sent.message.datagram.clone());
        }
        let next = self.next_to_send()?;
        let message = self.waiting.remove(next)?;
        // It may have waited for so long that its ID would be next again soon.
        let part = Reuse::part(message.id);
        if part == self.reuse.current
            && part == Reuse::part(self.next_id)
            && message.id >= self.next_id
        {
            self.next_id = message.id.wrapping_add(1);
        }
        self.reuse.note_sent(message.id, lifetime);
        if message.request.is_none() {
            let token = token_of(&message.datagram);
            self.note_newer(token);
        }
        if !message.confirmable {
            match message.request {
                // Nothing will say that it arrived.
                Some(_) => self.note_probe(message.datagram.len(), now),
                None => self.spaced.push(now.saturating_add(SPACING)),
            }
            return Some(message.datagram);
        }
        let datagram = message.datagram.clone();
        let timeout = self.first_timeout();
        self.in_flight.push(InFlight {
            message,
            first_sent: now,
            left: 1,
            left_at: now,
            last_sent: now,
            timeout,
            deadline: self.params.deadline(now, now, timeout, 0),
            retransmits: 0,
            is_due: false,
            is_last: false,
        });
        Some(datagram)
    }

    /// What happened next.
    pub fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    /// Makes the next message ID one that is not in use here or by the caller.
    pub(crate) fn skip_ids(&mut self, used: impl Fn(u16) -> bool) {
        for _ in 0..=u16::MAX {
            self.next_id = self.free_id();
            if !used(self.next_id) {
                return;
            }
            self.next_id = self.next_id.wrapping_add(1);
        }
    }

    /// Gives whether it is of a request that was not given up.
    fn receive_acknowledgement(&mut self, mut packet: Packet) -> bool {
        let id = packet.header.message_id;
        match Kind::of(&packet) {
            Kind::Empty => {
                if let Some(sent) = self.take_in_flight(id) {
                    let is_request = sent.message.request.is_some();
                    let size = sent.size();
                    if let Some(asked) = sent.message.request {
                        self.note_acknowledged(Open {
                            id,
                            asked,
                            size,
                            until: (sent.left_at).saturating_add(self.params.exchange_lifetime()),
                        });
                    }
                    if sent.message.is_let_go {
                        return false;
                    }
                    self.events.push_back(Event::Acknowledged(id));
                    return is_request;
                }
                let mut unheard = self.unheard.iter();
                if let Some(index) = unheard.position(|open| open.is(|of, _| of == id)) {
                    let open = self.unheard.remove(index);
                    self.note_acknowledged(open);
                }
            }
            Kind::Response => {
                let mut in_flight = self.in_flight.iter();
                let sent = in_flight.find(|sent| sent.message.id == id);
                // Both the ID and the token have to match (section 5.3.2).
                let is_right = |asked: &Asked| asked.token == packet.get_token();
                match sent.map(|sent| sent.message.request.as_ref().map(is_right)) {
                    Some(Some(true)) => return self.receive_piggybacked(packet),
                    // What acknowledges a response is taken as empty (section 5.2.2).
                    Some(None) => {
                        self.take_in_flight(id);
                        self.events.push_back(Event::Acknowledged(id));
                    }
                    Some(Some(false)) => {}
                    None if options::check(&mut packet).is_ok() => {
                        let token = packet.get_token();
                        let is_it = |of: u16, asked: &Asked| of == id && asked.token == token;
                        self.unheard.retain(|open| !open.is(is_it));
                    }
                    None => {}
                }
            }
            Kind::Request | Kind::Reserved => {}
        }
        false
    }

    /// Takes the response in the acknowledgement of a request that is in flight.
    fn receive_piggybacked(&mut self, mut packet: Packet) -> bool {
        let Some(sent) = self.take_in_flight(packet.header.message_id) else {
            return false;
        };
        let is_let_go = sent.message.is_let_go;
        if !is_let_go {
            self.stop_waiting_for(packet.get_token());
        }
        let event = match options::check(&mut packet) {
            Ok(()) => Event::Response(packet),
            // Rejecting an acknowledgement is to ignore it (section 4.2), so the request stays
            // outstanding. It is given up, which is allowed at any time: the peer has it, and would
            // only repeat the same answer.
            Err(option) => {
                self.give_up(sent);
                Event::BadOption {
                    response: packet,
                    option,
                    answers: true,
                }
            }
        };
        if !is_let_go {
            self.events.push_back(event);
        }
        !is_let_go
    }

    /// Takes a confirmable or a non-confirmable message. Gives whether it answers a request.
    fn receive_message(&mut self, mut packet: Packet, confirmable: bool, now: Duration) -> bool {
        let id = packet.header.message_id;
        self.received.retain(|received| received.expires > now);
        let mut received = self.received.iter_mut();
        if let Some(repeated) = received.find(|received| received.id == id) {
            // One with no reply yet gets it when the caller responds.
            if confirmable && let Some(reply) = &repeated.reply {
                self.ready.push_back(reply.clone());
                if repeated.observed == Observed::Followed {
                    repeated.observed = Observed::Told;
                    let token = repeated.token.clone();
                    self.events.push_back(Event::Repeated(token));
                }
            }
            return false;
        }
        self.older.retain(|older| older.expires > millis(now));
        if let Some(older) = self.older.iter().find(|older| older.has(id)) {
            let reply = older.reply.filter(|_| confirmable);
            self.ready.extend(reply.map(|kind| empty(kind, id)));
            return false;
        }
        match Kind::of(&packet) {
            Kind::Request => {
                self.remember(&packet, confirmable, None, now);
                self.events.push_back(Event::Request(packet));
            }
            Kind::Response if self.awaits(packet.get_token()) => {
                // Before it is acknowledged: one with a critical option that is not understood is
                // rejected (sections 4.2, 4.3 and 5.4.1).
                let checked = options::check(&mut packet);
                let is_notification = observe::sequence(&packet).is_some();
                let token = packet.get_token();
                let mut unanswered = self.unanswered.iter();
                let answers = unanswered.any(|asked| asked.is_answered_by(token, is_notification));
                match checked {
                    // The response also says that the request arrived (section 5.2.2).
                    Ok(()) => self.note_answered(token, is_notification),
                    // Rejecting is otherwise to ignore, so nothing says so.
                    Err(_) if answers => self.end_request(token, false),
                    Err(_) => {}
                }
                let kind = match checked {
                    Ok(()) => MessageType::Acknowledgement,
                    Err(_) => MessageType::Reset,
                };
                let reply = confirmable.then(|| empty(kind, id));
                self.ready.extend(reply.clone());
                self.remember(&packet, confirmable, reply, now);
                self.events.push_back(match checked {
                    Err(option) => Event::BadOption {
                        response: packet,
                        option,
                        answers,
                    },
                    Ok(()) if answers => Event::Response(packet),
                    Ok(()) => Event::Notification(packet),
                });
                return answers;
            }
            // An empty one is a ping, which a reset answers (section 1.2).
            kind @ (Kind::Response | Kind::Empty | Kind::Reserved) => {
                // It may be to a request that was given up. That had it, and does not count any more.
                if kind == Kind::Response && options::check(&mut packet).is_ok() {
                    let is_notification = observe::sequence(&packet).is_some();
                    self.note_answered(packet.get_token(), is_notification);
                }
                // That of a notification ends the observation, which nothing else may do when none
                // is confirmable (RFC 7641, section 3.6).
                if confirmable || observe::sequence(&packet).is_some() {
                    self.reset(id);
                }
            }
        }
        false
    }

    /// Whether a response with this token is wanted.
    fn awaits(&self, token: &[u8]) -> bool {
        self.is_unanswered(token) || self.expected.iter().any(|expected| expected == token)
    }

    fn remember(
        &mut self,
        packet: &Packet,
        confirmable: bool,
        reply: Option<Vec<u8>>,
        now: Duration,
    ) {
        let lifetime = if confirmable {
            self.params.exchange_lifetime()
        } else {
            self.params.non_lifetime()
        };
        if self.received.len() >= self.params.max_remembered {
            // The response to one that is open needs its record (section 5.2.2).
            let closed = self.received.iter().position(|it| !it.is_open());
            if let Some(oldest) = self.received.remove(closed.unwrap_or(0)) {
                self.note_older(Older::of(&oldest));
            }
        }
        self.received.push_back(Received {
            id: packet.header.message_id,
            is_request: Kind::of(packet) == Kind::Request,
            confirmable,
            token: packet.get_token().to_vec(),
            expires: now.saturating_add(lifetime),
            reply,
            answered: false,
            observed: Observed::No,
        });
    }

    fn note_older(&mut self, next: Older) {
        // That of the peer's last messages is the newest.
        if !self.older.iter_mut().rev().any(|older| older.take(&next)) {
            let limit = self.params.max_remembered.max(1);
            if self.older.len() >= limit.saturating_mul(Older::PER_RECEIVED) {
                self.older.pop_front();
            }
            self.older.push_back(next);
        }
        let ids = |older: &Older| usize::from(older.others()) + 1;
        if self.older.iter().map(ids).sum::<usize>() > self.params.max_remembered_ids
            && let Some(oldest) = self.older.front_mut()
        {
            if oldest.others() == 0 {
                self.older.pop_front();
            } else {
                oldest.first = oldest.first.wrapping_add(1);
            }
        }
    }

    /// Where the record of a request is, while it is remembered.
    fn record(&self, request: &Packet) -> Option<usize> {
        self.received.iter().position(|received| {
            received.id == request.header.message_id && received.token == request.get_token()
        })
    }

    fn reset(&mut self, id: u16) {
        self.ready.push_back(empty(MessageType::Reset, id));
    }

    /// Forgets the message sent with this ID that is not confirmable, and gives the token if it is
    /// a request. `None` when there is no such message.
    fn take_unconfirmed(&mut self, id: u16) -> Option<Option<Vec<u8>>> {
        // The newest, as an ID is used again after a while.
        let index = self.unconfirmed.iter().rposition(|sent| sent.0 == id)?;
        self.unconfirmed.remove(index).map(|(_, request)| request)
    }

    /// Whether an event may still come for the message sent with this ID. There are at most
    /// `max_remembered` such messages that are not confirmable, and `max_outstanding` that are.
    pub(crate) fn is_sent(&self, id: u16) -> bool {
        self.unconfirmed.iter().any(|sent| sent.0 == id)
            || self.waiting.iter().any(|message| message.id == id)
            || self.in_flight.iter().any(|sent| sent.message.id == id)
    }

    fn take_in_flight(&mut self, id: u16) -> Option<InFlight> {
        let index = self
            .in_flight
            .iter()
            .position(|sent| sent.message.id == id)?;
        Some(self.in_flight.remove(index))
    }

    fn stop_waiting_for(&mut self, token: &[u8]) {
        self.unanswered.retain(|asked| asked.token != token);
    }

    /// The next message ID that no outstanding message has. `max_outstanding` leaves some free.
    fn free_id(&self) -> u16 {
        let mut id = self.next_id;
        while self.waiting.iter().any(|message| message.id == id)
            || self.in_flight.iter().any(|sent| sent.message.id == id)
        {
            id = id.wrapping_add(1);
        }
        id
    }

    /// `ack_timeout` and a random part of `ack_random`.
    fn first_timeout(&mut self) -> Duration {
        // Xorshift: it only has to keep devices from sending again all at once.
        self.random ^= self.random << 13;
        self.random ^= self.random >> 17;
        self.random ^= self.random << 5;
        let part = (self.params.ack_random() / 0xFFFF).saturating_mul(self.random >> 16);
        self.params.ack_timeout.saturating_add(part)
    }
}

/// How many options a message has, or `None` when it is malformed (RFC 7252, section 3). Nothing is
/// allocated.
fn count_options(datagram: &[u8]) -> Option<usize> {
    let (&[first, ..], rest) = datagram.split_first_chunk::<4>()?;
    let token_length = usize::from(first & 0xF);
    if token_length > 8 {
        return None;
    }
    let mut rest = rest.get(token_length..)?;
    let mut number = 0u16;
    let mut count = 0;
    while let Some((&first, after)) = rest.split_first() {
        if first == 0xFF {
            // coap-lite does not check that a payload follows the marker.
            return (!after.is_empty()).then_some(count);
        }
        rest = after;
        number = number.checked_add(extended(first >> 4, &mut rest)?)?;
        let length = extended(first & 0xF, &mut rest)?;
        rest = rest.get(usize::from(length)..)?;
        count += 1;
    }
    Some(count)
}

/// The delta or the length of an option, from its 4 bits and what may follow (RFC 7252, section
/// 3.1).
fn extended(bits: u8, rest: &mut &[u8]) -> Option<u16> {
    match bits {
        0..=12 => Some(bits.into()),
        13 => {
            let (&byte, after) = rest.split_first()?;
            *rest = after;
            Some(u16::from(byte) + 13)
        }
        14 => {
            let (&bytes, after) = rest.split_first_chunk()?;
            *rest = after;
            u16::from_be_bytes(bytes).checked_add(269)
        }
        _ => None,
    }
}

/// The token of a message of ours.
fn token_of(datagram: &[u8]) -> &[u8] {
    let length = datagram.first().map_or(0, |first| usize::from(first & 0xF));
    datagram.get(4..4 + length).unwrap_or_default()
}

/// An empty message: a header and nothing else.
fn empty(kind: MessageType, id: u16) -> Vec<u8> {
    let kind = match kind {
        MessageType::Confirmable => 0,
        MessageType::NonConfirmable => 1,
        MessageType::Acknowledgement => 2,
        MessageType::Reset => 3,
    };
    let [high, low] = id.to_be_bytes();
    alloc::vec![1 << 6 | kind << 4, u8::from(MessageClass::Empty), high, low]
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use coap_lite::{RequestType, ResponseType};

    const START: Duration = Duration::from_secs(1000);
    const ACK: u8 = 0x60;
    const RST: u8 = 0x70;
    /// 230 messages a second.
    const SLOWLY: Duration = Duration::from_micros(1_000_000 / 230);

    fn exchanges() -> Exchanges {
        Exchanges::new(Params::default(), 0x1234_5678)
    }

    fn message(kind: MessageType, code: MessageClass, token: &[u8]) -> Packet {
        let mut packet = Packet::new();
        packet.header.set_type(kind);
        packet.header.code = code;
        packet.set_token(token.to_vec());
        packet
    }

    fn request(token: &[u8]) -> Packet {
        let get = MessageClass::Request(RequestType::Get);
        message(MessageType::Confirmable, get, token)
    }

    fn response(kind: MessageType, id: u16, token: &[u8]) -> Packet {
        let content = MessageClass::Response(ResponseType::Content);
        let mut packet = message(kind, content, token);
        packet.header.message_id = id;
        packet.payload = b"value".to_vec();
        packet
    }

    /// Every datagram there is to send.
    fn sent(exchanges: &mut Exchanges, now: Duration) -> Vec<Vec<u8>> {
        core::iter::from_fn(|| exchanges.poll_transmit(now)).collect()
    }

    fn events(exchanges: &mut Exchanges) -> Vec<Event> {
        core::iter::from_fn(|| exchanges.poll_event()).collect()
    }

    fn bytes(packet: &Packet) -> Vec<u8> {
        packet.to_bytes().unwrap()
    }

    fn header(first: u8, id: u16) -> Vec<u8> {
        let [high, low] = id.to_be_bytes();
        vec![first, 0, high, low]
    }

    /// EXCHANGE_LIFETIME.
    const LIFETIME: Duration = Duration::from_secs(247);
    const TICK: Duration = Duration::from_millis(1);

    fn tokens(datagrams: &[Vec<u8>]) -> Vec<Vec<u8>> {
        let packets = datagrams.iter().map(|it| Packet::from_bytes(it).unwrap());
        packets.map(|it| it.get_token().to_vec()).collect()
    }

    /// Goes on until what was sent is given up. Gives when that was.
    fn give_up(exchanges: &mut Exchanges) -> Duration {
        loop {
            let now = exchanges.poll_timeout().unwrap();
            exchanges.handle_timeout(now);
            if events(exchanges)
                .iter()
                .any(|it| matches!(it, Event::TimedOut(_)))
            {
                return now;
            }
            sent(exchanges, now);
        }
    }

    /// With a request that nobody acknowledged and that was given up, and one that waits for it.
    fn given_up() -> (Exchanges, u16, Duration) {
        let mut exchanges = exchanges();
        let id = exchanges.send(request(b"a")).unwrap();
        sent(&mut exchanges, START);
        let now = give_up(&mut exchanges);
        exchanges.send(request(b"b")).unwrap();
        (exchanges, id, now)
    }

    #[test]
    fn a_request_nobody_acknowledged_is_outstanding_for_the_whole_lifetime() {
        let (mut exchanges, _, now) = given_up();
        // The failure is told as early as ever (section 4.8.2).
        assert!(now <= START + Duration::from_secs(93), "{now:?}");
        assert!(!exchanges.has_room());
        assert!(sent(&mut exchanges, now).is_empty());
        assert_eq!(exchanges.poll_timeout(), Some(START + LIFETIME));
        assert_eq!(exchanges.waits_until(), Some(START + LIFETIME));
        exchanges.handle_timeout(START + LIFETIME - TICK);
        assert!(sent(&mut exchanges, START + LIFETIME - TICK).is_empty());
        exchanges.handle_timeout(START + LIFETIME);
        assert_eq!(tokens(&sent(&mut exchanges, START + LIFETIME)), [b"b"]);
    }

    fn first_answer(exchanges: &mut Exchanges, token: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let mut get = request(token);
        get.header.message_id = 7;
        observe::set_action(&mut get, observe::Action::Register);
        exchanges.receive(&bytes(&get), START);
        let mut answer = response(MessageType::Acknowledgement, 7, token);
        observe::set_sequence(&mut answer, 1);
        exchanges.respond(&get, answer).unwrap();
        events(exchanges);
        let answer = sent(exchanges, START).remove(0);
        (bytes(&get), answer)
    }

    #[test]
    fn a_first_answer_does_not_go_out_again_after_a_newer_message_with_its_token() {
        for (token, follows) in [(b"t", true), (b"u", false)] {
            for kind in [MessageType::Confirmable, MessageType::NonConfirmable] {
                let mut exchanges = exchanges();
                let (request, answer) = first_answer(&mut exchanges, b"t");
                exchanges.receive(&request, START);
                assert_eq!(sent(&mut exchanges, START), [&answer[..]]);
                exchanges.send(response(kind, 0, token)).unwrap();
                assert_eq!(sent(&mut exchanges, START).len(), 1);
                for _ in 0..100 {
                    exchanges.receive(&request, START);
                }
                let acknowledgement = header(ACK, 7);
                let expected = if follows { acknowledgement } else { answer };
                assert_eq!(sent(&mut exchanges, START), vec![expected; 100]);
                // It is told of once, however many copies there are.
                let told = follows.then(|| Event::Repeated(b"t".to_vec()));
                assert_eq!(events(&mut exchanges), Vec::from_iter(told));
            }
        }
    }

    #[test]
    fn a_response_that_another_takes_the_place_of_is_not_sent_again() {
        let mut exchanges = exchanges();
        let kind = MessageType::Confirmable;
        let first = exchanges.send(response(kind, 0, b"a")).unwrap();
        assert_eq!(sent(&mut exchanges, START).len(), 1);
        let unsent = exchanges.send(response(kind, 0, b"b")).unwrap();
        exchanges.send(response(kind, 0, b"c")).unwrap();
        assert!(!exchanges.supersede(unsent));
        assert!(exchanges.supersede(first));
        // The next waits until the time for the acknowledgement is over.
        assert_eq!(sent(&mut exchanges, START), [[0u8; 0]; 0]);
        let end = exchanges.poll_timeout().unwrap();
        assert!(end <= START + Duration::from_secs(3), "{end:?}");
        let open: Vec<_> = exchanges.open_messages().map(|it| it.until()).collect();
        assert_eq!(open, [Some(end), None]);
        exchanges.handle_timeout(end);
        assert_eq!(events(&mut exchanges), [Event::TimedOut(first)]);
        assert_eq!(tokens(&sent(&mut exchanges, end)), [b"c"]);
        // Nor is there anything to do for one that is not there, or is a request.
        assert!(!exchanges.supersede(first));
        let request = exchanges.send(request(b"r")).unwrap();
        assert!(!exchanges.supersede(request));
    }

    #[test]
    fn a_forgotten_request_is_outstanding_too_if_it_was_sent() {
        for was_sent in [false, true] {
            let mut exchanges = exchanges();
            exchanges.send(request(b"a")).unwrap();
            if was_sent {
                sent(&mut exchanges, START);
            }
            exchanges.forget(b"a");
            exchanges.send(request(b"b")).unwrap();
            assert_eq!(sent(&mut exchanges, START).len(), usize::from(!was_sent));
            let later = START + LIFETIME;
            assert_eq!(sent(&mut exchanges, later).len(), usize::from(was_sent));
        }
    }

    #[test]
    fn a_forgotten_request_is_not_outstanding_if_it_never_left_the_device() {
        let mut exchanges = exchanges();
        exchanges.send(request(b"a")).unwrap();
        let [datagram] = &sent(&mut exchanges, START)[..] else {
            panic!("one datagram");
        };
        exchanges.not_sent(datagram);
        assert!(!exchanges.has_outstanding(START));
        // One that is on its way holds up others also then: it is sent again.
        exchanges.send(request(b"b")).unwrap();
        assert!(sent(&mut exchanges, START).is_empty());
        exchanges.forget(b"a");
        assert_eq!(tokens(&sent(&mut exchanges, START)), [b"b"]);
    }

    #[test]
    fn a_request_is_outstanding_from_its_first_transmission_that_left() {
        let mut exchanges = exchanges();
        exchanges.send(request(b"a")).unwrap();
        let first = sent(&mut exchanges, START);
        exchanges.not_sent(&first[0]);
        let again = exchanges.poll_timeout().unwrap();
        exchanges.handle_timeout(again);
        assert_eq!(sent(&mut exchanges, again).len(), 1);
        exchanges.forget(b"a");
        exchanges.send(request(b"b")).unwrap();
        assert_eq!(exchanges.poll_timeout(), Some(again + LIFETIME));
    }

    #[test]
    fn what_is_outstanding_elsewhere_holds_up_a_message() {
        let mut exchanges = exchanges();
        let until = START + TICK;
        let elsewhere = OpenMessage::request(until, &Params::default());
        exchanges.set_elsewhere(vec![elsewhere]);
        exchanges.send(request(b"a")).unwrap();
        assert!(sent(&mut exchanges, START).is_empty());
        assert_eq!(exchanges.poll_timeout(), Some(until));
        exchanges.handle_timeout(until);
        assert_eq!(tokens(&sent(&mut exchanges, until)), [b"a"]);
    }

    #[test]
    fn only_reads_are_sent_again_to_a_device_that_has_registered_anew() {
        let of = |method| {
            message(
                MessageType::Confirmable,
                MessageClass::Request(method),
                b"a",
            )
        };
        let mut observe = of(RequestType::Get);
        observe.add_option(crate::coap::CoapOption::Observe, Vec::new());
        for (request, goes_on) in [
            (of(RequestType::Get), true),
            (of(RequestType::Fetch), true),
            (observe, false),
            (of(RequestType::Put), false),
            (of(RequestType::Post), false),
        ] {
            let mut exchanges = exchanges();
            exchanges.send(request.clone()).unwrap();
            sent(&mut exchanges, START);
            exchanges.let_go(b"a");
            exchanges.keep_reads();
            assert_eq!(exchanges.poll_timeout().is_some(), goes_on, "{request:?}");
            assert!(exchanges.has_outstanding(START));

            // Also when it was just about to be sent again.
            let mut exchanges = self::exchanges();
            exchanges.send(request.clone()).unwrap();
            sent(&mut exchanges, START);
            let again = exchanges.poll_timeout().unwrap();
            exchanges.handle_timeout(again);
            exchanges.let_go(b"a");
            exchanges.keep_reads();
            let sent = sent(&mut exchanges, again);
            assert_eq!(sent.len(), usize::from(goes_on), "{request:?}");
        }
    }

    #[test]
    fn a_request_that_never_left_is_not_sent_after_the_end_of_its_client() {
        let params = Params {
            nstart: 2,
            ..Params::default()
        };
        let mut exchanges = Exchanges::new(params, 0);
        exchanges.send(request(b"a")).unwrap();
        exchanges.send(request(b"b")).unwrap();
        let datagrams = sent(&mut exchanges, START);
        exchanges.not_sent(&datagrams[1]);
        let mut exchanges = exchanges.into_unheard();
        // Both would have been sent again by then (section 4.8).
        let later = START + Duration::from_secs(3);
        exchanges.handle_timeout(later);
        assert_eq!(tokens(&sent(&mut exchanges, later)), [b"a"]);
    }

    #[test]
    fn nothing_that_waits_to_be_sent_again_outlives_its_request() {
        let params = Params {
            nstart: 2,
            ..Params::default()
        };
        let mut exchanges = Exchanges::new(params, 0);
        exchanges.send(request(b"a")).unwrap();
        exchanges.send(request(b"b")).unwrap();
        let datagrams = sent(&mut exchanges, START);
        exchanges.not_sent(&datagrams[1]);
        // Both are due, and then the client ends.
        let later = START + Duration::from_secs(3);
        exchanges.handle_timeout(later);
        let mut exchanges = exchanges.into_unheard();
        assert_eq!(exchanges.open_messages().count(), 1);
        assert_eq!(tokens(&sent(&mut exchanges, later)), [b"a"]);
    }

    #[test]
    fn a_request_that_was_acknowledged_is_not_sent_again_even_if_that_was_due() {
        let mut exchanges = exchanges();
        let id = exchanges.send(request(b"a")).unwrap();
        sent(&mut exchanges, START);
        let again = exchanges.poll_timeout().unwrap();
        exchanges.handle_timeout(again);
        let mut acknowledgement = message(MessageType::Acknowledgement, MessageClass::Empty, b"");
        acknowledgement.header.message_id = id;
        assert!(exchanges.receive(&bytes(&acknowledgement), again));
        assert!(sent(&mut exchanges, again).is_empty());
    }

    #[test]
    fn what_shows_that_the_peer_had_it_ends_a_request_that_was_given_up() {
        let empty = MessageClass::Empty;
        let to = |kind, id| {
            let mut packet = message(kind, empty, b"");
            packet.header.message_id = id;
            packet
        };
        for case in 0..5 {
            let (mut exchanges, id, now) = given_up();
            let late = match case {
                0 => to(MessageType::Acknowledgement, id),
                1 => to(MessageType::Reset, id),
                2 => response(MessageType::Acknowledgement, id, b"a"),
                3 => response(MessageType::Confirmable, 9, b"a"),
                _ => response(MessageType::NonConfirmable, 9, b"a"),
            };
            assert!(!exchanges.receive(&bytes(&late), now));
            assert!(events(&mut exchanges).is_empty());
            let next = sent(&mut exchanges, now);
            assert_eq!(tokens(&next).last().unwrap(), b"b", "case {case}");
        }
    }

    #[test]
    fn nothing_else_of_the_peer_ends_a_request_that_was_given_up() {
        let mut other = message(MessageType::Acknowledgement, MessageClass::Empty, b"");
        for case in 0..5 {
            let (mut exchanges, id, now) = given_up();
            other.header.message_id = id.wrapping_add(1);
            let other = match case {
                0 => other.clone(),
                1 => request(b"x"),
                2 => response(MessageType::Confirmable, 9, b"x"),
                3 => response(MessageType::Acknowledgement, id, b"x"),
                _ => with_critical(response(MessageType::Confirmable, 9, b"a")),
            };
            exchanges.receive(&bytes(&other), now);
            let sent = sent(&mut exchanges, now);
            assert!(!tokens(&sent).contains(&b"b".to_vec()), "case {case}");
        }
    }

    #[test]
    fn a_notification_is_outstanding_until_it_is_given_up() {
        // RFC 7641, section 4.5.1.
        let mut exchanges = exchanges();
        let notification = response(MessageType::Confirmable, 0, b"n");
        exchanges.send(notification).unwrap();
        sent(&mut exchanges, START);
        exchanges.send(request(b"b")).unwrap();
        let now = give_up(&mut exchanges);
        assert_eq!(tokens(&sent(&mut exchanges, now)), [b"b"]);
    }

    /// A notification of an observation with this token.
    fn notification(kind: MessageType, token: &[u8]) -> Packet {
        let mut packet = response(kind, 0, token);
        packet.add_option(crate::coap::CoapOption::Observe, vec![1]);
        packet
    }

    #[test]
    fn one_that_is_not_confirmable_is_outstanding_for_3_seconds() {
        // RFC 7641, section 4.5.1.
        for next in [MessageType::Confirmable, MessageType::NonConfirmable] {
            let mut exchanges = exchanges();
            let first = notification(MessageType::NonConfirmable, b"a");
            exchanges.send(first).unwrap();
            exchanges.send(notification(next, b"b")).unwrap();
            assert_eq!(tokens(&sent(&mut exchanges, START)), [b"a"]);
            let over = START + SPACING;
            assert_eq!(exchanges.poll_timeout(), Some(over));
            assert!(sent(&mut exchanges, over - TICK).is_empty());
            exchanges.handle_timeout(over);
            assert_eq!(tokens(&sent(&mut exchanges, over)), [b"b"]);
        }
    }

    #[test]
    fn a_notification_waits_for_a_response_that_is_not_acknowledged() {
        let mut exchanges = exchanges();
        let id = (exchanges.send(response(MessageType::Confirmable, 0, b"a"))).unwrap();
        sent(&mut exchanges, START);
        assert_eq!(exchanges.unacknowledged_since(), Some(START));
        let next = notification(MessageType::NonConfirmable, b"b");
        exchanges.send(next).unwrap();
        assert!(sent(&mut exchanges, START).is_empty());
        let mut empty = message(MessageType::Acknowledgement, MessageClass::Empty, b"");
        empty.header.message_id = id;
        exchanges.receive(&bytes(&empty), START);
        assert_eq!(tokens(&sent(&mut exchanges, START)), [b"b"]);
        assert_eq!(exchanges.unacknowledged_since(), None);
        assert_eq!(exchanges.notify_at(false, START), Some(START + SPACING));
    }

    #[test]
    fn requests_and_notifications_that_are_not_confirmable_do_not_wait_for_each_other() {
        let of = || notification(MessageType::NonConfirmable, b"n");
        for (first, second) in [(of(), request(b"r")), (request(b"r"), of())] {
            let mut exchanges = exchanges();
            exchanges.send(first).unwrap();
            assert_eq!(sent(&mut exchanges, START).len(), 1);
            exchanges.send(second).unwrap();
            assert_eq!(sent(&mut exchanges, START).len(), 1);
        }
        // One that waits is not in the way of what comes after it.
        let mut exchanges = exchanges();
        for packet in [of(), of(), request(b"r")] {
            exchanges.send(packet).unwrap();
        }
        assert_eq!(tokens(&sent(&mut exchanges, START)), [b"n", b"r"]);
    }

    #[test]
    fn a_notification_has_no_turn_while_another_waits_to_be_sent() {
        for kind in [MessageType::Confirmable, MessageType::NonConfirmable] {
            let mut exchanges = exchanges();
            assert_eq!(exchanges.notify_at(false, START), Some(Duration::ZERO));
            exchanges.send(notification(kind, b"n")).unwrap();
            assert_eq!(exchanges.notify_at(false, START), None);
            assert_eq!(exchanges.notify_at(true, START), None);
        }
    }

    #[test]
    fn a_confirmable_notification_has_no_turn_while_a_request_counts() {
        let (mut exchanges, id, now) = given_up();
        // One request waits for it. It goes before what is due since then, and not before the rest.
        assert_eq!(exchanges.notify_at(true, now), None);
        let over = Some(START + LIFETIME);
        assert_eq!(exchanges.notify_at(true, START), over);
        exchanges.forget(b"b");
        assert_eq!(exchanges.notify_at(true, START), Some(START + LIFETIME));
        assert_eq!(exchanges.notify_at(false, START), Some(Duration::ZERO));
        assert_eq!(exchanges.unacknowledged_since(), Some(START));
        let mut empty = message(MessageType::Acknowledgement, MessageClass::Empty, b"");
        empty.header.message_id = id;
        exchanges.receive(&bytes(&empty), now);
        assert_eq!(exchanges.notify_at(true, START), Some(Duration::ZERO));
        assert_eq!(exchanges.unacknowledged_since(), None);
    }

    #[test]
    fn notifications_that_wait_have_a_limit() {
        let mut exchanges = exchanges();
        let next = || notification(MessageType::NonConfirmable, b"n");
        let sent = (0..1000).take_while(|_| exchanges.send(next()).is_ok());
        assert_eq!(sent.count(), Params::default().outstanding_limit());
    }

    /// Answers a request to observe that is not confirmable.
    fn answer_first(exchanges: &mut Exchanges, id: u16, token: &[u8]) -> u16 {
        let mut request = request(token);
        request.header.message_id = id;
        request.header.set_type(MessageType::NonConfirmable);
        exchanges.receive(&bytes(&request), START);
        let mut answer = notification(MessageType::NonConfirmable, token);
        answer.payload = vec![1];
        let id = exchanges.respond(&request, answer).unwrap();
        id.expect("it has a message of its own")
    }

    /// Answers a request that was acknowledged before.
    fn answer_late(exchanges: &mut Exchanges) {
        let request = request(b"l");
        exchanges.receive(&bytes(&request), START);
        exchanges.acknowledge(&request);
        let answer = response(MessageType::Confirmable, 0, b"l");
        exchanges.respond(&request, answer).unwrap();
        // What acknowledges the request.
        exchanges.ready.clear();
    }

    fn empty_to(id: u16) -> Vec<u8> {
        let mut empty = message(MessageType::Acknowledgement, MessageClass::Empty, b"");
        empty.header.message_id = id;
        bytes(&empty)
    }

    #[test]
    fn a_notification_goes_before_the_answers_that_wait() {
        let mut exchanges = exchanges();
        answer_late(&mut exchanges);
        exchanges
            .send(notification(MessageType::NonConfirmable, b"n"))
            .unwrap();
        assert_eq!(tokens(&sent(&mut exchanges, START)), [b"n"]);
    }

    #[test]
    fn the_responses_that_wait_are_dropped_and_the_requests_not() {
        let mut exchanges = exchanges();
        let id = answer_first(&mut exchanges, 1, b"a");
        exchanges.send(request(b"r")).unwrap();
        assert_eq!(exchanges.drop_responses(), [id]);
        assert_eq!(tokens(&sent(&mut exchanges, START)), [b"r"]);
    }

    #[test]
    fn a_response_can_leave_in_the_acknowledgement_or_when_a_notification_can() {
        for (kind, is_acknowledged, expected) in [
            (MessageType::Confirmable, false, Some(Duration::ZERO)),
            (MessageType::Confirmable, true, Some(START + SPACING)),
            (MessageType::NonConfirmable, false, Some(START + SPACING)),
        ] {
            let mut exchanges = exchanges();
            answer_first(&mut exchanges, 1, b"a");
            sent(&mut exchanges, START);
            let mut request = request(b"b");
            request.header.message_id = 2;
            request.header.set_type(kind);
            exchanges.receive(&bytes(&request), START);
            if is_acknowledged {
                exchanges.acknowledge(&request);
            }
            assert_eq!(exchanges.respond_at(&request), expected);
            // Nothing else answers it then, and the same message is not another request.
            exchanges.respond_later(&request);
            let answer = notification(kind, b"b");
            let again = exchanges.respond(&request, answer);
            assert_eq!(again, Err(SendError::Answered));
            while exchanges.poll_event().is_some() {}
            exchanges.receive(&bytes(&request), START);
            assert_eq!(exchanges.poll_event(), None);
        }
    }

    #[test]
    fn the_message_that_has_waited_for_longest_goes_first_on_whatever_connection() {
        let waiting = |is_request, confirmable, since| OpenMessage::Waiting {
            is_request,
            confirmable,
            since,
        };
        for (since, is_first) in [
            (Duration::ZERO, false),
            (START - TICK, false),
            (START, true),
            (START + TICK, true),
        ] {
            let mut exchanges = exchanges();
            answer_late(&mut exchanges);
            exchanges.set_elsewhere(vec![waiting(false, false, since)]);
            assert_eq!(sent(&mut exchanges, START).len(), usize::from(is_first));
        }
        // A notification that was due before leaves behind an answer here too.
        let mut after = exchanges();
        after.note_time(START + TICK);
        answer_late(&mut after);
        assert_eq!(after.notify_at(false, START), Some(Duration::ZERO));
        assert_eq!(after.notify_at(false, START + TICK), None);
        // A request waits for a notification that needs the same room, as that has the values of now.
        for (confirmable, is_first) in [(true, false), (false, true)] {
            let mut exchanges = exchanges();
            exchanges.send(request(b"r")).unwrap();
            exchanges.set_elsewhere(vec![waiting(false, confirmable, Duration::ZERO)]);
            assert_eq!(sent(&mut exchanges, START).len(), usize::from(is_first));
        }
        // A notification that was due before leaves the answers and requests elsewhere behind.
        let mut exchanges = exchanges();
        exchanges.set_elsewhere(vec![waiting(false, true, START)]);
        assert_eq!(exchanges.notify_at(true, START), None);
        assert_eq!(
            exchanges.notify_at(true, START - TICK),
            Some(Duration::ZERO)
        );
    }

    #[test]
    fn a_response_that_has_no_room_is_not_in_the_way_of_one_that_is_not_confirmable() {
        let elsewhere = OpenMessage::Waiting {
            is_request: false,
            confirmable: true,
            since: START - TICK,
        };
        let params = Params::default();
        let request_elsewhere = OpenMessage::request(START + LIFETIME, &params);
        for has_room in [true, false] {
            let mut open = vec![elsewhere];
            open.extend((!has_room).then_some(request_elsewhere));
            let mut exchanges = exchanges();
            exchanges.set_elsewhere(open.clone());
            let at = exchanges.notify_at(false, START);
            assert_eq!(at, (!has_room).then_some(Duration::ZERO));

            // The same for one here.
            let mut exchanges = self::exchanges();
            answer_late(&mut exchanges);
            exchanges.set_elsewhere(open[1..].to_vec());
            assert_eq!(exchanges.notify_at(false, START + TICK), at);
        }
    }

    #[test]
    fn an_answer_without_observe_that_is_not_confirmable_does_not_count() {
        let mut exchanges = exchanges();
        let plain = || {
            let code = MessageClass::Response(ResponseType::Content);
            message(MessageType::NonConfirmable, code, b"a")
        };
        for packet in [
            plain(),
            plain(),
            notification(MessageType::NonConfirmable, b"n"),
            plain(),
        ] {
            exchanges.send(packet).unwrap();
            assert_eq!(sent(&mut exchanges, START).len(), 1);
        }
    }

    #[test]
    fn an_answer_that_waits_for_a_notification_elsewhere_says_until_when() {
        let mut exchanges = exchanges();
        let until = START + SPACING;
        exchanges.set_elsewhere(vec![OpenMessage::Spaced(until)]);
        answer_first(&mut exchanges, 1, b"a");
        assert!(sent(&mut exchanges, START).is_empty());
        assert_eq!(exchanges.poll_timeout(), Some(until));
        exchanges.handle_timeout(until);
        assert_eq!(tokens(&sent(&mut exchanges, until)), [b"a"]);
    }

    #[test]
    fn requests_that_leave_no_room_together_are_in_the_way_of_a_notification() {
        let params = Params {
            nstart: 2,
            ..Params::default()
        };
        let mut exchanges = Exchanges::new(params, 1);
        let id = exchanges.send(request(b"r")).unwrap();
        sent(&mut exchanges, START);
        assert_eq!(exchanges.unacknowledged_since(), None);
        let until = START - TICK + params.exchange_lifetime();
        exchanges.set_elsewhere(vec![OpenMessage::request(until, &params)]);
        assert_eq!(exchanges.unacknowledged_since(), Some(START - TICK));
        assert_eq!(exchanges.notify_at(true, START), Some(until));
        exchanges.receive(&empty_to(id), START);
        assert_eq!(exchanges.unacknowledged_since(), None);
        assert_eq!(exchanges.notify_at(true, START), Some(Duration::ZERO));
    }

    #[test]
    fn a_request_that_is_let_go_is_sent_again_until_the_peer_has_it() {
        let mut exchanges = exchanges();
        let id = exchanges.send(request(b"a")).unwrap();
        let first = sent(&mut exchanges, START);
        exchanges.let_go(b"a");
        exchanges.send(request(b"b")).unwrap();
        let again = exchanges.poll_timeout().unwrap();
        exchanges.handle_timeout(again);
        assert_eq!(sent(&mut exchanges, again), first);
        let answer = response(MessageType::Acknowledgement, id, b"a");
        assert!(!exchanges.receive(&bytes(&answer), again));
        assert!(events(&mut exchanges).is_empty());
        assert_eq!(tokens(&sent(&mut exchanges, again)), [b"b"]);
    }

    #[test]
    fn a_request_in_queue_mode_is_outstanding_until_it_is_answered() {
        let acknowledged = || {
            let mut exchanges = exchanges();
            let id = exchanges.send(request(b"a")).unwrap();
            sent(&mut exchanges, START);
            let mut empty = message(MessageType::Acknowledgement, MessageClass::Empty, b"");
            empty.header.message_id = id;
            exchanges.receive(&bytes(&empty), START);
            assert!(exchanges.has_room() && !exchanges.has_room_in_queue_mode());
            exchanges
        };
        let mut answered = acknowledged();
        let answer = response(MessageType::Confirmable, 9, b"a");
        answered.receive(&bytes(&answer), START);
        assert!(answered.has_room_in_queue_mode());

        // As long as the caller waits for it, and at least for the lifetime.
        let mut forgotten = acknowledged();
        forgotten.note_time(START + LIFETIME);
        assert!(!forgotten.has_room_in_queue_mode());
        forgotten.forget(b"a");
        forgotten.note_time(START + LIFETIME);
        assert!(forgotten.has_room_in_queue_mode());
        let mut forgotten = acknowledged();
        forgotten.forget(b"a");
        assert!(!forgotten.has_room_in_queue_mode());
        assert_eq!(forgotten.room_at(true), Some(START + LIFETIME));
        assert_eq!(forgotten.room_at(false), None);
        let answer = response(MessageType::Confirmable, 9, b"a");
        forgotten.receive(&bytes(&answer), START);
        assert!(forgotten.has_room_in_queue_mode());
    }

    #[test]
    fn a_request_that_was_given_up_makes_room_at_once_when_that_is_asked_for() {
        let params = Params {
            free_slot_early: true,
            ..Params::default()
        };
        let mut exchanges = Exchanges::new(params, 0x1234_5678);
        exchanges.send(request(b"a")).unwrap();
        sent(&mut exchanges, START);
        exchanges.send(request(b"b")).unwrap();
        let now = give_up(&mut exchanges);
        assert_eq!(tokens(&sent(&mut exchanges, now)), [b"b"]);
        exchanges.send(request(b"c")).unwrap();
        exchanges.forget(b"b");
        assert_eq!(tokens(&sent(&mut exchanges, now)), [b"c"]);
    }

    /// How many bytes go in this time to a peer that acknowledges each request and responds to none, when
    /// there is always another to send.
    fn probed(params: Params, kind: MessageType, size: usize, time: Duration) -> usize {
        let mut exchanges = Exchanges::new(params, 1);
        let (mut now, mut total) = (START, 0);
        for token in 0_u16.. {
            if now > START + time {
                break;
            }
            let mut packet = request(&token.to_be_bytes());
            packet.header.set_type(kind);
            packet.payload = vec![0; size];
            if exchanges.has_room() {
                exchanges.send(packet).unwrap();
            }
            for datagram in sent(&mut exchanges, now) {
                exchanges.forget(&token.to_be_bytes());
                total += datagram.len();
                let packet = Packet::from_bytes(&datagram).unwrap();
                exchanges.receive(&header(ACK, packet.header.message_id), now);
            }
            events(&mut exchanges);
            now = exchanges.room_at(false).unwrap_or(now + TICK);
            exchanges.handle_timeout(now);
        }
        total
    }

    #[test]
    fn a_peer_that_does_not_respond_gets_a_byte_a_second() {
        let hour = Duration::from_secs(3600);
        for kind in [MessageType::Confirmable, MessageType::NonConfirmable] {
            for size in [1, 40, 1000] {
                let bytes = probed(Params::default(), kind, size, hour);
                // What comes first may be as much as in 247 seconds, and one more.
                assert!(bytes <= 3600 + 247 + size + 20, "{size}: {bytes}");
                assert!(bytes >= 3600 - size, "{size}: {bytes}");
            }
        }
        // None at all would be no request ever again.
        for (probing_rate, least, most) in [(0, 2600, 4900), (10, 35_000, 40_000)] {
            let params = Params {
                probing_rate,
                ..Params::default()
            };
            let bytes = probed(params, MessageType::Confirmable, 1000, hour);
            assert!((least..most).contains(&bytes), "{probing_rate}: {bytes}");
        }
    }

    #[test]
    fn the_greatest_rate_holds_up_a_request_for_no_longer_than_a_microsecond() {
        let params = Params {
            probing_rate: u32::MAX,
            ..Params::default()
        };
        let mut exchanges = Exchanges::new(params, 1);
        for step in 0..10_u8 {
            let now = START + TICK * step.into();
            exchanges.send(request(&[step])).unwrap();
            let [datagram] = &sent(&mut exchanges, now)[..] else {
                panic!("one request");
            };
            let id = Packet::from_bytes(datagram).unwrap().header.message_id;
            exchanges.receive(&header(ACK, id), now);
        }
    }

    /// With requests of 1000 bytes that the peer has and does not respond to, so that the next waits.
    fn probing() -> Exchanges {
        let mut exchanges = exchanges();
        let mut large = request(b"a");
        large.payload = vec![0; 1000];
        let id = exchanges.send(large).unwrap();
        sent(&mut exchanges, START);
        exchanges.receive(&header(ACK, id), START);
        events(&mut exchanges);
        exchanges
    }

    #[test]
    fn only_a_response_says_that_the_peer_responds() {
        let get = MessageClass::Request(RequestType::Get);
        let later = START + TICK;
        let late = response(MessageType::Confirmable, 9, b"a");
        let unknown = response(MessageType::NonConfirmable, 9, b"x");
        for (message, responds) in [
            (bytes(&late), true),
            // The device may have forgotten its request.
            (bytes(&unknown), true),
            (bytes(&message(MessageType::Confirmable, get, b"r")), false),
            (header(0x40, 9), false),
            (header(RST, 9), false),
            (header(ACK, 9), false),
        ] {
            let mut exchanges = probing();
            assert!(!exchanges.has_room());
            exchanges.send(request(b"b")).unwrap();
            exchanges.receive(&message, later);
            let went = sent(&mut exchanges, later);
            let went = tokens(&went).contains(&b"b".to_vec());
            assert_eq!(went, responds, "{message:x?}");
            if !responds {
                let at = exchanges.poll_timeout().unwrap();
                // 1005 bytes, of which 247 count as sent before.
                assert!(at > START + Duration::from_secs(750), "{at:?}");
                assert!(at < START + Duration::from_secs(770), "{at:?}");
                exchanges.handle_timeout(at);
                assert_eq!(tokens(&sent(&mut exchanges, at)), [b"b"]);
            }
        }
    }

    #[test]
    fn a_response_counts_also_when_nobody_waits_for_it_any_more() {
        let mut exchanges = probing();
        exchanges.forget(b"a");
        exchanges.receive(&bytes(&response(MessageType::Confirmable, 9, b"a")), START);
        assert!(exchanges.has_room());
    }

    #[test]
    fn a_peer_that_does_not_respond_still_gets_responses_and_notifications() {
        for kind in [MessageType::Confirmable, MessageType::NonConfirmable] {
            let mut exchanges = probing();
            exchanges.send(request(b"b")).unwrap();
            assert_eq!(exchanges.notify_at(true, START), Some(Duration::ZERO));
            exchanges.send(notification(kind, b"n")).unwrap();
            assert_eq!(tokens(&sent(&mut exchanges, START)), [b"n"]);
        }
        let mut exchanges = probing();
        let mut asked = request(b"r");
        asked.header.message_id = 7;
        exchanges.receive(&bytes(&asked), START);
        let answer = response(MessageType::Acknowledgement, 7, b"r");
        exchanges.respond(&asked, answer).unwrap();
        assert_eq!(tokens(&sent(&mut exchanges, START)), [b"r"]);
    }

    #[test]
    fn each_transmission_of_a_request_counts_for_a_peer_that_does_not_respond() {
        let mut exchanges = exchanges();
        let mut large = request(b"a");
        large.payload = vec![0; 1000];
        let id = exchanges.send(large).unwrap();
        sent(&mut exchanges, START);
        let again = exchanges.poll_timeout().unwrap();
        exchanges.handle_timeout(again);
        assert_eq!(sent(&mut exchanges, again).len(), 1);
        exchanges.receive(&header(ACK, id), again);
        let until = exchanges.room_at(false).unwrap();
        assert!(until > START + Duration::from_secs(1750), "{until:?}");
    }

    #[test]
    fn what_another_connection_knows_of_the_peer_is_taken() {
        let known = probing();
        let mut exchanges = exchanges();
        exchanges.send(request(b"b")).unwrap();
        exchanges.set_probing(known.probing());
        assert!(sent(&mut exchanges, START).is_empty());
        // The one that has heard more knows better, though that has ended sooner.
        let mut heard = probing();
        heard.receive(&bytes(&response(MessageType::Confirmable, 9, b"a")), START);
        assert!(heard.probing() > known.probing());
        exchanges.set_probing(heard.probing());
        assert_eq!(tokens(&sent(&mut exchanges, START)), [b"b"]);
    }

    #[test]
    fn the_lifetimes_are_the_ones_of_the_rfc() {
        // Section 4.8.2.
        let params = Params::default();
        assert_eq!(params.max_transmit_span(), Duration::from_secs(45));
        assert_eq!(params.exchange_lifetime(), Duration::from_secs(247));
        assert_eq!(params.non_lifetime(), Duration::from_secs(145));
    }

    #[test]
    fn a_request_and_its_response_cross_between_two_peers() {
        let (mut client, mut server) = (exchanges(), Exchanges::new(Params::default(), 7));
        client.send(request(b"tk")).unwrap();
        for datagram in sent(&mut client, START) {
            server.receive(&datagram, START);
        }
        let [Event::Request(received)] = &events(&mut server)[..] else {
            panic!("no request");
        };
        let answer = response(MessageType::NonConfirmable, 0, b"");
        assert_eq!(server.respond(received, answer), Ok(None));
        for datagram in sent(&mut server, START) {
            client.receive(&datagram, START);
        }
        let [Event::Response(received)] = &events(&mut client)[..] else {
            panic!("no response");
        };
        assert_eq!(received.payload, b"value");
        assert_eq!(client.poll_timeout(), None);
    }

    #[test]
    fn an_unacknowledged_message_is_sent_again_at_twice_the_interval_then_given_up() {
        let mut exchanges = exchanges();
        let id = exchanges.send(request(b"a")).unwrap();
        let first = sent(&mut exchanges, START);
        let mut now = START;
        let mut waits = vec![];
        for _ in 0..4 {
            let deadline = exchanges.poll_timeout().unwrap();
            // Nothing happens before the deadline.
            exchanges.handle_timeout(deadline - Duration::from_nanos(1));
            assert!(sent(&mut exchanges, now).is_empty());
            waits.push(deadline - now);
            now = deadline;
            exchanges.handle_timeout(now);
            assert_eq!(sent(&mut exchanges, now), first);
        }
        assert!((Duration::from_secs(2)..=Duration::from_secs(3)).contains(&waits[0]));
        assert!(waits.windows(2).all(|pair| pair[1] == pair[0] * 2));

        now = exchanges.poll_timeout().unwrap();
        exchanges.handle_timeout(now);
        assert!(sent(&mut exchanges, now).is_empty());
        assert_eq!(events(&mut exchanges), [Event::TimedOut(id)]);
        assert_eq!(exchanges.poll_timeout(), None);
        // The token is free again.
        assert!(exchanges.send(request(b"a")).is_ok());
    }

    #[test]
    fn one_confirmable_message_is_in_flight_at_a_time() {
        let mut exchanges = exchanges();
        assert!(exchanges.has_room());
        let first = exchanges.send(request(b"a")).unwrap();
        assert!(!exchanges.has_room());
        let second = exchanges.send(request(b"b")).unwrap();
        assert_ne!(first, second);
        assert_eq!(sent(&mut exchanges, START).len(), 1);
        exchanges.receive(&header(ACK, first), START);
        assert_eq!(events(&mut exchanges), [Event::Acknowledged(first)]);
        assert!(!exchanges.has_room());
        assert_eq!(sent(&mut exchanges, START).len(), 1);
        exchanges.receive(&header(ACK, second), START);
        assert!(exchanges.has_room());
    }

    #[test]
    fn a_separate_response_is_acknowledged_each_time_and_given_once() {
        let mut exchanges = exchanges();
        let id = exchanges.send(request(b"a")).unwrap();
        sent(&mut exchanges, START);
        assert!(exchanges.receive(&header(ACK, id), START));
        assert!(!exchanges.receive(&header(ACK, id), START));
        let separate = response(MessageType::Confirmable, 9, b"a");
        for is_first in [true, false] {
            // The repeated one can be an old copy, so it does not tell who sent it.
            assert_eq!(exchanges.receive(&bytes(&separate), START), is_first);
            assert_eq!(sent(&mut exchanges, START), [header(ACK, 9)]);
        }
        assert_eq!(
            events(&mut exchanges),
            [Event::Acknowledged(id), Event::Response(separate)]
        );
    }

    #[test]
    fn an_empty_acknowledgement_that_has_more_than_a_header_does_not_count() {
        let mut exchanges = exchanges();
        let id = exchanges.send(request(b"a")).unwrap();
        sent(&mut exchanges, START);
        // With a token, an option and a payload.
        for (first, more) in [(0x61, &b"a"[..]), (0x60, &[0x00]), (0x60, &[0xFF, 1])] {
            let datagram = [&[first, 0], &id.to_be_bytes()[..], more].concat();
            assert!(!exchanges.receive(&datagram, START), "{datagram:?}");
        }
        assert!(events(&mut exchanges).is_empty());
        assert!(sent(&mut exchanges, START).is_empty());
        assert!(exchanges.receive(&header(ACK, id), START));
    }

    #[test]
    fn a_separate_response_stands_in_for_a_lost_acknowledgement() {
        let mut exchanges = exchanges();
        exchanges.send(request(b"a")).unwrap();
        sent(&mut exchanges, START);
        let separate = response(MessageType::NonConfirmable, 9, b"a");
        exchanges.receive(&bytes(&separate), START);
        assert_eq!(events(&mut exchanges), [Event::Response(separate)]);
        assert_eq!(exchanges.poll_timeout(), None);
    }

    /// One that has to be understood, and is not.
    const CRITICAL: u16 = 65001;

    fn with_critical(mut packet: Packet) -> Packet {
        packet.add_option(coap_lite::CoapOption::from(CRITICAL), vec![1]);
        packet
    }

    fn bad(response: Packet, answers: bool) -> Event {
        Event::BadOption {
            response,
            option: CRITICAL,
            answers,
        }
    }

    #[test]
    fn a_response_with_a_critical_option_that_is_not_understood_is_rejected() {
        for (kind, reply) in [
            (MessageType::Confirmable, Some(RST)),
            (MessageType::NonConfirmable, None),
        ] {
            for is_acknowledged in [true, false] {
                let mut exchanges = exchanges();
                let id = exchanges.send(request(b"a")).unwrap();
                sent(&mut exchanges, START);
                if is_acknowledged {
                    exchanges.receive(&header(ACK, id), START);
                    assert_eq!(events(&mut exchanges), [Event::Acknowledged(id)]);
                }
                let separate = with_critical(response(kind, 9, b"a"));
                for is_first in [true, false] {
                    assert_eq!(exchanges.receive(&bytes(&separate), START), is_first);
                    let replies: Vec<_> = reply.iter().map(|kind| header(*kind, 9)).collect();
                    assert_eq!(sent(&mut exchanges, START), replies);
                }
                assert_eq!(events(&mut exchanges), [bad(separate, true)]);
                // Nothing is sent again, and the token is free.
                assert_eq!(exchanges.poll_timeout(), None);
                assert!(exchanges.send(request(b"a")).is_ok());
            }
        }
    }

    #[test]
    fn an_acknowledgement_with_a_response_that_is_not_understood_ends_the_request() {
        let mut exchanges = exchanges();
        let id = exchanges.send(request(b"a")).unwrap();
        sent(&mut exchanges, START);
        exchanges.send(request(b"b")).unwrap();
        let answer = with_critical(response(MessageType::Acknowledgement, id, b"a"));
        assert!(exchanges.receive(&bytes(&answer), START));
        assert!(!exchanges.receive(&bytes(&answer), START));
        assert_eq!(events(&mut exchanges), [bad(answer, true)]);
        // No reset. It was rejected, so it acknowledged nothing (section 4.2).
        assert!(sent(&mut exchanges, START + LIFETIME - TICK).is_empty());
        let next = sent(&mut exchanges, START + LIFETIME);
        let next: Vec<_> = next
            .iter()
            .map(|it| Packet::from_bytes(it).unwrap())
            .collect();
        assert_eq!(next.len(), 1);
        assert_eq!(next[0].get_token(), b"b");
    }

    #[test]
    fn a_notification_with_a_critical_option_that_is_not_understood_is_rejected() {
        for (kind, reply) in [
            (MessageType::Confirmable, Some(RST)),
            (MessageType::NonConfirmable, None),
        ] {
            let mut exchanges = exchanges();
            exchanges.expect(b"a");
            let notification = with_critical(response(kind, 9, b"a"));
            for _ in 0..2 {
                exchanges.receive(&bytes(&notification), START);
                let replies: Vec<_> = reply.iter().map(|kind| header(*kind, 9)).collect();
                assert_eq!(sent(&mut exchanges, START), replies);
            }
            assert_eq!(events(&mut exchanges), [bad(notification, false)]);
        }
    }

    #[test]
    fn a_response_that_matches_no_request_is_rejected() {
        let mut exchanges = exchanges();
        let id = exchanges.send(request(b"a")).unwrap();
        sent(&mut exchanges, START);
        // The right ID with the wrong token, and the right token with the wrong ID.
        exchanges.receive(
            &bytes(&response(MessageType::Acknowledgement, id, b"b")),
            START,
        );
        let other = id.wrapping_add(1);
        exchanges.receive(
            &bytes(&response(MessageType::Acknowledgement, other, b"a")),
            START,
        );
        exchanges.receive(
            &bytes(&response(MessageType::NonConfirmable, 8, b"b")),
            START,
        );
        assert!(sent(&mut exchanges, START).is_empty());
        exchanges.receive(&bytes(&response(MessageType::Confirmable, 9, b"b")), START);
        assert_eq!(sent(&mut exchanges, START), [header(RST, 9)]);
        assert!(events(&mut exchanges).is_empty());
        assert!(exchanges.poll_timeout().is_some());
    }

    #[test]
    fn a_repeated_request_gets_the_same_reply_until_its_lifetime_ends() {
        let mut exchanges = exchanges();
        let request = request(b"a");
        exchanges.receive(&bytes(&request), START);
        // Repeated before there is a reply.
        exchanges.receive(&bytes(&request), START);
        assert_eq!(events(&mut exchanges), [Event::Request(request.clone())]);
        assert!(sent(&mut exchanges, START).is_empty());

        let answer = response(MessageType::NonConfirmable, 0, b"");
        exchanges.respond(&request, answer).unwrap();
        let reply = sent(&mut exchanges, START);
        assert_eq!(reply.len(), 1);
        let last = START + Duration::from_secs(246);
        exchanges.receive(&bytes(&request), last);
        assert_eq!(sent(&mut exchanges, last), reply);
        assert!(events(&mut exchanges).is_empty());

        // The ID may now be of another request.
        let later = START + Duration::from_secs(247);
        exchanges.receive(&bytes(&request), later);
        assert_eq!(events(&mut exchanges), [Event::Request(request)]);
    }

    #[test]
    fn an_ignored_request_is_new_when_it_is_repeated() {
        let mut exchanges = exchanges();
        let request = request(b"a");
        for _ in 0..2 {
            exchanges.receive(&bytes(&request), START);
            assert_eq!(events(&mut exchanges), [Event::Request(request.clone())]);
            exchanges.ignore(&request);
            assert!(sent(&mut exchanges, START).is_empty());
        }
    }

    #[test]
    fn the_longest_wait_for_an_acknowledgement_is_the_rfcs() {
        let wait = Params::default().max_transmit_wait();
        assert_eq!(wait, Duration::from_secs(93));
    }

    #[test]
    fn a_response_after_an_acknowledgement_goes_in_a_message_of_its_own() {
        let mut exchanges = exchanges();
        let request = request(b"a");
        exchanges.receive(&bytes(&request), START);
        exchanges.acknowledge(&request);
        exchanges.acknowledge(&request);
        assert_eq!(sent(&mut exchanges, START), [header(ACK, 0)]);

        let answer = response(MessageType::NonConfirmable, 0, b"");
        let id = exchanges.respond(&request, answer).unwrap().unwrap();
        let datagram = sent(&mut exchanges, START).remove(0);
        let packet = Packet::from_bytes(&datagram).unwrap();
        assert_eq!(packet, response(MessageType::Confirmable, id, b"a"));
        // It is of no request that was sent.
        assert!(!exchanges.receive(&header(ACK, id), START));
        assert_eq!(events(&mut exchanges)[1..], [Event::Acknowledged(id)]);
    }

    #[test]
    fn a_non_confirmable_request_gets_a_non_confirmable_response() {
        let mut exchanges = exchanges();
        let mut request = request(b"a");
        request.header.set_type(MessageType::NonConfirmable);
        exchanges.receive(&bytes(&request), START);
        exchanges.acknowledge(&request);
        assert!(sent(&mut exchanges, START).is_empty());
        let answer = response(MessageType::Confirmable, 0, b"");
        let id = exchanges.respond(&request, answer).unwrap().unwrap();
        let datagram = sent(&mut exchanges, START).remove(0);
        let packet = Packet::from_bytes(&datagram).unwrap();
        assert_eq!(packet, response(MessageType::NonConfirmable, id, b"a"));
        assert_eq!(exchanges.poll_timeout(), None);
    }

    #[test]
    fn a_reset_ends_the_request() {
        let mut exchanges = exchanges();
        let id = exchanges.send(request(b"a")).unwrap();
        sent(&mut exchanges, START);
        exchanges.receive(&header(RST, id.wrapping_add(1)), START);
        assert!(events(&mut exchanges).is_empty());
        exchanges.receive(&header(RST, id), START);
        assert_eq!(events(&mut exchanges), [Event::Rejected(id)]);
        assert_eq!(exchanges.poll_timeout(), None);
        assert!(exchanges.send(request(b"a")).is_ok());
    }

    #[test]
    fn a_ping_and_what_cannot_be_read_are_reset_when_confirmable() {
        for (datagram, reset) in [
            // A ping.
            (vec![0x40, 0, 0, 5], true),
            // An empty message with more than a header.
            (vec![0x40, 0, 0, 5, 0xFF, 1], true),
            // A token length of 9, an option cut short, and a reserved code.
            (vec![0x49, 1, 0, 5, 1, 2, 3, 4, 5, 6, 7, 8, 9], true),
            (vec![0x40, 1, 0, 5, 0xB4, b'r'], true),
            (vec![0x40, 0x20, 0, 5], true),
            // The reserved delta, and the reserved length of an option.
            (vec![0x40, 1, 0, 5, 0xF1, b'r'], true),
            (vec![0x40, 1, 0, 5, 0xBF, b'r'], true),
            // A payload marker with no payload, with and without an option before it.
            (vec![0x40, 1, 0, 5, 0xFF], true),
            (vec![0x40, 1, 0, 5, 0xB1, b'r', 0xFF], true),
            // The same, non-confirmable or an acknowledgement.
            (vec![0x50, 0, 0, 5], false),
            (vec![0x50, 1, 0, 5, 0xB4, b'r'], false),
            (vec![0x60, 1, 0, 5, 0xB4, b'r'], false),
            // Another version, and less than a header.
            (vec![0x80, 0, 0, 5], false),
            (vec![0x40, 0, 0], false),
            (vec![], false),
        ] {
            let mut exchanges = exchanges();
            exchanges.receive(&datagram, START);
            let expected = if reset { vec![header(RST, 5)] } else { vec![] };
            assert_eq!(sent(&mut exchanges, START), expected, "{datagram:02x?}");
            assert!(events(&mut exchanges).is_empty());
        }
    }

    /// RFC 7252, section 4.2.
    #[test]
    fn nothing_is_sent_for_an_acknowledgement_or_a_reset() {
        let mut exchanges = exchanges();
        let id = exchanges.send(request(b"a")).unwrap();
        sent(&mut exchanges, START);
        let [high, low] = id.to_be_bytes();
        for first in [ACK, RST] {
            for (code, rest) in [
                // A request, a reserved code, and a response, each with the token of the request and
                // with none.
                (1, &[][..]),
                (0x20, &[]),
                (0x45, &[]),
                (1, b"a"),
                (0x20, b"a"),
                // Those that cannot be read: an option cut short, and a marker with no payload.
                (0x45, &[0xB4, b'r']),
                (0x45, &[0xFF]),
            ] {
                let length = if rest == b"a" { 1 } else { 0 };
                let mut datagram = vec![first | length, code, high, low];
                datagram.extend(rest);
                exchanges.receive(&datagram, START);
                assert!(sent(&mut exchanges, START).is_empty(), "{datagram:02x?}");
                assert!(events(&mut exchanges).is_empty(), "{datagram:02x?}");
            }
            // One that is to nothing that was sent.
            exchanges.receive(&header(first, id.wrapping_add(1)), START);
            assert!(sent(&mut exchanges, START).is_empty());
        }
        // The request still waits.
        exchanges.receive(&header(ACK, id), START);
        assert_eq!(events(&mut exchanges), [Event::Acknowledged(id)]);
    }

    /// RFC 7252, section 4.2: that the peer has the response does not say that it has the
    /// acknowledgement of its request.
    #[test]
    fn a_request_is_acknowledged_again_also_once_its_response_was() {
        let mut exchanges = exchanges();
        let request = request(b"a");
        exchanges.receive(&bytes(&request), START);
        exchanges.acknowledge(&request);
        let answer = response(MessageType::Confirmable, 0, b"");
        let id = exchanges.respond(&request, answer).unwrap().unwrap();
        assert_eq!(sent(&mut exchanges, START).len(), 2);
        exchanges.receive(&header(ACK, id), START);
        exchanges.receive(&bytes(&request), START);
        assert_eq!(sent(&mut exchanges, START), [header(ACK, 0)]);
    }

    /// RFC 7252, section 5.2.3.
    #[test]
    fn a_response_may_be_confirmable_or_not_whatever_the_request_was() {
        let kinds = [MessageType::Confirmable, MessageType::NonConfirmable];
        for of_request in kinds {
            for of_response in kinds {
                let mut exchanges = exchanges();
                let mut request = request(b"a");
                request.header.set_type(of_request);
                exchanges.send(request).unwrap();
                sent(&mut exchanges, START);
                let answer = response(of_response, 9, b"a");
                exchanges.receive(&bytes(&answer), START);
                assert_eq!(events(&mut exchanges), [Event::Response(answer)]);
                let expected = match of_response {
                    MessageType::Confirmable => vec![header(ACK, 9)],
                    _ => vec![],
                };
                assert_eq!(sent(&mut exchanges, START), expected);
            }
        }
    }

    #[test]
    fn a_token_or_an_option_may_end_in_the_byte_of_the_marker() {
        for datagram in [
            &[0x41, 1, 0, 5, 0xFF][..],
            &[0x40, 1, 0, 5, 0xB1, 0xFF],
            &[0x40, 1, 0, 0xFF],
            &[0x40, 2, 0, 5, 0xFF, 0xFF],
            &[0x40, 2, 0, 5, 0xFF, b'a', 0xFF],
        ] {
            let mut exchanges = exchanges();
            exchanges.receive(datagram, START);
            assert!(matches!(events(&mut exchanges)[..], [Event::Request(_)]));
        }
    }

    #[test]
    fn a_reset_that_is_not_empty_is_ignored() {
        let mut exchanges = exchanges();
        let id = exchanges.send(request(b"a")).unwrap();
        sent(&mut exchanges, START);
        exchanges.receive(&bytes(&response(MessageType::Reset, id, b"a")), START);
        assert!(events(&mut exchanges).is_empty());
        assert!(exchanges.poll_timeout().is_some());
    }

    #[test]
    fn a_reset_ends_a_non_confirmable_request_or_notification() {
        let mut exchanges = exchanges();
        let mut execute = request(b"a");
        execute.header.set_type(MessageType::NonConfirmable);
        let execute_id = exchanges.send(execute).unwrap();
        let notify_id = exchanges
            .send(response(MessageType::NonConfirmable, 0, b"n"))
            .unwrap();
        for id in [execute_id, notify_id] {
            exchanges.receive(&header(RST, id), START);
            exchanges.receive(&header(RST, id), START);
            assert_eq!(events(&mut exchanges), [Event::Rejected(id)]);
        }
        assert!(exchanges.send(request(b"a")).is_ok());
    }

    #[test]
    fn every_message_has_an_id_of_its_own() {
        let mut exchanges = exchanges();
        let mut ids = vec![];
        for _ in 0..100 {
            let id = exchanges.send(request(b"a")).unwrap();
            sent(&mut exchanges, START);
            exchanges.receive(
                &bytes(&response(MessageType::Acknowledgement, id, b"a")),
                START,
            );
            assert!(!ids.contains(&id));
            ids.push(id);
        }
    }

    #[test]
    fn an_id_in_use_is_skipped_when_the_ids_come_round() {
        let mut exchanges = exchanges();
        let used = exchanges.send(request(b"a")).unwrap();
        exchanges.next_id = used;
        assert_eq!(exchanges.send(request(b"b")), Ok(used.wrapping_add(1)));
        sent(&mut exchanges, START);
        exchanges.next_id = used;
        assert_eq!(exchanges.send(request(b"c")), Ok(used.wrapping_add(2)));
    }

    #[test]
    fn ids_come_round_while_messages_wait() {
        let mut exchanges = exchanges();
        let in_flight = exchanges.send(request(b"a")).unwrap();
        assert_eq!(sent(&mut exchanges, START).len(), 1);
        let waiting = exchanges.send(request(b"b")).unwrap();
        // One transmission, so that both wait all the time (RFC 7252, section 4.4).
        let mut now = START;
        for expected in 0..150_000u32 {
            now += SLOWLY;
            // Two of each round are in use.
            let expected = (u32::from(waiting) + 1 + expected % 0xFFFE) as u16;
            let notification = response(MessageType::NonConfirmable, 0, b"n");
            assert_eq!(exchanges.send(notification), Ok(expected));
            assert_eq!(sent(&mut exchanges, now).len(), 1);
        }
        assert_eq!(exchanges.unconfirmed.len(), 64);
        // A reset is for the last message with the ID, and there is no other.
        let last = exchanges.unconfirmed.back().unwrap().0;
        for _ in 0..2 {
            exchanges.receive(&header(RST, last), now);
        }
        assert_eq!(events(&mut exchanges), [Event::Rejected(last)]);

        for (id, token) in [(in_flight, b"a"), (waiting, b"b")] {
            let answer = response(MessageType::Acknowledgement, id, token);
            assert!(exchanges.receive(&bytes(&answer), now));
            assert_eq!(events(&mut exchanges), [Event::Response(answer)]);
            sent(&mut exchanges, now);
        }
        assert!(exchanges.is_idle());
    }

    /// Has a message that is not confirmable sent. Gives its ID.
    fn notify(exchanges: &mut Exchanges, now: Duration) -> Result<u16, SendError> {
        let id = exchanges.send(response(MessageType::NonConfirmable, 0, b"n"))?;
        assert_eq!(sent(exchanges, now).len(), 1);
        Ok(id)
    }

    #[test]
    fn no_id_is_used_again_too_soon() {
        let lifetime = Params::default().exchange_lifetime();
        for interval in [Duration::ZERO, Duration::from_micros(700), SLOWLY] {
            let mut exchanges = exchanges();
            let mut last = vec![None; 1 << 16];
            let mut now = START + Duration::from_millis(999);
            let mut refused = 0;
            for _ in 0..300_000 {
                now += interval;
                exchanges.note_time(now);
                let id = match notify(&mut exchanges, now) {
                    Ok(id) => id,
                    Err(error) => {
                        assert_eq!(error, SendError::TooFast);
                        refused += 1;
                        // An acknowledgement has the ID of the peer.
                        let mut asked = request(b"r");
                        asked.header.message_id = refused;
                        exchanges.receive(&bytes(&asked), now);
                        let answer = response(MessageType::Acknowledgement, 0, b"");
                        assert_eq!(exchanges.respond(&asked, answer), Ok(None));
                        sent(&mut exchanges, now);
                        // It says when to go on.
                        let at = exchanges.poll_timeout().unwrap();
                        assert!(at > now && at <= now + lifetime + Duration::from_secs(2));
                        now = at;
                        exchanges.handle_timeout(now);
                        notify(&mut exchanges, now).unwrap()
                    }
                };
                assert_eq!(exchanges.poll_timeout(), None);
                let before = last[usize::from(id)].replace(now);
                assert!(before.is_none_or(|before| now - before >= lifetime));
            }
            assert_eq!(refused > 0, interval < SLOWLY);
        }
    }

    /// Answers a request that is not confirmable. Gives the ID of the answer.
    fn answer(exchanges: &mut Exchanges, count: u16, now: Duration) -> Result<u16, SendError> {
        let mut asked = message(
            MessageType::NonConfirmable,
            MessageClass::Request(RequestType::Get),
            b"r",
        );
        asked.header.message_id = count;
        exchanges.receive(&bytes(&asked), now);
        assert_eq!(events(exchanges), [Event::Request(asked.clone())]);
        let content = response(MessageType::Acknowledgement, 0, b"");
        let id = exchanges.respond(&asked, content)?.unwrap();
        assert_eq!(sent(exchanges, now).len(), 1);
        Ok(id)
    }

    #[test]
    fn answers_do_not_use_up_the_ids_of_other_messages() {
        for first in [0, 1, 0x1234, 0x1FFF, 0xFFFF] {
            let mut exchanges = Exchanges::new(Params::default(), first << 16);
            let mut count = 0u16;
            while answer(&mut exchanges, count, START).is_ok() {
                count += 1;
            }
            assert!(count >= 5 << 13, "{count}");
            // Nothing waits for a time at which there may be more.
            assert_eq!(exchanges.poll_timeout(), None);
            // One to a confirmable request is not among them.
            let mut asked = request(b"later");
            asked.header.message_id = count + 2;
            exchanges.receive(&bytes(&asked), START);
            assert_eq!(events(&mut exchanges), [Event::Request(asked.clone())]);
            exchanges.acknowledge(&asked);
            let content = response(MessageType::Acknowledgement, 0, b"");
            assert!(matches!(exchanges.respond(&asked, content), Ok(Some(_))));
            sent(&mut exchanges, START);
            for _ in 1..2 << 13 {
                notify(&mut exchanges, START).unwrap();
            }
            let refused = answer(&mut exchanges, count + 1, START);
            assert_eq!(refused, Err(SendError::TooFast));
        }
    }

    #[test]
    fn a_peer_that_never_stops_asking_leaves_ids_for_other_messages() {
        let lifetime = Params::default().exchange_lifetime();
        let mut exchanges = exchanges();
        let mut last = vec![None; 1 << 16];
        let (mut answered, mut asked) = (0, 0u16);
        let end = START + 8 * lifetime;
        let mut now = START;
        while now < end {
            // 60 a second of our own, and 360 requests, whose IDs come round again once they may.
            now += Duration::from_micros(1_000_000 / 60);
            let mut ids = vec![notify(&mut exchanges, now).unwrap()];
            for _ in 0..6 {
                asked = asked.wrapping_add(1);
                ids.extend(answer(&mut exchanges, asked, now));
            }
            answered += ids.len() - 1;
            for id in ids {
                let before = last[usize::from(id)].replace(now);
                assert!(before.is_none_or(|before| now - before >= lifetime));
            }
        }
        // It does not go without answers either.
        assert!(answered > 8 * 24_000, "{answered}");
    }

    #[test]
    fn many_messages_at_once_are_sent_after_a_pause() {
        let lifetime = Params::default().exchange_lifetime();
        let mut exchanges = exchanges();
        let mut now = START;
        for _ in 0..5 {
            for _ in 0..7 << 13 {
                notify(&mut exchanges, now).unwrap();
            }
            now += lifetime + Duration::from_secs(2);
            exchanges.note_time(now);
        }
    }

    #[test]
    fn the_time_of_an_id_counts_from_when_its_message_is_sent() {
        let mut exchanges = exchanges();
        // The last of its eighth, so that no other tells a later time for it.
        exchanges.next_id = 0x1FFF;
        exchanges.note_time(START);
        exchanges
            .send(response(MessageType::NonConfirmable, 0, b"n"))
            .unwrap();
        let now = START + Duration::from_secs(200);
        assert_eq!(sent(&mut exchanges, now).len(), 1);
        for _ in 0..7 << 13 {
            notify(&mut exchanges, now).unwrap();
        }
        assert_eq!(notify(&mut exchanges, now), Err(SendError::TooFast));
        let at = exchanges.poll_timeout().unwrap();
        assert!(at >= now + Params::default().exchange_lifetime());
    }

    #[test]
    fn an_id_is_not_used_again_too_soon_after_its_message_waited() {
        let lifetime = Params::default().exchange_lifetime();
        // How far the next ID is from that of the message that waited, when that is sent.
        for ahead in [1, 100, 5_000, 20_000] {
            let mut exchanges = exchanges();
            let mut now = START;
            let first = exchanges.send(request(b"a")).unwrap();
            sent(&mut exchanges, now);
            let waiting = exchanges.send(request(b"b")).unwrap();
            let is_near = (0..70_000).any(|_| {
                now += SLOWLY;
                notify(&mut exchanges, now).unwrap();
                exchanges.next_id == waiting.wrapping_sub(ahead)
            });
            assert!(is_near);
            exchanges.receive(&header(ACK, first), now);
            assert_eq!(sent(&mut exchanges, now).len(), 1);
            let sent_at = now;
            exchanges.receive(&header(ACK, waiting), now);
            let again = (0..200_000).any(|_| {
                now += SLOWLY;
                exchanges.note_time(now);
                notify(&mut exchanges, now) == Ok(waiting)
            });
            assert!(again);
            assert!(now - sent_at >= lifetime, "{ahead}");
        }
    }

    #[test]
    fn each_request_is_new_when_the_ids_of_the_peer_come_round() {
        // Every ID is remembered for its lifetime, and used again soon after that.
        let params = Params {
            max_remembered: usize::MAX,
            ..Params::default()
        };
        let mut exchanges = Exchanges::new(params, 7);
        let interval = params.exchange_lifetime() / 100;
        let mut now = START;
        let mut most = 0;
        for count in 0..140_000u32 {
            now += interval;
            // Only the last 200 IDs, so that they come round often, and pass 65535.
            let mut request = request(&count.to_be_bytes());
            request.header.message_id = (0xFF9C + count % 200) as u16;
            exchanges.receive(&bytes(&request), now);
            assert_eq!(events(&mut exchanges), [Event::Request(request.clone())]);
            let answer = response(MessageType::Acknowledgement, 0, b"");
            exchanges.respond(&request, answer).unwrap();
            let reply = sent(&mut exchanges, now);
            // One that is repeated is answered as before, and not given again.
            exchanges.receive(&bytes(&request), now);
            assert_eq!(sent(&mut exchanges, now), reply);
            assert!(events(&mut exchanges).is_empty());
            most = most.max(exchanges.received.len());
        }
        assert_eq!(most, 100);
    }

    #[test]
    fn the_first_wait_is_random() {
        let mut waits: Vec<_> = (1..50)
            .map(|seed| {
                let mut exchanges = Exchanges::new(Params::default(), seed << 20);
                exchanges.send(request(b"a")).unwrap();
                sent(&mut exchanges, START);
                exchanges.poll_timeout().unwrap()
            })
            .collect();
        waits.dedup();
        assert!(waits.len() > 40);
    }

    #[test]
    fn a_response_stops_being_sent_at_an_acknowledgement_with_a_code() {
        let mut exchanges = exchanges();
        let request = request(b"a");
        exchanges.receive(&bytes(&request), START);
        exchanges.acknowledge(&request);
        let answer = response(MessageType::Confirmable, 0, b"");
        let id = exchanges.respond(&request, answer).unwrap().unwrap();
        sent(&mut exchanges, START);
        exchanges.receive(
            &bytes(&response(MessageType::Acknowledgement, id, b"x")),
            START,
        );
        assert_eq!(events(&mut exchanges)[1..], [Event::Acknowledged(id)]);
        assert_eq!(exchanges.poll_timeout(), None);
    }

    #[test]
    fn a_request_is_answered_once() {
        for kind in [MessageType::Confirmable, MessageType::NonConfirmable] {
            for acknowledge in [false, true] {
                let mut exchanges = exchanges();
                let mut request = request(b"a");
                request.header.set_type(kind);
                exchanges.receive(&bytes(&request), START);
                if acknowledge {
                    exchanges.acknowledge(&request);
                }
                let answer = response(MessageType::Confirmable, 0, b"");
                exchanges.respond(&request, answer.clone()).unwrap();
                let again = exchanges.respond(&request, answer);
                assert_eq!(again, Err(SendError::Answered));
            }
        }
    }

    #[test]
    fn a_timer_that_is_a_little_late_loses_no_retransmission() {
        for ack_random_percent in [0, 50] {
            for seed in 0..200 {
                let params = Params {
                    ack_random_percent,
                    ..Params::default()
                };
                let mut exchanges = Exchanges::new(params, seed << 20);
                exchanges.send(request(b"a")).unwrap();
                sent(&mut exchanges, START);
                let mut retransmits = vec![];
                while let Some(deadline) = exchanges.poll_timeout() {
                    let now = deadline + Duration::from_millis(100);
                    exchanges.handle_timeout(now);
                    retransmits.extend(sent(&mut exchanges, now).iter().map(|_| now));
                }
                assert_eq!(retransmits.len(), 4);
                assert!(retransmits[3] - START <= params.max_transmit_span());
            }
        }
    }

    #[test]
    fn the_limits_hold_at_their_extremes() {
        let params = Params {
            nstart: 0,
            max_outstanding: usize::MAX,
            max_remembered: 2,
            // Its last wait is longer than MAX_LATENCY.
            max_retransmit: 8,
            ..Params::default()
        };
        assert_eq!(params.outstanding_limit(), 32_768);
        assert_eq!(params.exchange_lifetime(), params.max_transmit_wait());
        let mut exchanges = Exchanges::new(params, 1);
        exchanges.send(request(b"a")).unwrap();
        assert_eq!(sent(&mut exchanges, START).len(), 1);
        for _ in 0..5 {
            let notification = response(MessageType::NonConfirmable, 0, b"n");
            exchanges.send(notification).unwrap();
        }
        assert_eq!(exchanges.unconfirmed.len(), 2);
    }

    #[test]
    fn retransmissions_are_never_closer_than_the_acknowledgement_timeout() {
        for max_retransmit in 1..=4 {
            for ack_random_percent in [0, 10, 50] {
                let params = Params {
                    max_retransmit,
                    ack_random_percent,
                    ..Params::default()
                };
                // How late the first call is, up to past the last retransmission.
                for late in (0..50_000).step_by(100).map(Duration::from_millis) {
                    let mut exchanges = Exchanges::new(params, 1);
                    exchanges.send(request(b"a")).unwrap();
                    sent(&mut exchanges, START);
                    let mut last = START;
                    let mut now = exchanges.poll_timeout().unwrap() + late;
                    loop {
                        exchanges.handle_timeout(now);
                        if !sent(&mut exchanges, now).is_empty() {
                            assert!(now - last >= params.ack_timeout, "{params:?} {late:?}");
                            last = now;
                        }
                        let Some(deadline) = exchanges.poll_timeout() else {
                            break;
                        };
                        assert!(deadline > now);
                        now = deadline;
                    }
                }
            }
        }
    }

    #[test]
    fn a_reset_of_a_forgotten_request_does_not_end_the_next_with_its_token() {
        let mut exchanges = exchanges();
        let mut execute = request(b"a");
        execute.header.set_type(MessageType::NonConfirmable);
        let old = exchanges.send(execute).unwrap();
        exchanges.forget(b"a");
        exchanges.send(request(b"a")).unwrap();
        exchanges.receive(&header(RST, old), START);
        assert!(events(&mut exchanges).is_empty());
        let answer = response(MessageType::NonConfirmable, 9, b"a");
        exchanges.receive(&bytes(&answer), START);
        assert_eq!(events(&mut exchanges), [Event::Response(answer)]);
    }

    #[test]
    fn nothing_is_sent_again_after_a_long_sleep() {
        let mut exchanges = exchanges();
        let id = exchanges.send(request(b"a")).unwrap();
        sent(&mut exchanges, START);
        let now = START + Duration::from_secs(600);
        exchanges.handle_timeout(now);
        assert!(sent(&mut exchanges, now).is_empty());
        assert_eq!(events(&mut exchanges), [Event::TimedOut(id)]);
    }

    #[test]
    fn a_late_retransmission_is_left_out_but_the_answer_still_awaited() {
        let mut exchanges = exchanges();
        let id = exchanges.send(request(b"a")).unwrap();
        sent(&mut exchanges, START);
        // Past MAX_TRANSMIT_SPAN and before MAX_TRANSMIT_WAIT.
        let now = START + Duration::from_secs(46);
        exchanges.handle_timeout(now);
        assert!(sent(&mut exchanges, now).is_empty());
        assert!(events(&mut exchanges).is_empty());
        while let Some(deadline) = exchanges.poll_timeout() {
            assert!(deadline <= START + Duration::from_secs(93));
            exchanges.handle_timeout(deadline);
            assert!(sent(&mut exchanges, deadline).is_empty());
        }
        assert_eq!(events(&mut exchanges), [Event::TimedOut(id)]);
    }

    #[test]
    fn a_retransmission_that_was_due_does_not_leave_once_the_time_for_it_is_over() {
        for (seconds, leaves) in [(45, true), (46, false), (98, false)] {
            let mut exchanges = exchanges();
            exchanges.send(request(b"a")).unwrap();
            let datagrams = sent(&mut exchanges, START);
            exchanges.not_sent(&datagrams[0]);
            exchanges.handle_timeout(START + Duration::from_secs(3));
            // The caller had no time for it, or no network.
            let now = START + Duration::from_secs(seconds);
            assert_eq!(!sent(&mut exchanges, now).is_empty(), leaves, "{seconds}");
        }
    }

    #[test]
    fn a_repeated_non_confirmable_message_is_dropped_until_its_lifetime_ends() {
        let mut exchanges = exchanges();
        let mut request = request(b"a");
        request.header.set_type(MessageType::NonConfirmable);
        exchanges.receive(&bytes(&request), START);
        let answer = response(MessageType::Confirmable, 0, b"");
        exchanges.respond(&request, answer).unwrap();
        sent(&mut exchanges, START);
        events(&mut exchanges);
        let last = START + Duration::from_secs(144);
        exchanges.receive(&bytes(&request), last);
        assert!(sent(&mut exchanges, last).is_empty());
        assert!(events(&mut exchanges).is_empty());
        let later = START + Duration::from_secs(145);
        exchanges.receive(&bytes(&request), later);
        assert_eq!(events(&mut exchanges).len(), 1);
    }

    #[test]
    fn an_answer_to_an_older_request_with_the_same_id_is_not_its_acknowledgement() {
        let mut exchanges = exchanges();
        exchanges.receive(&bytes(&request(b"new")), START);
        let answer = response(MessageType::Confirmable, 0, b"");
        let id = exchanges.respond(&request(b"old"), answer).unwrap();
        assert!(id.is_some());
    }

    #[test]
    fn a_request_with_a_method_nobody_named_is_still_given() {
        let mut exchanges = exchanges();
        exchanges.receive(&[0x40, 0x1F, 0, 5], START);
        assert!(matches!(events(&mut exchanges)[..], [Event::Request(_)]));
    }

    #[test]
    fn a_request_is_last_sent_when_it_is_sent_again_and_never_once_acknowledged() {
        let mut exchanges = exchanges();
        let id = exchanges.send(request(b"a")).unwrap();
        exchanges.send(request(b"b")).unwrap();
        assert_eq!(exchanges.last_sent(b"a"), None);
        sent(&mut exchanges, START);
        assert_eq!(exchanges.last_sent(b"a"), Some(START));
        assert_eq!(exchanges.last_sent(b"b"), None);
        let again = exchanges.poll_timeout().unwrap();
        exchanges.handle_timeout(again);
        assert_eq!(exchanges.last_sent(b"a"), Some(again));
        exchanges.receive(&header(ACK, id), again);
        assert_eq!(exchanges.last_sent(b"a"), None);
    }

    #[test]
    fn a_forgotten_request_is_not_sent_again_and_its_response_is_rejected() {
        let mut exchanges = exchanges();
        exchanges.send(request(b"a")).unwrap();
        exchanges.send(request(b"b")).unwrap();
        sent(&mut exchanges, START);
        exchanges.forget(b"a");
        exchanges.forget(b"b");
        assert_eq!(exchanges.poll_timeout(), None);
        assert!(sent(&mut exchanges, START).is_empty());
        exchanges.receive(&bytes(&response(MessageType::Confirmable, 9, b"a")), START);
        assert_eq!(sent(&mut exchanges, START), [header(RST, 9)]);
    }

    #[test]
    fn a_peer_cannot_fill_the_memory() {
        let mut exchanges = exchanges();
        for id in 0..1000 {
            let mut request = request(b"a");
            request.header.message_id = id;
            exchanges.receive(&bytes(&request), START);
        }
        assert_eq!(exchanges.received.len(), 64);
        // The oldest are the ones forgotten.
        assert_eq!(exchanges.received[0].id, 936);
        // Of the others the IDs are left, in one record as they follow each other.
        let [older] = exchanges.older.make_contiguous() else {
            panic!("more than one");
        };
        assert_eq!((older.first, older.last), (0, 935));
        // Those of a peer that takes them at random have a limit.
        for id in 0..2000 {
            let mut request = request(b"a");
            request.header.message_id = 2000 + 7 * id;
            exchanges.receive(&bytes(&request), START);
        }
        assert_eq!(exchanges.older.len(), 16 * 64);
        assert_eq!(size_of::<Older>(), 16);
    }

    #[test]
    fn the_number_of_message_ids_remembered_is_limited() {
        for (limit, unconfirmed) in [(4096, false), (4096, true), (10, false), (0, false)] {
            let params = Params {
                max_remembered_ids: limit,
                ..Params::default()
            };
            let mut exchanges = Exchanges::new(params, 1);
            let of = |id| {
                let mut asked = request(b"a");
                if unconfirmed {
                    asked.header.set_type(MessageType::NonConfirmable);
                }
                asked.header.message_id = id;
                bytes(&asked)
            };
            let mut now = START;
            for id in 0..=u16::MAX {
                exchanges.receive(&of(id), now);
                events(&mut exchanges);
                now += Duration::from_millis(2);
            }
            let ids = exchanges
                .older
                .iter()
                .map(|it| usize::from(it.others()) + 1);
            assert_eq!(ids.sum::<usize>(), limit);
            // The last of them are known, and all others are new.
            let first = u16::MAX - 63 - limit as u16;
            for id in first..first + limit.min(9) as u16 {
                exchanges.receive(&of(id), now);
                assert!(events(&mut exchanges).is_empty(), "{id}");
            }
            for id in (0..200).map(|id| id * 300) {
                exchanges.receive(&of(id), now);
                assert_eq!(events(&mut exchanges).len(), 1, "{id}");
            }
        }
    }

    /// RFC 7252, section 5.2.2.
    #[test]
    fn a_request_that_waits_for_its_response_is_not_forgotten_for_others() {
        let params = Params {
            max_remembered: 2,
            max_remembered_ids: 0,
            ..Params::default()
        };
        let mut exchanges = Exchanges::new(params, 1);
        let of = |id: u16| {
            let mut asked = request(b"a");
            asked.header.message_id = id;
            asked
        };
        let answer = || response(MessageType::Confirmable, 0, b"a");
        exchanges.receive(&bytes(&of(0)), START);
        exchanges.acknowledge(&of(0));
        for id in 1..100 {
            exchanges.receive(&bytes(&of(id)), START);
            exchanges.respond(&of(id), answer()).unwrap();
        }
        events(&mut exchanges);
        sent(&mut exchanges, START);
        exchanges.receive(&bytes(&of(0)), START);
        assert_eq!(sent(&mut exchanges, START), [header(ACK, 0)]);
        assert!(events(&mut exchanges).is_empty());
        let id = exchanges.respond(&of(0), answer()).unwrap();
        assert!(id.is_some(), "it is in a message of its own");
        // When all wait, the oldest goes.
        for id in 200..300 {
            exchanges.receive(&bytes(&of(id)), START);
        }
        assert_eq!(exchanges.received.len(), 2);
    }

    /// RFC 7252, section 4.4.
    #[test]
    fn a_message_id_is_new_again_as_soon_as_the_peer_may_use_it_again() {
        let params = Params {
            max_remembered: 2,
            ..Params::default()
        };
        let mut exchanges = Exchanges::new(params, 1);
        let of = |id: u16| {
            let mut asked = request(b"a");
            asked.header.message_id = id;
            asked
        };
        let at = |id: u16| START + Duration::from_micros(700_100) * u32::from(id);
        for id in 0..100 {
            exchanges.receive(&bytes(&of(id)), at(id));
            events(&mut exchanges);
        }
        for id in 0..100 {
            exchanges.receive(&bytes(&of(id)), at(id) + LIFETIME);
            assert_eq!(events(&mut exchanges), [Event::Request(of(id))]);
        }
    }

    #[test]
    fn the_ids_of_older_messages_are_known_on_the_next_connection_too() {
        let params = Params {
            max_remembered: 2,
            ..Params::default()
        };
        let mut exchanges = Exchanges::new(params, 1);
        let of = |id: u16| {
            let mut asked = request(b"a");
            asked.header.message_id = id;
            bytes(&asked)
        };
        for id in 0..10 {
            exchanges.receive(&of(id), START);
        }
        let mut exchanges = exchanges.into_unheard();
        events(&mut exchanges);
        exchanges.receive(&of(0), START);
        assert!(events(&mut exchanges).is_empty());
    }

    /// RFC 7252, sections 4.2, 4.5 and 5.2.2.
    #[test]
    fn a_message_that_comes_again_is_known_also_when_its_answer_is_forgotten() {
        let params = Params {
            max_remembered: 2,
            ..Params::default()
        };
        let mut exchanges = Exchanges::new(params, 1);
        let of = |id: u16, kind| {
            let mut asked = request(b"a");
            asked.header.set_type(kind);
            asked.header.message_id = id;
            asked
        };
        let first = u16::MAX - 1;
        // The one is answered, the next acknowledged, and the third is not confirmable.
        let kinds = [
            MessageType::Confirmable,
            MessageType::Confirmable,
            MessageType::NonConfirmable,
        ];
        for (at, kind) in (0..).zip(kinds) {
            let asked = of(first.wrapping_add(at), kind);
            exchanges.receive(&bytes(&asked), START);
            match at {
                0 => drop(exchanges.respond(&asked, response(kind, 0, b"a"))),
                1 => exchanges.acknowledge(&asked),
                _ => {}
            }
        }
        for id in 100..1000 {
            let asked = of(id, MessageType::Confirmable);
            exchanges.receive(&bytes(&asked), START);
            exchanges
                .respond(&asked, response(MessageType::Confirmable, 0, b"a"))
                .unwrap();
        }
        events(&mut exchanges);
        sent(&mut exchanges, START);
        let end = START + LIFETIME;
        for now in [START, end - TICK] {
            for (at, reply) in (0..).zip([Some(RST), Some(ACK), None]) {
                let id = first.wrapping_add(at);
                exchanges.receive(&bytes(&of(id, MessageType::Confirmable)), now);
                let reply = reply.map(|reply| header(reply, id));
                // One that is not confirmable is remembered for less long.
                let is_new = at == 2 && now > START;
                assert_eq!(sent(&mut exchanges, now), Vec::from_iter(reply), "{at}");
                assert_eq!(events(&mut exchanges).len(), usize::from(is_new), "{at}");
            }
            exchanges.receive(&bytes(&of(500, MessageType::Confirmable)), now);
            assert_eq!(sent(&mut exchanges, now), [header(RST, 500)]);
            assert!(events(&mut exchanges).is_empty());
        }
        let again = of(500, MessageType::Confirmable);
        exchanges.receive(&bytes(&again), end);
        assert_eq!(events(&mut exchanges), [Event::Request(again)]);
    }

    /// IDs that come round are of new messages, also when all before followed each other.
    #[test]
    fn a_peer_that_never_pauses_can_use_its_ids_again() {
        let params = Params {
            max_remembered: 2,
            ..Params::default()
        };
        let mut exchanges = Exchanges::new(params, 1);
        let mut id = 0u16;
        // Some 260 a second.
        for number in 0..200_000u32 {
            let mut asked = request(b"a");
            asked.header.message_id = id;
            exchanges.receive(&bytes(&asked), START + number * Duration::from_micros(3840));
            assert_eq!(events(&mut exchanges).len(), 1, "{number}");
            id = id.wrapping_add(1);
        }
        assert!(exchanges.older.len() < 100);
    }

    #[test]
    fn what_cannot_be_sent_is_an_error() {
        let mut exchanges = exchanges();
        let ack = response(MessageType::Acknowledgement, 0, b"");
        assert_eq!(exchanges.send(ack), Err(SendError::Kind));
        for kind in [MessageType::Confirmable, MessageType::NonConfirmable] {
            let empty = message(kind, MessageClass::Empty, b"");
            assert_eq!(exchanges.send(empty), Err(SendError::Kind));
        }
        let mut large = request(b"a");
        // It has 4 bytes of a header, and one before the payload.
        let most = MAX_MESSAGE - 5 - large.get_token().len();
        large.payload = vec![0; most + 1];
        assert_eq!(exchanges.send(large.clone()), Err(SendError::TooLarge));
        large.payload = vec![0; most];
        assert!(super::tests::exchanges().send(large).is_ok());

        let long = request(b"123456789");
        assert_eq!(exchanges.send(long), Err(SendError::TokenLength));

        // None of those took the token.
        exchanges.send(request(b"a")).unwrap();
        assert_eq!(exchanges.send(request(b"a")), Err(SendError::TokenInUse));
        for token in 1..64u8 {
            exchanges.send(request(&[token])).unwrap();
        }
        assert_eq!(exchanges.send(request(b"z")), Err(SendError::Full));
        let notification = response(MessageType::Confirmable, 0, b"n");
        assert_eq!(exchanges.send(notification), Err(SendError::Full));
    }

    #[test]
    fn options_go_in_the_order_of_their_numbers() {
        let mut exchanges = exchanges();
        let mut packet = request(b"");
        packet.add_option(coap_lite::CoapOption::Accept, vec![110]);
        packet.add_option(coap_lite::CoapOption::UriPath, b"b".to_vec());
        packet.add_option(coap_lite::CoapOption::Observe, vec![]);
        packet.add_option(coap_lite::CoapOption::UriPath, b"a".to_vec());
        exchanges.send(packet).unwrap();
        // 6, and 5, 0 and 6 more, each with its length: 6, 11, 11 and 17.
        let options = [0x60, 0x51, b'b', 0x01, b'a', 0x61, 110];
        assert_eq!(sent(&mut exchanges, START)[0][4..], options);
    }

    #[test]
    fn a_message_with_too_many_options_is_rejected() {
        // The shortest options there are: the same one again, and each another.
        for option in [0x00, 0x10] {
            let datagram = |first: u8, count| {
                let mut datagram = vec![first, 1, 0, 5];
                datagram.resize(4 + count, option);
                datagram
            };
            let mut exchanges = exchanges();
            let limit = Params::default().max_options;
            exchanges.receive(&datagram(0x40, limit + 1), START);
            assert_eq!(sent(&mut exchanges, START), [header(RST, 5)]);
            exchanges.receive(&datagram(0x50, limit + 1), START);
            exchanges.receive(&datagram(0x60, limit + 1), START);
            assert!(sent(&mut exchanges, START).is_empty());
            assert!(events(&mut exchanges).is_empty());
            exchanges.receive(&datagram(0x40, limit), START);
            assert!(matches!(events(&mut exchanges)[..], [Event::Request(_)]));
        }
    }

    #[test]
    fn the_default_has_room_for_the_options_of_real_messages() {
        let mut register = request(b"a");
        // The last three are Request-Tag, Echo and Size1.
        for (number, count) in [(3, 1), (7, 1), (11, 3), (12, 1), (17, 1), (27, 1)] {
            let values = (0..count).map(|_| vec![0; 2]).collect();
            register.set_option(number.into(), values);
        }
        for number in [292, 252, 60] {
            register.add_option(number.into(), vec![0; 4]);
        }
        let queries = [
            "ep=device",
            "lt=300",
            "lwm2m=1.2",
            "b=UQ",
            "Q",
            "sms=1",
            "pid=1",
        ];
        for query in queries {
            register.add_option(coap_lite::CoapOption::UriQuery, query.into());
        }
        let count = count_options(&bytes(&register)).unwrap();
        assert_eq!(count, 18);
        assert!(count < Params::default().max_options);
    }

    #[test]
    fn options_are_counted_as_coap_lite_reads_them() {
        let (mut valid, mut invalid) = (0, 0);
        let mut random = 0x2545_F491u32;
        let mut next = move |below: usize| {
            random ^= random << 13;
            random ^= random >> 17;
            random ^= random << 5;
            (random >> 8) as usize % below
        };
        for _ in 0..100_000 {
            let token = [0, 0, 1, 8, 9][next(5)];
            let mut datagram = vec![0x40 | token, 1, 0, 5];
            datagram.extend((0..token).map(|_| next(0x100) as u8));
            for _ in 0..next(6) {
                // Each form of a delta and of a length, now and then the reserved one.
                let [delta, length] = [0, 0].map(|_| match next(32) {
                    0 => 15,
                    1..4 => 14,
                    4..9 => 13,
                    _ => next(13) as u8,
                });
                datagram.push(delta << 4 | length);
                match delta {
                    13 => datagram.push(next(0x100) as u8),
                    // Some take the number past 65535.
                    14 => datagram.extend([next(0x100) as u8, next(0x100) as u8]),
                    _ => {}
                }
                let length = match length {
                    13 => {
                        let more = next(0x100);
                        datagram.push(more as u8);
                        13 + more
                    }
                    14 => {
                        let more = next(0x200);
                        datagram.extend([(more >> 8) as u8, more as u8]);
                        269 + more
                    }
                    length => length.into(),
                };
                datagram.extend((0..length).map(|_| next(0x100) as u8));
            }
            if next(2) == 0 {
                datagram.push(0xFF);
                datagram.extend((0..next(4)).map(|_| [0xFF, b'a'][next(2)]));
            }
            // Half of them are damaged.
            let index = next(datagram.len());
            match next(6) {
                0 => datagram.truncate(index),
                1 => datagram[index] = [0x0F, 0xF0, 0xFF, 0xDE, 0xED][next(5)],
                2 => datagram[index] = next(0x100) as u8,
                _ => {}
            }
            let parsed = Packet::from_bytes(&datagram).ok();
            // It takes a marker with nothing after it. Without the marker that is no option then.
            let ends_in_marker = parsed.as_ref().is_some_and(|packet| {
                packet.payload.is_empty()
                    && matches!(&datagram[..], [message @ .., 0xFF]
                        if Packet::from_bytes(message).is_ok())
            });
            let parsed = parsed.filter(|_| !ends_in_marker);
            let expected = parsed.map(|packet| {
                let options = packet.options();
                options.map(|(_, values)| values.len()).sum::<usize>()
            });
            assert_eq!(count_options(&datagram), expected, "{datagram:02x?}");
            match expected {
                Some(count) if count > 0 => valid += 1,
                _ => invalid += 1,
            }
        }
        assert!(valid > 10_000 && invalid > 10_000, "{valid} {invalid}");
    }
}
