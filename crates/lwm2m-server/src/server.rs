use alloc::{
    boxed::Box,
    collections::{BTreeMap, BTreeSet, VecDeque},
    format,
    string::{String, ToString},
    vec::Vec,
};
use core::time::Duration;

use lwm2m_core::{
    blockwise::{self, Body, Transfers},
    coap::{
        CoapOption, ContentFormat, MessageClass, Packet, RequestType, ResponseType,
        option_value::{OptionValueU16, OptionValueU32},
    },
    data::{DataFormat, DecodeError, DecodeOptions, Node, ValueType},
    exchange::{self, SendError},
    fresh::Fresh,
    links::{self, ObjectId, ObjectLinks},
    observe::{self, Action},
    path::Path,
    random::Random,
    registration::{ParameterError, REGISTER_PATH, Register, Update},
    status::StatusCode,
};

use crate::{
    Access, Answer, Content, ObservationEnd, ObservationId, Observe, Refusal, Registration,
    RegistrationId, Request, RequestError, RequestId,
    observation::{Observation, Observations},
    pending::{Pending, Requests, Stage},
    probed::{FindIdentity, FindMaxMessage, Probed, with_max_message},
    registry::{Protocols, Registry},
    request::{Expected, succeeded},
    well_known_type,
};

/// Where clients send values to (LwM2M Transport 1.1, section 6.4.5).
const DATA_PATH: &str = "dp";

/// The longest a token may be (RFC 7252, section 3). It is random, so that nobody can guess it.
pub(crate) const TOKEN_LENGTH: usize = 8;

/// How a server behaves, and how much clients can make it store. Start from the default, and set
/// the fields that differ.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Config {
    /// How CoAP messages are sent, and how much is remembered for each address.
    ///
    /// [`max_request_body`](blockwise::Params::max_request_body) limits what a client sends by
    /// itself. Each address, registered or not, can make the server hold
    /// [`max_transfers`](blockwise::Params::max_transfers) bodies of that size, which is 64 KiB by
    /// default. It has to be at least [`max_objects_size`](Self::max_objects_size) for that to
    /// count, and it is also the most that a client can send values in ([`Event::Sent`]).
    ///
    /// [`max_response_body`](blockwise::Params::max_response_body) limits the answers of
    /// devices. A registered device can make the server hold one for each request to it that is
    /// under way, and one for each observation while a large notification of it is received. So it
    /// is up to [`max_requests`](Self::max_requests) and
    /// [`max_observations`](Self::max_observations) together, which is 8 MiB by default.
    pub transfers: blockwise::Params,
    /// How long after its lifetime a registration ends, for an Update that is late.
    ///
    /// The default is 0: it ends with its lifetime, as the specification has it (LwM2M Core 1.1,
    /// section 6.2), and an Update that comes later is answered 4.04. A device then registers again.
    /// Devices that send their Updates only just in time can do that often. For those set it to
    /// [`max_transmit_wait`](lwm2m_core::exchange::Params::max_transmit_wait), which is how long the
    /// transmissions of an Update can take. The client of this project leaves that time by itself.
    pub grace: Duration,
    /// How many clients can be registered. Past it a new one is answered 5.03, and those that
    /// are registered stay. As many that do not respond are remembered over their sessions
    /// ([`Server::set_identity`]).
    pub max_registrations: usize,
    /// How many addresses with no registration are remembered, at least 1. When a new address
    /// comes past it, the one that was sent nothing for longest is forgotten. Until then there may be
    /// more, since the address of a registration that ends is one too. Each is forgotten anyway
    /// when it was sent nothing for
    /// [`exchange_lifetime`](lwm2m_core::exchange::Params::exchange_lifetime): it is only
    /// remembered to recognise a message that is repeated, and to use no Message ID twice.
    pub max_unregistered_addresses: usize,
    /// How large the list of objects of one registration may be, in bytes as it is sent. A larger
    /// one is answered 4.13. Each of the other parameters is at most 255 bytes.
    pub max_objects_size: usize,
    /// How long a request may take, unless [`Request::with_timeout`] says. The time that a device
    /// in Queue Mode sleeps does not count: see [Queue Mode](Server#queue-mode). Nor does the time
    /// that it waits for those before it that the device did not acknowledge
    /// ([`nstart`](lwm2m_core::exchange::Params::nstart)), or acknowledged and did not respond to
    /// ([`probing_rate`](lwm2m_core::exchange::Params::probing_rate)), up to
    /// [`exchange_lifetime`](lwm2m_core::exchange::Params::exchange_lifetime). So with the defaults a
    /// device that is awake has 367 seconds at most.
    pub request_timeout: Duration,
    /// How many requests to one device may be under way or wait, also for it to wake. Past it, one
    /// more is [`RequestError::TooManyRequests`].
    pub max_requests: usize,
    /// How long a device in Queue Mode is awake after it was last [heard](Server#queue-mode). It has
    /// to be at most what the devices do. [`Default`] has what is recommended to them:
    /// [`max_transmit_wait`](lwm2m_core::exchange::Params::max_transmit_wait) (LwM2M Transport
    /// 1.1, section 6.5).
    pub awake_time: Duration,
    /// How many observations of one device there may be. Past it, one more is
    /// [`RequestError::TooManyObservations`].
    pub max_observations: usize,
    /// How many observations there may be of all devices together.
    pub max_all_observations: usize,
    /// Whether a device is observed again when it registers again, as LwM2M Core 1.1, section
    /// 6.4.1, asks of a server: see [Observations](Server#observations). Without it each
    /// observation ends with the registration, and it is up to the application to observe again.
    pub restart_observations: bool,
    /// How many values an answer, a notification or a Send may have, and how many links the answer
    /// to a Discover. An answer past it is [`Unreadable::Data`](crate::Unreadable::Data) with
    /// [`DecodeError::TooManyValues`], or [`Unreadable::Links`](crate::Unreadable::Links) with
    /// [`ParseLinksError::TooManyLinks`](lwm2m_core::links::ParseLinksError::TooManyLinks), and a
    /// Send past it is answered 4.13.
    ///
    /// It limits the memory that one takes, which its length does not: a value can come in two
    /// bytes, and is a [`Node`] of 64. A server on a small computer may want fewer.
    pub max_values: usize,
    /// Has a client show that a Register, an Update, a De-register or a Send is no older than this.
    /// The default is `None`: a request counts whenever it arrives.
    ///
    /// DTLS does not say when a message was sent. Someone on the path can hold one back and deliver
    /// it later, such as a De-register, or a Send with values that are not true any more. With this
    /// the server answers such a request with 4.01 and an Echo option, and does it when the client
    /// sends it again with that option (LwM2M Transport 1.1, section 5.7, and RFC 9175, section
    /// 2.3). So:
    ///
    /// - Such a request takes two round trips. An Update that a device in Queue Mode wakes for does
    ///   so nearly each time.
    /// - **A client that does not know the option cannot register.** It gets 4.01 each time, which it
    ///   takes for a refusal. Leshan's client 2.0.0-M18 is one. The client of this project knows
    ///   it, with nothing to turn on. A server cannot tell the two apart, so turn this on only where
    ///   all clients know it.
    /// - It is worth little without DTLS: it only shows that a client gets what is sent to its
    ///   address.
    ///
    /// The value in the option counts for this long, from the address that it was sent to and in
    /// one session, and may be in several requests. The client may get one that is half as old, so
    /// set it to more than twice what a round trip can take, with the messages that are lost and
    /// sent again. With 0 no request is ever new enough.
    ///
    /// The server keeps no more than two values for an address, with what it remembers of that
    /// anyway ([`max_unregistered_addresses`](Self::max_unregistered_addresses)), and nothing of the
    /// request. When so many others come meanwhile that the address is forgotten, the client is
    /// asked once more, and takes that for a refusal.
    ///
    /// The 4.01 comes before anything else is looked at, so [`Access`] is not asked, there is no
    /// event, and a device that sleeps is not taken to be awake. Notifications and the answers of
    /// devices are not covered: they belong to a request of the server.
    ///
    /// A request that comes in blocks shows it with its first, and again with its last, which has it
    /// done. So it is not done later than this either, however long its blocks take. When they take
    /// longer than the value counts, the last gets 4.01 with a new one, and may come again with that
    /// while the others are kept, for [`Params::idle_timeout`](blockwise::Params::idle_timeout). The
    /// client of this project sends the last block again once for that. Another may begin again with
    /// the first, or give up: for those, set this to more than twice what the largest body takes,
    /// such as the list of objects in a Register.
    pub fresh_within: Option<Duration>,
}

impl Default for Config {
    /// 10,000 registrations, 1,000 other addresses, 4096 bytes of objects, 4 bodies of 16 KiB
    /// received in blocks from each address, answers of 64 KiB, 64 requests to a device, and 2
    /// minutes for each, 64 observations of a device, 100,000 of all, and 10,000 values in an
    /// answer, which holds 1,000 object instances with 10 resources each. Observations start again
    /// when a device registers. A registration ends with its lifetime. A device in Queue Mode is
    /// awake for 93 seconds
    /// ([`max_transmit_wait`](lwm2m_core::exchange::Params::max_transmit_wait)).
    fn default() -> Self {
        let mut transfers = blockwise::Params::default();
        transfers.max_request_body = 16 * 1024;
        Self {
            transfers,
            grace: Duration::ZERO,
            max_registrations: 10_000,
            max_unregistered_addresses: 1_000,
            max_objects_size: 4096,
            request_timeout: Duration::from_secs(120),
            max_requests: 64,
            awake_time: transfers.exchange.max_transmit_wait(),
            max_observations: 64,
            max_all_observations: 100_000,
            restart_observations: true,
            max_values: 10_000,
            fresh_within: None,
        }
    }
}

impl Config {
    /// How to read the values that a device sends.
    fn decode_options<'a, A>(&self, device: &'a Registration<A>) -> DecodeOptions<'a> {
        DecodeOptions::default()
            .with_root(device.objects.alternate_path())
            .with_max_values(self.max_values)
    }
}

/// What happened.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub enum Event<A> {
    /// A client registered.
    #[non_exhaustive]
    Registered {
        /// The new registration: [`Server::by_id`] has the rest.
        id: RegistrationId,
        /// The registration the endpoint had until now. It has ended, and no other event says so.
        replaced: Option<Registration<A>>,
    },
    /// A client sent an Update, which may have changed anything but its name, or nothing.
    Updated(RegistrationId),
    /// A client ended its registration.
    Deregistered(Registration<A>),
    /// The lifetime of a registration ended with no Update.
    Expired(Registration<A>),
    /// A device in Queue Mode that slept was heard, and is sent the requests that waited. One that
    /// registers is awake too, and there is no such event for it.
    Awoke(RegistrationId),
    /// A device in Queue Mode was not heard for [`Config::awake_time`], or not since the last
    /// transmission of a request that it did not acknowledge. Requests to it wait from now on.
    FellAsleep(RegistrationId),
    /// A request to a device has ended. Each that [`Server::send`] accepts ends once, unless
    /// [`Server::cancel`] is called for it.
    #[non_exhaustive]
    Answered {
        /// Which request.
        id: RequestId,
        /// What the device answered, or why there is no answer.
        result: Result<Answer, RequestError>,
    },
    /// The request that makes an observation has ended. Each that [`Server::observe`] accepts ends
    /// once, unless [`Server::stop_observing`] is called for it.
    #[non_exhaustive]
    Observed {
        /// Which observation.
        id: ObservationId,
        /// The first values, or why nothing is observed. After an error no more of it follows.
        result: Result<Answer, RequestError>,
    },
    /// The device sent new values of what is observed, or registered again and sent those there are
    /// now. They come in the order the device sent them, but not each has to arrive: the newest
    /// counts. A large one that is still being received when the next comes is dropped with no
    /// event. So while large ones come faster than they can be received, there is none.
    #[non_exhaustive]
    Notified {
        /// Which observation.
        id: ObservationId,
        /// The values, or why they could not be had. After an error the observation goes on with
        /// the next change, unless an [`ObservationEnded`](Self::ObservationEnded) follows.
        result: Result<Answer, RequestError>,
    },
    /// An observation that [`Observed`](Self::Observed) gave values of has ended, and nothing more
    /// of it follows. It is not for one that [`Server::stop_observing`] ended. When the device only
    /// registers again there is none, and the observation goes on.
    #[non_exhaustive]
    ObservationEnded {
        /// Which observation.
        id: ObservationId,
        /// Why.
        reason: ObservationEnd,
    },
    /// A client sent values by itself (LwM2M Core 1.1, section 6.4.6).
    ///
    /// Only its address says who it is. Without a transport that is secure, a client that gets the
    /// address of another is taken for the one that is registered there.
    ///
    /// Values of an object that was left out of the registration, as its version cannot be read
    /// ([`Registration::left_out`]), are ignored (LwM2M Core 1.1, section 5.2.2), and there is no
    /// event when there are no others. The client is not told. A Send with a value of an instance
    /// that the client has not registered is refused as a whole, with 4.04.
    #[non_exhaustive]
    Sent {
        /// The registration of the client.
        id: RegistrationId,
        /// The values, each with a time if the client gives one. Several of one path are what it
        /// was at different times.
        nodes: Vec<Node>,
    },
}

/// What is known of an address.
struct Peer {
    transfers: Transfers,
    /// What it has proved to be: see [`Server::set_identity`].
    identity: Option<Vec<u8>>,
    /// The Echo values that were sent there.
    fresh: Fresh,
    /// The registrations that have this address. The last is the one that was made or updated
    /// last, and the only one that requests may be sent to: see [`Self::current`].
    registrations: Vec<RegistrationId>,
    /// How many of them, from the first, were heard before a client whose registration ended
    /// without a word from it. That client may still be here.
    superseded: usize,
    /// When to forget the address. It is in [`Server::forgetting`] then. Only one with no
    /// registration is forgotten.
    forget_at: Option<Duration>,
    /// When the transfers have something to do. It is in [`Server::transfer_timers`] then.
    timer: Option<Duration>,
    /// Whether it is in [`Server::ready`].
    ready: bool,
    /// The IDs of the last requests that were sent and not acknowledged, and when each was first
    /// sent. There are at most as many as may be outstanding.
    unacknowledged: VecDeque<(u16, Duration)>,
}

impl Peer {
    /// Notes that a datagram is sent, for the first time or again.
    fn note_sent(&mut self, datagram: &[u8], params: &exchange::Params, now: Duration) {
        let &[_, 1..32, high, low, ..] = datagram else {
            return;
        };
        let id = u16::from_be_bytes([high, low]);
        // Past that the ID may be of another message (RFC 7252, section 4.4).
        let lifetime = params.exchange_lifetime();
        self.unacknowledged
            .retain(|(_, at)| now < at.saturating_add(lifetime));
        if self.unacknowledged.iter().all(|(other, _)| *other != id) {
            self.unacknowledged.push_back((id, now));
            if self.unacknowledged.len() > params.max_outstanding {
                self.unacknowledged.pop_front();
            }
        }
    }

    /// When the request was first sent that a datagram acknowledges or rejects, if it does.
    fn take_sent(&mut self, datagram: &[u8]) -> Option<Duration> {
        let &[first, _, high, low, ..] = datagram else {
            return None;
        };
        // An Acknowledgement or a Reset (RFC 7252, section 3).
        if first >> 4 & 3 < 2 {
            return None;
        }
        let id = u16::from_be_bytes([high, low]);
        let mut sent = self.unacknowledged.iter();
        let index = sent.position(|(other, _)| *other == id)?;
        self.unacknowledged.remove(index).map(|(_, at)| at)
    }

    /// The registration of the client that is at this address, as far as is known.
    fn current(&self) -> Option<RegistrationId> {
        self.registrations.get(self.superseded..)?.last().copied()
    }

    /// Takes a registration away. `left` is whether its client has said that it is not here any
    /// more.
    fn take(&mut self, id: &RegistrationId, left: bool) {
        let Some(index) = self.registrations.iter().position(|other| other == id) else {
            return;
        };
        self.registrations.remove(index);
        if index < self.superseded {
            self.superseded -= 1;
        } else if !left {
            self.superseded = index;
        }
    }
}

/// The Update that gave a registration its address.
struct Move<A> {
    /// Its address before that.
    from: A,
    message_id: u16,
    token: Vec<u8>,
    /// Until when a copy of the Update may still arrive.
    until: Duration,
}

/// The clients that are registered with a server, and the requests to them.
///
/// It is a state machine. The caller gives it each datagram with the address it came from and the
/// time, and after each call takes what it has to give until there is no more:
///
/// - [`poll_transmit`](Self::poll_transmit), the datagrams to send, and where to,
/// - [`poll_event`](Self::poll_event), what happened,
/// - [`poll_timeout`](Self::poll_timeout), when to call
///   [`handle_timeout`](Self::handle_timeout).
///
/// The time is how long it has been since any moment the caller picks, and never goes back.
///
/// `A` is the address of a client, such as a `SocketAddr`. Over a secure transport it also has the
/// identity of the client, for [`Access`] to check, and something that is new with each session:
/// what is sent in one session must not be answered in another, also not in one from the same
/// place (RFC 7252, section 9.1.1).
///
/// A client that sends an Update from a new address, as happens behind a NAT, stays registered
/// and has that address from then on. An Update that comes from an old address moves it back, as
/// that is where it may be again. Only a late copy of the one that moved it does not. Nothing in
/// CoAP tells an Update that the network delayed from one sent just now. So after a late one, and
/// until the client's next Update, requests to it go to the old address, and those to a client
/// that was at the other one before it go there again. If another device has that address by
/// then, it gets them, and may act on them. A late Register does the same, until the client's next
/// Update is answered 4.04 and it registers again. [`Config::fresh_within`] has clients show that
/// theirs are not late.
///
/// # Requests to devices
///
/// [`send`](Self::send) takes a [`Request`], and an [`Event::Answered`] always follows. The
/// requests to one device are sent in the order they were made, each once the device has
/// acknowledged the one before it
/// ([`nstart`](lwm2m_core::exchange::Params::nstart)). One that the device neither acknowledges nor
/// answers has the others wait until 247 seconds after it was first sent, also once it has ended (RFC
/// 7252, section 4.7). With [`free_slot_early`](lwm2m_core::exchange::Params::free_slot_early) it
/// does not, which breaks that rule. Those to other devices do not wait for them.
///
/// When a registration ends, moves to another address or makes place for a new one, the server sends
/// again only a plain read that the device has not acknowledged. It gives up any other request, as the
/// device could do that a second time, such as restart once more. It may still do it once, as the
/// request can be on its way. So a device that restarts without having acknowledged one gets the next
/// request later, as above.
///
/// A composite read also waits for the answer to the one before it, and for the rest of a large
/// notification of a [composite observation](Observe::composite), and holds up the requests to the
/// device that were made after it.
///
/// Only the address that a request was sent to can answer it. When several registrations have the
/// same address, a request to it could reach any of them. So only the last that sent a Register or
/// an Update is sent requests, and those to the others end with [`RequestError::AddressTaken`].
/// When it sends an Update or registers from elsewhere, the one before it is sent requests again.
/// When its registration ends by [`remove`](Self::remove), because it expires, or because another
/// client registers under its name ([`Access::owns`]), it may still be there. So may one that sent
/// a De-register, or an Update of a registration that has ended, until it has the answer. Then the
/// others are sent none until they send an Update or register again. One with a lifetime of 0 may
/// never do so.
///
/// # Observations
///
/// [`observe`](Self::observe) takes what to observe. An [`Event::Observed`] has the values there
/// are now, and an [`Event::Notified`] follows each time the device sends new ones, until an
/// [`Event::ObservationEnded`].
///
/// [`Answer::fresh_until`] says until when the values may be taken for the actual state. There is
/// no event when that is over.
///
/// It stays when the device sends an Update, also from another address. But a notification that
/// comes from an address before the Update does is ignored: a response counts only from where the
/// request went (RFC 7252, section 5.3.2). The device sends a confirmable one again.
///
/// A device may have forgotten what it is to notify of when it registers again, so it is asked once
/// more (LwM2M Core 1.1, section 6.4.1; LwM2M 1.0.2, section 5.5.1). The observation keeps its ID,
/// and the values there are now come in an [`Event::Notified`]. One that had no values yet goes on
/// too, and its [`Event::Observed`] is still to come. What the device still sends for its old
/// registration does not count, and is rejected.
///
/// - The requests go out one after the other, like any others, but let those of the application go
///   first, and do not count to [`Config::max_requests`]. They have [`Config::request_timeout`]
///   from the last answer of the device to any request, or the time that
///   [`Observe::with_timeout`] gives, from the Register.
/// - When the address of the device changes before it has answered, it is asked at the new one in
///   the time that is left. When another client gets the address, the same happens once that one
///   says that it has left it, or the device is heard again. Another client that registers under
///   the name of that one does not say so. But one that had no values yet ends
///   with [`RequestError::Moved`] or [`RequestError::AddressTaken`], as a request does.
/// - An observation ends with [`ObservationEnd::NotListed`] when the device listed what it is of
///   and does not any more (of [several paths](Observe::composite), when none is listed), with
///   [`ObservationEnd::Refused`] when the device refuses, and with
///   [`ObservationEnd::NotRestarted`] when there is no answer. One that had no values yet is asked
///   for whatever the device lists, and fails with an [`Event::Observed`].
/// - All end with [`ObservationEnd::NotRegistered`] when the registration ends in another way: the
///   device sends a De-register, the lifetime is over, which counts as one (LwM2M Core 1.1, section
///   6.2), or the application calls [`remove`](Self::remove). So they do when the client that
///   registers under the name does not own the registration before ([`Access::owns`]).
/// - So to have a device observed whenever it is there, observe at each [`Event::Registered`], where
///   [`RequestError::AlreadyObserved`] says that it goes on. Do so after
///   [`ObservationEnd::NotRestarted`] too: the registration stands, and no such event follows. If
///   that fails as well, try when the device is heard again, such as at an [`Event::Updated`].
/// - Attributes are not written again. A device that has forgotten them notifies as it does without
///   any, until the application writes them once more, such as at each [`Event::Registered`].
///
/// Over plain UDP whoever registers under the name of a device is observed in its place, as with
/// the requests that wait. DTLS prevents this.
///
/// [`Config::restart_observations`] turns all of this off. Then an observation ends with its
/// registration.
///
/// # Queue Mode
///
/// A device that registers in Queue Mode is not always there (LwM2M Transport 1.1, section 6.5).
/// The server takes it to be awake for [`Config::awake_time`] after it was last heard: by a Register,
/// an Update or a Send that is accepted, a notification of what is observed, or an answer or an
/// acknowledgement to a request. After that it sleeps, which [`Registration::is_asleep`] and
/// [`Event::FellAsleep`] say. For an acknowledgement, also with an answer in it, the time counts from
/// when the request was first sent: the device counts from when it answered, which is not known.
///
/// Requests to a device that sleeps wait, as do the requests to observe it and those to stop. They
/// are sent once it is heard, in the order they were made, and [`Event::Awoke`] says so. How long
/// one may wait is up to its time:
///
/// - With [`Request::with_timeout`] that is all the time it has, asleep or not. It ends with
///   [`RequestError::Asleep`] if the device sleeps at the end and it was never sent.
/// - Without, it waits as long as the registration lasts, and has [`Config::request_timeout`] from
///   when the device wakes.
///
/// Each is sent once the one before it is answered, and not only acknowledged. When the answer never
/// comes, the next goes once that has ended, and no sooner than 247 seconds after it was first sent. A
/// device that sleeps by then gets it when it wakes the next time.
///
/// Many devices register again when they wake. So the requests that wait are not lost when the
/// device registers again: they go on with its new registration, as observations do for any device,
/// if [`Access::owns`] says that it is the same client. If not, they end with
/// [`RequestError::NotRegistered`].
///
/// A request that was sent while the device was awake and is not acknowledged ends with
/// [`RequestError::TimedOut`], as the device may have had it. Those behind it wait for the device
/// to be heard again.
///
/// A device may ask for the Echo option, to know that a request was made just now (RFC 9175, section
/// 2.3). It is then sent once more with that by itself, in the time that it has anyway, and at once,
/// as the device is awake. It ends with what the device answers to that.
///
/// Another client may get the address of a device that sleeps. The requests to it wait
/// nevertheless, as it says where it is when it wakes. No other message from the address wakes it.
/// But a Send does not say which registration it is of, so one of another client there that has not
/// registered counts as the device's.
///
/// Over plain UDP anybody can send a datagram that seems to come from the device's address. One with
/// a Send then wakes the device here while it sleeps. What waits is sent to its address, where it is
/// lost if nobody answers: the first ends with [`RequestError::TimedOut`], and the others go on
/// waiting. Whoever registers under the device's name, or knows the ID of its registration and sends
/// an Update, is sent all that waits. DTLS prevents this, with an [`Access`] that goes by the
/// identities it gives.
pub struct Server<A, R, P> {
    config: Config,
    random: R,
    access: P,
    registry: Registry<A>,
    peers: BTreeMap<A, Peer>,
    /// The peers with a [`Peer::forget_at`], the oldest first.
    forgetting: BTreeSet<(Duration, A)>,
    /// The peers with a [`Peer::timer`].
    transfer_timers: BTreeSet<(Duration, A)>,
    /// How the registrations whose address changed not long ago got the one they have.
    moves: BTreeMap<RegistrationId, Move<A>>,
    requests: Requests,
    /// Each from when it is asked for, so also those whose request is among `requests`.
    observations: Observations,
    /// The observations that the application ended, with their tokens, until the device can be told.
    /// It is told of those before any other is made, so each has
    /// [`Config::max_observations`] at most.
    stopped: BTreeMap<RegistrationId, VecDeque<(Vec<u8>, blockwise::Observation)>>,
    model: Box<dyn Fn(u16, u16) -> Option<ValueType> + Send + Sync>,
    identity: FindIdentity<A>,
    max_message: FindMaxMessage<A>,
    probed: Probed,
    /// The peers that may have something to send.
    ready: VecDeque<A>,
    events: VecDeque<Event<A>>,
}

impl<A: Clone + Ord, R: Random, P: Access<A>> Server<A, R, P> {
    /// A server that `access` lets clients register with. Over a secure transport that is an
    /// [`Access`] of yours, which compares the endpoint name with the client's identity. Without
    /// one it is [`NamesByAddress`](crate::NamesByAddress), or
    /// [`AnyNameFromAnywhere`](crate::AnyNameFromAnywhere), which checks nothing.
    pub fn with_access(config: Config, random: R, access: P) -> Self {
        Self {
            config,
            random,
            access,
            registry: Registry::new(),
            peers: BTreeMap::new(),
            forgetting: BTreeSet::new(),
            transfer_timers: BTreeSet::new(),
            moves: BTreeMap::new(),
            requests: Requests::default(),
            observations: Observations::default(),
            stopped: BTreeMap::new(),
            model: Box::new(well_known_type),
            identity: Box::new(|_| None),
            max_message: Box::new(|_| None),
            probed: Probed::default(),
            ready: VecDeque::new(),
            events: VecDeque::new(),
        }
    }

    /// Sets what gives the type of a resource, from the IDs of its object and of the resource
    /// itself: text and TLV do not say it. By default it is [`well_known_type`], which a model
    /// can ask for the objects it does not have.
    pub fn set_model(
        &mut self,
        model: impl Fn(u16, u16) -> Option<ValueType> + Send + Sync + 'static,
    ) {
        self.model = Box::new(model);
    }

    /// Sets what gives who the peer at an address has proved to be, in bytes, so that it is the same in
    /// each session of a peer and of no other. Over a secure transport set it: a peer that acknowledges
    /// requests and never responds may be sent no more than
    /// [`probing_rate`](lwm2m_core::exchange::Params::probing_rate) (RFC 7252, section 4.7), and with it
    /// what was sent in the last session still counts in the next. Give nothing that a peer only
    /// claims, such as its address or its name, as then anyone could slow down another. By default no
    /// address has one, and each counts by itself.
    ///
    /// Up to [`Config::max_registrations`] peers are remembered so, each until that is over. Past it the
    /// one goes that would be over first. There is one for each identity, so a few peers cannot push
    /// out the others.
    pub fn set_identity(
        &mut self,
        identity: impl Fn(&A) -> Option<Vec<u8>> + Send + Sync + 'static,
    ) {
        self.identity = Box::new(identity);
    }

    /// Sets what gives the most bytes of a message that the peer at an address can take, if that is known,
    /// such as where its DTLS session has small records (RFC 6066, section 4, and
    /// [`MaxFragmentLength::bytes`](lwm2m_core::dtls::MaxFragmentLength::bytes)). The blocks are then as
    /// small as that takes: see [`limit_messages`](blockwise::Params::limit_messages). By default nothing
    /// is known of any.
    pub fn set_max_message(
        &mut self,
        max_message: impl Fn(&A) -> Option<usize> + Send + Sync + 'static,
    ) {
        self.max_message = Box::new(max_message);
    }

    /// All registrations, in no particular order.
    pub fn registrations(&self) -> impl ExactSizeIterator<Item = &Registration<A>> {
        self.registry.iter()
    }

    /// The registration with this ID.
    pub fn by_id(&self, id: &RegistrationId) -> Option<&Registration<A>> {
        self.registry.get(id)
    }

    /// The registration of the client with this name.
    pub fn by_endpoint(&self, endpoint: &str) -> Option<&Registration<A>> {
        self.registry.by_endpoint(endpoint)
    }

    /// The registration of the client that has this address. If several registered from it, it is
    /// the last that sent a Register or an Update. There is none when that one's registration has
    /// ended there, until another is heard: it may still be there.
    pub fn by_address(&self, address: &A) -> Option<&Registration<A>> {
        self.registry.get(&self.peers.get(address)?.current()?)
    }

    /// Ends a registration, such as when the client is not allowed any more. No event says so,
    /// but the requests to it end with one each. The client is not told, and may register again:
    /// only [`Access`] keeps it out.
    ///
    /// Others that registered from its address before it are not sent requests until they are
    /// heard again, as these could reach the client that was removed.
    pub fn remove(&mut self, id: &RegistrationId, now: Duration) -> Option<Registration<A>> {
        self.end(id, false, now)
    }

    /// Sends a request to a device. An [`Event::Answered`] with the ID that this returns says
    /// what comes of it.
    ///
    /// Some 230 messages a second can be sent to one address for long, and fewer when it acknowledges
    /// nothing, as message IDs may not be used again too soon: see
    /// [`Exchanges::send`](exchange::Exchanges::send). Past that requests wait, which counts to their
    /// time, and at most [`Config::max_requests`] do.
    ///
    /// An error means that nothing was sent and no event follows.
    pub fn send(
        &mut self,
        device: &RegistrationId,
        request: &Request,
        now: Duration,
    ) -> Result<RequestId, RequestError> {
        self.start(device, request, None, now)
    }

    /// Observes a device. An [`Event::Observed`] with the ID that this returns has the first
    /// values.
    ///
    /// An error means that nothing was sent and no event follows.
    pub fn observe(
        &mut self,
        device: &RegistrationId,
        what: &Observe,
        now: Duration,
    ) -> Result<ObservationId, RequestError> {
        self.start(device, &what.as_read(), Some(what), now)
            .map(ObservationId)
    }

    /// Ends an observation: no event follows. The device is told, once it is awake and no other may
    /// have its address. If it does not learn it so, it does when it sends its next notification,
    /// which is rejected. Does nothing when the observation has ended.
    pub fn stop_observing(&mut self, id: ObservationId) {
        let Some(observation) = self.observations.remove(id) else {
            return;
        };
        let pending = self.requests.remove(id.0);
        let was_sent = pending.is_none_or(|pending| matches!(pending.stage, Stage::Sent { .. }));
        let Some(registration) = self.registry.get(&observation.device) else {
            return;
        };
        let address = registration.address.clone();
        if was_sent && let Some(peer) = self.peers.get_mut(&address) {
            let there = peer.transfers.take_observation(&observation.token);
            // Also the rest of the answer of a device that does not observe.
            peer.transfers.let_go(&observation.token);
            if let Some(there) = there {
                let stopped = self.stopped.entry(observation.device).or_default();
                stopped.push_back((observation.token, there));
            }
        }
        self.send_waiting(&address);
    }

    /// Sends a request, which makes an observation when `observe` says of what.
    fn start(
        &mut self,
        device: &RegistrationId,
        request: &Request,
        observe: Option<&Observe>,
        now: Duration,
    ) -> Result<RequestId, RequestError> {
        self.expire(now);
        let registration = self
            .registry
            .get(device)
            .ok_or(RequestError::NotRegistered)?;
        let address = registration.address.clone();
        let asleep = registration.is_asleep();
        if !asleep && self.by_address(&address).map(|current| current.id) != Some(*device) {
            return Err(RequestError::AddressTaken);
        }
        if self.requests.count(device) >= self.config.max_requests {
            return Err(RequestError::TooManyRequests);
        }
        if let Some(what) = observe {
            self.observations.check(device, what)?;
            if self.observations.count(device) >= self.config.max_observations
                || self.observations.len() >= self.config.max_all_observations
            {
                return Err(RequestError::TooManyObservations);
            }
        }
        // It is made again when it is sent, as the registration may be another by then.
        let (_, expected) = request.encode(registration)?;
        let mut token = [0; TOKEN_LENGTH];
        self.random.fill(&mut token);
        if observe.is_some() && self.observations.by_token(&token).is_some() {
            // The source of randomness is broken.
            return Err(RequestError::NotSent(SendError::TokenInUse));
        }
        let limit = request.timeout();
        let timeout = limit.or((!asleep).then_some(self.config.request_timeout));
        let expires = timeout.map(|timeout| now.saturating_add(timeout));
        let id = self.requests.add(Pending {
            device: *device,
            expires,
            allowed_until: expires,
            limited: limit.is_some(),
            token: token.to_vec(),
            expected,
            observes: observe.is_some(),
            again: false,
            stage: Stage::Waiting(request.clone()),
        });
        if let Some(what) = observe {
            let observation = Observation {
                device: *device,
                what: what.clone(),
                token: token.to_vec(),
                expected,
                begun: false,
                first_until: limit.map(|limit| now.saturating_add(limit)),
            };
            self.observations.add(ObservationId(id), observation);
        }
        if let Some(peer) = self.peers.get_mut(&address) {
            peer.transfers.note_time(now);
        }
        self.send_waiting(&address);
        Ok(id)
    }

    /// Forgets a request: no event follows. If it was sent the device may have acted on it, or
    /// may still. Does nothing when the request has ended.
    pub fn cancel(&mut self, request: RequestId) {
        if let Some(address) = self.end_request(request) {
            self.send_waiting(&address);
        }
    }

    /// Takes a datagram that came from this address.
    pub fn receive(&mut self, from: A, datagram: &[u8], now: Duration) {
        // An Update that is too late, however late `handle_timeout` is.
        self.expire(now);
        if self.is_from_elsewhere(&from, datagram) {
            return;
        }
        if !self.peers.contains_key(&from) {
            self.add_peer(from.clone(), now);
        }
        let mut heard = None;
        if let Some(peer) = self.peers.get_mut(&from) {
            let objects = self.config.max_objects_size;
            let (fresh, random) = (&mut peer.fresh, &mut self.random);
            let admit = |request: &Packet| fresh.admit(request, random, now);
            let body = |request: &Packet| {
                let path = request.get_first_option(CoapOption::UriPath);
                Body::Whole(match path {
                    Some(segment) if segment == REGISTER_PATH.as_bytes() => objects,
                    _ => usize::MAX,
                })
            };
            self.probed
                .apply(peer.identity.as_ref(), &mut peer.transfers);
            let answers = peer.transfers.receive_as(datagram, now, admit, body);
            let limit = self.config.max_registrations;
            (self.probed).note(peer.identity.as_ref(), &peer.transfers, now, limit);
            // Before the message is handled, which can end the observation.
            let current = peer.current();
            // Nobody answers an acknowledgement, so the device counts from when it sent that. It
            // is not known when, but not before it was asked.
            let at = peer.take_sent(datagram).filter(|_| answers).unwrap_or(now);
            heard = current
                .filter(|device| answers || self.is_notification_of(device, datagram))
                .map(|device| (device, at));
        }
        self.handle_transfers(&from, now);
        // A late notification of a device whose address another has. The rest of it would be asked
        // of the other, so it is not asked for.
        let current = self.peers.get(&from).map(Peer::current);
        if let Some(device) = self.notifying(datagram)
            && current != Some(Some(device))
        {
            self.move_observations(&device, &from, &from, &RequestError::AddressTaken);
        }
        if let Some((device, at)) = heard {
            self.heard(&device, at, now);
        }
    }

    /// Notes that a message came which is of this registration, and not only from its address:
    /// another client may be there. The device counts the time that it is awake from `at` or later.
    fn heard(&mut self, device: &RegistrationId, at: Duration, now: Duration) {
        let Some(registration) = self.registry.get(device) else {
            return;
        };
        if registration.parameters.queue_mode {
            let slept = registration.is_asleep();
            let until = Some(at.saturating_add(self.config.awake_time));
            let until = until.max(registration.awake_until);
            if at < now && until <= Some(now) {
                // It may sleep again by now.
                return;
            }
            self.registry.set_awake_until(device, until);
            if slept {
                self.wake(device, now);
            }
        }
    }

    /// Sends what waited for a device that slept, which is heard at its address.
    fn wake(&mut self, device: &RegistrationId, now: Duration) {
        self.events.push_back(Event::Awoke(*device));
        let expires = now.saturating_add(self.config.request_timeout);
        self.requests.set_expiry(device, Some(expires));
        if let Some(registration) = self.registry.get(device) {
            let address = registration.address.clone();
            self.send_waiting(&address);
        }
    }

    fn fall_asleep(&mut self, device: &RegistrationId) {
        self.registry.set_awake_until(device, None);
        self.requests.set_expiry(device, None);
        self.events.push_back(Event::FellAsleep(*device));
    }

    /// Does what is due.
    pub fn handle_timeout(&mut self, now: Duration) {
        self.expire(now);
        self.probed.forget_until(now);
        while let Some(address) = take_due(&mut self.transfer_timers, now) {
            if let Some(peer) = self.peers.get_mut(&address) {
                peer.timer = None;
                peer.transfers.handle_timeout(now);
            }
            self.handle_transfers(&address, now);
        }
        while let Some(id) = self.requests.expired(now) {
            let asleep = self.requests.get(id).is_some_and(|pending| {
                let registration = self.registry.get(&pending.device);
                matches!(pending.stage, Stage::Waiting(_))
                    && registration.is_some_and(Registration::is_asleep)
            });
            let error = match asleep {
                true => RequestError::Asleep,
                false => RequestError::TimedOut,
            };
            if let Some(address) = self.finish(id, Err(error)) {
                self.send_waiting(&address);
            }
        }
        while let Some(address) = take_due(&mut self.forgetting, now) {
            if let Some(peer) = self.peers.get_mut(&address) {
                // The next registration from there would ask more of a device that does not respond.
                let until = peer.transfers.probing().until();
                if until > now && peer.identity.is_none() {
                    peer.forget_at = Some(until);
                    self.forgetting.insert((until, address));
                    continue;
                }
            }
            self.forget(&address);
        }
    }

    /// When to call [`handle_timeout`](Self::handle_timeout), if nothing happens before.
    pub fn poll_timeout(&self) -> Option<Duration> {
        let first = |timers: &BTreeSet<(Duration, A)>| timers.first().map(|(at, _)| *at);
        [
            self.registry.next_expiry(),
            self.registry.next_asleep().map(|(at, _)| at),
            self.requests.next_expiry(),
            first(&self.transfer_timers),
            first(&self.forgetting),
            self.probed.next_end(),
        ]
        .into_iter()
        .flatten()
        .min()
    }

    /// The next datagram to send now, and the address to send it to.
    pub fn poll_transmit(&mut self, now: Duration) -> Option<(A, Vec<u8>)> {
        while let Some(address) = self.ready.pop_front() {
            let Some(peer) = self.peers.get_mut(&address) else {
                continue;
            };
            peer.ready = false;
            self.probed
                .apply(peer.identity.as_ref(), &mut peer.transfers);
            let datagram = peer.transfers.poll_transmit(now);
            let limit = self.config.max_registrations;
            (self.probed).note(peer.identity.as_ref(), &peer.transfers, now, limit);
            if let Some(datagram) = datagram {
                peer.note_sent(&datagram, &self.config.transfers.exchange, now);
                if let Some(device) = peer.current() {
                    let transfers = &peer.transfers;
                    self.requests.note_sent(&device, &datagram, transfers, now);
                }
                self.keep(&address, now);
                // Behind the others, so that none has to wait for all of another's.
                self.schedule(&address);
                return Some((address, datagram));
            }
        }
        None
    }

    /// What happened next.
    pub fn poll_event(&mut self) -> Option<Event<A>> {
        self.events.pop_front()
    }

    fn add_peer(&mut self, address: A, now: Duration) {
        while self.forgetting.len() >= self.config.max_unregistered_addresses.max(1) {
            let Some((_, oldest)) = self.forgetting.pop_first() else {
                break;
            };
            self.forget(&oldest);
        }
        let mut seed = [0; 4];
        self.random.fill(&mut seed);
        let forget_at = self.forget_at(now);
        self.forgetting.insert((forget_at, address.clone()));
        let transfers = with_max_message(self.config.transfers, (self.max_message)(&address));
        let peer = Peer {
            transfers: Transfers::new(transfers, u32::from_ne_bytes(seed)),
            identity: (self.identity)(&address),
            fresh: Fresh::new(self.config.fresh_within),
            registrations: Vec::new(),
            superseded: 0,
            forget_at: Some(forget_at),
            timer: None,
            ready: false,
            unacknowledged: VecDeque::new(),
        };
        self.peers.insert(address, peer);
    }

    fn forget_at(&self, now: Duration) -> Duration {
        now.saturating_add(self.config.transfers.exchange.exchange_lifetime())
    }

    /// Remembers an address without a registration for as long as the ID of a message that goes there
    /// now is not to be used again (RFC 7252, section 4.4).
    fn keep(&mut self, address: &A, now: Duration) {
        let until = self.forget_at(now);
        if let Some(peer) = self.peers.get_mut(address)
            && let Some(at) = &mut peer.forget_at
            && *at != until
        {
            self.forgetting.remove(&(*at, address.clone()));
            *at = until;
            self.forgetting.insert((until, address.clone()));
        }
    }

    /// Forgets an address, which is not in `forgetting` any more.
    fn forget(&mut self, address: &A) {
        if let Some(at) = self.peers.remove(address).and_then(|peer| peer.timer) {
            self.transfer_timers.remove(&(at, address.clone()));
        }
    }

    /// Notes when a peer whose transfers were used needs attention.
    fn schedule(&mut self, address: &A) {
        let Some(peer) = self.peers.get_mut(address) else {
            return;
        };
        let device = peer.current();
        let registration = device.and_then(|device| self.registry.get(&device));
        let room_at = registration.and_then(|registration| {
            let waits = self.stopped.contains_key(&registration.id)
                || self.requests.has_waiting(&registration.id);
            let queue_mode = registration.parameters.queue_mode;
            let room_at = peer.transfers.room_at(queue_mode);
            room_at.filter(|_| waits && !registration.is_asleep())
        });
        let timer = peer.transfers.poll_timeout().into_iter().chain(room_at);
        let timer = timer.min();
        if timer != peer.timer {
            if let Some(at) = peer.timer {
                self.transfer_timers.remove(&(at, address.clone()));
            }
            self.transfer_timers
                .extend(timer.map(|at| (at, address.clone())));
            peer.timer = timer;
        }
        if !peer.ready {
            peer.ready = true;
            self.ready.push_back(address.clone());
        }
    }

    fn handle_transfers(&mut self, address: &A, now: Duration) {
        while let Some(peer) = self.peers.get_mut(address)
            && let Some(event) = peer.transfers.poll_event()
        {
            // The only one that has sent requests from here.
            let device = peer.current();
            let by_message = |id| self.requests.by_message(&device?, id);
            let (request, error) = match event {
                blockwise::Event::Request(request) => {
                    let response = self.handle_request(address, &request, now);
                    if let Some(peer) = self.peers.get_mut(address) {
                        // It fails only when the request is not confirmable, and too many messages
                        // were sent to the peer in a short time. Then it gets none, as if the response
                        // were lost.
                        let _ = peer.transfers.respond(&request, response);
                    }
                    continue;
                }
                blockwise::Event::Response(response) => {
                    self.handle_response(address, device, response, now);
                    continue;
                }
                blockwise::Event::Notification(notification) => {
                    self.handle_notification(notification, now);
                    continue;
                }
                blockwise::Event::NotificationLost {
                    token,
                    failure,
                    last,
                    ..
                } => {
                    if let Some((id, _)) = self.observations.by_token(&token) {
                        let error = failure.map_or(RequestError::TimedOut, RequestError::from);
                        self.lose_notification(id, error, last);
                    }
                    continue;
                }
                blockwise::Event::Acknowledged(id) => {
                    if let Some(id) = by_message(id)
                        && let Some(pending) = self.requests.get_mut(id)
                        && let Stage::Sent { acknowledged, .. } = &mut pending.stage
                    {
                        *acknowledged = true;
                    }
                    continue;
                }
                blockwise::Event::Rejected(id) => (by_message(id), RequestError::Rejected),
                blockwise::Event::TimedOut(id) => (by_message(id), RequestError::TimedOut),
                blockwise::Event::Failed(id, failure) => (by_message(id), failure.into()),
                _ => continue,
            };
            if let Some(request) = request {
                let last_sent = self.requests.last_sent(request);
                let is_gone = error == RequestError::TimedOut;
                self.finish(request, Err(error));
                if is_gone
                    && let Some(device) = device
                    && let Some(registration) = self.registry.get(&device)
                    && let Some(until) = registration.awake_until
                    // One that was heard since is awake, though it missed this.
                    && last_sent >= Some(until.saturating_sub(self.config.awake_time))
                {
                    self.fall_asleep(&device);
                }
            }
        }
        self.send_waiting(address);
    }

    /// The device whose observation this is a notification of, if it is one.
    fn notifying(&self, datagram: &[u8]) -> Option<RegistrationId> {
        let (_, observation) = self.observations.by_token(notification_token(datagram)?)?;
        Some(observation.device)
    }

    /// Whether it is a notification of this device, also of what it was not told yet to stop
    /// observing.
    fn is_notification_of(&self, device: &RegistrationId, datagram: &[u8]) -> bool {
        let stopped = self.stopped.get(device).into_iter().flatten();
        let mut stopped = stopped.map(|(token, _)| token.as_slice());
        self.notifying(datagram) == Some(*device)
            || notification_token(datagram).is_some_and(|of| stopped.any(|token| token == of))
    }

    /// Whether it is a notification that comes from another address than the device has. One that
    /// is behind a NAT may have a new address and not know. Rejecting it would end the observation
    /// (RFC 7641, section 3.6), but the device's Update may be on its way.
    fn is_from_elsewhere(&self, from: &A, datagram: &[u8]) -> bool {
        let device = self.notifying(datagram);
        let registration = device.and_then(|device| self.registry.get(&device));
        registration.is_some_and(|registration| registration.address != *from)
    }

    /// Notes that a notification could not be had whole. `last` is whether none follows.
    fn lose_notification(&mut self, id: ObservationId, error: RequestError, last: bool) {
        let result = Err(error);
        self.events.push_back(Event::Notified { id, result });
        if last {
            self.observations.remove(id);
            let reason = ObservationEnd::Stopped;
            self.events
                .push_back(Event::ObservationEnded { id, reason });
        }
    }

    fn handle_notification(&mut self, notification: Packet, now: Duration) {
        if let Some((id, _)) = self.observations.by_token(notification.get_token()) {
            self.take_values(id, notification, now);
        }
    }

    /// Takes a notification, or the first answer after an observation was started again.
    fn take_values(&mut self, id: ObservationId, notification: Packet, now: Duration) {
        let Some(observation) = self.observations.get(id) else {
            return;
        };
        let Some(registration) = self.registry.get(&observation.device) else {
            return;
        };
        let goes_on = succeeded(&notification) && observe::sequence(&notification).is_some();
        let options = self.config.decode_options(registration);
        let result = observation
            .expected
            .read(notification, now, options, &self.model);
        if let Some(protocols) = protocols(observation.expected, &result) {
            let device = observation.device;
            self.registry.set_protocols(&device, protocols);
        }
        let reason = if let Err(RequestError::Refused {
            code,
            diagnostic,
            retry_after,
        }) = result
        {
            ObservationEnd::Refused {
                code,
                diagnostic,
                retry_after,
            }
        } else {
            self.events.push_back(Event::Notified { id, result });
            ObservationEnd::Stopped
        };
        if !goes_on {
            self.observations.remove(id);
            self.events
                .push_back(Event::ObservationEnded { id, reason });
        }
    }

    /// Takes the first answer to a request that observes.
    fn handle_observed(
        &mut self,
        address: &A,
        id: ObservationId,
        goes_on: bool,
        result: Result<Answer, RequestError>,
    ) {
        self.requests.remove(id.0);
        let failed = result.is_err();
        self.events.push_back(Event::Observed { id, result });
        if goes_on && !failed {
            self.observations.begin(id);
            return;
        }
        let Some(observation) = self.observations.remove(id) else {
            return;
        };
        if !failed {
            let reason = ObservationEnd::Stopped;
            self.events
                .push_back(Event::ObservationEnded { id, reason });
        } else if goes_on && let Some(peer) = self.peers.get_mut(address) {
            // The device observes, but what it sends cannot be read.
            peer.transfers.cancel(&observation.token);
        }
    }

    fn handle_response(
        &mut self,
        address: &A,
        device: Option<RegistrationId>,
        response: Packet,
        now: Duration,
    ) {
        let id = device.and_then(|device| self.requests.by_token(&device, response.get_token()));
        let Some(id) = id else {
            return;
        };
        if let Some(pending) = self.requests.get(id)
            && let Some(registration) = self.registry.get(&pending.device)
        {
            // While it sleeps they wait with no limit.
            if !registration.is_asleep() {
                let expires = now.saturating_add(self.config.request_timeout);
                self.requests.extend_restarts(&registration.id, expires);
            }
        }
        if let Some(pending) = self.requests.get_mut(id)
            && let Some(registration) = self.registry.get(&pending.device)
        {
            let observes = pending.observes;
            if pending.again {
                self.requests.remove(id);
                self.take_values(ObservationId(id), response, now);
                return;
            }
            let goes_on = succeeded(&response) && observe::sequence(&response).is_some();
            let options = self.config.decode_options(registration);
            let result = (pending.expected).read(response, now, options, &self.model);
            if let Some(protocols) = protocols(pending.expected, &result) {
                let device = pending.device;
                self.registry.set_protocols(&device, protocols);
            }
            if observes {
                self.handle_observed(address, ObservationId(id), goes_on, result);
            } else {
                self.finish(id, result);
            }
        }
    }

    /// Sends the requests that wait for the device with this address, as many as may be sent
    /// now. Those to stop observing go first.
    ///
    /// In Queue Mode one that was acknowledged has to be answered before the next (LwM2M Transport 1.1,
    /// section 6.5). When it never is, it counts until it has ended here, and for as long as one that
    /// was not acknowledged does (RFC 7252, section 4.7).
    fn send_waiting(&mut self, address: &A) {
        if let Some(peer) = self.peers.get_mut(address) {
            self.probed
                .apply(peer.identity.as_ref(), &mut peer.transfers);
        }
        let limit = self.config.transfers.exchange.nstart.max(1);
        while let Some(peer) = self.peers.get_mut(address)
            && let Some(device) = peer.current()
            && let Some(registration) = self.registry.get(&device)
            && !registration.is_asleep()
        {
            // It would wait there also while the device sleeps.
            let queue_mode = registration.parameters.queue_mode;
            let has_room = match queue_mode {
                true => peer.transfers.has_room_in_queue_mode(),
                false => peer.transfers.has_room(),
            };
            if !has_room {
                if let Some(room_at) = peer.transfers.room_at(queue_mode) {
                    let timeout = self.config.request_timeout;
                    let longest = self.config.transfers.exchange.exchange_lifetime();
                    (self.requests).wait_for_room(&device, room_at, timeout, longest);
                }
                break;
            }
            let stopped = self.stopped.get_mut(&device);
            if let Some((_, next)) = stopped.as_ref().and_then(|stopped| stopped.front())
                && peer.transfers.is_in_the_way(next)
            {
                break;
            }
            if let Some((token, observation)) = stopped.and_then(VecDeque::pop_front) {
                peer.transfers.resume(observation);
                peer.transfers.cancel(&token);
                continue;
            }
            self.stopped.remove(&device);
            let Some(id) = self.requests.next_to_send(&device, limit) else {
                break;
            };
            let Some(pending) = self.requests.get_mut(id) else {
                break;
            };
            let Stage::Waiting(request) = &pending.stage else {
                break;
            };
            let (mut packet, expected) = match request.encode(registration) {
                Ok(encoded) => encoded,
                Err(error) => {
                    self.finish(id, Err(error));
                    continue;
                }
            };
            packet.set_token(pending.token.clone());
            if pending.observes {
                observe::set_action(&mut packet, Action::Register);
            }
            // The formats that the device lists may be others since the request was made.
            pending.expected = expected;
            if pending.observes {
                self.observations.expect(ObservationId(id), expected);
            }
            match peer.transfers.send(packet) {
                Ok(message_id) => {
                    pending.stage = Stage::Sent {
                        message_id,
                        acknowledged: false,
                        last_sent: None,
                    };
                }
                // It is tried again when one of those that were sent ends.
                Err(SendError::Full | SendError::InProgress) => break,
                // The transfers say when it can be, and this is called again then.
                Err(SendError::TooFast) => break,
                Err(error) => {
                    self.finish(id, Err(RequestError::NotSent(error)));
                }
            }
        }
        self.schedule(address);
    }

    /// Ends a request with an event. Gives the address of its device, if it had not ended.
    fn finish(&mut self, id: RequestId, result: Result<Answer, RequestError>) -> Option<A> {
        let Pending {
            observes, again, ..
        } = *self.requests.get(id)?;
        let address = self.end_request(id)?;
        if !observes {
            self.events.push_back(Event::Answered { id, result });
            return Some(address);
        }
        let id = ObservationId(id);
        self.observations.remove(id);
        self.events.push_back(match result {
            Err(error) => not_observed(id, again, error),
            result => Event::Observed { id, result },
        });
        Some(address)
    }

    fn end_request(&mut self, id: RequestId) -> Option<A> {
        let pending = self.requests.remove(id)?;
        // A request ends before its registration does, or gets another address.
        let address = self.registry.get(&pending.device)?.address.clone();
        if let Stage::Sent { .. } = pending.stage
            && let Some(peer) = self.peers.get_mut(&address)
        {
            // The device may observe though its first values are lost, and is told to stop.
            if !peer.transfers.is_cancelling(&pending.token) {
                peer.transfers.let_go(&pending.token);
            }
            self.schedule(&address);
        }
        Some(address)
    }

    /// Ends the requests to a device whose address is not its own any more, or only those that were
    /// sent. Those that start an observation again go on in the time they have left, and are sent
    /// once more when the device has an address.
    fn interrupt(&mut self, device: &RegistrationId, only_sent: bool, error: &RequestError) {
        let was_sent = |pending: &Pending| matches!(pending.stage, Stage::Sent { .. });
        let asleep = (self.registry.get(device)).is_some_and(Registration::is_asleep);
        let requests = self.requests.of(device).filter(|(_, pending)| {
            let only_sent = only_sent || pending.again;
            !only_sent || was_sent(pending)
        });
        let requests: Vec<_> = requests
            .map(|(id, pending)| (id, pending.again, pending.expires, pending.limited))
            .collect();
        for (id, again, expires, limited) in requests {
            if again {
                // While it sleeps they wait with no limit.
                let expires = expires.filter(|_| limited || !asleep);
                self.ask_again(ObservationId(id), *device, expires, limited);
            } else {
                self.finish(id, Err(error.clone()));
            }
        }
    }

    /// The response to a request.
    fn handle_request(&mut self, from: &A, request: &Packet, now: Duration) -> Packet {
        // Where a device registers and sends data is no secret: it is the same in each server of LwM2M.
        let links = || format!("</{REGISTER_PATH}>,</{DATA_PATH}>");
        if let Some(response) = links::well_known(request, links) {
            return response;
        }
        let path = request.get_option(CoapOption::UriPath);
        let path: Vec<&[u8]> = path.into_iter().flatten().map(Vec::as_slice).collect();
        let result = match (path.as_slice(), request.header.code) {
            // It comes before the path (RFC 7252, section 5.8).
            (_, method) if !is_known(method) => Err(ResponseType::MethodNotAllowed.into()),
            ([rd], method) if *rd == REGISTER_PATH.as_bytes() => match method {
                MessageClass::Request(RequestType::Post) => self.register(from, request, now),
                _ => Err(ResponseType::MethodNotAllowed.into()),
            },
            ([dp], method) if *dp == DATA_PATH.as_bytes() => match method {
                MessageClass::Request(RequestType::Post) => self.receive_data(from, request, now),
                _ => Err(ResponseType::MethodNotAllowed.into()),
            },
            ([rd, id], method) if *rd == REGISTER_PATH.as_bytes() => match method {
                MessageClass::Request(RequestType::Post) => self.update(from, id, request, now),
                MessageClass::Request(RequestType::Delete) => self.deregister(from, id, now),
                _ => Err(ResponseType::MethodNotAllowed.into()),
            },
            _ => Err(ResponseType::NotFound.into()),
        };
        result.unwrap_or_else(|error| {
            let mut response = response(error.code);
            response.payload = error.diagnostic.into_bytes();
            if let Some(size) = error.max_size {
                // RFC 7959, section 2.9.3.
                response.add_option_as(CoapOption::Size1, OptionValueU32(size));
            }
            response
        })
    }

    /// Takes a Register (LwM2M Core 1.1, section 6.2.1).
    fn register(&mut self, from: &A, request: &Packet, now: Duration) -> Result<Packet, Error> {
        let parameters = Register::read(request)?;
        let (objects, left_out) = self
            .objects(request, None)?
            .ok_or_else(|| Error::bad_request("the list of objects is missing"))?;
        let endpoint =
            self.access
                .register(from, &parameters)
                .map_err(|refusal| match refusal {
                    Refusal::UnknownEndpoint => ResponseType::BadRequest,
                    Refusal::Forbidden => ResponseType::Forbidden,
                })?;
        let existing = self.registry.by_endpoint(&endpoint).map(|known| known.id);
        if existing.is_none() && self.registry.len() >= self.config.max_registrations {
            return Err(ResponseType::ServiceUnavailable.into());
        }
        let id = RegistrationId::new(&mut self.random);
        if self.registry.get(&id).is_some() {
            // The source of randomness is broken.
            return Err(ResponseType::InternalServerError.into());
        }

        let last = existing.and_then(|existing| self.registry.get(&existing));
        let queue_mode = last.is_some_and(|last| last.parameters.queue_mode);
        let is_same = last.is_some_and(|last| self.access.owns(from, last));
        if is_same && let Some(existing) = existing {
            if queue_mode {
                self.requests.hand_over(&existing, id);
            }
            // After those, which take the place of all that the new one has.
            self.restart_observations(&existing, id, &objects, now);
        }
        // Another client does not say where the one before it is.
        let replaced = existing.and_then(|existing| self.end(&existing, is_same, now));
        self.registry.insert(Registration {
            id,
            endpoint,
            address: from.clone(),
            expires_at: self.expires_at(&parameters, now),
            awake_until: self.awake_until(&parameters, now),
            parameters,
            objects,
            left_out,
            protocols: None,
        });
        self.attach(from, id);
        let left = replaced.as_ref().map(|replaced| replaced.address.clone());
        if let Some(left) = left.as_ref().filter(|left| *left != from) {
            self.expect_as_before(left, from);
        }
        self.events.push_back(Event::Registered { id, replaced });
        // Of those handed over, and of the observations that start again.
        let expires = now.saturating_add(self.config.request_timeout);
        self.requests.set_expiry(&id, Some(expires));
        if let Some(left) = left.filter(|left| is_same && left != from) {
            // The client that was there before is sent what waits for it.
            self.send_waiting(&left);
        }

        let mut created = response(ResponseType::Created);
        for segment in [REGISTER_PATH, id.as_str()] {
            created.add_option(CoapOption::LocationPath, segment.as_bytes().to_vec());
        }
        Ok(created)
    }

    /// Takes an Update (LwM2M Core 1.1, section 6.2.2).
    fn update(
        &mut self,
        from: &A,
        id: &[u8],
        request: &Packet,
        now: Duration,
    ) -> Result<Packet, Error> {
        let id = self.owned(from, id)?;
        if let Some(moved) = self.moves.get(&id)
            && moved.until > now
            && moved.from == *from
            && moved.message_id == request.header.message_id
            && moved.token == request.get_token()
        {
            // The client sent this again from where it is now, and that one came first.
            return Ok(response(ResponseType::Changed));
        }
        let registration = self.registry.get(&id).ok_or(ResponseType::NotFound)?;
        let update = Update::read(request, registration.parameters.version)?;
        let known = self.registry.get(&id).map(|known| &known.objects);
        let objects = self.objects(request, known)?;

        let mut left = None;
        if registration.address != *from {
            let previous = registration.address.clone();
            // Those that wait are sent to the new address.
            self.interrupt(&id, true, &RequestError::Moved);
            self.detach(&previous, &id, true, now);
            let moved = Move {
                from: previous,
                message_id: request.header.message_id,
                token: request.get_token().to_vec(),
                until: self.forget_at(now),
            };
            self.move_observations(&id, &moved.from, from, &RequestError::Moved);
            self.expect_as_before(&moved.from, from);
            left = Some(moved.from.clone());
            self.moves.insert(id, moved);
        }
        let mut registration = self.registry.remove(&id).ok_or(ResponseType::NotFound)?;
        let slept = registration.is_asleep();
        registration.parameters.apply(&update);
        registration.awake_until = self.awake_until(&registration.parameters, now);
        if let Some((objects, left_out)) = objects {
            registration.objects = objects;
            registration.left_out = left_out;
        }
        registration.expires_at = self.expires_at(&registration.parameters, now);
        registration.address = from.clone();
        self.registry.insert(registration);
        self.attach(from, id);
        self.events.push_back(Event::Updated(id));
        if slept {
            self.wake(&id, now);
        }
        if let Some(left) = left {
            // The client that was there before is sent what waits for it.
            self.send_waiting(&left);
        }
        Ok(response(ResponseType::Changed))
    }

    /// Takes a De-register (LwM2M Core 1.1, section 6.2.3).
    fn deregister(&mut self, from: &A, id: &[u8], now: Duration) -> Result<Packet, Error> {
        let id = self.owned(from, id)?;
        let registration = self.end(&id, true, now);
        // The client is here, and carries out requests until it has the answer.
        self.hold(from);
        if let Some(registration) = registration {
            self.send_waiting(&registration.address);
            self.events.push_back(Event::Deregistered(registration));
        }
        Ok(response(ResponseType::Deleted))
    }

    /// Takes a Send (LwM2M Core 1.1, section 6.4.6).
    ///
    /// Values of an instance that is not registered have to be an error (LwM2M Transport 1.1, table
    /// 6.7.-4). Those of one that is, but of an object whose version is not supported, are to be
    /// ignored (LwM2M Core 1.1, section 5.2.2).
    fn receive_data(&mut self, from: &A, request: &Packet, now: Duration) -> Result<Packet, Error> {
        // Nothing in the message says of which registration it is.
        let registration = self.by_address(from).map(|registration| registration.id);
        let registration = registration.and_then(|id| self.registry.get(&id));
        let Some(registration) = registration else {
            return Err(Error {
                diagnostic: "the client is not registered".into(),
                ..ResponseType::NotFound.into()
            });
        };
        let format = request.get_first_option_as::<OptionValueU16>(CoapOption::ContentFormat);
        let Some(Ok(OptionValueU16(format))) = format else {
            return Err(Error::bad_request("the content format is missing"));
        };
        let format = DataFormat::from_content_format(format)
            .filter(|format| matches!(format, DataFormat::SenmlJson | DataFormat::SenmlCbor))
            .ok_or(ResponseType::UnsupportedContentFormat)?;
        let options = self.config.decode_options(registration);
        let left_out = &registration.left_out;
        // The model is not for a version that is not known.
        let value_type = |object, resource| {
            let of_object = |id: &ObjectId| Path::Object(object).contains(&(*id).into());
            match left_out.iter().any(of_object) {
                true => None,
                false => (self.model)(object, resource),
            }
        };
        let mut nodes = format
            .decode(Path::Root, &request.payload, options, value_type)
            .map_err(|error| match error {
                // RFC 7252, section 5.9.2.9.
                DecodeError::TooManyValues => Error {
                    diagnostic: format!("{error}"),
                    ..ResponseType::RequestEntityTooLarge.into()
                },
                _ => Error::bad_request(error),
            })?;
        let instance = |node: &Node| match node.path {
            Path::Instance(object, instance)
            | Path::Resource(object, instance, _)
            | Path::ResourceInstance(object, instance, ..) => {
                Some(ObjectId::Instance(object, instance))
            }
            Path::Root | Path::Object(_) => None,
        };
        let is_ignored = |node: &Node| instance(node).is_some_and(|id| left_out.contains(&id));
        let is_registered = |node: &Node| {
            let is_listed = |id| (registration.objects.objects.iter()).any(|link| link.id == id);
            instance(node).is_some_and(is_listed)
        };
        let unknown = (nodes.iter()).find(|node| !is_registered(node) && !is_ignored(node));
        if let Some(node) = unknown {
            return Err(Error {
                diagnostic: format!("{} is not of a registered instance", node.path),
                ..ResponseType::NotFound.into()
            });
        }
        let count = nodes.len();
        nodes.retain(|node| !is_ignored(node));
        let is_all_ignored = nodes.is_empty() && count > 0;
        if !is_all_ignored && !self.access.takes(registration, &nodes) {
            return Err(Error::bad_request("the server does not take this"));
        }
        let id = registration.id;
        if !is_all_ignored {
            if let Some(protocols) = Protocols::said(&nodes) {
                self.registry.set_protocols(&id, protocols);
            }
            self.events.push_back(Event::Sent { id, nodes });
        }
        self.heard(&id, now, now);
        Ok(response(ResponseType::Changed))
    }

    /// The registration with this ID, if it is of the client that sends this. If not, that is
    /// another client than any that is registered here, and carries out requests until it has the
    /// answer.
    fn owned(&mut self, from: &A, id: &[u8]) -> Result<RegistrationId, Error> {
        let owned = self
            .registry
            .find(id)
            .filter(|registration| self.access.owns(from, registration))
            .map(|registration| registration.id);
        if owned.is_none() {
            self.hold(from);
        }
        owned.ok_or(ResponseType::NotFound.into())
    }

    /// The objects in the payload of a Register or an Update, if it has one, and what was left out.
    ///
    /// What an Update does not say of the root stays as it is `known`: Leshan's client lists its
    /// root, with the content formats, only when it registers.
    fn objects(
        &self,
        request: &Packet,
        known: Option<&ObjectLinks>,
    ) -> Result<Option<(ObjectLinks, Vec<ObjectId>)>, Error> {
        if request.payload.is_empty() {
            return Ok(None);
        }
        // One that does not say is taken as what it has to be (LwM2M Core 1.1, section 6.2.1).
        if request.get_option(CoapOption::ContentFormat).is_some()
            && request.get_content_format() != Some(ContentFormat::ApplicationLinkFormat)
        {
            return Err(ResponseType::UnsupportedContentFormat.into());
        }
        if request.payload.len() > self.config.max_objects_size {
            return Err(Error {
                max_size: u32::try_from(self.config.max_objects_size).ok(),
                ..ResponseType::RequestEntityTooLarge.into()
            });
        }
        let text = core::str::from_utf8(&request.payload)
            .map_err(|_| Error::bad_request("the list of objects is not text"))?;
        let (mut objects, mut left_out) = ObjectLinks::read(text).map_err(Error::bad_request)?;
        if let Some(known) = known {
            // Then no object is found where they are otherwise.
            if objects.objects.is_empty()
                && objects.alternate_path().is_none()
                && let Some(path) = known.alternate_path()
            {
                let with_root = format!("{text},<{}>;rt=\"oma.lwm2m\"", path.as_str());
                (objects, left_out) = ObjectLinks::read(&with_root).map_err(Error::bad_request)?;
            }
            if objects.content_formats.is_empty() {
                objects.content_formats.clone_from(&known.content_formats);
            }
        }
        Ok(Some((objects, left_out)))
    }

    /// When a registration ends if nothing more comes after `now`.
    fn expires_at(&self, parameters: &Register, now: Duration) -> Option<Duration> {
        let lifetime = Duration::from_secs(parameters.lifetime.into());
        (!lifetime.is_zero()).then(|| {
            now.saturating_add(lifetime)
                .saturating_add(self.config.grace)
        })
    }

    /// When a device goes to sleep if nothing more comes after `now`.
    fn awake_until(&self, parameters: &Register, now: Duration) -> Option<Duration> {
        let until = now.saturating_add(self.config.awake_time);
        parameters.queue_mode.then_some(until)
    }

    /// Notes which devices sleep by now, and ends the registrations whose lifetime has.
    fn expire(&mut self, now: Duration) {
        while let Some((_, id)) = self.registry.next_asleep().filter(|(at, _)| *at <= now) {
            self.fall_asleep(&id);
        }
        while let Some(id) = self.registry.expired(now) {
            let registration = self.end(&id, false, now);
            self.events.extend(registration.map(Event::Expired));
        }
    }

    /// Ends a registration. `left` is whether its client has said that it is not at its address any
    /// more, or registers again.
    fn end(&mut self, id: &RegistrationId, left: bool, now: Duration) -> Option<Registration<A>> {
        let requests: Vec<_> = self.requests.of(id).map(|(id, _)| id).collect();
        for request in requests {
            self.finish(request, Err(RequestError::NotRegistered));
        }
        self.moves.remove(id);
        self.stopped.remove(id);
        for observation in self.observations.of(id) {
            self.withdraw(observation);
            self.observations.remove(observation);
            self.events.push_back(Event::ObservationEnded {
                id: observation,
                reason: ObservationEnd::NotRegistered,
            });
        }
        let registration = self.registry.remove(id)?;
        self.detach(&registration.address, id, left, now);
        Some(registration)
    }

    /// Expects nothing more of an observation from its device. The device is not told, as it
    /// registers again or is gone.
    fn withdraw(&mut self, id: ObservationId) {
        self.end_request(id.0);
        if let Some(observation) = self.observations.get(id)
            && let Some(registration) = self.registry.get(&observation.device)
            && let Some(peer) = self.peers.get_mut(&registration.address)
        {
            peer.transfers.let_go(&observation.token);
        }
    }

    /// Gives the observations of a client that registers again to its new registration, and asks
    /// for them once more (LwM2M Core 1.1, section 6.4.1).
    fn restart_observations(
        &mut self,
        last: &RegistrationId,
        to: RegistrationId,
        objects: &ObjectLinks,
        now: Duration,
    ) {
        if !self.config.restart_observations {
            return;
        }
        let Some(last) = self.registry.get(last) else {
            return;
        };
        let ids = self.observations.of(&last.id).into_iter();
        let observations: Vec<_> = ids
            .filter_map(|id| {
                let observation = self.observations.get(id)?;
                let mut paths = observation.what.paths().iter();
                let mut listed = paths.clone().filter(|path| lists(&last.objects, **path));
                let is_gone = observation.begun
                    && listed.next().is_some()
                    && !paths.any(|path| lists(objects, *path));
                // Those with no time of their own get it with the others that wait.
                let expires = match observation.begun {
                    true => (observation.what.timeout()).map(|limit| now.saturating_add(limit)),
                    false => observation.first_until,
                };
                Some((id, is_gone, expires))
            })
            .collect();
        for (id, is_gone, expires) in observations {
            if is_gone {
                self.withdraw(id);
                self.observations.remove(id);
                let reason = ObservationEnd::NotListed;
                self.events
                    .push_back(Event::ObservationEnded { id, reason });
            } else {
                self.ask_again(id, to, expires, expires.is_some());
            }
        }
    }

    /// Asks for an observation with a new request, in place of any there was, once the device can be
    /// sent one.
    fn ask_again(
        &mut self,
        id: ObservationId,
        device: RegistrationId,
        expires: Option<Duration>,
        limited: bool,
    ) {
        self.withdraw(id);
        let Some(mut observation) = self.observations.remove(id) else {
            return;
        };
        let mut token = [0; TOKEN_LENGTH];
        self.random.fill(&mut token);
        if self.observations.by_token(&token).is_some() {
            // The source of randomness is broken.
            let error = RequestError::NotSent(SendError::TokenInUse);
            self.events
                .push_back(not_observed(id, observation.begun, error));
            return;
        }
        let pending = Pending {
            device,
            expires,
            allowed_until: expires,
            limited,
            token: token.to_vec(),
            expected: observation.expected,
            observes: true,
            again: observation.begun,
            stage: Stage::Waiting(observation.what.as_read()),
        };
        self.requests.add_as(id.0, pending);
        observation.device = device;
        observation.token = token.to_vec();
        self.observations.add(id, observation);
    }

    /// Expects the notifications of a device from its new address, which may be the same. The rest
    /// of one that comes in blocks is not asked for any more, which `error` is for.
    fn move_observations(
        &mut self,
        device: &RegistrationId,
        from: &A,
        to: &A,
        error: &RequestError,
    ) {
        for id in self.observations.of(device) {
            // Those that have no first answer yet are not known to the device's address.
            if let Some(observation) = self.observations.get(id)
                && let Some(peer) = self.peers.get_mut(from)
                && let Some(moved) = peer.transfers.take_observation(&observation.token)
                && let Some(peer) = self.peers.get_mut(to)
            {
                let (interrupted, last) = (moved.was_interrupted(), moved.has_ended());
                peer.transfers.resume(moved);
                if interrupted {
                    self.lose_notification(id, error.clone(), last);
                }
            }
        }
        self.schedule(from);
    }

    /// Notes that a device has another address. It may still notify of what it was observed at from
    /// the one before. That keeps its count, as another device may be there too: at worst a device
    /// that goes back soon is taken to notify when it does not.
    fn expect_as_before(&mut self, before: &A, now: &A) {
        let before = self.peers.get(before);
        let requests = before.map_or(0, |peer| peer.transfers.fetch_observes());
        if let Some(peer) = self.peers.get_mut(now) {
            peer.transfers.expect_fetch_notifications(requests);
        }
    }

    /// Notes that the client with this registration has this address, and that it is the last that
    /// was heard there.
    fn attach(&mut self, address: &A, id: RegistrationId) {
        let Some(peer) = self.peers.get_mut(address) else {
            return;
        };
        let last = peer.current();
        if last != Some(id) {
            peer.take(&id, true);
            peer.registrations.push(id);
        }
        if let Some(at) = peer.forget_at.take() {
            self.forgetting.remove(&(at, address.clone()));
        }
        if let Some(last) = last.filter(|last| *last != id) {
            self.silence(&last, address);
        }
    }

    /// Stops all that is under way to the device that had this address until now.
    fn silence(&mut self, device: &RegistrationId, address: &A) {
        let error = RequestError::AddressTaken;
        // What waits for one that sleeps is sent to where it is when it wakes.
        let asleep = (self.registry.get(device)).is_some_and(Registration::is_asleep);
        self.interrupt(device, asleep, &error);
        self.move_observations(device, address, address, &error);
        if let Some(peer) = self.peers.get_mut(address) {
            peer.transfers.keep_reads();
        }
        self.schedule(address);
    }

    /// Sends no more requests to an address, until a client with a registration is heard there.
    fn hold(&mut self, address: &A) {
        if let Some(peer) = self.peers.get_mut(address)
            && let Some(current) = peer.current()
        {
            peer.superseded = peer.registrations.len();
            self.silence(&current, address);
        }
    }

    /// Notes that this registration does not have this address any more. `left` is whether its
    /// client has said so.
    fn detach(&mut self, address: &A, id: &RegistrationId, left: bool, now: Duration) {
        let forget_at = self.forget_at(now);
        if let Some(peer) = self.peers.get_mut(address) {
            if peer.current() == Some(*id) {
                // A read that was sent goes on until the client has it, so that the next request to this
                // address does not have to wait until it does not count any more.
                peer.transfers.keep_reads();
            }
            peer.take(id, left);
            if peer.registrations.is_empty() && peer.forget_at.is_none() {
                peer.forget_at = Some(forget_at);
                self.forgetting.insert((forget_at, address.clone()));
            }
        }
        self.schedule(address);
    }
}

/// Says that an observation is not made, or not `again`.
fn not_observed<A>(id: ObservationId, again: bool, error: RequestError) -> Event<A> {
    if again {
        let reason = ObservationEnd::not_restarted(error);
        return Event::ObservationEnded { id, reason };
    }
    let result = Err(error);
    Event::Observed { id, result }
}

/// What an answer says of how the device can fetch a firmware package, if it is to a request for all of
/// that.
fn protocols(expected: Expected, answer: &Result<Answer, RequestError>) -> Option<Protocols> {
    let Expected::Nodes(_, _, Some(path)) = expected else {
        return None;
    };
    match answer {
        Ok(Answer {
            content: Content::Nodes(nodes),
            ..
        }) => Protocols::answered(path, nodes),
        Err(RequestError::Refused { code, .. }) if *code == StatusCode::NOT_FOUND => {
            Protocols::not_found(path)
        }
        _ => None,
    }
}

/// Whether this is a method that something here has.
fn is_known(method: MessageClass) -> bool {
    matches!(
        method,
        MessageClass::Request(RequestType::Post | RequestType::Delete)
    )
}

/// Whether a client lists what is at a path: the instance, or for an object that or any instance.
fn lists(objects: &ObjectLinks, path: Path) -> bool {
    let is_there = |id| match path {
        Path::Root => true,
        Path::Object(object) => {
            matches!(id, ObjectId::Object(of) | ObjectId::Instance(of, _) if of == object)
        }
        Path::Instance(object, instance)
        | Path::Resource(object, instance, _)
        | Path::ResourceInstance(object, instance, ..) => {
            id == ObjectId::Instance(object, instance)
        }
    };
    objects.objects.iter().any(|link| is_there(link.id))
}

/// The token of a response that is confirmable or non-confirmable (RFC 7252, section 3).
fn notification_token(datagram: &[u8]) -> Option<&[u8]> {
    let (&[first, code, ..], rest) = datagram.split_first_chunk::<4>()?;
    if first >> 5 != 0b010 || !(64..192).contains(&code) {
        return None;
    }
    rest.get(..usize::from(first & 0xF))
}

/// What a request that is refused is answered.
struct Error {
    code: ResponseType,
    /// For a person who reads the answer (RFC 7252, section 5.5.2).
    diagnostic: String,
    /// The largest payload that is taken, when that is why.
    max_size: Option<u32>,
}

impl Error {
    fn bad_request(diagnostic: impl ToString) -> Self {
        Self {
            diagnostic: diagnostic.to_string(),
            ..ResponseType::BadRequest.into()
        }
    }
}

impl From<ResponseType> for Error {
    fn from(code: ResponseType) -> Self {
        Self {
            code,
            diagnostic: String::new(),
            max_size: None,
        }
    }
}

impl From<ParameterError> for Error {
    fn from(error: ParameterError) -> Self {
        let code = match error {
            ParameterError::UnsupportedVersion => ResponseType::PreconditionFailed,
            _ => ResponseType::BadRequest,
        };
        Self {
            diagnostic: error.to_string(),
            ..code.into()
        }
    }
}

pub(crate) fn response(code: ResponseType) -> Packet {
    let mut response = Packet::new();
    response.header.code = MessageClass::Response(code);
    response
}

/// Takes the address of a timer that has passed, if one has.
pub(crate) fn take_due<A: Ord>(timers: &mut BTreeSet<(Duration, A)>, now: Duration) -> Option<A> {
    if timers.first()?.0 > now {
        return None;
    }
    timers.pop_first().map(|(_, address)| address)
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use crate::{AnyNameFromAnywhere, NamesByAddress, ParseRegistrationIdError};
    use alloc::{borrow::ToOwned, vec};
    use core::cell::Cell;
    use lwm2m_client::{Client, Event as ClientEvent, objects};
    use lwm2m_core::coap::MessageType;

    /// An address: a host and a port.
    type Address = (&'static str, u16);
    type TestServer<P = AnyNameFromAnywhere> = Server<Address, fn(&mut [u8]), P>;

    const START: Duration = Duration::from_secs(1000);
    const HOME: Address = ("home", 1);
    const AWAY: Address = ("away", 2);
    const OBJECTS: &str = "</1/0>,</3/0>";
    const CON: u8 = 0x40;
    const NON: u8 = 0x50;
    const POST: u8 = 2;
    const DELETE: u8 = 4;

    fn seconds(seconds: u64) -> Duration {
        Duration::from_secs(seconds)
    }

    /// Not random, but different each time, and the same in every run of a test.
    fn count(bytes: &mut [u8]) {
        std::thread_local!(static NEXT: Cell<u32> = const { Cell::new(1) });
        let mut next = NEXT.replace(NEXT.get() + 1);
        for byte in bytes {
            *byte = (next & 63) as u8;
            next >>= 6;
        }
    }

    fn server_with(config: Config) -> TestServer {
        Server::with_access(config, count as fn(&mut [u8]), AnyNameFromAnywhere)
    }

    fn server() -> TestServer {
        server_with(Config::default())
    }

    /// A request, such as `/rd?ep=dev&lt=60`, with a message ID no other of the test has.
    fn request(kind: u8, method: u8, uri: &str, payload: &str) -> Packet {
        std::thread_local!(static NEXT: Cell<u16> = const { Cell::new(1) });
        let [high, low] = NEXT.replace(NEXT.get() + 1).to_be_bytes();
        let mut request = Packet::from_bytes(&[kind, method, high, low]).unwrap();
        request.set_token(vec![high, low]);
        let (path, query) = uri.split_once('?').unwrap_or((uri, ""));
        for segment in path.split('/').skip(1) {
            request.add_option(CoapOption::UriPath, segment.into());
        }
        for parameter in query.split('&').filter(|text| !text.is_empty()) {
            request.add_option(CoapOption::UriQuery, parameter.into());
        }
        if !payload.is_empty() {
            request.set_content_format(ContentFormat::ApplicationLinkFormat);
            request.payload = payload.into();
        }
        request
    }

    fn register_request(endpoint: &str, lifetime: u32) -> Packet {
        let uri = format!("/rd?ep={endpoint}&lt={lifetime}&lwm2m=1.1");
        request(CON, POST, &uri, OBJECTS)
    }

    fn sent<P: Access<Address>>(
        server: &mut TestServer<P>,
        now: Duration,
    ) -> Vec<(Address, Vec<u8>)> {
        core::iter::from_fn(|| server.poll_transmit(now)).collect()
    }

    fn events<P: Access<Address>>(server: &mut TestServer<P>) -> Vec<Event<Address>> {
        core::iter::from_fn(|| server.poll_event()).collect()
    }

    /// Gives the server a request, and takes the one response to it.
    fn exchange<P: Access<Address>>(
        server: &mut TestServer<P>,
        from: Address,
        request: &Packet,
        now: Duration,
    ) -> Packet {
        server.receive(from, &request.to_bytes().unwrap(), now);
        let [(to, datagram)] = &sent(server, now)[..] else {
            panic!("not one response");
        };
        assert_eq!(*to, from);
        let response = Packet::from_bytes(datagram).unwrap();
        assert_eq!(response.get_token(), request.get_token());
        response
    }

    /// The largest body that a refusal says is taken.
    fn max_size(refusal: &Packet) -> Option<usize> {
        let size = refusal.get_first_option_as::<OptionValueU32>(CoapOption::Size1)?;
        Some(size.unwrap().0 as usize)
    }

    /// The code of the response, such as `4.04`.
    fn code<P: Access<Address>>(
        server: &mut TestServer<P>,
        from: Address,
        request: &Packet,
        now: Duration,
    ) -> String {
        exchange(server, from, request, now).header.get_code()
    }

    /// Registers, and gives the ID.
    fn register<P: Access<Address>>(
        server: &mut TestServer<P>,
        from: Address,
        endpoint: &str,
        lifetime: u32,
    ) -> RegistrationId {
        let request = register_request(endpoint, lifetime);
        let created = exchange(server, from, &request, START);
        assert_eq!(created.header.get_code(), "2.01");
        let location = created.get_option(CoapOption::LocationPath).unwrap();
        let location: Vec<_> = location.iter().map(Vec::as_slice).collect();
        let [b"rd", id] = location[..] else {
            panic!("not under /rd");
        };
        id.try_into().unwrap()
    }

    fn update(id: &RegistrationId, query: &str, objects: &str) -> Packet {
        request(CON, POST, &format!("/rd/{id}{query}"), objects)
    }

    fn deregister(id: &RegistrationId) -> Packet {
        request(CON, DELETE, &format!("/rd/{id}"), "")
    }

    #[test]
    fn a_client_stays_registered_until_it_deregisters() {
        let mut server = server();
        let mut objects = (objects::Server::new(1, 300), objects::Device::default());
        let mut client = Client::new(
            Register::new("dev", 300),
            &mut objects,
            lwm2m_client::Config::default(),
            count,
        )
        .unwrap();
        // Runs both until neither has anything to send.
        let mut run = |client: &mut Client<_>, objects: &mut (_, _), now| {
            loop {
                let up: Vec<_> = core::iter::from_fn(|| client.poll_transmit(now)).collect();
                up.iter()
                    .for_each(|datagram| server.receive(HOME, datagram, now));
                let down = sent(&mut server, now);
                down.iter()
                    .for_each(|(_, datagram)| client.receive(datagram, objects, now));
                if up.is_empty() && down.is_empty() {
                    let from_client: Vec<_> = core::iter::from_fn(|| client.poll_event()).collect();
                    return (from_client, events(&mut server));
                }
            }
        };

        let mut now = START;
        client.register(now);
        let (from_client, from_server) = run(&mut client, &mut objects, now);
        assert_eq!(from_client, [ClientEvent::Registered]);
        let [Event::Registered { id, replaced: None }] = from_server[..] else {
            panic!("not registered");
        };

        for _ in 0..10 {
            now = client.poll_timeout().unwrap();
            client.handle_timeout(&mut objects, now);
            let events = run(&mut client, &mut objects, now);
            assert_eq!(
                events,
                (vec![ClientEvent::Updated], vec![Event::Updated(id)])
            );
        }
        assert!(now > START + seconds(300));

        let account = objects::ServerInstance::new(2, 300);
        objects.0.accounts.insert(1, account);
        client.objects_changed(&mut objects, now);
        assert_eq!(run(&mut client, &mut objects, now).1, [Event::Updated(id)]);

        client.deregister(now);
        let (from_client, from_server) = run(&mut client, &mut objects, now);
        assert_eq!(from_client, [ClientEvent::Deregistered]);
        let [Event::Deregistered(registration)] = &from_server[..] else {
            panic!("not deregistered");
        };
        let links = registration.objects.to_string();
        assert!(
            links.ends_with(",</1>;ver=1.1,</1/0>,</1/1>,</3>;ver=1.1,</3/0>"),
            "{links}"
        );
        assert_eq!(server.registrations().len(), 0);
    }

    #[test]
    fn what_leshan_sends_registers() {
        // From Leshan 2.0.0-M18's demo client, with `-n dev-1 -l 20 -q -aa foo=bar`.
        let datagram = b"\x48\x02\xb4\x29\x80\xd8\xd6\xc1\x34\xa6\xda\x44\xb2rd\x11\x28\x35lt=20\
            \x01Q\x04b=UT\x08ep=dev-1\x09lwm2m=1.1\x07foo=bar\xff</>;rt=\"oma.lwm2m\";\
            ct=\"60 110 112 11542 11543\",</1/0>,</3>;ver=1.2,</3/0>,</6/0>,</3303>;ver=1.1,\
            </3303/0>,</3442/0>";
        let mut server = server();
        server.receive(HOME, datagram, START);
        let registration = server.by_endpoint("dev-1").unwrap();
        assert!(registration.parameters.queue_mode);
        assert_eq!(registration.parameters.lifetime, 20);
        assert_eq!(registration.objects.objects.len(), 7);
        assert_eq!(registration.objects.content_formats.len(), 5);
        assert_eq!(sent(&mut server, START).len(), 1);
    }

    /// LwM2M Core 1.1, sections 6.2.1 and 6.2.2.
    #[test]
    fn an_object_with_a_version_that_cannot_be_read_does_not_stop_a_register_or_an_update() {
        let mut server = server();
        let objects = "</1/0>,</3/0>,</26241>;ver=1.300,</26241/0>";
        let register = request(CON, POST, "/rd?ep=dev&lt=60&lwm2m=1.1", objects);
        assert_eq!(code(&mut server, HOME, &register, START), "2.01");
        let registration = server.by_endpoint("dev").unwrap();
        assert_eq!(registration.objects.to_string(), "</1/0>,</3/0>");
        let left_out = [ObjectId::Object(26241), ObjectId::Instance(26241, 0)];
        assert_eq!(registration.left_out, left_out);

        let id = registration.id;
        let objects = "</1/0>,</3/0>,</26241>;ver=x,</26241/0>,</5/0>";
        assert_eq!(
            code(&mut server, HOME, &update(&id, "", objects), START),
            "2.04"
        );
        let registration = server.by_endpoint("dev").unwrap();
        assert_eq!(registration.objects.to_string(), "</1/0>,</3/0>,</5/0>");
        assert_eq!(registration.left_out, left_out);

        // One without objects changes nothing of them, and the version may be right the next time.
        let id = registration.id;
        for (objects, expected) in [("", &left_out[..]), ("</26241>;ver=1.3,</26241/0>", &[])] {
            assert_eq!(
                code(&mut server, HOME, &update(&id, "", objects), START),
                "2.04"
            );
            let registration = server.by_endpoint("dev").unwrap();
            assert_eq!(registration.left_out, expected);
        }
    }

    #[test]
    fn what_an_update_without_the_root_leaves_out_is_found_under_the_alternate_path() {
        let mut server = server();
        let uri = "/rd?ep=dev&lt=60&lwm2m=1.1";
        let register = request(CON, POST, uri, "</m>;rt=\"oma.lwm2m\",</m/3/0>");
        assert_eq!(code(&mut server, HOME, &register, START), "2.01");
        let id = server.by_endpoint("dev").unwrap().id;
        let update = update(&id, "", "</m/3/0>,</m/9>;ver=x,</m/9/0>");
        assert_eq!(code(&mut server, HOME, &update, START), "2.04");
        let registration = server.by_endpoint("dev").unwrap();
        let expected = "</m>;rt=\"oma.lwm2m\",</m/3/0>";
        assert_eq!(registration.objects.to_string(), expected);
        let left_out = [ObjectId::Object(9), ObjectId::Instance(9, 0)];
        assert_eq!(registration.left_out, left_out);
    }

    #[test]
    fn a_registration_is_found_by_name_by_id_and_by_address() {
        let mut server = server();
        let id = register(&mut server, HOME, "dev", 60);
        register(&mut server, AWAY, "other", 60);
        let registration = server.by_endpoint("dev").unwrap().clone();
        assert_eq!(registration.id, id);
        assert_eq!(registration.address, HOME);
        assert_eq!(registration.objects.to_string(), OBJECTS);
        assert_eq!(server.by_id(&id), Some(&registration));
        assert_eq!(server.by_address(&HOME), Some(&registration));
        assert_eq!(server.registrations().len(), 2);
        assert_eq!(server.by_endpoint("nobody"), None);
        assert_eq!(
            "short".parse::<RegistrationId>(),
            Err(ParseRegistrationIdError)
        );
        assert_eq!(id.to_string().parse(), Ok(id));
        assert_eq!(server.by_address(&("elsewhere", 1)), None);
    }

    #[test]
    fn a_version_1_0_client_registers_and_turns_queue_mode_off() {
        let mut server = server();
        let uri = "/rd?ep=dev&lt=60&lwm2m=1.0&b=UQ";
        let request = request(CON, POST, uri, OBJECTS);
        assert_eq!(code(&mut server, HOME, &request, START), "2.01");
        let registration = server.by_endpoint("dev").unwrap();
        assert!(registration.parameters.queue_mode);
        let id = registration.id;
        let update = update(&id, "?b=U", "");
        assert_eq!(code(&mut server, HOME, &update, START), "2.04");
        assert!(!server.by_endpoint("dev").unwrap().parameters.queue_mode);
    }

    #[test]
    fn a_wrong_register_is_refused() {
        let query = "ep=dev&lt=60&lwm2m=1.1";
        for (uri, payload, expected) in [
            ("/rd?lt=60&lwm2m=1.1", OBJECTS, "4.00"),
            ("/rd?ep=dev&lwm2m=1.1", OBJECTS, "4.00"),
            ("/rd?ep=dev&lt=60", OBJECTS, "4.00"),
            ("/rd?ep=dev&lt=x&lwm2m=1.1", OBJECTS, "4.00"),
            ("/rd?ep=dev&lt=60&lwm2m=9.0", OBJECTS, "4.12"),
            ("/rd?ep=dev&lt=60&lwm2m=2.0", OBJECTS, "4.12"),
            (&format!("/rd?{query}"), "", "4.00"),
            (&format!("/rd?{query}"), "</1/0", "4.00"),
            (&format!("/other?{query}"), OBJECTS, "4.04"),
            (&format!("/rd/a/b?{query}"), OBJECTS, "4.04"),
        ] {
            let mut server = server();
            let request = request(CON, POST, uri, payload);
            let answer = exchange(&mut server, HOME, &request, START);
            assert_eq!(answer.header.get_code(), expected, "{uri}");
            // What it says of why is text (RFC 7252, section 5.5.2).
            let why = core::str::from_utf8(&answer.payload).unwrap();
            if payload.is_empty() {
                assert_eq!(why, "the list of objects is missing");
            }
            assert_eq!(server.registrations().len(), 0);
            assert_eq!(events(&mut server), []);
        }
    }

    /// RFC 6690, section 4.
    #[test]
    fn the_paths_of_the_server_are_found_at_the_well_known_one() {
        let mut server = server();
        let links = request(CON, 1, "/.well-known/core", "");
        let answer = exchange(&mut server, HOME, &links, START);
        assert_eq!(answer.header.get_code(), "2.05");
        assert_eq!(answer.payload, b"</rd>,</dp>");
        let format = answer.get_content_format();
        assert_eq!(format, Some(ContentFormat::ApplicationLinkFormat));
        let post = request(CON, 2, "/.well-known/core", "");
        assert_eq!(code(&mut server, HOME, &post, START), "4.05");
    }

    #[test]
    fn a_request_that_is_not_understood_is_refused() {
        let mut server = server();
        let id = register(&mut server, HOME, "dev", 60);
        let known = server.by_id(&id).unwrap().clone();
        // GET, PUT, FETCH, PATCH and iPATCH.
        for method in [1, 3, 5, 6, 7] {
            for path in ["/rd", &format!("/rd/{id}?lt=90"), "/rd/0123456789abcdef"] {
                let wrong = request(CON, method, path, "");
                assert_eq!(code(&mut server, HOME, &wrong, START), "4.05", "{method}");
            }
        }

        // A method that is not known (RFC 7252, section 5.8).
        for path in [
            "/rd",
            "/dp",
            "/rd/0123456789abcdef",
            "/",
            "/other",
            "/rd/a/b",
        ] {
            for method in [1, 3, 5, 6, 7, 8, 31] {
                let mut unknown = request(CON, 1, path, "");
                unknown.header.code = MessageClass::from(method);
                let answer = code(&mut server, HOME, &unknown, START);
                assert_eq!(answer, "4.05", "{method} {path}");
            }
        }

        let mut json = register_request("dev", 60);
        json.clear_all_options();
        for (option, value) in register_request("dev", 60).options() {
            if CoapOption::from(*option) != CoapOption::ContentFormat {
                json.set_option(CoapOption::from(*option), value.clone());
            }
        }
        json.set_content_format(ContentFormat::ApplicationJSON);
        assert_eq!(code(&mut server, HOME, &json, START), "4.15");

        // The list of objects is in UTF-8 (RFC 6690, section 2).
        let mut not_text = register_request("dev", 60);
        not_text.payload = b"</3/0>;x=\"\xff\"".to_vec();
        assert_eq!(code(&mut server, HOME, &not_text, START), "4.00");

        // One that is critical and not known.
        let mut unknown = register_request("dev", 60);
        unknown.add_option(CoapOption::IfNoneMatch, vec![]);
        assert_eq!(code(&mut server, HOME, &unknown, START), "4.02");
        unknown.header.set_type(MessageType::NonConfirmable);
        unknown.header.message_id = unknown.header.message_id.wrapping_add(0x8000);
        server.receive(HOME, &unknown.to_bytes().unwrap(), START);
        assert_eq!(sent(&mut server, START), []);

        for option in [CoapOption::ProxyUri, CoapOption::ProxyScheme] {
            let mut proxied = register_request("dev", 60);
            proxied.add_option(option, b"coap".to_vec());
            assert_eq!(code(&mut server, HOME, &proxied, START), "5.05");
        }

        assert!(server.registrations().eq([&known]));
    }

    #[test]
    fn an_option_that_is_malformed_or_repeated_is_as_one_that_is_not_understood() {
        for (option, values, expected) in [
            // Elective. The one that is there already is the first.
            (CoapOption::ContentFormat, &[&[1, 2, 3][..]][..], "2.01"),
            (CoapOption::Unknown(65000), &[&[]], "2.01"),
            // Critical.
            (CoapOption::UriPort, &[&[0x16, 0x33]], "2.01"),
            (CoapOption::UriPort, &[&[1], &[1]], "4.02"),
            (CoapOption::UriHost, &[b"lwm2m.example.com"], "2.01"),
            (CoapOption::UriHost, &[&[]], "4.02"),
            (CoapOption::Accept, &[&[1, 2, 3]], "4.02"),
        ] {
            let mut register = register_request("dev", 60);
            for value in values {
                register.add_option(option, value.to_vec());
            }
            let mut server = server();
            assert_eq!(code(&mut server, HOME, &register, START), expected);
            let registered = usize::from(expected == "2.01");
            assert_eq!(server.registrations().len(), registered);
        }

        // With no other, it is as if there were none.
        let mut register = register_request("dev", 60);
        register.set_option(CoapOption::ContentFormat, [vec![1, 2, 3]].into());
        assert_eq!(code(&mut server(), HOME, &register, START), "2.01");
    }

    #[test]
    fn garbage_registers_nobody() {
        let mut server = server();
        let mut text = register_request("dev", 60);
        text.payload = vec![0xC3, 0x28];
        assert_eq!(code(&mut server, HOME, &text, START), "4.00");
        let valid = register_request("dev", 60).to_bytes().unwrap();
        let payload = valid.iter().position(|byte| *byte == 0xFF).unwrap();
        for length in 0..=payload {
            server.receive(AWAY, &valid[..length], START);
        }
        for byte in 0..=u8::MAX {
            server.receive(AWAY, &[byte; 40], START);
        }
        assert_eq!(server.registrations().len(), 0);
    }

    #[test]
    fn a_repeated_register_is_answered_the_same_and_done_once() {
        let mut server = server();
        let request = register_request("dev", 60);
        let first = exchange(&mut server, HOME, &request, START);
        let again = exchange(&mut server, HOME, &request, START + seconds(2));
        assert_eq!(first.to_bytes(), again.to_bytes());
        assert_eq!(events(&mut server).len(), 1);
    }

    #[test]
    fn a_register_that_is_not_confirmable_is_answered() {
        let mut server = server();
        let request = request(NON, POST, "/rd?ep=dev&lt=60&lwm2m=1.1", OBJECTS);
        let response = exchange(&mut server, HOME, &request, START);
        assert_eq!(response.header.get_code(), "2.01");
        assert_eq!(response.header.get_type(), MessageType::NonConfirmable);
    }

    #[test]
    fn a_second_register_replaces_the_first_also_from_another_address() {
        for second in [HOME, AWAY] {
            let mut server = server();
            let old = register(&mut server, HOME, "dev", 60);
            events(&mut server);
            let new = register(&mut server, second, "dev", 600);
            assert_ne!(old, new);
            let [Event::Registered { id, replaced }] = &events(&mut server)[..] else {
                panic!("not one event");
            };
            assert_eq!(*id, new);
            assert_eq!(replaced.as_ref().unwrap().id, old);

            assert_eq!(server.registrations().len(), 1);
            assert_eq!(server.by_id(&old), None);
            assert_eq!(server.by_address(&second).unwrap().id, new);
            assert_eq!(server.by_address(&HOME).is_some(), second == HOME);
            let update = update(&old, "", "");
            assert_eq!(code(&mut server, HOME, &update, START), "4.04");
            // The lifetime of the first does not end the second.
            server.handle_timeout(START + seconds(500));
            assert_eq!(server.registrations().len(), 1);
        }
    }

    #[test]
    fn an_update_changes_what_it_has_and_no_more() {
        let mut server = server();
        let id = register(&mut server, HOME, "dev", 60);
        events(&mut server);
        let before = server.by_id(&id).unwrap().clone();

        let now = START + seconds(10);
        let request = update(&id, "?lt=100&sms=15550100", "</1/0>");
        let response = exchange(&mut server, HOME, &request, now);
        assert_eq!(response.header.get_code(), "2.04");
        assert_eq!(events(&mut server), [Event::Updated(before.id)]);
        let mut expected = before;
        expected.parameters.lifetime = 100;
        expected.parameters.sms_number = Some("15550100".to_owned());
        expected.objects = "</1/0>".parse().unwrap();
        expected.expires_at = Some(now + seconds(100));
        assert_eq!(server.by_id(&id), Some(&expected));

        // One that is wrong changes nothing, not even when the registration ends.
        let later = now + seconds(10);
        for (query, objects) in [("?lt=-1", ""), ("?lt=5", "</1/0"), ("?b=X", "</3/0>")] {
            let request = update(&id, query, objects);
            assert_eq!(code(&mut server, HOME, &request, later), "4.00");
        }
        assert_eq!(server.by_id(&id), Some(&expected));
        assert_eq!(events(&mut server), []);
    }

    #[test]
    fn an_update_that_does_not_list_the_root_keeps_the_alternate_path() {
        let mut server = server();
        let uri = "/rd?ep=dev&lt=60&lwm2m=1.1";
        let register = request(CON, POST, uri, "</m>;rt=\"oma.lwm2m\",</m/1/0>");
        assert_eq!(code(&mut server, HOME, &register, START), "2.01");
        let id = server.by_endpoint("dev").unwrap().id;
        let request = update(&id, "", "</m/3/0>");
        assert_eq!(code(&mut server, HOME, &request, START), "2.04");
        let expected = "</m>;rt=\"oma.lwm2m\",</m/3/0>".parse().unwrap();
        assert_eq!(server.by_endpoint("dev").unwrap().objects, expected);
    }

    #[test]
    fn an_update_that_does_not_list_the_content_formats_keeps_them() {
        let mut server = server();
        let uri = "/rd?ep=dev&lt=60&lwm2m=1.1";
        let register = request(CON, POST, uri, "</>;ct=\"60 110\",</1/0>");
        assert_eq!(code(&mut server, HOME, &register, START), "2.01");
        let id = server.by_endpoint("dev").unwrap().id;
        for (objects, expected) in [("</3/0>", vec![60, 110]), ("</>;ct=112,</3/0>", vec![112])] {
            let request = update(&id, "", objects);
            assert_eq!(code(&mut server, HOME, &request, START), "2.04");
            let objects = &server.by_endpoint("dev").unwrap().objects;
            assert_eq!(objects.content_formats, expected);
            assert_eq!(
                objects.objects,
                "</3/0>".parse::<ObjectLinks>().unwrap().objects
            );
        }
    }

    #[test]
    fn a_registration_ends_with_its_lifetime() {
        let mut server = server();
        let id = register(&mut server, HOME, "dev", 60);
        events(&mut server);
        let end = START + seconds(60);
        assert_eq!(server.poll_timeout(), Some(end));
        server.handle_timeout(end - Duration::from_nanos(1));
        assert_eq!(events(&mut server), []);
        server.handle_timeout(end);
        assert!(matches!(events(&mut server)[..], [Event::Expired(_)]));
        let request = update(&id, "", "");
        assert_eq!(code(&mut server, HOME, &request, end), "4.04");
    }

    #[test]
    fn an_update_begins_the_lifetime_anew() {
        let mut server = server();
        let id = register(&mut server, HOME, "dev", 20);
        let updated = START + seconds(15);
        let request = update(&id, "", "");
        assert_eq!(code(&mut server, HOME, &request, updated), "2.04");
        server.handle_timeout(START + seconds(21));
        assert_eq!(server.registrations().len(), 1);
        assert_eq!(server.poll_timeout(), Some(updated + seconds(20)));
    }

    #[test]
    fn an_update_of_our_client_that_is_lost_three_times_still_comes_before_the_lifetime_ends() {
        let mut server = server();
        let mut objects = (objects::Server::new(1, 60), objects::Device::default());
        let config = lwm2m_client::Config::default();
        let register = Register::new("dev", 60);
        let mut client = Client::new(register, &mut objects, config, count).unwrap();
        let mut now = START;
        client.register(now);
        let mut lost = 0;
        loop {
            while let Some(datagram) = client.poll_transmit(now) {
                if now > START && lost < 3 {
                    lost += 1;
                } else {
                    server.receive(HOME, &datagram, now);
                }
            }
            for (_, datagram) in sent(&mut server, now) {
                client.receive(&datagram, &mut objects, now);
            }
            let mut happened = core::iter::from_fn(|| client.poll_event());
            if happened.any(|event| event == ClientEvent::Updated) {
                break;
            }
            now = client.poll_timeout().unwrap();
            client.handle_timeout(&mut objects, now);
            server.handle_timeout(now);
            assert_eq!(server.registrations().len(), 1);
        }
        assert_eq!(lost, 3);
        assert!(now < START + seconds(60));
    }

    #[test]
    fn a_client_of_a_later_1_x_registers() {
        let mut server = server();
        let uri = "/rd?ep=dev&lt=60&lwm2m=1.2&b=UM";
        let request = request(CON, POST, uri, OBJECTS);
        assert_eq!(code(&mut server, HOME, &request, START), "2.01");
        let parameters = &server.by_endpoint("dev").unwrap().parameters;
        assert_eq!(parameters, &Register::new("dev", 60));
    }

    #[test]
    fn a_registration_ends_when_its_lifetime_and_the_grace_pass() {
        let grace = seconds(93);
        let mut server = server_with(Config {
            grace,
            ..Config::default()
        });
        let id = register(&mut server, HOME, "dev", 60);
        let longer = register(&mut server, AWAY, "other", 600);
        events(&mut server);

        // An Update in the grace is in time.
        let updated = START + seconds(60) + grace - seconds(1);
        server.handle_timeout(updated);
        let request = update(&id, "", "");
        assert_eq!(code(&mut server, HOME, &request, updated), "2.04");
        events(&mut server);

        let end = updated + seconds(60) + grace;
        assert!(server.poll_timeout().unwrap() <= end);
        server.handle_timeout(end - Duration::from_nanos(1));
        assert_eq!(events(&mut server), []);
        assert_eq!(server.poll_timeout(), Some(end));
        server.handle_timeout(end);
        let [Event::Expired(registration)] = &events(&mut server)[..] else {
            panic!("not one event");
        };
        assert_eq!(registration.id, id);
        assert_eq!(server.by_address(&HOME), None);
        assert!(server.by_id(&longer).is_some());
        let request = update(&id, "", "");
        assert_eq!(code(&mut server, HOME, &request, end), "4.04");
    }

    #[test]
    fn an_update_after_the_end_is_too_late_even_before_the_timeout_is_handled() {
        let mut server = server();
        let id = register(&mut server, HOME, "dev", 60);
        let end = server.by_id(&id).unwrap().expires_at.unwrap();
        let request = update(&id, "", "");
        assert_eq!(code(&mut server, HOME, &request, end), "4.04");
        assert!(matches!(events(&mut server)[..], [_, Event::Expired(_)]));
    }

    #[test]
    fn a_registration_with_no_lifetime_does_not_end() {
        let mut server = server();
        let id = register(&mut server, HOME, "dev", 0);
        assert_eq!(server.poll_timeout(), None);
        server.handle_timeout(Duration::MAX);
        assert!(server.by_id(&id).is_some());

        let request = update(&id, "?lt=60", "");
        assert_eq!(code(&mut server, HOME, &request, START), "2.04");
        server.handle_timeout(server.poll_timeout().unwrap());
        assert_eq!(server.registrations().len(), 0);
    }

    #[test]
    fn a_repeated_deregister_is_answered_the_same() {
        let mut server = server();
        let id = register(&mut server, HOME, "dev", 60);
        events(&mut server);
        let request = deregister(&id);
        assert_eq!(code(&mut server, HOME, &request, START), "2.02");
        assert_eq!(code(&mut server, HOME, &request, START), "2.02");
        assert!(matches!(events(&mut server)[..], [Event::Deregistered(_)]));
        // Another one has nothing to end.
        assert_eq!(code(&mut server, HOME, &deregister(&id), START), "4.04");
    }

    /// RFC 7252, section 5.5.
    #[test]
    fn the_payload_of_a_deregister_is_ignored() {
        let mut server = server();
        let id = register(&mut server, HOME, "dev", 60);
        events(&mut server);
        let request = request(CON, DELETE, &format!("/rd/{id}"), "</9/0>");
        assert_eq!(code(&mut server, HOME, &request, START), "2.02");
        assert!(matches!(events(&mut server)[..], [Event::Deregistered(_)]));
        assert_eq!(server.by_endpoint("dev"), None);
    }

    #[test]
    fn a_client_whose_address_changed_stays_registered_at_the_new_one() {
        let mut server = server();
        let id = register(&mut server, HOME, "dev", 600);
        let request = update(&id, "", "");
        assert_eq!(code(&mut server, AWAY, &request, START), "2.04");
        let registration = server.by_endpoint("dev").unwrap();
        assert_eq!(registration.address, AWAY);
        assert_eq!(registration.id, id);
        assert_eq!(server.by_address(&AWAY), Some(registration));
        assert_eq!(server.by_address(&HOME), None);
        // The old address is forgotten, and the new one is not.
        server.handle_timeout(START + seconds(100));
        let request = update(&id, "?lt=1000", "");
        assert_eq!(
            code(&mut server, AWAY, &request, START + seconds(100)),
            "2.04"
        );
        server.handle_timeout(START + seconds(500));
        assert_eq!(server.peers.keys().collect::<Vec<_>>(), [&AWAY]);
    }

    #[test]
    fn a_client_whose_address_another_took_stays_registered() {
        let mut server = server();
        let old = register(&mut server, HOME, "dev", 60);
        let new = register(&mut server, HOME, "other", 60);
        assert_eq!(server.registrations().len(), 2);
        assert_eq!(server.by_address(&HOME).unwrap().id, new);

        // It sends an Update from where it is now.
        let request = update(&old, "", "");
        assert_eq!(code(&mut server, AWAY, &request, START), "2.04");
        assert_eq!(server.by_address(&AWAY).unwrap().id, old);
        assert_eq!(server.by_address(&HOME).unwrap().id, new);
    }

    /// Allows a name to the identity, here the host, that it starts with.
    struct ByHost;

    impl Access<Address> for ByHost {
        fn register(&mut self, from: &Address, register: &Register) -> Result<String, Refusal> {
            match &register.endpoint {
                None => Ok(from.0.to_owned()),
                Some(name) if name == "banned" => Err(Refusal::Forbidden),
                Some(name) if name.starts_with(from.0) => Ok(name.clone()),
                Some(_) => Err(Refusal::UnknownEndpoint),
            }
        }

        fn owns(&mut self, from: &Address, registration: &Registration<Address>) -> bool {
            from.0 == registration.address.0
        }
    }

    #[test]
    fn who_may_register_is_decided_by_the_access() {
        let config = Config::default();
        let mut server = Server::with_access(config, count as fn(&mut [u8]), ByHost);
        let banned = register_request("banned", 60);
        assert_eq!(code(&mut server, HOME, &banned, START), "4.03");
        let other = register_request("away", 60);
        assert_eq!(code(&mut server, HOME, &other, START), "4.00");
        assert_eq!(events(&mut server), []);

        // The name is the one of the identity.
        let unnamed = request(CON, POST, "/rd?lt=60&lwm2m=1.1", OBJECTS);
        assert_eq!(code(&mut server, HOME, &unnamed, START), "2.01");
        assert_eq!(server.by_endpoint("home").unwrap().address, HOME);
    }

    #[test]
    fn only_the_identity_that_registered_updates_and_deregisters() {
        let config = Config::default();
        let mut server = Server::with_access(config, count as fn(&mut [u8]), ByHost);
        let id = register(&mut server, HOME, "home", 60);
        events(&mut server);
        let before = server.by_id(&id).cloned();
        for request in [update(&id, "?lt=1", ""), deregister(&id)] {
            assert_eq!(code(&mut server, AWAY, &request, START), "4.04");
        }
        assert_eq!(server.by_id(&id).cloned(), before);
        assert_eq!(events(&mut server), []);

        let moved = (HOME.0, 99);
        assert_eq!(
            code(&mut server, moved, &update(&id, "", ""), START),
            "2.04"
        );
        assert_eq!(code(&mut server, moved, &deregister(&id), START), "2.02");
    }

    /// Whether a name may come from an address. "dev" has two hosts, and "home" one.
    fn may_come_from(from: &Address, name: &str) -> bool {
        matches!((name, from.0), ("dev", "home" | "away") | ("home", "home"))
    }

    #[test]
    fn a_name_from_an_address_it_may_not_come_from_is_refused() {
        let access = NamesByAddress::new(may_come_from);
        let mut server = Server::with_access(Config::default(), count as fn(&mut [u8]), access);
        for (from, name) in [(AWAY, "home"), (("other", 1), "dev"), (HOME, "unknown")] {
            let refused = register_request(name, 60);
            assert_eq!(code(&mut server, from, &refused, START), "4.00", "{name}");
        }
        // The server knows no name of it. LwM2M 1.0 requires one anyway.
        for query in ["lt=60&lwm2m=1.1", "lt=60&lwm2m=1.0"] {
            let unnamed = request(CON, POST, &format!("/rd?{query}"), OBJECTS);
            assert_eq!(code(&mut server, HOME, &unnamed, START), "4.00", "{query}");
        }
        assert_eq!(events(&mut server), []);

        register(&mut server, HOME, "home", 60);
        register(&mut server, AWAY, "dev", 60);
        assert_eq!(server.by_endpoint("home").unwrap().address, HOME);
        assert_eq!(server.by_endpoint("dev").unwrap().address, AWAY);
    }

    #[test]
    fn a_client_moves_only_to_an_address_that_its_name_may_come_from() {
        let access = NamesByAddress::new(may_come_from);
        let mut server = Server::with_access(Config::default(), count as fn(&mut [u8]), access);
        let id = register(&mut server, HOME, "dev", 60);
        assert_eq!(code(&mut server, AWAY, &update(&id, "", ""), START), "2.04");
        assert_eq!(server.by_id(&id).unwrap().address, AWAY);
        events(&mut server);

        let before = server.by_id(&id).cloned();
        let elsewhere = ("other", 1);
        for request in [update(&id, "?lt=1", ""), deregister(&id)] {
            assert_eq!(code(&mut server, elsewhere, &request, START), "4.04");
        }
        let again = register_request("dev", 60);
        assert_eq!(code(&mut server, elsewhere, &again, START), "4.00");
        assert_eq!(server.by_id(&id).cloned(), before);
        assert_eq!(events(&mut server), []);
    }

    #[test]
    fn a_full_server_refuses_new_clients_and_keeps_the_ones_it_has() {
        let config = Config {
            max_registrations: 1,
            ..Config::default()
        };
        let mut server = server_with(config);
        let id = register(&mut server, HOME, "dev", 60);
        let other = register_request("other", 60);
        assert_eq!(code(&mut server, AWAY, &other, START), "5.03");
        assert!(server.by_id(&id).is_some());
        // The one it has may register again.
        register(&mut server, AWAY, "dev", 60);
        assert_eq!(server.registrations().len(), 1);
    }

    #[test]
    fn what_a_sleeping_device_was_to_be_told_ends_with_its_registration() {
        let mut server = server();
        let mut request = register_request("dev", 86400);
        request.add_option(CoapOption::UriQuery, b"Q".to_vec());
        assert_eq!(code(&mut server, HOME, &request, START), "2.01");
        let id = server.by_endpoint("dev").unwrap().id;
        let battery = Path::Resource(3, 0, 9);
        let observation = server.observe(&id, &battery.into(), START).unwrap();
        let (_, asked) = server.poll_transmit(START).unwrap();
        let asked = Packet::from_bytes(&asked).unwrap();
        let mut answer = response(ResponseType::Content);
        answer.header.set_type(MessageType::Acknowledgement);
        answer.header.message_id = asked.header.message_id;
        answer.set_token(asked.get_token().to_vec());
        answer.add_option(CoapOption::ContentFormat, vec![]);
        answer.payload = b"80".to_vec();
        observe::set_sequence(&mut answer, 1);
        server.receive(HOME, &answer.to_bytes().unwrap(), START);

        server.handle_timeout(START + seconds(100));
        server.stop_observing(observation);
        assert_eq!(server.stopped.len(), 1);
        server.remove(&id, START + seconds(100));
        assert!(server.stopped.is_empty());
    }

    #[test]
    fn a_list_of_objects_that_is_too_large_is_refused() {
        let config = Config {
            max_objects_size: OBJECTS.len(),
            ..Config::default()
        };
        let mut server = server_with(config);
        let id = register(&mut server, HOME, "dev", 60);
        let longer = format!("{OBJECTS},</5>");
        let request = update(&id, "", &longer);
        let refusal = exchange(&mut server, HOME, &request, START);
        assert_eq!(refusal.header.get_code(), "4.13");
        assert_eq!(max_size(&refusal), Some(OBJECTS.len()));
        assert_eq!(server.by_id(&id).unwrap().objects.to_string(), OBJECTS);
    }

    #[test]
    fn a_flood_of_addresses_is_forgotten_and_evicts_no_client() {
        let config = Config {
            max_unregistered_addresses: 10,
            ..Config::default()
        };
        let mut server = server_with(config.clone());
        let id = register(&mut server, HOME, "dev", 600);
        for port in 0..1000 {
            let request = request(CON, 1, "/", "");
            assert_eq!(code(&mut server, ("flood", port), &request, START), "4.05");
        }
        assert_eq!(server.peers.len(), 11);
        assert_eq!(server.by_address(&HOME).unwrap().id, id);
        // A new client gets in.
        register(&mut server, AWAY, "new", 600);

        let forgotten = server.poll_timeout().unwrap();
        assert_eq!(
            forgotten,
            START + config.transfers.exchange.exchange_lifetime()
        );
        server.handle_timeout(forgotten);
        assert_eq!(server.peers.len(), 2);
        assert_eq!(server.registrations().len(), 2);
    }

    /// RFC 7252, section 4.4.
    #[test]
    fn an_address_is_remembered_for_as_long_as_the_last_message_id_counts() {
        let mut server = server();
        let lifetime = Config::default().transfers.exchange.exchange_lifetime();
        let ask = |server: &mut TestServer, at: Duration| {
            let mut get = request(NON, 1, "/", "");
            get.header.message_id = u16::try_from(at.as_secs()).unwrap();
            exchange(server, HOME, &get, at).header.message_id
        };
        let first = ask(&mut server, START);
        let second_at = START + lifetime - Duration::from_secs(1);
        server.handle_timeout(second_at);
        assert_eq!(ask(&mut server, second_at), first.wrapping_add(1));
        // Of the second it is not over yet.
        let third_at = second_at + lifetime - Duration::from_secs(1);
        server.handle_timeout(third_at);
        assert_eq!(ask(&mut server, third_at), first.wrapping_add(2));
        server.handle_timeout(third_at + lifetime);
        assert!(server.peers.is_empty() && server.forgetting.is_empty());

        // It counts from when the message left.
        server.receive(HOME, &[0x40, 1, 0, 1], START);
        let left_at = START + Duration::from_secs(10);
        assert!(server.poll_transmit(left_at).is_some());
        server.handle_timeout(left_at + lifetime - Duration::from_secs(1));
        assert!(server.peers.contains_key(&HOME));
        server.handle_timeout(left_at + lifetime);
        assert!(server.peers.is_empty());
    }

    #[test]
    fn clients_that_come_and_go_leave_nothing_behind() {
        let mut server = server();
        for port in 0..100 {
            let id = register(&mut server, ("host", port), "dev", 60);
            if port % 2 == 0 {
                let request = update(&id, "", "");
                assert_eq!(code(&mut server, AWAY, &request, START), "2.04");
            }
            if port % 3 == 0 {
                let request = deregister(&id);
                assert_eq!(code(&mut server, HOME, &request, START), "2.02");
            }
        }
        while let Some(at) = server.poll_timeout() {
            server.handle_timeout(at);
        }
        assert_eq!(server.registrations().len(), 0);
        assert!(server.peers.is_empty() && server.forgetting.is_empty());
        assert!(server.moves.is_empty());
        assert!(server.transfer_timers.is_empty() && server.ready.is_empty());
    }

    #[test]
    fn a_client_sends_bodies_in_blocks_up_to_a_limit() {
        let mut server = server();
        let register = |endpoint| register_request(endpoint, 60);
        let mut ask = |mut block: Packet, number: u16| {
            block.payload = vec![b' '; 1024];
            // More follow.
            let option = (number << 4 | 0b1110).to_be_bytes().to_vec();
            block.add_option(CoapOption::Block1, option);
            // It says how much it has in all, which is no matter (RFC 7959, section 4).
            block.add_option(CoapOption::Size1, vec![1, 0, 0]);
            let answer = exchange(&mut server, HOME, &block, START);
            (answer.header.get_code(), max_size(&answer))
        };
        let goes_on = ("2.31".to_owned(), None);
        for (path, max) in [("/rd", 4), ("/dp", 16)] {
            for number in 0..=max {
                let block = match path {
                    "/rd" => register("a"),
                    _ => request(CON, POST, path, "x"),
                };
                let expected = match number < max {
                    true => goes_on.clone(),
                    false => ("4.13".to_owned(), Some(usize::from(max) * 1024)),
                };
                assert_eq!(ask(block, number), expected, "{path} {number}");
            }
        }
        // One body more than it takes at a time. One that needs no blocks is taken.
        for endpoint in ["a", "b", "c", "d"] {
            assert_eq!(ask(register(endpoint), 0), goes_on);
        }
        assert_eq!(ask(register("e"), 0), ("4.13".to_owned(), Some(1024)));
    }

    #[test]
    fn a_register_in_blocks_registers_with_all_objects() {
        let mut server = server();
        let objects = format!("{OBJECTS},{}", vec!["</3303/0>"; 20].join(","));
        let whole = register_request("dev", 60);
        let blocks: Vec<_> = objects.as_bytes().chunks(64).collect();
        for (number, payload) in blocks.iter().enumerate() {
            let mut block = whole.clone();
            block.header.message_id = block.header.message_id.wrapping_add(0x4000 + number as u16);
            block.payload = payload.to_vec();
            let last = number + 1 == blocks.len();
            // The number of the block, whether more follow, and 64 as the size.
            let option = number << 4 | usize::from(!last) << 3 | 2;
            block.add_option(CoapOption::Block1, vec![option as u8]);
            let expected = if last { "2.01" } else { "2.31" };
            assert_eq!(code(&mut server, HOME, &block, START), expected);
        }
        let device = server.by_endpoint("dev").unwrap();
        assert_eq!(device.objects.to_string(), objects);
    }

    #[test]
    fn blocks_from_two_addresses_are_not_joined() {
        let mut server = server();
        let objects = [b' '; 80];
        let block = |number: usize| {
            let mut block = register_request("dev", 60);
            block.header.message_id = block.header.message_id.wrapping_add(number as u16);
            block.payload = objects.chunks(64).nth(number).unwrap().to_vec();
            block.add_option(CoapOption::Block1, vec![[0b1010, 0b1_0010][number]]);
            block
        };
        assert_eq!(code(&mut server, HOME, &block(0), START), "2.31");
        assert_eq!(code(&mut server, AWAY, &block(1), START), "4.08");
        assert_eq!(server.registrations().len(), 0);
        assert_ne!(code(&mut server, HOME, &block(1), START), "4.08");
    }

    #[test]
    fn an_address_that_a_client_leaves_is_of_the_one_before_it_again() {
        let mut server = server();
        let first = register(&mut server, HOME, "first", 60);
        let second = register(&mut server, HOME, "second", 60);
        let third = register(&mut server, HOME, "third", 60);
        assert_eq!(code(&mut server, AWAY, &deregister(&second), START), "2.02");
        assert_eq!(server.by_address(&HOME).unwrap().id, third);
        assert_eq!(code(&mut server, AWAY, &deregister(&third), START), "2.02");
        assert_eq!(server.by_address(&HOME).unwrap().id, first);
        // So it is not forgotten.
        assert_eq!(
            server.poll_timeout(),
            server.by_id(&first).unwrap().expires_at
        );
        assert_eq!(
            code(&mut server, HOME, &update(&first, "", ""), START),
            "2.04"
        );
    }

    /// Lets any client have any name. The host says who it is.
    struct AnyName;

    impl Access<Address> for AnyName {
        fn register(&mut self, _: &Address, register: &Register) -> Result<String, Refusal> {
            register.endpoint.clone().ok_or(Refusal::UnknownEndpoint)
        }

        fn owns(&mut self, from: &Address, registration: &Registration<Address>) -> bool {
            from.0 == registration.address.0
        }
    }

    #[test]
    fn a_client_whose_name_another_takes_may_still_be_at_its_address() {
        // The same client at another port, and another client.
        for (from, is_same) in [((HOME.0, 99), true), (AWAY, false)] {
            let config = Config::default();
            let mut server = Server::with_access(config, count as fn(&mut [u8]), AnyName);
            let first = register(&mut server, HOME, "first", 60);
            let second = register(&mut server, HOME, "second", 60);
            let third = register(&mut server, from, "second", 60);
            assert!(server.by_id(&second).is_none());
            assert_eq!(server.by_address(&from).unwrap().id, third);

            let at_home = server.by_address(&HOME).map(|registration| registration.id);
            assert_eq!(at_home, is_same.then_some(first));
            let read = Request::read(Path::Resource(3, 0, 9));
            let asked = server.send(&first, &read, START);
            assert_eq!(asked.is_ok(), is_same, "{asked:?}");
            assert_eq!(sent(&mut server, START).len(), usize::from(is_same));
            // Its client says that it is there.
            assert_eq!(
                code(&mut server, HOME, &update(&first, "", ""), START),
                "2.04"
            );
            assert_eq!(server.by_address(&HOME).unwrap().id, first);
        }
    }

    #[test]
    fn a_late_copy_of_the_update_that_moved_a_client_does_not_move_it_back() {
        let mut server = server();
        let id = register(&mut server, HOME, "dev", 60);
        let moving = update(&id, "", "");
        assert_eq!(code(&mut server, AWAY, &moving, START), "2.04");
        events(&mut server);
        let now = START + seconds(30);
        assert_eq!(code(&mut server, HOME, &moving, now), "2.04");
        assert_eq!(events(&mut server), []);
        assert_eq!(server.by_id(&id).unwrap().address, AWAY);
        // Another one says that it is back.
        assert_eq!(code(&mut server, HOME, &update(&id, "", ""), now), "2.04");
        assert_eq!(server.by_id(&id).unwrap().address, HOME);
        assert_eq!(server.by_address(&AWAY), None);
    }

    #[test]
    fn a_registration_can_be_removed() {
        let mut server = server();
        let id = register(&mut server, HOME, "dev", 0);
        events(&mut server);
        let removed = server.remove(&id, START).unwrap();
        assert_eq!(removed.endpoint, "dev");
        assert_eq!(server.remove(&id, START), None);
        assert_eq!(server.by_address(&HOME), None);
        assert_eq!(events(&mut server), []);
        let request = update(&id, "", "");
        assert_eq!(code(&mut server, HOME, &request, START), "4.04");
    }
}
