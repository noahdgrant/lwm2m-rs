#[cfg(feature = "firmware-update")]
mod uploads;

use alloc::{borrow::ToOwned, collections::VecDeque, vec::Vec};
use core::{fmt, mem, time::Duration};

use lwm2m_core::{
    blockwise::{self, Admission, Transfers},
    coap::{
        CoapOption, ContentFormat, MessageClass, MessageType, Packet, RequestType, ResponseType,
    },
    data::{DataFormat, EncodeError, Node, Value},
    exchange::SendError,
    fresh::Fresh,
    links::{AlternatePath, ObjectLinks},
    observe::{self, Action},
    path::Path,
    random::Random,
    registration::{Bindings, ParameterError, ProtocolVersion, REGISTER_PATH, Register, Update},
    status::{StatusCode, retry_after},
};

use crate::{
    access,
    attempts::{Attempts, with_busy},
    bootstrap::{self, Changes, view},
    dispatch::{self, Asking, BINDING, Dispatcher, Later, Outcome, Reading, Reply, Then},
    later::{Answer, Answered, Request, Ticket, TicketId},
    object::{self, Contents, Error, Objects},
    observation::{Answers, Context, Defaults, Limits, Observations, Sent},
    uri::Destination,
};

/// The Server object, and those of its resources that the client acts on.
const SERVER: u16 = 1;
const LIFETIME: u16 = 1;
const DEFAULT_MIN_PERIOD: u16 = 2;
const DEFAULT_MAX_PERIOD: u16 = 3;
const DISABLE: u16 = 4;
const DISABLE_TIMEOUT: u16 = 5;
const STORE_NOTIFICATIONS: u16 = 6;
const UPDATE_TRIGGER: u16 = 8;
const TLS_ALERT: u16 = 11;
const MUTE_SEND: u16 = 23;

/// The Supported Binding and Modes of the Device object.
const SUPPORTED_BINDING: Path = Path::Resource(3, 0, 16);

/// Where a server takes a Send (LwM2M Transport 1.1, section 6.4.5).
const SEND_PATH: &[u8] = b"dp";

/// How long the server is left alone after a Disable, when the Server object does not say
/// (LwM2M Core 1.1, table E.2-2).
const DEFAULT_DISABLE_TIMEOUT: Duration = Duration::from_secs(24 * 60 * 60);

/// The longest location that is kept, in bytes. It goes in each Update.
const MAX_LOCATION: usize = 512;

/// The longest a Uri-Path or a Uri-Query option may be, which each part of it goes in (RFC 7252,
/// section 5.10).
const MAX_SEGMENT: usize = 255;

const TOKEN_LENGTH: usize = 8;

/// How long after the Update that follows a Send that timed out there may be another, while the
/// server goes on answering no Send. It doubles each time, up to [`LONGEST_PAUSE`].
///
/// This is some three times as long as a Send takes to time out, so that a server that never
/// answers one gets fewer Updates than Sends.
const FIRST_PAUSE: Duration = Duration::from_secs(5 * 60);

/// A lost registration or session is noticed about this long after at most, when the device goes on
/// to send. For that a server that never answers a Send gets some 24 more Updates a day.
const LONGEST_PAUSE: Duration = Duration::from_secs(60 * 60);

/// How long a Register or an Update waits at least when too many messages were sent for one more.
const LATER: Duration = Duration::from_secs(1);

/// How many Updates servers can cause at once with [`Config::limit_updates`], and how long after that
/// until each of the next.
const PROMPTED: Allowance = Allowance::new(8, Duration::from_secs(10));

/// The same for the registrations after a Disable, with [`Config::limit_disables`]. Each costs a
/// De-register, all of the objects and maybe a handshake, so there are fewer.
///
/// Each client has its own, and an endpoint begins a new one when it makes a client anew: when it is
/// started, or a bootstrap changes the account. The bootstraps that servers cause
/// are limited with `limit_triggers` of the endpoint's `Config`.
const REENABLED: Allowance = Allowance::new(4, Duration::from_secs(60));

/// How a client behaves. The default has the values the specifications give: start from it, and
/// set the fields that differ.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Config {
    /// How messages are sent, and how large ones are split.
    pub transfers: blockwise::Params,
    /// When to try again to register.
    pub retry: Retry,
    /// The instance of the Server object (1) that is about this server. The default is 0.
    pub server_instance: u16,
    /// Where the objects are, when that is not `/`.
    pub alternate_path: Option<AlternatePath>,
    /// At how many paths the server may set attributes. A Write-Attributes past it is refused
    /// with 5.00. The default is 64.
    pub max_attribute_paths: usize,
    /// How many requests may wait for a later answer of an object. An object that wants to answer
    /// one more later is told that it cannot ([`Request::later`]). The default is 4.
    ///
    /// The client's own reads of what the server observes are not counted. There is one at a time
    /// for each observation.
    pub max_waiting_requests: usize,
    /// How many values a Write or a Create may have, also those of resources that the object does
    /// not have, and how many values or paths a composite operation. One past it is refused with
    /// 4.13. So is a value of type Corelnk with more links than this. The default is 10,000.
    ///
    /// It limits the memory that a request takes, which its length does not: a value can come in
    /// two bytes. On a processor of 32 bits it takes some 100 bytes until it is with its object,
    /// and some 500 when it is the only one of its object instance. For a heap of 64 KiB, 32 is a
    /// good limit: such a request then takes at most 17 KiB, besides its strings and bytes.
    pub max_values: usize,
    /// How many observations the server may have. Each token counts, also when several are of the same
    /// path, and one whose first answer still waits counts too. Of each the client keeps a copy of the
    /// values the server was told last. One observation more is answered as a Read, which tells the
    /// server that there is none. The default is 32.
    pub max_observations: usize,
    /// How many bytes the observations of several paths in one request (Observe-Composite) may take
    /// together: for the paths, for the values that the server was told last, and for the
    /// notifications that they [store](Self::max_stored_notifications). One that does not fit is
    /// answered as a Read. One whose values grow past it ends, which the server is told with 5.00.
    /// Of what is stored the oldest goes first. With 0 there are no such observations.
    ///
    /// Reading the values and sending them takes several times that for a moment. The default is
    /// 16 KiB. Observations of a single path do not count.
    pub max_composite_observations_size: usize,
    /// How many notifications are stored for when the server can be reached again, of all
    /// observations together. Past it the oldest is dropped, but never the last of an observation,
    /// which is not counted. Each is a copy of all the values it has. With 0 none are. The default
    /// is 16.
    ///
    /// The server can turn storing off, with Notification Storing When Disabled or Offline (6) of
    /// the Server object. Only notifications in SenML, or in the JSON of LwM2M 1.0, are stored: in
    /// the other formats an old value would pass for a new one.
    pub max_stored_notifications: usize,
    /// How often the server has to confirm that it gets the notifications of an observation. The
    /// default is 0: each is confirmable, and one that is lost is sent again.
    ///
    /// With more, those in between are not confirmable. That saves the acknowledgements, for values
    /// that change all the time. When one of them was the last, the value is sent once more as soon
    /// as this has passed since the last confirmation, as it may have been lost. More than 23 hours
    /// counts as 23 hours, so that one is confirmable each 24 hours at least (RFC 7641, section 4.5).
    /// When `pmin` would have the next one come later than that, one is confirmable before.
    pub confirm_every: Duration,
    /// Has the server show that a Write, an Execute, a Create or a Delete is no older than this. The
    /// default is `None`: a request counts whenever it arrives.
    ///
    /// DTLS does not say when a message was sent. Someone on the path can hold one back and deliver
    /// it later, such as an Execute that opens a valve. With this the client answers such a request
    /// with 4.01 and an Echo option, and does it when the server sends it again with that option
    /// (LwM2M Transport 1.1, section 5.7, and RFC 9175, section 2.3). So:
    ///
    /// - Each such request takes two round trips.
    /// - A server that does not know the option can write, execute, create and delete nothing any
    ///   more. It gets 4.01 each time. The server of this project knows it.
    /// - It is worth nothing without DTLS, as anyone can then answer for the server.
    ///
    /// The value in the option counts for this long, and may be in several requests. The server may
    /// get one that is half as old, so set it to more than twice what a round trip can take, with
    /// the messages that are lost and sent again. With 0 no request is ever new enough. The client
    /// keeps no more than two values, however many requests come.
    ///
    /// A request that comes in blocks shows it with its first, before the client takes any of it,
    /// and again with its last, which has it done. So it is not done later than this either, however
    /// long its blocks take. When they take longer than the value counts, the last gets 4.01 with a
    /// new one, and may come again with that while the others are kept, for
    /// [`Params::idle_timeout`](blockwise::Params::idle_timeout). The server of this project sends
    /// the last block again once for that. Another may begin again with the first, or give up: for
    /// those, set this to more than twice what the largest body takes. A firmware package can take
    /// very long. An object that takes it in pieces gets all but the last as they come.
    ///
    /// The 4.01 comes before anything else is looked at, so it does not tell whether the server has
    /// a right, or whether there is what it asks for. Reads, observations and Write-Attributes are
    /// answered at once. For what a bootstrap server asks there is
    /// [`bootstrap::Config::fresh_within`](crate::bootstrap::Config::fresh_within).
    pub fresh_within: Option<Duration>,
    /// How long a device in Queue Mode stays awake after its last message to or from the server
    /// ([`Client::may_sleep`]). The default is what is recommended, `MAX_TRANSMIT_WAIT` (LwM2M
    /// Transport 1.1, section 6.5), which is 93 seconds.
    ///
    /// With less the device saves power, but a server that goes by the recommendation takes it to be
    /// awake when it is not, and what it sends then is lost. So change both, and have this one longer
    /// than the server's by the time that a message takes to arrive: the server counts from when it
    /// got the last one.
    ///
    /// After this time without a message an Update comes before the next notification or Send
    /// ([Queue Mode](Client#queue-mode)).
    pub awake_time: Duration,
    /// Limits the Updates that servers cause, such as with Registration Update Trigger (`/1/x/8`): 8 at
    /// once, and then one each 10 seconds, with the last of what they changed. The default is false:
    /// each trigger has its Update, as the specification has it (LwM2M Core 1.1, table E.2-2).
    ///
    /// It is against a server that empties the device's battery, and without DTLS against anyone who
    /// can forge the server's address.
    pub limit_updates: bool,
    /// Limits the registrations after a Disable (`/1/x/4`): 4 at once, and then one each minute. The
    /// default is false: the client registers again as soon as the Disable Timeout has passed, however
    /// often the server disables itself, as the specification has it (LwM2M Core 1.1, table E.2-2).
    ///
    /// It is against the same as [`limit_updates`](Self::limit_updates). Each such registration costs
    /// more than an Update.
    pub limit_disables: bool,
    /// The shortest Lifetime (`/1/x/1`), in seconds, that a server can write. It gets 4.00 for a
    /// shorter one, other than 0, unless that is what the Server object has. The client then also
    /// renews no registration more often than at half of this, so that one that a bootstrap server or
    /// the application has set even shorter ends each time, and the client registers again.
    ///
    /// The default is 0, for no limit, as the specification has none (LwM2M Core 1.1, sections 6.2 and
    /// E.2). A server can then have the device send up to two Updates a second, all the time, with one
    /// message.
    pub shortest_lifetime: u32,
    /// Keeps the last instance of the Access Control object also when the server that owns it deletes
    /// what it is about, as with no instance each server has all rights. The default is false: it goes
    /// with that, as the specification has it (LwM2M Core 1.1, section 8.1.2.2). When another server
    /// deletes that, the last instance always stays.
    ///
    /// With this a server cannot open the device for all others.
    /// [`bootstrap::Config::keep_rights`](crate::bootstrap::Config::keep_rights) is the same for a
    /// bootstrap server.
    #[cfg(feature = "access-control")]
    pub keep_last_rights: bool,
}

impl Config {
    /// The same, with all that protects the device beyond what the specification has, and breaks one
    /// of its rules for that: [`limit_updates`](Self::limit_updates),
    /// [`limit_disables`](Self::limit_disables), a [`shortest_lifetime`](Self::shortest_lifetime) of
    /// 20 seconds, and with the feature `access-control` `keep_last_rights`.
    ///
    /// An [`Endpoint`](crate::endpoint::Endpoint) has
    /// [one that does this too](crate::endpoint::Config::protected).
    pub fn protected(mut self) -> Self {
        self.limit_updates = true;
        self.limit_disables = true;
        self.shortest_lifetime = 20;
        #[cfg(feature = "access-control")]
        {
            self.keep_last_rights = true;
        }
        self
    }
}

/// When a device may sleep: see [`Client::may_sleep`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Sleep {
    /// From when on, if nothing happens before.
    pub from: Duration,
    /// When it has to be awake again, and call [`Client::handle_timeout`]. It is after `from`. `None`
    /// when the client has nothing to do until the application calls it.
    pub until: Option<Duration>,
}

/// What a bootstrap has made of the account that a client is for: see [`Client::bootstrapped`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use = "the connection may have to be made again"]
pub enum AccountState {
    /// It is the same. The client goes on, over the connection there is.
    Same,
    /// The server is the same, but its instance of the Security object was written, or is another
    /// now. So its address or the credentials may have changed.
    ///
    /// Close the connection, make a new one to the server as the objects have it now, and call
    /// [`Client::reconnected`]: the client registers again (LwM2M 1.0.2, section 5.2.5). It does so
    /// too when it had given up, or was waiting, and starts over the count of attempts. Only one that
    /// was never told to [`register`](Client::register), or was told to
    /// [`deregister`](Client::deregister) since, does not. When there may be no connection, call
    /// [`Client::register`] if [`Client::starts_over`] says so: that tries again as any other does.
    Renewed,
    /// The client's instance of the Server object ([`Config::server_instance`]) is not there any more,
    /// or is about another server, or no instance of the Security object is about its server. The
    /// device may still have an account of the same server, with another instance of the Server object:
    /// that takes a new client, as this one stays with its instance.
    ///
    /// Deregister if the old server should know, close the connection, and end the client
    /// ([`Client::close`]). [`bootstrap::servers`](crate::bootstrap::servers) says which servers there
    /// are now.
    Gone,
}

impl Default for Config {
    fn default() -> Self {
        let transfers = blockwise::Params::default();
        Self {
            transfers,
            retry: Retry::default(),
            server_instance: 0,
            alternate_path: None,
            max_attribute_paths: 64,
            max_waiting_requests: 4,
            max_values: 10_000,
            max_observations: 32,
            max_composite_observations_size: 16 * 1024,
            max_stored_notifications: 16,
            confirm_every: Duration::ZERO,
            fresh_within: None,
            awake_time: transfers.exchange.max_transmit_wait(),
            limit_updates: false,
            limit_disables: false,
            shortest_lifetime: 0,
            #[cfg(feature = "access-control")]
            keep_last_rights: false,
        }
    }
}

/// How long a server is told to wait at most, as a bootstrap may end long before it has to. It is what
/// a server takes an answer to say that does not (RFC 7252, section 5.10.5).
const LONGEST_WAIT: Duration = Duration::from_secs(60);

/// When to try again after a Register fails (LwM2M Core 1.1, section 6.2.1.1). These are
/// resources of the Server object. Start from the default, and set the fields that differ.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Retry {
    /// How many attempts a sequence has (Communication Retry Count, resource 17). There is
    /// always one.
    pub count: u32,
    /// How long after the first attempt fails the second is. It doubles with each attempt of
    /// the sequence (Communication Retry Timer, resource 18).
    pub timer: Duration,
    /// How long after a sequence fails the next one is (Communication Sequence Delay Timer,
    /// resource 19). With the resource's greatest value there is no next one: set
    /// `sequence_count` to 1 for that.
    pub sequence_delay: Duration,
    /// How many sequences there are before the client gives up (Communication Sequence Retry
    /// Count, resource 20). There is always one.
    pub sequence_count: u32,
}

impl Default for Retry {
    /// The specification's: one sequence of 5 attempts, the second 1 minute after the first
    /// fails, and 24 hours between sequences. It gives up within about half an hour, for the
    /// device to bootstrap again, as an [`Endpoint`](crate::endpoint::Endpoint) does. A device that
    /// does not should set more sequences.
    fn default() -> Self {
        Self {
            count: 5,
            timer: Duration::from_secs(60),
            sequence_delay: Duration::from_secs(24 * 60 * 60),
            sequence_count: 1,
        }
    }
}

/// What happened.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub enum Event {
    /// The server accepted a Register. If the client was registered before, that registration
    /// is over, and with it what the server observed.
    Registered,
    /// The server accepted an Update.
    Updated,
    /// A Register failed. With [`SendError::TooFast`] it was not sent, and does not count as one of the
    /// attempts ([`Retry::count`]).
    #[non_exhaustive]
    RegisterFailed {
        /// Why.
        failure: Failure,
        /// When the client tries again. `None` when it gave up: it does nothing until
        /// [`Client::register`] is called.
        retry_at: Option<Duration>,
    },
    /// An Update failed, or was too late. The client is registering again. What the server
    /// observed, it no longer does. When an [`Event::RegisterFailed`] follows at once, that says
    /// when it registers again: [`Client::disconnected`] has the reason, or the server was busy, and
    /// said for how long.
    RegistrationLost(Failure),
    /// The client is not registered any more, as [`Client::deregister`] asked.
    Deregistered,
    /// A De-register failed. The client is done with the server, which may keep the
    /// registration until its lifetime ends.
    DeregisterFailed(Failure),
    /// The server executed Disable, and the client is not registered any more. It drops each
    /// datagram and sends nothing until `until`, when it registers again.
    ///
    /// That is after the Disable Timeout (`/1/x/5`), and with [`Config::limit_disables`] later for a
    /// server that does this over and over.
    ///
    /// Whoever runs the client has to close the connection to the server once what
    /// [`Client::poll_transmit`] still has is sent, which ends the De-register, and open a new one
    /// then (LwM2M Core 1.1, table E.2-2).
    #[non_exhaustive]
    Disabled {
        /// When the client registers again.
        until: Duration,
    },
    /// The server wrote the instance, the resource or the resource instance. A Write-Composite has
    /// one of these for each instance that it changed.
    Written(Path),
    /// The server executed the resource. Its answer is still to be sent.
    Executed(Path),
    /// The server created the instance.
    Created(Path),
    /// The server deleted the instance.
    Deleted(Path),
    /// The server observes this from now on. It may ask for that again, and then there is another. With
    /// another token it has both, and is notified for each.
    Observed(Path),
    /// The server does not observe this any more: it cancelled that, or rejected a notification,
    /// or used the token for another path, or what it observed is gone, or it asked again with the
    /// token and got an error.
    ///
    /// It may observe the path in several formats and with several tokens, each of which is an
    /// observation of its own. This does not say which one it was.
    ///
    /// There is none when the registration ends, which ends all observations.
    ObservationEnded(Path),
    /// The server has a notification: it acknowledged it, and of one that is larger than a block it
    /// has also asked for the last block. The answer that starts an observation counts as one when
    /// it is confirmable or larger than a block, unless there are older values that the server does not
    /// have. Those follow it, and the event with them.
    ///
    /// There is none for a notification that is not confirmable
    /// ([`Config::confirm_every`]). That the last block arrived nothing says: when the connection
    /// ends just then, the server may miss it. Nor does a request for that block say of which
    /// notification it is: a server that still fetches the one before may get the block of this one, and
    /// asks again when it sees another ETag (RFC 7959, section 2.4).
    #[non_exhaustive]
    Notified {
        /// What it observes.
        path: Path,
        /// When the values that it has now were read, the first of them if an object gave some later than
        /// others ([`Request::later`]). It has all that were stored before, too,
        /// except what was dropped: past [`Config::max_stored_notifications`], or because the
        /// server did not fetch it.
        at: Duration,
    },
    /// As [`Observed`](Self::Observed), of several paths in one observation (Observe-Composite).
    #[non_exhaustive]
    CompositeObserved {
        /// What it observes, in order and each once.
        paths: Vec<Path>,
    },
    /// As [`Notified`](Self::Notified), of an Observe-Composite.
    #[non_exhaustive]
    CompositeNotified {
        /// What it observes.
        paths: Vec<Path>,
        /// When the values that it has now were read, as in [`Notified`](Self::Notified).
        at: Duration,
    },
    /// As [`ObservationEnded`](Self::ObservationEnded), of an Observe-Composite. It goes on when
    /// only some of what it observes is gone, and ends when the values get too large
    /// ([`Config::max_composite_observations_size`]).
    #[non_exhaustive]
    CompositeObservationEnded {
        /// What it observed.
        paths: Vec<Path>,
    },
    /// The server took the values of [`Client::send_values`].
    Sent,
    /// The server is not known to have taken the values of [`Client::send_values`]. It has not
    /// with [`Failure::Refused`], and otherwise it may have.
    SendFailed(Failure),
    /// The server gets no answer to one of its confirmable requests, which may have been acted on.
    /// The answer had to go in a message of its own, as one that an object gives
    /// [later](Request::later), and too many messages wait to be acknowledged
    /// ([`SendError::Full`]) or were sent in a short time ([`SendError::TooFast`]).
    NotAnswered(SendError),
}

impl Event {
    /// Whether a server decides how many of these there are, as each comes with a message of it.
    /// They say nothing of the registration.
    #[doc(hidden)]
    pub fn is_of_message(&self) -> bool {
        match self {
            Self::Written(_)
            | Self::Executed(_)
            | Self::Created(_)
            | Self::Deleted(_)
            | Self::Observed(_)
            | Self::ObservationEnded(_)
            | Self::Notified { .. }
            | Self::CompositeObserved { .. }
            | Self::CompositeNotified { .. }
            | Self::CompositeObservationEnded { .. }
            | Self::NotAnswered(_) => true,
            Self::Registered
            | Self::Updated
            | Self::RegisterFailed { .. }
            | Self::RegistrationLost(_)
            | Self::Deregistered
            | Self::DeregisterFailed(_)
            | Self::Disabled { .. }
            | Self::Sent
            | Self::SendFailed(_) => false,
        }
    }

    /// What the server had an object change, if it is about that.
    pub(crate) fn touched(&self) -> Option<Path> {
        match *self {
            Self::Written(path)
            | Self::Executed(path)
            | Self::Created(path)
            | Self::Deleted(path) => Some(path),
            _ => None,
        }
    }
}

/// Why a Register, an Update, a De-register or a Send failed.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub enum Failure {
    /// The server refused.
    #[non_exhaustive]
    Refused {
        /// What it answered with, such as 4.04.
        code: StatusCode,
        /// With 5.03 (Service Unavailable), for how long the server wants to be left alone. It says
        /// so in the Max-Age option, and it is 60 seconds without that (RFC 7252, sections 5.9.3.4
        /// and 5.10.5). With any other code it is `None`.
        ///
        /// The client goes by it itself for its registration, for up to a day. When it was a Send, it is
        /// for the application to do so.
        retry_after: Option<Duration>,
    },
    /// The server did not answer.
    TimedOut,
    /// The server rejected the message with a reset.
    Reset,
    /// The server accepted a Register, but gave no location for it, or one that cannot be used: it is
    /// too long, or not as RFC 7252, section 5.10.7, has it.
    Location,
    /// The lifetime ended before an Update was sent.
    Expired,
    /// The connection to the server ended.
    Disconnected,
    /// The registration that a Send was part of ended.
    Unregistered,
    /// The client gave up on a Send that the server did not acknowledge, because an Update was due.
    /// Only with [`free_slot_early`](lwm2m_core::exchange::Params::free_slot_early). The server may
    /// have the values or not. They can be sent again now, unless the lifetime was over by then too,
    /// as after a long sleep: then an [`Event::RegistrationLost`] follows.
    GivenUp,
    /// The message could not be sent.
    NotSent(SendError),
    /// The parameters have no endpoint name, and the URI of the server is without security, so the server
    /// could not know which device it is (LwM2M Core 1.1.1, section 7.3.1). Nothing was sent.
    NoName,
    /// The block-wise transfer of the message, or of the response, could not go on, or
    /// the response was rejected.
    Transfer(blockwise::Failure),
}

pub(crate) fn status(code: MessageClass) -> StatusCode {
    u8::from(code).into()
}

fn refused(response: &Packet) -> Failure {
    Failure::Refused {
        code: status(response.header.code),
        retry_after: retry_after(response),
    }
}

/// Whether the response says as much as this code does.
fn says(response: &Packet, code: ResponseType) -> bool {
    status(response.header.code).counts_as(status(MessageClass::Response(code)))
}

/// The registration cannot be sent.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RegistrationError {
    /// A parameter is wrong.
    Parameter(ParameterError),
    /// The parameters do not fit in a message, also with the objects in the smallest blocks: see
    /// [`max_message`](lwm2m_core::exchange::Params::max_message).
    TooLarge,
    /// The object with this ID is not there: the Server object (1) or the Device object (3), which
    /// have to be in each Register (LwM2M Core 1.1, section 6.2.1).
    NoObject(u16),
    /// In LwM2M 1.0 the Binding of the Server object (`/1/x/7`) decides over the bindings and Queue
    /// Mode (LwM2M 1.0.2, section 5.3.1), and it says something else. Change it there.
    Binding,
}

impl From<ParameterError> for RegistrationError {
    fn from(error: ParameterError) -> Self {
        Self::Parameter(error)
    }
}

impl fmt::Display for RegistrationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Parameter(error) => error.fmt(f),
            Self::TooLarge => f.write_str("too large for a message, also in the smallest blocks"),
            Self::NoObject(id) => f.write_str(no_object(*id)),
            Self::Binding => {
                f.write_str("the Binding of the Server object (/1/x/7) says something else")
            }
        }
    }
}

impl core::error::Error for RegistrationError {}

/// What to say when [`missing_object`] gives this.
pub(crate) fn no_object(id: u16) -> &'static str {
    match id {
        SERVER => "there is no Server object (1), which is mandatory",
        dispatch::DEVICE => "there is no Device object (3), which is mandatory",
        _ => "there is no such object, which is mandatory",
    }
}

/// The first object that has to be in each Register (LwM2M Core 1.1, section 6.2.1; LwM2M 1.0.2,
/// section 5.3.1) and is not among these. It need not have instances, as before a bootstrap.
pub(crate) fn missing_object(objects: &mut dyn Objects) -> Option<u16> {
    let mandatory = [SERVER, dispatch::DEVICE];
    (mandatory.into_iter()).find(|id| view::find(objects, *id).is_none())
}

/// Why values are not sent.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub enum SendValuesError {
    /// The client is not registered.
    NotRegistered,
    /// The client registered with LwM2M 1.0, which has no Send.
    Version,
    /// The server does not want them: Mute Send (23) of the Server object is true, or not there.
    Muted,
    /// The values before are still on their way.
    InProgress,
    /// The format is not one of SenML.
    Format,
    /// There are no values.
    Empty,
    /// The one at this path is not a value of the objects: the server does not know of the
    /// instance or may not read it, the resource cannot be read, or it has another type or no
    /// instances.
    Path(Path),
    /// The format cannot hold them.
    Encode(EncodeError),
    /// The message could not be sent.
    NotSent(SendError),
}

impl fmt::Display for SendValuesError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotRegistered => f.write_str("not registered"),
            Self::Version => f.write_str("LwM2M 1.0 has no Send"),
            Self::Muted => f.write_str("the server has not turned Send on"),
            Self::InProgress => f.write_str("the values before are still on their way"),
            Self::Format => f.write_str("not a SenML format"),
            Self::Empty => f.write_str("no values"),
            Self::Path(path) => write!(f, "{path} has no such value for the server"),
            Self::Encode(error) => error.fmt(f),
            Self::NotSent(error) => write!(f, "the message could not be sent: {error:?}"),
        }
    }
}

impl core::error::Error for SendValuesError {}

/// What a Register tells the server.
#[derive(Clone, PartialEq)]
struct Registration {
    parameters: Register,
    objects: ObjectLinks,
}

/// How the device is reached.
#[derive(Clone, Copy, PartialEq)]
struct Modes {
    bindings: Bindings,
    queue_mode: bool,
}

impl Modes {
    fn of(parameters: &Register) -> Self {
        Self {
            bindings: parameters.bindings,
            queue_mode: parameters.queue_mode,
        }
    }

    /// The Binding of LwM2M 1.0, if it is one.
    fn read(text: &str) -> Option<Self> {
        let (bindings, queue_mode) = Bindings::read(text, ProtocolVersion::V1_0).ok()?;
        Some(Self {
            bindings,
            queue_mode,
        })
    }

    /// What `stored` says, as far as the device supports it (LwM2M 1.0.2, section 5.3.1.1). When it
    /// supports nothing of it, or nothing is stored, that is what the application gave.
    fn with(self, stored: Option<Self>) -> Self {
        let usable = stored.and_then(|stored| {
            let bindings = dispatch::common(stored.bindings, self.bindings)?;
            Some(Self { bindings, ..stored })
        });
        usable.unwrap_or(self)
    }

    fn set(self, parameters: &mut Register) {
        parameters.bindings = self.bindings;
        parameters.queue_mode = self.queue_mode;
    }
}

enum State {
    /// Not registered, and not trying to be.
    Idle,
    /// A Register failed, and the next is at this time.
    Retrying(Duration),
    /// A Register is pending.
    Registering {
        /// Whether to deregister once it is answered, and until when to try that.
        leaving: Option<Duration>,
    },
    /// Registered. An Update may be pending.
    Registered(Registered),
    /// A De-register is pending.
    Deregistering {
        /// Of the registration at this location.
        location: Location,
        /// When to give up on it.
        until: Duration,
        /// For how long the server is left alone after it, if it disabled itself.
        disable: Option<Duration>,
    },
    /// The server disabled itself. The next Register is at this time, and nothing is sent or
    /// received before.
    Disabled(Duration),
}

/// A request that an object answers later.
struct Waiting {
    request: Packet,
    /// When it is refused.
    expires: Duration,
    /// What the object said later of other parts of it.
    read: Answers,
    age: Age,
    /// What it waits for.
    later: Later,
}

/// How old the values of an answer are.
#[derive(Clone, Copy, Default)]
struct Age {
    /// When the first of those came that an object said later. Without one they were read just now.
    read_at: Option<Duration>,
    /// Whether some may have changed since the request came.
    told: bool,
}

/// Where a registration is: what the Location-Path and the Location-Query options of the server's answer
/// say together (RFC 7252, section 5.10.7).
#[derive(Default)]
struct Location {
    path: Vec<Vec<u8>>,
    query: Vec<Vec<u8>>,
}

struct Registered {
    /// When the server accepted the Register.
    since: Duration,
    location: Location,
    /// What the server knows.
    known: Registration,
    /// When the next Update is due, and when the lifetime ends, if it does.
    due: Option<(Duration, Duration)>,
    /// Whether an Update is wanted that need not change anything.
    refresh: bool,
    /// Whether an Update waits because servers have caused too many.
    is_held: bool,
    /// Once a Send has timed out, until the server answers one.
    unanswered: Option<Unanswered>,
}

/// How much of what servers cause there may be.
struct Allowance {
    at_once: u32,
    pause: Duration,
    /// When there can be as many at once again as at first.
    settled_at: Duration,
}

impl Allowance {
    /// This many at once, and then one more after each pause.
    const fn new(at_once: u32, pause: Duration) -> Self {
        Self {
            at_once,
            pause,
            settled_at: Duration::ZERO,
        }
    }

    /// From when on there can be one more.
    fn next_at(&self) -> Duration {
        let others = self.pause.saturating_mul(self.at_once - 1);
        self.settled_at.saturating_sub(others)
    }

    fn sent(&mut self, now: Duration) {
        self.settled_at = self.settled_at.max(now).saturating_add(self.pause);
    }
}

/// The server answers no Sends.
struct Unanswered {
    /// From when on another that times out leads to an Update again.
    ask_again: Duration,
    /// How long that was from the last one on.
    pause: Duration,
}

/// The request that waits for the server's response. There is one at a time.
struct Pending {
    token: Vec<u8>,
    message_id: u16,
    /// When it was first sent, or given to be sent while [`is_unsent`](Self::is_unsent).
    sent: Duration,
    /// Whether it still waits for messages that are outstanding.
    is_unsent: bool,
    /// When to give up on the response, once the server has acknowledged the request. Until
    /// then the message layer gives up on it.
    respond_by: Option<Duration>,
    /// What the server knows once it accepts.
    registration: Registration,
}

/// A Send that waits for the server's response.
struct Sending {
    token: Vec<u8>,
    message_id: u16,
    /// As for [`Pending`].
    respond_by: Option<Duration>,
}

/// How many paths [`Client::touched`] keeps apart. With more it is all of them.
const MAX_TOUCHED: usize = 16;

/// A client's registration with one server, and its answers to that server's requests.
///
/// The objects are the application's: it lends them to each call that may need them. A device with
/// more than one server has a client for each, with the same objects: an
/// [`Endpoint`](crate::endpoint::Endpoint) runs them, and an application can also do that itself.
/// Each has an instance of the Server object of its own, which [`Config::server_instance`] names.
/// What a server changes, its own client knows of. The others do not: call
/// [`objects_changed`](Self::objects_changed) of each on [`Event::Written`], [`Event::Created`] and
/// [`Event::Deleted`], and [`values_changed`](Self::values_changed) on these and
/// [`Event::Executed`], with the instance, as one resource may change another. An object can ask
/// which server it is with [`Request::server`].
///
/// The events do not tell of each change. There is none when an operation is refused after it has
/// changed something, when the first piece of a value comes, and when the rest of one does not
/// come any more. An object that changes something then has to tell the application, which calls
/// [`values_changed`](Self::values_changed) of the others. An `Endpoint` needs none of this.
///
/// When the objects go on without a client, end it with [`close`](Self::close), and do not only drop
/// it. Otherwise an object that takes a value in pieces, such as Firmware Update, may wait for the
/// rest of it for ever.
///
/// It is a state machine. The caller gives it each datagram from the server and the time, and
/// after each call takes what it has to give until there is no more:
///
/// - [`poll_transmit`](Self::poll_transmit), the datagrams to send,
/// - [`poll_event`](Self::poll_event), what happened,
/// - [`poll_timeout`](Self::poll_timeout), when to call
///   [`handle_timeout`](Self::handle_timeout).
///
/// The time is how long it has been since any moment the caller picks, and never goes back. It
/// has to go on while the device sleeps.
///
/// Once [`register`](Self::register) is called, the client sends each Update in time, and
/// registers again when it has to.
///
/// One message at a time waits for its acknowledgement
/// ([`nstart`](lwm2m_core::exchange::Params::nstart)), and the others wait for that. A notification
/// or a later answer that the server does not acknowledge keeps them waiting for 93 seconds at most
/// by default, and a request for 247 seconds from when it was first sent, also once it has failed
/// (RFC 7252, section 4.7). So a client whose Update or Register got no answer registers again some 4
/// minutes after it sent that, or later if [`Retry`] says so. It does so at once on a new connection:
/// see [`reconnected`](Self::reconnected). With
/// [`free_slot_early`](lwm2m_core::exchange::Params::free_slot_early) it does not wait, which breaks
/// that rule.
///
/// The Server object is where the lifetime is, and it can execute Registration Update Trigger and
/// Disable, all of which the client acts on. [`objects::Server`](crate::objects::Server) is one.
///
/// **By default the server decides how much of that there is**, as the specification has it. It can
/// have the device send all the time, and so empty its battery. Without DTLS so can anyone who forges
/// the server's address. [`Config::protected`] has limits against that.
///
/// # Observations
///
/// The server can observe an object, an instance, a resource or a resource instance, or several of
/// them in one observation (LwM2M Core 1.1, section 6.4.4), and is then notified when it changes, as
/// far as the attributes that it wrote ask for that (section 5.1.2). The client looks at the values when the application says that they may have
/// changed, with [`values_changed`](Self::values_changed), when the server has done something to
/// them, and when an attribute says that it is time. It reads them from the objects each time.
///
/// A change of one of several paths has the client send the values of all. Those that the server may
/// not read are left out, and those that are gone.
///
/// A notification of more than one resource also leaves out what an object cannot say now, and the
/// server gets the others. The client asks for it again half a minute later, and notifies the server
/// once it is there. When nothing at all can be read, it only asks again. A request to observe an
/// object or an instance is a Read as well, and is refused when one of its values cannot be read.
///
/// Notifications go one at a time ([`nstart`](lwm2m_core::exchange::Params::nstart)), so that a slow
/// network is not flooded: one that has to wait has the values of when it is sent, and those in
/// between are left out. The observations take turns. But when the server has not acknowledged one
/// for some seconds, the client stores those that are due after it
/// ([`Config::max_stored_notifications`]), and later sends them with their times.
///
/// When the server never acknowledges one, the client registers again, and so tells it that what it
/// observed is over. What is stored goes to the server once it observes the same path in the same
/// format on the new registration. As long as it is not registered, the client goes on looking and
/// storing. If the server does not do that before the registration after ends, it is dropped, as it
/// is by [`deregister`](Self::deregister).
///
/// A request to observe that the server sent before a new registration may arrive after it, when the
/// network delays it that long. The client cannot tell it from a new one. If it is for the same path
/// in the same format as an observation of the new registration, it takes the place of that. The
/// server then rejects the next notification, which it does not expect any more, and there is an
/// [`Event::ObservationEnded`]. But it is not told that the one it does expect is over, and gets
/// nothing more until it observes again. That is rare.
///
/// # Queue Mode
///
/// A device that is not always there says so when it registers, with [`Register::queue_mode`]. The
/// server then keeps its requests until it hears from the device (LwM2M Transport 1.1, section 6.5).
/// In LwM2M 1.0 the [binding](crate::objects::ServerInstance::binding) in the Server object decides:
/// `UQ`, and not `U`, is Queue Mode. Unless it is set it gets what the parameters say. The server can
/// write either.
///
/// The client says when the device may sleep, and until when ([`may_sleep`](Self::may_sleep)). To
/// sleep is for the application to do: to turn off the radio, the processor, or both.
///
/// When it wakes, call [`handle_timeout`](Self::handle_timeout). The time given has to have gone on
/// by as much as the device slept. The client then sends what is due, such as an Update, and
/// registers again if the lifetime is over. When it has a notification or a Send, it sends an Update
/// first, and that once the server has acknowledged it: the Update is what tells a server that the
/// device is awake. The client does not know whether the device did sleep. It takes it that it did
/// when there was no message for [`Config::awake_time`], from when on it may. A device that wakes for
/// something else, and wants what the server has kept for it, sends an [`update`](Self::update).
///
/// The network may have given its address to another meanwhile. Over DTLS, or when the client has to
/// register from the new address, that takes a new connection: see
/// [`reconnected`](Self::reconnected).
///
/// The lifetime decides how long it can sleep: an Update is sent some 93 seconds before its end, or
/// at half of it when it is short. With one below some 3 minutes the device never sleeps. `pmax` wakes
/// it too.
///
/// A device with several servers has a client for each. It may sleep once it may by all of them, and
/// has to wake at the earliest [`Sleep::until`].
///
/// # Send
///
/// The client can also send values that the server did not ask for, with
/// [`send_values`](Self::send_values), such as what a device measured while it had no connection.
pub struct Client<R> {
    transfers: Transfers,
    params: blockwise::Params,
    /// The Uri-Host option of each request.
    destination: Destination,
    random: R,
    retry: Retry,
    server_instance: u16,
    /// The Short Server ID and the instance of the Security object of the server, for
    /// [`Client::bootstrapped`].
    account: Option<(u16, u16)>,
    /// Whether the application wants it to be registered.
    is_wanted: bool,
    /// Whether to register over the next connection, whatever became of the attempts before: the
    /// account is another since.
    starts_over: bool,
    dispatcher: Dispatcher,
    /// Of the next question to an object.
    next_ticket: TicketId,
    /// The oldest first.
    waiting: Vec<Waiting>,
    max_waiting_requests: usize,
    fresh: Fresh,
    /// Until when the server may not change rights or instances: see [`Client::hold_rights`].
    held_until: Option<Duration>,
    observations: Observations,
    /// Whether it only [`notifies`](Self::notify) in its turn, as another client has the same server.
    takes_turns: bool,
    /// How long to wait for a response once the request is acknowledged, and how long before
    /// the lifetime ends an Update is sent.
    patience: Duration,
    awake_time: Duration,
    /// When the last datagram was sent or received.
    active_at: Duration,
    /// What the server should know.
    wanted: Registration,
    /// What the application says of how the device is reached.
    given: Modes,
    /// What the Server object says of it, in LwM2M 1.0.
    stored: Option<Modes>,
    state: State,
    pending: Option<Pending>,
    attempts: Attempts,
    /// The Updates that servers have caused, if there is a limit.
    prompted: Option<Allowance>,
    /// The registrations that came after a Disable, if there is a limit.
    reenabled: Option<Allowance>,
    /// The least time from one Update that only renews the registration to the next.
    renewal: Duration,
    /// Whether the connection of the last registration ended soon after it was made.
    was_brief: bool,
    sending: Option<Sending>,
    #[cfg(feature = "firmware-update")]
    uploads: uploads::Uploads,
    /// Where the server may have changed something, for the clients of other servers. Without an
    /// [`Endpoint`](crate::endpoint::Endpoint) nobody takes it, so it has a limit.
    touched: Vec<Path>,
    #[cfg(feature = "access-control")]
    kept: access::Kept,
    events: VecDeque<Event>,
    /// The datagrams that were still to be sent when the server disabled itself.
    last: VecDeque<Vec<u8>>,
}

impl<R: Random> Client<R> {
    /// A client that is not registered yet.
    ///
    /// `objects` has to have the Server object (1) and the Device object (3), which each Register
    /// lists. Without one of them this is [`RegistrationError::NoObject`]. The lifetime in the
    /// Server object replaces the one in `parameters`, as they have to be the same (LwM2M Core 1.1,
    /// section 6.2.1).
    ///
    /// In LwM2M 1.0 its [binding](crate::objects::ServerInstance::binding) also replaces the
    /// bindings and Queue Mode (LwM2M 1.0.2, section 5.3.1), but for those that `parameters` do not
    /// have. If none is left, or it is malformed, `parameters` count. A binding that is `None`
    /// becomes what they say.
    pub fn new(
        parameters: Register,
        objects: &mut dyn Objects,
        config: Config,
        random: R,
    ) -> Result<Self, RegistrationError> {
        let mut client = Self::with_any(parameters, objects, config, random)?;
        client.account = client.find_account(objects);
        match missing_object(objects) {
            Some(id) => Err(RegistrationError::NoObject(id)),
            None => Ok(client),
        }
    }

    /// Says which host the URI of the server has, such as `leshan.example.com`. When it is a name and not
    /// an address, each request from then on carries it, so that a server with several names at one
    /// address knows which one is meant (RFC 7252, section 6.4). Until it is called none does.
    ///
    /// It is as it stands in the URI, also with percent-encoding. What cannot be the host of a URI
    /// counts as an address.
    pub fn set_server_host(&mut self, host: &str) {
        self.destination = self.destination.with_host(host);
    }

    /// Says the whole URI of the server, such as `coap://leshan.example.com/lwm2m`. The host is as for
    /// [`set_server_host`](Self::set_server_host). The path, if it has one, is before those of a
    /// Register and a Send, and so `/lwm2m/rd` here (LwM2M Transport 1.1, section 6.4.3), and these
    /// have its query too. The registration is where the server says.
    ///
    /// The scheme says whether there is security, as [`set_secure`](Self::set_secure) does: with `coaps`
    /// there is, and with `coap` there is not.
    ///
    /// What [`ServerUri`](crate::ServerUri) cannot read is as an address without a path.
    pub fn set_server_uri(&mut self, uri: &str) {
        self.destination = Destination::of(uri);
    }

    /// Says whether the messages go over a security protocol that tells the server who the device is, such
    /// as DTLS. Until this or [`set_server_uri`](Self::set_server_uri) says so they do not.
    ///
    /// Without it the parameters need an [endpoint name](Register::endpoint) (LwM2M Core 1.1.1, section
    /// 7.3.1), or the client does not register: [`Failure::NoName`].
    pub fn set_secure(&mut self, is_secure: bool) {
        self.destination.set_secure(is_secure);
    }

    /// The same, whatever objects there are.
    pub(crate) fn with_any(
        parameters: Register,
        objects: &mut dyn Objects,
        config: Config,
        mut random: R,
    ) -> Result<Self, RegistrationError> {
        let root = config.alternate_path.clone();
        let dispatcher = Dispatcher::new(root, parameters.version, parameters.bindings, &config);
        let given = Modes::of(&parameters);
        let wanted = Registration {
            parameters,
            objects: ObjectLinks::default(),
        };
        let mut next_ticket = TicketId {
            client: [0; 8],
            number: 0,
        };
        random.fill(&mut next_ticket.client);
        let exchange = config.transfers.exchange;
        let patience = exchange.max_transmit_wait();
        let observations = Observations::new(Limits {
            observations: config.max_observations,
            composite: config.max_composite_observations_size,
            stored: config.max_stored_notifications,
            confirm_every: config.confirm_every,
            outstanding: exchange.nstart.max(1),
            // When the first retransmission is due at the latest.
            grace: (exchange.ack_timeout).saturating_add(
                exchange
                    .ack_timeout
                    .saturating_mul(exchange.ack_random_percent)
                    / 100,
            ),
            patience,
            lifetime: exchange.non_lifetime(),
        });
        let mut client = Self {
            transfers: new_transfers(config.transfers, &mut random),
            params: config.transfers,
            destination: Destination::default(),
            random,
            retry: config.retry,
            server_instance: config.server_instance,
            account: None,
            is_wanted: false,
            starts_over: false,
            held_until: None,
            dispatcher,
            next_ticket,
            waiting: Vec::new(),
            max_waiting_requests: config.max_waiting_requests,
            fresh: Fresh::new(config.fresh_within),
            observations,
            takes_turns: false,
            patience,
            awake_time: config.awake_time,
            active_at: Duration::ZERO,
            wanted,
            given,
            stored: None,
            state: State::Idle,
            pending: None,
            attempts: Attempts::first(),
            prompted: config.limit_updates.then_some(PROMPTED),
            reenabled: config.limit_disables.then_some(REENABLED),
            renewal: Duration::from_secs(config.shortest_lifetime.into()) / 2,
            was_brief: false,
            sending: None,
            #[cfg(feature = "firmware-update")]
            uploads: uploads::Uploads::default(),
            touched: Vec::new(),
            #[cfg(feature = "access-control")]
            kept: access::Kept::default(),
            events: VecDeque::new(),
            last: VecDeque::new(),
        };
        client
            .wanted
            .check(&client.params, &Destination::default())?;
        client.look_at(objects);
        client
            .wanted
            .check(&client.params, &Destination::default())?;
        Ok(client)
    }

    /// Fills this from the source of randomness that it was made with, such as for the handshake of
    /// the connection it is used on.
    pub fn fill_random(&mut self, bytes: &mut [u8]) {
        self.random.fill(bytes);
    }

    /// Registers now, whatever the client was doing, and starts over the count of attempts.
    ///
    /// When the connection to the server is a new one, call [`reconnected`](Self::reconnected).
    pub fn register(&mut self, now: Duration) {
        self.is_wanted = true;
        self.starts_over = false;
        self.drop_pending();
        self.attempts = Attempts::first();
        self.was_brief = false;
        self.send_register(None, now);
    }

    /// Tells the client that its connection to the server has ended, before there is a new one:
    /// call [`reconnected`](Self::reconnected) then.
    ///
    /// What waits for an answer fails with [`Failure::Disconnected`]. A Register counts as an
    /// attempt, so a server that ends each connection is tried less and less often. A client that
    /// was registered has to register again on the next connection, and does so now, unless it was
    /// registered for less than [`Retry::timer`] twice in a row: then that is a failed attempt
    /// too. As in [`reconnected`](Self::reconnected), messages of the old connection are dropped.
    pub fn disconnected(&mut self, now: Duration) {
        self.drop_connection();
        match &self.state {
            State::Idle | State::Retrying(_) | State::Disabled(_) => {}
            State::Registering { leaving } => {
                let leaving = leaving.is_some();
                self.register_failed(Failure::Disconnected, leaving, now);
            }
            State::Registered(registered) => {
                let brief = now.saturating_sub(registered.since) < self.retry.timer;
                if brief && self.was_brief {
                    let lost = Event::RegistrationLost(Failure::Disconnected);
                    self.events.push_back(lost);
                    self.register_failed(Failure::Disconnected, false, now);
                } else {
                    self.registration_lost(Failure::Disconnected, now);
                    self.was_brief = brief;
                }
            }
            State::Deregistering { .. } => self.deregister_failed(Failure::Disconnected, now),
        }
    }

    /// Tells the client that its server has sent the DTLS alert of this number (RFC 5246, section
    /// 7.2), whether that ends anything or not. The Server object has it from then on (`/1/x/11`),
    /// and that is all this does: when the session or the handshake has ended, call
    /// [`disconnected`](Self::disconnected) as after any other end.
    /// [`needs_credentials`](crate::needs_credentials) says whether the next attempt can succeed.
    ///
    /// Anyone can forge the alerts of a handshake, as many as they like. Give the last one once the
    /// handshake is over, and not each, so that the server is not notified of them all.
    pub fn alert_received(&mut self, alert: u8, objects: &mut dyn Objects, now: Duration) {
        let instance = self.server_instance;
        if let Some(server) = view::find(objects, SERVER) {
            server.alert_received(instance, alert);
        }
        let path = Path::Resource(SERVER, instance, TLS_ALERT);
        self.values_changed(path, objects, now);
    }

    /// Tells the client that its connection to the server is a new one: there is a new security
    /// context, or without security the client's address changed.
    ///
    /// A client that was registered registers again, as it has to (LwM2M Transport 1.1, section
    /// 6.4.3). A Register or a De-register with no answer yet is sent again. One that failed is
    /// tried again when it would have been, so reconnecting for each attempt does not make them
    /// more frequent. A client that is doing nothing goes on doing nothing. Both are otherwise after
    /// [`AccountState::Renewed`]: then it registers.
    ///
    /// Messages belong to the connection they were sent on (RFC 7252, section 9.1). Those not
    /// sent yet are dropped, as are the requests that wait for an object. Those that nobody
    /// acknowledged are not outstanding any more, as no acknowledgement can match them now. So do not
    /// call this for a socket that has the same address as before, or that is only opened anew without
    /// security: the client goes on by itself.
    pub fn reconnected(&mut self, now: Duration) {
        self.drop_connection();
        if self.starts_over {
            return self.register(now);
        }
        match &mut self.state {
            State::Idle | State::Retrying(_) | State::Disabled(_) => {}
            State::Registering { leaving } => {
                let leaving = *leaving;
                self.send_register(leaving, now);
            }
            State::Registered(_) => self.register(now),
            State::Deregistering {
                location,
                until,
                disable,
            } => {
                let (location, until, disable) = (mem::take(location), *until, *disable);
                self.send_deregister(location, until, disable, now);
            }
        }
    }

    /// Sends an Update even if nothing changed. Does nothing when the client is not registered, or
    /// while an Update that says the same waits for its answer.
    pub fn update(&mut self, now: Duration) {
        let is_wanted = |pending: &Pending| pending.registration == self.wanted;
        if self.pending.as_ref().is_some_and(is_wanted) {
            return;
        }
        if let State::Registered(registered) = &mut self.state {
            registered.refresh = true;
        }
        self.update_if_needed(now);
    }

    /// Changes the parameters, and tells the server if the client is registered. That takes a
    /// new Register when [`Register::update_to`] has no Update for it.
    ///
    /// Change the lifetime in the Server object, if there is one, and not here: the client takes
    /// it from there. In LwM2M 1.0 that is also so for the bindings and Queue Mode, which are in the
    /// [binding](crate::objects::ServerInstance::binding): another than that is
    /// [`RegistrationError::Binding`] here. After a change there, call
    /// [`objects_changed`](Self::objects_changed).
    pub fn change(&mut self, change: &Update, now: Duration) -> Result<(), RegistrationError> {
        let mut wanted = self.wanted.clone();
        self.given.set(&mut wanted.parameters);
        wanted.parameters.apply(change);
        wanted.check(&self.params, &self.destination)?;
        let given = Modes::of(&wanted.parameters);
        // A change of something else is fine while a server has it otherwise.
        if change.bindings.is_some() || change.queue_mode.is_some() {
            if given.with(self.stored) != given {
                return Err(RegistrationError::Binding);
            }
        } else {
            given.with(self.stored).set(&mut wanted.parameters);
        }
        self.wanted = wanted;
        self.given = given;
        self.dispatcher.set_supported(given.bindings);
        self.changed(SUPPORTED_BINDING);
        self.update_if_needed(now);
        Ok(())
    }

    /// Has the server wait that wants to make or delete an instance, or write to the Access Control
    /// object (2), until this time or until this is called with `None`. It gets a 5.03 (Service
    /// Unavailable) that says when to try again, within a minute. All else goes on. What an
    /// object has begun before and answers later is done too: see
    /// [`rights_open_until`](Self::rights_open_until).
    ///
    /// It is for a bootstrap ([`Bootstrap::holds_rights_until`](crate::bootstrap::Bootstrap::holds_rights_until)),
    /// which goes by the rights and the instances that there were when it began to change them. During one
    /// a client may ignore requests (LwM2M Core 1.1, section 6.1.1).
    pub fn hold_rights(&mut self, until: Option<Duration>) {
        self.held_until = until;
    }

    /// Until when an object may still answer that it has made or deleted an instance, or written rights,
    /// for a request that it answers [later](crate::Request::later). `None` when there is no such
    /// request. No answer counts after that. A bootstrap waits for that before
    /// it changes anything: see
    /// [`Bootstrap::wait_for_rights`](crate::bootstrap::Bootstrap::wait_for_rights).
    pub fn rights_open_until(&self) -> Option<Duration> {
        let changes = |waiting: &&Waiting| match &waiting.later.then {
            Then::Conclude(done) => done.changes_rights(),
            Then::Read(_) => false,
        };
        let waiting = self.waiting.iter().filter(changes);
        waiting.map(|waiting| waiting.expires).max()
    }

    /// Tells the client that something of the objects changed: their instances, or the lifetime in
    /// the Server object. The server is told if the client is registered.
    ///
    /// Call it for what the application changed, and for what another server did. What this
    /// client's own server does it knows of. For the values of resources, call
    /// [`values_changed`](Self::values_changed).
    pub fn objects_changed(&mut self, objects: &mut dyn Objects, now: Duration) {
        self.look_at(objects);
        self.update_if_needed(now);
        self.report(objects, now);
    }

    /// Tells the client that a bootstrap has changed the objects, which have these changes already, and
    /// says whether its connection can stay. An [`Endpoint`](crate::endpoint::Endpoint) does all of
    /// this by itself.
    ///
    /// When the instance of the Security object that is about the client's server was written, the
    /// connection to that server has to be closed and made again with what is there now (LwM2M 1.0.2,
    /// section 5.2.5). That is so also when the same was written once more, as the client does not
    /// look at keys. With [`AccountState::Same`] this does what
    /// [`objects_changed`](Self::objects_changed) and [`values_changed`](Self::values_changed) do, for
    /// all the changes. Otherwise it sends nothing.
    ///
    /// Call it once for each bootstrap that succeeds, for each client: with the changes of
    /// [`Finished`](crate::bootstrap::Event::Finished), or after
    /// [`Bootstrap::stored`](crate::bootstrap::Bootstrap::stored) when the application stores them
    /// first. The Security object has to be among the client's objects, both now and when the client
    /// was made. When it is not there now this is [`AccountState::Gone`].
    pub fn bootstrapped(
        &mut self,
        changes: &Changes,
        objects: &mut dyn Objects,
        now: Duration,
    ) -> AccountState {
        let before = self.account;
        let Some((server, security)) = self.find_account(objects) else {
            return AccountState::Gone;
        };
        if before.is_some_and(|(id, _)| id != server) {
            return AccountState::Gone;
        }
        self.account = Some((server, security));
        if before == self.account && changes.get(view::SECURITY, security).is_none() {
            self.configured(changes, objects, now);
            return AccountState::Same;
        }
        // For the next Register.
        self.look_at(objects);
        self.starts_over = self.is_wanted;
        AccountState::Renewed
    }

    fn find_account(&self, objects: &mut dyn Objects) -> Option<(u16, u16)> {
        let servers = bootstrap::servers(objects);
        let mut servers = servers.iter();
        let own = servers.find(|account| account.server_instance == self.server_instance)?;
        Some((own.short_server_id, own.security_instance))
    }

    /// Looks at what a bootstrap server wrote. The server may observe that, or have lost the right to
    /// what it observes.
    pub(crate) fn configured(
        &mut self,
        changes: &Changes,
        objects: &mut dyn Objects,
        now: Duration,
    ) {
        self.objects_changed(objects, now);
        let mut last = None;
        for (path, _) in changes.iter() {
            let Path::Instance(object, _) = path else {
                continue;
            };
            if last.replace(object) != Some(object) {
                self.values_changed(Path::Object(object), objects, now);
            }
        }
    }

    /// The same for what another server did.
    pub(crate) fn changed_by_another(&mut self, objects: &mut dyn Objects, now: Duration) {
        self.look_at(objects);
        self.update_if_prompted(now);
        self.report(objects, now);
    }

    /// Tells the client that values at this path or below it may have changed, so that the server
    /// is notified if it observes them. It is not when they are the same, or when the attributes
    /// say that it need not know.
    ///
    /// Call it as often as a value may change: when nothing there is observed it does next to
    /// nothing. What this client's own server writes the client knows of, but not what else comes
    /// of that, nor of an Execute, outside of the instance.
    ///
    /// The client may read the values now, and may ask for them [later](Request::later). It does
    /// so for each call, so do not call this for a value that is read to answer a ticket: that
    /// would never end.
    pub fn values_changed(&mut self, path: Path, objects: &mut dyn Objects, now: Duration) {
        self.paths_changed(&[path], objects, now);
    }

    /// The same for several paths, with one look at each observation.
    pub(crate) fn paths_changed(
        &mut self,
        paths: &[Path],
        objects: &mut dyn Objects,
        now: Duration,
    ) {
        let is_said = paths.iter().any(|path| access::is_said_at(*path));
        if !self.observations.is_empty() || !self.waiting.is_empty() || is_said {
            for path in paths {
                self.changed(*path);
            }
            self.report(objects, now);
        }
    }

    /// Notes that the server had an object do something here, which may have changed what is beside
    /// it in the instance too.
    fn touched(&mut self, path: Path) {
        let path = match path {
            Path::Resource(object, instance, _) | Path::ResourceInstance(object, instance, ..) => {
                Path::Instance(object, instance)
            }
            _ => path,
        };
        self.changed(path);
        if self.touched.contains(&path) || self.touched.contains(&Path::Root) {
            return;
        }
        if self.touched.len() == MAX_TOUCHED {
            self.touched = [Path::Root].into();
        } else {
            self.touched.push(path);
        }
    }

    /// Notes that what is at this path, above it or below it may have changed.
    fn changed(&mut self, path: Path) {
        #[cfg(feature = "access-control")]
        {
            self.kept.is_told |= access::is_said_at(path);
        }
        self.observations.changed(access::reach(path));
        for waiting in &mut self.waiting {
            waiting.age.told = true;
        }
    }

    /// Sends values that the server did not ask for (LwM2M Core 1.1, section 6.4.6).
    /// [`Event::Sent`] or [`Event::SendFailed`] says what came of it, and until then there is no
    /// other: put all that is to be sent in one, which may be larger than a datagram. How large, the
    /// server says: past that it refuses with 4.13. Leshan takes 8 KiB.
    ///
    /// `format` is [`SenmlCbor`](DataFormat::SenmlCbor), which is smaller, or
    /// [`SenmlJson`](DataFormat::SenmlJson). The values are those of any resources that can be
    /// read. They are sent as they are here, and the objects are not read. To send the history of a
    /// resource, give it more than once, each with [its time](Node::with_time) or [how long ago it
    /// was so](Node::with_age). A Send that fails is not tried again, so keep the values until
    /// they are sent.
    ///
    /// A Send that the server does not acknowledge keeps an Update waiting for up to 247 seconds
    /// ([`nstart`](lwm2m_core::exchange::Params::nstart)). So that the registration does not run out
    /// meanwhile, the client first sends an Update when the lifetime is over soon after that. It does
    /// so with a lifetime of 680 seconds or more. With a shorter one the registration may run out, and
    /// the client registers again. The numbers are those of the default parameters.
    ///
    /// With [`free_slot_early`](lwm2m_core::exchange::Params::free_slot_early) the client gives up on
    /// the Send instead, once the lifetime makes an Update due and the server has not acknowledged the
    /// Send for [`ack_timeout`](lwm2m_core::exchange::Params::ack_timeout) since it was last sent.
    /// [`Event::SendFailed`] then has [`Failure::GivenUp`].
    ///
    /// The server may have the values of a Send that failed all the same, and when they are sent
    /// again it takes them for new ones: give them their [times](Node::with_time) if it has to tell.
    ///
    /// It takes a registration: after [`register`](Self::register), wait for
    /// [`Event::Registered`]. When the server refuses the values with 4.04 or 4.00, it may have
    /// lost the registration. The client then sends an Update, and registers again if that is refused
    /// too.
    ///
    /// It also sends an Update when a Send times out, but not for each while they go on timing out,
    /// as the server may just not answer them. The next one that times out 5 minutes later or more
    /// leads to another Update, then 10 minutes later, and so on up to an hour. This begins anew
    /// when the server answers a Send, or the client registers again. To find out sooner, call
    /// [`update`](Self::update).
    ///
    /// Some 230 messages a second can be sent for long, notifications included, and fewer to a server
    /// that acknowledges nothing: see [`Exchanges::send`](lwm2m_core::exchange::Exchanges::send).
    /// Past that this is [`SendError::TooFast`], and the values can be given again later.
    ///
    /// The server decides whether it wants any, with Mute Send (23) of the Server object. When that
    /// is not there it does not. The server has to know of the instances: one that is new it does
    /// after the next [`Event::Updated`].
    pub fn send_values(
        &mut self,
        values: &[Node],
        format: DataFormat,
        objects: &mut dyn Objects,
        now: Duration,
    ) -> Result<(), SendValuesError> {
        // The lifetime may be over.
        self.update_if_prompted(now);
        let State::Registered(registered) = &self.state else {
            return Err(SendValuesError::NotRegistered);
        };
        if registered.known.parameters.version == ProtocolVersion::V1_0 {
            return Err(SendValuesError::Version);
        }
        if self.own_value(objects, MUTE_SEND) != Some(Value::Boolean(false)) {
            return Err(SendValuesError::Muted);
        }
        if self.sending.is_some() {
            return Err(SendValuesError::InProgress);
        }
        if !matches!(format, DataFormat::SenmlJson | DataFormat::SenmlCbor) {
            return Err(SendValuesError::Format);
        }
        if values.is_empty() {
            return Err(SendValuesError::Empty);
        }
        let known = &registered.known;
        let known = (&known.objects, known.parameters.version);
        let nodes: Result<Vec<_>, _> = (values.iter())
            .map(|node| {
                let fitting = dispatch::reportable(node, self.server_instance, known, objects);
                fitting.ok_or(SendValuesError::Path(node.path))
            })
            .collect();
        let content = self.dispatcher.content(Path::Root, format, &nodes?);
        let content = content.map_err(SendValuesError::Encode)?;
        let mut request = request(RequestType::Post, &[SEND_PATH.to_vec()]);
        self.destination.set_base(&mut request);
        for value in content
            .get_option(CoapOption::ContentFormat)
            .into_iter()
            .flatten()
        {
            request.add_option(CoapOption::ContentFormat, value.clone());
        }
        request.payload = content.payload;
        if self.is_away(now) {
            self.wake(now);
        }
        self.renew_before_send(now);
        if !self.is_registered() {
            return Err(SendValuesError::NotRegistered);
        }
        self.destination.set_host(&mut request);
        let token = self.new_token();
        request.set_token(token.clone());
        self.transfers.note_time(now);
        let sent = self.transfers.send(request);
        let message_id = sent.map_err(SendValuesError::NotSent)?;
        self.observations.id_used(message_id);
        self.sending = Some(Sending {
            token,
            message_id,
            respond_by: None,
        });
        Ok(())
    }

    /// Sends an Update if a Send could keep the next one waiting until the lifetime is over. When that
    /// is more than half of the lifetime, it is not worth twice the Updates.
    fn renew_before_send(&mut self, now: Duration) {
        let exchange = self.params.exchange;
        let outstanding = exchange.exchange_lifetime();
        let State::Registered(registered) = &mut self.state else {
            return;
        };
        let Some((update_at, _)) = registered.due else {
            return;
        };
        let lifetime = registered.known.parameters.lifetime;
        let lifetime = Duration::from_secs(lifetime.into());
        let needed = outstanding.saturating_add(self.patience);
        if exchange.free_slot_early || self.pending.is_some() || lifetime / 2 < needed {
            return;
        }
        // The Update is due earlier in a long lifetime than its transmissions need.
        let spare = (lifetime / 100).saturating_sub(self.patience);
        if now.saturating_add(outstanding) > update_at.saturating_add(spare) {
            registered.refresh = true;
            self.update_if_needed(now);
        }
    }

    /// Answers the request that an object took this ticket for ([`Request::later`]).
    ///
    /// Contents of a wrong type are 5.00, as when the object returns them. When the client does
    /// not wait for the answer any more, or the ticket is another client's, there is none. In
    /// each case this does what [`objects_changed`](Self::objects_changed) does, so the instances
    /// that a later Create makes should be there by now.
    ///
    /// The ticket may also be for a read of what the server observes.
    pub fn answer<T: Answer>(
        &mut self,
        ticket: Ticket<T>,
        result: Result<T, Error>,
        objects: &mut dyn Objects,
        now: Duration,
    ) {
        self.transfers.note_time(now);
        let of_ticket = |waiting: &Waiting| waiting.later.id == ticket.id;
        if let Some(index) = self.waiting.iter().position(of_ticket) {
            let mut waiting = self.waiting.remove(index);
            // A bootstrap may count on it from then on, before `handle_timeout` is called.
            let result = match waiting.expires <= now {
                true => Err(Error::Unavailable),
                false => result,
            };
            match (waiting.later.then, T::answered(result)) {
                (Then::Read(place), Answered::Read(result)) => {
                    waiting.read.insert(place, result);
                    let Waiting {
                        request, expires, ..
                    } = waiting;
                    waiting.age.read_at.get_or_insert(now);
                    let before = Some((waiting.read, waiting.age));
                    self.ask(request, expires, before, objects, now);
                }
                (Then::Conclude(done), Answered::Done(Ok(()))) => {
                    if let Outcome::Answered(reply) = self.dispatcher.settle(*done, objects) {
                        self.conclude(&waiting.request, reply, Age::default(), objects, now);
                    }
                }
                (then, Answered::Done(Err(error)) | Answered::Read(Err(error))) => {
                    if let Then::Conclude(done) = then {
                        done.touched().for_each(|path| self.touched(path));
                    }
                    let _ = self.respond(&waiting.request, Dispatcher::refuse(error));
                }
                // The type of the ticket excludes these.
                (Then::Read(_), Answered::Done(Ok(()))) | (_, Answered::Read(Ok(_))) => {
                    let _ = self.respond(&waiting.request, Dispatcher::refuse(Error::Internal));
                }
            }
        } else if let Answered::Read(result) = T::answered(result) {
            let (observations, mut context) = self.observing(objects, now);
            observations.answer(ticket.id, result, &mut context);
            self.update_if_away(now);
        }
        // An error ends the transfer of a value that comes in pieces.
        #[cfg(feature = "firmware-update")]
        self.handle_transfers(objects, now);
        self.look_at(objects);
        self.update_if_prompted(now);
        self.report(objects, now);
    }

    /// Ends the registration. [`Event::Deregistered`] or [`Event::DeregisterFailed`] says when
    /// that is done, also when there was none. If the server does not answer, that is mostly at most
    /// [`max_transmit_wait`](lwm2m_core::exchange::Params::max_transmit_wait) from now, 93 seconds by
    /// default, whatever happens to the connection. It can be later in one case:
    ///
    /// When the server has not acknowledged a request before this one, the De-register waits until it
    /// does, or until that request does not count any more
    /// ([`nstart`](lwm2m_core::exchange::Params::nstart)), at most 247 seconds after it was first sent.
    /// After one that the server did acknowledge and never responded to, it can wait a second for each
    /// byte of that ([`probing_rate`](lwm2m_core::exchange::Params::probing_rate)). The 93 seconds begin
    /// then. A device that cannot stay for so long may stop at any time. The server then has the
    /// registration until its lifetime is over, unless the De-register went out by then.
    ///
    /// A [`register`](Self::register) meanwhile calls it off, and there is neither event.
    pub fn deregister(&mut self, now: Duration) {
        self.is_wanted = false;
        self.starts_over = false;
        self.observations.clear();
        self.transfers.note_time(now);
        self.observations.stop(&mut self.transfers);
        let free_by = self.transfers.free_by().unwrap_or(now);
        let until = free_by.max(now).saturating_add(self.patience);
        match &mut self.state {
            State::Idle | State::Retrying(_) | State::Disabled(_) => {
                self.state = State::Idle;
                self.events.push_back(Event::Deregistered);
            }
            State::Registering { leaving } => {
                leaving.get_or_insert(until);
            }
            State::Registered(registered) => {
                let location = mem::take(&mut registered.location);
                self.drop_pending();
                self.send_deregister(location, until, None, now);
            }
            State::Deregistering { disable, .. } => *disable = None,
        }
    }

    /// Ends the client for good, when the objects go on without it, such as with another client.
    ///
    /// The server is not told, for which there is [`deregister`](Self::deregister). The objects are
    /// told of the values that the server was writing and that do not come any more
    /// (`Object::write_ended`, with the feature `firmware-update`). Without this, an object could
    /// wait for them forever, and refuse those of another server meanwhile.
    pub fn close(mut self, objects: &mut dyn Objects) {
        self.let_go(objects);
    }

    /// Tells the objects that this client is done with them. It must not get them again.
    pub(crate) fn let_go(&mut self, objects: &mut dyn Objects) {
        self.forget_requests();
        #[cfg(feature = "firmware-update")]
        self.end_lost_uploads(objects);
        #[cfg(not(feature = "firmware-update"))]
        let _ = objects;
    }

    /// Tells the objects of the values that were lost, and takes the paths where the server may have
    /// changed something. The clients of other servers do not know of these.
    pub(crate) fn take_touched(&mut self, objects: &mut dyn Objects) -> Vec<Path> {
        #[cfg(feature = "firmware-update")]
        self.end_lost_uploads(objects);
        #[cfg(not(feature = "firmware-update"))]
        let _ = objects;
        mem::take(&mut self.touched)
    }

    /// Whether the client registers over the next connection, whatever it does now, because
    /// [`bootstrapped`](Self::bootstrapped) gave [`AccountState::Renewed`] and there was none since. One
    /// that has given up sends nothing until then. A caller whose next connection may fail calls
    /// [`register`](Self::register) when it begins to make that.
    pub fn starts_over(&self) -> bool {
        self.starts_over
    }

    /// Whether the server has accepted a Register, and nothing says it has ended.
    pub fn is_registered(&self) -> bool {
        matches!(self.state, State::Registered(_))
    }

    /// Whether it has a registration, or left the server alone because it disabled itself.
    pub(crate) fn is_settled(&self) -> bool {
        match self.state {
            State::Registered(_) | State::Disabled(_) => true,
            State::Deregistering { disable, .. } => disable.is_some(),
            State::Idle | State::Retrying(_) | State::Registering { .. } => false,
        }
    }

    /// Whether the server may have a registration to end.
    pub(crate) fn has_to_leave(&self) -> bool {
        !matches!(
            self.state,
            State::Idle | State::Retrying(_) | State::Disabled(_)
        )
    }

    /// Whether a ticket was taken from a request of this client's server.
    pub(crate) fn has_given<T>(&self, ticket: &Ticket<T>) -> bool {
        ticket.id.client == self.next_ticket.client
    }

    /// Whether a request still waits for the answer with this ticket.
    #[cfg(all(test, feature = "access-control"))]
    pub(crate) fn awaits(&self, ticket: &Ticket) -> bool {
        let mut waiting = self.waiting.iter();
        waiting.any(|waiting| waiting.later.id == ticket.id)
    }

    /// Changes when it tries again after the next failure.
    pub(crate) fn set_retry(&mut self, retry: Retry) {
        self.retry = retry;
    }

    /// Takes a datagram from the server, and has `objects` do what it asks.
    pub fn receive(&mut self, datagram: &[u8], objects: &mut dyn Objects, now: Duration) {
        if matches!(self.state, State::Disabled(_)) {
            return;
        }
        self.active_at = now;
        // Any server may begin again with one that was lost.
        #[cfg(feature = "firmware-update")]
        self.end_lost_uploads(objects);
        let is_registered = self.is_answering();
        let (fresh, random) = (&mut self.fresh, &mut self.random);
        let admit = |request: &Packet| match is_registered {
            true => fresh.admit(request, random, now),
            // As all it asks until it has answered the Register, also what would be refused.
            false => Admission::Ignore,
        };
        #[cfg(feature = "firmware-update")]
        let body = uploads::body(&self.dispatcher, objects);
        #[cfg(not(feature = "firmware-update"))]
        let body = |_: &Packet| blockwise::Body::Whole(usize::MAX);
        self.transfers.receive_as(datagram, now, admit, body);
        self.handle_transfers(objects, now);
        self.look_at(objects);
        self.update_if_prompted(now);
        self.report(objects, now);
    }

    /// Does what is due.
    pub fn handle_timeout(&mut self, objects: &mut dyn Objects, now: Duration) {
        #[cfg(feature = "firmware-update")]
        self.end_lost_uploads(objects);
        if let State::Disabled(until) = self.state {
            self.look_at(objects);
            if until <= now {
                if let Some(reenabled) = &mut self.reenabled {
                    reenabled.sent(now);
                }
                self.send_register(None, now);
            }
            return self.report(objects, now);
        }
        // Before it would be sent again.
        if self.give_up_at().is_some_and(|at| at <= now) {
            self.drop_sending(Failure::GivenUp);
        }
        self.transfers.handle_timeout(now);
        self.handle_transfers(objects, now);
        let (expired, waiting) = mem::take(&mut self.waiting)
            .into_iter()
            .partition(|waiting: &Waiting| waiting.expires <= now);
        self.waiting = waiting;
        for Waiting { request, .. } in expired {
            let refusal = dispatch::response(ResponseType::ServiceUnavailable);
            let _ = self.respond(&request, refusal);
        }
        #[cfg(feature = "firmware-update")]
        self.handle_transfers(objects, now);
        self.look_at(objects);
        let respond_by = self.pending.as_ref().and_then(|pending| pending.respond_by);
        if respond_by.is_some_and(|at| at <= now)
            && let Some(pending) = self.drop_pending()
        {
            self.finish(pending, Err(Failure::TimedOut), now);
        }
        let respond_by = self.sending.as_ref().and_then(|sending| sending.respond_by);
        if respond_by.is_some_and(|at| at <= now) {
            self.drop_sending(Failure::TimedOut);
            self.send_timed_out(now);
        }
        if self.leave_by().is_some_and(|at| at <= now) {
            // Nothing more is sent for the client to be done.
            if let Some(pending) = self.pending.take() {
                self.transfers.forget(&pending.token);
            }
            self.deregister_failed(Failure::TimedOut, now);
        }
        if matches!(self.state, State::Retrying(at) if at <= now) {
            self.send_register(None, now);
        }
        self.update_if_prompted(now);
        self.report(objects, now);
    }

    /// When to call [`handle_timeout`](Self::handle_timeout), if nothing happens before.
    pub fn poll_timeout(&self) -> Option<Duration> {
        #[cfg(feature = "firmware-update")]
        if self.has_lost_uploads() {
            // An object is still to be told.
            return Some(Duration::ZERO);
        }
        let own = match (&self.pending, &self.state) {
            // The lifetime may be over before it is sent.
            (Some(pending), State::Registered(registered)) if pending.is_unsent => {
                registered.due.map(|(_, expires)| expires)
            }
            (Some(pending), _) => pending.respond_by,
            (None, State::Retrying(at) | State::Disabled(at)) => Some(*at),
            (None, State::Registered(registered)) => {
                let due = registered.due.map(|(update_at, _)| update_at);
                let held = self.prompted.as_ref().filter(|_| registered.is_held);
                let held = held.map(Allowance::next_at);
                due.into_iter().chain(held).min()
            }
            (None, _) => None,
        };
        let observations = (self.observations).poll_timeout(self.is_registered(), &self.transfers);
        if matches!(self.state, State::Disabled(_)) {
            return own.into_iter().chain(observations).min();
        }
        let waiting = self.waiting.iter().map(|waiting| waiting.expires);
        let transfers = self.transfers.poll_timeout();
        let sending = self.sending.as_ref().and_then(|sending| sending.respond_by);
        let give_up = self.give_up_at();
        let all = [
            own,
            self.leave_by(),
            transfers,
            observations,
            sending,
            give_up,
        ];
        all.into_iter().flatten().chain(waiting).min()
    }

    /// When the device may sleep, and until when, if nothing happens before. Ask again after each
    /// call, once [`poll_transmit`](Self::poll_transmit) has no more.
    ///
    /// A client that is registered in [Queue Mode](#queue-mode) may sleep [`Config::awake_time`]
    /// after its last message to or from the server. One that is not registered, and is not about
    /// to be, may do so at once, in Queue Mode or not: it waits to try again, or for a request that
    /// nobody acknowledged to not count any more, or the server disabled itself, or it does nothing at
    /// all.
    ///
    /// It is `None`
    /// - when the client is registered and not in Queue Mode,
    /// - while there is something to be sent, acknowledged or answered, by the server or by an
    ///   object that answers [later](Request::later),
    /// - and when it would have to wake before it may sleep.
    pub fn may_sleep(&self) -> Option<Sleep> {
        let (is_done, stay) = match &self.state {
            State::Registered(registered) => {
                let is_done = registered.known.parameters.queue_mode
                    && self.pending.is_none()
                    && self.sending.is_none()
                    && self.transfers.is_idle();
                (is_done, self.awake_time)
            }
            // Nothing more is sent or received by then.
            State::Disabled(_) => (self.last.is_empty(), Duration::ZERO),
            State::Idle | State::Retrying(_) => (self.transfers.is_idle(), Duration::ZERO),
            State::Registering { leaving: None } => {
                (self.transfers.waits_until().is_some(), Duration::ZERO)
            }
            State::Registering { .. } | State::Deregistering { .. } => return None,
        };
        if !is_done || !self.waiting.is_empty() || self.observations.is_busy() {
            return None;
        }
        let from = self.active_at.saturating_add(stay);
        let until = self.poll_timeout();
        (until.is_none_or(|until| from < until)).then_some(Sleep { from, until })
    }

    /// Whether the client is registered and nothing is under way, with it or with an object. So nothing is
    /// lost when the connection is replaced now, and the client is told so with
    /// [`reconnected`](Self::reconnected). Whoever runs it asks this when a security context has
    /// protected as much as its keys are good for (RFC 9325, section 4.4).
    pub fn is_quiet(&self) -> bool {
        matches!(self.state, State::Registered(_))
            && self.waiting.is_empty()
            && !self.observations.is_busy()
            && self.transfers.is_settled()
    }

    /// Whether a request is outstanding that has left the device: the server has neither acknowledged
    /// nor answered it, and that still counts, also when the client has given up on it
    /// ([`nstart`](lwm2m_core::exchange::Params::nstart)).
    ///
    /// Whoever runs the client can tell by this whether it may call
    /// [`reconnected`](Self::reconnected) when the network is back at the same address.
    pub fn has_outstanding(&self, now: Duration) -> bool {
        self.transfers.has_outstanding(now)
    }

    /// Tells the client that a datagram that [`poll_transmit`](Self::poll_transmit) has just given could
    /// not be sent, such as without a network. It counts as one that is lost, but a request that has
    /// never left the device is [not outstanding](Self::has_outstanding) either. Without this the next
    /// may wait for it for up to 247 seconds.
    pub fn not_sent(&mut self, datagram: &[u8]) {
        self.transfers.not_sent(datagram);
    }

    pub(crate) fn transfers(&self) -> &Transfers {
        &self.transfers
    }

    pub(crate) fn transfers_mut(&mut self) -> &mut Transfers {
        &mut self.transfers
    }

    /// Its messages, when there is nothing else to do any more.
    pub(crate) fn into_transfers(self) -> Transfers {
        self.transfers
    }

    /// The next datagram to send now.
    pub fn poll_transmit(&mut self, now: Duration) -> Option<Vec<u8>> {
        let datagram = self.next_datagram(now)?;
        self.active_at = now;
        if let Some(pending) = self.pending.as_mut().filter(|pending| pending.is_unsent)
            && !self.transfers.is_waiting(&pending.token)
        {
            pending.is_unsent = false;
            pending.sent = now;
        }
        if matches!(self.state, State::Registering { .. })
            && let Ok(sent) = Packet::from_bytes(&datagram)
            && is_register(&sent)
        {
            // One from before would take its place (LwM2M Core 1.1, section 6.2.1).
            let id = sent.header.message_id;
            let is_older = |it: &Packet| is_register(it) && it.header.message_id != id;
            self.transfers.give_up_requests(is_older);
        }
        Some(datagram)
    }

    fn next_datagram(&mut self, now: Duration) -> Option<Vec<u8>> {
        if let Some(datagram) = self.last.pop_front() {
            return Some(datagram);
        }
        if matches!(self.state, State::Disabled(_)) {
            return None;
        }
        self.transfers.poll_transmit(now)
    }

    /// Whether there is an event.
    pub(crate) fn has_events(&self) -> bool {
        !self.events.is_empty()
    }

    /// What happened next.
    pub fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    /// Takes from the objects what the server should know, and drops what is about instances that
    /// are gone.
    fn look_at(&mut self, objects: &mut dyn Objects) {
        if let Some(lifetime) = self.own_number(objects, LIFETIME) {
            self.wanted.parameters.lifetime = lifetime;
        }
        let given =
            (self.given.bindings).write(self.wanted.parameters.version, self.given.queue_mode);
        let given = given.ok();
        object::tell(objects, self.wanted.parameters.version, given.as_deref());
        if let (Some(binding), Some(server)) = (given, view::find(objects, SERVER)) {
            server.default_binding(self.server_instance, &binding);
        }
        // The Register has what the Binding says, in LwM2M 1.0 (LwM2M 1.0.2, section 5.3.1, table
        // 7). Later it has what the device supports, which the Binding does not change (LwM2M Core
        // 1.1, sections 6.2.1 and 6.2.1.2).
        if self.wanted.parameters.version == ProtocolVersion::V1_0 {
            self.stored = match self.own_value(objects, BINDING) {
                Some(Value::String(text)) => Modes::read(&text),
                _ => None,
            };
            let modes = self.given.with(self.stored);
            modes.set(&mut self.wanted.parameters);
        }
        let links = self.dispatcher.links(objects);
        if links != self.wanted.objects {
            self.wanted.objects = links;
            self.changed(Path::Root);
            self.dispatcher.forget_missing(&self.wanted.objects);
        }
    }

    /// Notifies the server of what it is to know now, unless that has to wait for its turn.
    fn report(&mut self, objects: &mut dyn Objects, now: Duration) {
        if !self.takes_turns {
            self.notify(objects, now);
        }
    }

    /// Says whether another client has the same server. Then this one is to be told when to
    /// [`notify`](Self::notify), once it knows what is outstanding to that server.
    pub(crate) fn take_turns(&mut self, takes_turns: bool) {
        self.takes_turns = takes_turns;
    }

    /// When it last sent a notification.
    pub(crate) fn notified_at(&self) -> Option<Duration> {
        self.observations.notified_at()
    }

    /// Notifies the server of what it is to know now.
    pub(crate) fn notify(&mut self, objects: &mut dyn Objects, now: Duration) {
        #[cfg(feature = "firmware-update")]
        self.end_lost_uploads(objects);
        #[cfg(feature = "access-control")]
        self.drop_lost_answers(objects);
        if self.observations.is_empty() {
            return;
        }
        let (observations, mut context) = self.observing(objects, now);
        observations.report(&mut context);
        self.update_if_away(now);
    }

    /// Whether the device may have slept since its last message, so that its server may not know that
    /// it is awake again.
    fn is_away(&self, now: Duration) -> bool {
        matches!(&self.state, State::Registered(registered) if registered.known.parameters.queue_mode)
            && self.pending.is_none()
            // It stays awake until it has sent what it owes.
            && !self.observations.owes()
            && self.active_at.saturating_add(self.awake_time) <= now
    }

    /// Sends the Update that says that the device is awake, if an observation needs one (LwM2M
    /// Transport 1.1, section 6.5).
    fn update_if_away(&mut self, now: Duration) {
        if self.observations.take_needs_update() {
            self.wake(now);
        }
    }

    fn wake(&mut self, now: Duration) {
        if let State::Registered(registered) = &mut self.state {
            registered.refresh = true;
            // Also if it cannot be sent: then what comes after it goes without.
            self.active_at = now;
            self.update_if_needed(now);
        }
    }

    /// Drops what the server did not fetch yet of answers with something that it may not read any
    /// more (LwM2M Core 1.1, section 8.2).
    #[cfg(feature = "access-control")]
    fn drop_lost_answers(&mut self, objects: &mut dyn Objects) {
        let (dispatcher, server) = (&self.dispatcher, self.server_instance);
        let may = |object, instance| {
            let readable = dispatcher.readable_instances(object, server, objects);
            readable.has(instance)
        };
        for observer in self.kept.look(&mut self.transfers, may) {
            self.observations.dropped(&observer);
        }
    }

    /// The observations, with what the Server object says of them now, and what they need.
    fn observing<'a>(
        &'a mut self,
        objects: &'a mut dyn Objects,
        now: Duration,
    ) -> (&'a mut Observations, Context<'a>) {
        let store = self.own_value(objects, STORE_NOTIFICATIONS);
        let defaults = Defaults {
            min_period: self.own_number(objects, DEFAULT_MIN_PERIOD).unwrap_or(0),
            max_period: self.own_number(objects, DEFAULT_MAX_PERIOD),
            store: store != Some(Value::Boolean(false)),
        };
        self.observations.adjust(defaults, &self.dispatcher);
        let is_away = self.is_away(now);
        let context = Context {
            now,
            registered: matches!(self.state, State::Registered(_)),
            is_away,
            server: self.server_instance,
            dispatcher: &self.dispatcher,
            transfers: &mut self.transfers,
            #[cfg(feature = "access-control")]
            kept: &mut self.kept,
            next_ticket: &mut self.next_ticket,
            objects,
            events: &mut self.events,
        };
        (&mut self.observations, context)
    }

    /// A number in this server's instance of the Server object, if it is there.
    fn own_number(&self, objects: &mut dyn Objects, resource: u16) -> Option<u32> {
        match self.own_value(objects, resource)? {
            // An object may give either (see `Contents`).
            Value::Integer(number) => number.try_into().ok(),
            Value::Unsigned(number) => number.try_into().ok(),
            _ => None,
        }
    }

    fn own_value(&self, objects: &mut dyn Objects, resource: u16) -> Option<Value> {
        let mut index = 0;
        while objects.get(index)?.definition().id != SERVER {
            index += 1;
        }
        let object = objects.get(index)?;
        let instance = self.server_instance;
        let there = object.instances().contains(&instance) && object.has(instance, resource);
        match there.then(|| object.read(instance, resource, &mut Request::new(instance, None)))? {
            Ok(Contents::Single(value)) => Some(value),
            _ => None,
        }
    }

    fn handle_transfers(&mut self, objects: &mut dyn Objects, now: Duration) {
        while let Some(event) = self.transfers.poll_event() {
            let event = match event {
                blockwise::Event::Request(request) => {
                    self.handle_request(request, objects, now);
                    continue;
                }
                #[cfg(feature = "firmware-update")]
                blockwise::Event::Piece { .. } | blockwise::Event::PiecesEnded(_) => {
                    self.handle_upload(event, objects, now);
                    continue;
                }
                event => event,
            };
            if self.handle_notified(&event, now) || self.handle_sent(&event, now) {
                continue;
            }
            let has_id = |id| move |pending: &mut Pending| pending.message_id == id;
            let (pending, result) = match &event {
                blockwise::Event::Acknowledged(id) => {
                    if let Some(pending) = self.pending.as_mut().filter(|p| p.message_id == *id) {
                        pending.respond_by = Some(now.saturating_add(self.patience));
                    }
                    continue;
                }
                blockwise::Event::Response(response) => {
                    let answers = |pending: &mut Pending| pending.token == response.get_token();
                    (self.pending.take_if(answers), Ok(response))
                }
                blockwise::Event::Rejected(id) => {
                    (self.pending.take_if(has_id(*id)), Err(Failure::Reset))
                }
                blockwise::Event::TimedOut(id) => {
                    (self.pending.take_if(has_id(*id)), Err(Failure::TimedOut))
                }
                blockwise::Event::Failed(id, failure) => (
                    self.pending.take_if(has_id(*id)),
                    Err(Failure::Transfer(failure.clone())),
                ),
                _ => continue,
            };
            if let Some(pending) = pending {
                self.finish(pending, result, now);
            }
        }
    }

    /// Takes what became of a Send. Returns whether it was one.
    fn handle_sent(&mut self, event: &blockwise::Event, now: Duration) -> bool {
        let Some(sending) = &mut self.sending else {
            return false;
        };
        let result = match event {
            blockwise::Event::Response(response) if response.get_token() == sending.token => {
                match says(response, ResponseType::Changed) {
                    true => Ok(()),
                    false => Err(refused(response)),
                }
            }
            blockwise::Event::Acknowledged(id) if *id == sending.message_id => {
                sending.respond_by = Some(now.saturating_add(self.patience));
                return true;
            }
            blockwise::Event::Rejected(id) if *id == sending.message_id => Err(Failure::Reset),
            blockwise::Event::TimedOut(id) if *id == sending.message_id => Err(Failure::TimedOut),
            blockwise::Event::Failed(id, failure) if *id == sending.message_id => {
                Err(Failure::Transfer(failure.clone()))
            }
            _ => return false,
        };
        self.sending = None;
        match (&result, &mut self.state) {
            (Err(Failure::TimedOut), _) => self.send_timed_out(now),
            (Ok(()) | Err(Failure::Refused { .. }), State::Registered(registered)) => {
                registered.unanswered = None;
            }
            _ => {}
        }
        // It does not know the client, or not the object (LwM2M Transport 1.1, section 6.4.5). An
        // Update finds out which, and ends no observations if it is the object. Leshan says 4.00 when
        // it does not know the client, as after it has restarted.
        if let Err(Failure::Refused { code, .. }) = result
            && (code == StatusCode::NOT_FOUND || code.counts_as(StatusCode::BAD_REQUEST))
            && let State::Registered(registered) = &mut self.state
        {
            registered.refresh = true;
        }
        self.events
            .push_back(result.map_or_else(Event::SendFailed, |()| Event::Sent));
        true
    }

    /// The server may have lost the registration, or the session. An Update finds out. There is one
    /// when Sends begin to time out, and then not for each, as the server may just not answer them.
    /// No timer is set for the next, so that a device that sends nothing can sleep.
    fn send_timed_out(&mut self, now: Duration) {
        let State::Registered(registered) = &mut self.state else {
            return;
        };
        let pause = match &registered.unanswered {
            Some(unanswered) if now < unanswered.ask_again => return,
            Some(unanswered) => unanswered.pause.saturating_mul(2).min(LONGEST_PAUSE),
            None => FIRST_PAUSE,
        };
        registered.unanswered = Some(Unanswered {
            ask_again: now.saturating_add(pause),
            pause,
        });
        // One that is pending finds out too.
        registered.refresh |= self.pending.is_none();
    }

    pub(crate) fn drop_sending(&mut self, failure: Failure) {
        if let Some(sending) = self.sending.take() {
            self.transfers.let_go(&sending.token);
            self.events.push_back(Event::SendFailed(failure));
        }
    }

    /// When to give up on a Send that is not acknowledged, because it keeps an Update waiting that
    /// the lifetime makes due. No sooner than it could be sent again. `None` when it counts as
    /// outstanding all the same, so that it would gain nothing (RFC 7252, section 4.7).
    fn give_up_at(&self) -> Option<Duration> {
        if !self.params.exchange.free_slot_early {
            return None;
        }
        let State::Registered(registered) = &self.state else {
            return None;
        };
        let (update_at, _) = registered.due?;
        let sent = self.transfers.last_sent(&self.sending.as_ref()?.token)?;
        // An Update may wait already, which the application asked for before.
        let has_gone = self
            .pending
            .as_ref()
            .is_some_and(|update| !update.is_unsent);
        if self.transfers.has_room() || has_gone {
            return None;
        }
        let ack_timeout = self.params.exchange.ack_timeout;
        Some(update_at.max(sent.saturating_add(ack_timeout)))
    }

    /// Takes what became of a notification. Returns whether it was one.
    fn handle_notified(&mut self, event: &blockwise::Event, now: Duration) -> bool {
        match *event {
            blockwise::Event::Acknowledged(id)
            | blockwise::Event::Rejected(id)
            | blockwise::Event::TimedOut(id)
                if self.observations.settled(id) =>
            {
                true
            }
            blockwise::Event::Acknowledged(id) => {
                (self.observations).acknowledged(id, now, &mut self.events)
            }
            blockwise::Event::Fetched(ref token) => {
                self.observations.fetched(token, &mut self.events);
                true
            }
            blockwise::Event::Repeated(ref token) => {
                self.observations.asked_again(token);
                true
            }
            blockwise::Event::Refused(ref token) => {
                self.end_observation(token);
                true
            }
            blockwise::Event::Rejected(id) => {
                let ended = self.observations.rejected(id);
                let is_one = ended.is_some();
                self.events.extend(ended);
                self.observations.stop(&mut self.transfers);
                is_one
            }
            blockwise::Event::TimedOut(id) => {
                let ended = self.observations.timed_out(id);
                if ended {
                    // The observation has to end (RFC 7641, section 4.5), and a client that forgets
                    // one has to register again (LwM2M Core 1.1, section 6.4.1).
                    self.registration_lost(Failure::TimedOut, now);
                }
                ended
            }
            _ => false,
        }
    }

    /// Ends the observation that the server has made with this token, if there is one.
    fn end_observation(&mut self, token: &[u8]) {
        let ended = self.observations.cancel(token);
        self.events.extend(ended);
        self.observations.stop(&mut self.transfers);
    }

    /// Whether the server may ask something.
    fn is_answering(&self) -> bool {
        matches!(
            self.state,
            State::Registered(_) | State::Deregistering { .. }
        )
    }

    /// Until the server has answered the Register, its requests have to be ignored (LwM2M Core
    /// 1.1, section 6.3). One that overtook the answer is sent again.
    fn handle_request(&mut self, request: Packet, objects: &mut dyn Objects, now: Duration) {
        match self.state {
            State::Registered(_) | State::Deregistering { .. } => {
                if observe::action(&request) == Some(Action::Deregister) {
                    let token = request.get_token();
                    self.end_observation(token);
                    // Those that still wait for their first answer get it as a Read does.
                    for Waiting { request, .. } in &mut self.waiting {
                        if request.get_token() == token {
                            request.clear_option(CoapOption::Observe);
                        }
                    }
                }
                self.ask(
                    request,
                    now.saturating_add(self.patience),
                    None,
                    objects,
                    now,
                );
            }
            State::Idle | State::Retrying(_) | State::Disabled(_) | State::Registering { .. } => {
                self.transfers.ignore(&request);
            }
        }
    }

    /// Gives a request to the objects, and answers it if they can. It is refused when it `expires`.
    /// `before` is what the objects said later of it, if it was given to them before, and how old that
    /// is.
    fn ask(
        &mut self,
        request: Packet,
        expires: Duration,
        before: Option<(Answers, Age)>,
        objects: &mut dyn Objects,
        now: Duration,
    ) {
        self.ask_with(request, expires, before, objects, now, Dispatcher::handle);
    }

    /// The same, for what `question` does with the request.
    fn ask_with(
        &mut self,
        mut request: Packet,
        expires: Duration,
        before: Option<(Answers, Age)>,
        objects: &mut dyn Objects,
        now: Duration,
        question: impl FnOnce(
            &mut Dispatcher,
            &mut Packet,
            &mut Asking<'_>,
            &mut dyn Objects,
        ) -> Outcome,
    ) {
        let acknowledged = before.is_some();
        let (read, age) = before.unwrap_or_default();
        let left = (self.held_until).filter(|until| *until > now);
        let left = left.map(|until| until.saturating_sub(now).min(LONGEST_WAIT));
        let held = left.map(|left| left.as_secs().max(1) as u32);
        let waiting = &self.waiting;
        let mut asking = Asking {
            server: self.server_instance,
            next: (waiting.len() < self.max_waiting_requests).then_some(&mut self.next_ticket),
            read: &read,
            reserved: &|path| {
                let mut waiting = waiting.iter().map(|waiting| &waiting.later.then);
                waiting.any(|then| matches!(then, Then::Conclude(done) if done.creates(path)))
            },
            held,
            touched: Vec::new(),
        };
        let outcome = question(&mut self.dispatcher, &mut request, &mut asking, objects);
        for path in asking.touched {
            self.touched(path);
        }
        match outcome {
            Outcome::Answered(reply) => self.conclude(&request, reply, age, objects, now),
            Outcome::Later(later) => {
                if !acknowledged {
                    self.transfers.acknowledge(&request);
                }
                self.waiting.push(Waiting {
                    request,
                    expires,
                    read,
                    age,
                    later,
                });
            }
        }
    }

    /// Answers a request, and acts on what it did.
    fn conclude(
        &mut self,
        request: &Packet,
        reply: Reply,
        age: Age,
        objects: &mut dyn Objects,
        now: Duration,
    ) {
        let reading = reply
            .reading
            .filter(|_| self.is_registered() && observe::action(request) == Some(Action::Register));
        #[cfg(feature = "access-control")]
        let observer = self.transfers.observer(request);
        match reading {
            Some(reading) => {
                self.observe(request, reply.response, reading, age, objects, now);
            }
            None => drop(self.respond(request, reply.response)),
        }
        #[cfg(feature = "access-control")]
        self.kept.note(observer, reply.origins, &self.transfers);
        for event in reply.events {
            if let Some(path) = event.touched() {
                self.touched(path);
            }
            let executed = match event {
                Event::Executed(Path::Resource(SERVER, instance, resource))
                    if instance == self.server_instance =>
                {
                    Some(resource)
                }
                _ => None,
            };
            self.events.push_back(event);
            if let Some(resource) = executed {
                self.executed(resource, objects, now);
            }
        }
    }

    /// Does what an Execute of this resource, of its instance of the Server object, asks for.
    pub(crate) fn executed(&mut self, resource: u16, objects: &mut dyn Objects, now: Duration) {
        match resource {
            UPDATE_TRIGGER => {
                if let State::Registered(registered) = &mut self.state {
                    registered.refresh = true;
                }
            }
            DISABLE => {
                let timeout = self.own_number(objects, DISABLE_TIMEOUT);
                let timeout = timeout.map(|seconds| Duration::from_secs(seconds.into()));
                self.disable(timeout.unwrap_or(DEFAULT_DISABLE_TIMEOUT), now);
            }
            _ => {}
        }
    }

    /// Answers a request that observes what it reads. An answer that cannot leave yet is only owed, and
    /// made when it can: until then the server may lose a right, or what it asked for may be gone or have
    /// changed.
    fn observe(
        &mut self,
        request: &Packet,
        mut response: Packet,
        reading: Reading,
        age: Age,
        objects: &mut dyn Objects,
        now: Duration,
    ) {
        let confirmable = request.header.get_type() == MessageType::Confirmable;
        // The attributes and defaults may be others than at the last look.
        let (observations, context) = self.observing(objects, now);
        let dispatcher = context.dispatcher;
        let observer = context.transfers.observer(request);
        let (accepted, ended) = observations.accept(&observer, &reading, dispatcher, &mut response);
        self.events.extend(ended);
        self.observations.stop(&mut self.transfers);
        let leaves_at = self.transfers.respond_at(request);
        if accepted && leaves_at.is_none_or(|at| at > now) {
            self.transfers.respond_later(request);
            let observed = reading.scope.observed();
            (self.observations).add_owed(
                observer,
                reading,
                confirmable,
                age.told,
                now,
                &self.dispatcher,
            );
            self.events.push_back(observed);
            return;
        }
        if let Ok(id) = self.respond(request, response)
            && accepted
        {
            let sent = Sent::new(
                now,
                age.read_at.unwrap_or(now),
                id.map(|id| (id, confirmable)),
                self.transfers.is_kept(&observer),
            );
            let observed = reading.scope.observed();
            (self.observations).add(observer, reading, id, sent, age.told, &self.dispatcher);
            self.events.push_back(observed);
        }
    }

    /// Ends the registration for that long.
    fn disable(&mut self, timeout: Duration, now: Duration) {
        if let State::Registered(registered) = &mut self.state {
            let location = mem::take(&mut registered.location);
            self.drop_pending();
            let until = now.saturating_add(self.patience);
            self.send_deregister(location, until, Some(timeout), now);
        }
    }

    /// Returns the ID of the message with the response, if that has its own.
    fn respond(&mut self, request: &Packet, response: Packet) -> Result<Option<u16>, SendError> {
        let mut is_notification = observe::sequence(&response).is_some();
        let mut sent = self.transfers.respond(request, response);
        let is_too_large = sent == Err(SendError::TooLarge);
        if is_too_large {
            let failed = dispatch::response(ResponseType::InternalServerError);
            sent = self.transfers.respond(request, failed);
            is_notification = false;
        }
        match &sent {
            Ok(Some(id)) => self.observations.id_used(*id),
            // Too many messages wait to be acknowledged, or were sent in a short time. The server gets
            // no answer, as if this one were lost. That is nothing to tell of a request that is not
            // confirmable: the answer can be lost anyway, and there is no limit to how many come.
            Err(error @ (SendError::Full | SendError::TooFast))
                if request.header.get_type() == MessageType::Confirmable =>
            {
                self.events.push_back(Event::NotAnswered(error.clone()));
            }
            // The others are a response that is not wanted any more.
            Ok(None) | Err(_) => {}
        }
        let observes = observe::action(request) == Some(Action::Register)
            && matches!(
                request.header.code,
                MessageClass::Request(RequestType::Get | RequestType::Fetch)
            );
        if observes && sent.is_ok() && !is_notification {
            // It tells the server that it is not on the list of observers, also when it was before (RFC
            // 7641, sections 4.1 and 4.2).
            self.end_observation(request.get_token());
        }
        if is_too_large {
            return Err(SendError::TooLarge);
        }
        sent
    }

    /// Takes the end of the request that was pending.
    fn finish(&mut self, pending: Pending, result: Result<&Packet, Failure>, now: Duration) {
        let expect = |expected| {
            result.and_then(|response| {
                (says(response, expected).then_some(response)).ok_or_else(|| refused(response))
            })
        };
        match &mut self.state {
            State::Registering { leaving } => {
                let leaving = *leaving;
                match expect(ResponseType::Created).and_then(Location::of) {
                    Ok(location) => {
                        if let Some(until) = leaving {
                            return self.send_deregister(location, until, None, now);
                        }
                        self.state = State::Registered(Registered {
                            since: now,
                            location,
                            due: due(&pending, self.patience, self.renewal, now),
                            known: pending.registration,
                            refresh: false,
                            is_held: false,
                            unanswered: None,
                        });
                        self.observations.registered();
                        self.events.push_back(Event::Registered);
                    }
                    Err(failure) => self.register_failed(failure, leaving.is_some(), now),
                }
            }
            State::Registered(registered) => match expect(ResponseType::Changed) {
                Ok(_) => {
                    registered.due = due(&pending, self.patience, self.renewal, now);
                    registered.known = pending.registration;
                    self.events.push_back(Event::Updated);
                }
                Err(failure) => self.registration_lost(failure, now),
            },
            State::Deregistering { disable, .. } => {
                if let Some(timeout) = *disable {
                    // Whatever came of the De-register, the server is to be left alone.
                    return self.disabled(timeout, now);
                }
                self.state = State::Idle;
                self.forget_requests();
                self.events.push_back(match expect(ResponseType::Deleted) {
                    // The server has no registration to end.
                    Ok(_)
                    | Err(Failure::Refused {
                        code: StatusCode::NOT_FOUND,
                        ..
                    }) => Event::Deregistered,
                    Err(failure) => Event::DeregisterFailed(failure),
                });
            }
            State::Idle | State::Retrying(_) | State::Disabled(_) => {}
        }
    }

    fn disabled(&mut self, timeout: Duration, now: Duration) {
        let until = now.saturating_add(timeout);
        let allowed_at = self.reenabled.as_ref().map(Allowance::next_at);
        let until = allowed_at.map_or(until, |at| until.max(at));
        self.forget_requests();
        self.attempts = Attempts::first();
        // Such as the acknowledgement of the server's answer to the De-register.
        while let Some(datagram) = self.transfers.poll_transmit(now) {
            self.last.push_back(datagram);
        }
        self.state = State::Disabled(until);
        self.events.push_back(Event::Disabled { until });
    }

    fn deregister_failed(&mut self, failure: Failure, now: Duration) {
        if let State::Deregistering {
            disable: Some(timeout),
            ..
        } = self.state
        {
            return self.disabled(timeout, now);
        }
        self.forget_requests();
        self.state = State::Idle;
        self.events.push_back(Event::DeregisterFailed(failure));
    }

    fn registration_lost(&mut self, failure: Failure, now: Duration) {
        let busy = match failure {
            Failure::Refused { retry_after, .. } => with_busy(Duration::ZERO, retry_after),
            _ => Duration::ZERO,
        };
        self.events
            .push_back(Event::RegistrationLost(failure.clone()));
        if busy.is_zero() {
            return self.register(now);
        }
        self.drop_pending();
        self.attempts = Attempts::first();
        self.was_brief = false;
        self.end_registration();
        let at = now.saturating_add(busy);
        self.state = State::Retrying(at);
        let retry_at = Some(at);
        self.events
            .push_back(Event::RegisterFailed { failure, retry_at });
    }

    /// Ends what is of the registration that there was.
    fn end_registration(&mut self) {
        self.forget_requests();
        self.observations.suspend();
        self.observations.stop(&mut self.transfers);
        self.drop_sending(Failure::Unregistered);
    }

    fn register_failed(&mut self, failure: Failure, leaving: bool, now: Duration) {
        if leaving {
            self.state = State::Idle;
            self.events.push_back(match failure {
                // With an error code, of class 4 or 5, there is no registration to end.
                Failure::Refused { code, .. } if code >= StatusCode::BAD_REQUEST => {
                    Event::Deregistered
                }
                _ => Event::DeregisterFailed(failure),
            });
            return;
        }
        let retry_at = if failure == Failure::NotSent(SendError::TooFast) {
            // It was not tried, and says nothing of the server.
            Some(retry_when_too_fast(&self.transfers, now))
        } else {
            let busy = match failure {
                Failure::Refused { retry_after, .. } => retry_after,
                _ => None,
            };
            let delay = self.attempts.failed(&self.retry);
            delay.map(|delay| now.saturating_add(with_busy(delay, busy)))
        };
        self.state = retry_at.map_or(State::Idle, State::Retrying);
        let failed = Event::RegisterFailed { failure, retry_at };
        self.events.push_back(failed);
    }

    /// Sends an Update when one is due or something changed. While one is pending it waits.
    fn update_if_needed(&mut self, now: Duration) {
        self.update_within(None, now);
    }

    /// The same when it may be a server that wants it. If servers have caused too many
    /// ([`Config::limit_updates`]), it waits too. One that is due does not.
    fn update_if_prompted(&mut self, now: Duration) {
        self.update_within(self.prompted.as_ref().map(Allowance::next_at), now);
    }

    /// `prompted_at` is from when on a server can have one, if it may be a server that wants it, and
    /// there is a limit.
    fn update_within(&mut self, prompted_at: Option<Duration>, now: Duration) {
        let State::Registered(registered) = &mut self.state else {
            return;
        };
        registered.is_held = false;
        if self.pending.as_ref().is_some_and(|it| !it.is_unsent) {
            return;
        }
        let reached = |at: Option<Duration>| at.is_some_and(|at| at <= now);
        // An Update is not sufficient then (LwM2M Core 1.1, section 6.2).
        if reached(registered.due.map(|(_, expires)| expires)) {
            return self.registration_lost(Failure::Expired, now);
        }
        if self.pending.is_some() {
            return;
        }
        let due = reached(registered.due.map(|(update_at, _)| update_at));
        if !due && !registered.refresh && registered.known == self.wanted {
            return;
        }
        let is_prompted = prompted_at.is_some() && !due;
        if is_prompted && prompted_at > Some(now) {
            registered.is_held = true;
            return;
        }
        registered.refresh = false;
        let Some(request) = registered.update_request(&self.wanted) else {
            return self.register(now);
        };
        match self.send(request, now) {
            Ok(()) => {
                if let Some(prompted) = self.prompted.as_mut().filter(|_| is_prompted) {
                    prompted.sent(now);
                }
            }
            // The registration is as good as before.
            Err(SendError::TooFast) => {
                if let State::Registered(registered) = &mut self.state {
                    registered.refresh = true;
                    if let Some((update_at, _)) = &mut registered.due {
                        *update_at = now.saturating_add(LATER);
                    }
                }
            }
            Err(error) => self.registration_lost(Failure::NotSent(error), now),
        }
    }

    fn send_register(&mut self, leaving: Option<Duration>, now: Duration) {
        // Nothing is answered until the client is registered.
        self.end_registration();
        self.state = State::Registering { leaving };
        if !self
            .destination
            .knows(self.wanted.parameters.endpoint.as_deref())
        {
            return self.register_failed(Failure::NoName, leaving.is_some(), now);
        }
        let sent = match self.wanted.register_request(&self.destination) {
            Ok(request) => self.send(request, now),
            // `wanted` was checked.
            Err(_) => Err(SendError::Kind),
        };
        if let Err(error) = sent {
            self.register_failed(Failure::NotSent(error), leaving.is_some(), now);
        }
    }

    fn send_deregister(
        &mut self,
        location: Location,
        until: Duration,
        disable: Option<Duration>,
        now: Duration,
    ) {
        self.observations.suspend();
        self.observations.stop(&mut self.transfers);
        self.drop_sending(Failure::Unregistered);
        let request = location.request(RequestType::Delete);
        self.state = State::Deregistering {
            location,
            until,
            disable,
        };
        if let Err(error) = self.send(request, now) {
            self.deregister_failed(Failure::NotSent(error), now);
        }
    }

    fn new_token(&mut self) -> Vec<u8> {
        let mut token = [0; TOKEN_LENGTH];
        self.random.fill(&mut token);
        token.to_vec()
    }

    /// Sends the request that is pending from then on.
    fn send(&mut self, mut request: Packet, now: Duration) -> Result<(), SendError> {
        self.destination.set_host(&mut request);
        let token = self.new_token();
        request.set_token(token.clone());
        self.transfers.note_time(now);
        let message_id = self.transfers.send(request)?;
        self.observations.id_used(message_id);
        self.pending = Some(Pending {
            token,
            message_id,
            sent: now,
            is_unsent: true,
            respond_by: None,
            registration: self.wanted.clone(),
        });
        Ok(())
    }

    /// Until when to try to deregister, if the client does.
    fn leave_by(&self) -> Option<Duration> {
        match &self.state {
            State::Registering { leaving } => *leaving,
            State::Deregistering { until, .. } => Some(*until),
            _ => None,
        }
    }

    /// Forgets what the server has asked and is not done, as it does not wait for that any more.
    fn forget_requests(&mut self) {
        #[cfg(feature = "firmware-update")]
        self.lose_uploads();
        self.waiting.clear();
        for id in self.transfers.drop_responses() {
            self.observations.dropped_before_sent(id);
        }
    }

    /// Forgets the messages of the connection there was.
    fn drop_connection(&mut self) {
        self.forget_requests();
        self.fresh.forget();
        // The server is still the one that does not respond.
        let probing = self.transfers.probing();
        self.transfers = new_transfers(self.params, &mut self.random);
        self.transfers.set_probing(probing);
        self.last.clear();
        self.observations.disconnected();
        self.pending = None;
        self.drop_sending(Failure::Disconnected);
    }

    fn drop_pending(&mut self) -> Option<Pending> {
        let pending = self.pending.take()?;
        self.transfers.let_go(&pending.token);
        Some(pending)
    }
}

impl Registration {
    fn register_request(&self, destination: &Destination) -> Result<Packet, ParameterError> {
        let mut request = request(RequestType::Post, &[REGISTER_PATH.as_bytes().to_owned()]);
        self.parameters.write(&mut request)?;
        destination.set_base(&mut request);
        set_objects(&mut request, &self.objects);
        Ok(request)
    }

    /// Whether a Register can be sent, to this server. The objects go in blocks if they have to.
    fn check(
        &self,
        params: &blockwise::Params,
        destination: &Destination,
    ) -> Result<(), RegistrationError> {
        let mut request = self.register_request(destination)?;
        destination.set_host(&mut request);
        request.set_token([0; TOKEN_LENGTH].to_vec());
        match params.check(request) {
            Err(SendError::TooLarge) => Err(RegistrationError::TooLarge),
            _ => Ok(()),
        }
    }
}

impl Registered {
    /// The Update that turns what the server knows into `wanted`, if one can say it.
    fn update_request(&self, wanted: &Registration) -> Option<Packet> {
        let mut request = self.location.request(RequestType::Post);
        let update = self.known.parameters.update_to(&wanted.parameters)?;
        update.write(&mut request, wanted.parameters.version).ok()?;
        if wanted.objects != self.known.objects {
            set_objects(&mut request, &wanted.objects);
        }
        Some(request)
    }
}

/// When the Update after a request that is accepted `now` is due, and when the lifetime has
/// certainly ended.
///
/// The server counts from when the request arrived, which is after it was sent and before now.
/// The Update counts on the first, and leaves time for all its transmissions. It leaves more in
/// a long lifetime, for a clock that is up to 1% slow, and in a short one no more than half.
///
/// It is no sooner than `renewal`. When the lifetime is over by then, the registration counts as
/// lost then and not before, so that no request in between has the client register again.
fn due(
    accepted: &Pending,
    transmissions: Duration,
    renewal: Duration,
    now: Duration,
) -> Option<(Duration, Duration)> {
    let seconds = accepted.registration.parameters.lifetime;
    if seconds == 0 {
        return None;
    }
    let lifetime = Duration::from_secs(seconds.into());
    let margin = transmissions.max(lifetime / 100).min(lifetime / 2);
    let update_at = accepted.sent.saturating_add(renewal.max(lifetime - margin));
    Some((update_at, update_at.max(now.saturating_add(lifetime))))
}

/// When to try again to send a request that was refused with [`SendError::TooFast`].
pub(crate) fn retry_when_too_fast(transfers: &Transfers, now: Duration) -> Duration {
    let at = transfers.poll_timeout().unwrap_or_default();
    at.max(now.saturating_add(LATER))
}

pub(crate) fn new_transfers(params: blockwise::Params, random: &mut impl Random) -> Transfers {
    let mut seed = [0; 4];
    random.fill(&mut seed);
    Transfers::new(params, u32::from_ne_bytes(seed))
}

impl Location {
    /// The one that a server gave in its answer to a Register.
    fn of(created: &Packet) -> Result<Self, Failure> {
        // A code that is not known says that it is registered, and no more (RFC 7252, section 5.2).
        if !status(created.header.code).is_known() {
            return Err(Failure::Location);
        }
        let get = |option| {
            let values = created.get_option(option).into_iter().flatten();
            values.cloned().collect::<Vec<_>>()
        };
        let path = get(CoapOption::LocationPath);
        let query = get(CoapOption::LocationQuery);
        let mut parts = path.iter().chain(&query);
        let length = parts.clone().map(Vec::len).sum::<usize>() + path.len() + query.len();
        // Neither may be there, and in a path that is sent back neither may be either (sections 5.10.1
        // and 5.10.7).
        let has_dots = path
            .iter()
            .any(|segment| matches!(&segment[..], b"." | b".."));
        if path.is_empty()
            || has_dots
            || parts.any(|part| part.len() > MAX_SEGMENT)
            || length > MAX_LOCATION
        {
            return Err(Failure::Location);
        }
        Ok(Self { path, query })
    }

    /// A request to it.
    fn request(&self, method: RequestType) -> Packet {
        let mut request = request(method, &self.path);
        for part in &self.query {
            request.add_option(CoapOption::UriQuery, part.clone());
        }
        request
    }
}

/// Whether it is a Register, and not an Update, which has the path of the registration and no version.
pub(crate) fn is_register(packet: &Packet) -> bool {
    let path = packet.get_option(CoapOption::UriPath);
    let mut query = packet
        .get_option(CoapOption::UriQuery)
        .into_iter()
        .flatten();
    packet.header.code == MessageClass::Request(RequestType::Post)
        && path
            .and_then(|path| path.back())
            .is_some_and(|last| last == REGISTER_PATH.as_bytes())
        && query.any(|parameter| parameter.starts_with(b"lwm2m="))
}

/// A confirmable request, as all of this interface are (LwM2M Transport 1.1, section 6.4).
fn request(method: RequestType, path: &[Vec<u8>]) -> Packet {
    let mut request = Packet::new();
    request.header.set_type(MessageType::Confirmable);
    request.header.code = MessageClass::Request(method);
    for segment in path {
        request.add_option(CoapOption::UriPath, segment.clone());
    }
    request
}

fn set_objects(request: &mut Packet, objects: &ObjectLinks) {
    request.set_content_format(ContentFormat::ApplicationLinkFormat);
    request.payload = alloc::format!("{objects}").into_bytes();
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use crate::object::{Definition, Error, Object};
    use alloc::{
        collections::BTreeMap,
        format,
        string::{String, ToString},
        vec,
    };
    use core::{
        cell::Cell,
        ops::{Deref, DerefMut},
    };
    use lwm2m_core::{
        coap::option_value::OptionValueU32, links::ObjectId, registration::ProtocolVersion,
    };

    const START: Duration = Duration::from_secs(1000);
    const OBJECTS: &str = "</1/0>,</3/0>";
    const ROOT: &str = "</>;rt=\"oma.lwm2m\";ct=\"112 110 60 11542\"";
    const EMPTY_ACK: u8 = 0x60;
    const RESET: u8 = 0x70;

    /// An object with instances and no resources.
    struct Plain {
        id: u16,
        instances: Vec<u16>,
    }

    impl Object for Plain {
        fn definition(&self) -> Definition<'_> {
            Definition::new(self.id, &[])
        }

        fn instances(&self) -> Vec<u16> {
            self.instances.clone()
        }

        fn read(
            &mut self,
            _instance: u16,
            _resource: u16,
            _request: &mut Request<Contents>,
        ) -> Result<Contents, Error> {
            Err(Error::NotFound)
        }

        fn delete(&mut self, _instance: u16, _request: &mut Request) -> Result<(), Error> {
            Err(Error::NotAllowed)
        }
    }

    /// Objects such as `</1/0>,</5>`.
    fn plain(links: &str) -> Vec<Plain> {
        let mut objects = BTreeMap::<_, Vec<_>>::new();
        for link in links.parse::<ObjectLinks>().unwrap().objects {
            match link.id {
                ObjectId::Object(id) => drop(objects.entry(id).or_default()),
                ObjectId::Instance(id, instance) => objects.entry(id).or_default().push(instance),
            }
        }
        let object = |(id, instances)| Plain { id, instances };
        objects.into_iter().map(object).collect()
    }

    /// A client and its objects.
    struct TestClient {
        client: Client<fn(&mut [u8])>,
        objects: Vec<Plain>,
    }

    impl Deref for TestClient {
        type Target = Client<fn(&mut [u8])>;

        fn deref(&self) -> &Self::Target {
            &self.client
        }
    }

    impl DerefMut for TestClient {
        fn deref_mut(&mut self) -> &mut Self::Target {
            &mut self.client
        }
    }

    impl TestClient {
        fn receive(&mut self, datagram: &[u8], now: Duration) {
            self.client.receive(datagram, &mut self.objects, now);
        }

        fn handle_timeout(&mut self, now: Duration) {
            self.client.handle_timeout(&mut self.objects, now);
        }

        fn set_objects(&mut self, links: &str, now: Duration) {
            self.objects = plain(links);
            self.client.objects_changed(&mut self.objects, now);
        }
    }

    fn seconds(seconds: u64) -> Duration {
        Duration::from_secs(seconds)
    }

    fn client_with(parameters: Register, config: Config) -> TestClient {
        // Not random, but different for each token of a test.
        fn count(bytes: &mut [u8]) {
            std::thread_local!(static NEXT: Cell<u32> = const { Cell::new(1) });
            let next = NEXT.replace(NEXT.get() + 1).to_be_bytes();
            bytes[..4].copy_from_slice(&next);
        }
        let mut objects = plain(OBJECTS);
        let count = count as fn(&mut [u8]);
        let client = Client::new(parameters, &mut objects, config, count).unwrap();
        TestClient { client, objects }
    }

    fn client(lifetime: u32) -> TestClient {
        client_with(Register::new("dev", lifetime), Config::default())
    }

    /// The only datagram the client sends now.
    fn sent(client: &mut TestClient, now: Duration) -> Packet {
        let datagram = client.poll_transmit(now).expect("a datagram");
        assert_eq!(client.poll_transmit(now), None);
        Packet::from_bytes(&datagram).unwrap()
    }

    fn events(client: &mut TestClient) -> Vec<Event> {
        core::iter::from_fn(|| client.poll_event()).collect()
    }

    /// A 5.03 with this Max-Age.
    fn answer_busy(client: &mut TestClient, request: &Packet, max_age: Option<u32>) {
        let mut response = answer_to(request, ResponseType::ServiceUnavailable);
        if let Some(seconds) = max_age {
            response.add_option_as(CoapOption::MaxAge, OptionValueU32(seconds));
        }
        client.receive(&response.to_bytes().unwrap(), START);
    }

    /// Answers `request` in its acknowledgement.
    fn answer(client: &mut TestClient, request: &Packet, code: ResponseType, now: Duration) {
        client.receive(&answer_to(request, code).to_bytes().unwrap(), now);
    }

    fn answer_to(request: &Packet, code: ResponseType) -> Packet {
        let mut response = Packet::new();
        response.header.set_type(MessageType::Acknowledgement);
        response.header.message_id = request.header.message_id;
        response.header.code = MessageClass::Response(code);
        response.set_token(request.get_token().to_vec());
        if code == ResponseType::Created {
            for segment in ["rd", "5a3f"] {
                response.add_option(CoapOption::LocationPath, segment.into());
            }
        }
        response
    }

    fn header(kind: u8, request: &Packet) -> [u8; 4] {
        let [high, low] = request.header.message_id.to_be_bytes();
        [kind, 0, high, low]
    }

    /// The method, the path, the query and the payload, as in `POST /rd?ep=dev </1/0>`.
    fn text(request: &Packet) -> String {
        let join = |option, separator: &str| {
            let values = request.get_option(option).into_iter().flatten();
            let values: Vec<_> = values
                .map(|value| core::str::from_utf8(value).unwrap())
                .collect();
            values.join(separator)
        };
        assert_eq!(request.header.get_type(), MessageType::Confirmable);
        let method = match request.header.code {
            MessageClass::Request(RequestType::Post) => "POST",
            MessageClass::Request(RequestType::Delete) => "DELETE",
            _ => "?",
        };
        let format = match request.get_content_format() {
            Some(ContentFormat::ApplicationLinkFormat) => " ",
            None => "",
            _ => " ?",
        };
        format!(
            "{method} /{}?{}{format}{}",
            join(CoapOption::UriPath, "/"),
            join(CoapOption::UriQuery, "&"),
            core::str::from_utf8(&request.payload).unwrap()
        )
    }

    #[test]
    fn no_register_is_sent_again_after_a_newer_one() {
        for nstart in 1..4 {
            let mut config = Config::default();
            config.transfers.exchange.nstart = nstart;
            let mut client = client_with(Register::new("dev", 300), config);
            let mut ids = Vec::new();
            for after in 0..3 {
                let now = START + seconds(after);
                client.register(now);
                while let Some(datagram) = client.poll_transmit(now) {
                    ids.push(datagram[2..4].to_vec());
                }
            }
            while let Some(at) = client.poll_timeout().filter(|at| *at < START + seconds(60)) {
                client.handle_timeout(at);
                while let Some(datagram) = client.poll_transmit(at) {
                    ids.push(datagram[2..4].to_vec());
                }
            }
            assert!(ids.is_sorted(), "{nstart}: {ids:?}");
            ids.dedup();
            assert_eq!(ids.len(), nstart);
        }
    }

    fn registered(lifetime: u32) -> TestClient {
        let mut client = client(lifetime);
        client.register(START);
        let request = sent(&mut client, START);
        answer(&mut client, &request, ResponseType::Created, START);
        assert_eq!(events(&mut client), [Event::Registered]);
        client
    }

    /// Calls the client each time it asks to be, until it has an event.
    fn run(client: &mut TestClient, mut now: Duration) -> (Duration, Vec<Event>) {
        loop {
            let events = events(client);
            if !events.is_empty() {
                return (now, events);
            }
            while client.poll_transmit(now).is_some() {}
            let next = client.poll_timeout().expect("something to wait for");
            assert!(next > now, "it asks to be called again at once");
            now = next;
            client.handle_timeout(now);
        }
    }

    fn update(lifetime: Option<u32>, queue_mode: Option<bool>) -> Update {
        let mut update = Update::default();
        update.lifetime = lifetime;
        update.queue_mode = queue_mode;
        update
    }

    #[test]
    fn it_registers_and_updates_at_the_location_it_is_given() {
        let mut client = client(300);
        assert_eq!(client.poll_timeout(), None);
        client.register(START);
        let request = sent(&mut client, START);
        assert_eq!(
            text(&request),
            format!("POST /rd?ep=dev&lt=300&lwm2m=1.1&b=U {ROOT},{OBJECTS}")
        );
        assert!(!client.is_registered());
        answer(
            &mut client,
            &request,
            ResponseType::Created,
            START + seconds(5),
        );
        assert_eq!(events(&mut client), [Event::Registered]);
        assert!(client.is_registered());

        // From when the Register was sent, less the 93 seconds an Update can take.
        let due = START + seconds(300 - 93);
        assert_eq!(client.poll_timeout(), Some(due));
        client.handle_timeout(due - Duration::from_nanos(1));
        assert_eq!(client.poll_transmit(due), None);
        client.handle_timeout(due);
        let request = sent(&mut client, due);
        assert_eq!(text(&request), "POST /rd/5a3f?");
        answer(
            &mut client,
            &request,
            ResponseType::Changed,
            due + seconds(9),
        );
        assert_eq!(events(&mut client), [Event::Updated]);
        assert_eq!(client.poll_timeout(), Some(due + seconds(300 - 93)));
    }

    #[test]
    fn an_update_leaves_time_whatever_the_lifetime_is() {
        for (lifetime, due) in [
            (1, Some(seconds(1) / 2)),
            (15, Some(seconds(15) / 2)),
            (20, Some(seconds(10))),
            (60, Some(seconds(30))),
            (86_400, Some(seconds(86_400 - 864))),
            (u32::MAX, Some(seconds(u64::from(u32::MAX)) * 99 / 100)),
            (0, None),
        ] {
            let near = |at: Duration| at.abs_diff(START + due.unwrap()) < seconds(1) / 10;
            let at = registered(lifetime).poll_timeout();
            assert_eq!(at.is_some(), due.is_some(), "{lifetime}");
            assert!(at.is_none_or(near), "{lifetime}: {at:?}");
        }
    }

    #[test]
    fn the_protections_are_off_and_turned_on_together() {
        let config = Config::default();
        assert!(!config.limit_updates && !config.limit_disables);
        assert_eq!(config.shortest_lifetime, 0);
        let config = config.protected();
        assert!(config.limit_updates && config.limit_disables);
        assert_eq!(config.shortest_lifetime, 20);
        #[cfg(feature = "access-control")]
        assert!(config.keep_last_rights && !Config::default().keep_last_rights);
    }

    #[test]
    fn the_shortest_lifetime_limits_how_often_an_update_is_sent() {
        for lifetime in [1, 15, 20] {
            let config = Config {
                shortest_lifetime: 20,
                ..Config::default()
            };
            let mut client = client_with(Register::new("dev", lifetime), config);
            client.register(START);
            let request = sent(&mut client, START);
            answer(&mut client, &request, ResponseType::Created, START);
            assert_eq!(client.poll_timeout(), Some(START + seconds(10)));
        }
    }

    #[test]
    fn a_change_is_sent_at_once_and_alone() {
        let mut client = registered(300);
        client.change(&update(Some(60), None), START).unwrap();
        let request = sent(&mut client, START);
        assert_eq!(text(&request), "POST /rd/5a3f?lt=60");
        // This one waits for the answer to the first.
        let objects = "</1/0>,</3/0>,</5/0>";
        client.set_objects(objects, START);
        assert_eq!(client.poll_transmit(START), None);
        answer(&mut client, &request, ResponseType::Changed, START);
        let request = sent(&mut client, START);
        assert_eq!(text(&request), format!("POST /rd/5a3f? {ROOT},{objects}"));
        answer(&mut client, &request, ResponseType::Changed, START);
        assert_eq!(events(&mut client), [Event::Updated, Event::Updated]);

        client.change(&update(Some(60), None), START).unwrap();
        assert_eq!(client.poll_transmit(START), None);
        assert_eq!(client.poll_timeout(), Some(START + seconds(30)));
    }

    #[test]
    fn a_change_while_registering_is_sent_after_it() {
        let mut client = client(300);
        client.change(&update(Some(200), None), START).unwrap();
        client.register(START);
        let request = sent(&mut client, START);
        assert!(text(&request).contains("lt=200"));
        client.change(&update(Some(60), None), START).unwrap();
        assert_eq!(client.poll_transmit(START), None);
        answer(&mut client, &request, ResponseType::Created, START);
        assert_eq!(text(&sent(&mut client, START)), "POST /rd/5a3f?lt=60");
    }

    #[test]
    fn what_an_update_cannot_say_registers_again() {
        let mut client = registered(300);
        client.change(&update(None, Some(true)), START).unwrap();
        let request = sent(&mut client, START);
        assert_eq!(text(&request), "POST /rd/5a3f?Q");
        answer(&mut client, &request, ResponseType::Changed, START);
        client.change(&update(None, Some(false)), START).unwrap();
        assert!(text(&sent(&mut client, START)).starts_with("POST /rd?ep=dev"));
    }

    #[test]
    fn an_update_that_is_asked_for_is_sent() {
        let mut client = registered(0);
        client.update(START);
        let request = sent(&mut client, START);
        assert_eq!(text(&request), "POST /rd/5a3f?");
        answer(&mut client, &request, ResponseType::Changed, START);
        assert_eq!(client.poll_transmit(START), None);

        let mut client = self::client(300);
        client.update(START);
        assert_eq!(client.poll_transmit(START), None);
    }

    #[test]
    fn an_update_that_fails_registers_again() {
        let not_found = MessageClass::Response(ResponseType::NotFound);
        let mut client = registered(300);
        client.update(START);
        let request = sent(&mut client, START);
        answer(&mut client, &request, ResponseType::NotFound, START);
        let lost = Event::RegistrationLost(Failure::Refused {
            code: status(not_found),
            retry_after: None,
        });
        assert_eq!(events(&mut client), [lost]);
        assert!(!client.is_registered());
        let request = sent(&mut client, START);
        assert!(text(&request).starts_with("POST /rd?ep=dev"));
        answer(&mut client, &request, ResponseType::Created, START);
        assert_eq!(events(&mut client), [Event::Registered]);

        client.update(START);
        let (now, events) = run(&mut client, START);
        assert_eq!(events, [Event::RegistrationLost(Failure::TimedOut)]);
        assert!(now <= START + seconds(93));
        // The Update is outstanding for 247 seconds, and the device may sleep until then.
        assert_eq!(client.poll_transmit(now), None);
        let free = START + seconds(247);
        assert_eq!(client.poll_timeout(), Some(free));
        assert_eq!(client.may_sleep().unwrap().until, Some(free));
        client.handle_timeout(free);
        assert!(text(&sent(&mut client, free)).starts_with("POST /rd?ep=dev"));
    }

    #[test]
    fn an_update_that_is_not_answered_is_followed_at_once_when_that_is_asked_for() {
        let mut config = Config::default();
        config.transfers.exchange.free_slot_early = true;
        let mut client = client_with(Register::new("dev", 300), config);
        client.register(START);
        let request = sent(&mut client, START);
        answer(&mut client, &request, ResponseType::Created, START);
        events(&mut client);
        client.update(START);
        let (now, _) = run(&mut client, START);
        assert!(text(&sent(&mut client, now)).starts_with("POST /rd?ep=dev"));
    }

    #[test]
    fn an_update_that_waits_past_the_lifetime_is_a_register_instead() {
        // The De-register of a client before, or a Send, that nobody acknowledged.
        let mut client = registered(120);
        client
            .transfers
            .set_elsewhere(vec![lwm2m_core::exchange::OpenMessage::request(
                START + seconds(247),
                &Default::default(),
            )]);
        client.update(START);
        assert_eq!(client.poll_transmit(START), None);
        let (now, events) = run(&mut client, START);
        assert_eq!(events, [Event::RegistrationLost(Failure::Expired)]);
        assert_eq!(now, START + seconds(120));
        let free = START + seconds(247);
        client.handle_timeout(free);
        assert!(text(&sent(&mut client, free)).starts_with("POST /rd?ep=dev"));
    }

    #[test]
    fn the_lifetime_counts_from_when_an_update_that_waited_is_sent() {
        let mut client = registered(1000);
        client
            .transfers
            .set_elsewhere(vec![lwm2m_core::exchange::OpenMessage::request(
                START + seconds(247),
                &Default::default(),
            )]);
        client.update(START);
        let sent_at = START + seconds(247);
        client.handle_timeout(sent_at);
        let update = sent(&mut client, sent_at);
        answer(&mut client, &update, ResponseType::Changed, sent_at);
        let due = sent_at + seconds(1000 - 93);
        assert_eq!(client.poll_timeout(), Some(due));
    }

    #[test]
    fn a_device_that_slept_past_the_lifetime_registers_again() {
        let mut client = registered(300);
        let now = START + seconds(300);
        client.handle_timeout(now);
        let lost = Event::RegistrationLost(Failure::Expired);
        assert_eq!(events(&mut client), [lost]);
        assert!(text(&sent(&mut client, now)).starts_with("POST /rd?ep=dev"));
    }

    /// RFC 7252, section 5.9.3.4.
    #[test]
    fn a_server_that_is_busy_is_left_alone_for_as_long_as_it_says() {
        // By itself the client tries again after a minute. The later counts, up to a day.
        for (max_age, wait) in [
            (None, 60),
            (Some(1), 60),
            (Some(61), 61),
            (Some(3600), 3600),
            (Some(u32::MAX), 86_400),
        ] {
            let mut client = client(300);
            client.register(START);
            let request = sent(&mut client, START);
            answer_busy(&mut client, &request, max_age);
            let failed = events(&mut client);
            let [Event::RegisterFailed { failure, retry_at }] = &failed[..] else {
                panic!("{failed:?}");
            };
            let at = START + seconds(wait);
            assert_eq!(*retry_at, Some(at), "{max_age:?}");
            let retry_after = Some(seconds(max_age.unwrap_or(60).into()));
            let code = StatusCode::SERVICE_UNAVAILABLE;
            assert_eq!(*failure, Failure::Refused { code, retry_after });
            assert_eq!(client.poll_timeout(), Some(at));
            client.handle_timeout(at);
            assert!(text(&sent(&mut client, at)).starts_with("POST /rd?ep=dev"));
        }
    }

    #[test]
    fn a_server_that_is_too_busy_for_an_update_gets_a_register_when_it_says() {
        let mut client = registered(300);
        client.update(START);
        let update = sent(&mut client, START);
        answer_busy(&mut client, &update, Some(1000));
        let at = START + seconds(1000);
        assert!(matches!(
            events(&mut client)[..],
            [Event::RegistrationLost(_), Event::RegisterFailed { retry_at, .. }]
                if retry_at == Some(at)
        ));
        assert!(!client.is_registered());
        assert_eq!(client.poll_transmit(START), None);
        assert_eq!(client.poll_timeout(), Some(at));
        client.handle_timeout(at);
        assert!(text(&sent(&mut client, at)).starts_with("POST /rd?ep=dev"));

        // With nothing to wait for it registers at once.
        let mut client = registered(300);
        client.update(START);
        let update = sent(&mut client, START);
        answer_busy(&mut client, &update, Some(0));
        assert_eq!(events(&mut client).len(), 1);
        assert!(text(&sent(&mut client, START)).starts_with("POST /rd?ep=dev"));
    }

    /// RFC 7252, section 5.2.
    #[test]
    fn a_success_that_is_not_known_says_that_it_is_done_and_no_more() {
        let give = |client: &mut TestClient, request: &Packet| {
            let mut response = answer_to(request, ResponseType::Created);
            response.header.code = MessageClass::from(2 << 5 | 30);
            client.receive(&response.to_bytes().unwrap(), START);
        };
        let mut client = registered(300);
        client.update(START);
        let update = sent(&mut client, START);
        give(&mut client, &update);
        assert_eq!(events(&mut client), [Event::Updated]);
        client.deregister(START);
        let deregister = sent(&mut client, START);
        give(&mut client, &deregister);
        assert_eq!(events(&mut client), [Event::Deregistered]);
        // It does not say where the registration is.
        client.register(START);
        let register = sent(&mut client, START);
        give(&mut client, &register);
        assert!(matches!(
            events(&mut client)[..],
            [Event::RegisterFailed {
                failure: Failure::Location,
                ..
            }]
        ));
    }

    #[test]
    fn a_failed_register_is_tried_again_ever_later_and_then_given_up() {
        let forbidden = Failure::Refused {
            code: StatusCode::FORBIDDEN,
            retry_after: None,
        };
        let config = Config {
            retry: Retry {
                count: 3,
                sequence_count: 2,
                ..Retry::default()
            },
            ..Config::default()
        };
        let mut client = client_with(Register::new("dev", 300), config);
        let mut now = START;
        client.register(now);
        let day = 24 * 60 * 60;
        for delay in [60, 120, day, 60, 120] {
            let request = sent(&mut client, now);
            answer(&mut client, &request, ResponseType::Forbidden, now);
            let retry_at = Some(now + seconds(delay));
            let failure = forbidden.clone();
            let failed = Event::RegisterFailed { failure, retry_at };
            assert_eq!(events(&mut client), [failed]);
            assert_eq!(client.poll_timeout(), retry_at);
            now += seconds(delay);
            client.handle_timeout(now - Duration::from_nanos(1));
            assert_eq!(client.poll_transmit(now), None);
            client.handle_timeout(now);
        }
        let request = sent(&mut client, now);
        answer(&mut client, &request, ResponseType::Forbidden, now);
        let gave_up = Event::RegisterFailed {
            failure: forbidden,
            retry_at: None,
        };
        assert_eq!(events(&mut client), [gave_up]);
        assert_eq!(client.poll_timeout(), None);

        // Asked to, it starts over.
        client.register(now);
        let request = sent(&mut client, now);
        answer(&mut client, &request, ResponseType::Forbidden, now);
        assert_eq!(client.poll_timeout(), Some(now + seconds(60)));
    }

    #[test]
    fn a_server_that_is_silent_is_given_up_after_the_default_attempts() {
        let mut client = client(300);
        client.register(START);
        let mut now = START;
        for attempt in 1.. {
            let (at, events) = run(&mut client, now);
            let [Event::RegisterFailed { failure, retry_at }] = &events[..] else {
                panic!("{events:?}");
            };
            assert_eq!(*failure, Failure::TimedOut);
            now = at;
            let Some(retry_at) = *retry_at else {
                assert_eq!(attempt, 5);
                break;
            };
            assert_eq!(retry_at, at + seconds(60 << (attempt - 1)));
        }
    }

    #[test]
    fn a_retry_that_never_ends_does_not_overflow() {
        let config = Config {
            retry: Retry {
                count: u32::MAX,
                timer: seconds(u64::MAX),
                ..Retry::default()
            },
            ..Config::default()
        };
        let mut client = client_with(Register::new("dev", 300), config);
        client.register(START);
        client.attempts.attempt = 40;
        let request = sent(&mut client, START);
        answer(&mut client, &request, ResponseType::Forbidden, START);
        assert_eq!(client.poll_timeout(), Some(Duration::MAX));
    }

    #[test]
    fn a_new_connection_does_not_make_a_server_one_that_responds() {
        // RFC 7252, section 4.7.
        let mut client = client(300);
        let links: Vec<_> = (0..200).map(|id| format!("</3/{id}>")).collect();
        client.set_objects(&links.join(","), START);
        client.register(START);
        let request = sent(&mut client, START);
        client.receive(&header(EMPTY_ACK, &request), START);
        client.reconnected(START);
        assert_eq!(client.poll_transmit(START), None);
        let later = START + seconds(3000);
        client.handle_timeout(later);
        assert!(client.poll_transmit(later).is_some());
    }

    #[test]
    fn an_acknowledged_request_waits_for_its_response_but_not_forever() {
        let mut client = client(300);
        client.register(START);
        let request = sent(&mut client, START);
        client.receive(&header(EMPTY_ACK, &request), START);
        let give_up = START + seconds(93);
        assert_eq!(client.poll_timeout(), Some(give_up));
        client.handle_timeout(give_up);
        let failed = Event::RegisterFailed {
            failure: Failure::TimedOut,
            retry_at: Some(give_up + seconds(60)),
        };
        assert_eq!(events(&mut client), [failed]);

        // Too late.
        answer(&mut client, &request, ResponseType::Created, give_up);
        assert!(events(&mut client).is_empty());
        assert!(!client.is_registered());
    }

    #[test]
    fn a_register_that_is_reset_or_has_no_usable_location_fails() {
        let mut client = client(300);
        let failure = |client: &mut TestClient| match &events(client)[..] {
            [Event::RegisterFailed { failure, .. }] => failure.clone(),
            events => panic!("{events:?}"),
        };
        client.register(START);
        let request = sent(&mut client, START);
        client.receive(&header(RESET, &request), START);
        assert_eq!(failure(&mut client), Failure::Reset);

        for (location, is_supported) in [
            (&[][..], true),
            (&[vec![b'a'; 256]], true),
            (&[vec![b'a'; 200], vec![b'a'; 200], vec![b'a'; 200]], true),
            (&[b"rd".to_vec(), b".".to_vec()], true),
            (&[b"..".to_vec(), b"rd".to_vec()], true),
            (&[b"rd".to_vec(), b"1".to_vec()], false),
        ] {
            client.register(START);
            let mut response = sent(&mut client, START);
            response.clear_all_options();
            response.payload.clear();
            response.header.set_type(MessageType::Acknowledgement);
            response.header.code = MessageClass::Response(ResponseType::Created);
            for segment in location {
                response.add_option(CoapOption::LocationPath, segment.clone());
            }
            let at = CoapOption::Unknown(if is_supported { 144 } else { 128 });
            response.add_option(at, vec![1]);
            client.receive(&response.to_bytes().unwrap(), START);
            assert_eq!(failure(&mut client), Failure::Location);
        }
    }

    #[test]
    fn a_location_has_its_query_in_each_request_there() {
        let mut client = client(300);
        client.register(START);
        let register = sent(&mut client, START);
        let created = |parts: &[(CoapOption, &[u8])]| {
            let mut response = Packet::new();
            response.header.set_type(MessageType::Acknowledgement);
            response.header.message_id = register.header.message_id;
            response.header.code = MessageClass::Response(ResponseType::Created);
            response.set_token(register.get_token().to_vec());
            for (option, value) in parts {
                response.add_option(*option, value.to_vec());
            }
            response.to_bytes().unwrap()
        };
        let created = created(&[
            (CoapOption::LocationPath, b"rd"),
            (CoapOption::LocationPath, b"7"),
            (CoapOption::LocationQuery, b"a=1"),
            (CoapOption::LocationQuery, b"."),
        ]);
        client.receive(&created, START);
        assert_eq!(events(&mut client), [Event::Registered]);
        client.change(&update(Some(60), None), START).unwrap();
        let update = sent(&mut client, START);
        assert_eq!(text(&update), "POST /rd/7?a=1&.&lt=60");
        answer(&mut client, &update, ResponseType::Changed, START);
        client.deregister(START);
        assert_eq!(text(&sent(&mut client, START)), "DELETE /rd/7?a=1&.");
    }

    #[test]
    fn it_deregisters() {
        for (code, event) in [
            (ResponseType::Deleted, Event::Deregistered),
            (ResponseType::NotFound, Event::Deregistered),
            (
                ResponseType::BadRequest,
                Event::DeregisterFailed(Failure::Refused {
                    code: StatusCode::BAD_REQUEST,
                    retry_after: None,
                }),
            ),
        ] {
            let mut client = registered(300);
            // The answer to this no longer matters.
            client.update(START);
            let update = sent(&mut client, START);
            client.deregister(START);
            client.deregister(START);
            assert!(!client.is_registered());
            assert_eq!(client.poll_transmit(START), None);
            answer(&mut client, &update, ResponseType::Changed, START);
            let request = sent(&mut client, START);
            assert_eq!(text(&request), "DELETE /rd/5a3f?");
            answer(&mut client, &request, code, START);
            assert_eq!(events(&mut client), [event]);
            assert_eq!(client.poll_timeout(), None);
        }

        let mut client = registered(300);
        client.deregister(START);
        let (_, events) = run(&mut client, START);
        assert_eq!(events, [Event::DeregisterFailed(Failure::TimedOut)]);
        assert_eq!(client.poll_timeout(), None);
    }

    #[test]
    fn a_connection_that_ends_fails_what_was_pending() {
        // Each Register is an attempt, and the last ends the sequence.
        let mut client = client(300);
        let mut now = START;
        client.register(now);
        for wait in [Some(60), Some(120), Some(240), Some(480), None] {
            sent(&mut client, now);
            client.reconnected(now);
            sent(&mut client, now);
            client.disconnected(now);
            let retry_at = wait.map(|wait| now + seconds(wait));
            let failure = Failure::Disconnected;
            assert_eq!(
                events(&mut client),
                [Event::RegisterFailed { failure, retry_at }]
            );
            assert_eq!(client.poll_timeout(), retry_at);
            assert_eq!(client.poll_transmit(now), None);
            now = retry_at.unwrap_or(now);
            client.handle_timeout(now);
        }

        // Also an Update that was acknowledged, for which nothing is sent again.
        let mut client = registered(300);
        client.update(START);
        let update = sent(&mut client, START);
        client.receive(&header(EMPTY_ACK, &update), START);
        client.disconnected(START);
        let lost = Event::RegistrationLost(Failure::Disconnected);
        assert_eq!(events(&mut client), [lost]);
        assert!(text(&sent(&mut client, START)).starts_with("POST /rd?"));

        for registering in [true, false] {
            let mut client = registered(300);
            if registering {
                client.register(START);
            }
            client.deregister(START);
            client.disconnected(START);
            let failed = Event::DeregisterFailed(Failure::Disconnected);
            assert_eq!(events(&mut client), [failed]);
            assert_eq!(client.poll_timeout(), None);
        }
    }

    #[test]
    fn a_server_that_ends_each_connection_once_registered_is_tried_less_and_less_often() {
        let failure = Failure::Disconnected;
        let lost = Event::RegistrationLost(failure.clone());
        let mut client = registered(300);
        let mut now = START;
        client.disconnected(now);
        assert_eq!(events(&mut client), core::slice::from_ref(&lost));
        for wait in [Some(60), Some(120), Some(240), Some(480), None] {
            let register = sent(&mut client, now);
            answer(&mut client, &register, ResponseType::Created, now);
            assert_eq!(events(&mut client), [Event::Registered]);
            now += seconds(59);
            client.disconnected(now);
            let retry_at = wait.map(|wait| now + seconds(wait));
            let failure = failure.clone();
            let failed = Event::RegisterFailed { failure, retry_at };
            assert_eq!(events(&mut client), [lost.clone(), failed]);
            assert_eq!(client.poll_transmit(now), None);
            assert_eq!(client.poll_timeout(), retry_at);
            now = retry_at.unwrap_or(now);
            client.handle_timeout(now);
        }

        // One that holds for longer is not counted with those before it.
        let mut client = registered(300);
        let mut now = START;
        for held in [0, 60, 0, 60, 60] {
            now += seconds(held);
            client.disconnected(now);
            assert_eq!(events(&mut client), core::slice::from_ref(&lost));
            let register = sent(&mut client, now);
            answer(&mut client, &register, ResponseType::Created, now);
            assert_eq!(events(&mut client), [Event::Registered]);
        }
    }

    #[test]
    fn deregistering_ends_in_time_however_often_it_starts_over() {
        for registering in [true, false] {
            let mut client = registered(300);
            if registering {
                client.register(START);
            }
            client.deregister(START);
            let end = START + Config::default().transfers.exchange.max_transmit_wait();
            let mut now = START;
            while now < end {
                client.reconnected(now);
                sent(&mut client, now);
                assert_eq!(events(&mut client), []);
                now += seconds(1);
            }
            assert_eq!(client.poll_timeout(), Some(end));
            client.handle_timeout(end);
            let failed = Event::DeregisterFailed(Failure::TimedOut);
            assert_eq!(events(&mut client), [failed]);
            assert_eq!(client.poll_timeout(), None);
        }
    }

    #[test]
    fn a_deregister_waits_for_a_request_that_was_not_acknowledged() {
        let (update_ends, answered) = (seconds(247), seconds(3));
        for is_answered in [false, true] {
            let mut client = registered(1000);
            client.update(START);
            let update = sent(&mut client, START);
            client.deregister(START);
            let mut now = START;
            let request = loop {
                if let Some(datagram) = client.poll_transmit(now) {
                    let packet = Packet::from_bytes(&datagram).unwrap();
                    if packet.header.message_id != update.header.message_id {
                        break packet;
                    }
                    continue;
                }
                assert_eq!(client.poll_event(), None);
                now = client.poll_timeout().unwrap();
                if is_answered && now >= START + answered {
                    now = START + answered;
                    answer(&mut client, &update, ResponseType::Changed, now);
                }
                client.handle_timeout(now);
            };
            assert_eq!(text(&request), "DELETE /rd/5a3f?");
            let waited = if is_answered { answered } else { update_ends };
            assert_eq!(now, START + waited);
            // It has all of its own time.
            let (ended, events) = run(&mut client, now);
            let failed = Event::DeregisterFailed(Failure::TimedOut);
            assert_eq!(events, [failed]);
            assert!(ended > now + seconds(60) && ended <= now + seconds(93));
        }
    }

    #[test]
    fn a_client_that_is_not_registered_deregisters_too() {
        let mut client = client(300);
        client.deregister(START);
        assert_eq!(events(&mut client), [Event::Deregistered]);

        client.register(START);
        let request = sent(&mut client, START);
        answer(&mut client, &request, ResponseType::Forbidden, START);
        events(&mut client);
        client.deregister(START);
        assert_eq!(events(&mut client), [Event::Deregistered]);
        assert_eq!(client.poll_timeout(), None);

        // The server may take a Register that is on its way, so its answer is waited for.
        client.register(START);
        let request = sent(&mut client, START);
        client.deregister(START);
        assert!(events(&mut client).is_empty());
        answer(&mut client, &request, ResponseType::Created, START);
        let request = sent(&mut client, START);
        assert_eq!(text(&request), "DELETE /rd/5a3f?");
        answer(&mut client, &request, ResponseType::Deleted, START);
        assert_eq!(events(&mut client), [Event::Deregistered]);

        client.register(START);
        let request = sent(&mut client, START);
        client.deregister(START);
        answer(&mut client, &request, ResponseType::Forbidden, START);
        assert_eq!(events(&mut client), [Event::Deregistered]);
        assert_eq!(client.poll_timeout(), None);
    }

    #[test]
    fn registering_again_forgets_what_was_pending() {
        let mut client = registered(300);
        client.update(START);
        let old = sent(&mut client, START);
        client.register(START);
        // Only once the server has the other.
        assert_eq!(client.poll_transmit(START), None);
        answer(&mut client, &old, ResponseType::NotFound, START);
        assert!(events(&mut client).is_empty());
        let new = sent(&mut client, START);
        assert!(text(&new).starts_with("POST /rd?ep=dev"));
        assert_ne!(old.get_token(), new.get_token());
        answer(&mut client, &new, ResponseType::Created, START);
        assert_eq!(events(&mut client), [Event::Registered]);
    }

    #[test]
    fn a_request_of_the_server_is_ignored_until_the_client_is_registered() {
        let mut client = client(300);
        client.register(START);
        let register = sent(&mut client, START);
        let mut read = request(RequestType::Get, &[b"3".to_vec(), b"0".to_vec()]);
        read.header.message_id = 7;
        read.set_token(vec![1, 2]);
        let datagram = read.to_bytes().unwrap();
        client.receive(&datagram, START);
        assert!(events(&mut client).is_empty());
        assert_eq!(client.poll_transmit(START), None);
        // Also one that would be refused.
        let mut wrong = read.clone();
        wrong.header.message_id = 8;
        wrong.add_option(CoapOption::IfMatch, vec![]);
        client.receive(&wrong.to_bytes().unwrap(), START);
        assert_eq!(client.poll_transmit(START), None);

        answer(&mut client, &register, ResponseType::Created, START);
        assert_eq!(events(&mut client), [Event::Registered]);
        assert_eq!(client.poll_transmit(START), None);
        // The server sends it again.
        client.receive(&datagram, START);
        let response = sent(&mut client, START);
        assert_eq!(response.header.message_id, 7);
        assert_eq!(response.get_token(), [1, 2]);
    }

    #[test]
    fn security_objects_are_not_listed() {
        let mut client = client(300);
        client.set_objects("</0/0>,</0/1>,</1/0>,</3/0>,</21/0>", START);
        client.register(START);
        let objects = format!("{ROOT},{OBJECTS}");
        assert_eq!(sent(&mut client, START).payload, objects.as_bytes());
    }

    #[test]
    fn a_registration_that_cannot_be_sent_is_an_error() {
        let mut client = registered(300);
        let mut wrong = Update::default();
        wrong.sms_number = Some(String::new());
        let error = client.change(&wrong, START);
        let expected = RegistrationError::Parameter(ParameterError::Invalid("sms"));
        assert_eq!(error, Err(expected));
        // It changed nothing.
        assert_eq!(client.poll_transmit(START), None);

        let mut unnamed = Register::new("dev", 300);
        unnamed.endpoint = None;
        unnamed.version = ProtocolVersion::V1_0;
        let random = |_: &mut [u8]| {};
        let client = Client::new(unnamed, &mut plain(""), Config::default(), random);
        let expected = RegistrationError::Parameter(ParameterError::Missing("ep"));
        assert_eq!(client.err(), Some(expected));
    }

    /// LwM2M Core 1.1.1, section 7.3.1.
    #[test]
    fn a_device_without_a_name_registers_only_over_dtls() {
        type Random = fn(&mut [u8]);
        type Tell = fn(&mut Client<Random>);
        let tell: [(&str, bool, Tell); 7] = [
            // Nobody has said that there is security.
            ("nothing", false, |_| {}),
            ("host", false, |client| client.set_server_host("a")),
            ("coap", false, |client| client.set_server_uri("coap://a")),
            ("coaps", true, |client| client.set_server_uri("coaps://a")),
            ("secure", true, |client| client.set_secure(true)),
            ("secure and host", true, |client| {
                client.set_secure(true);
                client.set_server_host("a");
            }),
            ("not secure", false, |client| {
                client.set_server_uri("coaps://a");
                client.set_secure(false);
            }),
        ];
        for (what, is_sent, tell) in tell {
            let mut unnamed = Register::new("dev", 300);
            unnamed.endpoint = None;
            let random: Random = |_| {};
            let objects = &mut plain("</1/0>,</3/0>");
            let mut client = Client::new(unnamed, objects, Config::default(), random).unwrap();
            tell(&mut client);
            client.register(START);
            assert_eq!(client.poll_transmit(START).is_some(), is_sent, "{what}");
            let failed = matches!(
                client.poll_event(),
                Some(Event::RegisterFailed {
                    failure: Failure::NoName,
                    ..
                })
            );
            assert_eq!(failed, !is_sent, "{what}");
        }
    }

    /// RFC 7252, section 4.6, and section 9.1 for the limit that a DTLS session may have.
    #[test]
    fn a_registration_with_no_room_for_the_smallest_block_is_an_error() {
        let build = |limit| {
            let mut config = Config::default();
            config.transfers.limit_messages(limit);
            let parameters = Register::new("a".repeat(200), 300);
            let random: fn(&mut [u8]) = |_| {};
            let objects = (100..200).fold("</1/0>,</3/0>".to_owned(), |list, id| {
                format!("{list},</3/{id}>")
            });
            Client::new(parameters, &mut plain(&objects), config, random)
        };
        let least = (0..512).find(|limit| build(*limit).is_ok()).unwrap();
        let error = build(least - 1).err();
        assert_eq!(error, Some(RegistrationError::TooLarge));
        let text = error.unwrap().to_string();
        assert!(text.contains("smallest blocks"), "{text}");

        // What the checked one sends is no longer, and is no error there.
        let mut client = build(least).unwrap();
        client.register(START);
        let datagram = client.poll_transmit(START).unwrap();
        assert_eq!(datagram.len(), least);
        assert_eq!(client.poll_event(), None);

        // The host is known only later, and has to fit too.
        client.set_server_host("example.com");
        let error = client.change(&Update::default(), START);
        assert_eq!(error, Err(RegistrationError::TooLarge));
        client.disconnected(START);
        client.register(START);
        let too_large = Failure::NotSent(SendError::TooLarge);
        let failed = |event: &Event| matches!(event, Event::RegisterFailed { failure, .. } if *failure == too_large);
        assert!(core::iter::from_fn(|| client.poll_event()).any(|event| failed(&event)));
    }

    #[test]
    fn a_client_without_a_mandatory_object_is_an_error_that_names_it() {
        let build = |objects: &str| {
            let random = |_: &mut [u8]| {};
            let parameters = Register::new("dev", 300);
            Client::new(parameters, &mut plain(objects), Config::default(), random).err()
        };
        assert_eq!(build("</1/0>"), Some(RegistrationError::NoObject(3)));
        assert_eq!(build("</3/0>"), Some(RegistrationError::NoObject(1)));
        assert_eq!(build("</1/0>,</3/0>"), None);
        let text = RegistrationError::NoObject(3).to_string();
        assert!(text.contains("Device"), "{text}");
        let text = RegistrationError::NoObject(1).to_string();
        assert!(text.contains("Server"), "{text}");
    }

    #[test]
    fn an_answer_later_than_the_lifetime_does_not_end_the_registration() {
        let mut client = client(30);
        client.register(START);
        let register = sent(&mut client, START);
        // The server may have taken a transmission from just now, or an earlier one. An Update
        // settles it.
        let mut now = START + seconds(40);
        answer(&mut client, &register, ResponseType::Created, now);
        assert_eq!(events(&mut client), [Event::Registered]);
        let update = sent(&mut client, now);
        assert_eq!(text(&update), "POST /rd/5a3f?");
        now += seconds(61);
        answer(&mut client, &update, ResponseType::Changed, now);
        assert_eq!(events(&mut client), [Event::Updated]);
        let update = sent(&mut client, now);
        assert_eq!(text(&update), "POST /rd/5a3f?");
        answer(&mut client, &update, ResponseType::Changed, now);
        assert_eq!(client.poll_timeout(), Some(now + seconds(15)));
    }

    /// A confirmable Read with this ID and token.
    fn read(message_id: u16, token: &[u8]) -> Vec<u8> {
        let mut read = request(RequestType::Get, &[b"3".to_vec()]);
        read.header.message_id = message_id;
        read.set_token(token.to_vec());
        read.to_bytes().unwrap()
    }

    fn content() -> Packet {
        let mut response = Packet::new();
        response.header.code = MessageClass::Response(ResponseType::Content);
        response
    }

    #[test]
    fn a_new_connection_has_nothing_of_the_one_before() {
        let mut client = registered(300);
        client.receive(&read(1, b"a"), START);
        client.reconnected(START);
        assert!(!client.is_registered());
        // The answer to the Read is gone.
        let register = sent(&mut client, START);
        assert!(text(&register).starts_with("POST /rd?ep=dev"));
        answer(&mut client, &register, ResponseType::Created, START);
        assert_eq!(events(&mut client), [Event::Registered]);

        // The server may use an ID again.
        client.receive(&read(1, b"e"), START);
        assert_eq!(sent(&mut client, START).get_token(), b"e");
    }

    #[test]
    fn a_new_connection_carries_on_with_what_was_pending() {
        // Doing nothing.
        let mut client = client(300);
        client.reconnected(START);
        assert_eq!(client.poll_transmit(START), None);

        // Registering, and then waiting to try again: neither starts the attempts over.
        client.register(START);
        let old = sent(&mut client, START);
        for attempt in 0..3 {
            client.reconnected(START);
            let register = sent(&mut client, START);
            assert_ne!(register.get_token(), old.get_token());
            answer(&mut client, &old, ResponseType::Created, START);
            assert!(!client.is_registered());
            answer(&mut client, &register, ResponseType::Forbidden, START);
            let retry_at = START + seconds(60 << attempt);
            client.reconnected(START);
            assert_eq!(client.poll_transmit(START), None);
            assert_eq!(client.poll_timeout(), Some(retry_at));
            client.handle_timeout(retry_at);
            sent(&mut client, retry_at);
        }
        events(&mut client);

        // Leaving.
        client.deregister(START);
        client.reconnected(START);
        let register = sent(&mut client, START);
        answer(&mut client, &register, ResponseType::Created, START);
        assert_eq!(text(&sent(&mut client, START)), "DELETE /rd/5a3f?");
        client.reconnected(START);
        let request = sent(&mut client, START);
        assert_eq!(text(&request), "DELETE /rd/5a3f?");
        answer(&mut client, &request, ResponseType::Deleted, START);
        assert_eq!(events(&mut client), [Event::Deregistered]);
    }

    #[test]
    fn a_response_may_come_after_its_acknowledgement() {
        let mut client = client(300);
        client.register(START);
        let request = sent(&mut client, START);
        client.receive(&header(EMPTY_ACK, &request), START);
        let mut response = content();
        response.header.set_type(MessageType::Confirmable);
        response.header.message_id = 9;
        response.header.code = MessageClass::Response(ResponseType::Created);
        response.set_token(request.get_token().to_vec());
        response.add_option(CoapOption::LocationPath, b"rd".to_vec());
        let now = START + seconds(50);
        client.receive(&response.to_bytes().unwrap(), now);
        assert_eq!(events(&mut client), [Event::Registered]);
        let acknowledgement = client.poll_transmit(now).unwrap();
        assert_eq!(acknowledgement, header(EMPTY_ACK, &response));
        assert_eq!(client.poll_timeout(), Some(START + seconds(300 - 93)));
    }

    #[test]
    fn only_an_error_says_that_there_is_nothing_to_deregister() {
        let mut client = client(300);
        client.register(START);
        let request = sent(&mut client, START);
        client.deregister(START);
        answer(&mut client, &request, ResponseType::Content, START);
        let code = MessageClass::Response(ResponseType::Content);
        let failed = Event::DeregisterFailed(Failure::Refused {
            code: status(code),
            retry_after: None,
        });
        assert_eq!(events(&mut client), [failed]);
    }
}
