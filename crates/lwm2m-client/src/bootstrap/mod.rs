//! How a device gets the servers to register with, and their keys, from a bootstrap server (LwM2M
//! Core 1.1, section 6.1).
//!
//! The device has an account of the bootstrap server from the factory: an instance of the
//! [`Security`](crate::objects::Security) object. [`Bootstrap`] asks that server to configure the
//! device, and does what it wants. [`servers`] says which servers the objects have accounts of.
//!
//! Use `coaps` for it. Over plain `coap` anyone on the path can read the keys that the device is
//! given, and send it to a server of their own (LwM2M Core 1.1, section 6.1.5).
//!
//! When to bootstrap is for the application to say, or for an
//! [`Endpoint`](crate::endpoint::Endpoint) that does all of this. The specification has this order
//! (section 6.1.4): a device that has accounts of servers, from the factory or from an earlier bootstrap,
//! registers with those. It bootstraps when it has none, when it could register with none of them,
//! or when a server executes Bootstrap-Request Trigger
//! ([`Server::can_bootstrap`](crate::objects::Server::can_bootstrap)).
//!
//! ```
//! use core::time::Duration;
//!
//! use lwm2m_client::{
//!     bootstrap::{self, Bootstrap, Config, Event},
//!     objects::{Credentials, Device, Security, SecurityAccount, Server},
//! };
//! use lwm2m_core::bootstrap::BootstrapRequest;
//!
//! // From the factory: the bootstrap server, and no other.
//! let account = SecurityAccount::bootstrap("coap://bootstrap.example.com", Credentials::None);
//! let mut objects = (Security::new(account), Server::default(), Device::default());
//!
//! // Use the device's cryptographically secure source here.
//! let random = |bytes: &mut [u8]| bytes.fill(4);
//! let parameters = BootstrapRequest::new("my-device");
//! let mut bootstrap = Bootstrap::new(parameters, Config::default(), random)?;
//!
//! let now = Duration::ZERO;
//! if bootstrap::servers(&mut objects).is_empty() {
//!     bootstrap.start(&mut objects, now)?;
//! }
//! while let Some(datagram) = bootstrap.poll_transmit(now) {
//!     // Send it to the bootstrap server, and give what comes back to `bootstrap.receive`.
//! #   assert!(!datagram.is_empty());
//! }
//! while let Some(event) = bootstrap.poll_event() {
//!     if let Event::Finished { changes, servers, .. } = event {
//!         // Store the changes, and make a `Client` for each of the servers.
//!     }
//! }
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```

mod changes;
mod operate;
#[cfg(feature = "access-control")]
mod rights;
mod session;
#[cfg(test)]
mod tests;
pub(crate) mod view;

use alloc::{collections::VecDeque, string::String, vec::Vec};
use core::{fmt, mem, time::Duration};

use lwm2m_core::{
    blockwise::{self, Admission, Transfers},
    bootstrap::{BOOTSTRAP_PATH, BootstrapRequest},
    coap::{CoapOption, MessageClass, MessageType, Packet, RequestType, ResponseType},
    exchange::SendError,
    fresh::Fresh,
    path::Path,
    random::Random,
    registration::{ParameterError, ProtocolVersion},
    status::{StatusCode, retry_after},
};

pub use changes::{Change, Changes};

#[cfg(feature = "access-control")]
use crate::access::Refused;
use crate::{
    Retry, access,
    attempts::{Attempts, with_busy},
    bootstrap::{
        session::{Answer, Limits, Session},
        view::{HOLD_OFF, OSCORE, SECURITY, View},
    },
    client::{new_transfers, retry_when_too_fast, status},
    dispatch,
    object::{self, Objects},
    uri::Destination,
};

const TOKEN_LENGTH: usize = 8;

/// What an instance, or a resource that has instances, is counted as in
/// [`Config::max_stored_size`]. The values of one are in a map, which takes some 200 bytes on a
/// 32-bit device and has room for 11.
const INSTANCE_SIZE: usize = 128;

/// How long the bootstrap server has to wait after the first one that it started has failed, and the
/// most that it does.
const START_PAUSE: Duration = Duration::from_secs(60);
const LONGEST_START_PAUSE: Duration = Duration::from_secs(60 * 60);

/// How often to look whether an account that stayed as the last one can go.
const NEXT_LOOK: Duration = Duration::from_secs(60 * 60);

/// What a value is counted as, besides its text or bytes.
const VALUE_SIZE: usize = 32;

/// How a bootstrap goes. The default has the values the specifications give, where they do: start
/// from it, and set the fields that differ.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Config {
    /// How messages are sent, and how large ones are split.
    pub transfers: blockwise::Params,
    /// The version of LwM2M the device speaks. The default is 1.1.
    pub version: ProtocolVersion,
    /// The Supported Binding and Modes (16) of the Device object (3), as the `b` of a Register has it:
    /// `U`, and `UQ` for a device of LwM2M 1.0 with Queue Mode. A bootstrap server cannot write another.
    ///
    /// With `None`, the default, it can write any with a `U`, and the object still has the one of
    /// its [`Client`](crate::Client). An [`Endpoint`](crate::endpoint::Endpoint) sets it.
    pub binding: Option<String>,
    /// When to try again after a bootstrap fails, which the specification leaves open.
    pub retry: Retry,
    /// How much the bootstrap server may write in one session, in bytes: the payloads, and 64 for
    /// each instance in them, also when it is deleted again. A Bootstrap-Write past it is refused
    /// with 4.13. The default is 64 KiB.
    ///
    /// The answer to a Bootstrap-Discover is no longer than this either, and one to a
    /// Bootstrap-Read has no more text and bytes, counted as they are in JSON: with more it is 5.00.
    ///
    /// Raise [`max_stored_size`](Self::max_stored_size) with it, which counts more for the same.
    pub max_configuration_size: usize,
    /// How many values the bootstrap server may write in one session, also those that are deleted
    /// again, and those of resources that the object does not have. A Bootstrap-Write past it is
    /// refused with 4.13. The default is 10,000. The answer to a Bootstrap-Read has no more than this
    /// either: with more it is 5.00. A value of type Corelnk may have as many links as there may
    /// still be values before the write that it is in, or the write is refused with 4.13.
    ///
    /// It limits the memory that the session takes together with
    /// [`max_configuration_size`](Self::max_configuration_size), as a value can come in two
    /// bytes. For a heap of 64 KiB, 64 is a good limit, with a `max_configuration_size` of 2 KiB:
    /// the account of a server is some 20 values, and small when it has no certificates.
    pub max_values: usize,
    /// How much the objects may hold once a bootstrap is done, about as it is in memory: 128 bytes
    /// for each instance and for each resource that has instances, and 32 for each value with its
    /// text or bytes. With more the configuration is refused as [`Inconsistency::TooLarge`]. The
    /// default is 1 MiB.
    ///
    /// The other limits are for one session, and each can add to what is there. This one also counts
    /// what the device had from before, of each object that a bootstrap server can write. One that
    /// has only a single instance counts when this session changes it. It asks
    /// an object of the application only for what a server can read. What that object holds beside
    /// it, such as a key, is for its [`accepts`](crate::Object::accepts) to limit.
    ///
    /// What a session holds until it is done has the same limit, and a Bootstrap-Write past it is
    /// refused with 4.13.
    pub max_stored_size: usize,
    /// How many servers the device can have accounts of. When there are more at the end, the
    /// Bootstrap-Finish is refused with 4.06 ([`Inconsistency::TooManyServers`]), and the bootstrap
    /// server can delete some. There is no limit by default but that of the objects: with
    /// [`Security`](crate::objects::Security) that is 15.
    ///
    /// It is for a device that has few connections. An [`Endpoint`](crate::endpoint::Endpoint) has
    /// one to each server and to the bootstrap server, and for up to
    /// [`max_transmit_wait`](lwm2m_core::exchange::Params::max_transmit_wait) after a bootstrap also
    /// one to each that it deregisters from.
    pub max_servers: usize,
    /// Has the bootstrap server show that a Bootstrap-Write, a Bootstrap-Delete or a Bootstrap-Finish
    /// is no older than this. The default is `None`: a request counts whenever it arrives.
    ///
    /// It is what [`Config::fresh_within`](crate::Config::fresh_within) is for the other servers,
    /// which says what to set, what it costs and that it is worth nothing without DTLS. Someone who
    /// holds back a Bootstrap-Write could otherwise deliver it after a later one, as long as the
    /// connection lasts.
    ///
    /// - A bootstrap server that does not know the Echo option gets 4.01 for each such request, and
    ///   cannot configure the device. The one of this project knows it.
    /// - A request that is not shown to be new does nothing: it is not part of the bootstrap, does
    ///   not give the server more time, and does not start one ([`Bootstrap::listen`]).
    /// - Bootstrap-Discover and Bootstrap-Read are answered at once.
    pub fresh_within: Option<Duration>,
    /// Keeps the account of the bootstrap server past its time (Bootstrap-Server Account Timeout,
    /// `/0/x/12`) while the device has no account of another server. The default is false: it goes
    /// when its time is over, whatever else there is, as the specification has it (LwM2M Core 1.1,
    /// section 6.1.3.3).
    ///
    /// It is against a device that can reach nobody any more, and has to be fetched. Once it has such an
    /// account, the other goes: a [`Bootstrap`] looks each hour, and whenever its
    /// [`handle_timeout`](Bootstrap::handle_timeout) is called. An
    /// [`Endpoint`](crate::endpoint::Endpoint) goes by this too, and begins the whole time again then.
    pub keep_last_account: bool,
    /// Has the bootstrap server write and delete only the objects that are
    /// [`configurable`](crate::Definition::configurable), and of those no resource that is
    /// [`fixed`](crate::Resource::fixed). It gets 4.00 for a write or a delete of another object, and
    /// for a write that has such a resource, unless that is an optional one among others. A Delete of
    /// everything leaves the other objects as they are. The default is false: it can do that to every
    /// object, as the specification has it (LwM2M Core 1.1, sections 6.1.7.5 and 6.1.7.6). See
    /// [`Object`](crate::Object#bootstrap).
    ///
    /// It is against a bootstrap that takes what the application did not mean to give, and against one
    /// that sets the clock or begins to update the firmware.
    pub only_configurable: bool,
    /// Keeps the rights of a server whose account the bootstrap server deletes and writes again, and the
    /// last rights unless it deletes the whole Access Control object, as with none each server has all.
    /// The default is false. Then the rights that a server has go when its account is deleted (LwM2M
    /// Transport 1.1, section 5.2.5), and the bootstrap server can delete each instance of the object by
    /// itself, also the last (Core 1.1, section 6.1.7.6). See [`Bootstrap`](Bootstrap#rights).
    ///
    /// It also keeps the rights of the other servers. By default one of them can lose its access to
    /// something when the account of another is deleted: an instance of the Access Control object that
    /// only the deleted server could access, and that no other server owns, goes with the account,
    /// whoever has the rights in it.
    #[cfg(feature = "access-control")]
    pub keep_rights: bool,
}

impl Config {
    /// The same, with all that protects the device beyond what the specification has, and breaks one
    /// of its rules for that: [`keep_last_account`](Self::keep_last_account),
    /// [`only_configurable`](Self::only_configurable), and with the feature `access-control`
    /// `keep_rights`.
    ///
    /// An [`Endpoint`](crate::endpoint::Endpoint) has
    /// [one that does this too](crate::endpoint::Config::protected).
    pub fn protected(mut self) -> Self {
        self.keep_last_account = true;
        self.only_configurable = true;
        #[cfg(feature = "access-control")]
        {
            self.keep_rights = true;
        }
        self
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            transfers: blockwise::Params::default(),
            version: ProtocolVersion::V1_1,
            binding: None,
            retry: Retry::default(),
            max_configuration_size: 64 * 1024,
            max_values: 10_000,
            max_stored_size: 1024 * 1024,
            max_servers: usize::MAX,
            fresh_within: None,
            keep_last_account: false,
            only_configurable: false,
            #[cfg(feature = "access-control")]
            keep_rights: false,
        }
    }
}

/// What happened.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub enum Event {
    /// The bootstrap server has accepted the Bootstrap-Request, or has started by itself
    /// ([`Bootstrap::listen`]), and configures the device now.
    Started,
    /// The bootstrap server said that it is done, and was told that the configuration is not
    /// consistent. It may correct that and finish again.
    ///
    /// With an [`Inconsistency::Object`] the objects may not be as they were: see
    /// [`Failed`](Self::Failed).
    Inconsistent(Inconsistency),
    /// The bootstrap is done, and the objects are as the bootstrap server wants them. It has no
    /// more rights.
    ///
    /// Tell a [`Client`](crate::Client) that is there from before, with
    /// [`Client::bootstrapped`](crate::Client::bootstrapped). That says whether it can go on, or
    /// needs a new connection, or is of no use any more.
    ///
    /// After [`Bootstrap::store_first`] the objects are not that yet, and the server has no answer:
    /// the application calls [`Bootstrap::stored`] or [`Bootstrap::not_stored`] for that.
    #[non_exhaustive]
    Finished {
        /// What changed, for the application to store. Store it before the next datagram is sent:
        /// that tells the bootstrap server that the device has it.
        changes: Changes,
        /// The servers to register with, which are all that the device has now. There is at
        /// least one.
        servers: Vec<ServerAccount>,
        /// How long the account of the bootstrap server may be kept from now on. The [`Bootstrap`]
        /// deletes it then ([`Event::AccountPurged`]), if it still gets the time by then. When the
        /// device has restarted since, the application has to call [`purge_account`]: store when that
        /// is with the changes. `None` when it stays (Bootstrap-Server Account Timeout, resource 12 of
        /// the Security object).
        account_timeout: Option<Duration>,
    },
    /// The bootstrap failed. The objects are as they were before it, unless one of the application has
    /// refused what the bootstrap server has written or deleted. That is so with [`Failure::NotTaken`],
    /// and after an [`Inconsistent`](Self::Inconsistent) with an [`Inconsistency::Object`], whatever the
    /// failure is. Then what such objects have done before stays, such as instances that they have
    /// deleted ([`Object`](crate::Object#bootstrap)).
    ///
    /// A [`Client`](crate::Client) that is there from before has to look at the objects again then
    /// ([`Client::objects_changed`](crate::Client::objects_changed)), and has to be told of the objects of
    /// the application ([`Client::values_changed`](crate::Client::values_changed)). An
    /// [`Endpoint`](crate::endpoint::Endpoint) does that by itself.
    #[non_exhaustive]
    Failed {
        /// Why.
        failure: Failure,
        /// When the device sends a Bootstrap-Request again. `None` when it gave up, and when the
        /// bootstrap server had started: it sends none until [`Bootstrap::start`] is called.
        retry_at: Option<Duration>,
    },
    /// The time of the bootstrap server's account was over (LwM2M Core 1.1, section 6.1.3.3), and the
    /// objects do not have it any more. No bootstrap is possible from now on, and none is tried again.
    ///
    /// An [`Endpoint`](crate::endpoint::Endpoint) has
    /// [its own](crate::endpoint::Event::AccountPurged) in place of this.
    #[non_exhaustive]
    AccountPurged {
        /// What was deleted, for the application to store.
        changes: Changes,
    },
}

/// Why a bootstrap failed.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub enum Failure {
    /// The bootstrap server refused the Bootstrap-Request. After 4.15, the next request does not say
    /// which format the device prefers.
    #[non_exhaustive]
    Refused {
        /// What it answered with. 4.00 is for a name it does not know (LwM2M Transport 1.1, section
        /// 6.7).
        code: StatusCode,
        /// With 5.03 (Service Unavailable), for how long the server wants to be left alone. It says
        /// so in the Max-Age option, and it is 60 seconds without that (RFC 7252, sections 5.9.3.4
        /// and 5.10.5). With any other code it is `None`.
        ///
        /// The client goes by it itself, for up to a day.
        retry_after: Option<Duration>,
    },
    /// The bootstrap server did not answer the Bootstrap-Request.
    TimedOut,
    /// The bootstrap server rejected the Bootstrap-Request with a reset.
    Reset,
    /// The bootstrap server began, and then sent nothing for as long as
    /// [`exchange_lifetime`](lwm2m_core::exchange::Params::exchange_lifetime), which is about 4
    /// minutes by default. Also when it is not done after twice that, whatever it sent, as other servers
    /// wait for the end ([`Bootstrap::holds_rights_until`]).
    Unfinished,
    /// The connection to the bootstrap server ended.
    Disconnected,
    /// The application did not store the changes: see [`Bootstrap::not_stored`].
    NotStored,
    /// The application stored the changes, and its objects do not take them: it has changed them
    /// meanwhile, or one of its own refused something. See [`Bootstrap::stored`].
    NotTaken(Inconsistency),
    /// The Bootstrap-Request could not be sent. With [`SendError::TooFast`] it does not count as one
    /// of the attempts ([`Retry::count`]).
    NotSent(SendError),
    /// The parameters have no endpoint name, and the URI of the bootstrap server is without security, so
    /// the server could not know which device it is (LwM2M Core 1.1.1, section 7.3.1). Nothing was sent.
    NoName,
    /// The block-wise transfer of the Bootstrap-Request, or of the response, could not go on,
    /// or the response was rejected.
    Transfer(blockwise::Failure),
}

/// What is wrong with a configuration. The bootstrap server is only told that something is (4.06).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Inconsistency {
    /// There is no server to register with.
    NoServer,
    /// There are more servers than [`Config::max_servers`].
    TooManyServers,
    /// There are several servers, the bootstrap server not counted, and the client was built without the
    /// feature `access-control`, so that it can give them no rights. It can have only one then (LwM2M
    /// Core 1.1.1, section 8), unless the application has an Access Control object (2) of its own.
    NeedsAccessControlFeature,
    /// There are accounts of several bootstrap servers.
    BootstrapServers,
    /// This instance of the Security or the Server object has no Short Server ID, has one that
    /// may not be, or has that of another instance.
    ShortServerId(Path),
    /// This instance of the Security or the Server object has none of the other object with its
    /// Short Server ID.
    Unpaired(Path),
    /// There are access rights for several servers, and the device has no Access Control object (2)
    /// that can be configured (LwM2M Core 1.1, section 6.1.6).
    ///
    /// Also that that object would have no instances, with which every server had all rights, and the
    /// bootstrap server has not asked for that. Those that it wrote were refused, or the last ones were
    /// of servers that others took the place of. It has to write others, or to delete the whole object
    /// (`/2`, or `/`) if it wants that. With `Config::keep_rights` it has to do so also when it has
    /// deleted each instance by itself, as it need not know which one is the last.
    ///
    /// And that a device of LwM2M 1.0 has several servers, the bootstrap server not counted, and no
    /// instance of that object, whether it supports it or not (LwM2M 1.0.2, sections 5.2.6 and 7.3.1.3).
    /// From 1.1 on it can: each server has all rights then (LwM2M Core 1.1, section 8).
    AccessControl,
    /// This object does not take what is written to it: see
    /// [`Object::accepts`](crate::Object::accepts), and [`Object`](crate::Object#bootstrap) for one that
    /// is not configurable. Also that it still has an instance that was deleted, by itself or with
    /// everything (LwM2M Core 1.1, section 6.1.7.6).
    Object(u16),
    /// The objects would hold more than [`Config::max_stored_size`].
    TooLarge,
}

/// Why the objects do not have the changes that the application has stored. They are as they were, but
/// for what [`Bootstrap::stored`] says of those of the application. Store the objects as they are then,
/// as the device would start with something else otherwise.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum StoredError {
    /// No bootstrap waits for this. The application has started it again meanwhile, or has said
    /// before what came of the changes.
    NotWaiting,
    /// The application has changed the objects meanwhile, so that this one does not take the changes any
    /// more, or this one is of the application and refused something. The bootstrap has failed, with [`Failure::NotTaken`].
    NotTaken(Inconsistency),
}

impl fmt::Display for StoredError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotWaiting => f.write_str("no bootstrap waits for changes to be stored"),
            Self::NotTaken(what) => write!(f, "the objects do not take the changes: {what:?}"),
        }
    }
}

impl core::error::Error for StoredError {}

/// The device has no account of a bootstrap server, or no Security object to have it in.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct NoAccount;

impl fmt::Display for NoAccount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the device has no account of a bootstrap server")
    }
}

impl core::error::Error for NoAccount {}

/// A server that the device has an account of: an instance of the Security object (0) and one of
/// the Server object (1) that belong together.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ServerAccount {
    /// The number the device knows the server by.
    pub short_server_id: u16,
    /// Where the server is, such as `coaps://server.example.com`.
    pub uri: String,
    /// The instance of the Security object, which has the credentials.
    pub security_instance: u16,
    /// The instance of the Server object: the
    /// [`Config::server_instance`](crate::Config::server_instance) of its client.
    pub server_instance: u16,
}

/// The servers to register with. There are none when an account is not whole, or two have the
/// same Short Server ID.
pub fn servers(objects: &mut dyn Objects) -> Vec<ServerAccount> {
    let changes = Changes::default();
    let mut view = View {
        objects,
        changes: &changes,
    };
    session::server_accounts(&mut view).unwrap_or_default()
}

/// See [`access::can_have_several`].
pub(crate) fn can_have_several(objects: &mut dyn Objects) -> bool {
    access::can_have_several(&mut View {
        objects,
        changes: &Changes::default(),
    })
}

/// Deletes the account of the bootstrap server, and returns what changed, for the application to
/// store. The device cannot bootstrap any more after it.
///
/// It is for when [`Event::Finished`] says that the account may not be kept (LwM2M Core 1.1,
/// section 6.1.3.3), and nothing else does it: a [`Bootstrap`] does while it runs, and an
/// [`Endpoint`](crate::endpoint::Endpoint) also after a restart. `None` when there is no account, or an
/// object does not do this.
pub fn purge_account(objects: &mut dyn Objects) -> Option<Changes> {
    let mut changes = Changes::default();
    let mut view = View {
        objects: &mut *objects,
        changes: &changes,
    };
    let account = *view.bootstrap_accounts().first()?;
    let oscore = view.oscore(account);
    let oscore = oscore.filter(|instance| view.was_there(OSCORE, *instance));
    changes.delete(SECURITY, account, true);
    if let Some(instance) = oscore {
        changes.delete(OSCORE, instance, true);
    }
    changes.apply_all(objects).ok()?;
    Some(changes)
}

enum State {
    /// Nothing is under way.
    Idle,
    /// The Bootstrap-Request is sent at this time.
    Waiting(Duration),
    /// A Bootstrap-Request has no response yet.
    Requesting(Pending),
    /// The bootstrap server configures the device. It has to go on until this time.
    Configuring(Session, Duration),
    /// The application stores the changes. This is the Bootstrap-Finish, which has no answer yet.
    /// `None` when the connection it came over has ended.
    Storing(Option<Packet>),
}

/// Who has started the bootstrap that is under way.
enum Origin {
    Device,
    /// The bootstrap server.
    Server {
        /// When the device would have sent a Bootstrap-Request, if it was going to.
        waited_until: Option<Duration>,
    },
}

/// When the bootstrap server may start the next one.
#[derive(Clone, Copy, Default)]
pub(crate) struct Starts {
    from: Duration,
    /// How long the next one that fails has the one after it wait at least.
    pause: Duration,
}

impl Starts {
    fn ended(&mut self, has_failed: bool, began_at: Duration, now: Duration) {
        let lasted = now.saturating_sub(began_at);
        let mut pause = Duration::ZERO;
        if has_failed {
            pause = self.pause.max(START_PAUSE);
            self.pause = pause.saturating_mul(2).min(LONGEST_START_PAUSE);
        } else {
            self.pause = Duration::ZERO;
        }
        self.from = now.saturating_add(pause.max(lasted));
    }
}

struct Pending {
    token: Vec<u8>,
    message_id: u16,
    /// When to give up on the response, once the server has acknowledged the request. Until then
    /// the message layer gives up on it.
    respond_by: Option<Duration>,
}

/// A client-initiated bootstrap (LwM2M Core 1.1, section 6.1.3.3): the device asks a bootstrap
/// server to configure it, and lets it. With [`listen`](Self::listen) the server can also start one
/// by itself.
///
/// The bootstrap server can write and delete the instances of each object, also what no other server
/// gets to, and read the Server and the Access Control objects. **That goes for the objects of the
/// application too**, which [`Object`](crate::Object#bootstrap) says more about, unless
/// [`Config::only_configurable`] is set. A Delete of everything leaves its own account and the Device
/// object. The objects have nothing of it until the server says
/// that it is done, and the whole is consistent. Then they have all of it. So a bootstrap that
/// ends half-way changes nothing, and the device still has what it needs to try again. There is one
/// exception: an object of the application can refuse a write or a delete only then. The bootstrap server is
/// told (4.06), and the others have nothing of it, but what such objects have done before stays. That
/// server can go on, such as write again what cannot be deleted, unless the changes were
/// [stored first](Self::store_first): then the bootstrap has failed.
///
/// It deletes the account of the bootstrap server once the time is over for which that may be kept
/// after a bootstrap ([`Event::AccountPurged`]). For that, go on calling
/// [`handle_timeout`](Self::handle_timeout).
///
/// # Rights
///
/// When the bootstrap server deletes the account of a server, the rights that others gave that server
/// go at once. So does what it owned and nobody else had access to, with the instance of the object,
/// also that of an object that can have no other, such as Firmware Update. What others can get to as
/// well gets another owner (LwM2M Transport 1.1, section 5.2.5, points 2 and 3). An account that is
/// written again starts without these. So a bootstrap server that deletes the accounts and writes the
/// same ones again has to write the rights again too. **It can also get more than it had**: where it had
/// fewer rights than the default gives, it has the default then. But where it had none at all, it still
/// has none.
///
/// **Other servers can lose rights by that too.** An instance of the Access Control object (2) that
/// only the deleted server had access to goes as any other, with the rights that it holds. The
/// owner in it always has access to it, so it goes only when that is the deleted server, one that
/// is deleted with it, or nobody (65535). What the rights in it are about stays, but no server has
/// access to that any more until there are new rights to it, and neither the servers nor the
/// bootstrap server are told. The bootstrap server can read the object before it finishes.
/// `Config::keep_rights` is against this.
///
/// The Device object (3) stays, as no Delete affects it (LwM2M Core 1.1, section 6.1.7.6), and only the
/// rights to it go.
///
/// An instance of the Server object (1) goes, also that of another server. The bootstrap server has to
/// write it again then, or the bootstrap is refused. Rights to an instance of Security (0) or OSCORE (21)
/// mean nothing, as no server can access these.
///
/// The specification asks for no more, so what is safer is done for the rest:
///
/// - What the bootstrap server has written in the same bootstrap stays when it deletes an account that
///   the device had. If it has written only the rights to an instance and not who owns it, the owner
///   goes. When it deletes an account that it has itself written, all that it wrote for that goes too.
/// - From when the bootstrap server asks for its first change until the end no other server makes or
///   deletes anything, or writes to the Access Control object: see
///   [`holds_rights_until`](Self::holds_rights_until). When an object still has to answer such a request
///   from before, the first change waits for that, for 93 seconds at most by default: see
///   [`wait_for_rights`](Self::wait_for_rights). The application can still change all. What the
///   bootstrap server has made of the same instance replaces that at the end.
/// - Rights that nobody owns (65535) stay at a Bootstrap-Delete, also when nobody has any by them. They
///   keep the device closed.
/// - When it writes another server in the place of one, without a Bootstrap-Delete, the rights of the
///   one before go at the end, also those that nobody owns. With them goes each instance that nobody
///   else had access to, of an object that is [configurable](crate::Definition::configurable) and can
///   have several, but none of the Access Control object. Any other stays: nobody but a bootstrap
///   server gets to it then, until there are rights to it again. So it is with what was written for
///   a server that had an account before the bootstrap and has none at the end. **Rights that are
///   written for a server that never had one stay.**
///
/// **When there are no rights left, each server may do everything.** That can come about when the
/// bootstrap server deletes the whole Access Control object, with a Delete of `/2` or `/`, or each
/// instance of it, or the accounts of those that own them or have the only rights to them. In any
/// other way the last rights do not go, and the bootstrap is
/// [refused](Inconsistency::AccessControl). It is also refused when there are none, and one that
/// the bootstrap server wrote was refused: it may have wanted to close the device. Then it has to
/// write some, or to delete `/2`.
///
/// With `Config::keep_rights` nothing goes at the Bootstrap-Delete of an account, and all is done at the
/// end, as for a server that another takes the place of. That is only for servers that had an account
/// before the bootstrap: rights that were written for one whose account was written and deleted in it
/// stay. A server whose account is deleted and written again then keeps its rights, as they belong to its
/// Short Server ID. So give a new server an ID that no other had, or write the rights again: with the ID
/// of one that goes in the same bootstrap it gets the rights of that one. All rights then only go when
/// the bootstrap server deletes the whole Access Control object, and after that writes nothing to it,
/// and gets no error. Whatever the error was, it may have kept the server from giving rights. Only one to
/// a request about another object does not count, or to a Bootstrap-Finish: a server may well delete
/// something that is not there. After an error it can delete `/2` once more.
///
/// An Access Control object that is not [configurable](crate::Definition::configurable) stays as it
/// is through all of this. When it has an instance, a Delete of everything has the bootstrap refused, as
/// that instance cannot go.
///
/// That is so with the Access Control object of this crate, which takes the feature
/// `access-control`. An application with its own has to clean up when it gets [`Event::Finished`],
/// unless the bootstrap server does.
///
/// # Use
///
/// It is a state machine, as [`Client`](crate::Client) is, and of a connection of its own to the
/// bootstrap server, whose address is in the Security object. The caller gives it each datagram
/// from there and the time, and after each call takes what it has to give until there is no more:
///
/// - [`poll_event`](Self::poll_event), what happened,
/// - [`poll_transmit`](Self::poll_transmit), the datagrams to send,
/// - [`poll_timeout`](Self::poll_timeout), when to call
///   [`handle_timeout`](Self::handle_timeout).
///
/// Go on with that for a few seconds after [`Event::Finished`]: when the last answer is lost, the
/// server sends its last request again.
pub struct Bootstrap<R> {
    parameters: BootstrapRequest,
    config: Config,
    random: R,
    transfers: Transfers,
    /// The Echo values of this connection.
    fresh: Fresh,
    state: State,
    attempts: Attempts,
    /// The instance of the Security object that is about the bootstrap server.
    account: u16,
    /// The Uri-Host option for that server.
    destination: Destination,
    events: VecDeque<Event>,
    store_first: bool,
    /// Whether the bootstrap server may start.
    listens: bool,
    /// Until when a request of another server may still change rights or instances.
    open_until: Option<Duration>,
    /// The request that is to make the first change, and waits for that.
    first_change: Option<Packet>,
    origin: Origin,
    /// When the bootstrap server began to configure the device.
    began_at: Duration,
    starts: Starts,
    /// Whether the caller purges the account.
    leaves_account: bool,
    /// How long the account may be kept from when the changes are stored.
    account_timeout: Option<Duration>,
    /// The instance of the Security object that is to be purged, and when.
    purge: Option<(u16, Duration)>,
    /// When to look again whether it can go, as it was the last account when its time was over.
    look_at: Option<Duration>,
}

impl<R: Random> Bootstrap<R> {
    /// It does nothing until [`start`](Self::start) is called. An error says that the parameters
    /// cannot be sent.
    pub fn new(
        parameters: BootstrapRequest,
        config: Config,
        mut random: R,
    ) -> Result<Self, ParameterError> {
        parameters.write(&mut Packet::new(), config.version)?;
        Ok(Self {
            parameters,
            transfers: watched(new_transfers(config.transfers, &mut random)),
            fresh: Fresh::new(config.fresh_within),
            config,
            random,
            state: State::Idle,
            attempts: Attempts::first(),
            account: 0,
            destination: Destination::default(),
            events: VecDeque::new(),
            store_first: false,
            listens: false,
            open_until: None,
            first_change: None,
            origin: Origin::Device,
            began_at: Duration::ZERO,
            starts: Starts::default(),
            leaves_account: false,
            account_timeout: None,
            purge: None,
            look_at: None,
        })
    }

    /// Fills this from the source of randomness that it was made with, such as for the handshake of
    /// the connection it is used on.
    pub fn fill_random(&mut self, bytes: &mut [u8]) {
        self.random.fill(bytes);
    }

    /// Leaves it to the caller to delete the account of the bootstrap server when its time is over
    /// ([`purge_account`]). It is for one that stops calling [`handle_timeout`](Self::handle_timeout)
    /// once the bootstrap is done.
    pub fn leave_account(mut self) -> Self {
        self.leaves_account = true;
        self
    }

    /// Has the objects change only once the changes are stored, so that a device that cannot store
    /// them keeps what it has, with the account of the bootstrap server (LwM2M Core 1.1, section
    /// 6.1.3.3).
    ///
    /// After [`Event::Finished`] the application stores its changes, and then calls
    /// [`stored`](Self::stored) or [`not_stored`](Self::not_stored). Until then the bootstrap waits,
    /// also when the connection ends. Do not change the objects meanwhile, neither their instances nor
    /// their values: they may not take the changes then, and what they do take replaces what
    /// changed. With a [`Client`](crate::Client) for each server, do not give those any datagrams.
    ///
    /// Without this the objects have the changes when there is that event, and the server's answer
    /// is ready to be sent.
    pub fn store_first(mut self) -> Self {
        self.store_first = true;
        self
    }

    /// Says that the changes of [`Event::Finished`] are stored: see
    /// [`store_first`](Self::store_first). The objects get all of them, and the bootstrap server its
    /// answer, unless the connection has ended meanwhile. That server then takes the bootstrap as
    /// failed, as when the answer is lost.
    ///
    /// After an error the bootstrap server is told that the configuration is not consistent (4.06). The
    /// objects have none of the changes, but for what one of the application has done before it
    /// refused something ([`Object`](crate::Object#bootstrap)), and the storage has something else. What a
    /// [`Client`](crate::Client) has to be told then is at [`Event::Failed`].
    pub fn stored(
        &mut self,
        changes: &Changes,
        objects: &mut dyn Objects,
        now: Duration,
    ) -> Result<(), StoredError> {
        let State::Storing(request) = &self.state else {
            return Err(StoredError::NotWaiting);
        };
        if let Err(what) = changes.apply_all(objects) {
            if let Some(request) = request {
                let response = dispatch::response(ResponseType::NotAcceptable);
                respond(&mut self.transfers, request, response);
            }
            self.failed(Failure::NotTaken(what.clone()), now);
            return Err(StoredError::NotTaken(what));
        }
        if let Some(request) = request {
            let response = dispatch::response(ResponseType::Changed);
            respond(&mut self.transfers, request, response);
        }
        self.succeeded(objects, now);
        Ok(())
    }

    /// Whether it waits for [`stored`](Self::stored) or [`not_stored`](Self::not_stored).
    pub(crate) fn is_storing(&self) -> bool {
        matches!(self.state, State::Storing(_))
    }

    /// Says that the changes of [`Event::Finished`] could not be stored. The objects stay as they
    /// are, and the bootstrap has failed ([`Failure::NotStored`]): it is tried again as
    /// [`Config::retry`] says. The bootstrap server gets no answer. It does nothing unless that is
    /// waited for: see [`store_first`](Self::store_first).
    pub fn not_stored(&mut self, now: Duration) {
        if let State::Storing(_) = self.state {
            self.failed(Failure::NotStored, now);
        }
    }

    /// Bootstraps, whatever was under way, and starts over the count of attempts. When it waits for
    /// changes to be stored, call [`not_stored`](Self::not_stored) before.
    ///
    /// The Bootstrap-Request is sent once the time is over that the account of the bootstrap server
    /// says to wait (Client Hold Off Time, resource 11 of the Security object).
    pub fn start(&mut self, objects: &mut dyn Objects, now: Duration) -> Result<(), NoAccount> {
        self.tell(objects);
        self.set_account(first_account(objects).ok_or(NoAccount)?, objects);
        let mut view = View {
            objects,
            changes: &Changes::default(),
        };
        let hold_off = view.seconds(self.account, HOLD_OFF).unwrap_or(0);
        self.refuse_first_change();
        self.forget_request();
        self.forget_refused();
        self.origin = Origin::Device;
        self.attempts = Attempts::first();
        self.state = State::Waiting(now.saturating_add(Duration::from_secs(hold_off.into())));
        self.request_if_due(now);
        Ok(())
    }

    /// From now on lets the bootstrap server configure the device without a Bootstrap-Request, which
    /// is the Server Initiated Bootstrap of LwM2M 1.0 (LwM2M 1.0.2, section 5.2.3.4). Later versions
    /// do not have it. Until this is called such a server gets a 4.01 (Unauthorized).
    ///
    /// Call it once the device has tried the configuration that it has from the factory, and not
    /// before (section 5.2.4). It can be called before [`start`](Self::start), as the server may
    /// also be the first while the device waits for the Client Hold Off Time.
    ///
    /// The server is the one that the connection is to, so have one, also while nothing is under
    /// way. The server only reaches the device over it. It has to be to the server in the objects,
    /// with its credentials: call this again after making another when that account has changed. Over
    /// DTLS each bootstrap needs a session of its own (LwM2M 1.0.2, section 5.2.5): make a new
    /// connection after each, once its last answer need not be sent again.
    ///
    /// Such a bootstrap goes as any other, with the same events and limits. It begins with the first
    /// request that the device does. When it fails the device does not ask for another by itself, but
    /// for the Bootstrap-Request that it was going to send.
    ///
    /// Without DTLS anyone who can forge the server's address can start one. As any other, it fails after
    /// about 8 minutes at most, whatever the server still sends ([`Failure::Unfinished`]). The next one has to wait for as long as
    /// the last one took, and after one that failed for at least a minute, which doubles with each up
    /// to an hour. Until then the server gets a 5.03 (Service Unavailable).
    ///
    /// The device has to ignore its other servers meanwhile (LwM2M 1.0.2, sections 5.4 and 5.5). An
    /// [`Endpoint`](crate::endpoint::Endpoint) does. An application with a
    /// [`Client`](crate::Client) for each does not give it their requests between
    /// [`Event::Started`] and the end of the bootstrap.
    pub fn listen(&mut self, objects: &mut dyn Objects) -> Result<(), NoAccount> {
        self.tell(objects);
        let account = first_account(objects).ok_or(NoAccount)?;
        if !self.is_active() {
            self.set_account(account, objects);
        }
        self.listens = true;
        Ok(())
    }

    /// Does not let the server start one any more, as it is not the one of the account now.
    pub(crate) fn stop_listening(&mut self) {
        self.listens = false;
    }

    fn set_account(&mut self, account: u16, objects: &mut dyn Objects) {
        self.account = account;
        let mut view = View {
            objects,
            changes: &Changes::default(),
        };
        let uri = view.uri(account);
        self.destination = uri.map_or_else(Destination::default, |uri| Destination::of(&uri));
    }

    fn tell(&self, objects: &mut dyn Objects) {
        object::tell(objects, self.config.version, self.config.binding.as_deref());
    }

    /// Whether the bootstrap server has started what is under way.
    pub(crate) fn is_by_server(&self) -> bool {
        matches!(self.origin, Origin::Server { .. })
    }

    /// Whether the one that the device has begun goes on if what the bootstrap server has started
    /// fails.
    pub(crate) fn has_own_waiting(&self) -> bool {
        matches!(
            self.origin,
            Origin::Server {
                waited_until: Some(_),
                ..
            }
        )
    }

    /// When the bootstrap server may start, for another bootstrap that takes the place of this one.
    pub(crate) fn starts(&self) -> Starts {
        self.starts
    }

    /// From when on the bootstrap server may start.
    pub(crate) fn starts_from(&self) -> Duration {
        self.starts.from
    }

    pub(crate) fn set_starts(&mut self, starts: Starts) {
        self.starts = starts;
    }

    /// The instance of the Security object that is about the bootstrap server.
    pub(crate) fn account(&self) -> u16 {
        self.account
    }

    /// When the next Bootstrap-Request is sent, if it waits for that.
    pub(crate) fn waits_until(&self) -> Option<Duration> {
        match self.state {
            State::Waiting(at) => Some(at),
            _ => None,
        }
    }

    /// Until when no other server may make or delete anything, or write rights, at the latest: from
    /// when the bootstrap server asks for its first change, until the bootstrap ends. `None` when they
    /// may. An application with a [`Client`](crate::Client) for each server gives them this
    /// ([`Client::hold_rights`](crate::Client::hold_rights)) after each call to the bootstrap. An
    /// [`Endpoint`](crate::endpoint::Endpoint) does that by itself.
    pub fn holds_rights_until(&self) -> Option<Duration> {
        match &self.state {
            _ if self.first_change.is_some() => {
                let lifetime = self.config.transfers.exchange.exchange_lifetime();
                let open_until = self.open_until.unwrap_or_default();
                Some(open_until.saturating_add(lifetime.saturating_mul(2)))
            }
            State::Configuring(session, _) if session.has_changes() => Some(self.over_at()),
            State::Storing(_) => Some(Duration::MAX),
            _ => None,
        }
    }

    /// Says until when an object may still answer a request of another server that changes rights or
    /// instances ([`Client::rights_open_until`](crate::Client::rights_open_until)), the latest of all of
    /// them.
    ///
    /// The first change of the bootstrap server waits for that, so that nothing changes what it goes by.
    /// It is acknowledged and answered once this is called with `None`, or the time is over. The client
    /// has given up on the object then, and takes no answer of it any more. That is 93 seconds by
    /// default. No other server can make the wait longer, as [`holds_rights_until`](Self::holds_rights_until)
    /// goes for them from the start of it.
    ///
    /// Its other requests are ignored meanwhile, for the bootstrap server to send again.
    /// With the default times a server only does so for about 45 seconds. One that does not wait for the
    /// answer to the first change can so lose the next one when the wait is longer, and has to
    /// begin again.
    ///
    /// An application with a [`Client`](crate::Client) for each server calls this before it gives the
    /// bootstrap a datagram, and after each call to a client. An
    /// [`Endpoint`](crate::endpoint::Endpoint) does that by itself.
    pub fn wait_for_rights(
        &mut self,
        until: Option<Duration>,
        objects: &mut dyn Objects,
        now: Duration,
    ) {
        self.open_until = until;
        self.change_if_free(objects, now);
    }

    /// Whether the first change waits for what other servers have asked.
    pub(crate) fn has_first_change(&self) -> bool {
        self.first_change.is_some()
    }

    /// Whether a bootstrap is under way, or waits for its time.
    pub fn is_active(&self) -> bool {
        !matches!(self.state, State::Idle)
    }

    /// Tells it that the connection to the bootstrap server has ended, before there is a new one:
    /// call [`reconnected`](Self::reconnected) then.
    ///
    /// A bootstrap that is under way fails, and is tried again as [`Config::retry`] says. One whose
    /// changes are being stored does not: the device has all of it.
    pub fn disconnected(&mut self, now: Duration) {
        self.drop_connection();
        match &mut self.state {
            State::Idle | State::Waiting(_) => {}
            State::Storing(request) => *request = None,
            State::Requesting(_) | State::Configuring(..) => {
                self.failed(Failure::Disconnected, now);
            }
        }
    }

    /// Tells it that the connection to the bootstrap server is a new one.
    ///
    /// A Bootstrap-Request with no answer yet is sent again. A bootstrap that the server had begun
    /// fails, as it belongs to the connection before, but not when its changes are being stored.
    /// Messages that were not sent yet are dropped.
    pub fn reconnected(&mut self, now: Duration) {
        self.drop_connection();
        match &mut self.state {
            State::Requesting(_) => self.send_request(now),
            State::Configuring(..) => self.failed(Failure::Disconnected, now),
            State::Storing(request) => *request = None,
            State::Idle | State::Waiting(_) => {}
        }
    }

    /// Takes a datagram from the bootstrap server, and has `objects` do what it asks.
    pub fn receive(&mut self, datagram: &[u8], objects: &mut dyn Objects, now: Duration) {
        let is_answering = !matches!(self.state, State::Requesting(_) | State::Storing(_));
        let (fresh, random) = (&mut self.fresh, &mut self.random);
        let admit = |request: &Packet| match is_answering {
            true => fresh.admit(request, random, now),
            // Not even its first block, as the rest could come when there is an answer.
            false if fresh.has_to_ask(request, now) => Admission::Ignore,
            false => Admission::Take,
        };
        let body = |_: &Packet| blockwise::Body::Whole(usize::MAX);
        self.transfers.receive_as(datagram, now, admit, body);
        self.handle_transfers(objects, now);
    }

    /// Does what is due.
    pub fn handle_timeout(&mut self, objects: &mut dyn Objects, now: Duration) {
        self.transfers.handle_timeout(now);
        self.handle_transfers(objects, now);
        match &self.state {
            State::Requesting(pending) if pending.respond_by.is_some_and(|at| at <= now) => {
                self.failed(Failure::TimedOut, now);
            }
            _ => self.end_if_over(now),
        }
        self.change_if_free(objects, now);
        self.purge_if_due(objects, now);
        self.request_if_due(now);
    }

    /// When to call [`handle_timeout`](Self::handle_timeout), if nothing happens before.
    pub fn poll_timeout(&self) -> Option<Duration> {
        let own = match &self.state {
            State::Waiting(_) if self.first_change.is_some() => None,
            State::Idle | State::Storing(_) => None,
            State::Waiting(at) | State::Configuring(_, at) => Some(*at),
            State::Requesting(pending) => pending.respond_by,
        };
        let purge_at = self.purge_at();
        let open_until = self.open_until.filter(|_| self.first_change.is_some());
        own.into_iter()
            .chain(open_until)
            .chain(self.transfers.poll_timeout())
            .chain(purge_at.map(|at| at.max(self.look_at.unwrap_or_default())))
            .min()
    }

    /// The next datagram to send now.
    pub fn poll_transmit(&mut self, now: Duration) -> Option<Vec<u8>> {
        self.transfers.poll_transmit(now)
    }

    /// What happened next.
    pub fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    /// Whether a Bootstrap-Request is outstanding that has left the device
    /// ([`Client::has_outstanding`](crate::Client::has_outstanding)).
    pub fn has_outstanding(&self, now: Duration) -> bool {
        self.transfers.has_outstanding(now)
    }

    /// Tells it that a datagram that [`poll_transmit`](Self::poll_transmit) has just given could not be
    /// sent ([`Client::not_sent`](crate::Client::not_sent)).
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

    /// Forgets the messages of the connection there was.
    fn drop_connection(&mut self) {
        self.first_change = None;
        // The server is still the one that does not respond.
        let probing = self.transfers.probing();
        self.transfers = watched(new_transfers(self.config.transfers, &mut self.random));
        self.transfers.set_probing(probing);
        self.fresh.forget();
    }

    /// When to delete the account of the bootstrap server. `None` also while that server configures the
    /// device, or is asked to.
    fn purge_at(&self) -> Option<Duration> {
        let is_in_use = !matches!(self.state, State::Idle | State::Waiting(_));
        self.purge.filter(|_| !is_in_use).map(|(_, at)| at)
    }

    /// Deletes the account of the bootstrap server if its time is over (LwM2M Core 1.1, section
    /// 6.1.3.3).
    fn purge_if_due(&mut self, objects: &mut dyn Objects, now: Duration) {
        if self.purge_at().is_none_or(|at| at > now) {
            return;
        }
        let account = self.purge.map(|(account, _)| account);
        // The application may have changed it.
        let is_there = first_account(objects) == account;
        if is_there && self.config.keep_last_account && servers(objects).is_empty() {
            self.look_at = Some(now.saturating_add(NEXT_LOOK));
            return;
        }
        self.purge = None;
        self.look_at = None;
        if !is_there {
            return;
        }
        if let Some(changes) = purge_account(objects) {
            self.state = State::Idle;
            self.events.push_back(Event::AccountPurged { changes });
        }
    }

    fn request_if_due(&mut self, now: Duration) {
        if matches!(self.state, State::Waiting(at) if at <= now) && self.first_change.is_none() {
            self.send_request(now);
        }
    }

    /// Errors from before a session, or from the last one, say nothing about the next.
    fn forget_refused(&mut self) {
        #[cfg(feature = "access-control")]
        let _ = Refused::take(&mut self.transfers);
    }

    fn send_request(&mut self, now: Duration) {
        self.forget_refused();
        if !(self.destination).knows(self.parameters.endpoint.as_deref()) {
            return self.failed(Failure::NoName, now);
        }
        let mut request = Packet::new();
        request.header.set_type(MessageType::Confirmable);
        request.header.code = MessageClass::Request(RequestType::Post);
        request.add_option(CoapOption::UriPath, BOOTSTRAP_PATH.into());
        self.destination.set_host(&mut request);
        // The parameters were checked.
        let _ = self.parameters.write(&mut request, self.config.version);
        self.destination.set_base(&mut request);
        let mut token = [0; TOKEN_LENGTH];
        self.random.fill(&mut token);
        request.set_token(token.to_vec());
        self.transfers.note_time(now);
        match self.transfers.send(request) {
            Ok(message_id) => {
                self.state = State::Requesting(Pending {
                    token: token.to_vec(),
                    message_id,
                    respond_by: None,
                });
            }
            Err(error) => self.failed(Failure::NotSent(error), now),
        }
    }

    fn forget_request(&mut self) {
        if let State::Requesting(pending) = &self.state {
            self.transfers.let_go(&pending.token);
        }
    }

    fn failed(&mut self, failure: Failure, now: Duration) {
        self.forget_request();
        self.refuse_first_change();
        self.forget_refused();
        let retry_at = match mem::replace(&mut self.origin, Origin::Device) {
            Origin::Device if failure == Failure::NotSent(SendError::TooFast) => {
                // It was not tried, and says nothing of the server.
                Some(retry_when_too_fast(&self.transfers, now))
            }
            Origin::Device => {
                let delay = self.attempts.failed(&self.config.retry);
                let busy = match failure {
                    Failure::Refused { retry_after, .. } => retry_after,
                    _ => None,
                };
                delay.map(|delay| now.saturating_add(with_busy(delay, busy)))
            }
            Origin::Server { waited_until } => {
                self.starts.ended(true, self.began_at, now);
                waited_until.map(|at| at.max(now))
            }
        };
        self.state = retry_at.map_or(State::Idle, State::Waiting);
        self.events.push_back(Event::Failed { failure, retry_at });
    }

    fn succeeded(&mut self, objects: &mut dyn Objects, now: Duration) {
        let timeout = self.account_timeout.filter(|_| !self.leaves_account);
        self.look_at = None;
        self.purge = timeout.and_then(|timeout| {
            let account = first_account(objects)?;
            Some((account, now.saturating_add(timeout)))
        });
        if let Origin::Server { .. } = mem::replace(&mut self.origin, Origin::Device) {
            self.starts.ended(false, self.began_at, now);
        }
        self.forget_refused();
        self.state = State::Idle;
    }

    fn handle_transfers(&mut self, objects: &mut dyn Objects, now: Duration) {
        while let Some(event) = self.transfers.poll_event() {
            if let blockwise::Event::Request(request) = event {
                self.handle_request(&request, objects, now);
                continue;
            }
            let State::Requesting(pending) = &mut self.state else {
                continue;
            };
            match event {
                blockwise::Event::Acknowledged(id) if id == pending.message_id => {
                    let patience = self.config.transfers.exchange.max_transmit_wait();
                    pending.respond_by = Some(now.saturating_add(patience));
                }
                blockwise::Event::Response(response) if response.get_token() == pending.token => {
                    self.handle_response(&response, now);
                }
                blockwise::Event::Rejected(id) if id == pending.message_id => {
                    self.failed(Failure::Reset, now);
                }
                blockwise::Event::TimedOut(id) if id == pending.message_id => {
                    self.failed(Failure::TimedOut, now);
                }
                blockwise::Event::Failed(id, failure) if id == pending.message_id => {
                    self.failed(Failure::Transfer(failure), now);
                }
                _ => {}
            }
        }
    }

    fn handle_response(&mut self, response: &Packet, now: Duration) {
        let code = status(response.header.code);
        if code.counts_as(StatusCode::CHANGED) {
            self.begin(self.session(), Origin::Device, now);
            return;
        }
        if code == StatusCode::UNSUPPORTED_CONTENT_FORMAT {
            self.parameters.preferred_format = None;
        }
        let retry_after = retry_after(response);
        self.failed(Failure::Refused { code, retry_after }, now);
    }

    fn session(&self) -> Session {
        Session::new(
            self.account,
            self.config.version,
            self.parameters.preferred_format,
            Limits {
                size: self.config.max_configuration_size,
                values: self.config.max_values,
                stored: self.config.max_stored_size,
                servers: self.config.max_servers,
                only_configurable: self.config.only_configurable,
                #[cfg(feature = "access-control")]
                keep_rights: self.config.keep_rights,
                applies: !self.store_first,
            },
        )
    }

    fn begin(&mut self, session: Session, origin: Origin, now: Duration) {
        self.began_at = now;
        self.state = State::Configuring(session, self.unfinished_at(now));
        self.origin = origin;
        self.events.push_back(Event::Started);
    }

    /// Does what the bootstrap server asks while no bootstrap is under way, which starts one. A
    /// request that is refused does not, nor does a Bootstrap-Finish, with nothing to finish.
    fn handle_first(
        &mut self,
        request: &Packet,
        objects: &mut dyn Objects,
        now: Duration,
    ) -> Packet {
        let unauthorized = dispatch::response(ResponseType::Unauthorized);
        if !self.may_start(objects) {
            return unauthorized;
        }
        if now < self.starts.from {
            return dispatch::response(ResponseType::ServiceUnavailable);
        }
        let mut session = self.session();
        // The server may have been refused rights before it began with something else.
        #[cfg(feature = "access-control")]
        session.note_refused(Refused::seen(&self.transfers));
        let Answer::Done(response) = session.handle(request, objects) else {
            return unauthorized;
        };
        if status(response.header.code) < StatusCode::BAD_REQUEST {
            self.forget_refused();
            let origin = Origin::Server {
                waited_until: self.waits_until(),
            };
            self.begin(session, origin, now);
        }
        response
    }

    /// When the bootstrap has failed if nothing more comes after `now` (LwM2M 1.0, section
    /// 5.2.3.3, step 2: the later versions do not say what the time counts from).
    fn unfinished_at(&self, now: Duration) -> Duration {
        let lifetime = self.config.transfers.exchange.exchange_lifetime();
        now.saturating_add(lifetime).min(self.over_at())
    }

    /// When it has failed whatever still comes. A second start, after one that the server gave up on,
    /// has enough time too.
    fn over_at(&self) -> Duration {
        let lifetime = self.config.transfers.exchange.exchange_lifetime();
        self.began_at.saturating_add(lifetime.saturating_mul(2))
    }

    /// Ends a bootstrap whose time is over.
    fn end_if_over(&mut self, now: Duration) {
        if matches!(&self.state, State::Configuring(_, until) if *until <= now) {
            self.failed(Failure::Unfinished, now);
        }
    }

    fn handle_request(&mut self, request: &Packet, objects: &mut dyn Objects, now: Duration) {
        if self.first_change.is_some() {
            // It is to be done after that one.
            return self.transfers.ignore(request);
        }
        self.end_if_over(now);
        if !self.has_to_wait(request, objects, now) {
            return self.do_request(request, objects, now);
        }
        self.transfers.acknowledge(request);
        self.first_change = Some(request.clone());
        let unfinished_at = self.unfinished_at(now);
        if let State::Configuring(_, until) = &mut self.state {
            *until = unfinished_at;
        }
        #[cfg(feature = "access-control")]
        if let State::Configuring(session, _) = &mut self.state {
            session.note_refused(Refused::take(&mut self.transfers));
        }
    }

    /// Whether this may be the first change, while another server's request may still change what it
    /// goes by.
    fn has_to_wait(&self, request: &Packet, objects: &mut dyn Objects, now: Duration) -> bool {
        let is_change = matches!(
            request.header.code,
            MessageClass::Request(RequestType::Put | RequestType::Delete)
        );
        is_change
            && self.open_until.is_some_and(|until| until > now)
            && match &self.state {
                State::Configuring(session, _) => !session.has_changes(),
                State::Idle | State::Waiting(_) => {
                    self.may_start(objects) && now >= self.starts.from
                }
                State::Requesting(_) | State::Storing(_) => false,
            }
    }

    /// Does the first change once nothing keeps it waiting.
    fn change_if_free(&mut self, objects: &mut dyn Objects, now: Duration) {
        if self.open_until.is_none_or(|until| until <= now)
            && let Some(request) = self.first_change.take()
        {
            // The bootstrap server asked for that after this change. When this one begins the
            // bootstrap, what was refused before it counts as well, as nobody can tell them apart.
            #[cfg(feature = "access-control")]
            let refused = Refused::seen(&self.transfers);
            self.do_request(&request, objects, now);
            #[cfg(feature = "access-control")]
            if let State::Configuring(session, _) = &mut self.state {
                session.note_refused(refused);
            }
        }
    }

    fn refuse_first_change(&mut self) {
        if let Some(request) = self.first_change.take() {
            let response = dispatch::response(ResponseType::ServiceUnavailable);
            respond(&mut self.transfers, &request, response);
        }
    }

    /// Whether the bootstrap server may start a bootstrap by itself.
    fn may_start(&self, objects: &mut dyn Objects) -> bool {
        self.listens && first_account(objects) == Some(self.account)
    }

    fn do_request(&mut self, request: &Packet, objects: &mut dyn Objects, now: Duration) {
        // Before the request is done: it may be the one that asks for all rights again.
        #[cfg(feature = "access-control")]
        if let State::Configuring(session, _) = &mut self.state {
            session.note_refused(Refused::take(&mut self.transfers));
        }
        let unfinished_at = self.unfinished_at(now);
        let response = match &mut self.state {
            State::Configuring(session, until) => {
                *until = unfinished_at;
                match session.handle(request, objects) {
                    Answer::Done(response) => response,
                    Answer::Finished(Ok(outcome)) => {
                        let timeout = outcome.account_timeout;
                        let timeout = timeout.map(|seconds| Duration::from_secs(seconds.into()));
                        self.account_timeout = timeout;
                        self.events.push_back(Event::Finished {
                            changes: outcome.changes,
                            servers: outcome.servers,
                            account_timeout: timeout,
                        });
                        if self.store_first {
                            self.state = State::Storing(Some(request.clone()));
                            return;
                        }
                        self.succeeded(objects, now);
                        dispatch::response(ResponseType::Changed)
                    }
                    Answer::Finished(Err(inconsistency)) => {
                        self.events.push_back(Event::Inconsistent(inconsistency));
                        dispatch::response(ResponseType::NotAcceptable)
                    }
                }
            }
            // One that overtook the answer to the Bootstrap-Request is sent again.
            State::Requesting(_) | State::Storing(_) => return self.transfers.ignore(request),
            State::Idle | State::Waiting(_) => self.handle_first(request, objects, now),
        };
        respond(&mut self.transfers, request, response);
    }
}

/// The instance of the Security object (0) that is about the bootstrap server, if there is one.
pub fn first_account(objects: &mut dyn Objects) -> Option<u16> {
    let mut view = View {
        objects,
        changes: &Changes::default(),
    };
    view.bootstrap_accounts().first().copied()
}

/// Where that server is.
pub(crate) fn first_uri(objects: &mut dyn Objects) -> Option<String> {
    let account = first_account(objects)?;
    let mut view = View {
        objects,
        changes: &Changes::default(),
    };
    Some(view.uri(account).unwrap_or_default())
}

/// Has the errors noted that requests get, whether they come from here or from `transfers`.
#[cfg_attr(not(feature = "access-control"), expect(unused_mut))]
fn watched(mut transfers: Transfers) -> Transfers {
    #[cfg(feature = "access-control")]
    Refused::watch(&mut transfers);
    transfers
}

fn respond(transfers: &mut Transfers, request: &Packet, response: Packet) {
    // The others are a response that is not wanted any more, or too many messages that wait to be
    // acknowledged or were sent in a short time. Then the server gets none, as if this one were lost.
    if let Err(SendError::TooLarge) = transfers.respond(request, response) {
        let failed = dispatch::response(ResponseType::InternalServerError);
        let _ = transfers.respond(request, failed);
    }
}
