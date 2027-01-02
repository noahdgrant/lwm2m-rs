//! All the servers of a device: which to register with when, and when to bootstrap.
//!
//! An [`Endpoint`] has a [`Client`] for each server that the device has an account of, and a
//! [`Bootstrap`] when it needs one. It does what the specification sets for a device with several
//! servers (LwM2M Core 1.1, sections 6.1.4 and 6.2.1.1):
//!
//! - It registers with the servers that the objects have accounts of, and bootstraps when there are
//!   none.
//! - Servers with a Registration Priority Order (13) have their turn one after the other, the lowest
//!   first. The next has its turn when the one before is registered, or its first sequence of
//!   attempts has failed ([`Retry::count`]). With Registration Failure Block (15) it has to be
//!   registered. The servers with no order do not wait for any other.
//! - A server that has its turn is left alone for its Initial Registration Delay Timer (14) first,
//!   until it was registered with once since the last bootstrap that succeeded (LwM2M Core 1.1,
//!   appendix E.2). The endpoint does not know that after a restart, so the application says it:
//!   [`keep_registered`](Endpoint::keep_registered). If it does not, the accounts count as new, as
//!   those from the factory are (section 6.1.3.1), and the timer counts again.
//! - It bootstraps when all servers have failed, and when one has whose Bootstrap on Registration
//!   Failure (16) is true. A server has failed when all attempts have ([`Retry::sequence_count`]).
//!   Without that resource it is true from LwM2M 1.1 on. LwM2M 1.0 does not have it: a device that
//!   registers as 1.0 bootstraps when it can register with none of its servers (LwM2M 1.0.2, section
//!   5.2.4), unless the resource is there all the same.
//! - Such a server also makes it bootstrap when it refuses a Register with a code of class 4 (table
//!   E.2-2), and not only once all attempts have failed. 4.08 and 4.29 do not count, which say that
//!   the server cannot do it now.
//! - It also makes it bootstrap when it ends a DTLS handshake or session with an alert that says that
//!   the credentials are wrong ([`needs_credentials`]). The alerts after which the specification has
//!   the device try again change nothing: the attempts and their pauses are as after any failure
//!   (LwM2M Transport 1.1, section 5.2.9).
//! - It bootstraps when a server executes Bootstrap-Request Trigger
//!   ([`Server::can_bootstrap`](crate::objects::Server::can_bootstrap)).
//!
//! - With [`Config::listen`] it lets its bootstrap server start a bootstrap, as LwM2M 1.0 has it
//!   (LwM2M 1.0.2, sections 5.2.3.4 and 5.2.4). For that it keeps a connection to that server, but
//!   not before it has tried the accounts it has: one of its servers has to have accepted it, or all
//!   have to have failed. Without an account of a server it does so at once, also while it waits for
//!   the Client Hold Off Time.
//!
//! What the specification leaves open, it does so:
//!
//! - Of servers with the same order the one with the lower instance is first.
//! - A bootstrap that it starts by itself waits for [`Config::bootstrap_pause`] after the last one
//!   has ended, whoever started that and whether it succeeded or not. The wait doubles with each that
//!   it starts by itself, up to a day. It is short again once every server that was a reason for one
//!   has been registered with for an hour without a break, or has got another account by other means,
//!   such as a bootstrap that a server has triggered. That another server is registered with does
//!   not count, nor does the same account written once more. When such a bootstrap itself takes the
//!   account away, the wait is short again after two days. If there is no more reason to bootstrap
//!   by the time, it does not. If the bootstrap failed, the reason stays.
//! - Before a DTLS handshake is done anyone can forge an alert, so none is trusted
//!   ([`Endpoint::alert_received`]). By itself it changes no account. The accounts change only as the
//!   bootstrap server says, over a connection of its own. One that is not why anything ended, such as
//!   a warning, never has the device bootstrap: it is only noted ([`Endpoint::alert_noted`]).
//! - **Where the transport ends a handshake because of an alert, a forged one can keep the device
//!   from ever registering.** LwM2M 1.1 has it so (LwM2M Transport 1.1, section 5.2.9), and it is
//!   the default of `lwm2m-tokio` and `lwm2m-embassy` for a device of 1.1. Who can send datagrams
//!   to the device from the address of its server needs one for each handshake, and no server has
//!   to be away for it. The device goes on trying: each transmission of a Register begins another
//!   handshake. When the alert says that the credentials are wrong it also bootstraps, as often as
//!   the waits above allow, and the same can be done to that. With `outlast_alerts`, which both
//!   crates have, an alert does not end a handshake. What a forged one can still do then is have
//!   the device bootstrap before all attempts have failed, when the handshake runs out of time.
//!   Other forged messages can still make each handshake fail, which DTLS 1.2 cannot prevent.
//! - Such a bootstrap costs what any does. A server whose account it writes again starts from the
//!   beginning, so the next Register waits for the Initial Registration Delay Timer (14) that is
//!   written, however short the outage is. The device also registers anew with servers that
//!   work, when it writes their instance of the Security object. Each one that succeeds writes the
//!   flash, when the application stores what a bootstrap changes.
//! - The waits above hold for these bootstraps too, so while the server cannot be registered with
//!   there is soon one a day at most. But the wait is short again after an hour of registration.
//!   With outages at the worst times there can be some 40 a day, where without alerts there may be
//!   none. An application that has to spare its flash can set a longer [`Config::bootstrap_pause`],
//!   or Bootstrap on Registration Failure (16) to false.
//! - What a server triggers does not wait for that: it bootstraps at once. A trigger that comes while
//!   the device bootstraps by itself is met by that one, and one that comes while the bootstrap server
//!   has started one waits until it is over. **So by default a server can have the device bootstrap all the time**, and
//!   write its flash each time. Without DTLS so can anyone who forges that server's address.
//!   [`Config::limit_triggers`] is against that.
//! - It counts these waits in memory only, so they begin anew when the device restarts. See
//!   [`Config::bootstrap_pause`] for what that means for the flash.
//! - The attempts to register with a server are at least a second apart, also when the resources
//!   (18 and 19) say 0.
//! - When a bootstrap is done, all goes on as before with the servers whose accounts are the same:
//!   a registration stays, and a server that is tried again, or has failed, keeps its place in its
//!   attempts. Where an account is gone the device deregisters, and the server has no access to the
//!   objects any more. With all others it starts from the beginning. An account whose instance of
//!   the Security object was written is not the same: the device cannot tell whether the key is.
//!   One whose instance of the Server object was written is so only while it is registered with, or
//!   has disabled itself, and then the new values count from then on.
//! - A bootstrap that fails changes nothing.
//! - Without DTLS there is one limit for all that ask the same server
//!   ([`nstart`](lwm2m_core::exchange::Params::nstart)): two accounts whose URIs have the same host and
//!   port, a bootstrap server that is also a server, and what was there before a new
//!   [`start`](Endpoint::start) or a bootstrap. A request that the server did not acknowledge has the
//!   others wait until 247 seconds after it was first sent (RFC 7252, section 4.7). One that could
//!   not be sent has them wait until it is given up, after 93 seconds at most. The one goes first whose
//!   last request is the longest ago. It does not see that two names are of one address. Over DTLS
//!   each connection is a session of its own, where nothing can acknowledge a request of another
//!   (section 9.1.1), so none waits for another.
//! - Without DTLS at most 64 messages are outstanding to all servers together. With more servers than
//!   that which do not answer, the next request waits until one is acknowledged or does not count any
//!   more. The one goes first then too whose last request is the longest ago.
//! - While a bootstrap goes on that the bootstrap server has started, the requests of the other
//!   servers are dropped, as the specification has it (LwM2M 1.0.2, sections 5.4 and 5.5). They get
//!   answers again once it has ended, which is after 8 minutes at the latest, and after 4 when
//!   nothing more comes ([`Bootstrap::listen`]). In one that the device has asked for they do get
//!   answers, until the changes are being stored.
//! - Once such a bootstrap has finished, the next one that the endpoint starts by itself waits as
//!   after any other, and what a server has triggered is done with it. One that fails counts for
//!   nothing: what the endpoint was going to do it does then.
//! - The connection for that is made again when it has ended, or could not be made: after a second at
//!   first, and that doubles up to an hour until that server sends something.
//! - With `coaps` each bootstrap has a DTLS session of its own (LwM2M 1.0.2, section 5.2.5). So when
//!   one is done, or has failed, the endpoint closes the connection it went over, and makes another
//!   for the next that the bootstrap server starts. It does so too when that server has sent anything
//!   that began none, such as a request that the device has refused. While the device would answer
//!   every start with 5.03 it does not connect. Without DTLS the connection stays, as the server knows
//!   the device by its address.
//! - A server that has failed is tried again after [`Config::last_resort`], a day, whether another
//!   is registered with or not. So an outage does not lose a server for good. This goes beyond the
//!   specification, by which the device gives up on it. With `None` it does. It also does with a
//!   server whose Communication Sequence Delay Timer (19) has its greatest value: that asks for no
//!   other sequence (LwM2M Core 1.1, appendix E.2). Only a bootstrap that writes its account, or
//!   [`start`](Endpoint::start), begins again with it. When it also blocks those after it in the
//!   order (15), they wait until then too.
//!
//! It deletes the account of the bootstrap server when its time is over: the Bootstrap-Server Account
//! Timeout (12) of the Security object, after a bootstrap that has succeeded (LwM2M Core 1.1, section
//! 6.1.3.3). Without the resource, or with 0, the account stays. The device cannot bootstrap any more
//! after it, also when it can register with none of its servers.
//!
//! - The time begins again with each bootstrap that succeeds. One that is under way by then goes on
//!   to its end first, but not one that only waits for its next attempt.
//! - The application is told with [`Event::AccountPurged`], so that it can store that. If it does not,
//!   the account is there again after a restart, with its keys.
//! - The endpoint does not know how much of the time was over before a restart, nor whether the device
//!   was ever bootstrapped. When it has an account with a timeout, the whole time begins once a server
//!   has accepted a Register. So the account goes also then, unless the device restarts again before.
//!   For the time to go on over a restart, as the specification has it, the application stores when it
//!   is over, and after a restart says how much is left:
//!   [`keep_account_for`](Endpoint::keep_account_for).
//! - It goes also when the device has none of another server, unless
//!   [`keep_last_account`](bootstrap::Config::keep_last_account) is set.
//!
//! It takes the accounts from the objects when it starts and after each bootstrap. An application
//! that changes them by itself has to call [`start`](Endpoint::start) again. That, and
//! [`bootstrap`](Endpoint::bootstrap), do not wait for anything.
//!
//! An application can do all this by itself in place of it, with a [`Client`] for each server and
//! a [`Bootstrap`].
//!
//! ```
//! use core::time::Duration;
//!
//! use lwm2m_client::{
//!     bootstrap,
//!     endpoint::{Config, Endpoint, Event, Transmit},
//!     objects::{Credentials, Device, Security, SecurityAccount, Server},
//! };
//! use lwm2m_core::registration::Register;
//!
//! // From the factory: the bootstrap server, and no other.
//! let account = SecurityAccount::bootstrap("coap://bootstrap.example.com", Credentials::None);
//! let mut objects = (Security::new(account), Server::default(), Device::default());
//!
//! // Use the device's cryptographically secure source here.
//! let random = |bytes: &mut [u8]| bytes.fill(4);
//! let parameters = Register::new("my-device", 300);
//! let mut endpoint = Endpoint::new(parameters, Config::default(), random)?;
//!
//! let now = Duration::ZERO;
//! endpoint.start(&mut objects, now)?;
//! while let Some(event) = endpoint.poll_event() {
//!     if let Event::Bootstrap(bootstrap::Event::Finished { changes, .. }) = event {
//!         // Store the changes, and then say so.
//!         endpoint.stored(&changes, &mut objects, now)?;
//!     }
//! }
//! while let Some(transmit) = endpoint.poll_transmit(now) {
//!     match transmit {
//!         Transmit::Datagram(peer, datagram) => {
//!             // Send it over the connection for this peer. If there is none, make one to the server
//!             // in this instance of the Security object, and call `endpoint.connected`.
//!             let account = endpoint.security_instance(peer);
//! #           assert_eq!(account, Some(0));
//!         }
//!         Transmit::Connect(peer) => {
//!             // Make a connection in the same way, if there is none: that server may send first.
//!         }
//!         Transmit::Close(peer) => {
//!             // Close its connection.
//!         }
//!         _ => {}
//!     }
//! }
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```
//!
//! # Protections
//!
//! By default a server gets all that the specification gives it. Some of that can empty the battery of
//! the device, wear out its flash, or lock it out. [`Config::protected`] turns on all that this library
//! has against it and that breaks a rule of the specification.

#[cfg(test)]
mod tests;

use alloc::{
    collections::{BTreeSet, VecDeque},
    string::String,
    vec::Vec,
};
use core::{fmt, mem, time::Duration};

use lwm2m_core::{
    blockwise::{self, Admission, Transfers},
    bootstrap::BootstrapRequest,
    coap::Packet,
    data::{DataFormat, Node},
    exchange::{OpenMessage, Probing, SendError},
    path::Path,
    random::Random,
    registration::{ProtocolVersion, Register},
    status::StatusCode,
};

use crate::{
    Answer, Client, Error, Failure, Objects, RegistrationError, Retry, SendValuesError, ServerUri,
    Sleep, Ticket,
    bootstrap::{
        self, Bootstrap, Changes, NoAccount, ServerAccount, Starts, StoredError,
        view::{ACCOUNT_TIMEOUT, SECURITY, SERVER, View},
    },
    client::{is_register, missing_object, no_object},
    needs_credentials, object,
    objects::Device,
};

/// Resources of the Server object (LwM2M Core 1.1, table E.2-2).
const BOOTSTRAP_TRIGGER: u16 = 9;
const TLS_ALERT: u16 = 11;
const PRIORITY_ORDER: u16 = 13;
const INITIAL_DELAY: u16 = 14;
const FAILURE_BLOCK: u16 = 15;
const BOOTSTRAP_ON_FAILURE: u16 = 16;
const RETRY_COUNT: u16 = 17;
const RETRY_TIMER: u16 = 18;
const SEQUENCE_DELAY: u16 = 19;
const SEQUENCE_COUNT: u16 = 20;

/// For how long the last answer to the bootstrap server is sent again if it was lost. That server
/// sends its request again after at most 3 seconds (RFC 7252, section 4.8), and after twice that
/// the next time.
const LINGER: Duration = Duration::from_secs(5);

/// The least there is between two attempts, so that those that fail at once do not take all of the
/// processor and the battery.
const LEAST_PAUSE: Duration = Duration::from_secs(1);

/// How many messages may be outstanding to all servers together that are not over DTLS, unless NSTART
/// is more. None is forgotten that still counts. Past it a new one waits until the first of them ends,
/// which is at most 247 seconds after that was sent.
const MAX_OUTSTANDING: usize = 64;

/// How many connections stay open only because a request may still be acknowledged there.
const MAX_SPARE: usize = 16;

/// Of how many servers it is remembered that they do not respond. Past it, the one is forgotten that
/// another request may go to first.
const MAX_PROBED: usize = 64;

const HOUR: Duration = Duration::from_secs(60 * 60);
const DAY: Duration = Duration::from_secs(24 * 60 * 60);

/// How long after a bootstrap has taken away the account it was for that is no reason to wait any
/// more. It is longer than the longest wait, so that a bootstrap server that gives the device one
/// server after the other does not get there.
const FORGOTTEN: Duration = Duration::from_secs(2 * 24 * 60 * 60);

/// The most that a bootstrap waits which the device starts by itself.
const LONGEST_PAUSE: Duration = DAY;

/// How long the first bootstrap that a server triggers has the next wait, and the most that it does.
const TRIGGER_PAUSE: Duration = Duration::from_secs(60);
const LONGEST_TRIGGER_PAUSE: Duration = HOUR;

/// The most that the endpoint waits before it makes the connection again over which the bootstrap
/// server can start.
const LONGEST_LISTEN_PAUSE: Duration = HOUR;

/// For how long a server may not trigger any, until its next one counts as the first.
const QUIET: Duration = DAY;

/// For how long a server has to keep a registration until the device takes it that the
/// configuration works. A server that accepts, and then drops the device, does not get there.
const PROOF: Duration = HOUR;

/// How an [`Endpoint`] behaves. The default has the values the specifications give, where they do:
/// start from it, and set the fields that differ.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Config {
    /// Of the client of each server.
    ///
    /// As a bootstrap server can be one of the servers too, the smaller
    /// [`nstart`](lwm2m_core::exchange::Params::nstart) of this and of [`bootstrap`](Self::bootstrap)
    /// goes for all.
    ///
    /// Its [`retry`](crate::Config::retry) is for what the server's instance of the Server object
    /// does not say. Do not have it go on for ever: the endpoint only bootstraps once it ends. The
    /// [`server_instance`](crate::Config::server_instance) is not used, as each has its own.
    pub client: crate::Config,
    /// Of a bootstrap. Its [`retry`](bootstrap::Config::retry) should end too, as the servers may be
    /// there again before the bootstrap server is. The [`version`](bootstrap::Config::version) is
    /// not used: it is that of the [`Register`].
    pub bootstrap: bootstrap::Config,
    /// The format the device prefers to be configured in
    /// ([`BootstrapRequest::preferred_format`]). The default is none.
    pub preferred_format: Option<DataFormat>,
    /// How long after a bootstrap the next one waits that the endpoint starts by itself. It doubles
    /// with each, up to a day, as the [module](self) says. The default is 15 minutes, and less than
    /// a second counts as one.
    ///
    /// Each bootstrap that succeeds has the application store the configuration, so this also
    /// saves its flash. A device whose bootstrap server does not know it yet may so wait for a day.
    /// Have it call [`Endpoint::start`] or [`Endpoint::bootstrap`] when it is commissioned, which do
    /// not wait.
    ///
    /// The endpoint does not know of a bootstrap from before the device restarted. One that resets
    /// again and again, or loses its memory when it sleeps, may bootstrap and write its flash once
    /// after each start, for as long as one of its servers fails. The same goes for the waits after
    /// what a server triggers, with [`limit_triggers`](Self::limit_triggers). If that can happen, have the application count what it stores, and
    /// not start the endpoint at once when it is too often.
    pub bootstrap_pause: Duration,
    /// How long after a server has failed it all begins again for that server, unless a bootstrap
    /// changes its account. The default is a day, and less counts as one. No server is tried sooner
    /// than its Communication Sequence Delay Timer (19) says.
    ///
    /// Only this has a server tried again whose attempts are over. With `None` it is not, and neither
    /// is one where 19 has its greatest value, which asks for no other sequence (LwM2M Core 1.1,
    /// appendix E.2). When the device can register with no server, and the bootstrap server does not
    /// help, it is then lost until the application calls [`Endpoint::start`].
    ///
    /// A server that is still being tried has not failed. Each wait is twice as long as the one
    /// before ([`Retry::timer`]), so with a large [`Retry::count`] that can take years.
    pub last_resort: Option<Duration>,
    /// Whether the bootstrap server may configure the device without being asked, as LwM2M 1.0 has
    /// it: see the [module](self). The default is false.
    ///
    /// It needs a connection to that server all the time, and the server has to know the address
    /// that it comes from, such as from the last bootstrap. A device that sleeps does not hear it.
    /// A caller can also let that server make the connection when it needs one
    /// ([`Endpoint::listening`]), as `lwm2m-tokio` can. Then what follows of a connection that is idle
    /// does not hold.
    ///
    /// Nothing is sent over that connection while it is idle, so the device can become deaf without
    /// noticing: a NAT on the way forgets the address, often within minutes, or the bootstrap server
    /// restarts and has no DTLS session any more. It then hears that server again only after the next
    /// bootstrap that it asks for, or a new connection. Over DTLS the device makes a new session after
    /// each bootstrap, some seconds after it, as one is for a single bootstrap, and also when that server
    /// has sent anything else. Until a bootstrap begins, the wait for the next session doubles each time,
    /// from a second up to an hour, so that such a server costs the device about 12 handshakes in the
    /// first hour and then one an hour. After a bootstrap that this server has started there is none for as long as
    /// the device would refuse the next one. The connection then also
    /// holds one of the sessions that the bootstrap server has room for, all the time.
    ///
    /// Over plain `coap` anyone who can send from that server's address can configure the device, at
    /// any time. They can also start bootstraps that never finish. During each the other servers get
    /// no answers, and the device stays awake and does not begin a bootstrap of its own. Each ends
    /// after 8 minutes at most, and the waits between them are at least as long and grow to an hour,
    /// so the servers and the device's own bootstrap have their time. The true bootstrap server
    /// cannot start one during those waits either: it gets 5.03. But who can also finish one
    /// has the shorter waits, and writes the flash each time. Use `coaps` where that matters.
    pub listen: bool,
    /// Has the bootstraps wait that a server triggers (Bootstrap-Request Trigger, `/1/x/9`): for a minute
    /// after the last one that this server has triggered has ended, which doubles up to an hour. It is a
    /// minute again once the server has not triggered any for a day. A server that is new in the place of
    /// another waits as that one would. The default is false: the device bootstraps at once, as the
    /// specification has it (LwM2M Core 1.1, table E.2-2), or the one that it has begun is for that too.
    ///
    /// Each bootstrap may write the flash. So this is against a server that wears it out, and without
    /// DTLS against anyone who can forge the server's address.
    pub limit_triggers: bool,
}

impl Config {
    /// The same, with all that protects the device beyond what the specification has, and breaks one
    /// of its rules for that: [`limit_triggers`](Self::limit_triggers), and what
    /// [`crate::Config::protected`] and [`bootstrap::Config::protected`] turn on.
    ///
    /// ```
    /// use lwm2m_client::endpoint::Config;
    ///
    /// let config = Config::default().protected();
    /// assert!(config.limit_triggers && config.client.limit_updates);
    /// ```
    pub fn protected(mut self) -> Self {
        self.limit_triggers = true;
        self.client = self.client.protected();
        self.bootstrap = self.bootstrap.protected();
        self
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            client: crate::Config::default(),
            bootstrap: bootstrap::Config::default(),
            preferred_format: None,
            bootstrap_pause: Duration::from_secs(15 * 60),
            last_resort: Some(DAY),
            listen: false,
            limit_triggers: false,
        }
    }
}

/// Why an [`Endpoint`] does not start.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum StartError {
    /// The device has no account of a bootstrap server, nor one of any other server if that would
    /// do.
    NoAccount,
    /// The object with this ID is not there: the Server object (1) or the Device object (3), which
    /// have to be in each Register (LwM2M Core 1.1, section 6.2.1).
    NoObject(u16),
    /// The device has accounts of several servers, the bootstrap server not counted, and no Access
    /// Control object (2) among its objects, so that it can give them no rights. It can have only one then
    /// (LwM2M Core 1.1.1, section 8). The object need not have instances: `objects::AccessControl`, of the
    /// feature `access-control`, or one of the application.
    NeedsAccessControl,
}

impl From<NoAccount> for StartError {
    fn from(_: NoAccount) -> Self {
        Self::NoAccount
    }
}

impl fmt::Display for StartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NoAccount => "the device has no account for that",
            Self::NoObject(id) => no_object(*id),
            Self::NeedsAccessControl => {
                "the device has several servers, which takes an Access Control object (2)"
            }
        })
    }
}

impl core::error::Error for StartError {}

fn check_objects(objects: &mut dyn Objects) -> Result<(), StartError> {
    match missing_object(objects) {
        Some(id) => Err(StartError::NoObject(id)),
        None => Ok(()),
    }
}

/// What happened.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub enum Event {
    /// The client of a server says so.
    ///
    /// After an [`Event::RegisterFailed`](crate::Event::RegisterFailed) with no `retry_at` the
    /// endpoint goes on, as the [module](self) says. An
    /// [`Event::Executed`](crate::Event::Executed) of a resource of the Server object is done
    /// already.
    #[non_exhaustive]
    Server {
        /// The number the device knows the server by.
        short_server_id: u16,
        /// What the client says.
        event: crate::Event,
    },
    /// The bootstrap says so.
    ///
    /// After an [`Event::Finished`](bootstrap::Event::Finished) store the changes, and then call
    /// [`Endpoint::stored`] or [`Endpoint::not_stored`]: it waits for that.
    Bootstrap(bootstrap::Event),
    /// The time of the bootstrap server's account was over (LwM2M Core 1.1, section 6.1.3.3), and the
    /// objects do not have it any more. The [module](self) says when that is.
    ///
    /// No bootstrap is possible from now on. The application may set
    /// [`Server::can_bootstrap`](crate::objects::Server::can_bootstrap) to false.
    #[non_exhaustive]
    AccountPurged {
        /// What was deleted, for the application to store. The endpoint does not wait for that.
        changes: Changes,
    },
}

/// One connection of an [`Endpoint`]: to a server, or to the bootstrap server.
///
/// It is made anew when the account changes, so it always stands for the same server.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Peer {
    number: u32,
    short_server_id: Option<u16>,
}

impl Peer {
    /// The number the device knows the server by. `None` for the bootstrap server.
    pub fn short_server_id(self) -> Option<u16> {
        self.short_server_id
    }
}

impl<R: Random> Configuring<R> {
    /// Whether the bootstrap server can still start one when this is done.
    fn goes_on(&self) -> bool {
        self.listens && !self.is_outdated
    }

    /// When there has to be a connection although there is nothing to send.
    fn connect_at(&self, listening: &Listening) -> Option<Duration> {
        if !self.goes_on() || self.connected || !self.is_waiting() {
            return None;
        }
        // Before that the device refuses each start, and over DTLS a refused one uses up the session.
        let starts_from = if self.is_secure {
            self.bootstrap.starts_from()
        } else {
            Duration::ZERO
        };
        Some(listening.at.max(starts_from))
    }

    /// Whether nothing is under way, or only waits for its time.
    fn is_waiting(&self) -> bool {
        self.is_idle() && !self.bootstrap.has_first_change()
    }

    /// The same, also while the first change of the bootstrap server waits for the other servers.
    fn is_idle(&self) -> bool {
        !self.bootstrap.is_active() || self.bootstrap.waits_until().is_some()
    }

    /// Has the connection be replaced soon, when the server has used it up without a bootstrap.
    fn renew_if_used(&mut self, now: Duration) {
        if self.is_secure && self.goes_on() && self.is_waiting() {
            // The answer may have to be sent again. After a bootstrap there is `until` for that.
            let is_done = self.until.is_some();
            let renew_at = now.saturating_add(LINGER);
            self.renew_at = self.renew_at.or(Some(renew_at)).filter(|_| !is_done);
        }
    }

    /// Whether the device still has the account that this is for.
    fn has_account(&self, objects: &mut dyn Objects) -> bool {
        bootstrap::first_account(objects) == Some(self.bootstrap.account())
    }
}

/// What an [`Endpoint`] has its caller do with a connection.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Transmit {
    /// Send this datagram.
    ///
    /// When there is no connection yet, make one, and call [`Endpoint::connected`]. The datagram can
    /// be dropped then: what matters is sent again.
    Datagram(Peer, Vec<u8>),
    /// Make a connection, if there is none, and call [`Endpoint::connected`]. There is nothing to
    /// send yet: the bootstrap server may send first ([`Config::listen`]). When it cannot be made it
    /// is asked for again.
    Connect(Peer),
    /// Close the connection, if there is one. When there is something to send to the same peer later,
    /// make a new one, for which its address has to be looked up again.
    Close(Peer),
}

/// What the instance of the Server object says of when to register.
struct Settings {
    order: Option<u64>,
    delay: Duration,
    block: bool,
    bootstrap: bool,
    retry: Retry,
    /// The least there has to be between two sequences, if the server says so. `None` if there is to be
    /// no other.
    sequence_delay: Option<Duration>,
}

impl Settings {
    /// With the defaults of the specification (LwM2M Core 1.1, table 6.2.1.1.-1), or those of the
    /// client's `retry`, for what is not there.
    fn read(instance: u16, config: &Config, objects: &mut dyn Objects) -> Self {
        let mut retry = config.client.retry;
        // LwM2M 1.0 has the device bootstrap when all servers have failed (LwM2M 1.0.2, section 5.2.4).
        let bootstrap = config.bootstrap.version != ProtocolVersion::V1_0;
        let mut view = View {
            objects,
            changes: &Changes::default(),
        };
        let mut number = |resource| {
            let number = view.of_server(instance, resource)?;
            Some(u32::try_from(number).unwrap_or(u32::MAX))
        };
        let seconds = |seconds: u32| Duration::from_secs(seconds.into());
        let delay = number(INITIAL_DELAY).map_or(Duration::ZERO, seconds);
        retry.count = number(RETRY_COUNT).unwrap_or(retry.count);
        retry.timer = number(RETRY_TIMER).map_or(retry.timer, seconds);
        retry.sequence_count = number(SEQUENCE_COUNT).unwrap_or(retry.sequence_count);
        let sequence_delay = match number(SEQUENCE_DELAY) {
            // There is to be no other sequence (LwM2M Core 1.1, appendix E.2).
            Some(u32::MAX) => {
                retry.sequence_count = 1;
                None
            }
            Some(delay) => {
                retry.sequence_delay = seconds(delay);
                Some(retry.sequence_delay)
            }
            None => Some(Duration::ZERO),
        };
        Self {
            order: view.of_server(instance, PRIORITY_ORDER),
            delay,
            block: view.is_true(instance, FAILURE_BLOCK).unwrap_or(false),
            bootstrap: (view.is_true(instance, BOOTSTRAP_ON_FAILURE)).unwrap_or(bootstrap),
            retry: with_pauses(retry),
            sequence_delay,
        }
    }
}

impl Settings {
    /// When to begin again with a server that has failed at this time, if ever.
    fn again_at(&self, failed_at: Duration, last_resort: Option<Duration>) -> Option<Duration> {
        let pause = last_resort?.max(DAY).max(self.sequence_delay?);
        Some(failed_at.saturating_add(pause))
    }
}

/// Whatever else it says, there is a pause between two attempts.
fn with_pauses(mut retry: Retry) -> Retry {
    retry.timer = retry.timer.max(LEAST_PAUSE);
    retry.sequence_delay = retry.sequence_delay.max(LEAST_PAUSE);
    retry
}

/// How often there may be a bootstrap.
#[derive(Clone, Copy, Default)]
struct Limit {
    /// When the last one has ended.
    ended: Option<Duration>,
    /// How long the next one waits. Zero is for the shortest.
    pause: Duration,
}

impl Limit {
    /// Has the next one wait twice as long.
    fn double(&mut self, first: Duration, longest: Duration) {
        self.pause = match self.pause {
            Duration::ZERO => first,
            pause => pause.saturating_mul(2).min(longest).max(first),
        };
    }

    /// From when on there may be one.
    fn from(&self, first: Duration) -> Duration {
        let pause = self.pause.max(first);
        self.ended
            .map_or(Duration::ZERO, |ended| ended.saturating_add(pause))
    }
}

/// The bootstraps that one server triggers.
#[derive(Clone, Copy, Default)]
struct Triggers {
    limit: Limit,
    /// When it did so last, also when that came to nothing.
    last: Option<Duration>,
}

impl Triggers {
    fn note(&mut self, now: Duration) {
        if self
            .last
            .is_some_and(|last| last.saturating_add(QUIET) <= now)
        {
            // The last one may have ended just now, if it took that long to store.
            self.limit.pause = Duration::ZERO;
        }
        self.last = Some(now);
    }
}

/// What the limits go by of a server, for when there is another [`Server`] for it.
struct Record {
    account: ServerAccount,
    is_blamed: bool,
    triggers: Triggers,
    has_asked: bool,
}

/// How far the registration with a server is.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    /// It does not have its turn yet.
    Waiting,
    /// It has its turn, and the first Register is at this time.
    Delayed(Duration),
    /// The client registers, and the servers after it wait for what comes of that.
    Trying,
    /// The servers after it can go on. The client is registered, or tries again.
    Settled,
    /// All attempts have failed, the last one at this time.
    Failed(Duration),
}

struct Server<R> {
    peer: Peer,
    account: ServerAccount,
    client: Client<R>,
    settings: Settings,
    stage: Stage,
    /// How many attempts have failed in a row.
    failures: u32,
    /// Whether all attempts have failed, and it was not registered with since.
    has_failed: bool,
    /// Whether it was registered with since this was made for its account.
    was_registered: bool,
    /// Whether it has failed or refused, and there was no bootstrap since that could have helped.
    needs_help: bool,
    /// Whether the endpoint has bootstrapped for it by itself, and nothing says since that it works.
    is_blamed: bool,
    /// Since when it is registered with without a break.
    accepted_at: Option<Duration>,
    triggers: Triggers,
    /// Whether it has triggered a bootstrap that has not begun.
    is_asking: bool,
    /// Whether it has triggered the last one that has begun.
    has_asked: bool,
    /// The last DTLS alert, until the Server object has it.
    alert: Option<u8>,
    connected: bool,
    /// Whether to close the connection once all is sent.
    close: bool,
    /// When it last sent a request, as [`Endpoint::requests`] counts.
    asked: u64,
    last_register: Option<LastRegister>,
    /// Whether another account of the same server has sent a Register since that one.
    has_older_register: bool,
}

/// The last Register of a client that has left the device.
struct LastRegister {
    /// Its message ID and its token. After a new connection the ID may be the same.
    id: (u16, Vec<u8>),
    /// Whether it has left only once.
    is_first: bool,
}

/// A connection that the device is done with, but for a request that the server has not acknowledged.
/// That is sent again until it is, as until then others wait that ask the same server (RFC 7252,
/// section 4.7).
struct Unheard {
    peer: Peer,
    /// Where the server is: see [`place`].
    place: String,
    transfers: Transfers,
}

struct Configuring<R> {
    peer: Peer,
    /// Where the bootstrap server is.
    uri: String,
    /// Whether the endpoint has begun it by itself, and for no server that has asked.
    is_own: bool,
    bootstrap: Bootstrap<R>,
    connected: bool,
    /// Whether the bootstrap server may start one over this connection.
    listens: bool,
    /// Whether the bootstrap server has started the one that is under way.
    is_by_server: bool,
    /// Until when the last answer may have to be sent again, once it is done.
    until: Option<Duration>,
    /// Whether the account of the bootstrap server is another since, so that the connection is of no
    /// use after that.
    is_outdated: bool,
    /// Whether the connection has a security context, of which each bootstrap needs its own (LwM2M
    /// 1.0.2, section 5.2.5).
    is_secure: bool,
    /// When to make another connection in place of this one, in which the server has sent something
    /// that began no bootstrap.
    renew_at: Option<Duration>,
    /// When it last sent a request, as [`Endpoint::requests`] counts.
    asked: u64,
}

/// An account of a bootstrap server that may not stay.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Timed {
    /// The instance of the Security object.
    instance: u16,
    /// For how many seconds it may be kept.
    timeout: u32,
}

impl Timed {
    fn find(objects: &mut dyn Objects) -> Option<Self> {
        let instance = bootstrap::first_account(objects)?;
        let mut view = View {
            objects,
            changes: &Changes::default(),
        };
        let timeout = view.seconds(instance, ACCOUNT_TIMEOUT)?;
        Some(Self { instance, timeout })
    }
}

/// When to make the connection over which the bootstrap server can start.
#[derive(Clone, Copy, Default)]
struct Listening {
    /// Whether the device has tried the accounts that it had when it was started.
    has_tried: bool,
    /// Whether there is no account of a bootstrap server.
    has_nobody: bool,
    /// When to ask for it next, unless it is there.
    at: Duration,
    pause: Duration,
    /// When that server may start, while there is no bootstrap that knows it.
    starts: Starts,
}

impl Listening {
    /// Puts off the next connection, as there is none now.
    fn wait(&mut self, now: Duration) {
        self.at = now.saturating_add(self.pause.max(LEAST_PAUSE));
    }

    /// Takes note that one is asked for.
    fn ask(&mut self, now: Duration) {
        self.wait(now);
        self.pause = (self.pause.saturating_mul(2)).clamp(LEAST_PAUSE, LONGEST_LISTEN_PAUSE);
    }
}

/// The clients of all servers of a device, and its bootstrap: see the [module](self).
///
/// It is a state machine, as a [`Client`] is, with a connection to each [`Peer`]. The caller lends
/// it the objects, gives it each datagram, what becomes of the connections and the time, and after
/// each call takes what it has to give until there is no more:
///
/// - [`poll_event`](Self::poll_event), what happened. Take these first: a
///   [bootstrap](bootstrap::Event::Finished) has to be stored before the next datagram is sent,
/// - [`poll_transmit`](Self::poll_transmit), what to send, and which connections to close,
/// - [`poll_timeout`](Self::poll_timeout), when to call
///   [`handle_timeout`](Self::handle_timeout).
///
/// The Security object has to be among the objects, and says who the servers are. So have the Server
/// and the Device object, without which it does not [`start`](Self::start). What one server changes,
/// the clients of the others are told.
///
/// Each client has a clone of `R`. All clones have to draw from the same source. A generator that is
/// copied with its state would give each server the same tokens, and so let one guess those of
/// another.
pub struct Endpoint<R> {
    parameters: Register,
    config: Config,
    random: R,
    /// In the order they register in.
    servers: Vec<Server<R>>,
    /// Those that are only there to deregister. They have no access to the objects.
    leaving: Vec<Server<R>>,
    bootstrap: Option<Configuring<R>>,
    listening: Listening,
    /// The account of the bootstrap server that has to go, and when.
    purge: Option<(Timed, Duration)>,
    /// The servers that were registered with since the last bootstrap that succeeded, by their Short
    /// Server IDs.
    registered: BTreeSet<u16>,
    /// Whether the application wants one after that which the bootstrap server has started, unless
    /// that finishes.
    is_wanted: bool,
    /// Of the bootstraps that the endpoint starts by itself.
    bootstraps: Limit,
    /// Until when the wait stays long because one of them took away the account it was for.
    is_wary_until: Option<Duration>,
    /// Of the servers that there were when the application had the device deregister.
    past: Vec<Record>,
    /// Whether to bootstrap when there is no server.
    is_started: bool,
    next_peer: u32,
    closed: Closed,
    /// The connections on which one may still be acknowledged. At most [`MAX_SPARE`].
    unheard: Vec<Unheard>,
    /// How many requests the clients and the bootstrap have sent, or could not.
    requests: u64,
    /// The connections to close now.
    closing: VecDeque<Peer>,
    events: VecDeque<Event>,
}

impl<R: Random + Clone> Endpoint<R> {
    /// It does nothing until [`start`](Self::start) is called. An error says that the parameters
    /// cannot be sent.
    ///
    /// The lifetime of each registration is that in the Server object, and not the one here.
    pub fn new(parameters: Register, config: Config, random: R) -> Result<Self, RegistrationError> {
        let mut longest = parameters.clone();
        longest.lifetime = u32::MAX;
        Client::with_any(
            longest,
            &mut no_objects(),
            config.client.clone(),
            random.clone(),
        )?;
        let mut endpoint = Self {
            parameters,
            config,
            random,
            servers: Vec::new(),
            leaving: Vec::new(),
            bootstrap: None,
            listening: Listening::default(),
            purge: None,
            registered: BTreeSet::new(),
            is_wanted: false,
            bootstraps: Limit::default(),
            is_wary_until: None,
            past: Vec::new(),
            is_started: false,
            next_peer: 0,
            closed: Closed::default(),
            unheard: Vec::new(),
            requests: 0,
            closing: VecDeque::new(),
            events: VecDeque::new(),
        };
        let clients = &mut endpoint.config.client.transfers.exchange.nstart;
        let bootstrap = &mut endpoint.config.bootstrap.transfers.exchange.nstart;
        *clients = (*clients).min(*bootstrap);
        *bootstrap = *clients;
        let (version, parameters) = (endpoint.parameters.version, &endpoint.parameters);
        let binding = parameters.bindings.write(version, parameters.queue_mode);
        endpoint.config.bootstrap.version = version;
        endpoint.config.bootstrap.binding = binding.ok();
        endpoint.config.bootstrap.retry = with_pauses(endpoint.config.bootstrap.retry);
        (endpoint.bootstrap_request()).write(&mut Packet::new(), endpoint.parameters.version)?;
        Ok(endpoint)
    }

    /// Fills this from the source of randomness that it was made with, such as for the handshake of
    /// the connection it is used on.
    pub fn fill_random(&mut self, bytes: &mut [u8]) {
        self.random.fill(bytes);
    }

    /// Registers with the servers that the objects have accounts of, in their order, or bootstraps
    /// when there are none. From then on it goes on by itself.
    ///
    /// Whatever was under way ends. The servers are not told that a registration ends, as a new one
    /// takes its place: call [`deregister`](Self::deregister) before when that is not so. A Register
    /// that a server has not acknowledged is not sent again when the device has no account of that
    /// server any more. One that did arrive has it hold a registration until the lifetime ends.
    ///
    /// The first bootstrap does not wait. Those after it do as if this had not been called, but for
    /// servers that the application has given another number, address or instance.
    ///
    /// It is an error when the device has no account of any server, nor of a bootstrap server. So it is
    /// when it has several servers and no Access Control object ([`StartError::NeedsAccessControl`]), and
    /// when the Server (1) or the Device object (3) is not among the objects, and then nothing has changed. The Server object need not have instances before a bootstrap.
    pub fn start(&mut self, objects: &mut dyn Objects, now: Duration) -> Result<(), StartError> {
        check_objects(objects)?;
        let accounts = bootstrap::servers(objects);
        if accounts.len() > 1 && !bootstrap::can_have_several(objects) {
            return Err(StartError::NeedsAccessControl);
        }
        self.tell(objects);
        self.forgive(now);
        self.stop(now);
        self.listening = Listening {
            starts: self.listening.starts,
            ..Listening::default()
        };
        let timed = Timed::find(objects);
        self.purge = self.purge.filter(|(account, _)| Some(*account) == timed);
        let known = self.records();
        let before = mem::take(&mut self.servers);
        for account in accounts {
            let id = account.short_server_id;
            let same = (known.iter()).find(|known| known.account.short_server_id == id);
            let is_blamed = same.is_some_and(|same| same.is_blamed && same.account == account);
            let triggers = same.map_or_else(Triggers::default, |same| same.triggers);
            let has_asked = same.is_some_and(|same| same.has_asked);
            self.add(account, is_blamed, triggers, objects);
            // The bootstrap that it is for may still be stored.
            for server in &mut self.servers {
                server.has_asked |= has_asked && server.account.short_server_id == id;
            }
        }
        for server in before.into_iter().chain(mem::take(&mut self.leaving)) {
            self.discard(server, objects, now);
        }
        // Also when there is nothing to start.
        self.give_up_registers(now);
        if self.servers.is_empty() {
            self.start_bootstrap(objects, now)?;
            // It goes on by itself with this one if it fails.
            if let Some(configuring) = &mut self.bootstrap {
                configuring.is_own = true;
            }
        }
        self.is_started = true;
        self.process(objects, now);
        Ok(())
    }

    fn tell(&self, objects: &mut dyn Objects) {
        let config = &self.config.bootstrap;
        object::tell(objects, config.version, config.binding.as_deref());
    }

    /// Bootstraps now, while the registrations stay as they are, however short ago the last one was.
    /// Does nothing when a bootstrap is under way, or waits to be tried again. When the bootstrap
    /// server has started the one that is under way, this one begins if that fails. The errors are
    /// those of [`start`](Self::start).
    ///
    /// After [`deregister`](Self::deregister) there are no registrations. It then goes on with the
    /// servers that the bootstrap leaves. If none succeeds until the account of the bootstrap server is
    /// deleted, it registers with those that there are.
    pub fn bootstrap(
        &mut self,
        objects: &mut dyn Objects,
        now: Duration,
    ) -> Result<(), StartError> {
        check_objects(objects)?;
        self.forgive(now);
        self.start_bootstrap(objects, now)?;
        self.is_wanted = self.is_configured_by_server();
        self.is_started = true;
        self.process(objects, now);
        Ok(())
    }

    /// Ends all registrations, and does nothing more until [`start`](Self::start) or
    /// [`bootstrap`](Self::bootstrap) is called, but delete the account of the bootstrap server when its
    /// time is over. There is an [`Event::Deregistered`](crate::Event::Deregistered) or
    /// [`Event::DeregisterFailed`](crate::Event::DeregisterFailed) of each server that it has a
    /// registration with, and a connection to. [`is_active`](Self::is_active) says when all is done.
    ///
    /// With a server that does not answer that is at most 93 seconds from now by default. It is up to
    /// 247 seconds later when a request to that server was not acknowledged before: see
    /// [`Client::deregister`]. Accounts that have the same server send their De-registers one after the
    /// other. When that server does not answer the first, the others can fail without having been sent.
    pub fn deregister(&mut self, objects: &mut dyn Objects, now: Duration) {
        self.forgive(now);
        self.stop(now);
        self.past = self.records();
        for server in mem::take(&mut self.servers) {
            self.leave(server, objects, now);
        }
        self.process(objects, now);
    }

    /// Says that the changes of a bootstrap are stored
    /// ([`Event::Finished`](bootstrap::Event::Finished)). The objects get all of them, the bootstrap
    /// server its answer, and it goes on with the servers there are then.
    ///
    /// Until this or [`not_stored`](Self::not_stored) is called the objects are as they were, and
    /// the bootstrap waits, whatever becomes of the connections. So that no server changes the
    /// objects meanwhile, all datagrams that come are dropped: the servers send them again.
    ///
    /// When the bootstrap server has opened the device to every server, the Access Control object has
    /// no instances after this, also not one that came with something an object made meanwhile. Store
    /// that it has none, if one was stored.
    ///
    /// It is an error when the objects do not take the changes. That is so when the application has
    /// changed their instances meanwhile, which it should not, and **when one of its own objects refuses
    /// what the bootstrap server has written**, which it can say only now ([`Object`](crate::Object#bootstrap)).
    /// Then the bootstrap has failed ([`Failure::NotTaken`](bootstrap::Failure::NotTaken)), and the
    /// bootstrap server is told that it is refused. It cannot correct that with another
    /// Bootstrap-Finish, as this bootstrap is over. The objects have none of the changes, but for what
    /// those of the application have done before one refused. The servers are told of that. **The storage
    /// has all of them, and the device would use these accounts after a restart. So store the objects as
    /// they are.** It is [`StoredError::NotWaiting`] when no bootstrap waits for this, also when
    /// this was called before.
    pub fn stored(
        &mut self,
        changes: &Changes,
        objects: &mut dyn Objects,
        now: Duration,
    ) -> Result<(), StoredError> {
        let configuring = self.bootstrap.as_mut().ok_or(StoredError::NotWaiting)?;
        let stored = configuring.bootstrap.stored(changes, objects, now);
        if stored.is_ok() {
            let account = configuring.bootstrap.account();
            if (changes.of(SECURITY)).is_some_and(|instances| instances.contains_key(&account)) {
                configuring.is_outdated = true;
                configuring.bootstrap.stop_listening();
            }
            self.listening.has_nobody = false;
            // The time begins again, and so does the delay before the first Register.
            self.purge = None;
            self.registered.clear();
            configuring.until = Some(now.saturating_add(LINGER));
            let is_by_server = mem::take(&mut configuring.is_by_server);
            configuring.is_own &= !is_by_server;
            let is_own = configuring.is_own;
            if is_by_server {
                // This is what those that ask want too.
                self.is_wanted = false;
                for server in &mut self.servers {
                    server.has_asked |= mem::take(&mut server.is_asking);
                }
            }
            self.has_bootstrapped(now);
            self.time_account(objects, now);
            if self.is_started {
                let accounts = bootstrap::servers(objects);
                self.configured(changes, &accounts, is_own, objects, now);
            }
            self.forget_asked();
        } else if let Err(StoredError::NotTaken(_)) = stored {
            // What objects of the application did before one refused stays.
            for server in &mut self.servers {
                server.client.configured(changes, objects, now);
            }
        }
        self.process(objects, now);
        stored
    }

    /// Says that the changes of a bootstrap could not be stored. The objects stay as they are, and
    /// the bootstrap has failed ([`Failure::NotStored`](bootstrap::Failure::NotStored)): it is tried
    /// again as its [`retry`](bootstrap::Config::retry) says. It does nothing unless that is waited
    /// for: see [`stored`](Self::stored).
    pub fn not_stored(&mut self, objects: &mut dyn Objects, now: Duration) {
        if let Some(configuring) = &mut self.bootstrap {
            configuring.bootstrap.not_stored(now);
        }
        self.process(objects, now);
    }

    /// Ends it for good, when the objects go on without it. The servers are not told, but the objects
    /// are of what does not come any more ([`Client::close`]).
    pub fn close(mut self, objects: &mut dyn Objects) {
        // Those that it is leaving do not have the objects any more.
        for server in &mut self.servers {
            server.client.let_go(objects);
        }
    }

    /// Whether it has a server to register or to deregister with, or to bootstrap from.
    pub fn is_active(&self) -> bool {
        self.is_started || !self.leaving.is_empty() || self.bootstrap.is_some()
    }

    /// The servers that it registers with, in their order. Those without one are the first.
    pub fn servers(&self) -> impl Iterator<Item = &ServerAccount> {
        self.servers.iter().map(|server| &server.account)
    }

    /// The client of a server, such as to ask whether it is registered.
    pub fn client(&self, short_server_id: u16) -> Option<&Client<R>> {
        let mut servers = self.servers.iter();
        let server = servers.find(|server| server.account.short_server_id == short_server_id)?;
        Some(&server.client)
    }

    /// The instance of the Security object that says where this peer is, and with what credentials
    /// to connect to it. `None` when no connection is to be made any more.
    pub fn security_instance(&self, peer: Peer) -> Option<u16> {
        if let Some(configuring) = &self.bootstrap
            && configuring.peer == peer
        {
            let account = configuring.bootstrap.account();
            let is_wanted = configuring.until.is_none() || configuring.goes_on();
            return is_wanted.then_some(account);
        }
        let server = self.servers.iter().find(|server| server.peer == peer)?;
        Some(server.account.security_instance)
    }

    /// The peers that there are connections to, as the caller has told it.
    pub fn peers(&self) -> impl Iterator<Item = Peer> {
        let servers = self.servers.iter().chain(&self.leaving);
        let servers = servers.filter(|server| server.connected);
        let bootstrap = self.bootstrap.iter().filter(|it| it.connected);
        (servers.map(|server| server.peer))
            .chain(bootstrap.map(|it| it.peer))
            .chain(self.unheard.iter().map(|it| it.peer))
    }

    /// Whether the device is done with this peer, and the connection is only there as the server may
    /// still acknowledge a request. Another that asks the same server waits until then, or for as
    /// long as that request counts ([`nstart`](lwm2m_core::exchange::Params::nstart)).
    ///
    /// Without room for another connection, end this one and call
    /// [`disconnected`](Self::disconnected).
    pub fn is_spare(&self, peer: Peer) -> bool {
        self.unheard.iter().any(|it| it.peer == peer)
    }

    /// Whether the connection to this peer is only there so that the bootstrap server can start
    /// ([`Config::listen`]).
    pub fn is_listening(&self, peer: Peer) -> bool {
        let mut configuring = self.bootstrap.iter();
        configuring.any(|it| it.peer == peer && it.listens && it.is_idle())
    }

    /// The bootstrap server, while that may start a bootstrap ([`Config::listen`]). It is for a caller
    /// that lets that server make the connection: one that it makes at another time is of no use.
    pub fn listening(&self) -> Option<Peer> {
        let mut configuring = self.bootstrap.iter();
        let found = configuring.find(|it| it.goes_on() && it.is_waiting());
        found.map(|it| it.peer)
    }

    /// Whether a request is outstanding that has left the device for the server of this peer
    /// ([`Client::has_outstanding`]), also on another connection.
    pub fn has_outstanding(&self, peer: Peer, now: Duration) -> bool {
        let mut all = self.all_transfers();
        let Some((_, uri, transfers)) = all.find(|(of, ..)| *of == peer) else {
            return false;
        };
        let here = place(uri);
        let everywhere = self.everywhere();
        let mut others = (everywhere.iter()).filter(|(of, ..)| *of != Some(peer));
        transfers.requests_until().any(|until| until > now)
            || others.any(|(_, at, open)| {
                let until = open.for_others().and_then(|open| open.until());
                Some(at) == here.as_ref() && until.is_some_and(|until| until > now)
            })
    }

    /// Tells it that a datagram that [`poll_transmit`](Self::poll_transmit) has just given for this peer
    /// could not be sent ([`Client::not_sent`]). It knows that by itself of a peer that there is no
    /// connection to.
    pub fn not_sent(&mut self, peer: Peer, datagram: &[u8]) {
        let mut all = self.all_transfers_mut();
        if let Some((_, _, transfers)) = all.find(|(of, ..)| *of == peer) {
            transfers.not_sent(datagram);
        }
        drop(all);
        // When nothing of it has left the device, the next transmission is the first.
        if let Ok(packet) = Packet::from_bytes(datagram)
            && let Some(server) = self.server(peer)
        {
            let (id, token) = (packet.header.message_id, packet.get_token());
            let is_it = |last: &LastRegister| last.id.0 == id && last.id.1 == token;
            (server.last_register).take_if(|last| last.is_first && is_it(last));
        }
    }

    /// All the messages there are: with whom, the URI of the server, and the messages.
    fn all_transfers(&self) -> impl Iterator<Item = (Peer, &str, &Transfers)> {
        let servers = self.servers.iter().chain(&self.leaving);
        let servers = servers.map(|it| (it.peer, it.account.uri.as_str(), it.client.transfers()));
        let bootstrap = self.bootstrap.iter();
        let bootstrap = bootstrap.map(|it| (it.peer, it.uri.as_str(), it.bootstrap.transfers()));
        let unheard = self.unheard.iter();
        let unheard = unheard.map(|it| (it.peer, it.place.as_str(), &it.transfers));
        servers.chain(bootstrap).chain(unheard)
    }

    fn all_transfers_mut(&mut self) -> impl Iterator<Item = (Peer, &str, &mut Transfers)> {
        let servers = self.servers.iter_mut().chain(&mut self.leaving);
        let servers =
            servers.map(|it| (it.peer, it.account.uri.as_str(), it.client.transfers_mut()));
        let bootstrap = self.bootstrap.iter_mut();
        let bootstrap =
            bootstrap.map(|it| (it.peer, it.uri.as_str(), it.bootstrap.transfers_mut()));
        let unheard = self.unheard.iter_mut();
        let unheard = unheard.map(|it| (it.peer, it.place.as_str(), &mut it.transfers));
        servers.chain(bootstrap).chain(unheard)
    }

    /// All that others may have to wait for, but over DTLS: with whom unless that connection is closed,
    /// and the [`place`] of the server.
    fn everywhere(&self) -> Vec<(Option<Peer>, String, OpenMessage)> {
        let params = &self.config.client.transfers.exchange;
        let closed = self.closed.outstanding.iter();
        let mut all: Vec<_> = closed
            .map(|(place, until)| (None, place.clone(), OpenMessage::request(*until, params)))
            .collect();
        for (peer, uri, transfers) in self.all_transfers() {
            let mut open = transfers.open_messages().peekable();
            if open.peek().is_some()
                && let Some(place) = place(uri)
            {
                all.extend(open.map(|one| (Some(peer), place.clone(), one)));
            }
        }
        all
    }

    /// Tells each client what is outstanding on the other connections to its server, for all of which
    /// there is one limit (RFC 7252, section 4.7, and RFC 7641, section 4.5.1). When there is no room for
    /// more in all, that is what is outstanding to any server, so that a new message waits for the first
    /// that ends.
    fn share(&mut self, now: Duration) {
        (self.closed.outstanding).retain(|(_, until)| *until > now);
        self.share_probing(now);
        let all = self.everywhere();
        let nstart = self.config.client.transfers.exchange.nstart;
        let outstanding = all.iter().filter_map(|(.., open)| open.for_others());
        let is_full = outstanding.count() >= nstart.max(MAX_OUTSTANDING);
        for (peer, uri, transfers) in self.all_transfers_mut() {
            let mut elsewhere = Vec::new();
            if !all.is_empty()
                && let Some(here) = place(uri)
            {
                let others = all.iter().filter(|(of, ..)| *of != Some(peer));
                elsewhere.extend(others.filter_map(|(_, at, open)| match *at == here {
                    true => Some(*open),
                    false => open.for_others().filter(|_| is_full),
                }));
            }
            transfers.set_elsewhere(elsewhere);
        }
    }

    /// Tells each client what the others know of whether its server responds. It is one server, also on
    /// another connection or for another account (RFC 7252, section 4.7). So it is in another DTLS session,
    /// though no acknowledgement of this one can come there.
    fn share_probing(&mut self, now: Duration) {
        let mut closed = mem::take(&mut self.closed);
        for (_, uri, transfers) in self.all_transfers() {
            if transfers.probing() != Probing::default() {
                closed.note_probing(server_at(uri), transfers.probing());
            }
        }
        if !closed.probing.is_empty() {
            for (_, uri, transfers) in self.all_transfers_mut() {
                let here = server_at(uri);
                let known = closed.probing.iter().find(|(at, _)| *at == here);
                if let Some((_, probing)) = known {
                    transfers.set_probing(*probing);
                }
            }
        }
        // Only now, as one that has just responded has nothing that counts, which is new to the others.
        (closed.probing).retain(|(_, probing)| !probing.is_over(now));
        self.closed = closed;
    }

    /// Tells it that there is a new connection to this peer. When there is one already, that is over,
    /// and the device has another address: no request over the one before to this peer is outstanding any
    /// more, nor over those to its server that have ended. So do not call it then for a socket that has
    /// the same address ([`has_outstanding`](Self::has_outstanding)).
    ///
    /// When a device has another address, call this for each of its [`peers`](Self::peers), also for the
    /// [spare](Self::is_spare) ones, which get no other connection by that. The first connection to a
    /// new peer, such as after a [`start`](Self::start), does not say that the device has moved. So a
    /// request over a spare one to the same server goes on counting, up to 247 seconds after it was
    /// first sent, until this is called for that one too: from the same address the server can still
    /// acknowledge it, and only [`nstart`](lwm2m_core::exchange::Params::nstart) may be outstanding (RFC
    /// 7252, sections 4.4 and 4.7).
    pub fn connected(&mut self, peer: Peer, objects: &mut dyn Objects, now: Duration) {
        let mut all = self.all_transfers();
        let place = all.find_map(|(of, uri, _)| place(uri).filter(|_| of == peer));
        drop(all);
        let is_spare = self.is_spare(peer);
        let was_connected = if let Some(server) = self.server(peer) {
            let was_connected = mem::replace(&mut server.connected, true);
            server.client.reconnected(now);
            was_connected
        } else if let Some(configuring) = self.configuring(peer) {
            let was_connected = mem::replace(&mut configuring.connected, true);
            configuring.renew_at = None;
            configuring.bootstrap.reconnected(now);
            // The last answer went over the one before, and this one is for the next bootstrap.
            if self.waits_on(objects)
                && let Some(configuring) = &mut self.bootstrap
            {
                configuring.until = None;
            }
            was_connected
        } else {
            is_spare
        };
        if is_spare {
            // Nothing can acknowledge its requests now.
            self.unheard.retain(|it| it.peer != peer);
            self.closing.push_back(peer);
        } else if self.security_instance(peer).is_some() {
            // That was the one before.
            self.closing.retain(|it| *it != peer);
        }
        if was_connected {
            (self.closed.outstanding).retain(|(at, _)| Some(at) != place.as_ref());
        }
        self.process(objects, now);
    }

    /// Tells it that the device has another address, such as when the application says so. No request
    /// over a connection that is closed by now is outstanding any more, as nothing can acknowledge it
    /// (RFC 7252, section 4.4).
    ///
    /// Then call [`connected`](Self::connected) for each of its [`peers`](Self::peers), once there is a
    /// new connection. That alone does this only for the server of that peer, and there is no peer to
    /// call it for while the device waits for its next attempt.
    pub fn moved(&mut self, now: Duration) {
        self.closed.outstanding.clear();
        self.share(now);
    }

    /// Tells it that the connection to this peer has ended, or that one could not be made
    /// ([`Client::disconnected`]).
    ///
    /// One that could not be made is asked for again with the next transmission of the message that
    /// it was for.
    ///
    /// Of a [spare](Self::is_spare) one the requests still count, as no new connection says that the
    /// device has another address. If it has, call [`connected`](Self::connected) in place of this.
    pub fn disconnected(&mut self, peer: Peer, objects: &mut dyn Objects, now: Duration) {
        if let Some(server) = self.server(peer) {
            // A server cannot reach a client that is registered without one.
            if mem::take(&mut server.connected) || server.client.is_registered() {
                server.client.disconnected(now);
            }
        } else if let Some(configuring) = self.configuring(peer)
            && mem::take(&mut configuring.connected)
        {
            configuring.renew_at = None;
            configuring.bootstrap.disconnected(now);
            self.listening.wait(now);
        }
        if let Some(index) = self.unheard.iter().position(|it| it.peer == peer) {
            let unheard = self.unheard.remove(index);
            self.closed.note(&unheard.place, &unheard.transfers);
        }
        self.process(objects, now);
    }

    /// Tells it that this peer has ended the DTLS session, or has refused the handshake, with the
    /// alert of this number (RFC 5246, section 7.2). Call [`disconnected`](Self::disconnected) after
    /// it, as without an alert.
    ///
    /// The Server object has the alert from then on (`/1/x/11`), also for the other servers. While
    /// the changes of a bootstrap are being stored it gets it only after that. When the alert is
    /// one that [`needs_credentials`], the device bootstraps, unless Bootstrap on Registration
    /// Failure (16) of that server is false. The [module](self) says how long that waits, and what
    /// a forged alert can cost. LwM2M 1.1 has the alerts of a table end a handshake (LwM2M
    /// Transport 1.1, section 5.2.9). One that is not encrypted may be forged, and the true answer
    /// may come after it, so a transport can also go on until the handshake has had its time.
    ///
    /// It has to be the reason for that end. For any other alert, such as a warning, there is
    /// [`alert_noted`](Self::alert_noted).
    ///
    /// Nothing comes of one from the bootstrap server, which has no instance of the Server object.
    pub fn alert_received(
        &mut self,
        peer: Peer,
        alert: u8,
        objects: &mut dyn Objects,
        now: Duration,
    ) {
        self.forgive(now);
        let Some(server) = self.servers.iter_mut().find(|server| server.peer == peer) else {
            return;
        };
        if needs_credentials(alert) {
            server.accepted_at = None;
            server.needs_help |= server.settings.bootstrap;
        }
        server.alert = Some(alert);
        self.process(objects, now);
    }

    /// Tells it that a DTLS alert of this number has come from this peer that ended nothing, or is not
    /// the reason for the end, such as a warning. The Server object has it from then on, as with
    /// [`alert_received`](Self::alert_received), and that is all this does: the device never
    /// bootstraps because of it.
    ///
    /// Anyone can forge the alerts of a handshake, as many as they like. Give the last one once the
    /// handshake is over, and not each, so that the servers are not notified of them all.
    pub fn alert_noted(&mut self, peer: Peer, alert: u8, objects: &mut dyn Objects, now: Duration) {
        if let Some(server) = self.servers.iter_mut().find(|server| server.peer == peer) {
            server.alert = Some(alert);
            self.process(objects, now);
        }
    }

    /// Takes a datagram from this peer, and has `objects` do what it asks. It is dropped while the
    /// changes of a bootstrap are being stored: see [`stored`](Self::stored). While the bootstrap
    /// server configures the device without having been asked, the requests of the others are dropped
    /// too (LwM2M 1.0.2, sections 5.4 and 5.5). In any other bootstrap they are done, but for those
    /// that would make or delete an instance or change rights: see [`Client::hold_rights`].
    pub fn receive(
        &mut self,
        peer: Peer,
        datagram: &[u8],
        objects: &mut dyn Objects,
        now: Duration,
    ) {
        self.hear(peer, datagram, now);
        if self.is_storing() {
            return;
        }
        if peer.short_server_id.is_some() && is_request(datagram) && self.is_configured_by_server()
        {
            return;
        }
        if let Some(server) = self.servers.iter_mut().find(|server| server.peer == peer) {
            server.client.receive(datagram, objects, now);
        } else if let Some(server) = self.leaving.iter_mut().find(|server| server.peer == peer) {
            server.client.receive(datagram, &mut no_objects(), now);
        } else if let Some(configuring) = self.configuring(peer) {
            configuring.bootstrap.receive(datagram, objects, now);
            configuring.renew_if_used(now);
            // Over DTLS each new connection takes a handshake. So there it is only short again after a
            // bootstrap, or a server that sends something else each time would cause them without end.
            let has_begun = !configuring.is_waiting() && !configuring.bootstrap.has_first_change();
            if !configuring.is_secure || has_begun {
                self.listening.pause = Duration::ZERO;
            }
        }
        self.process(objects, now);
    }

    /// Does what is due.
    pub fn handle_timeout(&mut self, objects: &mut dyn Objects, now: Duration) {
        let is_due = |at: Option<Duration>| at.is_some_and(|at| at <= now);
        for unheard in &mut self.unheard {
            if is_due(unheard.transfers.poll_timeout()) {
                unheard.transfers.handle_timeout(now);
            }
        }
        self.close_heard(now);
        for server in self.servers.iter_mut().filter(|server| !server.close) {
            if is_due(server.client.poll_timeout()) {
                server.client.handle_timeout(objects, now);
            }
        }
        for server in &mut self.leaving {
            if is_due(server.client.poll_timeout()) {
                server.client.handle_timeout(&mut no_objects(), now);
            }
        }
        if let Some(configuring) = &mut self.bootstrap {
            if is_due(configuring.bootstrap.poll_timeout()) {
                let waited = configuring.bootstrap.has_first_change();
                configuring.bootstrap.handle_timeout(objects, now);
                if waited && !configuring.bootstrap.has_first_change() {
                    configuring.renew_if_used(now);
                }
            }
            let is_over = is_due(configuring.until);
            let is_used = is_due(configuring.renew_at);
            if is_used {
                configuring.renew_at = None;
            }
            // Unless the server has started one after all.
            if is_used && configuring.is_waiting() {
                self.renew_connection(now);
            }
            if is_over && self.waits_on(objects) {
                let mut waits = false;
                if let Some(configuring) = &mut self.bootstrap {
                    configuring.until = None;
                    waits = configuring.bootstrap.has_first_change();
                }
                // What waits begins a bootstrap, or is refused and has the connection renewed then.
                if !waits {
                    self.renew_connection(now);
                }
            } else if is_over {
                self.end_bootstrap(now);
            }
        }
        self.process(objects, now);
    }

    /// When to call [`handle_timeout`](Self::handle_timeout), if nothing happens before.
    ///
    /// While it is active, `None` says that each server has failed and is not tried again
    /// ([`Config::last_resort`]), or has a registration that does not end, and that no bootstrap is to
    /// come.
    pub fn poll_timeout(&self) -> Option<Duration> {
        let servers = self.servers.iter().filter(|server| !server.close);
        let clients = servers.chain(&self.leaving);
        let bootstrap = self.bootstrap.iter();
        (clients.filter_map(|server| server.client.poll_timeout()))
            .chain(bootstrap.filter_map(|configuring| configuring.bootstrap.poll_timeout()))
            .chain(self.own_timeout())
            .min()
    }

    /// What to do next with a connection.
    pub fn poll_transmit(&mut self, now: Duration) -> Option<Transmit> {
        self.close_heard(now);
        if let Some(peer) = self.closing.pop_front() {
            return Some(Transmit::Close(peer));
        }
        self.share(now);
        for unheard in &mut self.unheard {
            if let Some(datagram) = unheard.transfers.poll_transmit(now) {
                return Some(Transmit::Datagram(unheard.peer, datagram));
            }
        }
        for index in self.turns() {
            let transmit = self.poll_transmit_of(index, now);
            if transmit.is_some() {
                return transmit;
            }
        }
        let configuring = self.bootstrap.as_mut()?;
        let is_due = configuring.connect_at(&self.listening);
        is_due.is_some_and(|at| at <= now).then(|| {
            self.listening.ask(now);
            Transmit::Connect(configuring.peer)
        })
    }

    /// The clients, and the bootstrap as the last, in the order in which they may send. Of those that
    /// share a server, the one goes first that has waited the longest since its last request, which may
    /// be one that it has sent again. So it is of all when they can have more outstanding than there is
    /// room for ([`MAX_OUTSTANDING`]).
    fn turns(&self) -> Vec<usize> {
        let servers = self.servers.iter().chain(&self.leaving);
        let servers = servers.map(|server| (server.asked, server.account.uri.as_str()));
        let bootstrap = self.bootstrap.iter().map(|it| (it.asked, it.uri.as_str()));
        let all = servers.chain(bootstrap);
        let all: Vec<_> = all.map(|(asked, uri)| (asked, place(uri))).collect();
        let nstart = self.config.client.transfers.exchange.nstart.max(1);
        let are_many = all.len() > MAX_OUTSTANDING.div_ceil(nstart);
        let is_shared = |here: &Option<String>| {
            here.is_some() && (are_many || all.iter().filter(|(_, at)| at == here).count() > 1)
        };
        let mut turns: Vec<_> = (0..all.len()).collect();
        turns.sort_by_key(|index| {
            all.get(*index)
                .filter(|(_, at)| is_shared(at))
                .map(|(asked, _)| *asked)
        });
        turns
    }

    fn poll_transmit_of(&mut self, index: usize, now: Duration) -> Option<Transmit> {
        let mut servers = self.servers.iter_mut().chain(&mut self.leaving);
        let Some(server) = servers.nth(index) else {
            let configuring = self.bootstrap.as_mut()?;
            let datagram = configuring.bootstrap.poll_transmit(now)?;
            if !configuring.connected {
                configuring.bootstrap.not_sent(&datagram);
            } else if is_request(&datagram) {
                self.requests += 1;
                configuring.asked = self.requests;
            }
            return Some(Transmit::Datagram(configuring.peer, datagram));
        };
        if let Some(datagram) = server.client.poll_transmit(now) {
            if !server.connected {
                // It is what the connection is asked for with.
                server.client.not_sent(&datagram);
            } else if is_request(&datagram) {
                self.requests += 1;
                server.asked = self.requests;
                let peer = server.peer;
                if let Ok(packet) = Packet::from_bytes(&datagram)
                    && is_register(&packet)
                {
                    let id = (packet.header.message_id, packet.get_token().to_vec());
                    let last = server.last_register.as_ref();
                    let is_first = last.is_none_or(|last| last.id != id);
                    server.last_register = Some(LastRegister { id, is_first });
                    if is_first {
                        let uri = server.account.uri.clone();
                        self.note_register(peer, &uri);
                    }
                }
                return Some(Transmit::Datagram(peer, datagram));
            }
            return Some(Transmit::Datagram(server.peer, datagram));
        }
        if !mem::take(&mut server.close) {
            return None;
        }
        server.connected = false;
        let peer = server.peer;
        // It is only among those that leave when it is done.
        if let Some(index) = self.leaving.iter().position(|server| server.peer == peer) {
            let server = self.leaving.remove(index);
            let transfers = server.client.into_transfers();
            if self.stays_open(peer, &server.account.uri, transfers) {
                return self.poll_transmit(now);
            }
        } else if let Some(server) = self.servers.iter_mut().find(|server| server.peer == peer) {
            // It may still have been sending with more than one at a time.
            if let Some(place) = place(&server.account.uri) {
                self.closed.note(&place, server.client.transfers());
            }
            server.client.reconnected(now);
        }
        Some(Transmit::Close(peer))
    }

    /// What happened next.
    pub fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    /// When the device may sleep, and until when, by all of its servers: see
    /// [`Client::may_sleep`]. It may not while a bootstrap is under way. It may while the bootstrap
    /// server could start one ([`Config::listen`]), which is then not heard.
    pub fn may_sleep(&self) -> Option<Sleep> {
        if !self.closing.is_empty() {
            return None;
        }
        if let Some(configuring) = &self.bootstrap {
            let waits = configuring.bootstrap.waits_until().is_some();
            let is_idle = configuring.until.is_none() && !configuring.bootstrap.is_active();
            if !waits && !is_idle || configuring.renew_at.is_some() {
                return None;
            }
        }
        // Not while a request is sent again.
        if self.unheard.iter().any(|it| !it.transfers.is_idle()) {
            return None;
        }
        let mut from = Duration::ZERO;
        for server in self.servers.iter().chain(&self.leaving) {
            from = from.max(server.client.may_sleep()?.from);
        }
        let until = self.poll_timeout();
        (until.is_none_or(|until| from < until)).then_some(Sleep { from, until })
    }

    /// Sends an Update to each server it is registered with, even if nothing changed.
    pub fn update(&mut self, objects: &mut dyn Objects, now: Duration) {
        for server in &mut self.servers {
            server.client.update(now);
        }
        self.process(objects, now);
    }

    /// Says for how much longer the account of the bootstrap server may be kept, for a device that has
    /// restarted since the bootstrap. Call it before [`start`](Self::start). With 0 the account goes at
    /// once.
    ///
    /// The time that was left is what [`Event::Finished`](bootstrap::Event::Finished) gave, less the
    /// time that has passed since, which only the application can know: with a clock that goes on, or by
    /// what it stores now and then.
    ///
    /// It is never longer than the account itself says. When that has no timeout the account stays, and
    /// this does nothing. The next bootstrap that succeeds has the whole time begin.
    pub fn keep_account_for(&mut self, left: Duration, objects: &mut dyn Objects, now: Duration) {
        self.purge = Timed::find(objects).map(|account| {
            let timeout = Duration::from_secs(account.timeout.into());
            (account, now.saturating_add(left.min(timeout)))
        });
        self.process(objects, now);
    }

    /// Says which servers the device has registered with since its last bootstrap, by their Short Server
    /// IDs, for a device that has restarted since. Their Initial Registration Delay Timer (14) does not
    /// count any more (LwM2M Core 1.1, appendix E.2). Call it before [`start`](Self::start). These take
    /// the place of those that the endpoint knows itself.
    ///
    /// The application stores the ID of a server when an [`Event::Server`] of it has
    /// [`Event::Registered`](crate::Event::Registered), unless it has done so already. It deletes all of
    /// them together with storing what a bootstrap changes
    /// ([`Event::Finished`](bootstrap::Event::Finished)). [`Event::AccountPurged`] changes nothing of
    /// this.
    ///
    /// Without a restart the endpoint knows it, also when it is started again. When the application has
    /// given the device other accounts by itself, say so with an empty list, and the timers count.
    pub fn keep_registered(&mut self, short_server_ids: &[u16]) {
        self.registered = short_server_ids.iter().copied().collect();
    }

    /// Tells it that the application has changed the instances of the objects, or a lifetime in the
    /// Server object ([`Client::objects_changed`]). When it has changed the accounts of the servers,
    /// call [`start`](Self::start) in place of this.
    pub fn objects_changed(&mut self, objects: &mut dyn Objects, now: Duration) {
        for server in &mut self.servers {
            server.client.objects_changed(objects, now);
        }
        // The application may have purged the account of the bootstrap server.
        if let Some(configuring) = &self.bootstrap
            && configuring.until.is_none()
            && !configuring.bootstrap.is_active()
            && !configuring.has_account(objects)
        {
            self.end_bootstrap(now);
        }
        self.process(objects, now);
    }

    /// Tells it that values at this path or below it may have changed, for the servers that observe
    /// them ([`Client::values_changed`]).
    pub fn values_changed(&mut self, path: Path, objects: &mut dyn Objects, now: Duration) {
        for server in &mut self.servers {
            server.client.values_changed(path, objects, now);
        }
        self.process(objects, now);
    }

    /// Sends values to one of the servers ([`Client::send_values`]). It is
    /// [`SendValuesError::NotRegistered`] also when there is no such server.
    pub fn send_values(
        &mut self,
        short_server_id: u16,
        values: &[Node],
        format: DataFormat,
        objects: &mut dyn Objects,
        now: Duration,
    ) -> Result<(), SendValuesError> {
        let mut servers = self.servers.iter_mut();
        let server = servers.find(|server| server.account.short_server_id == short_server_id);
        let server = server.ok_or(SendValuesError::NotRegistered)?;
        let sent = server.client.send_values(values, format, objects, now);
        self.process(objects, now);
        sent
    }

    /// Answers the request that an object took this ticket for, whichever server's that is
    /// ([`Client::answer`]).
    pub fn answer<T: Answer>(
        &mut self,
        ticket: Ticket<T>,
        result: Result<T, Error>,
        objects: &mut dyn Objects,
        now: Duration,
    ) {
        let mut servers = self.servers.iter_mut();
        if let Some(server) = servers.find(|server| server.client.has_given(&ticket)) {
            server.client.answer(ticket, result, objects, now);
        }
        self.objects_changed(objects, now);
    }

    fn server(&mut self, peer: Peer) -> Option<&mut Server<R>> {
        let mut servers = self.servers.iter_mut().chain(&mut self.leaving);
        servers.find(|server| server.peer == peer)
    }

    fn configuring(&mut self, peer: Peer) -> Option<&mut Configuring<R>> {
        (self.bootstrap.as_mut()).filter(|configuring| configuring.peer == peer)
    }

    fn new_peer(&mut self, short_server_id: Option<u16>) -> Peer {
        self.next_peer = self.next_peer.wrapping_add(1);
        Peer {
            number: self.next_peer,
            short_server_id,
        }
    }

    /// When there is something to do that is not a client's, nor the bootstrap's.
    fn own_timeout(&self) -> Option<Duration> {
        let stages = self.servers.iter().filter_map(|server| match server.stage {
            Stage::Delayed(at) => Some(at),
            Stage::Failed(at) => server.settings.again_at(at, self.config.last_resort),
            Stage::Waiting | Stage::Trying | Stage::Settled => None,
        });
        let bootstrap = self.bootstrap.as_ref();
        let until = bootstrap.and_then(|it| it.until);
        let renew_at = bootstrap.and_then(|it| it.renew_at);
        let connect_at = bootstrap.and_then(|it| it.connect_at(&self.listening));
        (stages.chain(until).chain(renew_at).chain(connect_at))
            .chain(self.bootstrap_at())
            .chain(self.purge_at())
            .chain(self.unheard.iter().flat_map(|it| {
                let open = it.transfers.open_messages();
                let until = open.filter_map(|open| open.until()).max();
                it.transfers.poll_timeout().into_iter().chain(until)
            }))
            .min()
    }

    fn is_storing(&self) -> bool {
        let configuring = self.bootstrap.as_ref();
        configuring.is_some_and(|configuring| configuring.bootstrap.is_storing())
    }

    fn is_bootstrapping(&self) -> bool {
        let configuring = self.bootstrap.as_ref();
        configuring.is_some_and(|it| it.until.is_none() && it.bootstrap.is_active())
    }

    /// Whether a bootstrap is under way that the bootstrap server has started.
    fn is_configured_by_server(&self) -> bool {
        let configuring = self.bootstrap.as_ref();
        self.is_bootstrapping() && configuring.is_some_and(|it| it.is_by_server)
    }

    /// Whether all servers have failed. One that has may be on its next attempts by now, and those
    /// that wait do so for one that has failed.
    fn are_lost(&self) -> bool {
        let is_lost = |server: &Server<R>| server.has_failed || server.stage == Stage::Waiting;
        self.servers.iter().all(is_lost)
    }

    /// Whether there is a reason to bootstrap that no server has asked for.
    fn needs_bootstrap(&self) -> bool {
        if self.servers.is_empty() {
            return self.is_started;
        }
        let are_lost = self.are_lost();
        (self.servers.iter()).any(|server| server.needs_bootstrap(are_lost))
    }

    fn bootstrap_pause(&self) -> Duration {
        self.config.bootstrap_pause.max(LEAST_PAUSE)
    }

    /// From when on there may be a bootstrap that the endpoint starts by itself.
    fn own_from(&self) -> Duration {
        let first = self.bootstrap_pause();
        let from = self.bootstraps.from(first);
        let shortest = Limit {
            pause: Duration::ZERO,
            ..self.bootstraps
        };
        self.forgiven_at().map_or(from, |forgiven_at| {
            from.min(shortest.from(first).max(forgiven_at))
        })
    }

    /// When to bootstrap, if there is a reason to.
    fn bootstrap_at(&self) -> Option<Duration> {
        if self.is_bootstrapping() {
            return None;
        }
        let own = self.needs_bootstrap().then(|| self.own_from());
        let asking = self.servers.iter().filter(|server| server.is_asking);
        let triggered = asking.map(|server| match self.config.limit_triggers {
            true => server.triggers.limit.from(TRIGGER_PAUSE),
            false => Duration::ZERO,
        });
        let wanted = self.is_wanted.then_some(Duration::ZERO);
        triggered.chain(own).chain(wanted).min()
    }

    /// When the wait for a bootstrap is short again, if nothing happens before. Without a server
    /// it stays as it is.
    fn forgiven_at(&self) -> Option<Duration> {
        if self.servers.is_empty() {
            return None;
        }
        let mut at = self.is_wary_until.unwrap_or(Duration::ZERO);
        for server in self.servers.iter().filter(|server| server.is_blamed) {
            at = at.max(server.proven_at()?);
        }
        Some(at)
    }

    /// Has the wait for a bootstrap be short again once nothing says that they do not help.
    fn forgive(&mut self, now: Duration) {
        for server in &mut self.servers {
            server.is_blamed &= server.proven_at().is_none_or(|at| at > now);
        }
        self.is_wary_until = self.is_wary_until.filter(|until| *until > now);
        if self.forgiven_at().is_some_and(|at| at <= now) {
            self.bootstraps.pause = Duration::ZERO;
        }
    }

    fn bootstrap_request(&self) -> BootstrapRequest {
        let mut request = BootstrapRequest::new("");
        request.endpoint.clone_from(&self.parameters.endpoint);
        request.preferred_format = self.config.preferred_format;
        request
    }

    /// Puts a server in its place in the order.
    fn add(
        &mut self,
        account: ServerAccount,
        is_blamed: bool,
        triggers: Triggers,
        objects: &mut dyn Objects,
    ) {
        let instance = account.server_instance;
        let settings = Settings::read(instance, &self.config, objects);
        let mut config = self.config.client.clone();
        config.server_instance = instance;
        config.retry = settings.retry;
        let client = Client::with_any(
            self.parameters.clone(),
            objects,
            config,
            self.random.clone(),
        );
        // `new` has checked the parameters.
        let Ok(mut client) = client else { return };
        client.set_server_uri(&account.uri);
        let peer = self.new_peer(Some(account.short_server_id));
        self.servers.push(Server {
            peer,
            account,
            client,
            settings,
            stage: Stage::Waiting,
            failures: 0,
            has_failed: false,
            was_registered: false,
            needs_help: false,
            is_blamed,
            accepted_at: None,
            triggers,
            is_asking: false,
            has_asked: false,
            alert: None,
            connected: false,
            close: false,
            // Behind those that wait already.
            asked: self.requests,
            last_register: None,
            has_older_register: false,
        });
        self.sort();
    }

    /// What there is to know of the servers, and of those from before the device deregistered.
    fn records(&mut self) -> Vec<Record> {
        let mut records = mem::take(&mut self.past);
        records.extend(self.servers.iter().map(|server| Record {
            account: server.account.clone(),
            is_blamed: server.is_blamed,
            triggers: server.triggers,
            has_asked: server.has_asked,
        }));
        records
    }

    fn sort(&mut self) {
        (self.servers)
            .sort_by_key(|server| (server.settings.order, server.account.server_instance));
    }

    /// Deregisters from a server that the endpoint is done with, if there is a need to.
    fn leave(&mut self, mut server: Server<R>, objects: &mut dyn Objects, now: Duration) {
        if server.connected && server.client.has_to_leave() {
            self.let_go(&mut server, objects, now);
            server.client.deregister(now);
            self.leaving.push(server);
        } else {
            self.discard(server, objects, now);
        }
    }

    /// Takes the objects from a server. They are told what does not come any more, and the servers
    /// that stay of what that changes.
    fn let_go(&mut self, server: &mut Server<R>, objects: &mut dyn Objects, now: Duration) {
        server.client.let_go(objects);
        let changed = server.client.take_touched(objects);
        self.tell_changed(server.peer, &changed, objects, now);
    }

    /// Gives whether the connection of a client or a bootstrap that is gone has to stay, as the server
    /// has not acknowledged a request.
    fn stays_open(&mut self, peer: Peer, uri: &str, transfers: Transfers) -> bool {
        self.closed
            .note_probing(server_at(uri), transfers.probing());
        let Some(place) = place(uri) else {
            // The next connection is another session, in which no acknowledgement of this one can come
            // (RFC 7252, section 9.1.1).
            return false;
        };
        let transfers = transfers.into_unheard();
        if transfers.requests_until().next().is_none() {
            return false;
        }
        if self.unheard.len() >= MAX_SPARE {
            self.closed.note(&place, &transfers);
            return false;
        }
        self.unheard.push(Unheard {
            peer,
            place,
            transfers,
        });
        true
    }

    /// Takes a datagram from a peer that the device is done with. If it acknowledges a request, the
    /// others do not wait for that any more.
    fn hear(&mut self, peer: Peer, datagram: &[u8], now: Duration) {
        let mut unheard = self.unheard.iter_mut();
        if let Some(unheard) = unheard.find(|it| it.peer == peer) {
            let body = |_: &Packet| blockwise::Body::Whole(0);
            (unheard.transfers).receive_as(datagram, now, |_| Admission::Ignore, body);
            self.close_heard(now);
        }
    }

    /// Has no Register go out again to a server that the device is done with. It would have the server
    /// hold a registration that nothing ends before its lifetime does. A server that the device goes on
    /// with has the next Register take its place (LwM2M Core 1.1, section 6.2.1).
    fn give_up_registers(&mut self, now: Duration) {
        if self.unheard.is_empty() {
            return;
        }
        // One that closes has deregistered, or has given up on it.
        let leaving = self.leaving.iter().filter(|server| !server.close);
        let servers = self.servers.iter().chain(leaving);
        let places: Vec<_> = servers.map(|it| place(&it.account.uri)).collect();
        for unheard in &mut self.unheard {
            if !places.iter().flatten().any(|place| *place == unheard.place) {
                unheard.transfers.give_up_requests(is_register);
            }
        }
        self.close_heard(now);
    }

    /// Notes that a new Register goes to this server. Those before it do not go out again from a client
    /// that is gone, now or later: they would take the place of the newer one there (LwM2M Core 1.1,
    /// section 6.2.1). Each account of a server that the device goes on with registers for itself.
    fn note_register(&mut self, newer: Peer, uri: &str) {
        let here = server_at(uri);
        // There is none of a DTLS session.
        for unheard in &mut self.unheard {
            if !here.0 && here.1 == unheard.place {
                unheard.transfers.give_up_requests(is_register);
            }
        }
        for server in self.servers.iter_mut().chain(&mut self.leaving) {
            if server.peer == newer {
                server.has_older_register = false;
            } else if server_at(&server.account.uri) == here {
                server.has_older_register = true;
            }
        }
    }

    /// Closes the connections on which nothing is outstanding any more.
    fn close_heard(&mut self, now: Duration) {
        let (closing, closed) = (&mut self.closing, &mut self.closed);
        self.unheard.retain_mut(|it| {
            while it.transfers.poll_event().is_some() {}
            let stays = it.transfers.requests_until().any(|until| until > now);
            if !stays {
                closed.note_probing((false, it.place.clone()), it.transfers.probing());
                closing.push_back(it.peer);
            }
            stays
        });
    }

    /// Is done with a server at once.
    fn discard(&mut self, mut server: Server<R>, objects: &mut dyn Objects, now: Duration) {
        self.let_go(&mut server, objects, now);
        server.client.drop_sending(Failure::Unregistered);
        while let Some(event) = server.client.poll_event() {
            self.events.extend(server.peer.event(event));
        }
        let mut transfers = server.client.into_transfers();
        if server.has_older_register {
            transfers.give_up_requests(is_register);
        }
        if !self.stays_open(server.peer, &server.account.uri, transfers) {
            self.closing.push_back(server.peer);
        }
    }

    /// Bootstraps, unless a bootstrap is under way. One that the endpoint starts by itself is marked
    /// as that by [`bootstrap_if_due`](Self::bootstrap_if_due).
    fn start_bootstrap(
        &mut self,
        objects: &mut dyn Objects,
        now: Duration,
    ) -> Result<(), NoAccount> {
        if self.is_bootstrapping() {
            return Ok(());
        }
        // Over DTLS each bootstrap needs a session of its own. The server sees that this one ends.
        let is_waited_for = |it: &&mut Configuring<R>| {
            it.bootstrap.has_first_change() && it.goes_on() && !it.is_secure
        };
        if let Some(configuring) = self.bootstrap.as_mut().filter(is_waited_for) {
            // Its server gets an answer, which would be lost with the connection.
            configuring.bootstrap.start(objects, now)?;
            configuring.until = None;
            configuring.is_own = false;
            self.forget_asked();
        } else {
            let mut configuring = self.new_bootstrap(objects)?;
            self.end_bootstrap(now);
            configuring.bootstrap.start(objects, now)?;
            self.bootstrap = Some(configuring);
        }
        self.is_wanted = false;
        for server in &mut self.servers {
            // This is what those that ask want too.
            server.has_asked = mem::take(&mut server.is_asking);
        }
        Ok(())
    }

    fn new_bootstrap(&mut self, objects: &mut dyn Objects) -> Result<Configuring<R>, NoAccount> {
        let uri = bootstrap::first_uri(objects).ok_or(NoAccount)?;
        let (is_secure, _) = server_at(&uri);
        let bootstrap = Bootstrap::new(
            self.bootstrap_request(),
            self.config.bootstrap.clone(),
            self.random.clone(),
        );
        // `new` has checked the parameters.
        let bootstrap = bootstrap.map_err(|_| NoAccount)?;
        let mut bootstrap = bootstrap.store_first().leave_account();
        let before = self.bootstrap.as_ref();
        bootstrap.set_starts(before.map_or(self.listening.starts, |it| it.bootstrap.starts()));
        Ok(Configuring {
            peer: self.new_peer(None),
            uri,
            is_own: false,
            bootstrap,
            connected: false,
            listens: false,
            is_by_server: false,
            until: None,
            is_outdated: false,
            is_secure,
            renew_at: None,
            // Behind those that wait already.
            asked: self.requests,
        })
    }

    /// Lets the bootstrap server start one, if the application does and the device has tried the
    /// accounts that it had (LwM2M 1.0.2, section 5.2.4).
    fn listen(&mut self, objects: &mut dyn Objects) {
        if !self.config.listen || !self.is_started || self.listening.has_nobody {
            return;
        }
        let was_registered = (self.servers.iter()).any(|server| server.was_registered);
        self.listening.has_tried |= was_registered || self.are_lost();
        let is_listening = self.bootstrap.as_ref().is_some_and(|it| it.listens);
        if !self.listening.has_tried || is_listening {
            return;
        }
        if self.bootstrap.is_none() {
            self.bootstrap = self.new_bootstrap(objects).ok();
        }
        let Some(configuring) = &mut self.bootstrap else {
            return;
        };
        configuring.listens = configuring.bootstrap.listen(objects).is_ok();
        if !configuring.listens && !configuring.bootstrap.is_active() {
            self.listening.has_nobody = true;
            // One whose last answer may have to be sent again stays until then.
            self.bootstrap = self.bootstrap.take().filter(|it| it.until.is_some());
        }
    }

    /// Bootstraps if there is a reason to, and it may. Returns whether it does.
    fn bootstrap_if_due(&mut self, objects: &mut dyn Objects, now: Duration) -> bool {
        if self.bootstrap_at().is_none_or(|at| at > now) {
            return false;
        }
        let is_own = self.needs_bootstrap() && self.own_from() <= now;
        self.forgive(now);
        if self.start_bootstrap(objects, now).is_ok() {
            if let Some(configuring) = &mut self.bootstrap {
                configuring.is_own = is_own;
            }
            let are_lost = self.are_lost();
            for server in &mut self.servers {
                server.is_blamed |= is_own && server.needs_bootstrap(are_lost);
            }
            return true;
        }
        if self.servers.is_empty() && !bootstrap::servers(objects).is_empty() {
            // The application had the device deregister, and then bootstrap.
            return self.start(objects, now).is_ok();
        }
        // Without an account there is nobody to ask, until the application calls `start`.
        self.is_started = !self.servers.is_empty();
        self.is_wanted = false;
        for server in &mut self.servers {
            server.needs_help = false;
            server.is_asking = false;
        }
        false
    }

    /// Has the time of the bootstrap server's account begin, unless it has.
    fn time_account(&mut self, objects: &mut dyn Objects, now: Duration) {
        let timed = Timed::find(objects);
        if self.purge.map(|(account, _)| account) != timed {
            self.purge = timed.map(|account| {
                let timeout = Duration::from_secs(account.timeout.into());
                (account, now.saturating_add(timeout))
            });
        }
    }

    /// When to delete the account of the bootstrap server. `None` also while that server configures
    /// the device, or is asked to.
    fn purge_at(&self) -> Option<Duration> {
        let configuring = self.bootstrap.as_ref();
        let is_in_use = configuring.is_some_and(|configuring| !configuring.is_waiting());
        self.purge.filter(|_| !is_in_use).map(|(_, at)| at)
    }

    /// Deletes the account of the bootstrap server if its time is over (LwM2M Core 1.1, section
    /// 6.1.3.3). Returns whether it did.
    fn purge_if_due(&mut self, objects: &mut dyn Objects, now: Duration) -> bool {
        if self.purge_at().is_none_or(|at| at > now) {
            return false;
        }
        let account = self.purge.take().map(|(account, _)| account);
        if Timed::find(objects) != account {
            // The application has changed it.
            self.time_account(objects, now);
            return false;
        }
        if self.config.bootstrap.keep_last_account && bootstrap::servers(objects).is_empty() {
            return false;
        }
        let Some(changes) = bootstrap::purge_account(objects) else {
            return false;
        };
        match &mut self.bootstrap {
            // The last answer may still have to be sent again.
            Some(configuring) if configuring.until.is_some() => {
                configuring.is_outdated = true;
                configuring.bootstrap.stop_listening();
            }
            _ => self.end_bootstrap(now),
        }
        for server in &mut self.servers {
            server.client.objects_changed(objects, now);
        }
        self.events.push_back(Event::AccountPurged { changes });
        true
    }

    /// Forgets the bootstrap, whether it is done or not.
    fn end_bootstrap(&mut self, now: Duration) {
        let has_own = (self.bootstrap.as_ref()).is_some_and(|it| it.bootstrap.has_own_waiting());
        if self.is_bootstrapping() && (has_own || !self.is_configured_by_server()) {
            self.has_bootstrapped(now);
        }
        self.forget_asked();
        if let Some(configuring) = self.bootstrap.take() {
            self.listening.starts = configuring.bootstrap.starts();
            let transfers = configuring.bootstrap.into_transfers();
            if !self.stays_open(configuring.peer, &configuring.uri, transfers) {
                self.closing.push_back(configuring.peer);
            }
        }
    }

    /// Whether the bootstrap server can start another when what there is of the last one is over.
    fn waits_on(&self, objects: &mut dyn Objects) -> bool {
        let configuring = self.bootstrap.as_ref();
        self.is_started
            && self.listening.has_tried
            && configuring.is_some_and(|it| it.goes_on() && it.has_account(objects))
    }

    /// Closes the connection that a bootstrap has gone over, if the next one needs a security context
    /// of its own. The device then makes another for that.
    fn renew_connection(&mut self, now: Duration) {
        if let Some(configuring) = &mut self.bootstrap
            && configuring.is_secure
            && mem::take(&mut configuring.connected)
        {
            configuring.renew_at = None;
            configuring.bootstrap.disconnected(now);
            self.closing.push_back(configuring.peer);
            self.listening.wait(now);
        }
    }

    /// The bootstrap that servers have triggered is over.
    fn forget_asked(&mut self) {
        for server in &mut self.servers {
            server.has_asked = false;
        }
        for known in &mut self.past {
            known.has_asked = false;
        }
    }

    /// Has the next bootstrap wait.
    fn has_bootstrapped(&mut self, now: Duration) {
        self.bootstraps.ended = Some(now);
        if self.bootstrap.as_ref().is_some_and(|it| it.is_own) {
            let first = self.bootstrap_pause();
            self.bootstraps.double(first, LONGEST_PAUSE);
        }
        // One that is stored after the application had the device deregister counts too.
        let past = self.past.iter_mut();
        let past = past.map(|known| (known.has_asked, &mut known.triggers));
        let servers = self.servers.iter_mut();
        let servers = servers.map(|server| (server.has_asked, &mut server.triggers));
        for (_, triggers) in past.chain(servers).filter(|(has_asked, _)| *has_asked) {
            let limit = &mut triggers.limit;
            limit.ended = Some(now);
            limit.double(TRIGGER_PAUSE, LONGEST_TRIGGER_PAUSE);
        }
    }

    /// Does nothing more by itself but what the clients do. What is being stored has to come to its
    /// end, as the storage may have it already.
    fn stop(&mut self, now: Duration) {
        if !self.is_storing() {
            self.end_bootstrap(now);
        }
        for server in &mut self.servers {
            server.is_asking = false;
        }
        self.is_wanted = false;
        self.is_started = false;
    }

    /// Goes on with what the clients and the bootstrap have done, until there is no more.
    fn process(&mut self, objects: &mut dyn Objects, now: Duration) {
        self.forgive(now);
        self.note_alerts(objects, now);
        loop {
            let happened = self.take_client_events(objects, now);
            let configured = self.take_bootstrap_events(now);
            let advanced = self.advance(now);
            let purged = self.purge_if_due(objects, now);
            let bootstraps = self.bootstrap_if_due(objects, now);
            self.listen(objects);
            let changed = self.change_if_free(objects, now);
            self.notify_in_turn(objects, now);
            let happened = happened || self.servers.iter().any(|it| it.client.has_events());
            if !happened && !configured && !advanced && !purged && !bootstraps && !changed {
                break;
            }
        }
        let configuring = self.bootstrap.as_ref();
        let until = configuring.and_then(|it| it.bootstrap.holds_rights_until());
        for server in &mut self.servers {
            server.client.hold_rights(until);
        }
        self.give_up_registers(now);
        self.share(now);
    }

    /// Has the clients that share a server notify it one after another. Each is told what the others
    /// have sent, or are about to, as the values of a notification are to be those of when it is sent.
    fn notify_in_turn(&mut self, objects: &mut dyn Objects, now: Duration) {
        let places: Vec<_> = (self.servers.iter())
            .map(|server| place(&server.account.uri))
            .collect();
        let mut sharing = Vec::new();
        for (index, (server, here)) in self.servers.iter_mut().zip(&places).enumerate() {
            let same = places.iter().filter(|at| *at == here);
            let is_shared = here.is_some() && same.count() > 1;
            server.client.take_turns(is_shared);
            if is_shared {
                sharing.push((server.client.notified_at(), index));
            }
        }
        // Who was notified least recently is first, so that each has a turn.
        sharing.sort_unstable();
        for (_, index) in sharing {
            self.share(now);
            if let Some(server) = self.servers.get_mut(index) {
                server.client.notify(objects, now);
            }
        }
    }

    /// Tells the bootstrap what its first change has to wait for. Returns whether that is done now.
    fn change_if_free(&mut self, objects: &mut dyn Objects, now: Duration) -> bool {
        let Some(configuring) = &mut self.bootstrap else {
            return false;
        };
        let clients = self.servers.iter().map(|server| &server.client);
        let open_until = clients.filter_map(Client::rights_open_until).max();
        let bootstrap = &mut configuring.bootstrap;
        let waited = bootstrap.has_first_change();
        bootstrap.wait_for_rights(open_until, objects, now);
        let is_done = waited && !bootstrap.has_first_change();
        if is_done {
            // It may be refused, and then begins no bootstrap.
            configuring.renew_if_used(now);
        }
        is_done
    }

    /// Has the Server object take the alerts that came, once nobody stores what is in it.
    fn note_alerts(&mut self, objects: &mut dyn Objects, now: Duration) {
        if self.is_storing() {
            return;
        }
        let mut index = 0;
        while let Some(server) = self.servers.get_mut(index) {
            index += 1;
            if let Some(alert) = server.alert.take() {
                server.client.alert_received(alert, objects, now);
                let path = Path::Resource(SERVER, server.account.server_instance, TLS_ALERT);
                let peer = server.peer;
                self.tell_changed(peer, &[path], objects, now);
            }
        }
    }

    /// Begins with the servers that have their turn. Returns whether there was one.
    fn advance(&mut self, now: Duration) -> bool {
        let last_resort = self.config.last_resort;
        let mut is_blocked = false;
        let mut advanced = false;
        for server in &mut self.servers {
            let is_ordered = server.settings.order.is_some();
            if let Stage::Failed(at) = server.stage
                && (server.settings.again_at(at, last_resort)).is_some_and(|at| at <= now)
            {
                server.stage = Stage::Waiting;
            }
            if server.stage == Stage::Waiting && !(is_ordered && is_blocked) {
                let id = server.account.short_server_id;
                let delay = match self.registered.contains(&id) {
                    true => Duration::ZERO,
                    false => server.settings.delay,
                };
                server.stage = Stage::Delayed(now.saturating_add(delay));
            }
            if matches!(server.stage, Stage::Delayed(at) if at <= now) {
                server.stage = Stage::Trying;
                server.failures = 0;
                server.client.register(now);
                advanced = true;
            }
            is_blocked |= is_ordered
                && match server.stage {
                    Stage::Waiting | Stage::Delayed(_) | Stage::Trying => true,
                    Stage::Settled => false,
                    Stage::Failed(_) => server.settings.block,
                };
        }
        advanced
    }

    /// Returns whether there were any.
    fn take_client_events(&mut self, objects: &mut dyn Objects, now: Duration) -> bool {
        // One that the bootstrap server has started may fail, and is not tried again.
        let is_asked = self.is_bootstrapping() && !self.is_configured_by_server();
        let mut happened = false;
        let mut is_accepted = false;
        let mut index = 0;
        while let Some(server) = self.servers.get_mut(index) {
            let peer = server.peer;
            let changed = server.client.take_touched(objects);
            if !changed.is_empty() {
                happened = true;
                self.tell_changed(peer, &changed, objects, now);
                continue;
            }
            let Some(event) = server.client.poll_event() else {
                index += 1;
                continue;
            };
            happened = true;
            let mut is_last = false;
            match &event {
                crate::Event::Registered => {
                    server.stage = Stage::Settled;
                    server.failures = 0;
                    server.has_failed = false;
                    server.was_registered = true;
                    self.registered.insert(server.account.short_server_id);
                    server.needs_help = false;
                    server.accepted_at.get_or_insert(now);
                    is_accepted = true;
                }
                crate::Event::RegisterFailed { failure, retry_at } => {
                    is_last = retry_at.is_none();
                    server.failed(failure, is_last, now);
                }
                crate::Event::RegistrationLost(_) => server.accepted_at = None,
                crate::Event::Disabled { .. } => {
                    server.accepted_at = None;
                    server.close = true;
                }
                crate::Event::Executed(Path::Resource(SERVER, _, BOOTSTRAP_TRIGGER)) => {
                    server.triggers.note(now);
                    // The one that is under way will do.
                    server.is_asking |= !is_asked;
                }
                _ => {}
            }
            if let crate::Event::RegisterFailed { failure, .. }
            | crate::Event::RegistrationLost(failure) = &event
                && matches!(failure, Failure::TimedOut | Failure::Expired)
            {
                if mem::take(&mut server.connected) {
                    // The server may have another address by now.
                    self.closing.push_back(peer);
                } else {
                    // Nothing has left, but it had its turn.
                    self.requests += 1;
                    server.asked = self.requests;
                }
                // The next one waits for what this one sent, unless it is a session.
                if let Some(place) = place(&server.account.uri) {
                    self.closed.note(&place, server.client.transfers());
                }
                server.client.reconnected(now);
            }
            // There is nothing to send for long, if ever.
            server.close |= is_last && server.connected;
            self.tell_others(peer, &event, objects, now);
            self.events.extend(peer.event(event));
        }
        if is_accepted {
            self.time_account(objects, now);
        }
        for server in &mut self.leaving {
            while let Some(event) = server.client.poll_event() {
                server.close |= matches!(
                    event,
                    crate::Event::Deregistered | crate::Event::DeregisterFailed(_)
                );
                self.events.extend(server.peer.event(event));
            }
        }
        happened
    }

    /// Tells the other clients that values may have changed.
    fn tell_changed(
        &mut self,
        peer: Peer,
        paths: &[Path],
        objects: &mut dyn Objects,
        now: Duration,
    ) {
        for other in self.servers.iter_mut().filter(|other| other.peer != peer) {
            other.client.paths_changed(paths, objects, now);
        }
    }

    /// Tells the other clients what this one's server did.
    fn tell_others(
        &mut self,
        peer: Peer,
        event: &crate::Event,
        objects: &mut dyn Objects,
        now: Duration,
    ) {
        // Of the values they know already.
        if event.touched().is_none() {
            return;
        }
        let executed = match *event {
            crate::Event::Executed(Path::Resource(SERVER, instance, resource)) => {
                Some((instance, resource))
            }
            _ => None,
        };
        for other in self.servers.iter_mut().filter(|other| other.peer != peer) {
            if let Some((instance, resource)) = executed
                && instance == other.account.server_instance
            {
                other.client.executed(resource, objects, now);
            }
            other.client.changed_by_another(objects, now);
        }
    }

    /// Returns whether there were any.
    fn take_bootstrap_events(&mut self, now: Duration) -> bool {
        let mut happened = false;
        while let Some(configuring) = &mut self.bootstrap
            && let Some(mut event) = configuring.bootstrap.poll_event()
        {
            happened = true;
            if let bootstrap::Event::Started = event {
                configuring.is_by_server = configuring.bootstrap.is_by_server();
                configuring.until = None;
            }
            if let bootstrap::Event::Failed { failure, retry_at } = &mut event {
                let was_by_server = mem::take(&mut configuring.is_by_server);
                // The application has ended it while it was being stored.
                *retry_at = retry_at.filter(|_| self.is_started);
                let is_there = !matches!(
                    failure,
                    bootstrap::Failure::TimedOut | bootstrap::Failure::Disconnected
                );
                if retry_at.is_some() {
                    // The one that goes on is what the application wants.
                    self.is_wanted = false;
                    // By this connection the server knows a device that it has started with.
                    let is_known = was_by_server && is_there && !configuring.is_secure;
                    if !is_known && mem::take(&mut configuring.connected) {
                        configuring.renew_at = None;
                        // The server may have another address by now.
                        self.closing.push_back(configuring.peer);
                        self.listening.wait(now);
                    }
                    if *failure == bootstrap::Failure::TimedOut {
                        // The next one waits for what this one sent, unless it is a session.
                        if let Some(place) = place(&configuring.uri) {
                            let transfers = configuring.bootstrap.transfers();
                            self.closed.note(&place, transfers);
                        }
                        configuring.bootstrap.reconnected(now);
                    }
                } else if self.is_started && configuring.goes_on() && is_there {
                    // That server knows the device by this connection.
                    if !was_by_server {
                        self.has_bootstrapped(now);
                    }
                    self.forget_asked();
                    self.renew_connection(now);
                } else {
                    if !was_by_server && !self.is_bootstrapping() {
                        self.has_bootstrapped(now);
                    }
                    self.end_bootstrap(now);
                    self.listening.wait(now);
                }
            }
            self.events.push_back(Event::Bootstrap(event));
        }
        happened
    }

    /// Goes on with the servers that a bootstrap has left.
    fn configured(
        &mut self,
        changes: &Changes,
        accounts: &[ServerAccount],
        is_own: bool,
        objects: &mut dyn Objects,
        now: Duration,
    ) {
        // One that did not manage to deregister since the last bootstrap has had its time.
        for server in mem::take(&mut self.leaving) {
            self.discard(server, objects, now);
        }
        let known = self.records();
        let mut before = mem::take(&mut self.servers);
        let has_id = |id| move |account: &ServerAccount| account.short_server_id == id;
        let is_gone = |known: &Record| !accounts.iter().any(has_id(known.account.short_server_id));
        if is_own && (known.iter()).any(|known| known.is_blamed && is_gone(known)) {
            self.is_wary_until = Some(now.saturating_add(FORGOTTEN));
        }
        // Otherwise two servers that take each other's place could trigger without a limit.
        let replaced = (known.iter()).filter(|known| known.has_asked || is_gone(known));
        let inherited = (replaced.map(|known| known.triggers))
            .max_by_key(|triggers| triggers.limit.pause)
            .unwrap_or_default();
        for account in accounts {
            let is_written = |object, instance| {
                let instances = changes.of(object);
                instances.is_some_and(|instances| instances.contains_key(&instance))
            };
            let is_other = is_written(SECURITY, account.security_instance);
            let is_changed = is_written(SERVER, account.server_instance);
            let stays = |server: &mut Server<R>| {
                server.account == *account
                    && !is_other
                    && (!is_changed || server.client.is_settled())
            };
            let Some(mut server) = before.extract_if(.., stays).next() else {
                let mut known = known.iter();
                let same = known.find(|known| has_id(account.short_server_id)(&known.account));
                let (is_blamed, triggers) = same.map_or((false, inherited), |same| {
                    // What others write there once more is no change.
                    let is_same = is_own || same.account == *account;
                    (same.is_blamed && is_same, same.triggers)
                });
                self.add(account.clone(), is_blamed, triggers, objects);
                continue;
            };
            let instance = account.server_instance;
            server.settings = Settings::read(instance, &self.config, objects);
            server.needs_help = false;
            server.client.set_retry(server.settings.retry);
            server.client.configured(changes, objects, now);
            self.servers.push(server);
        }
        self.sort();
        for server in before {
            // A new registration with the same server takes the place of this one.
            if (accounts.iter())
                .any(|account| server_at(&account.uri) == server_at(&server.account.uri))
            {
                self.discard(server, objects, now);
            } else {
                self.leave(server, objects, now);
            }
        }
    }
}

impl<R> Server<R> {
    /// Takes note of an attempt that has failed, the last one or not.
    fn failed(&mut self, failure: &Failure, is_last: bool, now: Duration) {
        self.accepted_at = None;
        if *failure == Failure::NotSent(SendError::TooFast) {
            // It was not sent, and is soon.
            return;
        }
        self.failures = self.failures.saturating_add(1);
        if is_last {
            self.has_failed = true;
            self.stage = Stage::Failed(now);
        } else if self.stage == Stage::Trying
            && !self.settings.block
            && self.failures >= self.settings.retry.count
        {
            self.stage = Stage::Settled;
        }
        let is_refused = matches!(failure, Failure::Refused { code, .. } if is_rejection(*code));
        self.needs_help |= is_last || is_refused && self.settings.bootstrap;
    }

    /// Whether it is a reason to bootstrap.
    fn needs_bootstrap(&self, are_lost: bool) -> bool {
        self.needs_help && (are_lost || self.settings.bootstrap)
    }

    /// When the registration will have lasted for long enough, if it does.
    fn proven_at(&self) -> Option<Duration> {
        Some(self.accepted_at?.saturating_add(PROOF))
    }
}

/// What still counts of connections that are closed.
#[derive(Default)]
struct Closed {
    /// The requests that nobody acknowledged, by the [`place`] of the server, and until when they count.
    /// Others to the same server wait for that (RFC 7252, section 4.7).
    outstanding: Vec<(String, Duration)>,
    /// What each server was sent that has not responded since, by [`server_at`]. Those with a connection
    /// are among them.
    probing: Vec<((bool, String), Probing)>,
}

impl Closed {
    /// Remembers what was sent on a connection that is closed. The requests count among
    /// [`MAX_OUTSTANDING`] already.
    fn note(&mut self, place: &str, transfers: &Transfers) {
        let until = transfers.requests_until();
        (self.outstanding).extend(until.map(|until| (place.into(), until)));
        self.note_probing((false, place.into()), transfers.probing());
    }

    fn note_probing(&mut self, server: (bool, String), probing: Probing) {
        if let Some((_, known)) = self.probing.iter_mut().find(|(at, _)| *at == server) {
            *known = probing.max(*known);
            return;
        }
        if self.probing.len() >= MAX_PROBED {
            let ends = |index: &usize| self.probing.get(*index).map(|(_, it)| it.until());
            if let Some(first) = (0..self.probing.len()).min_by_key(ends) {
                self.probing.swap_remove(first);
            }
        }
        self.probing.push((server, probing));
    }
}

/// The server that a URI is of, also when it is written in another way: whether it is over DTLS, and
/// the host and the port. The Registers of all accounts with the same one go to one server.
fn server_at(uri: &str) -> (bool, String) {
    let is_secure = uri
        .get(..5)
        .is_some_and(|it| it.eq_ignore_ascii_case("coaps"));
    let Some(parts) = ServerUri::parse(uri) else {
        return (is_secure, uri.into());
    };
    let port = parts.port.unwrap_or(if is_secure { 5684 } else { 5683 });
    let host = parts.host.to_lowercase();
    (is_secure, alloc::format!("{host} {port}"))
}

/// Where the server is, for all that has to be the same for two connections to have one limit of
/// requests. `None` over DTLS, where each connection is a session of its own (RFC 7252, section 9.1.1).
fn place(uri: &str) -> Option<String> {
    let (is_secure, place) = server_at(uri);
    (!is_secure).then_some(place)
}

/// Whether the server does not want the device, and does not only say that it cannot do it now, as
/// it does with class 5.
fn is_rejection(code: StatusCode) -> bool {
    (StatusCode::BAD_REQUEST..StatusCode::INTERNAL_SERVER_ERROR).contains(&code)
        && code != StatusCode::REQUEST_ENTITY_INCOMPLETE
        && code != StatusCode::TOO_MANY_REQUESTS
}

impl Peer {
    /// What the client of this server says.
    fn event(self, event: crate::Event) -> Option<Event> {
        Some(Event::Server {
            short_server_id: self.short_server_id?,
            event,
        })
    }
}

/// Whether this is a request, by the class of its code (RFC 7252, section 3).
fn is_request(datagram: &[u8]) -> bool {
    datagram.get(1).is_some_and(|code| (1..0x20).contains(code))
}

/// What a server gets to that the device is done with.
fn no_objects() -> [Device; 0] {
    []
}
