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
//!   until it was registered with once. That is so after each bootstrap, and after each
//!   [`start`](Endpoint::start).
//! - It bootstraps when a server has failed whose Bootstrap on Registration Failure (16) is not
//!   false, and when all have, whatever that says. A server has failed when all attempts have
//!   ([`Retry::sequence_count`]).
//! - Such a server also makes it bootstrap at once when it refuses a Register with a code of class
//!   4 (table E.2-2). But it does so only once until it accepts one: when the bootstrap did not help,
//!   the attempts have to fail first.
//! - It bootstraps when a server executes Bootstrap-Request Trigger
//!   ([`Server::can_bootstrap`](crate::objects::Server::can_bootstrap)).
//!
//! What the specification leaves open, it does so:
//!
//! - Of servers with the same order the one with the lower instance is first.
//! - A server that has failed, and the bootstrap when there is no server, is tried again after
//!   [`Config::start_over_after`]. So the device is never lost for good.
//! - The other servers are not disturbed by a bootstrap. When it is done, the registrations with
//!   servers whose accounts are the same stay. Where an account is gone the device deregisters, and
//!   the server has no access to the objects any more. With all others it starts from the beginning.
//!   An account whose instance of the Security object was written is not the same: the device
//!   cannot tell whether the key is.
//! - A bootstrap that fails changes nothing.
//!
//! It takes the accounts from the objects when it starts and after each bootstrap. An application
//! that changes them by itself has to call [`start`](Endpoint::start) again.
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
//!         // Store the changes.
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
//!         Transmit::Close(peer) => {
//!             // Close its connection.
//!         }
//!     }
//! }
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```

#[cfg(test)]
mod tests;

use alloc::{collections::VecDeque, vec::Vec};
use core::{mem, time::Duration};

use lwm2m_core::{
    bootstrap::BootstrapRequest,
    coap::Packet,
    data::{DataFormat, Node},
    path::Path,
    random::Random,
    registration::Register,
    status::StatusCode,
};

use crate::{
    Answer, Client, Error, Failure, Objects, RegistrationError, Retry, SendValuesError, Sleep,
    Ticket,
    bootstrap::{
        self, Bootstrap, Changes, NoAccount, ServerAccount,
        view::{SECURITY, SERVER, View},
    },
    objects::Device,
};

/// Resources of the Server object (LwM2M Core 1.1, table E.2-2).
const BOOTSTRAP_TRIGGER: u16 = 9;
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

/// The least that [`Config::start_over_after`] is, so that attempts that fail at once do not take
/// all of the processor.
const LEAST_PAUSE: Duration = Duration::from_secs(1);

/// How an [`Endpoint`] behaves. The default has the values the specifications give, where they do:
/// start from it, and set the fields that differ.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Config {
    /// Of the client of each server.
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
    /// How long after the last attempt to register with a server has failed it all begins again for
    /// that server, unless a bootstrap changes that. The same goes for a bootstrap that has failed
    /// when there is no server. The default is 15 minutes, and less than a second counts as one.
    pub start_over_after: Duration,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            client: crate::Config::default(),
            bootstrap: bootstrap::Config::default(),
            preferred_format: None,
            start_over_after: Duration::from_secs(15 * 60),
        }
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
    /// The bootstrap says so. What came of [`Event::Finished`](bootstrap::Event::Finished) is done
    /// already, except to store it, and to purge the account of the bootstrap server when that is
    /// due.
    Bootstrap(bootstrap::Event),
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

/// What an [`Endpoint`] has its caller do with a connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Transmit {
    /// Send this datagram.
    ///
    /// When there is no connection yet, make one, and call [`Endpoint::connected`]. The datagram can
    /// be dropped then: what matters is sent again.
    Datagram(Peer, Vec<u8>),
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
}

impl Settings {
    /// With the defaults of the specification (LwM2M Core 1.1, table 6.2.1.1.-1), or those of
    /// `retry`, for what is not there.
    fn read(instance: u16, mut retry: Retry, objects: &mut dyn Objects) -> Self {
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
        match number(SEQUENCE_DELAY) {
            // There is to be no other sequence.
            Some(u32::MAX) => retry.sequence_count = 1,
            delay => retry.sequence_delay = delay.map_or(retry.sequence_delay, seconds),
        }
        Self {
            order: view.of_server(instance, PRIORITY_ORDER),
            delay,
            block: view.is_true(instance, FAILURE_BLOCK).unwrap_or(false),
            bootstrap: view.is_true(instance, BOOTSTRAP_ON_FAILURE).unwrap_or(true),
            retry,
        }
    }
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
    /// All attempts have failed. It begins again at this time.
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
    /// Whether it was registered with since the endpoint has the account.
    was_registered: bool,
    /// Whether the endpoint has bootstrapped because the server refused, and it still does.
    was_refused: bool,
    connected: bool,
    /// Whether to close the connection once all is sent.
    close: bool,
}

struct Configuring<R> {
    peer: Peer,
    bootstrap: Bootstrap<R>,
    connected: bool,
    /// When to forget it, once it is done.
    until: Option<Duration>,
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
/// The Security object has to be among the objects, and says who the servers are. What one server
/// changes, the clients of the others are told.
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
    /// When to bootstrap again, as there is no server.
    bootstrap_at: Option<Duration>,
    next_peer: u32,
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
        Client::new(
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
            bootstrap_at: None,
            next_peer: 0,
            closing: VecDeque::new(),
            events: VecDeque::new(),
        };
        endpoint.config.bootstrap.version = endpoint.parameters.version;
        (endpoint.bootstrap_request()).write(&mut Packet::new(), endpoint.parameters.version)?;
        Ok(endpoint)
    }

    /// Registers with the servers that the objects have accounts of, in their order, or bootstraps
    /// when there are none. From then on it goes on by itself.
    ///
    /// Whatever was under way ends. The servers are not told that a registration ends, as a new one
    /// takes its place: call [`deregister`](Self::deregister) before when that is not so.
    ///
    /// It is an error when the device has no account of any server, nor of a bootstrap server.
    pub fn start(&mut self, objects: &mut dyn Objects, now: Duration) -> Result<(), NoAccount> {
        self.end_bootstrap();
        for server in mem::take(&mut self.servers)
            .into_iter()
            .chain(mem::take(&mut self.leaving))
        {
            self.discard(server);
        }
        for account in bootstrap::servers(objects) {
            self.add(account, false, objects);
        }
        if self.servers.is_empty() {
            self.start_bootstrap(objects, now)?;
        }
        self.process(objects, now);
        Ok(())
    }

    /// Bootstraps now, while the registrations stay as they are. Does nothing when a bootstrap is
    /// under way, or waits to be tried again.
    pub fn bootstrap(&mut self, objects: &mut dyn Objects, now: Duration) -> Result<(), NoAccount> {
        self.start_bootstrap(objects, now)?;
        self.process(objects, now);
        Ok(())
    }

    /// Ends all registrations, and does nothing more until [`start`](Self::start) is called. There
    /// is an [`Event::Deregistered`](crate::Event::Deregistered) or
    /// [`Event::DeregisterFailed`](crate::Event::DeregisterFailed) of each server that it has a
    /// registration with, and a connection to. [`is_active`](Self::is_active) says when all is done.
    pub fn deregister(&mut self, objects: &mut dyn Objects, now: Duration) {
        self.end_bootstrap();
        for server in mem::take(&mut self.servers) {
            self.leave(server, now);
        }
        self.process(objects, now);
    }

    /// Whether it has a server to register or to deregister with, or to bootstrap from.
    pub fn is_active(&self) -> bool {
        !self.servers.is_empty()
            || !self.leaving.is_empty()
            || self.bootstrap.is_some()
            || self.bootstrap_at.is_some()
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
            return configuring.until.is_none().then_some(account);
        }
        let server = self.servers.iter().find(|server| server.peer == peer)?;
        Some(server.account.security_instance)
    }

    /// Tells it that there is a new connection to this peer, also in place of another
    /// ([`Client::reconnected`]).
    pub fn connected(&mut self, peer: Peer, objects: &mut dyn Objects, now: Duration) {
        if let Some(server) = self.server(peer) {
            server.connected = true;
            server.client.reconnected(now);
        } else if let Some(configuring) = self.configuring(peer) {
            configuring.connected = true;
            configuring.bootstrap.reconnected(now);
        }
        self.process(objects, now);
    }

    /// Tells it that the connection to this peer has ended, or that one could not be made
    /// ([`Client::disconnected`]).
    ///
    /// One that could not be made is asked for again with the next transmission of the message that
    /// it was for.
    pub fn disconnected(&mut self, peer: Peer, objects: &mut dyn Objects, now: Duration) {
        if let Some(server) = self.server(peer) {
            // A server cannot reach a client that is registered without one.
            if mem::take(&mut server.connected) || server.client.is_registered() {
                server.client.disconnected(now);
            }
        } else if let Some(configuring) = self.configuring(peer)
            && mem::take(&mut configuring.connected)
        {
            configuring.bootstrap.disconnected(now);
        }
        self.process(objects, now);
    }

    /// Takes a datagram from this peer, and has `objects` do what it asks.
    pub fn receive(
        &mut self,
        peer: Peer,
        datagram: &[u8],
        objects: &mut dyn Objects,
        now: Duration,
    ) {
        if let Some(server) = self.servers.iter_mut().find(|server| server.peer == peer) {
            server.client.receive(datagram, objects, now);
        } else if let Some(server) = self.leaving.iter_mut().find(|server| server.peer == peer) {
            server.client.receive(datagram, &mut no_objects(), now);
        } else if let Some(configuring) = self.configuring(peer) {
            configuring.bootstrap.receive(datagram, objects, now);
        }
        self.process(objects, now);
    }

    /// Does what is due.
    pub fn handle_timeout(&mut self, objects: &mut dyn Objects, now: Duration) {
        let is_due = |at: Option<Duration>| at.is_some_and(|at| at <= now);
        for server in &mut self.servers {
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
                configuring.bootstrap.handle_timeout(objects, now);
            }
            if is_due(configuring.until) {
                self.end_bootstrap();
            }
        }
        if is_due(self.bootstrap_at) {
            self.bootstrap_at = None;
            // Without an account there is nothing left to do.
            let _ = self.start_bootstrap(objects, now);
        }
        self.process(objects, now);
    }

    /// When to call [`handle_timeout`](Self::handle_timeout), if nothing happens before.
    pub fn poll_timeout(&self) -> Option<Duration> {
        let clients = self.servers.iter().chain(&self.leaving);
        let bootstrap = self.bootstrap.iter();
        (clients.filter_map(|server| server.client.poll_timeout()))
            .chain(bootstrap.filter_map(|configuring| configuring.bootstrap.poll_timeout()))
            .chain(self.own_timeout())
            .min()
    }

    /// What to do next with a connection.
    pub fn poll_transmit(&mut self, now: Duration) -> Option<Transmit> {
        if let Some(peer) = self.closing.pop_front() {
            return Some(Transmit::Close(peer));
        }
        for server in self.servers.iter_mut().chain(&mut self.leaving) {
            if let Some(datagram) = server.client.poll_transmit(now) {
                return Some(Transmit::Datagram(server.peer, datagram));
            }
            if mem::take(&mut server.close) {
                server.connected = false;
                let peer = server.peer;
                // It is only among those that leave when it is done.
                self.leaving.retain(|server| server.peer != peer);
                return Some(Transmit::Close(peer));
            }
        }
        let configuring = self.bootstrap.as_mut()?;
        let datagram = configuring.bootstrap.poll_transmit(now)?;
        Some(Transmit::Datagram(configuring.peer, datagram))
    }

    /// What happened next.
    pub fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    /// When the device may sleep, and until when, by all of its servers: see
    /// [`Client::may_sleep`]. It may not while a bootstrap is under way.
    pub fn may_sleep(&self) -> Option<Sleep> {
        if !self.closing.is_empty() {
            return None;
        }
        let mut from = Duration::ZERO;
        let mut until = self.own_timeout();
        if let Some(configuring) = &self.bootstrap {
            let at = configuring.bootstrap.waits_until()?;
            until = until.into_iter().chain([at]).min();
        }
        for server in self.servers.iter().chain(&self.leaving) {
            let sleep = server.client.may_sleep()?;
            from = from.max(sleep.from);
            until = until.into_iter().chain(sleep.until).min();
        }
        (until.is_none_or(|until| from < until)).then_some(Sleep { from, until })
    }

    /// Sends an Update to each server it is registered with, even if nothing changed.
    pub fn update(&mut self, objects: &mut dyn Objects, now: Duration) {
        for server in &mut self.servers {
            server.client.update(now);
        }
        self.process(objects, now);
    }

    /// Tells it that the application has changed the instances of the objects, or a lifetime in the
    /// Server object ([`Client::objects_changed`]). When it has changed the accounts of the servers,
    /// call [`start`](Self::start) in place of this.
    pub fn objects_changed(&mut self, objects: &mut dyn Objects, now: Duration) {
        for server in &mut self.servers {
            server.client.objects_changed(objects, now);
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
            Stage::Delayed(at) | Stage::Failed(at) => Some(at),
            Stage::Waiting | Stage::Trying | Stage::Settled => None,
        });
        let until = self.bootstrap.as_ref().and_then(|it| it.until);
        stages.chain(self.bootstrap_at).chain(until).min()
    }

    fn start_over_at(&self, now: Duration) -> Duration {
        now.saturating_add(self.config.start_over_after.max(LEAST_PAUSE))
    }

    fn bootstrap_request(&self) -> BootstrapRequest {
        let mut request = BootstrapRequest::new("");
        request.endpoint.clone_from(&self.parameters.endpoint);
        request.preferred_format = self.config.preferred_format;
        request
    }

    /// Puts a server in its place in the order.
    fn add(&mut self, account: ServerAccount, was_refused: bool, objects: &mut dyn Objects) {
        let instance = account.server_instance;
        let settings = Settings::read(instance, self.config.client.retry, objects);
        let mut config = self.config.client.clone();
        config.server_instance = instance;
        config.retry = settings.retry;
        let client = Client::new(
            self.parameters.clone(),
            objects,
            config,
            self.random.clone(),
        );
        // `new` has checked the parameters.
        let Ok(client) = client else { return };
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
            was_refused,
            connected: false,
            close: false,
        });
        self.sort();
    }

    fn sort(&mut self) {
        (self.servers)
            .sort_by_key(|server| (server.settings.order, server.account.server_instance));
    }

    /// Deregisters from a server that the endpoint is done with, if there is a need to.
    fn leave(&mut self, mut server: Server<R>, now: Duration) {
        if server.connected && server.client.has_to_leave() {
            server.client.deregister(now);
            self.leaving.push(server);
        } else {
            self.discard(server);
        }
    }

    /// Is done with a server at once.
    fn discard(&mut self, mut server: Server<R>) {
        server.client.drop_sending(Failure::Unregistered);
        while let Some(event) = server.client.poll_event() {
            self.events.extend(server.peer.event(event));
        }
        self.closing.push_back(server.peer);
    }

    /// Bootstraps, unless a bootstrap is under way.
    fn start_bootstrap(
        &mut self,
        objects: &mut dyn Objects,
        now: Duration,
    ) -> Result<(), NoAccount> {
        if let Some(configuring) = &self.bootstrap
            && configuring.until.is_none()
        {
            return Ok(());
        }
        let bootstrap = Bootstrap::new(
            self.bootstrap_request(),
            self.config.bootstrap.clone(),
            self.random.clone(),
        );
        // `new` has checked the parameters.
        let mut bootstrap = bootstrap.map_err(|_| NoAccount)?;
        bootstrap.start(objects, now)?;
        self.end_bootstrap();
        self.bootstrap = Some(Configuring {
            peer: self.new_peer(None),
            bootstrap,
            connected: false,
            until: None,
        });
        Ok(())
    }

    fn end_bootstrap(&mut self) {
        self.bootstrap_at = None;
        if let Some(configuring) = self.bootstrap.take() {
            self.closing.push_back(configuring.peer);
        }
    }

    /// Goes on with what the clients and the bootstrap have done, until there is no more.
    fn process(&mut self, objects: &mut dyn Objects, now: Duration) {
        loop {
            let (happened, has_failed) = self.take_client_events(objects, now);
            let configured = self.take_bootstrap_events(objects, now);
            let advanced = self.advance(now);
            // A server that has failed may be on its next attempts by now, and those that wait do
            // so for one that has failed.
            let is_lost = |server: &Server<R>| server.has_failed || server.stage == Stage::Waiting;
            if has_failed && self.servers.iter().all(is_lost) {
                // Without an account they are only tried again.
                let _ = self.start_bootstrap(objects, now);
            }
            if !happened && !configured && !advanced {
                return;
            }
        }
    }

    /// Begins with the servers that have their turn. Returns whether there was one.
    fn advance(&mut self, now: Duration) -> bool {
        let mut is_blocked = false;
        let mut advanced = false;
        for server in &mut self.servers {
            let is_ordered = server.settings.order.is_some();
            if matches!(server.stage, Stage::Failed(at) if at <= now) {
                server.stage = Stage::Waiting;
            }
            if server.stage == Stage::Waiting && !(is_ordered && is_blocked) {
                let delay = match server.was_registered {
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

    /// Returns whether there were any, and whether a server has failed.
    fn take_client_events(&mut self, objects: &mut dyn Objects, now: Duration) -> (bool, bool) {
        let start_over_at = self.start_over_at(now);
        let (mut happened, mut has_failed) = (false, false);
        let mut index = 0;
        while let Some(server) = self.servers.get_mut(index) {
            let Some(event) = server.client.poll_event() else {
                index += 1;
                continue;
            };
            happened = true;
            let peer = server.peer;
            let mut bootstrap = false;
            match &event {
                crate::Event::Registered => {
                    server.stage = Stage::Settled;
                    server.failures = 0;
                    server.has_failed = false;
                    server.was_registered = true;
                    server.was_refused = false;
                }
                crate::Event::RegisterFailed { failure, retry_at } => {
                    bootstrap = server.failed(failure, retry_at.is_none(), start_over_at);
                    has_failed |= retry_at.is_none();
                }
                crate::Event::Disabled { .. } => server.close = true,
                crate::Event::Executed(Path::Resource(SERVER, _, BOOTSTRAP_TRIGGER)) => {
                    bootstrap = true;
                }
                _ => {}
            }
            if let crate::Event::RegisterFailed { failure, .. }
            | crate::Event::RegistrationLost(failure) = &event
                && matches!(failure, Failure::TimedOut | Failure::Expired)
                && mem::take(&mut server.connected)
            {
                // The server may have another address by now.
                self.closing.push_back(peer);
            }
            self.tell_others(peer, &event, objects, now);
            self.events.extend(peer.event(event));
            if bootstrap {
                // A server that asks for it without an account has to do without.
                let _ = self.start_bootstrap(objects, now);
            }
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
        (happened, has_failed)
    }

    /// Tells the other clients what this one's server did.
    fn tell_others(
        &mut self,
        peer: Peer,
        event: &crate::Event,
        objects: &mut dyn Objects,
        now: Duration,
    ) {
        let (path, executed) = match *event {
            crate::Event::Written(path)
            | crate::Event::Created(path)
            | crate::Event::Deleted(path) => (path, None),
            crate::Event::Executed(Path::Resource(object, instance, resource)) => {
                let executed = (object == SERVER).then_some((instance, resource));
                (Path::Instance(object, instance), executed)
            }
            _ => return,
        };
        for other in self.servers.iter_mut().filter(|other| other.peer != peer) {
            if let Some((instance, resource)) = executed
                && instance == other.account.server_instance
            {
                other.client.executed(resource, objects, now);
            }
            other.client.values_changed(path, objects, now);
            other.client.objects_changed(objects, now);
        }
    }

    /// Returns whether there were any.
    fn take_bootstrap_events(&mut self, objects: &mut dyn Objects, now: Duration) -> bool {
        let mut happened = false;
        while let Some(configuring) = &mut self.bootstrap
            && let Some(event) = configuring.bootstrap.poll_event()
        {
            happened = true;
            match &event {
                bootstrap::Event::Finished {
                    changes, servers, ..
                } => {
                    configuring.until = Some(now.saturating_add(LINGER));
                    self.configured(changes, servers, objects, now);
                }
                bootstrap::Event::Failed { retry_at, .. } => {
                    if retry_at.is_none() {
                        self.end_bootstrap();
                        if self.servers.is_empty() {
                            self.bootstrap_at = Some(self.start_over_at(now));
                        }
                    } else if mem::take(&mut configuring.connected) {
                        // The server may have another address by now.
                        self.closing.push_back(configuring.peer);
                    }
                }
                _ => {}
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
        objects: &mut dyn Objects,
        now: Duration,
    ) {
        // One that did not manage to deregister since the last bootstrap has had its time.
        for server in mem::take(&mut self.leaving) {
            self.discard(server);
        }
        let mut before = mem::take(&mut self.servers);
        for account in accounts {
            let is_same =
                |server: &Server<R>| server.account.short_server_id == account.short_server_id;
            let index = before.iter().position(is_same);
            let was_refused = index
                .and_then(|index| before.get(index))
                .is_some_and(|server| server.was_refused);
            let written = (changes.of(SECURITY))
                .is_some_and(|instances| instances.contains_key(&account.security_instance));
            let stays = |server: &mut Server<R>| {
                server.account == *account && !written && server.client.is_settled()
            };
            let Some(mut server) = before.extract_if(.., stays).next() else {
                self.add(account.clone(), was_refused, objects);
                continue;
            };
            let instance = account.server_instance;
            server.settings = Settings::read(instance, self.config.client.retry, objects);
            server.stage = Stage::Settled;
            server.client.set_retry(server.settings.retry);
            server.client.objects_changed(objects, now);
            self.servers.push(server);
        }
        self.sort();
        for server in before {
            // A new registration with the same server takes the place of this one.
            if (accounts.iter()).any(|account| account.uri == server.account.uri) {
                self.discard(server);
            } else {
                self.leave(server, now);
            }
        }
    }
}

impl<R> Server<R> {
    /// Takes note of an attempt that has failed, the last one or not. Returns whether to bootstrap.
    fn failed(&mut self, failure: &Failure, is_last: bool, start_over_at: Duration) -> bool {
        self.failures = self.failures.saturating_add(1);
        if is_last {
            self.has_failed = true;
            self.stage = Stage::Failed(start_over_at);
        } else if self.stage == Stage::Trying
            && !self.settings.block
            && self.failures >= self.settings.retry.count
        {
            self.stage = Stage::Settled;
        }
        // With one of class 5 the server cannot do it now.
        let is_refused = matches!(
            failure,
            Failure::Refused { code }
                if (StatusCode::BAD_REQUEST..StatusCode::INTERNAL_SERVER_ERROR).contains(code)
        );
        let is_first_refusal = is_refused && !self.was_refused;
        self.was_refused |= is_refused;
        self.settings.bootstrap && (is_last || is_first_refusal)
    }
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

/// What a server gets to that the device is done with.
fn no_objects() -> [Device; 0] {
    []
}
