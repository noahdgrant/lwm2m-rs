use alloc::vec::Vec;
use core::{
    cell::{RefCell, RefMut},
    fmt,
    future::{Future, pending, poll_fn},
    pin::pin,
    task::Poll,
    time::Duration,
};

use embassy_futures::{
    select::{Either5, select5},
    yield_now,
};
use embassy_net::{IpAddress, Stack, udp::PacketMetadata};
use embassy_sync::{blocking_mutex::raw::NoopRawMutex, signal::Signal};
use embassy_time::Instant;
use lwm2m_client::{
    Answer, Error, Objects, RegistrationError, SendValuesError, Ticket,
    bootstrap::{self, Changes, Event as BootstrapSaid},
    endpoint::{self, Config, Event, Peer, Transmit},
};
use lwm2m_core::{
    data::{DataFormat, Node},
    path::Path,
    random::Random,
    registration::{ProtocolVersion, Register},
};

#[cfg(feature = "dtls")]
use crate::DtlsFailure;
#[cfg(feature = "dtls")]
use crate::link::Last;
use crate::{
    bootstrap::default_bootstrap_config,
    client::{
        DATAGRAMS, Waiting, Waits, default_client_config, own_address, until, until_network,
        until_sleep,
    },
    link::{Arrived, Link, Machine, Remote},
    time::now,
};

/// How long the last datagrams of a connection have before its socket is used for another. The
/// first is sent again after at least 2 seconds (RFC 7252, section 4.8), so the next connection
/// waits for one retransmission at most.
const GRACE: Duration = Duration::from_secs(2);

/// [`default_client_config`] for each server and [`default_bootstrap_config`] for the bootstrap, but
/// with attempts that end, as [`lwm2m_client::Config::default`] has them. Only then does the endpoint
/// go on to the next server, or bootstrap.
///
/// Each server can make the device hold as much as the one of a [`Client`](crate::Client) can, and
/// the bootstrap server its part at the same time. The heap has to have room for all: without DTLS
/// some 128 KiB for two servers and the bootstrap server, and 80 KiB for one and the bootstrap
/// server, if all of them mean harm. That is what was measured, and no guarantee.
///
/// Over [DTLS](crate#dtls) 128 KiB is not enough for two servers and the bootstrap server: it ran out
/// of memory when all of them meant harm. 144 KiB was enough in 100 courses, and what datagrams that
/// others forge during a handshake take comes on top, some 11 KiB more than a session.
///
/// A device with less, such as 128 KiB of RAM in all, does best with one server. After that,
/// `max_transfers` of `client.transfers` saves the most, and the other limits little on their own.
/// Smaller blocks do not save any. The README of the example for the STM32 Nucleo board has the
/// figures.
///
/// [`Config::protected`] of it turns on what protects the device and breaks a rule of the
/// specification: see [`lwm2m_client::endpoint`](lwm2m_client::endpoint#protections).
pub fn default_endpoint_config() -> Config {
    let mut config = Config::default();
    let (client, bootstrap) = (config.client.retry, config.bootstrap.retry);
    config.client = default_client_config();
    config.client.retry = client;
    config.bootstrap = default_bootstrap_config();
    config.bootstrap.retry = bootstrap;
    config
}

/// The memory of the `S` sockets of an [`Endpoint`]: each has twice `N` bytes each way, and all
/// share `N` for the datagram that is read. [`Buffers`](crate::Buffers) says what `N` is for.
///
/// A `static` is the place for them, such as in a `ConstStaticCell` of `static_cell`. That way they
/// are never on the stack, and as they are all zeros they take no flash.
pub struct EndpointBuffers<const S: usize, const N: usize = 1280> {
    received: [[[u8; N]; 2]; S],
    sent: [[[u8; N]; 2]; S],
    datagram: [u8; N],
}

impl<const S: usize, const N: usize> EndpointBuffers<S, N> {
    /// Empty ones.
    pub const fn new() -> Self {
        Self {
            received: [[[0; N]; 2]; S],
            sent: [[[0; N]; 2]; S],
            datagram: [0; N],
        }
    }
}

impl<const S: usize, const N: usize> Default for EndpointBuffers<S, N> {
    fn default() -> Self {
        Self::new()
    }
}

/// Why an [`Endpoint`] did not start.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum StartError {
    /// The device has no account of any server, nor of a bootstrap server.
    NoAccount,
    /// The device has accounts of more servers than there are sockets for. This is how many it may
    /// have.
    TooManyServers(usize),
    /// The object with this ID is not there: the Server object (1) or the Device object (3), which
    /// a device has to have.
    NoObject(u16),
    /// The device has accounts of several servers, and no Access Control object (2): see
    /// [`NeedsAccessControl`](endpoint::StartError::NeedsAccessControl).
    NeedsAccessControl,
}

impl From<endpoint::StartError> for StartError {
    fn from(error: endpoint::StartError) -> Self {
        match error {
            endpoint::StartError::NoObject(id) => Self::NoObject(id),
            endpoint::StartError::NeedsAccessControl => Self::NeedsAccessControl,
            _ => Self::NoAccount,
        }
    }
}

impl fmt::Display for StartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoAccount => f.write_str("the device has no account of any server"),
            Self::TooManyServers(most) => {
                write!(f, "the device has accounts of more than {most} servers")
            }
            Self::NoObject(id) => endpoint::StartError::NoObject(*id).fmt(f),
            Self::NeedsAccessControl => endpoint::StartError::NeedsAccessControl.fmt(f),
        }
    }
}

impl core::error::Error for StartError {}

/// A socket, and who it is for.
struct Line<'a> {
    link: Link<'a>,
    peer: Option<Peer>,
    /// The device's address on the way to the server, while it has one.
    address: Option<IpAddress>,
    last_address: Option<IpAddress>,
    /// Since when it is free, or is wanted for another peer.
    given_up_at: Option<Duration>,
}

impl Line<'_> {
    /// Its socket can be used for another peer, once what was sent has left.
    fn give_up(&mut self) {
        self.peer = None;
        self.given_up_at = Some(now());
    }

    /// Gives it up if its session has failed. For the next one the address is looked up again.
    fn check(&mut self) {
        if self.link.take_failed() {
            self.give_up();
        }
    }
}

struct State<O, R> {
    endpoint: endpoint::Endpoint<R>,
    version: ProtocolVersion,
    objects: O,
    waiting: Waiting<Event>,
    known: Known<IpAddress>,
    /// Whether the bootstrap server configures the device.
    is_configuring: bool,
    /// The end of a bootstrap, or of the bootstrap server's account, that is not stored yet.
    finished: Option<Event>,
    /// Whether there is a handshake.
    is_connecting: bool,
    /// Of those that the device has now, by their Short Server ID.
    #[cfg(feature = "dtls")]
    dtls_failures: Vec<(Option<u16>, DtlsFailure)>,
    /// The last session with each server. An account whose security changes has another peer, so
    /// what was with the earlier keys goes with that (LwM2M Transport 1.1, section 5.2.1).
    #[cfg(feature = "dtls")]
    last_sessions: Vec<(Peer, Last)>,
}

/// What the link of a peer talks to.
struct Side<'a, O, R> {
    state: &'a mut State<O, R>,
    peer: Peer,
}

impl<O: Objects, R: Random + Clone> Machine for Side<'_, O, R> {
    #[cfg(feature = "dtls")]
    fn random(&mut self, bytes: &mut [u8]) {
        self.state.endpoint.fill_random(bytes);
    }

    #[cfg(feature = "dtls")]
    fn last_session(&mut self) -> &mut Last {
        let sessions = &mut self.state.last_sessions;
        let known = sessions.iter().position(|(peer, _)| *peer == self.peer);
        let index = known.unwrap_or_else(|| {
            sessions.push((self.peer, Last::default()));
            sessions.len() - 1
        });
        &mut sessions[index].1
    }

    fn arrived(&mut self, arrived: Arrived<'_>) {
        let (
            peer,
            State {
                endpoint, objects, ..
            },
        ) = (self.peer, &mut *self.state);
        match arrived {
            Arrived::Datagram(datagram) => endpoint.receive(peer, datagram, objects, now()),
            #[cfg(feature = "dtls")]
            Arrived::Connected => {
                endpoint.connected(peer, objects, now());
                self.state.note_failure(peer, None);
            }
            #[cfg(feature = "dtls")]
            Arrived::Failed { failure, .. } => {
                if let Some(alert) = failure.alert() {
                    endpoint.alert_received(peer, alert, objects, now());
                }
                endpoint.disconnected(peer, objects, now());
                self.state.note_failure(peer, Some(failure));
            }
            #[cfg(feature = "dtls")]
            Arrived::Alert(alert) => endpoint.alert_noted(peer, alert, objects, now()),
        }
    }
}

impl Waits for Event {
    fn gives_way(&self) -> bool {
        matches!(self, Self::Server { event, .. } if event.gives_way())
    }
}

impl<O: Objects, R: Random + Clone> State<O, R> {
    /// Keeps why there is no session with this peer, and forgets that of servers that are gone.
    #[cfg(feature = "dtls")]
    fn note_failure(&mut self, peer: Peer, failure: Option<DtlsFailure>) {
        let id = peer.short_server_id();
        let endpoint = &self.endpoint;
        self.dtls_failures.retain(|(other, _)| {
            *other != id && other.is_none_or(|other| endpoint.client(other).is_some())
        });
        self.dtls_failures
            .extend(failure.map(|failure| (id, failure)));
    }

    /// Takes the events, and wakes who waits for one.
    fn collect(&mut self) {
        while let Some(event) = self.endpoint.poll_event() {
            if let Event::AccountPurged { .. } = event {
                self.finished = Some(event);
                continue;
            }
            if let Event::Bootstrap(said) = &event {
                self.is_configuring = matches!(
                    said,
                    BootstrapSaid::Started | BootstrapSaid::Inconsistent(_)
                );
                if matches!(said, BootstrapSaid::Finished { .. }) {
                    self.finished = Some(event);
                    continue;
                }
            }
            self.waiting.push(event);
        }
        self.waiting.end_turn();
        #[cfg(feature = "dtls")]
        self.last_sessions
            .retain(|(peer, _)| self.endpoint.security_instance(*peer).is_some());
    }

    /// Begins with new sockets. Those of a run that was dropped are gone.
    fn restart(&mut self) {
        // The objects have what is not a bootstrap, so it still has to be stored.
        self.finished = (self.finished.take()).filter(|it| !matches!(it, Event::Bootstrap(_)));
        self.is_connecting = false;
        self.endpoint.not_stored(&mut self.objects, now());
        let peers: Vec<_> = self.endpoint.peers().collect();
        for peer in peers {
            // One that only listens has nothing to send that would get it a new socket.
            let is_wanted = self.endpoint.security_instance(peer).is_some();
            if is_wanted && !self.endpoint.is_listening(peer) {
                (self.endpoint).connected(peer, &mut self.objects, now());
            } else {
                // There is no other connection to one that the device is done with.
                (self.endpoint).disconnected(peer, &mut self.objects, now());
            }
        }
        self.collect();
    }

    /// Takes note of the device's addresses, or that it has none now.
    fn network(&mut self, stack: &Stack<'_>, lines: &mut [Line<'_>], buffer: &mut [u8]) {
        if self.known.has_moved(own_addresses(stack)) {
            // Also when there is no line, such as between two attempts to register.
            self.endpoint.moved(now());
        }
        let mut is_back = false;
        let mut has_computed = false;
        for line in lines {
            let Some(peer) = line.peer else { continue };
            let address = own_address(stack, &line.link.server);
            let goes_on = address == line.last_address && line.link.is_connected();
            if address != line.address && has_computed && !goes_on {
                // It has its turn once the other tasks had theirs, and sends nothing until then.
                line.link.address = None;
                continue;
            }
            line.link.address = address;
            if address == line.address {
                continue;
            }
            line.address = address;
            if address.is_none() {
                continue;
            }
            let is_same = address == line.last_address;
            line.last_address = address;
            let side = &mut Side { state: self, peer };
            line.link.network_is_back(is_same, side);
            if !line.link.is_connected() {
                line.link.connect(buffer, &mut Side { state: self, peer });
                line.check();
                has_computed |= line.link.has_computed();
            } else if is_same && self.is_settled(peer) {
                is_back = true;
            } else if !is_same || !self.endpoint.has_outstanding(peer, now()) {
                // This sends again what was on its way.
                (self.endpoint).connected(peer, &mut self.objects, now());
            }
        }
        if is_back {
            // A server may have given up on a request to the device in the meantime.
            self.endpoint.update(&mut self.objects, now());
        }
    }

    /// Whether the peer goes on as it was when the device is back at the same address.
    fn is_settled(&self, peer: Peer) -> bool {
        let is_there = self.endpoint.security_instance(peer).is_some();
        match peer.short_server_id() {
            // One that leaves can have the number of another.
            Some(id) => {
                let client = self.endpoint.client(id).filter(|_| is_there);
                client.is_some_and(|client| client.is_registered())
            }
            // It also waits for its last answer, once the changes are stored.
            None => {
                let is_waiting = self.finished.is_some() || self.endpoint.is_listening(peer);
                self.is_configuring || is_waiting || !is_there
            }
        }
    }

    /// Sends what there is to send. A datagram that there is no network, no room or no socket for is
    /// lost, as it may be on its way. Waiting for room would let the servers make the device hold
    /// more and more answers.
    ///
    /// It ends early when a link has computed, as the other tasks then run first.
    fn transmit(
        &mut self,
        stack: &Stack<'_>,
        lines: &mut [Line<'_>],
        address: &mut impl FnMut(&O, u16) -> Option<Remote>,
        buffer: &mut [u8],
    ) {
        while !has_computed(lines) {
            let Some(transmit) = self.endpoint.poll_transmit(now()) else {
                break;
            };
            match transmit {
                Transmit::Close(peer) => {
                    // What it has left to send is still sent.
                    for line in lines.iter_mut().filter(|line| line.peer == Some(peer)) {
                        line.link.close(buffer);
                        line.give_up();
                    }
                }
                Transmit::Connect(peer) => {
                    if !lines.iter().any(|line| line.peer == Some(peer)) {
                        self.connect(peer, stack, lines, address, buffer);
                    }
                }
                Transmit::Datagram(peer, datagram) => {
                    match lines.iter_mut().find(|line| line.peer == Some(peer)) {
                        Some(line) => {
                            let side = &mut Side { state: self, peer };
                            if !line.link.send(&datagram, buffer, side) {
                                self.endpoint.not_sent(peer, &datagram);
                            }
                            line.check();
                        }
                        None => {
                            // After a `restart` the endpoint takes it that there is one.
                            self.endpoint.not_sent(peer, &datagram);
                            self.connect(peer, stack, lines, address, buffer);
                        }
                    }
                }
                _ => debug_assert!(false, "the endpoint wants what is not known here"),
            }
        }
    }

    /// Has a socket for this peer, if one is free and there is an address. The endpoint then sends
    /// again what it was for.
    fn connect(
        &mut self,
        peer: Peer,
        stack: &Stack<'_>,
        lines: &mut [Line<'_>],
        address: &mut impl FnMut(&O, u16) -> Option<Remote>,
        buffer: &mut [u8],
    ) {
        let instance = self.endpoint.security_instance(peer);
        // The application may have deleted it.
        let instance = instance.filter(|instance| has_account(&mut self.objects, *instance));
        let Some(server) = instance.and_then(|instance| address(&self.objects, instance)) else {
            return;
        };
        let Some(line) = self.free(lines) else { return };
        line.link.open(server, self.version);
        line.peer = Some(peer);
        line.address = own_address(stack, &line.link.server);
        line.link.address = line.address;
        line.last_address = line.address;
        line.given_up_at = None;
        if !line.link.is_connected() {
            line.link.connect(buffer, &mut Side { state: self, peer });
            line.check();
        } else if line.address.is_some() {
            // Without an address nothing can leave. `network` says when there is one.
            (self.endpoint).connected(peer, &mut self.objects, now());
        }
    }

    /// A socket that nobody needs any more. There are enough for all servers and the bootstrap
    /// server, but those that the device deregisters from after a bootstrap may still have theirs.
    fn free<'l, 'a>(&mut self, lines: &'l mut [Line<'a>]) -> Option<&'l mut Line<'a>> {
        let now = now();
        let is_over = |line: &Line<'_>| (line.given_up_at).is_some_and(|at| at + GRACE <= now);
        let free = lines
            .iter_mut()
            .position(|line| line.peer.is_none() && (is_over(line) || line.link.is_flushed()));
        if let Some(line) = free {
            return lines.get_mut(line);
        }
        let mut found = None;
        for line in lines {
            let Some(peer) = line.peer else { continue };
            let is_known = self.endpoint.security_instance(peer).is_some();
            let leaves =
                self.endpoint.is_spare(peer) || peer.short_server_id().is_some() && !is_known;
            if !leaves {
                continue;
            }
            line.given_up_at.get_or_insert(now);
            if is_over(line) {
                found = Some((peer, line));
            }
        }
        let (peer, line) = found?;
        (self.endpoint).disconnected(peer, &mut self.objects, now);
        Some(line)
    }

    /// Takes a datagram, if there is one.
    fn receive(&mut self, lines: &mut [Line<'_>], buffer: &mut [u8]) -> bool {
        for line in lines {
            let Some(peer) = line.peer else { continue };
            if line.link.receive(buffer, &mut Side { state: self, peer }) {
                line.check();
                return true;
            }
        }
        false
    }

    /// Ends each session that is to be replaced, once nothing is under way there, and has the device
    /// register again, which begins the next one (LwM2M Transport 1.1, section 6.4.3). Gives whether
    /// there was one.
    fn replace_worn(&mut self, lines: &mut [Line<'_>], buffer: &mut [u8]) -> bool {
        let mut has_ended = false;
        for line in lines.iter_mut().filter(|line| line.link.is_worn()) {
            let Some(peer) = line.peer else { continue };
            // One that leaves can have the number of another.
            let is_there = self.endpoint.security_instance(peer).is_some();
            let client = peer.short_server_id().filter(|_| is_there);
            let client = client.and_then(|id| self.endpoint.client(id));
            if self.finished.is_none() && client.is_some_and(|client| client.is_quiet()) {
                line.link.close(buffer);
                (self.endpoint).connected(peer, &mut self.objects, now());
                has_ended = true;
            }
        }
        has_ended
    }

    /// Forgets the last sessions that are too old, and gives when the next one will be.
    #[cfg(feature = "dtls")]
    fn forget_old_sessions(&mut self) -> Option<Duration> {
        let now = now();
        let sessions = self.last_sessions.iter_mut();
        let next = sessions.filter_map(|(_, last)| last.forget_old(now)).min();
        self.last_sessions.retain(|(_, last)| last.is_there());
        next
    }

    /// Does what is due while there is no network, and gives when there is more.
    #[cfg(feature = "dtls")]
    fn handle_timeout_offline(
        &mut self,
        lines: &mut [Line<'_>],
        buffer: &mut [u8],
    ) -> Option<Duration> {
        let mut next = self.forget_old_sessions();
        for line in lines {
            let Some(peer) = line.peer else { continue };
            let side = &mut Side { state: self, peer };
            let at = line.link.handle_timeout_offline(buffer, side);
            next = next.into_iter().chain(at).min();
        }
        next
    }

    /// Does what is due in the sessions.
    fn handle_link_timeouts(&mut self, lines: &mut [Line<'_>], buffer: &mut [u8]) {
        for line in lines {
            let Some(peer) = line.peer else { continue };
            (line.link).handle_timeout(buffer, &mut Side { state: self, peer });
            line.check();
        }
    }
}

/// All the servers of a device and its objects, `O`: which to register with when, and when to
/// bootstrap. [`lwm2m_client::endpoint`] says how it decides that. [`run`](Self::run) does its work
/// in one task, and the other methods tell it what to do from other tasks.
///
/// `S` is how many sockets it has: one for the bootstrap server, and one for each other server. So
/// the device can have `S - 1` servers. When there are accounts of more, [`start`](Self::start) is
/// an error, and a bootstrap server that gives the device more is refused with 4.06 (Not
/// Acceptable). It can then correct that, and otherwise the bootstrap has failed.
///
/// A bootstrap can give the device other servers, while it still deregisters from those it had.
/// These have their sockets until they answer. When none is free for a new server, they have 2
/// seconds more, and are then given up
/// ([`DeregisterFailed`](lwm2m_client::Event::DeregisterFailed)): a server like that has the
/// registration until its lifetime is over.
///
/// Give the device a key for the bootstrap server, and reach it over [DTLS](crate#dtls). Without
/// that the keys that it gives are sent in the clear, and anyone on the path can read them, or send
/// the device to a server of their own. Each server gets the key of its own account, and no other.
///
/// The device in this example has no DTLS. With it, `address` gives a [`Remote`] for the accounts
/// that `coaps_server` takes.
///
/// It stays in one executor, and no object may take long or call a method of this, as for
/// [`Client`](crate::Client).
///
/// ```no_run
/// use core::{convert::Infallible, net::IpAddr};
///
/// use embassy_futures::join::join;
/// use embassy_net::{IpEndpoint, Stack};
/// use lwm2m_client::objects::{Credentials, Device, Security, SecurityAccount, Server};
/// use lwm2m_core::registration::Register;
/// use lwm2m_embassy::{Endpoint, EndpointBuffers, coap_server, default_endpoint_config};
///
/// type Objects = (Security, Server, Device);
///
/// /// The bootstrap server and two others.
/// const SOCKETS: usize = 3;
///
/// fn address(objects: &Objects, instance: u16) -> Option<IpEndpoint> {
///     let (host, port) = coap_server(objects.0.accounts.get(&instance)?)?;
///     // A name is for `Stack::dns_query`.
///     match host.parse().ok()? {
///         IpAddr::V4(address) => Some((address, port).into()),
///         IpAddr::V6(_) => None,
///     }
/// }
///
/// /// `random` fills a slice from the hardware's random number generator.
/// async fn lwm2m(stack: Stack<'static>, random: fn(&mut [u8])) {
///     // From the factory. When the device has stored accounts, it starts with those.
///     let account = SecurityAccount::bootstrap("coap://192.0.2.1", Credentials::None);
///     let mut objects = (Security::new(account), Server::default(), Device::default());
///     objects.1.can_bootstrap = true;
///
///     let parameters = Register::new("my-device", 300);
///     let endpoint =
///         Endpoint::<_, _, SOCKETS>::new(parameters, objects, default_endpoint_config(), random)
///             .expect("the registration can be sent");
///     endpoint.start().expect("there is an account");
///
///     let mut buffers: EndpointBuffers<SOCKETS> = EndpointBuffers::new();
///     let run = endpoint.run(stack, &mut buffers, address, |objects, changes, _timeout| {
///         // The objects are as they were, and get the changes once they are stored.
///         let mut after = (objects.0.clone(), objects.1.clone());
///         // They have just said that they take them. What a bootstrap server writes to another
///         // object is lost with a restart, unless that is here too: see `changes.missing`.
///         let _ = changes.apply(&mut after);
///         async move {
///             // Write `after.0` and `after.1` to the flash here, all or nothing.
///             let _ = after;
///             Ok::<_, Infallible>(())
///         }
///     });
///     let application = async {
///         loop {
///             let _event = endpoint.next_event().await;
///             // Do what the servers wrote.
///         }
///     };
///     join(run, application).await;
/// }
/// ```
pub struct Endpoint<O, R, const S: usize> {
    state: RefCell<State<O, R>>,
    /// Tells [`run`](Self::run) that there may be something to do.
    changed: Signal<NoopRawMutex, ()>,
}

impl<O: Objects, R: Random + Clone, const S: usize> Endpoint<O, R, S> {
    /// How many servers it can have besides the bootstrap server.
    const SERVERS: usize = {
        assert!(
            S >= 2,
            "a server and the bootstrap server have a socket each"
        );
        S - 1
    };

    /// One that does nothing until [`start`](Self::start) is called. An error says that the
    /// parameters cannot be sent. The lifetime of each registration is that in the Server object,
    /// and not the one here.
    ///
    /// Start from [`default_endpoint_config`] for `config`: with [`Config::default`] the servers can
    /// make the device hold more than most microcontrollers have. The
    /// [`max_servers`](bootstrap::Config::max_servers) of the bootstrap is at most `S - 1`, whatever
    /// it says.
    ///
    /// `random` is the device's cryptographically secure source, such as its hardware one. All
    /// clones of it have to draw from the same.
    pub fn new(
        parameters: Register,
        objects: O,
        mut config: Config,
        random: R,
    ) -> Result<Self, RegistrationError> {
        config.bootstrap.max_servers = config.bootstrap.max_servers.min(Self::SERVERS);
        let version = parameters.version;
        Ok(Self {
            state: RefCell::new(State {
                endpoint: endpoint::Endpoint::new(parameters, config, random)?,
                version,
                objects,
                waiting: Waiting::new(),
                known: Known(Vec::new()),
                is_configuring: false,
                finished: None,
                is_connecting: false,
                #[cfg(feature = "dtls")]
                dtls_failures: Vec::new(),
                #[cfg(feature = "dtls")]
                last_sessions: Vec::new(),
            }),
            changed: Signal::new(),
        })
    }

    /// Runs the endpoint, over CoAP without security, or with a key over [DTLS](crate#dtls).
    ///
    /// `address` gives the address of the server in this instance of the Security object, such as
    /// with [`coap_server`](crate::coap_server), or a [`Remote`] that has its key too. It is asked for
    /// each new connection, so also after a server has not answered. `None` when it is not known: a
    /// datagram for that server is then lost, and it is asked again when that is sent once more. So
    /// for a name, have another task do `Stack::dns_query`, and give `None` until it is done.
    ///
    /// Once a bootstrap server has said that it is done, `store` gets the objects as they were, what
    /// changes, and for how long the account of the bootstrap server may be kept. It has to store
    /// what the device needs after a restart. To store the objects whole, [apply](Changes::apply)
    /// the changes to a copy. The future that it returns cannot borrow them. Only when that is done do
    /// the objects change, and is the server told. When it is an error the objects stay as they
    /// are, with the account of the bootstrap server, and that attempt has failed
    /// ([`Failure::NotStored`](bootstrap::Failure::NotStored)).
    ///
    /// It should take no more than 2 seconds, as the servers get no answers meanwhile. The other
    /// methods can be called.
    ///
    /// The objects may still not take the changes after that: when the application has changed their
    /// instances meanwhile, or when an object of its own refuses what the bootstrap server has written
    /// or deleted ([`Object`](lwm2m_client::Object#bootstrap)). Then the bootstrap has failed
    /// ([`Failure::NotTaken`](bootstrap::Failure::NotTaken)), and the bootstrap server is told that it is
    /// refused. The objects have none of the changes, but for what those of the application have done
    /// before one refused, which the servers are told of. **The storage has all of them, and the
    /// device would use these accounts after a restart. So store the objects as they are.**
    ///
    /// After the time that `store` got, the endpoint deletes the account of the bootstrap server by
    /// itself. `store` is then called with that change and `None`. The objects have it already, and
    /// applying it to a copy changes nothing more. If it is not stored the account is only back after a
    /// restart, and is deleted again. [`Event::AccountPurged`] comes after `store`, also when that is an
    /// error. After a restart say how much of the time is left, with
    /// [`keep_account_for`](Self::keep_account_for). Otherwise the whole time begins again
    /// ([`lwm2m_client::endpoint`]).
    ///
    /// It never returns, and may be dropped at any time, also half-way through `store`: have that
    /// store all or nothing, such as with a mark that is written last. The servers are not told. Run
    /// it again to go on: the endpoint then registers again with those it was registered with. Run
    /// it once at a time.
    ///
    /// The network may come and go. Without one nothing goes on, so that an outage is no failure of
    /// a server. Time does go on, and what was due meanwhile is done when it is back. With another
    /// address the endpoint registers again, and with the same one it sends an Update. Between two
    /// attempts to register the next then does not wait for the last, which nobody can acknowledge any
    /// more. A device with IPv4 and IPv6 needs another address of both for that. A bootstrap
    /// goes on with the same address, and fails with another. If the address changes while `store`
    /// works, the device still takes what is stored, but the bootstrap server gets no answer and
    /// takes it as failed: the answer belongs to the address that asked. As for
    /// [`Client::run`](crate::Client::run), nothing is sent to a server whose address is of a
    /// protocol that is off in this crate's [features](crate#features), and `stack` has room for one
    /// task that waits for its changes.
    ///
    /// # Panics
    ///
    /// When `stack` has no room for `S` more sockets. When `address` or `store` call a method of
    /// this endpoint. The future of `store` may.
    pub async fn run<const N: usize, A, F, E>(
        &self,
        stack: Stack<'_>,
        buffers: &mut EndpointBuffers<S, N>,
        mut address: impl FnMut(&O, u16) -> Option<A>,
        mut store: impl FnMut(&O, &Changes, Option<Duration>) -> F,
    ) -> !
    where
        A: Into<Remote>,
        F: Future<Output = Result<(), E>>,
    {
        let mut address = |objects: &O, instance| address(objects, instance).map(Into::into);
        let EndpointBuffers {
            received,
            sent,
            datagram,
        } = buffers;
        let mut received_metadata = [const { [PacketMetadata::EMPTY; DATAGRAMS] }; S];
        let mut sent_metadata = [const { [PacketMetadata::EMPTY; DATAGRAMS] }; S];
        let received = received.iter_mut().zip(&mut received_metadata);
        let sent = sent.iter_mut().zip(&mut sent_metadata);
        let mut lines: Vec<_> = (received.zip(sent))
            .map(
                |((received, received_metadata), (sent, sent_metadata))| Line {
                    link: Link::new(
                        stack,
                        received_metadata,
                        received.as_flattened_mut(),
                        sent_metadata,
                        sent.as_flattened_mut(),
                    ),
                    peer: None,
                    address: None,
                    last_address: None,
                    given_up_at: None,
                },
            )
            .collect();
        self.state().restart();

        let mut storing = pin!(None::<F>);
        loop {
            let addresses = own_addresses(&stack);
            let is_up = addresses.iter().any(Option::is_some);
            let is_storing = storing.is_some();
            let timeout = match is_up {
                true => self.work(&stack, &mut lines, datagram, &mut address, !is_storing),
                false => {
                    // They are told once it is back.
                    lines.iter_mut().for_each(|line| line.address = None);
                    #[cfg(feature = "dtls")]
                    let timeout = (self.state()).handle_timeout_offline(&mut lines, datagram);
                    #[cfg(not(feature = "dtls"))]
                    let timeout = None;
                    timeout
                }
            };
            if has_computed(&lines) {
                lines
                    .iter_mut()
                    .for_each(|line| line.link.forget_computed());
                // The next server may have more of that to do. The other tasks go first.
                yield_now().await;
                continue;
            }
            if !is_storing {
                storing.set(self.begin_store(&mut store));
            }
            let may_receive = is_up && storing.is_none();
            let stored = async {
                match storing.as_mut().as_pin_mut() {
                    Some(storing) => storing.await,
                    None => pending().await,
                }
            };
            let happened = select5(
                stored,
                until_received(&lines, may_receive),
                self.changed.wait(),
                until(timeout),
                until_network(&stack, || own_addresses(&stack) != addresses),
            )
            .await;
            if let Either5::First(stored) = happened {
                storing.set(None);
                self.finish_store(stored.is_ok());
            }
        }
    }

    /// Does all that there is to do now. Returns when there is more, if nothing happens before.
    fn work(
        &self,
        stack: &Stack<'_>,
        lines: &mut [Line<'_>],
        buffer: &mut [u8],
        address: &mut impl FnMut(&O, u16) -> Option<Remote>,
        may_receive: bool,
    ) -> Option<Duration> {
        let mut state = self.state();
        let state = &mut *state;
        state.network(stack, lines, buffer);
        // What waited for the network goes first: a bootstrap that is over by now would take its last
        // answer with it.
        state.transmit(stack, lines, address, buffer);
        state.handle_link_timeouts(lines, buffer);
        if (state.endpoint.poll_timeout()).is_some_and(|at| at <= now()) {
            state.endpoint.handle_timeout(&mut state.objects, now());
        }
        loop {
            state.collect();
            state.transmit(stack, lines, address, buffer);
            // No server gets to the objects while they are being stored.
            if !may_receive
                || state.finished.is_some()
                || has_computed(lines)
                || !state.receive(lines, buffer)
            {
                break;
            }
        }
        if state.replace_worn(lines, buffer) {
            state.transmit(stack, lines, address, buffer);
        }
        state.is_connecting = lines.iter().any(|line| line.link.is_connecting());
        state.collect();
        let sessions = lines.iter().filter_map(|line| line.link.poll_timeout());
        #[cfg(feature = "dtls")]
        let sessions = sessions.chain(state.forget_old_sessions());
        sessions.chain(state.endpoint.poll_timeout()).min()
    }

    /// Has the application store what a bootstrap changes, if one is done.
    fn begin_store<F>(
        &self,
        store: &mut impl FnMut(&O, &Changes, Option<Duration>) -> F,
    ) -> Option<F> {
        let state = self.state();
        match &state.finished {
            Some(Event::Bootstrap(BootstrapSaid::Finished {
                changes,
                account_timeout,
                ..
            })) => Some(store(&state.objects, changes, *account_timeout)),
            Some(Event::AccountPurged { changes, .. }) => {
                Some(store(&state.objects, changes, None))
            }
            _ => None,
        }
    }

    /// Has the objects change, or not, now that it is known whether that is stored.
    fn finish_store(&self, is_stored: bool) {
        let mut state = self.state();
        let state = &mut *state;
        let (endpoint, objects) = (&mut state.endpoint, &mut state.objects);
        match state.finished.take() {
            Some(event @ Event::AccountPurged { .. }) => state.waiting.push(event),
            Some(event) if is_stored => {
                if let Event::Bootstrap(BootstrapSaid::Finished { changes, .. }) = &event
                    && endpoint.stored(changes, objects, now()).is_ok()
                {
                    state.waiting.push(event);
                }
            }
            _ => endpoint.not_stored(objects, now()),
        }
        state.collect();
    }

    /// Has the endpoint do something, and the task that runs it look at what comes of that.
    fn tell<T>(&self, action: impl FnOnce(&mut endpoint::Endpoint<R>, &mut O, Duration) -> T) -> T {
        let mut state = self.state();
        let state = &mut *state;
        let result = action(&mut state.endpoint, &mut state.objects, now());
        state.collect();
        self.changed.signal(());
        result
    }

    /// What a method of an object cannot have, as it is called from here.
    fn state(&self) -> RefMut<'_, State<O, R>> {
        let state = self.state.try_borrow_mut();
        state.expect("nothing that the endpoint calls may call a method of it")
    }

    /// Registers with the servers that the objects have accounts of, or bootstraps when there are
    /// none, and from then on goes on by itself ([`lwm2m_client::endpoint::Endpoint::start`]). The
    /// events say what comes of it. Call it again after the application has changed the accounts.
    ///
    /// # Panics
    ///
    /// In a method of an object of this endpoint, as all of its methods do.
    pub fn start(&self) -> Result<(), StartError> {
        self.tell(|endpoint, objects, now| {
            if bootstrap::servers(objects).len() > Self::SERVERS {
                return Err(StartError::TooManyServers(Self::SERVERS));
            }
            let started = endpoint.start(objects, now);
            Ok(started?)
        })
    }

    /// Bootstraps now, while the registrations stay as they are
    /// ([`lwm2m_client::endpoint::Endpoint::bootstrap`]).
    pub fn bootstrap(&self) -> Result<(), StartError> {
        let started = self.tell(|endpoint, objects, now| endpoint.bootstrap(objects, now));
        Ok(started?)
    }

    /// Ends all registrations, and does nothing more until [`start`](Self::start) is called.
    /// [`is_active`](Self::is_active) says whether that is done, which each event may change. When a
    /// server does not answer that takes as long as all transmissions, at most 93 seconds by default.
    /// When it has not acknowledged a request before either, the De-register only goes out once that
    /// does not count any more, at most 247 seconds after it was first sent, and the 93 seconds begin
    /// then ([`lwm2m_client::Client::deregister`]). Go on with [`run`](Self::run) until then, or for as
    /// long as the device can: a server that has not got the De-register by then has the registration
    /// until its lifetime ends.
    pub fn deregister(&self) {
        self.tell(|endpoint, objects, now| endpoint.deregister(objects, now));
    }

    /// Whether it has a server to register or to deregister with, or to bootstrap from.
    pub fn is_active(&self) -> bool {
        self.state().endpoint.is_active()
    }

    /// Whether the server with this Short Server ID has accepted a Register, and nothing says it has
    /// ended.
    pub fn is_registered(&self, short_server_id: u16) -> bool {
        let state = self.state();
        let client = state.endpoint.client(short_server_id);
        client.is_some_and(|client| client.is_registered())
    }

    /// Says for how much longer the account of the bootstrap server may be kept, for a device that has
    /// restarted since the bootstrap. Call it before [`start`](Self::start).
    ///
    /// The `store` of [`run`](Self::run) gets the time when a bootstrap has succeeded. How much is left
    /// takes a clock that goes on over the restart, or a time that is stored now and then:
    /// [`lwm2m_client::endpoint::Endpoint::keep_account_for`].
    pub fn keep_account_for(&self, left: Duration) {
        self.tell(|endpoint, objects, now| endpoint.keep_account_for(left, objects, now));
    }

    /// Why there is no DTLS session with the server that has this Short Server ID, or with the
    /// bootstrap server for `None`: the last one failed, or could not be made. `None` once there is
    /// one.
    #[cfg(feature = "dtls")]
    pub fn dtls_failure(&self, short_server_id: Option<u16>) -> Option<DtlsFailure> {
        let state = self.state();
        let mut failures = state.dtls_failures.iter();
        let (_, failure) = failures.find(|(id, _)| *id == short_server_id)?;
        Some(*failure)
    }

    /// How many sessions it has for the next handshakes to go on with. It is for tests.
    #[cfg(feature = "dtls")]
    #[doc(hidden)]
    pub fn kept_sessions(&self) -> usize {
        self.state().last_sessions.len()
    }

    /// Says which servers the device has registered with since its last bootstrap, for a device that has
    /// restarted since: their Initial Registration Delay Timer does not count any more. Call it before
    /// [`start`](Self::start).
    ///
    /// The application stores the ID of each that it gets
    /// [`Event::Registered`](lwm2m_client::Event::Registered) of, and deletes them all when the `store`
    /// of [`run`](Self::run) gets what a bootstrap changes:
    /// [`lwm2m_client::endpoint::Endpoint::keep_registered`].
    pub fn keep_registered(&self, short_server_ids: &[u16]) {
        self.tell(|endpoint, _, _| endpoint.keep_registered(short_server_ids));
    }

    /// Sends an Update to each server that it is registered with, even if nothing changed.
    pub fn update(&self) {
        self.tell(|endpoint, objects, now| endpoint.update(objects, now));
    }

    /// Does something with the objects, such as change them or look at them, and returns what that
    /// gives. If there are other instances or another lifetime afterwards, the servers are told. For
    /// values that they may observe, call [`values_changed`](Self::values_changed) after it, and for
    /// the accounts of servers [`start`](Self::start).
    ///
    /// # Panics
    ///
    /// Also when `action` calls a method of this endpoint.
    pub fn with_objects<T>(&self, action: impl FnOnce(&mut O) -> T) -> T {
        self.tell(|endpoint, objects, now| {
            let result = action(objects);
            endpoint.objects_changed(objects, now);
            result
        })
    }

    /// Says that values at this path or below it may have changed, so that the servers that observe
    /// them are notified.
    pub fn values_changed(&self, path: Path) {
        self.tell(|endpoint, objects, now| endpoint.values_changed(path, objects, now));
    }

    /// Sends values to the server with this Short Server ID, that it did not ask for
    /// ([`Client::send_values`](crate::Client::send_values)).
    pub fn send_values(
        &self,
        short_server_id: u16,
        values: &[Node],
        format: DataFormat,
    ) -> Result<(), SendValuesError> {
        self.tell(|endpoint, objects, now| {
            endpoint.send_values(short_server_id, values, format, objects, now)
        })
    }

    /// Answers the request that an object took this ticket for, whichever server's that is
    /// ([`Client::answer`](crate::Client::answer)).
    pub fn answer<T: Answer>(&self, ticket: Ticket<T>, result: Result<T, Error>) {
        self.tell(|endpoint, objects, now| endpoint.answer(ticket, result, objects, now));
    }

    /// Ends the endpoint, and gives back its objects. The servers are not told, but the objects are of
    /// what does not come any more ([`lwm2m_client::endpoint::Endpoint::close`]).
    pub fn into_objects(self) -> O {
        let mut state = self.state.into_inner();
        state.endpoint.close(&mut state.objects);
        state.objects
    }

    /// Waits for what happens next. [`instant`](crate::instant) gives the times in it.
    ///
    /// The [end of a bootstrap](BootstrapSaid::Finished) comes once its changes are stored, and the
    /// objects have them.
    ///
    /// 16 events wait for this. When there are more, those about a message of a server give way
    /// first: see [`Client::next_event`](crate::Client::next_event), which says what can be missing.
    /// Any number of tasks may wait, and one of them gets each event.
    pub async fn next_event(&self) -> Event {
        poll_fn(|cx| self.state().waiting.poll_event(cx)).await
    }

    /// Waits until the device may sleep by all of its servers, and returns until when. `None` is for
    /// as long as it likes. [`Client::may_sleep`](crate::Client::may_sleep) says how to use it.
    ///
    /// Without a network this does not return when there is something to do, as nothing goes on
    /// until it is back. To give up, stop waiting for this, such as with
    /// `embassy_time::with_timeout`.
    pub async fn may_sleep(&self) -> Option<Instant> {
        let ask = || {
            let state = self.state();
            // The endpoint only hears of a new session once it is there.
            let is_awake = state.finished.is_some() || state.is_connecting;
            let may_sleep = state.endpoint.may_sleep().filter(|_| !is_awake);
            (may_sleep, state.waiting.turn)
        };
        until_sleep(ask, |turn, cx| self.state().waiting.poll_turn(turn, cx)).await
    }
}

/// The addresses that the device has had since it moved last, each with its protocol.
struct Known<A>(Vec<(usize, A)>);

impl<A: PartialEq> Known<A> {
    /// More than a device has within the 247 seconds that a request counts. Past it the oldest is
    /// forgotten.
    const MOST: usize = 8;

    /// Takes the addresses that there are now, one of each protocol. Returns whether no server can
    /// acknowledge any more what it got before: the device has none of the addresses that it had. One of
    /// a protocol that has none now may come back.
    fn has_moved(&mut self, addresses: [Option<A>; 2]) -> bool {
        let is_gone = |(protocol, known): &(usize, A)| {
            let address = addresses.get(*protocol).and_then(Option::as_ref);
            address.is_some_and(|address| address != known)
        };
        let has_moved = !self.0.is_empty() && self.0.iter().all(is_gone);
        if has_moved {
            self.0.clear();
        }
        for (protocol, address) in addresses.into_iter().enumerate() {
            let known = address.map(|address| (protocol, address));
            let Some(known) = known.filter(|known| !self.0.contains(known)) else {
                continue;
            };
            if self.0.len() >= Self::MOST {
                self.0.remove(0);
            }
            self.0.push(known);
        }
        has_moved
    }
}

/// The device's address of each protocol, if the network is up.
fn own_addresses(stack: &Stack<'_>) -> [Option<IpAddress>; 2] {
    [
        #[cfg(feature = "proto-ipv4")]
        own_address(stack, &(core::net::Ipv4Addr::UNSPECIFIED, 0).into()),
        #[cfg(not(feature = "proto-ipv4"))]
        None,
        #[cfg(feature = "proto-ipv6")]
        own_address(stack, &(core::net::Ipv6Addr::UNSPECIFIED, 0).into()),
        #[cfg(not(feature = "proto-ipv6"))]
        None,
    ]
}

/// Whether one of them may have computed for long since the other tasks have run.
fn has_computed(lines: &[Line<'_>]) -> bool {
    lines.iter().any(|line| line.link.has_computed())
}

/// Waits until there is a datagram of a peer.
async fn until_received(lines: &[Line<'_>], may_receive: bool) {
    poll_fn(|cx| {
        let mut received = Poll::Pending;
        for line in lines
            .iter()
            .filter(|line| may_receive && line.peer.is_some())
        {
            if line.link.poll_receive_ready(cx).is_ready() {
                received = Poll::Ready(());
            }
        }
        received
    })
    .await;
}

/// Whether the Security object (0) has this instance.
fn has_account(objects: &mut dyn Objects, instance: u16) -> bool {
    let mut index = 0;
    while let Some(object) = objects.get(index) {
        if object.definition().id == 0 {
            return object.instances().contains(&instance);
        }
        index += 1;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Whether the device has moved with each of these.
    fn moves<const N: usize>(addresses: [[Option<u32>; 2]; N]) -> [bool; N] {
        let mut known = Known(Vec::new());
        addresses.map(|now| known.has_moved(now))
    }

    #[test]
    fn a_device_has_moved_when_it_has_another_address() {
        let addresses = [[None, None], [Some(1), None], [None, None], [Some(1), None]];
        assert_eq!(moves(addresses), [false; 4]);
        let addresses = [
            [Some(1), None],
            [Some(2), None],
            [None, None],
            [Some(3), None],
        ];
        assert_eq!(moves(addresses), [false, true, false, true]);
    }

    #[test]
    fn a_device_with_two_protocols_has_moved_when_it_has_none_of_its_addresses_any_more() {
        // Something may have been sent from the second address, which it still has.
        let addresses = [[Some(1), Some(6)], [Some(2), None], [Some(2), Some(7)]];
        assert_eq!(moves(addresses), [false, false, false]);
        let addresses = [[Some(1), Some(6)], [None, None], [Some(2), Some(7)]];
        assert_eq!(moves(addresses), [false, false, true]);
        let addresses = [[Some(1), Some(6)], [Some(2), Some(6)], [Some(3), Some(7)]];
        assert_eq!(moves(addresses), [false, false, true]);
    }

    #[test]
    fn the_addresses_that_a_device_had_do_not_take_more_and_more_memory() {
        let mut known = Known(Vec::new());
        for address in 0..100 {
            assert!(!known.has_moved([Some(address), Some(6)]) || address > 7);
            assert!(known.0.len() <= 8);
        }
    }
}
