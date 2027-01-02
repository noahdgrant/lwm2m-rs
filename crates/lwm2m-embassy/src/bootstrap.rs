use alloc::{borrow::Cow, vec::Vec};
use core::{fmt, mem, time::Duration};

use embassy_futures::select::{select, select3};
use embassy_net::{IpAddress, IpEndpoint, Stack, udp::PacketMetadata};
use embassy_time::{Instant, Timer};
use lwm2m_client::{
    Objects, ServerUri,
    bootstrap::{self, Changes, Config, Event, Failure, Inconsistency, ServerAccount, StoredError},
    objects::{Credentials, SecurityAccount},
};
#[cfg(feature = "raw-public-keys")]
use lwm2m_core::bootstrap::{CertificateUsage, Matching};
use lwm2m_core::{
    bootstrap::BootstrapRequest,
    random::Random,
    registration::{ParameterError, ProtocolVersion},
};

#[cfg(feature = "dtls")]
use crate::link::Last;
#[cfg(feature = "dtls")]
use crate::{DtlsFailure, PreSharedKey};
#[cfg(feature = "raw-public-keys")]
use crate::{DtlsKeys, PublicKeyIdentifier, RawKeyPair, RawPublicKey, RawPublicKeys};
use crate::{
    client::{Buffers, DATAGRAMS, default_client_config, own_address, until, until_changed},
    link::{Arrived, Link, Machine, Remote},
    time::{instant, now},
};

/// For how long the last answer is sent again if it was lost. The bootstrap server sends its
/// request again after at most 3 seconds (RFC 7252, section 4.8), and after twice that the next
/// time.
const LINGER: embassy_time::Duration = embassy_time::Duration::from_secs(5);

/// How long the last datagrams have to leave, such as the end of a DTLS session. The network stack
/// asks again for the address of a neighbour after a second.
const FAREWELL: embassy_time::Duration = embassy_time::Duration::from_secs(3);

/// The port of a `coap` URI that has none (RFC 7252, section 6.1).
const COAP_PORT: u16 = 5683;

/// The port of a `coaps` URI that has none (RFC 7252, section 6.2).
#[cfg(feature = "dtls")]
const COAPS_PORT: u16 = 5684;

/// The number of TLS_PSK_WITH_AES_128_CCM_8 in the registry of IANA (LwM2M Core 1.1, table E.1-2,
/// resource 16).
#[cfg(feature = "dtls")]
const PSK_AES128_CCM_8: u16 = 0xC0A8;

/// The same of TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8.
#[cfg(feature = "raw-public-keys")]
const ECDHE_ECDSA_AES128_CCM_8: u16 = 0xC0AE;

/// The specifications' values, except that the device never gives up, and keeps less than
/// [`Config::default`] does.
///
/// It tries again as a client with [`default_client_config`] does. The bootstrap server can write 64
/// values and 2 KiB in all, where each instance counts as 64 bytes more. What is past that is
/// refused with 4.13 (Request Entity Too Large). It can send one body in blocks at a time, and the
/// answers to its last 8 messages are remembered.
///
/// What it wrote may take 4 KiB of memory until the bootstrap is done, and after it so may the
/// accounts, with those the device had from before: `max_stored_size` says how that is counted. A
/// configuration with more is refused with 4.06 (Not Acceptable). Without that, a server that has
/// the device bootstrap again and again could have it keep more each time.
///
/// The accounts of a server are some 20 values and 800 bytes of that, so this is enough for two or
/// three servers with pre-shared keys. With raw public keys they are 950 bytes when the bootstrap server
/// writes 11 values for each, as ours does, and three servers fit. When it writes all 23 values that
/// there are, they are 1.3 KiB and only two fit: three need a `max_values` of 70 and a
/// `max_stored_size` of 5 KiB. Each server also needs a socket: see [`Endpoint`](crate::Endpoint).
///
/// Make `max_values`, `max_configuration_size`, `transfers.max_request_body` and `max_stored_size`
/// larger for more, for certificates, or for other objects that the bootstrap server is to write.
///
/// [`Config::protected`] of it turns on what protects the device and breaks a rule of the
/// specification.
pub fn default_bootstrap_config() -> Config {
    const MAX_CONFIGURATION: usize = 2 * 1024;
    let client = default_client_config();
    let mut config = Config::default();
    config.retry = client.retry;
    config.transfers = client.transfers;
    config.transfers.max_request_body = MAX_CONFIGURATION;
    // The bootstrap server waits for each answer.
    config.transfers.max_transfers = 1;
    config.max_configuration_size = MAX_CONFIGURATION;
    config.max_values = 64;
    config.max_stored_size = 4 * 1024;
    config
}

/// Why a [`Bootstrap::run`] ended with nothing. `E` is the error of the application's storage.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub enum BootstrapError<E> {
    /// The objects have no account of a bootstrap server.
    NoAccount,
    /// The attempt failed. The objects are as they were, but with [`Failure::NotTaken`]: then what
    /// objects of the application have done before one refused stays, such as instances that they have
    /// deleted ([`Object`](lwm2m_client::Object#bootstrap)). The storage has all the changes, so store the
    /// objects as they are. A [`Client`](crate::Client) that goes on with them has to be told
    /// ([`Event::Failed`]). An [`Endpoint`](crate::Endpoint) does all but the storing by itself.
    #[non_exhaustive]
    Failed {
        /// Why.
        failure: Failure,
        /// What was wrong with the configuration when the bootstrap server last said that it was
        /// done, if it did. It was told, and did not correct that.
        inconsistency: Option<Inconsistency>,
        /// When the next attempt is, which the next [`Bootstrap::run`] waits for. `None` when this
        /// was the last that [`Config::retry`] allows: the next run then starts over at once.
        retry_at: Option<Instant>,
    },
    /// The application did not store the changes. The objects are as they were, and the bootstrap
    /// server was not told that it is done.
    #[non_exhaustive]
    NotStored {
        /// What the application's storage said.
        error: E,
        /// When the next attempt is, as for [`Failed`](Self::Failed).
        retry_at: Option<Instant>,
    },
}

impl<E: fmt::Display> fmt::Display for BootstrapError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoAccount => f.write_str("the device has no account of a bootstrap server"),
            Self::Failed { failure, .. } => write!(f, "the bootstrap failed: {failure:?}"),
            Self::NotStored { error, .. } => write!(f, "the changes were not stored: {error}"),
        }
    }
}

impl<E: fmt::Debug + fmt::Display> core::error::Error for BootstrapError<E> {}

/// What a bootstrap came to. Once [`Bootstrap::run`] has returned it, the objects have it.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct Bootstrapped {
    /// What changed.
    pub changes: Changes,
    /// The servers to register with, at least one.
    pub servers: Vec<ServerAccount>,
    /// How long the account of the bootstrap server may be kept from now on. **The application has to
    /// call [`purge_account`](lwm2m_client::bootstrap::purge_account) then** (LwM2M Core 1.1, section
    /// 6.1.3.3), also when the device has restarted since: store when that is with the changes. The
    /// objects are the application's again, so this does not do it. An
    /// [`Endpoint`](crate::Endpoint) does. `None` when it stays.
    pub account_timeout: Option<Duration>,
}

/// Has a bootstrap server configure a device: see [`lwm2m_client::bootstrap`], which says when a
/// device does that. An [`Endpoint`](crate::Endpoint) does so by itself, and registers with the
/// servers. This is for an application that does it in its own way.
///
/// Give the device a key for the bootstrap server, and reach it over [DTLS](crate#dtls). Without
/// that the keys that it gives are sent in the clear, and anyone on the path can read them, or send
/// the device to a server of their own.
///
/// The device in this example has no DTLS. With it, `address` gives a [`Remote`] for the accounts
/// that `coaps_server` takes.
///
/// This device bootstraps when it has no server that it can reach, and when its server tells it to.
/// It has one server at a time, and addresses that need no name server.
///
/// ```no_run
/// use core::{convert::Infallible, net::IpAddr};
///
/// use embassy_futures::select::select3;
/// use embassy_net::{IpEndpoint, Stack};
/// use embassy_time::{Duration, Instant, Timer};
/// use lwm2m_client::{
///     Event, bootstrap,
///     objects::{Credentials, Device, Security, SecurityAccount, Server},
/// };
/// use lwm2m_core::{bootstrap::BootstrapRequest, path::Path, registration::Register};
/// use lwm2m_embassy::{
///     Bootstrap, Bootstrapped, Buffers, Client, coap_server, default_bootstrap_config,
///     default_client_config,
/// };
///
/// type Objects = (Security, Server, Device);
///
/// async fn store(done: &Bootstrapped, objects: &Objects) -> Result<(), Infallible> {
///     // The objects are as they were, and get the changes once they are stored.
///     let mut after = objects.clone();
///     // They are all there, and have just said that they take them.
///     let _ = done.changes.apply(&mut after);
///     // Write `after.0`, `after.1` and `done.account_timeout` to the flash here, all or nothing.
///     Ok(())
/// }
///
/// fn address(account: &SecurityAccount) -> Option<IpEndpoint> {
///     let (host, port) = coap_server(account)?;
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
///     let parameters = BootstrapRequest::new("my-device");
///     let mut bootstrap = Bootstrap::new(parameters, default_bootstrap_config(), random)
///         .expect("the request can be sent");
///     let mut buffers: Buffers = Buffers::new();
///     let mut wanted = false;
///     // When the account of the bootstrap server has to go.
///     let mut purge_at = None;
///     loop {
///         if purge_at.is_some_and(|at| at <= Instant::now()) {
///             bootstrap::purge_account(&mut objects);
///             // Store `objects.0` here.
///             objects.1.can_bootstrap = false;
///             purge_at = None;
///         }
///         // One with a key, or a URI of `coaps`, is not one that this device can reach.
///         let server = bootstrap::servers(&mut objects).into_iter().find_map(|server| {
///             let account = &objects.0.accounts[&server.security_instance];
///             Some((address(account)?, server.server_instance))
///         });
///         let mut accounts = objects.0.accounts.values();
///         let bootstrap_server = accounts.find(|account| account.is_bootstrap).and_then(address);
///         let (server, server_instance) = match (server, bootstrap_server) {
///             (Some(server), None) => server,
///             (Some(server), Some(_)) if !wanted => server,
///             (_, Some(from)) => {
///                 // When it fails, the device goes on with the server it has.
///                 wanted = false;
///                 let run = bootstrap.run(stack, from, &mut buffers, &mut objects, store);
///                 // The run after one that failed waits until it is time to try again.
///                 if let Ok(done) = run.await {
///                     purge_at = done.account_timeout.map(|timeout| {
///                         Instant::now() + Duration::from_secs(timeout.as_secs())
///                     });
///                     if !done.servers.iter().any(|server| {
///                         address(&objects.0.accounts[&server.security_instance]).is_some()
///                     }) {
///                         // The bootstrap server has to be given another one first.
///                         Timer::after(Duration::from_secs(900)).await;
///                     }
///                 }
///                 continue;
///             }
///             // Nobody can be reached, until the device is given another account.
///             (None, None) => return,
///         };
///
///         let mut config = default_client_config();
///         config.server_instance = server_instance;
///         let lifetime = objects.1.accounts[&server_instance].lifetime;
///         let parameters = Register::new("my-device", lifetime);
///         let client = Client::new(parameters, objects, config, random)
///             .expect("the registration can be sent");
///         client.register();
///         let triggered = async {
///             // Bootstrap-Request Trigger, resource 9 of the Server object.
///             while !matches!(client.next_event().await, Event::Executed(Path::Resource(1, _, 9))) {}
///             // The answer is still on its way, and is sent again if it is lost.
///             Timer::after(Duration::from_secs(5)).await;
///             wanted = true;
///         };
///         let purge = Timer::at(purge_at.unwrap_or(Instant::MAX));
///         select3(client.run(stack, server, &mut buffers), triggered, purge).await;
///         objects = client.into_objects();
///     }
/// }
/// ```
pub struct Bootstrap<R> {
    machine: bootstrap::Bootstrap<R>,
    version: ProtocolVersion,
    /// The server of the last run, and the device's address then.
    last: Option<(IpEndpoint, IpAddress)>,
    /// Whether nothing of the last run goes on in the next: the server has begun to configure the
    /// device, or there was a key, so that the next has another DTLS session.
    begins_anew: bool,
    #[cfg(feature = "dtls")]
    dtls_failure: Option<DtlsFailure>,
    /// The last session with the server.
    #[cfg(feature = "dtls")]
    last_session: Last,
}

/// A run, and the objects that it is for.
struct Running<'a, O, R> {
    bootstrap: &'a mut Bootstrap<R>,
    objects: &'a mut O,
}

impl<O: Objects, R: Random> Machine for Running<'_, O, R> {
    #[cfg(feature = "dtls")]
    fn random(&mut self, bytes: &mut [u8]) {
        self.bootstrap.machine.fill_random(bytes);
    }

    #[cfg(feature = "dtls")]
    fn last_session(&mut self) -> &mut Last {
        &mut self.bootstrap.last_session
    }

    fn arrived(&mut self, arrived: Arrived<'_>) {
        let machine = &mut self.bootstrap.machine;
        match arrived {
            Arrived::Datagram(datagram) => machine.receive(datagram, self.objects, now()),
            #[cfg(feature = "dtls")]
            Arrived::Connected => {
                self.bootstrap.dtls_failure = None;
                machine.reconnected(now());
            }
            #[cfg(feature = "dtls")]
            Arrived::Failed {
                was_connected,
                failure,
            } => {
                self.bootstrap.dtls_failure = Some(failure);
                // When there was none, the request is sent again, and tries again.
                if was_connected {
                    machine.disconnected(now());
                }
            }
            // The bootstrap server has no instance of the Server object to note it in.
            #[cfg(feature = "dtls")]
            Arrived::Alert(_) => {}
        }
    }
}

impl<O: Objects, R: Random> Running<'_, O, R> {
    fn transmit(&mut self, link: &mut Link<'_>, buffer: &mut [u8]) {
        while let Some(datagram) = self.bootstrap.machine.poll_transmit(now()) {
            if !link.send(&datagram, buffer, self) {
                self.bootstrap.machine.not_sent(&datagram);
            }
        }
    }
}

impl<R: Random> Bootstrap<R> {
    /// One that has not run. An error says that the parameters cannot be sent.
    ///
    /// Start from [`default_bootstrap_config`] for `config`: with [`Config::default`] the bootstrap
    /// server can make the device hold more than most microcontrollers have.
    ///
    /// `random` is the device's cryptographically secure source, such as its hardware one. Clones of
    /// it, such as for another client, have to draw from the same source and not repeat its numbers.
    pub fn new(
        parameters: BootstrapRequest,
        config: Config,
        random: R,
    ) -> Result<Self, ParameterError> {
        let version = config.version;
        let machine = bootstrap::Bootstrap::new(parameters, config, random)?;
        // The application has the objects back by the time that is over.
        let machine = machine.store_first().leave_account();
        Ok(Self {
            machine,
            version,
            last: None,
            begins_anew: false,
            #[cfg(feature = "dtls")]
            dtls_failure: None,
            #[cfg(feature = "dtls")]
            last_session: Last::default(),
        })
    }

    /// Why there was no DTLS session with the bootstrap server: the last one failed, or could not be
    /// made. `None` once there was one.
    #[cfg(feature = "dtls")]
    pub fn dtls_failure(&self) -> Option<DtlsFailure> {
        self.dtls_failure
    }

    /// Whether it has a session for the next handshake to go on with. It is for tests.
    #[cfg(feature = "dtls")]
    #[doc(hidden)]
    pub fn has_kept_session(&self) -> bool {
        self.last_session.is_there()
    }

    /// Makes one attempt to bootstrap with the server at this address, over CoAP without security,
    /// or with a key over [DTLS](crate#dtls), and says how it ended: see [`Remote`].
    ///
    /// Run it again after [`BootstrapError::Failed`] or [`BootstrapError::NotStored`], with the same
    /// objects. It waits until the time that said, and tries again with a new socket. When the server
    /// acknowledged nothing it waits for 247 seconds from the first message, if that is longer and there
    /// is no key ([`nstart`](lwm2m_core::exchange::Params::nstart)). In between the application can do
    /// something else, or ask for the address of the server again. That wait counts on when the future is
    /// dropped, so that a device does not ask too often. After any other end, or when the last
    /// attempt has failed, the next run starts over. To start over before that, make a new `Bootstrap`.
    ///
    /// Once the bootstrap server has said that it is done, `store` gets what changed and the objects
    /// as they were, and has to store what the device needs after a restart. To store them whole,
    /// [apply](Changes::apply) the changes to a copy. Only when that is done do the objects change,
    /// and is the server told. When it fails, or the future is dropped before, the objects are still
    /// as they were, with the account of the bootstrap server, and the attempt has failed.
    ///
    /// The future can be dropped half-way through `store`, and the device can lose its power. So
    /// have it store all or nothing, such as with a mark that is written last.
    ///
    /// After the answer this goes on for 5 seconds, to answer again if it was lost. `store` should
    /// take no more than 2 seconds for that: the server's pauses double, and when it has asked for
    /// longer its next request may come later than this waits. It then takes the bootstrap as
    /// failed, and the device has the changes.
    ///
    /// When the attempt fails it goes on until the last datagrams have left, such as the one that tells the
    /// server that the objects do not take the changes, but for no more than 3 seconds. They are not sent
    /// again.
    ///
    /// The network may come and go. An attempt begins once there is one, however long that takes,
    /// and when the device gets another address meanwhile it asks again from there. When the server
    /// had begun to configure the device, that attempt has failed. As for
    /// [`Client::run`](crate::Client::run), nothing is sent to a server whose address is of a
    /// protocol that is off in this crate's [features](crate#features), and `stack` has room for one
    /// task that waits for its changes. The two can have the same `buffers`, one after the other.
    ///
    /// # Panics
    ///
    /// When `stack` has no room for another socket.
    pub async fn run<O: Objects, E, const N: usize>(
        &mut self,
        stack: Stack<'_>,
        server: impl Into<Remote>,
        buffers: &mut Buffers<N>,
        objects: &mut O,
        store: impl AsyncFnOnce(&Bootstrapped, &O) -> Result<(), E>,
    ) -> Result<Bootstrapped, BootstrapError<E>> {
        let Buffers {
            received,
            sent,
            datagram,
        } = buffers;
        let mut received_metadata = [PacketMetadata::EMPTY; DATAGRAMS];
        let mut sent_metadata = [PacketMetadata::EMPTY; DATAGRAMS];
        let mut link = Link::new(
            stack,
            &mut received_metadata,
            received.as_flattened_mut(),
            &mut sent_metadata,
            sent.as_flattened_mut(),
        );
        link.open(server.into(), self.version);

        let Self {
            machine,
            last,
            begins_anew,
            ..
        } = &mut *self;
        // What is left of a run that was dropped. If the server had begun, that attempt failed, also
        // when it was being stored.
        machine.not_stored(now());
        // The next attempt asks the same server from the same address, so it waits for the last request
        // as if there had been no new socket. In another DTLS session nothing can acknowledge that
        // (RFC 7252, section 9.1.1).
        let is_over = mem::replace(begins_anew, !link.is_plain()) || !link.is_plain();
        let goes_on = machine.has_outstanding(now()) && !is_over;
        *last = last.filter(|(asked, _)| *asked == link.server && goes_on);
        if last.is_none() {
            machine.reconnected(now());
        }
        while machine.poll_event().is_some() {}
        if !machine.is_active() {
            let started = machine.start(objects, now());
            started.map_err(|_| BootstrapError::NoAccount)?;
        }

        let run = Running {
            bootstrap: self,
            objects,
        };
        let result = run.attempt(stack, &mut link, datagram, store).await;
        link.close(datagram);
        // What has not left by the time that the socket is dropped is lost.
        select(link.flush(), Timer::after(FAREWELL)).await;
        result
    }
}

impl<O: Objects, R: Random> Running<'_, O, R> {
    async fn attempt<E>(
        mut self,
        stack: Stack<'_>,
        link: &mut Link<'_>,
        buffer: &mut [u8],
        store: impl AsyncFnOnce(&Bootstrapped, &O) -> Result<(), E>,
    ) -> Result<Bootstrapped, BootstrapError<E>> {
        let mut address = None;
        // Whether the server configures the device.
        let mut configuring = false;
        let mut inconsistency = None;
        let done = 'attempt: loop {
            let own = own_address(&stack, &link.server);
            if own != address {
                address = own;
                link.address = own;
                if let Some(own) = own {
                    let last = self.bootstrap.last.map(|(_, last)| last);
                    link.network_is_back(last == Some(own), &mut self);
                    let machine = &mut self.bootstrap.machine;
                    let goes_on = configuring || machine.has_outstanding(now());
                    if last.is_some_and(|last| own != last || !goes_on) {
                        machine.reconnected(now());
                    }
                    self.bootstrap.last = Some((link.server, own));
                }
            }
            if address.is_none() && !configuring {
                // The time of a request that is not sent does not begin.
                #[cfg(feature = "dtls")]
                let timeout = (link.handle_timeout_offline(buffer, &mut self).into_iter())
                    .chain(self.bootstrap.last_session.forget_old(now()))
                    .min();
                #[cfg(not(feature = "dtls"))]
                let timeout = None;
                select(until_changed(&stack, &link.server, address), until(timeout)).await;
                continue;
            }

            while link.receive(buffer, &mut self) {}
            link.handle_timeout(buffer, &mut self);
            let machine = &mut self.bootstrap.machine;
            if machine.poll_timeout().is_some_and(|at| at <= now()) {
                machine.handle_timeout(self.objects, now());
            }
            while let Some(event) = machine.poll_event() {
                match event {
                    Event::Started => {
                        configuring = true;
                        self.bootstrap.begins_anew = true;
                    }
                    Event::Inconsistent(what) => inconsistency = Some(what),
                    Event::Finished {
                        changes,
                        servers,
                        account_timeout,
                        ..
                    } => {
                        break 'attempt Bootstrapped {
                            changes,
                            servers,
                            account_timeout,
                        };
                    }
                    Event::Failed {
                        failure, retry_at, ..
                    } => {
                        // It may be the acknowledgement of why it failed.
                        self.transmit(link, buffer);
                        return Err(BootstrapError::Failed {
                            failure,
                            inconsistency,
                            retry_at: retry_at.map(instant),
                        });
                    }
                    _ => {}
                }
            }
            self.transmit(link, buffer);
            let timeout = self.bootstrap.machine.poll_timeout().into_iter();
            #[cfg(feature = "dtls")]
            let timeout = timeout.chain(self.bootstrap.last_session.forget_old(now()));
            let timeout = timeout.chain(link.poll_timeout()).min();
            select3(
                link.wait_receive_ready(),
                until(timeout),
                until_changed(&stack, &link.server, address),
            )
            .await;
        };

        let stored = store(&done, self.objects).await;
        let machine = &mut self.bootstrap.machine;
        if let Err(error) = stored {
            machine.not_stored(now());
            let retry_at = match machine.poll_event() {
                Some(Event::Failed { retry_at, .. }) => retry_at.map(instant),
                _ => None,
            };
            return Err(BootstrapError::NotStored { error, retry_at });
        }
        if let Err(StoredError::NotTaken(what)) = machine.stored(&done.changes, self.objects, now())
        {
            // An object is not what it was, though nobody else has it.
            link.address = own_address(&stack, &link.server);
            self.transmit(link, buffer);
            let retry_at = match self.bootstrap.machine.poll_event() {
                Some(Event::Failed { retry_at, .. }) => retry_at.map(instant),
                _ => None,
            };
            return Err(BootstrapError::Failed {
                failure: Failure::NotTaken(what),
                inconsistency,
                retry_at,
            });
        }
        let end = Instant::now() + LINGER;
        while Instant::now() < end {
            // The server has no more rights, so nothing gets to any object.
            link.address = own_address(&stack, &link.server);
            while link.receive(buffer, &mut self) {}
            if link.take_failed() {
                // The server has ended the session, so it does not ask again.
                break;
            }
            self.transmit(link, buffer);
            select(link.wait_receive_ready(), Timer::at(end)).await;
        }
        Ok(done)
    }
}

/// The host and the port of a server that the device has an account of, for
/// [`Client::run`](crate::Client::run) and [`Bootstrap::run`].
///
/// The host is an address, or a name to ask a name server for. An IPv6 address has no brackets. The
/// [`Endpoint`](crate::Endpoint) knows the path and the query of the URI. A [`Client`](crate::Client) has
/// to be told ([`set_server_uri`](crate::Client::set_server_uri)).
///
/// `None` when the server cannot be reached without security: the URI is malformed or not of
/// `coap`, or there are credentials. Do not connect to it in this way then, as that would be without
/// the security that the account asks for. With the [feature](crate#features) `dtls`, ask
/// `coaps_server` too, or `dtls_server` with `raw-public-keys`.
pub fn coap_server(account: &SecurityAccount) -> Option<(Cow<'_, str>, u16)> {
    match account.credentials {
        Credentials::None => host_and_port(&account.uri, "coap", COAP_PORT),
        _ => None,
    }
}

/// The host, the port and the key of a server that the device has an account of, for
/// [`Remote::secure`]. The host is as for [`coap_server`].
///
/// The key has the name in SNI (`/0/x/14`), if there is one, and the server is then asked for that
/// (LwM2M Core 1.1, appendix E.1): see [`PreSharedKey::with_server_name`], also for who can read it. The
/// host in the URI is not asked for in its place. RFC 7252, section 9.1.3, says that devices should
/// support SNI, so that a host with several servers knows which keys to use. But LwM2M asks for it only
/// with certificates (LwM2M Transport 1.1, section 5.2.8.3), and it tells whoever listens which server is
/// meant. A server that needs it has its name in the account.
///
/// `None` when the server cannot be reached over DTLS with this crate: the URI is malformed or not
/// of `coaps`, the credentials are not a pre-shared key, it is not one that [`PreSharedKey`] takes, SNI
/// is neither a DNS name nor an IP address, or the account has cipher suites (`/0/x/16`) without
/// TLS_PSK_WITH_AES_128_CCM_8, the only one here. For raw public keys there is `dtls_server`, with the
/// [feature](crate#features) `raw-public-keys`.
#[cfg(feature = "dtls")]
pub fn coaps_server(account: &SecurityAccount) -> Option<(Cow<'_, str>, u16, PreSharedKey)> {
    let Credentials::PreSharedKey { identity, key } = &account.credentials else {
        return None;
    };
    let (host, port) = host_and_port(&account.uri, "coaps", COAPS_PORT)?;
    let options = &account.handshake;
    if !options.cipher_suites.is_empty() && !options.cipher_suites.contains(&PSK_AES128_CCM_8) {
        return None;
    }
    let mut key = PreSharedKey::new(identity.as_slice(), key.as_slice()).ok()?;
    if let Some(name) = &options.server_name {
        key = key.with_server_name(name).ok()?;
    }
    Some((host, port, key))
}

/// The host, the port and the keys of a server that the device has an account of, for
/// [`Remote::secure`]: those that [`coaps_server`] gives, and raw public keys (1 in `/0/x/2`).
///
/// With raw public keys it is `None` too when a key is not one that [`RawPublicKey`] and [`RawKeyPair`]
/// take, when Matching Type (`/0/x/13`) says that the account has a hash of the server's key other than the
/// SHA-256 one, when that is not 32 bytes long, when Certificate Usage (`/0/x/15`) is not that of the server's own key, or when the account
/// has cipher suites (`/0/x/16`) without TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8. SNI (`/0/x/14`) is as in
/// `coaps_server`.
#[cfg(feature = "raw-public-keys")]
pub fn dtls_server(account: &SecurityAccount) -> Option<(Cow<'_, str>, u16, DtlsKeys)> {
    let Credentials::RawPublicKey {
        public_key,
        private_key,
        server_public_key,
    } = &account.credentials
    else {
        return coaps_server(account).map(|(host, port, key)| (host, port, key.into()));
    };
    let (host, port) = host_and_port(&account.uri, "coaps", COAPS_PORT)?;
    let options = &account.handshake;
    // The other usages are about who has signed a certificate.
    if options.usage != CertificateUsage::DomainIssuedCertificate
        || !(options.cipher_suites.is_empty()
            || options.cipher_suites.contains(&ECDHE_ECDSA_AES128_CCM_8))
    {
        return None;
    }
    let own = RawPublicKey::new(public_key.as_slice()).ok()?;
    let own = RawKeyPair::new(own, private_key.as_slice()).ok()?;
    let server = server_public_key.as_slice();
    let mut keys = match options.matching {
        Matching::Exact => RawPublicKeys::new(own, RawPublicKey::new(server).ok()?),
        Matching::Sha256 => {
            let hash = server.try_into().ok()?;
            RawPublicKeys::with_identifier(own, PublicKeyIdentifier::of_hash(hash))
        }
        _ => return None,
    };
    if let Some(name) = &options.server_name {
        keys = keys.with_server_name(name).ok()?;
    }
    Some((host, port, keys.into()))
}

/// What the URI of a server says, if it is of this scheme.
fn host_and_port<'a>(
    uri: &'a str,
    expected_scheme: &str,
    default_port: u16,
) -> Option<(Cow<'a, str>, u16)> {
    let uri = ServerUri::parse(uri)?;
    let is_expected = uri.scheme.eq_ignore_ascii_case(expected_scheme);
    is_expected.then(|| (uri.host, uri.port.unwrap_or(default_port)))
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;

    #[test]
    fn a_uri_says_where_a_server_is() {
        for (uri, expected) in [
            ("coap://192.0.2.1", Some(("192.0.2.1", 5683))),
            ("COAP://example.com:1234/", Some(("example.com", 1234))),
            ("coap://example.com:", Some(("example.com", 5683))),
            ("coap://[2001:db8::1]", Some(("2001:db8::1", 5683))),
            ("coap://[2001:db8::1]:1234", Some(("2001:db8::1", 1234))),
            ("coaps://192.0.2.1", None),
            ("192.0.2.1", None),
            ("coap://", None),
            ("coap://:5683", None),
            ("coap://192.0.2.1:0", None),
            ("coap://192.0.2.1:+1", None),
            ("coap://192.0.2.1:65536", None),
            ("coap://a%2Eexample/path?query", Some(("a.example", 5683))),
            ("coap://192.0.2.1#rd", None),
            ("coap://me@192.0.2.1", None),
            ("coap://2001:db8::1", None),
            ("coap://[2001:db8::1", None),
            ("coap://[2001:db8::1]1234", None),
            ("coap://[example.com]", None),
        ] {
            let account = SecurityAccount::server(1, uri, Credentials::None);
            let server = coap_server(&account);
            let server = server.as_ref().map(|(host, port)| (&**host, *port));
            assert_eq!(server, expected, "{uri}");
        }
    }

    #[test]
    fn a_server_with_a_key_is_not_reached_without_it() {
        let key = Credentials::PreSharedKey {
            identity: vec![1],
            key: vec![2; 16],
        };
        for uri in ["coap://192.0.2.1", "coaps://192.0.2.1"] {
            let account = SecurityAccount::server(1, uri, key.clone());
            assert_eq!(coap_server(&account), None);
        }
    }

    #[cfg(feature = "dtls")]
    #[test]
    fn a_server_is_reached_with_its_key_over_dtls_only() {
        let key = |key: &[u8]| Credentials::PreSharedKey {
            identity: vec![1],
            key: key.to_vec(),
        };
        let find = |uri, credentials| {
            let account = SecurityAccount::server(1, uri, credentials);
            coaps_server(&account).map(|(host, port, _)| (host.into_owned(), port))
        };
        for (uri, port) in [
            ("coaps://192.0.2.1", 5684),
            ("COAPS://192.0.2.1:1234", 1234),
        ] {
            assert_eq!(find(uri, key(&[2; 16])), Some(("192.0.2.1".into(), port)));
        }
        assert_eq!(find("coap://192.0.2.1", key(&[2; 16])), None);
        assert_eq!(find("coaps://192.0.2.1", key(&[])), None);
        assert_eq!(find("coaps://192.0.2.1", Credentials::None), None);
    }

    #[cfg(feature = "dtls")]
    #[test]
    fn the_name_of_a_server_is_that_in_its_account_and_not_its_host() {
        let named = |name: Option<&str>| {
            let key = Credentials::PreSharedKey {
                identity: b"dev".to_vec(),
                key: vec![2; 16],
            };
            let mut account = SecurityAccount::server(1, "coaps://example.com", key);
            account.handshake.server_name = name.map(Into::into);
            coaps_server(&account).map(|(_, _, key)| alloc::format!("{key:?}"))
        };
        let without = Some(r#"PreSharedKey { identity: "dev", .. }"#.into());
        assert_eq!(named(None), without);
        assert_eq!(named(Some("192.0.2.1")), without);
        let with = r#"PreSharedKey { identity: "dev", server_name: "lwm2m.example.com", .. }"#;
        assert_eq!(named(Some("lwm2m.example.com")), Some(with.into()));
        assert_eq!(named(Some("two words")), None);
    }

    #[cfg(feature = "dtls")]
    #[test]
    fn a_server_is_not_reached_with_another_cipher_suite_than_its_account_has() {
        let is_reached = |suites: &[u16]| {
            let key = Credentials::PreSharedKey {
                identity: vec![1],
                key: vec![2; 16],
            };
            let mut account = SecurityAccount::server(1, "coaps://192.0.2.1", key);
            account.handshake.cipher_suites = suites.into();
            coaps_server(&account).is_some()
        };
        assert!(is_reached(&[]) && is_reached(&[0xC0AE, 0xC0A8]));
        // TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256.
        assert!(!is_reached(&[0xCCAC]));
    }

    /// LwM2M Core 1.1, appendix E.1, and LwM2M Transport 1.1, section 5.2.8.2.
    #[cfg(feature = "raw-public-keys")]
    #[test]
    fn a_server_is_reached_with_raw_public_keys_if_the_account_has_all_of_them() {
        use lwm2m_core::bootstrap::{CertificateUsage::*, Matching};
        use p256::{SecretKey, pkcs8::EncodePrivateKey, pkcs8::EncodePublicKey};

        let key = |number| SecretKey::from_slice(&[number; 32]).unwrap();
        let public = |number| {
            let der = key(number).public_key().to_public_key_der();
            der.unwrap().into_vec()
        };
        let private = |number| key(number).to_pkcs8_der().unwrap().as_bytes().to_vec();
        let account = |own, secret, server| {
            let credentials = Credentials::RawPublicKey {
                public_key: own,
                private_key: secret,
                server_public_key: server,
            };
            SecurityAccount::server(1, "coaps://192.0.2.1", credentials)
        };
        let right = account(public(1), private(1), public(2));
        let found = |account: &SecurityAccount| {
            dtls_server(account).map(|(host, port, keys)| {
                assert!(matches!(keys, DtlsKeys::RawPublicKeys(_)));
                (alloc::string::String::from(host), port)
            })
        };
        let expected = Some(("192.0.2.1".into(), 5684));
        assert_eq!(found(&right), expected);
        assert!(coaps_server(&right).is_none());
        assert!(coap_server(&right).is_none());

        for wrong in [
            account(public(1), private(3), public(2)),
            account(vec![1], private(1), public(2)),
            account(public(1), vec![1], public(2)),
            account(public(1), private(1), vec![1]),
        ] {
            assert_eq!(found(&wrong), None);
        }
        let with = |change: &dyn Fn(&mut SecurityAccount)| {
            let mut account = right.clone();
            change(&mut account);
            found(&account)
        };
        assert_eq!(with(&|it| it.uri = "coap://192.0.2.1".into()), None);
        let hashed = |matching, hash: &[u8]| {
            with(&|it| {
                it.handshake.matching = matching;
                let Credentials::RawPublicKey {
                    server_public_key, ..
                } = &mut it.credentials
                else {
                    panic!("it has raw public keys");
                };
                *server_public_key = hash.to_vec();
            })
        };
        assert_eq!(hashed(Matching::Sha256, &[1; 32]), expected);
        assert_eq!(hashed(Matching::Sha256, &public(2)), None);
        assert_eq!(hashed(Matching::Sha256, &[1; 31]), None);
        assert_eq!(hashed(Matching::Sha384, &[1; 48]), None);
        assert_eq!(hashed(Matching::Sha512, &[1; 64]), None);
        assert_eq!(with(&|it| it.handshake.usage = CaConstraint), None);
        let suites = |suites: &[u16]| with(&|it| it.handshake.cipher_suites = suites.to_vec());
        assert_eq!(suites(&[PSK_AES128_CCM_8]), None);
        assert_eq!(suites(&[0xC02B, ECDHE_ECDSA_AES128_CCM_8]), expected);
        let name = |name: &str| with(&|it| it.handshake.server_name = Some(name.into()));
        assert_eq!(name("example.com"), expected);
        assert_eq!(name("two words"), None);

        // With a pre-shared key it is what `coaps_server` gives.
        let mut shared = right.clone();
        shared.credentials = Credentials::PreSharedKey {
            identity: vec![1],
            key: vec![2; 16],
        };
        let (host, port, keys) = dtls_server(&shared).unwrap();
        assert_eq!((&*host, port), ("192.0.2.1", 5684));
        assert!(matches!(keys, DtlsKeys::PreSharedKey(_)));
    }
}
