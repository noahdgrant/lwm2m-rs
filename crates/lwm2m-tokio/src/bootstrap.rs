use std::{fmt, future::ready, io, mem, sync::Arc, time::Duration};

use lwm2m_client::{
    Objects,
    bootstrap::{Changes, Config, Event, Failure, ServerAccount, StoredError},
    objects::Device,
};
use lwm2m_core::{bootstrap::BootstrapRequest, registration::ParameterError};
use tokio::{sync::broadcast, time::Instant};

use crate::{
    Connection, Connector,
    client::{Incoming, Link},
    runtime::{Clock, EVENT_CAPACITY, MAX_DATAGRAM, OsRandom},
};

/// For how long the last answer is sent again if it was lost. The bootstrap server sends its
/// request again after at most 3 seconds (RFC 7252, section 4.8), and after twice that the next
/// time.
const LINGER: Duration = Duration::from_secs(5);

type Machine = lwm2m_client::bootstrap::Bootstrap<OsRandom>;

/// The specifications' values, except that the device never gives up: after several attempts it
/// waits 15 minutes, and goes on for ever, as a client with
/// [`default_client_config`](crate::default_client_config) does.
///
/// [`Config::protected`] of it turns on what protects the device and breaks a rule of the
/// specification.
pub fn default_bootstrap_config() -> Config {
    let mut config = Config::default();
    config.retry = crate::default_client_config().retry;
    config
}

/// What happened in a [`Bootstrap`].
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum BootstrapEvent {
    /// The bootstrap says so. [`Bootstrap::instant`] turns the time in it into an [`Instant`].
    /// [`Event::Finished`] is not among them: it is what [`Bootstrap::run`] gives.
    Bootstrap(Event),
    /// There is no connection to the bootstrap server: one could not be made, or the one there was
    /// has failed.
    Disconnected(Arc<io::Error>),
    /// The application did not store the changes, with this error: see
    /// [`Bootstrap::run_with_store`]. The attempt has failed.
    NotStored(Arc<io::Error>),
}

/// Why a [`Bootstrap`] ended with nothing.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub enum BootstrapError {
    /// The objects have no account of a bootstrap server.
    NoAccount,
    /// The last attempt that [`Config::retry`] allows failed. The objects are as they were, unless one of
    /// the application has refused something in any of the attempts: that is [`Failure::NotTaken`], or an
    /// [`Event::Inconsistent`] with an
    /// [`Inconsistency::Object`](lwm2m_client::bootstrap::Inconsistency::Object). Then what such objects
    /// have done before stays, such as instances that they have deleted
    /// ([`Object`](lwm2m_client::Object#bootstrap)). After [`Bootstrap::run_with_store`] store the
    /// objects as they are then. A [`Client`](crate::Client) that goes on with them has to be told
    /// ([`Event::Failed`]). An [`Endpoint`](crate::Endpoint) does all but the storing by itself.
    Failed(Failure),
}

impl fmt::Display for BootstrapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoAccount => f.write_str("the device has no account of a bootstrap server"),
            Self::Failed(failure) => write!(f, "the bootstrap failed: {failure:?}"),
        }
    }
}

impl std::error::Error for BootstrapError {}

/// Has a bootstrap server configure a device: see [`lwm2m_client::bootstrap`], which says when a
/// device does that. [`Endpoint`](crate::Endpoint) does it at the right time by itself.
///
/// ```no_run
/// use lwm2m_client::{
///     bootstrap,
///     objects::{Credentials, Device, Security, SecurityAccount, Server},
/// };
/// use lwm2m_core::{bootstrap::BootstrapRequest, registration::Register};
/// use lwm2m_tokio::{AccountConnector, Bootstrap, Client, default_client_config};
///
/// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let account = SecurityAccount::bootstrap("coap://bootstrap.example.com", Credentials::None);
/// let connector = AccountConnector::new(&account)?;
/// let mut objects = (Security::new(account), Server::default(), Device::default());
///
/// if bootstrap::servers(&mut objects).is_empty() {
///     let bootstrap = Bootstrap::new(connector, BootstrapRequest::new("my-device"))?;
///     let done = bootstrap.run(&mut objects).await?;
///     // Store `done.changes` here. When `done.account_timeout` is over, the application has to
///     // call `bootstrap::purge_account`.
///     tokio::spawn(done.answer.send());
/// }
///
/// // The first of them. A device with several has a driver for each.
/// let server = bootstrap::servers(&mut objects).swap_remove(0);
/// let account = &objects.0.accounts[&server.security_instance];
/// let lifetime = objects.1.accounts[&server.server_instance].lifetime;
/// let mut config = default_client_config();
/// config.server_instance = server.server_instance;
/// let (client, driver) = Client::with_config(
///     AccountConnector::new(account)?,
///     Register::new("my-device", lifetime),
///     objects,
///     config,
/// )?;
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
pub struct Bootstrap<C> {
    connector: Arc<C>,
    parameters: BootstrapRequest,
    config: Config,
    events: broadcast::Sender<BootstrapEvent>,
    clock: Clock,
}

impl<C: Connector> Bootstrap<C> {
    /// One with [`default_bootstrap_config`], where `connector` is of the bootstrap server. An
    /// error says that the parameters cannot be sent.
    ///
    /// Nothing happens until it [runs](Self::run).
    pub fn new(connector: C, parameters: BootstrapRequest) -> Result<Self, ParameterError> {
        Self::with_config(connector, parameters, default_bootstrap_config())
    }

    /// One with another configuration. Start from [`default_bootstrap_config`]: with
    /// [`Config::default`] the device gives up after 5 attempts.
    pub fn with_config(
        connector: C,
        parameters: BootstrapRequest,
        config: Config,
    ) -> Result<Self, ParameterError> {
        machine(&parameters, config.clone())?;
        Ok(Self {
            connector: Arc::new(connector),
            parameters,
            config,
            events: broadcast::channel(EVENT_CAPACITY).0,
            clock: Clock::new(),
        })
    }

    /// What happens from now on. Each receiver gets every event, unless it is slow: see the
    /// [limits](crate#limits). They end when this is dropped, and not when it has run.
    pub fn events(&self) -> broadcast::Receiver<BootstrapEvent> {
        self.events.subscribe()
    }

    /// When a time in an event of this bootstrap is.
    pub fn instant(&self, time: Duration) -> Instant {
        self.clock.instant(time)
    }

    /// Bootstraps, and tries again as [`Config::retry`] says when that fails, over a new connection
    /// each time.
    ///
    /// Dropping the future ends it. The objects have then nothing of what the server wrote.
    ///
    /// Once it returns they have all of it, before the application has stored that. A device that
    /// may fail to store it should use [`run_with_store`](Self::run_with_store).
    ///
    /// # Panics
    ///
    /// When the operating system has no randomness.
    pub async fn run<O: Objects>(
        &self,
        objects: &mut O,
    ) -> Result<Bootstrapped<C::Connection>, BootstrapError> {
        let machine = machine(&self.parameters, self.config.clone());
        let store = |_: &O, _: &Changes, _: Option<Duration>| ready(Ok(()));
        // `with_config` checked the parameters.
        let machine = machine.map_err(|_| BootstrapError::NoAccount)?;
        self.drive(machine, objects, store).await
    }

    /// Does what [`run`](Self::run) does, but has the objects change only once `store` has kept what
    /// the device needs after a restart. When it fails, they stay as they are, with the account of
    /// the bootstrap server, and that attempt has failed: it is made again as [`Config::retry`]
    /// says.
    ///
    /// `store` gets the objects as they were, what changes, and for how long the account of the
    /// bootstrap server may be kept ([`Bootstrapped::account_timeout`]). To store the objects whole,
    /// [apply](Changes::apply) the changes to a copy. That may have only some of the objects, and
    /// [`Changes::missing`] then says what is left out. The future it returns cannot borrow them, so
    /// that all of this can be spawned: take what it needs before. It may be dropped half-way, so
    /// have it store all or nothing. The bootstrap server asks again meanwhile, after pauses that double: when it
    /// takes more than 2 seconds and the answer is then lost, the server may take the bootstrap as
    /// failed.
    ///
    /// After it returns, [send](FinishAnswer::send) the answer. There is nothing left to store.
    ///
    /// # Panics
    ///
    /// When the operating system has no randomness.
    pub async fn run_with_store<O: Objects, F>(
        &self,
        objects: &mut O,
        store: impl FnMut(&O, &Changes, Option<Duration>) -> F,
    ) -> Result<Bootstrapped<C::Connection>, BootstrapError>
    where
        F: Future<Output = io::Result<()>>,
    {
        let machine = machine(&self.parameters, self.config.clone());
        let machine = machine.map_err(|_| BootstrapError::NoAccount)?;
        self.drive(machine.store_first(), objects, store).await
    }

    async fn drive<O: Objects, F>(
        &self,
        mut machine: Machine,
        objects: &mut O,
        mut store: impl FnMut(&O, &Changes, Option<Duration>) -> F,
    ) -> Result<Bootstrapped<C::Connection>, BootstrapError>
    where
        F: Future<Output = io::Result<()>>,
    {
        let clock = self.clock;
        let mut link = Link::Down;
        // Whether the device has another address since it last sent something, so that no answer comes
        // to that.
        let mut has_new_address = false;
        // Whether the machine takes it that there is one.
        let mut is_connected = false;
        let mut buffer = vec![0; MAX_DATAGRAM];
        machine
            .start(objects, clock.now())
            .map_err(|_| BootstrapError::NoAccount)?;
        loop {
            let mut failed = false;
            while let Some(event) = machine.poll_event() {
                match event {
                    Event::Finished {
                        changes,
                        servers,
                        account_timeout,
                        ..
                    } => {
                        if let Err(error) = store(objects, &changes, account_timeout).await {
                            let event = BootstrapEvent::NotStored(Arc::new(error));
                            let _ = self.events.send(event);
                            machine.not_stored(clock.now());
                            continue;
                        }
                        let stored = machine.stored(&changes, objects, clock.now());
                        // Without a `store` the objects have it already, and nothing is waited for.
                        if let Err(StoredError::NotTaken(_)) = stored {
                            continue;
                        }
                        return Ok(Bootstrapped {
                            changes,
                            servers,
                            account_timeout,
                            answer: FinishAnswer {
                                machine,
                                link,
                                clock,
                            },
                        });
                    }
                    Event::Failed {
                        failure,
                        retry_at: None,
                        ..
                    } => return Err(BootstrapError::Failed(failure)),
                    event => {
                        failed |= matches!(event, Event::Failed { .. });
                        // It fails when nobody listens.
                        let _ = self.events.send(BootstrapEvent::Bootstrap(event));
                    }
                }
            }
            loop {
                let now = clock.now();
                let Some(datagram) = machine.poll_transmit(now) else {
                    break;
                };
                match &mut link {
                    Link::Up(connection) => {
                        // A datagram that is not sent is one that is lost.
                        if connection.send(&datagram).await.is_ok() {
                            continue;
                        }
                    }
                    // The Bootstrap-Request is sent again once there is a connection.
                    Link::Down => link.connect(&self.connector, self.config.version),
                    Link::Connecting(_) => {}
                }
                machine.not_sent(&datagram);
            }
            if failed {
                let is_session = matches!(&link, Link::Up(connection) if connection.is_session());
                let is_over = is_session || has_new_address;
                // The server may have another address by now.
                link = Link::Down;
                is_connected = false;
                let now = clock.now();
                if is_over || !machine.has_outstanding(now) {
                    machine.reconnected(now);
                }
            }

            let forget_at = self.connector.forget_old().map(|at| clock.time(at));
            let timeout = machine.poll_timeout().into_iter().chain(forget_at).min();
            tokio::select! {
                incoming = link.next(&mut buffer) => {
                    let now = clock.now();
                    match incoming {
                        Incoming::Connected(connection) => {
                            let is_new = mem::take(&mut has_new_address);
                            link = Link::Up(connection);
                            is_connected = true;
                            if is_new || !machine.has_outstanding(now) {
                                machine.reconnected(now);
                            }
                        }
                        Incoming::Datagram(length) => {
                            let datagram = buffer.get(..length).unwrap_or_default();
                            machine.receive(datagram, objects, now);
                        }
                        // The bootstrap server has no instance of the Server object to note it in.
                        Incoming::Alert(_) => {}
                        Incoming::Failed(error) => {
                            let has_moved = link.has_moved(&error);
                            link = Link::Down;
                            if has_moved {
                                has_new_address = true;
                                link.connect(&self.connector, self.config.version);
                            } else if mem::take(&mut is_connected) {
                                machine.disconnected(now);
                            }
                            // One that could not be made is tried again with the next transmission
                            // of the Bootstrap-Request, until they end.
                            let event = BootstrapEvent::Disconnected(Arc::new(error));
                            let _ = self.events.send(event);
                        }
                    }
                }
                () = clock.wait_until(timeout) => {}
            }
            let now = clock.now();
            if machine.poll_timeout().is_some_and(|at| at <= now) {
                machine.handle_timeout(objects, now);
            }
        }
    }
}

fn machine(parameters: &BootstrapRequest, config: Config) -> Result<Machine, ParameterError> {
    // The application has the objects back by the time that is over.
    Machine::new(parameters.clone(), config, OsRandom).map(Machine::leave_account)
}

/// What a [`Bootstrap`] came to. The objects have it already.
#[derive(Debug)]
#[must_use = "the bootstrap server waits for `answer` until it is sent"]
#[non_exhaustive]
pub struct Bootstrapped<C: Connection> {
    /// What changed, for the application to store.
    pub changes: Changes,
    /// The servers to register with, at least one.
    pub servers: Vec<ServerAccount>,
    /// How long the account of the bootstrap server may be kept from now on. **The application has to
    /// call [`purge_account`](lwm2m_client::bootstrap::purge_account) then** (LwM2M Core 1.1, section
    /// 6.1.3.3), also when the device has restarted since: store when that is with the changes. The
    /// objects are the application's again, so this does not do it. An
    /// [`Endpoint`](crate::Endpoint) does. `None` when it stays.
    pub account_timeout: Option<Duration>,
    /// What tells the bootstrap server that the device has it.
    pub answer: FinishAnswer<C>,
}

/// The answer to the last request of a bootstrap server, the Bootstrap-Finish.
///
/// Send it once the changes are stored. When it is dropped, the bootstrap server takes it that the
/// bootstrap failed.
#[must_use = "the bootstrap server waits for the answer until it is sent"]
pub struct FinishAnswer<C> {
    machine: Machine,
    link: Link<C>,
    clock: Clock,
}

impl<C> fmt::Debug for FinishAnswer<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FinishAnswer").finish_non_exhaustive()
    }
}

impl<C: Connection> FinishAnswer<C> {
    /// Sends it, and stays for 5 seconds to send it again if it was lost. The device need not wait
    /// for that: this can be spawned.
    pub async fn send(mut self) {
        let end = self.clock.now() + LINGER;
        let mut buffer = vec![0; MAX_DATAGRAM];
        // The bootstrap server has no more rights, so nothing gets to any object.
        let mut objects: [Device; 0] = [];
        while self.clock.now() < end {
            let now = self.clock.now();
            while let Some(datagram) = self.machine.poll_transmit(now) {
                if let Link::Up(connection) = &mut self.link {
                    let _ = connection.send(&datagram).await;
                }
            }
            tokio::select! {
                incoming = self.link.next(&mut buffer) => match incoming {
                    Incoming::Datagram(length) => {
                        let datagram = buffer.get(..length).unwrap_or_default();
                        self.machine.receive(datagram, &mut objects, self.clock.now());
                    }
                    Incoming::Alert(_) => {}
                    _ => return,
                },
                () = self.clock.wait_until(Some(end)) => return,
                () = self.clock.wait_until(self.machine.poll_timeout()) => {
                    self.machine.handle_timeout(&mut objects, self.clock.now());
                }
            }
        }
    }
}
