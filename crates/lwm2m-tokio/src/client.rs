use std::{fmt, future::Future, io, mem, pin::Pin, sync::Arc, time::Duration};

use lwm2m_client::{
    AccountState, Answer, Config, Error, Event, Failure, Objects, RegistrationError,
    SendValuesError, Ticket, bootstrap::Changes, endpoint::StartError,
};
use lwm2m_core::{
    data::{DataFormat, Node},
    path::Path,
    registration::{ProtocolVersion, Register, Update},
};
use tokio::{
    sync::{broadcast, mpsc, oneshot},
    time::Instant,
};

use crate::{
    Alert, Closed, Connection, Connector, Received,
    runtime::{COMMAND_CAPACITY, Clock, EVENT_CAPACITY, MAX_DATAGRAM, OsRandom, ask, tell},
    transport::NEW_ADDRESS,
};

/// The specifications' values, except that the client never gives up on registering.
///
/// The specification's client gives up after 5 attempts to be bootstrapped again, which this one
/// cannot be, unless an [`Endpoint`](crate::Endpoint) runs it. It waits 15 minutes after them, in place of 24 hours, and goes on for ever.
///
/// [`Config::protected`] of it turns on what protects the device and breaks a rule of the
/// specification.
pub fn default_client_config() -> Config {
    let mut config = Config::default();
    config.retry.sequence_delay = Duration::from_secs(15 * 60);
    config.retry.sequence_count = u32::MAX;
    config
}

/// What happened.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum ClientEvent {
    /// The client says so. [`Client::instant`] turns the time in it into an [`Instant`].
    Client(Event),
    /// There is no connection to the server: one could not be made, such as when the server's
    /// name could not be resolved, or the one there was has failed. The client tries again when
    /// it next has something to send, or at once if the device has another address now
    /// ([`UdpConnector`](crate::UdpConnector)).
    Disconnected(Arc<io::Error>),
}

/// Why something was not done.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub enum ClientError {
    /// The driver has ended.
    Closed,
    /// The registration cannot be sent, and stays as it was.
    Registration(RegistrationError),
    /// The De-register failed. The server may keep the registration until its lifetime ends.
    Deregister(Failure),
    /// The client was told to register while it was deregistering.
    CalledOff,
    /// The device has no account of a bootstrap server, nor one of any other server if that would do
    /// ([`Endpoint`](crate::Endpoint)).
    NoAccount,
    /// The object with this ID is not there: the Server object (1) or the Device object (3), which a
    /// device has to have ([`Endpoint`](crate::Endpoint)).
    NoObject(u16),
    /// The device has accounts of several servers, and no Access Control object (2): see
    /// [`NeedsAccessControl`](lwm2m_client::endpoint::StartError::NeedsAccessControl).
    NeedsAccessControl,
    /// The values were not sent.
    Values(SendValuesError),
    /// The server is not known to have taken the values. It has not with [`Failure::Refused`], and
    /// otherwise it may have.
    Send(Failure),
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Closed => Closed.fmt(f),
            Self::Registration(error) => write!(f, "the registration cannot be sent: {error}"),
            Self::Deregister(failure) => write!(f, "deregistering failed: {failure:?}"),
            Self::CalledOff => f.write_str("the client registers again"),
            Self::NoAccount => f.write_str("the device has no account for that"),
            Self::NoObject(id) => StartError::NoObject(*id).fmt(f),
            Self::NeedsAccessControl => StartError::NeedsAccessControl.fmt(f),
            Self::Values(error) => write!(f, "the values cannot be sent: {error}"),
            Self::Send(failure) => write!(f, "sending the values failed: {failure:?}"),
        }
    }
}

impl std::error::Error for ClientError {}

impl From<Closed> for ClientError {
    fn from(_: Closed) -> Self {
        Self::Closed
    }
}

impl From<StartError> for ClientError {
    fn from(error: StartError) -> Self {
        match error {
            StartError::NoObject(id) => Self::NoObject(id),
            StartError::NeedsAccessControl => Self::NeedsAccessControl,
            _ => Self::NoAccount,
        }
    }
}

type Machine = lwm2m_client::Client<OsRandom>;

/// Something to do with the client and the application's objects, `O`.
type Action<O> = Box<dyn FnOnce(&mut Machine, &mut O, Duration) + Send>;

enum Command<O> {
    Register,
    Update,
    Change(Update, oneshot::Sender<Result<(), RegistrationError>>),
    Do(Action<O>),
    Deregister(Reply),
    Send(Vec<Node>, DataFormat, Reply),
    IsRegistered(oneshot::Sender<bool>),
    /// Answered once the device may sleep, with until when.
    MaySleep(oneshot::Sender<Option<Duration>>),
    Reconnect,
}

/// Where to say what came of it.
type Reply = oneshot::Sender<Result<(), ClientError>>;

/// A handle to a client that a [`ClientDriver`] runs, with the objects `O`.
///
/// The driver has the objects, and gives them the server's requests. The application gets to them
/// with [`with_objects`](Self::with_objects), and answers what they have put off with
/// [`answer`](Self::answer).
///
/// The driver does nothing else while a method of an object runs, so none may block or take long.
/// An object that needs time takes a ticket ([`lwm2m_client::Request::later`]) and has the work
/// done elsewhere. No event says that it took one, so it sends the ticket to who does the work:
///
/// ```no_run
/// use lwm2m_client::{
///     Contents, Definition, Error, Object, Request, Resource, Ticket,
///     objects::{Device, Server},
/// };
/// use lwm2m_core::{data::ValueType, registration::Register};
/// use lwm2m_tokio::{Client, UdpConnector};
/// use tokio::sync::mpsc;
///
/// const HUMIDITY: Definition<'static> =
///     Definition::new(3304, &[Resource::read(5700, ValueType::Float).mandatory()]);
///
/// /// A sensor that takes a while to measure.
/// struct Humidity {
///     asked: mpsc::UnboundedSender<Ticket<Contents>>,
/// }
///
/// impl Object for Humidity {
///     fn definition(&self) -> Definition<'_> {
///         HUMIDITY
///     }
///
///     fn read(
///         &mut self,
///         _instance: u16,
///         _resource: u16,
///         request: &mut Request<Contents>,
///     ) -> Result<Contents, Error> {
///         let sent = self.asked.send(request.later()?);
///         sent.map_err(|_| Error::Internal)?;
///         Err(Error::Later)
///     }
///
///     // The sensor is part of the device.
///     fn delete(&mut self, _instance: u16, _request: &mut Request) -> Result<(), Error> {
///         Err(Error::NotAllowed)
///     }
/// }
///
/// # async fn measure() -> f64 { 40.0 }
/// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let (asked, mut tickets) = mpsc::unbounded_channel();
/// let (client, driver) = Client::new(
///     UdpConnector::new("leshan.example.com:5683")?,
///     Register::new("my-device", 300),
///     (Server::new(1, 300), Device::default(), Humidity { asked }),
/// )?;
/// tokio::spawn(driver.run());
/// client.register().await?;
/// while let Some(ticket) = tickets.recv().await {
///     let percent = measure().await;
///     client.answer(ticket, Ok(percent.into())).await?;
/// }
/// # Ok(())
/// # }
/// ```
///
/// Do not keep a handle in an object. The driver ends with the last handle, and it has the
/// objects, so it would never end.
///
/// A driver has its objects to itself. A device with several servers has an
/// [`Endpoint`](crate::Endpoint), or a driver for each. Then objects that they share have to lock
/// what they share, for a short time.
///
/// The methods with an answer from the driver wait until it runs: [`change`](Self::change),
/// [`with_objects`](Self::with_objects), [`send_values`](Self::send_values),
/// [`deregister`](Self::deregister), [`may_sleep`](Self::may_sleep) and
/// [`is_registered`](Self::is_registered). Spawn it before you await one, or that never ends.
pub struct Client<O> {
    commands: mpsc::Sender<Command<O>>,
    events: broadcast::WeakSender<ClientEvent>,
    clock: Clock,
}

impl<O> Clone for Client<O> {
    fn clone(&self) -> Self {
        Self {
            commands: self.commands.clone(),
            events: self.events.clone(),
            clock: self.clock,
        }
    }
}

impl<O> fmt::Debug for Client<O> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client").finish_non_exhaustive()
    }
}

impl<O: Objects> Client<O> {
    /// A client with [`default_client_config`]. [`lwm2m_client::Client::new`] says what
    /// `parameters` and `objects` have to have.
    ///
    /// Nothing happens until the driver runs and [`register`](Self::register) is called.
    ///
    /// # Panics
    ///
    /// When the operating system has no randomness.
    pub fn new<C: Connector>(
        connector: C,
        parameters: Register,
        objects: O,
    ) -> Result<(Self, ClientDriver<C, O>), RegistrationError> {
        Self::with_config(connector, parameters, objects, default_client_config())
    }

    /// A client with another configuration. Start from [`default_client_config`]: with
    /// [`Config::default`] the client gives up after 5 attempts.
    ///
    /// # Panics
    ///
    /// When the operating system has no randomness.
    pub fn with_config<C: Connector>(
        connector: C,
        parameters: Register,
        mut objects: O,
        config: Config,
    ) -> Result<(Self, ClientDriver<C, O>), RegistrationError> {
        let version = parameters.version;
        let mut machine = Machine::new(parameters, &mut objects, config, OsRandom)?;
        if let Some(uri) = connector.server_uri() {
            machine.set_server_uri(uri);
        } else if let Some(host) = connector.server_host() {
            machine.set_server_host(host);
        }
        if connector.is_secure() {
            machine.set_secure(true);
        }
        let clock = Clock::new();
        let (commands, received) = mpsc::channel(COMMAND_CAPACITY);
        let (events, _) = broadcast::channel(EVENT_CAPACITY);
        let client = Self {
            commands,
            events: events.downgrade(),
            clock,
        };
        let driver = ClientDriver {
            client: machine,
            objects,
            connector: Arc::new(connector),
            version,
            link: Link::Down,
            has_moved: false,
            disabled: false,
            commands: received,
            events,
            deregistering: Vec::new(),
            sending: None,
            sleepers: Vec::new(),
            clock,
        };
        Ok((client, driver))
    }

    /// What happens from now on. Each receiver gets every event, unless it is slow: see the
    /// [limits](crate#limits).
    pub fn events(&self) -> Result<broadcast::Receiver<ClientEvent>, Closed> {
        let events = self.events.upgrade().ok_or(Closed)?;
        Ok(events.subscribe())
    }

    /// Registers now, and from then on keeps the client registered. It does not wait for the
    /// server: the events say what comes of it.
    ///
    /// On Linux the time a machine is suspended is not counted. Call this when it wakes up, as the
    /// lifetime may have ended.
    pub async fn register(&self) -> Result<(), Closed> {
        tell(&self.commands, Command::Register).await
    }

    /// Sends an Update even if nothing changed. Does nothing when the client is not registered.
    pub async fn update(&self) -> Result<(), Closed> {
        tell(&self.commands, Command::Update).await
    }

    /// Changes the parameters, and tells the server if the client is registered.
    ///
    /// Change the lifetime in the Server object, with [`with_objects`](Self::with_objects), and not
    /// here: the client takes it from there.
    pub async fn change(&self, change: Update) -> Result<(), ClientError> {
        ask(&self.commands, |reply| Command::Change(change, reply))
            .await?
            .map_err(ClientError::Registration)
    }

    /// Has the driver do something with the objects, such as change them or look at them, and
    /// returns what that gives. If there are other instances or another lifetime afterwards, the
    /// server is told ([`lwm2m_client::Client::objects_changed`]). For values that the server may
    /// observe, call [`values_changed`](Self::values_changed) after it.
    ///
    /// The driver does nothing else until `action` returns, so it should not take long. A panic in
    /// it ends the driver.
    ///
    /// When this future is dropped, `action` may still run, and what it returns is lost. If that is
    /// a [`Ticket`] it took out of an object, the server gets 5.03 in the end. Send a ticket over a
    /// channel in place of that.
    pub async fn with_objects<T: Send + 'static>(
        &self,
        action: impl FnOnce(&mut O) -> T + Send + 'static,
    ) -> Result<T, Closed> {
        ask(&self.commands, |reply| {
            Command::Do(Box::new(move |client, objects, now| {
                let result = action(objects);
                client.objects_changed(objects, now);
                let _ = reply.send(result);
            }))
        })
        .await
    }

    /// Says that values at this path or below it may have changed, so that the server is notified
    /// if it observes them ([`lwm2m_client::Client::values_changed`]). Call it for each change:
    /// when nothing there is observed it costs next to nothing.
    ///
    /// ```no_run
    /// use lwm2m_client::objects::{Device, Server};
    /// use lwm2m_core::path::Path;
    /// use lwm2m_tokio::{Client, Closed};
    ///
    /// # async fn example(client: Client<(Server, Device)>) -> Result<(), Closed> {
    /// client.with_objects(|(_, device)| device.battery_level = Some(40)).await?;
    /// client.values_changed(Path::Resource(3, 0, 9)).await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn values_changed(&self, path: Path) -> Result<(), Closed> {
        let changed = move |client: &mut Machine, objects: &mut O, now| {
            client.values_changed(path, objects, now);
        };
        tell(&self.commands, Command::Do(Box::new(changed))).await
    }

    /// Says that a [`Bootstrap`](crate::Bootstrap) has changed the objects, and gives whether this
    /// client can go on ([`lwm2m_client::Client::bootstrapped`]). An [`Endpoint`](crate::Endpoint)
    /// does all of this by itself.
    ///
    /// The driver has the objects, so bootstrap a copy of them, and give those of the client the same
    /// changes with [`with_objects`](Self::with_objects) and [`Changes::apply`] before this. They have
    /// to have the Security object.
    ///
    /// With [`AccountState::Renewed`] the connection has to be made again with other credentials, and
    /// the [`AccountConnector`](crate::AccountConnector) of this client has the old ones. So drop all
    /// handles. The driver then closes the connection and [gives the objects back](ClientDriver::run),
    /// for a new client with a connector for the account that is there now, which you tell to
    /// [`register`](Self::register). With a connector of your own
    /// that looks the account up each time, [`reconnect`](Self::reconnect) is enough: the client then
    /// registers also when it had given up, and tries again when that connection cannot be made.
    pub async fn bootstrapped(&self, changes: Changes) -> Result<AccountState, Closed> {
        ask(&self.commands, |reply| {
            Command::Do(Box::new(move |client, objects, now| {
                let _ = reply.send(client.bootstrapped(&changes, objects, now));
            }))
        })
        .await
    }

    /// Sends values that the server did not ask for, and waits until it has taken them
    /// ([`lwm2m_client::Client::send_values`]). When the server does not answer that is an error
    /// in the end. With [`free_slot_early`](lwm2m_core::exchange::Params::free_slot_early) it is
    /// [`Failure::GivenUp`] when an Update could not wait for that.
    ///
    /// It fails at once with [`SendValuesError::NotRegistered`] until there is an
    /// [`Event::Registered`], which [`register`](Self::register) does not wait for. So a device that
    /// wakes up and registers has to wait for that event first.
    ///
    /// There is one at a time. When this future is dropped the values are still sent, and until that
    /// is over another call fails with [`SendValuesError::InProgress`].
    ///
    /// ```no_run
    /// use std::time::SystemTime;
    ///
    /// use lwm2m_client::objects::{Device, Server};
    /// use lwm2m_core::{data::{DataFormat, Node}, path::Path};
    /// use lwm2m_tokio::{Client, ClientError};
    ///
    /// const TEMPERATURE: Path = Path::Resource(3303, 0, 5700);
    ///
    /// /// Sends what was measured while there was no connection. The times are not of `Instant`,
    /// /// which on Linux does not count the time a machine is suspended.
    /// async fn send_history<O: lwm2m_client::Objects>(
    ///     client: &Client<O>,
    ///     measured: &[(SystemTime, f64)],
    /// ) -> Result<(), ClientError> {
    ///     let values = measured.iter().map(|(at, celsius)| {
    ///         // It is an error when the clock was set back to before then.
    ///         let age = at.elapsed().unwrap_or_default();
    ///         Node::new(TEMPERATURE, (*celsius).into()).with_age(age)
    ///     });
    ///     client.send_values(values.collect(), DataFormat::SenmlCbor).await
    /// }
    /// ```
    pub async fn send_values(
        &self,
        values: Vec<Node>,
        format: DataFormat,
    ) -> Result<(), ClientError> {
        ask(&self.commands, |reply| Command::Send(values, format, reply)).await?
    }

    /// Answers the request that an object took this ticket for
    /// ([`lwm2m_client::Request::later`]). Nothing is sent when the client does not wait for the
    /// answer any more.
    ///
    /// Change the objects as the answer says before this, with
    /// [`with_objects`](Self::with_objects).
    pub async fn answer<T: Answer + Send + 'static>(
        &self,
        ticket: Ticket<T>,
        result: Result<T, Error>,
    ) -> Result<(), Closed> {
        let answer = move |client: &mut Machine, objects: &mut O, now| {
            client.answer(ticket, result, objects, now);
        };
        tell(&self.commands, Command::Do(Box::new(answer))).await
    }

    /// Ends the registration, and waits until that is done. When the server does not answer that
    /// takes as long as all transmissions, at most 93 seconds by default. When it has not
    /// acknowledged a request before this one either, the De-register only goes out once that does not
    /// count any more, at most 247 seconds after it was first sent, and the 93 seconds begin then
    /// ([`lwm2m_client::Client::deregister`]). For a shutdown that cannot take so long, stop waiting,
    /// such as with [`tokio::time::timeout`], and end the driver: the server then has the registration
    /// until its lifetime ends, as it does without this.
    pub async fn deregister(&self) -> Result<(), ClientError> {
        ask(&self.commands, Command::Deregister).await?
    }

    /// Whether the server has accepted a Register, and nothing says it has ended.
    pub async fn is_registered(&self) -> Result<bool, Closed> {
        ask(&self.commands, Command::IsRegistered).await
    }

    /// Waits until the device may sleep, and returns until when. `None` is for as long as it likes
    /// ([`lwm2m_client::Client::may_sleep`], which also says what Queue Mode is).
    ///
    /// Turn off what you like, such as the modem, without waiting for anything else in between: a
    /// message may come, and then this would have to be asked again.
    ///
    /// When the device wakes, call [`update`](Self::update) before this again, or
    /// [`reconnect`](Self::reconnect) if it knows that its address is another. Without that the
    /// connection finds out by itself when it sends. That has the server send what waits,
    /// and without it the device may sleep again at once. If there is no network, the device may
    /// sleep once an attempt to register has failed, which takes some minutes, and until the next
    /// one. To give up sooner, stop waiting for this, such as with [`tokio::time::timeout`].
    ///
    /// The connection wakes every 30 seconds to see whether the device has another address. Have it
    /// do so only before it sends, with [`check_address(None)`](crate::UdpConnector::check_address)
    /// of the connector.
    ///
    /// A device with several servers has a client for each. Wait for all of them, and then ask each
    /// again, as one that was done first may have something to do by now. Those that may sleep answer
    /// at once. Wake at the earliest time.
    ///
    /// On Linux the time a machine is suspended is not counted. The client then does what is due too
    /// late. If it slept for longer than the lifetime, call [`register`](Self::register) in place of
    /// `update`.
    ///
    /// ```no_run
    /// # fn turn_modem(on: bool) {}
    /// use std::time::Duration;
    /// use tokio::time::Instant;
    ///
    /// // The client was registered with `queue_mode`.
    /// # async fn example<O: lwm2m_client::Objects>(client: lwm2m_tokio::Client<O>)
    /// # -> Result<(), lwm2m_tokio::Closed> {
    /// loop {
    ///     let until = client.may_sleep().await?;
    ///     turn_modem(false);
    ///     let longest = Instant::now() + Duration::from_secs(24 * 60 * 60);
    ///     tokio::time::sleep_until(until.unwrap_or(longest).min(longest)).await;
    ///     turn_modem(true);
    ///     client.update().await?;
    /// }
    /// # }
    /// ```
    pub async fn may_sleep(&self) -> Result<Option<Instant>, Closed> {
        let until = ask(&self.commands, Command::MaySleep).await?;
        Ok(until.map(|until| self.instant(until)))
    }

    /// Makes a new connection to the server, such as when the device has moved to another network.
    /// A client that was registered registers again.
    ///
    /// The client does this by itself before it tries again after the server did not answer, and
    /// when the device has another address ([`UdpConnector`](crate::UdpConnector) says how it
    /// notices).
    pub async fn reconnect(&self) -> Result<(), Closed> {
        tell(&self.commands, Command::Reconnect).await
    }

    /// When a time in an event of this client is.
    pub fn instant(&self, time: Duration) -> Instant {
        self.clock.instant(time)
    }
}

/// The connection to the server.
pub(crate) enum Link<C> {
    /// There is none until there is something to send.
    Down,
    Connecting(Pin<Box<dyn Future<Output = io::Result<C>> + Send>>),
    Up(C),
}

pub(crate) enum Incoming<C> {
    Connected(C),
    /// The length of a datagram.
    Datagram(usize),
    /// One that has not ended the connection.
    Alert(Alert),
    Failed(io::Error),
}

impl<C: Connection> Link<C> {
    /// Whether this error of the connection there is says that the device has another address.
    pub fn has_moved(&self, error: &io::Error) -> bool {
        matches!(self, Self::Up(_)) && error.kind() == NEW_ADDRESS
    }

    /// Whether the connection there is should be replaced.
    pub fn is_worn(&self) -> bool {
        matches!(self, Self::Up(connection) if connection.is_worn())
    }

    /// Starts to make a new one, in place of what there is.
    pub fn connect<T: Connector<Connection = C>>(
        &mut self,
        connector: &Arc<T>,
        version: ProtocolVersion,
    ) {
        let connector = Arc::clone(connector);
        *self = Self::Connecting(Box::pin(async move { connector.connect(version).await }));
    }

    pub async fn next(&mut self, buffer: &mut [u8]) -> Incoming<C> {
        match self {
            Self::Down => std::future::pending().await,
            Self::Connecting(connecting) => {
                (connecting.await).map_or_else(Incoming::Failed, Incoming::Connected)
            }
            Self::Up(connection) => match connection.receive_or_alert(buffer).await {
                Ok(Received::Datagram(length)) => Incoming::Datagram(length),
                Ok(Received::Alert(alert)) => Incoming::Alert(alert),
                Err(error) => Incoming::Failed(error),
            },
        }
    }
}

/// Does the work of a [`Client`], while [`run`](Self::run) is polled.
#[must_use = "the client does nothing until its driver runs"]
pub struct ClientDriver<C: Connector, O> {
    client: Machine,
    objects: O,
    connector: Arc<C>,
    version: ProtocolVersion,
    link: Link<C::Connection>,
    /// Whether the device has another address since it last sent something, so that no answer comes to
    /// that.
    has_moved: bool,
    /// Whether the server disabled itself, and the connection is to be closed.
    disabled: bool,
    commands: mpsc::Receiver<Command<O>>,
    events: broadcast::Sender<ClientEvent>,
    /// Who waits for the end of the registration.
    deregistering: Vec<Reply>,
    /// Who waits for the end of a Send.
    sending: Option<Reply>,
    /// Who waits until the device may sleep.
    sleepers: Vec<oneshot::Sender<Option<Duration>>>,
    clock: Clock,
}

impl<C: Connector, O: Objects> ClientDriver<C, O> {
    /// Runs the client until every [`Client`] handle is dropped. Dropping the future stops it at
    /// once. Neither ends the registration: [`Client::deregister`] does.
    ///
    /// An error of the connection does not stop it. The objects it gives back may be bootstrapped
    /// ([`Bootstrap`](crate::Bootstrap)), and then be those of a new client.
    ///
    /// # Panics
    ///
    /// When the operating system has no randomness.
    pub async fn run(mut self) -> O {
        let mut buffer = vec![0; MAX_DATAGRAM];
        loop {
            self.publish();
            loop {
                let now = self.clock.now();
                let Some(datagram) = self.client.poll_transmit(now) else {
                    break;
                };
                match &mut self.link {
                    Link::Up(connection) => {
                        // A datagram that is not sent is one that is lost.
                        if connection.send(&datagram).await.is_ok() {
                            continue;
                        }
                    }
                    // Once there is a connection, the client sends what matters again. Until then
                    // it sends less and less often, which spaces out the attempts to connect.
                    Link::Down => self.link.connect(&self.connector, self.version),
                    Link::Connecting(_) => {}
                }
                self.client.not_sent(&datagram);
            }
            if mem::take(&mut self.disabled) {
                self.leave();
            }
            if self.link.is_worn() && self.client.is_quiet() {
                // It registers once it has the new session (LwM2M Transport 1.1, section 6.4.3).
                self.link.connect(&self.connector, self.version);
            }

            let may_sleep_at = self.let_sleep();
            let forget_at = self.connector.forget_old().map(|at| self.clock.time(at));
            let timeout = self
                .client
                .poll_timeout()
                .into_iter()
                .chain(may_sleep_at)
                .chain(forget_at)
                .min();
            tokio::select! {
                command = self.commands.recv() => match command {
                    Some(command) => self.handle(command),
                    None => {
                        self.client.close(&mut self.objects);
                        return self.objects;
                    }
                },
                incoming = self.link.next(&mut buffer) => {
                    let now = self.clock.now();
                    match incoming {
                        Incoming::Connected(connection) => {
                            let is_new = mem::take(&mut self.has_moved);
                            self.link = Link::Up(connection);
                            // With more than one at a time, a request that the server did not
                            // acknowledge on the last connection still counts. The next is then sent
                            // again when it is due.
                            if is_new || !self.client.has_outstanding(now) {
                                self.client.reconnected(now);
                            }
                        }
                        Incoming::Datagram(length) => {
                            let datagram = buffer.get(..length).unwrap_or_default();
                            self.client.receive(datagram, &mut self.objects, now);
                        }
                        Incoming::Alert(Alert(alert)) => {
                            self.client.alert_received(alert, &mut self.objects, now);
                        }
                        Incoming::Failed(error) => {
                            let ended = matches!(self.link, Link::Up(_));
                            let has_moved = self.link.has_moved(&error);
                            self.link = Link::Down;
                            if let Some(Alert(alert)) = Alert::last_before(&error) {
                                self.client.alert_received(alert, &mut self.objects, now);
                            }
                            let event = ClientEvent::Disconnected(Arc::new(error));
                            let _ = self.events.send(event);
                            // Without a connection the server cannot reach a client that is
                            // registered. One that is registering and could not connect goes on:
                            // its retransmissions try again, until they end.
                            if has_moved {
                                self.has_moved = true;
                                self.link.connect(&self.connector, self.version);
                            } else if ended || self.client.is_registered() {
                                self.client.disconnected(now);
                            }
                        }
                    }
                }
                () = self.clock.wait_until(timeout) => {}
            }
            // Also when datagrams come without a break.
            let now = self.clock.now();
            if self.client.poll_timeout().is_some_and(|at| at <= now) {
                self.client.handle_timeout(&mut self.objects, now);
            }
        }
    }

    /// Closes the connection there is. The next does not wait for a request that never left the device,
    /// nor for one of a session.
    fn leave(&mut self) {
        let mut is_over = self.has_moved;
        if let Link::Up(connection) = &self.link {
            is_over |= connection.is_session();
            self.link = Link::Down;
        }
        let now = self.clock.now();
        if is_over || !self.client.has_outstanding(now) {
            self.client.reconnected(now);
        }
    }

    fn publish(&mut self) {
        while let Some(event) = self.client.poll_event() {
            match &event {
                // The server may have another address by now.
                Event::RegisterFailed { failure, .. } | Event::RegistrationLost(failure)
                    if matches!(failure, Failure::TimedOut | Failure::Expired) =>
                {
                    self.leave();
                }
                Event::Disabled { .. } => self.disabled = true,
                Event::Deregistered => self.deregistered(Ok(())),
                Event::DeregisterFailed(failure) => {
                    self.deregistered(Err(ClientError::Deregister(failure.clone())));
                }
                Event::Sent => self.sent(Ok(())),
                Event::SendFailed(failure) => self.sent(Err(ClientError::Send(failure.clone()))),
                _ => {}
            }
            // It fails when nobody listens.
            let _ = self.events.send(ClientEvent::Client(event));
        }
    }

    fn deregistered(&mut self, result: Result<(), ClientError>) {
        for reply in self.deregistering.drain(..) {
            let _ = reply.send(result.clone());
        }
    }

    fn sent(&mut self, result: Result<(), ClientError>) {
        if let Some(reply) = self.sending.take() {
            let _ = reply.send(result);
        }
    }

    /// Tells who waits for it that the device may sleep, or returns when it may.
    fn let_sleep(&mut self) -> Option<Duration> {
        self.sleepers.retain(|sleeper| !sleeper.is_closed());
        if self.sleepers.is_empty() {
            return None;
        }
        if matches!(self.link, Link::Connecting(_)) {
            // The client only hears of a new connection once it is there.
            return None;
        }
        let now = self.clock.now();
        let sleep = self.client.may_sleep()?;
        if sleep.until.is_some_and(|until| until <= now) {
            // That is to be done first.
            return None;
        }
        if sleep.from > now {
            return Some(sleep.from);
        }
        for sleeper in self.sleepers.drain(..) {
            let _ = sleeper.send(sleep.until);
        }
        None
    }

    /// An answer that nobody waits for any more is dropped.
    fn handle(&mut self, command: Command<O>) {
        let now = self.clock.now();
        match command {
            Command::Register => {
                self.deregistered(Err(ClientError::CalledOff));
                self.client.register(now);
            }
            Command::Update => self.client.update(now),
            Command::Change(change, reply) => {
                let _ = reply.send(self.client.change(&change, now));
            }
            Command::Do(action) => action(&mut self.client, &mut self.objects, now),
            Command::Deregister(reply) => {
                self.deregistering.retain(|waiting| !waiting.is_closed());
                self.deregistering.push(reply);
                self.client.deregister(now);
            }
            Command::Send(values, format, reply) => {
                match (self.client).send_values(&values, format, &mut self.objects, now) {
                    Ok(()) => self.sending = Some(reply),
                    Err(error) => drop(reply.send(Err(ClientError::Values(error)))),
                }
            }
            Command::IsRegistered(reply) => {
                let _ = reply.send(self.client.is_registered());
            }
            Command::MaySleep(reply) => self.sleepers.push(reply),
            Command::Reconnect => {
                // The application says so.
                self.has_moved = true;
                self.link.connect(&self.connector, self.version);
                if self.client.starts_over() {
                    // It registers now, and does not wait for a request of the last connection. Its
                    // attempts go on when this connection cannot be made.
                    self.client.reconnected(now);
                }
            }
        }
    }
}
