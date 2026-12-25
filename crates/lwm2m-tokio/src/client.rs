use std::{fmt, future::Future, io, pin::Pin, sync::Arc, time::Duration};

use lwm2m_client::{Config, Event, Failure, RegistrationError, Request};
use lwm2m_core::{
    coap::{MessageClass, Packet, ResponseType},
    exchange::SendError,
    links::ObjectLinks,
    registration::{Register, Update},
};
use tokio::{
    sync::{
        broadcast,
        mpsc::{self, error::TrySendError},
        oneshot,
    },
    time::Instant,
};

use crate::{
    Closed, Connection, Connector,
    runtime::{COMMAND_CAPACITY, Clock, EVENT_CAPACITY, MAX_DATAGRAM, OsRandom, ask, tell},
};

/// How many of the server's requests may wait for the application.
const REQUEST_CAPACITY: usize = 64;

/// The specifications' values, except that the client never gives up on registering.
///
/// The specification's client gives up after 5 attempts to be bootstrapped again, which this one
/// cannot be. It waits 15 minutes after them, in place of 24 hours, and goes on for ever.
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
    /// It is never an [`Event::Request`]: those go to [`Client::requests`].
    Client(Event),
    /// There is no connection to the server: one could not be made, such as when the server's
    /// name could not be resolved, or the one there was has failed. The client tries again when
    /// it next has something to send.
    Disconnected(Arc<io::Error>),
}

/// Why something was not done.
#[derive(Clone, Copy, Debug, PartialEq)]
#[non_exhaustive]
pub enum ClientError {
    /// The driver has ended.
    Closed,
    /// The registration cannot be sent, and stays as it was.
    Registration(RegistrationError),
    /// The response cannot be sent.
    Response(SendError),
    /// The De-register failed. The server may keep the registration until its lifetime ends.
    Deregister(Failure),
    /// The client was told to register while it was deregistering.
    CalledOff,
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Closed => Closed.fmt(f),
            Self::Registration(error) => write!(f, "the registration cannot be sent: {error}"),
            Self::Response(error) => write!(f, "the response cannot be sent: {error}"),
            Self::Deregister(failure) => write!(f, "deregistering failed: {failure:?}"),
            Self::CalledOff => f.write_str("the client registers again"),
        }
    }
}

impl std::error::Error for ClientError {}

impl From<Closed> for ClientError {
    fn from(_: Closed) -> Self {
        Self::Closed
    }
}

enum Command {
    Register,
    Update,
    Change(Update, oneshot::Sender<Result<(), RegistrationError>>),
    SetObjects(ObjectLinks, oneshot::Sender<Result<(), RegistrationError>>),
    Deregister(Deregistered),
    IsRegistered(oneshot::Sender<bool>),
    Reconnect,
    Requests(mpsc::Sender<Request>),
    Respond(Request, Packet, oneshot::Sender<Result<(), SendError>>),
    Acknowledge(Request),
}

type Deregistered = oneshot::Sender<Result<(), ClientError>>;

/// A handle to a client that a [`ClientDriver`] runs.
///
/// The methods with an answer from the driver wait until it runs: [`change`](Self::change),
/// [`set_objects`](Self::set_objects), [`deregister`](Self::deregister),
/// [`is_registered`](Self::is_registered) and [`respond`](Self::respond). Spawn it before you
/// await one, or that never ends.
#[derive(Clone, Debug)]
pub struct Client {
    commands: mpsc::Sender<Command>,
    events: broadcast::WeakSender<ClientEvent>,
    clock: Clock,
}

impl Client {
    /// A client with [`default_client_config`]. [`lwm2m_client::Client::new`] says what
    /// `parameters` and `objects` should have.
    ///
    /// Nothing happens until the driver runs and [`register`](Self::register) is called.
    pub fn new<C: Connector>(
        connector: C,
        parameters: Register,
        objects: ObjectLinks,
    ) -> Result<(Self, ClientDriver<C>), RegistrationError> {
        Self::with_config(connector, parameters, objects, default_client_config())
    }

    /// A client with another configuration. Start from [`default_client_config`]: with
    /// [`Config::default`] the client gives up after 5 attempts.
    pub fn with_config<C: Connector>(
        connector: C,
        parameters: Register,
        objects: ObjectLinks,
        config: Config,
    ) -> Result<(Self, ClientDriver<C>), RegistrationError> {
        let machine = lwm2m_client::Client::new(parameters, objects, config, OsRandom)?;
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
            connector: Arc::new(connector),
            link: Link::Down,
            commands: received,
            events,
            requests: None,
            deregistering: Vec::new(),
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
    pub async fn change(&self, change: Update) -> Result<(), ClientError> {
        ask(&self.commands, |reply| Command::Change(change, reply))
            .await?
            .map_err(ClientError::Registration)
    }

    /// Replaces the objects, and tells the server if the client is registered.
    pub async fn set_objects(&self, objects: ObjectLinks) -> Result<(), ClientError> {
        ask(&self.commands, |reply| Command::SetObjects(objects, reply))
            .await?
            .map_err(ClientError::Registration)
    }

    /// Ends the registration, and waits until that is done. When the server does not answer that
    /// takes as long as all transmissions, at most 93 seconds by default. Without this the server keeps it until
    /// its lifetime ends, also when the driver has ended.
    pub async fn deregister(&self) -> Result<(), ClientError> {
        ask(&self.commands, Command::Deregister).await?
    }

    /// Whether the server has accepted a Register, and nothing says it has ended.
    pub async fn is_registered(&self) -> Result<bool, Closed> {
        ask(&self.commands, Command::IsRegistered).await
    }

    /// Makes a new connection to the server, such as when the device has moved to another network.
    /// A client that was registered registers again.
    ///
    /// The client does this by itself before it tries again after the server did not answer.
    pub async fn reconnect(&self) -> Result<(), Closed> {
        tell(&self.commands, Command::Reconnect).await
    }

    /// The server's requests from now on, each to be answered with [`respond`](Self::respond).
    ///
    /// There is one receiver at a time: a new one ends the one before. While there is none, the
    /// driver answers each request with 4.04. When the receiver is slow and 64 requests wait in
    /// it, the driver answers the next ones with 5.03.
    ///
    /// To miss none, call this before [`register`](Self::register). It does not wait for the
    /// driver to run.
    pub async fn requests(&self) -> Result<mpsc::Receiver<Request>, Closed> {
        let (requests, received) = mpsc::channel(REQUEST_CAPACITY);
        tell(&self.commands, Command::Requests(requests)).await?;
        Ok(received)
    }

    /// Answers a request of the server, with its token. The answer to a request from an earlier
    /// connection is dropped.
    pub async fn respond(&self, request: &Request, response: Packet) -> Result<(), ClientError> {
        let command = |reply| Command::Respond(request.clone(), response, reply);
        ask(&self.commands, command)
            .await?
            .map_err(ClientError::Response)
    }

    /// Tells the server its request arrived, when the response will take a while, so that it does
    /// not send the request again.
    pub async fn acknowledge(&self, request: &Request) -> Result<(), Closed> {
        tell(&self.commands, Command::Acknowledge(request.clone())).await
    }

    /// When a time in an event of this client is.
    pub fn instant(&self, time: Duration) -> Instant {
        self.clock.instant(time)
    }
}

/// The connection to the server.
enum Link<C> {
    /// There is none until there is something to send.
    Down,
    Connecting(Pin<Box<dyn Future<Output = io::Result<C>> + Send>>),
    Up(C),
}

enum Incoming<C> {
    Connected(C),
    /// The length of a datagram.
    Datagram(usize),
    Failed(io::Error),
}

impl<C: Connection> Link<C> {
    async fn next(&mut self, buffer: &mut [u8]) -> Incoming<C> {
        match self {
            Self::Down => std::future::pending().await,
            Self::Connecting(connecting) => {
                (connecting.await).map_or_else(Incoming::Failed, Incoming::Connected)
            }
            Self::Up(connection) => {
                (connection.receive(buffer).await).map_or_else(Incoming::Failed, Incoming::Datagram)
            }
        }
    }
}

/// Does the work of a [`Client`], while [`run`](Self::run) is polled.
#[must_use = "the client does nothing until its driver runs"]
pub struct ClientDriver<C: Connector> {
    client: lwm2m_client::Client<OsRandom>,
    connector: Arc<C>,
    link: Link<C::Connection>,
    commands: mpsc::Receiver<Command>,
    events: broadcast::Sender<ClientEvent>,
    requests: Option<mpsc::Sender<Request>>,
    /// Who waits for the end of the registration.
    deregistering: Vec<Deregistered>,
    clock: Clock,
}

impl<C: Connector> ClientDriver<C> {
    /// Runs the client until every [`Client`] handle is dropped. Dropping the future stops it at
    /// once. Neither ends the registration: [`Client::deregister`] does.
    ///
    /// An error of the connection does not stop it.
    pub async fn run(mut self) {
        let mut buffer = vec![0; MAX_DATAGRAM];
        loop {
            self.publish();
            while let Some(datagram) = self.client.poll_transmit(self.clock.now()) {
                match &mut self.link {
                    // A datagram that is not sent is one that is lost.
                    Link::Up(connection) => drop(connection.send(&datagram).await),
                    // Once there is a connection, the client sends what matters again. Until then
                    // it sends less and less often, which spaces out the attempts to connect.
                    Link::Down => self.connect(),
                    Link::Connecting(_) => {}
                }
            }

            tokio::select! {
                command = self.commands.recv() => match command {
                    Some(command) => self.handle(command),
                    None => return,
                },
                incoming = self.link.next(&mut buffer) => {
                    let now = self.clock.now();
                    match incoming {
                        Incoming::Connected(connection) => {
                            self.link = Link::Up(connection);
                            self.client.reconnected(now);
                        }
                        Incoming::Datagram(length) => {
                            let datagram = buffer.get(..length).unwrap_or_default();
                            self.client.receive(datagram, now);
                        }
                        Incoming::Failed(error) => {
                            let ended = matches!(self.link, Link::Up(_));
                            self.link = Link::Down;
                            let event = ClientEvent::Disconnected(Arc::new(error));
                            let _ = self.events.send(event);
                            // Without a connection the server cannot reach a client that is
                            // registered. One that is registering and could not connect goes on:
                            // its retransmissions try again, until they end.
                            if ended || self.client.is_registered() {
                                self.client.disconnected(now);
                            }
                        }
                    }
                }
                () = self.clock.wait_until(self.client.poll_timeout()) => {}
            }
            // Also when datagrams come without a break.
            let now = self.clock.now();
            if self.client.poll_timeout().is_some_and(|at| at <= now) {
                self.client.handle_timeout(now);
            }
        }
    }

    fn connect(&mut self) {
        let connector = Arc::clone(&self.connector);
        self.link = Link::Connecting(Box::pin(async move { connector.connect().await }));
    }

    fn publish(&mut self) {
        while let Some(event) = self.client.poll_event() {
            match &event {
                Event::Request(request) => {
                    self.pass_on(request);
                    continue;
                }
                // The server may have another address by now.
                Event::RegisterFailed { failure, .. } | Event::RegistrationLost(failure)
                    if matches!(failure, Failure::TimedOut | Failure::Expired)
                        && matches!(self.link, Link::Up(_)) =>
                {
                    self.link = Link::Down;
                }
                Event::Deregistered => self.deregistered(Ok(())),
                Event::DeregisterFailed(failure) => {
                    self.deregistered(Err(ClientError::Deregister(*failure)));
                }
                _ => {}
            }
            // It fails when nobody listens.
            let _ = self.events.send(ClientEvent::Client(event));
        }
    }

    /// Gives a request to the application, or answers it when that does not take it.
    fn pass_on(&mut self, request: &Request) {
        let code = match &self.requests {
            None => ResponseType::NotFound,
            Some(requests) => match requests.try_send(request.clone()) {
                Ok(()) => return,
                Err(TrySendError::Full(_)) => ResponseType::ServiceUnavailable,
                Err(TrySendError::Closed(_)) => ResponseType::NotFound,
            },
        };
        let mut response = Packet::new();
        response.header.code = MessageClass::Response(code);
        // It fails when too many responses wait to be acknowledged. Then the server gets none, as
        // if this one were lost.
        let _ = self.client.respond(request, response);
    }

    fn deregistered(&mut self, result: Result<(), ClientError>) {
        for reply in self.deregistering.drain(..) {
            let _ = reply.send(result);
        }
    }

    /// An answer that nobody waits for any more is dropped.
    fn handle(&mut self, command: Command) {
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
            Command::SetObjects(objects, reply) => {
                let _ = reply.send(self.client.set_objects(objects, now));
            }
            Command::Deregister(reply) => {
                self.deregistering.retain(|waiting| !waiting.is_closed());
                self.deregistering.push(reply);
                self.client.deregister(now);
            }
            Command::IsRegistered(reply) => {
                let _ = reply.send(self.client.is_registered());
            }
            Command::Reconnect => self.connect(),
            Command::Requests(requests) => self.requests = Some(requests),
            Command::Respond(request, response, reply) => {
                let _ = reply.send(self.client.respond(&request, response));
            }
            Command::Acknowledge(request) => self.client.acknowledge(&request),
        }
    }
}
