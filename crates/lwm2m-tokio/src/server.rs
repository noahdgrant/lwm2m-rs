use std::{
    collections::BTreeMap,
    fmt,
    future::Future,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use lwm2m_core::{
    attributes::AttributeChanges,
    data::{Node, ValueType},
    discover::Link,
    path::Path,
};
use lwm2m_server::{
    Access, Answer, Config, Content, Event, Observe, Registration, RegistrationId, Request,
    RequestError, RequestId,
};
use tokio::{
    sync::{Notify, broadcast, mpsc, oneshot},
    time::Instant,
};

use crate::{
    Closed, Notifications, ServerTransport, UdpPeer,
    observation::{Observed, Observers},
    runtime::{
        COMMAND_CAPACITY, Clock, EVENT_CAPACITY, ErrorPause, MAX_DATAGRAM, OsRandom, ask, tell,
    },
    transport::FromTransport,
};

type Answered = oneshot::Sender<Result<Answer, RequestError>>;

enum Command<A> {
    Registrations(oneshot::Sender<Vec<Registration<A>>>),
    ByEndpoint(String, oneshot::Sender<Option<Registration<A>>>),
    ById(RegistrationId, oneshot::Sender<Option<Registration<A>>>),
    Remove(RegistrationId, oneshot::Sender<Option<Registration<A>>>),
    Send(DeviceId, Request, Answered),
    Observe(DeviceId, Observe, Observed),
}

/// Which device a request goes to.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DeviceId {
    /// The one that is registered under this name when the request is made.
    Endpoint(String),
    /// The one with this registration. A new registration of the same device is another.
    Registration(RegistrationId),
}

impl From<&str> for DeviceId {
    fn from(endpoint: &str) -> Self {
        Self::Endpoint(endpoint.to_owned())
    }
}

impl From<String> for DeviceId {
    fn from(endpoint: String) -> Self {
        Self::Endpoint(endpoint)
    }
}

impl From<&String> for DeviceId {
    fn from(endpoint: &String) -> Self {
        Self::Endpoint(endpoint.clone())
    }
}

impl From<RegistrationId> for DeviceId {
    fn from(id: RegistrationId) -> Self {
        Self::Registration(id)
    }
}

/// Why a request to a device has no answer.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub enum ServerError {
    /// The driver has ended.
    Closed,
    /// The request failed.
    Request(RequestError),
}

impl fmt::Display for ServerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Closed => Closed.fmt(f),
            Self::Request(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for ServerError {}

impl From<Closed> for ServerError {
    fn from(_: Closed) -> Self {
        Self::Closed
    }
}

impl From<RequestError> for ServerError {
    fn from(error: RequestError) -> Self {
        Self::Request(error)
    }
}

/// The values in the answer to a Read or an Observe.
pub(crate) fn nodes_of(answer: Answer) -> Result<Vec<Node>, RequestError> {
    match answer.content {
        Content::Nodes(nodes) => Ok(nodes),
        _ => Err(RequestError::not_asked_for()),
    }
}

/// Waits for the answer to a request. When it is dropped before that, the driver is told to look
/// for what nobody waits for any more.
struct Waiting<T> {
    answer: oneshot::Receiver<Result<T, RequestError>>,
    answered: bool,
    abandoned: Arc<Notify>,
}

impl<T> Future for Waiting<T> {
    type Output = Result<T, ServerError>;

    fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Self::Output> {
        let answer = std::task::ready!(Pin::new(&mut self.answer).poll(context));
        self.answered = true;
        Poll::Ready(match answer {
            Ok(result) => result.map_err(ServerError::Request),
            Err(_) => Err(ServerError::Closed),
        })
    }
}

impl<T> Drop for Waiting<T> {
    fn drop(&mut self) {
        if !self.answered {
            // First, so that the driver finds it closed.
            self.answer.close();
            self.abandoned.notify_one();
        }
    }
}

/// A handle to a server that a [`ServerDriver`] runs.
///
/// `A` is what the transport has for a client's address ([`ServerTransport::Peer`]).
///
/// The `async` methods get their answer from the driver. Spawn it before you await one, or that
/// never ends.
#[derive(Debug)]
pub struct Server<A = UdpPeer> {
    commands: mpsc::Sender<Command<A>>,
    events: broadcast::WeakSender<Event<A>>,
    /// Tells the driver that a request's future was dropped.
    abandoned: Arc<Notify>,
    clock: Clock,
}

// Not derived, as that would ask for an `A` that is `Clone`.
impl<A> Clone for Server<A> {
    fn clone(&self) -> Self {
        Self {
            commands: self.commands.clone(),
            events: self.events.clone(),
            abandoned: Arc::clone(&self.abandoned),
            clock: self.clock,
        }
    }
}

impl<A: Clone + Ord> Server<A> {
    /// A server that any client the transport allows can register with: over DTLS one whose endpoint
    /// name is its identity.
    ///
    /// UDP knows no identity, so there this does not compile
    /// ([`AccessNotChosen`](crate::AccessNotChosen)): use [`with_access`](Self::with_access).
    ///
    /// Nothing happens until the driver runs.
    pub fn new<T>(transport: T, config: Config) -> (Self, ServerDriver<T>)
    where
        T: ServerTransport<Peer = A, Access: FromTransport>,
    {
        Self::with_access(transport, config, T::Access::default())
    }

    /// A server that `access` lets clients register with.
    ///
    /// Over UDP, on a network where a device cannot send from the address of another, this lets each
    /// register only from its own:
    ///
    /// ```no_run
    /// use std::{collections::BTreeMap, net::IpAddr};
    ///
    /// use lwm2m_server::{Config, NamesByAddress};
    /// use lwm2m_tokio::{Server, UdpPeer, UdpServer};
    ///
    /// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// let table = BTreeMap::from([("my-device", IpAddr::from([192, 0, 2, 1]))]);
    /// let access = NamesByAddress::new(move |from: &UdpPeer, name: &str| {
    ///     table.get(name) == Some(&from.address().ip())
    /// });
    /// let transport = UdpServer::bind("[::]:5683").await?;
    /// let (server, driver) = Server::with_access(transport, Config::default(), access);
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// [`AnyNameFromAnywhere`](lwm2m_server::AnyNameFromAnywhere) in its place lets anyone register
    /// under any name.
    pub fn with_access<T, P>(transport: T, config: Config, access: P) -> (Self, ServerDriver<T, P>)
    where
        T: ServerTransport<Peer = A>,
        P: Access<A>,
    {
        let clock = Clock::new();
        let (commands, received) = mpsc::channel(COMMAND_CAPACITY);
        let (events, _) = broadcast::channel(EVENT_CAPACITY);
        let abandoned = Arc::new(Notify::new());
        let handle = Self {
            commands,
            events: events.downgrade(),
            abandoned: Arc::clone(&abandoned),
            clock,
        };
        let mut server = lwm2m_server::Server::with_access(config, OsRandom, access);
        server.set_identity(T::identity);
        server.set_max_message(T::max_message);
        let driver = ServerDriver {
            server,
            transport,
            commands: received,
            events,
            waiting: BTreeMap::new(),
            observers: Observers::new(Arc::clone(&abandoned), clock),
            abandoned,
            clock,
        };
        (handle, driver)
    }

    /// What happens from now on. Each receiver gets every event, unless it is slow: see the
    /// [limits](crate#limits). [`Event::Answered`] is not among them, and neither is
    /// what an observation gives: that goes to who made the request or observes.
    pub fn events(&self) -> Result<broadcast::Receiver<Event<A>>, Closed> {
        let events = self.events.upgrade().ok_or(Closed)?;
        Ok(events.subscribe())
    }

    /// A copy of all registrations, in no particular order.
    pub async fn registrations(&self) -> Result<Vec<Registration<A>>, Closed> {
        ask(&self.commands, Command::Registrations).await
    }

    /// The registration of the client with this name.
    pub async fn by_endpoint(&self, endpoint: &str) -> Result<Option<Registration<A>>, Closed> {
        let command = |reply| Command::ByEndpoint(endpoint.to_owned(), reply);
        ask(&self.commands, command).await
    }

    /// The registration with this ID.
    pub async fn by_id(&self, id: RegistrationId) -> Result<Option<Registration<A>>, Closed> {
        ask(&self.commands, |reply| Command::ById(id, reply)).await
    }

    /// Ends a registration and returns it, as [`lwm2m_server::Server::remove`] says: no event
    /// follows, and the client is not told.
    pub async fn remove(&self, id: RegistrationId) -> Result<Option<Registration<A>>, Closed> {
        ask(&self.commands, |reply| Command::Remove(id, reply)).await
    }

    /// Sends a request to a device, and waits for its answer. The other methods for one operation
    /// each do this with what [`Request`] has for it.
    ///
    /// The device is its endpoint name or the ID of its registration. It ends after
    /// [`Config::request_timeout`] or [`Request::with_timeout`] at the latest once the driver has
    /// the request.
    ///
    /// But a device in Queue Mode may sleep. Then a request that has no time of its own waits until
    /// the device wakes, or its registration ends, as [Queue
    /// Mode](lwm2m_server::Server#queue-mode) says. Do not wait for it where other work has to go
    /// on, or give it a time, which is all it has:
    ///
    /// ```
    /// # use std::time::Duration;
    /// # use lwm2m_core::path::Path;
    /// # use lwm2m_server::{Answer, Request};
    /// # use lwm2m_tokio::{Server, ServerError};
    /// # async fn read(server: Server) -> Result<Answer, ServerError> {
    /// // For a device that wakes once a day.
    /// let two_days = Duration::from_secs(2 * 24 * 60 * 60);
    /// let battery = Request::read(Path::Resource(3, 0, 9)).with_timeout(two_days);
    /// server.send("my-device", battery).await
    /// # }
    /// ```
    ///
    /// Dropping the future forgets the request. If it was sent the device may have acted on it,
    /// or may still.
    pub async fn send(
        &self,
        device: impl Into<DeviceId>,
        request: Request,
    ) -> Result<Answer, ServerError> {
        self.wait_for(|reply| Command::Send(device.into(), request, reply))
            .await
    }

    async fn wait_for<R>(
        &self,
        command: impl FnOnce(oneshot::Sender<Result<R, RequestError>>) -> Command<A>,
    ) -> Result<R, ServerError> {
        let (reply, answer) = oneshot::channel();
        tell(&self.commands, command(reply)).await?;
        let waiting = Waiting {
            answer,
            answered: false,
            abandoned: Arc::clone(&self.abandoned),
        };
        waiting.await
    }

    /// Observes an object, an instance, a resource or a resource instance. Gives the values there
    /// are now, and what gives the new ones: see [`lwm2m_server::Server::observe`].
    ///
    /// ```no_run
    /// use lwm2m_core::path::Path;
    /// use lwm2m_tokio::{Notification, Server, ServerError};
    ///
    /// # async fn example(server: Server) -> Result<(), ServerError> {
    /// let battery = Path::Resource(3, 0, 9);
    /// let (now, mut notifications) = server.observe("my-device", battery).await?;
    /// println!("{now:?}");
    /// while let Some(notification) = notifications.next().await {
    ///     match notification {
    ///         Notification::Values(nodes) => println!("{nodes:?}"),
    ///         other => println!("{other:?}"),
    ///     }
    /// }
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// When the device registers again, the same [`Notifications`] go on: the server observes the
    /// device once more, and the values there are then come next. Nothing of the registration before
    /// comes after them. They end when the registration does in another way, such as when it
    /// expires. To have a device observed whenever it is there, observe at each
    /// [`Event::Registered`]: when the observation goes on, that is
    /// [`RequestError::AlreadyObserved`]. Do so after
    /// [`ObservationEnd::NotRestarted`](lwm2m_server::ObservationEnd::NotRestarted) too: the device
    /// registered but did not answer, and no such event follows. [Observations](lwm2m_server::Server#observations) says more, also
    /// when it ends and how to turn this off, and that attributes are not written again.
    ///
    /// Values may not be taken for the actual state for ever: [`Notifications::fresh_until`] says
    /// until when, for the first ones too.
    ///
    /// Dropping the future or the [`Notifications`] ends the observation, and the device is told.
    pub async fn observe(
        &self,
        device: impl Into<DeviceId>,
        what: impl Into<Observe>,
    ) -> Result<(Vec<Node>, Notifications), ServerError> {
        self.wait_for(|reply| Command::Observe(device.into(), what.into(), reply))
            .await
    }

    /// Reads an object, an instance, a resource or a resource instance: see [`Request::read`].
    ///
    /// Text and TLV do not say of what type a value is. Of an object of your own such a value is a
    /// [`Value::Opaque`](lwm2m_core::data::Value::Opaque), with no error, unless
    /// [`ServerDriver::with_model`] gives its type.
    pub async fn read(
        &self,
        device: impl Into<DeviceId>,
        path: Path,
    ) -> Result<Vec<Node>, ServerError> {
        let answer = self.send(device, Request::read(path)).await?;
        Ok(nodes_of(answer)?)
    }

    /// Asks what there is at a path and below it, and its attributes: see [`Request::discover`].
    pub async fn discover(
        &self,
        device: impl Into<DeviceId>,
        path: Path,
    ) -> Result<Vec<Link>, ServerError> {
        let answer = self.send(device, Request::discover(path)).await?;
        match answer.content {
            Content::Links(links) => Ok(links),
            _ => Err(RequestError::not_asked_for().into()),
        }
    }

    /// Replaces what is at a path: see [`Request::write`].
    pub async fn write(
        &self,
        device: impl Into<DeviceId>,
        path: Path,
        nodes: impl Into<Vec<Node>>,
    ) -> Result<(), ServerError> {
        self.send(device, Request::write(path, nodes)).await?;
        Ok(())
    }

    /// Writes to some resources of an instance, and keeps the others: see [`Request::partial_update`].
    pub async fn partial_update(
        &self,
        device: impl Into<DeviceId>,
        instance: Path,
        nodes: impl Into<Vec<Node>>,
    ) -> Result<(), ServerError> {
        self.send(device, Request::partial_update(instance, nodes))
            .await?;
        Ok(())
    }

    /// Sets and unsets notification attributes: see [`Request::write_attributes`].
    pub async fn write_attributes(
        &self,
        device: impl Into<DeviceId>,
        path: Path,
        changes: AttributeChanges,
    ) -> Result<(), ServerError> {
        let request = Request::write_attributes(path, changes);
        self.send(device, request).await?;
        Ok(())
    }

    /// Executes a resource. The arguments are text or an
    /// [`Arguments`](lwm2m_core::arguments::Arguments), and empty for none: see
    /// [`Request::execute`].
    pub async fn execute(
        &self,
        device: impl Into<DeviceId>,
        resource: Path,
        arguments: impl Into<String>,
    ) -> Result<(), ServerError> {
        self.send(device, Request::execute(resource, arguments))
            .await?;
        Ok(())
    }

    /// Creates the instances that the nodes are of: see [`Request::create`]. To let the device
    /// pick the ID, [`send`](Self::send) a [`Request::create_unnumbered`].
    pub async fn create(
        &self,
        device: impl Into<DeviceId>,
        object: u16,
        nodes: impl Into<Vec<Node>>,
    ) -> Result<(), ServerError> {
        self.send(device, Request::create(object, nodes)).await?;
        Ok(())
    }

    /// Deletes an instance.
    pub async fn delete(
        &self,
        device: impl Into<DeviceId>,
        instance: Path,
    ) -> Result<(), ServerError> {
        self.send(device, Request::delete(instance)).await?;
        Ok(())
    }

    /// Reads what is at each of these paths with one request: see [`Request::read_composite`]. What
    /// the device does not have is left out.
    pub async fn read_composite(
        &self,
        device: impl Into<DeviceId>,
        paths: impl Into<Vec<Path>>,
    ) -> Result<Vec<Node>, ServerError> {
        let answer = self.send(device, Request::read_composite(paths)).await?;
        Ok(nodes_of(answer)?)
    }

    /// Writes all of these, or none, with one request: see [`Request::write_composite`].
    pub async fn write_composite(
        &self,
        device: impl Into<DeviceId>,
        nodes: impl Into<Vec<Node>>,
    ) -> Result<(), ServerError> {
        self.send(device, Request::write_composite(nodes)).await?;
        Ok(())
    }

    /// When a time in what this server gives is, such as [`Registration::expires_at`] or
    /// [`Answer::fresh_until`].
    pub fn instant(&self, time: Duration) -> Instant {
        self.clock.instant(time)
    }
}

/// Does the work of a [`Server`], while [`run`](Self::run) is polled.
#[must_use = "the server does nothing until its driver runs"]
pub struct ServerDriver<T: ServerTransport, P = <T as ServerTransport>::Access> {
    server: lwm2m_server::Server<T::Peer, OsRandom, P>,
    transport: T,
    commands: mpsc::Receiver<Command<T::Peer>>,
    events: broadcast::Sender<Event<T::Peer>>,
    /// Who waits for the answers to the requests.
    waiting: BTreeMap<RequestId, Answered>,
    observers: Observers,
    abandoned: Arc<Notify>,
    clock: Clock,
}

impl<T: ServerTransport, P: Access<T::Peer>> ServerDriver<T, P> {
    /// Sets what gives the types of resources, as [`lwm2m_server::Server::set_model`] says.
    pub fn with_model(
        mut self,
        model: impl Fn(u16, u16) -> Option<ValueType> + Send + Sync + 'static,
    ) -> Self {
        self.server.set_model(model);
        self
    }

    /// Runs the server until every [`Server`] handle is dropped. Dropping the future stops it at
    /// once. Neither tells the clients.
    ///
    /// An error of the transport does not stop it.
    ///
    /// # Panics
    ///
    /// When the operating system has no randomness.
    pub async fn run(mut self) {
        let mut buffer = vec![0; MAX_DATAGRAM];
        let mut pause = ErrorPause::default();
        loop {
            while let Some(event) = self.server.poll_event() {
                match event {
                    Event::Answered { id, result, .. } => {
                        if let Some(reply) = self.waiting.remove(&id) {
                            let _ = reply.send(result);
                        }
                    }
                    Event::Observed { id, result, .. } => self.observers.first(id, result),
                    Event::Notified { id, result, .. } => self.observers.next(id, result),
                    Event::ObservationEnded { id, reason, .. } => self.observers.end(id, reason),
                    // It fails when nobody listens.
                    event => drop(self.events.send(event)),
                }
            }
            while let Some((to, datagram)) = self.server.poll_transmit(self.clock.now()) {
                // A datagram that is not sent is one that is lost.
                let _ = self.transport.send(&to, &datagram).await;
            }

            let received = async {
                pause.wait().await;
                self.transport.receive(&mut buffer).await
            };
            tokio::select! {
                command = self.commands.recv() => match command {
                    Some(command) => self.handle(command),
                    None => return,
                },
                () = self.abandoned.notified() => self.forget_abandoned(),
                result = received => {
                    let now = self.clock.now();
                    match result {
                        Ok((length, from)) => {
                            pause.succeeded();
                            let datagram = buffer.get(..length).unwrap_or_default();
                            self.server.receive(from, datagram, now);
                        }
                        Err(_) => pause.failed(),
                    }
                }
                () = self.clock.wait_until(self.server.poll_timeout()) => {}
            }
            // Also when datagrams come without a break.
            let now = self.clock.now();
            if self.server.poll_timeout().is_some_and(|at| at <= now) {
                self.server.handle_timeout(now);
            }
        }
    }

    fn forget_abandoned(&mut self) {
        let server = &mut self.server;
        self.waiting.retain(|id, reply| {
            let abandoned = reply.is_closed();
            if abandoned {
                server.cancel(*id);
            }
            !abandoned
        });
        for id in self.observers.take_abandoned() {
            server.stop_observing(id);
        }
    }

    /// An answer that nobody waits for any more is dropped.
    fn handle(&mut self, command: Command<T::Peer>) {
        let server = &mut self.server;
        match command {
            Command::Registrations(reply) => {
                let _ = reply.send(server.registrations().cloned().collect());
            }
            Command::ByEndpoint(endpoint, reply) => {
                let _ = reply.send(server.by_endpoint(&endpoint).cloned());
            }
            Command::ById(id, reply) => {
                let _ = reply.send(server.by_id(&id).cloned());
            }
            Command::Remove(id, reply) => {
                let _ = reply.send(server.remove(&id, self.clock.now()));
            }
            Command::Send(.., reply) if reply.is_closed() => {}
            Command::Observe(.., reply) if reply.is_closed() => {}
            Command::Observe(device, what, reply) => {
                let now = self.clock.now();
                let device = find(server, device);
                let mut result = device
                    .clone()
                    .and_then(|id| server.observe(&id, &what, now));
                if let Err(
                    RequestError::AlreadyObserved(_)
                    | RequestError::TooManyObservations
                    | RequestError::TooManyRequests,
                ) = result
                {
                    // One that was just dropped may be in the way. This looks at all of them, so
                    // only when it can help.
                    self.forget_abandoned();
                    result = device.and_then(|id| self.server.observe(&id, &what, now));
                }
                match result {
                    Ok(id) => self.observers.add(id, reply),
                    Err(error) => {
                        let _ = reply.send(Err(error));
                    }
                }
            }
            Command::Send(device, request, reply) => {
                let result = find(server, device)
                    .and_then(|id| server.send(&id, &request, self.clock.now()));
                match result {
                    Ok(id) => {
                        self.waiting.insert(id, reply);
                    }
                    Err(error) => {
                        let _ = reply.send(Err(error));
                    }
                }
            }
        }
    }
}

fn find<A: Clone + Ord, P: Access<A>>(
    server: &lwm2m_server::Server<A, OsRandom, P>,
    device: DeviceId,
) -> Result<RegistrationId, RequestError> {
    let id = match device {
        DeviceId::Endpoint(endpoint) => server.by_endpoint(&endpoint).map(|known| known.id),
        DeviceId::Registration(id) => Some(id),
    };
    id.ok_or(RequestError::NotRegistered)
}
