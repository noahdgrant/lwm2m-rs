use std::{convert::Infallible, fmt, io, sync::Arc};

use lwm2m_core::bootstrap::BootstrapRequest;
use lwm2m_server::bootstrap::{Access, Config, Event, Provider, StartError};
use tokio::sync::{broadcast, mpsc, oneshot};

use crate::{
    Closed, ServerTransport,
    runtime::{COMMAND_CAPACITY, Clock, EVENT_CAPACITY, ErrorPause, MAX_DATAGRAM, OsRandom, ask},
    transport::FromTransport,
};

struct Start<A> {
    peer: A,
    request: BootstrapRequest,
    reply: oneshot::Sender<Result<(), BootstrapStartError>>,
}

/// Why a [`BootstrapServer`] did not start with a device.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum BootstrapStartError {
    /// The server does not run any more.
    Closed,
    /// Nothing can be sent to the device. Over DTLS it has no session.
    NotReachable(Arc<io::Error>),
    /// The state machine says why.
    Start(StartError),
}

impl fmt::Display for BootstrapStartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Closed => Closed.fmt(f),
            Self::NotReachable(error) => write!(f, "the device cannot be reached: {error}"),
            Self::Start(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for BootstrapStartError {}

/// Has a [`BootstrapServer`] that runs start with devices that did not ask.
pub struct BootstrapHandle<A> {
    commands: mpsc::Sender<Start<A>>,
}

impl<A> Clone for BootstrapHandle<A> {
    fn clone(&self) -> Self {
        let commands = self.commands.clone();
        Self { commands }
    }
}

impl<A> fmt::Debug for BootstrapHandle<A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BootstrapHandle").finish_non_exhaustive()
    }
}

impl<A> BootstrapHandle<A> {
    /// Configures a device as if it had sent this request: see
    /// [`BootstrapServer::start`](lwm2m_server::bootstrap::BootstrapServer::start), which says which
    /// devices take it. It returns once that is under way. The events say what comes of it, also when
    /// the device does not answer.
    ///
    /// Over UDP `device` can be a [`SocketAddr`](std::net::SocketAddr) that the application knows.
    /// It is the one that the device has its connection to the bootstrap server from: an answer from
    /// another does not count.
    ///
    /// Take that address only from a source you trust, and give no keys over plain UDP: whoever
    /// answers there gets the whole configuration.
    ///
    /// A device may not be there any more, without having noticed. A NAT on the way often forgets it
    /// within minutes when nothing is sent. Over DTLS a session ends after 25 hours of silence by
    /// default, and when this server restarts. Until then each device that keeps one takes one of the
    /// sessions that the server has room for.
    ///
    /// Over DTLS it is the `DtlsPeer` of an event, and the device has to have a session. So a device
    /// that has bootstrapped can be configured again for as long as it keeps that connection, or over a
    /// new one that it has made since. One that has never connected, or has closed its session, as many
    /// do once they are configured, needs another first: `DtlsHandle::connect` makes one with a device
    /// that lets it, and gives the `DtlsPeer`. Without a session that is [`NotReachable`](BootstrapStartError::NotReachable) at once, unless the
    /// device has gone without a word: then there is an event when it does not answer.
    pub async fn start(
        &self,
        device: impl Into<A>,
        request: BootstrapRequest,
    ) -> Result<(), BootstrapStartError> {
        let peer = device.into();
        ask(&self.commands, |reply| Start {
            peer,
            request,
            reply,
        })
        .await
        .map_err(|Closed| BootstrapStartError::Closed)?
    }
}

/// A server that gives devices the servers to register with: see [`lwm2m_server::bootstrap`].
///
/// ```no_run
/// use lwm2m_core::{bootstrap::BootstrapRequest, path::Path};
/// use lwm2m_server::{
///     NamesByAddress, Refusal,
///     bootstrap::{Account, Config, Configuration, Credentials},
/// };
/// use lwm2m_tokio::{BootstrapServer, UdpPeer, UdpServer};
///
/// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let account = Account::new(1, "coap://lwm2m.example.com", Credentials::None);
/// let provider = move |_: &UdpPeer, request: &BootstrapRequest| match &request.endpoint {
///     Some(endpoint) if endpoint == "my-device" => Ok(Configuration::new()
///         .delete(Path::Object(0))
///         .delete(Path::Object(1))
///         .server(&account)),
///     _ => Err(Refusal::UnknownEndpoint),
/// };
/// let transport = UdpServer::bind("[::]:5683").await?;
/// // On a network where a device cannot send from the address of another.
/// let access = NamesByAddress::new(|from: &UdpPeer, name: &str| {
///     name == "my-device" && from.address().ip().to_string() == "192.0.2.1"
/// });
/// let server = BootstrapServer::with_access(transport, Config::default(), provider, access);
/// let mut events = server.events();
/// tokio::spawn(server.run());
/// println!("{:?}", events.recv().await?);
/// # Ok(())
/// # }
/// ```
///
/// What a device gets can depend on what it has: see
/// [`Provider::answered`](lwm2m_server::bootstrap::Provider::answered).
#[must_use = "the server does nothing until it runs"]
pub struct BootstrapServer<T: ServerTransport, P, C = <T as ServerTransport>::Access> {
    server: lwm2m_server::bootstrap::BootstrapServer<T::Peer, OsRandom, P, C>,
    transport: T,
    events: broadcast::Sender<Event<T::Peer>>,
    /// For the handles. It also keeps the other end from closing.
    sender: mpsc::Sender<Start<T::Peer>>,
    commands: mpsc::Receiver<Start<T::Peer>>,
    clock: Clock,
}

impl<T: ServerTransport<Access: FromTransport>, P: Provider<T::Peer>> BootstrapServer<T, P> {
    /// A server that configures devices as `provider` says. It does nothing else while the provider
    /// runs, so that may not block or take long.
    ///
    /// Over DTLS a device gets the configuration of the endpoint whose name is its identity, and no
    /// other: `provider` is asked for that one.
    ///
    /// UDP knows no identity, so there this does not compile
    /// ([`AccessNotChosen`](crate::AccessNotChosen)): use [`with_access`](Self::with_access).
    pub fn new(transport: T, config: Config, provider: P) -> Self {
        Self::with_access(transport, config, provider, T::Access::default())
    }
}

impl<T: ServerTransport, P: Provider<T::Peer>, C: Access<T::Peer>> BootstrapServer<T, P, C> {
    /// The same as [`new`](BootstrapServer::new), but `access` says which endpoint a device is, such
    /// as from a table of the identities, or over UDP from one of the addresses
    /// ([`NamesByAddress`](lwm2m_server::NamesByAddress)).
    ///
    /// With [`AnyNameFromAnywhere`](lwm2m_server::AnyNameFromAnywhere) a device gets the
    /// configuration of any name it sends, with the keys in it.
    pub fn with_access(transport: T, config: Config, provider: P, access: C) -> Self {
        let server = lwm2m_server::bootstrap::BootstrapServer::with_access(
            config, OsRandom, provider, access,
        );
        let (sender, commands) = mpsc::channel(COMMAND_CAPACITY);
        Self {
            server,
            transport,
            events: broadcast::channel(EVENT_CAPACITY).0,
            sender,
            commands,
            clock: Clock::new(),
        }
    }

    /// What happens from now on. Each receiver gets every event, unless it is slow: see the
    /// [limits](crate#limits).
    pub fn events(&self) -> broadcast::Receiver<Event<T::Peer>> {
        self.events.subscribe()
    }

    /// A handle to have it start with devices that do not ask, while it runs.
    pub fn handle(&self) -> BootstrapHandle<T::Peer> {
        let commands = self.sender.clone();
        BootstrapHandle { commands }
    }

    /// Runs the server until the future is dropped. The devices that are being configured are not
    /// told, and try again.
    ///
    /// An error of the transport does not stop it.
    ///
    /// # Panics
    ///
    /// When the operating system has no randomness.
    pub async fn run(mut self) -> Infallible {
        let mut buffer = vec![0; MAX_DATAGRAM];
        let mut pause = ErrorPause::default();
        loop {
            while let Some(event) = self.server.poll_event() {
                // It fails when nobody listens.
                let _ = self.events.send(event);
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
                Some(start) = self.commands.recv() => self.start(start),
                result = received => match result {
                    Ok((length, from)) => {
                        pause.succeeded();
                        let datagram = buffer.get(..length).unwrap_or_default();
                        self.server.receive(from, datagram, self.clock.now());
                    }
                    Err(_) => pause.failed(),
                },
                () = self.clock.wait_until(self.server.poll_timeout()) => {}
            }
            // Also when datagrams come without a break.
            let now = self.clock.now();
            if self.server.poll_timeout().is_some_and(|at| at <= now) {
                self.server.handle_timeout(now);
            }
        }
    }

    fn start(&mut self, start: Start<T::Peer>) {
        let Start {
            peer,
            request,
            reply,
        } = start;
        let now = self.clock.now();
        let started = match self.transport.find(peer) {
            Ok(peer) => {
                (self.server.start(peer, &request, now)).map_err(BootstrapStartError::Start)
            }
            Err(error) => Err(BootstrapStartError::NotReachable(Arc::new(error))),
        };
        // It fails when nobody waits any more.
        let _ = reply.send(started);
    }
}
