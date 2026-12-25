use std::convert::Infallible;

use lwm2m_server::bootstrap::{Access, Config, Event, Provider};
use tokio::sync::broadcast;

use crate::{
    ServerTransport,
    runtime::{Clock, EVENT_CAPACITY, ErrorPause, MAX_DATAGRAM, OsRandom},
};

/// A server that gives devices the servers to register with: see [`lwm2m_server::bootstrap`].
///
/// ```no_run
/// use lwm2m_core::{bootstrap::BootstrapRequest, path::Path};
/// use lwm2m_server::{
///     Refusal,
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
/// let server = BootstrapServer::new(transport, Config::default(), provider);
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
    clock: Clock,
}

impl<T: ServerTransport, P: Provider<T::Peer>> BootstrapServer<T, P> {
    /// A server that configures devices as `provider` says. It does nothing else while the provider
    /// runs, so that may not block or take long.
    ///
    /// Over DTLS a device gets the configuration of the endpoint whose name is its identity, and no
    /// other: `provider` is asked for that one. Over UDP it gets that of the name it sends
    /// ([`AllowAll`](lwm2m_server::AllowAll)).
    pub fn new(transport: T, config: Config, provider: P) -> Self {
        Self::with_access(transport, config, provider, T::Access::default())
    }
}

impl<T: ServerTransport, P: Provider<T::Peer>, C: Access<T::Peer>> BootstrapServer<T, P, C> {
    /// A server where `access` says which endpoint a device is, such as from a table of the
    /// identities.
    pub fn with_access(transport: T, config: Config, provider: P, access: C) -> Self {
        let server = lwm2m_server::bootstrap::BootstrapServer::with_access(
            config, OsRandom, provider, access,
        );
        Self {
            server,
            transport,
            events: broadcast::channel(EVENT_CAPACITY).0,
            clock: Clock::new(),
        }
    }

    /// What happens from now on. Each receiver gets every event, unless it is slow: see the
    /// [limits](crate#limits).
    pub fn events(&self) -> broadcast::Receiver<Event<T::Peer>> {
        self.events.subscribe()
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
}
