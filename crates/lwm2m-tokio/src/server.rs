use std::time::Duration;

use lwm2m_server::{Access, AllowAll, Config, Event, Registration};
use tokio::{
    sync::{broadcast, mpsc, oneshot},
    time::Instant,
};

use crate::{
    Closed, ServerTransport, UdpPeer,
    runtime::{COMMAND_CAPACITY, Clock, EVENT_CAPACITY, MAX_DATAGRAM, OsRandom, ask},
};

/// After this many receive errors in a row, each further one is followed by a pause.
const TOLERATED_ERRORS: u32 = 16;
const ERROR_PAUSE: Duration = Duration::from_millis(100);

enum Command<A> {
    Registrations(oneshot::Sender<Vec<Registration<A>>>),
    ByEndpoint(String, oneshot::Sender<Option<Registration<A>>>),
    ById(String, oneshot::Sender<Option<Registration<A>>>),
    Remove(String, oneshot::Sender<Option<Registration<A>>>),
}

/// A handle to a server that a [`ServerDriver`] runs.
///
/// `A` is what the transport has for a client's address ([`ServerTransport::Peer`]).
#[derive(Debug)]
pub struct Server<A = UdpPeer> {
    commands: mpsc::Sender<Command<A>>,
    events: broadcast::WeakSender<Event<A>>,
    clock: Clock,
}

// Not derived, as that would ask for an `A` that is `Clone`.
impl<A> Clone for Server<A> {
    fn clone(&self) -> Self {
        Self {
            commands: self.commands.clone(),
            events: self.events.clone(),
            clock: self.clock,
        }
    }
}

impl<A: Clone + Ord> Server<A> {
    /// A server that any client can register with. [`AllowAll`] says what that means.
    ///
    /// Nothing happens until the driver runs.
    pub fn new<T>(transport: T, config: Config) -> (Self, ServerDriver<T>)
    where
        T: ServerTransport<Peer = A>,
    {
        Self::with_access(transport, config, AllowAll)
    }

    /// A server that `access` lets clients register with.
    pub fn with_access<T, P>(transport: T, config: Config, access: P) -> (Self, ServerDriver<T, P>)
    where
        T: ServerTransport<Peer = A>,
        P: Access<A>,
    {
        let clock = Clock::new();
        let (commands, received) = mpsc::channel(COMMAND_CAPACITY);
        let (events, _) = broadcast::channel(EVENT_CAPACITY);
        let server = Self {
            commands,
            events: events.downgrade(),
            clock,
        };
        let driver = ServerDriver {
            server: lwm2m_server::Server::with_access(config, OsRandom, access),
            transport,
            commands: received,
            events,
            clock,
        };
        (server, driver)
    }

    /// What happens from now on. Each receiver gets every event, unless it is slow: see the
    /// [limits](crate#limits).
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
    pub async fn by_id(&self, id: &str) -> Result<Option<Registration<A>>, Closed> {
        ask(&self.commands, |reply| Command::ById(id.to_owned(), reply)).await
    }

    /// Ends a registration and returns it, as [`lwm2m_server::Server::remove`] says: no event
    /// follows, and the client is not told.
    pub async fn remove(&self, id: &str) -> Result<Option<Registration<A>>, Closed> {
        ask(&self.commands, |reply| {
            Command::Remove(id.to_owned(), reply)
        })
        .await
    }

    /// When a time in what this server gives is, such as [`Registration::expires_at`].
    pub fn instant(&self, time: Duration) -> Instant {
        self.clock.instant(time)
    }
}

/// Does the work of a [`Server`], while [`run`](Self::run) is polled.
#[must_use = "the server does nothing until its driver runs"]
pub struct ServerDriver<T: ServerTransport, P = AllowAll> {
    server: lwm2m_server::Server<T::Peer, OsRandom, P>,
    transport: T,
    commands: mpsc::Receiver<Command<T::Peer>>,
    events: broadcast::Sender<Event<T::Peer>>,
    clock: Clock,
}

impl<T: ServerTransport, P: Access<T::Peer>> ServerDriver<T, P> {
    /// Runs the server until every [`Server`] handle is dropped. Dropping the future stops it at
    /// once. Neither tells the clients.
    ///
    /// An error of the transport does not stop it.
    pub async fn run(mut self) {
        let mut buffer = vec![0; MAX_DATAGRAM];
        let mut errors: u32 = 0;
        let mut paused_until = None;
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
                if paused_until.is_some() {
                    self.clock.wait_until(paused_until).await;
                }
                self.transport.receive(&mut buffer).await
            };
            tokio::select! {
                command = self.commands.recv() => match command {
                    Some(command) => self.handle(command),
                    None => return,
                },
                result = received => {
                    let now = self.clock.now();
                    paused_until = None;
                    match result {
                        Ok((length, from)) => {
                            errors = 0;
                            let datagram = buffer.get(..length).unwrap_or_default();
                            self.server.receive(from, datagram, now);
                        }
                        Err(_) => {
                            // One that does not go away must not take all of the processor.
                            errors = errors.saturating_add(1);
                            if errors > TOLERATED_ERRORS {
                                paused_until = Some(now + ERROR_PAUSE);
                            }
                        }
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
        }
    }
}
