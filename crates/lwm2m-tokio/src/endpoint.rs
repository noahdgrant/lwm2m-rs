use std::{
    collections::{BTreeSet, HashMap},
    error, fmt,
    future::{Future, pending, poll_fn, ready},
    io,
    pin::Pin,
    sync::Arc,
    task::Poll,
    time::Duration,
};

use lwm2m_client::{
    Answer, Error, Event as ClientSaid, Objects, RegistrationError, Ticket,
    bootstrap::{Changes, Event as BootstrapSaid, first_account},
    endpoint::{Config, Event, Peer, Transmit},
};
use lwm2m_core::{
    data::{DataFormat, Node},
    path::Path,
    registration::{ProtocolVersion, Register},
};
use tokio::{
    sync::{broadcast, mpsc, oneshot},
    time::Instant,
};

use crate::{
    Alert, ClientError, Closed, Connection, Connector,
    accept::{Accept, Arrived},
    client::{Incoming, Link},
    runtime::{COMMAND_CAPACITY, Clock, EVENT_CAPACITY, MAX_DATAGRAM, OsRandom, ask, tell},
};

#[cfg(feature = "dtls")]
use crate::{AccountConnector, DtlsListener};

type Machine = lwm2m_client::endpoint::Endpoint<OsRandom>;

/// Something to do with the endpoint and the application's objects, `O`.
type Action<O> = Box<dyn FnOnce(&mut Machine, &mut O, Duration) + Send>;

/// Makes the connector for an instance of the Security object.
type Connect<C, O> = Box<dyn FnMut(&O, u16) -> io::Result<C> + Send>;

/// Stores what a bootstrap changes.
type Store<O> = Box<dyn FnMut(&O, &Changes, Option<Duration>) -> Storing + Send>;

type Storing = Pin<Box<dyn Future<Output = io::Result<()>> + Send>>;

/// What happened.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum EndpointEvent {
    /// The endpoint says so. [`Endpoint::instant`] turns a time in it into an [`Instant`].
    ///
    /// What a bootstrap came to ([`Finished`](lwm2m_client::bootstrap::Event::Finished)) is stored
    /// by then, and the objects have it. That the account of the bootstrap server is gone
    /// ([`Event::AccountPurged`]) comes after the attempt to store it.
    Endpoint(Event),
    /// The application did not store what a bootstrap changes, with this error: see
    /// [`EndpointDriver::with_store`]. That attempt has failed. When it is followed by
    /// [`Event::AccountPurged`], it is about that.
    NotStored(Arc<io::Error>),
    /// There is no connection to a server: one could not be made, or the one there was has failed.
    /// Another is made when there is next something to send, or at once if the device has another
    /// address now ([`UdpConnector`](crate::UdpConnector)).
    #[non_exhaustive]
    Disconnected {
        /// The number the device knows the server by. `None` for the bootstrap server.
        short_server_id: Option<u16>,
        /// What went wrong.
        error: Arc<io::Error>,
    },
}

enum Command<O> {
    Start(Reply),
    Do(Action<O>),
    Deregister(Reply),
    Send(u16, Vec<Node>, DataFormat, Reply),
    /// Answered once the device may sleep, with until when.
    MaySleep(oneshot::Sender<Option<Duration>>),
    Reconnect,
}

/// Where to say what came of it.
type Reply = oneshot::Sender<Result<(), ClientError>>;

/// A handle to all the servers of a device, and its bootstrap, which an [`EndpointDriver`] runs
/// with the objects `O`. [`lwm2m_client::endpoint`] says which server it registers with when, and
/// when it bootstraps.
///
/// It takes the place of a [`Client`](crate::Client) for each server and a
/// [`Bootstrap`](crate::Bootstrap). What is said there of objects that answer later and of the
/// methods that wait for the driver goes for this as well.
///
/// ```no_run
/// use lwm2m_client::{
///     endpoint::Config,
///     objects::{Credentials, Device, Security, SecurityAccount, Server},
/// };
/// use lwm2m_core::registration::Register;
/// use lwm2m_tokio::{AccountConnector, Endpoint};
///
/// type Objects = (Security, Server, Device);
///
/// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
/// // From the factory: the bootstrap server, and no other. After that, what was stored.
/// let account = SecurityAccount::bootstrap("coap://bootstrap.example.com", Credentials::None);
/// let mut server = Server::default();
/// server.can_bootstrap = true;
/// let objects = (Security::new(account), server, Device::default());
///
/// let (endpoint, driver) = Endpoint::new(
///     |objects: &Objects, instance| AccountConnector::new(&objects.0.accounts[&instance]),
///     Register::new("my-device", 300),
///     objects,
///     Config::default(),
/// )?;
/// let driver = driver.with_store(|objects, changes, _account_timeout| {
///     // The objects are as they were, and get the changes once they are stored.
///     let mut after = (objects.0.clone(), objects.1.clone());
///     // The Device object of this device is made anew when it starts. A bootstrap server can
///     // write to it, and that is lost then. To keep it, have a copy of it here too.
///     for object in changes.missing(&mut after) {
///         println!("what the bootstrap server wrote to /{object} is not stored");
///     }
///     let applied = changes.apply(&mut after);
///     async move {
///         applied.map_err(|_| std::io::Error::other("the accounts do not fit"))?;
///         // Store `after` here, all or nothing.
///         Ok(())
///     }
/// });
/// let mut events = endpoint.events()?;
/// tokio::spawn(driver.run());
/// endpoint.start().await?;
/// loop {
///     println!("{:?}", events.recv().await?);
/// }
/// # }
/// ```
pub struct Endpoint<O> {
    commands: mpsc::Sender<Command<O>>,
    events: broadcast::WeakSender<EndpointEvent>,
    clock: Clock,
}

impl<O> Clone for Endpoint<O> {
    fn clone(&self) -> Self {
        Self {
            commands: self.commands.clone(),
            events: self.events.clone(),
            clock: self.clock,
        }
    }
}

impl<O> fmt::Debug for Endpoint<O> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Endpoint").finish_non_exhaustive()
    }
}

impl<O: Objects> Endpoint<O> {
    /// An endpoint that does nothing until its driver runs and [`start`](Self::start) is called.
    ///
    /// `connect` gives the connector for an instance of the Security object, such as an
    /// [`AccountConnector`](crate::AccountConnector). It is asked for each connection, so it can
    /// take the credentials from the objects as they are then. The instance is there. An error is as
    /// one of the connection.
    ///
    /// Leave [`retry`](lwm2m_client::Config::retry) of the clients as [`Config::default`] has it,
    /// and do not take that of [`default_client_config`](crate::default_client_config): with that
    /// one an attempt to register never ends, and the device never bootstraps. The same goes for the
    /// `retry` of a bootstrap and [`default_bootstrap_config`](crate::default_bootstrap_config): with
    /// that one a bootstrap never ends when the bootstrap server is away, and what a server triggers
    /// meanwhile does nothing.
    ///
    /// # Panics
    ///
    /// When the operating system has no randomness.
    pub fn new<C, E>(
        mut connect: impl FnMut(&O, u16) -> Result<C, E> + Send + 'static,
        parameters: Register,
        objects: O,
        config: Config,
    ) -> Result<(Self, EndpointDriver<C, O>), RegistrationError>
    where
        C: Connector,
        E: Into<Box<dyn error::Error + Send + Sync>>,
    {
        let version = parameters.version;
        let machine = Machine::new(parameters, config, OsRandom)?;
        let clock = Clock::new();
        let (commands, received) = mpsc::channel(COMMAND_CAPACITY);
        let (events, _) = broadcast::channel(EVENT_CAPACITY);
        let endpoint = Self {
            commands,
            events: events.downgrade(),
            clock,
        };
        let driver = EndpointDriver {
            endpoint: machine,
            version,
            objects,
            connect: Box::new(move |objects, instance| {
                connect(objects, instance).map_err(io::Error::other)
            }),
            store: Box::new(|_, _, _| Box::pin(ready(Ok(())))),
            storing: None,
            links: HashMap::new(),
            connectors: HashMap::new(),
            accept: None,
            accepted: None,
            accept_buffer: Vec::new(),
            turn: 0,
            commands: received,
            events,
            deregistering: Vec::new(),
            deregistered: Ok(()),
            sending: HashMap::new(),
            sleepers: Vec::new(),
            clock,
        };
        Ok((endpoint, driver))
    }

    /// What happens from now on. Each receiver gets every event, unless it is slow: see the
    /// [limits](crate#limits).
    pub fn events(&self) -> Result<broadcast::Receiver<EndpointEvent>, Closed> {
        let events = self.events.upgrade().ok_or(Closed)?;
        Ok(events.subscribe())
    }

    /// Registers with the servers that the objects have accounts of, or bootstraps when there are
    /// none, and goes on from there ([`lwm2m_client::endpoint::Endpoint::start`]). It does not wait
    /// for the servers: the events say what comes of it.
    ///
    /// Call it again when the application has changed the accounts, and on Linux when the machine
    /// was suspended for longer than a lifetime, as that time is not counted.
    ///
    /// It is [`ClientError::NoAccount`] when there is no server, nor a bootstrap server, and
    /// [`ClientError::NoObject`] when the Server or the Device object is not among the objects. With
    /// several servers it is [`ClientError::NeedsAccessControl`] when the Access Control object is not.
    pub async fn start(&self) -> Result<(), ClientError> {
        ask(&self.commands, Command::Start).await?
    }

    /// Bootstraps now, unless a bootstrap is under way. The registrations stay as they are until
    /// it is done. It does not wait for that.
    ///
    /// It is [`ClientError::NoAccount`] when there is no bootstrap server, and
    /// [`ClientError::NoObject`] as for [`start`](Self::start).
    pub async fn bootstrap(&self) -> Result<(), ClientError> {
        let started = ask(&self.commands, |reply| {
            Command::Do(Box::new(move |endpoint: &mut Machine, objects, now| {
                let _ = reply.send(endpoint.bootstrap(objects, now));
            }))
        });
        Ok(started.await??)
    }

    /// Has the driver do something with the objects, and returns what that gives: see
    /// [`Client::with_objects`](crate::Client::with_objects). When it changes the accounts of the
    /// servers, call [`start`](Self::start) after it.
    pub async fn with_objects<T: Send + 'static>(
        &self,
        action: impl FnOnce(&mut O) -> T + Send + 'static,
    ) -> Result<T, Closed> {
        ask(&self.commands, |reply| {
            Command::Do(Box::new(move |endpoint, objects, now| {
                let result = action(objects);
                endpoint.objects_changed(objects, now);
                let _ = reply.send(result);
            }))
        })
        .await
    }

    /// Says that values at this path or below it may have changed, for all servers that observe
    /// them: see [`Client::values_changed`](crate::Client::values_changed).
    pub async fn values_changed(&self, path: Path) -> Result<(), Closed> {
        let changed = move |endpoint: &mut Machine, objects: &mut O, now| {
            endpoint.values_changed(path, objects, now);
        };
        tell(&self.commands, Command::Do(Box::new(changed))).await
    }

    /// Sends values to the server with this Short Server ID, and waits until it has taken them: see
    /// [`Client::send_values`](crate::Client::send_values).
    pub async fn send_values(
        &self,
        short_server_id: u16,
        values: Vec<Node>,
        format: DataFormat,
    ) -> Result<(), ClientError> {
        ask(&self.commands, |reply| {
            Command::Send(short_server_id, values, format, reply)
        })
        .await?
    }

    /// Answers the request that an object took this ticket for, whichever server's it is: see
    /// [`Client::answer`](crate::Client::answer).
    pub async fn answer<T: Answer + Send + 'static>(
        &self,
        ticket: Ticket<T>,
        result: Result<T, Error>,
    ) -> Result<(), Closed> {
        let answer = move |endpoint: &mut Machine, objects: &mut O, now| {
            endpoint.answer(ticket, result, objects, now);
        };
        tell(&self.commands, Command::Do(Box::new(answer))).await
    }

    /// Says for how much longer the account of the bootstrap server may be kept, for a device that has
    /// restarted since the bootstrap. Call it before [`start`](Self::start).
    ///
    /// The application stores when that time is over, which it gets from
    /// [`with_store`](EndpointDriver::with_store), as a [`SystemTime`](std::time::SystemTime):
    /// [`lwm2m_client::endpoint::Endpoint::keep_account_for`].
    pub async fn keep_account_for(&self, left: Duration) -> Result<(), Closed> {
        let keep = move |endpoint: &mut Machine, objects: &mut O, now| {
            endpoint.keep_account_for(left, objects, now);
        };
        tell(&self.commands, Command::Do(Box::new(keep))).await
    }

    /// Says which servers the device has registered with since its last bootstrap, for a device that has
    /// restarted since: their Initial Registration Delay Timer does not count any more. Call it before
    /// [`start`](Self::start).
    ///
    /// The application stores the ID of each that it gets
    /// [`Event::Registered`](lwm2m_client::Event::Registered) of, and deletes them all when it stores
    /// what a bootstrap changes: [`lwm2m_client::endpoint::Endpoint::keep_registered`].
    pub async fn keep_registered(&self, short_server_ids: Vec<u16>) -> Result<(), Closed> {
        let keep = move |endpoint: &mut Machine, _: &mut O, _| {
            endpoint.keep_registered(&short_server_ids);
        };
        tell(&self.commands, Command::Do(Box::new(keep))).await
    }

    /// Sends an Update to each server it is registered with, even if nothing changed.
    pub async fn update(&self) -> Result<(), Closed> {
        let update = |endpoint: &mut Machine, objects: &mut O, now| endpoint.update(objects, now);
        tell(&self.commands, Command::Do(Box::new(update))).await
    }

    /// Ends all registrations and what else is under way, and waits until that is done. It does
    /// nothing more until [`start`](Self::start).
    ///
    /// When a server does not answer that takes at most 93 seconds by default. When it has not
    /// acknowledged a request before either, the De-register only goes out once that does not count any
    /// more, at most 247 seconds after it was first sent, and the 93 seconds begin then
    /// ([`lwm2m_client::Client::deregister`]). For a shutdown that cannot take so long, stop waiting,
    /// such as with [`tokio::time::timeout`], and end the driver: a server that has not answered then
    /// has the registration until its lifetime ends. It is an error when it failed with one of them.
    pub async fn deregister(&self) -> Result<(), ClientError> {
        ask(&self.commands, Command::Deregister).await?
    }

    /// Whether the server with this Short Server ID has accepted a Register, and nothing says it has
    /// ended.
    pub async fn is_registered(&self, short_server_id: u16) -> Result<bool, Closed> {
        ask(&self.commands, |reply| {
            Command::Do(Box::new(move |endpoint: &mut Machine, _, _| {
                let client = endpoint.client(short_server_id);
                let _ = reply.send(client.is_some_and(|client| client.is_registered()));
            }))
        })
        .await
    }

    /// Waits until the device may sleep by all of its servers, and returns until when: see
    /// [`Client::may_sleep`](crate::Client::may_sleep). Each connection wakes every 30 seconds to see
    /// whether the device has another address, unless its connector has
    /// [`check_address(None)`](crate::AccountConnector::check_address).
    pub async fn may_sleep(&self) -> Result<Option<Instant>, Closed> {
        let until = ask(&self.commands, Command::MaySleep).await?;
        Ok(until.map(|until| self.instant(until)))
    }

    /// Makes a new connection in place of each there is, such as when the device has moved to
    /// another network. It registers again with the servers that it was registered with. Without a
    /// connection, such as between two attempts to register, the next does not wait any more for a
    /// request that a server has not acknowledged.
    ///
    /// It does so by itself with each server that the device has another address for
    /// ([`UdpConnector`](crate::UdpConnector) says how it notices).
    pub async fn reconnect(&self) -> Result<(), Closed> {
        tell(&self.commands, Command::Reconnect).await
    }

    /// When a time in an event of this endpoint is.
    pub fn instant(&self, time: Duration) -> Instant {
        self.clock.instant(time)
    }
}

/// A connection, and where its datagrams go.
struct Line<C> {
    link: Link<C>,
    buffer: Vec<u8>,
}

/// Does the work of an [`Endpoint`], while [`run`](Self::run) is polled.
#[must_use = "the endpoint does nothing until its driver runs"]
pub struct EndpointDriver<C: Connector, O> {
    endpoint: Machine,
    version: ProtocolVersion,
    objects: O,
    connect: Connect<C, O>,
    store: Store<O>,
    /// What is being stored: the end of a bootstrap, or of the bootstrap server's account, which is an
    /// event once that is done.
    storing: Option<(Event, Storing)>,
    links: HashMap<Peer, Line<C::Connection>>,
    /// The last connector of each server, for what it leaves the next one.
    connectors: HashMap<Peer, Arc<C>>,
    /// Where the bootstrap server can connect to the device, if the application lets it.
    accept: Option<Accept<C>>,
    /// The bootstrap server, while it has a session there. It has no other connection then.
    accepted: Option<Peer>,
    accept_buffer: Vec<u8>,
    /// Which connection is looked at first, so that a busy one does not hold up the others.
    turn: usize,
    commands: mpsc::Receiver<Command<O>>,
    events: broadcast::Sender<EndpointEvent>,
    /// Who waits for the end of all registrations.
    deregistering: Vec<Reply>,
    /// What came of them until now.
    deregistered: Result<(), ClientError>,
    /// Who waits for the end of a Send, by the server.
    sending: HashMap<u16, Reply>,
    /// Who waits until the device may sleep.
    sleepers: Vec<oneshot::Sender<Option<Duration>>>,
    clock: Clock,
}

#[cfg(feature = "dtls")]
impl<O: Objects> EndpointDriver<AccountConnector, O> {
    /// Lets the bootstrap server connect to the device over DTLS, at this port, to start a bootstrap
    /// (LwM2M 1.0.2, sections 5.2.3.4 and 7.1.6). Without this it can only start one over a connection
    /// that the device has made.
    ///
    /// It also needs [`Config::listen`], which says when that server may start: only then does a
    /// handshake begin. The keys are those of the account of the bootstrap server, as they are when
    /// one begins, and no other server gets through one. So the bootstrap server shows what it would
    /// show if the device had connected to it. With a pre-shared key it sends the identity of the
    /// account. The documentation of [`DtlsListener`] says what somebody without the key can cost the
    /// device.
    ///
    /// A handshake or a session belongs to the account that it was made for. It ends when the address or
    /// the credentials of that account change, when the account is deleted, and with
    /// [`Endpoint::start`], [`Endpoint::deregister`] and [`Endpoint::reconnect`]. So who only has an old
    /// key is shut out, also with a session from before.
    ///
    /// With such an account the device does not keep a connection to that server while it waits. It
    /// still makes one to ask for a bootstrap itself. Each session is for one bootstrap: the device closes
    /// it some seconds after that is done, whoever has made it. For an account without DTLS nobody can
    /// connect here, and all is as without this.
    ///
    /// A device that sleeps does not hear that server, as for [`Config::listen`].
    pub fn with_dtls_listener(self, listener: DtlsListener) -> Self {
        let account = AccountConnector::into_dtls;
        Self {
            accept: Some(Accept { listener, account }),
            accept_buffer: vec![0; MAX_DATAGRAM],
            ..self
        }
    }
}

impl<C: Connector, O: Objects> EndpointDriver<C, O> {
    /// Has `store` keep what each bootstrap changes, so that the device has it after a restart. Only
    /// once that is done do the objects change, and is the bootstrap server told. When it fails the
    /// objects stay as they are, with the account of the bootstrap server, and that attempt has
    /// failed: it is made again as the [`retry`](lwm2m_client::bootstrap::Config::retry) of the
    /// bootstrap says. Without this nothing is stored.
    ///
    /// `store` gets the objects as they were, what changes, and for how long the account of the
    /// bootstrap server may be kept. `None` when it stays. To store the objects whole,
    /// [apply](Changes::apply) the changes to a copy.
    ///
    /// When that time is over the endpoint deletes the account by itself, and `store` is called with
    /// that change and `None`. The objects have it already, and applying it to a copy changes nothing
    /// more. If it is not stored the account is only back after a restart, and is deleted again.
    ///
    /// Store when that time is over as well, and tell the endpoint after a restart how much is left,
    /// with [`Endpoint::keep_account_for`]. Otherwise the whole time begins again then
    /// ([`lwm2m_client::endpoint`]). When a bootstrap changes something, but not when that time is over,
    /// also delete which servers the device has registered with, if you store that
    /// ([`Endpoint::keep_registered`]).
    ///
    /// The future it returns has to end, and should within 2 seconds: the servers get no answers
    /// meanwhile. It may be dropped half-way with that of [`run`](Self::run), so have it store all
    /// or nothing. The handle can be used while it goes on.
    ///
    /// The objects may still not take the changes after that: when the application has changed their
    /// instances meanwhile, or when an object of its own refuses what the bootstrap server has written
    /// or deleted ([`Object`](lwm2m_client::Object#bootstrap)). Then the bootstrap has failed
    /// ([`NotTaken`](lwm2m_client::bootstrap::Failure::NotTaken)), and the bootstrap server is told that
    /// it is refused. The objects have none of the changes, but for what those of the application have
    /// done before one refused, which the servers are told of. **The storage has all of them,
    /// and the device would use these accounts after a restart. So store the objects as they are.**
    pub fn with_store<F>(
        self,
        mut store: impl FnMut(&O, &Changes, Option<Duration>) -> F + Send + 'static,
    ) -> Self
    where
        F: Future<Output = io::Result<()>> + Send + 'static,
    {
        Self {
            store: Box::new(move |objects, changes, account_timeout| {
                Box::pin(store(objects, changes, account_timeout))
            }),
            ..self
        }
    }

    /// Runs the endpoint until every [`Endpoint`] handle is dropped, and gives the objects back.
    /// Dropping the future stops it at once. Neither ends the registrations:
    /// [`Endpoint::deregister`] does.
    ///
    /// # Panics
    ///
    /// When the operating system has no randomness.
    pub async fn run(mut self) -> O {
        loop {
            self.publish();
            while let Some(transmit) = self.endpoint.poll_transmit(self.clock.now()) {
                match transmit {
                    Transmit::Close(peer) => self.close(peer),
                    Transmit::Connect(peer) => {
                        // One may be on its way, or that server makes it.
                        if !self.links.contains_key(&peer) && !self.is_awaited(peer) {
                            self.connect(peer);
                        }
                    }
                    Transmit::Datagram(peer, datagram) if self.accepted == Some(peer) => {
                        if let Some(accept) = &mut self.accept
                            && !accept.send(&datagram).await
                        {
                            self.endpoint.not_sent(peer, &datagram);
                        }
                    }
                    Transmit::Datagram(peer, datagram) => match self.links.get_mut(&peer) {
                        Some(Line {
                            link: Link::Up(connection),
                            ..
                        }) => {
                            // A datagram that is not sent is one that is lost.
                            if connection.send(&datagram).await.is_err() {
                                self.endpoint.not_sent(peer, &datagram);
                            }
                        }
                        // What matters is sent again once there is a connection.
                        Some(_) => self.endpoint.not_sent(peer, &datagram),
                        None => {
                            // The endpoint may take it that there is one: see `take`.
                            self.endpoint.not_sent(peer, &datagram);
                            self.connect(peer);
                        }
                    },
                    other => debug_assert!(false, "{other:?} is not known here"),
                }
            }
            self.replace_worn();
            let is_there = |peer: &Peer| self.endpoint.security_instance(*peer).is_some();
            self.connectors.retain(|peer, _| is_there(peer));
            if !self.endpoint.is_active() {
                for reply in self.deregistering.drain(..) {
                    let _ = reply.send(self.deregistered.clone());
                }
            }

            let may_sleep_at = self.let_sleep();
            let timeout = self.endpoint.poll_timeout();
            let forget_at = self.connectors.values().filter_map(|it| it.forget_old());
            let forget_at = forget_at.min().map(|at| self.clock.time(at));
            let timeout = timeout
                .into_iter()
                .chain(may_sleep_at)
                .chain(forget_at)
                .min();
            self.turn = self.turn.wrapping_add(1);
            let is_open = self.endpoint.listening().is_some();
            tokio::select! {
                command = self.commands.recv() => match command {
                    Some(command) => self.handle(command),
                    None => {
                        // The storage may have it already.
                        if self.storing.is_some() {
                            let stored = stored(&mut self.storing).await;
                            self.finish_store(stored);
                        }
                        self.endpoint.close(&mut self.objects);
                        return self.objects;
                    }
                },
                stored = stored(&mut self.storing) => self.finish_store(stored),
                // No server gets to the objects while they are being stored.
                (peer, incoming) = next(&mut self.links, self.turn), if self.storing.is_none() => {
                    self.take(peer, incoming);
                }
                arrived = arrived(&mut self.accept, is_open, &mut self.accept_buffer),
                    if self.storing.is_none() =>
                {
                    self.take_arrived(arrived);
                }
                () = self.clock.wait_until(timeout) => {}
            }
            // Also when datagrams come without a break.
            let now = self.clock.now();
            if self.endpoint.poll_timeout().is_some_and(|at| at <= now) {
                self.endpoint.handle_timeout(&mut self.objects, now);
            }
        }
    }

    /// Has the objects change, or not, now that it is known whether that is stored.
    fn finish_store(&mut self, stored: io::Result<()>) {
        let now = self.clock.now();
        let Some((event, _)) = self.storing.take() else {
            return;
        };
        match stored {
            Ok(()) => {
                if let Event::Bootstrap(BootstrapSaid::Finished { changes, .. }) = &event
                    && (self.endpoint.stored(changes, &mut self.objects, now)).is_err()
                {
                    return;
                }
                if self.accepted.is_none() {
                    self.check_accepted();
                } else if let Some(accept) = &mut self.accept {
                    // That server still gets its answer. When the account is another now the endpoint
                    // takes nothing more from it, and closes the connection.
                    accept.close_handshakes();
                }
            }
            Err(error) => {
                let _ = self.events.send(EndpointEvent::NotStored(Arc::new(error)));
                if let Event::Bootstrap(_) = event {
                    return self.endpoint.not_stored(&mut self.objects, now);
                }
            }
        }
        let _ = self.events.send(EndpointEvent::Endpoint(event));
    }

    /// Ends what there is at the port of the device if it was made for another account than that of the
    /// bootstrap server now.
    fn check_accepted(&mut self) {
        if !(self.accept.as_mut()).is_some_and(|accept| accept.is_in_use()) {
            return;
        }
        let account = first_account(&mut self.objects);
        let connector = account.and_then(|account| (self.connect)(&self.objects, account).ok());
        if !(self.accept.as_ref()).is_some_and(|accept| accept.is_of(connector)) {
            self.hang_up();
        }
    }

    /// Ends all there is at the port of the device.
    fn hang_up(&mut self) {
        if let Some(accept) = &mut self.accept {
            accept.close();
        }
        self.has_hung_up();
    }

    /// The connector for this peer, unless there is to be no connection any more.
    fn connector(&mut self, peer: Peer) -> Option<io::Result<C>> {
        let instance = self.endpoint.security_instance(peer)?;
        Some(match has_account(&mut self.objects, instance) {
            true => (self.connect)(&self.objects, instance),
            // The application has deleted it.
            false => Err(io::Error::other("the account is gone")),
        })
    }

    /// Whether this is the bootstrap server, and the one that makes the connection.
    fn is_awaited(&mut self, peer: Peer) -> bool {
        if self.accept.is_none() {
            return false;
        }
        let connector = self.connector(peer).and_then(Result::ok);
        let accept = self.accept.as_ref();
        accept.is_some_and(|accept| connector.is_some_and(|connector| accept.takes(connector)))
    }

    fn close(&mut self, peer: Peer) {
        self.links.remove(&peer);
        if self.accepted == Some(peer) {
            self.accepted = None;
            if let Some(accept) = &mut self.accept {
                accept.close();
            }
        }
    }

    /// Takes what came at the port where the bootstrap server can connect.
    fn take_arrived(&mut self, arrived: Arrived) {
        let now = self.clock.now();
        match arrived {
            Arrived::Handshake => {
                let peer = self.endpoint.listening();
                let connector = peer.and_then(|peer| self.connector(peer));
                if let Some(accept) = &mut self.accept {
                    accept.begin(connector.and_then(Result::ok));
                }
            }
            Arrived::Datagram { length, is_new } => {
                if is_new {
                    self.check_accepted();
                    let is_there = (self.accept.as_mut()).is_some_and(|accept| accept.is_in_use());
                    let peer = self.endpoint.listening().filter(|_| is_there);
                    let Some(peer) = peer else {
                        // The device does something else since, or has another account.
                        return self.hang_up();
                    };
                    self.links.remove(&peer);
                    self.accepted = Some(peer);
                    self.endpoint.connected(peer, &mut self.objects, now);
                }
                if let Some(peer) = self.accepted {
                    let datagram = self.accept_buffer.get(..length).unwrap_or_default();
                    (self.endpoint).receive(peer, datagram, &mut self.objects, now);
                }
            }
            Arrived::Ended => self.has_hung_up(),
        }
    }

    /// The bootstrap server does not have its session with the device any more.
    fn has_hung_up(&mut self) {
        if let Some(peer) = self.accepted.take() {
            let now = self.clock.now();
            self.endpoint.disconnected(peer, &mut self.objects, now);
        }
    }

    /// Starts to make a connection, unless there is to be none any more.
    fn connect(&mut self, peer: Peer) {
        let Some(connector) = self.connector(peer) else {
            return;
        };
        let link = match connector {
            Ok(mut connector) => {
                if let Some(earlier) = self.connectors.get(&peer) {
                    connector.go_on_from(earlier);
                }
                let connector = Arc::new(connector);
                let mut link = Link::Down;
                link.connect(&connector, self.version);
                self.connectors.insert(peer, connector);
                link
            }
            Err(error) => Link::Connecting(Box::pin(async { Err(error) })),
        };
        let buffer = vec![0; MAX_DATAGRAM];
        self.links.insert(peer, Line { link, buffer });
    }

    fn take(&mut self, peer: Peer, incoming: Incoming<C::Connection>) {
        let now = self.clock.now();
        let Some(line) = self.links.get_mut(&peer) else {
            return;
        };
        match incoming {
            Incoming::Connected(connection) => {
                line.link = Link::Up(connection);
                self.endpoint.connected(peer, &mut self.objects, now);
            }
            Incoming::Datagram(length) => {
                let datagram = line.buffer.get(..length).unwrap_or_default();
                (self.endpoint).receive(peer, datagram, &mut self.objects, now);
            }
            Incoming::Alert(Alert(alert)) => {
                (self.endpoint).alert_noted(peer, alert, &mut self.objects, now);
            }
            Incoming::Failed(error) => {
                let has_moved = line.link.has_moved(&error);
                let was_connecting = matches!(line.link, Link::Connecting(_));
                self.links.remove(&peer);
                let (reason, last) = (Alert::of(&error), Alert::last_before(&error));
                if let Some(Alert(alert)) = reason {
                    (self.endpoint).alert_received(peer, alert, &mut self.objects, now);
                }
                if let Some(Alert(alert)) = last.filter(|_| last != reason) {
                    (self.endpoint).alert_noted(peer, alert, &mut self.objects, now);
                }
                let _ = self.events.send(EndpointEvent::Disconnected {
                    short_server_id: peer.short_server_id(),
                    error: Arc::new(error),
                });
                if has_moved && self.has_moved(peer, now) {
                    return;
                }
                // Such as after a second move. The endpoint may still take it that there is the
                // connection before, and what waits for an answer would fail. As for a client, its
                // retransmissions try again, until they end.
                if was_connecting && self.is_under_way(peer) {
                    return;
                }
                (self.endpoint).disconnected(peer, &mut self.objects, now);
            }
        }
    }

    /// Makes a new connection to this peer, as the device has another address. Gives whether there is
    /// nothing more to do.
    fn has_moved(&mut self, peer: Peer, now: Duration) -> bool {
        self.connect(peer);
        let is_spare = self.endpoint.is_spare(peer);
        if is_spare || self.is_under_way(peer) {
            // Nothing can acknowledge its requests now (RFC 7252, section 4.4), so the next need not
            // wait for them, also when no connection can be made for long. A spare one needs no other.
            (self.endpoint).connected(peer, &mut self.objects, now);
        }
        is_spare || self.links.contains_key(&peer)
    }

    /// Makes a new connection to each server whose last one is to be replaced, once nothing is under way
    /// there. The device registers when it is there (LwM2M Transport 1.1, section 6.4.3).
    fn replace_worn(&mut self) {
        let is_worn =
            |(peer, line): (&Peer, &Line<C::Connection>)| line.link.is_worn().then_some(*peer);
        let worn: Vec<_> = self.links.iter().filter_map(is_worn).collect();
        for peer in worn {
            if self.storing.is_none() && self.client(peer).is_some_and(|client| client.is_quiet()) {
                self.connect(peer);
            }
        }
    }

    /// That of this peer, if it is a server that the device goes on with.
    fn client(&self, peer: Peer) -> Option<&lwm2m_client::Client<OsRandom>> {
        // One that leaves can have the number of another.
        self.endpoint.security_instance(peer)?;
        self.endpoint.client(peer.short_server_id()?)
    }

    /// Whether a Register or a De-register with this server waits for its answer, or for its time.
    fn is_under_way(&self, peer: Peer) -> bool {
        self.client(peer)
            .is_some_and(|client| !client.is_registered())
    }

    fn publish(&mut self) {
        let mut purged = false;
        while let Some(event) = self.endpoint.poll_event() {
            match &event {
                Event::Bootstrap(BootstrapSaid::Finished {
                    changes,
                    account_timeout,
                    ..
                }) => {
                    let storing = (self.store)(&self.objects, changes, *account_timeout);
                    self.storing = Some((event, storing));
                    continue;
                }
                Event::AccountPurged { changes, .. } => {
                    purged = true;
                    let storing = (self.store)(&self.objects, changes, None);
                    self.storing = Some((event, storing));
                    continue;
                }
                Event::Server {
                    short_server_id,
                    event,
                    ..
                } => match event {
                    ClientSaid::Sent => self.sent(*short_server_id, Ok(())),
                    ClientSaid::SendFailed(failure) => {
                        self.sent(*short_server_id, Err(ClientError::Send(failure.clone())));
                    }
                    ClientSaid::DeregisterFailed(failure) if !self.deregistering.is_empty() => {
                        self.deregistered = Err(ClientError::Deregister(failure.clone()));
                    }
                    _ => {}
                },
                _ => {}
            }
            // It fails when nobody listens.
            let _ = self.events.send(EndpointEvent::Endpoint(event));
        }
        if purged {
            self.check_accepted();
        }
    }

    fn sent(&mut self, short_server_id: u16, result: Result<(), ClientError>) {
        if let Some(reply) = self.sending.remove(&short_server_id) {
            let _ = reply.send(result);
        }
    }

    /// Tells who waits for it that the device may sleep, or returns when it may.
    fn let_sleep(&mut self) -> Option<Duration> {
        self.sleepers.retain(|sleeper| !sleeper.is_closed());
        if self.sleepers.is_empty() {
            return None;
        }
        let is_connecting = |line: &Line<C::Connection>| matches!(line.link, Link::Connecting(_));
        if self.storing.is_some() || self.links.values().any(is_connecting) {
            // The endpoint only hears of a new connection once it is there.
            return None;
        }
        let now = self.clock.now();
        let sleep = self.endpoint.may_sleep()?;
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
        let objects = &mut self.objects;
        match command {
            Command::Start(reply) => {
                for waiting in self.deregistering.drain(..) {
                    let _ = waiting.send(Err(ClientError::CalledOff));
                }
                // Unless that server still has to hear that the device has stored what it wrote.
                if self.storing.is_none() || self.accepted.is_none() {
                    self.hang_up();
                }
                let started = self.endpoint.start(&mut self.objects, now);
                let _ = reply.send(started.map_err(ClientError::from));
            }
            Command::Do(action) => {
                action(&mut self.endpoint, objects, now);
                self.check_accepted();
            }
            Command::Deregister(reply) => {
                self.deregistering.retain(|waiting| !waiting.is_closed());
                if self.deregistering.is_empty() {
                    self.deregistered = Ok(());
                }
                self.deregistering.push(reply);
                self.endpoint.deregister(objects, now);
            }
            Command::Send(server, values, format, reply) => {
                match (self.endpoint).send_values(server, &values, format, objects, now) {
                    Ok(()) => drop(self.sending.insert(server, reply)),
                    Err(error) => drop(reply.send(Err(ClientError::Values(error)))),
                }
            }
            Command::MaySleep(reply) => self.sleepers.push(reply),
            Command::Reconnect => {
                // Also of the connections that are closed, such as between two attempts to register.
                self.endpoint.moved(now);
                // First, as the bootstrap server makes that connection again and not the device.
                self.hang_up();
                // The endpoint may take it that there is one: see `take`.
                let peers = self.endpoint.peers();
                let peers: BTreeSet<_> = self.links.keys().copied().chain(peers).collect();
                for peer in peers {
                    self.has_moved(peer, now);
                }
            }
        }
    }
}

/// Waits until the changes are stored, if there are any. It can be dropped and called again.
async fn stored(storing: &mut Option<(Event, Storing)>) -> io::Result<()> {
    match storing {
        Some((_, storing)) => storing.await,
        None => pending().await,
    }
}

/// Waits for what comes next at the port where the bootstrap server can connect, if there is one. It can
/// be dropped and called again.
async fn arrived<C>(accept: &mut Option<Accept<C>>, is_open: bool, buffer: &mut [u8]) -> Arrived {
    match accept {
        Some(accept) => accept.next(is_open, buffer).await,
        None => pending().await,
    }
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

/// Waits for what comes next of any connection. It can be dropped and called again.
async fn next<C: Connection>(
    links: &mut HashMap<Peer, Line<C>>,
    turn: usize,
) -> (Peer, Incoming<C>) {
    let waiting = links.iter_mut().map(|(peer, line)| {
        Box::pin(async move { (*peer, line.link.next(&mut line.buffer).await) })
    });
    let mut waiting: Vec<_> = waiting.collect();
    let first = turn.checked_rem(waiting.len()).unwrap_or(0);
    waiting.rotate_left(first);
    poll_fn(|context| {
        for incoming in &mut waiting {
            if let Poll::Ready(incoming) = incoming.as_mut().poll(context) {
                return Poll::Ready(incoming);
            }
        }
        Poll::Pending
    })
    .await
}
