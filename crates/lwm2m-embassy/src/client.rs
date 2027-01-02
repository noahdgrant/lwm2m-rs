use alloc::{collections::VecDeque, vec::Vec};
use core::{
    cell::{RefCell, RefMut},
    future::{Future, pending, poll_fn},
    mem,
    pin::pin,
    task::{Context, Poll, Waker},
    time::Duration,
};

use embassy_futures::select::{select, select4};
use embassy_net::{IpAddress, IpEndpoint, Stack, udp::PacketMetadata};
use embassy_sync::{blocking_mutex::raw::NoopRawMutex, signal::Signal};
use embassy_time::{Instant, Timer};
use lwm2m_client::{
    AccountState, Answer, Config, Error, Event, Failure, Objects, RegistrationError,
    SendValuesError, Sleep, Ticket, bootstrap::Changes,
};
use lwm2m_core::{
    data::{DataFormat, Node},
    path::Path,
    random::Random,
    registration::{ProtocolVersion, Register, Update},
};

#[cfg(feature = "dtls")]
use crate::DtlsFailure;
#[cfg(feature = "dtls")]
use crate::link::Last;
use crate::{
    link::{Arrived, Ending, Link, Machine, Remote},
    time::{instant, now},
};

/// How many events wait for [`Client::next_event`].
const EVENT_CAPACITY: usize = 16;

/// How many datagrams the socket holds, each way.
pub(crate) const DATAGRAMS: usize = 4;

/// The specifications' values, except that the client never gives up on registering, and keeps
/// less than [`Config::default`] does.
///
/// It waits 15 minutes after each 5 attempts, in place of 24 hours, and goes on for ever. The
/// server can make it hold 2 bodies at a time, and it remembers the answers to the last 8 messages
/// of the server. A Write of more than 4 KiB, or of more than 32 values, is refused with 4.13
/// (Request Entity Too Large). A request of the client fails if its answer is larger than 1 KiB: a
/// server has no more to say than why it refuses. The server can have 8 observations, and 4
/// notifications are stored for when it can be reached again. Those of several paths in one request
/// may take 2 KiB together, with some 50 bytes for each value and its text besides: see
/// [`Config::max_composite_observations_size`].
///
/// Each observation keeps a copy of the values that it reports. An object should therefore limit
/// the length of the text and the bytes that a server can write to it, as `max_request_body` alone
/// lets each be almost 4 KiB.
///
/// The server decides how often the device has to send. There is no DTLS here, so anyone who forges
/// its address can too, and empty a battery with it. [`Config::protected`] of this configuration has
/// limits against that, which break a rule of the specification.
pub fn default_client_config() -> Config {
    let mut config = Config::default();
    config.retry.sequence_delay = Duration::from_secs(15 * 60);
    config.retry.sequence_count = u32::MAX;
    config.transfers.max_response_body = 1024;
    config.transfers.max_request_body = 4 * 1024;
    config.transfers.max_transfers = 2;
    config.transfers.exchange.max_outstanding = 8;
    config.transfers.exchange.max_remembered = 8;
    config.max_attribute_paths = 16;
    config.max_values = 32;
    config.max_observations = 8;
    config.max_composite_observations_size = 2 * 1024;
    config.max_stored_notifications = 4;
    config
}

/// The memory of a socket: twice `N` bytes each way, and `N` for the datagram that is read.
///
/// `N` is the longest datagram that can be received. One that is sent can have twice that, if no
/// other waits to be sent and the network takes it in one packet. A longer one is lost, each way.
///
/// The default has room for a block of 1024 bytes and its options, also with the 29 bytes that DTLS
/// adds to each datagram: with a smaller one, give what is left to
/// [`limit_messages`](lwm2m_core::blockwise::Params::limit_messages) too.
///
/// A `static` is the place for them, such as in a `ConstStaticCell` of `static_cell`. That way they
/// are never on the stack, and as they are all zeros they take no flash.
pub struct Buffers<const N: usize = 1280> {
    pub(crate) received: [[u8; N]; 2],
    pub(crate) sent: [[u8; N]; 2],
    pub(crate) datagram: [u8; N],
}

impl<const N: usize> Buffers<N> {
    /// Empty ones.
    pub const fn new() -> Self {
        Self {
            received: [[0; N]; 2],
            sent: [[0; N]; 2],
            datagram: [0; N],
        }
    }
}

impl<const N: usize> Default for Buffers<N> {
    fn default() -> Self {
        Self::new()
    }
}

/// An event that can wait in a [`Waiting`].
pub(crate) trait Waits {
    /// Whether it leaves its place to others when there is no room: it is about a message of a
    /// server, which decides how many of these there are.
    fn gives_way(&self) -> bool;
}

impl Waits for Event {
    fn gives_way(&self) -> bool {
        self.is_of_message()
    }
}

/// What tasks wait for.
pub(crate) struct Waiting<E> {
    /// The oldest first, at most [`EVENT_CAPACITY`].
    events: VecDeque<E>,
    /// The tasks that wait for an event, each once.
    listeners: Vec<Waker>,
    /// Counts what was done, for the tasks that wait to sleep.
    pub(crate) turn: u32,
    sleepers: Vec<Waker>,
}

impl<E: Waits> Waiting<E> {
    pub(crate) fn new() -> Self {
        Self {
            events: VecDeque::new(),
            listeners: Vec::new(),
            turn: 0,
            sleepers: Vec::new(),
        }
    }

    /// Adds an event, and wakes who waits for one. When there is no room it takes the place of the
    /// oldest that [gives way](Waits::gives_way). One that does so itself never takes that of one
    /// that does not.
    pub(crate) fn push(&mut self, event: E) {
        if self.events.len() == EVENT_CAPACITY {
            let oldest = self.events.iter().position(Waits::gives_way);
            if oldest.is_none() && event.gives_way() {
                return;
            }
            self.events.remove(oldest.unwrap_or(0));
        }
        self.events.push_back(event);
        // All of them, as one that is woken may be dropped before it takes the event.
        self.listeners.drain(..).for_each(Waker::wake);
    }

    /// Says that something was done.
    pub(crate) fn end_turn(&mut self) {
        self.turn = self.turn.wrapping_add(1);
        self.sleepers.drain(..).for_each(Waker::wake);
    }

    /// Waits until something was done since this turn.
    pub(crate) fn poll_turn(&mut self, turn: u32, cx: &mut Context<'_>) -> Poll<()> {
        if self.turn != turn {
            return Poll::Ready(());
        }
        let waker = cx.waker();
        if !self.sleepers.iter().any(|other| other.will_wake(waker)) {
            self.sleepers.push(waker.clone());
        }
        Poll::Pending
    }

    pub(crate) fn poll_event(&mut self, cx: &mut Context<'_>) -> Poll<E> {
        if let Some(event) = self.events.pop_front() {
            return Poll::Ready(event);
        }
        let waker = cx.waker();
        if !self.listeners.iter().any(|other| other.will_wake(waker)) {
            self.listeners.push(waker.clone());
        }
        Poll::Pending
    }
}

struct State<O, R> {
    client: lwm2m_client::Client<R>,
    /// Whether the server is reached over DTLS, once [`Client::run`] was called.
    is_secure: Option<bool>,
    version: ProtocolVersion,
    objects: O,
    waiting: Waiting<Event>,
    /// The device's address, while it has one and the link is up.
    address: Option<IpAddress>,
    /// The last one it had, since [`Client::run`] was called.
    last_address: Option<IpAddress>,
    /// Whether the client waits to register again after an attempt that had no network.
    failed_offline: bool,
    /// Whether there is a handshake.
    is_connecting: bool,
    /// What the events say about the session.
    ending: Ending,
    #[cfg(feature = "dtls")]
    dtls_failure: Option<DtlsFailure>,
    /// The last session with the server.
    #[cfg(feature = "dtls")]
    last_session: Last,
}

impl<O: Objects, R: Random> Machine for State<O, R> {
    #[cfg(feature = "dtls")]
    fn random(&mut self, bytes: &mut [u8]) {
        self.client.fill_random(bytes);
    }

    #[cfg(feature = "dtls")]
    fn last_session(&mut self) -> &mut Last {
        &mut self.last_session
    }

    fn arrived(&mut self, arrived: Arrived<'_>) {
        match arrived {
            Arrived::Datagram(datagram) => {
                self.client.receive(datagram, &mut self.objects, now());
            }
            #[cfg(feature = "dtls")]
            Arrived::Connected => {
                self.dtls_failure = None;
                self.client.reconnected(now());
            }
            #[cfg(feature = "dtls")]
            Arrived::Failed {
                was_connected,
                failure,
            } => {
                self.dtls_failure = Some(failure);
                if let Some(alert) = failure.alert() {
                    self.client.alert_received(alert, &mut self.objects, now());
                }
                // A client that could not connect is not registered: that needs a session, and
                // each new one has it register again. Its retransmissions try again, until they
                // end.
                if was_connected {
                    self.client.disconnected(now());
                }
            }
            #[cfg(feature = "dtls")]
            Arrived::Alert(alert) => {
                self.client.alert_received(alert, &mut self.objects, now());
            }
        }
    }
}

impl<O, R: Random> State<O, R> {
    /// Takes note of the device's address, or that it has none now.
    fn network(&mut self, link: &mut Link<'_>, address: Option<IpAddress>, now: Duration)
    where
        O: Objects,
    {
        link.address = address;
        if address == self.address {
            return;
        }
        self.address = address;
        if address.is_none() {
            return;
        }
        link.network_is_back(address == self.last_address, self);
        if address == self.last_address && self.client.is_registered() {
            // The server may have given up on a request to the device in the meantime.
            self.client.update(now);
        } else if address != self.last_address || !self.client.has_outstanding(now) {
            // Without a registration this sends again what was on its way.
            self.client.reconnected(now);
        }
        self.last_address = address;
        if self.failed_offline {
            self.failed_offline = false;
            self.client.register(now);
        }
    }

    fn transmit(&mut self, link: &mut Link<'_>, buffer: &mut [u8])
    where
        O: Objects,
    {
        while let Some(datagram) = self.client.poll_transmit(now()) {
            if !link.send(&datagram, buffer, self) {
                self.client.not_sent(&datagram);
            }
        }
    }

    /// Takes the events from the client, and wakes who waits for one.
    fn collect(&mut self) {
        while let Some(event) = self.client.poll_event() {
            let retries =
                matches!(&event, Event::RegisterFailed { retry_at, .. } if retry_at.is_some());
            self.failed_offline = retries && self.address.is_none();
            if cfg!(feature = "dtls") {
                self.ending.note(&event);
            }
            if let Event::RegisterFailed { failure, .. } | Event::RegistrationLost(failure) = &event
                && matches!(failure, Failure::TimedOut | Failure::Expired)
                && !self.client.has_outstanding(now())
            {
                // The next attempt does not wait for what never left the device.
                self.client.reconnected(now());
            }
            self.waiting.push(event);
        }
        self.waiting.end_turn();
    }
}

/// A client and its objects, `O`. [`run`](Self::run) does its work, and the other methods tell it
/// what to do from other tasks.
///
/// It stays in one executor, as [`Stack`] does. What runs elsewhere, such as in an interrupt, has
/// to tell a task of that executor.
///
/// The client does nothing else while a method of an object runs, and neither does the executor,
/// so none may take long. An object that needs time takes a ticket
/// ([`lwm2m_client::Request::later`]) and has a task do the work, which then calls
/// [`answer`](Self::answer).
///
/// A method of an object must not call one of this client, which panics: a request of the server
/// would then be enough to stop the device. It can leave a task to do so, such as with a `Signal`
/// of `embassy-sync`.
pub struct Client<O, R> {
    state: RefCell<State<O, R>>,
    /// Tells [`run`](Self::run) that there may be something to do.
    changed: Signal<NoopRawMutex, ()>,
}

impl<O: Objects, R: Random> Client<O, R> {
    /// A client that is not registered yet. [`lwm2m_client::Client::new`] says what `parameters`
    /// and `objects` have to have. Start from [`default_client_config`] for `config`: with
    /// [`Config::default`] the client gives up after 5 attempts, and the server can make it hold
    /// more than most microcontrollers have.
    ///
    /// No method of `objects` may call one of this client: that panics.
    ///
    /// `random` is the device's cryptographically secure source, such as its hardware one. Clones of
    /// it, such as for another client, have to draw from the same source and not repeat its numbers.
    pub fn new(
        parameters: Register,
        mut objects: O,
        config: Config,
        random: R,
    ) -> Result<Self, RegistrationError> {
        let version = parameters.version;
        let client = lwm2m_client::Client::new(parameters, &mut objects, config, random)?;
        Ok(Self {
            state: RefCell::new(State {
                client,
                is_secure: None,
                version,
                objects,
                waiting: Waiting::new(),
                address: None,
                last_address: None,
                failed_offline: false,
                is_connecting: false,
                ending: Ending::default(),
                #[cfg(feature = "dtls")]
                dtls_failure: None,
                #[cfg(feature = "dtls")]
                last_session: Last::default(),
            }),
            changed: Signal::new(),
        })
    }

    /// Says which host the URI of the server has, for a server with several names at one address: see
    /// [`lwm2m_client::Client::set_server_host`]. [`coap_server`](crate::coap_server) gives that of an
    /// account.
    ///
    /// # Panics
    ///
    /// In a method of an object of this client.
    pub fn set_server_host(&self, host: &str) {
        self.state().client.set_server_host(host);
    }

    /// Says the whole URI of the server, for one with a path or a query: see
    /// [`lwm2m_client::Client::set_server_uri`]. Whether there is security is for the [`Remote`] of
    /// [`run`](Self::run) to say, whatever the scheme is.
    pub fn set_server_uri(&self, uri: &str) {
        let mut state = self.state();
        state.client.set_server_uri(uri);
        if let Some(is_secure) = state.is_secure {
            state.client.set_secure(is_secure);
        }
    }

    /// Runs the client with the server at this address, over CoAP without security, or with a key
    /// over [DTLS](crate#dtls): see [`Remote`]. Without a key the client registers only with an endpoint
    /// name ([`lwm2m_client::Client::set_secure`]).
    ///
    /// It never returns, and may be dropped at any time, which stops the client without telling
    /// the server. Run it again to go on, also with another server: a client that was registered
    /// registers again. Run it once at a time.
    ///
    /// What has not left the device by then is lost. An [event](Self::next_event) can come while the
    /// answer to what brought it about, such as to the Execute that asks for a bootstrap, is still with
    /// the network stack. That sends it when its own task runs next, or once it knows the address of the
    /// neighbour, for which it asks again each second. This does not wait for it. So an application
    /// that drops this because of an event goes on with it for some seconds first:
    /// [`Bootstrap::run`](crate::Bootstrap::run) gives its last datagrams 3 when it is refused. With 5, as in
    /// the example of [`Bootstrap`](crate::Bootstrap), the server also gets the answer again if it was
    /// lost: by default it repeats its request after 2 to 3 seconds.
    ///
    /// The network may come and go. When the device has another address the client registers again,
    /// and when it is back with the same one it sends an Update. While an earlier Update waits for
    /// its answer there is no new one: that one is sent again when it is due, or given up, at most
    /// 93 seconds after it was first sent by default. Any other request that the server has not
    /// acknowledged holds the Update up, for 247 seconds from when it was first sent, also once it was
    /// given up ([`nstart`](lwm2m_core::exchange::Params::nstart)). One that never left the device does
    /// not. Without a network the client goes on as if its
    /// datagrams were lost. An attempt to register that fails meanwhile is made again once there is
    /// one.
    ///
    /// Nothing is ever sent to a server whose address is of a protocol that is off in this crate's
    /// [features](crate#features), even if it is on in `embassy-net`.
    ///
    /// It waits for changes of the link and of the configuration of `stack`, which has room for one
    /// task that does: another that waits at the same time, such as with
    /// [`Stack::wait_config_up`], keeps the processor busy until it is done.
    ///
    /// # Panics
    ///
    /// When `stack` has no room for another socket.
    pub async fn run<const N: usize>(
        &self,
        stack: Stack<'_>,
        server: impl Into<Remote>,
        buffers: &mut Buffers<N>,
    ) -> ! {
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
        let server = server.into();
        let is_secure = server.is_secure();
        link.open(server, self.state().version);
        {
            let mut state = self.state();
            state.is_secure = Some(is_secure);
            state.client.set_secure(is_secure);
            state.address = None;
            state.last_address = None;
            state.is_connecting = false;
            state.ending = Ending::default();
        }

        loop {
            let address = own_address(&stack, &link.server);
            let timeout = self.work(&mut link, address, datagram);
            select4(
                link.wait_receive_ready(),
                self.changed.wait(),
                until(timeout),
                until_changed(&stack, &link.server, address),
            )
            .await;
        }
    }

    /// Does all that there is to do now. Returns when there is more, if nothing happens before.
    fn work(
        &self,
        link: &mut Link<'_>,
        address: Option<IpAddress>,
        buffer: &mut [u8],
    ) -> Option<Duration> {
        let mut state = self.state();
        let state = &mut *state;
        state.network(link, address, now());
        while link.receive(buffer, state) {}
        link.handle_timeout(buffer, state);
        if state.client.poll_timeout().is_some_and(|at| at <= now()) {
            state.client.handle_timeout(&mut state.objects, now());
        }
        // It may have the client send something, and says whether that needs a new session.
        state.collect();
        if !link.is_plain() && mem::take(&mut state.ending.now) {
            link.renew(buffer);
            // The next session does not wait for a request of this one.
            state.client.reconnected(now());
        }
        state.transmit(link, buffer);
        if !link.is_plain() && mem::take(&mut state.ending.then) {
            link.close(buffer);
            // For when the application has it register again.
            state.client.reconnected(now());
            state.transmit(link, buffer);
        }
        if link.is_worn() && state.client.is_quiet() {
            link.close(buffer);
            // It registers, which begins the next session (LwM2M Transport 1.1, section 6.4.3).
            state.client.reconnected(now());
            state.transmit(link, buffer);
        }
        state.is_connecting = link.is_connecting();
        state.collect();
        let timeout = state.client.poll_timeout().into_iter();
        #[cfg(feature = "dtls")]
        let timeout = timeout.chain(state.last_session.forget_old(now()));
        timeout.chain(link.poll_timeout()).min()
    }

    /// Has the client do something, and the task that runs it look at what comes of that.
    fn tell<T>(
        &self,
        action: impl FnOnce(&mut lwm2m_client::Client<R>, &mut O, Duration) -> T,
    ) -> T {
        let mut state = self.state();
        let state = &mut *state;
        let result = action(&mut state.client, &mut state.objects, now());
        state.collect();
        self.changed.signal(());
        result
    }

    /// What a method of an object cannot have, as it is called from here.
    fn state(&self) -> RefMut<'_, State<O, R>> {
        let state = self.state.try_borrow_mut();
        state.expect("no method of an object, nor `with_objects`, calls a method of its client")
    }

    /// Registers now, and from then on keeps the client registered. The events say what comes of
    /// it.
    ///
    /// # Panics
    ///
    /// In a method of an object of this client.
    pub fn register(&self) {
        self.tell(|client, _, now| client.register(now));
        // This is the attempt that it stands for.
        self.state().failed_offline = false;
    }

    /// Sends an Update even if nothing changed. Does nothing when the client is not registered.
    ///
    /// # Panics
    ///
    /// In a method of an object of this client.
    pub fn update(&self) {
        self.tell(|client, _, now| client.update(now));
    }

    /// Changes the parameters, and tells the server if the client is registered.
    ///
    /// Change the lifetime in the Server object, with [`with_objects`](Self::with_objects), and not
    /// here: the client takes it from there.
    ///
    /// # Panics
    ///
    /// In a method of an object of this client.
    pub fn change(&self, change: &Update) -> Result<(), RegistrationError> {
        self.tell(|client, _, now| client.change(change, now))
    }

    /// Does something with the objects, such as change them or look at them, and returns what that
    /// gives. If there are other instances or another lifetime afterwards, the server is told
    /// ([`lwm2m_client::Client::objects_changed`]). For values that the server may observe, call
    /// [`values_changed`](Self::values_changed) after it.
    ///
    /// # Panics
    ///
    /// When `action` calls a method of this client, and in a method of an object of it.
    pub fn with_objects<T>(&self, action: impl FnOnce(&mut O) -> T) -> T {
        self.tell(|client, objects, now| {
            let result = action(objects);
            client.objects_changed(objects, now);
            result
        })
    }

    /// Says that values at this path or below it may have changed, so that the server is notified
    /// if it observes them ([`lwm2m_client::Client::values_changed`]).
    ///
    /// # Panics
    ///
    /// In a method of an object of this client.
    pub fn values_changed(&self, path: Path) {
        self.tell(|client, objects, now| client.values_changed(path, objects, now));
    }

    /// Says that a bootstrap has changed the objects, which have these changes already, and gives whether
    /// this client can go on ([`lwm2m_client::Client::bootstrapped`]). It is for a device that
    /// bootstraps a copy of the objects while this client runs. They have to have the Security object.
    ///
    /// With [`AccountState::Renewed`] the connection has to be made again, to the server and with the
    /// credentials that are there now: end [`run`](Self::run), which closes it, and make a new client of
    /// what [`into_objects`](Self::into_objects) gives, which you tell to [`register`](Self::register).
    ///
    /// # Panics
    ///
    /// In a method of an object of this client.
    pub fn bootstrapped(&self, changes: &Changes) -> AccountState {
        self.tell(|client, objects, now| client.bootstrapped(changes, objects, now))
    }

    /// Sends values that the server did not ask for ([`lwm2m_client::Client::send_values`]).
    /// [`Event::Sent`] or [`Event::SendFailed`] says what came of it, and until then there is no
    /// other.
    ///
    /// # Panics
    ///
    /// In a method of an object of this client.
    pub fn send_values(&self, values: &[Node], format: DataFormat) -> Result<(), SendValuesError> {
        self.tell(|client, objects, now| client.send_values(values, format, objects, now))
    }

    /// Answers the request that an object took this ticket for
    /// ([`lwm2m_client::Request::later`]). Nothing is sent when the client does not wait for the
    /// answer any more.
    ///
    /// Change the objects as the answer says before this, with
    /// [`with_objects`](Self::with_objects).
    ///
    /// # Panics
    ///
    /// In a method of an object of this client.
    pub fn answer<T: Answer>(&self, ticket: Ticket<T>, result: Result<T, Error>) {
        self.tell(|client, objects, now| client.answer(ticket, result, objects, now));
    }

    /// Ends the registration. [`Event::Deregistered`] or [`Event::DeregisterFailed`] says when that
    /// is done, also when there was none. When the server does not answer that takes as long as all
    /// transmissions, at most 93 seconds by default. When it has not acknowledged a request before this
    /// one either, the De-register only goes out once that does not count any more, at most 247 seconds
    /// after it was first sent, and the 93 seconds begin then ([`lwm2m_client::Client::deregister`]). Go
    /// on with [`run`](Self::run) until then, or for as long as the device can: if the De-register has
    /// not gone out by then, the server has the registration until its lifetime ends.
    ///
    /// # Panics
    ///
    /// In a method of an object of this client.
    pub fn deregister(&self) {
        self.tell(|client, _, now| client.deregister(now));
    }

    /// Whether the server has accepted a Register, and nothing says it has ended.
    ///
    /// # Panics
    ///
    /// In a method of an object of this client.
    pub fn is_registered(&self) -> bool {
        self.state().client.is_registered()
    }

    /// Why there is no DTLS session with the server: the last one failed, or could not be made.
    /// `None` once there is one. [`Event::RegisterFailed`] and [`Event::RegistrationLost`] are when
    /// to look.
    ///
    /// # Panics
    ///
    /// In a method of an object of this client.
    #[cfg(feature = "dtls")]
    pub fn dtls_failure(&self) -> Option<DtlsFailure> {
        self.state().dtls_failure
    }

    /// Whether it has a session for the next handshake to go on with. It is for tests.
    #[cfg(feature = "dtls")]
    #[doc(hidden)]
    pub fn has_kept_session(&self) -> bool {
        self.state().last_session.is_there()
    }

    /// Ends the client, and gives back its objects. The server is not told, but the objects are of
    /// what does not come any more ([`lwm2m_client::Client::close`]).
    ///
    /// It is for a [`Bootstrap`](crate::Bootstrap), which changes them. Make a client for each
    /// server that there is then.
    pub fn into_objects(self) -> O {
        let mut state = self.state.into_inner();
        state.client.close(&mut state.objects);
        state.objects
    }

    /// Waits for what happens next. [`instant`] gives the times in it.
    ///
    /// 16 events wait for this. After that a new one takes the place of the oldest that is about a
    /// message of the server, as `Written`, `Executed`, `Created`, `Deleted`, `Observed`,
    /// `ObservationEnded`, `Notified` and `NotAnswered` are. So these never hide another event, such
    /// as that the registration is lost, but some of them can be missing, and nothing says so. What
    /// must not be missed the object itself has to note: it is called for each write, execute, create
    /// and delete.
    ///
    /// Only when none of the 16 is of these does a new one take the place of the oldest, or it is
    /// dropped if it is one of these itself. A server can cause `Updated`, `Disabled` and
    /// `Registered` too, with triggers and Disables. They are limited, but there can be more than 16
    /// in a short time, so take the events all the time.
    ///
    /// Any number of tasks may wait, and one of them gets each event.
    ///
    /// # Panics
    ///
    /// In a method of an object of this client.
    pub async fn next_event(&self) -> Event {
        poll_fn(|cx| self.state().waiting.poll_event(cx)).await
    }

    /// Waits until the device may sleep, and returns until when. `None` is for as long as it likes
    /// ([`lwm2m_client::Client::may_sleep`], which also says what Queue Mode is). Go on with
    /// [`run`](Self::run) until then.
    ///
    /// Turn off what you like, such as the radio, without waiting for anything else in between: a
    /// message may come, and then this would have to be asked again. The time of `embassy-time` has
    /// to go on meanwhile.
    ///
    /// When the device wakes, call [`update`](Self::update) before this again, also when the network
    /// is still to come back. It has the server send what waits, and without it the device may sleep
    /// again at once, with nothing sent. If the network does not come back, the Update and then a
    /// Register fail, each after some 93 seconds, and the device may sleep until the next attempt.
    /// To give up sooner, stop waiting for this, such as with `embassy_time::with_timeout`.
    ///
    /// A device with several servers has an [`Endpoint`](crate::Endpoint), or a client for each. With
    /// clients, wait for all of them, and then ask each again, as one that was done first may have
    /// something to do by now. Those that may sleep answer at once. Wake at the earliest time.
    ///
    /// ```no_run
    /// # use lwm2m_client::Objects;
    /// # use lwm2m_core::random::Random;
    /// # fn turn_radio(on: bool) {}
    /// use embassy_time::{Duration, Instant, Timer};
    ///
    /// # async fn example<O: Objects, R: Random>(client: &lwm2m_embassy::Client<O, R>) {
    /// loop {
    ///     let until = client.may_sleep().await;
    ///     turn_radio(false);
    ///     let longest = Instant::now() + Duration::from_secs(24 * 60 * 60);
    ///     Timer::at(until.unwrap_or(longest).min(longest)).await;
    ///     turn_radio(true);
    ///     client.update();
    /// }
    /// # }
    /// ```
    ///
    /// # Panics
    ///
    /// In a method of an object of this client.
    pub async fn may_sleep(&self) -> Option<Instant> {
        let ask = || {
            let state = self.state();
            // The client only hears of a new session once it is there.
            let sleep = state.client.may_sleep().filter(|_| !state.is_connecting);
            (sleep, state.waiting.turn)
        };
        until_sleep(ask, |turn, cx| self.state().waiting.poll_turn(turn, cx)).await
    }
}

/// Waits until `ask` says that the device may sleep, and returns until when. `ask` also gives the
/// turn, and `poll_turn` waits for another.
pub(crate) async fn until_sleep(
    ask: impl Fn() -> (Option<Sleep>, u32),
    poll_turn: impl Fn(u32, &mut Context<'_>) -> Poll<()>,
) -> Option<Instant> {
    loop {
        let (sleep, turn) = ask();
        // What is due by now is for `run` to do first.
        let sleep = sleep.filter(|sleep| sleep.until.is_none_or(|until| until > now()));
        if let Some(sleep) = sleep.filter(|sleep| sleep.from <= now()) {
            return sleep.until.map(instant);
        }
        let another_turn = poll_fn(|cx| poll_turn(turn, cx));
        select(until(sleep.map(|sleep| sleep.from)), another_turn).await;
    }
}

pub(crate) async fn until(time: Option<Duration>) {
    match time {
        Some(time) => Timer::at(instant(time)).await,
        None => pending().await,
    }
}

/// The address the device reaches the server from, if the network is up.
pub(crate) fn own_address(stack: &Stack<'_>, server: &IpEndpoint) -> Option<IpAddress> {
    if !stack.is_link_up() {
        return None;
    }
    match server.addr {
        #[cfg(feature = "proto-ipv4")]
        IpAddress::Ipv4(_) => {
            let config = stack.config_v4()?;
            Some(config.address.address().into())
        }
        #[cfg(feature = "proto-ipv6")]
        IpAddress::Ipv6(_) => {
            let config = stack.config_v6()?;
            Some(config.address.address().into())
        }
        // Something else may turn on the protocol in embassy-net, and not here.
        #[allow(unreachable_patterns)]
        _ => None,
    }
}

/// Waits until [`own_address`] is not this one.
pub(crate) async fn until_changed(
    stack: &Stack<'_>,
    server: &IpEndpoint,
    address: Option<IpAddress>,
) {
    until_network(stack, || own_address(stack, server) != address).await;
}

/// Waits until this is so, which only depends on the link and the configuration of the stack.
pub(crate) async fn until_network(stack: &Stack<'_>, is_so: impl Fn() -> bool) {
    poll_fn(|cx| {
        if is_so() {
            return Poll::Ready(());
        }
        // The stack wakes who waits for one change at each, and has no way to wait for any.
        if stack.is_link_up() {
            pin!(stack.wait_link_down()).poll(cx)
        } else {
            pin!(stack.wait_link_up()).poll(cx)
        }
    })
    .await;
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;

    fn taken(waiting: &mut Waiting<Event>) -> Vec<Event> {
        waiting.events.drain(..).collect()
    }

    #[test]
    fn a_flood_of_requests_leaves_the_events_about_the_registration() {
        let mut waiting = Waiting::new();
        let executed = |number| Event::Executed(Path::Resource(3, 0, number));
        waiting.push(Event::Registered);
        for number in 0..1000 {
            waiting.push(executed(number));
            if number == 500 {
                waiting.push(Event::Updated);
            }
        }
        waiting.push(Event::Deregistered);
        // The order stays, and of the flood the last are there.
        let mut expected = vec![Event::Registered, Event::Updated];
        expected.extend((987..1000).map(executed));
        expected.push(Event::Deregistered);
        assert_eq!(taken(&mut waiting), expected);
    }

    #[test]
    fn without_a_flood_the_newest_events_are_there() {
        let mut waiting = Waiting::new();
        waiting.push(Event::Registered);
        for _ in 0..EVENT_CAPACITY {
            waiting.push(Event::Updated);
        }
        waiting.push(Event::Written(Path::Object(3)));
        assert_eq!(taken(&mut waiting), vec![Event::Updated; EVENT_CAPACITY]);
    }
}
