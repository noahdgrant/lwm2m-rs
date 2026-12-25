use alloc::{borrow::ToOwned, collections::VecDeque, vec::Vec};
use core::{fmt, mem, time::Duration};

use lwm2m_core::{
    coap::{
        CoapOption, ContentFormat, MessageClass, MessageType, Packet, RequestType, ResponseType,
    },
    exchange::{self, Exchanges, SendError},
    links::{ObjectId, ObjectLinks},
    random::Random,
    registration::{ParameterError, REGISTER_PATH, Register, Update},
};

/// The objects a client must not list (LwM2M Core 1.1, section 6.2.1): Security and OSCORE.
const UNLISTED_OBJECTS: [u16; 2] = [0, 21];

/// The longest location that is kept, in bytes. It goes in each Update.
const MAX_LOCATION: usize = 512;

/// The longest a Uri-Path option may be, which each segment of it goes in (RFC 7252, section
/// 5.10).
const MAX_SEGMENT: usize = 255;

const TOKEN_LENGTH: usize = 8;

/// How a client behaves. The default has the values the specifications give: start from it, and
/// set the fields that differ.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Config {
    /// How CoAP messages are sent.
    pub exchange: exchange::Params,
    /// When to try again to register.
    pub retry: Retry,
}

/// When to try again after a Register fails (LwM2M Core 1.1, section 6.2.1.1). These are
/// resources of the Server object. Start from the default, and set the fields that differ.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Retry {
    /// How many attempts a sequence has (Communication Retry Count, resource 17). There is
    /// always one.
    pub count: u32,
    /// How long after the first attempt fails the second is. It doubles with each attempt of
    /// the sequence (Communication Retry Timer, resource 18).
    pub timer: Duration,
    /// How long after a sequence fails the next one is (Communication Sequence Delay Timer,
    /// resource 19). With the resource's greatest value there is no next one: set
    /// `sequence_count` to 1 for that.
    pub sequence_delay: Duration,
    /// How many sequences there are before the client gives up (Communication Sequence Retry
    /// Count, resource 20). There is always one.
    pub sequence_count: u32,
}

impl Default for Retry {
    /// The specification's: one sequence of 5 attempts, the second 1 minute after the first
    /// fails, and 24 hours between sequences. It gives up within about half an hour, for the
    /// device to bootstrap again. A device that does not should set more sequences.
    fn default() -> Self {
        Self {
            count: 5,
            timer: Duration::from_secs(60),
            sequence_delay: Duration::from_secs(24 * 60 * 60),
            sequence_count: 1,
        }
    }
}

/// What happened.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub enum Event {
    /// The server accepted a Register. If the client was registered before, that registration
    /// is over, and with it what the server observed.
    Registered,
    /// The server accepted an Update.
    Updated,
    /// A Register failed.
    RegisterFailed {
        /// Why.
        failure: Failure,
        /// When the client tries again. `None` when it gave up: it does nothing until
        /// [`Client::register`] is called.
        retry_at: Option<Duration>,
    },
    /// An Update failed, or was too late. The client is registering again. What the server
    /// observed, it no longer does.
    RegistrationLost(Failure),
    /// The client is not registered any more, as [`Client::deregister`] asked.
    Deregistered,
    /// A De-register failed. The client is done with the server, which may keep the
    /// registration until its lifetime ends.
    DeregisterFailed(Failure),
    /// The server asks for something. Answer with [`Client::respond`].
    Request(Request),
}

/// A request from the server.
#[derive(Clone, Debug, PartialEq)]
pub struct Request {
    packet: Packet,
    /// The connection it came on.
    connection: u32,
}

impl Request {
    /// The CoAP message.
    pub fn packet(&self) -> &Packet {
        &self.packet
    }
}

/// Why a Register, an Update or a De-register failed.
#[derive(Clone, Copy, Debug, PartialEq)]
#[non_exhaustive]
pub enum Failure {
    /// The server answered with this code.
    Refused(MessageClass),
    /// The server did not answer.
    TimedOut,
    /// The server rejected the message with a reset.
    Reset,
    /// The server accepted a Register, but gave no location for it, or too long a one.
    Location,
    /// The lifetime ended before an Update was sent.
    Expired,
    /// The connection to the server ended.
    Disconnected,
    /// The message could not be sent.
    NotSent(SendError),
}

/// The registration cannot be sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RegistrationError {
    /// A parameter is wrong.
    Parameter(ParameterError),
    /// It does not fit in a datagram.
    TooLarge,
}

impl From<ParameterError> for RegistrationError {
    fn from(error: ParameterError) -> Self {
        Self::Parameter(error)
    }
}

impl fmt::Display for RegistrationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Parameter(error) => error.fmt(f),
            Self::TooLarge => f.write_str("too large for a datagram"),
        }
    }
}

impl core::error::Error for RegistrationError {}

/// What a Register tells the server.
#[derive(Clone, PartialEq)]
struct Registration {
    parameters: Register,
    objects: ObjectLinks,
}

enum State {
    /// Not registered, and not trying to be.
    Idle,
    /// A Register failed, and the next is at this time.
    Retrying(Duration),
    /// A Register is pending.
    Registering {
        /// Whether to deregister once it is answered, and until when to try that.
        leaving: Option<Duration>,
    },
    /// Registered. An Update may be pending.
    Registered(Registered),
    /// A De-register is pending.
    Deregistering {
        /// Of the registration at this location.
        location: Vec<Vec<u8>>,
        /// When to give up on it.
        until: Duration,
    },
}

struct Registered {
    /// The Location-Path options of the server's answer.
    location: Vec<Vec<u8>>,
    /// What the server knows.
    known: Registration,
    /// When the next Update is due, and when the lifetime ends, if it does.
    due: Option<(Duration, Duration)>,
    /// Whether an Update is wanted that need not change anything.
    refresh: bool,
}

/// The request that waits for the server's response. There is one at a time.
struct Pending {
    token: Vec<u8>,
    message_id: u16,
    sent: Duration,
    /// When to give up on the response, once the server has acknowledged the request. Until
    /// then the message layer gives up on it.
    respond_by: Option<Duration>,
    /// What the server knows once it accepts.
    registration: Registration,
}

/// A client's registration with one server.
///
/// It is a state machine. The caller gives it each datagram from the server and the time, and
/// after each call takes what it has to give until there is no more:
///
/// - [`poll_transmit`](Self::poll_transmit), the datagrams to send,
/// - [`poll_event`](Self::poll_event), what happened,
/// - [`poll_timeout`](Self::poll_timeout), when to call
///   [`handle_timeout`](Self::handle_timeout).
///
/// The time is how long it has been since any moment the caller picks, and never goes back. It
/// has to go on while the device sleeps.
///
/// Once [`register`](Self::register) is called, the client sends each Update in time, and
/// registers again when it has to.
pub struct Client<R> {
    exchanges: Exchanges,
    exchange_params: exchange::Params,
    /// Counts the connections, to tell the requests of an earlier one.
    connection: u32,
    random: R,
    retry: Retry,
    /// How long to wait for a response once the request is acknowledged, and how long before
    /// the lifetime ends an Update is sent.
    patience: Duration,
    /// What the server should know.
    wanted: Registration,
    state: State,
    pending: Option<Pending>,
    /// Of the current sequence, from 1.
    attempt: u32,
    /// From 1.
    sequence: u32,
    events: VecDeque<Event>,
}

impl<R: Random> Client<R> {
    /// A client that is not registered yet.
    ///
    /// `objects` should have the Server object (1) and the Device object (3), which the
    /// specification requires. The Security object (0) and the OSCORE object (21), which it
    /// forbids, are left out.
    pub fn new(
        parameters: Register,
        objects: ObjectLinks,
        config: Config,
        mut random: R,
    ) -> Result<Self, RegistrationError> {
        let wanted = Registration {
            parameters,
            objects: listed(objects),
        };
        wanted.check()?;
        Ok(Self {
            exchanges: new_exchanges(config.exchange, &mut random),
            exchange_params: config.exchange,
            connection: 0,
            random,
            retry: config.retry,
            patience: config.exchange.max_transmit_wait(),
            wanted,
            state: State::Idle,
            pending: None,
            attempt: 1,
            sequence: 1,
            events: VecDeque::new(),
        })
    }

    /// Registers now, whatever the client was doing, and starts over the count of attempts.
    ///
    /// When the connection to the server is a new one, call [`reconnected`](Self::reconnected).
    pub fn register(&mut self, now: Duration) {
        self.drop_pending();
        self.attempt = 1;
        self.sequence = 1;
        self.send_register(None, now);
    }

    /// Tells the client that its connection to the server has ended, before there is a new one:
    /// call [`reconnected`](Self::reconnected) then.
    ///
    /// What waits for an answer fails with [`Failure::Disconnected`]. A Register counts as an
    /// attempt, so a server that ends each connection is tried less and less often. A client that
    /// was registered has to register again on the next connection, and does so now. As in
    /// [`reconnected`](Self::reconnected), messages of the old connection are dropped.
    pub fn disconnected(&mut self, now: Duration) {
        self.drop_connection();
        match &self.state {
            State::Idle | State::Retrying(_) => {}
            State::Registering { leaving } => {
                let leaving = leaving.is_some();
                self.register_failed(Failure::Disconnected, leaving, now);
            }
            State::Registered(_) => self.registration_lost(Failure::Disconnected, now),
            State::Deregistering { .. } => {
                self.state = State::Idle;
                let failed = Event::DeregisterFailed(Failure::Disconnected);
                self.events.push_back(failed);
            }
        }
    }

    /// Tells the client that its connection to the server is a new one: there is a new security
    /// context, or without security the client's address changed.
    ///
    /// A client that was registered registers again, as it has to (LwM2M Transport 1.1, section
    /// 6.4.3). A Register or a De-register with no answer yet is sent again. One that failed is
    /// tried again when it would have been, so reconnecting for each attempt does not make them
    /// more frequent. A client that is doing nothing goes on doing nothing.
    ///
    /// Messages belong to the connection they were sent on (RFC 7252, section 9.1). Those not
    /// sent yet are dropped, as are the server's requests: there is no event for one not yet
    /// polled, and answering one does nothing.
    pub fn reconnected(&mut self, now: Duration) {
        self.drop_connection();
        match &mut self.state {
            State::Idle | State::Retrying(_) => {}
            State::Registering { leaving } => {
                let leaving = *leaving;
                self.send_register(leaving, now);
            }
            State::Registered(_) => self.register(now),
            State::Deregistering { location, until } => {
                let (location, until) = (mem::take(location), *until);
                self.send_deregister(location, until, now);
            }
        }
    }

    /// Sends an Update even if nothing changed, such as when the server executes the
    /// Registration Update Trigger. Does nothing when the client is not registered.
    pub fn update(&mut self, now: Duration) {
        if let State::Registered(registered) = &mut self.state {
            registered.refresh = true;
        }
        self.update_if_needed(now);
    }

    /// Changes the parameters, and tells the server if the client is registered. That takes a new Register when
    /// [`Register::update_to`] has no Update for it.
    pub fn change(&mut self, change: &Update, now: Duration) -> Result<(), RegistrationError> {
        let mut wanted = self.wanted.clone();
        wanted.parameters.apply(change);
        self.want(wanted, now)
    }

    /// Replaces the objects, as in [`new`](Self::new), and tells the server if the client is
    /// registered.
    pub fn set_objects(
        &mut self,
        objects: ObjectLinks,
        now: Duration,
    ) -> Result<(), RegistrationError> {
        let mut wanted = self.wanted.clone();
        wanted.objects = listed(objects);
        self.want(wanted, now)
    }

    /// Ends the registration. [`Event::Deregistered`] or [`Event::DeregisterFailed`] says when
    /// that is done, also when there was none. If the server does not answer, that is at most
    /// [`max_transmit_wait`](exchange::Params::max_transmit_wait) from now, whatever happens to
    /// the connection. A [`register`](Self::register) before then calls
    /// it off, and there is neither.
    pub fn deregister(&mut self, now: Duration) {
        let until = now.saturating_add(self.patience);
        match &mut self.state {
            State::Idle | State::Retrying(_) => {
                self.state = State::Idle;
                self.events.push_back(Event::Deregistered);
            }
            State::Registering { leaving } => {
                leaving.get_or_insert(until);
            }
            State::Registered(registered) => {
                let location = mem::take(&mut registered.location);
                self.drop_pending();
                self.send_deregister(location, until, now);
            }
            State::Deregistering { .. } => {}
        }
    }

    /// Whether the server has accepted a Register, and nothing says it has ended.
    pub fn is_registered(&self) -> bool {
        matches!(self.state, State::Registered(_))
    }

    /// Answers an [`Event::Request`], with its token.
    ///
    /// The answer to a request from before [`reconnected`](Self::reconnected) is dropped, as the
    /// server could not match it.
    pub fn respond(&mut self, request: &Request, response: Packet) -> Result<(), SendError> {
        if request.connection != self.connection {
            return Ok(());
        }
        self.exchanges.respond(&request.packet, response)?;
        Ok(())
    }

    /// Tells the server its request arrived, when the response will take a while, so that it
    /// does not send the request again.
    pub fn acknowledge(&mut self, request: &Request) {
        if request.connection == self.connection {
            self.exchanges.acknowledge(&request.packet);
        }
    }

    /// Takes a datagram from the server.
    pub fn receive(&mut self, datagram: &[u8], now: Duration) {
        self.exchanges.receive(datagram, now);
        self.handle_exchanges(now);
        self.update_if_needed(now);
    }

    /// Does what is due.
    pub fn handle_timeout(&mut self, now: Duration) {
        self.exchanges.handle_timeout(now);
        self.handle_exchanges(now);
        let respond_by = self.pending.as_ref().and_then(|pending| pending.respond_by);
        if respond_by.is_some_and(|at| at <= now)
            && let Some(pending) = self.drop_pending()
        {
            self.finish(pending, Err(Failure::TimedOut), now);
        }
        if self.leave_by().is_some_and(|at| at <= now) {
            self.drop_pending();
            self.state = State::Idle;
            let failed = Event::DeregisterFailed(Failure::TimedOut);
            self.events.push_back(failed);
        }
        if matches!(self.state, State::Retrying(at) if at <= now) {
            self.send_register(None, now);
        }
        self.update_if_needed(now);
    }

    /// When to call [`handle_timeout`](Self::handle_timeout), if nothing happens before.
    pub fn poll_timeout(&self) -> Option<Duration> {
        let own = match (&self.pending, &self.state) {
            (Some(pending), _) => pending.respond_by,
            (None, State::Retrying(at)) => Some(*at),
            (None, State::Registered(registered)) => registered.due.map(|(update_at, _)| update_at),
            (None, _) => None,
        };
        [own, self.leave_by(), self.exchanges.poll_timeout()]
            .into_iter()
            .flatten()
            .min()
    }

    /// The next datagram to send now.
    pub fn poll_transmit(&mut self, now: Duration) -> Option<Vec<u8>> {
        self.exchanges.poll_transmit(now)
    }

    /// What happened next.
    pub fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    fn want(&mut self, wanted: Registration, now: Duration) -> Result<(), RegistrationError> {
        wanted.check()?;
        self.wanted = wanted;
        self.update_if_needed(now);
        Ok(())
    }

    fn handle_exchanges(&mut self, now: Duration) {
        while let Some(event) = self.exchanges.poll_event() {
            let has_id = |id| move |pending: &mut Pending| pending.message_id == id;
            let (pending, result) = match &event {
                exchange::Event::Request(request) => {
                    self.handle_request(request);
                    continue;
                }
                exchange::Event::Acknowledged(id) => {
                    if let Some(pending) = self.pending.as_mut().filter(|p| p.message_id == *id) {
                        pending.respond_by = Some(now.saturating_add(self.patience));
                    }
                    continue;
                }
                exchange::Event::Response(response) => {
                    let answers = |pending: &mut Pending| pending.token == response.get_token();
                    (self.pending.take_if(answers), Ok(response))
                }
                exchange::Event::Rejected(id) => {
                    (self.pending.take_if(has_id(*id)), Err(Failure::Reset))
                }
                exchange::Event::TimedOut(id) => {
                    (self.pending.take_if(has_id(*id)), Err(Failure::TimedOut))
                }
                _ => continue,
            };
            if let Some(pending) = pending {
                self.finish(pending, result, now);
            }
        }
    }

    /// Until the server has answered the Register, its requests have to be ignored (LwM2M Core
    /// 1.1, section 6.3). One that overtook the answer is sent again.
    fn handle_request(&mut self, request: &Packet) {
        match self.state {
            State::Registered(_) | State::Deregistering { .. } => {
                self.events.push_back(Event::Request(Request {
                    packet: request.clone(),
                    connection: self.connection,
                }));
            }
            State::Idle | State::Retrying(_) | State::Registering { .. } => {
                self.exchanges.ignore(request);
            }
        }
    }

    /// Takes the end of the request that was pending.
    fn finish(&mut self, pending: Pending, result: Result<&Packet, Failure>, now: Duration) {
        let expect = |expected| {
            result.and_then(|response| {
                let code = response.header.code;
                (code == MessageClass::Response(expected))
                    .then_some(response)
                    .ok_or(Failure::Refused(code))
            })
        };
        match &mut self.state {
            State::Registering { leaving } => {
                let leaving = *leaving;
                match expect(ResponseType::Created).and_then(location) {
                    Ok(location) => {
                        if let Some(until) = leaving {
                            return self.send_deregister(location, until, now);
                        }
                        self.state = State::Registered(Registered {
                            location,
                            due: due(&pending, self.patience, now),
                            known: pending.registration,
                            refresh: false,
                        });
                        self.events.push_back(Event::Registered);
                    }
                    Err(failure) => self.register_failed(failure, leaving.is_some(), now),
                }
            }
            State::Registered(registered) => match expect(ResponseType::Changed) {
                Ok(_) => {
                    registered.due = due(&pending, self.patience, now);
                    registered.known = pending.registration;
                    self.events.push_back(Event::Updated);
                }
                Err(failure) => self.registration_lost(failure, now),
            },
            State::Deregistering { .. } => {
                self.state = State::Idle;
                self.events.push_back(match expect(ResponseType::Deleted) {
                    // The server has no registration to end.
                    Ok(_)
                    | Err(Failure::Refused(MessageClass::Response(ResponseType::NotFound))) => {
                        Event::Deregistered
                    }
                    Err(failure) => Event::DeregisterFailed(failure),
                });
            }
            State::Idle | State::Retrying(_) => {}
        }
    }

    fn registration_lost(&mut self, failure: Failure, now: Duration) {
        self.events.push_back(Event::RegistrationLost(failure));
        self.register(now);
    }

    fn register_failed(&mut self, failure: Failure, leaving: bool, now: Duration) {
        if leaving {
            self.state = State::Idle;
            self.events.push_back(match failure {
                // With an error code, of class 4 or 5, there is no registration to end.
                Failure::Refused(code) if u8::from(code) >= 4 << 5 => Event::Deregistered,
                _ => Event::DeregisterFailed(failure),
            });
            return;
        }
        let delay = if self.attempt < self.retry.count {
            let doublings = 1u32.checked_shl(self.attempt - 1).unwrap_or(u32::MAX);
            self.attempt += 1;
            Some(self.retry.timer.saturating_mul(doublings))
        } else if self.sequence < self.retry.sequence_count {
            self.attempt = 1;
            self.sequence += 1;
            Some(self.retry.sequence_delay)
        } else {
            None
        };
        let retry_at = delay.map(|delay| now.saturating_add(delay));
        self.state = retry_at.map_or(State::Idle, State::Retrying);
        let failed = Event::RegisterFailed { failure, retry_at };
        self.events.push_back(failed);
    }

    /// Sends an Update when one is due or something changed. While one is pending it waits.
    fn update_if_needed(&mut self, now: Duration) {
        let State::Registered(registered) = &mut self.state else {
            return;
        };
        if self.pending.is_some() {
            return;
        }
        let reached = |at: Option<Duration>| at.is_some_and(|at| at <= now);
        // An Update is not sufficient then (LwM2M Core 1.1, section 6.2).
        if reached(registered.due.map(|(_, expires)| expires)) {
            return self.registration_lost(Failure::Expired, now);
        }
        let due = reached(registered.due.map(|(update_at, _)| update_at));
        if !due && !registered.refresh && registered.known == self.wanted {
            return;
        }
        registered.refresh = false;
        let Some(request) = registered.update_request(&self.wanted) else {
            return self.register(now);
        };
        if let Err(error) = self.send(request, now) {
            self.registration_lost(Failure::NotSent(error), now);
        }
    }

    fn send_register(&mut self, leaving: Option<Duration>, now: Duration) {
        self.state = State::Registering { leaving };
        let sent = match self.wanted.register_request() {
            Ok(request) => self.send(request, now),
            // `wanted` was checked.
            Err(_) => Err(SendError::Kind),
        };
        if let Err(error) = sent {
            self.register_failed(Failure::NotSent(error), leaving.is_some(), now);
        }
    }

    fn send_deregister(&mut self, location: Vec<Vec<u8>>, until: Duration, now: Duration) {
        let request = request(RequestType::Delete, &location);
        self.state = State::Deregistering { location, until };
        if let Err(error) = self.send(request, now) {
            self.state = State::Idle;
            let failure = Failure::NotSent(error);
            self.events.push_back(Event::DeregisterFailed(failure));
        }
    }

    /// Sends the request that is pending from then on.
    fn send(&mut self, mut request: Packet, now: Duration) -> Result<(), SendError> {
        let mut token = [0; TOKEN_LENGTH];
        self.random.fill(&mut token);
        request.set_token(token.to_vec());
        let message_id = self.exchanges.send(request)?;
        self.pending = Some(Pending {
            token: token.to_vec(),
            message_id,
            sent: now,
            respond_by: None,
            registration: self.wanted.clone(),
        });
        Ok(())
    }

    /// Until when to try to deregister, if the client does.
    fn leave_by(&self) -> Option<Duration> {
        match &self.state {
            State::Registering { leaving } => *leaving,
            State::Deregistering { until, .. } => Some(*until),
            _ => None,
        }
    }

    /// Forgets the messages of the connection there was.
    fn drop_connection(&mut self) {
        self.exchanges = new_exchanges(self.exchange_params, &mut self.random);
        self.connection = self.connection.wrapping_add(1);
        self.pending = None;
        self.events
            .retain(|event| !matches!(event, Event::Request(_)));
    }

    fn drop_pending(&mut self) -> Option<Pending> {
        let pending = self.pending.take()?;
        self.exchanges.forget(&pending.token);
        Some(pending)
    }
}

impl Registration {
    fn register_request(&self) -> Result<Packet, ParameterError> {
        let mut request = request(RequestType::Post, &[REGISTER_PATH.as_bytes().to_owned()]);
        self.parameters.write(&mut request)?;
        set_objects(&mut request, &self.objects);
        Ok(request)
    }

    /// Whether a Register can be sent.
    fn check(&self) -> Result<(), RegistrationError> {
        let mut request = self.register_request()?;
        request.set_token([0; TOKEN_LENGTH].to_vec());
        match request.to_bytes() {
            Ok(_) => Ok(()),
            Err(_) => Err(RegistrationError::TooLarge),
        }
    }
}

impl Registered {
    /// The Update that turns what the server knows into `wanted`, if one can say it.
    fn update_request(&self, wanted: &Registration) -> Option<Packet> {
        let mut request = request(RequestType::Post, &self.location);
        let update = self.known.parameters.update_to(&wanted.parameters)?;
        update.write(&mut request, wanted.parameters.version).ok()?;
        if wanted.objects != self.known.objects {
            set_objects(&mut request, &wanted.objects);
        }
        Some(request)
    }
}

/// When the Update after a request that is accepted `now` is due, and when the lifetime has
/// certainly ended.
///
/// The server counts from when the request arrived, which is after it was sent and before now.
/// The Update counts on the first, and leaves time for all its transmissions. It leaves more in
/// a long lifetime, for a clock that is up to 1% slow, and in a short one no more than half.
fn due(accepted: &Pending, transmissions: Duration, now: Duration) -> Option<(Duration, Duration)> {
    let seconds = accepted.registration.parameters.lifetime;
    if seconds == 0 {
        return None;
    }
    let lifetime = Duration::from_secs(seconds.into());
    let margin = transmissions.max(lifetime / 100).min(lifetime / 2);
    let update_at = accepted.sent.saturating_add(lifetime - margin);
    Some((update_at, now.saturating_add(lifetime)))
}

fn new_exchanges(params: exchange::Params, random: &mut impl Random) -> Exchanges {
    let mut seed = [0; 4];
    random.fill(&mut seed);
    Exchanges::new(params, u32::from_ne_bytes(seed))
}

/// The location a server gave in its answer to a Register.
fn location(created: &Packet) -> Result<Vec<Vec<u8>>, Failure> {
    let segments = created
        .get_option(CoapOption::LocationPath)
        .ok_or(Failure::Location)?;
    let length: usize = segments.iter().map(Vec::len).sum();
    let too_long = segments.iter().any(|segment| segment.len() > MAX_SEGMENT);
    if too_long || length.saturating_add(segments.len()) > MAX_LOCATION {
        return Err(Failure::Location);
    }
    Ok(segments.iter().cloned().collect())
}

/// The objects without those that must not be listed.
fn listed(mut objects: ObjectLinks) -> ObjectLinks {
    objects.objects.retain(|link| {
        let (ObjectId::Object(object) | ObjectId::Instance(object, _)) = link.id;
        !UNLISTED_OBJECTS.contains(&object)
    });
    objects
}

/// A confirmable request, as all of this interface are (LwM2M Transport 1.1, section 6.4).
fn request(method: RequestType, path: &[Vec<u8>]) -> Packet {
    let mut request = Packet::new();
    request.header.set_type(MessageType::Confirmable);
    request.header.code = MessageClass::Request(method);
    for segment in path {
        request.add_option(CoapOption::UriPath, segment.clone());
    }
    request
}

fn set_objects(request: &mut Packet, objects: &ObjectLinks) {
    request.set_content_format(ContentFormat::ApplicationLinkFormat);
    request.payload = alloc::format!("{objects}").into_bytes();
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{format, string::String, vec};
    use lwm2m_core::registration::ProtocolVersion;

    const START: Duration = Duration::from_secs(1000);
    const OBJECTS: &str = "</1/0>,</3/0>";
    const EMPTY_ACK: u8 = 0x60;
    const RESET: u8 = 0x70;

    type TestClient = Client<fn(&mut [u8])>;

    fn seconds(seconds: u64) -> Duration {
        Duration::from_secs(seconds)
    }

    fn client_with(parameters: Register, config: Config) -> TestClient {
        // Not random, but different for each token of a test.
        fn count(bytes: &mut [u8]) {
            use core::sync::atomic::{AtomicU32, Ordering};
            static NEXT: AtomicU32 = AtomicU32::new(1);
            let next = NEXT.fetch_add(1, Ordering::Relaxed).to_be_bytes();
            bytes[..4].copy_from_slice(&next);
        }
        let objects = OBJECTS.parse().unwrap();
        Client::new(parameters, objects, config, count as fn(&mut [u8])).unwrap()
    }

    fn client(lifetime: u32) -> TestClient {
        client_with(Register::new("dev", lifetime), Config::default())
    }

    /// The only datagram the client sends now.
    fn sent(client: &mut TestClient, now: Duration) -> Packet {
        let datagram = client.poll_transmit(now).expect("a datagram");
        assert_eq!(client.poll_transmit(now), None);
        Packet::from_bytes(&datagram).unwrap()
    }

    fn events(client: &mut TestClient) -> Vec<Event> {
        core::iter::from_fn(|| client.poll_event()).collect()
    }

    /// Answers `request` in its acknowledgement.
    fn answer(client: &mut TestClient, request: &Packet, code: ResponseType, now: Duration) {
        let mut response = Packet::new();
        response.header.set_type(MessageType::Acknowledgement);
        response.header.message_id = request.header.message_id;
        response.header.code = MessageClass::Response(code);
        response.set_token(request.get_token().to_vec());
        if code == ResponseType::Created {
            for segment in ["rd", "5a3f"] {
                response.add_option(CoapOption::LocationPath, segment.into());
            }
        }
        client.receive(&response.to_bytes().unwrap(), now);
    }

    fn header(kind: u8, request: &Packet) -> [u8; 4] {
        let [high, low] = request.header.message_id.to_be_bytes();
        [kind, 0, high, low]
    }

    /// The method, the path, the query and the payload, as in `POST /rd?ep=dev </1/0>`.
    fn text(request: &Packet) -> String {
        let join = |option, separator: &str| {
            let values = request.get_option(option).into_iter().flatten();
            let values: Vec<_> = values
                .map(|value| core::str::from_utf8(value).unwrap())
                .collect();
            values.join(separator)
        };
        assert_eq!(request.header.get_type(), MessageType::Confirmable);
        let method = match request.header.code {
            MessageClass::Request(RequestType::Post) => "POST",
            MessageClass::Request(RequestType::Delete) => "DELETE",
            _ => "?",
        };
        let format = match request.get_content_format() {
            Some(ContentFormat::ApplicationLinkFormat) => " ",
            None => "",
            _ => " ?",
        };
        format!(
            "{method} /{}?{}{format}{}",
            join(CoapOption::UriPath, "/"),
            join(CoapOption::UriQuery, "&"),
            core::str::from_utf8(&request.payload).unwrap()
        )
    }

    fn registered(lifetime: u32) -> TestClient {
        let mut client = client(lifetime);
        client.register(START);
        let request = sent(&mut client, START);
        answer(&mut client, &request, ResponseType::Created, START);
        assert_eq!(events(&mut client), [Event::Registered]);
        client
    }

    /// Calls the client each time it asks to be, until it has an event.
    fn run(client: &mut TestClient, mut now: Duration) -> (Duration, Vec<Event>) {
        loop {
            let events = events(client);
            if !events.is_empty() {
                return (now, events);
            }
            while client.poll_transmit(now).is_some() {}
            let next = client.poll_timeout().expect("something to wait for");
            assert!(next > now, "it asks to be called again at once");
            now = next;
            client.handle_timeout(now);
        }
    }

    fn update(lifetime: Option<u32>, queue_mode: Option<bool>) -> Update {
        let mut update = Update::default();
        update.lifetime = lifetime;
        update.queue_mode = queue_mode;
        update
    }

    #[test]
    fn it_registers_and_updates_at_the_location_it_is_given() {
        let mut client = client(300);
        assert_eq!(client.poll_timeout(), None);
        client.register(START);
        let request = sent(&mut client, START);
        assert_eq!(
            text(&request),
            "POST /rd?ep=dev&lt=300&lwm2m=1.1&b=U </1/0>,</3/0>"
        );
        assert!(!client.is_registered());
        answer(
            &mut client,
            &request,
            ResponseType::Created,
            START + seconds(5),
        );
        assert_eq!(events(&mut client), [Event::Registered]);
        assert!(client.is_registered());

        // From when the Register was sent, less the 93 seconds an Update can take.
        let due = START + seconds(300 - 93);
        assert_eq!(client.poll_timeout(), Some(due));
        client.handle_timeout(due - Duration::from_nanos(1));
        assert_eq!(client.poll_transmit(due), None);
        client.handle_timeout(due);
        let request = sent(&mut client, due);
        assert_eq!(text(&request), "POST /rd/5a3f?");
        answer(
            &mut client,
            &request,
            ResponseType::Changed,
            due + seconds(9),
        );
        assert_eq!(events(&mut client), [Event::Updated]);
        assert_eq!(client.poll_timeout(), Some(due + seconds(300 - 93)));
    }

    #[test]
    fn an_update_leaves_time_whatever_the_lifetime_is() {
        for (lifetime, due) in [
            (1, Some(Duration::from_millis(500))),
            (60, Some(seconds(30))),
            (86_400, Some(seconds(86_400 - 864))),
            (u32::MAX, Some(seconds(u64::from(u32::MAX)) * 99 / 100)),
            (0, None),
        ] {
            let near = |at: Duration| at.abs_diff(START + due.unwrap()) < seconds(1);
            let at = registered(lifetime).poll_timeout();
            assert_eq!(at.is_some(), due.is_some(), "{lifetime}");
            assert!(at.is_none_or(near), "{lifetime}: {at:?}");
        }
    }

    #[test]
    fn a_change_is_sent_at_once_and_alone() {
        let mut client = registered(300);
        client.change(&update(Some(60), None), START).unwrap();
        let request = sent(&mut client, START);
        assert_eq!(text(&request), "POST /rd/5a3f?lt=60");
        // This one waits for the answer to the first.
        let objects = "</1/0>,</3/0>,</5/0>";
        client.set_objects(objects.parse().unwrap(), START).unwrap();
        assert_eq!(client.poll_transmit(START), None);
        answer(&mut client, &request, ResponseType::Changed, START);
        let request = sent(&mut client, START);
        assert_eq!(text(&request), format!("POST /rd/5a3f? {objects}"));
        answer(&mut client, &request, ResponseType::Changed, START);
        assert_eq!(events(&mut client), [Event::Updated, Event::Updated]);

        client.change(&update(Some(60), None), START).unwrap();
        assert_eq!(client.poll_transmit(START), None);
        assert_eq!(client.poll_timeout(), Some(START + seconds(30)));
    }

    #[test]
    fn a_change_while_registering_is_sent_after_it() {
        let mut client = client(300);
        client.change(&update(Some(200), None), START).unwrap();
        client.register(START);
        let request = sent(&mut client, START);
        assert!(text(&request).contains("lt=200"));
        client.change(&update(Some(60), None), START).unwrap();
        assert_eq!(client.poll_transmit(START), None);
        answer(&mut client, &request, ResponseType::Created, START);
        assert_eq!(text(&sent(&mut client, START)), "POST /rd/5a3f?lt=60");
    }

    #[test]
    fn what_an_update_cannot_say_registers_again() {
        let mut client = registered(300);
        client.change(&update(None, Some(true)), START).unwrap();
        let request = sent(&mut client, START);
        assert_eq!(text(&request), "POST /rd/5a3f?Q");
        answer(&mut client, &request, ResponseType::Changed, START);
        client.change(&update(None, Some(false)), START).unwrap();
        assert!(text(&sent(&mut client, START)).starts_with("POST /rd?ep=dev"));
    }

    #[test]
    fn an_update_that_is_asked_for_is_sent() {
        let mut client = registered(0);
        client.update(START);
        let request = sent(&mut client, START);
        assert_eq!(text(&request), "POST /rd/5a3f?");
        answer(&mut client, &request, ResponseType::Changed, START);
        assert_eq!(client.poll_transmit(START), None);

        let mut client = self::client(300);
        client.update(START);
        assert_eq!(client.poll_transmit(START), None);
    }

    #[test]
    fn an_update_that_fails_registers_again() {
        let not_found = MessageClass::Response(ResponseType::NotFound);
        let mut client = registered(300);
        client.update(START);
        let request = sent(&mut client, START);
        answer(&mut client, &request, ResponseType::NotFound, START);
        let lost = Event::RegistrationLost(Failure::Refused(not_found));
        assert_eq!(events(&mut client), [lost]);
        assert!(!client.is_registered());
        let request = sent(&mut client, START);
        assert!(text(&request).starts_with("POST /rd?ep=dev"));
        answer(&mut client, &request, ResponseType::Created, START);
        assert_eq!(events(&mut client), [Event::Registered]);

        client.update(START);
        let (now, events) = run(&mut client, START);
        assert_eq!(events, [Event::RegistrationLost(Failure::TimedOut)]);
        assert!(text(&sent(&mut client, now)).starts_with("POST /rd?ep=dev"));
    }

    #[test]
    fn a_device_that_slept_past_the_lifetime_registers_again() {
        let mut client = registered(300);
        let now = START + seconds(300);
        client.handle_timeout(now);
        let lost = Event::RegistrationLost(Failure::Expired);
        assert_eq!(events(&mut client), [lost]);
        assert!(text(&sent(&mut client, now)).starts_with("POST /rd?ep=dev"));
    }

    #[test]
    fn a_failed_register_is_tried_again_ever_later_and_then_given_up() {
        let forbidden = Failure::Refused(MessageClass::Response(ResponseType::Forbidden));
        let config = Config {
            retry: Retry {
                count: 3,
                sequence_count: 2,
                ..Retry::default()
            },
            ..Config::default()
        };
        let mut client = client_with(Register::new("dev", 300), config);
        let mut now = START;
        client.register(now);
        let day = 24 * 60 * 60;
        for delay in [60, 120, day, 60, 120] {
            let request = sent(&mut client, now);
            answer(&mut client, &request, ResponseType::Forbidden, now);
            let retry_at = Some(now + seconds(delay));
            let failure = forbidden;
            let failed = Event::RegisterFailed { failure, retry_at };
            assert_eq!(events(&mut client), [failed]);
            assert_eq!(client.poll_timeout(), retry_at);
            now += seconds(delay);
            client.handle_timeout(now - Duration::from_nanos(1));
            assert_eq!(client.poll_transmit(now), None);
            client.handle_timeout(now);
        }
        let request = sent(&mut client, now);
        answer(&mut client, &request, ResponseType::Forbidden, now);
        let gave_up = Event::RegisterFailed {
            failure: forbidden,
            retry_at: None,
        };
        assert_eq!(events(&mut client), [gave_up]);
        assert_eq!(client.poll_timeout(), None);

        // Asked to, it starts over.
        client.register(now);
        let request = sent(&mut client, now);
        answer(&mut client, &request, ResponseType::Forbidden, now);
        assert_eq!(client.poll_timeout(), Some(now + seconds(60)));
    }

    #[test]
    fn a_server_that_is_silent_is_given_up_after_the_default_attempts() {
        let mut client = client(300);
        client.register(START);
        let mut now = START;
        for attempt in 1.. {
            let (at, events) = run(&mut client, now);
            let [Event::RegisterFailed { failure, retry_at }] = events[..] else {
                panic!("{events:?}");
            };
            assert_eq!(failure, Failure::TimedOut);
            now = at;
            let Some(retry_at) = retry_at else {
                assert_eq!(attempt, 5);
                break;
            };
            assert_eq!(retry_at, at + seconds(60 << (attempt - 1)));
        }
    }

    #[test]
    fn a_retry_that_never_ends_does_not_overflow() {
        let config = Config {
            retry: Retry {
                count: u32::MAX,
                timer: seconds(u64::MAX),
                ..Retry::default()
            },
            ..Config::default()
        };
        let mut client = client_with(Register::new("dev", 300), config);
        client.register(START);
        client.attempt = 40;
        let request = sent(&mut client, START);
        answer(&mut client, &request, ResponseType::Forbidden, START);
        assert_eq!(client.poll_timeout(), Some(Duration::MAX));
    }

    #[test]
    fn an_acknowledged_request_waits_for_its_response_but_not_forever() {
        let mut client = client(300);
        client.register(START);
        let request = sent(&mut client, START);
        client.receive(&header(EMPTY_ACK, &request), START);
        let give_up = START + seconds(93);
        assert_eq!(client.poll_timeout(), Some(give_up));
        client.handle_timeout(give_up);
        let failed = Event::RegisterFailed {
            failure: Failure::TimedOut,
            retry_at: Some(give_up + seconds(60)),
        };
        assert_eq!(events(&mut client), [failed]);

        // Too late.
        answer(&mut client, &request, ResponseType::Created, give_up);
        assert!(events(&mut client).is_empty());
        assert!(!client.is_registered());
    }

    #[test]
    fn a_register_that_is_reset_or_has_no_usable_location_fails() {
        let mut client = client(300);
        let failure = |client: &mut TestClient| match events(client)[..] {
            [Event::RegisterFailed { failure, .. }] => failure,
            ref events => panic!("{events:?}"),
        };
        client.register(START);
        let request = sent(&mut client, START);
        client.receive(&header(RESET, &request), START);
        assert_eq!(failure(&mut client), Failure::Reset);

        for location in [
            &[][..],
            &[vec![b'a'; 256]],
            &[vec![b'a'; 200], vec![b'a'; 200], vec![b'a'; 200]],
        ] {
            client.register(START);
            let mut response = sent(&mut client, START);
            response.clear_all_options();
            response.payload.clear();
            response.header.set_type(MessageType::Acknowledgement);
            response.header.code = MessageClass::Response(ResponseType::Created);
            for segment in location {
                response.add_option(CoapOption::LocationPath, segment.clone());
            }
            client.receive(&response.to_bytes().unwrap(), START);
            assert_eq!(failure(&mut client), Failure::Location);
        }
    }

    #[test]
    fn it_deregisters() {
        for (code, event) in [
            (ResponseType::Deleted, Event::Deregistered),
            (ResponseType::NotFound, Event::Deregistered),
            (
                ResponseType::BadRequest,
                Event::DeregisterFailed(Failure::Refused(MessageClass::Response(
                    ResponseType::BadRequest,
                ))),
            ),
        ] {
            let mut client = registered(300);
            // The answer to this no longer matters.
            client.update(START);
            sent(&mut client, START);
            client.deregister(START);
            client.deregister(START);
            assert!(!client.is_registered());
            let request = sent(&mut client, START);
            assert_eq!(text(&request), "DELETE /rd/5a3f?");
            answer(&mut client, &request, code, START);
            assert_eq!(events(&mut client), [event]);
            assert_eq!(client.poll_timeout(), None);
        }

        let mut client = registered(300);
        client.deregister(START);
        let (_, events) = run(&mut client, START);
        assert_eq!(events, [Event::DeregisterFailed(Failure::TimedOut)]);
        assert_eq!(client.poll_timeout(), None);
    }

    #[test]
    fn a_connection_that_ends_fails_what_was_pending() {
        // Each Register is an attempt, and the last ends the sequence.
        let mut client = client(300);
        let mut now = START;
        client.register(now);
        for wait in [Some(60), Some(120), Some(240), Some(480), None] {
            sent(&mut client, now);
            client.reconnected(now);
            sent(&mut client, now);
            client.disconnected(now);
            let retry_at = wait.map(|wait| now + seconds(wait));
            let failure = Failure::Disconnected;
            assert_eq!(
                events(&mut client),
                [Event::RegisterFailed { failure, retry_at }]
            );
            assert_eq!(client.poll_timeout(), retry_at);
            assert_eq!(client.poll_transmit(now), None);
            now = retry_at.unwrap_or(now);
            client.handle_timeout(now);
        }

        // Also an Update that was acknowledged, for which nothing is sent again.
        let mut client = registered(300);
        client.update(START);
        let update = sent(&mut client, START);
        client.receive(&header(EMPTY_ACK, &update), START);
        client.disconnected(START);
        let lost = Event::RegistrationLost(Failure::Disconnected);
        assert_eq!(events(&mut client), [lost]);
        assert!(text(&sent(&mut client, START)).starts_with("POST /rd?"));

        for registering in [true, false] {
            let mut client = registered(300);
            if registering {
                client.register(START);
            }
            client.deregister(START);
            client.disconnected(START);
            let failed = Event::DeregisterFailed(Failure::Disconnected);
            assert_eq!(events(&mut client), [failed]);
            assert_eq!(client.poll_timeout(), None);
        }
    }

    #[test]
    fn deregistering_ends_in_time_however_often_it_starts_over() {
        for registering in [true, false] {
            let mut client = registered(300);
            if registering {
                client.register(START);
            }
            client.deregister(START);
            let end = START + Config::default().exchange.max_transmit_wait();
            let mut now = START;
            while now < end {
                client.reconnected(now);
                sent(&mut client, now);
                assert_eq!(events(&mut client), []);
                now += seconds(1);
            }
            assert_eq!(client.poll_timeout(), Some(end));
            client.handle_timeout(end);
            let failed = Event::DeregisterFailed(Failure::TimedOut);
            assert_eq!(events(&mut client), [failed]);
            assert_eq!(client.poll_timeout(), None);
        }
    }

    #[test]
    fn a_client_that_is_not_registered_deregisters_too() {
        let mut client = client(300);
        client.deregister(START);
        assert_eq!(events(&mut client), [Event::Deregistered]);

        client.register(START);
        let request = sent(&mut client, START);
        answer(&mut client, &request, ResponseType::Forbidden, START);
        events(&mut client);
        client.deregister(START);
        assert_eq!(events(&mut client), [Event::Deregistered]);
        assert_eq!(client.poll_timeout(), None);

        // The server may take a Register that is on its way, so its answer is waited for.
        client.register(START);
        let request = sent(&mut client, START);
        client.deregister(START);
        assert!(events(&mut client).is_empty());
        answer(&mut client, &request, ResponseType::Created, START);
        let request = sent(&mut client, START);
        assert_eq!(text(&request), "DELETE /rd/5a3f?");
        answer(&mut client, &request, ResponseType::Deleted, START);
        assert_eq!(events(&mut client), [Event::Deregistered]);

        client.register(START);
        let request = sent(&mut client, START);
        client.deregister(START);
        answer(&mut client, &request, ResponseType::Forbidden, START);
        assert_eq!(events(&mut client), [Event::Deregistered]);
        assert_eq!(client.poll_timeout(), None);
    }

    #[test]
    fn registering_again_forgets_what_was_pending() {
        let mut client = registered(300);
        client.update(START);
        let old = sent(&mut client, START);
        client.register(START);
        let new = sent(&mut client, START);
        assert!(text(&new).starts_with("POST /rd?ep=dev"));
        assert_ne!(old.get_token(), new.get_token());
        answer(&mut client, &old, ResponseType::NotFound, START);
        assert!(events(&mut client).is_empty());
        answer(&mut client, &new, ResponseType::Created, START);
        assert_eq!(events(&mut client), [Event::Registered]);
    }

    #[test]
    fn a_request_of_the_server_is_ignored_until_the_client_is_registered() {
        let mut client = client(300);
        client.register(START);
        let register = sent(&mut client, START);
        let mut read = request(RequestType::Get, &[b"3".to_vec(), b"0".to_vec()]);
        read.header.message_id = 7;
        read.set_token(vec![1, 2]);
        let datagram = read.to_bytes().unwrap();
        client.receive(&datagram, START);
        assert!(events(&mut client).is_empty());
        assert_eq!(client.poll_transmit(START), None);

        answer(&mut client, &register, ResponseType::Created, START);
        // The server sends it again.
        client.receive(&datagram, START);
        let [Event::Registered, Event::Request(request)] = &events(&mut client)[..] else {
            panic!("no request");
        };
        assert_eq!(*request.packet(), read);

        let mut response = Packet::new();
        response.header.code = MessageClass::Response(ResponseType::NotFound);
        client.respond(request, response).unwrap();
        let response = sent(&mut client, START);
        assert_eq!(response.header.message_id, 7);
        assert_eq!(response.get_token(), [1, 2]);
    }

    #[test]
    fn security_objects_are_not_listed() {
        let mut client = client(300);
        let objects = "</0/0>,</0>,</1/0>,</3/0>,</21/0>".parse().unwrap();
        client.set_objects(objects, START).unwrap();
        client.register(START);
        assert_eq!(sent(&mut client, START).payload, OBJECTS.as_bytes());
    }

    #[test]
    fn a_registration_that_cannot_be_sent_is_an_error() {
        let mut client = registered(300);
        let many: Vec<_> = (0..200).map(|id| format!("</{}/0>", id + 1000)).collect();
        let too_many = many.join(",").parse().unwrap();
        let error = client.set_objects(too_many, START);
        assert_eq!(error, Err(RegistrationError::TooLarge));
        let mut wrong = Update::default();
        wrong.sms_number = Some(String::new());
        let error = client.change(&wrong, START);
        let expected = RegistrationError::Parameter(ParameterError::Invalid("sms"));
        assert_eq!(error, Err(expected));
        // Neither changed anything.
        assert_eq!(client.poll_transmit(START), None);

        let mut unnamed = Register::new("dev", 300);
        unnamed.endpoint = None;
        unnamed.version = ProtocolVersion::V1_0;
        let random = |_: &mut [u8]| {};
        let client = Client::new(unnamed, ObjectLinks::default(), Config::default(), random);
        let expected = RegistrationError::Parameter(ParameterError::Missing("ep"));
        assert_eq!(client.err(), Some(expected));
    }

    #[test]
    fn an_update_that_does_not_fit_registers_again() {
        let mut client = registered(300);
        let State::Registered(registered) = &mut client.state else {
            panic!("not registered");
        };
        registered.location = vec![vec![b'a'; 255]; 2];
        let many: Vec<_> = (0..95).map(|id| format!("</{}/0>", id + 1000)).collect();
        let objects = many.join(",").parse().unwrap();
        client.set_objects(objects, START).unwrap();
        let lost = Event::RegistrationLost(Failure::NotSent(SendError::TooLarge));
        assert_eq!(events(&mut client), [lost]);
        assert!(text(&sent(&mut client, START)).starts_with("POST /rd?ep=dev"));
    }

    #[test]
    fn an_answer_later_than_the_lifetime_does_not_end_the_registration() {
        let mut client = client(30);
        client.register(START);
        let register = sent(&mut client, START);
        // The server may have taken a transmission from just now, or an earlier one. An Update
        // settles it.
        let mut now = START + seconds(40);
        answer(&mut client, &register, ResponseType::Created, now);
        assert_eq!(events(&mut client), [Event::Registered]);
        let update = sent(&mut client, now);
        assert_eq!(text(&update), "POST /rd/5a3f?");
        now += seconds(61);
        answer(&mut client, &update, ResponseType::Changed, now);
        assert_eq!(events(&mut client), [Event::Updated]);
        let update = sent(&mut client, now);
        assert_eq!(text(&update), "POST /rd/5a3f?");
        answer(&mut client, &update, ResponseType::Changed, now);
        assert_eq!(client.poll_timeout(), Some(now + seconds(15)));
    }

    /// A confirmable Read with this ID and token.
    fn read(message_id: u16, token: &[u8]) -> Vec<u8> {
        let mut read = request(RequestType::Get, &[b"3".to_vec()]);
        read.header.message_id = message_id;
        read.set_token(token.to_vec());
        read.to_bytes().unwrap()
    }

    fn content() -> Packet {
        let mut response = Packet::new();
        response.header.code = MessageClass::Response(ResponseType::Content);
        response
    }

    /// The only event, which is a request.
    fn asked(client: &mut TestClient) -> Request {
        match &events(client)[..] {
            [Event::Request(request)] => request.clone(),
            events => panic!("{events:?}"),
        }
    }

    #[test]
    fn a_new_connection_has_nothing_of_the_one_before() {
        let mut client = registered(300);
        // One is answered, one is answered in a message of its own that is not acknowledged and
        // so blocks others, one is not answered, and one is not even polled.
        client.receive(&read(1, b"a"), START);
        let first = asked(&mut client);
        client.respond(&first, content()).unwrap();
        client.receive(&read(2, b"b"), START);
        let second = asked(&mut client);
        client.acknowledge(&second);
        client.respond(&second, content()).unwrap();
        while client.poll_transmit(START).is_some() {}
        client.receive(&read(3, b"c"), START);
        let third = asked(&mut client);
        client.receive(&read(4, b"d"), START);

        client.reconnected(START);
        assert!(!client.is_registered());
        client.acknowledge(&third);
        client.respond(&third, content()).unwrap();
        let register = sent(&mut client, START);
        assert!(text(&register).starts_with("POST /rd?ep=dev"));
        answer(&mut client, &register, ResponseType::Created, START);
        assert_eq!(events(&mut client), [Event::Registered]);

        // The server may use an ID again.
        client.receive(&read(1, b"e"), START);
        let request = asked(&mut client);
        assert_eq!(request.packet().get_token(), b"e");
        client.respond(&request, content()).unwrap();
        assert_eq!(sent(&mut client, START).get_token(), b"e");
    }

    #[test]
    fn a_new_connection_carries_on_with_what_was_pending() {
        // Doing nothing.
        let mut client = client(300);
        client.reconnected(START);
        assert_eq!(client.poll_transmit(START), None);

        // Registering, and then waiting to try again: neither starts the attempts over.
        client.register(START);
        let old = sent(&mut client, START);
        for attempt in 0..3 {
            client.reconnected(START);
            let register = sent(&mut client, START);
            assert_ne!(register.get_token(), old.get_token());
            answer(&mut client, &old, ResponseType::Created, START);
            assert!(!client.is_registered());
            answer(&mut client, &register, ResponseType::Forbidden, START);
            let retry_at = START + seconds(60 << attempt);
            client.reconnected(START);
            assert_eq!(client.poll_transmit(START), None);
            assert_eq!(client.poll_timeout(), Some(retry_at));
            client.handle_timeout(retry_at);
            sent(&mut client, retry_at);
        }
        events(&mut client);

        // Leaving.
        client.deregister(START);
        client.reconnected(START);
        let register = sent(&mut client, START);
        answer(&mut client, &register, ResponseType::Created, START);
        assert_eq!(text(&sent(&mut client, START)), "DELETE /rd/5a3f?");
        client.reconnected(START);
        let request = sent(&mut client, START);
        assert_eq!(text(&request), "DELETE /rd/5a3f?");
        answer(&mut client, &request, ResponseType::Deleted, START);
        assert_eq!(events(&mut client), [Event::Deregistered]);
    }

    #[test]
    fn a_response_may_come_after_its_acknowledgement() {
        let mut client = client(300);
        client.register(START);
        let request = sent(&mut client, START);
        client.receive(&header(EMPTY_ACK, &request), START);
        let mut response = content();
        response.header.set_type(MessageType::Confirmable);
        response.header.message_id = 9;
        response.header.code = MessageClass::Response(ResponseType::Created);
        response.set_token(request.get_token().to_vec());
        response.add_option(CoapOption::LocationPath, b"rd".to_vec());
        let now = START + seconds(50);
        client.receive(&response.to_bytes().unwrap(), now);
        assert_eq!(events(&mut client), [Event::Registered]);
        let acknowledgement = client.poll_transmit(now).unwrap();
        assert_eq!(acknowledgement, header(EMPTY_ACK, &response));
        assert_eq!(client.poll_timeout(), Some(START + seconds(300 - 93)));
    }

    #[test]
    fn only_an_error_says_that_there_is_nothing_to_deregister() {
        let mut client = client(300);
        client.register(START);
        let request = sent(&mut client, START);
        client.deregister(START);
        answer(&mut client, &request, ResponseType::Content, START);
        let code = MessageClass::Response(ResponseType::Content);
        let failed = Event::DeregisterFailed(Failure::Refused(code));
        assert_eq!(events(&mut client), [failed]);
    }
}
