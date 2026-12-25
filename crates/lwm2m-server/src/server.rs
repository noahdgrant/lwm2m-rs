use alloc::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    format,
    string::{String, ToString},
    vec::Vec,
};
use core::time::Duration;

use lwm2m_core::{
    coap::{
        CoapOption, ContentFormat, MessageClass, MessageType, Packet, RequestType, ResponseType,
    },
    exchange::{self, Exchanges},
    links::ObjectLinks,
    random::Random,
    registration::{ParameterError, REGISTER_PATH, Register, Update},
};

use crate::{Access, AllowAll, Refusal, Registration, RegistrationId, registry::Registry};

/// The critical options that are understood. A request with another is refused (RFC 7252, section
/// 5.4.1), as one with a part of a payload (Block1) has to be.
const KNOWN_CRITICAL_OPTIONS: [CoapOption; 5] = [
    CoapOption::UriHost,
    CoapOption::UriPort,
    CoapOption::UriPath,
    CoapOption::UriQuery,
    CoapOption::Accept,
];

/// How a server behaves, and how much clients can make it store. Start from the default, and set
/// the fields that differ.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Config {
    /// How CoAP messages are sent, and how many are remembered for each address.
    pub exchange: exchange::Params,
    /// How long after its lifetime a registration ends, for an Update that is late.
    pub grace: Duration,
    /// How many clients can be registered. Past it a new one is answered 5.03, and those that
    /// are registered stay.
    pub max_registrations: usize,
    /// How many addresses with no registration are remembered, at least 1. Past it the oldest is
    /// forgotten. Each is forgotten anyway after
    /// [`exchange_lifetime`](exchange::Params::exchange_lifetime): it is only remembered to
    /// recognise a message that is repeated.
    pub max_unregistered: usize,
    /// How large the list of objects of one registration may be, in bytes as it is sent. A larger
    /// one is answered 4.13. Each of the other parameters is at most 255 bytes.
    pub max_objects_size: usize,
}

impl Default for Config {
    /// 10,000 registrations, 1,000 other addresses and 4096 bytes of objects. The grace is 93
    /// seconds, which is how long the transmissions of an Update can take
    /// ([`max_transmit_wait`](exchange::Params::max_transmit_wait)).
    fn default() -> Self {
        let exchange = exchange::Params::default();
        Self {
            exchange,
            grace: exchange.max_transmit_wait(),
            max_registrations: 10_000,
            max_unregistered: 1_000,
            max_objects_size: 4096,
        }
    }
}

/// What happened.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Event<A> {
    /// A client registered.
    Registered {
        /// The new registration: [`Server::by_id`] has the rest.
        id: RegistrationId,
        /// The registration the endpoint had until now. It has ended, and no other event says so.
        replaced: Option<Registration<A>>,
    },
    /// A client sent an Update, which may have changed anything but its name, or nothing.
    Updated(RegistrationId),
    /// A client ended its registration.
    Deregistered(Registration<A>),
    /// The lifetime of a registration ended with no Update.
    Expired(Registration<A>),
}

/// What is known of an address.
struct Peer {
    exchanges: Exchanges,
    /// The last registration that was made or updated from here, until it ends or moves.
    registration: Option<RegistrationId>,
    /// When to forget the address. It is in [`Server::forgetting`] then. Only one with no
    /// registration is forgotten.
    forget_at: Option<Duration>,
    /// When the exchanges have something to do. It is in [`Server::exchange_timers`] then.
    timer: Option<Duration>,
    /// Whether it is in [`Server::ready`].
    ready: bool,
}

/// The clients that are registered with a server.
///
/// It is a state machine. The caller gives it each datagram with the address it came from and the
/// time, and after each call takes what it has to give until there is no more:
///
/// - [`poll_transmit`](Self::poll_transmit), the datagrams to send, and where to,
/// - [`poll_event`](Self::poll_event), what happened,
/// - [`poll_timeout`](Self::poll_timeout), when to call
///   [`handle_timeout`](Self::handle_timeout).
///
/// The time is how long it has been since any moment the caller picks, and never goes back.
///
/// `A` is the address of a client, such as a `SocketAddr`. Over a secure transport it also has the
/// identity of the client, for [`Access`] to check, and something that is new with each session:
/// what is sent in one session must not be answered in another, also not in one from the same
/// place (RFC 7252, section 9.1.1).
///
/// A client that sends an Update from a new address, as happens behind a NAT, stays registered
/// and has that address from then on.
pub struct Server<A, R, P = AllowAll> {
    config: Config,
    random: R,
    access: P,
    registry: Registry<A>,
    peers: BTreeMap<A, Peer>,
    /// The peers with a [`Peer::forget_at`], the oldest first.
    forgetting: BTreeSet<(Duration, A)>,
    /// The peers with a [`Peer::timer`].
    exchange_timers: BTreeSet<(Duration, A)>,
    /// The peers that may have something to send.
    ready: VecDeque<A>,
    events: VecDeque<Event<A>>,
}

impl<A: Clone + Ord, R: Random> Server<A, R> {
    /// A server that any client can register with. [`AllowAll`] says what that means.
    pub fn new(config: Config, random: R) -> Self {
        Self::with_access(config, random, AllowAll)
    }
}

impl<A: Clone + Ord, R: Random, P: Access<A>> Server<A, R, P> {
    /// A server that `access` lets clients register with.
    pub fn with_access(config: Config, random: R, access: P) -> Self {
        Self {
            config,
            random,
            access,
            registry: Registry::new(),
            peers: BTreeMap::new(),
            forgetting: BTreeSet::new(),
            exchange_timers: BTreeSet::new(),
            ready: VecDeque::new(),
            events: VecDeque::new(),
        }
    }

    /// All registrations, in no particular order.
    pub fn registrations(&self) -> impl ExactSizeIterator<Item = &Registration<A>> {
        self.registry.iter()
    }

    /// The registration with this ID.
    pub fn by_id(&self, id: &str) -> Option<&Registration<A>> {
        self.registry.find(id.as_bytes())
    }

    /// The registration of the client with this name.
    pub fn by_endpoint(&self, endpoint: &str) -> Option<&Registration<A>> {
        self.registry.by_endpoint(endpoint)
    }

    /// The registration of the client that has this address. If several registered from it, it is
    /// the last that sent a Register or an Update.
    pub fn by_address(&self, address: &A) -> Option<&Registration<A>> {
        self.registry
            .get(self.peers.get(address)?.registration.as_ref()?)
    }

    /// Ends a registration, such as when the client is not allowed any more. No event says so.
    /// The client is not told, and may register again: only [`Access`] keeps it out.
    pub fn remove(&mut self, id: &str, now: Duration) -> Option<Registration<A>> {
        let id = self.by_id(id)?.id;
        self.end(&id, now)
    }

    /// Takes a datagram that came from this address.
    pub fn receive(&mut self, from: A, datagram: &[u8], now: Duration) {
        // An Update that is too late, however late `handle_timeout` is.
        self.expire(now);
        if !self.peers.contains_key(&from) {
            self.add_peer(from.clone(), now);
        }
        if let Some(peer) = self.peers.get_mut(&from) {
            peer.exchanges.receive(datagram, now);
        }
        self.handle_exchanges(&from, now);
    }

    /// Does what is due.
    pub fn handle_timeout(&mut self, now: Duration) {
        self.expire(now);
        while let Some(address) = take_due(&mut self.exchange_timers, now) {
            if let Some(peer) = self.peers.get_mut(&address) {
                peer.timer = None;
                peer.exchanges.handle_timeout(now);
            }
            self.handle_exchanges(&address, now);
        }
        while let Some(address) = take_due(&mut self.forgetting, now) {
            self.forget(&address);
        }
    }

    /// When to call [`handle_timeout`](Self::handle_timeout), if nothing happens before.
    pub fn poll_timeout(&self) -> Option<Duration> {
        let first = |timers: &BTreeSet<(Duration, A)>| timers.first().map(|(at, _)| *at);
        [
            self.registry.next_expiry(),
            first(&self.exchange_timers),
            first(&self.forgetting),
        ]
        .into_iter()
        .flatten()
        .min()
    }

    /// The next datagram to send now, and the address to send it to.
    pub fn poll_transmit(&mut self, now: Duration) -> Option<(A, Vec<u8>)> {
        while let Some(address) = self.ready.pop_front() {
            let Some(peer) = self.peers.get_mut(&address) else {
                continue;
            };
            peer.ready = false;
            if let Some(datagram) = peer.exchanges.poll_transmit(now) {
                // Behind the others, so that none has to wait for all of another's.
                self.schedule(&address);
                return Some((address, datagram));
            }
        }
        None
    }

    /// What happened next.
    pub fn poll_event(&mut self) -> Option<Event<A>> {
        self.events.pop_front()
    }

    fn add_peer(&mut self, address: A, now: Duration) {
        while self.forgetting.len() >= self.config.max_unregistered.max(1) {
            let Some((_, oldest)) = self.forgetting.pop_first() else {
                break;
            };
            self.forget(&oldest);
        }
        let mut seed = [0; 4];
        self.random.fill(&mut seed);
        let forget_at = self.forget_at(now);
        self.forgetting.insert((forget_at, address.clone()));
        let peer = Peer {
            exchanges: Exchanges::new(self.config.exchange, u32::from_ne_bytes(seed)),
            registration: None,
            forget_at: Some(forget_at),
            timer: None,
            ready: false,
        };
        self.peers.insert(address, peer);
    }

    fn forget_at(&self, now: Duration) -> Duration {
        now.saturating_add(self.config.exchange.exchange_lifetime())
    }

    /// Forgets an address, which is not in `forgetting` any more.
    fn forget(&mut self, address: &A) {
        if let Some(at) = self.peers.remove(address).and_then(|peer| peer.timer) {
            self.exchange_timers.remove(&(at, address.clone()));
        }
    }

    /// Notes when a peer whose exchanges were used needs attention.
    fn schedule(&mut self, address: &A) {
        let Some(peer) = self.peers.get_mut(address) else {
            return;
        };
        let timer = peer.exchanges.poll_timeout();
        if timer != peer.timer {
            if let Some(at) = peer.timer {
                self.exchange_timers.remove(&(at, address.clone()));
            }
            self.exchange_timers
                .extend(timer.map(|at| (at, address.clone())));
            peer.timer = timer;
        }
        if !peer.ready {
            peer.ready = true;
            self.ready.push_back(address.clone());
        }
    }

    fn handle_exchanges(&mut self, address: &A, now: Duration) {
        while let Some(peer) = self.peers.get_mut(address)
            && let Some(event) = peer.exchanges.poll_event()
        {
            let exchange::Event::Request(request) = event else {
                continue;
            };
            if let Some(response) = self.handle_request(address, &request, now)
                && let Some(peer) = self.peers.get_mut(address)
            {
                // It fails only when the peer leaves too many responses unacknowledged. Then it
                // gets none, as if the response were lost.
                let _ = peer.exchanges.respond(&request, response);
            }
        }
        self.schedule(address);
    }

    /// The response to a request, if it gets one.
    fn handle_request(&mut self, from: &A, request: &Packet, now: Duration) -> Option<Packet> {
        if has_unknown_critical_option(request) {
            // One that is not confirmable is ignored (RFC 7252, section 5.4.1).
            return (request.header.get_type() == MessageType::Confirmable)
                .then(|| response(ResponseType::BadOption));
        }
        let path = request.get_option(CoapOption::UriPath);
        let path: Vec<&[u8]> = path.into_iter().flatten().map(Vec::as_slice).collect();
        let result = match (path.as_slice(), request.header.code) {
            ([rd], method) if *rd == REGISTER_PATH.as_bytes() => match method {
                MessageClass::Request(RequestType::Post) => self.register(from, request, now),
                _ => Err(ResponseType::MethodNotAllowed.into()),
            },
            ([rd, id], method) if *rd == REGISTER_PATH.as_bytes() => match method {
                MessageClass::Request(RequestType::Post) => self.update(from, id, request, now),
                MessageClass::Request(RequestType::Delete) => self.deregister(from, id, now),
                _ => Err(ResponseType::MethodNotAllowed.into()),
            },
            _ => Err(ResponseType::NotFound.into()),
        };
        Some(result.unwrap_or_else(|error| {
            let mut response = response(error.code);
            response.payload = error.diagnostic.into_bytes();
            response
        }))
    }

    /// Takes a Register (LwM2M Core 1.1, section 6.2.1).
    fn register(&mut self, from: &A, request: &Packet, now: Duration) -> Result<Packet, Error> {
        let parameters = Register::read(request)?;
        let objects = self
            .objects(request, None)?
            .ok_or_else(|| Error::bad_request("the list of objects is missing"))?;
        let endpoint =
            self.access
                .register(from, &parameters)
                .map_err(|refusal| match refusal {
                    Refusal::UnknownEndpoint => ResponseType::BadRequest,
                    Refusal::Forbidden => ResponseType::Forbidden,
                })?;
        let existing = self.registry.by_endpoint(&endpoint).map(|known| known.id);
        if existing.is_none() && self.registry.len() >= self.config.max_registrations {
            return Err(ResponseType::ServiceUnavailable.into());
        }
        let id = RegistrationId::new(&mut self.random);
        if self.registry.get(&id).is_some() {
            // The source of randomness is broken.
            return Err(ResponseType::InternalServerError.into());
        }

        let replaced = existing.and_then(|existing| self.end(&existing, now));
        self.registry.insert(Registration {
            id,
            endpoint,
            address: from.clone(),
            expires_at: self.expires_at(&parameters, now),
            parameters,
            objects,
        });
        self.attach(from, id);
        self.events.push_back(Event::Registered { id, replaced });

        let mut created = response(ResponseType::Created);
        for segment in [REGISTER_PATH, id.as_str()] {
            created.add_option(CoapOption::LocationPath, segment.as_bytes().to_vec());
        }
        Ok(created)
    }

    /// Takes an Update (LwM2M Core 1.1, section 6.2.2).
    fn update(
        &mut self,
        from: &A,
        id: &[u8],
        request: &Packet,
        now: Duration,
    ) -> Result<Packet, Error> {
        let registration = self.owned(from, id)?;
        let id = registration.id;
        let update = Update::read(request, registration.parameters.version)?;
        let known = self.registry.get(&id).map(|known| &known.objects);
        let objects = self.objects(request, known)?;

        let mut registration = self.registry.remove(&id).ok_or(ResponseType::NotFound)?;
        registration.parameters.apply(&update);
        registration.objects = objects.unwrap_or(registration.objects);
        registration.expires_at = self.expires_at(&registration.parameters, now);
        let previous = core::mem::replace(&mut registration.address, from.clone());
        self.registry.insert(registration);
        if previous != *from {
            self.detach(&previous, &id, now);
        }
        self.attach(from, id);
        self.events.push_back(Event::Updated(id));
        Ok(response(ResponseType::Changed))
    }

    /// Takes a De-register (LwM2M Core 1.1, section 6.2.3).
    fn deregister(&mut self, from: &A, id: &[u8], now: Duration) -> Result<Packet, Error> {
        let id = self.owned(from, id)?.id;
        let registration = self.end(&id, now);
        self.events.extend(registration.map(Event::Deregistered));
        Ok(response(ResponseType::Deleted))
    }

    /// The registration with this ID, if it is of the client that sends this.
    fn owned(&mut self, from: &A, id: &[u8]) -> Result<&Registration<A>, Error> {
        self.registry
            .find(id)
            .filter(|registration| self.access.owns(from, registration))
            .ok_or(ResponseType::NotFound.into())
    }

    /// The objects in the payload of a Register or an Update, if it has one.
    ///
    /// What an Update does not say of the root stays as it is `known`: Leshan's client lists its
    /// root, with the content formats, only when it registers.
    fn objects(
        &self,
        request: &Packet,
        known: Option<&ObjectLinks>,
    ) -> Result<Option<ObjectLinks>, Error> {
        if request.payload.is_empty() {
            return Ok(None);
        }
        // One that does not say is taken as what it has to be (LwM2M Core 1.1, section 6.2.1).
        if request.get_option(CoapOption::ContentFormat).is_some()
            && request.get_content_format() != Some(ContentFormat::ApplicationLinkFormat)
        {
            return Err(ResponseType::UnsupportedContentFormat.into());
        }
        if request.payload.len() > self.config.max_objects_size {
            return Err(ResponseType::RequestEntityTooLarge.into());
        }
        let text = core::str::from_utf8(&request.payload)
            .map_err(|_| Error::bad_request("the list of objects is not text"))?;
        let mut objects: ObjectLinks = text.parse().map_err(Error::bad_request)?;
        if let Some(known) = known {
            // Then no object is found where they are otherwise.
            if objects.objects.is_empty()
                && objects.alternate_path().is_none()
                && let Some(path) = known.alternate_path()
            {
                let with_root = format!("{text},<{}>;rt=\"oma.lwm2m\"", path.as_str());
                objects = with_root.parse().map_err(Error::bad_request)?;
            }
            if objects.content_formats.is_empty() {
                objects.content_formats.clone_from(&known.content_formats);
            }
        }
        Ok(Some(objects))
    }

    /// When a registration ends if nothing more comes after `now`.
    fn expires_at(&self, parameters: &Register, now: Duration) -> Option<Duration> {
        let lifetime = Duration::from_secs(parameters.lifetime.into());
        (!lifetime.is_zero()).then(|| {
            now.saturating_add(lifetime)
                .saturating_add(self.config.grace)
        })
    }

    fn expire(&mut self, now: Duration) {
        while let Some(id) = self.registry.expired(now) {
            let registration = self.end(&id, now);
            self.events.extend(registration.map(Event::Expired));
        }
    }

    fn end(&mut self, id: &RegistrationId, now: Duration) -> Option<Registration<A>> {
        let registration = self.registry.remove(id)?;
        self.detach(&registration.address, id, now);
        Some(registration)
    }

    /// Notes that the client with this registration has this address.
    fn attach(&mut self, address: &A, id: RegistrationId) {
        if let Some(peer) = self.peers.get_mut(address) {
            peer.registration = Some(id);
            if let Some(at) = peer.forget_at.take() {
                self.forgetting.remove(&(at, address.clone()));
            }
        }
    }

    /// Notes that the client with this registration does not have this address any more.
    fn detach(&mut self, address: &A, id: &RegistrationId, now: Duration) {
        let forget_at = self.forget_at(now);
        if let Some(peer) = self.peers.get_mut(address)
            && peer.registration.as_ref() == Some(id)
        {
            peer.registration = None;
            peer.forget_at = Some(forget_at);
            self.forgetting.insert((forget_at, address.clone()));
        }
    }
}

/// What a request that is refused is answered.
struct Error {
    code: ResponseType,
    /// For a person who reads the answer (RFC 7252, section 5.5.2).
    diagnostic: String,
}

impl Error {
    fn bad_request(diagnostic: impl ToString) -> Self {
        Self {
            code: ResponseType::BadRequest,
            diagnostic: diagnostic.to_string(),
        }
    }
}

impl From<ResponseType> for Error {
    fn from(code: ResponseType) -> Self {
        let diagnostic = String::new();
        Self { code, diagnostic }
    }
}

impl From<ParameterError> for Error {
    fn from(error: ParameterError) -> Self {
        let code = match error {
            ParameterError::UnsupportedVersion => ResponseType::PreconditionFailed,
            _ => ResponseType::BadRequest,
        };
        let diagnostic = error.to_string();
        Self { code, diagnostic }
    }
}

fn response(code: ResponseType) -> Packet {
    let mut response = Packet::new();
    response.header.code = MessageClass::Response(code);
    response
}

fn has_unknown_critical_option(request: &Packet) -> bool {
    // A critical option has an odd number (RFC 7252, section 5.4.6).
    request.options().any(|(number, _)| {
        number % 2 == 1 && !KNOWN_CRITICAL_OPTIONS.contains(&CoapOption::from(*number))
    })
}

/// Takes the address of a timer that has passed, if one has.
fn take_due<A: Ord>(timers: &mut BTreeSet<(Duration, A)>, now: Duration) -> Option<A> {
    if timers.first()?.0 > now {
        return None;
    }
    timers.pop_first().map(|(_, address)| address)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{borrow::ToOwned, vec};
    use lwm2m_client::{Client, Event as ClientEvent};

    /// An address: a host and a port.
    type Address = (&'static str, u16);
    type TestServer<P = AllowAll> = Server<Address, fn(&mut [u8]), P>;

    const START: Duration = Duration::from_secs(1000);
    const HOME: Address = ("home", 1);
    const AWAY: Address = ("away", 2);
    const OBJECTS: &str = "</1/0>,</3/0>";
    const CON: u8 = 0x40;
    const NON: u8 = 0x50;
    const POST: u8 = 2;
    const DELETE: u8 = 4;

    fn seconds(seconds: u64) -> Duration {
        Duration::from_secs(seconds)
    }

    /// Not random, but different each time.
    fn count(bytes: &mut [u8]) {
        use core::sync::atomic::{AtomicU32, Ordering};
        static NEXT: AtomicU32 = AtomicU32::new(1);
        let mut next = NEXT.fetch_add(1, Ordering::Relaxed);
        for byte in bytes {
            *byte = (next & 63) as u8;
            next >>= 6;
        }
    }

    fn server_with(config: Config) -> TestServer {
        Server::new(config, count as fn(&mut [u8]))
    }

    fn server() -> TestServer {
        server_with(Config::default())
    }

    /// A request, such as `/rd?ep=dev&lt=60`, with a message ID no other of the test has.
    fn request(kind: u8, method: u8, uri: &str, payload: &str) -> Packet {
        use core::sync::atomic::{AtomicU16, Ordering};
        static NEXT: AtomicU16 = AtomicU16::new(1);
        let [high, low] = NEXT.fetch_add(1, Ordering::Relaxed).to_be_bytes();
        let mut request = Packet::from_bytes(&[kind, method, high, low]).unwrap();
        request.set_token(vec![high, low]);
        let (path, query) = uri.split_once('?').unwrap_or((uri, ""));
        for segment in path.split('/').skip(1) {
            request.add_option(CoapOption::UriPath, segment.into());
        }
        for parameter in query.split('&').filter(|text| !text.is_empty()) {
            request.add_option(CoapOption::UriQuery, parameter.into());
        }
        if !payload.is_empty() {
            request.set_content_format(ContentFormat::ApplicationLinkFormat);
            request.payload = payload.into();
        }
        request
    }

    fn register_request(endpoint: &str, lifetime: u32) -> Packet {
        let uri = format!("/rd?ep={endpoint}&lt={lifetime}&lwm2m=1.1");
        request(CON, POST, &uri, OBJECTS)
    }

    fn sent<P: Access<Address>>(
        server: &mut TestServer<P>,
        now: Duration,
    ) -> Vec<(Address, Vec<u8>)> {
        core::iter::from_fn(|| server.poll_transmit(now)).collect()
    }

    fn events<P: Access<Address>>(server: &mut TestServer<P>) -> Vec<Event<Address>> {
        core::iter::from_fn(|| server.poll_event()).collect()
    }

    /// Gives the server a request, and takes the one response to it.
    fn exchange<P: Access<Address>>(
        server: &mut TestServer<P>,
        from: Address,
        request: &Packet,
        now: Duration,
    ) -> Packet {
        server.receive(from, &request.to_bytes().unwrap(), now);
        let [(to, datagram)] = &sent(server, now)[..] else {
            panic!("not one response");
        };
        assert_eq!(*to, from);
        let response = Packet::from_bytes(datagram).unwrap();
        assert_eq!(response.get_token(), request.get_token());
        response
    }

    /// The code of the response, such as `4.04`.
    fn code<P: Access<Address>>(
        server: &mut TestServer<P>,
        from: Address,
        request: &Packet,
        now: Duration,
    ) -> String {
        exchange(server, from, request, now).header.get_code()
    }

    /// Registers, and gives the ID.
    fn register<P: Access<Address>>(
        server: &mut TestServer<P>,
        from: Address,
        endpoint: &str,
        lifetime: u32,
    ) -> String {
        let request = register_request(endpoint, lifetime);
        let created = exchange(server, from, &request, START);
        assert_eq!(created.header.get_code(), "2.01");
        let location = created.get_option(CoapOption::LocationPath).unwrap();
        let location: Vec<_> = location.iter().map(Vec::as_slice).collect();
        let [b"rd", id] = location[..] else {
            panic!("not under /rd");
        };
        str::from_utf8(id).unwrap().to_owned()
    }

    fn update(id: &str, query: &str, objects: &str) -> Packet {
        request(CON, POST, &format!("/rd/{id}{query}"), objects)
    }

    fn deregister(id: &str) -> Packet {
        request(CON, DELETE, &format!("/rd/{id}"), "")
    }

    #[test]
    fn a_client_stays_registered_until_it_deregisters() {
        let mut server = server();
        let mut client = Client::new(
            Register::new("dev", 300),
            OBJECTS.parse().unwrap(),
            lwm2m_client::Config::default(),
            count,
        )
        .unwrap();
        // Runs both until neither has anything to send.
        let mut run = |client: &mut Client<_>, now| {
            loop {
                let up: Vec<_> = core::iter::from_fn(|| client.poll_transmit(now)).collect();
                up.iter()
                    .for_each(|datagram| server.receive(HOME, datagram, now));
                let down = sent(&mut server, now);
                down.iter()
                    .for_each(|(_, datagram)| client.receive(datagram, now));
                if up.is_empty() && down.is_empty() {
                    let from_client: Vec<_> = core::iter::from_fn(|| client.poll_event()).collect();
                    return (from_client, events(&mut server));
                }
            }
        };

        let mut now = START;
        client.register(now);
        let (from_client, from_server) = run(&mut client, now);
        assert_eq!(from_client, [ClientEvent::Registered]);
        let [Event::Registered { id, replaced: None }] = from_server[..] else {
            panic!("not registered");
        };

        for _ in 0..10 {
            now = client.poll_timeout().unwrap();
            client.handle_timeout(now);
            let events = run(&mut client, now);
            assert_eq!(
                events,
                (vec![ClientEvent::Updated], vec![Event::Updated(id)])
            );
        }
        assert!(now > START + seconds(300) + Config::default().grace);

        let more = format!("{OBJECTS},</5/0>");
        client.set_objects(more.parse().unwrap(), now).unwrap();
        assert_eq!(run(&mut client, now).1, [Event::Updated(id)]);

        client.deregister(now);
        let (from_client, from_server) = run(&mut client, now);
        assert_eq!(from_client, [ClientEvent::Deregistered]);
        let [Event::Deregistered(registration)] = &from_server[..] else {
            panic!("not deregistered");
        };
        assert_eq!(registration.objects.to_string(), more);
        assert_eq!(server.registrations().len(), 0);
    }

    #[test]
    fn what_leshan_sends_registers() {
        // From Leshan 2.0.0-M18's demo client, with `-n dev-1 -l 20 -q -aa foo=bar`.
        let datagram = b"\x48\x02\xb4\x29\x80\xd8\xd6\xc1\x34\xa6\xda\x44\xb2rd\x11\x28\x35lt=20\
            \x01Q\x04b=UT\x08ep=dev-1\x09lwm2m=1.1\x07foo=bar\xff</>;rt=\"oma.lwm2m\";\
            ct=\"60 110 112 11542 11543\",</1/0>,</3>;ver=1.2,</3/0>,</6/0>,</3303>;ver=1.1,\
            </3303/0>,</3442/0>";
        let mut server = server();
        server.receive(HOME, datagram, START);
        let registration = server.by_endpoint("dev-1").unwrap();
        assert!(registration.parameters.queue_mode);
        assert_eq!(registration.parameters.lifetime, 20);
        assert_eq!(registration.objects.objects.len(), 7);
        assert_eq!(registration.objects.content_formats.len(), 5);
        assert_eq!(sent(&mut server, START).len(), 1);
    }

    #[test]
    fn a_registration_is_found_by_name_by_id_and_by_address() {
        let mut server = server();
        let id = register(&mut server, HOME, "dev", 60);
        register(&mut server, AWAY, "other", 60);
        let registration = server.by_endpoint("dev").unwrap().clone();
        assert_eq!(registration.id.as_str(), id);
        assert_eq!(registration.address, HOME);
        assert_eq!(registration.objects.to_string(), OBJECTS);
        assert_eq!(server.by_id(&id), Some(&registration));
        assert_eq!(server.by_address(&HOME), Some(&registration));
        assert_eq!(server.registrations().len(), 2);
        assert_eq!(server.by_endpoint("nobody"), None);
        assert_eq!(server.by_id("short"), None);
        assert_eq!(server.by_address(&("elsewhere", 1)), None);
    }

    #[test]
    fn a_version_1_0_client_registers_and_turns_queue_mode_off() {
        let mut server = server();
        let uri = "/rd?ep=dev&lt=60&lwm2m=1.0&b=UQ";
        let request = request(CON, POST, uri, OBJECTS);
        assert_eq!(code(&mut server, HOME, &request, START), "2.01");
        let registration = server.by_endpoint("dev").unwrap();
        assert!(registration.parameters.queue_mode);
        let id = registration.id;
        let update = update(id.as_str(), "?b=U", "");
        assert_eq!(code(&mut server, HOME, &update, START), "2.04");
        assert!(!server.by_endpoint("dev").unwrap().parameters.queue_mode);
    }

    #[test]
    fn a_wrong_register_is_refused() {
        let query = "ep=dev&lt=60&lwm2m=1.1";
        for (uri, payload, expected) in [
            ("/rd?lt=60&lwm2m=1.1", OBJECTS, "4.00"),
            ("/rd?ep=dev&lwm2m=1.1", OBJECTS, "4.00"),
            ("/rd?ep=dev&lt=60", OBJECTS, "4.00"),
            ("/rd?ep=dev&lt=x&lwm2m=1.1", OBJECTS, "4.00"),
            ("/rd?ep=dev&lt=60&lwm2m=9.0", OBJECTS, "4.12"),
            (&format!("/rd?{query}"), "", "4.00"),
            (&format!("/rd?{query}"), "</1/0", "4.00"),
            (&format!("/other?{query}"), OBJECTS, "4.04"),
            (&format!("/rd/a/b?{query}"), OBJECTS, "4.04"),
        ] {
            let mut server = server();
            let request = request(CON, POST, uri, payload);
            assert_eq!(code(&mut server, HOME, &request, START), expected, "{uri}");
            assert_eq!(server.registrations().len(), 0);
            assert_eq!(events(&mut server), []);
        }
    }

    #[test]
    fn a_request_that_is_not_understood_is_refused() {
        let mut server = server();
        let get = request(CON, 1, "/rd", "");
        assert_eq!(code(&mut server, HOME, &get, START), "4.05");
        let get = request(CON, 1, "/rd/0123456789abcdef", "");
        assert_eq!(code(&mut server, HOME, &get, START), "4.05");

        let mut json = register_request("dev", 60);
        json.clear_all_options();
        for (option, value) in register_request("dev", 60).options() {
            if CoapOption::from(*option) != CoapOption::ContentFormat {
                json.set_option(CoapOption::from(*option), value.clone());
            }
        }
        json.set_content_format(ContentFormat::ApplicationJSON);
        assert_eq!(code(&mut server, HOME, &json, START), "4.15");

        // The first block of a longer list would register only a part of the objects.
        let mut block = register_request("dev", 60);
        block.add_option(CoapOption::Block1, vec![0x08]);
        assert_eq!(code(&mut server, HOME, &block, START), "4.02");
        block.header.set_type(MessageType::NonConfirmable);
        block.header.message_id = block.header.message_id.wrapping_add(0x8000);
        server.receive(HOME, &block.to_bytes().unwrap(), START);
        assert_eq!(sent(&mut server, START), []);

        assert_eq!(server.registrations().len(), 0);
    }

    #[test]
    fn garbage_registers_nobody() {
        let mut server = server();
        let mut text = register_request("dev", 60);
        text.payload = vec![0xC3, 0x28];
        assert_eq!(code(&mut server, HOME, &text, START), "4.00");
        let valid = register_request("dev", 60).to_bytes().unwrap();
        let payload = valid.iter().position(|byte| *byte == 0xFF).unwrap();
        for length in 0..=payload {
            server.receive(AWAY, &valid[..length], START);
        }
        for byte in 0..=u8::MAX {
            server.receive(AWAY, &[byte; 40], START);
        }
        assert_eq!(server.registrations().len(), 0);
    }

    #[test]
    fn a_repeated_register_is_answered_the_same_and_done_once() {
        let mut server = server();
        let request = register_request("dev", 60);
        let first = exchange(&mut server, HOME, &request, START);
        let again = exchange(&mut server, HOME, &request, START + seconds(2));
        assert_eq!(first.to_bytes(), again.to_bytes());
        assert_eq!(events(&mut server).len(), 1);
    }

    #[test]
    fn a_register_that_is_not_confirmable_is_answered() {
        let mut server = server();
        let request = request(NON, POST, "/rd?ep=dev&lt=60&lwm2m=1.1", OBJECTS);
        let response = exchange(&mut server, HOME, &request, START);
        assert_eq!(response.header.get_code(), "2.01");
        assert_eq!(response.header.get_type(), MessageType::NonConfirmable);
    }

    #[test]
    fn a_second_register_replaces_the_first_also_from_another_address() {
        for second in [HOME, AWAY] {
            let mut server = server();
            let old = register(&mut server, HOME, "dev", 60);
            events(&mut server);
            let new = register(&mut server, second, "dev", 600);
            assert_ne!(old, new);
            let [Event::Registered { id, replaced }] = &events(&mut server)[..] else {
                panic!("not one event");
            };
            assert_eq!(id.as_str(), new);
            assert_eq!(replaced.as_ref().unwrap().id.as_str(), old);

            assert_eq!(server.registrations().len(), 1);
            assert_eq!(server.by_id(&old), None);
            assert_eq!(server.by_address(&second).unwrap().id.as_str(), new);
            assert_eq!(server.by_address(&HOME).is_some(), second == HOME);
            let update = update(&old, "", "");
            assert_eq!(code(&mut server, HOME, &update, START), "4.04");
            // The lifetime of the first does not end the second.
            server.handle_timeout(START + seconds(500));
            assert_eq!(server.registrations().len(), 1);
        }
    }

    #[test]
    fn an_update_changes_what_it_has_and_no_more() {
        let mut server = server();
        let id = register(&mut server, HOME, "dev", 60);
        events(&mut server);
        let before = server.by_id(&id).unwrap().clone();

        let now = START + seconds(10);
        let request = update(&id, "?lt=100&sms=15550100", "</1/0>");
        let response = exchange(&mut server, HOME, &request, now);
        assert_eq!(response.header.get_code(), "2.04");
        assert_eq!(events(&mut server), [Event::Updated(before.id)]);
        let mut expected = before;
        expected.parameters.lifetime = 100;
        expected.parameters.sms_number = Some("15550100".to_owned());
        expected.objects = "</1/0>".parse().unwrap();
        expected.expires_at = Some(now + seconds(100) + Config::default().grace);
        assert_eq!(server.by_id(&id), Some(&expected));

        // One that is wrong changes nothing, not even when the registration ends.
        let later = now + seconds(10);
        for (query, objects) in [("?lt=-1", ""), ("?lt=5", "</1/0"), ("?b=X", "</3/0>")] {
            let request = update(&id, query, objects);
            assert_eq!(code(&mut server, HOME, &request, later), "4.00");
        }
        assert_eq!(server.by_id(&id), Some(&expected));
        assert_eq!(events(&mut server), []);
    }

    #[test]
    fn an_update_that_does_not_list_the_root_keeps_the_alternate_path() {
        let mut server = server();
        let uri = "/rd?ep=dev&lt=60&lwm2m=1.1";
        let register = request(CON, POST, uri, "</m>;rt=\"oma.lwm2m\",</m/1/0>");
        assert_eq!(code(&mut server, HOME, &register, START), "2.01");
        let id = server.by_endpoint("dev").unwrap().id;
        let request = update(id.as_str(), "", "</m/3/0>");
        assert_eq!(code(&mut server, HOME, &request, START), "2.04");
        let expected = "</m>;rt=\"oma.lwm2m\",</m/3/0>".parse().unwrap();
        assert_eq!(server.by_endpoint("dev").unwrap().objects, expected);
    }

    #[test]
    fn an_update_that_does_not_list_the_content_formats_keeps_them() {
        let mut server = server();
        let uri = "/rd?ep=dev&lt=60&lwm2m=1.1";
        let register = request(CON, POST, uri, "</>;ct=\"60 110\",</1/0>");
        assert_eq!(code(&mut server, HOME, &register, START), "2.01");
        let id = server.by_endpoint("dev").unwrap().id;
        for (objects, expected) in [("</3/0>", vec![60, 110]), ("</>;ct=112,</3/0>", vec![112])] {
            let request = update(id.as_str(), "", objects);
            assert_eq!(code(&mut server, HOME, &request, START), "2.04");
            let objects = &server.by_endpoint("dev").unwrap().objects;
            assert_eq!(objects.content_formats, expected);
            assert_eq!(
                objects.objects,
                "</3/0>".parse::<ObjectLinks>().unwrap().objects
            );
        }
    }

    #[test]
    fn a_registration_ends_when_its_lifetime_and_the_grace_pass() {
        let mut server = server();
        let id = register(&mut server, HOME, "dev", 60);
        let longer = register(&mut server, AWAY, "other", 600);
        events(&mut server);

        // An Update in the grace is in time.
        let grace = Config::default().grace;
        let updated = START + seconds(60) + grace - seconds(1);
        server.handle_timeout(updated);
        let request = update(&id, "", "");
        assert_eq!(code(&mut server, HOME, &request, updated), "2.04");
        events(&mut server);

        let end = updated + seconds(60) + grace;
        assert!(server.poll_timeout().unwrap() <= end);
        server.handle_timeout(end - Duration::from_nanos(1));
        assert_eq!(events(&mut server), []);
        assert_eq!(server.poll_timeout(), Some(end));
        server.handle_timeout(end);
        let [Event::Expired(registration)] = &events(&mut server)[..] else {
            panic!("not one event");
        };
        assert_eq!(registration.id.as_str(), id);
        assert_eq!(server.by_address(&HOME), None);
        assert!(server.by_id(&longer).is_some());
        let request = update(&id, "", "");
        assert_eq!(code(&mut server, HOME, &request, end), "4.04");
    }

    #[test]
    fn an_update_after_the_end_is_too_late_even_before_the_timeout_is_handled() {
        let mut server = server();
        let id = register(&mut server, HOME, "dev", 60);
        let end = server.by_id(&id).unwrap().expires_at.unwrap();
        let request = update(&id, "", "");
        assert_eq!(code(&mut server, HOME, &request, end), "4.04");
        assert!(matches!(events(&mut server)[..], [_, Event::Expired(_)]));
    }

    #[test]
    fn a_registration_with_no_lifetime_does_not_end() {
        let mut server = server();
        let id = register(&mut server, HOME, "dev", 0);
        assert_eq!(server.poll_timeout(), None);
        server.handle_timeout(Duration::MAX);
        assert!(server.by_id(&id).is_some());

        let request = update(&id, "?lt=60", "");
        assert_eq!(code(&mut server, HOME, &request, START), "2.04");
        server.handle_timeout(server.poll_timeout().unwrap());
        assert_eq!(server.registrations().len(), 0);
    }

    #[test]
    fn a_repeated_deregister_is_answered_the_same() {
        let mut server = server();
        let id = register(&mut server, HOME, "dev", 60);
        events(&mut server);
        let request = deregister(&id);
        assert_eq!(code(&mut server, HOME, &request, START), "2.02");
        assert_eq!(code(&mut server, HOME, &request, START), "2.02");
        assert!(matches!(events(&mut server)[..], [Event::Deregistered(_)]));
        // Another one has nothing to end.
        assert_eq!(code(&mut server, HOME, &deregister(&id), START), "4.04");
    }

    #[test]
    fn a_client_whose_address_changed_stays_registered_at_the_new_one() {
        let mut server = server();
        let id = register(&mut server, HOME, "dev", 60);
        let request = update(&id, "", "");
        assert_eq!(code(&mut server, AWAY, &request, START), "2.04");
        let registration = server.by_endpoint("dev").unwrap();
        assert_eq!(registration.address, AWAY);
        assert_eq!(registration.id.as_str(), id);
        assert_eq!(server.by_address(&AWAY), Some(registration));
        assert_eq!(server.by_address(&HOME), None);
        // The old address is forgotten, and the new one is not.
        server.handle_timeout(START + seconds(100));
        let request = update(&id, "?lt=1000", "");
        assert_eq!(
            code(&mut server, AWAY, &request, START + seconds(100)),
            "2.04"
        );
        server.handle_timeout(START + seconds(500));
        assert_eq!(server.peers.keys().collect::<Vec<_>>(), [&AWAY]);
    }

    #[test]
    fn a_client_whose_address_another_took_stays_registered() {
        let mut server = server();
        let old = register(&mut server, HOME, "dev", 60);
        let new = register(&mut server, HOME, "other", 60);
        assert_eq!(server.registrations().len(), 2);
        assert_eq!(server.by_address(&HOME).unwrap().id.as_str(), new);

        // It sends an Update from where it is now.
        let request = update(&old, "", "");
        assert_eq!(code(&mut server, AWAY, &request, START), "2.04");
        assert_eq!(server.by_address(&AWAY).unwrap().id.as_str(), old);
        assert_eq!(server.by_address(&HOME).unwrap().id.as_str(), new);
    }

    /// Allows a name to the identity, here the host, that it starts with.
    struct ByHost;

    impl Access<Address> for ByHost {
        fn register(&mut self, from: &Address, register: &Register) -> Result<String, Refusal> {
            match &register.endpoint {
                None => Ok(from.0.to_owned()),
                Some(name) if name == "banned" => Err(Refusal::Forbidden),
                Some(name) if name.starts_with(from.0) => Ok(name.clone()),
                Some(_) => Err(Refusal::UnknownEndpoint),
            }
        }

        fn owns(&mut self, from: &Address, registration: &Registration<Address>) -> bool {
            from.0 == registration.address.0
        }
    }

    #[test]
    fn who_may_register_is_decided_by_the_access() {
        let config = Config::default();
        let mut server = Server::with_access(config, count as fn(&mut [u8]), ByHost);
        let banned = register_request("banned", 60);
        assert_eq!(code(&mut server, HOME, &banned, START), "4.03");
        let other = register_request("away", 60);
        assert_eq!(code(&mut server, HOME, &other, START), "4.00");
        assert_eq!(events(&mut server), []);

        // The name is the one of the identity.
        let unnamed = request(CON, POST, "/rd?lt=60&lwm2m=1.1", OBJECTS);
        assert_eq!(code(&mut server, HOME, &unnamed, START), "2.01");
        assert_eq!(server.by_endpoint("home").unwrap().address, HOME);
    }

    #[test]
    fn only_the_identity_that_registered_updates_and_deregisters() {
        let config = Config::default();
        let mut server = Server::with_access(config, count as fn(&mut [u8]), ByHost);
        let id = register(&mut server, HOME, "home", 60);
        events(&mut server);
        let before = server.by_id(&id).cloned();
        for request in [update(&id, "?lt=1", ""), deregister(&id)] {
            assert_eq!(code(&mut server, AWAY, &request, START), "4.04");
        }
        assert_eq!(server.by_id(&id).cloned(), before);
        assert_eq!(events(&mut server), []);

        let moved = (HOME.0, 99);
        assert_eq!(
            code(&mut server, moved, &update(&id, "", ""), START),
            "2.04"
        );
        assert_eq!(code(&mut server, moved, &deregister(&id), START), "2.02");
    }

    #[test]
    fn a_full_server_refuses_new_clients_and_keeps_the_ones_it_has() {
        let config = Config {
            max_registrations: 1,
            ..Config::default()
        };
        let mut server = server_with(config);
        let id = register(&mut server, HOME, "dev", 60);
        let other = register_request("other", 60);
        assert_eq!(code(&mut server, AWAY, &other, START), "5.03");
        assert!(server.by_id(&id).is_some());
        // The one it has may register again.
        register(&mut server, AWAY, "dev", 60);
        assert_eq!(server.registrations().len(), 1);
    }

    #[test]
    fn a_list_of_objects_that_is_too_large_is_refused() {
        let config = Config {
            max_objects_size: OBJECTS.len(),
            ..Config::default()
        };
        let mut server = server_with(config);
        let id = register(&mut server, HOME, "dev", 60);
        let longer = format!("{OBJECTS},</5>");
        let request = update(&id, "", &longer);
        assert_eq!(code(&mut server, HOME, &request, START), "4.13");
        assert_eq!(server.by_id(&id).unwrap().objects.to_string(), OBJECTS);
    }

    #[test]
    fn a_flood_of_addresses_is_forgotten_and_evicts_no_client() {
        let config = Config {
            max_unregistered: 10,
            ..Config::default()
        };
        let mut server = server_with(config);
        let id = register(&mut server, HOME, "dev", 600);
        for port in 0..1000 {
            let request = request(CON, 1, "/", "");
            assert_eq!(code(&mut server, ("flood", port), &request, START), "4.04");
        }
        assert_eq!(server.peers.len(), 11);
        assert_eq!(server.by_address(&HOME).unwrap().id.as_str(), id);
        // A new client gets in.
        register(&mut server, AWAY, "new", 600);

        let forgotten = server.poll_timeout().unwrap();
        assert_eq!(forgotten, START + config.exchange.exchange_lifetime());
        server.handle_timeout(forgotten);
        assert_eq!(server.peers.len(), 2);
        assert_eq!(server.registrations().len(), 2);
    }

    #[test]
    fn clients_that_come_and_go_leave_nothing_behind() {
        let mut server = server();
        for port in 0..100 {
            let id = register(&mut server, ("host", port), "dev", 60);
            if port % 2 == 0 {
                let request = update(&id, "", "");
                assert_eq!(code(&mut server, AWAY, &request, START), "2.04");
            }
            if port % 3 == 0 {
                let request = deregister(&id);
                assert_eq!(code(&mut server, HOME, &request, START), "2.02");
            }
        }
        while let Some(at) = server.poll_timeout() {
            server.handle_timeout(at);
        }
        assert_eq!(server.registrations().len(), 0);
        assert!(server.peers.is_empty() && server.forgetting.is_empty());
        assert!(server.exchange_timers.is_empty() && server.ready.is_empty());
    }

    #[test]
    fn a_message_of_the_server_is_sent_again_until_it_is_acknowledged() {
        let mut server = server();
        register(&mut server, HOME, "dev", 600);
        let message = request(CON, 1, "/3/0", "");
        let peer = server.peers.get_mut(&HOME).unwrap();
        let id = peer.exchanges.send(message).unwrap();
        server.schedule(&HOME);
        let first = sent(&mut server, START);
        assert_eq!(first.len(), 1);

        let again = server.poll_timeout().unwrap();
        assert!(again <= START + seconds(3));
        server.handle_timeout(again);
        assert_eq!(sent(&mut server, again), first);
        let [high, low] = id.to_be_bytes();
        server.receive(HOME, &[0x60, 0, high, low], again);
        let expires_at = server.by_endpoint("dev").unwrap().expires_at;
        assert_eq!(server.poll_timeout(), expires_at);
    }

    #[test]
    fn a_registration_can_be_removed() {
        let mut server = server();
        let id = register(&mut server, HOME, "dev", 0);
        events(&mut server);
        let removed = server.remove(&id, START).unwrap();
        assert_eq!(removed.endpoint, "dev");
        assert_eq!(server.remove(&id, START), None);
        assert_eq!(server.by_address(&HOME), None);
        assert_eq!(events(&mut server), []);
        let request = update(&id, "", "");
        assert_eq!(code(&mut server, HOME, &request, START), "4.04");
    }
}
