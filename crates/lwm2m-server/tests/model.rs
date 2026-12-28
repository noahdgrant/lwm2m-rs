//! Random steps, after each of which the server has to agree with a model of it that is only a
//! list. The devices have a place of their own, so that a request which reaches another device than
//! the one it is for is found too.

mod common;

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    time::Duration,
};

use common::{Address, START, TestServer, content, events, response, seconds, server_with};
use lwm2m_core::{
    coap::{CoapOption, MessageClass, MessageType, Packet, RequestType, ResponseType},
    observe::{self, Action},
    path::Path,
};
use lwm2m_server::{
    Config, Content, Event, ObservationEnd, ObservationId, Observe, RegistrationId, Request,
    RequestError, RequestId,
};

const LIFETIMES: [u64; 3] = [0, 40, 300];
const MAX_REQUESTS: usize = 5;
const MAX_OBSERVATIONS: usize = 2;
/// The size of the blocks of large notifications.
const BLOCK: usize = 1024;
/// The device that answers with one more notification when it is told to stop.
const STUBBORN: Number = 0;
/// The object that is read of the first device. Each device has another, which says whom a request
/// is for.
const FIRST_OBJECT: u16 = 1000;

/// Xorshift, so that a failure comes again.
struct Rng(u64);

impl Rng {
    fn below(&mut self, limit: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 32) as usize % limit
    }
}

/// The number of a device.
type Number = u16;

fn endpoint(device: Number) -> String {
    format!("device-{device}")
}

#[derive(Clone, Copy, PartialEq)]
enum State {
    Registered,
    /// It ended, and the device may still be at the address.
    Dropped,
}

struct Known {
    id: RegistrationId,
    device: Number,
    state: State,
    address: Address,
    lifetime: u64,
    expires_at: Option<Duration>,
    /// For a device in Queue Mode that is awake.
    awake_until: Option<Duration>,
    /// What the events say.
    is_asleep: bool,
}

impl Known {
    fn sleeps(&self) -> bool {
        has_queue_mode(self.device) && self.awake_until.is_none()
    }
}

/// Whether a device registers in Queue Mode.
fn has_queue_mode(device: Number) -> bool {
    (5..Number::MAX).contains(&device)
}

struct Observed {
    device: RegistrationId,
    path: Path,
    /// Whether there were values.
    begun: bool,
    /// When it has to end, before there are values, also after the device registered again.
    deadline: Option<Duration>,
    /// The rest of a large notification is awaited.
    fetching: bool,
    /// The last notification has begun to come.
    ending: bool,
}

/// What a device notifies of, until it is told not to.
struct Notifying {
    device: Number,
    /// The registration it was asked for.
    registration: Option<RegistrationId>,
    token: Vec<u8>,
    path: String,
    /// The last large notification, with no block option.
    large: Option<Packet>,
    /// It has sent the last.
    ended: bool,
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Small,
    Large,
    /// A large value with no sequence number.
    LargeLast,
    LargeError,
    /// Large, and the first block is of no use.
    Unusable,
    /// The same with no sequence number.
    UnusableLast,
}

struct World {
    server: TestServer,
    config: Config,
    now: Duration,
    /// The one that was heard last is last.
    known: Vec<Known>,
    /// Where each device really is, one at each address. One whose address another got is at none
    /// until it sends something.
    places: BTreeMap<Address, Number>,
    /// The devices an Update of which came late from an address they are not at, until they are
    /// heard again. The server cannot know, and its docs say so.
    misplaced: BTreeSet<Number>,
    /// The last registration each device made.
    last_ids: BTreeMap<Number, RegistrationId>,
    /// How many requests reached another device as one of the two was misplaced.
    astray: usize,
    /// The requests that have not ended: the registration, and when they have to end.
    requests: BTreeMap<RequestId, (RegistrationId, Duration)>,
    /// The observations that have not ended.
    observations: BTreeMap<ObservationId, Observed>,
    /// How many observations started again.
    restarted: usize,
    notifying: Vec<Notifying>,
    /// How many notifications the application got.
    notified: usize,
    /// How many of them were large.
    put_together: usize,
    /// How many could not be had whole.
    lost: usize,
    /// The requests that were sent, and when first, to know those that are sent again.
    sent: BTreeMap<(Vec<u8>, u16), Duration>,
    /// When each device was last sent a request, or one again.
    last_asked: BTreeMap<Number, Duration>,
    /// The messages that told a device to stop, by their token.
    cancels: BTreeMap<Vec<u8>, BTreeSet<u16>>,
    /// The requests that the server knows no answer of, by where they went.
    outstanding: BTreeMap<Address, Vec<Outstanding>>,
    /// How many were for as long as they count.
    unheard: usize,
    /// What the server sent before the answer that was awaited.
    undelivered: VecDeque<(Address, Vec<u8>)>,
    sequence: u32,
    message_id: u16,
}

/// A request that nothing says the device has.
struct Outstanding {
    message_id: u16,
    token: Vec<u8>,
    first_sent: Duration,
    /// Whether it ends an observation, so that a notification does not answer it.
    stops: bool,
}

/// How long one counts, whatever became of it (EXCHANGE_LIFETIME: RFC 7252, sections 4.7 and 4.8.2).
const COUNTS: Duration = Duration::from_secs(247);

impl World {
    fn new(max_unregistered_addresses: usize) -> Self {
        let mut config = Config::default();
        config.max_requests = MAX_REQUESTS;
        config.max_observations = MAX_OBSERVATIONS;
        config.max_unregistered_addresses = max_unregistered_addresses;
        Self {
            server: server_with(config.clone()),
            config,
            now: START,
            known: Vec::new(),
            places: BTreeMap::new(),
            misplaced: BTreeSet::new(),
            last_ids: BTreeMap::new(),
            astray: 0,
            requests: BTreeMap::new(),
            observations: BTreeMap::new(),
            restarted: 0,
            notifying: Vec::new(),
            notified: 0,
            put_together: 0,
            lost: 0,
            sent: BTreeMap::new(),
            last_asked: BTreeMap::new(),
            cancels: BTreeMap::new(),
            outstanding: BTreeMap::new(),
            unheard: 0,
            undelivered: VecDeque::new(),
            sequence: 0,
            message_id: 0,
        }
    }

    fn awake_until(&self, device: Number) -> Option<Duration> {
        has_queue_mode(device).then_some(self.now + self.config.awake_time)
    }

    /// Notes that something came from a device. `surely` is whether the server has to know that it
    /// did. Otherwise it may have forgotten what the message is about. The time that the device is
    /// awake counts from `at`, unless it was heard since.
    fn heard(&mut self, id: RegistrationId, at: Duration, surely: bool) {
        if let Some(index) = self.position(id) {
            let known = &self.known[index];
            let until = has_queue_mode(known.device).then_some(at + self.config.awake_time);
            let until = until.max(known.awake_until);
            if until <= Some(self.now) {
                return;
            }
            let registration = self.server.by_id(&id);
            if surely || registration.is_some_and(|known| known.awake_until == until) {
                self.known[index].awake_until = until;
            }
        }
    }

    /// The registration at an address, if it is of the device that a request is for.
    fn asked(&self, address: Address, request: &Packet) -> Option<RegistrationId> {
        let known = self.at(address)?;
        (known.device == meant(request)).then_some(known.id)
    }

    /// Someone who does not register sends something from an address, which says nothing of the
    /// device that is known there.
    fn intrude(&mut self, from: Address, what: usize, id: Option<RegistrationId>) {
        let of_another = id.map(|id| format!("/rd/{id}?lt=-1"));
        let (method, path) = match (what, &of_another) {
            (0, _) => (RequestType::Post, "/rd?ep=new&lt=60&lwm2m=9.0"),
            (1, Some(path)) => (RequestType::Post, path.as_str()),
            // A Send with nothing in it.
            (2, _) => (RequestType::Post, "/dp"),
            _ => (RequestType::Get, "/3/0"),
        };
        let registered = id.filter(|id| what == 1 && self.position(*id).is_none());
        let (code, _) = self.ask(from, method, path);
        assert!(code.starts_with("4."), "{code}");
        if let Some(id) = registered {
            // One whose registration has ended.
            self.stranger(id, from);
        }
        // Nor does a ping, nor an acknowledgement of nothing.
        self.message_id += 1;
        let [high, low] = self.message_id.to_be_bytes();
        self.server.receive(from, &[0x40, 0, high, low], self.now);
        // The IDs of the server's requests are low here.
        self.server.receive(from, &[0x60, 0, 0xFF, low], self.now);
        self.check();
    }

    fn expires_at(&self, lifetime: u64) -> Option<Duration> {
        (lifetime > 0).then(|| self.now + seconds(lifetime) + self.config.grace)
    }

    /// Sends the server a request, and gives the code of the answer and the last segment of its
    /// location. The server may send others first.
    fn ask(&mut self, from: Address, method: RequestType, path: &str) -> (String, Vec<u8>) {
        self.message_id += 1;
        let mut request = Packet::new();
        request.header.set_type(MessageType::Confirmable);
        request.header.code = MessageClass::Request(method);
        request.header.message_id = self.message_id;
        let (path, query) = path.split_once('?').unwrap_or((path, ""));
        for segment in path.split('/').skip(1) {
            request.add_option(CoapOption::UriPath, segment.into());
        }
        for parameter in query.split('&').filter(|text| !text.is_empty()) {
            request.add_option(CoapOption::UriQuery, parameter.into());
        }
        if path == "/rd" {
            request.payload = b"</3/0>".to_vec();
        }
        self.server
            .receive(from, &request.to_bytes().unwrap(), self.now);
        let answer = loop {
            let (to, datagram) = self.server.poll_transmit(self.now).unwrap();
            let packet = Packet::from_bytes(&datagram).unwrap();
            if to == from {
                break packet;
            }
            // For the device that is alone at an address again.
            self.undelivered.push_back((to, datagram));
        };
        assert_eq!(answer.header.message_id, self.message_id);
        let location = answer.get_option(CoapOption::LocationPath);
        let location = location.and_then(|segments| segments.back().cloned());
        (answer.header.get_code(), location.unwrap_or_default())
    }

    /// The registrations that have not ended.
    fn registered(&self) -> impl Iterator<Item = &Known> {
        self.known
            .iter()
            .filter(|known| known.state == State::Registered)
    }

    fn position(&self, id: RegistrationId) -> Option<usize> {
        self.known
            .iter()
            .position(|known| known.id == id && known.state == State::Registered)
    }

    /// Puts a device where it sends from.
    fn place(&mut self, device: Number, address: Address) {
        self.places.retain(|_, other| *other != device);
        self.places.insert(address, device);
        self.misplaced.remove(&device);
    }

    fn register(&mut self, device: Number, address: Address, lifetime: u64) {
        self.place(device, address);
        let endpoint = endpoint(device);
        let uri = format!("/rd?ep={endpoint}&lt={lifetime}&lwm2m=1.1");
        let uri = if has_queue_mode(device) {
            uri + "&Q"
        } else {
            uri
        };
        let old = self.last_ids.get(&device).copied();
        let (code, location) = self.ask(address, RequestType::Post, &uri);
        assert_eq!(code, "2.01");
        let id = location.as_slice().try_into().unwrap();
        self.known
            .retain(|known| known.device != device || known.state == State::Dropped);
        self.last_ids.insert(device, id);
        // What waits for one in Queue Mode goes on. The rest has ended, which the events say.
        if has_queue_mode(device) {
            for (of, _) in self
                .requests
                .values_mut()
                .filter(|(of, _)| Some(*of) == old)
            {
                *of = id;
            }
        }
        // So does what is observed. What had values is asked for once more.
        let deadline = self.now + self.config.request_timeout;
        for observed in self.observations.values_mut() {
            if Some(observed.device) != old {
                continue;
            }
            observed.device = id;
            observed.fetching = false;
            observed.ending = false;
            if observed.begun {
                observed.deadline = Some(deadline);
            }
        }
        self.known.push(Known {
            id,
            device,
            state: State::Registered,
            address,
            lifetime,
            expires_at: self.expires_at(lifetime),
            awake_until: self.awake_until(device),
            is_asleep: false,
        });
    }

    /// A device sends an Update from where it is now. If it is not registered any more, it
    /// registers.
    fn update(&mut self, device: Number, from: Address) {
        self.place(device, from);
        let id = self.last_ids[&device];
        self.receive_update(id, from);
        if self.position(id).is_none() {
            self.register(device, from, 300);
        }
    }

    /// An Update comes from an address the device had before, or for a registration it had.
    fn late_update(&mut self, id: RegistrationId, from: Address) {
        self.receive_update(id, from);
        if let Some(index) = self.position(id) {
            let device = self.known[index].device;
            if self.places.get(&from) == Some(&device) {
                self.misplaced.remove(&device);
            } else {
                self.misplaced.insert(device);
            }
        }
    }

    fn receive_update(&mut self, id: RegistrationId, from: Address) {
        let (code, _) = self.ask(from, RequestType::Post, &format!("/rd/{id}"));
        let index = self.position(id);
        assert_eq!(code, if index.is_some() { "2.04" } else { "4.04" });
        if let Some(index) = index {
            let mut known = self.known.remove(index);
            known.address = from;
            known.expires_at = self.expires_at(known.lifetime);
            known.awake_until = self.awake_until(known.device);
            self.known.push(known);
        } else {
            self.stranger(id, from);
        }
    }

    /// A device sends a De-register. The answer is lost, so that it still does what it is asked.
    fn deregister(&mut self, device: Number, from: Address) {
        self.place(device, from);
        let id = self.last_ids[&device];
        let (code, _) = self.ask(from, RequestType::Delete, &format!("/rd/{id}"));
        let index = self.position(id);
        assert_eq!(code, if index.is_some() { "2.02" } else { "4.04" });
        if let Some(index) = index {
            let mut known = self.known.remove(index);
            known.address = from;
            known.state = State::Dropped;
            self.known.push(known);
        } else {
            self.stranger(id, from);
        }
    }

    /// One that is not registered was heard at an address.
    fn stranger(&mut self, id: RegistrationId, address: Address) {
        self.known.push(Known {
            id,
            device: Number::MAX,
            state: State::Dropped,
            address,
            lifetime: 0,
            expires_at: None,
            awake_until: None,
            is_asleep: false,
        });
    }

    /// The application ends a registration, and the device does not know.
    fn remove(&mut self, id: RegistrationId) {
        let removed = self.server.remove(&id, self.now).is_some();
        let index = self.position(id);
        assert_eq!(removed, index.is_some());
        if let Some(index) = index {
            self.known[index].state = State::Dropped;
        }
    }

    /// The registration that requests to an address go to: that of the device that was heard
    /// there last, if it has not ended.
    fn at(&self, address: Address) -> Option<&Known> {
        self.known
            .iter()
            .rev()
            .find(|known| known.address == address)
            .filter(|known| known.state == State::Registered)
    }

    fn send(&mut self, id: RegistrationId, timeout: Duration) {
        // One that is not registered is not sent any, whatever it is.
        let device = self
            .position(id)
            .map_or(0, |index| self.known[index].device);
        let path = Path::Object(FIRST_OBJECT + device);
        let request = Request::read(path).with_timeout(timeout);
        let result = self.server.send(&id, &request, self.now);
        match (result, self.refusal(id)) {
            (Ok(request), None) => {
                self.requests.insert(request, (id, self.now + timeout));
            }
            (result, refused) => assert_eq!(result.err(), refused),
        }
    }

    /// Why the server does not send one more request to a device.
    fn refusal(&self, id: RegistrationId) -> Option<RequestError> {
        let known = self.registered().find(|known| known.id == id);
        let requests = self.requests.values().filter(|(of, _)| *of == id);
        let waiting = |observed: &&Observed| observed.device == id && !observed.begun;
        let waiting = self.observations.values().filter(waiting);
        match known {
            None => Some(RequestError::NotRegistered),
            Some(known)
                if !known.sleeps() && self.at(known.address).map(|at| at.id) != Some(id) =>
            {
                Some(RequestError::AddressTaken)
            }
            Some(_) if requests.count() + waiting.count() >= MAX_REQUESTS => {
                Some(RequestError::TooManyRequests)
            }
            Some(_) => None,
        }
    }

    fn observe(&mut self, id: RegistrationId, instance: u16) {
        let device = self
            .position(id)
            .map_or(0, |index| self.known[index].device);
        let path = Path::Instance(FIRST_OBJECT + device, instance);
        let result = {
            let what = Observe::new(path).with_timeout(self.config.request_timeout);
            self.server.observe(&id, &what, self.now)
        };
        let of_device = |(_, observed): &(_, &Observed)| observed.device == id;
        let of_device: Vec<_> = self.observations.iter().filter(of_device).collect();
        let same = of_device.iter().find(|(_, observed)| observed.path == path);
        let refused = self.refusal(id).or(match same {
            Some((same, _)) => Some(RequestError::AlreadyObserved(**same)),
            None if of_device.len() >= MAX_OBSERVATIONS => Some(RequestError::TooManyObservations),
            None => None,
        });
        match (result, refused) {
            (Ok(observation), None) => {
                let observed = Observed {
                    device: id,
                    path,
                    begun: false,
                    deadline: Some(self.now + self.config.request_timeout),
                    fetching: false,
                    ending: false,
                };
                self.observations.insert(observation, observed);
            }
            (result, refused) => assert_eq!(result.err(), refused),
        }
    }

    /// Something a device observes changes. The application gets it when the device is where the
    /// server knows it. One that is `late` was sent from there, whoever is there now.
    fn notify(&mut self, index: usize, confirmable: bool, kind: Kind, late: bool) {
        let Some(notifying) = self.notifying.get(index).filter(|known| !known.ended) else {
            return;
        };
        let path = notifying.path.clone();
        // The device observes the same more than once when it was not told to stop.
        let is_last = (self.notifying.iter().rev())
            .find(|notifying| notifying.path == path)
            .is_some_and(|last| last.token == notifying.token);
        let place = self.places.iter().find(|(_, at)| **at == notifying.device);
        let place = place.map(|(address, _)| *address);
        // A request that went astray may have been to another device.
        let of_path = |observed: &&mut Observed| observed.path.to_string() == path;
        let known = &self.known;
        let address_of = |observed: &Observed| {
            let registered = known
                .iter()
                .filter(|known| known.state == State::Registered);
            let mut registered = registered.filter(|known| known.id == observed.device);
            registered.next().map(|known| known.address)
        };
        let observed = self.observations.values_mut().find(of_path);
        let address = observed.as_ref().and_then(|observed| address_of(observed));
        let Some(from) = (if late { address } else { place }) else {
            return;
        };
        let current = known.iter().rev().find(|known| known.address == from);
        let current = current.filter(|known| known.state == State::Registered);
        let current = current.map(|known| known.id);
        // It tells that the device is awake only if it is of what is known to be there.
        let own = notifying
            .registration
            .filter(|registration| Some(*registration) == current);
        let is_observed = observed
            .as_ref()
            .is_some_and(|observed| is_last && observed.deadline.is_none());
        let wanted = observed.filter(|_| address == Some(from));

        self.message_id += 1;
        self.sequence += 1;
        let mut packet = values(&path, self.sequence);
        if kind != Kind::Small {
            packet = large(&path, self.sequence);
        }
        if matches!(
            kind,
            Kind::LargeLast | Kind::LargeError | Kind::UnusableLast
        ) {
            packet.clear_option(CoapOption::Observe);
        }
        if kind == Kind::LargeError {
            packet.header.code = MessageClass::Response(ResponseType::NotFound);
        }
        if let Some(notifying) = self.notifying.get_mut(index) {
            packet.set_token(notifying.token.clone());
            notifying.ended = observe::sequence(&packet).is_none();
            if kind != Kind::Small {
                notifying.large = Some(packet.clone());
                packet.payload.truncate(BLOCK);
                packet.add_option(CoapOption::Block2, vec![0b1110]);
            }
            if matches!(kind, Kind::Unusable | Kind::UnusableLast) {
                if confirmable {
                    // More than the server takes.
                    packet.add_option(CoapOption::Size2, vec![1, 0x11, 0x70]);
                } else {
                    // Less than the option for blocks says.
                    packet.payload.truncate(BLOCK / 2);
                }
            }
        }
        packet.header.message_id = self.message_id;
        if confirmable {
            packet.header.set_type(MessageType::Confirmable);
        } else {
            packet.header.set_type(MessageType::NonConfirmable);
        }

        let is_final = observe::sequence(&packet).is_none();

        // How many values the application gets now, and how many are lost.
        let mut values = 0..=0;
        let mut lost = 0;
        if let Some(observed) = wanted
            && !observed.ending
        {
            let valid = is_last && observed.deadline.is_none();
            if kind == Kind::Small {
                values = valid.into()..=1;
            } else if valid {
                observed.fetching = true;
                observed.ending = is_final;
                // The other that has the address is not asked for the rest.
                let unusable = matches!(kind, Kind::Unusable | Kind::UnusableLast);
                lost = usize::from(unusable || current != Some(observed.device));
            }
        }
        let before = (self.notified, self.lost);
        self.note_answer(from, &packet);
        self.server
            .receive(from, &packet.to_bytes().unwrap(), self.now);
        if let Some(own) = own {
            self.heard(own, self.now, is_observed);
        }
        self.check();
        assert!(values.contains(&(self.notified - before.0)));
        assert_eq!(self.lost - before.1, lost);
    }

    /// What a device answers to a request for a block, with no ETag to say of what.
    fn block(&self, to: Address, request: &Packet) -> Packet {
        let path = path_of(request);
        // Two were asked for the same when one of them was misplaced. The other has nothing to say
        // that its blocks are not of this notification.
        let notifying = self.notifying.iter().rev().find(|known| known.path == path);
        let notifying = notifying.filter(|known| self.places.get(&to) == Some(&known.device));
        let Some(whole) = notifying.and_then(|notifying| notifying.large.as_ref()) else {
            return response(ResponseType::NotFound);
        };
        assert_eq!(
            request.get_first_option(CoapOption::Block2).unwrap(),
            &[0b1_0110]
        );
        let mut block = whole.clone();
        block.clear_option(CoapOption::Observe);
        block.payload.drain(..BLOCK);
        block.add_option(CoapOption::Block2, vec![0b1_0110]);
        block
    }

    fn pass(&mut self, time: Duration) {
        self.now += time;
        let now = self.now;
        self.server.handle_timeout(now);
        for known in &mut self.known {
            if known.expires_at.is_some_and(|at| at <= now) {
                known.state = State::Dropped;
            }
            if known.awake_until.is_some_and(|at| at <= now) {
                known.awake_until = None;
            }
        }
    }

    /// Checks that there is no other request that an address may still acknowledge.
    fn check_outstanding(&mut self, to: Address, request: &Packet) {
        let now = self.now;
        let outstanding = self.outstanding.entry(to).or_default();
        let before = outstanding.len();
        outstanding.retain(|one| one.first_sent + COUNTS > now);
        self.unheard += before - outstanding.len();
        let message_id = request.header.message_id;
        if outstanding.iter().any(|one| one.message_id == message_id) {
            return;
        }
        outstanding.push(Outstanding {
            message_id,
            token: request.get_token().to_vec(),
            first_sent: now,
            stops: observe::action(request) == Some(Action::Deregister),
        });
        // An address that the server had to forget is a new one.
        let is_known = self.config.max_unregistered_addresses > 2;
        assert!(!is_known || outstanding.len() == 1, "more than NSTART");
    }

    /// Notes what the server gets from an address.
    fn note_answer(&mut self, from: Address, answer: &Packet) {
        let id = answer.header.message_id;
        let ends = matches!(
            answer.header.get_type(),
            MessageType::Acknowledgement | MessageType::Reset
        );
        let is_notification = observe::sequence(answer).is_some();
        let outstanding = self.outstanding.entry(from).or_default();
        outstanding.retain(|one| match ends {
            true => one.message_id != id,
            false => one.token != answer.get_token() || one.stops && is_notification,
        });
    }

    /// Checks that a request the server sends does not reach another device.
    /// Gives whether it was not sent before.
    fn check_receiver(&mut self, to: Address, request: &Packet) -> bool {
        let meant = meant(request);
        self.last_asked.insert(meant, self.now);
        let message = (request.get_token().to_vec(), request.header.message_id);
        let is_new = !self.sent.contains_key(&message);
        self.sent.entry(message).or_insert(self.now);
        // The rest of what a device began to send is asked for in any case, and a request to stop
        // may go when an earlier transmission of it did.
        let goes_on = request.get_option(CoapOption::Block2).is_some()
            || observe::action(request) == Some(Action::Deregister);
        if is_new && !goes_on {
            let known = self.registered().find(|known| known.device == meant);
            assert!(!known.is_some_and(Known::sleeps), "{meant} sleeps");
        }
        let Some(receiver) = self.places.get(&to).filter(|device| **device != meant) else {
            return is_new;
        };
        // What is only sent again does no harm if it is a read, or if the device is not registered, and
        // so ignores it (LwM2M Core 1.1, section 6.3).
        let is_read = matches!(
            request.header.code,
            MessageClass::Request(RequestType::Get | RequestType::Fetch)
        ) && observe::action(request) != Some(Action::Register);
        let is_ignored = !self.registered().any(|known| known.device == *receiver);
        if !is_new && (is_read || is_ignored) {
            return is_new;
        }
        assert!(
            self.misplaced.contains(&meant) || self.misplaced.contains(receiver),
            "device {receiver} got a request for device {meant}"
        );
        self.astray += 1;
        is_new
    }

    /// Has the devices answer some of what they are sent, sometimes wrongly.
    fn deliver(&mut self, rng: &mut Rng) {
        while let Some((to, datagram)) =
            (self.undelivered.pop_front()).or_else(|| self.server.poll_transmit(self.now))
        {
            let packet = Packet::from_bytes(&datagram).unwrap();
            if !matches!(packet.header.code, MessageClass::Request(_)) {
                continue;
            }
            self.check_outstanding(to, &packet);
            let is_new = self.check_receiver(to, &packet);
            let asked = self.asked(to, &packet);
            let [high, low] = packet.header.message_id.to_be_bytes();
            let mut answer = content(110, "[]");
            if packet.get_option(CoapOption::Block2).is_some() {
                answer = match rng.below(4) {
                    0 => response(ResponseType::NotFound),
                    _ => self.block(to, &packet),
                };
            }
            if let Some(action) = observe::action(&packet) {
                let token = packet.get_token().to_vec();
                self.notifying.retain(|notifying| notifying.token != token);
                let path = path_of(&packet);
                self.sequence += 1;
                answer = values(&path, self.sequence);
                // Some do not observe, and give only the values there are.
                match self.places.get(&to) {
                    Some(device) if action == Action::Register && rng.below(4) > 0 => {
                        let device = *device;
                        self.notifying.push(Notifying {
                            device,
                            registration: asked,
                            token,
                            path,
                            large: None,
                            ended: false,
                        });
                    }
                    _ => answer.clear_option(CoapOption::Observe),
                }
            }
            answer.set_token(packet.get_token().to_vec());
            answer.header.set_type(MessageType::Acknowledgement);
            answer.header.message_id = packet.header.message_id;
            if observe::action(&packet) == Some(Action::Deregister) {
                let sent = self.cancels.entry(packet.get_token().to_vec()).or_default();
                sent.insert(packet.header.message_id);
                assert_eq!(sent.len(), 1, "it is told to stop once more");
                if self.places.get(&to) == Some(&STUBBORN) {
                    self.message_id += 1;
                    self.sequence += 1;
                    observe::set_sequence(&mut answer, self.sequence);
                    answer.header.set_type(MessageType::NonConfirmable);
                    answer.header.message_id = self.message_id;
                    self.server
                        .receive(to, &answer.to_bytes().unwrap(), self.now);
                    if let Some(asked) = asked {
                        self.heard(asked, self.now, is_new);
                    }
                    continue;
                }
            }
            let answer = answer.to_bytes().unwrap();
            let (from, answer) = match rng.below(8) {
                0..=2 => (to, answer),
                3 => (to, vec![0x60, 0, high, low]),
                4 => (to, vec![0x70, 0, high, low]),
                // Not from the device.
                5 => (to + 100, answer),
                _ => continue,
            };
            self.note_answer(from, &Packet::from_bytes(&answer).unwrap());
            self.server.receive(from, &answer, self.now);
            if let Some(asked) = asked.filter(|_| from == to) {
                let message = (packet.get_token().to_vec(), packet.header.message_id);
                self.heard(asked, self.sent[&message], is_new);
            }
        }
    }

    fn check(&mut self) {
        // The observations that got their last notification, or lost it.
        let mut lasts = Vec::new();
        // The registrations with a request that timed out.
        let mut timed_out = BTreeSet::new();
        for event in events(&mut self.server) {
            match event {
                Event::Answered { id, result, .. } => {
                    let (device, _) = self.requests.remove(&id).expect("ended twice");
                    if let Err(RequestError::TimedOut) = result {
                        timed_out.insert(device);
                    }
                }
                Event::Awoke(id) => {
                    if let Some(index) = self.position(id) {
                        assert!(core::mem::take(&mut self.known[index].is_asleep));
                    }
                }
                Event::FellAsleep(id) => {
                    if let Some(index) = self.position(id) {
                        let known = &mut self.known[index];
                        assert!(!known.is_asleep);
                        known.is_asleep = true;
                        // Before its time only when it did not acknowledge something, and was not
                        // heard since that was sent.
                        if let Some(until) = known.awake_until {
                            assert!(timed_out.contains(&id));
                            let heard = until - self.config.awake_time;
                            assert!(self.last_asked[&known.device] >= heard);
                        }
                        known.awake_until = None;
                    }
                }
                Event::Observed { id, result, .. } => {
                    let observed = self.observations.get_mut(&id).expect("ended before");
                    assert!(observed.deadline.take().is_some(), "observed twice");
                    if let Err(RequestError::TimedOut) = result {
                        timed_out.insert(observed.device);
                    }
                    assert!(!observed.begun);
                    observed.begun = true;
                    if result.is_err() {
                        self.observations.remove(&id);
                    }
                }
                Event::Notified { id, result, .. } => {
                    let observed = self.observations.get_mut(&id).expect("ended before");
                    assert!(observed.begun);
                    if observed.deadline.take().is_some() {
                        assert!(result.is_ok());
                        self.restarted += 1;
                        continue;
                    }
                    if observed.ending {
                        lasts.push(id);
                    }
                    let was_fetching = core::mem::take(&mut observed.fetching);
                    let answer = match result {
                        Ok(answer) => answer,
                        Err(_) => {
                            assert!(was_fetching);
                            self.lost += 1;
                            continue;
                        }
                    };
                    let Content::Nodes(nodes) = answer.content else {
                        panic!("{:?}", answer.content);
                    };
                    // All of it is of the same device, and of the same time.
                    assert!(nodes.iter().all(|node| node.value == nodes[0].value));
                    let path = nodes[0].path.to_string();
                    assert!(path.starts_with(&format!("{}/", observed.path)));
                    self.notified += 1;
                    self.put_together += usize::from(nodes.len() > 1);
                }
                Event::ObservationEnded { id, reason, .. } => {
                    let observed = self.observations.remove(&id).expect("ended twice");
                    assert!(observed.begun);
                    if let ObservationEnd::NotRestarted(error) = reason {
                        assert!(observed.deadline.is_some());
                        // It goes on wherever the device is.
                        assert!(
                            !matches!(error, RequestError::Moved | RequestError::AddressTaken),
                            "{error}"
                        );
                        if error == RequestError::TimedOut {
                            timed_out.insert(observed.device);
                        }
                    }
                }
                _ => {}
            }
        }
        assert!(!(lasts.iter()).any(|last| self.observations.contains_key(last)));
        // Each request that is left is one to a device it can still reach, and has time left.
        for (id, deadline) in self.requests.values() {
            let known = self.registered().find(|known| known.id == *id);
            let known = known.expect("a request outlived its registration");
            let is_at = self.at(known.address).map(|at| at.id) == Some(*id);
            assert!(is_at || known.sleeps());
            assert!(*deadline > self.now);
        }
        // An observation that has values goes on whoever has the address.
        for observed in self.observations.values() {
            let known = (self.registered()).find(|known| known.id == observed.device);
            let known = known.expect("an observation outlived its registration");
            if let Some(deadline) = observed.deadline {
                let is_at = self.at(known.address).map(|at| at.id) == Some(known.id);
                assert!(is_at || known.sleeps() || observed.begun);
                assert!(deadline > self.now);
            }
        }

        let count = self.registered().count();
        assert_eq!(self.server.registrations().len(), count);
        for known in self.registered() {
            let endpoint = endpoint(known.device);
            let registration = self.server.by_id(&known.id).unwrap();
            assert_eq!(registration.id, known.id);
            assert_eq!(registration.endpoint, endpoint);
            assert_eq!(registration.address, known.address);
            assert_eq!(registration.expires_at, known.expires_at);
            assert_eq!(registration.awake_until, known.awake_until);
            assert_eq!(registration.is_asleep(), known.is_asleep);
            let by_endpoint = self.server.by_endpoint(&endpoint);
            assert_eq!(by_endpoint, Some(registration));
        }
        for address in 0..10 {
            let expected = self.at(address).map(|known| known.id);
            let found = self.server.by_address(&address).map(|found| found.id);
            assert_eq!(found, expected);
        }

        let expiries = self.registered().filter_map(|known| known.expires_at);
        let deadlines = self.requests.values().map(|(_, at)| *at);
        let sleeps = self.registered().filter_map(|known| known.awake_until);
        if let Some(next) = expiries.chain(deadlines).chain(sleeps).min() {
            assert!(self.server.poll_timeout().unwrap() <= next);
        }
    }
}

/// The values at the path of an instance, with a sequence number.
fn values(path: &str, sequence: u32) -> Packet {
    let mut packet = content(110, format!(r#"[{{"n":"{path}/0","v":{sequence}}}]"#));
    observe::set_sequence(&mut packet, sequence);
    packet
}

/// The same in more than one block.
fn large(path: &str, sequence: u32) -> Packet {
    let nodes = (0..60).map(|resource| format!(r#"{{"n":"{path}/{resource}","v":{sequence}}}"#));
    let mut packet = values(path, sequence);
    packet.payload = format!("[{}]", nodes.collect::<Vec<_>>().join(",")).into();
    assert!((BLOCK + 1..=2 * BLOCK).contains(&packet.payload.len()));
    packet
}

/// The device that a request is for.
fn meant(request: &Packet) -> Number {
    let path = path_of(request);
    let object: Number = path.split('/').nth(1).unwrap().parse().unwrap();
    object - FIRST_OBJECT
}

fn path_of(request: &Packet) -> String {
    let segments = request.get_option(CoapOption::UriPath).unwrap().iter();
    let segments = segments.map(|segment| str::from_utf8(segment).unwrap());
    segments.fold(String::new(), |path, segment| path + "/" + segment)
}

#[test]
fn the_server_agrees_with_a_simple_model() {
    let mut astray = 0;
    let mut notified = 0;
    let mut put_together = 0;
    let mut lost = 0;
    let mut unheard = 0;
    let mut restarted = 0;
    for seed in 1..=80 {
        let mut rng = Rng(0x9E37_79B9_7F4A_7C15 ^ seed);
        let mut world = World::new(if seed % 4 == 0 { 2 } else { 1000 });
        let mut ids = Vec::new();
        for _ in 0..800 {
            let address = rng.below(5) as Address;
            // One that was registered at some time, most often not long ago.
            let recent: Vec<_> = ids.iter().rev().take(12).copied().collect();
            let id = (!recent.is_empty()).then(|| recent[rng.below(recent.len())]);
            let device = rng.below(7) as Number;
            let known = world.last_ids.contains_key(&device);
            match (rng.below(20), id) {
                (0 | 1, _) | (_, None) => {
                    world.register(device, address, LIFETIMES[rng.below(3)]);
                }
                (2 | 3, _) if known => world.update(device, address),
                (4, _) if known => world.deregister(device, address),
                (5, Some(id)) => world.remove(id),
                // Not in all, so that the others show that nothing goes astray without it.
                (12, Some(id)) if seed % 2 == 0 => world.late_update(id, address),
                (6..=8, Some(id)) => world.send(id, seconds(1 + rng.below(200) as u64)),
                (9, _) => {
                    let index = rng.below(world.requests.len().max(1));
                    if let Some(id) = world.requests.keys().nth(index).copied() {
                        world.requests.remove(&id);
                        world.server.cancel(id);
                    }
                }
                (10, id) => world.intrude(address, rng.below(4), id),
                (13 | 14, Some(id)) => world.observe(id, rng.below(3) as u16),
                (15, _) => {
                    let index = rng.below(world.observations.len().max(1));
                    if let Some(id) = world.observations.keys().nth(index).copied() {
                        world.observations.remove(&id);
                        world.server.stop_observing(id);
                    }
                }
                (16..=18, _) => {
                    // Most of those that began long ago are not wanted any more.
                    let count = world.notifying.len();
                    let index = count.saturating_sub(1 + rng.below(4));
                    let kind = match rng.below(8) {
                        0..=2 => Kind::Small,
                        3 => Kind::Large,
                        4 => Kind::LargeLast,
                        5 => Kind::Unusable,
                        6 => Kind::UnusableLast,
                        _ => Kind::LargeError,
                    };
                    let (confirmable, late) = (rng.below(2) == 0, rng.below(3) == 0);
                    world.notify(index, confirmable, kind, late);
                }
                _ => world.pass(seconds(rng.below(60) as u64)),
            }
            let last = world.known.last().map(|known| known.id);
            if let Some(last) = last.filter(|last| !ids.contains(last)) {
                ids.push(last);
            }
            world.check();
            world.deliver(&mut rng);
            world.check();
        }

        assert!(seed % 2 == 0 || world.astray == 0);
        astray += world.astray;
        notified += world.notified;
        put_together += world.put_together;
        lost += world.lost;
        unheard += world.unheard;
        restarted += world.restarted;

        // Once all have gone, nothing is left to do.
        let left: Vec<_> = world.registered().map(|known| known.id).collect();
        for id in left {
            world.remove(id);
        }
        world.check();
        assert!(world.requests.is_empty() && world.observations.is_empty());
        while let Some(at) = world.server.poll_timeout() {
            world.server.handle_timeout(at);
        }
    }
    // The case that the docs have does happen here.
    assert!(astray > 0);
    assert!(unheard > 20, "{unheard}");
    assert!(notified > 50, "{notified}");
    assert!(put_together > 5, "{put_together}");
    assert!(lost > 10, "{lost}");
    assert!(restarted > 20, "{restarted}");
}
