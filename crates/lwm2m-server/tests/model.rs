//! Random steps, after each of which the server has to agree with a model of it that is only a
//! list. The devices have a place of their own, so that a request which reaches another device than
//! the one it is for is found too.

mod common;

use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

use common::{Address, START, TestServer, content, events, seconds, server_with};
use lwm2m_core::{
    coap::{CoapOption, MessageClass, MessageType, Packet, RequestType},
    observe::{self, Action},
    path::Path,
};
use lwm2m_server::{
    Config, Content, Event, ObservationId, RegistrationId, Request, RequestError, RequestId,
};

const LIFETIMES: [u64; 3] = [0, 40, 300];
const MAX_REQUESTS: usize = 5;
const MAX_OBSERVATIONS: usize = 2;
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
}

struct Observed {
    device: RegistrationId,
    path: Path,
    /// When it has to end, before there are values.
    deadline: Option<Duration>,
}

/// What a device notifies of, until it is told not to.
struct Notifying {
    device: Number,
    token: Vec<u8>,
    path: String,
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
    notifying: Vec<Notifying>,
    /// How many notifications the application got.
    notified: usize,
    sequence: u32,
    message_id: u16,
}

impl World {
    fn new() -> Self {
        let mut config = Config::default();
        config.max_requests = MAX_REQUESTS;
        config.max_observations = MAX_OBSERVATIONS;
        config.max_unregistered = 2;
        Self {
            server: server_with(config),
            config,
            now: START,
            known: Vec::new(),
            places: BTreeMap::new(),
            misplaced: BTreeSet::new(),
            last_ids: BTreeMap::new(),
            astray: 0,
            requests: BTreeMap::new(),
            observations: BTreeMap::new(),
            notifying: Vec::new(),
            notified: 0,
            sequence: 0,
            message_id: 0,
        }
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
        let (to, datagram) = self.server.poll_transmit(self.now).unwrap();
        let answer = Packet::from_bytes(&datagram).unwrap();
        assert_eq!((to, answer.header.message_id), (from, self.message_id));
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
        let (code, location) = self.ask(address, RequestType::Post, &uri);
        assert_eq!(code, "2.01");
        let id = location.as_slice().try_into().unwrap();
        self.known
            .retain(|known| known.device != device || known.state == State::Dropped);
        self.last_ids.insert(device, id);
        self.known.push(Known {
            id,
            device,
            state: State::Registered,
            address,
            lifetime,
            expires_at: self.expires_at(lifetime),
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
        let waiting = |observed: &&Observed| observed.device == id && observed.deadline.is_some();
        let waiting = self.observations.values().filter(waiting);
        match known {
            None => Some(RequestError::NotRegistered),
            Some(known) if self.at(known.address).map(|at| at.id) != Some(id) => {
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
        let result = self.server.observe(&id, &path.into(), self.now);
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
                    deadline: Some(self.now + self.config.request_timeout),
                };
                self.observations.insert(observation, observed);
            }
            (result, refused) => assert_eq!(result.err(), refused),
        }
    }

    /// Something a device observes changes. The application gets it when the device is where the
    /// server knows it.
    fn notify(&mut self, index: usize, confirmable: bool) {
        let Some(Notifying {
            device,
            token,
            path,
        }) = self.notifying.get(index)
        else {
            return;
        };
        let Some((from, _)) = self.places.iter().find(|(_, at)| *at == device) else {
            return;
        };
        let from = *from;
        self.message_id += 1;
        self.sequence += 1;
        let mut packet = values(path, self.sequence);
        packet.set_token(token.clone());
        packet.header.message_id = self.message_id;
        if confirmable {
            packet.header.set_type(MessageType::Confirmable);
        } else {
            packet.header.set_type(MessageType::NonConfirmable);
        }
        // The device observes the same more than once when it was not told to stop.
        let is_last = (self.notifying.iter().rev())
            .find(|notifying| notifying.path == *path)
            .is_some_and(|last| last.token == *token);
        let wanted = self.observations.values().find(|observed| {
            // A request that went astray may have been to another device.
            let known = self.registered().find(|known| known.id == observed.device);
            known.is_some_and(|known| known.address == from) && observed.path.to_string() == *path
        });
        let least = wanted.is_some_and(|wanted| is_last && wanted.deadline.is_none());
        let most = wanted.is_some();
        let before = self.notified;
        self.server
            .receive(from, &packet.to_bytes().unwrap(), self.now);
        self.check();
        let notified = self.notified - before;
        assert!((least.into()..=most.into()).contains(&notified));
    }

    fn pass(&mut self, time: Duration) {
        self.now += time;
        let now = self.now;
        self.server.handle_timeout(now);
        for known in &mut self.known {
            if known.expires_at.is_some_and(|at| at <= now) {
                known.state = State::Dropped;
            }
        }
    }

    /// Checks that a request the server sends does not reach another device.
    fn check_receiver(&mut self, to: Address, request: &Packet) {
        let path = request.get_option(CoapOption::UriPath).unwrap();
        let object: u16 = str::from_utf8(path.front().unwrap())
            .unwrap()
            .parse()
            .unwrap();
        let meant = object - FIRST_OBJECT;
        let Some(receiver) = self.places.get(&to).filter(|device| **device != meant) else {
            return;
        };
        assert!(
            self.misplaced.contains(&meant) || self.misplaced.contains(receiver),
            "device {receiver} got a request for device {meant}"
        );
        self.astray += 1;
    }

    /// Has the devices answer some of what they are sent, sometimes wrongly.
    fn deliver(&mut self, rng: &mut Rng) {
        while let Some((to, datagram)) = self.server.poll_transmit(self.now) {
            let packet = Packet::from_bytes(&datagram).unwrap();
            if !matches!(packet.header.code, MessageClass::Request(_)) {
                continue;
            }
            self.check_receiver(to, &packet);
            let [high, low] = packet.header.message_id.to_be_bytes();
            let mut answer = content(110, "[]");
            if let Some(action) = observe::action(&packet) {
                let token = packet.get_token().to_vec();
                self.notifying.retain(|notifying| notifying.token != token);
                let segments = packet.get_option(CoapOption::UriPath).unwrap().iter();
                let segments = segments.map(|segment| str::from_utf8(segment).unwrap());
                let path = segments.fold(String::new(), |path, segment| path + "/" + segment);
                self.sequence += 1;
                answer = values(&path, self.sequence);
                // Some do not observe, and give only the values there are.
                match self.places.get(&to) {
                    Some(device) if action == Action::Register && rng.below(4) > 0 => {
                        let device = *device;
                        self.notifying.push(Notifying {
                            device,
                            token,
                            path,
                        });
                    }
                    _ => answer.clear_option(CoapOption::Observe),
                }
            }
            answer.set_token(packet.get_token().to_vec());
            answer.header.set_type(MessageType::Acknowledgement);
            answer.header.message_id = packet.header.message_id;
            let answer = answer.to_bytes().unwrap();
            let (from, answer) = match rng.below(8) {
                0..=2 => (to, answer),
                3 => (to, vec![0x60, 0, high, low]),
                4 => (to, vec![0x70, 0, high, low]),
                // Not from the device.
                5 => (to + 100, answer),
                _ => continue,
            };
            self.server.receive(from, &answer, self.now);
        }
    }

    fn check(&mut self) {
        for event in events(&mut self.server) {
            match event {
                Event::Answered { id, .. } => {
                    assert!(self.requests.remove(&id).is_some(), "ended twice");
                }
                Event::Observed { id, result } => {
                    let observed = self.observations.get_mut(&id).expect("ended before");
                    assert!(observed.deadline.take().is_some(), "observed twice");
                    if result.is_err() {
                        self.observations.remove(&id);
                    }
                }
                Event::Notified { id, result } => {
                    let observed = self.observations.get(&id).expect("ended before");
                    assert_eq!(observed.deadline, None);
                    let content = result.expect("it can be read").content;
                    let Content::Nodes(nodes) = content else {
                        panic!("{content:?}");
                    };
                    let path = nodes[0].path.to_string();
                    assert!(path.starts_with(&format!("{}/", observed.path)));
                    self.notified += 1;
                }
                Event::ObservationEnded { id, .. } => {
                    let observed = self.observations.remove(&id).expect("ended twice");
                    assert_eq!(observed.deadline, None);
                }
                _ => {}
            }
        }
        // Each request that is left is one to a device it can still reach, and has time left.
        for (id, deadline) in self.requests.values() {
            let known = self.registered().find(|known| known.id == *id);
            let known = known.expect("a request outlived its registration");
            assert_eq!(self.at(known.address).map(|at| at.id), Some(*id));
            assert!(*deadline > self.now);
        }
        // An observation that has values goes on whoever has the address.
        for observed in self.observations.values() {
            let known = (self.registered()).find(|known| known.id == observed.device);
            let known = known.expect("an observation outlived its registration");
            if let Some(deadline) = observed.deadline {
                assert_eq!(self.at(known.address).map(|at| at.id), Some(known.id));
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
        if let Some(next) = expiries.chain(deadlines).min() {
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

#[test]
fn the_server_agrees_with_a_simple_model() {
    let mut astray = 0;
    let mut notified = 0;
    for seed in 1..=60 {
        let mut rng = Rng(0x9E37_79B9_7F4A_7C15 ^ seed);
        let mut world = World::new();
        let mut ids = Vec::new();
        for _ in 0..600 {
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
                    world.notify(index, rng.below(2) == 0);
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
    assert!(notified > 100, "{notified}");
}
