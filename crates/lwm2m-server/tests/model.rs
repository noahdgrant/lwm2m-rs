//! Random steps, after each of which the server has to agree with a model of it that is only a
//! list.

mod common;

use std::{collections::BTreeMap, time::Duration};

use common::{Address, START, TestServer, content, events, seconds, server_with};
use lwm2m_core::{
    coap::{CoapOption, MessageClass, MessageType, Packet, RequestType},
    path::Path,
};
use lwm2m_server::{Config, Event, RegistrationId, Request, RequestError, RequestId};

const LIFETIMES: [u64; 3] = [0, 40, 300];
const MAX_REQUESTS: usize = 5;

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

struct Known {
    id: RegistrationId,
    endpoint: String,
    address: Address,
    lifetime: u64,
    expires_at: Option<Duration>,
}

struct World {
    server: TestServer,
    config: Config,
    now: Duration,
    /// The one that was heard last is last.
    known: Vec<Known>,
    /// The requests that have not ended: the registration, and when they have to end.
    requests: BTreeMap<RequestId, (RegistrationId, Duration)>,
    message_id: u16,
}

impl World {
    fn new() -> Self {
        let mut config = Config::default();
        config.max_requests = MAX_REQUESTS;
        config.max_unregistered = 2;
        Self {
            server: server_with(config),
            config,
            now: START,
            known: Vec::new(),
            requests: BTreeMap::new(),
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

    fn register(&mut self, endpoint: String, address: Address, lifetime: u64) {
        let uri = format!("/rd?ep={endpoint}&lt={lifetime}&lwm2m=1.1");
        let (code, location) = self.ask(address, RequestType::Post, &uri);
        assert_eq!(code, "2.01");
        let id = location.as_slice().try_into().unwrap();
        self.known.retain(|known| known.endpoint != endpoint);
        self.known.push(Known {
            id,
            endpoint,
            address,
            lifetime,
            expires_at: self.expires_at(lifetime),
        });
    }

    fn update(&mut self, id: RegistrationId, from: Address) {
        let (code, _) = self.ask(from, RequestType::Post, &format!("/rd/{id}"));
        let index = self.known.iter().position(|known| known.id == id);
        assert_eq!(code, if index.is_some() { "2.04" } else { "4.04" });
        if let Some(index) = index {
            let mut known = self.known.remove(index);
            known.address = from;
            known.expires_at = self.expires_at(known.lifetime);
            self.known.push(known);
        }
    }

    fn deregister(&mut self, id: RegistrationId, from: Address) {
        let (code, _) = self.ask(from, RequestType::Delete, &format!("/rd/{id}"));
        let found = self.known.iter().any(|known| known.id == id);
        assert_eq!(code, if found { "2.02" } else { "4.04" });
        self.known.retain(|known| known.id != id);
    }

    /// The registration that requests to an address go to.
    fn at(&self, address: Address) -> Option<&Known> {
        self.known
            .iter()
            .rev()
            .find(|known| known.address == address)
    }

    fn send(&mut self, id: RegistrationId, timeout: Duration) {
        let request = Request::read(Path::Object(3)).with_timeout(timeout);
        let result = self.server.send(&id, &request, self.now);
        let known = self.known.iter().find(|known| known.id == id);
        let count = self.requests.values().filter(|(of, _)| *of == id).count();
        let refused = match known {
            None => Some(RequestError::NotRegistered),
            Some(known) if self.at(known.address).unwrap().id != id => {
                Some(RequestError::AddressTaken)
            }
            Some(_) if count >= MAX_REQUESTS => Some(RequestError::TooManyRequests),
            Some(_) => None,
        };
        match (result, refused) {
            (Ok(request), None) => {
                self.requests.insert(request, (id, self.now + timeout));
            }
            (result, refused) => assert_eq!(result.err(), refused),
        }
    }

    fn pass(&mut self, time: Duration) {
        self.now += time;
        let now = self.now;
        self.server.handle_timeout(now);
        self.known
            .retain(|known| known.expires_at.is_none_or(|at| at > now));
    }

    /// Has the devices answer some of what they are sent, sometimes wrongly.
    fn deliver(&mut self, rng: &mut Rng) {
        while let Some((to, datagram)) = self.server.poll_transmit(self.now) {
            let packet = Packet::from_bytes(&datagram).unwrap();
            if !matches!(packet.header.code, MessageClass::Request(_)) {
                continue;
            }
            let [high, low] = packet.header.message_id.to_be_bytes();
            let mut answer = content(110, "[]");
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
            if let Event::Answered { id, .. } = event {
                assert!(self.requests.remove(&id).is_some(), "ended twice");
            }
        }
        // Each request that is left is one to a device it can still reach, and has time left.
        for (id, deadline) in self.requests.values() {
            let known = self.known.iter().find(|known| known.id == *id);
            let known = known.expect("a request outlived its registration");
            assert_eq!(self.at(known.address).unwrap().id, *id);
            assert!(*deadline > self.now);
        }

        assert_eq!(self.server.registrations().len(), self.known.len());
        for known in &self.known {
            let registration = self.server.by_id(&known.id).unwrap();
            assert_eq!(registration.id, known.id);
            assert_eq!(registration.endpoint, known.endpoint);
            assert_eq!(registration.address, known.address);
            assert_eq!(registration.expires_at, known.expires_at);
            let by_endpoint = self.server.by_endpoint(&known.endpoint);
            assert_eq!(by_endpoint, Some(registration));
        }
        for address in 0..10 {
            let expected = self.at(address).map(|known| known.id);
            let found = self.server.by_address(&address).map(|found| found.id);
            assert_eq!(found, expected);
        }

        let expiries = self.known.iter().filter_map(|known| known.expires_at);
        let deadlines = self.requests.values().map(|(_, at)| *at);
        if let Some(next) = expiries.chain(deadlines).min() {
            assert!(self.server.poll_timeout().unwrap() <= next);
        }
    }
}

#[test]
fn the_server_agrees_with_a_simple_model() {
    for seed in 1..=60 {
        let mut rng = Rng(0x9E37_79B9_7F4A_7C15 ^ seed);
        let mut world = World::new();
        let mut ids = Vec::new();
        for _ in 0..500 {
            let address = rng.below(5) as Address;
            // One that was registered at some time, most often not long ago.
            let recent: Vec<_> = ids.iter().rev().take(12).copied().collect();
            let id = (!recent.is_empty()).then(|| recent[rng.below(recent.len())]);
            match (rng.below(12), id) {
                (0 | 1, _) | (_, None) => {
                    let endpoint = format!("device-{}", rng.below(7));
                    world.register(endpoint, address, LIFETIMES[rng.below(3)]);
                    ids.push(world.known.last().unwrap().id);
                }
                (2 | 3, Some(id)) => world.update(id, address),
                (4, Some(id)) => world.deregister(id, address),
                (5, Some(id)) => {
                    let removed = world.server.remove(&id, world.now).is_some();
                    let count = world.known.len();
                    world.known.retain(|known| known.id != id);
                    assert_eq!(removed, world.known.len() < count);
                }
                (6..=8, Some(id)) => world.send(id, seconds(1 + rng.below(200) as u64)),
                (9, _) => {
                    let index = rng.below(world.requests.len().max(1));
                    if let Some(id) = world.requests.keys().nth(index).copied() {
                        world.requests.remove(&id);
                        world.server.cancel(id);
                    }
                }
                _ => world.pass(seconds(rng.below(60) as u64)),
            }
            world.check();
            world.deliver(&mut rng);
            world.check();
        }

        // Once all have gone, nothing is left to do.
        for known in std::mem::take(&mut world.known) {
            world.server.remove(&known.id, world.now);
        }
        world.check();
        assert!(world.requests.is_empty());
        while let Some(at) = world.server.poll_timeout() {
            world.server.handle_timeout(at);
        }
    }
}
