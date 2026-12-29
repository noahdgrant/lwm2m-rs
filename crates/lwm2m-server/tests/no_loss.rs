//! Our client and our server over a link that loses nothing: what one of them ignores, or what crosses
//! on the way, may not keep the other waiting for a request that nobody acknowledged.

mod common;

use std::{
    cell::Cell,
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

use common::{Device, START, TestServer, events, seconds, server};
use lwm2m_client::{Client, Event as ClientEvent, objects};
use lwm2m_core::{
    coap::{MessageClass, MessageType, Packet, RequestType},
    data::Node,
    path::Path,
    registration::Register,
};
use lwm2m_server::{Event, Request, RequestError, RequestId};

const TIME: Path = Path::Resource(3, 0, 13);
/// All transmissions of a message are made within this time (MAX_TRANSMIT_SPAN, RFC 7252, section
/// 4.8.2). So a device that has come back has every request by then that was sent while it was gone.
const LONGEST: Duration = Duration::from_secs(45);

/// Acknowledges a request of the server.
fn acknowledge(server: &mut TestServer, datagram: &[u8], now: Duration) {
    let mut acknowledgement = Packet::new();
    let header = &mut acknowledgement.header;
    header.set_type(MessageType::Acknowledgement);
    header.code = MessageClass::Empty;
    header.message_id = Packet::from_bytes(datagram).unwrap().header.message_id;
    server.receive(1, &acknowledgement.to_bytes().unwrap(), now);
}

#[test]
fn a_read_that_crosses_a_deregistration_does_not_hold_up_the_next() {
    for name in ["dev", "other"] {
        let mut server = server();
        let mut device = Device::new(1);
        let id = device.register(&mut server, "ep=dev&lt=300&lwm2m=1.1", "</3/0>");
        server.send(&id, &Request::read(TIME), START).unwrap();
        let (_, crossed) = server.poll_transmit(START).unwrap();
        let location = format!("/rd/{}", id.as_str());
        device.ask(&mut server, RequestType::Delete, &location, "", START);

        let query = format!("ep={name}&lt=300&lwm2m=1.1");
        let id = device.register(&mut server, &query, "</3/0>");
        events(&mut server);
        server.send(&id, &Request::read(TIME), START).unwrap();
        assert_eq!(server.poll_transmit(START), None);
        // The first is sent again, and the next goes once the device has that.
        let at = server.poll_timeout().unwrap();
        assert!(at <= START + seconds(3), "{name}: {at:?}");
        server.handle_timeout(at);
        let (_, again) = server.poll_transmit(at).unwrap();
        assert_eq!(again, crossed);
        acknowledge(&mut server, &again, at);
        let (_, next) = server.poll_transmit(at).unwrap();
        assert_ne!(next, crossed);
    }
}

fn changes() -> [Request; 4] {
    let value = Node::new(Path::Resource(3, 0, 14), "+01:00".into());
    [
        Request::execute(Path::Resource(3, 0, 4), ""),
        Request::write(value.path, [value.clone()]),
        Request::create(3, [value]),
        Request::delete(Path::Instance(3, 0)),
    ]
}

/// The device registers anew, such as as the Execute had it restart, or is another client, or it has
/// moved.
#[test]
fn what_changes_something_is_sent_again_to_no_registration_but_its_own() {
    for how in ["restarts", "is another", "deregisters", "moves"] {
        for (index, request) in changes().iter().enumerate() {
            for is_acknowledged in [false, true] {
                let case = format!("{how}, {index}, {is_acknowledged}");
                let mut server = server();
                let mut device = Device::new(1);
                let query = "ep=dev&lt=3000&lwm2m=1.1";
                let id = device.register(&mut server, query, "</3/0>");
                let sent = server.send(&id, request, START).unwrap();
                let (_, first) = server.poll_transmit(START).unwrap();
                events(&mut server);

                let location = format!("/rd/{}", id.as_str());
                let id = match how {
                    "restarts" => device.register(&mut server, query, "</3/0>"),
                    "is another" => {
                        device.register(&mut server, "ep=other&lt=3000&lwm2m=1.1", "</3/0>")
                    }
                    "deregisters" => {
                        device.ask(&mut server, RequestType::Delete, &location, "", START);
                        device.register(&mut server, query, "</3/0>")
                    }
                    _ => {
                        device.address = 2;
                        device.ask(&mut server, RequestType::Post, &location, "", START);
                        id
                    }
                };
                // The application is told at once.
                let is_told = |event: &Event<_>| matches!(event, Event::Answered { id, result: Err(_), .. } if *id == sent);
                assert!(events(&mut server).iter().any(is_told), "{case}");

                if is_acknowledged {
                    acknowledge(&mut server, &first, START);
                }
                server.send(&id, &Request::read(TIME), START).unwrap();
                let mut now = START;
                let next = loop {
                    if let Some((_, datagram)) = server.poll_transmit(now) {
                        break datagram;
                    }
                    now = server.poll_timeout().expect("the next has its turn");
                    server.handle_timeout(now);
                };
                assert_ne!(next, first, "{case}");
                let is_free = is_acknowledged || how == "moves";
                let waited = if is_free { 0 } else { 247 };
                assert_eq!(now, START + seconds(waited), "{case}");
                // Nor after the next.
                acknowledge(&mut server, &next, now);
                while let Some(at) = server.poll_timeout().filter(|at| *at < now + seconds(100)) {
                    server.handle_timeout(at);
                    let again = server.poll_transmit(at).map(|(_, datagram)| datagram);
                    assert_ne!(again, Some(first.clone()), "{case}");
                }
            }
        }
    }
}

/// Xorshift, so that a failure comes again.
struct Rng(u64);

impl Rng {
    fn below(&mut self, limit: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 32) % limit
    }
}

std::thread_local!(static NEXT: Cell<u64> = const { Cell::new(1) });

/// Unlike [`common::count`] it gives a device that restarts other message IDs, as real randomness does.
fn random(bytes: &mut [u8]) {
    let mut rng = Rng(NEXT.get());
    bytes.fill_with(|| rng.below(256) as u8);
    NEXT.set(rng.0);
}

type Objects = (objects::Security, objects::Server, objects::Device);

struct Sim {
    rng: Rng,
    now: Duration,
    server: TestServer,
    objects: Objects,
    client: Client<fn(&mut [u8])>,
    /// What is on its way, by when it arrives: whether it is for the server, and the datagram.
    link: BTreeMap<(Duration, u64), (bool, Vec<u8>)>,
    sent: u64,
    /// The reads that have not ended.
    open: BTreeSet<RequestId>,
    asked_at: BTreeMap<RequestId, Duration>,
    /// How often each request of the server, by its message ID, came while the client was not registered.
    ignored: BTreeMap<[u8; 2], u32>,
    /// The token that came with each message ID of the client.
    tokens: BTreeMap<[u8; 2], Vec<u8>>,
    /// Whether something came to pass after which the protocol itself has the next one wait.
    has_to_wait: bool,
    /// Since when the client has wanted to be registered and is not.
    waits_since: Option<Duration>,
    is_wanted: bool,
    longest: Duration,
    answered: usize,
    ended_with_registration: usize,
}

fn client(objects: &mut Objects) -> Client<fn(&mut [u8])> {
    let parameters = Register::new("dev", 300);
    Client::new(
        parameters,
        objects,
        Default::default(),
        random as fn(&mut [u8]),
    )
    .unwrap()
}

/// The message ID and the token of a request that wants to be acknowledged.
fn confirmable(datagram: &[u8]) -> Option<([u8; 2], Vec<u8>)> {
    let packet = Packet::from_bytes(datagram).unwrap();
    let is_it = packet.header.get_type() == MessageType::Confirmable;
    is_it.then(|| {
        let id = packet.header.message_id.to_be_bytes();
        (id, packet.get_token().to_vec())
    })
}

impl Sim {
    fn new(seed: u64) -> Self {
        NEXT.set(seed);
        let account =
            objects::SecurityAccount::server(1, "coap://192.0.2.1", objects::Credentials::None);
        let mut objects = (
            objects::Security::new(account),
            objects::Server::new(1, 300),
            objects::Device::default(),
        );
        let client = client(&mut objects);
        Self {
            rng: Rng(seed),
            now: START,
            server: server(),
            objects,
            client,
            link: BTreeMap::new(),
            sent: 0,
            open: BTreeSet::new(),
            asked_at: BTreeMap::new(),
            ignored: BTreeMap::new(),
            tokens: BTreeMap::new(),
            has_to_wait: false,
            waits_since: None,
            is_wanted: false,
            longest: Duration::ZERO,
            answered: 0,
            ended_with_registration: 0,
        }
    }

    /// Something that the application of the device or of the server does.
    fn act(&mut self) {
        match self.rng.below(12) {
            0 => {
                self.client.deregister(self.now);
                self.want(false);
            }
            // As when it restarts. Its address stays the same, and it forgets all.
            1 => {
                self.client = client(&mut self.objects);
                self.want(true);
            }
            2..=4 if !self.is_wanted => self.want(true),
            2 => self.client.update(self.now),
            _ => {
                let Some(id) = self.server.registrations().next().map(|it| it.id) else {
                    return;
                };
                if let Ok(id) = self.server.send(&id, &Request::read(TIME), self.now) {
                    self.open.insert(id);
                    self.asked_at.insert(id, self.now);
                }
            }
        }
    }

    fn want(&mut self, is_wanted: bool) {
        self.is_wanted = is_wanted;
        self.waits_since = is_wanted.then_some(self.now);
        if is_wanted {
            self.client.register(self.now);
        }
    }

    fn settle(&mut self) {
        while let Some(event) = self.server.poll_event() {
            let Event::Answered { id, result, .. } = event else {
                continue;
            };
            assert!(self.open.remove(&id));
            let waited = self.now - self.asked_at[&id];
            self.longest = self.longest.max(waited);
            match result {
                Err(RequestError::NotRegistered) => self.ended_with_registration += 1,
                // Also when the device refuses, as it has no such resource.
                _ => self.answered += 1,
            }
        }
        while let Some(event) = self.client.poll_event() {
            if event == ClientEvent::Registered
                && let Some(since) = self.waits_since.take()
            {
                self.longest = self.longest.max(self.now - since);
            }
        }
        while let Some((_, datagram)) = self.server.poll_transmit(self.now) {
            self.send(false, datagram);
        }
        while let Some(datagram) = self.client.poll_transmit(self.now) {
            self.send(true, datagram);
        }
    }

    fn send(&mut self, is_up: bool, datagram: Vec<u8>) {
        self.sent += 1;
        let delay = Duration::from_millis(20 + self.rng.below(700));
        self.link
            .insert((self.now + delay, self.sent), (is_up, datagram));
    }

    /// A device that restarts begins with a random message ID. By chance that is one it has just used, and
    /// the server takes its request for one that it has answered (RFC 7252, section 4.4).
    fn note_from_client(&mut self, datagram: &[u8]) {
        let Some((id, token)) = confirmable(datagram) else {
            return;
        };
        let known = self.tokens.entry(id).or_insert_with(|| token.clone());
        self.has_to_wait |= *known != token;
    }

    /// A client that is not registered ignores requests (LwM2M Core 1.1, section 6.3). One that is
    /// ignored all five times counts as outstanding until its time is over.
    fn note_from_server(&mut self, datagram: &[u8]) {
        let Some((id, _)) = confirmable(datagram) else {
            return;
        };
        if !self.client.is_registered() {
            let ignored = self.ignored.entry(id).or_default();
            *ignored += 1;
            self.has_to_wait |= *ignored == 5;
        }
    }

    /// Goes on until this time.
    fn run(&mut self, until: Duration) {
        loop {
            self.settle();
            let arrives = self.link.keys().next().map(|(at, _)| *at);
            let timeouts = [self.server.poll_timeout(), self.client.poll_timeout()];
            let next = timeouts.into_iter().flatten().chain(arrives).min();
            let Some(next) = next.filter(|next| *next <= until) else {
                break;
            };
            self.now = self.now.max(next);
            if self.server.poll_timeout().is_some_and(|at| at <= self.now) {
                self.server.handle_timeout(self.now);
            }
            if self.client.poll_timeout().is_some_and(|at| at <= self.now) {
                self.client.handle_timeout(&mut self.objects, self.now);
            }
            while let Some(arrived) = self.link.first_entry()
                && arrived.key().0 <= self.now
            {
                match arrived.remove() {
                    (true, datagram) => {
                        self.note_from_client(&datagram);
                        self.server.receive(1, &datagram, self.now);
                    }
                    (false, datagram) => {
                        self.note_from_server(&datagram);
                        self.client.receive(&datagram, &mut self.objects, self.now);
                    }
                }
            }
        }
        self.now = until;
    }
}

#[test]
fn nothing_waits_for_long_over_a_link_that_loses_nothing() {
    let (mut answered, mut ended, mut waited) = (0, 0, 0);
    for seed in 1..=600 {
        let mut sim = Sim::new(u64::wrapping_mul(seed, 0x9E37_79B9_7F4A_7C15));
        sim.want(true);
        for _ in 0..40 {
            sim.act();
            let pause = [30, 300, 1500, 8000][sim.rng.below(4) as usize];
            let pause = Duration::from_millis(sim.rng.below(pause));
            sim.run(sim.now + pause);
        }
        if !sim.is_wanted {
            sim.want(true);
        }
        sim.run(sim.now + seconds(400));
        assert!(sim.open.is_empty(), "{seed}");
        assert!(sim.client.is_registered(), "{seed}");
        let is_in_time = sim.longest <= LONGEST;
        assert!(is_in_time || sim.has_to_wait, "{seed}: {:?}", sim.longest);
        waited += usize::from(sim.has_to_wait);
        answered += sim.answered;
        ended += sim.ended_with_registration;
    }
    assert!(answered > 2000 && ended > 500, "{answered}, {ended}");
    assert_eq!(waited, 0);
}
