//! A device with one to three accounts of two servers, whose caller calls everything in any order:
//! it starts again, adds and removes accounts, deregisters, makes connections and ends them, has no
//! network, and lets seconds or minutes pass between two calls that others make at once. The servers
//! acknowledge, answer or reset a request, at once, late or never.
//!
//! It counts by the datagrams alone:
//! - No more requests may be outstanding to a server than the configuration says (RFC 7252, section
//!   4.7), over all connections to it, also those that are closed.
//! - No Register may leave again after a newer one to the same server, but for accounts that the
//!   device has or is deregistering, each of which registers for itself: a server takes the last one (LwM2M Core 1.1.1, section 6.2.1).
//! - No Register may go to a server that the device has no account of.
//!
//! In the end the network works. Whatever came before, each server then has a registration, and no
//! connection is left over, as soon as no request from before can count any more. When the device has
//! moved, that is at once.
//!
//! In a few cases it has more accounts than there may be requests outstanding in all, each with a
//! server of its own, and most requests are not answered. None of the above changes by that.

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    time::Duration,
};

use lwm2m_client::{
    Event as ClientEvent,
    endpoint::{Config, Endpoint, Event, Peer, Transmit},
    objects::{
        AccessControl, Credentials, Device, Security, SecurityAccount, Server, ServerInstance,
    },
};
use lwm2m_core::{
    coap::{CoapOption, MessageClass, MessageType, Packet, RequestType, ResponseType},
    registration::Register,
};

use crate::{
    Target,
    case::Case,
    endpoint::Shared,
    link::{COUNTS, Outstanding, start},
    rng::Rng,
};

pub const TARGET: Target = Target {
    name: "calls",
    run,
    cases: 200_000,
    reaches: &[
        "as many outstanding as there is room for",
        "as many outstanding as may be",
        "started",
        "started without an account",
        "moved",
        "not sent",
        "acknowledged",
        "much was acknowledged and not answered",
        "answered",
        "reset",
        "sent again over a spare connection",
        "a Register after another that nobody acknowledged",
        "deregistered",
        "sent long after it was due",
        "registered in the end",
    ],
};

/// More than there is ever to do at one time.
const PATIENCE: usize = 2000;

/// Beside [`COUNTS`], for what is sent again.
const MARGIN: Duration = Duration::from_secs(5);

/// How many requests may be outstanding to all servers together.
const ROOM: usize = 64;

/// The first and the third account have the same server.
fn host(id: u16) -> String {
    let server = if id == 3 { 1 } else { id };
    format!("server-{server}.example.com")
}

fn uri(id: u16) -> String {
    match id {
        3 => format!("COAP://{}:5683/", host(id).to_uppercase()),
        _ => format!("coap://{}", host(id)),
    }
}

/// A request that has left the device.
struct Sent {
    peer: Peer,
    connection: usize,
    packet: Packet,
}

/// A Register that has left the device.
struct Registered {
    peer: Peer,
    connection: usize,
    message_id: u16,
}

struct Sim {
    endpoint: Endpoint<Shared>,
    objects: (Security, Server, Device, AccessControl),
    nstart: usize,
    /// Whether there are so many accounts that not all can have a request outstanding. The network is
    /// there then, so that they do.
    is_crowded: bool,
    now: Duration,
    /// Which connection there is to each peer. Each has a number of its own.
    connected: BTreeMap<Peer, usize>,
    connections: usize,
    /// What was sent over each connection that counts, and to which server.
    outstanding: BTreeMap<usize, (String, Outstanding)>,
    /// How many bytes were sent of each message, by its connection and its ID.
    sizes: BTreeMap<(usize, u16), u64>,
    /// How many bytes of requests each server has acknowledged since it last responded. The next can
    /// wait for that (PROBING_RATE; RFC 7252, section 4.7).
    unanswered: BTreeMap<String, u64>,
    /// The last requests, which may still be answered.
    sent: VecDeque<Sent>,
    /// In the order in which they left for the first time.
    registers: Vec<Registered>,
    /// The accounts that the device is deregistering.
    leaving: BTreeSet<u16>,
    /// The last time that something due was done.
    done_at: Duration,
}

fn run(case: &mut Case) {
    let rng = &mut case.rng;
    let mut config = Config::default();
    let nstart = 1 + rng.below(3);
    config.client.transfers.exchange.nstart = nstart;
    config.bootstrap.transfers.exchange.nstart = nstart;
    config.client.retry.timer = Duration::from_secs(rng.pick(&[0, 5, 60]));
    let random = Shared::new(rng);
    let parameters = Register::new("device", 300);
    let mut sim = Sim {
        endpoint: Endpoint::new(parameters, config, random).expect("valid parameters"),
        objects: Default::default(),
        nstart,
        is_crowded: false,
        now: start(rng),
        connected: BTreeMap::new(),
        connections: 0,
        outstanding: BTreeMap::new(),
        sizes: BTreeMap::new(),
        unanswered: BTreeMap::new(),
        sent: VecDeque::new(),
        registers: Vec::new(),
        leaving: BTreeSet::new(),
        done_at: Duration::ZERO,
    };
    case.note(|| format!("NSTART {nstart}"));
    sim.change_account(1);
    sim.is_crowded = case.rng.below(500) == 0;
    if sim.is_crowded {
        for id in 4..84 {
            sim.change_account(id);
        }
        case.count("more servers than there is room for");
    }
    sim.start(case);
    if sim.is_crowded {
        sim.transmit_all(case, false);
    }
    for _ in 0..case.rng.pick(&[10, 30, 100]) {
        sim.step(case);
    }
    sim.finish(case);
}

impl Sim {
    fn step(&mut self, case: &mut Case) {
        match case.rng.below(30) {
            0 => self.start(case),
            1 => {
                self.change_account(1 + case.rng.below(3) as u16);
                self.start(case);
            }
            2 => {
                // What is due then may not leave any more.
                if case.rng.percent(50) {
                    self.endpoint.handle_timeout(&mut self.objects, self.now);
                }
                self.deregister(case);
                if case.rng.percent(50)
                    && let Some(peer) = self.any_peer(&mut case.rng)
                {
                    self.disconnect(case, peer);
                }
            }
            3 if case.rng.percent(30) => self.move_away(case),
            4 => {
                if let Some(peer) = self.any_peer(&mut case.rng) {
                    self.connect(case, peer);
                }
            }
            5 => {
                if let Some(peer) = self.any_peer(&mut case.rng) {
                    self.disconnect(case, peer);
                }
            }
            6 => {
                case.note(|| format!("{:?} update", self.now));
                self.endpoint.update(&mut self.objects, self.now);
            }
            7..13 => {
                case.note(|| format!("{:?} handle_timeout", self.now));
                self.endpoint.handle_timeout(&mut self.objects, self.now);
                self.done_at = self.now;
            }
            13..16 => drop(self.transmit(case, false)),
            16..20 => self.transmit_all(case, false),
            20..24 => self.reply(case),
            _ => {
                let due = self.endpoint.poll_timeout();
                let rng = &mut case.rng;
                self.now += match rng.below(8) {
                    0..3 => rng.millis(3000),
                    3 => rng.millis(100_000),
                    4 => rng.millis(300_000),
                    _ => due.map_or(Duration::ZERO, |due| due.saturating_sub(self.now)),
                };
            }
        }
        self.take_events();
    }

    /// Adds an account, or removes it.
    fn change_account(&mut self, id: u16) {
        let (security, server, ..) = &mut self.objects;
        if security.accounts.remove(&id).is_some() {
            server.accounts.remove(&id);
            return;
        }
        let account = SecurityAccount::server(id, uri(id), Credentials::None);
        security.accounts.insert(id, account);
        let mut instance = ServerInstance::new(id, 86_400);
        // The device has no bootstrap server.
        instance.bootstrap_on_failure = Some(false);
        server.accounts.insert(id, instance);
    }

    fn start(&mut self, case: &mut Case) {
        let accounts: Vec<_> = self.objects.0.accounts.keys().copied().collect();
        case.note(|| format!("{:?} start with {accounts:?}", self.now));
        let started = self.endpoint.start(&mut self.objects, self.now);
        assert_eq!(started.is_ok(), !accounts.is_empty());
        self.leaving.clear();
        case.count(match started {
            Ok(()) => "started",
            Err(_) => "started without an account",
        });
        self.take_events();
    }

    fn deregister(&mut self, case: &mut Case) {
        case.note(|| format!("{:?} deregister", self.now));
        self.endpoint.deregister(&mut self.objects, self.now);
        let peers = self.endpoint.peers();
        let leaving = peers.filter(|peer| !self.endpoint.is_spare(*peer));
        self.leaving = leaving.filter_map(|peer| peer.short_server_id()).collect();
        if !self.leaving.is_empty() {
            case.count("deregistered");
        }
        self.take_events();
    }

    /// The device has another address, and the caller knows it.
    fn move_away(&mut self, case: &mut Case) {
        case.note(|| format!("{:?} moved", self.now));
        case.count("moved");
        let open = self.open();
        (self.outstanding).retain(|connection, _| open.contains(connection));
        self.endpoint.moved(self.now);
        let peers: Vec<_> = self.connected.keys().copied().collect();
        for peer in peers {
            self.connect(case, peer);
        }
    }

    /// The connections that the device does not want closed, though that may still be to be done.
    fn open(&self) -> BTreeSet<usize> {
        let peers = self.endpoint.peers();
        peers
            .filter_map(|peer| self.connected.get(&peer).copied())
            .collect()
    }

    fn any_peer(&self, rng: &mut Rng) -> Option<Peer> {
        let peers: Vec<_> = self.connected.keys().copied().collect();
        (!peers.is_empty()).then(|| rng.pick(&peers))
    }

    fn host(peer: Peer) -> String {
        host(peer.short_server_id().expect("no bootstrap server"))
    }

    /// Makes a connection. In place of another it says that the device has another address.
    fn connect(&mut self, case: &mut Case, peer: Peer) {
        case.note(|| format!("{:?} connected {peer:?}", self.now));
        self.connections += 1;
        let open = self.open();
        if let Some(before) = self.connected.insert(peer, self.connections) {
            let here = Self::host(peer);
            (self.outstanding).retain(|connection, (host, _)| {
                *connection != before && (*host != here || open.contains(connection))
            });
        }
        (self.endpoint).connected(peer, &mut self.objects, self.now);
        self.take_events();
    }

    fn disconnect(&mut self, case: &mut Case, peer: Peer) {
        case.note(|| format!("{:?} disconnected {peer:?}", self.now));
        // The requests of a spare one still count.
        let is_spare = self.endpoint.is_spare(peer);
        if let Some(connection) = self.connected.remove(&peer).filter(|_| !is_spare) {
            self.outstanding.remove(&connection);
        }
        (self.endpoint).disconnected(peer, &mut self.objects, self.now);
        self.take_events();
    }

    fn take_events(&mut self) {
        while let Some(event) = self.endpoint.poll_event() {
            if let Event::Server {
                short_server_id,
                event: ClientEvent::Deregistered | ClientEvent::DeregisterFailed(_),
                ..
            } = event
            {
                self.leaving.remove(&short_server_id);
            }
        }
    }

    fn transmit_all(&mut self, case: &mut Case, is_good: bool) {
        for _ in 0..PATIENCE {
            if !self.transmit(case, is_good) {
                let mut spare = (self.endpoint.peers()).filter(|it| self.endpoint.is_spare(*it));
                assert!(
                    spare.all(|peer| self.endpoint.has_outstanding(peer, self.now)),
                    "a connection stays open for nothing"
                );
                return;
            }
        }
        panic!("it always has more to send");
    }

    /// Does the next thing with a connection, and returns whether there was one.
    fn transmit(&mut self, case: &mut Case, is_good: bool) -> bool {
        let (peer, datagram) = match self.endpoint.poll_transmit(self.now) {
            None => return false,
            Some(Transmit::Close(peer)) => {
                case.note(|| format!("{:?} close {peer:?}", self.now));
                self.connected.remove(&peer);
                return true;
            }
            Some(Transmit::Datagram(peer, datagram)) => (peer, datagram),
            Some(other) => panic!("{other:?}"),
        };
        let Some(&connection) = self.connected.get(&peer) else {
            // It asks for a connection with that.
            if is_good || self.is_crowded || case.rng.percent(60) {
                self.connect(case, peer);
            } else if case.rng.percent(30) {
                self.disconnect(case, peer);
            }
            return true;
        };
        if !is_good && !self.is_crowded && case.rng.percent(20) {
            case.note(|| format!("{:?} not sent to {peer:?}: {datagram:02x?}", self.now));
            case.count("not sent");
            self.endpoint.not_sent(peer, &datagram);
            return true;
        }
        case.note(|| format!("{:?} to {peer:?}: {datagram:02x?}", self.now));
        if self.now > self.done_at + Duration::from_secs(45) {
            case.count("sent long after it was due");
        }
        self.leaves(case, peer, connection, &datagram);
        let packet = Packet::from_bytes(&datagram).expect("a message");
        if let MessageClass::Request(_) = packet.header.code {
            if is_good {
                self.answer(peer, connection, &packet);
                self.take_events();
            } else {
                self.sent.push_back(Sent {
                    peer,
                    connection,
                    packet,
                });
                if self.sent.len() > 20 {
                    self.sent.pop_front();
                }
            }
        }
        true
    }

    /// Checks a datagram that leaves the device.
    fn leaves(&mut self, case: &mut Case, peer: Peer, connection: usize, datagram: &[u8]) {
        let here = Self::host(peer);
        let others = (self.outstanding.iter())
            .filter(|(other, (host, _))| **other != connection && *host == here)
            .map(|(_, (_, outstanding))| outstanding.count(self.now))
            .sum();
        let (_, outstanding) = (self.outstanding.entry(connection))
            .or_insert_with(|| (here.clone(), Outstanding::default()));
        outstanding.sent_with(case, datagram, self.nstart, others, self.now);
        let all = self.outstanding.values();
        let all: usize = all.map(|(_, it)| it.count(self.now)).sum();
        assert!(all <= ROOM, "{all} are outstanding to all servers");
        if all == ROOM {
            case.count("as many outstanding as there is room for");
        }

        let packet = Packet::from_bytes(datagram).expect("a message");
        let id = (connection, packet.header.message_id);
        *self.sizes.entry(id).or_default() += datagram.len() as u64;
        let path = packet.get_option(CoapOption::UriPath);
        let is_register = packet.header.code == MessageClass::Request(RequestType::Post)
            && path.is_some_and(|path| path.iter().eq([b"rd"]));
        if !is_register {
            return;
        }
        let mut accounts = self.endpoint.servers().map(|it| it.short_server_id);
        assert!(
            accounts.any(|id| host(id) == here) || self.leaving.iter().any(|id| host(*id) == here),
            "a Register goes to {here}, which the device has no account of"
        );
        let message_id = packet.header.message_id;
        let mut registers = self.registers.iter();
        let is_it = |it: &Registered| it.connection == connection && it.message_id == message_id;
        let Some(at) = registers.position(is_it) else {
            if others > 0 {
                case.count("a Register after another that nobody acknowledged");
            }
            self.registers.push(Registered {
                peer,
                connection,
                message_id,
            });
            return;
        };
        if self.endpoint.is_spare(peer) {
            case.count("sent again over a spare connection");
        }
        // It is of an account that the device has, or is deregistering.
        let has_account = !self.endpoint.is_spare(peer);
        let mut newer = registers.filter(|it| Self::host(it.peer) == here);
        assert!(
            newer.all(|it| has_account && it.peer != peer),
            "the Register {at} is sent again to {here} after a newer one"
        );
    }

    /// Has the server do something with one of the last requests.
    fn reply(&mut self, case: &mut Case) {
        if self.sent.is_empty() {
            return;
        }
        let at = case.rng.below(self.sent.len());
        let Sent {
            peer,
            connection,
            ref packet,
        } = self.sent[at];
        let packet = packet.clone();
        let mut empty = Packet::new();
        empty.header.code = MessageClass::Empty;
        empty.header.message_id = packet.header.message_id;
        let kind = case.rng.below(5);
        match kind {
            0 => {
                case.count("acknowledged");
                empty.header.set_type(MessageType::Acknowledgement);
                self.receive(peer, connection, &empty);
            }
            1 => {
                case.count("reset");
                empty.header.set_type(MessageType::Reset);
                self.receive(peer, connection, &empty);
            }
            2 => {
                case.count("answered");
                let mut refusal = empty;
                refusal.header.set_type(MessageType::Acknowledgement);
                refusal.header.code = MessageClass::Response(case.rng.pick(&[
                    ResponseType::ServiceUnavailable,
                    ResponseType::Forbidden,
                    ResponseType::NotFound,
                ]));
                refusal.set_token(packet.get_token().to_vec());
                self.receive(peer, connection, &refusal);
            }
            _ => {
                case.count("answered");
                self.answer(peer, connection, &packet);
            }
        }
        case.note(|| {
            let what = ["acknowledged", "reset"].get(kind).unwrap_or(&"answered");
            let id = packet.header.message_id;
            format!("{:?} {what} {id:04x} of {peer:?}", self.now)
        });
    }

    /// Has the server do what a request asks.
    fn answer(&mut self, peer: Peer, connection: usize, request: &Packet) {
        let is_update = |path: &std::collections::LinkedList<Vec<u8>>| path.len() > 1;
        let path = request.get_option(CoapOption::UriPath);
        let mut answer = Packet::new();
        answer.header.set_type(MessageType::Acknowledgement);
        answer.header.message_id = request.header.message_id;
        answer.set_token(request.get_token().to_vec());
        answer.header.code = MessageClass::Response(match request.header.code {
            MessageClass::Request(RequestType::Delete) => ResponseType::Deleted,
            _ if path.is_some_and(is_update) => ResponseType::Changed,
            _ => {
                for segment in ["rd", "1"] {
                    answer.add_option(CoapOption::LocationPath, segment.into());
                }
                ResponseType::Created
            }
        });
        self.receive(peer, connection, &answer);
    }

    /// Something arrives from the server, if that connection is still there.
    fn receive(&mut self, peer: Peer, connection: usize, packet: &Packet) {
        if self.connected.get(&peer) != Some(&connection) {
            return;
        }
        let datagram = packet.to_bytes().expect("it can be written");
        if let Some((_, outstanding)) = self.outstanding.get_mut(&connection) {
            outstanding.received(&datagram);
        }
        // One that is to be closed is not heard any more.
        let is_heard = self.endpoint.peers().any(|it| it == peer);
        let unanswered = self.unanswered.entry(Self::host(peer)).or_default();
        match (packet.header.code, packet.header.get_type()) {
            (MessageClass::Response(_), _) if is_heard => *unanswered = 0,
            (_, MessageType::Acknowledgement) => {
                let id = (connection, packet.header.message_id);
                *unanswered += self.sizes.remove(&id).unwrap_or(0);
            }
            _ => {}
        }
        (self.endpoint).receive(peer, &datagram, &mut self.objects, self.now);
    }

    /// The network works from now on, and nobody calls late.
    fn finish(&mut self, case: &mut Case) {
        if self.objects.0.accounts.is_empty() {
            self.change_account(1 + case.rng.below(3) as u16);
        }
        self.start(case);
        let mut within = COUNTS + MARGIN;
        if case.rng.percent(30) {
            self.move_away(case);
            within = MARGIN;
        }
        let unanswered = self.unanswered.values().copied().max();
        let slowed_down = Duration::from_secs(unanswered.unwrap_or(0));
        if slowed_down > COUNTS {
            case.count("much was acknowledged and not answered");
            within += slowed_down - COUNTS;
        }
        case.note(|| format!("{:?} the network works", self.now));
        let end = self.now + within;
        self.transmit_all(case, true);
        for _ in 0..PATIENCE {
            let Some(due) = self.endpoint.poll_timeout().filter(|due| *due <= end) else {
                break;
            };
            self.now = self.now.max(due);
            self.endpoint.handle_timeout(&mut self.objects, self.now);
            self.take_events();
            self.transmit_all(case, true);
            let next = self.endpoint.poll_timeout();
            assert!(next.is_none_or(|at| at > self.now), "{next:?} is over");
        }
        self.now = end;
        for id in self.objects.0.accounts.keys() {
            let client = self.endpoint.client(*id).expect("it has started");
            assert!(
                client.is_registered(),
                "{id} is not registered after {within:?}"
            );
        }
        let mut peers = self.endpoint.peers();
        assert!(!peers.any(|peer| self.endpoint.is_spare(peer)));
        case.count("registered in the end");
    }
}
