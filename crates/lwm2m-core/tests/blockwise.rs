//! Two peers with block-wise transfers over a simulated link that loses, repeats, delays and
//! reorders datagrams, one with a peer that keeps a single response, and one that is sent
//! anything. The seeds are fixed, so each run is the same. `SEEDS=10000 cargo test --release
//! --test blockwise -- --nocapture` tries more than are kept, and prints what became of the
//! requests.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    time::Duration,
};

use lwm2m_core::{
    blockwise::{BlockSize, Event, Params, Transfers},
    coap::{CoapOption, MessageClass, MessageType, Packet, RequestType, ResponseType},
    exchange::SendError,
    observe::{self, Action},
};

const SIZES: [BlockSize; 7] = [
    BlockSize::B16,
    BlockSize::B32,
    BlockSize::B64,
    BlockSize::B128,
    BlockSize::B256,
    BlockSize::B512,
    BlockSize::B1024,
];

/// Xorshift.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }

    fn below(&mut self, limit: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 11) % limit
    }

    fn percent(&mut self, chance: u64) -> bool {
        self.below(100) < chance
    }

    fn pick<T: Copy>(&mut self, from: &[T]) -> T {
        from[self.below(from.len() as u64) as usize]
    }

    fn millis(&mut self, limit: u64) -> Duration {
        Duration::from_millis(self.below(limit))
    }

    /// A body no other has a block of, unless it is very short. Most are around a block size.
    fn body(&mut self, tag: u32) -> Vec<u8> {
        let length = match self.below(5) {
            0 => self.below(3),
            1 => 16 << self.below(7),
            2 => (16 << self.below(7)) + 1,
            3 => self.below(300),
            _ => self.below(5000),
        };
        (0u32..)
            .flat_map(|index| [tag.to_be_bytes(), index.to_be_bytes()].concat())
            .take(length as usize)
            .collect()
    }
}

#[derive(Clone, Copy, Debug)]
struct Link {
    /// The most datagrams that are lost, in percent.
    loss: u64,
    /// Whether requests share two paths, instead of a path each.
    same_path: bool,
    /// Whether the answers to a PUT or POST have a body.
    large_answers: bool,
    /// Whether some responses are errors, with a body.
    errors: bool,
    /// Whether some responses take a while.
    separate: bool,
    /// Whether some requests are given up.
    forget: bool,
    /// Whether half of the requests are not confirmable.
    non_confirmable: bool,
    /// How many messages each peer remembers, to recognise a repeated one.
    remembered: usize,
}

const LINK: Link = Link {
    loss: 20,
    same_path: false,
    large_answers: false,
    errors: false,
    separate: false,
    forget: false,
    non_confirmable: false,
    remembered: 64,
};

const ALL: Link = Link {
    loss: 20,
    same_path: true,
    large_answers: true,
    errors: true,
    separate: true,
    forget: true,
    non_confirmable: true,
    remembered: 64,
};

#[derive(Debug, Default)]
struct Outcome {
    sent: usize,
    whole: usize,
    /// Those that ended with another event, or with an error the peer's caller did not give.
    failed: usize,
    forgotten: usize,
    /// Those never answered, which only the caller can give up on: the peer has the whole
    /// request, or it was not confirmable.
    unanswered: usize,
}

struct Open {
    id: u16,
    /// Whether the caller has to judge how long to wait.
    may_wait: bool,
}

struct Sim {
    rng: Rng,
    link: Link,
    ends: [Transfers; 2],
    now: Duration,
    /// The datagrams on their way, by when they arrive.
    net: BTreeMap<(Duration, usize), (usize, Vec<u8>)>,
    datagrams: usize,
    loss: u64,
    duplicates: u64,
    tag: u32,
    /// The requests of each end with no answer yet, by token.
    open: [BTreeMap<Vec<u8>, Open>; 2],
    /// The body of each request, by token, which no two share.
    requests: HashMap<Vec<u8>, Vec<u8>>,
    /// The token, code and body of each response given.
    responses: HashSet<(Vec<u8>, u8, Vec<u8>)>,
    later: Vec<(Duration, usize, Packet, Packet)>,
    outcome: Outcome,
}

impl Sim {
    fn new(seed: u64, link: Link) -> Self {
        let mut rng = Rng::new(seed);
        let ends = [0, 1].map(|_| {
            let mut params = Params {
                block_size: rng.pick(&SIZES),
                negotiate_early: rng.percent(30),
                ..Params::default()
            };
            params.exchange.max_remembered = link.remembered;
            Transfers::new(params, rng.below(1 << 32) as u32)
        });
        Self {
            loss: rng.below(link.loss + 1),
            duplicates: rng.below(20),
            rng,
            link,
            ends,
            now: Duration::from_secs(1),
            net: BTreeMap::new(),
            datagrams: 0,
            tag: 0,
            open: Default::default(),
            requests: HashMap::new(),
            responses: HashSet::new(),
            later: vec![],
            outcome: Outcome::default(),
        }
    }

    fn run(mut self) -> Outcome {
        let mut left = 6 + self.rng.below(10);
        loop {
            while left > 0 && self.open[0].len() + self.open[1].len() < 3 {
                left -= 1;
                self.request();
            }
            for end in 0..2 {
                while let Some(event) = self.ends[end].poll_event() {
                    self.handle(end, event);
                }
            }
            // Before the datagrams are taken, as it makes room for a message that waits.
            if self.link.forget && self.rng.percent(2) {
                let end = self.rng.below(2) as usize;
                if let Some((token, _)) = self.open[end].pop_first() {
                    self.ends[end].forget(&token);
                    self.outcome.forgotten += 1;
                }
            }
            for end in 0..2 {
                while let Some(datagram) = self.ends[end].poll_transmit(self.now) {
                    self.carry(1 - end, datagram);
                }
            }
            if !self.advance() {
                self.give_up();
                if left == 0 {
                    return self.outcome;
                }
            }
        }
    }

    /// Ends the requests still open once nothing more happens, which have to be ones that may
    /// never be answered.
    fn give_up(&mut self) {
        for (end, open) in self.ends.iter_mut().zip(&mut self.open) {
            for (token, request) in std::mem::take(open) {
                assert!(request.may_wait, "a request that never ends: {token:?}");
                end.forget(&token);
                self.outcome.unanswered += 1;
            }
        }
    }

    fn request(&mut self) {
        self.tag += 1;
        let end = self.rng.below(2) as usize;
        let path = if self.link.same_path {
            self.rng.below(2) as u8
        } else {
            self.tag as u8
        };
        let method = self.rng.pick(&[
            RequestType::Get,
            RequestType::Get,
            RequestType::Put,
            RequestType::Post,
            RequestType::Post,
        ]);
        let mut request = Packet::new();
        request.header.code = MessageClass::Request(method);
        let token = self.tag.to_be_bytes().to_vec();
        request.set_token(token.clone());
        request.add_option(CoapOption::UriPath, vec![path]);
        if method != RequestType::Get {
            request.payload = self.rng.body(self.tag);
        }
        let confirmable = !(self.link.non_confirmable && self.rng.percent(50));
        if !confirmable {
            request.header.set_type(MessageType::NonConfirmable);
        }
        self.requests.insert(token.clone(), request.payload.clone());
        // It is refused when another large one to the path is under way.
        if let Ok(id) = self.ends[end].send(request) {
            self.outcome.sent += 1;
            let may_wait = !confirmable;
            self.open[end].insert(token, Open { id, may_wait });
        }
    }

    fn handle(&mut self, end: usize, event: Event) {
        match event {
            Event::Request(request) => self.answer(end, request),
            Event::Response(response) => {
                let token = response.get_token().to_vec();
                let open = self.open[end].remove(&token);
                assert!(open.is_some(), "a response nobody waits for");
                let code = u8::from(response.header.code);
                // The peer's own refusal of a block.
                let refusal = code >> 5 == 4 && response.payload.is_empty();
                let given = (token, code, response.payload);
                if self.responses.contains(&given) {
                    self.outcome.whole += 1;
                } else {
                    assert!(refusal, "not a whole response: {given:?}");
                    self.outcome.failed += 1;
                }
            }
            Event::Acknowledged(id) => {
                for open in self.open[end].values_mut().filter(|open| open.id == id) {
                    open.may_wait = true;
                }
            }
            Event::TimedOut(id) | Event::Rejected(id) | Event::Failed(id, _) => {
                let before = self.open[end].len();
                self.open[end].retain(|_, open| open.id != id);
                self.outcome.failed += before - self.open[end].len();
            }
            _ => {}
        }
    }

    fn answer(&mut self, end: usize, request: Packet) {
        let token = request.get_token().to_vec();
        let whole = self.requests.get(&token) == Some(&request.payload);
        assert!(whole, "not a whole request: {request:?}");
        self.tag += 1;
        let get = request.header.code == MessageClass::Request(RequestType::Get);
        let error = self.link.errors && self.rng.percent(20);
        let mut response = Packet::new();
        response.header.code = MessageClass::Response(match (error, get) {
            (true, _) => ResponseType::NotFound,
            (false, true) => ResponseType::Content,
            (false, false) => ResponseType::Changed,
        });
        if get || error || self.link.large_answers {
            response.payload = self.rng.body(self.tag);
        }
        let code = response.header.code.into();
        self.responses
            .insert((token, code, response.payload.clone()));
        if self.link.separate && self.rng.percent(30) {
            self.ends[end].acknowledge(&request);
            let when = self.now + self.rng.millis(5000);
            self.later.push((when, end, request, response));
        } else {
            self.ends[end].respond(&request, response).unwrap();
        }
    }

    fn carry(&mut self, to: usize, datagram: Vec<u8>) {
        for _ in 0..1 + usize::from(self.rng.percent(self.duplicates)) {
            if self.rng.percent(self.loss) {
                continue;
            }
            let slow = self.rng.percent(10);
            let delay = self.rng.millis(if slow { 4000 } else { 50 });
            self.datagrams += 1;
            let key = (self.now + delay, self.datagrams);
            self.net.insert(key, (to, datagram.clone()));
        }
    }

    /// Goes on to what happens next. `false` if nothing will.
    fn advance(&mut self) -> bool {
        let arrival = self.net.keys().next().map(|key| key.0);
        let later = self.later.iter().map(|later| later.0).min();
        let timeouts = self.ends.iter().filter_map(Transfers::poll_timeout);
        let Some(next) = timeouts.chain(arrival).chain(later).min() else {
            return false;
        };
        self.now = self.now.max(next);
        if arrival.is_some_and(|arrival| arrival <= self.now) {
            let (_, (to, datagram)) = self.net.pop_first().unwrap();
            self.ends[to].receive(&datagram, self.now);
        } else if let Some(index) = self.later.iter().position(|later| later.0 <= self.now) {
            let (_, end, request, response) = self.later.swap_remove(index);
            match self.ends[end].respond(&request, response) {
                Ok(_) => {}
                // A repeated request that was not recognised was given again, and answered.
                Err(SendError::Answered) if self.link.remembered < 64 => {}
                Err(error) => panic!("{error}"),
            }
        } else {
            for end in &mut self.ends {
                end.handle_timeout(self.now);
            }
        }
        true
    }
}

/// How many seeds to try.
fn seeds(kept: u64) -> u64 {
    std::env::var("SEEDS").map_or(kept, |seeds| seeds.parse().unwrap())
}

/// Runs the simulation with many seeds. Each checks that no body is given that is not whole, and
/// that every request ends.
fn simulate(link: Link) -> Outcome {
    let mut total = Outcome::default();
    for seed in 1..=seeds(40) {
        let outcome = Sim::new(seed, link).run();
        total.sent += outcome.sent;
        total.whole += outcome.whole;
        total.failed += outcome.failed;
        total.forgotten += outcome.forgotten;
        total.unanswered += outcome.unanswered;
    }
    println!("{link:?}: {total:?}");
    let ended = total.whole + total.failed + total.forgotten + total.unanswered;
    assert_eq!(total.sent, ended);
    // Many get through, or it would prove little.
    assert!(total.whole * 2 > total.sent, "{total:?}");
    total
}

#[test]
fn everything_arrives_whole_when_nothing_is_lost() {
    let outcome = simulate(Link {
        loss: 0,
        large_answers: true,
        ..LINK
    });
    assert_eq!(outcome.whole, outcome.sent);
}

#[test]
fn every_body_is_whole_over_a_link_that_loses_datagrams() {
    simulate(Link {
        large_answers: true,
        separate: true,
        ..LINK
    });
}

#[test]
fn every_body_is_whole_when_requests_share_a_path() {
    simulate(Link {
        same_path: true,
        large_answers: true,
        ..LINK
    });
}

#[test]
fn every_error_is_whole() {
    simulate(Link {
        errors: true,
        ..LINK
    });
}

#[test]
fn every_body_is_whole_when_requests_are_given_up() {
    let outcome = simulate(Link {
        same_path: true,
        forget: true,
        ..LINK
    });
    assert!(outcome.forgotten > 0);
}

#[test]
fn every_body_is_whole_when_all_of_it_happens_at_once() {
    let outcome = simulate(ALL);
    assert!(outcome.unanswered > 0);
}

#[test]
fn every_body_is_whole_when_repeated_messages_are_not_recognised() {
    simulate(Link {
        remembered: 4,
        ..ALL
    });
}

/// The block that the last request sent asks for, or a first one of 64 bytes.
fn fitting(rng: &mut Rng, sent: &[Packet]) -> Option<Packet> {
    let is_request = |packet: &&Packet| matches!(packet.header.code, MessageClass::Request(_));
    let request = sent.iter().rfind(is_request)?;
    let asked = request.get_first_option(CoapOption::Block2);
    let asked = asked.map_or(2, |value| value.last().copied().unwrap_or(0));
    let mut packet = Packet::new();
    packet.header.code = MessageClass::Response(ResponseType::Content);
    packet.header.message_id = request.header.message_id;
    packet.header.set_type(MessageType::Acknowledgement);
    packet.set_token(request.get_token().to_vec());
    let more = u8::from(rng.percent(80)) << 3;
    packet.add_option(CoapOption::Block2, vec![asked | more]);
    packet.payload = vec![7; 16 << (asked & 7)];
    Some(packet)
}

/// The next block of a request, of 16 bytes. `next` is its number.
fn next_block(rng: &mut Rng, next: &mut u8, id: u16) -> Packet {
    let more = rng.percent(80) && *next < 15;
    let mut packet = Packet::new();
    packet.header.code = MessageClass::Request(RequestType::Put);
    packet.header.message_id = id;
    packet.add_option(CoapOption::UriPath, b"blocks".to_vec());
    packet.add_option(CoapOption::Block1, vec![*next << 4 | u8::from(more) << 3]);
    packet.payload = vec![7; 16];
    *next = if more { *next + 1 } else { 0 };
    packet
}

/// A message with options and a payload that may or may not make sense, half of them an answer to
/// one that was sent.
fn anything(rng: &mut Rng, sent: &[Packet], next: &mut u8, id: u16) -> Packet {
    let mut packet = Packet::new();
    packet.header.message_id = id;
    if !sent.is_empty() && rng.percent(50) {
        let index = rng.below(sent.len() as u64) as usize;
        if rng.percent(50)
            && let Some(packet) = fitting(rng, sent)
        {
            return packet;
        }
        let code = rng.pick(&[0x5F, 0x44, 0x45, 0x8D, 0x88, 0x41, 0]);
        packet.header.code = MessageClass::from(code);
        packet.header.message_id = sent[index].header.message_id;
        packet.header.set_type(rng.pick(&[
            MessageType::Acknowledgement,
            MessageType::Confirmable,
            MessageType::NonConfirmable,
            MessageType::Reset,
        ]));
        if code == 0 {
            return packet;
        }
        packet.set_token(sent[index].get_token().to_vec());
        if rng.percent(50) {
            observe::set_sequence(&mut packet, rng.below(1 << 24) as u32);
            // Not taken for one that is repeated.
            packet.header.message_id = id | 0x8000;
            if rng.percent(75) {
                packet.header.code = MessageClass::Response(ResponseType::Content);
                // The first of several blocks of 64 bytes.
                packet.add_option(CoapOption::Block2, vec![0b1010]);
                packet.payload = vec![7; 64];
                return packet;
            }
        }
    } else if rng.percent(30) {
        return next_block(rng, next, id);
    } else {
        let methods = [RequestType::Get, RequestType::Put, RequestType::Post];
        packet.header.code = MessageClass::Request(rng.pick(&methods));
        packet.set_token(vec![rng.below(9) as u8]);
        packet.add_option(CoapOption::UriPath, vec![rng.below(2) as u8]);
        if rng.percent(30) {
            packet.header.set_type(MessageType::NonConfirmable);
        }
    }
    for option in [
        CoapOption::Block1,
        CoapOption::Block2,
        CoapOption::Size1,
        CoapOption::Size2,
        CoapOption::ETag,
        CoapOption::Unknown(292),
    ] {
        let block = matches!(option, CoapOption::Block1 | CoapOption::Block2);
        // Without most of the others blocks fit together more often.
        if !rng.percent(if block { 40 } else { 10 }) {
            continue;
        }
        let value = if block && rng.percent(75) {
            vec![(rng.below(4) << 4 | rng.below(16)) as u8]
        } else {
            (0..rng.below(6)).map(|_| rng.below(256) as u8).collect()
        };
        packet.add_option(option, value);
    }
    packet.payload = vec![7; rng.pick(&[0, 16, 32, 64, 5])];
    packet
}

#[test]
fn no_message_causes_a_panic_or_a_body_over_the_limit() {
    let (mut largest_request, mut largest_response, mut largest_notification) = (0, 0, 0);
    for seed in 1..=seeds(100) {
        let mut rng = Rng::new(seed);
        let params = Params {
            max_body: 200,
            max_request_body: 100,
            block_size: rng.pick(&[BlockSize::B16, BlockSize::B64]),
            ..Params::default()
        };
        let mut transfers = Transfers::new(params, rng.below(1 << 32) as u32);
        let mut now = Duration::from_secs(1);
        let mut sent = vec![];
        let mut next = 0;
        for id in 0..1000 {
            now += rng.millis(3000);
            if rng.percent(25) {
                let mut request = Packet::new();
                let get = RequestType::Get;
                let methods = [get, get, RequestType::Put, RequestType::Fetch];
                request.header.code = MessageClass::Request(rng.pick(&methods));
                request.set_token(vec![rng.below(6) as u8]);
                // Of one resource only one FETCH goes at a time, and its notifications are slower.
                let path = vec![b'0' + rng.below(4) as u8];
                request.add_option(CoapOption::UriPath, path);
                request.payload = vec![1; rng.below(200) as usize];
                if rng.percent(30) {
                    request.header.set_type(MessageType::NonConfirmable);
                }
                if rng.percent(50) {
                    observe::set_action(&mut request, Action::Register);
                }
                // Refused when its token is in use.
                let _ = transfers.send(request);
            }
            if rng.percent(3) {
                transfers.cancel(&[rng.below(6) as u8]);
            }
            if rng.percent(1)
                && let Some(observation) = transfers.take_observation(&[rng.below(6) as u8])
            {
                transfers.resume(observation);
            }
            let packet = anything(&mut rng, &sent, &mut next, id);
            transfers.receive(&packet.to_bytes().unwrap(), now);
            if transfers
                .poll_timeout()
                .is_some_and(|timeout| timeout <= now)
            {
                transfers.handle_timeout(now);
            }
            while let Some(datagram) = transfers.poll_transmit(now) {
                sent.push(Packet::from_bytes(&datagram).unwrap());
            }
            sent.drain(..sent.len().saturating_sub(8));
            while let Some(event) = transfers.poll_event() {
                match event {
                    Event::Request(request) => {
                        largest_request = largest_request.max(request.payload.len());
                        let mut response = Packet::new();
                        response.header.code = MessageClass::Response(rng.pick(&[
                            ResponseType::Content,
                            ResponseType::Changed,
                            ResponseType::NotFound,
                        ]));
                        response.payload = vec![3; rng.below(300) as usize];
                        match rng.below(4) {
                            0 => {}
                            1 => transfers.ignore(&request),
                            _ => {
                                // Refused when too much is outstanding.
                                let _ = transfers.respond(&request, response);
                            }
                        }
                    }
                    Event::Response(response) => {
                        largest_response = largest_response.max(response.payload.len());
                    }
                    Event::Notification(response) => {
                        largest_notification = largest_notification.max(response.payload.len());
                    }
                    _ => {}
                }
            }
        }
    }
    // Some were put together.
    assert!((65..=100).contains(&largest_request), "{largest_request}");
    assert!((65..=200).contains(&largest_response), "{largest_response}");
    let notification = largest_notification;
    assert!((65..=200).contains(&notification), "{notification}");
}

/// A peer that keeps one large response to a FETCH, sends no ETag option, and answers a repeated
/// message as it did the first time. Bodies are of the letter that was asked for.
#[derive(Default)]
struct Forgetful {
    kept: Vec<u8>,
    answers: BTreeMap<u16, Packet>,
    sequence: u32,
    /// The token of the request that observes each letter.
    observers: BTreeMap<u8, Vec<u8>>,
}

impl Forgetful {
    /// The block with this number of what is kept.
    fn block(&self, num: usize) -> Packet {
        let mut packet = Packet::new();
        let Some(rest) = self.kept.get(num * 64..).filter(|rest| !rest.is_empty()) else {
            packet.header.code = MessageClass::Response(ResponseType::BadRequest);
            return packet;
        };
        packet.header.code = MessageClass::Response(ResponseType::Content);
        packet.payload = rest[..rest.len().min(64)].to_vec();
        let more = u8::from(rest.len() > 64);
        if more == 1 || num > 0 {
            let value = (num as u8) << 4 | more << 3 | 2;
            packet.add_option(CoapOption::Block2, vec![value]);
        }
        packet
    }

    /// The first block of a new body.
    fn begin(&mut self, letter: u8, length: usize) -> Packet {
        let small = length <= 64;
        let old = std::mem::replace(&mut self.kept, vec![letter; length]);
        let first = self.block(0);
        if small {
            self.kept = old;
        }
        first
    }

    fn notify(&mut self, letter: u8, length: usize) -> Packet {
        let mut packet = self.begin(letter, length);
        self.sequence += 1;
        observe::set_sequence(&mut packet, self.sequence);
        packet.set_token(self.observers[&letter].clone());
        packet.header.message_id = 0x8000 | self.sequence as u16;
        packet
    }

    fn answer(&mut self, request: &Packet, length: usize) -> Packet {
        let id = request.header.message_id;
        if let Some(answer) = self.answers.get(&id) {
            return answer.clone();
        }
        let block = request.get_first_option(CoapOption::Block2);
        let mut answer = match block {
            Some(block) => self.block(usize::from(block[0] >> 4)),
            None if observe::action(request) == Some(Action::Register) => {
                let token = request.get_token().to_vec();
                self.observers.insert(request.payload[0], token);
                self.notify(request.payload[0], length)
            }
            None => {
                if observe::action(request) == Some(Action::Deregister) {
                    let token = request.get_token();
                    self.observers.retain(|_, observer| observer != token);
                }
                self.begin(request.payload[0], length)
            }
        };
        answer.header.set_type(MessageType::Acknowledgement);
        answer.header.message_id = id;
        answer.set_token(request.get_token().to_vec());
        self.answers.insert(id, answer.clone());
        answer
    }
}

#[test]
fn answers_of_a_peer_that_keeps_one_are_never_mixed() {
    let (mut values, mut large, mut lost) = (0, 0, 0);
    // The last has a request that is given up while the peer may still answer it.
    for seed in (1..=seeds(300)).chain([1489]) {
        let mut rng = Rng::new(seed);
        let params = Params {
            block_size: BlockSize::B64,
            ..Params::default()
        };
        let mut client = Transfers::new(params, rng.below(1 << 32) as u32);
        let mut peer = Forgetful::default();
        let mut now = Duration::from_secs(1);
        // What is on its way, by when it arrives, and whether to the peer.
        let mut network: BTreeMap<(Duration, usize), (bool, Vec<u8>)> = BTreeMap::new();
        let mut count = 0;
        let mut steps = 0;
        let mut asked = vec![b'a', b'b', b'c'];
        let mut observed: Vec<Vec<u8>> = Vec::new();
        let mut changes = 20;
        loop {
            steps += 1;
            assert!(steps < 20_000, "seed {seed} does not end");
            // `c` is read, and the others are observed.
            if let Some(letter) = asked.last().copied() {
                let mut fetch = Packet::new();
                fetch.header.code = MessageClass::Request(RequestType::Fetch);
                count += 1;
                fetch.set_token(vec![letter, (count >> 8) as u8, count as u8, 0]);
                fetch.payload = vec![letter];
                if letter != b'c' {
                    observe::set_action(&mut fetch, Action::Register);
                }
                let token = fetch.get_token().to_vec();
                if client.send(fetch).is_ok() {
                    if letter != b'c' {
                        observed.push(token);
                    }
                    asked.pop();
                }
            }
            while let Some(datagram) = client.poll_transmit(now) {
                count += 1;
                if !rng.percent(10) {
                    network.insert((now + rng.millis(300), count), (true, datagram));
                }
            }
            while let Some(event) = client.poll_event() {
                match event {
                    Event::Response(packet) | Event::Notification(packet) => {
                        assert_eq!(packet.header.get_code(), "2.05");
                        let letter = packet.get_token()[0];
                        let whole = packet.payload.iter().all(|byte| *byte == letter);
                        assert!(whole, "seed {seed}: {packet:?}");
                        values += 1;
                        large += usize::from(packet.payload.len() > 64);
                        if letter == b'c' && changes > 0 {
                            asked.insert(0, letter);
                        }
                    }
                    Event::Acknowledged(_) => {}
                    _ => lost += 1,
                }
            }
            if seed % 2 == 0 && changes > 0 && !observed.is_empty() && rng.percent(2) {
                // It is stopped, and made again.
                let token = observed.remove(0);
                client.cancel(&token);
                asked.push(token[0]);
            }
            let letters: Vec<_> = peer.observers.keys().copied().collect();
            if !letters.is_empty() && changes > 0 && rng.percent(20) {
                changes -= 1;
                let packet = peer.notify(rng.pick(&letters), rng.pick(&[10, 70, 130, 190]));
                count += 1;
                // It may be lost, and then come again.
                let late = now + rng.millis(2900);
                let at = if rng.percent(30) {
                    late
                } else {
                    now + rng.millis(300)
                };
                network.insert((at, count), (false, packet.to_bytes().unwrap()));
            }
            let arrives = network.keys().next().map(|(at, _)| *at);
            let Some(next) = arrives.into_iter().chain(client.poll_timeout()).min() else {
                if asked.iter().all(|letter| *letter == b'c') {
                    break;
                }
                continue;
            };
            now = now.max(next);
            if arrives.is_some_and(|at| at <= now) {
                let (_, (to_peer, datagram)) = network.pop_first().unwrap();
                if !to_peer {
                    client.receive(&datagram, now);
                    continue;
                }
                let packet = Packet::from_bytes(&datagram).unwrap();
                if packet.header.code == MessageClass::Request(RequestType::Fetch) {
                    let answer = peer.answer(&packet, rng.pick(&[10, 70, 130, 190]));
                    count += 1;
                    // When observations are stopped and made again, these can be lost with no other
                    // sign that the peer has another body.
                    let arrives = seed % 2 == 0 && observe::action(&packet).is_some();
                    if arrives || !rng.percent(10) {
                        let at = now + rng.millis(300);
                        network.insert((at, count), (false, answer.to_bytes().unwrap()));
                    }
                }
            } else {
                client.handle_timeout(now);
            }
        }
    }
    assert!(large > 500 && values > large, "{values} {large}");
    assert!(lost < values / 10, "{lost} of {values}");
}
