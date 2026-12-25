//! Messages and block-wise transfers, with a peer that is the same and a network in between.

use std::{collections::HashMap, time::Duration};

use lwm2m_core::{
    blockwise::{Event, Params, Transfers},
    coap::{CoapOption, MessageClass, MessageType, Packet, RequestType, ResponseType},
};

use crate::{
    Target,
    case::{Case, memory},
    data::hex,
    link::{self, Link, Quality, any_request, params, transfers_limit},
};

pub const TARGET: Target = Target {
    name: "transfers",
    run,
    cases: 12_000,
    reaches: &[
        "requests",
        "large requests arrived",
        "large responses arrived",
        "rejected",
        "timed out",
        "failed",
        "timeouts",
        "floods",
    ],
};

/// The most memory held when all is done: what is empty, but keeps its room.
const LEFT: usize = 64 * 1024;

/// A request that was sent and has not ended.
struct Open {
    /// Which end sent it.
    by: usize,
    id: u16,
    request: Vec<u8>,
    /// The bodies it was answered with. There may be more than one when the peer took the request
    /// for a new one, which it may once it has forgotten it.
    responses: Vec<Vec<u8>>,
}

struct Sim {
    ends: [Transfers; 2],
    params: [Params; 2],
    link: Link,
    now: Duration,
    tokens: u64,
    open: HashMap<Vec<u8>, Open>,
    /// The requests that wait for an answer of the application, and at which end.
    asked: Vec<(usize, Packet)>,
    started: usize,
}

fn run(case: &mut Case) {
    if case.rng.percent(5) {
        return flood(case);
    }
    let rng = &mut case.rng;
    let params = [params(rng), params(rng)];
    let quality = rng.pick(&[Quality::Poor, Quality::Hostile, Quality::Hostile]);
    let steps = rng.pick(&[50, 200, 200, 1000]);
    let mut sim = Sim {
        started: memory(),
        ends: params.map(|params| Transfers::new(params, rng.next() as u32)),
        params,
        link: Link::new(quality),
        now: link::start(rng),
        tokens: 0,
        open: HashMap::new(),
        asked: Vec::new(),
    };
    case.note(|| format!("{quality:?} {params:?}"));
    for _ in 0..steps {
        sim.step(case);
    }
    sim.finish(case);
}

impl Sim {
    fn step(&mut self, case: &mut Case) {
        let rng = &mut case.rng;
        match rng.below(20) {
            0..3 => self.request(case),
            3..6 => self.answer(case),
            6 if !self.open.is_empty() && rng.percent(20) => {
                let mut tokens: Vec<_> = self.open.keys().cloned().collect();
                tokens.sort();
                self.forget(&rng.pick(&tokens));
            }
            7..9 => {
                let due = self.ends.iter().filter_map(Transfers::poll_timeout).min();
                self.now = link::pass(rng, self.now, due);
            }
            _ => self.deliver(case),
        }
        self.settle(case);
    }

    fn request(&mut self, case: &mut Case) {
        let by = case.rng.below(2);
        let rng = &mut case.rng;
        let mut request = match rng.percent(80) {
            true => {
                let path = rng.pick(&["/1", "/2/0"]).parse().expect("a path");
                let methods = [RequestType::Get, RequestType::Put, RequestType::Post];
                let method = rng.pick(&methods);
                rng.request(method, path)
            }
            false => any_request(rng),
        };
        if rng.percent(20) {
            request.header.set_type(MessageType::NonConfirmable);
        }
        self.tokens += 1;
        request.set_token(self.tokens.to_be_bytes().to_vec());
        // A GET has no body, and the requests for the later blocks of its response repeat none.
        request.payload = match request.header.code {
            MessageClass::Request(RequestType::Get) => Vec::new(),
            _ => body(case, self.params[1 - by].max_request_body),
        };
        let token = request.get_token().to_vec();
        let body = request.payload.clone();
        if let Ok(id) = self.ends[by].send(request) {
            case.count("requests");
            case.note(|| format!("{by} sends {id} with {} bytes", body.len()));
            let open = Open {
                by,
                id,
                request: body,
                responses: Vec::new(),
            };
            self.open.insert(token, open);
        }
    }

    fn answer(&mut self, case: &mut Case) {
        if self.asked.is_empty() {
            return;
        }
        let at = case.rng.below(self.asked.len());
        let (end, request) = &self.asked[at];
        let end = *end;
        match case.rng.below(10) {
            0 => self.ends[end].acknowledge(request),
            1 => {
                self.ends[end].ignore(request);
                self.asked.remove(at);
            }
            _ => {
                let (_, request) = self.asked.remove(at);
                let mut response = Packet::new();
                response.header.code = MessageClass::Response(ResponseType::Content);
                response.payload = body(case, self.params[1 - end].max_body);
                if case.rng.percent(10) {
                    let value = link::option_value(&mut case.rng);
                    response.add_option(CoapOption::ETag, value);
                }
                let given = response.payload.clone();
                if self.ends[end].respond(&request, response).is_ok()
                    && let Some(open) = self.open.get_mut(request.get_token())
                {
                    open.responses.push(given);
                }
            }
        }
    }

    fn deliver(&mut self, case: &mut Case) {
        if let Some((to, datagram)) = self.link.arrive(&mut case.rng) {
            case.note(|| format!("{to} receives {} at {:?}", hex(&datagram), self.now));
            self.ends[to].receive(&datagram, self.now);
        }
    }

    fn forget(&mut self, token: &[u8]) {
        if let Some(open) = self.open.remove(token) {
            self.ends[open.by].forget(token);
        }
    }

    fn settle(&mut self, case: &mut Case) {
        let now = self.now;
        for end in 0..2 {
            let link = &mut self.link;
            link::settle(
                case,
                &mut self.ends[end],
                now,
                Transfers::poll_timeout,
                |transfers| transfers.handle_timeout(now),
                |case, transfers| {
                    while let Some(datagram) = transfers.poll_transmit(now) {
                        link.send(&mut case.rng, 1 - end, datagram);
                    }
                },
            );
            while let Some(event) = self.ends[end].poll_event() {
                self.event(case, end, event);
            }
        }
        // Also the bodies of the requests that wait for an answer of the application, and those
        // of the requests sent and of the responses to them.
        let bodies: usize = self
            .params
            .iter()
            .map(|params| params.max_body + params.max_request_body)
            .sum();
        let limit = self.params.iter().map(transfers_limit).sum::<usize>()
            + 2 * bodies * (self.asked.len() + self.open.len())
            + 128 * 1024;
        case.check_memory("memory", memory().saturating_sub(self.started), limit);
    }

    fn event(&mut self, case: &mut Case, end: usize, event: Event) {
        case.note(|| format!("{end}: {event:?}"));
        // Nothing can be said of who is told lies.
        let honest = self.link.quality != Quality::Hostile;
        let ended = match event {
            Event::Request(request) => {
                assert!(
                    request.payload.len()
                        <= self.params[end].max_request_body.max(Packet::MAX_SIZE)
                );
                if let Some(open) = self.open.get(request.get_token()).filter(|_| honest) {
                    assert!(open.request == request.payload, "another request arrived");
                }
                if request.payload.len() > Packet::MAX_SIZE {
                    case.count("large requests arrived");
                }
                if self.asked.len() < 8 {
                    self.asked.push((end, request));
                } else {
                    self.ends[end].ignore(&request);
                }
                return;
            }
            Event::Response(response) => {
                assert!(response.payload.len() <= self.params[end].max_body.max(Packet::MAX_SIZE));
                let open = self.open.remove(response.get_token());
                if honest {
                    let open = open.expect("one response for each request");
                    let is_content =
                        response.header.code == MessageClass::Response(ResponseType::Content);
                    assert!(
                        !is_content || open.responses.contains(&response.payload),
                        "another response arrived"
                    );
                }
                if response.payload.len() > Packet::MAX_SIZE {
                    case.count("large responses arrived");
                }
                return;
            }
            Event::Acknowledged(_) => return,
            Event::Rejected(id) => {
                case.count("rejected");
                id
            }
            Event::TimedOut(id) => {
                case.count("timed out");
                id
            }
            Event::Failed(id, _) => {
                case.count("failed");
                id
            }
            other => panic!("{other:?}"),
        };
        // It may also be the ID of a response, which has no other end.
        self.open
            .retain(|_, open| open.by != end || open.id != ended);
    }

    /// Whatever came before, a request over a network that works is answered, and in the end
    /// nothing is held.
    fn finish(&mut self, case: &mut Case) {
        case.note(|| "the network works from now on".to_owned());
        self.link.heal();
        self.asked.clear();
        for token in self.open.keys().cloned().collect::<Vec<_>>() {
            self.forget(&token);
        }
        // The first makes what is in flight fail, and the last ends all that was idle.
        for _ in 0..40 {
            self.now += Duration::from_secs(100);
            self.settle(case);
            self.link.heal();
        }
        assert!(
            self.asked.is_empty() && self.open.is_empty(),
            "something is left"
        );
        assert_eq!(
            self.ends.each_ref().map(Transfers::poll_timeout),
            [None, None]
        );

        let held = memory().saturating_sub(self.started);
        case.check_memory("memory left", held, LEFT);

        for by in 0..2 {
            let mut request = Packet::new();
            request.header.code = MessageClass::Request(RequestType::Post);
            request.set_token(vec![9]);
            request.payload = vec![7; 1500];
            self.ends[by].send(request).expect("there is room");
            let mut answered = false;
            for _ in 0..1000 {
                for end in 0..2 {
                    while let Some(datagram) = self.ends[end].poll_transmit(self.now) {
                        self.link.send(&mut case.rng, 1 - end, datagram);
                    }
                    match self.ends[end].poll_event() {
                        Some(Event::Request(request)) => {
                            assert_eq!(request.payload, [7; 1500]);
                            let mut response = Packet::new();
                            response.header.code = MessageClass::Response(ResponseType::Changed);
                            response.payload = vec![8; 1600];
                            self.ends[end].respond(&request, response).expect("room");
                        }
                        Some(Event::Response(response)) => {
                            assert_eq!(response.payload, [8; 1600]);
                            answered = true;
                        }
                        _ => {}
                    }
                }
                let Some((to, datagram)) = self.link.arrive(&mut case.rng) else {
                    continue;
                };
                self.ends[to].receive(&datagram, self.now);
            }
            assert!(answered, "a request has no answer when the network works");
        }
    }
}

/// A peer that begins as much as it can, and ends nothing.
fn flood(case: &mut Case) {
    let params = params(&mut case.rng);
    let started = memory();
    let mut transfers = Transfers::new(params, case.rng.next() as u32);
    let now = Duration::from_secs(1);
    let upload = case.rng.percent(50);
    case.note(|| format!("a flood, of uploads: {upload}; {params:?}"));
    for id in 0..400u16 {
        let mut request = Packet::new();
        request.header.message_id = id;
        request.set_token(id.to_be_bytes().to_vec());
        request.add_option(CoapOption::UriPath, id.to_string().into_bytes());
        if upload {
            // The first of many blocks of 1024 bytes.
            request.header.code = MessageClass::Request(RequestType::Put);
            request.add_option(CoapOption::Block1, vec![0x0E]);
            request.payload = vec![1; 1024];
        } else {
            request.header.code = MessageClass::Request(RequestType::Get);
        }
        if case.rng.percent(30) {
            request.header.set_type(MessageType::NonConfirmable);
        }
        let datagram = request.to_bytes().expect("a small message");
        transfers.receive(&datagram, now);
        while let Some(event) = transfers.poll_event() {
            if let Event::Request(request) = event {
                let mut response = Packet::new();
                response.header.code = MessageClass::Response(ResponseType::Content);
                response.payload = vec![2; params.max_body];
                // It is refused when too many wait for an acknowledgement.
                let _ = transfers.respond(&request, response);
            }
        }
        while transfers.poll_transmit(now).is_some() {}
        let held = memory().saturating_sub(started);
        case.check_memory("memory in a flood", held, transfers_limit(&params));
    }
    case.count("floods");
}

/// Mostly a little more or less than some blocks, and sometimes more than the peer takes.
fn body(case: &mut Case, limit: usize) -> Vec<u8> {
    let rng = &mut case.rng;
    let length = match rng.below(6) {
        0 => 0,
        1 => 16 << rng.below(7),
        2 => (16 << rng.below(7)) + 1,
        3 => rng.below(limit + 100),
        _ => rng.below(300),
    };
    let mut body = vec![0; length];
    rng.fill(&mut body);
    body
}
