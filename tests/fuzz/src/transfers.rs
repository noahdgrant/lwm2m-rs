//! Messages and block-wise transfers, with a peer that is the same and a network in between.

use std::{
    collections::{BTreeMap, HashMap},
    time::Duration,
};

use lwm2m_core::{
    blockwise::{Event, Params, Transfers},
    coap::{CoapOption, MessageClass, MessageType, Packet, RequestType, ResponseType},
    observe::{self, Action},
};

use crate::{
    Target,
    case::{Case, memory},
    data::hex,
    link::{self, Link, Outstanding, Quality, any_request, params, transfers_limit},
    rng::Rng,
};

pub const TARGET: Target = Target {
    name: "transfers",
    run,
    cases: 12_000,
    reaches: &[
        "requests",
        "large requests arrived",
        "large responses arrived",
        "requests that arrived once",
        "rejected",
        "timed out",
        "failed",
        "timeouts",
        "floods",
        "observed",
        "notified",
        "large notifications arrived",
        "notifications lost",
        "notifications fetched",
        "observations cancelled",
        "observations resumed",
        "requests to observe repeated late",
        "as many outstanding as may be",
        "not sent",
    ],
};

/// The most memory held when all is done: what is empty, but keeps its room.
const LEFT: usize = 64 * 1024;

/// The number of the first value of what is observed. The numbers begin again soon after.
const FIRST: u32 = (1 << 24) - 3;
/// After how long any number is newer (RFC 7641, section 3.4).
const MAX_AGE: Duration = Duration::from_secs(128);
/// How long any message may be repeated for, at least (NON_LIFETIME of RFC 7252, section 4.8.2).
const REPEATS: Duration = Duration::from_secs(145);

/// What an end observes. Its path has the token, so there is one observation of it.
struct Observing {
    by: usize,
    /// Which value is the newest that arrived.
    newest: Option<u32>,
}

/// What an end notifies the other of.
struct Watched {
    end: usize,
    /// The request that observes.
    request: Packet,
    /// Which value it has now.
    value: u32,
    /// The ID of the last notification.
    id: Option<u16>,
}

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
    /// The requests that each sent.
    outstanding: [Outstanding; 2],
    params: [Params; 2],
    link: Link,
    now: Duration,
    tokens: u64,
    open: HashMap<Vec<u8>, Open>,
    /// The requests that wait for an answer of the application, and at which end.
    asked: Vec<(usize, Packet)>,
    observing: BTreeMap<Vec<u8>, Observing>,
    watched: Vec<Watched>,
    /// When a request with an ID last came to an end, if the ends remember all of them.
    received: Option<HashMap<(usize, u16), Duration>>,
    /// When what is observed with a token got each of its values.
    changed: HashMap<Vec<u8>, Vec<Duration>>,
    /// Out of a hundred datagrams, how many cannot be sent.
    unsent: usize,
    started: usize,
}

fn run(case: &mut Case) {
    if case.rng.percent(5) {
        return flood(case);
    }
    let rng = &mut case.rng;
    let mut params = [params(rng), params(rng)];
    let quality = rng.pick(&[
        Quality::Good,
        Quality::Poor,
        Quality::Hostile,
        Quality::Hostile,
    ]);
    let remembers = rng.percent(30);
    if remembers {
        // More than there are messages, so that each that is repeated is known.
        for params in &mut params {
            params.exchange.max_remembered = 2000;
        }
    }
    let steps = rng.pick(&[50, 200, 200, 1000]);
    let mut sim = Sim {
        started: memory(),
        received: remembers.then(HashMap::new),
        ends: params.map(|params| Transfers::new(params, rng.next() as u32)),
        params,
        outstanding: Default::default(),
        link: Link::new(quality),
        now: link::start(rng),
        tokens: 0,
        open: HashMap::new(),
        asked: Vec::new(),
        observing: BTreeMap::new(),
        watched: Vec::new(),
        changed: HashMap::new(),
        unsent: rng.pick(&[0, 10, 50]),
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
            9 => self.observe(case),
            10 | 11 => self.notify(case),
            12 if rng.percent(20) => self.end_observation(case),
            _ => self.deliver(case),
        }
        self.settle(case);
    }

    /// A token that no other request has. It is not near that of another, since the tokens for the
    /// blocks of a notification are.
    fn token(&mut self) -> Vec<u8> {
        self.tokens = self.tokens.wrapping_add(0x9E37_79B9_7F4A_7C15);
        self.tokens.to_be_bytes().to_vec()
    }

    fn observe(&mut self, case: &mut Case) {
        if self.observing.len() >= 4 {
            return;
        }
        let by = case.rng.below(2);
        let token = self.token();
        let mut request = Packet::new();
        let method = case.rng.pick(&[RequestType::Get, RequestType::Fetch]);
        request.header.code = MessageClass::Request(method);
        request.set_token(token.clone());
        request.add_option(CoapOption::UriPath, b"observed".to_vec());
        request.add_option(CoapOption::UriPath, token.clone());
        observe::set_action(&mut request, Action::Register);
        if let Ok(id) = self.ends[by].send(request) {
            case.note(|| format!("{by} observes with {id}"));
            let open = Open {
                by,
                id,
                request: Vec::new(),
                responses: Vec::new(),
            };
            self.open.insert(token.clone(), open);
            self.observing.insert(token, Observing { by, newest: None });
        }
    }

    /// What is observed at an end has a new value.
    fn notify(&mut self, case: &mut Case) {
        if self.watched.is_empty() {
            return;
        }
        let at = case.rng.below(self.watched.len());
        let watched = &mut self.watched[at];
        let token = watched.request.get_token();
        watched.value += 1;
        self.changed
            .entry(token.to_vec())
            .or_default()
            .push(self.now);
        let mut notification = value(token, watched.value);
        notification.set_token(token.to_vec());
        observe::set_sequence(&mut notification, FIRST + watched.value);
        link::first_block(&mut notification);
        if case.rng.percent(50) {
            notification.header.set_type(MessageType::NonConfirmable);
        }
        let last = case.rng.percent(3);
        if last {
            notification.clear_option(CoapOption::Observe);
        }
        if let Ok(id) = self.ends[watched.end].send(notification) {
            case.note(|| format!("{} notifies with {id}", watched.end));
            watched.id = Some(id);
        }
        // By chance it goes on, which the other end has to take no notice of.
        if last && case.rng.percent(50) {
            self.watched.remove(at);
        }
    }

    /// Ends an observation, or has it go on as if at another address.
    fn end_observation(&mut self, case: &mut Case) {
        let tokens: Vec<_> = self.observing.keys().cloned().collect();
        if tokens.is_empty() {
            return;
        }
        let token = case.rng.pick(&tokens);
        let end = &mut self.ends[self.observing[&token].by];
        case.note(|| format!("the observation {} ends", hex(&token)));
        if case.rng.percent(50) {
            let Some(taken) = end.take_observation(&token) else {
                // The last value came in place of the response, and the rest of it is fetched.
                assert!(self.open.contains_key(&token), "it is not observed");
                return;
            };
            if taken.has_ended() {
                self.observing.remove(&token);
            }
            end.resume(taken);
            case.count("observations resumed");
        } else {
            end.cancel(&token);
            self.observing.remove(&token);
            case.count("observations cancelled");
        }
        // No event of the request follows.
        self.open.remove(&token);
    }

    /// Checks a value of what is observed, when the network does not lie.
    fn check_value(&mut self, case: &mut Case, response: &Packet, is_notification: bool) {
        let token = response.get_token();
        let (Some(sequence), Some(observing)) =
            (observe::sequence(response), self.observing.get_mut(token))
        else {
            return;
        };
        let number = sequence.wrapping_sub(FIRST) % (1 << 24);
        assert!(
            response.payload == value(token, number).payload,
            "value {number} is not as it was"
        );
        if is_notification
            && let Some(newest) = observing.newest
            && number <= newest
        {
            // Counted from when it was sent, which is before it came.
            let sent = self.changed[token][newest as usize];
            assert!(
                self.now.saturating_sub(sent) > MAX_AGE,
                "value {number} comes after {newest}"
            );
        }
        observing.newest = Some(number);
        if is_notification && response.payload.len() > 1024 {
            case.count("large notifications arrived");
        }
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
        request.set_token(self.token());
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
                let (_, request) = self.asked.remove(at);
                self.ignore(end, &request);
            }
            _ => {
                let (_, request) = self.asked.remove(at);
                if self.answer_observed(end, &request) {
                    return;
                }
                let mut response = Packet::new();
                response.header.code = MessageClass::Response(ResponseType::Content);
                response.payload = body(case, self.params[1 - end].max_response_body);
                if case.rng.percent(10) {
                    // Not that of another body, which could not be told from this one then.
                    response.add_option(CoapOption::ETag, self.token());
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

    /// Answers a request for what is observed, if it is one.
    fn answer_observed(&mut self, end: usize, request: &Packet) -> bool {
        let path = request.get_option(CoapOption::UriPath);
        let mut path = path.into_iter().flatten();
        let (Some(b"observed"), Some(name)) = (path.next().map(Vec::as_slice), path.next()) else {
            return false;
        };
        let of = |watched: &Watched| watched.end == end && watched.request.get_token() == name;
        let mut at = self.watched.iter().position(of);
        let action = observe::action(request).filter(|_| request.get_token() == name);
        match (action, at) {
            (Some(Action::Register), None) => {
                // It may have been observed before, when the request is an old one.
                let changed = self.changed.entry(name.clone()).or_default();
                if changed.is_empty() {
                    changed.push(self.now);
                }
                let value = changed.len() as u32 - 1;
                self.watched.push(Watched {
                    end,
                    request: request.clone(),
                    value,
                    id: None,
                });
                at = Some(self.watched.len() - 1);
            }
            (Some(Action::Deregister), Some(index)) => {
                self.watched.remove(index);
                at = None;
            }
            _ => {}
        }
        let response = match at {
            Some(at) => {
                let number = self.watched[at].value;
                let mut response = value(name, number);
                if action.is_some() {
                    observe::set_sequence(&mut response, FIRST + number);
                }
                response
            }
            None => {
                let mut response = Packet::new();
                response.header.code = MessageClass::Response(ResponseType::NotFound);
                response
            }
        };
        let _ = self.ends[end].respond(request, response);
        true
    }

    fn deliver(&mut self, case: &mut Case) {
        if let Some((to, datagram)) = self.link.arrive(&mut case.rng) {
            case.note(|| format!("{to} receives {} at {:?}", hex(&datagram), self.now));
            let limit = link::receive_limit(&self.params[to], datagram.len());
            self.outstanding[to].received(&datagram);
            let (end, now) = (&mut self.ends[to], self.now);
            case.within("memory to receive", limit, || end.receive(&datagram, now));
        }
    }

    /// Has it come again when it is repeated.
    fn ignore(&mut self, end: usize, request: &Packet) {
        self.ends[end].ignore(request);
        if let Some(received) = &mut self.received {
            received.remove(&(end, request.header.message_id));
        }
    }

    fn forget(&mut self, token: &[u8]) {
        if let Some(open) = self.open.remove(token) {
            self.ends[open.by].forget(token);
        }
        if let Some(observing) = self.observing.remove(token) {
            self.ends[observing.by].forget(token);
        }
    }

    fn settle(&mut self, case: &mut Case) {
        let now = self.now;
        for end in 0..2 {
            let link = &mut self.link;
            let outstanding = &mut self.outstanding[end];
            let nstart = self.params[end].exchange.nstart;
            let unsent = self.unsent;
            link::settle(
                case,
                &mut self.ends[end],
                now,
                Transfers::poll_timeout,
                |transfers| transfers.handle_timeout(now),
                |case, transfers| {
                    while let Some(datagram) = transfers.poll_transmit(now) {
                        if case.rng.percent(unsent) {
                            case.count("not sent");
                            transfers.not_sent(&datagram);
                            continue;
                        }
                        outstanding.sent(case, &datagram, nstart, now);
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
            .map(|params| params.max_response_body + params.max_request_body)
            .sum();
        let limit = self.params.iter().map(transfers_limit).sum::<usize>()
            + 2 * bodies * (self.asked.len() + self.open.len() + self.observing.len())
            + 64 * self.received.as_ref().map_or(0, HashMap::capacity)
            + 1024 * self.watched.len()
            + 256 * self.changed.len()
            + 32 * self.changed.values().map(Vec::len).sum::<usize>()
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
                if let Some(received) = self.received.as_mut().filter(|_| honest) {
                    // One that is repeated is not another (RFC 7252, section 4.5).
                    let id = request.header.message_id;
                    let last = received.insert((end, id), self.now);
                    assert!(
                        last.is_none_or(|last| self.now - last > REPEATS),
                        "request {id} arrived twice"
                    );
                    case.count("requests that arrived once");
                }
                if request.payload.len() > Packet::MAX_SIZE {
                    case.count("large requests arrived");
                }
                if self.asked.len() < 8 {
                    self.asked.push((end, request));
                } else {
                    self.ignore(end, &request);
                }
                return;
            }
            Event::Response(response) => {
                assert!(
                    response.payload.len()
                        <= self.params[end].max_response_body.max(Packet::MAX_SIZE)
                );
                let open = self.open.remove(response.get_token());
                if self.observing.contains_key(response.get_token()) {
                    if honest {
                        assert!(open.is_some(), "one response for each request");
                        self.check_value(case, &response, false);
                    }
                    if is_last(&response) {
                        self.observing.remove(response.get_token());
                    } else {
                        case.count("observed");
                    }
                    return;
                }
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
            Event::Notification(notification) => {
                let token = notification.get_token();
                assert!(self.observing.contains_key(token), "it is not observed");
                assert!(
                    notification.payload.len()
                        <= self.params[end].max_response_body.max(Packet::MAX_SIZE)
                );
                case.count("notified");
                if honest {
                    self.check_value(case, &notification, true);
                }
                if is_last(&notification) {
                    self.observing.remove(notification.get_token());
                }
                return;
            }
            Event::NotificationLost { token, last, .. } => {
                assert!(self.observing.contains_key(&token), "it is not observed");
                case.count("notifications lost");
                if last {
                    self.observing.remove(&token);
                }
                return;
            }
            Event::Acknowledged(_) => return,
            Event::Fetched(_) => {
                case.count("notifications fetched");
                return;
            }
            Event::Repeated(_) => {
                case.count("requests to observe repeated late");
                return;
            }
            // The other end takes the observation for over.
            Event::Refused(token) => {
                case.count("requests to observe refused");
                self.watched
                    .retain(|watched| watched.end != end || watched.request.get_token() != token);
                return;
            }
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
        let is_it = |open: &Open| open.by == end && open.id == ended;
        let tokens = self.open.iter().filter(|(_, open)| is_it(open));
        for token in tokens.map(|(token, _)| token.clone()).collect::<Vec<_>>() {
            self.forget(&token);
        }
        // The other end does not want it (RFC 7641, section 3.6), or is gone.
        self.watched
            .retain(|watched| watched.end != end || watched.id != Some(ended));
    }

    /// Whatever came before, a request over a network that works is answered, and in the end
    /// nothing is held.
    fn finish(&mut self, case: &mut Case) {
        case.note(|| "the network works from now on".to_owned());
        self.link.heal();
        self.unsent = 0;
        self.asked.clear();
        self.watched.clear();
        let tokens = self.open.keys().chain(self.observing.keys());
        for token in tokens.cloned().collect::<Vec<_>>() {
            self.forget(&token);
        }
        self.changed.clear();
        // The list of what was received keeps its room, which is up to 100 bytes for each.
        let left = LEFT
            + if self.received.take().is_some() {
                2 * 1024 * 100
            } else {
                0
            };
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
        case.check_memory("memory left", held, left);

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

/// Whether an observation ends with this response.
fn is_last(response: &Packet) -> bool {
    let succeeded = matches!(u8::from(response.header.code), 64..96);
    !succeeded || observe::sequence(response).is_none()
}

/// What is observed with a token has this as its value of that number.
fn value(token: &[u8], number: u32) -> Packet {
    let seed = token.iter().fold(u64::from(number), |seed, byte| {
        seed.wrapping_mul(257) + u64::from(*byte)
    });
    let mut rng = Rng::new(seed);
    let length = rng.pick(&[0, 10, 1024, 1025, 3000]);
    let mut response = Packet::new();
    response.header.code = MessageClass::Response(ResponseType::Content);
    response.add_option(CoapOption::ETag, number.to_be_bytes().to_vec());
    response.payload = vec![0; length];
    rng.fill(&mut response.payload);
    response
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
                response.payload = vec![2; params.max_response_body];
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
