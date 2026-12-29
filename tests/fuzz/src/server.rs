//! A server, and devices at several addresses that send it anything.

use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

use lwm2m_core::{
    blockwise::{self, ECHO, Params, Transfers},
    coap::{
        CoapOption, ContentFormat, MessageClass, MessageType, Packet, RequestType, ResponseType,
    },
    data::DataFormat,
    discover::{self, Link as ObjectLink},
    links::ObjectId,
    observe::{self, Action},
    path::Path,
    registration::{ProtocolVersion, Register},
};
use lwm2m_server::{
    AnyNameFromAnywhere, Config, Content, Event, ObservationId, Observe, Registration,
    RegistrationId, Request, RequestError, RequestId, Server,
};

use crate::{
    Target,
    case::{Case, memory},
    data::hex,
    generate::{FORMATS, value_type},
    link::{
        self, Link, Outstanding, Quality, any_request, fresh_within, params, set, transfers_limit,
    },
    rng::{Random, Rng},
    text::{
        LINK_WORDS, argument_text, attribute_changes, discovered, object_links, register, update,
    },
};

pub const TARGET: Target = Target {
    name: "server",
    run,
    cases: 8_000,
    reaches: &[
        "registered",
        "updated",
        "deregistered",
        "expired",
        "forgotten and new",
        "sent",
        "cancelled",
        "nodes",
        "links",
        "instances",
        "refused",
        "unreadable",
        "timed out",
        "slept too long",
        "requests at the limit",
        "other ends",
        "fell asleep",
        "awoke",
        "sent to one asleep",
        "observed",
        "not observed",
        "observed together",
        "notified",
        "unreadable notifications",
        "observations ended",
        "observed again",
        "observations stopped",
        "values sent",
        "asked to show that it is new",
        "as many outstanding as may be",
        "another registration at an address",
        "timeouts",
    ],
};

/// How many devices there are.
const DEVICES: usize = 6;
/// So many addresses that the server never has to forget one, as fewer than that send it something
/// then.
const REMEMBERED: usize = 500;
/// What stands for the server where a device has its address.
const SERVER: usize = usize::MAX;

struct Device {
    transfers: Transfers,
    /// The last segment of the location of its registration, as far as it knows.
    location: Option<Vec<u8>>,
    /// What it was asked and has not answered.
    asked: Vec<Packet>,
    /// The tokens of the requests it sent.
    sent: Vec<Vec<u8>>,
    /// The requests that observe it, with the number and the message ID of the last notification.
    watched: Vec<(Packet, u32, Option<u16>)>,
    /// The last large value it notified of, and the path of that.
    large: Option<(Vec<Vec<u8>>, Packet)>,
}

/// The most memory held when all is done: what is empty, but keeps its room.
const LEFT: usize = 64 * 1024;

struct Sim {
    server: Server<usize, Random, AnyNameFromAnywhere>,
    config: Config,
    devices: Vec<Device>,
    link: Link,
    /// The requests that the server sent, by where.
    outstanding: [Outstanding; DEVICES],
    /// The registration that each address has.
    current: [Option<RegistrationId>; DEVICES],
    now: Duration,
    tokens: u64,
    /// The requests of the server that have not ended, and the endpoint each is for. It keeps them
    /// when it registers again.
    open: BTreeMap<RequestId, String>,
    /// The observations that have not ended, and whether they have begun.
    observed: BTreeMap<ObservationId, bool>,
    /// Those of several paths that were asked for.
    together: BTreeSet<ObservationId>,
    /// The endpoint of each.
    observed_of: BTreeMap<ObservationId, String>,
    started: usize,
}

fn run(case: &mut Case) {
    let started = memory();
    let rng = &mut case.rng;
    let mut config = Config::default();
    config.transfers = params(rng);
    config.max_registrations = 1 + rng.below(8);
    config.max_unregistered_addresses = rng.pick(&[0, 1, 2, 5, REMEMBERED]);
    config.max_values = rng.pick(&[20, 100]);
    config.max_objects_size = rng.pick(&[100, 2048]);
    config.max_requests = 1 + rng.below(6);
    config.max_observations = 1 + rng.below(4);
    config.max_all_observations = 1 + rng.below(12);
    config.awake_time = Duration::from_secs(rng.pick(&[5, 93]));
    config.grace = Duration::from_secs(rng.pick(&[0, 93]));
    config.fresh_within = fresh_within(rng);
    let mut server = Server::with_access(config.clone(), rng.source(), AnyNameFromAnywhere);
    server.set_model(value_type);
    let quality = rng.pick(&[
        Quality::Good,
        Quality::Poor,
        Quality::Hostile,
        Quality::Hostile,
    ]);
    let steps = rng.pick(&[100, 300, 300, 1500]);
    let mut sim = Sim {
        server,
        config: config.clone(),
        devices: (0..DEVICES)
            .map(|_| Device::new(params(rng), rng))
            .collect(),
        link: Link::new(quality),
        outstanding: Default::default(),
        current: Default::default(),
        now: link::start(rng),
        tokens: 0,
        open: BTreeMap::new(),
        observed: BTreeMap::new(),
        together: BTreeSet::new(),
        observed_of: BTreeMap::new(),
        started,
    };
    case.note(|| format!("{quality:?} {config:?}"));
    for _ in 0..steps {
        sim.step(case);
    }
    sim.finish(case);
}

impl Device {
    fn new(params: Params, rng: &mut Rng) -> Self {
        Self {
            transfers: Transfers::new(params, rng.next() as u32),
            location: None,
            asked: Vec::new(),
            sent: Vec::new(),
            watched: Vec::new(),
            large: None,
        }
    }
}

impl Sim {
    fn step(&mut self, case: &mut Case) {
        let rng = &mut case.rng;
        match rng.below(20) {
            0..4 => self.speak(case),
            4..7 => self.send(case),
            7..9 => self.answer(case),
            9..11 => {
                let devices = self
                    .devices
                    .iter()
                    .map(|device| device.transfers.poll_timeout());
                let due = devices.chain([self.server.poll_timeout()]).flatten().min();
                self.now = link::pass(rng, self.now, due);
            }
            11 if rng.percent(20) => {
                // From somewhere else, by chance a flood of addresses that are made up.
                for _ in 0..rng.pick(&[1, 1, 1, 1, 300]) {
                    let others = match self.config.max_unregistered_addresses {
                        REMEMBERED => 400,
                        _ => 10_000,
                    };
                    let from = 100 + case.rng.below(others);
                    let mut request = any_request(&mut case.rng);
                    if case.rng.percent(50) {
                        // The first block of many.
                        request.set_option(CoapOption::Block1, [vec![0x0E]].into());
                        request.payload = vec![1; 1024];
                    }
                    if let Ok(datagram) = request.to_bytes() {
                        self.receive(case, from, SERVER, &datagram);
                    }
                }
                case.count("forgotten and new");
            }
            12 if rng.percent(20) => {
                let registrations = self.registrations();
                if !registrations.is_empty() {
                    let id = rng.pick(&registrations);
                    assert!(self.server.remove(&id, self.now).is_some());
                }
            }
            13 if rng.percent(20) => {
                let open: Vec<_> = self.open.keys().copied().collect();
                if !open.is_empty() {
                    let id = rng.pick(&open);
                    self.open.remove(&id);
                    self.server.cancel(id);
                    case.count("cancelled");
                }
            }
            14 if rng.percent(50) => self.observe(case),
            15 if rng.percent(15) => {
                let observed: Vec<_> = self.observed.keys().copied().collect();
                if !observed.is_empty() {
                    let id = rng.pick(&observed);
                    self.observed.remove(&id);
                    self.server.stop_observing(id);
                    case.count("observations stopped");
                }
            }
            16 => self.notify(case),
            17 if rng.percent(50) => self.send_values(case),
            _ => {
                for _ in 0..4 {
                    self.deliver(case);
                    self.settle(case);
                }
            }
        }
        self.settle(case);
    }

    fn registrations(&self) -> Vec<RegistrationId> {
        let mut ids: Vec<_> = self.server.registrations().map(|known| known.id).collect();
        ids.sort();
        ids
    }

    fn deliver(&mut self, case: &mut Case) -> bool {
        // The address of both ends is in one number.
        let Some((way, datagram)) = self.link.arrive(&mut case.rng) else {
            return false;
        };
        let (device, up) = (way / 2, way % 2 == 1);
        // It may come from another address, as behind a NAT.
        let elsewhere = self.link.quality == Quality::Hostile && case.rng.percent(5);
        let device = if elsewhere {
            case.rng.below(DEVICES)
        } else {
            device
        };
        match up {
            true => self.receive(case, device, SERVER, &datagram),
            false => self.receive(case, SERVER, device, &datagram),
        }
        true
    }

    fn receive(&mut self, case: &mut Case, from: usize, to: usize, datagram: &[u8]) {
        case.note(|| {
            let name = |end| {
                if end == SERVER {
                    "server".to_owned()
                } else {
                    format!("{end}")
                }
            };
            format!(
                "{} to {}: {} at {:?}",
                name(from),
                name(to),
                hex(datagram),
                self.now
            )
        });
        if to == SERVER {
            if let Some(outstanding) = self.outstanding.get_mut(from) {
                outstanding.received(datagram);
            }
            let limit = link::receive_limit(&self.config.transfers, datagram.len())
                + 2 * self.config.max_values * size_of::<ObjectLink>()
                // The list of the addresses grows.
                + 32 * self.config.max_unregistered_addresses.min(REMEMBERED);
            let (server, now) = (&mut self.server, self.now);
            case.within("memory to receive", limit, || {
                server.receive(from, datagram, now);
            });
            note_registrations(case, server, &mut self.outstanding, &mut self.current);
        } else {
            self.devices[to].transfers.receive(datagram, self.now);
        }
    }

    /// A device sends a request.
    fn speak(&mut self, case: &mut Case) {
        let rng = &mut case.rng;
        let at = rng.below(DEVICES);
        let mut request = Packet::new();
        request.header.code = MessageClass::Request(RequestType::Post);
        request.add_option(CoapOption::UriPath, "rd".into());
        // Mostly one of its own, by chance one of another device or none there is.
        let of = if rng.percent(90) {
            at
        } else {
            rng.below(DEVICES)
        };
        let location = match &self.devices[of].location {
            Some(location) if rng.percent(95) => location.clone(),
            _ => rng.bytes(20),
        };
        let mut objects = object_links(rng).to_string();
        if rng.percent(10) {
            objects = rng.mutate_text(&objects, LINK_WORDS);
        }
        let known = self.devices[at].location.is_some();
        match rng.below(12) {
            action if action == 0 || action < 9 && !known => {
                let mut parameters = register(rng);
                if rng.percent(90) {
                    parameters.endpoint = Some(format!("device-{at}"));
                }
                // One that cannot be written is sent as far as it was.
                let _ = parameters.write(&mut request);
                request.payload = objects.into_bytes();
            }
            1..9 => {
                request.add_option(CoapOption::UriPath, location);
                let version = rng.pick(&[ProtocolVersion::V1_0, ProtocolVersion::V1_1]);
                let _ = update(rng).write(&mut request, version);
                if rng.percent(40) {
                    request.payload = objects.into_bytes();
                }
            }
            9 => {
                request.header.code = MessageClass::Request(RequestType::Delete);
                request.add_option(CoapOption::UriPath, location);
            }
            _ => request = any_request(rng),
        }
        if !request.payload.is_empty() && rng.percent(95) {
            request.set_content_format(ContentFormat::ApplicationLinkFormat);
        }
        if rng.percent(10) {
            request.header.set_type(MessageType::NonConfirmable);
        }
        self.tell(at, request);
    }

    fn tell(&mut self, at: usize, mut request: Packet) {
        self.tokens += 1;
        request.set_token(self.tokens.to_be_bytes().to_vec());
        let device = &mut self.devices[at];
        device.sent.push(request.get_token().to_vec());
        if device.transfers.send(request).is_err() {
            // Too many wait: the device gives up on all of them.
            for token in device.sent.drain(..) {
                device.transfers.forget(&token);
            }
        }
    }

    /// The application sends a request to a device.
    fn send(&mut self, case: &mut Case) {
        let rng = &mut case.rng;
        let registrations = self.registrations();
        if registrations.is_empty() {
            return;
        }
        let device = rng.pick(&registrations);
        let path = rng.path();
        let instance = Path::Instance(rng.id(), rng.id());
        let mut request = match rng.below(16) {
            0..4 => Request::read(path),
            4 | 5 => Request::discover(path),
            6 => Request::write(path, rng.nodes(path, 4)),
            7 => Request::partial_update(instance, rng.nodes(instance, 4)),
            8 => Request::write_attributes(path, attribute_changes(rng)),
            9 | 10 => Request::execute(rng.below_path(instance, 3), argument_text(rng)),
            11 => {
                let object = rng.id();
                Request::create(object, rng.nodes(Path::Object(object), 4))
            }
            12 => {
                let object = rng.id();
                Request::create_unnumbered(object, rng.nodes(Path::Instance(object, 0), 4))
            }
            13 | 14 => Request::read_composite(several(rng)),
            _ => Request::delete(instance),
        };
        if rng.percent(30) {
            request = request.with_format(rng.pick(&FORMATS));
        }
        if rng.percent(20) {
            request = request.with_timeout(rng.millis(30_000));
        }
        if let Ok(id) = self.server.send(&device, &request, self.now) {
            case.count("sent");
            let registration = self.server.by_id(&device).expect("it is registered");
            if registration.is_asleep() {
                case.count("sent to one asleep");
            }
            case.note(|| format!("{id:?} to {device}: {request:?}"));
            let endpoint = endpoint_of(registration);
            let known = self.open.insert(id, endpoint.clone());
            assert!(known.is_none(), "{id:?} is there twice");
            let open = self.open.values().filter(|of| **of == endpoint).count();
            assert!(
                open <= self.config.max_requests,
                "{open} requests to {endpoint}"
            );
            if open == self.config.max_requests {
                case.count("requests at the limit");
            }
        }
    }

    fn observe(&mut self, case: &mut Case) {
        let rng = &mut case.rng;
        let registrations = self.registrations();
        if registrations.is_empty() {
            return;
        }
        let device = rng.pick(&registrations);
        let is_composite = rng.percent(30);
        let mut what = match is_composite {
            true => Observe::composite(several(rng)),
            false => Observe::new(rng.path()),
        };
        if rng.percent(30) {
            what = what.with_format(rng.pick(&FORMATS));
        }
        if rng.percent(20) {
            what = what.with_timeout(rng.millis(30_000));
        }
        match self.server.observe(&device, &what, self.now) {
            Ok(id) => {
                case.note(|| format!("{id:?} of {device}: {what:?}"));
                let known = self.observed.insert(id, false);
                assert!(known.is_none(), "{id:?} is there twice");
                if is_composite {
                    self.together.insert(id);
                }
                let registration = self.server.by_id(&device).expect("it is registered");
                self.observed_of.insert(id, endpoint_of(registration));
            }
            Err(RequestError::AlreadyObserved(id) | RequestError::CompositeObserved(id)) => {
                assert!(self.observed.contains_key(&id), "{id:?} has ended");
            }
            Err(_) => {}
        }
    }

    /// A device sends a new value of what is observed, mostly as it should.
    fn notify(&mut self, case: &mut Case) {
        let rng = &mut case.rng;
        let is_watched = |device: &&mut Device| !device.watched.is_empty();
        let mut devices: Vec<_> = self.devices.iter_mut().filter(is_watched).collect();
        if devices.is_empty() {
            return;
        }
        let device = devices.swap_remove(rng.below(devices.len()));
        let at = rng.below(device.watched.len());
        let (request, number, id) = &mut device.watched[at];
        let mut notification = respond(rng, request);
        notification.set_token(request.get_token().to_vec());
        *number += 1;
        if rng.percent(95) {
            observe::set_sequence(&mut notification, *number);
        }
        if rng.percent(50) {
            notification.header.set_type(MessageType::NonConfirmable);
        }
        if notification.payload.len() > 1024 {
            let mut whole = notification.clone();
            whole.clear_option(CoapOption::Observe);
            device.large = Some((segments(request), whole));
            link::first_block(&mut notification);
        }
        // It fails when too many wait, as if it were lost.
        if let Ok(sent) = device.transfers.send(notification) {
            *id = Some(sent);
        }
    }

    /// A device sends values by itself.
    fn send_values(&mut self, case: &mut Case) {
        let rng = &mut case.rng;
        let at = rng.below(DEVICES);
        let registration = self.server.by_address(&at);
        let instances = registration.map(|registration| {
            let ids = registration.objects.objects.iter().map(|link| link.id);
            let paths = ids.filter_map(|id| match id {
                ObjectId::Instance(object, instance) => Some(Path::Instance(object, instance)),
                ObjectId::Object(_) => None,
            });
            paths.collect::<Vec<_>>()
        });
        let instances = instances.unwrap_or_default();
        let base = if instances.is_empty() || rng.percent(10) {
            rng.path()
        } else {
            rng.pick(&instances)
        };
        let format = if rng.percent(95) {
            rng.pick(&[DataFormat::SenmlJson, DataFormat::SenmlCbor])
        } else {
            rng.pick(&FORMATS)
        };
        let limit = rng.pick(&[1, 4, 40]);
        let nodes = rng.nodes(base, limit);
        let root = registration.and_then(|registration| registration.objects.alternate_path());
        let Ok(payload) = format.encode(Path::Root, root, &nodes) else {
            return;
        };
        let mut request = Packet::new();
        request.header.code = MessageClass::Request(RequestType::Post);
        request.add_option(CoapOption::UriPath, "dp".into());
        set(
            &mut request,
            CoapOption::ContentFormat,
            format.content_format(),
        );
        request.payload = payload;
        if rng.percent(3) {
            request.payload = rng.repeated(format, base, 6000);
        }
        if rng.percent(10) {
            rng.mutate(&mut request.payload, &[]);
        }
        self.tell(at, request);
    }

    /// A device answers a request, mostly as it should.
    fn answer(&mut self, case: &mut Case) {
        let rng = &mut case.rng;
        let busy = |device: &&mut Device| !device.asked.is_empty();
        let mut busy: Vec<_> = self.devices.iter_mut().filter(busy).collect();
        if busy.is_empty() {
            return;
        }
        let device = busy.swap_remove(rng.below(busy.len()));
        let request = device.asked.remove(0);
        if rng.percent(5) {
            return device.transfers.acknowledge(&request);
        }
        let mut response = match &device.large {
            // Mostly the rest of a large notification is asked for.
            Some((path, whole)) if *path == segments(&request) && rng.percent(80) => whole.clone(),
            _ => respond(rng, &request),
        };
        match observe::action(&request) {
            Some(Action::Register) if rng.percent(90) => {
                observe::set_sequence(&mut response, 0);
                device.watched.push((request.clone(), 0, None));
                if device.watched.len() > 8 {
                    device.watched.remove(0);
                }
            }
            Some(Action::Deregister) => device
                .watched
                .retain(|(watched, ..)| watched.get_token() != request.get_token()),
            _ => {}
        }
        // It fails when the server takes no more, as if it were lost.
        let _ = device.transfers.respond(&request, response);
    }

    fn settle(&mut self, case: &mut Case) {
        let now = self.now;
        let link = &mut self.link;
        let (outstanding, current) = (&mut self.outstanding, &mut self.current);
        let nstart = self.config.transfers.exchange.nstart;
        // An address that the server had to forget is a new one.
        let remembers = self.config.max_unregistered_addresses == REMEMBERED;
        for (at, device) in self.devices.iter_mut().enumerate() {
            while let Some(event) = device.transfers.poll_event() {
                match event {
                    blockwise::Event::Request(request) => {
                        device.asked.push(request);
                        if device.asked.len() > 8 {
                            device.asked.remove(0);
                        }
                    }
                    blockwise::Event::Response(response) => {
                        let location = response.get_option(CoapOption::LocationPath);
                        if let Some(id) = location.and_then(|location| location.back()) {
                            device.location = Some(id.clone());
                        } else if response.header.code.to_string() == "4.04" {
                            device.location = None;
                        }
                    }
                    blockwise::Event::Rejected(id) | blockwise::Event::TimedOut(id) => {
                        device.watched.retain(|(.., sent)| *sent != Some(id));
                    }
                    _ => {}
                }
            }
            link::settle(
                case,
                &mut device.transfers,
                now,
                Transfers::poll_timeout,
                |transfers| transfers.handle_timeout(now),
                |case, transfers| {
                    while let Some(datagram) = transfers.poll_transmit(now) {
                        link.send(&mut case.rng, at * 2 + 1, datagram);
                    }
                },
            );
        }
        link::settle(
            case,
            &mut self.server,
            now,
            Server::poll_timeout,
            |server| server.handle_timeout(now),
            |case, server| {
                note_registrations(case, server, outstanding, current);
                while let Some((to, datagram)) = server.poll_transmit(now) {
                    link::count_challenge(case, &datagram);
                    if to < DEVICES {
                        let nstart = if remembers { nstart } else { usize::MAX };
                        outstanding[to].sent(case, &datagram, nstart, now);
                        link.send(&mut case.rng, to * 2, datagram);
                    }
                }
            },
        );
        while let Some(event) = self.server.poll_event() {
            self.event(case, event);
        }
        assert!(self.server.registrations().len() <= self.config.max_registrations);
        assert!(self.observed.len() <= self.config.max_all_observations);
        // The peers of the server, and the devices themselves.
        let peers =
            self.config.max_unregistered_addresses.max(1) + self.config.max_registrations + DEVICES;
        let observations =
            self.config.max_all_observations * self.config.transfers.max_response_body;
        let limit =
            peers * 40 * 1024 + 4 * transfers_limit(&self.config.transfers) + 2 * observations;
        case.check_memory("memory", memory().saturating_sub(self.started), limit);
    }

    /// Whether a device of this name was observed and had sent values.
    fn is_observed(&self, endpoint: &str) -> bool {
        let mut begun = self.observed.iter().filter(|(_, begun)| **begun);
        begun.any(|(id, _)| self.observed_of.get(id).is_some_and(|of| of == endpoint))
    }

    fn event(&mut self, case: &mut Case, event: Event<usize>) {
        case.note(|| format!("{event:?}"));
        let what = match event {
            Event::Registered { id, .. } => {
                let registration = self.server.by_id(&id);
                if registration.is_some_and(|known| self.is_observed(&endpoint_of(known))) {
                    case.count("observed again");
                }
                "registered"
            }
            Event::Updated(_) => "updated",
            Event::Deregistered(_) => "deregistered",
            Event::Expired(_) => "expired",
            Event::Answered { id, result, .. } => {
                assert!(self.open.remove(&id).is_some(), "{id:?} ends twice");
                match result {
                    Ok(answer) => match answer.content {
                        Content::Nodes(_) => "nodes",
                        Content::Links(_) => "links",
                        Content::Created(_) => "instances",
                        _ => "done",
                    },
                    Err(RequestError::Refused { .. }) => "refused",
                    Err(RequestError::Unreadable { .. }) => "unreadable",
                    Err(RequestError::TimedOut) => "timed out",
                    Err(RequestError::Asleep) => "slept too long",
                    Err(_) => "other ends",
                }
            }
            Event::Observed { id, result, .. } => {
                let begun = self.observed.get_mut(&id).expect("it has not ended");
                assert!(!*begun, "{id:?} begins twice");
                if result.is_ok() {
                    *begun = true;
                    if self.together.contains(&id) {
                        case.count("observed together");
                    }
                    "observed"
                } else {
                    self.observed.remove(&id);
                    "not observed"
                }
            }
            Event::Notified { id, result, .. } => {
                assert_eq!(
                    self.observed.get(&id),
                    Some(&true),
                    "{id:?} is not observed"
                );
                match result {
                    Ok(_) => "notified",
                    Err(_) => "unreadable notifications",
                }
            }
            Event::ObservationEnded { id, .. } => {
                assert_eq!(
                    self.observed.remove(&id),
                    Some(true),
                    "{id:?} is not observed"
                );
                "observations ended"
            }
            Event::Sent { .. } => "values sent",
            Event::Awoke(_) => "awoke",
            Event::FellAsleep(_) => "fell asleep",
            other => panic!("{other:?}"),
        };
        case.count(what);
    }

    /// Whatever came before, each request ends, all that is not registered is forgotten, and a
    /// new device registers and is read.
    fn finish(&mut self, case: &mut Case) {
        case.note(|| "the network works from now on".to_owned());
        self.link.heal();
        for id in self.registrations() {
            self.server.remove(&id, self.now);
        }
        for device in &mut self.devices {
            device.asked.clear();
            device.watched.clear();
        }
        for _ in 0..40 {
            self.now += Duration::from_secs(100);
            self.settle(case);
            self.link.heal();
        }
        assert!(self.open.is_empty(), "{:?} have not ended", self.open);
        assert!(
            self.observed.is_empty(),
            "{:?} have not ended",
            self.observed
        );
        for id in self.registrations() {
            self.server.remove(&id, self.now);
        }
        self.now += Duration::from_secs(1000);
        self.settle(case);
        assert_eq!(self.server.poll_timeout(), None, "something is left");
        for device in &mut self.devices {
            *device = Device::new(self.config.transfers, &mut case.rng);
        }
        // One that waited for its turn until now is of a device that is gone.
        self.link.heal();
        let held = memory().saturating_sub(self.started);
        case.check_memory("memory left", held, LEFT);

        let mut request = Packet::new();
        request.header.code = MessageClass::Request(RequestType::Post);
        request.add_option(CoapOption::UriPath, "rd".into());
        Register::new("new", 300)
            .write(&mut request)
            .expect("valid parameters");
        request.payload = "</3/0>".into();
        self.tell(0, request);
        self.exchange(case);
        let id = self
            .server
            .by_endpoint("new")
            .expect("it cannot register")
            .id;

        let read = Request::read(Path::Resource(3, 0, 0));
        let read = self
            .server
            .send(&id, &read, self.now)
            .expect("there is room");
        self.open.insert(read, "new".to_owned());
        self.exchange(case);
        let request = self.devices[0]
            .asked
            .pop()
            .expect("the request does not arrive");
        let mut response = Packet::new();
        response.header.code = MessageClass::Response(ResponseType::Content);
        set(&mut response, CoapOption::ContentFormat, 0);
        response.payload = "a device".into();
        let sent = self.devices[0].transfers.respond(&request, response);
        sent.expect("there is room");
        let before = case.counted("nodes");
        self.exchange(case);
        assert_eq!(
            case.counted("nodes"),
            before + 1,
            "the answer does not arrive"
        );
        self.finish_observed(case, &id);
    }

    /// The device is observed, and notifies.
    fn finish_observed(&mut self, case: &mut Case, id: &RegistrationId) {
        let what = Path::Resource(3, 0, 0).into();
        let observed = self.server.observe(id, &what, self.now);
        self.observed
            .insert(observed.expect("there is room"), false);
        self.exchange(case);
        let request = self.devices[0].asked.pop();
        let request = request.expect("the request does not arrive");
        let before = case.counted("notified");
        for number in 0..2 {
            let mut response = Packet::new();
            response.header.code = MessageClass::Response(ResponseType::Content);
            set(&mut response, CoapOption::ContentFormat, 0);
            observe::set_sequence(&mut response, number);
            response.payload = "a device".into();
            let transfers = &mut self.devices[0].transfers;
            let sent = if number == 0 {
                transfers.respond(&request, response)
            } else {
                response.set_token(request.get_token().to_vec());
                transfers.send(response).map(Some)
            };
            sent.expect("there is room");
            self.exchange(case);
        }
        assert_eq!(
            case.counted("notified"),
            before + 1,
            "the notification does not arrive"
        );
    }

    /// Passes datagrams until there are none.
    fn exchange(&mut self, case: &mut Case) {
        for _ in 0..1000 {
            self.settle(case);
            if !self.deliver(case) {
                return;
            }
        }
        panic!("the messages do not end");
    }
}

/// Sees which registration each address has now. What the server sent to the last is over.
fn note_registrations(
    case: &mut Case,
    server: &Server<usize, Random, AnyNameFromAnywhere>,
    outstanding: &mut [Outstanding],
    current: &mut [Option<RegistrationId>],
) {
    for (at, (outstanding, current)) in outstanding.iter_mut().zip(current).enumerate() {
        let id = server.by_address(&at).map(|registration| &registration.id);
        if current.as_ref() != id {
            if current.is_some() && id.is_some() {
                case.count("another registration at an address");
            }
            *current = id.cloned();
            outstanding.end_registration();
        }
    }
}

fn endpoint_of(registration: &Registration<usize>) -> String {
    registration.parameters.endpoint.clone().unwrap_or_default()
}

/// The path of a request.
fn segments(request: &Packet) -> Vec<Vec<u8>> {
    let segments = request.get_option(CoapOption::UriPath);
    segments.into_iter().flatten().cloned().collect()
}

/// The paths of a composite operation.
fn several(rng: &mut Rng) -> Vec<Path> {
    (0..rng.below(4)).map(|_| rng.path()).collect()
}

/// What a device may answer.
fn respond(rng: &mut Rng, request: &Packet) -> Packet {
    let mut response = Packet::new();
    let segments = request.get_option(CoapOption::UriPath);
    let segments = segments.into_iter().flatten();
    let text = segments.map(|segment| core::str::from_utf8(segment).unwrap_or("?"));
    // One under an alternate path is not understood, and gets an answer about something else.
    let path = Path::from_segments(text).unwrap_or(Path::Instance(3, 0));
    let accept = request.get_first_option(CoapOption::Accept);
    let accept = accept.map(|bytes| {
        bytes
            .iter()
            .fold(0, |all, byte| all << 8 | u16::from(*byte))
    });
    response.header.code = MessageClass::Response(match request.header.code {
        MessageClass::Request(RequestType::Get | RequestType::Fetch) => ResponseType::Content,
        MessageClass::Request(RequestType::Delete) => ResponseType::Deleted,
        MessageClass::Request(RequestType::Post) if matches!(path, Path::Object(_)) => {
            if rng.percent(80) {
                for segment in [path.to_string()[1..].to_owned(), rng.id().to_string()] {
                    response.add_option(CoapOption::LocationPath, segment.into());
                }
            }
            ResponseType::Created
        }
        _ => ResponseType::Changed,
    });
    let is_composite = request.header.code == MessageClass::Request(RequestType::Fetch);
    if is_composite || request.header.code == MessageClass::Request(RequestType::Get) {
        if accept == Some(40) {
            set(&mut response, CoapOption::ContentFormat, 40);
            response.payload = discover::encode(&discovered(rng, path)).into_bytes();
        } else {
            let format = accept.and_then(DataFormat::from_content_format);
            let format = format.unwrap_or_else(|| rng.pick(&FORMATS));
            set(
                &mut response,
                CoapOption::ContentFormat,
                format.content_format(),
            );
            if rng.percent(3) {
                response.payload = rng.repeated(format, path, 6000);
                return response;
            }
            for _ in 0..8 {
                let limit = rng.pick(&[1, 4, 40]);
                if let Ok(payload) = format.encode(path, None, &rng.nodes(path, limit)) {
                    response.payload = payload;
                    break;
                }
            }
        }
    }
    if rng.percent(10) {
        rng.mutate(&mut response.payload, LINK_WORDS);
    }
    if rng.percent(10) {
        let codes = [65, 66, 67, 68, 69, 95, 128, 132, 134, 160, 163];
        response.header.code = MessageClass::from(rng.pick(&codes));
    }
    if rng.percent(5) {
        let option = CoapOption::from(rng.pick(&[4, 6, 8, 12, 14, 9, 252, 2049]));
        response.add_option(option, link::option_value(rng));
    }
    if rng.percent(5) {
        // To be asked again. Also when it was already, and with a value of any length.
        response.header.code = MessageClass::Response(ResponseType::Unauthorized);
        response.add_option(ECHO, rng.bytes(50));
    }
    response
}
