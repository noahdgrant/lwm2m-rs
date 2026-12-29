//! A client and a server for many days, one of each, in the time of the test. What they keep must
//! not grow, and the message IDs of both come round (RFC 7252, section 4.4).
//!
//! It is one test, as the memory that is counted is that of the process.

mod common;

use std::{collections::BTreeMap, time::Duration};

use common::{START, TestServer, count, seconds, server};
use lwm2m_client::{
    Client, Config, Contents, Definition, Error, Event as ClientEvent, Object, Resource,
    objects::{Device, Server as ServerObject},
};
use lwm2m_core::{
    data::{DataFormat, Node, Value, ValueType},
    path::Path,
    registration::Register,
};
use lwm2m_server::{Content, Event, Observe, Request};
use peak_alloc::PeakAlloc;

#[global_allocator]
static MEMORY: PeakAlloc = PeakAlloc;

const ADDRESS: u16 = 1;
const VALUE: Path = Path::Resource(3300, 0, 0);
const DAY: u64 = 24 * 60 * 60;
/// How often there is something to do.
const STEP: u64 = 10;
/// With a message of each end in each step, both send more than 65536.
const DAYS: u64 = 8;
const LIFETIME: u32 = 300;
/// One datagram of so many is lost.
const LOST: u64 = 997;

struct Meter(f64);

impl Object for Meter {
    fn definition(&self) -> Definition<'_> {
        const RESOURCES: &[Resource] = &[Resource::read(0, ValueType::Float).mandatory()];
        Definition::new(3300, RESOURCES)
    }

    fn read(
        &mut self,
        _: u16,
        _: u16,
        _: &mut lwm2m_client::Request<Contents>,
    ) -> Result<Contents, Error> {
        Ok(self.0.into())
    }

    fn delete(
        &mut self,
        _instance: u16,
        _request: &mut lwm2m_client::Request,
    ) -> Result<(), Error> {
        Err(Error::NotAllowed)
    }
}

/// Both ends, and what happened to them.
struct Pair {
    client: Client<fn(&mut [u8])>,
    objects: (ServerObject, Device, Meter),
    server: TestServer,
    now: Duration,
    datagrams: u64,
    /// How often the message IDs of each end came round.
    rounds: [u32; 2],
    last_ids: [u16; 2],
    happened: BTreeMap<&'static str, u64>,
    /// The value the server was last told of, and the one it last read.
    notified: Option<f64>,
    read: Option<f64>,
}

fn number(content: &Content) -> f64 {
    match content {
        Content::Nodes(nodes) => match nodes.last() {
            Some(Node {
                value: Value::Float(number),
                ..
            }) => *number,
            Some(Node {
                value: Value::Integer(number),
                ..
            }) => *number as f64,
            other => panic!("{other:?}"),
        },
        other => panic!("{other:?}"),
    }
}

impl Pair {
    fn new() -> Self {
        let mut objects = (
            ServerObject::new(1, LIFETIME),
            Device::default(),
            Meter(0.0),
        );
        objects.0.accounts.get_mut(&0).unwrap().mute_send = Some(false);
        let random = count as fn(&mut [u8]);
        let parameters = Register::new("dev", LIFETIME);
        let client = Client::new(parameters, &mut objects, Config::default(), random);
        Self {
            client: client.unwrap(),
            objects,
            server: server(),
            now: START,
            datagrams: 0,
            rounds: [0; 2],
            last_ids: [0; 2],
            happened: BTreeMap::new(),
            notified: None,
            read: None,
        }
    }

    /// Whether a datagram arrives. `from` is the end that sent it.
    fn arrives(&mut self, from: usize, datagram: &[u8]) -> bool {
        // An acknowledgement or a reset has the ID of the message it is for.
        if datagram[0] >> 4 & 3 < 2 {
            let id = u16::from_be_bytes([datagram[2], datagram[3]]);
            self.rounds[from] += u32::from(self.last_ids[from] > 0xF000 && id < 0x1000);
            self.last_ids[from] = id;
        }
        self.datagrams += 1;
        !self.datagrams.is_multiple_of(LOST)
    }

    fn count(&mut self, what: &'static str) {
        *self.happened.entry(what).or_default() += 1;
    }

    fn of(&self, what: &str) -> u64 {
        self.happened.get(what).copied().unwrap_or(0)
    }

    /// Passes datagrams both ways until there are none, and takes what happened.
    fn exchange(&mut self) {
        loop {
            let mut idle = true;
            while let Some(datagram) = self.client.poll_transmit(self.now) {
                idle = false;
                if self.arrives(0, &datagram) {
                    self.server.receive(ADDRESS, &datagram, self.now);
                }
            }
            while let Some((_, datagram)) = self.server.poll_transmit(self.now) {
                idle = false;
                if self.arrives(1, &datagram) {
                    (self.client).receive(&datagram, &mut self.objects, self.now);
                }
            }
            if idle {
                break;
            }
        }
        while let Some(event) = self.client.poll_event() {
            match event {
                ClientEvent::Registered => self.count("registered"),
                ClientEvent::Updated => self.count("updated"),
                ClientEvent::Sent => self.count("sent"),
                ClientEvent::Notified { .. } | ClientEvent::Observed(_) => {}
                other => panic!("{other:?} after {:?}", self.now - START),
            }
        }
        while let Some(event) = self.server.poll_event() {
            match event {
                Event::Registered { .. } | Event::Updated(_) => {}
                Event::Sent { .. } => self.count("received"),
                Event::Observed { result, .. } | Event::Notified { result, .. } => {
                    self.notified = Some(number(&result.unwrap().content));
                }
                Event::Answered { result, .. } => {
                    self.read = Some(number(&result.unwrap().content));
                    self.count("answered");
                }
                other => panic!("{other:?} after {:?}", self.now - START),
            }
        }
    }

    /// Lets time go by, and does what is due when it is.
    fn pass(&mut self, time: Duration) {
        let end = self.now + time;
        self.exchange();
        loop {
            let due = [self.client.poll_timeout(), self.server.poll_timeout()];
            let Some(at) = due.into_iter().flatten().min().filter(|at| *at <= end) else {
                break;
            };
            self.now = self.now.max(at);
            self.client.handle_timeout(&mut self.objects, self.now);
            self.server.handle_timeout(self.now);
            self.exchange();
        }
        self.now = end;
    }
}

#[test]
fn a_registration_lasts_for_weeks_and_takes_no_more_memory() {
    let mut pair = Pair::new();
    pair.client.register(START);
    pair.pass(seconds(STEP));
    let device = pair.server.by_endpoint("dev").unwrap().id;
    let what = Observe::new(VALUE).with_format(DataFormat::SenmlCbor);
    pair.server.observe(&device, &what, pair.now).unwrap();
    pair.pass(seconds(STEP));

    // The most that was in use in each day.
    let mut most = Vec::new();
    for _ in 0..DAYS {
        MEMORY.reset_peak_usage();
        for step in 0..DAY / STEP {
            let value = pair.objects.2.0 + 1.0;
            pair.objects.2.0 = value;
            (pair.client).values_changed(VALUE, &mut pair.objects, pair.now);
            let read = Request::read(VALUE).with_format(DataFormat::SenmlCbor);
            pair.server.send(&device, &read, pair.now).unwrap();
            if step % 6 == 0 {
                let node = Node::new(VALUE, value.into());
                let format = DataFormat::SenmlCbor;
                (pair.client)
                    .send_values(&[node], format, &mut pair.objects, pair.now)
                    .unwrap();
            }
            pair.pass(seconds(STEP));
        }
        most.push(MEMORY.peak_usage());
    }
    // What was lost last has time to be sent again.
    pair.pass(seconds(100));

    let steps = DAYS * DAY / STEP;
    let value = Some(pair.objects.2.0);
    assert_eq!((pair.notified, pair.read), (value, value));
    assert_eq!(pair.of("answered"), steps);
    assert_eq!(
        (pair.of("sent"), pair.of("received")),
        (steps / 6, steps / 6)
    );
    assert_eq!(pair.of("registered"), 1);
    // One before every lifetime ends.
    let updates = DAYS * DAY / u64::from(LIFETIME);
    assert!(pair.of("updated") >= updates, "{:?}", pair.happened);
    assert!(pair.rounds.iter().all(|rounds| *rounds > 0));
    // Longer numbers take a little more. One byte kept of each message would be 70,000.
    assert!(most[7] < most[1] + 1000, "{most:?}");
}
