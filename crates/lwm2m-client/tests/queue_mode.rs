//! When a device may sleep, message by message (LwM2M Transport 1.1, section 6.5).

use std::{cell::Cell, time::Duration};

use lwm2m_client::{
    Client, Config, Contents, Definition, Error, Event, Failure, Object, Request, Resource, Sleep,
    Ticket,
    objects::{Device, Server},
};
use lwm2m_core::{
    coap::{CoapOption, MessageClass, MessageType, Packet, RequestType, ResponseType},
    data::{DataFormat, Node, ValueType},
    observe::{self, Action},
    path::Path,
    registration::{Register, Update},
    status::StatusCode,
};

const START: Duration = Duration::from_secs(1000);
/// `MAX_TRANSMIT_WAIT` (RFC 7252, section 4.8.2).
const AWAKE: Duration = Duration::from_secs(93);
const SHORT: Duration = Duration::from_secs(5);
/// An Update is sent this long after the last, with the lifetime of these tests.
const UPDATE: Duration = Duration::from_secs(3600 - 93);
const BATTERY: Path = Path::Resource(3, 0, 9);

/// Says later what it holds.
#[derive(Default)]
struct Slow(Vec<Ticket<Contents>>);

impl Object for Slow {
    fn definition(&self) -> Definition<'_> {
        const RESOURCES: &[Resource] = &[Resource::read(0, ValueType::Integer)];
        Definition::new(9, RESOURCES)
    }

    fn read(&mut self, _: u16, _: u16, request: &mut Request<Contents>) -> Result<Contents, Error> {
        self.0.push(request.later()?);
        Err(Error::Later)
    }

    fn delete(&mut self, _instance: u16, _request: &mut Request) -> Result<(), Error> {
        Err(Error::NotAllowed)
    }
}

/// A client, seen from its server.
struct Peer {
    client: Client<fn(&mut [u8])>,
    objects: (Server, Device, Slow),
    now: Duration,
    message_id: u16,
}

/// Not random, but different each time, and the same in every run of a test.
fn count(bytes: &mut [u8]) {
    std::thread_local!(static NEXT: Cell<u32> = const { Cell::new(1) });
    let next = NEXT.replace(NEXT.get() + 1).to_be_bytes();
    bytes[..4].copy_from_slice(&next);
}

fn seconds(seconds: u64) -> Duration {
    Duration::from_secs(seconds)
}

fn code(packet: &Packet) -> String {
    packet.header.get_code()
}

impl Peer {
    /// Registered in Queue Mode, at [`START`].
    fn new() -> Self {
        Self::with(true, 3600, Config::default())
    }

    /// The same, but it stays awake for a shorter time than the server may take to answer.
    fn in_a_hurry() -> Self {
        let mut config = Config::default();
        config.awake_time = SHORT;
        Self::with(true, 3600, config)
    }

    fn with(queue_mode: bool, lifetime: u32, config: Config) -> Self {
        let mut device = Device::default();
        device.battery_level = Some(80);
        let mut objects = (Server::new(1, lifetime), device, Slow::default());
        objects.0.accounts.get_mut(&0).unwrap().mute_send = Some(false);
        let mut parameters = Register::new("dev", 0);
        parameters.queue_mode = queue_mode;
        let random = count as fn(&mut [u8]);
        let client = Client::new(parameters, &mut objects, config, random).unwrap();
        let mut peer = Self {
            client,
            objects,
            now: START,
            message_id: 0,
        };
        assert_eq!(peer.sleep(), Some((Duration::ZERO, None)));
        peer.client.register(START);
        peer.register();
        peer
    }

    /// From when on it may sleep, and until when.
    fn sleep(&self) -> Option<(Duration, Option<Duration>)> {
        let sleep = self.client.may_sleep();
        sleep.map(|Sleep { from, until, .. }| (from, until))
    }

    /// Accepts the Register that is sent next.
    fn register(&mut self) {
        assert_eq!(self.sleep(), None);
        let register = self.only();
        assert_eq!(code(&register), "0.02");
        assert!(register.get_option(CoapOption::UriQuery).is_some());
        assert_eq!(self.sleep(), None);
        self.answer(&register, ResponseType::Created);
        assert_eq!(self.events(), [Event::Registered]);
    }

    /// Accepts the Update that is sent next.
    fn update(&mut self) {
        assert_eq!(self.sleep(), None);
        let update = self.only();
        assert_eq!(update.header.get_type(), MessageType::Confirmable);
        assert_eq!(self.sleep(), None);
        self.answer(&update, ResponseType::Changed);
        assert_eq!(self.events(), [Event::Updated]);
    }

    fn sent(&mut self) -> Vec<Packet> {
        std::iter::from_fn(|| self.client.poll_transmit(self.now))
            .map(|datagram| Packet::from_bytes(&datagram).unwrap())
            .collect()
    }

    fn only(&mut self) -> Packet {
        let mut sent = self.sent();
        assert_eq!(sent.len(), 1, "{sent:?}");
        sent.remove(0)
    }

    fn events(&mut self) -> Vec<Event> {
        std::iter::from_fn(|| self.client.poll_event()).collect()
    }

    fn receive(&mut self, packet: &Packet) {
        let datagram = packet.to_bytes().unwrap();
        (self.client).receive(&datagram, &mut self.objects, self.now);
    }

    /// Answers in the acknowledgement.
    fn answer(&mut self, request: &Packet, code: ResponseType) {
        let id = request.header.message_id;
        self.answer_in(MessageType::Acknowledgement, id, request, code);
    }

    fn answer_in(&mut self, kind: MessageType, id: u16, request: &Packet, code: ResponseType) {
        let mut response = Packet::new();
        response.header.set_type(kind);
        response.header.message_id = id;
        response.header.code = MessageClass::Response(code);
        response.set_token(request.get_token().to_vec());
        if code == ResponseType::Created {
            response.add_option(CoapOption::LocationPath, b"rd".to_vec());
        }
        self.receive(&response);
    }

    fn acknowledge(&mut self, message: &Packet) {
        let mut packet = Packet::new();
        packet.header.set_type(MessageType::Acknowledgement);
        packet.header.code = MessageClass::Empty;
        packet.header.message_id = message.header.message_id;
        self.receive(&packet);
    }

    /// Has the server send a request.
    fn ask(&mut self, method: RequestType, path: &str, change: impl FnOnce(&mut Packet)) {
        let mut request = Packet::new();
        self.message_id += 1;
        request.header.message_id = self.message_id;
        request.header.code = MessageClass::Request(method);
        request.set_token(vec![1]);
        for segment in path.split('/') {
            request.add_option(CoapOption::UriPath, segment.into());
        }
        change(&mut request);
        self.receive(&request);
    }

    /// Observes the battery, with these attributes.
    fn observe(&mut self, attributes: &str) {
        self.ask(RequestType::Put, "3/0/9", |request| {
            for attribute in attributes.split('&') {
                request.add_option(CoapOption::UriQuery, attribute.into());
            }
        });
        assert_eq!(code(&self.only()), "2.04");
        self.ask(RequestType::Get, "3/0/9", |request| {
            observe::set_action(request, Action::Register);
        });
        assert_eq!(code(&self.only()), "2.05");
        assert_eq!(self.events(), [Event::Observed(BATTERY)]);
    }

    fn set_battery(&mut self, level: u8) {
        self.objects.1.battery_level = Some(level);
        (self.client).values_changed(BATTERY, &mut self.objects, self.now);
    }

    /// Lets the device sleep as long as it may. Nothing is received, and nobody looks at the time.
    fn sleep_through(&mut self) {
        let (from, until) = self.sleep().expect("it may sleep");
        self.now = from;
        assert_eq!(self.sent(), []);
        self.now = until.expect("it has to wake");
        (self.client).handle_timeout(&mut self.objects, self.now);
    }
}

#[test]
fn it_may_sleep_some_time_after_the_last_message_until_the_next_update() {
    let mut peer = Peer::new();
    assert_eq!(peer.sleep(), Some((START + AWAKE, Some(START + UPDATE))));

    // Each message from the server, and the answer to it, has it stay awake.
    peer.now += seconds(50);
    peer.ask(RequestType::Get, "3/0/9", |_| {});
    assert_eq!(peer.sleep(), None);
    peer.only();
    let from = START + seconds(50) + AWAKE;
    assert_eq!(peer.sleep(), Some((from, Some(START + UPDATE))));

    for _ in 0..3 {
        peer.sleep_through();
        peer.now += seconds(1);
        peer.update();
        // From when the Update was sent.
        let from = peer.now + AWAKE;
        assert_eq!(peer.sleep(), Some((from, Some(peer.now + UPDATE))));
    }
}

#[test]
fn it_stays_awake_until_the_server_has_answered() {
    let mut peer = Peer::in_a_hurry();
    peer.sleep_through();
    let first = peer.only();
    // The first is lost.
    peer.now = peer.client.poll_timeout().unwrap();
    (peer.client).handle_timeout(&mut peer.objects, peer.now);
    assert_eq!(peer.sleep(), None);
    assert_eq!(peer.only().header.message_id, first.header.message_id);
    // The answer comes later than its acknowledgement.
    peer.acknowledge(&first);
    assert_eq!(peer.sleep(), None);
    peer.now += seconds(5);
    peer.answer_in(
        MessageType::NonConfirmable,
        7,
        &first,
        ResponseType::Changed,
    );
    assert_eq!(peer.sleep().unwrap().0, peer.now + SHORT);
}

#[test]
fn it_wakes_to_notify() {
    let mut peer = Peer::new();
    peer.observe("pmin=200&pmax=1000");
    let pmax = START + seconds(1000);
    assert_eq!(peer.sleep(), Some((START + AWAKE, Some(pmax))));

    // A change waits for `pmin`.
    peer.set_battery(70);
    let pmin = START + seconds(200);
    assert_eq!(peer.sleep(), Some((START + AWAKE, Some(pmin))));
    peer.sleep_through();
    // The notification has the value of when it is sent.
    peer.set_battery(69);
    peer.now += seconds(1);
    peer.update();
    let notification = peer.only();
    assert_eq!(notification.payload, b"69");
    let pmin = peer.now;
    assert_eq!(peer.sleep(), None);
    peer.now += seconds(1);
    peer.acknowledge(&notification);
    let pmax = pmin + seconds(1000);
    assert_eq!(peer.sleep(), Some((peer.now + AWAKE, Some(pmax))));

    peer.events();
    peer.sleep_through();
    peer.update();
    assert_eq!(peer.only().payload, b"69");
}

#[test]
fn it_sends_an_update_before_its_first_notification_or_send_after_it_was_away() {
    let mut peer = Peer::new();
    peer.observe("pmin=0");
    let values = [Node::new(BATTERY, 80.into())];
    let send = |peer: &mut Peer| {
        let (objects, now) = (&mut peer.objects, peer.now);
        (peer.client).send_values(&values, DataFormat::SenmlCbor, objects, now)
    };

    // While it is awake there is only the notification, or the Send.
    peer.now += AWAKE - seconds(1);
    peer.set_battery(70);
    let notification = peer.only();
    assert_eq!(notification.payload, b"70");
    peer.acknowledge(&notification);
    peer.events();
    peer.now += AWAKE - seconds(1);
    assert_eq!(send(&mut peer), Ok(()));
    let sent = peer.only();
    assert_eq!(code(&sent), "0.02");
    peer.answer(&sent, ResponseType::Changed);
    assert_eq!(peer.events(), [Event::Sent]);

    peer.now += AWAKE;
    // What has not changed is not sent, and needs no Update.
    peer.set_battery(70);
    assert_eq!(peer.sent(), []);
    peer.set_battery(60);
    peer.update();
    let notification = peer.only();
    assert_eq!(notification.payload, b"60");
    peer.acknowledge(&notification);
    peer.events();

    peer.now += AWAKE;
    assert_eq!(send(&mut peer), Ok(()));
    peer.update();
    let sent = peer.only();
    assert!(!sent.payload.is_empty());
    peer.answer(&sent, ResponseType::Changed);
    assert_eq!(peer.events(), [Event::Sent]);

    // One that is due anyway, or that the application asks for, is the only one.
    peer.now += UPDATE;
    peer.set_battery(50);
    peer.update();
    peer.now += seconds(1);
    let notification = peer.only();
    assert_eq!(notification.payload, b"50");
    peer.acknowledge(&notification);
    peer.events();
    peer.now += AWAKE;
    peer.client.update(peer.now);
    assert_eq!(send(&mut peer), Ok(()));
    peer.update();
    let sent = peer.only();
    peer.answer(&sent, ResponseType::Changed);
    assert_eq!(peer.events(), [Event::Sent]);
    assert_eq!(peer.sent(), []);
}

#[test]
fn it_registers_again_when_the_update_after_it_was_away_is_refused() {
    let mut peer = Peer::new();
    peer.observe("pmin=0");
    peer.now += AWAKE;
    peer.set_battery(70);
    let update = peer.only();
    peer.answer(&update, ResponseType::NotFound);
    let lost = peer.events();
    let [Event::RegistrationLost(Failure::Refused { code, .. })] = lost[..] else {
        panic!("{lost:?}");
    };
    assert_eq!(code, StatusCode::NOT_FOUND);
    peer.register();
    assert_eq!(peer.sent(), []);
}

#[test]
fn an_observation_that_ends_after_it_was_away_ends_after_an_update() {
    let mut peer = Peer::new();
    peer.observe("pmin=0");
    peer.now += AWAKE;
    peer.objects.1.battery_level = None;
    (peer.client).values_changed(BATTERY, &mut peer.objects, peer.now);
    let update = peer.only();
    assert_eq!(code(&update), "0.02");
    peer.answer(&update, ResponseType::Changed);
    let last = peer.only();
    assert_eq!(code(&last), "4.04");
}

#[test]
fn a_device_that_is_not_in_queue_mode_notifies_without_an_update() {
    let mut peer = Peer::with(false, 3600, Config::default());
    peer.observe("pmin=0");
    peer.now += AWAKE;
    peer.set_battery(70);
    assert_eq!(peer.only().payload, b"70");
}

#[test]
fn it_stays_awake_while_an_object_or_a_send_is_not_done() {
    let mut peer = Peer::in_a_hurry();
    let sleep = peer.sleep();
    peer.ask(RequestType::Get, "9/0/0", |_| {});
    // The acknowledgement, as the answer comes later.
    peer.only();
    assert_eq!(peer.sleep(), None);
    let ticket = peer.objects.2.0.pop().unwrap();
    (peer.client).answer(ticket, Ok(5.into()), &mut peer.objects, peer.now);
    let answer = peer.only();
    assert_eq!(peer.sleep(), None);
    peer.acknowledge(&answer);
    assert_eq!(peer.sleep(), sleep);

    // What is observed is read later too.
    peer.ask(RequestType::Get, "9/0/0", |request| {
        observe::set_action(request, Action::Register);
    });
    peer.only();
    let ticket = peer.objects.2.0.pop().unwrap();
    (peer.client).answer(ticket, Ok(5.into()), &mut peer.objects, peer.now);
    let answer = peer.only();
    peer.acknowledge(&answer);
    assert_eq!(peer.sleep(), sleep);
    let path = Path::Resource(9, 0, 0);
    (peer.client).values_changed(path, &mut peer.objects, peer.now);
    assert_eq!(peer.sleep(), None);
    let ticket = peer.objects.2.0.pop().unwrap();
    (peer.client).answer(ticket, Ok(5.into()), &mut peer.objects, peer.now);
    assert_eq!(peer.sleep(), sleep);

    let values = [Node::new(BATTERY, 80.into())];
    let sent =
        (peer.client).send_values(&values, DataFormat::SenmlCbor, &mut peer.objects, peer.now);
    assert_eq!(sent, Ok(()));
    let send = peer.only();
    peer.acknowledge(&send);
    assert_eq!(peer.sleep(), None);
    peer.answer_in(MessageType::NonConfirmable, 7, &send, ResponseType::Changed);
    assert_eq!(peer.sleep(), sleep);
}

#[test]
fn the_time_counts_from_an_answer_that_is_sent_later() {
    let mut peer = Peer::in_a_hurry();
    peer.ask(RequestType::Get, "9/0/0", |request| {
        request.header.set_type(MessageType::NonConfirmable);
    });
    assert_eq!(peer.sent(), []);
    peer.now += seconds(3);
    let ticket = peer.objects.2.0.pop().unwrap();
    (peer.client).answer(ticket, Ok(5.into()), &mut peer.objects, peer.now);
    // Nobody acknowledges it.
    let answer = peer.only();
    assert_eq!(answer.header.get_type(), MessageType::NonConfirmable);
    assert_eq!(peer.sleep().unwrap().0, peer.now + SHORT);
}

#[test]
fn an_update_that_is_asked_for_while_one_is_on_its_way_is_the_same() {
    let mut peer = Peer::new();
    peer.sleep_through();
    // The application wakes at that time too.
    peer.client.update(peer.now);
    peer.update();
    assert_eq!(peer.sent(), []);
    // One that has something new to say is sent after it.
    peer.client.update(peer.now);
    let update = peer.only();
    peer.objects.0.accounts.get_mut(&0).unwrap().lifetime = 600;
    (peer.client).objects_changed(&mut peer.objects, peer.now);
    peer.client.update(peer.now);
    peer.answer(&update, ResponseType::Changed);
    assert_eq!(peer.events(), [Event::Updated]);
    peer.update();
    assert_eq!(peer.sent(), []);
}

#[test]
fn it_never_sleeps_when_the_server_does_not_know_of_queue_mode() {
    let mut peer = Peer::with(false, 3600, Config::default());
    assert_eq!(peer.sleep(), None);
    let mut change = Update::default();
    change.queue_mode = Some(true);
    peer.client.change(&change, peer.now).unwrap();
    peer.update();
    assert_eq!(peer.sleep(), Some((START + AWAKE, Some(START + UPDATE))));
}

#[test]
fn it_never_sleeps_when_an_update_is_due_before_it_may() {
    for (lifetime, sleeps) in [(60, false), (180, false), (300, true)] {
        let peer = Peer::with(true, lifetime, Config::default());
        assert_eq!(peer.sleep().is_some(), sleeps, "{lifetime}");
    }
    let mut config = Config::default();
    config.awake_time = seconds(5);
    let peer = Peer::with(true, 60, config);
    let expected = (START + seconds(5), Some(START + seconds(30)));
    assert_eq!(peer.sleep(), Some(expected));
    // One without an end needs no Update.
    let peer = Peer::with(true, 0, Config::default());
    assert_eq!(peer.sleep(), Some((START + AWAKE, None)));
}

#[test]
fn it_registers_again_when_it_slept_for_longer_than_the_lifetime() {
    let mut peer = Peer::new();
    peer.observe("pmax=1000");
    peer.now += seconds(100_000);
    (peer.client).handle_timeout(&mut peer.objects, peer.now);
    assert_eq!(peer.events(), [Event::RegistrationLost(Failure::Expired)]);
    peer.register();
    let expected = (peer.now + AWAKE, Some(peer.now + UPDATE));
    assert_eq!(peer.sleep(), Some(expected));
}

#[test]
fn it_stays_awake_while_a_first_notification_waits_for_another() {
    let mut config = Config::default();
    config.confirm_every = seconds(3600);
    config.awake_time = Duration::ZERO;
    let mut peer = Peer::with(true, 3600, config);
    for path in ["3/0/9", "3/0/16"] {
        peer.ask(RequestType::Get, path, |request| {
            request.header.set_type(MessageType::NonConfirmable);
            request.set_token(path.into());
            observe::set_action(request, Action::Register);
        });
    }
    assert_eq!(peer.only().get_token(), b"3/0/9");
    assert_eq!(peer.sleep(), None);
    peer.now += seconds(3);
    (peer.client).handle_timeout(&mut peer.objects, peer.now);
    assert_eq!(peer.only().get_token(), b"3/0/16");
    assert!(peer.sleep().is_some());
}

#[test]
fn it_may_sleep_at_once_when_the_server_expects_nothing() {
    // The server refuses it, and disables itself. Queue Mode does not matter.
    let mut peer = Peer::with(false, 3600, Config::default());
    peer.client.register(peer.now);
    let register = peer.only();
    // The answer has a message of its own, which is acknowledged before it sleeps.
    let refused = ResponseType::ServiceUnavailable;
    peer.answer_in(MessageType::Confirmable, 7, &register, refused);
    assert_eq!(peer.sleep(), None);
    peer.only();
    let [Event::RegisterFailed { retry_at, .. }] = peer.events()[..] else {
        panic!("it is refused");
    };
    assert!(retry_at.is_some());
    assert_eq!(peer.sleep(), Some((peer.now, retry_at)));
    peer.sleep_through();
    peer.register();

    peer.objects.0.accounts.get_mut(&0).unwrap().disable_timeout = Some(500);
    peer.ask(RequestType::Post, "1/0/4", |_| {});
    assert_eq!(peer.sleep(), None);
    let sent = peer.sent();
    assert_eq!(sent.iter().map(code).collect::<Vec<_>>(), ["2.04", "0.04"]);
    peer.answer_in(MessageType::Confirmable, 8, &sent[1], ResponseType::Deleted);
    assert_eq!(peer.sleep(), None);
    peer.only();
    let until = peer.now + seconds(500);
    assert_eq!(peer.sleep(), Some((peer.now, Some(until))));
    peer.events();
    peer.sleep_through();
    peer.register();

    peer.client.deregister(peer.now);
    let deregister = peer.only();
    assert_eq!(peer.sleep(), None);
    peer.answer(&deregister, ResponseType::Deleted);
    assert_eq!(peer.sleep(), Some((peer.now, None)));
}
