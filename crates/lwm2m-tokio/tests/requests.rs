//! Requests to devices and observations through the handle, with time that passes only when nothing else happens.

use std::{io, time::Duration};

use lwm2m_core::{
    coap::{CoapOption, MessageClass, MessageType, Packet, RequestType, ResponseType},
    data::{Node, Value, ValueType},
    observe::{self, Action},
    path::Path,
    registration::Register,
    status::StatusCode,
};
use lwm2m_server::{AnyNameFromAnywhere, Config, Event, ObservationEnd, Request, RequestError};
use lwm2m_tokio::{
    AccessNotChosen, NOTIFICATION_CAPACITY, Notification, Notifications, Server, ServerError,
    ServerTransport,
};
use tokio::{sync::mpsc, time::Instant};

const MANUFACTURER: Path = Path::Resource(3, 0, 0);
const MODEL: Path = Path::Resource(3, 0, 1);
const BATTERY: Path = Path::Resource(3, 0, 9);

struct Pipe {
    sent: mpsc::UnboundedSender<(u8, Packet)>,
    received: mpsc::UnboundedReceiver<(u8, Packet)>,
}

/// The other end, which has all devices.
struct Devices {
    sent: mpsc::UnboundedReceiver<(u8, Packet)>,
    received: mpsc::UnboundedSender<(u8, Packet)>,
    message_id: u16,
}

impl ServerTransport for Pipe {
    type Peer = u8;
    type Access = AccessNotChosen;

    async fn receive(&mut self, buffer: &mut [u8]) -> io::Result<(usize, u8)> {
        let Some((from, packet)) = self.received.recv().await else {
            return std::future::pending().await;
        };
        let datagram = packet.to_bytes().unwrap();
        buffer[..datagram.len()].copy_from_slice(&datagram);
        Ok((datagram.len(), from))
    }

    async fn send(&mut self, to: &u8, datagram: &[u8]) -> io::Result<()> {
        let packet = Packet::from_bytes(datagram).unwrap();
        let sent = self.sent.send((*to, packet));
        sent.map_err(|_| io::ErrorKind::ConnectionAborted.into())
    }
}

impl Devices {
    /// Registers the device at an address as `device-<address>`.
    async fn register(&mut self, address: u8) {
        self.register_in(false, address).await;
    }

    async fn register_in(&mut self, queue_mode: bool, address: u8) {
        let mut register = Packet::new();
        register.header.set_type(MessageType::Confirmable);
        register.header.code = MessageClass::Request(RequestType::Post);
        self.message_id += 1;
        register.header.message_id = self.message_id;
        register.add_option(CoapOption::UriPath, b"rd".to_vec());
        let mut parameters = Register::new(format!("device-{address}"), 0);
        parameters.queue_mode = queue_mode;
        parameters.write(&mut register).unwrap();
        register.payload = b"</3/0>".to_vec();
        self.received.send((address, register)).unwrap();
        let (to, created) = self.sent.recv().await.unwrap();
        assert_eq!((to, created.header.get_code().as_str()), (address, "2.01"));
    }

    /// The next request, and which device it is for.
    async fn asked(&mut self) -> (u8, Packet) {
        let (to, packet) = self.sent.recv().await.unwrap();
        assert!(matches!(packet.header.code, MessageClass::Request(_)));
        (to, packet)
    }

    fn answer(&self, from: u8, request: &Packet, code: ResponseType, payload: &str) {
        let mut answer = Packet::new();
        answer.header.set_type(MessageType::Acknowledgement);
        answer.header.code = MessageClass::Response(code);
        answer.header.message_id = request.header.message_id;
        answer.set_token(request.get_token().to_vec());
        if !payload.is_empty() {
            answer.add_option(CoapOption::ContentFormat, vec![]);
            answer.payload = payload.into();
        }
        self.received.send((from, answer)).unwrap();
    }

    /// Says that the device has a request, and that the answer is still to come.
    fn acknowledge(&self, from: u8, request: &Packet) {
        let mut answer = Packet::new();
        answer.header.set_type(MessageType::Acknowledgement);
        answer.header.code = MessageClass::Empty;
        answer.header.message_id = request.header.message_id;
        self.received.send((from, answer)).unwrap();
    }

    /// Sends a battery level to who observes it, and waits until it is acknowledged.
    async fn notify(&mut self, from: u8, request: &Packet, level: u8) {
        self.message_id += 1;
        let mut notification = battery(request, level);
        notification.header.set_type(MessageType::Confirmable);
        notification.header.message_id = self.message_id;
        self.received.send((from, notification)).unwrap();
        let (_, answer) = self.sent.recv().await.unwrap();
        assert_eq!(answer.header.get_type(), MessageType::Acknowledgement);
        assert_eq!(answer.header.message_id, self.message_id);
    }

    /// Has a battery observed, at 100. Also gives the request.
    async fn observed(&mut self, server: &Server<u8>) -> (Notifications, Packet) {
        let answer = async {
            let (to, asked) = self.asked().await;
            assert_eq!((to, uri(&asked).as_str()), (1, "3/0/9"));
            assert_eq!(observe::action(&asked), Some(Action::Register));
            self.answer_observed(&asked);
            asked
        };
        let (observed, asked) = tokio::join!(server.observe("device-1", BATTERY), answer);
        let (first, notifications) = observed.unwrap();
        assert_eq!(first, levels(100));
        (notifications, asked)
    }

    fn answer_observed(&self, request: &Packet) {
        let mut answer = battery(request, 100);
        answer.header.set_type(MessageType::Acknowledgement);
        answer.header.message_id = request.header.message_id;
        self.received.send((1, answer)).unwrap();
    }

    /// Waits until the device is told to stop, and answers that it has.
    async fn stopped(&mut self, observed: &Packet) {
        let (_, asked) = self.asked().await;
        assert_eq!(observe::action(&asked), Some(Action::Deregister));
        assert_eq!(asked.get_token(), observed.get_token());
        self.answer(1, &asked, ResponseType::Content, "100");
    }
}

/// The sequence number falls with the level.
fn battery(request: &Packet, level: u8) -> Packet {
    let mut packet = Packet::new();
    packet.header.code = MessageClass::Response(ResponseType::Content);
    packet.set_token(request.get_token().to_vec());
    observe::set_sequence(&mut packet, 100 - u32::from(level));
    packet.add_option(CoapOption::ContentFormat, vec![]);
    packet.payload = level.to_string().into();
    packet
}

fn levels(level: u8) -> Vec<Node> {
    vec![Node::new(BATTERY, Value::Integer(level.into()))]
}

/// The path, such as `3/0/1`.
fn uri(packet: &Packet) -> String {
    let segments = packet.get_option(CoapOption::UriPath).unwrap().iter();
    let segments: Vec<_> = segments.map(|s| str::from_utf8(s).unwrap()).collect();
    segments.join("/")
}

async fn start(devices: u8) -> (Server<u8>, Devices) {
    let (sent, from_server) = mpsc::unbounded_channel();
    let (to_server, received) = mpsc::unbounded_channel();
    let (server, driver) = Server::with_access(
        Pipe { sent, received },
        Config::default(),
        AnyNameFromAnywhere,
    );
    tokio::spawn(driver.run());
    let mut all = Devices {
        sent: from_server,
        received: to_server,
        message_id: 0,
    };
    for address in 1..=devices {
        all.register(address).await;
    }
    (server, all)
}

fn spawn_read(
    server: &Server<u8>,
    device: &str,
    path: Path,
) -> tokio::task::JoinHandle<Result<Vec<Node>, ServerError>> {
    let (server, device) = (server.clone(), device.to_owned());
    tokio::spawn(async move { server.read(device, path).await })
}

#[tokio::test(start_paused = true)]
async fn a_device_is_asked_by_its_name_or_by_its_registration() {
    let (server, mut devices) = start(1).await;
    let mut events = server.events().unwrap();
    let id = server.by_endpoint("device-1").await.unwrap().unwrap().id;
    let answer = async {
        for _ in 0..2 {
            let (to, asked) = devices.asked().await;
            assert_eq!((to, uri(&asked).as_str()), (1, "3/0/0"));
            devices.answer(1, &asked, ResponseType::Content, "Example");
        }
        let (_, asked) = devices.asked().await;
        assert_eq!(asked.payload, b"+01:00");
        devices.answer(1, &asked, ResponseType::MethodNotAllowed, "");
    };
    let ask = async {
        let expected = [Node::new(MANUFACTURER, Value::String("Example".into()))];
        let nodes = server.read("device-1", MANUFACTURER).await.unwrap();
        assert_eq!(nodes, expected);
        assert_eq!(server.read(id, MANUFACTURER).await.unwrap(), expected);
        let offset = Path::Resource(3, 0, 14);
        let nodes = [Node::new(offset, Value::String("+01:00".into()))];
        let refused = server.write(id, offset, nodes).await;
        assert!(matches!(
            refused,
            Err(ServerError::Request(RequestError::Refused { code, .. }))
                if code == StatusCode::METHOD_NOT_ALLOWED
        ));
    };
    tokio::join!(answer, ask);

    // The answers are only for who asked.
    server.remove(id).await.unwrap().unwrap();
    devices.register(1).await;
    let event = events.recv().await.unwrap();
    assert!(matches!(event, Event::Registered { .. }));
    let gone = server.read(id, MANUFACTURER).await;
    assert_eq!(gone, Err(RequestError::NotRegistered.into()));
    let unknown = server.read("nobody", MANUFACTURER).await;
    assert_eq!(unknown, Err(RequestError::NotRegistered.into()));
}

#[tokio::test(start_paused = true)]
async fn a_device_that_does_not_answer_holds_up_no_other_and_ends_in_time() {
    let (server, mut devices) = start(2).await;
    let started = Instant::now();
    let request = Request::read(MANUFACTURER).with_timeout(Duration::from_secs(5));
    let silent = tokio::spawn({
        let server = server.clone();
        async move { server.send("device-1", request).await }
    });
    assert_eq!(devices.asked().await.0, 1);
    let other = spawn_read(&server, "device-2", MANUFACTURER);
    let (to, asked) = devices.asked().await;
    assert_eq!(to, 2);
    devices.answer(2, &asked, ResponseType::Content, "x");
    assert_eq!(other.await.unwrap().unwrap().len(), 1);
    assert!(started.elapsed() < Duration::from_secs(1));

    let result = silent.await.unwrap();
    assert_eq!(result, Err(RequestError::TimedOut.into()));
    let elapsed = started.elapsed().as_secs_f64();
    assert!((5.0..5.1).contains(&elapsed), "{elapsed}");
}

#[tokio::test(start_paused = true)]
async fn a_dropped_future_forgets_its_request() {
    let (server, mut devices) = start(1).await;
    let started = Instant::now();
    let first = spawn_read(&server, "device-1", MANUFACTURER);
    let (_, asked) = devices.asked().await;
    // These wait for the first.
    let second = spawn_read(&server, "device-1", MODEL);
    let third = spawn_read(&server, "device-1", Path::Object(3));
    tokio::task::yield_now().await;
    second.abort();
    first.abort();
    assert!(second.await.unwrap_err().is_cancelled());

    // The third is sent once the device has the first, and the second never.
    devices.answer(1, &asked, ResponseType::Content, "late");
    let (_, next) = devices.asked().await;
    assert_eq!(uri(&next), "3");
    assert!(started.elapsed() < Duration::from_secs(1));
    devices.answer(1, &next, ResponseType::Content, "");
    assert_eq!(third.await.unwrap(), Ok(vec![]));
}

#[tokio::test(start_paused = true)]
async fn a_request_waits_for_a_device_that_sleeps() {
    let (server, mut devices) = start(0).await;
    let mut events = server.events().unwrap();
    devices.register_in(true, 1).await;
    let registered = events.recv().await.unwrap();
    assert!(matches!(registered, Event::Registered { .. }));
    let asleep = events.recv().await.unwrap();
    assert!(matches!(asleep, Event::FellAsleep(_)), "{asleep:?}");
    let device = server.by_endpoint("device-1").await.unwrap().unwrap();
    assert!(device.is_asleep());

    let read = spawn_read(&server, "device-1", MANUFACTURER);
    // Which is long after the usual time of a request.
    let limited = Request::read(MODEL).with_timeout(Duration::from_secs(20 * 60 * 60));
    let ended = server.send("device-1", limited).await;
    assert_eq!(ended, Err(ServerError::Request(RequestError::Asleep)));
    assert!(!read.is_finished());
    assert!(devices.sent.try_recv().is_err());

    // It registers again, as many do when they wake.
    devices.register_in(true, 1).await;
    let (_, asked) = devices.asked().await;
    assert_eq!(uri(&asked), "3/0/0");
    devices.answer(1, &asked, ResponseType::Content, "Example");
    let expected = [Node::new(MANUFACTURER, Value::String("Example".into()))];
    assert_eq!(read.await.unwrap().unwrap(), expected);
}

#[tokio::test(start_paused = true)]
async fn a_request_ends_when_the_driver_does() {
    let (sent, from_server) = mpsc::unbounded_channel();
    let (to_server, received) = mpsc::unbounded_channel();
    let (server, driver) = Server::with_access(
        Pipe { sent, received },
        Config::default(),
        AnyNameFromAnywhere,
    );
    let driver = driver.with_model(|_, _| Some(ValueType::Float));
    let driver = tokio::spawn(driver.run());
    let mut devices = Devices {
        sent: from_server,
        received: to_server,
        message_id: 0,
    };
    devices.register(1).await;
    let read = spawn_read(&server, "device-1", MANUFACTURER);
    let (_, asked) = devices.asked().await;
    // The type is the one of the model.
    devices.answer(1, &asked, ResponseType::Content, "1.5");
    let expected = vec![Node::new(MANUFACTURER, Value::Float(1.5))];
    assert_eq!(read.await.unwrap(), Ok(expected));

    let read = spawn_read(&server, "device-1", MANUFACTURER);
    devices.asked().await;
    driver.abort();
    assert_eq!(read.await.unwrap(), Err(ServerError::Closed));
    let after = server.read("device-1", MANUFACTURER).await;
    assert_eq!(after, Err(ServerError::Closed));
}

#[tokio::test(start_paused = true)]
async fn a_slow_reader_loses_the_oldest_and_is_told() {
    let (server, mut devices) = start(1).await;
    let (mut notifications, asked) = devices.observed(&server).await;
    devices.notify(1, &asked, 99).await;
    let next = notifications.next().await;
    assert_eq!(next, Some(Notification::Values(levels(99))));

    // The newest is there however many came.
    for level in (99 - 20..99).rev() {
        devices.notify(1, &asked, level).await;
    }
    let missed = 20 - NOTIFICATION_CAPACITY as u64;
    let next = notifications.next().await;
    assert_eq!(next, Some(Notification::Missed(missed)));
    for level in (99 - 20..99 - missed as u8).rev() {
        let next = notifications.next().await;
        assert_eq!(next, Some(Notification::Values(levels(level))));
    }

    // It ends with the registration when the application ends that, and says so once.
    let registration = server.by_endpoint("device-1").await.unwrap().unwrap();
    server.remove(registration.id).await.unwrap();
    let next = notifications.next().await;
    let ended = Notification::Ended(ObservationEnd::NotRegistered);
    assert_eq!(next, Some(ended));
    assert_eq!(notifications.next().await, None);
}

/// RFC 7641, section 3.3.1.
#[tokio::test(start_paused = true)]
async fn the_reader_knows_until_when_the_values_are_fresh() {
    let (server, mut devices) = start(1).await;
    let (mut notifications, asked) = devices.observed(&server).await;
    // The device does not say how long, so it is 60 seconds.
    let first = Instant::now() + Duration::from_secs(60);
    assert_eq!(notifications.fresh_until(), Some(first));

    tokio::time::advance(Duration::from_secs(5)).await;
    devices.notify(1, &asked, 99).await;
    let second = Instant::now() + Duration::from_secs(60);
    // It counts from when they came, and not from when they are taken.
    tokio::time::advance(Duration::from_secs(20)).await;
    assert_eq!(notifications.fresh_until(), Some(first));
    let next = notifications.next().await;
    assert_eq!(next, Some(Notification::Values(levels(99))));
    assert_eq!(notifications.fresh_until(), Some(second));

    // Values that cannot be read take the place of those before.
    let mut unreadable = battery(&asked, 98);
    unreadable.payload = b"full".to_vec();
    unreadable.header.set_type(MessageType::NonConfirmable);
    unreadable.header.message_id = 0x7777;
    devices.received.send((1, unreadable)).unwrap();
    let next = notifications.next().await;
    assert!(matches!(next, Some(Notification::Failed(_))), "{next:?}");
    assert_eq!(notifications.fresh_until(), None);
}

#[tokio::test(start_paused = true)]
async fn the_notifications_go_on_when_the_device_registers_again() {
    let (server, mut devices) = start(1).await;
    let (mut notifications, before) = devices.observed(&server).await;
    // This one is taken only after the device has registered again.
    devices.notify(1, &before, 99).await;
    devices.register(1).await;
    let (_, asked) = devices.asked().await;
    assert_eq!(uri(&asked), "3/0/9");
    assert_ne!(asked.get_token(), before.get_token());

    // The device sends one more for the registration before. It is rejected.
    let mut late = battery(&before, 1);
    late.header.set_type(MessageType::Confirmable);
    late.header.message_id = 0x7777;
    devices.received.send((1, late)).unwrap();
    let (_, answer) = devices.sent.recv().await.unwrap();
    assert_eq!(answer.header.get_type(), MessageType::Reset);

    devices.answer_observed(&asked);
    devices.notify(1, &asked, 98).await;
    for level in [99, 100, 98] {
        let next = notifications.next().await;
        assert_eq!(next, Some(Notification::Values(levels(level))));
    }

    // When the device refuses, the reader is told, and that is the last.
    devices.register(1).await;
    let (_, asked) = devices.asked().await;
    devices.answer(1, &asked, ResponseType::NotFound, "");
    let next = notifications.next().await;
    let Some(Notification::Ended(ObservationEnd::Refused { code, .. })) = next else {
        panic!("{next:?}");
    };
    assert_eq!(code, StatusCode::NOT_FOUND);
    assert_eq!(notifications.next().await, None);
}

#[tokio::test(start_paused = true)]
async fn who_waits_for_the_first_values_gets_them_from_the_next_registration() {
    let (server, mut devices) = start(1).await;
    let waiting = tokio::spawn({
        let server = server.clone();
        async move { server.observe("device-1", BATTERY).await }
    });
    let (_, asked) = devices.asked().await;
    devices.acknowledge(1, &asked);
    devices.register(1).await;
    let (_, asked) = devices.asked().await;
    devices.answer_observed(&asked);
    let (first, notifications) = waiting.await.unwrap().unwrap();
    assert_eq!(first, levels(100));

    // One that is dropped while the device registers again ends.
    devices.register(1).await;
    let (_, asked) = devices.asked().await;
    devices.acknowledge(1, &asked);
    drop(notifications);
    devices.stopped(&asked).await;
}

#[tokio::test(start_paused = true)]
async fn dropping_the_notifications_stops_the_device() {
    let (server, mut devices) = start(1).await;
    let (notifications, first) = devices.observed(&server).await;
    let twice = server.observe("device-1", BATTERY).await;
    assert!(matches!(
        twice,
        Err(ServerError::Request(RequestError::AlreadyObserved(_)))
    ));

    drop(notifications);
    devices.stopped(&first).await;
    // The same can be observed again at once, whichever the driver hears of first.
    let (mut notifications, mut asked) = devices.observed(&server).await;
    for _ in 0..16 {
        drop(notifications);
        let answer = async {
            devices.stopped(&asked).await;
            let (_, asked) = devices.asked().await;
            devices.answer_observed(&asked);
            asked
        };
        let (again, next) = tokio::join!(server.observe("device-1", BATTERY), answer);
        notifications = again.unwrap().1;
        asked = next;
    }
    drop(notifications);
    devices.stopped(&asked).await;

    let again = tokio::spawn({
        let server = server.clone();
        async move { server.observe("device-1", BATTERY).await }
    });
    let (_, asked) = devices.asked().await;
    devices.acknowledge(1, &asked);

    // Neither does one whose first values nobody waits for go on.
    again.abort();
    assert!(again.await.unwrap_err().is_cancelled());
    devices.stopped(&asked).await;
    let _ = devices.observed(&server).await;
}

#[tokio::test(start_paused = true)]
async fn notifications_end_when_the_driver_does() {
    let (server, mut devices) = start(1).await;
    let (mut notifications, asked) = devices.observed(&server).await;
    devices.notify(1, &asked, 99).await;
    // The driver ends with the last handle.
    drop(server);
    let next = notifications.next().await;
    assert_eq!(next, Some(Notification::Values(levels(99))));
    assert_eq!(notifications.next().await, None);
    assert_eq!(notifications.next().await, None);
}
