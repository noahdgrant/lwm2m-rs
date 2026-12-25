//! Requests to devices through the handle, with time that passes only when nothing else happens.

use std::{io, time::Duration};

use lwm2m_core::{
    coap::{CoapOption, MessageClass, MessageType, Packet, RequestType, ResponseType},
    data::{Node, Value, ValueType},
    path::Path,
    registration::Register,
};
use lwm2m_server::{Config, Event, Request, RequestError};
use lwm2m_tokio::{Server, ServerError, ServerTransport};
use tokio::{sync::mpsc, time::Instant};

const MANUFACTURER: Path = Path::Resource(3, 0, 0);
const MODEL: Path = Path::Resource(3, 0, 1);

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
        let mut register = Packet::new();
        register.header.set_type(MessageType::Confirmable);
        register.header.code = MessageClass::Request(RequestType::Post);
        self.message_id += 1;
        register.header.message_id = self.message_id;
        register.add_option(CoapOption::UriPath, b"rd".to_vec());
        let parameters = Register::new(format!("device-{address}"), 0);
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
    let (server, driver) = Server::new(Pipe { sent, received }, Config::default());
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
        let code = MessageClass::Response(ResponseType::MethodNotAllowed);
        assert!(matches!(
            refused,
            Err(ServerError::Request(RequestError::Refused { code: refused, .. })) if refused == code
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

    // The device did not acknowledge the first, yet the third is sent at once, and the second
    // never.
    let (_, next) = devices.asked().await;
    assert_eq!(uri(&next), "3");
    assert!(started.elapsed() < Duration::from_secs(1));
    devices.answer(1, &asked, ResponseType::Content, "late");
    devices.answer(1, &next, ResponseType::Content, "");
    assert_eq!(third.await.unwrap(), Ok(vec![]));
}

#[tokio::test(start_paused = true)]
async fn a_request_ends_when_the_driver_does() {
    let (sent, from_server) = mpsc::unbounded_channel();
    let (to_server, received) = mpsc::unbounded_channel();
    let (server, driver) = Server::new(Pipe { sent, received }, Config::default());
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
