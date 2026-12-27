use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use lwm2m_client::objects::{Device, Server as ServerObject};
use lwm2m_core::{
    path::Path,
    registration::{ProtocolVersion, Register},
};
use lwm2m_interop::{LeshanClient, LeshanServer, Network, soon};
use lwm2m_server::Event;
use lwm2m_tokio::{
    Client, Connection, Connector, Notification, UdpConnector, UdpPeer, default_client_config,
};
use tokio::sync::broadcast::Receiver;

use crate::ours::{NAME, next, our_server_that_waits, registered};

const MANUFACTURER: Path = Path::Resource(3, 0, 0);
/// The demo changes it every few seconds.
const TEMPERATURE: Path = Path::Resource(3303, 0, 5700);
/// Much shorter than the demo's own, so that it is there when we take it to sleep.
const AWAKE: Duration = Duration::from_millis(500);

async fn falls_asleep(events: &mut Receiver<Event<UdpPeer>>) {
    loop {
        match next(events).await {
            Event::FellAsleep(_) => return,
            Event::Awoke(_) | Event::Updated(_) => {}
            other => panic!("{other:?}"),
        }
    }
}

#[tokio::test]
async fn requests_wait_for_leshans_client_in_queue_mode() {
    let network = Network::new();
    let (server, mut events) = our_server_that_waits("127.0.0.1", AWAKE).await;
    let url = "coap://127.0.0.1:5683";
    let mut leshan = LeshanClient::start(&network, url, NAME, &["-q"]);
    let registration = registered(&server, &mut events).await;
    assert!(registration.parameters.queue_mode);
    leshan.wait_for_log("Registered with location").await;
    falls_asleep(&mut events).await;

    let (read, ()) = tokio::join!(server.read(NAME, MANUFACTURER), async {
        // It stays so until the client sends something.
        let device = server.by_id(registration.id).await.unwrap().unwrap();
        assert!(device.is_asleep());
        leshan.command("update").await;
        assert!(matches!(next(&mut events).await, Event::Updated(_)));
        assert!(matches!(next(&mut events).await, Event::Awoke(_)));
    });
    assert_eq!(read.unwrap().len(), 1);

    falls_asleep(&mut events).await;
    let (observed, ()) = tokio::join!(server.observe(NAME, TEMPERATURE), async {
        leshan.command("update").await;
    });
    let (_, mut temperature) = observed.unwrap();
    // A notification wakes it too.
    falls_asleep(&mut events).await;
    assert!(matches!(next(&mut events).await, Event::Awoke(_)));
    let notification = soon("a notification", temperature.next()).await;
    assert!(matches!(notification, Some(Notification::Values(_))));
}

/// A connection that the device's radio is for: while that is off, nothing is sent or received.
struct Radio {
    socket: UdpConnector,
    on: Arc<AtomicBool>,
}

struct Wave {
    socket: <UdpConnector as Connector>::Connection,
    on: Arc<AtomicBool>,
}

impl Connector for Radio {
    type Connection = Wave;

    async fn connect(&self, version: ProtocolVersion) -> io::Result<Wave> {
        Ok(Wave {
            socket: self.socket.connect(version).await?,
            on: Arc::clone(&self.on),
        })
    }
}

impl Connection for Wave {
    async fn receive(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        loop {
            let length = self.socket.receive(buffer).await?;
            if self.on.load(Ordering::Relaxed) {
                return Ok(length);
            }
        }
    }

    async fn send(&mut self, datagram: &[u8]) -> io::Result<()> {
        assert!(self.on.load(Ordering::Relaxed), "it sends while it sleeps");
        self.socket.send(datagram).await
    }
}

#[tokio::test]
async fn leshan_waits_for_our_client_in_queue_mode() {
    let network = Network::new();
    let mut leshan = LeshanServer::start(&network).await;
    let on = Arc::new(AtomicBool::new(true));
    let radio = Radio {
        socket: UdpConnector::new("127.0.0.1:5683").unwrap(),
        on: Arc::clone(&on),
    };
    let mut parameters = Register::new(NAME, 300);
    parameters.queue_mode = true;
    let mut config = default_client_config();
    config.awake_time = AWAKE;
    let mut device = Device::default();
    device.manufacturer = Some("Example".into());
    let objects = (ServerObject::new(1, 300), device);
    let (client, driver) = Client::with_config(radio, parameters, objects, config).unwrap();
    tokio::spawn(driver.run());
    client.register().await.unwrap();
    let registered = leshan.event("REGISTRATION", NAME).await;
    assert_eq!(registered["queuemode"], true, "{registered}");

    let until = soon("the time to sleep", client.may_sleep()).await.unwrap();
    assert!(until.is_some(), "an Update is to come");
    on.store(false, Ordering::Relaxed);

    // Leshan takes it to be awake for longer than it is, until it gets no answer.
    let path = format!("/api/clients/{NAME}/3/0/0?timeout=1");
    let (status, _) = leshan.request("GET", &path, None).await;
    assert_eq!(status, 504);
    leshan.event("SLEEPING", NAME).await;
    let (status, delayed) = leshan.request("GET", &path, None).await;
    assert_eq!((status, &delayed["delayed"]), (200, &true.into()));

    on.store(true, Ordering::Relaxed);
    client.update().await.unwrap();
    leshan.event("AWAKE", NAME).await;
    let answer = leshan.event("REQUEST_RESPONSE", NAME).await;
    assert_eq!(answer["requestId"], delayed["requestId"]);
    assert_eq!(answer["response"]["content"]["value"], "Example");
}
