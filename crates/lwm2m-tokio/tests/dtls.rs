//! The client and the server over DTLS, on real sockets on this machine.
#![cfg(feature = "dtls")]

use std::{net::SocketAddr, time::Duration};

use lwm2m_client::{
    Event as Said, Failure,
    objects::{Device, Server as ServerObject},
};
use lwm2m_core::{
    coap::{MessageClass, ResponseType},
    data::Value,
    path::Path,
    registration::Register,
};
use lwm2m_server::{Config, Event, Registration};
use lwm2m_tokio::{
    Client, ClientEvent, Connection, Connector, DtlsConfig, DtlsConnector, DtlsPeer, DtlsServer,
    PreSharedKey, Server, ServerTransport,
};
use tokio::{net::UdpSocket, sync::broadcast::Receiver as Events, time::timeout};

/// For what should happen at once, on a machine that is busy.
const SOON: Duration = Duration::from_secs(20);

fn key(identity: &[u8]) -> Option<PreSharedKey> {
    let secret = match identity {
        b"device" => [1; 16],
        b"other" => [2; 16],
        _ => return None,
    };
    PreSharedKey::new(secret).ok()
}

fn connector(server: SocketAddr, identity: &str) -> DtlsConnector {
    let key = key(identity.as_bytes()).unwrap();
    DtlsConnector::new(&server.to_string(), identity, key).unwrap()
}

async fn serve(transport: DtlsServer) -> (Server<DtlsPeer>, Events<Event<DtlsPeer>>, SocketAddr) {
    let address = transport.local_addr().unwrap();
    let (server, driver) = Server::new(transport, Config::default());
    let events = server.events().unwrap();
    tokio::spawn(driver.run());
    (server, events, address)
}

type Objects = (ServerObject, Device);

async fn start(
    server: SocketAddr,
    identity: &str,
    parameters: Register,
) -> (Client<Objects>, Events<ClientEvent>) {
    let mut device = Device::default();
    device.manufacturer = Some("ACME".into());
    let objects = (ServerObject::new(1, 300), device);
    let (client, driver) = Client::new(connector(server, identity), parameters, objects).unwrap();
    let events = client.events().unwrap();
    tokio::spawn(driver.run());
    client.register().await.unwrap();
    (client, events)
}

async fn wait_for(events: &mut Events<ClientEvent>, wanted: impl Fn(&Said) -> bool) {
    let wait = async {
        loop {
            if let ClientEvent::Client(event) = events.recv().await.unwrap()
                && wanted(&event)
            {
                return;
            }
        }
    };
    timeout(SOON, wait).await.unwrap();
}

async fn registered(events: &mut Events<ClientEvent>) {
    wait_for(events, |event| *event == Said::Registered).await;
}

async fn device(server: &Server<DtlsPeer>, name: &str) -> Registration<DtlsPeer> {
    server.by_endpoint(name).await.unwrap().unwrap()
}

#[tokio::test]
async fn a_client_registers_updates_and_deregisters() {
    for bind in ["127.0.0.1:0", "[::1]:0"] {
        let transport = DtlsServer::bind(bind, key).await.unwrap();
        let (server, _events, address) = serve(transport).await;
        let (client, mut events) = start(address, "device", Register::new("device", 300)).await;
        registered(&mut events).await;
        let registration = device(&server, "device").await;
        assert_eq!(registration.address.identity(), b"device");
        client.update().await.unwrap();
        wait_for(&mut events, |event| *event == Said::Updated).await;
        client.deregister().await.unwrap();
        assert!(server.registrations().await.unwrap().is_empty());
    }
}

#[tokio::test]
async fn a_client_registers_only_under_the_name_of_its_identity() {
    let transport = DtlsServer::bind("127.0.0.1:0", key).await.unwrap();
    let (server, _events, address) = serve(transport).await;
    let (_client, mut events) = start(address, "device", Register::new("device", 300)).await;
    registered(&mut events).await;
    let before = device(&server, "device").await;

    let (_thief, mut events) = start(address, "other", Register::new("device", 300)).await;
    let refused = Failure::Refused(MessageClass::Response(ResponseType::BadRequest));
    wait_for(
        &mut events,
        |event| matches!(event, Said::RegisterFailed { failure, .. } if *failure == refused),
    )
    .await;
    assert_eq!(device(&server, "device").await, before);

    // The name can be left out.
    let mut nameless = Register::new("", 300);
    nameless.endpoint = None;
    let (_client, mut events) = start(address, "other", nameless).await;
    registered(&mut events).await;
    device(&server, "other").await;
}

#[tokio::test]
async fn a_client_that_reconnects_registers_in_a_new_session() {
    let transport = DtlsServer::bind("127.0.0.1:0", key).await.unwrap();
    let (server, mut server_events, address) = serve(transport).await;
    let (client, mut events) = start(address, "device", Register::new("device", 300)).await;
    registered(&mut events).await;
    server_events.recv().await.unwrap();
    let before = device(&server, "device").await;
    client.reconnect().await.unwrap();
    registered(&mut events).await;
    let event = server_events.recv().await.unwrap();
    assert!(
        matches!(event, Event::Registered { replaced: Some(replaced), .. } if replaced == before)
    );
    let after = device(&server, "device").await;
    assert_ne!(before.address, after.address);
    assert_eq!(before.address.identity(), after.address.identity());
}

#[tokio::test]
async fn a_server_reads_from_a_client_in_its_newest_session() {
    let transport = DtlsServer::bind("127.0.0.1:0", key).await.unwrap();
    let (server, _events, address) = serve(transport).await;
    let (client, mut events) = start(address, "device", Register::new("device", 300)).await;
    let path = Path::Resource(3, 0, 0);
    for _ in 0..2 {
        registered(&mut events).await;
        let read = server.read("device", path);
        let read = timeout(SOON, read).await.unwrap().unwrap();
        assert_eq!(read[0].value, Value::String("ACME".into()));
        client.reconnect().await.unwrap();
    }
}

#[tokio::test]
async fn a_client_finds_out_at_once_that_the_server_has_stopped() {
    let transport = DtlsServer::bind("127.0.0.1:0", key).await.unwrap();
    let address = transport.local_addr().unwrap();
    let (server, driver) = Server::new(transport, Config::default());
    let running = tokio::spawn(driver.run());
    let (_client, mut events) = start(address, "device", Register::new("device", 300)).await;
    registered(&mut events).await;

    drop(server);
    running.await.unwrap();
    // There is another by the time it is back.
    let transport = DtlsServer::bind(address, key).await.unwrap();
    let (_server, _events, _) = serve(transport).await;
    let lost = Said::RegistrationLost(Failure::Disconnected);
    wait_for(&mut events, |event| *event == lost).await;
    registered(&mut events).await;
}

#[tokio::test]
async fn a_server_finds_out_at_once_that_a_client_has_gone() {
    // A session for one client only, which the next can have when the first has gone.
    let mut config = DtlsConfig::default();
    config.max_sessions = 1;
    let transport = DtlsServer::bind_with_config("127.0.0.1:0", key, config);
    let mut server = transport.await.unwrap();
    let address = server.local_addr().unwrap();
    let serving = tokio::spawn(async move {
        let mut buffer = [0; 100];
        loop {
            let (length, from) = server.receive(&mut buffer).await.unwrap();
            server.send(&from, &buffer[..length]).await.unwrap();
        }
    });
    for identity in ["device", "other"] {
        let mut connection = timeout(SOON, connector(address, identity).connect())
            .await
            .unwrap()
            .unwrap();
        connection.send(identity.as_bytes()).await.unwrap();
        let mut buffer = [0; 100];
        let length = timeout(SOON, connection.receive(&mut buffer)).await;
        assert_eq!(&buffer[..length.unwrap().unwrap()], identity.as_bytes());
    }
    serving.abort();
}

#[tokio::test(start_paused = true)]
async fn a_handshake_with_nobody_there_ends() {
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let connector = connector(silent.local_addr().unwrap(), "device");
    let start = tokio::time::Instant::now();
    let error = connector.connect().await.unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
    assert!(start.elapsed() <= Duration::from_secs(60));
    // It has tried more than once.
    let mut hellos = 0;
    while silent.try_recv(&mut [0; 2048]).is_ok() {
        hellos += 1;
    }
    assert!(hellos > 3, "{hellos}");
}
