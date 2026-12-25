use lwm2m_client::{
    Event as Said,
    objects::{Device, Server as ServerObject},
};
use lwm2m_core::{data::Node, path::Path, registration::Register};
use lwm2m_interop::{LeshanClient, LeshanServer, Network, soon};
use lwm2m_server::{Config, Event};
use lwm2m_tokio::{Client, ClientEvent, DtlsConnector, DtlsPeer, DtlsServer, PreSharedKey, Server};
use serde_json::json;
use tokio::sync::broadcast::Receiver;

const NAME: &str = "my-device";
const KEY: [u8; 16] = [0xAB; 16];
const HEX_KEY: &str = "abababababababababababababababab";

type Objects = (ServerObject, Device);

fn our_client(host: &str) -> (Client<Objects>, Receiver<ClientEvent>) {
    let key = PreSharedKey::new(KEY).unwrap();
    let connector = DtlsConnector::new(&format!("{host}:5684"), NAME, key).unwrap();
    let mut device = Device::default();
    device.manufacturer = Some("ACME".into());
    let objects = (ServerObject::new(1, 300), device);
    let (client, driver) = Client::new(connector, Register::new(NAME, 300), objects).unwrap();
    let events = client.events().unwrap();
    tokio::spawn(driver.run());
    (client, events)
}

async fn said(events: &mut Receiver<ClientEvent>) -> ClientEvent {
    soon("an event of our client", events.recv()).await.unwrap()
}

async fn registered(events: &mut Receiver<ClientEvent>) {
    let event = said(events).await;
    assert!(
        matches!(event, ClientEvent::Client(Said::Registered)),
        "{event:?}"
    );
}

#[tokio::test]
async fn our_client_talks_with_leshan_over_dtls_and_ipv4() {
    our_client_talks_with_leshan("127.0.0.1").await;
}

#[tokio::test]
async fn our_client_talks_with_leshan_over_dtls_and_ipv6() {
    our_client_talks_with_leshan("[::1]").await;
}

async fn our_client_talks_with_leshan(host: &str) {
    let network = Network::new();
    let mut leshan = LeshanServer::start(&network).await;
    let (client, mut events) = our_client(host);

    let details = json!({"identity": NAME, "key": HEX_KEY});
    let security = json!({"endpoint": NAME, "tls": {"mode": "psk", "details": details}});
    let (status, _) = leshan
        .request("PUT", "/api/security/clients/", Some(&security))
        .await;
    assert_eq!(status, 200);
    client.register().await.unwrap();
    registered(&mut events).await;
    let id = leshan.event("REGISTRATION", NAME).await["registrationId"].clone();

    let path = format!("/api/clients/{NAME}/3/0/0");
    let (status, read) = leshan.request("GET", &path, None).await;
    assert_eq!(status, 200);
    assert_eq!(read["content"]["value"], "ACME");

    // In a new session.
    client.reconnect().await.unwrap();
    registered(&mut events).await;
    assert_ne!(
        leshan.event("REGISTRATION", NAME).await["registrationId"],
        id
    );

    client.deregister().await.unwrap();
    leshan.event("DEREGISTRATION", NAME).await;
}

#[tokio::test]
async fn leshans_client_registers_with_us_over_dtls_and_ipv4() {
    leshans_client_registers_with_us("127.0.0.1").await;
}

#[tokio::test]
async fn leshans_client_registers_with_us_over_dtls_and_ipv6() {
    leshans_client_registers_with_us("[::1]").await;
}

async fn our_server(host: &str) -> (Server<DtlsPeer>, Receiver<Event<DtlsPeer>>) {
    let keys = |identity: &[u8]| {
        (identity == NAME.as_bytes())
            .then(|| PreSharedKey::new(KEY).ok())
            .flatten()
    };
    let transport = DtlsServer::bind(format!("{host}:5684"), keys)
        .await
        .unwrap();
    let (server, driver) = Server::new(transport, Config::default());
    let events = server.events().unwrap();
    tokio::spawn(driver.run());
    (server, events)
}

async fn next(events: &mut Receiver<Event<DtlsPeer>>) -> Event<DtlsPeer> {
    soon("an event of our server", events.recv()).await.unwrap()
}

async fn leshans_client_registers_with_us(host: &str) {
    let network = Network::new();
    let (server, mut events) = our_server(host).await;
    let url = format!("coaps://{host}:5684");
    // It does a new handshake before each Update, and asks to go on with the session it had.
    let args = ["-i", NAME, "-p", HEX_KEY, "-r"];
    let mut leshan = LeshanClient::start(&network, &url, NAME, &args);
    let Event::Registered { id, .. } = next(&mut events).await else {
        panic!("not registered");
    };
    let before = server.by_id(id).await.unwrap().unwrap().address;
    assert_eq!(before.identity(), NAME.as_bytes());

    // It ignores the command before that.
    leshan.wait_for_log("Registered with location").await;
    leshan.command("update").await;
    assert_eq!(next(&mut events).await, Event::Updated(id));
    let after = server.by_id(id).await.unwrap().unwrap().address;
    assert_ne!(before, after);
    assert_eq!(before.address(), after.address());
    let manufacturer = Path::Resource(3, 0, 0);
    let read = soon("the answer to a Read", server.read(NAME, manufacturer)).await;
    assert!(matches!(&read.unwrap()[..], [Node { path, .. }] if *path == manufacturer));

    leshan.stop().await;
    assert!(matches!(next(&mut events).await, Event::Deregistered(_)));
}
