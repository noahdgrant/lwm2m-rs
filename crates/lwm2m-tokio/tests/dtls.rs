//! The client and the server over DTLS, on real sockets on this machine.
#![cfg(feature = "dtls")]

use std::{
    io::ErrorKind,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use dtls::{Dtls, Output, PskResolver};
use lwm2m_client::{
    Event as Said, Failure,
    endpoint::{Config as EndpointConfig, Event as EndpointSaid},
    objects::{Credentials, Device, Security, SecurityAccount, Server as ServerObject},
};
use lwm2m_core::{
    bootstrap::BootstrapRequest,
    coap::{CoapOption, MessageClass, MessageType, Packet, RequestType, ResponseType},
    data::{Node, Value},
    observe,
    path::Path,
    registration::{ProtocolVersion, Register},
    status::StatusCode,
};
use lwm2m_server::{Config, Event, Registration, RequestError};
use lwm2m_tokio::{
    AccountConnection, AccountConnector, Alert, Bootstrap, Certificate, CertificateChecks,
    CertificateKeyPair, Client, ClientEvent, Connection, Connector, DtlsConfig, DtlsConnector,
    DtlsCredentials, DtlsError, DtlsIdentity, DtlsPeer, DtlsServer, DtlsSession, DtlsSessionStore,
    Endpoint, EndpointEvent, MaxFragmentLength, Notification, PreSharedKey, RawKeyPair,
    RawPublicKey, RevokedCertificate, RevokedCertificates, Server, ServerCertificate, ServerError,
    ServerTransport, default_bootstrap_config, default_client_config,
};
use sha2::{Digest, Sha256};
use tokio::{
    net::UdpSocket,
    sync::{broadcast::Receiver as Events, mpsc},
    time::timeout,
};

mod keys;
mod warnings;

use keys::{DEVICE, Keys, OTHER, SERVER, Template};

/// For what should happen at once, on a machine that is busy.
const SOON: Duration = Duration::from_secs(20);

fn key(identity: &[u8]) -> Option<PreSharedKey> {
    let secret = match identity {
        b"device" => [1; 16],
        b"other" => [2; 16],
        // As long as the first.
        b"nobody" => [3; 16],
        _ => return None,
    };
    PreSharedKey::new(secret).ok()
}

fn connector(server: SocketAddr, identity: &str) -> DtlsConnector {
    let key = key(identity.as_bytes()).unwrap();
    DtlsConnector::new(&server.to_string(), identity, key).unwrap()
}

fn public_key(keys: &Keys) -> RawPublicKey {
    RawPublicKey::new(keys.public()).unwrap()
}

fn pair(keys: &Keys) -> RawKeyPair {
    RawKeyPair::new(public_key(keys), keys.private()).unwrap()
}

/// A client that has the raw public keys `own`, and expects those of `expected`.
fn raw_connector(server: SocketAddr, own: &Keys, expected: &Keys) -> DtlsConnector {
    let expected = public_key(expected);
    DtlsConnector::with_raw_public_key(&server.to_string(), pair(own), expected).unwrap()
}

/// A certificate that nobody else has signed.
fn certified(name: &str, keys: &Keys) -> CertificateKeyPair {
    let certificate = Certificate::new(Template::new(name, keys).self_signed(keys)).unwrap();
    CertificateKeyPair::new(certificate, keys.private()).unwrap()
}

/// A client that has the certificate `own`, and expects that of `expected`.
fn certified_connector(server: SocketAddr, own: &Keys, expected: &Keys) -> DtlsConnector {
    let expected = certified("server", expected).certificate().clone();
    let own = certified("own", own);
    DtlsConnector::with_certificate(&server.to_string(), own, expected).unwrap()
}

/// A server that takes every kind of credentials, and knows one raw public key and one certificate.
async fn bind_for_all() -> DtlsServer {
    let known = certified("own", &DEVICE).certificate().clone();
    let endpoints = |key: &[u8]| (key == DEVICE.public()).then(|| "raw".to_owned());
    let credentials = DtlsCredentials::new()
        .with_pre_shared_keys(key)
        .with_raw_public_keys(pair(&SERVER), endpoints)
        .with_certificates(certified("server", &SERVER), move |certificate| {
            (*certificate == known).then(|| "certified".to_owned())
        });
    DtlsServer::bind_with_credentials("127.0.0.1:0", credentials, DtlsConfig::default())
        .await
        .unwrap()
}

/// The sessions of a server. Each full handshake makes one, and no other handshake does.
#[derive(Clone, Default)]
struct Kept(Arc<Mutex<Vec<DtlsSession>>>);

impl DtlsSessionStore for Kept {
    fn insert(&self, session: DtlsSession) {
        self.0.lock().unwrap().push(session);
    }

    fn get(&self, id: &[u8]) -> Option<DtlsSession> {
        let sessions = self.0.lock().unwrap();
        sessions.iter().find(|session| session.id() == id).cloned()
    }

    fn remove(&self, _: &[u8]) {
        panic!("no session fails here");
    }

    fn remove_over(&self, now: Instant) -> Option<Instant> {
        let mut sessions = self.0.lock().unwrap();
        sessions.retain(|session| now < session.ends_at());
        sessions.iter().map(DtlsSession::ends_at).min()
    }
}

impl Kept {
    /// A server with pre-shared keys that keeps its sessions here.
    async fn bind(&self) -> DtlsServer {
        let credentials = DtlsCredentials::new().with_pre_shared_keys(key);
        let credentials = credentials.with_session_store(self.clone());
        let server =
            DtlsServer::bind_with_credentials("127.0.0.1:0", credentials, DtlsConfig::default());
        server.await.unwrap()
    }

    fn full_handshakes(&self) -> usize {
        self.0.lock().unwrap().len()
    }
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
    start_with(connector(server, identity), parameters).await
}

async fn start_with(
    connector: DtlsConnector,
    parameters: Register,
) -> (Client<Objects>, Events<ClientEvent>) {
    let mut device = Device::default();
    device.manufacturer = Some("ACME".into());
    let objects = (ServerObject::new(1, 300), device);
    let (client, driver) = Client::new(connector, parameters, objects).unwrap();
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
        assert_eq!(
            registration.address.identity(),
            DtlsIdentity::PreSharedKey(b"device")
        );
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
    wait_for(&mut events, |event| {
        matches!(
            event,
            Said::RegisterFailed { failure: Failure::Refused { code, .. }, .. }
                if *code == StatusCode::BAD_REQUEST
        )
    })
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
async fn a_client_with_a_raw_public_key_registers_only_under_its_name() {
    registers_only_under_its_name("raw", raw_connector).await;
}

#[tokio::test]
async fn a_client_with_a_certificate_registers_only_under_the_name_the_application_gives() {
    registers_only_under_its_name("certified", certified_connector).await;
}

/// LwM2M 1.0.2, section 7.1.9. The name of the server is "server", and the client has its address.
#[tokio::test]
async fn a_client_of_lwm2m_1_0_compares_the_name_of_a_server_whose_certificate_it_knows() {
    let (_server, _events, address) = serve(bind_for_all().await).await;
    let connector = || certified_connector(address, &DEVICE, &SERVER);
    let named = || connector().with_server_name("server").unwrap();
    let mut parameters = Register::new("certified", 300);
    let (_client, mut events) = start_with(connector(), parameters.clone()).await;
    registered(&mut events).await;

    parameters.version = ProtocolVersion::V1_0;
    let (_client, mut events) = start_with(connector(), parameters.clone()).await;
    let first = timeout(SOON, events.recv()).await.unwrap().unwrap();
    assert!(
        matches!(
            &first,
            ClientEvent::Disconnected(error)
                if error.kind() == std::io::ErrorKind::PermissionDenied
        ),
        "{first:?}"
    );
    let (_client, mut events) = start_with(named(), parameters).await;
    registered(&mut events).await;
}

/// The authority that a client and a server trust, which has the keys `OTHER`.
fn authority() -> Certificate {
    let root = Template::new("root", &OTHER).authority();
    Certificate::new(root.self_signed(&OTHER)).unwrap()
}

/// A certificate with this name that the authority has signed.
fn signed(name: &str, keys: &Keys) -> CertificateKeyPair {
    let certificate = Template::new(name, keys).signed_by("root", &OTHER);
    CertificateKeyPair::new(Certificate::new(certificate).unwrap(), keys.private()).unwrap()
}

/// A server that takes whom the authority has signed, by the name in the certificate.
async fn bind_with_authority() -> DtlsServer {
    bind_with(CertificateChecks::new()).await
}

async fn bind_with(checks: CertificateChecks) -> DtlsServer {
    let checks = checks.with_authority(authority()).unwrap();
    let credentials = DtlsCredentials::new().with_certificate_authorities(
        signed("lwm2m.example.com", &SERVER),
        checks,
        Certificate::endpoint_name,
    );
    DtlsServer::bind_with_credentials("127.0.0.1:0", credentials, DtlsConfig::default())
        .await
        .unwrap()
}

fn signed_connector(server: SocketAddr, own: CertificateKeyPair, name: &str) -> DtlsConnector {
    let expected = ServerCertificate::signed_by(authority()).unwrap();
    let expected = expected.with_server_name(name);
    DtlsConnector::with_certificate(&server.to_string(), own, expected).unwrap()
}

#[tokio::test]
async fn a_client_registers_only_under_the_name_in_the_certificate_that_an_authority_signed() {
    let (server, _events, address) = serve(bind_with_authority().await).await;
    let connector = |name| signed_connector(address, signed("urn:dev:os:1", &DEVICE), name);
    let right = || connector("lwm2m.example.com");
    let (_thief, mut events) = start_with(right(), Register::new("urn:dev:os:2", 300)).await;
    wait_for(&mut events, |event| {
        matches!(
            event,
            Said::RegisterFailed { failure: Failure::Refused { code, .. }, .. }
                if *code == StatusCode::BAD_REQUEST
        )
    })
    .await;
    assert!(server.registrations().await.unwrap().is_empty());
    let (_client, mut events) = start_with(right(), Register::new("urn:dev:os:1", 300)).await;
    registered(&mut events).await;
    device(&server, "urn:dev:os:1").await;

    // Another server that the authority has signed too.
    let attempt = timeout(
        SOON,
        connector("other.example.com").connect(ProtocolVersion::V1_1),
    )
    .await;
    let error = attempt.unwrap().unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    // A client with the right name, which nobody has signed.
    let own = certified("urn:dev:os:1", &DEVICE);
    let connector = signed_connector(address, own, "lwm2m.example.com");
    // The server says so, which ends it at once.
    let error = timeout(SOON, connector.connect(ProtocolVersion::V1_1)).await;
    let error = error.unwrap().unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::ConnectionAborted);
    assert_eq!(Alert::of(&error), Some(Alert(48)));
}

type MakeConnector = fn(SocketAddr, &Keys, &Keys) -> DtlsConnector;

async fn registers_only_under_its_name(name: &str, connector: MakeConnector) {
    let (server, _events, address) = serve(bind_for_all().await).await;
    let connector = || connector(address, &DEVICE, &SERVER);
    // The name of a client with a pre-shared key, on the same port.
    let (_other, mut events) = start(address, "other", Register::new("other", 300)).await;
    registered(&mut events).await;
    let before = device(&server, "other").await;
    let (_thief, mut events) = start_with(connector(), Register::new("other", 300)).await;
    wait_for(&mut events, |event| {
        matches!(
            event,
            Said::RegisterFailed { failure: Failure::Refused { code, .. }, .. }
                if *code == StatusCode::BAD_REQUEST
        )
    })
    .await;
    assert_eq!(device(&server, "other").await, before);

    let (client, mut events) = start_with(connector(), Register::new(name, 300)).await;
    registered(&mut events).await;
    let registration = device(&server, name).await;
    match registration.address.identity() {
        DtlsIdentity::RawPublicKey(key) => assert_eq!(key, DEVICE.public()),
        DtlsIdentity::Certificate(certificate) => {
            assert_eq!(certificate, certified("own", &DEVICE).certificate());
        }
        other => panic!("{other:?}"),
    }
    client.update().await.unwrap();
    wait_for(&mut events, |event| *event == Said::Updated).await;
    client.deregister().await.unwrap();
    let names: Vec<_> = (server.registrations().await.unwrap().into_iter())
        .map(|registration| registration.endpoint)
        .collect();
    assert_eq!(names, ["other"]);
}

/// On a clock that is paused, as the server waits for a right Finished until its time is over.
#[tokio::test(start_paused = true)]
async fn a_client_with_a_wrong_key_or_an_unknown_identity_is_told_the_same() {
    let transport = DtlsServer::bind("127.0.0.1:0", key).await.unwrap();
    let (server, _events, address) = serve(transport).await;
    for identity in ["device", "stranger"] {
        let key = PreSharedKey::new([8; 16]).unwrap();
        let connector = DtlsConnector::new(&address.to_string(), identity, key).unwrap();
        let error = connector.connect(ProtocolVersion::V1_1).await.unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::ConnectionAborted);
        assert_eq!(Alert::of(&error), Some(Alert(51)));
    }
    assert!(server.registrations().await.unwrap().is_empty());
}

#[tokio::test]
async fn a_raw_public_key_that_is_not_the_one_expected_is_refused_on_each_side() {
    is_refused_on_each_side(raw_connector, Alert(40)).await;
}

#[tokio::test]
async fn a_certificate_that_is_not_the_one_expected_is_refused_on_each_side() {
    is_refused_on_each_side(certified_connector, Alert(46)).await;
}

async fn is_refused_on_each_side(connector: MakeConnector, alert: Alert) {
    let (server, _events, address) = serve(bind_for_all().await).await;
    let attempt = async |own, expected| {
        let connector = connector(address, own, expected);
        let attempt = timeout(SOON, connector.connect(ProtocolVersion::V1_1)).await;
        attempt.unwrap().unwrap_err()
    };
    // The server does not know the client, and says so.
    let error = attempt(&OTHER, &SERVER).await;
    assert_eq!(error.kind(), std::io::ErrorKind::ConnectionAborted);
    assert_eq!(Alert::of(&error), Some(alert));
    // The client does not know the server.
    let error = attempt(&DEVICE, &OTHER).await;
    assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    assert!(server.registrations().await.unwrap().is_empty());
}

#[tokio::test]
async fn a_registration_ends_with_the_name_that_its_raw_public_key_had() {
    ends_with_its_name(raw_connector).await;
}

#[tokio::test]
async fn a_registration_ends_with_the_name_that_its_certificate_had() {
    ends_with_its_name(certified_connector).await;
}

async fn ends_with_its_name(connector: MakeConnector) {
    let name = Arc::new(Mutex::new("first"));
    let (table, other_table) = (name.clone(), name.clone());
    let credentials = DtlsCredentials::new()
        .with_raw_public_keys(pair(&SERVER), move |_| {
            Some(table.lock().unwrap().to_string())
        })
        .with_certificates(certified("server", &SERVER), move |_| {
            Some(other_table.lock().unwrap().to_string())
        });
    let config = DtlsConfig::default();
    let transport = DtlsServer::bind_with_credentials("127.0.0.1:0", credentials, config).await;
    let (server, _events, address) = serve(transport.unwrap()).await;
    let connector = connector(address, &DEVICE, &SERVER);
    let mut peer = Peer::connect(&connector).await;
    let first = peer.register_as("first").await;
    assert_eq!(first.header.get_code(), "2.01");

    // The session that there is goes on with the name that it has.
    *name.lock().unwrap() = "second";
    assert_eq!(peer.change(RequestType::Post, &first).await, "2.04");
    let before = device(&server, "first").await;

    let mut peer = Peer::connect(&connector).await;
    for method in [RequestType::Post, RequestType::Delete] {
        assert_eq!(peer.change(method, &first).await, "4.04");
    }
    assert_eq!(peer.register_as("first").await.header.get_code(), "4.00");
    assert_eq!(device(&server, "first").await.address, before.address);
    let second = peer.register_as("second").await;
    assert_eq!(second.header.get_code(), "2.01");
    assert_eq!(peer.change(RequestType::Post, &second).await, "2.04");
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

/// Reads from the device until it has registered anew, in another session.
async fn read_until_registered_anew(
    server: &Server<DtlsPeer>,
    events: &mut Events<Event<DtlsPeer>>,
) {
    let before = device(server, "device").await.address;
    while events.try_recv().is_ok() {}
    let reads = async {
        loop {
            // One may be on its way when the device ends the session.
            let _ = server.read("device", Path::Resource(3, 0, 0)).await;
        }
    };
    let registers = async {
        loop {
            if let Event::Registered { .. } = events.recv().await.unwrap() {
                return;
            }
        }
    };
    tokio::select! {
        registered = timeout(SOON, registers) => registered.unwrap(),
        () = reads => {}
    }
    assert_ne!(device(server, "device").await.address, before);
    let name = server.read("device", Path::Resource(3, 0, 0)).await;
    assert_eq!(name.unwrap()[0].value, "ACME".into());
}

/// RFC 9325, section 4.4, and LwM2M Transport 1.1, section 6.4.3.
#[tokio::test]
async fn a_client_replaces_a_session_that_has_sent_as_much_as_its_key_is_good_for() {
    let kept = Kept::default();
    let (server, mut at_server, address) = serve(kept.bind().await).await;
    let connector = connector(address, "device").worn_after(20);
    let (_client, mut events) = start_with(connector, Register::new("device", 300)).await;
    registered(&mut events).await;
    read_until_registered_anew(&server, &mut at_server).await;
    // It is no failure.
    registered(&mut events).await;
    while let Ok(event) = events.try_recv() {
        let is_fine = matches!(event, ClientEvent::Client(Said::Registered));
        assert!(is_fine, "{event:?}");
    }
    // The next session goes on with the secret of the last, and has other keys (RFC 5246, section 6.3).
    assert_eq!(kept.full_handshakes(), 1);
}

#[tokio::test]
async fn an_endpoint_replaces_a_session_that_has_sent_as_much_as_its_key_is_good_for() {
    let kept = Kept::default();
    let (server, mut at_server, address) = serve(kept.bind().await).await;
    let credentials = Credentials::PreSharedKey {
        identity: "device".into(),
        key: vec![1; 16],
    };
    let account = SecurityAccount::server(1, format!("coaps://{address}"), credentials);
    let mut device = Device::default();
    device.manufacturer = Some("ACME".into());
    let (endpoint, driver) = Endpoint::new(
        move |_: &(Security, ServerObject, Device), _| {
            Ok::<_, DtlsError>(connector(address, "device").worn_after(20))
        },
        Register::new("device", 300),
        (Security::new(account), ServerObject::new(1, 300), device),
        EndpointConfig::default(),
    )
    .unwrap();
    let mut events = endpoint.events().unwrap();
    tokio::spawn(driver.run());
    endpoint.start().await.unwrap();
    let mut count = 0;
    let mut is_registered = |event: EndpointEvent| {
        let EndpointEvent::Endpoint(EndpointSaid::Server { event, .. }) = &event else {
            panic!("{event:?}");
        };
        assert!(matches!(event, Said::Registered), "{event:?}");
        count += 1;
    };
    is_registered(timeout(SOON, events.recv()).await.unwrap().unwrap());
    read_until_registered_anew(&server, &mut at_server).await;
    // It is no failure.
    is_registered(timeout(SOON, events.recv()).await.unwrap().unwrap());
    while let Ok(event) = events.try_recv() {
        is_registered(event);
    }
    assert!(count >= 2);
    assert_eq!(kept.full_handshakes(), 1);
}

/// RFC 7925, section 15. Both ends send only what fits into the records that the client has asked for, or a
/// message with a block would be lost.
#[tokio::test]
async fn large_values_come_through_with_small_records_both_ways() {
    for size in [MaxFragmentLength::Bytes512, MaxFragmentLength::Bytes1024] {
        let transport = DtlsServer::bind("127.0.0.1:0", key).await.unwrap();
        let (server, _events, address) = serve(transport).await;
        let connector = connector(address, "device").with_max_fragment_length(size);
        let long = "ACME ".repeat(600);
        let mut device = Device::default();
        device.manufacturer = Some(long.clone());
        let objects = (ServerObject::new(1, 300), device);
        let mut config = default_client_config();
        config.transfers.limit_messages(size.bytes());
        let parameters = Register::new("device", 300);
        let (client, driver) = Client::with_config(connector, parameters, objects, config).unwrap();
        let mut events = client.events().unwrap();
        tokio::spawn(driver.run());
        client.register().await.unwrap();
        registered(&mut events).await;
        let read = server.read("device", Path::Resource(3, 0, 0));
        let read = timeout(SOON, read).await.unwrap().unwrap();
        assert_eq!(read[0].value, Value::String(long.clone()));
        // The device says that it cannot be written, once it has all of it.
        let node = Node::new(Path::Resource(3, 0, 0), Value::String(long));
        let write = server.write("device", Path::Resource(3, 0, 0), vec![node]);
        let written = timeout(SOON, write).await.unwrap();
        let refused = matches!(
            &written,
            Err(ServerError::Request(RequestError::Refused { code, .. }))
                if *code == StatusCode::METHOD_NOT_ALLOWED
        );
        assert!(refused, "{written:?}");
    }
}

/// RFC 7252, section 9.1: each message is in one record. Around the lengths where a block of 256 bytes does
/// not fit any more beside the name, and then one of 128, the Register still gets to the server.
#[tokio::test]
async fn a_device_with_a_long_name_registers_with_small_records() {
    let any = |_: &[u8]| key(b"device");
    let transport = DtlsServer::bind("127.0.0.1:0", any).await.unwrap();
    let (server, _events, address) = serve(transport).await;
    for length in 180..=252 {
        let name = "a".repeat(length);
        let key = key(b"device").unwrap();
        let connector = DtlsConnector::new(&address.to_string(), name.as_str(), key).unwrap();
        let size = MaxFragmentLength::Bytes512;
        let connector = connector.with_max_fragment_length(size);
        // Their list has more than 600 bytes.
        let mut servers = ServerObject::new(1, 300);
        for id in 1..80 {
            let mut account = servers.accounts[&0].clone();
            account.short_server_id = 100 + id;
            servers.accounts.insert(id, account);
        }
        let mut config = default_client_config();
        config.transfers.limit_messages(size.bytes());
        let objects = (servers, Device::default());
        let parameters = Register::new(&name, 300);
        let (client, driver) = Client::with_config(connector, parameters, objects, config).unwrap();
        let mut events = client.events().unwrap();
        tokio::spawn(driver.run());
        client.register().await.unwrap();
        registered(&mut events).await;
        let registration = device(&server, &name).await;
        assert!(registration.objects.objects.len() > 80, "{length}");
    }
}

/// RFC 7925, section 7.
#[tokio::test]
async fn a_connector_goes_on_with_the_session_of_its_last_connection() {
    let (kept, other) = (Kept::default(), Kept::default());
    let (_server, _events, address) = serve(kept.bind().await).await;
    let connect = async |connector: &DtlsConnector| {
        let connecting = connector.connect(ProtocolVersion::V1_1);
        timeout(SOON, connecting).await.unwrap()
    };
    let connector = connector(address, "device");
    for is_resumed in [false, true, true] {
        let connection = connect(&connector).await.unwrap();
        assert_eq!(connection.is_resumed(), is_resumed);
    }
    let connector = connector.without_resumption();
    for _ in 0..2 {
        assert!(!connect(&connector).await.unwrap().is_resumed());
    }
    assert_eq!(kept.full_handshakes(), 3);
    // That of another server is of no use to one.
    let (_server, _events, elsewhere) = serve(other.bind().await).await;
    let connector = self::connector(elsewhere, "device");
    assert!(!connect(&connector).await.unwrap().is_resumed());
}

/// An endpoint has a connector made for each connection. The two servers have the same store and the same
/// key, so only the connector sees to it that neither session gets to the other server.
#[tokio::test]
async fn a_connector_takes_over_the_session_of_an_earlier_one_for_the_same_server_only() {
    let kept = Kept::default();
    let (_server, _events, here) = serve(kept.bind().await).await;
    let (_other, _events, there) = serve(kept.bind().await).await;
    let account = |address: SocketAddr| {
        let credentials = Credentials::PreSharedKey {
            identity: "device".into(),
            key: vec![1; 16],
        };
        let account = SecurityAccount::server(1, format!("coaps://{address}"), credentials);
        AccountConnector::new(&account).unwrap()
    };
    let connect = async |connector: &AccountConnector| {
        let connecting = connector.connect(ProtocolVersion::V1_1);
        timeout(SOON, connecting).await.unwrap().unwrap()
    };
    let first = account(here);
    connect(&first).await;
    for (address, full_handshakes) in [(here, 1), (there, 2), (here, 2)] {
        let mut next = account(address);
        next.go_on_from(&first);
        connect(&next).await;
        assert_eq!(kept.full_handshakes(), full_handshakes, "{address}");
    }
}

/// A client that leads its server to the authority, and the list that it goes by.
fn with_list(server: SocketAddr) -> (DtlsConnector, RevokedCertificates) {
    let revoked = RevokedCertificates::new();
    let checks = CertificateChecks::new().with_revoked(revoked.clone());
    let expected = ServerCertificate::signed_by(authority()).unwrap();
    let expected = expected.with_server_name("lwm2m.example.com");
    let expected = expected.with_checks(checks);
    let own = signed("device", &DEVICE);
    let connector = DtlsConnector::with_certificate(&server.to_string(), own, expected);
    (connector.unwrap(), revoked)
}

fn revoked_server() -> RevokedCertificate {
    with_key_of(&signed("lwm2m.example.com", &SERVER))
}

fn with_key_of(own: &CertificateKeyPair) -> RevokedCertificate {
    RevokedCertificate::with_public_key(
        Sha256::digest(own.certificate().public_key().as_der()).into(),
    )
}

/// LwM2M Transport 1.1.1, section 5.2.8.6.
#[tokio::test]
async fn a_connection_ends_when_the_certificate_of_its_server_is_revoked_and_no_other_is_made() {
    let (_server, mut events, address) = serve(bind_with_authority().await).await;
    let (connector, revoked) = with_list(address);
    let connect = async || {
        let connecting = connector.connect(ProtocolVersion::V1_1);
        timeout(SOON, connecting).await.unwrap()
    };
    let mut buffer = [0; 100];
    for is_waiting in [true, false] {
        // The second goes on with the session of the first connection after that was revoked.
        let mut connection = connect().await.unwrap();
        assert!(!connection.is_resumed());
        let revoke = async {
            tokio::task::yield_now().await;
            revoked.add(revoked_server());
        };
        let error = if is_waiting {
            let receive = timeout(SOON, connection.receive(&mut buffer));
            tokio::join!(receive, revoke).0.unwrap().unwrap_err()
        } else {
            revoke.await;
            let error = connection.send(b"hello").await.unwrap_err();
            let next = connection.receive_or_alert(&mut buffer).await.unwrap_err();
            assert_eq!(next.kind(), error.kind());
            error
        };
        assert_eq!(error.kind(), ErrorKind::PermissionDenied);
        assert!(error.to_string().contains("revoked"), "{error}");
        let error = connect().await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::PermissionDenied);
        assert!(error.to_string().contains("revoked"), "{error}");
        revoked.replace([]);
    }
    assert!(events.try_recv().is_err());
}

/// The client goes on trying as after any handshake that failed, and is there again once it may.
#[tokio::test]
async fn a_registration_ends_when_the_certificate_of_the_server_is_revoked() {
    let (_server, mut registered, address) = serve(bind_with_authority().await).await;
    let (connector, revoked) = with_list(address);
    let (client, mut events) = start_with(connector, Register::new("device", 300)).await;
    self::registered(&mut events).await;
    let event = registered.recv().await.unwrap();
    assert!(matches!(event, Event::Registered { .. }), "{event:?}");

    revoked.add(revoked_server());
    // First the session, and then the handshake of the next.
    let mut ended = 0;
    while ended < 2 {
        let event = timeout(SOON, events.recv()).await.unwrap().unwrap();
        if let ClientEvent::Disconnected(error) = event {
            assert_eq!(error.kind(), ErrorKind::PermissionDenied);
            assert!(error.to_string().contains("revoked"), "{error}");
            ended += 1;
        }
    }
    assert!(!client.is_registered().await.unwrap());
    revoked.replace([]);
    client.register().await.unwrap();
    self::registered(&mut events).await;
}

/// It only waits for a client that sends nothing, and has nothing to send itself.
#[tokio::test]
async fn a_change_of_the_list_wakes_a_server_that_waits() {
    let revoked = RevokedCertificates::new();
    let checks = CertificateChecks::new().with_revoked(revoked.clone());
    let mut server = bind_with(checks).await;
    let address = server.local_addr().unwrap();
    let serving = tokio::spawn(async move {
        let mut buffer = [0; 100];
        loop {
            let (length, from) = server.receive(&mut buffer).await.unwrap();
            server.send(&from, &buffer[..length]).await.unwrap();
        }
    });
    let connector = signed_connector(address, signed("device", &DEVICE), "lwm2m.example.com");
    let mut peer = Peer::connect(&connector).await;
    peer.send(&ping()).await;
    peer.receive().await;
    revoked.add(with_key_of(&signed("device", &DEVICE)));
    assert_eq!(peer.closed().await, Some(Alert(0)));
    serving.abort();
}

#[tokio::test]
async fn a_server_ends_the_session_of_a_client_whose_certificate_is_revoked() {
    let revoked = RevokedCertificates::new();
    let checks = CertificateChecks::new().with_revoked(revoked.clone());
    let (server, _events, address) = serve(bind_with(checks).await).await;
    let connector = |name, keys| signed_connector(address, signed(name, keys), "lwm2m.example.com");
    let mut other = Peer::connect(&connector("other", &OTHER)).await;
    other.register_as("other").await;
    let device = connector("device", &DEVICE);
    let mut peer = Peer::connect(&device).await;
    peer.register_as("device").await;
    let registration = self::device(&server, "device").await;
    let read = server.read("device", BATTERY);
    tokio::pin!(read);
    let asked = tokio::select! {
        biased;
        ended = &mut read => panic!("{ended:?}"),
        asked = peer.receive() => asked,
    };
    peer.acknowledge(&asked).await;

    revoked.add(with_key_of(&signed("device", &DEVICE)));
    assert_eq!(peer.closed().await, Some(Alert(0)));
    let refused = timeout(SOON, device.connect(ProtocolVersion::V1_1)).await;
    assert_eq!(Alert::of(&refused.unwrap().unwrap_err()), Some(Alert(44)));
    // As with any client that has gone, its registration is there until it is over or removed.
    server.remove(registration.id).await.unwrap().unwrap();
    let error = timeout(SOON, read).await.unwrap().unwrap_err();
    assert!(
        matches!(error, ServerError::Request(RequestError::NotRegistered)),
        "{error:?}"
    );
    let answer = other.confirm(ping()).await;
    assert_eq!(answer.header.get_type(), MessageType::Reset);
}

/// For an application that decides by itself.
#[tokio::test]
async fn an_application_ends_the_session_of_a_client() {
    let transport = bind_for_all().await;
    let handle = transport.handle();
    let (server, _events, address) = serve(transport).await;
    let mut other = Peer::register(address, "other").await;
    for (name, connector) in [
        ("device", connector(address, "device")),
        ("raw", raw_connector(address, &DEVICE, &SERVER)),
        ("certified", certified_connector(address, &DEVICE, &SERVER)),
    ] {
        let mut peer = Peer::connect(&connector).await;
        peer.register_as(name).await;
        let registration = device(&server, name).await;
        let end = || timeout(SOON, handle.end_session(registration.address.identity()));
        assert!(end().await.unwrap().unwrap(), "{name}");
        assert_eq!(peer.closed().await, Some(Alert(0)), "{name}");
        assert!(!end().await.unwrap().unwrap(), "{name}");
        // The credentials still let it in.
        let mut peer = Peer::connect(&connector).await;
        let created = peer.register_as(name).await;
        assert_eq!(created.header.get_code(), "2.01", "{name}");
    }
    let answer = other.confirm(ping()).await;
    assert_eq!(answer.header.get_type(), MessageType::Reset);
}

/// What a connector was asked to forget: when, and when there is something to forget next.
type Forgotten = (tokio::time::Instant, Option<tokio::time::Instant>);

/// A connector that tells what it was asked to forget.
struct Told(AccountConnector, mpsc::UnboundedSender<Forgotten>);

impl Connector for Told {
    type Connection = AccountConnection;

    async fn connect(&self, version: ProtocolVersion) -> std::io::Result<AccountConnection> {
        self.0.connect(version).await
    }

    fn forget_old(&self) -> Option<tokio::time::Instant> {
        let next = self.0.forget_old();
        let _ = self.1.send((tokio::time::Instant::now(), next));
        next
    }
}

fn account(server: SocketAddr) -> SecurityAccount {
    SecurityAccount::server(1, format!("coaps://{server}"), credentials())
}

fn credentials() -> Credentials {
    Credentials::PreSharedKey {
        identity: "device".into(),
        key: vec![1; 16],
    }
}

/// Lets a day go by, in which nothing else is due, and waits until the session was forgotten at its end.
async fn is_forgotten_after_a_day(mut told: mpsc::UnboundedReceiver<Forgotten>) {
    let start = tokio::time::Instant::now();
    tokio::time::pause();
    let mut end = None;
    loop {
        // That time is over at once when nothing else is to come.
        let heard = timeout(Duration::from_secs(40 * 60 * 60), told.recv());
        let (at, next) = heard.await.unwrap().unwrap();
        match (next, end) {
            (Some(_), _) => end = next,
            (None, None) => {}
            (None, Some(end)) => {
                let hour = Duration::from_secs(60 * 60);
                assert!(at >= end && at < end + Duration::from_secs(1));
                assert!(end > start + 23 * hour && end <= start + 24 * hour);
                return;
            }
        }
    }
}

/// RFC 5246, appendix F.1.4. The client does nothing else any more.
#[tokio::test]
async fn a_client_forgets_its_last_session_after_a_day() {
    let transport = DtlsServer::bind("127.0.0.1:0", key).await.unwrap();
    let (_server, _events, address) = serve(transport).await;
    let (sender, told) = mpsc::unbounded_channel();
    let connector = Told(AccountConnector::new(&account(address)).unwrap(), sender);
    let objects = (ServerObject::new(1, 300), Device::default());
    let (client, driver) = Client::new(connector, Register::new("device", 300), objects).unwrap();
    tokio::spawn(driver.run());
    client.register().await.unwrap();
    client.deregister().await.unwrap();
    is_forgotten_after_a_day(told).await;
}

/// RFC 5246, appendix F.1.4. The endpoint is registered, and its next Update is only due later.
#[tokio::test]
async fn an_endpoint_forgets_its_last_session_after_a_day() {
    let transport = DtlsServer::bind("127.0.0.1:0", key).await.unwrap();
    let (_server, mut events, address) = serve(transport).await;
    let (sender, told) = mpsc::unbounded_channel();
    let (endpoint, driver) = Endpoint::new(
        move |objects: &(Security, ServerObject, Device), instance| {
            let account = &objects.0.accounts[&instance];
            AccountConnector::new(account).map(|connector| Told(connector, sender.clone()))
        },
        Register::new("device", 3 * 86_400),
        (
            Security::new(account(address)),
            ServerObject::new(1, 3 * 86_400),
            Device::default(),
        ),
        EndpointConfig::default(),
    )
    .unwrap();
    tokio::spawn(driver.run());
    endpoint.start().await.unwrap();
    let event = timeout(SOON, events.recv()).await.unwrap().unwrap();
    assert!(matches!(event, Event::Registered { .. }), "{event:?}");
    is_forgotten_after_a_day(told).await;
}

/// RFC 5246, appendix F.1.4. The bootstrap server does not answer, and the next attempt is two days later.
#[tokio::test]
async fn a_bootstrap_forgets_its_last_session_after_a_day() {
    let mut server = DtlsServer::bind("127.0.0.1:0", key).await.unwrap();
    let address = server.local_addr().unwrap();
    let (sender, told) = mpsc::unbounded_channel();
    let account = SecurityAccount::bootstrap(format!("coaps://{address}"), credentials());
    let connector = Told(AccountConnector::new(&account).unwrap(), sender);
    let mut config = default_bootstrap_config();
    config.retry.count = 1;
    config.retry.sequence_count = 2;
    config.retry.sequence_delay = Duration::from_secs(48 * 60 * 60);
    let request = BootstrapRequest::new("device");
    let bootstrap = Bootstrap::with_config(connector, request, config).unwrap();
    let mut objects = (
        Security::new(account),
        ServerObject::default(),
        Device::default(),
    );
    tokio::spawn(async move {
        let _ = bootstrap.run(&mut objects).await;
    });
    let mut buffer = [0; 1000];
    let request = timeout(SOON, server.receive(&mut buffer));
    request.await.unwrap().unwrap();
    is_forgotten_after_a_day(told).await;
}

/// RFC 5246, section 7.2.2, has it so after a fatal alert. Here it is so whatever the reason, as the
/// session may be why the handshake failed.
#[tokio::test]
async fn after_a_handshake_that_failed_the_next_one_is_a_full_one() {
    let kept = Kept::default();
    let mut server = kept.bind().await;
    let address = server.local_addr().unwrap();
    let connector = connector(address, "device");
    // The server only does something while it receives.
    let mut buffer = [0; 100];
    let connection = tokio::select! {
        connection = connector.connect(ProtocolVersion::V1_1) => connection.unwrap(),
        received = server.receive(&mut buffer) => panic!("{received:?}"),
    };
    drop(connection);
    // Somebody else answers there, with the alert internal_error.
    drop(server);
    let socket = UdpSocket::bind(address).await.unwrap();
    let forger = tokio::spawn(async move {
        loop {
            let (_, from) = socket.recv_from(&mut [0; 2048]).await.unwrap();
            socket.send_to(&plain_alert(80), from).await.unwrap();
        }
    });
    let failed = timeout(SOON, connector.connect(ProtocolVersion::V1_1)).await;
    assert!(failed.unwrap().is_err());
    forger.abort();
    let _ = forger.await;

    let credentials = DtlsCredentials::new().with_pre_shared_keys(key);
    let credentials = credentials.with_session_store(kept.clone());
    let server = DtlsServer::bind_with_credentials(address, credentials, DtlsConfig::default());
    let (_server, _events, _) = serve(server.await.unwrap()).await;
    let connection = timeout(SOON, connector.connect(ProtocolVersion::V1_1)).await;
    assert!(!connection.unwrap().unwrap().is_resumed());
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
        let mut connection = timeout(
            SOON,
            connector(address, identity).connect(ProtocolVersion::V1_1),
        )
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
    let error = connector.connect(ProtocolVersion::V1_1).await.unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
    assert!(start.elapsed() <= Duration::from_secs(60));
    // It has tried more than once.
    let mut hellos = 0;
    while silent.try_recv(&mut [0; 2048]).is_ok() {
        hellos += 1;
    }
    assert!(hellos > 3, "{hellos}");
}

/// A fatal alert with this description that is not encrypted (RFC 6347, section 4.1).
fn plain_alert(description: u8) -> [u8; 15] {
    [21, 254, 253, 0, 0, 0, 0, 0, 0, 0, 9, 0, 2, 2, description]
}

/// The same as a warning.
fn plain_warning(description: u8) -> [u8; 15] {
    let mut alert = plain_alert(description);
    alert[13] = 1;
    alert
}

/// Answers whatever comes with this alert.
async fn refuse_with(alert: u8) -> SocketAddr {
    answer_with(vec![plain_alert(alert)]).await
}

/// Answers whatever comes with each of these.
async fn answer_with(alerts: Vec<[u8; 15]>) -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = [0; 2048];
        loop {
            let (_, from) = socket.recv_from(&mut buffer).await.unwrap();
            for alert in &alerts {
                socket.send_to(alert, from).await.unwrap();
            }
        }
    });
    address
}

/// LwM2M Transport 1.1, section 5.2.9.
#[tokio::test]
async fn an_alert_ends_a_handshake_at_once() {
    for alert in [plain_alert(48), plain_alert(115), plain_warning(0)] {
        // A warning before it ends nothing, and what comes after it is not looked at.
        let server = answer_with(vec![plain_warning(112), alert, plain_alert(40)]).await;
        let connector = connector(server, "device");
        let error = timeout(SOON, connector.connect(ProtocolVersion::V1_1)).await;
        let error = error.unwrap().unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::ConnectionAborted);
        assert_eq!(Alert::of(&error), Some(Alert(alert[14])));
        assert_eq!(Alert::last_before(&error), Some(Alert(alert[14])));
    }
}

#[tokio::test]
async fn the_first_alert_in_a_datagram_that_ends_a_handshake_is_the_reason() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let (_, from) = socket.recv_from(&mut [0; 2048]).await.unwrap();
        let alerts = [
            plain_warning(112),
            plain_alert(110),
            plain_alert(48),
            plain_alert(40),
        ];
        socket.send_to(&alerts.concat(), from).await.unwrap();
        std::future::pending::<()>().await;
    });
    let connector = connector(address, "device");
    let error = timeout(SOON, connector.connect(ProtocolVersion::V1_1)).await;
    let error = error.unwrap().unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::ConnectionAborted);
    assert_eq!(Alert::of(&error), Some(Alert(48)));
}

/// The table in LwM2M Transport 1.1, section 5.2.9, asks for no more, and LwM2M 1.0 has no such
/// table.
#[tokio::test(start_paused = true)]
async fn an_alert_ends_only_the_handshakes_that_the_text_ends() {
    for (alert, ends) in [
        // "Retry", with internal_error under the number that it has.
        (plain_alert(40), true),
        (plain_alert(80), true),
        // "Fail".
        (plain_alert(48), true),
        (plain_alert(115), true),
        // These are warnings by themselves.
        (plain_warning(0), true),
        (plain_warning(90), true),
        (plain_warning(100), true),
        // "Ignore".
        (plain_alert(30), false),
        (plain_alert(41), false),
        (plain_alert(60), false),
        (plain_alert(110), false),
        // Not in the table.
        (plain_alert(109), false),
        (plain_alert(120), false),
        // Only a warning.
        (plain_warning(115), false),
    ] {
        for version in [ProtocolVersion::V1_0, ProtocolVersion::V1_1] {
            let connector = connector(answer_with(vec![alert]).await, "device");
            let error = connector.connect(version).await.unwrap_err();
            let ends = ends && version == ProtocolVersion::V1_1;
            let kind = match ends {
                true => std::io::ErrorKind::ConnectionAborted,
                false => std::io::ErrorKind::TimedOut,
            };
            assert_eq!(error.kind(), kind, "{alert:?}, {version:?}");
            // One that ends nothing is the reason only when it is fatal.
            let reason = (ends || alert[13] == 2).then_some(Alert(alert[14]));
            assert_eq!(Alert::of(&error), reason, "{alert:?}, {version:?}");
            assert_eq!(Alert::last_before(&error), Some(Alert(alert[14])));
        }
    }
}

#[tokio::test(start_paused = true)]
async fn an_alert_is_why_a_handshake_failed_but_does_not_end_one_that_outlasts_it() {
    let start = tokio::time::Instant::now();
    let connector = connector(refuse_with(115).await, "device").outlast_alerts();
    let error = connector.connect(ProtocolVersion::V1_1).await.unwrap_err();
    assert_eq!(Alert::of(&error), Some(Alert(115)));
    assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
    // The server might still have answered.
    assert!(start.elapsed() > Duration::from_secs(30));
}

#[tokio::test(start_paused = true)]
async fn a_forged_alert_does_not_hide_why_a_handshake_failed() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let (_, from) = socket.recv_from(&mut [0; 2048]).await.unwrap();
        socket.send_to(&plain_alert(115), from).await.unwrap();
        // A ServerHello with TLS_RSA_WITH_NULL_MD5, which nobody has asked for.
        let mut hello = vec![22, 254, 253, 0, 0, 0, 0, 0, 0, 0, 1, 0, 50];
        hello.extend([2, 0, 0, 38, 0, 0, 0, 0, 0, 0, 0, 38, 254, 253]);
        hello.extend([7; 32]);
        hello.extend([0, 0, 1, 0]);
        socket.send_to(&hello, from).await.unwrap();
        std::future::pending::<()>().await;
    });
    let connector = connector(address, "device").outlast_alerts();
    let error = connector.connect(ProtocolVersion::V1_1).await.unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::ConnectionAborted);
    assert_eq!(Alert::of(&error), None, "{error}");
    assert_eq!(Alert::last_before(&error), Some(Alert(115)));
}

#[tokio::test(start_paused = true)]
async fn a_warning_is_not_why_a_handshake_failed_and_hides_nothing() {
    for (alerts, reason) in [
        // Only the bootstrap server could help a client whose server says 115.
        (vec![plain_warning(115)], None),
        (vec![plain_alert(115), plain_warning(90)], Some(Alert(115))),
    ] {
        let last = Alert(alerts.last().unwrap()[14]);
        let connector = connector(answer_with(alerts).await, "device").outlast_alerts();
        let error = connector.connect(ProtocolVersion::V1_1).await.unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        assert_eq!(Alert::of(&error), reason);
        assert_eq!(Alert::last_before(&error), Some(last));
    }
}

#[tokio::test]
async fn nobody_can_stop_a_handshake_that_outlasts_alerts_with_a_forged_one() {
    let transport = DtlsServer::bind("127.0.0.1:0", key).await.unwrap();
    let (_server, _events, address) = serve(transport).await;
    // Somebody whose alert is there before each answer of the server.
    let near = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let far = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    far.connect(address).await.unwrap();
    let relay = near.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut sent, mut answered) = ([0; 2048], [0; 2048]);
        let mut client = None;
        loop {
            tokio::select! {
                received = near.recv_from(&mut sent) => {
                    let (length, from) = received.unwrap();
                    client = Some(from);
                    near.send_to(&plain_alert(115), from).await.unwrap();
                    far.send(&sent[..length]).await.unwrap();
                }
                received = far.recv(&mut answered) => {
                    let answer = &answered[..received.unwrap()];
                    near.send_to(&plain_alert(49), client.unwrap()).await.unwrap();
                    // Another is in the same datagram.
                    let answer = [answer, &plain_alert(48)].concat();
                    near.send_to(&answer, client.unwrap()).await.unwrap();
                }
            }
        }
    });
    let connector = connector(relay, "device").outlast_alerts();
    let (client, mut events) = start_with(connector, Register::new("device", 300)).await;
    // Nothing happens before it.
    let first = timeout(SOON, events.recv()).await.unwrap().unwrap();
    assert!(
        matches!(first, ClientEvent::Client(Said::Registered)),
        "{first:?}"
    );
    client.update().await.unwrap();
    wait_for(&mut events, |event| *event == Said::Updated).await;
    let alert = client.with_objects(|objects| objects.0.accounts[&0].tls_alert);
    // It is the last that came, and has ended nothing.
    assert_eq!(alert.await.unwrap(), Some(48));
}

/// In a session a warning is noted when it is protected, and ends nothing.
#[tokio::test]
async fn the_server_object_has_a_warning_of_a_session_that_goes_on() {
    let mut server = Warner::bind().await;
    let address = server.socket.local_addr().unwrap();
    let (client, mut events) = start(address, "device", Register::new("device", 300)).await;
    let register = server.receive().await;
    // This one is of a handshake, and that is over.
    server.send(&plain_alert(115)).await;
    let warning = server.warn(90);
    server.send(&warning).await;
    // The answer comes in the same session, after both.
    server.answer(&register, ResponseType::Created).await;
    let first = timeout(SOON, events.recv()).await.unwrap().unwrap();
    assert!(
        matches!(first, ClientEvent::Client(Said::Registered)),
        "{first:?}"
    );
    let alert = client.with_objects(|objects| objects.0.accounts[&0].tls_alert);
    assert_eq!(alert.await.unwrap(), Some(90));

    // Not one that anyone can send, and not the same again.
    server.send(&plain_alert(115)).await;
    let other = server.warn(100);
    server.send(&other).await;
    server.send(&plain_warning(115)).await;
    server.send(&warning).await;
    client.update().await.unwrap();
    let update = server.receive().await;
    server.answer(&update, ResponseType::Changed).await;
    wait_for(&mut events, |event| *event == Said::Updated).await;
    let alert = client.with_objects(|objects| objects.0.accounts[&0].tls_alert);
    assert_eq!(alert.await.unwrap(), Some(100));
}

/// The same with an [`Endpoint`], whose connections are those of an account.
#[tokio::test]
async fn an_endpoint_notes_a_warning_of_a_session_that_goes_on() {
    let mut server = Warner::bind().await;
    let uri = format!("coaps://{}", server.socket.local_addr().unwrap());
    let credentials = Credentials::PreSharedKey {
        identity: "device".into(),
        key: vec![1; 16],
    };
    let security = Security::new(SecurityAccount::server(1, uri, credentials));
    let objects = (security, ServerObject::new(1, 300), Device::default());
    let (endpoint, driver) = Endpoint::new(
        |objects: &(Security, ServerObject, Device), instance| {
            AccountConnector::new(&objects.0.accounts[&instance])
        },
        Register::new("device", 300),
        objects,
        EndpointConfig::default(),
    )
    .unwrap();
    let mut events = endpoint.events().unwrap();
    tokio::spawn(driver.run());
    endpoint.start().await.unwrap();
    let register = server.receive().await;
    let warning = server.warn(90);
    server.send(&warning).await;
    // The answer comes after it, in the same session.
    server.answer(&register, ResponseType::Created).await;
    let first = timeout(SOON, events.recv()).await.unwrap().unwrap();
    assert!(
        matches!(
            first,
            EndpointEvent::Endpoint(EndpointSaid::Server {
                short_server_id: 1,
                event: Said::Registered,
                ..
            })
        ),
        "{first:?}"
    );
    let alert = endpoint.with_objects(|objects| objects.1.accounts[&0].tls_alert);
    assert_eq!(alert.await.unwrap(), Some(90));
}

/// The version has to go from the [`Endpoint`] through its [`AccountConnector`] to the check of the
/// certificate (LwM2M 1.0.2, section 7.1.9).
#[tokio::test]
async fn an_endpoint_of_lwm2m_1_0_needs_the_name_of_a_server_that_it_knows_in_full() {
    let (_server, _events, address) = serve(bind_for_all().await).await;
    for (version, name, registers) in [
        (ProtocolVersion::V1_0, None, false),
        (ProtocolVersion::V1_0, Some("server"), true),
        (ProtocolVersion::V1_1, None, true),
    ] {
        let credentials = Credentials::Certificate {
            certificate: certified("own", &DEVICE).certificate().as_der().to_vec(),
            private_key: DEVICE.private(),
            server_certificate: certified("server", &SERVER).certificate().as_der().to_vec(),
        };
        let mut account = SecurityAccount::server(1, format!("coaps://{address}"), credentials);
        account.handshake.server_name = name.map(Into::into);
        let mut parameters = Register::new("certified", 300);
        parameters.version = version;
        let (endpoint, driver) = Endpoint::new(
            |objects: &(Security, ServerObject, Device), instance| {
                AccountConnector::new(&objects.0.accounts[&instance])
            },
            parameters,
            (
                Security::new(account),
                ServerObject::new(1, 300),
                Device::default(),
            ),
            EndpointConfig::default(),
        )
        .unwrap();
        let mut events = endpoint.events().unwrap();
        tokio::spawn(driver.run());
        endpoint.start().await.unwrap();
        let first = timeout(SOON, events.recv()).await.unwrap().unwrap();
        match &first {
            EndpointEvent::Disconnected { error, .. } if !registers => {
                assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
            }
            EndpointEvent::Endpoint(EndpointSaid::Server {
                event: Said::Registered,
                ..
            }) if registers => {}
            _ => panic!("{version:?}, {name:?}: {first:?}"),
        }
    }
}

/// One end of a session with one client that can send warnings.
struct Warner {
    socket: UdpSocket,
    session: Dtls,
    client: Option<SocketAddr>,
}

struct Known;

impl PskResolver for Known {
    fn resolve(&self, identity: &[u8]) -> Option<Vec<u8>> {
        (identity == b"device").then(|| vec![1; 16])
    }
}

impl Warner {
    async fn bind() -> Self {
        let config = dtls::Config::builder()
            .with_crypto_provider(warnings::provider())
            .with_psk_server(None, Arc::new(Known));
        let config = Arc::new(config.build().unwrap());
        Self {
            socket: UdpSocket::bind("127.0.0.1:0").await.unwrap(),
            session: Dtls::new_12_psk(config, Instant::now()),
            client: None,
        }
    }

    async fn send(&self, datagram: &[u8]) {
        let client = self.client.unwrap();
        self.socket.send_to(datagram, client).await.unwrap();
    }

    /// What there is to send, and what has come.
    fn poll(&mut self) -> (Vec<Vec<u8>>, Option<Vec<u8>>) {
        let (mut datagrams, mut received) = (Vec::new(), None);
        let mut buffer = [0; 2048];
        loop {
            match self.session.poll_output(&mut buffer) {
                Output::Packet(datagram) => datagrams.push(datagram.to_vec()),
                Output::ApplicationData(data) => received = Some(data.to_vec()),
                Output::Timeout(_) => return (datagrams, received),
                _ => {}
            }
        }
    }

    /// The next message of the client.
    async fn receive(&mut self) -> Vec<u8> {
        let mut buffer = [0; 2048];
        loop {
            let received = timeout(SOON, self.socket.recv_from(&mut buffer)).await;
            let (length, from) = received.unwrap().unwrap();
            self.client = Some(from);
            self.session.handle_timeout(Instant::now()).unwrap();
            self.session.handle_packet(&buffer[..length]).unwrap();
            let (datagrams, received) = self.poll();
            for datagram in datagrams {
                self.send(&datagram).await;
            }
            if let Some(received) = received {
                return received;
            }
        }
    }

    async fn answer(&mut self, request: &[u8], code: ResponseType) {
        let request = Packet::from_bytes(request).unwrap();
        let mut answer = Packet::new();
        answer.header.set_type(MessageType::Acknowledgement);
        answer.header.message_id = request.header.message_id;
        answer.header.code = MessageClass::Response(code);
        answer.set_token(request.get_token().to_vec());
        if code == ResponseType::Created {
            answer.add_option(CoapOption::LocationPath, b"rd".to_vec());
            answer.add_option(CoapOption::LocationPath, b"1".to_vec());
        }
        let answer = self.protect(&answer.to_bytes().unwrap());
        self.send(&answer).await;
    }

    fn protect(&mut self, data: &[u8]) -> Vec<u8> {
        self.session.send_application_data(data).unwrap();
        self.poll().0.pop().unwrap()
    }

    fn warn(&mut self, description: u8) -> Vec<u8> {
        warnings::as_alert(self.protect(&[1, description]))
    }
}

#[tokio::test(start_paused = true)]
async fn the_server_object_of_a_client_has_the_alert() {
    let address = refuse_with(48).await;
    let (client, mut events) = start(address, "device", Register::new("device", 300)).await;
    let event = events.recv().await.unwrap();
    let ClientEvent::Disconnected(error) = event else {
        panic!("{event:?}");
    };
    assert_eq!(Alert::of(&error), Some(Alert(48)));
    let alert = client.with_objects(|objects| objects.0.accounts[&0].tls_alert);
    assert_eq!(alert.await.unwrap(), Some(48));
}

#[tokio::test]
async fn a_server_that_closes_the_session_has_sent_an_alert_too() {
    let transport = DtlsServer::bind("127.0.0.1:0", key).await.unwrap();
    let address = transport.local_addr().unwrap();
    let (server, driver) = Server::new(transport, Config::default());
    let driver = tokio::spawn(driver.run());
    let mut device = Peer::register(address, "device").await;
    drop(server);
    driver.await.unwrap();
    let closed = timeout(SOON, device.connection.receive(&mut [0; 100])).await;
    assert_eq!(Alert::of(&closed.unwrap().unwrap_err()), Some(Alert(0)));
}

/// A device made by hand.
struct Peer {
    connection: <DtlsConnector as Connector>::Connection,
    message_id: u16,
}

impl Peer {
    /// Registers in a session of its own.
    async fn register(server: SocketAddr, identity: &str) -> Self {
        let mut peer = Self::connect(&connector(server, identity)).await;
        let created = peer.register_as(identity).await;
        assert_eq!(created.header.get_code(), "2.01");
        peer
    }

    async fn connect(connector: &DtlsConnector) -> Self {
        Self {
            connection: timeout(SOON, connector.connect(ProtocolVersion::V1_1))
                .await
                .unwrap()
                .unwrap(),
            message_id: 0,
        }
    }

    async fn register_as(&mut self, name: &str) -> Packet {
        let mut register = Packet::new();
        register.header.code = MessageClass::Request(RequestType::Post);
        register.add_option(CoapOption::UriPath, b"rd".to_vec());
        let parameters = Register::new(name, 300);
        parameters.write(&mut register).unwrap();
        register.payload = b"</3/0>".to_vec();
        self.confirm(register).await
    }

    /// An Update of the registration that this answer made, or a De-register.
    async fn change(&mut self, method: RequestType, created: &Packet) -> String {
        let mut request = Packet::new();
        request.header.code = MessageClass::Request(method);
        for part in created.get_option(CoapOption::LocationPath).unwrap() {
            request.add_option(CoapOption::UriPath, part.clone());
        }
        self.confirm(request).await.header.get_code()
    }

    /// Waits until the server ends the session, and gives the alert that says so.
    async fn closed(&mut self) -> Option<Alert> {
        let mut buffer = [0; 1500];
        let ended = timeout(SOON, self.connection.receive(&mut buffer)).await;
        Alert::of(&ended.unwrap().unwrap_err())
    }

    async fn receive(&mut self) -> Packet {
        let mut buffer = [0; 1500];
        let length = timeout(SOON, self.connection.receive(&mut buffer)).await;
        Packet::from_bytes(&buffer[..length.unwrap().unwrap()]).unwrap()
    }

    async fn send(&mut self, packet: &Packet) {
        let datagram = packet.to_bytes().unwrap();
        self.connection.send(&datagram).await.unwrap();
    }

    /// Sends a confirmable message, and gives its ID.
    async fn confirmable(&mut self, mut packet: Packet) -> u16 {
        self.message_id += 1;
        packet.header.set_type(MessageType::Confirmable);
        packet.header.message_id = self.message_id;
        self.send(&packet).await;
        self.message_id
    }

    /// Sends a confirmable message, and gives what the server says to it.
    async fn confirm(&mut self, packet: Packet) -> Packet {
        let id = self.confirmable(packet).await;
        let answer = self.receive().await;
        assert_eq!(answer.header.message_id, id);
        answer
    }

    /// Says that this has come, and no more. The server knows it when this ends.
    async fn acknowledge(&mut self, request: &Packet) {
        let mut acknowledgement = ping();
        (acknowledgement.header).set_type(MessageType::Acknowledgement);
        acknowledgement.header.message_id = request.header.message_id;
        self.send(&acknowledgement).await;
        let answer = self.confirm(ping()).await;
        assert_eq!(answer.header.get_type(), MessageType::Reset);
    }

    /// Answers the request to observe, and gives it.
    async fn observed(&mut self) -> Packet {
        let asked = self.receive().await;
        assert_eq!(observe::action(&asked), Some(observe::Action::Register));
        let mut answer = level(&asked, 100);
        answer.header.set_type(MessageType::Acknowledgement);
        answer.header.message_id = asked.header.message_id;
        self.send(&answer).await;
        asked
    }
}

const BATTERY: Path = Path::Resource(3, 0, 9);

/// The sequence number falls with the level.
fn level(request: &Packet, level: u8) -> Packet {
    let mut packet = Packet::new();
    packet.header.code = MessageClass::Response(ResponseType::Content);
    packet.set_token(request.get_token().to_vec());
    observe::set_sequence(&mut packet, 100 - u32::from(level));
    packet.add_option(CoapOption::ContentFormat, vec![]);
    packet.payload = level.to_string().into();
    packet
}

fn levels(level: i64) -> Vec<Node> {
    vec![Node::new(BATTERY, Value::Integer(level))]
}

/// RFC 7252, section 6.4, for the coaps of section 6.2.
#[tokio::test]
async fn a_request_over_dtls_names_the_host_of_its_server() {
    // The name may have an IPv6 address too.
    let mut server = DtlsServer::bind("[::]:0", key).await.unwrap();
    let port = server.local_addr().unwrap().port();
    let credentials = Credentials::PreSharedKey {
        identity: "device".into(),
        key: vec![1; 16],
    };
    let uri = format!("coaps://localhost:{port}");
    let account = SecurityAccount::server(1, uri, credentials);
    let connector = DtlsConnector::new(
        &format!("LocalHost:{port}"),
        "device",
        key(b"device").unwrap(),
    );
    let objects = || (ServerObject::new(1, 300), Device::default());
    let register = || Register::new("device", 300);

    let (client, driver) = Client::new(connector.unwrap(), register(), objects()).unwrap();
    let first = tokio::spawn(driver.run());
    client.register().await.unwrap();
    assert_eq!(
        next_host(&mut server).await.as_deref(),
        Some(&b"localhost"[..])
    );
    first.abort();

    let connector = AccountConnector::new(&account).unwrap();
    let (client, driver) = Client::new(connector, register(), objects()).unwrap();
    tokio::spawn(driver.run());
    client.register().await.unwrap();
    assert_eq!(
        next_host(&mut server).await.as_deref(),
        Some(&b"localhost"[..])
    );
}

/// The Uri-Host option of the next request.
async fn next_host(server: &mut DtlsServer) -> Option<Vec<u8>> {
    let mut buffer = [0; 1500];
    let received = timeout(SOON, server.receive(&mut buffer)).await;
    let (length, _) = received.unwrap().unwrap();
    let request = Packet::from_bytes(&buffer[..length]).unwrap();
    request.get_first_option(CoapOption::UriHost).cloned()
}

/// LwM2M Transport 1.1, section 5.2.6: a name is that of one identity, and so is its registration.
#[tokio::test]
async fn no_identity_updates_or_ends_the_registration_of_another() {
    let transport = DtlsServer::bind("127.0.0.1:0", key).await.unwrap();
    let (server, _events, address) = serve(transport).await;
    let mut owner = Peer::register(address, "device").await;
    let before = device(&server, "device").await;
    let of_the_owner = |method| {
        let mut request = Packet::new();
        request.header.code = MessageClass::Request(method);
        request.add_option(CoapOption::UriPath, b"rd".to_vec());
        request.add_option(CoapOption::UriPath, before.id.to_string().into_bytes());
        request
    };
    let mut shorter = of_the_owner(RequestType::Post);
    shorter.add_option(CoapOption::UriQuery, b"lt=60".to_vec());

    for identity in ["other", "nobody"] {
        let mut another = Peer::register(address, identity).await;
        for request in [&shorter, &of_the_owner(RequestType::Delete)] {
            let answer = another.confirm(request.clone()).await;
            assert_eq!(answer.header.get_code(), "4.04", "{identity}");
            assert_eq!(device(&server, "device").await, before);
        }
    }

    assert_eq!(owner.confirm(shorter).await.header.get_code(), "2.04");
    let ended = owner.confirm(of_the_owner(RequestType::Delete)).await;
    assert_eq!(ended.header.get_code(), "2.02");
    assert_eq!(server.by_endpoint("device").await.unwrap(), None);
}

/// A Write that takes more than the 247 seconds for which a request can be outstanding, at a byte a second.
fn firmware() -> Vec<Node> {
    let package = Value::Opaque(vec![0; 600]);
    vec![Node::new(Path::Resource(5, 0, 0), package)]
}

fn ping() -> Packet {
    let mut ping = Packet::new();
    ping.header.code = MessageClass::Empty;
    ping
}

/// RFC 7252, section 4.7: PROBING_RATE is for the device, which is the same one in its next session.
#[tokio::test]
async fn a_device_that_does_not_respond_is_sent_no_more_in_its_next_session() {
    let (server, _events, address) = serve(bind_for_all().await).await;
    let mut other = Peer::register(address, "other").await;
    for (name, connector) in [
        ("device", connector(address, "device")),
        ("raw", raw_connector(address, &DEVICE, &SERVER)),
        ("certified", certified_connector(address, &DEVICE, &SERVER)),
    ] {
        let mut silent = Peer::connect(&connector).await;
        silent.register_as(name).await;
        let writes = server.write(name, Path::Resource(5, 0, 0), firmware());
        let write = tokio::select! {
            biased;
            ended = writes => panic!("{ended:?}"),
            write = silent.receive() => write,
        };
        silent.acknowledge(&write).await;

        let mut silent = Peer::connect(&connector).await;
        let created = silent.register_as(name).await;
        assert_eq!(created.header.get_code(), "2.01");
        let held = server.write(name, Path::Resource(5, 0, 0), firmware());
        let goes = server.write("other", Path::Resource(5, 0, 0), firmware());
        tokio::pin!(held, goes);
        // The server comes to the second after the first.
        let write = tokio::select! {
            biased;
            ended = &mut held => panic!("{ended:?}"),
            ended = &mut goes => panic!("{ended:?}"),
            write = other.receive() => write,
        };
        let mut done = Packet::new();
        done.header.set_type(MessageType::Acknowledgement);
        done.header.code = MessageClass::Response(ResponseType::Changed);
        done.header.message_id = write.header.message_id;
        done.set_token(write.get_token().to_vec());
        other.send(&done).await;
        timeout(SOON, goes).await.unwrap().unwrap();
        let answer = silent.confirm(ping()).await;
        assert_eq!(answer.header.get_type(), MessageType::Reset, "{name}");
    }
}

#[tokio::test]
async fn an_observation_takes_values_only_from_its_session_and_goes_on_in_the_next() {
    let transport = DtlsServer::bind("127.0.0.1:0", key).await.unwrap();
    let (server, _events, address) = serve(transport).await;
    let mut device = Peer::register(address, "device").await;
    let mut other = Peer::register(address, "other").await;

    let (observed, asked) = tokio::join!(server.observe("device", BATTERY), device.observed());
    let (first, mut notifications) = observed.unwrap();
    assert_eq!(first, levels(100));

    // Nothing answers it, and a ping after it (RFC 7252, section 1.2) shows that it was received.
    other.confirmable(level(&asked, 50)).await;
    let mut ping = Packet::new();
    ping.header.code = MessageClass::Empty;
    let answer = other.confirm(ping).await;
    assert_eq!(answer.header.get_type(), MessageType::Reset);
    let answer = device.confirm(level(&asked, 99)).await;
    assert_eq!(answer.header.get_type(), MessageType::Acknowledgement);
    let next = timeout(SOON, notifications.next()).await.unwrap();
    assert_eq!(next, Some(Notification::Values(levels(99))));

    let mut device = Peer::register(address, "device").await;
    let again = device.observed().await;
    assert_ne!(again.get_token(), asked.get_token());
    let next = timeout(SOON, notifications.next()).await.unwrap();
    assert_eq!(next, Some(Notification::Values(levels(100))));
}
