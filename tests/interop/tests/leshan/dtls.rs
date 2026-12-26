use std::io::ErrorKind;

use lwm2m_client::{
    Event as Said, Failure,
    objects::{Device, Server as ServerObject},
};
use lwm2m_core::{data::Node, path::Path, registration::Register, status::StatusCode};
use lwm2m_interop::{ClientCredentials, LeshanClient, LeshanServer, Network, file, soon};
use lwm2m_server::{Config, Event};
use lwm2m_tokio::{
    Alert, Certificate, CertificateChecks, CertificateKeyPair, Client, ClientEvent, Connector,
    DtlsConfig, DtlsConnector, DtlsCredentials, DtlsIdentity, DtlsPeer, DtlsServer, PreSharedKey,
    RawKeyPair, RawPublicKey, Server, ServerCertificate,
};
use tokio::sync::broadcast::Receiver;

use crate::authority;
use crate::keys::{DEVICE, Keys, OTHER, SERVER, Template};

const NAME: &str = "my-device";
const KEY: [u8; 16] = [0xAB; 16];
const HEX_KEY: &str = "abababababababababababababababab";

type Objects = (ServerObject, Device);

fn our_client(host: &str) -> (Client<Objects>, Receiver<ClientEvent>) {
    let key = PreSharedKey::new(KEY).unwrap();
    client_with(DtlsConnector::new(&format!("{host}:5684"), NAME, key).unwrap())
}

fn client_with(connector: DtlsConnector) -> (Client<Objects>, Receiver<ClientEvent>) {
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

    let credentials = ClientCredentials::PreSharedKey(&KEY);
    leshan.set_credentials(NAME, &credentials).await;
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
    let transport = DtlsServer::bind(format!("{host}:5684"), keys).await;
    serve(transport.unwrap())
}

fn serve(transport: DtlsServer) -> (Server<DtlsPeer>, Receiver<Event<DtlsPeer>>) {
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
    assert_eq!(
        before.identity(),
        DtlsIdentity::PreSharedKey(NAME.as_bytes())
    );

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

fn public_key(keys: &Keys) -> RawPublicKey {
    RawPublicKey::new(keys.public()).unwrap()
}

fn pair(keys: &Keys) -> RawKeyPair {
    RawKeyPair::new(public_key(keys), keys.private()).unwrap()
}

#[tokio::test]
async fn our_client_talks_with_leshan_with_raw_public_keys() {
    let network = Network::new();
    let mut leshan = LeshanServer::start(&network).await;
    let leshans = RawPublicKey::new(leshan.public_key().await).unwrap();
    let public = DEVICE.public();
    let credentials = ClientCredentials::RawPublicKey(&public);
    leshan.set_credentials(NAME, &credentials).await;

    let connector = |own, expected| {
        DtlsConnector::with_raw_public_key("127.0.0.1:5684", pair(own), expected).unwrap()
    };
    // One that expects another server does not go on with this one.
    let wrong = connector(&DEVICE, public_key(&OTHER));
    let error = soon("the refusal", wrong.connect()).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::PermissionDenied, "{error}");
    // Leshan takes any key in the handshake, and then only registers the client whose key it is.
    let (thief, mut events) = client_with(connector(&OTHER, leshans.clone()));
    thief.register().await.unwrap();
    let event = said(&mut events).await;
    assert!(
        matches!(
            &event,
            ClientEvent::Client(Said::RegisterFailed { failure: Failure::Refused { code, .. }, .. })
                if *code == StatusCode::FORBIDDEN
        ),
        "{event:?}"
    );

    let (client, mut events) = client_with(connector(&DEVICE, leshans));
    client.register().await.unwrap();
    registered(&mut events).await;
    leshan.event("REGISTRATION", NAME).await;
    let path = format!("/api/clients/{NAME}/3/0/0");
    let (status, read) = leshan.request("GET", &path, None).await;
    assert_eq!(status, 200);
    assert_eq!(read["content"]["value"], "ACME");
    client.deregister().await.unwrap();
    leshan.event("DEREGISTRATION", NAME).await;
}

#[tokio::test]
async fn our_client_talks_with_leshan_with_certificates() {
    let network = Network::new();
    let mut leshan = LeshanServer::start(&network).await;
    let leshans = Certificate::new(leshan.certificate().await).unwrap();
    leshan
        .set_credentials(NAME, &ClientCredentials::Certificate)
        .await;

    let own = certified(NAME, &DEVICE);
    let connector = |expected| {
        DtlsConnector::with_certificate("127.0.0.1:5684", own.clone(), expected).unwrap()
    };
    // One that expects another server does not go on with this one.
    let wrong = connector(certified("localhost", &OTHER).certificate().clone());
    let error = soon("the refusal", wrong.connect()).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::PermissionDenied, "{error}");

    let (client, mut events) = client_with(connector(leshans));
    client.register().await.unwrap();
    registered(&mut events).await;
    leshan.event("REGISTRATION", NAME).await;
    let path = format!("/api/clients/{NAME}/3/0/0");
    let (status, read) = leshan.request("GET", &path, None).await;
    assert_eq!(status, 200);
    assert_eq!(read["content"]["value"], "ACME");
    client.deregister().await.unwrap();
    leshan.event("DEREGISTRATION", NAME).await;
}

#[tokio::test]
async fn our_client_and_leshan_trust_the_same_authority() {
    let network = Network::new();
    let chain = file(authority::chain_of_server().as_bytes());
    let (private, root) = (file(&SERVER.private()), file(&authority::root()));
    let args = ["-xcert", &chain, "-xprik", &private, "-ts", &root];
    let mut leshan = LeshanServer::start_with(&network, &args).await;
    leshan
        .set_credentials(NAME, &ClientCredentials::Certificate)
        .await;

    let own = authority::own_of_client(NAME, &OTHER);
    let root = Certificate::new(authority::root()).unwrap();
    let expected = ServerCertificate::signed_by(root).unwrap();
    let connector = |own: &CertificateKeyPair, expected| {
        DtlsConnector::with_certificate("127.0.0.1:5684", own.clone(), expected).unwrap()
    };
    let wrong = expected.clone().with_server_name("other.example.com");
    let error = soon("the refusal", connector(&own, wrong).connect()).await;
    assert_eq!(error.unwrap_err().kind(), ErrorKind::PermissionDenied);
    // Leshan refuses one that the authority has not signed, and says so. Anyone could have, so the
    // client waits until its own time is over.
    let strange = connector(&certified(NAME, &OTHER), expected.clone());
    let error = strange.connect().await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::TimedOut);
    assert_eq!(Alert::of(&error), Some(Alert(42)));

    // Its address is in its certificate too.
    let named = expected.clone().with_server_name(authority::SERVER_NAME);
    for expected in [expected, named] {
        let (client, mut events) = client_with(connector(&own, expected));
        client.register().await.unwrap();
        registered(&mut events).await;
        leshan.event("REGISTRATION", NAME).await;
        client.deregister().await.unwrap();
        leshan.event("DEREGISTRATION", NAME).await;
    }
}

/// A certificate with this Common Name, which nobody else has signed.
fn certified(name: &str, keys: &Keys) -> CertificateKeyPair {
    let certificate = Template::new(name, keys).self_signed(keys);
    CertificateKeyPair::new(Certificate::new(certificate).unwrap(), keys.private()).unwrap()
}

#[tokio::test]
async fn leshans_client_checks_our_certificate_with_every_usage_and_we_follow_its_own() {
    let network = Network::new();
    let trusted = Certificate::new(authority::root()).unwrap();
    let checks = CertificateChecks::new().with_authority(trusted).unwrap();
    let credentials = DtlsCredentials::new().with_certificate_authorities(
        authority::own_of_server(),
        checks,
        Certificate::endpoint_name,
    );
    let config = DtlsConfig::default();
    let transport = DtlsServer::bind_with_credentials("127.0.0.1:5684", credentials, config).await;
    let (server, mut events) = serve(transport.unwrap());

    let (root, middle) = (file(&authority::root()), file(&authority::middle()));
    let (ours, secret) = (
        file(&authority::server_below_middle()),
        file(&OTHER.private()),
    );
    for (usage, stored) in [("0", &middle), ("1", &ours), ("2", &root), ("3", &ours)] {
        let name = format!("device-{usage}");
        let own = authority::client_below_root(&name, &OTHER);
        let (own, known) = (file(&own), Certificate::new(own).unwrap());
        let args = [
            "-ccert", &own, "-cprik", &secret, "-scert", stored, "-cu", usage, "-ts", &root,
        ];
        let leshan = LeshanClient::start(&network, "coaps://127.0.0.1:5684", &name, &args);
        let Event::Registered { id, .. } = next(&mut events).await else {
            panic!("{name} is not registered");
        };
        let device = server.by_id(id).await.unwrap().unwrap();
        assert_eq!(device.endpoint, name);
        assert_eq!(device.address.identity(), DtlsIdentity::Certificate(&known));
        leshan.kill().await;
    }
}

#[tokio::test]
async fn leshans_clients_register_with_us_with_every_kind_of_credentials_on_one_port() {
    let network = Network::new();
    let known = certified("certified", &OTHER);
    let own = known.certificate().clone();
    let credentials = DtlsCredentials::new()
        .with_pre_shared_keys(|identity| {
            let key = PreSharedKey::new(KEY).ok();
            key.filter(|_| identity == b"shared")
        })
        .with_raw_public_keys(pair(&SERVER), |key| {
            (key == OTHER.public()).then(|| "raw".into())
        })
        .with_certificates(certified("localhost", &SERVER), move |shown| {
            (*shown == own).then(|| "certified".into())
        });
    let config = DtlsConfig::default();
    let transport = DtlsServer::bind_with_credentials("127.0.0.1:5684", credentials, config).await;
    let (server, mut events) = serve(transport.unwrap());

    let (own, secret) = (file(&OTHER.public()), file(&OTHER.private()));
    let expected = file(&SERVER.public());
    let raw = ["-cpubk", &own, "-cprik", &secret, "-spubk", &expected];
    let certificate = file(known.certificate().as_der());
    let expected = file(certified("localhost", &SERVER).certificate().as_der());
    let certified = [
        "-ccert",
        &certificate,
        "-cprik",
        &secret,
        "-scert",
        &expected,
    ];
    let mut clients = Vec::new();
    for (name, args) in [
        ("shared", &["-i", "shared", "-p", HEX_KEY][..]),
        ("raw", &raw),
        ("certified", &certified),
    ] {
        let leshan = LeshanClient::start(&network, "coaps://127.0.0.1:5684", name, args);
        let Event::Registered { id, .. } = next(&mut events).await else {
            panic!("{name} is not registered");
        };
        let device = server.by_id(id).await.unwrap().unwrap();
        assert_eq!(device.endpoint, name);
        clients.push((name, leshan));
        // Each of them still has its session.
        for (name, _) in &clients {
            let manufacturer = Path::Resource(3, 0, 0);
            let read = soon("the answer to a Read", server.read(*name, manufacturer)).await;
            assert!(matches!(&read.unwrap()[..], [Node { path, .. }] if *path == manufacturer));
        }
    }
    let raw = server.by_endpoint("raw").await.unwrap().unwrap();
    assert_eq!(
        raw.address.identity(),
        DtlsIdentity::RawPublicKey(&OTHER.public())
    );
    let certified = server.by_endpoint("certified").await.unwrap().unwrap();
    assert_eq!(
        certified.address.identity(),
        DtlsIdentity::Certificate(known.certificate())
    );
}
