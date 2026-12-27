use std::io::ErrorKind;

use lwm2m_client::{
    Event as Said, Failure,
    objects::{Device, Server as ServerObject},
};
use lwm2m_core::{
    bootstrap::{CertificateUsage, Matching},
    data::Node,
    path::Path,
    registration::Register,
    status::StatusCode,
};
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

#[tokio::test]
async fn leshans_client_is_told_that_its_key_is_wrong_or_its_identity_unknown() {
    let network = Network::new();
    let (server, _events) = our_server("127.0.0.1").await;
    let wrong = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";
    for (identity, key) in [(NAME, wrong), ("stranger", HEX_KEY)] {
        let args = ["-i", identity, "-p", key];
        let mut leshan = LeshanClient::start(&network, "coaps://127.0.0.1:5684", NAME, &args);
        leshan.wait_for_log("fatal alert/DECRYPT_ERROR").await;
        assert!(server.registrations().await.unwrap().is_empty());
        leshan.stop().await;
    }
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
    // Of a certificate that is known by its key alone the name counts too.
    let usage = CertificateUsage::DomainIssuedCertificate;
    let key = ServerCertificate::new(usage, Matching::Exact, SERVER.public()).unwrap();
    let wrong = key.clone().with_server_name("other.example.com");
    let error = soon("the refusal", connector(&own, wrong).connect()).await;
    assert_eq!(error.unwrap_err().kind(), ErrorKind::PermissionDenied);
    let named_key = key.clone().with_server_name(authority::SERVER_NAME);
    for expected in [expected, named, key, named_key] {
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

/// Of our server, for a device with each kind: "shared", "raw" and "certified".
fn credentials_of_every_kind() -> DtlsCredentials {
    let own = certified("certified", &OTHER).certificate().clone();
    DtlsCredentials::new()
        .with_pre_shared_keys(|identity| {
            let key = PreSharedKey::new(KEY).ok();
            key.filter(|_| identity == b"shared")
        })
        .with_raw_public_keys(pair(&SERVER), |key| {
            (key == OTHER.public()).then(|| "raw".into())
        })
        .with_certificates(certified("localhost", &SERVER), move |shown| {
            (*shown == own).then(|| "certified".into())
        })
}

async fn serve_every_kind(
    credentials: DtlsCredentials,
) -> (Server<DtlsPeer>, Receiver<Event<DtlsPeer>>) {
    let config = DtlsConfig::default();
    let transport = DtlsServer::bind_with_credentials("127.0.0.1:5684", credentials, config).await;
    serve(transport.unwrap())
}

/// The three devices for [`credentials_of_every_kind`], and what Leshan's client needs to be them.
fn devices_of_every_kind() -> [(&'static str, Vec<String>); 3] {
    let secret = file(&OTHER.private());
    let known = certified("certified", &OTHER);
    let ours = certified("localhost", &SERVER);
    let shared = ["-i", "shared", "-p", HEX_KEY].map(str::to_owned);
    let raw = [
        ("-cpubk", file(&OTHER.public())),
        ("-cprik", secret.clone()),
        ("-spubk", file(&SERVER.public())),
    ];
    let certified = [
        ("-ccert", file(known.certificate().as_der())),
        ("-cprik", secret),
        ("-scert", file(ours.certificate().as_der())),
    ];
    let args = |options: [(&str, String); 3]| {
        let args = options.into_iter();
        args.flat_map(|(name, value)| [name.to_owned(), value])
            .collect()
    };
    [
        ("shared", shared.into()),
        ("raw", args(raw)),
        ("certified", args(certified)),
    ]
}

/// Starts Leshan's client as one of the devices.
fn start_device(network: &Network, name: &str, args: &[String], more: &[&str]) -> LeshanClient {
    let args: Vec<_> = (args.iter().map(String::as_str))
        .chain(more.iter().copied())
        .collect();
    LeshanClient::start(network, "coaps://127.0.0.1:5684", name, &args)
}

async fn read_manufacturer(server: &Server<DtlsPeer>, name: &str) {
    let manufacturer = Path::Resource(3, 0, 0);
    let read = soon("the answer to a Read", server.read(name, manufacturer)).await;
    assert!(matches!(&read.unwrap()[..], [Node { path, .. }] if *path == manufacturer));
}

#[tokio::test]
async fn leshans_clients_register_with_us_with_every_kind_of_credentials_on_one_port() {
    let network = Network::new();
    let (server, mut events) = serve_every_kind(credentials_of_every_kind()).await;
    let mut clients = Vec::new();
    for (name, args) in devices_of_every_kind() {
        let leshan = start_device(&network, name, &args, &[]);
        let Event::Registered { id, .. } = next(&mut events).await else {
            panic!("{name} is not registered");
        };
        let device = server.by_id(id).await.unwrap().unwrap();
        assert_eq!(device.endpoint, name);
        clients.push((name, leshan));
        // Each of them still has its session.
        for (name, _) in &clients {
            read_manufacturer(&server, name).await;
        }
    }
    let raw = server.by_endpoint("raw").await.unwrap().unwrap();
    assert_eq!(
        raw.address.identity(),
        DtlsIdentity::RawPublicKey(&OTHER.public())
    );
    let device = server.by_endpoint("certified").await.unwrap().unwrap();
    let known = certified("certified", &OTHER);
    assert_eq!(
        device.address.identity(),
        DtlsIdentity::Certificate(known.certificate())
    );
}

/// The cipher suites that go with the credentials of this device: the one with CBC, and the one that
/// each client has to have.
fn suites_of(name: &str) -> [&'static str; 2] {
    match name {
        "shared" => [
            "TLS_PSK_WITH_AES_128_CBC_SHA256",
            "TLS_PSK_WITH_AES_128_CCM_8",
        ],
        _ => [
            "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
            "TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8",
        ],
    }
}

/// Waits until Leshan's client says which cipher suite its session has. It has to log everything.
async fn suite_in_use(leshan: &mut LeshanClient) -> String {
    let line = leshan.wait_for_log("Cipher suite: ").await;
    line.trim().replace("Cipher suite: ", "")
}

#[tokio::test]
async fn leshans_clients_that_have_only_cbc_register_with_us_when_we_allow_it() {
    let network = Network::new();
    let credentials = credentials_of_every_kind().with_weak_cbc_cipher_suites();
    let (server, mut events) = serve_every_kind(credentials).await;
    for (name, args) in devices_of_every_kind() {
        let [cbc, _] = suites_of(name);
        let mut leshan = start_device(&network, name, &args, &["-oc", "-c", cbc, "-vvvv"]);
        let Event::Registered { id, .. } = next(&mut events).await else {
            panic!("{name} is not registered");
        };
        assert_eq!(suite_in_use(&mut leshan).await, cbc);
        let device = server.by_id(id).await.unwrap().unwrap();
        assert_eq!(device.endpoint, name);
        read_manufacturer(&server, name).await;
        // It ignores the command before that.
        leshan.wait_for_log("Registered with location").await;
        leshan.command("update").await;
        assert_eq!(next(&mut events).await, Event::Updated(id));
        leshan.stop().await;
        assert!(matches!(next(&mut events).await, Event::Deregistered(_)));
    }
}

#[tokio::test]
async fn leshans_clients_that_have_better_than_cbc_use_that_with_us() {
    let network = Network::new();
    let credentials = credentials_of_every_kind().with_weak_cbc_cipher_suites();
    let (server, mut events) = serve_every_kind(credentials).await;
    for (name, args) in devices_of_every_kind() {
        let [cbc, better] = suites_of(name);
        let suites = format!("{cbc},{better}");
        let mut leshan = start_device(&network, name, &args, &["-oc", "-c", &suites, "-vvvv"]);
        assert!(matches!(next(&mut events).await, Event::Registered { .. }));
        assert_eq!(suite_in_use(&mut leshan).await, better);
        read_manufacturer(&server, name).await;
        leshan.kill().await;
    }
}

#[tokio::test]
async fn leshans_clients_that_have_only_cbc_get_no_answer_when_we_do_not_allow_it() {
    let network = Network::new();
    let (_server, mut events) = serve_every_kind(credentials_of_every_kind()).await;
    for (name, args) in devices_of_every_kind() {
        let [cbc, _] = suites_of(name);
        let mut leshan = start_device(&network, name, &args, &["-oc", "-c", cbc, "-vv"]);
        // The ClientHello with the cookie, after 2 seconds.
        leshan.wait_for_log("Resending flight 3").await;
        assert!(events.try_recv().is_err());
        leshan.kill().await;
    }
}
