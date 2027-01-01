//! Devices that get their servers from a bootstrap server over DTLS, on real sockets on this
//! machine.
#![cfg(feature = "dtls")]

use std::{
    collections::VecDeque,
    io,
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU8, Ordering},
    },
    time::Duration,
};

use lwm2m_client::{
    AccountState, Event as ClientSaid,
    bootstrap::{Changes, Failure},
    endpoint::{Config as EndpointConfig, Event as EndpointSaid},
    objects::{Credentials, Device, Security, SecurityAccount, Server as ServerObject},
};
use lwm2m_core::{
    bootstrap::BootstrapRequest,
    data::{DataFormat, Node},
    path::Path,
    registration::{ProtocolVersion, Register},
    status::StatusCode,
};
use lwm2m_server::{
    Config as ServerConfig, Event as ServerEvent, Refusal, RequestError,
    bootstrap::{Access, Account, Config, Configuration, Event, StartError},
};
use lwm2m_tokio::{
    AccountConnection, AccountConnector, Alert, Bootstrap, BootstrapError, BootstrapEvent,
    BootstrapHandle, BootstrapServer, BootstrapStartError, Bootstrapped, Certificate,
    CertificateChecks, CertificateKeyPair, CertificateUsage, Client, ClientEvent, Connection,
    Connector, DtlsConfig, DtlsCredentials, DtlsDevice, DtlsHandle, DtlsIdentity, DtlsListener,
    DtlsPeer, DtlsServer, Endpoint, EndpointEvent, EndpointIsIdentity, MaxFragmentLength,
    PreSharedKey, RawKeyPair, RawPublicKey, RevokedCertificate, RevokedCertificates, Server,
    UnsupportedAccount, default_bootstrap_config, default_client_config,
};
use tokio::{
    net::UdpSocket,
    sync::{broadcast::Receiver, mpsc},
    time::timeout,
};

mod keys;

use keys::{DEVICE, Keys, OTHER, SERVER, Template};

/// For what should happen at once, on a machine that is busy.
const SOON: Duration = Duration::from_secs(20);

type Objects = (Security, ServerObject, Device);

/// Each device has a key for the bootstrap server, and gets another for its server.
fn key(purpose: u8, identity: &str) -> Vec<u8> {
    let mut key = vec![purpose; 16];
    key.extend(identity.as_bytes());
    key
}

fn credentials(purpose: u8, identity: &str) -> Credentials {
    Credentials::PreSharedKey {
        identity: identity.into(),
        key: key(purpose, identity),
    }
}

const BOOTSTRAP: u8 = 1;
const MANAGEMENT: u8 = 2;

async fn bind(purpose: u8) -> (DtlsServer, SocketAddr) {
    let keys = move |identity: &[u8]| {
        let identity = str::from_utf8(identity).ok()?;
        let known = ["device", "other", "serial-1"].contains(&identity);
        PreSharedKey::new(key(purpose, identity))
            .ok()
            .filter(|_| known)
    };
    let transport = DtlsServer::bind("127.0.0.1:0", keys).await.unwrap();
    let address = transport.local_addr().unwrap();
    (transport, address)
}

/// A bootstrap server that gives each endpoint the account of its own at `server`.
async fn serve(
    server: SocketAddr,
    access: impl Access<DtlsPeer> + Send + 'static,
) -> (SocketAddr, Receiver<Event<DtlsPeer>>) {
    let (transport, address) = bind(BOOTSTRAP).await;
    let provider = move |_: &DtlsPeer, request: &BootstrapRequest| {
        let name = request.endpoint.as_deref().unwrap();
        let account = Account::new(
            7,
            format!("coaps://{server}"),
            credentials(MANAGEMENT, name),
        );
        Ok(Configuration::new().delete(Path::Root).server(&account))
    };
    let server = BootstrapServer::with_access(transport, Config::default(), provider, access);
    let events = server.events();
    tokio::spawn(server.run());
    (address, events)
}

fn objects(bootstrap_server: SocketAddr, credentials: Credentials) -> Objects {
    let uri = format!("coaps://{bootstrap_server}");
    let security = Security::new(SecurityAccount::bootstrap(uri, credentials));
    (security, ServerObject::default(), Device::default())
}

/// Bootstraps with one attempt.
async fn bootstrap(
    objects: &mut Objects,
    parameters: BootstrapRequest,
) -> Result<Bootstrapped<AccountConnection>, BootstrapError> {
    let connector = AccountConnector::new(&objects.0.accounts[&0]).unwrap();
    let mut config = default_bootstrap_config();
    config.retry.count = 1;
    config.retry.sequence_count = 1;
    let bootstrap = Bootstrap::with_config(connector, parameters, config).unwrap();
    timeout(SOON, bootstrap.run(objects)).await.unwrap()
}

fn anywhere() -> SocketAddr {
    ([127, 0, 0, 1], 5684).into()
}

fn nameless() -> BootstrapRequest {
    let mut parameters = BootstrapRequest::new("");
    parameters.endpoint = None;
    parameters
}

#[tokio::test]
async fn a_device_registers_with_the_key_it_is_given() {
    let (transport, address) = bind(MANAGEMENT).await;
    let (server, driver) = Server::new(transport, ServerConfig::default());
    let mut registered = server.events().unwrap();
    tokio::spawn(driver.run());
    let (address, mut events) = serve(address, EndpointIsIdentity).await;

    let mut objects = objects(address, credentials(BOOTSTRAP, "device"));
    let done = bootstrap(&mut objects, BootstrapRequest::new("device"));
    let done = done.await.unwrap();
    tokio::spawn(done.answer.send());
    let Event::Started { address, .. } = events.recv().await.unwrap() else {
        panic!("it did not start");
    };
    assert_eq!(address.identity(), DtlsIdentity::PreSharedKey(b"device"));
    let Event::Finished {
        address: from,
        endpoint,
        ..
    } = events.recv().await.unwrap()
    else {
        panic!("it did not finish");
    };
    assert_eq!((from, &*endpoint), (address, "device"));

    let account = &done.servers[0];
    let security = &objects.0.accounts[&account.security_instance];
    assert_eq!(security.credentials, credentials(MANAGEMENT, "device"));
    let connector = AccountConnector::new(security).unwrap();
    let mut config = default_client_config();
    config.server_instance = account.server_instance;
    let parameters = Register::new("device", 86_400);
    let (client, driver) = Client::with_config(connector, parameters, objects, config).unwrap();
    tokio::spawn(driver.run());
    client.register().await.unwrap();
    let event = timeout(SOON, registered.recv()).await.unwrap().unwrap();
    assert!(matches!(event, ServerEvent::Registered { .. }), "{event:?}");
    assert!(server.by_endpoint("device").await.unwrap().is_some());
}

/// RFC 7925, section 15. What the bootstrap server writes fits into the records that the device has asked
/// for, or it would be lost.
#[tokio::test]
async fn a_device_gets_a_large_configuration_with_small_records() {
    let (transport, address) = bind(BOOTSTRAP).await;
    let given = certified_credentials(&DEVICE, &SERVER);
    let expected = given.clone();
    let provider = move |_: &DtlsPeer, _: &BootstrapRequest| {
        let account = Account::new(7, format!("coaps://{}", anywhere()), given.clone());
        Ok(Configuration::new().delete(Path::Root).server(&account))
    };
    let config = Config::default();
    let server = BootstrapServer::with_access(transport, config, provider, EndpointIsIdentity);
    tokio::spawn(server.run());

    let mut objects = objects(address, credentials(BOOTSTRAP, "device"));
    let size = MaxFragmentLength::Bytes512;
    let connector = AccountConnector::new(&objects.0.accounts[&0]).unwrap();
    let connector = connector.with_max_fragment_length(size);
    let mut config = default_bootstrap_config();
    config.retry.count = 1;
    config.retry.sequence_count = 1;
    config.transfers.limit_messages(size.bytes());
    let parameters = BootstrapRequest::new("device");
    let bootstrap = Bootstrap::with_config(connector, parameters, config).unwrap();
    let done = timeout(SOON, bootstrap.run(&mut objects)).await.unwrap();
    let account = &done.unwrap().servers[0];
    let security = &objects.0.accounts[&account.security_instance];
    assert_eq!(security.credentials, expected);
}

/// What a device has of its own keys, and of its server's.
fn raw_credentials(own: &Keys, server: &Keys) -> Credentials {
    Credentials::RawPublicKey {
        public_key: own.public(),
        private_key: own.private(),
        server_public_key: server.public(),
    }
}

fn certificate(keys: &Keys) -> Vec<u8> {
    Template::new("device", keys).self_signed(keys)
}

/// The same with certificates.
fn certified_credentials(own: &Keys, server: &Keys) -> Credentials {
    Credentials::Certificate {
        certificate: certificate(own),
        private_key: own.private(),
        server_certificate: certificate(server),
    }
}

/// A server with keys of its own that knows the raw public key and the certificate of one device. It
/// also takes pre-shared keys.
async fn bind_for_all(own: &Keys, device: &'static Keys) -> (DtlsServer, SocketAddr) {
    let certified = Certificate::new(certificate(own)).unwrap();
    let certified = CertificateKeyPair::new(certified, own.private()).unwrap();
    let own = RawKeyPair::new(RawPublicKey::new(own.public()).unwrap(), own.private()).unwrap();
    let endpoints = |key: &[u8]| (key == device.public()).then(|| "device".to_owned());
    let credentials = DtlsCredentials::new()
        .with_pre_shared_keys(|identity| {
            PreSharedKey::new(key(BOOTSTRAP, str::from_utf8(identity).ok()?)).ok()
        })
        .with_raw_public_keys(own, endpoints)
        .with_certificates(certified, |shown| {
            (shown.as_der() == certificate(device)).then(|| "device".to_owned())
        });
    let transport =
        DtlsServer::bind_with_credentials("127.0.0.1:0", credentials, DtlsConfig::default())
            .await
            .unwrap();
    let address = transport.local_addr().unwrap();
    (transport, address)
}

/// The account of the bootstrap server itself, in place of the one that the device has.
fn bootstrap_account(server: SocketAddr, credentials: &Credentials) -> [Node; 6] {
    let node = |resource, value| Node::new(Path::Resource(0, 0, resource), value);
    let (mode, [public_key, server_public_key, secret_key]) = credentials.to_resources();
    [
        node(0, format!("coaps://{server}").into()),
        node(1, true.into()),
        node(2, mode.into()),
        node(3, public_key.into()),
        node(4, server_public_key.into()),
        node(5, secret_key.into()),
    ]
}

#[tokio::test]
async fn a_device_can_change_from_a_pre_shared_key_to_a_raw_public_key() {
    let raw = raw_credentials(&DEVICE, &SERVER);
    a_device_can_change(credentials(BOOTSTRAP, "device"), raw).await;
}

#[tokio::test]
async fn a_device_can_change_from_a_raw_public_key_to_a_pre_shared_key() {
    let raw = raw_credentials(&DEVICE, &SERVER);
    a_device_can_change(raw, credentials(BOOTSTRAP, "device")).await;
}

#[tokio::test]
async fn a_device_can_change_from_a_pre_shared_key_to_a_certificate() {
    let certified = certified_credentials(&DEVICE, &SERVER);
    a_device_can_change(credentials(BOOTSTRAP, "device"), certified).await;
}

#[tokio::test]
async fn a_device_can_change_from_a_certificate_to_a_raw_public_key() {
    let certified = certified_credentials(&DEVICE, &SERVER);
    a_device_can_change(certified, raw_credentials(&DEVICE, &SERVER)).await;
}

/// Whether a client has proved to have these.
fn has_proved(peer: &DtlsPeer, credentials: &Credentials) -> bool {
    match (peer.identity(), credentials) {
        (DtlsIdentity::PreSharedKey(proved), Credentials::PreSharedKey { identity, .. }) => {
            proved == identity
        }
        (DtlsIdentity::RawPublicKey(proved), Credentials::RawPublicKey { public_key, .. }) => {
            proved == public_key
        }
        (DtlsIdentity::Certificate(proved), Credentials::Certificate { certificate, .. }) => {
            proved.as_der() == certificate
        }
        _ => false,
    }
}

/// A device that has `before` for its bootstrap server gets `given` for that and for its server.
async fn a_device_can_change(before: Credentials, given: Credentials) {
    // Both servers have the same keys, and know the device by either of its credentials.
    let (transport, address) = bind_for_all(&SERVER, &DEVICE).await;
    let (server, driver) = Server::new(transport, ServerConfig::default());
    let mut registered = server.events().unwrap();
    tokio::spawn(driver.run());
    let (transport, bootstrap_address) = bind_for_all(&SERVER, &DEVICE).await;
    let keys = given.clone();
    let provider = move |_: &DtlsPeer, _: &BootstrapRequest| {
        let account = Account::new(7, format!("coaps://{address}"), keys.clone());
        let bootstrap = bootstrap_account(bootstrap_address, &keys);
        Ok(Configuration::new()
            .delete(Path::Root)
            .write(Path::Instance(0, 0), bootstrap)
            .server(&account))
    };
    let bootstrap_server = BootstrapServer::new(transport, Config::default(), provider);
    let mut events = bootstrap_server.events();
    tokio::spawn(bootstrap_server.run());

    let mut objects = objects(bootstrap_address, before.clone());
    let mut account = None;
    // The second time it has only what it was given the first time.
    for shown in [&before, &given] {
        let done = bootstrap(&mut objects, BootstrapRequest::new("device"));
        let done = done.await.unwrap();
        tokio::spawn(done.answer.send());
        let Event::Started { address, .. } = events.recv().await.unwrap() else {
            panic!("it did not start");
        };
        assert!(has_proved(&address, shown), "{address:?}");
        assert!(matches!(events.recv().await, Ok(Event::Finished { .. })));
        assert_eq!(objects.0.accounts[&0].credentials, given);
        account = Some(done.servers[0].clone());
    }

    let account = account.unwrap();
    let security = &objects.0.accounts[&account.security_instance];
    assert_eq!(security.credentials, given);
    let connector = AccountConnector::new(security).unwrap();
    let mut config = default_client_config();
    config.server_instance = account.server_instance;
    let parameters = Register::new("device", 86_400);
    let (client, driver) = Client::with_config(connector, parameters, objects, config).unwrap();
    tokio::spawn(driver.run());
    client.register().await.unwrap();
    let event = timeout(SOON, registered.recv()).await.unwrap().unwrap();
    assert!(matches!(event, ServerEvent::Registered { .. }), "{event:?}");
    let registration = server.by_endpoint("device").await.unwrap().unwrap();
    assert!(has_proved(&registration.address, &given));
}

/// The authority that everyone trusts, which has the keys `OTHER`.
fn authority() -> Vec<u8> {
    let root = Template::new("root", &OTHER).authority();
    root.self_signed(&OTHER)
}

fn signed(name: &str, keys: &Keys) -> Vec<u8> {
    Template::new(name, keys).signed_by("root", &OTHER)
}

/// A server that takes whom the authority has signed, by the name in the certificate.
async fn bind_with_authority() -> (DtlsServer, SocketAddr) {
    let own = Certificate::new(signed("lwm2m.example.com", &SERVER)).unwrap();
    let own = CertificateKeyPair::new(own, SERVER.private()).unwrap();
    let authority = Certificate::new(authority()).unwrap();
    let checks = CertificateChecks::new().with_authority(authority).unwrap();
    let credentials = DtlsCredentials::new().with_certificate_authorities(
        own,
        checks,
        Certificate::endpoint_name,
    );
    let config = DtlsConfig::default();
    let transport = DtlsServer::bind_with_credentials("127.0.0.1:0", credentials, config).await;
    let transport = transport.unwrap();
    let address = transport.local_addr().unwrap();
    (transport, address)
}

#[tokio::test]
async fn a_device_is_given_the_authority_and_the_name_of_its_server() {
    let (transport, address) = bind_with_authority().await;
    let (server, driver) = Server::new(transport, ServerConfig::default());
    let mut registered = server.events().unwrap();
    tokio::spawn(driver.run());
    let (transport, bootstrap_address) = bind_with_authority().await;
    // What the device gets has another key than what it comes with.
    let given = Credentials::Certificate {
        certificate: signed("device", &SERVER),
        private_key: SERVER.private(),
        server_certificate: authority(),
    };
    let keys = given.clone();
    let provider = move |_: &DtlsPeer, _: &BootstrapRequest| {
        let mut account = Account::new(7, format!("coaps://{address}"), keys.clone());
        account.handshake.usage = CertificateUsage::TrustAnchorAssertion;
        account.handshake.server_name = Some("lwm2m.example.com".into());
        Ok(Configuration::new().delete(Path::Root).server(&account))
    };
    let bootstrap_server = BootstrapServer::new(transport, Config::default(), provider);
    let mut events = bootstrap_server.events();
    tokio::spawn(bootstrap_server.run());

    let before = Credentials::Certificate {
        certificate: signed("device", &DEVICE),
        private_key: DEVICE.private(),
        server_certificate: authority(),
    };
    let mut objects = objects(bootstrap_address, before.clone());
    let handshake = &mut objects.0.accounts.get_mut(&0).unwrap().handshake;
    handshake.usage = CertificateUsage::TrustAnchorAssertion;
    handshake.server_name = Some("lwm2m.example.com".into());
    // Another name than that of the certificate.
    let refused = bootstrap(&mut objects, BootstrapRequest::new("other")).await;
    assert!(matches!(
        refused.unwrap_err(),
        BootstrapError::Failed(Failure::Refused { code, .. }) if code == StatusCode::BAD_REQUEST
    ));
    let done = bootstrap(&mut objects, BootstrapRequest::new("device"));
    let done = done.await.unwrap();
    tokio::spawn(done.answer.send());
    let Event::Started { address: from, .. } = events.recv().await.unwrap() else {
        panic!("it did not start");
    };
    assert!(has_proved(&from, &before), "{from:?}");

    let account = &done.servers[0];
    let security = &objects.0.accounts[&account.security_instance];
    assert_eq!(security.credentials, given);
    let connector = AccountConnector::new(security).unwrap();
    let mut config = default_client_config();
    config.server_instance = account.server_instance;
    let parameters = Register::new("device", 86_400);
    let (client, driver) = Client::with_config(connector, parameters, objects, config).unwrap();
    tokio::spawn(driver.run());
    client.register().await.unwrap();
    let event = timeout(SOON, registered.recv()).await.unwrap().unwrap();
    assert!(matches!(event, ServerEvent::Registered { .. }), "{event:?}");
    let registration = server.by_endpoint("device").await.unwrap().unwrap();
    assert!(has_proved(&registration.address, &given));
}

#[tokio::test]
async fn a_device_gets_only_the_configuration_of_its_identity() {
    let (address, mut events) = serve(anywhere(), EndpointIsIdentity).await;
    let mut objects = objects(address, credentials(BOOTSTRAP, "device"));
    let before = objects.0.clone();
    let result = bootstrap(&mut objects, BootstrapRequest::new("other")).await;
    assert!(matches!(
        result.unwrap_err(),
        BootstrapError::Failed(Failure::Refused { code, .. }) if code == StatusCode::BAD_REQUEST
    ));
    assert_eq!(objects.0, before);
    assert!(events.is_empty());

    // The name can be left out.
    let done = bootstrap(&mut objects, nameless()).await.unwrap();
    let given = &objects.0.accounts[&done.servers[0].security_instance];
    assert_eq!(given.credentials, credentials(MANAGEMENT, "device"));
    let started = events.recv().await.unwrap();
    assert!(matches!(started, Event::Started { endpoint, .. } if endpoint == "device"));
}

#[tokio::test]
async fn the_application_can_say_which_endpoint_an_identity_is() {
    let names = |from: &DtlsPeer, _: &BootstrapRequest| match from.identity() {
        DtlsIdentity::PreSharedKey(b"serial-1") => Ok("other".to_owned()),
        _ => Err(Refusal::Forbidden),
    };
    let (address, _events) = serve(anywhere(), names).await;
    let mut known = objects(address, credentials(BOOTSTRAP, "serial-1"));
    let done = bootstrap(&mut known, nameless()).await.unwrap();
    let given = &known.0.accounts[&done.servers[0].security_instance];
    assert_eq!(given.credentials, credentials(MANAGEMENT, "other"));

    let mut unknown = objects(address, credentials(BOOTSTRAP, "device"));
    let result = bootstrap(&mut unknown, BootstrapRequest::new("device")).await;
    assert!(matches!(
        result.unwrap_err(),
        BootstrapError::Failed(Failure::Refused { code, .. }) if code == StatusCode::FORBIDDEN
    ));
}

#[tokio::test]
async fn a_device_that_starts_over_in_a_new_session_ends_the_one_before() {
    let (address, mut events) = serve(anywhere(), EndpointIsIdentity).await;
    let mut objects = objects(address, credentials(BOOTSTRAP, "device"));
    // It asks, and is gone without a word: what it had is kept open.
    let connector = AccountConnector::new(&objects.0.accounts[&0]).unwrap();
    let mut gone = connector.connect(ProtocolVersion::V1_1).await.unwrap();
    // A POST to /bs?ep=device.
    let request = b"\x41\x02\x00\x01\x01\xb2bs\x49ep=device";
    assert!(gone.is_session());
    gone.send(request).await.unwrap();
    let started = events.recv().await.unwrap();
    let Event::Started {
        address: before, ..
    } = started
    else {
        panic!("{started:?}");
    };

    let done = bootstrap(&mut objects, BootstrapRequest::new("device"));
    let done = done.await.unwrap();
    tokio::spawn(done.answer.send());
    let abandoned = events.recv().await.unwrap();
    assert!(
        matches!(&abandoned, Event::Abandoned { address, .. } if *address == before),
        "{abandoned:?}"
    );
    let started = events.recv().await.unwrap();
    assert!(
        matches!(&started, Event::Started { address, .. } if *address != before),
        "{started:?}"
    );
    let finished = events.recv().await.unwrap();
    assert!(matches!(finished, Event::Finished { .. }), "{finished:?}");
    drop(gone);
}

/// RFC 7252, section 4.7: PROBING_RATE is for the device, which is the same one in its next session.
#[tokio::test]
async fn a_device_that_does_not_respond_is_not_configured_in_its_next_session() {
    let (transport, address) = bind(BOOTSTRAP).await;
    // It takes more than the 247 seconds for which a request can be outstanding, at a byte a second.
    let provider = |_: &DtlsPeer, _: &BootstrapRequest| {
        let large = Node::new(Path::Resource(4242, 0, 0), vec![0; 600].into());
        Ok(Configuration::new().write(Path::Instance(4242, 0), [large]))
    };
    let server = BootstrapServer::new(transport, Config::default(), provider);
    tokio::spawn(server.run());

    // Whether it gets a Bootstrap-Write before the answer to a ping.
    for (name, is_written) in [("device", true), ("device", false), ("other", true)] {
        let objects = objects(address, credentials(BOOTSTRAP, name));
        let connector = AccountConnector::new(&objects.0.accounts[&0]).unwrap();
        let mut device = connector.connect(ProtocolVersion::V1_1).await.unwrap();
        let mut buffer = [0; 1500];
        // A POST to /bs.
        device.send(b"\x40\x02\x00\x01\xb2bs").await.unwrap();
        let length = timeout(SOON, device.receive(&mut buffer)).await;
        assert_eq!(buffer[..length.unwrap().unwrap()], *b"\x60\x44\x00\x01");
        if is_written {
            let length = timeout(SOON, device.receive(&mut buffer)).await;
            assert!(length.unwrap().unwrap() > 600);
            let acknowledgement = [0x60, 0, buffer[2], buffer[3]];
            device.send(&acknowledgement).await.unwrap();
        }
        device.send(b"\x40\x00\x00\x02").await.unwrap();
        let length = timeout(SOON, device.receive(&mut buffer)).await;
        let answer = &buffer[..length.unwrap().unwrap()];
        assert_eq!(answer, b"\x70\x00\x00\x02", "{name}");
    }
}

#[tokio::test]
async fn a_server_cannot_start_with_a_device_that_has_no_session() {
    let (address, mut events) = serve(anywhere(), EndpointIsIdentity).await;
    let mut objects = objects(address, credentials(BOOTSTRAP, "device"));
    let _done = bootstrap(&mut objects, BootstrapRequest::new("device"))
        .await
        .unwrap();
    let Event::Started { address: peer, .. } = events.recv().await.unwrap() else {
        panic!("it did not start");
    };

    // The device has a session with the other server only.
    let (transport, _) = bind(BOOTSTRAP).await;
    let provider = |_: &DtlsPeer, _: &BootstrapRequest| Ok(Configuration::new());
    let server = BootstrapServer::new(transport, Config::default(), provider);
    let handle = server.handle();
    tokio::spawn(server.run());
    let started = handle.start(peer, BootstrapRequest::new("device")).await;
    assert!(
        matches!(started, Err(BootstrapStartError::NotReachable(_))),
        "{started:?}"
    );
}

#[tokio::test]
async fn a_device_that_waits_for_its_bootstrap_server_makes_a_session_for_each_bootstrap() {
    let (transport, address) = bind(MANAGEMENT).await;
    let (server, driver) = Server::new(transport, ServerConfig::default());
    let mut registered = server.events().unwrap();
    tokio::spawn(driver.run());

    let (transport, bootstrap_address) = bind(BOOTSTRAP).await;
    let mut lifetime = 1000;
    let provider = move |_: &DtlsPeer, _: &BootstrapRequest| {
        let credentials = credentials(MANAGEMENT, "device");
        let mut account = Account::new(7, format!("coaps://{address}"), credentials);
        lifetime += 1;
        account.lifetime = lifetime;
        Ok(Configuration::new().delete(Path::Root).server(&account))
    };
    let bootstrap_server = BootstrapServer::new(transport, Config::default(), provider);
    let (mut events, handle) = (bootstrap_server.events(), bootstrap_server.handle());
    tokio::spawn(bootstrap_server.run());

    let mut config = EndpointConfig::default();
    config.listen = true;
    let connect =
        |objects: &Objects, instance| AccountConnector::new(&objects.0.accounts[&instance]);
    let objects = objects(bootstrap_address, credentials(BOOTSTRAP, "device"));
    let (endpoint, driver) =
        Endpoint::new(connect, Register::new("device", 300), objects, config).unwrap();
    tokio::spawn(driver.run());
    endpoint.start().await.unwrap();
    let Event::Started { address: peer, .. } = events.recv().await.unwrap() else {
        panic!("it did not start");
    };
    assert!(matches!(events.recv().await, Ok(Event::Finished { .. })));

    let mut lifetime = async || {
        let event = timeout(SOON, registered.recv()).await.unwrap().unwrap();
        let ServerEvent::Registered { id, .. } = event else {
            panic!("{event:?}");
        };
        let device = server.by_id(id).await.unwrap().unwrap();
        device.parameters.lifetime
    };
    assert_eq!(lifetime().await, 1001);
    // The one that it has asked in is of no use for the next.
    let started = handle
        .start(peer.clone(), BootstrapRequest::new("device"))
        .await;
    assert!(
        matches!(started, Err(BootstrapStartError::SessionUsed)),
        "{started:?}"
    );

    let mut used = peer.clone();
    for expected in [1002, 1003] {
        // The device keeps it for some seconds, to send its last answer again. Then it makes another.
        tokio::time::pause();
        tokio::time::advance(SOON).await;
        tokio::time::resume();
        let another = async {
            while let Err(error) = handle
                .start(peer.clone(), BootstrapRequest::new("device"))
                .await
            {
                let is_waited_for = matches!(
                    error,
                    BootstrapStartError::SessionUsed | BootstrapStartError::NotReachable(_)
                );
                assert!(is_waited_for, "{error}");
                tokio::task::yield_now().await;
            }
        };
        timeout(SOON, another).await.unwrap();
        assert!(matches!(events.recv().await, Ok(Event::Started { .. })));
        let event = timeout(SOON, events.recv()).await.unwrap().unwrap();
        let Event::Finished { address, .. } = event else {
            panic!("{event:?}");
        };
        assert_eq!(address.identity(), peer.identity());
        assert_ne!(address, used);
        used = address;
        assert_eq!(lifetime().await, expected);
    }
}

#[tokio::test]
async fn a_server_does_not_start_in_the_session_that_a_device_is_configured_in() {
    let (transport, address) = bind(BOOTSTRAP).await;
    let provider = |_: &DtlsPeer, _: &BootstrapRequest| Ok(Configuration::new());
    let server = BootstrapServer::new(transport, Config::default(), provider);
    let (mut events, handle) = (server.events(), server.handle());
    tokio::spawn(server.run());
    // It asks, and answers nothing.
    let objects = objects(address, credentials(BOOTSTRAP, "device"));
    let connector = AccountConnector::new(&objects.0.accounts[&0]).unwrap();
    let mut silent = connector.connect(ProtocolVersion::V1_1).await.unwrap();
    // A POST to /bs?ep=device.
    let request = b"\x41\x02\x00\x01\x01\xb2bs\x49ep=device";
    silent.send(request).await.unwrap();
    let event = timeout(SOON, events.recv()).await.unwrap().unwrap();
    let Event::Started { address: peer, .. } = event else {
        panic!("{event:?}");
    };
    // Another session would end that.
    let started = handle.start(peer, BootstrapRequest::new("device")).await;
    assert!(
        matches!(
            started,
            Err(BootstrapStartError::Start(StartError::UnderWay))
        ),
        "{started:?}"
    );
}

/// A bootstrap server that starts with a device that waits for it, and has no other server.
struct Starter {
    /// An earlier session of the device.
    peer: DtlsPeer,
    handle: BootstrapHandle<DtlsPeer>,
    events: Receiver<Event<DtlsPeer>>,
    /// Whether it asks for something that the device has first.
    is_right: Arc<AtomicBool>,
    address: SocketAddr,
}

impl Starter {
    async fn new() -> Self {
        let (transport, address) = bind(BOOTSTRAP).await;
        let is_right = Arc::new(AtomicBool::new(true));
        let does_right = Arc::clone(&is_right);
        let provider = move |_: &DtlsPeer, _: &BootstrapRequest| {
            let account = Account::new(7, "coaps://192.0.2.1", credentials(MANAGEMENT, "device"));
            let nothing = Node::new(Path::Resource(4242, 0, 0), 1.into());
            Ok(match does_right.load(Ordering::Relaxed) {
                true => Configuration::new().delete(Path::Root).server(&account),
                false => Configuration::new().write(Path::Instance(4242, 0), [nothing]),
            })
        };
        let server = BootstrapServer::new(transport, Config::default(), provider);
        let (mut events, handle) = (server.events(), server.handle());
        tokio::spawn(server.run());
        let mut objects = objects(address, credentials(BOOTSTRAP, "device"));
        let done = bootstrap(&mut objects, BootstrapRequest::new("device")).await;
        done.unwrap().answer.send().await;
        let Event::Started { address: peer, .. } = events.recv().await.unwrap() else {
            panic!("it did not start");
        };
        assert!(matches!(events.recv().await, Ok(Event::Finished { .. })));
        Self {
            peer,
            handle,
            events,
            is_right,
            address,
        }
    }

    /// Starts as soon as the device has a session for it, which is within so many seconds.
    async fn start_within(&mut self, seconds: u32) {
        let mut last = None;
        for _ in 0..seconds {
            let request = BootstrapRequest::new("device");
            match self.handle.start(self.peer.clone(), request).await {
                Ok(()) => {
                    let event = self.events.recv().await.unwrap();
                    assert!(matches!(event, Event::Started { .. }), "{event:?}");
                    return;
                }
                Err(error) => last = Some(error),
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        panic!("the device has no session for it: {last:?}");
    }
}

/// Runs a device that waits for this bootstrap server, and would not ask it for hours.
async fn wait_for(bootstrap_server: SocketAddr) -> Endpoint<Objects> {
    let mut config = EndpointConfig::default();
    config.listen = true;
    let mut objects = objects(bootstrap_server, credentials(BOOTSTRAP, "device"));
    objects.0.accounts.get_mut(&0).unwrap().hold_off = Some(1_000_000);
    let connect =
        |objects: &Objects, instance| AccountConnector::new(&objects.0.accounts[&instance]);
    let (endpoint, driver) =
        Endpoint::new(connect, Register::new("device", 300), objects, config).unwrap();
    tokio::spawn(driver.run());
    endpoint.start().await.unwrap();
    endpoint
}

#[tokio::test(start_paused = true)]
async fn a_device_that_refuses_a_start_makes_another_session_for_the_next() {
    let mut starter = Starter::new().await;
    let _endpoint = wait_for(starter.address).await;
    for _ in 0..3 {
        starter.is_right.store(false, Ordering::Relaxed);
        starter.start_within(60).await;
        let event = starter.events.recv().await.unwrap();
        assert!(matches!(event, Event::Failed { .. }), "{event:?}");
    }
    starter.is_right.store(true, Ordering::Relaxed);
    starter.start_within(60).await;
    let event = starter.events.recv().await.unwrap();
    assert!(matches!(event, Event::Finished { .. }), "{event:?}");
}

/// Passes on what a device and its server send. While `is_out` nothing that the server sends in a
/// session arrives, but for what makes it.
async fn relay(server: SocketAddr, is_out: Arc<AtomicBool>) -> SocketAddr {
    let front = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = front.local_addr().unwrap();
    tokio::spawn(async move {
        let mut backs: Vec<(SocketAddr, Arc<UdpSocket>)> = Vec::new();
        let front = Arc::new(front);
        let mut buffer = [0; 4096];
        loop {
            let (length, from) = front.recv_from(&mut buffer).await.unwrap();
            let known = backs.iter().find(|(device, _)| *device == from);
            let back = if let Some((_, back)) = known {
                Arc::clone(back)
            } else {
                let back = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
                back.connect(server).await.unwrap();
                backs.push((from, Arc::clone(&back)));
                let (front, down, is_out) =
                    (Arc::clone(&front), Arc::clone(&back), Arc::clone(&is_out));
                tokio::spawn(async move {
                    let mut buffer = [0; 4096];
                    while let Ok(length) = down.recv(&mut buffer).await {
                        // An alert, or data.
                        let is_lost =
                            matches!(buffer[0], 21 | 23) && is_out.load(Ordering::Relaxed);
                        if !is_lost {
                            front.send_to(&buffer[..length], from).await.unwrap();
                        }
                    }
                });
                back
            };
            back.send(&buffer[..length]).await.unwrap();
        }
    });
    address
}

#[tokio::test(start_paused = true)]
async fn a_device_that_never_heard_of_a_start_makes_another_session_for_the_next() {
    let mut starter = Starter::new().await;
    let is_out = Arc::new(AtomicBool::new(true));
    let _endpoint = wait_for(relay(starter.address, Arc::clone(&is_out)).await).await;
    starter.start_within(60).await;
    let event = starter.events.recv().await.unwrap();
    assert!(
        matches!(&event, Event::Failed { error, .. } if *error == RequestError::TimedOut),
        "{event:?}"
    );
    // The end of the session does not arrive either.
    tokio::time::sleep(Duration::from_secs(600)).await;
    let request = BootstrapRequest::new("device");
    let started = starter.handle.start(starter.peer.clone(), request).await;
    assert!(
        matches!(started, Err(BootstrapStartError::NotReachable(_))),
        "{started:?}"
    );
    is_out.store(false, Ordering::Relaxed);
    starter.start_within(1000).await;
    let event = starter.events.recv().await.unwrap();
    assert!(matches!(event, Event::Finished { .. }), "{event:?}");
}

#[tokio::test]
async fn a_server_does_not_start_in_a_session_in_which_the_device_has_sent_anything() {
    let mut starter = Starter::new().await;
    let connect = async |identity| {
        let objects = objects(starter.address, credentials(BOOTSTRAP, identity));
        let connector = AccountConnector::new(&objects.0.accounts[&0]).unwrap();
        connector.connect(ProtocolVersion::V1_1).await.unwrap()
    };
    let mut device = connect("device").await;
    device.send(b"no CoAP").await.unwrap();
    // Once the server has this it also has what came before.
    let mut other = connect("other").await;
    let request = b"\x41\x02\x00\x01\x01\xb2bs\x48ep=other";
    other.send(request).await.unwrap();
    let event = timeout(SOON, starter.events.recv()).await.unwrap().unwrap();
    assert!(
        matches!(&event, Event::Started { endpoint, .. } if endpoint == "other"),
        "{event:?}"
    );
    let request = BootstrapRequest::new("device");
    let started = starter.handle.start(starter.peer.clone(), request).await;
    assert!(
        matches!(started, Err(BootstrapStartError::SessionUsed)),
        "{started:?}"
    );
}

/// A server that knows the device only by the key for this purpose, whatever that is at the time, and
/// a bootstrap server that gives the device that key.
async fn serve_with_changing_key() -> (
    Arc<AtomicU8>,
    SocketAddr,
    Server<DtlsPeer>,
    Receiver<ServerEvent<DtlsPeer>>,
) {
    let purpose = Arc::new(AtomicU8::new(MANAGEMENT));
    let known = Arc::clone(&purpose);
    let keys = move |identity: &[u8]| {
        let identity = str::from_utf8(identity).ok()?;
        PreSharedKey::new(key(known.load(Ordering::Relaxed), identity)).ok()
    };
    let transport = DtlsServer::bind("127.0.0.1:0", keys).await.unwrap();
    let address = transport.local_addr().unwrap();
    let (server, driver) = Server::new(transport, ServerConfig::default());
    let registered = server.events().unwrap();
    tokio::spawn(driver.run());

    let (transport, bootstrap_server) = bind(BOOTSTRAP).await;
    let given = Arc::clone(&purpose);
    let provider = move |_: &DtlsPeer, _: &BootstrapRequest| {
        let credentials = credentials(given.load(Ordering::Relaxed), "device");
        let account = Account::new(7, format!("coaps://{address}"), credentials);
        Ok(Configuration::new().delete(Path::Root).server(&account))
    };
    let configures = BootstrapServer::new(transport, Config::default(), provider);
    tokio::spawn(configures.run());
    (purpose, bootstrap_server, server, registered)
}

async fn has_registered(events: &mut Receiver<ServerEvent<DtlsPeer>>) {
    let is_registered =
        async { while !matches!(events.recv().await.unwrap(), ServerEvent::Registered { .. }) {} };
    timeout(SOON, is_registered).await.unwrap();
}

#[tokio::test]
async fn a_client_by_itself_gets_a_new_session_when_a_bootstrap_changes_its_key() {
    let (purpose, bootstrap_server, _server, mut registered) = serve_with_changing_key().await;
    let mut objects = objects(bootstrap_server, credentials(BOOTSTRAP, "device"));
    let done = bootstrap(&mut objects, BootstrapRequest::new("device")).await;
    let account = done.unwrap().servers.swap_remove(0);
    let start = |objects: Objects| {
        let connector = AccountConnector::new(&objects.0.accounts[&account.security_instance]);
        let mut config = default_client_config();
        config.server_instance = account.server_instance;
        let parameters = Register::new("device", 86_400);
        Client::with_config(connector.unwrap(), parameters, objects, config).unwrap()
    };
    let (client, driver) = start(objects);
    let running = tokio::spawn(driver.run());
    client.register().await.unwrap();
    has_registered(&mut registered).await;

    purpose.store(3, Ordering::Relaxed);
    let copy = client.with_objects(|objects| objects.clone()).await;
    let done = bootstrap(&mut copy.unwrap(), BootstrapRequest::new("device")).await;
    let changes = done.unwrap().changes;
    let applied = changes.clone();
    let applied = client.with_objects(move |objects| applied.apply(objects));
    applied.await.unwrap().unwrap();
    let state = client.bootstrapped(changes).await.unwrap();
    assert_eq!(state, AccountState::Renewed);

    // The server does not know the key of before any more.
    drop(client);
    let (client, driver) = start(running.await.unwrap());
    tokio::spawn(driver.run());
    client.register().await.unwrap();
    has_registered(&mut registered).await;
    let nothing = client.bootstrapped(Changes::default()).await.unwrap();
    assert_eq!(nothing, AccountState::Same);
}

/// Connects with the account as it is each time.
struct Current(Arc<Mutex<SecurityAccount>>);

impl Connector for Current {
    type Connection = AccountConnection;

    async fn connect(&self, version: ProtocolVersion) -> io::Result<AccountConnection> {
        let connector = AccountConnector::new(&self.0.lock().unwrap());
        connector.unwrap().connect(version).await
    }
}

/// Waits for this, for some hours at most.
async fn until(events: &mut Receiver<ClientEvent>, is_so: impl Fn(&ClientEvent) -> bool) {
    let happens = async { while !is_so(&events.recv().await.unwrap()) {} };
    timeout(Duration::from_secs(6 * 3600), happens)
        .await
        .unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_client_that_has_given_up_goes_on_when_its_first_connection_with_a_new_key_fails() {
    let (purpose, bootstrap_server, server, _registered) = serve_with_changing_key().await;
    let mut objects = objects(bootstrap_server, credentials(BOOTSTRAP, "device"));
    let done = bootstrap(&mut objects, BootstrapRequest::new("device")).await;
    let account = done.unwrap().servers.swap_remove(0);
    let security = objects.0.accounts[&account.security_instance].clone();
    let current = Arc::new(Mutex::new(security));
    let mut config = default_client_config();
    config.server_instance = account.server_instance;
    config.retry.count = 2;
    config.retry.sequence_count = 1;
    let parameters = Register::new("device", 86_400);
    let connector = Current(Arc::clone(&current));
    let (client, driver) = Client::with_config(connector, parameters, objects, config).unwrap();
    let mut events = client.events().unwrap();
    tokio::spawn(driver.run());

    // The server has another key by now.
    purpose.store(3, Ordering::Relaxed);
    client.register().await.unwrap();
    until(&mut events, |event| {
        matches!(
            event,
            ClientEvent::Client(ClientSaid::RegisterFailed { retry_at: None, .. })
        )
    })
    .await;
    let copy = client.with_objects(|objects| objects.clone()).await;
    let done = bootstrap(&mut copy.unwrap(), BootstrapRequest::new("device")).await;
    let changes = done.unwrap().changes;
    let applied = changes.clone();
    let applied = client.with_objects(move |objects| {
        applied.apply(objects).unwrap();
        objects.0.accounts[&account.security_instance].clone()
    });
    *current.lock().unwrap() = applied.await.unwrap();
    let state = client.bootstrapped(changes).await.unwrap();
    assert_eq!(state, AccountState::Renewed);

    // It has that key a moment after the device.
    purpose.store(4, Ordering::Relaxed);
    client.reconnect().await.unwrap();
    until(&mut events, |event| {
        matches!(event, ClientEvent::Disconnected(_))
    })
    .await;
    purpose.store(3, Ordering::Relaxed);
    until(&mut events, |event| {
        matches!(event, ClientEvent::Client(ClientSaid::Registered))
    })
    .await;
    assert!(server.by_endpoint("device").await.unwrap().is_some());
}

/// Gives these connections, one after the other. `None` is one that cannot be made.
struct Script(Mutex<VecDeque<Option<Line>>>);

/// A session of which the test is the server.
struct Line {
    sent: mpsc::UnboundedSender<Vec<u8>>,
    received: mpsc::UnboundedReceiver<Vec<u8>>,
}

impl Line {
    /// Also gives what comes from the client, and what goes to it.
    fn new() -> (
        Self,
        mpsc::UnboundedReceiver<Vec<u8>>,
        mpsc::UnboundedSender<Vec<u8>>,
    ) {
        let (sent, from_client) = mpsc::unbounded_channel();
        let (to_client, received) = mpsc::unbounded_channel();
        (Self { sent, received }, from_client, to_client)
    }
}

impl Connection for Line {
    async fn receive(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let datagram = self.received.recv().await;
        let datagram = datagram.ok_or(io::ErrorKind::ConnectionAborted)?;
        buffer[..datagram.len()].copy_from_slice(&datagram);
        Ok(datagram.len())
    }

    async fn send(&mut self, datagram: &[u8]) -> io::Result<()> {
        let sent = self.sent.send(datagram.to_vec());
        sent.map_err(|_| io::ErrorKind::ConnectionAborted.into())
    }

    fn is_session(&self) -> bool {
        true
    }
}

impl Connector for Script {
    type Connection = Line;

    async fn connect(&self, _: ProtocolVersion) -> io::Result<Line> {
        let next = self.0.lock().unwrap().pop_front().flatten();
        next.ok_or(io::ErrorKind::HostUnreachable.into())
    }
}

/// A request that nobody acknowledged counts for 247 seconds (RFC 7252, section 4.8.2), but only on its
/// own connection (section 9.1). That is also so when the first try for the next one fails.
#[tokio::test(start_paused = true)]
async fn a_client_with_a_new_key_does_not_wait_for_a_request_of_its_last_connection() {
    let (purpose, bootstrap_server, _server, _registered) = serve_with_changing_key().await;
    let mut objects = objects(bootstrap_server, credentials(BOOTSTRAP, "device"));
    let done = bootstrap(&mut objects, BootstrapRequest::new("device")).await;
    let instance = done.unwrap().servers.swap_remove(0).server_instance;
    (objects.1.accounts.get_mut(&instance).unwrap()).mute_send = Some(false);
    let mut config = default_client_config();
    config.server_instance = instance;
    let (first, mut from_client, to_client) = Line::new();
    let (next, mut from_client_next, _to_client) = Line::new();
    let script = Script(Mutex::new([Some(first), None, Some(next)].into()));
    let parameters = Register::new("device", 86_400);
    let (client, driver) = Client::with_config(script, parameters, objects, config).unwrap();
    let mut events = client.events().unwrap();
    tokio::spawn(driver.run());
    client.register().await.unwrap();
    let register = from_client.recv().await.unwrap();
    // An acknowledgement with 2.01, the same message ID and token, and the location `rd`.
    let token_length = register[0] & 15;
    let mut created = vec![0x60 | token_length, 0x41];
    created.extend(&register[2..4 + usize::from(token_length)]);
    created.extend(b"\x82rd");
    to_client.send(created).unwrap();
    until(&mut events, |event| {
        matches!(event, ClientEvent::Client(ClientSaid::Registered))
    })
    .await;

    let nodes = vec![Node::new(Path::Resource(1, instance, 1), 300.into())];
    let send = client.send_values(nodes, DataFormat::SenmlCbor);
    let fails = until(&mut events, |event| {
        matches!(event, ClientEvent::Client(ClientSaid::SendFailed(_)))
    });
    // Nobody answers any transmission of it.
    let (sent, ()) = tokio::join!(send, fails);
    assert!(sent.is_err());

    purpose.store(3, Ordering::Relaxed);
    let copy = client.with_objects(|objects| objects.clone()).await;
    let done = bootstrap(&mut copy.unwrap(), BootstrapRequest::new("device")).await;
    let changes = done.unwrap().changes;
    let applied = changes.clone();
    let applied = client.with_objects(move |objects| applied.apply(objects));
    applied.await.unwrap().unwrap();
    let state = client.bootstrapped(changes).await.unwrap();
    assert_eq!(state, AccountState::Renewed);
    client.reconnect().await.unwrap();
    let register = timeout(Duration::from_secs(10), from_client_next.recv()).await;
    let register = register.expect("a Register at once").unwrap();
    assert!(register.windows(2).any(|option| option == b"rd"));
}

#[tokio::test]
async fn an_endpoint_gets_a_new_session_when_a_bootstrap_changes_the_key_of_a_server() {
    let (purpose, bootstrap_server, _server, mut registered) = serve_with_changing_key().await;
    let objects = objects(bootstrap_server, credentials(BOOTSTRAP, "device"));
    let connect =
        |objects: &Objects, instance| AccountConnector::new(&objects.0.accounts[&instance]);
    let parameters = Register::new("device", 300);
    let config = EndpointConfig::default();
    let (endpoint, driver) = Endpoint::new(connect, parameters, objects, config).unwrap();
    tokio::spawn(driver.run());
    endpoint.start().await.unwrap();
    has_registered(&mut registered).await;
    purpose.store(3, Ordering::Relaxed);
    endpoint.bootstrap().await.unwrap();
    // The server does not know the key of before any more.
    has_registered(&mut registered).await;
}

/// What names this certificate in a list of its authority.
fn revoked(der: Vec<u8>) -> RevokedCertificate {
    RevokedCertificate::of(&Certificate::new(der).unwrap()).unwrap()
}

/// LwM2M Transport 1.1.1, section 5.2.8.6: the device gets other credentials from its bootstrap server, as when
/// it cannot reach a server for another reason.
#[tokio::test]
async fn an_endpoint_whose_server_has_a_revoked_certificate_bootstraps() {
    let (transport, old) = bind_for_all(&SERVER, &DEVICE).await;
    let (old_server, driver) = Server::new(transport, ServerConfig::default());
    let mut registered = old_server.events().unwrap();
    tokio::spawn(driver.run());
    let (transport, new) = bind(MANAGEMENT).await;
    let (new_server, driver) = Server::new(transport, ServerConfig::default());
    let mut registered_anew = new_server.events().unwrap();
    tokio::spawn(driver.run());
    let (bootstrap_server, _events) = serve(new, EndpointIsIdentity).await;

    let mut objects = objects(bootstrap_server, credentials(BOOTSTRAP, "device"));
    let uri = format!("coaps://{old}");
    let account = SecurityAccount::server(7, uri, certified_credentials(&DEVICE, &SERVER));
    objects.0.accounts.insert(1, account);
    objects.1 = ServerObject::new(7, 300);
    // One attempt, and then it asks the bootstrap server.
    let server = objects.1.accounts.get_mut(&0).unwrap();
    server.retry_count = Some(1);
    server.sequence_count = Some(1);
    let list = RevokedCertificates::new();
    let checks = CertificateChecks::new().with_revoked(list.clone());
    let connect = move |objects: &Objects, instance| {
        AccountConnector::with_checks(&objects.0.accounts[&instance], &checks)
    };
    let parameters = Register::new("device", 300);
    let config = EndpointConfig::default();
    let (endpoint, driver) = Endpoint::new(connect, parameters, objects, config).unwrap();
    let mut events = endpoint.events().unwrap();
    tokio::spawn(driver.run());
    endpoint.start().await.unwrap();
    has_registered(&mut registered).await;
    let said = timeout(SOON, events.recv()).await.unwrap().unwrap();
    let EndpointEvent::Endpoint(EndpointSaid::Server { event, .. }) = said else {
        panic!("{said:?}");
    };
    assert_eq!(event, ClientSaid::Registered);

    list.add(revoked(certificate(&SERVER)));
    let mut ended = 0;
    while ended < 2 {
        let event = timeout(SOON, events.recv()).await.unwrap().unwrap();
        if let EndpointEvent::Disconnected { error, .. } = event {
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");
            ended += 1;
        }
    }
    // The Register that waits for a connection has a minute and a half.
    tokio::time::pause();
    let event = registered_anew.recv().await.unwrap();
    assert!(matches!(event, ServerEvent::Registered { .. }), "{event:?}");
}

/// The specification has no way back from that (LwM2M Transport 1.1.1, section 5.2.8.6), so the device only has to
/// keep out of it.
#[tokio::test]
async fn a_bootstrap_ends_when_the_certificate_of_its_server_is_revoked() {
    let list = RevokedCertificates::new();
    let (transport, address) = bind_for_all(&SERVER, &DEVICE).await;
    // It is revoked as the device waits for its configuration.
    let revoke = list.clone();
    let provider = move |_: &DtlsPeer, _: &BootstrapRequest| {
        revoke.add(revoked(certificate(&SERVER)));
        let account = credentials(MANAGEMENT, "device");
        let account = Account::new(7, format!("coaps://{}", anywhere()), account);
        Ok(Configuration::new().delete(Path::Root).server(&account))
    };
    let server = BootstrapServer::new(transport, Config::default(), provider);
    tokio::spawn(server.run());

    let mut objects = objects(address, certified_credentials(&DEVICE, &SERVER));
    let before = objects.0.clone();
    let checks = CertificateChecks::new().with_revoked(list.clone());
    let connector = AccountConnector::with_checks(&objects.0.accounts[&0], &checks).unwrap();
    let mut config = default_bootstrap_config();
    config.retry.count = 2;
    config.retry.timer = Duration::from_millis(1);
    config.retry.sequence_count = 1;
    let request = BootstrapRequest::new("device");
    let bootstrap = Bootstrap::with_config(connector, request, config).unwrap();
    let mut events = bootstrap.events();
    let heard = async {
        for _ in 0..2 {
            loop {
                let event = timeout(SOON, events.recv()).await.unwrap().unwrap();
                if let BootstrapEvent::Disconnected(error) = event {
                    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");
                    break;
                }
            }
        }
    };
    tokio::select! {
        done = bootstrap.run(&mut objects) => panic!("{done:?}"),
        () = heard => {}
    }
    assert_eq!(objects.0, before);
}

/// The alert ends the handshake (LwM2M Transport 1.1, section 5.2.9).
#[tokio::test(start_paused = true)]
async fn a_device_whose_server_does_not_know_its_key_gets_another_from_the_bootstrap_server() {
    a_device_with_a_wrong_key_bootstraps(|connector| connector, 115).await;
}

#[tokio::test(start_paused = true)]
async fn a_device_that_outlasts_alerts_gets_another_key_from_the_bootstrap_server_too() {
    a_device_with_a_wrong_key_bootstraps(AccountConnector::outlast_alerts, 90).await;
}

/// `noted_last` is the last alert that it takes note of.
async fn a_device_with_a_wrong_key_bootstraps(
    with_setting: fn(AccountConnector) -> AccountConnector,
    noted_last: u8,
) {
    let (transport, address) = bind(MANAGEMENT).await;
    let (server, driver) = Server::new(transport, ServerConfig::default());
    let mut registered = server.events().unwrap();
    tokio::spawn(driver.run());
    let (address, _events) = serve(address, EndpointIsIdentity).await;

    // The server of before answers whatever comes with unknown_psk_identity.
    let old = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let old_address = old.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = [0; 2048];
        loop {
            let (_, from) = old.recv_from(&mut buffer).await.unwrap();
            let alert = [21, 254, 253, 0, 0, 0, 0, 0, 0, 0, 9, 0, 2, 2, 115];
            old.send_to(&alert, from).await.unwrap();
            // Somebody's warning after it does not hide it from one that goes on.
            let warning = [21, 254, 253, 0, 0, 0, 0, 0, 0, 0, 10, 0, 2, 1, 90];
            old.send_to(&warning, from).await.unwrap();
        }
    });
    let mut objects = objects(address, credentials(BOOTSTRAP, "device"));
    let uri = format!("coaps://{old_address}");
    let account = SecurityAccount::server(7, uri, credentials(MANAGEMENT, "device"));
    objects.0.accounts.insert(1, account);
    objects.1 = ServerObject::new(7, 300);
    let (endpoint, driver) = Endpoint::new(
        move |objects: &Objects, instance| {
            AccountConnector::new(&objects.0.accounts[&instance]).map(with_setting)
        },
        Register::new("device", 300),
        objects,
        EndpointConfig::default(),
    )
    .unwrap();
    let mut events = endpoint.events().unwrap();
    tokio::spawn(driver.run());
    endpoint.start().await.unwrap();

    // Before the first Register has failed, and long before all attempts have.
    let first = events.recv().await.unwrap();
    let EndpointEvent::Disconnected {
        short_server_id: Some(7),
        error,
        ..
    } = first
    else {
        panic!("{first:?}");
    };
    assert_eq!(Alert::of(&error), Some(Alert(115)));
    assert_eq!(Alert::last_before(&error), Some(Alert(noted_last)));
    // The bootstrap, which writes the account anew, has only begun.
    let noted = endpoint.with_objects(|objects| objects.1.accounts[&0].tls_alert);
    assert_eq!(noted.await.unwrap(), Some(noted_last));
    let next = events.recv().await.unwrap();
    assert!(
        matches!(next, EndpointEvent::Endpoint(EndpointSaid::Bootstrap(_))),
        "{next:?}"
    );
    let event = registered.recv().await.unwrap();
    assert!(matches!(event, ServerEvent::Registered { .. }), "{event:?}");
}

/// A server that a device registers with, and a bootstrap server that gives it the account for that,
/// each time with a longer lifetime. The bootstrap server knows the device by all its credentials.
struct Servers {
    registered: Receiver<ServerEvent<DtlsPeer>>,
    server: Server<DtlsPeer>,
    bootstrapped: Receiver<Event<DtlsPeer>>,
    bootstrap: BootstrapHandle<DtlsPeer>,
    dtls: DtlsHandle,
    address: SocketAddr,
}

impl Servers {
    async fn new() -> Self {
        let (transport, address) = bind(MANAGEMENT).await;
        let (server, driver) = Server::new(transport, ServerConfig::default());
        let registered = server.events().unwrap();
        tokio::spawn(driver.run());

        let (transport, bootstrap_address) = bind_for_all(&SERVER, &DEVICE).await;
        let dtls = transport.handle();
        let mut lifetime = 1000;
        let provider = move |_: &DtlsPeer, _: &BootstrapRequest| {
            let credentials = credentials(MANAGEMENT, "device");
            let mut account = Account::new(7, format!("coaps://{address}"), credentials);
            lifetime += 1;
            account.lifetime = lifetime;
            Ok(Configuration::new().delete(Path::Root).server(&account))
        };
        let bootstrap_server = BootstrapServer::new(transport, Config::default(), provider);
        let (bootstrapped, bootstrap) = (bootstrap_server.events(), bootstrap_server.handle());
        tokio::spawn(bootstrap_server.run());
        Self {
            registered,
            server,
            bootstrapped,
            bootstrap,
            dtls,
            address: bootstrap_address,
        }
    }

    async fn start(&mut self, peer: &DtlsPeer) {
        let request = BootstrapRequest::new("device");
        self.bootstrap.start(peer.clone(), request).await.unwrap();
        let event = self.bootstrapped.recv().await.unwrap();
        assert!(matches!(event, Event::Started { .. }), "{event:?}");
        let event = timeout(SOON, self.bootstrapped.recv()).await.unwrap();
        let event = event.unwrap();
        assert!(
            matches!(&event, Event::Finished { address, .. } if address == peer),
            "{event:?}"
        );
    }

    async fn lifetime(&mut self) -> u32 {
        let event = timeout(SOON, self.registered.recv()).await.unwrap();
        let event = event.unwrap();
        let ServerEvent::Registered { id, .. } = event else {
            panic!("{event:?}");
        };
        let device = self.server.by_id(id).await.unwrap().unwrap();
        device.parameters.lifetime
    }
}

/// A device that only has its bootstrap server, and would not ask that for hours. Gives where it lets
/// that connect.
async fn waiting(
    bootstrap_server: SocketAddr,
    credentials: Credentials,
    listens: bool,
) -> (Endpoint<Objects>, SocketAddr) {
    let parameters = Register::new("device", 300);
    waiting_as(parameters, bootstrap_server, credentials, listens).await
}

/// The same for a device that registers with these.
async fn waiting_as(
    parameters: Register,
    bootstrap_server: SocketAddr,
    credentials: Credentials,
    listens: bool,
) -> (Endpoint<Objects>, SocketAddr) {
    let connect =
        |objects: &Objects, instance| AccountConnector::new(&objects.0.accounts[&instance]);
    waiting_with(connect, parameters, bootstrap_server, credentials, listens).await
}

/// The same with connectors that this makes.
async fn waiting_with(
    connect: impl Fn(&Objects, u16) -> Result<AccountConnector, UnsupportedAccount> + Send + 'static,
    parameters: Register,
    bootstrap_server: SocketAddr,
    credentials: Credentials,
    listens: bool,
) -> (Endpoint<Objects>, SocketAddr) {
    let mut config = EndpointConfig::default();
    config.listen = listens;
    let mut objects = objects(bootstrap_server, credentials);
    objects.0.accounts.get_mut(&0).unwrap().hold_off = Some(100_000);
    let (endpoint, driver) = Endpoint::new(connect, parameters, objects, config).unwrap();
    let listener = DtlsListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(driver.with_dtls_listener(listener).run());
    endpoint.start().await.unwrap();
    (endpoint, address)
}

#[tokio::test]
async fn a_bootstrap_server_connects_to_a_device_that_has_no_session() {
    type Called = fn(SocketAddr) -> DtlsDevice;
    let kinds: [(Credentials, Called); 3] = [
        (credentials(BOOTSTRAP, "device"), |device| {
            DtlsDevice::with_pre_shared_key(device, "device")
        }),
        (raw_credentials(&DEVICE, &SERVER), |device| {
            DtlsDevice::with_raw_public_key(device, "device")
        }),
        (certified_credentials(&DEVICE, &SERVER), |device| {
            DtlsDevice::with_certificate(device, "device")
        }),
    ];
    for (credentials, called) in kinds {
        let mut servers = Servers::new().await;
        let (_endpoint, device) = waiting(servers.address, credentials.clone(), true).await;
        let peer = servers.dtls.connect(called(device)).await.unwrap();
        assert!(has_proved(&peer, &credentials), "{peer:?}");
        assert_eq!(peer.address(), device);
        servers.start(&peer).await;
        assert_eq!(servers.lifetime().await, 1001);

        // The same once more, which takes a session that takes the place of the one before.
        let request = BootstrapRequest::new("device");
        let again = servers.bootstrap.start(peer.clone(), request).await;
        assert!(
            matches!(again, Err(BootstrapStartError::SessionUsed)),
            "{again:?}"
        );
        assert!(servers.bootstrapped.try_recv().is_err());
        let next = servers.dtls.connect(called(device)).await.unwrap();
        assert_ne!(next, peer);
        assert_eq!(next.identity(), peer.identity());
        servers.start(&next).await;
        assert_eq!(servers.lifetime().await, 1002);
    }
}

/// Only a DTLS client has to compare the name (LwM2M 1.0.2, section 7.1.9), and here that is the
/// bootstrap server. The name in its certificate is not the host of its account.
#[tokio::test]
async fn a_bootstrap_server_connects_to_a_device_of_lwm2m_1_0_that_knows_it_by_another_name() {
    let mut servers = Servers::new().await;
    let mut parameters = Register::new("device", 300);
    parameters.version = ProtocolVersion::V1_0;
    let credentials = certified_credentials(&DEVICE, &SERVER);
    let (_endpoint, device) = waiting_as(parameters, servers.address, credentials, true).await;
    let called = DtlsDevice::with_certificate(device, "device");
    let connecting = timeout(SOON, servers.dtls.connect(called)).await;
    let peer = connecting.unwrap().unwrap();
    servers.start(&peer).await;
    assert_eq!(servers.lifetime().await, 1001);
}

#[tokio::test]
async fn a_bootstrap_server_that_restarts_connects_to_a_device_with_a_session() {
    let mut before = Servers::new().await;
    let key = credentials(BOOTSTRAP, "device");
    let (_endpoint, device) = waiting(before.address, key, true).await;
    let called = DtlsDevice::with_pre_shared_key(device, "device");
    let peer = before.dtls.connect(called.clone()).await.unwrap();
    before.start(&peer).await;
    assert_eq!(before.lifetime().await, 1001);

    // It has the keys, and knows nothing of that session, nor does the device know of it.
    let mut after = Servers::new().await;
    let peer = after.dtls.connect(called).await.unwrap();
    after.start(&peer).await;
    assert_eq!(after.lifetime().await, 1001);
}

/// On a clock that is paused, as this takes the 60 seconds of a handshake.
async fn does_not_connect(dtls: &DtlsHandle, device: DtlsDevice) {
    let error = dtls.connect(device).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut, "{error}");
}

#[tokio::test(start_paused = true)]
async fn a_device_takes_no_handshake_until_the_application_lets_it() {
    let servers = Servers::new().await;
    let key = credentials(BOOTSTRAP, "device");
    let (_endpoint, device) = waiting(servers.address, key, false).await;
    let called = DtlsDevice::with_pre_shared_key(device, "device");
    does_not_connect(&servers.dtls, called).await;
}

#[tokio::test(start_paused = true)]
async fn a_device_takes_no_handshake_with_the_key_of_another_account() {
    let mut servers = Servers::new().await;
    // Of the bootstrap server the device knows another key.
    let key = credentials(MANAGEMENT, "device");
    let (_endpoint, device) = waiting(servers.address, key, true).await;
    let called = DtlsDevice::with_pre_shared_key(device, "device");
    does_not_connect(&servers.dtls, called).await;
    let called = DtlsDevice::with_pre_shared_key(device, "other");
    does_not_connect(&servers.dtls, called).await;
    assert!(servers.registered.try_recv().is_err());
}

#[tokio::test(start_paused = true)]
async fn a_device_goes_by_the_key_that_its_account_has_now() {
    let mut servers = Servers::new().await;
    let key = credentials(MANAGEMENT, "device");
    let (endpoint, device) = waiting(servers.address, key, true).await;
    let called = DtlsDevice::with_pre_shared_key(device, "device");
    does_not_connect(&servers.dtls, called.clone()).await;
    let renewed = endpoint.with_objects(|objects| {
        let account = objects.0.accounts.get_mut(&0).unwrap();
        account.credentials = credentials(BOOTSTRAP, "device");
    });
    renewed.await.unwrap();
    let peer = servers.dtls.connect(called.clone()).await.unwrap();
    servers.start(&peer).await;

    // Without the account nobody gets through.
    let deleted = endpoint.with_objects(|objects| objects.0.accounts.remove(&0));
    deleted.await.unwrap();
    does_not_connect(&servers.dtls, called).await;
}

#[tokio::test]
async fn a_handshake_with_a_device_goes_on_when_nobody_waits_for_it() {
    let mut servers = Servers::new().await;
    let key = credentials(BOOTSTRAP, "device");
    let (_endpoint, device) = waiting(servers.address, key, true).await;
    let called = DtlsDevice::with_pre_shared_key(device, "device");
    // It is polled until it has asked for the handshake.
    let dtls = servers.dtls.clone();
    tokio::select! {
        biased;
        _ = dtls.connect(called.clone()) => panic!("a handshake takes more than one step"),
        () = tokio::task::yield_now() => {}
    }
    // The next takes it over.
    let peer = servers.dtls.connect(called).await.unwrap();
    servers.start(&peer).await;
}

#[tokio::test]
async fn a_server_that_is_gone_connects_to_no_device() {
    let (transport, address) = bind(BOOTSTRAP).await;
    let handle = transport.handle();
    drop(transport);
    let called = DtlsDevice::with_pre_shared_key(address, "device");
    let error = handle.connect(called).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NotConnected);
    let identity = DtlsIdentity::PreSharedKey(b"device");
    let error = handle.end_session(identity).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NotConnected);
}

/// Waits until the server has no session with the device, and makes sure that it has not configured
/// it until then. The clock stands still meanwhile, or the device could just have ended the session
/// some seconds after a bootstrap.
async fn is_shut_out(servers: &mut Servers, peer: &DtlsPeer) {
    let begun_at = std::time::Instant::now();
    tokio::time::pause();
    loop {
        let request = BootstrapRequest::new("device");
        let started = servers.bootstrap.start(peer.clone(), request).await;
        if let Err(BootstrapStartError::NotReachable(_)) = started {
            break;
        }
        assert!(begun_at.elapsed() < SOON, "{started:?}");
        // It never waits, so that the clock does not go on by itself.
        tokio::task::yield_now().await;
    }
    tokio::time::resume();
    while let Ok(event) = servers.bootstrapped.try_recv() {
        assert!(!matches!(event, Event::Finished { .. }), "{event:?}");
    }
}

#[tokio::test]
async fn a_session_ends_with_the_account_that_it_was_made_for() {
    type Change = fn(&mut Objects);
    let changes: [Change; 3] = [
        |objects| {
            let account = objects.0.accounts.get_mut(&0).unwrap();
            account.credentials = credentials(MANAGEMENT, "device");
        },
        |objects| objects.0.accounts.get_mut(&0).unwrap().uri = "coaps://192.0.2.1".to_owned(),
        |objects| drop(objects.0.accounts.remove(&0)),
    ];
    for change in changes {
        for has_said_something in [false, true] {
            let mut servers = Servers::new().await;
            let key = credentials(BOOTSTRAP, "device");
            let (endpoint, device) = waiting(servers.address, key, true).await;
            let called = DtlsDevice::with_pre_shared_key(device, "device");
            let peer = servers.dtls.connect(called).await.unwrap();
            if has_said_something {
                servers.start(&peer).await;
            }
            // What does not change the account does not end it.
            endpoint
                .with_objects(|objects| objects.2.battery_level = Some(1))
                .await
                .unwrap();
            endpoint.with_objects(change).await.unwrap();
            is_shut_out(&mut servers, &peer).await;
        }
    }
}

/// LwM2M Transport 1.1.1, section 5.2.8.6, when the bootstrap server is the one that connects.
#[tokio::test]
async fn a_bootstrap_server_whose_certificate_is_revoked_cannot_connect_to_a_device() {
    for has_said_something in [false, true] {
        let mut servers = Servers::new().await;
        let list = RevokedCertificates::new();
        let checks = CertificateChecks::new().with_revoked(list.clone());
        let connect = move |objects: &Objects, instance| {
            AccountConnector::with_checks(&objects.0.accounts[&instance], &checks)
        };
        let key = certified_credentials(&DEVICE, &SERVER);
        let parameters = Register::new("device", 300);
        let (_endpoint, device) =
            waiting_with(connect, parameters, servers.address, key, true).await;
        let called = DtlsDevice::with_certificate(device, "device");
        let peer = servers.dtls.connect(called.clone()).await.unwrap();
        if has_said_something {
            servers.start(&peer).await;
        }
        list.add(revoked(certificate(&SERVER)));
        is_shut_out(&mut servers, &peer).await;
        // What tells the server why is not encrypted, so that it goes on for the time of a handshake.
        tokio::time::pause();
        does_not_connect(&servers.dtls, called.clone()).await;
        tokio::time::resume();
        list.replace([]);
        let next = timeout(SOON, servers.dtls.connect(called)).await;
        next.unwrap().unwrap();
    }
}

#[tokio::test]
async fn a_session_ends_when_the_endpoint_starts_or_stops_or_connects_again() {
    #[derive(PartialEq)]
    enum Does {
        Start,
        Stop,
        ConnectAgain,
    }
    for does in [Does::Start, Does::Stop, Does::ConnectAgain] {
        let mut servers = Servers::new().await;
        let key = credentials(BOOTSTRAP, "device");
        let (endpoint, device) = waiting(servers.address, key, true).await;
        let called = DtlsDevice::with_pre_shared_key(device, "device");
        let peer = servers.dtls.connect(called).await.unwrap();
        if does != Does::Start {
            servers.start(&peer).await;
        }
        match does {
            Does::Start => endpoint.start().await.unwrap(),
            Does::Stop => endpoint.deregister().await.unwrap(),
            Does::ConnectAgain => endpoint.reconnect().await.unwrap(),
        }
        is_shut_out(&mut servers, &peer).await;
    }
}

#[tokio::test]
async fn a_device_that_connects_again_leaves_the_connection_to_the_bootstrap_server_to_that() {
    let mut servers = Servers::new().await;
    // What the device would connect to.
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let key = credentials(BOOTSTRAP, "device");
    let (endpoint, device) = waiting(silent.local_addr().unwrap(), key, true).await;
    let called = DtlsDevice::with_pre_shared_key(device, "device");
    let peer = servers.dtls.connect(called.clone()).await.unwrap();
    servers.start(&peer).await;
    servers.lifetime().await;
    endpoint.reconnect().await.unwrap();
    let peer = servers.dtls.connect(called).await.unwrap();
    servers.start(&peer).await;
    servers.lifetime().await;
    let sent = silent.try_recv(&mut [0; 2048]).unwrap_err();
    assert_eq!(sent.kind(), io::ErrorKind::WouldBlock);
}

/// Has these configure the device, and then make another session in which nothing is sent yet.
async fn silent_session(servers: &mut Servers, device: SocketAddr) -> DtlsPeer {
    let called = DtlsDevice::with_pre_shared_key(device, "device");
    let peer = servers.dtls.connect(called.clone()).await.unwrap();
    servers.start(&peer).await;
    servers.lifetime().await;
    servers.dtls.connect(called).await.unwrap()
}

/// Has the device ask for a bootstrap, which it would not do for hours.
async fn ask_now(endpoint: &Endpoint<Objects>) {
    let waits_no_more = endpoint.with_objects(|objects| {
        objects.0.accounts.get_mut(&0).unwrap().hold_off = None;
    });
    waits_no_more.await.unwrap();
    endpoint.bootstrap().await.unwrap();
}

#[tokio::test]
async fn a_bootstrap_server_that_is_replaced_cannot_come_back() {
    // Another host has the key of the account too.
    let mut old = Servers::new().await;
    let (transport, address) = bind(BOOTSTRAP).await;
    let provider = move |_: &DtlsPeer, _: &BootstrapRequest| {
        let given = credentials(MANAGEMENT, "device");
        let next = bootstrap_account(anywhere(), &given);
        let account = Account::new(7, format!("coaps://{}", anywhere()), given);
        Ok(Configuration::new()
            .write(Path::Instance(0, 0), next)
            .server(&account))
    };
    let server = BootstrapServer::new(transport, Config::default(), provider);
    let mut events = server.events();
    tokio::spawn(server.run());

    let (endpoint, device) = waiting(address, credentials(BOOTSTRAP, "device"), true).await;
    let peer = silent_session(&mut old, device).await;
    // The device asks the one that its account is about.
    ask_now(&endpoint).await;
    let event = timeout(SOON, events.recv()).await.unwrap().unwrap();
    assert!(matches!(event, Event::Started { .. }), "{event:?}");
    let event = timeout(SOON, events.recv()).await.unwrap().unwrap();
    assert!(matches!(event, Event::Finished { .. }), "{event:?}");
    // For some seconds more it only sends that server its last answer again. After that it listens.
    tokio::time::pause();
    tokio::time::advance(SOON).await;
    tokio::time::resume();
    is_shut_out(&mut old, &peer).await;
}

#[tokio::test]
async fn a_device_that_asks_by_itself_is_not_configured_over_another_session() {
    let mut servers = Servers::new().await;
    // It asks where nobody answers, though others have the key.
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let key = credentials(BOOTSTRAP, "device");
    let (endpoint, device) = waiting(silent.local_addr().unwrap(), key, true).await;
    let peer = silent_session(&mut servers, device).await;
    // Until now it has left it to them to connect.
    let nothing = silent.try_recv(&mut [0; 1]).unwrap_err();
    assert_eq!(nothing.kind(), io::ErrorKind::WouldBlock);
    ask_now(&endpoint).await;
    let asked = timeout(SOON, silent.recv(&mut [0; 2048])).await;
    asked.unwrap().unwrap();
    is_shut_out(&mut servers, &peer).await;
}
