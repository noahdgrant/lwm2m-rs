//! Devices that get their servers from a bootstrap server over DTLS, on real sockets on this
//! machine.
#![cfg(feature = "dtls")]

use std::{net::SocketAddr, time::Duration};

use lwm2m_client::{
    bootstrap::Failure,
    endpoint::{Config as EndpointConfig, Event as EndpointSaid},
    objects::{Credentials, Device, Security, SecurityAccount, Server as ServerObject},
};
use lwm2m_core::{
    bootstrap::BootstrapRequest, data::Node, path::Path, registration::Register, status::StatusCode,
};
use lwm2m_server::{
    Config as ServerConfig, Event as ServerEvent, Refusal,
    bootstrap::{Access, Account, Config, Configuration, Event},
};
use lwm2m_tokio::{
    AccountConnection, AccountConnector, Alert, Bootstrap, BootstrapError, BootstrapServer,
    BootstrapStartError, Bootstrapped, Certificate, CertificateChecks, CertificateKeyPair,
    CertificateUsage, Client, Connection, Connector, DtlsConfig, DtlsCredentials, DtlsIdentity,
    DtlsPeer, DtlsServer, Endpoint, EndpointEvent, EndpointIsIdentity, PreSharedKey, RawKeyPair,
    RawPublicKey, Server, default_bootstrap_config, default_client_config,
};
use tokio::{net::UdpSocket, sync::broadcast::Receiver, time::timeout};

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

/// What a device has of its own keys, and of its server's.
fn raw_credentials(own: &Keys, server: &Keys) -> Credentials {
    Credentials::RawPublicKey {
        public_key: own.public(),
        private_key: own.private(),
        server_public_key: server.public(),
    }
}

fn certificate(keys: &Keys) -> Vec<u8> {
    Template::new("my name", keys).self_signed(keys)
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
    let mut gone = connector.connect().await.unwrap();
    // A POST to /bs?ep=device.
    let request = b"\x41\x02\x00\x01\x01\xb2bs\x49ep=device";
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
async fn a_server_starts_with_a_device_that_keeps_its_session() {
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
    let request = BootstrapRequest::new("device");
    handle.start(peer.clone(), request).await.unwrap();
    assert!(matches!(events.recv().await, Ok(Event::Started { .. })));
    let event = timeout(SOON, events.recv()).await.unwrap().unwrap();
    assert!(
        matches!(&event, Event::Finished { address, .. } if *address == peer),
        "{event:?}"
    );
    assert_eq!(lifetime().await, 1002);
}

#[tokio::test(start_paused = true)]
async fn a_device_whose_server_does_not_know_its_key_gets_another_from_the_bootstrap_server() {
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
            // Somebody's warning after it does not hide it.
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
        |objects: &Objects, instance| AccountConnector::new(&objects.0.accounts[&instance]),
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
    assert_eq!(Alert::last_before(&error), Some(Alert(90)));
    // The bootstrap, which writes the account anew, has only begun.
    let noted = endpoint.with_objects(|objects| objects.1.accounts[&0].tls_alert);
    assert_eq!(noted.await.unwrap(), Some(90));
    let next = events.recv().await.unwrap();
    assert!(
        matches!(next, EndpointEvent::Endpoint(EndpointSaid::Bootstrap(_))),
        "{next:?}"
    );
    let event = registered.recv().await.unwrap();
    assert!(matches!(event, ServerEvent::Registered { .. }), "{event:?}");
}
