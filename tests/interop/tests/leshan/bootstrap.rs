use std::time::Duration;

use lwm2m_client::{
    Object,
    bootstrap::Failure,
    endpoint::Config as EndpointConfig,
    objects::{
        AccessControl, AccessControlInstance, AccessRights, ConnectivityMonitoring,
        ConnectivityStatistics, Credentials, Device, HandshakeOptions, Location, NetworkBearer,
        Position, Security, SecurityAccount, Server as ServerObject,
    },
};
use lwm2m_core::{
    bootstrap::BootstrapRequest,
    data::{DataFormat, Node},
    path::Path,
    registration::{ProtocolVersion, Register},
    status::StatusCode,
};
use lwm2m_interop::{
    ClientCredentials, LeshanBootstrapServer, LeshanClient, LeshanServer, Network, file, soon,
};
use lwm2m_server::{
    AnyNameFromAnywhere, Config as ServerConfig, Event as ServerEvent, Refusal, RequestError,
    bootstrap::{Account, Answers, Config, Configuration, Event, Provider},
};
use lwm2m_tokio::{
    AccountConnection, AccountConnector, Bootstrap, BootstrapError, BootstrapServer, Bootstrapped,
    Certificate, CertificateKeyPair, CertificateUsage, Client, DtlsConfig, DtlsCredentials,
    DtlsIdentity, DtlsPeer, DtlsServer, Endpoint, PreSharedKey, RawKeyPair, RawPublicKey, Server,
    ServerError, UdpPeer, UdpServer, default_bootstrap_config, default_client_config,
};
use serde_json::{Value, json};
use tokio::sync::mpsc::{UnboundedSender, unbounded_channel};

use crate::authority;
use crate::keys::{DEVICE, Keys, OTHER, SERVER, Template};

const NAME: &str = "my-device";

type Objects = (Security, ServerObject, Device);

fn objects() -> Objects {
    let uri = format!("coap://127.0.0.1:{}", LeshanBootstrapServer::PORT);
    let account = SecurityAccount::bootstrap(uri, Credentials::None);
    (
        Security::new(account),
        // From an earlier bootstrap.
        ServerObject::new(9, 60),
        Device::default(),
    )
}

/// Has Leshan configure the objects, with one attempt.
async fn bootstrap(
    objects: &mut Objects,
    parameters: BootstrapRequest,
    version: ProtocolVersion,
) -> Result<Bootstrapped<AccountConnection>, BootstrapError> {
    let connector = AccountConnector::new(&objects.0.accounts[&0]).unwrap();
    let mut config = default_bootstrap_config();
    config.version = version;
    config.retry.count = 1;
    config.retry.sequence_count = 1;
    let bootstrap = Bootstrap::with_config(connector, parameters, config).unwrap();
    soon("the bootstrap", bootstrap.run(objects)).await
}

/// What Leshan gives a client: a server without security, and one with a key that is not there.
fn configuration(find_ids: bool) -> Value {
    let server = |id, lifetime| json!({"shortId": id, "lifetime": lifetime, "notifIfDisabled": true, "binding": "U"});
    json!({
        "toDelete": ["/0", "/1"],
        // It then asks for the instances with a Bootstrap-Discover, and picks others.
        "autoIdForSecurityObject": find_ids,
        "servers": {"0": server(123, 600), "1": server(124, 700)},
        "security": {
            "1": {
                "uri": "coap://127.0.0.1:5683",
                "bootstrapServer": false,
                "serverId": 123,
                "securityMode": "NO_SEC",
                "publicKeyOrId": [],
                "serverPublicKey": [],
                "secretKey": [],
            },
            "2": {
                "uri": "coaps://example.com:5684",
                "bootstrapServer": false,
                "serverId": 124,
                "securityMode": "PSK",
                "publicKeyOrId": b"me",
                "serverPublicKey": [],
                "secretKey": [1, 2, 255],
            },
        },
    })
}

#[tokio::test]
async fn our_client_is_configured_by_leshan_and_registers_with_leshan() {
    let network = Network::new();
    let mut leshan = LeshanBootstrapServer::start(&network).await;
    let mut server = LeshanServer::start(&network).await;
    leshan.configure(NAME, &configuration(true)).await;

    let mut objects = objects();
    let parameters = BootstrapRequest::new(NAME);
    let done = bootstrap(&mut objects, parameters, ProtocolVersion::V1_1).await;
    let done = done.unwrap();
    tokio::spawn(done.answer.send());
    leshan.session_event("finished", NAME).await;

    let account = &done.servers[0];
    let mut config = default_client_config();
    config.server_instance = account.server_instance;
    let (client, driver) = Client::with_config(
        AccountConnector::new(&objects.0.accounts[&account.security_instance]).unwrap(),
        Register::new(NAME, 600),
        objects,
        config,
    )
    .unwrap();
    tokio::spawn(driver.run());
    client.register().await.unwrap();
    server.event("REGISTRATION", NAME).await;
    let path = format!("/api/clients/{NAME}");
    let (_, registration) = server.request("GET", &path, None).await;
    assert_eq!(registration["lifetime"], 600);
}

#[tokio::test]
async fn our_endpoint_is_configured_by_leshan_whenever_leshan_says_so() {
    let network = Network::new();
    let mut leshan = LeshanBootstrapServer::start(&network).await;
    let mut server = LeshanServer::start(&network).await;
    leshan.configure(NAME, &configuration(false)).await;

    let mut objects = objects();
    objects.1.can_bootstrap = true;
    let (endpoint, driver) = Endpoint::new(
        |objects: &Objects, instance| AccountConnector::new(&objects.0.accounts[&instance]),
        Register::new(NAME, 600),
        objects,
        EndpointConfig::default(),
    )
    .unwrap();
    tokio::spawn(driver.run());
    // Its one account of a server is not whole, so it bootstraps.
    endpoint.start().await.unwrap();
    leshan.session_event("finished", NAME).await;
    server.event("REGISTRATION", NAME).await;

    let path = format!("/api/clients/{NAME}/1/0/9");
    let (_, answer) = server.request("POST", &path, None).await;
    assert_eq!(answer["status"], "CHANGED(204)", "{answer}");
    leshan.session_event("finished", NAME).await;
    // Leshan wrote the credentials again, so it registers anew.
    server.event("REGISTRATION", NAME).await;
}

#[tokio::test]
async fn our_client_is_configured_by_leshan_in_each_format() {
    use ProtocolVersion::V1_1;

    let network = Network::new();
    let mut leshan = LeshanBootstrapServer::start(&network).await;
    leshan.configure(NAME, &configuration(false)).await;
    for (version, format) in [
        (V1_1, None),
        (V1_1, Some(DataFormat::Tlv)),
        (V1_1, Some(DataFormat::SenmlJson)),
        (V1_1, Some(DataFormat::SenmlCbor)),
    ] {
        let mut objects = objects();
        let factory = objects.0.accounts[&0].clone();
        let mut parameters = BootstrapRequest::new(NAME);
        parameters.preferred_format = format;
        let done = bootstrap(&mut objects, parameters, version).await.unwrap();
        tokio::spawn(done.answer.send());
        leshan.session_event("finished", NAME).await;

        let ids: Vec<_> = (done.servers.iter())
            .map(|server| {
                let instances = (server.security_instance, server.server_instance);
                (server.short_server_id, instances)
            })
            .collect();
        assert_eq!(ids, [(123, (1, 0)), (124, (2, 1))], "{version} {format:?}");
        assert_eq!(objects.0.accounts.len(), 3);
        assert_eq!(objects.0.accounts[&0], factory);
        assert_eq!(objects.0.accounts[&1].uri, "coap://127.0.0.1:5683");
        assert_eq!(objects.0.accounts[&1].credentials, Credentials::None);
        let key = Credentials::PreSharedKey {
            identity: b"me".to_vec(),
            key: vec![1, 2, 255],
        };
        assert_eq!(objects.0.accounts[&2].credentials, key);
        assert_eq!(objects.1.accounts[&0].lifetime, 600);
        assert_eq!(objects.1.accounts[&1].lifetime, 700);
    }
}

/// LwM2M 1.0.2, section 7.3.1.3: with several servers there have to be instances of Access Control.
#[tokio::test]
async fn leshan_has_to_give_our_client_of_1_0_rights_with_several_servers() {
    let network = Network::new();
    let mut leshan = LeshanBootstrapServer::start(&network).await;
    let mut configuration = configuration(false);
    leshan.configure(NAME, &configuration).await;
    let (security, servers, device) = objects();
    let mut objects = (security, servers, device, AccessControl::default());
    let bootstrap = |objects: &(Security, _, _, _)| {
        let connector = AccountConnector::new(&objects.0.accounts[&0]).unwrap();
        let mut config = default_bootstrap_config();
        config.version = ProtocolVersion::V1_0;
        Bootstrap::with_config(connector, BootstrapRequest::new(NAME), config).unwrap()
    };
    let refused = bootstrap(&objects);
    tokio::select! {
        _ = refused.run(&mut objects) => panic!("it is over"),
        _ = leshan.session_event("failed", NAME) => {}
    }
    assert_eq!(objects.0.accounts.len(), 1);

    configuration["acls"] = json!({
        "0": {
            "objectId": 3,
            "objectInstanceId": 0,
            "acls": {"0": 1},
            "AccessControlOwner": 124,
        },
    });
    leshan.configure(NAME, &configuration).await;
    let accepted = bootstrap(&objects);
    let done = soon("the bootstrap", accepted.run(&mut objects)).await;
    tokio::spawn(done.unwrap().answer.send());
    leshan.session_event("finished", NAME).await;
    assert_eq!(objects.0.accounts.len(), 3);
    assert_eq!(objects.1.accounts[&1].lifetime, 700);
    let rights = AccessControlInstance::new(3, 0, 124).grant(0, AccessRights::READ);
    assert!(objects.3.instances.values().eq([&rights]));
}

/// Leshan's bootstrap server writes nothing but accounts and rights, so this is all that it can do
/// to the other objects.
#[tokio::test]
async fn leshan_deletes_everything_our_client_has_but_the_device() {
    let network = Network::new();
    let mut leshan = LeshanBootstrapServer::start(&network).await;
    let mut configuration = configuration(false);
    configuration["toDelete"] = json!(["/"]);
    leshan.configure(NAME, &configuration).await;

    let (security, servers, device) = objects();
    let mut location = Location::default();
    location.position = Some(Position::new(1.0, 2.0, 3));
    let mut objects = (
        security,
        servers,
        device,
        ConnectivityMonitoring::new(NetworkBearer::Ethernet, 0),
        location,
        ConnectivityStatistics::default(),
    );
    let connector = AccountConnector::new(&objects.0.accounts[&0]).unwrap();
    let bootstrap = Bootstrap::new(connector, BootstrapRequest::new(NAME)).unwrap();
    let done = soon("the bootstrap", bootstrap.run(&mut objects)).await;
    let done = done.unwrap();
    tokio::spawn(done.answer.send());
    leshan.session_event("finished", NAME).await;

    assert_eq!(objects.0.accounts.len(), 3);
    assert!(objects.1.accounts.keys().eq(&[0, 1]));
    assert_eq!(objects.2.instances(), [0]);
    assert!(objects.3.instances().is_empty());
    assert!(objects.4.instances().is_empty());
    assert!(objects.5.instances().is_empty());
}

#[tokio::test]
async fn leshan_gives_our_client_the_rights_of_each_server() {
    let network = Network::new();
    let mut leshan = LeshanBootstrapServer::start(&network).await;
    let mut server = LeshanServer::start(&network).await;
    let mut configuration = configuration(false);
    configuration["acls"] = json!({
        "0": {
            "objectId": 3,
            "objectInstanceId": 0,
            "acls": {"0": 1, "123": 3},
            "AccessControlOwner": 124,
        },
        "1": {
            "objectId": 1,
            "objectInstanceId": 0,
            "acls": {"0": 0},
            "AccessControlOwner": 124,
        },
    });
    leshan.configure(NAME, &configuration).await;

    let (security, servers, device) = objects();
    let mut objects = (security, servers, device, AccessControl::default());
    let connector = AccountConnector::new(&objects.0.accounts[&0]).unwrap();
    let parameters = BootstrapRequest::new(NAME);
    let bootstrap = Bootstrap::new(connector, parameters).unwrap();
    let done = soon("the bootstrap", bootstrap.run(&mut objects)).await;
    let done = done.unwrap();
    tokio::spawn(done.answer.send());
    leshan.session_event("finished", NAME).await;
    let written = AccessRights::READ | AccessRights::WRITE;
    let expected = [
        AccessControlInstance::new(3, 0, 124)
            .grant(0, AccessRights::READ)
            .grant(123, written),
        AccessControlInstance::new(1, 0, 124).grant(0, AccessRights::NONE),
    ];
    assert!(objects.3.instances.values().eq(&expected));

    // Leshan's server is 123.
    let account = &done.servers[0];
    let mut config = default_client_config();
    config.server_instance = account.server_instance;
    let connector = AccountConnector::new(&objects.0.accounts[&account.security_instance]);
    let parameters = Register::new(NAME, 600);
    let client = Client::with_config(connector.unwrap(), parameters, objects, config);
    let (client, driver) = client.unwrap();
    tokio::spawn(driver.run());
    client.register().await.unwrap();
    server.event("REGISTRATION", NAME).await;
    for (method, path, status) in [
        ("GET", "/3/0/16", "CONTENT(205)"),
        ("POST", "/3/0/4", "UNAUTHORIZED(401)"),
        ("GET", "/1/0/1", "UNAUTHORIZED(401)"),
        ("GET", "/1", "CONTENT(205)"),
    ] {
        let uri = format!("/api/clients/{NAME}{path}");
        let (_, answer) = server.request(method, &uri, None).await;
        assert_eq!(answer["status"], status, "{method} {path}: {answer}");
    }
}

#[tokio::test]
async fn our_client_keeps_what_it_has_when_leshan_does_not_know_it() {
    let network = Network::new();
    let mut leshan = LeshanBootstrapServer::start(&network).await;
    let mut objects = objects();
    let before = (objects.0.clone(), objects.1.clone());
    let parameters = BootstrapRequest::new("stranger");
    let result = bootstrap(&mut objects, parameters, ProtocolVersion::V1_1).await;
    assert!(matches!(
        result.unwrap_err(),
        BootstrapError::Failed(Failure::Refused { code, .. }) if code == StatusCode::BAD_REQUEST
    ));
    leshan.session_event("failed", "stranger").await;
    assert_eq!((objects.0, objects.1), before);
}

#[tokio::test]
async fn leshans_client_is_configured_by_us_and_registers_with_us() {
    let network = Network::new();
    let transport = UdpServer::bind("127.0.0.1:5683").await.unwrap();
    let (server, driver) =
        Server::with_access(transport, ServerConfig::default(), AnyNameFromAnywhere);
    let mut registrations = server.events().unwrap();
    tokio::spawn(driver.run());

    let transport = UdpServer::bind("127.0.0.1:5783").await.unwrap();
    let provider = |_: &UdpPeer, request: &BootstrapRequest| {
        let mut account = Account::new(123, "coap://127.0.0.1:5683", Credentials::None);
        account.lifetime = 600;
        let configuration = Configuration::new()
            .delete(Path::Object(0))
            .delete(Path::Object(1))
            // It has none.
            .delete(Path::Instance(0, 99))
            .server(&account);
        // What it gets when the configuration does not say.
        assert_eq!(request.preferred_format, Some(DataFormat::SenmlCbor));
        Ok(match request.endpoint.as_deref() {
            Some("json") => configuration.with_format(DataFormat::SenmlJson),
            Some("tlv") => configuration.with_format(DataFormat::Tlv),
            _ => configuration,
        })
    };
    let bootstrap_server =
        BootstrapServer::with_access(transport, Config::default(), provider, AnyNameFromAnywhere);
    let mut events = bootstrap_server.events();
    tokio::spawn(bootstrap_server.run());

    for name in [NAME, "json", "tlv"] {
        let _leshan = LeshanClient::start(&network, "coap://127.0.0.1:5783", name, &["-b"]);
        let mut next = async || soon("the bootstrap", events.recv()).await.unwrap();
        let expected = name;
        match next().await {
            Event::Started { endpoint, .. } => assert_eq!(endpoint, expected),
            other => panic!("{other:?}"),
        }
        match next().await {
            Event::Finished { endpoint, .. } => assert_eq!(endpoint, expected),
            other => panic!("{other:?}"),
        }
        match soon("a registration", registrations.recv()).await.unwrap() {
            ServerEvent::Registered { id, .. } => {
                let device = server.by_id(id).await.unwrap().unwrap();
                assert_eq!(device.endpoint, name);
                assert_eq!(device.parameters.lifetime, 600);
            }
            other => panic!("{other:?}"),
        }
    }
}

#[tokio::test]
async fn leshans_client_bootstraps_again_when_we_say_so() {
    let network = Network::new();
    let transport = UdpServer::bind("127.0.0.1:5683").await.unwrap();
    let (server, driver) =
        Server::with_access(transport, ServerConfig::default(), AnyNameFromAnywhere);
    let mut registrations = server.events().unwrap();
    tokio::spawn(driver.run());

    let transport = UdpServer::bind("127.0.0.1:5783").await.unwrap();
    let mut lifetime = 600;
    let provider = move |_: &UdpPeer, _: &BootstrapRequest| {
        let mut account = Account::new(123, "coap://127.0.0.1:5683", Credentials::None);
        account.lifetime = lifetime;
        lifetime += 1;
        Ok(Configuration::new()
            .delete(Path::Object(0))
            .delete(Path::Object(1))
            .server(&account))
    };
    let bootstrap_server =
        BootstrapServer::with_access(transport, Config::default(), provider, AnyNameFromAnywhere);
    let mut events = bootstrap_server.events();
    tokio::spawn(bootstrap_server.run());

    let _leshan = LeshanClient::start(&network, "coap://127.0.0.1:5783", NAME, &["-b"]);
    let mut configured = async || {
        let started = soon("the bootstrap", events.recv()).await.unwrap();
        assert!(matches!(started, Event::Started { .. }), "{started:?}");
        let finished = soon("the bootstrap", events.recv()).await.unwrap();
        assert!(matches!(finished, Event::Finished { .. }), "{finished:?}");
    };
    // Each bootstrap gives another lifetime, so this says which one a registration comes after.
    let mut registered = async |lifetime| {
        loop {
            let event = soon("a registration", registrations.recv()).await.unwrap();
            if let ServerEvent::Registered { id, .. } = event
                && let Some(device) = server.by_id(id).await.unwrap()
                && device.parameters.lifetime == lifetime
            {
                break id;
            }
        }
    };
    configured().await;
    let id = registered(600).await;
    let trigger = Path::Resource(1, 123, 9);
    // Its next registration can be here before the answer, and ends the one that this is for.
    let executed = server.execute(id, trigger, "").await;
    assert!(
        matches!(
            executed,
            Ok(()) | Err(ServerError::Request(RequestError::NotRegistered))
        ),
        "{executed:?}"
    );
    configured().await;
    registered(601).await;
}

/// Asks what a client has, gives it an account, and asks again. It passes on the answers.
struct Asks(UnboundedSender<Answers>);

impl Provider<UdpPeer> for Asks {
    fn configuration(
        &mut self,
        _: &UdpPeer,
        request: &BootstrapRequest,
    ) -> Result<Configuration, Refusal> {
        // Leshan's client has no Access Control object.
        let asks = Configuration::new()
            .discover(Path::Root)
            .read(Path::Object(1))
            .read(Path::Object(2));
        Ok(in_format(asks, request))
    }

    fn answered(
        &mut self,
        _: &UdpPeer,
        request: &BootstrapRequest,
        answers: &Answers,
    ) -> Result<Configuration, Refusal> {
        self.0.send(answers.clone()).unwrap();
        if !answers.nodes.is_empty() {
            return Ok(Configuration::new());
        }
        let mut account = Account::new(123, "coap://127.0.0.1:5683", Credentials::None);
        account.lifetime = 600;
        let configuration = Configuration::new()
            .server(&account)
            .discover(Path::Object(0))
            .discover(Path::Object(1))
            .read(Path::Instance(1, 123));
        Ok(in_format(configuration, request))
    }
}

fn in_format(configuration: Configuration, request: &BootstrapRequest) -> Configuration {
    match request.endpoint.as_deref() {
        Some("json") => configuration.with_format(DataFormat::SenmlJson),
        Some("tlv") => configuration.with_format(DataFormat::Tlv),
        _ => configuration,
    }
}

#[tokio::test]
async fn leshans_client_says_what_it_has_before_and_after_it_is_configured() {
    let network = Network::new();
    let transport = UdpServer::bind("127.0.0.1:5783").await.unwrap();
    let (sender, mut answers) = unbounded_channel();
    let server = BootstrapServer::with_access(
        transport,
        Config::default(),
        Asks(sender),
        AnyNameFromAnywhere,
    );
    let mut events = server.events();
    tokio::spawn(server.run());

    for name in [NAME, "json", "tlv"] {
        let _leshan = LeshanClient::start(&network, "coap://127.0.0.1:5783", name, &["-b"]);
        let started = soon("the bootstrap", events.recv()).await.unwrap();
        assert!(matches!(started, Event::Started { .. }), "{started:?}");
        let ended = soon("the end of the bootstrap", events.recv())
            .await
            .unwrap();
        assert!(matches!(ended, Event::Finished { .. }), "{name}: {ended:?}");

        let before = answers.recv().await.unwrap();
        let has = |answers: &Answers, path| answers.links.iter().any(|link| link.path == path);
        let root = before.links.iter().find(|link| link.path == Path::Root);
        assert!(root.unwrap().enabler_version.is_some());
        assert!(has(&before, Path::Instance(0, 0)), "{before:?}");
        assert!(has(&before, Path::Instance(3, 0)), "{before:?}");
        assert_eq!(before.nodes, []);

        let after = answers.recv().await.unwrap();
        for object in [0, 1] {
            let path = Path::Instance(object, 123);
            let link = after.links.iter().find(|link| link.path == path);
            assert_eq!(link.unwrap().short_server_id, Some(123), "{after:?}");
        }
        assert!(has(&after, Path::Instance(3, 0)), "from the first answer");
        let lifetime = Node::new(Path::Resource(1, 123, 1), 600.into());
        assert!(after.nodes.contains(&lifetime), "{after:?}");
    }
}

/// What a device has for its bootstrap server, and what it is given for its server.
pub const BOOTSTRAP_KEY: [u8; 16] = [0xAB; 16];
pub const KEY: [u8; 16] = [0xCD; 16];

pub fn pre_shared_key(key: [u8; 16]) -> Credentials {
    Credentials::PreSharedKey {
        identity: NAME.into(),
        key: key.into(),
    }
}

fn raw_public_key(own: &Keys, server_public_key: Vec<u8>) -> Credentials {
    Credentials::RawPublicKey {
        public_key: own.public(),
        private_key: own.private(),
        server_public_key,
    }
}

pub fn certificate(own: &Keys, server_certificate: Vec<u8>) -> Credentials {
    Credentials::Certificate {
        certificate: Template::new(NAME, own).self_signed(own),
        private_key: own.private(),
        server_certificate,
    }
}

/// That of our server, or of Leshan's bootstrap server.
pub fn server_certificate() -> Vec<u8> {
    Template::new("localhost", &SERVER).self_signed(&SERVER)
}

/// What Leshan has to know of a client with these.
fn known_by(credentials: &Credentials) -> ClientCredentials<'_> {
    match credentials {
        Credentials::PreSharedKey { key, .. } => ClientCredentials::PreSharedKey(key),
        Credentials::RawPublicKey { public_key, .. } => ClientCredentials::RawPublicKey(public_key),
        Credentials::Certificate { .. } => ClientCredentials::Certificate,
        other => panic!("{other:?}"),
    }
}

/// What Leshan's server shows, in DER.
struct Shown {
    public_key: Vec<u8>,
    certificate: Vec<u8>,
}

/// Our client has `before` for Leshan's bootstrap server, and gets what `given` makes for its server.
async fn our_client_is_given(before: Credentials, given: impl FnOnce(Shown) -> Credentials) {
    let options = HandshakeOptions::default();
    our_client_is_given_with(before, &[], &options, given).await;
}

/// The same with these options for Leshan's server, and for how our client checks it.
async fn our_client_is_given_with(
    before: Credentials,
    server_args: &[&str],
    options: &HandshakeOptions,
    given: impl FnOnce(Shown) -> Credentials,
) {
    let network = Network::new();
    let private = file(&SERVER.private());
    let (public, certificate) = (file(&SERVER.public()), file(&server_certificate()));
    let args = match before {
        Credentials::Certificate { .. } => ["-xcert", &certificate, "-xprik", &private],
        _ => ["-rpubk", &public, "-rprik", &private],
    };
    let mut leshan = LeshanBootstrapServer::start_with(&network, &args).await;
    let mut server = LeshanServer::start_with(&network, server_args).await;
    let given = given(Shown {
        public_key: server.public_key().await,
        certificate: server.certificate().await,
    });
    leshan.set_credentials(NAME, &known_by(&before)).await;
    server.set_credentials(NAME, &known_by(&given)).await;
    let mut configured = configuration(false);
    configured["servers"] = json!({"0": configured["servers"]["0"]});
    let security = configured["security"]["1"].as_object_mut().unwrap();
    let (mode, [public_key, server_public_key, secret_key]) = given.to_resources();
    security["uri"] = json!("coaps://127.0.0.1:5684");
    security["securityMode"] = json!(["PSK", "RPK", "X509"][usize::try_from(mode).unwrap()]);
    security["publicKeyOrId"] = json!(public_key);
    security["serverPublicKey"] = json!(server_public_key);
    security["secretKey"] = json!(secret_key);
    if options.usage == CertificateUsage::TrustAnchorAssertion {
        security.insert("certificateUsage".into(), json!("TRUST_ANCHOR_ASSERTION"));
    }
    security.insert("sni".into(), json!(options.server_name));
    configured["security"] = json!({"1": configured["security"]["1"]});
    leshan.configure(NAME, &configured).await;

    let mut objects = objects();
    let uri = format!("coaps://127.0.0.1:{}", LeshanBootstrapServer::SECURE_PORT);
    objects.0 = Security::new(SecurityAccount::bootstrap(uri, before));
    let parameters = BootstrapRequest::new(NAME);
    let done = bootstrap(&mut objects, parameters, ProtocolVersion::V1_1).await;
    let done = done.unwrap();
    tokio::spawn(done.answer.send());
    leshan.session_event("finished", NAME).await;

    let account = &done.servers[0];
    let security = &objects.0.accounts[&account.security_instance];
    assert_eq!(security.credentials, given);
    assert_eq!(security.handshake, *options);
    let connector = AccountConnector::new(security).unwrap();
    let mut config = default_client_config();
    config.server_instance = account.server_instance;
    let parameters = Register::new(NAME, 600);
    let (client, driver) = Client::with_config(connector, parameters, objects, config).unwrap();
    tokio::spawn(driver.run());
    client.register().await.unwrap();
    server.event("REGISTRATION", NAME).await;
}

#[tokio::test]
async fn our_client_is_configured_by_leshan_over_dtls_and_registers_with_the_key_it_got() {
    our_client_is_given(pre_shared_key(BOOTSTRAP_KEY), |_| pre_shared_key(KEY)).await;
}

#[tokio::test]
async fn our_client_with_a_pre_shared_key_gets_raw_public_keys_from_leshan() {
    let given = |server: Shown| raw_public_key(&OTHER, server.public_key);
    our_client_is_given(pre_shared_key(BOOTSTRAP_KEY), given).await;
}

#[tokio::test]
async fn our_client_with_a_raw_public_key_is_configured_by_leshan() {
    let before = raw_public_key(&DEVICE, SERVER.public());
    our_client_is_given(before, |server| raw_public_key(&OTHER, server.public_key)).await;
}

#[tokio::test]
async fn our_client_with_a_pre_shared_key_gets_a_certificate_from_leshan() {
    let given = |server: Shown| certificate(&OTHER, server.certificate);
    our_client_is_given(pre_shared_key(BOOTSTRAP_KEY), given).await;
}

#[tokio::test]
async fn our_client_with_a_certificate_is_configured_by_leshan() {
    let before = certificate(&DEVICE, server_certificate());
    our_client_is_given(before, |server| certificate(&OTHER, server.certificate)).await;
}

#[tokio::test]
async fn our_client_gets_an_authority_and_the_name_of_its_server_from_leshan() {
    let chain = file(authority::chain_of_server().as_bytes());
    let (private, root) = (file(&SERVER.private()), file(&authority::root()));
    let args = ["-xcert", &chain, "-xprik", &private, "-ts", &root];
    let mut options = HandshakeOptions::default();
    options.usage = CertificateUsage::TrustAnchorAssertion;
    options.server_name = Some(authority::SERVER_NAME.into());
    let given = |_| Credentials::Certificate {
        certificate: authority::client_below_root(NAME, &OTHER),
        private_key: OTHER.private(),
        server_certificate: authority::root(),
    };
    our_client_is_given_with(pre_shared_key(BOOTSTRAP_KEY), &args, &options, given).await;
}

#[tokio::test]
async fn leshan_takes_our_client_when_it_asks_for_the_name_that_leshan_gave_it() {
    let mut options = HandshakeOptions::default();
    options.server_name = Some(authority::SERVER_NAME.into());
    let given: [fn(Shown) -> Credentials; 3] = [
        |_| pre_shared_key(KEY),
        |server| raw_public_key(&OTHER, server.public_key),
        |server| certificate(&OTHER, server.certificate),
    ];
    for given in given {
        our_client_is_given_with(pre_shared_key(BOOTSTRAP_KEY), &[], &options, given).await;
    }
}

/// Our server on this port, which knows a device by these credentials, and shows the certificate
/// `own`.
pub async fn dtls_server(port: u16, known: Credentials, own: &[u8]) -> DtlsServer {
    let certificate = Certificate::new(own).unwrap();
    let own = RawPublicKey::new(SERVER.public()).unwrap();
    let own = RawKeyPair::new(own, SERVER.private()).unwrap();
    let certified = CertificateKeyPair::new(certificate, SERVER.private()).unwrap();
    let (shared, raw) = (known.clone(), known.clone());
    let credentials = DtlsCredentials::new()
        .with_pre_shared_keys(move |asked| match &shared {
            Credentials::PreSharedKey { identity, key } if identity == asked => {
                PreSharedKey::new(key.clone()).ok()
            }
            _ => None,
        })
        .with_raw_public_keys(own, move |asked| match &raw {
            Credentials::RawPublicKey { public_key, .. } if public_key == asked => {
                Some(NAME.into())
            }
            _ => None,
        })
        .with_certificates(certified, move |asked| match &known {
            Credentials::Certificate { certificate, .. } if certificate == asked.as_der() => {
                Some(NAME.into())
            }
            _ => None,
        });
    let config = DtlsConfig::default();
    DtlsServer::bind_with_credentials(("127.0.0.1", port), credentials, config)
        .await
        .unwrap()
}

/// Leshan's client has `before` for our bootstrap server, with the options for it, and gets `given`
/// for our server.
async fn leshans_client_is_given(args: &[&str], before: Credentials, given: Credentials) {
    let usage = CertificateUsage::default();
    leshans_client_is_given_with(args, before, given, server_certificate(), usage).await;
}

/// The same with a certificate of our servers, and what that in `given` is for.
async fn leshans_client_is_given_with(
    args: &[&str],
    before: Credentials,
    given: Credentials,
    own: Vec<u8>,
    usage: CertificateUsage,
) {
    let network = Network::new();
    let (server, driver) = Server::new(
        dtls_server(5684, given.clone(), &own).await,
        ServerConfig::default(),
    );
    let mut registrations = server.events().unwrap();
    tokio::spawn(driver.run());
    let given_by_us = given.clone();
    let provider = move |_: &DtlsPeer, request: &BootstrapRequest| {
        assert_eq!(request.endpoint.as_deref(), Some(NAME));
        let mut account = Account::new(123, "coaps://127.0.0.1:5684", given_by_us.clone());
        account.handshake.usage = usage;
        Ok(Configuration::new()
            .delete(Path::Object(0))
            .delete(Path::Object(1))
            .server(&account))
    };
    let transport = dtls_server(5784, before, &own).await;
    let bootstrap_server = BootstrapServer::new(transport, Config::default(), provider);
    let mut events = bootstrap_server.events();
    tokio::spawn(bootstrap_server.run());

    let args = [&["-b"], args].concat();
    let _leshan = LeshanClient::start(&network, "coaps://127.0.0.1:5784", NAME, &args);
    let started = soon("the bootstrap", events.recv()).await.unwrap();
    assert!(matches!(started, Event::Started { .. }), "{started:?}");
    let finished = soon("the bootstrap", events.recv()).await.unwrap();
    assert!(matches!(finished, Event::Finished { .. }), "{finished:?}");
    let registered = soon("a registration", registrations.recv()).await.unwrap();
    let ServerEvent::Registered { id, .. } = registered else {
        panic!("{registered:?}");
    };
    let device = server.by_id(id).await.unwrap().unwrap();
    assert_eq!(device.endpoint, NAME);
    match (&given, device.address.identity()) {
        (Credentials::PreSharedKey { identity, .. }, DtlsIdentity::PreSharedKey(proved)) => {
            assert_eq!(identity, proved);
        }
        (Credentials::RawPublicKey { public_key, .. }, DtlsIdentity::RawPublicKey(proved)) => {
            assert_eq!(public_key, proved);
        }
        (Credentials::Certificate { certificate, .. }, DtlsIdentity::Certificate(proved)) => {
            assert_eq!(certificate, proved.as_der());
        }
        other => panic!("{other:?}"),
    }
}

const PRE_SHARED_KEY: [&str; 4] = ["-i", NAME, "-p", "abababababababababababababababab"];

#[tokio::test]
async fn leshans_client_is_configured_by_us_over_dtls_and_registers_with_the_key_it_got() {
    let (before, given) = (pre_shared_key(BOOTSTRAP_KEY), pre_shared_key(KEY));
    leshans_client_is_given(&PRE_SHARED_KEY, before, given).await;
}

#[tokio::test]
async fn leshans_client_with_a_pre_shared_key_gets_raw_public_keys_from_us() {
    let (before, given) = (
        pre_shared_key(BOOTSTRAP_KEY),
        raw_public_key(&OTHER, SERVER.public()),
    );
    leshans_client_is_given(&PRE_SHARED_KEY, before, given).await;
}

#[tokio::test]
async fn leshans_client_with_a_raw_public_key_is_configured_by_us() {
    let own = (file(&OTHER.public()), file(&OTHER.private()));
    let expected = file(&SERVER.public());
    let args = ["-cpubk", &own.0, "-cprik", &own.1, "-spubk", &expected];
    let keys = raw_public_key(&OTHER, SERVER.public());
    leshans_client_is_given(&args, keys.clone(), keys).await;
}

#[tokio::test]
async fn leshans_client_with_a_pre_shared_key_gets_a_certificate_from_us() {
    let (before, given) = (
        pre_shared_key(BOOTSTRAP_KEY),
        certificate(&OTHER, server_certificate()),
    );
    leshans_client_is_given(&PRE_SHARED_KEY, before, given).await;
}

#[tokio::test]
async fn leshans_client_gets_an_authority_from_us() {
    let given = Credentials::Certificate {
        certificate: authority::client_below_root(NAME, &OTHER),
        private_key: OTHER.private(),
        server_certificate: authority::root(),
    };
    let before = pre_shared_key(BOOTSTRAP_KEY);
    let own = authority::server_below_root();
    let usage = CertificateUsage::TrustAnchorAssertion;
    leshans_client_is_given_with(&PRE_SHARED_KEY, before, given, own, usage).await;
}

#[tokio::test]
async fn leshans_client_with_a_certificate_is_configured_by_us() {
    let own = Template::new(NAME, &OTHER).self_signed(&OTHER);
    let own = (file(&own), file(&OTHER.private()));
    let expected = file(&server_certificate());
    let args = ["-ccert", &own.0, "-cprik", &own.1, "-scert", &expected];
    let given = certificate(&OTHER, server_certificate());
    leshans_client_is_given(&args, given.clone(), given).await;
}

/// When a later version can, this fails, and the docs that say so have to change.
#[tokio::test]
async fn leshans_client_cannot_bootstrap_with_us_when_we_ask_for_the_echo_option() {
    let network = Network::new();
    let transport = UdpServer::bind("127.0.0.1:5783").await.unwrap();
    let mut config = Config::default();
    config.fresh_within = Some(Duration::from_secs(60));
    let provider = |_: &UdpPeer, _: &BootstrapRequest| -> Result<Configuration, Refusal> {
        panic!("the request is not shown to be new")
    };
    let server = BootstrapServer::with_access(transport, config, provider, AnyNameFromAnywhere);
    tokio::spawn(server.run());
    let mut leshan = LeshanClient::start(&network, "coap://127.0.0.1:5783", "device", &["-b"]);
    leshan
        .wait_for_log("Bootstrap failed: UNAUTHORIZED(401)")
        .await;
}
