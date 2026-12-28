use std::time::Duration;

use lwm2m_client::{
    Object,
    bootstrap::Failure,
    endpoint::Config as EndpointConfig,
    objects::{
        AccessControl, AccessControlInstance, AccessRights, ConnectivityMonitoring,
        ConnectivityStatistics, Credentials, Device, Location, NetworkBearer, Position, Security,
        SecurityAccount, Server as ServerObject,
    },
};
use lwm2m_core::{
    bootstrap::BootstrapRequest,
    data::{DataFormat, Node},
    path::Path,
    registration::{ProtocolVersion, Register},
    status::StatusCode,
};
use lwm2m_interop::{LeshanBootstrapServer, LeshanClient, LeshanServer, Network, soon};
use lwm2m_server::{
    AnyNameFromAnywhere, Config as ServerConfig, Event as ServerEvent, Refusal, RequestError,
    bootstrap::{Account, Answers, Config, Configuration, Event, Provider},
};
use lwm2m_tokio::{
    AccountConnection, AccountConnector, Bootstrap, BootstrapError, BootstrapServer, Bootstrapped,
    Client, DtlsPeer, DtlsServer, Endpoint, PreSharedKey, Server, ServerError, UdpPeer, UdpServer,
    default_bootstrap_config, default_client_config,
};
use serde_json::{Value, json};
use tokio::sync::mpsc::{UnboundedSender, unbounded_channel};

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
const BOOTSTRAP_KEY: [u8; 16] = [0xAB; 16];
const HEX_BOOTSTRAP_KEY: &str = "abababababababababababababababab";
const KEY: [u8; 16] = [0xCD; 16];
const HEX_KEY: &str = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";

fn credentials(key: [u8; 16]) -> Credentials {
    Credentials::PreSharedKey {
        identity: NAME.into(),
        key: key.into(),
    }
}

#[tokio::test]
async fn our_client_is_configured_by_leshan_over_dtls_and_registers_with_the_key_it_got() {
    let network = Network::new();
    let mut leshan = LeshanBootstrapServer::start(&network).await;
    let mut server = LeshanServer::start(&network).await;
    leshan.set_key(NAME, HEX_BOOTSTRAP_KEY).await;
    let mut given = configuration(false);
    given["servers"] = json!({"0": given["servers"]["0"]});
    let security = given["security"]["1"].as_object_mut().unwrap();
    security["uri"] = json!("coaps://127.0.0.1:5684");
    security["securityMode"] = json!("PSK");
    security["publicKeyOrId"] = json!(NAME.as_bytes());
    security["secretKey"] = json!(KEY);
    given["security"] = json!({"1": given["security"]["1"]});
    leshan.configure(NAME, &given).await;
    let details = json!({"identity": NAME, "key": HEX_KEY});
    let security = json!({"endpoint": NAME, "tls": {"mode": "psk", "details": details}});
    let (status, _) = server
        .request("PUT", "/api/security/clients/", Some(&security))
        .await;
    assert_eq!(status, 200);

    let mut objects = objects();
    let uri = format!("coaps://127.0.0.1:{}", LeshanBootstrapServer::SECURE_PORT);
    objects.0 = Security::new(SecurityAccount::bootstrap(uri, credentials(BOOTSTRAP_KEY)));
    let parameters = BootstrapRequest::new(NAME);
    let done = bootstrap(&mut objects, parameters, ProtocolVersion::V1_1).await;
    let done = done.unwrap();
    tokio::spawn(done.answer.send());
    leshan.session_event("finished", NAME).await;

    let account = &done.servers[0];
    let security = &objects.0.accounts[&account.security_instance];
    assert_eq!(security.credentials, credentials(KEY));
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
async fn leshans_client_is_configured_by_us_over_dtls_and_registers_with_the_key_it_got() {
    let network = Network::new();
    let bind = async |port: u16, key: [u8; 16]| {
        let keys = move |identity: &[u8]| {
            let key = PreSharedKey::new(key).ok();
            key.filter(|_| identity == NAME.as_bytes())
        };
        DtlsServer::bind(("127.0.0.1", port), keys).await.unwrap()
    };
    let (server, driver) = Server::new(bind(5684, KEY).await, ServerConfig::default());
    let mut registrations = server.events().unwrap();
    tokio::spawn(driver.run());
    let provider = |_: &DtlsPeer, request: &BootstrapRequest| {
        assert_eq!(request.endpoint.as_deref(), Some(NAME));
        let account = Account::new(123, "coaps://127.0.0.1:5684", credentials(KEY));
        Ok(Configuration::new()
            .delete(Path::Object(0))
            .delete(Path::Object(1))
            .server(&account))
    };
    let transport = bind(5784, BOOTSTRAP_KEY).await;
    let bootstrap_server = BootstrapServer::new(transport, Config::default(), provider);
    let mut events = bootstrap_server.events();
    tokio::spawn(bootstrap_server.run());

    let args = ["-b", "-i", NAME, "-p", HEX_BOOTSTRAP_KEY];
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
    assert_eq!(device.address.identity(), NAME.as_bytes());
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
