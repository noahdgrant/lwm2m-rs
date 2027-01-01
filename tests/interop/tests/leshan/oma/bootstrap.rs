//! Bootstrap (0 to 9). Leshan's bootstrap server asks a client nothing after it has written, and
//! cannot write only a part of an account, so our bootstrap server is what puts both clients through
//! these. Leshan's has our client in the tests of `bootstrap`.

use std::{collections::VecDeque, time::Duration};

use lwm2m_client::{
    endpoint::Config as EndpointConfig,
    objects::{
        AccessControl, AccessControlInstance, AccessRights, Credentials, Security, SecurityAccount,
    },
};
use lwm2m_core::{
    data::{DataFormat, Node},
    links::Version,
    path::Path,
    registration::ProtocolVersion,
    status::StatusCode,
};
use lwm2m_interop::{LeshanClient, Network, soon};
use lwm2m_server::{
    AnyNameFromAnywhere, Config, Content, Event as ServerEvent, Refusal, Request, RequestError,
    bootstrap::{
        Account, Answers, BootstrapRequest, Config as BootstrapConfig, Configuration, Event,
        Provider,
    },
};
use lwm2m_tokio::{
    AccountConnector, BootstrapServer, Endpoint, Server, ServerTransport, UdpPeer, UdpServer,
};
use tokio::sync::{
    broadcast::Receiver,
    mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel},
};

use super::{VERSIONS, device_object, node, path, register, server_object};
use crate::{
    bootstrap::{BOOTSTRAP_KEY, KEY, certificate, dtls_server, pre_shared_key},
    keys::{IP_ADDRESS, OTHER, SERVER, Template},
    ours::NAME,
};
use lwm2m_client::objects::{Device, Server as ServerObject};

const URI: &str = "coap://127.0.0.1:5683";
/// No name, as what that stands for depends on the machine: `localhost` can be `::1` first.
const SECURE_URI: &str = "coaps://127.0.0.1:5684";

/// That of our server, with its address, which a client of LwM2M 1.0 compares with the URI.
fn server_certificate() -> Vec<u8> {
    let server = Template::new("localhost", &SERVER).names(&[(IP_ADDRESS, &[127, 0, 0, 1])]);
    server.self_signed(&SERVER)
}

/// Goes through these configurations, each time the client has answered what the last one asked, and
/// passes on the answers. Each client gets the next.
struct Rounds {
    of_each_client: VecDeque<Vec<Configuration>>,
    left: VecDeque<Configuration>,
    answers: UnboundedSender<Answers>,
}

impl<A> Provider<A> for Rounds {
    fn configuration(&mut self, _: &A, _: &BootstrapRequest) -> Result<Configuration, Refusal> {
        let next = self.of_each_client.pop_front().ok_or(Refusal::Forbidden)?;
        self.left = next.into();
        Ok(self.left.pop_front().expect("there is one"))
    }

    fn answered(
        &mut self,
        _: &A,
        _: &BootstrapRequest,
        answers: &Answers,
    ) -> Result<Configuration, Refusal> {
        self.answers.send(answers.clone()).unwrap();
        Ok(self.left.pop_front().unwrap_or_default())
    }
}

/// Our bootstrap server and our server.
struct Servers<A> {
    bootstrapped: Receiver<Event<A>>,
    answers: UnboundedReceiver<Answers>,
    server: Server<A>,
    events: Receiver<ServerEvent<A>>,
}

impl<A: Clone + std::fmt::Debug + Ord + Send + Sync + 'static> Servers<A> {
    fn start<T: ServerTransport<Peer = A>>(
        bootstrap: T,
        server: T,
        of_each_client: impl Into<VecDeque<Vec<Configuration>>>,
    ) -> Self {
        let (sender, answers) = unbounded_channel();
        let rounds = Rounds {
            of_each_client: of_each_client.into(),
            left: VecDeque::new(),
            answers: sender,
        };
        let config = BootstrapConfig::default();
        let bootstrap =
            BootstrapServer::with_access(bootstrap, config, rounds, AnyNameFromAnywhere);
        let bootstrapped = bootstrap.events();
        tokio::spawn(bootstrap.run());
        let (server, driver) = Server::with_access(server, Config::default(), AnyNameFromAnywhere);
        let events = server.events().unwrap();
        tokio::spawn(driver.run());
        Self {
            bootstrapped,
            answers,
            server,
            events,
        }
    }

    async fn begun(&mut self) {
        let event = soon("the bootstrap", self.bootstrapped.recv()).await;
        assert!(matches!(event, Ok(Event::Started { .. })), "{event:?}");
    }

    /// Waits until the client has answered the Bootstrap-Finish with a success.
    async fn finished(&mut self) {
        let event = soon("the end", self.bootstrapped.recv()).await;
        assert!(matches!(event, Ok(Event::Finished { .. })), "{event:?}");
    }

    async fn answered(&mut self) -> Answers {
        soon("the answers", self.answers.recv()).await.unwrap()
    }

    async fn read_the_device(&self, manufacturer: &str) {
        let read = Request::read(Path::Instance(3, 0)).with_format(DataFormat::Tlv);
        let answer = soon("the answer", self.server.send(NAME, read)).await;
        let Content::Nodes(nodes) = answer.unwrap().content else {
            panic!("no values");
        };
        assert!(nodes.contains(&node("/3/0/0", manufacturer)), "{nodes:?}");
    }

    /// Waits for the client to register, and returns its lifetime.
    async fn registered(&mut self) -> u32 {
        loop {
            let event = soon("a registration", self.events.recv()).await.unwrap();
            if let ServerEvent::Registered { id, .. } = event {
                let registration = self.server.by_id(id).await.unwrap().unwrap();
                assert_eq!(registration.endpoint, NAME);
                return registration.parameters.lifetime;
            }
        }
    }
}

async fn over_udp(of_each_client: impl Into<VecDeque<Vec<Configuration>>>) -> Servers<UdpPeer> {
    let bootstrap = UdpServer::bind("127.0.0.1:5783").await.unwrap();
    let server = UdpServer::bind("127.0.0.1:5683").await.unwrap();
    Servers::start(bootstrap, server, of_each_client)
}

/// The account that the cases have for the server. `instance` is that of both objects.
fn account(instance: u16, uri: &str, credentials: Credentials) -> Account {
    let mut account = Account::new(1, uri, credentials);
    account.instance = instance;
    account.lifetime = 86400;
    account.store_notifications = false;
    account
}

type Objects = (Security, ServerObject, Device, AccessControl);

/// Our device, which only has the account of the bootstrap server, as instance 1.
fn objects(bootstrap_uri: &str, credentials: Credentials) -> Objects {
    let mut security = Security::default();
    let account = SecurityAccount::bootstrap(bootstrap_uri, credentials);
    security.accounts.insert(1, account);
    let mut server = ServerObject::default();
    server.can_bootstrap = true;
    (security, server, device_object(), AccessControl::default())
}

const BOOTSTRAP_URI: &str = "coap://127.0.0.1:5783";

async fn start(objects: Objects, config: EndpointConfig) -> Endpoint<Objects> {
    start_as(ProtocolVersion::V1_1, objects, config).await
}

async fn start_as(
    version: ProtocolVersion,
    objects: Objects,
    config: EndpointConfig,
) -> Endpoint<Objects> {
    // The account of the server has another lifetime.
    let mut parameters = register(version);
    parameters.lifetime = 300;
    let (endpoint, driver) = Endpoint::new(
        |objects: &Objects, instance| AccountConnector::new(&objects.0.accounts[&instance]),
        parameters,
        objects,
        config,
    )
    .unwrap();
    tokio::spawn(driver.run());
    endpoint.start().await.unwrap();
    endpoint
}

/// Checks the answer to a Bootstrap-Discover of everything, once there is the account of a server in
/// this instance. That of the bootstrap server is in another. `said` is the version of LwM2M that the
/// client has there.
fn has_the_account_as(said: Version, answers: &Answers, instance: u16, bootstrap: u16) {
    let link = |path: Path| {
        let link = answers.links.iter().find(|link| link.path == path);
        link.unwrap_or_else(|| panic!("{path} in {answers:?}"))
    };
    assert_eq!(link(Path::Root).enabler_version, Some(said));
    for object in [0, 1] {
        let id = link(Path::Instance(object, instance)).short_server_id;
        assert_eq!(id, Some(1), "{answers:?}");
    }
    assert_eq!(link(Path::Instance(0, bootstrap)).short_server_id, None);
    link(Path::Instance(3, 0));
}

fn has_the_account(answers: &Answers, instance: u16, bootstrap: u16) {
    has_the_account_as(Version(1, 1), answers, instance, bootstrap);
}

/// What the client of Leshan has there, though it is of LwM2M 1.1.
const OF_LESHAN: Version = Version(1, 0);

fn of_client(version: ProtocolVersion) -> Version {
    match version {
        ProtocolVersion::V1_0 => Version(1, 0),
        _ => Version(1, 1),
    }
}

fn discovered(account: &Account) -> Vec<Configuration> {
    Vec::from([Configuration::new().server(account).discover(Path::Root)])
}

/// Case 0, with our client of each version and that of Leshan.
#[tokio::test]
async fn we_bootstrap_our_client_and_leshans_as_in_oma_case_0() {
    let network = Network::new();
    let of = |instance| discovered(&account(instance, URI, Credentials::None));
    let mut servers = over_udp([of(0), of(0), of(1)]).await;

    for version in VERSIONS {
        let objects = objects(BOOTSTRAP_URI, Credentials::None);
        let endpoint = start_as(version, objects, EndpointConfig::default()).await;
        servers.begun().await;
        has_the_account_as(of_client(version), &servers.answered().await, 0, 1);
        servers.finished().await;
        assert_eq!(servers.registered().await, 86400);
        endpoint.deregister().await.unwrap();
    }

    // Here the account of the bootstrap server is the instance 0.
    let _leshan = LeshanClient::start(&network, BOOTSTRAP_URI, NAME, &["-b"]);
    servers.begun().await;
    has_the_account_as(OF_LESHAN, &servers.answered().await, 1, 0);
    servers.finished().await;
    assert_eq!(servers.registered().await, 86400);
}

/// Over DTLS, with `before` for the bootstrap server and `given` for the server. `args` has `before`
/// for Leshan's client.
async fn bootstraps_over_dtls(before: Credentials, given: Credentials, args: &[&str]) {
    let network = Network::new();
    let own = server_certificate();
    let bootstrap = dtls_server(5784, before.clone(), &own).await;
    let server = dtls_server(5684, given.clone(), &own).await;
    let of = |instance| discovered(&account(instance, SECURE_URI, given.clone()));
    let mut servers = Servers::start(bootstrap, server, [of(0), of(0), of(1)]);
    let uri = "coaps://127.0.0.1:5784";

    for version in VERSIONS {
        let objects = objects(uri, before.clone());
        let endpoint = start_as(version, objects, EndpointConfig::default()).await;
        servers.begun().await;
        has_the_account_as(of_client(version), &servers.answered().await, 0, 1);
        servers.finished().await;
        assert_eq!(servers.registered().await, 86400);
        servers.read_the_device("Example").await;
        endpoint.deregister().await.unwrap();
    }

    let args = [&["-b"], args].concat();
    let _leshan = LeshanClient::start(&network, uri, NAME, &args);
    servers.begun().await;
    has_the_account_as(OF_LESHAN, &servers.answered().await, 1, 0);
    servers.finished().await;
    assert_eq!(servers.registered().await, 86400);
    servers.read_the_device("Leshan Demo Device").await;
}

const PRE_SHARED_KEY: [&str; 4] = ["-i", NAME, "-p", "abababababababababababababababab"];

/// Case 1, and 401 after it.
#[tokio::test]
async fn we_bootstrap_our_client_and_leshans_with_keys_as_in_oma_case_1() {
    let (before, given) = (pre_shared_key(BOOTSTRAP_KEY), pre_shared_key(KEY));
    bootstraps_over_dtls(before, given, &PRE_SHARED_KEY).await;
}

/// Case 2, and 402 after it.
#[tokio::test]
async fn we_bootstrap_our_client_and_leshans_with_certificates_as_in_oma_case_2() {
    let before = pre_shared_key(BOOTSTRAP_KEY);
    let given = certificate(&OTHER, server_certificate());
    bootstraps_over_dtls(before, given, &PRE_SHARED_KEY).await;
}

fn has_server(answers: &Answers) -> bool {
    let is_server = |path: &Path| matches!(path, Path::Instance(1, _));
    let linked = answers.links.iter().any(|link| is_server(&link.path));
    let read = answers
        .nodes
        .iter()
        .any(|node| matches!(node.path, Path::Resource(1, ..)));
    assert_eq!(linked, read, "{answers:?}");
    read
}

/// Case 4. What the client then has is in its answers, and the account of the bootstrap server
/// stays.
#[tokio::test]
async fn we_delete_what_our_client_and_leshans_were_given_as_in_oma_case_4() {
    let network = Network::new();
    let of = |instance| {
        let account = account(instance, URI, Credentials::None);
        let ask = |configuration: Configuration| {
            let asked = configuration.discover(Path::Root);
            asked.read(Path::Object(1))
        };
        Vec::from([
            ask(Configuration::new().server(&account)),
            ask(Configuration::new()
                .delete(Path::Object(0))
                .delete(Path::Object(1))),
            Configuration::new().server(&account).discover(Path::Root),
        ])
    };
    let mut servers = over_udp([of(0), of(1)]).await;
    let goes = async |servers: &mut Servers<UdpPeer>, said, instance: u16, bootstrap| {
        servers.begun().await;
        let first = servers.answered().await;
        has_the_account_as(said, &first, instance, bootstrap);
        assert!(has_server(&first));
        let lifetime = node(&format!("/1/{instance}/1"), 86400);
        assert!(first.nodes.contains(&lifetime), "{first:?}");
        let second = servers.answered().await;
        assert!(!has_server(&second), "{second:?}");
        let left = second.links.iter().map(|link| link.path);
        let left: Vec<Path> = left
            .filter(|path| matches!(path, Path::Instance(0, _)))
            .collect();
        assert_eq!(left, [Path::Instance(0, bootstrap)]);
        has_the_account_as(said, &servers.answered().await, instance, bootstrap);
        servers.finished().await;
        assert_eq!(servers.registered().await, 86400);
    };
    let endpoint = start(
        objects(BOOTSTRAP_URI, Credentials::None),
        EndpointConfig::default(),
    );
    let endpoint = endpoint.await;
    goes(&mut servers, Version(1, 1), 0, 1).await;
    endpoint.deregister().await.unwrap();
    let _leshan = LeshanClient::start(&network, BOOTSTRAP_URI, NAME, &["-b"]);
    goes(&mut servers, OF_LESHAN, 1, 0).await;
}

/// Case 5 with our client. With Leshan's it is `leshans_client_bootstraps_again_when_we_say_so`.
#[tokio::test]
async fn our_server_has_our_client_bootstrap_as_in_oma_case_5() {
    let _network = Network::new();
    let account = account(0, URI, Credentials::None);
    let mut servers = over_udp([discovered(&account), discovered(&account)]).await;
    let _endpoint = start(
        objects(BOOTSTRAP_URI, Credentials::None),
        EndpointConfig::default(),
    )
    .await;
    for is_first in [true, false] {
        if !is_first {
            let executed = servers.server.execute(NAME, path("/1/0/9"), "").await;
            assert_eq!(executed, Ok(()));
        }
        servers.begun().await;
        has_the_account(&servers.answered().await, 0, 1);
        servers.finished().await;
        if is_first {
            servers.registered().await;
        }
    }
}

/// The first steps of case 6, and case 7: a device that has an account from the factory registers
/// with that server and asks the bootstrap server for nothing. When the server is not there, it
/// does.
#[tokio::test]
async fn our_client_bootstraps_only_when_its_server_is_not_there_as_in_oma_cases_6_and_7() {
    let _network = Network::new();
    let account = account(0, URI, Credentials::None);
    let mut servers = over_udp([discovered(&account)]).await;
    let from_the_factory = |uri: &str| {
        let mut objects = objects(BOOTSTRAP_URI, Credentials::None);
        let account = SecurityAccount::server(1, uri, Credentials::None);
        objects.0.accounts.insert(0, account);
        objects.1 = server_object();
        objects.1.accounts.get_mut(&0).unwrap().lifetime = 300;
        objects
    };
    // So that it gives up on a server that is not there in less than a second.
    let mut config = EndpointConfig::default();
    config.client.transfers.exchange.ack_timeout = Duration::from_millis(50);
    config.client.retry.count = 1;
    config.client.retry.sequence_count = 1;

    let endpoint = start(from_the_factory(URI), config.clone()).await;
    assert_eq!(servers.registered().await, 300);
    assert!(servers.bootstrapped.is_empty());
    endpoint.deregister().await.unwrap();

    // Nobody is at that port.
    let _endpoint = start(from_the_factory("coap://127.0.0.1:5999"), config).await;
    servers.begun().await;
    has_the_account(&servers.answered().await, 0, 1);
    servers.finished().await;
    assert_eq!(servers.registered().await, 86400);
}

fn rights() -> Vec<Node> {
    vec![
        node("/2/0/0", 3),
        node("/2/0/1", 0),
        node("/2/0/2/0", 31),
        node("/2/0/3", 65535),
    ]
}

/// Case 8. Leshan's client has no Access Control object.
#[tokio::test]
async fn we_read_the_accounts_and_rights_of_our_client_as_in_oma_case_8() {
    let _network = Network::new();
    let account = account(0, URI, Credentials::None);
    let configuration = Configuration::new()
        .server(&account)
        .write(Path::Instance(2, 0), rights())
        .read(Path::Object(1))
        .read(Path::Object(2));
    let mut servers = over_udp([Vec::from([configuration])]).await;
    let endpoint = start(
        objects(BOOTSTRAP_URI, Credentials::None),
        EndpointConfig::default(),
    );
    let endpoint = endpoint.await;
    servers.begun().await;
    let mut expected = vec![
        node("/1/0/0", 1),
        node("/1/0/1", 86400),
        node("/1/0/6", false),
        node("/1/0/7", "U"),
    ];
    expected.extend(rights());
    assert_eq!(servers.answered().await.nodes, expected);
    servers.finished().await;
    servers.registered().await;
    let held = endpoint.with_objects(|objects| objects.3.instances[&0].clone());
    let all = AccessRights::from_bits(31);
    let expected = AccessControlInstance::new(3, 0, 65535).grant(0, all);
    assert_eq!(held.await.unwrap(), expected);
}

/// Case 9. Leshan's client takes such a configuration, and then has no server.
#[tokio::test]
async fn our_client_refuses_a_part_of_an_account_as_in_oma_case_9() {
    let _network = Network::new();
    let timeout = [node("/1/0/5", 86400)];
    let configuration = Configuration::new().write(path("/1/0/5"), timeout);
    let mut servers = over_udp([Vec::from([configuration])]).await;
    let _endpoint = start(
        objects(BOOTSTRAP_URI, Credentials::None),
        EndpointConfig::default(),
    )
    .await;
    servers.begun().await;
    let event = soon("the end", servers.bootstrapped.recv()).await.unwrap();
    let Event::Failed { step, error, .. } = event else {
        panic!("{event:?}");
    };
    assert_eq!(format!("{step:?}"), "Finish");
    let RequestError::Refused { code, .. } = error else {
        panic!("{error:?}");
    };
    assert_eq!(code, StatusCode::NOT_ACCEPTABLE);
}
