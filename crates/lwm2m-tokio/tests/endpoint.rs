//! Devices that register with all of their servers in the order that the specification sets, and
//! bootstrap when they have to, over real sockets on this machine.

use std::{collections::BTreeMap, io, net::SocketAddr, sync::Mutex, time::Duration};

use lwm2m_client::{
    Contents, Definition, Error, Event as Said, Object, Piece, Request, Resource, SendValuesError,
    Values,
    bootstrap::{Event as Bootstrapping, Failure},
    endpoint::{Config, Event},
    firmware::{
        Failure as UpdateFailure, Firmware, FirmwareUpdate, Progress, State, UpdateResult, Work,
    },
    objects::{
        AccessControl, AccessControlInstance, AccessRights, Credentials, Device, Security,
        SecurityAccount, Server as ServerObject,
    },
};
use lwm2m_core::{
    bootstrap::BootstrapRequest,
    coap::{CoapOption, MessageClass, MessageType, Packet, RequestType, ResponseType},
    data::{DataFormat, Node, Value, ValueType},
    path::Path,
    registration::{ProtocolVersion, Register},
    status::StatusCode,
};
use lwm2m_server::{
    Access, AnyNameFromAnywhere, Config as ServerConfig, Event as ServerEvent, ObservationEnd,
    Refusal, Registration, RegistrationId, RequestError,
    bootstrap::{Account, Config as BootstrapConfig, Configuration, Event as BootstrapEvent},
};
use lwm2m_tokio::{
    AccountConnector, BootstrapHandle, BootstrapServer, Client, ClientError, Connector, Endpoint,
    EndpointDriver, EndpointEvent, Notification, Server, ServerError, UdpConnection, UdpConnector,
    UdpPeer, UdpServer,
};
use tokio::{
    net::UdpSocket,
    sync::{broadcast::Receiver, mpsc, oneshot, watch},
};

type Objects = (Security, ServerObject, Device, AccessControl);

fn anywhere() -> SocketAddr {
    ([127, 0, 0, 1], 5683).into()
}

fn endpoint(
    objects: Objects,
    config: Config,
) -> (Endpoint<Objects>, EndpointDriver<AccountConnector, Objects>) {
    let connect =
        |objects: &Objects, instance| AccountConnector::new(&objects.0.accounts[&instance]);
    Endpoint::new(connect, Register::new("device", 300), objects, config).unwrap()
}

/// What a device has from the factory.
fn objects(bootstrap_server: SocketAddr) -> Objects {
    let uri = format!("coap://{bootstrap_server}");
    let account = SecurityAccount::bootstrap(uri, Credentials::None);
    let mut server = ServerObject::default();
    server.can_bootstrap = true;
    (
        Security::new(account),
        server,
        Device::default(),
        AccessControl::default(),
    )
}

/// Lets clients register or not.
struct Doorkeeper(watch::Receiver<bool>);

impl Access<UdpPeer> for Doorkeeper {
    fn register(&mut self, _: &UdpPeer, parameters: &Register) -> Result<String, Refusal> {
        let endpoint = parameters.endpoint.clone().filter(|_| *self.0.borrow());
        endpoint.ok_or(Refusal::Forbidden)
    }

    fn owns(&mut self, _: &UdpPeer, _: &Registration<UdpPeer>) -> bool {
        true
    }
}

struct TestServer {
    server: Server<UdpPeer>,
    events: Receiver<ServerEvent<UdpPeer>>,
    address: SocketAddr,
    open: watch::Sender<bool>,
}

impl TestServer {
    async fn new(open: bool) -> Self {
        let transport = UdpServer::bind("127.0.0.1:0").await.unwrap();
        let address = transport.local_addr().unwrap();
        let (open, is_open) = watch::channel(open);
        let access = Doorkeeper(is_open);
        let (server, driver) = Server::with_access(transport, ServerConfig::default(), access);
        let events = server.events().unwrap();
        tokio::spawn(driver.run());
        Self {
            server,
            events,
            address,
            open,
        }
    }

    async fn registered(&mut self) -> RegistrationId {
        loop {
            match self.events.recv().await.unwrap() {
                ServerEvent::Registered { id, .. } => return id,
                // Of the registration before.
                ServerEvent::Updated(_) | ServerEvent::Answered { .. } => {}
                other => panic!("{other:?}"),
            }
        }
    }

    fn account(&self, id: u16) -> Account {
        Account::new(id, format!("coap://{}", self.address), Credentials::None)
    }
}

/// Gives each device the last of the configurations.
async fn bootstrap_server(
    configuration: watch::Receiver<Configuration>,
) -> (SocketAddr, Receiver<BootstrapEvent<UdpPeer>>) {
    let (address, events, _) = bootstrap_server_with_handle(configuration).await;
    (address, events)
}

async fn bootstrap_server_with_handle(
    configuration: watch::Receiver<Configuration>,
) -> (
    SocketAddr,
    Receiver<BootstrapEvent<UdpPeer>>,
    BootstrapHandle<UdpPeer>,
) {
    let transport = UdpServer::bind("127.0.0.1:0").await.unwrap();
    let address = transport.local_addr().unwrap();
    let provider =
        move |_: &UdpPeer, _: &BootstrapRequest| Ok::<_, Refusal>(configuration.borrow().clone());
    let server = BootstrapServer::with_access(
        transport,
        BootstrapConfig::default(),
        provider,
        AnyNameFromAnywhere,
    );
    let (events, handle) = (server.events(), server.handle());
    tokio::spawn(server.run());
    (address, events, handle)
}

/// Waits until the endpoint says something that `look` finds something in.
async fn wait_for<T>(
    events: &mut Receiver<EndpointEvent>,
    mut look: impl FnMut(&Event) -> Option<T>,
) -> T {
    loop {
        if let EndpointEvent::Endpoint(event) = events.recv().await.unwrap()
            && let Some(found) = look(&event)
        {
            return found;
        }
    }
}

fn is_registered(with: u16) -> impl FnMut(&Event) -> Option<()> {
    move |event| match event {
        Event::Server {
            short_server_id,
            event: Said::Registered,
            ..
        } => (*short_server_id == with).then_some(()),
        _ => None,
    }
}

#[tokio::test]
async fn a_device_from_the_factory_is_bootstrapped_and_registers_with_its_servers_in_order() {
    let (mut first, mut second) = (TestServer::new(true).await, TestServer::new(true).await);
    let order = |id, order| (Path::Resource(1, id, 13), Value::Unsigned(order));
    let configuration = [order(1, 2), order(2, 1)].into_iter().fold(
        Configuration::new()
            .server(&first.account(1))
            .server(&second.account(2)),
        |configuration, (path, value)| configuration.write(path, [Node::new(path, value)]),
    );
    let offset = Path::Resource(3, 0, 14);
    let configuration = configuration.write(offset, [Node::new(offset, "+01:00".into())]);
    let (_configuration, given) = watch::channel(configuration);
    let (address, mut bootstrapped) = bootstrap_server(given).await;

    let (endpoint, driver) = endpoint(objects(address), Config::default());
    let (stored, mut store) = mpsc::unbounded_channel();
    let driver = driver.with_store(move |objects, changes, account_timeout| {
        // They do not have it yet.
        assert_eq!(objects.1.accounts.len(), 0);
        // A copy of the accounts is enough, and what is not in it is known.
        let mut after = (objects.0.clone(), objects.1.clone());
        assert_eq!(changes.missing(&mut after), [3]);
        changes.apply(&mut after).unwrap();
        assert_eq!(after.1.accounts.len(), 2);
        let what = (changes.clone(), account_timeout);
        let stored = stored.clone();
        async move {
            // The bootstrap server is not told before.
            tokio::task::yield_now().await;
            let _ = stored.send(what);
            Ok(())
        }
    });
    let mut events = endpoint.events().unwrap();
    let driver = tokio::spawn(driver.run());
    endpoint.start().await.unwrap();

    let event = bootstrapped.recv().await.unwrap();
    assert!(matches!(event, BootstrapEvent::Started { .. }));
    let event = bootstrapped.recv().await.unwrap();
    assert!(matches!(event, BootstrapEvent::Finished { .. }));
    // It was stored before the bootstrap server was told.
    let (changes, account_timeout) = store.try_recv().unwrap();
    assert_eq!(account_timeout, None);
    assert_eq!(changes.iter().count(), 5);

    let mut order = Vec::new();
    while order.len() < 2 {
        let id = wait_for(&mut events, |event| match event {
            Event::Server {
                short_server_id,
                event: Said::Registered,
                ..
            } => Some(*short_server_id),
            _ => None,
        });
        order.push(id.await);
    }
    assert_eq!(order, [2, 1]);
    let id = first.registered().await;
    second.registered().await;
    assert!(endpoint.is_registered(1).await.unwrap());
    assert!(!endpoint.is_registered(3).await.unwrap());
    let nodes = first.server.read(id, Path::Resource(3, 0, 16)).await;
    assert_eq!(nodes.unwrap()[0].value, "U".into());
    let nodes = first.server.read(id, offset).await;
    assert_eq!(nodes.unwrap()[0].value, "+01:00".into());

    endpoint.deregister().await.unwrap();
    for server in [&mut first, &mut second] {
        let event = server.events.recv().await.unwrap();
        let is_deregistered = matches!(event, ServerEvent::Deregistered(_));
        assert!(
            is_deregistered || matches!(event, ServerEvent::Answered { .. }),
            "{event:?}"
        );
    }
    drop(endpoint);
    assert_eq!(driver.await.unwrap().1.accounts.len(), 2);
}

#[tokio::test]
async fn the_device_keeps_what_it_has_when_the_application_cannot_store_the_changes() {
    let mut server = TestServer::new(true).await;
    let (_configuration, given) = watch::channel(Configuration::new().server(&server.account(1)));
    let (address, _events) = bootstrap_server(given).await;
    let mut config = Config::default();
    // It is a second, which is the least.
    config.bootstrap.retry.timer = Duration::ZERO;
    let (endpoint, driver) = endpoint(objects(address), config);
    let mut is_worn_out = true;
    let driver = driver.with_store(move |_, _, _| {
        let failed = std::mem::take(&mut is_worn_out);
        std::future::ready(match failed {
            true => Err(std::io::Error::other("the flash is worn out")),
            false => Ok(()),
        })
    });
    let mut events = endpoint.events().unwrap();
    tokio::spawn(driver.run());
    endpoint.start().await.unwrap();
    let error = loop {
        if let EndpointEvent::NotStored(error) = events.recv().await.unwrap() {
            break error;
        }
    };
    assert_eq!(error.to_string(), "the flash is worn out");
    let accounts = endpoint.with_objects(|objects| (objects.0.accounts.len(), objects.1.clone()));
    let (security, servers) = accounts.await.unwrap();
    assert_eq!((security, servers.accounts.len()), (1, 0));
    let failure = wait_for(&mut events, |event| match event {
        Event::Bootstrap(Bootstrapping::Failed { failure, .. }) => Some(failure.clone()),
        _ => None,
    });
    assert_eq!(failure.await, Failure::NotStored);
    server.registered().await;
}

/// Has the time go on, and then as it does.
async fn pass(time: Duration) {
    tokio::time::pause();
    tokio::time::advance(time).await;
    tokio::time::resume();
}

#[tokio::test]
async fn after_a_restart_the_account_goes_when_the_application_says() {
    let mut server = TestServer::new(true).await;
    let mut objects = objects(server.address);
    objects.0.accounts.get_mut(&0).unwrap().account_timeout = Some(100);
    let uri = format!("coap://{}", server.address);
    let account = SecurityAccount::server(1, uri, Credentials::None);
    objects.0.accounts.insert(1, account);
    objects.1.accounts = ServerObject::new(1, 300).accounts;
    let (endpoint, driver) = endpoint(objects, Config::default());
    let mut events = endpoint.events().unwrap();
    tokio::spawn(driver.run());
    endpoint.keep_account_for(Duration::ZERO).await.unwrap();
    endpoint.start().await.unwrap();
    server.registered().await;
    let purged = events.recv().await.unwrap();
    let purged = matches!(purged, EndpointEvent::Endpoint(Event::AccountPurged { .. }));
    assert!(purged);
}

#[tokio::test]
async fn after_a_restart_the_initial_delay_is_over_when_the_application_says_so() {
    let mut server = TestServer::new(true).await;
    let mut objects = objects(server.address);
    let uri = format!("coap://{}", server.address);
    let account = SecurityAccount::server(1, uri, Credentials::None);
    objects.0.accounts.insert(1, account);
    objects.1.accounts = ServerObject::new(1, 300).accounts;
    for account in objects.1.accounts.values_mut() {
        account.registration_delay = Some(24 * 3600);
    }
    let (endpoint, driver) = endpoint(objects, Config::default());
    tokio::spawn(driver.run());
    endpoint.keep_registered(vec![1]).await.unwrap();
    endpoint.start().await.unwrap();
    server.registered().await;
}

#[tokio::test]
async fn the_protections_of_a_configuration_count_and_are_off_by_default() {
    for (config, is_protected) in [
        (Config::default(), false),
        (Config::default().protected(), true),
    ] {
        let mut server = TestServer::new(true).await;
        let configuration = Configuration::new().server(&server.account(1));
        let (_configuration, given) = watch::channel(configuration);
        let (address, _events) = bootstrap_server(given).await;
        let (endpoint, driver) = endpoint(objects(address), config);
        let mut events = endpoint.events().unwrap();
        tokio::spawn(driver.run());
        endpoint.start().await.unwrap();
        let id = server.registered().await;
        wait_for(&mut events, is_registered(1)).await;
        let lifetime = Path::Resource(1, 1, 1);
        let short = [Node::new(lifetime, 10.into())];
        let written = server.server.write(id, lifetime, short).await;
        assert_eq!(written.is_err(), is_protected, "{written:?}");
    }
}

#[tokio::test]
async fn the_account_of_the_bootstrap_server_goes_by_itself_and_that_is_stored() {
    for is_worn_out in [false, true] {
        let mut server = TestServer::new(true).await;
        let configuration = Configuration::new().server(&server.account(1));
        let (_configuration, given) = watch::channel(configuration);
        let (address, _events) = bootstrap_server(given).await;
        let mut objects = objects(address);
        let account = objects.0.accounts.get_mut(&0).unwrap();
        account.account_timeout = Some(100);
        let (endpoint, driver) = endpoint(objects, Config::default());
        let (stored, mut store) = mpsc::unbounded_channel();
        let driver = driver.with_store(move |objects: &Objects, changes, timeout| {
            let mut after = objects.clone();
            changes.apply(&mut after).unwrap();
            let ids: Vec<_> = after.0.accounts.into_keys().collect();
            stored.send((ids, timeout)).unwrap();
            std::future::ready(match is_worn_out && timeout.is_none() {
                true => Err(std::io::Error::other("the flash is worn out")),
                false => Ok(()),
            })
        });
        let mut events = endpoint.events().unwrap();
        tokio::spawn(driver.run());
        endpoint.start().await.unwrap();
        let id = server.registered().await;
        let (ids, timeout) = store.recv().await.unwrap();
        assert_eq!((ids.len(), timeout), (2, Some(Duration::from_secs(100))));

        pass(Duration::from_secs(90)).await;
        let count = endpoint.with_objects(|objects| objects.0.accounts.len());
        assert_eq!(count.await.unwrap(), 2);
        pass(Duration::from_secs(10)).await;
        let mut is_not_stored = false;
        loop {
            match events.recv().await.unwrap() {
                EndpointEvent::NotStored(_) => is_not_stored = true,
                EndpointEvent::Endpoint(Event::AccountPurged { changes, .. }) => {
                    assert_eq!(changes.iter().count(), 1);
                    break;
                }
                _ => {}
            }
        }
        assert_eq!(is_not_stored, is_worn_out);
        let (ids, timeout) = store.recv().await.unwrap();
        assert_eq!((ids.len(), timeout), (1, None));
        let is_there = endpoint.with_objects(|objects| {
            let mut accounts = objects.0.accounts.values();
            accounts.any(|account| account.is_bootstrap)
        });
        assert!(!is_there.await.unwrap());
        let error = endpoint.bootstrap().await.unwrap_err();
        assert!(matches!(error, ClientError::NoAccount), "{error:?}");
        // Its server still gets its answers.
        let nodes = server.server.read(id, Path::Resource(3, 0, 16)).await;
        assert_eq!(nodes.unwrap()[0].value, "U".into());
    }
}

#[tokio::test]
async fn the_handle_can_be_used_while_the_changes_are_stored() {
    let mut server = TestServer::new(true).await;
    let (_configuration, given) = watch::channel(Configuration::new().server(&server.account(1)));
    let (address, _events) = bootstrap_server(given).await;
    let (endpoint, driver) = endpoint(objects(address), Config::default());
    let (begun, mut begins) = mpsc::unbounded_channel();
    let (done, is_done) = watch::channel(false);
    let driver = driver.with_store(move |_, _, _| {
        let _ = begun.send(());
        let mut is_done = is_done.clone();
        async move {
            let _ = is_done.wait_for(|done| *done).await;
            Ok(())
        }
    });
    let driver = tokio::spawn(driver.run());
    endpoint.start().await.unwrap();
    begins.recv().await.unwrap();
    let accounts = endpoint.with_objects(|objects| objects.1.accounts.len());
    assert_eq!(accounts.await.unwrap(), 0);
    done.send_replace(true);
    server.registered().await;

    // It also comes to its end when nobody has a handle any more.
    done.send_replace(false);
    endpoint
        .with_objects(|objects| objects.1.accounts.clear())
        .await
        .unwrap();
    endpoint.bootstrap().await.unwrap();
    begins.recv().await.unwrap();
    drop(endpoint);
    done.send_replace(true);
    assert_eq!(driver.await.unwrap().1.accounts.len(), 1);
}

#[tokio::test]
async fn a_server_that_refuses_has_the_device_bootstrapped_to_another() {
    let (old, mut new) = (TestServer::new(false).await, TestServer::new(true).await);
    let configuration = Configuration::new()
        .delete(Path::Root)
        .server(&new.account(2));
    let (_configuration, given) = watch::channel(configuration);
    let (address, _events) = bootstrap_server(given).await;
    let mut objects = objects(address);
    let account = SecurityAccount::server(1, old.account(1).uri, Credentials::None);
    objects.0.accounts.insert(1, account);
    let account = ServerObject::new(1, 300).accounts.remove(&0).unwrap();
    objects.1.accounts.insert(1, account);

    let (endpoint, driver) = endpoint(objects, Config::default());
    tokio::spawn(driver.run());
    endpoint.start().await.unwrap();
    new.registered().await;
    let accounts = endpoint.with_objects(|objects| objects.1.accounts.len());
    assert_eq!(accounts.await.unwrap(), 1);
}

#[tokio::test]
async fn a_server_moves_the_device_to_another_with_the_bootstrap_trigger() {
    let (mut old, mut new) = (TestServer::new(true).await, TestServer::new(true).await);
    let first = Configuration::new().server(&old.account(1));
    let (configuration, given) = watch::channel(first);
    let (address, _events) = bootstrap_server(given).await;
    let (endpoint, driver) = endpoint(objects(address), Config::default());
    let mut events = endpoint.events().unwrap();
    tokio::spawn(driver.run());
    endpoint.start().await.unwrap();
    let id = old.registered().await;
    wait_for(&mut events, is_registered(1)).await;

    let second = Configuration::new()
        .delete(Path::Root)
        .server(&new.account(2));
    configuration.send_replace(second);
    let trigger = Path::Resource(1, 1, 9);
    old.server.execute(id, trigger, "").await.unwrap();
    new.registered().await;
    // The account with the old one is gone, and it is told so.
    loop {
        if let ServerEvent::Deregistered(registration) = old.events.recv().await.unwrap() {
            assert_eq!(registration.id, id);
            break;
        }
    }
    assert!(!endpoint.is_registered(1).await.unwrap());
    let sent = endpoint.send_values(1, Vec::new(), DataFormat::SenmlCbor);
    let expected = ClientError::Values(SendValuesError::NotRegistered);
    assert_eq!(sent.await.unwrap_err(), expected);

    // Every connection is made anew.
    wait_for(&mut events, is_registered(2)).await;
    endpoint.reconnect().await.unwrap();
    new.registered().await;
    drop(old.open);
}

#[tokio::test]
async fn a_server_that_cannot_be_connected_to_is_an_event_with_its_id() {
    let mut objects = objects(anywhere());
    // The connector does not take this one.
    let account = SecurityAccount::server(7, "coap+tcp://localhost", Credentials::None);
    objects.0.accounts.insert(1, account);
    let account = ServerObject::new(7, 300).accounts.remove(&0).unwrap();
    objects.1.accounts.insert(1, account);
    let (endpoint, driver) = endpoint(objects, Config::default());
    let mut events = endpoint.events().unwrap();
    tokio::spawn(driver.run());
    endpoint.start().await.unwrap();
    let event = events.recv().await.unwrap();
    assert!(
        matches!(
            event,
            EndpointEvent::Disconnected {
                short_server_id: Some(7),
                ..
            }
        ),
        "{event:?}"
    );
}

#[tokio::test]
async fn an_account_that_the_application_has_deleted_is_not_connected_to() {
    let mut objects = objects(anywhere());
    // The bootstrap waits before it begins.
    objects.0.accounts.get_mut(&0).unwrap().hold_off = Some(1);
    let (endpoint, driver) = endpoint(objects, Config::default());
    let mut events = endpoint.events().unwrap();
    tokio::spawn(driver.run());
    endpoint.start().await.unwrap();
    let delete = endpoint.with_objects(|objects| objects.0.accounts.clear());
    delete.await.unwrap();
    let event = events.recv().await.unwrap();
    let is_expected = matches!(
        event,
        EndpointEvent::Disconnected {
            short_server_id: None,
            ..
        }
    );
    assert!(is_expected, "{event:?}");
}

/// Makes connections over UDP. The other end hears when it is dropped.
struct Watched {
    udp: UdpConnector,
    _dropped: Option<oneshot::Sender<()>>,
}

impl Connector for Watched {
    type Connection = UdpConnection;

    async fn connect(&self, version: ProtocolVersion) -> io::Result<UdpConnection> {
        self.udp.connect(version).await
    }
}

/// What a connector has for the next connection, such as a DTLS session, goes with the account (LwM2M
/// Transport 1.1, section 5.2.1).
#[tokio::test]
async fn nothing_is_kept_for_a_server_whose_account_is_gone() {
    let mut server = TestServer::new(true).await;
    let uri = format!("coap://{}", server.address);
    let account = SecurityAccount::server(1, uri, Credentials::None);
    let (dropped, is_dropped) = oneshot::channel();
    let dropped = Mutex::new(Some(dropped));
    let address = server.address.to_string();
    let connect = move |_: &Objects, _| {
        UdpConnector::new(&address).map(|udp| Watched {
            udp,
            _dropped: dropped.lock().unwrap().take(),
        })
    };
    let objects = (
        Security::new(account),
        ServerObject::new(1, 300),
        Device::default(),
        AccessControl::default(),
    );
    let parameters = Register::new("device", 300);
    let (endpoint, driver) =
        Endpoint::new(connect, parameters, objects, Config::default()).unwrap();
    tokio::spawn(driver.run());
    endpoint.start().await.unwrap();
    server.registered().await;
    let delete = endpoint.with_objects(|objects| {
        objects.0.accounts.clear();
        objects.1.accounts.clear();
    });
    delete.await.unwrap();
    // It says that there is no account, and the device lets go of the one that it had.
    let _ = endpoint.start().await;
    let gone = tokio::time::timeout(Duration::from_secs(20), is_dropped);
    assert!(gone.await.expect("it is still there").is_err());
}

#[tokio::test]
async fn a_device_without_a_mandatory_object_is_told_which() {
    let (security, server, ..) = objects(anywhere());
    let connect = |_: &(Security, ServerObject), _| UdpConnector::new("127.0.0.1:5683");
    let parameters = Register::new("device", 300);
    let built = Endpoint::new(connect, parameters, (security, server), Config::default());
    let (endpoint, driver) = built.unwrap();
    tokio::spawn(driver.run());
    assert_eq!(endpoint.start().await, Err(ClientError::NoObject(3)));
    assert_eq!(endpoint.bootstrap().await, Err(ClientError::NoObject(3)));
}

/// LwM2M Core 1.1.1, section 8.
#[tokio::test]
async fn a_device_with_several_servers_and_no_access_control_object_is_told_so() {
    let (mut security, mut server, device, _) = objects(anywhere());
    for id in [1, 2] {
        let account = SecurityAccount::server(id, "coap://127.0.0.1", Credentials::None);
        security.accounts.insert(id, account);
        let account = ServerObject::new(id, 300).accounts.remove(&0).unwrap();
        server.accounts.insert(id, account);
    }
    let connect = |_: &(Security, ServerObject, Device), _| UdpConnector::new("127.0.0.1:5683");
    let parameters = Register::new("device", 300);
    let objects = (security, server, device);
    let built = Endpoint::new(connect, parameters, objects, Config::default());
    let (endpoint, driver) = built.unwrap();
    tokio::spawn(driver.run());
    let refused = Err(ClientError::NeedsAccessControl);
    assert_eq!(endpoint.start().await, refused);
}

#[tokio::test]
async fn a_device_with_no_accounts_is_told_so() {
    let mut objects = objects(anywhere());
    objects.0.accounts.clear();
    let (endpoint, driver) = endpoint(objects, Config::default());
    tokio::spawn(driver.run());
    assert_eq!(endpoint.start().await, Err(ClientError::NoAccount));
    assert_eq!(endpoint.bootstrap().await, Err(ClientError::NoAccount));
    assert_eq!(endpoint.deregister().await, Ok(()));
    assert_eq!(endpoint.may_sleep().await.unwrap(), None);
}

#[tokio::test]
async fn a_bootstrap_that_is_refused_is_tried_again_over_a_new_connection() {
    let transport = UdpServer::bind("127.0.0.1:0").await.unwrap();
    let address = transport.local_addr().unwrap();
    let (asked, mut requests) = mpsc::unbounded_channel();
    let provider = move |peer: &UdpPeer, _: &BootstrapRequest| {
        let _ = asked.send(*peer);
        Err::<Configuration, _>(Refusal::Forbidden)
    };
    let server = BootstrapServer::with_access(
        transport,
        BootstrapConfig::default(),
        provider,
        AnyNameFromAnywhere,
    );
    tokio::spawn(server.run());
    let mut config = Config::default();
    config.bootstrap.retry.timer = Duration::from_millis(1);
    let (endpoint, driver) = endpoint(objects(address), config);
    let mut events = endpoint.events().unwrap();
    tokio::spawn(driver.run());
    endpoint.start().await.unwrap();
    let is_over = |event: &Event| match event {
        Event::Bootstrap(Bootstrapping::Failed { retry_at, .. }) => {
            retry_at.is_none().then_some(())
        }
        _ => None,
    };
    wait_for(&mut events, is_over).await;
    let mut peers = Vec::new();
    while let Ok(peer) = requests.try_recv() {
        peers.push(peer);
    }
    assert_eq!(peers.len(), 5);
    peers.sort_unstable();
    peers.dedup();
    assert_eq!(peers.len(), 5);
}

/// Hands on the second piece of a package, which is stored later. The others are at once.
struct Slot(mpsc::UnboundedSender<Work>);

impl Firmware for Slot {
    fn store(&mut self, piece: Piece, work: Work) -> Progress {
        if piece.offset == 0 || piece.is_last {
            return Progress::Done;
        }
        let _ = self.0.send(work);
        Progress::Later
    }

    fn install(&mut self, _work: Work) -> Progress {
        Progress::Done
    }
}

#[tokio::test]
async fn a_push_ends_when_its_server_goes_away_or_the_endpoint_ends() {
    const PACKAGE: Path = Path::Resource(5, 0, 0);
    let (mut first, mut second) = (TestServer::new(true).await, TestServer::new(true).await);
    let mut accounts = objects(anywhere());
    accounts.0.accounts.clear();
    for (id, server) in [(1, &first), (2, &second)] {
        let account = SecurityAccount::server(id, server.account(id).uri, Credentials::None);
        accounts.0.accounts.insert(id, account);
        let account = ServerObject::new(id, 300).accounts.remove(&0).unwrap();
        accounts.1.accounts.insert(id, account);
    }
    let (stores, mut stored) = mpsc::unbounded_channel();
    let update = FirmwareUpdate::new(Slot(stores));
    let objects = (accounts.0, accounts.1, accounts.2, update, accounts.3);
    let connect = |objects: &(Security, _, _, _, _), instance| {
        AccountConnector::new(&objects.0.accounts[&instance])
    };
    let parameters = Register::new("device", 300);
    let (endpoint, driver) =
        Endpoint::new(connect, parameters, objects, Config::default()).unwrap();
    let driver = tokio::spawn(driver.run());
    endpoint.start().await.unwrap();
    let ids = [first.registered().await, second.registered().await];

    let push = |server: &TestServer, id, length| {
        let node = Node::new(PACKAGE, Value::Opaque(vec![7; length]));
        let server = server.server.clone();
        tokio::spawn(async move { server.write(id, PACKAGE, vec![node]).await })
    };
    let is_lost = (
        State::Idle,
        UpdateResult::Failed(UpdateFailure::ConnectionLost),
    );
    let lost = push(&first, ids[0], 5000);
    let work = stored.recv().await.unwrap();
    // The application takes the account away.
    let delete = endpoint.with_objects(|objects| {
        objects.0.accounts.remove(&1);
        objects.1.accounts.remove(&1);
        objects.3.state()
    });
    assert_eq!(delete.await.unwrap(), State::Downloading);
    endpoint.start().await.unwrap();
    let state = endpoint.with_objects(|objects| (objects.3.state(), objects.3.result()));
    assert_eq!(state.await.unwrap(), is_lost);
    // Nobody waits for the piece any more.
    let finished = endpoint.with_objects(|objects| objects.3.finished(work, Ok(())));
    let (ticket, answer) = finished.await.unwrap().unwrap();
    endpoint.answer(ticket, answer).await.unwrap();
    lost.abort();

    let id = second.registered().await;
    let whole = push(&second, id, 1500);
    whole.await.unwrap().unwrap();
    let state = endpoint.with_objects(|objects| objects.3.state());
    assert_eq!(state.await.unwrap(), State::Downloaded);

    // The next one is not over when the endpoint is.
    push(&second, id, 0).await.unwrap().unwrap();
    let lost = push(&second, id, 5000);
    stored.recv().await.unwrap();
    drop(endpoint);
    let update = driver.await.unwrap().3;
    assert_eq!((update.state(), update.result()), is_lost);
    lost.abort();
}

#[tokio::test]
async fn a_push_ends_when_the_driver_of_a_client_does() {
    let mut server = TestServer::new(true).await;
    let (stores, mut stored) = mpsc::unbounded_channel();
    let objects = (
        ServerObject::new(1, 300),
        Device::default(),
        FirmwareUpdate::new(Slot(stores)),
    );
    let connector = UdpConnector::new(&server.address.to_string()).unwrap();
    let (client, driver) = Client::new(connector, Register::new("device", 300), objects).unwrap();
    let driver = tokio::spawn(driver.run());
    client.register().await.unwrap();
    let id = server.registered().await;
    let package = Path::Resource(5, 0, 0);
    let node = Node::new(package, Value::Opaque(vec![7; 5000]));
    let handle = server.server.clone();
    let push = tokio::spawn(async move { handle.write(id, package, vec![node]).await });
    stored.recv().await.unwrap();
    drop(client);
    let update = driver.await.unwrap().2;
    assert_eq!(update.state(), State::Idle);
    let lost = UpdateResult::Failed(UpdateFailure::ConnectionLost);
    assert_eq!(update.result(), lost);
    push.abort();
}

#[tokio::test]
async fn the_bootstrap_server_moves_a_device_that_lets_it_to_another_server() {
    let (mut old, mut new) = (TestServer::new(true).await, TestServer::new(true).await);
    let first = Configuration::new().server(&old.account(1));
    let (configuration, given) = watch::channel(first);
    let (address, mut bootstrapped, handle) = bootstrap_server_with_handle(given).await;
    let mut config = Config::default();
    config.listen = true;
    let (endpoint, driver) = endpoint(objects(address), config);
    tokio::spawn(driver.run());
    endpoint.start().await.unwrap();
    let BootstrapEvent::Started { address, .. } = bootstrapped.recv().await.unwrap() else {
        panic!("it did not start");
    };
    let event = bootstrapped.recv().await.unwrap();
    assert!(matches!(event, BootstrapEvent::Finished { .. }));
    old.registered().await;

    // The device does nothing for this. Its address is all that the server has to know.
    let second = Configuration::new()
        .delete(Path::Root)
        .server(&new.account(2));
    configuration.send_replace(second);
    let request = BootstrapRequest::new("device");
    handle.start(address.address(), request).await.unwrap();
    new.registered().await;
    assert!(!endpoint.is_registered(1).await.unwrap());
    let event = bootstrapped.recv().await.unwrap();
    assert!(matches!(event, BootstrapEvent::Started { .. }));
    let event = bootstrapped.recv().await.unwrap();
    assert!(
        matches!(event, BootstrapEvent::Finished { address: from, .. } if from == address),
        "{event:?}"
    );
}

/// Lights, each with its level, which servers can make.
#[derive(Default)]
struct Lights(BTreeMap<u16, Contents>);

const LEVEL: u16 = 5851;
const LIGHTS: Definition<'static> = Definition::new(
    3311,
    &[Resource::read_write(LEVEL, ValueType::Integer).mandatory()],
)
.multiple();

impl Object for Lights {
    fn definition(&self) -> Definition<'_> {
        LIGHTS
    }

    fn instances(&self) -> Vec<u16> {
        self.0.keys().copied().collect()
    }

    fn read(
        &mut self,
        instance: u16,
        _: u16,
        _: &mut Request<Contents>,
    ) -> Result<Contents, Error> {
        Ok(self.0[&instance].clone())
    }

    fn write(&mut self, instance: u16, values: Values, _: &mut Request) -> Result<(), Error> {
        let level = values.into_values().next().ok_or(Error::BadRequest)?;
        self.0.insert(instance, level);
        Ok(())
    }

    fn create(&mut self, new: BTreeMap<u16, Values>, request: &mut Request) -> Result<(), Error> {
        for (instance, values) in new {
            self.write(instance, values, request)?;
        }
        Ok(())
    }

    fn delete(&mut self, _instance: u16, _request: &mut Request) -> Result<(), Error> {
        Err(Error::NotAllowed)
    }
}

fn is_refused<T>(result: Result<T, ServerError>) -> bool {
    matches!(
        result,
        Err(ServerError::Request(RequestError::Refused {
            code: StatusCode::UNAUTHORIZED,
            ..
        }))
    )
}

#[tokio::test]
async fn each_of_two_servers_may_do_what_the_bootstrap_server_and_the_other_let_it() {
    let (mut first, mut second) = (TestServer::new(true).await, TestServer::new(true).await);
    let rights = |id, object: u16, instance: u16, owner: u16, others: &[(u16, AccessRights)]| {
        let of = |resource, value: u16| {
            Node::new(Path::Resource(2, id, resource), u32::from(value).into())
        };
        let others = others.iter().map(|(server, rights)| {
            let path = Path::ResourceInstance(2, id, 2, *server);
            Node::new(path, i64::from(rights.bits()).into())
        });
        let nodes = [of(0, object), of(1, instance), of(3, owner)];
        (
            Path::Instance(2, id),
            nodes.into_iter().chain(others).collect::<Vec<_>>(),
        )
    };
    let configuration = [
        rights(0, 3, 0, 1, &[(2, AccessRights::READ)]),
        rights(1, 3311, u16::MAX, u16::MAX, &[(1, AccessRights::CREATE)]),
    ]
    .into_iter()
    .fold(
        Configuration::new()
            .server(&first.account(1))
            .server(&second.account(2)),
        |configuration, (path, nodes)| configuration.write(path, nodes),
    );
    let (_configuration, given) = watch::channel(configuration);
    let (address, _events) = bootstrap_server(given).await;

    let (security, servers, device, access) = objects(address);
    let objects = (security, servers, device, access, Lights::default());
    let (endpoint, driver) = Endpoint::new(
        |objects: &(Security, ServerObject, Device, AccessControl, Lights), instance| {
            AccountConnector::new(&objects.0.accounts[&instance])
        },
        Register::new("device", 300),
        objects,
        Config::default(),
    )
    .unwrap();
    tokio::spawn(driver.run());
    endpoint.start().await.unwrap();
    let ids = (first.registered().await, second.registered().await);
    let (first, second) = (&first.server, &second.server);

    // Both can read the Device object, and only its owner can write it.
    let offset = Path::Resource(3, 0, 14);
    let write = |text: &str| [Node::new(offset, text.into())];
    first.write(ids.0, offset, write("+01:00")).await.unwrap();
    assert_eq!(second.read(ids.1, offset).await.unwrap(), write("+01:00"));
    assert!(is_refused(
        second.write(ids.1, offset, write("+02:00")).await
    ));

    // Only the first can make a light, and nobody else gets to it.
    let level = Path::Resource(3311, 0, LEVEL);
    let new = [Node::new(level, 7.into())];
    assert!(is_refused(second.create(ids.1, 3311, new.clone()).await));
    first.create(ids.0, 3311, new.clone()).await.unwrap();
    assert!(is_refused(second.read(ids.1, level).await));
    let access = endpoint.with_objects(|objects| objects.3.instances[&2].clone());
    assert_eq!(
        access.await.unwrap(),
        AccessControlInstance::new(3311, 0, 1)
    );

    // Until the first lets it.
    let right = Path::ResourceInstance(2, 2, 2, 2);
    let grant = |rights: AccessRights| [Node::new(right, i64::from(rights.bits()).into())];
    let instance = Path::Instance(2, 2);
    let granted = first.partial_update(ids.0, instance, grant(AccessRights::READ));
    granted.await.unwrap();
    let (nodes, mut notifications) = second.observe(ids.1, level).await.unwrap();
    // The server does not know of what type it is, which is text here.
    assert_eq!(nodes, [Node::new(level, b"7".to_vec().into())]);
    let withdrawn = first.partial_update(ids.0, instance, grant(AccessRights::NONE));
    withdrawn.await.unwrap();
    let ended = notifications.next().await;
    assert!(
        matches!(
            ended,
            Some(Notification::Ended(ObservationEnd::Refused { code, .. }))
                if code == StatusCode::UNAUTHORIZED
        ),
        "{ended:?}"
    );
}

/// Takes the next message, which is to be a confirmable request, and answers it.
async fn answer(socket: &UdpSocket, code: ResponseType) -> SocketAddr {
    let mut buffer = [0; 1500];
    let (length, from) = socket.recv_from(&mut buffer).await.unwrap();
    let request = Packet::from_bytes(&buffer[..length]).unwrap();
    assert!(matches!(request.header.code, MessageClass::Request(_)));
    let mut answer = Packet::new();
    answer.header.set_type(MessageType::Acknowledgement);
    answer.header.code = MessageClass::Response(code);
    answer.header.message_id = request.header.message_id;
    answer.set_token(request.get_token().to_vec());
    let answer = answer.to_bytes().unwrap();
    socket.send_to(&answer, from).await.unwrap();
    from
}

#[tokio::test]
async fn a_server_learns_when_to_try_again_what_a_bootstrap_holds_up() {
    let mut server = TestServer::new(true).await;
    // It begins to change something, and does not go on.
    let bootstrap_server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (mut security, mut servers, device, mut access) =
        objects(bootstrap_server.local_addr().unwrap());
    let uri = format!("coap://{}", server.address);
    let account = SecurityAccount::server(1, uri, Credentials::None);
    security.accounts.insert(1, account);
    servers.accounts = ServerObject::new(1, 300).accounts;
    let level = Path::Resource(3311, 0, LEVEL);
    let lights = Lights([(0, 7.into()), (1, 7.into())].into());
    let mut creates = AccessControlInstance::new(3311, u16::MAX, u16::MAX);
    creates.rights.insert(1, AccessRights::CREATE);
    let owned = AccessControlInstance::new(3311, 0, 1);
    access.instances = [(0, owned), (1, creates)].into();
    let objects = (security, servers, device, access, lights);
    // A bootstrap takes twice the EXCHANGE_LIFETIME at most. That is less than a minute here, so
    // that the device says less than what is assumed when it says nothing.
    let mut config = Config::default();
    config.bootstrap.transfers.exchange.max_latency = Duration::ZERO;
    config.bootstrap.transfers.exchange.max_retransmit = 1;
    config.bootstrap.transfers.exchange.ack_timeout = Duration::from_secs(5);
    let longest = config.bootstrap.transfers.exchange.exchange_lifetime() * 2;
    assert!(longest < Duration::from_secs(60));
    let (endpoint, driver) = Endpoint::new(
        |objects: &(Security, ServerObject, Device, AccessControl, Lights), instance| {
            AccountConnector::new(&objects.0.accounts[&instance])
        },
        Register::new("device", 300),
        objects,
        config,
    )
    .unwrap();
    tokio::spawn(driver.run());
    endpoint.start().await.unwrap();
    let id = server.registered().await;

    endpoint.bootstrap().await.unwrap();
    let device = answer(&bootstrap_server, ResponseType::Changed).await;
    let mut delete = Packet::new();
    delete.header.set_type(MessageType::Confirmable);
    delete.header.code = MessageClass::Request(RequestType::Delete);
    delete.header.message_id = 1;
    delete.set_token(vec![1]);
    for segment in ["3311", "1"] {
        delete.add_option(CoapOption::UriPath, segment.into());
    }
    let delete = delete.to_bytes().unwrap();
    bootstrap_server.send_to(&delete, device).await.unwrap();
    let mut buffer = [0; 1500];
    let (length, _) = bootstrap_server.recv_from(&mut buffer).await.unwrap();
    let deleted = Packet::from_bytes(&buffer[..length]).unwrap();
    assert_eq!(deleted.header.get_code(), "2.02");

    let server = &server.server;
    let new = [Node::new(Path::Resource(3311, 2, LEVEL), 7.into())];
    let rights = Path::Instance(2, 0);
    let owner = [Node::new(Path::Resource(2, 0, 3), 1.into())];
    for refused in [
        server.create(id, 3311, new).await.map(|_| ()),
        server.delete(id, Path::Instance(3311, 0)).await,
        server.write(id, rights, owner).await,
    ] {
        let Err(ServerError::Request(RequestError::Refused {
            code, retry_after, ..
        })) = refused
        else {
            panic!("{refused:?}");
        };
        assert_eq!(code, StatusCode::SERVICE_UNAVAILABLE);
        let wait = retry_after.unwrap();
        assert!(wait > Duration::ZERO && wait <= longest, "{wait:?}");
    }
    // All else goes on.
    server.read(id, level).await.unwrap();
}
