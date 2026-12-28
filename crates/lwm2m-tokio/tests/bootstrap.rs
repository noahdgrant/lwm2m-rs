//! Devices that get their servers from a bootstrap server, over real sockets on this machine.

use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use lwm2m_client::{
    bootstrap::{self, Changes, Failure},
    objects::{Credentials, Device, Security, SecurityAccount, Server as ServerObject},
};
use lwm2m_core::{
    bootstrap::BootstrapRequest,
    path::Path,
    registration::{ProtocolVersion, Register},
    status::StatusCode,
};
use lwm2m_server::{
    AnyNameFromAnywhere, Config as ServerConfig, Event as ServerEvent, NamesByAddress, Refusal,
    RequestError,
    bootstrap::{Account, Config, Configuration, Event, Provider, StartError},
};
use lwm2m_tokio::{
    AccountConnector, Bootstrap, BootstrapError, BootstrapEvent, BootstrapHandle, BootstrapServer,
    BootstrapStartError, Client, Connection, Connector, Server, UdpPeer, UdpServer,
    default_bootstrap_config, default_client_config,
};
use tokio::{net::UdpSocket, sync::broadcast::Receiver, time::Instant};

type Objects = (Security, ServerObject, Device);

fn objects(bootstrap_server: SocketAddr) -> Objects {
    let uri = format!("coap://{bootstrap_server}");
    let account = SecurityAccount::bootstrap(uri, Credentials::None);
    let security = Security::new(account);
    (security, ServerObject::default(), Device::default())
}

fn connector(objects: &Objects) -> AccountConnector {
    AccountConnector::new(&objects.0.accounts[&0]).unwrap()
}

fn configuration(server: SocketAddr) -> Configuration {
    let account = Account::new(7, format!("coap://{server}"), Credentials::None);
    Configuration::new().delete(Path::Root).server(&account)
}

async fn serve(
    provider: impl Provider<UdpPeer> + Send + 'static,
) -> (SocketAddr, Receiver<Event<UdpPeer>>) {
    let (address, events, _) = serve_at("127.0.0.1:0", provider).await;
    (address, events)
}

async fn serve_at(
    address: &str,
    provider: impl Provider<UdpPeer> + Send + 'static,
) -> (
    SocketAddr,
    Receiver<Event<UdpPeer>>,
    BootstrapHandle<UdpPeer>,
) {
    let transport = UdpServer::bind(address).await.unwrap();
    let address = transport.local_addr().unwrap();
    let mut config = Config::default();
    config.transfers.exchange.ack_timeout = Duration::from_millis(50);
    let server = BootstrapServer::with_access(transport, config, provider, AnyNameFromAnywhere);
    let (events, handle) = (server.events(), server.handle());
    tokio::spawn(server.run());
    (address, events, handle)
}

fn anywhere() -> SocketAddr {
    ([127, 0, 0, 1], 5683).into()
}

#[tokio::test]
async fn a_device_registers_with_the_server_it_is_given() {
    let transport = UdpServer::bind("127.0.0.1:0").await.unwrap();
    let address = transport.local_addr().unwrap();
    let (server, driver) =
        Server::with_access(transport, ServerConfig::default(), AnyNameFromAnywhere);
    let mut registered = server.events().unwrap();
    tokio::spawn(driver.run());
    let provider = move |_: &UdpPeer, _: &BootstrapRequest| Ok(configuration(address));
    let (bootstrap_server, mut events) = serve(provider).await;

    let mut objects = objects(bootstrap_server);
    objects.0.accounts.get_mut(&0).unwrap().account_timeout = Some(1);
    let parameters = BootstrapRequest::new("device");
    let bootstrap = Bootstrap::new(connector(&objects), parameters).unwrap();
    let done = bootstrap.run(&mut objects).await.unwrap();
    assert!(matches!(events.recv().await, Ok(Event::Started { .. })));
    // The server is not told before the application has stored it.
    assert!(events.is_empty());
    assert_eq!(done.servers, bootstrap::servers(&mut objects));
    // The account is for the application to delete, which has the objects.
    assert_eq!(done.account_timeout, Some(Duration::from_secs(1)));
    assert!(bootstrap::purge_account(&mut objects).is_some());
    tokio::spawn(done.answer.send());
    assert!(matches!(events.recv().await, Ok(Event::Finished { .. })));

    let account = &done.servers[0];
    let mut config = default_client_config();
    config.server_instance = account.server_instance;
    let (client, driver) = Client::with_config(
        AccountConnector::new(&objects.0.accounts[&account.security_instance]).unwrap(),
        Register::new("device", 86_400),
        objects,
        config,
    )
    .unwrap();
    let driver = tokio::spawn(driver.run());
    client.register().await.unwrap();
    let Ok(ServerEvent::Registered { id, .. }) = registered.recv().await else {
        panic!("it did not register");
    };
    let device = server.by_id(id).await.unwrap().unwrap();
    assert_eq!(device.endpoint, "device");

    // And the objects are there for the next bootstrap once it is over.
    drop(client);
    let mut objects = driver.await.unwrap();
    assert_eq!(bootstrap::servers(&mut objects), done.servers);
}

#[tokio::test]
async fn a_device_that_is_refused_tries_again_over_a_new_connection_until_it_gives_up() {
    let peers = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&peers);
    let provider = move |peer: &UdpPeer, _: &BootstrapRequest| {
        seen.lock().unwrap().push(*peer);
        Err(Refusal::UnknownEndpoint)
    };
    let (address, _events) = serve(provider).await;
    let mut objects = objects(address);
    let before = objects.0.clone();
    let mut config = default_bootstrap_config();
    config.retry.count = 3;
    config.retry.timer = Duration::from_millis(1);
    config.retry.sequence_count = 1;
    let parameters = BootstrapRequest::new("stranger");
    let began = Instant::now();
    let bootstrap = Bootstrap::with_config(connector(&objects), parameters, config).unwrap();
    let mut events = bootstrap.events();
    let (result, retry_at) = tokio::join!(bootstrap.run(&mut objects), async {
        loop {
            // The time in it is for this.
            if let BootstrapEvent::Bootstrap(bootstrap::Event::Failed {
                retry_at: Some(at), ..
            }) = events.recv().await.unwrap()
            {
                return bootstrap.instant(at);
            }
        }
    });
    assert!(
        retry_at > began && retry_at <= Instant::now(),
        "{retry_at:?}"
    );
    assert!(matches!(
        result.unwrap_err(),
        BootstrapError::Failed(Failure::Refused { code, .. }) if code == StatusCode::BAD_REQUEST
    ));
    assert_eq!(objects.0, before);
    let peers = peers.lock().unwrap();
    assert_eq!(peers.len(), 3);
    assert!(peers[0] != peers[1] && peers[1] != peers[2], "{peers:?}");
}

/// Loses the next datagram that is sent while it is told to.
struct Lossy {
    connector: AccountConnector,
    lose: Arc<AtomicBool>,
}

struct LossyConnection {
    connection: <AccountConnector as Connector>::Connection,
    lose: Arc<AtomicBool>,
}

impl Connector for Lossy {
    type Connection = LossyConnection;

    async fn connect(&self, version: ProtocolVersion) -> io::Result<LossyConnection> {
        Ok(LossyConnection {
            connection: self.connector.connect(version).await?,
            lose: Arc::clone(&self.lose),
        })
    }
}

impl Connection for LossyConnection {
    async fn receive(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.connection.receive(buffer).await
    }

    async fn send(&mut self, datagram: &[u8]) -> io::Result<()> {
        if self.lose.swap(false, Ordering::Relaxed) {
            return Ok(());
        }
        self.connection.send(datagram).await
    }
}

#[tokio::test]
async fn a_device_without_dtls_gets_nothing_under_a_name_that_is_not_of_its_address() {
    let access = NamesByAddress::new(|from: &UdpPeer, name: &str| {
        name == "device" && from.address().ip() == IpAddr::from([127, 0, 0, 1])
    });
    let transport = UdpServer::bind("127.0.0.1:0").await.unwrap();
    let address = transport.local_addr().unwrap();
    let provider = |_: &UdpPeer, _: &BootstrapRequest| Ok(configuration(anywhere()));
    let server = BootstrapServer::with_access(transport, Config::default(), provider, access);
    tokio::spawn(server.run());

    let mut config = default_bootstrap_config();
    config.retry.timer = Duration::from_millis(10);
    config.retry.count = 1;
    config.retry.sequence_count = 1;
    for (name, is_allowed) in [("device", true), ("another", false)] {
        let mut objects = objects(address);
        let parameters = BootstrapRequest::new(name);
        let bootstrap =
            Bootstrap::with_config(connector(&objects), parameters, config.clone()).unwrap();
        match bootstrap.run(&mut objects).await {
            Ok(done) => assert!(is_allowed && done.servers.len() == 1),
            Err(error) => assert!(
                !is_allowed
                    && matches!(
                        &error,
                        BootstrapError::Failed(Failure::Refused { code, .. })
                            if *code == StatusCode::BAD_REQUEST
                    ),
                "{error:?}"
            ),
        }
    }
}

#[tokio::test]
async fn the_last_answer_is_sent_again_when_it_is_lost() {
    let provider = |_: &UdpPeer, _: &BootstrapRequest| Ok(configuration(anywhere()));
    let (address, mut events) = serve(provider).await;
    let mut objects = objects(address);
    let lose = Arc::new(AtomicBool::new(false));
    let lossy = Lossy {
        connector: connector(&objects),
        lose: Arc::clone(&lose),
    };
    let bootstrap = Bootstrap::new(lossy, BootstrapRequest::new("device")).unwrap();
    let done = bootstrap.run(&mut objects).await.unwrap();
    lose.store(true, Ordering::Relaxed);
    tokio::spawn(done.answer.send());
    assert!(matches!(events.recv().await, Ok(Event::Started { .. })));
    let event = events.recv().await.unwrap();
    assert!(matches!(event, Event::Finished { .. }), "{event:?}");
    assert!(!lose.load(Ordering::Relaxed));
}

#[tokio::test]
async fn a_configuration_that_is_not_stored_is_asked_for_again() {
    let provider = |_: &UdpPeer, _: &BootstrapRequest| Ok(configuration(anywhere()));
    let (address, _events) = serve(provider).await;
    let mut objects = objects(address);
    let mut config = default_bootstrap_config();
    config.retry.timer = Duration::from_millis(50);
    let connector = connector(&objects);
    let parameters = BootstrapRequest::new("device");
    let bootstrap = Bootstrap::with_config(connector, parameters, config).unwrap();
    let mut events = bootstrap.events();
    // It can be spawned, and store something that is not there at once.
    let run = tokio::spawn(async move {
        let before = objects.0.clone();
        let mut full = true;
        let store = |held: &Objects, changes: &Changes, _: Option<Duration>| {
            assert_eq!(held.0, before);
            assert!(!changes.is_empty());
            let full = std::mem::take(&mut full);
            async move {
                tokio::task::yield_now().await;
                match full {
                    true => Err(io::Error::other("the disk is full")),
                    false => Ok(()),
                }
            }
        };
        let done = bootstrap.run_with_store(&mut objects, store).await.unwrap();
        assert_eq!(bootstrap::servers(&mut objects), done.servers);
        done.servers.len()
    });
    assert_eq!(run.await.unwrap(), 1);
    let mut said = Vec::new();
    while let Ok(event) = events.recv().await {
        said.push(event);
    }
    let failed = said.iter().position(|event| {
        let BootstrapEvent::Bootstrap(event) = event else {
            return false;
        };
        let failure = Failure::NotStored;
        matches!(event, bootstrap::Event::Failed { failure: why, .. } if *why == failure)
    });
    let error = said.get(failed.unwrap() - 1);
    assert!(
        matches!(error, Some(BootstrapEvent::NotStored(_))),
        "{said:?}"
    );
}

#[tokio::test]
async fn a_device_with_no_bootstrap_server_is_told_so() {
    let mut objects = objects(anywhere());
    let connector = connector(&objects);
    objects.0.accounts.clear();
    let bootstrap = Bootstrap::new(connector, BootstrapRequest::new("device")).unwrap();
    let result = bootstrap.run(&mut objects).await;
    assert_eq!(result.unwrap_err(), BootstrapError::NoAccount);
}

/// Does all that a bootstrap server asks of a device, without a look at it, until that is done.
async fn obey(device: UdpSocket) {
    let mut buffer = [0; 1500];
    loop {
        let (length, server) = device.recv_from(&mut buffer).await.unwrap();
        let (header, rest) = buffer[..length].split_first_chunk::<4>().unwrap();
        let [first, code, id @ ..] = *header;
        let token = &rest[..usize::from(first & 0xf)];
        // DELETE is done with 2.02 (Deleted), and the others with 2.04 (Changed).
        let done = if code == 4 { 0x42 } else { 0x44 };
        // An acknowledgement.
        let answer = [&[0x60 | first & 0xf, done], &id[..], token].concat();
        device.send_to(&answer, server).await.unwrap();
    }
}

#[tokio::test]
async fn a_server_starts_with_a_device_that_did_not_ask() {
    // At one address, at all of IPv4, and at all of both protocols.
    for (server, device) in [
        ("127.0.0.1:0", "127.0.0.1:0"),
        ("0.0.0.0:0", "127.0.0.1:0"),
        ("[::]:0", "127.0.0.1:0"),
        ("[::]:0", "[::1]:0"),
    ] {
        let provider = |_: &UdpPeer, request: &BootstrapRequest| {
            assert_eq!(request.endpoint.as_deref(), Some("device"));
            Ok(configuration(anywhere()))
        };
        let (_, mut events, handle) = serve_at(server, provider).await;
        let device = UdpSocket::bind(device).await.unwrap();
        let address = device.local_addr().unwrap();
        tokio::spawn(obey(device));
        let request = BootstrapRequest::new("device");
        handle.start(address, request).await.unwrap();
        let event = events.recv().await.unwrap();
        assert!(matches!(event, Event::Started { .. }), "{event:?}");
        let event = events.recv().await.unwrap();
        assert!(
            matches!(event, Event::Finished { address: from, .. } if from.address().port() == address.port()),
            "{event:?}"
        );
    }
}

#[tokio::test]
async fn the_application_learns_why_a_server_does_not_start() {
    let provider = |_: &UdpPeer, request: &BootstrapRequest| match request.endpoint.as_deref() {
        Some("device") => Ok(configuration(anywhere())),
        _ => Err(Refusal::UnknownEndpoint),
    };
    let (_, mut events, handle) = serve_at("127.0.0.1:0", provider).await;
    // It has a socket, and never answers.
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = silent.local_addr().unwrap();
    let start = |name, address: SocketAddr| handle.start(address, BootstrapRequest::new(name));

    let refused = start("stranger", address).await.unwrap_err();
    assert!(
        matches!(
            refused,
            BootstrapStartError::Start(StartError::Refused(Refusal::UnknownEndpoint))
        ),
        "{refused:?}"
    );
    // The socket is one of IPv4.
    let elsewhere = start("device", "[2001:db8::1]:5683".parse().unwrap()).await;
    assert!(
        matches!(elsewhere, Err(BootstrapStartError::NotReachable(_))),
        "{elsewhere:?}"
    );

    start("device", address).await.unwrap();
    let again = start("device", address).await.unwrap_err();
    assert!(
        matches!(again, BootstrapStartError::Start(StartError::UnderWay)),
        "{again:?}"
    );
    assert!(matches!(events.recv().await, Ok(Event::Started { .. })));
    let event = events.recv().await.unwrap();
    assert!(
        matches!(
            event,
            Event::Failed {
                error: RequestError::TimedOut,
                ..
            }
        ),
        "{event:?}"
    );
}
