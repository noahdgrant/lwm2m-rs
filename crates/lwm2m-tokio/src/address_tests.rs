//! What happens when the device gets another address, with sockets of this machine. The test says
//! which address the system picks, one of 127.0.0.0/8, so that nothing of the machine changes.

use std::{
    io,
    net::{Ipv4Addr, SocketAddr, UdpSocket as StdSocket},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU32, Ordering},
    },
    time::Duration,
};

use lwm2m_client::{
    Event as Said,
    bootstrap::Event as Bootstrapping,
    endpoint::{Config as EndpointConfig, Event as EndpointSaid},
    objects::{
        AccessControl, Credentials, Device, Security, SecurityAccount, Server as ServerObject,
    },
};
use lwm2m_core::{
    bootstrap::BootstrapRequest,
    registration::{ProtocolVersion, Register},
};
use lwm2m_server::{Access, AnyNameFromAnywhere, Config, Event, Registration};
use tokio::{
    net::UdpSocket,
    sync::{
        broadcast::Receiver,
        mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel},
    },
};

use crate::{
    AccountConnector, Bootstrap, BootstrapEvent, Client, ClientEvent, Connection, Connector,
    Endpoint, EndpointEvent, Server, ServerTransport, UdpConnector, UdpPeer, UdpServer,
    transport::NEW_ADDRESS,
};

const HOME: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 10);
const AWAY: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 77);

/// The network of a device.
struct Network {
    /// The addresses that the system picks in turn. None without a network.
    addresses: Arc<Mutex<Vec<Ipv4Addr>>>,
    /// Gets one each time the system is asked for an address.
    asked: UnboundedReceiver<()>,
    tell: UnboundedSender<()>,
}

impl Network {
    fn new() -> Self {
        let (tell, asked) = unbounded_channel();
        let addresses = Arc::new(Mutex::new(vec![HOME]));
        Self {
            addresses,
            asked,
            tell,
        }
    }

    fn set(&self, addresses: &[Ipv4Addr]) {
        *self.addresses.lock().unwrap() = addresses.to_vec();
    }

    /// Opens a socket as the system would.
    fn open(&self) -> impl Fn(SocketAddr) -> io::Result<StdSocket> + Send + Sync + 'static {
        let (addresses, tell) = (Arc::clone(&self.addresses), self.tell.clone());
        move |server| {
            let _ = tell.send(());
            let mut addresses = addresses.lock().unwrap();
            let address = *addresses.first().ok_or(io::ErrorKind::NetworkUnreachable)?;
            addresses.rotate_left(1);
            let socket = StdSocket::bind((address, 0))?;
            socket.set_nonblocking(true)?;
            socket.connect(server)?;
            Ok(socket)
        }
    }

    fn connector(&self, server: SocketAddr) -> UdpConnector {
        often(UdpConnector::new(&server.to_string()).unwrap()).in_network(self.open())
    }

    /// Waits until a connection has asked for the address this many times from now on.
    async fn is_asked(&mut self, times: usize) {
        while self.asked.try_recv().is_ok() {}
        for _ in 0..times {
            soon(self.asked.recv()).await.unwrap();
        }
    }
}

/// Waits for what comes at once when all is well, and fails when it does not come. It is not for a
/// test that stops the time.
async fn soon<T>(event: impl Future<Output = T>) -> T {
    let minute = Duration::from_secs(60);
    let event = tokio::time::timeout(minute, event).await;
    event.expect("it did not come")
}

/// Has it check all the time, so that no test waits long.
fn often(mut connector: UdpConnector) -> UdpConnector {
    connector.check_every = Some(Duration::from_millis(5));
    connector
}

struct TestServer<T: ServerTransport> {
    server: Server<T::Peer>,
    events: Receiver<Event<T::Peer>>,
}

impl<T: ServerTransport> TestServer<T> {
    fn new(transport: T, access: impl Access<T::Peer> + Send + 'static) -> Self {
        let (server, driver) = Server::with_access(transport, Config::default(), access);
        let events = server.events().unwrap();
        tokio::spawn(driver.run());
        Self { server, events }
    }

    /// Waits for the next Register, and gives the registration. Nothing else may come before.
    async fn registered(&mut self) -> Registration<T::Peer> {
        let event = soon(self.events.recv()).await.unwrap();
        assert!(matches!(event, Event::Registered { .. }), "{event:?}");
        self.device().await
    }

    async fn device(&self) -> Registration<T::Peer> {
        soon(self.server.by_endpoint("device"))
            .await
            .unwrap()
            .unwrap()
    }
}

async fn udp_server() -> (TestServer<UdpServer>, SocketAddr) {
    let transport = UdpServer::bind("127.0.0.1:0").await.unwrap();
    let address = transport.local_addr().unwrap();
    (TestServer::new(transport, AnyNameFromAnywhere), address)
}

fn ip(registration: &Registration<UdpPeer>) -> std::net::IpAddr {
    registration.address.address().ip()
}

type Objects = (ServerObject, Device);

async fn start(connector: impl Connector) -> (Client<Objects>, Receiver<ClientEvent>) {
    let objects = (ServerObject::new(1, 300), Device::default());
    let (client, driver) = Client::new(connector, Register::new("device", 300), objects).unwrap();
    let events = client.events().unwrap();
    tokio::spawn(driver.run());
    client.register().await.unwrap();
    (client, events)
}

/// Waits for a request from the new address. It may be sent again from the first one meanwhile.
async fn asked_from_away(server: &UdpSocket) {
    let mut buffer = [0; 1024];
    soon(async { while server.recv_from(&mut buffer).await.unwrap().1.ip() != AWAY {} }).await;
}

async fn bootstrap_failed(events: &mut Receiver<BootstrapEvent>) {
    while !matches!(
        events.recv().await.unwrap(),
        BootstrapEvent::Bootstrap(Bootstrapping::Failed { .. })
    ) {}
}

async fn until(events: &mut Receiver<ClientEvent>, wanted: Said) {
    soon(async {
        while !matches!(events.recv().await.unwrap(), ClientEvent::Client(said) if said == wanted) {
        }
    })
    .await;
}

#[tokio::test]
async fn a_device_with_a_new_address_registers_again() {
    let network = Network::new();
    let (mut server, address) = udp_server().await;
    let (_client, mut events) = start(network.connector(address)).await;
    let before = server.registered().await;
    assert_eq!(ip(&before), HOME);
    until(&mut events, Said::Registered).await;

    network.set(&[AWAY]);
    let after = server.registered().await;
    assert_eq!(ip(&after), AWAY);
    assert_ne!(after.id, before.id);
    let event = soon(events.recv()).await.unwrap();
    assert!(
        matches!(&event, ClientEvent::Disconnected(error) if error.kind() == NEW_ADDRESS),
        "{event:?}"
    );
    until(&mut events, Said::Registered).await;
}

#[cfg(feature = "dtls")]
#[tokio::test]
async fn a_device_with_a_new_address_registers_again_in_a_new_session() {
    use crate::{DtlsConnector, DtlsServer, EndpointIsIdentity, PreSharedKey};

    let key = PreSharedKey::new([7; 16]).unwrap();
    let known = key.clone();
    let transport = DtlsServer::bind("127.0.0.1:0", move |_: &[u8]| Some(known.clone())).await;
    let transport = transport.unwrap();
    let address = transport.local_addr().unwrap();
    let mut server = TestServer::new(transport, EndpointIsIdentity);
    let network = Network::new();
    let mut connector = DtlsConnector::new(&address.to_string(), "device", key).unwrap();
    connector.udp = often(connector.udp).in_network(network.open());
    let (_client, _events) = start(connector).await;
    let before = server.registered().await;

    network.set(&[AWAY]);
    let after = server.registered().await;
    assert_ne!(after.id, before.id);
    // It is another one for each session.
    assert_ne!(after.address, before.address);
}

/// The handshake is over then, and what came in it is not lost.
#[cfg(feature = "dtls")]
#[tokio::test]
async fn an_alert_of_a_handshake_that_a_new_address_ends_is_noted() {
    use crate::{DtlsConnector, PreSharedKey};

    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = server.local_addr().unwrap();
    let network = Network::new();
    let key = PreSharedKey::new([7; 16]).unwrap();
    let mut connector = DtlsConnector::new(&address.to_string(), "device", key).unwrap();
    connector.udp = often(connector.udp).in_network(network.open());
    let (client, mut events) = start(connector.outlast_alerts()).await;

    let mut buffer = [0; 2048];
    let (_, device) = server.recv_from(&mut buffer).await.unwrap();
    let alert = [21, 254, 253, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 2, 40];
    server.send_to(&alert, device).await.unwrap();
    // A HelloVerifyRequest (RFC 6347, section 4.2.1). The device has the alert once it answers.
    let mut verify = vec![22, 254, 253, 0, 0, 0, 0, 0, 0, 0, 1, 0, 16];
    verify.extend([3, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 4, 254, 253, 1, 7]);
    server.send_to(&verify, device).await.unwrap();
    // The number of the message in the handshake.
    while buffer[17..19] != [0, 1] {
        tokio::select! {
            received = server.recv_from(&mut buffer) => drop(received.unwrap()),
            event = events.recv() => panic!("the alert has ended the handshake: {event:?}"),
        }
    }
    network.set(&[AWAY]);
    let event = events.recv().await.unwrap();
    assert!(
        matches!(&event, ClientEvent::Disconnected(error) if error.kind() == NEW_ADDRESS),
        "{event:?}"
    );
    let noted = client.with_objects(|objects| objects.0.accounts[&0].tls_alert);
    assert_eq!(noted.await.unwrap(), Some(40));
}

#[tokio::test]
async fn a_device_that_loses_its_network_and_gets_the_same_address_goes_on() {
    let mut network = Network::new();
    let (mut server, address) = udp_server().await;
    let (client, mut events) = start(network.connector(address)).await;
    let before = server.registered().await;
    until(&mut events, Said::Registered).await;

    network.set(&[]);
    network.is_asked(10).await;
    network.set(&[HOME]);
    network.is_asked(10).await;
    soon(client.update()).await.unwrap();
    // The same registration, and nothing in between.
    let event = soon(events.recv()).await.unwrap();
    assert!(
        matches!(event, ClientEvent::Client(Said::Updated)),
        "{event:?}"
    );
    assert_eq!(server.device().await.id, before.id);

    network.set(&[]);
    network.is_asked(10).await;
    network.set(&[AWAY]);
    let event = soon(server.events.recv()).await.unwrap();
    assert!(matches!(event, Event::Updated(_)), "{event:?}");
    assert_eq!(ip(&server.registered().await), AWAY);
}

#[tokio::test]
async fn a_system_that_picks_one_of_several_addresses_each_time_has_no_new_one() {
    let mut network = Network::new();
    let (mut server, address) = udp_server().await;
    let (client, mut events) = start(network.connector(address)).await;
    let before = server.registered().await;
    until(&mut events, Said::Registered).await;

    // The old one comes late, as it can when the system picks by chance.
    let mut picks = vec![AWAY; 100];
    picks.push(HOME);
    network.set(&picks);
    network.is_asked(500).await;
    assert!(soon(client.is_registered()).await.unwrap());
    assert!(events.try_recv().is_err());
    assert_eq!(server.device().await.id, before.id);
}

#[tokio::test]
async fn a_device_that_does_not_check_by_itself_finds_out_when_it_sends() {
    let network = Network::new();
    let (mut server, address) = udp_server().await;
    let connector = UdpConnector::new(&address.to_string()).unwrap();
    let connector = connector.check_address(None).in_network(network.open());
    let (client, mut events) = start(connector).await;
    server.registered().await;
    until(&mut events, Said::Registered).await;

    // It sleeps, and wakes in another network.
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(100)).await;
    tokio::time::resume();
    network.set(&[AWAY]);
    assert!(events.try_recv().is_err());
    soon(client.update()).await.unwrap();
    assert_eq!(ip(&server.registered().await), AWAY);
}

#[tokio::test]
async fn a_register_that_is_under_way_is_sent_again_from_the_new_address() {
    let network = Network::new();
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut buffer = [0; 1024];
    let connector = network.connector(server.local_addr().unwrap());
    let (_client, mut events) = start(connector).await;
    let (_, from) = soon(server.recv_from(&mut buffer)).await.unwrap();
    assert_eq!(from.ip(), HOME);
    network.set(&[AWAY]);
    let failed = async {
        while !matches!(
            events.recv().await.unwrap(),
            ClientEvent::Client(Said::RegisterFailed { .. })
        ) {}
    };
    tokio::select! {
        () = asked_from_away(&server) => {}
        () = failed => panic!("the attempt has failed"),
    }
}

#[tokio::test]
async fn a_device_registers_again_only_with_the_server_that_it_has_another_address_for() {
    type Objects = (Security, ServerObject, Device, AccessControl);

    let mut networks = [Network::new(), Network::new()];
    let (mut first, first_address) = udp_server().await;
    let (mut second, second_address) = udp_server().await;
    let mut objects: Objects = Default::default();
    objects.1 = ServerObject::new(1, 300);
    let other = ServerObject::new(2, 300).accounts.remove(&0).unwrap();
    objects.1.accounts.insert(1, other);
    for (instance, address) in [(0, first_address), (1, second_address)] {
        let uri = format!("coap://{address}");
        let account = SecurityAccount::server(instance + 1, uri, Credentials::None);
        objects.0.accounts.insert(instance, account);
    }
    let opens = networks.each_ref().map(|network| Arc::new(network.open()));
    let connect = move |_: &Objects, instance: u16| {
        let address = [first_address, second_address][usize::from(instance)];
        let open = Arc::clone(&opens[usize::from(instance)]);
        let connector = UdpConnector::new(&address.to_string())?;
        Ok::<_, crate::InvalidServer>(often(connector).in_network(move |server| open(server)))
    };
    let parameters = Register::new("device", 300);
    let config = EndpointConfig::default();
    let (endpoint, driver) = Endpoint::new(connect, parameters, objects, config).unwrap();
    tokio::spawn(driver.run());
    endpoint.start().await.unwrap();
    let before = first.registered().await;
    second.registered().await;

    networks[1].set(&[AWAY]);
    assert_eq!(ip(&second.registered().await), AWAY);
    networks[0].is_asked(2).await;
    assert_eq!(first.device().await.id, before.id);
    assert!(first.events.try_recv().is_err());
}

#[tokio::test]
async fn a_bootstrap_that_is_under_way_asks_again_from_the_new_address() {
    let network = Network::new();
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let connector = network.connector(server.local_addr().unwrap());
    let bootstrap = Bootstrap::new(connector, BootstrapRequest::new("device")).unwrap();
    let uri = "coap://127.0.0.1";
    let account = SecurityAccount::bootstrap(uri, Credentials::None);
    let mut objects = (Security::new(account), ServerObject::default());
    let mut events = bootstrap.events();
    tokio::spawn(async move { bootstrap.run(&mut objects).await.map(drop) });
    let mut buffer = [0; 1024];
    let (_, from) = soon(server.recv_from(&mut buffer)).await.unwrap();
    assert_eq!(from.ip(), HOME);
    network.set(&[AWAY]);
    tokio::select! {
        () = asked_from_away(&server) => {}
        () = bootstrap_failed(&mut events) => panic!("the attempt has failed"),
    }
}

#[tokio::test]
async fn a_connection_has_the_address_that_the_system_picks() {
    // Without an address of the test: what the system says of a connection has to stay the same.
    let (_server, address) = udp_server().await;
    let connector = UdpConnector::new(&address.to_string()).unwrap();
    let mut connection = connector.connect(ProtocolVersion::V1_1).await.unwrap();
    tokio::time::pause();
    for _ in 0..3 {
        tokio::time::advance(Duration::from_secs(60)).await;
        connection.send(b"").await.unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn a_connection_checks_as_often_as_it_is_told_and_at_most_once_a_second() {
    let (_server, address) = udp_server().await;
    let new = || UdpConnector::new(&address.to_string()).unwrap();
    let every = |seconds| new().check_address(Some(Duration::from_secs(seconds)));
    for (connector, expected) in [
        (new(), 2),
        (every(10), 6),
        (every(0), 60),
        (every(u64::MAX), 0),
        (new().check_address(None), 0),
    ] {
        let mut network = Network::new();
        let connector = connector.in_network(network.open());
        let mut connection = connector.connect(ProtocolVersion::V1_1).await.unwrap();
        network.asked.recv().await.unwrap();
        let minute = Duration::from_millis(60_500);
        let received = tokio::time::timeout(minute, connection.receive(&mut [0; 16])).await;
        assert!(received.is_err());
        assert_eq!(network.asked.len(), expected, "{connector:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn many_datagrams_in_a_row_have_one_check() {
    let (_server, address) = udp_server().await;
    let network = Network::new();
    let mut connection = network
        .connector(address)
        .connect(ProtocolVersion::V1_1)
        .await
        .unwrap();
    for asked in 1..4 {
        for _ in 0..5 {
            connection.send(b"").await.unwrap();
            assert_eq!(network.asked.len(), asked);
        }
        tokio::time::advance(Duration::from_secs(1)).await;
    }
}

/// What comes of a connection.
#[derive(Clone, Copy)]
enum Fate {
    /// It cannot be made.
    None,
    /// It ends with this error once something was sent.
    Ends(io::ErrorKind),
    /// Nobody answers.
    Silent,
}

/// Has a connection for each of these fates, and then for the last one again.
struct Scripted {
    fates: Vec<Fate>,
    connected: Arc<AtomicU32>,
}

struct ScriptedConnection {
    fate: Fate,
    has_sent: bool,
}

impl Connector for Scripted {
    type Connection = ScriptedConnection;

    async fn connect(&self, _: ProtocolVersion) -> io::Result<ScriptedConnection> {
        let number = self.connected.fetch_add(1, Ordering::Relaxed);
        assert!(number < 100, "it tries again without a pause");
        let number = usize::try_from(number).unwrap();
        let fate = *self.fates.get(number).or(self.fates.last()).unwrap();
        match fate {
            // As some systems say when there is no address to connect from.
            Fate::None => Err(io::ErrorKind::AddrNotAvailable.into()),
            _ => Ok(ScriptedConnection {
                fate,
                has_sent: false,
            }),
        }
    }
}

impl Connection for ScriptedConnection {
    async fn receive(&mut self, _: &mut [u8]) -> io::Result<usize> {
        match self.fate {
            Fate::Ends(kind) if self.has_sent => Err(kind.into()),
            _ => std::future::pending().await,
        }
    }

    async fn send(&mut self, _: &[u8]) -> io::Result<()> {
        self.has_sent = true;
        Ok(())
    }
}

/// An endpoint with one server that has started, and how many connections there were.
async fn scripted_endpoint(
    fates: &[Fate],
) -> (
    Endpoint<(Security, ServerObject, Device)>,
    Receiver<EndpointEvent>,
    Arc<AtomicU32>,
) {
    let account = SecurityAccount::server(1, "coap://192.0.2.1", Credentials::None);
    let mut objects = (
        Security::default(),
        ServerObject::new(1, 300),
        Device::default(),
    );
    objects.0.accounts.insert(0, account);
    let connected = Arc::new(AtomicU32::new(0));
    let (fates, counter) = (fates.to_vec(), Arc::clone(&connected));
    let connect = move |_: &(Security, ServerObject, Device), _| {
        io::Result::Ok(Scripted {
            fates: fates.clone(),
            connected: Arc::clone(&counter),
        })
    };
    let parameters = Register::new("device", 300);
    let config = EndpointConfig::default();
    let (endpoint, driver) = Endpoint::new(connect, parameters, objects, config).unwrap();
    let events = endpoint.events().unwrap();
    tokio::spawn(driver.run());
    endpoint.start().await.unwrap();
    (endpoint, events, connected)
}

/// How many connections there were when a Register has failed for the first time.
async fn connections_of_an_endpoint(fates: &[Fate]) -> u32 {
    let (_endpoint, mut events, connected) = scripted_endpoint(fates).await;
    while !matches!(
        events.recv().await.unwrap(),
        EndpointEvent::Endpoint(EndpointSaid::Server {
            event: Said::RegisterFailed { .. },
            ..
        })
    ) {}
    connected.load(Ordering::Relaxed)
}

async fn connections_of_a_client(fates: &[Fate]) -> u32 {
    let connected = Arc::new(AtomicU32::new(0));
    let connector = Scripted {
        fates: fates.to_vec(),
        connected: Arc::clone(&connected),
    };
    let (_client, mut events) = start(connector).await;
    while !matches!(
        events.recv().await.unwrap(),
        ClientEvent::Client(Said::RegisterFailed { .. })
    ) {}
    connected.load(Ordering::Relaxed)
}

#[tokio::test(start_paused = true)]
async fn a_move_is_no_failed_attempt_to_register() {
    let moves = Fate::Ends(NEW_ADDRESS);
    for fates in [
        &[moves, Fate::Silent][..],
        &[moves, moves, Fate::Silent],
        // A second move, before there is a new connection.
        &[moves, Fate::None, Fate::Silent],
    ] {
        // It has failed only once the last one was silent.
        let expected = u32::try_from(fates.len()).unwrap();
        assert_eq!(connections_of_a_client(fates).await, expected);
        assert_eq!(connections_of_an_endpoint(fates).await, expected);
    }
    // Any other end is one.
    let ends = [Fate::Ends(io::ErrorKind::ConnectionAborted), Fate::Silent];
    assert_eq!(connections_of_a_client(&ends).await, 1);
    assert_eq!(connections_of_an_endpoint(&ends).await, 1);
}

/// How long it takes from the start until a connection ends with this error.
async fn until_ended(events: &mut Receiver<EndpointEvent>, kind: io::ErrorKind) -> Duration {
    let started = tokio::time::Instant::now();
    loop {
        let event = events.recv().await.unwrap();
        if matches!(event, EndpointEvent::Disconnected { error, .. } if error.kind() == kind) {
            return started.elapsed();
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_device_that_moved_and_cannot_connect_for_long_does_not_wait_for_its_last_request() {
    // The last says when a Register was sent over it.
    let mut fates = vec![Fate::Ends(NEW_ADDRESS)];
    fates.extend([Fate::None; 5]);
    fates.push(Fate::Ends(io::ErrorKind::ConnectionAborted));
    let (_endpoint, mut events, connected) = scripted_endpoint(&fates).await;
    let after = until_ended(&mut events, io::ErrorKind::ConnectionAborted).await;
    assert_eq!(connected.load(Ordering::Relaxed), 7);
    // The attempt fails after at most 93 seconds, and the next is a minute later.
    assert!(after < Duration::from_secs(93 + 61), "{after:?}");
}

#[tokio::test(start_paused = true)]
async fn a_move_that_the_application_tells_of_between_two_attempts_counts() {
    for (says_so, expected) in [(true, 93 + 60), (false, 247)] {
        let fates = [
            Fate::Silent,
            // It says when the next Register was sent.
            Fate::Ends(io::ErrorKind::ConnectionAborted),
        ];
        let started = tokio::time::Instant::now();
        let (endpoint, mut events, _) = scripted_endpoint(&fates).await;
        while !matches!(
            events.recv().await.unwrap(),
            EndpointEvent::Endpoint(EndpointSaid::Server {
                event: Said::RegisterFailed { .. },
                ..
            })
        ) {}
        if says_so {
            endpoint.reconnect().await.unwrap();
        }
        until_ended(&mut events, io::ErrorKind::ConnectionAborted).await;
        let after = started.elapsed().as_secs();
        // The first attempt takes at most 93 seconds.
        let is_right = match says_so {
            true => after <= expected,
            false => after == expected,
        };
        assert!(is_right, "{after}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_move_that_the_application_tells_of_has_a_connection_made_that_failed() {
    let fates = [
        Fate::Ends(NEW_ADDRESS),
        Fate::None,
        // It says when the Register was sent.
        Fate::Ends(io::ErrorKind::ConnectionAborted),
    ];
    let (endpoint, mut events, _) = scripted_endpoint(&fates).await;
    until_ended(&mut events, io::ErrorKind::AddrNotAvailable).await;
    endpoint.reconnect().await.unwrap();
    // And not only when the Register is due again.
    let after = until_ended(&mut events, io::ErrorKind::ConnectionAborted).await;
    assert!(after < Duration::from_secs(1), "{after:?}");
}

#[tokio::test(start_paused = true)]
async fn a_connection_that_cannot_be_made_is_tried_again_with_pauses_whatever_the_error() {
    // The Register, and its four retransmissions.
    assert_eq!(connections_of_a_client(&[Fate::None]).await, 5);
    assert_eq!(connections_of_an_endpoint(&[Fate::None]).await, 5);
}

#[tokio::test(start_paused = true)]
async fn a_bootstrap_fails_when_its_connection_ends_and_not_when_the_device_moves() {
    let moves = Fate::Ends(NEW_ADDRESS);
    let ends = Fate::Ends(io::ErrorKind::ConnectionAborted);
    for (fates, expected) in [
        (&[moves, Fate::Silent][..], 2),
        // The bootstrap server may have begun on the first one, which cannot go on.
        (&[moves, Fate::None, Fate::Silent], 2),
        (&[ends, Fate::Silent], 1),
        (&[Fate::None], 5),
    ] {
        let connected = Arc::new(AtomicU32::new(0));
        let connector = Scripted {
            fates: fates.to_vec(),
            connected: Arc::clone(&connected),
        };
        let bootstrap = Bootstrap::new(connector, BootstrapRequest::new("device")).unwrap();
        let account = SecurityAccount::bootstrap("coap://192.0.2.1", Credentials::None);
        let mut objects = (Security::new(account), ServerObject::default());
        let mut events = bootstrap.events();
        tokio::spawn(async move { bootstrap.run(&mut objects).await.map(drop) });
        bootstrap_failed(&mut events).await;
        assert_eq!(connected.load(Ordering::Relaxed), expected);
    }
}

/// A server that never answers, and a name that stands for it first and then for the other one.
async fn silent_before(address: SocketAddr) -> (UdpSocket, [SocketAddr; 2]) {
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addresses = [silent.local_addr().unwrap(), address];
    (silent, addresses)
}

fn named(addresses: &[SocketAddr]) -> UdpConnector {
    let connector = UdpConnector::new("lwm2m.example.com:5683").unwrap();
    connector.resolved_to(addresses)
}

#[tokio::test]
async fn each_address_of_a_name_has_its_turn_and_the_one_that_answers_is_kept() {
    let mut sockets = Vec::new();
    for _ in 0..3 {
        sockets.push(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    }
    let addresses: Vec<_> = (sockets.iter().map(|it| it.local_addr().unwrap())).collect();
    let mut buffer = [0; 16];
    let mut earlier = named(&addresses);
    // Nobody answers in the first round, and the second in the other.
    for (turn, answers) in [
        (0, false),
        (1, false),
        (2, false),
        (0, false),
        (1, true),
        (1, true),
    ]
    .into_iter()
    // Silent now. So the one comes that was not tried since, and then it begins anew.
    .chain([(1, false), (2, false), (1, false), (0, false)])
    {
        // As an endpoint does.
        let mut connector = named(&addresses);
        connector.go_on_from(&earlier);
        let mut connection = connector.connect(ProtocolVersion::V1_1).await.unwrap();
        connection.send(b"ping").await.unwrap();
        let (_, device) = soon(sockets[turn].recv_from(&mut buffer)).await.unwrap();
        if answers {
            sockets[turn].send_to(b"pong", device).await.unwrap();
            soon(connection.receive(&mut buffer)).await.unwrap();
        }
        earlier = connector;
    }
    // Another server at the same addresses begins with the first.
    let other = UdpConnector::new("other.example.com:5683").unwrap();
    let mut other = other.resolved_to(&addresses);
    other.go_on_from(&earlier);
    let mut connection = other.connect(ProtocolVersion::V1_1).await.unwrap();
    connection.send(b"ping").await.unwrap();
    soon(sockets[0].recv_from(&mut buffer)).await.unwrap();
}

/// An endpoint makes a connector for each connection.
#[tokio::test]
async fn an_endpoint_goes_on_to_the_next_address_when_the_first_does_not_answer() {
    let bootstrap = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (mut server, address) = udp_server().await;
    let (_silent, of_server) = silent_before(address).await;
    let (_other, of_bootstrap) = silent_before(bootstrap.local_addr().unwrap()).await;

    let mut config = EndpointConfig::default();
    for exchange in [
        &mut config.client.transfers.exchange,
        &mut config.bootstrap.transfers.exchange,
    ] {
        exchange.ack_timeout = Duration::from_millis(50);
        exchange.max_retransmit = 1;
        exchange.free_slot_early = true;
    }
    config.client.retry.timer = Duration::from_millis(50);
    config.bootstrap.retry.timer = Duration::from_millis(50);
    let start = async |account: SecurityAccount, addresses: [SocketAddr; 2]| {
        let mut objects = (
            Security::default(),
            ServerObject::default(),
            Device::default(),
        );
        if account.short_server_id.is_some() {
            objects.1 = ServerObject::new(1, 300);
        }
        objects.0.accounts.insert(0, account);
        let connect = move |objects: &(Security, ServerObject, Device), instance| {
            let connector = AccountConnector::new(&objects.0.accounts[&instance]);
            connector.map(|connector| connector.resolved_to(&addresses))
        };
        let parameters = Register::new("device", 300);
        let (endpoint, driver) =
            Endpoint::new(connect, parameters, objects, config.clone()).unwrap();
        tokio::spawn(driver.run());
        endpoint.start().await.unwrap();
        endpoint
    };

    let uri = "coap://lwm2m.example.com";
    let account = SecurityAccount::server(1, uri, Credentials::None);
    let _registers = start(account, of_server).await;
    server.registered().await;

    let account = SecurityAccount::bootstrap(uri, Credentials::None);
    let _bootstraps = start(account, of_bootstrap).await;
    // The Bootstrap-Request.
    let mut buffer = [0; 1024];
    soon(bootstrap.recv_from(&mut buffer)).await.unwrap();
}

/// Anyone can send a datagram that is no handshake.
#[cfg(feature = "dtls")]
#[tokio::test]
async fn a_dtls_handshake_that_is_not_done_has_the_next_go_to_another_address() {
    use crate::{DtlsConnector, DtlsServer, PreSharedKey};

    let key = PreSharedKey::new([7; 16]).unwrap();
    let known = key.clone();
    let transport = DtlsServer::bind("127.0.0.1:0", move |_: &[u8]| Some(known.clone())).await;
    let mut transport = transport.unwrap();
    let (silent, addresses) = silent_before(transport.local_addr().unwrap()).await;
    tokio::spawn(async move { while transport.receive(&mut [0; 2048]).await.is_ok() {} });
    let connector = || {
        let host = "lwm2m.example.com:5684";
        let mut connector = DtlsConnector::new(host, "device", key.clone()).unwrap();
        connector.udp = connector.udp.resolved_to(&addresses);
        connector
    };

    let mut buffer = [0; 2048];
    let first = connector();
    tokio::select! {
        result = first.connect(ProtocolVersion::V1_1) => panic!("{result:?}"),
        () = async {
            let (_, device) = silent.recv_from(&mut buffer).await.unwrap();
            silent.send_to(b"no handshake", device).await.unwrap();
            // It was sent again, so the device has had the other.
            silent.recv_from(&mut buffer).await.unwrap();
        } => {}
    }
    let mut earlier = first;
    // The one that has answered is kept.
    for _ in 0..2 {
        let mut next = connector();
        next.go_on_from(&earlier);
        soon(next.connect(ProtocolVersion::V1_1)).await.unwrap();
        earlier = next;
    }
}
