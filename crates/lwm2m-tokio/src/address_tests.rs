//! What happens when the device gets another address, with sockets of this machine. The test says
//! which address the system picks, one of 127.0.0.0/8, so that nothing of the machine changes.

use std::{
    io,
    net::{Ipv4Addr, SocketAddr, UdpSocket as StdSocket},
    sync::{Arc, Mutex},
    time::Duration,
};

use lwm2m_client::{
    Event as Said,
    endpoint::Config as EndpointConfig,
    objects::{Credentials, Device, Security, SecurityAccount, Server as ServerObject},
};
use lwm2m_core::{bootstrap::BootstrapRequest, registration::Register};
use lwm2m_server::{Config, Event, Registration};
use tokio::{
    net::UdpSocket,
    sync::{
        broadcast::Receiver,
        mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel},
    },
};

use crate::{
    Bootstrap, Client, ClientEvent, Connection, Connector, Endpoint, Server, ServerTransport,
    UdpConnector, UdpPeer, UdpServer, transport::NEW_ADDRESS,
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
        let connector = UdpConnector::new(&server.to_string()).unwrap();
        connector.in_network(self.open())
    }

    /// Waits until a connection has asked for the address this many times from now on.
    async fn is_asked(&mut self, times: usize) {
        while self.asked.try_recv().is_ok() {}
        for _ in 0..times {
            self.asked.recv().await.unwrap();
        }
    }
}

struct TestServer<T: ServerTransport> {
    server: Server<T::Peer>,
    events: Receiver<Event<T::Peer>>,
}

impl<T: ServerTransport> TestServer<T> {
    fn new(transport: T) -> Self {
        let (server, driver) = Server::new(transport, Config::default());
        let events = server.events().unwrap();
        tokio::spawn(driver.run());
        Self { server, events }
    }

    /// Waits for the next Register, and gives the registration. Nothing else may come before.
    async fn registered(&mut self) -> Registration<T::Peer> {
        let event = self.events.recv().await.unwrap();
        assert!(matches!(event, Event::Registered { .. }), "{event:?}");
        self.device().await
    }

    async fn device(&self) -> Registration<T::Peer> {
        self.server.by_endpoint("device").await.unwrap().unwrap()
    }
}

async fn udp_server() -> (TestServer<UdpServer>, SocketAddr) {
    let transport = UdpServer::bind("127.0.0.1:0").await.unwrap();
    let address = transport.local_addr().unwrap();
    (TestServer::new(transport), address)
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

async fn until(events: &mut Receiver<ClientEvent>, wanted: Said) {
    loop {
        if matches!(events.recv().await.unwrap(), ClientEvent::Client(said) if said == wanted) {
            return;
        }
    }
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
    let event = events.recv().await.unwrap();
    assert!(
        matches!(&event, ClientEvent::Disconnected(error) if error.kind() == NEW_ADDRESS),
        "{event:?}"
    );
    until(&mut events, Said::Registered).await;
}

#[cfg(feature = "dtls")]
#[tokio::test]
async fn a_device_with_a_new_address_registers_again_in_a_new_session() {
    use crate::{DtlsConnector, DtlsServer, PreSharedKey};

    let key = PreSharedKey::new([7; 16]).unwrap();
    let known = key.clone();
    let transport = DtlsServer::bind("127.0.0.1:0", move |_: &[u8]| Some(known.clone())).await;
    let transport = transport.unwrap();
    let address = transport.local_addr().unwrap();
    let mut server = TestServer::new(transport);
    let network = Network::new();
    let mut connector = DtlsConnector::new(&address.to_string(), "device", key).unwrap();
    connector.udp = connector.udp.in_network(network.open());
    let (_client, _events) = start(connector).await;
    let before = server.registered().await;

    network.set(&[AWAY]);
    let after = server.registered().await;
    assert_ne!(after.id, before.id);
    // It is another one for each session.
    assert_ne!(after.address, before.address);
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
    client.update().await.unwrap();
    // The same registration, and nothing in between.
    let event = events.recv().await.unwrap();
    assert!(
        matches!(event, ClientEvent::Client(Said::Updated)),
        "{event:?}"
    );
    assert_eq!(server.device().await.id, before.id);

    network.set(&[]);
    network.is_asked(10).await;
    network.set(&[AWAY]);
    let event = server.events.recv().await.unwrap();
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

    network.set(&[AWAY, HOME]);
    network.is_asked(20).await;
    assert!(client.is_registered().await.unwrap());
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
    client.update().await.unwrap();
    assert_eq!(ip(&server.registered().await), AWAY);
}

#[tokio::test]
async fn a_register_that_is_under_way_is_sent_again_from_the_new_address() {
    let network = Network::new();
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut buffer = [0; 1024];
    let connector = network.connector(server.local_addr().unwrap());
    let (_client, _events) = start(connector).await;
    let (_, from) = server.recv_from(&mut buffer).await.unwrap();
    assert_eq!(from.ip(), HOME);
    network.set(&[AWAY]);
    // The Register may have been sent again from the first address meanwhile.
    while server.recv_from(&mut buffer).await.unwrap().1.ip() != AWAY {}
}

#[tokio::test]
async fn a_device_registers_again_only_with_the_server_that_it_has_another_address_for() {
    type Objects = (Security, ServerObject, Device);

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
        Ok::<_, crate::InvalidServer>(connector.in_network(move |server| open(server)))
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
    tokio::spawn(async move { bootstrap.run(&mut objects).await.map(drop) });
    let mut buffer = [0; 1024];
    let (_, from) = server.recv_from(&mut buffer).await.unwrap();
    assert_eq!(from.ip(), HOME);
    network.set(&[AWAY]);
    while server.recv_from(&mut buffer).await.unwrap().1.ip() != AWAY {}
}

#[tokio::test]
async fn a_connection_has_the_address_that_the_system_picks() {
    // Without an address of the test: what the system says of a connection has to stay the same.
    let (_server, address) = udp_server().await;
    let connector = UdpConnector::new(&address.to_string()).unwrap();
    let mut connection = connector.connect().await.unwrap();
    tokio::time::pause();
    for _ in 0..3 {
        tokio::time::advance(Duration::from_secs(60)).await;
        connection.send(b"").await.unwrap();
    }
}
