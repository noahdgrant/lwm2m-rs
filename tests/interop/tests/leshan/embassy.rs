//! The client for microcontrollers with DTLS, on a network stack of its own, with Leshan and with
//! our server. Datagrams are lost, repeated and late on the way.

use std::{
    cell::Cell,
    collections::{HashMap, hash_map::Entry},
    future::ready,
    net::Ipv4Addr,
    rc::Rc,
    sync::Mutex,
    time::Duration,
};

use embassy_net::{
    ConfigV4, Ipv4Cidr, Runner, Stack, StackResources, StaticConfigV4,
    udp::{PacketMetadata, UdpMetadata, UdpSocket},
};
use embassy_net_driver_channel::{
    self as channel, Device as Interface, RxRunner, TxRunner,
    driver::{HardwareAddress, LinkState},
};
use embassy_time::MockDriver;
use lwm2m_client::{
    Event as Said,
    objects::{Credentials, Device, Security, SecurityAccount, Server as ServerObject},
};
use lwm2m_core::{
    bootstrap::BootstrapRequest,
    data::{Node, Value},
    path::Path,
    registration::Register,
};
use lwm2m_embassy::{
    Buffers, Client, DtlsKeys, Endpoint, EndpointBuffers, PreSharedKey, RawKeyPair, RawPublicKey,
    RawPublicKeys, Remote, default_client_config, default_endpoint_config, dtls_server,
};
use lwm2m_interop::{ClientCredentials, LeshanBootstrapServer, LeshanServer, Network, file, soon};
use lwm2m_server::{
    Config, Event,
    bootstrap::{Account, Configuration},
};
use lwm2m_tokio::{BootstrapServer, DtlsIdentity, DtlsServer, PreSharedKey as ServersKey, Server};
use serde_json::json;
use tokio::task::{LocalSet, spawn_local};

use crate::keys;

const NAME: &str = "my-device";
const KEY: [u8; 16] = [0xAB; 16];
const BOOTSTRAP_KEY: [u8; 16] = [0xCD; 16];
const PORT: u16 = 5684;
const BOOTSTRAP_PORT: u16 = LeshanBootstrapServer::SECURE_PORT;
const MANUFACTURER: Path = Path::Resource(3, 0, 0);
const LIFETIME: Path = Path::Resource(1, 0, 1);

/// Of the device's network. What is sent to it goes to the same port of 127.0.0.1.
const GATEWAY: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
const DEVICE: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
const MTU: usize = 1514;

type Random = fn(&mut [u8]);

/// Each number once, which is enough for a test.
fn random(bytes: &mut [u8]) {
    thread_local!(static NEXT: Cell<u64> = const { Cell::new(0x9E37_79B9_7F4A_7C15) });
    for byte in bytes {
        let next = NEXT.get().wrapping_mul(0x5851_F42D_4C95_7F2D) + 1;
        NEXT.set(next);
        *byte = next.to_be_bytes()[0];
    }
}

/// The time of `embassy-time` is that of the computer, for all tests at once.
async fn keep_time() {
    static UNTIL: Mutex<Option<std::time::Instant>> = Mutex::new(None);
    loop {
        {
            let mut until = UNTIL.lock().unwrap();
            let now = std::time::Instant::now();
            let passed = now - until.replace(now).unwrap_or(now);
            let passed = u64::try_from(passed.as_micros()).unwrap();
            MockDriver::get().advance(embassy_time::Duration::from_micros(passed));
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

fn address(address: Ipv4Addr) -> StaticConfigV4 {
    StaticConfigV4 {
        address: Ipv4Cidr::new(address, 24),
        gateway: None,
        dns_servers: Default::default(),
    }
}

/// A network stack that lives as long as the process.
fn stack(
    own: Ipv4Addr,
) -> (
    RxRunner<'static, MTU>,
    TxRunner<'static, MTU>,
    Stack<'static>,
) {
    let state = Box::leak(Box::new(channel::State::<MTU, 8, 8>::new()));
    let hardware = HardwareAddress::Ethernet([2, 0, 0, 0, 0, own.octets()[3]]);
    let (cable, driver) = channel::new(state, hardware);
    let config = embassy_net::Config::ipv4_static(address(own));
    let resources = Box::leak(Box::new(StackResources::<8>::new()));
    let (stack, runner) = embassy_net::new(driver, config, resources, 1);
    spawn_local(run_stack(runner));
    let (link, receive, send) = cable.split();
    link.set_link_state(LinkState::Up);
    (receive, send, stack)
}

async fn run_stack(mut runner: Runner<'static, Interface<'static, MTU>>) {
    runner.run().await;
}

async fn carry(mut from: TxRunner<'static, MTU>, mut to: RxRunner<'static, MTU>) {
    loop {
        let frame = from.tx_buf().await;
        // A frame that the other end has no room for is lost.
        if let Some(buffer) = to.try_rx_buf() {
            let length = frame.len();
            buffer[..length].copy_from_slice(frame);
            to.rx_done(length);
        }
        from.tx_done();
    }
}

/// Which datagrams do not get through as they should. Of 9, there or back, one is lost, is there
/// twice, or is late, which is after the next one that goes the same way. So what is sent again
/// arrives, and its answer does.
#[derive(Default)]
struct BadLink {
    count: usize,
    held: [Option<Vec<u8>>; 2],
}

impl BadLink {
    fn pass(&mut self, is_back: bool, datagram: &[u8]) -> Vec<Vec<u8>> {
        self.count += 1;
        let datagram = datagram.to_vec();
        let held = &mut self.held[usize::from(is_back)];
        let mut arrive = match self.count % 27 {
            2 => vec![],
            11 => vec![datagram.clone(), datagram],
            20 => return Vec::from_iter(held.replace(datagram)),
            _ => vec![datagram],
        };
        arrive.extend(held.take());
        arrive
    }
}

/// Carries the datagrams for a port of the gateway to that of 127.0.0.1, and back.
async fn relay(stack: Stack<'static>, port: u16) {
    let (mut rx, mut tx) = ([0; 8192], [0; 8192]);
    let (mut rx_meta, mut tx_meta) = ([PacketMetadata::EMPTY; 8], [PacketMetadata::EMPTY; 8]);
    let mut socket = UdpSocket::new(stack, &mut rx_meta, &mut rx, &mut tx_meta, &mut tx);
    socket.bind(port).unwrap();
    let mut ways = HashMap::new();
    let (back, mut answers) = tokio::sync::mpsc::unbounded_channel::<(UdpMetadata, Vec<u8>)>();
    let (mut link, mut buffer) = (BadLink::default(), [0; 2048]);
    loop {
        tokio::select! {
            received = socket.recv_from(&mut buffer) => {
                let (length, from) = received.unwrap();
                if let Entry::Vacant(entry) = ways.entry(from.endpoint) {
                    let way = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
                    way.connect(("127.0.0.1", port)).await.unwrap();
                    let way = Rc::new(way);
                    let (listens, back) = (Rc::clone(&way), back.clone());
                    spawn_local(async move {
                        let mut buffer = [0; 2048];
                        loop {
                            let Ok(length) = listens.recv(&mut buffer).await else { continue };
                            let _ = back.send((from, buffer[..length].to_vec()));
                        }
                    });
                    entry.insert(way);
                }
                for datagram in link.pass(false, &buffer[..length]) {
                    let _ = ways[&from.endpoint].send(&datagram).await;
                }
            }
            Some((to, datagram)) = answers.recv() => {
                for datagram in link.pass(true, &datagram) {
                    socket.send_to(&datagram, to.endpoint).await.unwrap();
                }
            }
        }
    }
}

/// The device's network stack. The gateway leads to these ports.
fn device(ports: &[u16]) -> Stack<'static> {
    spawn_local(keep_time());
    let (device_rx, device_tx, device) = stack(DEVICE);
    let (gateway_rx, gateway_tx, gateway) = stack(GATEWAY);
    spawn_local(carry(device_tx, gateway_rx));
    spawn_local(carry(gateway_tx, device_rx));
    for port in ports {
        spawn_local(relay(gateway, *port));
    }
    device
}

type Registered = Rc<Client<(ServerObject, Device), Random>>;

fn client(stack: Stack<'static>) -> Registered {
    let key = PreSharedKey::new(NAME, KEY).unwrap();
    client_with(stack, key.with_server_name("lwm2m.example.com").unwrap())
}

fn client_with(stack: Stack<'static>, keys: impl Into<DtlsKeys>) -> Registered {
    let server = Remote::secure((GATEWAY, PORT), keys);
    let mut device = Device::default();
    device.manufacturer = Some("ACME".into());
    let objects = (ServerObject::new(1, 300), device);
    let parameters = Register::new(NAME, 300);
    let config = default_client_config();
    let client: Registered =
        Rc::new(Client::new(parameters, objects, config, random as Random).unwrap());
    client.register();
    let runs = Rc::clone(&client);
    spawn_local(async move {
        let mut buffers = Buffers::<1280>::new();
        runs.run(stack, server, &mut buffers).await
    });
    client
}

async fn until(client: &Registered, expected: Said) {
    soon("an event of our client", async {
        while client.next_event().await != expected {}
    })
    .await;
}

async fn allow(leshan: &LeshanServer) {
    let credentials = ClientCredentials::PreSharedKey(&KEY);
    leshan.set_credentials(NAME, &credentials).await;
}

#[tokio::test]
async fn our_client_for_microcontrollers_talks_with_leshan_over_dtls() {
    let network = Network::new();
    let mut leshan = LeshanServer::start(&network).await;
    allow(&leshan).await;
    let test = async {
        let stack = device(&[PORT]);
        let client = client(stack);
        let first = leshan.event("REGISTRATION", NAME).await["registrationId"].clone();
        until(&client, Said::Registered).await;

        for _ in 0..10 {
            // Its answer may only come after a retransmission or two.
            let path = format!("/api/clients/{NAME}/3/0/0?timeout=50");
            let (status, read) = leshan.request("GET", &path, None).await;
            assert_eq!(status, 200);
            assert_eq!(read["content"]["value"], "ACME");
        }
        let path = format!("/api/clients/{NAME}/1/0/1?timeout=50");
        let body = json!({"id": 1, "kind": "singleResource", "value": "200", "type": "integer"});
        let (status, _) = leshan.request("PUT", &path, Some(&body)).await;
        assert_eq!(status, 200);
        until(&client, Said::Written(LIFETIME)).await;
        client.with_objects(|(server, _)| assert_eq!(server.accounts[&0].lifetime, 200));

        // From another address, and so in another session.
        let other = address(Ipv4Addr::new(10, 0, 0, 77));
        stack.set_config_v4(ConfigV4::Static(other));
        until(&client, Said::Registered).await;
        let second = leshan.event("REGISTRATION", NAME).await["registrationId"].clone();
        assert_ne!(first, second);

        client.deregister();
        leshan.event("DEREGISTRATION", NAME).await;
        until(&client, Said::Deregistered).await;
    };
    LocalSet::new().run_until(test).await;
}

type Objects = (Security, ServerObject, Device);

/// A device that only knows its bootstrap server.
fn endpoint(stack: Stack<'static>, credentials: Credentials) -> Rc<Endpoint<Objects, Random, 2>> {
    let uri = format!("coaps://{GATEWAY}:{BOOTSTRAP_PORT}");
    let account = SecurityAccount::bootstrap(uri, credentials);
    let mut device = Device::default();
    device.manufacturer = Some("ACME".into());
    let objects = (Security::new(account), ServerObject::default(), device);
    let parameters = Register::new(NAME, 300);
    let config = default_endpoint_config();
    let endpoint = Endpoint::new(parameters, objects, config, random as Random);
    let endpoint = Rc::new(endpoint.unwrap());
    endpoint.start().unwrap();
    let runs = Rc::clone(&endpoint);
    spawn_local(async move {
        let mut buffers = EndpointBuffers::<2>::new();
        let address = |objects: &Objects, instance| {
            let (host, port, keys) = dtls_server(objects.0.accounts.get(&instance)?)?;
            let host: Ipv4Addr = host.parse().ok()?;
            Some(Remote::secure((host, port), keys))
        };
        let store = |_: &_, _: &_, _| ready(Ok::<_, ()>(()));
        runs.run(stack, &mut buffers, address, store).await
    });
    endpoint
}

fn credentials(key: [u8; 16]) -> Credentials {
    Credentials::PreSharedKey {
        identity: NAME.into(),
        key: key.into(),
    }
}

#[tokio::test]
async fn our_endpoint_for_microcontrollers_gets_its_key_from_leshan() {
    let network = Network::new();
    let mut provisioning = LeshanBootstrapServer::start(&network).await;
    let mut leshan = LeshanServer::start(&network).await;
    allow(&leshan).await;
    let known = ClientCredentials::PreSharedKey(&BOOTSTRAP_KEY);
    provisioning.set_credentials(NAME, &known).await;
    let given = json!({
        "toDelete": ["/0", "/1"],
        "autoIdForSecurityObject": true,
        "servers": {
            "0": {"shortId": 123, "lifetime": 600, "notifIfDisabled": true, "binding": "U"},
        },
        "security": {
            "1": {
                "uri": format!("coaps://{GATEWAY}:{PORT}"),
                "bootstrapServer": false,
                "serverId": 123,
                "securityMode": "PSK",
                "publicKeyOrId": NAME.as_bytes(),
                "serverPublicKey": [],
                "secretKey": KEY,
                "sni": "lwm2m.example.com",
            },
        },
    });
    provisioning.configure(NAME, &given).await;
    let test = async {
        let endpoint = endpoint(device(&[PORT, BOOTSTRAP_PORT]), credentials(BOOTSTRAP_KEY));
        provisioning.session_event("finished", NAME).await;
        leshan.event("REGISTRATION", NAME).await;
        let path = format!("/api/clients/{NAME}/3/0/0?timeout=50");
        let (status, read) = leshan.request("GET", &path, None).await;
        assert_eq!((status, &read["content"]["value"]), (200, &json!("ACME")));
        assert!(endpoint.is_registered(123));
        assert_eq!(endpoint.dtls_failure(None), None);
    };
    LocalSet::new().run_until(test).await;
}

#[tokio::test]
async fn our_client_for_microcontrollers_talks_with_leshan_with_raw_public_keys() {
    let network = Network::new();
    let mut leshan = LeshanServer::start(&network).await;
    let public = keys::DEVICE.public();
    let credentials = ClientCredentials::RawPublicKey(&public);
    leshan.set_credentials(NAME, &credentials).await;
    let own = RawPublicKey::new(public.as_slice()).unwrap();
    let own = RawKeyPair::new(own, keys::DEVICE.private()).unwrap();
    let leshans = RawPublicKey::new(leshan.public_key().await).unwrap();
    let keys = RawPublicKeys::new(own, leshans);
    let test = async {
        let stack = device(&[PORT]);
        let client = client_with(stack, keys);
        leshan.event("REGISTRATION", NAME).await;
        until(&client, Said::Registered).await;
        let path = format!("/api/clients/{NAME}/3/0/0?timeout=50");
        let (status, read) = leshan.request("GET", &path, None).await;
        assert_eq!((status, &read["content"]["value"]), (200, &json!("ACME")));

        // From another address, and so in another session.
        let other = address(Ipv4Addr::new(10, 0, 0, 77));
        stack.set_config_v4(ConfigV4::Static(other));
        until(&client, Said::Registered).await;
        leshan.event("REGISTRATION", NAME).await;

        client.deregister();
        leshan.event("DEREGISTRATION", NAME).await;
        until(&client, Said::Deregistered).await;
    };
    LocalSet::new().run_until(test).await;
}

#[tokio::test]
async fn our_endpoint_for_microcontrollers_gets_raw_public_keys_from_leshan() {
    let network = Network::new();
    let (public, private) = (keys::SERVER.public(), keys::SERVER.private());
    let args = ["-rpubk", &file(&public), "-rprik", &file(&private)];
    let mut provisioning = LeshanBootstrapServer::start_with(&network, &args).await;
    let mut leshan = LeshanServer::start(&network).await;
    let (before, given) = (keys::DEVICE.public(), keys::OTHER.public());
    let known = ClientCredentials::RawPublicKey(&before);
    provisioning.set_credentials(NAME, &known).await;
    let known = ClientCredentials::RawPublicKey(&given);
    leshan.set_credentials(NAME, &known).await;
    let configured = json!({
        "toDelete": ["/0", "/1"],
        "autoIdForSecurityObject": true,
        "servers": {
            "0": {"shortId": 123, "lifetime": 600, "notifIfDisabled": true, "binding": "U"},
        },
        "security": {
            "1": {
                "uri": format!("coaps://{GATEWAY}:{PORT}"),
                "bootstrapServer": false,
                "serverId": 123,
                "securityMode": "RPK",
                "publicKeyOrId": given,
                "serverPublicKey": leshan.public_key().await,
                "secretKey": keys::OTHER.private(),
            },
        },
    });
    provisioning.configure(NAME, &configured).await;
    let credentials = Credentials::RawPublicKey {
        public_key: before.clone(),
        private_key: keys::DEVICE.private(),
        server_public_key: public,
    };
    let test = async {
        let endpoint = endpoint(device(&[PORT, BOOTSTRAP_PORT]), credentials);
        provisioning.session_event("finished", NAME).await;
        leshan.event("REGISTRATION", NAME).await;
        let path = format!("/api/clients/{NAME}/3/0/0?timeout=50");
        let (status, read) = leshan.request("GET", &path, None).await;
        assert_eq!((status, &read["content"]["value"]), (200, &json!("ACME")));
        assert!(endpoint.is_registered(123));
    };
    LocalSet::new().run_until(test).await;
}

async fn bind(port: u16, key: [u8; 16]) -> DtlsServer {
    let keys = move |identity: &[u8]| {
        let key = ServersKey::new(key).ok();
        key.filter(|_| identity == NAME.as_bytes())
    };
    DtlsServer::bind(("127.0.0.1", port), keys).await.unwrap()
}

#[tokio::test]
async fn our_client_for_microcontrollers_talks_with_our_server_over_dtls() {
    let _network = Network::new();
    let (server, driver) = Server::new(bind(PORT, KEY).await, Config::default());
    let mut events = server.events().unwrap();
    tokio::spawn(driver.run());
    let test = async {
        let client = client(device(&[PORT]));
        let event = soon("an event of our server", events.recv()).await;
        let Event::Registered { id, .. } = event.unwrap() else {
            panic!("not registered");
        };
        let address = server.by_id(id).await.unwrap().unwrap().address;
        let identity = DtlsIdentity::PreSharedKey(NAME.as_bytes());
        assert_eq!(address.identity(), identity);
        for _ in 0..20 {
            let read = soon("the answer", server.read(NAME, MANUFACTURER)).await;
            let acme = Node::new(MANUFACTURER, Value::String("ACME".into()));
            assert_eq!(read.unwrap(), [acme]);
        }
        client.deregister();
        let event = soon("an event of our server", events.recv()).await;
        assert!(matches!(event.unwrap(), Event::Deregistered(_)));
        until(&client, Said::Deregistered).await;
    };
    LocalSet::new().run_until(test).await;
}

#[tokio::test]
async fn our_endpoint_for_microcontrollers_gets_its_key_from_our_server() {
    let _network = Network::new();
    let (server, driver) = Server::new(bind(PORT, KEY).await, Config::default());
    let mut events = server.events().unwrap();
    tokio::spawn(driver.run());
    let provider = |_: &_, _: &BootstrapRequest| {
        let uri = format!("coaps://{GATEWAY}:{PORT}");
        let account = Account::new(123, uri, credentials(KEY));
        Ok(Configuration::new().delete(Path::Root).server(&account))
    };
    let transport = bind(BOOTSTRAP_PORT, BOOTSTRAP_KEY).await;
    let provisioning = BootstrapServer::new(transport, Default::default(), provider);
    tokio::spawn(provisioning.run());
    let test = async {
        let endpoint = endpoint(device(&[PORT, BOOTSTRAP_PORT]), credentials(BOOTSTRAP_KEY));
        let event = soon("an event of our server", events.recv()).await;
        assert!(matches!(event.unwrap(), Event::Registered { .. }));
        let read = soon("the answer", server.read(NAME, MANUFACTURER)).await;
        assert!(read.is_ok());
        assert!(endpoint.is_registered(123));
    };
    LocalSet::new().run_until(test).await;
}
