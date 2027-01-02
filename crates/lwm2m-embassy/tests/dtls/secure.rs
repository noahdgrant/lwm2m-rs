//! Servers behind DTLS on the server's network stack, and what happens to the datagrams on the way.

use std::{
    cell::{Cell, RefCell},
    collections::HashMap,
    iter,
    rc::Rc,
    sync::{Arc, Mutex},
    time::Duration,
};

#[cfg(feature = "raw-public-keys")]
use dtls::Credentials;
use dtls::{
    Config, Dtls, MaxFragmentLength, Output, PskResolver, Session, SessionStore,
    crypto::Dtls12CipherSuite,
};
use embassy_futures::select::{Either3, select3};
use embassy_net::{
    IpAddress, IpEndpoint,
    udp::{PacketMetadata, UdpSocket},
};
use embassy_sync::{blocking_mutex::raw::NoopRawMutex, signal::Signal};
use embassy_time::{Instant, Timer};
use lwm2m_embassy::instant;
use lwm2m_server::{
    AnyNameFromAnywhere,
    bootstrap::{self, BootstrapServer, Provider},
};

use crate::{
    common::{Random, TestServer, World, now},
    warnings,
};

/// A server without I/O.
pub trait Machine {
    fn receive(&mut self, from: IpEndpoint, datagram: &[u8]);
    fn poll_transmit(&mut self) -> Option<(IpEndpoint, Vec<u8>)>;
    fn handle_timeout(&mut self);
    fn poll_timeout(&self) -> Option<Duration>;
}

impl Machine for Rc<RefCell<TestServer>> {
    fn receive(&mut self, from: IpEndpoint, datagram: &[u8]) {
        self.borrow_mut().receive(from, datagram, now());
    }

    fn poll_transmit(&mut self) -> Option<(IpEndpoint, Vec<u8>)> {
        self.borrow_mut().poll_transmit(now())
    }

    fn handle_timeout(&mut self) {
        self.borrow_mut().handle_timeout(now());
    }

    fn poll_timeout(&self) -> Option<Duration> {
        self.borrow().poll_timeout()
    }
}

impl<P: Provider<IpEndpoint>> Machine
    for BootstrapServer<IpEndpoint, Random, P, AnyNameFromAnywhere>
{
    fn receive(&mut self, from: IpEndpoint, datagram: &[u8]) {
        self.receive(from, datagram, now());
    }

    fn poll_transmit(&mut self) -> Option<(IpEndpoint, Vec<u8>)> {
        self.poll_transmit(now())
    }

    fn handle_timeout(&mut self) {
        self.handle_timeout(now());
    }

    fn poll_timeout(&self) -> Option<Duration> {
        self.poll_timeout()
    }
}

/// What happens to a datagram.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fate {
    Arrives,
    Lost,
    Twice,
    /// It arrives after the next one.
    Late,
    /// It is sent to this address, and to the same port.
    To(IpAddress),
}

type Fates = Box<dyn Fn(usize) -> Fate>;
type Change = Box<dyn Fn(&[u8]) -> Vec<u8>>;

/// The way to the server, or back.
#[derive(Default)]
pub struct Way {
    /// How many datagrams there were.
    pub count: Cell<usize>,
    fate: RefCell<Option<Fates>>,
    change: RefCell<Option<Change>>,
    held: RefCell<Option<(IpEndpoint, Vec<u8>)>>,
    /// The devices, or the ports of one, in the order in which they came.
    pub peers: RefCell<Vec<IpEndpoint>>,
}

impl Way {
    /// `fate` gets how many datagrams were before.
    pub fn set(&self, fate: impl Fn(usize) -> Fate + 'static) {
        *self.fate.borrow_mut() = Some(Box::new(fate));
    }

    /// `change` gets each datagram, and what arrives is what it gives.
    pub fn with(&self, change: impl Fn(&[u8]) -> Vec<u8> + 'static) {
        *self.change.borrow_mut() = Some(Box::new(change));
    }

    /// Nothing goes in the clear in any test: all that passes has to be a record of DTLS 1.2, or of
    /// the 1.0 that a first message may say (RFC 6347, sections 4.1 and 4.2.1).
    fn pass(&self, peer: IpEndpoint, datagram: &[u8]) -> Vec<(IpEndpoint, Vec<u8>)> {
        let is_record = matches!(datagram, [20..=23, 254, 253 | 255, ..]);
        assert!(is_record, "in the clear: {datagram:?}");
        let mut peers = self.peers.borrow_mut();
        if !peers.contains(&peer) {
            peers.push(peer);
        }
        let index = self.count.replace(self.count.get() + 1);
        let fate = self.fate.borrow();
        let fate = fate.as_ref().map_or(Fate::Arrives, |fate| fate(index));
        let change = self.change.borrow();
        let changed = change.as_ref().map(|change| change(datagram));
        let datagram = (peer, changed.unwrap_or_else(|| datagram.to_vec()));
        let mut arrive = match fate {
            Fate::Arrives => vec![datagram],
            Fate::Twice => vec![datagram.clone(), datagram],
            Fate::Lost => vec![],
            Fate::To(address) => vec![((address, peer.port).into(), datagram.1)],
            Fate::Late => {
                let before = self.held.replace(Some(datagram));
                return Vec::from_iter(before);
            }
        };
        arrive.extend(self.held.take());
        arrive
    }
}

/// The keys by identity, and the identities that were asked for.
#[derive(Default)]
struct Keys {
    keys: HashMap<Vec<u8>, Vec<u8>>,
    asked: Mutex<Vec<Vec<u8>>>,
}

impl PskResolver for Keys {
    fn resolve(&self, identity: &[u8]) -> Option<Vec<u8>> {
        self.asked.lock().unwrap().push(identity.to_vec());
        self.keys.get(identity).cloned()
    }
}

/// What a server knows its devices by.
#[derive(Clone)]
enum Knows {
    Keys(Arc<Keys>),
    /// With the longest datagram of the server.
    #[cfg(feature = "raw-public-keys")]
    RawPublicKeys(Credentials, usize),
}

/// The sessions that a client can go on with, by their IDs.
#[derive(Default)]
struct Kept(Mutex<HashMap<Vec<u8>, Session>>);

impl SessionStore for Kept {
    fn insert(&self, session: Session) {
        let mut sessions = self.0.lock().unwrap();
        sessions.insert(session.id().to_vec(), session);
    }

    fn get(&self, id: &[u8]) -> Option<Session> {
        self.0.lock().unwrap().get(id).cloned()
    }

    fn remove(&self, id: &[u8]) {
        self.0.lock().unwrap().remove(id);
    }
}

/// Which orders the test gives.
pub enum Order {
    /// It forgets all sessions, as when it starts again.
    Forget,
    /// It ends all sessions, and says so.
    Close,
    /// It sends this as it is to all that it has sessions with.
    Forge(Vec<u8>),
    /// It sends a warning with this description, protected by each session.
    Warn(u8),
    /// It sends what it has to.
    Go,
}

/// A bootstrap server, and what it has said.
pub struct Heard<P: Provider<IpEndpoint>> {
    pub server: BootstrapServer<IpEndpoint, Random, P, AnyNameFromAnywhere>,
    pub events: Rc<RefCell<Vec<bootstrap::Event<IpEndpoint>>>>,
}

impl<P: Provider<IpEndpoint>> Machine for Heard<P> {
    fn receive(&mut self, from: IpEndpoint, datagram: &[u8]) {
        self.server.receive(from, datagram, now());
        let events = iter::from_fn(|| self.server.poll_event());
        self.events.borrow_mut().extend(events);
    }

    fn poll_transmit(&mut self) -> Option<(IpEndpoint, Vec<u8>)> {
        self.server.poll_transmit(now())
    }

    fn handle_timeout(&mut self) {
        self.server.handle_timeout(now());
        let events = iter::from_fn(|| self.server.poll_event());
        self.events.borrow_mut().extend(events);
    }

    fn poll_timeout(&self) -> Option<Duration> {
        self.server.poll_timeout()
    }
}

/// DTLS in front of a server.
#[derive(Clone)]
pub struct Front {
    pub to_server: Rc<Way>,
    pub to_device: Rc<Way>,
    pub order: Rc<Signal<NoopRawMutex, Order>>,
    /// The handshakes that were completed, and from where.
    pub connected: Rc<RefCell<Vec<IpEndpoint>>>,
    /// Which of them went on with an earlier session.
    pub resumed: Rc<RefCell<Vec<bool>>>,
    /// How much a record may carry in each of them, if the device has asked for less than is usual.
    pub records: Rc<RefCell<Vec<Option<MaxFragmentLength>>>>,
    /// The name that the device asked for in each of them.
    pub names: Rc<RefCell<Vec<Option<String>>>>,
    /// The sessions that the device has ended.
    pub closed: Rc<RefCell<Vec<IpEndpoint>>>,
    knows: Knows,
}

impl Front {
    pub fn start(
        world: &mut World,
        port: u16,
        identity: &str,
        key: &[u8],
        machine: impl Machine + 'static,
    ) -> Self {
        let keys = Keys {
            keys: HashMap::from([(identity.into(), key.to_vec())]),
            ..Keys::default()
        };
        Self::start_knowing(world, port, Knows::Keys(Arc::new(keys)), machine)
    }

    /// The same with raw public keys, and with datagrams that are no longer than this.
    #[cfg(feature = "raw-public-keys")]
    pub fn start_with(
        world: &mut World,
        port: u16,
        credentials: Credentials,
        longest: usize,
        machine: impl Machine + 'static,
    ) -> Self {
        let knows = Knows::RawPublicKeys(credentials, longest);
        Self::start_knowing(world, port, knows, machine)
    }

    fn start_knowing(
        world: &mut World,
        port: u16,
        knows: Knows,
        machine: impl Machine + 'static,
    ) -> Self {
        let front = Self {
            to_server: Rc::default(),
            to_device: Rc::default(),
            order: Rc::new(Signal::new()),
            connected: Rc::default(),
            resumed: Rc::default(),
            records: Rc::default(),
            names: Rc::default(),
            closed: Rc::default(),
            knows,
        };
        let (served, stack) = (front.clone(), world.server_stack);
        world.spawn(async move { served.serve(stack, port, machine).await });
        front
    }

    /// Whether each ClientHello from now on asks to go on with a session.
    pub fn asks(&self) -> Rc<RefCell<Vec<bool>>> {
        let asks = Rc::<RefCell<Vec<_>>>::default();
        let to = Rc::clone(&asks);
        self.to_server.with(move |datagram| {
            if random_of_new(datagram).is_some() {
                to.borrow_mut().push(!asked_by(datagram).is_empty());
            }
            datagram.to_vec()
        });
        asks
    }

    /// The identities that were asked for, each time.
    pub fn identities(&self) -> Vec<Vec<u8>> {
        match &self.knows {
            Knows::Keys(keys) => keys.asked.lock().unwrap().clone(),
            #[cfg(feature = "raw-public-keys")]
            Knows::RawPublicKeys(..) => Vec::new(),
        }
    }

    async fn serve(self, stack: embassy_net::Stack<'static>, port: u16, mut machine: impl Machine) {
        let (mut rx, mut tx) = ([0; 8192], [0; 8192]);
        let (mut rx_meta, mut tx_meta) = ([PacketMetadata::EMPTY; 8], [PacketMetadata::EMPTY; 8]);
        let mut socket = UdpSocket::new(stack, &mut rx_meta, &mut rx, &mut tx_meta, &mut tx);
        socket.bind(port).unwrap();
        let kept = Arc::<Kept>::default();
        let config = Config::builder()
            .session_store(Arc::clone(&kept) as Arc<dyn SessionStore>)
            .with_crypto_provider(warnings::provider());
        let config = match &self.knows {
            Knows::Keys(keys) => config
                .dtls12_cipher_suites(&[Dtls12CipherSuite::PSK_AES128_CCM_8])
                .with_psk_server(None, Arc::clone(keys) as Arc<dyn PskResolver>),
            #[cfg(feature = "raw-public-keys")]
            Knows::RawPublicKeys(_, longest) => config
                .dtls12_cipher_suites(&[Dtls12CipherSuite::ECDHE_ECDSA_AES128_CCM_8])
                .mtu(*longest),
        };
        let config = Arc::new(config.build().unwrap());
        let new_session = || match &self.knows {
            Knows::Keys(_) => Dtls::new_12_psk(Arc::clone(&config), at_now()),
            #[cfg(feature = "raw-public-keys")]
            Knows::RawPublicKeys(credentials, _) => {
                let (config, credentials) = (Arc::clone(&config), credentials.clone());
                Dtls::new_12_with_credentials(config, credentials, at_now()).unwrap()
            }
        };
        let mut sessions: HashMap<IpEndpoint, Dtls> = HashMap::new();
        let mut randoms: HashMap<IpEndpoint, Vec<u8>> = HashMap::new();
        let mut buffer = [0; 2048];
        loop {
            // The machine first, as what it says goes out through a session.
            while let Some((to, datagram)) = machine.poll_transmit() {
                if let Some(session) = sessions.get_mut(&to) {
                    let _ = session.send_application_data(&datagram);
                }
            }
            let mut timeout = machine.poll_timeout();
            let mut datagrams = Vec::new();
            let mut received = Vec::new();
            for (peer, session) in &mut sessions {
                let next = self.poll(*peer, session, &mut datagrams, &mut received);
                timeout = Some(timeout.map_or(next, |timeout| timeout.min(next)));
            }
            for (to, datagram) in datagrams {
                for (to, datagram) in self.to_device.pass(to, &datagram) {
                    socket.send_to(&datagram, to).await.unwrap();
                }
            }
            if !received.is_empty() {
                for (from, datagram) in received {
                    machine.receive(from, &datagram);
                }
                continue;
            }

            let timer = Timer::at(timeout.map_or(Instant::MAX, instant));
            match select3(socket.recv_from(&mut buffer), timer, self.order.wait()).await {
                Either3::First(received) => {
                    let (length, from) = received.unwrap();
                    let arrived = self.to_server.pass(from.endpoint, &buffer[..length]);
                    for (from, datagram) in arrived {
                        // Another handshake from the same port. Its random is another.
                        if let Some(random) = random_of_new(&datagram)
                            && randoms.insert(from, random.to_vec()).as_deref() != Some(random)
                        {
                            sessions.remove(&from);
                        }
                        let session = sessions.entry(from).or_insert_with(new_session);
                        let _ = session.handle_timeout(at_now());
                        let has_failed = session.handle_packet(&datagram).is_err();
                        // What it gives before the next datagram, or the alert that says why it failed.
                        let (mut datagrams, mut received) = (Vec::new(), Vec::new());
                        self.poll(from, session, &mut datagrams, &mut received);
                        if has_failed {
                            sessions.remove(&from);
                        }
                        for (to, datagram) in datagrams {
                            for (to, datagram) in self.to_device.pass(to, &datagram) {
                                socket.send_to(&datagram, to).await.unwrap();
                            }
                        }
                        for (from, datagram) in received {
                            machine.receive(from, &datagram);
                        }
                    }
                }
                Either3::Second(()) => {
                    let mut datagrams = Vec::new();
                    sessions.retain(|peer, session| {
                        let goes_on = session.handle_timeout(at_now()).is_ok();
                        if !goes_on {
                            self.poll(*peer, session, &mut datagrams, &mut Vec::new());
                        }
                        goes_on
                    });
                    for (to, datagram) in datagrams {
                        for (to, datagram) in self.to_device.pass(to, &datagram) {
                            socket.send_to(&datagram, to).await.unwrap();
                        }
                    }
                }
                Either3::Third(Order::Forget) => {
                    sessions.clear();
                    kept.0.lock().unwrap().clear();
                }
                Either3::Third(Order::Close) => {
                    for session in sessions.values_mut() {
                        session.close().unwrap();
                    }
                }
                Either3::Third(Order::Forge(datagram)) => {
                    for peer in sessions.keys() {
                        socket.send_to(&datagram, *peer).await.unwrap();
                    }
                }
                Either3::Third(Order::Warn(description)) => {
                    let mut datagrams = Vec::new();
                    for (peer, session) in &mut sessions {
                        session.send_application_data(&[1, description]).unwrap();
                        self.poll(*peer, session, &mut datagrams, &mut Vec::new());
                    }
                    for (to, datagram) in datagrams {
                        let warning = warnings::as_alert(datagram);
                        socket.send_to(&warning, to).await.unwrap();
                    }
                }
                Either3::Third(Order::Go) => {}
            }
            machine.handle_timeout();
        }
    }

    fn poll(
        &self,
        peer: IpEndpoint,
        session: &mut Dtls,
        datagrams: &mut Vec<(IpEndpoint, Vec<u8>)>,
        received: &mut Vec<(IpEndpoint, Vec<u8>)>,
    ) -> Duration {
        let mut buffer = [0; 2048];
        loop {
            match session.poll_output(&mut buffer) {
                Output::Packet(datagram) => datagrams.push((peer, datagram.to_vec())),
                Output::ApplicationData(data) => received.push((peer, data.to_vec())),
                Output::Connected => {
                    self.connected.borrow_mut().push(peer);
                    self.resumed.borrow_mut().push(session.is_resumed());
                    let records = session.max_fragment_length();
                    self.records.borrow_mut().push(records);
                    let name = session.server_name().map(str::to_owned);
                    self.names.borrow_mut().push(name);
                }
                Output::CloseNotify => self.closed.borrow_mut().push(peer),
                Output::Timeout(at) => return Duration::from_nanos(at.as_nanos()),
                _ => {}
            }
        }
    }
}

/// The random of a ClientHello without encryption that is the first message of a handshake (RFC 6347,
/// sections 4.1 and 4.2.2).
fn random_of_new(datagram: &[u8]) -> Option<&[u8]> {
    let is_new = datagram.first() == Some(&22)
        && datagram.get(3..5) == Some(&[0, 0])
        && datagram.get(13) == Some(&1)
        && datagram.get(17..19) == Some(&[0, 0]);
    datagram.get(27..59).filter(|_| is_new)
}

/// The session that the ClientHello in this datagram asks to go on with, which is empty for none.
fn asked_by(hello: &[u8]) -> &[u8] {
    let length = usize::from(hello[59]);
    &hello[60..60 + length]
}

fn at_now() -> dtls::Instant {
    dtls::Instant::from_nanos(now().as_nanos().try_into().unwrap())
}
