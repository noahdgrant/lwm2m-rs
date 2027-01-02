//! A device and a server, each with a network stack of its own, and a cable between them. The time
//! is the test's.

#![allow(dead_code)] // Not every test uses all of it.

use std::{
    cell::{Cell, RefCell},
    pin::Pin,
    rc::Rc,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Wake, Waker},
};

use embassy_futures::select::{Either3, select3};
use embassy_net::{
    IpEndpoint, Ipv4Address, Ipv4Cidr, Runner, Stack, StackResources, StaticConfigV4,
    udp::{PacketMetadata, UdpSocket},
};
use embassy_net_driver_channel::{
    self as channel, Device, RxRunner, StateRunner, TxRunner,
    driver::{HardwareAddress, LinkState},
};
use embassy_sync::{blocking_mutex::raw::NoopRawMutex, signal::Signal};
use embassy_time::{Duration, Instant, MockDriver, Timer};
use lwm2m_client::{
    Config, Contents, Definition, Error, Event, Object, Request, Resource, Ticket, Values,
    objects::{Credentials, Device as DeviceObject, Server},
};
use lwm2m_core::{
    bootstrap::BootstrapRequest, coap::Packet, data::ValueType, path::Path, registration::Register,
};
use lwm2m_embassy::{Buffers, Client, Remote, default_client_config, instant};
use lwm2m_server::{
    Answer, AnyNameFromAnywhere, Refusal, Registration, RequestError,
    bootstrap::{self, Account, BootstrapServer, Configuration, Event as Bootstrapping, Provider},
};

const MTU: usize = 1514;
pub const SERVER: Ipv4Address = Ipv4Address::new(10, 0, 0, 1);
pub const DEVICE: Ipv4Address = Ipv4Address::new(10, 0, 0, 2);
pub const LIFETIME: u32 = 300;
pub const PORT: u16 = 5683;

pub type Random = fn(&mut [u8]);
pub type TestServer = lwm2m_server::Server<IpEndpoint, Random, AnyNameFromAnywhere>;
pub type TestClient = Client<(Server, Light, DeviceObject), Random>;

/// Not random, but different each time.
pub fn count(bytes: &mut [u8]) {
    thread_local!(static NEXT: Cell<u64> = const { Cell::new(1) });
    let next = NEXT.replace(NEXT.get() + 1).to_be_bytes();
    for (byte, next) in bytes.iter_mut().rev().zip(next.iter().rev().cycle()) {
        *byte = *next;
    }
}

const LIGHT: Definition<'static> = Definition::new(
    3311,
    &[
        Resource::read_write(5850, ValueType::Boolean).mandatory(),
        Resource::read(5700, ValueType::Float),
    ],
);

/// A light, and the reading of its brightness, which takes a while.
#[derive(Default)]
pub struct Light {
    pub on: bool,
    pub asked: Option<Ticket<Contents>>,
    /// What it does when it is written, if anything.
    pub on_write: Option<Box<dyn Fn()>>,
}

impl Object for Light {
    fn definition(&self) -> Definition<'_> {
        LIGHT
    }

    fn read(
        &mut self,
        _instance: u16,
        resource: u16,
        request: &mut Request<Contents>,
    ) -> Result<Contents, Error> {
        if resource == 5850 {
            return Ok(self.on.into());
        }
        self.asked = Some(request.later()?);
        Err(Error::Later)
    }

    fn write(
        &mut self,
        _instance: u16,
        mut values: Values,
        _request: &mut Request,
    ) -> Result<(), Error> {
        if let Some(act) = &self.on_write {
            act();
        }
        if let Some(Contents::Single(lwm2m_core::data::Value::Boolean(on))) = values.remove(&5850) {
            self.on = on;
        }
        Ok(())
    }

    fn delete(&mut self, _instance: u16, _request: &mut Request) -> Result<(), Error> {
        Err(Error::NotAllowed)
    }
}

struct Flag(AtomicBool);

impl Wake for Flag {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Relaxed);
    }
}

/// It is polled only when it was woken, so that a wake that is missing fails a test.
struct Task {
    future: Pin<Box<dyn Future<Output = ()>>>,
    woken: Arc<Flag>,
}

impl Task {
    fn new(future: impl Future<Output = ()> + 'static) -> Self {
        Self {
            future: Box::pin(future),
            woken: Arc::new(Flag(AtomicBool::new(true))),
        }
    }
}

pub struct World {
    /// Where the client looks for the server.
    pub remote: Remote,
    tasks: Vec<Task>,
    client_task: Option<Task>,
    /// How often the client's task ran.
    pub client_runs: usize,
    events: Rc<RefCell<Vec<Event>>>,
    pub client: Rc<TestClient>,
    link: StateRunner<'static>,
    pub device: Stack<'static>,
    pub server_stack: Stack<'static>,
    pub server: Rc<RefCell<TestServer>>,
    /// Whether the server gets nothing.
    pub deaf: Rc<Cell<bool>>,
    /// Has the server send what it has to.
    pub poke: Rc<Signal<NoopRawMutex, ()>>,
    /// The time is one for all tests of the process.
    _time: MutexGuard<'static, ()>,
}

pub fn now() -> std::time::Duration {
    std::time::Duration::from_micros(Instant::now().as_micros())
}

pub fn address(address: Ipv4Address) -> StaticConfigV4 {
    StaticConfigV4 {
        address: Ipv4Cidr::new(address, 24),
        gateway: None,
        dns_servers: Default::default(),
    }
}

/// A network stack that lives as long as the process.
fn stack(
    mac: u8,
    own: Ipv4Address,
) -> (
    channel::Runner<'static, MTU>,
    Stack<'static>,
    Runner<'static, Device<'static, MTU>>,
) {
    let state = Box::leak(Box::new(channel::State::<MTU, 4, 4>::new()));
    let hardware = HardwareAddress::Ethernet([2, 0, 0, 0, 0, mac]);
    let (cable, driver) = channel::new(state, hardware);
    let config = embassy_net::Config::ipv4_static(address(own));
    let resources = Box::leak(Box::new(StackResources::<8>::new()));
    let (stack, runner) = embassy_net::new(driver, config, resources, u64::from(mac));
    (cable, stack, runner)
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

async fn serve(
    stack: Stack<'static>,
    port: u16,
    server: Rc<RefCell<TestServer>>,
    deaf: Rc<Cell<bool>>,
    poke: Rc<Signal<NoopRawMutex, ()>>,
) {
    let (mut rx, mut tx) = ([0; 4096], [0; 4096]);
    let (mut rx_meta, mut tx_meta) = ([PacketMetadata::EMPTY; 8], [PacketMetadata::EMPTY; 8]);
    let mut socket = UdpSocket::new(stack, &mut rx_meta, &mut rx, &mut tx_meta, &mut tx);
    socket.bind(port).unwrap();
    let mut buffer = [0; 2048];
    loop {
        while let Some((to, datagram)) = {
            let mut server = server.borrow_mut();
            server.poll_transmit(now())
        } {
            socket.send_to(&datagram, to).await.unwrap();
        }
        let timeout = server.borrow().poll_timeout();
        let timer = async {
            match timeout {
                Some(at) => Timer::at(instant(at)).await,
                None => std::future::pending().await,
            }
        };
        let received = select3(socket.recv_from(&mut buffer), timer, poke.wait()).await;
        let mut server = server.borrow_mut();
        if let Either3::First(received) = received {
            let (length, from) = received.unwrap();
            if !deaf.get() {
                server.receive(from.endpoint, &buffer[..length], now());
            }
        }
        server.handle_timeout(now());
    }
}

pub fn test_server() -> TestServer {
    let mut server =
        TestServer::with_access(lwm2m_server::Config::default(), count, AnyNameFromAnywhere);
    server.set_model(|object, resource| {
        let resources = LIGHT.resources.iter();
        let mut found = resources.filter(|found| (object, found.id) == (LIGHT.id, resource));
        found.next()?.value_type
    });
    server
}

/// Another server on the stack of the first.
#[derive(Clone)]
pub struct OtherServer {
    pub server: Rc<RefCell<TestServer>>,
    pub deaf: Rc<Cell<bool>>,
    pub poke: Rc<Signal<NoopRawMutex, ()>>,
}

impl OtherServer {
    pub fn start(world: &mut World, port: u16) -> Self {
        let server = Rc::new(RefCell::new(test_server()));
        let (deaf, poke) = (Rc::default(), Rc::new(Signal::new()));
        let stack = world.server_stack;
        world.spawn(serve(
            stack,
            port,
            Rc::clone(&server),
            Rc::clone(&deaf),
            Rc::clone(&poke),
        ));
        Self { server, deaf, poke }
    }

    pub fn registration(&self) -> Option<Registration<IpEndpoint>> {
        self.server.borrow().by_endpoint("device").cloned()
    }
}

impl World {
    /// The client runs, and nothing else has happened.
    pub fn new() -> Self {
        Self::with_config(default_client_config())
    }

    pub fn with_config(config: Config) -> Self {
        static TIME: Mutex<()> = Mutex::new(());
        let time = TIME.lock().unwrap_or_else(PoisonError::into_inner);
        MockDriver::get().reset();
        // No device has a time of zero when it gets here.
        MockDriver::get().advance(Duration::from_secs(5));

        let (device_cable, device, mut device_runner) = stack(2, DEVICE);
        let (server_cable, server_stack, mut server_runner) = stack(1, SERVER);
        let (link, device_rx, device_tx) = device_cable.split();
        let (server_link, server_rx, server_tx) = server_cable.split();
        link.set_link_state(LinkState::Up);
        server_link.set_link_state(LinkState::Up);

        let server = Rc::new(RefCell::new(test_server()));
        let (deaf, poke) = (Rc::default(), Rc::new(Signal::new()));
        let client = Rc::new(
            Client::new(
                Register::new("device", LIFETIME),
                (
                    Server::new(1, LIFETIME),
                    Light::default(),
                    DeviceObject::default(),
                ),
                config,
                count as Random,
            )
            .unwrap(),
        );
        let tasks = vec![
            Task::new(async move { device_runner.run().await }),
            Task::new(async move { server_runner.run().await }),
            Task::new(carry(device_tx, server_rx)),
            Task::new(carry(server_tx, device_rx)),
            Task::new(serve(
                server_stack,
                PORT,
                Rc::clone(&server),
                Rc::clone(&deaf),
                Rc::clone(&poke),
            )),
        ];
        let mut world = Self {
            remote: (SERVER, PORT).into(),
            tasks,
            client_task: None,
            client_runs: 0,
            events: Rc::default(),
            client,
            link,
            device,
            server_stack,
            server,
            deaf,
            poke,
            _time: time,
        };
        world.run_client();
        world.settle();
        world
    }

    /// Has a task take the events, which [`Self::events`] and [`Self::until_event`] look at.
    pub fn listen(&mut self) {
        let (client, events) = (Rc::clone(&self.client), Rc::clone(&self.events));
        self.spawn(async move {
            loop {
                let event = client.next_event().await;
                events.borrow_mut().push(event);
            }
        });
    }

    pub fn spawn(&mut self, future: impl Future<Output = ()> + 'static) {
        self.tasks.push(Task::new(future));
    }

    pub fn run_client(&mut self) {
        let (client, stack) = (Rc::clone(&self.client), self.device);
        let server = self.remote.clone();
        self.client_task = Some(Task::new(async move {
            let mut buffers = Buffers::<1280>::new();
            client.run(stack, server, &mut buffers).await
        }));
    }

    pub fn stop_client(&mut self) {
        self.client_task = None;
    }

    /// Has one that registers with these parameters in place of the client, which does not run yet.
    pub fn replace_client(&mut self, parameters: Register) {
        self.stop_client();
        let objects = (
            Server::new(1, parameters.lifetime),
            Light::default(),
            DeviceObject::default(),
        );
        let config = default_client_config();
        self.client = Rc::new(Client::new(parameters, objects, config, count as Random).unwrap());
    }

    /// Runs the tasks until none was woken.
    pub fn settle(&mut self) {
        for _ in 0..1000 {
            let mut idle = true;
            for (index, task) in self
                .client_task
                .iter_mut()
                .chain(&mut self.tasks)
                .enumerate()
            {
                if task.woken.0.swap(false, Ordering::Relaxed) {
                    idle = false;
                    self.client_runs += usize::from(index == 0);
                    let waker = Waker::from(Arc::clone(&task.woken));
                    let _ = task.future.as_mut().poll(&mut Context::from_waker(&waker));
                }
            }
            if idle {
                return;
            }
        }
        panic!("a task keeps the processor busy");
    }

    /// Lets time pass until something is so, which has to be within some seconds.
    #[track_caller]
    pub fn until(&mut self, seconds: u64, mut done: impl FnMut(&mut Self) -> bool) {
        let end = Instant::now() + Duration::from_secs(seconds);
        loop {
            self.settle();
            if done(self) {
                return;
            }
            assert!(Instant::now() < end, "not in {seconds} s");
            MockDriver::get().advance(Duration::from_millis(100));
        }
    }

    /// Lets this much time pass at once. Nothing else should be due in it, as that is late then.
    pub fn skip(&mut self, seconds: u64) {
        self.settle();
        MockDriver::get().advance(Duration::from_secs(seconds));
        self.settle();
    }

    pub fn pass(&mut self, seconds: u64) {
        let end = Instant::now() + Duration::from_secs(seconds);
        self.until(seconds, |_| Instant::now() >= end);
    }

    /// The events since the last call.
    pub fn events(&mut self) -> Vec<Event> {
        self.settle();
        self.events.take()
    }

    /// Lets time pass until the next event, and gives it.
    #[track_caller]
    pub fn until_event(&mut self, seconds: u64) -> Event {
        self.until(seconds, |world| !world.events.borrow().is_empty());
        self.events.borrow_mut().remove(0)
    }

    /// Registers, with a task that listens.
    #[track_caller]
    pub fn registered() -> Self {
        let mut world = Self::new();
        world.listen();
        world.client.register();
        assert_eq!(world.until_event(1), Event::Registered);
        world
    }

    /// Has the cable of the device in or not.
    pub fn plug(&mut self, plugged: bool) {
        self.link.set_link_state(match plugged {
            true => LinkState::Up,
            false => LinkState::Down,
        });
        self.settle();
    }

    pub fn registration(&self) -> Option<Registration<IpEndpoint>> {
        self.server.borrow().by_endpoint("device").cloned()
    }

    /// Has the server ask the device for something, and gives what it answers.
    #[track_caller]
    pub fn ask(&mut self, request: &lwm2m_server::Request) -> lwm2m_server::Content {
        self.send(request);
        let mut answer = None;
        self.until(10, |world| {
            answer = world.answer();
            answer.is_some()
        });
        answer.unwrap()
    }

    /// Sends a datagram that the server knows nothing of, from its address and port.
    pub fn send_as_the_server(&mut self, message: Packet, to: impl Into<IpEndpoint>) {
        let (stack, to) = (self.server_stack, to.into());
        self.spawn(async move {
            let (mut rx, mut tx) = ([0; 256], [0; 256]);
            let (mut rx_meta, mut tx_meta) =
                ([PacketMetadata::EMPTY; 1], [PacketMetadata::EMPTY; 1]);
            let mut socket = UdpSocket::new(stack, &mut rx_meta, &mut rx, &mut tx_meta, &mut tx);
            socket.bind(PORT).unwrap();
            let datagram = message.to_bytes().unwrap();
            socket.send_to(&datagram, to).await.unwrap();
            socket.flush().await;
        });
    }

    pub fn send(&mut self, request: &lwm2m_server::Request) {
        let device = self.registration().unwrap().id;
        let mut server = self.server.borrow_mut();
        server.send(&device, request, now()).unwrap();
        self.poke.signal(());
    }

    pub fn answer(&mut self) -> Option<lwm2m_server::Content> {
        Some(self.result()?.unwrap().content)
    }

    /// What came of a request to the device.
    pub fn result(&mut self) -> Option<Result<Answer, RequestError>> {
        let mut server = self.server.borrow_mut();
        std::iter::from_fn(|| server.poll_event()).find_map(|event| match event {
            lwm2m_server::Event::Answered { result, .. } => Some(result),
            _ => None,
        })
    }
}

pub const BOOTSTRAP_PORT: u16 = 5783;

/// One server, which is the one of the [`World`].
pub fn configuration() -> Configuration {
    Configuration::new()
        .delete(Path::Root)
        .server(&account(7, PORT))
}

pub fn account(short_server_id: u16, port: u16) -> Account {
    let uri = format!("coap://{SERVER}:{port}");
    let mut account = Account::new(short_server_id, uri, Credentials::None);
    account.lifetime = LIFETIME;
    account
}

/// A bootstrap server on the stack of the other server.
#[derive(Clone, Default)]
pub struct Provisioning {
    pub events: Rc<RefCell<Vec<Bootstrapping<IpEndpoint>>>>,
    /// Who asked, and when.
    pub asked: Rc<RefCell<Vec<(IpEndpoint, Instant)>>>,
    /// How many more datagrams it gets. The others are lost.
    pub hears: Rc<Cell<Option<usize>>>,
    /// Has it start with this device.
    pub start_with: Rc<Signal<NoopRawMutex, IpEndpoint>>,
}

impl Provisioning {
    pub fn start(world: &mut World, mut configuration: impl FnMut() -> Provided + 'static) -> Self {
        Self::start_at(world, BOOTSTRAP_PORT, move |_| configuration())
    }

    pub fn start_at(
        world: &mut World,
        port: u16,
        mut configuration: impl FnMut(usize) -> Provided + 'static,
    ) -> Self {
        let this = Self::default();
        let asked = Rc::clone(&this.asked);
        let provider = move |from: &IpEndpoint, _: &BootstrapRequest| {
            let mut asked = asked.borrow_mut();
            asked.push((*from, Instant::now()));
            configuration(asked.len())
        };
        let (stack, served) = (world.server_stack, this.clone());
        world.spawn(async move { served.serve(stack, port, provider).await });
        this
    }

    async fn serve(
        self,
        stack: embassy_net::Stack<'static>,
        port: u16,
        provider: impl Provider<IpEndpoint>,
    ) {
        let mut server = BootstrapServer::with_access(
            bootstrap::Config::default(),
            count as Random,
            provider,
            AnyNameFromAnywhere,
        );
        let (mut rx, mut tx) = ([0; 4096], [0; 4096]);
        let (mut rx_meta, mut tx_meta) = ([PacketMetadata::EMPTY; 8], [PacketMetadata::EMPTY; 8]);
        let mut socket = UdpSocket::new(stack, &mut rx_meta, &mut rx, &mut tx_meta, &mut tx);
        socket.bind(port).unwrap();
        let mut buffer = [0; 2048];
        loop {
            while let Some((to, datagram)) = server.poll_transmit(now()) {
                socket.send_to(&datagram, to).await.unwrap();
            }
            self.events
                .borrow_mut()
                .extend(std::iter::from_fn(|| server.poll_event()));
            let timer = Timer::at(server.poll_timeout().map_or(Instant::MAX, instant));
            let start_with = self.start_with.wait();
            match select3(socket.recv_from(&mut buffer), timer, start_with).await {
                Either3::First(received) => {
                    let (length, from) = received.unwrap();
                    let left = self.hears.get();
                    self.hears.set(left.map(|left| left.saturating_sub(1)));
                    if left != Some(0) {
                        server.receive(from.endpoint, &buffer[..length], now());
                    }
                }
                Either3::Second(()) => {}
                Either3::Third(device) => {
                    let request = BootstrapRequest::new("device");
                    server.start(device, &request, now()).unwrap();
                }
            }
            server.handle_timeout(now());
        }
    }

    pub fn has_finished(&self) -> bool {
        let events = self.events.borrow();
        events
            .iter()
            .any(|event| matches!(event, Bootstrapping::Finished { .. }))
    }
}

pub type Provided = Result<Configuration, Refusal>;
