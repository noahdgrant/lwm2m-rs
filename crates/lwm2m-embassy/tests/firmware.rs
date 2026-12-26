//! A package from a server into the flash of `embassy-boot`. The flash is slow, and has no more
//! memory than a piece takes.

mod common;

use std::{
    cell::{Cell, RefCell},
    convert::Infallible,
    future::{pending, ready},
    rc::Rc,
};

use common::{
    BOOTSTRAP_PORT, LIFETIME, OtherServer, PORT, Provisioning, Random, SERVER, World, account,
    count, now,
};
use embassy_boot::{FirmwareUpdater, FirmwareUpdaterConfig, State as BootState};
use embassy_futures::select::select;
use embassy_net::{IpAddress, Ipv4Address};
use embassy_sync::{blocking_mutex::raw::NoopRawMutex, signal::Signal};
use embassy_time::Timer;
use embedded_storage_async::nor_flash::{ErrorType, NorFlash, ReadNorFlash};
use lwm2m_client::{
    Event, Piece,
    firmware::{Failure, Firmware, FirmwareUpdate, Progress, State, UpdateResult, Work},
    objects::{Credentials, Device, Security, SecurityAccount, Server},
};
use lwm2m_core::{
    data::{Node, Value},
    path::Path,
    registration::Register,
};
use lwm2m_embassy::{
    Buffers, Client, Endpoint, EndpointBuffers, coap_server, default_client_config,
    default_endpoint_config,
};
use lwm2m_server::{Content, Request, bootstrap::Configuration};

const PACKAGE: Path = Path::Resource(5, 0, 0);
const UPDATE: Path = Path::Resource(5, 0, 2);

const SECTOR: usize = 4096;
const WORD: usize = 8;

/// A flash that takes 100 ms to erase a sector.
#[derive(Clone)]
struct Flash(Rc<RefCell<Vec<u8>>>);

impl Flash {
    fn new(size: usize) -> Self {
        Self(Rc::new(RefCell::new(vec![0; size])))
    }
}

impl ErrorType for Flash {
    type Error = Infallible;
}

impl ReadNorFlash for Flash {
    const READ_SIZE: usize = 1;

    async fn read(&mut self, offset: u32, bytes: &mut [u8]) -> Result<(), Infallible> {
        let offset = offset as usize;
        bytes.copy_from_slice(&self.0.borrow()[offset..offset + bytes.len()]);
        Ok(())
    }

    fn capacity(&self) -> usize {
        self.0.borrow().len()
    }
}

impl NorFlash for Flash {
    const WRITE_SIZE: usize = WORD;
    const ERASE_SIZE: usize = SECTOR;

    async fn erase(&mut self, from: u32, to: u32) -> Result<(), Infallible> {
        for start in (from as usize..to as usize).step_by(SECTOR) {
            Timer::after_millis(100).await;
            self.0.borrow_mut()[start..start + SECTOR].fill(0xff);
        }
        Ok(())
    }

    async fn write(&mut self, offset: u32, bytes: &[u8]) -> Result<(), Infallible> {
        let offset = offset as usize;
        assert!(offset.is_multiple_of(WORD) && bytes.len().is_multiple_of(WORD));
        let mut flash = self.0.borrow_mut();
        let place = &mut flash[offset..offset + bytes.len()];
        assert!(place.iter().all(|byte| *byte == 0xff), "it is not erased");
        place.copy_from_slice(bytes);
        Ok(())
    }
}

enum Job {
    Store(Piece, Work),
    Install(Work),
}

/// It passes all on to the task that has the flash.
struct Slot {
    capacity: usize,
    jobs: Rc<Signal<NoopRawMutex, Job>>,
}

impl Firmware for Slot {
    fn alignment(&self) -> usize {
        WORD
    }

    fn store(&mut self, piece: Piece, work: Work) -> Progress {
        let end = piece.offset + piece.bytes.len();
        if end.next_multiple_of(WORD) > self.capacity {
            return Progress::Failed(Failure::NoSpace);
        }
        self.jobs.signal(Job::Store(piece, work));
        Progress::Later
    }

    fn install(&mut self, work: Work) -> Progress {
        self.jobs.signal(Job::Install(work));
        Progress::Later
    }
}

type Updated = Client<(Server, Device, FirmwareUpdate<Slot>), Random>;

async fn flash(
    client: Rc<Updated>,
    jobs: Rc<Signal<NoopRawMutex, Job>>,
    package: Flash,
    state: Flash,
) {
    let config = || FirmwareUpdaterConfig {
        dfu: package.clone(),
        state: state.clone(),
    };
    let mut aligned = [0; WORD];
    let mut updater = FirmwareUpdater::new(config(), &mut aligned);
    updater.mark_booted().await.unwrap();
    let mut job = jobs.wait().await;
    loop {
        // Each package has its own, which has erased nothing yet.
        let mut aligned = [0; WORD];
        let mut updater = FirmwareUpdater::new(config(), &mut aligned);
        loop {
            match job {
                Job::Store(mut piece, work) => {
                    let padded = piece.bytes.len().next_multiple_of(WORD);
                    piece.bytes.resize(padded, 0xff);
                    let written = updater.write_firmware(piece.offset, &piece.bytes).await;
                    let result = written.map_err(|_| Failure::UpdateFailed);
                    let answer =
                        client.with_objects(|(_, _, update)| update.finished(work, result));
                    match answer {
                        Some((ticket, answer)) => client.answer(ticket, answer),
                        None => client.values_changed(Path::Instance(5, 0)),
                    }
                }
                Job::Install(_work) => {
                    // With a signature, it is `verify_and_mark_updated` here.
                    updater.mark_updated().await.unwrap();
                    // A device deregisters and restarts here.
                }
            }
            job = jobs.wait().await;
            if matches!(&job, Job::Store(piece, _) if piece.offset == 0) {
                break;
            }
        }
    }
}

/// The device, in place of the one that the world has.
struct Updating {
    world: World,
    client: Rc<Updated>,
    events: Rc<RefCell<Vec<Event>>>,
    package: Flash,
    state: Flash,
}

impl Updating {
    fn start(capacity: usize) -> Self {
        let mut world = World::new();
        // Only one task can wait for the network stack.
        world.stop_client();
        let jobs = Rc::new(Signal::new());
        let slot = Slot {
            capacity,
            jobs: Rc::clone(&jobs),
        };
        let objects = (
            Server::new(1, 300),
            Device::default(),
            FirmwareUpdate::new(slot),
        );
        let parameters = Register::new("updated", 300);
        let config = default_client_config();
        let client = Client::new(parameters, objects, config, count as Random);
        let client = Rc::new(client.unwrap());
        let (package, state) = (Flash::new(capacity), Flash::new(SECTOR));
        world.spawn(flash(
            Rc::clone(&client),
            jobs,
            package.clone(),
            state.clone(),
        ));
        let (runs, stack) = (Rc::clone(&client), world.device);
        world.spawn(async move {
            let mut buffers = Buffers::<1280>::new();
            let server = (IpAddress::Ipv4(SERVER), PORT);
            runs.run(stack, server, &mut buffers).await
        });
        let events = Rc::new(RefCell::new(Vec::new()));
        let (listens, heard) = (Rc::clone(&client), Rc::clone(&events));
        world.spawn(async move {
            loop {
                let event = listens.next_event().await;
                heard.borrow_mut().push(event);
            }
        });
        client.register();
        world.until(5, |_| !events.borrow().is_empty());
        assert_eq!(events.take(), [Event::Registered]);
        Self {
            world,
            client,
            events,
            package,
            state,
        }
    }

    fn ask(&mut self, request: &Request) -> Result<Content, lwm2m_server::RequestError> {
        let mut server = self.world.server.borrow_mut();
        let device = server.by_endpoint("updated").unwrap().id;
        server.send(&device, request, now()).unwrap();
        drop(server);
        self.world.poke.signal(());
        let mut result = None;
        self.world.until(60, |world| {
            result = world.result();
            result.is_some()
        });
        result.unwrap().map(|answer| answer.content)
    }

    fn push(&mut self, image: &[u8]) -> Result<Content, lwm2m_server::RequestError> {
        let node = Node::new(PACKAGE, Value::Opaque(image.into()));
        self.ask(&Request::write(PACKAGE, vec![node]))
    }

    fn state(&self) -> (State, UpdateResult) {
        self.client
            .with_objects(|(_, _, update)| (update.state(), update.result()))
    }
}

fn image(length: usize) -> Vec<u8> {
    (0..length).map(|index| (index % 251) as u8).collect()
}

#[test]
fn a_package_goes_to_the_bootloader_whatever_the_time_it_takes() {
    let mut device = Updating::start(16 * SECTOR);
    // Once more, as after one that was cancelled.
    for length in [50_001, 40_000] {
        let image = image(length);
        assert_eq!(device.push(&image), Ok(Content::Done));
        assert_eq!(device.state(), (State::Downloaded, UpdateResult::Initial));
        assert_eq!(device.events.take(), [Event::Written(PACKAGE)]);
        assert_eq!(device.package.0.borrow()[..length], image);
        if length == 50_001 {
            assert_eq!(device.push(&[]), Ok(Content::Done));
            assert_eq!(device.state(), (State::Idle, UpdateResult::Initial));
            device.events.take();
        }
    }
    let updated = device.ask(&Request::execute(UPDATE, ""));
    assert_eq!(updated, Ok(Content::Done));
    assert_eq!(device.state(), (State::Updating, UpdateResult::Initial));
    device.world.pass(1);
    // What the bootloader looks at when the device has restarted.
    let mut aligned = [0; WORD];
    let config = FirmwareUpdaterConfig {
        dfu: device.package.clone(),
        state: device.state.clone(),
    };
    let mut updater = FirmwareUpdater::new(config, &mut aligned);
    let state = embassy_futures::block_on(updater.get_state()).unwrap();
    assert!(state == BootState::Swap);
}

#[test]
fn a_package_that_is_too_large_is_refused() {
    let mut device = Updating::start(4 * SECTOR);
    let refused = device.push(&image(4 * SECTOR + 1));
    assert!(refused.is_err(), "{refused:?}");
    let failed = UpdateResult::Failed(Failure::NoSpace);
    assert_eq!(device.state(), (State::Idle, failed));
}

/// Forgets what it is given. The first server that writes hears nothing any more after its second
/// piece.
struct Cut {
    deaf: Option<Rc<Cell<bool>>>,
    stored: usize,
}

impl Firmware for Cut {
    fn store(&mut self, piece: Piece, _work: Work) -> Progress {
        if piece.offset > 0
            && let Some(deaf) = self.deaf.take()
        {
            deaf.set(true);
        }
        self.stored = piece.offset + piece.bytes.len();
        Progress::Done
    }

    fn install(&mut self, _work: Work) -> Progress {
        Progress::Done
    }
}

const LOST: (State, UpdateResult) = (State::Idle, UpdateResult::Failed(Failure::ConnectionLost));

fn state(update: &FirmwareUpdate<Cut>) -> (State, UpdateResult) {
    (update.state(), update.result())
}

fn cut(server: &OtherServer) -> FirmwareUpdate<Cut> {
    FirmwareUpdate::new(Cut {
        deaf: Some(Rc::clone(&server.deaf)),
        stored: 0,
    })
}

fn begin_push(server: &OtherServer, image: &[u8]) {
    let device = server.registration().unwrap().id;
    let node = Node::new(PACKAGE, Value::Opaque(image.into()));
    let request = Request::write(PACKAGE, vec![node]);
    let mut requests = server.server.borrow_mut();
    requests.send(&device, &request, now()).unwrap();
    server.poke.signal(());
}

/// A world without a client, and its server.
fn world() -> (World, OtherServer) {
    let mut world = World::new();
    world.stop_client();
    let server = OtherServer {
        server: Rc::clone(&world.server),
        deaf: Rc::clone(&world.deaf),
        poke: Rc::clone(&world.poke),
    };
    (world, server)
}

type Several = (Security, Server, Device, FirmwareUpdate<Cut>);

/// Runs an endpoint until the signal, and then gives its objects.
#[expect(clippy::type_complexity)]
fn run_endpoint(
    world: &mut World,
    objects: Several,
) -> (
    Rc<Endpoint<Several, Random, 3>>,
    Rc<Signal<NoopRawMutex, ()>>,
    Rc<RefCell<Option<Several>>>,
) {
    let parameters = Register::new("device", LIFETIME);
    let config = default_endpoint_config();
    let endpoint = Endpoint::new(parameters, objects, config, count as Random);
    let endpoint = Rc::new(endpoint.unwrap());
    let (stop, objects) = (Rc::new(Signal::new()), Rc::new(RefCell::new(None)));
    let (runs, stack) = (Rc::clone(&endpoint), world.device);
    let (stops, to) = (Rc::clone(&stop), Rc::clone(&objects));
    world.spawn(async move {
        let mut buffers = EndpointBuffers::<3>::new();
        let address = |objects: &Several, instance: u16| {
            let (host, port) = coap_server(objects.0.accounts.get(&instance)?)?;
            Some((host.parse::<Ipv4Address>().unwrap(), port))
        };
        let store = |_: &_, _: &_, _| ready(Ok::<_, ()>(()));
        select(runs.run(stack, &mut buffers, address, store), stops.wait()).await;
        let endpoint = Rc::try_unwrap(runs).ok().expect("the only one");
        to.replace(Some(endpoint.into_objects()));
        // Another wake of the task may be on its way.
        pending::<()>().await;
    });
    (endpoint, stop, objects)
}

#[test]
fn a_push_ends_when_a_bootstrap_takes_its_server_away_or_the_endpoint_ends() {
    let (mut world, first) = world();
    let second = OtherServer::start(&mut world, PORT + 1);
    let _provisioning = Provisioning::start(&mut world, || {
        // A Delete of everything would take the Firmware Update object as well.
        let configuration = Configuration::new().delete(Path::Object(0));
        Ok(configuration.server(&account(2, PORT + 1)))
    });
    let uri = |port| format!("coap://{SERVER}:{port}");
    let bootstrap = SecurityAccount::bootstrap(uri(BOOTSTRAP_PORT), Credentials::None);
    let mut accounts = Security::new(bootstrap);
    let account = SecurityAccount::server(1, uri(PORT), Credentials::None);
    accounts.accounts.insert(1, account);
    let objects = (
        accounts,
        Server::new(1, LIFETIME),
        Device::default(),
        cut(&first),
    );
    let (endpoint, stop, objects) = run_endpoint(&mut world, objects);
    endpoint.start().unwrap();
    world.until(1, |_| endpoint.is_registered(1));

    let image = image(20_000);
    begin_push(&first, &image);
    world.until(1, |_| first.deaf.get());
    let is_loading = (State::Downloading, UpdateResult::Initial);
    let of_endpoint = || endpoint.with_objects(|objects| state(&objects.3));
    assert_eq!(of_endpoint(), is_loading);
    endpoint.bootstrap().unwrap();
    world.until(5, |_| endpoint.is_registered(2));
    assert_eq!(of_endpoint(), LOST);

    // The next push, by another server, does not wait.
    begin_push(&second, &image);
    world.until(1, |_| of_endpoint().0 == State::Downloaded);
    assert_eq!(
        endpoint.with_objects(|objects| objects.3.firmware.stored),
        20_000
    );

    // One more, and the endpoint ends in the middle of it.
    begin_push(&second, &[]);
    world.until(1, |_| of_endpoint().0 == State::Idle);
    let deaf = Rc::clone(&second.deaf);
    endpoint.with_objects(|objects| objects.3.firmware.deaf = Some(deaf));
    begin_push(&second, &image);
    world.until(1, |_| second.deaf.get());
    assert_eq!(of_endpoint(), is_loading);
    drop(endpoint);
    stop.signal(());
    world.until(1, |_| objects.borrow().is_some());
    assert_eq!(state(&objects.take().unwrap().3), LOST);
}

#[test]
fn a_push_ends_with_its_client() {
    let (mut world, server) = world();
    let objects = (Server::new(1, LIFETIME), Device::default(), cut(&server));
    let ended = Rc::new(RefCell::new(None));
    let (to, deaf) = (Rc::clone(&ended), Rc::clone(&server.deaf));
    let stop = Rc::new(Signal::<NoopRawMutex, ()>::new());
    let (stops, stack) = (Rc::clone(&stop), world.device);
    world.spawn(async move {
        let parameters = Register::new("device", LIFETIME);
        let config = default_client_config();
        let client = Client::new(parameters, objects, config, count as Random).unwrap();
        client.register();
        let mut buffers = Buffers::<1280>::new();
        let run = client.run(stack, (SERVER, PORT), &mut buffers);
        select(run, stops.wait()).await;
        let before = client.with_objects(|objects| state(&objects.2));
        to.replace(Some((before, state(&client.into_objects().2))));
        pending::<()>().await;
    });
    world.until(1, |_| server.registration().is_some());
    begin_push(&server, &image(20_000));
    world.until(1, |_| deaf.get());
    stop.signal(());
    world.until(1, |_| ended.borrow().is_some());
    let is_loading = (State::Downloading, UpdateResult::Initial);
    assert_eq!(ended.take(), Some((is_loading, LOST)));
}
