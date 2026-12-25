//! A package from a server into the flash of `embassy-boot`. The flash is slow, and has no more
//! memory than a piece takes.

mod common;

use std::{cell::RefCell, convert::Infallible, rc::Rc};

use common::{PORT, Random, SERVER, World, count, now};
use embassy_boot::{FirmwareUpdater, FirmwareUpdaterConfig, State as BootState};
use embassy_net::IpAddress;
use embassy_sync::{blocking_mutex::raw::NoopRawMutex, signal::Signal};
use embassy_time::Timer;
use embedded_storage_async::nor_flash::{ErrorType, NorFlash, ReadNorFlash};
use lwm2m_client::{
    Event, Piece,
    firmware::{Failure, Firmware, FirmwareUpdate, Progress, State, UpdateResult, Work},
    objects::{Device, Server},
};
use lwm2m_core::{
    data::{Node, Value},
    path::Path,
    registration::Register,
};
use lwm2m_embassy::{Buffers, Client, default_client_config};
use lwm2m_server::{Content, Request};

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
    let mut aligned = [0; WORD];
    let config = FirmwareUpdaterConfig {
        dfu: package,
        state,
    };
    let mut updater = FirmwareUpdater::new(config, &mut aligned);
    updater.mark_booted().await.unwrap();
    loop {
        match jobs.wait().await {
            Job::Store(mut piece, work) => {
                if piece.offset == 0 {
                    updater.prepare_update().await.unwrap();
                }
                let padded = piece.bytes.len().next_multiple_of(WORD);
                piece.bytes.resize(padded, 0xff);
                let written = updater.write_firmware(piece.offset, &piece.bytes).await;
                let result = written.map_err(|_| Failure::UpdateFailed);
                let answer = client.with_objects(|(_, _, update)| update.finished(work, result));
                match answer {
                    Some((ticket, answer)) => client.answer(ticket, answer),
                    None => client.values_changed(Path::Instance(5, 0)),
                }
            }
            Job::Install(_work) => {
                updater.mark_updated().await.unwrap();
                // A device deregisters and restarts here.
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
