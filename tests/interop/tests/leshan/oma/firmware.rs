//! Firmware Update (751 to 779).

use lwm2m_client::{
    Event, Piece,
    firmware::{Failure, Firmware, FirmwareUpdate, Progress, Protocol, UpdateResult, Work},
};
use lwm2m_core::{
    data::{DataFormat, Node, Value},
    registration::ProtocolVersion,
    status::StatusCode,
};
use lwm2m_interop::{Network, soon};
use lwm2m_server::Config;
use lwm2m_tokio::{Client, UdpConnector};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};

use super::{Asker, VERSIONS, device_object, happens, node, register, server_object};
use crate::firmware::{With, finish, image};

const URI: &str = "https://example.com/firmware.img";

/// What a device has of the packages. The test does what takes a while.
struct Flash {
    held: Vec<u8>,
    asked: UnboundedSender<Work>,
}

impl Firmware for Flash {
    fn store(&mut self, piece: Piece, _: Work) -> Progress {
        self.held.truncate(piece.offset);
        self.held.extend(piece.bytes);
        Progress::Done
    }

    fn fetch(&mut self, uri: &str, work: Work) -> Progress {
        assert_eq!(uri, URI);
        self.asked.send(work).unwrap();
        Progress::Later
    }

    fn install(&mut self, work: Work) -> Progress {
        self.asked.send(work).unwrap();
        Progress::Later
    }

    fn discard(&mut self) {
        self.held.clear();
    }
}

struct Updated {
    asker: Asker,
    client: Client<With<Flash>>,
    asked: UnboundedReceiver<Work>,
}

impl Updated {
    async fn start(mut asker: Asker, version: ProtocolVersion) -> Self {
        let (asks, asked) = unbounded_channel();
        let flash = Flash {
            held: Vec::new(),
            asked: asks,
        };
        let update = FirmwareUpdate::new(flash).with_pull([Protocol::Https]);
        let update = update.with_result(UpdateResult::Initial);
        let objects = (server_object(), device_object(), update);
        let connector = UdpConnector::new("127.0.0.1:5683").unwrap();
        let parameters = register(version);
        let (client, driver) = Client::new(connector, parameters, objects).unwrap();
        let mut events = client.events().unwrap();
        tokio::spawn(driver.run());
        client.register().await.unwrap();
        happens(&mut events, &Event::Registered).await;
        asker.registered().await;
        Self {
            asker,
            client,
            asked,
        }
    }

    /// The State and the Update Result.
    async fn is(&self, state: i64, result: i64) {
        let read = self.asker.read("/5/0", Some(DataFormat::Tlv)).await;
        let read = read.unwrap();
        for expected in [node("/5/0/3", state), node("/5/0/5", result)] {
            assert!(read.contains(&expected), "{expected:?} in {read:?}");
        }
    }

    async fn push(&self, package: &[u8]) {
        let package = [node("/5/0/0", Value::Opaque(package.into()))];
        let format = Some(DataFormat::Opaque);
        let written = self.asker.write("/5/0/0", &package, format).await;
        assert_eq!(written, Ok(()));
    }

    async fn write_uri(&self, uri: &str) {
        let uri = [node("/5/0/1", uri)];
        assert_eq!(self.asker.write("/5/0/1", &uri, None).await, Ok(()));
    }

    /// The URI of a package, which the device begins to fetch.
    async fn pull(&mut self) -> Work {
        self.write_uri(URI).await;
        let work = soon("a fetch", self.asked.recv()).await.unwrap();
        self.is(1, 0).await;
        work
    }

    /// Has the package that is there installed, which works or not.
    async fn install(&mut self, result: Result<(), Failure>) {
        assert_eq!(self.asker.execute("/5/0/2").await, Ok(()));
        let work = soon("an install", self.asked.recv()).await.unwrap();
        self.is(3, 0).await;
        if result.is_ok() {
            // The device starts with it.
            let begins = |objects: &mut With<Flash>| {
                objects.1.firmware_version = Some("2.0".into());
            };
            self.client.with_objects(begins).await.unwrap();
        }
        finish(&self.client, work, result).await;
    }

    async fn version(&self) -> Vec<Node> {
        self.asker.read("/3/0/3", None).await.unwrap()
    }
}

/// Cases 751, 755, 756, 760 and 772.
async fn loads_packages(mut device: Updated) {
    device.is(0, 0).await;
    let read = device.asker.read("/5/0", Some(DataFormat::Tlv)).await;
    let read = read.unwrap();
    // HTTPS, and both push and pull.
    for expected in [node("/5/0/8/0", 3), node("/5/0/9", 2)] {
        assert!(read.contains(&expected), "{expected:?} in {read:?}");
    }
    let not_allowed = Err(StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(device.asker.execute("/5/0/2").await, not_allowed);
    device.is(0, 0).await;

    let package = image(5000);
    for nothing in [&[][..], &[0]] {
        device.push(nothing).await;
        device.is(0, 0).await;
        device.push(&package).await;
        device.is(2, 0).await;
        let held = |objects: &mut With<Flash>| objects.2.firmware.held.clone();
        assert!(device.client.with_objects(held).await.unwrap() == package);
    }
    device.write_uri("").await;
    device.is(0, 0).await;
    let work = device.pull().await;
    finish(&device.client, work, Ok(())).await;
    device.is(2, 0).await;
    device.write_uri("").await;

    let asker = &mut device.asker;
    let written = asker.write_attributes("/5/0", "pmin=1&pmax=5").await;
    assert_eq!(written, Ok(()));
    let observed = asker.observe(&["/5/0/3"], None).await;
    assert_eq!(observed, [node("/5/0/3", 0)]);
    device.push(&package).await;
    let downloaded = [node("/5/0/3", 2)];
    while device.asker.notified(&["/5/0/3"]).await != downloaded {}
}

/// Cases 770, 771 and 779.
async fn installs_packages(mut device: Updated) {
    let old = device.version().await;
    assert_eq!(old, [node("/3/0/3", "1.0")]);
    device.push(&image(5000)).await;
    device.is(2, 0).await;
    device.install(Err(Failure::UpdateFailed)).await;
    device.is(2, 8).await;
    assert_eq!(device.version().await, old);

    for is_pushed in [true, false] {
        let back = |objects: &mut With<Flash>| objects.1.firmware_version = Some("1.0".into());
        device.client.with_objects(back).await.unwrap();
        if is_pushed {
            device.push(&[0]).await;
            device.is(0, 0).await;
            device.push(&image(5000)).await;
        } else {
            device.write_uri("").await;
            device.is(0, 0).await;
            let work = device.pull().await;
            finish(&device.client, work, Ok(())).await;
        }
        device.is(2, 0).await;
        device.install(Ok(())).await;
        device.is(0, 1).await;
        assert_eq!(device.version().await, [node("/3/0/3", "2.0")]);
    }
}

/// Cases 773 to 778. The results have the numbers of the specification (LwM2M Core 1.1.1, table
/// E.6-2).
async fn says_why_there_is_no_package(mut device: Updated) {
    for (failure, result) in [
        (Failure::NoSpace, 2),
        (Failure::OutOfMemory, 3),
        (Failure::ConnectionLost, 4),
        (Failure::IntegrityCheckFailed, 5),
        (Failure::UnsupportedPackage, 6),
        (Failure::InvalidUri, 7),
    ] {
        device.write_uri("").await;
        device.is(0, 0).await;
        let asker = &mut device.asker;
        assert_eq!(asker.observe(&["/5/0/3"], None).await[0], node("/5/0/3", 0));
        let work = device.pull().await;
        finish(&device.client, work, Err(failure)).await;
        device.is(0, result).await;
        // It was never downloaded.
        loop {
            let state = device.asker.notified(&["/5/0/3"]).await;
            if state == [node("/5/0/3", 0)] {
                break;
            }
            assert_eq!(state, [node("/5/0/3", 1)]);
        }
        device.asker.stop_observing(&["/5/0/3"], false, true).await;
    }
}

async fn leshan(version: ProtocolVersion) -> Updated {
    let network = Network::new();
    Updated::start(Asker::leshan(&network).await, version).await
}

async fn ours(version: ProtocolVersion) -> Updated {
    let _network = Network::new();
    let asker = Asker::ours("127.0.0.1:5683", Config::default()).await;
    Updated::start(asker, version).await
}

#[tokio::test]
async fn leshan_loads_firmware_into_our_client_as_in_the_oma_cases() {
    for version in VERSIONS {
        loads_packages(leshan(version).await).await;
    }
}

#[tokio::test]
async fn we_load_firmware_into_our_client_as_in_the_oma_cases() {
    for version in VERSIONS {
        loads_packages(ours(version).await).await;
    }
}

#[tokio::test]
async fn leshan_has_our_client_install_firmware_as_in_the_oma_cases() {
    for version in VERSIONS {
        installs_packages(leshan(version).await).await;
    }
}

#[tokio::test]
async fn we_have_our_client_install_firmware_as_in_the_oma_cases() {
    for version in VERSIONS {
        installs_packages(ours(version).await).await;
    }
}

#[tokio::test]
async fn our_client_tells_leshan_why_there_is_no_firmware_as_in_the_oma_cases() {
    for version in VERSIONS {
        says_why_there_is_no_package(leshan(version).await).await;
    }
}

#[tokio::test]
async fn our_client_tells_us_why_there_is_no_firmware_as_in_the_oma_cases() {
    for version in VERSIONS {
        says_why_there_is_no_package(ours(version).await).await;
    }
}
