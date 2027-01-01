//! Leshan's server updates the firmware of our client, through its Firmware Update object.

use std::{
    fs::{self, File},
    io::{self, Write},
    path::PathBuf,
};

use lwm2m_client::{
    Event, Piece,
    firmware::{Failure, Firmware, FirmwareUpdate, Progress, Protocol, UpdateResult, Work},
    objects::{Device as DeviceObject, Server as ServerObject},
};
use lwm2m_core::{path::Path, registration::Register};
use lwm2m_interop::{LeshanServer, Network, soon};
use lwm2m_tokio::{Client, ClientEvent, UdpConnector};
use serde_json::{Value as Json, json};
use tokio::sync::mpsc::{self, UnboundedReceiver, UnboundedSender};

use crate::ours::NAME;

const UPDATE: Path = Path::Instance(5, 0);

/// A package in a file. A task says when a piece is stored, as for a flash that takes a while.
struct Image {
    path: PathBuf,
    file: Option<File>,
    largest: usize,
    stored: UnboundedSender<Work>,
    /// The URIs to fetch, and the installs, which have none.
    asked: UnboundedSender<(Option<String>, Work)>,
}

impl Image {
    fn append(&mut self, piece: &Piece) -> io::Result<()> {
        if piece.offset == 0 {
            self.file = Some(File::create(&self.path)?);
        }
        let file = self.file.as_mut().expect("the first piece came");
        file.write_all(&piece.bytes)
    }
}

impl Firmware for Image {
    fn store(&mut self, piece: Piece, work: Work) -> Progress {
        self.largest = self.largest.max(piece.bytes.len());
        self.append(&piece).unwrap();
        self.stored.send(work).unwrap();
        Progress::Later
    }

    fn fetch(&mut self, uri: &str, work: Work) -> Progress {
        self.asked.send((Some(uri.into()), work)).unwrap();
        Progress::Later
    }

    fn install(&mut self, work: Work) -> Progress {
        self.asked.send((None, work)).unwrap();
        Progress::Later
    }

    fn discard(&mut self) {
        self.file = None;
        fs::remove_file(&self.path).unwrap();
    }
}

/// With the firmware.
pub type With<F> = (ServerObject, DeviceObject, FirmwareUpdate<F>);

type Objects = With<Image>;

/// Tells the object what came of its work, and a server that waits or observes.
pub async fn finish<F: Firmware + Send + 'static>(
    client: &Client<With<F>>,
    work: Work,
    result: Result<(), Failure>,
) {
    let finished = move |objects: &mut With<F>| objects.2.finished(work, result);
    match client.with_objects(finished).await.unwrap() {
        Some((ticket, answer)) => client.answer(ticket, answer).await.unwrap(),
        None => client.values_changed(UPDATE).await.unwrap(),
    }
}

struct Device {
    leshan: LeshanServer,
    client: Client<Objects>,
    path: PathBuf,
    asked: UnboundedReceiver<(Option<String>, Work)>,
}

impl Drop for Device {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

impl Device {
    /// Registered with Leshan, which observes its State.
    async fn start(name: &str, result: UpdateResult) -> Self {
        let network = Network::new();
        let mut leshan = LeshanServer::start(&network).await;
        let file = format!("lwm2m-{}-{name}.img", std::process::id());
        let path = std::env::temp_dir().join(file);
        let (stored, mut pieces) = mpsc::unbounded_channel();
        let (asks, asked) = mpsc::unbounded_channel();
        let image = Image {
            path: path.clone(),
            file: None,
            largest: 0,
            stored,
            asked: asks,
        };
        let update = FirmwareUpdate::new(image)
            .with_pull([Protocol::Https])
            .with_result(result);
        let objects = (ServerObject::new(1, 300), DeviceObject::default(), update);
        let connector = UdpConnector::new("127.0.0.1:5683").unwrap();
        let (client, driver) = Client::new(connector, Register::new(NAME, 300), objects).unwrap();
        let mut events = client.events().unwrap();
        tokio::spawn(driver.run());
        let stores = client.clone();
        tokio::spawn(async move {
            while let Some(work) = pieces.recv().await {
                finish(&stores, work, Ok(())).await;
            }
        });
        client.register().await.unwrap();
        match soon("our client to register", events.recv()).await {
            Ok(ClientEvent::Client(Event::Registered)) => {}
            other => panic!("{other:?}"),
        }
        leshan.event("REGISTRATION", NAME).await;
        let device = Self {
            leshan,
            client,
            path,
            asked,
        };
        let observed = device.ask("POST", "/5/0/3/observe", "", None).await;
        assert_eq!(observed, "CONTENT(205)");
        device
    }

    /// Has Leshan send a request, and returns the status of the answer.
    async fn ask(&self, method: &str, path: &str, format: &str, body: Option<&Json>) -> String {
        let path = format!("/api/clients/{NAME}{path}?timeout=60{format}");
        let (status, answer) = self.leshan.request(method, &path, body).await;
        assert_eq!(status, 200, "{method} {path}: {answer}");
        answer["status"].as_str().unwrap().into()
    }

    async fn push(&self, image: &[u8], format: &str) -> String {
        let hex: String = image.iter().map(|byte| format!("{byte:02x}")).collect();
        let node = json!({"id": 0, "kind": "singleResource", "type": "opaque", "value": hex});
        let format = format!("&format={format}");
        self.ask("PUT", "/5/0/0", &format, Some(&node)).await
    }

    async fn write_uri(&self, uri: &str) -> String {
        let node = json!({"id": 1, "kind": "singleResource", "type": "string", "value": uri});
        self.ask("PUT", "/5/0/1", "", Some(&node)).await
    }

    async fn update(&self) -> String {
        self.ask("POST", "/5/0/2", "", None).await
    }

    async fn read(&self, resource: u16) -> Json {
        let path = format!("/api/clients/{NAME}/5/0/{resource}");
        let (_, mut answer) = self.leshan.request("GET", &path, None).await;
        assert_eq!(answer["status"], "CONTENT(205)", "{answer}");
        answer["content"]["value"].take()
    }

    /// Waits until Leshan is told that the State is this.
    async fn state(&mut self, state: &str) {
        let event = self.leshan.event("NOTIFICATION", NAME).await;
        assert_eq!(event["res"], "/5/0/3");
        assert_eq!(event["val"]["value"], state, "{event}");
    }

    async fn asked(&mut self) -> (Option<String>, Work) {
        soon("our client to be asked", self.asked.recv())
            .await
            .unwrap()
    }
}

/// It repeats nothing that is as long as a block.
pub fn image(length: usize) -> Vec<u8> {
    let words = (0u32..).flat_map(|index| index.wrapping_mul(0x9e37_79b9).to_be_bytes());
    words.take(length).collect()
}

#[tokio::test]
async fn leshan_pushes_a_package_of_several_hundred_kib_and_has_it_installed() {
    let mut device = Device::start("push", UpdateResult::Initial).await;
    let image = image(400 * 1024 + 7);
    for format in ["OPAQUE", "TLV"] {
        assert_eq!(device.push(&image, format).await, "CHANGED(204)");
        device.state("1").await;
        device.state("2").await;
        assert!(fs::read(&device.path).unwrap() == image, "{format}");
        let largest = |objects: &mut Objects| objects.2.firmware.largest;
        assert!(device.client.with_objects(largest).await.unwrap() <= 1024);

        assert_eq!(device.update().await, "CHANGED(204)");
        device.state("3").await;
        assert_eq!(device.update().await, "METHOD_NOT_ALLOWED(405)");
        let (uri, work) = device.asked().await;
        assert_eq!(uri, None);
        finish(&device.client, work, Ok(())).await;
        device.state("0").await;
        assert_eq!(device.read(5).await, "1");
    }
}

#[tokio::test]
async fn leshan_cancels_an_update() {
    let mut device = Device::start("cancel", UpdateResult::Initial).await;
    let image = image(5000);
    for with_uri in [false, true] {
        assert_eq!(device.push(&image, "OPAQUE").await, "CHANGED(204)");
        device.state("1").await;
        device.state("2").await;
        let cancelled = match with_uri {
            true => device.write_uri("").await,
            false => device.push(&[], "OPAQUE").await,
        };
        assert_eq!(cancelled, "CHANGED(204)");
        device.state("0").await;
        assert_eq!(device.read(5).await, "0");
        assert!(!device.path.exists());
        assert_eq!(device.update().await, "METHOD_NOT_ALLOWED(405)");
    }
}

#[tokio::test]
async fn leshan_gives_a_uri_and_our_client_says_how_it_went() {
    // As after an update that worked.
    let mut device = Device::start("pull", UpdateResult::Success).await;
    assert_eq!(device.read(5).await, "1");
    assert_eq!(device.read(9).await, "2");
    let uri = "https://example.com/firmware.img";
    assert_eq!(device.write_uri(uri).await, "CHANGED(204)");
    device.state("1").await;
    assert_eq!(device.read(1).await, uri);
    let (fetched, work) = device.asked().await;
    assert_eq!(fetched.as_deref(), Some(uri));
    // The application fetches it here.
    fs::write(&device.path, image(100)).unwrap();
    finish(&device.client, work, Err(Failure::IntegrityCheckFailed)).await;
    device.state("0").await;
    assert_eq!(device.read(5).await, "5");

    let other = device.write_uri("coap://example.com/firmware.img").await;
    assert_eq!(other, "CHANGED(204)");
    assert_eq!(device.read(5).await, "9");
}
