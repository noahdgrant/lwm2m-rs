//! Registration (101 to 109) and device management (201 to 281, 651 to 685).

use std::time::Duration;

use lwm2m_client::{Event, Failure, objects::Device as DeviceObject};
use lwm2m_core::{
    data::{DataFormat, Node, Value},
    path::Path,
    registration::ProtocolVersion,
    status::StatusCode,
};
use lwm2m_interop::Network;
use lwm2m_server::{Config, Request};
use lwm2m_tokio::default_client_config;

use super::{Asker, Device, Links, SENML, bare, node, objects, path, register, table};
use crate::ours::NAME;

const TLV: Option<DataFormat> = Some(DataFormat::Tlv);

/// The Server object as the configuration C.3 has it, and Mute Send, in the order of the paths.
fn account() -> Vec<Node> {
    vec![
        node("/1/0/0", 1),
        node("/1/0/1", 86400),
        node("/1/0/2", 1),
        node("/1/0/3", 10),
        node("/1/0/5", 2),
        node("/1/0/6", false),
        node("/1/0/7", "U"),
        node("/1/0/23", false),
    ]
}

/// The Device object as the configuration C.6 has it.
fn device() -> Vec<Node> {
    vec![
        node("/3/0/0", "Example"),
        node("/3/0/1", "Model 1"),
        node("/3/0/2", "0001"),
        node("/3/0/3", "1.0"),
        node("/3/0/6/0", 1),
        node("/3/0/6/1", 2),
        node("/3/0/7/0", 3800),
        node("/3/0/7/1", 5000),
        node("/3/0/8/0", 125),
        node("/3/0/8/1", 900),
        node("/3/0/9", 80),
        node("/3/0/10", 15),
        node("/3/0/11/0", 0),
        node("/3/0/13", Value::Time(1_700_000_000)),
        node("/3/0/14", "+00:00"),
        node("/3/0/15", "Europe/London"),
        node("/3/0/16", "U"),
        node("/3/0/17", "meter"),
        node("/3/0/18", "2"),
        node("/3/0/19", "3"),
        node("/3/0/20", 0),
        node("/3/0/21", 64),
    ]
}

/// Those of `nodes` that are at these paths.
fn only(nodes: Vec<Node>, at: &[&str]) -> Vec<Node> {
    let at: Vec<Path> = at.iter().copied().map(path).collect();
    nodes
        .into_iter()
        .filter(|node| at.contains(&node.path))
        .collect()
}

/// The same with other values.
fn with(mut nodes: Vec<Node>, changed: &[Node]) -> Vec<Node> {
    for change in changed {
        let node = nodes.iter_mut().find(|node| node.path == change.path);
        *node.expect("it is there") = change.clone();
    }
    nodes
}

impl Device {
    /// With PUT: it replaces what is there.
    async fn write(&self, at: &str, nodes: &[Node], format: Option<DataFormat>) {
        let written = self.asker.write(at, nodes, format).await;
        assert_eq!(written, Ok(()), "{at} in {format:?}");
    }

    /// The values of an instance, with POST: the others stay.
    async fn update(&self, at: &str, nodes: &[Node], format: Option<DataFormat>) {
        let written = self.asker.update_instance(at, nodes, format).await;
        assert_eq!(written, Ok(()), "{at} in {format:?}");
    }

    /// The Update that follows when the server has written the lifetime.
    async fn updated_with(&mut self, lifetime: u32) {
        let seen = self.asker.updated().await;
        assert_eq!(seen.lifetime, lifetime);
        assert_eq!(seen.id, self.registration.id);
        self.happens(&Event::Updated).await;
    }
}

async fn case_101(device: &Device, version: &str) {
    let seen = &device.registration;
    assert_eq!(seen.lifetime, 86400);
    assert_eq!(seen.version, version);
    assert!(!seen.queue_mode);
    let all = [1, 3, 4, 6, 7, 10, 11, 12, 16, 19, 20];
    let objects: Vec<u16> = seen.objects.keys().copied().collect();
    assert_eq!(objects, all, "and no Security object");
    assert_eq!(seen.objects[&19], [0, 1]);
}

/// The Updates come in time by themselves, and without them the registration ends: that is in the
/// tests of the crates, with a time of their own.
async fn case_102_and_107(device: &mut Device) {
    for lifetime in [20, 120] {
        device
            .write("/1/0/1", &[node("/1/0/1", lifetime)], None)
            .await;
        device.updated_with(lifetime as u32).await;
    }
    // One that has no parameters.
    device.client.update().await.unwrap();
    device.updated_with(120).await;
}

async fn case_104(device: &mut Device) {
    assert_eq!(device.asker.execute("/1/0/8").await, Ok(()));
    let before = device.registration.clone();
    assert_eq!(device.asker.updated().await.id, before.id);
    device.happens(&Event::Updated).await;
}

async fn case_103(device: &mut Device) {
    match &device.asker {
        // It may see the De-register before it is done with the answer, and then says that the
        // request was cancelled.
        Asker::Leshan(leshan) => {
            let execute = format!("/api/clients/{NAME}/1/0/4");
            leshan.request("POST", &execute, None).await;
        }
        Asker::Ours { .. } => assert_eq!(device.asker.execute("/1/0/4").await, Ok(())),
    }
    device.asker.gone().await;
    // It is back after the Disable Timeout.
    let again = device.asker.registered().await;
    assert_ne!(again.id, device.registration.id);
    device.registration = again;
}

async fn case_241(device: &mut Device) {
    assert_eq!(device.asker.execute("/3/0/4").await, Ok(()));
    device.happens(&Event::Executed(DeviceObject::REBOOT)).await;
    // The application of the device starts anew.
    let connector = lwm2m_tokio::UdpConnector::new("127.0.0.1:5683").unwrap();
    let parameters = register(ProtocolVersion::V1_1);
    let objects = objects(lwm2m_core::links::Version(1, 1));
    let (client, driver) = lwm2m_tokio::Client::new(connector, parameters, objects).unwrap();
    device.events = client.events().unwrap();
    device.client = client;
    tokio::spawn(driver.run());
    device.client.register().await.unwrap();
    device.happens(&Event::Registered).await;
    let again = device.asker.registered().await;
    assert_ne!(again.id, device.registration.id);
    device.registration = again;
}

async fn registers_and_manages_the_registration(mut device: Device) {
    case_101(&device, "1.1").await;
    case_102_and_107(&mut device).await;
    case_104(&mut device).await;
    case_103(&mut device).await;
    case_241(&mut device).await;
}

#[tokio::test]
async fn leshan_manages_the_registration_of_our_client_as_in_the_oma_cases() {
    registers_and_manages_the_registration(Device::of_leshan().await).await;
}

#[tokio::test]
async fn we_manage_the_registration_of_our_client_as_in_the_oma_cases() {
    registers_and_manages_the_registration(Device::of_ours().await).await;
}

/// Case 105. Leshan's server cannot forget a client.
#[tokio::test]
async fn our_client_registers_again_with_our_server_that_has_forgotten_it() {
    let mut device = Device::of_ours().await;
    device.write("/1/0/1", &[node("/1/0/1", 60)], None).await;
    device.updated_with(60).await;
    let Asker::Ours { server, .. } = &device.asker else {
        unreachable!();
    };
    let registrations = server.registrations().await.unwrap();
    server.remove(registrations[0].id).await.unwrap();
    device.client.update().await.unwrap();
    device
        .happens_as("the loss", |event| {
            matches!(event, Event::RegistrationLost(Failure::Refused { code, .. })
                if *code == StatusCode::NOT_FOUND)
        })
        .await;
    device.happens(&Event::Registered).await;
    let again = device.asker.registered().await;
    assert_ne!(again.id, device.registration.id);
    assert_eq!(again.objects, device.registration.objects);
    assert_eq!(again.lifetime, 60);
}

/// Cases 108 and 109. That our server sends nothing to a device that sleeps, and when it takes one
/// to sleep, is in the tests of the crates.
#[tokio::test]
async fn our_server_keeps_a_read_until_our_client_in_queue_mode_is_awake() {
    const AWAKE: Duration = Duration::from_millis(500);
    let _network = Network::new();
    let mut config = Config::default();
    config.awake_time = AWAKE;
    let asker = Asker::ours("127.0.0.1:5683", config).await;
    let mut parameters = register(ProtocolVersion::V1_1);
    parameters.queue_mode = true;
    let mut config = default_client_config();
    config.awake_time = AWAKE;
    let mut device = Device::start(asker, parameters, config).await;
    assert!(device.registration.queue_mode);

    device.write("/1/0/1", &[node("/1/0/1", 240)], None).await;
    device.updated_with(240).await;
    let Asker::Ours { server, events, .. } = &mut device.asker else {
        unreachable!();
    };
    loop {
        if let lwm2m_server::Event::FellAsleep(_) = crate::ours::next(events).await {
            break;
        }
    }
    let (read, ()) = tokio::join!(server.send(NAME, Request::read(path("/1/0/1"))), async {
        let registration = server.by_endpoint(NAME).await.unwrap().unwrap();
        assert!(registration.is_asleep());
        device.client.update().await.unwrap();
        let mut woken = async || crate::ours::next(events).await;
        assert!(matches!(woken().await, lwm2m_server::Event::Updated(_)));
        assert!(matches!(woken().await, lwm2m_server::Event::Awoke(_)));
    });
    let read = read.unwrap().content;
    let lifetime = Vec::from([node("/1/0/1", 240)]);
    assert_eq!(read, lwm2m_server::Content::Nodes(lifetime));
}

/// Cases 201, 203, 204 as TLV, 211, 222 to 225, 229, 231, 232, 235 to 237, 280, 281 and 652.
async fn reads(device: Device) {
    for (at, expected) in [
        ("/3/0/0", node("/3/0/0", "Example")),
        ("/3/0/1", node("/3/0/1", "Model 1")),
        ("/3/0/2", node("/3/0/2", "0001")),
        ("/3/0/3", node("/3/0/3", "1.0")),
    ] {
        for format in [Some(DataFormat::Text), None] {
            assert_eq!(
                device.read(at, format).await,
                std::slice::from_ref(&expected)
            );
        }
    }
    assert_eq!(device.read("/3/0", TLV).await, self::device());
    for (at, expected) in [
        ("/1/0/0", node("/1/0/0", 1)),
        ("/1/0/6", node("/1/0/6", false)),
        ("/1/0/7", node("/1/0/7", "U")),
    ] {
        assert_eq!(device.read(at, DataFormat::Cbor).await, [expected]);
    }

    // Without an Accept our client chooses, and our server sees what.
    let formats = SENML.map(Some).into_iter().chain([None, TLV]);
    for format in formats {
        for at in ["/1", "/1/0"] {
            assert_eq!(device.read(at, format).await, account(), "{format:?}");
        }
        for at in ["/3", "/3/0"] {
            assert_eq!(device.read(at, format).await, self::device(), "{format:?}");
        }
        let error = [node("/3/0/11/0", 0)];
        assert_eq!(device.read("/3/0/11/0", format).await, error);
    }
    for at in ["/1/0/0", "/1/0/1", "/1/0/6", "/1/0/7", "/3/0/16"] {
        let all = [account(), self::device()].concat();
        for format in [
            None,
            Some(DataFormat::SenmlJson),
            Some(DataFormat::SenmlCbor),
        ] {
            assert_eq!(device.read(at, format).await, only(all.clone(), &[at]));
        }
    }
    if let Asker::Ours { server, .. } = &device.asker {
        for at in ["/1", "/3"] {
            let answer = server.send(NAME, Request::read(path(at))).await.unwrap();
            assert!(SENML.map(Some).contains(&answer.format), "{answer:?}");
        }
    }

    let composite = async |at: &[&str], format| device.asker.read_composite(at, format).await;
    let all = [account(), self::device()].concat();
    for format in SENML {
        // Leshan's server has the same value once for each path that it is at.
        let read = composite(&["/3", "/1/0"], format).await.unwrap();
        assert_eq!(read, all);
        let read = composite(&["/1/0/1", "/3/0/11/0"], format).await;
        assert_eq!(read, Ok(only(all.clone(), &["/1/0/1", "/3/0/11/0"])));
        let mut expected = account();
        expected.extend([node("/3/0/11/0", 0), node("/3/0/16", "U")]);
        let read = composite(&["/3/0/16", "/3/0/11/0", "/1/0"], format).await;
        assert_eq!(read, Ok(expected));
        // It has no such resource, nor the last two objects.
        let read = composite(&["/1/0/1", "/1/0/7", "/1/0/10"], format).await;
        assert_eq!(read, Ok(only(all.clone(), &["/1/0/1", "/1/0/7"])));
        let missing = ["/1/0", "/3/0/11/0", "/3339/0/5522", "/3353/0/6030"];
        let mut expected = account();
        expected.push(node("/3/0/11/0", 0));
        assert_eq!(composite(&missing, format).await, Ok(expected));
    }
    if let Asker::Ours { .. } = &device.asker {
        // A value that is at several of the paths comes for each or once, as the device wants.
        let paths = ["/3", "/1/0", "/1/0/1", "/3/0/11/0"];
        let mut read = composite(&paths, DataFormat::SenmlCbor).await.unwrap();
        read.dedup();
        assert_eq!(read, all);
        // Executable: nothing to read.
        let read = composite(&["/1/0/1", "/1/0/7", "/1/0/8"], DataFormat::SenmlCbor).await;
        assert_eq!(read, Ok(only(all.clone(), &["/1/0/1", "/1/0/7"])));
        let mut everything = Vec::new();
        for object in device.registration.objects.keys() {
            let at = format!("/{object}");
            everything.extend(device.read(&at, DataFormat::SenmlCbor).await);
        }
        for format in SENML {
            let read = composite(&["/"], format).await;
            assert_eq!(read.as_ref(), Ok(&everything));
        }
    }
}

#[tokio::test]
async fn leshan_reads_our_client_as_in_the_oma_cases() {
    reads(Device::of_leshan().await).await;
}

#[tokio::test]
async fn we_read_our_client_as_in_the_oma_cases() {
    reads(Device::of_ours().await).await;
}

/// Cases 205 and 212, each resource by itself.
async fn writes_resources(device: &Device) {
    let changed = [
        node("/1/0/2", 101),
        node("/1/0/3", 1010),
        node("/1/0/5", 2000),
        node("/1/0/6", true),
    ];
    for format in [DataFormat::Text, DataFormat::Cbor] {
        for node in &changed {
            let at = node.path.to_string();
            device
                .write(&at, std::slice::from_ref(node), Some(format))
                .await;
        }
        let expected = with(account(), &changed);
        for read in [TLV, None] {
            assert_eq!(device.read("/1/0", read).await, expected, "{format:?}");
        }
        for node in only(account(), &["/1/0/2", "/1/0/3", "/1/0/5", "/1/0/6"]) {
            let at = node.path.to_string();
            device.write(&at, &[node], Some(format)).await;
        }
        assert_eq!(device.read("/1/0", TLV).await, account(), "{format:?}");
    }
}

/// Cases 215 and 651, and 220 with a client of LwM2M 1.0.
async fn writes_instances(device: &Device, format: DataFormat, binding: &str) {
    let format = Some(format);
    let before = device.read("/1/0", format).await;
    let changed = [
        node("/1/0/2", 101),
        node("/1/0/3", 1010),
        node("/1/0/5", 2000),
        node("/1/0/6", true),
        node("/1/0/7", binding),
    ];
    device.update("/1/0", &changed, format).await;
    let expected = with(before.clone(), &changed);
    assert_eq!(device.read("/1/0", format).await, expected);
    // All but the ID, which no server can write.
    device.write("/1/0", &before[1..], format).await;
    assert_eq!(device.read("/1/0", format).await, before);

    let before = device.read("/3/0", format).await;
    let changed = [
        node("/3/0/13", Value::Time(1_367_491_215)),
        node("/3/0/14", "+02:00"),
        node("/3/0/15", "Europe/Paris"),
    ];
    device.update("/3/0", &changed, format).await;
    let expected = with(before.clone(), &changed);
    assert_eq!(device.read("/3/0", format).await, expected);
    let initial = only(before.clone(), &["/3/0/13", "/3/0/14", "/3/0/15"]);
    device.write("/3/0", &initial, format).await;
    assert_eq!(device.read("/3/0", format).await, before);
}

/// Cases 226, 227, 233 and 234: each new lifetime is in an Update that follows.
async fn writes_the_lifetime(device: &mut Device) {
    for format in [
        None,
        Some(DataFormat::SenmlCbor),
        Some(DataFormat::SenmlJson),
    ] {
        let changed = [node("/1/0/1", 61), node("/1/0/6", true)];
        device.update("/1/0", &changed, format).await;
        device.updated_with(61).await;
        let expected = with(account(), &changed);
        assert_eq!(device.read("/1", format).await, expected);

        let longer = [node("/1/0/1", 63)];
        device.write("/1/0/1", &longer, format).await;
        device.updated_with(63).await;
        assert_eq!(device.read("/1/0/1", format).await, longer);

        let identity = [node("/16/0/0/0", "written")];
        device.write("/16/0/0/0", &identity, format).await;
        let read = device.read("/16", format).await;
        assert_eq!(read[0], identity[0]);
        // Case 228: only that one.
        assert_eq!(read[1], node("/16/0/0/1", table::IDENTITY[1]));
        assert_eq!(read.len(), 4);
        assert_eq!(device.read("/16/0/0/0", format).await, identity);

        device.update("/1/0", &account()[1..], format).await;
        device.updated_with(86400).await;
        assert_eq!(device.read("/1/0", format).await, account());
    }
}

/// Cases 230 and 257.
async fn writes_several_at_once(device: &mut Device) {
    for format in SENML {
        let changed = [
            node("/1/0/1", 61),
            node("/1/0/6", true),
            node("/16/0/0/0", "aa"),
            node("/16/0/0/1", "bb"),
            node("/16/0/0/2", "cc"),
            node("/16/0/0/3", "dd"),
        ];
        let written = device.asker.write_composite(&changed, format).await;
        assert_eq!(written, Ok(()), "{format:?}");
        device.updated_with(61).await;
        let expected = with(account(), &changed[..2]);
        assert_eq!(device.read("/1", format).await, expected);
        assert_eq!(device.read("/16", format).await, changed[2..]);

        let changed = [
            node("/1/0/2", 101),
            node("/1/0/6", false),
            node("/3/0/13", Value::Time(0)),
        ];
        let written = device.asker.write_composite(&changed, format).await;
        assert_eq!(written, Ok(()), "{format:?}");
        let expected = with(expected, &changed[..2]);
        assert_eq!(device.read("/1", format).await, expected);
        let read = device.read("/3", format).await;
        assert_eq!(read, with(self::device(), &changed[2..]));
        device.update("/1/0", &account()[1..], Some(format)).await;
        device.updated_with(86400).await;
    }
}

/// Cases 221, 256, 680 and 685.
async fn is_refused(device: &Device) {
    let asker = &device.asker;
    let unauthorized = StatusCode::UNAUTHORIZED;
    assert_eq!(asker.read("/0", None).await, Err(unauthorized));
    let uri = [node("/0/0/0", "coap://example.com")];
    assert_eq!(asker.write("/0/0/0", &uri, None).await, Err(unauthorized));
    let attributes = asker.write_attributes("/0", "pmin=30&pmax=45").await;
    assert_eq!(attributes, Err(unauthorized));

    let not_allowed = StatusCode::METHOD_NOT_ALLOWED;
    let id = [node("/1/0/0", 123)];
    assert_eq!(asker.write("/1/0/0", &id, None).await, Err(not_allowed));
    assert_eq!(device.read("/1/0/0", None).await, [node("/1/0/0", 1)]);
    let offset = [node("/3/1/14", "+01:00")];
    assert_eq!(asker.create(3, &offset, TLV).await, Err(not_allowed));
    assert_eq!(asker.delete("/3/0").await, Err(not_allowed));
    assert_eq!(device.read("/3/0/0", None).await.len(), 1);
}

async fn writes(mut device: Device) {
    writes_resources(&device).await;
    writes_instances(&device, DataFormat::Tlv, "U").await;
    writes_the_lifetime(&mut device).await;
    writes_several_at_once(&mut device).await;
    is_refused(&device).await;
}

#[tokio::test]
async fn leshan_writes_to_our_client_as_in_the_oma_cases() {
    writes(Device::of_leshan().await).await;
}

#[tokio::test]
async fn we_write_to_our_client_as_in_the_oma_cases() {
    writes(Device::of_ours().await).await;
}

/// Cases 101, 204, 215, 220 and 651 with a client of LwM2M 1.0, which alone has that JSON.
async fn speaks_1_0(device: Device) {
    case_101(&device, "1.0").await;
    let json = DataFormat::Json;
    assert_eq!(device.read("/3/0", json).await, self::device());
    for format in [DataFormat::Tlv, json] {
        writes_instances(&device, format, "UQ").await;
    }
}

#[tokio::test]
async fn leshan_asks_our_client_of_1_0_as_in_the_oma_cases() {
    speaks_1_0(Device::of_leshan_as(ProtocolVersion::V1_0).await).await;
}

#[tokio::test]
async fn we_ask_our_client_of_1_0_as_in_the_oma_cases() {
    speaks_1_0(Device::of_ours_as(ProtocolVersion::V1_0).await).await;
}

/// What is set on one path of these links.
fn set<'a>(links: &'a Links, at: &str) -> Vec<(&'a str, &'a str)> {
    let link = links.iter().find(|(path, _)| path == at);
    let (_, attributes) = link.unwrap_or_else(|| panic!("{at} in {links:?}"));
    let attributes = attributes.iter();
    attributes
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect()
}

/// Case 260.
async fn discovers_the_device(device: &Device) {
    let asker = &device.asker;
    let all = asker.discover("/3").await.unwrap();
    let resources = [0, 1, 2, 3, 4, 6, 7, 8, 9, 11, 16].map(|id| format!("/3/0/{id}"));
    for at in ["/3".into(), "/3/0".into()].iter().chain(&resources) {
        assert!(bare(&all).contains(&at.as_str()), "{at} in {all:?}");
    }
    let written = asker.write_attributes("/3", "pmin=10&pmax=200").await;
    assert_eq!(written, Ok(()));
    let first = asker.discover("/3/0").await.unwrap();
    for at in ["/3/0".into()].iter().chain(&resources) {
        let expected: &[_] = match at.as_str() {
            "/3/0/6" | "/3/0/7" | "/3/0/8" => &[("dim", "2")],
            "/3/0/11" => &[("dim", "1")],
            _ => &[],
        };
        assert_eq!(set(&first, at), expected, "{at}");
    }
    let written = asker.write_attributes("/3/0/7", "lt=1&gt=6&st=1").await;
    assert_eq!(written, Ok(()));
    let second = asker.discover("/3/0").await.unwrap();
    let thresholds = [("dim", "2"), ("gt", "6"), ("lt", "1"), ("st", "1")];
    assert_eq!(set(&second, "/3/0/7"), thresholds);
    let others = |links: &Links| -> Links {
        let others = links.iter().filter(|(at, _)| at != "/3/0/7");
        others.cloned().collect()
    };
    assert_eq!(others(&second), others(&first));
    let voltage = asker.discover("/3/0/7").await.unwrap();
    let with_periods = [
        ("dim", "2"),
        ("gt", "6"),
        ("lt", "1"),
        ("pmax", "200"),
        ("pmin", "10"),
        ("st", "1"),
    ];
    assert_eq!(set(&voltage, "/3/0/7"), with_periods);
}

/// Case 261.
async fn discovers_a_resource_with_instances(device: &Device) {
    let asker = &device.asker;
    let found = asker.discover("/3/0/11").await.unwrap();
    assert_eq!(bare(&found), ["/3/0/11", "/3/0/11/0"]);
    assert_eq!(set(&found, "/3/0/11"), [("dim", "1")]);
    for (at, attributes) in [
        ("/3", "pmin=10&pmax=200"),
        ("/3/0", "pmax=320"),
        ("/3/0/11/0", "pmax=100&epmin=1&epmax=20"),
    ] {
        assert_eq!(asker.write_attributes(at, attributes).await, Ok(()));
    }
    let found = asker.discover("/3/0/11").await.unwrap();
    let inherited = [("dim", "1"), ("pmax", "320"), ("pmin", "10")];
    assert_eq!(set(&found, "/3/0/11"), inherited);
    let own = [("epmax", "20"), ("epmin", "1"), ("pmax", "100")];
    assert_eq!(set(&found, "/3/0/11/0"), own);
}

#[tokio::test]
async fn leshan_discovers_our_client_as_in_the_oma_cases() {
    discovers_a_resource_with_instances(&Device::of_leshan().await).await;
}

#[tokio::test]
async fn leshan_discovers_the_attributes_of_our_client_as_in_the_oma_cases() {
    discovers_the_device(&Device::of_leshan().await).await;
}

#[tokio::test]
async fn we_discover_our_client_as_in_the_oma_cases() {
    discovers_a_resource_with_instances(&Device::of_ours().await).await;
}

#[tokio::test]
async fn we_discover_the_attributes_of_our_client_as_in_the_oma_cases() {
    discovers_the_device(&Device::of_ours().await).await;
}
