//! What the device uses of the network (1200 to 1350), and Event Log (2000 and 2001). The test cases
//! have other numbers and types for some resources of Cellular Connectivity and Event Log than the
//! OMA registry, which Leshan's server goes by. So only our server asks for these.

use lwm2m_client::Event;
use lwm2m_core::{
    data::{DataFormat, Node, Value},
    links::Version,
};
use lwm2m_interop::Network;
use lwm2m_server::Config;
use lwm2m_tokio::default_client_config;

use super::{Asker, Device, Objects, VERSIONS, bare, node, path, register};

const TLV: Option<DataFormat> = Some(DataFormat::Tlv);

fn cellular(version: Version) -> Vec<Node> {
    let mut nodes = vec![
        node("/10/0/4", 3600),
        node("/10/0/5", 600),
        node("/10/0/6", 40),
        node("/10/0/8", 20.48),
        node("/10/0/9", 51.2),
        node("/10/0/11/0", Value::ObjectLink(11, 0)),
    ];
    if version == Version(1, 1) {
        nodes.push(node("/10/0/13", Value::Unsigned(3)));
        nodes.push(node("/10/0/14", Value::Unsigned(1)));
    }
    nodes
}

/// Cases 1200 to 1204. The last is for version 1.0 of the object in the document for LwM2M 1.0, and for
/// 1.1 in the other. A client leaves out 1.0, as it may (LwM2M 1.0.2, table 19).
#[tokio::test]
async fn we_ask_our_client_of_its_cellular_network_as_in_the_oma_cases() {
    let of_objects = [Version(1, 0), Version(1, 1)];
    let all = VERSIONS.map(|of_client| of_objects.map(|version| (of_client, version)));
    for (of_client, version) in all.into_iter().flatten() {
        let _network = Network::new();
        let asker = Asker::ours("127.0.0.1:5683", Config::default()).await;
        let parameters = register(of_client);
        let config = default_client_config();
        let mut device = Device::with_objects(asker, parameters, config, version).await;
        let found = device.asker.discover("/10").await.unwrap();
        let (_, attributes) = &found[0];
        let said = attributes.get("ver").map(String::as_str);
        let mut expected = vec![
            "/10", "/10/0", "/10/0/4", "/10/0/5", "/10/0/6", "/10/0/8", "/10/0/9", "/10/0/11",
        ];
        if version == Version(1, 1) {
            assert_eq!(said, Some("1.1"));
            expected.extend(["/10/0/13", "/10/0/14"]);
        } else {
            assert_eq!(said, None);
        }
        assert_eq!(bare(&found), expected);
        assert_eq!(device.read("/10/0", TLV).await, cellular(version));

        let mut observed = vec!["/10/0/4", "/10/0/5", "/10/0/8", "/10/0/9"];
        if version == Version(1, 1) {
            let supported = [node("/10/0/13", Value::Unsigned(3))];
            assert_eq!(device.read("/10/0/13", TLV).await, supported);
            let active = [node("/10/0/14", Value::Unsigned(2))];
            let written = device.asker.write("/10/0/14", &active, TLV).await;
            assert_eq!(written, Ok(()));
            assert_eq!(device.read("/10/0/14", TLV).await, active);
            observed.extend(["/10/0/13", "/10/0/14"]);
        }
        for at in &observed {
            let written = device.asker.write_attributes(at, "pmin=1&pmax=2").await;
            assert_eq!(written, Ok(()));
        }
        let held = device.read("/10/0", TLV).await;
        let of = |at: &str| -> Vec<Node> {
            let at = path(at);
            held.iter()
                .filter(|node| node.path == at)
                .cloned()
                .collect()
        };
        for at in &observed {
            assert_eq!(device.asker.observe(&[at], None).await, of(at));
        }
        for at in observed.repeat(2) {
            assert_eq!(device.asker.notified(&[at]).await, of(at));
        }
    }
}

/// Cases 2000 and 2001.
async fn uses_the_event_log(device: Device) {
    let mut expected = vec![
        node("/20/0/4010", 0),
        node("/20/0/4011", "0,100"),
        node("/20/0/4013", 3),
        node("/20/0/4014", Value::Opaque(vec![0x61, 0x7C, 0xE3])),
    ];
    assert_eq!(device.read("/20/0", TLV).await, expected);
    let start = [node("/20/0/4011", "5,200")];
    let written = device.asker.write("/20/0/4011", &start, None).await;
    assert_eq!(written, Ok(()));
    assert_eq!(device.read("/20/0/4011", None).await, start);
    expected[1] = start[0].clone();
    assert_eq!(device.read("/20/0", TLV).await, expected);
}

#[tokio::test]
async fn we_use_the_event_log_of_our_client_as_in_the_oma_cases() {
    for version in VERSIONS {
        uses_the_event_log(Device::of_ours(version).await).await;
    }
}

/// Case 1250. The application of the device uses each profile that is enabled.
async fn adds_an_access_point(device: &mut Device) {
    let profile = [
        node("/11/1/0", "second"),
        node("/11/1/1", "internet"),
        node("/11/1/3", false),
        node("/11/1/4", 3),
    ];
    let created = device.asker.create(11, &profile, TLV).await;
    assert_eq!(created, Ok(Some(1)));
    device.happens(&Event::Created(path("/11/1"))).await;
    // The client has told the server by itself, and does so again when it is asked to.
    loop {
        let seen = device.asker.updated().await;
        if seen.objects[&11] == [0, 1] {
            break;
        }
    }
    assert_eq!(device.asker.execute("/1/0/8").await, Ok(()));
    assert_eq!(device.asker.updated().await.objects[&11], [0, 1]);

    let enabled = [node("/11/1/3", true)];
    let written = device.asker.write("/11/1/3", &enabled, None).await;
    assert_eq!(written, Ok(()));
    device.happens(&Event::Written(path("/11/1/3"))).await;
    let uses = |objects: &mut Objects| {
        let links = [(0, Value::ObjectLink(11, 0)), (1, Value::ObjectLink(11, 1))];
        let links = lwm2m_client::Contents::from_iter(links);
        objects.table(10).set(0, 11, links);
    };
    device.changed("/10/0/11", uses).await;
    let used = [
        node("/10/0/11/0", Value::ObjectLink(11, 0)),
        node("/10/0/11/1", Value::ObjectLink(11, 1)),
    ];
    assert_eq!(device.read("/10/0/11", TLV).await, used);
}

/// Case 1350. Without DTLS a client that has another address registers again, and sends no Update
/// (LwM2M Transport 1.1.1, section 6.4.3).
async fn changes_the_bearer(device: &mut Device) {
    const WLAN: i64 = 7;
    const LTE: i64 = 4;
    for (bearer, is_wlan) in [(WLAN, true), (LTE, false)] {
        let preferred = [node("/13/0/0/0", bearer)];
        if is_wlan {
            let created = device.asker.create(13, &preferred, TLV).await;
            assert_eq!(created, Ok(Some(0)));
            device.happens(&Event::Created(path("/13/0"))).await;
        } else {
            let written = device.asker.write("/13/0/0", &preferred, TLV).await;
            assert_eq!(written, Ok(()));
            device.happens(&Event::Written(path("/13/0/0"))).await;
        }
        // The application turns the radio on or off. It is then at another address.
        let turn = move |objects: &mut Objects| {
            objects.table(12).set(0, 1, is_wlan);
            objects.table(12).set(0, 3, i64::from(is_wlan));
        };
        device.client.with_objects(turn).await.unwrap();
        device.client.reconnect().await.unwrap();
        device.happens(&Event::Registered).await;
        let again = device.asker.registered().await;
        assert_ne!(again.id, device.registration.id);
        assert_ne!(again.port, device.registration.port);
        device.registration = again;

        let read = device.read("/12/0", TLV).await;
        for expected in [
            node("/12/0/1", is_wlan),
            node("/12/0/3", i64::from(is_wlan)),
        ] {
            assert!(read.contains(&expected), "{read:?}");
        }
        // Cellular Connectivity does not say whether it is in use, but which profiles are.
        let profiles = device.read("/10/0/11", TLV).await;
        assert!(!profiles.is_empty());
    }
}

async fn manages_the_connectivity(mut device: Device) {
    adds_an_access_point(&mut device).await;
    changes_the_bearer(&mut device).await;
}

#[tokio::test]
async fn leshan_manages_the_connectivity_of_our_client_as_in_the_oma_cases() {
    for version in VERSIONS {
        manages_the_connectivity(Device::of_leshan(version).await).await;
    }
}

#[tokio::test]
async fn we_manage_the_connectivity_of_our_client_as_in_the_oma_cases() {
    for version in VERSIONS {
        manages_the_connectivity(Device::of_ours(version).await).await;
    }
}
