//! Our server with Leshan's client, in the cases that this client has the objects for and does as the
//! specification has it. It has a Server object without Disable and a Device object of its own.

use lwm2m_core::{
    data::{DataFormat, Node},
    status::StatusCode,
};
use lwm2m_interop::{LeshanClient, Network};
use lwm2m_server::Config;

use super::{Asker, SENML, Seen, node};
use crate::ours::NAME;

const TLV: Option<DataFormat> = Some(DataFormat::Tlv);

struct Device {
    asker: Asker,
    leshan: LeshanClient,
    registration: Seen,
}

impl Device {
    async fn start(args: &[&str]) -> Self {
        let network = Network::new();
        let mut asker = Asker::ours("127.0.0.1:5683", Config::default()).await;
        let args = [&["-l", "86400"], args].concat();
        let mut leshan = LeshanClient::start(&network, "coap://127.0.0.1:5683", NAME, &args);
        let registration = asker.registered().await;
        leshan.wait_for_log("Registered with location").await;
        Self {
            asker,
            leshan,
            registration,
        }
    }

    async fn read(&self, at: &str, format: Option<DataFormat>) -> Vec<Node> {
        let read = self.asker.read(at, format).await;
        read.unwrap_or_else(|code| panic!("{at} in {format:?}: {code}"))
    }

    async fn has(&self, at: &str, format: Option<DataFormat>, expected: &[Node]) {
        let read = self.read(at, format).await;
        for node in expected {
            assert!(read.contains(node), "{node:?} in {format:?}: {read:?}");
        }
    }

    async fn write(&self, at: &str, nodes: &[Node], format: Option<DataFormat>) {
        let written = self.asker.write(at, nodes, format).await;
        assert_eq!(written, Ok(()), "{at} in {format:?}");
    }

    async fn updated_with(&mut self, lifetime: u32) {
        let seen = self.asker.updated().await;
        assert_eq!(
            (seen.lifetime, seen.id),
            (lifetime, self.registration.id.clone())
        );
    }
}

/// Its account, and what the cases ask of its Device object.
fn account() -> [Node; 4] {
    [
        node("/1/0/0", 123),
        node("/1/0/1", 86400),
        node("/1/0/6", false),
        node("/1/0/7", "U"),
    ]
}

fn device() -> [Node; 6] {
    [
        node("/3/0/0", "Leshan Demo Device"),
        node("/3/0/1", "Model 500"),
        node("/3/0/2", "LT-500-000-0001"),
        node("/3/0/3", "1.0.0"),
        node("/3/0/11/0", 0),
        node("/3/0/16", "UT"),
    ]
}

/// Cases 101, 102, 104, 107 and 241.
#[tokio::test]
async fn we_manage_the_registration_of_leshans_client_as_in_the_oma_cases() {
    let mut device = Device::start(&[]).await;
    let seen = &device.registration;
    assert_eq!((seen.lifetime, seen.version.as_str()), (86400, "1.1"));
    assert!(!seen.queue_mode && !seen.objects.contains_key(&0));
    assert_eq!(
        (&seen.objects[&1][..], &seen.objects[&3][..]),
        (&[0][..], &[0][..])
    );
    for lifetime in [20, 120] {
        let written = [node("/1/0/1", lifetime)];
        device.write("/1/0/1", &written, None).await;
        device.updated_with(lifetime as u32).await;
    }
    assert_eq!(device.asker.execute("/1/0/8").await, Ok(()));
    device.updated_with(120).await;

    assert_eq!(device.asker.execute("/3/0/4").await, Ok(()));
    device.asker.gone().await;
    let again = device.asker.registered().await;
    assert_ne!(again.id, device.registration.id);
}

/// Case 105.
#[tokio::test]
async fn leshans_client_registers_again_when_we_have_forgotten_it() {
    let mut device = Device::start(&[]).await;
    let Asker::Ours { server, .. } = &device.asker else {
        unreachable!();
    };
    let registrations = server.registrations().await.unwrap();
    server.remove(registrations[0].id).await.unwrap();
    device.leshan.command("update").await;
    let again = device.asker.registered().await;
    assert_ne!(again.id, device.registration.id);
    assert_eq!(again.objects, device.registration.objects);
}

/// Cases 201, 203, 211, 222 to 225, 229, 231, 232, 236, 237, 280 and 281.
#[tokio::test]
async fn we_read_leshans_client_as_in_the_oma_cases() {
    let device = Device::start(&[]).await;
    let (account, all) = (account(), self::device());
    for node in &all[..4] {
        let at = node.path.to_string();
        let read = device.read(&at, Some(DataFormat::Text)).await;
        assert_eq!(read, std::slice::from_ref(node));
    }
    for node in [&account[0], &account[2], &account[3]] {
        let at = node.path.to_string();
        let read = device.read(&at, Some(DataFormat::Cbor)).await;
        assert_eq!(read, std::slice::from_ref(node));
    }
    let formats = SENML.map(Some).into_iter().chain([None, TLV]);
    for format in formats {
        for at in ["/1", "/1/0"] {
            device.has(at, format, &account).await;
        }
        for at in ["/3", "/3/0"] {
            device.has(at, format, &all).await;
        }
        for node in account.iter().chain(&all[4..]) {
            let read = device.read(&node.path.to_string(), format).await;
            assert_eq!(read, std::slice::from_ref(node));
        }
    }
    for format in SENML {
        let composite = async |at: &[&str]| device.asker.read_composite(at, format).await.unwrap();
        let read = composite(&["/3/0/16", "/3/0/11/0", "/1/0"]).await;
        let expected = [&account[..], &all[4..]].concat();
        for node in expected {
            assert!(read.contains(&node), "{node:?}: {read:?}");
        }
        // The last has nothing to read.
        let read = composite(&["/1/0/1", "/1/0/7", "/1/0/8"]).await;
        assert_eq!(read, [account[1].clone(), account[3].clone()]);
        let missing = ["/1/0/1", "/3/0/11/0", "/3339/0/5522", "/3353/0/6030"];
        let expected = [account[1].clone(), all[4].clone()];
        assert_eq!(composite(&missing).await, expected);
    }
}

/// Cases 205, 212, 215, 226, 227, 230, 233 and 234.
#[tokio::test]
async fn we_write_to_leshans_client_as_in_the_oma_cases() {
    let mut device = Device::start(&[]).await;
    let values = [
        node("/1/0/2", 101),
        node("/1/0/3", 1010),
        node("/1/0/6", true),
    ];
    let initial = [node("/1/0/2", 1), node("/1/0/3", 10), node("/1/0/6", false)];
    for format in [DataFormat::Text, DataFormat::Cbor] {
        for written in [&values, &initial] {
            for node in written {
                let node = std::slice::from_ref(node);
                let at = node[0].path.to_string();
                device.write(&at, node, Some(format)).await;
            }
            device.has("/1/0", TLV, written).await;
        }
    }
    for format in [
        TLV,
        Some(DataFormat::SenmlCbor),
        Some(DataFormat::SenmlJson),
    ] {
        for written in [&values, &initial] {
            let updated = device.asker.update_instance("/1/0", written, format).await;
            assert_eq!(updated, Ok(()), "{format:?}");
            device.has("/1/0", format, written).await;
        }
        let written = [node("/1/0/1", 61), node("/1/0/6", true)];
        let updated = device.asker.update_instance("/1/0", &written, format).await;
        assert_eq!(updated, Ok(()), "{format:?}");
        device.updated_with(61).await;
        device.has("/1", format, &written).await;
        let written = [node("/1/0/1", 63)];
        device.write("/1/0/1", &written, format).await;
        device.updated_with(63).await;
        assert_eq!(device.read("/1/0/1", format).await, written);
    }
    for (format, lifetime) in SENML.into_iter().zip([61, 64]) {
        let written = [
            node("/1/0/1", lifetime),
            node("/1/0/6", true),
            node("/3/0/14", "+01:00"),
        ];
        let done = device.asker.write_composite(&written, format).await;
        assert_eq!(done, Ok(()), "{format:?}");
        device.updated_with(lifetime as u32).await;
        device.has("/1", Some(format), &written[..2]).await;
        device.has("/3", Some(format), &written[2..]).await;
    }
}

/// Cases 256 and 685. It has other codes for a Read of its Security object (221), and for a Create of
/// another Device (680).
#[tokio::test]
async fn leshans_client_refuses_us_as_in_the_oma_cases() {
    let device = Device::start(&[]).await;
    let asker = &device.asker;
    let not_allowed = StatusCode::METHOD_NOT_ALLOWED;
    let id = [node("/1/0/0", 12)];
    assert_eq!(asker.write("/1/0/0", &id, None).await, Err(not_allowed));
    assert_eq!(device.read("/1/0/0", None).await, account()[..1]);
    assert_eq!(asker.delete("/3/0").await, Err(not_allowed));
}

/// Cases 261, and 301 and 303. The values change here: what the client sends when a period is over has
/// the same number as what it has sent before, and is not fresh (RFC 7641, section 3.4).
#[tokio::test]
async fn we_observe_leshans_client_as_in_the_oma_cases() {
    let mut device = Device::start(&[]).await;
    let asker = &mut device.asker;
    for (at, attributes) in [
        ("/3", "pmin=1&pmax=200"),
        ("/3/0", "pmax=320"),
        ("/3/0/11/0", "pmax=100&epmin=1&epmax=20"),
    ] {
        let written = asker.write_attributes(at, attributes).await;
        assert_eq!(written, Ok(()), "{at}");
    }
    let links = asker.discover("/3/0/11").await.unwrap();
    let of = |at: &str| {
        let (_, attributes) = links.iter().find(|(link, _)| link == at).unwrap();
        let attributes = attributes.iter();
        let attributes = attributes.map(|(name, value)| format!("{name}={value}"));
        attributes.collect::<Vec<_>>().join("&")
    };
    // It leaves out what is set above, which the specification has in the answer for a resource
    // (LwM2M Core 1.1.1, section 6.3.2).
    assert_eq!(of("/3/0/11"), "dim=1");
    assert_eq!(of("/3/0/11/0"), "epmax=20&epmin=1&pmax=100");

    const OFFSET: &str = "/3/0/14";
    const TIMEZONE: &str = "/3/0/15";
    for at in [OFFSET, TIMEZONE] {
        assert_eq!(asker.observe(&[at], None).await.len(), 1);
    }
    for (offset, timezone) in [("+03:00", "Europe/Paris"), ("+04:00", "Europe/London")] {
        for (at, value) in [(OFFSET, offset), (TIMEZONE, timezone)] {
            let value = [node(at, value)];
            assert_eq!(asker.write(at, &value, None).await, Ok(()));
            assert_eq!(asker.notified(&[at]).await, value);
        }
    }
    asker.stop_observing(&[OFFSET], false, true).await;
    let value = [node(TIMEZONE, "Europe/Paris")];
    assert_eq!(asker.write(TIMEZONE, &value, None).await, Ok(()));
    assert_eq!(asker.notified(&[TIMEZONE]).await, value);
}
