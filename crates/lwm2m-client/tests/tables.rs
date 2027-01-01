//! The objects of this crate, compared with the tables of the specification.
#![cfg(all(feature = "access-control", feature = "firmware-update"))]

use std::collections::BTreeMap;

use lwm2m_client::{
    Object, Operations, Piece, Range, Resource,
    bootstrap::Change,
    firmware::{Firmware, FirmwareUpdate, Progress, Work},
    objects::{
        AccessControl, ConnectivityMonitoring, ConnectivityStatistics, Device, Location,
        NetworkBearer, Security, Server,
    },
};
use lwm2m_core::{links::Version, registration::ProtocolVersion};

struct Flash;

impl Firmware for Flash {
    fn store(&mut self, _: Piece, _: Work) -> Progress {
        Progress::Done
    }

    fn install(&mut self, _: Work) -> Progress {
        Progress::Done
    }
}

/// Such as `1 RW mandatory String 0..255`.
fn row(resource: &Resource) -> String {
    let mut words = vec![resource.id.to_string()];
    words.extend(match resource.operations {
        Operations::Read => Some("R".into()),
        Operations::Write => Some("W".into()),
        Operations::ReadWrite => Some("RW".into()),
        Operations::Execute => Some("E".into()),
        _ => None,
    });
    if resource.multiple {
        words.push("multiple".into());
    }
    if resource.mandatory {
        words.push("mandatory".into());
    }
    words.extend(resource.value_type.map(|kind| format!("{kind:?}")));
    words.extend(resource.range.map(|range| match range {
        Range::Within(min, max) => format!("{min}..{max}"),
        range => format!("{range:?}"),
    }));
    words.join(" ")
}

/// Compares an object with its table. `absent` has the optional resources that it never has.
fn compare(object: &impl Object, version: Version, multiple: bool, table: &str, absent: &str) {
    let definition = object.definition();
    let id = definition.id;
    assert_eq!(definition.version, version, "of object {id}");
    assert_eq!(definition.multiple, multiple, "of object {id}");
    let mut rows: Vec<_> = definition.resources.iter().map(row).collect();
    for row in absent.split(", ").filter(|row| !row.is_empty()) {
        assert!(!row.contains("mandatory"), "of object {id}: {row}");
        rows.push(row.into());
    }
    let number = |row: &String| row.split(' ').next().unwrap().parse::<u16>().unwrap();
    rows.sort_by_key(number);
    let table: Vec<_> = table.split(", ").collect();
    assert_eq!(rows, table, "of object {id}");
}

/// LwM2M Core 1.1, tables E.1-1 to E.8-2. The Short Server ID (10) of the Security object is from 1 to
/// 65534 there, which its definition does not say: some send another for a bootstrap server.
#[test]
fn the_objects_are_those_of_the_tables() {
    compare(
        &Security::default(),
        Version(1, 1),
        true,
        "0 mandatory String 0..255, 1 mandatory Boolean, 2 mandatory Integer 0..4, \
         3 mandatory Opaque, 4 mandatory Opaque, 5 mandatory Opaque, 6 Integer, 7 Opaque, \
         8 Opaque, 9 String, 10 Integer, 11 Integer, 12 Integer, 13 Unsigned 0..3, 14 String, \
         15 Unsigned 0..3, 16 multiple Unsigned, 17 ObjectLink",
        match cfg!(feature = "certificates") {
            true => "6 Integer, 7 Opaque, 8 Opaque, 9 String",
            false => {
                "6 Integer, 7 Opaque, 8 Opaque, 9 String, 13 Unsigned 0..3, 14 String, \
                 15 Unsigned 0..3, 16 multiple Unsigned"
            }
        },
    );
    compare(
        &Server::default(),
        Version(1, 1),
        true,
        "0 R mandatory Integer 1..65534, 1 RW mandatory Integer, 2 RW Integer, 3 RW Integer, 4 E, \
         5 RW Integer, 6 RW mandatory Boolean, 7 RW mandatory String, 8 E mandatory, 9 E, \
         10 RW ObjectLink, 11 R Unsigned 0..255, 12 R Time, 13 Unsigned, 14 Unsigned, 15 Boolean, \
         16 Boolean, 17 Unsigned, 18 Unsigned, 19 Unsigned, 20 Unsigned, 21 RW Boolean, \
         22 RW String, 23 RW Boolean",
        "10 RW ObjectLink, 12 R Time, 21 RW Boolean, 22 RW String",
    );
    compare(
        &AccessControl::default(),
        Version(1, 0),
        true,
        "0 R mandatory Integer 1..65534, 1 R mandatory Integer 0..65535, \
         2 RW multiple Integer 0..65535, 3 RW mandatory Integer 0..65535",
        "",
    );
    // With both, a server can write the time.
    let mut device = Device::default();
    device.clock = Some(|| 0);
    device.set_clock = Some(|_| Ok(()));
    compare(
        &device,
        Version(1, 1),
        false,
        "0 R String, 1 R String, 2 R String, 3 R String, 4 E mandatory, 5 E, \
         6 R multiple Integer 0..7, 7 R multiple Integer, 8 R multiple Integer, \
         9 R Integer 0..100, 10 R Integer, 11 R multiple mandatory Integer 0..8, 12 E, \
         13 RW Time, 14 RW String, 15 RW String, 16 R mandatory String, 17 R String, \
         18 R String, 19 R String, 20 R Integer 0..6, 21 R Integer, 22 R multiple ObjectLink",
        "22 R multiple ObjectLink",
    );
    compare(
        &ConnectivityMonitoring::new(NetworkBearer::NbIot, -97),
        Version(1, 2),
        false,
        "0 R mandatory Integer 0..50, 1 R multiple mandatory Integer 0..50, \
         2 R mandatory Integer, 3 R Integer, 4 R multiple mandatory String, \
         5 R multiple String, 6 R Integer 0..100, 7 R multiple String, 8 R Integer, \
         9 R Integer 0..999, 10 R Integer 0..999, 11 R Integer, 12 R Integer",
        "",
    );
    compare(
        &FirmwareUpdate::new(Flash),
        Version(1, 0),
        false,
        "0 W mandatory Opaque, 1 RW mandatory String 0..255, 2 E mandatory, \
         3 R mandatory Integer 0..3, 5 R mandatory Integer 0..9, 6 R String 0..255, \
         7 R String 0..255, 8 R multiple Integer 0..5, 9 R mandatory Integer 0..2",
        "",
    );
    compare(
        &Location::default(),
        Version(1, 0),
        false,
        "0 R mandatory Float, 1 R mandatory Float, 2 R Float, 3 R Float, 4 R Opaque, \
         5 R mandatory Time, 6 R Float",
        "",
    );
    compare(
        &ConnectivityStatistics::default(),
        Version(1, 0),
        false,
        "0 R Integer, 1 R Integer, 2 R Integer, 3 R Integer, 4 R Integer, 5 R Integer, \
         6 E mandatory, 7 E mandatory, 8 RW Integer",
        "",
    );
}

/// LwM2M 1.0.2, appendices E.1, E.2, E.4 and E.5.
#[test]
fn the_objects_of_a_client_of_1_0_are_those_of_its_tables() {
    let mut security = Security::default();
    security.client_is(ProtocolVersion::V1_0, None);
    compare(
        &security,
        Version(1, 0),
        true,
        "0 mandatory String 0..255, 1 mandatory Boolean, 2 mandatory Integer 0..4, \
         3 mandatory Opaque, 4 mandatory Opaque, 5 mandatory Opaque, 6 Integer, 7 Opaque, \
         8 Opaque, 9 String, 10 Integer, 11 Integer, 12 Integer",
        "6 Integer, 7 Opaque, 8 Opaque, 9 String",
    );
    let mut server = Server::default();
    server.client_is(ProtocolVersion::V1_0, None);
    compare(
        &server,
        Version(1, 0),
        true,
        "0 R mandatory Integer 1..65534, 1 RW mandatory Integer, 2 RW Integer, 3 RW Integer, 4 E, \
         5 RW Integer, 6 RW mandatory Boolean, 7 RW mandatory String, 8 E mandatory",
        "",
    );
    let mut device = Device::default();
    device.clock = Some(|| 0);
    device.set_clock = Some(|_| Ok(()));
    device.client_is(ProtocolVersion::V1_0, None);
    compare(
        &device,
        Version(1, 0),
        false,
        "0 R String, 1 R String, 2 R String, 3 R String, 4 E mandatory, 5 E, \
         6 R multiple Integer 0..7, 7 R multiple Integer, 8 R multiple Integer, \
         9 R Integer 0..100, 10 R Integer, 11 R multiple mandatory Integer 0..8, 12 E, \
         13 RW Time, 14 RW String, 15 RW String, 16 R mandatory String, 17 R String, \
         18 R String, 19 R String, 20 R Integer 0..6, 21 R Integer, 22 R multiple ObjectLink",
        "22 R multiple ObjectLink",
    );
    let mut network = ConnectivityMonitoring::new(NetworkBearer::NbIot, -97);
    network.client_is(ProtocolVersion::V1_0, None);
    compare(
        &network,
        Version(1, 0),
        false,
        "0 R mandatory Integer 0..50, 1 R multiple mandatory Integer 0..50, 2 R mandatory Integer, \
         3 R Integer, 4 R multiple mandatory String, 5 R multiple String, 6 R Integer 0..100, \
         7 R multiple String, 8 R Integer, 9 R Integer 0..999, 10 R Integer 0..999",
        "",
    );
    // Also after a bootstrap that writes it.
    network.configure([(0, Change::Replace(BTreeMap::new()))].into());
    assert_eq!(network.definition().version, Version(1, 0));
}

/// LwM2M Core 1.1, table E.5-2.
#[test]
fn a_network_has_its_number_in_the_table() {
    for (bearer, number) in [
        (NetworkBearer::Gsm, 0),
        (NetworkBearer::TdScdma, 1),
        (NetworkBearer::Wcdma, 2),
        (NetworkBearer::Cdma2000, 3),
        (NetworkBearer::WiMax, 4),
        (NetworkBearer::LteTdd, 5),
        (NetworkBearer::LteFdd, 6),
        (NetworkBearer::NbIot, 7),
        (NetworkBearer::Wlan, 21),
        (NetworkBearer::Bluetooth, 22),
        (NetworkBearer::Ieee802154, 23),
        (NetworkBearer::Ethernet, 41),
        (NetworkBearer::Dsl, 42),
        (NetworkBearer::Plc, 43),
    ] {
        assert_eq!(bearer as u8, number, "{bearer:?}");
    }
}
