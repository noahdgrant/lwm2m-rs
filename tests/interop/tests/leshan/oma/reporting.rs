//! Reporting (301 to 311), on each object that has a case for it (710, 810, 901 to 910).

use lwm2m_client::{
    Event, SendValuesError,
    objects::{ConnectivityMonitoring, ConnectivityStatistics, Location},
};
use lwm2m_core::{
    data::{DataFormat, Node, Value},
    links::Version,
    registration::ProtocolVersion,
    status::StatusCode,
};
use lwm2m_tokio::ClientError;

use super::{Device, SENML, VERSIONS, node, of_objects, path, table::IDENTITY};

const VOLTAGES: &str = "/3/0/7";
const CURRENTS: &str = "/3/0/8";
/// Lifetime, Error Code and Supported Binding and Modes, by their paths.
const SEVERAL: [&str; 3] = ["/1/0/1", "/3/0/11/0", "/3/0/16"];

fn several() -> Vec<Node> {
    vec![
        node("/1/0/1", 86400),
        node("/3/0/11/0", 0),
        node("/3/0/16", "U"),
    ]
}

impl Device {
    async fn set_periods(&self, at: &str, periods: &str) {
        let written = self.asker.write_attributes(at, periods).await;
        assert_eq!(written, Ok(()), "{at}");
    }
}

/// Cases 301, 302 and 303, which begin in the same way.
async fn observes_the_batteries(mut device: Device) {
    let sources = [node("/3/0/6/0", 1), node("/3/0/6/1", 2)];
    assert_eq!(device.read("/3/0/6", None).await, sources);
    let voltages = [node("/3/0/7/0", 3800), node("/3/0/7/1", 5000)];
    let currents = [node("/3/0/8/0", 125), node("/3/0/8/1", 900)];
    device.set_periods(VOLTAGES, "pmin=1&pmax=2").await;
    device.set_periods(CURRENTS, "pmin=1&pmax=3").await;
    for at_once in [false, true] {
        for (at, values) in [(VOLTAGES, &voltages), (CURRENTS, &currents)] {
            assert_eq!(device.asker.observe(&[at], None).await, values);
        }
        // Nothing changes, and they come all the same.
        for (at, values) in [(VOLTAGES, &voltages), (CURRENTS, &currents)].repeat(2) {
            assert_eq!(device.asker.notified(&[at]).await, values);
        }
        device
            .asker
            .stop_observing(&[VOLTAGES], false, at_once)
            .await;
        let ended = |at| Event::ObservationEnded(path(at));
        device.happens(&ended(VOLTAGES)).await;
        // The other goes on.
        assert_eq!(device.asker.notified(&[CURRENTS]).await, currents);
        device
            .asker
            .stop_observing(&[CURRENTS], false, at_once)
            .await;
        device.happens(&ended(CURRENTS)).await;
    }
}

#[tokio::test]
async fn leshan_observes_our_client_as_in_the_oma_cases() {
    for version in VERSIONS {
        observes_the_batteries(Device::of_leshan(version).await).await;
    }
}

#[tokio::test]
async fn we_observe_our_client_as_in_the_oma_cases() {
    for version in VERSIONS {
        observes_the_batteries(Device::of_ours(version).await).await;
    }
}

impl Device {
    async fn stop_observing_several(&mut self, at: &[&str]) {
        self.asker.stop_observing(at, true, true).await;
        let mut ended: Vec<_> = at.iter().copied().map(path).collect();
        ended.sort();
        self.happens_as("the end", |event| {
            matches!(event, Event::CompositeObservationEnded { paths, .. } if *paths == ended)
        })
        .await;
    }
}

/// Cases 304, 305 and 310.
async fn observes_several(device: &mut Device) {
    device.set_periods("/1/0/1", "pmin=1&pmax=2").await;
    for format in SENML {
        let format = Some(format);
        assert_eq!(device.asker.observe(&SEVERAL, format).await, several());
        for _ in 0..2 {
            assert_eq!(device.asker.notified(&SEVERAL).await, several());
        }
        device.stop_observing_several(&SEVERAL).await;
    }

    // Here the period comes while they are observed.
    let both = ["/1/0/3", "/3"];
    let mut expected = Vec::from([node("/1/0/3", 10)]);
    expected.extend(device.read("/3", None).await);
    let format = Some(DataFormat::SenmlCbor);
    assert_eq!(device.asker.observe(&both, format).await, expected);
    device.set_periods("/3", "pmax=2").await;
    for _ in 0..3 {
        assert_eq!(device.asker.notified(&both).await, expected);
    }
    device.stop_observing_several(&both).await;
}

fn identity(instance: u16, texts: [&str; 4]) -> Vec<Node> {
    let texts = (0..).zip(texts);
    let node = |(id, text): (u16, &str)| node(&format!("/16/{instance}/0/{id}"), text);
    texts.map(node).collect()
}

/// Cases 308 and 309.
async fn observes_instances_that_come_and_go(device: &mut Device) {
    const BOTH: [&str; 2] = ["/16/0", "/16/1"];
    let format = Some(DataFormat::SenmlCbor);
    assert_eq!(device.asker.delete("/16/0").await, Ok(()));
    let first = identity(0, ["aa", "bb", "cc", "dd"]);
    let created = device.asker.create(16, &first, format).await;
    assert_eq!(created, Ok(Some(0)));
    device.set_periods("/16/0", "pmin=1&pmax=2").await;
    assert_eq!(device.asker.observe(&BOTH, format).await, first);
    assert_eq!(device.asker.notified(&BOTH).await, first);

    let second = identity(1, ["11", "22", "33", "44"]);
    let created = device.asker.create(16, &second, format).await;
    assert_eq!(created, Ok(Some(1)));
    let all = [first.clone(), second].concat();
    // One may be on its way from before.
    while device.asker.notified(&BOTH).await != all {}
    assert_eq!(device.asker.notified(&BOTH).await, all);

    assert_eq!(device.asker.delete("/16/1").await, Ok(()));
    while device.asker.notified(&BOTH).await != first {}
    assert_eq!(device.asker.notified(&BOTH).await, first);
    device.stop_observing_several(&BOTH).await;
}

/// Cases 306, 307 and 311.
async fn sends(device: &mut Device) {
    let values = [node("/1/0/1", 86400), node("/3/0/11/0", 0)];
    for format in SENML {
        let sent = device.client.send_values(values.to_vec(), format).await;
        assert_eq!(sent, Ok(()), "{format:?}");
        assert_eq!(device.asker.sent().await, values);

        let mute = async |mute: bool| {
            let written = [node("/1/0/23", mute)];
            let written = device.asker.write("/1/0/23", &written, None).await;
            assert_eq!(written, Ok(()));
        };
        mute(true).await;
        let sent = device.client.send_values(values.to_vec(), format).await;
        assert_eq!(sent, Err(ClientError::Values(SendValuesError::Muted)));
        mute(false).await;
        let value = [node("/3/0/16", "U")];
        let sent = device.client.send_values(value.to_vec(), format).await;
        assert_eq!(sent, Ok(()), "{format:?}");
        // This is the next that the server gets.
        assert_eq!(device.asker.sent().await, value);
    }
}

async fn reports_several(mut device: Device) {
    observes_several(&mut device).await;
    observes_instances_that_come_and_go(&mut device).await;
    sends(&mut device).await;
}

#[tokio::test]
async fn leshan_observes_several_paths_of_our_client_as_in_the_oma_cases() {
    reports_several(Device::of_leshan(ProtocolVersion::V1_1).await).await;
}

#[tokio::test]
async fn we_observe_several_paths_of_our_client_as_in_the_oma_cases() {
    reports_several(Device::of_ours(ProtocolVersion::V1_1).await).await;
}

/// Case 701 and 710.
async fn reports_the_network(device: &mut Device) {
    let mut expected = vec![
        node("/4/0/0", 6),
        node("/4/0/1/0", 6),
        node("/4/0/1/1", 21),
        node("/4/0/2", -97),
        node("/4/0/3", 3),
        node("/4/0/4/0", "192.0.2.17"),
        node("/4/0/4/1", "2001:db8::17"),
        node("/4/0/5/0", "192.0.2.1"),
        node("/4/0/5/1", "2001:db8::1"),
        node("/4/0/6", 5),
        node("/4/0/7/0", "internet"),
        node("/4/0/7/1", "private"),
        node("/4/0/8", 12_345),
        node("/4/0/9", 1),
        node("/4/0/10", 1),
    ];
    assert_eq!(device.read("/4/0", None).await, expected);
    device.set_periods("/4/0", "pmin=1&pmax=2").await;
    assert_eq!(device.asker.observe(&["/4/0"], None).await, expected);
    for strength in [-110, -80] {
        let change =
            move |objects: &mut super::Objects| objects.monitoring.signal_strength = strength;
        let at = ConnectivityMonitoring::PATH.to_string();
        device.changed(&at, change).await;
        expected[3] = node("/4/0/2", i64::from(strength));
        while device.asker.notified(&["/4/0"]).await != expected {}
    }
    device.asker.stop_observing(&["/4/0"], false, true).await;
}

/// Cases 801 and 810.
async fn reports_the_location(device: &mut Device) {
    let mut expected = vec![
        node("/6/0/0", 43.5723),
        node("/6/0/1", 153.2176),
        node("/6/0/2", 140.0),
        node("/6/0/3", 100.0),
        node("/6/0/4", Value::Opaque(vec![0])),
        node("/6/0/5", Value::Time(1_367_491_215)),
        node("/6/0/6", 3.0),
    ];
    assert_eq!(device.read("/6/0", None).await, expected);
    device.set_periods("/6/0", "pmin=1&pmax=2").await;
    assert_eq!(device.asker.observe(&["/6/0"], None).await, expected);
    for (latitude, time) in [(43.6, 1_367_491_217), (43.7, 1_367_491_219)] {
        let change = move |objects: &mut super::Objects| {
            let position = objects.location.position.as_mut().unwrap();
            (position.latitude, position.timestamp) = (latitude, time);
        };
        device.changed(&Location::PATH.to_string(), change).await;
        expected[0] = node("/6/0/0", latitude);
        expected[5] = node("/6/0/5", Value::Time(time));
        while device.asker.notified(&["/6/0"]).await != expected {}
    }
    device.asker.stop_observing(&["/6/0"], false, true).await;
}

/// Cases 901, 905 and 910. The application counts.
async fn reports_the_statistics(device: &mut Device) {
    let of = |sent: i64, period: i64| {
        vec![
            node("/7/0/0", 0),
            node("/7/0/1", 0),
            node("/7/0/2", sent),
            node("/7/0/3", 0),
            node("/7/0/4", 0),
            node("/7/0/5", 0),
            node("/7/0/8", period),
        ]
    };
    let count =
        |sent| move |objects: &mut super::Objects| objects.statistics.data_sent = Some(sent);
    let at = ConnectivityStatistics::PATH.to_string();
    assert_eq!(device.asker.execute("/7/0/6").await, Ok(()));
    device
        .happens(&Event::Executed(ConnectivityStatistics::START))
        .await;
    device.changed(&at, count(12)).await;
    assert_eq!(device.asker.execute("/7/0/7").await, Ok(()));
    device
        .happens(&Event::Executed(ConnectivityStatistics::STOP))
        .await;
    assert_eq!(device.read("/7/0", None).await, of(12, 0));

    for period in [3600, 0] {
        let written = [node("/7/0/8", period)];
        let written = device.asker.write("/7/0/8", &written, None).await;
        assert_eq!(written, Ok(()));
        assert_eq!(device.read("/7/0", None).await, of(12, period));
    }

    device.set_periods("/7/0", "pmin=1&pmax=2").await;
    assert_eq!(device.asker.observe(&["/7/0"], None).await, of(12, 0));
    assert_eq!(device.asker.execute("/7/0/6").await, Ok(()));
    while device.asker.notified(&["/7/0"]).await != of(0, 0) {}
    for sent in [3, 7] {
        device.changed(&at, count(sent)).await;
        while device.asker.notified(&["/7/0"]).await != of(i64::from(sent), 0) {}
    }
    assert_eq!(device.asker.execute("/7/0/7").await, Ok(()));
    device.asker.stop_observing(&["/7/0"], false, true).await;
    device
        .happens(&Event::ObservationEnded(ConnectivityStatistics::PATH))
        .await;
}

/// Cases 270, 1630 and 1635, and 1900 and 1901.
async fn keeps_objects_of_the_application(device: &mut Device) {
    let asker = &device.asker;
    let before = asker.discover("/16/0").await.unwrap();
    let dimension = |links: &super::Links, at: &str| {
        let link = links.iter().find(|(path, _)| path == at);
        link.and_then(|(_, attributes)| attributes.get("dim").cloned())
    };
    assert_eq!(dimension(&before, "/16/0/0").as_deref(), Some("4"));
    let second = [node("/16/1/0/0", "device 2"), node("/16/1/0/1", "model 2")];
    let created = asker.create(16, &second, Some(DataFormat::Tlv)).await;
    assert_eq!(created, Ok(Some(1)));
    let after = asker.discover("/16/1").await.unwrap();
    assert_eq!(dimension(&after, "/16/1/0").as_deref(), Some("2"));
    let all = [identity(0, IDENTITY), second.to_vec()].concat();
    assert_eq!(device.read("/16", DataFormat::Tlv).await, all);
    for at in ["/16/0", "/16/1"] {
        assert_eq!(asker.delete(at).await, Ok(()));
    }
    let none = asker.discover("/16").await.unwrap();
    assert_eq!(super::bare(&none), ["/16"]);

    let found = asker.discover("/19").await.unwrap();
    // 1.0 is left out, as a client may (LwM2M 1.0.2, table 19).
    let (_, attributes) = &found[0];
    let version = match of_objects(device.version) {
        Version(1, 0) => None,
        version => Some(version.to_string()),
    };
    assert_eq!(attributes.get("ver"), version.as_ref(), "{found:?}");
    for at in ["/19", "/19/0", "/19/0/0"] {
        assert!(super::bare(&found).contains(&at), "{found:?}");
    }
    device.set_periods("/19/0/0", "pmin=1&pmax=2").await;
    let data = [node("/19/0/0/0", Value::Opaque(b"46.3".into()))];
    assert_eq!(device.asker.observe(&["/19/0/0"], None).await, data);
    for _ in 0..2 {
        assert_eq!(device.asker.notified(&["/19/0/0"]).await, data);
    }
    device.asker.stop_observing(&["/19/0/0"], false, true).await;
    let data = [node("/19/1/0/0", Value::Opaque(vec![1, 2, 255]))];
    assert_eq!(device.asker.write("/19/1/0", &data, None).await, Ok(()));
    assert_eq!(device.read("/19/1/0", None).await, data);
    assert_eq!(
        device.asker.read("/16/0", None).await,
        Err(StatusCode::NOT_FOUND)
    );
}

async fn reports_its_objects(mut device: Device) {
    reports_the_network(&mut device).await;
    reports_the_location(&mut device).await;
    reports_the_statistics(&mut device).await;
    keeps_objects_of_the_application(&mut device).await;
}

#[tokio::test]
async fn leshan_reads_and_observes_the_objects_of_our_client_as_in_the_oma_cases() {
    for version in VERSIONS {
        reports_its_objects(Device::of_leshan(version).await).await;
    }
}

#[tokio::test]
async fn we_read_and_observe_the_objects_of_our_client_as_in_the_oma_cases() {
    for version in VERSIONS {
        reports_its_objects(Device::of_ours(version).await).await;
    }
}
