//! Leshan's server with the objects of our client about its network and where it is.

use lwm2m_client::{
    Event,
    objects::{
        ConnectivityMonitoring, ConnectivityStatistics, Device as DeviceObject, Location,
        NetworkBearer, Position, Server as ServerObject,
    },
};
use lwm2m_core::{path::Path, registration::Register};
use lwm2m_interop::{LeshanServer, Network, soon};
use lwm2m_tokio::{Client, ClientEvent, UdpConnector};
use serde_json::{Value as Json, json};
use tokio::sync::broadcast::Receiver;

use crate::ours::NAME;

type Objects = (
    ServerObject,
    ConnectivityMonitoring,
    Location,
    ConnectivityStatistics,
    DeviceObject,
);

struct Device {
    leshan: LeshanServer,
    client: Client<Objects>,
    events: Receiver<ClientEvent>,
}

impl Device {
    async fn start() -> Self {
        let network = Network::new();
        let mut leshan = LeshanServer::start(&network).await;
        let mut monitoring = ConnectivityMonitoring::new(NetworkBearer::LteFdd, -97);
        monitoring.available_bearers = vec![NetworkBearer::LteFdd, NetworkBearer::Wlan];
        monitoring.ip_addresses = vec!["192.0.2.17".into()];
        monitoring.cell_id = Some(268_435_455);
        monitoring.signal_snr = Some(-3);
        monitoring.location_area = Some(65_535);
        let mut statistics = ConnectivityStatistics::default();
        statistics.data_sent = Some(70);
        let objects = (
            ServerObject::new(1, 300),
            monitoring,
            Location::default(),
            statistics,
            DeviceObject::default(),
        );
        let connector = UdpConnector::new("127.0.0.1:5683").unwrap();
        let (client, driver) = Client::new(connector, Register::new(NAME, 300), objects).unwrap();
        let events = client.events().unwrap();
        tokio::spawn(driver.run());
        client.register().await.unwrap();
        leshan.event("REGISTRATION", NAME).await;
        let mut device = Self {
            leshan,
            client,
            events,
        };
        device.happens(&Event::Registered).await;
        device
    }

    /// Waits for an event of our client.
    async fn happens(&mut self, expected: &Event) {
        soon("an event of our client", async {
            loop {
                match self.events.recv().await {
                    Ok(ClientEvent::Client(event)) if event == *expected => return,
                    Ok(_) => {}
                    Err(error) => panic!("{error}"),
                }
            }
        })
        .await;
    }

    /// Has Leshan send a request, which succeeds, and returns what it says of the answer.
    async fn ask(&self, method: &str, path: &str, query: &str, body: Option<&Json>) -> Json {
        let path = format!("/api/clients/{NAME}{path}?{query}");
        let (status, answer) = self.leshan.request(method, &path, body).await;
        assert_eq!(status, 200, "{method} {path}: {answer}");
        let success =
            ["CONTENT(205)", "CHANGED(204)"].contains(&answer["status"].as_str().unwrap());
        assert!(success, "{method} {path}: {answer}");
        answer
    }

    async fn read(&self, path: &str, format: &str) -> Json {
        let mut answer = self
            .ask("GET", path, &format!("format={format}"), None)
            .await;
        resources(answer["content"].take())
    }

    /// Waits for Leshan to be notified of an instance, and returns what is in it.
    async fn notified(&mut self, path: &str) -> Json {
        let mut event = self.leshan.event("NOTIFICATION", NAME).await;
        assert_eq!(event["res"], path);
        resources(event["val"].take())
    }

    async fn changed(&self, path: Path, change: impl FnOnce(&mut Objects) + Send + 'static) {
        self.client.with_objects(change).await.unwrap();
        self.client.values_changed(path).await.unwrap();
    }
}

/// The values of an instance, each with its resource and its type.
fn resources(instance: Json) -> Json {
    let resources = instance["resources"].as_array().expect("an instance");
    let value = |resource: &Json| {
        let values = resource.get("value").or(resource.get("values")).unwrap();
        let id = resource["id"].to_string();
        (id, json!([resource["type"], values]))
    };
    Json::Object(resources.iter().map(value).collect())
}

#[tokio::test]
async fn leshan_reads_and_observes_the_network_of_our_client() {
    let mut device = Device::start().await;
    let mut expected = json!({
        "0": ["INTEGER", "6"],
        "1": ["INTEGER", {"0": "6", "1": "21"}],
        "2": ["INTEGER", "-97"],
        "4": ["STRING", {"0": "192.0.2.17"}],
        "8": ["INTEGER", "268435455"],
        "11": ["INTEGER", "-3"],
        "12": ["INTEGER", "65535"],
    });
    for format in ["TLV", "SENML_JSON", "SENML_CBOR"] {
        assert_eq!(device.read("/4/0", format).await, expected, "{format}");
    }
    device.ask("POST", "/4/0/observe", "", None).await;
    let weaker = |objects: &mut Objects| objects.1.signal_strength = -110;
    device.changed(ConnectivityMonitoring::PATH, weaker).await;
    expected["2"][1] = json!("-110");
    assert_eq!(device.notified("/4/0").await, expected);
}

#[tokio::test]
async fn leshan_learns_where_our_client_is() {
    let mut device = Device::start().await;
    let find = |objects: &mut Objects| {
        let mut position = Position::new(-33.8568, 151.2153, 1_800_000_000);
        position.velocity = Some(vec![0, 90, 0, 5]);
        position.speed = Some(1.5);
        objects.2.position = Some(position);
    };
    device.client.with_objects(find).await.unwrap();
    let event = device.leshan.event("UPDATED", NAME).await;
    let instances = &event["registration"]["availableInstances"];
    assert_eq!(instances["6"], json!([0]), "{event}");

    let mut expected = json!({
        "0": ["FLOAT", "-33.8568"],
        "1": ["FLOAT", "151.2153"],
        "4": ["OPAQUE", "005a0005"],
        "5": ["TIME", 1_800_000_000_000_i64],
        "6": ["FLOAT", "1.5"],
    });
    for format in ["TLV", "SENML_JSON", "SENML_CBOR"] {
        assert_eq!(device.read("/6/0", format).await, expected, "{format}");
    }
    device.ask("POST", "/6/0/observe", "", None).await;
    let further = |objects: &mut Objects| {
        objects.2.position.as_mut().unwrap().latitude = -33.5;
    };
    device.changed(Location::PATH, further).await;
    expected["0"][1] = json!("-33.5");
    assert_eq!(device.notified("/6/0").await, expected);
}

#[tokio::test]
async fn leshan_starts_and_stops_the_statistics_of_our_client() {
    let mut device = Device::start().await;
    let period = json!({"id": 8, "kind": "singleResource", "type": "integer", "value": "3600"});
    device.ask("PUT", "/7/0/8", "", Some(&period)).await;
    let mut expected = json!({"2": ["INTEGER", "70"], "8": ["INTEGER", "3600"]});
    for format in ["TLV", "SENML_JSON", "SENML_CBOR"] {
        assert_eq!(device.read("/7/0", format).await, expected, "{format}");
    }
    device.ask("POST", "/7/0/observe", "", None).await;
    device.ask("POST", "/7/0/6", "", None).await;
    let started = Event::Executed(ConnectivityStatistics::START);
    device.happens(&started).await;
    expected["2"][1] = json!("0");
    assert_eq!(device.notified("/7/0").await, expected);

    let count = |objects: &mut Objects| objects.3.data_sent = Some(5);
    device.changed(ConnectivityStatistics::PATH, count).await;
    expected["2"][1] = json!("5");
    assert_eq!(device.notified("/7/0").await, expected);
    device.ask("POST", "/7/0/7", "", None).await;
    let stopped = Event::Executed(ConnectivityStatistics::STOP);
    device.happens(&stopped).await;
    assert_eq!(device.read("/7/0", "TLV").await, expected);
}
