//! The test cases of the OMA for LwM2M 1.0 and 1.1, by their numbers, as `conformance/oma-tests.md`
//! has them. Each is written once, and Leshan's server and ours both put our client through it. Those
//! that Leshan's client has the objects for, our server puts that through too.
//!
//! What a case asks for is in the page in our own words. The periods here are shorter. A case that both
//! documents have runs with a client of each version.

mod asker;
mod bootstrap;
mod firmware;
mod management;
mod network;
mod reporting;
mod security;
mod servers;
mod table;
mod with_leshans_client;

use std::cell::Cell;

use lwm2m_client::{
    Config as ClientConfig, Event, Object,
    objects::{
        ConnectivityMonitoring, ConnectivityStatistics, Credentials, Device as DeviceObject,
        Location, NetworkBearer, Position, Security, SecurityAccount, Server as ServerObject,
    },
};
use lwm2m_core::{
    data::{DataFormat, Node, Value},
    links::Version,
    path::Path,
    registration::{ProtocolVersion, Register},
};
use lwm2m_interop::{Network, soon};
use lwm2m_server::Config;
use lwm2m_tokio::{Client, ClientEvent, UdpConnector, default_client_config};
use tokio::sync::broadcast::Receiver;

use crate::ours::NAME;
use asker::{Asker, Links, Seen};
use table::Table;

const SENML: [DataFormat; 2] = [DataFormat::SenmlJson, DataFormat::SenmlCbor];

const VERSIONS: [ProtocolVersion; 2] = [ProtocolVersion::V1_0, ProtocolVersion::V1_1];

/// All that the cases need, but for the firmware.
struct Objects {
    /// With the account of the server, which no server may see.
    security: Security,
    server: ServerObject,
    device: DeviceObject,
    monitoring: ConnectivityMonitoring,
    location: Location,
    statistics: ConnectivityStatistics,
    tables: [Table; 8],
}

impl Objects {
    /// The one with this ID of those that the library does not have.
    fn table(&mut self, id: u16) -> &mut Table {
        let table = self.tables.iter_mut().find(|table| table.id == id);
        table.expect("it is there")
    }
}

impl lwm2m_client::Objects for Objects {
    fn get(&mut self, index: usize) -> Option<&mut dyn Object> {
        Some(match index {
            0 => &mut self.security,
            1 => &mut self.server,
            2 => &mut self.device,
            3 => &mut self.monitoring,
            4 => &mut self.location,
            5 => &mut self.statistics,
            _ => self.tables.get_mut(index - 6)?,
        })
    }
}

thread_local! {
    /// The clock of the device. Each test has a thread of its own.
    static CLOCK: Cell<i64> = const { Cell::new(1_700_000_000) };
}

fn path(text: &str) -> Path {
    text.parse().expect("a path")
}

fn node(at: &str, value: impl Into<Value>) -> Node {
    Node::new(path(at), value.into())
}

/// The links without any attributes.
fn bare(links: &Links) -> Vec<&str> {
    links.iter().map(|(path, _)| path.as_str()).collect()
}

fn device_object() -> DeviceObject {
    let mut device = DeviceObject::default();
    device.manufacturer = Some("Example".into());
    device.model_number = Some("Model 1".into());
    device.serial_number = Some("0001".into());
    device.firmware_version = Some("1.0".into());
    device.can_factory_reset = true;
    device.power_sources = [(0, 1), (1, 2)].into();
    device.power_source_voltages = [(0, 3800), (1, 5000)].into();
    device.power_source_currents = [(0, 125), (1, 900)].into();
    device.battery_level = Some(80);
    device.memory_free = Some(15);
    device.clock = Some(|| CLOCK.get());
    device.set_clock = Some(|time| {
        CLOCK.set(time);
        Ok(())
    });
    device.utc_offset = Some("+00:00".into());
    device.timezone = Some("Europe/London".into());
    device.device_type = Some("meter".into());
    device.hardware_version = Some("2".into());
    device.software_version = Some("3".into());
    device.battery_status = Some(0);
    device.memory_total = Some(64);
    device
}

/// With what the configurations of the test cases have in them.
fn server_object() -> ServerObject {
    let mut server = ServerObject::new(1, 86400);
    let account = server.accounts.get_mut(&0).unwrap();
    account.default_min_period = Some(1);
    account.default_max_period = Some(10);
    account.disable_timeout = Some(2);
    account.store_notifications = false;
    account.mute_send = Some(false);
    server
}

/// The version that Cellular Connectivity and Binary App Data Container have in the document for this
/// version of LwM2M.
fn of_objects(version: ProtocolVersion) -> Version {
    match version {
        ProtocolVersion::V1_0 => Version(1, 0),
        _ => Version(1, 1),
    }
}

/// `version` is that of Cellular Connectivity and Binary App Data Container.
fn objects(version: Version) -> Objects {
    let mut monitoring = ConnectivityMonitoring::new(NetworkBearer::LteFdd, -97);
    monitoring.available_bearers = vec![NetworkBearer::LteFdd, NetworkBearer::Wlan];
    monitoring.link_quality = Some(3);
    monitoring.ip_addresses = vec!["192.0.2.17".into(), "2001:db8::17".into()];
    monitoring.router_ip_addresses = vec!["192.0.2.1".into(), "2001:db8::1".into()];
    monitoring.link_utilization = Some(5);
    monitoring.access_points = vec!["internet".into(), "private".into()];
    monitoring.cell_id = Some(12_345);
    monitoring.network_code = Some(1);
    monitoring.country_code = Some(1);
    let mut location = Location::default();
    let mut position = Position::new(43.5723, 153.2176, 1_367_491_215);
    position.altitude = Some(140.0);
    position.radius = Some(100.0);
    position.velocity = Some(vec![0]);
    position.speed = Some(3.0);
    location.position = Some(position);
    let mut statistics = ConnectivityStatistics::default();
    statistics.sms_sent = Some(0);
    statistics.sms_received = Some(0);
    statistics.data_sent = Some(0);
    statistics.data_received = Some(0);
    statistics.max_message_size = Some(0);
    statistics.average_message_size = Some(0);
    let account = SecurityAccount::server(1, "coap://127.0.0.1:5683", Credentials::None);
    Objects {
        security: Security::new(account),
        server: server_object(),
        device: device_object(),
        monitoring,
        location,
        statistics,
        tables: [
            table::cellular(version),
            table::apn_profile(),
            table::wlan(),
            table::bearer(),
            table::portfolio(),
            table::container(version),
            table::log(),
            table::oscore(),
        ],
    }
}

/// Our client, registered with a server.
struct Device {
    asker: Asker,
    client: Client<Objects>,
    events: Receiver<ClientEvent>,
    registration: Seen,
    version: ProtocolVersion,
}

impl Device {
    async fn of_leshan(version: ProtocolVersion) -> Self {
        let network = Network::new();
        let asker = Asker::leshan(&network).await;
        Self::start(asker, register(version), default_client_config()).await
    }

    async fn of_ours(version: ProtocolVersion) -> Self {
        let _network = Network::new();
        let asker = Asker::ours("127.0.0.1:5683", Config::default()).await;
        Self::start(asker, register(version), default_client_config()).await
    }

    async fn start(asker: Asker, parameters: Register, config: ClientConfig) -> Self {
        let version = of_objects(parameters.version);
        Self::with_objects(asker, parameters, config, version).await
    }

    /// `of_objects` is the version of Cellular Connectivity and Binary App Data Container.
    async fn with_objects(
        mut asker: Asker,
        parameters: Register,
        config: ClientConfig,
        of_objects: Version,
    ) -> Self {
        let version = parameters.version;
        let connector = UdpConnector::new("127.0.0.1:5683").unwrap();
        let client = Client::with_config(connector, parameters, objects(of_objects), config);
        let (client, driver) = client.unwrap();
        let mut events = client.events().unwrap();
        tokio::spawn(driver.run());
        client.register().await.unwrap();
        // It does not answer requests before it has read the answer of the server.
        happens(&mut events, &Event::Registered).await;
        let registration = asker.registered().await;
        Self {
            asker,
            client,
            events,
            registration,
            version,
        }
    }

    /// Waits for an event of our client.
    async fn happens(&mut self, expected: &Event) {
        happens(&mut self.events, expected).await;
    }

    async fn happens_as(&mut self, what: &str, is_it: impl Fn(&Event) -> bool) {
        happens_as(&mut self.events, what, is_it).await;
    }

    async fn read(&self, at: &str, format: impl Into<Option<DataFormat>>) -> Vec<Node> {
        let format = format.into();
        let read = self.asker.read(at, format).await;
        read.unwrap_or_else(|code| panic!("{at} in {format:?}: {code}"))
    }

    /// Changes something in the device, and has the server told if it observes that.
    async fn changed(&self, at: &str, change: impl FnOnce(&mut Objects) + Send + 'static) {
        self.client.with_objects(change).await.unwrap();
        self.client.values_changed(path(at)).await.unwrap();
    }
}

fn register(version: ProtocolVersion) -> Register {
    let mut parameters = Register::new(NAME, 86400);
    parameters.version = version;
    parameters
}

async fn happens(events: &mut Receiver<ClientEvent>, expected: &Event) {
    happens_as(events, &format!("{expected:?}"), |event| event == expected).await;
}

async fn happens_as(
    events: &mut Receiver<ClientEvent>,
    what: &str,
    is_it: impl Fn(&Event) -> bool,
) {
    soon(what, async {
        loop {
            match events.recv().await {
                Ok(ClientEvent::Client(event)) if is_it(&event) => return,
                Ok(_) => {}
                Err(error) => panic!("{error}"),
            }
        }
    })
    .await;
}
