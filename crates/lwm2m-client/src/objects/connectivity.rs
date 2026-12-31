//! What a device says of its network: Connectivity Monitoring and Connectivity Statistics.

use alloc::{collections::BTreeMap, string::String, vec, vec::Vec};
use core::{mem, ops::RangeInclusive};

use lwm2m_core::{
    arguments::Arguments,
    data::{Value, ValueType},
    links::Version,
    path::Path,
    registration::ProtocolVersion,
};

use super::configure::{self, Configure, count, each, integer, number, text_of};
use crate::{
    bootstrap::Change,
    later::Request,
    object::{CanWrite, Contents, Definition, Error, Object, Resource, Values},
};

/// The Connectivity Monitoring object (4): the network that the device uses, and how well it
/// receives it.
///
/// A server can read it and nothing else. A bootstrap server can also write it, and delete the
/// instance. When it writes the whole instance, the bearers, the signal strength and the IP
/// addresses stay as they are if it leaves them out, also after a Delete, as the device has to have
/// them. The fields are public, so that the application can change them at any time. Those that
/// are `None` or empty the server does not see, but for the four that every device has to have.
///
/// Call [`values_changed`](crate::Client::values_changed) with [`PATH`](Self::PATH) after a change,
/// and a server that observes it is told.
///
/// It is version 1.2 of the object, that of LwM2M 1.1. With a client of LwM2M 1.0 it is version 1.0,
/// and a server does not see [`signal_snr`](Self::signal_snr) and
/// [`location_area`](Self::location_area) (LwM2M 1.0.2, appendix E.5).
///
/// ```
/// use lwm2m_client::objects::{ConnectivityMonitoring, NetworkBearer};
///
/// let mut network = ConnectivityMonitoring::new(NetworkBearer::NbIot, -97);
/// network.ip_addresses = vec!["192.0.2.17".into()];
/// network.cell_id = Some(20_514_817);
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ConnectivityMonitoring {
    /// Network Bearer (0): what the device uses now.
    pub bearer: NetworkBearer,
    /// Available Network Bearer (1): what it could use. With none the server reads the one in use.
    pub available_bearers: Vec<NetworkBearer>,
    /// Radio Signal Strength (2), in dBm. Of LTE it is the RSRP, for example.
    pub signal_strength: i32,
    /// Link Quality (3), as the bearer measures it. Of LTE it is the RSRQ, for example.
    pub link_quality: Option<i32>,
    /// IP Addresses (4) of the device, as text. The server sees also that there is none.
    pub ip_addresses: Vec<String>,
    /// Router IP Addresses (5): the next hop of each of the IP addresses.
    pub router_ip_addresses: Vec<String>,
    /// Link Utilization (6), in percent.
    pub link_utilization: Option<u8>,
    /// APN (7), of a cellular network.
    pub access_points: Vec<String>,
    /// Cell ID (8), of a cellular network.
    pub cell_id: Option<u32>,
    /// SMNC (9): the network code of the serving network, from 0 to 999.
    pub network_code: Option<u16>,
    /// SMCC (10): the country code of the serving network, from 0 to 999.
    pub country_code: Option<u16>,
    /// SignalSNR (11), in dB.
    pub signal_snr: Option<i32>,
    /// LAC (12): the location area code, of a cellular network.
    pub location_area: Option<u32>,
    /// Whether a bootstrap server has deleted the instance. No server sees it then, until a bootstrap
    /// server writes it, or the application sets this to false. The other fields stay as they are.
    ///
    /// Then tell the client that the instances have changed
    /// ([`objects_changed`](crate::Client::objects_changed)). With access rights no server gets to
    /// it while there are none about it.
    pub is_deleted: bool,
    /// Whether the client speaks LwM2M 1.0.
    is_1_0: bool,
}

/// A kind of network, by its number in LwM2M Core 1.1, appendix E.5.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
#[repr(u8)]
pub enum NetworkBearer {
    /// GSM cellular network.
    Gsm = 0,
    /// TD-SCDMA cellular network.
    TdScdma = 1,
    /// WCDMA cellular network.
    Wcdma = 2,
    /// CDMA2000 cellular network.
    Cdma2000 = 3,
    /// WiMAX cellular network.
    WiMax = 4,
    /// LTE-TDD cellular network.
    LteTdd = 5,
    /// LTE-FDD cellular network.
    LteFdd = 6,
    /// NB-IoT.
    NbIot = 7,
    /// Wireless LAN.
    Wlan = 21,
    /// Bluetooth.
    Bluetooth = 22,
    /// IEEE 802.15.4, such as Thread.
    Ieee802154 = 23,
    /// Ethernet.
    Ethernet = 41,
    /// DSL.
    Dsl = 42,
    /// Power line.
    Plc = 43,
}

const MONITORING: Definition<'static> = Definition::new(
    4,
    &[
        Resource::read(0, ValueType::Integer).mandatory(),
        Resource::read(1, ValueType::Integer).multiple().mandatory(),
        Resource::read(2, ValueType::Integer).mandatory(),
        Resource::read(3, ValueType::Integer),
        Resource::read(4, ValueType::String).multiple().mandatory(),
        Resource::read(5, ValueType::String).multiple(),
        Resource::read(6, ValueType::Integer),
        Resource::read(7, ValueType::String).multiple(),
        Resource::read(8, ValueType::Integer),
        Resource::read(9, ValueType::Integer),
        Resource::read(10, ValueType::Integer),
        Resource::read(11, ValueType::Integer),
        Resource::read(12, ValueType::Integer),
    ],
)
.with_version(Version(1, 2))
.configurable();

impl ConnectivityMonitoring {
    /// Where the object is.
    pub const PATH: Path = Path::Instance(4, 0);

    /// A device on this network, which it receives with this many dBm. It has no address yet.
    pub fn new(bearer: NetworkBearer, signal_strength: i32) -> Self {
        Self {
            bearer,
            available_bearers: Vec::new(),
            signal_strength,
            link_quality: None,
            ip_addresses: Vec::new(),
            router_ip_addresses: Vec::new(),
            link_utilization: None,
            access_points: Vec::new(),
            cell_id: None,
            network_code: None,
            country_code: None,
            signal_snr: None,
            location_area: None,
            is_deleted: false,
            is_1_0: false,
        }
    }

    /// What the resource holds, if the device has it.
    fn contents(&self, resource: u16) -> Option<Contents> {
        let text = |text: &String| Value::String(text.clone());
        let number = match resource {
            0 => Some(self.bearer.number()),
            1 if self.available_bearers.is_empty() => {
                return Some(numbered(vec![self.bearer.number().into()]));
            }
            1 => {
                let bearers = self.available_bearers.iter();
                let bearers = bearers.map(|bearer| bearer.number().into());
                return Some(numbered(bearers.collect()));
            }
            2 => Some(self.signal_strength.into()),
            3 => self.link_quality.map(i64::from),
            4 | 5 | 7 => {
                let texts = match resource {
                    4 => &self.ip_addresses,
                    5 => &self.router_ip_addresses,
                    _ => &self.access_points,
                };
                let is_there = resource == 4 || !texts.is_empty();
                return is_there.then(|| numbered(texts.iter().map(text).collect()));
            }
            6 => self.link_utilization.map(i64::from),
            8 => self.cell_id.map(i64::from),
            9 => self.network_code.map(i64::from),
            10 => self.country_code.map(i64::from),
            11 => self.signal_snr.map(i64::from),
            12 => self.location_area.map(i64::from),
            _ => None,
        };
        number.map(Contents::from)
    }
}

impl NetworkBearer {
    fn number(self) -> i64 {
        i64::from(self as u8)
    }

    fn with_number(number: i64) -> Option<Self> {
        Some(match number {
            0 => Self::Gsm,
            1 => Self::TdScdma,
            2 => Self::Wcdma,
            3 => Self::Cdma2000,
            4 => Self::WiMax,
            5 => Self::LteTdd,
            6 => Self::LteFdd,
            7 => Self::NbIot,
            21 => Self::Wlan,
            22 => Self::Bluetooth,
            23 => Self::Ieee802154,
            41 => Self::Ethernet,
            42 => Self::Dsl,
            43 => Self::Plc,
            _ => return None,
        })
    }
}

impl Configure for ConnectivityMonitoring {
    fn is_deleted(&mut self) -> Option<&mut bool> {
        Some(&mut self.is_deleted)
    }

    fn clear(&mut self) {
        // The others are mandatory, and stay when there are no new ones.
        *self = Self {
            available_bearers: mem::take(&mut self.available_bearers),
            ip_addresses: mem::take(&mut self.ip_addresses),
            is_1_0: self.is_1_0,
            ..Self::new(self.bearer, self.signal_strength)
        };
    }

    fn set(&mut self, resource: u16, contents: &Contents) -> Option<()> {
        const NUMBER: RangeInclusive<i64> = i32::MIN as i64..=i32::MAX as i64;
        let signed = || number(contents, NUMBER)?.try_into().ok();
        let code = || number(contents, 0..=999)?.try_into().ok();
        match resource {
            0 => self.bearer = NetworkBearer::with_number(number(contents, NUMBER)?)?,
            1 => {
                let mut bearers = Vec::new();
                for value in each(contents)?.values() {
                    bearers.push(NetworkBearer::with_number(integer(value)?)?);
                }
                self.available_bearers = bearers;
            }
            2 => self.signal_strength = signed()?,
            3 => self.link_quality = Some(signed()?),
            4 | 5 | 7 => {
                let mut texts = Vec::new();
                for value in each(contents)?.values() {
                    texts.push(text_of(value)?);
                }
                match resource {
                    4 => self.ip_addresses = texts,
                    5 => self.router_ip_addresses = texts,
                    _ => self.access_points = texts,
                }
            }
            6 => self.link_utilization = Some(number(contents, 0..=100)?.try_into().ok()?),
            8 => self.cell_id = Some(count(contents)?),
            9 => self.network_code = Some(code()?),
            10 => self.country_code = Some(code()?),
            11 => self.signal_snr = Some(signed()?),
            12 => self.location_area = Some(count(contents)?),
            _ => return None,
        }
        Some(())
    }
}

/// The instances of a resource, from 0 on.
fn numbered(values: Vec<Value>) -> Contents {
    (0..).zip(values).collect()
}

impl Object for ConnectivityMonitoring {
    fn definition(&self) -> Definition<'_> {
        match self.is_1_0 {
            true => MONITORING.of_1_0(10),
            false => MONITORING,
        }
    }

    fn client_is(&mut self, version: ProtocolVersion, _binding: Option<&str>) {
        self.is_1_0 = version == ProtocolVersion::V1_0;
    }

    fn instances(&self) -> Vec<u16> {
        (!self.is_deleted).then_some(0).into_iter().collect()
    }

    fn has(&self, _instance: u16, resource: u16) -> bool {
        self.contents(resource).is_some()
    }

    fn read(
        &mut self,
        _instance: u16,
        resource: u16,
        _request: &mut Request<Contents>,
    ) -> Result<Contents, Error> {
        self.contents(resource).ok_or(Error::NotFound)
    }

    fn accepts(&self, changes: &BTreeMap<u16, Change>) -> bool {
        let mut object = Self::new(self.bearer, 0);
        object.is_deleted = self.is_deleted;
        configure::configure(&mut object, changes).is_some()
    }

    fn configure(&mut self, changes: BTreeMap<u16, Change>) {
        configure::configure(self, &changes);
    }

    /// Only a bootstrap server deletes one, with `configure`.
    fn delete(&mut self, _instance: u16, _request: &mut Request) -> Result<(), Error> {
        Err(Error::NotAllowed)
    }
}

/// The Connectivity Statistics object (7): how much the device sent and received since the server
/// had it begin to count.
///
/// The application counts. Set what it can count to `Some(0)`, and the server sees those. When it
/// gets [`Event::Executed`](crate::Event::Executed) with [`START`](Self::START), the object has set
/// them to 0, and the application counts from there. It stops with [`STOP`](Self::STOP), or, when
/// [`collection_period`](Self::collection_period) is not 0, that many seconds after the start. The
/// counts then stay for the server to read. A start while it counts is a new one.
///
/// A bootstrap server can write all of it, and delete the instance. A Bootstrap-Write of the whole
/// instance leaves no counts but those that it has.
///
/// Call [`values_changed`](crate::Client::values_changed) with [`PATH`](Self::PATH) after a change,
/// and a server that observes it is told.
///
/// It is the same in LwM2M 1.0 and 1.1.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ConnectivityStatistics {
    /// SMS Tx Counter (0): how many SMS were sent.
    pub sms_sent: Option<u32>,
    /// SMS Rx Counter (1): how many SMS were received.
    pub sms_received: Option<u32>,
    /// Tx Data (2): how much was sent, in kilobytes, with the IP headers but without the SMS and
    /// what the layers below IP send again.
    pub data_sent: Option<u32>,
    /// Rx Data (3): how much was received, in kilobytes, counted in the same way.
    pub data_received: Option<u32>,
    /// Max Message Size (4): the largest message, in bytes.
    pub max_message_size: Option<u32>,
    /// Average Message Size (5), in bytes.
    pub average_message_size: Option<u32>,
    /// Collection Period (8): after how many seconds to stop counting, or 0 to go on until the
    /// server says so. The server can write it.
    pub collection_period: u32,
    /// Whether a bootstrap server has deleted the instance. No server sees it then, until a bootstrap
    /// server writes it, or the application sets this to false. The other fields stay as they are.
    ///
    /// Then tell the client that the instances have changed
    /// ([`objects_changed`](crate::Client::objects_changed)). With access rights no server gets to
    /// it while there are none about it.
    pub is_deleted: bool,
}

const STATISTICS: Definition<'static> = Definition::new(
    7,
    &[
        Resource::read(0, ValueType::Integer),
        Resource::read(1, ValueType::Integer),
        Resource::read(2, ValueType::Integer),
        Resource::read(3, ValueType::Integer),
        Resource::read(4, ValueType::Integer),
        Resource::read(5, ValueType::Integer),
        Resource::execute(6).mandatory(),
        Resource::execute(7).mandatory(),
        Resource::read_write(8, ValueType::Integer),
    ],
)
.configurable();

impl ConnectivityStatistics {
    /// Where the object is.
    pub const PATH: Path = Path::Instance(7, 0);
    /// What the server executes to have the device count from 0.
    pub const START: Path = Path::Resource(7, 0, 6);
    /// What the server executes to have the device stop counting.
    pub const STOP: Path = Path::Resource(7, 0, 7);

    fn counts(&mut self) -> [&mut Option<u32>; 6] {
        [
            &mut self.sms_sent,
            &mut self.sms_received,
            &mut self.data_sent,
            &mut self.data_received,
            &mut self.max_message_size,
            &mut self.average_message_size,
        ]
    }

    /// What the resource holds, if the device has it.
    fn number(&self, resource: u16) -> Option<u32> {
        match resource {
            0 => self.sms_sent,
            1 => self.sms_received,
            2 => self.data_sent,
            3 => self.data_received,
            4 => self.max_message_size,
            5 => self.average_message_size,
            8 => Some(self.collection_period),
            _ => None,
        }
    }
}

impl Configure for ConnectivityStatistics {
    fn is_deleted(&mut self) -> Option<&mut bool> {
        Some(&mut self.is_deleted)
    }

    fn clear(&mut self) {
        *self = Self::default();
    }

    fn set(&mut self, resource: u16, contents: &Contents) -> Option<()> {
        let number = count(contents)?;
        if resource == 8 {
            self.collection_period = number;
        } else {
            let counts = self.counts();
            *counts.into_iter().nth(resource.into())? = Some(number);
        }
        Some(())
    }
}

/// The Collection Period in what a server writes, if it is there.
fn written(values: &Values) -> Result<Option<u32>, Error> {
    let period = |contents: &Contents| match contents {
        Contents::Single(Value::Integer(period)) => u32::try_from(*period).ok(),
        _ => None,
    };
    let period = values.get(&8).map(period);
    period
        .map(|period| period.ok_or(Error::BadRequest))
        .transpose()
}

impl Object for ConnectivityStatistics {
    fn definition(&self) -> Definition<'_> {
        STATISTICS
    }

    fn instances(&self) -> Vec<u16> {
        (!self.is_deleted).then_some(0).into_iter().collect()
    }

    fn has(&self, _instance: u16, resource: u16) -> bool {
        matches!(resource, 6 | 7) || self.number(resource).is_some()
    }

    fn read(
        &mut self,
        _instance: u16,
        resource: u16,
        _request: &mut Request<Contents>,
    ) -> Result<Contents, Error> {
        let number = self.number(resource).ok_or(Error::NotFound)?;
        Ok(i64::from(number).into())
    }

    fn write(
        &mut self,
        _instance: u16,
        values: Values,
        _request: &mut Request,
    ) -> Result<(), Error> {
        self.collection_period = written(&values)?.unwrap_or(self.collection_period);
        Ok(())
    }

    fn can_write(&self, changes: &BTreeMap<u16, Values>, _server: u16) -> CanWrite {
        let mut changes = changes.values();
        let taken = changes.try_for_each(|values| written(values).map(|_| ()));
        taken.into()
    }

    fn replace(
        &mut self,
        _instance: u16,
        values: Values,
        _request: &mut Request,
    ) -> Result<(), Error> {
        self.collection_period = written(&values)?.unwrap_or(0);
        Ok(())
    }

    fn execute(
        &mut self,
        _instance: u16,
        resource: u16,
        _arguments: &Arguments,
        _request: &mut Request,
    ) -> Result<(), Error> {
        if Path::Resource(7, 0, resource) == Self::START {
            self.counts()
                .into_iter()
                .flatten()
                .for_each(|count| *count = 0);
        }
        Ok(())
    }

    fn accepts(&self, changes: &BTreeMap<u16, Change>) -> bool {
        let mut object = Self {
            is_deleted: self.is_deleted,
            ..Self::default()
        };
        configure::configure(&mut object, changes).is_some()
    }

    fn configure(&mut self, changes: BTreeMap<u16, Change>) {
        configure::configure(self, &changes);
    }

    /// Only a bootstrap server deletes one, with `configure`.
    fn delete(&mut self, _instance: u16, _request: &mut Request) -> Result<(), Error> {
        Err(Error::NotAllowed)
    }
}
