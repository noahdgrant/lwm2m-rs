//! Where a device is.

use alloc::{collections::BTreeMap, vec::Vec};

use lwm2m_core::{
    data::{Value, ValueType},
    path::Path,
};

use crate::{
    bootstrap::Change,
    later::Request,
    object::{Contents, Definition, Error, Object, Resource, Values},
};

/// The Location object (6): where the device is.
///
/// A server can read it and nothing else. It has to have a latitude, a longitude and a time, so
/// there is no instance of it until the device has found out where it is. Call
/// [`objects_changed`](crate::Client::objects_changed) when there is a first
/// [`position`](Self::position), and the server learns of the instance. The `with_objects` of
/// `lwm2m-tokio` and `lwm2m-embassy` does that by itself. Call
/// [`values_changed`](crate::Client::values_changed) with [`PATH`](Self::PATH) for each after that,
/// and a server that observes it is told. When the device does not know any more where it is, leave
/// the last position there: its time says how old it is.
///
/// A bootstrap server can write a position, and take away the one there is. A new one has nothing of
/// the last, such as its altitude: that was for another place and time. The next that the
/// application sets takes the place of either.
///
/// It is the same in LwM2M 1.0 and 1.1.
///
/// ```
/// use lwm2m_client::objects::{Location, Position};
///
/// let mut location = Location::default();
/// // The receiver has its first fix:
/// let mut position = Position::new(48.8584, 2.2945, 1_800_000_000);
/// position.altitude = Some(35.0);
/// location.position = Some(position);
/// ```
#[derive(Clone, Debug, Default, PartialEq)]
#[non_exhaustive]
pub struct Location {
    /// Where the device is, or was when it last knew.
    pub position: Option<Position>,
}

/// Where a device is, or was, in the [`Location`] object.
///
/// The numbers have to be finite. SenML has no others: a server that reads the object in it gets
/// 4.06, or 5.00 when it does not say a format, and one that observes it does too, which ends the
/// observation. In TLV a server gets them as they are.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct Position {
    /// Latitude (0), in degrees. South is negative.
    pub latitude: f64,
    /// Longitude (1), in degrees. West is negative.
    pub longitude: f64,
    /// Altitude (2), in metres above sea level.
    pub altitude: Option<f64>,
    /// Radius (3) of the circle around the position that the device is in, in metres.
    pub radius: Option<f64>,
    /// Velocity (4), in the binary form of 3GPP TS 23.032.
    pub velocity: Option<Vec<u8>>,
    /// Timestamp (5): when the device was there, in seconds since the Unix epoch.
    pub timestamp: i64,
    /// Speed (6), in metres per second.
    pub speed: Option<f64>,
}

const LOCATION: Definition<'static> = Definition::new(
    6,
    &[
        Resource::read(0, ValueType::Float).mandatory(),
        Resource::read(1, ValueType::Float).mandatory(),
        Resource::read(2, ValueType::Float),
        Resource::read(3, ValueType::Float),
        Resource::read(4, ValueType::Opaque),
        Resource::read(5, ValueType::Time).mandatory(),
        Resource::read(6, ValueType::Float),
    ],
)
.configurable();

impl Location {
    /// Where the object is.
    pub const PATH: Path = Path::Instance(6, 0);

    /// With what a bootstrap server changes, unless it cannot have that.
    fn configured(&self, changes: &BTreeMap<u16, Change>) -> Option<Self> {
        let mut position = self.position.clone();
        for (instance, change) in changes {
            if *instance != 0 {
                return None;
            }
            let (held, values) = match change {
                Change::Delete => {
                    position = None;
                    continue;
                }
                Change::Replace(values) if !MANDATORY.iter().all(|id| values.contains_key(id)) => {
                    return None;
                }
                Change::Replace(values) => (Position::new(0.0, 0.0, 0), values),
                Change::Update(values) => (position?, values),
            };
            position = Some(held.with(values)?);
        }
        Some(Self { position })
    }
}

/// The latitude, the longitude and the time.
const MANDATORY: [u16; 3] = [0, 1, 5];

impl Position {
    /// The latitude and the longitude in degrees, and when the device was there in seconds since
    /// the Unix epoch.
    pub fn new(latitude: f64, longitude: f64, timestamp: i64) -> Self {
        Self {
            latitude,
            longitude,
            altitude: None,
            radius: None,
            velocity: None,
            timestamp,
            speed: None,
        }
    }

    fn with(mut self, values: &Values) -> Option<Self> {
        for (resource, contents) in values {
            match (resource, contents) {
                (4, Contents::Single(Value::Opaque(velocity))) => {
                    self.velocity = Some(velocity.clone());
                }
                (5, Contents::Single(Value::Time(time))) => self.timestamp = *time,
                (_, Contents::Single(Value::Float(number))) if number.is_finite() => match resource
                {
                    0 => self.latitude = *number,
                    1 => self.longitude = *number,
                    2 => self.altitude = Some(*number),
                    3 => self.radius = Some(*number),
                    6 => self.speed = Some(*number),
                    _ => return None,
                },
                _ => return None,
            }
        }
        Some(self)
    }

    /// What the resource holds, if the device has it.
    fn contents(&self, resource: u16) -> Option<Contents> {
        match resource {
            0 => Some(self.latitude.into()),
            1 => Some(self.longitude.into()),
            2 => self.altitude.map(Contents::from),
            3 => self.radius.map(Contents::from),
            4 => (self.velocity.clone()).map(|velocity| Value::Opaque(velocity).into()),
            5 => Some(Value::Time(self.timestamp).into()),
            6 => self.speed.map(Contents::from),
            _ => None,
        }
    }
}

impl Object for Location {
    fn definition(&self) -> Definition<'_> {
        LOCATION
    }

    fn instances(&self) -> Vec<u16> {
        self.position.iter().map(|_| 0).collect()
    }

    fn has(&self, _instance: u16, resource: u16) -> bool {
        let position = self.position.as_ref();
        position.is_some_and(|position| position.contents(resource).is_some())
    }

    fn read(
        &mut self,
        _instance: u16,
        resource: u16,
        _request: &mut Request<Contents>,
    ) -> Result<Contents, Error> {
        let position = self.position.as_ref();
        let contents = position.and_then(|position| position.contents(resource));
        contents.ok_or(Error::NotFound)
    }

    fn accepts(&self, changes: &BTreeMap<u16, Change>) -> bool {
        self.configured(changes).is_some()
    }

    fn configure(&mut self, changes: BTreeMap<u16, Change>) {
        if let Some(configured) = self.configured(&changes) {
            *self = configured;
        }
    }

    /// Only a bootstrap server deletes one, with `configure`.
    fn delete(&mut self, _instance: u16, _request: &mut Request) -> Result<(), Error> {
        Err(Error::NotAllowed)
    }
}
