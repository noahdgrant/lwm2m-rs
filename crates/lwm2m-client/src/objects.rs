//! The objects every device has, ready made (LwM2M Core 1.1, appendix E).
//!
//! An application that needs more of them than this can have its own in their place.

use alloc::{borrow::ToOwned, collections::BTreeMap, string::String, vec::Vec};

use lwm2m_core::{
    arguments::Arguments,
    data::{Value, ValueType},
    links::Version,
    path::Path,
};

use crate::{
    later::Request,
    object::{Contents, Definition, Error, Object, Resource, Values},
};

/// The bindings of a client that is reached over UDP.
const UDP: &str = "U";

/// The Server object (1): what the device knows of each server it registers with.
///
/// A server can write its lifetime, execute Registration Update Trigger, and execute Disable. The
/// [`Client`](crate::Client) of that server acts on all of these. No server can create or delete
/// an account.
///
/// A server can do the same with the account of another. It is answered 2.04, but its client does
/// not act on that, as it is not its registration: the application gets
/// [`Event::Written`](crate::Event::Written) or [`Event::Executed`](crate::Event::Executed) with
/// the path. It then has to call the other server's client:
/// [`objects_changed`](crate::Client::objects_changed) for the lifetime,
/// [`update`](crate::Client::update) for the trigger, and for a Disable
/// [`deregister`](crate::Client::deregister), and [`register`](crate::Client::register) when the
/// time is over.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Server {
    /// Each server, by its instance ID.
    pub accounts: BTreeMap<u16, Account>,
}

/// One server, as an instance of the [`Server`] object.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Account {
    /// The number the device knows the server by, from 1 to 65534.
    pub short_server_id: u16,
    /// For how many seconds a registration lasts without an Update.
    pub lifetime: u32,
    /// The `pmin` of an observation that has none, in seconds.
    pub default_min_period: Option<u32>,
    /// The `pmax` of an observation that has none, in seconds.
    pub default_max_period: Option<u32>,
    /// For how many seconds a Disable is. Without it that is a day.
    pub disable_timeout: Option<u32>,
    /// Whether notifications are to be kept while the server cannot be reached.
    pub store_notifications: bool,
    /// How the device is reached, as in the `b` of a Register. The server cannot write another
    /// one than this.
    pub binding: String,
}

impl Account {
    /// A server that the device is reached from over UDP, with the specification's defaults.
    pub fn new(short_server_id: u16, lifetime: u32) -> Self {
        Self {
            short_server_id,
            lifetime,
            default_min_period: None,
            default_max_period: None,
            disable_timeout: None,
            store_notifications: true,
            binding: UDP.to_owned(),
        }
    }

    /// The optional resource with this ID.
    fn optional(&mut self, resource: u16) -> Option<&mut Option<u32>> {
        match resource {
            2 => Some(&mut self.default_min_period),
            3 => Some(&mut self.default_max_period),
            5 => Some(&mut self.disable_timeout),
            _ => None,
        }
    }

    fn write(&mut self, values: Values) -> Result<(), Error> {
        for (resource, contents) in values {
            match (resource, contents) {
                (1, Contents::Single(Value::Integer(seconds))) => {
                    self.lifetime = seconds.try_into().map_err(|_| Error::BadRequest)?;
                }
                (6, Contents::Single(Value::Boolean(store))) => self.store_notifications = store,
                (7, Contents::Single(Value::String(binding))) if binding == self.binding => {}
                (_, Contents::Single(Value::Integer(seconds))) => {
                    let value = self.optional(resource).ok_or(Error::BadRequest)?;
                    *value = Some(seconds.try_into().map_err(|_| Error::BadRequest)?);
                }
                _ => return Err(Error::BadRequest),
            }
        }
        Ok(())
    }
}

const SERVER: Definition<'static> = Definition::new(
    1,
    &[
        Resource::read(0, ValueType::Integer).mandatory(),
        Resource::read_write(1, ValueType::Integer).mandatory(),
        Resource::read_write(2, ValueType::Integer),
        Resource::read_write(3, ValueType::Integer),
        Resource::execute(4),
        Resource::read_write(5, ValueType::Integer),
        Resource::read_write(6, ValueType::Boolean).mandatory(),
        Resource::read_write(7, ValueType::String).mandatory(),
        Resource::execute(8).mandatory(),
    ],
)
.with_version(Version(1, 1))
.multiple();

impl Server {
    /// One server, as instance 0. The arguments are those of [`Account::new`].
    pub fn new(short_server_id: u16, lifetime: u32) -> Self {
        let account = Account::new(short_server_id, lifetime);
        Self {
            accounts: BTreeMap::from([(0, account)]),
        }
    }

    fn account(&mut self, instance: u16) -> Result<&mut Account, Error> {
        self.accounts.get_mut(&instance).ok_or(Error::NotFound)
    }
}

impl Object for Server {
    fn definition(&self) -> Definition<'_> {
        SERVER
    }

    fn instances(&self) -> Vec<u16> {
        self.accounts.keys().copied().collect()
    }

    fn has(&self, instance: u16, resource: u16) -> bool {
        self.accounts
            .get(&instance)
            .is_some_and(|account| match resource {
                2 => account.default_min_period.is_some(),
                3 => account.default_max_period.is_some(),
                5 => account.disable_timeout.is_some(),
                _ => true,
            })
    }

    fn read(
        &mut self,
        instance: u16,
        resource: u16,
        _request: &mut Request<Contents>,
    ) -> Result<Contents, Error> {
        let account = self.account(instance)?;
        Ok(match resource {
            0 => i64::from(account.short_server_id).into(),
            1 => i64::from(account.lifetime).into(),
            6 => account.store_notifications.into(),
            7 => account.binding.clone().into(),
            _ => {
                let seconds = account.optional(resource).and_then(|value| *value);
                i64::from(seconds.ok_or(Error::NotFound)?).into()
            }
        })
    }

    fn write(
        &mut self,
        instance: u16,
        values: Values,
        _request: &mut Request,
    ) -> Result<(), Error> {
        let account = self.account(instance)?;
        let mut new = account.clone();
        new.write(values)?;
        *account = new;
        Ok(())
    }

    fn replace(
        &mut self,
        instance: u16,
        values: Values,
        _request: &mut Request,
    ) -> Result<(), Error> {
        let account = self.account(instance)?;
        let mut new = Account {
            default_min_period: None,
            default_max_period: None,
            disable_timeout: None,
            ..account.clone()
        };
        new.write(values)?;
        *account = new;
        Ok(())
    }

    fn execute(
        &mut self,
        instance: u16,
        _resource: u16,
        _arguments: &Arguments,
        _request: &mut Request,
    ) -> Result<(), Error> {
        self.account(instance).map(|_| ())
    }
}

/// The Device object (3): what the device is, and how it is doing.
///
/// Set the fields that the device has something for, and the server sees those. They are public so
/// that the application can change them at any time.
///
/// The object only says that it will reboot, reset or clear its errors. The application has to
/// do it when it gets [`Event::Executed`](crate::Event::Executed) with one of
/// [`REBOOT`](Self::REBOOT) and [`FACTORY_RESET`](Self::FACTORY_RESET), once all there is to send
/// is sent, and with [`RESET_ERRORS`](Self::RESET_ERRORS) look again at what is wrong.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Device {
    /// Manufacturer (0).
    pub manufacturer: Option<String>,
    /// Model Number (1).
    pub model_number: Option<String>,
    /// Serial Number (2).
    pub serial_number: Option<String>,
    /// Firmware Version (3).
    pub firmware_version: Option<String>,
    /// Whether the server can execute Factory Reset (5).
    pub can_factory_reset: bool,
    /// Available Power Sources (6): the kind of each, from 0 to 7, by an ID of the application's.
    pub power_sources: BTreeMap<u16, i64>,
    /// Power Source Voltage (7), in mV, by the ID of the power source.
    pub power_source_voltages: BTreeMap<u16, i64>,
    /// Power Source Current (8), in mA, by the ID of the power source.
    pub power_source_currents: BTreeMap<u16, i64>,
    /// Battery Level (9), in percent.
    pub battery_level: Option<u8>,
    /// Memory Free (10), in kilobytes.
    pub memory_free: Option<u32>,
    /// Error Code (11): what is wrong, each from 1 to 8. With none the server reads one 0, which
    /// is no error.
    pub errors: Vec<u8>,
    /// Current Time (13): what gives the seconds since the Unix epoch. The server cannot set it.
    pub clock: Option<fn() -> i64>,
    /// UTC Offset (14), such as `+01:00`. The server can write it.
    pub utc_offset: Option<String>,
    /// Timezone (15), such as `Europe/Paris`. The server can write it.
    pub timezone: Option<String>,
    /// Supported Binding and Modes (16), as in the `b` of a Register.
    pub binding: String,
    /// Device Type (17).
    pub device_type: Option<String>,
    /// Hardware Version (18).
    pub hardware_version: Option<String>,
    /// Software Version (19).
    pub software_version: Option<String>,
    /// Battery Status (20), from 0 to 6.
    pub battery_status: Option<u8>,
    /// Memory Total (21), in kilobytes.
    pub memory_total: Option<u32>,
}

const DEVICE: Definition<'static> = Definition::new(
    3,
    &[
        Resource::read(0, ValueType::String),
        Resource::read(1, ValueType::String),
        Resource::read(2, ValueType::String),
        Resource::read(3, ValueType::String),
        Resource::execute(4).mandatory(),
        Resource::execute(5),
        Resource::read(6, ValueType::Integer).multiple(),
        Resource::read(7, ValueType::Integer).multiple(),
        Resource::read(8, ValueType::Integer).multiple(),
        Resource::read(9, ValueType::Integer),
        Resource::read(10, ValueType::Integer),
        Resource::read(11, ValueType::Integer)
            .multiple()
            .mandatory(),
        Resource::execute(12),
        Resource::read(13, ValueType::Time),
        Resource::read_write(14, ValueType::String),
        Resource::read_write(15, ValueType::String),
        Resource::read(16, ValueType::String).mandatory(),
        Resource::read(17, ValueType::String),
        Resource::read(18, ValueType::String),
        Resource::read(19, ValueType::String),
        Resource::read(20, ValueType::Integer),
        Resource::read(21, ValueType::Integer),
    ],
)
.with_version(Version(1, 1));

impl Default for Device {
    /// A device that is reached over UDP, and says nothing else.
    fn default() -> Self {
        Self {
            manufacturer: None,
            model_number: None,
            serial_number: None,
            firmware_version: None,
            can_factory_reset: false,
            power_sources: BTreeMap::new(),
            power_source_voltages: BTreeMap::new(),
            power_source_currents: BTreeMap::new(),
            battery_level: None,
            memory_free: None,
            errors: Vec::new(),
            clock: None,
            utc_offset: None,
            timezone: None,
            binding: UDP.to_owned(),
            device_type: None,
            hardware_version: None,
            software_version: None,
            battery_status: None,
            memory_total: None,
        }
    }
}

impl Device {
    /// What the server executes to have the device reboot.
    pub const REBOOT: Path = Path::Resource(3, 0, 4);
    /// What the server executes to have the device go back to how it left the factory.
    pub const FACTORY_RESET: Path = Path::Resource(3, 0, 5);
    /// What the server executes to have the device forget its errors. The object has cleared
    /// [`errors`](Self::errors) by then.
    pub const RESET_ERRORS: Path = Path::Resource(3, 0, 12);

    /// What the resource holds, if the device has it.
    fn contents(&self, resource: u16) -> Option<Contents> {
        let text = |text: &Option<String>| text.clone().map(Contents::from);
        let number = |number: Option<i64>| number.map(Contents::from);
        let numbers = |numbers: &BTreeMap<u16, i64>| {
            let copied = numbers.iter().map(|(id, number)| (*id, *number));
            (!numbers.is_empty()).then(|| copied.collect::<Contents>())
        };
        match resource {
            0 => text(&self.manufacturer),
            1 => text(&self.model_number),
            2 => text(&self.serial_number),
            3 => text(&self.firmware_version),
            6 => numbers(&self.power_sources),
            7 => numbers(&self.power_source_voltages),
            8 => numbers(&self.power_source_currents),
            9 => number(self.battery_level.map(i64::from)),
            10 => number(self.memory_free.map(i64::from)),
            11 if self.errors.is_empty() => Some([(0, 0i64)].into_iter().collect()),
            11 => {
                let errors = self.errors.iter().map(|error| i64::from(*error));
                Some((0..).zip(errors).collect())
            }
            13 => self.clock.map(|clock| Value::Time(clock()).into()),
            14 => text(&self.utc_offset),
            15 => text(&self.timezone),
            16 => Some(self.binding.clone().into()),
            17 => text(&self.device_type),
            18 => text(&self.hardware_version),
            19 => text(&self.software_version),
            20 => number(self.battery_status.map(i64::from)),
            21 => number(self.memory_total.map(i64::from)),
            _ => None,
        }
    }
}

/// The UTC Offset and the Timezone in what a server writes to the Device object.
fn written(mut values: Values) -> Result<(Option<String>, Option<String>), Error> {
    let mut text = |resource| match values.remove(&resource) {
        Some(Contents::Single(Value::String(text))) => Some(text),
        _ => None,
    };
    let texts = (text(14), text(15));
    if values.is_empty() {
        Ok(texts)
    } else {
        Err(Error::BadRequest)
    }
}

impl Object for Device {
    fn definition(&self) -> Definition<'_> {
        DEVICE
    }

    fn has(&self, _instance: u16, resource: u16) -> bool {
        match resource {
            4 | 12 => true,
            5 => self.can_factory_reset,
            _ => self.contents(resource).is_some(),
        }
    }

    fn read(
        &mut self,
        _instance: u16,
        resource: u16,
        _request: &mut Request<Contents>,
    ) -> Result<Contents, Error> {
        self.contents(resource).ok_or(Error::NotFound)
    }

    fn write(
        &mut self,
        _instance: u16,
        values: Values,
        _request: &mut Request,
    ) -> Result<(), Error> {
        let (utc_offset, timezone) = written(values)?;
        self.utc_offset = utc_offset.or(self.utc_offset.take());
        self.timezone = timezone.or(self.timezone.take());
        Ok(())
    }

    fn replace(
        &mut self,
        _instance: u16,
        values: Values,
        _request: &mut Request,
    ) -> Result<(), Error> {
        (self.utc_offset, self.timezone) = written(values)?;
        Ok(())
    }

    fn execute(
        &mut self,
        _instance: u16,
        resource: u16,
        _arguments: &Arguments,
        _request: &mut Request,
    ) -> Result<(), Error> {
        if resource == 12 {
            self.errors.clear();
        }
        Ok(())
    }
}
