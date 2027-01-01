//! Objects that are only a table of values, as an application would add them: those that the test
//! cases need and the library does not have.

use std::collections::BTreeMap;

use lwm2m_client::{Contents, Definition, Error, Object, Request, Resource, Values};
use lwm2m_core::{
    arguments::Arguments,
    data::{Value, ValueType},
    links::Version,
};

use ValueType::{Boolean, Float, Integer, ObjectLink, Opaque, String, Unsigned};

/// An object whose instances have what was written to them.
pub struct Table {
    pub id: u16,
    resources: &'static [Resource],
    is_multiple: bool,
    version: Option<Version>,
    pub instances: BTreeMap<u16, Values>,
}

impl Table {
    fn new(id: u16, resources: &'static [Resource]) -> Self {
        Self {
            id,
            resources,
            is_multiple: false,
            version: None,
            instances: BTreeMap::new(),
        }
    }

    fn multiple(mut self) -> Self {
        self.is_multiple = true;
        self
    }

    fn with<const N: usize>(mut self, instance: u16, values: [(u16, Contents); N]) -> Self {
        self.instances.insert(instance, Values::from(values));
        self
    }

    pub fn set(&mut self, instance: u16, resource: u16, value: impl Into<Contents>) {
        let values = self.instances.get_mut(&instance).expect("it is there");
        values.insert(resource, value.into());
    }
}

/// Cellular Connectivity, with the numbers and types that the test cases have for its resources.
/// The OMA registry has others: the eDRX parameters are opaque there, and in version 1.1 the modes
/// that the device supports are 12, and those in use 13.
pub fn cellular(version: Version) -> Table {
    const RESOURCES: &[Resource] = &[
        Resource::read_write(4, Integer),
        Resource::read_write(5, Integer),
        Resource::read(6, Integer),
        Resource::read_write(8, Float),
        Resource::read_write(9, Float),
        Resource::read(11, ObjectLink).multiple(),
        Resource::read(13, Unsigned),
        Resource::read_write(14, Unsigned),
    ];
    let mut table = Table::new(10, RESOURCES).with(
        0,
        [
            (4, 3600.into()),
            (5, 600.into()),
            (6, 40.into()),
            (8, 20.48.into()),
            (9, 51.2.into()),
            (11, Contents::from_iter([(0, Value::ObjectLink(11, 0))])),
        ],
    );
    table.version = Some(version);
    if version == Version(1, 1) {
        table.set(0, 13, Value::Unsigned(3));
        table.set(0, 14, Value::Unsigned(1));
    }
    table
}

pub fn apn_profile() -> Table {
    const RESOURCES: &[Resource] = &[
        Resource::read_write(0, String).mandatory(),
        Resource::read_write(1, String),
        Resource::read_write(3, Boolean),
        Resource::read_write(4, Integer).mandatory(),
    ];
    Table::new(11, RESOURCES)
        .multiple()
        .with(0, [(0, "first".into()), (3, true.into()), (4, 3.into())])
}

pub fn wlan() -> Table {
    const RESOURCES: &[Resource] = &[
        Resource::read_write(0, String).mandatory(),
        Resource::read_write(1, Boolean).mandatory(),
        Resource::read(3, Integer).mandatory(),
        Resource::read(4, String).mandatory(),
        Resource::read_write(8, Integer).mandatory(),
    ];
    Table::new(12, RESOURCES).multiple().with(
        0,
        [
            (0, "wlan0".into()),
            (1, false.into()),
            (3, 0.into()),
            (4, "00005E005301".into()),
            (8, 0.into()),
        ],
    )
}

/// Bearer Selection, with no instance yet.
pub fn bearer() -> Table {
    const RESOURCES: &[Resource] = &[Resource::read_write(0, Integer).multiple()];
    Table::new(13, RESOURCES)
}

/// The Identity of the Portfolio that is there from the start.
pub const IDENTITY: [&str; 4] = ["device 1", "maker 1", "model 1", "software 1"];

pub fn portfolio() -> Table {
    const RESOURCES: &[Resource] = &[Resource::read_write(0, String).multiple().mandatory()];
    let identity = IDENTITY.map(|text| Value::String(text.into()));
    let identity = (0..).zip(identity).collect::<Contents>();
    Table::new(16, RESOURCES)
        .multiple()
        .with(0, [(0, identity)])
}

/// Instance 0 is for what the device sends, and 1 for what the server does.
pub fn container(version: Version) -> Table {
    const RESOURCES: &[Resource] = &[Resource::read_write(0, Opaque).multiple().mandatory()];
    let data = |bytes: &[u8]| Contents::from_iter([(0, Value::Opaque(bytes.into()))]);
    let mut table = Table::new(19, RESOURCES)
        .multiple()
        .with(0, [(0, data(b"46.3"))])
        .with(1, [(0, data(b""))]);
    table.version = Some(version);
    table
}

/// OSCORE with its Sender ID, which could be read if the object was any other. No server may see it.
pub fn oscore() -> Table {
    const RESOURCES: &[Resource] = &[Resource::read(1, String)];
    Table::new(21, RESOURCES).with(0, [(1, "01".into())])
}

/// Event Log. The test cases write to 4011, which the OMA registry has as one that is executed.
pub fn log() -> Table {
    const RESOURCES: &[Resource] = &[
        Resource::read_write(4010, Integer),
        Resource::read_write(4011, String),
        Resource::read(4013, Integer),
        Resource::read(4014, Opaque).mandatory(),
    ];
    Table::new(20, RESOURCES).with(
        0,
        [
            (4010, 0.into()),
            (4011, "0,100".into()),
            (4013, 3.into()),
            (4014, Value::Opaque(vec![0x61, 0x7C, 0xE3]).into()),
        ],
    )
}

impl Object for Table {
    fn definition(&self) -> Definition<'_> {
        let mut definition = Definition::new(self.id, self.resources);
        if let Some(version) = self.version {
            definition = definition.with_version(version);
        }
        match self.is_multiple {
            true => definition.multiple(),
            false => definition,
        }
    }

    fn instances(&self) -> Vec<u16> {
        self.instances.keys().copied().collect()
    }

    fn has(&self, instance: u16, resource: u16) -> bool {
        self.instances[&instance].contains_key(&resource)
    }

    fn read(
        &mut self,
        instance: u16,
        resource: u16,
        _request: &mut Request<Contents>,
    ) -> Result<Contents, Error> {
        let contents = self.instances[&instance].get(&resource);
        contents.cloned().ok_or(Error::NotFound)
    }

    fn write(
        &mut self,
        instance: u16,
        values: Values,
        _request: &mut Request,
    ) -> Result<(), Error> {
        self.instances.entry(instance).or_default().extend(values);
        Ok(())
    }

    fn can_write(&self, _changes: &BTreeMap<u16, Values>, _server: u16) -> lwm2m_client::CanWrite {
        lwm2m_client::CanWrite::Yes
    }

    fn execute(
        &mut self,
        _instance: u16,
        _resource: u16,
        _arguments: &Arguments,
        _request: &mut Request,
    ) -> Result<(), Error> {
        Err(Error::NotAllowed)
    }

    fn create(
        &mut self,
        instances: BTreeMap<u16, Values>,
        _request: &mut Request,
    ) -> Result<(), Error> {
        self.instances.extend(instances);
        Ok(())
    }

    fn delete(&mut self, instance: u16, _request: &mut Request) -> Result<(), Error> {
        self.instances.remove(&instance);
        Ok(())
    }
}

/// The types of these resources, for our server.
pub fn or_well_known(object: u16, resource: u16) -> Option<ValueType> {
    Some(match (object, resource) {
        (10, 4..=6) => Integer,
        (10, 8 | 9) => Float,
        (10, 11) => ObjectLink,
        (10, 13 | 14) => Unsigned,
        (11 | 12, 0) | (11, 1) | (12, 4) | (16, 0) | (20, 4011) => String,
        (11, 3) | (12, 1) => Boolean,
        (11, 4) | (12, 3 | 8) | (13, 0) | (20, 4010 | 4013) => Integer,
        (19, 0) | (20, 4014) => Opaque,
        _ => return crate::test_object::or_well_known(object, resource),
    })
}
