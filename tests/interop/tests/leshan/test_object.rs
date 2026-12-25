//! The "LwM2M v1.1 Test Object" of the OMA registry, which Leshan's client has. It has a resource
//! of each type, and one with instances of each type.

use std::collections::BTreeMap;

use lwm2m_client::{Contents, Definition, Error, Object, Request, Resource, Values};
use lwm2m_core::{
    arguments::Arguments,
    data::{Node, Value, ValueType},
    path::Path,
};
use lwm2m_server::well_known_type;
use serde_json::{Value as Json, json};

pub const ID: u16 = 3442;

/// Executed: its values are those it starts with.
pub const RESET: u16 = 0;
/// Executed: its values are empty or 0.
pub const CLEAR: u16 = 2;
/// Executed: it keeps the arguments.
pub const EXECUTE: u16 = 3;
/// The arguments of the last Execute, each in the resource instance of its digit.
pub const ARGUMENTS: u16 = 4;
pub const STRING: u16 = 110;
pub const INTEGER: u16 = 120;
pub const UNSIGNED: u16 = 125;
pub const FLOAT: u16 = 130;
pub const BOOLEAN: u16 = 140;
pub const OPAQUE: u16 = 150;
pub const TIME: u16 = 160;
pub const OBJECT_LINK: u16 = 170;
pub const CORE_LINK: u16 = 180;

/// The same type as the resource without it, but with instances.
pub const MULTIPLE: u16 = 1000;

/// A value for each resource that has one. None is what the object starts with.
pub fn values() -> [(u16, Value); 9] {
    [
        (STRING, Value::String("h\u{e9}llo, \"w\" \\".into())),
        (INTEGER, Value::Integer(-1_234_567_890_123)),
        // Only an unsigned integer can be so large. The largest ones do not come back: Leshan
        // writes 2^64 - 1 in TLV as one byte, 255.
        (UNSIGNED, Value::Unsigned((1 << 63) + 12_345)),
        (FLOAT, Value::Float(-1.5e-7)),
        (BOOLEAN, Value::Boolean(true)),
        (OPAQUE, Value::Opaque(vec![0, 255, 7])),
        (TIME, Value::Time(1_476_186_613)),
        (OBJECT_LINK, Value::ObjectLink(1, 0)),
        (CORE_LINK, Value::CoreLink("</3/0/1>,</4/0>".into())),
    ]
}

/// The same values as Leshan's REST API has them, with the names of their types.
pub fn json_values() -> [(u16, &'static str, Json); 9] {
    [
        (STRING, "STRING", json!("h\u{e9}llo, \"w\" \\")),
        (INTEGER, "INTEGER", json!("-1234567890123")),
        (UNSIGNED, "UNSIGNED_INTEGER", json!("9223372036854788153")),
        (FLOAT, "FLOAT", json!("-1.5E-7")),
        (BOOLEAN, "BOOLEAN", json!(true)),
        (OPAQUE, "OPAQUE", json!("00ff07")),
        // In milliseconds.
        (TIME, "TIME", json!(1_476_186_613_000_i64)),
        (
            OBJECT_LINK,
            "OBJLNK",
            json!({"objectId": 1, "objectInstanceId": 0, "nullLink": false}),
        ),
        (CORE_LINK, "CORELINK", json!("</3/0/1>,</4/0>")),
    ]
}

/// Integers that TLV has in 2 bytes and in 4, and a float that it has in 4. The integer and the
/// float in `values` take 8.
pub fn short_values() -> [(u16, Value); 3] {
    [
        (INTEGER, Value::Integer(-1_234)),
        (INTEGER, Value::Integer(1_234_567)),
        (FLOAT, Value::Float(21.5)),
    ]
}

/// The same values as `short_values`, as Leshan's REST API has them.
pub fn short_json_values() -> [(u16, &'static str, Json); 3] {
    [
        (INTEGER, "INTEGER", json!("-1234")),
        (INTEGER, "INTEGER", json!("1234567")),
        (FLOAT, "FLOAT", json!("21.5")),
    ]
}

/// What `nodes` gives, as Leshan's REST API has it.
pub fn json_resources() -> Vec<Json> {
    let values = json_values();
    let single = values.iter().map(|(id, kind, value)| {
        json!({"id": id, "kind": "singleResource", "type": kind, "value": value})
    });
    let multiple = values.iter().map(|(id, kind, value)| {
        let values = json!({"1": value, "300": value});
        json!({"id": id + MULTIPLE, "kind": "multiResource", "type": kind, "values": values})
    });
    single.chain(multiple).collect()
}

/// What `nodes` gives, as our client has it.
pub fn contents() -> Values {
    let values = values().into_iter();
    values
        .flat_map(|(id, value)| {
            let multiple = [(1, value.clone()), (300, value.clone())];
            [
                (id, value.into()),
                (id + MULTIPLE, multiple.into_iter().collect()),
            ]
        })
        .collect()
}

/// The model of the server, with this object in it.
pub fn or_well_known(object: u16, resource: u16) -> Option<ValueType> {
    if object != ID {
        return well_known_type(object, resource);
    }
    if resource == ARGUMENTS {
        return Some(ValueType::String);
    }
    let single = resource.checked_sub(MULTIPLE).unwrap_or(resource);
    let (_, value) = values().into_iter().find(|(id, _)| *id == single)?;
    value.value_type()
}

/// Of the instance that is there from the start.
pub fn resource(id: u16) -> Path {
    Path::Resource(ID, 0, id)
}

/// Every resource that has a value, with two instances where it can have more than one.
pub fn nodes(instance: u16) -> Vec<Node> {
    let mut nodes = Vec::new();
    for (id, value) in values() {
        nodes.push(Node::new(Path::Resource(ID, instance, id), value.clone()));
        for resource_instance in [1, 300] {
            let path = Path::ResourceInstance(ID, instance, id + MULTIPLE, resource_instance);
            nodes.push(Node::new(path, value.clone()));
        }
    }
    sorted(nodes)
}

/// By path: Leshan's client has them in no particular order.
pub fn sorted(mut nodes: Vec<Node>) -> Vec<Node> {
    nodes.sort_by_key(|node| node.path);
    nodes
}

/// The object as our client has it. Every resource is optional, and it only has those that were
/// written or created.
#[derive(Default)]
pub struct TestObject {
    pub instances: BTreeMap<u16, Values>,
}

const RESOURCES: [Resource; 20] = {
    use ValueType::{
        Boolean, CoreLink, Float, Integer, ObjectLink, Opaque, String, Time, Unsigned,
    };
    const fn one(id: u16, value_type: ValueType) -> Resource {
        Resource::read_write(id, value_type)
    }
    const fn many(id: u16, value_type: ValueType) -> Resource {
        Resource::read_write(id + MULTIPLE, value_type).multiple()
    }
    [
        Resource::execute(EXECUTE),
        Resource::read(ARGUMENTS, String).multiple(),
        one(STRING, String),
        one(INTEGER, Integer),
        one(UNSIGNED, Unsigned),
        one(FLOAT, Float),
        one(BOOLEAN, Boolean),
        one(OPAQUE, Opaque),
        one(TIME, Time),
        one(OBJECT_LINK, ObjectLink),
        one(CORE_LINK, CoreLink),
        many(STRING, String),
        many(INTEGER, Integer),
        many(UNSIGNED, Unsigned),
        many(FLOAT, Float),
        many(BOOLEAN, Boolean),
        many(OPAQUE, Opaque),
        many(TIME, Time),
        many(OBJECT_LINK, ObjectLink),
        many(CORE_LINK, CoreLink),
    ]
};

impl Object for TestObject {
    fn definition(&self) -> Definition<'_> {
        Definition::new(ID, &RESOURCES).multiple()
    }

    fn instances(&self) -> Vec<u16> {
        self.instances.keys().copied().collect()
    }

    fn has(&self, instance: u16, resource: u16) -> bool {
        resource == EXECUTE || self.instances[&instance].contains_key(&resource)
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

    fn replace(
        &mut self,
        instance: u16,
        values: Values,
        _request: &mut Request,
    ) -> Result<(), Error> {
        self.instances.insert(instance, values);
        Ok(())
    }

    fn execute(
        &mut self,
        instance: u16,
        _resource: u16,
        arguments: &Arguments,
        _request: &mut Request,
    ) -> Result<(), Error> {
        let arguments = arguments.iter().map(|(digit, value)| {
            let value = value.unwrap_or_default();
            (u16::from(digit), Value::String(value.into()))
        });
        let resources = self.instances.entry(instance).or_default();
        resources.insert(ARGUMENTS, arguments.collect());
        Ok(())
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
