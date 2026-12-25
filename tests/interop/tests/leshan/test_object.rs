//! The "LwM2M v1.1 Test Object" of the OMA registry, which Leshan's client has. It has a resource
//! of each type, and one with instances of each type.

use lwm2m_core::{
    data::{Node, Value, ValueType},
    path::Path,
};
use lwm2m_server::well_known_type;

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
pub const FLOAT: u16 = 130;
pub const OPAQUE: u16 = 150;

/// The same type as the resource without it, but with instances.
pub const MULTIPLE: u16 = 1000;

/// A value for each resource that has one. None is what the object starts with.
pub fn values() -> [(u16, Value); 9] {
    [
        (STRING, Value::String("h\u{e9}llo, \"w\" \\".into())),
        (INTEGER, Value::Integer(-1_234_567_890_123)),
        // Only an unsigned integer can be so large. The largest ones do not come back: Leshan
        // writes 2^64 - 1 in TLV as one byte, 255.
        (125, Value::Unsigned((1 << 63) + 12_345)),
        (FLOAT, Value::Float(-1.5e-7)),
        (140, Value::Boolean(true)),
        (OPAQUE, Value::Opaque(vec![0, 255, 7])),
        (160, Value::Time(1_476_186_613)),
        (170, Value::ObjectLink(1, 0)),
        (180, Value::CoreLink("</3/0/1>,</4/0>".into())),
    ]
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
