//! OMA TLV (LwM2M Core 1.1, section 7.4.4).

use alloc::{collections::BTreeMap, string::String, vec::Vec};

use super::{
    DecodeError, EncodeError, Node, expect,
    value::{Value, ValueType},
};
use crate::{limit, path::Path};

/// What an entry is of: the two high bits of its type byte.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Instance = 0b00 << 6,
    ResourceInstance = 0b01 << 6,
    /// A resource whose value is its instances' entries.
    Multiple = 0b10 << 6,
    Resource = 0b11 << 6,
}

/// The identifier has 16 bits, not 8.
const LONG_ID: u8 = 1 << 5;

/// What a resource has, to be written.
enum Values<'a> {
    /// Its value, or [`Value::Empty`] when it has instances, but none are there.
    Single(&'a Value),
    Multiple(BTreeMap<u16, &'a Value>),
}

pub(super) fn encode(base: Path, nodes: &[Node]) -> Result<Vec<u8>, EncodeError> {
    let object = match base {
        Path::Root => return Err(EncodeError::Path(base)),
        Path::Object(object)
        | Path::Instance(object, _)
        | Path::Resource(object, ..)
        | Path::ResourceInstance(object, ..) => object,
    };
    // The values may come in any order, but each instance and resource has one entry.
    let mut instances = BTreeMap::<u16, BTreeMap<u16, Values>>::new();
    for node in nodes {
        node.check(&base)?;
        if node.time.is_some() {
            return Err(EncodeError::Time(node.path));
        }
        let value = &node.value;
        let taken = match node.path {
            Path::Resource(_, instance, resource) => instances
                .entry(instance)
                .or_default()
                .insert(resource, Values::Single(value))
                .is_some(),
            Path::ResourceInstance(_, instance, resource, id) => {
                let values = instances
                    .entry(instance)
                    .or_default()
                    .entry(resource)
                    .or_insert_with(|| Values::Multiple(BTreeMap::new()));
                match values {
                    Values::Single(_) => true,
                    Values::Multiple(values) => values.insert(id, value).is_some(),
                }
            }
            // It is empty, but for what other nodes have in it.
            Path::Instance(_, instance) => {
                instances.entry(instance).or_default();
                false
            }
            Path::Root | Path::Object(_) => true,
        };
        if taken {
            return Err(EncodeError::Path(node.path));
        }
    }

    let mut out = Vec::new();
    for (instance, resources) in instances {
        let entries = encode_all(object, instance, &resources)?;
        match base {
            // The instance has its own entry whenever the request does not say which it is.
            Path::Object(_) => {
                let path = Path::Instance(object, instance);
                put(&mut out, Kind::Instance, instance, &entries)
                    .ok_or(EncodeError::Value(path))?;
            }
            // So has the resource instance, and needs no resource around it.
            Path::ResourceInstance(.., id) => {
                for node in nodes {
                    put(&mut out, Kind::ResourceInstance, id, &to_bytes(&node.value))
                        .ok_or(EncodeError::Value(node.path))?;
                }
            }
            _ => out = entries,
        }
    }
    Ok(out)
}

/// Writes the entries of an object instance.
fn encode_all(
    object: u16,
    instance: u16,
    resources: &BTreeMap<u16, Values>,
) -> Result<Vec<u8>, EncodeError> {
    let mut out = Vec::new();
    for (&resource, values) in resources {
        let path = Path::Resource(object, instance, resource);
        let written = match values {
            Values::Single(Value::Empty) => put(&mut out, Kind::Multiple, resource, &[]),
            Values::Single(value) => put(&mut out, Kind::Resource, resource, &to_bytes(value)),
            Values::Multiple(values) => {
                let mut entries = Vec::new();
                for (&id, value) in values {
                    let path = Path::ResourceInstance(object, instance, resource, id);
                    put(&mut entries, Kind::ResourceInstance, id, &to_bytes(value))
                        .ok_or(EncodeError::Value(path))?;
                }
                put(&mut out, Kind::Multiple, resource, &entries)
            }
        };
        written.ok_or(EncodeError::Value(path))?;
    }
    Ok(out)
}

/// Writes an entry, with its identifier and its length in as few bytes as they fit,
/// unless it is too long.
fn put(out: &mut Vec<u8>, kind: Kind, id: u16, value: &[u8]) -> Option<()> {
    let length = u32::try_from(value.len()).ok()?;
    let [top, high, middle, low] = length.to_be_bytes();
    let (length_type, length) = match length {
        0..=7 => (low, &[][..]),
        8..=0xff => (1 << 3, &[low][..]),
        0x100..=0xffff => (2 << 3, &[middle, low][..]),
        _ if top == 0 => (3 << 3, &[high, middle, low][..]),
        _ => return None,
    };
    match (u8::try_from(id), id.to_be_bytes()) {
        (Ok(id), _) => out.extend([kind as u8 | length_type, id]),
        (_, [high, low]) => out.extend([kind as u8 | LONG_ID | length_type, high, low]),
    }
    out.extend(length);
    out.extend(value);
    Some(())
}

/// The value's bytes, in the shortest length its type has (appendix C).
fn to_bytes(value: &Value) -> Vec<u8> {
    match *value {
        Value::String(ref text) | Value::CoreLink(ref text) => text.clone().into_bytes(),
        Value::Opaque(ref bytes) => bytes.clone(),
        Value::Empty => Vec::new(),
        Value::Boolean(boolean) => [u8::from(boolean)].into(),
        Value::ObjectLink(object, instance) => {
            [object.to_be_bytes(), instance.to_be_bytes()].concat()
        }
        Value::Float(float) => {
            let short = float as f32;
            if f64::from(short) == float {
                short.to_be_bytes().into()
            } else {
                float.to_be_bytes().into()
            }
        }
        Value::Integer(integer) | Value::Time(integer) => {
            if let Ok(short) = i8::try_from(integer) {
                short.to_be_bytes().into()
            } else if let Ok(short) = i16::try_from(integer) {
                short.to_be_bytes().into()
            } else if let Ok(short) = i32::try_from(integer) {
                short.to_be_bytes().into()
            } else {
                integer.to_be_bytes().into()
            }
        }
        Value::Unsigned(integer) => {
            if let Ok(short) = u8::try_from(integer) {
                short.to_be_bytes().into()
            } else if let Ok(short) = u16::try_from(integer) {
                short.to_be_bytes().into()
            } else if let Ok(short) = u32::try_from(integer) {
                short.to_be_bytes().into()
            } else {
                integer.to_be_bytes().into()
            }
        }
    }
}

pub(super) fn decode(
    base: Path,
    payload: &[u8],
    max: usize,
    value_type: &impl Fn(u16, u16) -> Option<ValueType>,
) -> Result<Vec<Node>, DecodeError> {
    let (object, instance) = match base {
        Path::Root => return Err(DecodeError::Path),
        Path::Object(object) => (object, None),
        Path::Instance(object, instance)
        | Path::Resource(object, instance, _)
        | Path::ResourceInstance(object, instance, ..) => (object, Some(instance)),
    };
    let mut decoder = Decoder {
        base,
        value_type,
        max,
        nodes: Vec::new(),
    };
    for entry in Entries(payload) {
        let entry = entry?;
        match (entry.kind, base) {
            (Kind::Instance, _) => {
                if entry.value.is_empty() {
                    decoder.empty(Path::Instance(object, entry.id))?;
                }
                for resource in Entries(entry.value) {
                    decoder.resource(object, entry.id, resource?)?;
                }
            }
            (Kind::Resource | Kind::Multiple, _) => {
                let instance = instance.ok_or(DecodeError::NoInstance)?;
                decoder.resource(object, instance, entry)?;
            }
            // What answers a read of one resource instance.
            (
                Kind::ResourceInstance,
                Path::Resource(_, instance, id) | Path::ResourceInstance(_, instance, id, _),
            ) => {
                let path = Path::ResourceInstance(object, instance, id, entry.id);
                decoder.value(path, entry.value)?;
            }
            (Kind::ResourceInstance, _) => return Err(DecodeError::Malformed),
        }
    }
    Ok(decoder.nodes)
}

struct Decoder<'a, F> {
    base: Path,
    value_type: &'a F,
    max: usize,
    nodes: Vec<Node>,
}

impl<F: Fn(u16, u16) -> Option<ValueType>> Decoder<'_, F> {
    /// Reads an entry of an object instance.
    fn resource(&mut self, object: u16, instance: u16, entry: Entry) -> Result<(), DecodeError> {
        match entry.kind {
            Kind::Resource => {
                self.value(Path::Resource(object, instance, entry.id), entry.value)?;
            }
            Kind::Multiple => {
                if entry.value.is_empty() {
                    self.empty(Path::Resource(object, instance, entry.id))?;
                }
                for inner in Entries(entry.value) {
                    let inner = inner?;
                    if inner.kind != Kind::ResourceInstance {
                        return Err(DecodeError::Malformed);
                    }
                    let path = Path::ResourceInstance(object, instance, entry.id, inner.id);
                    self.value(path, inner.value)?;
                }
            }
            Kind::Instance | Kind::ResourceInstance => return Err(DecodeError::Malformed),
        }
        Ok(())
    }

    /// Takes an entry with nothing in it.
    fn empty(&mut self, path: Path) -> Result<(), DecodeError> {
        if !self.base.contains(&path) {
            return Err(DecodeError::Path);
        }
        self.push(Node::new(path, Value::Empty))
    }

    fn value(&mut self, path: Path, bytes: &[u8]) -> Result<(), DecodeError> {
        let expected = expect(&self.base, path, self.value_type)?;
        let value = from_bytes(bytes, expected).ok_or(DecodeError::Value(path))?;
        self.push(Node::new(path, value))
    }

    fn push(&mut self, node: Node) -> Result<(), DecodeError> {
        limit::push(&mut self.nodes, node, self.max).ok_or(DecodeError::TooManyValues)
    }
}

/// Where the value of a resource starts in the payload that begins with this, and how long it is,
/// when the payload is that value and nothing else.
#[cfg(feature = "pieces")]
pub(super) fn start(resource: u16, payload: &[u8]) -> Option<(usize, usize)> {
    let mut entries = Entries(payload);
    let (kind, id, length) = entries.head()?;
    let start = payload.len() - entries.0.len();
    (kind == Kind::Resource && id == resource).then_some((start, length))
}

struct Entry<'a> {
    kind: Kind,
    id: u16,
    value: &'a [u8],
}

/// The entries in what is left to read. Nothing follows an error.
struct Entries<'a>(&'a [u8]);

impl<'a> Iterator for Entries<'a> {
    type Item = Result<Entry<'a>, DecodeError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.0.is_empty() {
            return None;
        }
        let entry = self.entry().ok_or(DecodeError::Malformed);
        if entry.is_err() {
            self.0 = &[];
        }
        Some(entry)
    }
}

impl<'a> Entries<'a> {
    fn entry(&mut self) -> Option<Entry<'a>> {
        let (kind, id, length) = self.head()?;
        let (value, rest) = self.0.split_at_checked(length)?;
        self.0 = rest;
        Some(Entry { kind, id, value })
    }

    /// What is before a value: what it is of, and how long it is.
    fn head(&mut self) -> Option<(Kind, u16, usize)> {
        let [first] = self.take()?;
        let kind = match first >> 6 {
            0b00 => Kind::Instance,
            0b01 => Kind::ResourceInstance,
            0b10 => Kind::Multiple,
            _ => Kind::Resource,
        };
        let id = if first & LONG_ID == 0 {
            let [id] = self.take()?;
            u16::from(id)
        } else {
            u16::from_be_bytes(self.take()?)
        };
        // No object instance, resource or resource instance has it (section 7.3).
        if id == u16::MAX {
            return None;
        }
        let length = match first >> 3 & 0b11 {
            0 => u32::from(first & 0b111),
            1 => {
                let [low] = self.take()?;
                u32::from(low)
            }
            2 => u32::from(u16::from_be_bytes(self.take()?)),
            _ => {
                let [high, middle, low] = self.take()?;
                u32::from_be_bytes([0, high, middle, low])
            }
        };
        Some((kind, id, usize::try_from(length).ok()?))
    }

    fn take<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (taken, rest) = self.0.split_first_chunk()?;
        self.0 = rest;
        Some(*taken)
    }
}

/// Reads a value of the type, or takes the bytes as they are when it is not known.
fn from_bytes(bytes: &[u8], expected: Option<ValueType>) -> Option<Value> {
    let text = || String::from_utf8(bytes.to_vec()).ok();
    let integer = || {
        Some(match *bytes {
            [a] => i64::from(i8::from_be_bytes([a])),
            [a, b] => i64::from(i16::from_be_bytes([a, b])),
            [a, b, c, d] => i64::from(i32::from_be_bytes([a, b, c, d])),
            _ => i64::from_be_bytes(bytes.try_into().ok()?),
        })
    };
    Some(match expected {
        None | Some(ValueType::Opaque) => Value::Opaque(bytes.to_vec()),
        Some(ValueType::String) => Value::String(text()?),
        Some(ValueType::CoreLink) => Value::CoreLink(text()?),
        Some(ValueType::Integer) => Value::Integer(integer()?),
        Some(ValueType::Time) => Value::Time(integer()?),
        Some(ValueType::Unsigned) => Value::Unsigned(match *bytes {
            [a] => u64::from(a),
            [a, b] => u64::from(u16::from_be_bytes([a, b])),
            [a, b, c, d] => u64::from(u32::from_be_bytes([a, b, c, d])),
            _ => u64::from_be_bytes(bytes.try_into().ok()?),
        }),
        Some(ValueType::Float) => Value::Float(match *bytes {
            [a, b, c, d] => f64::from(f32::from_be_bytes([a, b, c, d])),
            _ => f64::from_be_bytes(bytes.try_into().ok()?),
        }),
        Some(ValueType::Boolean) => Value::Boolean(match bytes {
            [0] => false,
            [1] => true,
            _ => return None,
        }),
        Some(ValueType::ObjectLink) => {
            let &[a, b, c, d] = bytes else { return None };
            Value::ObjectLink(u16::from_be_bytes([a, b]), u16::from_be_bytes([c, d]))
        }
    })
}
