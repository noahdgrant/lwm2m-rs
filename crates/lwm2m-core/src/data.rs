//! The values of resources, and the formats they travel in (LwM2M Core 1.1, section 7.4).
//!
//! A payload is a list of [`Node`]s: the value of each resource, or of each instance of a
//! multiple-instance resource. That is so for a read of one resource and for a read of a whole
//! object, for a write, and for a Send.
//!
//! ```
//! use lwm2m_core::{
//!     data::{DataFormat, Node, Value, ValueType},
//!     path::Path,
//! };
//!
//! let device = Path::Instance(3, 0);
//! let nodes = [
//!     Node::new(Path::Resource(3, 0, 0), Value::String("Example".into())),
//!     Node::new(Path::ResourceInstance(3, 0, 7, 0), Value::Integer(3800)),
//! ];
//! let payload = DataFormat::Tlv.encode(device, None, &nodes)?;
//!
//! let types = |object, resource| match (object, resource) {
//!     (3, 0) => Some(ValueType::String),
//!     (3, 7) => Some(ValueType::Integer),
//!     _ => None,
//! };
//! assert_eq!(DataFormat::Tlv.decode(device, None, &payload, types)?, nodes);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

mod cbor;
mod json;
mod senml;
mod text;
mod tlv;
mod value;

use alloc::vec::Vec;
use core::fmt;

use crate::{links::AlternatePath, path::Path};
pub use value::{Value, ValueType};

/// A format of a payload that holds values.
///
/// CoRE Link Format, which holds none, is in [`links`](crate::links).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DataFormat {
    /// `text/plain`: one value, as text.
    Text,
    /// `application/octet-stream`: one opaque value, as it is.
    Opaque,
    /// `application/cbor`: one value.
    Cbor,
    /// `application/senml+json`: any number of values, each with a time if it needs one.
    SenmlJson,
    /// `application/senml+cbor`: any number of values, each with a time if it needs one.
    SenmlCbor,
    /// `application/vnd.oma.lwm2m+tlv`: the values of one object, or of a part of it.
    Tlv,
}

/// The value of a resource, or of one instance of a multiple-instance resource.
#[derive(Clone, Debug, PartialEq)]
pub struct Node {
    /// A [`Path::Resource`], or a [`Path::ResourceInstance`] when the resource has instances.
    pub path: Path,
    /// When the value was so, in seconds, if the payload says. Only the SenML formats can.
    ///
    /// From 2^28 up it is since the Unix epoch. Below that it is relative to now, and
    /// negative for the past (RFC 8428, section 4.5.3).
    pub time: Option<f64>,
    /// The value.
    pub value: Value,
}

impl Node {
    /// A value with no time.
    pub fn new(path: Path, value: Value) -> Self {
        Self {
            path,
            time: None,
            value,
        }
    }
}

/// The values cannot be put in the format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum EncodeError {
    /// The format cannot hold these paths together: one is not a resource, is not at or below
    /// the path the payload is for, or is there twice, or the format is for one value only.
    Path,
    /// The format cannot hold this value: it is too long, not a finite number, or, for
    /// [`DataFormat::Opaque`], not opaque.
    Value,
    /// The format has no times, or the time is not a finite number.
    Time,
    /// The format cannot hold paths without values.
    Format,
}

/// The payload cannot be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DecodeError {
    /// It is not of the format.
    Malformed,
    /// It names something that is not a resource, or not at or below the path it is for.
    Path,
    /// It is for an object, and has resources without saying of which instance. A Create may
    /// leave the choice of the instance to the client this way (LwM2M Core 1.1, section 6.3.6):
    /// choose one, and decode again with its path.
    NoInstance,
    /// The value of this path is not of the resource's type.
    Value(Path),
    /// It uses a later version of SenML, or an extension that must not be ignored
    /// (RFC 8428, section 4.4).
    Unsupported,
}

impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Path => "the format cannot hold these paths",
            Self::Value => "the format cannot hold this value",
            Self::Time => "the format cannot hold this time",
            Self::Format => "the format cannot hold paths without values",
        })
    }
}

impl core::error::Error for EncodeError {}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed => f.write_str("not of the data format"),
            Self::Path => f.write_str("a value of something else than was asked"),
            Self::NoInstance => f.write_str("the object instance is not said"),
            Self::Value(path) => write!(f, "the value of {path} is not of its type"),
            Self::Unsupported => f.write_str("a version or an extension of SenML not supported"),
        }
    }
}

impl core::error::Error for DecodeError {}

impl DataFormat {
    /// The format with this CoAP Content-Format number.
    pub fn from_content_format(number: u16) -> Option<Self> {
        Some(match number {
            0 => Self::Text,
            42 => Self::Opaque,
            60 => Self::Cbor,
            110 => Self::SenmlJson,
            112 => Self::SenmlCbor,
            11542 => Self::Tlv,
            _ => return None,
        })
    }

    /// The format's CoAP Content-Format number.
    pub fn content_format(self) -> u16 {
        match self {
            Self::Text => 0,
            Self::Opaque => 42,
            Self::Cbor => 60,
            Self::SenmlJson => 110,
            Self::SenmlCbor => 112,
            Self::Tlv => 11542,
        }
    }

    /// Writes the payload of a request to `base`, or of the response to one.
    ///
    /// For what is not about one path, such as a Send or a composite operation, `base` is
    /// [`Path::Root`], and the format one of SenML. `root` is the client's alternate path, if
    /// it has one: SenML names start with it.
    pub fn encode(
        self,
        base: Path,
        root: Option<&AlternatePath>,
        nodes: &[Node],
    ) -> Result<Vec<u8>, EncodeError> {
        match self {
            Self::SenmlJson => json::write(&senml::entries(base, root, nodes)?),
            Self::SenmlCbor => Ok(cbor::write(&senml::entries(base, root, nodes)?)),
            _ if nodes.iter().any(|node| node.time.is_some()) => Err(EncodeError::Time),
            Self::Tlv => tlv::encode(base, nodes),
            Self::Text | Self::Opaque | Self::Cbor => {
                let [Node { path, value, .. }] = nodes else {
                    return Err(EncodeError::Path);
                };
                if *path != base || !has_value(&base) {
                    return Err(EncodeError::Path);
                }
                match (self, value) {
                    (Self::Text, value) => text::encode(value),
                    (Self::Cbor, value) => Ok(cbor::encode(value)),
                    (_, Value::Opaque(bytes)) => Ok(bytes.clone()),
                    _ => Err(EncodeError::Value),
                }
            }
        }
    }

    /// Reads the payload of a request to `base`, or of the response to one.
    ///
    /// `base` and `root` are as for [`encode`](Self::encode). A payload with a value that is
    /// not at or below `base` is refused, so a write reaches nothing but what it was sent to.
    ///
    /// `value_type` gives the type of a resource from the IDs of its object and of the
    /// resource itself. Without one, the value is what the format alone says: for
    /// [`Text`](Self::Text) and [`Tlv`](Self::Tlv) that is always [`Value::Opaque`] with the
    /// bytes as they came, and for the others a whole number is a [`Value::Integer`] when it
    /// fits in one.
    ///
    /// The nodes are in the payload's order. An instance, or a multiple-instance resource, that
    /// TLV lists with nothing in it has no node. The memory used is at most a fixed multiple of
    /// the payload's length, so limit that.
    pub fn decode(
        self,
        base: Path,
        root: Option<&AlternatePath>,
        payload: &[u8],
        value_type: impl Fn(u16, u16) -> Option<ValueType>,
    ) -> Result<Vec<Node>, DecodeError> {
        match self {
            Self::SenmlJson | Self::SenmlCbor => {
                let mut nodes = Vec::new();
                self.read_senml(root, payload, |entry| {
                    let path = entry.path;
                    let value = entry.value.ok_or(DecodeError::Malformed)?;
                    let expected = expect(&base, path, &value_type)?;
                    nodes.push(Node {
                        path,
                        time: entry.time,
                        value: value.into_value(expected).ok_or(DecodeError::Value(path))?,
                    });
                    Ok(())
                })?;
                Ok(nodes)
            }
            Self::Tlv => tlv::decode(base, payload, &value_type),
            Self::Text | Self::Opaque | Self::Cbor => {
                let expected = expect(&base, base, &value_type)?;
                let value = match self {
                    Self::Text => text::decode(payload, expected),
                    Self::Cbor => cbor::decode(payload)?.into_value(expected),
                    _ => matches!(expected, None | Some(ValueType::Opaque))
                        .then(|| Value::Opaque(payload.to_vec())),
                };
                let value = value.ok_or(DecodeError::Value(base))?;
                Ok(Vec::from([Node::new(base, value)]))
            }
        }
    }

    /// Writes the paths a Read-Composite or an Observe-Composite is for. Only the SenML
    /// formats can hold them (LwM2M Core 1.1, section 6.3.8).
    pub fn encode_paths(
        self,
        root: Option<&AlternatePath>,
        paths: &[Path],
    ) -> Result<Vec<u8>, EncodeError> {
        let entries = senml::path_entries(root, paths);
        match self {
            Self::SenmlJson => json::write(&entries),
            Self::SenmlCbor => Ok(cbor::write(&entries)),
            _ => Err(EncodeError::Format),
        }
    }

    /// Reads the paths a Read-Composite or an Observe-Composite is for.
    pub fn decode_paths(
        self,
        root: Option<&AlternatePath>,
        payload: &[u8],
    ) -> Result<Vec<Path>, DecodeError> {
        let mut paths = Vec::new();
        self.read_senml(root, payload, |entry| {
            if entry.value.is_some() {
                return Err(DecodeError::Malformed);
            }
            paths.push(entry.path);
            Ok(())
        })?;
        Ok(paths)
    }

    /// Gives `sink` each record of a SenML payload, with the base fields applied.
    fn read_senml(
        self,
        root: Option<&AlternatePath>,
        payload: &[u8],
        mut sink: impl FnMut(senml::Resolved) -> Result<(), DecodeError>,
    ) -> Result<(), DecodeError> {
        let mut resolver = senml::Resolver::new(root);
        match self {
            Self::SenmlJson => json::read(payload, |record| sink(resolver.resolve(record)?)),
            Self::SenmlCbor => cbor::read(payload, |record| sink(resolver.resolve(record)?)),
            _ => Err(DecodeError::Malformed),
        }
    }
}

/// Whether a value can be at this path.
fn has_value(path: &Path) -> bool {
    matches!(path, Path::Resource(..) | Path::ResourceInstance(..))
}

/// The type a value at `path` should have, if a payload for `base` may have one there.
fn expect(
    base: &Path,
    path: Path,
    value_type: &impl Fn(u16, u16) -> Option<ValueType>,
) -> Result<Option<ValueType>, DecodeError> {
    match path {
        Path::Resource(object, _, resource) | Path::ResourceInstance(object, _, resource, _)
            if base.contains(&path) =>
        {
            Ok(value_type(object, resource))
        }
        _ => Err(DecodeError::Path),
    }
}

#[cfg(test)]
mod tests;
