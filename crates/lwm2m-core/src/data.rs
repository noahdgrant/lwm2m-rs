//! The values of resources, and the formats they travel in (LwM2M Core 1.1, section 7.4).
//!
//! A payload is a list of [`Node`]s: the value of each resource, or of each instance of a
//! multiple-instance resource. That is so for a read of one resource and for a read of a whole
//! object, for a write, and for a Send.
//!
//! ```
//! use lwm2m_core::{
//!     data::{DataFormat, DecodeOptions, Node, Value, ValueType},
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
//! let options = DecodeOptions::default();
//! assert_eq!(DataFormat::Tlv.decode(device, &payload, options, types)?, nodes);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

mod cbor;
mod json;
mod json_1_0;
mod senml;
mod text;
mod tlv;
mod value;

use alloc::{string::String, vec::Vec};
use core::{fmt, time::Duration};

use crate::{
    arguments::Arguments,
    limit,
    links::{self, AlternatePath},
    path::Path,
};
use value::Scalar;
pub use value::{Value, ValueType};

/// A format of a payload that holds values.
///
/// CoRE Link Format, which holds none, is in [`links`].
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
    /// `application/vnd.oma.lwm2m+json`: any number of values, each with a time if it needs one.
    ///
    /// Only a client of LwM2M 1.0 has it, and not each of them. Later ones must not use it, and
    /// have [`SenmlJson`](Self::SenmlJson) (LwM2M Core 1.1, section 7.4.5).
    Json,
}

/// The value of a resource, or of one instance of a multiple-instance resource.
///
/// With [`Value::Empty`] it is an object instance that has no resources, or a multiple-instance
/// resource that has no instances. Nothing else has such a node, so one with a value is always at
/// a resource or a resource instance.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct Node {
    /// A [`Path::Resource`], or a [`Path::ResourceInstance`] when the resource has instances.
    /// With [`Value::Empty`], a [`Path::Instance`] or a [`Path::Resource`].
    pub path: Path,
    /// When the value was so, in seconds, if the payload says. Only the SenML formats and
    /// [`DataFormat::Json`] can.
    ///
    /// From 2^28 up it is since the Unix epoch. Below that it is relative to now, and
    /// negative for the past (RFC 8428, section 4.5.3). In [`DataFormat::Json`] any time above 0
    /// is since the Unix epoch (LwM2M 1.0.2, section 6.4.4).
    ///
    /// So a time of 0 or less, or from 2^28 up, means the same in every format, and one between
    /// them does not. The seconds since a device started are between them: one that has no clock
    /// has to give how long ago the value was so instead, as a negative time.
    pub time: Option<f64>,
    /// The value.
    pub value: Value,
}

/// From here up a time in SenML is since the Unix epoch, and not relative to now (RFC 8428, section
/// 4.5.3). It is 2^28.
const FIRST_ABSOLUTE: f64 = 268_435_456.0;

impl Node {
    /// A value with no time.
    pub fn new(path: Path, value: Value) -> Self {
        Self {
            path,
            time: None,
            value,
        }
    }

    /// The same, with a [`time`](Self::time).
    pub fn with_time(mut self, time: f64) -> Self {
        self.time = Some(time);
        self
    }

    /// The same, as it was this long ago. A payload has that as a [`time`](Self::time) relative to
    /// when it arrives, so take the age when it is sent. What it takes to arrive is not counted: when
    /// messages are lost and sent again, the values look later than they were, by up to a minute
    /// or more. [`with_time`](Self::with_time) and the time since the Unix epoch do not have that.
    ///
    /// The age has to count the time that the device slept. On Linux `std::time::Instant` does not
    /// count the time a machine is suspended, and gives an age that is too small.
    ///
    /// It is kept in whole 256ths of a second, whose decimals are few enough for every peer:
    /// Leshan refuses more than 9. Two values of one resource less than that apart may get the same
    /// time, which a peer can refuse.
    pub fn with_age(self, age: Duration) -> Self {
        let ticks = age.as_nanos() * 256 / 1_000_000_000;
        self.with_time(0.0 - ticks as f64 / 256.0)
    }

    /// When the value was so, in seconds since the Unix epoch, for one that came at `now`. A
    /// [`time`](Self::time) that is relative counts from then, and so does one that is missing (RFC
    /// 8428, section 4.5.3).
    ///
    /// In [`DataFormat::Json`] a time from 1 to 2^28 is since the epoch already, so do not ask for
    /// what came in that.
    pub fn unix_time(&self, now: f64) -> f64 {
        match self.time.unwrap_or(0.0) {
            relative if relative < FIRST_ABSOLUTE => now + relative,
            absolute => absolute,
        }
    }

    /// Checks that a payload for `base` may have it.
    fn check(&self, base: &Path) -> Result<(), EncodeError> {
        let right = match self.path {
            Path::Root | Path::Object(_) => false,
            Path::Instance(..) => self.value == Value::Empty,
            Path::Resource(..) => true,
            Path::ResourceInstance(..) => self.value != Value::Empty,
        };
        if right && self.path.is_valid() && base.contains(&self.path) {
            Ok(())
        } else {
            Err(EncodeError::Path(self.path))
        }
    }
}

/// How to read what a peer sends: here, and in [`discover`](crate::discover). Start from the
/// default, and set what differs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct DecodeOptions<'a> {
    /// The client's alternate path, if it has one.
    pub root: Option<&'a AlternatePath>,
    /// How many values, paths or links there may be. Those that are there twice count, and so do
    /// those of a resource that is not known. The default is 10,000, which holds a list of 1,000
    /// object instances with 10 resources each.
    ///
    /// A limit on the length of the payload does not do for this one: in TLV two bytes can be a
    /// value, which is a [`Node`] of 48 bytes on a processor of 32 bits, and of 64 on one of 64
    /// bits. While the list grows it takes up to twice that, and what the values have in strings
    /// and bytes is besides, which the payload's length does limit.
    pub max_values: usize,
}

impl Default for DecodeOptions<'_> {
    fn default() -> Self {
        Self {
            root: None,
            max_values: 10_000,
        }
    }
}

impl<'a> DecodeOptions<'a> {
    /// The same, with this [`root`](Self::root).
    pub fn with_root(mut self, root: Option<&'a AlternatePath>) -> Self {
        self.root = root;
        self
    }

    /// The same, with this [`max_values`](Self::max_values).
    pub fn with_max_values(mut self, max_values: usize) -> Self {
        self.max_values = max_values;
        self
    }
}

/// The values cannot be put in the format.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum EncodeError {
    /// The payload cannot have this path: it is not one of a [`Node`], is not at or below the
    /// path the payload is for, has an ID of 65535, or is there twice, or the format is for the
    /// value of one resource and there is not exactly one.
    Path(Path),
    /// The format cannot hold the value of this path: it is too long for TLV, not a finite number
    /// for text, SenML or [`DataFormat::Json`], not opaque for [`DataFormat::Opaque`], or
    /// [`Value::Empty`]. In no format can it be a [`Value::CoreLink`] that is no list of links. In
    /// SenML and [`DataFormat::Json`] a request has at least one value.
    ///
    /// The path is above those of the nodes when it is an instance or a multiple-instance resource
    /// that is too long for TLV as a whole.
    Value(Path),
    /// The format has no times, or the time of this path is not a finite number. In
    /// [`DataFormat::Json`] a request has none either.
    Time(Path),
    /// The format cannot hold paths without values.
    Format,
}

/// The payload cannot be read.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DecodeError {
    /// It is not of the format.
    Malformed,
    /// It names something that is not a resource, or not at or below the path it is for.
    Path,
    /// It is TLV or [`DataFormat::Json`] for an object, and has resources without saying of which
    /// instance. A Create may leave the choice of the instance to the client this way (LwM2M Core
    /// 1.1, section 6.3.6, and LwM2M 1.0.2, section 5.4.6): choose one, and read it with
    /// [`DataFormat::decode_unnumbered`]. The names in SenML have no such form. A Create with no
    /// nodes at all, in any format, leaves the choice to the client too.
    NoInstance,
    /// The value of this path is not of the resource's type.
    Value(Path),
    /// It uses a later version of SenML, or an extension that must not be ignored
    /// (RFC 8428, section 4.4).
    Unsupported,
    /// It has more than [`DecodeOptions::max_values`]. A client or a server answers with 4.13
    /// (RFC 7252, section 5.9.2.9).
    TooManyValues,
}

impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Path(path) => write!(f, "the payload cannot have a value of {path}"),
            Self::Value(path) => write!(f, "the format cannot hold the value of {path}"),
            Self::Time(path) => write!(f, "the format cannot hold the time of {path}"),
            Self::Format => f.write_str("the format cannot hold paths without values"),
        }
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
            Self::TooManyValues => f.write_str("too many values"),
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
            11543 => Self::Json,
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
            Self::Json => 11543,
        }
    }

    /// Writes the payload of a request to `base`, or of the response to one.
    ///
    /// For what is not about one path, such as a Send or a composite operation, `base` is
    /// [`Path::Root`], and the format one of SenML. `root` is the client's alternate path, if
    /// it has one: SenML names start with it. Those of [`Json`](Self::Json) do not: LwM2M 1.0 does
    /// not say, and Leshan does not take them so. They are read with it and without.
    ///
    /// Only TLV can say that something is [`Value::Empty`]. The SenML formats and
    /// [`Json`](Self::Json) leave out a resource
    /// that is, since what has no instances has no records, and refuse an object instance that is,
    /// whose ID would be lost. The instance that is `base` itself is no loss.
    ///
    /// When there is nothing to write, the payload has no bytes, in any format that can hold several
    /// values. In SenML and [`Json`](Self::Json) that is for the answer to a Read (LwM2M Transport
    /// 1.1, section 6.4.4). A request has at least one value in them (RFC 8428, section 3, and LwM2M
    /// 1.0.2, section 6.4.4), and [`Json`](Self::Json) has times only in a notification. This does
    /// not know which it is for, and does not check it.
    ///
    /// To leave the instance of a Create to the client, encode in TLV with any instance as `base`:
    /// the payload does not say which it was.
    pub fn encode(
        self,
        base: Path,
        root: Option<&AlternatePath>,
        nodes: &[Node],
    ) -> Result<Vec<u8>, EncodeError> {
        // Also when there is no node to check.
        if !base.is_valid() {
            return Err(EncodeError::Path(base));
        }
        check_links(nodes)?;
        match self {
            Self::SenmlJson => {
                let entries = senml::entries(base, root, nodes)?;
                check_finite(nodes)?;
                match entries.is_empty() {
                    true => Ok(Vec::new()),
                    false => json::write(&entries),
                }
            }
            Self::Json => {
                let entries = senml::entries(base, None, nodes)?;
                check_finite(nodes)?;
                json_1_0::write(entries)
            }
            Self::SenmlCbor => {
                let entries = senml::entries(base, root, nodes)?;
                check_finite(nodes)?;
                Ok(match entries.is_empty() {
                    true => Vec::new(),
                    false => cbor::write(&entries),
                })
            }
            Self::Tlv => tlv::encode(base, nodes),
            Self::Text | Self::Opaque | Self::Cbor => {
                let node = match nodes {
                    [node] if node.path == base => node,
                    [] => return Err(EncodeError::Path(base)),
                    [node] | [_, node, ..] => return Err(EncodeError::Path(node.path)),
                };
                node.check(&base)?;
                if node.time.is_some() {
                    return Err(EncodeError::Time(base));
                }
                let payload = match (self, &node.value) {
                    (Self::Text, value) => text::encode(value),
                    (Self::Cbor, value) => cbor::encode(value),
                    (_, Value::Opaque(bytes)) => Some(bytes.clone()),
                    _ => None,
                };
                payload.ok_or(EncodeError::Value(base))
            }
        }
    }

    /// Reads the payload of a request to `base`, or of the response to one.
    ///
    /// `base` and the `root` of the options are as for [`encode`](Self::encode). A payload with a
    /// value that is not at or below `base` is refused, so a write reaches nothing but what it was
    /// sent to. The answer to a read may also have what an object link in it links to (LwM2M Core
    /// 1.1, table 7.4.5.-4): to take that, give [`Path::Root`], and look at the paths.
    ///
    /// `value_type` gives the type of a resource from the IDs of its object and of the
    /// resource itself. Without one, the value is what the format alone says: for
    /// [`Text`](Self::Text) and [`Tlv`](Self::Tlv) that is always [`Value::Opaque`] with the
    /// bytes as they came, and for the others a whole number is a [`Value::Integer`] when it
    /// fits in one. [`Json`](Self::Json) has opaque values as text, so there they are a
    /// [`Value::String`] in Base64.
    ///
    /// The nodes are in the payload's order, and a path may be there more than once: SenML has a
    /// record for each time, and nothing stops a peer from repeating itself. An object instance or
    /// a multiple-instance resource that TLV lists with nothing in it is a node with
    /// [`Value::Empty`]. An empty payload of TLV, or an empty list of SenML, is no nodes.
    /// So is an empty list of [`Json`](Self::Json). An empty payload of it is not a list, though
    /// the answer to a Read may be one (LwM2M 1.0.2, section 8.2.5).
    ///
    /// One bad value refuses the whole payload. CBOR strings of indefinite length count as bad.
    /// The memory used is limited by the payload's length and [`DecodeOptions::max_values`]
    /// together.
    pub fn decode(
        self,
        base: Path,
        payload: &[u8],
        options: DecodeOptions<'_>,
        value_type: impl Fn(u16, u16) -> Option<ValueType>,
    ) -> Result<Vec<Node>, DecodeError> {
        match self {
            Self::SenmlJson | Self::SenmlCbor => {
                self.read_nodes(base, payload, options, &value_type, Some)
            }
            Self::Json => {
                let nodes = self.read_nodes(base, payload, options, &value_type, Some);
                // Any name may be the one that tells, and those before it can seem wrong.
                nodes.map_err(|error| match base {
                    Path::Object(object)
                        if error != DecodeError::TooManyValues
                            && self.is_unnumbered(object, options.root, payload) =>
                    {
                        DecodeError::NoInstance
                    }
                    _ => error,
                })
            }
            Self::Tlv => tlv::decode(base, payload, options.max_values, &value_type),
            Self::Text | Self::Opaque | Self::Cbor => {
                let expected = expect(&base, base, &value_type)?;
                let value = match self {
                    Self::Text => text::decode(payload, expected),
                    Self::Cbor => cbor::decode(payload)?.into_value(expected),
                    _ => matches!(expected, None | Some(ValueType::Opaque))
                        .then(|| Value::Opaque(payload.to_vec())),
                };
                let node = Node::new(base, value.ok_or(DecodeError::Value(base))?);
                let mut nodes = Vec::new();
                limit::push(&mut nodes, node, options.max_values)
                    .ok_or(DecodeError::TooManyValues)?;
                Ok(nodes)
            }
        }
    }

    /// Reads the payload of a Create that [`decode`](Self::decode) refuses with
    /// [`DecodeError::NoInstance`], as the values of `instance`, which the client chose.
    pub fn decode_unnumbered(
        self,
        instance: Path,
        payload: &[u8],
        options: DecodeOptions<'_>,
        value_type: impl Fn(u16, u16) -> Option<ValueType>,
    ) -> Result<Vec<Node>, DecodeError> {
        if self != Self::Json {
            return self.decode(instance, payload, options, value_type);
        }
        let Path::Instance(object, chosen) = instance else {
            return Err(DecodeError::Path);
        };
        // The IDs in a name are one place further up than they seem.
        self.read_nodes(instance, payload, options, &value_type, |path| match path {
            Path::Instance(of, resource) if of == object => {
                Some(Path::Resource(object, chosen, resource))
            }
            Path::Resource(of, resource, id) if of == object => {
                Some(Path::ResourceInstance(object, chosen, resource, id))
            }
            _ => None,
        })
    }

    /// Whether names of [`Json`](Self::Json) leave out the instance: one that has a value has
    /// only two IDs. Names with three alone say an instance and a resource.
    fn is_unnumbered(self, object: u16, root: Option<&AlternatePath>, payload: &[u8]) -> bool {
        let mut unnumbered = false;
        let read = self.read_records(root, payload, |entry| {
            unnumbered |= matches!(entry.path, Path::Instance(of, _) if of == object);
            Ok(())
        });
        read.is_ok() && unnumbered
    }

    /// Where an opaque value starts in a payload that begins with this, and how long it is, if that
    /// is said. `None` when the payload is not just the value of this resource, or the format has
    /// it in another way than as it is.
    #[cfg(feature = "pieces")]
    #[doc(hidden)]
    pub fn opaque_start(self, resource: u16, payload: &[u8]) -> Option<(usize, Option<usize>)> {
        match self {
            Self::Opaque => Some((0, None)),
            Self::Tlv => tlv::start(resource, payload).map(|(start, length)| (start, Some(length))),
            _ => None,
        }
    }

    /// Reads values by name. `place` gives the path that a name stands for.
    fn read_nodes(
        self,
        base: Path,
        payload: &[u8],
        options: DecodeOptions<'_>,
        value_type: &impl Fn(u16, u16) -> Option<ValueType>,
        place: impl Fn(Path) -> Option<Path>,
    ) -> Result<Vec<Node>, DecodeError> {
        let mut nodes = Vec::new();
        self.read_records(options.root, payload, |entry| {
            let value = entry.value.ok_or(DecodeError::Malformed)?;
            let path = place(entry.path).ok_or(DecodeError::Path)?;
            let expected = expect(&base, path, value_type)?;
            let value = match value {
                Scalar::Text(text) if self == Self::Json && expected == Some(ValueType::Opaque) => {
                    text::decode(text.as_bytes(), expected)
                }
                value => value.into_value(expected),
            };
            let mut node = Node::new(path, value.ok_or(DecodeError::Value(path))?);
            node.time = entry.time;
            limit::push(&mut nodes, node, options.max_values).ok_or(DecodeError::TooManyValues)
        })?;
        Ok(nodes)
    }

    /// Writes the paths a Read-Composite or an Observe-Composite is for. Only the SenML
    /// formats can hold them (LwM2M Core 1.1, section 6.3.8).
    pub fn encode_paths(
        self,
        root: Option<&AlternatePath>,
        paths: &[Path],
    ) -> Result<Vec<u8>, EncodeError> {
        if let Some(path) = paths.iter().find(|path| !path.is_valid()) {
            return Err(EncodeError::Path(*path));
        }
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
        payload: &[u8],
        options: DecodeOptions<'_>,
    ) -> Result<Vec<Path>, DecodeError> {
        if self == Self::Json {
            return Err(DecodeError::Malformed);
        }
        let mut paths = Vec::new();
        self.read_records(options.root, payload, |entry| {
            if entry.value.is_some() {
                return Err(DecodeError::Malformed);
            }
            limit::push(&mut paths, entry.path, options.max_values)
                .ok_or(DecodeError::TooManyValues)
        })?;
        Ok(paths)
    }

    /// Reads the arguments of an Execute of `resource`. Only the SenML formats can hold them, besides
    /// [plain text](Arguments) (LwM2M Core 1.1, section 6.3.5).
    ///
    /// The specification does not say how they look in SenML. This takes a record for each, whose name
    /// is that of the resource and the digit, as of a resource instance:
    /// `[{"bn":"/3/0/4/","n":"0","vs":"a"},{"n":"5"}]` is `0='a',5`. A value that is no string is as in
    /// [`Text`](Self::Text).
    pub fn decode_arguments(
        self,
        resource: Path,
        payload: &[u8],
        root: Option<&AlternatePath>,
    ) -> Result<Arguments, DecodeError> {
        if self == Self::Json {
            return Err(DecodeError::Malformed);
        }
        let mut arguments = Arguments::new();
        self.read_records(root, payload, |entry| {
            let digit = match (entry.path, resource) {
                (Path::ResourceInstance(object, instance, id, digit), Path::Resource(..))
                    if Path::Resource(object, instance, id) == resource =>
                {
                    u8::try_from(digit).ok()
                }
                _ => None,
            };
            let digit = digit.ok_or(DecodeError::Path)?;
            let text = |value: Scalar| {
                let text = text::encode(&value.into_value(None)?)?;
                String::from_utf8(text).ok()
            };
            let value = match entry.value {
                Some(value) => Some(text(value).ok_or(DecodeError::Value(entry.path))?),
                None => None,
            };
            let added = arguments.add(digit, value);
            added.map_err(|_| DecodeError::Value(entry.path))
        })?;
        Ok(arguments)
    }

    /// Gives `sink` each record of a payload of SenML or [`Json`](Self::Json), with the base fields
    /// applied.
    fn read_records(
        self,
        root: Option<&AlternatePath>,
        payload: &[u8],
        mut sink: impl FnMut(senml::Resolved) -> Result<(), DecodeError>,
    ) -> Result<(), DecodeError> {
        let mut resolver = senml::Resolver::new(root);
        match self {
            Self::SenmlJson => json::read(payload, |record| sink(resolver.resolve(record)?)),
            Self::SenmlCbor => cbor::read(payload, |record| sink(resolver.resolve(record)?)),
            Self::Json => {
                let mut resolver = resolver.with_optional_root();
                json_1_0::read(payload, |record| sink(resolver.resolve(record)?))
            }
            _ => Err(DecodeError::Malformed),
        }
    }
}

/// Refuses floats that JSON has no numbers for, and SenML in CBOR neither, as it is equivalent to the
/// one in JSON (RFC 8428, section 6).
fn check_finite(nodes: &[Node]) -> Result<(), EncodeError> {
    for node in nodes {
        if matches!(node.value, Value::Float(float) if !float.is_finite()) {
            return Err(EncodeError::Value(node.path));
        }
    }
    Ok(())
}

/// Refuses a Corelnk that is no list of links (RFC 6690, section 2).
fn check_links(nodes: &[Node]) -> Result<(), EncodeError> {
    for node in nodes {
        if matches!(&node.value, Value::CoreLink(text) if links::parse(text).any(|link| link.is_err()))
        {
            return Err(EncodeError::Value(node.path));
        }
    }
    Ok(())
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
