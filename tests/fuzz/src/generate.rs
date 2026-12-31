//! Valid paths, values and messages, to begin from.

use lwm2m_core::{
    coap::{CoapOption, MessageClass, Packet, RequestType},
    data::{DataFormat, Node, Value, ValueType},
    links::AlternatePath,
    path::Path,
};

use crate::rng::Rng;

pub const FORMATS: [DataFormat; 7] = [
    DataFormat::Text,
    DataFormat::Opaque,
    DataFormat::Cbor,
    DataFormat::Json,
    DataFormat::SenmlJson,
    DataFormat::SenmlCbor,
    DataFormat::Tlv,
];

/// The type of a resource, which its ID says in all of the targets. One in ten has none.
pub fn value_type(_object: u16, resource: u16) -> Option<ValueType> {
    [
        ValueType::String,
        ValueType::Integer,
        ValueType::Unsigned,
        ValueType::Float,
        ValueType::Boolean,
        ValueType::Opaque,
        ValueType::Time,
        ValueType::ObjectLink,
        ValueType::CoreLink,
    ]
    .get(usize::from(resource % 10))
    .copied()
}

/// Whether a resource has instances, which its ID says too.
pub fn is_multiple(resource: u16) -> bool {
    resource.is_multiple_of(3)
}

impl Rng {
    /// A value of the type, or an opaque one.
    pub fn value(&mut self, value_type: Option<ValueType>) -> Value {
        match value_type {
            Some(ValueType::String) => Value::String(self.text(40)),
            Some(ValueType::Integer) => Value::Integer(self.number() as i64),
            Some(ValueType::Unsigned) => Value::Unsigned(self.number()),
            Some(ValueType::Float) => Value::Float(self.float()),
            Some(ValueType::Boolean) => Value::Boolean(self.percent(50)),
            Some(ValueType::Time) => Value::Time(self.number() as i64),
            Some(ValueType::ObjectLink) if self.percent(10) => Value::ObjectLink(65535, 65535),
            Some(ValueType::ObjectLink) => Value::ObjectLink(self.id(), self.id()),
            Some(ValueType::CoreLink) => Value::CoreLink("</3/0>;ver=1.1".to_owned()),
            _ => {
                let limit = self.pick(&[4, 40, 300]);
                Value::Opaque(self.bytes(limit))
            }
        }
    }

    /// A path at or below `base` that has this many IDs, unless `base` has more.
    pub fn below_path(&mut self, base: Path, ids: usize) -> Path {
        let base = base.to_string();
        let mut segments: Vec<_> = base
            .split('/')
            .filter(|id| !id.is_empty())
            .map(str::to_owned)
            .collect();
        while segments.len() < ids {
            segments.push(self.id().to_string());
        }
        Path::from_segments(segments.iter().map(String::as_str)).expect("a path")
    }

    pub fn path(&mut self) -> Path {
        let ids = self.pick(&[0, 1, 1, 2, 2, 2, 3, 3, 3, 3, 4]);
        self.below_path(Path::Root, ids)
    }

    /// Values at or below `base`, as a device may have them: no two at the same path, and none at
    /// a resource that has instances.
    pub fn nodes(&mut self, base: Path, limit: usize) -> Vec<Node> {
        let mut nodes = Vec::new();
        for _ in 0..self.below(limit + 1) {
            let mut path = self.below_path(base, 3);
            if let Path::Resource(_, _, resource) = path
                && is_multiple(resource)
                && !self.percent(5)
            {
                path = self.below_path(path, 4);
            }
            let value = match path {
                Path::Resource(_, _, resource) if is_multiple(resource) => Value::Empty,
                Path::Resource(object, _, resource)
                | Path::ResourceInstance(object, _, resource, _) => {
                    self.value(value_type(object, resource))
                }
                _ => Value::Empty,
            };
            let mut node = Node::new(path, value);
            if self.percent(5) {
                let time = self.float();
                node = node.with_time(time);
            }
            nodes.push(node);
        }
        if self.percent(3)
            && let path @ Path::Instance(..) = self.below_path(base, 2)
        {
            nodes.push(Node::new(path, Value::Empty));
        }
        distinct(nodes)
    }

    /// A payload of some `length` bytes that has the shortest entry of the format again and again.
    /// Each takes many times its length in memory.
    pub fn repeated(&mut self, format: DataFormat, base: Path, length: usize) -> Vec<u8> {
        // One that has no type, so that it may be anything.
        let path = match base {
            Path::Resource(..) | Path::ResourceInstance(..) => base,
            _ => self.below_path(base, 2),
        };
        let path = match path {
            Path::Instance(object, instance) => Path::Resource(object, instance, 19),
            _ => path,
        };
        let value_type = match path {
            Path::Resource(object, _, resource)
            | Path::ResourceInstance(object, _, resource, _) => value_type(object, resource),
            _ => None,
        };
        // As JSON of LwM2M 1.0, as SenML JSON, and as SenML CBOR.
        let (json, senml, cbor): (_, _, &[u8]) = match value_type {
            Some(ValueType::String | ValueType::CoreLink) => {
                (r#""sv":"""#, r#""vs":"""#, &[3, 0x60])
            }
            Some(ValueType::Boolean) => (r#""bv":true"#, r#""vb":true"#, &[4, 0xF5]),
            Some(ValueType::Opaque) => (r#""sv":"""#, r#""vd":"""#, &[8, 0x40]),
            Some(ValueType::ObjectLink) => (r#""ov":"0:0""#, r#""vlo":"0:0""#, b"\x63vlo\x630:0"),
            _ => (r#""v":0"#, r#""v":0"#, &[2, 0]),
        };
        match format {
            DataFormat::Text | DataFormat::Opaque | DataFormat::Cbor => vec![b'0'; length],
            DataFormat::Json => {
                let entries = vec![format!("{{{json}}}"); length / (json.len() + 3)].join(",");
                format!(r#"{{"bn":"{path}","e":[{entries}]}}"#).into_bytes()
            }
            DataFormat::SenmlJson => {
                let entries = format!(",{{{senml}}}").repeat(length / (senml.len() + 3));
                format!(r#"[{{"bn":"{path}",{senml}}}{entries}]"#).into_bytes()
            }
            DataFormat::SenmlCbor => {
                let count = length / (cbor.len() + 1);
                let name = path.to_string();
                let mut payload = vec![0x99];
                payload.extend((count as u16 + 1).to_be_bytes());
                payload.extend([0xA2, 0x21, 0x78, name.len() as u8]);
                payload.extend(name.bytes());
                payload.extend(cbor);
                payload.extend([&[0xA1], cbor].concat().repeat(count));
                payload
            }
            DataFormat::Tlv => match base {
                // Object instances, resource instances or resources, with nothing in them.
                Path::Object(_) if self.percent(50) => [0x00, 1].repeat(length / 2),
                Path::Resource(..) if self.percent(50) => [0x40, 1].repeat(length / 2),
                Path::Object(_) => {
                    let mut payload = vec![0x10, 1];
                    payload.extend((length as u16 / 2 * 2).to_be_bytes());
                    payload.extend([0xC0, 19].repeat(length / 2));
                    payload
                }
                _ => [self.pick(&[0x80, 0xC0]), 19].repeat(length / 2),
            },
            _ => Vec::new(),
        }
    }

    /// A payload with a value in arrays or tags in each other, which a reader could follow until it
    /// has no stack left. A few are read, and passed over where nothing knows their name.
    pub fn nested(&mut self, format: DataFormat, path: Path) -> Vec<u8> {
        let depth = self.pick(&[5, 5, 20, 20, 1_000_000]);
        let path = path.to_string();
        match format {
            DataFormat::Json | DataFormat::SenmlJson => {
                let nested = format!("{}0{}", "[".repeat(depth), "]".repeat(depth));
                match format {
                    DataFormat::Json => format!(r#"{{"x":{nested},"e":[{{"n":"{path}","v":0}}]}}"#),
                    _ => format!(r#"[{{"n":"{path}","v":0,"x":{nested}}}]"#),
                }
                .into_bytes()
            }
            _ => {
                let mut payload = Vec::new();
                if format == DataFormat::SenmlCbor {
                    payload.extend([0x81, 0xA3, 0, 0x78, path.len() as u8]);
                    payload.extend(path.bytes());
                    payload.extend(b"\x02\x00\x61x");
                }
                // An array of one, a tag, or arrays and maps that end when they say so.
                let start = self.pick(&[0x81, 0xC1, 0x9F, 0xBF]);
                payload.resize(payload.len() + depth, start);
                payload.push(0);
                match start {
                    0x9F => payload.resize(payload.len() + depth, 0xFF),
                    // Each is the key of the one around it.
                    0xBF => payload.extend([0, 0xFF].repeat(depth)),
                    _ => {}
                }
                payload
            }
        }
    }

    pub fn alternate_path(&mut self) -> AlternatePath {
        let paths = ["/lwm2m", "/a", "/a/b1", "/-._~!$&'()*+,;=:@"];
        self.pick(&paths).parse().expect("a path")
    }

    /// A request with this path.
    pub fn request(&mut self, method: RequestType, path: Path) -> Packet {
        let mut request = Packet::new();
        request.header.code = MessageClass::Request(method);
        for id in path.to_string().split('/').filter(|id| !id.is_empty()) {
            request.add_option(CoapOption::UriPath, id.into());
        }
        request
    }
}

/// Leaves out each node that no payload can have with those before it.
pub fn distinct(nodes: Vec<Node>) -> Vec<Node> {
    let mut kept = Vec::<Node>::new();
    for node in nodes {
        let clash = kept.iter().any(|other| {
            let (path, other) = (&node.path, &other.path);
            let instance =
                matches!(path, Path::Instance(..)) || matches!(other, Path::Instance(..));
            path == other || !instance && (path.contains(other) || other.contains(path))
        });
        if !clash {
            kept.push(node);
        }
    }
    kept
}
