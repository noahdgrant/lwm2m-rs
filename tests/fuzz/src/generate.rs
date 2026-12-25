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
