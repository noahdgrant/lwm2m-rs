//! The formats that values travel in.

use lwm2m_core::{
    data::{DataFormat, Node, Value, ValueType},
    links::AlternatePath,
    path::Path,
};

use crate::{
    Target,
    case::Case,
    generate::{FORMATS, distinct, value_type},
};

pub const TARGET: Target = Target {
    name: "data",
    run,
    cases: 200_000,
    reaches: &[
        "wrote Text",
        "wrote Opaque",
        "wrote Cbor",
        "wrote Json",
        "wrote SenmlJson",
        "wrote SenmlCbor",
        "wrote Tlv",
        "read again Text",
        "read again Opaque",
        "read again Cbor",
        "read again Json",
        "read again SenmlJson",
        "read again SenmlCbor",
        "read again Tlv",
        "read in another format",
        "refused",
        "paths read again",
    ],
};

/// What SenML and TLV are made of.
const WORDS: &[&str] = &[
    r#"{"n":"/3/0/1","v":1},"#,
    r#""bn":"/3/0/","#,
    r#""bt":1e308,"#,
    r#""bv":-9223372036854775808,"#,
    r#""bver":11,"#,
    r#""t":-1.5,"#,
    r#""v":18446744073709551615,"#,
    r#""vs":"😀","#,
    r#""vd":"_-8","#,
    r#""vlo":"3:0","#,
    r#""vb":true,"#,
    r#"{"e":[{"n":"1","sv":"a"},"#,
    r#""ov":"3:0","#,
    r#""x_":0,"#,
    "[[[[[[[[",
    "e999",
    // Maps, arrays and numbers of CBOR with their greatest lengths.
    "\u{0}\u{7f}",
];

/// The most memory for each byte that is read, and for any payload.
const MEMORY: (usize, usize) = (200, 4096);

fn run(case: &mut Case) {
    let mut base = case.rng.path();
    let format = case.rng.pick(&FORMATS);
    if matches!(
        format,
        DataFormat::Text | DataFormat::Opaque | DataFormat::Cbor
    ) {
        base = case.rng.below_path(base, 3);
    }
    let root = case.rng.maybe(10, |rng| rng.alternate_path());
    let root = root.as_ref();
    if case.rng.percent(10) {
        return paths(case, root);
    }
    let mut nodes = case.rng.nodes(base, 6);
    if case.rng.percent(1)
        && let Some(node) = nodes
            .iter_mut()
            .find(|node| matches!(node.value, Value::Opaque(_)))
    {
        // TLV has another form for a length of more than 16 bits.
        node.value = Value::Opaque(vec![7; 65_000 + case.rng.below(1000)]);
    }
    case.note(|| format!("{format:?} at {base}, under {root:?}: {nodes:?}"));

    let Some(payload) = there_and_back(case, format, base, root, &nodes, value_type) else {
        return;
    };
    case.count(&format!("wrote {format:?}"));

    for _ in 0..12 {
        let mut payload = payload.clone();
        if case.rng.percent(5) {
            // The same many times over, to see what the length costs.
            payload = payload.repeat(1 + 2000 / payload.len().max(1));
        }
        case.rng.mutate(&mut payload, WORDS);
        case.note(|| format!("{} {}", hex(&payload), String::from_utf8_lossy(&payload)));
        let typed = case.rng.percent(80);
        let types = |object, resource| typed.then(|| value_type(object, resource)).flatten();
        let limit = payload.len() * MEMORY.0 + MEMORY.1;
        let read = case.within("memory to read", limit, || {
            format.decode(base, root, &payload, types)
        });
        let Ok(nodes) = read else {
            case.count("refused");
            continue;
        };
        for node in &nodes {
            let resource = match node.path {
                Path::Resource(object, _, resource)
                | Path::ResourceInstance(object, _, resource, _) => types(object, resource),
                _ => None,
            };
            assert!(
                base.contains(&node.path) && node.path.is_valid(),
                "{node:?}"
            );
            assert!(
                node.value == Value::Empty
                    || resource.is_none_or(|resource| Some(resource) == node.value.value_type()),
                "{node:?}"
            );
        }
        let nodes = distinct(nodes);
        if there_and_back(case, format, base, root, &nodes, types).is_some() {
            case.count(&format!("read again {format:?}"));
        }
        // What the types do not say may be something else in another format.
        if is_known(&nodes, types) {
            let other = case.rng.pick(&FORMATS);
            if there_and_back(case, other, base, root, &nodes, types).is_some() {
                case.count("read in another format");
            }
        }
    }
}

/// Writes the nodes, which has to work unless the format cannot hold them, and checks that what
/// is read is the same.
fn there_and_back(
    case: &mut Case,
    format: DataFormat,
    base: Path,
    root: Option<&AlternatePath>,
    nodes: &[Node],
    types: impl Fn(u16, u16) -> Option<ValueType> + Copy,
) -> Option<Vec<u8>> {
    // Bytes are written as Base64, which without a type is read as the text it is.
    let is_opaque = |node: &Node| matches!(node.value, Value::Opaque(_));
    let becomes_text = match format {
        DataFormat::Text => true,
        DataFormat::Json => nodes.iter().any(is_opaque),
        _ => false,
    };
    if becomes_text && !is_known(nodes, types) {
        return None;
    }
    let written = format.encode(base, root, nodes);
    if !can_hold(format, base, nodes) {
        assert!(written.is_err(), "{format:?} took {nodes:?}");
        return None;
    }
    let payload = written.unwrap_or_else(|error| panic!("{format:?}: {error:?} of {nodes:?}"));
    case.note(|| format!("{format:?} wrote {}", hex(&payload)));
    let mut read = format
        .decode(base, root, &payload, types)
        .unwrap_or_else(|error| panic!("{format:?}: {error:?} of {nodes:?}"));
    let mut expected: Vec<_> = nodes
        .iter()
        .filter(|node| {
            node.value != Value::Empty || format == DataFormat::Tlv && shows(node, base, nodes)
        })
        .cloned()
        .collect();
    for nodes in [&mut read, &mut expected] {
        nodes.sort_by_key(|node| node.path);
        for node in nodes {
            // A time of -0 is the same as one of 0.
            node.time = node.time.map(|time| time + 0.0);
        }
    }
    // As text, a value of NaN is the same as NaN, and one of 0 is not the same as -0.
    assert_eq!(format!("{read:?}"), format!("{expected:?}"), "{format:?}");
    Some(payload)
}

/// Whether the types say what all of these are.
fn is_known(nodes: &[Node], types: impl Fn(u16, u16) -> Option<ValueType>) -> bool {
    nodes.iter().all(|node| match node.path {
        Path::Resource(object, _, resource) | Path::ResourceInstance(object, _, resource, _) => {
            types(object, resource).is_some()
        }
        _ => true,
    })
}

/// Whether TLV says that this is empty: not of an instance that has something, nor of the one the
/// payload is for.
fn shows(node: &Node, base: Path, nodes: &[Node]) -> bool {
    !matches!(node.path, Path::Instance(..))
        || node.path != base
            && !nodes
                .iter()
                .any(|other| other.path != node.path && node.path.contains(&other.path))
}

/// Whether the documentation of [`DataFormat::encode`] says that it takes these.
fn can_hold(format: DataFormat, base: Path, nodes: &[Node]) -> bool {
    let finite = |node: &Node| !matches!(node.value, Value::Float(float) if !float.is_finite());
    let timeless = nodes.iter().all(|node| node.time.is_none());
    match format {
        DataFormat::Tlv => base != Path::Root && timeless,
        DataFormat::Json | DataFormat::SenmlJson | DataFormat::SenmlCbor => {
            nodes.iter().all(|node| {
                // What is empty is left out, with its time.
                (node.time.is_none_or(f64::is_finite) || node.value == Value::Empty)
                    && (node.path == base || !matches!(node.path, Path::Instance(..)))
                    && (finite(node) || format == DataFormat::SenmlCbor)
            })
        }
        _ => match nodes {
            [node] => {
                node.path == base
                    && node.value != Value::Empty
                    && timeless
                    && match format {
                        DataFormat::Text => finite(node),
                        DataFormat::Opaque => matches!(node.value, Value::Opaque(_)),
                        _ => true,
                    }
            }
            _ => false,
        },
    }
}

/// The same for the paths of a composite operation.
fn paths(case: &mut Case, root: Option<&AlternatePath>) {
    let format = case
        .rng
        .pick(&[DataFormat::SenmlJson, DataFormat::SenmlCbor]);
    let count = case.rng.below(6);
    let paths: Vec<_> = (0..count).map(|_| case.rng.path()).collect();
    let written = format.encode_paths(root, &paths).expect("valid paths");
    assert_eq!(format.decode_paths(root, &written), Ok(paths));
    for _ in 0..12 {
        let mut payload = written.clone();
        case.rng.mutate(&mut payload, WORDS);
        case.note(|| format!("{format:?} paths {}", hex(&payload)));
        let limit = payload.len() * MEMORY.0 + MEMORY.1;
        let read = case.within("memory to read", limit, || {
            format.decode_paths(root, &payload)
        });
        if let Ok(paths) = read {
            let payload = format.encode_paths(root, &paths).expect("valid paths");
            assert_eq!(format.decode_paths(root, &payload), Ok(paths));
            case.count("paths read again");
        }
    }
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
