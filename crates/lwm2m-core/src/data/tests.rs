//! The payloads said to be Leshan's were captured between the demos of Leshan 2.0.0-M18, except
//! where its codec is named.

// Leshan's values are near pi, and are not it.
#![allow(clippy::approx_constant)]

use alloc::{
    format,
    string::{String, ToString},
    vec,
};

use super::{DataFormat::*, *};

/// What Leshan's client answers to a read of `/3442/0`, which has a resource of every type.
const ALL_TYPES_TLV: &str = "\
     c4a0386d4380a4046042000400c88208400921f9f01b866e8004a804650b48000880000000000000008006a6\
     04884400386d4380c4aa00030000a8046a0b480008400921f9f01b866ec18c01c86e0d696e697469616c2076\
     616c7565a60492440000030000c7b43c2f333434323ea30474410001c896080123456789abcdefa804561048\
     000d696e697469616c2076616c7565c2780400a8049c0947003c2f333434323ec87d088000000000000000a8\
     047e0b4800080123456789abcdef";

/// What Leshan's client answers to a read of `/3442/0`, which has a resource of every type.
const ALL_TYPES_SENML_CBOR: &str = "\
     92a30063313630021a386d438021682f333434322f302fa20066313132302f3002190400a2006331333002fb\
     400921f9f01b866ea20066313132352f30021b8000000000000000a20066313136302f30021a386d4380a200\
     633137300363333a30a20066313133302f3002fb400921f9f01b866ea2006331343004f5a20063313130036d\
     696e697469616c2076616c7565a20066313137302f300363333a30a2006331383003673c2f333434323ea200\
     66313134302f3004f5a2006331353008480123456789abcdefa20066313131302f30036d696e697469616c20\
     76616c7565a2006331323002190400a20066313138302f3003673c2f333434323ea20063313235021b800000\
     0000000000a20066313135302f3008480123456789abcdef";

/// The same in SenML JSON.
const ALL_TYPES_SENML_JSON: &str = r#"[{"bn":"/3442/0/","n":"160","v":946684800},{"n":"1120/0","v":1024},{"n":"130","v":3.14159},{"n":"1125/0","v":9223372036854775808},{"n":"1160/0","v":946684800},{"n":"170","vs":"3:0"},{"n":"1130/0","v":3.14159},{"n":"140","vb":true},{"n":"110","vs":"initial value"},{"n":"1170/0","vs":"3:0"},{"n":"180","vs":"</3442>"},{"n":"1140/0","vb":true},{"n":"150","vd":"ASNFZ4mrze8"},{"n":"1110/0","vs":"initial value"},{"n":"120","v":1024},{"n":"1180/0","vs":"</3442>"},{"n":"125","v":9223372036854775808},{"n":"1150/0","vd":"ASNFZ4mrze8"}]"#;

/// The same in the JSON of LwM2M 1.0. Leshan's codec wrote it from the TLV.
const ALL_TYPES_JSON: &str = r#"{"bn":"/3442/0/","e":[{"n":"160","v":946684800},{"n":"1120/0","v":1024},{"n":"130","v":3.14159},{"n":"1125/0","v":9223372036854775808},{"n":"1160/0","v":946684800},{"n":"170","sv":"3:0"},{"n":"1130/0","v":3.14159},{"n":"140","bv":true},{"n":"110","sv":"initial value"},{"n":"1170/0","sv":"3:0"},{"n":"180","sv":"</3442>"},{"n":"1140/0","bv":true},{"n":"150","sv":"ASNFZ4mrze8="},{"n":"1110/0","sv":"initial value"},{"n":"120","v":1024},{"n":"1180/0","sv":"</3442>"},{"n":"125","v":9223372036854775808},{"n":"1150/0","sv":"ASNFZ4mrze8="}]}"#;

fn hex(text: &str) -> Vec<u8> {
    let digits: Vec<char> = text.chars().filter(|c| !c.is_whitespace()).collect();
    assert_eq!(digits.len() % 2, 0);
    let byte = |pair: &[char]| u8::from_str_radix(&String::from_iter(pair), 16).unwrap();
    digits.chunks(2).map(byte).collect()
}

fn path(text: &str) -> Path {
    text.parse().unwrap()
}

fn node(at: &str, value: Value) -> Node {
    Node::new(path(at), value)
}

fn timed(at: &str, time: f64, value: Value) -> Node {
    node(at, value).with_time(time)
}

fn string(text: &str) -> Value {
    Value::String(text.into())
}

/// The types of the resources in the payloads here.
fn types(object: u16, resource: u16) -> Option<ValueType> {
    Some(match (object, resource) {
        (1, 7) | (3, 0..=3 | 14..=19) | (3303, 5701) | (3442, 110 | 1110) => ValueType::String,
        (65, 1) | (66, 0 | 1) => ValueType::String,
        (1, 6) | (3442, 140 | 1140) => ValueType::Boolean,
        (3, 13) | (3442, 160 | 1160) => ValueType::Time,
        (1..=3, _) | (65, 2) | (3442, 120 | 1120) => ValueType::Integer,
        (3303, _) | (3442, 130 | 1130) => ValueType::Float,
        (3442, 125 | 1125) => ValueType::Unsigned,
        (3442, 150 | 1150) => ValueType::Opaque,
        (65, 0) | (66, 2) | (3442, 170 | 1170) => ValueType::ObjectLink,
        (3442, 180 | 1180) => ValueType::CoreLink,
        _ => return None,
    })
}

fn decode(format: DataFormat, base: &str, payload: &[u8]) -> Result<Vec<Node>, DecodeError> {
    format.decode(path(base), payload, DecodeOptions::default(), types)
}

fn encode(format: DataFormat, base: &str, nodes: &[Node]) -> Result<Vec<u8>, EncodeError> {
    format.encode(path(base), None, nodes)
}

/// The device of the specification's examples (LwM2M Core 1.1, section 7.4.4.1).
fn device() -> Vec<Node> {
    vec![
        node("/3/0/0", string("Open Mobile Alliance")),
        node("/3/0/1", string("Lightweight M2M Client")),
        node("/3/0/2", string("345000123")),
        node("/3/0/3", string("1.0")),
        node("/3/0/6/0", Value::Integer(1)),
        node("/3/0/6/1", Value::Integer(5)),
        node("/3/0/7/0", Value::Integer(3800)),
        node("/3/0/7/1", Value::Integer(5000)),
        node("/3/0/8/0", Value::Integer(125)),
        node("/3/0/8/1", Value::Integer(900)),
        node("/3/0/9", Value::Integer(100)),
        node("/3/0/10", Value::Integer(15)),
        node("/3/0/11/0", Value::Integer(0)),
        node("/3/0/13", Value::Time(1_367_491_215)),
        node("/3/0/14", string("+02:00")),
        node("/3/0/16", string("U")),
    ]
}

/// Its TLV. The specification's lacks the first `h` of `Lightweight`, though not in the length.
const DEVICE_TLV: &str = "
    C8 00 14 4F 70 65 6E 20 4D 6F 62 69 6C 65 20 41 6C 6C 69 61 6E 63 65
    C8 01 16 4C 69 67 68 74 77 65 69 67 68 74 20 4D 32 4D 20 43 6C 69 65 6E 74
    C8 02 09 33 34 35 30 30 30 31 32 33
    C3 03 31 2E 30
    86 06 41 00 01 41 01 05
    88 07 08 42 00 0E D8 42 01 13 88
    87 08 41 00 7D 42 01 03 84
    C1 09 64
    C1 0A 0F
    83 0B 41 00 00
    C4 0D 51 82 42 8F
    C6 0E 2B 30 32 3A 30 30
    C1 10 55";

/// Its SenML CBOR (LwM2M Core 1.1, section 7.4.6).
const DEVICE_SENML_CBOR: &str = "
    90 a3 21 65 2f 33 2f 30 2f 00 61 30 03 74 4f 70 65 6e 20 4d 6f 62 69 6c 65 20 41 6c 6c 69 61
    6e 63 65 a2 00 61 31 03 76 4c 69 67 68 74 77 65 69 67 68 74 20 4d 32 4d 20 43 6c 69 65 6e 74
    a2 00 61 32 03 69 33 34 35 30 30 30 31 32 33 a2 00 61 33 03 63 31 2e 30 a2 00 63 36 2f 30 02
    01 a2 00 63 36 2f 31 02 05 a2 00 63 37 2f 30 02 19 0e d8 a2 00 63 37 2f 31 02 19 13 88 a2 00
    63 38 2f 30 02 18 7d a2 00 63 38 2f 31 02 19 03 84 a2 00 61 39 02 18 64 a2 00 62 31 30 02 0f
    a2 00 64 31 31 2f 30 02 00 a2 00 62 31 33 02 1a 51 82 42 8f a2 00 62 31 34 03 66 2b 30 32 3a
    30 30 a2 00 62 31 36 03 61 55";

/// Its SenML JSON, without the line breaks (LwM2M Core 1.1, table 7.4.5.-2).
const DEVICE_SENML_JSON: &str = concat!(
    r#"[{"bn":"/3/0/","n":"0","vs":"Open Mobile Alliance"},"#,
    r#"{"n":"1","vs":"Lightweight M2M Client"},{"n":"2","vs":"345000123"},"#,
    r#"{"n":"3","vs":"1.0"},{"n":"6/0","v":1},{"n":"6/1","v":5},{"n":"7/0","v":3800},"#,
    r#"{"n":"7/1","v":5000},{"n":"8/0","v":125},{"n":"8/1","v":900},{"n":"9","v":100},"#,
    r#"{"n":"10","v":15},{"n":"11/0","v":0},{"n":"13","v":1367491215},"#,
    r#"{"n":"14","vs":"+02:00"},{"n":"16","vs":"U"}]"#
);

/// Its JSON of LwM2M 1.0, without the line breaks (LwM2M 1.0.2, section 6.4.4).
const DEVICE_JSON: &str = concat!(
    r#"{"bn":"/3/0/","e":[{"n":"0","sv":"Open Mobile Alliance"},"#,
    r#"{"n":"1","sv":"Lightweight M2M Client"},{"n":"2","sv":"345000123"},"#,
    r#"{"n":"3","sv":"1.0"},{"n":"6/0","v":1},{"n":"6/1","v":5},{"n":"7/0","v":3800},"#,
    r#"{"n":"7/1","v":5000},{"n":"8/0","v":125},{"n":"8/1","v":900},{"n":"9","v":100},"#,
    r#"{"n":"10","v":15},{"n":"11/0","v":0},{"n":"13","v":1367491215},"#,
    r#"{"n":"14","sv":"+02:00"},{"n":"16","sv":"U"}]}"#
);

#[test]
fn the_specifications_device_is_the_same_in_every_format() {
    for (format, payload) in [
        (Tlv, hex(DEVICE_TLV)),
        (SenmlJson, DEVICE_SENML_JSON.as_bytes().to_vec()),
        (SenmlCbor, hex(DEVICE_SENML_CBOR)),
        (Json, DEVICE_JSON.as_bytes().to_vec()),
    ] {
        assert_eq!(decode(format, "/3/0", &payload), Ok(device()), "{format:?}");
        assert_eq!(encode(format, "/3/0", &device()), Ok(payload), "{format:?}");
    }
}

#[test]
fn a_whole_object_has_its_instances() {
    // LwM2M Core 1.1, section 7.4.4.2, example B: one ID has two bytes.
    let nodes = [
        node("/2/0/0", Value::Integer(1)),
        node("/2/0/1", Value::Integer(0)),
        node("/2/0/2/127", Value::Integer(7)),
        node("/2/0/3", Value::Integer(127)),
        node("/2/2/0", Value::Integer(3)),
        node("/2/2/1", Value::Integer(0)),
        node("/2/2/2/127", Value::Integer(7)),
        node("/2/2/2/310", Value::Integer(1)),
        node("/2/2/3", Value::Integer(127)),
    ];
    // The specification has the last ACL a byte short, though not its instance.
    let payload = hex("08 00 0E C1 00 01 C1 01 00 83 02 41 7F 07 C1 03 7F
         08 02 12 C1 00 03 C1 01 00 87 02 41 7F 07 61 01 36 01 C1 03 7F");
    assert_eq!(decode(Tlv, "/2", &payload), Ok(nodes.to_vec()));
    assert_eq!(encode(Tlv, "/2", &nodes), Ok(payload));

    for format in [SenmlJson, SenmlCbor] {
        let payload = encode(format, "/2", &nodes).unwrap();
        assert_eq!(decode(format, "/2", &payload), Ok(nodes.to_vec()));
    }
}

/// The objects of LwM2M Core 1.1, section 7.4.4.3.
#[test]
fn object_links_are_read_from_the_specifications_examples() {
    let payload = hex("88 00 0C 44 00 00 42 00 00 44 01 00 42 00 01
         C8 01 0D 38 36 31 33 38 30 30 37 35 35 35 30 30 C4 02 12 34 56 78");
    let nodes = vec![
        node("/65/0/0/0", Value::ObjectLink(66, 0)),
        node("/65/0/0/1", Value::ObjectLink(66, 1)),
        node("/65/0/1", string("8613800755500")),
        node("/65/0/2", Value::Integer(0x1234_5678)),
    ];
    assert_eq!(decode(Tlv, "/65/0", &payload), Ok(nodes.clone()));
    assert_eq!(encode(Tlv, "/65/0", &nodes), Ok(payload));

    // Of table 7.4.5.-4, where the answer goes on to the objects linked to.
    let payload = br#"[{"bn":"/","n":"65/0/0/0","vlo":"66:0"},{"n":"66/1/2","vlo":"FFFF:FFFF"}]"#;
    let nodes = vec![
        node("/65/0/0/0", Value::ObjectLink(66, 0)),
        node("/66/1/2", Value::ObjectLink(65535, 65535)),
    ];
    assert_eq!(decode(SenmlJson, "/", payload), Ok(nodes));
    assert_eq!(decode(SenmlJson, "/65/0", payload), Err(DecodeError::Path));
}

#[test]
fn leshans_answer_with_every_type_is_the_same_in_every_format() {
    let links = || Value::CoreLink("</3442>".into());
    let bytes = || Value::Opaque(hex("0123456789abcdef"));
    let expected = vec![
        node("/3442/0/110", string("initial value")),
        node("/3442/0/120", Value::Integer(1024)),
        node("/3442/0/125", Value::Unsigned(1 << 63)),
        node("/3442/0/130", Value::Float(3.14159)),
        node("/3442/0/140", Value::Boolean(true)),
        node("/3442/0/150", bytes()),
        node("/3442/0/160", Value::Time(946_684_800)),
        node("/3442/0/170", Value::ObjectLink(3, 0)),
        node("/3442/0/180", links()),
        node("/3442/0/1110/0", string("initial value")),
        node("/3442/0/1120/0", Value::Integer(1024)),
        node("/3442/0/1125/0", Value::Unsigned(1 << 63)),
        node("/3442/0/1130/0", Value::Float(3.14159)),
        node("/3442/0/1140/0", Value::Boolean(true)),
        node("/3442/0/1150/0", bytes()),
        node("/3442/0/1160/0", Value::Time(946_684_800)),
        node("/3442/0/1170/0", Value::ObjectLink(3, 0)),
        node("/3442/0/1180/0", links()),
    ];
    for (format, payload) in [
        (Tlv, hex(ALL_TYPES_TLV)),
        (SenmlJson, ALL_TYPES_SENML_JSON.as_bytes().to_vec()),
        (SenmlCbor, hex(ALL_TYPES_SENML_CBOR)),
        (Json, ALL_TYPES_JSON.as_bytes().to_vec()),
    ] {
        let mut nodes = decode(format, "/3442/0", &payload).unwrap();
        // Leshan does not sort them.
        nodes.sort_by_key(|node| match node.path {
            Path::Resource(_, _, resource) | Path::ResourceInstance(_, _, resource, _) => resource,
            _ => 0,
        });
        if format == Tlv {
            // Only TLV has them: two multiple-instance resources with no instances.
            let empty: Vec<Node> = nodes.drain(..2).collect();
            let expected = ["/3442/0/4", "/3442/0/6"].map(|path| node(path, Value::Empty));
            assert_eq!(empty, expected);
        }
        assert_eq!(nodes, expected, "{format:?}");

        let payload = encode(format, "/3442/0", &expected).unwrap();
        assert_eq!(decode(format, "/3442/0", &payload), Ok(expected.clone()));
    }
}

/// Each was sent by Leshan's server in a write, and by its client in the answer to a read. CoRE
/// links are only of the client: the server's demo does not write them.
#[test]
fn single_values_are_what_leshan_sends() {
    let big = Value::Unsigned(u64::MAX);
    for (format, resource, value, payload) in [
        (
            Tlv,
            110,
            string("str \"q\" é"),
            "c86e0a7374722022712220c3a9",
        ),
        (Tlv, 120, Value::Integer(-300), "c278fed4"),
        (Tlv, 140, Value::Boolean(true), "c18c01"),
        (Tlv, 150, Value::Opaque(vec![1, 0xfb, 0xff]), "c39601fbff"),
        (Tlv, 160, Value::Time(1_367_491_215), "c4a05182428f"),
        (Tlv, 170, Value::ObjectLink(3, 0), "c4aa00030000"),
        (
            Tlv,
            180,
            Value::CoreLink("</3442>".into()),
            "c7b43c2f333434323e",
        ),
        (Tlv, 130, Value::Float(3.14), "c8820840091eb851eb851f"),
        (Text, 110, string("str \"q\" é"), "7374722022712220c3a9"),
        (Text, 120, Value::Integer(-300), "2d333030"),
        (
            Text,
            125,
            big.clone(),
            "3138343436373434303733373039353531363135",
        ),
        (Text, 130, Value::Float(3.14), "332e3134"),
        (Text, 140, Value::Boolean(true), "31"),
        (Text, 150, Value::Opaque(vec![1, 0xfb, 0xff]), "4166762f"),
        (
            Text,
            160,
            Value::Time(1_367_491_215),
            "31333637343931323135",
        ),
        (Text, 170, Value::ObjectLink(3, 0), "333a30"),
        (
            Text,
            180,
            Value::CoreLink("</3442>".into()),
            "3c2f333434323e",
        ),
        (Cbor, 110, string("str \"q\" é"), "6a7374722022712220c3a9"),
        (Cbor, 120, Value::Integer(-300), "39012b"),
        (Cbor, 125, big, "1bffffffffffffffff"),
        (Cbor, 130, Value::Float(3.14), "fb40091eb851eb851f"),
        (Cbor, 140, Value::Boolean(true), "f5"),
        (Cbor, 150, Value::Opaque(vec![1, 0xfb, 0xff]), "4301fbff"),
        (Cbor, 160, Value::Time(1_367_491_215), "c11a5182428f"),
        (Cbor, 170, Value::ObjectLink(3, 0), "63333a30"),
        (
            Cbor,
            180,
            Value::CoreLink("</3442>".into()),
            "673c2f333434323e",
        ),
        (Opaque, 150, Value::Opaque(vec![1, 0xfb, 0xff]), "01fbff"),
    ] {
        let base = format!("/3442/0/{resource}");
        let nodes = vec![node(&base, value)];
        let payload = hex(payload);
        assert_eq!(decode(format, &base, &payload), Ok(nodes.clone()));
        assert_eq!(encode(format, &base, &nodes), Ok(payload), "{nodes:?}");
    }
    // Leshan writes the largest unsigned integer as one byte of TLV, by mistake. Half floats and
    // other ways to write a float are only read.
    for (format, payload, value) in [
        (Cbor, "f94d00", 20.0),
        (Cbor, "fa41a00000", 20.0),
        (Cbor, "14", 20.0),
        (Cbor, "f90001", 5.960_464_477_539_063e-8),
        (Cbor, "f903ff", 6.097_555_160_522_461e-5),
        (Cbor, "fa7f7fffff", f32::MAX.into()),
        (Text, "32302e30", 20.0),
        (Text, "312e3045333030", 1.0e300),
    ] {
        let nodes = vec![node("/3303/0/5700", Value::Float(value))];
        assert_eq!(decode(format, "/3303/0/5700", &hex(payload)), Ok(nodes));
    }
}

#[test]
fn an_object_link_and_a_time_are_read_in_each_form_senml_has() {
    let link = vec![node("/3442/0/170", Value::ObjectLink(3, 0))];
    let time = vec![node("/3442/0/160", Value::Time(1_363_896_240))];
    for (payload, nodes) in [
        // What Leshan sends.
        ("81a20363333a30216b2f333434322f302f313730", &link),
        // What the specification says, and what is written.
        ("81a2216b2f333434322f302f31373063766c6f63333a30", &link),
        ("81a2216b2f333434322f302f313630021a514b67b0", &time),
        // Tagged, as text and as a number.
        (
            "81a2216b2f333434322f302f31363002c074323031332d30332d32315432303a30343a30305a",
            &time,
        ),
        ("81a2216b2f333434322f302f31363002c11a514b67b0", &time),
    ] {
        assert_eq!(
            decode(SenmlCbor, "/3442/0", &hex(payload)).as_ref(),
            Ok(nodes)
        );
    }
    let payload = encode(SenmlCbor, "/3442/0/170", &link).unwrap();
    assert_eq!(
        payload,
        hex("81a2216b2f333434322f302f31373063766c6f63333a30")
    );
}

#[test]
fn leshans_writes_of_an_instance_are_the_same_in_every_format() {
    let nodes = vec![
        node("/1/0/1", Value::Integer(60)),
        node("/1/0/6", Value::Boolean(true)),
        node("/1/0/7", string("U")),
    ];
    let json = r#"[{"bn":"/1/0/","n":"1","v":60},{"n":"6","vb":true},{"n":"7","vs":"U"}]"#;
    for (format, payload) in [
        (Tlv, hex("c1013cc10601c10755")),
        (SenmlJson, json.into()),
        // The base name comes last in its record.
        (
            SenmlCbor,
            hex("83a300613102183c21652f312f302fa200613604f5a2006137036155"),
        ),
    ] {
        assert_eq!(decode(format, "/1/0", &payload), Ok(nodes.clone()));
        if format != SenmlCbor {
            assert_eq!(encode(format, "/1/0", &nodes), Ok(payload));
        }
    }
}

#[test]
fn a_resource_and_one_instance_of_it_can_be_read() {
    let both = vec![
        node("/3442/0/1110/0", string("a")),
        node("/3442/0/1110/1", string("b")),
    ];
    let one = vec![node("/3/0/11/0", Value::Integer(0))];
    for (format, base, payload, nodes) in [
        (Tlv, "/3442/0/1110", "a60456410061410162", &both),
        (
            SenmlCbor,
            "/3442/0/1110",
            "82a3006130036161216d2f333434322f302f313131302fa2006131036162",
            &both,
        ),
        (Tlv, "/3/0/11", "830b410000", &one),
        (Tlv, "/3/0/11/0", "410000", &one),
        (Text, "/3/0/11/0", "30", &one),
        (Cbor, "/3/0/11/0", "00", &one),
        (
            SenmlCbor,
            "/3/0/11",
            "81a3006130020021682f332f302f31312f",
            &one,
        ),
        (
            SenmlCbor,
            "/3/0/11/0",
            "81a2020021692f332f302f31312f30",
            &one,
        ),
    ] {
        assert_eq!(decode(format, base, &hex(payload)).as_ref(), Ok(nodes));
        if format == SenmlCbor {
            let payload = encode(format, base, nodes).unwrap();
            assert_eq!(decode(format, base, &payload).as_ref(), Ok(nodes));
        } else {
            assert_eq!(encode(format, base, nodes), Ok(hex(payload)));
        }
    }
}

#[test]
fn a_create_says_the_instance_or_leaves_it_to_the_client() {
    // Leshan's server, with an ID and without.
    let with = hex("0517c36e6e6577");
    let without = hex("c36e6e6577");
    let created = |instance| {
        Ok(vec![Node::new(
            Path::Resource(3442, instance, 110),
            string("new"),
        )])
    };
    assert_eq!(decode(Tlv, "/3442", &with), created(23));
    assert_eq!(decode(Tlv, "/3442", &without), Err(DecodeError::NoInstance));
    assert_eq!(decode(Tlv, "/3442/8", &without), created(8));

    // The instance may be there although the path has it, but it must be the same.
    assert_eq!(decode(Tlv, "/3442/23", &with), created(23));
    assert_eq!(decode(Tlv, "/3442/8", &with), Err(DecodeError::Path));
}

#[test]
fn tlv_says_what_is_empty() {
    // Leshan's codec, in a Create of an instance with no values.
    let instance = vec![node("/3442/5", Value::Empty)];
    assert_eq!(decode(Tlv, "/3442", &hex("0005")), Ok(instance.clone()));
    assert_eq!(encode(Tlv, "/3442", &instance), Ok(hex("0005")));
    assert_eq!(decode(Tlv, "/3442/5", &hex("0005")), Ok(instance.clone()));

    // And for a resource with no instances.
    let resource = vec![node("/3442/0/1110", Value::Empty)];
    for base in ["/3442/0/1110", "/3442/0"] {
        assert_eq!(decode(Tlv, base, &hex("a00456")), Ok(resource.clone()));
        assert_eq!(encode(Tlv, base, &resource), Ok(hex("a00456")));
    }

    // Beside others.
    let nodes = vec![
        node("/3442/0/110", string("a")),
        node("/3442/0/1110", Value::Empty),
        node("/3442/5", Value::Empty),
    ];
    let payload = hex("0600c16e61a004560005");
    assert_eq!(decode(Tlv, "/3442", &payload), Ok(nodes.clone()));
    assert_eq!(encode(Tlv, "/3442", &nodes), Ok(payload));

    assert_eq!(decode(Tlv, "/3442", &[]), Ok(vec![]));
    assert_eq!(encode(Tlv, "/3442", &[]), Ok(vec![]));
}

#[test]
fn what_is_empty_must_be_at_or_below_the_base_too() {
    for (base, payload) in [
        ("/3/0", "0007"),
        ("/3/0/9", "800a"),
        ("/3/0/9", "0000"),
        ("/3/0/9/0", "8009"),
        // A resource with no instances, in another object instance.
        ("/3/0", "02078009"),
    ] {
        let result = decode(Tlv, base, &hex(payload));
        assert_eq!(result, Err(DecodeError::Path), "{base} {payload}");
    }
}

#[test]
fn all_but_tlv_leave_out_an_empty_resource_and_refuse_an_empty_instance() {
    let resource = node("/3442/0/1110", Value::Empty);
    let instance = node("/3442/5", Value::Empty);
    let value = node("/3442/0/110", string("a"));
    for format in [SenmlJson, SenmlCbor, Json] {
        let both = [resource.clone(), value.clone()];
        let payload = encode(format, "/3442", &both).unwrap();
        assert_eq!(decode(format, "/3442", &payload), Ok(vec![value.clone()]));

        let alone = encode(format, "/3442/0/1110", &both[..1]);
        assert_eq!(alone, encode(format, "/3442/0/1110", &[]));

        let lost = encode(format, "/3442", &[value.clone(), instance.clone()]);
        assert_eq!(lost, Err(EncodeError::Value(instance.path)));
    }
    // The request says which instance it is.
    for (format, payload) in [
        (Tlv, &b""[..]),
        // A list has at least one value (RFC 8428, section 3, and LwM2M 1.0.2, section 6.4.4). One
        // of nothing is read all the same.
        (SenmlJson, b"[]"),
        (SenmlCbor, b"\x80"),
        (Json, br#"{"e":[]}"#),
    ] {
        let nodes = [instance.clone()];
        assert_eq!(encode(format, "/3442/5", &nodes), Ok(vec![]));
        assert_eq!(decode(format, "/3442/5", payload), Ok(vec![]));
    }
}

#[test]
fn floats_are_read_as_they_were_written() {
    let mut floats: Vec<f64> = (1..2000).map(|n| f64::from(n as f32 / 100.0)).collect();
    floats.extend((1..2000).map(|n| f64::from(n) / 7.0));
    floats.extend([
        f64::from(0.03_f32),
        f64::MAX,
        f64::MIN_POSITIVE,
        5e-324,
        -0.1,
    ]);
    for float in floats {
        let nodes = vec![timed("/3303/0/5700", float, Value::Float(float))];
        for format in [SenmlJson, SenmlCbor, Json] {
            let payload = encode(format, "/3303/0/5700", &nodes).unwrap();
            assert_eq!(decode(format, "/3303/0/5700", &payload), Ok(nodes.clone()));
        }
        let nodes = vec![node("/3303/0/5700", Value::Float(float))];
        for format in [Text, Cbor, Tlv] {
            let payload = encode(format, "/3303/0/5700", &nodes).unwrap();
            assert_eq!(decode(format, "/3303/0/5700", &payload), Ok(nodes.clone()));
        }
    }
}

#[test]
fn the_reserved_id_is_not_written() {
    let formats = [
        DataFormat::Text,
        DataFormat::Opaque,
        DataFormat::Cbor,
        DataFormat::SenmlJson,
        DataFormat::SenmlCbor,
        DataFormat::Tlv,
    ];
    let value = || Value::Opaque(vec![1]);
    for format in formats {
        for reserved in [
            Path::Resource(3, 65535, 0),
            Path::Resource(3, 0, 65535),
            Path::ResourceInstance(3, 0, 7, 65535),
        ] {
            let nodes = [Node::new(reserved, value())];
            for base in [reserved, Path::Object(3)] {
                let result = format.encode(base, None, &nodes);
                assert_eq!(result, Err(EncodeError::Path(reserved)), "{format:?}");
            }
        }
        let base = Path::Instance(3, 65535);
        let result = format.encode(base, None, &[]);
        assert_eq!(result, Err(EncodeError::Path(base)), "{format:?}");
    }
    for format in [DataFormat::SenmlJson, DataFormat::SenmlCbor] {
        let paths = [path("/3/0"), Path::Object(65535)];
        let result = format.encode_paths(None, &paths);
        assert_eq!(result, Err(EncodeError::Path(paths[1])));
    }
    // An object link to nothing has it as a value, and not in its path.
    let link = [Node::new(path("/1/0/10"), Value::ObjectLink(65535, 65535))];
    assert!(DataFormat::Tlv.encode(link[0].path, None, &link).is_ok());
}

#[test]
fn a_composite_payload_has_paths_with_different_roots() {
    // Leshan's client, in the answer to a Read-Composite.
    let payload = concat!(
        r#"[{"bn":"/3/0/0","vs":"Leshan Demo Device"},{"bn":"/3442/0/1110/","n":"0","vs":"a"},"#,
        r#"{"n":"1","vs":"b"},{"bn":"/1/","n":"0/0","v":123},{"n":"0/1","v":60},"#,
        r#"{"n":"0/6","vb":true},{"n":"0/7","vs":"U"}]"#
    );
    let nodes = vec![
        node("/3/0/0", string("Leshan Demo Device")),
        node("/3442/0/1110/0", string("a")),
        node("/3442/0/1110/1", string("b")),
        node("/1/0/0", Value::Integer(123)),
        node("/1/0/1", Value::Integer(60)),
        node("/1/0/6", Value::Boolean(true)),
        node("/1/0/7", string("U")),
    ];
    assert_eq!(
        decode(SenmlJson, "/", payload.as_bytes()),
        Ok(nodes.clone())
    );
    for format in [SenmlJson, SenmlCbor] {
        let payload = encode(format, "/", &nodes).unwrap();
        assert_eq!(decode(format, "/", &payload), Ok(nodes.clone()));
    }

    // Leshan's server, in a Write-Composite.
    let payload = hex("82a202183c21662f312f302f31a2036178216b2f333434322f302f313130");
    let nodes = vec![
        node("/1/0/1", Value::Integer(60)),
        node("/3442/0/110", string("x")),
    ];
    assert_eq!(decode(SenmlCbor, "/", &payload), Ok(nodes));
}

#[test]
fn the_arguments_of_an_execute_are_records_of_the_resource() {
    let root = "/lwm2m".parse().unwrap();
    let resource = path("/3/0/4");
    let json = br#"[{"bn":"/lwm2m/3/0/4/","n":"0","vs":"a"},{"n":"5"},{"n":"1","vb":true}]"#;
    let arguments = SenmlJson.decode_arguments(resource, json, Some(&root));
    assert_eq!(arguments.unwrap().to_string(), "0='a',1='1',5");
    let none = SenmlJson.decode_arguments(resource, json, None);
    assert_eq!(none, Err(DecodeError::Path));
    for format in [Json, Tlv, DataFormat::Text] {
        let read = format.decode_arguments(resource, json, Some(&root));
        assert_eq!(read, Err(DecodeError::Malformed));
    }
}

#[test]
fn the_paths_of_a_composite_request_have_no_values() {
    // Leshan's server.
    let paths = vec![path("/3/0/0"), path("/1"), path("/3442/0/1110")];
    let json = br#"[{"n":"/3/0/0"},{"n":"/1"},{"n":"/3442/0/1110"}]"#.to_vec();
    let cbor = hex("83a100662f332f302f30a100622f31a1006c2f333434322f302f31313130");
    for (format, payload) in [(SenmlJson, json), (SenmlCbor, cbor)] {
        assert_eq!(
            format.decode_paths(&payload, DecodeOptions::default()),
            Ok(paths.clone())
        );
        assert_eq!(format.encode_paths(None, &paths), Ok(payload));
    }

    // LwM2M Core 1.1, tables 7.4.5.-8 and 7.4.5.-10.
    let payload = br#"[{"bn":"/4/0/", "n":"0"}, {"n":"1"}, {"n":"2"}, {"bn":"/6/", "n":"0"}]"#;
    let paths = ["/4/0/0", "/4/0/1", "/4/0/2", "/6/0"].map(path).to_vec();
    assert_eq!(
        SenmlJson.decode_paths(payload, DecodeOptions::default()),
        Ok(paths)
    );
    assert_eq!(
        SenmlJson.decode_paths(br#"[{"n":"/"}]"#, DecodeOptions::default()),
        Ok(vec![Path::Root])
    );

    let with_value = br#"[{"n":"/3/0/0","v":1}]"#;
    let malformed = Err(DecodeError::Malformed);
    assert_eq!(
        SenmlJson.decode_paths(with_value, DecodeOptions::default()),
        malformed
    );
    assert_eq!(Tlv.decode_paths(&[], DecodeOptions::default()), malformed);
    assert_eq!(Tlv.encode_paths(None, &[]), Err(EncodeError::Format));
}

#[test]
fn values_with_times_are_read_from_leshan() {
    let temperature = |time, value| timed("/3303/0/5700", time, Value::Float(value));

    // Leshan's client, in a Send. Its times are decimal fractions of nanoseconds.
    let payload = hex(
        "84a302f94cc0216c2f333330332f302f3537303022c482281b18f45af8c1084bc8a3021421662f332f302f39
         22c482281b18f45af8c1084bc8a302fb4032666666666666216c2f333330332f302f3537303022c482281b18
         f45af937774ea9a302184e21662f332f302f3922c482281b18f45af937774ea9",
    );
    let nodes = decode(SenmlCbor, "/", &payload).unwrap();
    let (first, second) = (nodes[0].time.unwrap(), nodes[2].time.unwrap());
    assert_eq!(first, 1_798_162_175.664_606);
    assert_eq!(
        nodes,
        [
            temperature(first, 19.0),
            timed("/3/0/9", first, Value::Integer(20)),
            temperature(second, 18.4),
            timed("/3/0/9", second, Value::Integer(78)),
        ]
    );

    // Leshan's codec, in a notification.
    let json = concat!(
        r#"[{"bn":"/3303/0/5700","bt":1767225600.123456,"v":20.5},"#,
        r#"{"bn":"/3303/0/5700","bt":1767225540,"v":19.5}]"#
    );
    let cbor = hex(
        "82a302f94d20216c2f333330332f302f3537303022c482251b0006474846222240
         a302f94ce0216c2f333330332f302f3537303022c482001a6955b8c4",
    );
    let nodes = vec![
        temperature(1_767_225_600.123_456, 20.5),
        temperature(1_767_225_540.0, 19.5),
    ];
    for (format, payload) in [(SenmlJson, json.into()), (SenmlCbor, cbor)] {
        assert_eq!(decode(format, "/3303/0/5700", &payload), Ok(nodes.clone()));
        let payload = encode(format, "/3303/0/5700", &nodes).unwrap();
        assert_eq!(decode(format, "/3303/0/5700", &payload), Ok(nodes.clone()));
    }
}

#[test]
fn base_fields_hold_until_the_next() {
    // LwM2M Core 1.1, table 7.4.5.-3, and more.
    let payload = br#"[
        {"bn":"/72/","bt":25462634,"n":"1/2","v":22.4,"t":-5},
        {"n":"1/2","v":22.9,"t":-30},
        {"bn":"/72/1/","n":"2","v":24.1},
        {"bt":0,"bv":10,"n":"2","v":1},
        {"n":"3","vs":"no number"},
        {"n":"2","v":2},
        {"bv":0.5,"n":"2","v":1}
    ]"#;
    let nodes = vec![
        timed("/72/1/2", 25_462_629.0, Value::Float(22.4)),
        timed("/72/1/2", 25_462_604.0, Value::Float(22.9)),
        timed("/72/1/2", 25_462_634.0, Value::Float(24.1)),
        timed("/72/1/2", 0.0, Value::Integer(11)),
        timed("/72/1/3", 0.0, string("no number")),
        timed("/72/1/2", 0.0, Value::Integer(12)),
        timed("/72/1/2", 0.0, Value::Float(1.5)),
    ];
    assert_eq!(decode(SenmlJson, "/72", payload), Ok(nodes));
}

#[test]
fn names_may_lack_the_first_slash_and_have_the_alternate_path() {
    let nodes = vec![node("/3/0/9", Value::Integer(5))];
    for payload in [
        r#"[{"n":"3/0/9","v":5}]"#,
        r#"[{"bn":"3/0/","n":"9","v":5}]"#,
        r#"[{"bn":"\/3\/0\/9","v":5}]"#,
    ] {
        assert_eq!(
            decode(SenmlJson, "/3", payload.as_bytes()),
            Ok(nodes.clone())
        );
    }

    // Leshan's codec, for a client whose objects are under `/lwm2m`.
    let root = "/lwm2m".parse().unwrap();
    let payload = br#"[{"bn":"/lwm2m/3/0/9","v":5}]"#.to_vec();
    let base = path("/3/0/9");
    assert_eq!(
        SenmlJson.encode(base, Some(&root), &nodes),
        Ok(payload.clone())
    );
    assert_eq!(
        SenmlJson.decode(
            base,
            &payload,
            DecodeOptions::default().with_root(Some(&root)),
            types
        ),
        Ok(nodes)
    );
    assert_eq!(
        SenmlJson.decode(base, &payload, DecodeOptions::default(), types),
        Err(DecodeError::Path)
    );
    let without = br#"[{"bn":"/3/0/9","v":5}]"#;
    assert_eq!(
        SenmlJson.decode(
            base,
            without,
            DecodeOptions::default().with_root(Some(&root)),
            types
        ),
        Err(DecodeError::Path)
    );

    let paths = vec![Path::Root, path("/3/0")];
    let payload = br#"[{"n":"/lwm2m"},{"n":"/lwm2m/3/0"}]"#.to_vec();
    assert_eq!(
        SenmlJson.encode_paths(Some(&root), &paths),
        Ok(payload.clone())
    );
    assert_eq!(
        SenmlJson.decode_paths(&payload, DecodeOptions::default().with_root(Some(&root))),
        Ok(paths)
    );
}

#[test]
fn a_value_of_no_known_type_is_what_the_format_says() {
    let decode = |format: DataFormat, payload: &[u8]| {
        let base = path("/9/0/1");
        let nodes = format
            .decode(base, payload, DecodeOptions::default(), |_, _| None)
            .unwrap();
        nodes[0].value.clone()
    };
    assert_eq!(decode(Text, b"12"), Value::Opaque(b"12".to_vec()));
    assert_eq!(decode(Opaque, b"12"), Value::Opaque(b"12".to_vec()));
    assert_eq!(decode(Tlv, &hex("c10112")), Value::Opaque(vec![0x12]));
    for (payload, value) in [
        ("0c", Value::Integer(12)),
        ("1b8000000000000000", Value::Unsigned(1 << 63)),
        ("f94d00", Value::Float(20.0)),
        ("63333a30", string("3:0")),
        ("420102", Value::Opaque(vec![1, 2])),
    ] {
        assert_eq!(decode(Cbor, &hex(payload)), value);
    }
    let bytes = br#"{"bn":"/9/0/1","e":[{"sv":"AQI="}]}"#;
    assert_eq!(decode(Json, bytes), string("AQI="));
    let link = br#"[{"bn":"/9/0/1","vlo":"3:0"}]"#;
    assert_eq!(decode(SenmlJson, link), Value::ObjectLink(3, 0));
}

#[test]
fn a_number_must_be_of_the_type_and_fit() {
    let integer = |payload: &str| {
        let nodes = decode(Cbor, "/3/0/9", &hex(payload));
        nodes.map(|nodes| nodes[0].value.clone())
    };
    assert_eq!(integer("fb4059000000000000"), Ok(Value::Integer(100)));
    assert_eq!(integer("c4820102"), Ok(Value::Integer(20)));
    // Bignums as mantissa (RFC 7049, section 2.4.3).
    assert_eq!(integer("c48201c24102"), Ok(Value::Integer(20)));
    assert_eq!(integer("c48200c240"), Ok(Value::Integer(0)));
    assert_eq!(integer("c48201c34102"), Ok(Value::Integer(-30)));
    assert_eq!(
        integer("c48200c3487fffffffffffffff"),
        Ok(Value::Integer(i64::MIN))
    );
    // One of more than 64 bits: 10^20, times 10^-20.
    assert_eq!(
        integer("c48233c249056bc75e2d63100000"),
        Ok(Value::Integer(1))
    );
    assert_eq!(integer("3b7fffffffffffffff"), Ok(Value::Integer(i64::MIN)));
    for payload in [
        "f93e00",                     // 1.5
        "c48200c2488000000000000000", // 2^63 as a bignum
        "c48200c3488000000000000000", // -2^63 - 1 as one
        "f97e00",                     // not a number
        "f97c00",                     // infinity
        "1b8000000000000000",         // 2^63
        "3b8000000000000000",         // -2^63 - 1
        "f5",
        "6131",
        "4101",
    ] {
        let error = DecodeError::Value(path("/3/0/9"));
        assert_eq!(integer(payload), Err(error), "{payload}");
    }

    for number in [
        "-9223372036854775809",
        "-9223372036854776808",
        "9223372036854775808",
    ] {
        let payload = format!(r#"[{{"n":"/3/0/9","v":{number}}}]"#);
        let error = DecodeError::Value(path("/3/0/9"));
        assert_eq!(decode(SenmlJson, "/3/0/9", payload.as_bytes()), Err(error));
    }

    for (at, text) in [
        ("/3/0/9", "1.0"),
        ("/3/0/9", ""),
        ("/3/0/9", "9223372036854775808"),
        ("/3442/0/125", "-1"),
        ("/3442/0/130", "nan"),
        ("/3442/0/130", "inf"),
        ("/3442/0/130", "1e999"),
        ("/3442/0/140", "true"),
        ("/3442/0/150", "=="),
        ("/3442/0/170", "3"),
        ("/3442/0/110", "\u{0}"),
    ] {
        let result = decode(Text, at, text.as_bytes());
        if at == "/3442/0/110" {
            assert_eq!(result, Ok(vec![node(at, string(text))]));
        } else {
            assert_eq!(result, Err(DecodeError::Value(path(at))), "{text:?}");
        }
    }
    let not_utf8 = decode(Text, "/3442/0/110", &[0xff]);
    assert_eq!(not_utf8, Err(DecodeError::Value(path("/3442/0/110"))));
    let not_opaque = decode(Opaque, "/3442/0/110", b"a");
    assert_eq!(not_opaque, Err(DecodeError::Value(path("/3442/0/110"))));
}

#[test]
fn integers_keep_every_digit_and_take_the_fewest_bytes() {
    for value in [
        0,
        127,
        128,
        -128,
        -129,
        32767,
        32768,
        -32769,
        (1 << 31) - 1,
        1 << 31,
        (1 << 53) + 1,
        i64::MAX,
        i64::MIN,
    ] {
        let nodes = vec![node("/3/0/9", Value::Integer(value))];
        for format in [Text, Tlv, Cbor, SenmlJson, SenmlCbor, Json] {
            let payload = encode(format, "/3/0/9", &nodes).unwrap();
            assert_eq!(decode(format, "/3/0/9", &payload), Ok(nodes.clone()));
        }
    }
    for (value, payload) in [
        (Value::Integer(127), "c1097f"),
        (Value::Integer(128), "c2090080"),
        (Value::Unsigned(255), "c109ff"),
        (Value::Unsigned(256), "c2090100"),
        (Value::Float(0.5), "c4093f000000"),
        (Value::Float(0.1), "c809083fb999999999999a"),
    ] {
        assert_eq!(
            encode(Tlv, "/3/0/9", &[node("/3/0/9", value)]),
            Ok(hex(payload))
        );
    }
}

#[test]
fn long_values_have_long_lengths() {
    for length in [7, 8, 23, 24, 255, 256, 65535, 65536] {
        let nodes = vec![node("/3442/0/150", Value::Opaque(vec![7; length]))];
        for format in [Text, Opaque, Tlv, Cbor, SenmlJson, SenmlCbor] {
            let payload = encode(format, "/3442/0/150", &nodes).unwrap();
            assert_eq!(decode(format, "/3442/0/150", &payload), Ok(nodes.clone()));
        }
    }
}

#[test]
fn tlv_gathers_what_is_of_one_instance_or_resource() {
    let mixed = [
        node("/3303/1/5700", Value::Float(1.0)),
        node("/3/0/9", Value::Integer(1)),
        node("/3303/0/5700", Value::Float(0.0)),
        node("/3303/1/5601/1", Value::Float(1.0)),
        node("/3303/0/5601", Value::Float(0.0)),
        node("/3303/1/5601/0", Value::Float(0.0)),
    ];
    let outside = Err(EncodeError::Path(path("/3/0/9")));
    assert_eq!(encode(Tlv, "/3303", &mixed), outside);
    let of_object: Vec<Node> = mixed
        .iter()
        .filter(|n| n.path != path("/3/0/9"))
        .cloned()
        .collect();
    let payload = encode(Tlv, "/3303", &of_object).unwrap();
    let paths: Vec<_> = decode(Tlv, "/3303", &payload)
        .unwrap()
        .iter()
        .map(|n| n.path.to_string())
        .collect();
    assert_eq!(
        paths,
        [
            "/3303/0/5601",
            "/3303/0/5700",
            "/3303/1/5601/0",
            "/3303/1/5601/1",
            "/3303/1/5700"
        ]
    );
}

#[test]
fn what_a_format_cannot_hold_is_not_written_and_the_error_says_where() {
    let one = node("/3/0/9", Value::Integer(1));
    let two = node("/3/0/10", Value::Integer(1));
    let instance = node("/3/0/9/0", Value::Integer(1));
    let nan = node("/3/0/9", Value::Float(f64::NAN));
    // A space after the comma (RFC 6690, section 2), which is read all the same.
    let no_links = node("/3/0/9", Value::CoreLink("</3>, </1>".into()));
    let late = timed("/3/0/9", 5.0, Value::Integer(1));
    let never = timed("/3/0/9", f64::INFINITY, Value::Integer(1));
    let object = node("/3/0", Value::Integer(1));
    let empty = node("/3/0/9", Value::Empty);
    let empty_instance = node("/3/0/9/0", Value::Empty);
    let bytes = node("/3/0/9", Value::Opaque(vec![7; 1 << 24]));
    let cannot_have = |at| EncodeError::Path(path(at));
    let cannot_hold = || EncodeError::Value(path("/3/0/9"));
    let no_time = || EncodeError::Time(path("/3/0/9"));
    for (format, base, nodes, error) in [
        (Text, "/3/0/9", vec![], cannot_have("/3/0/9")),
        (Cbor, "/3/0", vec![&one, &two], cannot_have("/3/0/10")),
        (Text, "/3/0", vec![&one], cannot_have("/3/0/9")),
        (Cbor, "/3/0", vec![&object], cannot_have("/3/0")),
        (Opaque, "/3/0/9", vec![&one], cannot_hold()),
        (Text, "/3/0/9", vec![&nan], cannot_hold()),
        (Text, "/3/0/9", vec![&no_links], cannot_hold()),
        (Cbor, "/3/0/9", vec![&no_links], cannot_hold()),
        (Tlv, "/3", vec![&two, &no_links], cannot_hold()),
        (SenmlJson, "/3", vec![&two, &no_links], cannot_hold()),
        (SenmlCbor, "/3", vec![&two, &no_links], cannot_hold()),
        (Json, "/3", vec![&two, &no_links], cannot_hold()),
        (Text, "/3/0/9", vec![&empty], cannot_hold()),
        (Cbor, "/3/0/9", vec![&empty], cannot_hold()),
        (Opaque, "/3/0/9", vec![&empty], cannot_hold()),
        (SenmlJson, "/3", vec![&two, &nan], cannot_hold()),
        (SenmlCbor, "/3", vec![&two, &nan], cannot_hold()),
        (Json, "/3", vec![&two, &nan], cannot_hold()),
        (Json, "/3", vec![&two, &never], no_time()),
        (Tlv, "/3", vec![&two, &bytes], cannot_hold()),
        (Text, "/3/0/9", vec![&late], no_time()),
        (Tlv, "/3", vec![&two, &late], no_time()),
        (SenmlCbor, "/3", vec![&two, &never], no_time()),
        (Tlv, "/", vec![&one], cannot_have("/")),
        (Tlv, "/3", vec![&object], cannot_have("/3/0")),
        (Tlv, "/3/0", vec![&one, &one], cannot_have("/3/0/9")),
        (Tlv, "/3/0", vec![&one, &instance], cannot_have("/3/0/9/0")),
        (Tlv, "/3/0", vec![&instance, &one], cannot_have("/3/0/9")),
        (
            Tlv,
            "/3/0",
            vec![&empty, &instance],
            cannot_have("/3/0/9/0"),
        ),
        (Tlv, "/3/0", vec![&empty_instance], cannot_have("/3/0/9/0")),
        (Tlv, "/3/0/9", vec![&two], cannot_have("/3/0/10")),
        (SenmlJson, "/3/0/9", vec![&two], cannot_have("/3/0/10")),
        (
            SenmlJson,
            "/3/0/9",
            vec![&one, &instance],
            cannot_have("/3/0/9"),
        ),
        (SenmlJson, "/3", vec![&object], cannot_have("/3/0")),
    ] {
        let nodes: Vec<Node> = nodes.into_iter().cloned().collect();
        assert_eq!(
            encode(format, base, &nodes),
            Err(error),
            "{format:?} {base}"
        );
    }
}

/// LwM2M Core 1.1, table 7.4.4.-1, and LwM2M 1.0.2, section 6.4.3.
#[test]
fn the_low_bits_of_a_type_with_a_length_field_do_not_count() {
    let expected = decode(Tlv, "/3/0", &hex("c8000161c8010162")).unwrap();
    for payload in [
        "cf000161c9010162",
        "d700000161ca010162",
        "df0000000161cc010162",
    ] {
        assert_eq!(decode(Tlv, "/3/0", &hex(payload)).unwrap(), expected);
    }
}

#[test]
fn malformed_tlv_is_refused() {
    let malformed = || DecodeError::Malformed;
    for (base, payload, error) in [
        ("/3/0", "c1", malformed()),             // no identifier
        ("/3/0", "e100", malformed()),           // half an identifier
        ("/3/0", "c109", malformed()),           // no value
        ("/3/0", "c809", malformed()),           // no length
        ("/3/0", "d00900", malformed()),         // half a length
        ("/3/0", "d809ffffff01", malformed()),   // a length past the end
        ("/3/0", "e1ffff01", malformed()),       // the reserved identifier
        ("/3/0", "410001", malformed()),         // a resource instance of no resource
        ("/3/0", "8303c10001", malformed()),     // a resource in a resource
        ("/3/0", "830383010000", malformed()),   // the same, with several values
        ("/3", "0303030001", malformed()),       // an instance in an instance
        ("/3", "0303410001", malformed()),       // a resource instance in an instance
        ("/", "c10901", DecodeError::Path),      // of no object
        ("/3/0/9", "c10a01", DecodeError::Path), // another resource
        ("/3/0/11/0", "410100", DecodeError::Path),
        ("/3/0", "c30901", malformed()),
        (
            "/3/0",
            "c309010203",
            DecodeError::Value(Path::Resource(3, 0, 9)),
        ),
        ("/3/0", "c009", DecodeError::Value(Path::Resource(3, 0, 9))),
        (
            "/3442/0",
            "c18c02",
            DecodeError::Value(Path::Resource(3442, 0, 140)),
        ),
        (
            "/3442/0",
            "c3aa000300",
            DecodeError::Value(Path::Resource(3442, 0, 170)),
        ),
        (
            "/3/0",
            "c100ff",
            DecodeError::Value(Path::Resource(3, 0, 0)),
        ),
    ] {
        assert_eq!(decode(Tlv, base, &hex(payload)), Err(error), "{payload}");
    }
}

#[test]
fn malformed_cbor_is_refused() {
    for payload in [
        "",
        "18",                 // no argument
        "1c",                 // a reserved length
        "ff",                 // the end of nothing
        "0000",               // two values
        "80",                 // an array
        "a0",                 // a map
        "c24101",             // a bignum
        "f6",                 // null
        "f7",                 // undefined
        "6261",               // text past the end
        "7bffffffffffffffff", // much further past it
        "61ff",               // not UTF-8
        "7f6161ff",           // of indefinite length
        "c1",                 // a tag of nothing
        "c480",               // a decimal fraction of nothing
        "c4820000 00",        // more after it
        "c483000000",         // of three numbers
        "c48200f90000",       // of a float
        "c4821a7fffffff01",   // too large
        "c48200c200",         // a bignum of an integer
        "c48200c25f4101ff",   // of indefinite length
        "c48200c24201",       // past the end
    ] {
        let result = decode(Cbor, "/9/9/9", &hex(payload));
        assert_eq!(result, Err(DecodeError::Malformed), "{payload}");
    }
}

#[test]
fn malformed_senml_cbor_is_refused() {
    // Each is in a record with a good name.
    for (fields, extra) in [
        (1, "02"),            // no value
        (1, "0261"),          // the value cut
        (2, "0201 0201"),     // the value twice
        (2, "0201 036161"),   // two values
        (1, "0301"),          // a number for text
        (1, "0400"),          // a number for a boolean
        (1, "086161"),        // text for bytes
        (1, "028101"),        // an array for a number
        (1, "63766c6f 01"),   // a number for a link
        (1, "63766c6f 6133"), // not a link
        (1, "0101"),          // no value, only a unit
        (0, ""),              // no value at all
        (1, "f500"),          // a label that is no integer nor text
        (2, "0201 22f97e00"), // a time that is not a number
        (1, "02f97e00"),      // a value that is not a number
        (1, "02f97c00"),      // one without an end
        (1, "02faff800000"),  // the same, in four bytes
        (2, "0201 24f97c00"), // a base value without an end
        (2, "0301 24f97e00"), // one that is not a number, for text
        (2, "0201 22f5"),     // nor this
        (2, "0201 21612f"),   // the name twice
    ] {
        let payload = hex(&format!("81 a{} 21 662f332f302f39 {extra}", fields + 1));
        let result = decode(SenmlCbor, "/3/0/9", &payload);
        assert_eq!(result, Err(DecodeError::Malformed), "{extra}");
    }
    for payload in [
        "",
        "a0",
        "82a221662f332f302f390201",
        "9fa221662f332f302f390201",
        "81",
    ] {
        let result = decode(SenmlCbor, "/3/0/9", &hex(payload));
        assert_eq!(result, Err(DecodeError::Malformed), "{payload}");
    }
}

#[test]
fn unknown_fields_of_senml_are_ignored_unless_they_must_not_be() {
    let nodes = Ok(vec![node("/3/0/9", Value::Integer(1))]);
    let with = |fields: usize, extra: &str| {
        let payload = format!("81 a{} 21662f332f302f39 0201 {extra}", fields + 2);
        decode(SenmlCbor, "/3/0/9", &hex(&payload))
    };
    // A unit, a sum, an update time, a new number, and arrays, maps and texts of any kind.
    assert_eq!(with(3, "016143 05fb3ff0000000000000 0701"), nodes);
    assert_eq!(
        with(2, "1863 f6 6178 82 a1 01 c102 9f bf 0102 ff 7f 6161 ff ff"),
        nodes
    );
    assert_eq!(with(1, "20 0a"), nodes);
    assert_eq!(with(1, "20 0b"), Err(DecodeError::Unsupported));
    assert_eq!(with(1, "625f5f 00"), Err(DecodeError::Unsupported));

    // However deep: arrays and maps with and without a length, and tags.
    for (start, end) in [
        ("81", ""),
        ("82", "01"),
        ("9f", "ff"),
        ("9f00", "00ff"),
        ("829f", "ff9f 00ff"),
        ("a100", ""),
        ("bf00", "ff"),
        ("bf", "00ff"),
        ("9834 9f", &format!("ff{}", "00".repeat(51))),
        ("c1", ""),
    ] {
        let deep = |depth| format!("6178 {} 00 {}", start.repeat(depth), end.repeat(depth));
        assert_eq!(with(2, &(deep(20_000) + "20 0a")), nodes, "{start}");
        // Without its last byte.
        let whole = deep(20_000);
        let (short, _) = whole.trim_end().split_at(whole.trim_end().len() - 2);
        assert_eq!(with(1, short), Err(DecodeError::Malformed), "{start}");
    }
    for malformed in [
        "81",                 // nothing in it
        "bf00ff",             // half a pair
        "ff",                 // the end of nothing
        "81ff",               // of a list that has a length
        "9bffffffffffffffff", // more than there is
        "bbffffffffffffffff", // and more than can be counted
        "829bffffffffffffffff",
    ] {
        let result = with(1, &format!("6178 {malformed}"));
        assert_eq!(result, Err(DecodeError::Malformed), "{malformed}");
    }

    let with = |extra: &str| {
        let payload = format!(r#"[{{"bn":"/3/0/9","v":1,{extra}}}]"#);
        decode(SenmlJson, "/3/0/9", payload.as_bytes())
    };
    assert_eq!(with(r#""u":"C","s":1,"ut":3,"x":[{"y":null}]"#), nodes);
    assert_eq!(with(r#""bver":10"#), nodes);
    assert_eq!(with(r#""bver":11"#), Err(DecodeError::Unsupported));
    assert_eq!(with(r#""x_":1"#), Err(DecodeError::Unsupported));
    // The version of a record that is not the first counts too.
    let second = |version: u8| format!(r#"[{{"bn":"/3/0/9","v":1}},{{"v":1,"bver":{version}}}]"#);
    let twice = Ok(vec![node("/3/0/9", Value::Integer(1)); 2]);
    assert_eq!(decode(SenmlJson, "/3/0/9", second(10).as_bytes()), twice);
    let later = decode(SenmlJson, "/3/0/9", second(11).as_bytes());
    assert_eq!(later, Err(DecodeError::Unsupported));
    let deep = format!(r#""x":{}"#, "[".repeat(100_000));
    assert_eq!(with(&deep), Err(DecodeError::Malformed));
}

/// RFC 8428, section 5.
#[test]
fn bytes_and_strings_in_senml_json_are_written_as_the_text_has_them() {
    // The alphabet for URLs, and no padding, which two bytes would have.
    let bytes = [node("/3442/0/150", Value::Opaque(vec![0xfb, 0xff]))];
    let payload = br#"[{"bn":"/3442/0/150","vd":"-_8"}]"#;
    assert_eq!(
        encode(SenmlJson, "/3442/0/150", &bytes),
        Ok(payload.to_vec())
    );
    let padded = br#"[{"bn":"/3442/0/150","vd":"-_8="}]"#;
    for payload in [&payload[..], padded] {
        assert_eq!(
            decode(SenmlJson, "/3442/0/150", payload),
            Ok(bytes.to_vec())
        );
    }

    let text = [node("/3442/0/110", string("a \"b\" \\ c\n\u{1}"))];
    let payload = br#"[{"bn":"/3442/0/110","vs":"a \"b\" \\ c\n\u0001"}]"#;
    assert_eq!(
        encode(SenmlJson, "/3442/0/110", &text),
        Ok(payload.to_vec())
    );
    assert_eq!(decode(SenmlJson, "/3442/0/110", payload), Ok(text.to_vec()));
}

#[test]
fn malformed_senml_json_is_refused() {
    for payload in [
        "",
        "{}",
        "[",
        "[1]",
        "[null]",
        r#"[{"bn":"/3/0/9","v":1}"#,
        r#"[{"bn":"/3/0/9","v":1},]"#,
        r#"[{"bn":"/3/0/9","v":1}] 1"#,
        r#"[{"bn":"/3/0/9","v":1e999}]"#,
        r#"[{"bn":"/3/0/9","v":NaN}]"#,
        r#"[{"bn":"/3/0/9","v":"1"}]"#,
        r#"[{"bn":"/3/0/9","v":null}]"#,
        r#"[{"bn":"/3/0/9","vs":1}]"#,
        r#"[{"bn":"/3/0/9","vb":1}]"#,
        r#"[{"bn":"/3/0/9","vd":"a?"}]"#,
        r#"[{"bn":"/3/0/9","vd":"_/"}]"#,
        r#"[{"bn":"/3/0/9","vlo":"3"}]"#,
        r#"[{"bn":"/3/0/9","v":1,"v":2}]"#,
        r#"[{"bn":"/3/0/9","v":1,"vs":"a"}]"#,
        r#"[{"bn":"/3/0/9"}]"#,
        r#"[{"bn":"/3/0/9","bv":1}]"#,
        r#"[{"bn":"/3/0/9","bt":1e308,"t":1e308,"v":1}]"#,
        r#"[{"bn":"/3/0/9","bv":1e308,"v":1e308}]"#,
        "[{\"bn\":\"/3/0/9\",\"vs\":\"\u{1}\"}]",
    ] {
        let result = decode(SenmlJson, "/3/0/9", payload.as_bytes());
        assert_eq!(result, Err(DecodeError::Malformed), "{payload}");
    }
    let not_utf8 = b"[{\"bn\":\"/3/0/9\",\"vs\":\"\xff\"}]";
    assert_eq!(
        decode(SenmlJson, "/3", not_utf8),
        Err(DecodeError::Malformed)
    );
}

/// The examples of LwM2M 1.0.2, section 6.4.4, that are not in the tests above.
#[test]
fn the_json_of_1_0_is_as_in_its_examples() {
    // The base time is after the values, and any time above 0 is since the epoch.
    let payload = br#"{"bn":"/72/","e":[
        {"n":"1/2","v":22.4,"t":-5},
        {"n":"1/2","v":22.9,"t":-30},
        {"n":"1/2","v":24.1,"t":-50}],
        "bt":25462634}"#;
    let nodes = vec![
        timed("/72/1/2", 25_462_629.0, Value::Float(22.4)),
        timed("/72/1/2", 25_462_604.0, Value::Float(22.9)),
        timed("/72/1/2", 25_462_584.0, Value::Float(24.1)),
    ];
    assert_eq!(decode(Json, "/72", payload), Ok(nodes));

    let payload = br#"{"bn":"/","e":[
        {"n":"65/0/0/0","ov":"66:0"},
        {"n":"65/0/1","sv":"8613800755500"},
        {"n":"65/0/2","v":1},
        {"n":"66/1/2","ov":"FFFF:FFFF"}]}"#;
    let nodes = vec![
        node("/65/0/0/0", Value::ObjectLink(66, 0)),
        node("/65/0/1", string("8613800755500")),
        node("/65/0/2", Value::Integer(1)),
        node("/66/1/2", Value::ObjectLink(65535, 65535)),
    ];
    assert_eq!(decode(Json, "/", payload), Ok(nodes.clone()));
    assert_eq!(decode(Json, "/65/0", payload), Err(DecodeError::Path));
    let again = encode(Json, "/", &nodes).unwrap();
    assert_eq!(
        String::from_utf8(again).unwrap(),
        concat!(
            r#"{"bn":"/","e":[{"n":"65/0/0/0","ov":"66:0"},{"n":"65/0/1","sv":"8613800755500"},"#,
            r#"{"n":"65/0/2","v":1},{"n":"66/1/2","ov":"65535:65535"}]}"#
        )
    );

    let payload = br#"{"bn":"/3/0/0","e":[{"sv":"Open Mobile Alliance"}]}"#;
    let nodes = vec![node("/3/0/0", string("Open Mobile Alliance"))];
    assert_eq!(decode(Json, "/3/0/0", payload), Ok(nodes.clone()));
    assert_eq!(encode(Json, "/3/0/0", &nodes), Ok(payload.to_vec()));

    // In no example: bytes are in Base64, and not in that for URLs as in SenML.
    let payload = br#"{"bn":"/3442/0/150","e":[{"sv":"Afv/"}]}"#;
    let nodes = vec![node("/3442/0/150", Value::Opaque(vec![1, 0xfb, 0xff]))];
    assert_eq!(decode(Json, "/3442/0/150", payload), Ok(nodes.clone()));
    assert_eq!(encode(Json, "/3442/0/150", &nodes), Ok(payload.to_vec()));
}

#[test]
fn values_with_times_are_read_from_the_json_of_1_0() {
    // Leshan's codec, in a notification.
    let payload = br#"{"bn":"/3303/0/5700","e":[{"v":20.5,"t":1767225600.123456},{"v":19.5,"t":1767225540.0}]}"#;
    let nodes = vec![
        timed("/3303/0/5700", 1_767_225_600.123_456, Value::Float(20.5)),
        timed("/3303/0/5700", 1_767_225_540.0, Value::Float(19.5)),
    ];
    assert_eq!(decode(Json, "/3303/0/5700", payload), Ok(nodes.clone()));
    assert_eq!(encode(Json, "/3303/0/5700", &nodes), Ok(payload.to_vec()));

    // With no base time, one that is not above 0 is relative to now.
    let payload = br#"{"bn":"/3303/0/5700","e":[{"v":1,"t":-2.5},{"v":2}]}"#;
    let nodes = vec![
        timed("/3303/0/5700", -2.5, Value::Float(1.0)),
        node("/3303/0/5700", Value::Float(2.0)),
    ];
    assert_eq!(decode(Json, "/3303", payload), Ok(nodes));
}

#[test]
fn names_in_the_json_of_1_0_are_read_with_the_alternate_path_and_without() {
    let nodes = vec![node("/3/0/9", Value::Integer(5))];
    let root: AlternatePath = "/lwm2m".parse().unwrap();
    for payload in [
        r#"{"bn":"/3/0/","e":[{"n":"9","v":5.0}]}"#,
        r#"{"bn":"/lwm2m/3/0/","e":[{"n":"9","v":5}]}"#,
        r#"{"e":[{"n":"/3/0/9","v":5}]}"#,
        r#"{"e":[{"n":"/lwm2m/3/0/9","v":5}],"later":[{"e":1}]}"#,
        r#"{"bn":"3/0/9","e":[{"v":5,"u":"%"}]}"#,
    ] {
        let read = Json.decode(
            path("/3/0"),
            payload.as_bytes(),
            DecodeOptions::default().with_root(Some(&root)),
            types,
        );
        assert_eq!(read, Ok(nodes.clone()), "{payload}");
    }
    assert_eq!(
        Json.encode(path("/3/0"), Some(&root), &nodes),
        Ok(br#"{"bn":"/3/0/","e":[{"n":"9","v":5}]}"#.to_vec())
    );
    let other = br#"{"bn":"/other/3/0/9","e":[{"v":5}]}"#;
    let refused = Json.decode(
        path("/3/0"),
        other,
        DecodeOptions::default().with_root(Some(&root)),
        types,
    );
    assert_eq!(refused, Err(DecodeError::Path));
}

#[test]
fn a_create_in_the_json_of_1_0_may_leave_the_instance_to_the_client() {
    let nodes = vec![
        node("/3442/8/1110/2", string("b")),
        node("/3442/8/110", string("a")),
    ];
    let root: AlternatePath = "/lwm2m".parse().unwrap();
    // The first name alone could be of resource 2 of instance 1110.
    for payload in [
        r#"{"bn":"/3442/","e":[{"n":"1110/2","sv":"b"},{"n":"110","sv":"a"}]}"#,
        r#"{"bn":"/lwm2m/3442","e":[{"n":"/1110/2","sv":"b"},{"n":"/110","sv":"a"}]}"#,
    ] {
        let payload = payload.as_bytes();
        let read = Json.decode(
            path("/3442"),
            payload,
            DecodeOptions::default().with_root(Some(&root)),
            types,
        );
        assert_eq!(read, Err(DecodeError::NoInstance));
        let read = Json.decode_unnumbered(
            path("/3442/8"),
            payload,
            DecodeOptions::default().with_root(Some(&root)),
            types,
        );
        assert_eq!(read, Ok(nodes.clone()));
        // Only a Create leaves it out.
        let read = Json.decode(
            path("/3442/110"),
            payload,
            DecodeOptions::default().with_root(Some(&root)),
            types,
        );
        assert_eq!(read, Err(DecodeError::Path));
    }

    // One before the name that tells may seem to be of the wrong type, or not.
    let wrong = br#"{"bn":"/3442/","e":[{"n":"9/110","v":1},{"n":"110","sv":"a"}]}"#;
    let read = decode(Json, "/3442", wrong);
    assert_eq!(read, Err(DecodeError::NoInstance));

    // Of another object, and with an instance after all.
    for payload in [
        r#"{"bn":"/3/","e":[{"n":"0","sv":"a"}]}"#,
        r#"{"bn":"/3442/","e":[{"n":"8/1110/2","sv":"b"},{"n":"110","sv":"a"}]}"#,
    ] {
        let read = Json.decode_unnumbered(
            path("/3442/8"),
            payload.as_bytes(),
            DecodeOptions::default(),
            types,
        );
        assert_eq!(read, Err(DecodeError::Path), "{payload}");
    }

    let tlv = hex("c36e6e6577");
    let read = Tlv.decode_unnumbered(path("/3442/8"), &tlv, DecodeOptions::default(), types);
    assert_eq!(read, Ok(vec![node("/3442/8/110", string("new"))]));
}

#[test]
fn malformed_json_of_1_0_is_refused() {
    let entries = [
        "1",
        "null",
        "{}",
        r#"{"v":1},"#,
        r#"{"v":1e999}"#,
        r#"{"v":"1"}"#,
        r#"{"sv":1}"#,
        r#"{"bv":1}"#,
        r#"{"ov":"3"}"#,
        r#"{"v":1,"v":1}"#,
        r#"{"v":1,"bv":true}"#,
        r#"{"v":1,"t":1,"t":1}"#,
        r#"{"v":1,"t":"1"}"#,
        r#"{"v":1,"n":"","n":""}"#,
    ];
    let entries = entries.map(|entry| format!(r#"{{"bn":"/3/0/9","e":[{entry}]}}"#));
    let whole = [
        "",
        "{",
        "{}",
        "[]",
        "1",
        r#"{"e":{}}"#,
        r#"{"bn":"/3/0/9"}"#,
        r#"{"bn":1,"e":[]}"#,
        r#"{"bn":"/3/0/9","e":[{"v":1}]"#,
        r#"{"bn":"/3/0/9","e":[{"v":1}]} 1"#,
        r#"{"bn":"/3/0/9","e":[{"v":1}],"e":[]}"#,
        r#"{"bn":"/3/0/9","e":[{"v":1}],"bn":"/3/0/9"}"#,
        r#"{"bn":"/3/0/9","e":[{"v":1,"t":1e308}],"bt":1e308}"#,
        r#"[{"bn":"/3/0/9","v":1}]"#,
    ];
    let deep = format!(r#"{{"e":[],"x":{}"#, "[".repeat(100_000));
    let whole = whole.map(String::from).into_iter();
    for payload in entries.into_iter().chain(whole).chain([deep]) {
        let result = decode(Json, "/3/0/9", payload.as_bytes());
        assert_eq!(result, Err(DecodeError::Malformed), "{payload:.80}");
    }

    let opaque = br#"{"bn":"/3442/0/150","e":[{"sv":"a?"}]}"#;
    let error = DecodeError::Value(path("/3442/0/150"));
    assert_eq!(decode(Json, "/3442/0/150", opaque), Err(error));
    let half = br#"{"bn":"/3/0/9","e":[{"v":1.5}]}"#;
    let error = DecodeError::Value(path("/3/0/9"));
    assert_eq!(decode(Json, "/3/0/9", half), Err(error));
}

#[test]
fn a_senml_value_must_be_of_a_resource_at_or_below_the_base() {
    let long = "9".repeat(1000);
    for name in [
        "",
        "/",
        "/3",
        "/3/0",
        "/3/0/",
        "/3/0/9/",
        "//3/0/9",
        "/3/0/9/1/1",
        "/3/0/x",
        "/1/0/9",
        "/3/1/9",
        "/30/0/9",
        "/3/0/65535",
        &long,
    ] {
        let payload = format!(r#"[{{"n":"{name}","v":1}}]"#);
        let result = decode(SenmlJson, "/3/0", payload.as_bytes());
        assert_eq!(result, Err(DecodeError::Path), "{name}");
    }
}

/// Changes and cuts good payloads in every place. What comes of it does not matter, except that
/// it is no panic, and that what is read can be written and read again.
#[test]
fn damaged_payloads_do_no_harm() {
    let payloads = [
        (Tlv, hex(ALL_TYPES_TLV)),
        (SenmlCbor, hex(ALL_TYPES_SENML_CBOR)),
        (SenmlJson, ALL_TYPES_SENML_JSON.as_bytes().to_vec()),
        (Json, ALL_TYPES_JSON.as_bytes().to_vec()),
        (
            Json,
            br#"{"e":[{"v":1.5,"t":-5}],"bn":"/3442/0/130","bt":7}"#.to_vec(),
        ),
        (Tlv, hex(DEVICE_TLV)),
        (Cbor, hex("c48225190102")),
        (Text, b"2013:1".to_vec()),
    ];
    for (format, payload) in payloads {
        let read = |payload: &[u8]| {
            for base in [
                "/",
                "/3442",
                "/3442/0",
                "/3/0",
                "/3442/0/130",
                "/3442/0/160",
                "/3442/0/170",
            ] {
                let Ok(nodes) = decode(format, base, payload) else {
                    continue;
                };
                assert!(nodes.len() <= payload.len());
                let Ok(again) = encode(format, base, &nodes) else {
                    continue;
                };
                assert_eq!(
                    decode(format, base, &again).map(|nodes| nodes.len()),
                    Ok(nodes.len())
                );
            }
            let _ = format.decode_paths(payload, DecodeOptions::default());
        };
        for index in 0..payload.len() {
            read(&payload[..index]);
            let mut damaged = payload.clone();
            for byte in [0x00, 0x1b, 0x7f, 0x9f, 0xff, b'"'] {
                damaged[index] = byte;
                read(&damaged);
            }
            for bit in 0..8 {
                damaged[index] = payload[index] ^ 1 << bit;
                read(&damaged);
            }
        }
    }
}

#[test]
fn a_payload_past_the_limit_is_refused_in_every_format() {
    let object = "/3/0";
    let options = DecodeOptions::default().with_max_values(5);
    // The same resource again and again counts each time, and so does one that is not known.
    let json = |item: &str| format!("[{}]", [item; 5].join(","));
    let json_1_0 = |item: &str| format!("{{\"e\":{}}}", json(item));
    let cbor = |count: u8| {
        [
            vec![0x80 + count],
            hex("a200662f332f302f390201").repeat(count.into()),
        ]
    };
    for (format, fits, more) in [
        (Tlv, hex("8009").repeat(5), hex("8009").repeat(6)),
        (Tlv, hex("8063").repeat(5), hex("8063").repeat(6)),
        (
            Tlv,
            hex("840640004001").repeat(2),
            hex("840640004001").repeat(3),
        ),
        (
            SenmlJson,
            json(r#"{"n":"/3/0/9","v":1}"#).into(),
            json(r#"{"n":"/3/0/9","v":1},{"n":"/3/0/9","v":1}"#).into(),
        ),
        (SenmlCbor, cbor(5).concat(), cbor(6).concat()),
        (
            Json,
            json_1_0(r#"{"n":"/3/0/9","v":1}"#).into(),
            json_1_0(r#"{"n":"/3/0/9","v":1},{"n":"/3/0/9","v":1}"#).into(),
        ),
    ] {
        let nodes = format.decode(path(object), &fits, options, |_, _| None);
        // A list that only grew by doubling would have room for 8.
        let nodes = nodes.unwrap();
        assert!(nodes.len() <= 5 && nodes.capacity() <= 5, "{format:?}");
        let refused = format.decode(path(object), &more, options, |_, _| None);
        assert_eq!(refused, Err(DecodeError::TooManyValues), "{format:?}");
    }

    let none = options.with_max_values(0);
    for (format, payload) in [(Text, &b"1"[..]), (Opaque, b"1"), (Cbor, b"\x01")] {
        let base = path("/3/0/9");
        let nodes = format.decode(base, payload, options, |_, _| None);
        assert_eq!(nodes.map(|nodes| nodes.len()), Ok(1));
        let refused = format.decode(base, payload, none, |_, _| None);
        assert_eq!(refused, Err(DecodeError::TooManyValues));
    }

    // A Create that leaves the instance to the client is still told apart.
    let create = json_1_0(r#"{"n":"/3/9","v":1},{"n":"/3/9","v":1}"#);
    let unsaid = Json.decode(path("/3"), create.as_bytes(), options, types);
    assert_eq!(unsaid, Err(DecodeError::NoInstance));
    let refused = Json.decode_unnumbered(path("/3/0"), create.as_bytes(), options, types);
    assert_eq!(refused, Err(DecodeError::TooManyValues));

    let paths = json(r#"{"n":"/3"}"#);
    let read = SenmlJson.decode_paths(paths.as_bytes(), options);
    assert_eq!(read.map(|paths| paths.len()), Ok(5));
    let refused = SenmlJson.decode_paths(paths.as_bytes(), options.with_max_values(4));
    assert_eq!(refused, Err(DecodeError::TooManyValues));
}

#[test]
fn the_default_holds_a_thousand_instances() {
    let of = |instance| (0..10).map(move |id| Path::Resource(3303, instance, id));
    let paths = (0..1_000).flat_map(of);
    let nodes: Vec<_> = paths
        .map(|path| Node::new(path, Value::Integer(1)))
        .collect();
    let payload = encode(Tlv, "/3303", &nodes).unwrap();
    let options = DecodeOptions::default();
    let read = Tlv.decode(path("/3303"), &payload, options, |_, _| {
        Some(ValueType::Integer)
    });
    assert_eq!(read, Ok(nodes));
}

#[test]
fn an_age_is_a_time_in_whole_256ths() {
    let time = |age| {
        let node = Node::new(Path::Resource(3303, 0, 5700), 20.5.into());
        node.with_age(age).time
    };
    assert_eq!(time(Duration::from_secs(60)), Some(-60.0));
    assert_eq!(time(Duration::from_micros(1_333_333)), Some(-341.0 / 256.0));
    // Not the negative zero, which JSON would have as `-0`.
    let now = time(Duration::from_millis(1)).unwrap();
    assert!(now == 0.0 && now.is_sign_positive());
    assert!(time(Duration::MAX).is_some_and(f64::is_finite));
}

/// RFC 8428, section 4.5.3.
#[test]
fn a_time_is_relative_to_now_below_2_to_the_28() {
    const NOW: f64 = 1_700_000_000.0;
    let value = Node::new(Path::Resource(3300, 0, 5700), 1.0.into());
    assert_eq!(value.unix_time(NOW), NOW);
    for (time, expected) in [
        (0.0, NOW),
        (-2.5, NOW - 2.5),
        (268_435_455.0, NOW + 268_435_455.0),
        (268_435_456.0, 268_435_456.0),
        (1_600_000_000.0, 1_600_000_000.0),
    ] {
        let value = value.clone().with_time(time);
        assert_eq!(value.unix_time(NOW), expected, "{time}");
    }
}
