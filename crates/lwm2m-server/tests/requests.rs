//! Requests to devices, from the caller to the device and back.

mod common;

use std::time::Duration;

use common::{Address, Device, START, TestServer, content, events, response, seconds, server_with};
use lwm2m_core::{
    attributes::{AttributeChanges, AttributeError, Change},
    blockwise::{Event as Received, Failure, Params, Transfers},
    coap::{CoapOption, MessageClass, MessageType, Packet, RequestType, ResponseType},
    data::{DataFormat, DecodeError, DecodeOptions, EncodeError, Node, Value, ValueType},
    links::ParseLinksError,
    path::Path,
    status::StatusCode,
};
use lwm2m_server::{
    Answer, Config, Content, Event, RegistrationId, Request, RequestError, RequestId, Unreadable,
    well_known_type,
};

const OBJECTS: &str = "</>;ct=\"60 110 112 11542\",</1/0>,</3/0>,</5/0>";
const V1_1: &str = "ep=dev&lt=600&lwm2m=1.1";
const DEVICE: Path = Path::Instance(3, 0);
const MANUFACTURER: Path = Path::Resource(3, 0, 0);
const OFFSET: Path = Path::Resource(3, 0, 14);
const REBOOT: Path = Path::Resource(3, 0, 4);

/// A server with a device that is registered at address 1.
fn registered(config: Config) -> (TestServer, Device, RegistrationId) {
    registered_with(config, V1_1, OBJECTS)
}

fn registered_with(
    config: Config,
    query: &str,
    objects: &str,
) -> (TestServer, Device, RegistrationId) {
    let mut server = server_with(config);
    let mut device = Device::new(1);
    let id = device.register(&mut server, query, objects);
    events(&mut server);
    (server, device, id)
}

fn text(path: Path, text: &str) -> Node {
    Node::new(path, Value::String(text.into()))
}

/// The one request that has ended, and how.
fn ended(server: &mut TestServer) -> (RequestId, Result<Answer, RequestError>) {
    match events(server).pop() {
        Some(Event::Answered { id, result, .. }) => {
            assert_eq!(server.poll_event(), None);
            (id, result)
        }
        other => panic!("{other:?}"),
    }
}

/// The IDs and the errors of the requests that ended.
fn errors(events: &[Event<Address>]) -> Vec<(RequestId, RequestError)> {
    let error = |event: &Event<Address>| match event {
        Event::Answered { id, result, .. } => Some((*id, result.clone().unwrap_err())),
        _ => None,
    };
    events.iter().filter_map(error).collect()
}

/// A request as a line, such as `PUT /3/0?pmin=1 ct=0 'text'`.
fn show(packet: &Packet) -> String {
    let join = |option, separator: &str| {
        let values = packet.get_option(option).into_iter().flatten();
        let values = values.map(|value| format!("{separator}{}", str::from_utf8(value).unwrap()));
        values.collect::<String>()
    };
    let MessageClass::Request(method) = packet.header.code else {
        panic!("not a request");
    };
    let mut line = format!("{method:?} {}", join(CoapOption::UriPath, "/"));
    line += &join(CoapOption::UriQuery, "?");
    for (name, option) in [
        ("accept", CoapOption::Accept),
        ("ct", CoapOption::ContentFormat),
    ] {
        if let Some(value) = packet.get_first_option(option) {
            let number = value
                .iter()
                .fold(0, |sum, byte| sum << 8 | u32::from(*byte));
            line += &format!(" {name}={number}");
        }
    }
    line
}

/// Sends a request, has the device answer it, and gives the request and the result.
fn run(
    (server, device, id): &mut (TestServer, Device, RegistrationId),
    request: &Request,
    answer: Packet,
) -> (Packet, Result<Content, RequestError>) {
    let sent = server.send(id, request, START).unwrap();
    let asked = device.asked(server, START);
    // LwM2M Transport 1.1, section 6.4.
    assert_eq!(asked.header.get_type(), MessageType::Confirmable);
    device.respond(server, &asked, answer, START);
    let (ended, result) = ended(server);
    assert_eq!(ended, sent);
    (asked, result.map(|answer| answer.content))
}

#[test]
fn each_operation_is_sent_and_answered_as_the_specification_has_it() {
    let mut world = registered(Config::default());
    let mut attributes = AttributeChanges::default();
    attributes.min_period = Change::Set(1);
    attributes.max_period = Change::Unset;
    let nodes = [text(OFFSET, "+01:00")];
    let server_node = Node::new(Path::Resource(1, 7, 1), Value::Integer(60));
    let mut created = response(ResponseType::Created);
    created.add_option(CoapOption::LocationPath, b"1".to_vec());
    created.add_option(CoapOption::LocationPath, b"7".to_vec());
    let changed = || response(ResponseType::Changed);

    for (request, answer, line, expected) in [
        (
            Request::read(MANUFACTURER),
            content(0, "Example"),
            "Get /3/0/0",
            Content::Nodes(vec![text(MANUFACTURER, "Example")]),
        ),
        (
            Request::read(DEVICE).with_format(DataFormat::SenmlJson),
            content(
                110,
                r#"[{"bn":"/3/0/","n":"0","vs":"Example"},{"n":"9","v":95}]"#,
            ),
            "Get /3/0 accept=110",
            Content::Nodes(vec![
                text(MANUFACTURER, "Example"),
                Node::new(Path::Resource(3, 0, 9), Value::Integer(95)),
            ]),
        ),
        (
            // An object with no instance (LwM2M Transport 1.1, section 6.4.4).
            Request::read(Path::Object(2)),
            response(ResponseType::Content),
            "Get /2",
            Content::Nodes(vec![]),
        ),
        (
            Request::write(DEVICE, nodes.clone()),
            changed(),
            "Put /3/0 ct=112",
            Content::Done,
        ),
        (
            Request::write(OFFSET, nodes.clone()),
            changed(),
            "Put /3/0/14 ct=0",
            Content::Done,
        ),
        (
            Request::partial_update(DEVICE, nodes).with_format(DataFormat::Tlv),
            changed(),
            "Post /3/0 ct=11542",
            Content::Done,
        ),
        (
            Request::write_attributes(DEVICE, attributes),
            changed(),
            "Put /3/0?pmin=1?pmax",
            Content::Done,
        ),
        (
            Request::execute(REBOOT, ""),
            changed(),
            "Post /3/0/4",
            Content::Done,
        ),
        (
            Request::execute(REBOOT, "2='10.3',0"),
            changed(),
            "Post /3/0/4 ct=0",
            Content::Done,
        ),
        (
            Request::create(1, [server_node.clone()]),
            created.clone(),
            "Post /1 ct=112",
            Content::Created(Some(7)),
        ),
        (
            Request::create_unnumbered(1, [server_node]),
            created,
            "Post /1 ct=11542",
            Content::Created(Some(7)),
        ),
        (
            Request::create_unnumbered(1, []),
            response(ResponseType::Created),
            "Post /1 ct=11542",
            Content::Created(None),
        ),
        (
            Request::delete(Path::Instance(1, 7)),
            response(ResponseType::Deleted),
            "Delete /1/7",
            Content::Done,
        ),
    ] {
        let (asked, result) = run(&mut world, &request, answer);
        assert_eq!(show(&asked), line);
        assert_eq!(result, Ok(expected), "{line}");
    }

    let links = content(40, "</3/0>;pmin=10,</3/0/7>;dim=2");
    let (asked, result) = run(&mut world, &Request::discover(DEVICE), links);
    assert_eq!(show(&asked), "Get /3/0 accept=40");
    let Ok(Content::Links(links)) = result else {
        panic!("not links");
    };
    assert_eq!(links[0].attributes.min_period, Some(10));
    assert_eq!(links[1].path, Path::Resource(3, 0, 7));
    assert_eq!(links[1].dimension, Some(2));
}

#[test]
fn what_is_written_is_in_the_payload() {
    let mut world = registered(Config::default());
    let done = || response(ResponseType::Changed);
    let nodes = [
        Node::new(Path::ResourceInstance(3, 0, 7, 1), Value::Integer(3800)),
        text(OFFSET, "+01:00"),
    ];
    for format in [
        DataFormat::Tlv,
        DataFormat::SenmlJson,
        DataFormat::SenmlCbor,
        DataFormat::Json,
    ] {
        let request = Request::write(DEVICE, nodes.clone()).with_format(format);
        let (asked, _) = run(&mut world, &request, done());
        let payload = asked.payload;
        let decoded = format.decode(DEVICE, &payload, DecodeOptions::default(), well_known_type);
        assert_eq!(decoded.unwrap(), nodes);
    }
    let (asked, _) = run(&mut world, &Request::execute(REBOOT, "1,2='a'"), done());
    assert_eq!(asked.payload, b"1,2='a'");

    // The instance ID that only the caller made up is not there.
    let request = Request::create_unnumbered(3, [text(OFFSET, "x")]);
    let (asked, _) = run(&mut world, &request, response(ResponseType::Created));
    let instance = DataFormat::Tlv.encode(DEVICE, None, &[text(OFFSET, "x")]);
    assert_eq!(asked.payload, instance.unwrap());
}

#[test]
fn the_alternate_path_is_before_every_path_and_not_in_the_answer() {
    let objects = "</a/b>;rt=\"oma.lwm2m\";ct=110,</a/b/3/0>";
    let mut world = registered_with(Config::default(), V1_1, objects);
    let senml = r#"[{"bn":"/a/b/3/0/0","vs":"Example"}]"#;
    let (asked, result) = run(&mut world, &Request::read(DEVICE), content(110, senml));
    assert_eq!(show(&asked), "Get /a/b/3/0");
    let expected = Content::Nodes(vec![text(MANUFACTURER, "Example")]);
    assert_eq!(result, Ok(expected));

    for links in ["</a/b/3/0>,</a/b/3/0/1>", "</3/0>,</3/0/1>"] {
        let (_, result) = run(&mut world, &Request::discover(DEVICE), content(40, links));
        let Ok(Content::Links(links)) = result else {
            panic!("not links");
        };
        let paths: Vec<_> = links.iter().map(|link| link.path).collect();
        assert_eq!(paths, [DEVICE, Path::Resource(3, 0, 1)]);
    }

    let mut attributes = AttributeChanges::default();
    attributes.min_period = Change::Set(1);
    for (request, code, line) in [
        (
            Request::write_attributes(DEVICE, attributes),
            ResponseType::Changed,
            "Put /a/b/3/0?pmin=1",
        ),
        (
            Request::execute(REBOOT, ""),
            ResponseType::Changed,
            "Post /a/b/3/0/4",
        ),
        (
            Request::delete(Path::Instance(5, 2)),
            ResponseType::Deleted,
            "Delete /a/b/5/2",
        ),
    ] {
        let (asked, result) = run(&mut world, &request, response(code));
        assert_eq!(show(&asked), line);
        assert_eq!(result, Ok(Content::Done));
    }

    let request = Request::write(DEVICE, [text(MANUFACTURER, "Example")]);
    let (asked, _) = run(&mut world, &request, response(ResponseType::Changed));
    assert_eq!(show(&asked), "Put /a/b/3/0 ct=110");
    let root = "/a/b".parse().unwrap();
    let options = DecodeOptions::default().with_root(Some(&root));
    let decoded = DataFormat::SenmlJson.decode(DEVICE, &asked.payload, options, |_, _| None);
    assert_eq!(decoded.unwrap(), [text(MANUFACTURER, "Example")]);

    for location in ["a/b/5/2", "5/2"] {
        let mut created = response(ResponseType::Created);
        for segment in location.split('/') {
            created.add_option(CoapOption::LocationPath, segment.into());
        }
        let request = Request::create(5, [text(Path::Resource(5, 2, 1), "x")]);
        let (asked, result) = run(&mut world, &request, created);
        assert_eq!(show(&asked), "Post /a/b/5 ct=110");
        assert_eq!(result, Ok(Content::Created(Some(2))));
    }
}

const LIFETIME: Path = Path::Resource(1, 0, 1);

#[test]
fn values_of_several_objects_are_read_at_once() {
    let paths = [MANUFACTURER, OFFSET, LIFETIME];
    let senml = r#"[{"n":"/3/0/0","vs":"Example"},{"n":"/1/0/1","v":60}]"#;
    // The device does not have the other.
    let expected = [
        text(MANUFACTURER, "Example"),
        Node::new(LIFETIME, Value::Integer(60)),
    ];
    let mut world = registered(Config::default());
    for (format, sent) in [
        (None, DataFormat::SenmlCbor),
        (Some(DataFormat::SenmlJson), DataFormat::SenmlJson),
        (Some(DataFormat::SenmlCbor), DataFormat::SenmlCbor),
    ] {
        let mut request = Request::read_composite(paths);
        if let Some(format) = format {
            request = request.with_format(format);
        }
        let payload = sent.encode(Path::Root, None, &expected).unwrap();
        // The answer need not say its format when it is the one that was asked for.
        let mut unsaid = response(ResponseType::Content);
        unsaid.payload = payload.clone();
        for answer in [content(sent.content_format(), payload), unsaid] {
            let (asked, result) = run(&mut world, &request, answer);
            let number = sent.content_format();
            assert_eq!(show(&asked), format!("Fetch  accept={number} ct={number}"));
            let read = sent.decode_paths(&asked.payload, DecodeOptions::default());
            assert_eq!(read.unwrap(), paths);
            assert_eq!(result, Ok(Content::Nodes(expected.to_vec())));
        }
    }

    // All objects, of which there may be nothing to read.
    let request = Request::read_composite([Path::Root]).with_format(DataFormat::SenmlJson);
    for answer in [content(110, "[]"), response(ResponseType::Content)] {
        let (asked, result) = run(&mut world, &request, answer);
        assert_eq!(asked.payload, br#"[{"n":"/"}]"#);
        assert_eq!(result, Ok(Content::Nodes(vec![])));
    }
    let (_, result) = run(&mut world, &request, content(110, senml));
    assert_eq!(result, Ok(Content::Nodes(expected.to_vec())));
}

#[test]
fn values_of_several_objects_are_written_at_once() {
    let mut world = registered(Config::default());
    let nodes = [
        text(OFFSET, "+01:00"),
        Node::new(LIFETIME, Value::Integer(60)),
        text(Path::ResourceInstance(9, 0, 1, 2), "one of several"),
    ];
    for format in [DataFormat::SenmlCbor, DataFormat::SenmlJson] {
        let request = Request::write_composite(nodes.clone()).with_format(format);
        let changed = response(ResponseType::Changed);
        let (asked, result) = run(&mut world, &request, changed);
        let line = format!("IPatch  ct={}", format.content_format());
        assert_eq!(show(&asked), line);
        let written = format.decode(
            Path::Root,
            &asked.payload,
            DecodeOptions::default(),
            well_known_type,
        );
        assert_eq!(written.unwrap(), nodes);
        assert_eq!(result, Ok(Content::Done));
    }
    let refusal = response(ResponseType::MethodNotAllowed);
    let (_, result) = run(&mut world, &Request::write_composite(nodes), refusal);
    assert!(matches!(result, Err(RequestError::Refused { .. })));
}

#[test]
fn a_composite_operation_has_the_format_and_the_alternate_path_of_the_device() {
    for (formats, expected) in [
        ("", 112),
        (";ct=110", 110),
        (";ct=112", 112),
        (";ct=\"110 112\"", 112),
        (";ct=11542", 112),
    ] {
        let objects = format!("</a/b>;rt=\"oma.lwm2m\"{formats},</a/b/3/0>");
        let mut world = registered_with(Config::default(), V1_1, &objects);
        let format = DataFormat::from_content_format(expected).unwrap();
        let root = "/a/b".parse().unwrap();
        let options = DecodeOptions::default().with_root(Some(&root));

        let values = [text(MANUFACTURER, "Example")];
        let payload = format.encode(Path::Root, Some(&root), &values).unwrap();
        let request = Request::read_composite([MANUFACTURER]);
        let (asked, result) = run(&mut world, &request, content(expected, payload));
        assert_eq!(
            show(&asked),
            format!("Fetch /a/b accept={expected} ct={expected}")
        );
        let paths = format.decode_paths(&asked.payload, options);
        assert_eq!(paths.unwrap(), [MANUFACTURER]);
        assert_eq!(result, Ok(Content::Nodes(values.to_vec())));

        let request = Request::write_composite(values.clone());
        let (asked, _) = run(&mut world, &request, response(ResponseType::Changed));
        assert_eq!(show(&asked), format!("IPatch /a/b ct={expected}"));
        let written = format.decode(Path::Root, &asked.payload, options, |_, _| None);
        assert_eq!(written.unwrap(), values);
    }
}

#[test]
fn an_answer_with_too_many_values_or_links_is_an_error() {
    let mut config = Config::default();
    config.max_values = 2;
    let mut world = registered(config);
    let value = r#"{"n":"/3/0/9","v":1}"#;
    for (count, expected) in [(2, None), (3, Some(DecodeError::TooManyValues))] {
        let senml = format!("[{}]", vec![value; count].join(","));
        let (_, result) = run(&mut world, &Request::read(DEVICE), content(110, senml));
        let reason = expected.map(Unreadable::Data);
        assert_eq!(result.err().map(unreadable), reason.map(Some));
    }
    for (count, expected) in [(2, None), (3, Some(ParseLinksError::TooManyLinks))] {
        let links = vec!["</3/0/9>"; count].join(",");
        let (_, result) = run(&mut world, &Request::discover(DEVICE), content(40, links));
        let reason = expected.map(Unreadable::Links);
        assert_eq!(result.err().map(unreadable), reason.map(Some));
    }
}

/// LwM2M Core 1.1, section 6.3.2.
#[test]
fn a_discover_of_an_object_with_a_version_that_cannot_be_read_has_the_rest() {
    let mut world = registered_with(Config::default(), V1_1, "</3/0>,</9>;ver=x,</9/0>");
    let links = "</9>;ver=x;pmin=5,</9/0>,</9/0/1>";
    let request = Request::discover(Path::Object(9));
    let (_, result) = run(&mut world, &request, content(40, links));
    let Ok(Content::Links(links)) = result else {
        panic!("{result:?}");
    };
    let paths: Vec<_> = links.iter().map(|link| link.path.to_string()).collect();
    assert_eq!(paths, ["/9", "/9/0", "/9/0/1"]);
    assert!(links[0].has_unreadable_version);
    assert_eq!(links[0].version, None);
    assert_eq!(links[0].attributes.min_period, Some(5));
}

fn unreadable(error: RequestError) -> Option<Unreadable> {
    match error {
        RequestError::Unreadable { reason, .. } => Some(reason),
        _ => None,
    }
}

#[test]
fn a_device_of_1_0_may_answer_in_its_json() {
    // An object link in the answer brings what it links to (LwM2M 1.0.2, section 6.4.4).
    let json = r#"{"bn":"/","e":[{"n":"3/0/0","sv":"Example"},{"n":"3/0/9","v":95.0},
        {"n":"1/0/1","v":60}]}"#;
    let nodes = vec![
        text(MANUFACTURER, "Example"),
        Node::new(Path::Resource(3, 0, 9), Value::Integer(95)),
        Node::new(Path::Resource(1, 0, 1), Value::Integer(60)),
    ];
    let read = Request::read(DEVICE);
    let objects = "</a>;rt=\"oma.lwm2m\";ct=11543,</a/3/0>";
    for (objects, line) in [("</3/0>", "Get /3/0"), (objects, "Get /a/3/0")] {
        let v1_0 = "ep=dev&lt=600&lwm2m=1.0";
        let mut world = registered_with(Config::default(), v1_0, objects);
        let (asked, result) = run(&mut world, &read, content(11543, json));
        assert_eq!(show(&asked), line);
        assert_eq!(result, Ok(Content::Nodes(nodes.clone())));

        let read = read.clone().with_format(DataFormat::Json);
        for nothing in ["", r#"{"e":[]}"#] {
            let (asked, result) = run(&mut world, &read, content(11543, nothing));
            assert_eq!(show(&asked), format!("{line} accept=11543"));
            assert_eq!(result, Ok(Content::Nodes(vec![])));
        }
    }
}

/// LwM2M Transport 1.1, section 6.4.4.
#[test]
fn an_answer_without_a_payload_has_no_values() {
    let mut world = registered(Config::default());
    for (number, format) in [
        (110, DataFormat::SenmlJson),
        (112, DataFormat::SenmlCbor),
        (11542, DataFormat::Tlv),
        (11543, DataFormat::Json),
    ] {
        for path in [Path::Object(2), DEVICE, Path::Resource(3, 0, 7)] {
            let (_, result) = run(&mut world, &Request::read(path), content(number, ""));
            assert_eq!(result, Ok(Content::Nodes(vec![])), "{format:?} {path}");
        }
        if matches!(number, 110 | 112) {
            let request = Request::read_composite([MANUFACTURER, OFFSET]).with_format(format);
            let (_, result) = run(&mut world, &request, content(number, ""));
            assert_eq!(result, Ok(Content::Nodes(vec![])), "{format:?}");
        }
    }
    // In a format for one value it is that value, when it can be empty.
    let read = Request::read(MANUFACTURER);
    let (_, result) = run(&mut world, &read, content(0, ""));
    assert_eq!(result, Ok(Content::Nodes(vec![text(MANUFACTURER, "")])));
    let (_, result) = run(&mut world, &read, content(60, ""));
    let reason = result.err().map(unreadable);
    assert_eq!(reason, Some(Some(Unreadable::Data(DecodeError::Malformed))));
}

/// LwM2M 1.0.2, section 6.4.4.
#[test]
fn a_request_in_the_json_of_1_0_has_a_value_and_no_time() {
    let v1_0 = "ep=dev&lt=600&lwm2m=1.0";
    let (mut server, mut device, id) = registered_with(Config::default(), v1_0, "</3/0>");
    let levels = Path::Resource(3, 0, 7);
    let timed = || [text(MANUFACTURER, "x"), text(OFFSET, "x").with_time(-5.0)];
    for (request, error) in [
        (Request::write(DEVICE, []), EncodeError::Value(DEVICE)),
        (
            Request::write(levels, [Node::new(levels, Value::Empty)]),
            EncodeError::Value(levels),
        ),
        (Request::create(3, []), EncodeError::Value(Path::Object(3))),
        (Request::write(DEVICE, timed()), EncodeError::Time(OFFSET)),
        (
            Request::partial_update(DEVICE, timed()),
            EncodeError::Time(OFFSET),
        ),
        (Request::create(3, timed()), EncodeError::Time(OFFSET)),
    ] {
        let request = request.with_format(DataFormat::Json);
        let result = server.send(&id, &request, START);
        assert_eq!(result, Err(RequestError::Encode(error)));
    }
    assert!(device.exchange(&mut server, START).is_empty());
}

#[test]
fn a_write_is_in_a_format_the_device_has() {
    let key = Path::Resource(5, 0, 0);
    let opaque = [Node::new(key, Value::Opaque(vec![1, 2]))];
    let timed = [text(OFFSET, "x").with_time(5.0)];
    let one = [text(OFFSET, "x")];
    let one_object = [Node::new(Path::Instance(5, 1), Value::Empty)];
    let v1_0 = "ep=dev&lt=600&lwm2m=1.0";
    for (query, listed, request, expected) in [
        (v1_0, "", Request::write(OFFSET, one.clone()), 11542),
        (v1_0, "110", Request::write(DEVICE, one.clone()), 11542),
        (v1_0, "11543", Request::write(DEVICE, one.clone()), 11542),
        (
            v1_0,
            "11543",
            Request::write(DEVICE, one.clone()).with_format(DataFormat::Json),
            11543,
        ),
        (V1_1, "", Request::write(OFFSET, one.clone()), 0),
        (V1_1, "110", Request::write(OFFSET, one.clone()), 0),
        (V1_1, "110", Request::write(key, opaque), 42),
        (V1_1, "11542 110", Request::write(OFFSET, timed), 110),
        (V1_1, "", Request::write(DEVICE, one.clone()), 112),
        (
            V1_1,
            "11543 11542",
            Request::partial_update(DEVICE, one.clone()),
            11542,
        ),
        (
            V1_1,
            "11542 110",
            Request::partial_update(DEVICE, one.clone()),
            110,
        ),
        // SenML has no empty instance.
        (V1_1, "110 11542", Request::create(5, one_object), 11542),
        // Nor a list of nothing (RFC 8428, section 3).
        (V1_1, "112 110 11542", Request::create(5, []), 11542),
        (V1_1, "112 110 11542", Request::write(DEVICE, []), 11542),
        (
            V1_1,
            "110",
            Request::write(OFFSET, one).with_format(DataFormat::Cbor),
            60,
        ),
    ] {
        let objects = match listed {
            "" => "</3/0>".to_owned(),
            listed => format!("</>;ct=\"{listed}\",</3/0>"),
        };
        let (mut server, mut device, id) = registered_with(Config::default(), query, &objects);
        server.send(&id, &request, START).unwrap();
        let asked = device.asked(&mut server, START);
        let line = show(&asked);
        assert!(line.ends_with(&format!(" ct={expected}")), "{line}");
    }
}

#[test]
fn what_cannot_be_sent_is_refused_at_once() {
    let (mut server, mut device, id) = registered(Config::default());
    let nodes = [text(MANUFACTURER, "x")];
    let links = Node::new(MANUFACTURER, Value::CoreLink("</3/0>, </1/0>".into()));
    let instance = Path::ResourceInstance(3, 0, 7, 0);
    let mut threshold = AttributeChanges::default();
    threshold.step = Change::Set(1.0);
    let mut negative = AttributeChanges::default();
    negative.step = Change::Set(-1.0);
    for (request, error) in [
        (Request::read(Path::Root), RequestError::Path(Path::Root)),
        (
            Request::read(Path::Instance(3, 65535)),
            RequestError::Path(Path::Instance(3, 65535)),
        ),
        (
            Request::discover(Path::Root),
            RequestError::Path(Path::Root),
        ),
        (Request::discover(instance), RequestError::Path(instance)),
        (
            Request::write(Path::Object(3), nodes.clone()),
            RequestError::Path(Path::Object(3)),
        ),
        // It would execute the resource.
        (
            Request::partial_update(MANUFACTURER, nodes.clone()),
            RequestError::Path(MANUFACTURER),
        ),
        (Request::execute(DEVICE, ""), RequestError::Path(DEVICE)),
        (Request::execute(instance, ""), RequestError::Path(instance)),
        (Request::delete(REBOOT), RequestError::Path(REBOOT)),
        (
            Request::write(DEVICE, [text(Path::Resource(4, 0, 0), "x")]),
            RequestError::Encode(EncodeError::Path(Path::Resource(4, 0, 0))),
        ),
        (
            Request::write(DEVICE, nodes.clone()).with_format(DataFormat::Text),
            RequestError::Encode(EncodeError::Path(MANUFACTURER)),
        ),
        // The grammar of RFC 6690, section 2, has no space after a comma.
        (
            Request::write(DEVICE, [links]),
            RequestError::Encode(EncodeError::Value(MANUFACTURER)),
        ),
        (
            Request::create_unnumbered(3, nodes).with_format(DataFormat::SenmlJson),
            RequestError::Encode(EncodeError::Format),
        ),
        (
            Request::write_attributes(DEVICE, threshold),
            RequestError::Path(DEVICE),
        ),
        (
            Request::write_attributes(MANUFACTURER, negative),
            RequestError::Attributes(AttributeError::Invalid("st")),
        ),
        (Request::read_composite([]), RequestError::Empty),
        (Request::write_composite([]), RequestError::Empty),
        (
            Request::read_composite([DEVICE, Path::Object(65535)]),
            RequestError::Path(Path::Object(65535)),
        ),
        (
            Request::read_composite([DEVICE]).with_format(DataFormat::Tlv),
            RequestError::Encode(EncodeError::Format),
        ),
        (
            Request::write_composite([text(OFFSET, "x")]).with_format(DataFormat::Text),
            RequestError::Encode(EncodeError::Format),
        ),
        (
            Request::write_composite([text(DEVICE, "x")]),
            RequestError::Encode(EncodeError::Path(DEVICE)),
        ),
        // It would be left out, and seem to be written.
        (
            Request::write_composite([text(OFFSET, "x"), Node::new(REBOOT, Value::Empty)]),
            RequestError::Encode(EncodeError::Value(REBOOT)),
        ),
        // It is no list of links (RFC 6690, section 2).
        (
            Request::write(OFFSET, [Node::new(OFFSET, Value::CoreLink("/3/0".into()))]),
            RequestError::Encode(EncodeError::Value(OFFSET)),
        ),
        // Only TLV can write nothing (RFC 8428, section 3).
        (
            Request::write(DEVICE, []).with_format(DataFormat::SenmlCbor),
            RequestError::Encode(EncodeError::Value(DEVICE)),
        ),
        (
            Request::create(3, []).with_format(DataFormat::SenmlJson),
            RequestError::Encode(EncodeError::Value(Path::Object(3))),
        ),
        // It would write nothing in place of the value.
        (
            Request::write_attributes(MANUFACTURER, AttributeChanges::default()),
            RequestError::Empty,
        ),
    ] {
        assert_eq!(server.send(&id, &request, START), Err(error));
    }
    for arguments in [
        "a", "10", "1,", ",1", "1=", "1='", "1='a", "1=a", "1='a b'", "1=''2", "0, 1",
    ] {
        let request = Request::execute(REBOOT, arguments);
        let result = server.send(&id, &request, START);
        assert_eq!(result, Err(RequestError::Arguments), "{arguments}");
    }
    assert!(device.exchange(&mut server, START).is_empty());
    assert_eq!(server.poll_event(), None);

    server.remove(&id, START);
    let result = server.send(&id, &Request::read(DEVICE), START);
    assert_eq!(result, Err(RequestError::NotRegistered));
}

#[test]
fn a_refusal_gives_its_code_and_what_it_says() {
    let mut world = registered(Config::default());
    let mut refusal = response(ResponseType::NotFound);
    refusal.payload = b"no such thing".to_vec();
    let (_, result) = run(&mut world, &Request::read(DEVICE), refusal);
    let error = result.unwrap_err();
    let RequestError::Refused {
        code, diagnostic, ..
    } = &error
    else {
        panic!("{error:?}");
    };
    assert_eq!(*code, StatusCode::NOT_FOUND);
    assert_eq!(diagnostic, "no such thing");
    assert_eq!(
        error.to_string(),
        "the device refused with 4.04: no such thing"
    );
}

/// RFC 7252, section 5.5.1.
#[test]
fn the_payload_of_an_error_is_no_text_when_it_has_another_format() {
    let mut world = registered(Config::default());
    for (format, said) in [(0, ": 7"), (60, "")] {
        let mut refusal = content(format, "7");
        refusal.header.code = response(ResponseType::BadRequest).header.code;
        let (_, result) = run(&mut world, &Request::read(DEVICE), refusal);
        let error = result.unwrap_err();
        let expected = format!("the device refused with 4.00{said}");
        assert_eq!(error.to_string(), expected);
    }
}

/// RFC 7252, section 5.2.
#[test]
fn a_device_with_a_code_that_is_not_known_counts_by_its_class() {
    let mut world = registered(Config::default());
    let answer = |class: u8| {
        let mut answer = response(ResponseType::Changed);
        answer.header.code = MessageClass::from(class << 5 | 30);
        answer
    };
    let (_, result) = run(&mut world, &Request::execute(REBOOT, ""), answer(2));
    assert_eq!(result, Ok(Content::Done));
    // There is no value to give.
    let (_, result) = run(&mut world, &Request::read(DEVICE), answer(2));
    let reason = Unreadable::Code;
    assert!(
        matches!(&result, Err(RequestError::Unreadable { reason: why, .. }) if *why == reason),
        "{result:?}"
    );
    let (_, result) = run(&mut world, &Request::execute(REBOOT, ""), answer(4));
    assert!(matches!(result, Err(RequestError::Refused { .. })));
}

#[test]
fn a_device_that_cannot_do_it_now_says_when_to_try_again() {
    let unavailable = ResponseType::ServiceUnavailable;
    let longest = u64::from(u32::MAX);
    let mut world = registered(Config::default());
    for (code, max_age, expected) in [
        (unavailable, &[&[30][..]][..], Some(30)),
        (unavailable, &[&[0, 0, 1, 0]], Some(256)),
        (unavailable, &[&[]], Some(0)),
        (unavailable, &[&[0xFF; 4]], Some(longest)),
        // Not there, or longer than it may be.
        (unavailable, &[], Some(60)),
        (unavailable, &[&[1; 5]], Some(60)),
        (unavailable, &[&[0xFF; 300]], Some(60)),
        // Only the first counts.
        (unavailable, &[&[5], &[9]], Some(5)),
        // With other codes it is about caches.
        (ResponseType::NotFound, &[&[30]], None),
        (ResponseType::InternalServerError, &[], None),
    ] {
        let mut answer = response(code);
        for value in max_age {
            answer.add_option(CoapOption::MaxAge, value.to_vec());
        }
        let (_, result) = run(&mut world, &Request::delete(DEVICE), answer);
        let Err(RequestError::Refused { retry_after, .. }) = result else {
            panic!("{result:?}");
        };
        assert_eq!(retry_after, expected.map(seconds), "{code:?} {max_age:?}");
    }
}

#[test]
fn an_answer_that_cannot_be_read_says_why() {
    let mut world = registered(Config::default());
    let mut no_format = response(ResponseType::Content);
    no_format.payload = b"x".to_vec();
    // Without the option it can be read.
    let read = Request::read(MANUFACTURER);
    let (_, result) = run(&mut world, &read, content(0, "x"));
    assert_eq!(result, Ok(Content::Nodes(vec![text(MANUFACTURER, "x")])));
    let mut critical = content(0, "x");
    critical.add_option(CoapOption::Oscore, vec![]);

    let battery = Path::Resource(3, 0, 9);
    let wrong_type = content(110, r#"[{"n":"/3/0/9","vs":"x"}]"#);
    let malformed = Unreadable::Data(DecodeError::Malformed);
    let links = Unreadable::Links(ParseLinksError::Format);
    let read_all = Request::read(DEVICE);
    let discover = Request::discover(DEVICE);
    let execute = Request::execute(REBOOT, "");
    let changed = response(ResponseType::Changed);
    let no_content = response(ResponseType::Content);
    for (request, answer, expected) in [
        (&read_all, content(110, "x"), malformed),
        (
            &read_all,
            wrong_type,
            Unreadable::Data(DecodeError::Value(battery)),
        ),
        (
            &read_all,
            content(1543, "{}"),
            Unreadable::Format(Some(1543)),
        ),
        (&read_all, no_format, Unreadable::Format(None)),
        (&read_all, changed, Unreadable::Code),
        (&discover, content(40, "</3"), links.clone()),
        (&discover, content(40, b"</3/0>;x=\"\xff\""), links),
        (&discover, content(0, "</3>"), Unreadable::Format(Some(0))),
        (&execute, no_content, Unreadable::Code),
        // The last, as it acknowledges nothing (RFC 7252, section 4.2).
        (&read, critical, Unreadable::Option(9)),
    ] {
        let (_, result) = run(&mut world, request, answer.clone());
        let Err(RequestError::Unreadable { reason, .. }) = result else {
            panic!("{result:?}");
        };
        assert_eq!(reason, expected);
    }
}

#[test]
fn a_separate_answer_that_is_not_understood_is_rejected() {
    let (mut server, mut device, id) = registered(Config::default());
    let sent = server.send(&id, &Request::read(MANUFACTURER), START);
    let asked = device.asked(&mut server, START);
    device.transfers.acknowledge(&asked);
    device.exchange(&mut server, START);
    let mut critical = content(0, "x");
    critical.add_option(CoapOption::Unknown(65001), Vec::new());
    device.transfers.respond(&asked, critical).unwrap();
    let received = device.exchange(&mut server, START);
    assert!(matches!(received[..], [Received::Rejected(_)]));
    let (ended, result) = ended(&mut server);
    assert_eq!(Ok(ended), sent);
    let Err(RequestError::Unreadable { reason, .. }) = result else {
        panic!("{result:?}");
    };
    assert_eq!(reason, Unreadable::Option(65001));
}

#[test]
fn the_types_of_values_come_from_the_model() {
    let mut world = registered(Config::default());
    let path = Path::Resource(3300, 0, 5700);
    let read = Request::read(path);
    let (_, result) = run(&mut world, &read, content(0, "21.5"));
    let untyped = Node::new(path, Value::Opaque(b"21.5".to_vec()));
    assert_eq!(result, Ok(Content::Nodes(vec![untyped])));

    world
        .0
        .set_model(|object, resource| match (object, resource) {
            (3300, 5700) => Some(ValueType::Float),
            _ => well_known_type(object, resource),
        });
    let (_, result) = run(&mut world, &read, content(0, "21.5"));
    let typed = Node::new(path, Value::Float(21.5));
    assert_eq!(result, Ok(Content::Nodes(vec![typed])));
    let (_, result) = run(&mut world, &Request::read(MANUFACTURER), content(0, "x"));
    assert_eq!(result, Ok(Content::Nodes(vec![text(MANUFACTURER, "x")])));
}

/// LwM2M Core 1.1, tables E.1-2 to E.8-2.
#[test]
fn the_values_of_each_object_of_the_specification_have_their_types() {
    let cases: [(u16, u16, &str, Value); 14] = [
        (1, 1, "300", Value::Integer(300)),
        (1, 6, "1", Value::Boolean(true)),
        (1, 11, "115", Value::Unsigned(115)),
        (2, 0, "3311", Value::Integer(3311)),
        (2, 3, "65535", Value::Integer(65535)),
        (3, 9, "80", Value::Integer(80)),
        (3, 13, "1800000000", Value::Time(1_800_000_000)),
        (4, 2, "-97", Value::Integer(-97)),
        (4, 8, "7", Value::Integer(7)),
        (5, 5, "9", Value::Integer(9)),
        (6, 0, "-43.5723", Value::Float(-43.5723)),
        (6, 5, "60", Value::Time(60)),
        (7, 2, "3", Value::Integer(3)),
        (7, 8, "0", Value::Integer(0)),
    ];
    let mut world = registered(Config::default());
    for (object, resource, payload, value) in cases {
        let path = Path::Resource(object, 0, resource);
        let (_, result) = run(&mut world, &Request::read(path), content(0, payload));
        assert_eq!(
            result,
            Ok(Content::Nodes(vec![Node::new(path, value)])),
            "{path}"
        );
    }
    // One of the protocols of a device that nobody knows is no error, and the others are there.
    let protocols = Path::Resource(5, 0, 8);
    let json = r#"[{"bn":"/5/0/8/","n":"0","v":1},{"n":"1","v":200}]"#;
    let (_, result) = run(&mut world, &Request::read(protocols), content(110, json));
    let of = |id, number| Node::new(Path::ResourceInstance(5, 0, 8, id), Value::Integer(number));
    assert_eq!(result, Ok(Content::Nodes(vec![of(0, 1), of(1, 200)])));
}

#[test]
fn requests_to_a_device_go_in_order_and_do_not_hold_up_another() {
    let (mut server, mut device, id) = registered(Config::default());
    let mut other = Device::new(2);
    let other_id = other.register(&mut server, "ep=other&lt=600&lwm2m=1.1", OBJECTS);
    events(&mut server);
    let sent: Vec<_> = (0..3)
        .map(|resource| {
            let request = Request::read(Path::Resource(3, 0, resource));
            server.send(&id, &request, START).unwrap()
        })
        .collect();
    let read = Request::read(DEVICE);
    server.send(&other_id, &read, START).unwrap();

    // One for each, though neither has answered.
    let datagrams: Vec<_> = std::iter::from_fn(|| server.poll_transmit(START)).collect();
    assert_eq!(
        datagrams.iter().map(|(to, _)| *to).collect::<Vec<_>>(),
        [1, 2]
    );
    device.transfers.receive(&datagrams[0].1, START);

    let mut asked = device.asked(&mut server, START);
    for (resource, id) in sent.iter().enumerate() {
        assert_eq!(show(&asked), format!("Get /3/0/{resource}"));
        device.transfers.respond(&asked, content(0, "x")).unwrap();
        let next = device.exchange(&mut server, START);
        assert_eq!(ended(&mut server).0, *id);
        if resource < 2 {
            let [lwm2m_core::blockwise::Event::Request(next)] = &next[..] else {
                panic!("not the next request");
            };
            asked = next.clone();
        }
    }
}

#[test]
fn a_request_that_is_acknowledged_makes_way_for_the_next() {
    let (mut server, mut device, id) = registered(Config::default());
    let first = server.send(&id, &Request::read(DEVICE), START).unwrap();
    let second = server.send(&id, &Request::read(OFFSET), START).unwrap();
    let slow = device.asked(&mut server, START);
    device.transfers.acknowledge(&slow);
    let fast = device.asked(&mut server, START);
    device.respond(&mut server, &fast, content(0, "+01:00"), START);
    assert_eq!(ended(&mut server).0, second);
    device.respond(&mut server, &slow, content(110, "[]"), START);
    assert_eq!(ended(&mut server).0, first);
}

/// The message IDs come round after 65536 messages (RFC 7252, section 4.4).
#[test]
fn a_request_may_wait_for_its_answer_until_the_message_ids_come_round() {
    let (mut server, mut device, id) = registered(Config::default());
    let patient = Request::read(MANUFACTURER).with_timeout(seconds(1_000_000));
    let patient = server.send(&id, &patient, START).unwrap();
    let asked = device.asked(&mut server, START);
    device.transfers.acknowledge(&asked);
    device.exchange(&mut server, START);

    let mut ids = 0;
    let mut now = START;
    for count in 0..70_000 {
        now += Duration::from_millis(5);
        let request = server.send(&id, &Request::read(OFFSET), now).unwrap();
        let other = device.asked(&mut server, now);
        assert_ne!(other.header.message_id, asked.header.message_id);
        ids += usize::from(other.header.message_id < 10);
        if count % 1000 == 0 {
            // It ends this request, and not the one that waits.
            let mut reset = Packet::new();
            reset.header.set_type(MessageType::Reset);
            reset.header.code = MessageClass::Empty;
            reset.header.message_id = other.header.message_id;
            server.receive(1, &reset.to_bytes().unwrap(), now);
            assert_eq!(ended(&mut server), (request, Err(RequestError::Rejected)));
            continue;
        }
        device.respond(&mut server, &other, content(0, "+01:00"), now);
        let (of, result) = ended(&mut server);
        assert!(of == request && result.is_ok());
    }
    assert!(ids >= 10, "they did not come round");

    device.respond(&mut server, &asked, content(0, "maker"), now);
    let (of, result) = ended(&mut server);
    assert_eq!(of, patient);
    let expected = Content::Nodes(vec![text(MANUFACTURER, "maker")]);
    assert_eq!(result.unwrap().content, expected);
}

/// Sends requests at once until one waits, which this returns, as there are no more message IDs. None
/// may be used twice in 247 seconds (RFC 7252, section 4.4).
fn use_up_ids(
    server: &mut TestServer,
    device: &mut Device,
    id: &RegistrationId,
    now: Duration,
) -> RequestId {
    for count in 0..=1 << 16 {
        let request = server.send(id, &Request::read(OFFSET), now).unwrap();
        let asked = device.exchange(server, now);
        let [Received::Request(asked)] = &asked[..] else {
            assert_eq!(asked, []);
            assert!(count >= 7 << 13, "{count}");
            return request;
        };
        device.respond(server, asked, content(0, "+01:00"), now);
        assert_eq!(ended(server).0, request);
    }
    panic!("an ID was used twice")
}

#[test]
fn requests_wait_when_the_message_ids_are_used_up() {
    let (mut server, mut device, id) = registered(Config::default());
    let read = Request::read(OFFSET);
    let waiting = use_up_ids(&mut server, &mut device, &id, START);

    // One that has no time for it ends, as others that wait do.
    server.handle_timeout(START + seconds(120));
    assert_eq!(ended(&mut server), (waiting, Err(RequestError::TimedOut)));

    let request = server.send(&id, &read, START + seconds(200)).unwrap();
    assert_eq!(device.exchange(&mut server, START + seconds(200)), []);
    let at = server.poll_timeout().unwrap();
    assert!(
        at >= START + seconds(247) && at <= START + seconds(249),
        "{at:?}"
    );
    server.handle_timeout(at);
    let asked = device.asked(&mut server, at);
    device.respond(&mut server, &asked, content(0, "+01:00"), at);
    assert_eq!(ended(&mut server).0, request);
}

#[test]
fn a_request_after_a_burst_and_a_long_silence_is_sent_at_once() {
    let (mut server, mut device, id) = registered(Config::default());
    let waiting = use_up_ids(&mut server, &mut device, &id, START);
    server.cancel(waiting);
    let now = START + seconds(250);
    server.send(&id, &Request::read(OFFSET), now).unwrap();
    device.asked(&mut server, now);
}

#[test]
fn composite_reads_of_a_device_go_one_at_a_time() {
    for is_cancelled in [false, true] {
        let (mut server, mut device, id) = registered(Config::default());
        let read = |path| Request::read_composite([path]).with_format(DataFormat::SenmlJson);
        let first = server.send(&id, &read(MANUFACTURER), START).unwrap();
        server.send(&id, &read(OFFSET), START).unwrap();
        server.send(&id, &Request::read(DEVICE), START).unwrap();

        // The device has the first, which makes way for others, but not for these.
        let asked = device.asked(&mut server, START);
        assert_eq!(asked.payload, br#"[{"n":"/3/0/0"}]"#);
        device.transfers.acknowledge(&asked);
        assert!(device.exchange(&mut server, START).is_empty());
        if is_cancelled {
            server.cancel(first);
        } else {
            // In several blocks.
            let long = format!(r#"[{{"n":"/3/0/0","vs":"{}"}}]"#, "x".repeat(3000));
            device
                .transfers
                .respond(&asked, content(110, long))
                .unwrap();
        }
        let next = device.asked(&mut server, START);
        assert_eq!(next.payload, br#"[{"n":"/3/0/14"}]"#);
        let answered = events(&mut server);
        if !is_cancelled {
            let expected = Content::Nodes(vec![text(MANUFACTURER, &"x".repeat(3000))]);
            assert!(
                matches!(&answered[..], [Event::Answered { id, result: Ok(answer), .. }]
                    if *id == first && answer.content == expected)
            );
        }
        device.transfers.acknowledge(&next);
        assert_eq!(show(&device.asked(&mut server, START)), "Get /3/0");
    }
}

#[test]
fn a_request_with_no_answer_ends_in_the_time_it_was_given() {
    for acknowledged in [false, true] {
        let (mut server, mut device, id) = registered(Config::default());
        let request = Request::read(DEVICE).with_timeout(seconds(10));
        let sent = server.send(&id, &request, START).unwrap();
        let asked = device.asked(&mut server, START);
        if acknowledged {
            device.transfers.acknowledge(&asked);
            device.exchange(&mut server, START);
        }
        let end = START + seconds(10);
        while let Some(at) = server.poll_timeout().filter(|at| *at < end) {
            server.handle_timeout(at);
        }
        assert_eq!(server.poll_event(), None);
        assert_eq!(server.poll_timeout(), Some(end));
        server.handle_timeout(end);
        assert_eq!(ended(&mut server), (sent, Err(RequestError::TimedOut)));

        // The answer comes too late.
        device.respond(&mut server, &asked, content(110, "[]"), end);
        assert_eq!(server.poll_event(), None);
        // Nothing of it is left but the registration.
        let expires_at = server.by_id(&id).unwrap().expires_at;
        assert_eq!(server.poll_timeout(), expires_at);
    }
}

#[test]
fn requests_to_a_device_that_is_gone_all_end() {
    let (mut server, _, id) = registered(Config::default());
    let sent: Vec<_> = (0..5)
        .map(|_| server.send(&id, &Request::read(DEVICE), START).unwrap())
        .collect();
    let end = START + Config::default().request_timeout;
    while let Some(at) = server.poll_timeout().filter(|at| *at <= end) {
        while server.poll_transmit(at).is_some() {}
        server.handle_timeout(at);
    }
    let expected: Vec<_> = sent
        .iter()
        .map(|id| (*id, RequestError::TimedOut))
        .collect();
    assert_eq!(errors(&events(&mut server)), expected);
}

#[test]
fn a_device_that_acknowledges_and_does_not_respond_gets_a_byte_a_second() {
    // RFC 7252, section 4.7, for one that registers again every few minutes.
    for query in [V1_1, "ep=dev&lt=600&lwm2m=1.1&Q"] {
        for size in [1, 200, 900] {
            let (mut server, mut device, mut id) =
                registered_with(Config::default(), query, OBJECTS);
            let (hour, mut bytes) = (3600, 0);
            for second in 0..hour {
                let now = START + seconds(second);
                server.handle_timeout(now);
                events(&mut server);
                if second % 300 == 299 {
                    // It has restarted.
                    let ids = u32::try_from(second).unwrap();
                    device.transfers = Transfers::new(Params::default(), ids);
                    device.send(RequestType::Post, &format!("/rd?{query}"), OBJECTS);
                    let up = device.transfers.poll_transmit(now).unwrap();
                    server.receive(device.address, &up, now);
                    id = server.by_endpoint("dev").unwrap().id;
                }
                let value = text(MANUFACTURER, &"a".repeat(size));
                let write = Request::write(MANUFACTURER, vec![value]);
                // It is refused when enough of them wait.
                let _ = server.send(&id, &write, now);
                while let Some((_, datagram)) = server.poll_transmit(now) {
                    let packet = Packet::from_bytes(&datagram).unwrap();
                    if matches!(packet.header.code, MessageClass::Request(_)) {
                        bytes += datagram.len();
                        let [high, low] = packet.header.message_id.to_be_bytes();
                        server.receive(device.address, &[0x60, 0, high, low], now);
                    }
                }
            }
            let limit = usize::try_from(hour).unwrap() + 247 + size + 50;
            assert!(bytes <= limit, "{query}, {size}: {bytes}");
            assert!(bytes > size, "{query}, {size}: {bytes}");
        }
    }
}

#[test]
fn a_device_that_does_not_respond_is_not_taken_for_another_after_its_registration() {
    // RFC 7252, section 4.7.
    let query = "ep=dev&lt=60&lwm2m=1.1";
    let (mut server, mut device, id) = registered_with(Config::default(), query, OBJECTS);
    let large = Request::write(MANUFACTURER, vec![text(MANUFACTURER, &"a".repeat(900))]);
    server.send(&id, &large, START).unwrap();
    let asked = device.asked(&mut server, START);
    device.transfers.acknowledge(&asked);
    device.exchange(&mut server, START);
    // The address had nothing to do for longer than a message ID counts.
    let later = START + seconds(500);
    while let Some(at) = server.poll_timeout().filter(|at| *at <= later) {
        server.handle_timeout(at);
    }
    assert_eq!(server.by_id(&id), None);
    device.ask(
        &mut server,
        RequestType::Post,
        &format!("/rd?{query}"),
        OBJECTS,
        later,
    );
    let id = server.by_endpoint("dev").unwrap().id;
    server.send(&id, &Request::read(DEVICE), later).unwrap();
    assert_eq!(server.poll_transmit(later), None);
    // And then it is forgotten.
    while let Some(at) = server.poll_timeout() {
        server.handle_timeout(at);
    }
}

#[test]
fn a_request_ends_when_the_registration_does() {
    type End = fn(&mut TestServer, &mut Device, &RegistrationId);
    let ends: [End; 4] = [
        |server, device, id| {
            let uri = format!("/rd/{id}");
            device.ask(server, RequestType::Delete, &uri, "", START);
        },
        |server, _, id| {
            let end = server.by_id(id).unwrap().expires_at.unwrap();
            server.handle_timeout(end);
        },
        |server, _, id| {
            server.remove(id, START);
        },
        // The device starts again somewhere else.
        |server, _, _| {
            Device::new(2).register(server, V1_1, OBJECTS);
        },
    ];
    for end in ends {
        let (mut server, mut device, id) = registered(Config::default());
        let request = Request::read(DEVICE).with_timeout(seconds(10_000));
        let first = server.send(&id, &request, START).unwrap();
        let second = server.send(&id, &request, START).unwrap();
        let asked = device.asked(&mut server, START);
        device.transfers.acknowledge(&asked);
        device.exchange(&mut server, START);
        end(&mut server, &mut device, &id);
        let expected = [first, second].map(|id| (id, RequestError::NotRegistered));
        assert_eq!(errors(&events(&mut server)), expected);
    }
}

#[test]
fn when_a_device_moves_what_waits_goes_to_its_new_address() {
    let (mut server, mut device, id) = registered(Config::default());
    let first = server.send(&id, &Request::read(DEVICE), START).unwrap();
    let second = server.send(&id, &Request::read(OFFSET), START).unwrap();
    let old = device.asked(&mut server, START);

    let mut moved = Device::new(2);
    moved.send(RequestType::Post, &format!("/rd/{id}"), "");
    let received = moved.exchange(&mut server, START);
    let [_, lwm2m_core::blockwise::Event::Request(asked)] = &received[..] else {
        panic!("{received:?}");
    };
    assert_eq!(show(asked), "Get /3/0/14");
    let ends = errors(&events(&mut server));
    assert_eq!(ends, [(first, RequestError::Moved)]);
    device.respond(&mut server, &old, content(110, "[]"), START);
    assert_eq!(server.poll_event(), None);
    moved.respond(&mut server, asked, content(0, "x"), START);
    let (id, result) = ended(&mut server);
    assert_eq!(id, second);
    assert!(result.is_ok());
}

#[test]
fn an_answer_from_another_address_does_not_count() {
    let (mut server, mut device, id) = registered(Config::default());
    // Another device, so that its address is known.
    let mut other = Device::new(2);
    other.register(&mut server, "ep=other&lt=600&lwm2m=1.1", OBJECTS);
    events(&mut server);
    let sent = server.send(&id, &Request::read(DEVICE), START).unwrap();
    let asked = device.asked(&mut server, START);

    let mut forged = content(110, "[]");
    forged.set_token(asked.get_token().to_vec());
    forged.header.message_id = asked.header.message_id;
    for kind in [0x40, 0x50, 0x60] {
        let mut datagram = forged.to_bytes().unwrap();
        datagram[0] = kind | asked.get_token().len() as u8;
        server.receive(2, &datagram, START);
        server.receive(3, &datagram, START);
    }
    // A Reset, and an answer from the right address with another token.
    let [high, low] = asked.header.message_id.to_be_bytes();
    server.receive(2, &[0x70, 0, high, low], START);
    forged.set_token(vec![1; 8]);
    server.receive(1, &forged.to_bytes().unwrap(), START);
    assert_eq!(server.poll_event(), None);

    device.respond(&mut server, &asked, content(110, "[]"), START);
    assert_eq!(ended(&mut server).0, sent);
}

#[test]
fn a_device_whose_address_another_has_is_not_sent_requests() {
    let (mut server, _, id) = registered(Config::default());
    let read = Request::read(DEVICE);
    let sent = server.send(&id, &read, START).unwrap();
    let mut other = Device::new(1);
    // Not the message IDs the server remembers.
    other.transfers = lwm2m_core::blockwise::Transfers::new(Default::default(), 0x7000_0000);
    let other_id = other.register(&mut server, "ep=other&lt=600&lwm2m=1.1", OBJECTS);
    let ends = errors(&events(&mut server));
    assert_eq!(ends, [(sent, RequestError::AddressTaken)]);
    let result = server.send(&id, &read, START);
    assert_eq!(result, Err(RequestError::AddressTaken));
    server.send(&other_id, &read, START).unwrap();

    // Until the other is heard elsewhere.
    let uri = format!("/rd/{other_id}");
    let mut moved = Device::new(2);
    moved.ask(&mut server, RequestType::Post, &uri, "", START);
    server.send(&id, &read, START).unwrap();
}

#[test]
fn a_device_is_not_sent_requests_while_another_may_still_have_its_address() {
    type End = fn(&mut TestServer, &RegistrationId) -> Duration;
    let ends: [End; 3] = [
        // Whose answer is lost.
        |server, other| {
            let mut leaving = Device::new(1);
            leaving.transfers =
                lwm2m_core::blockwise::Transfers::new(Default::default(), 0x5000_0000);
            leaving.send(RequestType::Delete, &format!("/rd/{other}"), "");
            let datagram = leaving.transfers.poll_transmit(START).unwrap();
            server.receive(1, &datagram, START);
            assert!(server.poll_transmit(START).is_some());
            assert_eq!(server.by_id(other), None);
            START
        },
        |server, other| {
            server.remove(other, START).unwrap();
            START
        },
        |server, other| {
            let end = server.by_id(other).unwrap().expires_at.unwrap();
            server.handle_timeout(end);
            assert_eq!(server.by_id(other), None);
            end
        },
    ];
    for end in ends {
        let (mut server, mut device, id) = registered(Config::default());
        let mut other = Device::new(1);
        // Not the message IDs the server remembers.
        other.transfers = lwm2m_core::blockwise::Transfers::new(Default::default(), 0x7000_0000);
        let other_id = other.register(&mut server, "ep=other&lt=60&lwm2m=1.1", OBJECTS);
        let now = end(&mut server, &other_id);

        // The other was not told, and would do what this one is asked.
        let reboot = Request::execute(REBOOT, "");
        let result = server.send(&id, &reboot, now);
        assert_eq!(result, Err(RequestError::AddressTaken));
        assert_eq!(server.by_address(&1), None);
        assert!(other.exchange(&mut server, now).is_empty());

        // A third that comes and leaves changes nothing.
        let mut third = Device::new(1);
        third.transfers = lwm2m_core::blockwise::Transfers::new(Default::default(), 0x6000_0000);
        let third_id = third.register(&mut server, "ep=third&lt=0&lwm2m=1.1", OBJECTS);
        let uri = format!("/rd/{third_id}");
        third.ask(&mut server, RequestType::Delete, &uri, "", now);
        let result = server.send(&id, &reboot, now);
        assert_eq!(result, Err(RequestError::AddressTaken));

        device.ask(
            &mut server,
            RequestType::Post,
            &format!("/rd/{id}"),
            "",
            now,
        );
        server.send(&id, &reboot, now).unwrap();
        assert_eq!(show(&device.asked(&mut server, now)), "Post /3/0/4");
    }
}

#[test]
fn a_client_that_leaves_from_the_address_of_another_ends_the_requests_to_it() {
    let (mut server, _, id) = registered(Config::default());
    let mut other = Device::new(2);
    let other_id = other.register(&mut server, "ep=other&lt=600&lwm2m=1.1", OBJECTS);
    events(&mut server);
    let read = Request::read(DEVICE);
    let sent = server.send(&id, &read, START).unwrap();
    while server.poll_transmit(START).is_some() {}

    // The other has got the address of the first since it registered.
    let mut leaving = Device::new(1);
    leaving.transfers = lwm2m_core::blockwise::Transfers::new(Default::default(), 0x7000_0000);
    let uri = format!("/rd/{other_id}");
    leaving.ask(&mut server, RequestType::Delete, &uri, "", START);
    let ends = errors(&events(&mut server));
    assert_eq!(ends, [(sent, RequestError::AddressTaken)]);
    let result = server.send(&id, &read, START);
    assert_eq!(result, Err(RequestError::AddressTaken));
}

#[test]
fn a_client_that_is_not_registered_any_more_holds_back_the_others_at_its_address() {
    for method in [RequestType::Post, RequestType::Delete] {
        let (mut server, mut device, id) = registered(Config::default());
        let other = Device::new(2).register(&mut server, "ep=other&lt=600&lwm2m=1.1", OBJECTS);
        server.remove(&other, START);
        // It may not get the answer, and do what the device is asked.
        let uri = format!("/rd/{other}");
        let answer = device.ask(&mut server, method, &uri, "", START);
        assert_eq!(answer.header.get_code(), "4.04");
        let read = Request::read(DEVICE);
        let result = server.send(&id, &read, START);
        assert_eq!(result, Err(RequestError::AddressTaken));
        let uri = format!("/rd/{id}");
        device.ask(&mut server, RequestType::Post, &uri, "", START);
        server.send(&id, &read, START).unwrap();
    }
}

#[test]
fn a_device_has_a_limited_number_of_requests() {
    let mut config = Config::default();
    config.max_requests = 2;
    let (mut server, _, id) = registered(config);
    let read = Request::read(DEVICE);
    let first = server.send(&id, &read, START).unwrap();
    server.send(&id, &read, START).unwrap();
    let result = server.send(&id, &read, START);
    assert_eq!(result, Err(RequestError::TooManyRequests));
    server.cancel(first);
    server.send(&id, &read, START).unwrap();
}

#[test]
fn a_request_that_is_cancelled_is_forgotten() {
    let (mut server, mut device, id) = registered(Config::default());
    let first = server.send(&id, &Request::read(DEVICE), START).unwrap();
    let second = server
        .send(&id, &Request::read(MANUFACTURER), START)
        .unwrap();
    let third = server.send(&id, &Request::read(OFFSET), START).unwrap();
    let asked = device.asked(&mut server, START);
    server.cancel(second);
    server.cancel(first);
    // The one that waited for it goes out once the device has the first (RFC 7252, section 4.7).
    assert_eq!(server.poll_transmit(START), None);
    let answer = content(110, "[]");
    device.transfers.respond(&asked, answer).unwrap();
    let next = device.asked(&mut server, START);
    assert_eq!(show(&next), "Get /3/0/14");
    assert_eq!(server.poll_event(), None);
    device.respond(&mut server, &next, content(0, "x"), START);
    assert_eq!(ended(&mut server).0, third);
    server.cancel(third);
}

#[test]
fn large_values_are_read_and_written_in_blocks() {
    let mut world = registered(Config::default());
    let path = Path::Resource(5, 0, 0);
    let body: Vec<u8> = (0..5000).map(|i| (i % 251) as u8).collect();
    let nodes = vec![Node::new(path, Value::Opaque(body.clone()))];
    let (_, result) = run(&mut world, &Request::read(path), content(42, body.clone()));
    assert_eq!(result, Ok(Content::Nodes(nodes.clone())));

    // Both are sent whole, though to one resource only one can go at a time.
    let (server, device, id) = &mut world;
    let write = Request::write(path, nodes);
    let sent = [(); 2].map(|()| server.send(id, &write, START).unwrap());
    let first = device.asked(server, START);
    assert_eq!(first.payload, body);
    device.transfers.acknowledge(&first);
    device.exchange(server, START);
    device
        .transfers
        .respond(&first, response(ResponseType::Changed))
        .unwrap();
    let second = device.asked(server, START);
    assert_eq!(second.payload, body);
    device.respond(server, &second, response(ResponseType::Changed), START);
    let ends: Vec<_> = events(server)
        .into_iter()
        .map(|event| match event {
            Event::Answered {
                id, result: Ok(_), ..
            } => id,
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(ends, sent);
}

#[test]
fn an_answer_that_is_too_large_is_given_up() {
    let mut config = Config::default();
    config.transfers.max_response_body = 4000;
    let mut world = registered(config);
    let request = Request::read(Path::Resource(5, 0, 0));
    let (_, result) = run(&mut world, &request, content(42, vec![0; 5000]));
    assert_eq!(result, Err(RequestError::Transfer(Failure::TooLarge)));
}

#[test]
fn a_reset_ends_a_request() {
    let (mut server, _, id) = registered(Config::default());
    let sent = server.send(&id, &Request::read(DEVICE), START).unwrap();
    let (_, datagram) = server.poll_transmit(START).unwrap();
    server.receive(1, &[0x70, 0, datagram[2], datagram[3]], START);
    assert_eq!(ended(&mut server), (sent, Err(RequestError::Rejected)));
}

#[test]
fn a_timeout_that_never_ends_does_no_harm() {
    let (mut server, _, id) = registered(Config::default());
    let request = Request::read(DEVICE).with_timeout(Duration::MAX);
    server.send(&id, &request, START).unwrap();
    server.handle_timeout(START);
    assert_eq!(server.poll_event(), None);
}

/// How long the requests to a device that is gone take, one that is there again after this time.
#[test]
fn a_request_waits_for_one_that_nobody_acknowledged_and_that_time_does_not_count() {
    let mut early = Config::default();
    early.transfers.exchange.free_slot_early = true;
    for (config, is_early) in [(Config::default(), false), (early, true)] {
        let (mut server, mut device, id) = registered(config);
        let read = |path| Request::read(path);
        let first = server.send(&id, &read(DEVICE), START).unwrap();
        let limited = read(MANUFACTURER).with_timeout(Duration::from_secs(200));
        let limited = server.send(&id, &limited, START).unwrap();
        let second = server.send(&id, &read(OFFSET), START).unwrap();
        let mut all = Vec::new();
        let mut sent_at = None;
        server.poll_transmit(START).unwrap();
        while sent_at.is_none() {
            let now = server.poll_timeout().unwrap();
            // Nothing the device was sent arrived.
            server.handle_timeout(now);
            while let Some(event) = server.poll_event() {
                all.push((now, event));
            }
            while let Some((_, datagram)) = server.poll_transmit(now) {
                let packet = Packet::from_bytes(&datagram).unwrap();
                let is_next = !show(&packet).ends_with("/3/0");
                sent_at = sent_at.or(is_next.then_some((now, datagram)));
            }
        }
        let failed = |id| {
            let of = |(at, event): &(Duration, Event<_>)| match event {
                Event::Answered { id: of, result, .. } if *of == id => {
                    assert_eq!(*result, Err(RequestError::TimedOut));
                    Some(*at - START)
                }
                _ => None,
            };
            all.iter().find_map(of)
        };
        // The first ends as early as ever.
        assert!(failed(first).unwrap() <= Duration::from_secs(93));
        let (at, datagram) = sent_at.unwrap();
        if is_early {
            assert_eq!(at - START, failed(first).unwrap());
            continue;
        }
        assert_eq!(at - START, Duration::from_secs(247));
        assert_eq!(failed(limited), Some(Duration::from_secs(200)));
        assert_eq!(failed(second), None);
        device.transfers.receive(&datagram, at);
        let Some(lwm2m_core::blockwise::Event::Request(asked)) = device.transfers.poll_event()
        else {
            panic!("no request");
        };
        let later = at + Duration::from_secs(1);
        device.respond(&mut server, &asked, content(0, "1"), later);
        assert_eq!(ended(&mut server).0, second);
    }
}

/// Who a peer has proved to be in these tests, where each tenth address is another session of it.
fn identity(address: &Address) -> Option<Vec<u8>> {
    Some(vec![u8::try_from(address % 10).unwrap()])
}

/// What a device gets in an hour, in bytes, that acknowledges each Write and responds to none. It has
/// a new session each minute.
fn bytes_over_sessions(mut server: TestServer) -> usize {
    let mut bytes = 0;
    for second in 0..3600 {
        let now = START + seconds(second);
        server.handle_timeout(now);
        events(&mut server);
        let mut device = Device::new(u16::try_from(second / 60 * 10 + 1).unwrap());
        if second % 60 == 0 {
            device.ask(
                &mut server,
                RequestType::Post,
                &format!("/rd?{V1_1}"),
                OBJECTS,
                now,
            );
            let id = server.by_endpoint("dev").unwrap().id;
            let value = text(MANUFACTURER, &"a".repeat(900));
            let write = Request::write(MANUFACTURER, vec![value]);
            // It is refused when enough of them wait.
            let _ = server.send(&id, &write, now);
        }
        while let Some((to, datagram)) = server.poll_transmit(now) {
            let packet = Packet::from_bytes(&datagram).unwrap();
            if matches!(packet.header.code, MessageClass::Request(_)) {
                bytes += datagram.len();
                let [high, low] = packet.header.message_id.to_be_bytes();
                server.receive(to, &[0x60, 0, high, low], now);
            }
        }
    }
    bytes
}

#[test]
fn a_device_that_does_not_respond_gets_a_byte_a_second_over_all_its_sessions() {
    // RFC 7252, section 4.7. What is outstanding ends with the session (section 9.1.1), but not that.
    let mut server = server_with(Config::default());
    server.set_identity(identity);
    let bytes = bytes_over_sessions(server);
    assert!(bytes > 900 && bytes <= 3600 + 247 + 950, "{bytes}");
    // Without an identity each session is a device of its own.
    let bytes = bytes_over_sessions(server_with(Config::default()));
    assert!(bytes > 50_000, "{bytes}");
}

/// Registers in a session, and has the server send a Write of this size. Gives whether it goes out, and
/// then only acknowledges it.
fn is_sent(server: &mut TestServer, address: Address, size: usize, now: Duration) -> bool {
    let name = format!("dev{}", address % 10);
    let mut device = Device::new(address);
    let uri = format!("/rd?ep={name}&lt=600&lwm2m=1.1");
    device.ask(server, RequestType::Post, &uri, OBJECTS, now);
    let id = server.by_endpoint(&name).unwrap().id;
    let write = Request::write(MANUFACTURER, vec![text(MANUFACTURER, &"a".repeat(size))]);
    server.send(&id, &write, now).unwrap();
    let Some((to, datagram)) = server.poll_transmit(now) else {
        return false;
    };
    assert_eq!(to, address);
    server.receive(to, &[0x60, 0, datagram[2], datagram[3]], now);
    true
}

#[test]
fn a_device_that_does_not_respond_slows_down_no_other_and_is_forgotten_in_time() {
    let mut server = server_with(Config::default());
    server.set_identity(identity);
    assert!(is_sent(&mut server, 1, 900, START));
    assert!(!is_sent(&mut server, 11, 900, START));
    assert!(is_sent(&mut server, 2, 900, START));
    // A response in a new session ends it.
    let mut device = Device::new(21);
    let uri = "/rd?ep=dev1&lt=600&lwm2m=1.1";
    device.ask(&mut server, RequestType::Post, uri, OBJECTS, START);
    let mut answer = response(ResponseType::Content);
    answer.header.set_type(MessageType::NonConfirmable);
    server.receive(21, &answer.to_bytes().unwrap(), START);
    assert!(is_sent(&mut server, 31, 900, START));
    // Nothing is left of any of them in the end.
    let mut last = START;
    while let Some(at) = server.poll_timeout() {
        server.handle_timeout(at);
        events(&mut server);
        last = at;
    }
    assert!(is_sent(&mut server, 41, 900, last));
}

#[test]
fn past_the_limit_the_device_goes_that_would_be_forgotten_first() {
    let mut config = Config::default();
    config.max_registrations = 2;
    let mut server = server_with(config);
    server.set_identity(identity);
    let sent = |server: &mut TestServer, address, size| {
        let sent = is_sent(server, address, size, START);
        let name = format!("dev{}", address % 10);
        let id = server.by_endpoint(&name).unwrap().id;
        server.remove(&id, START);
        sent
    };
    assert!(sent(&mut server, 1, 900));
    assert!(sent(&mut server, 2, 300));
    // However many sessions one has, it counts once.
    for session in 1..9 {
        assert!(!sent(&mut server, session * 10 + 2, 300));
    }
    assert!(sent(&mut server, 3, 400));
    assert!(!sent(&mut server, 101, 1));
    assert!(!sent(&mut server, 103, 1));
    assert!(sent(&mut server, 102, 1));
}

/// LwM2M Core 1.1.1, appendix E.6.
#[test]
fn a_package_uri_has_no_protocol_that_the_device_is_known_not_to_have() {
    const URI: Path = Path::Resource(5, 0, 1);
    const SUPPORT: &str = "/5/0/8";
    let (mut server, mut device, id) = registered(Config::default());
    let write = |uri: &str| Request::write(URI, [text(URI, uri)]);
    let is_sent = |server: &mut TestServer, device: &mut Device, request: &Request| {
        let now = START;
        let id = server.by_endpoint("dev").unwrap().id;
        match server.send(&id, request, now) {
            Ok(_) => {
                let asked = device.asked(server, now);
                device.respond(server, &asked, response(ResponseType::Changed), now);
                events(server);
                true
            }
            Err(error) => {
                assert_eq!(error, RequestError::Protocol);
                assert_eq!(server.poll_transmit(now), None);
                false
            }
        }
    };
    // It has not said anything, or only of one.
    assert!(is_sent(&mut server, &mut device, &write("https://a/b")));
    for (read, answer, https, coap, other) in [
        ("/5/0/8/0", r#"[{"n":"/5/0/8/0","v":0}]"#, true, true, true),
        (SUPPORT, r#"[{"n":"/5/0/8/0","v":0}]"#, false, true, false),
        (
            "/5/0",
            r#"[{"n":"/5/0/8/0","v":2},{"n":"/5/0/8/1","v":3}]"#,
            true,
            false,
            false,
        ),
        // One that is not known is ignored, but is there.
        (SUPPORT, r#"[{"n":"/5/0/8/0","v":9}]"#, false, false, true),
        (SUPPORT, "[]", false, true, false),
        (
            "/3/0 /5/0/8",
            r#"[{"n":"/5/0/8/0","v":3}]"#,
            true,
            false,
            false,
        ),
        // Of a composite read too one instance alone does not say what the others are.
        (
            "/3/0 /5/0/8/0",
            r#"[{"n":"/5/0/8/0","v":0}]"#,
            true,
            false,
            false,
        ),
        ("/3/0 /5", r#"[{"n":"/5/0/3","v":0}]"#, false, true, false),
        // An object without the instance says nothing of it.
        (SUPPORT, r#"[{"n":"/5/0/8/0","v":3}]"#, true, false, false),
        ("/5", "[]", true, false, false),
        // CoAP "is the default setting", also when the device does not have the resource.
        ("/5/0", r#"[{"n":"/5/0/3","v":0}]"#, false, true, false),
        (SUPPORT, r#"[{"n":"/5/0/8/0","v":3}]"#, true, false, false),
        ("/5/0", "4.04", true, false, false),
        (SUPPORT, "4.04", false, true, false),
    ] {
        let paths: Vec<Path> = read.split(' ').map(|path| path.parse().unwrap()).collect();
        let read = match paths[..] {
            [path] => Request::read(path),
            _ => Request::read_composite(paths),
        };
        server.send(&id, &read, START).unwrap();
        let asked = device.asked(&mut server, START);
        let response = match answer {
            "4.04" => response(ResponseType::NotFound),
            _ => content(110, answer),
        };
        device.respond(&mut server, &asked, response, START);
        events(&mut server);
        for (uri, expected) in [
            ("HTTPS://a/b", https),
            ("coap://a/b", coap),
            ("ftp://a/b", other),
            // The device is to say what is wrong with it, or to forget what it has.
            ("nonsense", true),
            ("", true),
        ] {
            let sent = is_sent(&mut server, &mut device, &write(uri));
            assert_eq!(sent, expected, "{answer} {uri}");
            let composite = Request::write_composite([text(URI, uri)]);
            let sent = is_sent(&mut server, &mut device, &composite);
            assert_eq!(sent, expected, "{answer} {uri}");
        }
    }
    // It may have another firmware now.
    device.register(&mut server, V1_1, OBJECTS);
    events(&mut server);
    assert!(is_sent(&mut server, &mut device, &write("https://a/b")));
}
