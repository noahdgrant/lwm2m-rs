//! What our server asks of Leshan's client.

use lwm2m_core::{
    attributes::{AttributeChanges, Attributes, Change},
    coap::{CoapOption, MessageClass, ResponseType, option_value::OptionValueU16},
    data::{DataFormat, Node, Value},
    discover::Link,
    links::{ObjectId, Version},
    path::Path,
};
use lwm2m_interop::{LeshanClient, Network, soon};
use lwm2m_server::{Answer, Content, Event, Registration, Request, RequestError};
use lwm2m_tokio::{Server, ServerError, UdpPeer};
use tokio::sync::broadcast::Receiver;

use crate::{
    ours::{NAME, next, our_server, registered},
    test_object::{self as test, nodes, resource, short_values, sorted, values},
};

/// `None` leaves it to our server for what is written, and to Leshan for what is read.
const ONE_VALUE: [Option<DataFormat>; 6] = [
    None,
    Some(DataFormat::Text),
    Some(DataFormat::Cbor),
    Some(DataFormat::SenmlJson),
    Some(DataFormat::SenmlCbor),
    Some(DataFormat::Tlv),
];
const MANY_VALUES: [Option<DataFormat>; 4] = [
    None,
    Some(DataFormat::SenmlJson),
    Some(DataFormat::SenmlCbor),
    Some(DataFormat::Tlv),
];

const INSTANCE: Path = Path::Instance(test::ID, 0);

/// Leshan's client, registered with our server.
struct Device {
    server: Server,
    events: Receiver<Event<UdpPeer>>,
    leshan: LeshanClient,
}

impl Device {
    async fn start() -> Self {
        Self::start_with(&[]).await
    }

    /// `args` are more of the demo's options.
    async fn start_with(args: &[&str]) -> Self {
        let network = Network::new();
        let (server, mut events) = our_server("127.0.0.1").await;
        let mut leshan = LeshanClient::start(&network, "coap://127.0.0.1:5683", NAME, args);
        registered(&server, &mut events).await;
        // Leshan sends no Update for what is created before it has read our answer.
        leshan.wait_for_log("Registered with location").await;
        Self {
            server,
            events,
            leshan,
        }
    }

    async fn try_send(&self, request: Request) -> Result<Answer, RequestError> {
        let what = format!("the answer to {request:?}");
        match soon(&what, self.server.send(NAME, request)).await {
            Ok(answer) => Ok(answer),
            Err(ServerError::Request(error)) => Err(error),
            Err(error) => panic!("{error}"),
        }
    }

    async fn send(&self, request: Request, format: Option<DataFormat>) -> Content {
        let what = format!("{request:?} in {format:?}");
        let request = match format {
            Some(format) => request.with_format(format),
            None => request,
        };
        let answer = match self.try_send(request).await {
            Ok(answer) => answer,
            Err(error) => panic!("{what}: {error:?}"),
        };
        if let (Some(format), Content::Nodes(_)) = (format, &answer.content) {
            let answered = answer
                .packet
                .get_first_option_as::<OptionValueU16>(CoapOption::ContentFormat);
            let answered = answered.map(|format| format.expect("a Content-Format").0);
            assert_eq!(answered, Some(format.content_format()), "{what}");
        }
        answer.content
    }

    async fn read(&self, path: Path, format: Option<DataFormat>) -> Vec<Node> {
        match self.send(Request::read(path), format).await {
            Content::Nodes(nodes) => sorted(nodes),
            other => panic!("{other:?}"),
        }
    }

    /// Reads an instance that was created, without what Leshan adds: every optional resource that
    /// the Create left out. Those that start with a value are all in `nodes`, so what it adds
    /// here is empty. A Create must not add any (LwM2M Core 1.1, section 6.3.6).
    async fn created(&self, instance: Path, format: Option<DataFormat>) -> Vec<Node> {
        let mut nodes = self.read(instance, format).await;
        nodes.retain(|node| node.value != Value::Empty);
        nodes
    }

    async fn write(&self, path: Path, nodes: impl Into<Vec<Node>>, format: Option<DataFormat>) {
        let written = self.send(Request::write(path, nodes), format).await;
        assert_eq!(written, Content::Done);
    }

    async fn execute(&self, id: u16, arguments: &str) {
        let executed = Request::execute(resource(id), arguments);
        assert_eq!(self.send(executed, None).await, Content::Done);
    }

    async fn discover(&self, path: Path) -> Vec<Link> {
        match self.send(Request::discover(path), None).await {
            Content::Links(mut links) => {
                links.sort_by_key(|link| link.path);
                links
            }
            other => panic!("{other:?}"),
        }
    }

    /// The code Leshan refuses the request with.
    async fn refusal(&self, request: Request) -> ResponseType {
        match self.try_send(request).await {
            Err(RequestError::Refused {
                code: MessageClass::Response(code),
                ..
            }) => code,
            other => panic!("{other:?}"),
        }
    }

    /// Waits for the Update that says whether there is this instance of the test object.
    async fn instance_listed(&mut self, instance: u16, listed: bool) {
        // Leshan also sends an Update every 53 seconds, so each event alone does not end the wait.
        soon("an Update with the instances", async {
            loop {
                let event = next(&mut self.events).await;
                assert!(matches!(event, Event::Updated(_)), "{event:?}");
                let device = self.server.by_endpoint(NAME).await.unwrap().unwrap();
                if lists(&device, instance) == listed {
                    return;
                }
            }
        })
        .await;
    }
}

fn lists(device: &Registration<UdpPeer>, instance: u16) -> bool {
    let id = ObjectId::Instance(test::ID, instance);
    device.objects.objects.iter().any(|link| link.id == id)
}

#[tokio::test]
async fn leshan_takes_and_gives_a_value_of_each_type_in_each_format() {
    let device = Device::start().await;
    let opaque = (Some(DataFormat::Opaque), test::OPAQUE);
    for (id, value) in values().into_iter().chain(short_values()) {
        let formats = ONE_VALUE.map(|format| (format, id));
        for (format, id) in formats
            .into_iter()
            .chain((id == opaque.1).then_some(opaque))
        {
            device.execute(test::CLEAR, "").await;
            let path = resource(id);
            let node = Node::new(path, value.clone());
            assert_ne!(device.read(path, format).await, std::slice::from_ref(&node));

            device.write(path, [node.clone()], format).await;
            assert_eq!(device.read(path, format).await, [node], "{format:?}");
        }
    }
}

#[tokio::test]
async fn leshan_takes_and_gives_an_instance_in_each_format() {
    let device = Device::start().await;
    let all = nodes(0);
    let string =
        |instance| Path::ResourceInstance(test::ID, 0, test::STRING + test::MULTIPLE, instance);
    let text = |path, text: &str| Node::new(path, Value::String(text.into()));
    let integer = |value| Node::new(resource(test::INTEGER), Value::Integer(value));
    for format in MANY_VALUES {
        device.execute(test::RESET, "").await;
        device.write(INSTANCE, all.clone(), format).await;
        assert_eq!(device.read(INSTANCE, format).await, all, "{format:?}");
        let object = Path::Object(test::ID);
        assert_eq!(device.read(object, format).await, all, "{format:?}");

        // One resource instance, where the other stays.
        let changed = text(string(300), "changed");
        device.write(string(300), [changed.clone()], format).await;
        assert_eq!(
            device.read(string(300), format).await,
            std::slice::from_ref(&changed)
        );

        // Some resources, where the others and the other resource instances stay.
        let update = [integer(42), text(string(9), "new")];
        let updated = Request::update(INSTANCE, update.clone());
        assert_eq!(device.send(updated, format).await, Content::Done);
        let mut expected = all.clone();
        expected.retain(|node| node.path != string(300) && node.path != update[0].path);
        expected.push(changed);
        expected.extend(update);
        let expected = sorted(expected);
        assert_eq!(device.read(INSTANCE, format).await, expected, "{format:?}");

        // A resource in place of all its instances.
        let only = text(string(2), "only");
        let strings = resource(test::STRING + test::MULTIPLE);
        device.write(strings, [only.clone()], format).await;
        assert_eq!(device.read(strings, format).await, [only], "{format:?}");

        // One resource in place of all.
        device.write(INSTANCE, [integer(43)], format).await;
        assert_eq!(device.read(INSTANCE, format).await, [integer(43)]);
    }
}

#[tokio::test]
async fn leshan_takes_and_gives_a_value_of_many_blocks_in_each_format() {
    // It then logs the options of each block it is sent.
    let mut device = Device::start_with(&["-vv"]).await;
    let path = resource(test::OPAQUE);
    let formats = ONE_VALUE.into_iter().chain([Some(DataFormat::Opaque)]);
    for (seed, format) in formats.enumerate() {
        // The largest block is 1024 bytes. No two of these are the same.
        let bytes = (0..5000)
            .map(|index| ((index + seed) % 251) as u8)
            .collect();
        let node = Node::new(path, Value::Opaque(bytes));
        device.write(path, [node.clone()], format).await;
        if let Some(format) = format {
            let block = format!("\"Content-Format\":\"{}\", \"Block1\"", media_type(format));
            device.leshan.wait_for_log(&block).await;
        }
        assert_eq!(device.read(path, format).await, [node], "{format:?}");
    }
}

#[tokio::test]
async fn leshan_reads_and_writes_values_of_several_objects_at_once() {
    let device = Device::start().await;
    let manufacturer = Path::Resource(3, 0, 0);
    let offset = Path::Resource(3, 0, 14);
    let missing = Path::Resource(3, 0, 99);
    let node = |path, text: &str| Node::new(path, Value::String(text.into()));
    let [one, other] =
        [1, 2].map(|id| Path::ResourceInstance(test::ID, 0, test::STRING + test::MULTIPLE, id));
    let read = async |paths: &[Path], format| {
        let request = Request::read_composite(paths);
        match device.send(request, format).await {
            Content::Nodes(nodes) => sorted(nodes),
            other => panic!("{other:?}"),
        }
    };
    for (format, zone) in [
        (None, "+01:00"),
        (Some(DataFormat::SenmlJson), "+02:00"),
        (Some(DataFormat::SenmlCbor), "+03:00"),
    ] {
        device.execute(test::CLEAR, "").await;
        let mut nodes = vec![node(offset, zone), node(one, "one"), node(other, zone)];
        let written = device
            .send(Request::write_composite(nodes.clone()), format)
            .await;
        assert_eq!(written, Content::Done);
        assert_eq!(read(&[offset, one, other], format).await, nodes);

        // The other instances of a resource stay.
        nodes[1] = node(one, "changed");
        let write = Request::write_composite([nodes[1].clone()]);
        assert_eq!(device.send(write, format).await, Content::Done);
        let strings = resource(test::STRING + test::MULTIPLE);
        assert_eq!(read(&[offset, strings], format).await, nodes);

        // What it does not have is left out.
        let found = read(&[missing, offset, Path::Object(9)], format).await;
        assert_eq!(found, [node(offset, zone)]);
        // An instance has more than one value, in many blocks when they are large.
        assert!(read(&[Path::Instance(3, 0)], format).await.len() > 5);
        let large = node(resource(test::STRING), &zone.repeat(1000));
        let write = Request::write_composite([large.clone()]);
        assert_eq!(device.send(write, format).await, Content::Done);
        let both = read(&[offset, large.path], format).await;
        assert_eq!(both, [node(offset, zone), large]);
    }

    // It writes all or none.
    let write = Request::write_composite([node(offset, "Z"), node(manufacturer, "us")]);
    let code = device.refusal(write).await;
    assert_eq!(code, ResponseType::MethodNotAllowed);
    assert_eq!(read(&[offset], None).await, [node(offset, "+03:00")]);
}

/// As Leshan logs it.
fn media_type(format: DataFormat) -> &'static str {
    match format {
        DataFormat::Text => "text/plain",
        DataFormat::Opaque => "application/octet-stream",
        DataFormat::Cbor => "application/cbor",
        DataFormat::SenmlJson => "application/senml+json",
        DataFormat::SenmlCbor => "application/senml+cbor",
        DataFormat::Tlv => "application/vnd.oma.lwm2m+tlv",
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn leshan_creates_and_deletes_instances() {
    let mut device = Device::start().await;
    for (format, instance) in MANY_VALUES.into_iter().zip(5..) {
        let nodes = nodes(instance);
        let create = Request::create(test::ID, nodes.clone());
        let created = device.send(create, format).await;
        // The ID was in the request, so there is no need to say it.
        assert_eq!(created, Content::Created(None));
        let path = Path::Instance(test::ID, instance);
        assert_eq!(device.created(path, format).await, nodes, "{format:?}");
        device.instance_listed(instance, true).await;

        let again = Request::create(test::ID, nodes);
        assert_eq!(device.refusal(again).await, ResponseType::BadRequest);

        let deleted = device.send(Request::delete(path), None).await;
        assert_eq!(deleted, Content::Done);
        let gone = device.refusal(Request::read(path)).await;
        assert_eq!(gone, ResponseType::NotFound);
        device.instance_listed(instance, false).await;
    }

    // Two at once, and one that Leshan numbers.
    let both = [nodes(8), nodes(9)].concat();
    let created = device.send(Request::create(test::ID, both), None).await;
    assert_eq!(created, Content::Created(None));
    for instance in [8, 9] {
        let path = Path::Instance(test::ID, instance);
        assert_eq!(device.created(path, None).await, nodes(instance));
    }
    let request = Request::create_unnumbered(test::ID, nodes(0));
    let Content::Created(Some(instance)) = device.send(request, None).await else {
        panic!("it has an ID");
    };
    assert!(![0, 8, 9].contains(&instance));
    let path = Path::Instance(test::ID, instance);
    assert_eq!(device.created(path, None).await, nodes(instance));
}

#[tokio::test]
async fn leshan_executes_with_arguments() {
    let device = Device::start().await;
    let argument = |digit, value: &str| {
        let path = Path::ResourceInstance(test::ID, 0, test::ARGUMENTS, digit);
        Node::new(path, Value::String(value.into()))
    };
    let arguments = resource(test::ARGUMENTS);
    device
        .execute(test::EXECUTE, "0='https://example.com',1,5='x'")
        .await;
    assert_eq!(
        device.read(arguments, None).await,
        [
            argument(0, "https://example.com"),
            argument(1, ""),
            argument(5, "x")
        ]
    );
    device.execute(test::EXECUTE, "").await;
    let none = Node::new(arguments, Value::Empty);
    assert_eq!(device.read(arguments, None).await, [none]);
}

#[tokio::test]
async fn leshan_keeps_attributes_and_discovers_them() {
    let device = Device::start().await;
    let [object, instance, value] = ["/3303", "/3303/0", "/3303/0/5700"].map(|path| {
        let path: Path = path.parse().unwrap();
        path
    });
    let link = |path, set: &dyn Fn(&mut Attributes)| {
        let mut link = Link::new(path);
        set(&mut link.attributes);
        link
    };

    let mut changes = AttributeChanges::default();
    changes.min_period = Change::Set(5);
    changes.max_period = Change::Set(60);
    let request = Request::write_attributes(object, changes);
    assert_eq!(device.send(request, None).await, Content::Done);
    let mut changes = AttributeChanges::default();
    changes.min_period = Change::Set(6);
    changes.min_evaluation_period = Change::Set(1);
    changes.max_evaluation_period = Change::Set(9);
    let request = Request::write_attributes(instance, changes);
    assert_eq!(device.send(request, None).await, Content::Done);
    let mut changes = AttributeChanges::default();
    changes.greater_than = Change::Set(30.5);
    changes.less_than = Change::Set(-1.5);
    changes.step = Change::Set(0.5);
    let request = Request::write_attributes(value, changes);
    assert_eq!(device.send(request, None).await, Content::Done);

    let mut on_object = link(object, &|set| {
        set.min_period = Some(5);
        set.max_period = Some(60);
    });
    on_object.version = Some(Version(1, 1));
    let on_instance = link(instance, &|set| {
        set.min_period = Some(6);
        set.min_evaluation_period = Some(1);
        set.max_evaluation_period = Some(9);
    });
    let on_value = link(value, &|set| {
        set.greater_than = Some(30.5);
        set.less_than = Some(-1.5);
        set.step = Some(0.5);
    });
    let others = [5601, 5602, 5605, 5701].map(|id| Link::new(Path::Resource(3303, 0, id)));
    let links = |first: &[&Link]| {
        let mut links: Vec<Link> = first.iter().copied().chain(&others).cloned().collect();
        links.sort_by_key(|link| link.path);
        links
    };
    let expected = links(&[&on_object, &on_instance, &on_value]);
    assert_eq!(device.discover(object).await, expected);
    let expected = links(&[&on_instance, &on_value]);
    assert_eq!(device.discover(instance).await, expected);
    // The specification wants the periods from above here too (LwM2M Core 1.1, section 6.3.2).
    // Leshan leaves them out.
    assert_eq!(device.discover(value).await, [on_value]);

    let mut changes = AttributeChanges::default();
    changes.greater_than = Change::Unset;
    changes.step = Change::Set(1.0);
    let request = Request::write_attributes(value, changes);
    assert_eq!(device.send(request, None).await, Content::Done);
    let on_value = link(value, &|set| {
        set.less_than = Some(-1.5);
        set.step = Some(1.0);
    });
    assert_eq!(device.discover(value).await, [on_value]);
}

#[tokio::test]
async fn leshan_discovers_the_instances_of_a_resource() {
    let device = Device::start().await;
    let strings = resource(test::STRING + test::MULTIPLE);
    device.write(INSTANCE, nodes(0), None).await;
    let mut resource = Link::new(strings);
    resource.dimension = Some(2);
    let [one, other] = [1, 300].map(|instance| {
        Link::new(Path::ResourceInstance(
            test::ID,
            0,
            test::STRING + test::MULTIPLE,
            instance,
        ))
    });
    assert_eq!(device.discover(strings).await, [resource, one, other]);
}

#[tokio::test]
async fn leshan_refuses_what_it_does_not_have_or_allow() {
    let device = Device::start().await;
    for path in ["/9", "/3/1", "/3/0/99"] {
        let request = Request::read(path.parse().unwrap());
        assert_eq!(device.refusal(request).await, ResponseType::NotFound);
    }
    let manufacturer = Path::Resource(3, 0, 0);
    let reboot = Path::Resource(3, 0, 4);
    let name = Node::new(manufacturer, Value::String("us".into()));
    for request in [
        Request::write(manufacturer, [name]),
        Request::execute(manufacturer, ""),
        Request::read(reboot),
    ] {
        let code = device.refusal(request).await;
        assert_eq!(code, ResponseType::MethodNotAllowed);
    }
}
