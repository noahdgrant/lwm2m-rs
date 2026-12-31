//! The JSON of LwM2M 1.0, with Leshan on the other side.

use std::sync::atomic::{AtomicI64, Ordering};

use lwm2m_client::{
    Event as ClientEvent,
    objects::{AccessControl, Device, Server as ServerObject, ServerInstance},
};
use lwm2m_core::{
    data::{DataFormat, Node, Value, ValueType},
    path::Path,
    registration::{ProtocolVersion, Register},
};
use lwm2m_interop::{LeshanClient, LeshanServer, Network, soon};
use lwm2m_server::{AnyNameFromAnywhere, Config, Content, Event, Request};
use lwm2m_tokio::{Client, Server, UdpConnector, UdpServer};
use serde_json::{Value as Json, json};

const NAME: &str = "my-device";

/// The "LwM2M v1.1 Test Object" of the OMA registry, which has a resource of each type. Those with
/// instances have the ID of the one without, and 1000 more.
const TEST_OBJECT: u16 = 3442;
/// Executed: the values are empty or 0.
const CLEAR: Path = Path::Resource(TEST_OBJECT, 0, 2);

fn values() -> [(u16, Value); 9] {
    [
        (110, Value::String("h\u{e9}llo, \"w\" \\".into())),
        (120, Value::Integer(-1_234_567_890_123)),
        // Only an unsigned integer can be so large.
        (125, Value::Unsigned((1 << 63) + 12_345)),
        (130, Value::Float(-1.5e-7)),
        (140, Value::Boolean(true)),
        (150, Value::Opaque(vec![0, 255, 7])),
        (160, Value::Time(1_476_186_613)),
        (170, Value::ObjectLink(1, 0)),
        (180, Value::CoreLink("</3/0/1>,</3/0>".into())),
    ]
}

fn value_type(object: u16, resource: u16) -> Option<ValueType> {
    let single = resource.checked_sub(1000).unwrap_or(resource);
    let mut values = values().into_iter();
    let (_, value) = values.find(|(id, _)| object == TEST_OBJECT && *id == single)?;
    value.value_type()
}

/// Every value, and each in two instances of a resource too.
fn nodes(instance: u16) -> Vec<Node> {
    let single = values().map(|(id, value)| {
        let path = Path::Resource(TEST_OBJECT, instance, id);
        Node::new(path, value)
    });
    let multiple = values().into_iter().flat_map(|(id, value)| {
        [1, 300].map(|of| {
            let path = Path::ResourceInstance(TEST_OBJECT, instance, id + 1000, of);
            Node::new(path, value.clone())
        })
    });
    single.into_iter().chain(multiple).collect()
}

async fn ask(server: &Server, request: Request) -> Content {
    let what = format!("the answer to {request:?}");
    let answer = soon(
        &what,
        server.send(NAME, request.with_format(DataFormat::Json)),
    )
    .await;
    let answer = answer.unwrap_or_else(|error| panic!("{what}: {error}"));
    if let Content::Nodes(_) = answer.content {
        assert_eq!(answer.format, Some(DataFormat::Json));
    }
    answer.content
}

/// Reads values, which Leshan has in no particular order.
async fn read(server: &Server, path: Path) -> Vec<Node> {
    match ask(server, Request::read(path)).await {
        Content::Nodes(mut nodes) => {
            nodes.sort_by_key(|node| node.path);
            nodes
        }
        other => panic!("{other:?}"),
    }
}

/// Leshan's client only registers as one of LwM2M 1.1, and has this format all the same.
#[tokio::test]
async fn leshan_takes_and_gives_the_json_of_1_0() {
    let network = Network::new();
    let transport = UdpServer::bind("127.0.0.1:5683").await.unwrap();
    let (server, driver) = Server::with_access(transport, Config::default(), AnyNameFromAnywhere);
    let mut events = server.events().unwrap();
    tokio::spawn(driver.with_model(value_type).run());
    let _leshan = LeshanClient::start(&network, "coap://127.0.0.1:5683", NAME, &[]);
    let event = soon("Leshan to register", events.recv()).await.unwrap();
    assert!(matches!(event, Event::Registered { .. }), "{event:?}");

    // Some values are those that Leshan starts with.
    ask(&server, Request::execute(CLEAR, "")).await;
    for (id, value) in values() {
        let path = Path::Resource(TEST_OBJECT, 0, id);
        let node = Node::new(path, value);
        assert_ne!(read(&server, path).await, std::slice::from_ref(&node));
        ask(&server, Request::write(path, [node.clone()])).await;
        assert_eq!(read(&server, path).await, [node]);
    }

    let instance = Path::Instance(TEST_OBJECT, 0);
    ask(&server, Request::write(instance, nodes(0))).await;
    assert_eq!(read(&server, instance).await, nodes(0));
    assert_eq!(read(&server, Path::Object(TEST_OBJECT)).await, nodes(0));

    let one = Path::ResourceInstance(TEST_OBJECT, 0, 1110, 300);
    let changed = [Node::new(one, Value::String("changed".into()))];
    ask(&server, Request::write(one, changed.clone())).await;
    assert_eq!(read(&server, one).await, changed);

    ask(&server, Request::create(TEST_OBJECT, nodes(5))).await;
    let created = Path::Instance(TEST_OBJECT, 5);
    assert_eq!(read(&server, created).await, nodes(5));
}

static CLOCK: AtomicI64 = AtomicI64::new(0);

#[tokio::test]
async fn our_client_of_1_0_takes_and_gives_what_leshan_asks_for() {
    let network = Network::new();
    let mut leshan = LeshanServer::start(&network).await;
    let mut parameters = Register::new(NAME, 300);
    parameters.version = ProtocolVersion::V1_0;
    let mut device = Device::default();
    device.manufacturer = Some("h\u{e9}llo".into());
    device.clock = Some(|| CLOCK.load(Ordering::Relaxed));
    device.set_clock = Some(|time| {
        CLOCK.store(time, Ordering::Relaxed);
        Ok(())
    });
    let objects = (ServerObject::new(1, 300), device, AccessControl::default());
    let connector = UdpConnector::new("127.0.0.1:5683").unwrap();
    let (client, driver) = Client::new(connector, parameters, objects).unwrap();
    let mut events = client.events().unwrap();
    tokio::spawn(driver.run());
    client.register().await.unwrap();
    match soon("our client to register", events.recv()).await {
        Ok(lwm2m_tokio::ClientEvent::Client(ClientEvent::Registered)) => {}
        other => panic!("{other:?}"),
    }
    let registration = leshan.event("REGISTRATION", NAME).await;
    let root = &registration["objectLinks"][0];
    assert_eq!(root["attributes"]["ct"], "11543");

    let ask = async |method: &str, path: &str, query: &str, body: Option<&Json>| {
        let path = format!("/api/clients/{NAME}{path}?{query}");
        let (status, answer) = leshan.request(method, &path, body).await;
        assert_eq!(status, 200, "{method} {path}: {answer}");
        answer
    };
    let single = |id: u16, kind: &str, value: Json| json!({"id": id, "kind": "singleResource", "type": kind, "value": value});
    // The first leaves it to Leshan for what is written, and to our client for what is read.
    for (format, lifetime) in [("", 400), ("format=JSON", 500), ("format=TLV", 600)] {
        let resources = [
            single(1, "INTEGER", json!(lifetime.to_string())),
            single(6, "BOOLEAN", json!(true)),
        ];
        let update = json!({"id": 0, "kind": "instance", "resources": resources});
        let query = format!("{format}&replace=false");
        let written = ask("PUT", "/1/0", &query, Some(&update)).await;
        assert_eq!(written["status"], "CHANGED(204)", "{format}");
        let account = client.with_objects(|(server, ..)| server.accounts[&0].clone());
        let mut expected = ServerInstance::new(1, lifetime);
        expected.store_notifications = true;
        expected.binding = Some("U".into());
        assert_eq!(account.await.unwrap(), expected, "{format}");

        let read = ask("GET", "/1/0", format, None).await;
        assert_eq!(read["status"], "CONTENT(205)", "{format}");
        let held = read["content"]["resources"].as_array().unwrap();
        for resource in &resources {
            assert!(held.contains(resource), "{format}: {held:?}");
        }
        let read = ask("GET", "/3/0/0", format, None).await;
        let manufacturer = single(0, "STRING", json!("h\u{e9}llo"));
        assert_eq!(read["content"], manufacturer, "{format}");
    }

    // Without instances there is no value. That is an empty payload, which Leshan reads in TLV, and
    // does not in its JSON.
    let read = ask("GET", "/2", "format=TLV", None).await;
    assert_eq!(read["status"], "CONTENT(205)", "{read}");
    assert_eq!(read["content"]["instances"], json!([]), "{read}");

    // The clock is the application's, which here takes what it is given.
    let time = single(13, "TIME", json!(1_800_000_000_000_i64));
    let written = ask("PUT", "/3/0/13", "", Some(&time)).await;
    assert_eq!(written["status"], "CHANGED(204)", "{written}");
    assert_eq!(CLOCK.load(Ordering::Relaxed), 1_800_000_000);

    // Queue Mode is in the binding.
    assert_eq!(registration["queuemode"], false, "{registration}");
    let binding = single(7, "STRING", json!("UQ"));
    let written = ask("PUT", "/1/0/7", "", Some(&binding)).await;
    assert_eq!(written["status"], "CHANGED(204)", "{written}");
    loop {
        let updated = leshan.event("UPDATED", NAME).await;
        if updated["registration"]["queuemode"] == true {
            break;
        }
    }
}
