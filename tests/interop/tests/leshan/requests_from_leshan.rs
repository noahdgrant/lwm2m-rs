//! What Leshan's server asks of our client, through its REST API.

use std::time::Duration;

use lwm2m_client::{
    Config, Contents, Event, Values,
    objects::{Device as DeviceObject, Server as ServerObject},
};
use lwm2m_core::{data::Value, path::Path, registration::Register};
use lwm2m_interop::{LeshanServer, Network, soon};
use lwm2m_tokio::{Client, ClientEvent, UdpConnector, default_client_config};
use serde_json::{Value as Json, json};

use crate::{
    ours::NAME,
    test_object::{
        self as test, TestObject, contents, json_resources, json_values, short_json_values,
        short_values, values,
    },
};

/// The first leaves it to Leshan for what is written, and to our client for what is read.
const ONE_VALUE: [&str; 6] = ["", "TEXT", "CBOR", "SENML_JSON", "SENML_CBOR", "TLV"];
const MANY_VALUES: [&str; 4] = ["", "SENML_JSON", "SENML_CBOR", "TLV"];

/// Our client, registered with Leshan's server. Its test object has instance 0, with nothing in
/// it.
struct Device {
    leshan: LeshanServer,
    client: Client<(ServerObject, DeviceObject, TestObject)>,
}

impl Device {
    async fn start() -> Self {
        Self::with(default_client_config()).await
    }

    async fn with(config: Config) -> Self {
        let network = Network::new();
        let mut leshan = LeshanServer::start(&network).await;
        let mut object = TestObject::default();
        object.instances.insert(0, Values::new());
        let objects = (ServerObject::new(1, 300), DeviceObject::default(), object);
        let connector = UdpConnector::new("127.0.0.1:5683").unwrap();
        let parameters = Register::new(NAME, 300);
        let client = Client::with_config(connector, parameters, objects, config);
        let (client, driver) = client.unwrap();
        let mut events = client.events().unwrap();
        tokio::spawn(driver.run());
        client.register().await.unwrap();
        // Our client does not answer requests before it has read Leshan's answer.
        match soon("our client to register", events.recv()).await {
            Ok(ClientEvent::Client(Event::Registered)) => {}
            other => panic!("{other:?}"),
        }
        leshan.event("REGISTRATION", NAME).await;
        Self { leshan, client }
    }

    /// Has Leshan send a request, and returns what our client answered. The query is that of the
    /// REST API.
    async fn ask(&self, method: &str, path: &str, query: &str, body: Option<&Json>) -> Json {
        let path = format!("/api/clients/{NAME}{path}?{query}");
        let (status, answer) = self.leshan.request(method, &path, body).await;
        assert_eq!(status, 200, "{method} {path}: {answer}");
        answer
    }

    async fn status(&self, method: &str, path: &str, query: &str, body: Option<&Json>) -> Json {
        self.ask(method, path, query, body).await["status"].clone()
    }

    async fn read(&self, path: &str, format: &str) -> Json {
        let mut answer = self.ask("GET", path, &in_format(format), None).await;
        assert_eq!(answer["status"], "CONTENT(205)", "{path} in {format:?}");
        answer["content"].take()
    }

    async fn write(&self, path: &str, format: &str, replace: bool, node: &Json) {
        let query = format!("{}&replace={replace}", in_format(format));
        let status = self.status("PUT", path, &query, Some(node)).await;
        assert_eq!(status, "CHANGED(204)", "{path} in {format:?}");
    }

    /// What the instance has, on our side.
    async fn values(&self, instance: u16) -> Option<Values> {
        let get =
            move |objects: &mut (_, _, TestObject)| objects.2.instances.get(&instance).cloned();
        self.client.with_objects(get).await.unwrap()
    }

    async fn set_values(&self, values: Values) {
        let set = |objects: &mut (_, _, TestObject)| objects.2.instances.insert(0, values);
        self.client.with_objects(set).await.unwrap();
    }

    /// Waits for Leshan to be told whether there is this instance of the test object.
    async fn instance_listed(&mut self, instance: u16, listed: bool) {
        soon("an Update with the instances", async {
            loop {
                let event = self.leshan.event("UPDATED", NAME).await;
                let instances = &event["registration"]["availableInstances"][test::ID.to_string()];
                let instances = instances.as_array().expect("it has instances");
                if instances.contains(&json!(instance)) == listed {
                    return;
                }
            }
        })
        .await;
    }
}

fn in_format(format: &str) -> String {
    match format {
        "" => String::new(),
        _ => format!("format={format}"),
    }
}

fn single(id: u16, kind: &str, value: &Json) -> Json {
    json!({"id": id, "kind": "singleResource", "type": kind, "value": value})
}

fn instance(id: u16, resources: &[Json]) -> Json {
    json!({"id": id, "kind": "instance", "resources": resources})
}

/// The instance, whose resources Leshan has in no particular order.
fn sorted(mut instance: Json) -> Json {
    let resources = instance["resources"].as_array_mut().expect("an instance");
    resources.sort_by_key(|resource| resource["id"].as_u64());
    instance
}

#[tokio::test]
async fn our_client_takes_and_gives_a_value_of_each_type_in_each_format() {
    let device = Device::start().await;
    let short = short_values().into_iter().zip(short_json_values());
    let all = values().into_iter().zip(json_values()).chain(short);
    for ((id, value), (_, kind, json)) in all {
        let path = format!("/{}/0/{id}", test::ID);
        let node = single(id, kind, &json);
        let holds = Values::from([(id, Contents::from(value))]);
        let opaque = (id == test::OPAQUE).then_some("OPAQUE");
        for format in ONE_VALUE.into_iter().chain(opaque) {
            device.set_values(holds.clone()).await;
            assert_eq!(device.read(&path, format).await, node, "{format:?}");

            device.set_values(Values::new()).await;
            device.write(&path, format, true, &node).await;
            assert_eq!(device.values(0).await.as_ref(), Some(&holds), "{format:?}");
        }
    }
}

#[tokio::test]
async fn our_client_takes_and_gives_an_instance_in_each_format() {
    let device = Device::start().await;
    let object = format!("/{}", test::ID);
    let path = format!("{object}/0");
    let strings = test::STRING + test::MULTIPLE;
    let all = instance(0, &json_resources());
    let text = |id: u16, text: &str| (id, Value::String(text.into()));
    for format in MANY_VALUES {
        device.set_values(contents()).await;
        assert_eq!(sorted(device.read(&path, format).await), all, "{format:?}");
        let mut read = device.read(&object, format).await;
        let instances = read["instances"].as_array_mut().expect("an object");
        assert_eq!(instances.len(), 1);
        assert_eq!(sorted(instances[0].take()), all, "{format:?}");

        // All resources in place of one that is not among them.
        let other = Contents::from_iter([text(0, "x")]);
        let before = Values::from([(test::ARGUMENTS, other)]);
        device.set_values(before).await;
        device.write(&path, format, true, &all).await;
        let mut expected = contents();
        assert_eq!(
            device.values(0).await.as_ref(),
            Some(&expected),
            "{format:?}"
        );

        // One resource instance, where the other stays.
        let one = format!("{path}/{strings}/300");
        let node =
            json!({"id": 300, "kind": "resourceInstance", "type": "STRING", "value": "changed"});
        device.write(&one, format, true, &node).await;
        assert_eq!(device.read(&one, format).await, node, "{format:?}");
        let (_, first) = &values()[0];
        let changed = [(1, first.clone()), text(300, "changed")];
        expected.insert(strings, Contents::from_iter(changed.clone()));
        assert_eq!(
            device.values(0).await.as_ref(),
            Some(&expected),
            "{format:?}"
        );

        // Some resources, where the others and the other resource instances stay.
        let many = |id: &str, value: &str| {
            let values = json!({id: value});
            json!({"id": strings, "kind": "multiResource", "type": "STRING", "values": values})
        };
        let update = [
            single(test::INTEGER, "INTEGER", &json!("42")),
            many("9", "new"),
        ];
        device
            .write(&path, format, false, &instance(0, &update))
            .await;
        expected.insert(test::INTEGER, Value::Integer(42).into());
        let changed = changed.into_iter().chain([text(9, "new")]);
        expected.insert(strings, changed.collect());
        assert_eq!(
            device.values(0).await.as_ref(),
            Some(&expected),
            "{format:?}"
        );

        // A resource in place of all its instances.
        let resource = format!("{path}/{strings}");
        device
            .write(&resource, format, true, &many("2", "only"))
            .await;
        expected.insert(strings, Contents::from_iter([text(2, "only")]));
        assert_eq!(
            device.values(0).await.as_ref(),
            Some(&expected),
            "{format:?}"
        );
        assert_eq!(device.read(&resource, format).await, many("2", "only"));
    }
}

#[tokio::test]
async fn our_client_takes_and_gives_a_value_of_many_blocks_in_each_format() {
    let device = Device::start().await;
    let path = format!("/{}/0/{}", test::ID, test::OPAQUE);
    for (seed, format) in ONE_VALUE.into_iter().chain(["OPAQUE"]).enumerate() {
        // The largest block is 1024 bytes. No two of these are the same.
        let bytes: Vec<u8> = (0..5000)
            .map(|index| ((index + seed) % 251) as u8)
            .collect();
        let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        let node = single(test::OPAQUE, "OPAQUE", &json!(hex));
        device.write(&path, format, true, &node).await;
        let holds = Values::from([(test::OPAQUE, Value::Opaque(bytes).into())]);
        assert!(device.values(0).await == Some(holds), "{format:?}");
        assert!(device.read(&path, format).await == node, "{format:?}");
    }
}

#[tokio::test]
async fn our_client_creates_and_deletes_instances() {
    let mut device = Device::start().await;
    let object = format!("/{}", test::ID);
    for (format, id) in MANY_VALUES.into_iter().zip(5..) {
        let query = in_format(format);
        let node = instance(id, &json_resources());
        let created = device.status("POST", &object, &query, Some(&node)).await;
        assert_eq!(created, "CREATED(201)", "{format:?}");
        assert_eq!(device.values(id).await, Some(contents()), "{format:?}");
        device.instance_listed(id, true).await;

        let again = device.status("POST", &object, &query, Some(&node)).await;
        assert_eq!(again, "BAD_REQUEST(400)", "{format:?}");

        let path = format!("{object}/{id}");
        assert_eq!(
            device.status("DELETE", &path, "", None).await,
            "DELETED(202)"
        );
        assert_eq!(device.values(id).await, None);
        assert_eq!(
            device.status("GET", &path, "", None).await,
            "NOT_FOUND(404)"
        );
        device.instance_listed(id, false).await;
    }

    // Leshan only leaves the ID to the client in TLV.
    let node = json!({"kind": "instance", "resources": json_resources()});
    let created = device.ask("POST", &object, "format=TLV", Some(&node)).await;
    assert_eq!(created["status"], "CREATED(201)");
    assert_eq!(created["location"], format!("{}/1", test::ID));
    assert_eq!(device.values(1).await, Some(contents()));
}

/// When a later version does, this fails, and the docs that say so have to change.
#[tokio::test]
async fn leshan_does_not_send_the_echo_option_it_is_asked_for() {
    let mut config = default_client_config();
    config.fresh_within = Some(Duration::from_secs(60));
    let device = Device::with(config).await;
    let path = format!("/{}/0/{}", test::ID, test::EXECUTE);
    for _ in 0..2 {
        let status = device.status("POST", &path, "", None).await;
        assert_eq!(status, "UNAUTHORIZED(401)");
    }
    assert_eq!(device.values(0).await, Some(Values::new()));
    let path = format!("/{}/0", test::ID);
    let status = device.status("GET", &path, "", None).await;
    assert_eq!(status, "CONTENT(205)");
}

#[tokio::test]
async fn our_client_executes_with_arguments() {
    let device = Device::start().await;
    let path = format!("/{}/0/{}", test::ID, test::EXECUTE);
    let arguments = json!("0='https://example.com',1,5='x'");
    for (body, expected) in [
        (
            Some(&arguments),
            &[(0, "https://example.com"), (1, ""), (5, "x")][..],
        ),
        (None, &[]),
    ] {
        assert_eq!(device.status("POST", &path, "", body).await, "CHANGED(204)");
        let expected = expected
            .iter()
            .map(|(digit, text)| (*digit, Value::String((*text).into())));
        let expected = Values::from([(test::ARGUMENTS, expected.collect())]);
        assert_eq!(device.values(0).await, Some(expected));
    }
}

#[tokio::test]
async fn our_client_keeps_attributes_and_is_discovered_with_them() {
    let device = Device::start().await;
    let multiple = test::INTEGER + test::MULTIPLE;
    let mut holds = contents();
    holds.retain(|id, _| [test::INTEGER, multiple].contains(id));
    device.set_values(holds).await;
    let object = format!("/{}", test::ID);
    let first = format!("{object}/0");
    let value = format!("{first}/{}", test::INTEGER);
    let many = format!("{first}/{multiple}");
    let set = async |path: &str, attributes| {
        let path = format!("{path}/attributes");
        let status = device.status("PUT", &path, attributes, None).await;
        assert_eq!(status, "CHANGED(204)");
    };
    let discover = async |path: &str| {
        let path = format!("{path}/discover");
        let mut answer = device.ask("GET", &path, "", None).await;
        assert_eq!(answer["status"], "CONTENT(205)");
        answer["objectLinks"].take()
    };
    let link = |path: &str, attributes: Json| json!({"url": path, "attributes": attributes});

    set(&object, "pmin=5&pmax=60").await;
    set(&first, "pmin=6&epmin=1&epmax=9").await;
    set(&value, "gt=30.5&lt=-1.5&st=0.5").await;

    let on_first = json!({"pmin": "6", "epmin": "1", "epmax": "9"});
    let below = [
        link(&first, on_first),
        link(&format!("{first}/{}", test::EXECUTE), json!({})),
        link(&value, json!({"gt": "30.5", "lt": "-1.5", "st": "0.5"})),
        link(&many, json!({"dim": "2"})),
    ];
    let mut all = vec![link(&object, json!({"pmin": "5", "pmax": "60"}))];
    all.extend(below.clone());
    assert_eq!(discover(&object).await, json!(all));
    assert_eq!(discover(&first).await, json!(below));

    // Of one resource it is also what is set above it.
    let above = json!({"pmin": "6", "pmax": "60", "epmin": "1", "epmax": "9"});
    let with = |more: Json| {
        let mut attributes = above.clone();
        let more = more.as_object().expect("attributes").clone();
        attributes.as_object_mut().expect("attributes").extend(more);
        attributes
    };
    let attributes = with(json!({"gt": "30.5", "lt": "-1.5", "st": "0.5"}));
    assert_eq!(discover(&value).await, json!([link(&value, attributes)]));
    assert_eq!(
        discover(&many).await,
        json!([
            link(&many, with(json!({"dim": "2"}))),
            link(&format!("{many}/1"), json!({})),
            link(&format!("{many}/300"), json!({})),
        ])
    );

    set(&value, "gt&st=1").await;
    let mut answer = discover(&value).await;
    let step = answer[0]["attributes"]["st"].take();
    let step: f64 = step.as_str().expect("a step").parse().unwrap();
    assert_eq!(step, 1.0);
    assert_eq!(answer[0]["attributes"].get("gt"), None);
    assert_eq!(answer[0]["attributes"]["lt"], "-1.5");
}

#[tokio::test]
async fn our_client_refuses_what_it_does_not_have_or_allow() {
    let device = Device::start().await;
    device.set_values(contents()).await;
    let resource = |id: u16| format!("/{}/0/{id}", test::ID);
    let binding = single(16, "STRING", &json!("T"));
    for (method, path, query, body, status) in [
        ("GET", "/9", "", None, "NOT_FOUND(404)"),
        ("GET", "/3/1", "", None, "NOT_FOUND(404)"),
        ("GET", "/3/0/99", "", None, "NOT_FOUND(404)"),
        ("GET", "/0", "", None, "UNAUTHORIZED(401)"),
        (
            "GET",
            &resource(test::EXECUTE),
            "",
            None,
            "METHOD_NOT_ALLOWED(405)",
        ),
        (
            "GET",
            &resource(test::STRING),
            "format=OPAQUE",
            None,
            "NOT_ACCEPTABLE(406)",
        ),
        (
            "PUT",
            "/3/0/16",
            "",
            Some(&binding),
            "METHOD_NOT_ALLOWED(405)",
        ),
        (
            "POST",
            &resource(test::STRING),
            "",
            None,
            "METHOD_NOT_ALLOWED(405)",
        ),
        ("DELETE", "/3/0", "", None, "METHOD_NOT_ALLOWED(405)"),
    ] {
        let answer = device.status(method, path, query, body).await;
        assert_eq!(answer, status, "{method} {path}");
    }
}

#[tokio::test]
async fn leshan_reads_and_writes_at_several_paths_in_one_request() {
    let device = Device::start().await;
    let (text, number) = (
        format!("/{}/0/{}", test::ID, test::STRING),
        format!("/{}/0/{}", test::ID, test::INTEGER),
    );
    for (format, value) in [("SENML_JSON", 5), ("SENML_CBOR", 6)] {
        // More than a block, each way.
        let long = "x".repeat(3000);
        let nodes = json!({
            text.as_str(): single(test::STRING, "STRING", &json!(long)),
            number.as_str(): single(test::INTEGER, "INTEGER", &json!(value.to_string())),
            "/3/0/14": single(14, "STRING", &json!("+01:00")),
            "/1/0/1": single(1, "INTEGER", &json!("600")),
        });
        let formats = format!("format={format}&pathformat={format}&nodeformat={format}");
        let status = device.status("PUT", "/composite", &formats, Some(&nodes));
        assert_eq!(status.await, "CHANGED(204)", "{format}");
        let written = device.values(0).await.unwrap();
        assert_eq!(written[&test::INTEGER], Contents::from(i64::from(value)));

        let paths = format!("paths={text},{number},/3/0/14,/1/0/1,/3/0/1&{formats}");
        let answer = device.ask("GET", "/composite", &paths, None).await;
        assert_eq!(answer["status"], "CONTENT(205)", "{answer}");
        let content = &answer["content"];
        assert_eq!(content[&text]["value"], json!(long), "{content}");
        assert_eq!(content[&number]["value"], json!(value.to_string()));
        assert_eq!(content["/3/0/14"]["value"], "+01:00");
        assert_eq!(content["/1/0/1"]["value"], "600");
        // It has none.
        assert_eq!(content["/3/0/1"], Json::Null);

        // The second cannot be written.
        let nodes = json!({
            number.as_str(): single(test::INTEGER, "INTEGER", &json!("99")),
            "/3/0/0": single(0, "STRING", &json!("x")),
        });
        let status = device.status("PUT", "/composite", &formats, Some(&nodes));
        assert_eq!(status.await, "METHOD_NOT_ALLOWED(405)");
        assert_eq!(device.values(0).await.unwrap(), written);
    }
}

/// Without a value the payload is empty, and says its format all the same (LwM2M Transport 1.1,
/// section 6.4.4, and RFC 8428, section 3).
#[tokio::test]
async fn leshan_reads_an_answer_without_a_value() {
    let mut device = Device::start().await;
    let object = format!("/{}", test::ID);
    let text = format!("{object}/0/{}", test::STRING);
    let changed = text.parse::<Path>().unwrap();
    let values = |text: Option<&str>| {
        let text = text.map(|text| (test::STRING, Contents::from(Value::String(text.into()))));
        Values::from_iter(text)
    };
    for format in ["SENML_JSON", "SENML_CBOR"] {
        let nothing = json!({"id": test::ID, "kind": "obj", "instances": []});
        assert_eq!(device.read(&object, format).await, nothing, "{format}");
        let formats = format!("paths={text}&pathformat={format}&nodeformat={format}");
        let answer = device.ask("GET", "/composite", &formats, None).await;
        assert_eq!(answer["status"], "CONTENT(205)", "{format}");
        assert_eq!(answer["content"], json!({}), "{format}");

        for (path, query, nothing) in [
            (object.as_str(), in_format(format), nothing),
            ("/composite", formats, json!({})),
        ] {
            let observe = format!("{path}/observe");
            let status = device.status("POST", &observe, &query, None).await;
            assert_eq!(status, "CONTENT(205)", "{path} in {format}");
            for value in [Some("a"), None, Some("b")] {
                device.set_values(values(value)).await;
                device.client.values_changed(changed).await.unwrap();
                let what = format!("a notification of {path} in {format}");
                let event = soon(&what, device.leshan.event("NOTIFICATION", NAME)).await;
                match value {
                    Some(value) => {
                        let told = event["val"].to_string();
                        assert!(
                            told.contains(&format!("\"value\":\"{value}\"")),
                            "{what}: {event}"
                        );
                    }
                    None => assert_eq!(event["val"], nothing, "{what}: {event}"),
                }
            }
            device.set_values(Values::new()).await;
            let query = query + "&active";
            device.status("DELETE", &observe, &query, None).await;
        }
    }
}
