//! Who asks a device: Leshan's server, through its REST API, or ours. A test case that is written
//! for this runs with either.

use std::collections::BTreeMap;

use lwm2m_core::{
    attributes::{AttributeChanges, Change},
    data::{DataFormat, Node, Value},
    discover::Link,
    links::ObjectId,
    path::Path,
    status::StatusCode,
};
use lwm2m_interop::{LeshanServer, Network, soon};
use lwm2m_server::{AnyNameFromAnywhere, Config, Content, Event, Observe, Request, RequestError};
use lwm2m_tokio::{Notification, Notifications, Server, ServerError, UdpPeer, UdpServer};
use serde_json::{Value as Json, json};
use tokio::sync::broadcast::Receiver;

use super::{path, table};
use crate::{ours, ours::NAME};

pub enum Asker {
    Leshan(LeshanServer),
    Ours {
        server: Server,
        events: Receiver<Event<UdpPeer>>,
        /// What it observes, each with the paths.
        observed: Vec<(Vec<Path>, Notifications)>,
    },
}

/// What a server knows of a registration.
#[derive(Clone, Debug, PartialEq)]
pub struct Seen {
    pub id: String,
    pub lifetime: u32,
    pub version: String,
    pub queue_mode: bool,
    /// The port that the device sent from last.
    pub port: u16,
    /// The instances of each object that has any.
    pub objects: BTreeMap<u16, Vec<u16>>,
}

/// What a Discover says of a path: the attributes, each with its value.
pub type Links = Vec<(String, BTreeMap<String, String>)>;

/// An answer, or the code of a refusal.
type Answered<T> = Result<T, StatusCode>;

impl Asker {
    pub async fn leshan(network: &Network) -> Self {
        Self::Leshan(LeshanServer::start(network).await)
    }

    pub async fn ours(address: &str, config: Config) -> Self {
        let transport = UdpServer::bind(address).await.unwrap();
        let (server, driver) = Server::with_access(transport, config, AnyNameFromAnywhere);
        let events = server.events().unwrap();
        tokio::spawn(driver.with_model(table::or_well_known).run());
        Self::Ours {
            server,
            events,
            observed: Vec::new(),
        }
    }

    /// Calls Leshan's REST API about our client, and returns the code and the rest of the answer.
    async fn rest(
        leshan: &LeshanServer,
        method: &str,
        path: &str,
        query: &str,
        body: Option<&Json>,
    ) -> Answered<Json> {
        let timeout = match path.contains("/attributes") {
            // There it would be one of the attributes.
            true => "",
            false => "timeout=60&",
        };
        let path = format!("/api/clients/{NAME}{path}?{timeout}{query}");
        let (status, answer) = leshan.request(method, &path, body).await;
        assert_eq!(status, 200, "{method} {path}: {answer}");
        let text = answer["status"].as_str();
        let text = text.unwrap_or_else(|| panic!("{method} {path}: {answer}"));
        let digits = text.trim_end_matches(')').rsplit('(').next();
        let number: u16 = digits.and_then(|digits| digits.parse().ok()).expect(text);
        let code = StatusCode::from((number / 100 * 32 + number % 100) as u8);
        // Each success is the one that the specification has for the request.
        let expected = match method {
            _ if path.contains("/observe") => StatusCode::CONTENT,
            "GET" => StatusCode::CONTENT,
            "POST" if path.matches('/').count() == 4 => StatusCode::CREATED,
            "DELETE" => StatusCode::DELETED,
            _ => StatusCode::CHANGED,
        };
        match number {
            200..300 => {
                assert_eq!(code, expected, "{method} {path}");
                Ok(answer)
            }
            _ => Err(code),
        }
    }

    /// Sends a request of our server. The answer to each has the code that the specification has
    /// for it, or this fails.
    async fn send(
        server: &Server,
        request: Request,
        format: Option<DataFormat>,
    ) -> Answered<Content> {
        let what = format!("{request:?} in {format:?}");
        let request = match format {
            Some(format) => request.with_format(format),
            None => request,
        };
        match soon(&what, server.send(NAME, request)).await {
            Ok(answer) => {
                if let (Some(format), Content::Nodes(_)) = (format, &answer.content) {
                    assert_eq!(answer.format, Some(format), "{what}");
                }
                Ok(answer.content)
            }
            Err(ServerError::Request(RequestError::Refused { code, .. })) => Err(code),
            Err(error) => panic!("{what}: {error}"),
        }
    }

    pub async fn read(&self, at: &str, format: Option<DataFormat>) -> Answered<Vec<Node>> {
        let nodes = match self {
            Self::Leshan(leshan) => {
                let answer = Self::rest(leshan, "GET", at, &in_format(format), None).await?;
                nodes(path(at), &answer["content"])
            }
            Self::Ours { server, .. } => {
                match Self::send(server, Request::read(path(at)), format).await? {
                    Content::Nodes(nodes) => nodes,
                    other => panic!("{other:?}"),
                }
            }
        };
        Ok(sorted(nodes))
    }

    /// With PUT, or with POST when it is to `replace` nothing.
    async fn write_with(
        &self,
        at: &str,
        written: &[Node],
        format: Option<DataFormat>,
        replace: bool,
    ) -> Answered<()> {
        match self {
            Self::Leshan(leshan) => {
                let query = format!("{}&replace={replace}", in_format(format));
                let body = json(path(at), written);
                Self::rest(leshan, "PUT", at, &query, Some(&body)).await?;
            }
            Self::Ours { server, .. } => {
                let request = match replace {
                    true => Request::write(path(at), written),
                    false => Request::partial_update(path(at), written),
                };
                Self::send(server, request, format).await?;
            }
        }
        Ok(())
    }

    pub async fn write(
        &self,
        at: &str,
        written: &[Node],
        format: Option<DataFormat>,
    ) -> Answered<()> {
        self.write_with(at, written, format, true).await
    }

    pub async fn update_instance(
        &self,
        at: &str,
        written: &[Node],
        format: Option<DataFormat>,
    ) -> Answered<()> {
        self.write_with(at, written, format, false).await
    }

    /// Returns the instance that the answer names, if it names one.
    pub async fn create(
        &self,
        object: u16,
        created: &[Node],
        format: Option<DataFormat>,
    ) -> Answered<Option<u16>> {
        match self {
            Self::Leshan(leshan) => {
                let Some(Path::Resource(_, instance, _) | Path::ResourceInstance(_, instance, ..)) =
                    created.first().map(|node| node.path)
                else {
                    panic!("{created:?}");
                };
                let body = json(Path::Instance(object, instance), created);
                let at = format!("/{object}");
                let query = in_format(format);
                let answer = Self::rest(leshan, "POST", &at, &query, Some(&body)).await?;
                let location = answer["location"].as_str();
                Ok(location.and_then(|location| location.rsplit('/').next()?.parse().ok()))
            }
            Self::Ours { server, .. } => {
                let request = Request::create(object, created);
                match Self::send(server, request, format).await? {
                    Content::Created(instance) => Ok(instance),
                    other => panic!("{other:?}"),
                }
            }
        }
    }

    pub async fn delete(&self, at: &str) -> Answered<()> {
        match self {
            Self::Leshan(leshan) => {
                Self::rest(leshan, "DELETE", at, "", None).await?;
            }
            Self::Ours { server, .. } => {
                Self::send(server, Request::delete(path(at)), None).await?;
            }
        }
        Ok(())
    }

    pub async fn execute(&self, at: &str) -> Answered<()> {
        match self {
            Self::Leshan(leshan) => {
                Self::rest(leshan, "POST", at, "", None).await?;
            }
            Self::Ours { server, .. } => {
                Self::send(server, Request::execute(path(at), ""), None).await?;
            }
        }
        Ok(())
    }

    pub async fn discover(&self, at: &str) -> Answered<Links> {
        match self {
            Self::Leshan(leshan) => {
                let at = format!("{at}/discover");
                let answer = Self::rest(leshan, "GET", &at, "", None).await?;
                let links = answer["objectLinks"].as_array().expect("links");
                let link = |link: &Json| {
                    let attributes = link["attributes"].as_object().expect("attributes");
                    let text = |value: &Json| match value {
                        Json::String(text) => number(text),
                        other => number(&other.to_string()),
                    };
                    let attributes = attributes.iter();
                    let attributes = attributes.map(|(name, value)| (name.clone(), text(value)));
                    (link["url"].as_str().unwrap().into(), attributes.collect())
                };
                Ok(links.iter().map(link).collect())
            }
            Self::Ours { server, .. } => {
                match Self::send(server, Request::discover(path(at)), None).await? {
                    Content::Links(links) => Ok(links.iter().map(link).collect()),
                    other => panic!("{other:?}"),
                }
            }
        }
    }

    /// `attributes` is as in the query of a Write-Attributes, such as `pmin=1&pmax=2`.
    pub async fn write_attributes(&self, at: &str, attributes: &str) -> Answered<()> {
        match self {
            Self::Leshan(leshan) => {
                let at = format!("{at}/attributes");
                Self::rest(leshan, "PUT", &at, attributes, None).await?;
            }
            Self::Ours { server, .. } => {
                let mut changes = AttributeChanges::default();
                for attribute in attributes.split('&') {
                    let (name, value) = attribute.split_once('=').unwrap();
                    let seconds = || Change::Set(value.parse().unwrap());
                    let float = || Change::Set(value.parse().unwrap());
                    match name {
                        "pmin" => changes.min_period = seconds(),
                        "pmax" => changes.max_period = seconds(),
                        "epmin" => changes.min_evaluation_period = seconds(),
                        "epmax" => changes.max_evaluation_period = seconds(),
                        "gt" => changes.greater_than = float(),
                        "lt" => changes.less_than = float(),
                        "st" => changes.step = float(),
                        other => panic!("{other}"),
                    }
                }
                Self::send(server, Request::write_attributes(path(at), changes), None).await?;
            }
        }
        Ok(())
    }

    pub async fn read_composite(&self, at: &[&str], format: DataFormat) -> Answered<Vec<Node>> {
        let nodes = match self {
            Self::Leshan(leshan) => {
                let query = composite(at, format);
                let answer = Self::rest(leshan, "GET", "/composite", &query, None).await?;
                nodes_by_path(&answer["content"])
            }
            Self::Ours { server, .. } => {
                let paths: Vec<Path> = at.iter().copied().map(path).collect();
                match Self::send(server, Request::read_composite(paths), Some(format)).await? {
                    Content::Nodes(nodes) => nodes,
                    other => panic!("{other:?}"),
                }
            }
        };
        Ok(sorted(nodes))
    }

    pub async fn write_composite(&self, written: &[Node], format: DataFormat) -> Answered<()> {
        match self {
            Self::Leshan(leshan) => {
                let body = written
                    .iter()
                    .map(|node| {
                        (
                            node.path.to_string(),
                            json(node.path, std::slice::from_ref(node)),
                        )
                    })
                    .collect();
                let query = composite(&[], format);
                let body = Json::Object(body);
                Self::rest(leshan, "PUT", "/composite", &query, Some(&body)).await?;
            }
            Self::Ours { server, .. } => {
                Self::send(server, Request::write_composite(written), Some(format)).await?;
            }
        }
        Ok(())
    }

    /// Observes one path, or several in one request when `format` is there. Returns what there is.
    pub async fn observe(&mut self, at: &[&str], format: Option<DataFormat>) -> Vec<Node> {
        let nodes = match self {
            Self::Leshan(leshan) => match (format, at) {
                (None, [at]) => {
                    let observe = format!("{at}/observe");
                    let answer = Self::rest(leshan, "POST", &observe, "", None).await;
                    nodes(path(at), &answer.unwrap()["content"])
                }
                _ => {
                    let query = composite(at, format.unwrap());
                    let observe = "/composite/observe";
                    let answer = Self::rest(leshan, "POST", observe, &query, None).await;
                    nodes_by_path(&answer.unwrap()["content"])
                }
            },
            Self::Ours {
                server, observed, ..
            } => {
                let paths: Vec<Path> = at.iter().copied().map(path).collect();
                let what = match format {
                    Some(format) => Observe::composite(paths.clone()).with_format(format),
                    None => Observe::new(paths[0]),
                };
                let first = soon("the first values", server.observe(NAME, what)).await;
                let (first, notifications) = first.unwrap();
                observed.push((paths, notifications));
                first
            }
        };
        sorted(nodes)
    }

    /// Waits for the next notification of what was observed with these paths.
    pub async fn notified(&mut self, at: &[&str]) -> Vec<Node> {
        let paths: Vec<Path> = at.iter().copied().map(path).collect();
        let nodes = match self {
            Self::Leshan(leshan) => loop {
                let event = leshan.event("NOTIFICATION", NAME).await;
                if event["kind"] == "composite" {
                    break nodes_by_path(&event["val"]);
                }
                if event["res"] == at[0] {
                    break nodes(paths[0], &event["val"]);
                }
            },
            Self::Ours { observed, .. } => {
                let observed = observed.iter_mut().find(|(of, _)| *of == paths);
                let (_, notifications) = observed.expect("it is observed");
                let what = format!("a notification of {at:?}");
                match soon(&what, notifications.next()).await {
                    Some(Notification::Values(nodes)) => nodes,
                    other => panic!("{other:?}"),
                }
            }
        };
        sorted(nodes)
    }

    /// Ends it: with a request when `at_once`, and otherwise by rejecting the next notification.
    /// Our server does what comes first.
    pub async fn stop_observing(&mut self, at: &[&str], is_composite: bool, at_once: bool) {
        match self {
            Self::Leshan(leshan) => {
                let active = if at_once { "&active" } else { "" };
                let (observe, query) = match is_composite {
                    true => (
                        "/composite/observe".into(),
                        composite(at, DataFormat::SenmlCbor),
                    ),
                    false => (format!("{}/observe", at[0]), String::new()),
                };
                let path = format!("/api/clients/{NAME}{observe}?{query}{active}");
                let (status, answer) = leshan.request("DELETE", &path, None).await;
                assert!((200..300).contains(&status), "{path}: {answer}");
            }
            Self::Ours { observed, .. } => {
                let paths: Vec<Path> = at.iter().copied().map(path).collect();
                let before = observed.len();
                observed.retain(|(of, _)| *of != paths);
                assert_eq!(observed.len() + 1, before);
            }
        }
    }

    /// Waits for values that the device sends by itself.
    pub async fn sent(&mut self) -> Vec<Node> {
        let nodes = match self {
            Self::Leshan(leshan) => nodes_by_path(&leshan.event("SEND", NAME).await["val"]),
            Self::Ours { events, .. } => loop {
                if let Event::Sent { nodes, .. } = ours::next(events).await {
                    break nodes;
                }
            },
        };
        sorted(nodes)
    }

    pub async fn registered(&mut self) -> Seen {
        match self {
            Self::Leshan(leshan) => {
                let registration = leshan.event("REGISTRATION", NAME).await;
                seen_by_leshan(&registration)
            }
            Self::Ours { server, events, .. } => loop {
                if let Event::Registered { id, .. } = ours::next(events).await {
                    break seen(server, id).await;
                }
            },
        }
    }

    /// Waits for an Update, and returns what the server knows after it.
    pub async fn updated(&mut self) -> Seen {
        match self {
            Self::Leshan(leshan) => {
                seen_by_leshan(&leshan.event("UPDATED", NAME).await["registration"])
            }
            Self::Ours { server, events, .. } => loop {
                if let Event::Updated(id) = ours::next(events).await {
                    break seen(server, id).await;
                }
            },
        }
    }

    /// Waits until the registration has ended, by a De-register or its lifetime.
    pub async fn gone(&mut self) {
        match self {
            Self::Leshan(leshan) => {
                leshan.event("DEREGISTRATION", NAME).await;
            }
            Self::Ours { events, .. } => loop {
                if let Event::Deregistered(_) = ours::next(events).await {
                    break;
                }
            },
        }
    }
}

/// In the order of the numbers in their paths.
pub fn sorted(mut nodes: Vec<Node>) -> Vec<Node> {
    let numbers = |path: &Path| -> Vec<u16> {
        let text = path.to_string();
        text.split('/').filter_map(|id| id.parse().ok()).collect()
    };
    nodes.sort_by_key(|node| numbers(&node.path));
    nodes
}

async fn seen(server: &Server, id: lwm2m_server::RegistrationId) -> Seen {
    let registration = server.by_id(id).await.unwrap().expect("it is registered");
    let mut objects = BTreeMap::<u16, Vec<u16>>::new();
    for link in &registration.objects.objects {
        if let ObjectId::Instance(object, instance) = link.id {
            objects.entry(object).or_default().push(instance);
        }
    }
    Seen {
        id: registration.id.to_string(),
        lifetime: registration.parameters.lifetime,
        version: registration.parameters.version.to_string(),
        queue_mode: registration.parameters.queue_mode,
        port: registration.address.address().port(),
        objects,
    }
}

fn seen_by_leshan(registration: &Json) -> Seen {
    let objects = registration["availableInstances"].as_object();
    let ids = |ids: &Json| {
        let ids = ids.as_array().unwrap().iter();
        ids.map(|id| id.as_u64().unwrap() as u16).collect()
    };
    let objects = objects.expect("instances").iter();
    let address = registration["address"].as_str().expect("an address");
    Seen {
        id: registration["registrationId"].as_str().unwrap().into(),
        lifetime: registration["lifetime"].as_u64().unwrap() as u32,
        version: registration["lwM2mVersion"].as_str().unwrap().into(),
        queue_mode: registration["queuemode"] == true,
        port: address.rsplit(':').next().unwrap().parse().unwrap(),
        objects: objects
            .map(|(object, instances)| (object.parse().unwrap(), ids(instances)))
            .collect(),
    }
}

/// A number as Rust writes it, which has one form for each, and anything else as it is.
fn number(text: &str) -> String {
    let number = text.trim_matches('"').parse::<f64>();
    number.map_or(text.into(), |number| number.to_string())
}

fn link(link: &Link) -> (String, BTreeMap<String, String>) {
    let of = &link.attributes;
    let seconds = |seconds: Option<u32>| seconds.map(|seconds| seconds.to_string());
    let float = |float: Option<f64>| float.map(|float| float.to_string());
    let attributes = [
        ("ver", link.version.map(|version| version.to_string())),
        ("dim", link.dimension.map(|dimension| dimension.to_string())),
        ("pmin", seconds(of.min_period)),
        ("pmax", seconds(of.max_period)),
        ("epmin", seconds(of.min_evaluation_period)),
        ("epmax", seconds(of.max_evaluation_period)),
        ("gt", float(of.greater_than)),
        ("lt", float(of.less_than)),
        ("st", float(of.step)),
    ];
    let attributes = attributes
        .into_iter()
        .filter_map(|(name, value)| Some((name.into(), number(&value?))));
    (link.path.to_string(), attributes.collect())
}

fn name(format: DataFormat) -> &'static str {
    match format {
        DataFormat::Text => "TEXT",
        DataFormat::Opaque => "OPAQUE",
        DataFormat::Cbor => "CBOR",
        DataFormat::Tlv => "TLV",
        DataFormat::Json => "JSON",
        DataFormat::SenmlJson => "SENML_JSON",
        DataFormat::SenmlCbor => "SENML_CBOR",
        other => panic!("{other:?}"),
    }
}

fn in_format(format: Option<DataFormat>) -> String {
    format.map_or(String::new(), |format| format!("format={}", name(format)))
}

fn composite(at: &[&str], format: DataFormat) -> String {
    let (paths, format) = (at.join(","), name(format));
    format!("paths={paths}&pathformat={format}&nodeformat={format}")
}

/// The values of a composite operation in Leshan's REST API, where each path has its own.
fn nodes_by_path(content: &Json) -> Vec<Node> {
    let content = content.as_object().expect("values by path").iter();
    content
        .filter(|(_, content)| !content.is_null())
        .flat_map(|(at, content)| nodes(path(at), content))
        .collect()
}

/// What Leshan's REST API has at a path.
fn nodes(at: Path, content: &Json) -> Vec<Node> {
    let id = |content: &Json| content["id"].as_u64().unwrap() as u16;
    let all = |what: &str| content[what].as_array().expect(what).iter();
    match (content["kind"].as_str().expect("a kind"), at) {
        ("obj", Path::Object(object)) => all("instances")
            .flat_map(|instance| nodes(Path::Instance(object, id(instance)), instance))
            .collect(),
        ("instance", Path::Instance(object, instance)) => all("resources")
            .flat_map(|node| nodes(Path::Resource(object, instance, id(node)), node))
            .collect(),
        ("singleResource" | "resourceInstance", _) => {
            Vec::from([Node::new(at, value(&content["type"], &content["value"]))])
        }
        ("multiResource", Path::Resource(object, instance, resource)) => {
            let values = content["values"].as_object().expect("values").iter();
            let node = |(id, held): (&String, &Json)| {
                let id = id.parse().unwrap();
                let at = Path::ResourceInstance(object, instance, resource, id);
                Node::new(at, value(&content["type"], held))
            };
            values.map(node).collect()
        }
        other => panic!("{other:?}: {content}"),
    }
}

fn value(of: &Json, held: &Json) -> Value {
    let text = || held.as_str().expect("text").to_owned();
    match of.as_str().expect("a type") {
        "STRING" => Value::String(text()),
        "INTEGER" => Value::Integer(text().parse().unwrap()),
        "UNSIGNED_INTEGER" => Value::Unsigned(text().parse().unwrap()),
        "FLOAT" => Value::Float(text().parse().unwrap()),
        "BOOLEAN" => Value::Boolean(held.as_bool().unwrap()),
        "TIME" => Value::Time(held.as_i64().unwrap() / 1000),
        "OPAQUE" => {
            let (text, mut bytes) = (text(), Vec::new());
            for at in (0..text.len()).step_by(2) {
                bytes.push(u8::from_str_radix(&text[at..at + 2], 16).unwrap());
            }
            Value::Opaque(bytes)
        }
        "OBJLNK" => {
            let id = |name: &str| held[name].as_u64().unwrap() as u16;
            Value::ObjectLink(id("objectId"), id("objectInstanceId"))
        }
        other => panic!("{other}: {held}"),
    }
}

/// The other way: these values at a path, as Leshan's REST API takes them.
fn json(at: Path, nodes: &[Node]) -> Json {
    let typed = |value: &Value| match value {
        Value::String(text) => ("STRING", json!(text)),
        Value::Integer(number) => ("INTEGER", json!(number.to_string())),
        Value::Unsigned(number) => ("UNSIGNED_INTEGER", json!(number.to_string())),
        Value::Float(number) => ("FLOAT", json!(number.to_string())),
        Value::Boolean(value) => ("BOOLEAN", json!(value)),
        Value::Time(time) => ("TIME", json!(time * 1000)),
        Value::Opaque(bytes) => {
            let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
            ("OPAQUE", json!(hex))
        }
        other => panic!("{other:?}"),
    };
    let resource = |id: u16, nodes: &[&Node]| {
        let (kind, _) = typed(&nodes[0].value);
        let mut values = serde_json::Map::new();
        for node in nodes {
            let (_, held) = typed(&node.value);
            match node.path {
                Path::ResourceInstance(.., instance) => values.insert(instance.to_string(), held),
                _ => {
                    return json!({"id": id, "kind": "singleResource", "type": kind, "value": held});
                }
            };
        }
        json!({"id": id, "kind": "multiResource", "type": kind, "values": values})
    };
    match (at, nodes) {
        (Path::Instance(_, instance), _) => {
            let mut resources = BTreeMap::<u16, Vec<&Node>>::new();
            for node in nodes {
                let (Path::Resource(.., id) | Path::ResourceInstance(_, _, id, _)) = node.path
                else {
                    panic!("{node:?}");
                };
                resources.entry(id).or_default().push(node);
            }
            let resources = resources.iter().map(|(id, nodes)| resource(*id, nodes));
            let resources: Vec<Json> = resources.collect();
            json!({"id": instance, "kind": "instance", "resources": resources})
        }
        (Path::Resource(.., id), _) => resource(id, &nodes.iter().collect::<Vec<_>>()),
        (Path::ResourceInstance(.., id), [node]) => {
            let (kind, held) = typed(&node.value);
            json!({"id": id, "kind": "resourceInstance", "type": kind, "value": held})
        }
        other => panic!("{other:?}"),
    }
}
