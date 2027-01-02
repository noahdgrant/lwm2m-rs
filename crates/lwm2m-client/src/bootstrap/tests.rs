use alloc::{boxed::Box, collections::BTreeMap, format, string::ToString, vec};
use core::slice;

use lwm2m_core::{
    blockwise::ECHO,
    coap::option_value::OptionValueU16,
    data::{DataFormat, DecodeOptions, Node, Value, ValueType},
};

use super::*;
use crate::{
    Contents, Definition, Error, Object, Request, Resource, Values,
    objects::{
        ConnectivityMonitoring, ConnectivityStatistics, Credentials, Device, Location,
        NetworkBearer, Position, Security, SecurityAccount, Server, ServerInstance,
    },
};

mod letter;
#[cfg(feature = "access-control")]
mod unbootstrapping;

const START: Duration = Duration::from_secs(1000);
const URI: &str = "coaps://server.example.com";
const BOOTSTRAP_URI: &str = "coap://bootstrap.example.com";

/// What the bootstrap server puts in an instance of each object for a server with this ID.
fn security(instance: u16, id: i64) -> Vec<Node> {
    let of = |resource, value| Node::new(Path::Resource(0, instance, resource), value);
    vec![
        of(0, URI.into()),
        of(1, false.into()),
        of(2, 0.into()),
        of(3, Value::Opaque(b"me".to_vec())),
        of(4, Value::Opaque(Vec::new())),
        of(5, Value::Opaque(b"SECRET".to_vec())),
        of(10, id.into()),
    ]
}

fn server(instance: u16, id: i64) -> Vec<Node> {
    let of = |resource, value| Node::new(Path::Resource(1, instance, resource), value);
    vec![
        of(0, id.into()),
        of(1, 600.into()),
        of(6, true.into()),
        of(7, "U".into()),
    ]
}

/// A Temperature, which nobody can configure.
#[derive(Default)]
struct Sensor {
    is_deleted: bool,
}

const SENSOR: Definition<'static> =
    Definition::new(3303, &[Resource::read(5700, ValueType::Float).mandatory()]);

impl Object for Sensor {
    fn definition(&self) -> Definition<'_> {
        SENSOR
    }

    fn instances(&self) -> Vec<u16> {
        (!self.is_deleted).then_some(0).into_iter().collect()
    }

    fn read(&mut self, _: u16, _: u16, _: &mut Request<Contents>) -> Result<Contents, Error> {
        Ok(21.5.into())
    }

    fn delete(&mut self, _instance: u16, _request: &mut Request) -> Result<(), Error> {
        self.is_deleted = true;
        Ok(())
    }
}

/// Access Control, which keeps what it is given.
#[derive(Default)]
struct AccessControl(BTreeMap<u16, Values>);

const ACCESS_CONTROL: Definition<'static> = Definition::new(
    2,
    &[
        Resource::read(0, ValueType::Integer).mandatory(),
        Resource::read(1, ValueType::Integer).mandatory(),
        Resource::read_write(2, ValueType::Integer).multiple(),
        Resource::read_write(3, ValueType::Integer).mandatory(),
        // Not in the specification: one that it may not be asked for.
        Resource::execute(26241),
    ],
)
.multiple()
.configurable();

impl Object for AccessControl {
    fn definition(&self) -> Definition<'_> {
        ACCESS_CONTROL
    }

    fn instances(&self) -> Vec<u16> {
        self.0.keys().copied().collect()
    }

    fn has(&self, instance: u16, resource: u16) -> bool {
        resource == 26241 || self.0[&instance].contains_key(&resource)
    }

    fn read(
        &mut self,
        instance: u16,
        resource: u16,
        _: &mut Request<Contents>,
    ) -> Result<Contents, Error> {
        Ok(self.0[&instance][&resource].clone())
    }

    fn accepts(&self, _: &BTreeMap<u16, Change>) -> bool {
        true
    }

    fn configure(&mut self, changes: BTreeMap<u16, Change>) {
        for (instance, change) in changes {
            match change {
                Change::Delete => drop(self.0.remove(&instance)),
                Change::Replace(values) => drop(self.0.insert(instance, values)),
                Change::Update(values) => self.0.get_mut(&instance).unwrap().extend(values),
            }
        }
    }

    fn delete(&mut self, _instance: u16, _request: &mut Request) -> Result<(), Error> {
        Err(Error::NotAllowed)
    }
}

/// A Device object whose UTC offset can be configured. It has more, which no server can read.
#[derive(Default)]
struct Clock {
    changes: Vec<Change>,
}

const CLOCK: Definition<'static> = Definition::new(
    3,
    &[
        Resource::execute(4),
        Resource::read_write(14, ValueType::String),
        Resource::write(30, ValueType::String),
        Resource::write(31, ValueType::String).multiple(),
        Resource::bootstrap(32, ValueType::Opaque),
    ],
)
.configurable();

impl Object for Clock {
    fn definition(&self) -> Definition<'_> {
        CLOCK
    }

    fn read(&mut self, _: u16, id: u16, _: &mut Request<Contents>) -> Result<Contents, Error> {
        assert_eq!(id, 14, "no server can read this");
        Ok("+00:00".into())
    }

    fn accepts(&self, _: &BTreeMap<u16, Change>) -> bool {
        true
    }

    fn configure(&mut self, changes: BTreeMap<u16, Change>) {
        self.changes.extend(changes.into_values());
    }

    fn delete(&mut self, _instance: u16, _request: &mut Request) -> Result<(), Error> {
        Err(Error::NotAllowed)
    }
}

type Closure = fn(&mut [u8]);

/// A device that bootstraps, with the bootstrap server's side of its connection.
struct Setup {
    bootstrap: Bootstrap<Closure>,
    security: Security,
    server: Server,
    access: Option<AccessControl>,
    clock: Option<Clock>,
    device: Device,
    sensor: Sensor,
    more: Vec<Box<dyn Object>>,
    now: Duration,
    next_id: u16,
}

impl Setup {
    /// A device from the factory, with the account of the bootstrap server as instance 0.
    fn new() -> Self {
        let account = SecurityAccount::bootstrap(BOOTSTRAP_URI, Credentials::None);
        Self::with(Config::default(), account)
    }

    fn with(config: Config, account: SecurityAccount) -> Self {
        let mut parameters = BootstrapRequest::new("dev");
        parameters.preferred_format = Some(DataFormat::SenmlCbor);
        let random: Closure = |bytes| bytes.fill(4);
        Self {
            bootstrap: Bootstrap::new(parameters, config, random).unwrap(),
            security: Security::new(account),
            server: Server::default(),
            access: None,
            clock: None,
            device: Device::default(),
            sensor: Sensor::default(),
            more: Vec::new(),
            now: START,
            next_id: 100,
        }
    }

    /// One that the bootstrap server has begun to configure.
    fn started() -> Self {
        Self::new().accepted()
    }

    /// The same, whose bootstrap server can only change what is configurable, and no other protection.
    fn only_configurable() -> Self {
        let account = SecurityAccount::bootstrap(BOOTSTRAP_URI, Credentials::None);
        let config = Config {
            only_configurable: true,
            ..Config::default()
        };
        Self::with(config, account)
    }

    fn accepted(mut self) -> Self {
        self.start().unwrap();
        let request = self.sent();
        self.receive(&reply(&request, ResponseType::Changed));
        assert_eq!(self.bootstrap.poll_event(), Some(Event::Started));
        self
    }

    fn call<T>(
        &mut self,
        action: impl FnOnce(&mut Bootstrap<Closure>, &mut dyn Objects, Duration) -> T,
    ) -> T {
        let mut objects: Vec<Box<dyn Object + '_>> = vec![
            Box::new(&mut self.security),
            Box::new(&mut self.server),
            Box::new(&mut self.sensor),
        ];
        match &mut self.clock {
            Some(clock) => objects.push(Box::new(clock)),
            None => objects.push(Box::new(&mut self.device)),
        }
        if let Some(access) = &mut self.access {
            objects.push(Box::new(access));
        }
        for object in &mut self.more {
            objects.push(Box::new(object));
        }
        action(&mut self.bootstrap, &mut objects, self.now)
    }

    fn start(&mut self) -> Result<(), NoAccount> {
        self.call(|bootstrap, objects, now| bootstrap.start(objects, now))
    }

    fn receive(&mut self, packet: &Packet) {
        let datagram = packet.to_bytes().unwrap();
        self.call(|bootstrap, objects, now| bootstrap.receive(&datagram, objects, now));
    }

    /// Does what is due at this time.
    fn at(&mut self, now: Duration) {
        self.now = now;
        self.call(|bootstrap, objects, now| bootstrap.handle_timeout(objects, now));
    }

    fn sent(&mut self) -> Packet {
        let datagram = self.bootstrap.poll_transmit(self.now).unwrap();
        Packet::from_bytes(&datagram).unwrap()
    }

    /// The answer to a request of the bootstrap server.
    fn ask(&mut self, mut request: Packet) -> Packet {
        self.next_id += 1;
        request.header.message_id = self.next_id;
        request.set_token(self.next_id.to_be_bytes().to_vec());
        self.receive(&request);
        let answer = self.sent();
        assert_eq!(answer.get_token(), request.get_token());
        answer
    }

    fn write(&mut self, path: &str, nodes: &[Node]) -> ResponseType {
        // Only TLV can write nothing.
        let format = match nodes.iter().all(|node| node.value == Value::Empty) {
            true => DataFormat::Tlv,
            false => DataFormat::SenmlCbor,
        };
        self.write_in(format, path, nodes)
    }

    fn write_in(&mut self, format: DataFormat, path: &str, nodes: &[Node]) -> ResponseType {
        let payload = format.encode(path.parse().unwrap(), None, nodes).unwrap();
        let mut request = request(RequestType::Put, path);
        let format = OptionValueU16(format.content_format());
        request.add_option_as(CoapOption::ContentFormat, format);
        request.payload = payload;
        code(&self.ask(request))
    }

    fn delete(&mut self, path: &str) -> ResponseType {
        code(&self.ask(request(RequestType::Delete, path)))
    }

    fn get(&mut self, path: &str, accept: u16) -> Packet {
        let mut request = request(RequestType::Get, path);
        request.add_option_as(CoapOption::Accept, OptionValueU16(accept));
        self.ask(request)
    }

    fn discover(&mut self, path: &str) -> String {
        let answer = self.get(path, 40);
        assert_eq!(code(&answer), ResponseType::Content);
        String::from_utf8(answer.payload).unwrap()
    }

    fn instances(&mut self, object: u16) -> Vec<u16> {
        self.call(|_, objects, _| {
            let object = view::find(objects, object).unwrap();
            object.instances()
        })
    }

    /// What instance 0 of an object has of this resource now.
    fn holds(&mut self, object: u16, resource: u16) -> Option<Contents> {
        self.call(|_, objects, _| {
            let object = view::find(objects, object).unwrap();
            let is_there = object.instances().contains(&0) && object.has(0, resource);
            is_there.then(|| {
                let mut request = Request::new(1, None);
                object.read(0, resource, &mut request).unwrap()
            })
        })
    }

    fn finish(&mut self) -> ResponseType {
        code(&self.ask(request(RequestType::Post, "/bs")))
    }

    fn event(&mut self) -> Event {
        self.bootstrap.poll_event().unwrap()
    }

    /// Has the bootstrap server write the accounts of a server, each as this instance.
    fn write_server(&mut self, instance: u16, id: i64) {
        for (path, nodes) in [
            (format!("/0/{instance}"), security(instance, id)),
            (format!("/1/{instance}"), server(instance, id)),
        ] {
            assert_eq!(self.write(&path, &nodes), ResponseType::Changed);
        }
    }

    fn refused_as(&mut self, inconsistency: Inconsistency) {
        assert_eq!(self.finish(), ResponseType::NotAcceptable);
        assert_eq!(self.event(), Event::Inconsistent(inconsistency));
    }
}

fn request(method: RequestType, path: &str) -> Packet {
    let mut request = Packet::new();
    request.header.set_type(MessageType::Confirmable);
    request.header.code = MessageClass::Request(method);
    for segment in path.split('/').filter(|segment| !segment.is_empty()) {
        request.add_option(CoapOption::UriPath, segment.into());
    }
    request
}

fn reply(request: &Packet, code: ResponseType) -> Packet {
    let mut reply = dispatch::response(code);
    reply.header.set_type(MessageType::Acknowledgement);
    reply.header.message_id = request.header.message_id;
    reply.set_token(request.get_token().to_vec());
    reply
}

fn code(answer: &Packet) -> ResponseType {
    match answer.header.code {
        MessageClass::Response(code) => code,
        other => panic!("{other:?}"),
    }
}

/// Our objects of a device with one instance, besides Device.
fn ours() -> Vec<Box<dyn Object>> {
    let mut network = ConnectivityMonitoring::new(NetworkBearer::NbIot, -97);
    network.ip_addresses = vec!["192.0.2.17".into()];
    network.cell_id = Some(7);
    let location = Location {
        position: Some(Position::new(1.5, 2.5, 1000)),
    };
    let statistics = ConnectivityStatistics {
        data_sent: Some(5),
        ..ConnectivityStatistics::default()
    };
    vec![Box::new(network), Box::new(location), Box::new(statistics)]
}

fn of(object: u16, resource: u16, value: impl Into<Value>) -> Node {
    Node::new(Path::Resource(object, 0, resource), value.into())
}

fn each_of(object: u16, resource: u16, id: u16, value: impl Into<Value>) -> Node {
    let path = Path::ResourceInstance(object, 0, resource, id);
    Node::new(path, value.into())
}

fn queries(request: &Packet) -> Vec<&str> {
    let options = request.get_option(CoapOption::UriQuery).into_iter();
    let options = options.flatten();
    options
        .map(|query| core::str::from_utf8(query).unwrap())
        .collect()
}

/// The account that [`server`] writes.
fn bootstrapped(short_server_id: u16) -> ServerInstance {
    let mut account = ServerInstance::new(short_server_id, 600);
    account.binding = Some("U".into());
    account
}

/// LwM2M Core 1.1.1, section 7.3.1.
#[test]
fn a_device_without_a_name_asks_only_a_bootstrap_server_over_dtls() {
    for (uri, is_asked) in [
        ("coap://bootstrap.example.com", false),
        ("CoAP://%zz", false),
        ("coaps://bootstrap.example.com", true),
    ] {
        let account = SecurityAccount::bootstrap(uri, Credentials::None);
        let mut setup = Setup::with(Config::default(), account);
        setup.bootstrap.parameters.endpoint = None;
        setup.start().unwrap();
        if is_asked {
            assert_eq!(queries(&setup.sent()), ["pct=112"]);
            continue;
        }
        let Event::Failed { failure, .. } = setup.event() else {
            panic!("no failure");
        };
        assert_eq!(failure, Failure::NoName);
        assert_eq!(setup.bootstrap.poll_transmit(setup.now), None);
    }
}

/// LwM2M Transport 1.1.1, section 6.4.2, and RFC 7252, section 6.4.
#[test]
fn a_bootstrap_request_has_the_path_and_the_query_of_the_uri_of_its_server() {
    let uri = "coap://bootstrap.example.com/a?c=d";
    let account = SecurityAccount::bootstrap(uri, Credentials::None);
    let mut setup = Setup::with(Config::default(), account);
    setup.start().unwrap();
    let request = setup.sent();
    let path = request.get_option(CoapOption::UriPath).unwrap();
    assert!(path.iter().eq([&b"a"[..], b"bs"]), "{path:?}");
    assert_eq!(queries(&request), ["c=d", "ep=dev", "pct=112"]);
}

#[test]
fn a_device_from_the_factory_gets_a_server_to_register_with() {
    let mut setup = Setup::new();
    setup.start().unwrap();
    let request = setup.sent();
    assert_eq!(request.header.get_type(), MessageType::Confirmable);
    assert_eq!(
        request.header.code,
        MessageClass::Request(RequestType::Post)
    );
    let path = request.get_option(CoapOption::UriPath).unwrap();
    assert_eq!(path.iter().flatten().copied().collect::<Vec<_>>(), b"bs");
    assert_eq!(queries(&request), ["ep=dev", "pct=112"]);

    setup.receive(&reply(&request, ResponseType::Changed));
    assert_eq!(setup.event(), Event::Started);
    assert_eq!(setup.delete("/"), ResponseType::Deleted);
    setup.write_server(1, 101);
    // The objects have nothing of it until it is over.
    assert_eq!(setup.security.accounts.len(), 1);
    assert_eq!(setup.server, Server::default());
    assert_eq!(setup.finish(), ResponseType::Changed);

    let expected = ServerAccount {
        short_server_id: 101,
        uri: URI.to_string(),
        security_instance: 1,
        server_instance: 1,
    };
    match setup.event() {
        Event::Finished {
            changes,
            servers,
            account_timeout: None,
        } => {
            assert_eq!(servers, core::slice::from_ref(&expected));
            let paths: Vec<_> = changes.iter().map(|(path, _)| path.to_string()).collect();
            assert_eq!(paths, ["/0/1", "/1/1", "/3303/0"]);
            assert!(matches!(changes.of(1).unwrap()[&1], Change::Replace(_)));
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(setup.call(|_, objects, _| servers(objects)), [expected]);
    let credentials = Credentials::PreSharedKey {
        identity: b"me".to_vec(),
        key: b"SECRET".to_vec(),
    };
    let account = SecurityAccount::server(101, URI, credentials);
    assert_eq!(setup.security.accounts[&1], account);
    assert!(setup.security.accounts[&0].is_bootstrap);
    assert_eq!(setup.server.accounts[&1], bootstrapped(101));
    assert!(!setup.bootstrap.is_active());
}

#[test]
fn the_rights_of_the_bootstrap_server_begin_with_its_answer_and_end_with_the_session() {
    let mut setup = Setup::new();
    // Before the device asks for it.
    assert_eq!(setup.delete("/"), ResponseType::Unauthorized);

    setup.start().unwrap();
    let asked = setup.sent();
    let mut early = request(RequestType::Delete, "/");
    early.header.message_id = 7;
    setup.receive(&early);
    assert_eq!(setup.bootstrap.poll_transmit(setup.now), None);
    setup.receive(&reply(&asked, ResponseType::Changed));
    // It overtook the answer, and is sent again.
    setup.receive(&early);
    assert_eq!(code(&setup.sent()), ResponseType::Deleted);

    setup.write_server(1, 101);
    let mut finish = request(RequestType::Post, "/bs");
    finish.header.message_id = 9;
    setup.receive(&finish);
    let answer = setup.sent();
    assert_eq!(code(&answer), ResponseType::Changed);
    // The answer was lost.
    setup.receive(&finish);
    assert_eq!(setup.sent(), answer);

    assert_eq!(setup.write("/1/1/1", &[]), ResponseType::Unauthorized);
    assert_eq!(setup.finish(), ResponseType::Unauthorized);
    assert_eq!(setup.server.accounts[&1].lifetime, 600);
}

#[test]
fn a_session_that_ends_half_way_changes_nothing_and_is_tried_again() {
    let mut setup = Setup::started();
    let before = setup.security.clone();
    setup.write_server(0, 101);
    let lifetime = Config::default().transfers.exchange.exchange_lifetime();
    setup.now += Duration::from_secs(100);
    // The time counts from the last request.
    assert_eq!(setup.delete("/1"), ResponseType::Deleted);
    let end = setup.now + lifetime;
    setup.at(end - Duration::from_millis(1));
    assert_eq!(setup.bootstrap.poll_event(), None);
    assert_eq!(setup.bootstrap.poll_timeout(), Some(end));
    setup.at(end);
    let retry_at = end + Duration::from_secs(60);
    let failed = Event::Failed {
        failure: Failure::Unfinished,
        retry_at: Some(retry_at),
    };
    assert_eq!(setup.event(), failed);
    assert_eq!(setup.finish(), ResponseType::Unauthorized);
    assert_eq!(setup.security, before);
    assert_eq!(setup.server, Server::default());

    setup.at(retry_at);
    let request = setup.sent();
    setup.receive(&reply(&request, ResponseType::Changed));
    assert_eq!(setup.event(), Event::Started);
    // Nothing is left of the session before.
    setup.refused_as(Inconsistency::NoServer);
}

#[test]
fn a_bootstrap_waits_for_the_hold_off_time() {
    let mut account = SecurityAccount::bootstrap(BOOTSTRAP_URI, Credentials::None);
    account.hold_off = Some(20);
    let mut setup = Setup::with(Config::default(), account);
    setup.start().unwrap();
    assert!(setup.bootstrap.is_active());
    assert_eq!(setup.bootstrap.poll_transmit(START), None);
    let at = START + Duration::from_secs(20);
    assert_eq!(setup.bootstrap.poll_timeout(), Some(at));
    setup.at(at);
    assert_eq!(queries(&setup.sent())[0], "ep=dev");
}

#[test]
fn the_bootstrap_server_can_start_once_the_device_lets_it() {
    let mut setup = Setup::new();
    setup.call(|it, objects, _| it.listen(objects)).unwrap();
    assert!(!setup.bootstrap.is_active());
    assert_eq!(setup.bootstrap.poll_timeout(), None);
    // What is refused starts nothing, and there is nothing to finish.
    assert_eq!(setup.delete("/0/7/1"), ResponseType::BadRequest);
    assert_eq!(setup.finish(), ResponseType::Unauthorized);
    assert_eq!(setup.bootstrap.poll_event(), None);
    assert!(!setup.bootstrap.is_active());

    // And again, as long as it has the account.
    for id in [101, 102] {
        assert_eq!(setup.delete("/"), ResponseType::Deleted);
        assert_eq!(setup.event(), Event::Started);
        setup.write_server(1, id);
        assert_eq!(setup.finish(), ResponseType::Changed);
        assert!(matches!(setup.event(), Event::Finished { .. }));
        let server = &setup.server.accounts[&1];
        assert_eq!(i64::from(server.short_server_id), id);
    }
    assert!(setup.call(|_, objects, _| purge_account(objects)).is_some());
    assert_eq!(setup.delete("/"), ResponseType::Unauthorized);
    let listen = setup.call(|bootstrap, objects, _| bootstrap.listen(objects));
    assert_eq!(listen, Err(NoAccount));
}

#[test]
fn a_bootstrap_that_the_server_started_and_that_fails_is_not_asked_for() {
    let mut setup = Setup::new();
    setup.call(|it, objects, _| it.listen(objects)).unwrap();
    assert!(setup.discover("/").starts_with("</>"));
    assert_eq!(setup.event(), Event::Started);
    setup.write_server(1, 101);
    let lifetime = Config::default().transfers.exchange.exchange_lifetime();
    setup.at(setup.now + lifetime);
    let failed = |failure| Event::Failed {
        failure,
        retry_at: None,
    };
    assert_eq!(setup.event(), failed(Failure::Unfinished));
    assert_eq!(setup.server, Server::default());

    // Not before as much time is over as it took.
    setup.now += lifetime - Duration::from_millis(1);
    assert_eq!(setup.delete("/"), ResponseType::ServiceUnavailable);
    setup.now += Duration::from_millis(1);
    assert_eq!(setup.delete("/"), ResponseType::Deleted);
    assert_eq!(setup.event(), Event::Started);
    setup.call(|bootstrap, _, now| bootstrap.disconnected(now));
    assert_eq!(setup.event(), failed(Failure::Disconnected));
    setup.at(setup.now + 10 * lifetime);
    assert_eq!(setup.bootstrap.poll_transmit(setup.now), None);
}

#[test]
fn bootstraps_that_the_server_starts_and_does_not_finish_come_to_an_end() {
    let mut setup = Setup::new();
    setup.call(|it, objects, _| it.listen(objects)).unwrap();
    let lifetime = Config::default().transfers.exchange.exchange_lifetime();
    let mut waits = Vec::new();
    for _ in 0..9 {
        // It sends something all the time.
        let began_at = setup.now;
        assert_eq!(setup.delete("/"), ResponseType::Deleted);
        assert_eq!(setup.event(), Event::Started);
        while setup.bootstrap.is_active() {
            let next = setup.now + Duration::from_secs(100);
            let due = setup.bootstrap.poll_timeout().unwrap();
            setup.at(next.min(due));
            if setup.bootstrap.is_active() && setup.now == next {
                assert_eq!(setup.delete("/"), ResponseType::Deleted);
            }
        }
        assert_eq!(setup.now, began_at + 2 * lifetime);
        assert!(matches!(setup.event(), Event::Failed { .. }));
        let ended_at = setup.now;
        while setup.finish() == ResponseType::ServiceUnavailable {
            setup.now += Duration::from_secs(1);
        }
        waits.push((setup.now - ended_at).as_secs());
    }
    assert_eq!(waits, [494, 494, 494, 494, 960, 1920, 3600, 3600, 3600]);

    // One that finishes makes up for them.
    assert_eq!(setup.delete("/"), ResponseType::Deleted);
    setup.write_server(1, 101);
    setup.now += Duration::from_secs(10);
    assert_eq!(setup.finish(), ResponseType::Changed);
    assert_eq!(setup.delete("/"), ResponseType::ServiceUnavailable);
    setup.now += Duration::from_secs(10);
    assert_eq!(setup.delete("/"), ResponseType::Deleted);
}

#[test]
fn the_bootstrap_server_can_be_first_while_the_device_waits_to_ask() {
    let mut account = SecurityAccount::bootstrap(BOOTSTRAP_URI, Credentials::None);
    account.hold_off = Some(20);
    let mut setup = Setup::with(Config::default(), account);
    setup.call(|it, objects, _| it.listen(objects)).unwrap();
    setup.start().unwrap();
    let at = START + Duration::from_secs(20);

    // One that comes to nothing does not hold up the request for longer than it takes.
    assert_eq!(setup.delete("/"), ResponseType::Deleted);
    assert_eq!(setup.event(), Event::Started);
    setup.call(|bootstrap, _, now| bootstrap.disconnected(now));
    let failed = Event::Failed {
        failure: Failure::Disconnected,
        retry_at: Some(at),
    };
    assert_eq!(setup.event(), failed);
    setup.at(at);
    assert_eq!(queries(&setup.sent())[0], "ep=dev");

    let mut account = SecurityAccount::bootstrap(BOOTSTRAP_URI, Credentials::None);
    account.hold_off = Some(20);
    let mut setup = Setup::with(Config::default(), account);
    setup.call(|it, objects, _| it.listen(objects)).unwrap();
    setup.start().unwrap();
    assert_eq!(setup.delete("/"), ResponseType::Deleted);
    setup.write_server(1, 101);
    assert_eq!(setup.finish(), ResponseType::Changed);
    // There is no need to ask any more.
    setup.at(at);
    assert_eq!(setup.bootstrap.poll_transmit(setup.now), None);
    assert!(!setup.bootstrap.is_active());
}

impl Setup {
    /// Says until when an object may still answer what another server has asked.
    fn open_until(&mut self, until: Option<Duration>) {
        self.call(|bootstrap, objects, now| bootstrap.wait_for_rights(until, objects, now));
    }

    /// Has the bootstrap server ask for something that has to wait, so that it is only acknowledged.
    fn asks(&mut self, mut request: Packet) -> Packet {
        self.next_id += 1;
        request.header.message_id = self.next_id;
        request.set_token(self.next_id.to_be_bytes().to_vec());
        self.receive(&request);
        let answer = self.sent();
        assert_eq!(answer.header.code, MessageClass::Empty);
        assert_eq!(answer.header.get_type(), MessageType::Acknowledgement);
        assert_eq!(answer.header.message_id, request.header.message_id);
        request
    }

    /// What a request gets that was acknowledged before.
    fn gets(&mut self, request: &Packet) -> ResponseType {
        let answer = self.sent();
        assert_eq!(answer.header.get_type(), MessageType::Confirmable);
        assert_eq!(answer.get_token(), request.get_token());
        let mut acknowledgement = Packet::new();
        let header = &mut acknowledgement.header;
        header.set_type(MessageType::Acknowledgement);
        header.code = MessageClass::Empty;
        header.message_id = answer.header.message_id;
        self.receive(&acknowledgement);
        code(&answer)
    }

    fn is_silent(&mut self) -> bool {
        self.bootstrap.poll_transmit(self.now).is_none()
    }
}

#[test]
fn the_first_change_waits_for_what_other_servers_have_asked() {
    let mut setup = Setup::started();
    let until = START + Duration::from_secs(90);
    setup.open_until(Some(until));
    // It can look, and nobody waits for that.
    assert_eq!(code(&setup.get("/1", 112)), ResponseType::Content);
    assert_eq!(setup.bootstrap.holds_rights_until(), None);
    let first = setup.asks(request(RequestType::Delete, "/1"));
    assert!(setup.bootstrap.holds_rights_until() > Some(until));
    // The same again changes nothing. Any other is done when the server sends it again after the wait.
    setup.receive(&first);
    assert_eq!(setup.sent().header.code, MessageClass::Empty);
    let mut second = request(RequestType::Delete, "/3303");
    second.header.message_id = 7;
    second.set_token(vec![7]);
    setup.receive(&second);
    assert!(setup.is_silent());
    setup.at(START + Duration::from_secs(5));
    assert!(setup.is_silent());

    setup.open_until(None);
    assert_eq!(setup.gets(&first), ResponseType::Deleted);
    assert!(setup.is_silent());
    setup.receive(&second);
    assert_eq!(code(&setup.sent()), ResponseType::Deleted);
    // What there is now to wait for is no matter to the next.
    setup.open_until(Some(until));
    assert_eq!(setup.delete("/"), ResponseType::Deleted);
    setup.write_server(1, 101);
    assert_eq!(setup.finish(), ResponseType::Changed);
}

#[test]
fn the_first_change_waits_no_longer_than_it_is_said() {
    let mut setup = Setup::started();
    let until = START + Duration::from_secs(90);
    setup.open_until(Some(until));
    let first = setup.asks(request(RequestType::Delete, "/"));
    assert_eq!(setup.bootstrap.poll_timeout(), Some(until));
    setup.at(until - Duration::from_millis(1));
    assert!(setup.is_silent());
    setup.at(until);
    assert_eq!(setup.gets(&first), ResponseType::Deleted);
    // One that is over is nothing to wait for.
    let mut setup = Setup::started();
    setup.open_until(Some(START));
    assert_eq!(setup.delete("/"), ResponseType::Deleted);
}

#[test]
fn a_first_change_that_waits_has_the_bootstrap_go_on_for_longer() {
    let mut setup = Setup::started();
    let lifetime = Config::default().transfers.exchange.exchange_lifetime();
    setup.now += lifetime - Duration::from_secs(10);
    let until = setup.now + Duration::from_secs(90);
    setup.open_until(Some(until));
    let first = setup.asks(request(RequestType::Delete, "/"));
    setup.at(START + lifetime);
    assert!(setup.is_silent());
    setup.at(until);
    assert_eq!(setup.gets(&first), ResponseType::Deleted);
}

#[test]
fn the_bootstrap_server_that_starts_waits_too() {
    let mut account = SecurityAccount::bootstrap(BOOTSTRAP_URI, Credentials::None);
    account.hold_off = Some(20);
    let mut setup = Setup::with(Config::default(), account);
    setup.call(|it, objects, _| it.listen(objects)).unwrap();
    setup.start().unwrap();
    let until = START + Duration::from_secs(90);
    setup.open_until(Some(until));
    let first = setup.asks(request(RequestType::Delete, "/"));
    assert!(setup.bootstrap.holds_rights_until() > Some(until));
    assert_eq!(setup.bootstrap.poll_event(), None);
    // The device does not ask meanwhile.
    assert_eq!(setup.bootstrap.poll_timeout(), Some(until));
    setup.at(START + Duration::from_secs(20));
    assert!(setup.is_silent());
    setup.at(until);
    assert_eq!(setup.gets(&first), ResponseType::Deleted);
    assert_eq!(setup.event(), Event::Started);
    setup.write_server(1, 101);
    assert_eq!(setup.finish(), ResponseType::Changed);

    // One that may not start does not wait.
    let mut setup = Setup::new();
    setup.open_until(Some(until));
    assert_eq!(setup.delete("/"), ResponseType::Unauthorized);
}

#[test]
fn a_first_change_that_waits_when_a_bootstrap_ends_changes_nothing() {
    let until = START + Duration::from_secs(90);
    let waiting = || {
        let mut setup = Setup::started();
        setup.open_until(Some(until));
        let first = setup.asks(request(RequestType::Delete, "/"));
        (setup, first)
    };
    // The application begins another.
    let (mut setup, first) = waiting();
    setup.start().unwrap();
    assert_eq!(setup.gets(&first), ResponseType::ServiceUnavailable);
    assert_eq!(queries(&setup.sent())[0], "ep=dev");
    assert_eq!(setup.bootstrap.holds_rights_until(), None);

    // The time for the bootstrap is over.
    let lifetime = Config::default().transfers.exchange.exchange_lifetime();
    let mut setup = Setup::started();
    let over_at = START + 2 * lifetime;
    while setup.now < over_at - Duration::from_secs(100) {
        setup.now += Duration::from_secs(100);
        assert_eq!(code(&setup.get("/1", 112)), ResponseType::Content);
    }
    setup.open_until(Some(over_at + Duration::from_secs(1)));
    let first = setup.asks(request(RequestType::Delete, "/"));
    setup.at(over_at);
    assert_eq!(setup.gets(&first), ResponseType::ServiceUnavailable);
    assert!(matches!(setup.event(), Event::Failed { .. }));

    // The connection is gone, and so is who asked.
    let (mut setup, _) = waiting();
    setup.call(|bootstrap, _, now| bootstrap.disconnected(now));
    assert!(matches!(setup.event(), Event::Failed { .. }));
    setup.open_until(None);
    assert!(setup.is_silent());
    assert_eq!(setup.bootstrap.poll_event(), None);
    assert_eq!(setup.bootstrap.holds_rights_until(), None);
}

#[test]
fn a_request_after_the_end_of_a_bootstrap_is_not_taken_before_the_timer() {
    let mut setup = Setup::started();
    assert_eq!(setup.delete("/"), ResponseType::Deleted);
    let over_at = setup.bootstrap.poll_timeout().unwrap();
    setup.now = over_at;
    assert_eq!(setup.finish(), ResponseType::Unauthorized);
    let failure = Failure::Unfinished;
    assert!(matches!(setup.event(), Event::Failed { failure: it, .. } if it == failure));
}

#[test]
fn a_device_with_no_account_of_a_bootstrap_server_cannot_bootstrap() {
    let mut setup = Setup::new();
    setup.security.accounts.clear();
    assert_eq!(setup.start(), Err(NoAccount));
    assert!(!setup.bootstrap.is_active());
    let bootstrap = &mut setup.bootstrap;
    assert_eq!(
        bootstrap.start(&mut (Sensor::default(),), START),
        Err(NoAccount)
    );
}

#[test]
fn a_request_that_fails_is_tried_again_as_often_as_the_configuration_says() {
    let mut config = Config::default();
    config.retry.count = 2;
    let account = SecurityAccount::bootstrap(BOOTSTRAP_URI, Credentials::None);
    let mut setup = Setup::with(config, account);
    setup.start().unwrap();
    let request = setup.sent();
    let refusal = ResponseType::UnsupportedContentFormat;
    setup.receive(&reply(&request, refusal));
    let failure = Failure::Refused {
        code: StatusCode::UNSUPPORTED_CONTENT_FORMAT,
        retry_after: None,
    };
    let retry_at = START + Duration::from_secs(60);
    let retry = |failure, retry_at| Event::Failed { failure, retry_at };
    assert_eq!(setup.event(), retry(failure, Some(retry_at)));

    setup.at(retry_at);
    // The format it preferred was the reason.
    assert_eq!(queries(&setup.sent()), ["ep=dev"]);
    while let Some(at) = setup.bootstrap.poll_timeout() {
        setup.at(at);
        while setup.bootstrap.poll_transmit(at).is_some() {}
    }
    assert_eq!(setup.event(), retry(Failure::TimedOut, None));
    assert!(!setup.bootstrap.is_active());

    // The device has not given up for ever. The last request is outstanding until then (RFC 7252,
    // section 4.7).
    setup.start().unwrap();
    assert_eq!(setup.bootstrap.poll_transmit(setup.now), None);
    let free = retry_at + Duration::from_secs(247);
    assert_eq!(setup.bootstrap.poll_timeout(), Some(free));
    setup.at(free);
    let request = setup.sent();
    let mut reset = Packet::new();
    reset.header.set_type(MessageType::Reset);
    reset.header.code = MessageClass::Empty;
    reset.header.message_id = request.header.message_id;
    setup.receive(&reset);
    let at = Some(setup.now + Duration::from_secs(60));
    assert_eq!(setup.event(), retry(Failure::Reset, at));
}

/// RFC 7252, sections 5.2 and 5.9.3.4.
#[test]
fn a_server_that_is_busy_says_when_to_ask_again() {
    for (max_age, wait) in [
        (Some(&[][..]), 60),
        (None, 60),
        (Some(&[2, 0]), 512),
        (Some(&[0xff; 4]), 86_400),
    ] {
        let mut setup = Setup::new();
        setup.start().unwrap();
        let request = setup.sent();
        let mut busy = reply(&request, ResponseType::ServiceUnavailable);
        if let Some(max_age) = max_age {
            busy.add_option(CoapOption::MaxAge, max_age.to_vec());
        }
        setup.receive(&busy);
        let Event::Failed { retry_at, .. } = setup.event() else {
            panic!("no failure");
        };
        let expected = START + Duration::from_secs(wait);
        assert_eq!(retry_at, Some(expected), "{max_age:?}");
        assert_eq!(setup.bootstrap.poll_timeout(), retry_at);
    }
}

#[test]
fn a_bootstrap_server_with_a_code_that_is_not_known_counts_by_its_class() {
    for (code, is_success) in [(2 << 5 | 30, true), (4 << 5 | 30, false)] {
        let mut setup = Setup::new();
        setup.start().unwrap();
        let request = setup.sent();
        let mut answer = reply(&request, ResponseType::Changed);
        answer.header.code = MessageClass::from(code);
        setup.receive(&answer);
        let event = setup.event();
        assert_eq!(event == Event::Started, is_success, "{event:?}");
    }
}

#[test]
fn a_server_that_acknowledges_the_request_and_never_answers_is_given_up_on() {
    let mut setup = Setup::new();
    setup.start().unwrap();
    let request = setup.sent();
    let mut acknowledgement = Packet::new();
    acknowledgement
        .header
        .set_type(MessageType::Acknowledgement);
    acknowledgement.header.code = MessageClass::Empty;
    acknowledgement.header.message_id = request.header.message_id;
    setup.receive(&acknowledgement);
    let at = START + Duration::from_secs(93);
    assert_eq!(setup.bootstrap.poll_timeout(), Some(at));
    setup.at(at);
    let retry_at = Some(at + Duration::from_secs(60));
    let failure = Failure::TimedOut;
    assert_eq!(setup.event(), Event::Failed { failure, retry_at });
}

#[test]
fn a_request_that_comes_too_fast_is_no_failed_attempt() {
    let mut config = Config::default();
    // There is only one.
    config.retry.count = 1;
    config.retry.sequence_count = 1;
    let mut setup = Setup::with(
        config,
        SecurityAccount::bootstrap(BOOTSTRAP_URI, Credentials::None),
    );
    let failed = loop {
        setup.start().unwrap();
        if let Some(event) = setup.bootstrap.poll_event() {
            break event;
        }
        let request = setup.sent();
        setup.receive(&reply(&request, ResponseType::NotFound));
        setup.event();
    };
    let Event::Failed {
        failure: Failure::NotSent(SendError::TooFast),
        retry_at: Some(retry_at),
    } = failed
    else {
        panic!("{failed:?}");
    };
    // No ID is used twice in 247 seconds (RFC 7252, section 4.4).
    let wait = (retry_at - START).as_secs();
    assert!((247..=249).contains(&wait), "{wait}");
    assert_eq!(setup.bootstrap.poll_timeout(), Some(retry_at));
    setup.at(retry_at);
    let request = setup.sent();
    setup.receive(&reply(&request, ResponseType::NotFound));
    let refused = Event::Failed {
        failure: Failure::Refused {
            code: StatusCode::NOT_FOUND,
            retry_after: None,
        },
        retry_at: None,
    };
    assert_eq!(setup.event(), refused);
}

#[test]
fn a_new_connection_does_not_make_a_bootstrap_server_one_that_responds() {
    // RFC 7252, section 4.7.
    let mut setup = Setup::new();
    setup.start().unwrap();
    let mut acknowledgement = reply(&setup.sent(), ResponseType::Changed);
    acknowledgement.header.code = MessageClass::Empty;
    acknowledgement.set_token(Vec::new());
    setup.receive(&acknowledgement);
    let before = setup.bootstrap.transfers.probing();
    assert_ne!(before, Default::default());
    setup.bootstrap.reconnected(START);
    assert_eq!(setup.bootstrap.transfers.probing(), before);
}

#[test]
fn a_new_connection_repeats_the_request_and_ends_a_session() {
    let mut setup = Setup::new();
    setup.start().unwrap();
    setup.sent();
    setup.bootstrap.reconnected(START);
    let request = setup.sent();
    setup.receive(&reply(&request, ResponseType::Changed));
    assert_eq!(setup.event(), Event::Started);
    let retry_at = Some(START + Duration::from_secs(60));
    let failure = Failure::Disconnected;
    let failed = Event::Failed { failure, retry_at };
    setup.bootstrap.reconnected(START);
    assert_eq!(setup.event(), failed);
    assert_eq!(setup.finish(), ResponseType::Unauthorized);

    let mut setup = Setup::new();
    setup.start().unwrap();
    setup.bootstrap.disconnected(START);
    assert_eq!(setup.event(), failed);
}

#[test]
fn deleting_everything_leaves_the_bootstrap_account_and_what_is_fixed() {
    let mut setup = Setup::only_configurable();
    let other = SecurityAccount::server(5, URI, Credentials::None);
    setup.security.accounts.insert(3, other);
    setup.server = Server::new(5, 60);
    setup.access = Some(AccessControl::default());
    let mut setup = setup.accepted();
    assert_eq!(
        setup.discover("/"),
        "</>;lwm2m=1.1,</0>;ver=1.1,</0/0>,</0/3>;ssid=5;uri=\"coaps://server.example.com\",\
         </1>;ver=1.1,</1/0>;ssid=5,</2>,</3>;ver=1.1,</3/0>,</3303/0>"
    );
    assert_eq!(setup.delete("/"), ResponseType::Deleted);
    assert_eq!(
        setup.discover("/"),
        "</>;lwm2m=1.1,</0>;ver=1.1,</0/0>,</1>;ver=1.1,</2>,</3>;ver=1.1,</3/0>,</3303/0>"
    );
    setup.write_server(9, 9);
    assert_eq!(setup.finish(), ResponseType::Changed);
    let left: Vec<_> = setup.security.accounts.keys().copied().collect();
    assert_eq!(left, [0, 9]);
    assert!(setup.server.accounts.keys().eq([&9]));
}

#[test]
fn a_delete_of_one_thing_is_refused_when_it_cannot_be_done() {
    let mut setup = Setup::only_configurable().accepted();
    for path in [
        "/0/0", "/3/0", "/3303", "/3303/0", "/1/0", "/77", "/1/0/1", "/x",
    ] {
        assert_eq!(setup.delete(path), ResponseType::BadRequest, "{path}");
    }
    // Everything of an object that has nothing.
    assert_eq!(setup.delete("/1"), ResponseType::Deleted);
    assert_eq!(setup.delete("/0"), ResponseType::Deleted);
    // What the session itself wrote.
    setup.write_server(1, 101);
    assert_eq!(setup.delete("/1/1"), ResponseType::Deleted);
    assert_eq!(setup.delete("/1/1"), ResponseType::BadRequest);
    assert_eq!(setup.delete("/0/1"), ResponseType::Deleted);
    setup.refused_as(Inconsistency::NoServer);
}

#[test]
fn no_delete_reaches_a_device_object_that_can_be_configured() {
    let mut setup = Setup::new();
    setup.clock = Some(Clock::default());
    let mut setup = setup.accepted();
    assert_eq!(setup.delete("/"), ResponseType::Deleted);
    assert_eq!(setup.delete("/3"), ResponseType::Deleted);
    assert_eq!(setup.delete("/3/0"), ResponseType::BadRequest);
    assert!(setup.discover("/3").contains("</3/0>"));

    let offset = Node::new(Path::Resource(3, 0, 14), "+01:00".into());
    assert_eq!(setup.write("/3/0/14", &[offset]), ResponseType::Changed);
    assert_eq!(setup.delete("/"), ResponseType::Deleted);
    setup.write_server(1, 101);
    assert_eq!(setup.finish(), ResponseType::Changed);
    let written = Values::from([(14, "+01:00".into())]);
    assert_eq!(setup.clock.unwrap().changes, [Change::Update(written)]);
}

#[test]
fn a_delete_of_everything_takes_the_instances_of_all_our_objects_but_the_device() {
    let mut setup = Setup::only_configurable();
    setup.more = ours();
    setup.device.manufacturer = Some("us".into());
    let mut setup = setup.accepted();
    assert_eq!(setup.delete("/"), ResponseType::Deleted);
    let left = ",</1>;ver=1.1,</3>;ver=1.1,</3/0>,</4>;ver=1.2,</6>,</7>,</3303/0>";
    assert!(setup.discover("/").ends_with(left));
    // Nothing is done until the end.
    assert!(setup.holds(4, 0).is_some());
    setup.write_server(1, 101);
    assert_eq!(setup.finish(), ResponseType::Changed);
    assert!([4, 6, 7].iter().all(|id| setup.instances(*id).is_empty()));
    assert_eq!(setup.holds(3, 0), Some("us".into()));
    assert_eq!(setup.instances(3303), [0]);
    let Event::Finished { changes, .. } = setup.event() else {
        panic!("it goes on");
    };
    for id in [4, 6, 7] {
        let deleted = BTreeMap::from([(0, Change::Delete)]);
        assert_eq!(changes.of(id), Some(&deleted));
    }

    // One by itself, and what is not there any more.
    let mut setup = setup.accepted();
    assert_eq!(setup.delete("/4"), ResponseType::Deleted);
    assert_eq!(setup.delete("/4/0"), ResponseType::BadRequest);
    // A write makes it again. What it leaves out is what the device says.
    let written = [of(4, 2, -80)];
    assert_eq!(setup.write("/4/0", &written), ResponseType::Changed);
    assert_eq!(
        setup.write("/7/0/8", &[of(7, 8, 60)]),
        ResponseType::Changed
    );
    assert_eq!(setup.finish(), ResponseType::Changed);
    assert_eq!(setup.holds(4, 2), Some((-80).into()));
    assert_eq!(setup.holds(4, 0), Some(7.into()));
    assert_eq!(setup.holds(4, 8), Some(7.into()));
    assert_eq!(setup.holds(7, 8), Some(60.into()));
    assert_eq!(setup.holds(7, 2), Some(5.into()));
}

/// LwM2M Core 1.1, appendix E.5.
#[test]
fn a_network_that_a_bootstrap_server_writes_keeps_its_number() {
    for number in [0, 1, 2, 3, 4, 5, 6, 7, 21, 22, 23, 41, 42, 43] {
        let mut setup = Setup::new();
        setup.more = ours();
        let mut setup = setup.accepted();
        setup.write_server(1, 101);
        let written = [of(4, 0, number)];
        assert_eq!(setup.write("/4/0/0", &written), ResponseType::Changed);
        assert_eq!(setup.finish(), ResponseType::Changed);
        assert_eq!(setup.holds(4, 0), Some(number.into()));
    }
}

#[test]
fn a_bootstrap_server_writes_what_the_others_can_only_read() {
    for format in [
        DataFormat::Tlv,
        DataFormat::SenmlJson,
        DataFormat::SenmlCbor,
    ] {
        let mut setup = Setup::new();
        setup.more = ours();
        setup.device.model_number = Some("one".into());
        setup.device.timezone = Some("Europe/Paris".into());
        let mut setup = setup.accepted();
        setup.write_server(1, 101);
        let written: [(&str, Vec<Node>); 4] = [
            (
                "/3/0",
                vec![
                    of(3, 0, "them"),
                    each_of(3, 6, 1, 5),
                    of(3, 9, 80),
                    each_of(3, 11, 0, 0),
                    each_of(3, 11, 1, 2),
                    of(3, 14, "+01:00"),
                    of(3, 16, "U"),
                ],
            ),
            (
                "/4/0",
                vec![
                    of(4, 0, 6),
                    each_of(4, 1, 0, 6),
                    each_of(4, 1, 1, 21),
                    of(4, 2, -80),
                    each_of(4, 7, 0, "internet"),
                    of(4, 10, 999),
                ],
            ),
            (
                "/6/0",
                vec![
                    of(6, 0, -33.5),
                    of(6, 1, 18.25),
                    of(6, 4, Value::Opaque(vec![1, 2])),
                    of(6, 5, Value::Time(2000)),
                    of(6, 6, 3.5),
                ],
            ),
            ("/7/0", vec![of(7, 3, 12), of(7, 8, 60)]),
        ];
        for (path, nodes) in &written {
            let answer = setup.write_in(format, path, nodes);
            assert_eq!(answer, ResponseType::Changed, "{path}");
        }
        assert_eq!(setup.finish(), ResponseType::Changed);
        for (_, nodes) in &written {
            for node in nodes {
                let Path::Resource(object, _, resource) = node.path else {
                    continue;
                };
                let held = setup.holds(object, resource);
                assert_eq!(held, Some(node.value.clone().into()), "{}", node.path);
            }
        }
        assert_eq!(setup.device.power_sources, BTreeMap::from([(1, 5)]));
        assert_eq!(setup.device.errors, BTreeMap::from([(1, 2)]));
        let bearers = [(0, 6), (1, 21)].into_iter().collect();
        assert_eq!(setup.holds(4, 1), Some(bearers));
        // Optional ones that it left out are gone, but for what the device says of itself.
        assert_eq!(setup.holds(3, 15), None);
        assert_eq!(setup.holds(3, 1), Some("one".into()));
        assert_eq!(setup.holds(4, 8), Some(7.into()));
        assert_eq!(setup.holds(7, 2), Some(5.into()));
        // What it has to have, it has.
        let addresses = [(0, "192.0.2.17")].into_iter().collect();
        assert_eq!(setup.holds(4, 4), Some(addresses));
    }
}

/// LwM2M Core 1.1.1, section 6.1.7.5.
#[test]
fn a_whole_write_takes_away_what_a_server_configures_and_not_what_the_device_says() {
    let mut setup = Setup::new();
    let position = Position {
        altitude: Some(35.0),
        speed: Some(1.0),
        ..Position::new(1.5, 2.5, 1000)
    };
    let mut network = ConnectivityMonitoring::new(NetworkBearer::NbIot, -97);
    network.link_quality = Some(-11);
    network.router_ip_addresses = vec!["192.0.2.1".into()];
    network.link_utilization = Some(12);
    network.access_points = vec!["internet".into()];
    network.cell_id = Some(7);
    network.signal_snr = Some(3);
    let statistics = ConnectivityStatistics {
        data_sent: Some(5),
        collection_period: 60,
        ..ConnectivityStatistics::default()
    };
    setup.more = vec![
        Box::new(network),
        Box::new(Location {
            position: Some(position),
        }),
        Box::new(statistics),
    ];
    let device = &mut setup.device;
    device.serial_number = Some("SN-1".into());
    device.model_number = Some("one".into());
    device.battery_level = Some(80);
    device.memory_total = Some(512);
    device.errors = BTreeMap::from([(4, 2)]);
    device.power_sources = BTreeMap::from([(0, 1)]);
    device.utc_offset = Some("+01:00".into());
    device.timezone = Some("Europe/Paris".into());
    let mut account = ServerInstance::new(101, 300);
    account.default_min_period = Some(5);
    account.disable_timeout = Some(60);
    account.retry_count = Some(2);
    account.mute_send = Some(true);
    setup.server.accounts.insert(0, account);
    let mut account = SecurityAccount::server(101, "coap://192.0.2.9", Credentials::None);
    account.hold_off = Some(4);
    setup.security.accounts.insert(1, account);

    let facts = [
        (3, vec![1, 2, 6, 9, 11, 21]),
        (4, vec![0, 1, 2, 3, 4, 5, 6, 7, 8, 11]),
        (7, vec![2]),
    ];
    let said = |setup: &mut Setup| -> Vec<_> {
        let all = facts
            .iter()
            .flat_map(|(object, ids)| ids.iter().map(|id| (*object, *id)));
        let all: Vec<_> = all.collect();
        let held = all.into_iter().map(|(object, id)| setup.holds(object, id));
        held.collect::<Option<_>>()
            .expect("the device says all of them")
    };
    let before = said(&mut setup);

    let mut setup = setup.accepted();
    // These two hold only what a bootstrap server configures.
    setup.write_server(1, 101);
    assert_eq!(setup.write("/1/0", &server(0, 101)), ResponseType::Changed);
    assert_eq!(setup.delete("/1/1"), ResponseType::Deleted);
    for (path, nodes) in [
        ("/3/0", vec![of(3, 0, "them")]),
        ("/4/0", vec![of(4, 10, 208)]),
        (
            "/6/0",
            vec![of(6, 0, 3.5), of(6, 1, 4.5), of(6, 5, Value::Time(2000))],
        ),
        ("/7/0", vec![of(7, 0, 9)]),
    ] {
        assert_eq!(setup.write(path, &nodes), ResponseType::Changed, "{path}");
    }
    assert_eq!(setup.finish(), ResponseType::Changed);

    assert_eq!(said(&mut setup), before);
    assert_eq!(setup.holds(3, 0), Some("them".into()));
    assert_eq!(setup.holds(4, 10), Some(208.into()));
    assert_eq!(setup.holds(7, 0), Some(9.into()));
    for configured in [14, 15] {
        assert_eq!(setup.holds(3, configured), None, "{configured}");
    }
    assert_eq!(setup.holds(7, 8), Some(0.into()));
    // It is of another place and time.
    for of_the_last in [2, 6] {
        assert_eq!(setup.holds(6, of_the_last), None, "{of_the_last}");
    }
    for configured in [2, 5, 17, 23] {
        assert_eq!(setup.holds(1, configured), None, "{configured}");
    }
    assert_eq!(setup.security.accounts[&1].hold_off, None);
}

#[test]
fn what_our_objects_cannot_hold_is_not_consistent_and_changes_nothing() {
    let long = "x".repeat(256);
    let cases = [
        (of(3, 0, long.as_str()), "them".into()),
        (of(3, 10, -1), Value::from(0)),
        (of(3, 14, "1:00"), "+01:00".into()),
        (of(3, 15, "Europe Paris"), "Europe/Paris".into()),
        (of(3, 15, "Europe/Pari"), "Europe/Paris".into()),
        (of(3, 16, "S"), "U".into()),
        (of(4, 0, 8), 7.into()),
        (of(4, 2, i64::MAX), (-1).into()),
        (of(6, 0, f64::INFINITY), 3.5.into()),
        (of(7, 0, -1), 1.into()),
        (of(7, 8, i64::MAX), 1.into()),
    ];
    for (node, right) in cases {
        let Path::Resource(object, ..) = node.path else {
            panic!("it is a resource");
        };
        let mut setup = Setup::new();
        setup.more = ours();
        setup.device.knows_timezone = Some(|name| name == "Europe/Paris");
        let mut setup = setup.accepted();
        setup.write_server(1, 101);
        let path = node.path.to_string();
        let answer = setup.write_in(DataFormat::Tlv, &path, slice::from_ref(&node));
        assert_eq!(answer, ResponseType::Changed);
        setup.refused_as(Inconsistency::Object(object));
        assert_eq!(setup.security.accounts.len(), 1);

        let node = Node::new(node.path, right);
        assert_eq!(setup.write(&path, &[node]), ResponseType::Changed);
        assert_eq!(setup.finish(), ResponseType::Changed);
    }
    // One without what it has to have, when there was none.
    let mut setup = Setup::new();
    setup.more = vec![Box::new(Location::default())];
    let mut setup = setup.accepted();
    setup.write_server(1, 101);
    assert_eq!(
        setup.write("/6/0/0", &[of(6, 0, 1.5)]),
        ResponseType::Changed
    );
    setup.refused_as(Inconsistency::Object(6));
    let rest = [of(6, 1, 2.5), of(6, 5, Value::Time(1))];
    for node in rest {
        let path = node.path.to_string();
        assert_eq!(setup.write(&path, &[node]), ResponseType::Changed);
    }
    assert_eq!(setup.finish(), ResponseType::Changed);
    assert_eq!(setup.instances(6), [0]);
}

/// LwM2M Core 1.1, sections 6.1.7.5 and 6.3.3, and the tables of appendix E.
#[test]
fn what_is_out_of_its_range_a_bootstrap_server_cannot_write() {
    let several = |object, resource, value: i64| {
        let path = Path::ResourceInstance(object, 0, resource, 7);
        Node::new(path, value.into())
    };
    let cases = [
        (several(3, 6, 8), several(3, 6, 7)),
        (of(3, 9, 101), of(3, 9, 100)),
        (of(3, 9, -1), of(3, 9, 0)),
        (several(3, 11, 9), several(3, 11, 8)),
        (of(3, 20, 7), of(3, 20, 6)),
        (of(4, 0, 51), of(4, 0, 43)),
        (several(4, 1, -1), several(4, 1, 0)),
        (of(4, 6, 101), of(4, 6, 100)),
        (of(4, 9, 1000), of(4, 9, 999)),
        (of(4, 10, 1000), of(4, 10, 999)),
    ];
    for (wrong, right) in cases {
        let (Path::Resource(object, _, resource) | Path::ResourceInstance(object, _, resource, _)) =
            wrong.path
        else {
            panic!("it is a resource");
        };
        let mut setup = Setup::new();
        setup.more = ours();
        let mut setup = setup.accepted();
        setup.write_server(1, 101);
        let own = Path::Resource(object, 0, resource).to_string();
        for path in [&own, &format!("/{object}/0")] {
            let answer = setup.write_in(DataFormat::Tlv, path, slice::from_ref(&wrong));
            assert_eq!(answer, ResponseType::BadRequest, "{wrong:?}");
        }
        let answer = setup.write_in(DataFormat::Tlv, &own, slice::from_ref(&right));
        assert_eq!(answer, ResponseType::Changed, "{right:?}");
        assert_eq!(setup.finish(), ResponseType::Changed, "{right:?}");
    }
}

/// What a sensor measures, and where it is.
#[derive(Default)]
struct Place(Vec<Change>);

const PLACE: Definition<'static> = Definition::new(
    3304,
    &[
        Resource::read(5700, ValueType::Float).mandatory().fixed(),
        Resource::read(5601, ValueType::Float).fixed(),
        Resource::read(5750, ValueType::String),
        Resource::read(5751, ValueType::ObjectLink),
        Resource::read(5752, ValueType::CoreLink),
    ],
)
.configurable();

impl Object for Place {
    fn definition(&self) -> Definition<'_> {
        PLACE
    }

    fn read(&mut self, _: u16, id: u16, _: &mut Request<Contents>) -> Result<Contents, Error> {
        match id {
            5750 => Ok("cellar".into()),
            5751 | 5752 => Err(Error::NotFound),
            _ => panic!("it is not for the bootstrap server"),
        }
    }

    fn accepts(&self, _: &BTreeMap<u16, Change>) -> bool {
        true
    }

    fn configure(&mut self, changes: BTreeMap<u16, Change>) {
        assert!(self.0.is_empty());
        self.0.extend(changes.into_values());
    }

    fn delete(&mut self, _instance: u16, _request: &mut Request) -> Result<(), Error> {
        Err(Error::NotAllowed)
    }
}

#[test]
fn what_only_the_device_knows_is_not_written() {
    let mut setup = Setup::only_configurable();
    setup.device.clock = Some(|| 5);
    setup.more = vec![Box::new(Place::default())];
    let mut setup = setup.accepted();
    setup.write_server(1, 101);
    for refused in [
        of(3, 13, Value::Time(7)),
        of(3304, 5700, 1.5),
        of(3304, 5601, 1.5),
    ] {
        let path = refused.path.to_string();
        assert_eq!(setup.write(&path, &[refused]), ResponseType::BadRequest);
    }
    // With others an optional one is ignored, and the mandatory one is not.
    let place = of(3304, 5750, "attic");
    let refused = [place.clone(), of(3304, 5700, 1.5)];
    assert_eq!(setup.write("/3304/0", &refused), ResponseType::BadRequest);
    assert_eq!(setup.holds(3304, 5750), Some("cellar".into()));
    let taken = [place, of(3304, 5601, 1.5)];
    assert_eq!(setup.write("/3304/0", &taken), ResponseType::Changed);
    let time = [of(3, 13, Value::Time(7)), of(3, 14, "+01:00")];
    assert_eq!(setup.write("/3/0", &time), ResponseType::Changed);
    assert_eq!(setup.finish(), ResponseType::Changed);
    assert_eq!(setup.holds(3, 13), Some(Value::Time(5).into()));
    assert_eq!(setup.holds(3, 14), Some("+01:00".into()));
    let Event::Finished { changes, .. } = setup.event() else {
        panic!("it goes on");
    };
    let written = Change::Replace(Values::from([(5750, "attic".into())]));
    assert_eq!(changes.of(3304), Some(&BTreeMap::from([(0, written)])));
}

/// Sensors, each with what it measures and a name.
struct Sensors(Vec<u16>);

impl Object for Sensors {
    fn definition(&self) -> Definition<'_> {
        const RESOURCES: &[Resource] = &[
            Resource::read(1, ValueType::Float).mandatory().fixed(),
            Resource::read_write(2, ValueType::String),
        ];
        Definition::new(3399, RESOURCES).multiple().configurable()
    }

    fn instances(&self) -> Vec<u16> {
        self.0.clone()
    }

    fn read(&mut self, _: u16, _: u16, _: &mut Request<Contents>) -> Result<Contents, Error> {
        Ok(1.5.into())
    }

    fn accepts(&self, _: &BTreeMap<u16, Change>) -> bool {
        true
    }

    fn configure(&mut self, changes: BTreeMap<u16, Change>) {
        for (instance, change) in changes {
            self.0.retain(|id| *id != instance);
            if change != Change::Delete {
                self.0.push(instance);
            }
        }
    }

    fn delete(&mut self, _instance: u16, _request: &mut Request) -> Result<(), Error> {
        Ok(())
    }
}

#[test]
fn no_instance_is_made_or_changed_by_a_write_of_what_only_the_device_knows() {
    let mut setup = Setup::new();
    setup.more = vec![Box::new(Sensors(vec![0, 1]))];
    let mut setup = setup.accepted();
    setup.write_server(1, 101);
    let measured = |id| [Node::new(Path::Resource(3399, id, 1), 7.5.into())];
    assert_eq!(
        setup.write("/3399/4/1", &measured(4)),
        ResponseType::BadRequest
    );
    assert_eq!(
        setup.write("/3399/0/1", &measured(0)),
        ResponseType::Changed
    );
    // One that is there by now, and one that is there no more.
    let name = [Node::new(Path::Resource(3399, 5, 2), "attic".into())];
    assert_eq!(setup.write("/3399/5", &name), ResponseType::Changed);
    assert_eq!(
        setup.write("/3399/5/1", &measured(5)),
        ResponseType::Changed
    );
    assert_eq!(setup.delete("/3399/1"), ResponseType::Deleted);
    assert_eq!(
        setup.write("/3399/1/1", &measured(1)),
        ResponseType::BadRequest
    );
    assert_eq!(setup.finish(), ResponseType::Changed);
    let Event::Finished { changes, .. } = setup.event() else {
        panic!("it goes on");
    };
    let named = Change::Replace(Values::from([(2, "attic".into())]));
    let expected = BTreeMap::from([(1, Change::Delete), (5, named)]);
    assert_eq!(changes.of(3399), Some(&expected));
}

#[test]
fn links_may_be_to_what_is_written_later_and_have_to_be_links() {
    let mut setup = Setup::new();
    setup.more = vec![Box::new(Place::default())];
    let mut setup = setup.accepted();
    let links = |text: &str| of(3304, 5752, Value::CoreLink(text.into()));
    for text in ["not a link", "</1/1>,", "</1/1>, </1/1>"] {
        // As a string, as it cannot be written as links.
        let answer = setup.write("/3304/0", &[of(3304, 5752, text)]);
        assert_eq!(answer, ResponseType::BadRequest, "{text}");
    }
    let to_the_server = [of(3304, 5751, Value::ObjectLink(1, 1)), links("</1/1>")];
    let answer = setup.write("/3304/0", &to_the_server);
    assert_eq!(answer, ResponseType::Changed);
    setup.write_server(1, 101);
    assert_eq!(setup.finish(), ResponseType::Changed);
}

#[test]
fn an_object_with_one_instance_counts_once_it_is_written() {
    let all = 128 + 6 * 32 + BOOTSTRAP_URI.len() + server_size();
    let config = Config {
        max_stored_size: all,
        ..Config::default()
    };
    let account = SecurityAccount::bootstrap(BOOTSTRAP_URI, Credentials::None);
    let mut setup = Setup::with(config, account);
    setup.more = ours();
    setup.device.manufacturer = Some("x".repeat(1000));
    let mut setup = setup.accepted();
    setup.write_server(1, 101);
    let offset = [of(3, 14, "+01:00")];
    assert_eq!(setup.finish(), ResponseType::Changed);
    setup.event();
    let mut setup = setup.accepted();
    assert_eq!(setup.write("/3/0/14", &offset), ResponseType::Changed);
    setup.refused_as(Inconsistency::TooLarge);
}

#[cfg(feature = "firmware-update")]
mod firmware {
    use alloc::rc::Rc;
    use core::cell::RefCell;

    use lwm2m_core::arguments::Arguments;

    use super::*;
    use crate::{
        Piece,
        firmware::{Firmware, FirmwareUpdate, Progress, Protocol, Work},
    };

    /// One that a bootstrap may only have discard what there is.
    struct Untouched;

    impl Firmware for Untouched {
        fn store(&mut self, _: Piece, _: Work) -> Progress {
            panic!("a bootstrap stores a package");
        }

        fn fetch(&mut self, _: &str, _: Work) -> Progress {
            panic!("a bootstrap fetches a package");
        }

        fn install(&mut self, _: Work) -> Progress {
            panic!("a bootstrap installs a package");
        }
    }

    #[test]
    fn the_accounts_are_stored_when_a_bootstrap_changes_more_than_them() {
        let mut setup = Setup::only_configurable();
        setup.more = vec![Box::new(FirmwareUpdate::new(Untouched))];
        let mut setup = setup.accepted();
        assert_eq!(setup.delete("/"), ResponseType::Deleted);
        setup.write_server(1, 101);
        let offset = [of(3, 14, "+01:00")];
        assert_eq!(setup.write("/3/0/14", &offset), ResponseType::Changed);
        let mut copy = (setup.security.clone(), setup.server.clone());
        let mut with_device = (setup.device.clone(), copy.0.clone(), copy.1.clone());
        assert_eq!(setup.finish(), ResponseType::Changed);
        let Event::Finished { changes, .. } = setup.event() else {
            panic!("it goes on");
        };
        assert_eq!(changes.missing(&mut copy), [3, 5]);
        assert_eq!(changes.apply(&mut copy), Ok(()));
        assert_eq!(copy, (setup.security.clone(), setup.server.clone()));
        assert_eq!(changes.missing(&mut with_device), [5]);
        assert_eq!(changes.apply(&mut with_device), Ok(()));
        assert_eq!(with_device.0.utc_offset.as_deref(), Some("+01:00"));
        assert_eq!((with_device.1, with_device.2), copy);
    }

    /// One that says what it was asked to do.
    #[derive(Default)]
    struct Asked(Rc<RefCell<Vec<String>>>);

    impl Firmware for Asked {
        fn store(&mut self, piece: Piece, _: Work) -> Progress {
            self.0
                .borrow_mut()
                .push(format!("store {}", piece.bytes.len()));
            Progress::Done
        }

        fn fetch(&mut self, uri: &str, _: Work) -> Progress {
            self.0.borrow_mut().push(format!("fetch {uri}"));
            Progress::Later
        }

        fn install(&mut self, _: Work) -> Progress {
            panic!("a bootstrap installs a package");
        }
    }

    #[test]
    fn a_bootstrap_can_begin_a_download_and_store_a_package() {
        const URI: &str = "coap://example.com/firmware";
        let uri = of(5, 1, URI);
        let package = of(5, 0, Value::Opaque(vec![1; 10]));
        for (nodes, asked, state) in [
            (vec![uri.clone()], format!("fetch {URI}"), 1),
            (vec![package.clone()], "store 10".to_string(), 2),
        ] {
            let firmware = Asked::default();
            let log = firmware.0.clone();
            let mut setup = Setup::new();
            let object = FirmwareUpdate::new(firmware).with_pull([Protocol::Coap]);
            setup.more = vec![Box::new(object)];
            let mut setup = setup.accepted();
            setup.write_server(1, 101);
            assert_eq!(setup.write("/5/0", &nodes), ResponseType::Changed);
            assert!(log.borrow().is_empty());
            assert_eq!(setup.finish(), ResponseType::Changed);
            assert_eq!(*log.borrow(), [asked]);
            assert_eq!(setup.holds(5, 3), Some(state.into()));
        }

        // It has to say which of the two it means.
        let mut setup = Setup::new();
        let object = FirmwareUpdate::new(Untouched).with_pull([Protocol::Coap]);
        setup.more = vec![Box::new(object)];
        let mut setup = setup.accepted();
        setup.write_server(1, 101);
        let both = [uri, package];
        assert_eq!(setup.write("/5/0", &both), ResponseType::Changed);
        setup.refused_as(Inconsistency::Object(5));
    }

    /// A firmware that is done with nothing at once.
    struct Slow;

    impl Firmware for Slow {
        fn store(&mut self, _: Piece, _: Work) -> Progress {
            Progress::Later
        }

        fn install(&mut self, _: Work) -> Progress {
            Progress::Later
        }
    }

    #[test]
    fn a_package_that_the_device_cannot_take_is_not_consistent() {
        let package = of(5, 0, Value::Opaque(vec![1; 10]));
        let uri = |len: usize| of(5, 1, format!("coap://{}", "x".repeat(len - 7)));
        let mut installing = FirmwareUpdate::new(Slow).with_package();
        let arguments = Arguments::default();
        let mut request = Request::new(0, None);
        (installing.execute(0, 2, &arguments, &mut request)).unwrap();
        let pull = || FirmwareUpdate::new(Untouched).with_pull([Protocol::Https]);
        let (now, end) = (ResponseType::BadRequest, ResponseType::Changed);
        let objects: [(Box<dyn Object>, Node, ResponseType); 3] = [
            (Box::new(pull().without_push()), package.clone(), end),
            // That is out of its range, and not taken at all.
            (Box::new(pull()), uri(256), now),
            (Box::new(installing), package, end),
        ];
        for (object, node, answer) in objects {
            let mut setup = Setup::new();
            setup.more = vec![object];
            let mut setup = setup.accepted();
            setup.write_server(1, 101);
            assert_eq!(setup.write("/5/0", &[node]), answer);
            match answer {
                ResponseType::Changed => setup.refused_as(Inconsistency::Object(5)),
                _ => assert_eq!(setup.finish(), ResponseType::Changed),
            }
        }
    }

    #[test]
    fn a_package_that_comes_while_the_flash_is_busy_has_failed() {
        let mut object = FirmwareUpdate::new(Slow);
        let mut request = Request::new(u16::MAX, None);
        let package = || Values::from([(0, Value::Opaque(vec![1; 10]).into())]);
        // The flash is at this for a while.
        assert_eq!(object.write(0, package(), &mut request), Err(Error::Later));
        let changes = BTreeMap::from([(0, Change::Update(package()))]);
        assert!(object.accepts(&changes));
        object.configure(changes);
        let result = object.read(0, 5, &mut Request::new(0, None));
        assert_eq!(result, Ok(8.into()));
    }

    #[test]
    fn a_bootstrap_makes_and_deletes_the_firmware_object_and_begins_no_update() {
        let mut setup = Setup::only_configurable();
        let object = FirmwareUpdate::new(Untouched).with_package();
        setup.more = vec![Box::new(object)];
        let mut setup = setup.accepted();
        setup.write_server(1, 101);
        for node in [
            of(5, 0, Value::Opaque(vec![1; 10])),
            of(5, 1, "coap://example.com/firmware"),
            of(5, 3, 2),
            of(5, 5, 1),
            of(5, 9, 1),
        ] {
            let path = node.path.to_string();
            for path in ["/5/0", &path] {
                let answer = setup.write(path, slice::from_ref(&node));
                assert_eq!(answer, ResponseType::BadRequest, "{path}");
            }
        }
        assert_eq!(setup.finish(), ResponseType::Changed);
        assert_eq!(setup.holds(5, 3), Some(2.into()));
        setup.event();
        let mut setup = setup.accepted();
        assert_eq!(setup.delete("/"), ResponseType::Deleted);
        setup.write_server(1, 101);
        assert_eq!(setup.finish(), ResponseType::Changed);
        assert!(setup.instances(5).is_empty());
        setup.event();

        let mut setup = setup.accepted();
        // What the package is called begins nothing.
        let name = [of(5, 6, "firmware")];
        assert_eq!(setup.write("/5/0", &name), ResponseType::Changed);
        assert_eq!(setup.finish(), ResponseType::Changed);
        assert_eq!(setup.instances(5), [0]);
        assert_eq!(setup.holds(5, 3), Some(0.into()));
        assert_eq!(setup.holds(5, 6), Some("firmware".into()));
    }

    /// LwM2M Core 1.1.1, section 6.1.7.5: what is in the payload is written. Appendix E.6 has the client
    /// set the State, and what it implements nobody can change.
    #[test]
    fn a_bootstrap_server_writes_every_resource_of_the_firmware() {
        let mut setup = Setup::new();
        let object = FirmwareUpdate::new(Untouched).with_package();
        setup.more = vec![Box::new(object)];
        let mut setup = setup.accepted();
        setup.write_server(1, 101);
        let of_the_device = [of(5, 3, 1), of(5, 5, 8), of(5, 9, 0)];
        for node in of_the_device.iter().chain([&of(5, 6, "one")]) {
            let path = node.path.to_string();
            let answer = setup.write(&path, slice::from_ref(node));
            assert_eq!(answer, ResponseType::Changed, "{path}");
        }
        // It fetches nothing, so it does not have this.
        let protocols = Node::new(Path::ResourceInstance(5, 0, 8, 0), 2.into());
        assert_eq!(
            setup.write("/5/0/8", &[protocols]),
            ResponseType::BadRequest
        );
        assert_eq!(setup.finish(), ResponseType::Changed);
        setup.event();
        // The package is still there.
        for (id, expected) in [
            (3, 2.into()),
            (5, 0.into()),
            (9, 1.into()),
            (6, "one".into()),
        ] {
            assert_eq!(setup.holds(5, id), Some(expected), "{id}");
        }

        // A write of all of it leaves nothing that it does not have.
        let mut setup = setup.accepted();
        let whole = [&of_the_device[..], &[of(5, 7, "1.2")]].concat();
        assert_eq!(setup.write("/5/0", &whole), ResponseType::Changed);
        assert_eq!(setup.finish(), ResponseType::Changed);
        for (id, expected) in [(3, Some(0.into())), (6, None), (7, Some("1.2".into()))] {
            assert_eq!(setup.holds(5, id), expected, "{id}");
        }
    }
}

#[test]
fn the_server_object_of_a_deleted_account_goes_with_it() {
    let mut setup = Setup::new();
    for id in [5, 6] {
        let account = SecurityAccount::server(id, URI, Credentials::None);
        setup.security.accounts.insert(id, account);
        setup
            .server
            .accounts
            .insert(id + 10, ServerInstance::new(id, 60));
    }
    let mut setup = setup.accepted();
    assert_eq!(setup.delete("/0/5"), ResponseType::Deleted);
    assert_eq!(setup.finish(), ResponseType::Changed);
    assert!(setup.server.accounts.keys().eq([&16]));
}

#[test]
fn a_resource_is_written_where_it_is_and_where_it_is_not() {
    let mut setup = Setup::new();
    let account = SecurityAccount::server(5, URI, Credentials::None);
    setup.security.accounts.insert(1, account);
    setup.server = Server::new(5, 60);
    setup.server.accounts.get_mut(&0).unwrap().disable_timeout = Some(9);
    setup.access = Some(AccessControl::default());
    let mut setup = setup.accepted();
    let lifetime = Path::Resource(1, 0, 1);
    let text = DataFormat::Text;
    let write = [Node::new(lifetime, 86400.into())];
    assert_eq!(
        setup.write_in(text, "/1/0/1", &write),
        ResponseType::Changed
    );
    // One that a server can only read.
    for path in ["/1/0/0", "/0/1/10"] {
        let node = Node::new(path.parse().unwrap(), 7.into());
        let written = setup.write_in(text, path, &[node]);
        assert_eq!(written, ResponseType::Changed, "{path}");
    }
    // And of an instance that is not there yet, one by one.
    for node in [security(2, 8), server(2, 8)].concat() {
        let path = node.path.to_string();
        let tlv = DataFormat::Tlv;
        assert_eq!(setup.write_in(tlv, &path, &[node]), ResponseType::Changed);
    }
    assert_eq!(setup.finish(), ResponseType::Changed);
    let mut expected = ServerInstance::new(7, 86400);
    expected.disable_timeout = Some(9);
    assert_eq!(setup.server.accounts[&0], expected);
    assert_eq!(setup.security.accounts[&1].short_server_id, Some(7));
    assert_eq!(setup.server.accounts[&2], bootstrapped(8));
    let Event::Finished { changes, .. } = setup.event() else {
        panic!("it is finished")
    };
    assert!(matches!(changes.of(1).unwrap()[&0], Change::Update(_)));
    assert!(matches!(changes.of(1).unwrap()[&2], Change::Replace(_)));
}

#[test]
fn a_bootstrap_server_can_set_a_very_short_lifetime() {
    let mut setup = Setup::new();
    let account = SecurityAccount::server(5, URI, Credentials::None);
    setup.security.accounts.insert(1, account);
    setup.server = Server::new(5, 60);
    let mut setup = setup.accepted();
    let write = [Node::new(Path::Resource(1, 0, 1), 1.into())];
    let written = setup.write_in(DataFormat::Text, "/1/0/1", &write);
    assert_eq!(written, ResponseType::Changed);
    assert_eq!(setup.finish(), ResponseType::Changed);
    assert_eq!(setup.server.accounts[&0].lifetime, 1);
}

#[test]
fn several_instances_are_written_at_once_and_each_is_replaced() {
    let mut setup = Setup::new();
    setup.server = Server::new(5, 60);
    setup.server.accounts.get_mut(&0).unwrap().disable_timeout = Some(9);
    setup.access = Some(AccessControl::default());
    let mut setup = setup.accepted();
    for format in [
        DataFormat::Tlv,
        DataFormat::SenmlJson,
        DataFormat::SenmlCbor,
    ] {
        let mut nodes = [server(0, 101), server(1, 102)].concat();
        // Not one that this device has, and one with a value it does not hold.
        nodes.push(Node::new(Path::Resource(1, 1, 12), Value::Unsigned(3)));
        for (resource, value) in [
            (13, Value::Unsigned(u64::MAX)),
            (14, Value::Unsigned(1)),
            (15, true.into()),
            (16, false.into()),
            (17, Value::Unsigned(2)),
            (18, Value::Unsigned(3)),
            (19, Value::Unsigned(u64::MAX)),
            (20, Value::Unsigned(4)),
        ] {
            nodes.push(Node::new(Path::Resource(1, 1, resource), value));
        }
        let written = setup.write_in(format, "/1", &nodes);
        assert_eq!(written, ResponseType::Changed);
    }
    let nodes = [security(1, 101), security(2, 102)].concat();
    assert_eq!(setup.write("/0", &nodes), ResponseType::Changed);
    assert_eq!(setup.finish(), ResponseType::Changed);
    assert_eq!(setup.server.accounts[&0], bootstrapped(101));
    let mut second = bootstrapped(102);
    second.registration_order = Some(u64::MAX);
    second.registration_delay = Some(1);
    second.block_on_failure = Some(true);
    second.bootstrap_on_failure = Some(false);
    second.retry_count = Some(2);
    second.retry_timer = Some(3);
    second.sequence_delay = Some(u32::MAX);
    second.sequence_count = Some(4);
    assert_eq!(setup.server.accounts[&1], second);
}

/// RFC 6690, section 4.
#[test]
fn the_bootstrap_server_finds_the_links_at_the_well_known_path() {
    let mut setup = Setup::new().accepted();
    let links = setup.discover("/.well-known/core");
    assert_eq!(links, setup.discover("/"));
    let put = code(&setup.ask(request(RequestType::Put, "/.well-known/core")));
    assert_eq!(put, ResponseType::MethodNotAllowed);
}

#[test]
fn a_write_that_cannot_be_done_is_refused_and_leaves_no_trace() {
    let mut setup = Setup::only_configurable().accepted();
    let refused = |setup: &mut Setup, path: &str, format: u16, payload: &[u8]| {
        let mut request = request(RequestType::Put, path);
        request.add_option_as(CoapOption::ContentFormat, OptionValueU16(format));
        request.payload = payload.to_vec();
        code(&setup.ask(request))
    };
    for (path, format, payload) in [
        ("/", 110, &b"[]"[..]),
        ("/3/0/13", 0, b"5"),
        ("/3/0/4", 0, b"5"),
        ("/3/1/14", 0, b"+01:00"),
        ("/3303/0/5700", 0, b"1"),
        ("/77/0", 110, b"[]"),
        ("/1/0/1", 0, b"soon"),
        ("/1/0/99", 0, b"1"),
        ("/1/0/1", 110, b"[]"),
        ("/1/0/8", 0, b"1"),
        ("/1/0/1/0", 0, b"1"),
        ("/1/65535", 110, b"[]"),
        ("/1/0", 11542, &[0xff, 0xff, 0xff]),
        ("/1/0", 110, br#"[{"n":"/0/0/0","vs":"coap://evil"}]"#),
        ("/1", 0, b"1"),
        // For later (RFC 8428, section 4.9).
        ("/1/0/1", 110, br#"[{"n":"/1/0/1","v":60,"t":5}]"#),
    ] {
        let answer = refused(&mut setup, path, format, payload);
        assert_eq!(answer, ResponseType::BadRequest, "{path} {format}");
    }
    // It says why (RFC 7252, section 5.5.2).
    for (path, format, payload, why) in [
        (
            "/1/0/1",
            0,
            "soon",
            "the value of /1/0/1 is not of its type",
        ),
        ("/3/0/13", 0, "5", "the resource 13 cannot be written"),
        (
            "/77/0",
            110,
            "[]",
            "the object is not there, or not to be configured",
        ),
    ] {
        let mut request = request(RequestType::Put, path);
        request.add_option_as(CoapOption::ContentFormat, OptionValueU16(format));
        request.payload = payload.into();
        let answer = setup.ask(request);
        assert_eq!(str::from_utf8(&answer.payload), Ok(why), "{path}");
        assert!(answer.get_option(CoapOption::ContentFormat).is_none());
    }
    let answer = refused(&mut setup, "/1/0", 11543, b"{}");
    assert_eq!(answer, ResponseType::UnsupportedContentFormat);
    assert_eq!(
        setup.discover("/1"),
        "</>;lwm2m=1.1,</1>;ver=1.1",
        "nothing is there"
    );
    let post = code(&setup.ask(request(RequestType::Post, "/1/0/8")));
    assert_eq!(post, ResponseType::MethodNotAllowed);
}

#[test]
fn how_much_can_be_written_is_limited() {
    let config = Config {
        max_configuration_size: 200,
        ..Config::default()
    };
    let account = SecurityAccount::bootstrap(BOOTSTRAP_URI, Credentials::None);
    let mut setup = Setup::with(config, account).accepted();
    let tlv = DataFormat::Tlv;
    for instance in 0..3 {
        let path = format!("/1/{instance}");
        assert_eq!(setup.write_in(tlv, &path, &[]), ResponseType::Changed);
    }
    let too_large = ResponseType::RequestEntityTooLarge;
    assert_eq!(setup.write_in(tlv, "/1/3", &[]), too_large);
    // It does not make room: what was written to the bootstrap account is still there.
    assert_eq!(setup.delete("/"), ResponseType::Deleted);
    assert_eq!(setup.write_in(tlv, "/1/3", &[]), too_large);
}

#[test]
fn how_much_text_can_be_read_is_limited() {
    let config = Config {
        max_configuration_size: 600,
        ..Config::default()
    };
    let account = SecurityAccount::bootstrap(BOOTSTRAP_URI, Credentials::None);
    let mut setup = Setup::with(config, account).accepted();
    // JSON has each of these as six bytes.
    for (count, expected) in [
        (100, ResponseType::Content),
        (101, ResponseType::InternalServerError),
    ] {
        let binding = Path::Resource(1, 0, 7);
        let text = Node::new(binding, "\u{1}".repeat(count).into());
        let written = setup.write("/1/0/7", &[text]);
        assert_eq!(written, ResponseType::Changed);
        let read = setup.get("/1/0", DataFormat::SenmlJson.content_format());
        assert_eq!(code(&read), expected);
    }
}

#[test]
fn a_new_bootstrap_account_that_is_taken_back_leaves_the_one_there_was() {
    let mut setup = Setup::started();
    let mut own = security(2, 0);
    own[1] = Node::new(Path::Resource(0, 2, 1), true.into());
    assert_eq!(setup.write("/0/2", &own), ResponseType::Changed);
    setup.refused_as(Inconsistency::NoServer);
    assert_eq!(setup.delete("/0/2"), ResponseType::Deleted);
    setup.write_server(1, 101);
    assert_eq!(setup.finish(), ResponseType::Changed);
    assert!(setup.security.accounts[&0].is_bootstrap);
}

#[test]
fn how_many_values_can_be_read_is_limited() {
    let account = SecurityAccount::bootstrap(BOOTSTRAP_URI, Credentials::None);
    let config = Config {
        max_values: 7,
        ..Config::default()
    };
    let mut setup = Setup::with(config, account);
    // From earlier bootstraps. Each has four values.
    for id in 1..=2 {
        let account = ServerInstance::new(id, 600);
        setup.server.accounts.insert(id, account);
    }
    let mut setup = setup.accepted();
    for format in [
        DataFormat::Tlv,
        DataFormat::SenmlCbor,
        DataFormat::SenmlJson,
    ] {
        let format = format.content_format();
        assert_eq!(code(&setup.get("/1/1", format)), ResponseType::Content);
        let all = setup.get("/1", format);
        assert_eq!(code(&all), ResponseType::InternalServerError);
    }
}

#[test]
fn how_long_a_discover_is_is_limited() {
    let account = SecurityAccount::bootstrap(BOOTSTRAP_URI, Credentials::None);
    let all = Setup::with(Config::default(), account.clone())
        .accepted()
        .discover("/");
    for (limit, expected) in [
        (all.len(), ResponseType::Content),
        (all.len() - 1, ResponseType::InternalServerError),
    ] {
        let config = Config {
            max_configuration_size: limit,
            ..Config::default()
        };
        let mut setup = Setup::with(config, account.clone()).accepted();
        assert_eq!(code(&setup.get("/", 40)), expected);
    }
}

/// What the accounts that `write_server` writes are counted as, in both objects.
fn server_size() -> usize {
    let security = 128 + 7 * 32 + URI.len() + "me".len() + "SECRET".len();
    security + 128 + 4 * 32 + "U".len()
}

#[test]
fn how_much_is_held_until_a_bootstrap_is_done_is_limited() {
    let config = Config {
        max_stored_size: server_size(),
        ..Config::default()
    };
    let account = SecurityAccount::bootstrap(BOOTSTRAP_URI, Credentials::None);
    let mut setup = Setup::with(config, account).accepted();
    setup.write_server(1, 101);
    // The same again takes the place of the first.
    setup.write_server(1, 101);
    let too_large = ResponseType::RequestEntityTooLarge;
    assert_eq!(setup.write("/1/2", &[]), too_large);
    let one_more = Node::new(Path::Resource(1, 1, 2), 1.into());
    assert_eq!(setup.write("/1/1/2", &[one_more]), too_large);
    assert_eq!(setup.delete("/1/1"), ResponseType::Deleted);
    assert_eq!(setup.write("/1/2", &server(2, 1)), ResponseType::Changed);
    // One that is too large by itself.
    let nodes: Vec<_> = (3..8).flat_map(|id| server(id, 1)).collect();
    assert_eq!(setup.write("/1", &nodes), too_large);
}

#[test]
fn how_much_is_left_by_one_bootstrap_after_another_is_limited() {
    let bootstrap = 128 + 6 * 32 + BOOTSTRAP_URI.len();
    let all = bootstrap + server_size();
    for (limit, fits) in [(all, true), (all - 1, false)] {
        let config = Config {
            max_stored_size: limit,
            ..Config::default()
        };
        let account = SecurityAccount::bootstrap(BOOTSTRAP_URI, Credentials::None);
        let mut setup = Setup::with(config, account);
        setup.access = Some(AccessControl::default());
        let mut setup = setup.accepted();
        setup.write_server(1, 101);
        if !fits {
            setup.refused_as(Inconsistency::TooLarge);
            assert_eq!(setup.security.accounts.len(), 1);
            continue;
        }
        assert_eq!(setup.finish(), ResponseType::Changed);
        assert!(matches!(setup.event(), Event::Finished { .. }));

        // The next one adds to it, unless it takes the place of what is there. The key from before
        // counts as well, and so does a number.
        let mut setup = setup.accepted();
        let period = Node::new(Path::Resource(1, 1, 2), 1.into());
        assert_eq!(setup.write("/1/1/2", &[period]), ResponseType::Changed);
        setup.refused_as(Inconsistency::TooLarge);
        assert_eq!(setup.delete("/1/1"), ResponseType::Deleted);
        assert_eq!(setup.write("/1/1", &server(1, 101)), ResponseType::Changed);
        setup.write_server(2, 102);
        setup.refused_as(Inconsistency::TooLarge);
        assert_eq!(setup.delete("/0/1"), ResponseType::Deleted);
        assert_eq!(setup.finish(), ResponseType::Changed);
        assert_eq!(setup.security.accounts.len(), 2);
    }
}

#[test]
fn an_object_is_only_asked_for_what_a_server_can_read() {
    let mut setup = Setup::new();
    setup.clock = Some(Clock::default());
    let mut setup = setup.accepted();
    setup.write_server(1, 101);
    let offset = Node::new(Path::Resource(3, 0, 14), "+01:00".into());
    assert_eq!(setup.write("/3/0/14", &[offset]), ResponseType::Changed);
    assert_eq!(setup.finish(), ResponseType::Changed);
}

#[test]
fn access_rights_from_before_are_read_and_counted() {
    let rights = Contents::from_iter([(101, 1), (102, 2)]);
    let values = Values::from([(0, 3303.into()), (2, rights), (3, 101.into())]);
    let bootstrap = 128 + 6 * 32 + BOOTSTRAP_URI.len();
    let all = bootstrap + server_size() + 128 + 2 * 32 + 128 + 2 * 32;
    for (limit, expected) in [
        (all, ResponseType::Changed),
        (all - 1, ResponseType::NotAcceptable),
    ] {
        let config = Config {
            max_stored_size: limit,
            ..Config::default()
        };
        let account = SecurityAccount::bootstrap(BOOTSTRAP_URI, Credentials::None);
        let mut setup = Setup::with(config, account);
        setup.access = Some(AccessControl(BTreeMap::from([(5, values.clone())])));
        let mut setup = setup.accepted();
        // It also has a resource that can only be executed, which is left out.
        let read = setup.get("/2", DataFormat::SenmlCbor.content_format());
        assert_eq!(code(&read), ResponseType::Content);
        setup.write_server(1, 101);
        assert_eq!(setup.finish(), expected);
    }
}

#[test]
fn no_one_gets_the_secret_key_from_the_security_object() {
    let account = SecurityAccount::server(
        1,
        URI,
        Credentials::PreSharedKey {
            identity: b"me".to_vec(),
            key: b"SECRET".to_vec(),
        },
    );
    let mut security = Security::new(account);
    for server in [view::BOOTSTRAP_SERVER, 1, 101, 65534] {
        let read = security.read(0, 5, &mut Request::new(server, None));
        assert_eq!(read, Err(Error::Unauthorized));
    }
    // A bootstrap counts how long it is.
    assert_eq!(security.hidden_size(0, 5), Some(6));
}

#[test]
fn objects_change_once_the_changes_are_stored() {
    let mut setup = Setup::new();
    setup.bootstrap = setup.bootstrap.store_first();
    let mut setup = setup.accepted();
    setup.write_server(1, 101);
    let mut finish = request(RequestType::Post, "/bs");
    finish.header.message_id = 9;
    setup.receive(&finish);
    let Event::Finished {
        changes, servers, ..
    } = setup.event()
    else {
        panic!("it is not done");
    };
    assert_eq!(servers.len(), 1);
    // Neither the server's patience nor the time matters.
    setup.receive(&finish);
    setup.at(START + Duration::from_secs(3600));
    assert_eq!(setup.bootstrap.poll_timeout(), None);
    assert_eq!(setup.bootstrap.poll_transmit(setup.now), None);
    assert_eq!(setup.security.accounts.len(), 1);
    assert!(setup.bootstrap.is_active());

    let stored = setup.call(|bootstrap, objects, now| bootstrap.stored(&changes, objects, now));
    assert_eq!(stored, Ok(()));
    assert_eq!(code(&setup.sent()), ResponseType::Changed);
    assert_eq!(setup.security.accounts.len(), 2);
    assert_eq!(setup.server.accounts.len(), 1);
    assert!(!setup.bootstrap.is_active());

    // It says so once.
    setup.security.accounts.remove(&1);
    let stored = setup.call(|bootstrap, objects, now| bootstrap.stored(&changes, objects, now));
    assert_eq!(stored, Err(StoredError::NotWaiting));
    assert_eq!(setup.security.accounts.len(), 1);
}

#[test]
fn a_bootstrap_whose_changes_are_not_stored_has_failed() {
    let mut setup = Setup::new();
    setup.bootstrap = setup.bootstrap.store_first();
    let not_stored = |setup: &mut Setup| {
        setup.write_server(1, 101);
        // Another account of the bootstrap server, in place of that from the factory.
        let mut own = security(2, 0);
        own[1] = Node::new(Path::Resource(0, 2, 1), true.into());
        assert_eq!(setup.write("/0/2", &own), ResponseType::Changed);
        let mut finish = request(RequestType::Post, "/bs");
        setup.next_id += 1;
        finish.header.message_id = setup.next_id;
        setup.receive(&finish);
        assert!(matches!(setup.event(), Event::Finished { .. }));
    };
    let mut setup = setup.accepted();
    let before = setup.security.clone();
    not_stored(&mut setup);
    let now = setup.now;
    setup.bootstrap.not_stored(now);
    let retry_at = now + Duration::from_secs(60);
    let failed = |failure, retry_at| Event::Failed {
        failure,
        retry_at: Some(retry_at),
    };
    assert_eq!(setup.event(), failed(Failure::NotStored, retry_at));
    assert_eq!(setup.bootstrap.poll_transmit(now), None);
    assert_eq!(setup.security, before);
    assert!(setup.server.accounts.is_empty());

    // It asks again then, and waits longer after that.
    setup.at(retry_at);
    let request = setup.sent();
    setup.receive(&reply(&request, ResponseType::Changed));
    assert_eq!(setup.event(), Event::Started);
    not_stored(&mut setup);
    setup.bootstrap.not_stored(retry_at);
    let next = retry_at + Duration::from_secs(120);
    assert_eq!(setup.event(), failed(Failure::NotStored, next));
    assert_eq!(setup.security, before);
}

/// One whose bootstrap server has written an account and a renewed one of its own, with what the
/// application has to store.
fn storing() -> (Setup, Changes) {
    let mut setup = Setup::new();
    setup.bootstrap = setup.bootstrap.store_first();
    let mut setup = setup.accepted();
    setup.write_server(1, 101);
    let renewed = Node::new(Path::Resource(0, 0, 11), 7.into());
    assert_eq!(setup.write("/0/0/11", &[renewed]), ResponseType::Changed);
    let mut finish = request(RequestType::Post, "/bs");
    finish.header.message_id = 9;
    setup.receive(&finish);
    let Event::Finished { changes, .. } = setup.event() else {
        panic!("it is not done");
    };
    (setup, changes)
}

#[test]
fn objects_get_what_was_stored_also_when_the_connection_ended_meanwhile() {
    for is_new in [false, true] {
        let (mut setup, changes) = storing();
        let now = setup.now;
        match is_new {
            true => setup.bootstrap.reconnected(now),
            false => setup.bootstrap.disconnected(now),
        }
        assert_eq!(setup.bootstrap.poll_event(), None);
        let stored = setup.call(|bootstrap, objects, now| bootstrap.stored(&changes, objects, now));
        assert_eq!(stored, Ok(()));
        assert_eq!(setup.security.accounts.len(), 2);
        assert_eq!(setup.server.accounts.len(), 1);
        // The answer belongs to the connection that is gone.
        assert_eq!(setup.bootstrap.poll_transmit(now), None);
        assert!(!setup.bootstrap.is_active());
    }
}

#[test]
fn objects_that_were_changed_while_the_changes_were_stored_get_all_of_them_or_none() {
    let (mut setup, changes) = storing();
    // The bootstrap server had renewed its account, which is not there any more.
    setup.security.accounts.clear();
    let stored = setup.call(|bootstrap, objects, now| bootstrap.stored(&changes, objects, now));
    let what = Inconsistency::Object(0);
    assert_eq!(stored, Err(StoredError::NotTaken(what.clone())));
    assert!(setup.security.accounts.is_empty());
    assert!(setup.server.accounts.is_empty());
    let now = setup.now;
    let answer = setup.sent();
    assert_eq!(code(&answer), ResponseType::NotAcceptable);
    assert_eq!(setup.bootstrap.poll_transmit(now), None);
    let Event::Failed { failure, retry_at } = setup.event() else {
        panic!("it has not failed");
    };
    assert_eq!(failure, Failure::NotTaken(what));
    assert!(retry_at.is_some());
}

#[test]
fn changes_for_an_object_that_is_not_there_are_not_made_in_part() {
    let (_, changes) = storing();
    let mut objects = (Security::default(), Device::default());
    let account = SecurityAccount::bootstrap(URI, Credentials::None);
    objects.0.accounts.insert(0, account);
    let before = objects.0.clone();
    assert_eq!(changes.apply(&mut objects), Err(Inconsistency::Object(1)));
    assert_eq!(objects.0, before);
}

/// An object of an application that has ours inside, and says so in its definition.
struct Wrapped {
    security: Security,
    asked: Vec<u16>,
}

impl Object for Wrapped {
    fn definition(&self) -> Definition<'_> {
        self.security.definition()
    }

    fn instances(&self) -> Vec<u16> {
        self.security.instances()
    }

    fn has(&self, instance: u16, resource: u16) -> bool {
        self.security.has(instance, resource)
    }

    fn read(
        &mut self,
        instance: u16,
        resource: u16,
        request: &mut Request<Contents>,
    ) -> Result<Contents, Error> {
        self.asked.push(resource);
        self.security.read(instance, resource, request)
    }

    fn accepts(&self, changes: &BTreeMap<u16, Change>) -> bool {
        self.security.accepts(changes)
    }

    fn configure(&mut self, changes: BTreeMap<u16, Change>) {
        self.security.configure(changes);
    }

    fn delete(&mut self, _instance: u16, _request: &mut Request) -> Result<(), Error> {
        Err(Error::NotAllowed)
    }
}

/// An object of an application that has our Device inside, and passes on its definition, but
/// nothing of a bootstrap.
struct WrappedDevice(Device);

impl Object for WrappedDevice {
    fn definition(&self) -> Definition<'_> {
        self.0.definition()
    }

    fn instances(&self) -> Vec<u16> {
        self.0.instances()
    }

    fn has(&self, instance: u16, resource: u16) -> bool {
        self.0.has(instance, resource)
    }

    fn read(
        &mut self,
        instance: u16,
        resource: u16,
        request: &mut Request<Contents>,
    ) -> Result<Contents, Error> {
        self.0.read(instance, resource, request)
    }

    fn delete(&mut self, _instance: u16, _request: &mut Request) -> Result<(), Error> {
        Err(Error::NotAllowed)
    }
}

#[test]
fn an_object_that_passes_on_only_the_definition_of_ours_is_refused_at_once() {
    let mut bare = Security::default();
    let account = SecurityAccount::bootstrap(BOOTSTRAP_URI, Credentials::None);
    bare.accounts.insert(0, account);
    let mut objects = (bare, Server::default(), WrappedDevice(Device::default()));
    let mut view = view::View {
        objects: &mut objects,
        changes: &Changes::default(),
    };
    assert!(view.is_open_to_bootstrap(0, false) && view.is_open_to_bootstrap(1, false));
    assert!(!view.is_open_to_bootstrap(3, false));
    let limits = session::Limits {
        size: 1000,
        values: 100,
        stored: 1000,
        servers: 2,
        only_configurable: false,
        #[cfg(feature = "access-control")]
        keep_rights: false,
        applies: true,
    };
    let mut session = session::Session::new(0, ProtocolVersion::V1_1, None, limits);
    let mut write = request(RequestType::Put, "/3/0/14");
    write.add_option_as(CoapOption::ContentFormat, OptionValueU16(0));
    write.payload = b"+01:00".to_vec();
    for (asked, expected) in [
        (write, ResponseType::BadRequest),
        (request(RequestType::Delete, "/3"), ResponseType::BadRequest),
        (request(RequestType::Delete, "/"), ResponseType::Deleted),
    ] {
        let session::Answer::Done(answer) = session.handle(&asked, &mut objects) else {
            panic!("it is not done");
        };
        assert_eq!(code(&answer), expected);
    }
}

#[test]
fn an_object_with_ours_inside_is_not_asked_for_keys() {
    let account = SecurityAccount::bootstrap(URI, Credentials::None);
    let object = Wrapped {
        security: Security::new(account),
        asked: Vec::new(),
    };
    let mut objects = (object, Server::default());
    let parameters = BootstrapRequest::new("dev");
    let mut next = 0;
    let random = move |bytes: &mut [u8]| {
        next += 1;
        bytes.fill(next);
    };
    let mut bootstrap = Bootstrap::new(parameters, Config::default(), random).unwrap();
    let now = START;
    bootstrap.start(&mut objects, now).unwrap();
    let asked = Packet::from_bytes(&bootstrap.poll_transmit(now).unwrap()).unwrap();
    let mut requests = vec![reply(&asked, ResponseType::Changed)];
    for (id, path, nodes) in [(1, "/0/1", security(1, 101)), (2, "/1/1", server(1, 101))] {
        let mut write = request(RequestType::Put, path);
        write.header.message_id = id;
        let format = DataFormat::SenmlCbor;
        write.payload = format.encode(path.parse().unwrap(), None, &nodes).unwrap();
        write.add_option_as(
            CoapOption::ContentFormat,
            OptionValueU16(format.content_format()),
        );
        requests.push(write);
    }
    let mut finish = request(RequestType::Post, "/bs");
    finish.header.message_id = 3;
    requests.push(finish);
    for packet in requests {
        bootstrap.receive(&packet.to_bytes().unwrap(), &mut objects, now);
    }
    let events: Vec<_> = core::iter::from_fn(|| bootstrap.poll_event()).collect();
    assert!(
        matches!(events.last(), Some(Event::Finished { .. })),
        "{events:?}"
    );
    assert!(objects.0.asked.contains(&1));
    let keys = |resource: &u16| (3..=5).contains(resource);
    assert!(!objects.0.asked.iter().any(keys), "{:?}", objects.0.asked);
}

#[test]
fn how_many_values_can_be_written_is_limited() {
    let config = Config {
        max_values: 10,
        ..Config::default()
    };
    let account = SecurityAccount::bootstrap(BOOTSTRAP_URI, Credentials::None);
    let mut setup = Setup::with(config, account).accepted();
    let unknown = |count| [0xc0, 99].repeat(count);
    let too_large = ResponseType::RequestEntityTooLarge;
    // They count together, and one that is refused does not count.
    for (count, expected) in [
        (6, ResponseType::Changed),
        (5, too_large),
        (4, ResponseType::Changed),
        (1, too_large),
    ] {
        let mut write = request(RequestType::Put, "/1/1");
        write.add_option_as(CoapOption::ContentFormat, OptionValueU16(11542));
        write.payload = unknown(count);
        assert_eq!(code(&setup.ask(write)), expected, "{count}");
    }
}

#[test]
fn only_the_server_and_the_access_control_objects_can_be_read() {
    let mut setup = Setup::new();
    setup.access = Some(AccessControl::default());
    let mut setup = setup.accepted();
    setup.write_server(1, 101);
    let rights = [
        Node::new(Path::Resource(2, 4, 0), 3.into()),
        Node::new(Path::Resource(2, 4, 1), 0.into()),
        Node::new(Path::ResourceInstance(2, 4, 2, 101), 7.into()),
        Node::new(Path::Resource(2, 4, 3), 101.into()),
    ];
    assert_eq!(setup.write("/2/4", &rights), ResponseType::Changed);

    for (path, expected) in [("/1/1", server(1, 101)), ("/2", rights.to_vec())] {
        for format in [
            DataFormat::Tlv,
            DataFormat::SenmlJson,
            DataFormat::SenmlCbor,
        ] {
            let answer = setup.get(path, format.content_format());
            assert_eq!(code(&answer), ResponseType::Content);
            let value_type = |object, resource| match (object, resource) {
                (1, 6) => Some(ValueType::Boolean),
                (1, 7) => Some(ValueType::String),
                _ => Some(ValueType::Integer),
            };
            let base = path.parse().unwrap();
            let nodes = format.decode(base, &answer.payload, DecodeOptions::default(), value_type);
            assert_eq!(nodes.unwrap(), expected, "{path} {format:?}");
        }
    }
    for path in ["/0", "/0/0", "/3/0", "/3303", "/1/1/0", "/"] {
        let answer = code(&setup.get(path, 112));
        assert_eq!(answer, ResponseType::MethodNotAllowed, "{path}");
    }
    assert_eq!(code(&setup.get("/1/7", 112)), ResponseType::NotFound);
    assert_eq!(code(&setup.get("/1", 0)), ResponseType::NotAcceptable);
    assert_eq!(code(&setup.get("/77", 40)), ResponseType::NotFound);
    assert_eq!(code(&setup.get("/1/1", 40)), ResponseType::BadRequest);
}

#[test]
fn the_options_of_a_request_are_checked_in_a_bootstrap_too() {
    let mut setup = Setup::started();
    let get = |option: CoapOption, values: &[&[u8]]| {
        let mut get = request(RequestType::Get, "/1");
        get.add_option_as(CoapOption::Accept, OptionValueU16(40));
        for value in values {
            get.add_option(option, value.to_vec());
        }
        get
    };
    for (request, expected) in [
        (get(CoapOption::UriHost, &[b"a"]), ResponseType::Content),
        (
            get(CoapOption::UriHost, &[b"a", b"a"]),
            ResponseType::BadOption,
        ),
        (
            get(CoapOption::UriPort, &[&[1; 3]]),
            ResponseType::BadOption,
        ),
        (get(CoapOption::Accept, &[&[40]]), ResponseType::BadOption),
        (
            get(CoapOption::Unknown(65001), &[&[]]),
            ResponseType::BadOption,
        ),
        (
            get(CoapOption::ContentFormat, &[&[1; 3]]),
            ResponseType::Content,
        ),
    ] {
        assert_eq!(code(&setup.ask(request.clone())), expected);
        if expected == ResponseType::BadOption {
            let mut quiet = request;
            quiet.header.set_type(MessageType::NonConfirmable);
            quiet.header.message_id = setup.next_id + 1000;
            setup.receive(&quiet);
            assert_eq!(setup.bootstrap.poll_transmit(setup.now), None);
        }
    }
}

#[test]
fn an_answer_that_is_not_understood_starts_no_bootstrap() {
    let mut setup = Setup::new();
    setup.start().unwrap();
    let request = setup.sent();
    let mut answer = reply(&request, ResponseType::Changed);
    answer.add_option(CoapOption::Unknown(65001), Vec::new());
    setup.receive(&answer);
    let expected = Failure::Transfer(blockwise::Failure::Option(65001));
    assert!(matches!(setup.event(), Event::Failed { failure, .. } if failure == expected));
}

#[test]
fn more_servers_than_the_device_can_have_are_refused() {
    let config = Config {
        max_servers: 2,
        ..Config::default()
    };
    let account = SecurityAccount::bootstrap(BOOTSTRAP_URI, Credentials::None);
    let mut setup = Setup::with(config, account);
    setup.access = Some(AccessControl::default());
    let mut setup = setup.accepted();
    for id in 1..=3 {
        setup.write_server(id, i64::from(id));
    }
    setup.refused_as(Inconsistency::TooManyServers);
    assert_eq!(setup.security.accounts.len(), 1);
    // The bootstrap server can take one back.
    assert_eq!(setup.delete("/0/3"), ResponseType::Deleted);
    assert_eq!(setup.finish(), ResponseType::Changed);
}

/// The name to ask a server for has to be known before the device has only that server.
#[cfg(feature = "certificates")]
#[test]
fn an_account_with_a_name_that_no_server_can_be_asked_for_is_refused() {
    let mut setup = Setup::new().accepted();
    setup.write_server(1, 101);
    assert_eq!(setup.finish(), ResponseType::Changed);
    let before = (setup.security.clone(), setup.server.clone());
    let sni = |name: &str| Node::new(Path::Resource(0, 1, 14), name.into());

    let longest_label = "a".repeat(63);
    let too_long = format!("{longest_label}a");
    for name in ["urn:dev:os:1", "192.0.2.1.", "two words", "a..b", &too_long] {
        setup.bootstrap.poll_event();
        let mut again = setup.accepted();
        assert_eq!(again.delete("/"), ResponseType::Deleted);
        again.write_server(1, 102);
        let answer = again.write("/0/1/14", &[sni(name)]);
        assert_eq!(answer, ResponseType::Changed);
        again.refused_as(Inconsistency::Object(0));
        let now = (again.security.clone(), again.server.clone());
        assert_eq!(now, before, "{name}");
        // The bootstrap server gives up, and the device still has the server from before.
        again.at(again.now + Duration::from_secs(300));
        assert!(matches!(again.event(), Event::Failed { .. }));
        let now = (again.security.clone(), again.server.clone());
        assert_eq!(now, before, "{name}");
        setup = again;
    }

    // It can also correct that. Without credentials nobody is asked for a name.
    for (name, mode) in [
        ("lwm2m.example.com", 0),
        ("192.0.2.1", 0),
        ("", 0),
        ("urn:dev:os:1", 3),
    ] {
        let mut setup = Setup::new().accepted();
        setup.write_server(1, 101);
        let answer = setup.write("/0/1/14", &[sni("two words")]);
        assert_eq!(answer, ResponseType::Changed);
        setup.refused_as(Inconsistency::Object(0));
        let mode = Node::new(Path::Resource(0, 1, 2), mode.into());
        assert_eq!(setup.write("/0/1/2", &[mode]), ResponseType::Changed);
        assert_eq!(setup.write("/0/1/14", &[sni(name)]), ResponseType::Changed);
        assert_eq!(setup.finish(), ResponseType::Changed);
        let given = setup.security.accounts[&1].handshake.server_name.clone();
        assert_eq!(given.unwrap_or_default(), name);
    }
}

#[test]
fn a_configuration_that_is_not_consistent_can_be_corrected() {
    let mut setup = Setup::started();
    setup.refused_as(Inconsistency::NoServer);

    assert_eq!(
        setup.write("/0/1", &security(1, 101)),
        ResponseType::Changed
    );
    setup.refused_as(Inconsistency::Unpaired(Path::Instance(0, 1)));
    assert_eq!(setup.write("/1/0", &server(0, 102)), ResponseType::Changed);
    setup.refused_as(Inconsistency::Unpaired(Path::Instance(0, 1)));
    setup.write_server(1, 101);
    setup.refused_as(Inconsistency::Unpaired(Path::Instance(1, 0)));
    assert_eq!(setup.write("/1/0", &server(0, 101)), ResponseType::Changed);
    setup.refused_as(Inconsistency::ShortServerId(Path::Instance(1, 1)));
    // Nothing is written with one that is out of its range.
    for id in [0, 65535, -1] {
        let written = setup.write("/1/0", &server(0, id));
        assert_eq!(written, ResponseType::BadRequest);
        setup.refused_as(Inconsistency::ShortServerId(Path::Instance(1, 1)));
    }
    assert_eq!(setup.delete("/1/0"), ResponseType::Deleted);
    assert_eq!(
        setup.write("/0/2", &security(2, 101)),
        ResponseType::Changed
    );
    setup.refused_as(Inconsistency::ShortServerId(Path::Instance(0, 2)));
    assert_eq!(setup.delete("/0/2"), ResponseType::Deleted);
    // It took the one with the same ID too.
    setup.write_server(1, 101);

    // A key that is no key.
    let key = Node::new(Path::Resource(0, 1, 5), Value::Opaque(Vec::new()));
    let opaque = DataFormat::Opaque;
    let written = setup.write_in(opaque, "/0/1/5", core::slice::from_ref(&key));
    assert_eq!(written, ResponseType::Changed);
    setup.refused_as(Inconsistency::Object(0));
    assert_eq!(setup.security.accounts.len(), 1);

    setup.write_server(1, 101);
    assert_eq!(setup.finish(), ResponseType::Changed);
    assert!(matches!(setup.event(), Event::Finished { .. }));
}

/// LwM2M Core 1.1, table E.1-2.
#[test]
fn the_security_object_takes_what_is_in_the_ranges_of_its_table() {
    let uri = |length: usize| format!("coaps://{}", "a".repeat(length - 8));
    let cases: [(u16, Value, Value); 5] = [
        (0, uri(256).as_str().into(), uri(255).as_str().into()),
        (2, 5.into(), 0.into()),
        (10, 65535.into(), 65534.into()),
        (11, (-1).into(), 0.into()),
        (12, (-1).into(), 0.into()),
    ];
    let bootstrap_server = |resource, value: Value| {
        let mut nodes = new_bootstrap_account(5);
        nodes.retain(|node| node.path != Path::Resource(0, 5, resource));
        nodes.push(Node::new(Path::Resource(0, 5, resource), value));
        nodes
    };
    for (resource, wrong, right) in cases {
        let mut setup = Setup::started();
        setup.write_server(1, 65534);
        for (value, is_right) in [(wrong, false), (right, true)] {
            // The times are for the account of a bootstrap server.
            let (path, nodes) = match resource {
                11 | 12 => ("/0/5".into(), bootstrap_server(resource, value)),
                _ => {
                    let path = Path::Resource(0, 1, resource);
                    (path.to_string(), vec![Node::new(path, value)])
                }
            };
            // The table has a range for the first two. That for the third is not in the definition.
            let is_taken = is_right || resource > 2;
            let answer = match is_taken {
                true => ResponseType::Changed,
                false => ResponseType::BadRequest,
            };
            assert_eq!(setup.write(&path, &nodes), answer, "{resource}");
            if is_right {
                assert_eq!(setup.finish(), ResponseType::Changed, "{resource}");
            } else if is_taken {
                setup.refused_as(match resource {
                    10 => Inconsistency::ShortServerId(Path::Instance(0, 1)),
                    _ => Inconsistency::Object(0),
                });
            }
        }
    }
    // One of a server that has no Short Server ID.
    let mut setup = Setup::started();
    setup.write_server(1, 101);
    let mut nodes = security(1, 101);
    nodes.pop();
    assert_eq!(setup.write("/0/1", &nodes), ResponseType::Changed);
    setup.refused_as(Inconsistency::ShortServerId(Path::Instance(0, 1)));
}

#[test]
fn a_server_that_is_to_be_reached_over_oscore_is_not_reached_without() {
    let mut setup = Setup::started();
    setup.write_server(1, 101);
    let link = Node::new(Path::Resource(0, 1, 17), Value::ObjectLink(21, 0));
    assert_eq!(
        setup.write("/0/1/17", core::slice::from_ref(&link)),
        ResponseType::Changed
    );
    setup.refused_as(Inconsistency::Object(0));
}

#[test]
fn access_rights_for_several_servers_need_an_access_control_object() {
    let rights = [Node::new(Path::Resource(2, 0, 3), 101.into())];
    for (supported, servers, finished) in [(false, 1, true), (false, 2, false), (true, 2, true)] {
        let mut setup = Setup::new();
        setup.access = supported.then(AccessControl::default);
        let mut setup = setup.accepted();
        for id in 1..=servers {
            setup.write_server(id, id.into());
        }
        let written = setup.write("/2/0", &rights) == ResponseType::Changed;
        assert_eq!(written, supported);
        if finished {
            assert_eq!(setup.finish(), ResponseType::Changed);
        } else {
            setup.refused_as(Inconsistency::AccessControl);
        }
    }
}

/// The nodes of the account of another bootstrap server.
fn new_bootstrap_account(instance: u16) -> Vec<Node> {
    let mut nodes = security(instance, 0);
    nodes[1].value = true.into();
    nodes.pop();
    nodes.push(Node::new(Path::Resource(0, instance, 12), 30.into()));
    nodes
}

#[test]
fn a_new_bootstrap_account_takes_the_place_of_the_one_there_is() {
    let mut setup = Setup::started();
    setup.write_server(1, 101);
    let new = new_bootstrap_account(2);
    assert_eq!(setup.write("/0/2", &new), ResponseType::Changed);
    let more = new_bootstrap_account(3);
    assert_eq!(setup.write("/0/3", &more), ResponseType::Changed);
    setup.refused_as(Inconsistency::BootstrapServers);
    assert_eq!(setup.delete("/0/3"), ResponseType::Deleted);
    assert_eq!(setup.finish(), ResponseType::Changed);
    match setup.event() {
        Event::Finished {
            changes,
            account_timeout,
            ..
        } => {
            assert_eq!(changes.of(0).unwrap()[&0], Change::Delete);
            assert_eq!(account_timeout, Some(Duration::from_secs(30)));
        }
        other => panic!("{other:?}"),
    }
    assert!(setup.security.accounts.keys().eq([&1, &2]));
    assert!(setup.security.accounts[&2].is_bootstrap);

    let purged = setup.call(|_, objects, _| purge_account(objects)).unwrap();
    assert_eq!(purged.of(0).unwrap()[&2], Change::Delete);
    assert!(setup.security.accounts.keys().eq([&1]));
    assert_eq!(setup.call(|_, objects, _| purge_account(objects)), None);
    assert_eq!(setup.start(), Err(NoAccount));
}

#[test]
fn the_bootstrap_server_can_renew_its_own_account() {
    let mut setup = Setup::started();
    setup.write_server(1, 101);
    let new = new_bootstrap_account(0);
    assert_eq!(setup.write("/0/0", &new), ResponseType::Changed);
    assert_eq!(setup.finish(), ResponseType::Changed);
    assert_eq!(setup.security.accounts[&0].uri, URI);
    assert_eq!(setup.security.accounts[&0].account_timeout, Some(30));
}

#[test]
fn keys_are_not_in_any_debug_output() {
    let mut setup = Setup::started();
    setup.write_server(1, 101);
    assert_eq!(setup.finish(), ResponseType::Changed);
    let shown = format!("{:?} {:?}", setup.event(), setup.security);
    assert!(shown.contains("Replace{0, 1, 2, 3, 4, 5, 10}"), "{shown}");
    assert!(shown.contains("PreSharedKey"), "{shown}");
    // As text and as the numbers of its bytes.
    assert!(
        !shown.contains("SECRET") && !shown.contains("83, 69"),
        "{shown}"
    );
}

/// LwM2M 1.0.2, appendix E.
#[test]
fn a_device_of_1_0_does_not_have_the_resources_of_1_1() {
    let after = |version, path: &str, node: Node| {
        let config = Config {
            version,
            ..Config::default()
        };
        let account = SecurityAccount::bootstrap(BOOTSTRAP_URI, Credentials::None);
        let mut setup = Setup::with(config, account);
        setup.more = ours();
        let mut setup = setup.accepted();
        setup.write_server(1, 101);
        let Path::Resource(object, instance, id) = node.path else {
            panic!("it is a resource");
        };
        let alone = setup.write_in(DataFormat::Tlv, path, slice::from_ref(&node));
        let unknown = Node::new(Path::Resource(object, instance, 999), node.value.clone());
        let at_unknown = unknown.path.to_string();
        let missing = setup.write_in(DataFormat::Tlv, &at_unknown, &[unknown]);
        assert_eq!(setup.finish(), ResponseType::Changed);
        let value = setup.call(|_, objects, _| {
            let object = view::find(objects, object).unwrap();
            object.has(instance, id)
        });
        (alone, missing, value)
    };
    for node in [
        Node::new(Path::Resource(1, 1, 13), Value::Unsigned(1)),
        Node::new(Path::Resource(1, 1, 23), true.into()),
        of(4, 11, 3),
        of(4, 12, 5),
    ] {
        let path = node.path.to_string();
        let (alone, missing, is_there) = after(ProtocolVersion::V1_0, &path, node.clone());
        assert_eq!(alone, missing, "{path}");
        assert_ne!(alone, ResponseType::Changed, "{path}");
        assert!(!is_there, "{path}");
        let (alone, _, is_there) = after(ProtocolVersion::V1_1, &path, node);
        assert_eq!((alone, is_there), (ResponseType::Changed, true), "{path}");
    }
}

/// LwM2M Core 1.1.1 and LwM2M 1.0.2, appendix E.4.
#[test]
fn a_bootstrap_server_cannot_give_the_device_another_binding() {
    let finish = |binding: Option<&str>, written: &str| {
        let config = Config {
            binding: binding.map(Into::into),
            ..Config::default()
        };
        let account = SecurityAccount::bootstrap(BOOTSTRAP_URI, Credentials::None);
        let mut setup = Setup::with(config, account).accepted();
        setup.write_server(1, 101);
        let answer = setup.write("/3/0/16", &[of(3, 16, written)]);
        assert_eq!(answer, ResponseType::Changed);
        let is_done = match setup.finish() {
            ResponseType::Changed => true,
            _ => {
                setup.refused_as(Inconsistency::Object(3));
                false
            }
        };
        // It has its own all the same.
        assert_eq!(setup.holds(3, 16), Some(binding.unwrap_or("U").into()));
        is_done
    };
    for (own, written, expected) in [
        (Some("U"), "U", true),
        (Some("U"), "UQ", false),
        (Some("U"), "UT", false),
        (Some("U"), "S", false),
        (Some("UQ"), "UQ", true),
        (Some("UQ"), "U", false),
        (Some("UT"), "TU", true),
        // It does not know what the client has.
        (None, "UQ", true),
        (None, "S", false),
    ] {
        assert_eq!(finish(own, written), expected, "{own:?} {written}");
    }
}

#[test]
fn a_device_of_1_0_says_less() {
    let config = Config {
        version: ProtocolVersion::V1_0,
        ..Config::default()
    };
    let account = SecurityAccount::bootstrap(BOOTSTRAP_URI, Credentials::None);
    let mut setup = Setup::with(config, account);
    setup.start().unwrap();
    let request = setup.sent();
    assert_eq!(queries(&request), ["ep=dev"]);
    setup.receive(&reply(&request, ResponseType::Changed));
    setup.write_server(1, 101);
    assert_eq!(setup.discover("/0"), "</>;lwm2m=1.0,</0/0>,</0/1>;ssid=101");
    let lifetime = Node::new(Path::Resource(1, 0, 1), Value::Integer(60));
    let written = setup.write_in(DataFormat::Json, "/1/0", &[lifetime]);
    assert_eq!(written, ResponseType::Changed);
}

#[test]
fn a_bootstrap_takes_a_binding_without_udp_from_1_1_on() {
    use ProtocolVersion::{V1_0, V1_1};
    for (version, binding, is_taken) in [
        (V1_1, "U", true),
        (V1_1, "UT", true),
        (V1_1, "T", true),
        (V1_1, "S", true),
        (V1_1, "N", true),
        (V1_1, "TN", true),
        (V1_1, "TQ", false),
        (V1_1, "Q", false),
        (V1_1, "TT", false),
        (V1_1, "x", false),
        (V1_1, "", false),
        (V1_0, "U", true),
        (V1_0, "UQ", true),
        (V1_0, "S", false),
        (V1_0, "SQ", false),
        (V1_0, "T", false),
    ] {
        let config = Config {
            version,
            ..Config::default()
        };
        let account = SecurityAccount::bootstrap(BOOTSTRAP_URI, Credentials::None);
        let mut setup = Setup::with(config, account).accepted();
        setup.write_server(1, 101);
        let text = Node::new(Path::Resource(1, 1, 7), Value::String(binding.into()));
        assert_eq!(setup.write("/1/1/7", &[text]), ResponseType::Changed);
        if is_taken {
            let case = format!("{version} {binding}");
            assert_eq!(setup.finish(), ResponseType::Changed, "{case}");
            let held = setup.server.accounts[&1].binding.as_deref();
            assert_eq!(held, Some(binding), "{case}");
        } else {
            setup.refused_as(Inconsistency::Object(1));
            assert!(setup.server.accounts.is_empty());
        }
    }
}

#[test]
fn garbage_from_the_network_does_no_harm() {
    let mut setup = Setup::started();
    let mut state = 1u32;
    for length in 0..400 {
        let mut datagram: Vec<u8> = (0..length % 64)
            .map(|_| {
                state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                (state >> 16) as u8
            })
            .collect();
        // Half are a request to the Security object with garbage in it.
        if length % 2 == 0 {
            let mut request = request(RequestType::Put, "/0");
            request.header.message_id = length;
            request.add_option_as(CoapOption::ContentFormat, OptionValueU16(11542));
            request.payload = datagram;
            datagram = request.to_bytes().unwrap();
        }
        setup.call(|bootstrap, objects, now| bootstrap.receive(&datagram, objects, now));
        while setup.bootstrap.poll_transmit(setup.now).is_some() {}
    }
    assert_eq!(setup.finish(), ResponseType::NotAcceptable);
}

#[cfg(feature = "access-control")]
mod rights {
    use super::*;
    use crate::objects::{AccessControl, AccessControlInstance as Rights, AccessRights};

    const ALL: AccessRights = AccessRights::from_bits(0b1111);

    /// Lights that can be configured, of which it only holds which there are.
    struct Lights(Vec<u16>);

    const LIGHTS: Definition<'static> = Definition::new(
        3311,
        &[Resource::read_write(5850, ValueType::Boolean).mandatory()],
    )
    .multiple()
    .configurable();

    impl Object for Lights {
        fn definition(&self) -> Definition<'_> {
            LIGHTS
        }

        fn instances(&self) -> Vec<u16> {
            self.0.clone()
        }

        fn read(&mut self, _: u16, _: u16, _: &mut Request<Contents>) -> Result<Contents, Error> {
            Ok(true.into())
        }

        fn accepts(&self, _: &BTreeMap<u16, Change>) -> bool {
            true
        }

        fn configure(&mut self, changes: BTreeMap<u16, Change>) {
            for (instance, change) in changes {
                self.0.retain(|there| *there != instance);
                if change != Change::Delete {
                    self.0.push(instance);
                }
            }
        }

        fn delete(&mut self, _instance: u16, _request: &mut Request) -> Result<(), Error> {
            Err(Error::NotAllowed)
        }
    }

    /// A device with these rights and four lights, which knows servers 101 and 102 (as instances 1
    /// and 2) and is configured anew. It keeps rights, and has no other protection.
    fn setup(rights: &[Rights]) -> Setup {
        setup_with(keeps_rights(), rights)
    }

    fn keeps_rights() -> Config {
        Config {
            keep_rights: true,
            ..Config::default()
        }
    }

    /// The same as the specification has it.
    fn by_the_letter(rights: &[Rights]) -> Setup {
        setup_with(Config::default(), rights)
    }

    fn setup_with(config: Config, rights: &[Rights]) -> Setup {
        idle(config, rights).accepted()
    }

    /// The same, but nobody has begun yet.
    fn idle(config: Config, rights: &[Rights]) -> Setup {
        let mut access = AccessControl::default();
        for rights in rights {
            access.put(rights.clone());
        }
        let account = SecurityAccount::bootstrap(BOOTSTRAP_URI, Credentials::None);
        let mut setup = Setup::with(config, account);
        for (instance, id) in [(1, 101), (2, 102)] {
            let account = SecurityAccount::server(id, URI, Credentials::None);
            setup.security.accounts.insert(instance, account);
            let account = ServerInstance::new(id, 600);
            setup.server.accounts.insert(instance, account);
        }
        setup.more = vec![Box::new(access), Box::new(Lights(vec![0, 1, 2, 3]))];
        setup
    }

    /// What there is after the bootstrap server is done, and which lights it deleted.
    fn finished(mut setup: Setup) -> (Vec<Rights>, Vec<u16>) {
        assert_eq!(setup.finish(), ResponseType::Changed);
        let Event::Finished { changes, .. } = setup.event() else {
            panic!("it is not done");
        };
        let deleted = changes.of(3311).into_iter().flatten();
        let deleted = deleted.map(|(instance, change)| {
            assert_eq!(change, &Change::Delete);
            *instance
        });
        let deleted = deleted.collect();
        let access = setup.more[0].access_control().unwrap();
        (access.instances.values().cloned().collect(), deleted)
    }

    /// LwM2M Core 1.1.1, section 6.1.7.5.
    #[test]
    fn an_instance_that_is_written_whole_has_no_rights_but_those_in_it() {
        let mut access = AccessControl::default();
        let rights = Rights::new(3311, 0, 101).grant(102, AccessRights::READ);
        access.instances.insert(0, rights);
        let whole = Values::from([(0, 3311.into()), (1, 0.into()), (3, 101.into())]);
        let changes = BTreeMap::from([(0, Change::Replace(whole))]);
        assert!(access.has(0, 2) && access.accepts(&changes));
        access.configure(changes);
        assert!(access.instances.contains_key(&0) && !access.has(0, 2));
    }

    #[test]
    fn a_bootstrap_server_writes_and_reads_access_rights() {
        let mut setup = setup(&[]);
        let of = |resource, value: i64| Node::new(Path::Resource(2, 4, resource), value.into());
        let right =
            |server, bits: i64| Node::new(Path::ResourceInstance(2, 4, 2, server), bits.into());
        let nodes = [
            of(0, 3311),
            of(1, 1),
            right(0, 1),
            right(102, 3),
            of(3, 101),
        ];
        assert_eq!(setup.write("/2/4", &nodes), ResponseType::Changed);
        let format = DataFormat::SenmlCbor;
        for path in ["/2", "/2/4"] {
            let answer = setup.get(path, format.content_format());
            assert_eq!(code(&answer), ResponseType::Content);
            let kind = |_, _| Some(ValueType::Integer);
            let path = path.parse().unwrap();
            let read = format.decode(path, &answer.payload, DecodeOptions::default(), kind);
            assert_eq!(read.unwrap(), nodes);
        }
        let written = Rights::new(3311, 1, 101).grant(0, AccessRights::READ);
        let written = written.grant(102, AccessRights::READ | AccessRights::WRITE);
        assert_eq!(finished(setup), (vec![written], vec![]));
    }

    /// What gives an owner all rights to an instance.
    fn about(id: u16, object: i64, instance: i64, owner: i64) -> [Node; 3] {
        let of =
            move |resource, value: i64| Node::new(Path::Resource(2, id, resource), value.into());
        [of(0, object), of(1, instance), of(3, owner)]
    }

    /// The setup with our objects of one instance too, whose bootstrap server replaces server 101
    /// with 103.
    fn moved(rights: &[Rights], more: impl FnOnce(&mut Setup)) -> Setup {
        let mut setup = idle(keeps_rights(), rights);
        setup.more.extend(ours());
        let mut setup = setup.accepted();
        more(&mut setup);
        assert_eq!(setup.delete("/0/1"), ResponseType::Deleted);
        setup.write_server(3, 103);
        setup
    }

    #[test]
    fn what_the_device_brings_stays_without_rights_when_its_server_goes() {
        let rights = [Rights::new(4, 0, 101), Rights::new(3, 0, 102)];
        let mut setup = moved(&rights, |_| {});
        assert_eq!(setup.finish(), ResponseType::Changed);
        assert_eq!(setup.instances(4), [0]);
        let access = setup.more[0].access_control().unwrap();
        // Nobody has any, as there is nothing about it and the object is not empty.
        assert!(access.instances.values().eq([&rights[1]]));
    }

    #[test]
    fn an_instance_stays_with_new_rights_whenever_these_are_written() {
        let rights = [Rights::new(4, 0, 101), Rights::new(3311, 1, 101)];
        let write = |setup: &mut Setup| {
            for (path, nodes) in [
                ("/2/8", about(8, 4, 0, 103)),
                ("/2/9", about(9, 3311, 1, 103)),
            ] {
                assert_eq!(setup.write(path, &nodes), ResponseType::Changed);
            }
        };
        for is_first in [true, false] {
            let mut setup = moved(&rights, |setup| {
                if is_first {
                    write(setup)
                }
            });
            if !is_first {
                write(&mut setup);
            }
            let written = vec![Rights::new(4, 0, 103), Rights::new(3311, 1, 103)];
            assert_eq!(finished(setup), (written, vec![]));
        }
    }

    #[test]
    fn what_a_bootstrap_server_wrote_stays_when_its_server_goes() {
        let rights = [
            Rights::new(3311, 1, 101),
            Rights::new(3311, 2, 101),
            Rights::new(3, 0, 102),
        ];
        let light = [Node::new(Path::Resource(3311, 1, 5850), true.into())];
        let write = |setup: &mut Setup| {
            assert_eq!(setup.write("/3311/1", &light), ResponseType::Changed);
            let signal = [of(4, 2, -80)];
            assert_eq!(setup.write("/4/0/2", &signal), ResponseType::Changed);
        };
        for is_first in [true, false] {
            let mut setup = moved(&rights, |setup| {
                if is_first {
                    write(setup)
                }
            });
            if !is_first {
                write(&mut setup);
            }
            assert_eq!(setup.finish(), ResponseType::Changed);
            let Event::Finished { changes, .. } = setup.event() else {
                panic!("it is not done");
            };
            let lights = changes.of(3311).unwrap();
            assert!(matches!(lights[&1], Change::Replace(_)));
            assert_eq!(lights[&2], Change::Delete);
            assert_eq!(setup.holds(4, 2), Some((-80).into()));
            let access = setup.more[0].access_control().unwrap();
            assert!(access.instances.values().eq([&rights[2]]));
        }
    }

    fn rights_of(ids: &[u16]) -> Vec<Node> {
        let of = |id: &u16| Node::new(Path::ResourceInstance(2, 0, 2, *id), 1.into());
        ids.iter().map(of).collect()
    }

    #[test]
    fn a_bootstrap_server_can_write_17_rights_and_those_of_servers_with_an_account() {
        let others: Vec<u16> = (200..218).collect();
        let both = [101, 102];
        let mut setup = setup(&[Rights::new(3311, 1, 101)]);
        let too_many = [&others[..], &both].concat();
        // Also when they have come over the limit before.
        let with = |ids: &[u16]| {
            let own = Rights::new(3311, 1, 101);
            (ids.iter()).fold(own, |rights, id| rights.grant(*id, AccessRights::READ))
        };
        let access = setup.more[0].access_control().unwrap();
        access.instances.insert(0, with(&too_many));
        let refused = setup.write("/2/0/2", &rights_of(&too_many));
        assert_eq!(refused, ResponseType::RequestEntityTooLarge);
        let most = [&others[1..], &both].concat();
        // The accounts may come after the rights.
        assert_eq!(setup.delete("/0"), ResponseType::Deleted);
        let written = [&about(0, 3311, 1, 101)[..], &rights_of(&most)].concat();
        assert_eq!(setup.write("/2/0", &written), ResponseType::Changed);
        setup.write_server(1, 101);
        setup.write_server(2, 102);
        assert_eq!(finished(setup).0, [with(&most)]);
    }

    /// The client adds the rights of each new owner, and the bootstrap server writes as many as it can
    /// in their place.
    #[test]
    fn rights_do_not_grow_with_each_bootstrap() {
        let mut setup = setup(&[Rights::new(3311, 1, 101).grant(0, AccessRights::READ)]);
        for round in 0..30u16 {
            let count = |setup: &mut Setup| {
                let access = setup.more[0].access_control().unwrap();
                access.instances[&0].rights.len()
            };
            let there = u16::try_from(count(&mut setup)).unwrap();
            let mut writes = [there.max(17), 17].into_iter().map(|count| {
                let ids: Vec<u16> = [0].into_iter().chain(1000..1000 + count - 1).collect();
                setup.write("/2/0/2", &rights_of(&ids))
            });
            assert!(writes.any(|answer| answer == ResponseType::Changed));
            // Its owner goes, and another comes.
            let (old, new) = (1 + round % 2, 101 + round);
            assert_eq!(setup.delete(&format!("/0/{old}")), ResponseType::Deleted);
            setup.write_server(old, i64::from(new) + 2);
            assert_eq!(setup.finish(), ResponseType::Changed);
            assert!(
                count(&mut setup) <= 18,
                "{} in round {round}",
                count(&mut setup)
            );
            while setup.bootstrap.poll_event().is_some() {}
            setup = setup.accepted();
        }
    }

    #[test]
    fn rights_that_contradict_each_other_are_not_consistent() {
        let about = |id, instance: i64| {
            let of = move |resource, value: i64| {
                Node::new(Path::Resource(2, id, resource), value.into())
            };
            [of(0, 3311), of(1, instance), of(3, 101)]
        };
        let mut setup = setup(&[Rights::new(3311, 0, 102)]);
        assert_eq!(setup.write("/2/7", &about(7, 0)), ResponseType::Changed);
        setup.refused_as(Inconsistency::Object(2));
    }

    #[test]
    fn a_server_whose_account_is_deleted_leaves_no_rights() {
        let there = [
            // Only it had access, so nobody else can delete it.
            Rights::new(3311, 0, 101),
            // Of another, and not its own any more.
            Rights::new(3311, 1, 102).grant(101, ALL),
            // 103 may do more, but has no account.
            Rights::new(3311, 2, 101)
                .grant(102, AccessRights::WRITE)
                .grant(103, ALL),
            // The default is for the others too.
            Rights::new(3311, 3, 101).grant(0, AccessRights::READ),
            // The Device object is not deleted, but nobody has rights to it.
            Rights::new(3, 0, 101),
            Rights::to_create(3311)
                .grant(101, AccessRights::CREATE)
                .grant(102, AccessRights::CREATE),
            Rights::to_create(3300).grant(101, AccessRights::CREATE),
            // The default does not let anyone create, and is to stay the default.
            Rights::new(3301, 65535, 101).grant(0, AccessRights::CREATE),
        ];
        let expected = [
            Rights::new(3311, 1, 102),
            Rights::new(3311, 2, 102)
                .grant(102, AccessRights::WRITE)
                .grant(103, ALL),
            // As the owner it would have all without its own.
            Rights::new(3311, 3, 102)
                .grant(0, AccessRights::READ)
                .grant(102, AccessRights::READ),
            Rights::to_create(3311).grant(102, AccessRights::CREATE),
            Rights::to_create(3301).grant(0, AccessRights::CREATE),
        ];
        let mut protected = setup(&there);
        assert_eq!(protected.delete("/0/1"), ResponseType::Deleted);
        assert_eq!(finished(protected), (expected.to_vec(), vec![0]));

        // By the letter only what it owns goes.
        let mut expected = expected.to_vec();
        expected.insert(4, Rights::to_create(3300));
        let mut setup = by_the_letter(&there);
        assert_eq!(setup.delete("/0/1"), ResponseType::Deleted);
        assert_eq!(finished(setup), (expected, vec![0]));
    }

    /// What the rights and the lights are after a bootstrap that changes neither.
    fn is_kept(setup: Setup, rights: &[Rights]) {
        assert_eq!(finished(setup), (rights.to_vec(), vec![]));
    }

    #[test]
    fn a_server_whose_account_is_written_again_keeps_its_rights() {
        let rights = [
            Rights::new(3, 0, 101).grant(102, AccessRights::READ),
            Rights::new(3311, 1, 101),
        ];
        for deleted in [&["/0"][..], &["/0/1", "/0/2"], &["/0", "/1"]] {
            let mut setup = setup(&rights);
            for path in deleted {
                assert_eq!(setup.delete(path), ResponseType::Deleted);
            }
            // As other instances than before.
            setup.write_server(4, 101);
            setup.write_server(3, 102);
            is_kept(setup, &rights);
        }
        // Only one of them comes back.
        let mut setup = setup(&rights);
        assert_eq!(setup.delete("/0"), ResponseType::Deleted);
        setup.write_server(1, 102);
        let left = Rights::new(3, 0, 102).grant(102, AccessRights::READ);
        assert_eq!(finished(setup), (vec![left], vec![1]));
    }

    #[test]
    fn the_rights_go_with_the_account_also_when_it_is_written_again() {
        let rights = [Rights::new(3311, 1, 101), Rights::new(3311, 2, 102)];
        for path in ["/0", "/0/1"] {
            let mut setup = by_the_letter(&rights);
            assert_eq!(setup.delete(path), ResponseType::Deleted);
            setup.write_server(1, 101);
            setup.write_server(2, 102);
            let (left, deleted) = finished(setup);
            match path {
                "/0" => assert_eq!((left, deleted), (vec![], vec![1, 2])),
                _ => assert_eq!((left, deleted), (vec![rights[1].clone()], vec![1])),
            }
        }
    }

    #[test]
    fn rights_that_are_written_after_the_account_is_deleted_stay() {
        let mut setup = by_the_letter(&[Rights::new(3311, 1, 101), Rights::new(3, 0, 102)]);
        assert_eq!(setup.delete("/0/1"), ResponseType::Deleted);
        let light = [Node::new(Path::Resource(3311, 1, 5850), true.into())];
        assert_eq!(setup.write("/3311/1", &light), ResponseType::Changed);
        let rights = about(8, 3311, 1, 101);
        assert_eq!(setup.write("/2/8", &rights), ResponseType::Changed);
        setup.write_server(1, 101);
        assert_eq!(setup.finish(), ResponseType::Changed);
        let Event::Finished { changes, .. } = setup.event() else {
            panic!("it is not done");
        };
        assert!(matches!(changes.of(3311).unwrap()[&1], Change::Replace(_)));
        let access = setup.more[0].access_control().unwrap();
        let expected = [Rights::new(3, 0, 102), Rights::new(3311, 1, 101)];
        assert!(access.instances.values().eq(&expected));
    }

    #[test]
    fn what_only_a_deleted_server_could_get_to_goes_but_for_the_device_object() {
        let rights = [
            Rights::new(4, 0, 101),
            Rights::new(3, 0, 101),
            Rights::new(6, 0, 102),
        ];
        let mut setup = idle(Config::default(), &rights);
        setup.more.extend(ours());
        let mut setup = setup.accepted();
        assert_eq!(setup.delete("/0/1"), ResponseType::Deleted);
        assert_eq!(setup.finish(), ResponseType::Changed);
        assert!(setup.instances(4).is_empty());
        assert_eq!(setup.instances(3), [0]);
        assert_eq!(setup.instances(6), [0]);
        let access = setup.more[0].access_control().unwrap();
        assert!(access.instances.values().eq([&rights[2]]));
    }

    #[test]
    fn the_last_rights_can_be_deleted_one_by_one_and_go_with_an_account() {
        let rights = [Rights::new(3, 0, 101), Rights::new(3311, 1, 101)];
        let mut setup = by_the_letter(&rights);
        for path in ["/2/0", "/2/1"] {
            assert_eq!(setup.delete(path), ResponseType::Deleted);
        }
        is_kept(setup, &[]);

        let mut setup = by_the_letter(&rights);
        assert_eq!(setup.delete("/0/1"), ResponseType::Deleted);
        assert_eq!(finished(setup), (vec![], vec![1]));
    }

    #[test]
    fn a_server_that_another_takes_the_place_of_leaves_no_rights() {
        let others = Rights::new(3311, 1, 102);
        for setup in [setup, by_the_letter] {
            let mut setup = setup(&[Rights::new(3311, 0, 101), others.clone()]);
            setup.write_server(1, 103);
            assert_eq!(finished(setup), (vec![others.clone()], vec![0]));
        }
    }

    #[test]
    fn a_server_that_is_replaced_without_a_delete_takes_nothing_with_it_that_was_written() {
        let rights = [
            Rights::new(4, 0, 101),
            Rights::new(3311, 1, 101),
            Rights::new(3, 0, 102),
        ];
        for config in [Config::default(), keeps_rights()] {
            let mut setup = idle(config, &rights);
            setup.more.extend(ours());
            let mut setup = setup.accepted();
            let light = [Node::new(Path::Resource(3311, 1, 5850), true.into())];
            assert_eq!(setup.write("/3311/1", &light), ResponseType::Changed);
            setup.write_server(1, 103);
            assert_eq!(setup.finish(), ResponseType::Changed);
            let Event::Finished { changes, .. } = setup.event() else {
                panic!("it is not done");
            };
            let lights = changes.of(3311).unwrap();
            assert!(matches!(lights[&1], Change::Replace(_)));
            // It is the only one that the device has.
            assert_eq!(setup.instances(4), [0]);
            let access = setup.more[0].access_control().unwrap();
            assert!(access.instances.values().eq([&rights[2]]));
        }
    }

    #[test]
    fn a_server_that_is_replaced_without_a_delete_does_not_open_the_device() {
        for setup in [setup, by_the_letter] {
            let mut setup = setup(&[Rights::new(3311, 1, 101)]);
            setup.write_server(1, 103);
            setup.refused_as(Inconsistency::AccessControl);
            setup.refused_as(Inconsistency::AccessControl);
            assert_eq!(
                setup.write("/2/5", &about(5, 3, 0, 103)),
                ResponseType::Changed
            );
            assert_eq!(finished(setup), (vec![Rights::new(3, 0, 103)], vec![1]));
        }
    }

    #[test]
    fn what_a_bootstrap_server_has_written_does_not_go_with_an_account_that_it_deletes_then() {
        let others = Rights::new(3, 0, 102);
        let rights = [
            Rights::new(3311, 1, 101),
            Rights::new(3311, 2, 101),
            others.clone(),
        ];
        for is_back in [true, false] {
            let mut setup = by_the_letter(&rights);
            let light = [Node::new(Path::Resource(3311, 1, 5850), true.into())];
            assert_eq!(setup.write("/3311/1", &light), ResponseType::Changed);
            let written = setup.write("/2/9", &about(9, 3311, 3, 101));
            assert_eq!(written, ResponseType::Changed);
            assert_eq!(setup.delete("/0/1"), ResponseType::Deleted);
            if is_back {
                setup.write_server(1, 101);
            }
            assert_eq!(setup.finish(), ResponseType::Changed);
            let Event::Finished { changes, .. } = setup.event() else {
                panic!("it is not done");
            };
            let lights = changes.of(3311).unwrap();
            assert!(matches!(lights[&1], Change::Replace(_)));
            assert_eq!(lights[&2], Change::Delete);
            assert_eq!(lights.contains_key(&3), !is_back);
            let access = setup.more[0].access_control().unwrap();
            let mut left = vec![others.clone()];
            left.extend(is_back.then(|| Rights::new(3311, 3, 101)));
            assert!(access.instances.values().eq(&left));
        }
    }

    #[test]
    fn rights_that_nobody_owns_stay_empty_when_the_only_server_that_has_any_is_deleted() {
        for rights in [
            Rights::to_create(3311).grant(101, AccessRights::CREATE),
            Rights::new(3311, 0, u16::MAX).grant(101, ALL),
        ] {
            let mut setup = by_the_letter(slice::from_ref(&rights));
            assert_eq!(setup.delete("/0/1"), ResponseType::Deleted);
            setup.write_server(1, 101);
            let empty = Rights::new(3311, rights.instance, u16::MAX);
            assert_eq!(finished(setup), (vec![empty], vec![]));

            // With the setting it has them again.
            let mut setup = setup_with(keeps_rights(), slice::from_ref(&rights));
            assert_eq!(setup.delete("/0/1"), ResponseType::Deleted);
            setup.write_server(1, 101);
            is_kept(setup, &[rights]);
        }
    }

    #[test]
    fn a_bootstrap_is_refused_that_would_take_all_rights_away_by_the_way() {
        let rights = [Rights::new(3311, 0, 101), Rights::new(3, 0, 101)];
        let mut setup = setup(&rights);
        assert_eq!(setup.delete("/0/1"), ResponseType::Deleted);
        setup.refused_as(Inconsistency::AccessControl);
        // The same once more: nothing of the first time is left.
        setup.refused_as(Inconsistency::AccessControl);
        // Not even when it has deleted a part.
        assert_eq!(setup.delete("/2/1"), ResponseType::Deleted);
        setup.refused_as(Inconsistency::AccessControl);
        // It says who may do something.
        let of = |resource, value: i64| Node::new(Path::Resource(2, 5, resource), value.into());
        let nodes = [of(0, 3), of(1, 0), of(3, 102)];
        assert_eq!(setup.write("/2/5", &nodes), ResponseType::Changed);
        assert_eq!(finished(setup), (vec![Rights::new(3, 0, 102)], vec![0]));
    }

    #[test]
    fn a_refused_bootstrap_goes_on_with_the_rights_as_they_were() {
        let rights = [Rights::new(3311, 0, 101)];
        let mut setup = setup(&rights);
        assert_eq!(setup.delete("/0/1"), ResponseType::Deleted);
        setup.refused_as(Inconsistency::AccessControl);
        setup.write_server(1, 101);
        is_kept(setup, &rights);
    }

    #[test]
    fn a_bootstrap_server_can_give_every_server_all_rights() {
        for path in ["/2", "/"] {
            let mut setup = setup(&[Rights::new(3, 0, 101)]);
            assert_eq!(setup.delete(path), ResponseType::Deleted);
            setup.write_server(1, 101);
            setup.write_server(2, 102);
            let (rights, _) = finished(setup);
            assert_eq!(rights, []);
        }
    }

    /// What there is to write for an instance to say that this server owns the Device object.
    fn owned_by(id: u16, owner: Value) -> [Node; 3] {
        let of = |resource, value| Node::new(Path::Resource(2, id, resource), value);
        [of(0, 3.into()), of(1, 0.into()), of(3, owner)]
    }

    /// With it a bootstrap server cannot write much.
    fn small_config(keep_rights: bool) -> Config {
        let mut config = Config {
            max_values: 64,
            keep_rights,
            ..Config::default()
        };
        config.transfers.max_request_body = 1000;
        config
    }

    /// One that keeps rights and one that does not.
    fn small(rights: &[Rights]) -> [Setup; 2] {
        [true, false].map(|keeps| setup_with(small_config(keeps), rights))
    }

    /// Each way that a write of rights is refused.
    const REFUSED: [fn(&mut Setup); 3] = [
        |setup| {
            let nodes = owned_by(0, "nobody".into());
            assert_eq!(setup.write("/2/0", &nodes), ResponseType::BadRequest);
        },
        |setup| {
            let nodes: Vec<_> = (0..30).flat_map(|id| owned_by(id, 101.into())).collect();
            let refused = setup.write("/2", &nodes);
            assert_eq!(refused, ResponseType::RequestEntityTooLarge);
        },
        // The session never hears of this one.
        |setup| {
            let mut first = request(RequestType::Put, "/2");
            let format = OptionValueU16(DataFormat::SenmlCbor.content_format());
            first.add_option_as(CoapOption::ContentFormat, format);
            // The first block of 1024 bytes, and more follow.
            first.add_option_as(CoapOption::Block1, OptionValueU16(0b1110));
            first.payload = vec![0; 1024];
            let refused = code(&setup.ask(first));
            assert_eq!(refused, ResponseType::RequestEntityTooLarge);
        },
    ];

    #[test]
    fn a_refused_write_of_rights_does_not_open_the_device() {
        for refused in REFUSED {
            let setups = ["/2", "/"].map(|path| (path, small(&[Rights::new(3, 0, 101)])));
            let setups = setups.map(|(path, both)| both.map(|setup| (path, setup)));
            for (path, mut setup) in setups.into_iter().flatten() {
                assert_eq!(setup.delete(path), ResponseType::Deleted);
                setup.write_server(1, 101);
                setup.write_server(2, 102);
                refused(&mut setup);
                setup.refused_as(Inconsistency::AccessControl);
                setup.refused_as(Inconsistency::AccessControl);
                // It can say once more that it wants that.
                assert_eq!(setup.delete("/2"), ResponseType::Deleted);
                assert_eq!(finished(setup).0, []);
            }
        }
    }

    #[test]
    fn a_device_does_not_stay_open_when_a_write_of_rights_is_refused() {
        for refused in REFUSED {
            for mut setup in small(&[]) {
                refused(&mut setup);
                setup.refused_as(Inconsistency::AccessControl);
                assert_eq!(setup.delete("/2"), ResponseType::Deleted);
                assert_eq!(finished(setup).0, []);
            }
        }
    }

    #[test]
    fn only_an_error_that_may_be_about_rights_keeps_a_device_from_being_opened() {
        let errors = [
            ("/21", false),
            ("/3311/9", false),
            ("/2/9", true),
            ("/2/0/2", true),
            ("/02", true),
            ("/x", true),
        ];
        for (path, keeps) in errors {
            for (setup, is_letter) in [
                (setup as fn(&[Rights]) -> Setup, false),
                (by_the_letter, true),
            ] {
                let mut setup = setup(&[Rights::new(3, 0, 101)]);
                assert_eq!(setup.delete("/2"), ResponseType::Deleted);
                assert_eq!(setup.delete(path), ResponseType::BadRequest);
                // By default only one to a write does.
                if keeps && !is_letter {
                    setup.refused_as(Inconsistency::AccessControl);
                } else {
                    assert_eq!(finished(setup).0, []);
                }
            }
        }
    }

    #[test]
    fn rights_that_are_written_and_deleted_again_leave_an_open_device_open() {
        let mut setup = setup(&[]);
        // There is none yet.
        assert_eq!(setup.delete("/2/0"), ResponseType::BadRequest);
        let written = setup.write("/2/0", &owned_by(0, 101.into()));
        assert_eq!(written, ResponseType::Changed);
        assert_eq!(setup.delete("/2/0"), ResponseType::Deleted);
        assert_eq!(finished(setup).0, []);
    }

    fn setup_that_asks(rights: &[Rights]) -> Setup {
        let mut setup = setup(rights);
        setup.bootstrap.fresh = Fresh::new(Some(WITHIN));
        setup
    }

    /// Sends it again with the value that it gets.
    fn shown(setup: &mut Setup, step: Packet) -> ResponseType {
        let shown = value(&setup.ask(step.clone()));
        code(&setup.ask(with_echo(step, &shown)))
    }

    #[test]
    fn rights_that_are_asked_for_once_more_and_then_written_are_not_refused() {
        // Also when the first value got too old on the way.
        for tries in 1..=2 {
            let mut setup = setup_that_asks(&[]);
            let mut write = write_of("/2/0", &owned_by(0, 101.into()));
            for _ in 0..tries {
                let next = value(&setup.ask(write.clone()));
                write.clear_option(ECHO);
                write = with_echo(write, &next);
                setup.now += WITHIN;
            }
            write.clear_option(ECHO);
            assert_eq!(shown(&mut setup, write), ResponseType::Changed);
            let delete = request(RequestType::Delete, "/2/0");
            assert_eq!(shown(&mut setup, delete), ResponseType::Deleted);
            let finish = request(RequestType::Post, "/bs");
            assert_eq!(shown(&mut setup, finish), ResponseType::Changed);
        }
    }

    #[test]
    fn rights_that_are_never_shown_to_be_new_do_not_open_the_device() {
        for with_a_value in [false, true] {
            let mut setup = setup_that_asks(&[Rights::new(3, 0, 101)]);
            let delete = request(RequestType::Delete, "/2");
            assert_eq!(shown(&mut setup, delete), ResponseType::Deleted);
            let write = write_of("/2/0", &owned_by(0, 101.into()));
            let first = value(&setup.ask(write.clone()));
            if with_a_value {
                setup.now += WITHIN;
                value(&setup.ask(with_echo(write, &first)));
            }
            let finish = request(RequestType::Post, "/bs");
            assert_eq!(shown(&mut setup, finish), ResponseType::NotAcceptable);
            let inconsistent = Event::Inconsistent(Inconsistency::AccessControl);
            assert_eq!(setup.event(), inconsistent);
        }
    }

    #[test]
    fn rights_that_go_with_an_account_do_not_leave_the_device_open() {
        for setup in [setup, by_the_letter] {
            let mut setup = setup(&[]);
            let written = setup.write("/2/0", &owned_by(0, 101.into()));
            assert_eq!(written, ResponseType::Changed);
            assert_eq!(setup.delete("/0/1"), ResponseType::Deleted);
            setup.refused_as(Inconsistency::AccessControl);
            // It deletes them by itself, so that there are none as before.
            assert_eq!(setup.delete("/2/0"), ResponseType::Deleted);
            assert_eq!(finished(setup).0, []);
        }
    }

    /// Rights from the factory, which a bootstrap server cannot change.
    struct Fixed {
        access: AccessControl,
        accepts: bool,
    }

    impl Object for Fixed {
        fn definition(&self) -> Definition<'_> {
            Definition {
                configurable: false,
                ..self.access.definition()
            }
        }

        fn instances(&self) -> Vec<u16> {
            Object::instances(&self.access)
        }

        fn read(
            &mut self,
            instance: u16,
            resource: u16,
            request: &mut Request<Contents>,
        ) -> Result<Contents, Error> {
            self.access.read(instance, resource, request)
        }

        fn access_control(&mut self) -> Option<&mut AccessControl> {
            Some(&mut self.access)
        }

        fn accepts(&self, changes: &BTreeMap<u16, Change>) -> bool {
            self.accepts && self.access.accepts(changes)
        }

        fn configure(&mut self, changes: BTreeMap<u16, Change>) {
            self.access.configure(changes);
        }

        fn delete(&mut self, _instance: u16, _request: &mut Request) -> Result<(), Error> {
            Err(Error::NotAllowed)
        }
    }

    fn is_refused_and_kept(mut setup: Setup, rights: &[Rights]) {
        setup.refused_as(Inconsistency::Object(2));
        let access = setup.more[0].access_control().unwrap();
        assert!(access.instances.values().eq(rights));
    }

    fn fixed(rights: &[Rights], accepts: bool) -> Setup {
        let mut setup = by_the_letter(rights);
        let access = setup.more[0].access_control().unwrap().clone();
        setup.more[0] = Box::new(Fixed { access, accepts });
        setup
    }

    #[test]
    fn rights_that_are_not_configurable_stay_whatever_a_bootstrap_deletes() {
        let rights = [Rights::new(3, 0, 101), Rights::new(3311, 1, 101)];
        for accepts in [true, false] {
            for (path, answer) in [
                ("/", ResponseType::Deleted),
                ("/2", ResponseType::BadRequest),
            ] {
                let mut setup = fixed(&rights, accepts);
                assert_eq!(setup.delete(path), answer);
                setup.write_server(1, 101);
                setup.write_server(2, 102);
                match path {
                    // They had to go, and cannot.
                    "/" => is_refused_and_kept(setup, &rights),
                    _ => assert_eq!(finished(setup).0, rights),
                }
            }
            // Also when their server goes.
            let mut setup = fixed(&rights, accepts);
            assert_eq!(setup.delete("/0/1"), ResponseType::Deleted);
            is_kept(setup, &rights);
        }
    }

    #[test]
    fn a_device_that_cannot_take_rights_can_still_have_one_server() {
        let mut setup = fixed(&[], true);
        let refused = setup.write("/2/0", &owned_by(0, 101.into()));
        assert_eq!(refused, ResponseType::BadRequest);
        setup.refused_as(Inconsistency::AccessControl);
        assert_eq!(setup.delete("/0/2"), ResponseType::Deleted);
        is_kept(setup, &[]);
    }

    #[test]
    fn an_open_device_stays_open_after_an_error_that_is_not_to_a_write() {
        for mut setup in small(&[]) {
            assert_eq!(setup.delete("/"), ResponseType::Deleted);
            assert_eq!(setup.delete("/2/0"), ResponseType::BadRequest);
            assert_eq!(code(&setup.get("/2/0", 112)), ResponseType::NotFound);
            setup.write_server(1, 101);
            assert_eq!(finished(setup).0, []);
        }

        // A write before it is not forgotten.
        for mut setup in small(&[]) {
            REFUSED[0](&mut setup);
            assert_eq!(setup.delete("/2/0"), ResponseType::BadRequest);
            setup.refused_as(Inconsistency::AccessControl);
        }
    }

    /// One whose bootstrap server may start.
    fn listening() -> Setup {
        let mut setup = idle(small_config(false), &[]);
        setup.call(|it, objects, _| it.listen(objects)).unwrap();
        setup
    }

    #[test]
    fn a_refused_write_of_rights_counts_also_before_the_server_has_begun() {
        for refused in REFUSED {
            let mut setup = listening();
            refused(&mut setup);
            assert_eq!(setup.bootstrap.poll_event(), None);
            // Another that is refused does not take its place.
            assert_eq!(setup.delete("/2/0"), ResponseType::BadRequest);
            setup.write_server(1, 101);
            assert_eq!(setup.event(), Event::Started);
            setup.refused_as(Inconsistency::AccessControl);

            // It begins with what asks for all rights.
            let mut setup = listening();
            refused(&mut setup);
            assert_eq!(setup.delete("/2"), ResponseType::Deleted);
            assert_eq!(setup.event(), Event::Started);
            is_kept(setup, &[]);
        }
    }

    #[test]
    fn a_refused_write_of_rights_does_not_count_in_the_next_bootstrap() {
        let lifetime = Config::default().transfers.exchange.exchange_lifetime();
        for refused in REFUSED {
            // The device asks for the next one.
            let [_, mut setup] = small(&[]);
            refused(&mut setup);
            setup.at(setup.now + lifetime);
            let Event::Failed { retry_at, .. } = setup.event() else {
                panic!("it goes on");
            };
            setup.at(retry_at.unwrap());
            let request = setup.sent();
            setup.receive(&reply(&request, ResponseType::Changed));
            assert_eq!(setup.event(), Event::Started);
            is_kept(setup, &[]);

            // The bootstrap server starts it.
            let mut setup = listening();
            setup.write_server(1, 101);
            assert_eq!(setup.event(), Event::Started);
            refused(&mut setup);
            setup.at(setup.now + lifetime);
            assert!(matches!(setup.event(), Event::Failed { .. }));
            setup.now += lifetime;
            setup.write_server(1, 101);
            assert_eq!(setup.event(), Event::Started);
            is_kept(setup, &[]);
        }
    }

    #[test]
    fn a_write_of_rights_that_is_ignored_does_not_open_the_device() {
        for setup in [setup, by_the_letter] {
            let mut setup = setup(&[Rights::new(3, 0, 101)]);
            assert_eq!(setup.delete("/2"), ResponseType::Deleted);
            let mut write = request(RequestType::Put, "/2");
            write.header.set_type(MessageType::NonConfirmable);
            // A Block option has three bytes at most.
            write.add_option(CoapOption::Block1, vec![1; 4]);
            setup.receive(&write);
            assert_eq!(setup.bootstrap.poll_transmit(setup.now), None);
            setup.refused_as(Inconsistency::AccessControl);
        }
    }
}

/// A device that has an account of the server with the ID 1, at instance 1, and its registered client.
fn with_client() -> (Setup, crate::Client<Closure>) {
    let mut setup = Setup::new();
    setup.access = Some(AccessControl::default());
    let account = SecurityAccount::server(1, URI, Credentials::None);
    setup.security.accounts.insert(1, account);
    let of_server = |lifetime| ServerInstance::new(1, lifetime);
    setup.server.accounts.insert(1, of_server(300));
    let config = crate::Config {
        server_instance: 1,
        ..Default::default()
    };
    let parameters = lwm2m_core::registration::Register::new("dev", 300);
    let random: Closure = |bytes| bytes.fill(4);
    let mut client = setup.call(|_, objects, now| {
        let mut client = crate::Client::new(parameters, objects, config, random).unwrap();
        client.register(now);
        client
    });
    let datagram = client.poll_transmit(setup.now).unwrap();
    let mut answer = reply(
        &Packet::from_bytes(&datagram).unwrap(),
        ResponseType::Created,
    );
    answer.add_option(CoapOption::LocationPath, "rd".into());
    let answer = answer.to_bytes().unwrap();
    setup.call(|_, objects, now| client.receive(&answer, objects, now));
    assert!(client.is_registered());
    (setup, client)
}

/// What the client says of a bootstrap in which this happens, and what it sends then.
fn told(
    setup: &mut Setup,
    client: &mut crate::Client<Closure>,
    configure: impl FnOnce(&mut Setup),
) -> (crate::AccountState, Option<Packet>) {
    configure(setup);
    assert_eq!(setup.finish(), ResponseType::Changed);
    let Event::Finished { changes, .. } = setup.event() else {
        panic!("it is not done");
    };
    let state = setup.call(|_, objects, now| client.bootstrapped(&changes, objects, now));
    let sent = client.poll_transmit(setup.now);
    (state, sent.map(|sent| Packet::from_bytes(&sent).unwrap()))
}

#[test]
fn a_client_by_itself_is_told_when_a_bootstrap_has_changed_its_account() {
    use crate::AccountState::{Gone, Renewed, Same};

    // Another server concerns it only as far as the objects have other instances.
    let (setup, mut client) = with_client();
    let mut setup = setup.accepted();
    let (state, sent) = told(&mut setup, &mut client, |setup| setup.write_server(2, 2));
    assert_eq!(state, Same);
    assert_eq!(queries(&sent.unwrap()), [""; 0]);

    // So does its own instance of the Server object. The lifetime is another now.
    let (setup, mut client) = with_client();
    let mut setup = setup.accepted();
    let (state, sent) = told(&mut setup, &mut client, |setup| {
        assert_eq!(setup.write("/1/1", &server(1, 1)), ResponseType::Changed);
    });
    assert_eq!(state, Same);
    assert_eq!(queries(&sent.unwrap()), ["lt=600"]);

    // Its key is written, or is in another instance. Nothing more goes over the old connection.
    for instance in [1, 5] {
        let (setup, mut client) = with_client();
        let mut setup = setup.accepted();
        let (state, sent) = told(&mut setup, &mut client, |setup| {
            assert_eq!(setup.delete("/0/1"), ResponseType::Deleted);
            let path = format!("/0/{instance}");
            let written = setup.write(&path, &security(instance, 1));
            assert_eq!(written, ResponseType::Changed);
            assert_eq!(setup.write("/1/1", &server(1, 1)), ResponseType::Changed);
        });
        assert_eq!((state, sent), (Renewed, None));
        // Over the new one it registers with what is there now.
        client.reconnected(setup.now);
        let register = client.poll_transmit(setup.now).unwrap();
        let register = Packet::from_bytes(&register).unwrap();
        assert_eq!(
            register.header.code,
            MessageClass::Request(RequestType::Post)
        );
        assert!(queries(&register).contains(&"lt=600"), "{register:?}");
        assert!(queries(&register).contains(&"ep=dev"), "{register:?}");

        // The next bootstrap is about something else.
        let mut setup = setup.accepted();
        let (state, _) = told(&mut setup, &mut client, |setup| setup.write_server(2, 2));
        assert_eq!(state, Same);
    }

    // The account goes, or the instance is about another server.
    for (instance, id) in [(2, 2), (1, 2)] {
        let (setup, mut client) = with_client();
        let mut setup = setup.accepted();
        let (state, sent) = told(&mut setup, &mut client, |setup| {
            assert_eq!(setup.delete("/"), ResponseType::Deleted);
            setup.write_server(instance, id);
        });
        assert_eq!((state, sent), (Gone, None));
    }
}

#[test]
fn a_client_that_has_given_up_registers_again_once_a_bootstrap_has_renewed_its_account() {
    use crate::AccountState::Renewed;

    #[derive(Debug, PartialEq)]
    enum Before {
        GivenUp,
        Retrying,
        Deregistered,
    }
    for before in [Before::GivenUp, Before::Retrying, Before::Deregistered] {
        let (mut setup, mut client) = with_client();
        // It registers again at once, which fails.
        client.disconnected(setup.now);
        if before == Before::Deregistered {
            client.disconnected(setup.now);
            client.deregister(setup.now);
        }
        // It loses the connection each time.
        loop {
            if before == Before::Deregistered {
                break;
            }
            client.disconnected(setup.now);
            let Some(at) = client.poll_timeout() else {
                assert_eq!(before, Before::GivenUp);
                break;
            };
            if before == Before::Retrying && at > setup.now + Duration::from_secs(120) {
                break;
            }
            setup.now = at;
            setup.call(|_, objects, now| client.handle_timeout(objects, now));
        }
        while client.poll_transmit(setup.now).is_some() {}

        let mut setup = setup.accepted();
        let (state, sent) = told(&mut setup, &mut client, |setup| {
            assert_eq!(setup.delete("/0/1"), ResponseType::Deleted);
            let written = setup.write("/0/1", &security(1, 1));
            assert_eq!(written, ResponseType::Changed);
            assert_eq!(setup.write("/1/1", &server(1, 1)), ResponseType::Changed);
        });
        assert_eq!((state, sent), (Renewed, None), "{before:?}");
        client.reconnected(setup.now);
        let sent = client.poll_transmit(setup.now);
        // What the application has ended stays so.
        if before == Before::Deregistered {
            assert_eq!(sent, None);
            continue;
        }
        let register = Packet::from_bytes(&sent.unwrap()).unwrap();
        assert!(queries(&register).contains(&"ep=dev"), "{before:?}");
        // The attempts begin anew.
        client.disconnected(setup.now);
        let next = setup.now + Duration::from_secs(60);
        assert_eq!(client.poll_timeout(), Some(next), "{before:?}");
        // The connection after that is as any other.
        client.reconnected(setup.now);
        assert_eq!(client.poll_transmit(setup.now), None);
    }
}

#[test]
fn a_client_whose_instance_of_the_server_object_is_another_is_of_no_use_any_more() {
    // The device has an account of the same server, and the client stays with its instance.
    let (setup, mut client) = with_client();
    let mut setup = setup.accepted();
    let (state, sent) = told(&mut setup, &mut client, |setup| {
        assert_eq!(setup.delete("/1/1"), ResponseType::Deleted);
        assert_eq!(setup.write("/1/3", &server(3, 1)), ResponseType::Changed);
    });
    assert_eq!((state, sent), (crate::AccountState::Gone, None));
}

const WITHIN: Duration = Duration::from_secs(20);

/// One that wants to be shown that what it is asked is no older than this.
fn careful() -> Setup {
    let mut setup = Setup::new();
    let config = Config {
        fresh_within: Some(WITHIN),
        ..Config::default()
    };
    let parameters = setup.bootstrap.parameters.clone();
    // Not random, but different each time.
    let random: Closure = |bytes| {
        use core::sync::atomic::{AtomicU32, Ordering};
        static NEXT: AtomicU32 = AtomicU32::new(1);
        let next = NEXT.fetch_add(1, Ordering::Relaxed).to_be_bytes();
        bytes[..4].copy_from_slice(&next);
    };
    setup.bootstrap = Bootstrap::new(parameters, config, random).unwrap();
    setup
}

fn write_of(path: &str, nodes: &[Node]) -> Packet {
    let format = DataFormat::SenmlCbor;
    let mut write = request(RequestType::Put, path);
    let number = OptionValueU16(format.content_format());
    write.add_option_as(CoapOption::ContentFormat, number);
    write.payload = format.encode(path.parse().unwrap(), None, nodes).unwrap();
    write
}

/// The value for the server to send, which is all that it gets.
fn value(refusal: &Packet) -> Vec<u8> {
    assert_eq!(code(refusal), ResponseType::Unauthorized);
    assert!(refusal.payload.is_empty());
    refusal
        .get_first_option(ECHO)
        .expect("an Echo option")
        .clone()
}

fn with_echo(mut request: Packet, value: &[u8]) -> Packet {
    request.add_option(ECHO, value.to_vec());
    request
}

#[test]
fn what_a_bootstrap_server_changes_is_done_only_with_an_echo_option_when_that_is_turned_on() {
    let mut setup = careful().accepted();
    // Nothing changes by these.
    assert!(setup.discover("/").starts_with("</>"));
    assert_eq!(code(&setup.get("/1", 112)), ResponseType::Content);

    let steps = [
        (request(RequestType::Delete, "/"), ResponseType::Deleted),
        (write_of("/0/1", &security(1, 101)), ResponseType::Changed),
        (write_of("/1/1", &server(1, 101)), ResponseType::Changed),
        (request(RequestType::Post, "/bs"), ResponseType::Changed),
    ];
    for (step, done) in steps {
        setup.now += WITHIN;
        let refusal = setup.ask(step.clone());
        let forged = setup.ask(with_echo(step.clone(), b"forged!!"));
        assert_eq!(value(&forged), value(&refusal));
        assert_eq!(setup.bootstrap.poll_event(), None);
        let shown = with_echo(step, &value(&refusal));
        assert_eq!(code(&setup.ask(shown)), done);
    }
    assert!(matches!(setup.event(), Event::Finished { .. }));
    assert_eq!(setup.instances(0), [0, 1]);
}

#[test]
fn a_bootstrap_server_that_shows_nothing_gets_no_more_time() {
    let mut setup = careful().accepted();
    let lifetime = Config::default().transfers.exchange.exchange_lifetime();
    setup.at(START + lifetime - Duration::from_secs(1));
    value(&setup.ask(request(RequestType::Delete, "/")));
    setup.at(START + lifetime);
    assert!(matches!(
        setup.event(),
        Event::Failed {
            failure: Failure::Unfinished,
            ..
        }
    ));
}

#[test]
fn an_echo_value_is_worth_nothing_on_the_next_connection() {
    let mut setup = careful().accepted();
    let delete = request(RequestType::Delete, "/");
    let old = value(&setup.ask(delete.clone()));
    setup.call(|bootstrap, _, now| bootstrap.reconnected(now));
    assert!(matches!(setup.event(), Event::Failed { .. }));
    let mut setup = setup.accepted();
    let next = value(&setup.ask(with_echo(delete.clone(), &old)));
    assert_ne!(next, old);
    let deleted = setup.ask(with_echo(delete, &next));
    assert_eq!(code(&deleted), ResponseType::Deleted);
}

#[test]
fn a_bootstrap_that_the_server_starts_begins_once_it_has_shown_it() {
    let mut setup = careful();
    let delete = request(RequestType::Delete, "/");
    // Without it a server that may not start is not told so either.
    let shown = value(&setup.ask(delete.clone()));
    let refusal = setup.ask(with_echo(delete.clone(), &shown));
    assert_eq!(code(&refusal), ResponseType::Unauthorized);
    assert_eq!(refusal.get_option(ECHO), None);

    setup.call(|it, objects, _| it.listen(objects)).unwrap();
    value(&setup.ask(delete.clone()));
    assert!(!setup.bootstrap.is_active());
    let deleted = setup.ask(with_echo(delete, &shown));
    assert_eq!(code(&deleted), ResponseType::Deleted);
    assert_eq!(setup.event(), Event::Started);
}

#[test]
fn a_write_in_blocks_shows_it_with_the_first_and_the_last_whenever_they_come() {
    let mut setup = careful();
    let block = |number: u8, more: bool, whole: &Packet| {
        let mut block = whole.clone();
        let at = usize::from(number) * 64;
        let end = whole.payload.len().min(at + 64);
        block.payload = whole.payload[at..end].to_vec();
        let option = number << 4 | u8::from(more) << 3 | 2;
        block.add_option(CoapOption::Block1, vec![option]);
        block
    };
    let write = write_of("/0/1", &security(1, 101));
    assert!((65..=128).contains(&write.payload.len()));

    // While the device waits for the answer to its request, it takes no block to go on with later.
    setup.start().unwrap();
    let asked = setup.sent();
    let mut first = block(0, true, &write);
    first.header.message_id = 1;
    setup.receive(&first);
    assert_eq!(setup.bootstrap.poll_transmit(setup.now), None);
    setup.receive(&reply(&asked, ResponseType::Changed));
    assert_eq!(setup.event(), Event::Started);
    let shown = value(&setup.ask(block(1, false, &write)));
    let rest = setup.ask(with_echo(block(1, false, &write), &shown));
    assert_eq!(code(&rest), ResponseType::RequestEntityIncomplete);

    let first = setup.ask(with_echo(block(0, true, &write), &shown));
    assert_eq!(code(&first), ResponseType::Continue);
    // Later than the value counts.
    setup.now += WITHIN;
    let next = value(&setup.ask(with_echo(block(1, false, &write), &shown)));
    assert_ne!(next, shown);
    let rest = setup.ask(with_echo(block(1, false, &write), &next));
    assert_eq!(code(&rest), ResponseType::Changed);
}

#[cfg(feature = "access-control")]
#[test]
fn rights_are_written_as_ever_when_each_request_is_asked_for_twice() {
    use crate::objects::AccessControl as Ours;
    let mut setup = careful();
    setup.more.push(Box::new(Ours::default()));
    let mut setup = setup.accepted();
    let do_it = |setup: &mut Setup, step: Packet| {
        setup.now += WITHIN;
        let shown = value(&setup.ask(step.clone()));
        code(&setup.ask(with_echo(step, &shown)))
    };
    // It opens the device to all servers with the last Delete, which an error after it would undo.
    for (path, nodes) in [
        ("/0/1", security(1, 101)),
        ("/1/1", server(1, 101)),
        ("/0/2", security(2, 102)),
        ("/1/2", server(2, 102)),
    ] {
        let done = do_it(&mut setup, write_of(path, &nodes));
        assert_eq!(done, ResponseType::Changed);
    }
    let deleted = do_it(&mut setup, request(RequestType::Delete, "/2"));
    assert_eq!(deleted, ResponseType::Deleted);
    let finished = do_it(&mut setup, request(RequestType::Post, "/bs"));
    assert_eq!(finished, ResponseType::Changed);
}

/// The bootstrap server's side of a device of this version, which it gives this many servers.
fn with_servers(version: ProtocolVersion, count: u16) -> Setup {
    let account = SecurityAccount::bootstrap(BOOTSTRAP_URI, Credentials::None);
    let config = Config {
        version,
        ..Config::default()
    };
    let mut setup = Setup::with(config, account);
    setup.access = Some(AccessControl::default());
    let mut setup = setup.accepted();
    for instance in 1..=count {
        setup.write_server(instance, 100 + i64::from(instance));
    }
    setup
}

/// LwM2M 1.0.2, sections 5.2.6 and 7.3.1.3. The account of the bootstrap server does not count.
#[test]
fn a_device_of_1_0_with_several_servers_and_no_rights_is_not_consistent() {
    for (version, servers, is_consistent) in [
        (ProtocolVersion::V1_0, 1, true),
        (ProtocolVersion::V1_0, 2, false),
        (ProtocolVersion::V1_1, 2, true),
    ] {
        // Whether the device has the object or not.
        for has_object in [true, false] {
            let mut setup = with_servers(version, servers);
            if !has_object {
                setup.access = None;
            }
            if is_consistent {
                // LwM2M Core 1.1.1, section 8.
                if servers > 1 && !has_object {
                    setup.refused_as(Inconsistency::NeedsAccessControl);
                    assert_eq!(setup.delete("/0/2"), ResponseType::Deleted);
                }
                assert_eq!(setup.finish(), ResponseType::Changed);
                continue;
            }
            setup.refused_as(Inconsistency::AccessControl);
            assert!(setup.server.accounts.is_empty());
            if has_object {
                let rights = [of(2, 0, 3), of(2, 1, 0), of(2, 3, 101)];
                assert_eq!(setup.write("/2/0", &rights), ResponseType::Changed);
            } else {
                assert_eq!(setup.delete("/0/2"), ResponseType::Deleted);
            }
            assert_eq!(setup.finish(), ResponseType::Changed);
        }
    }
}
