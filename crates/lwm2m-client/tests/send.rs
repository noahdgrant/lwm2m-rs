//! Values that the client sends with no request for them, message by message.

use std::{cell::Cell, time::Duration};

use lwm2m_client::{
    Client, Config, Contents, Definition, Error, Event, Failure, Object, Request, Resource,
    SendValuesError,
    objects::{Device, Server},
};
use lwm2m_core::{
    blockwise::BlockSize,
    coap::{
        CoapOption, ContentFormat, MessageClass, MessageType, Packet, RequestType, ResponseType,
    },
    data::{DataFormat, DecodeOptions, EncodeError, Node, Value, ValueType},
    exchange::{Params, SendError},
    path::Path,
    registration::{ProtocolVersion, Register},
    status::StatusCode,
};

use DataFormat::{SenmlCbor, SenmlJson};

const START: Duration = Duration::from_secs(1000);
const VALUE: Path = Path::Resource(3300, 0, 0);

struct Meters(Vec<u16>);

impl Object for Meters {
    fn definition(&self) -> Definition<'_> {
        const RESOURCES: &[Resource] = &[
            Resource::read(0, ValueType::Float).mandatory(),
            Resource::read(1, ValueType::String),
            Resource::read(2, ValueType::Integer).multiple(),
            Resource::execute(3),
            Resource::write(4, ValueType::String),
        ];
        Definition::new(3300, RESOURCES).multiple()
    }

    fn instances(&self) -> Vec<u16> {
        self.0.clone()
    }

    fn read(&mut self, _: u16, _: u16, _: &mut Request<Contents>) -> Result<Contents, Error> {
        panic!("a Send reads nothing");
    }

    fn delete(&mut self, _instance: u16, _request: &mut Request) -> Result<(), Error> {
        Err(Error::NotAllowed)
    }
}

/// A registered client, seen from its server.
struct Peer {
    client: Client<fn(&mut [u8])>,
    objects: (Server, Device, Meters),
    now: Duration,
}

/// Not random, but different each time, and the same in every run of a test.
fn count(bytes: &mut [u8]) {
    std::thread_local!(static NEXT: Cell<u32> = const { Cell::new(1) });
    let next = NEXT.replace(NEXT.get() + 1).to_be_bytes();
    bytes[..4].copy_from_slice(&next);
}

fn code(packet: &Packet) -> String {
    packet.header.get_code()
}

fn celsius(value: f64) -> Node {
    Node::new(VALUE, value.into())
}

impl Peer {
    fn new() -> Self {
        Self::with(Register::new("dev", 0), Config::default())
    }

    fn with(parameters: Register, config: Config) -> Self {
        // A lifetime of 0 is without an end, so that no Update comes between.
        let mut objects = (Server::new(1, 0), Device::default(), Meters(vec![0]));
        objects.0.accounts.get_mut(&0).unwrap().mute_send = Some(false);
        let random = count as fn(&mut [u8]);
        let client = Client::new(parameters, &mut objects, config, random);
        let mut peer = Self {
            client: client.unwrap(),
            objects,
            now: START,
        };
        peer.client.register(START);
        peer.register();
        peer
    }

    /// Accepts the Register that is sent next.
    fn register(&mut self) {
        let register = self.next();
        assert_eq!(code(&register), "0.02");
        self.answer(&register, ResponseType::Created);
        assert_eq!(self.events(), [Event::Registered]);
    }

    fn sent(&mut self) -> Vec<Packet> {
        std::iter::from_fn(|| self.client.poll_transmit(self.now))
            .map(|datagram| Packet::from_bytes(&datagram).unwrap())
            .collect()
    }

    fn only(&mut self) -> Packet {
        let mut sent = self.sent();
        assert_eq!(sent.len(), 1, "{sent:?}");
        sent.remove(0)
    }

    /// The next request, which may have to wait for one that nobody acknowledged (RFC 7252, section
    /// 4.7).
    fn next(&mut self) -> Packet {
        loop {
            let mut sent = self.sent();
            if let Some(packet) = sent.pop() {
                assert_eq!(sent, []);
                return packet;
            }
            self.now = self.client.poll_timeout().expect("nothing is to come");
            (self.client).handle_timeout(&mut self.objects, self.now);
        }
    }

    fn events(&mut self) -> Vec<Event> {
        std::iter::from_fn(|| self.client.poll_event()).collect()
    }

    fn receive(&mut self, packet: &Packet) {
        let datagram = packet.to_bytes().unwrap();
        (self.client).receive(&datagram, &mut self.objects, self.now);
    }

    /// Answers in the acknowledgement.
    fn answer(&mut self, request: &Packet, code: ResponseType) {
        self.receive(&response(request, code));
    }

    fn empty(&mut self, kind: MessageType, to: &Packet) {
        let mut packet = Packet::new();
        packet.header.set_type(kind);
        packet.header.code = MessageClass::Empty;
        packet.header.message_id = to.header.message_id;
        self.receive(&packet);
    }

    fn send(&mut self, values: &[Node], format: DataFormat) -> Result<(), SendValuesError> {
        (self.client).send_values(values, format, &mut self.objects, self.now)
    }

    /// Lets time go by until something happened.
    fn wait(&mut self) -> Vec<Event> {
        loop {
            let events = self.events();
            if !events.is_empty() {
                return events;
            }
            self.sent();
            self.now = self.client.poll_timeout().expect("nothing is to come");
            (self.client).handle_timeout(&mut self.objects, self.now);
        }
    }
}

fn response(request: &Packet, code: ResponseType) -> Packet {
    let mut response = Packet::new();
    response.header.set_type(MessageType::Acknowledgement);
    response.header.message_id = request.header.message_id;
    response.header.code = MessageClass::Response(code);
    response.set_token(request.get_token().to_vec());
    if code == ResponseType::Created {
        response.add_option(CoapOption::LocationPath, b"rd".to_vec());
    }
    response
}

/// The nodes of a Send, which has to be one.
fn values(request: &Packet, format: DataFormat) -> Vec<Node> {
    assert_eq!(request.header.get_type(), MessageType::Confirmable);
    assert_eq!(code(request), "0.02");
    let path = request.get_option(CoapOption::UriPath).unwrap();
    assert_eq!(path.iter().collect::<Vec<_>>(), [b"dp"]);
    let content_format = format.content_format().to_be_bytes()[1];
    let expected = Some(&vec![content_format]);
    assert_eq!(
        request.get_first_option(CoapOption::ContentFormat),
        expected
    );
    let types = |object, resource| {
        Some(match (object, resource) {
            (3300, 0) => ValueType::Float,
            (3300, 1) => ValueType::String,
            _ => ValueType::Integer,
        })
    };
    format
        .decode(
            Path::Root,
            &request.payload,
            DecodeOptions::default(),
            types,
        )
        .unwrap()
}

#[test]
fn values_are_sent_and_the_server_takes_them() {
    let mut peer = Peer::new();
    let nodes = [
        celsius(21.5),
        Node::new(Path::Resource(3300, 0, 1), "a".into()),
        Node::new(Path::ResourceInstance(3300, 0, 2, 7), 5.into()),
        // Of another object.
        Node::new(Path::Resource(1, 0, 1), 300.into()),
    ];
    for format in [SenmlJson, SenmlCbor] {
        peer.send(&nodes, format).unwrap();
        let request = peer.only();
        assert_eq!(values(&request, format), nodes);
        assert_eq!(peer.events(), []);
        peer.answer(&request, ResponseType::Changed);
        assert_eq!(peer.events(), [Event::Sent]);
    }
}

/// The Uri-Host option.
fn host(request: &Packet) -> Option<&[u8]> {
    request
        .get_first_option(CoapOption::UriHost)
        .map(|it| &it[..])
}

#[test]
fn each_request_names_the_host_that_the_client_is_told() {
    for (name, expected) in [
        ("LwM2M.example.com", Some(&b"lwm2m.example.com"[..])),
        ("192.0.2.1", None),
    ] {
        let mut peer = Peer::new();
        // Until then it knows of none.
        peer.client.set_server_host("old.example.com");
        peer.client.set_server_host(name);
        peer.client.update(peer.now);
        let update = peer.only();
        assert_eq!(host(&update), expected);
        peer.answer(&update, ResponseType::Changed);

        // Also each block of a large one.
        let long = Node::new(Path::Resource(3300, 0, 1), "a".repeat(1500).into());
        peer.send(&[long], SenmlCbor).unwrap();
        let block = peer.only();
        assert_eq!(host(&block), expected);
        let mut more = response(&block, ResponseType::Continue);
        let block1 = block.get_first_option(CoapOption::Block1).unwrap();
        more.add_option(CoapOption::Block1, block1.clone());
        peer.receive(&more);
        let last = peer.only();
        assert_eq!(host(&last), expected);
        peer.answer(&last, ResponseType::Changed);

        peer.client.deregister(peer.now);
        assert_eq!(host(&peer.only()), expected);
    }
}

/// LwM2M Transport 1.1.1, section 6.4.3, and RFC 7252, section 6.4.
#[test]
fn a_request_has_the_path_and_the_query_of_the_uri_of_its_server() {
    let values = |packet: &Packet, option| {
        let values = packet.get_option(option).into_iter().flatten();
        let values = values.map(|value| String::from_utf8(value.clone()).unwrap());
        values.collect::<Vec<_>>()
    };
    let mut peer = Peer::new();
    let uri = "coap://Example.com/a%2Fb/?c=d&lwm2m=x";
    peer.client.set_server_uri(uri);
    peer.send(&[celsius(1.0)], SenmlCbor).unwrap();
    let send = peer.only();
    assert_eq!(values(&send, CoapOption::UriHost), ["example.com"]);
    assert_eq!(values(&send, CoapOption::UriPath), ["a/b", "dp"]);
    assert_eq!(values(&send, CoapOption::UriQuery), ["c=d", "lwm2m=x"]);
    peer.answer(&send, ResponseType::Changed);

    // The server has given the whole path of the registration.
    peer.client.update(peer.now);
    let update = peer.only();
    assert_eq!(values(&update, CoapOption::UriHost), ["example.com"]);
    assert_eq!(values(&update, CoapOption::UriPath)[0], "rd");
    assert!(!values(&update, CoapOption::UriQuery).contains(&"c=d".into()));

    // It is gone, so the client registers again.
    peer.answer(&update, ResponseType::NotFound);
    let register = peer.only();
    assert_eq!(values(&register, CoapOption::UriPath), ["a/b", "rd"]);
    let query = values(&register, CoapOption::UriQuery);
    assert_eq!(query[..2], ["c=d", "lwm2m=x"]);
    assert!(query.contains(&"ep=dev".into()), "{query:?}");
}

#[test]
fn a_whole_number_is_sent_in_the_type_of_the_resource() {
    let mut peer = Peer::new();
    peer.send(&[Node::new(VALUE, 21.into())], SenmlCbor)
        .unwrap();
    assert_eq!(values(&peer.only(), SenmlCbor), [celsius(21.0)]);
}

#[test]
fn a_history_has_its_times() {
    let mut peer = Peer::new();
    let history = [
        celsius(1.0).with_time(1_700_000_000.0),
        celsius(2.0).with_age(Duration::from_millis(3_600_250)),
        celsius(2.0).with_age(Duration::from_secs(5)),
        celsius(3.0),
    ];
    for format in [SenmlJson, SenmlCbor] {
        peer.send(&history, format).unwrap();
        let request = peer.only();
        let sent = values(&request, format);
        let times: Vec<_> = sent.iter().map(|node| node.time).collect();
        let expected = [Some(1_700_000_000.0), Some(-3600.25), Some(-5.0), None];
        assert_eq!(times, expected, "{format:?}");
        assert_eq!(sent, history);
        peer.answer(&request, ResponseType::Changed);
    }
}

#[test]
fn the_server_turns_it_on_and_off() {
    let mut peer = Peer::new();
    let account = |peer: &mut Peer, mute| {
        peer.objects.0.accounts.get_mut(&0).unwrap().mute_send = mute;
    };
    for mute in [None, Some(true)] {
        account(&mut peer, mute);
        let sent = peer.send(&[celsius(1.0)], SenmlJson);
        assert_eq!(sent, Err(SendValuesError::Muted));
        assert_eq!(peer.sent(), []);
    }
    account(&mut peer, None);
    for (value, expected) in [(b"0", Ok(())), (b"1", Err(SendValuesError::Muted))] {
        let mut write = Packet::new();
        write.header.message_id = value[0].into();
        write.header.code = MessageClass::Request(RequestType::Put);
        for segment in ["1", "0", "23"] {
            write.add_option(CoapOption::UriPath, segment.into());
        }
        write.set_content_format(ContentFormat::TextPlain);
        write.payload = value.to_vec();
        peer.receive(&write);
        assert_eq!(code(&peer.only()), "2.04");
        assert_eq!(peer.send(&[celsius(1.0)], SenmlJson), expected);
        if expected.is_ok() {
            let request = peer.only();
            peer.answer(&request, ResponseType::Changed);
        }
    }
}

#[test]
fn only_what_the_server_may_read_is_sent() {
    let mut peer = Peer::new();
    let number = Value::Integer(1);
    for (path, value) in [
        // Not a value of the resource.
        (VALUE, "a".into()),
        (VALUE, Value::Empty),
        (Path::Resource(3300, 0, 2), number.clone()),
        (Path::ResourceInstance(3300, 0, 0, 0), number.clone()),
        // Not readable.
        (Path::Resource(3300, 0, 3), number.clone()),
        (Path::Resource(3300, 0, 4), "a".into()),
        // Not there.
        (Path::Resource(3300, 0, 5), number.clone()),
        (Path::Resource(3300, 1, 0), number.clone()),
        (Path::Resource(9, 0, 0), number.clone()),
        // Security.
        (Path::Resource(0, 0, 0), "a".into()),
        // Not one value.
        (Path::Instance(3300, 0), Value::Empty),
        (Path::Object(3300), number.clone()),
        (Path::Root, number),
    ] {
        let sent = peer.send(&[celsius(1.0), Node::new(path, value)], SenmlCbor);
        assert_eq!(sent, Err(SendValuesError::Path(path)));
    }
    assert_eq!(peer.send(&[], SenmlCbor), Err(SendValuesError::Empty));
    let sent = peer.send(&[celsius(1.0)], DataFormat::Tlv);
    assert_eq!(sent, Err(SendValuesError::Format));
    let sent = peer.send(&[celsius(f64::NAN)], SenmlJson);
    let refused = SendValuesError::Encode(EncodeError::Value(VALUE));
    assert_eq!(sent, Err(refused));
    assert_eq!(peer.sent(), []);
    assert_eq!(peer.events(), []);
    // None of these is in the way.
    assert_eq!(peer.send(&[celsius(1.0)], SenmlJson), Ok(()));
}

#[test]
fn a_new_instance_is_sent_once_the_server_knows_of_it() {
    let mut peer = Peer::new();
    let path = Path::Resource(3300, 1, 0);
    let new = [Node::new(path, 1.0.into())];
    peer.objects.2.0.push(1);
    peer.client.objects_changed(&mut peer.objects, peer.now);
    let update = peer.only();
    let sent = peer.send(&new, SenmlJson);
    assert_eq!(sent, Err(SendValuesError::Path(path)));
    peer.answer(&update, ResponseType::Changed);
    assert_eq!(peer.events(), [Event::Updated]);
    assert_eq!(peer.send(&new, SenmlJson), Ok(()));
}

#[test]
fn nothing_is_sent_without_a_registration_or_with_1_0() {
    let mut peer = Peer::new();
    peer.client.disconnected(peer.now);
    let sent = peer.send(&[celsius(1.0)], SenmlJson);
    assert_eq!(sent, Err(SendValuesError::NotRegistered));

    let mut parameters = Register::new("dev", 0);
    parameters.version = ProtocolVersion::V1_0;
    let mut peer = Peer::with(parameters, Config::default());
    let sent = peer.send(&[celsius(1.0)], SenmlJson);
    assert_eq!(sent, Err(SendValuesError::Version));
}

#[test]
fn there_is_one_at_a_time_until_the_server_answers() {
    let mut peer = Peer::new();
    peer.send(&[celsius(1.0)], SenmlJson).unwrap();
    let first = peer.only();
    let again = peer.send(&[celsius(2.0)], SenmlJson);
    assert_eq!(again, Err(SendValuesError::InProgress));
    // The answer comes in a message of its own.
    peer.empty(MessageType::Acknowledgement, &first);
    assert_eq!(peer.events(), []);
    let again = peer.send(&[celsius(2.0)], SenmlJson);
    assert_eq!(again, Err(SendValuesError::InProgress));
    let mut separate = response(&first, ResponseType::Changed);
    separate.header.set_type(MessageType::Confirmable);
    separate.header.message_id = 77;
    peer.receive(&separate);
    assert_eq!(peer.events(), [Event::Sent]);
    assert_eq!(peer.only().header.get_type(), MessageType::Acknowledgement);
    assert_eq!(peer.send(&[celsius(2.0)], SenmlJson), Ok(()));
}

/// RFC 7252, section 5.2.
#[test]
fn an_answer_whose_code_is_not_known_counts_by_its_class() {
    let give = |peer: &mut Peer, code: u8| {
        peer.send(&[celsius(1.0)], SenmlJson).unwrap();
        let request = peer.only();
        let mut answer = response(&request, ResponseType::Changed);
        answer.header.code = MessageClass::from(code);
        peer.receive(&answer);
    };
    let mut peer = Peer::new();
    give(&mut peer, 2 << 5 | 30);
    assert_eq!(peer.events(), [Event::Sent]);
    assert_eq!(peer.sent(), []);
    // As with 4.00 the server may not know the client, and an Update finds out.
    give(&mut peer, 4 << 5 | 30);
    assert_eq!(refusal(&mut peer), StatusCode::from(4 << 5 | 30));
    assert_eq!(code(&peer.only()), "0.02");
}

/// The code the server refused the values with, which is the only event.
fn refusal(peer: &mut Peer) -> StatusCode {
    match peer.events()[..] {
        [Event::SendFailed(Failure::Refused { code, .. })] => code,
        ref other => panic!("{other:?}"),
    }
}

#[test]
fn a_server_that_does_not_find_the_client_gets_an_update_and_then_a_register() {
    let not_found = (ResponseType::NotFound, StatusCode::NOT_FOUND);
    // What Leshan answers after it has restarted.
    let bad_request = (ResponseType::BadRequest, StatusCode::BAD_REQUEST);
    for (known, (answer, status)) in [
        (true, not_found),
        (false, not_found),
        (true, bad_request),
        (false, bad_request),
    ] {
        let mut peer = Peer::new();
        peer.send(&[celsius(1.0)], SenmlJson).unwrap();
        let request = peer.only();
        peer.answer(&request, answer);
        assert_eq!(refusal(&mut peer), status);
        let update = peer.only();
        assert_eq!(code(&update), "0.02");
        let path = update.get_option(CoapOption::UriPath).unwrap();
        assert_eq!(path.iter().collect::<Vec<_>>(), [b"rd"]);
        assert!(update.payload.is_empty());
        if known {
            // It was about the object.
            peer.answer(&update, ResponseType::Changed);
            assert_eq!(peer.events(), [Event::Updated]);
            assert_eq!(peer.sent(), []);
        } else {
            peer.answer(&update, ResponseType::NotFound);
            assert!(matches!(
                peer.events()[..],
                [Event::RegistrationLost(Failure::Refused { code, .. })]
                    if code == StatusCode::NOT_FOUND
            ));
            peer.register();
        }
        assert_eq!(peer.send(&[celsius(1.0)], SenmlJson), Ok(()));
    }
}

#[test]
fn values_that_are_too_large_for_the_server_are_refused() {
    let mut peer = Peer::new();
    let history: Vec<_> = (0..500u32)
        .map(|age| celsius(1.0).with_age(Duration::from_secs(age.into())))
        .collect();
    peer.send(&history, SenmlJson).unwrap();
    let first = peer.only();
    let block = first.get_first_option(CoapOption::Block1).unwrap();
    assert_ne!(block.last().unwrap() & 8, 0, "there are more blocks");
    peer.answer(&first, ResponseType::RequestEntityTooLarge);
    assert_eq!(refusal(&mut peer), StatusCode::REQUEST_ENTITY_TOO_LARGE);
    // The other blocks are not sent.
    assert_eq!(peer.sent(), []);
    assert!(peer.client.is_registered());

    peer.send(&history[..1], SenmlJson).unwrap();
    let request = peer.only();
    assert_eq!(values(&request, SenmlJson), history[..1]);
    peer.answer(&request, ResponseType::Changed);
    assert_eq!(peer.events(), [Event::Sent]);
}

#[test]
fn it_ends_when_the_server_disables_itself() {
    let mut peer = Peer::new();
    peer.send(&[celsius(1.0)], SenmlJson).unwrap();
    let request = peer.only();
    let mut disable = Packet::new();
    disable.header.message_id = 1;
    disable.header.code = MessageClass::Request(RequestType::Post);
    for segment in ["1", "0", "4"] {
        disable.add_option(CoapOption::UriPath, segment.into());
    }
    peer.receive(&disable);
    let executed = Event::Executed(Path::Resource(1, 0, 4));
    let failed = Event::SendFailed(Failure::Unregistered);
    assert_eq!(peer.events(), [executed, failed]);
    assert_eq!(code(&peer.only()), "2.04");
    // The answer to the Send comes too late.
    peer.answer(&request, ResponseType::Changed);
    assert_eq!(peer.events(), []);
    let deregister = peer.only();
    assert_eq!(code(&deregister), "0.04");
    peer.answer(&deregister, ResponseType::Deleted);
    let events = peer.events();
    assert!(matches!(events[..], [Event::Disabled { .. }]), "{events:?}");
}

#[test]
fn a_failure_says_why_and_leaves_the_registration() {
    let mut peer = Peer::new();
    let send = |peer: &mut Peer| {
        peer.send(&[celsius(1.0)], SenmlJson).unwrap();
        peer.only()
    };
    let request = send(&mut peer);
    peer.answer(&request, ResponseType::InternalServerError);
    assert_eq!(refusal(&mut peer), StatusCode::INTERNAL_SERVER_ERROR);

    let request = send(&mut peer);
    peer.empty(MessageType::Reset, &request);
    assert_eq!(peer.events(), [Event::SendFailed(Failure::Reset)]);

    // Nothing comes back.
    let sent = peer.now;
    send(&mut peer);
    assert_eq!(peer.wait(), [Event::SendFailed(Failure::TimedOut)]);
    let longest = Params::default().max_transmit_wait();
    assert!(peer.now <= sent + longest);
    let update = peer.next();
    assert_eq!(peer.now, sent + LIFETIME);
    peer.answer(&update, ResponseType::Changed);
    assert_eq!(peer.events(), [Event::Updated]);

    // Nothing comes after the acknowledgement.
    let request = send(&mut peer);
    peer.empty(MessageType::Acknowledgement, &request);
    let acknowledged = peer.now;
    assert_eq!(peer.wait(), [Event::SendFailed(Failure::TimedOut)]);
    assert_eq!(peer.now, acknowledged + longest);
    // It is not taken for that of the next.
    let next = send(&mut peer);
    peer.answer(&request, ResponseType::Changed);
    assert_eq!(peer.events(), []);
    peer.sent();
    peer.answer(&next, ResponseType::Changed);
    assert_eq!(peer.events(), [Event::Sent]);
    assert!(peer.client.is_registered());
}

/// EXCHANGE_LIFETIME.
const LIFETIME: Duration = Duration::from_secs(247);

/// A Send that times out, with or without an acknowledgement before.
fn time_out(peer: &mut Peer, is_acknowledged: bool) {
    peer.send(&[celsius(1.0)], SenmlCbor).unwrap();
    let request = peer.next();
    if is_acknowledged {
        peer.empty(MessageType::Acknowledgement, &request);
    }
    assert_eq!(peer.wait(), [Event::SendFailed(Failure::TimedOut)]);
}

#[test]
fn an_update_follows_when_sends_begin_to_time_out() {
    for is_acknowledged in [false, true] {
        let mut peer = Peer::new();
        let refused = ResponseType::InternalServerError;
        for answered in [refused, ResponseType::Changed, refused] {
            time_out(&mut peer, is_acknowledged);
            // It goes before the values that are sent again at once, which go once.
            peer.send(&[celsius(1.0)], SenmlCbor).unwrap();
            let update = peer.next();
            assert_eq!(update.get_option(CoapOption::UriPath).unwrap().len(), 1);
            assert!(update.payload.is_empty());
            peer.answer(&update, ResponseType::Changed);
            assert_eq!(peer.events(), [Event::Updated]);
            values(&peer.only(), SenmlCbor);
            assert_eq!(peer.wait(), [Event::SendFailed(Failure::TimedOut)]);

            // The server answers no Send, and is not asked each time.
            assert_eq!(peer.sent(), []);

            // Until it has answered one again.
            peer.send(&[celsius(1.0)], SenmlCbor).unwrap();
            let request = peer.next();
            peer.answer(&request, answered);
            assert_eq!(peer.events().len(), 1);
            assert_eq!(peer.sent(), []);
        }
    }
}

/// Has values to send all the time until then, none of which are answered. The server answers each
/// Update. Gives when they came.
fn updates_while_no_send_is_answered(peer: &mut Peer, until: Duration) -> Vec<Duration> {
    let mut updates = Vec::new();
    while peer.now < until {
        peer.send(&[celsius(1.0)], SenmlCbor).unwrap();
        let mut request = peer.next();
        if request.get_option(CoapOption::UriPath).unwrap().len() == 1 && request.payload.is_empty()
        {
            updates.push(peer.now);
            peer.answer(&request, ResponseType::Changed);
            assert_eq!(peer.events(), [Event::Updated]);
            request = peer.next();
        }
        values(&request, SenmlCbor);
        assert_eq!(peer.wait(), [Event::SendFailed(Failure::TimedOut)]);
    }
    updates
}

/// How long after an Update there may be another, in minutes, while no Send is answered.
const PAUSES: [u64; 7] = [5, 10, 20, 40, 60, 60, 60];

fn minutes(minutes: u64) -> Duration {
    Duration::from_secs(60 * minutes)
}

#[test]
fn updates_come_ever_later_while_no_send_is_answered() {
    let mut peer = Peer::new();
    for _ in 0..2 {
        let end = peer.now + minutes(6 * 60);
        let updates = updates_while_no_send_is_answered(&mut peer, end);
        assert!(updates.len() > PAUSES.len(), "{updates:?}");
        for (two, pause) in updates.windows(2).zip(PAUSES) {
            let waited = two[1] - two[0];
            // The Send that is on its way by then, or waits for the one before, has to time out
            // first, and does not make place at once.
            let longest = minutes(pause) + 2 * LIFETIME;
            assert!(waited >= minutes(pause) && waited <= longest, "{updates:?}");
        }
        // The pauses begin anew once a Send is answered.
        peer.send(&[celsius(1.0)], SenmlCbor).unwrap();
        let mut request = peer.next();
        if request.payload.is_empty() {
            peer.answer(&request, ResponseType::Changed);
            assert_eq!(peer.events(), [Event::Updated]);
            request = peer.next();
        }
        peer.answer(&request, ResponseType::Changed);
        assert_eq!(peer.events(), [Event::Sent]);
    }
}

#[test]
fn a_registration_that_is_lost_later_is_noticed_within_the_pause() {
    for lost_after in [3, 30, 100, 300].map(minutes) {
        let mut peer = Peer::new();
        let lost_at = peer.now + lost_after;
        updates_while_no_send_is_answered(&mut peer, lost_at);
        // From here on the server answers nothing.
        // The pause, the Send that is on its way by then, the one after it, and the Update.
        let latest = peer.now + minutes(60) + 3 * LIFETIME;
        let noticed = loop {
            let _ = peer.send(&[celsius(1.0)], SenmlCbor);
            let events = peer.wait();
            assert!(peer.now <= latest, "{lost_after:?}");
            if events.contains(&Event::RegistrationLost(Failure::TimedOut)) {
                break peer.now;
            }
            assert_eq!(events, [Event::SendFailed(Failure::TimedOut)]);
        };
        peer.register();
        // The pauses begin anew.
        let updates = updates_while_no_send_is_answered(&mut peer, noticed + minutes(20));
        assert!(updates[1] - updates[0] <= minutes(5) + 2 * LIFETIME);
    }
}

#[test]
fn a_device_that_sends_nothing_more_sends_no_updates_either() {
    let mut peer = Peer::new();
    time_out(&mut peer, false);
    let update = peer.next();
    peer.answer(&update, ResponseType::Changed);
    assert_eq!(peer.events(), [Event::Updated]);
    // The lifetime has no end here.
    assert_eq!(peer.client.poll_timeout(), None);
}

#[test]
fn a_registration_that_was_lost_is_noticed_when_a_send_times_out() {
    let mut peer = Peer::new();
    for _ in 0..2 {
        time_out(&mut peer, false);
        let update = peer.next();
        peer.answer(&update, ResponseType::NotFound);
        assert!(matches!(peer.events()[..], [Event::RegistrationLost(_)]));
        // The next registration begins anew.
        peer.register();
    }
}

#[test]
fn an_update_that_waits_when_a_send_times_out_is_enough() {
    let mut peer = Peer::new();
    peer.send(&[celsius(1.0)], SenmlCbor).unwrap();
    peer.only();
    peer.client.update(peer.now);
    assert_eq!(peer.wait(), [Event::SendFailed(Failure::TimedOut)]);
    let update = peer.next();
    peer.answer(&update, ResponseType::Changed);
    assert_eq!(peer.events(), [Event::Updated]);
    assert_eq!(peer.sent(), []);
}

#[test]
fn it_ends_with_the_registration() {
    let failed = |failure| vec![Event::SendFailed(failure)];
    let send = |peer: &mut Peer| {
        peer.send(&[celsius(1.0)], SenmlJson).unwrap();
        peer.only()
    };

    let mut peer = Peer::new();
    let request = send(&mut peer);
    peer.client.deregister(peer.now);
    assert_eq!(peer.events(), failed(Failure::Unregistered));
    // The server has to have it before the De-register may go.
    assert_eq!(peer.sent(), []);
    peer.answer(&request, ResponseType::Changed);
    assert_eq!(peer.events(), []);
    let deregister = peer.only();
    assert_eq!(code(&deregister), "0.04");
    peer.answer(&deregister, ResponseType::Deleted);
    assert_eq!(peer.events(), [Event::Deregistered]);

    let mut peer = Peer::new();
    let request = send(&mut peer);
    peer.client.register(peer.now);
    assert_eq!(peer.events(), failed(Failure::Unregistered));
    peer.answer(&request, ResponseType::Changed);
    peer.register();
    assert_eq!(peer.send(&[celsius(1.0)], SenmlJson), Ok(()));

    let mut peer = Peer::new();
    send(&mut peer);
    peer.client.reconnected(peer.now);
    assert_eq!(peer.events(), failed(Failure::Disconnected));
    peer.register();
}

#[test]
fn a_long_history_goes_in_blocks() {
    let mut config = Config::default();
    config.transfers.block_size = BlockSize::B256;
    let mut peer = Peer::with(Register::new("dev", 0), config);
    let history: Vec<_> = (0..200u32)
        .map(|index| {
            let age = Duration::from_secs((60 * (200 - index)).into());
            celsius(index.into()).with_age(age)
        })
        .collect();
    peer.send(&history, SenmlCbor).unwrap();
    let mut whole = Vec::new();
    loop {
        let mut block = peer.only();
        let option = block.get_first_option(CoapOption::Block1).unwrap().clone();
        let more = option.last().unwrap() & 8 != 0;
        whole.append(&mut block.payload.clone());
        if !more {
            peer.answer(&block, ResponseType::Changed);
            block.payload = whole;
            assert_eq!(values(&block, SenmlCbor), history);
            assert_eq!(peer.events(), [Event::Sent]);
            break;
        }
        assert_eq!(block.payload.len(), 256);
        assert_eq!(peer.events(), []);
        let mut next = response(&block, ResponseType::Continue);
        next.add_option(CoapOption::Block1, option);
        peer.receive(&next);
    }
}

/// The message IDs are used up for a while (RFC 7252, section 4.4).
#[test]
fn values_and_an_update_that_come_too_fast_leave_the_registration() {
    // The Update is due long after, and is asked for here.
    let mut peer = Peer::with(Register::new("dev", 86_400), Config::default());
    let too_fast = Err(SendValuesError::NotSent(SendError::TooFast));
    let mut count = 0;
    while peer.send(&[celsius(1.0)], SenmlCbor) != too_fast {
        let request = peer.only();
        peer.answer(&request, ResponseType::Changed);
        assert_eq!(peer.events(), [Event::Sent]);
        count += 1;
    }
    assert!((7 << 13..=1 << 16).contains(&count), "{count}");
    peer.client.update(peer.now);
    assert_eq!(peer.sent(), []);

    // The timers do not spin until the Update can be sent.
    let mut turns = 0;
    let update = loop {
        peer.now = peer.client.poll_timeout().unwrap();
        (peer.client).handle_timeout(&mut peer.objects, peer.now);
        turns += 1;
        if let Some(update) = peer.sent().pop() {
            break update;
        }
        assert!(turns < 300);
    };
    assert!(peer.now >= START + Duration::from_secs(247));
    assert!(peer.now <= START + Duration::from_secs(250));
    assert_eq!(peer.events(), []);
    peer.answer(&update, ResponseType::Changed);
    assert_eq!(peer.events(), [Event::Updated]);
    peer.send(&[celsius(1.0)], SenmlCbor).unwrap();

    // The time of the call counts, also when nothing told it before.
    let request = peer.only();
    peer.answer(&request, ResponseType::Changed);
    let use_up_ids = |peer: &mut Peer| {
        while peer.send(&[celsius(1.0)], SenmlCbor) != too_fast {
            let request = peer.only();
            peer.answer(&request, ResponseType::Changed);
        }
        peer.now += Duration::from_secs(250);
    };
    use_up_ids(&mut peer);
    peer.send(&[celsius(1.0)], SenmlCbor).unwrap();
    let request = peer.only();
    peer.answer(&request, ResponseType::Changed);
    use_up_ids(&mut peer);
    peer.client.update(peer.now);
    peer.only();
}

#[test]
fn a_register_that_comes_too_fast_is_no_failed_attempt() {
    let mut config = Config::default();
    // There is only one.
    config.retry.count = 1;
    config.retry.sequence_count = 1;
    let mut peer = Peer::with(Register::new("dev", 0), config);
    let too_fast = Err(SendValuesError::NotSent(SendError::TooFast));
    while peer.send(&[celsius(1.0)], SenmlCbor) != too_fast {
        let request = peer.only();
        peer.answer(&request, ResponseType::Changed);
        peer.events();
    }
    peer.client.register(peer.now);
    assert_eq!(peer.sent(), []);
    let events = peer.events();
    let [
        Event::RegisterFailed {
            failure: Failure::NotSent(SendError::TooFast),
            retry_at: Some(at),
            ..
        },
    ] = events[..]
    else {
        panic!("{events:?}");
    };
    assert!(at >= START + Duration::from_secs(247) && at <= START + Duration::from_secs(249));
    assert_eq!(peer.client.poll_timeout(), Some(at));
    peer.now = at;
    (peer.client).handle_timeout(&mut peer.objects, at);
    peer.register();
}

/// Requests that are not confirmable, as whoever forges the address of the server can send them.
#[test]
fn a_flood_of_requests_leaves_ids_for_the_client() {
    let mut peer = Peer::new();
    let mut answers = 0;
    for id in 0..=u16::MAX {
        let mut request = Packet::new();
        request.header.set_type(MessageType::NonConfirmable);
        request.header.code = MessageClass::Request(RequestType::Get);
        request.header.message_id = id;
        request.add_option(CoapOption::UriPath, b"3".to_vec());
        peer.receive(&request);
        answers += peer.sent().len();
        peer.events();
    }
    assert!((5 << 13..=6 << 13).contains(&answers), "{answers}");
    peer.send(&[celsius(1.0)], SenmlCbor).unwrap();
    let request = peer.only();
    peer.answer(&request, ResponseType::Changed);
    assert_eq!(peer.events(), [Event::Sent]);
    peer.client.register(peer.now);
    peer.register();
}

/// An Update that is due while the server does not acknowledge a Send.
mod an_update_and_a_send {
    use super::*;

    /// The Update after a Register with a lifetime of 300 seconds, less the 93 that all
    /// transmissions of a message may take.
    const DUE: Duration = Duration::from_secs(1207);

    fn seconds(seconds: u64) -> Duration {
        Duration::from_secs(seconds)
    }

    /// A client that was registered at [`START`], and sends this now. It does not wait for what it
    /// has given up.
    fn sending(values: &[Node], now: Duration) -> (Peer, Packet) {
        let mut config = Config::default();
        config.transfers.exchange.free_slot_early = true;
        sending_with(config, values, now)
    }

    fn with_lifetime(config: Config, lifetime: u32) -> Peer {
        let mut objects = Server::new(1, lifetime);
        objects.accounts.get_mut(&0).unwrap().mute_send = Some(false);
        let mut peer = Peer::new();
        peer.objects.0 = objects;
        let random = count as fn(&mut [u8]);
        let parameters = Register::new("dev", lifetime);
        let client = Client::new(parameters, &mut peer.objects, config, random);
        peer.client = client.unwrap();
        peer.client.register(START);
        peer.register();
        peer
    }

    fn sending_with(config: Config, values: &[Node], now: Duration) -> (Peer, Packet) {
        let mut peer = with_lifetime(config, 300);
        peer.now = now;
        peer.send(values, SenmlCbor).unwrap();
        let send = peer.only();
        assert_eq!(path(&send), "dp");
        (peer, send)
    }

    fn path(packet: &Packet) -> String {
        let segments = packet.get_option(CoapOption::UriPath).unwrap();
        let segments = segments
            .iter()
            .map(|segment| str::from_utf8(segment).unwrap());
        segments.collect::<Vec<_>>().join("/")
    }

    /// Lets time go by until then, and gives what was sent and when.
    fn pass(peer: &mut Peer, until: Duration) -> Vec<(Duration, Packet)> {
        let mut all = Vec::new();
        let mut turns = 0;
        loop {
            turns += 1;
            assert!(turns < 1000, "the timers spin");
            let now = peer.now;
            all.extend(peer.sent().into_iter().map(|packet| (now, packet)));
            match peer.client.poll_timeout().filter(|at| *at <= until) {
                Some(at) => peer.now = at.max(now),
                None => break,
            }
            (peer.client).handle_timeout(&mut peer.objects, peer.now);
        }
        peer.now = until;
        all
    }

    /// When each of these was sent, all to this path.
    fn times(all: &[(Duration, Packet)], to: &str) -> Vec<Duration> {
        let to = all.iter().filter(|(_, packet)| path(packet) == to);
        to.map(|(at, _)| *at).collect()
    }

    const GIVEN_UP: Event = Event::SendFailed(Failure::GivenUp);

    #[test]
    fn a_send_that_is_not_acknowledged_is_given_up_for_an_update_that_is_due() {
        // However long before, so that all the times between two transmissions are covered.
        for before in (100..60_000).step_by(100).map(Duration::from_millis) {
            let (mut peer, send) = sending(&[celsius(1.0)], DUE - before);
            let mut all = vec![(peer.now, send.clone())];
            all.extend(pass(&mut peer, DUE + seconds(3)));
            let (sends, updates) = (times(&all, "dp"), times(&all, "rd"));
            assert_eq!(peer.events(), [GIVEN_UP], "{before:?}");
            // ACK_TIMEOUT is 2 seconds, and its random factor more than 1.
            let waited = updates[0] - *sends.last().unwrap();
            assert!(waited >= seconds(2), "{before:?}: {waited:?}");
            let late = updates[0] - DUE;
            assert!(late <= seconds(2), "{before:?}: {late:?}");

            // What comes late is ignored, and the values can be sent again.
            peer.answer(&send, ResponseType::Changed);
            assert_eq!(peer.events(), []);
            let update = all.pop().unwrap().1;
            peer.answer(&update, ResponseType::Changed);
            assert_eq!(peer.events(), [Event::Updated]);
            assert!(pass(&mut peer, DUE + seconds(100)).is_empty());
            peer.send(&[celsius(1.0)], SenmlCbor).unwrap();
            let again = peer.only();
            assert_ne!(again.header.message_id, send.header.message_id);
            peer.answer(&again, ResponseType::Changed);
            assert_eq!(peer.events(), [Event::Sent]);
        }
    }

    #[test]
    fn an_update_waits_for_a_send_that_nobody_acknowledges_and_is_a_register_in_the_end() {
        let (mut peer, _) = sending_with(Config::default(), &[celsius(1.0)], DUE - seconds(1));
        let all = pass(&mut peer, DUE + seconds(245));
        // It has all its transmissions, and nothing else is outstanding.
        assert_eq!(times(&all, "dp").len(), 4);
        assert_eq!(all.len(), 4);
        let expired = Event::RegistrationLost(Failure::Expired);
        let timed_out = Event::SendFailed(Failure::TimedOut);
        assert_eq!(peer.events(), [timed_out, expired]);
        let register = peer.next();
        assert_eq!(peer.now, DUE - seconds(1) + LIFETIME);
        assert_eq!(path(&register), "rd");
        peer.answer(&register, ResponseType::Created);
        assert_eq!(peer.events(), [Event::Registered]);
    }

    #[test]
    fn a_send_that_is_lost_does_not_cost_a_registration_of_680_seconds_or_more() {
        for lifetime in [680, 681, 1000, 40_000, 86_400] {
            for left in (1..=700).step_by(3) {
                let mut peer = with_lifetime(Config::default(), lifetime);
                let end = START + seconds(lifetime.into());
                // The Update is due before in a long lifetime.
                let margin = seconds((lifetime / 100).into()).max(seconds(93));
                let now = end.checked_sub(margin + seconds(left));
                peer.now = now.filter(|now| *now > START).unwrap_or(START);
                peer.send(&[celsius(1.0)], SenmlCbor).unwrap();
                // Nobody has the Send, and the server answers all else.
                loop {
                    for packet in peer.sent() {
                        if path(&packet) == "rd" {
                            peer.answer(&packet, ResponseType::Changed);
                        }
                    }
                    let events = peer.events();
                    let is_kept = |event: &Event| !matches!(event, Event::RegistrationLost(_));
                    assert!(events.iter().all(is_kept), "{lifetime} {left}: {events:?}");
                    if peer.now > end {
                        break;
                    }
                    peer.now = peer.client.poll_timeout().unwrap();
                    (peer.client).handle_timeout(&mut peer.objects, peer.now);
                }
            }
        }
    }

    #[test]
    fn sends_that_are_answered_cost_at_most_twice_the_updates() {
        let mut peer = with_lifetime(Config::default(), 680);
        let end = START + seconds(100 * 680);
        let mut updates = 0;
        while peer.now < end {
            peer.send(&[celsius(1.0)], SenmlCbor).unwrap();
            while let Some(packet) = peer.sent().pop() {
                updates += usize::from(path(&packet) == "rd");
                peer.answer(&packet, ResponseType::Changed);
            }
            peer.events();
            peer.now += seconds(10);
            (peer.client).handle_timeout(&mut peer.objects, peer.now);
        }
        assert!((100..=200).contains(&updates), "{updates}");
    }

    #[test]
    fn a_send_that_is_acknowledged_in_time_is_not_given_up() {
        let (mut peer, send) = sending(&[celsius(1.0)], DUE - seconds(1));
        // Only the Send is outstanding.
        assert!(pass(&mut peer, DUE + Duration::from_millis(900)).is_empty());
        peer.empty(MessageType::Acknowledgement, &send);
        // Its answer may come later.
        let update = peer.only();
        assert_eq!(path(&update), "rd");
        peer.answer(&update, ResponseType::Changed);
        assert!(pass(&mut peer, DUE + seconds(10)).is_empty());
        assert_eq!(peer.events(), [Event::Updated]);
        let mut late = response(&send, ResponseType::Changed);
        late.header.set_type(MessageType::Confirmable);
        late.header.message_id = 1;
        peer.receive(&late);
        assert_eq!(peer.events(), [Event::Sent]);
    }

    #[test]
    fn a_send_is_not_given_up_when_the_update_does_not_wait_for_it() {
        // The last transmission is less than ACK_TIMEOUT ago for some, and more for others.
        for before in (100..10_000).step_by(100).map(Duration::from_millis) {
            let mut config = Config::default();
            config.transfers.exchange.nstart = 2;
            let (mut peer, send) = sending_with(config, &[celsius(1.0)], DUE - before);
            let all = pass(&mut peer, DUE + seconds(5));
            assert_eq!(times(&all, "rd")[0], DUE);
            peer.answer(&send, ResponseType::Changed);
            assert_eq!(peer.events(), [Event::Sent], "{before:?}");
        }
    }

    #[test]
    fn an_answer_to_a_send_that_was_given_up_is_rejected() {
        let (mut peer, send) = sending(&[celsius(1.0)], DUE - seconds(1));
        pass(&mut peer, DUE + seconds(2));
        assert_eq!(peer.events(), [GIVEN_UP]);
        let mut late = response(&send, ResponseType::Changed);
        late.header.set_type(MessageType::Confirmable);
        late.header.message_id = 1;
        peer.receive(&late);
        assert_eq!(peer.only().header.get_type(), MessageType::Reset);
        assert_eq!(peer.events(), []);
    }

    #[test]
    fn an_update_that_the_lifetime_does_not_ask_for_waits_its_turn() {
        for objects_change in [false, true] {
            let start = START + seconds(10);
            let (mut peer, send) = sending(&[celsius(1.0)], start);
            if objects_change {
                peer.objects.2.0.push(1);
                (peer.client).objects_changed(&mut peer.objects, peer.now);
            } else {
                peer.client.update(peer.now);
            }
            let all = pass(&mut peer, start + seconds(94));
            // The Send has all its transmissions.
            assert_eq!(times(&all, "dp").len(), 4);
            assert!(times(&all, "rd")[0] >= start + seconds(62));
            assert_eq!(peer.events(), [Event::SendFailed(Failure::TimedOut)]);
            peer.answer(&send, ResponseType::Changed);
            assert_eq!(peer.events(), []);
        }
    }

    #[test]
    fn an_update_that_waits_already_goes_once_the_lifetime_asks_for_it() {
        let (mut peer, _) = sending(&[celsius(1.0)], DUE - seconds(20));
        peer.client.update(peer.now);
        let all = pass(&mut peer, DUE + seconds(3));
        let updates = times(&all, "rd");
        assert!(updates[0] >= DUE && updates[0] <= DUE + seconds(2));
        assert_eq!(peer.events(), [GIVEN_UP]);
    }

    #[test]
    fn a_send_in_blocks_is_given_up_as_a_whole() {
        let text = "x".repeat(2500);
        let node = Node::new(Path::Resource(3300, 0, 1), text.as_str().into());
        let (mut peer, first) = sending(std::slice::from_ref(&node), DUE - seconds(1));
        let go_on = |peer: &mut Peer, request: &Packet| {
            let mut go_on = response(request, ResponseType::Continue);
            let block = request.get_first_option(CoapOption::Block1).unwrap();
            go_on.add_option(CoapOption::Block1, block.clone());
            peer.receive(&go_on);
        };
        go_on(&mut peer, &first);
        let second = peer.only();
        assert_eq!(path(&second), "dp");
        let all = pass(&mut peer, DUE + seconds(3));
        assert_eq!(times(&all, "dp"), []);
        assert!(times(&all, "rd")[0] <= DUE + seconds(2));
        assert_eq!(peer.events(), [GIVEN_UP]);

        go_on(&mut peer, &second);
        peer.answer(&all[0].1, ResponseType::Changed);
        assert!(pass(&mut peer, DUE + seconds(100)).is_empty());
        assert_eq!(peer.events(), [Event::Updated]);
        // From the first block on.
        peer.send(&[node], SenmlCbor).unwrap();
        assert_eq!(peer.only().payload, first.payload);
    }
}
