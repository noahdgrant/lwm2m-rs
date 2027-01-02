extern crate std;

use alloc::{format, vec};
use core::cell::Cell;

use lwm2m_client::{
    bootstrap::{self as client, Bootstrap},
    objects::{AccessControl, Device, Security, SecurityAccount, Server},
};
use lwm2m_core::{
    blockwise::{ECHO, Event as Received, Failure, Params},
    coap::{MessageType, option_value::OptionValueU16},
    data::{DataFormat, DecodeError, DecodeOptions, Node, ValueType},
    discover::Link,
    links::{ParseLinksError, Version},
    registration::ProtocolVersion,
    status::StatusCode,
};

use super::*;
use crate::{NamesByAddress, Unreadable, request::set_number};

type Address = u16;
type Name = fn(&Address, &BootstrapRequest) -> Result<String, Refusal>;
type Provided = fn(&Address, &BootstrapRequest) -> Result<Configuration, Refusal>;
type TestServer = BootstrapServer<Address, fn(&mut [u8]), Provide, Name>;

const START: Duration = Duration::from_secs(1000);
const HOME: Address = 1;
const BOOTSTRAP_URI: &str = "coap://bs.example.com";
const SECURITY: Path = Path::Object(0);
const SERVER: Path = Path::Object(1);

/// Gives what [`provide`] and [`answered`] say, and keeps what clients answered.
#[derive(Default)]
struct Provide {
    heard: Vec<Answers>,
}

impl Provider<Address> for Provide {
    fn configuration(
        &mut self,
        from: &Address,
        request: &BootstrapRequest,
    ) -> Result<Configuration, Refusal> {
        provide(from, request)
    }

    fn answered(
        &mut self,
        _: &Address,
        request: &BootstrapRequest,
        answers: &Answers,
    ) -> Result<Configuration, Refusal> {
        self.heard.push(answers.clone());
        answered(request, self.heard.len())
    }
}

/// Not random, but different each time, and the same in every run of a test.
fn count(bytes: &mut [u8]) {
    std::thread_local!(static NEXT: Cell<u32> = const { Cell::new(1) });
    let mut next = NEXT.replace(NEXT.get() + 1);
    for byte in bytes {
        *byte = (next & 63) as u8;
        next >>= 6;
    }
}

fn account() -> Account {
    let credentials = Credentials::PreSharedKey {
        identity: b"dev".to_vec(),
        key: b"SECRET".to_vec(),
    };
    Account::new(7, "coaps://example.com", credentials)
}

/// Of a server with a certificate, of which the client only knows a hash.
fn certified_account() -> Account {
    let credentials = Credentials::Certificate {
        certificate: b"certificate".to_vec(),
        private_key: b"SECRET".to_vec(),
        server_certificate: [7; 32].to_vec(),
    };
    let mut account = Account::new(7, "coaps://192.0.2.1", credentials);
    account.handshake.matching = Matching::Sha256;
    account.handshake.server_name = Some("example.com".into());
    account.handshake.usage = CertificateUsage::TrustAnchorAssertion;
    account.handshake.cipher_suites = vec![0xC0AE, 0xC02B];
    account
}

/// What each endpoint of these tests gets.
fn provide(from: &Address, request: &BootstrapRequest) -> Result<Configuration, Refusal> {
    let new = Configuration::new;
    match request.endpoint.as_deref() {
        Some("dev") => Ok(new().delete(SECURITY).delete(SERVER).server(&account())),
        Some("absent") => Ok(new()
            .delete(Path::Instance(0, 9))
            .delete(SERVER)
            .server(&account())),
        Some("cbor") => Ok(new().server(&account()).with_format(DataFormat::SenmlCbor)),
        Some("certified") => Ok(new()
            .delete(SECURITY)
            .delete(SERVER)
            .server(&certified_account())),
        Some("nothing") => Ok(new()),
        Some("large") => {
            let credentials = Credentials::PreSharedKey {
                identity: vec![b'a'; 900],
                key: b"SECRET".to_vec(),
            };
            let account = Account::new(7, "coaps://example.com", credentials);
            Ok(new().server(&account))
        }
        Some("only at home") if *from == HOME => Ok(new().delete(SERVER)),
        Some("bad" | "only at home") => Ok(new().delete(SERVER).delete(Path::Resource(1, 0, 0))),
        Some("asked" | "asked badly") => Ok(new().discover(Path::Root).read(SERVER)),
        Some("asked of one") => Ok(new().discover(SERVER)),
        Some("asked for ever" | "refused") => Ok(new().discover(Path::Root)),
        Some("asked twice") => Ok(new().discover(Path::Root).read(SERVER).read(SERVER)),
        Some("bad question") => Ok(new().read(SECURITY)),
        Some("banned") => Err(Refusal::Forbidden),
        _ => Err(Refusal::UnknownEndpoint),
    }
}

/// What each endpoint gets once it has answered, for the first time or again.
fn answered(request: &BootstrapRequest, times: usize) -> Result<Configuration, Refusal> {
    let new = Configuration::new();
    Ok(match (request.endpoint.as_deref(), times) {
        (Some("asked of one"), _) => new.server(&account()),
        (Some("asked for ever"), _) => new.discover(SERVER),
        (Some("refused"), 1) => new.delete(SERVER).server(&account()).discover(SERVER),
        (Some("refused"), _) => return Err(Refusal::Forbidden),
        (Some("asked"), 1) => new.server(&account()).discover(SERVER).read(SERVER),
        (Some("asked badly"), _) => new.delete(SERVER).discover(Path::Instance(0, 0)),
        _ => new,
    })
}

fn server_with(config: Config) -> TestServer {
    let access: Name = |from, request| AnyNameFromAnywhere.endpoint(from, request);
    BootstrapServer::with_access(config, count, Provide::default(), access)
}

fn server() -> TestServer {
    server_with(Config::default())
}

fn events(server: &mut TestServer) -> Vec<Event<Address>> {
    core::iter::from_fn(|| server.poll_event()).collect()
}

fn started(endpoint: &str) -> Event<Address> {
    Event::Started {
        address: HOME,
        endpoint: String::from(endpoint),
    }
}

fn finished(endpoint: &str) -> Event<Address> {
    Event::Finished {
        address: HOME,
        endpoint: String::from(endpoint),
    }
}

/// A client that answers what the test says.
struct Peer {
    address: Address,
    transfers: Transfers,
}

impl Peer {
    fn new(address: Address) -> Self {
        Self {
            address,
            transfers: Transfers::new(Params::default(), u32::from(address) << 16),
        }
    }

    fn exchange(&mut self, server: &mut TestServer, now: Duration) -> Vec<Received> {
        loop {
            let mut quiet = true;
            while let Some(datagram) = self.transfers.poll_transmit(now) {
                server.receive(self.address, &datagram, now);
                quiet = false;
            }
            while let Some((to, datagram)) = server.poll_transmit(now) {
                if to == self.address {
                    self.transfers.receive(&datagram, now);
                }
                quiet = false;
            }
            if quiet {
                return core::iter::from_fn(|| self.transfers.poll_event()).collect();
            }
        }
    }

    /// Sends a request, and gives the code of the answer and the first request of the server.
    fn send(
        &mut self,
        server: &mut TestServer,
        method: RequestType,
        path: &str,
        queries: &[&str],
        now: Duration,
    ) -> (String, Option<Packet>) {
        let mut packet = message(method, None, Path::Root);
        packet.add_option(CoapOption::UriPath, path.into());
        for query in queries {
            packet.add_option(CoapOption::UriQuery, query.as_bytes().to_vec());
        }
        let mut token = [0; 4];
        count(&mut token);
        packet.set_token(token.to_vec());
        self.transfers.send(packet).unwrap();
        let mut code = String::new();
        let mut asked = None;
        for event in self.exchange(server, now) {
            match event {
                Received::Response(response) => code = response.header.get_code(),
                Received::Request(request) => asked = Some(request),
                _ => {}
            }
        }
        (code, asked)
    }

    fn bootstrap(
        &mut self,
        server: &mut TestServer,
        queries: &[&str],
        now: Duration,
    ) -> (String, Option<Packet>) {
        self.send(server, RequestType::Post, "bs", queries, now)
    }

    /// Answers a request of the server, and gives the next.
    fn answer(
        &mut self,
        server: &mut TestServer,
        request: &Packet,
        code: ResponseType,
        now: Duration,
    ) -> Option<Packet> {
        self.reply(server, request, response(code), now)
    }

    fn reply(
        &mut self,
        server: &mut TestServer,
        request: &Packet,
        response: Packet,
        now: Duration,
    ) -> Option<Packet> {
        self.transfers.respond(request, response).unwrap();
        let events = self.exchange(server, now);
        events.into_iter().find_map(|event| match event {
            Received::Request(request) => Some(request),
            _ => None,
        })
    }
}

/// An answer with a payload in the format with this number.
fn content(format: u16, payload: &[u8]) -> Packet {
    let mut packet = response(ResponseType::Content);
    set_number(&mut packet, CoapOption::ContentFormat, format);
    packet.payload = payload.to_vec();
    packet
}

fn accept(request: &Packet) -> u16 {
    let number = request.get_first_option_as::<OptionValueU16>(CoapOption::Accept);
    number.unwrap().unwrap().0
}

fn shown(request: &Packet) -> String {
    let path = request.get_option(CoapOption::UriPath);
    let path = path.into_iter().flatten();
    let path: Vec<_> = path
        .map(|segment| String::from_utf8_lossy(segment))
        .collect();
    format!("{:?} /{}", method(request), path.join("/"))
}

fn method(request: &Packet) -> RequestType {
    match request.header.code {
        MessageClass::Request(method) => method,
        other => panic!("{other} is not a request"),
    }
}

#[test]
fn a_client_is_configured_in_order_and_each_step_waits_for_the_one_before() {
    for nothing in [ResponseType::BadRequest, ResponseType::NotFound] {
        let mut server = server();
        let mut peer = Peer::new(HOME);
        let (code, asked) = peer.bootstrap(&mut server, &["ep=dev"], START);
        assert_eq!(code, "2.04");
        assert_eq!(events(&mut server), [started("dev")]);
        assert_eq!(server.sessions(), 1);

        let mut asked = asked.unwrap();
        for (expected, code) in [
            ("Delete /0", ResponseType::Deleted),
            // There was nothing to delete.
            ("Delete /1", nothing),
            ("Put /0/7", ResponseType::Changed),
            ("Put /1/7", ResponseType::Changed),
        ] {
            assert_eq!(shown(&asked), expected);
            assert_eq!(asked.header.get_type(), MessageType::Confirmable);
            asked = peer.answer(&mut server, &asked, code, START).unwrap();
            assert_eq!(events(&mut server), []);
        }
        assert_eq!(shown(&asked), "Post /bs");
        assert_eq!(asked.header.get_type(), MessageType::Confirmable);
        assert!(asked.payload.is_empty());
        let next = peer.answer(&mut server, &asked, ResponseType::Changed, START);
        assert_eq!(next, None);
        assert_eq!(events(&mut server), [finished("dev")]);
        assert_eq!(server.sessions(), 0);
    }
}

#[test]
fn the_account_of_a_server_is_written_whole_in_the_format_the_client_prefers() {
    for (queries, format) in [
        (&["ep=dev"][..], DataFormat::Tlv),
        (&["ep=dev", "pct=110"], DataFormat::SenmlJson),
        (&["ep=dev", "pct=112"], DataFormat::SenmlCbor),
        // The configuration says.
        (&["ep=cbor", "pct=110"], DataFormat::SenmlCbor),
    ] {
        let mut server = server();
        let mut peer = Peer::new(HOME);
        let mut asked = peer.bootstrap(&mut server, queries, START).1.unwrap();
        let mut written = Vec::new();
        while shown(&asked) != "Post /bs" {
            let mut code = ResponseType::Deleted;
            if method(&asked) == RequestType::Put {
                code = ResponseType::Changed;
                let number = asked.get_option(CoapOption::ContentFormat).unwrap();
                let number = number.front().unwrap();
                let number = number
                    .iter()
                    .fold(0, |sum, byte| sum << 8 | u16::from(*byte));
                assert_eq!(number, format.content_format());
                let object = u16::from(!written.is_empty());
                let base = Path::Instance(object, 7);
                let value_type = |object, resource| {
                    Some(match (object, resource) {
                        (0, 0) | (1, 7) => ValueType::String,
                        (0, 1) | (1, 6) => ValueType::Boolean,
                        (0, 3..=5) => ValueType::Opaque,
                        _ => ValueType::Integer,
                    })
                };
                written.extend(
                    format
                        .decode(base, &asked.payload, DecodeOptions::default(), value_type)
                        .unwrap(),
                );
            }
            asked = peer.answer(&mut server, &asked, code, START).unwrap();
        }
        let node = |object, resource, value| Node::new(Path::Resource(object, 7, resource), value);
        let expected = [
            node(0, 0, "coaps://example.com".into()),
            node(0, 1, false.into()),
            node(0, 2, 0.into()),
            node(0, 3, b"dev".to_vec().into()),
            node(0, 4, Vec::new().into()),
            node(0, 5, b"SECRET".to_vec().into()),
            node(0, 10, 7.into()),
            node(1, 0, 7.into()),
            node(1, 1, 86_400.into()),
            node(1, 6, true.into()),
            node(1, 7, "U".into()),
        ];
        assert_eq!(written, expected, "{queries:?}");
    }
}

#[test]
fn a_request_that_is_not_accepted_is_refused_with_its_code() {
    let mut server = server();
    let mut peer = Peer::new(HOME);
    for (queries, code) in [
        (&["ep=stranger"][..], "4.00"),
        (&[], "4.00"),
        (&["ep=dev", "ep=dev"], "4.00"),
        (&["ep=banned"], "4.03"),
        (&["ep=dev", "pct=0"], "4.15"),
    ] {
        let answer = peer.bootstrap(&mut server, queries, START);
        assert_eq!(answer, (code.into(), None), "{queries:?}");
    }
    for (method, path, code) in [
        (RequestType::Get, "bs", "4.05"),
        // The method comes before the path (RFC 7252, section 5.8).
        (RequestType::Get, "rd", "4.05"),
        (RequestType::Delete, "", "4.05"),
        (RequestType::Post, "rd", "4.04"),
        (RequestType::Post, "", "4.04"),
    ] {
        let answer = peer.send(&mut server, method, path, &["ep=dev"], START);
        assert_eq!(answer, (code.into(), None), "{path}");
    }
    assert_eq!(events(&mut server), []);
    assert_eq!(server.sessions(), 0);
}

#[test]
fn a_configuration_that_cannot_be_sent_is_an_error_and_nothing_of_it_is_sent() {
    let mut server = server();
    let answer = Peer::new(HOME).bootstrap(&mut server, &["ep=bad"], START);
    assert_eq!(answer, ("5.00".into(), None));
    let path = Path::Resource(1, 0, 0);
    let failed = Event::Failed {
        address: HOME,
        endpoint: String::from("bad"),
        step: Step::Delete(path),
        error: RequestError::Path(path),
    };
    assert_eq!(events(&mut server), [failed]);
}

#[test]
fn a_client_that_refuses_a_step_is_sent_no_more() {
    for refused_at in 0..5 {
        let mut server = server();
        let mut peer = Peer::new(HOME);
        let (_, mut asked) = peer.bootstrap(&mut server, &["ep=dev"], START);
        for _ in 0..refused_at {
            let request = asked.unwrap();
            let code = match method(&request) {
                RequestType::Delete => ResponseType::Deleted,
                _ => ResponseType::Changed,
            };
            asked = peer.answer(&mut server, &request, code, START);
        }
        events(&mut server);
        let code = ResponseType::NotAcceptable;
        let next = peer.answer(&mut server, &asked.unwrap(), code, START);
        assert_eq!(next, None);
        let steps = [
            Step::Delete(SECURITY),
            Step::Delete(SERVER),
            Step::Write(Path::Instance(0, 7)),
            Step::Write(Path::Instance(1, 7)),
            Step::Finish,
        ];
        let failed = Event::Failed {
            address: HOME,
            endpoint: String::from("dev"),
            step: steps[refused_at],
            error: RequestError::Refused {
                code: StatusCode::NOT_ACCEPTABLE,
                diagnostic: String::new(),
                retry_after: None,
            },
        };
        assert_eq!(events(&mut server), [failed]);
        assert_eq!(server.sessions(), 0);
    }
}

#[test]
fn a_client_that_cannot_take_a_step_now_says_when_to_try_again() {
    for (max_age, seconds) in [(Some(vec![7]), 7), (None, 60)] {
        let mut server = server();
        let mut peer = Peer::new(HOME);
        let asked = peer.bootstrap(&mut server, &["ep=dev"], START).1.unwrap();
        events(&mut server);
        let mut busy = response(ResponseType::ServiceUnavailable);
        if let Some(value) = max_age {
            busy.add_option(CoapOption::MaxAge, value);
        }
        assert_eq!(peer.reply(&mut server, &asked, busy, START), None);
        let failed = Event::Failed {
            address: HOME,
            endpoint: String::from("dev"),
            step: Step::Delete(SECURITY),
            error: RequestError::Refused {
                code: StatusCode::SERVICE_UNAVAILABLE,
                diagnostic: String::new(),
                retry_after: Some(Duration::from_secs(seconds)),
            },
        };
        assert_eq!(events(&mut server), [failed]);
    }
}

#[test]
fn a_client_that_goes_silent_fails_and_can_start_again() {
    let mut server = server();
    let mut peer = Peer::new(HOME);
    // It acknowledges the first request, and never answers it.
    let (_, asked) = peer.bootstrap(&mut server, &["ep=dev"], START);
    peer.transfers.acknowledge(&asked.unwrap());
    peer.exchange(&mut server, START);
    events(&mut server);

    let end = START + Config::default().request_timeout;
    server.handle_timeout(end - Duration::from_millis(1));
    assert_eq!(events(&mut server), []);
    assert_eq!(server.poll_timeout(), Some(end));
    server.handle_timeout(end);
    let failed = Event::Failed {
        address: HOME,
        endpoint: String::from("dev"),
        step: Step::Delete(SECURITY),
        error: RequestError::TimedOut,
    };
    assert_eq!(events(&mut server), [failed]);

    let (code, asked) = peer.bootstrap(&mut server, &["ep=nothing"], end);
    assert_eq!(code, "2.04");
    peer.answer(&mut server, &asked.unwrap(), ResponseType::Changed, end);
    let expected = [started("nothing"), finished("nothing")];
    assert_eq!(events(&mut server), expected);

    // And then nothing is left of it.
    while let Some(at) = server.poll_timeout() {
        server.handle_timeout(at);
    }
    assert!(server.peers.is_empty() && server.timers.is_empty());
}

#[test]
fn a_client_that_acknowledges_and_does_not_respond_gets_a_byte_a_second() {
    // RFC 7252, section 4.7, for one that asks for a bootstrap again every second.
    let mut server = server();
    let (hour, mut bytes) = (3600, 0);
    for second in 0..hour {
        let now = START + Duration::from_secs(second);
        server.handle_timeout(now);
        let mut ask = message(RequestType::Post, None, Path::Root);
        ask.header.message_id = u16::try_from(second).unwrap();
        ask.add_option(CoapOption::UriPath, "bs".into());
        ask.add_option(CoapOption::UriQuery, "ep=dev".into());
        ask.set_token(second.to_be_bytes().to_vec());
        server.receive(HOME, &ask.to_bytes().unwrap(), now);
        while let Some((_, datagram)) = server.poll_transmit(now) {
            let packet = Packet::from_bytes(&datagram).unwrap();
            if matches!(packet.header.code, MessageClass::Request(_)) {
                bytes += datagram.len();
                let [high, low] = packet.header.message_id.to_be_bytes();
                server.receive(HOME, &[0x60, 0, high, low], now);
            }
        }
        events(&mut server);
    }
    let limit = usize::try_from(hour).unwrap() + 247 + 50;
    assert!(bytes <= limit, "{bytes}");
    assert!(bytes > 50, "{bytes}");
}

/// What a client gets in an hour, in bytes, that acknowledges each request and responds to none. It asks
/// for a bootstrap in a new session each minute.
fn bytes_over_sessions(mut server: TestServer) -> usize {
    let mut bytes = 0;
    for minute in 0..60 {
        let now = START + Duration::from_secs(u64::from(minute) * 60);
        server.handle_timeout(now);
        let mut peer = Peer::new(100 + minute);
        let (_, mut asked) = peer.bootstrap(&mut server, &["ep=large"], now);
        while let Some(packet) = asked.take() {
            bytes += packet.to_bytes().unwrap().len();
            peer.transfers.acknowledge(&packet);
            peer.exchange(&mut server, now);
        }
        events(&mut server);
    }
    bytes
}

#[test]
fn a_client_that_does_not_respond_gets_a_byte_a_second_over_all_its_sessions() {
    // RFC 7252, section 4.7. What is outstanding ends with the session (section 9.1.1), but not that.
    let mut one = server();
    one.set_identity(|_| Some(b"dev".to_vec()));
    let bytes = bytes_over_sessions(one);
    assert!(bytes > 900 && bytes <= 3600 + 247 + 1100, "{bytes}");
    // Without an identity each session is a client of its own.
    let bytes = bytes_over_sessions(server());
    assert!(bytes > 50_000, "{bytes}");
}

#[test]
fn a_client_that_does_not_respond_is_remembered_until_the_next_request_may_go() {
    // RFC 7252, section 4.7.
    let mut server = server();
    let mut peer = Peer::new(HOME);
    let (_, asked) = peer.bootstrap(&mut server, &["ep=large"], START);
    peer.transfers.acknowledge(&asked.unwrap());
    peer.exchange(&mut server, START);
    let later = START + Duration::from_secs(600);
    while let Some(at) = server.poll_timeout().filter(|at| *at <= later) {
        server.handle_timeout(at);
    }
    let (code, asked) = peer.bootstrap(&mut server, &["ep=dev"], later);
    assert_eq!((code.as_str(), asked), ("2.04", None));
    // And then nothing is left of it.
    while let Some(at) = server.poll_timeout() {
        server.handle_timeout(at);
        while server.poll_transmit(at).is_some() {}
    }
    assert!(server.peers.is_empty() && server.timers.is_empty());
}

#[test]
fn a_client_that_asks_again_starts_from_the_beginning() {
    let mut server = server();
    let mut peer = Peer::new(HOME);
    let (_, asked) = peer.bootstrap(&mut server, &["ep=dev"], START);
    let late = peer
        .answer(&mut server, &asked.unwrap(), ResponseType::Deleted, START)
        .unwrap();
    assert_eq!(shown(&late), "Delete /1");
    events(&mut server);

    let (code, asked) = peer.bootstrap(&mut server, &["ep=dev"], START);
    assert_eq!(code, "2.04");
    // What was sent before that has no acknowledgement yet (RFC 7252, section 4.7).
    assert_eq!(asked, None);
    let abandoned = Event::Abandoned {
        address: HOME,
        endpoint: String::from("dev"),
    };
    assert_eq!(events(&mut server), [abandoned, started("dev")]);
    assert_eq!(server.sessions(), 1);

    // The answer to what was sent before that does not count.
    let next = peer.answer(&mut server, &late, ResponseType::Deleted, START);
    let asked = next.unwrap();
    assert_eq!(shown(&asked), "Delete /0");
    let next = peer.answer(&mut server, &asked, ResponseType::Deleted, START);
    assert_eq!(shown(&next.unwrap()), "Delete /1");
}

#[test]
fn an_endpoint_that_asks_from_another_address_starts_over_there() {
    let mut server = server_with(Config {
        max_sessions: 1,
        ..Config::default()
    });
    let mut before = Peer::new(HOME);
    let delete = before.bootstrap(&mut server, &["ep=dev"], START).1.unwrap();
    assert_eq!(events(&mut server), [started("dev")]);

    // Asking for what it does not get changes nothing.
    let mut after = Peer::new(2);
    let answer = after.bootstrap(&mut server, &["ep=stranger"], START);
    assert_eq!(answer, ("5.03".into(), None));

    let (code, asked) = after.bootstrap(&mut server, &["ep=dev"], START);
    assert_eq!(code, "2.04");
    let asked = asked.unwrap();
    assert_eq!(shown(&asked), "Delete /0");
    let endpoint = String::from("dev");
    let abandoned = Event::Abandoned {
        address: HOME,
        endpoint: endpoint.clone(),
    };
    let again = Event::Started {
        address: 2,
        endpoint,
    };
    assert_eq!(events(&mut server), [abandoned, again]);
    assert_eq!(server.sessions(), 1);

    let next = before.answer(&mut server, &delete, ResponseType::Deleted, START);
    assert_eq!(next, None, "the one before gets no more");
    let next = after.answer(&mut server, &asked, ResponseType::Deleted, START);
    assert_eq!(shown(&next.unwrap()), "Delete /1");
    assert_eq!(events(&mut server), []);
    // Nothing of the one before is kept for good.
    server.handle_timeout(START + Duration::from_secs(1000));
    assert!(!server.peers.contains_key(&HOME));
}

#[test]
fn the_address_an_endpoint_leaves_is_forgotten_as_soon_as_any_other() {
    let mut server = server();
    Peer::new(HOME).bootstrap(&mut server, &["ep=dev"], START);
    Peer::new(2).bootstrap(&mut server, &["ep=dev"], START);
    assert!(server.peers.contains_key(&HOME));
    // Not only once what was sent to it has timed out too.
    let lifetime = Params::default().exchange.exchange_lifetime();
    server.handle_timeout(START + lifetime);
    assert!(!server.peers.contains_key(&HOME));
}

/// RFC 7252, section 4.4.
#[test]
fn an_address_is_forgotten_only_when_the_last_message_id_is_free_again() {
    let mut server = server();
    let lifetime = Params::default().exchange.exchange_lifetime();
    server.receive(HOME, &[0x40, 1, 0, 1], START);
    let left_at = START + Duration::from_secs(10);
    assert!(server.poll_transmit(left_at).is_some());
    server.handle_timeout(left_at + lifetime - Duration::from_secs(1));
    assert!(server.peers.contains_key(&HOME));
    server.handle_timeout(left_at + lifetime);
    assert!(server.peers.is_empty());
}

#[test]
fn an_endpoint_that_starts_over_elsewhere_is_not_forgotten_when_there_is_no_room() {
    let mut server = server_with(Config {
        max_unregistered_addresses: 1,
        ..Config::default()
    });
    Peer::new(HOME).bootstrap(&mut server, &["ep=dev"], START);
    // Refused, and so the oldest of those with no session when the other becomes one.
    let mut after = Peer::new(2);
    after.bootstrap(&mut server, &["ep=stranger"], START);
    let (code, asked) = after.bootstrap(&mut server, &["ep=dev"], START);
    assert_eq!((code.as_str(), asked.is_some()), ("2.04", true));
    assert_eq!(server.sessions(), 1);
}

#[test]
fn a_client_gets_only_what_is_for_the_endpoint_that_it_is() {
    let access: Name = |from, request| match (from, request.endpoint.as_deref()) {
        (&HOME, None | Some("alias")) => Ok("dev".into()),
        _ => Err(Refusal::UnknownEndpoint),
    };
    let new =
        || BootstrapServer::with_access(Config::default(), count as _, Provide::default(), access);
    for queries in [&[][..], &["ep=alias"]] {
        let mut server = new();
        let (code, asked) = Peer::new(HOME).bootstrap(&mut server, queries, START);
        assert_eq!((code.as_str(), asked.is_some()), ("2.04", true));
        assert_eq!(events(&mut server), [started("dev")]);
    }
    let mut server = new();
    for (address, queries) in [(HOME, &["ep=absent"][..]), (2, &["ep=dev"]), (3, &[])] {
        let answer = Peer::new(address).bootstrap(&mut server, queries, START);
        assert_eq!(answer, ("4.00".into(), None), "{address} {queries:?}");
    }
    assert_eq!(events(&mut server), []);
}

#[test]
fn a_device_is_bootstrapped_only_from_an_address_of_its_name() {
    let access =
        NamesByAddress::new(|from: &Address, name: &str| *from == HOME && name != "nothing");
    let random = count as fn(&mut [u8]);
    let mut server =
        BootstrapServer::with_access(Config::default(), random, provide as Provided, access);
    let bootstrap = |id: u16, queries: &[&str]| {
        let mut request = message(RequestType::Post, None, Path::Root);
        request.header.message_id = id;
        request.add_option(CoapOption::UriPath, BOOTSTRAP_PATH.into());
        for query in queries {
            request.add_option(CoapOption::UriQuery, query.as_bytes().to_vec());
        }
        request.to_bytes().unwrap()
    };
    let refused = [(2, &["ep=dev"][..]), (HOME, &["ep=nothing"]), (HOME, &[])];
    for (id, (from, queries)) in (1..).zip(refused) {
        server.receive(from, &bootstrap(id, queries), START);
        let (to, answer) = server.poll_transmit(START).unwrap();
        let answer = Packet::from_bytes(&answer).unwrap();
        assert_eq!((to, answer.header.get_code().as_str()), (from, "4.00"));
        assert_eq!(server.poll_event(), None);
    }
    // Nor does the server start one there.
    let request = BootstrapRequest::new("dev");
    let refused = Err(StartError::Refused(Refusal::UnknownEndpoint));
    assert_eq!(server.start(2, &request, START), refused);

    server.receive(HOME, &bootstrap(9, &["ep=dev"]), START);
    assert_eq!(server.poll_event(), Some(started("dev")));
}

#[test]
fn past_the_limit_a_client_is_told_to_come_back_and_no_session_is_lost() {
    let mut server = server_with(Config {
        max_sessions: 2,
        max_unregistered_addresses: 3,
        ..Config::default()
    });
    let mut asked = Vec::new();
    for (address, name) in [(1, "ep=dev"), (2, "ep=absent")] {
        let mut peer = Peer::new(address);
        let (_, request) = peer.bootstrap(&mut server, &[name], START);
        asked.push((peer, request.unwrap()));
    }
    for address in 3..100 {
        let answer = Peer::new(address).bootstrap(&mut server, &["ep=nothing"], START);
        assert_eq!(answer, ("5.03".into(), None));
        assert!(server.peers.len() <= 5);
    }
    for (mut peer, request) in asked {
        let next = peer.answer(&mut server, &request, ResponseType::Deleted, START);
        assert_eq!(shown(&next.unwrap()), "Delete /1");
    }
    assert_eq!(server.sessions(), 2);
}

/// RFC 6690, section 4.
#[test]
fn the_path_of_a_bootstrap_is_found_at_the_well_known_one() {
    let mut server = server();
    let mut peer = Peer::new(HOME);
    for (method, answer, links) in [
        (RequestType::Get, "2.05", "</bs>"),
        (RequestType::Post, "4.05", ""),
    ] {
        let mut asked = message(method, None, Path::Root);
        for segment in [".well-known", "core"] {
            asked.add_option(CoapOption::UriPath, segment.into());
        }
        peer.transfers.send(asked).unwrap();
        let events = peer.exchange(&mut server, START);
        let [Received::Response(response)] = &events[..] else {
            panic!("{events:?}");
        };
        assert_eq!(response.header.get_code(), answer);
        assert_eq!(response.payload, links.as_bytes());
    }
    assert_eq!(server.sessions(), 0);
}

#[test]
fn a_datagram_that_is_no_request_does_nothing() {
    let mut server = server();
    for datagram in [&[][..], &[0xFF], &[0x40, 0, 0, 1], b"not a message"] {
        server.receive(HOME, datagram, START);
    }
    assert_eq!(events(&mut server), []);
}

#[test]
fn no_key_is_in_any_debug_output() {
    let configuration = provide(&HOME, &BootstrapRequest::new("dev")).unwrap();
    let debug = format!("{configuration:?}");
    assert_eq!(
        debug,
        "[Delete(Object(0)), Delete(Object(1)), Write(Instance(0, 7)), Write(Instance(1, 7))]"
    );
    let debug = format!("{:?}", account());
    // As text and as the numbers of its bytes.
    assert!(
        !debug.contains("SECRET") && !debug.contains("83"),
        "{debug}"
    );
}

fn configure(
    endpoint: &str,
    version: ProtocolVersion,
    preferred_format: Option<DataFormat>,
) -> (Security, Server) {
    let (security, server, _) = bootstrapped(endpoint, version, preferred_format);
    (security, server)
}

/// Has a server configure the client of this workspace. Gives what became of its objects, and what
/// it answered.
fn bootstrapped(
    endpoint: &str,
    version: ProtocolVersion,
    preferred_format: Option<DataFormat>,
) -> (Security, Server, Vec<Answers>) {
    let bootstrap = SecurityAccount::bootstrap(BOOTSTRAP_URI, Credentials::None);
    let mut objects = (
        Security::new(bootstrap),
        Server::new(3, 60),
        Device::default(),
        AccessControl::default(),
    );
    if endpoint == "asked" {
        // It keeps the account it has, which is whole.
        let account = SecurityAccount::server(3, "coap://old.example.com", Credentials::None);
        objects.0.accounts.insert(3, account);
    }
    let mut parameters = BootstrapRequest::new(endpoint);
    parameters.preferred_format = preferred_format;
    let mut config = client::Config::default();
    config.version = version;
    let mut client = Bootstrap::new(parameters, config, count as fn(&mut [u8])).unwrap();
    client.start(&mut objects, START).unwrap();

    let mut server = server();
    pass_all(&mut client, &mut objects, &mut server);
    // A device of 1.0 that has two servers then would need rights (LwM2M 1.0.2, section 7.3.1.3).
    let end = match (endpoint, version) {
        ("asked", ProtocolVersion::V1_0) => Event::Failed {
            address: HOME,
            endpoint: endpoint.into(),
            step: Step::Finish,
            error: RequestError::Refused {
                code: StatusCode::NOT_ACCEPTABLE,
                diagnostic: String::new(),
                retry_after: None,
            },
        },
        _ => finished(endpoint),
    };
    assert_eq!(events(&mut server), [started(endpoint), end]);
    (objects.0, objects.1, server.provider.heard)
}

/// Passes messages on until neither has any more.
fn pass_all(
    client: &mut Bootstrap<fn(&mut [u8])>,
    objects: &mut impl lwm2m_client::Objects,
    server: &mut TestServer,
) {
    loop {
        let mut quiet = true;
        while let Some(datagram) = client.poll_transmit(START) {
            server.receive(HOME, &datagram, START);
            quiet = false;
        }
        while let Some((_, datagram)) = server.poll_transmit(START) {
            client.receive(&datagram, objects, START);
            quiet = false;
        }
        if quiet {
            break;
        }
    }
}

#[test]
fn the_client_of_this_workspace_ends_up_with_the_configuration() {
    for (version, preferred_format) in [
        (ProtocolVersion::V1_0, None),
        (ProtocolVersion::V1_1, None),
        (ProtocolVersion::V1_1, Some(DataFormat::SenmlCbor)),
        (ProtocolVersion::V1_1, Some(DataFormat::SenmlJson)),
    ] {
        let (security, server) = configure("dev", version, preferred_format);
        let credentials = account().credentials;
        let accounts = [
            (
                0,
                SecurityAccount::bootstrap(BOOTSTRAP_URI, Credentials::None),
            ),
            (
                7,
                SecurityAccount::server(7, "coaps://example.com", credentials),
            ),
        ];
        assert!(security.accounts.into_iter().eq(accounts));
        let ids: Vec<_> = server.accounts.keys().collect();
        assert_eq!(ids, [&7]);
        assert_eq!(server.accounts[&7].lifetime, 86_400);
    }
}

#[test]
fn the_client_of_this_workspace_learns_how_to_check_a_certificate() {
    for preferred_format in [
        None,
        Some(DataFormat::SenmlCbor),
        Some(DataFormat::SenmlJson),
    ] {
        let version = ProtocolVersion::V1_1;
        let (security, _) = configure("certified", version, preferred_format);
        let account = certified_account();
        let mut expected = SecurityAccount::server(7, account.uri, account.credentials);
        expected.handshake = account.handshake;
        assert_eq!(security.accounts[&7], expected);
    }
}

#[test]
fn a_client_without_the_instance_that_is_to_be_deleted_is_configured_all_the_same() {
    let (security, _) = configure("absent", ProtocolVersion::V1_1, None);
    assert!(security.accounts.contains_key(&7));
}

#[test]
fn a_client_that_asks_again_and_cannot_be_configured_then_has_no_session() {
    let mut server = server();
    let mut peer = Peer::new(HOME);
    peer.bootstrap(&mut server, &["ep=dev"], START);
    events(&mut server);

    let answer = peer.bootstrap(&mut server, &["ep=bad"], START);
    assert_eq!(answer, ("5.00".into(), None));
    let path = Path::Resource(1, 0, 0);
    let expected = [
        Event::Abandoned {
            address: HOME,
            endpoint: String::from("dev"),
        },
        Event::Failed {
            address: HOME,
            endpoint: String::from("bad"),
            step: Step::Delete(path),
            error: RequestError::Path(path),
        },
    ];
    assert_eq!(events(&mut server), expected);
    assert_eq!(server.sessions(), 0);
}

#[test]
fn an_endpoint_that_cannot_be_configured_elsewhere_keeps_its_session() {
    let mut server = server();
    let mut home = Peer::new(HOME);
    let query = ["ep=only at home"];
    let asked = home.bootstrap(&mut server, &query, START).1.unwrap();
    let mut elsewhere = Peer::new(2);
    let answer = elsewhere.bootstrap(&mut server, &query, START);
    assert_eq!(answer, ("5.00".into(), None));
    let failed = events(&mut server);
    assert!(
        matches!(
            failed[..],
            [Event::Started { .. }, Event::Failed { address: 2, .. }]
        ),
        "{failed:?}"
    );

    let finish = home.answer(&mut server, &asked, ResponseType::Deleted, START);
    home.answer(&mut server, &finish.unwrap(), ResponseType::Changed, START);
    assert_eq!(events(&mut server), [finished("only at home")]);
    // Nothing of either address is kept for good.
    server.handle_timeout(START + Duration::from_secs(1000));
    assert!(server.peers.is_empty());
}

/// Has a client asked for its links, and gives the request for its values.
fn asked_for_values(peer: &mut Peer, server: &mut TestServer, name: &str) -> Packet {
    let asked = peer.bootstrap(server, &[name], START).1.unwrap();
    assert_eq!((shown(&asked).as_str(), accept(&asked)), ("Get /", 40));
    let links = content(40, b"</>;lwm2m=1.1,</0/0>,</1/0>;ssid=5");
    peer.reply(server, &asked, links, START).unwrap()
}

fn paths(links: &[Link]) -> Vec<Path> {
    links.iter().map(|link| link.path).collect()
}

#[test]
fn a_client_is_asked_what_it_has_before_it_is_configured() {
    let mut server = server();
    let mut peer = Peer::new(HOME);
    let asked = asked_for_values(&mut peer, &mut server, "ep=asked");
    assert_eq!((shown(&asked).as_str(), accept(&asked)), ("Get /1", 11542));
    let value = |instance, value: i64| Node::new(Path::Resource(1, instance, 0), value.into());
    let tlv = |nodes: &[Node]| DataFormat::Tlv.encode(SERVER, None, nodes).unwrap();
    assert!(server.provider.heard.is_empty());
    // A resource that the server does not know is no error (LwM2M Core 1.1, section 6.1.7.4).
    let unknown = Node::new(Path::Resource(1, 0, 99), vec![9].into());
    let answer = content(11542, &tlv(&[value(0, 5), unknown.clone()]));
    let mut asked = peer.reply(&mut server, &asked, answer, START).unwrap();
    let first = &server.provider.heard[0];
    let before = [Path::Root, Path::Instance(0, 0), Path::Instance(1, 0)];
    assert_eq!(paths(&first.links), before);
    assert_eq!(first.links[2].short_server_id, Some(5));
    assert_eq!(first.nodes, [value(0, 5), unknown]);

    for path in ["Put /0/7", "Put /1/7"] {
        assert_eq!(shown(&asked), path);
        let next = peer.answer(&mut server, &asked, ResponseType::Changed, START);
        asked = next.unwrap();
    }
    // What is asked again takes the place of what was said of it, and of nothing else.
    assert_eq!((shown(&asked).as_str(), accept(&asked)), ("Get /1", 40));
    let links = content(40, b"</>;lwm2m=1.1,</1/7>;ssid=7");
    let asked = peer.reply(&mut server, &asked, links, START).unwrap();
    assert_eq!((shown(&asked).as_str(), accept(&asked)), ("Get /1", 11542));
    let answer = content(11542, &tlv(&[value(7, 7)]));
    let asked = peer.reply(&mut server, &asked, answer, START).unwrap();
    let second = &server.provider.heard[1];
    let after = [Path::Instance(0, 0), Path::Root, Path::Instance(1, 7)];
    assert_eq!(paths(&second.links), after);
    assert_eq!(second.nodes, [value(7, 7)]);

    assert_eq!(shown(&asked), "Post /bs");
    peer.answer(&mut server, &asked, ResponseType::Changed, START);
    assert_eq!(events(&mut server), [started("asked"), finished("asked")]);
}

#[test]
fn a_client_that_does_not_have_what_it_is_asked_for_goes_on() {
    let mut server = server();
    let mut peer = Peer::new(HOME);
    let asked = asked_for_values(&mut peer, &mut server, "ep=asked");
    let next = peer.answer(&mut server, &asked, ResponseType::NotFound, START);
    assert_eq!(shown(&next.unwrap()), "Put /0/7");
    let heard = &server.provider.heard[0];
    assert_eq!((heard.links.len(), heard.nodes.len()), (3, 0));
}

#[test]
fn a_client_without_an_object_is_told_apart_from_one_that_says_nothing_of_itself() {
    let mut server = server();
    let mut peer = Peer::new(HOME);
    let asked = peer.bootstrap(&mut server, &["ep=asked of one"], START).1;
    let next = peer.answer(&mut server, &asked.unwrap(), ResponseType::NotFound, START);
    let next = next.unwrap();
    assert_eq!(shown(&next), "Put /0/7");
    assert_eq!(server.provider.heard, [Answers::default()]);
    events(&mut server);

    // Of everything it has, there is always something.
    peer.bootstrap(&mut server, &["ep=asked"], START);
    let asked = peer.answer(&mut server, &next, ResponseType::Changed, START);
    let next = peer.answer(&mut server, &asked.unwrap(), ResponseType::NotFound, START);
    assert_eq!(next, None);
    let failed = Event::Failed {
        address: HOME,
        endpoint: String::from("asked"),
        step: Step::Discover(Path::Root),
        error: RequestError::Refused {
            code: StatusCode::NOT_FOUND,
            diagnostic: String::new(),
            retry_after: None,
        },
    };
    assert_eq!(events(&mut server).pop(), Some(failed));
    assert_eq!(server.provider.heard.len(), 1);
    assert_eq!(server.sessions(), 0);
}

#[test]
fn links_that_were_not_asked_for_are_left_out() {
    let mut server = server();
    let mut peer = Peer::new(HOME);
    let asked = peer.bootstrap(&mut server, &["ep=asked of one"], START).1;
    let links = content(
        40,
        b"</>;lwm2m=1.1,</0/0>,</1>;ver=1.1,</1/0>,</1/0/1>,</11/0>",
    );
    peer.reply(&mut server, &asked.unwrap(), links, START);
    let expected = [Path::Root, SERVER, Path::Instance(1, 0)];
    assert_eq!(paths(&server.provider.heard[0].links), expected);
}

#[test]
fn what_comes_after_the_answers_is_in_the_format_the_client_prefers() {
    let mut server = server();
    let mut peer = Peer::new(HOME);
    let queries = ["ep=asked", "pct=112"];
    let asked = peer.bootstrap(&mut server, &queries, START).1.unwrap();
    let links = content(40, b"</>;lwm2m=1.1,</0/0>");
    let asked = peer.reply(&mut server, &asked, links, START).unwrap();
    assert_eq!(accept(&asked), 112);
    let next = peer.answer(&mut server, &asked, ResponseType::NotFound, START);
    let next = next.unwrap();
    assert_eq!(shown(&next), "Put /0/7");
    let format = next.get_first_option_as::<OptionValueU16>(CoapOption::ContentFormat);
    assert_eq!(format.unwrap().unwrap().0, 112);
}

#[test]
fn a_provider_can_ask_only_so_many_times() {
    let mut server = server_with(Config {
        max_rounds: 3,
        ..Config::default()
    });
    let mut peer = Peer::new(HOME);
    let asked = peer.bootstrap(&mut server, &["ep=asked for ever"], START).1;
    let mut asked = asked.unwrap();
    let answer = || content(40, b"</>;lwm2m=1.1,</1>");
    for path in ["Get /1", "Get /1"] {
        asked = peer.reply(&mut server, &asked, answer(), START).unwrap();
        assert_eq!(shown(&asked), path);
    }
    assert_eq!(peer.reply(&mut server, &asked, answer(), START), None);
    let failed = Event::Failed {
        address: HOME,
        endpoint: String::from("asked for ever"),
        step: Step::Discover(SERVER),
        error: RequestError::TooManyRounds,
    };
    assert_eq!(events(&mut server), [started("asked for ever"), failed]);
    assert_eq!(server.sessions(), 0);
}

#[test]
fn the_client_of_this_workspace_is_as_before_when_it_is_refused_after_it_answered() {
    let bootstrap = SecurityAccount::bootstrap(BOOTSTRAP_URI, Credentials::None);
    let mut objects = (
        Security::new(bootstrap),
        Server::new(3, 60),
        Device::default(),
    );
    let before = (objects.0.clone(), objects.1.clone());
    let mut config = client::Config::default();
    config.retry.count = 1;
    config.retry.sequence_count = 1;
    let mut client = Bootstrap::new(
        BootstrapRequest::new("refused"),
        config,
        count as fn(&mut [u8]),
    )
    .unwrap();
    client.start(&mut objects, START).unwrap();
    let mut server = server();
    pass_all(&mut client, &mut objects, &mut server);
    // What it said after the delete and the writes.
    let given = Path::Instance(1, 7);
    let links = &server.provider.heard[1].links;
    assert!(links.iter().any(|link| link.path == given));
    let refused = Event::Refused {
        address: HOME,
        endpoint: String::from("refused"),
        refusal: Refusal::Forbidden,
    };
    assert_eq!(events(&mut server), [started("refused"), refused]);
    assert_eq!(server.sessions(), 0);

    // It hears no more, and gives up by itself.
    let end = START + Params::default().exchange.exchange_lifetime();
    let mut now = START;
    let mut happened = Vec::new();
    while let Some(at) = client.poll_timeout()
        && at <= end
        && client.is_active()
    {
        now = at;
        client.handle_timeout(&mut objects, now);
        happened.extend(core::iter::from_fn(|| client.poll_event()));
    }
    assert_eq!(now, end);
    let last = happened.pop().unwrap();
    assert!(
        matches!(
            last,
            client::Event::Failed {
                failure: client::Failure::Unfinished,
                ..
            }
        ),
        "{last:?}"
    );
    assert!((objects.0, objects.1) == before);
}

#[test]
fn the_version_of_lwm2m_is_read_as_the_examples_of_1_0_have_it() {
    let mut server = server();
    let mut peer = Peer::new(HOME);
    let asked = peer.bootstrap(&mut server, &["ep=asked"], START).1;
    let links = content(40, b"lwm2m=\"1.0\",</0/0>;ssid=101, </0/1/>");
    let asked = peer.reply(&mut server, &asked.unwrap(), links, START);
    peer.answer(&mut server, &asked.unwrap(), ResponseType::NotFound, START);
    let links = &server.provider.heard[0].links;
    let expected = [Path::Root, Path::Instance(0, 0), Path::Instance(0, 1)];
    assert_eq!(paths(links), expected);
    assert_eq!(links[0].enabler_version, Some(Version(1, 0)));
}

#[test]
fn values_that_were_not_asked_for_are_left_out() {
    let mut server = server();
    let mut peer = Peer::new(HOME);
    let asked = asked_for_values(&mut peer, &mut server, "ep=asked");
    let json = br#"[{"n":"/1/0/0","v":5},{"n":"/3/0/9","v":100}]"#;
    peer.reply(&mut server, &asked, content(110, json), START);
    let expected = [Node::new(Path::Resource(1, 0, 0), 5.into())];
    assert_eq!(server.provider.heard[0].nodes, expected);
}

#[test]
fn a_wrong_answer_ends_the_bootstrap_of_that_client_only() {
    let unreadable = |reason| RequestError::Unreadable { reason };
    let refused = RequestError::Refused {
        code: StatusCode::METHOD_NOT_ALLOWED,
        diagnostic: String::new(),
        retry_after: None,
    };
    let mut critical = content(11542, b"");
    critical.add_option(CoapOption::Unknown(65001), Vec::new());
    for (answer, error) in [
        (response(ResponseType::MethodNotAllowed), refused),
        (
            response(ResponseType::Changed),
            unreadable(Unreadable::Code),
        ),
        (critical, unreadable(Unreadable::Option(65001))),
        (content(40, b""), unreadable(Unreadable::Format(Some(40)))),
        (
            content(11542, &[0xC8]),
            unreadable(Unreadable::Data(DecodeError::Malformed)),
        ),
        (
            content(11542, &[0xC0; 5000]),
            RequestError::Transfer(Failure::TooLarge),
        ),
    ] {
        let mut server = server();
        let mut other = Peer::new(2);
        let asked = other.bootstrap(&mut server, &["ep=dev"], START).1.unwrap();
        events(&mut server);

        let mut peer = Peer::new(HOME);
        let values = asked_for_values(&mut peer, &mut server, "ep=asked");
        assert_eq!(peer.reply(&mut server, &values, answer, START), None);
        let failed = Event::Failed {
            address: HOME,
            endpoint: String::from("asked"),
            step: Step::Read(SERVER),
            error,
        };
        assert_eq!(events(&mut server), [started("asked"), failed]);
        assert!(server.provider.heard.is_empty());
        assert_eq!(server.sessions(), 1);

        let next = other.answer(&mut server, &asked, ResponseType::Deleted, START);
        assert_eq!(shown(&next.unwrap()), "Delete /1");
    }
}

#[test]
fn links_that_cannot_be_read_end_the_bootstrap() {
    let mut server = server();
    let mut peer = Peer::new(HOME);
    let asked = peer.bootstrap(&mut server, &["ep=asked"], START).1.unwrap();
    let answer = content(40, b"</0/0>;ssid=x");
    assert_eq!(peer.reply(&mut server, &asked, answer, START), None);
    let reason = Unreadable::Links(ParseLinksError::Attribute);
    let failed = Event::Failed {
        address: HOME,
        endpoint: String::from("asked"),
        step: Step::Discover(Path::Root),
        error: RequestError::Unreadable { reason },
    };
    assert_eq!(events(&mut server), [started("asked"), failed]);
}

#[test]
fn how_much_a_client_can_say_is_limited_for_all_answers_together() {
    // The three links that it has, and this many values.
    for (count, fits) in [(2, true), (3, false)] {
        let mut server = server_with(Config {
            max_values: 5,
            ..Config::default()
        });
        let mut peer = Peer::new(HOME);
        let mut asked = asked_for_values(&mut peer, &mut server, "ep=asked twice");
        let nodes: Vec<_> = (0..count)
            .map(|id| Node::new(Path::Resource(1, 0, id), 1.into()))
            .collect();
        let values = DataFormat::Tlv.encode(SERVER, None, &nodes).unwrap();
        // The second answer takes the place of the first.
        for _ in 0..2 {
            match peer.reply(&mut server, &asked, content(11542, &values), START) {
                Some(next) => asked = next,
                None => break,
            }
        }
        assert_eq!(server.sessions() == 1, fits, "{count}");
        if fits {
            assert_eq!(shown(&asked), "Post /bs");
            assert_eq!(server.provider.heard[0].nodes, nodes);
        } else {
            let reason = Unreadable::Data(DecodeError::TooManyValues);
            let error = RequestError::Unreadable { reason };
            let ended = events(&mut server).pop();
            assert!(
                matches!(&ended, Some(Event::Failed { error: why, .. }) if *why == error),
                "{ended:?}"
            );
        }
    }
}

#[test]
fn what_cannot_be_asked_is_an_error() {
    let mut server = server();
    let mut peer = Peer::new(HOME);
    let answer = peer.bootstrap(&mut server, &["ep=bad question"], START);
    assert_eq!(answer, ("5.00".into(), None));
    let failed = |endpoint: &str, step, path| Event::Failed {
        address: HOME,
        endpoint: String::from(endpoint),
        step,
        error: RequestError::Path(path),
    };
    let expected = failed("bad question", Step::Read(SECURITY), SECURITY);
    assert_eq!(events(&mut server), [expected]);

    // Also when it comes after an answer. Nothing of that configuration is sent.
    let asked = asked_for_values(&mut peer, &mut server, "ep=asked badly");
    let next = peer.answer(&mut server, &asked, ResponseType::NotFound, START);
    assert_eq!(next, None);
    let path = Path::Instance(0, 0);
    let expected = failed("asked badly", Step::Discover(path), path);
    assert_eq!(events(&mut server), [started("asked badly"), expected]);
    assert_eq!(server.sessions(), 0);

    let encode = |configuration: Configuration| configuration.encode(None).is_ok();
    let new = Configuration::new;
    for path in [Path::Resource(1, 0, 0), Path::Object(u16::MAX)] {
        assert!(!encode(new().discover(path)), "{path}");
        assert!(!encode(new().read(path)), "{path}");
    }
    assert!(!encode(new().read(Path::Root)));
    assert!(!encode(new().read(Path::Object(3))));
    assert!(encode(new().read(Path::Instance(2, 0))));
    for format in [DataFormat::Opaque, DataFormat::Text, DataFormat::Json] {
        assert!(!encode(new().read(SERVER).with_format(format)));
    }
    // LwM2M 1.0.2, section 6.4.4.
    let resource = Path::Resource(1, 0, 1);
    let lifetime = Node::new(resource, lwm2m_core::data::Value::Integer(60));
    let written = |nodes: &[Node]| {
        let nodes = nodes.iter().cloned();
        encode(new().write(SERVER, nodes).with_format(DataFormat::Json))
    };
    // RFC 8428, section 3.
    assert!(encode(new().write(SERVER, []).with_format(DataFormat::Tlv)));
    for format in [DataFormat::SenmlJson, DataFormat::SenmlCbor] {
        assert!(!encode(new().write(SERVER, []).with_format(format)));
    }
    assert!(written(core::slice::from_ref(&lifetime)));
    assert!(!written(&[lifetime.with_time(-5.0)]));
    assert!(!written(&[]));
    // It is no list of links (RFC 6690, section 2).
    let links = |text: &str| Node::new(resource, lwm2m_core::data::Value::CoreLink(text.into()));
    assert!(encode(new().write(SERVER, [links("</3/0>")])));
    assert!(!encode(new().write(SERVER, [links("/3/0")])));
}

#[test]
fn the_client_of_this_workspace_says_what_it_has() {
    for (version, preferred_format) in [
        (ProtocolVersion::V1_0, None),
        (ProtocolVersion::V1_1, None),
        (ProtocolVersion::V1_1, Some(DataFormat::SenmlCbor)),
        (ProtocolVersion::V1_1, Some(DataFormat::SenmlJson)),
    ] {
        let (_, server, heard) = bootstrapped("asked", version, preferred_format);
        // The account it had is still there, and alone when it refuses a second.
        let accounts: &[u16] = match version {
            ProtocolVersion::V1_0 => &[0],
            _ => &[0, 7],
        };
        assert!(server.accounts.keys().eq(accounts));
        let expected = match version {
            ProtocolVersion::V1_0 => Version(1, 0),
            _ => Version(1, 1),
        };
        let is_root = |link: &&Link| link.path == Path::Root;
        let is_server = |link: &&Link| link.short_server_id == Some(3);
        // LwM2M 1.0 does not have the URI.
        let uri = (version != ProtocolVersion::V1_0).then_some("coap://old.example.com");
        let account_of_3 = [Path::Instance(0, 3), Path::Instance(1, 0)];
        let mut of_servers = Vec::new();
        for answers in &heard {
            let root = answers.links.iter().find(is_root).unwrap();
            assert_eq!(root.enabler_version, Some(expected));
            let links: Vec<_> = answers.links.iter().filter(is_server).collect();
            assert_eq!([links[0].path, links[1].path], account_of_3);
            assert_eq!(links[0].server_uri.as_deref(), uri);
            let ids = answers.nodes.iter().filter_map(|node| match node.path {
                Path::Resource(1, instance, 0) => Some((instance, node.value.clone())),
                _ => None,
            });
            of_servers.push(ids.collect::<Vec<_>>());
        }
        let expected = [vec![(0, 3.into())], vec![(0, 3.into()), (7, 7.into())]];
        assert_eq!(of_servers, expected, "{version} {preferred_format:?}");
    }
}

#[test]
fn a_closure_that_asks_does_not_use_the_answers() {
    let mut provider = |_: &Address, _: &BootstrapRequest| -> Result<Configuration, Refusal> {
        Ok(Configuration::new().discover(Path::Root))
    };
    let request = BootstrapRequest::new("dev");
    let next = provider.answered(&HOME, &request, &Answers::default());
    assert!(next == Ok(Configuration::new()));
}

/// Has the server start with a client at home, and gives its first request.
fn start(server: &mut TestServer, peer: &mut Peer, name: &str) -> Packet {
    let request = BootstrapRequest::new(name);
    server.start(peer.address, &request, START).unwrap();
    let events = peer.exchange(server, START);
    let requests = events.into_iter().filter_map(|event| match event {
        Received::Request(request) => Some(request),
        _ => None,
    });
    let [request] = <[Packet; 1]>::try_from(requests.collect::<Vec<_>>()).unwrap();
    request
}

#[test]
fn the_server_starts_with_a_client_that_did_not_ask() {
    let mut server = server();
    let mut peer = Peer::new(HOME);
    let mut asked = start(&mut server, &mut peer, "asked");
    assert_eq!(events(&mut server), [started("asked")]);
    assert_eq!(server.sessions(), 1);
    assert_eq!(shown(&asked), "Get /");
    // It is asked and answers as after a request of its own.
    let links = content(40, b"</>;lwm2m=1.0,</0/0>");
    asked = peer.reply(&mut server, &asked, links, START).unwrap();
    for (path, code) in [
        ("Get /1", ResponseType::NotFound),
        ("Put /0/7", ResponseType::Changed),
        ("Put /1/7", ResponseType::Changed),
        ("Get /1", ResponseType::NotFound),
        ("Get /1", ResponseType::NotFound),
    ] {
        assert_eq!(shown(&asked), path);
        asked = peer.answer(&mut server, &asked, code, START).unwrap();
    }
    assert_eq!(shown(&asked), "Post /bs");
    peer.answer(&mut server, &asked, ResponseType::Changed, START);
    assert_eq!(events(&mut server), [finished("asked")]);
    assert_eq!(server.provider.heard.len(), 2);
}

#[test]
fn what_the_server_does_not_start_sends_nothing_and_leaves_nothing() {
    let mut server = server_with(Config {
        max_sessions: 1,
        ..Config::default()
    });
    let path = Path::Resource(1, 0, 0);
    let error = StartError::Configuration {
        step: Step::Delete(path),
        error: RequestError::Path(path),
    };
    let forbidden = StartError::Refused(Refusal::Forbidden);
    let unknown = StartError::Refused(Refusal::UnknownEndpoint);
    for (name, error) in [("bad", error), ("banned", forbidden), ("stranger", unknown)] {
        let request = BootstrapRequest::new(name);
        assert_eq!(server.start(HOME, &request, START), Err(error));
        assert!(server.peers.is_empty());
    }

    let mut peer = Peer::new(HOME);
    let asked = start(&mut server, &mut peer, "dev");
    events(&mut server);
    for (address, name, error) in [
        (HOME, "dev", StartError::UnderWay),
        (2, "dev", StartError::UnderWay),
        (HOME, "nothing", StartError::UnderWay),
        (2, "nothing", StartError::TooManySessions),
    ] {
        let request = BootstrapRequest::new(name);
        assert_eq!(server.start(address, &request, START), Err(error));
    }
    assert_eq!(server.poll_transmit(START), None);
    assert_eq!(events(&mut server), []);
    // What is under way goes on.
    let next = peer.answer(&mut server, &asked, ResponseType::Deleted, START);
    assert_eq!(shown(&next.unwrap()), "Delete /1");
}

#[test]
fn an_address_that_does_not_answer_costs_a_few_datagrams_and_is_forgotten() {
    let mut server = server();
    let request = BootstrapRequest::new("dev");
    server.start(HOME, &request, START).unwrap();
    let (mut now, mut sent, mut failed) = (START, 0, None);
    loop {
        while server.poll_transmit(now).is_some() {
            sent += 1;
        }
        if failed.is_none() && server.sessions() == 0 {
            failed = Some(now);
        }
        let Some(at) = server.poll_timeout() else {
            break;
        };
        now = at;
        server.handle_timeout(now);
    }
    let exchange = Params::default().exchange;
    assert_eq!(sent, 1 + exchange.max_retransmit);
    assert!(failed.unwrap() <= START + exchange.max_transmit_wait());
    let ended = Event::Failed {
        address: HOME,
        endpoint: String::from("dev"),
        step: Step::Delete(SECURITY),
        error: RequestError::TimedOut,
    };
    assert_eq!(events(&mut server), [started("dev"), ended]);
    assert!(server.peers.is_empty() && server.timers.is_empty());
}

#[test]
fn a_client_that_asks_while_the_server_has_started_gets_the_whole_from_the_beginning() {
    let mut server = server();
    let mut peer = Peer::new(HOME);
    let asked = start(&mut server, &mut peer, "dev");
    let next = peer.answer(&mut server, &asked, ResponseType::Deleted, START);
    events(&mut server);
    let (code, asked) = peer.bootstrap(&mut server, &["ep=dev"], START);
    assert_eq!((code.as_str(), asked), ("2.04", None));
    // Once the client has what was sent before.
    let asked = peer.answer(&mut server, &next.unwrap(), ResponseType::Deleted, START);
    assert_eq!(shown(&asked.unwrap()), "Delete /0");
    let abandoned = Event::Abandoned {
        address: HOME,
        endpoint: String::from("dev"),
    };
    assert_eq!(events(&mut server), [abandoned, started("dev")]);
}

const WITHIN: Duration = Duration::from_secs(20);

fn asking(within: impl Into<Option<Duration>>) -> TestServer {
    server_with(Config {
        fresh_within: within.into(),
        ..Config::default()
    })
}

/// The value that a Bootstrap-Request is refused with, when it has none that is good.
fn refused(server: &mut TestServer, address: Address, id: u16, now: Duration) -> Vec<u8> {
    let mut request = message(RequestType::Post, None, Path::Root);
    request.add_option(CoapOption::UriPath, BOOTSTRAP_PATH.into());
    request.add_option(CoapOption::UriQuery, b"ep=dev".to_vec());
    request.add_option(ECHO, b"forged!!".to_vec());
    request.header.message_id = id;
    server.receive(address, &request.to_bytes().unwrap(), now);
    let (_, datagram) = server.poll_transmit(now).unwrap();
    let refusal = Packet::from_bytes(&datagram).unwrap();
    assert_eq!(refusal.header.get_code(), "4.01");
    assert!(refusal.payload.is_empty());
    refusal.get_first_option(ECHO).unwrap().clone()
}

#[test]
fn a_bootstrap_request_counts_only_with_an_echo_option_when_that_is_turned_on() {
    let mut server = asking(WITHIN);
    let first = refused(&mut server, HOME, 800, START);
    assert_eq!(refused(&mut server, HOME, 800, START), first);
    assert_ne!(refused(&mut server, 2, 1, START), first);
    assert_eq!((server.sessions(), events(&mut server)), (0, vec![]));

    let mut peer = Peer::new(HOME);
    let (code, asked) = peer.bootstrap(&mut server, &["ep=dev"], START);
    assert_eq!(code, "2.04");
    assert_eq!(events(&mut server), [started("dev")]);
    // One that is late, or of another that takes the name, does not end what is under way.
    refused(&mut server, HOME, 900, START + WITHIN);
    refused(&mut server, 3, 1, START + WITHIN);
    assert_eq!((server.sessions(), events(&mut server)), (1, vec![]));
    let mut asked = asked;
    while let Some(request) = asked {
        let done = match method(&request) {
            RequestType::Delete => ResponseType::Deleted,
            _ => ResponseType::Changed,
        };
        asked = peer.answer(&mut server, &request, done, START + WITHIN);
    }
    assert_eq!(events(&mut server), [finished("dev")]);
}

#[test]
fn an_address_is_kept_long_enough_to_answer() {
    let mut server = asking(WITHIN);
    refused(&mut server, HOME, 800, START);
    let late = START + Duration::from_secs(246);
    server.handle_timeout(late);
    let shown = refused(&mut server, HOME, 801, late);
    let later = late + Duration::from_secs(2);
    server.handle_timeout(later);
    // It still has the same for it.
    assert_eq!(refused(&mut server, HOME, 802, later), shown);
    server.handle_timeout(later + Duration::from_secs(248));
    assert_eq!(server.poll_timeout(), None);
}

#[test]
fn a_server_that_asks_for_the_echo_option_can_start_by_itself() {
    let mut server = asking(WITHIN);
    server
        .start(HOME, &BootstrapRequest::new("dev"), START)
        .unwrap();
    assert!(server.poll_transmit(START).is_some());
    assert_eq!(events(&mut server), [started("dev")]);
}

#[test]
fn our_client_and_our_server_can_both_ask_for_the_echo_option() {
    let run = |server: &mut TestServer, client_within| {
        let account = SecurityAccount::bootstrap(BOOTSTRAP_URI, Credentials::None);
        let mut objects = (
            Security::new(account),
            Server::new(3, 60),
            Device::default(),
        );
        let mut config = client::Config::default();
        config.fresh_within = client_within;
        let parameters = BootstrapRequest::new("dev");
        let mut client = Bootstrap::new(parameters, config, count as fn(&mut [u8])).unwrap();
        client.start(&mut objects, START).unwrap();
        pass_all(&mut client, &mut objects, server);
        let has_account = objects.0.accounts.contains_key(&7);
        let events: Vec<_> = core::iter::from_fn(|| client.poll_event()).collect();
        (has_account, events)
    };
    for (server_within, client_within) in [
        (None, Some(WITHIN)),
        (Some(WITHIN), None),
        (Some(WITHIN), Some(WITHIN)),
    ] {
        let mut server = asking(server_within);
        assert!(run(&mut server, client_within).0);
        assert_eq!(events(&mut server), [started("dev"), finished("dev")]);
    }

    // What is never content gets each request twice, and that is all.
    let mut server = asking(Duration::ZERO);
    let (has_account, heard) = run(&mut server, None);
    assert!(!has_account);
    let [client::Event::Failed { failure, .. }] = &heard[..] else {
        panic!("{heard:?}");
    };
    assert!(
        matches!(failure, client::Failure::Refused { code, .. } if *code == StatusCode::UNAUTHORIZED)
    );
    assert_eq!(events(&mut server), []);

    let mut server = server_with(Config::default());
    assert!(!run(&mut server, Some(Duration::ZERO)).0);
    assert!(matches!(
        &events(&mut server)[..],
        [Event::Started { .. }, Event::Failed { .. }]
    ));
}

#[test]
fn a_session_waits_for_a_request_of_the_last_one_and_has_all_its_time_after_that() {
    let mut server = server();
    let mut peer = Peer::new(HOME);
    peer.bootstrap(&mut server, &["ep=dev"], START);
    let again = START + Duration::from_secs(20);
    let (code, asked) = peer.bootstrap(&mut server, &["ep=dev"], again);
    assert_eq!((code.as_str(), asked), ("2.04", None));
    events(&mut server);
    // What was sent before is not sent again, as it is not of this session.
    let mut sent = Vec::new();
    let failed_at = loop {
        let now = server.poll_timeout().unwrap();
        server.handle_timeout(now);
        while let Some((_, datagram)) = server.poll_transmit(now) {
            sent.push((
                now,
                Packet::from_bytes(&datagram).unwrap().header.message_id,
            ));
        }
        if matches!(events(&mut server)[..], [Event::Failed { .. }]) {
            break now;
        }
    };
    let free = START + Params::default().exchange.exchange_lifetime();
    assert_eq!(sent[0].0, free);
    assert!(sent.iter().all(|(_, id)| *id == sent[0].1) && sent.len() > 1);
    assert!(failed_at > free + Duration::from_secs(30));
}
