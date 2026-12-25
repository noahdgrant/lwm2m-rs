use alloc::format;
use core::sync::atomic::{AtomicU32, Ordering};

use lwm2m_client::{
    bootstrap::{self as client, Bootstrap},
    objects::{Device, Security, SecurityAccount, Server},
};
use lwm2m_core::{
    blockwise::{Event as Received, Params},
    data::{DataFormat, DecodeOptions, Node, ValueType},
    registration::ProtocolVersion,
    status::StatusCode,
};

use super::*;

type Address = u16;
type Provide = fn(&Address, &BootstrapRequest) -> Result<Configuration, Refusal>;
type Name = fn(&Address, &BootstrapRequest) -> Result<String, Refusal>;
type TestServer = BootstrapServer<Address, fn(&mut [u8]), Provide, Name>;

const START: Duration = Duration::from_secs(1000);
const HOME: Address = 1;
const BOOTSTRAP_URI: &str = "coap://bs.example.com";
const SECURITY: Path = Path::Object(0);
const SERVER: Path = Path::Object(1);

/// Not random, but different each time.
fn count(bytes: &mut [u8]) {
    static NEXT: AtomicU32 = AtomicU32::new(1);
    let mut next = NEXT.fetch_add(1, Ordering::Relaxed);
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
        Some("nothing") => Ok(new()),
        Some("only at home") if *from == HOME => Ok(new().delete(SERVER)),
        Some("bad" | "only at home") => Ok(new().delete(SERVER).delete(Path::Resource(1, 0, 0))),
        Some("banned") => Err(Refusal::Forbidden),
        _ => Err(Refusal::UnknownEndpoint),
    }
}

fn server_with(config: Config) -> TestServer {
    let access: Name = |from, request| AllowAll.endpoint(from, request);
    BootstrapServer::with_access(config, count, provide, access)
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
        self.transfers.respond(request, response(code)).unwrap();
        let events = self.exchange(server, now);
        events.into_iter().find_map(|event| match event {
            Received::Request(request) => Some(request),
            _ => None,
        })
    }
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
            asked = peer.answer(&mut server, &asked, code, START).unwrap();
            assert_eq!(events(&mut server), []);
        }
        assert_eq!(shown(&asked), "Post /bs");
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
            },
        };
        assert_eq!(events(&mut server), [failed]);
        assert_eq!(server.sessions(), 0);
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
    let asked = asked.unwrap();
    assert_eq!(shown(&asked), "Delete /0");
    let abandoned = Event::Abandoned {
        address: HOME,
        endpoint: String::from("dev"),
    };
    assert_eq!(events(&mut server), [abandoned, started("dev")]);
    assert_eq!(server.sessions(), 1);

    // The answer to what was sent before that does not count.
    let next = peer.answer(&mut server, &late, ResponseType::Deleted, START);
    assert_eq!(next, None);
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
    let new = || BootstrapServer::with_access(Config::default(), count as _, provide as _, access);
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

/// Has a server configure the client of this workspace, and gives what became of its objects.
fn configure(
    endpoint: &str,
    version: ProtocolVersion,
    preferred_format: Option<DataFormat>,
) -> (Security, Server) {
    let bootstrap = SecurityAccount::bootstrap(BOOTSTRAP_URI, Credentials::None);
    let mut objects = (
        Security::new(bootstrap),
        Server::new(3, 60),
        Device::default(),
    );
    let mut parameters = BootstrapRequest::new(endpoint);
    parameters.preferred_format = preferred_format;
    let mut config = client::Config::default();
    config.version = version;
    let mut client = Bootstrap::new(parameters, config, count).unwrap();
    client.start(&mut objects, START).unwrap();

    let mut server = server();
    loop {
        let mut quiet = true;
        while let Some(datagram) = client.poll_transmit(START) {
            server.receive(HOME, &datagram, START);
            quiet = false;
        }
        while let Some((_, datagram)) = server.poll_transmit(START) {
            client.receive(&datagram, &mut objects, START);
            quiet = false;
        }
        if quiet {
            break;
        }
    }
    let expected = [started(endpoint), finished(endpoint)];
    assert_eq!(events(&mut server), expected);
    (objects.0, objects.1)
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
