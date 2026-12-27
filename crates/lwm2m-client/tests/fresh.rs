//! A client that has its server show that what it asks was asked just now.

use std::{cell::Cell, collections::BTreeMap, time::Duration};

use lwm2m_client::{
    Client, Config, Definition, Error, Event, Object, Request, Resource, Values,
    objects::{Device, Server},
};
use lwm2m_core::{
    arguments::Arguments,
    blockwise::{ECHO, Event as Received, Params, Transfers},
    coap::{CoapOption, MessageClass, MessageType, Packet, RequestType, ResponseType},
    data::ValueType,
    registration::Register,
};

const NOW: Duration = Duration::from_secs(1000);
const WITHIN: Duration = Duration::from_secs(20);

/// Writes what it did.
#[derive(Default)]
struct Valve {
    done: Vec<String>,
}

impl Object for Valve {
    fn definition(&self) -> Definition<'_> {
        const VALVE: Definition<'static> = Definition::new(
            26241,
            &[
                Resource::read_write(1, ValueType::String),
                Resource::execute(2),
                #[cfg(feature = "firmware-update")]
                Resource::write(3, ValueType::Opaque).in_pieces(),
            ],
        )
        .multiple();
        VALVE
    }

    fn instances(&self) -> Vec<u16> {
        vec![0]
    }

    fn read(
        &mut self,
        _: u16,
        _: u16,
        _: &mut Request<lwm2m_client::Contents>,
    ) -> Result<lwm2m_client::Contents, Error> {
        Ok("shut".to_owned().into())
    }

    fn write(&mut self, _: u16, values: Values, _: &mut Request) -> Result<(), Error> {
        self.done.push(format!("write {:?}", values.keys()));
        Ok(())
    }

    #[cfg(feature = "firmware-update")]
    fn write_piece(
        &mut self,
        _: u16,
        _: u16,
        piece: lwm2m_client::Piece,
        _: &mut Request,
    ) -> Result<(), Error> {
        self.done.push(format!("piece {}", piece.offset));
        Ok(())
    }

    fn execute(&mut self, _: u16, _: u16, _: &Arguments, _: &mut Request) -> Result<(), Error> {
        self.done.push("execute".into());
        Ok(())
    }

    fn create(&mut self, _: BTreeMap<u16, Values>, _: &mut Request) -> Result<(), Error> {
        self.done.push("create".into());
        Err(Error::Unavailable)
    }

    fn delete(&mut self, _: u16, _: &mut Request) -> Result<(), Error> {
        self.done.push("delete".into());
        Ok(())
    }
}

/// A client and its server, with nothing lost between them.
struct Pair {
    client: Client<fn(&mut [u8])>,
    objects: (Server, Device, Valve),
    server: Transfers,
    now: Duration,
    token: u16,
}

/// Not random, but different each time, and the same in every run of a test.
fn count(bytes: &mut [u8]) {
    std::thread_local!(static NEXT: Cell<u32> = const { Cell::new(1) });
    let next = NEXT.replace(NEXT.get() + 1).to_be_bytes();
    bytes[..4].copy_from_slice(&next);
}

fn request(method: RequestType, uri: &str) -> Packet {
    let mut request = Packet::new();
    request.header.set_type(MessageType::Confirmable);
    request.header.code = MessageClass::Request(method);
    let (path, query) = uri.split_once('?').unwrap_or((uri, ""));
    for segment in path.split('/').skip(1) {
        request.add_option(CoapOption::UriPath, segment.into());
    }
    if !query.is_empty() {
        request.add_option(CoapOption::UriQuery, query.into());
    }
    request
}

fn with(mut request: Packet, format: u16, payload: &[u8]) -> Packet {
    let format = format.to_be_bytes().into_iter();
    let format = format.skip_while(|byte| *byte == 0).collect();
    request.add_option(CoapOption::ContentFormat, format);
    request.payload = payload.into();
    request
}

/// With this Echo option the server does not send it again by itself.
fn echoing(mut request: Packet, value: &[u8]) -> Packet {
    request.add_option(ECHO, value.into());
    request
}

fn write(text: &str) -> Packet {
    with(request(RequestType::Put, "/26241/0/1"), 0, text.as_bytes())
}

fn execute() -> Packet {
    request(RequestType::Post, "/26241/0/2")
}

fn echo(response: &Packet) -> Vec<u8> {
    let value = response.get_first_option(ECHO).cloned();
    value.expect("an Echo option")
}

fn code(response: &Packet) -> String {
    response.header.get_code()
}

impl Pair {
    /// A client that has registered.
    fn new(fresh_within: Option<Duration>) -> Self {
        let mut pair = Self::unregistered(fresh_within);
        pair.client.register(NOW);
        pair.accept();
        pair
    }

    fn unregistered(fresh_within: Option<Duration>) -> Self {
        let mut config = Config::default();
        config.fresh_within = fresh_within;
        let mut objects = (Server::new(1, 0), Device::default(), Valve::default());
        let count = count as fn(&mut [u8]);
        let client = Client::new(Register::new("dev", 0), &mut objects, config, count);
        Self {
            client: client.unwrap(),
            objects,
            server: Transfers::new(Params::default(), 7),
            now: NOW,
            token: 0,
        }
    }

    /// Takes the Register.
    fn accept(&mut self) {
        for event in self.carry() {
            if let Received::Request(register) = event {
                let mut created = Packet::new();
                created.header.code = MessageClass::Response(ResponseType::Created);
                created.add_option(CoapOption::LocationPath, b"rd".to_vec());
                self.server.respond(&register, created).unwrap();
            }
        }
        self.carry();
        let events: Vec<_> = std::iter::from_fn(|| self.client.poll_event()).collect();
        assert_eq!(events.last(), Some(&Event::Registered));
    }

    /// Passes datagrams both ways until there are none. Gives what the server got.
    fn carry(&mut self) -> Vec<Received> {
        loop {
            let now = self.now;
            let down: Vec<_> = std::iter::from_fn(|| self.server.poll_transmit(now)).collect();
            for datagram in &down {
                self.client.receive(datagram, &mut self.objects, now);
            }
            let up: Vec<_> = std::iter::from_fn(|| self.client.poll_transmit(now)).collect();
            for datagram in &up {
                self.server.receive(datagram, now);
            }
            if up.is_empty() && down.is_empty() {
                return std::iter::from_fn(|| self.server.poll_event()).collect();
            }
        }
    }

    fn send(&mut self, mut request: Packet) {
        self.token += 1;
        request.set_token(self.token.to_be_bytes().to_vec());
        self.server.send(request).unwrap();
    }

    /// The answer that the server's application gets.
    fn ask(&mut self, request: Packet) -> Packet {
        self.send(request);
        let mut responses = self.carry().into_iter().filter_map(|event| match event {
            Received::Response(response) => Some(response),
            _ => None,
        });
        responses.next().expect("an answer")
    }

    fn done(&mut self) -> Vec<String> {
        std::mem::take(&mut self.objects.2.done)
    }
}

/// All that has to be fresh.
fn operations() -> Vec<Packet> {
    vec![
        write("open"),
        with(
            request(RequestType::Post, "/26241/0"),
            110,
            br#"[{"n":"1","vs":"open"}]"#,
        ),
        with(
            request(RequestType::IPatch, "/"),
            110,
            br#"[{"n":"/26241/0/1","vs":"open"}]"#,
        ),
        execute(),
        with(
            request(RequestType::Post, "/26241"),
            110,
            br#"[{"n":"/1","vs":"open"}]"#,
        ),
        request(RequestType::Delete, "/26241/0"),
    ]
}

#[test]
fn what_changes_something_is_done_only_with_an_echo_option_when_that_is_turned_on() {
    for operation in operations() {
        let mut off = Pair::new(None);
        let usual = off.ask(echoing(operation.clone(), b"whatever"));
        let done = off.done();

        let mut on = Pair::new(Some(WITHIN));
        let refusal = on.ask(echoing(operation.clone(), b"whatever"));
        assert_eq!(code(&refusal), "4.01", "{operation:?}");
        assert!(refusal.payload.is_empty() && on.done().is_empty());
        // The server's message layer sends it again, so that its application notices nothing.
        let answer = on.ask(operation);
        assert_eq!(code(&answer), code(&usual));
        assert_eq!(on.done(), done);
    }
}

#[test]
fn what_changes_nothing_is_answered_at_once() {
    let mut pair = Pair::new(Some(WITHIN));
    let mut composite = request(RequestType::Fetch, "/");
    composite = with(composite, 110, br#"[{"n":"/26241/0/1"}]"#);
    let mut observe = request(RequestType::Get, "/26241/0/1");
    observe.set_observe_value(0);
    for (request, expected) in [
        (request(RequestType::Get, "/26241/0/1"), "2.05"),
        (composite, "2.05"),
        (observe, "2.05"),
        (request(RequestType::Put, "/26241/0/1?pmin=5"), "2.04"),
    ] {
        // It would be 4.01 otherwise.
        let answer = pair.ask(echoing(request, b"whatever"));
        assert_eq!(code(&answer), expected);
    }
}

#[test]
fn a_value_counts_as_long_as_it_was_set_and_on_its_connection() {
    let mut pair = Pair::new(Some(WITHIN));
    let first = echo(&pair.ask(echoing(execute(), b"forged")));
    assert_eq!(first.len(), 8);
    let ask = |pair: &mut Pair, value: &[u8], after: Duration| {
        pair.now = NOW + after;
        code(&pair.ask(echoing(execute(), value)))
    };
    let almost = WITHIN - Duration::from_millis(1);
    // It may be in several requests.
    assert_eq!(ask(&mut pair, &first, Duration::ZERO), "2.04");
    assert_eq!(ask(&mut pair, &first, almost), "2.04");
    assert_eq!(ask(&mut pair, &first, WITHIN), "4.01");
    assert_eq!(pair.done().len(), 2);

    let next = echo(&pair.ask(echoing(execute(), &first)));
    assert_ne!(next, first);
    assert_eq!(ask(&mut pair, &next, WITHIN), "2.04");
    pair.server = Transfers::new(Params::default(), 8);
    pair.client.reconnected(pair.now);
    pair.accept();
    assert_eq!(ask(&mut pair, &next, WITHIN), "4.01");
}

#[test]
fn many_requests_take_no_more_than_the_values_of_two_moments() {
    let mut pair = Pair::new(Some(WITHIN));
    let (mut values, mut given) = (Vec::new(), Vec::new());
    for second in 0..60 {
        pair.now = NOW + Duration::from_secs(second);
        for _ in 0..5 {
            let value = echo(&pair.ask(echoing(execute(), b"forged")));
            if values.last() != Some(&value) {
                values.push(value.clone());
            }
        }
        // Each has at least half of the time left when it is given.
        let value = values.last().unwrap().clone();
        given.push((pair.now + WITHIN / 2, value));
        if let Some((_, value)) = given.iter().find(|(at, _)| *at == pair.now) {
            let value = value.clone();
            assert_eq!(code(&pair.ask(echoing(execute(), &value))), "2.04");
        }
    }
    assert_eq!(values.len(), 6);
}

#[test]
fn a_refusal_does_not_say_what_there_is() {
    let mut pair = Pair::new(Some(WITHIN));
    let mut refusals = Vec::new();
    // There, not there, of another kind, never told of, and no path.
    for uri in [
        "/26241/0/2",
        "/26241/7/2",
        "/9/9/9",
        "/3/0/0",
        "/0/0/0",
        "/x",
    ] {
        refusals.push(pair.ask(echoing(request(RequestType::Post, uri), b"forged")));
    }
    for refusal in &refusals {
        assert_eq!(code(refusal), "4.01");
        assert_eq!(echo(refusal), echo(&refusals[0]));
        assert!(refusal.payload.is_empty());
    }
    // What it was before comes once the request is fresh, and has no option to try again with.
    let refusal = pair.ask(request(RequestType::Post, "/0/0/0"));
    assert_eq!(code(&refusal), "4.01");
    assert!(refusal.get_option(ECHO).is_none());
}

#[test]
fn a_large_write_shows_it_with_its_first_block_and_its_last() {
    let mut pair = Pair::new(Some(WITHIN));
    let large = "x".repeat(5000);
    assert_eq!(code(&pair.ask(echoing(write(&large), b"forged"))), "4.01");
    assert_eq!(code(&pair.ask(write(&large))), "2.04");
    assert_eq!(pair.done().len(), 1);

    // One that takes longer than the value counts has its last block sent twice.
    let value = echo(&pair.ask(echoing(execute(), b"forged")));
    pair.send(echoing(write(&large), &value));
    let mut blocks = 0;
    while let Some(datagram) = pair.server.poll_transmit(pair.now) {
        blocks += 1;
        pair.client.receive(&datagram, &mut pair.objects, pair.now);
        while let Some(datagram) = pair.client.poll_transmit(pair.now) {
            pair.server.receive(&datagram, pair.now);
        }
        pair.now += WITHIN / 2;
    }
    assert_eq!(blocks, 6);
    assert_eq!(pair.done().len(), 1);
}

#[test]
fn a_large_write_whose_last_block_is_held_back_is_not_done() {
    let mut pair = Pair::new(Some(WITHIN));
    let value = echo(&pair.ask(echoing(execute(), b"forged")));
    pair.send(echoing(write(&"x".repeat(1500)), &value));
    let first = pair.server.poll_transmit(pair.now).unwrap();
    pair.client.receive(&first, &mut pair.objects, pair.now);
    let go_on = pair.client.poll_transmit(pair.now).unwrap();
    pair.server.receive(&go_on, pair.now);
    let last = pair.server.poll_transmit(pair.now).unwrap();
    pair.now += Duration::from_secs(240);
    pair.client.receive(&last, &mut pair.objects, pair.now);
    let refusal = pair.client.poll_transmit(pair.now).unwrap();
    let refusal = Packet::from_bytes(&refusal).unwrap();
    assert_eq!(code(&refusal), "4.01");
    assert_ne!(echo(&refusal), value);
    assert!(pair.done().is_empty());
}

#[cfg(feature = "firmware-update")]
#[test]
fn the_last_piece_of_a_package_that_takes_long_is_taken_once_it_is_shown_to_be_new() {
    let mut pair = Pair::new(Some(WITHIN));
    let value = echo(&pair.ask(echoing(execute(), b"forged")));
    let package = with(request(RequestType::Put, "/26241/0/3"), 42, &[7; 2500]);
    pair.send(echoing(package, &value));
    let mut done = Vec::new();
    while let Some(datagram) = pair.server.poll_transmit(pair.now) {
        pair.client.receive(&datagram, &mut pair.objects, pair.now);
        while let Some(datagram) = pair.client.poll_transmit(pair.now) {
            pair.server.receive(&datagram, pair.now);
        }
        done.push(pair.done().len());
        pair.now += WITHIN / 2;
    }
    assert_eq!(done.len(), 4, "{done:?}");
    let answer = loop {
        match pair.server.poll_event().unwrap() {
            Received::Response(answer) => break answer,
            _ => continue,
        }
    };
    assert_eq!(code(&answer), "2.04");
}

#[cfg(feature = "firmware-update")]
#[test]
fn an_object_gets_no_piece_of_what_is_not_fresh() {
    let mut pair = Pair::new(Some(WITHIN));
    let package = with(request(RequestType::Put, "/26241/0/3"), 42, &[7; 2500]);
    let refusal = pair.ask(echoing(package.clone(), b"forged"));
    assert_eq!(code(&refusal), "4.01");
    assert!(pair.done().is_empty());
    assert_eq!(code(&pair.ask(package)), "2.04");
    assert_eq!(pair.done(), ["piece 0", "piece 1024", "piece 2048"]);
}

#[test]
fn a_client_that_is_not_registered_does_not_ask() {
    let mut pair = Pair::unregistered(Some(WITHIN));
    pair.client.register(NOW);
    pair.send(execute());
    let ask = pair.server.poll_transmit(NOW).unwrap();
    pair.client.receive(&ask, &mut pair.objects, NOW);
    let register = pair.client.poll_transmit(NOW).unwrap();
    pair.server.receive(&register, NOW);
    assert_eq!(pair.client.poll_transmit(NOW), None);
    pair.accept();
    // The one that overtook the answer is sent again, and only then refused.
    pair.client.receive(&ask, &mut pair.objects, NOW);
    let refusal = pair.client.poll_transmit(NOW).unwrap();
    let refusal = Packet::from_bytes(&refusal).unwrap();
    assert_eq!(code(&refusal), "4.01");
    assert_eq!(echo(&refusal).len(), 8);
}

#[test]
fn a_register_is_sent_again_with_the_echo_option_and_then_refused_as_ever() {
    let mut pair = Pair::unregistered(None);
    pair.client.register(NOW);
    for attempt in 0..2 {
        let events = pair.carry();
        let [Received::Request(register)] = &events[..] else {
            panic!("{events:?}");
        };
        let sent = register.get_first_option(ECHO).map(Vec::as_slice);
        assert_eq!(sent, [None, Some(&b"one"[..])][attempt]);
        assert_eq!(pair.client.poll_event(), None);
        let mut refusal = Packet::new();
        refusal.header.code = MessageClass::Response(ResponseType::Unauthorized);
        refusal.add_option(ECHO, b"one".to_vec());
        pair.server.respond(register, refusal).unwrap();
    }
    assert!(pair.carry().is_empty());
    let event = pair.client.poll_event();
    assert!(
        matches!(event, Some(Event::RegisterFailed { .. })),
        "{event:?}"
    );
}
