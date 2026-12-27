//! Devices and servers that want to be shown that a request was made just now, with the Echo option.

mod common;

use std::time::Duration;

use common::{Address, Device, START, TestServer, events, response, seconds, server, server_with};
use lwm2m_client::{Client, objects};
use lwm2m_core::{
    blockwise::{self, ECHO, Params, Transfers},
    coap::{CoapOption, MessageClass, MessageType, Packet, RequestType, ResponseType},
    data::{DataFormat, Node, Value},
    path::Path,
    registration::Register,
    status::StatusCode,
};
use lwm2m_server::{Config, Event, RegistrationId, Request, RequestError, RequestId};

const OFFSET: Path = Path::Resource(3, 0, 14);
const REBOOT: Path = Path::Resource(3, 0, 4);

fn registered(query: &str) -> (TestServer, Device, RegistrationId) {
    let mut server = server();
    let mut device = Device::new(1);
    let id = device.register(&mut server, query, "</>;ct=110,</1/0>,</3/0>");
    events(&mut server);
    (server, device, id)
}

fn asks_for(value: &[u8]) -> Packet {
    let mut refusal = response(ResponseType::Unauthorized);
    refusal.add_option(ECHO, value.to_vec());
    refusal
}

fn write(length: usize) -> Request {
    let text = Value::String("x".repeat(length));
    Request::write(Path::Instance(3, 0), [Node::new(OFFSET, text)])
}

/// The one request that has ended, and the code it was refused with.
fn ended(server: &mut TestServer) -> (RequestId, Option<StatusCode>) {
    match &events(server)[..] {
        [Event::Answered { id, result, .. }] => match result {
            Ok(_) => (*id, None),
            Err(RequestError::Refused { code, .. }) => (*id, Some(*code)),
            other => panic!("{other:?}"),
        },
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_request_is_sent_once_more_with_the_echo_option_and_ends_once() {
    let operations = [
        (write(5), ResponseType::Changed),
        (write(3000), ResponseType::Changed),
        (Request::execute(REBOOT, ""), ResponseType::Changed),
        (Request::delete(Path::Instance(3, 0)), ResponseType::Deleted),
    ];
    for (request, done) in operations {
        for is_content in [true, false] {
            let (mut server, mut device, id) = registered("ep=dev&lt=600&lwm2m=1.1");
            let sent = server.send(&id, &request, START).unwrap();
            let first = device.asked(&mut server, START);
            assert!(first.get_option(ECHO).is_none());
            device.transfers.respond(&first, asks_for(b"one")).unwrap();
            let second = device.asked(&mut server, START);
            assert_eq!(second.get_first_option(ECHO).unwrap(), b"one");
            assert_eq!(second.payload, first.payload);
            assert!(events(&mut server).is_empty());
            let answer = match is_content {
                true => response(done),
                false => asks_for(b"two"),
            };
            device.transfers.respond(&second, answer).unwrap();
            // No third.
            assert!(device.exchange(&mut server, START).is_empty());
            // Of a large one the last block is sent again, which this device has no others for.
            let refused = match first.payload.len() > 1024 {
                true => StatusCode::REQUEST_ENTITY_INCOMPLETE,
                false => StatusCode::UNAUTHORIZED,
            };
            let refused = (!is_content).then_some(refused);
            assert_eq!(ended(&mut server), (sent, refused));
        }
    }
}

#[test]
fn a_device_in_queue_mode_gets_it_again_before_it_sleeps_and_stays_awake_for_it() {
    let (mut server, mut device, id) = registered("ep=dev&lt=6000&lwm2m=1.1&Q");
    let until = |server: &TestServer| server.by_id(&id).unwrap().awake_until;
    let awake = seconds(93);
    assert_eq!(until(&server), Some(START + awake));
    let late = START + awake - seconds(1);
    let sent = server.send(&id, &write(5), late).unwrap();
    let first = device.asked(&mut server, late);
    device.transfers.respond(&first, asks_for(b"one")).unwrap();
    let second = device.asked(&mut server, late);
    assert_eq!(until(&server), Some(late + awake));
    server.handle_timeout(START + awake);
    assert!(!server.by_id(&id).unwrap().is_asleep());
    let done = response(ResponseType::Changed);
    device.respond(&mut server, &second, done, START + awake);
    assert_eq!(ended(&mut server), (sent, None));
}

#[test]
fn our_client_asks_for_it_and_our_server_writes_and_executes_all_the_same() {
    for fresh_within in [None, Some(Duration::from_secs(20))] {
        let mut server = server();
        let mut objects = (objects::Server::new(1, 600), objects::Device::default());
        let mut config = lwm2m_client::Config::default();
        config.fresh_within = fresh_within;
        let count = common::count as fn(&mut [u8]);
        let parameters = Register::new("dev", 600);
        let mut client = Client::new(parameters, &mut objects, config, count).unwrap();
        client.register(START);
        // How many datagrams go to the device.
        let mut carry = |server: &mut TestServer| {
            let mut asked = 0;
            loop {
                let up: Vec<_> = std::iter::from_fn(|| client.poll_transmit(START)).collect();
                for datagram in &up {
                    server.receive(1, datagram, START);
                }
                let down: Vec<_> = std::iter::from_fn(|| server.poll_transmit(START)).collect();
                for (_, datagram) in &down {
                    client.receive(datagram, &mut objects, START);
                }
                asked += down.len();
                if up.is_empty() && down.is_empty() {
                    return asked;
                }
            }
        };
        carry(&mut server);
        let id = match &events(&mut server)[..] {
            [Event::Registered { id, .. }, ..] => *id,
            other => panic!("{other:?}"),
        };
        let period = Node::new(Path::Resource(1, 0, 2), Value::Integer(5));
        let period = Request::write(Path::Instance(1, 0), [period]);
        for (request, changes) in [
            (Request::read(Path::Resource(1, 0, 1)), false),
            (period, true),
            (Request::execute(Path::Resource(1, 0, 8), ""), true),
        ] {
            let sent = server.send(&id, &request, START).unwrap();
            let asked = carry(&mut server);
            let twice = changes && fresh_within.is_some();
            assert!(asked > usize::from(twice), "{asked}");
            let result = events(&mut server)
                .into_iter()
                .find_map(|event| match event {
                    Event::Answered { id, result, .. } if id == sent => Some(result),
                    _ => None,
                });
            assert!(result.unwrap().is_ok(), "{request:?}");
        }
    }
}

const WITHIN: Duration = Duration::from_secs(20);
const OBJECTS: &str = "</1/0>,</3/0>";

/// A server that wants to be shown the same.
fn asking(within: Duration) -> TestServer {
    let mut config = Config::default();
    config.fresh_within = Some(within);
    server_with(config)
}

fn request(method: RequestType, path: &[&str], queries: &[&str], payload: &str) -> Packet {
    let mut request = Packet::new();
    request.header.set_type(MessageType::Confirmable);
    request.header.code = MessageClass::Request(method);
    for segment in path {
        request.add_option(CoapOption::UriPath, segment.as_bytes().to_vec());
    }
    for query in queries {
        request.add_option(CoapOption::UriQuery, query.as_bytes().to_vec());
    }
    request.payload = payload.into();
    request
}

fn register(name: &str) -> Packet {
    request(
        RequestType::Post,
        &["rd"],
        &[name, "lt=600", "lwm2m=1.1"],
        OBJECTS,
    )
}

fn update(id: &RegistrationId) -> Packet {
    request(RequestType::Post, &["rd", id.as_str()], &[], "")
}

fn deregister(id: &RegistrationId) -> Packet {
    request(RequestType::Delete, &["rd", id.as_str()], &[], "")
}

fn values() -> Packet {
    let mut send = request(
        RequestType::Post,
        &["dp"],
        &[],
        r#"[{"n":"/3/0/9","v":78}]"#,
    );
    send.add_option(CoapOption::ContentFormat, vec![110]);
    send
}

fn with_echo(mut request: Packet, value: &[u8]) -> Packet {
    request.add_option(ECHO, value.to_vec());
    request
}

/// The answer to one message, as a client gets it that does nothing by itself.
fn answer(
    server: &mut TestServer,
    from: Address,
    mut request: Packet,
    id: u16,
    now: Duration,
) -> Packet {
    request.header.message_id = id;
    request.set_token(id.to_be_bytes().to_vec());
    server.receive(from, &request.to_bytes().unwrap(), now);
    let (to, datagram) = server.poll_transmit(now).unwrap();
    assert_eq!(to, from);
    let answer = Packet::from_bytes(&datagram).unwrap();
    assert_eq!(answer.header.get_type(), MessageType::Acknowledgement);
    assert_eq!(answer.get_token(), request.get_token());
    answer
}

fn code(packet: &Packet) -> String {
    packet.header.get_code()
}

fn value(refusal: &Packet) -> Vec<u8> {
    assert_eq!(code(refusal), "4.01");
    assert!(refusal.payload.is_empty());
    refusal.get_first_option(ECHO).unwrap().clone()
}

fn id_of(server: &TestServer) -> RegistrationId {
    server.by_endpoint("dev").unwrap().id
}

#[test]
fn what_a_client_asks_is_done_only_with_an_echo_option_when_that_is_turned_on() {
    let mut server = asking(WITHIN);
    type Ask = fn(&RegistrationId) -> Packet;
    let steps: [(Ask, &str); 4] = [
        (|_| register("ep=dev"), "2.01"),
        (update, "2.04"),
        (|_| values(), "2.04"),
        (deregister, "2.02"),
    ];
    for (at, (ask, done)) in steps.into_iter().enumerate() {
        // There is none yet for the first.
        let id = server.by_endpoint("dev").map(|known| known.id);
        let ask = id.map_or_else(|| register("ep=dev"), |id| ask(&id));
        let (at, now) = (at as u16 * 10, START + 2 * WITHIN * at as u32);
        for (more, forged) in [None, Some(&b""[..]), Some(b"forged!!"), Some(&[7; 41])]
            .into_iter()
            .enumerate()
        {
            let ask = match forged {
                Some(forged) => with_echo(ask.clone(), forged),
                None => ask.clone(),
            };
            let refusal = answer(&mut server, 1, ask, at + more as u16, now);
            assert_eq!(value(&refusal).len(), 8);
            assert_eq!(events(&mut server), []);
        }
        let refusal = answer(&mut server, 1, ask.clone(), at + 5, now);
        let shown = with_echo(ask, &value(&refusal));
        assert_eq!(code(&answer(&mut server, 1, shown, at + 6, now)), done);
        assert_eq!(events(&mut server).len(), 1);
    }
    assert_eq!(server.registrations().len(), 0);
}

#[test]
fn a_value_counts_for_its_time_and_only_from_the_address_it_was_sent_to() {
    let mut server = asking(WITHIN);
    let first = value(&answer(&mut server, 1, register("ep=dev"), 1, START));
    let other = value(&answer(&mut server, 2, register("ep=other"), 1, START));
    assert_ne!(first, other);
    let stolen = with_echo(register("ep=other"), &first);
    assert_eq!(value(&answer(&mut server, 2, stolen, 2, START)), other);

    let shown = with_echo(register("ep=dev"), &first);
    assert_eq!(code(&answer(&mut server, 1, shown, 2, START)), "2.01");
    let id = id_of(&server);
    let almost = START + WITHIN - Duration::from_millis(1);
    let shown = with_echo(update(&id), &first);
    assert_eq!(code(&answer(&mut server, 1, shown, 3, almost)), "2.04");
    events(&mut server);

    // One that somebody holds back does nothing.
    let held_back = with_echo(deregister(&id), &first);
    let refusal = answer(&mut server, 1, held_back, 4, START + WITHIN);
    assert_ne!(value(&refusal), first);
    assert_eq!(events(&mut server), []);
    assert_eq!(id_of(&server), id);
}

#[test]
fn a_message_that_is_sent_again_gets_the_same_answer_and_is_done_once() {
    let mut server = asking(WITHIN);
    let refusal = answer(&mut server, 1, register("ep=dev"), 1, START);
    let late = START + WITHIN;
    let again = answer(&mut server, 1, register("ep=dev"), 1, late);
    assert_eq!(value(&again), value(&refusal));
    // That is too old by now, as it is to be.
    let shown = with_echo(register("ep=dev"), &value(&again));
    let next = answer(&mut server, 1, shown, 2, late);
    let shown = with_echo(register("ep=dev"), &value(&next));
    let created = answer(&mut server, 1, shown.clone(), 3, late);
    assert_eq!(code(&created), "2.01");
    assert_eq!(answer(&mut server, 1, shown, 3, late), created);
    assert_eq!(events(&mut server).len(), 1);
}

#[test]
fn a_register_in_blocks_shows_it_with_the_first_and_nothing_is_kept_of_one_that_does_not() {
    let mut server = asking(WITHIN);
    let list: Vec<_> = (0..300).map(|id| format!("</3303/{id}>")).collect();
    let list = list.join(",");
    let block = |number: u8, bytes: &str| {
        let mut block = register("ep=dev");
        // More follow, of 1024 bytes.
        block.add_option(CoapOption::Block1, vec![number << 4 | 0xE]);
        block.payload = bytes.into();
        block
    };
    let refusal = answer(&mut server, 1, block(0, &list[..1024]), 1, START);
    let shown = value(&refusal);
    // There is no first block that this follows.
    let second = block(1, &list[1024..2048]);
    let lost = answer(&mut server, 1, second.clone(), 2, START);
    assert_eq!(code(&lost), "4.08");
    let first = with_echo(block(0, &list[..1024]), &shown);
    assert_eq!(code(&answer(&mut server, 1, first, 3, START)), "2.31");
    // It may take longer than the value counts.
    let late = START + 2 * WITHIN;
    assert_eq!(code(&answer(&mut server, 1, second, 4, late)), "2.31");

    let mut device = Device::new(2);
    device.register(&mut server, "ep=dev&lt=600&lwm2m=1.1", &list);
    let known = server.by_endpoint("dev").unwrap();
    assert_eq!(known.objects.objects.len(), 300);
}

#[test]
fn a_register_whose_last_block_is_held_back_does_not_register_again() {
    let mut server = asking(WITHIN);
    let list: Vec<_> = (0..120).map(|id| format!("</3303/{id}>")).collect();
    let list = list.join(",");
    assert!((1025..2048).contains(&list.len()));
    let block = |number: u8, value: &[u8]| {
        let mut block = with_echo(register("ep=dev"), value);
        let more = u8::from(number == 0);
        block.add_option(CoapOption::Block1, vec![number << 4 | more << 3 | 6]);
        block.payload = match number {
            0 => list[..1024].into(),
            _ => list[1024..].into(),
        };
        block
    };
    let shown = value(&answer(&mut server, 1, block(0, b"forged!!"), 1, START));
    let first = answer(&mut server, 1, block(0, &shown), 2, START);
    assert_eq!(code(&first), "2.31");
    let whole = with_echo(register("ep=dev"), &shown);
    assert_eq!(code(&answer(&mut server, 1, whole, 3, START)), "2.01");
    let end = with_echo(deregister(&id_of(&server)), &shown);
    let ended = START + seconds(5);
    assert_eq!(code(&answer(&mut server, 1, end, 4, ended)), "2.02");
    events(&mut server);

    // Nothing comes of it, unless the client says now that it still wants that.
    let late = START + seconds(240);
    server.handle_timeout(late);
    let next = value(&answer(&mut server, 1, block(1, &shown), 5, late));
    assert_ne!(next, shown);
    assert_eq!(events(&mut server), []);
    assert_eq!(server.registrations().len(), 0);
}

#[test]
fn a_register_over_a_slow_link_ends_well_and_one_that_never_can_ends_too() {
    let list: Vec<_> = (0..300).map(|id| format!("</3303/{id}>")).collect();
    for (within, expected) in [(WITHIN, "2.01"), (Duration::ZERO, "4.01")] {
        let mut server = asking(within);
        let mut client = Transfers::new(Params::default(), 77 << 16);
        let mut ask = register("ep=dev");
        ask.payload = list.join(",").into();
        client.send(ask).unwrap();
        let (mut now, mut messages) = (START, 0);
        while let Some(datagram) = client.poll_transmit(now) {
            messages += 1;
            now += WITHIN / 2;
            server.receive(1, &datagram, now);
            while let Some((_, datagram)) = server.poll_transmit(now) {
                client.receive(&datagram, now);
            }
        }
        let answer = std::iter::from_fn(|| client.poll_event()).find_map(|event| match event {
            blockwise::Event::Response(response) => Some(response),
            _ => None,
        });
        assert_eq!(code(&answer.unwrap()), expected, "{messages}");
        assert!(messages <= 8, "{messages}");
    }
}

#[test]
fn an_address_is_kept_long_enough_to_answer() {
    let mut server = asking(WITHIN);
    value(&answer(&mut server, 1, register("ep=dev"), 1, START));
    let late = START + seconds(246);
    server.handle_timeout(late);
    let shown = value(&answer(&mut server, 1, register("ep=dev"), 2, late));
    let later = late + seconds(2);
    server.handle_timeout(later);
    let shown = with_echo(register("ep=dev"), &shown);
    assert_eq!(code(&answer(&mut server, 1, shown, 3, later)), "2.01");
}

#[test]
fn a_device_that_sleeps_is_awake_once_it_has_shown_it() {
    let mut server = asking(WITHIN);
    let mut device = Device::new(1);
    let id = device.register(&mut server, "ep=dev&lt=86400&lwm2m=1.1&Q", OBJECTS);
    for (round, ask) in [update(&id), values()].into_iter().enumerate() {
        let night = START + seconds(1000 * (round as u64 + 1));
        server.handle_timeout(night);
        events(&mut server);
        assert!(server.by_id(&id).unwrap().is_asleep());
        server
            .send(&id, &Request::execute(REBOOT, ""), night)
            .unwrap();

        let refusal = answer(&mut server, 1, ask.clone(), 7000 + round as u16, night);
        value(&refusal);
        assert_eq!(server.poll_transmit(night), None);
        assert_eq!(events(&mut server), []);
        assert!(server.by_id(&id).unwrap().is_asleep());

        let mut ask = ask;
        ask.set_token(vec![9, round as u8]);
        device.transfers.send(ask).unwrap();
        let waited = device.asked(&mut server, night);
        assert!(events(&mut server).contains(&Event::Awoke(id)));
        let done = response(ResponseType::Changed);
        device.respond(&mut server, &waited, done, night);
        assert_eq!(ended(&mut server).1, None);
    }
}

#[test]
fn a_client_that_does_not_know_the_option_cannot_register_and_others_can() {
    let mut server = asking(WITHIN);
    for id in 0..5 {
        value(&answer(&mut server, 1, register("ep=old"), id, START));
    }
    assert_eq!(events(&mut server), []);
    Device::new(2).register(&mut server, "ep=dev&lt=600&lwm2m=1.1", OBJECTS);
    assert!(server.by_endpoint("old").is_none());
    assert!(server.by_endpoint("dev").is_some());
}

#[test]
fn addresses_that_show_nothing_are_forgotten_like_all_others() {
    let mut config = Config::default();
    config.fresh_within = Some(seconds(1000));
    config.max_unregistered_addresses = 2;
    let mut server = server_with(config);
    let first = value(&answer(&mut server, 1, register("ep=dev"), 1, START));
    let shown = with_echo(register("ep=dev"), &first);
    for from in 2..100 {
        value(&answer(&mut server, from, register("ep=x"), 1, START));
    }
    // There is no trace of what the first one was given.
    let next = value(&answer(&mut server, 1, shown, 2, START));
    assert_ne!(next, first);
    server.handle_timeout(START + seconds(248));
    assert_eq!(server.poll_timeout(), None);
}

#[test]
fn requests_that_are_under_way_when_it_is_asked_for_are_each_sent_once_more() {
    let mut server = asking(WITHIN);
    let mut device = Device::new(1);
    let id = device.register(&mut server, "ep=dev&lt=600&lwm2m=1.1", OBJECTS);
    events(&mut server);
    let now = START + WITHIN;
    let mut params = Params::default();
    params.exchange.nstart = 3;
    let mut client = Transfers::new(params, 77 << 16);
    for (token, mut ask) in [update(&id), values(), update(&id)].into_iter().enumerate() {
        ask.set_token(vec![token as u8]);
        client.send(ask).unwrap();
    }
    let mut trips = Vec::new();
    loop {
        // All that there are go before the first answer.
        let up: Vec<_> = std::iter::from_fn(|| client.poll_transmit(now)).collect();
        if up.is_empty() {
            break;
        }
        trips.push(up.len());
        for datagram in &up {
            server.receive(1, datagram, now);
        }
        while let Some((_, datagram)) = server.poll_transmit(now) {
            client.receive(&datagram, now);
        }
    }
    assert_eq!(trips, [3, 3]);
    assert_eq!(events(&mut server).len(), 3);
}

/// Our client, and how many requests it sends, by the first segment of the path and the code.
struct Ours {
    client: Client<fn(&mut [u8])>,
    objects: (objects::Server, objects::Device),
    asked: Vec<String>,
}

impl Ours {
    fn carry(&mut self, server: &mut TestServer, now: Duration) {
        loop {
            let up: Vec<_> = std::iter::from_fn(|| self.client.poll_transmit(now)).collect();
            for datagram in &up {
                let packet = Packet::from_bytes(datagram).unwrap();
                if let Some(path) = packet.get_option(CoapOption::UriPath) {
                    let path = String::from_utf8(path.front().unwrap().clone()).unwrap();
                    self.asked.push(format!("{} {path}", code(&packet)));
                }
                server.receive(1, datagram, now);
            }
            let down: Vec<_> = std::iter::from_fn(|| server.poll_transmit(now)).collect();
            for (_, datagram) in &down {
                self.client.receive(datagram, &mut self.objects, now);
            }
            if up.is_empty() && down.is_empty() {
                return;
            }
        }
    }

    fn asked(&mut self) -> Vec<String> {
        std::mem::take(&mut self.asked)
    }
}

#[test]
fn our_client_answers_our_server_for_each_of_its_own_requests_and_only_once() {
    let ours = || {
        let mut objects = (objects::Server::new(1, 600), objects::Device::default());
        objects.0.accounts.get_mut(&0).unwrap().mute_send = Some(false);
        let count = common::count as fn(&mut [u8]);
        let config = lwm2m_client::Config::default();
        let client = Client::new(Register::new("dev", 600), &mut objects, config, count);
        Ours {
            client: client.unwrap(),
            objects,
            asked: Vec::new(),
        }
    };
    let mut server = asking(WITHIN);
    let mut device = ours();
    device.client.register(START);
    device.carry(&mut server, START);
    assert_eq!(device.asked(), ["0.02 rd"; 2]);
    assert!(matches!(
        &events(&mut server)[..],
        [Event::Registered { .. }]
    ));

    let now = START + WITHIN;
    device.client.update(now);
    device.carry(&mut server, now);
    assert_eq!(device.asked(), ["0.02 rd"; 2]);
    assert!(matches!(&events(&mut server)[..], [Event::Updated(_)]));

    let now = now + WITHIN;
    let lifetime = Node::new(Path::Resource(1, 0, 1), Value::Integer(600));
    let format = DataFormat::SenmlCbor;
    (device.client)
        .send_values(&[lifetime], format, &mut device.objects, now)
        .unwrap();
    device.carry(&mut server, now);
    assert_eq!(device.asked(), ["0.02 dp"; 2]);
    assert!(matches!(&events(&mut server)[..], [Event::Sent { .. }]));

    let now = now + WITHIN;
    device.client.deregister(now);
    device.carry(&mut server, now);
    assert_eq!(device.asked(), ["0.04 rd"; 2]);
    assert!(matches!(&events(&mut server)[..], [Event::Deregistered(_)]));

    // One that is never content is a server that refuses.
    let mut server = asking(Duration::ZERO);
    let mut device = ours();
    device.client.register(START);
    device.carry(&mut server, START);
    assert_eq!(device.asked(), ["0.02 rd"; 2]);
    let failed = device.client.poll_event();
    assert!(matches!(
        failed,
        Some(lwm2m_client::Event::RegisterFailed { .. })
    ));
}
