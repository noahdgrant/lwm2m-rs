//! Devices that want to be shown that a request was made just now, with the Echo option.

mod common;

use std::time::Duration;

use common::{Device, START, TestServer, events, response, seconds, server};
use lwm2m_client::{Client, objects};
use lwm2m_core::{
    blockwise::ECHO,
    coap::{Packet, ResponseType},
    data::{Node, Value},
    path::Path,
    registration::Register,
    status::StatusCode,
};
use lwm2m_server::{Event, RegistrationId, Request, RequestError, RequestId};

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
            let refused = (!is_content).then_some(StatusCode::UNAUTHORIZED);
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
