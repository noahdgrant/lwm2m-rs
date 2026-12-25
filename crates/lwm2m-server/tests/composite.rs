//! Large composite answers of a device that keeps one of them at a time and sends no ETag option,
//! as Leshan's client does.

mod common;

use std::time::Duration;

use common::{Address, Device, START, TestServer, content, events, seconds, server_with};
use lwm2m_core::{
    coap::{CoapOption, MessageClass, MessageType, Packet, RequestType},
    data::{DataFormat, Value},
    observe::{self, Action},
    path::Path,
};
use lwm2m_server::{
    Answer, Config, Content, Event, ObservationEnd, ObservationId, Observe, RegistrationId,
    Request, RequestError,
};

const A: Path = Path::Resource(500, 0, 1);
const B: Path = Path::Resource(600, 0, 1);
const BATTERY: Path = Path::Resource(3, 0, 9);
const OFTEN: Duration = Duration::from_millis(2500);

/// The text of a path, in a body of two blocks if it is large.
fn text(path: Path, length: usize) -> String {
    if path == A { "a" } else { "b" }.repeat(length)
}

/// Whether an answer is the whole text of the path, in one of the lengths used here.
fn is_whole(answer: &Answer, path: Path) -> bool {
    let Content::Nodes(nodes) = &answer.content else {
        return false;
    };
    let whole = [5, 1500].map(|length| Value::String(text(path, length)));
    matches!(&nodes[..], [node] if node.path == path && whole.contains(&node.value))
}

#[derive(Default)]
struct Forgetful {
    kept: Vec<u8>,
    sequence: u32,
    /// How many ordinary requests it had.
    reads: usize,
}

impl Forgetful {
    /// The first block of a new answer.
    fn begin(&mut self, path: Path, length: usize) -> Packet {
        let text = text(path, length);
        let body = format!(r#"[{{"n":"{path}","vs":"{text}"}}]"#).into_bytes();
        if body.len() <= 1024 {
            return content(110, body);
        }
        self.kept = body;
        self.block(0)
    }

    fn block(&self, num: usize) -> Packet {
        let end = self.kept.len().min((num + 1) * 1024);
        let more = u8::from(end < self.kept.len());
        let mut packet = content(110, &self.kept[num * 1024..end]);
        packet.add_option(CoapOption::Block2, vec![(num as u8) << 4 | more << 3 | 6]);
        packet
    }

    fn numbered(&mut self, mut packet: Packet) -> Packet {
        self.sequence += 1;
        observe::set_sequence(&mut packet, self.sequence);
        packet
    }

    fn notify(&mut self, server: &mut TestServer, of: &Observed, length: usize, now: Duration) {
        let packet = self.begin(of.path, length);
        let packet = self.numbered(packet);
        self.send(server, of, packet, now);
    }

    fn send(&mut self, server: &mut TestServer, of: &Observed, mut packet: Packet, now: Duration) {
        self.sequence += 1;
        packet.set_token(of.token.clone());
        packet.header.set_type(MessageType::Confirmable);
        packet.header.message_id = 0x5000 + self.sequence as u16;
        server.receive(1, &packet.to_bytes().unwrap(), now);
        self.answer(server, now);
    }

    /// Answers all that the server sends. Values are large.
    fn answer(&mut self, server: &mut TestServer, now: Duration) {
        while let Some((_, datagram)) = server.poll_transmit(now) {
            let request = Packet::from_bytes(&datagram).unwrap();
            let block = request.get_first_option(CoapOption::Block2);
            let mut answer = match request.header.code {
                MessageClass::Request(RequestType::Get) => {
                    self.reads += 1;
                    content(0, "80")
                }
                MessageClass::Request(RequestType::Fetch) => match block {
                    Some(block) => self.block(usize::from(block[0] >> 4)),
                    None => {
                        let asked = String::from_utf8(request.payload.clone()).unwrap();
                        let path = if asked.contains("/500/") { A } else { B };
                        let first = self.begin(path, 1500);
                        match observe::action(&request) {
                            Some(Action::Register) => self.numbered(first),
                            _ => first,
                        }
                    }
                },
                _ => continue,
            };
            answer.set_token(request.get_token().to_vec());
            answer.header.set_type(MessageType::Acknowledgement);
            answer.header.message_id = request.header.message_id;
            server.receive(1, &answer.to_bytes().unwrap(), now);
        }
    }

    /// Lets the timers up to a time run. Gives the events, and when each came.
    fn pass(&mut self, server: &mut TestServer, until: Duration) -> Vec<(Duration, TestEvent)> {
        let mut came: Vec<_> = Vec::new();
        while let Some(at) = server.poll_timeout().filter(|at| *at <= until) {
            server.handle_timeout(at);
            self.answer(server, at);
            came.extend(events(server).into_iter().map(|event| (at, event)));
        }
        came
    }
}

type TestEvent = Event<Address>;

struct Observed {
    id: ObservationId,
    path: Path,
    token: Vec<u8>,
}

fn composite(path: Path) -> Observe {
    Observe::composite([path]).with_format(DataFormat::SenmlJson)
}

fn read(path: Path) -> Request {
    Request::read_composite([path]).with_format(DataFormat::SenmlJson)
}

fn registered() -> (TestServer, Forgetful, RegistrationId) {
    let mut server = server_with(Config::default());
    let id = Device::new(1).register(&mut server, "ep=dev&lt=6000&lwm2m=1.1", "</1/0>,</3/0>");
    events(&mut server);
    (server, Forgetful::default(), id)
}

/// Observes a path, whose first value has this length.
fn observe(
    server: &mut TestServer,
    device: &mut Forgetful,
    id: &RegistrationId,
    path: Path,
    length: usize,
) -> Observed {
    let observation = server.observe(id, &composite(path), START).unwrap();
    let (_, datagram) = server.poll_transmit(START).unwrap();
    let request = Packet::from_bytes(&datagram).unwrap();
    let first = device.begin(path, length);
    let mut first = device.numbered(first);
    first.set_token(request.get_token().to_vec());
    first.header.set_type(MessageType::Acknowledgement);
    first.header.message_id = request.header.message_id;
    server.receive(1, &first.to_bytes().unwrap(), START);
    device.answer(server, START);
    if length < 1000 {
        assert!(matches!(
            events(server)[..],
            [Event::Observed { result: Ok(_), .. }]
        ));
    }
    Observed {
        id: observation,
        path,
        token: request.get_token().to_vec(),
    }
}

#[test]
fn a_steady_stream_of_large_notifications_gets_through() {
    // Also when they come much faster than one is kept back.
    for every in [OFTEN, Duration::from_millis(100), seconds(4)] {
        let (mut server, mut device, id) = registered();
        let a = observe(&mut server, &mut device, &id, A, 5);
        // This one never notifies.
        observe(&mut server, &mut device, &id, B, 5);
        let mut last = START;
        let mut came = Vec::new();
        for index in 1..=200 {
            let now = START + every * index;
            came.extend(device.pass(&mut server, now));
            device.notify(&mut server, &a, 1500, now);
            assert_eq!(events(&mut server), []);
        }
        // The last is given too.
        let end = START + every * 200 + seconds(3);
        came.extend(device.pass(&mut server, end));
        assert_eq!(came.last().unwrap().0, end);
        for (at, event) in came {
            assert!(at - last <= seconds(3) + every, "nothing since {last:?}");
            last = at;
            let Event::Notified { id, result } = event else {
                panic!("{event:?}");
            };
            assert_eq!(id, a.id);
            assert!(is_whole(&result.unwrap(), A));
        }
    }
}

#[test]
fn the_first_value_comes_first_and_in_time_whatever_follows() {
    // Of the notifications that follow, some are given at once.
    for length in [5, 1500] {
        let (mut server, mut device, id) = registered();
        observe(&mut server, &mut device, &id, B, 5);
        let a = observe(&mut server, &mut device, &id, A, 1500);
        let mut came = Vec::new();
        for index in 1..=4 {
            let now = START + OFTEN * index;
            came.extend(device.pass(&mut server, now));
            device.notify(&mut server, &a, length, now);
            came.extend(events(&mut server).into_iter().map(|event| (now, event)));
        }
        came.extend(device.pass(&mut server, START + seconds(20)));
        let mut came = came.into_iter();
        let Some((at, Event::Observed { id, result })) = came.next() else {
            panic!("it is not observed");
        };
        assert!(at <= START + seconds(3));
        assert_eq!(id, a.id);
        assert!(is_whole(&result.unwrap(), A));
        assert!(came.len() >= 3);
        for (_, event) in came {
            let Event::Notified { result, .. } = event else {
                panic!("{event:?}");
            };
            assert!(is_whole(&result.unwrap(), A));
        }
    }
}

#[test]
fn two_steady_streams_give_whole_values_or_say_that_they_do_not() {
    for every in [OFTEN, seconds(4)] {
        let (mut server, mut device, id) = registered();
        let both = [A, B].map(|path| observe(&mut server, &mut device, &id, path, 5));
        let mut last = [START; 2];
        let mut whole = 0;
        for index in 1..=100 {
            let now = START + every * index;
            let mut came = device.pass(&mut server, now);
            for of in &both {
                device.notify(&mut server, of, 1500, now);
                came.extend(events(&mut server).into_iter().map(|event| (now, event)));
            }
            for (at, event) in came {
                let Event::Notified { id, result } = event else {
                    panic!("{event:?}");
                };
                let index = both.iter().position(|of| of.id == id).unwrap();
                last[index] = at;
                match result {
                    Ok(answer) => {
                        assert!(is_whole(&answer, both[index].path));
                        whole += 1;
                    }
                    Err(error) => assert!(matches!(error, RequestError::Transfer(_))),
                }
            }
            for last in last {
                assert!(now - last <= every * 4, "nothing since {last:?}");
            }
        }
        if every > seconds(3) {
            assert!(whole >= 196, "{whole}");
        }
    }
}

#[test]
fn a_last_large_notification_ends_the_observation_after_the_one_before_it() {
    let (mut server, mut device, id) = registered();
    let a = observe(&mut server, &mut device, &id, A, 5);
    observe(&mut server, &mut device, &id, B, 5);
    device.notify(&mut server, &a, 1500, START);
    // It has no Observe option.
    let last = device.begin(A, 1500);
    device.send(&mut server, &a, last, START + seconds(1));
    let came = device.pass(&mut server, START + seconds(20));
    let [
        (
            first,
            Event::Notified {
                result: Ok(one), ..
            },
        ),
        (
            second,
            Event::Notified {
                result: Ok(two), ..
            },
        ),
        (_, Event::ObservationEnded { id, reason }),
    ] = &came[..]
    else {
        panic!("{came:?}");
    };
    assert_eq!((*first, *second), (START + seconds(3), START + seconds(4)));
    assert!(is_whole(one, A) && is_whole(two, A));
    assert_eq!((*id, reason), (a.id, &ObservationEnd::Stopped));
}

#[test]
fn an_ordinary_read_does_not_wait_for_an_answer_that_is_kept_back() {
    let (mut server, mut device, id) = registered();
    observe(&mut server, &mut device, &id, A, 5);
    server.send(&id, &read(B), START).unwrap();
    device.answer(&mut server, START);
    let ordinary = server.send(&id, &Request::read(BATTERY), START).unwrap();
    device.answer(&mut server, START);
    assert_eq!(device.reads, 1);
    assert!(matches!(
        &events(&mut server)[..],
        [Event::Answered { id, result: Ok(_) }] if *id == ordinary
    ));
    let came = device.pass(&mut server, START + seconds(3));
    assert!(matches!(
        &came[..],
        [(_, Event::Answered { result: Ok(answer), .. })] if is_whole(answer, B)
    ));
}

#[test]
fn a_late_notification_of_one_that_was_stopped_is_not_mixed_into_a_read() {
    let (mut server, mut device, id) = registered();
    let a = observe(&mut server, &mut device, &id, A, 5);
    server.stop_observing(a.id);
    let (_, datagram) = server.poll_transmit(START).unwrap();
    let cancel = Packet::from_bytes(&datagram).unwrap();
    assert_eq!(observe::action(&cancel), Some(Action::Deregister));
    let mut done = content(110, "[]");
    done.set_token(cancel.get_token().to_vec());
    done.header.set_type(MessageType::Acknowledgement);
    done.header.message_id = cancel.header.message_id;
    server.receive(1, &done.to_bytes().unwrap(), START);

    server.send(&id, &read(B), START).unwrap();
    device.answer(&mut server, START);
    // It could still come.
    assert_eq!(events(&mut server), []);
    let came = device.pass(&mut server, START + seconds(3));
    assert_eq!(came.len(), 1);
    // By now it would be here.
    let later = START + seconds(4);
    server.send(&id, &read(B), later).unwrap();
    device.answer(&mut server, later);
    assert_eq!(events(&mut server).len(), 1);
}
