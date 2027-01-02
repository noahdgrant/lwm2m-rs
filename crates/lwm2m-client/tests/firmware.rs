//! The Firmware Update object, message by message, and what an object that takes a value in pieces
//! is given.
#![cfg(feature = "firmware-update")]

use std::{cell::Cell, collections::BTreeMap, time::Duration};

use lwm2m_client::{
    Client, Config, Contents, Definition, Error, Event, Object, Objects, Piece, Request, Resource,
    Values,
    bootstrap::Change,
    endpoint::{self, Endpoint, Transmit},
    firmware::{Failure, Firmware, FirmwareUpdate, Progress, Protocol, State, UpdateResult, Work},
    objects::{Credentials, Device, Security, SecurityAccount, Server},
};
use lwm2m_core::{
    coap::{CoapOption, MessageClass, MessageType, Packet, RequestType, ResponseType},
    data::ValueType,
    path::Path,
    registration::Register,
};

const NOW: Duration = Duration::from_secs(1000);

const OPAQUE: u16 = 42;
const JSON: u16 = 110;
const TLV: u16 = 11542;
const TEXT: u16 = 0;

/// The size of a block, and its number in a Block1 option.
const BLOCK: usize = 64;
const SIZE_EXPONENT: usize = 2;

/// A flash, and what it was asked.
struct Flash {
    alignment: usize,
    /// What it says to the next request, `Done` when there is nothing.
    next: Option<Progress>,
    stored: Vec<u8>,
    pieces: usize,
    is_whole: bool,
    size: Option<usize>,
    uris: Vec<String>,
    installs: usize,
    discards: usize,
    work: Option<Work>,
}

impl Flash {
    fn new() -> Self {
        Self {
            alignment: 1,
            next: None,
            stored: Vec::new(),
            pieces: 0,
            is_whole: false,
            size: None,
            uris: Vec::new(),
            installs: 0,
            discards: 0,
            work: None,
        }
    }

    fn progress(&mut self, work: Work) -> Progress {
        let progress = self.next.take().unwrap_or(Progress::Done);
        if progress == Progress::Later {
            assert!(self.work.replace(work).is_none(), "two at a time");
        }
        progress
    }
}

impl Firmware for Flash {
    fn alignment(&self) -> usize {
        self.alignment
    }

    fn store(&mut self, piece: Piece, work: Work) -> Progress {
        if piece.offset == 0 {
            self.stored.clear();
            self.pieces = 0;
            self.is_whole = false;
        }
        assert!(!self.is_whole);
        assert_eq!(piece.offset, self.stored.len());
        assert_eq!(piece.offset % self.alignment, 0);
        assert!(piece.is_last || piece.bytes.len().is_multiple_of(self.alignment));
        self.stored.extend(piece.bytes);
        self.pieces += 1;
        self.is_whole = piece.is_last;
        self.size = piece.size;
        self.progress(work)
    }

    fn fetch(&mut self, uri: &str, work: Work) -> Progress {
        self.uris.push(uri.into());
        self.progress(work)
    }

    fn install(&mut self, work: Work) -> Progress {
        self.installs += 1;
        self.progress(work)
    }

    fn discard(&mut self) {
        self.discards += 1;
    }
}

type AllObjects = (Server, Device, FirmwareUpdate<Flash>);

fn objects() -> AllObjects {
    with(FirmwareUpdate::new(Flash::new()))
}

fn with(update: FirmwareUpdate<Flash>) -> AllObjects {
    (Server::new(1, 300), Device::default(), update)
}

/// A registered client, seen from its server. The objects are not its own, as other clients have
/// them too.
struct Peer {
    client: Client<fn(&mut [u8])>,
    message_id: u16,
}

/// Not random, but different each time, and the same in every run of a test.
fn count(bytes: &mut [u8]) {
    std::thread_local!(static NEXT: Cell<u32> = const { Cell::new(1) });
    let next = NEXT.replace(NEXT.get() + 1).to_be_bytes();
    bytes[..4].copy_from_slice(&next);
}

fn number(option: usize) -> Vec<u8> {
    let bytes = option.to_be_bytes();
    bytes.into_iter().skip_while(|byte| *byte == 0).collect()
}

fn request(method: RequestType, uri: &str) -> Packet {
    let mut request = Packet::new();
    request.header.set_type(MessageType::Confirmable);
    request.header.code = MessageClass::Request(method);
    for segment in uri.split('/').filter(|segment| !segment.is_empty()) {
        request.add_option(CoapOption::UriPath, segment.into());
    }
    request
}

fn put(uri: &str, format: u16, payload: &[u8]) -> Packet {
    let mut put = request(RequestType::Put, uri);
    put.add_option(CoapOption::ContentFormat, number(format.into()));
    put.payload = payload.into();
    put
}

/// A block of a large Write of the package.
fn block(body: &[u8], format: u16, index: usize) -> Packet {
    block_to("/5/0/0", body, format, index)
}

fn block_to(uri: &str, body: &[u8], format: u16, index: usize) -> Packet {
    let start = index * BLOCK;
    let end = body.len().min(start + BLOCK);
    let more = usize::from(end < body.len());
    let mut block = put(uri, format, &body[start..end]);
    block.add_option(
        CoapOption::Block1,
        number(index << 4 | more << 3 | SIZE_EXPONENT),
    );
    block
}

fn image(length: usize) -> Vec<u8> {
    (0..length).map(|index| (index % 251) as u8).collect()
}

fn package_in_tlv(value: &[u8]) -> Vec<u8> {
    let length = u32::try_from(value.len()).unwrap().to_be_bytes();
    // A resource, with an ID of a byte and a length of three.
    let mut tlv = vec![0b1101_1000, 0, length[1], length[2], length[3]];
    tlv.extend(value);
    tlv
}

impl Peer {
    fn new(objects: &mut AllObjects) -> Self {
        Self::with(objects, Config::default())
    }

    fn with(objects: &mut dyn Objects, config: Config) -> Self {
        let count = count as fn(&mut [u8]);
        let client = Client::new(Register::new("dev", 300), objects, config, count).unwrap();
        let mut peer = Self {
            client,
            message_id: 0,
        };
        peer.client.register(NOW);
        peer.accept_registration(objects);
        peer
    }

    fn accept_registration(&mut self, objects: &mut dyn Objects) {
        let register = self.sent(NOW).expect("a Register");
        let mut response = Packet::new();
        response.header.set_type(MessageType::Acknowledgement);
        response.header.message_id = register.header.message_id;
        response.header.code = MessageClass::Response(ResponseType::Created);
        response.set_token(register.get_token().to_vec());
        response.add_option(CoapOption::LocationPath, b"rd".to_vec());
        let datagram = response.to_bytes().unwrap();
        self.client.receive(&datagram, objects, NOW);
        assert_eq!(self.events(), [Event::Registered]);
    }

    fn events(&mut self) -> Vec<Event> {
        std::iter::from_fn(|| self.client.poll_event()).collect()
    }

    fn sent(&mut self, now: Duration) -> Option<Packet> {
        let datagram = self.client.poll_transmit(now)?;
        Some(Packet::from_bytes(&datagram).unwrap())
    }

    fn give(&mut self, mut request: Packet, objects: &mut dyn Objects) {
        self.message_id += 1;
        request.header.message_id = self.message_id;
        request.set_token(self.message_id.to_be_bytes().to_vec());
        let datagram = request.to_bytes().unwrap();
        self.client.receive(&datagram, objects, NOW);
    }

    fn ask(&mut self, request: Packet, objects: &mut dyn Objects) -> Packet {
        self.give(request, objects);
        let response = self.sent(NOW).expect("an answer");
        assert_eq!(response.header.get_type(), MessageType::Acknowledgement);
        assert_eq!(response.header.message_id, self.message_id);
        response
    }

    /// The code of the answer, such as `2.04`.
    fn code(&mut self, request: Packet, objects: &mut dyn Objects) -> String {
        self.ask(request, objects).header.get_code()
    }

    /// Gives a request that is acknowledged, and answered later.
    fn begin(&mut self, request: Packet, objects: &mut dyn Objects) {
        assert_eq!(self.code(request, objects), "0.00");
    }

    /// The code of the answer that comes later.
    fn later(&mut self, objects: &mut dyn Objects, now: Duration) -> String {
        let response = self.sent(now).expect("an answer");
        assert_eq!(response.header.get_type(), MessageType::Confirmable);
        assert_eq!(response.get_token(), self.message_id.to_be_bytes());
        self.acknowledge(&response, objects, now);
        response.header.get_code()
    }

    fn acknowledge(&mut self, packet: &Packet, objects: &mut dyn Objects, now: Duration) {
        let mut acknowledgement = Packet::new();
        let header = &mut acknowledgement.header;
        header.set_type(MessageType::Acknowledgement);
        header.code = MessageClass::Empty;
        header.message_id = packet.header.message_id;
        let datagram = acknowledgement.to_bytes().unwrap();
        self.client.receive(&datagram, objects, now);
    }

    /// Sends all blocks from this one on.
    fn push_from(&mut self, first: usize, body: &[u8], format: u16, objects: &mut AllObjects) {
        let last = body.len().div_ceil(BLOCK) - 1;
        for index in first..=last {
            let code = self.code(block(body, format, index), objects);
            let expected = if index == last { "2.04" } else { "2.31" };
            assert_eq!(code, expected, "block {index}");
        }
    }

    fn push(&mut self, body: &[u8], format: u16, objects: &mut AllObjects) {
        self.push_from(0, body, format, objects);
    }

    fn read(&mut self, uri: &str, objects: &mut AllObjects) -> String {
        let mut get = request(RequestType::Get, uri);
        get.add_option(CoapOption::Accept, number(TEXT.into()));
        let response = self.ask(get, objects);
        assert_eq!(response.header.get_code(), "2.05", "{uri}");
        String::from_utf8(response.payload).unwrap()
    }

    /// The State and the Update Result.
    fn state(&mut self, objects: &mut AllObjects) -> (String, String) {
        (self.read("/5/0/3", objects), self.read("/5/0/5", objects))
    }

    fn write_uri(&mut self, uri: &str, objects: &mut AllObjects) -> String {
        self.code(put("/5/0/1", TEXT, uri.as_bytes()), objects)
    }

    fn update(&mut self, objects: &mut AllObjects) -> String {
        self.code(request(RequestType::Post, "/5/0/2"), objects)
    }

    /// Reports that the work is over, as an application does.
    fn finish(&mut self, result: Result<(), Failure>, objects: &mut AllObjects) {
        let work = objects.2.firmware.work.take().expect("work");
        match objects.2.finished(work, result) {
            Some((ticket, answer)) => self.client.answer(ticket, answer, objects, NOW),
            None => {
                let path = Path::Instance(5, 0);
                self.client.values_changed(path, objects, NOW);
            }
        }
    }
}

fn is(state: &str, result: &str) -> (String, String) {
    (state.into(), result.into())
}

#[test]
fn a_package_is_stored_piece_by_piece_and_installed() {
    for format in [OPAQUE, TLV] {
        let mut objects = objects();
        let mut peer = Peer::new(&mut objects);
        assert_eq!(peer.state(&mut objects), is("0", "0"));
        assert_eq!(peer.read("/5/0/9", &mut objects), "1");
        let image = image(1000);
        let body = match format {
            TLV => package_in_tlv(&image),
            _ => image.clone(),
        };
        let first = peer.code(block(&body, format, 0), &mut objects);
        assert_eq!(first, "2.31");
        assert_eq!(peer.state(&mut objects), is("1", "0"));
        assert_eq!(peer.update(&mut objects), "4.05");
        peer.push_from(1, &body, format, &mut objects);
        assert_eq!(objects.2.firmware.stored, image);
        assert_eq!(objects.2.firmware.pieces, 16);
        assert!(objects.2.firmware.is_whole);
        let size = (format == TLV).then_some(image.len());
        assert_eq!(objects.2.firmware.size, size);
        assert_eq!(peer.events(), [Event::Written("/5/0/0".parse().unwrap())]);

        assert_eq!(peer.state(&mut objects), is("2", "0"));
        objects.2.firmware.next = Some(Progress::Later);
        assert_eq!(peer.update(&mut objects), "2.04");
        assert_eq!(peer.state(&mut objects), is("3", "0"));
        assert_eq!(peer.update(&mut objects), "4.05");
        assert_eq!(objects.2.firmware.installs, 1);
        peer.finish(Ok(()), &mut objects);
        assert_eq!(peer.state(&mut objects), is("0", "1"));
        assert_eq!(objects.2.firmware.discards, 0);
    }
}

#[test]
fn the_size_that_the_server_says_is_passed_on() {
    let mut objects = objects();
    let mut peer = Peer::new(&mut objects);
    let mut first = block(&image(200), OPAQUE, 0);
    first.add_option(CoapOption::Size1, number(200));
    assert_eq!(peer.code(first, &mut objects), "2.31");
    assert_eq!(objects.2.firmware.size, Some(200));
}

#[test]
fn a_package_may_be_larger_than_what_fits_in_memory() {
    let mut config = Config::default();
    config.transfers.max_request_body = 100;
    let mut objects = objects();
    let mut peer = Peer::with(&mut objects, config);
    let image = image(5000);
    peer.push(&image, OPAQUE, &mut objects);
    assert_eq!(objects.2.firmware.stored, image);
}

#[test]
fn a_package_that_fits_in_a_message_is_one_piece() {
    let senml = br#"[{"bn":"/5/0/0","vd":"AQID"}]"#;
    let tlv = package_in_tlv(&[1, 2, 3]);
    for (format, payload) in [(OPAQUE, &[1, 2, 3][..]), (TLV, &tlv), (JSON, senml)] {
        let mut objects = objects();
        let mut peer = Peer::new(&mut objects);
        let written = peer.code(put("/5/0/0", format, payload), &mut objects);
        assert_eq!(written, "2.04", "{format}");
        assert_eq!(objects.2.firmware.stored, [1, 2, 3]);
        assert_eq!(objects.2.firmware.pieces, 1);
        assert_eq!(objects.2.state(), State::Downloaded);
    }
}

#[test]
fn pieces_are_as_the_flash_wants_them() {
    let image = image(1001);
    for (alignment, format) in [(4, TLV), (100, OPAQUE), (256, TLV), (4096, OPAQUE)] {
        let mut flash = Flash::new();
        flash.alignment = alignment;
        let mut objects = with(FirmwareUpdate::new(flash));
        let mut peer = Peer::new(&mut objects);
        let body = match format {
            TLV => package_in_tlv(&image),
            _ => image.clone(),
        };
        peer.push(&body, format, &mut objects);
        assert_eq!(objects.2.firmware.stored, image, "{alignment}");
        assert!(objects.2.firmware.is_whole);
    }
}

#[test]
fn a_block_that_is_not_the_next_changes_nothing() {
    let mut objects = objects();
    let mut peer = Peer::new(&mut objects);
    let image = image(500);
    let refused = peer.code(block(&image, OPAQUE, 3), &mut objects);
    assert_eq!(refused, "4.08");
    assert_eq!(objects.2.state(), State::Idle);
    for index in [0, 1] {
        assert_eq!(
            peer.code(block(&image, OPAQUE, index), &mut objects),
            "2.31"
        );
    }
    for index in [3, 1, 7] {
        assert_eq!(
            peer.code(block(&image, OPAQUE, index), &mut objects),
            "4.08"
        );
    }
    peer.push_from(2, &image, OPAQUE, &mut objects);
    assert_eq!(objects.2.firmware.stored, image);
}

#[test]
fn a_piece_that_is_not_the_last_is_answered_with_continue_and_nothing_else() {
    let mut objects = objects();
    let mut peer = Peer::new(&mut objects);
    let answer = peer.ask(block(&image(500), OPAQUE, 0), &mut objects);
    assert_eq!(answer.header.get_code(), "2.31");
    assert!(answer.payload.is_empty());
    assert_eq!(answer.options().count(), 1);
    assert!(answer.get_first_option(CoapOption::Block1).is_some());
}

#[test]
fn a_piece_in_another_format_is_not_joined() {
    let mut objects = objects();
    let mut peer = Peer::new(&mut objects);
    let image = image(500);
    peer.code(block(&image, OPAQUE, 0), &mut objects);
    let other = peer.code(block(&image, TEXT, 1), &mut objects);
    assert_eq!(other, "4.08");
    peer.push_from(1, &image, OPAQUE, &mut objects);
    assert_eq!(objects.2.firmware.stored, image);
}

#[test]
fn a_transfer_that_begins_again_is_stored_from_the_start() {
    let mut objects = objects();
    let mut peer = Peer::new(&mut objects);
    let old = [7; 500];
    for index in [0, 1, 2] {
        assert_eq!(peer.code(block(&old, OPAQUE, index), &mut objects), "2.31");
    }
    let image = image(300);
    peer.push(&image, OPAQUE, &mut objects);
    assert_eq!(objects.2.firmware.stored, image);
    assert_eq!(objects.2.firmware.discards, 1);
    assert_eq!(peer.state(&mut objects), is("2", "0"));
}

#[test]
fn a_package_without_blocks_takes_the_place_of_one_that_is_not_whole() {
    let mut objects = objects();
    let mut peer = Peer::new(&mut objects);
    let old = [7; 500];
    peer.code(block(&old, OPAQUE, 0), &mut objects);
    // Its attributes are not the package.
    let mut attributes = request(RequestType::Put, "/5/0/0");
    attributes.add_option(CoapOption::UriQuery, b"pmin=1".to_vec());
    peer.code(attributes, &mut objects);
    assert_eq!(peer.code(block(&old, OPAQUE, 1), &mut objects), "2.31");
    let image = image(20);
    assert_eq!(
        peer.code(put("/5/0/0", OPAQUE, &image), &mut objects),
        "2.04"
    );
    assert_eq!(peer.code(block(&old, OPAQUE, 2), &mut objects), "4.08");
    assert_eq!(objects.2.firmware.stored, image);
    assert_eq!(objects.2.firmware.discards, 1);
    assert_eq!(peer.state(&mut objects), is("2", "0"));
}

#[test]
fn a_transfer_that_stops_is_a_lost_connection() {
    let mut objects = objects();
    let mut peer = Peer::new(&mut objects);
    let image = image(500);
    peer.code(block(&image, OPAQUE, 0), &mut objects);
    peer.sent(NOW);
    // The Update of the registration may be due before.
    let mut now = NOW;
    let idle = Config::default().transfers.idle_timeout;
    while objects.2.state() == State::Downloading {
        now = peer.client.poll_timeout().expect("a timeout").max(now);
        assert!(now <= NOW + idle, "{now:?}");
        peer.client.handle_timeout(&mut objects, now);
        while peer.sent(now).is_some() {}
    }
    assert_eq!(now, NOW + idle);
    assert_eq!(objects.2.state(), State::Idle);
    assert_eq!(
        objects.2.result(),
        UpdateResult::Failed(Failure::ConnectionLost)
    );
    assert_eq!(objects.2.firmware.discards, 1);
}

#[test]
fn a_transfer_ends_with_its_connection() {
    let mut objects = objects();
    let mut peer = Peer::new(&mut objects);
    let image = image(500);
    peer.code(block(&image, OPAQUE, 0), &mut objects);
    peer.client.disconnected(NOW);
    // The object is told when it is next at hand, which is at once.
    assert_eq!(objects.2.state(), State::Downloading);
    assert!(peer.client.poll_timeout().is_some_and(|at| at <= NOW));
    peer.client.handle_timeout(&mut objects, NOW);
    assert_eq!(objects.2.state(), State::Idle);
    assert_eq!(
        objects.2.result(),
        UpdateResult::Failed(Failure::ConnectionLost)
    );
    assert!(peer.client.poll_timeout().is_none_or(|at| at > NOW));
}

#[test]
fn a_block_over_the_next_connection_is_not_joined() {
    // The first is stored piece by piece, and the other is put together in memory.
    for (uri, format) in [("/5/0/0", OPAQUE), ("/5/0/1", TEXT)] {
        let mut objects = objects();
        let mut peer = Peer::new(&mut objects);
        let body = [b'a'; 100];
        let first = block_to(uri, &body, format, 0);
        assert_eq!(peer.code(first, &mut objects), "2.31");
        peer.client.disconnected(NOW);
        peer.client.handle_timeout(&mut objects, NOW);
        peer.events();
        peer.accept_registration(&mut objects);
        let last = block_to(uri, &body, format, 1);
        assert_eq!(peer.code(last, &mut objects), "4.08");
    }
}

#[test]
fn a_transfer_ends_in_the_moment_that_the_registration_does() {
    let mut objects = objects();
    let mut peer = Peer::new(&mut objects);
    peer.code(block(&image(500), OPAQUE, 0), &mut objects);
    // Disable, which has the client deregister. Nobody answers that.
    peer.code(request(RequestType::Post, "/1/1/4"), &mut objects);
    let late = NOW + Duration::from_secs(1000);
    for now in [NOW, late, late] {
        peer.client.handle_timeout(&mut objects, now);
        while peer.sent(now).is_some() {}
    }
    assert_eq!(objects.2.state(), State::Idle);
    assert_eq!(objects.2.firmware.discards, 1);
}

/// Answers the request that the client sends next.
fn respond(peer: &mut Peer, code: ResponseType, objects: &mut dyn Objects, now: Duration) {
    let request = peer.sent(now).expect("a request");
    let mut response = Packet::new();
    response.header.set_type(MessageType::Acknowledgement);
    response.header.message_id = request.header.message_id;
    response.header.code = MessageClass::Response(code);
    response.set_token(request.get_token().to_vec());
    let datagram = response.to_bytes().unwrap();
    peer.client.receive(&datagram, objects, now);
}

#[test]
fn a_transfer_ends_with_a_registration_that_the_server_has_lost() {
    let mut objects = objects();
    let mut peer = Peer::new(&mut objects);
    let image = image(500);
    peer.code(block(&image, OPAQUE, 0), &mut objects);
    peer.client.update(NOW);
    respond(&mut peer, ResponseType::NotFound, &mut objects, NOW);
    let lost = UpdateResult::Failed(Failure::ConnectionLost);
    assert_eq!(objects.2.state(), State::Idle);
    assert_eq!(objects.2.result(), lost);
    assert_eq!(objects.2.firmware.discards, 1);
    peer.events();
    peer.accept_registration(&mut objects);
    // It does not go on where it was.
    assert_eq!(peer.code(block(&image, OPAQUE, 1), &mut objects), "4.08");
    peer.push(&image, OPAQUE, &mut objects);
    assert_eq!(objects.2.state(), State::Downloaded);
}

#[test]
fn a_transfer_ends_with_the_deregistration() {
    // The server answers, or refuses, or only acknowledges it, late.
    for answer in [
        Some(ResponseType::Deleted),
        Some(ResponseType::InternalServerError),
        None,
    ] {
        let mut objects = objects();
        let mut peer = Peer::new(&mut objects);
        peer.code(block(&image(500), OPAQUE, 0), &mut objects);
        peer.client.deregister(NOW);
        if let Some(code) = answer {
            respond(&mut peer, code, &mut objects, NOW);
        } else {
            let deregister = peer.sent(NOW).expect("a De-register");
            let mut now = NOW + Duration::from_secs(1);
            peer.acknowledge(&deregister, &mut objects, now);
            while objects.2.state() == State::Downloading {
                now = peer.client.poll_timeout().expect("a timeout").max(now);
                assert!(now < NOW + Duration::from_secs(200), "{now:?}");
                peer.client.handle_timeout(&mut objects, now);
            }
        }
        let events = peer.events();
        let is_over =
            |event: &Event| matches!(event, Event::Deregistered | Event::DeregisterFailed(_));
        assert!(events.iter().any(is_over), "{answer:?}: {events:?}");
        assert_eq!(objects.2.state(), State::Idle, "{answer:?}");
        assert_eq!(objects.2.firmware.discards, 1, "{answer:?}");
    }
}

#[test]
fn a_transfer_ends_with_its_client_and_another_begins_at_once() {
    let mut objects = objects();
    let mut first = Peer::new(&mut objects);
    let image = image(500);
    first.code(block(&image, OPAQUE, 0), &mut objects);
    first.client.close(&mut objects);
    assert_eq!(objects.2.state(), State::Idle);
    assert_eq!(
        objects.2.result(),
        UpdateResult::Failed(Failure::ConnectionLost)
    );
    let mut second = Peer::new(&mut objects);
    second.push(&image, OPAQUE, &mut objects);
    // The package is whole, so there is nothing more to lose.
    second.client.close(&mut objects);
    assert_eq!(objects.2.state(), State::Downloaded);
}

#[test]
fn a_piece_that_is_being_stored_when_its_client_goes_away_is_waited_for() {
    let mut objects = objects();
    let mut first = Peer::new(&mut objects);
    let image = image(500);
    objects.2.firmware.next = Some(Progress::Later);
    first.begin(block(&image, OPAQUE, 0), &mut objects);
    first.client.close(&mut objects);
    assert_eq!(objects.2.state(), State::Idle);
    let mut second = Peer::new(&mut objects);
    assert_eq!(second.code(block(&image, OPAQUE, 0), &mut objects), "5.03");
    second.finish(Ok(()), &mut objects);
    second.push(&image, OPAQUE, &mut objects);
    assert_eq!(objects.2.firmware.stored, image);
}

#[test]
fn a_transfer_that_ends_leaves_a_package_of_one_message_alone() {
    let mut objects = objects();
    let mut peer = Peer::new(&mut objects);
    peer.code(block(&image(500), OPAQUE, 0), &mut objects);
    // Another server cancels it, and this one writes a small package, which takes a while to store.
    let mut other = Peer::new(&mut objects);
    other.code(put("/5/0/0", OPAQUE, &[]), &mut objects);
    objects.2.firmware.next = Some(Progress::Later);
    peer.begin(put("/5/0/0", OPAQUE, &[7; 10]), &mut objects);
    peer.client.disconnected(NOW);
    peer.client.handle_timeout(&mut objects, NOW);
    assert_eq!(objects.2.state(), State::Downloading);
    peer.finish(Ok(()), &mut objects);
    assert_eq!(objects.2.state(), State::Downloaded);
    assert_eq!(objects.2.firmware.stored, [7; 10]);
}

#[test]
fn a_whole_package_outlives_its_connection() {
    let mut objects = objects();
    let mut peer = Peer::new(&mut objects);
    peer.push(&image(500), OPAQUE, &mut objects);
    peer.client.disconnected(NOW);
    peer.client.handle_timeout(&mut objects, NOW);
    assert_eq!(objects.2.state(), State::Downloaded);
}

#[test]
fn a_flash_may_take_its_time() {
    let mut objects = objects();
    let mut peer = Peer::new(&mut objects);
    let image = image(200);
    for index in 0..4 {
        objects.2.firmware.next = Some(Progress::Later);
        peer.begin(block(&image, OPAQUE, index), &mut objects);
        assert_eq!(objects.2.state(), State::Downloading);
        peer.finish(Ok(()), &mut objects);
        let expected = if index == 3 { "2.04" } else { "2.31" };
        assert_eq!(peer.later(&mut objects, NOW), expected);
    }
    assert_eq!(objects.2.firmware.stored, image);
    assert_eq!(objects.2.state(), State::Downloaded);
}

#[test]
fn a_flash_that_takes_too_long_ends_the_transfer() {
    let mut objects = objects();
    let mut peer = Peer::new(&mut objects);
    let body = image(200);
    objects.2.firmware.next = Some(Progress::Later);
    peer.begin(block(&body, OPAQUE, 0), &mut objects);
    let late = NOW + Duration::from_secs(100);
    peer.client.handle_timeout(&mut objects, late);
    assert_eq!(peer.later(&mut objects, late), "5.03");
    assert_eq!(objects.2.state(), State::Idle);
    assert_eq!(
        objects.2.result(),
        UpdateResult::Failed(Failure::ConnectionLost)
    );
    // The flash is still busy, so there is no room for another.
    assert_eq!(objects.2.firmware.discards, 0);
    assert_eq!(peer.code(block(&body, OPAQUE, 0), &mut objects), "5.03");
    peer.finish(Ok(()), &mut objects);
    assert_eq!(objects.2.firmware.discards, 1);
    assert_eq!(peer.sent(NOW), None);
    peer.push(&body, OPAQUE, &mut objects);
    assert_eq!(objects.2.firmware.stored, body);
}

#[test]
fn a_piece_that_cannot_be_stored_ends_the_transfer_with_its_result() {
    let failures = [
        (Failure::NoSpace, "4.13", "2"),
        (Failure::OutOfMemory, "4.13", "3"),
        (Failure::IntegrityCheckFailed, "5.00", "5"),
        (Failure::UnsupportedPackage, "4.00", "6"),
        (Failure::UpdateFailed, "5.00", "8"),
    ];
    for (failure, code, result) in failures {
        for later in [false, true] {
            let mut objects = objects();
            let mut peer = Peer::new(&mut objects);
            let image = image(500);
            peer.code(block(&image, OPAQUE, 0), &mut objects);
            if later {
                objects.2.firmware.next = Some(Progress::Later);
                peer.begin(block(&image, OPAQUE, 1), &mut objects);
                peer.finish(Err(failure), &mut objects);
                assert_eq!(peer.later(&mut objects, NOW), code);
            } else {
                objects.2.firmware.next = Some(Progress::Failed(failure));
                let answer = peer.ask(block(&image, OPAQUE, 1), &mut objects);
                assert_eq!(answer.header.get_code(), code);
                // It is final, so nothing more is to come (RFC 7959, section 2.3).
                let option = answer.get_first_option(CoapOption::Block1).unwrap();
                assert_eq!(option, &number(1 << 4 | SIZE_EXPONENT));
            }
            assert_eq!(peer.state(&mut objects), is("0", result));
            assert_eq!(objects.2.firmware.discards, 1);
            assert_eq!(peer.code(block(&image, OPAQUE, 2), &mut objects), "4.08");
            assert_eq!(peer.state(&mut objects), is("0", result));
        }
    }
}

#[test]
fn what_is_wrong_with_a_whole_package_only_the_result_says() {
    for (failure, result) in [
        (Failure::IntegrityCheckFailed, "5"),
        (Failure::UnsupportedPackage, "6"),
    ] {
        let mut objects = objects();
        let mut peer = Peer::new(&mut objects);
        let image = image(100);
        peer.code(block(&image, OPAQUE, 0), &mut objects);
        objects.2.firmware.next = Some(Progress::Failed(failure));
        assert_eq!(peer.code(block(&image, OPAQUE, 1), &mut objects), "2.04");
        assert_eq!(peer.state(&mut objects), is("0", result));
        assert_eq!(peer.update(&mut objects), "4.05");
        assert_eq!(objects.2.firmware.installs, 0);
    }
}

#[test]
fn an_empty_package_or_uri_cancels() {
    let cancels = [
        put("/5/0/0", OPAQUE, &[]),
        put("/5/0/0", OPAQUE, &[0]),
        put("/5/0/0", TLV, &[0b1100_0000, 0]),
        put("/5/0/1", TEXT, b""),
        put("/5/0/1", JSON, br#"[{"bn":"/5/0/1","vs":""}]"#),
    ];
    for cancel in cancels {
        // While it is on its way, and once it is there.
        for blocks in [1, 2] {
            let mut objects = objects();
            let mut peer = Peer::new(&mut objects);
            let body = image(100);
            for index in 0..blocks {
                peer.code(block(&body, OPAQUE, index), &mut objects);
            }
            assert_ne!(objects.2.state(), State::Idle);
            assert_eq!(
                peer.code(cancel.clone(), &mut objects),
                "2.04",
                "{cancel:?}"
            );
            assert_eq!(peer.state(&mut objects), is("0", "0"));
            assert_eq!(objects.2.firmware.discards, 1);
            assert_eq!(peer.update(&mut objects), "4.05");
            // What still comes of it is refused.
            assert_eq!(peer.code(block(&body, OPAQUE, 1), &mut objects), "4.08");
            assert_eq!(peer.state(&mut objects), is("0", "0"));
            peer.push(&body, OPAQUE, &mut objects);
            assert_eq!(objects.2.firmware.stored, body);
        }

        // After a failure, whose result goes with it.
        let mut objects = objects();
        let mut peer = Peer::new(&mut objects);
        objects.2.firmware.next = Some(Progress::Failed(Failure::NoSpace));
        let first = block(&image(100), OPAQUE, 0);
        assert_eq!(peer.code(first, &mut objects), "4.13");
        assert_eq!(peer.state(&mut objects), is("0", "2"));
        assert_eq!(
            peer.code(cancel.clone(), &mut objects),
            "2.04",
            "{cancel:?}"
        );
        assert_eq!(peer.state(&mut objects), is("0", "0"));
    }
}

#[test]
fn an_update_is_cancelled_while_a_piece_is_stored() {
    let mut objects = objects();
    let mut peer = Peer::new(&mut objects);
    let body = image(100);
    peer.code(block(&body, OPAQUE, 0), &mut objects);
    objects.2.firmware.next = Some(Progress::Later);
    // The last one: it must not make the package whole.
    peer.begin(block(&body, OPAQUE, 1), &mut objects);
    let token = peer.message_id;
    assert_eq!(peer.write_uri("", &mut objects), "2.04");
    assert_eq!(objects.2.firmware.discards, 0);
    peer.finish(Ok(()), &mut objects);
    peer.message_id = token;
    assert_eq!(peer.later(&mut objects, NOW), "4.08");
    assert_eq!(objects.2.firmware.discards, 1);
    assert_eq!(objects.2.state(), State::Idle);
    assert_eq!(objects.2.result(), UpdateResult::Initial);
}

#[test]
fn an_update_that_is_being_installed_goes_on() {
    let mut objects = objects();
    let mut peer = Peer::new(&mut objects);
    let body = image(100);
    peer.push(&body, OPAQUE, &mut objects);
    objects.2.firmware.next = Some(Progress::Later);
    assert_eq!(peer.update(&mut objects), "2.04");
    assert_eq!(peer.code(put("/5/0/0", OPAQUE, &[]), &mut objects), "4.05");
    assert_eq!(peer.write_uri("", &mut objects), "4.05");
    assert_eq!(peer.write_uri("coap://host/a", &mut objects), "4.05");
    assert_eq!(peer.code(block(&body, OPAQUE, 0), &mut objects), "4.05");
    assert_eq!(peer.state(&mut objects), is("3", "0"));
}

#[test]
fn an_install_that_fails_leaves_the_package() {
    let failures = [
        (Failure::UpdateFailed, is("2", "8")),
        (Failure::NoSpace, is("2", "8")),
        (Failure::IntegrityCheckFailed, is("2", "5")),
    ];
    for (failure, state) in failures {
        let mut objects = objects();
        let mut peer = Peer::new(&mut objects);
        peer.push(&image(100), OPAQUE, &mut objects);
        objects.2.firmware.next = Some(Progress::Failed(failure));
        assert_eq!(peer.update(&mut objects), "2.04");
        assert_eq!(peer.state(&mut objects), state);
        assert_eq!(objects.2.firmware.discards, 0);
    }
}

#[test]
fn an_update_that_is_tried_again_has_no_result_until_it_is_over() {
    let mut objects = objects();
    let mut peer = Peer::new(&mut objects);
    peer.push(&image(100), OPAQUE, &mut objects);
    objects.2.firmware.next = Some(Progress::Failed(Failure::UpdateFailed));
    peer.update(&mut objects);
    assert_eq!(peer.state(&mut objects), is("2", "8"));
    objects.2.firmware.next = Some(Progress::Later);
    assert_eq!(peer.update(&mut objects), "2.04");
    assert_eq!(peer.state(&mut objects), is("3", "0"));
    peer.finish(Ok(()), &mut objects);
    assert_eq!(peer.state(&mut objects), is("0", "1"));
    assert_eq!(objects.2.firmware.installs, 2);
}

#[test]
fn the_first_of_two_servers_goes_on_and_the_other_may_cancel() {
    let mut objects = objects();
    let mut first = Peer::new(&mut objects);
    let mut config = Config::default();
    config.server_instance = 2;
    let mut second = {
        // Each client is for its own instance of the Server object.
        let mut others = (Server::new(2, 300), Device::default(), &mut objects.2);
        Peer::with(&mut others, config)
    };
    let (ours, theirs) = (image(300), [9; 300]);
    let ask = |second: &mut Peer, objects: &mut AllObjects, packet: Packet| {
        let mut others = (Server::new(2, 300), Device::default(), &mut objects.2);
        second.code(packet, &mut others)
    };
    assert_eq!(first.code(block(&ours, OPAQUE, 0), &mut objects), "2.31");
    let refused = ask(&mut second, &mut objects, block(&theirs, OPAQUE, 0));
    assert_eq!(refused, "4.05");
    let refused = ask(&mut second, &mut objects, block(&theirs, OPAQUE, 1));
    assert_eq!(refused, "4.08");
    let refused = ask(&mut second, &mut objects, put("/5/0/0", OPAQUE, &[1]));
    assert_eq!(refused, "4.05");
    first.push_from(1, &ours, OPAQUE, &mut objects);
    assert_eq!(objects.2.firmware.stored, ours);

    let cancelled = ask(&mut second, &mut objects, put("/5/0/0", OPAQUE, &[]));
    assert_eq!(cancelled, "2.04");
    assert_eq!(first.state(&mut objects), is("0", "0"));
    // The transfer of the first is over when the second begins one.
    assert_eq!(first.code(block(&ours, OPAQUE, 0), &mut objects), "2.31");
    ask(&mut second, &mut objects, put("/5/0/0", OPAQUE, &[]));
    let begun = ask(&mut second, &mut objects, block(&theirs, OPAQUE, 0));
    assert_eq!(begun, "2.31");
    assert_eq!(first.code(block(&ours, OPAQUE, 1), &mut objects), "4.08");
    for (index, code) in [(1, "2.31"), (2, "2.31"), (3, "2.31"), (4, "2.04")] {
        let answer = ask(&mut second, &mut objects, block(&theirs, OPAQUE, index));
        assert_eq!(answer, code);
    }
    assert_eq!(objects.2.firmware.stored, theirs);
}

#[test]
fn a_package_is_fetched_from_a_uri() {
    let update = FirmwareUpdate::new(Flash::new()).with_pull([Protocol::Https, Protocol::Coaps]);
    let mut objects = with(update);
    let mut peer = Peer::new(&mut objects);
    assert_eq!(peer.read("/5/0/9", &mut objects), "2");
    let uri = "HTTPS://example.com/image?version=2";
    objects.2.firmware.next = Some(Progress::Later);
    assert_eq!(peer.write_uri(uri, &mut objects), "2.04");
    assert_eq!(peer.state(&mut objects), is("1", "0"));
    assert_eq!(peer.read("/5/0/1", &mut objects), uri);
    assert_eq!(objects.2.firmware.uris, [uri]);
    let other = peer.write_uri("coaps://example.com/other", &mut objects);
    assert_eq!(other, "4.05");
    let pushed = peer.code(block(&image(100), OPAQUE, 0), &mut objects);
    assert_eq!(pushed, "4.05");
    assert_eq!(peer.state(&mut objects), is("1", "0"));
    peer.finish(Ok(()), &mut objects);
    assert_eq!(peer.state(&mut objects), is("2", "0"));
    assert_eq!(peer.update(&mut objects), "2.04");
    assert_eq!(peer.state(&mut objects), is("0", "1"));
    assert_eq!(peer.read("/5/0/1", &mut objects), "");
}

#[test]
fn a_fetch_that_fails_says_why() {
    let failures = [
        (Failure::NoSpace, "2"),
        (Failure::OutOfMemory, "3"),
        (Failure::ConnectionLost, "4"),
        (Failure::IntegrityCheckFailed, "5"),
        (Failure::UnsupportedPackage, "6"),
        (Failure::InvalidUri, "7"),
        (Failure::UnsupportedProtocol, "9"),
    ];
    let update = FirmwareUpdate::new(Flash::new()).with_pull([Protocol::Http]);
    let mut objects = with(update);
    let mut peer = Peer::new(&mut objects);
    for (failure, result) in failures {
        for later in [false, true] {
            objects.2.firmware.next = Some(match later {
                true => Progress::Later,
                false => Progress::Failed(failure),
            });
            assert_eq!(peer.write_uri("http://host/a", &mut objects), "2.04");
            if later {
                peer.finish(Err(failure), &mut objects);
            }
            assert_eq!(peer.state(&mut objects), is("0", result));
            assert_eq!(objects.2.package_uri(), "");
        }
    }
}

#[test]
fn a_uri_that_cannot_be_fetched_never_reaches_the_firmware() {
    let update = FirmwareUpdate::new(Flash::new()).with_pull([Protocol::Https]);
    let mut objects = with(update);
    let mut peer = Peer::new(&mut objects);
    for (uri, result) in [
        ("example.com/image", "7"),
        ("https://", "7"),
        ("https:///image", "7"),
        ("https://exa mple/image", "7"),
        ("://example.com", "7"),
        ("h ttps://example.com", "7"),
        ("http://example.com", "9"),
        ("ftp://example.com", "9"),
    ] {
        assert_eq!(peer.write_uri(uri, &mut objects), "2.04");
        assert_eq!(peer.state(&mut objects), is("0", result), "{uri}");
    }
    let long = format!("https://{}", "a".repeat(248));
    assert_eq!(peer.write_uri(&long, &mut objects), "4.00");
    assert_eq!(objects.2.firmware.uris, [""; 0]);
    assert_eq!(peer.write_uri(&long[..255], &mut objects), "2.04");
    assert_eq!(objects.2.firmware.uris, [&long[..255]]);
}

#[test]
fn a_fetch_that_is_cancelled_is_forgotten() {
    let update = FirmwareUpdate::new(Flash::new()).with_pull([Protocol::Http]);
    let mut objects = with(update);
    let mut peer = Peer::new(&mut objects);
    objects.2.firmware.next = Some(Progress::Later);
    peer.write_uri("http://host/old", &mut objects);
    let old = objects.2.firmware.work.take().unwrap();
    assert_eq!(peer.write_uri("", &mut objects), "2.04");
    assert_eq!(peer.state(&mut objects), is("0", "0"));
    assert_eq!(objects.2.firmware.discards, 1);
    objects.2.firmware.next = Some(Progress::Later);
    peer.write_uri("http://host/new", &mut objects);
    // What comes of the old one is not that of the new one.
    assert_eq!(objects.2.finished(old, Ok(())), None);
    assert_eq!(peer.state(&mut objects), is("1", "0"));
    peer.finish(Ok(()), &mut objects);
    assert_eq!(peer.state(&mut objects), is("2", "0"));
}

#[test]
fn a_device_may_take_only_one_of_push_and_pull() {
    let pull = FirmwareUpdate::new(Flash::new())
        .with_pull([Protocol::Coap, Protocol::CoapsTcp])
        .without_push();
    let mut objects = with(pull);
    let mut peer = Peer::new(&mut objects);
    assert_eq!(peer.read("/5/0/9", &mut objects), "0");
    assert_eq!(peer.read("/5/0/8/0", &mut objects), "0");
    assert_eq!(peer.read("/5/0/8/1", &mut objects), "5");
    let refused = peer.code(block(&image(100), OPAQUE, 0), &mut objects);
    assert_eq!(refused, "4.05");
    assert_eq!(peer.state(&mut objects), is("0", "0"));

    let mut objects = self::objects();
    let mut peer = Peer::new(&mut objects);
    let protocols = peer.code(request(RequestType::Get, "/5/0/8"), &mut objects);
    assert_eq!(protocols, "4.04");
    peer.write_uri("http://host/a", &mut objects);
    assert_eq!(peer.state(&mut objects), is("0", "9"));
}

#[test]
fn an_update_goes_on_after_a_restart() {
    for (result, expected) in [
        (UpdateResult::Success, "1"),
        (UpdateResult::Failed(Failure::IntegrityCheckFailed), "5"),
    ] {
        let mut objects = with(FirmwareUpdate::new(Flash::new()).with_result(result));
        let mut peer = Peer::new(&mut objects);
        assert_eq!(peer.state(&mut objects), is("0", expected));
        peer.code(block(&image(100), OPAQUE, 0), &mut objects);
        assert_eq!(peer.state(&mut objects), is("1", "0"));
    }
    let update = FirmwareUpdate::new(Flash::new())
        .with_result(UpdateResult::Failed(Failure::UpdateFailed))
        .with_package();
    let mut objects = with(update);
    let mut peer = Peer::new(&mut objects);
    assert_eq!(peer.state(&mut objects), is("2", "8"));
    assert_eq!(peer.update(&mut objects), "2.04");
    assert_eq!(peer.state(&mut objects), is("0", "1"));
}

#[test]
fn the_package_has_a_name_and_a_version_when_the_application_says_so() {
    let mut objects = objects();
    let mut peer = Peer::new(&mut objects);
    let missing = peer.code(request(RequestType::Get, "/5/0/6"), &mut objects);
    assert_eq!(missing, "4.04");
    peer.push(&image(100), OPAQUE, &mut objects);
    objects.2.package_name = Some("main".into());
    objects.2.package_version = Some("1.2".into());
    assert_eq!(peer.read("/5/0/6", &mut objects), "main");
    assert_eq!(peer.read("/5/0/7", &mut objects), "1.2");
    for (length, expected) in [(255, "2.05"), (256, "5.00")] {
        objects.2.package_name = Some("n".repeat(length));
        objects.2.package_version = Some("1".repeat(length));
        for uri in ["/5/0/6", "/5/0/7"] {
            let answer = peer.code(request(RequestType::Get, uri), &mut objects);
            assert_eq!(answer, expected, "{uri}");
        }
    }
    peer.write_uri("", &mut objects);
    assert_eq!(objects.2.package_name, None);
    assert_eq!(objects.2.package_version, None);
}

#[test]
fn a_server_that_observes_the_state_is_told_of_each_change() {
    let update = FirmwareUpdate::new(Flash::new()).with_pull([Protocol::Http]);
    let mut objects = with(update);
    let mut peer = Peer::new(&mut objects);
    let mut observe = request(RequestType::Get, "/5/0/3");
    observe.add_option(CoapOption::Observe, Vec::new());
    observe.add_option(CoapOption::Accept, number(TEXT.into()));
    assert_eq!(peer.ask(observe, &mut objects).payload, b"0");
    let told = |peer: &mut Peer, objects: &mut AllObjects| {
        let mut sent = std::iter::from_fn(|| peer.sent(NOW));
        let packet = sent.find(|packet| packet.get_option(CoapOption::Observe).is_some());
        let packet = packet.expect("a notification");
        peer.acknowledge(&packet, objects, NOW);
        String::from_utf8(packet.payload).unwrap()
    };
    let body = image(100);
    peer.give(block(&body, OPAQUE, 0), &mut objects);
    assert_eq!(told(&mut peer, &mut objects), "1");
    peer.give(block(&body, OPAQUE, 1), &mut objects);
    assert_eq!(told(&mut peer, &mut objects), "2");
    peer.give(put("/5/0/0", OPAQUE, &[]), &mut objects);
    assert_eq!(told(&mut peer, &mut objects), "0");
    objects.2.firmware.next = Some(Progress::Later);
    peer.give(put("/5/0/1", TEXT, b"http://host/a"), &mut objects);
    assert_eq!(told(&mut peer, &mut objects), "1");
    peer.finish(Ok(()), &mut objects);
    assert_eq!(told(&mut peer, &mut objects), "2");

    // Also of what no request of the server has changed.
    peer.give(put("/5/0/0", OPAQUE, &[]), &mut objects);
    assert_eq!(told(&mut peer, &mut objects), "0");
    peer.give(block(&body, OPAQUE, 0), &mut objects);
    assert_eq!(told(&mut peer, &mut objects), "1");
    let idle = NOW + Config::default().transfers.idle_timeout;
    let mut now = NOW;
    while objects.2.state() == State::Downloading {
        now = peer.client.poll_timeout().expect("a timeout").max(now);
        assert!(now <= idle, "{now:?}");
        peer.client.handle_timeout(&mut objects, now);
        if now < idle {
            // The Update of the registration is due before.
            respond(&mut peer, ResponseType::Changed, &mut objects, now);
        }
    }
    let mut sent = std::iter::from_fn(|| peer.sent(now));
    let told = sent.find(|packet| packet.get_option(CoapOption::Observe).is_some());
    assert_eq!(told.expect("a notification").payload, b"0");
}

#[test]
fn a_tlv_whose_length_is_wrong_is_refused() {
    let mut objects = objects();
    let mut peer = Peer::new(&mut objects);
    let long = [package_in_tlv(&image(80)), vec![1; 40]].concat();
    assert_eq!(peer.code(block(&long, TLV, 0), &mut objects), "2.31");
    assert_eq!(peer.code(block(&long, TLV, 1), &mut objects), "4.00");
    assert_eq!(objects.2.state(), State::Idle);
    let short = &package_in_tlv(&image(200))[..120];
    assert_eq!(peer.code(block(short, TLV, 0), &mut objects), "2.31");
    assert_eq!(peer.code(block(short, TLV, 1), &mut objects), "4.00");
    assert_eq!(objects.2.state(), State::Idle);
    assert!(!objects.2.firmware.is_whole);
}

#[test]
fn package_and_uri_are_not_written_together() {
    let mut objects = objects();
    let mut peer = Peer::new(&mut objects);
    let both = br#"[{"bn":"/5/0/","n":"0","vd":"AQID"},{"n":"1","vs":"http://a/b"}]"#;
    let mut post = request(RequestType::Post, "/5/0");
    post.add_option(CoapOption::ContentFormat, number(JSON.into()));
    post.payload = both.into();
    assert_eq!(peer.code(post, &mut objects), "4.00");
    assert_eq!(peer.state(&mut objects), is("0", "0"));
}

#[test]
fn a_package_with_an_option_that_is_critical_and_unknown_is_refused() {
    let mut objects = objects();
    let mut peer = Peer::new(&mut objects);
    let mut first = block(&image(200), OPAQUE, 0);
    first.add_option(CoapOption::Unknown(2049), vec![1]);
    assert_eq!(peer.code(first, &mut objects), "4.02");
    assert_eq!(peer.state(&mut objects), is("0", "0"));
}

/// An object with a large value of each kind.
#[derive(Default)]
struct Two {
    written: Vec<(u16, Contents)>,
    pieces: Vec<Piece>,
    ended: Vec<(u16, u16, u16)>,
}

impl Object for Two {
    fn definition(&self) -> Definition<'_> {
        const TWO: Definition<'static> = Definition::new(
            33000,
            &[
                Resource::write(0, ValueType::Opaque),
                Resource::write(1, ValueType::Opaque).in_pieces(),
                Resource::write(2, ValueType::Opaque)
                    .in_pieces()
                    .within(0, 150),
            ],
        );
        TWO
    }

    fn read(&mut self, _: u16, _: u16, _: &mut Request<Contents>) -> Result<Contents, Error> {
        Err(Error::NotFound)
    }

    fn write(&mut self, _: u16, values: Values, _: &mut Request) -> Result<(), Error> {
        self.written.extend(values);
        Ok(())
    }

    fn write_piece(
        &mut self,
        _instance: u16,
        _resource: u16,
        piece: Piece,
        _request: &mut Request,
    ) -> Result<(), Error> {
        self.pieces.push(piece);
        Ok(())
    }

    fn write_ended(&mut self, instance: u16, resource: u16, server: u16) {
        self.ended.push((instance, resource, server));
    }

    fn delete(&mut self, _instance: u16, _request: &mut Request) -> Result<(), Error> {
        Err(Error::NotAllowed)
    }
}

#[test]
fn only_a_resource_that_is_in_pieces_gets_them() {
    let mut config = Config::default();
    config.server_instance = 1;
    let mut objects = (Server::new(1, 300), Device::default(), Two::default());
    let mut peer = Peer::with(&mut objects, config);
    let body = image(150);
    for (index, code) in [(0, "2.31"), (1, "2.31"), (2, "2.04")] {
        for uri in ["/33000/0/0", "/33000/0/1"] {
            let block = block_to(uri, &body, OPAQUE, index);
            assert_eq!(peer.code(block, &mut objects), code);
        }
    }
    let two = &mut objects.2;
    assert_eq!(two.written, [(0, body.clone().into())]);
    let lengths: Vec<_> = two.pieces.iter().map(|piece| piece.bytes.len()).collect();
    assert_eq!(lengths, [64, 64, 22]);
    assert_eq!(two.ended, []);

    // Its server is told of the one that stops, by the instance of the Server object.
    peer.code(block_to("/33000/0/1", &body, OPAQUE, 0), &mut objects);
    peer.code(block_to("/33000/0/1", &body, OPAQUE, 0), &mut objects);
    assert_eq!(objects.2.ended, [(0, 1, 1)]);
}

/// LwM2M Core 1.1.1, section 6.3.3.
#[test]
fn a_large_value_out_of_its_range_never_reaches_the_object() {
    let mut objects = (Server::new(1, 300), Device::default(), Two::default());
    let mut peer = Peer::with(&mut objects, Config::default());
    for (length, answer) in [(151, "4.00"), (150, "2.04")] {
        let body = image(length);
        for (index, code) in [(0, "2.31"), (1, "2.31"), (2, answer)] {
            let block = block_to("/33000/0/2", &body, OPAQUE, index);
            assert_eq!(peer.code(block, &mut objects), code, "{length} {index}");
        }
        let taken = (answer == "2.04").then(|| (2, body.into()));
        assert_eq!(objects.2.written, Vec::from_iter(taken));
        assert_eq!(objects.2.pieces, []);
    }
}

#[test]
fn values_in_pieces_count_as_transfers() {
    let mut config = Config::default();
    config.transfers.max_transfers = 1;
    let mut objects = (Server::new(1, 300), Device::default(), Two::default());
    let mut peer = Peer::with(&mut objects, config);
    let body = image(150);
    let first = block_to("/33000/0/1", &body, OPAQUE, 0);
    assert_eq!(peer.code(first, &mut objects), "2.31");
    let second = block_to("/33000/0/0", &body, OPAQUE, 0);
    assert_eq!(peer.code(second, &mut objects), "4.13");
}

#[cfg(feature = "access-control")]
/// A device with two servers, which both observe the State and the Update Result.
struct Several {
    endpoint: Endpoint<fn(&mut [u8])>,
    objects: (
        Security,
        Server,
        Device,
        FirmwareUpdate<Flash>,
        lwm2m_client::objects::AccessControl,
    ),
    peers: Vec<endpoint::Peer>,
    message_id: u16,
}

#[cfg(feature = "access-control")]
impl Several {
    fn new() -> Self {
        let update = FirmwareUpdate::new(Flash::new()).with_pull([Protocol::Https]);
        let mut objects = (
            Security::default(),
            Server::default(),
            Device::default(),
            update,
            lwm2m_client::objects::AccessControl::default(),
        );
        for id in [1, 2] {
            let account = SecurityAccount::server(id, "coap://localhost", Credentials::None);
            objects.0.accounts.insert(id, account);
            let account = Server::new(id, 300).accounts.remove(&0).unwrap();
            objects.1.accounts.insert(id, account);
        }
        let parameters = Register::new("dev", 300);
        let count = count as fn(&mut [u8]);
        let endpoint = Endpoint::new(parameters, endpoint::Config::default(), count).unwrap();
        let mut several = Self {
            endpoint,
            objects,
            peers: Vec::new(),
            message_id: 0,
        };
        (several.endpoint).start(&mut several.objects, NOW).unwrap();
        several.told();
        assert_eq!(several.peers.len(), 2);
        for server in [1, 2] {
            for uri in ["/5/0/3", "/5/0/5"] {
                let mut observe = request(RequestType::Get, uri);
                observe.add_option(CoapOption::Observe, Vec::new());
                observe.add_option(CoapOption::Accept, number(TEXT.into()));
                several.give(server, observe);
            }
        }
        several.told();
        several
    }

    fn give(&mut self, server: u16, mut request: Packet) {
        self.message_id += 1;
        request.header.message_id = self.message_id;
        // It says what is observed: 1 and 2 of the first server, and 3 and 4 of the second.
        request.set_token(self.message_id.to_be_bytes().to_vec());
        let mut peers = self.peers.iter();
        let peer = peers.find(|peer| peer.short_server_id() == Some(server));
        self.receive(*peer.unwrap(), &request);
    }

    fn receive(&mut self, peer: endpoint::Peer, packet: &Packet) {
        let datagram = packet.to_bytes().unwrap();
        (self.endpoint).receive(peer, &datagram, &mut self.objects, NOW);
    }

    /// Accepts all that the device sends, and gives the values that each server was notified of,
    /// the State first.
    fn told(&mut self) -> [String; 2] {
        let mut told = [const { String::new() }; 4];
        while let Some(transmit) = self.endpoint.poll_transmit(NOW) {
            let Transmit::Datagram(peer, datagram) = transmit else {
                panic!("{transmit:?}");
            };
            if !self.peers.contains(&peer) {
                self.peers.push(peer);
                (self.endpoint).connected(peer, &mut self.objects, NOW);
                continue;
            }
            let packet = Packet::from_bytes(&datagram).unwrap();
            let mut answer = Packet::new();
            answer.header.set_type(MessageType::Acknowledgement);
            answer.header.message_id = packet.header.message_id;
            answer.header.code = MessageClass::Empty;
            if let MessageClass::Request(_) = packet.header.code {
                answer.header.code = MessageClass::Response(ResponseType::Created);
                answer.set_token(packet.get_token().to_vec());
                answer.add_option(CoapOption::LocationPath, b"rd".to_vec());
            } else if packet.header.get_type() == MessageType::Acknowledgement {
                continue;
            } else {
                let token = <[u8; 2]>::try_from(packet.get_token()).unwrap();
                let index = usize::from(u16::from_be_bytes(token) - 1);
                told[index] += str::from_utf8(&packet.payload).unwrap();
            }
            self.receive(peer, &answer);
        }
        let [state, result, others, theirs] = told;
        [format!("{state} {result}"), format!("{others} {theirs}")]
    }
}

#[cfg(feature = "access-control")]
#[test]
fn each_server_is_told_whatever_one_of_them_does() {
    let mut several = Several::new();
    let body = image(100);
    let uri = |uri: &str| put("/5/0/1", TEXT, uri.as_bytes());
    let cancel = || put("/5/0/0", OPAQUE, &[]);
    let update = || request(RequestType::Post, "/5/0/2");
    use Progress::Failed;
    // The State and the Update Result, as far as they change.
    for (what, request, next, expected) in [
        ("a first block", block(&body, OPAQUE, 0), None, "1 "),
        ("the last block", block(&body, OPAQUE, 1), None, "2 "),
        ("a cancel", cancel(), None, "0 "),
        ("a small package", put("/5/0/0", OPAQUE, &[1]), None, "2 "),
        (
            "an update that fails",
            update(),
            Some(Failed(Failure::UpdateFailed)),
            " 8",
        ),
        ("an update", update(), None, "0 1"),
        (
            "a small package that does not fit",
            put("/5/0/0", OPAQUE, &[1]),
            Some(Failed(Failure::NoSpace)),
            " 2",
        ),
        ("a URI", uri("https://host/a"), None, "2 0"),
        ("an empty URI", uri(""), None, "0 "),
        ("a URI of no use", uri("ftp://host/a"), None, " 9"),
    ] {
        several.objects.3.firmware.next = next;
        several.give(1, request);
        assert_eq!(several.told(), [expected; 2], "{what}");
    }
}

#[cfg(feature = "access-control")]
#[test]
fn a_server_without_the_right_to_write_cannot_push_firmware() {
    use lwm2m_client::objects::{AccessControl, AccessControlInstance as Rights, AccessRights};

    let all_but_write = AccessRights::from_bits(0b1101);
    let image = image(200);
    // Whole, in pieces, and in a format that the client puts together first.
    let whole = put("/5/0/0", OPAQUE, &image);
    let in_tlv = block(&package_in_tlv(&image), TLV, 0);
    for (rights, may) in [(all_but_write, false), (AccessRights::WRITE, true)] {
        for first in [block(&image, OPAQUE, 0), whole.clone(), in_tlv.clone()] {
            let mut access = AccessControl::default();
            // Another server owns it.
            access.put(Rights::new(5, 0, 7).grant(1, rights));
            let (server, device, update) = objects();
            let mut objects = (server, device, update, access);
            let mut peer = Peer::with(&mut objects, Config::default());
            let is_whole = first.get_option(CoapOption::Block1).is_none();
            let expected = match (may, is_whole) {
                (false, _) => "4.01",
                (true, false) => "2.31",
                (true, true) => "2.04",
            };
            assert_eq!(peer.code(first, &mut objects), expected);
            assert_eq!(objects.2.firmware.pieces, usize::from(may));
            assert_eq!(peer.events().len(), usize::from(may && is_whole));
        }
    }
}

/// What a bootstrap server does to the instance.
fn configure(object: &mut FirmwareUpdate<Flash>, change: Change) {
    let changes = BTreeMap::from([(0, change)]);
    assert!(object.accepts(&changes));
    object.configure(changes);
}

/// LwM2M Core 1.1.1, section 6.1.7.5.
#[test]
fn a_whole_bootstrap_write_forgets_the_package_and_not_how_the_device_can_fetch() {
    let mut object = FirmwareUpdate::new(Flash::new())
        .with_pull([Protocol::Coaps])
        .with_package();
    object.package_name = Some("app".into());
    object.package_version = Some("2".into());
    configure(&mut object, Change::Replace(Values::new()));
    let held = [6, 7, 8].map(|resource| object.has(0, resource));
    assert_eq!(held, [false, false, true]);
}

#[test]
fn a_bootstrap_that_deletes_the_object_ends_what_is_under_way_but_an_install() {
    for change in [Change::Delete, Change::Replace(Values::new())] {
        let is_deleted = change == Change::Delete;
        // A piece is being stored.
        let mut objects = objects();
        let mut peer = Peer::new(&mut objects);
        let image = image(2 * BLOCK);
        objects.2.firmware.next = Some(Progress::Later);
        peer.begin(block(&image, OPAQUE, 0), &mut objects);
        assert_eq!(objects.2.state(), State::Downloading);
        configure(&mut objects.2, change.clone());
        assert_eq!(objects.2.state(), State::Idle);
        assert_eq!(objects.2.instances().is_empty(), is_deleted);
        assert_eq!(objects.2.firmware.discards, 0);
        peer.finish(Ok(()), &mut objects);
        assert_eq!(peer.later(&mut objects, NOW), "4.08");
        assert_eq!(objects.2.firmware.discards, 1);
        assert_eq!(objects.2.state(), State::Idle);
        // The server has to begin again, if there is still something to write to.
        let next = peer.code(block(&image, OPAQUE, 1), &mut objects);
        assert_eq!(next, "4.08");
        let first = peer.code(block(&image, OPAQUE, 0), &mut objects);
        assert_eq!(first, "2.31");
        let last = peer.code(block(&image, OPAQUE, 1), &mut objects);
        assert_eq!(last, if is_deleted { "4.04" } else { "2.04" });
        let state = if is_deleted {
            State::Idle
        } else {
            State::Downloaded
        };
        assert_eq!(objects.2.state(), state);

        // There is a package, or it is being installed.
        let mut object = FirmwareUpdate::new(Flash::new()).with_package();
        configure(&mut object, change.clone());
        assert_eq!((object.state(), object.firmware.discards), (State::Idle, 1));

        let mut objects = with(FirmwareUpdate::new(Flash::new()).with_package());
        objects.2.firmware.next = Some(Progress::Later);
        let mut peer = Peer::new(&mut objects);
        assert_eq!(peer.update(&mut objects), "2.04");
        configure(&mut objects.2, change);
        assert_eq!(objects.2.state(), State::Updating);
        assert_eq!(objects.2.firmware.discards, 0);
        peer.finish(Ok(()), &mut objects);
        assert_eq!(objects.2.result(), UpdateResult::Success);
        assert_eq!(objects.2.instances().is_empty(), is_deleted);
        // The application can have it back.
        objects.2.is_deleted = false;
        assert_eq!(objects.2.instances(), [0]);
    }
}
