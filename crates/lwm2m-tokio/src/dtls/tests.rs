//! The sessions of a server and its clients, over a network and with a clock that are the test's.

use std::{
    collections::BTreeMap,
    io,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use dtls::{NamedGroup, crypto::Dtls12CipherSuite};
use lwm2m_core::{
    dtls::{FATAL, HANDSHAKE, HandshakeParams, records},
    exchange::MAX_MESSAGE,
};

use super::{
    session::{
        ClientOptions, HANDSHAKE_TIMEOUT, MAX_PLAINTEXT, Only, Output, Proof,
        SERVER_HANDSHAKE_TIMEOUT, Session, Setup, configure, io_error,
    },
    sessions::Sessions,
    *,
};
use crate::keys::{DEVICE, Keys, OTHER, P384, SERVER};
use crate::{Alert, UdpPeer};

mod authorities;
mod calls;
#[cfg(feature = "cbc")]
mod cbc;
mod certificates;
mod directory;
mod little_memory;
mod names;
mod profile;
mod raw_public_keys;
mod relay;
mod remembered;
mod resumption;
mod revoked;
mod server_name;
mod with_alert;
mod without_patch;

const KEY: [u8; 16] = [7; 16];

fn address(text: &str) -> UdpPeer {
    UdpPeer::from(text.parse::<SocketAddr>().unwrap())
}

fn key(key: &[u8]) -> PreSharedKey {
    PreSharedKey::new(key).unwrap()
}

/// Every identity but "stranger" has the key.
fn server(limits: DtlsConfig, now: Instant) -> Sessions {
    Sessions::new(limits, pre_shared_keys(), now)
}

fn pre_shared_keys() -> DtlsCredentials {
    let keys = |identity: &[u8]| (identity != b"stranger").then(|| key(&KEY));
    DtlsCredentials::new().with_pre_shared_keys(keys)
}

fn public_key(keys: &Keys) -> RawPublicKey {
    RawPublicKey::new(keys.public()).unwrap()
}

fn pair(keys: &Keys) -> RawKeyPair {
    RawKeyPair::new(public_key(keys), keys.private()).unwrap()
}

/// Knows two devices, by their raw public keys.
fn with_raw_public_keys(credentials: DtlsCredentials) -> DtlsCredentials {
    credentials.with_raw_public_keys(pair(&SERVER), |key: &[u8]| {
        let names = [(&DEVICE, "device"), (&P384, "p384")];
        let found = names.into_iter().find(|(known, _)| known.public() == key);
        found.map(|(_, name)| name.to_owned())
    })
}

/// Takes clients of both kinds.
fn server_of_both(limits: DtlsConfig, now: Instant) -> Sessions {
    Sessions::new(limits, with_raw_public_keys(pre_shared_keys()), now)
}

/// A client with a raw public key that expects that of the server.
fn client(proof: Proof) -> Setup {
    Setup::client(proof, ClientOptions::default())
}

fn raw(keys: &Keys) -> Setup {
    client(Proof::RawPublicKey(
        pair(keys),
        Stored::PublicKey(public_key(&SERVER)),
    ))
}

/// Making one takes a while, as the library checks its cryptography each time.
fn configuration(identity: &str, secret: &[u8], suite: Option<Dtls12CipherSuite>) -> Setup {
    let Some(suite) = suite else {
        return client(Proof::PreSharedKey(identity.into(), key(secret)));
    };
    let config = configure(HandshakeParams::DEFAULT, HANDSHAKE_TIMEOUT)
        .with_psk_client(identity.into(), Arc::new(Only(key(secret))));
    Setup::new(config.dtls12_cipher_suites(&[suite]), None)
}

/// A client, with what it has sent and got.
struct Device {
    address: UdpPeer,
    session: Session,
    sent: Vec<Vec<u8>>,
    received: Vec<Vec<u8>>,
    connected: bool,
    closed: bool,
    failed: Option<dtls::Error>,
}

impl Device {
    fn new(from: &str, identity: &str, now: Instant) -> Self {
        Self::with(from, identity, &KEY, None, now)
    }

    fn with(
        from: &str,
        identity: &str,
        secret: &[u8],
        suite: Option<Dtls12CipherSuite>,
        now: Instant,
    ) -> Self {
        Self::start(from, &configuration(identity, secret, suite), now)
    }

    fn start(from: &str, setup: &Setup, now: Instant) -> Self {
        Self::of(from, Session::client(setup, None, now).unwrap())
    }

    fn of(from: &str, (session, output): (Session, Output)) -> Self {
        let mut device = Self {
            address: address(from),
            session,
            sent: Vec::new(),
            received: Vec::new(),
            connected: false,
            closed: false,
            failed: None,
        };
        device.take(output);
        device
    }

    fn take(&mut self, output: Output) {
        self.sent.extend(output.send);
        self.received.extend(output.received);
        self.connected |= output.connected;
        self.closed |= output.closed;
        self.failed = self.failed.take().or(output.failed);
        // It takes the server at its word, as most clients do.
        let fatal = (output.plain_alerts.iter()).find(|alert| alert.level() == FATAL);
        if let Some(alert) = fatal.filter(|_| !self.connected) {
            let description = alert.description();
            let error = dtls::SecurityError::FatalAlert { description };
            self.failed.get_or_insert(error.into());
        }
    }

    fn receive(&mut self, datagram: &[u8], now: Instant) {
        if self.failed.is_none() {
            let output = self.session.receive(datagram, now);
            self.take(output);
        }
    }

    fn send(&mut self, data: &[u8], now: Instant) {
        let output = self.session.send(data, now).unwrap();
        self.take(output);
    }

    /// What it has to send now, which the test has to deliver.
    fn take_sent(&mut self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.sent)
    }
}

/// What the server has to send now, to anyone.
fn take_sent(server: &mut Sessions) -> Vec<(UdpPeer, Vec<u8>)> {
    let mut sent = Vec::new();
    while let Some(next) = server.next_to_send() {
        sent.push(next.clone());
        server.sent();
    }
    sent
}

/// Delivers everything at once until there is no more. What is for another address is lost.
fn exchange(server: &mut Sessions, device: &mut Device, now: Instant) {
    loop {
        let up = device.take_sent();
        for datagram in &up {
            server.receive(device.address, datagram, now);
        }
        let down = take_sent(server);
        for (to, datagram) in &down {
            if *to == device.address {
                device.receive(datagram, now);
            }
        }
        if up.is_empty() && down.is_empty() {
            return;
        }
    }
}

/// Connects a client, and gives its session.
fn connect(server: &mut Sessions, device: &mut Device, now: Instant) -> DtlsPeer {
    exchange(server, device, now);
    assert!(device.connected);
    device.send(b"hello", now);
    exchange(server, device, now);
    let (peer, data) = server.poll_received().unwrap();
    assert_eq!(data, b"hello");
    peer
}

/// Whether messages go both ways in this session.
fn works(server: &mut Sessions, device: &mut Device, peer: &DtlsPeer, now: Instant) -> bool {
    device.received.clear();
    device.send(b"up", now);
    exchange(server, device, now);
    let up = server.poll_received() == Some((peer.clone(), b"up".to_vec()));
    let sent = server.send(peer, b"down", now).is_ok();
    exchange(server, device, now);
    up && sent && device.received == [b"down"]
}

/// The type and the number of the handshake message at the start of a datagram.
fn message(datagram: &[u8]) -> (u8, u8) {
    assert_eq!(datagram[0], HANDSHAKE);
    (datagram[13], datagram[18])
}

#[test]
fn a_client_and_a_server_talk_with_each_cipher_suite() {
    let now = Instant::now();
    for suite in [
        None,
        Some(Dtls12CipherSuite::PSK_AES128_CCM_8),
        Some(Dtls12CipherSuite::ECDHE_PSK_CHACHA20_POLY1305_SHA256),
    ] {
        let mut server = server(DtlsConfig::default(), now);
        let mut device = Device::with("192.0.2.1:7", "device", &KEY, suite, now);
        let peer = connect(&mut server, &mut device, now);
        assert_eq!(peer.identity(), DtlsIdentity::PreSharedKey(b"device"));
        assert_eq!(peer.endpoint(), Some("device"));
        assert_eq!(peer.address(), "192.0.2.1:7".parse().unwrap());
        assert!(works(&mut server, &mut device, &peer, now));
    }
}

#[test]
fn nothing_is_kept_until_a_client_sends_back_its_cookie() {
    let now = Instant::now();
    let mut server = server(DtlsConfig::default(), now);
    let mut device = Device::new("192.0.2.1:7", "device", now);
    let hello = device.take_sent().remove(0);
    server.receive(device.address, &hello, now);
    let sent = take_sent(&mut server);
    assert_eq!(sent.len(), 1);
    assert_eq!(message(&sent[0].1), (3, 0));
    // It is no use to flood another address with.
    assert!(sent[0].1.len() < hello.len());
    assert_eq!(server.poll_timeout(), None);

    device.receive(&sent[0].1, now);
    let with_cookie = device.take_sent().remove(0);
    // The cookie is for one address and port.
    for other in ["192.0.2.2:7", "192.0.2.1:8"] {
        server.receive(address(other), &with_cookie, now);
        let sent = take_sent(&mut server);
        assert_eq!(sent.len(), 1);
        assert_eq!(message(&sent[0].1), (3, 1));
        assert_eq!(server.poll_timeout(), None);
    }
    // And for a while.
    let late = now + Duration::from_secs(120);
    server.receive(device.address, &with_cookie, late);
    assert_eq!(message(&take_sent(&mut server)[0].1), (3, 1));
    assert_eq!(server.poll_timeout(), None);

    server.receive(device.address, &with_cookie, now);
    assert_eq!(message(&take_sent(&mut server)[0].1), (2, 1));
    assert!(server.poll_timeout().is_some());
}

#[test]
fn a_cookie_is_still_good_when_the_next_period_has_begun() {
    let start = Instant::now();
    let mut server = server(DtlsConfig::default(), start);
    // New cookies are for the next period after a minute.
    let now = start + Duration::from_secs(59);
    let mut device = Device::new("192.0.2.1:7", "device", now);
    server.receive(device.address, &device.take_sent()[0], now);
    device.receive(&take_sent(&mut server)[0].1, now);
    let with_cookie = device.take_sent().remove(0);
    let next = start + Duration::from_secs(61);
    server.receive(device.address, &with_cookie, next);
    assert_eq!(message(&take_sent(&mut server)[0].1), (2, 1));
}

/// A hello with something behind it, which the library does not look at.
#[test]
fn a_hello_is_only_taken_in_a_datagram_that_is_not_too_large() {
    let now = Instant::now();
    let mut server = server(DtlsConfig::default(), now);
    let mut device = Device::new("192.0.2.1:7", "device", now);
    let mut hello = device.take_sent().remove(0);
    hello.resize(2049, 0);
    server.receive(device.address, &hello, now);
    assert!(take_sent(&mut server).is_empty());
    hello.truncate(2048);
    server.receive(device.address, &hello, now);
    assert_eq!(message(&take_sent(&mut server)[0].1), (3, 0));
}

/// A record that is no part of a handshake, with this many bytes in all.
fn padding(length: usize) -> Vec<u8> {
    let fragment = vec![0; length - 13];
    let start = [23, 254, 253, 0, 0, 0, 0, 0, 0, 1, 0];
    let length = u16::try_from(fragment.len()).unwrap().to_be_bytes();
    [&start[..], &length, &fragment].concat()
}

/// Whether the server ends its side of the handshake with this.
fn is_finished_by(server: &mut Sessions, device: &Device, datagram: &[u8], now: Instant) -> bool {
    server.receive(device.address, datagram, now);
    !take_sent(server).is_empty()
}

#[test]
fn a_datagram_of_a_handshake_is_only_taken_if_it_is_not_too_large() {
    let now = Instant::now();
    let mut server = server(DtlsConfig::default(), now);
    let mut device = Device::new("192.0.2.1:7", "device", now);
    let flight = raw_public_keys::flight(&mut server, &mut device, now);
    let of_size = |size: usize| [padding(size - flight.len()), flight.clone()].concat();
    assert!(!is_finished_by(&mut server, &device, &of_size(2049), now));
    assert!(is_finished_by(&mut server, &device, &of_size(2048), now));
}

/// The record of a handshake message that cannot be read.
fn message_that_is_none(length: u16) -> Vec<u8> {
    let start = [HANDSHAKE, 254, 253, 0, 0, 0, 0, 0, 0, 0, 9];
    let content = vec![9; usize::from(length)];
    [&start[..], &length.to_be_bytes(), &content].concat()
}

/// No client needs more than 16 KiB. All that comes counts, however many records it is in.
#[test]
fn a_client_that_sends_too_much_in_a_handshake_does_not_get_to_its_end() {
    let now = Instant::now();
    // Less than the client has to say, so what is left at the end is not enough for that.
    for useless in [message_that_is_none(40 - 13), padding(20).repeat(2)] {
        assert_eq!(useless.len(), 40);
        for (count, ends) in [(380, true), (410, false)] {
            let mut server = server(DtlsConfig::default(), now);
            let mut device = Device::new("192.0.2.1:7", "device", now);
            let flight = raw_public_keys::flight(&mut server, &mut device, now);
            assert!(flight.len() > useless.len());
            for _ in 0..count {
                server.receive(device.address, &useless, now);
            }
            let finished = is_finished_by(&mut server, &device, &flight, now);
            assert_eq!(finished, ends, "{count}");
        }
    }
}

#[test]
fn a_client_may_need_a_second_cookie() {
    let now = Instant::now();
    let mut server = server(DtlsConfig::default(), now);
    let mut device = Device::new("192.0.2.1:7", "device", now);
    let hello = device.take_sent().remove(0);
    // As from a client whose first two were answered with a cookie.
    let mut third = hello.clone();
    third[13 + 5] = 2;
    server.receive(device.address, &third, now);
    let verify = take_sent(&mut server).remove(0).1;
    assert_eq!(message(&verify), (3, 2));
    let cookie: [u8; 32] = verify[verify.len() - 32..].try_into().unwrap();
    let fourth = with_cookie(&hello, 3, &cookie);
    server.receive(device.address, &fourth, now);
    assert_eq!(message(&take_sent(&mut server)[0].1), (2, 3));
}

/// The same ClientHello with this number, and a cookie in the place of the empty one.
fn with_cookie(hello: &[u8], number: u8, cookie: &[u8; 32]) -> Vec<u8> {
    let mut datagram = hello.to_vec();
    datagram[13 + 5] = number;
    // The headers, the version, the random and an empty session ID.
    let at = 13 + 12 + 2 + 32 + 1;
    assert_eq!(datagram[at - 1..=at], [0, 0]);
    datagram[at] = 32;
    datagram.splice(at + 1..at + 1, *cookie);
    for length in [11, 15, 23] {
        let old = u16::from_be_bytes([datagram[length], datagram[length + 1]]);
        datagram[length..length + 2].copy_from_slice(&(old + 32).to_be_bytes());
    }
    datagram
}

/// A decrypt_error that is fatal and not encrypted, after the header of its record (RFC 5246, section
/// 7.2).
const DECRYPT_ERROR: [u8; 2] = [2, 51];

/// The type of a record with an alert (RFC 5246, section 6.2.1).
const ALERT: u8 = 21;

#[test]
fn an_unknown_identity_and_a_wrong_key_look_the_same() {
    let now = Instant::now();
    let attempt = |make: fn(DtlsConfig, Instant) -> Sessions, identity: &str, secret: &[u8]| {
        let mut server = make(DtlsConfig::default(), now);
        let mut device = Device::with("192.0.2.1:7", identity, secret, None, now);
        // What the server sends. How long it waits before it sends the same again is random.
        let mut sent = Vec::new();
        let mut time = now;
        while device.failed.is_none() {
            for datagram in device.take_sent() {
                server.receive(device.address, &datagram, time);
            }
            for (_, datagram) in take_sent(&mut server) {
                sent.push((datagram.len(), datagram[0], datagram[13]));
                device.receive(&datagram, time);
            }
            if device.sent.is_empty() && device.failed.is_none() {
                time = server.poll_timeout().unwrap().min(device.session.timeout);
                server.handle_timeout(time);
                let output = device.session.handle_timeout(time);
                device.take(output);
            }
        }
        assert!(!device.connected);
        assert_eq!(raw_public_keys::alert(&device), Some(DECRYPT_ERROR[1]));
        // Another test has a server that needs time to look for the key.
        assert_eq!(time, now + SERVER_HANDSHAKE_TIMEOUT);
        // The server forgets it too, and says no more.
        assert_eq!(server.poll_timeout(), None);
        assert!(take_sent(&mut server).is_empty());
        sent.dedup();
        sent
    };
    for make in [server, server_of_both] {
        assert_eq!(
            attempt(make, "stranger", &KEY),
            attempt(make, "somebody", &[8; 16])
        );
    }
}

/// The time is taken as `DtlsServer` does, before a datagram is dealt with and again after it. The key
/// is wrong, and to find the one of a known identity takes time.
#[test]
fn the_time_of_the_refusal_does_not_show_how_long_the_key_was_looked_for() {
    let start = Instant::now();
    let refused_after = |identity: &str, lookup: Duration, is_apart: bool| {
        let clock = Arc::new(Mutex::new(start));
        let now = || *clock.lock().unwrap();
        let of_server = clock.clone();
        let keys = move |identity: &[u8]| {
            (identity == b"device").then(|| {
                *of_server.lock().unwrap() += lookup;
                key(&KEY)
            })
        };
        let credentials = DtlsCredentials::new().with_pre_shared_keys(keys);
        let mut server = Sessions::new(DtlsConfig::default(), credentials, start);
        let mut device = Device::with("192.0.2.1:7", identity, &[8; 16], None, start);
        let flight = raw_public_keys::flight(&mut server, &mut device, start);
        let (plain, finished) = split_finished(&flight);
        let datagrams = if is_apart {
            vec![plain, finished]
        } else {
            vec![&flight[..]]
        };
        for datagram in datagrams {
            let received = now();
            server.receive(device.address, datagram, received);
            server.handle_timeout(now());
        }
        loop {
            // Until then it repeats what it has said, as the client may not have got that.
            let sent = take_sent(&mut server);
            if let Some((_, alert)) = sent.iter().find(|(_, datagram)| datagram[0] == ALERT) {
                assert_eq!(alert[13..], DECRYPT_ERROR);
                assert_eq!(sent.len(), 1);
                return now() - start;
            }
            let time = server.poll_timeout().unwrap().max(now());
            *clock.lock().unwrap() = time;
            server.handle_timeout(time);
        }
    };
    let end = SERVER_HANDSHAKE_TIMEOUT;
    for is_apart in [false, true] {
        assert_eq!(refused_after("stranger", Duration::ZERO, is_apart), end);
        for lookup in [0, 30, 3000].map(Duration::from_millis) {
            assert_eq!(refused_after("device", lookup, is_apart), end);
        }
    }
}

/// What a device sends last in its handshake, before its Finished and that by itself. It is the last
/// record, and the only one that is encrypted.
fn split_finished(flight: &[u8]) -> (&[u8], &[u8]) {
    let plain = records(flight).take_while(|record| record.epoch == 0);
    flight.split_at(plain.map(|record| 13 + record.fragment.len()).sum())
}

#[test]
fn a_forged_finished_gets_no_answer_and_the_right_one_still_counts() {
    let now = Instant::now();
    let mut server = server(DtlsConfig::default(), now);
    let mut device = Device::new("192.0.2.1:7", "device", now);
    let flight = raw_public_keys::flight(&mut server, &mut device, now);
    let (plain, finished) = split_finished(&flight);
    server.receive(device.address, plain, now);
    let mut forged = finished.to_vec();
    *forged.last_mut().unwrap() ^= 1;
    for _ in 0..3 {
        server.receive(device.address, &forged, now);
        // RFC 6347, section 4.1.2.7.
        assert!(take_sent(&mut server).is_empty());
    }
    server.receive(device.address, finished, now);
    connect(&mut server, &mut device, now);
}

/// What a session before it sends late is no wrong Finished.
#[test]
fn a_client_that_starts_again_is_not_refused_for_what_it_sent_before() {
    let now = Instant::now();
    let mut server = server(DtlsConfig::default(), now);
    let mut before = Device::new("192.0.2.1:7", "device", now);
    connect(&mut server, &mut before, now);
    let mut device = Device::new("192.0.2.1:7", "device", now);
    let flight = raw_public_keys::flight(&mut server, &mut device, now);
    server.receive(device.address, split_finished(&flight).0, now);
    before.send(b"late", now);
    for datagram in before.take_sent() {
        server.receive(device.address, &datagram, now);
    }
    take_sent(&mut server);
    server.handle_timeout(now + Duration::from_millis(100));
    assert!(take_sent(&mut server).is_empty());
}

/// The same ClientHello from a client whose version is this one, in the hello and in its record.
fn of_version(hello: &[u8], version: [u8; 2]) -> Vec<u8> {
    let mut hello = hello.to_vec();
    for at in [1, 13 + 12] {
        hello[at..at + 2].copy_from_slice(&version);
    }
    hello
}

/// The same ClientHello with these in the extension of a client that may have DTLS 1.3.
fn with_versions(hello: &[u8], versions: &[[u8; 2]]) -> Vec<u8> {
    let versions = versions.concat();
    let length = u8::try_from(versions.len()).unwrap();
    let extension = [&[0, 43, 0, length + 1, length][..], &versions].concat();
    // The extensions are at the end, and their length is before them.
    let old: usize = extensions(hello).values().map(|data| 4 + data.len()).sum();
    let mut longer = hello.to_vec();
    longer.extend(&extension);
    for place in [11, 15, 23, hello.len() - old - 2] {
        let before = u16::from_be_bytes([hello[place], hello[place + 1]]);
        let after = before + u16::try_from(extension.len()).unwrap();
        longer[place..place + 2].copy_from_slice(&after.to_be_bytes());
    }
    longer
}

const DTLS_1_0: [u8; 2] = [254, 255];
const DTLS_1_2: [u8; 2] = [254, 253];
const DTLS_1_3: [u8; 2] = [254, 252];

#[test]
fn a_client_without_dtls_1_2_is_told_the_version_and_nothing_is_kept() {
    let now = Instant::now();
    let mut device = Device::new("192.0.2.1:7", "device", now);
    let hello = device.take_sent().remove(0);
    let mut server = server(DtlsConfig::default(), now);
    server.receive(device.address, &hello, now);
    device.receive(&take_sent(&mut server)[0].1, now);
    let with_cookie = device.take_sent().remove(0);
    let answer = |version: [u8; 2], hello: &[u8]| {
        let [major, minor] = version;
        let mut alert = vec![21, major, minor, 0, 0];
        // The number of the record that it answers.
        alert.extend(&hello[5..11]);
        alert.extend([0, 2, 2, 70]);
        alert
    };
    // A device that lets its bootstrap server connect is a server too.
    let device_server = Sessions::of_device(4, Duration::from_secs(300), now);
    for mut server in [server, device_server] {
        for hello in [&hello, &with_cookie] {
            for (old, version) in [
                (of_version(hello, DTLS_1_0), DTLS_1_0),
                (with_versions(hello, &[DTLS_1_3]), DTLS_1_2),
                (with_versions(hello, &[]), DTLS_1_2),
            ] {
                assert!(server.receive(device.address, &old, now).is_none());
                let sent = take_sent(&mut server);
                assert_eq!(sent, [(device.address, answer(version, &old))]);
                // It is no use to flood another address with.
                assert!(sent[0].1.len() < old.len() / 2);
                assert_eq!(server.poll_timeout(), None);
                assert!(server.is_empty());
            }
        }
        // One that has 1.2 among others goes on.
        let several = with_versions(&hello, &[DTLS_1_3, DTLS_1_2]);
        server.receive(device.address, &several, now);
        assert_eq!(message(&take_sent(&mut server)[0].1), (3, 0));
    }
}

/// Where the cipher suites are in a ClientHello: after the headers, the version, the random, an empty
/// session ID and the cookie.
fn suites_at(hello: &[u8]) -> usize {
    let cookie = 13 + 12 + 2 + 32 + 1;
    assert_eq!(hello[cookie - 1], 0);
    cookie + 1 + usize::from(hello[cookie])
}

/// The cipher suites that this ClientHello offers.
fn offered(hello: &[u8]) -> Vec<u16> {
    let at = suites_at(hello);
    let length = usize::from(u16::from_be_bytes([hello[at], hello[at + 1]]));
    let suites = hello[at + 2..][..length].chunks(2);
    suites
        .map(|suite| u16::from_be_bytes(suite.try_into().unwrap()))
        .collect()
}

/// Puts these in the place of the cipher suites that it offers.
fn offering(hello: &[u8], suites: &[u16]) -> Vec<u8> {
    let at = suites_at(hello);
    let old = 2 * offered(hello).len();
    let new: Vec<u8> = suites
        .iter()
        .flat_map(|suite| suite.to_be_bytes())
        .collect();
    let mut hello = hello.to_vec();
    hello.splice(at + 2..at + 2 + old, new.iter().copied());
    for length in [11, 15, 23, at] {
        let before = usize::from(u16::from_be_bytes([hello[length], hello[length + 1]]));
        let after = u16::try_from(before - old + new.len()).unwrap();
        hello[length..length + 2].copy_from_slice(&after.to_be_bytes());
    }
    hello
}

/// RFC 5246, section 7.4.1.3.
#[test]
fn a_client_without_a_cipher_suite_of_ours_is_told_so_and_nothing_is_kept() {
    let now = Instant::now();
    // One that nobody has, and one that goes with another kind of credentials.
    for suite in [0x00ff, 0xc0ae] {
        let mut server = server(DtlsConfig::default(), now);
        let mut device = Device::new("192.0.2.1:7", "device", now);
        let first = offering(&device.take_sent()[0], &[suite]);
        server.receive(device.address, &first, now);
        // It gets a cookie first, or anyone could have the alert sent to it.
        let request = take_sent(&mut server).remove(0).1;
        assert_eq!(message(&request), (3, 0));
        device.receive(&request, now);
        let with_cookie = offering(&device.take_sent()[0], &[suite]);
        server.receive(device.address, &with_cookie, now);
        let sent = take_sent(&mut server);
        assert_eq!(sent.len(), 1);
        assert_eq!((sent[0].1[0], &sent[0].1[13..]), (21, &[2, 40][..]));
        assert_eq!(server.poll_timeout(), None);
        assert!(server.is_empty());
    }
}

#[test]
fn a_client_that_offers_a_higher_version_gets_dtls_1_2() {
    let now = Instant::now();
    let mut server = server(DtlsConfig::default(), now);
    let mut device = Device::new("192.0.2.1:7", "device", now);
    let hello = of_version(&device.take_sent()[0], DTLS_1_3);
    server.receive(device.address, &hello, now);
    let sent = take_sent(&mut server);
    assert_eq!(message(&sent[0].1), (3, 0));
    device.receive(&sent[0].1, now);
    let hello = of_version(&device.take_sent()[0], DTLS_1_3);
    server.receive(device.address, &hello, now);
    let answer = &take_sent(&mut server)[0].1;
    assert_eq!(message(answer), (2, 1));
    // The version is the first that a ServerHello has.
    assert_eq!(answer[25..27], DTLS_1_2);
}

#[test]
fn nobody_can_have_the_server_end_a_handshake_with_the_alert_about_the_version() {
    let now = Instant::now();
    let mut server = server(DtlsConfig::default(), now);
    let mut device = Device::new("192.0.2.1:7", "device", now);
    let forged = of_version(&device.sent[0], DTLS_1_0);
    let flight = raw_public_keys::flight(&mut server, &mut device, now);
    server.receive(device.address, &forged, now);
    assert!(take_sent(&mut server).is_empty());
    server.receive(device.address, &flight, now);
    // The server is done. The device is not, as it has not got the last message.
    let last = take_sent(&mut server);
    server.receive(device.address, &forged, now);
    assert!(take_sent(&mut server).is_empty());
    for (_, datagram) in last {
        device.receive(&datagram, now);
    }
    let peer = connect(&mut server, &mut device, now);
    // In a session what is not encrypted ends nothing.
    server.receive(device.address, &forged, now);
    exchange(&mut server, &mut device, now);
    assert!(device.failed.is_none());
    assert!(works(&mut server, &mut device, &peer, now));

    let other = address("192.0.2.2:7");
    let called = DtlsDevice::with_pre_shared_key(other.address(), "other");
    server.call(other, &called, now).unwrap();
    take_sent(&mut server);
    server.receive(other, &forged, now);
    assert!(take_sent(&mut server).is_empty());
}

/// Loses, repeats and swaps datagrams, in the same way for the same seed.
struct Trouble(u32);

impl Trouble {
    fn next(&mut self, below: u32) -> u32 {
        self.0 = self.0.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        (self.0 >> 16) % below
    }

    fn pass<T: Clone>(&mut self, datagrams: Vec<T>) -> Vec<T> {
        let mut passed = Vec::new();
        for datagram in datagrams {
            match self.next(8) {
                0 | 1 => {}
                2 => passed.extend([datagram.clone(), datagram]),
                3 => passed.insert(0, datagram),
                _ => passed.push(datagram),
            }
        }
        passed
    }
}

/// The pauses before a message is sent again are random, so there are many handshakes.
#[test]
fn a_handshake_that_is_not_answered_ends_after_its_time_and_not_before() {
    let start = Instant::now();
    let end = start + HANDSHAKE_TIMEOUT;
    for _ in 0..100 {
        let mut device = Device::new("192.0.2.1:7", "device", start);
        // Its second hello has the cookie, and is answered with what gets lost.
        let mut server = server(DtlsConfig::default(), start);
        for is_lost in [false, true] {
            for datagram in device.take_sent() {
                server.receive(device.address, &datagram, start);
            }
            for (_, datagram) in take_sent(&mut server) {
                if !is_lost {
                    device.receive(&datagram, start);
                }
            }
        }
        assert!(server.poll_timeout().is_some());
        let mut now = start;
        while let Some(next) = server.poll_timeout() {
            assert!(next > now, "a time that has passed");
            now = next;
            server.handle_timeout(now);
        }
        assert_eq!(now, start + SERVER_HANDSHAKE_TIMEOUT);

        now = start;
        while device.failed.is_none() {
            assert!(device.session.timeout > now, "a time that has passed");
            now = device.session.timeout;
            let output = device.session.handle_timeout(now);
            device.take(output);
        }
        assert_eq!(now, end);
        let failed = device.failed.take().map(io_error);
        assert_eq!(failed.unwrap().kind(), std::io::ErrorKind::TimedOut);
    }
}

#[test]
fn a_handshake_survives_a_bad_network() {
    // A quarter of all datagrams is lost.
    for setup in [configuration("device", &KEY, None), raw(&DEVICE)] {
        let server = server_of_both(DtlsConfig::default(), Instant::now());
        let connected = connected_over_a_bad_network(server, &setup);
        assert!(connected > RUNS * 9 / 10, "{connected}");
    }
}

const RUNS: u32 = 200;

/// How many of the handshakes with this get to their end.
fn connected_over_a_bad_network(mut server: Sessions, setup: &Setup) -> u32 {
    let mut now = Instant::now();
    let mut connected = 0;
    for seed in 0..RUNS {
        let mut trouble = Trouble(seed);
        let start = now;
        let mut device = Device::start(&format!("192.0.2.1:{}", 1000 + seed), setup, now);
        let mut got = Vec::new();
        let mut numbers = 0u8..20;
        // One that is done at the last moment has the time to send its numbers.
        let end = start + HANDSHAKE_TIMEOUT + Duration::from_secs(3);
        while device.failed.is_none() && now < end {
            if device.connected
                && let Some(number) = numbers.next()
            {
                device.send(&[number], now);
            }
            for datagram in trouble.pass(device.take_sent()) {
                server.receive(device.address, &datagram, now);
            }
            for (_, datagram) in trouble.pass(take_sent(&mut server)) {
                device.receive(&datagram, now);
            }
            got.extend(std::iter::from_fn(|| server.poll_received()).map(|(_, data)| data[0]));
            now += Duration::from_millis(100);
            server.handle_timeout(now);
            if device.failed.is_none() && device.session.timeout <= now {
                let output = device.session.handle_timeout(now);
                device.take(output);
            }
        }
        if device.connected {
            connected += 1;
            // Some are lost, but none is there twice.
            let received = got.len();
            got.sort_unstable();
            got.dedup();
            assert_eq!(got.len(), received, "seed {seed}");
            assert!(received > 5, "seed {seed}: {received}");
        }
    }
    connected
}

#[test]
fn a_client_that_misses_the_end_of_the_handshake_gets_it_again() {
    let now = Instant::now();
    let mut server = server(DtlsConfig::default(), now);
    let mut device = Device::new("192.0.2.1:7", "device", now);
    // Two flights each, then the server's last is lost.
    for _ in 0..2 {
        for datagram in device.take_sent() {
            server.receive(device.address, &datagram, now);
        }
        for (_, datagram) in take_sent(&mut server) {
            device.receive(&datagram, now);
        }
    }
    for datagram in device.take_sent() {
        server.receive(device.address, &datagram, now);
    }
    assert!(!take_sent(&mut server).is_empty());
    assert!(!device.connected);
    let later = device.session.timeout;
    let output = device.session.handle_timeout(later);
    device.take(output);
    connect(&mut server, &mut device, later);
}

/// The record of an alert that is not encrypted, with something behind it.
fn plain_alert(alert: [u8; 2], more: usize) -> Vec<u8> {
    let length = u16::try_from(2 + more).unwrap().to_be_bytes();
    let start = [21, 254, 253, 0, 0, 0, 0, 0, 0, 0, 9];
    [&start[..], &length, &alert, &vec![0; more]].concat()
}

/// Many datagrams with forged alerts: with one, with several, and large ones.
fn many_forged_alerts() -> impl Iterator<Item = Vec<u8>> {
    let kinds = [
        plain_alert([2, 40], 0),
        plain_alert([1, 0], 0),
        plain_alert([2, 40], 0).repeat(3),
        plain_alert([2, 40], 0).repeat(8),
        plain_alert([2, 40], 2000),
    ];
    kinds
        .into_iter()
        .flat_map(|kind| std::iter::repeat_n(kind, 2000))
}

#[test]
fn nobody_can_stop_a_handshake_of_a_client_with_a_forged_alert() {
    let now = Instant::now();
    let mut server = server(DtlsConfig::default(), now);
    let mut device = Device::new("192.0.2.1:7", "device", now);
    while !device.connected {
        for datagram in device.take_sent() {
            for alerts in many_forged_alerts() {
                server.receive(device.address, &alerts, now);
            }
            server.receive(device.address, &datagram, now);
        }
        let answers = take_sent(&mut server);
        assert!(!answers.is_empty());
        for (_, datagram) in answers {
            device.receive(&datagram, now);
        }
    }
    device.send(b"up", now);
    exchange(&mut server, &mut device, now);
    let received = server.poll_received().map(|(_, data)| data);
    assert_eq!(received.as_deref(), Some(&b"up"[..]));
}

#[test]
fn nobody_else_can_end_a_session() {
    let now = Instant::now();
    let mut server = server(DtlsConfig::default(), now);
    let mut device = Device::new("192.0.2.1:7", "device", now);
    let peer = connect(&mut server, &mut device, now);

    // Somebody who sends from the client's address, and does not get what is sent there.
    let mut forged: Vec<Vec<u8>> = vec![
        vec![],
        vec![0xFF; 40],
        // Alerts: that it is over, and that something is wrong.
        vec![21, 254, 253, 0, 0, 0, 0, 0, 0, 0, 9, 0, 2, 1, 0],
        vec![21, 254, 253, 0, 0, 0, 0, 0, 0, 0, 9, 0, 2, 2, 40],
        vec![20, 254, 253, 0, 0, 0, 0, 0, 0, 0, 9, 0, 1, 1],
    ];
    for content_type in 20..=24 {
        let mut record = vec![content_type, 254, 253, 0, 1, 0, 0, 0, 0, 1, 0, 0, 40];
        record.extend([0x5A; 40]);
        forged.push(record);
    }
    forged.extend(Device::new("192.0.2.1:7", "device", now).take_sent());
    // The other messages of a handshake, from elsewhere.
    let mut other_server = self::server(DtlsConfig::default(), now);
    let mut other = Device::new("192.0.2.1:7", "device", now);
    for _ in 0..4 {
        for datagram in other.take_sent() {
            other_server.receive(other.address, &datagram, now);
            forged.push(datagram);
        }
        for (_, datagram) in take_sent(&mut other_server) {
            other.receive(&datagram, now);
            forged.push(datagram);
        }
    }
    for datagram in &forged {
        server.receive(peer.address, datagram, now);
        take_sent(&mut server);
        assert_eq!(server.poll_received(), None);
    }
    assert!(works(&mut server, &mut device, &peer, now));
}

#[test]
fn a_session_goes_on_until_the_next_one_is_there() {
    let now = Instant::now();
    let mut server = server(DtlsConfig::default(), now);
    let mut device = Device::new("192.0.2.1:7", "device", now);
    let peer = connect(&mut server, &mut device, now);

    // From the same address, by one that can do all but prove that it has the key.
    let mut thief = Device::with("192.0.2.1:7", "device", &[8; 16], None, now);
    exchange(&mut server, &mut thief, now);
    assert!(!thief.connected);
    assert!(works(&mut server, &mut device, &peer, now));

    let mut again = Device::new("192.0.2.1:7", "device", now);
    let next = connect(&mut server, &mut again, now);
    assert_ne!(peer, next);
    assert!(works(&mut server, &mut again, &next, now));
    // Nothing goes to or comes from the old one.
    let error = server.send(&peer, b"late", now).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::NotConnected);
    device.send(b"late", now);
    exchange(&mut server, &mut device, now);
    assert_eq!(server.poll_received(), None);
}

#[test]
fn a_client_that_moves_has_one_session() {
    let now = Instant::now();
    let mut server = server(DtlsConfig::default(), now);
    let mut device = Device::new("192.0.2.1:7", "device", now);
    let before = connect(&mut server, &mut device, now);
    let mut other = Device::new("192.0.2.1:8", "other", now);
    let neighbour = connect(&mut server, &mut other, now);
    let mut moved = Device::new("198.51.100.1:7", "device", now);
    let mut told = Vec::new();
    while !moved.connected {
        for datagram in moved.take_sent() {
            server.receive(moved.address, &datagram, now);
        }
        for (to, datagram) in take_sent(&mut server) {
            told.push(to);
            moved.receive(&datagram, now);
        }
    }
    // It is not there any more, so nobody is told at its address.
    assert!(told.iter().all(|to| *to == moved.address));
    let after = connect(&mut server, &mut moved, now);
    assert!(server.send(&before, b"late", now).is_err());
    assert!(works(&mut server, &mut moved, &after, now));
    // The one it had before leads to the one it has.
    assert_eq!(server.current(&before), Some(after));
    assert!(works(&mut server, &mut other, &neighbour, now));
}

#[test]
fn a_late_repetition_of_the_handshake_does_nothing() {
    let now = Instant::now();
    let mut server = server(DtlsConfig::default(), now);
    let mut device = Device::new("192.0.2.1:7", "device", now);
    let mut sent = Vec::new();
    while !device.connected {
        for datagram in device.take_sent() {
            server.receive(device.address, &datagram, now);
            sent.push(datagram);
        }
        for (_, datagram) in take_sent(&mut server) {
            device.receive(&datagram, now);
        }
    }
    let peer = connect(&mut server, &mut device, now);
    let timeout = server.poll_timeout();
    for datagram in &sent[1..] {
        server.receive(device.address, datagram, now);
        assert!(take_sent(&mut server).is_empty());
    }
    assert_eq!(server.poll_timeout(), timeout);
    assert!(works(&mut server, &mut device, &peer, now));
}

#[test]
fn handshakes_and_sessions_have_limits() {
    let now = Instant::now();
    let limits = DtlsConfig {
        max_handshakes: 2,
        max_sessions: 2,
        ..DtlsConfig::default()
    };
    let mut server = server(limits, now);
    // Each stops when the server has answered its cookie.
    let mut devices: Vec<Device> = (1..=3)
        .map(|n| {
            let mut device = Device::new(&format!("192.0.2.{n}:7"), &format!("{n}"), now);
            for _ in 0..2 {
                for datagram in device.take_sent() {
                    server.receive(device.address, &datagram, now);
                }
                for (_, datagram) in take_sent(&mut server) {
                    device.receive(&datagram, now);
                }
            }
            device
        })
        .collect();
    let mut connected = Vec::new();
    for device in &mut devices {
        exchange(&mut server, device, now);
        connected.push(device.connected);
    }
    // The oldest had to make room.
    assert_eq!(connected, [false, true, true]);

    // One more is told that there is no room.
    let mut late = Device::new("192.0.2.4:7", "4", now);
    exchange(&mut server, &mut late, now);
    assert!(late.connected && late.closed);
    // One that has a session can have a new one.
    let mut again = Device::new("192.0.2.5:7", "3", now);
    let peer = connect(&mut server, &mut again, now);
    assert!(works(&mut server, &mut again, &peer, now));
    assert!(!again.closed);
}

#[test]
fn one_host_cannot_keep_the_others_from_connecting() {
    let now = Instant::now();
    let limits = DtlsConfig {
        max_handshakes: 4,
        ..DtlsConfig::default()
    };
    // With IPv6 a host has all the addresses of its network.
    for (victim, attacker) in [
        ("192.0.2.1:7", "192.0.2.2:"),
        ("[2001:db8:0:1::1]:7", "[2001:db8:0:2::1]:"),
        ("[2001:db8:0:1::1]:7", "[2001:db8:0:2::x]:7"),
    ] {
        let mut server = server(limits.clone(), now);
        let mut start = |from: &str| {
            let mut device = Device::new(from, "device", now);
            for _ in 0..2 {
                for datagram in device.take_sent() {
                    server.receive(device.address, &datagram, now);
                }
                for (_, datagram) in take_sent(&mut server) {
                    device.receive(&datagram, now);
                }
            }
            device
        };
        let mut device = start(victim);
        for n in 1..=9 {
            let from = match attacker.split_once('x') {
                Some((before, after)) => format!("{before}{n}{after}"),
                None => format!("{attacker}{n}"),
            };
            start(&from);
        }
        exchange(&mut server, &mut device, now);
        assert!(device.connected, "{attacker}");
    }
}

#[test]
fn the_key_exchange_can_come_in_fragments() {
    for reversed in [false, true] {
        let mut now = Instant::now();
        let mut server = server(DtlsConfig::default(), now);
        let mut device = Device::new("192.0.2.1:7", "device", now);
        let mut fragmented = false;
        while !device.connected {
            let mut sent = Vec::new();
            for datagram in device.take_sent() {
                // A ClientKeyExchange.
                if message(&datagram).0 != 16 {
                    sent.push(datagram);
                    continue;
                }
                fragmented = true;
                let first = records(&datagram).next().unwrap().fragment;
                sent.extend(in_fragments(first, 5));
                sent.push(datagram[13 + first.len()..].to_vec());
            }
            if reversed {
                sent.reverse();
            }
            for datagram in &sent {
                server.receive(device.address, datagram, now);
            }
            for (_, datagram) in take_sent(&mut server) {
                device.receive(&datagram, now);
            }
            if device.sent.is_empty() && !device.connected {
                now = device.session.timeout;
                let output = device.session.handle_timeout(now);
                device.take(output);
            }
        }
        assert!(fragmented);
        let peer = connect(&mut server, &mut device, now);
        assert!(works(&mut server, &mut device, &peer, now));
    }
}

/// A handshake message as datagrams that each have a part of it.
fn in_fragments(message: &[u8], count: usize) -> Vec<Vec<u8>> {
    let (header, body) = message.split_at(12);
    let size = body.len().div_ceil(count);
    let fragments = body.chunks(size).enumerate().map(|(n, part)| {
        let number = |n: usize| u32::try_from(n).unwrap().to_be_bytes();
        let (offset, length) = (number(n * size), number(part.len()));
        let sequence = [0, 0, 0, 0, 1, u8::try_from(n).unwrap()];
        [
            &[HANDSHAKE, 0xFE, 0xFD, 0, 0][..],
            &sequence,
            &number(12 + part.len())[2..],
            &header[..6],
            &offset[1..],
            &length[1..],
            part,
        ]
        .concat()
    });
    let fragments: Vec<_> = fragments.collect();
    assert_eq!(fragments.len(), count);
    fragments
}

#[test]
fn a_session_takes_what_is_not_encrypted_only_before_the_first_data() {
    let now = Instant::now();
    let mut server = server(DtlsConfig::default(), now);
    let mut device = Device::new("192.0.2.1:7", "device", now);
    exchange(&mut server, &mut device, now);
    assert!(device.connected);
    let plain = [20, 254, 253, 0, 0, 0, 0, 0, 0, 0, 9, 0, 1, 1];
    let mut taken = |size: usize, plain: &[u8]| {
        device.send(&vec![1; size], now);
        let datagram = [&device.take_sent().concat(), plain].concat();
        server.receive(device.address, &datagram, now);
        server.poll_received().is_some()
    };
    // What is large has to wait until then.
    assert!(!taken(2048, &[]));
    assert!(taken(100, &plain));
    // It is not only the first record that counts.
    assert!(!taken(100, &plain));
    assert!(taken(100, &[]));
    assert!(taken(MAX_PLAINTEXT, &[]));
}

#[test]
fn a_client_that_restarts_connects_again_from_the_same_address() {
    // Its last flight in one datagram, and in one for each record: then the server has to find out
    // whether what is encrypted is of the session or of the handshake.
    for split in [false, true] {
        let now = Instant::now();
        let mut server = server(DtlsConfig::default(), now);
        let mut device = Device::new("192.0.2.1:7", "device", now);
        let before = connect(&mut server, &mut device, now);
        let mut device = Device::new("192.0.2.1:7", "device", now);
        while !device.connected {
            let sent = device.take_sent();
            assert!(!sent.is_empty());
            for datagram in sent {
                let mut rest = &datagram[..];
                while let Some(first) = records(rest).next() {
                    let length = if split {
                        13 + first.fragment.len()
                    } else {
                        rest.len()
                    };
                    server.receive(device.address, &rest[..length], now);
                    rest = &rest[length..];
                }
            }
            for (_, datagram) in take_sent(&mut server) {
                device.receive(&datagram, now);
            }
        }
        let after = connect(&mut server, &mut device, now);
        assert_ne!(before, after);
        assert!(works(&mut server, &mut device, &after, now));
    }
}

/// The extensions of a ClientHello without a session ID, by their numbers.
fn extensions(hello: &[u8]) -> BTreeMap<usize, Vec<u8>> {
    // The headers, the version, the random and an empty session ID.
    let mut rest = &hello[13 + 12 + 2 + 32 + 1..];
    let mut take = |length: usize| rest.split_off(..length).unwrap();
    let number = |bytes: &[u8]| usize::from(u16::from_be_bytes(bytes.try_into().unwrap()));
    let cookie = take(1)[0];
    take(cookie.into());
    let suites = number(take(2));
    take(suites);
    let compression = take(1)[0];
    take(compression.into());
    let mut left = number(take(2));
    let mut extensions = BTreeMap::new();
    while left > 0 {
        let extension = number(take(2));
        let length = number(take(2));
        extensions.insert(extension, take(length).to_vec());
        left -= 4 + length;
    }
    extensions
}

#[test]
fn a_client_asks_for_no_srtp() {
    let hello = Device::new("192.0.2.1:7", "device", Instant::now()).take_sent();
    let extensions = extensions(&hello[0]);
    // The Extended Master Secret is there (RFC 7627), and use_srtp is not (RFC 5764).
    assert!(extensions.contains_key(&23) && !extensions.contains_key(&14));
}

/// The numbers of extensions: Supported Groups (RFC 8422, section 5.1.1), Extended Master Secret
/// (RFC 7627, section 5.1), and Renegotiation Information (RFC 5746, section 3.2).
const SUPPORTED_GROUPS: usize = 10;
const EXTENDED_MASTER_SECRET: usize = 23;
const RENEGOTIATION_INFO: usize = 0xFF01;

/// The same datagram, which begins with a ClientHello or a ServerHello, without this extension in it.
fn without_extension(hello: &[u8], extension: usize) -> Vec<u8> {
    let number = |at: usize| usize::from(u16::from_be_bytes([hello[at], hello[at + 1]]));
    // The headers, the version and the random, and then the session ID.
    let mut at = 13 + 12 + 2 + 32;
    at += 1 + usize::from(hello[at]);
    match message(hello).0 {
        // The cookie, the cipher suites and the compression methods.
        1 => {
            at += 1 + usize::from(hello[at]);
            at += 2 + number(at);
            at += 1 + usize::from(hello[at]);
        }
        // One cipher suite and one compression method.
        2 => at += 3,
        other => panic!("{other} is no hello"),
    }
    let extensions = at;
    at += 2;
    while number(at) != extension {
        at += 4 + number(at + 2);
    }
    let length = 4 + number(at + 2);
    let mut without = hello.to_vec();
    without.drain(at..at + length);
    for place in [11, 15, 23, extensions] {
        let shorter = u16::try_from(number(place) - length).unwrap();
        without[place..place + 2].copy_from_slice(&shorter.to_be_bytes());
    }
    without
}

#[test]
fn a_client_that_does_not_say_its_curves_gets_the_one_that_all_have() {
    let (p256, p384) = (NamedGroup::Secp256r1, NamedGroup::Secp384r1);
    let x25519 = NamedGroup::X25519;

    let now = Instant::now();
    let suite = Dtls12CipherSuite::ECDHE_PSK_CHACHA20_POLY1305_SHA256;
    // The curve in the ServerKeyExchange (RFC 8422, section 5.4).
    let curve = |groups: Option<&[NamedGroup]>| {
        let mut server = server(DtlsConfig::default(), now);
        let config = configure(HandshakeParams::DEFAULT, HANDSHAKE_TIMEOUT)
            .with_psk_client(b"device".to_vec(), Arc::new(Only(key(&KEY))))
            .dtls12_cipher_suites(&[suite])
            .kx_groups(groups.unwrap_or(&[x25519, p256, p384]));
        let mut device = Device::start("192.0.2.1:7", &Setup::new(config, None), now);
        let mut answer = Vec::new();
        for _ in 0..2 {
            for hello in device.take_sent() {
                let hello = match groups {
                    Some(_) => hello,
                    None => without_extension(&hello, SUPPORTED_GROUPS),
                };
                server.receive(device.address, &hello, now);
            }
            answer = take_sent(&mut server);
            for (_, datagram) in &answer {
                device.receive(datagram, now);
            }
        }
        if groups.is_some() {
            exchange(&mut server, &mut device, now);
            assert!(device.connected);
        }
        let messages = answer.iter().flat_map(|(_, datagram)| records(datagram));
        let mut messages = messages.map(|record| record.fragment.to_vec());
        let exchange = messages.find(|message| message[0] == 12).unwrap();
        // After its header, and a hint for the identity.
        let hint = usize::from(u16::from_be_bytes([exchange[12], exchange[13]]));
        let params = &exchange[14 + hint..];
        assert_eq!(params[0], 3);
        u16::from_be_bytes([params[1], params[2]])
    };
    assert_eq!(curve(None), p256.as_u16());
    // One that says them gets one of its own.
    for group in [x25519, p256, p384] {
        assert_eq!(curve(Some(&[group])), group.as_u16());
    }
    assert_eq!(curve(Some(&[p384, x25519])), x25519.as_u16());
    assert_eq!(curve(Some(&[x25519, p256])), p256.as_u16());
}

/// LwM2M Transport 1.1, section 5.2.3.
#[test]
fn a_client_offers_secp256r1_and_no_small_curve() {
    let hello = Device::new("192.0.2.1:7", "device", Instant::now()).take_sent();
    // The length of the list, and two bytes for each (RFC 8422, section 5.1.1).
    let groups: Vec<_> = extensions(&hello[0])[&SUPPORTED_GROUPS][2..]
        .chunks(2)
        .map(|group| u16::from_be_bytes(group.try_into().unwrap()))
        .collect();
    assert!(groups.contains(&23), "{groups:?}");
    // secp256r1, secp384r1, secp521r1, x25519 and x448. All others are smaller, or not known here.
    let large = |group| matches!(group, 23..=25 | 29 | 30);
    assert!(groups.iter().copied().all(large), "{groups:?}");
}

/// LwM2M Transport 1.1, section 5.2.3.
#[test]
fn a_server_takes_no_client_that_has_only_small_curves() {
    let now = Instant::now();
    let suite = Dtls12CipherSuite::ECDHE_PSK_CHACHA20_POLY1305_SHA256;
    for is_small in [false, true] {
        let mut server = server(DtlsConfig::default(), now);
        let mut device = Device::with("192.0.2.1:7", "device", &KEY, Some(suite), now);
        let mut hello = device.take_sent().remove(0);
        if is_small {
            // Its number, two lengths, and two bytes for each.
            let groups = extensions(&hello).remove(&SUPPORTED_GROUPS).unwrap();
            let there = [&[0, 10, 0, groups.len() as u8], &groups[..]].concat();
            let mut places = hello.windows(there.len());
            let at = places.position(|bytes| bytes == there).unwrap() + 6;
            // From secp224r1 (21) down.
            let places = hello[at..at + groups.len() - 2].chunks_mut(2);
            for (group, number) in places.zip((15..=21).rev()) {
                group.copy_from_slice(&[0, number]);
            }
        }
        server.receive(device.address, &hello, now);
        let verify = take_sent(&mut server).remove(0).1;
        let cookie: [u8; 32] = verify[verify.len() - 32..].try_into().unwrap();
        let second = with_cookie(&hello, 1, &cookie);
        server.receive(device.address, &second, now);
        // A ServerHello (2) says that there is something in common.
        let sent = take_sent(&mut server);
        let mut sent = sent.iter().filter(|(_, datagram)| datagram[0] == HANDSHAKE);
        assert_eq!(
            sent.any(|(_, datagram)| message(datagram).0 == 2),
            !is_small
        );
    }
}

#[test]
fn an_empty_identity_is_not_looked_up() {
    let now = Instant::now();
    let keys = |identity: &[u8]| {
        assert!(!identity.is_empty());
        Some(key(&KEY))
    };
    let credentials = DtlsCredentials::new().with_pre_shared_keys(keys);
    let mut server = Sessions::new(DtlsConfig::default(), credentials, now);
    let mut device = Device::new("192.0.2.1:7", "", now);
    exchange(&mut server, &mut device, now);
    assert!(!device.connected);
}

#[test]
fn a_session_with_nothing_from_the_client_ends() {
    let now = Instant::now();
    let limits = DtlsConfig {
        idle_timeout: Duration::from_secs(100),
        max_kept_sessions: 0,
        ..DtlsConfig::default()
    };
    let mut server = server(limits, now);
    let mut device = Device::new("192.0.2.1:7", "device", now);
    let peer = connect(&mut server, &mut device, now);
    let later = now + Duration::from_secs(99);
    server.handle_timeout(later);
    assert!(works(&mut server, &mut device, &peer, later));
    // What the server sends does not count.
    let end = later + Duration::from_secs(100);
    server
        .send(&peer, b"anybody there?", end - Duration::from_secs(1))
        .unwrap();
    assert_eq!(server.poll_timeout(), Some(end));
    server.handle_timeout(end);
    assert_eq!(server.poll_timeout(), None);
    exchange(&mut server, &mut device, end);
    assert!(device.closed);
    assert!(server.send(&peer, b"late", end).is_err());

    // One that is too far away for the clock never comes.
    let limits = DtlsConfig {
        idle_timeout: Duration::MAX,
        ..DtlsConfig::default()
    };
    let mut server = self::server(limits, now);
    let mut device = Device::new("192.0.2.1:7", "device", now);
    let peer = connect(&mut server, &mut device, now);
    server.handle_timeout(now + Duration::from_secs(365 * 24 * 60 * 60));
    assert_eq!(server.current(&peer), Some(peer));
}

#[test]
fn each_side_tells_the_other_that_it_is_over() {
    let now = Instant::now();
    let limits = DtlsConfig {
        max_kept_sessions: 0,
        ..DtlsConfig::default()
    };
    let mut server = server(limits, now);
    let mut device = Device::new("192.0.2.1:7", "device", now);
    let peer = connect(&mut server, &mut device, now);
    for datagram in device.session.close() {
        server.receive(peer.address, &datagram, now);
    }
    assert!(server.send(&peer, b"late", now).is_err());
    assert_eq!(server.poll_timeout(), None);
    assert_eq!(server.current(&peer), None);

    let mut device = Device::new("192.0.2.1:7", "device", now);
    connect(&mut server, &mut device, now);
    server.close();
    exchange(&mut server, &mut device, now);
    assert!(device.closed);
}

#[test]
fn a_message_is_as_large_as_a_record_can_be() {
    let now = Instant::now();
    let mut server = server(DtlsConfig::default(), now);
    let mut device = Device::new("192.0.2.1:7", "device", now);
    let peer = connect(&mut server, &mut device, now);
    let largest = vec![1; MAX_PLAINTEXT];
    device.send(&largest, now);
    server.send(&peer, &largest, now).unwrap();
    exchange(&mut server, &mut device, now);
    assert_eq!(
        server.poll_received(),
        Some((peer.clone(), largest.clone()))
    );
    assert_eq!(device.received, [largest]);
    let larger = vec![1; MAX_PLAINTEXT + 1];
    // Whoever sends it is told, and the session goes on.
    let of_server = server.send(&peer, &larger, now).unwrap_err();
    let Err(of_device) = device.session.send(&larger, now) else {
        panic!("it was sent");
    };
    for error in [of_server, of_device] {
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }
    assert!(take_sent(&mut server).is_empty());
    assert!(works(&mut server, &mut device, &peer, now));
}

#[test]
fn a_block_fits_in_the_smallest_ipv6_packet() {
    let now = Instant::now();
    let mut server = server(DtlsConfig::default(), now);
    let mut device = Device::new("192.0.2.1:7", "device", now);
    connect(&mut server, &mut device, now);
    // The largest message.
    device.send(&[0; MAX_MESSAGE], now);
    let datagram = device.take_sent().remove(0);
    assert!(datagram.len() <= 1280 - 40 - 8, "{}", datagram.len());
}

/// Replay protection (LwM2M Transport 1.1, section 5.1, and RFC 6347, section 4.1.2.6).
#[test]
fn a_datagram_that_is_recorded_and_sent_again_is_not_taken_twice() {
    let now = Instant::now();
    let mut server = server(DtlsConfig::default(), now);
    let mut device = Device::new("192.0.2.1:7", "device", now);
    let peer = connect(&mut server, &mut device, now);

    device.send(b"up", now);
    let up = device.take_sent();
    server.send(&peer, b"down", now).unwrap();
    let down = take_sent(&mut server);
    device.received.clear();
    for _ in 0..3 {
        for datagram in &up {
            server.receive(device.address, datagram, now);
        }
        for (_, datagram) in &down {
            device.receive(datagram, now);
        }
    }
    assert_eq!(server.poll_received(), Some((peer.clone(), b"up".to_vec())));
    assert_eq!(server.poll_received(), None);
    assert_eq!(device.received, [b"down"]);
    assert!(works(&mut server, &mut device, &peer, now));
}

#[test]
fn datagrams_that_are_damaged_do_no_harm() {
    let now = Instant::now();
    let mut trouble = Trouble(1);
    let mut server = server(DtlsConfig::default(), now);
    let config = configuration("device", &KEY, None);
    for run in 0..300 {
        let mut device = Device::start(&format!("192.0.2.1:{}", 1000 + run), &config, now);
        let mut damage = |datagram: &[u8]| {
            let mut datagram = datagram.to_vec();
            let at = trouble.next(datagram.len() as u32) as usize;
            match trouble.next(3) {
                0 => datagram.truncate(at),
                1 => datagram[at] = trouble.next(256) as u8,
                _ => datagram.extend_from_within(at..),
            }
            datagram
        };
        for _ in 0..6 {
            for datagram in device.take_sent() {
                server.receive(device.address, &damage(&datagram), now);
                server.receive(device.address, &datagram, now);
            }
            for (_, datagram) in take_sent(&mut server) {
                device.receive(&damage(&datagram), now);
                device.receive(&datagram, now);
            }
        }
    }
}

#[test]
fn a_key_is_not_in_what_is_printed() {
    let secret = key(b"a secret of 1234");
    assert_eq!(format!("{secret:?}"), "PreSharedKey(..)");
    let connector = DtlsConnector::new("example.com:5684", "device", secret).unwrap();
    let text = format!("{connector:?}");
    assert!(
        !text.contains("secret") && !text.contains("97, 32"),
        "{text}"
    );
}

#[test]
fn keys_and_identities_have_a_size() {
    for (length, right) in [(0, false), (1, true), (256, true), (257, false)] {
        assert_eq!(PreSharedKey::new(vec![1; length]).is_ok(), right);
    }
    for (length, right) in [(0, false), (1, true), (1024, true), (1025, false)] {
        let connector = DtlsConnector::new("example.com:5684", vec![b'a'; length], key(&KEY));
        assert_eq!(connector.is_ok(), right);
    }
    let error = DtlsConnector::new("example.com", "device", key(&KEY)).err();
    assert_eq!(error, Some(DtlsError::Server(InvalidServer)));

    // The largest that each server has to support (LwM2M Transport 1.1, section 5.2.8.1), and the
    // largest there can be.
    let now = Instant::now();
    for (identity, secret) in [(128, 64), (1024, 256)] {
        let secret = vec![5; secret];
        let shared = key(&secret);
        let credentials =
            DtlsCredentials::new().with_pre_shared_keys(move |_| Some(shared.clone()));
        let mut server = Sessions::new(DtlsConfig::default(), credentials, now);
        let identity = "i".repeat(identity);
        let mut device = Device::with("192.0.2.1:7", &identity, &secret, None, now);
        let peer = connect(&mut server, &mut device, now);
        assert_eq!(
            peer.identity(),
            DtlsIdentity::PreSharedKey(identity.as_bytes())
        );
    }
}

#[test]
fn an_alert_is_found_in_the_error_of_a_session() {
    let error = dtls::SecurityError::FatalAlert { description: 49 };
    let error = io_error(dtls::Error::SecurityError(error));
    assert_eq!(Alert::of(&error), Some(Alert(49)));
    assert_eq!(Alert::last_before(&error), Some(Alert(49)));
    assert_eq!(Alert::of(&std::io::ErrorKind::TimedOut.into()), None);
    // One that is not the reason hides nothing of the error.
    let text = error.to_string();
    let error = Alert(90).beside(error);
    assert_eq!(Alert::of(&error), Some(Alert(49)));
    assert_eq!(Alert::last_before(&error), Some(Alert(90)));
    assert_eq!(error.to_string(), text);
    let refused = std::io::Error::from_raw_os_error(111);
    let error = Alert(90).beside(refused);
    let source = std::error::Error::source(&error).and_then(|it| it.downcast_ref());
    assert_eq!(source.and_then(std::io::Error::raw_os_error), Some(111));
    let error = Alert(115).beside(std::io::ErrorKind::TimedOut.into());
    assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
    assert_eq!(Alert::of(&error), None);
    assert_eq!(Alert::last_before(&error), Some(Alert(115)));
}

/// A client that has done a handshake, and in whose session nothing is sent yet.
fn silent(server: &mut Sessions, now: Instant) -> (Device, DtlsPeer) {
    let mut before = Device::new("192.0.2.1:8", "device", now);
    let peer = connect(server, &mut before, now);
    let mut device = Device::new("192.0.2.1:7", "device", now);
    exchange(server, &mut device, now);
    assert!(device.connected);
    let peer = server.current(&peer).unwrap();
    assert!(server.is_unused(&peer));
    (device, peer)
}

#[test]
fn a_session_is_used_once_either_side_has_sent_anything_in_it() {
    let now = Instant::now();
    let mut server = server(DtlsConfig::default(), now);
    let (_, peer) = silent(&mut server, now);
    // Also when it does not arrive.
    server.send(&peer, b"down", now).unwrap();
    assert!(!server.is_unused(&peer));

    let (mut device, peer) = silent(&mut server, now);
    device.send(b"no CoAP", now);
    exchange(&mut server, &mut device, now);
    assert!(!server.is_unused(&peer));
}

/// Has the server give up a session, of which the client hears nothing.
fn given_up(server: &mut Sessions, now: Instant) -> (Device, Vec<u8>) {
    let (device, peer) = silent(server, now);
    server.give_up(&peer, now);
    assert!(!server.is_there(&peer));
    let lost = take_sent(server);
    let [(to, alert)] = &lost[..] else {
        panic!("{lost:?}");
    };
    assert_eq!(*to, device.address);
    (device, alert.clone())
}

#[test]
fn a_client_that_hears_nothing_is_told_again_that_its_session_was_given_up() {
    let start = Instant::now();
    let mut server = server(DtlsConfig::default(), start);
    let (mut device, alert) = given_up(&mut server, start);
    let mut told = Vec::new();
    while let Some(now) = server.poll_timeout() {
        server.handle_timeout(now);
        for (to, sent) in take_sent(&mut server) {
            assert_eq!((to, &sent), (device.address, &alert));
            told.push((now - start).as_secs());
        }
    }
    assert_eq!(told[..4], [10, 30, 70, 150]);
    assert!(told.windows(2).all(|pair| pair[1] - pair[0] <= 3600));
    let last = *told.last().unwrap();
    assert!((24 * 3600..25 * 3600).contains(&last), "{last}");
    assert!(told.len() < 40, "{told:?}");
    // It understands it whenever it comes.
    assert!(!device.closed);
    device.receive(&alert, start);
    assert!(device.closed);
}

#[test]
fn a_client_that_goes_on_in_a_session_that_was_given_up_is_told_at_once() {
    let now = Instant::now();
    let mut server = server(DtlsConfig::default(), now);
    let (mut device, alert) = given_up(&mut server, now);
    // Nobody gets more back than was sent, nor anything for what is not encrypted.
    server.receive(device.address, &alert[..alert.len() - 1], now);
    server.receive(device.address, &[22; 100], now);
    server.receive(address("192.0.2.3:7"), &alert, now);
    assert!(take_sent(&mut server).is_empty());
    device.send(b"a message of some length", now);
    exchange(&mut server, &mut device, now);
    assert!(device.closed);
    assert_eq!(server.poll_received(), None);
}

#[test]
fn a_client_with_a_new_session_is_not_told_of_the_one_that_was_given_up() {
    let now = Instant::now();
    for from in ["192.0.2.1:7", "192.0.2.1:9"] {
        let mut server = server(DtlsConfig::default(), now);
        given_up(&mut server, now);
        let mut device = Device::new(from, "device", now);
        let peer = connect(&mut server, &mut device, now);
        server.handle_timeout(now + Duration::from_secs(60));
        assert!(take_sent(&mut server).is_empty());
        assert!(works(&mut server, &mut device, &peer, now));
    }
}

#[test]
fn the_server_remembers_as_many_sessions_that_were_given_up_as_it_may_have() {
    let now = Instant::now();
    let limits = DtlsConfig {
        max_sessions: 2,
        ..DtlsConfig::default()
    };
    let mut server = server(limits, now);
    let peer = |server: &mut Sessions, from, identity| {
        let mut device = Device::new(from, identity, now);
        connect(server, &mut device, now)
    };
    let oldest = peer(&mut server, "192.0.2.1:7", "a");
    let next = peer(&mut server, "192.0.2.2:7", "b");
    // The one that was given up first goes, and not the oldest session.
    server.give_up(&next, now);
    let later = now + Duration::from_secs(1);
    server.give_up(&oldest, later);
    let last = peer(&mut server, "192.0.2.3:7", "c");
    server.give_up(&last, later);
    take_sent(&mut server);
    server.handle_timeout(later + Duration::from_secs(10));
    let told: Vec<_> = (take_sent(&mut server).iter()).map(|(to, _)| *to).collect();
    assert_eq!(told, [address("192.0.2.1:7"), address("192.0.2.3:7")]);
}

#[test]
fn a_message_in_the_clear_is_never_taken() {
    let now = Instant::now();
    // Without DTLS, as application data that is not encrypted, and as if it were.
    let clear = [0x40, 1, 0, 9, 0x01, b'3'];
    let record = |epoch: u8| {
        let head = [
            23,
            254,
            253,
            0,
            epoch,
            0,
            0,
            0,
            0,
            0,
            99,
            0,
            clear.len() as u8,
        ];
        [&head[..], &clear].concat()
    };
    let forged = [clear.to_vec(), record(0), record(1)];

    let mut server = server(DtlsConfig::default(), now);
    let mut device = Device::new("192.0.2.1:7", "device", now);
    // Before the session, during the handshake, and after it.
    let forge = |server: &mut Sessions, device: &mut Device| {
        for datagram in &forged {
            server.receive(device.address, datagram, now);
            assert!(server.poll_received().is_none());
            device.receive(datagram, now);
            assert!(device.received.is_empty());
        }
    };
    forge(&mut server, &mut device);
    while !device.connected {
        for datagram in device.take_sent() {
            server.receive(device.address, &datagram, now);
        }
        forge(&mut server, &mut device);
        for (_, datagram) in take_sent(&mut server) {
            device.receive(&datagram, now);
        }
        forge(&mut server, &mut device);
    }
    let peer = connect(&mut server, &mut device, now);
    forge(&mut server, &mut device);
    assert!(works(&mut server, &mut device, &peer, now));
}
