//! The sessions of a server and its clients, over a network and with a clock that are the test's.

use std::{
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use dimpl::{Config, crypto::Dtls12CipherSuite};

use super::{
    record::{ClientHello, HANDSHAKE, records, take_plain_fatal_alert},
    session::{HANDSHAKE_TIMEOUT, Keys, MAX_PLAINTEXT, Output, Session, configure, io_error},
    sessions::Sessions,
    *,
};
use crate::{Alert, UdpPeer};

const KEY: [u8; 16] = [7; 16];

fn address(text: &str) -> UdpPeer {
    UdpPeer::from(text.parse::<SocketAddr>().unwrap())
}

fn key(key: &[u8]) -> PreSharedKey {
    PreSharedKey::new(key).unwrap()
}

/// Every identity but "stranger" has the key.
fn server(limits: DtlsConfig, now: Instant) -> Sessions {
    let keys = |identity: &[u8]| (identity != b"stranger").then(|| key(&KEY));
    Sessions::new(limits, keys, now)
}

/// Making one takes a while, as the library checks its cryptography each time.
fn configuration(identity: &str, secret: &[u8], suite: Option<Dtls12CipherSuite>) -> Arc<Config> {
    let secret = key(secret);
    let keys = Arc::new(Keys::new(move |_| Some(secret.clone())));
    let mut config = configure().with_psk_client(identity.into(), keys);
    if let Some(suite) = suite {
        config = config.dtls12_cipher_suites(&[suite]);
    }
    Arc::new(config.build().unwrap())
}

/// A client, with what it has sent and got.
struct Device {
    address: UdpPeer,
    session: Session,
    sent: Vec<Vec<u8>>,
    received: Vec<Vec<u8>>,
    connected: bool,
    closed: bool,
    failed: bool,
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

    fn start(from: &str, config: &Arc<Config>, now: Instant) -> Self {
        let (session, output) = Session::client(config.clone(), now).unwrap();
        let mut device = Self {
            address: address(from),
            session,
            sent: Vec::new(),
            received: Vec::new(),
            connected: false,
            closed: false,
            failed: false,
        };
        device.take(Ok(output));
        device
    }

    fn take(&mut self, output: Result<Output, dimpl::Error>) {
        let Ok(output) = output else {
            self.failed = true;
            return;
        };
        self.sent.extend(output.send);
        self.received.extend(output.received);
        self.connected |= output.connected;
        self.closed |= output.closed;
    }

    fn receive(&mut self, datagram: &[u8], now: Instant) {
        if !self.failed {
            let output = self.session.receive(datagram, now);
            self.take(output);
        }
    }

    fn send(&mut self, data: &[u8], now: Instant) {
        let output = self.session.send(data, now).unwrap();
        self.take(Ok(output));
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
        assert_eq!(peer.identity(), b"device");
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
fn a_client_may_need_a_second_cookie() {
    let now = Instant::now();
    let mut server = server(DtlsConfig::default(), now);
    let mut device = Device::new("192.0.2.1:7", "device", now);
    let hello = device.take_sent().remove(0);
    let first = records(&hello).next().unwrap();
    // As from a client whose first two were answered with a cookie.
    let third = ClientHello::read(&first).unwrap().without_cookie(2);
    server.receive(device.address, &third, now);
    let verify = take_sent(&mut server).remove(0).1;
    assert_eq!(message(&verify), (3, 2));
    let cookie: [u8; 32] = verify[verify.len() - 32..].try_into().unwrap();
    let first = records(&hello).next().unwrap();
    let fourth = with_cookie(&ClientHello::read(&first).unwrap(), 3, &cookie);
    server.receive(device.address, &fourth, now);
    assert_eq!(message(&take_sent(&mut server)[0].1), (2, 3));
}

/// Puts a cookie in the place of the empty one.
fn with_cookie(hello: &ClientHello<'_>, number: u16, cookie: &[u8; 32]) -> Vec<u8> {
    let mut datagram = hello.without_cookie(number);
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

#[test]
fn an_unknown_identity_and_a_wrong_key_look_the_same() {
    let now = Instant::now();
    let attempt = |identity: &str, secret: &[u8]| {
        let mut server = server(DtlsConfig::default(), now);
        let mut device = Device::with("192.0.2.1:7", identity, secret, None, now);
        let mut sent = Vec::new();
        let mut time = now;
        while !device.failed {
            for datagram in device.take_sent() {
                server.receive(device.address, &datagram, time);
            }
            for (_, datagram) in take_sent(&mut server) {
                sent.push((datagram.len(), message(&datagram)));
                device.receive(&datagram, time);
            }
            if device.sent.is_empty() {
                time = device.session.timeout;
                let output = device.session.handle_timeout(time);
                device.take(output);
            }
        }
        assert!(!device.connected);
        assert!(time <= now + HANDSHAKE_TIMEOUT);
        // The server forgets it too.
        server.handle_timeout(now + HANDSHAKE_TIMEOUT);
        assert_eq!(server.poll_timeout(), None);
        assert!(take_sent(&mut server).is_empty());
        // How often each is sent again is left to chance.
        sent.dedup();
        sent
    };
    assert_eq!(attempt("stranger", &KEY), attempt("somebody", &[8; 16]));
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

#[test]
fn a_handshake_survives_a_bad_network() {
    const RUNS: u32 = 200;
    let mut now = Instant::now();
    let mut server = server(DtlsConfig::default(), now);
    let config = configuration("device", &KEY, None);
    let mut connected = 0;
    for seed in 0..RUNS {
        let mut trouble = Trouble(seed);
        let start = now;
        let mut device = Device::start(&format!("192.0.2.1:{}", 1000 + seed), &config, now);
        let mut got = Vec::new();
        let mut numbers = 0u8..20;
        while !device.failed && now < start + HANDSHAKE_TIMEOUT {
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
            if !device.failed && device.session.timeout <= now {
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
    // A quarter of all datagrams is lost.
    assert!(connected > RUNS * 9 / 10, "{connected}");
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

/// The extensions in the first ClientHello of a client: the number and the content of each.
fn extensions() -> Vec<(u16, Vec<u8>)> {
    let hello = Device::new("192.0.2.1:7", "device", Instant::now()).take_sent();
    // The headers, the version, the random, an empty session ID and an empty cookie.
    let mut rest = &hello[0][13 + 12 + 2 + 32 + 2..];
    let mut take = |length: usize| rest.split_off(..length).unwrap();
    let number = |bytes: &[u8]| u16::from_be_bytes(bytes.try_into().unwrap());
    let suites = number(take(2));
    take(suites.into());
    let compression = take(1)[0];
    take(compression.into());
    let mut left = usize::from(number(take(2)));
    let mut extensions = Vec::new();
    while left > 0 {
        let id = number(take(2));
        let length = usize::from(number(take(2)));
        extensions.push((id, take(length).to_vec()));
        left -= 4 + length;
    }
    extensions
}

#[test]
fn a_client_asks_for_no_srtp() {
    // The Extended Master Secret is there (RFC 7627), and use_srtp is not (RFC 5764).
    let extensions = extensions();
    let has = |id| extensions.iter().any(|(there, _)| *there == id);
    assert!(has(23) && !has(14));
}

/// LwM2M Transport 1.1, section 5.2.3.
#[test]
fn a_client_offers_secp256r1_and_no_small_curve() {
    let extensions = extensions();
    // supported_groups (RFC 8422, section 5.1.1): the length of the list, and two bytes for each.
    let (_, groups) = extensions.iter().find(|(id, _)| *id == 10).unwrap();
    let groups: Vec<_> = groups[2..]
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
            // supported_groups: its number, two lengths, and two bytes for each.
            let (_, groups) = extensions().into_iter().find(|(id, _)| *id == 10).unwrap();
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
        let first = records(&hello).next().unwrap();
        let second = with_cookie(&ClientHello::read(&first).unwrap(), 1, &cookie);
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
    let mut server = Sessions::new(DtlsConfig::default(), keys, now);
    let mut device = Device::new("192.0.2.1:7", "", now);
    exchange(&mut server, &mut device, now);
    assert!(!device.connected);
}

#[test]
fn a_session_with_nothing_from_the_client_ends() {
    let now = Instant::now();
    let limits = DtlsConfig {
        idle_timeout: Duration::from_secs(100),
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
    connect(&mut server, &mut device, now);
    assert_eq!(server.poll_timeout(), None);
}

#[test]
fn each_side_tells_the_other_that_it_is_over() {
    let now = Instant::now();
    let mut server = server(DtlsConfig::default(), now);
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
    assert!(server.send(&peer, &larger, now).is_err());
    assert!(works(&mut server, &mut device, &peer, now));
}

#[test]
fn a_block_fits_in_the_smallest_ipv6_packet() {
    let now = Instant::now();
    let mut server = server(DtlsConfig::default(), now);
    let mut device = Device::new("192.0.2.1:7", "device", now);
    connect(&mut server, &mut device, now);
    // The largest block, and a generous CoAP header with a token and options.
    device.send(&[0; 1024 + 100], now);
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
fn a_client_hello_is_read_whole_or_not_at_all() {
    let hello = Device::new("192.0.2.1:7", "device", Instant::now())
        .take_sent()
        .remove(0);
    let first = records(&hello).next().unwrap();
    let read = ClientHello::read(&first).unwrap();
    assert_eq!(read.without_cookie(0), hello);
    for length in 0..hello.len() {
        assert!(records(&hello[..length]).next().is_none());
        // Cut short, with a header that agrees.
        if let Some(body) = length.checked_sub(13) {
            let mut short = hello[..length].to_vec();
            short[11..13].copy_from_slice(&(body as u16).to_be_bytes());
            let record = records(&short).next().unwrap();
            assert!(ClientHello::read(&record).is_none());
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
        let mut server = Sessions::new(DtlsConfig::default(), move |_| Some(shared.clone()), now);
        let identity = "i".repeat(identity);
        let mut device = Device::with("192.0.2.1:7", &identity, &secret, None, now);
        let peer = connect(&mut server, &mut device, now);
        assert_eq!(peer.identity(), identity.as_bytes());
    }
}

#[test]
fn an_alert_is_found_in_the_error_of_a_session_and_in_a_datagram() {
    let error = dimpl::SecurityError::FatalAlert { description: 49 };
    let error = io_error(dimpl::Error::SecurityError(error));
    assert_eq!(Alert::of(&error), Some(Alert(49)));
    assert_eq!(Alert::of(&std::io::ErrorKind::TimedOut.into()), None);

    let record = |content_type, epoch, fragment: &[u8]| {
        let length = u8::try_from(fragment.len()).unwrap();
        let mut record = vec![
            content_type,
            254,
            253,
            0,
            epoch,
            0,
            0,
            0,
            0,
            0,
            1,
            0,
            length,
        ];
        record.extend(fragment);
        record
    };
    let alone = take_plain_fatal_alert(&record(21, 0, &[2, 115]));
    assert_eq!(alone, Some((115, vec![])));
    // What is beside it stays.
    let (first, last) = (record(22, 0, &[2, 0]), record(22, 0, &[14, 0, 0]));
    let alerts = [115, 40].map(|alert| record(21, 0, &[2, alert]));
    let mixed = [&*first, &alerts[0], &last, &alerts[1], &[22, 254]].concat();
    let rest = [&*first, &last, &[22, 254]].concat();
    assert_eq!(take_plain_fatal_alert(&mixed), Some((40, rest)));
    // A warning, one that is encrypted, none, and what is cut short.
    for datagram in [
        record(21, 0, &[1, 112]),
        record(21, 1, &[2, 115]),
        record(22, 0, &[2, 115]),
        record(21, 0, &[2]),
        record(21, 0, &[2, 115])[..14].to_vec(),
        vec![],
    ] {
        assert_eq!(take_plain_fatal_alert(&datagram), None, "{datagram:?}");
    }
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
