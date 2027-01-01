//! Handshakes that the server starts, with a device that lets it.

use std::io;

use dtls::crypto::Dtls12CipherSuite;
use lwm2m_core::bootstrap::{CertificateUsage, Matching};

use super::super::DtlsIdentity;
use super::{
    certificates::{own, servers},
    *,
};
use crate::keys::Template;

const IDLE: Duration = Duration::from_secs(300);
pub const DEVICE_AT: &str = "192.0.2.1:7";
pub const SERVER_AT: &str = "192.0.2.9:5684";
const HOST: &str = "localhost:5684";

/// A server with all kinds of credentials.
fn server(now: Instant) -> Sessions {
    Sessions::new(DtlsConfig::default(), credentials(), now)
}

pub fn credentials() -> DtlsCredentials {
    let known = [(&DEVICE, "device"), (&P384, "p384")];
    let known = known.map(|(keys, name)| (own(name, keys), name));
    let credentials = with_raw_public_keys(pre_shared_keys());
    credentials.with_certificates(servers(), move |shown| {
        let found = (known.iter()).find(|(known, _)| known.certificate() == shown);
        found.map(|(_, name)| (*name).to_owned())
    })
}

pub type Account = Box<dyn Fn() -> DtlsConnector>;

/// A device that lets the server of an account connect.
pub struct Listening {
    pub sessions: Sessions,
    account: Account,
    /// What it takes in place of what a device of ours does.
    pub suites: Option<Vec<Dtls12CipherSuite>>,
}

impl Listening {
    pub fn new(account: impl Fn() -> DtlsConnector + 'static, now: Instant) -> Self {
        Self {
            sessions: Sessions::of_device(4, IDLE, now),
            account: Box::new(account),
            suites: None,
        }
    }

    pub fn receive(&mut self, from: UdpPeer, datagram: &[u8], now: Instant) {
        if let Some(hello) = self.sessions.receive(from, datagram, now) {
            let mut credentials = (self.account)().to_credentials();
            credentials.suites = self.suites.clone().or(credentials.suites);
            self.sessions.begin(from, &hello, credentials, now);
        }
    }
}

fn with_key(identity: &'static str, secret: [u8; 16]) -> impl Fn() -> DtlsConnector {
    move || DtlsConnector::new(HOST, identity, key(&secret)).unwrap()
}

fn with_public_key(own: &'static Keys, server: &'static Keys) -> impl Fn() -> DtlsConnector {
    move || DtlsConnector::with_raw_public_key(HOST, pair(own), public_key(server)).unwrap()
}

fn expects_certificate(server: ServerCertificate) -> DtlsConnector {
    DtlsConnector::with_certificate(HOST, own("device", &DEVICE), server).unwrap()
}

fn with_certificate() -> DtlsConnector {
    expects_certificate(servers().certificate().clone().into())
}

fn of_key(identity: &str) -> DtlsDevice {
    DtlsDevice::with_pre_shared_key(DEVICE_AT.parse().unwrap(), identity)
}

fn of_public_key(endpoint: &str) -> DtlsDevice {
    DtlsDevice::with_raw_public_key(DEVICE_AT.parse().unwrap(), endpoint)
}

fn of_certificate(endpoint: &str) -> DtlsDevice {
    DtlsDevice::with_certificate(DEVICE_AT.parse().unwrap(), endpoint)
}

/// Delivers everything at once until there is no more.
fn exchange(server: &mut Sessions, device: &mut Listening, now: Instant) {
    loop {
        let down = take_sent(server);
        for (_, datagram) in down.iter().filter(|(to, _)| *to == address(DEVICE_AT)) {
            device.receive(address(SERVER_AT), datagram, now);
        }
        let up = take_sent(&mut device.sessions);
        for (_, datagram) in &up {
            server.receive(address(DEVICE_AT), datagram, now);
        }
        if up.is_empty() && down.is_empty() {
            return;
        }
    }
}

/// Lets time pass until something has come of the handshake.
pub fn outcome(
    server: &mut Sessions,
    device: &mut Listening,
    start: Instant,
) -> (Duration, io::Result<DtlsPeer>) {
    let mut now = start;
    loop {
        exchange(server, device, now);
        if let Some((_, result)) = server.poll_called() {
            return (now - start, result);
        }
        now = server.poll_timeout().unwrap();
        server.handle_timeout(now);
        device.sessions.handle_timeout(now);
    }
}

pub fn call(server: &mut Sessions, device: &DtlsDevice, now: Instant) {
    server.call(address(DEVICE_AT), device, now).unwrap();
}

pub fn error(result: io::Result<DtlsPeer>) -> io::Error {
    result.expect_err("they should not connect")
}

/// Whether messages go both ways.
pub fn talk(server: &mut Sessions, device: &mut Listening, peer: &DtlsPeer, now: Instant) -> bool {
    server.send(peer, b"down", now).unwrap();
    exchange(server, device, now);
    let (from, down) = device.sessions.poll_received().unwrap();
    device.sessions.send(&from, b"up", now).unwrap();
    exchange(server, device, now);
    down == b"down" && server.poll_received() == Some((peer.clone(), b"up".to_vec()))
}

/// One device with each kind of credentials, and its account of the server.
pub fn accounts() -> [(DtlsDevice, Account); 3] {
    [
        (of_key("device"), Box::new(with_key("device", KEY))),
        (
            of_public_key("device"),
            Box::new(with_public_key(&DEVICE, &SERVER)),
        ),
        (of_certificate("device"), Box::new(with_certificate)),
    ]
}

#[test]
fn a_server_connects_to_a_device_with_each_kind_of_credentials() {
    let now = Instant::now();
    for (called, account) in accounts() {
        let mut server = server(now);
        let mut device = Listening::new(account, now);
        call(&mut server, &called, now);
        let (after, peer) = outcome(&mut server, &mut device, now);
        let peer = peer.unwrap();
        assert_eq!(after, Duration::ZERO, "{called:?}");
        assert_eq!(peer.endpoint(), Some("device"), "{called:?}");
        assert_eq!(peer.address(), DEVICE_AT.parse().unwrap());
        assert!(talk(&mut server, &mut device, &peer, now), "{called:?}");
        // Nothing is left but the end of the sessions.
        assert_eq!(
            server.poll_timeout(),
            Some(now + DtlsConfig::default().idle_timeout)
        );
        assert_eq!(device.sessions.poll_timeout(), Some(now + IDLE));
    }
}

#[test]
fn a_device_has_the_same_identity_whoever_connects() {
    let now = Instant::now();
    let mut server = server(now);
    let mut client = Device::new("192.0.2.1:8", "device", now);
    let before = connect(&mut server, &mut client, now);

    let mut device = Listening::new(with_key("device", KEY), now);
    call(&mut server, &of_key("device"), now);
    // What is for the session before is not delivered here.
    let after = outcome(&mut server, &mut device, now).1.unwrap();
    assert_eq!(after.identity(), before.identity());
    assert_eq!(after.endpoint(), before.endpoint());
    // It is in the place of the session before.
    assert!(!server.is_there(&before));
    assert_eq!(server.current(&before), Some(after));
}

#[test]
fn nobody_without_the_key_of_the_account_connects_to_a_device() {
    let now = Instant::now();
    // Another key, another identity, and another kind of key.
    let accounts: [(DtlsDevice, Account); 6] = [
        (of_key("device"), Box::new(with_key("device", [8; 16]))),
        (of_key("other"), Box::new(with_key("device", KEY))),
        (
            of_key("device"),
            Box::new(with_public_key(&DEVICE, &SERVER)),
        ),
        (
            of_public_key("device"),
            Box::new(with_public_key(&DEVICE, &OTHER)),
        ),
        // Another certificate with the same name, and one that no authority of the device has signed.
        (
            of_certificate("device"),
            Box::new(|| {
                let other = own("localhost", &OTHER).certificate().clone();
                expects_certificate(ServerCertificate::exactly(other))
            }),
        ),
        (
            of_certificate("device"),
            Box::new(|| {
                let root = Template::new("root", &OTHER)
                    .authority()
                    .self_signed(&OTHER);
                let root = Certificate::new(root).unwrap();
                expects_certificate(ServerCertificate::signed_by(root).unwrap())
            }),
        ),
    ];
    for (called, account) in accounts {
        let mut server = server(now);
        let mut device = Listening::new(account, now);
        call(&mut server, &called, now);
        let (_, result) = outcome(&mut server, &mut device, now);
        let error = error(result);
        assert_eq!(error.kind(), io::ErrorKind::TimedOut, "{called:?} {error}");
        assert_eq!(device.sessions.poll_received(), None);
        // Nor is anything of it left there after a minute.
        device.sessions.handle_timeout(now + 2 * HANDSHAKE_TIMEOUT);
        assert_eq!(device.sessions.poll_timeout(), None, "{called:?}");
    }
}

/// It may still use the session that it has, as the server was the one to start another.
#[test]
fn a_device_that_the_server_connects_to_is_told_that_its_last_session_is_over() {
    let now = Instant::now();
    let mut server = server(now);
    let mut before = Device::new(DEVICE_AT, "device", now);
    connect(&mut server, &mut before, now);
    let mut device = Listening::new(with_key("device", KEY), now);
    call(&mut server, &of_key("device"), now);
    let result = loop {
        for (_, datagram) in take_sent(&mut server) {
            before.receive(&datagram, now);
            device.receive(address(SERVER_AT), &datagram, now);
        }
        if let Some((_, result)) = server.poll_called() {
            break result;
        }
        for (_, datagram) in take_sent(&mut device.sessions) {
            server.receive(address(DEVICE_AT), &datagram, now);
        }
    };
    for (_, datagram) in take_sent(&mut server) {
        before.receive(&datagram, now);
    }
    result.unwrap();
    assert!(before.closed);
}

#[test]
fn a_device_only_answers_in_a_datagram_that_is_not_too_large() {
    let now = Instant::now();
    let mut server = server(now);
    call(&mut server, &of_key("device"), now);
    let mut device = Listening::new(with_key("device", KEY), now);
    for (_, hello) in take_sent(&mut server) {
        device.receive(address(SERVER_AT), &hello, now);
    }
    let request = take_sent(&mut device.sessions).remove(0).1;
    let of_size = |size: usize| [request.clone(), padding(size - request.len())].concat();
    server.receive(address(DEVICE_AT), &of_size(2049), now);
    assert!(take_sent(&mut server).is_empty());
    server.receive(address(DEVICE_AT), &of_size(2048), now);
    // Its hello again, with the cookie.
    assert_eq!(message(&take_sent(&mut server)[0].1), (1, 1));
}

#[test]
fn a_server_takes_no_other_device_than_the_one_it_connects_to() {
    let now = Instant::now();
    // The server knows both. With another pre-shared key there is no session at all.
    for called in [of_public_key("p384"), of_public_key("nobody")] {
        let mut server = server(now);
        let mut device = Listening::new(with_public_key(&DEVICE, &SERVER), now);
        call(&mut server, &called, now);
        let error = error(outcome(&mut server, &mut device, now).1);
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");
        assert_eq!(server.poll_timeout(), None);
    }
    let mut server = server(now);
    let mut device = Listening::new(with_certificate, now);
    call(&mut server, &of_certificate("p384"), now);
    let error = error(outcome(&mut server, &mut device, now).1);
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");
}

/// The server is the DTLS client then (LwM2M 1.0.2, sections 7.1.6 and 7.1.9).
#[test]
fn a_device_that_a_server_connects_to_has_its_name_in_its_certificate() {
    let now = Instant::now();
    let connects = |endpoint: &'static str, in_certificate: &'static str| {
        let of_device = move || own(in_certificate, &DEVICE);
        let credentials = DtlsCredentials::new().with_certificates(servers(), move |shown| {
            (shown == of_device().certificate()).then(|| endpoint.to_owned())
        });
        let mut server = Sessions::new(DtlsConfig::default(), credentials, now);
        let account = move || {
            let expected = servers().certificate().clone();
            DtlsConnector::with_certificate(HOST, of_device(), expected).unwrap()
        };
        let mut device = Listening::new(account, now);
        call(&mut server, &of_certificate(endpoint), now);
        match outcome(&mut server, &mut device, now).1 {
            Ok(peer) => talk(&mut server, &mut device, &peer, now),
            Err(error) => {
                assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");
                false
            }
        }
    };
    assert!(connects("device", "device"));
    assert!(connects("device.example.com", "Device.example.com"));
    assert!(!connects("device", "my device"));
    assert!(!connects("device.example.com", "other.example.com"));
    // What is no DNS name is only what the application says.
    assert!(connects("urn:dev:os:1", "my device"));
}

#[test]
fn a_server_needs_the_credentials_to_connect_with() {
    let now = Instant::now();
    let mut server = Sessions::new(DtlsConfig::default(), pre_shared_keys(), now);
    for device in [
        of_key("stranger"),
        of_public_key("device"),
        of_certificate("device"),
    ] {
        let error = server.call(address(DEVICE_AT), &device, now).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound, "{device:?}");
    }
    assert!(server.next_to_send().is_none());
}

#[test]
fn nobody_can_stop_a_handshake_of_the_server_with_a_forged_alert() {
    let now = Instant::now();
    let mut server = server(now);
    call(&mut server, &of_key("device"), now);
    for alerts in many_forged_alerts() {
        server.receive(address(DEVICE_AT), &alerts, now);
    }
    let mut device = Listening::new(with_key("device", KEY), now);
    assert!(outcome(&mut server, &mut device, now).1.is_ok());

    // The last fatal one is the reason when nothing better comes, here as there is no device. A
    // warning is not, and hides none, in the same datagram or later.
    call(&mut server, &of_key("other"), now);
    let alerts = [[2, 80], [2, 40], [1, 90]].map(|alert| plain_alert(alert, 0));
    server.receive(address(DEVICE_AT), &alerts.concat(), now);
    server.receive(address(DEVICE_AT), &plain_alert([1, 100], 0), now);
    let result = loop {
        take_sent(&mut server);
        if let Some((_, result)) = server.poll_called() {
            break result;
        }
        let time = server.poll_timeout().unwrap();
        server.handle_timeout(time);
    };
    let error = error(result);
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert_eq!(Alert::of(&error), Some(Alert(40)));
}

#[test]
fn the_handshakes_that_a_server_starts_have_a_limit() {
    let now = Instant::now();
    let limits = DtlsConfig {
        max_handshakes: 2,
        ..DtlsConfig::default()
    };
    let mut server = Sessions::new(limits, pre_shared_keys(), now);
    let mut call = |to, identity| server.call(address(to), &of_key(identity), now);
    let first = call("192.0.2.1:7", "first").unwrap();
    call("192.0.2.2:7", "second").unwrap();
    let error = call("192.0.2.3:7", "third").unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::QuotaExceeded);
    // One that is under way goes on, and only one with another device takes its place.
    assert_eq!(call("192.0.2.1:7", "first").unwrap(), first);
    assert_ne!(call("192.0.2.1:7", "another").unwrap(), first);
    let (number, result) = server.poll_called().unwrap();
    assert_eq!(number, first);
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::ConnectionAborted);
}

#[test]
fn a_server_without_room_for_another_session_says_so_to_who_has_it_connect() {
    let now = Instant::now();
    let config = DtlsConfig {
        max_sessions: 0,
        ..DtlsConfig::default()
    };
    let mut server = Sessions::new(config, credentials(), now);
    for (to, account) in accounts() {
        let mut device = Listening::new(account, now);
        call(&mut server, &to, now);
        let (_, result) = outcome(&mut server, &mut device, now);
        assert_eq!(error(result).kind(), io::ErrorKind::QuotaExceeded);
    }
}

#[test]
fn a_device_has_only_the_last_session_of_its_bootstrap_server() {
    let now = Instant::now();
    let mut device = Listening::new(with_key("device", KEY), now);
    let mut before = server(now);
    call(&mut before, &of_key("device"), now);
    let peer = outcome(&mut before, &mut device, now).1.unwrap();
    assert!(talk(&mut before, &mut device, &peer, now));
    // The server has restarted, and knows nothing of that session.
    let mut server = server(now);
    call(&mut server, &of_key("device"), now);
    let peer = outcome(&mut server, &mut device, now).1.unwrap();
    assert!(talk(&mut server, &mut device, &peer, now));
    device.sessions.close();
    exchange(&mut server, &mut device, now);
    assert!(!server.is_there(&peer));
}

#[test]
fn a_host_without_the_key_does_not_keep_the_bootstrap_server_out() {
    let now = Instant::now();
    let mut device = Listening::new(with_key("device", KEY), now);
    // Each goes as far as it gets, and stops there.
    let attack = |device: &mut Listening, port| {
        let from = format!("192.0.2.66:{port}");
        let mut attacker = Device::with(&from, "device", &[9; 16], None, now);
        for _ in 0..4 {
            for datagram in attacker.take_sent() {
                device.receive(attacker.address, &datagram, now);
            }
            for (to, datagram) in take_sent(&mut device.sessions) {
                assert_eq!(to, attacker.address);
                attacker.receive(&datagram, now);
            }
        }
        assert!(!attacker.connected);
    };
    for port in 1..20 {
        attack(&mut device, port);
    }
    // It has kept 4 of the 19, and repeats its last message to those.
    let mut later = Listening::new(with_key("device", KEY), now);
    for port in 1..20 {
        attack(&mut later, port);
    }
    later
        .sessions
        .handle_timeout(now + Duration::from_millis(1500));
    let repeated: std::collections::BTreeSet<_> = take_sent(&mut later.sessions)
        .into_iter()
        .map(|(to, _)| to)
        .collect();
    assert_eq!(repeated.len(), 4);
    let mut server = server(now);
    call(&mut server, &of_key("device"), now);
    // Up to where the device has a handshake with it, and then there are more of the others.
    for _ in 0..2 {
        for (_, datagram) in take_sent(&mut server) {
            device.receive(address(SERVER_AT), &datagram, now);
        }
        for (_, datagram) in take_sent(&mut device.sessions) {
            server.receive(address(DEVICE_AT), &datagram, now);
        }
    }
    for port in 20..40 {
        attack(&mut device, port);
    }
    let (after, peer) = outcome(&mut server, &mut device, now);
    assert_eq!(after, Duration::ZERO);
    assert!(talk(&mut server, &mut device, &peer.unwrap(), now));
}

#[test]
fn a_device_sends_no_more_than_it_gets_until_an_address_is_proved() {
    let now = Instant::now();
    let mut device = Listening::new(with_key("device", KEY), now);
    let mut server = server(now);
    call(&mut server, &of_key("device"), now);
    let hello = take_sent(&mut server).remove(0).1;
    for port in 1..1000 {
        let from = address(&format!("198.51.100.1:{port}"));
        assert!(device.sessions.receive(from, &hello, now).is_none());
        let sent = take_sent(&mut device.sessions);
        assert_eq!(sent.len(), 1);
        assert!(sent[0].1.len() < hello.len());
    }
    // And it keeps nothing.
    assert_eq!(device.sessions.poll_timeout(), None);
}

/// A server with a certificate of `keys` that an authority has signed.
fn server_with_authority(name: &str, keys: &'static Keys, now: Instant) -> Sessions {
    let signed = Template::new(name, keys).signed_by("root", &OTHER);
    let signed = Certificate::new(signed).unwrap();
    let own = CertificateKeyPair::new(signed, keys.private()).unwrap();
    let credentials = DtlsCredentials::new().with_certificates(own, |_| Some("device".to_owned()));
    Sessions::new(DtlsConfig::default(), credentials, now)
}

fn with_authority() -> DtlsConnector {
    let root = Template::new("root", &OTHER).authority();
    let root = Certificate::new(root.self_signed(&OTHER)).unwrap();
    expects_certificate(ServerCertificate::signed_by(root).unwrap())
}

#[test]
fn a_device_goes_by_the_name_that_an_authority_has_signed() {
    let now = Instant::now();
    let mut device = Listening::new(with_authority, now);
    let mut other = server_with_authority("other.example.com", &SERVER, now);
    call(&mut other, &of_certificate("device"), now);
    let error = error(outcome(&mut other, &mut device, now).1);
    assert_eq!(error.kind(), io::ErrorKind::TimedOut, "{error}");

    // The same server once more, with another key. The device only has the last session.
    let mut servers = Vec::new();
    for keys in [&SERVER, &P384] {
        let mut server = server_with_authority("localhost", keys, now);
        call(&mut server, &of_certificate("device"), now);
        let peer = outcome(&mut server, &mut device, now).1.unwrap();
        assert!(talk(&mut server, &mut device, &peer, now));
        servers.push((server, peer));
    }
    let (before, peer) = &mut servers[0];
    before.send(peer, b"down", now).unwrap();
    exchange(before, &mut device, now);
    assert_eq!(device.sessions.poll_received(), None);
}

#[test]
fn a_server_that_connects_and_is_known_by_its_key_alone_needs_the_name() {
    let now = Instant::now();
    let with_key = |sni: Option<&'static str>| {
        move || {
            let usage = CertificateUsage::DomainIssuedCertificate;
            let key = ServerCertificate::new(usage, Matching::Exact, SERVER.public()).unwrap();
            expects_certificate(match sni {
                Some(name) => key.with_server_name(name),
                None => key,
            })
        }
    };
    // The host of the account is "localhost".
    for (name, sni, connects) in [
        ("localhost", None, true),
        ("lwm2m.example.com", None, false),
        ("lwm2m.example.com", Some("lwm2m.example.com"), true),
        ("localhost", Some("lwm2m.example.com"), false),
    ] {
        let mut server = server_with_authority(name, &SERVER, now);
        let mut device = Listening::new(with_key(sni), now);
        call(&mut server, &of_certificate("device"), now);
        match outcome(&mut server, &mut device, now).1 {
            Ok(peer) => {
                assert!(connects, "{name} {sni:?}");
                assert!(talk(&mut server, &mut device, &peer, now));
            }
            Err(error) => {
                assert!(!connects, "{name} {sni:?} {error}");
                assert_eq!(device.sessions.poll_received(), None);
            }
        }
    }
}

#[test]
fn nobody_passes_for_a_device_by_sending_the_server_its_own_handshake() {
    let now = Instant::now();
    let mut server = server(now);
    let mut client = Device::new("192.0.2.1:8", "device", now);
    let true_one = connect(&mut server, &mut client, now);
    call(&mut server, &of_key("device"), now);
    // Whoever is at the address that is called passes everything on to the server itself.
    let relay = address("192.0.2.66:9");
    let mut time = now;
    let result = loop {
        while let Some((to, datagram)) = server.next_to_send().cloned() {
            server.sent();
            let from = if to == relay {
                address(DEVICE_AT)
            } else {
                relay
            };
            server.receive(from, &datagram, time);
        }
        if let Some((_, result)) = server.poll_called() {
            break result;
        }
        time = server.poll_timeout().unwrap();
        server.handle_timeout(time);
    };
    assert_eq!(error(result).kind(), io::ErrorKind::TimedOut);
    assert!(works(&mut server, &mut client, &true_one, time));
}

/// The server's own hello with another random and a cookie for that, as somebody at `relay` gets one.
/// The body is one byte longer than the hello if it `is_malformed`.
fn hello_of_relay(
    server: &mut Sessions,
    relay: UdpPeer,
    own: &[u8],
    is_malformed: bool,
    now: Instant,
) -> Vec<u8> {
    let mut hello = own.to_vec();
    hello[13 + 12 + 2] ^= 1;
    server.receive(relay, &hello, now);
    let sent = take_sent(server);
    let (_, verify) = sent.iter().find(|(to, _)| *to == relay).unwrap();
    let cookie = verify.last_chunk().unwrap();
    if is_malformed {
        hello.push(0);
        // The record, the message and its fragment.
        for at in [11, 15, 23] {
            let length = u16::from_be_bytes([hello[at], hello[at + 1]]) + 1;
            hello[at..at + 2].copy_from_slice(&length.to_be_bytes());
        }
    }
    with_cookie(&hello, 1, cookie)
}

#[test]
fn a_server_finds_its_own_handshake_behind_anything_else() {
    // What comes before the server's own hello: first a hello of somebody else in the same datagram, in
    // a record of this version, and then a record that is no hello once such a hello has come by itself.
    let nothing = vec![22, 254, 253, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0];
    let cases = [
        ([254, 253], false, None),
        ([0, 0], false, None),
        ([254, 253], true, None),
        ([254, 253], true, Some(nothing.clone())),
        ([0, 0], false, Some(nothing.clone())),
        ([254, 253], false, Some(nothing)),
    ];
    for (version, is_malformed, then) in cases {
        let case = format!("{version:?} {is_malformed} {then:?}");
        let now = Instant::now();
        let mut server = server(now);
        let mut client = Device::new("192.0.2.1:8", "device", now);
        let true_one = connect(&mut server, &mut client, now);
        call(&mut server, &of_key("device"), now);
        let relay = address("192.0.2.66:9");
        let mut before: Option<Vec<u8>> = None;
        let mut time = now;
        let result = loop {
            for (to, datagram) in take_sent(&mut server) {
                if to == relay {
                    server.receive(address(DEVICE_AT), &datagram, time);
                    continue;
                }
                let is_hello = records(&datagram).next().unwrap().is_client_hello();
                if is_hello && before.is_none() {
                    let mut hello =
                        hello_of_relay(&mut server, relay, &datagram, is_malformed, now);
                    hello[1..3].copy_from_slice(&version);
                    if then.is_some() {
                        server.receive(relay, &hello, now);
                        // The answer to that is not for the server.
                        take_sent(&mut server);
                    }
                    before = Some(then.clone().unwrap_or(hello));
                    // To get the cookie for its own.
                    server.receive(relay, &datagram, now);
                } else if is_hello {
                    let both = [before.as_deref().unwrap(), &datagram].concat();
                    server.receive(relay, &both, time);
                } else {
                    server.receive(relay, &datagram, time);
                }
            }
            if let Some((_, result)) = server.poll_called() {
                break result;
            }
            time = server.poll_timeout().unwrap();
            server.handle_timeout(time);
        };
        assert!(result.is_err(), "{case}: {result:?}");
        assert!(server.is_there(&true_one), "{case}");
    }
}

#[test]
fn a_handshake_only_begins_with_a_hello_that_can_be_read() {
    let now = Instant::now();
    let mut server = server(now);
    let mut client = Device::new("192.0.2.1:8", "device", now);
    let own = client.take_sent().remove(0);
    let malformed = hello_of_relay(&mut server, client.address, &own, true, now);
    server.receive(client.address, &malformed, now);
    assert_eq!(server.poll_timeout(), None);
    assert!(take_sent(&mut server).is_empty());
    // What comes behind a good one does not matter.
    let mut good = hello_of_relay(&mut server, client.address, &own, false, now);
    good.extend(&own);
    server.receive(client.address, &good, now);
    assert_eq!(message(&take_sent(&mut server)[0].1), (2, 1));
}

#[test]
fn an_account_is_the_same_only_with_the_same_credentials() {
    let certificate = |keys: &'static Keys| {
        move || expects_certificate(own("localhost", keys).certificate().clone().into())
    };
    let accounts: [Account; 12] = [
        Box::new(with_key("device", KEY)),
        Box::new(with_key("other", KEY)),
        Box::new(with_key("device", [9; 16])),
        Box::new(with_public_key(&DEVICE, &SERVER)),
        Box::new(with_public_key(&DEVICE, &OTHER)),
        Box::new(with_public_key(&OTHER, &SERVER)),
        Box::new(certificate(&SERVER)),
        Box::new(certificate(&OTHER)),
        Box::new(with_authority),
        Box::new(|| {
            let root = Template::new("root", &P384).authority().self_signed(&P384);
            let root = Certificate::new(root).unwrap();
            expects_certificate(ServerCertificate::signed_by(root).unwrap())
        }),
        Box::new(|| {
            let connector = with_key("device", KEY)();
            connector.with_server_name("a.example").unwrap()
        }),
        Box::new(|| {
            let connector = with_public_key(&DEVICE, &SERVER)();
            connector.with_server_name("a.example").unwrap()
        }),
    ];
    for (a, one) in accounts.iter().enumerate() {
        for (b, other) in accounts.iter().enumerate() {
            assert_eq!(one().is_same(&other()), a == b, "{a} {b}");
        }
    }
}

#[test]
fn a_handshake_of_the_server_survives_the_loss_of_any_datagram() {
    let now = Instant::now();
    for lost in 0..12 {
        let mut server = server(now);
        let mut device = Listening::new(with_key("device", KEY), now);
        call(&mut server, &of_key("device"), now);
        let (mut time, mut count) = (now, 0..);
        let mut arrives = || count.next() != Some(lost);
        let peer = loop {
            let down = take_sent(&mut server);
            for (_, datagram) in down.iter().filter(|_| arrives()) {
                device.receive(address(SERVER_AT), datagram, time);
            }
            let up = take_sent(&mut device.sessions);
            for (_, datagram) in up.iter().filter(|_| arrives()) {
                server.receive(address(DEVICE_AT), datagram, time);
            }
            if let Some((_, result)) = server.poll_called() {
                break result.unwrap();
            }
            if down.is_empty() && up.is_empty() {
                let timers = [server.poll_timeout(), device.sessions.poll_timeout()];
                time = timers.into_iter().flatten().min().unwrap();
                server.handle_timeout(time);
                device.sessions.handle_timeout(time);
            }
        };
        assert!(talk(&mut server, &mut device, &peer, time), "{lost}");
    }
}

/// The server is the DTLS client then. However far the two are, nothing is left of the session.
#[test]
fn a_server_ends_what_it_has_begun_with_a_device_that_it_shuts_out() {
    let now = Instant::now();
    let signed = || {
        let signed = Template::new("device", &DEVICE).signed_by("root", &OTHER);
        CertificateKeyPair::new(Certificate::new(signed).unwrap(), DEVICE.private()).unwrap()
    };
    let account = move || {
        let server = servers().certificate().clone();
        DtlsConnector::with_certificate(HOST, signed(), server).unwrap()
    };
    for is_revoked in [true, false] {
        for last in 0.. {
            let list = RevokedCertificates::new();
            let root = Template::new("root", &OTHER).authority();
            let root = Certificate::new(root.self_signed(&OTHER)).unwrap();
            let checks = CertificateChecks::new().with_authority(root).unwrap();
            let credentials = DtlsCredentials::new().with_certificate_authorities(
                servers(),
                checks.with_revoked(list.clone()),
                Certificate::endpoint_name,
            );
            let mut server = Sessions::new(DtlsConfig::default(), credentials, now);
            let mut device = Listening::new(account, now);
            let shut_out = |server: &mut Sessions| {
                if is_revoked {
                    list.add(RevokedCertificate::of(signed().certificate()).unwrap());
                    server.end_revoked();
                } else {
                    let signed = signed();
                    let identity = DtlsIdentity::Certificate(signed.certificate());
                    server.end_session_of(identity.into());
                }
            };
            call(&mut server, &of_certificate("device"), now);
            let mut count = 0;
            loop {
                for (_, datagram) in take_sent(&mut server) {
                    device.receive(address(SERVER_AT), &datagram, now);
                }
                let up = take_sent(&mut device.sessions);
                if up.is_empty() {
                    break;
                }
                for (_, datagram) in up {
                    if count == last {
                        shut_out(&mut server);
                    }
                    count += 1;
                    server.receive(address(DEVICE_AT), &datagram, now);
                }
            }
            if count <= last {
                // It has all that there is.
                assert!(last > 1);
                let peer = server.poll_called().unwrap().1.unwrap();
                assert!(talk(&mut server, &mut device, &peer, now));
                shut_out(&mut server);
                exchange(&mut server, &mut device, now);
                assert!(server.is_empty() && device.sessions.is_empty());
                break;
            }
            assert!(server.is_empty(), "{is_revoked} {last}");
            let error = error(outcome(&mut server, &mut device, now).1);
            assert_ne!(error.kind(), io::ErrorKind::TimedOut, "{error}");
        }
    }
}
