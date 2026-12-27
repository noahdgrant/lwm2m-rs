//! The cipher suites with CBC. Our client cannot use them, so here a server only says which one it
//! takes. In `tests/interop` Leshan's client goes on with it.

use super::{certificates::with_certificates, raw_public_keys::HERE, *};

const PSK_CBC: u16 = 0x00AE;
const ECDSA_CBC: u16 = 0xC023;
const PSK_CCM_8: u16 = 0xC0A8;
const ECDSA_CCM_8: u16 = 0xC0AE;

const SERVER_HELLO: u8 = 2;

/// The number of the extension (RFC 7366, section 5).
const ENCRYPT_THEN_MAC: usize = 22;

/// Where the cipher suites are in a ClientHello with a cookie: after the headers, the version, the
/// random, an empty session ID and the cookie.
const SUITES: usize = 13 + 12 + 2 + 32 + 1 + 33;

/// The cipher suites that this ClientHello with a cookie offers.
fn offered(hello: &[u8]) -> Vec<u16> {
    assert_eq!(hello[SUITES - 34..SUITES - 32], [0, 32]);
    let length = usize::from(u16::from_be_bytes([hello[SUITES], hello[SUITES + 1]]));
    let suites = hello[SUITES + 2..][..length].chunks(2);
    suites
        .map(|suite| u16::from_be_bytes(suite.try_into().unwrap()))
        .collect()
}

/// Puts these in the place of the cipher suites that it offers.
fn offering(hello: &[u8], suites: &[u16]) -> Vec<u8> {
    let old = 2 * offered(hello).len();
    let new: Vec<u8> = suites
        .iter()
        .flat_map(|suite| suite.to_be_bytes())
        .collect();
    let mut hello = hello.to_vec();
    hello.splice(SUITES + 2..SUITES + 2 + old, new.iter().copied());
    for length in [11, 15, 23, SUITES] {
        let before = usize::from(u16::from_be_bytes([hello[length], hello[length + 1]]));
        let after = u16::try_from(before - old + new.len()).unwrap();
        hello[length..length + 2].copy_from_slice(&after.to_be_bytes());
    }
    hello
}

/// The ClientHello that this client sends with the cookie of the server.
fn hello(server: &mut Sessions, setup: &Setup, now: Instant) -> Vec<u8> {
    let mut device = Device::start(HERE, setup, now);
    server.receive(device.address, &device.take_sent().remove(0), now);
    device.receive(&take_sent(server).remove(0).1, now);
    device.take_sent().remove(0)
}

/// Which of these cipher suites a new server with these credentials takes, if it takes one.
fn taken(credentials: DtlsCredentials, setup: &Setup, suites: &[u16], now: Instant) -> Option<u16> {
    let mut server = Sessions::new(DtlsConfig::default(), credentials, now);
    let hello = offering(&hello(&mut server, setup, now), suites);
    assert_eq!(offered(&hello), suites);
    server.receive(address(HERE), &hello, now);
    let sent = take_sent(&mut server);
    let answer = &sent.first()?.1;
    if answer[0] != HANDSHAKE {
        return None;
    }
    Some(suite_of(answer))
}

/// Where the cipher suite is in a ServerHello: after the headers, the version, the random and the
/// session ID.
fn suite_at(answer: &[u8]) -> usize {
    assert_eq!(message(answer).0, SERVER_HELLO);
    let at = 13 + 12 + 2 + 32;
    at + 1 + usize::from(answer[at])
}

fn suite_of(answer: &[u8]) -> u16 {
    let at = suite_at(answer);
    u16::from_be_bytes([answer[at], answer[at + 1]])
}

/// The numbers of the extensions of a ServerHello.
fn extensions_of_server(answer: &[u8]) -> Vec<usize> {
    let two = |at: usize| usize::from(u16::from_be_bytes([answer[at], answer[at + 1]]));
    // After the cipher suite and the compression method.
    let mut at = suite_at(answer) + 3;
    let end = at + 2 + two(at);
    at += 2;
    let mut numbers = Vec::new();
    while at < end {
        numbers.push(two(at));
        at += 4 + two(at + 2);
    }
    numbers
}

/// The same ClientHello with the empty extension that offers encrypt-then-MAC at its end.
fn with_encrypt_then_mac(hello: &[u8]) -> Vec<u8> {
    // After the cipher suites, and the one compression method with its length.
    let extensions = SUITES + 2 + 2 * offered(hello).len() + 2;
    let mut hello = hello.to_vec();
    hello.extend([0, u8::try_from(ENCRYPT_THEN_MAC).unwrap(), 0, 0]);
    for length in [11, 15, 23, extensions] {
        let before = u16::from_be_bytes([hello[length], hello[length + 1]]);
        hello[length..length + 2].copy_from_slice(&(before + 4).to_be_bytes());
    }
    hello
}

/// A kind of credentials.
struct Kind {
    /// Those of a server.
    credentials: fn() -> DtlsCredentials,
    client: Setup,
    cbc: u16,
    better: u16,
}

fn kinds() -> [Kind; 3] {
    [
        Kind {
            credentials: pre_shared_keys,
            client: configuration("device", &KEY, None),
            cbc: PSK_CBC,
            better: PSK_CCM_8,
        },
        Kind {
            credentials: || with_raw_public_keys(DtlsCredentials::new()),
            client: raw(&DEVICE),
            cbc: ECDSA_CBC,
            better: ECDSA_CCM_8,
        },
        Kind {
            credentials: || with_certificates(DtlsCredentials::new()),
            client: super::certificates::known(),
            cbc: ECDSA_CBC,
            better: ECDSA_CCM_8,
        },
    ]
}

#[test]
fn a_server_takes_a_cipher_suite_with_cbc_unless_it_is_told_not_to() {
    let now = Instant::now();
    for kind in kinds() {
        let suite = taken((kind.credentials)(), &kind.client, &[kind.cbc], now);
        assert_eq!(suite, Some(kind.cbc));
        let without = || (kind.credentials)().without_cbc_cipher_suites();
        assert_eq!(taken(without(), &kind.client, &[kind.cbc], now), None);
        let suites = [kind.cbc, kind.better];
        let suite = taken(without(), &kind.client, &suites, now);
        assert_eq!(suite, Some(kind.better));
    }
}

/// RFC 7366, sections 2 and 3.
#[test]
fn a_server_uses_encrypt_then_mac_when_the_client_has_it_and_the_cipher_suite_cbc() {
    let now = Instant::now();
    for kind in kinds() {
        for (suite, offers) in [
            (kind.cbc, true),
            (kind.cbc, false),
            // The others have no MAC of their own.
            (kind.better, true),
        ] {
            let credentials = (kind.credentials)();
            let mut server = Sessions::new(DtlsConfig::default(), credentials, now);
            let mut hello = offering(&hello(&mut server, &kind.client, now), &[suite]);
            assert!(!extensions(&hello).contains_key(&ENCRYPT_THEN_MAC));
            if offers {
                hello = with_encrypt_then_mac(&hello);
                assert!(extensions(&hello).contains_key(&ENCRYPT_THEN_MAC));
            }
            server.receive(address(HERE), &hello, now);
            let answer = take_sent(&mut server).remove(0).1;
            assert_eq!(suite_of(&answer), suite);
            let answered = extensions_of_server(&answer).contains(&ENCRYPT_THEN_MAC);
            assert_eq!(answered, offers && suite == kind.cbc, "{suite:x}");
        }
    }
}

#[test]
fn our_client_goes_on_with_no_server_that_was_told_it_has_only_cbc() {
    let now = Instant::now();
    for kind in kinds() {
        let mut server = Sessions::new(DtlsConfig::default(), (kind.credentials)(), now);
        let mut device = Device::start(HERE, &kind.client, now);
        server.receive(device.address, &device.take_sent().remove(0), now);
        device.receive(&take_sent(&mut server).remove(0).1, now);
        let altered = offering(&device.take_sent().remove(0), &[kind.cbc]);
        server.receive(device.address, &altered, now);
        exchange(&mut server, &mut device, now);
        assert!(device.failed.is_some() && !device.connected);
        assert_eq!(server.poll_received(), None);
    }
}

#[test]
fn a_client_with_a_better_cipher_suite_than_cbc_gets_that() {
    let now = Instant::now();
    for kind in kinds() {
        for suites in [[kind.cbc, kind.better], [kind.better, kind.cbc]] {
            let suite = taken((kind.credentials)(), &kind.client, &suites, now);
            assert_eq!(suite, Some(kind.better));
        }
    }
}

#[test]
fn a_cipher_suite_with_cbc_needs_the_credentials_that_go_with_it() {
    let now = Instant::now();
    for kind in kinds() {
        let other = if kind.cbc == PSK_CBC {
            ECDSA_CBC
        } else {
            PSK_CBC
        };
        assert_eq!(
            taken((kind.credentials)(), &kind.client, &[other], now),
            None
        );
    }
}

#[test]
fn a_server_with_cbc_has_all_the_other_cipher_suites_too() {
    let now = Instant::now();
    for kind in kinds() {
        let mut server = Sessions::new(DtlsConfig::default(), (kind.credentials)(), now);
        // What a client offers by default is all that there is.
        for suite in offered(&hello(&mut server, &kind.client, now)) {
            let answer = taken((kind.credentials)(), &kind.client, &[suite], now);
            assert_eq!(answer, Some(suite));
        }
        let mut device = Device::start(HERE, &kind.client, now);
        let peer = connect(&mut server, &mut device, now);
        assert!(works(&mut server, &mut device, &peer, now));
    }
}

#[test]
fn our_client_never_offers_cbc() {
    let now = Instant::now();
    for kind in kinds() {
        let mut server = Sessions::new(DtlsConfig::default(), (kind.credentials)(), now);
        let offered = offered(&hello(&mut server, &kind.client, now));
        assert!(offered.contains(&kind.better));
        assert!(!offered.contains(&PSK_CBC) && !offered.contains(&ECDSA_CBC));
    }
    let connector = DtlsConnector::new("example.com:5684", "device", key(&KEY)).unwrap();
    // Nor does a device take it from a server that connects to it.
    let client = &kinds()[0].client;
    let of_device = || connector.to_credentials();
    assert_eq!(taken(of_device(), client, &[PSK_CBC], now), None);
    assert_eq!(
        taken(of_device(), client, &[PSK_CCM_8], now),
        Some(PSK_CCM_8)
    );
    let error = connector.with_cipher_suites(&[PSK_CBC]).unwrap_err();
    assert_eq!(error, DtlsError::CipherSuites);
    let expected = public_key(&SERVER);
    let connector = DtlsConnector::with_raw_public_key("[::1]:5684", pair(&DEVICE), expected);
    let error = connector.unwrap().with_cipher_suites(&[ECDSA_CBC]);
    assert_eq!(error.unwrap_err(), DtlsError::CipherSuites);
}
