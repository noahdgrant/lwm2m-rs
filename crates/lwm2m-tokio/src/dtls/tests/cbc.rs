//! The cipher suites with CBC. Our client cannot use them, so here a server only says which one it
//! takes. In `tests/interop` Leshan's client goes on with it.

use super::{certificates::with_certificates, raw_public_keys::HERE, *};

const PSK_CBC: u16 = 0x00AE;
const ECDSA_CBC: u16 = 0xC023;
const PSK_CCM_8: u16 = 0xC0A8;
const ECDSA_CCM_8: u16 = 0xC0AE;

const SERVER_HELLO: u8 = 2;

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
    assert_eq!(message(answer).0, SERVER_HELLO);
    // After the headers, the version, the random and the session ID.
    let at = 13 + 12 + 2 + 32;
    let at = at + 1 + usize::from(answer[at]);
    Some(u16::from_be_bytes([answer[at], answer[at + 1]]))
}

/// A kind of credentials.
struct Kind {
    /// Those of a server.
    credentials: fn() -> DtlsCredentials,
    client: Setup,
    cbc: u16,
    better: u16,
}

impl Kind {
    /// Of a server that takes the cipher suites with CBC too.
    fn with_cbc(&self) -> DtlsCredentials {
        (self.credentials)().with_weak_cbc_cipher_suites()
    }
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
fn a_server_takes_a_cipher_suite_with_cbc_only_when_it_is_told_to() {
    let now = Instant::now();
    for kind in kinds() {
        let not_told = (kind.credentials)();
        assert_eq!(taken(not_told, &kind.client, &[kind.cbc], now), None);
        let suite = taken(kind.with_cbc(), &kind.client, &[kind.cbc], now);
        assert_eq!(suite, Some(kind.cbc));
    }
}

#[test]
fn a_client_with_a_better_cipher_suite_than_cbc_gets_that() {
    let now = Instant::now();
    for kind in kinds() {
        for suites in [[kind.cbc, kind.better], [kind.better, kind.cbc]] {
            let suite = taken(kind.with_cbc(), &kind.client, &suites, now);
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
        assert_eq!(taken(kind.with_cbc(), &kind.client, &[other], now), None);
    }
}

#[test]
fn a_server_with_cbc_has_all_the_other_cipher_suites_too() {
    let now = Instant::now();
    for kind in kinds() {
        let mut server = Sessions::new(DtlsConfig::default(), kind.with_cbc(), now);
        // What a client offers by default is all that there is.
        for suite in offered(&hello(&mut server, &kind.client, now)) {
            let answer = taken(kind.with_cbc(), &kind.client, &[suite], now);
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
        let mut server = Sessions::new(DtlsConfig::default(), kind.with_cbc(), now);
        let offered = offered(&hello(&mut server, &kind.client, now));
        assert!(offered.contains(&kind.better));
        assert!(!offered.contains(&PSK_CBC) && !offered.contains(&ECDSA_CBC));
    }
    let connector = DtlsConnector::new("example.com:5684", "device", key(&KEY)).unwrap();
    let error = connector.with_cipher_suites(&[PSK_CBC]).unwrap_err();
    assert_eq!(error, DtlsError::CipherSuites);
    let expected = public_key(&SERVER);
    let connector = DtlsConnector::with_raw_public_key("[::1]:5684", pair(&DEVICE), expected);
    let error = connector.unwrap().with_cipher_suites(&[ECDSA_CBC]);
    assert_eq!(error.unwrap_err(), DtlsError::CipherSuites);
}
