//! Handshakes with certificates.

use std::io;

use lwm2m_core::{
    bootstrap::{CertificateUsage, Matching},
    registration::ProtocolVersion,
};
use sha2::Digest;

use super::{
    super::session::io_error,
    raw_public_keys::{HERE, alert, careless, flight, never_connects},
    *,
};
use crate::keys::{SIGNS, SIGNS_CERTIFICATES, Template};

/// What an alert says of a certificate that is not accepted (RFC 5246, section 7.2.2).
const BAD_CERTIFICATE: u8 = 42;
const CERTIFICATE_UNKNOWN: u8 = 46;
const DECRYPT_ERROR: u8 = 51;

const CERTIFICATE_VERIFY: u8 = 15;

fn certificate(der: Vec<u8>) -> Certificate {
    Certificate::new(der).unwrap()
}

/// A certificate that nobody else has signed.
pub fn own(subject: &str, keys: &Keys) -> CertificateKeyPair {
    let certificate = certificate(Template::new(subject, keys).self_signed(keys));
    CertificateKeyPair::new(certificate, keys.private()).unwrap()
}

/// As Leshan makes its own: also that of an authority.
pub fn servers() -> CertificateKeyPair {
    let template = Template::new("localhost", &SERVER).authority();
    let certificate = certificate(template.self_signed(&SERVER));
    CertificateKeyPair::new(certificate, SERVER.private()).unwrap()
}

/// Knows two devices, by their certificates.
pub fn with_certificates(credentials: DtlsCredentials) -> DtlsCredentials {
    let known = [
        (own("my device", &DEVICE), "device"),
        (own("my p384", &P384), "p384"),
    ];
    credentials.with_certificates(servers(), move |shown| {
        let found = (known.iter()).find(|(known, _)| known.certificate() == shown);
        found.map(|(_, name)| (*name).to_owned())
    })
}

fn server_of_certificates(now: Instant) -> Sessions {
    let credentials = with_certificates(DtlsCredentials::new());
    Sessions::new(DtlsConfig::default(), credentials, now)
}

fn server_of_all(now: Instant) -> Sessions {
    let credentials = with_certificates(with_raw_public_keys(pre_shared_keys()));
    Sessions::new(DtlsConfig::default(), credentials, now)
}

fn expects(own: CertificateKeyPair, server: impl Into<ServerCertificate>) -> Setup {
    let verifier = server.into().verifier("localhost").unwrap();
    client(Proof::Certificate(own, verifier))
}

/// A client that expects the certificate of the server.
fn setup(own: CertificateKeyPair) -> Setup {
    expects(own, servers().certificate().clone())
}

/// LwM2M 1.0.2, section 7.1.9, and LwM2M Transport 1.1, section 5.2.8.3.
#[test]
fn a_client_of_lwm2m_1_0_also_compares_the_name_of_a_server_that_it_knows_in_full() {
    let now = Instant::now();
    let known = servers().certificate().clone();
    let hash = sha2::Sha256::digest(known.as_der()).to_vec();
    let usage = CertificateUsage::DomainIssuedCertificate;
    let hash = ServerCertificate::new(usage, Matching::Sha256, hash).unwrap();
    // The name in the certificate is "localhost".
    for expected in [known.into(), hash] {
        let of = |host: &str| {
            let own = own("my device", &DEVICE);
            DtlsConnector::with_certificate(host, own, expected.clone()).unwrap()
        };
        let named = |host: &str, name: &str| of(host).with_server_name(name).unwrap();
        let (v1_0, v1_1) = (ProtocolVersion::V1_0, ProtocolVersion::V1_1);
        for (connector, version, connects) in [
            (of("localhost:5684"), v1_0, true),
            (of("192.0.2.9:5684"), v1_0, false),
            (of("other.example.com:5684"), v1_0, false),
            (named("192.0.2.9:5684", "localhost"), v1_0, true),
            (named("localhost:5684", "other"), v1_0, false),
            (of("192.0.2.9:5684"), v1_1, true),
        ] {
            let mut server = server_of_certificates(now);
            let mut device = Device::start(HERE, &connector.setup(version, None), now);
            exchange(&mut server, &mut device, now);
            assert_eq!(device.connected, connects, "{connector:?}, {version:?}");
            assert_eq!(device.failed.is_some(), !connects);
        }
    }
}

/// One of the devices that the server knows.
#[cfg(feature = "cbc")]
pub fn known() -> Setup {
    setup(own("my device", &DEVICE))
}

#[test]
fn a_client_and_a_server_talk_with_certificates() {
    let now = Instant::now();
    for (own, name) in [
        (own("my device", &DEVICE), "device"),
        (own("my p384", &P384), "p384"),
    ] {
        let mut server = server_of_certificates(now);
        let mut device = Device::start(HERE, &setup(own.clone()), now);
        let peer = connect(&mut server, &mut device, now);
        let identity = DtlsIdentity::Certificate(own.certificate());
        assert_eq!(peer.identity(), identity);
        // What the application says, and not what is in the certificate.
        assert_eq!(peer.endpoint(), Some(name));
        assert!(works(&mut server, &mut device, &peer, now));
    }
}

#[test]
fn a_client_whose_certificate_is_not_known_is_told_so_at_once() {
    let now = Instant::now();
    // The second has the name of one that is known, and the third its key: neither says that it is
    // that one.
    for stranger in [
        own("other", &OTHER),
        own("my device", &OTHER),
        own("my device ", &DEVICE),
    ] {
        for mut server in [server_of_certificates(now), server_of_all(now)] {
            let mut device = Device::start(HERE, &setup(stranger.clone()), now);
            exchange(&mut server, &mut device, now);
            assert_eq!(alert(&device), Some(CERTIFICATE_UNKNOWN));
            assert!(!device.connected);
            // Nothing is left of it.
            assert_eq!(server.poll_timeout(), None);
        }
    }
}

#[test]
fn a_client_refuses_a_server_with_another_certificate() {
    let now = Instant::now();
    // The first is the same but for the bit of an authority, and has the same key.
    for expected in [own("localhost", &SERVER), own("other", &OTHER)] {
        let mut server = server_of_certificates(now);
        let expected = expected.certificate().clone();
        let setup = expects(own("my device", &DEVICE), expected);
        let mut device = Device::start(HERE, &setup, now);
        while device.failed.is_none() {
            for datagram in device.take_sent() {
                server.receive(device.address, &datagram, now);
            }
            for (_, datagram) in take_sent(&mut server) {
                device.receive(&datagram, now);
            }
        }
        // The server gets the alert, and not who the client is.
        let sent = device.take_sent().concat();
        let sent: Vec<_> = records(&sent).map(|record| record.fragment).collect();
        assert_eq!(sent, [[2, CERTIFICATE_UNKNOWN]]);
        assert!(!device.connected);
        let error = io_error(device.failed.take().unwrap());
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }
}

#[test]
fn a_certificate_without_its_private_key_is_of_no_use() {
    let now = Instant::now();
    let mut server = server_of_all(now);
    let mut device = Device::start(HERE, &setup(own("my device", &DEVICE)), now);
    // Whoever has seen a handshake can show the certificate, and has to sign with some other key.
    let mut flight = flight(&mut server, &mut device, now);
    let verify = (records(&flight))
        .find(|record| record.fragment[0] == CERTIFICATE_VERIFY)
        .unwrap()
        .fragment
        .to_vec();
    let at = (flight.windows(verify.len())).position(|part| part == verify);
    flight[at.unwrap() + verify.len() - 1] ^= 1;
    server.receive(device.address, &flight, now);
    for (_, datagram) in take_sent(&mut server) {
        device.receive(&datagram, now);
    }
    assert!(!device.connected);
    assert_eq!(alert(&device), Some(DECRYPT_ERROR));
    assert_eq!(server.poll_timeout(), None);
}

#[test]
fn what_is_no_certificate_is_refused() {
    let now = Instant::now();
    let whole = Template::new("my device", &DEVICE).self_signed(&DEVICE);
    let truncated = whole[..whole.len() - 1].to_vec();
    for shown in [DEVICE.public(), truncated] {
        let show = |credentials: dtls::Credentials| {
            credentials.with_certificate(dtls::DtlsCertificate {
                certificate: shown,
                private_key: DEVICE.private(),
            })
        };
        let mut server = server_of_certificates(now);
        let mut device = careless(show, now);
        exchange(&mut server, &mut device, now);
        assert!(!device.connected);
        assert_eq!(alert(&device), Some(BAD_CERTIFICATE));
        assert_eq!(server.poll_timeout(), None);
    }
}

#[test]
fn a_client_and_a_server_with_other_kinds_of_credentials_do_not_connect() {
    let now = Instant::now();
    let mut with_certificate = Device::start(HERE, &setup(own("my device", &DEVICE)), now);
    let mut without = server_of_both(DtlsConfig::default(), now);
    never_connects(&mut without, &mut with_certificate, now);
    // This has the key that is in the certificate of one that is known.
    let mut with_raw = Device::start(HERE, &raw(&DEVICE), now);
    never_connects(&mut server_of_certificates(now), &mut with_raw, now);
}

#[test]
fn a_server_takes_every_kind_of_credentials_on_one_port() {
    let now = Instant::now();
    let mut server = server_of_all(now);
    let mut devices = [
        Device::new("192.0.2.1:7", "device", now),
        Device::start("192.0.2.1:8", &raw(&DEVICE), now),
        Device::start("192.0.2.1:9", &setup(own("my device", &DEVICE)), now),
    ];
    let peers = devices
        .each_mut()
        .map(|device| connect(&mut server, device, now));
    // They have the same name, and two of them the same key, and are still three peers.
    for (device, peer) in devices.iter_mut().zip(&peers) {
        assert_eq!(peer.endpoint(), Some("device"));
        assert!(works(&mut server, device, peer, now));
    }
}

#[test]
fn a_client_with_a_certificate_that_moves_has_one_session() {
    let now = Instant::now();
    let mut server = server_of_certificates(now);
    let setup = setup(own("my device", &DEVICE));
    let mut device = Device::start("192.0.2.1:7", &setup, now);
    let before = connect(&mut server, &mut device, now);
    let mut moved = Device::start("198.51.100.1:7", &setup, now);
    let after = connect(&mut server, &mut moved, now);
    assert_eq!(server.current(&before), Some(after.clone()));
    assert!(server.send(&before, b"late", now).is_err());
    assert!(works(&mut server, &mut moved, &after, now));
}

#[test]
fn a_certificate_has_a_key_of_a_kind_that_dtls_has_here() {
    let der = Template::new("my device", &DEVICE).self_signed(&DEVICE);
    let known = certificate(der.clone());
    assert_eq!(known.as_der(), der);
    assert_eq!(known.public_key(), &public_key(&DEVICE));

    let with_key = |key: Vec<u8>| {
        let at = der.windows(91).position(|part| part == DEVICE.public());
        let at = at.unwrap();
        [&der[..at], &key, &der[at + 91..]].concat()
    };
    let mut off_the_curve = DEVICE.public();
    *off_the_curve.last_mut().unwrap() ^= 1;
    let longer = [&der[..], &[0]].concat();
    let mut version_2 = der.clone();
    let version = der.windows(5).position(|part| part == [0xA0, 3, 2, 1, 2]);
    version_2[version.unwrap() + 4] = 1;
    for wrong in [
        Vec::new(),
        DEVICE.public(),
        longer,
        with_key(off_the_curve),
        with_key(crate::keys::ed25519()),
        version_2,
    ] {
        assert_eq!(Certificate::new(wrong), Err(DtlsError::Certificate));
    }
}

#[test]
fn a_damaged_certificate_is_no_reason_to_panic() {
    // Whoever connects can send anything.
    let der = Template::new("my device", &DEVICE).self_signed(&DEVICE);
    for at in 0..der.len() {
        assert!(Certificate::new(&der[..at]).is_err());
        for bit in 0..8 {
            let mut damaged = der.clone();
            damaged[at] ^= 1 << bit;
            let _ = Certificate::new(damaged).map(|certificate| format!("{certificate:?}"));
        }
    }
}

#[test]
fn a_private_key_goes_with_its_certificate() {
    let certificate = own("my device", &DEVICE).certificate().clone();
    for (private, expected) in [
        (OTHER.private(), DtlsError::KeyPair),
        (P384.private(), DtlsError::KeyPair),
        (DEVICE.public(), DtlsError::PrivateKey),
    ] {
        let result = CertificateKeyPair::new(certificate.clone(), private);
        assert_eq!(result.unwrap_err(), expected);
    }
}

#[test]
fn a_certificate_is_only_shown_when_its_key_can_sign_a_handshake() {
    let result = |template: Template| {
        let certificate = certificate(template.self_signed(&DEVICE));
        CertificateKeyPair::new(certificate, DEVICE.private()).map(drop)
    };
    let template = || Template::new("my device", &DEVICE);
    assert_eq!(result(template().usage(SIGNS)), Ok(()));
    assert_eq!(
        result(template().usage(SIGNS_CERTIFICATES)),
        Err(DtlsError::KeyUsage)
    );
    let compressed = template().with_public_key(DEVICE.compressed());
    assert_eq!(result(compressed), Err(DtlsError::CompressedKey));
}

#[test]
fn the_private_key_of_a_certificate_is_not_in_what_is_printed() {
    let own = own("my device", &DEVICE);
    let server = servers().certificate().clone();
    let connector = DtlsConnector::with_certificate("example.com:5684", own.clone(), server);
    let credentials = with_certificates(DtlsCredentials::new());
    let text = format!("{own:?} {connector:?} {credentials:?}");
    // It says whose they are.
    assert!(text.contains("CN=my device") && text.contains("CN=localhost"));
    for keys in [&DEVICE, &SERVER] {
        let private = keys.private();
        let at = private.windows(4).position(|part| part == [1, 1, 4, 32]);
        let part = &private[at.unwrap() + 4..][..8];
        let hex: String = part.iter().map(|byte| format!("{byte:02x}")).collect();
        let list = format!("{part:?}");
        assert!(!text.contains(&hex), "{text}");
        assert!(!text.contains(list.trim_matches(['[', ']'])), "{text}");
    }
}

#[test]
fn a_handshake_with_large_certificates_survives_a_bad_network() {
    let now = Instant::now();
    let large = |name: &str, keys: &Keys| {
        let der = Template::new(name, keys).padded(2500).self_signed(keys);
        CertificateKeyPair::new(certificate(der), keys.private()).unwrap()
    };
    let (client, server) = (large("my device", &DEVICE), large("server", &SERVER));
    let setup = expects(client, server.certificate().clone());
    let credentials =
        DtlsCredentials::new().with_certificates(server, |_| Some("device".to_owned()));
    let server = Sessions::new(DtlsConfig::default(), credentials, now);
    let connected = connected_over_a_bad_network(server, &setup);
    assert!(connected > RUNS * 9 / 10, "{connected}");
}
