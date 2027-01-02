//! Handshakes with raw public keys, and those of both kinds with one server.

use std::io;

use dtls::{Credentials, Dtls, DtlsCertificate, PeerRejected, PeerVerifier, SecurityError};

use lwm2m_core::{dtls::PublicKeyIdentifier, registration::ProtocolVersion};

use super::{super::session::io_error, *};
use crate::keys::{SIGNS_CERTIFICATES, Template};

/// What an alert says of a raw public key that is not accepted. Those about certificates, such as
/// certificate_unknown, are not for these (RFC 7925, section 6).
const HANDSHAKE_FAILURE: u8 = 40;

/// That a signature is wrong (RFC 5246, section 7.2.2).
const DECRYPT_ERROR: u8 = 51;

/// The types of handshake messages.
const CERTIFICATE: u8 = 11;
const SERVER_KEY_EXCHANGE: u8 = 12;
const CERTIFICATE_VERIFY: u8 = 15;

pub const HERE: &str = "192.0.2.1:7";

/// Believes whatever server there is.
struct Anyone;

impl PeerVerifier for Anyone {
    fn verify_raw_public_key(&self, _: &[u8]) -> Result<Option<String>, PeerRejected> {
        Ok(None)
    }

    fn verify_certificate(&self, _: &[&[u8]]) -> Result<Option<String>, PeerRejected> {
        Ok(None)
    }
}

/// A client that shows this, and trusts anyone.
pub fn careless(show: impl FnOnce(Credentials) -> Credentials, now: Instant) -> Device {
    let config = configure(HandshakeParams::DEFAULT, HANDSHAKE_TIMEOUT).send_chain_not_listed(true);
    let config = Arc::new(config.build().unwrap());
    let credentials = show(Credentials::new(Arc::new(Anyone)));
    let dtls = Dtls::new_12_with_credentials(config, credentials, now).unwrap();
    Device::of(HERE, Session::of(dtls, now))
}

/// The server with raw public keys and no other.
fn server_of_raw(now: Instant) -> Sessions {
    let credentials = with_raw_public_keys(DtlsCredentials::new());
    Sessions::new(DtlsConfig::default(), credentials, now)
}

/// The alert that ended this device's handshake, if one did.
pub fn alert(device: &Device) -> Option<u8> {
    match device.failed {
        Some(dtls::Error::SecurityError(SecurityError::FatalAlert { description })) => {
            Some(description)
        }
        _ => None,
    }
}

/// What a device sends once it has the hello of the server, with which its handshake would be done.
pub fn flight(server: &mut Sessions, device: &mut Device, now: Instant) -> Vec<u8> {
    for _ in 0..2 {
        for datagram in device.take_sent() {
            server.receive(device.address, &datagram, now);
        }
        for (_, datagram) in take_sent(server) {
            device.receive(&datagram, now);
        }
    }
    assert!(server.poll_timeout().is_some());
    device.take_sent().concat()
}

/// Goes on until there is nothing more to wait for, and checks that nobody has connected.
pub fn never_connects(server: &mut Sessions, device: &mut Device, now: Instant) {
    let mut time = now;
    exchange(server, device, time);
    while device.failed.is_none() && time < now + HANDSHAKE_TIMEOUT {
        time = device.session.timeout;
        let output = device.session.handle_timeout(time);
        device.take(output);
        exchange(server, device, time);
    }
    assert!(!device.connected);
    server.handle_timeout(now + HANDSHAKE_TIMEOUT * 2);
    assert_eq!(server.poll_timeout(), None);
    assert_eq!(server.poll_received(), None);
}

#[test]
fn a_client_and_a_server_talk_with_raw_public_keys() {
    let now = Instant::now();
    for (keys, name) in [(&DEVICE, "device"), (&P384, "p384")] {
        let mut server = server_of_raw(now);
        let mut device = Device::start(HERE, &raw(keys), now);
        let peer = connect(&mut server, &mut device, now);
        assert_eq!(peer.identity(), DtlsIdentity::RawPublicKey(&keys.public()));
        assert_eq!(peer.endpoint(), Some(name));
        assert!(works(&mut server, &mut device, &peer, now));
    }
}

/// RFC 7252, section 9.1.3.2.1.
#[test]
fn a_client_and_a_server_can_know_each_other_by_the_identifiers_of_their_keys() {
    let now = Instant::now();
    let identifier = |keys: &Keys| PublicKeyIdentifier::sha_256_120(&keys.public());
    let server = || {
        let known = identifier(&DEVICE);
        let credentials = DtlsCredentials::new().with_raw_public_keys(pair(&SERVER), move |key| {
            (PublicKeyIdentifier::sha_256_120(key) == known).then(|| "device".to_owned())
        });
        Sessions::new(DtlsConfig::default(), credentials, now)
    };
    let device = |own, of| {
        let connector = DtlsConnector::with_public_key_identifier("192.0.2.9:5684", pair(own), of);
        Device::start(
            HERE,
            &connector.unwrap().setup(ProtocolVersion::V1_1, None),
            now,
        )
    };
    let mut right = device(&DEVICE, identifier(&SERVER));
    let mut one = server();
    let peer = connect(&mut one, &mut right, now);
    assert_eq!(peer.endpoint(), Some("device"));
    for (own, of) in [(&OTHER, &SERVER), (&DEVICE, &OTHER)] {
        let mut wrong = device(own, identifier(of));
        exchange(&mut server(), &mut wrong, now);
        assert!(!wrong.connected);
    }
}

#[test]
fn a_client_whose_raw_public_key_is_not_known_is_told_so_at_once() {
    let now = Instant::now();
    for mut server in [
        server_of_raw(now),
        server_of_both(DtlsConfig::default(), now),
    ] {
        let mut device = Device::start(HERE, &raw(&OTHER), now);
        exchange(&mut server, &mut device, now);
        assert_eq!(alert(&device), Some(HANDSHAKE_FAILURE));
        assert!(!device.connected);
        // Nothing is left of it.
        assert_eq!(server.poll_timeout(), None);
    }
}

#[test]
fn a_client_refuses_a_server_with_another_raw_public_key() {
    let now = Instant::now();
    let mut server = server_of_raw(now);
    let setup = client(Proof::RawPublicKey(
        pair(&DEVICE),
        Stored::PublicKey(public_key(&OTHER)),
    ));
    let mut device = Device::start(HERE, &setup, now);
    let mut alerts = Vec::new();
    while device.failed.is_none() {
        for datagram in device.take_sent() {
            server.receive(device.address, &datagram, now);
        }
        for (_, datagram) in take_sent(&mut server) {
            device.receive(&datagram, now);
        }
    }
    for datagram in device.take_sent() {
        alerts.extend(records(&datagram).map(|record| record.fragment.to_vec()));
    }
    assert!(!device.connected);
    // It is fatal, and is all that the server gets: not even who the client is.
    assert_eq!(alerts, [[2, HANDSHAKE_FAILURE]]);
    let error = io_error(device.failed.take().unwrap());
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
}

#[test]
fn a_public_key_without_its_private_key_is_of_no_use() {
    let now = Instant::now();
    let mut server = server_of_both(DtlsConfig::default(), now);
    let mut device = Device::start(HERE, &raw(&DEVICE), now);
    // Whoever has seen a handshake can show the public key, and has to sign with some other key.
    let mut flight = flight(&mut server, &mut device, now);
    damage_signature(&mut flight, CERTIFICATE_VERIFY);
    server.receive(device.address, &flight, now);
    for (_, datagram) in take_sent(&mut server) {
        device.receive(&datagram, now);
    }
    assert!(!device.connected);
    assert_eq!(alert(&device), Some(DECRYPT_ERROR));
    assert_eq!(server.poll_timeout(), None);
}

/// Changes the end of the message of this type, where its signature is.
fn damage_signature(flight: &mut [u8], message: u8) {
    let mut at = 0;
    loop {
        let length = u16::from_be_bytes([flight[at + 11], flight[at + 12]]);
        let end = at + 13 + usize::from(length);
        if flight[at + 13] == message {
            flight[end - 1] ^= 1;
            return;
        }
        at = end;
    }
}

#[test]
fn a_server_with_the_public_key_of_another_is_refused() {
    let now = Instant::now();
    let mut server = server_of_raw(now);
    let mut device = Device::start(HERE, &raw(&DEVICE), now);
    for datagram in device.take_sent() {
        server.receive(device.address, &datagram, now);
    }
    for (_, datagram) in take_sent(&mut server) {
        device.receive(&datagram, now);
    }
    for datagram in device.take_sent() {
        server.receive(device.address, &datagram, now);
    }
    let sent = take_sent(&mut server).into_iter();
    let mut flight = sent.flat_map(|(_, datagram)| datagram).collect::<Vec<_>>();
    damage_signature(&mut flight, SERVER_KEY_EXCHANGE);
    device.receive(&flight, now);
    assert!(!device.connected);
    // The server is told why, in an alert that is fatal.
    let sent = device.take_sent().concat();
    let sent: Vec<_> = records(&sent).map(|record| record.fragment).collect();
    assert_eq!(sent, [[2, DECRYPT_ERROR]]);
    let error = io_error(device.failed.take().unwrap());
    assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
}

#[test]
fn a_client_with_a_certificate_is_refused() {
    let now = Instant::now();
    // Nobody looks at what is in it: a server that does not take any refuses first.
    let show = |credentials: Credentials| {
        credentials.with_certificate(DtlsCertificate {
            certificate: DEVICE.public(),
            private_key: DEVICE.private(),
        })
    };
    let mut device = careless(show, now);
    let mut server = server_of_both(DtlsConfig::default(), now);
    never_connects(&mut server, &mut device, now);
}

#[test]
fn a_client_that_shows_no_raw_public_key_is_refused() {
    let now = Instant::now();
    let mut server = server_of_both(DtlsConfig::default(), now);
    let mut device = Device::start(HERE, &raw(&DEVICE), now);
    // This starts with a Certificate. In place of that comes one with nothing in it (RFC 5246,
    // section 7.4.6).
    let flight = flight(&mut server, &mut device, now);
    let first = records(&flight).next().unwrap();
    assert_eq!(first.fragment[0], CERTIFICATE);
    let mut empty = [&flight[..13], &first.fragment[..12], &[0; 3]].concat();
    for length in [12, 13 + 3, 13 + 11] {
        empty[length] = if length == 12 { 12 + 3 } else { 3 };
    }
    server.receive(device.address, &empty, now);
    for (_, datagram) in take_sent(&mut server) {
        device.receive(&datagram, now);
    }
    assert!(!device.connected && device.failed.is_some());
    assert_eq!(server.poll_timeout(), None);
}

#[test]
fn a_client_and_a_server_with_nothing_in_common_do_not_connect() {
    let now = Instant::now();
    let mut device = Device::new(HERE, "device", now);
    never_connects(&mut server_of_raw(now), &mut device, now);
    let mut device = Device::start(HERE, &raw(&DEVICE), now);
    let mut without = server(DtlsConfig::default(), now);
    never_connects(&mut without, &mut device, now);

    // Nobody is trusted unless the application says so.
    for setup in [raw(&DEVICE), configuration("device", &KEY, None)] {
        let mut server = Sessions::new(DtlsConfig::default(), DtlsCredentials::new(), now);
        let mut device = Device::start(HERE, &setup, now);
        never_connects(&mut server, &mut device, now);
    }
}

#[test]
fn a_server_takes_both_kinds_of_keys_on_one_port() {
    let now = Instant::now();
    let mut server = server_of_both(DtlsConfig::default(), now);
    let mut shared = Device::new("192.0.2.1:7", "device", now);
    let mut raw = Device::start("192.0.2.1:8", &raw(&DEVICE), now);
    // Their handshakes are under way at the same time: this one has a cookie, and the server's
    // hello.
    for _ in 0..2 {
        for datagram in shared.take_sent() {
            server.receive(shared.address, &datagram, now);
        }
        for (_, datagram) in take_sent(&mut server) {
            shared.receive(&datagram, now);
        }
    }
    assert!(!shared.connected && !shared.sent.is_empty());
    let with_raw = connect(&mut server, &mut raw, now);
    let with_shared = connect(&mut server, &mut shared, now);

    // They have the same name, and are still two peers.
    assert_eq!(with_raw.endpoint(), with_shared.endpoint());
    assert_ne!(with_raw.identity(), with_shared.identity());
    assert!(works(&mut server, &mut shared, &with_shared, now));
    assert!(works(&mut server, &mut raw, &with_raw, now));
}

#[test]
fn a_raw_public_key_is_not_the_pre_shared_key_with_those_bytes_as_its_identity() {
    let now = Instant::now();
    // An identity may be any bytes, and here it is the public key of another client.
    let keys = |_: &[u8]| Some(key(&KEY));
    let credentials = with_raw_public_keys(DtlsCredentials::new().with_pre_shared_keys(keys));
    let mut server = Sessions::new(DtlsConfig::default(), credentials, now);
    let mut raw = Device::start("192.0.2.1:8", &raw(&DEVICE), now);
    let with_raw = connect(&mut server, &mut raw, now);
    let setup = client(Proof::PreSharedKey(DEVICE.public(), key(&KEY)));
    let mut shared = Device::start("192.0.2.1:7", &setup, now);
    let with_shared = connect(&mut server, &mut shared, now);

    assert_ne!(with_raw.identity(), with_shared.identity());
    assert_eq!(with_shared.endpoint(), None);
    // The session of the first has not been replaced.
    assert_eq!(server.current(&with_raw), Some(with_raw.clone()));
    assert!(works(&mut server, &mut raw, &with_raw, now));
    assert!(works(&mut server, &mut shared, &with_shared, now));
}

#[test]
fn a_client_with_a_raw_public_key_that_moves_has_one_session() {
    let now = Instant::now();
    let mut server = server_of_both(DtlsConfig::default(), now);
    let mut device = Device::start("192.0.2.1:7", &raw(&DEVICE), now);
    let before = connect(&mut server, &mut device, now);
    let mut moved = Device::start("198.51.100.1:7", &raw(&DEVICE), now);
    let after = connect(&mut server, &mut moved, now);
    assert_eq!(server.current(&before), Some(after.clone()));
    assert!(server.send(&before, b"late", now).is_err());
    assert!(works(&mut server, &mut moved, &after, now));
}

#[test]
fn a_public_key_has_a_kind_that_dtls_has_here() {
    assert_eq!(public_key(&DEVICE).as_der(), DEVICE.public());
    let mut damaged = DEVICE.public();
    *damaged.last_mut().unwrap() ^= 1;
    let short = DEVICE.public()[..90].to_vec();
    for wrong in [Vec::new(), short, damaged, crate::keys::ed25519()] {
        assert_eq!(RawPublicKey::new(wrong), Err(DtlsError::PublicKey));
    }
}

#[test]
fn a_private_key_goes_with_its_public_key() {
    let attempt = |public: &Keys, private: Vec<u8>| {
        RawKeyPair::new(public_key(public), private)
            .map(|_| ())
            .unwrap_err()
    };
    assert_eq!(attempt(&DEVICE, SERVER.private()), DtlsError::KeyPair);
    assert_eq!(attempt(&DEVICE, P384.private()), DtlsError::KeyPair);
    assert_eq!(attempt(&P384, DEVICE.private()), DtlsError::KeyPair);
    assert_eq!(attempt(&DEVICE, Vec::new()), DtlsError::PrivateKey);
    assert_eq!(attempt(&DEVICE, DEVICE.public()), DtlsError::PrivateKey);
    let half = DEVICE.private()[..60].to_vec();
    assert_eq!(attempt(&DEVICE, half), DtlsError::PrivateKey);
}

#[test]
fn a_raw_public_key_that_is_a_compressed_point_is_not_shown() {
    // It is a key, and the server may have it in that form to compare with.
    let compressed = RawPublicKey::new(DEVICE.compressed()).unwrap();
    let result = RawKeyPair::new(compressed, DEVICE.private());
    assert_eq!(result.unwrap_err(), DtlsError::CompressedKey);
}

/// The key pairs let none of these through.
#[test]
fn what_the_library_does_not_show_is_wrong_input() {
    let compressed = Template::new("device", &DEVICE).with_public_key(DEVICE.compressed());
    let forbidden = Template::new("device", &DEVICE).usage(SIGNS_CERTIFICATES);
    let certified = |template: Template| dtls::DtlsCertificate {
        certificate: template.self_signed(&DEVICE),
        private_key: DEVICE.private(),
    };
    let new = || Credentials::new(Arc::new(Anyone));
    for credentials in [
        new(),
        new().with_raw_public_key(DEVICE.compressed(), DEVICE.private()),
        new().with_certificate(certified(compressed)),
        new().with_certificate(certified(forbidden)),
    ] {
        let config = Arc::new(
            configure(HandshakeParams::DEFAULT, HANDSHAKE_TIMEOUT)
                .build()
                .unwrap(),
        );
        let result = Dtls::new_12_with_credentials(config, credentials, Instant::now());
        let error = io_error(result.map(drop).unwrap_err());
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput, "{error}");
    }
}

#[test]
fn a_private_key_is_not_in_what_is_printed() {
    let own = pair(&DEVICE);
    let connector =
        DtlsConnector::with_raw_public_key("example.com:5684", own.clone(), public_key(&SERVER));
    let credentials = with_raw_public_keys(pre_shared_keys());
    let text = format!("{own:?} {connector:?} {credentials:?}");
    for keys in [&DEVICE, &SERVER] {
        // The key itself comes before a copy of the public key, which is at the end.
        let (private, public) = (keys.private(), keys.public());
        let end = private.windows(8).position(|part| part == &public[27..35]);
        let middle = &private[end.unwrap() - 34..][..8];
        let hex: String = middle.iter().map(|byte| format!("{byte:02x}")).collect();
        let list = format!("{middle:?}");
        assert!(!text.contains(&hex), "{text}");
        assert!(!text.contains(list.trim_matches(['[', ']'])), "{text}");
    }
}
