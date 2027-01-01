//! What RFC 7925, the profile of DTLS for small devices, asks of each message.

use lwm2m_core::bootstrap::{CertificateUsage, Matching};

use super::{
    certificates::{own, servers},
    raw_public_keys::HERE,
    *,
};
use crate::keys::Template;

/// Numbers of extensions (RFC 6066, section 1.1; RFC 6520, section 2; RFC 7366, section 2).
const TRUSTED_CA_KEYS: usize = 3;
const TRUNCATED_HMAC: usize = 4;
const HEARTBEAT: usize = 15;
const ENCRYPT_THEN_MAC: usize = 22;
/// RFC 5246, section 7.4.1.4.
const SIGNATURE_ALGORITHMS: usize = 13;

fn proofs() -> [Proof; 3] {
    let expected = ServerCertificate::from(servers().certificate().clone());
    [
        Proof::PreSharedKey(b"device".into(), key(&KEY)),
        Proof::RawPublicKey(pair(&DEVICE), Stored::PublicKey(public_key(&SERVER))),
        Proof::Certificate(
            own("my device", &DEVICE),
            expected.verifier("localhost").unwrap(),
        ),
    ]
}

fn server_of_all(now: Instant) -> Sessions {
    let credentials = certificates::with_certificates(with_raw_public_keys(pre_shared_keys()));
    Sessions::new(DtlsConfig::default(), credentials, now)
}

/// Connects the two, and gives the datagrams that both have sent.
fn connects(server: &mut Sessions, device: &mut Device, now: Instant) -> Vec<Vec<u8>> {
    let mut all = Vec::new();
    loop {
        let up = device.take_sent();
        for datagram in &up {
            server.receive(device.address, datagram, now);
        }
        let down = take_sent(server).into_iter().map(|(_, datagram)| datagram);
        let down: Vec<_> = down.collect();
        for datagram in &down {
            device.receive(datagram, now);
        }
        if up.is_empty() && down.is_empty() {
            assert!(device.connected, "{:?}", device.failed);
            return all;
        }
        all.extend(up);
        all.extend(down);
    }
}

/// RFC 7925, section 4.2: nothing is taken to be text, and the application gets each byte.
#[test]
fn an_identity_is_the_bytes_that_the_client_has_sent() {
    let now = Instant::now();
    let identities = [&b"Device "[..], b"device", &[0xFF, 0, b'D', 0x80]];
    let asked = Arc::new(Mutex::new(Vec::new()));
    let noted = Arc::clone(&asked);
    let credentials = DtlsCredentials::new().with_pre_shared_keys(move |identity| {
        noted.lock().unwrap().push(identity.to_vec());
        Some(key(&KEY))
    });
    let mut server = Sessions::new(DtlsConfig::default(), credentials, now);
    for identity in identities {
        let setup = client(Proof::PreSharedKey(identity.into(), key(&KEY)));
        let peer = connect(&mut server, &mut Device::start(HERE, &setup, now), now);
        assert_eq!(peer.identity(), DtlsIdentity::PreSharedKey(identity));
        assert_eq!(peer.endpoint(), str::from_utf8(identity).ok());
        let asked = std::mem::take(&mut *asked.lock().unwrap());
        assert!(!asked.is_empty() && asked.iter().all(|it| it == identity));
    }
}

/// RFC 7925, sections 4.4.6, 5, 8, 10, 13 and 18.
#[test]
fn a_client_offers_what_the_profile_has_and_not_what_it_rules_out() {
    for proof in proofs() {
        let has_signatures = !matches!(proof, Proof::PreSharedKey(..));
        let hello = Device::start(HERE, &client(proof), Instant::now()).take_sent();
        let hello = hello.concat();
        // DTLS 1.2, after the headers of the record and of the message.
        assert_eq!(hello[13 + 12..][..2], [254, 253]);
        // No compression, which comes after the random, no session ID, no cookie and the cipher suites.
        let suites = 13 + 12 + 2 + 32 + 2;
        let length = usize::from(u16::from_be_bytes([hello[suites], hello[suites + 1]]));
        assert_eq!(hello[suites + 2 + length..][..2], [1, 0]);

        let extensions = extensions(&hello);
        for ruled_out in [TRUSTED_CA_KEYS, TRUNCATED_HMAC, HEARTBEAT, ENCRYPT_THEN_MAC] {
            assert!(!extensions.contains_key(&ruled_out), "{ruled_out}");
        }
        if has_signatures {
            let listed: Vec<_> = extensions[&SIGNATURE_ALGORITHMS][2..].chunks(2).collect();
            // ECDSA with SHA-256, and nothing but ECDSA with that or a stronger hash.
            assert!(listed.contains(&&[4, 3][..]), "{listed:?}");
            let is_strong = |pair: &&[u8]| matches!(pair, [4..=6, 3]);
            assert!(listed.iter().all(is_strong), "{listed:?}");
        }
    }
}

/// RFC 7925, sections 4.2, 4.3, 4.4 and 9. Each client offers it, and a server takes it.
#[test]
fn each_kind_of_credentials_has_the_cipher_suite_of_the_profile() {
    let now = Instant::now();
    for (proof, suite) in proofs().into_iter().zip([0xC0A8, 0xC0AE, 0xC0AE]) {
        let hello = Device::start(HERE, &client(proof.clone()), now).take_sent();
        assert!(offered(&hello.concat()).contains(&suite), "{suite:x}");
        let suites = proof.suites(&[suite]);
        let options = ClientOptions {
            suites: Some(&suites),
            ..ClientOptions::default()
        };
        let mut device = Device::start(HERE, &Setup::client(proof, options), now);
        connect(&mut server_of_all(now), &mut device, now);
    }
}

/// RFC 7925, section 9.
#[test]
fn each_handshake_has_ephemeral_keys_of_its_own() {
    const SERVER_KEY_EXCHANGE: u8 = 12;
    const CLIENT_KEY_EXCHANGE: u8 = 16;
    /// An uncompressed point of X25519 or of a larger curve has 32 bytes at least.
    const POINT: usize = 32;
    let now = Instant::now();
    let [_, with_raw_public_keys, _] = proofs();
    let setup = client(with_raw_public_keys);
    let mut server = server_of_all(now);
    let mut keys = || {
        let mut device = Device::start(HERE, &setup, now);
        let all = connects(&mut server, &mut device, now);
        let of = |kind: u8, before: usize| {
            let plain = all.iter().flat_map(|datagram| records(datagram));
            let mut plain = plain.filter(|it| it.epoch == 0 && it.content_type == HANDSHAKE);
            let message = plain.find(|it| it.fragment[0] == kind).unwrap().fragment;
            message[12 + before..][..POINT].to_vec()
        };
        // Before the point are the type and the number of the curve, and its length.
        [of(SERVER_KEY_EXCHANGE, 4), of(CLIENT_KEY_EXCHANGE, 1)]
    };
    let (first, second) = (keys(), keys());
    assert_ne!(first[0], second[0]);
    assert_ne!(first[1], second[1]);
}

/// RFC 7925, appendix B.
#[test]
fn the_nonce_in_a_record_is_its_epoch_and_its_number() {
    let now = Instant::now();
    let suite = Some(Dtls12CipherSuite::PSK_AES128_CCM_8);
    let mut server = server(DtlsConfig::default(), now);
    let mut device = Device::with(HERE, "device", &KEY, suite, now);
    let peer = connect(&mut server, &mut device, now);
    for _ in 0..3 {
        device.send(b"up", now);
        server.send(&peer, b"down", now).unwrap();
        let down = take_sent(&mut server).into_iter().map(|(_, it)| it);
        for datagram in device.take_sent().into_iter().chain(down) {
            assert_eq!(datagram[3..5], [0, 1]);
            assert_eq!(datagram[13..21], datagram[3..11]);
        }
    }
}

/// RFC 7925, section 11: whoever begins with less than 9 seconds keeps the network stable.
#[test]
fn a_client_waits_twice_as_long_each_time_that_it_sends_again() {
    let start = Instant::now();
    let mut device = Device::new(HERE, "device", start);
    device.take_sent();
    let (mut now, mut before, mut waits) = (start, start, Vec::new());
    while device.failed.is_none() {
        now = device.session.timeout;
        let output = device.session.handle_timeout(now);
        device.take(output);
        if !device.take_sent().is_empty() {
            waits.push((now - before).as_secs_f64());
            before = now;
        }
    }
    assert!(waits.len() >= 4, "{waits:?}");
    assert_eq!(now, start + HANDSHAKE_TIMEOUT);
    // Each is up to a quarter shorter or longer.
    for (wait, expected) in waits.iter().zip([1.0, 2.0, 4.0, 8.0, 16.0, 32.0]) {
        let is_near = (expected * 0.74..expected * 1.26).contains(wait);
        assert!(is_near, "{waits:?}");
    }
}

/// RFC 7925, appendices A.1 and C: each record is in one datagram, and that gets through every network
/// with IPv6.
#[test]
fn a_handshake_with_long_certificates_goes_in_short_datagrams() {
    let now = Instant::now();
    let long = |name: &str, keys: &Keys| {
        let der = Template::new(name, keys).padded(2500).self_signed(keys);
        CertificateKeyPair::new(Certificate::new(der).unwrap(), keys.private()).unwrap()
    };
    let (own, servers) = (long("my device", &DEVICE), long("server", &SERVER));
    // By its hash, so that the server has to send it.
    let hash = <sha2::Sha256 as sha2::Digest>::digest(servers.certificate().as_der()).to_vec();
    let usage = CertificateUsage::DomainIssuedCertificate;
    let expected = ServerCertificate::new(usage, Matching::Sha256, hash).unwrap();
    let credentials = DtlsCredentials::new().with_certificates(servers, |_| Some("device".into()));
    let mut server = Sessions::new(DtlsConfig::default(), credentials, now);
    let proof = Proof::Certificate(own, expected.verifier("localhost").unwrap());
    let mut device = Device::start(HERE, &client(proof), now);
    let all = connects(&mut server, &mut device, now);
    assert!(all.iter().map(Vec::len).sum::<usize>() > 2 * 2500);
    for datagram in all {
        assert!(datagram.len() <= 1150, "{}", datagram.len());
        // With nothing after the last whole record.
        let whole = records(&datagram).map(|record| 13 + record.fragment.len());
        assert_eq!(whole.sum::<usize>(), datagram.len());
    }
}
