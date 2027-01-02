//! What RFC 7925, the profile of DTLS for small devices, asks of each message.

use lwm2m_core::{
    bootstrap::{CertificateUsage, Matching},
    registration::ProtocolVersion,
};

use super::{
    certificates::{own, servers},
    raw_public_keys::HERE,
    *,
};
use crate::keys::Template;

/// Numbers of extensions (RFC 6066, section 1.1; RFC 6520, section 2; RFC 7366, section 2).
const CLIENT_CERTIFICATE_URL: u8 = 2;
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
    connects_with(server, device, now, |_, datagram| {
        all.push(datagram.to_vec());
    });
    all
}

/// Connects the two. `note` gets each datagram, and whether the device has sent it.
fn connects_with(
    server: &mut Sessions,
    device: &mut Device,
    now: Instant,
    mut note: impl FnMut(bool, &[u8]),
) {
    loop {
        let up = device.take_sent();
        for datagram in &up {
            note(true, datagram);
            server.receive(device.address, datagram, now);
        }
        let down = take_sent(server);
        for (_, datagram) in &down {
            note(false, datagram);
            device.receive(datagram, now);
        }
        if up.is_empty() && down.is_empty() {
            assert!(device.connected, "{:?}", device.failed);
            return;
        }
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

/// The datagrams of a server, whose ServerHello also has this extension.
fn with_extension(datagrams: &[Vec<u8>], extension: u8) -> Vec<Vec<u8>> {
    const SERVER_HELLO: u8 = 2;
    let add = |bytes: &mut [u8], more: u8| {
        let last = bytes.len() - 1;
        let number = u16::from_be_bytes([bytes[last - 1], bytes[last]]) + u16::from(more);
        bytes[last - 1..].copy_from_slice(&number.to_be_bytes());
    };
    let of = |datagram: &Vec<u8>| {
        if datagram[0] != HANDSHAKE || datagram[13] != SERVER_HELLO {
            return datagram.clone();
        }
        let end = 13 + usize::from(u16::from_be_bytes([datagram[11], datagram[12]]));
        let mut hello = datagram[..end].to_vec();
        // The length of the record, and those of the message and of its only fragment.
        for at in [13, 13 + 4, 13 + 12] {
            add(&mut hello[..at], 4);
        }
        // After the version, the random, the session ID, the cipher suite and the compression.
        let session = 13 + 12 + 2 + 32;
        let extensions = session + 1 + usize::from(hello[session]) + 2 + 1;
        add(&mut hello[..extensions + 2], 4);
        hello.extend([0, extension, 0, 0]);
        [&hello, &datagram[end..]].concat()
    };
    datagrams.iter().map(of).collect()
}

/// RFC 7925, section 4.4.5, and RFC 6066, section 5.
#[test]
fn a_client_sends_the_url_of_its_certificate_to_a_server_that_takes_it() {
    const CERTIFICATE: u8 = 11;
    const CERTIFICATE_URL: u8 = 21;
    const URL: &str = "http://example.com/device";
    let now = Instant::now();
    let connector = |url: Option<CertificateUrl>| {
        let expected = servers().certificate().clone();
        let own = own("my device", &DEVICE);
        let connector = DtlsConnector::with_certificate("localhost:5684", own, expected).unwrap();
        match url {
            Some(url) => connector.with_certificate_url(url),
            None => connector,
        }
    };
    let start = |url| {
        let setup = connector(url).setup(ProtocolVersion::V1_1, None);
        Device::start(HERE, &setup, now)
    };
    let asks = |device: &Device| {
        let extensions = extensions(&device.sent[0]);
        extensions.contains_key(&usize::from(CLIENT_CERTIFICATE_URL))
    };
    let url = || CertificateUrl::for_each(&[(URL, [7; 20])]).unwrap();
    assert!(!asks(&start(None)));
    assert!(!connector(Some(url())).is_same(&connector(None)));

    // Our server does not take one, and gets the certificate.
    let mut device = start(Some(url()));
    assert!(asks(&device));
    let peer = connect(&mut server_of_all(now), &mut device, now);
    let own = own("my device", &DEVICE);
    assert_eq!(
        peer.identity(),
        DtlsIdentity::Certificate(own.certificate())
    );

    for (url, kind) in [
        (url(), 0),
        (CertificateUrl::for_all(URL, [7; 20]).unwrap(), 1),
    ] {
        let (mut server, mut device) = (server_of_all(now), start(Some(url)));
        for _ in 0..2 {
            for datagram in device.take_sent() {
                server.receive(device.address, &datagram, now);
            }
            let sent: Vec<_> = (take_sent(&mut server).into_iter())
                .map(|(_, datagram)| datagram)
                .collect();
            for datagram in with_extension(&sent, CLIENT_CERTIFICATE_URL) {
                device.receive(&datagram, now);
            }
        }
        let flight = device.take_sent().concat();
        let plain = records(&flight).filter(|it| it.epoch == 0 && it.content_type == HANDSHAKE);
        let plain: Vec<_> = plain.map(|it| it.fragment).collect();
        assert!(plain.iter().all(|message| message[0] != CERTIFICATE));
        let message = plain.iter().find(|it| it[0] == CERTIFICATE_URL).unwrap();
        // The kind, and the lengths of the list and of the URL. Before the hash is a 1.
        let length = u8::try_from(URL.len()).unwrap();
        let before = [kind, 0, 2 + length + 1 + 20, 0, length];
        let expected = [&before[..], URL.as_bytes(), &[1], &[7; 20]].concat();
        assert_eq!(message[12..], expected);
    }
}

#[test]
fn what_is_no_url_for_a_certificate_is_refused() {
    let long = format!("http://example.com/{}", "a".repeat(240));
    for url in ["", "example.com", "ftp://example.com", "http://me@a", &long] {
        let each = CertificateUrl::for_each(&[("http://example.com", [1; 20]), (url, [2; 20])]);
        assert_eq!(each, Err(DtlsError::CertificateUrl), "{url}");
        let all = CertificateUrl::for_all(url, [1; 20]);
        assert_eq!(all, Err(DtlsError::CertificateUrl), "{url}");
    }
    assert_eq!(
        CertificateUrl::for_each(&[]),
        Err(DtlsError::CertificateUrl)
    );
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

/// How long it waits each time until something goes again, and when it is over. `next` gives when there is
/// something to do, and `handle` whether that sent anything, or `None` at the end.
fn waits(
    start: Instant,
    mut next: impl FnMut() -> Instant,
    mut handle: impl FnMut(Instant) -> Option<bool>,
) -> (Vec<f64>, Duration) {
    let (mut before, mut waits) = (start, Vec::new());
    loop {
        let now = next();
        match handle(now) {
            None => return (waits, now - start),
            Some(true) => {
                waits.push((now - before).as_secs_f64());
                before = now;
            }
            Some(false) => {}
        }
    }
}

/// Each is twice the one before, and up to a quarter shorter or longer.
fn double(waits: &[f64], first: f64) -> bool {
    let mut expected = first;
    waits.iter().all(|wait| {
        let is_near = (expected * 0.74..expected * 1.26).contains(wait);
        expected *= 2.0;
        is_near
    })
}

fn with_handshake(proof: Proof, handshake: HandshakeParams) -> Setup {
    let options = ClientOptions {
        handshake,
        ..ClientOptions::default()
    };
    Setup::client(proof, options)
}

/// RFC 7925, section 11: whoever begins with less than 9 seconds keeps the network stable.
#[test]
fn a_client_waits_twice_as_long_each_time_that_it_sends_again() {
    let start = Instant::now();
    for (millis, least) in [(1_000, 4), (9_000, 2), (100, 7)] {
        let first = Duration::from_millis(millis);
        let handshake = HandshakeParams::DEFAULT.with_first_wait(first);
        let [shared, ..] = proofs();
        let device = Device::start(HERE, &with_handshake(shared, handshake), start);
        let device = std::cell::RefCell::new(device);
        device.borrow_mut().take_sent();
        let next = || device.borrow().session.timeout;
        let (waits, end) = waits(start, next, |now| {
            let mut device = device.borrow_mut();
            let output = device.session.handle_timeout(now);
            device.take(output);
            (device.failed.is_none()).then(|| !device.take_sent().is_empty())
        });
        assert!(waits.len() >= least, "{waits:?}");
        assert!(double(&waits, first.as_secs_f64()), "{waits:?}");
        assert_eq!(end, HANDSHAKE_TIMEOUT);
    }
    assert_eq!(
        ClientOptions::default().handshake.first_wait(),
        Duration::from_secs(1)
    );
}

/// RFC 7925, section 11.
#[test]
fn a_server_waits_as_long_as_it_is_told_before_it_sends_again() {
    let start = Instant::now();
    let to = HERE.parse().unwrap();
    for seconds in [1, 9] {
        let limits = || DtlsConfig {
            handshake: HandshakeParams::DEFAULT.with_first_wait(Duration::from_secs(seconds)),
            ..DtlsConfig::default()
        };
        let first = |mut server: Sessions| {
            assert!(!take_sent(&mut server).is_empty());
            let server = std::cell::RefCell::new(server);
            let mut is_over = false;
            let next = || server.borrow_mut().poll_timeout().unwrap();
            let (waits, _) = waits(start, next, |now| {
                let mut server = server.borrow_mut();
                server.handle_timeout(now);
                let sent = !take_sent(&mut server).is_empty();
                (!std::mem::replace(&mut is_over, sent)).then_some(sent)
            });
            waits[0]
        };
        let credentials =
            || certificates::with_certificates(with_raw_public_keys(pre_shared_keys()));
        // To a client that has sent its hello with the cookie, and is gone.
        let mut server = Sessions::new(limits(), credentials(), start);
        let mut device = Device::new(HERE, "device", start);
        server.receive(device.address, &device.take_sent()[0], start);
        device.receive(&take_sent(&mut server)[0].1, start);
        server.receive(device.address, &device.take_sent()[0], start);
        let expected = Duration::from_secs(seconds).as_secs_f64();
        let wait = first(server);
        assert!(double(&[wait], expected), "{wait}");
        // To a device that it connects to.
        for device in [
            DtlsDevice::with_pre_shared_key(to, "device"),
            DtlsDevice::with_certificate(to, "device"),
        ] {
            let mut server = Sessions::new(limits(), credentials(), start);
            server.call(address(HERE), &device, start).unwrap();
            let wait = first(server);
            assert!(double(&[wait], expected), "{wait}");
        }
    }
}

/// RFC 7925, appendices A.1 and C: each record is in one datagram, and by default that gets through every
/// network with IPv6.
#[test]
fn a_handshake_with_long_certificates_goes_in_datagrams_of_the_size_that_is_set() {
    let now = Instant::now();
    let long = |name: &str, keys: &Keys| {
        let der = Template::new(name, keys).padded(5200).self_signed(keys);
        CertificateKeyPair::new(Certificate::new(der).unwrap(), keys.private()).unwrap()
    };
    let default = HandshakeParams::DEFAULT;
    for (handshake, size) in [
        (default, 1150),
        (default.with_max_datagram(508), 508),
        (default.with_max_datagram(1452), 1452),
    ] {
        let (own, servers) = (long("my device", &DEVICE), long("server", &SERVER));
        // By its hash, so that the server has to send it.
        let hash = <sha2::Sha256 as sha2::Digest>::digest(servers.certificate().as_der()).to_vec();
        let usage = CertificateUsage::DomainIssuedCertificate;
        let expected = ServerCertificate::new(usage, Matching::Sha256, hash).unwrap();
        let credentials =
            DtlsCredentials::new().with_certificates(servers, |_| Some("device".into()));
        let limits = DtlsConfig {
            handshake,
            ..DtlsConfig::default()
        };
        let mut server = Sessions::new(limits, credentials, now);
        let proof = Proof::Certificate(own, expected.verifier("localhost").unwrap());
        let mut device = Device::start(HERE, &with_handshake(proof, handshake), now);
        let (mut up, mut down) = (Vec::new(), Vec::new());
        connects_with(&mut server, &mut device, now, |is_up, datagram| {
            if is_up { &mut up } else { &mut down }.push(datagram.to_vec());
        });
        for all in [up, down] {
            assert!(all.iter().map(Vec::len).sum::<usize>() > 5200);
            let longest = all.iter().map(Vec::len).max().unwrap();
            assert!((size - 50..=size).contains(&longest), "{longest}, {size}");
            for datagram in all {
                // With nothing after the last whole record.
                let whole = records(&datagram).map(|record| 13 + record.fragment.len());
                assert_eq!(whole.sum::<usize>(), datagram.len());
            }
        }
    }
}

/// What a device takes when its server connects to it has the same settings.
#[test]
fn a_device_that_waits_for_its_server_has_the_handshake_that_it_is_told_to() {
    let handshake = HandshakeParams::DEFAULT.with_first_wait(Duration::from_secs(9));
    let connector = DtlsConnector::new("localhost:5684", "device", key(&KEY)).unwrap();
    let connector = connector.with_handshake(handshake);
    assert_eq!(connector.to_credentials().handshake, handshake);
    let now = Instant::now();
    let setup = connector.setup(ProtocolVersion::V1_1, None);
    let device = Device::start(HERE, &setup, now);
    assert!(device.session.timeout > now + Duration::from_secs(6));
}
