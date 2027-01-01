//! What a client remembers of the certificates that its server has shown (RFC 7924, and RFC 7925, section 4.4).

use std::time::SystemTime;

use dtls::{CachedCertificate, PeerVerifier};
use lwm2m_core::{
    bootstrap::{CertificateUsage, Matching},
    registration::ProtocolVersion::V1_1,
};
use sha2::{Digest, Sha256};

use super::{
    authorities::{
        certificate, chain, checks, device, middle, pair_with, parts, server, server_with,
        signed_by_root, trusted,
    },
    calls::{self, DEVICE_AT, Listening, SERVER_AT},
    raw_public_keys::HERE,
    relay::{Relay, Way},
    *,
};
use crate::{
    Connector, ServerTransport,
    dtls::cached::MAX_REMEMBERED,
    keys::{CLIENT_AUTH, SIGNS, Template},
};

fn setup(expected: ServerCertificate, remembered: Option<&CachedCertificate>) -> Setup {
    let proof = Proof::Certificate(
        pair_with(&device(), &DEVICE, 256),
        expected.verifier("example.com").unwrap(),
    );
    let options = ClientOptions {
        cached: remembered.cloned(),
        keeps_session: true,
        ..ClientOptions::default()
    };
    Setup::client(proof, options)
}

/// Has the two talk, and gives all that the server has sent.
fn talk(server: &mut Sessions, device: &mut Device, now: Instant) -> Vec<Vec<u8>> {
    let mut all = Vec::new();
    loop {
        let up = device.take_sent();
        for datagram in &up {
            server.receive(device.address, datagram, now);
        }
        let down = take_sent(server);
        for (_, datagram) in &down {
            device.receive(datagram, now);
        }
        if up.is_empty() && down.is_empty() {
            return all;
        }
        all.extend(down.into_iter().map(|(_, datagram)| datagram));
    }
}

/// Whether this certificate is in them, by something in the middle, as a message can be in several records.
fn has(sent: &[Vec<u8>], certificate: &[u8]) -> bool {
    let part = &certificate[100..140];
    let mut windows = (sent.iter()).flat_map(|datagram| datagram.windows(part.len()));
    windows.any(|window| window == part)
}

/// What a client remembers after one handshake with this server.
fn remembered(server: &mut Sessions, now: Instant) -> CachedCertificate {
    let mut first = Device::start(HERE, &setup(signed_by_root(), None), now);
    talk(server, &mut first, now);
    assert!(first.connected);
    first.session.take_accepted().unwrap()
}

/// Also when its account has only a hash of the certificate, its key or an authority.
#[test]
fn a_server_need_not_send_the_certificates_that_it_has_shown_last() {
    use CertificateUsage::*;

    let now = Instant::now();
    let own = pair_with(&server(), &SERVER, 256);
    let shown = own.chain();
    let [leaf, middle] = [0, 1].map(|at| shown[at].clone());
    let hash = Sha256::digest(&leaf).to_vec();
    for (usage, matching, stored) in [
        (CaConstraint, Matching::Exact, middle.clone()),
        (ServiceCertificateConstraint, Matching::Exact, leaf.clone()),
        (TrustAnchorAssertion, Matching::Exact, P384.public()),
        (
            TrustAnchorAssertion,
            Matching::Exact,
            trusted().as_der().to_vec(),
        ),
        (DomainIssuedCertificate, Matching::Sha256, hash),
        (DomainIssuedCertificate, Matching::Exact, SERVER.public()),
    ] {
        let expected = ServerCertificate::new(usage, matching, stored).unwrap();
        let expected = expected.with_checks(checks());
        let mut server = server_with(own.clone(), now);
        let mut first = Device::start(HERE, &setup(expected.clone(), None), now);
        let whole = talk(&mut server, &mut first, now);
        assert!(
            first.connected && has(&whole, &leaf) && has(&whole, &middle),
            "{usage:?}"
        );

        let last = first.session.take_accepted().unwrap();
        assert_eq!(last, CachedCertificate::x509(&[&leaf, &middle]));
        let mut second = Device::start(HERE, &setup(expected.clone(), Some(&last)), now);
        let short = talk(&mut server, &mut second, now);
        assert!(
            second.connected && !second.session.is_resumed(),
            "{usage:?}"
        );
        assert!(!has(&short, &leaf) && !has(&short, &middle), "{usage:?}");
        let length = |sent: &[Vec<u8>]| sent.concat().len();
        assert!(length(&short) + leaf.len() + middle.len() < length(&whole) + 100);
        // It knows as much after that, and after one that goes on with the session.
        assert_eq!(second.session.take_accepted().as_ref(), Some(&last));
        let kept = second.session.kept();
        let third = Session::client(&setup(expected, Some(&last)), kept.as_ref(), now);
        let mut third = Device::of(HERE, third.unwrap());
        talk(&mut server, &mut third, now);
        assert!(third.connected && third.session.is_resumed(), "{usage:?}");
        assert_eq!(third.session.take_accepted(), Some(last));
    }
}

#[test]
fn certificates_that_are_remembered_are_checked_as_if_they_had_just_come() {
    let now = Instant::now();
    let own = pair_with(&server(), &SERVER, 256);
    let mut server = server_with(own.clone(), now);
    let last = remembered(&mut server, now);

    let at = |time: Option<SystemTime>| checks().with_clock(move || time);
    let revoked = |certificate: &Certificate| {
        let list = RevokedCertificates::new();
        list.add(RevokedCertificate::of(certificate).unwrap());
        checks().with_revoked(list)
    };
    let other_root = Template::new("root", &OTHER).authority();
    let other_root = certificate(other_root.self_signed(&OTHER));
    let other_leaf = certificate(Template::new("server", &SERVER).self_signed(&SERVER));
    for (what, expected) in [
        (
            "expired",
            signed_by_root().with_checks(at(Some(SystemTime::UNIX_EPOCH))),
        ),
        ("no time", signed_by_root().with_checks(at(None))),
        (
            "the server is revoked",
            signed_by_root().with_checks(revoked(own.certificate())),
        ),
        (
            "its authority is revoked",
            signed_by_root().with_checks(revoked(&certificate(own.chain()[1].clone()))),
        ),
        (
            "the root is revoked",
            signed_by_root().with_checks(revoked(&trusted())),
        ),
        (
            "another name",
            signed_by_root().with_server_name("example.org"),
        ),
        (
            "another authority",
            ServerCertificate::signed_by(other_root).unwrap(),
        ),
        (
            "another certificate",
            ServerCertificate::exactly(other_leaf),
        ),
    ] {
        let refused = [None, Some(&last)].map(|remembered| {
            let mut device = Device::start(HERE, &setup(expected.clone(), remembered), now);
            let sent = talk(&mut server, &mut device, now);
            assert!(!device.connected, "{what}");
            let is_whole = has(&sent, own.certificate().as_der());
            assert_eq!(is_whole, remembered.is_none(), "{what}");
            assert_eq!(device.session.take_accepted(), None, "{what}");
            format!("{:?}", device.failed.unwrap())
        });
        assert!(
            refused[0].contains("PeerRejected"),
            "{what}: {}",
            refused[0]
        );
        assert_eq!(refused[0], refused[1], "{what}");
    }
}

#[test]
fn a_server_with_other_certificates_than_before_sends_them() {
    let now = Instant::now();
    let last = remembered(
        &mut server_with(pair_with(&server(), &SERVER, 256), now),
        now,
    );
    // Only that of the authority is another one.
    let old = pair_with(&server(), &SERVER, 256);
    let renewed = certificate(middle().numbered(99).signed_by("root", &P384));
    let own = CertificateKeyPair::new(old.certificate().clone(), SERVER.private()).unwrap();
    let own = own.with_authorities([renewed.clone()]);
    let mut server = server_with(own.clone(), now);
    let mut device = Device::start(HERE, &setup(signed_by_root(), Some(&last)), now);
    let sent = talk(&mut server, &mut device, now);
    assert!(device.connected);
    assert!(has(&sent, own.certificate().as_der()) && has(&sent, renewed.as_der()));
    let expected = CachedCertificate::x509(&[own.certificate().as_der(), renewed.as_der()]);
    assert_eq!(device.session.take_accepted(), Some(expected));
}

#[test]
fn a_client_remembers_no_more_than_it_has_room_for() {
    let mut shown = chain(&server(), &middle());
    let length = shown.concat().len();
    shown.push(vec![0; MAX_REMEMBERED - length]);
    let deciding = signed_by_root()
        .verifier("example.com")
        .unwrap()
        .of_session();
    for is_remembered in [true, false] {
        assert!(deciding.verify_certificate(&parts(&shown)).is_ok());
        assert_eq!(deciding.accepted.take().is_some(), is_remembered);
        shown[2].push(0);
    }
}

/// Whether the next handshake of this connector begins with the hash of certificates.
fn offers(connector: &DtlsConnector) -> bool {
    connector.offers()
}

/// A server that takes whom the authority has signed and who is not in this list, until the test is over.
async fn serve(revoked: &RevokedCertificates) -> SocketAddr {
    let credentials = DtlsCredentials::new().with_certificate_authorities(
        pair_with(&server(), &SERVER, 256),
        checks().with_revoked(revoked.clone()),
        Certificate::endpoint_name,
    );
    let server =
        DtlsServer::bind_with_credentials("127.0.0.1:0", credentials, DtlsConfig::default());
    let mut server = server.await.unwrap();
    let address = server.local_addr().unwrap();
    tokio::spawn(async move { while server.receive(&mut [0; 100]).await.is_ok() {} });
    address
}

fn connector(address: SocketAddr, own: &Keys, revoked: &RevokedCertificates) -> DtlsConnector {
    let of_own = Template::new("device", own)
        .usage(SIGNS)
        .purpose(CLIENT_AUTH);
    let own = pair_with(&of_own, own, 256);
    let expected = signed_by_root().with_server_name("example.com");
    let expected = expected.with_checks(CertificateChecks::new().with_revoked(revoked.clone()));
    DtlsConnector::with_certificate(&address.to_string(), own, expected).unwrap()
}

#[tokio::test]
async fn a_connector_forgets_the_certificates_of_the_server_after_a_handshake_that_failed() {
    let (at_server, at_device) = (RevokedCertificates::new(), RevokedCertificates::new());
    let address = serve(&at_server).await;
    let connector = connector(address, &DEVICE, &at_device).without_resumption();
    let of_server = pair_with(&server(), &SERVER, 256);
    let of_device = pair_with(&device(), &DEVICE, 256);
    assert!(!offers(&connector));
    // Whether the client refuses the server, or is refused after it has accepted that.
    for (list, own) in [(&at_device, of_server), (&at_server, of_device)] {
        for _ in 0..2 {
            connector.connect(V1_1).await.unwrap();
            assert!(offers(&connector));
        }
        list.add(RevokedCertificate::of(own.certificate()).unwrap());
        for _ in 0..2 {
            connector.connect(V1_1).await.unwrap_err();
            assert!(!offers(&connector));
        }
        list.replace([]);
    }
}

#[tokio::test]
async fn the_certificates_of_a_server_are_only_for_connectors_of_the_same_server_and_credentials() {
    let revoked = RevokedCertificates::new();
    let (here, there) = (serve(&revoked).await, serve(&revoked).await);
    let first = connector(here, &DEVICE, &revoked);
    first.connect(V1_1).await.unwrap();
    assert!(offers(&first));
    let own = || pair_with(&device(), &DEVICE, 256);
    let other = |expected: ServerCertificate| {
        let expected = expected.with_server_name("example.com");
        DtlsConnector::with_certificate(&here.to_string(), own(), expected).unwrap()
    };
    let by_key = CertificateUsage::TrustAnchorAssertion;
    let by_key = ServerCertificate::new(by_key, Matching::Exact, P384.public()).unwrap();
    for (what, mut next, expected) in [
        ("the same", connector(here, &DEVICE, &revoked), true),
        ("another server", connector(there, &DEVICE, &revoked), false),
        ("another key", connector(here, &OTHER, &revoked), false),
        ("another account", other(by_key), false),
        (
            "another name",
            connector(here, &DEVICE, &revoked)
                .with_server_name("example.org")
                .unwrap(),
            false,
        ),
    ] {
        next.go_on_from(&first);
        assert_eq!(offers(&next), expected, "{what}");
    }
}

/// RFC 7924, section 7: for whom it says too much. Neither what was shown, nor what the account has.
#[tokio::test]
async fn a_client_can_say_nothing_of_the_certificates_that_it_has() {
    let none = RevokedCertificates::new();
    let address = serve(&none).await;
    let silent = connector(address, &DEVICE, &none).without_cached_certificates();
    silent.connect(V1_1).await.unwrap();
    assert!(!offers(&silent));
    let own = || pair_with(&device(), &DEVICE, 256);
    let in_full = pair_with(&server(), &SERVER, 256).certificate().clone();
    let exactly =
        || DtlsConnector::with_certificate("192.0.2.1:5684", own(), in_full.clone()).unwrap();
    assert!(offers(&exactly()));
    assert!(!offers(&exactly().without_cached_certificates()));
    for in_full in [true, false] {
        let mut relay = Relay::new(address).await;
        let silent = through(&relay, in_full).without_cached_certificates();
        for _ in 0..2 {
            assert_eq!(once(&silent, &mut relay).await, (false, true));
        }
    }
}

/// A connector that has the certificate of the server in full, or only its authority.
fn through(relay: &Relay, in_full: bool) -> DtlsConnector {
    let of_server = pair_with(&server(), &SERVER, 256).certificate().clone();
    let expected = match in_full {
        true => ServerCertificate::exactly(of_server),
        false => signed_by_root(),
    };
    let expected = expected.with_server_name("example.com");
    let own = pair_with(&device(), &DEVICE, 256);
    let connector = DtlsConnector::with_certificate(&relay.address.to_string(), own, expected);
    connector.unwrap().without_resumption()
}

/// Connects once, and gives whether it offered anything, and whether it got a session.
async fn once(connector: &DtlsConnector, relay: &mut Relay) -> (bool, bool) {
    let says = connector.offers();
    let connected = connector.connect(V1_1).await.is_ok();
    let offered = relay.hellos.recv().await.unwrap();
    assert_eq!(offered, says);
    (offered, connected)
}

/// RFC 7924, section 4: a client may offer it, and need not.
#[tokio::test]
async fn a_server_that_refuses_the_hash_of_certificates_gets_it_only_once() {
    let address = serve(&RevokedCertificates::new()).await;
    for in_full in [true, false] {
        let mut relay = Relay::new(address).await;
        relay.way.send_replace(Way::RefusesHash);
        let connector = through(&relay, in_full);
        if !in_full {
            // Nothing is known before.
            assert_eq!(once(&connector, &mut relay).await, (false, true));
        }
        assert_eq!(once(&connector, &mut relay).await, (true, false));
        for _ in 0..3 {
            assert_eq!(once(&connector, &mut relay).await, (false, true));
        }
        let mut next = through(&relay, in_full);
        next.go_on_from(&connector);
        for _ in 0..2 {
            assert_eq!(once(&next, &mut relay).await, (false, true));
        }
    }
}

#[tokio::test]
async fn a_server_that_has_used_the_hash_of_certificates_gets_it_again_after_one_handshake_without()
{
    let address = serve(&RevokedCertificates::new()).await;
    for in_full in [true, false] {
        let mut relay = Relay::new(address).await;
        let connector = through(&relay, in_full);
        // The server shows that of its authority too, which the account does not have.
        assert_eq!(once(&connector, &mut relay).await, (in_full, true));
        assert_eq!(once(&connector, &mut relay).await, (true, true));
        relay.way.send_replace(Way::RefusesHash);
        for _ in 0..2 {
            assert_eq!(once(&connector, &mut relay).await, (true, false));
            assert_eq!(once(&connector, &mut relay).await, (false, true));
        }
        relay.way.send_replace(Way::Open);
        assert_eq!(once(&connector, &mut relay).await, (true, true));
    }
}

#[tokio::test]
async fn a_handshake_that_nobody_waits_for_any_more_counts_as_one_that_failed() {
    let address = serve(&RevokedCertificates::new()).await;
    let mut relay = Relay::new(address).await;
    relay.way.send_replace(Way::Silent);
    let connector = through(&relay, true);
    tokio::select! {
        ended = connector.connect(V1_1) => panic!("{ended:?}"),
        offered = relay.hellos.recv() => assert_eq!(offered, Some(true)),
    }
    relay.way.send_replace(Way::Open);
    for _ in 0..2 {
        assert_eq!(once(&connector, &mut relay).await, (false, true));
    }
}

/// A device that lets its server connect, and its certificates.
fn listening(name: &'static str, keys: &'static Keys, now: Instant) -> (Listening, Vec<Vec<u8>>) {
    let own = || {
        let template = Template::new(name, keys);
        pair_with(&template.usage(SIGNS).purpose(CLIENT_AUTH), keys, 256)
    };
    let account = move || {
        let expected = signed_by_root().with_server_name("example.com");
        DtlsConnector::with_certificate("localhost:5684", own(), expected).unwrap()
    };
    (Listening::new(account, now), own().chain().to_vec())
}

fn of(name: &str) -> DtlsDevice {
    DtlsDevice::with_certificate(DEVICE_AT.parse().unwrap(), name)
}

/// Has the server connect, and gives whether it offered anything, and all that the device has sent.
fn called(
    server: &mut Sessions,
    device: &mut Listening,
    name: &str,
    now: Instant,
) -> (bool, io::Result<DtlsPeer>, Vec<Vec<u8>>) {
    calls::call(server, &of(name), now);
    let (mut offered, mut all) = (None, Vec::new());
    loop {
        for (_, datagram) in take_sent(server) {
            offered.get_or_insert_with(|| extensions(&datagram).contains_key(&25));
            device.receive(address(SERVER_AT), &datagram, now);
        }
        let up = take_sent(&mut device.sessions);
        for (_, datagram) in &up {
            server.receive(address(DEVICE_AT), datagram, now);
        }
        if up.is_empty() {
            let result = server.poll_called().unwrap().1;
            return (offered.unwrap(), result, all);
        }
        all.extend(up.into_iter().map(|(_, datagram)| datagram));
    }
}

/// The server is the DTLS client here.
#[test]
fn a_device_that_a_server_connects_to_need_not_send_its_certificates_again() {
    let now = Instant::now();
    let list = RevokedCertificates::new();
    let credentials = DtlsCredentials::new().with_certificate_authorities(
        pair_with(&server(), &SERVER, 256),
        checks().with_revoked(list.clone()),
        Certificate::endpoint_name,
    );
    let mut server = Sessions::new(DtlsConfig::default(), credentials, now);
    let (mut device, shown) = listening("device", &DEVICE, now);
    let (mut other, of_other) = listening("other", &P384, now);
    let has_all = |sent: &[Vec<u8>], shown: &[Vec<u8>]| shown.iter().all(|it| has(sent, it));
    let has_any = |sent: &[Vec<u8>], shown: &[Vec<u8>]| shown.iter().any(|it| has(sent, it));

    let (offered, first, sent) = called(&mut server, &mut device, "device", now);
    assert!(!offered && has_all(&sent, &shown));
    let (offered, second, sent) = called(&mut server, &mut device, "device", now);
    assert!(offered && !has_any(&sent, &shown));
    assert_eq!(first.unwrap().identity(), second.unwrap().identity());
    // That of one device is for no other, also at the same address.
    let (offered, result, sent) = called(&mut server, &mut other, "other", now);
    assert!(!offered && has_all(&sent, &of_other));
    assert_eq!(result.unwrap().endpoint(), Some("other"));

    // It is checked as if it had just come, and is not offered after a handshake that failed.
    list.add(RevokedCertificate::of(&certificate(shown[0].clone())).unwrap());
    let (offered, result, sent) = called(&mut server, &mut device, "device", now);
    assert!(offered && !has_any(&sent, &shown));
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    list.replace([]);
    for expected in [false, true] {
        let (offered, result, _) = called(&mut server, &mut device, "device", now);
        assert!(result.is_ok());
        assert_eq!(offered, expected);
    }
}

#[test]
fn a_device_that_never_used_the_hash_of_certificates_gets_none_after_a_call_that_failed() {
    let now = Instant::now();
    let mut server = server_with(pair_with(&server(), &SERVER, 256), now);
    let (mut device, _) = listening("device", &DEVICE, now);
    let (mut other, _) = listening("other", &P384, now);
    assert!(called(&mut server, &mut device, "device", now).1.is_ok());
    // Another call takes the place of this one.
    calls::call(&mut server, &of("device"), now);
    take_sent(&mut server);
    calls::call(&mut server, &of("other"), now);
    let (_, result) = server.poll_called().unwrap();
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::ConnectionAborted);
    assert!(calls::outcome(&mut server, &mut other, now).1.is_ok());
    for _ in 0..2 {
        let (offered, result, _) = called(&mut server, &mut device, "device", now);
        assert!(!offered && result.is_ok());
    }
}
