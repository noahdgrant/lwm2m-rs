//! Certificates that were revoked (LwM2M Transport 1.1.1, section 5.2.8.6, and RFC 7925, section 4.4.3).

use dtls::{PeerRejected::CertificateRevoked, PeerVerifier};
use lwm2m_core::bootstrap::{CertificateUsage, Matching};
use p256::ecdsa::{Signature, SigningKey, signature::Signer};
use sha2::{Digest, Sha256};

use super::super::{DtlsIdentity, revoked::Changes};
use super::{
    authorities::{certificate, chain, client_says, device, parts, server, server_says, with_hash},
    raw_public_keys::HERE,
    resumption::{again, keeping},
    *,
};
use crate::keys::{DNS_NAME, ECDSA_SHA256, SERVER_AUTH, SIGNS, Template, ed25519, name};

const ELSEWHERE: &str = "192.0.2.5:9";

/// As in the other tests, each with a number of its own: what the server shows, and its authority.
fn middle() -> Template {
    super::authorities::middle().numbered(6)
}

fn root() -> Certificate {
    let root = super::authorities::root().numbered(7);
    certificate(root.self_signed(&P384))
}

fn shown() -> Vec<Vec<u8>> {
    chain(&server().numbered(5), &middle())
}

fn checks(revoked: &RevokedCertificates) -> CertificateChecks {
    let checks = CertificateChecks::new().with_authority(root()).unwrap();
    checks.with_revoked(revoked.clone())
}

fn hash(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// A list of this one.
fn only(revoked: RevokedCertificate) -> RevokedCertificates {
    let list = RevokedCertificates::new();
    list.add(revoked);
    list
}

/// Both ways to say that this one was revoked.
fn both(certificate: &Certificate) -> [RevokedCertificate; 2] {
    let key = hash(certificate.public_key().as_der());
    [
        RevokedCertificate::of(certificate).unwrap(),
        RevokedCertificate::with_public_key(key),
    ]
}

#[test]
fn a_client_refuses_a_revoked_certificate_with_each_certificate_usage() {
    use CertificateUsage::*;

    let shown = shown();
    let with_root = [shown.clone(), vec![root().as_der().to_vec()]].concat();
    let all = with_root.clone().map_to_certificates();
    for (usage, place) in [
        (CaConstraint, 1),
        (CaConstraint, 2),
        (ServiceCertificateConstraint, 0),
        (TrustAnchorAssertion, 1),
        (TrustAnchorAssertion, 2),
        (DomainIssuedCertificate, 0),
    ] {
        let (stored, key) = (&all[place], all[place].public_key().as_der());
        for (matching, bytes) in [
            (Matching::Exact, stored.as_der()),
            (Matching::Exact, key),
            (Matching::Sha256, &hash(stored.as_der())),
            (Matching::Sha256, &hash(key)),
        ] {
            let what = format!("{usage:?} {place} {matching:?} {}", bytes.len());
            // Of the hash of an authority that is not shown nobody can tell.
            let has_to_show = matching != Matching::Exact && place == 2;
            let chain = if has_to_show { &with_root } else { &shown };
            let says = |revoked: &RevokedCertificates| {
                let expected = ServerCertificate::new(usage, matching, bytes).unwrap();
                client_says(expected.with_checks(checks(revoked)), chain)
            };
            let list = RevokedCertificates::new();
            assert_eq!(says(&list), Ok(()), "{what}");
            for (at, one) in all.iter().enumerate() {
                // The root does not matter when the server need not lead to it: with its own certificate, and
                // with that of the authority before the root.
                let ends_before =
                    usage == DomainIssuedCertificate || usage == TrustAnchorAssertion && place == 1;
                let counts = at < 2 || !ends_before || has_to_show;
                for (way, revoked) in both(one).into_iter().enumerate() {
                    // Of an authority that is known by its key alone nothing else is known, unless it is
                    // shown.
                    let is_known =
                        at < 2 || way == 1 || bytes != key || usage != TrustAnchorAssertion;
                    list.replace([revoked]);
                    let expected = match counts && is_known {
                        true => Err(CertificateRevoked),
                        false => Ok(()),
                    };
                    assert_eq!(says(&list), expected, "{what} {at} {way}");
                }
            }
            // It counts as the list is now.
            list.replace([]);
            assert_eq!(says(&list), Ok(()), "{what}");
        }
    }
}

trait MapToCertificates {
    fn map_to_certificates(self) -> Vec<Certificate>;
}

impl MapToCertificates for Vec<Vec<u8>> {
    fn map_to_certificates(self) -> Vec<Certificate> {
        self.into_iter().map(certificate).collect()
    }
}

/// RFC 5280, section 5.3.
#[test]
fn a_certificate_is_named_by_its_issuer_and_its_number() {
    let shown = shown();
    let says = |issuer: &str, number: &[u8]| {
        let revoked = RevokedCertificate::new(&name(issuer), number).unwrap();
        client_says(
            ServerCertificate::from(certificate(shown[0].clone()))
                .with_checks(checks(&only(revoked))),
            &shown,
        )
    };
    assert_eq!(says("middle", &[5]), Err(CertificateRevoked));
    // A number in DER can have a zero before it, and a list of something else more of them.
    assert_eq!(says("middle", &[0, 0, 5]), Err(CertificateRevoked));
    assert_eq!(says("middle", &[5, 0]), Ok(()));
    assert_eq!(says("middle", &[4]), Ok(()));
    assert_eq!(says("root", &[5]), Ok(()));
    for malformed in [&b""[..], b"middle", &name("middle")[1..]] {
        let error = RevokedCertificate::new(malformed, &[5]).unwrap_err();
        assert_eq!(error, DtlsError::Issuer);
    }
}

/// With the same r, the signature with -s is right too, whoever has made it.
#[test]
fn another_signature_makes_no_other_certificate() {
    let server = server().numbered(5);
    let sign = |negates: bool| {
        move |data: &[u8]| {
            let private = OTHER.private();
            let start = private.windows(5).position(|it| it == [2, 1, 1, 4, 32]);
            let scalar = &private[start.unwrap() + 5..][..32];
            let signature: Signature = SigningKey::from_slice(scalar).unwrap().sign(data);
            let (r, s) = signature.split_scalars();
            let s = if negates { -s } else { s };
            let signature = Signature::from_scalars(r, s).unwrap();
            signature.to_der().as_bytes().to_vec()
        }
    };
    let [one, other] =
        [false, true].map(|negates| server.finished("middle", ECDSA_SHA256, sign(negates)));
    assert_ne!(one, other);
    let list = RevokedCertificates::new();
    let says = || {
        let expected = ServerCertificate::signed_by(root()).unwrap();
        let shown = [other.clone(), middle().signed_by("root", &P384)];
        client_says(expected.with_checks(checks(&list)), &shown)
    };
    assert_eq!(says(), Ok(()));
    list.add(RevokedCertificate::of(&certificate(one)).unwrap());
    assert_eq!(says(), Err(CertificateRevoked));
}

/// Also one that is of no use here, as its key is of another kind.
#[test]
fn a_revoked_certificate_is_refused_wherever_the_server_shows_it() {
    let spare = Template::new("spare", &DEVICE).numbered(8);
    let spare = spare.with_public_key(ed25519()).signed_by("root", &P384);
    assert!(Certificate::new(&spare[..]).is_err());
    let shown = [shown(), vec![spare]].concat();
    let list = RevokedCertificates::new();
    let says = || {
        let expected = ServerCertificate::signed_by(root()).unwrap();
        client_says(expected.with_checks(checks(&list)), &shown)
    };
    assert_eq!(says(), Ok(()));
    for revoked in [
        RevokedCertificate::new(&name("root"), &[8]).unwrap(),
        RevokedCertificate::with_public_key(hash(&ed25519())),
    ] {
        list.replace([revoked]);
        assert_eq!(says(), Err(CertificateRevoked));
    }
}

#[test]
fn a_revoked_authority_does_not_keep_a_server_from_another_one() {
    // The same authority with a later certificate.
    let next = super::authorities::root().numbered(9);
    let next = certificate(next.self_signed(&P384));
    let list = RevokedCertificates::new();
    let usage = CertificateUsage::ServiceCertificateConstraint;
    let shown = shown();
    for both in [[root(), next.clone()], [next.clone(), root()]] {
        let says = |revoked: &[&Certificate]| {
            let revoked = revoked.iter().map(|one| RevokedCertificate::of(one));
            list.replace(revoked.map(Result::unwrap));
            let mut checks = CertificateChecks::new().with_revoked(list.clone());
            for authority in &both {
                checks = checks.with_authority(authority.clone()).unwrap();
            }
            let expected = ServerCertificate::new(usage, Matching::Exact, &shown[0][..]).unwrap();
            client_says(expected.with_checks(checks), &shown)
        };
        assert_eq!(says(&[&root()]), Ok(()));
        assert_eq!(says(&[&next]), Ok(()));
        assert_eq!(says(&[&root(), &next]), Err(CertificateRevoked));
    }
}

/// The server and its authorities, as it shows them, and what a device has.
fn own(leaf: Template, keys: &Keys) -> CertificateKeyPair {
    let [leaf, middle] = <[_; 2]>::try_from(chain(&leaf, &middle())).unwrap();
    let own = CertificateKeyPair::new(certificate(leaf), keys.private()).unwrap();
    own.with_authorities([certificate(middle)])
}

fn sessions(revoked: &RevokedCertificates, now: Instant) -> Sessions {
    let credentials = DtlsCredentials::new().with_certificate_authorities(
        own(server().numbered(5), &SERVER),
        checks(revoked),
        Certificate::endpoint_name,
    );
    Sessions::new(DtlsConfig::default(), credentials, now)
}

fn setup(expected: ServerCertificate, revoked: &RevokedCertificates) -> Setup {
    let expected = expected.with_checks(checks(revoked));
    let verifier = expected.verifier("example.com").unwrap();
    keeping(&Proof::Certificate(
        own(device().numbered(4), &DEVICE),
        verifier,
    ))
}

/// Has the two talk until the device refuses the server, and gives the alert that it sends then.
fn alert_of(server: &mut Sessions, device: &mut Device, now: Instant) -> u8 {
    while device.failed.is_none() {
        let sent = device.take_sent();
        assert!(!sent.is_empty() && !device.connected);
        for datagram in sent {
            server.receive(device.address, &datagram, now);
        }
        for (_, datagram) in take_sent(server) {
            device.receive(&datagram, now);
        }
    }
    let sent = device.take_sent().concat();
    let sent: Vec<_> = records(&sent).map(|record| record.fragment).collect();
    let [[FATAL, description]] = sent[..] else {
        panic!("{sent:?}");
    };
    let error = io_error(device.failed.take().unwrap());
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert!(error.to_string().contains("revoked"), "{error}");
    *description
}

/// Each certificate that a session of a client relies on, whether or not the server has to show it. A client that
/// has the certificate of its server in full does not get it (RFC 7924).
#[test]
fn a_client_does_not_go_on_with_the_session_of_a_server_whose_certificate_was_revoked() {
    let now = Instant::now();
    let shown = shown();
    let usage = CertificateUsage::ServiceCertificateConstraint;
    let known = || ServerCertificate::new(usage, Matching::Exact, &shown[0][..]).unwrap();
    let signed = || ServerCertificate::signed_by(root()).unwrap();
    let key = P384.public();
    let usage = CertificateUsage::TrustAnchorAssertion;
    let by_key = || ServerCertificate::new(usage, Matching::Exact, key.clone()).unwrap();
    let exactly = || ServerCertificate::exactly(certificate(shown[0].clone()));
    let [leaf, middle] = [0, 1].map(|at| certificate(shown[at].clone()));
    let cases: [(&dyn Fn() -> ServerCertificate, Vec<RevokedCertificate>); 4] = [
        (
            &signed,
            [both(&leaf), both(&middle), both(&root())].concat(),
        ),
        (
            &by_key,
            vec![RevokedCertificate::with_public_key(hash(&key))],
        ),
        (&known, [both(&leaf), both(&root())].concat()),
        (&exactly, both(&leaf).to_vec()),
    ];
    for (expected, revoked) in cases {
        for revoked in revoked {
            let list = RevokedCertificates::new();
            let mut server = sessions(&RevokedCertificates::new(), now);
            let mut first = Device::start(HERE, &setup(expected(), &list), now);
            connect(&mut server, &mut first, now);
            assert!(!first.session.is_revoked());
            // What is revoked beside it changes nothing.
            list.add(RevokedCertificate::new(&name("middle"), &[99]).unwrap());
            let mut second = again(ELSEWHERE, &setup(expected(), &list), &first, now);
            connect(&mut server, &mut second, now);
            assert!(second.session.is_resumed() && !second.session.is_revoked());

            // Neither session counts any more, and no other begins with them, also when the next client has
            // another list.
            list.add(revoked.clone());
            assert!(first.session.is_revoked() && second.session.is_revoked());
            for list in [list, only(revoked)] {
                let mut third = again(HERE, &setup(expected(), &list), &second, now);
                assert_eq!(alert_of(&mut server, &mut third, now), 44);
            }
        }
    }
}

/// A device that its bootstrap server connects to, which is the DTLS client then. However far the two are,
/// nothing of that server is left, nor what it has sent and nobody has read.
#[test]
fn a_device_ends_all_that_a_server_with_a_revoked_certificate_has_begun() {
    let now = Instant::now();
    let shown = shown();
    let other = certificate(chain(&device().numbered(4), &middle())[0].clone());
    let expected = ServerCertificate::exactly(other).verifier("localhost");
    let server = Proof::Certificate(own(server().numbered(5), &SERVER), expected.unwrap());
    let server = client(server);
    let revoked = RevokedCertificate::of(&certificate(shown[0].clone())).unwrap();
    for last in 0.. {
        let list = RevokedCertificates::new();
        let account = || {
            let expected = ServerCertificate::signed_by(root()).unwrap();
            let expected = expected.with_server_name("example.com");
            let own = own(device().numbered(4), &DEVICE);
            let expected = expected.with_checks(checks(&list));
            DtlsConnector::with_certificate("192.0.2.1:5684", own, expected).unwrap()
        };
        let mut sessions = Sessions::of_device(4, Duration::from_secs(300), now);
        let mut server = Device::start(HERE, &server, now);
        let mut count = 0;
        let mut has_said = false;
        loop {
            if server.connected && !has_said {
                has_said = true;
                server.send(b"hello", now);
            }
            let sent = server.take_sent();
            if sent.is_empty() {
                break;
            }
            for datagram in sent {
                if count == last {
                    list.add(revoked.clone());
                    sessions.end_revoked();
                }
                count += 1;
                if let Some(hello) = sessions.receive(server.address, &datagram, now) {
                    let credentials = account().to_credentials();
                    sessions.begin(server.address, &hello, credentials, now);
                }
            }
            for (_, datagram) in take_sent(&mut sessions) {
                server.receive(&datagram, now);
            }
        }
        if count <= last {
            // It has all that there is.
            assert!(has_said && !sessions.is_empty());
            list.add(revoked);
            sessions.end_revoked();
            assert!(sessions.is_empty());
            assert!(sessions.poll_received().is_none());
            for (_, datagram) in take_sent(&mut sessions) {
                server.receive(&datagram, now);
            }
            assert!(server.closed);
            return;
        }
        assert!(sessions.is_empty(), "{last}");
    }
}

/// The server asks again for a session of before, and ends those that are open.
#[test]
fn a_server_has_no_session_with_a_client_whose_certificate_was_revoked() {
    let now = Instant::now();
    let shown = chain(&device().numbered(4), &middle());
    let all = [shown.clone(), vec![root().as_der().to_vec()]].concat();
    for revoked in all.map_to_certificates().iter().flat_map(both) {
        let list = RevokedCertificates::new();
        assert_eq!(server_says(checks(&list), &shown), Ok("device".into()));
        let mut server = sessions(&list, now);
        let expected = ServerCertificate::exactly(certificate(self::shown()[0].clone()));
        let setup = setup(expected, &RevokedCertificates::new());
        let mut first = Device::start(HERE, &setup, now);
        connect(&mut server, &mut first, now);
        // It goes on with the first session.
        let mut second = again(ELSEWHERE, &setup, &first, now);
        let peer = connect(&mut server, &mut second, now);
        assert!(second.session.is_resumed());
        // What is revoked beside it changes nothing.
        list.add(RevokedCertificate::new(&name("middle"), &[99]).unwrap());
        server.end_revoked();
        assert!(works(&mut server, &mut second, &peer, now));

        list.add(revoked);
        assert_eq!(server_says(checks(&list), &shown), Err(CertificateRevoked));
        for mut next in [
            again(HERE, &setup, &second, now),
            Device::start(HERE, &setup, now),
        ] {
            exchange(&mut server, &mut next, now);
            assert!(!next.connected);
            assert_eq!(super::raw_public_keys::alert(&next), Some(44));
        }
        // What it has sent before, and nobody has read, goes too.
        second.send(b"up", now);
        for datagram in second.take_sent() {
            server.receive(second.address, &datagram, now);
        }
        server.end_revoked();
        assert!(server.is_empty());
        assert!(server.send(&peer, b"down", now).is_err());
        exchange(&mut server, &mut second, now);
        assert!(second.closed);
    }
}

/// Has the two talk, and does this to the server before it gets the datagram with this number. Gives whether
/// there were as many.
fn with_change(
    server: &mut Sessions,
    device: &mut Device,
    at: usize,
    now: Instant,
    mut change: impl FnMut(&mut Sessions),
) -> bool {
    let mut count = 0;
    loop {
        let sent = device.take_sent();
        if sent.is_empty() {
            return count > at;
        }
        for datagram in sent {
            if count == at {
                change(server);
            }
            count += 1;
            server.receive(device.address, &datagram, now);
        }
        for (_, datagram) in take_sent(server) {
            device.receive(&datagram, now);
        }
    }
}

/// However far the two are.
#[test]
fn no_session_comes_of_a_handshake_in_which_the_certificate_of_the_client_was_revoked() {
    let now = Instant::now();
    let leaf = certificate(chain(&device().numbered(4), &middle())[0].clone());
    let setup = setup(
        ServerCertificate::exactly(certificate(shown()[0].clone())),
        &RevokedCertificates::new(),
    );
    let mut connected = [0, 0];
    for is_resumed in [false, true] {
        for at in 0.. {
            let list = RevokedCertificates::new();
            let mut server = sessions(&list, now);
            let mut device = Device::start(HERE, &setup, now);
            if is_resumed {
                connect(&mut server, &mut device, now);
                server.close();
                take_sent(&mut server);
                device = again(HERE, &setup, &device, now);
            }
            let is_changed = with_change(&mut server, &mut device, at, now, |server| {
                list.add(RevokedCertificate::of(&leaf).unwrap());
                server.end_revoked();
            });
            if !is_changed {
                assert!(!server.is_empty() && at > 1);
                assert_eq!(device.session.is_resumed(), is_resumed);
                break;
            }
            assert!(server.is_empty(), "{at}");
            assert_eq!(device.connected, device.closed, "{at}");
            connected[usize::from(is_resumed)] += usize::from(device.connected);
        }
    }
    // The server asks for the list with the first message when it goes on with a session, and with the last
    // ones when it does not.
    assert_eq!(connected, [0, 1]);
}

/// The application takes the key away, and then ends the session. A handshake may have asked for it before.
#[test]
fn no_session_comes_of_a_handshake_with_a_client_whose_session_was_ended() {
    let now = Instant::now();
    let end = |server: &mut Sessions, identity: &str| {
        server.end_session_of(DtlsIdentity::PreSharedKey(identity.as_bytes()).into())
    };
    let setup = configuration("device", &KEY, None);
    let mut shut_out = 0;
    for at in 0.. {
        let mut server = super::server(DtlsConfig::default(), now);
        let mut device = Device::start(HERE, &setup, now);
        let mut has_begun = false;
        let is_changed = with_change(&mut server, &mut device, at, now, |server| {
            has_begun = !server.is_empty();
            assert!(!end(server, "device"));
        });
        // One that begins afterwards has asked afterwards.
        assert_eq!(server.is_empty(), has_begun, "{at}");
        assert_eq!(device.closed, device.connected && has_begun, "{at}");
        shut_out += usize::from(has_begun);
        if !is_changed {
            break;
        }
        // It is not for longer than that.
        let mut next = Device::start(HERE, &setup, now);
        let peer = connect(&mut server, &mut next, now);
        assert!(works(&mut server, &mut next, &peer, now));

        // Nor is it for anybody else.
        let mut server = super::server(DtlsConfig::default(), now);
        let mut device = Device::start(HERE, &setup, now);
        with_change(&mut server, &mut device, at, now, |server| {
            assert!(!end(server, "other"));
        });
        assert!(device.connected && !device.closed && !server.is_empty());
    }
    assert!(shut_out > 0);

    // One that began before is still under way, which is no reason to keep out a handshake that began after.
    let mut server = super::server(DtlsConfig::default(), now);
    let mut slow = Device::start(ELSEWHERE, &setup, now);
    for _ in 0..2 {
        for datagram in slow.take_sent() {
            server.receive(slow.address, &datagram, now);
        }
        for (_, datagram) in take_sent(&mut server) {
            slow.receive(&datagram, now);
        }
    }
    assert!(!server.is_empty() && !end(&mut server, "device"));
    let mut next = Device::start(HERE, &setup, now);
    connect(&mut server, &mut next, now);
    exchange(&mut server, &mut slow, now);
    assert!(slow.connected && slow.closed);
}

#[test]
fn a_change_of_the_list_is_seen_once() {
    let list = RevokedCertificates::new();
    let mut changes = Changes::of(Some(&list));
    assert!(!changes.take());
    for number in [1, 2] {
        list.add(RevokedCertificate::new(&name("middle"), &[number]).unwrap());
    }
    assert!(changes.take());
    assert!(!changes.take());
    list.replace([]);
    assert!(changes.take() && !changes.take());
    assert!(!Changes::of(None).take());
}

/// RFC 7925, section 4.4.1. Only a certificate that is known in full may have a wildcard, and it can be revoked
/// as any other. One that may not is revoked first of all.
#[test]
fn a_revoked_certificate_with_a_wildcard_is_refused_as_revoked() {
    let names = [
        (DNS_NAME, &b"example.com"[..]),
        (DNS_NAME, b"*.example.com"),
    ];
    let leaf = Template::new("server", &SERVER).names(&names);
    let leaf = leaf.usage(SIGNS).purpose(SERVER_AUTH);
    let chain = chain(&leaf.numbered(5), &middle());
    let leaf = certificate(chain[0].clone());
    let exactly = ServerCertificate::exactly(leaf.clone());
    let signed = ServerCertificate::signed_by(root()).unwrap();
    let refused = Err(dtls::PeerRejected::CertificateUnknown);
    for (expected, otherwise) in [(exactly, Ok(())), (signed, refused)] {
        let list = RevokedCertificates::new();
        let says = || client_says(expected.clone().with_checks(checks(&list)), &chain);
        assert_eq!(says(), otherwise);
        for revoked in both(&leaf) {
            list.replace([revoked]);
            assert_eq!(says(), Err(CertificateRevoked));
        }
    }
}

/// RFC 7925, section 4.4.4.
#[test]
fn a_certificate_can_be_revoked_whichever_hash_it_is_signed_with() {
    for bits in [256, 384, 512] {
        let chain = |leaf: Template| {
            [
                with_hash(&leaf.numbered(5), "middle", &OTHER, bits),
                with_hash(&middle(), "root", &P384, bits),
            ]
        };
        let (of_server, of_device) = (chain(server()), chain(device()));
        let list = RevokedCertificates::new();
        let by_client = || {
            let expected = ServerCertificate::signed_by(root()).unwrap();
            client_says(expected.with_checks(checks(&list)), &of_server)
        };
        let by_server = || server_says(checks(&list), &of_device).map(drop);
        assert_eq!((by_client(), by_server()), (Ok(()), Ok(())), "{bits}");
        for at in [0, 1] {
            for (way, (of_server, of_device)) in both(&certificate(of_server[at].clone()))
                .into_iter()
                .zip(both(&certificate(of_device[at].clone())))
                .enumerate()
            {
                list.replace([of_server, of_device]);
                let refused = (Err(CertificateRevoked), Err(CertificateRevoked));
                assert_eq!((by_client(), by_server()), refused, "{bits} {at} {way}");
            }
        }
    }
}

/// RFC 7925, sections 4.4.5 and 11. Our server gets the certificate all the same, and with it what to compare.
#[test]
fn a_client_with_the_url_of_its_certificate_and_small_datagrams_is_revoked_and_revokes_as_any_other()
 {
    let now = Instant::now();
    let certificates = [
        ("http://example.com/a", [1; 20]),
        ("http://example.com/b", [2; 20]),
    ];
    for of_server in [true, false] {
        let (at_server, at_device) = (RevokedCertificates::new(), RevokedCertificates::new());
        let expected = ServerCertificate::signed_by(root()).unwrap();
        let verifier = expected
            .with_checks(checks(&at_device))
            .verifier("example.com");
        let own = own(device().numbered(4), &DEVICE);
        let revoked = match of_server {
            true => RevokedCertificate::of(&certificate(shown()[0].clone())),
            false => RevokedCertificate::of(own.certificate()),
        };
        let setup = || {
            let options = ClientOptions {
                certificate_url: Some(CertificateUrl::for_each(&certificates).unwrap()),
                handshake: HandshakeParams::DEFAULT.with_max_datagram(600),
                keeps_session: true,
                ..ClientOptions::default()
            };
            let proof = Proof::Certificate(own.clone(), verifier.clone().unwrap());
            Setup::client(proof, options)
        };
        let mut server = sessions(&at_server, now);
        let mut first = Device::start(HERE, &setup(), now);
        let peer = connect(&mut server, &mut first, now);
        let list = if of_server { &at_device } else { &at_server };
        list.add(revoked.unwrap());
        if of_server {
            assert!(first.session.is_revoked());
            let mut next = Device::start(ELSEWHERE, &setup(), now);
            assert_eq!(alert_of(&mut server, &mut next, now), 44);
        } else {
            server.end_revoked();
            assert!(!server.is_there(&peer));
            let mut next = Device::start(ELSEWHERE, &setup(), now);
            exchange(&mut server, &mut next, now);
            assert_eq!(super::raw_public_keys::alert(&next), Some(44));
        }
    }
}

/// A server that knows a certificate, and has the list for others.
#[test]
fn a_server_refuses_a_revoked_certificate_that_it_knows() {
    let own = own(server(), &SERVER);
    let list = RevokedCertificates::new();
    let credentials = DtlsCredentials::new()
        .with_certificates(own.clone(), |_| Some("known".to_owned()))
        .with_certificate_authorities(own, checks(&list), |_| None);
    let clients = super::super::credentials::Clients::new(None, None, credentials.owners);
    let shown = vec![device().self_signed(&DEVICE)];
    let known = clients.verify_certificate(&parts(&shown));
    assert_eq!(known, Ok(Some("known".into())));
    list.add(RevokedCertificate::with_public_key(hash(&DEVICE.public())));
    let refused = clients.verify_certificate(&parts(&shown));
    assert_eq!(refused, Err(CertificateRevoked));
}

/// It relies on what it has shown, though nobody followed that to an authority.
#[test]
fn the_session_of_a_client_whose_certificate_is_known_ends_when_that_is_revoked() {
    let now = Instant::now();
    let of_device = own(device().numbered(4), &DEVICE);
    for revoked in both(of_device.certificate()) {
        let list = RevokedCertificates::new();
        let of_server = own(server().numbered(5), &SERVER);
        let credentials = DtlsCredentials::new()
            .with_certificates(of_server.clone(), |_| Some("known".to_owned()))
            .with_certificate_authorities(of_server, checks(&list), |_| None);
        let mut server = Sessions::new(DtlsConfig::default(), credentials, now);
        let expected = ServerCertificate::signed_by(root()).unwrap();
        let setup = setup(expected, &RevokedCertificates::new());
        let mut client = Device::start(HERE, &setup, now);
        let peer = connect(&mut server, &mut client, now);
        assert_eq!(peer.endpoint(), Some("known"));
        server.end_revoked();
        assert!(server.is_there(&peer));
        list.add(revoked);
        server.end_revoked();
        assert!(!server.is_there(&peer));
        exchange(&mut server, &mut client, now);
        assert!(client.closed);
    }
}

#[test]
fn nothing_that_a_client_has_sent_is_read_once_its_session_was_ended() {
    let now = Instant::now();
    let mut server = super::server(DtlsConfig::default(), now);
    let [mut first, mut second] = [(HERE, "first"), (ELSEWHERE, "second")]
        .map(|(from, identity)| Device::new(from, identity, now));
    for device in [&mut first, &mut second] {
        connect(&mut server, device, now);
    }
    for device in [&mut first, &mut second] {
        device.send(b"up", now);
        for datagram in device.take_sent() {
            server.receive(device.address, &datagram, now);
        }
    }
    assert!(server.end_session_of(DtlsIdentity::PreSharedKey(b"first").into()));
    let (peer, _) = server.poll_received().unwrap();
    assert_eq!(peer.endpoint(), Some("second"));
    assert_eq!(server.poll_received(), None);
}

/// Of a handshake that the server has started, however far it is.
#[test]
fn a_call_to_a_device_that_may_not_come_in_any_more_is_denied() {
    let now = Instant::now();
    let of_device = own(device().numbered(4), &DEVICE);
    let leaf = of_device.certificate().clone();
    let account = move || {
        let expected = ServerCertificate::signed_by(root()).unwrap();
        let expected = expected.with_server_name("example.com");
        DtlsConnector::with_certificate("localhost:5684", of_device.clone(), expected).unwrap()
    };
    for is_ended in [false, true] {
        let mut denied = 0;
        for at in 0.. {
            let list = RevokedCertificates::new();
            let mut server = sessions(&list, now);
            let mut device = calls::Listening::new(account.clone(), now);
            let to = calls::DEVICE_AT.parse().unwrap();
            calls::call(
                &mut server,
                &DtlsDevice::with_certificate(to, "device"),
                now,
            );
            let mut count = 0;
            let result = loop {
                for (_, datagram) in take_sent(&mut server) {
                    device.receive(address(calls::SERVER_AT), &datagram, now);
                }
                for (_, datagram) in take_sent(&mut device.sessions) {
                    if count == at {
                        if is_ended {
                            server.end_session_of(DtlsIdentity::Certificate(&leaf).into());
                        } else {
                            list.add(RevokedCertificate::of(&leaf).unwrap());
                        }
                    }
                    count += 1;
                    server.receive(address(calls::DEVICE_AT), &datagram, now);
                }
                if let Some((_, result)) = server.poll_called() {
                    break result;
                }
            };
            if count <= at {
                assert!(result.is_ok());
                break;
            }
            denied += 1;
            let error = result.unwrap_err();
            assert_eq!(
                error.kind(),
                io::ErrorKind::PermissionDenied,
                "{at} {error}"
            );
        }
        assert!(denied > 1);
    }
}

/// What has come before is not read any more either.
#[tokio::test]
async fn a_client_reads_nothing_more_once_the_certificate_of_its_server_was_revoked() {
    use crate::{Connection, Connector, Received, ServerTransport};
    use lwm2m_core::registration::ProtocolVersion;

    let own_server = own(server().numbered(5), &SERVER);
    let credentials = DtlsCredentials::new().with_certificate_authorities(
        own_server,
        checks(&RevokedCertificates::new()),
        Certificate::endpoint_name,
    );
    let server =
        DtlsServer::bind_with_credentials("127.0.0.1:0", credentials, DtlsConfig::default());
    let mut server = server.await.unwrap();
    let relay = super::relay::Relay::new(server.local_addr().unwrap()).await;
    tokio::spawn(async move {
        let mut buffer = [0; 100];
        while let Ok((_, from)) = server.receive(&mut buffer).await {
            for message in [b"one", b"two"] {
                server.send(&from, message).await.unwrap();
            }
        }
    });
    let list = RevokedCertificates::new();
    let expected = ServerCertificate::signed_by(root()).unwrap();
    let expected = expected.with_server_name("example.com");
    let expected = expected.with_checks(CertificateChecks::new().with_revoked(list.clone()));
    let of_device = own(device().numbered(4), &DEVICE);
    let connector =
        DtlsConnector::with_certificate(&relay.address.to_string(), of_device, expected).unwrap();
    let connector = connector.without_resumption();
    for with_alerts in [false, true] {
        relay.way.send_replace(super::relay::Way::Open);
        let mut connection = connector.connect(ProtocolVersion::V1_1).await.unwrap();
        relay.way.send_replace(super::relay::Way::JoinsTwo);
        connection.send(b"up").await.unwrap();
        let mut buffer = [0; 100];
        assert_eq!(connection.receive(&mut buffer).await.unwrap(), 3);
        assert_eq!(&buffer[..3], b"one");
        list.add(RevokedCertificate::of(&certificate(shown()[0].clone())).unwrap());
        let result = match with_alerts {
            true => connection.receive_or_alert(&mut buffer).await,
            false => connection
                .receive(&mut buffer)
                .await
                .map(Received::Datagram),
        };
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        list.replace([]);
    }
}

/// Also when it does not receive between the two, which is when it ends the session by itself.
#[tokio::test]
async fn a_server_sends_nothing_to_a_client_whose_certificate_was_revoked() {
    use crate::{Connection, Connector, ServerTransport};
    use lwm2m_core::registration::ProtocolVersion;

    let list = RevokedCertificates::new();
    let credentials = DtlsCredentials::new().with_certificate_authorities(
        own(server().numbered(5), &SERVER),
        checks(&list),
        Certificate::endpoint_name,
    );
    let server =
        DtlsServer::bind_with_credentials("127.0.0.1:0", credentials, DtlsConfig::default());
    let mut server = server.await.unwrap();
    let expected = ServerCertificate::signed_by(root()).unwrap();
    let of_device = own(device().numbered(4), &DEVICE);
    let leaf = of_device.certificate().clone();
    let connector = DtlsConnector::with_certificate(
        &server.local_addr().unwrap().to_string(),
        of_device,
        expected.with_server_name("example.com"),
    )
    .unwrap();
    let mut buffer = [0; 100];
    let client = async {
        let mut connection = connector.connect(ProtocolVersion::V1_1).await.unwrap();
        connection.send(b"up").await.unwrap();
        connection
    };
    let (_connection, received) = tokio::join!(client, server.receive(&mut buffer));
    let (_, peer) = received.unwrap();
    server.send(&peer, b"down").await.unwrap();
    list.add(RevokedCertificate::of(&leaf).unwrap());
    let error = server.send(&peer, b"down").await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NotConnected);
}

#[test]
fn what_is_revoked_can_be_told_apart_in_a_log() {
    let [by_number, by_key] = both(&certificate(shown()[0].clone()));
    for (revoked, start) in [
        (&by_number, "RevokedCertificate(number, SHA-256 "),
        (&by_key, "RevokedCertificate(public key, SHA-256 "),
    ] {
        let text = format!("{revoked:?}");
        assert!(text.starts_with(start), "{text}");
    }
    let list = RevokedCertificates::default();
    list.add(by_number.clone());
    list.add(by_number);
    assert_eq!(format!("{list:?}"), "RevokedCertificates(1)");
}
