//! Certificates that are followed to an authority.

use std::{
    io,
    sync::atomic::{AtomicBool, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

use dtls::{PeerRejected, PeerVerifier};
use lwm2m_core::bootstrap::{CertificateUsage, Matching};
use sha2::{Digest, Sha256, Sha384, Sha512};

use super::{
    super::{credentials::Clients, session::io_error},
    raw_public_keys::{HERE, alert},
    *,
};
use crate::keys::{
    CLIENT_AUTH, DNS_NAME, ECDSA_SHA256, ECDSA_SHA384, ECDSA_SHA512, IP_ADDRESS, SERVER_AUTH,
    SIGNS, SIGNS_CERTIFICATES, Template, URI, scalar,
};

/// ecdsa-with-SHA1 and ecdsa-with-SHA224.
const ECDSA_SHA1: [u8; 7] = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 4, 1];
const ECDSA_SHA224: [u8; 8] = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 4, 3, 1];

const PAST: (&str, &str) = ("20200101000000Z", "20210101000000Z");
const FUTURE: (&str, &str) = ("20900101000000Z", "20910101000000Z");

pub(super) fn certificate(der: Vec<u8>) -> Certificate {
    Certificate::new(der).unwrap()
}

/// An authority that has signed itself.
pub(super) fn root() -> Template {
    Template::new("root", &P384).authority()
}

/// An authority that the first has signed.
pub(super) fn middle() -> Template {
    let usage = SIGNS_CERTIFICATES;
    Template::new("middle", &OTHER).authority().usage(usage)
}

pub(super) fn server() -> Template {
    let names = [(DNS_NAME, &b"example.com"[..])];
    let template = Template::new("server", &SERVER).names(&names);
    template.usage(SIGNS).purpose(SERVER_AUTH)
}

pub(super) fn device() -> Template {
    Template::new("device", &DEVICE)
        .usage(SIGNS)
        .purpose(CLIENT_AUTH)
}

pub(super) fn trusted() -> Certificate {
    certificate(root().self_signed(&P384))
}

/// The certificate, and that of the authority between it and the root.
pub(super) fn chain(leaf: &Template, middle: &Template) -> Vec<Vec<u8>> {
    vec![
        leaf.signed_by("middle", &OTHER),
        middle.signed_by("root", &P384),
    ]
}

pub(super) fn checks() -> CertificateChecks {
    CertificateChecks::new().with_authority(trusted()).unwrap()
}

pub(super) fn parts(chain: &[Vec<u8>]) -> Vec<&[u8]> {
    chain.iter().map(Vec::as_slice).collect()
}

/// What a client that wants `example.com` says to these certificates.
pub(super) fn client_says(
    expected: ServerCertificate,
    chain: &[Vec<u8>],
) -> Result<(), PeerRejected> {
    let verifier = expected.verifier("example.com").unwrap();
    verifier
        .of_session()
        .verify_certificate(&parts(chain))
        .map(drop)
}

/// What a server says to these, and the name that it has the client by.
pub(super) fn server_says(
    checks: CertificateChecks,
    chain: &[Vec<u8>],
) -> Result<String, PeerRejected> {
    let own = CertificateKeyPair::new(certificate(server().self_signed(&SERVER)), SERVER.private());
    let credentials = DtlsCredentials::new().with_certificate_authorities(
        own.unwrap(),
        checks,
        Certificate::endpoint_name,
    );
    let clients = Clients::new(None, None, credentials.owners);
    let endpoint = clients.verify_certificate(&parts(chain))?;
    Ok(endpoint.unwrap())
}

pub(super) fn signed_by_root() -> ServerCertificate {
    ServerCertificate::signed_by(trusted()).unwrap()
}

#[test]
fn a_certificate_is_followed_to_its_authority() {
    assert_eq!(
        client_says(signed_by_root(), &chain(&server(), &middle())),
        Ok(())
    );
    assert_eq!(
        server_says(checks(), &chain(&device(), &middle())),
        Ok("device".into())
    );

    // With nothing in between, and with that of the authority too.
    let direct = |leaf: Template| vec![leaf.signed_by("root", &P384)];
    assert_eq!(client_says(signed_by_root(), &direct(server())), Ok(()));
    assert_eq!(
        server_says(checks(), &direct(device())),
        Ok("device".into())
    );
    let whole =
        |leaf: Template| [chain(&leaf, &middle()), vec![root().self_signed(&P384)]].concat();
    assert_eq!(client_says(signed_by_root(), &whole(server())), Ok(()));
    // In any order after the first, and with others.
    let mut mixed = whole(server());
    mixed.swap(1, 2);
    mixed.push(b"no certificate".to_vec());
    assert_eq!(client_says(signed_by_root(), &mixed), Ok(()));

    // A certificate need not say what it is for.
    let plain = |subject, keys| Template::new(subject, keys);
    assert_eq!(
        client_says(signed_by_root(), &direct(plain("example.com", &SERVER))),
        Ok(())
    );
    assert_eq!(
        server_says(checks(), &direct(plain("device", &DEVICE))),
        Ok("device".into())
    );
}

/// The certificate that an issuer makes of this, with ECDSA and the hash of this length.
pub(super) fn with_hash(template: &Template, issuer: &str, keys: &Keys, bits: usize) -> Vec<u8> {
    use p256::ecdsa::signature::hazmat::PrehashSigner;

    let algorithm = match bits {
        256 => ECDSA_SHA256,
        384 => ECDSA_SHA384,
        _ => ECDSA_SHA512,
    };
    let private = keys.private();
    template.finished(issuer, algorithm, |data| {
        let digest = match bits {
            256 => Sha256::digest(data).to_vec(),
            384 => Sha384::digest(data).to_vec(),
            _ => Sha512::digest(data).to_vec(),
        };
        if let Some(key) = scalar(&private, 32) {
            let key = p256::ecdsa::SigningKey::from_slice(key).unwrap();
            let signature: p256::ecdsa::Signature = key.sign_prehash(&digest).unwrap();
            signature.to_der().as_bytes().to_vec()
        } else {
            let key = scalar(&private, 48).unwrap();
            let key = p384::ecdsa::SigningKey::from_slice(key).unwrap();
            let signature: p384::ecdsa::Signature = key.sign_prehash(&digest).unwrap();
            signature.to_der().as_bytes().to_vec()
        }
    })
}

/// RFC 7925, section 4.4.4: the hash is SHA-256 or a stronger one, whatever the curve is.
#[test]
fn an_authority_of_either_curve_signs_with_sha_256_or_stronger() {
    for of_leaf in [256, 384, 512] {
        for of_middle in [256, 384, 512] {
            let chain = |leaf: Template| {
                let leaf = with_hash(&leaf, "middle", &OTHER, of_leaf);
                vec![leaf, with_hash(&middle(), "root", &P384, of_middle)]
            };
            assert_eq!(client_says(signed_by_root(), &chain(server())), Ok(()));
            let says = server_says(checks(), &chain(device()));
            assert_eq!(says, Ok("device".into()));
        }
        // It is looked at, and not only taken for one.
        for (issuer, keys) in [("root", &P384), ("middle", &OTHER)] {
            let mut leaf = with_hash(&server(), issuer, keys, of_leaf);
            *leaf.last_mut().unwrap() ^= 1;
            let shown = [leaf, middle().signed_by("root", &P384)];
            let says = client_says(signed_by_root(), &shown);
            assert_eq!(says, Err(PeerRejected::BadCertificate), "{issuer}");
        }
    }
}

/// A certificate for these keys, with its authority, both signed with this hash.
pub(super) fn pair_with(leaf: &Template, keys: &Keys, bits: usize) -> CertificateKeyPair {
    let leaf = certificate(with_hash(leaf, "middle", &OTHER, bits));
    let middle = certificate(with_hash(&middle(), "root", &P384, bits));
    let pair = CertificateKeyPair::new(leaf, keys.private()).unwrap();
    pair.with_authorities([middle])
}

pub(super) fn server_with(own: CertificateKeyPair, now: Instant) -> Sessions {
    let credentials = DtlsCredentials::new().with_certificate_authorities(
        own,
        checks(),
        Certificate::endpoint_name,
    );
    Sessions::new(DtlsConfig::default(), credentials, now)
}

/// A side shows a certificate only if the other has said that it takes one that is signed so (RFC 5246,
/// sections 7.4.2 and 7.4.6).
#[test]
fn certificates_with_each_hash_come_through_a_handshake() {
    let now = Instant::now();
    for (of_server, of_device) in [(256, 384), (384, 256), (512, 256)] {
        let mut server = server_with(pair_with(&server(), &SERVER, of_server), now);
        let verifier = signed_by_root().verifier("example.com").unwrap();
        let own = pair_with(&device(), &DEVICE, of_device);
        let proof = Proof::Certificate(own, verifier);
        let mut device = Device::start(HERE, &client(proof), now);
        let peer = connect(&mut server, &mut device, now);
        assert_eq!(peer.endpoint(), Some("device"), "{of_server}");
    }
}

/// A server cannot say in the handshake that it takes SHA-512, and takes it when it comes.
#[test]
fn a_server_takes_a_client_whose_certificate_is_signed_with_sha_512() {
    let now = Instant::now();
    let mut server = server_with(pair_with(&server(), &SERVER, 256), now);
    let own = pair_with(&device(), &DEVICE, 512);
    let verifier = signed_by_root().verifier("example.com").unwrap();
    // As many clients do, it does not look at what the server has said.
    let config = configure(HandshakeParams::DEFAULT, HANDSHAKE_TIMEOUT).send_chain_not_listed(true);
    let own = crate::dtls::session::Own {
        raw_public_key: None,
        certificate: Some(own),
    };
    let setup = Setup::new(config, Some((own, Arc::new(verifier.of_session()))));
    let mut device = Device::start(HERE, &setup, now);
    let peer = connect(&mut server, &mut device, now);
    assert_eq!(peer.endpoint(), Some("device"));
}

/// RFC 5246, sections 7.4.2 and 7.4.6: a side shows only what the other has said that it takes, which is nothing
/// below SHA-256. So it is also when the other has the certificate in full, and compares it alone.
#[test]
fn a_certificate_that_is_signed_with_sha_1_is_not_shown() {
    let now = Instant::now();
    let any_signature = |_: &[u8]| vec![0x30, 6, 2, 1, 1, 2, 1, 1];
    let with = |template: &Template, keys: &Keys, is_weak: bool| {
        let der = match is_weak {
            true => template.finished("root", &ECDSA_SHA1, any_signature),
            false => template.signed_by("root", &P384),
        };
        CertificateKeyPair::new(certificate(der), keys.private()).unwrap()
    };
    for (of_server, of_device) in [(false, false), (true, false), (false, true)] {
        let of_server = with(&server(), &SERVER, of_server);
        let of_device = with(&device(), &DEVICE, of_device);
        let expected = ServerCertificate::exactly(of_server.certificate().clone());
        let known = of_device.certificate().clone();
        let credentials = DtlsCredentials::new()
            .with_certificates(of_server.clone(), move |shown| {
                (*shown == known).then(|| "device".to_owned())
            });
        let is_strong = [&of_server, &of_device].iter().all(|own| {
            !own.certificate()
                .as_der()
                .windows(7)
                .any(|part| part == ECDSA_SHA1)
        });
        let mut server = Sessions::new(DtlsConfig::default(), credentials, now);
        let proof = Proof::Certificate(of_device, expected.verifier("example.com").unwrap());
        let mut device = Device::start(HERE, &client(proof), now);
        exchange(&mut server, &mut device, now);
        assert_eq!(device.connected, is_strong);
        // handshake_failure
        assert_eq!(alert(&device), (!is_strong).then_some(40));
    }
}

/// Chains that neither a client nor a server takes, whatever the certificate is for, and why.
fn wrong(leaf: &Template) -> Vec<(&'static str, Vec<Vec<u8>>, PeerRejected)> {
    use PeerRejected::*;

    let unsigned = Template::new("middle", &OTHER);
    let forged = {
        let mut chain = chain(leaf, &middle());
        *chain[0].last_mut().unwrap() ^= 1;
        chain
    };
    let too_long = {
        let second = Template::new("second", &OTHER).authority();
        let third = Template::new("third", &OTHER).authority();
        vec![
            leaf.signed_by("third", &OTHER),
            third.signed_by("second", &OTHER),
            second.signed_by("middle", &OTHER),
            middle().signed_by("root", &P384),
            root().self_signed(&P384),
        ]
    };
    let below_the_last = {
        let second = Template::new("second", &OTHER).authority();
        let last = Template::new("middle", &OTHER).authority_over(0);
        vec![
            leaf.signed_by("second", &OTHER),
            second.signed_by("middle", &OTHER),
            last.signed_by("root", &P384),
        ]
    };
    let any_signature = |_: &[u8]| vec![0x30, 6, 2, 1, 1, 2, 1, 1];
    // SHA-1 and SHA-224 (RFC 3279, section 2.2.3, and RFC 5758, section 3.2).
    let with_sha1 = leaf.finished("root", &ECDSA_SHA1, any_signature);
    let with_sha224 = leaf.finished("root", &ECDSA_SHA224, any_signature);
    vec![
        // The names are right, and the key is not that of the root.
        (
            "signed by a stranger with the name of the authority",
            vec![leaf.signed_by("root", &OTHER)],
            BadCertificate,
        ),
        (
            "of an unknown authority",
            vec![leaf.signed_by("other", &OTHER)],
            UnknownCa,
        ),
        (
            "signed by itself",
            vec![leaf.self_signed(&DEVICE)],
            UnknownCa,
        ),
        (
            "without the authority between",
            chain(leaf, &middle())[..1].to_vec(),
            UnknownCa,
        ),
        ("forged", forged, BadCertificate),
        (
            "expired",
            chain(&leaf.clone().valid(PAST.0, PAST.1), &middle()),
            CertificateExpired,
        ),
        (
            "not valid yet",
            chain(&leaf.clone().valid(FUTURE.0, FUTURE.1), &middle()),
            CertificateExpired,
        ),
        (
            "of an authority that is expired",
            chain(leaf, &middle().valid(PAST.0, PAST.1)),
            CertificateExpired,
        ),
        (
            "of a peer that is no authority",
            chain(leaf, &unsigned),
            UnsupportedCertificate,
        ),
        (
            "of an authority whose key is not for that",
            chain(leaf, &unsigned.clone().authority().usage(SIGNS)),
            UnsupportedCertificate,
        ),
        ("too long", too_long, CertificateUnknown),
        (
            "below the last authority there may be",
            below_the_last,
            CertificateUnknown,
        ),
        ("signed with SHA-1", vec![with_sha1], UnsupportedCertificate),
        (
            "signed with SHA-224",
            vec![with_sha224],
            UnsupportedCertificate,
        ),
        (
            "of an authority itself",
            chain(&leaf.clone().authority(), &middle()),
            UnsupportedCertificate,
        ),
        (
            "no certificate",
            vec![b"no certificate".to_vec()],
            BadCertificate,
        ),
        ("nothing", Vec::new(), BadCertificate),
    ]
}

#[test]
fn a_client_refuses_a_server_whose_certificate_does_not_lead_to_the_authority() {
    let server = server();
    for (what, chain, expected) in wrong(&server) {
        assert_eq!(
            client_says(signed_by_root(), &chain),
            Err(expected),
            "{what}"
        );
    }
    let says = |leaf: Template| client_says(signed_by_root(), &chain(&leaf, &middle()));
    // The certificate of a client.
    let client = Template::new("example.com", &DEVICE).purpose(CLIENT_AUTH);
    assert_eq!(says(client), Err(PeerRejected::UnsupportedCertificate));
    // One whose key may not sign a handshake.
    let other = Template::new("example.com", &SERVER).usage(0x08);
    assert_eq!(says(other), Err(PeerRejected::UnsupportedCertificate));
    // Of another server.
    let other = Template::new("example.org", &SERVER).purpose(SERVER_AUTH);
    assert_eq!(says(other), Err(PeerRejected::CertificateUnknown));
}

#[test]
fn a_server_refuses_a_client_whose_certificate_does_not_lead_to_the_authority() {
    for (what, chain, expected) in wrong(&device()) {
        assert_eq!(server_says(checks(), &chain), Err(expected), "{what}");
    }
    let says = |leaf: Template| server_says(checks(), &chain(&leaf, &middle()));
    // The certificate of a server.
    assert_eq!(says(server()), Err(PeerRejected::UnsupportedCertificate));
    // A client that is known by its authority, and has no name that counts.
    let nameless = Template::new("a\nb", &DEVICE);
    assert_eq!(says(nameless), Err(PeerRejected::AccessDenied));
}

#[test]
fn what_an_authority_may_not_sign_is_refused() {
    let middle = middle().only_for("example.com");
    let says = |leaf: Template| client_says(signed_by_root(), &chain(&leaf, &middle));
    assert_eq!(says(server()), Ok(()));
    let names = [(DNS_NAME, &b"example.com"[..]), (DNS_NAME, b"example.org")];
    let other = Template::new("", &SERVER).names(&names);
    assert_eq!(says(other), Err(PeerRejected::CertificateUnknown));
    // A Common Name is not among what the constraint is about, so it does not count here.
    let other = Template::new("example.com", &SERVER);
    assert_eq!(says(other), Err(PeerRejected::CertificateUnknown));
}

type Names<'a> = &'a [(u8, &'a [u8])];
/// The names that are permitted, and those that are excluded.
type Constraints<'a> = (Names<'a>, Names<'a>);

const FACTORY: (u8, &[u8]) = (DNS_NAME, b"factory.example");
/// 10.0.0.0/8 and 2001:db8::/32, with their masks.
const TEN: (u8, &[u8]) = (IP_ADDRESS, &[10, 0, 0, 0, 255, 0, 0, 0]);
const V6: (u8, &[u8]) = (
    IP_ADDRESS,
    &[
        0x20, 1, 0xD, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 255, 255, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0,
    ],
);

/// A leaf with these names, or with this Common Name when there are none.
fn named(common_name: &str, names: Names<'_>, keys: &Keys) -> Template {
    let leaf = Template::new(common_name, keys);
    if names.is_empty() {
        leaf
    } else {
        leaf.names(names)
    }
}

/// What becomes of a leaf when the authority between has these constraints, and when the trusted one
/// has them: always the same.
fn confined<T: PartialEq + std::fmt::Debug>(
    leaf: &Template,
    (permitted, excluded): Constraints<'_>,
    says: impl Fn(Certificate, &[Vec<u8>]) -> T,
) -> T {
    let constrain = |authority: Template| authority.constrained(permitted, excluded);
    let between = says(trusted(), &chain(leaf, &constrain(middle())));
    let root = certificate(constrain(root()).self_signed(&P384));
    assert_eq!(says(root, &chain(leaf, &middle())), between);
    between
}

#[test]
fn a_confined_authority_names_a_server_only_in_a_form_that_was_compared() {
    let is_of = |host: &str, common_name: &str, names: Names<'_>, constraints: Constraints<'_>| {
        let leaf = named(common_name, names, &SERVER);
        let says = |root: Certificate, chain: &[Vec<u8>]| {
            let expected = ServerCertificate::signed_by(root).unwrap();
            let verifier = expected.verifier(host).unwrap();
            verifier
                .of_session()
                .verify_certificate(&parts(chain))
                .map(drop)
        };
        confined(&leaf, constraints, says).is_ok()
    };
    let (dns, uri) = (
        (DNS_NAME, &b"example.com"[..]),
        (URI, &b"coaps://example.com"[..]),
    );
    let ours = (DNS_NAME, &b"a.factory.example"[..]);
    let only_factory: Constraints<'_> = (&[FACTORY], &[]);
    let not_example: Constraints<'_> = (&[], &[dns]);
    let only_ten: Constraints<'_> = (&[TEN], &[]);
    let not_ten: Constraints<'_> = (&[], &[TEN]);

    // What goes on working.
    for (host, name, constraints) in [
        ("a.factory.example", ours, only_factory),
        ("A.Factory.Example.", ours, only_factory),
        ("example.org", (DNS_NAME, b"example.org"), not_example),
        ("10.0.0.1", (IP_ADDRESS, &[10, 0, 0, 1]), only_ten),
        ("192.0.2.1", (IP_ADDRESS, &[192, 0, 2, 1]), not_ten),
        (
            "[2001:db8::1]",
            (
                IP_ADDRESS,
                &[0x20, 1, 0xD, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            ),
            (&[V6], &[]),
        ),
        ("a.factory.example", ours, (&[FACTORY, TEN], &[])),
        (
            "10.0.0.1",
            (IP_ADDRESS, &[10, 0, 0, 1]),
            (&[FACTORY, TEN], &[]),
        ),
    ] {
        assert!(
            is_of(host, "", &[name], constraints),
            "{host} {constraints:?}"
        );
    }
    // A name that does not count does no harm to one that does.
    let both = [ours, (URI, b"coaps://a.factory.example")];
    assert!(is_of("a.factory.example", "", &both, only_factory));

    // Each host is in the certificate, and the constraints do not permit it.
    for (host, name, constraints) in [
        ("example.com", dns, only_factory),
        ("example.com", dns, not_example),
        ("EXAMPLE.com", (DNS_NAME, b"EXAMPLE.com"), not_example),
        ("example.com", (DNS_NAME, b"example.com."), not_example),
        ("192.0.2.1", (IP_ADDRESS, &[192, 0, 2, 1]), only_ten),
        ("10.0.0.1", (IP_ADDRESS, &[10, 0, 0, 1]), not_ten),
        // In another form than they are about.
        ("example.com", uri, only_factory),
        ("example.com", uri, not_example),
        (
            "a.factory.example",
            (URI, b"coaps://a.factory.example"),
            only_factory,
        ),
        ("192.0.2.1", (DNS_NAME, b"192.0.2.1"), only_ten),
        ("192.0.2.1", (URI, b"coaps://192.0.2.1"), only_ten),
        ("10.0.0.1", (DNS_NAME, b"10.0.0.1"), not_ten),
        ("10.0.0.1", (DNS_NAME, b"10.0.0.1"), only_ten),
        ("example.com", dns, only_ten),
        ("192.0.2.1", (IP_ADDRESS, &[192, 0, 2, 1]), only_factory),
        ("192.0.2.1", (IP_ADDRESS, &[192, 0, 2, 1]), (&[], &[V6])),
        // An address that was compared as text.
        ("10.0.0.1", (DNS_NAME, b"10.0.0.1"), (&[], &[dns, TEN])),
        // Constraints on URIs are not supported.
        ("example.com", uri, (&[(URI, b"example.com")], &[])),
        ("example.com", uri, (&[], &[(URI, b"example.org")])),
        // Constraints that are about nothing.
        ("example.com", dns, (&[], &[])),
    ] {
        assert!(
            !is_of(host, "", &[name], constraints),
            "{host} {name:?} {constraints:?}"
        );
        // Also beside one that is permitted.
        if constraints == only_factory {
            assert!(!is_of(host, "", &[ours, name], constraints) || host == "a.factory.example");
        }
    }
    for constraints in [only_factory, not_example, only_ten, not_ten] {
        assert!(!is_of(
            "a.factory.example",
            "a.factory.example",
            &[],
            constraints
        ));
        assert!(!is_of("10.0.0.1", "10.0.0.1", &[], constraints));
    }
}

#[test]
fn a_confined_authority_names_a_client_only_in_a_form_that_was_compared() {
    use PeerRejected::CertificateUnknown;

    let name = |common_name: &str, names: Names<'_>, constraints: Constraints<'_>| {
        let leaf = named(common_name, names, &DEVICE);
        confined(&leaf, constraints, |root, chain| {
            let checks = CertificateChecks::new().with_authority(root).unwrap();
            server_says(checks, chain)
        })
    };
    let only_factory: Constraints<'_> = (&[FACTORY], &[]);
    let not_factory: Constraints<'_> = (&[], &[FACTORY]);
    let ours = (DNS_NAME, &b"a.factory.example"[..]);
    let other = (DNS_NAME, &b"device.example"[..]);
    let urn = (URI, &b"urn:dev:os:victim"[..]);

    assert_eq!(
        name("", &[ours], only_factory),
        Ok("a.factory.example".into())
    );
    assert_eq!(name("", &[other], not_factory), Ok("device.example".into()));
    // Nobody has an endpoint name from an address.
    let address = (IP_ADDRESS, &[192, 0, 2, 1][..]);
    assert_eq!(
        name("", &[ours, address], only_factory),
        Ok("a.factory.example".into())
    );

    for constraints in [only_factory, not_factory, (&[TEN], &[]), (&[], &[TEN])] {
        assert_eq!(name("", &[urn], constraints), Err(CertificateUnknown));
        assert_eq!(name("victim", &[], constraints), Err(CertificateUnknown));
        // The text of a URN, as if it were a DNS name.
        assert!(name("", &[(DNS_NAME, urn.1)], constraints).is_err());
    }
    assert_eq!(name("", &[other], only_factory), Err(CertificateUnknown));
    assert_eq!(name("", &[ours], not_factory), Err(CertificateUnknown));
    assert_eq!(name("", &[ours], (&[TEN], &[])), Err(CertificateUnknown));
    // The application could take either of them.
    assert_eq!(
        name("", &[ours, urn], only_factory),
        Err(CertificateUnknown)
    );
}

#[test]
fn an_authority_cannot_widen_what_the_one_above_it_may_sign() {
    // The second adds the form that the first does not have.
    let first = middle().constrained(&[FACTORY], &[]);
    let second = Template::new("second", &OTHER)
        .authority()
        .constrained(&[FACTORY, TEN], &[]);
    let says = |host: &str, names: Names<'_>| {
        let leaf = Template::new("", &SERVER).names(names);
        let shown = [
            leaf.signed_by("second", &OTHER),
            second.signed_by("middle", &OTHER),
            first.signed_by("root", &P384),
        ];
        let verifier = signed_by_root().verifier(host).unwrap();
        verifier
            .of_session()
            .verify_certificate(&parts(&shown))
            .map(drop)
    };
    let address = (IP_ADDRESS, &[10, 0, 0, 1][..]);
    assert_eq!(
        says("a.factory.example", &[(DNS_NAME, b"a.factory.example")]),
        Ok(())
    );
    assert_eq!(
        says("10.0.0.1", &[address]),
        Err(PeerRejected::CertificateUnknown)
    );
}

#[test]
fn an_authority_that_is_trusted_has_to_be_one_and_be_valid() {
    let plain = certificate(Template::new("root", &P384).self_signed(&P384));
    for not_one in [
        plain,
        certificate(root().usage(SIGNS).self_signed(&P384)),
        certificate(server().signed_by("root", &P384)),
    ] {
        let result = CertificateChecks::new().with_authority(not_one.clone());
        assert_eq!(result.unwrap_err(), DtlsError::Authority);
        let result = ServerCertificate::signed_by(not_one.clone());
        assert_eq!(result.unwrap_err(), DtlsError::Authority);
        let (usage, matching) = (CertificateUsage::TrustAnchorAssertion, Matching::Exact);
        let result = ServerCertificate::new(usage, matching, not_one.as_der());
        assert_eq!(result.unwrap_err(), DtlsError::Authority);
    }
    // The dates are those of when it is used.
    for (from, to) in [PAST, FUTURE] {
        let old = certificate(root().valid(from, to).self_signed(&P384));
        let expected = ServerCertificate::signed_by(old.clone()).unwrap();
        let says = client_says(expected, &chain(&server(), &middle()));
        assert_eq!(says, Err(PeerRejected::CertificateExpired));
        let checks = CertificateChecks::new().with_authority(old).unwrap();
        let says = server_says(checks, &chain(&device(), &middle()));
        assert_eq!(says, Err(PeerRejected::CertificateExpired));
    }
    // It may have only so many authorities below it.
    let last = certificate(
        Template::new("root", &P384)
            .authority_over(0)
            .self_signed(&P384),
    );
    let expected = || ServerCertificate::signed_by(last.clone()).unwrap();
    let direct = [server().signed_by("root", &P384)];
    assert_eq!(client_says(expected(), &direct), Ok(()));
    let says = client_says(expected(), &chain(&server(), &middle()));
    assert_eq!(says, Err(PeerRejected::CertificateUnknown));
}

#[test]
fn without_the_time_no_certificate_is_accepted() {
    let year = 365 * 24 * 60 * 60;
    let at = |time: Option<SystemTime>| checks().with_clock(move || time);
    let in_2025 = UNIX_EPOCH + Duration::from_secs(55 * year);
    let known = certificate(server().self_signed(&SERVER));
    for (time, expected) in [
        (Some(in_2025), Ok(())),
        (None, Err(PeerRejected::CertificateExpired)),
        // What a clock says that nobody has set, or that has gone wrong.
        (Some(UNIX_EPOCH), Err(PeerRejected::CertificateExpired)),
        (
            Some(UNIX_EPOCH - Duration::from_secs(1)),
            Err(PeerRejected::CertificateExpired),
        ),
    ] {
        let leads_to = signed_by_root().with_checks(at(time));
        assert_eq!(
            client_says(leads_to, &chain(&server(), &middle())),
            expected
        );
        let is_known = ServerCertificate::exactly(known.clone()).with_checks(at(time));
        assert_eq!(client_says(is_known, &[known.as_der().to_vec()]), expected);
        let says = server_says(at(time), &chain(&device(), &middle()));
        assert_eq!(says.map(drop), expected);
    }
}

#[test]
fn a_certificate_that_is_known_has_to_be_valid_too() {
    for (from, to) in [PAST, FUTURE] {
        let old = server().valid(from, to).self_signed(&SERVER);
        let expected = ServerCertificate::exactly(certificate(old.clone()));
        assert_eq!(
            client_says(expected, &[old]),
            Err(PeerRejected::CertificateExpired)
        );

        let own = CertificateKeyPair::new(trusted(), P384.private()).unwrap();
        let credentials = DtlsCredentials::new().with_certificates(own, |_| Some("known".into()));
        let clients = Clients::new(None, None, credentials.owners);
        let old = device().valid(from, to).self_signed(&DEVICE);
        let says = clients.verify_certificate(&[&old]);
        assert_eq!(says, Err(PeerRejected::CertificateExpired));
    }
}

#[test]
fn each_certificate_usage_is_what_the_specification_says() {
    use CertificateUsage::*;

    let shown = chain(&server(), &middle());
    let with_root = [shown.clone(), vec![root().self_signed(&P384)]].concat();
    let unsigned = vec![server().self_signed(&SERVER)];
    let keys = [SERVER.public(), OTHER.public(), P384.public()];
    let says = |usage, matching, stored: &[u8], shown: &[Vec<u8>]| {
        let expected = ServerCertificate::new(usage, matching, stored).unwrap();
        client_says(expected.with_checks(checks()), shown).is_ok()
    };
    // Whether each usage takes the server when this is stored: its own certificate, that of the
    // authority between, and that of the root.
    for (usage, right) in [
        (CaConstraint, [false, true, true]),
        (ServiceCertificateConstraint, [true, false, false]),
        (TrustAnchorAssertion, [false, true, true]),
        (DomainIssuedCertificate, [true, false, false]),
    ] {
        for (place, right) in right.into_iter().enumerate() {
            let what = format!("{usage:?} {place}");
            let (stored, key) = (&with_root[place], &keys[place]);
            // The certificate of a server is no authority, which is an error of its own.
            if usage != TrustAnchorAssertion || place != 0 {
                assert_eq!(
                    says(usage, Matching::Exact, stored, &shown),
                    right,
                    "{what}"
                );
            }
            if usage != TrustAnchorAssertion {
                assert_eq!(says(usage, Matching::Exact, key, &shown), right, "{what}");
            }
            for bytes in [stored, key] {
                for (matching, hash) in [
                    (Matching::Sha256, Sha256::digest(bytes).to_vec()),
                    (Matching::Sha384, Sha384::digest(bytes).to_vec()),
                    (Matching::Sha512, Sha512::digest(bytes).to_vec()),
                ] {
                    assert_eq!(says(usage, matching, &hash, &with_root), right, "{what}");
                }
            }
        }
    }
    // The public key of an authority is enough, whether or not that is shown.
    assert!(says(
        TrustAnchorAssertion,
        Matching::Exact,
        &keys[1],
        &shown
    ));
    assert!(says(
        TrustAnchorAssertion,
        Matching::Exact,
        &keys[2],
        &shown
    ));
    assert!(!says(
        TrustAnchorAssertion,
        Matching::Exact,
        &DEVICE.public(),
        &shown
    ));
    // Of the hash of an authority that is not shown nobody can tell.
    let hash = Sha256::digest(&with_root[2]);
    assert!(!says(TrustAnchorAssertion, Matching::Sha256, &hash, &shown));

    // Only the last does without an authority that is trusted in any case.
    let own = &unsigned[0];
    assert!(says(
        DomainIssuedCertificate,
        Matching::Exact,
        own,
        &unsigned
    ));
    assert!(!says(
        ServiceCertificateConstraint,
        Matching::Exact,
        own,
        &unsigned
    ));
    for usage in [CaConstraint, ServiceCertificateConstraint] {
        let expected = ServerCertificate::new(usage, Matching::Exact, &own[..]).unwrap();
        let error = expected.verifier("example.com").unwrap_err();
        assert_eq!(error, DtlsError::NoAuthorities);
    }
}

#[test]
fn only_a_certificate_that_is_not_known_in_full_needs_the_name() {
    use CertificateUsage::*;

    let other = Template::new("example.org", &SERVER);
    let shown = chain(&other, &middle());
    for (usage, stored, expected) in [
        (CaConstraint, 1, Err(PeerRejected::CertificateUnknown)),
        (ServiceCertificateConstraint, 0, Ok(())),
        (
            TrustAnchorAssertion,
            1,
            Err(PeerRejected::CertificateUnknown),
        ),
        (DomainIssuedCertificate, 0, Ok(())),
    ] {
        let expect = || {
            let expected = ServerCertificate::new(usage, Matching::Exact, &shown[stored][..]);
            expected.unwrap().with_checks(checks())
        };
        assert_eq!(client_says(expect(), &shown), expected, "{usage:?}");
        // The name that the application or the account gives counts, and not the host.
        let named = expect().with_server_name("example.org");
        assert_eq!(client_says(named, &shown), Ok(()), "{usage:?}");
    }
}

/// RFC 7925, section 4.4.1, where LwM2M has the name compared (LwM2M Transport 1.1, section 5.2.8.3).
#[test]
fn a_server_with_a_wildcard_is_refused_unless_its_certificate_is_known_in_full() {
    use CertificateUsage::*;

    let refused = Err(PeerRejected::CertificateUnknown);
    let names = [
        (DNS_NAME, &b"example.com"[..]),
        (DNS_NAME, b"*.example.com"),
    ];
    let shown = chain(&Template::new("", &SERVER).names(&names), &middle());
    let key = SERVER.public();
    for (usage, stored, expected) in [
        (CaConstraint, &shown[1], refused),
        (TrustAnchorAssertion, &shown[1], refused),
        (ServiceCertificateConstraint, &key, refused),
        (DomainIssuedCertificate, &key, refused),
        (ServiceCertificateConstraint, &shown[0], Ok(())),
        (DomainIssuedCertificate, &shown[0], Ok(())),
    ] {
        let expect = ServerCertificate::new(usage, Matching::Exact, &stored[..]).unwrap();
        let says = client_says(expect.with_checks(checks()), &shown);
        assert_eq!(says, expected, "{usage:?}");
    }
}

#[test]
fn a_certificate_that_is_known_by_its_key_alone_needs_the_name() {
    use CertificateUsage::*;

    let refused = Err(PeerRejected::CertificateUnknown);
    let other = Template::new("example.org", &SERVER);
    let shown = chain(&other, &middle());
    let (whole, key) = (&shown[0], SERVER.public());
    for usage in [ServiceCertificateConstraint, DomainIssuedCertificate] {
        for (matching, whole, key) in [
            (Matching::Exact, whole.clone(), key.clone()),
            (
                Matching::Sha256,
                Sha256::digest(whole).to_vec(),
                Sha256::digest(&key).to_vec(),
            ),
            (
                Matching::Sha384,
                Sha384::digest(whole).to_vec(),
                Sha384::digest(&key).to_vec(),
            ),
            (
                Matching::Sha512,
                Sha512::digest(whole).to_vec(),
                Sha512::digest(&key).to_vec(),
            ),
        ] {
            let what = format!("{usage:?} {matching:?}");
            let expect = |stored: &[u8]| {
                let expected = ServerCertificate::new(usage, matching, stored).unwrap();
                expected.with_checks(checks())
            };
            assert_eq!(client_says(expect(&whole), &shown), Ok(()), "{what}");
            assert_eq!(client_says(expect(&key), &shown), refused, "{what}");
            let named = |name| expect(&key).with_server_name(name);
            assert_eq!(client_says(named("example.org"), &shown), Ok(()), "{what}");
            // The right name does not make up for another key.
            let strange = chain(&Template::new("example.org", &DEVICE), &middle());
            assert_eq!(
                client_says(named("example.org"), &strange),
                refused,
                "{what}"
            );
        }
    }
}

#[test]
fn a_server_at_an_ip_address_that_is_known_by_its_key_has_that_or_its_sni_name() {
    let says = |host: &str, sni: Option<&str>, names: Names<'_>| {
        let usage = CertificateUsage::DomainIssuedCertificate;
        let mut expected = ServerCertificate::new(usage, Matching::Exact, SERVER.public()).unwrap();
        if let Some(name) = sni {
            expected = expected.with_server_name(name);
        }
        let shown = named("", names, &SERVER).self_signed(&SERVER);
        let verifier = expected.verifier(host).unwrap();
        verifier
            .of_session()
            .verify_certificate(&[&shown])
            .map(drop)
    };
    let refused = Err(PeerRejected::CertificateUnknown);
    let address = (IP_ADDRESS, &[192, 0, 2, 1][..]);
    let name = (DNS_NAME, &b"example.com"[..]);
    assert_eq!(says("192.0.2.1", None, &[address]), Ok(()));
    assert_eq!(says("192.0.2.2", None, &[address]), refused);
    assert_eq!(says("192.0.2.1", None, &[name]), refused);
    assert_eq!(says("192.0.2.1", Some("example.com"), &[name]), Ok(()));
    // The name is then what counts, and not the address (section 5.2.8.4).
    assert_eq!(says("192.0.2.1", Some("example.com"), &[address]), refused);
}

#[test]
fn a_confined_authority_names_a_server_with_a_known_key_only_in_a_form_that_was_compared() {
    let says = |names: Names<'_>| {
        let leaf = named("", names, &SERVER);
        confined(&leaf, (&[FACTORY], &[]), |root, chain| {
            let usage = CertificateUsage::ServiceCertificateConstraint;
            let expected = ServerCertificate::new(usage, Matching::Exact, SERVER.public());
            let checks = CertificateChecks::new().with_authority(root).unwrap();
            let verifier = expected.unwrap().with_checks(checks);
            let verifier = verifier.verifier("a.factory.example").unwrap();
            verifier
                .of_session()
                .verify_certificate(&parts(chain))
                .map(drop)
        })
    };
    assert_eq!(says(&[(DNS_NAME, b"a.factory.example")]), Ok(()));
    assert_eq!(
        says(&[(URI, b"coaps://a.factory.example")]),
        Err(PeerRejected::CertificateUnknown)
    );
}

#[test]
fn a_hash_has_the_length_of_one() {
    use Matching::*;
    for (matching, length) in [(Sha256, 32), (Sha384, 48), (Sha512, 64)] {
        for wrong in [0, length - 1, length + 1] {
            let usage = CertificateUsage::default();
            let result = ServerCertificate::new(usage, matching, vec![1; wrong]);
            assert_eq!(result.unwrap_err(), DtlsError::Hash);
        }
    }
}

#[test]
fn few_signatures_are_looked_at_for_one_peer() {
    // Authorities with one name and other keys, as when one gets a new key, are tried in turn.
    let mut checks = CertificateChecks::new();
    for number in 0..100 {
        let strange = Template::new("root", &P384).authority().padded(number);
        checks = checks
            .with_authority(certificate(strange.self_signed(&P384)))
            .unwrap();
    }
    let forged = |leaf: Template| {
        let mut der = leaf.signed_by("root", &P384);
        *der.last_mut().unwrap() ^= 1;
        [der]
    };
    // Each has a signature that is wrong.
    assert!(server_says(checks.clone(), &forged(device())).is_err());
    let looked_at = super::super::path::looked_at();
    assert_eq!(looked_at, 8);
    let right = [device().signed_by("root", &P384)];
    assert_eq!(server_says(checks, &right), Ok("device".into()));
}

#[test]
fn a_damaged_chain_is_no_reason_to_panic() {
    let whole = chain(&server(), &middle());
    let says = |chain: &[Vec<u8>]| client_says(signed_by_root(), chain);
    for place in 0..whole.len() {
        for at in 0..whole[place].len() {
            let mut damaged = whole.clone();
            damaged[place].truncate(at);
            assert!(says(&damaged).is_err(), "{place} {at}");
            // Every byte is signed, or is of the signature.
            let mut damaged = whole.clone();
            damaged[place][at] ^= 1 << (at % 8);
            assert!(says(&damaged).is_err(), "{place} {at}");
        }
    }
}

/// A key pair with a certificate, and that of the authority between it and the root.
fn own(leaf: &Template, keys: &Keys) -> CertificateKeyPair {
    let [leaf, middle] = <[_; 2]>::try_from(chain(leaf, &middle())).unwrap();
    let own = CertificateKeyPair::new(certificate(leaf), keys.private()).unwrap();
    own.with_authorities([certificate(middle)])
}

fn sessions(checks: CertificateChecks, now: Instant) -> Sessions {
    let own = own(&server(), &SERVER);
    let credentials = DtlsCredentials::new().with_certificate_authorities(
        own,
        checks,
        Certificate::endpoint_name,
    );
    Sessions::new(DtlsConfig::default(), credentials, now)
}

fn setup(leaf: &Template, expected: ServerCertificate) -> Setup {
    let verifier = expected.verifier("example.com").unwrap();
    client(Proof::Certificate(own(leaf, &DEVICE), verifier))
}

#[test]
fn a_client_and_a_server_connect_with_certificates_of_one_authority() {
    let now = Instant::now();
    let mut server = sessions(checks(), now);
    let mut device = Device::start(HERE, &setup(&device(), signed_by_root()), now);
    // The server is asked for by its name, which is not encrypted.
    let hello = device.sent.concat();
    assert!(hello.windows(11).any(|part| part == b"example.com"));
    let peer = connect(&mut server, &mut device, now);
    assert_eq!(peer.endpoint(), Some("device"));
    assert!(works(&mut server, &mut device, &peer, now));
}

#[test]
fn each_side_says_why_it_refuses_a_certificate() {
    const EXPIRED: u8 = 45;
    const UNKNOWN_CA: u8 = 48;

    let now = Instant::now();
    let old = device().valid(PAST.0, PAST.1);
    let mut device = Device::start(HERE, &setup(&old, signed_by_root()), now);
    exchange(&mut sessions(checks(), now), &mut device, now);
    assert_eq!(alert(&device), Some(EXPIRED));

    let stranger = Template::new("stranger", &OTHER).authority();
    let stranger = certificate(stranger.self_signed(&OTHER));
    let expected = ServerCertificate::signed_by(stranger).unwrap();
    let without_time = signed_by_root().with_checks(CertificateChecks::new().with_clock(|| None));
    for (expected, description) in [(expected, UNKNOWN_CA), (without_time, EXPIRED)] {
        let mut server = sessions(checks(), now);
        let mut device = Device::start(HERE, &setup(&super::authorities::device(), expected), now);
        while device.failed.is_none() {
            for datagram in device.take_sent() {
                server.receive(device.address, &datagram, now);
            }
            for (_, datagram) in take_sent(&mut server) {
                device.receive(&datagram, now);
            }
        }
        let sent = device.take_sent().concat();
        let sent: Vec<_> = records(&sent).map(|record| record.fragment).collect();
        assert_eq!(sent, [[2, description]]);
        let error = io_error(device.failed.take().unwrap());
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }
}

#[test]
fn a_client_is_refused_from_when_the_application_says_so() {
    let now = Instant::now();
    let revoked = Arc::new(AtomicBool::new(false));
    let known = revoked.clone();
    let credentials = DtlsCredentials::new().with_certificate_authorities(
        own(&server(), &SERVER),
        checks(),
        move |certificate| {
            let name = certificate.endpoint_name();
            name.filter(|_| !known.load(Ordering::Relaxed))
        },
    );
    let mut server = Sessions::new(DtlsConfig::default(), credentials, now);
    let setup = setup(&device(), signed_by_root());
    connect(&mut server, &mut Device::start(HERE, &setup, now), now);
    revoked.store(true, Ordering::Relaxed);
    let mut device = Device::start("192.0.2.1:8", &setup, now);
    exchange(&mut server, &mut device, now);
    // access_denied.
    assert_eq!(alert(&device), Some(49));
}

#[test]
fn a_client_offers_only_the_cipher_suites_that_it_is_told_to() {
    let connector = |numbers: &[u16]| {
        let expected = signed_by_root();
        let own = own(&device(), &DEVICE);
        let connector = DtlsConnector::with_certificate("example.com:5684", own, expected);
        connector.unwrap().with_cipher_suites(numbers)
    };
    assert!(connector(&[0xC0AE]).is_ok());
    // One for pre-shared keys, one that is not there, and none.
    for numbers in [&[0xC0A8][..], &[0xC023], &[]] {
        assert_eq!(connector(numbers).unwrap_err(), DtlsError::CipherSuites);
    }
    let key = |numbers: &[u16]| {
        let connector = DtlsConnector::new("example.com:5684", "device", key(&KEY));
        connector.unwrap().with_cipher_suites(numbers)
    };
    assert!(key(&[0xC0AE, 0xC0A8]).is_ok());
    assert_eq!(key(&[0xC0AE]).unwrap_err(), DtlsError::CipherSuites);

    let now = Instant::now();
    let verifier = signed_by_root().verifier("example.com").unwrap();
    let proof = Proof::Certificate(own(&device(), &DEVICE), verifier);
    let suites = proof.suites(&[0xC02B, 0xC0A8]);
    let options = ClientOptions {
        suites: Some(&suites),
        ..ClientOptions::default()
    };
    let mut device = Device::start(HERE, &Setup::client(proof, options), now);
    let hello = device.sent.concat();
    let suite = |number: [u8; 2]| hello.windows(2).any(|part| part == number);
    assert!(suite([0xC0, 0x2B]) && !suite([0xC0, 0xAE]) && !suite([0xC0, 0xA8]));
    connect(&mut sessions(checks(), now), &mut device, now);
}

/// A certificate with those of so many authorities above it, each signed by the next, and the last by the
/// root. Also all that is to be shown, in its order.
fn with_authorities(
    leaf: &Template,
    keys: &Keys,
    count: usize,
) -> (CertificateKeyPair, Vec<Vec<u8>>) {
    let leaf = leaf.signed_by("0", &OTHER);
    let above = (0..count).map(|number| {
        let authority = Template::new(&number.to_string(), &OTHER).authority();
        match number + 1 == count {
            true => authority.signed_by("root", &P384),
            false => authority.signed_by(&(number + 1).to_string(), &OTHER),
        }
    });
    let above: Vec<_> = above.collect();
    let own = CertificateKeyPair::new(certificate(leaf.clone()), keys.private()).unwrap();
    let own = own.with_authorities(above.iter().cloned().map(certificate));
    (own, [vec![leaf], above].concat())
}

/// The certificates in the Certificate message among these datagrams, which are in their order.
fn shown(datagrams: &[Vec<u8>]) -> Vec<Vec<u8>> {
    const CERTIFICATE: u8 = 11;
    let number = |bytes: &[u8]| {
        let [high, middle, low] = *bytes.first_chunk().unwrap();
        usize::from(high) << 16 | usize::from(middle) << 8 | usize::from(low)
    };
    let mut body = Vec::new();
    let records = datagrams.iter().flat_map(|datagram| records(datagram));
    for record in records.filter(|it| it.epoch == 0 && it.content_type == HANDSHAKE) {
        let mut rest = record.fragment;
        while !rest.is_empty() {
            let (header, behind) = rest.split_at(12);
            let (fragment, behind) = behind.split_at(number(&header[9..]));
            if header[0] == CERTIFICATE {
                assert_eq!(number(&header[6..]), body.len());
                body.extend(fragment);
            }
            rest = behind;
        }
    }
    let mut rest = &body[3..];
    let mut certificates = Vec::new();
    while !rest.is_empty() {
        let (certificate, behind) = rest[3..].split_at(number(rest));
        certificates.push(certificate.to_vec());
        rest = behind;
    }
    certificates
}

/// Each certifies the one before it (RFC 5246, section 7.4.2).
#[test]
fn both_sides_show_the_certificates_of_several_authorities_in_their_order() {
    let now = Instant::now();
    let (own, of_server) = with_authorities(&server(), &SERVER, 3);
    let credentials =
        DtlsCredentials::new().with_certificate_authorities(own, checks(), |_| Some("d".into()));
    let mut server = Sessions::new(DtlsConfig::default(), credentials, now);
    let (own, of_device) = with_authorities(&device(), &DEVICE, 3);
    let verifier = signed_by_root().verifier("example.com").unwrap();
    let mut device = Device::start(HERE, &client(Proof::Certificate(own, verifier)), now);

    let (mut up, mut down) = (Vec::new(), Vec::new());
    while !device.sent.is_empty() {
        for datagram in device.take_sent() {
            server.receive(device.address, &datagram, now);
            up.push(datagram);
        }
        for (_, datagram) in take_sent(&mut server) {
            device.receive(&datagram, now);
            down.push(datagram);
        }
    }
    assert!(device.connected, "{:?}", device.failed);
    assert_eq!(shown(&down), of_server);
    assert_eq!(shown(&up), of_device);
}

async fn bind(own: CertificateKeyPair) -> io::Result<DtlsServer> {
    let credentials =
        pre_shared_keys().with_certificate_authorities(own, checks(), |_| Some("d".into()));
    DtlsServer::bind_with_credentials("127.0.0.1:0", credentials, DtlsConfig::default()).await
}

fn connector(own: CertificateKeyPair) -> Result<DtlsConnector, DtlsError> {
    DtlsConnector::with_certificate("example.com:5684", own, signed_by_root())
}

/// RFC 5246, section 7.4.2. Otherwise only the handshakes would fail.
#[tokio::test]
async fn authorities_that_are_not_in_order_are_refused_at_once() {
    let (own, of_device) = with_authorities(&device(), &DEVICE, 2);
    assert!(connector(own.clone()).is_ok());
    let turned = [&of_device[2], &of_device[1]].map(|der| certificate(der.clone()));
    let turned = own.with_authorities(turned);
    let error = connector(turned.clone()).err().unwrap();
    assert_eq!(error, DtlsError::AuthoritiesOrder);
    let error = bind(turned).await.err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
}

#[tokio::test]
async fn more_authorities_than_can_be_shown_are_refused_at_once() {
    let start = |own| {
        let verifier = signed_by_root().verifier("example.com").unwrap();
        Session::client(
            &client(Proof::Certificate(own, verifier)),
            None,
            Instant::now(),
        )
    };

    let (most, _) = with_authorities(&device(), &DEVICE, MAX_AUTHORITIES);
    assert!(connector(most.clone()).is_ok());
    assert!(bind(most.clone()).await.is_ok());
    // It is as many as the library takes.
    assert!(start(most).is_ok());

    let (more, _) = with_authorities(&device(), &DEVICE, MAX_AUTHORITIES + 1);
    let error = connector(more.clone()).err().unwrap();
    assert_eq!(error, DtlsError::TooManyAuthorities);
    let error = bind(more.clone()).await.err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert!(start(more).is_err());
}
