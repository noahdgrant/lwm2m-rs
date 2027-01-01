//! What a client with little memory asks its server for.

use lwm2m_core::{
    blockwise::BlockSize,
    bootstrap::{CertificateUsage, Matching},
    dtls::MaxFragmentLength,
    registration::ProtocolVersion,
};

use super::{
    certificates::{own, servers},
    raw_public_keys::HERE,
    *,
};
use crate::ServerTransport;

/// What protects a record with AES-CCM-8 or AES-GCM, in its fragment.
const PROTECTION: usize = 8 + 16;

const SIZES: [MaxFragmentLength; 4] = [
    MaxFragmentLength::Bytes512,
    MaxFragmentLength::Bytes1024,
    MaxFragmentLength::Bytes2048,
    MaxFragmentLength::Bytes4096,
];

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

fn asking_for(proof: Proof, size: Option<MaxFragmentLength>) -> Setup {
    let options = ClientOptions {
        max_fragment_length: size,
        keeps_session: true,
        ..ClientOptions::default()
    };
    Setup::client(proof, options)
}

/// Connects the two, and gives all that both have sent.
fn connects(server: &mut Sessions, device: &mut Device, now: Instant) -> (DtlsPeer, Vec<Vec<u8>>) {
    let mut all = Vec::new();
    let mut greeted = false;
    loop {
        let up = device.take_sent();
        for datagram in &up {
            server.receive(device.address, datagram, now);
        }
        let down: Vec<_> = take_sent(server)
            .into_iter()
            .map(|(_, datagram)| datagram)
            .collect();
        for datagram in &down {
            device.receive(datagram, now);
        }
        let is_quiet = up.is_empty() && down.is_empty();
        all.extend(up);
        all.extend(down);
        if is_quiet && greeted {
            break;
        }
        if is_quiet {
            assert!(device.connected, "{:?}", device.failed);
            device.send(b"hello", now);
            greeted = true;
        }
    }
    (server.poll_received().unwrap().0, all)
}

/// RFC 7925, section 15, and RFC 6066, section 4.
#[test]
fn no_record_carries_more_than_a_client_has_asked_for() {
    let now = Instant::now();
    for proof in proofs() {
        for size in SIZES {
            let mut server = server_of_all(now);
            let setup = asking_for(proof.clone(), Some(size));
            let mut device = Device::start(HERE, &setup, now);
            let (peer, sent) = connects(&mut server, &mut device, now);
            let longest = (sent.iter())
                .flat_map(|datagram| records(datagram))
                .map(|record| record.fragment.len());
            assert!(longest.max().unwrap() <= size.bytes() + PROTECTION);
            assert_eq!(device.session.max_fragment_length(), Some(size));
            assert_eq!(peer.max_fragment_length(), Some(size));
            assert_eq!(DtlsServer::block_size(&peer), Some(size.block_size()));

            // What goes on with the session has the same (section 4).
            let last = device.session.kept();
            let again = Session::client(&setup, last.as_ref(), now).unwrap();
            let mut device = Device::of(HERE, again);
            let (peer, _) = connects(&mut server, &mut device, now);
            assert!(device.session.is_resumed());
            assert_eq!(peer.max_fragment_length(), Some(size));
        }
    }
}

#[test]
fn records_are_as_large_as_ever_for_a_client_that_asks_for_nothing() {
    let now = Instant::now();
    let mut server = server_of_all(now);
    let [proof, ..] = proofs();
    let mut device = Device::start(HERE, &asking_for(proof, None), now);
    let (peer, _) = connects(&mut server, &mut device, now);
    assert_eq!(peer.max_fragment_length(), None);
    assert_eq!(DtlsServer::block_size(&peer), None::<BlockSize>);
}

/// RFC 7924, and RFC 7925, section 4.4.
#[test]
fn a_server_need_not_send_a_certificate_that_its_client_has_in_full() {
    let now = Instant::now();
    let shown = servers().certificate().clone();
    let [.., in_full] = proofs();
    let hash = <sha2::Sha256 as sha2::Digest>::digest(shown.as_der()).to_vec();
    let usage = CertificateUsage::DomainIssuedCertificate;
    let by_hash = ServerCertificate::new(usage, Matching::Sha256, hash).unwrap();
    let by_hash = by_hash.verifier("localhost").unwrap();
    let by_hash = Proof::Certificate(own("my device", &DEVICE), by_hash);
    for (proof, is_sent) in [(in_full, false), (by_hash, true)] {
        let mut server = server_of_all(now);
        let mut device = Device::start(HERE, &asking_for(proof, None), now);
        let (_, sent) = connects(&mut server, &mut device, now);
        // Something in the middle, as a message can be in several records.
        let part = &shown.as_der()[100..140];
        let mut windows = sent
            .iter()
            .flat_map(|datagram| datagram.windows(part.len()));
        assert_eq!(windows.any(|window| window == part), is_sent);
    }
}

/// An authority is not what the server shows, so its hash would be of no use.
#[test]
fn only_the_certificate_of_the_server_itself_is_one_that_it_need_not_send() {
    let stored = servers().certificate().as_der().to_vec();
    for (usage, is_of_server) in [
        (CertificateUsage::CaConstraint, false),
        (CertificateUsage::ServiceCertificateConstraint, true),
        (CertificateUsage::TrustAnchorAssertion, false),
        (CertificateUsage::DomainIssuedCertificate, true),
    ] {
        let expected = ServerCertificate::new(usage, Matching::Exact, stored.clone()).unwrap();
        let verifier = expected
            .with_checks(
                CertificateChecks::new()
                    .with_authority(servers().certificate().clone())
                    .unwrap(),
            )
            .verifier("localhost")
            .unwrap();
        assert_eq!(verifier.certificate().is_some(), is_of_server, "{usage:?}");
    }
}

/// Connectors that ask for other records are not for the same sessions.
#[test]
fn a_connector_is_another_with_other_records() {
    let of = || DtlsConnector::new("192.0.2.1:5684", "device", key(&KEY)).unwrap();
    let small = || of().with_max_fragment_length(MaxFragmentLength::Bytes512);
    assert!(small().is_same(&small()));
    assert!(!small().is_same(&of()));
    let now = Instant::now();
    let mut server = server_of_all(now);
    let setup = small().setup(ProtocolVersion::V1_1);
    let mut device = Device::start(HERE, &setup, now);
    let (peer, _) = connects(&mut server, &mut device, now);
    assert_eq!(
        peer.max_fragment_length(),
        Some(MaxFragmentLength::Bytes512)
    );
}
