//! How much memory clients that show the certificate of another, and do not have its private key, can
//! make a server take with handshakes.
#![cfg(all(feature = "dtls", target_os = "linux"))]

use std::sync::atomic::{AtomicUsize, Ordering};

mod attack;
mod keys;

use attack::{Probe, certificates, grown_by_handshakes};
use keys::{DEVICE, Keys, OTHER, P384, SERVER, Template};
use lwm2m_tokio::{
    Certificate, CertificateChecks, CertificateKeyPair, DtlsConfig, DtlsConnector, DtlsCredentials,
    DtlsServer, PreSharedKey, ServerTransport,
};

/// `DtlsConfig` says 10 for its 200 handshakes.
const MOST: usize = 10_000_000;

fn own(subject: &str, keys: &Keys) -> CertificateKeyPair {
    let certificate = Template::new(subject, keys).self_signed(keys);
    CertificateKeyPair::new(Certificate::new(certificate).unwrap(), keys.private()).unwrap()
}

#[tokio::test]
async fn handshakes_with_the_certificate_of_another_take_little_memory() {
    static FOLLOWED: AtomicUsize = AtomicUsize::new(0);
    // As many as a client can show, and about as large as they can be: 6.8 kB in all.
    let root = Template::new("root", &P384).authority();
    let authority = |name| Template::new(name, &OTHER).authority().padded(1390);
    let shown = [
        Template::new("device", &DEVICE)
            .padded(1390)
            .signed_by("last", &OTHER),
        authority("last").signed_by("middle", &OTHER),
        authority("middle").signed_by("first", &OTHER),
        authority("first").signed_by("root", &P384),
    ];
    let root = Certificate::new(root.self_signed(&P384)).unwrap();
    let checks = CertificateChecks::new().with_authority(root).unwrap();
    let server = own("server", &SERVER);
    let credentials = DtlsCredentials::new()
        .with_pre_shared_keys(|_| PreSharedKey::new([1; 16]).ok())
        .with_certificate_authorities(server.clone(), checks, |certificate| {
            FOLLOWED.fetch_add(1, Ordering::Relaxed);
            certificate.endpoint_name()
        });
    let config = DtlsConfig::default();
    let mut transport = DtlsServer::bind_with_credentials("127.0.0.1:0", credentials, config)
        .await
        .unwrap();
    let address = transport.local_addr().unwrap();
    tokio::spawn(async move { transport.receive(&mut [0; 2048]).await.map(drop) });
    let connector = |silent: std::net::SocketAddr| {
        let known = server.certificate().clone();
        DtlsConnector::with_certificate(&silent.to_string(), own("device", &DEVICE), known).unwrap()
    };
    let probe = Probe::new(address, connector).await;
    let shown = certificates(&shown.each_ref().map(Vec::as_slice));
    let grown = grown_by_handshakes(address, &probe, Some(&shown), 5).await;
    assert!(FOLLOWED.load(Ordering::Relaxed) > 0);
    assert!(grown < MOST, "{grown} bytes");
}
