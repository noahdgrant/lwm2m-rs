//! How much memory clients that show the certificate of another, and do not have its private key, can
//! make a server take with handshakes.
#![cfg(all(feature = "dtls", target_os = "linux"))]

mod attack;
mod keys;

use attack::{Probe, certificates, grown_by_handshakes};
use keys::{DEVICE, Keys, SERVER, Template};
use lwm2m_tokio::{
    Certificate, CertificateKeyPair, DtlsConfig, DtlsConnector, DtlsCredentials, DtlsServer,
    PreSharedKey, ServerTransport,
};

/// `DtlsConfig` says 10 for its 200 handshakes.
const MOST: usize = 10_000_000;

fn own(subject: &str, keys: &Keys) -> CertificateKeyPair {
    let certificate = Template::new(subject, keys).self_signed(keys);
    CertificateKeyPair::new(Certificate::new(certificate).unwrap(), keys.private()).unwrap()
}

#[tokio::test]
async fn handshakes_with_the_certificate_of_another_take_little_memory() {
    let known = own("device", &DEVICE);
    let shown = known.certificate().clone();
    let server = own("server", &SERVER);
    let credentials = DtlsCredentials::new()
        .with_pre_shared_keys(|_| PreSharedKey::new([1; 16]).ok())
        .with_certificates(server.clone(), move |certificate| {
            (certificate == known.certificate()).then(|| "device".into())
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
    // What comes after the first is not looked at.
    let shown = certificates(&[shown.as_der(), &[1; 3600]]);
    let grown = grown_by_handshakes(address, &probe, Some(&shown), 5).await;
    assert!(grown < MOST, "{grown} bytes");
}
