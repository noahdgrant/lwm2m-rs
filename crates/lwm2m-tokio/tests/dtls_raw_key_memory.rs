//! How much memory clients that know a public key, and not its private key, can make a server take
//! with handshakes.
#![cfg(all(feature = "dtls", target_os = "linux"))]

mod attack;
mod keys;

use attack::{Probe, grown_by_handshakes, raw_public_key};
use keys::{DEVICE, Keys, SERVER};
use lwm2m_tokio::{
    DtlsConfig, DtlsConnector, DtlsCredentials, DtlsServer, PreSharedKey, RawKeyPair, RawPublicKey,
    ServerTransport,
};

/// It was 4 MB when this was written, and `DtlsConfig` says 10 for its 200 handshakes.
const MOST: usize = 8_000_000;

fn pair(keys: &Keys) -> RawKeyPair {
    let public_key = RawPublicKey::new(keys.public()).unwrap();
    RawKeyPair::new(public_key, keys.private()).unwrap()
}

#[tokio::test]
async fn handshakes_with_the_public_key_of_another_take_little_memory() {
    let credentials = DtlsCredentials::new()
        .with_pre_shared_keys(|_| PreSharedKey::new([1; 16]).ok())
        .with_raw_public_keys(pair(&SERVER), |key| {
            (key == DEVICE.public()).then(|| "device".into())
        });
    let config = DtlsConfig::default();
    let mut server = DtlsServer::bind_with_credentials("127.0.0.1:0", credentials, config)
        .await
        .unwrap();
    let address = server.local_addr().unwrap();
    tokio::spawn(async move { server.receive(&mut [0; 2048]).await.map(drop) });
    let connector = |silent: std::net::SocketAddr| {
        let server = RawPublicKey::new(SERVER.public()).unwrap();
        DtlsConnector::with_raw_public_key(&silent.to_string(), pair(&DEVICE), server).unwrap()
    };
    let probe = Probe::new(address, connector).await;
    let shown = raw_public_key(&DEVICE.public());
    let grown = grown_by_handshakes(address, &probe, Some(&shown), 5).await;
    assert!(grown < MOST, "{grown} bytes");
}
