//! How much memory clients without a key can make a server take with handshakes.
#![cfg(all(feature = "dtls", target_os = "linux"))]

mod attack;

use attack::{Probe, connector, grown_by_handshakes};
use lwm2m_tokio::{DtlsServer, ServerTransport};

/// It was 4 MB when this was written, and `DtlsConfig` says 10 for its 200 handshakes.
const MOST: usize = 8_000_000;

#[tokio::test]
async fn handshakes_that_are_never_completed_take_little_memory() {
    let mut server = DtlsServer::bind("127.0.0.1:0", |_: &[u8]| None)
        .await
        .unwrap();
    let address = server.local_addr().unwrap();
    tokio::spawn(async move { server.receive(&mut [0; 2048]).await.map(drop) });
    let probe = Probe::new(address, |silent| connector(silent, "device")).await;
    let grown = grown_by_handshakes(address, &probe, None, 3).await;
    assert!(grown < MOST, "{grown} bytes");
}
