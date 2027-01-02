//! How much memory one who forges the addresses of clients can make a server take.
#![cfg(all(feature = "dtls", target_os = "linux"))]

mod attack;

use std::{sync::Arc, time::Duration};

use attack::{Probe, connected, connector, memory, record};
use lwm2m_core::registration::ProtocolVersion;
use lwm2m_tokio::{
    Connection, Connector, DtlsConnection, DtlsServer, PreSharedKey, ServerTransport,
};
use tokio::{net::UdpSocket, time::timeout};

const SESSIONS: usize = 50;

/// It was 2 kB more for each session when this was written. `DtlsConfig` says 30 with the session
/// itself.
const MOST: usize = 20_000;

const CHANGE_CIPHER_SPEC: u8 = 20;
const APPLICATION_DATA: u8 = 23;

/// Passes on what a client and the server send each other. Whoever has the socket to the server
/// can send from the client's address.
async fn relay(client: UdpSocket, server: Arc<UdpSocket>) {
    let (mut up, mut down) = ([0; 2048], [0; 2048]);
    loop {
        tokio::select! {
            received = client.recv_from(&mut up) => {
                let (length, from) = received.unwrap();
                client.connect(from).await.unwrap();
                server.send(&up[..length]).await.unwrap();
            }
            length = server.recv(&mut down) => {
                client.send(&down[..length.unwrap()]).await.unwrap();
            }
        }
    }
}

/// Small records that are not encrypted make the server use its buffers in another order, and a
/// large one then makes the next of them large.
async fn attack(forged: &UdpSocket, probe: &Probe) {
    let mut number = 0;
    for size in [2030, 2035, 18_418, 18_419] {
        for count in (1..=8).chain([100]) {
            number += 200;
            let small = (0..count).map(|n| record(CHANGE_CIPHER_SPEC, 0, number + n, &[1]));
            let small = small.collect::<Vec<_>>().concat();
            // Behind one that seems to be encrypted.
            let hidden = [record(APPLICATION_DATA, 1, number, &[0; 40]), small.clone()].concat();
            forged.send(&small).await.unwrap();
            let plain = record(CHANGE_CIPHER_SPEC, 0, number + 199, &vec![1; size]);
            forged.send(&plain).await.unwrap();
            forged.send(&hidden).await.unwrap();
            let encrypted = record(APPLICATION_DATA, 1, number + 199, &vec![0; size]);
            forged.send(&encrypted).await.unwrap();
            probe.wait().await;
        }
    }
}

async fn echo(connection: &mut DtlsConnection) {
    connection.send(b"hello").await.unwrap();
    let mut buffer = [0; 100];
    let length = timeout(Duration::from_secs(60), connection.receive(&mut buffer)).await;
    assert_eq!(&buffer[..length.unwrap().unwrap()], b"hello");
}

#[tokio::test]
async fn forged_datagrams_make_sessions_take_little_memory() {
    let mut server = DtlsServer::bind("127.0.0.1:0", |_: &[u8]| PreSharedKey::new([1; 16]).ok())
        .await
        .unwrap();
    let address = server.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = [0; 2048];
        loop {
            let (length, from) = server.receive(&mut buffer).await.unwrap();
            server.send(&from, &buffer[..length]).await.unwrap();
        }
    });
    let probe = Probe::new(address, |silent| connector(silent, "device")).await;

    let mut sessions = Vec::new();
    for n in 0..SESSIONS {
        let near = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let connector = connector(near.local_addr().unwrap(), &format!("device-{n}"));
        let forged = Arc::new(connected(address).await);
        tokio::spawn(relay(near, Arc::clone(&forged)));
        sessions.push((
            connector.connect(ProtocolVersion::V1_1).await.unwrap(),
            forged,
        ));
    }

    let before = memory();
    // Before the client's first data the server still takes what is not encrypted.
    for (connection, forged) in &mut sessions {
        attack(forged, &probe).await;
        echo(connection).await;
        attack(forged, &probe).await;
        echo(connection).await;
    }
    let grown = memory().saturating_sub(before);
    println!("{} bytes for each of {SESSIONS} sessions", grown / SESSIONS);
    assert!(grown < SESSIONS * MOST, "{grown} bytes");
}
