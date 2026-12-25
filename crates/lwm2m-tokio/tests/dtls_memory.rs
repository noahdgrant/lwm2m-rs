//! How much memory clients without a key can make a server take. It is alone in its process, as it
//! measures all of that.
#![cfg(all(feature = "dtls", target_os = "linux"))]

use std::{net::SocketAddr, time::Duration};

use lwm2m_tokio::{Connector, DtlsConnector, DtlsServer, PreSharedKey, ServerTransport};
use tokio::{net::UdpSocket, time::timeout};

/// More than a server has handshakes by default.
const CLIENTS: usize = 300;

/// What the default limits come to, as `DtlsConfig` says, and a quarter for what is not counted
/// there.
const MOST: usize = 25_000_000;

const HANDSHAKE: u8 = 22;
const HELLO_VERIFY_REQUEST: u8 = 3;
const SERVER_HELLO: u8 = 2;

fn memory() -> usize {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = (status.lines().find_map(|line| line.strip_prefix("VmRSS:"))).unwrap();
    let kilobytes: usize = line.trim().trim_end_matches(" kB").parse().unwrap();
    kilobytes * 1024
}

/// The first datagram of a client.
async fn client_hello() -> Vec<u8> {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server = socket.local_addr().unwrap().to_string();
    let key = PreSharedKey::new([1; 16]).unwrap();
    let connector = DtlsConnector::new(&server, "device", key).unwrap();
    let mut buffer = [0; 2048];
    tokio::select! {
        _ = connector.connect() => panic!("nobody answers"),
        length = socket.recv(&mut buffer) => buffer[..length.unwrap()].to_vec(),
    }
}

/// The same once more, with a cookie.
fn with_cookie(hello: &[u8], cookie: &[u8]) -> Vec<u8> {
    let mut hello = hello.to_vec();
    // The numbers of the record and of the message.
    (hello[10], hello[18]) = (1, 1);
    // The headers, the version, the random and an empty session ID.
    let at = 13 + 12 + 2 + 32 + 1;
    assert_eq!(hello[at - 1..=at], [0, 0]);
    hello[at] = 32;
    hello.splice(at + 1..at + 1, cookie.iter().copied());
    for length in [11, 15, 23] {
        let old = u16::from_be_bytes([hello[length], hello[length + 1]]);
        hello[length..length + 2].copy_from_slice(&(old + 32).to_be_bytes());
    }
    hello
}

/// Fragments of a message that is never complete, each in a record.
fn useless(datagram: u8, records: u8, size: u8) -> Vec<u8> {
    let record = |n| {
        let header = [HANDSHAKE, 0xFE, 0xFD, 0, 0, 0, 0, 0, 1, datagram, n, 0];
        // Of message 3, when message 2 is the next.
        let message = [16, 0, 255, 255, 0, 3, 0, datagram, n, 0, 0, size];
        [&header[..], &[12 + size], &message, &vec![0; size.into()]].concat()
    };
    (0..records).flat_map(record).collect()
}

/// Waits for the handshake message of this type from the server.
async fn answer(socket: &UdpSocket, message: u8) -> Vec<u8> {
    let mut buffer = [0; 2048];
    let wait = async {
        loop {
            let length = socket.recv(&mut buffer).await.unwrap();
            if buffer[0] == HANDSHAKE && buffer[13] == message {
                return buffer[..length].to_vec();
            }
        }
    };
    timeout(Duration::from_secs(20), wait).await.unwrap()
}

async fn connected(server: SocketAddr) -> UdpSocket {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.connect(server).await.unwrap();
    socket
}

#[tokio::test]
async fn handshakes_that_are_never_completed_take_little_memory() {
    let mut server = DtlsServer::bind("127.0.0.1:0", |_: &[u8]| None)
        .await
        .unwrap();
    let address = server.local_addr().unwrap();
    tokio::spawn(async move { server.receive(&mut [0; 2048]).await.map(drop) });
    let hello = client_hello().await;
    let probe = connected(address).await;

    let before = memory();
    let mut clients = Vec::new();
    for _ in 0..CLIENTS {
        let client = connected(address).await;
        client.send(&hello).await.unwrap();
        let verify = answer(&client, HELLO_VERIFY_REQUEST).await;
        let cookie = &verify[verify.len() - 32..];
        client.send(&with_cookie(&hello, cookie)).await.unwrap();
        answer(&client, SERVER_HELLO).await;
        for datagram in 0..12 {
            // As many small ones as the library takes, and what costs the most of what we take.
            client.send(&useless(datagram, 8, 1)).await.unwrap();
            client.send(&useless(datagram, 4, 240)).await.unwrap();
        }
        // The server has had all of it when it answers what was sent after it.
        probe.send(&hello).await.unwrap();
        answer(&probe, HELLO_VERIFY_REQUEST).await;
        clients.push(client);
    }
    let grown = memory().saturating_sub(before);
    assert!(grown < MOST, "{grown} bytes");
}
