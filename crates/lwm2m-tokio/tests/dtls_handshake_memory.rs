//! How much memory clients without a key can make a server take with handshakes.
#![cfg(all(feature = "dtls", target_os = "linux"))]

mod attack;

use attack::{HANDSHAKE, HELLO_VERIFY_REQUEST, Probe, answer, connected, memory, record};
use lwm2m_tokio::{DtlsServer, ServerTransport};

/// More than a server has handshakes by default.
const CLIENTS: usize = 300;

/// It was 20 MB when this was written, and `DtlsConfig` says 30.
const MOST: usize = 25_000_000;

const SERVER_HELLO: u8 = 2;

/// The hello once more, with a cookie.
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

/// A datagram with fragments of these sizes of the next message, which is never complete.
fn useless(number: u16, offset: u16, sizes: &[usize]) -> Vec<u8> {
    let fragment = |(n, size): (u16, &usize)| {
        let [high, low] = (offset + n).to_be_bytes();
        let [size_high, size_low] = u16::try_from(*size).unwrap().to_be_bytes();
        let header = [16, 0, 255, 255, 0, 2, 0, high, low, 0, size_high, size_low];
        let content = [&header[..], &vec![0; *size]].concat();
        record(HANDSHAKE, 0, number + n, &content)
    };
    (0..).zip(sizes).flat_map(fragment).collect()
}

#[tokio::test]
async fn handshakes_that_are_never_completed_take_little_memory() {
    let mut server = DtlsServer::bind("127.0.0.1:0", |_: &[u8]| None)
        .await
        .unwrap();
    let address = server.local_addr().unwrap();
    tokio::spawn(async move { server.receive(&mut [0; 2048]).await.map(drop) });
    let probe = Probe::new(address).await;

    let before = memory();
    let mut clients = Vec::new();
    for _ in 0..CLIENTS {
        let client = connected(address).await;
        client.send(&probe.hello).await.unwrap();
        let verify = answer(&client, HELLO_VERIFY_REQUEST).await;
        let cookie = &verify[verify.len() - 32..];
        let hello = with_cookie(&probe.hello, cookie);
        client.send(&hello).await.unwrap();
        answer(&client, SERVER_HELLO).await;
        let (mut number, mut offset) = (0, 60_000);
        for records in [3, 4] {
            // The first round only fills the queue. The sizes of the others are such that a buffer
            // has to grow, and gets twice what it had.
            for size in [0, 900, 910, 1850] {
                for _ in 0..6 {
                    // Of an earlier part than all before it, so it is kept and the last is not. It
                    // is small, but gets the buffers that were made large.
                    offset -= 10;
                    let mut sizes = vec![1; records];
                    let small = useless(number, offset, &sizes);
                    client.send(&small).await.unwrap();
                    number += 10;
                    for place in 0..if size == 0 { 0 } else { records } {
                        // Taken for a repetition, so it is copied to free buffers and dropped.
                        sizes[place] = size;
                        let large = useless(number, offset, &sizes);
                        client.send(&large).await.unwrap();
                        sizes[place] = 1;
                        number += 10;
                    }
                }
                probe.wait().await;
            }
        }
        clients.push(client);
    }
    let grown = memory().saturating_sub(before);
    assert!(grown < MOST, "{grown} bytes");
}
