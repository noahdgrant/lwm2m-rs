//! What it takes to attack a server over a socket and to measure what that costs it.
#![allow(dead_code)] // Each test has some of it.

use std::{net::SocketAddr, time::Duration};

use lwm2m_core::registration::ProtocolVersion;
use lwm2m_tokio::{Connector, DtlsConnector, PreSharedKey};
use tokio::{net::UdpSocket, time::timeout};

pub const HANDSHAKE: u8 = 22;
pub const HELLO_VERIFY_REQUEST: u8 = 3;

/// The resident memory of this process, so there is one test in each that measures it.
pub fn memory() -> usize {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = (status.lines().find_map(|line| line.strip_prefix("VmRSS:"))).unwrap();
    let kilobytes: usize = line.trim().trim_end_matches(" kB").parse().unwrap();
    kilobytes * 1024
}

pub fn connector(server: SocketAddr, identity: &str) -> DtlsConnector {
    let key = PreSharedKey::new([1; 16]).unwrap();
    DtlsConnector::new(&server.to_string(), identity, key).unwrap()
}

pub fn record(content_type: u8, epoch: u8, number: u16, content: &[u8]) -> Vec<u8> {
    let header = [content_type, 0xFE, 0xFD, 0, epoch, 0, 0, 0, 1];
    let length = u16::try_from(content.len()).unwrap();
    [
        &header[..],
        &number.to_be_bytes(),
        &length.to_be_bytes(),
        content,
    ]
    .concat()
}

pub async fn connected(server: SocketAddr) -> UdpSocket {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.connect(server).await.unwrap();
    socket
}

/// Waits for the handshake message of this type from the server.
pub async fn answer(socket: &UdpSocket, message: u8) -> Vec<u8> {
    let mut buffer = [0; 2048];
    let wait = async {
        loop {
            let length = socket.recv(&mut buffer).await.unwrap();
            if buffer[0] == HANDSHAKE && buffer[13] == message {
                return buffer[..length].to_vec();
            }
        }
    };
    timeout(Duration::from_secs(60), wait).await.unwrap()
}

/// Finds out when a server has had all that was sent to it.
pub struct Probe {
    socket: UdpSocket,
    /// The first datagram of a client.
    pub hello: Vec<u8>,
}

impl Probe {
    /// The client is what `connector` makes for the address it is given.
    pub async fn new(
        server: SocketAddr,
        connector: impl FnOnce(SocketAddr) -> DtlsConnector,
    ) -> Self {
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let connector = connector(silent.local_addr().unwrap());
        let mut buffer = [0; 2048];
        let hello = tokio::select! {
            _ = connector.connect(ProtocolVersion::V1_1) => panic!("nobody answers"),
            length = silent.recv(&mut buffer) => buffer[..length.unwrap()].to_vec(),
        };
        let socket = connected(server).await;
        Self { socket, hello }
    }

    /// The server answers this after what came before it.
    pub async fn wait(&self) {
        self.socket.send(&self.hello).await.unwrap();
        answer(&self.socket, HELLO_VERIFY_REQUEST).await;
    }
}

/// More than a server has handshakes by default.
const CLIENTS: usize = 300;

const SERVER_HELLO: u8 = 2;
const CERTIFICATE: u8 = 11;

/// How much of a Certificate message comes in one datagram. The server takes one of 8 KiB in all.
const PART: usize = 1400;

/// A length of a handshake message, which has 3 bytes.
fn length(length: usize) -> [u8; 3] {
    let [_, high, middle, low] = u32::try_from(length).unwrap().to_be_bytes();
    [high, middle, low]
}

/// The body of a Certificate message with a raw public key (RFC 7250, section 3).
pub fn raw_public_key(key: &[u8]) -> Vec<u8> {
    [&length(key.len()), key].concat()
}

/// The body of a Certificate message with these (RFC 5246, section 7.4.2).
pub fn certificates(chain: &[&[u8]]) -> Vec<u8> {
    let list = chain.iter().flat_map(|one| raw_public_key(one));
    raw_public_key(&list.collect::<Vec<_>>())
}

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

/// A datagram with fragments of these sizes of a message with this number, which is never complete.
fn useless(message: u8, number: u16, offset: u16, sizes: &[usize]) -> Vec<u8> {
    let fragment = |(n, size): (u16, &usize)| {
        let [high, low] = (offset + n).to_be_bytes();
        let [size_high, size_low] = u16::try_from(*size).unwrap().to_be_bytes();
        let header = [
            16, 0, 255, 255, 0, message, 0, high, low, 0, size_high, size_low,
        ];
        let content = [&header[..], &vec![0; *size]].concat();
        record(HANDSHAKE, 0, number + n, &content)
    };
    (0..).zip(sizes).flat_map(fragment).collect()
}

/// The memory that a server in this process takes more once many clients have sent it what makes a
/// handshake as large as it can be. They first show what is `shown`, the body of a Certificate message.
pub async fn grown_by_handshakes(server: SocketAddr, probe: &Probe, shown: Option<&[u8]>) -> usize {
    let before = memory();
    let mut clients = Vec::new();
    for n in 0..CLIENTS {
        // In a datagram: as many as a client has to say, or many more.
        let records = if n % 2 == 0 { 5 } else { 40 };
        let client = connected(server).await;
        client.send(&probe.hello).await.unwrap();
        let verify = answer(&client, HELLO_VERIFY_REQUEST).await;
        let cookie = &verify[verify.len() - 32..];
        let hello = with_cookie(&probe.hello, cookie);
        client.send(&hello).await.unwrap();
        answer(&client, SERVER_HELLO).await;
        let (mut message, mut number, mut offset) = (2, 2, 60_000);
        if let Some(shown) = shown {
            for (at, part) in (0..).step_by(PART).zip(shown.chunks(PART)) {
                let (whole, at, length) = (length(shown.len()), length(at), length(part.len()));
                let content = [&[CERTIFICATE], &whole[..], &[0, 2], &at, &length, part].concat();
                let datagram = record(HANDSHAKE, 0, number, &content);
                client.send(&datagram).await.unwrap();
                number += 1;
            }
            message += 1;
        }
        // The first round only fills the queue. The sizes of the others are such that a buffer
        // has to grow, and gets twice what it had.
        for size in [0, 900, 910, 1850] {
            for _ in 0..6 {
                // Of an earlier part than all before it, so it is kept and the last is not. It
                // is small, but gets the buffers that were made large.
                offset -= 10;
                let mut sizes = vec![1; records];
                let small = useless(message, number, offset, &sizes);
                client.send(&small).await.unwrap();
                number += 10;
                for place in 0..if size == 0 { 0 } else { records } {
                    // Taken for a repetition, so it is copied to free buffers and dropped.
                    sizes[place] = size;
                    let large = useless(message, number, offset, &sizes);
                    client.send(&large).await.unwrap();
                    sizes[place] = 1;
                    number += 10;
                    // Or there is no room for them in the socket of the server.
                    if place % 10 == 9 {
                        probe.wait().await;
                    }
                }
                probe.wait().await;
            }
        }
        clients.push(client);
    }
    let grown = memory().saturating_sub(before);
    println!("{} bytes for each of {CLIENTS} clients", grown / CLIENTS);
    grown
}
