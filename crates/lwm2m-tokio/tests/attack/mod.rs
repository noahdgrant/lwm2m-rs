//! What it takes to attack a server over a socket and to measure what that costs it.

use std::{net::SocketAddr, time::Duration};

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
    pub async fn new(server: SocketAddr) -> Self {
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let connector = connector(silent.local_addr().unwrap(), "device");
        let mut buffer = [0; 2048];
        let hello = tokio::select! {
            _ = connector.connect() => panic!("nobody answers"),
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
