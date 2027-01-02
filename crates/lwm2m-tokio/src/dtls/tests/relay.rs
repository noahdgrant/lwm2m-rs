//! What stands between a connector and its server, and notes how each connection begins.

use std::collections::BTreeMap;

use tokio::{
    net::UdpSocket,
    sync::{mpsc, watch},
};

use super::*;

/// The number of the extension (RFC 7924, section 8.1).
const CACHED_INFO: usize = 25;

/// What it does with a datagram.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Way {
    /// It passes each on.
    Open,
    /// As a server that cannot do with the hash of certificates: it refuses a hello that has one.
    RefusesHash,
    /// It passes nothing on.
    Silent,
    /// Of the server it makes one datagram of two.
    JoinsTwo,
}

pub struct Relay {
    pub address: SocketAddr,
    pub way: watch::Sender<Way>,
    /// Whether the first hello of each connection has the hash of certificates.
    pub hellos: mpsc::UnboundedReceiver<bool>,
}

impl Relay {
    pub async fn new(server: SocketAddr) -> Self {
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let address = socket.local_addr().unwrap();
        let (way, ways) = watch::channel(Way::Open);
        let (note, hellos) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            let mut buffer = [0; 4096];
            let mut known = BTreeMap::new();
            while let Ok((length, from)) = socket.recv_from(&mut buffer).await {
                let datagram = &buffer[..length];
                let way = *ways.borrow();
                let to_server = match known.get(&from) {
                    Some(there) => Arc::clone(there),
                    // The end of a handshake that the relay has refused (RFC 5246, section 7.2.1).
                    None if datagram[0] == ALERT => continue,
                    None => {
                        let has_hash = extensions(datagram).contains_key(&CACHED_INFO);
                        if way == Way::RefusesHash && has_hash {
                            // handshake_failure
                            let start = [ALERT, 254, 253, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
                            let refusal = [&start[..], &[FATAL, 40]].concat();
                            socket.send_to(&refusal, from).await.unwrap();
                            let _ = note.send(has_hash);
                            continue;
                        }
                        let there = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
                        there.connect(server).await.unwrap();
                        known.insert(from, Arc::clone(&there));
                        let (back, ways) = (Arc::clone(&socket), ways.clone());
                        let from_server = Arc::clone(&there);
                        tokio::spawn(pass_back(from_server, back, from, ways));
                        let _ = note.send(has_hash);
                        there
                    }
                };
                if way != Way::Silent {
                    let _ = to_server.send(datagram).await;
                }
            }
        });
        Self {
            address,
            way,
            hellos,
        }
    }
}

async fn pass_back(
    server: Arc<UdpSocket>,
    socket: Arc<UdpSocket>,
    to: SocketAddr,
    ways: watch::Receiver<Way>,
) {
    let mut buffer = [0; 4096];
    let mut first = Vec::new();
    while let Ok(length) = server.recv(&mut buffer).await {
        first.extend(&buffer[..length]);
        let waits = *ways.borrow() == Way::JoinsTwo && records(&first).count() < 2;
        if !waits {
            let _ = socket.send_to(&first, to).await;
            first.clear();
        }
    }
}
