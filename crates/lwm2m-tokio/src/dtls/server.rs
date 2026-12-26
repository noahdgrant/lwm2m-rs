use std::{fmt, io, net::SocketAddr, sync::Arc, time::Duration};

use tokio::{
    net::ToSocketAddrs,
    time::{Instant, sleep_until},
};

use super::{
    DtlsCredentials, DtlsIdentity, EndpointIsIdentity, PreSharedKey, credentials::Identity,
    session::MAX_DATAGRAM, sessions::Sessions,
};
use crate::{ServerTransport, UdpPeer, UdpServer, udp::copy};

/// How much clients can make a [`DtlsServer`] keep. Start from the default, and set the fields
/// that differ.
///
/// **It does not limit how much they can make it compute.** A client that receives what is sent to
/// its address, and needs no key, can start one handshake after another with small datagrams. In each
/// a server with raw public keys or certificates makes a signature: 0.2 ms were measured on a laptop, against 0.025
/// ms with pre-shared keys only. So some 5,000 such datagrams a second keep the server busy, which
/// does all its work in one task. With [authorities](DtlsCredentials::with_certificate_authorities) the
/// server also looks at the signatures of the certificates that a client shows, before the client has
/// proved anything: 1 ms for one that leads through another to an authority of the curve P-384. It
/// looks at 8 at most, which took 10 ms at worst, so some 100 such clients a second keep it busy. An
/// authority of the curve P-256 costs a fraction of that. Where that matters, limit the datagrams of
/// an address in front of it.
///
/// The sizes are what the fork of the crate `dimpl` that is used here was measured to take under
/// the worst attacks that were found, with room to spare. They are no guarantee.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct DtlsConfig {
    /// How many handshakes can be under way, at least 1. Only a client that has shown that it
    /// receives what is sent to its address counts, but it needs no key.
    ///
    /// Each takes about 10 kB. When a client sends what is of no use 22 kB were measured, also with
    /// a raw public key that the client knows and does not have the private key of, and 43 kB with
    /// such a certificate and three of authorities, 7 kB in all. The library's own limits come to
    /// some 50 kB: 10 MB for the default of 200.
    ///
    /// Past it one is dropped, and its client has to start again: the oldest of the network that
    /// has the most, which is an IPv4 address or an IPv6 prefix of 64 bits. So one host does not
    /// keep the others from connecting, but one with many addresses can, as a host with a short
    /// IPv6 prefix has, and one behind the same NAT. With many clients that connect at once over a
    /// slow network, allow more.
    pub max_handshakes: usize,
    /// How many sessions there can be. Past it a new one is closed as soon as its handshake is
    /// done, and those that there are stay. Only a client with a key counts, and once: its next
    /// session replaces the one before.
    ///
    /// Each takes about 10 kB, and up to 30 kB when someone forges the address of its client: 300 MB
    /// for the default of 10,000. A client that has a key can make its own session take more, and
    /// so can someone on the path who holds back what the client sends: up to 240 kB.
    pub max_sessions: usize,
    /// How long a client may send nothing before its session ends. It should be longer than the
    /// lifetime of registrations: a client whose session has ended is not told if it sleeps, and
    /// finds out when its next Update gets no answer.
    pub idle_timeout: Duration,
}

impl Default for DtlsConfig {
    /// 200 handshakes, 10,000 sessions and 25 hours, for the 24 of a registration that does not
    /// say its lifetime.
    fn default() -> Self {
        Self {
            max_handshakes: 200,
            max_sessions: 10_000,
            idle_timeout: Duration::from_secs(25 * 60 * 60),
        }
    }
}

/// The socket of a server that clients connect to over DTLS 1.2, with pre-shared keys, raw public
/// keys and certificates, or some of them on one port: see [`DtlsCredentials`].
///
/// A client has one session. When it does another handshake, from the same address or another, the
/// new session replaces the old one once the client has proved that it has the key. Until then the
/// old one goes on, whatever anyone sends from the client's address. So each client needs an
/// identity and a key of its own, as the specification says (LwM2M Transport 1.1, section 5.2.1):
/// two that share one end each other's sessions.
///
/// The server keeps nothing for a client until that has sent back a cookie it got at its address
/// (RFC 6347, section 4.2.1). For a pre-shared key it does not answer an identity it does not know,
/// nor a wrong key. A client whose raw public key or certificate it does not know is told so, with
/// the alert `certificate_unknown`, and one that cannot prove that it has the private key with
/// `decrypt_error`. Where the server trusts authorities the alert says what is wrong with a
/// certificate, such as `unknown_ca` or `certificate_expired`, or `access_denied` when the
/// application does not want that client.
///
/// The cipher suites with a pre-shared key are TLS_PSK_WITH_AES_128_CCM_8 and
/// TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256. With the others they are
/// TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8, and those with AES_128_GCM_SHA256, AES_256_GCM_SHA384 and
/// CHACHA20_POLY1305_SHA256 in its place. LwM2M also asks a server for
/// TLS_PSK_WITH_AES_128_CBC_SHA256 and TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256 (LwM2M Transport 1.1,
/// sections 5.2.8.1 to 5.2.8.3). They are weaker, and so they are only there with the feature `cbc`
/// and `DtlsCredentials::with_weak_cbc_cipher_suites`, which says why. A client that has no suite in
/// common with the server gets no answer.
///
/// A client has to support the Extended Master Secret (RFC 7627). Its ClientHello has to come in one
/// piece, and its other messages in 5 at most, which is not reliable on a bad network. So its
/// certificate should have 4,000 bytes at most, with those of authorities that it shows. Until it has
/// sent data once, its datagrams can have 2048 bytes.
///
/// Dropping it ends all sessions, and tells the clients.
pub struct DtlsServer {
    udp: UdpServer,
    sessions: Sessions,
    buffer: Vec<u8>,
}

impl fmt::Debug for DtlsServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DtlsServer")
            .field("udp", &self.udp)
            .finish_non_exhaustive()
    }
}

impl DtlsServer {
    /// Opens a socket at `address`, as [`UdpServer::bind`] does. The port of LwM2M over DTLS is
    /// 5684.
    ///
    /// `keys` gives the key of an identity. It is called in the middle of each handshake, with
    /// what anyone may have sent, and all clients wait for it: it should look in memory, and not
    /// ask a database. What it reads there can change at any time. A session that was made with a
    /// key goes on when that key is gone.
    ///
    /// # Panics
    ///
    /// When the operating system has no randomness.
    pub async fn bind(
        address: impl ToSocketAddrs,
        keys: impl Fn(&[u8]) -> Option<PreSharedKey> + Send + Sync + 'static,
    ) -> io::Result<Self> {
        Self::bind_with_config(address, keys, DtlsConfig::default()).await
    }

    /// The same with other limits.
    ///
    /// # Panics
    ///
    /// When the operating system has no randomness.
    pub async fn bind_with_config(
        address: impl ToSocketAddrs,
        keys: impl Fn(&[u8]) -> Option<PreSharedKey> + Send + Sync + 'static,
        config: DtlsConfig,
    ) -> io::Result<Self> {
        let credentials = DtlsCredentials::new().with_pre_shared_keys(keys);
        Self::bind_with_credentials(address, credentials, config).await
    }

    /// The same for clients with other credentials, or with several kinds of them on one port.
    ///
    /// # Panics
    ///
    /// When the operating system has no randomness.
    pub async fn bind_with_credentials(
        address: impl ToSocketAddrs,
        credentials: DtlsCredentials,
        config: DtlsConfig,
    ) -> io::Result<Self> {
        let udp = UdpServer::bind(address).await?;
        let sessions = Sessions::new(config, credentials, Instant::now().into_std());
        let buffer = vec![0; MAX_DATAGRAM];
        Ok(Self {
            udp,
            sessions,
            buffer,
        })
    }

    /// The address of the socket, with the port the system picked if the one asked for was 0.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.udp.local_addr()
    }

    /// Can be dropped and called again.
    async fn flush(&mut self) {
        while let Some((to, datagram)) = self.sessions.next_to_send() {
            // A datagram that is not sent is one that is lost.
            let _ = self.udp.send(to, datagram).await;
            self.sessions.sent();
        }
    }
}

/// A client's session with a [`DtlsServer`]. The next session of the same client is another.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DtlsPeer {
    pub(super) session: u64,
    pub(super) address: UdpPeer,
    pub(super) identity: Identity,
    pub(super) endpoint: Option<Arc<str>>,
}

impl DtlsPeer {
    /// The client's address, as [`UdpPeer::address`] gives it.
    pub fn address(&self) -> SocketAddr {
        self.address.address()
    }

    /// What the client has proved to have. It is the same in each session of a client, and of no
    /// other, until the client gets another key or certificate, also one with the same name.
    pub fn identity(&self) -> DtlsIdentity<'_> {
        self.identity.get()
    }

    /// The endpoint name that this identity has. For a pre-shared key that is the identity itself,
    /// if it is text, and for a raw public key or a certificate what the application said in the
    /// handshake: see [`DtlsCredentials`].
    pub fn endpoint(&self) -> Option<&str> {
        self.endpoint.as_deref()
    }
}

impl fmt::Debug for DtlsPeer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DtlsPeer")
            .field("session", &self.session)
            .field("address", &self.address())
            .field("identity", &self.identity())
            .field("endpoint", &self.endpoint())
            .finish()
    }
}

/// The address, as for a [`UdpPeer`].
impl fmt::Display for DtlsPeer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.address.fmt(f)
    }
}

impl ServerTransport for DtlsServer {
    type Peer = DtlsPeer;
    type Access = EndpointIsIdentity;

    /// Gives the session that the client has now, also when `peer` is an earlier one of it. It is an
    /// error when there is none: only the client can start a handshake.
    fn find(&mut self, peer: DtlsPeer) -> io::Result<DtlsPeer> {
        self.sessions
            .current(&peer)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "the client has no session"))
    }

    async fn receive(&mut self, buffer: &mut [u8]) -> io::Result<(usize, DtlsPeer)> {
        loop {
            self.flush().await;
            if let Some((from, data)) = self.sessions.poll_received() {
                return Ok((copy(&data, buffer), from));
            }
            let timeout = self.sessions.poll_timeout();
            let timeout = async {
                match timeout {
                    Some(at) => sleep_until(at.into()).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                received = self.udp.receive(&mut self.buffer) => {
                    let (length, from) = received?;
                    let datagram = self.buffer.get(..length).unwrap_or_default();
                    let now = Instant::now().into_std();
                    self.sessions.receive(from, datagram, now);
                }
                () = timeout => {}
            }
            // Also when datagrams come without a break.
            self.sessions.handle_timeout(Instant::now().into_std());
        }
    }

    async fn send(&mut self, to: &DtlsPeer, datagram: &[u8]) -> io::Result<()> {
        let now = Instant::now().into_std();
        self.sessions.send(to, datagram, now)?;
        self.flush().await;
        Ok(())
    }
}

impl Drop for DtlsServer {
    fn drop(&mut self) {
        self.sessions.close();
        while let Some((to, datagram)) = self.sessions.next_to_send() {
            self.udp.send_now(to, datagram);
            self.sessions.sent();
        }
    }
}
