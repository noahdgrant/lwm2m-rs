use std::{collections::BTreeMap, fmt, io, net::SocketAddr, sync::Arc, time::Duration};

use lwm2m_core::dtls::{HandshakeParams, MaxFragmentLength};
use sha2::{Digest, Sha256};
use tokio::{
    net::ToSocketAddrs,
    sync::{mpsc, oneshot},
    time::{Instant, sleep_until},
};

use super::{
    DtlsCredentials, DtlsDevice, DtlsIdentity, EndpointIsIdentity, PreSharedKey, calls::replaced,
    credentials::Identity, revoked::Changes, session::MAX_DATAGRAM, sessions::Sessions,
};
use crate::{ServerTransport, UdpPeer, UdpServer, runtime::COMMAND_CAPACITY, udp::copy};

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
/// The sizes are what the crate `dtls-rs` was measured to take under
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
    ///
    /// With 24 hours or more, as by default, a session that ended so cannot be gone on with, and the client
    /// needs a full handshake: see [`max_kept_sessions`](Self::max_kept_sessions).
    pub idle_timeout: Duration,
    /// How many sessions are kept for clients that come back, so that they need no full handshake (RFC
    /// 7925, section 7). Past it the oldest goes. With 0 there are none, and every handshake is a full one.
    ///
    /// Only a client that has proved who it is has one, and it has one only, the newest. It is kept
    /// for 24 hours from its full handshake at most (RFC 5246, appendix F.1.4), also when the client is
    /// gone, and only in memory. The server wipes it then, as long as something waits for its
    /// datagrams. So whoever got to read the memory of the server could read what was sent
    /// in these sessions, also where the cipher suite has forward secrecy.
    ///
    /// Each takes less than 1 kB, and what the client shows: its raw public key, or its certificate with
    /// those of authorities, which can have 16 kB in all.
    ///
    /// A client that comes back is asked for nothing, but [`DtlsCredentials`] are asked about it as in a
    /// full handshake. So one whose key is another, or is not there any more, does not get in.
    ///
    /// It is not used with a store that the application has
    /// ([`DtlsCredentials::with_session_store`]).
    pub max_kept_sessions: usize,
    /// Whether clients that want them get tickets (RFC 5077): what the server would keep of a session,
    /// sealed with a key that only the server has. For those the server keeps nothing. It is `false` by
    /// default, as it is only of use to a server with little memory, and has these costs:
    ///
    /// - Whoever got to know the key could read what was sent in all those sessions. The server makes a new one
    ///   every 24 hours and wipes it after another 24 (RFC 9325, section 3.4). It is in memory only, so
    ///   after a restart no ticket is good any more.
    /// - A ticket cannot be taken back, so a session that has failed can still be gone on with. The
    ///   credentials are asked all the same.
    ///
    /// A client that does not want tickets, or whose ticket would be too long, can have a session that is kept
    /// here.
    pub session_tickets: bool,
    /// How long a handshake waits for an answer before it sends again, and how large its datagrams are (RFC
    /// 7925, section 11 and appendix C). It is over after 55 seconds all the same, and after 60 with a
    /// device that the server connects to.
    pub handshake: HandshakeParams,
}

impl Default for DtlsConfig {
    /// 200 handshakes, 10,000 sessions and 25 hours, for the 24 of a registration that does not
    /// say its lifetime. 10,000 sessions are kept, and there are no tickets. Handshakes are as
    /// [`HandshakeParams::DEFAULT`] says.
    fn default() -> Self {
        Self {
            max_handshakes: 200,
            max_sessions: 10_000,
            idle_timeout: Duration::from_secs(25 * 60 * 60),
            max_kept_sessions: 10_000,
            session_tickets: false,
            handshake: HandshakeParams::DEFAULT,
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
/// (RFC 6347, section 4.2.1). Before that a client gets the cookie, or the alert `protocol_version` when
/// it does not have DTLS 1.2 (RFC 7925, section 18), and nothing else.
///
/// A client with a pre-shared key gets the alert `decrypt_error` when the server does not know its
/// identity, and the same alert when it has a wrong key (RFC 7925, section 6). It comes when the time
/// for the handshake is over, which is 55 seconds after the server has taken its ClientHello: until then
/// the right key can still come, and anyone can forge a wrong one (RFC 6347, section 4.1.2.7). So it does
/// not show which identities there are. [`DtlsServer::bind`] says what the function that finds the key has
/// to do for that. A client that gives up sooner does not get the alert.
///
/// One whose certificate the server does not know gets `certificate_unknown`. With a raw public key
/// that is `handshake_failure`, as the alerts about certificates are not for these. One that cannot
/// prove that it has the private key gets `decrypt_error`. Where the server trusts authorities the
/// alert says what is wrong with a certificate, such as `unknown_ca` or `certificate_expired`, or
/// `access_denied` when the application does not want that client.
///
/// The cipher suites with a pre-shared key are TLS_PSK_WITH_AES_128_CCM_8 and
/// TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256. With the others they are
/// TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8, and those with AES_128_GCM_SHA256, AES_256_GCM_SHA384 and
/// CHACHA20_POLY1305_SHA256 in its place. For a client that has none of these there are also
/// TLS_PSK_WITH_AES_128_CBC_SHA256 and TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256, as LwM2M asks a
/// server for them (LwM2M Transport 1.1, sections 5.2.8.1 to 5.2.8.3). They are weaker:
/// [`DtlsCredentials::without_cbc_cipher_suites`] says why, and turns them off. A client that has
/// no suite in common with the server gets `handshake_failure` (RFC 5246, section 7.4.1.3).
///
/// A server can also be the one that connects, to a device that lets it: see [`DtlsHandle`].
///
/// A client has to support the Extended Master Secret (RFC 7627). Its ClientHello has to come in one
/// piece, and its other messages can come in many. The server takes 16 KiB from it for one handshake, with
/// all that it sends again on a bad network. So its certificate should have 4,000 bytes at most, with those
/// of authorities that it shows. Until it has sent data once, its datagrams can have 2048 bytes.
///
/// Dropping it ends all sessions, and tells the clients.
pub struct DtlsServer {
    udp: UdpServer,
    sessions: Sessions,
    buffer: Vec<u8>,
    /// For the handles. It also keeps the other end from closing.
    handle: DtlsHandle,
    commands: mpsc::Receiver<Command>,
    /// Who waits for the end of a handshake, by its number.
    connecting: BTreeMap<u64, Reply>,
    /// Of the list of certificates that were revoked.
    revoked: Changes,
}

/// What a handle asks for.
enum Command {
    Connect(Connect),
    EndSession(Identity, oneshot::Sender<bool>),
}

struct Connect {
    device: DtlsDevice,
    reply: Reply,
}

type Reply = oneshot::Sender<io::Result<DtlsPeer>>;

/// Has a [`DtlsServer`] connect to devices and end the sessions of clients, while something receives from that,
/// as a [`Server`](crate::Server) or a [`BootstrapServer`](crate::BootstrapServer) that runs does.
#[derive(Clone, Debug)]
pub struct DtlsHandle(mpsc::Sender<Command>);

fn gone() -> io::Error {
    io::Error::new(io::ErrorKind::NotConnected, "the server is gone")
}

impl DtlsHandle {
    /// Does a handshake with a device that waits for one, and gives the session. The device is the
    /// DTLS server then, as LwM2M 1.0 has it when the bootstrap server starts (LwM2M 1.0.2, section
    /// 7.1.6). On this project's side of a device that is a [`DtlsListener`](crate::DtlsListener).
    ///
    /// Give the session to [`BootstrapHandle::start`](crate::BootstrapHandle::start) soon: a device may
    /// end one in which nothing is sent. It is good for one bootstrap, and the next needs another. It is
    /// as one that the device has made: it counts for [`max_sessions`](DtlsConfig::max_sessions), and
    /// replaces the one there is with that device.
    /// Neither the server nor the device needs another key for it.
    ///
    /// The server and the device prove to each other who they are. Whoever answers at the address
    /// without the device's key learns the identity that is asked for, or the server's public key or
    /// certificate. The address still has to come from a source you trust, as datagrams are sent to it.
    ///
    /// A pre-shared key only proves that somebody with the key is there, and other servers may have it
    /// too. Whoever answers can pass the handshake on to one of those, which then takes this server for
    /// the device, as this server takes that one. They can neither read nor change what is sent, but
    /// each server drops the session that it had with the true device. Passed on to this server itself
    /// it is refused. A key for each server prevents it, and so do raw public keys and certificates.
    ///
    /// The server's handshakes with devices are at most
    /// [`max_handshakes`](DtlsConfig::max_handshakes), beside those that clients start.
    ///
    /// The server offers the cipher suites that it takes from clients, those with CBC after all others,
    /// and the device chooses. [`DtlsCredentials::without_cbc_cipher_suites`] says what that means, and
    /// leaves the two out here too.
    ///
    /// A server that has raw public keys or certificates asks the device for its endpoint name (Server
    /// Name Indication, RFC 6066), when that is a DNS name.
    ///
    /// The server remembers the certificates that a device has shown last, in memory, for the 256 devices it has
    /// connected to last and up to 8 KiB of each. In the next handshake with that endpoint name it sends their
    /// hash, so that the device need not send them again (RFC 7924). They are checked anew all the same. Anyone
    /// on the way can read the hash, as they can the certificates when those are sent. When a handshake with it
    /// fails it goes on as [`DtlsConnector`](crate::DtlsConnector::without_cached_certificates) does.
    ///
    /// A handshake has 60 seconds. The error is of the kind
    ///
    /// - [`NotFound`](io::ErrorKind::NotFound) when the server does not have the credentials that the
    ///   device has to be known by,
    /// - [`TimedOut`](io::ErrorKind::TimedOut) when the device does not answer, has another key, or
    ///   does not let the server connect now. It has the [`Alert`](crate::Alert) if one came,
    /// - [`PermissionDenied`](io::ErrorKind::PermissionDenied) when something else is there than the
    ///   server expects, and when the certificate of the device was revoked or
    ///   [`end_session`](Self::end_session) was called for it during the handshake,
    /// - [`QuotaExceeded`](io::ErrorKind::QuotaExceeded) when a limit is reached,
    /// - [`NotConnected`](io::ErrorKind::NotConnected) when the server is gone, and
    /// - [`ConnectionAborted`](io::ErrorKind::ConnectionAborted) when another call for the same address
    ///   has taken its place, and when the handshake fails in another way.
    ///
    /// When this is dropped before it is done the handshake goes on, and the next call for the same
    /// device gets what comes of it. Without one the session is closed if it comes to that.
    pub async fn connect(&self, device: DtlsDevice) -> io::Result<DtlsPeer> {
        let (reply, answer) = oneshot::channel();
        let connect = Command::Connect(Connect { device, reply });
        self.0.send(connect).await.map_err(|_| gone())?;
        answer.await.map_err(|_| gone())?
    }

    /// Ends the session of the client that has proved to be this one, and tells it. Gives whether it had one. The
    /// address of a [`Registration`](lwm2m_server::Registration) has the [identity](DtlsPeer::identity).
    ///
    /// It is for an application that does not let a client in any more, such as one whose key was stolen. **Take
    /// it out of the [credentials](DtlsCredentials) first**, or it comes back with its next handshake. They are
    /// only asked in handshakes, also in those that go on with an earlier session. What was sent in the session
    /// and not read yet is dropped, and a handshake that was let in before this comes to nothing.
    ///
    /// The registration of the client stays until its lifetime is over, unless the application
    /// [removes](crate::Server::remove) it. A request that waits for its answer fails as with any client that has
    /// gone: when its time is over, or at once when the registration is removed. With a [list](crate::CertificateChecks::with_revoked) of revoked certificates the server ends the
    /// sessions by itself.
    ///
    /// The error is of the kind [`NotConnected`](io::ErrorKind::NotConnected), when the server is gone.
    pub async fn end_session(&self, identity: DtlsIdentity<'_>) -> io::Result<bool> {
        let (reply, answer) = oneshot::channel();
        let end = Command::EndSession(identity.into(), reply);
        self.0.send(end).await.map_err(|_| gone())?;
        answer.await.map_err(|_| gone())
    }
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
    /// ask a database. It should take equally long for an identity that it knows and for one that it does
    /// not. The alert for a wrong key does not show a difference, but the server
    /// does nothing else meanwhile, so how long it takes to answer anything else can show it, and with
    /// that whether the identity is known. What it reads there can change at any time. A session that
    /// was made with a key goes on when that key is gone, until [`DtlsHandle::end_session`] ends it, but the
    /// client cannot come back with it.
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
    /// It is an error of the kind [`InvalidInput`](io::ErrorKind::InvalidInput) when the server's
    /// certificate has more of authorities [with it](crate::CertificateKeyPair::with_authorities) than
    /// can be sent, or has them in another order.
    ///
    /// # Panics
    ///
    /// When the operating system has no randomness.
    pub async fn bind_with_credentials(
        address: impl ToSocketAddrs,
        credentials: DtlsCredentials,
        config: DtlsConfig,
    ) -> io::Result<Self> {
        if let Some(own) = &credentials.certificate {
            (own.check()).map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        }
        let udp = UdpServer::bind(address).await?;
        let sessions = Sessions::new(config, credentials, Instant::now().into_std());
        let revoked = Changes::of(sessions.revoked());
        let buffer = vec![0; MAX_DATAGRAM];
        let (sender, commands) = mpsc::channel(COMMAND_CAPACITY);
        Ok(Self {
            udp,
            sessions,
            buffer,
            handle: DtlsHandle(sender),
            commands,
            connecting: BTreeMap::new(),
            revoked,
        })
    }

    /// A handle to have it connect to devices, and end the sessions of clients.
    pub fn handle(&self) -> DtlsHandle {
        self.handle.clone()
    }

    /// The address of the socket, with the port the system picked if the one asked for was 0.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.udp.local_addr()
    }

    fn connect(&mut self, connect: Connect) {
        let Connect { device, reply } = connect;
        let now = Instant::now().into_std();
        let started = (self.udp.find(device.address.into()))
            .and_then(|address| self.sessions.call(address, &device, now));
        match started {
            Ok(number) => {
                if let Some(before) = self.connecting.insert(number, reply) {
                    let _ = before.send(Err(replaced()));
                }
            }
            Err(error) => drop(reply.send(Err(error))),
        }
    }

    /// Ends the sessions with a certificate that was revoked. It looks at all of them, once for each change.
    fn look_at_revoked(&mut self) {
        if self.revoked.take() {
            self.sessions.end_revoked();
        }
    }

    /// Tells who waits for a handshake what came of it.
    fn tell_connected(&mut self) {
        while let Some((number, result)) = self.sessions.poll_called() {
            let reply = self.connecting.remove(&number);
            let unheard = match reply {
                Some(reply) => reply.send(result).err(),
                None => Some(result),
            };
            if let Some(Ok(peer)) = unheard {
                self.sessions.end_session(&peer);
            }
        }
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
    /// What the client has asked for, if it has.
    pub(super) max_fragment_length: Option<MaxFragmentLength>,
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

    /// The most that a record of this session carries, if the client has asked for less than is usual
    /// (RFC 6066, section 4). A server then sends no larger blocks than fit.
    pub fn max_fragment_length(&self) -> Option<MaxFragmentLength> {
        self.max_fragment_length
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
    /// error when there is none: [`DtlsHandle::connect`] can make one with a device that lets it.
    fn find(&mut self, peer: DtlsPeer) -> io::Result<DtlsPeer> {
        self.sessions
            .current(&peer)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "the client has no session"))
    }

    fn identity(peer: &DtlsPeer) -> Option<Vec<u8>> {
        let (kind, bytes) = match peer.identity() {
            DtlsIdentity::PreSharedKey(identity) => (0, identity),
            DtlsIdentity::RawPublicKey(key) => (1, key),
            DtlsIdentity::Certificate(certificate) => (2, certificate.as_der()),
        };
        // A certificate is long, and is kept for each client that does not respond.
        let hash = Sha256::new().chain_update([kind]).chain_update(bytes);
        Some(hash.finalize().to_vec())
    }

    fn max_message(peer: &DtlsPeer) -> Option<usize> {
        peer.max_fragment_length().map(MaxFragmentLength::bytes)
    }

    fn is_unused(&self, peer: &DtlsPeer) -> bool {
        self.sessions.is_unused(peer)
    }

    fn give_up(&mut self, peer: &DtlsPeer) {
        // What there is to send goes out with the next call of `receive`.
        self.sessions.give_up(peer, Instant::now().into_std());
    }

    async fn receive(&mut self, buffer: &mut [u8]) -> io::Result<(usize, DtlsPeer)> {
        loop {
            self.look_at_revoked();
            self.tell_connected();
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
                    // From before a key is looked for, so that the time of an alert does not show how
                    // long that took.
                    let now = Instant::now().into_std();
                    self.sessions.receive(from, datagram, now);
                }
                Some(command) = self.commands.recv() => match command {
                    Command::Connect(connect) => self.connect(connect),
                    Command::EndSession(identity, reply) => {
                        let _ = reply.send(self.sessions.end_session_of(identity));
                    }
                },
                () = self.revoked.wait() => {}
                () = timeout => {}
            }
            // Also when datagrams come without a break.
            self.sessions.handle_timeout(Instant::now().into_std());
        }
    }

    async fn send(&mut self, to: &DtlsPeer, datagram: &[u8]) -> io::Result<()> {
        self.look_at_revoked();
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
