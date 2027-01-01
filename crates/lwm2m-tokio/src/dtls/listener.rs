use std::{
    collections::VecDeque,
    fmt, io,
    net::{Ipv6Addr, SocketAddr},
    time::Duration,
};

use dtls::VerifiedClientHello;
use tokio::{
    net::ToSocketAddrs,
    time::{Instant, sleep_until},
};

use super::{
    DtlsConnector, DtlsPeer, RevokedCertificates,
    revoked::or_never,
    session::MAX_DATAGRAM,
    sessions::{Sessions, network},
};
use crate::{ServerTransport, UdpPeer, UdpServer, accept::Arrived, runtime::ErrorPause, udp::copy};

/// How many handshakes can be under way. The true one gets a place whatever a single host does.
const MAX_HANDSHAKES: usize = 4;

/// How long the bootstrap server may send nothing. A bootstrap ends sooner than that
/// ([`exchange_lifetime`](lwm2m_core::exchange::Params::exchange_lifetime), 247 seconds).
const IDLE_TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// How many handshakes may begin in this time, in all and from one network. Each has the device
/// compute with its keys for somebody who has shown no more than an address.
const PERIOD: Duration = Duration::from_secs(10);
const MOST_IN_PERIOD: usize = 20;
const MOST_OF_NETWORK: usize = 5;

/// A port where a device lets its bootstrap server connect to it over DTLS 1.2: the device is then the
/// DTLS server (LwM2M 1.0.2, section 7.1.6). Give it to
/// [`EndpointDriver::with_dtls_listener`](crate::EndpointDriver::with_dtls_listener). Without that no
/// device takes a connection.
///
/// Only somebody with the key of the bootstrap server's account gets through a handshake. Anyone who
/// reaches the port can begin one, so there are limits to what that costs the device:
///
/// - **Memory**: nothing is kept for an address until it has sent back a cookie that was sent there
///   (RFC 6347, section 4.2.1). After that there are 4 handshakes at most, each for 55 seconds. They
///   take some 50 kB each at worst, as [`DtlsConfig`](crate::DtlsConfig) says. When there is another
///   the oldest of the network that has the most is dropped, which is an IPv4 address or an IPv6 prefix
///   of 64 bits.
/// - **Sessions**: there is one, and only another handshake with the key replaces it. It ends after 5
///   minutes in which the bootstrap server sends nothing, and when the account changes.
/// - **Computing**: at most 20 handshakes begin in 10 seconds, and 5 of them from one network. So the
///   key is used no more often than that. Before that a datagram costs a few hashes, and gets an answer
///   that is shorter than it is. That has no limit, as whoever forges addresses could use it up.
///
/// Somebody with many addresses, or behind the same NAT, can use up the handshakes, and so keep the
/// bootstrap server out for as long as they go on. The device can still ask that server by itself.
///
/// With a pre-shared key, give each bootstrap server its own.
/// [`DtlsHandle::connect`](crate::DtlsHandle::connect) says what somebody without a key can do between
/// two servers that have the same one.
///
/// Dropping it ends the session, and tells the server.
pub struct DtlsListener {
    udp: UdpServer,
    sessions: Sessions,
    /// The account that all handshakes and sessions there are were made for.
    account: Option<DtlsConnector>,
    /// The one that has sent something last.
    session: Option<DtlsPeer>,
    /// What a handshake can begin with, until the credentials for it are there.
    waiting: Option<(UdpPeer, VerifiedClientHello)>,
    pace: Pace,
    pause: ErrorPause,
    buffer: Vec<u8>,
}

impl fmt::Debug for DtlsListener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DtlsListener")
            .field("udp", &self.udp)
            .finish_non_exhaustive()
    }
}

impl DtlsListener {
    /// Opens a socket at `address`, as [`UdpServer::bind`] does. The bootstrap server has to know the
    /// address and the port, and to reach them: a NAT on the way mostly does not let it.
    ///
    /// # Panics
    ///
    /// When the operating system has no randomness.
    pub async fn bind(address: impl ToSocketAddrs) -> io::Result<Self> {
        let udp = UdpServer::bind(address).await?;
        let now = Instant::now().into_std();
        Ok(Self {
            udp,
            sessions: Sessions::of_device(MAX_HANDSHAKES, IDLE_TIMEOUT, now),
            account: None,
            session: None,
            waiting: None,
            pace: Pace::default(),
            pause: ErrorPause::default(),
            buffer: vec![0; MAX_DATAGRAM],
        })
    }

    /// The address of the socket, with the port the system picked if the one asked for was 0.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.udp.local_addr()
    }

    /// Waits for what comes next. No handshake begins unless it `is_open`. It can be dropped and
    /// called again.
    pub(crate) async fn next(&mut self, is_open: bool, buffer: &mut [u8]) -> Arrived {
        loop {
            // What changes from here on is not missed.
            let revoked = self.account.as_ref().and_then(DtlsConnector::revoked);
            let changed = revoked.map(RevokedCertificates::changed);
            self.sessions.end_revoked();
            self.flush().await;
            if let Some((from, data)) = self.sessions.poll_received() {
                let is_new = self.session.as_ref() != Some(&from);
                self.session = Some(from);
                let length = copy(&data, buffer);
                return Arrived::Datagram { length, is_new };
            }
            if let Some(session) = &self.session
                && !self.sessions.is_there(session)
            {
                self.session = None;
                return Arrived::Ended;
            }
            let timeout = self.sessions.poll_timeout();
            let timeout = async {
                match timeout {
                    Some(at) => sleep_until(at.into()).await,
                    None => std::future::pending().await,
                }
            };
            let received = async {
                self.pause.wait().await;
                self.udp.receive(&mut self.buffer).await
            };
            tokio::select! {
                received = received => {
                    // An error is mostly of a datagram that was sent before.
                    let Ok((length, from)) = received else {
                        self.pause.failed();
                        continue;
                    };
                    self.pause.succeeded();
                    let datagram = self.buffer.get(..length).unwrap_or_default();
                    let now = Instant::now();
                    if let Some(hello) = self.sessions.receive(from, datagram, now.into_std())
                        && is_open
                        && self.pace.allows(network(&from), now)
                    {
                        self.waiting = Some((from, hello));
                        return Arrived::Handshake;
                    }
                }
                () = timeout => {}
                () = or_never(changed) => {}
            }
            // Also when datagrams come without a break.
            self.sessions.handle_timeout(Instant::now().into_std());
        }
    }

    /// Goes on with the handshake that [`Self::next`] has told of.
    pub(crate) fn begin(&mut self, account: Option<DtlsConnector>) {
        if let Some((from, hello)) = self.waiting.take()
            && let Some(account) = account
        {
            if !self.is_of(&account) {
                self.sessions.forget();
            }
            let now = Instant::now().into_std();
            let credentials = account.to_credentials();
            self.sessions.begin(from, &hello, credentials, now);
            self.account = Some(account);
        }
    }

    /// Whether there is a handshake or a session, also one in which nothing has come yet.
    pub(crate) fn is_in_use(&mut self) -> bool {
        if self.sessions.is_empty() {
            self.account = None;
        }
        self.account.is_some()
    }

    /// Whether those were made for this account, as it is now.
    pub(crate) fn is_of(&self, account: &DtlsConnector) -> bool {
        (self.account.as_ref()).is_some_and(|known| known.is_same(account))
    }

    /// Sends in the session that a datagram came from last, and gives whether it was sent. If not, the
    /// datagram is lost.
    pub(crate) async fn send(&mut self, datagram: &[u8]) -> bool {
        let Some(session) = &self.session else {
            return false;
        };
        let now = Instant::now().into_std();
        let is_sent = self.sessions.send(session, datagram, now).is_ok();
        self.flush().await;
        is_sent
    }

    /// Ends the session and the handshakes, and tells the server.
    pub(crate) fn close(&mut self) {
        self.session = None;
        self.waiting = None;
        self.account = None;
        self.sessions.forget();
    }

    pub(crate) fn close_handshakes(&mut self) {
        self.waiting = None;
        self.sessions.close_handshakes();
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

impl Drop for DtlsListener {
    fn drop(&mut self) {
        self.sessions.close();
        while let Some((to, datagram)) = self.sessions.next_to_send() {
            self.udp.send_now(to, datagram);
            self.sessions.sent();
        }
    }
}

/// Which handshakes have begun of late.
#[derive(Default)]
struct Pace(VecDeque<(Instant, Ipv6Addr)>);

impl Pace {
    /// Whether another may begin, which then counts.
    fn allows(&mut self, network: Ipv6Addr, now: Instant) -> bool {
        while (self.0.front()).is_some_and(|(at, _)| now.duration_since(*at) >= PERIOD) {
            self.0.pop_front();
        }
        let of_network = self.0.iter().filter(|(_, other)| *other == network);
        let is_allowed = self.0.len() < MOST_IN_PERIOD && of_network.count() < MOST_OF_NETWORK;
        if is_allowed {
            self.0.push_back((now, network));
        }
        is_allowed
    }
}

#[cfg(test)]
mod tests {
    use tokio::{net::UdpSocket, time::timeout};

    use super::*;
    use crate::{
        Certificate, CertificateChecks, CertificateKeyPair, DtlsConfig, DtlsCredentials,
        DtlsDevice, DtlsServer, PreSharedKey, RevokedCertificate, ServerCertificate,
        dtls::session::{ClientOptions, Proof, Session, Setup},
        keys::{DEVICE, Keys, SERVER, Template},
    };

    /// Whether a handshake begins with a new client that has sent back its cookie.
    async fn begins(listener: &mut DtlsListener, is_open: bool) -> bool {
        let address = listener.local_addr().unwrap();
        let connect = async || {
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            socket.connect(address).await.unwrap();
            let key = PreSharedKey::new([1; 16]).unwrap();
            let proof = Proof::PreSharedKey(b"device".into(), key);
            let setup = Setup::client(proof, ClientOptions::default());
            let now = Instant::now().into_std();
            let (mut session, output) = Session::client(&setup, None, now).unwrap();
            socket.send(&output.send[0]).await.unwrap();
            let mut cookie = [0; 2048];
            let length = socket.recv(&mut cookie).await.unwrap();
            let output = session.receive(&cookie[..length], now);
            (socket, output.send)
        };
        let client = async {
            let (socket, hello) = connect().await;
            socket.send(&hello[0]).await.unwrap();
            // Once this one has an answer the listener is done with that hello.
            connect().await;
        };
        let mut buffer = [0; 2048];
        tokio::select! {
            arrived = listener.next(is_open, &mut buffer) => {
                assert!(matches!(arrived, Arrived::Handshake));
                true
            }
            () = client => false,
        }
    }

    #[tokio::test]
    async fn a_listener_keeps_to_that_limit() {
        let mut listener = DtlsListener::bind("127.0.0.1:0").await.unwrap();
        // One that nobody takes does not count.
        assert!(!begins(&mut listener, false).await);
        for _ in 0..MOST_OF_NETWORK {
            assert!(begins(&mut listener, true).await);
            listener.begin(None);
        }
        assert!(!begins(&mut listener, true).await);
    }

    /// LwM2M Transport 1.1.1, section 5.2.8.6. Nobody sends anything, and no time goes by.
    #[tokio::test]
    async fn a_session_ends_as_soon_as_the_certificate_of_the_server_is_revoked() {
        let certificate = |keys: &Keys| {
            let der = Template::new("device", keys).self_signed(keys);
            Certificate::new(der).unwrap()
        };
        let own = |keys: &Keys| CertificateKeyPair::new(certificate(keys), keys.private()).unwrap();
        let list = RevokedCertificates::new();
        let account = || {
            let checks = CertificateChecks::new().with_revoked(list.clone());
            let expected = ServerCertificate::exactly(certificate(&SERVER)).with_checks(checks);
            DtlsConnector::with_certificate("127.0.0.1:5684", own(&DEVICE), expected).unwrap()
        };
        let credentials =
            DtlsCredentials::new().with_certificates(own(&SERVER), |_| Some("device".to_owned()));
        let config = DtlsConfig::default();
        let server = DtlsServer::bind_with_credentials("127.0.0.1:0", credentials, config);
        let mut server = server.await.unwrap();
        let mut listener = DtlsListener::bind("127.0.0.1:0").await.unwrap();
        let device = DtlsDevice::with_certificate(listener.local_addr().unwrap(), "device");
        let handle = server.handle();
        let (mut buffer, mut other) = ([0; 100], [0; 100]);
        let peer = tokio::select! {
            peer = handle.connect(device) => peer.unwrap(),
            received = server.receive(&mut buffer) => panic!("{received:?}"),
            () = async {
                loop {
                    let arrived = listener.next(true, &mut other).await;
                    assert!(matches!(arrived, Arrived::Handshake));
                    listener.begin(Some(account()));
                }
            } => unreachable!("it goes on"),
        };
        server.send(&peer, b"hello").await.unwrap();
        let arrived = listener.next(true, &mut buffer).await;
        assert!(matches!(arrived, Arrived::Datagram { length: 5, .. }));

        let revoke = async {
            tokio::task::yield_now().await;
            list.add(RevokedCertificate::of(&certificate(&SERVER)).unwrap());
        };
        let ended = timeout(Duration::from_secs(20), listener.next(true, &mut buffer));
        let (arrived, ()) = tokio::join!(ended, revoke);
        assert!(matches!(arrived, Ok(Arrived::Ended)));
    }

    #[test]
    fn handshakes_begin_no_more_often_than_a_device_can_bear() {
        let mut pace = Pace::default();
        let start = Instant::now();
        let mut begin = |network: u128, times, after| {
            let network = Ipv6Addr::from_bits(network);
            let allowed = (0..times).filter(|_| pace.allows(network, start + after));
            allowed.count()
        };
        assert_eq!(begin(1, 100, Duration::ZERO), MOST_OF_NETWORK);
        // One host does not use up what the others have.
        assert_eq!(begin(2, 1, Duration::ZERO), 1);
        let all: usize = (3..100).map(|network| begin(network, 1, PERIOD / 2)).sum();
        assert_eq!(all, MOST_IN_PERIOD - MOST_OF_NETWORK - 1);
        // Those of the start do not count any more.
        assert_eq!(begin(1, 100, PERIOD), MOST_OF_NETWORK);
        assert_eq!(begin(2, 100, PERIOD), 1);
    }
}
