use std::{
    collections::VecDeque,
    fmt, io,
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use dtls::{CachedCertificate, Error, PeerRejected, ReceivedAlert, crypto::Dtls12CipherSuite};
use lwm2m_core::{
    dtls::{
        FATAL, HandshakeParams, MaxFragmentLength, PublicKeyIdentifier, fails_handshake,
        name_to_ask_for,
    },
    registration::ProtocolVersion,
};
use tokio::time::{Instant, sleep_until};

use super::{
    CertificateKeyPair, CertificateUrl, DtlsCredentials, DtlsError, MAX_IDENTITY, PreSharedKey,
    RawKeyPair, RawPublicKey, RevokedCertificates, ServerCertificate,
    cached::Cached,
    revoked::{Relied, or_never},
    session::{ClientOptions, MAX_DATAGRAM, Output, Proof, Session, Setup, io_error, refused},
    trust::Stored,
};
use crate::{Alert, Connection, Connector, Received, UdpConnection, UdpConnector, udp::copy};

/// The alert that says that the session is over (RFC 5246, section 7.2.1).
const CLOSE_NOTIFY: Alert = Alert(0);

/// Connects a client to its server over DTLS 1.2, with a pre-shared key, raw public keys or
/// certificates. It has one of the three, and connects to no server that has only the others.
///
/// Each connection starts with a handshake, which has 60 seconds. It goes on with the session of the
/// connection before, if the server still has that, which needs no public keys and fewer messages (RFC
/// 7925, section 7, and LwM2M Transport 1.1, section 6.5). [`without_resumption`](Self::without_resumption)
/// turns that off. When the server ends it with
/// an alert it is over at once for a client of LwM2M 1.1 (LwM2M Transport 1.1, section 5.2.9), with
/// an error of the kind [`ConnectionAborted`](io::ErrorKind::ConnectionAborted) that has the
/// [`Alert`]. **Anyone can forge one**, and so keep the client from connecting: see
/// [`outlast_alerts`](Self::outlast_alerts). A server that does not know the identity of a
/// pre-shared key, or has another key for it, may also answer nothing at all, and then it ends
/// after those 60 seconds.
///
/// It also ends at once when the server shows something else than the client expects, with an error
/// of the kind [`PermissionDenied`](io::ErrorKind::PermissionDenied), and with `ConnectionAborted`
/// when it shows the right thing and does not prove that it has the private key.
///
/// The cipher suites with a pre-shared key are TLS_PSK_WITH_AES_128_CCM_8, which every server has
/// to support, and TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256. With the others they are
/// TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8, which every server has to support, and those with
/// AES_128_GCM_SHA256, AES_256_GCM_SHA384 and CHACHA20_POLY1305_SHA256 in its place. The server has
/// to support the Extended Master Secret (RFC 7627).
pub struct DtlsConnector {
    pub(crate) udp: UdpConnector,
    proof: Proof,
    /// What it offers in place of all that go with the proof.
    suites: Option<Vec<Dtls12CipherSuite>>,
    /// What it asks for, but with a certificate, whose [`Verifier`](super::trust::Verifier) has it.
    server_name: Option<String>,
    outlasts_alerts: bool,
    worn_after: Option<u64>,
    max_fragment_length: Option<MaxFragmentLength>,
    certificate_url: Option<CertificateUrl>,
    handshake: HandshakeParams,
    resumes: bool,
    hides_known: bool,
    last: Arc<Mutex<Last>>,
}

/// What the next connection can use of the last one, if that was made. Connectors of the same server share
/// it.
#[derive(Default)]
struct Last {
    /// What it can go on with.
    session: Option<dtls::Session>,
    /// What the server has shown, and need not send again.
    cached: Cached,
}

impl fmt::Debug for DtlsConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DtlsConnector")
            .field("udp", &self.udp)
            .finish_non_exhaustive()
    }
}

impl DtlsConnector {
    /// `server` is as in [`UdpConnector::new`]. The port of LwM2M over DTLS is 5684.
    ///
    /// `identity` tells the server which key it is, and is sent without encryption. It has up to
    /// 1024 bytes, of which servers have to support 128. Most take text, and many want the name
    /// the client registers with.
    pub fn new(
        server: &str,
        identity: impl Into<Vec<u8>>,
        key: PreSharedKey,
    ) -> Result<Self, DtlsError> {
        let udp = UdpConnector::new(server)?;
        let identity = identity.into();
        if identity.is_empty() || identity.len() > MAX_IDENTITY {
            return Err(DtlsError::Identity);
        }
        Ok(Self::with(udp, Proof::PreSharedKey(identity, key)))
    }

    /// Connects with raw public keys (LwM2M Transport 1.1, section 5.2.8.2). `server` is as in
    /// [`new`](Self::new).
    ///
    /// The client shows the server its public key and proves that it has the private key. The server
    /// has to do the same with `server_public_key`, and no other is accepted.
    pub fn with_raw_public_key(
        server: &str,
        own: RawKeyPair,
        server_public_key: RawPublicKey,
    ) -> Result<Self, DtlsError> {
        Self::with_stored_public_key(server, own, Stored::PublicKey(server_public_key))
    }

    /// The same when the client knows the server by the identifier of its public key (RFC 7252, section
    /// 9.1.3.2.1).
    pub fn with_public_key_identifier(
        server: &str,
        own: RawKeyPair,
        server_public_key: PublicKeyIdentifier,
    ) -> Result<Self, DtlsError> {
        Self::with_stored_public_key(server, own, Stored::Identifier(server_public_key))
    }

    /// The same when only a hash of the server's public key may be known.
    pub(crate) fn with_stored_public_key(
        server: &str,
        own: RawKeyPair,
        server_public_key: Stored,
    ) -> Result<Self, DtlsError> {
        let udp = UdpConnector::new(server)?;
        Ok(Self::with(udp, Proof::RawPublicKey(own, server_public_key)))
    }

    fn with(udp: UdpConnector, proof: Proof) -> Self {
        Self {
            udp,
            proof,
            suites: None,
            server_name: None,
            outlasts_alerts: false,
            worn_after: None,
            max_fragment_length: None,
            certificate_url: None,
            handshake: HandshakeParams::DEFAULT,
            resumes: true,
            hides_known: false,
            last: Arc::default(),
        }
    }

    /// Has each connection start with a full handshake.
    ///
    /// Without this the connector has the secret of the last session in memory, for the next connection. It is
    /// there for 24 hours at most, as long as a server takes the session (RFC 5246, appendix F.1.4), and nothing
    /// stores it. A [`Client`](crate::Client), an [`Endpoint`](crate::Endpoint) and a
    /// [`Bootstrap`](crate::Bootstrap) see to that while they run. **Where none of them runs the secret stays**
    /// until the next connection, [`forget_old`](Connector::forget_old) or the drop: with a connector that is used
    /// alone, and once [`Bootstrap::run`](crate::Bootstrap::run) has returned. An open connection forgets it
    /// too, while something waits for its datagrams.
    ///
    /// Whoever got to know it could read all that is sent in these connections, also
    /// where the cipher suite has forward secrecy, which only begins again with a full handshake. Such a
    /// handshake follows by itself when one that goes on with a session has failed, or when the
    /// credentials are others.
    ///
    /// RFC 7925, section 7, says that small devices have to be able to resume a session, as it saves
    /// them time and energy.
    pub fn without_resumption(self) -> Self {
        Self {
            resumes: false,
            ..self
        }
    }

    /// Has the client never tell its server which certificates of it the client has.
    ///
    /// Without this the client remembers the certificates that the server has shown in the last handshake, with
    /// certificates only, and up to 8 KiB of them. In the next one it sends their hash, so that the server need
    /// not send them again in a handshake that does not go on with the last session (cached_info, RFC 7924, and
    /// RFC 7925, section 4.4). Before the first it does so with the certificate that the [`ServerCertificate`]
    /// has of the server itself, if it has that in full. What the client has is checked anew in each handshake,
    /// as what has just come. It is in memory only.
    ///
    /// The server may not be able to do with the hash. So after a handshake with it that failed, or that was
    /// dropped before it was done, the next one is without, and the certificates of before are forgotten. Unless
    /// this server was once shown to do with it, no later one has it either, for as long as this connector or one
    /// that [goes on from it](Connector::go_on_from) is there.
    ///
    /// **Anyone on the way can read the hash.** It is the same in each handshake with this server, and so says
    /// that the client has been there before (RFC 7924, section 7). Mostly that is nothing new: in DTLS 1.2 the
    /// certificate of the client itself can be read in each full handshake, and the name of the server in every
    /// one.
    pub fn without_cached_certificates(self) -> Self {
        Self {
            hides_known: true,
            ..self
        }
    }

    /// Goes on with what this other connector has, if that is for the same server, and with its
    /// sessions if it has the same credentials.
    pub(crate) fn go_on_from(&mut self, earlier: &Self) {
        self.udp.go_on_from(&earlier.udp);
        if self.is_same(earlier) {
            self.last = Arc::clone(&earlier.last);
        }
    }

    fn last(&self) -> std::sync::MutexGuard<'_, Last> {
        // Nothing here panics half way.
        self.last.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Has each session be replaced after this many records, and not after the 2^23 that are the
    /// default. It is for tests.
    #[doc(hidden)]
    pub fn worn_after(self, records: u64) -> Self {
        Self {
            worn_after: Some(records),
            ..self
        }
    }

    /// Connects with certificates (LwM2M Transport 1.1, section 5.2.8.3). `server` is as in
    /// [`new`](Self::new).
    ///
    /// The client shows the server its certificate and proves that it has the private key. The server
    /// has to do the same with a certificate that `server_certificate` lets in. That is either a
    /// [`Certificate`](crate::Certificate), and the server has to show exactly that, or a
    /// [`ServerCertificate`] that says more, such as which authority has to have signed it.
    ///
    /// The server is told the host in `server`, or the name in the [`ServerCertificate`], if that is
    /// a DNS name (Server Name Indication, RFC 6066, section 3). Anyone on the way can read it.
    ///
    /// For a client of LwM2M 1.0 the certificate always has to have that name, also when it is
    /// known in full: see [`connect`](Connector::connect).
    ///
    /// It is [`DtlsError::TooManyAuthorities`] when `own` has more than can be sent, and
    /// [`DtlsError::AuthoritiesOrder`] when they are not in order.
    pub fn with_certificate(
        server: &str,
        own: CertificateKeyPair,
        server_certificate: impl Into<ServerCertificate>,
    ) -> Result<Self, DtlsError> {
        let udp = UdpConnector::new(server)?;
        own.check()?;
        let host = server.rsplit_once(':').map_or(server, |(host, _)| host);
        let verifier = server_certificate.into().verifier(host)?;
        Ok(Self::with(udp, Proof::Certificate(own, verifier)))
    }

    /// Asks the server for this name at the start of the handshake (Server Name Indication, RFC 6066,
    /// section 3), so that a host with several servers knows which one is meant. With certificates it is
    /// also the name that the server's has to have, as with [`ServerCertificate::with_server_name`].
    ///
    /// It is a DNS name, and anything else is [`DtlsError::ServerName`], also an address with a dot at its
    /// end. Only an IP address is taken too: the server is then not asked for any name, as the extension
    /// does not allow an address.
    ///
    /// **Anyone on the way can read the name**, and so learns which server the client connects to. With a
    /// pre-shared key or raw public keys no name is sent without this, not even the host in `server`. RFC
    /// 7252, section 9.1.3, says that devices should support this, so that a host with several servers
    /// knows which keys to use, and this is how. But LwM2M asks for the name with certificates only (LwM2M
    /// Transport 1.1, section 5.2.8.3), so with the others it is not given away unless somebody says that
    /// it is needed.
    pub fn with_server_name(mut self, name: &str) -> Result<Self, DtlsError> {
        if let Proof::Certificate(own, server) = self.proof {
            let server = server.with_server_name(name)?;
            self.proof = Proof::Certificate(own, server);
        } else {
            let name = name_to_ask_for(name).map_err(|_| DtlsError::ServerName)?;
            self.server_name = name.map(str::to_owned);
        }
        Ok(self)
    }

    /// Offers only these cipher suites, by their numbers in the registry of IANA, such as 0xC0AE for
    /// TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8. Those that are not here, or do not go with the credentials,
    /// are skipped, and when none is left that is [`DtlsError::CipherSuites`]. Their order is not
    /// used.
    pub fn with_cipher_suites(self, numbers: &[u16]) -> Result<Self, DtlsError> {
        let suites = self.proof.suites(numbers);
        if suites.is_empty() {
            return Err(DtlsError::CipherSuites);
        }
        let suites = Some(suites);
        Ok(Self { suites, ..self })
    }

    /// Asks the server for records that carry no more than this (max_fragment_length, RFC 6066, section 4),
    /// for a client with little memory (RFC 7925, section 15). A server that does not have the extension
    /// goes on with records of up to 16 KiB.
    ///
    /// The messages of the client have to fit too: **give [`MaxFragmentLength::bytes`] to
    /// [`limit_messages`](lwm2m_core::blockwise::Params::limit_messages) of its `transfers`**. A message that
    /// does not fit into a record is an error of [`send`](Connection::send), and is lost. Our own servers
    /// then send what fits by themselves.
    pub fn with_max_fragment_length(self, size: MaxFragmentLength) -> Self {
        Self {
            max_fragment_length: Some(size),
            ..self
        }
    }

    /// How long a handshake waits for an answer before it sends again, and how large its datagrams are (RFC
    /// 7925, section 11 and appendix C). It is over after 60 seconds all the same.
    pub fn with_handshake(self, handshake: HandshakeParams) -> Self {
        Self { handshake, ..self }
    }

    /// Lets the server get the certificate of the client from this URL, so that the client need not send
    /// it (client_certificate_url, RFC 6066, section 5, and RFC 7925, section 4.4.5). It is for a server
    /// that has room for that. One that does not take a URL, as our own, gets the certificate as without
    /// this. With a pre-shared key or raw public keys it changes nothing.
    ///
    /// The client still needs its certificate and the private key, and proves that it has that. **Anyone
    /// on the way can read the URL**, as they can the certificate.
    ///
    /// A server that could not get the certificate ends the handshake with the alert 111, and with 114
    /// when it has another hash (LwM2M Transport 1.1, section 5.2.9). The next connection tries the same
    /// again: for one with the certificate itself, connect with a connector without this.
    pub fn with_certificate_url(self, url: CertificateUrl) -> Self {
        Self {
            certificate_url: Some(url),
            ..self
        }
    }

    /// What its sessions are made with, for a client of this version. The server need not send the certificates in
    /// `cached`.
    pub(super) fn setup(
        &self,
        version: ProtocolVersion,
        cached: Option<CachedCertificate>,
    ) -> Setup {
        let proof = match self.proof.clone() {
            Proof::Certificate(own, server) => Proof::Certificate(own, server.of_version(version)),
            proof => proof,
        };
        let options = ClientOptions {
            suites: self.suites.as_deref(),
            server_name: self.server_name.clone(),
            worn_after: self.worn_after,
            max_fragment_length: self.max_fragment_length,
            handshake: self.handshake,
            certificate_url: self.certificate_url.clone(),
            cached,
            keeps_session: self.resumes,
        };
        Setup::client(proof, options)
    }

    /// The same with the roles of DTLS the other way round: what this side takes when that server
    /// connects to it. LwM2M asks only a server for the cipher suites with CBC, so it has none of
    /// them.
    pub(crate) fn to_credentials(&self) -> DtlsCredentials {
        let credentials = DtlsCredentials::new();
        let mut credentials = match self.proof.clone() {
            Proof::PreSharedKey(identity, key) => credentials
                .with_pre_shared_keys(move |asked| (asked == identity).then(|| key.clone())),
            Proof::RawPublicKey(own, server) => credentials
                .with_raw_public_keys(own, move |key| server.is_key(key).then(String::new)),
            Proof::Certificate(own, server) => credentials.with_server_certificate(own, server),
        };
        credentials.suites = self.suites.clone();
        credentials.handshake = self.handshake;
        credentials.without_cbc_cipher_suites()
    }

    /// Whether the other one is for the same server, with the same credentials.
    pub(crate) fn is_same(&self, other: &Self) -> bool {
        self.udp.has_server_of(&other.udp)
            && self.proof.is_same(&other.proof)
            && self.suites == other.suites
            && self.server_name == other.server_name
            && self.max_fragment_length == other.max_fragment_length
            && self.certificate_url == other.certificate_url
    }

    /// Whether the next handshake is to have the hash of certificates.
    #[cfg(test)]
    pub(super) fn offers(&self) -> bool {
        let mut cached = self.last().cached.clone();
        !self.hides_known && cached.begin(self.proof.known()).offered.is_some()
    }

    /// The list of what was revoked, if it goes by certificates.
    pub(super) fn revoked(&self) -> Option<&RevokedCertificates> {
        match &self.proof {
            Proof::Certificate(_, server) => server.revoked(),
            _ => None,
        }
    }

    /// How often a connection checks whether the device has another address: see
    /// [`UdpConnector::check_address`]. With another address the session ends, and the next one starts
    /// with a new handshake.
    pub fn check_address(self, every: Option<Duration>) -> Self {
        let udp = self.udp.check_address(every);
        Self { udp, ..self }
    }

    /// Has a handshake go on after an alert that ends it and is not encrypted, as all are until the
    /// handshake is almost done. It still has its 60 seconds, and when it was not completed by then
    /// the error has the last fatal alert, with the kind [`TimedOut`](io::ErrorKind::TimedOut).
    ///
    /// Without this, such an alert ends the handshake of a client of LwM2M 1.1 at once. That has to
    /// consider the handshake failed after the alerts that a table has as "Fail" or "Retry" (LwM2M
    /// Transport 1.1, section 5.2.9). **So anyone who can send datagrams to the device from the
    /// address of its server can keep it from ever registering**, with an alert for each handshake,
    /// while the server works. With this an alert does not do that. It costs that a device which
    /// the server does refuse finds out only after the 60 seconds, and it breaks that rule.
    ///
    /// **It is against forged alerts only.** Whoever can send from that address can still make each
    /// handshake fail with another forged message, such as a ServerHello with a cipher suite that
    /// nobody has offered. DTLS 1.2 cannot prevent that, as it protects no message before the
    /// handshake is almost done.
    ///
    /// It changes nothing for a client of LwM2M 1.0, whose handshakes go on in any case: its text
    /// does not say what comes of an alert. Nor does it for the other alerts, which end nothing.
    pub fn outlast_alerts(self) -> Self {
        Self {
            outlasts_alerts: true,
            ..self
        }
    }
}

impl Connector for DtlsConnector {
    type Connection = DtlsConnection;

    async fn connect(&self, version: ProtocolVersion) -> io::Result<DtlsConnection> {
        self.forget_old();
        let udp = self.udp.connect(version).await?;
        let known = self.proof.known();
        let attempt = (!self.hides_known).then(|| self.last().cached.begin(known));
        let offered = attempt.as_ref().and_then(|it| it.offered.clone());
        let connected = self.handshake(udp, version, offered).await;
        let session = connected.as_ref().ok();
        let session = session.map(|connection| &connection.session);
        let mut last = self.last();
        // After one that failed the next is a full one. For this, what is dropped half way has not failed.
        last.session = session.and_then(Session::kept);
        if let (Some(attempt), Some(session)) = (attempt, session) {
            last.cached = attempt.complete(session.take_accepted(), session.is_resumed());
        }
        drop(last);
        connected
    }

    fn server_host(&self) -> Option<&str> {
        self.udp.server_host()
    }

    fn is_secure(&self) -> bool {
        true
    }

    fn go_on_from(&mut self, earlier: &Self) {
        Self::go_on_from(self, earlier);
    }

    fn forget_old(&self) -> Option<Instant> {
        let now = Instant::now().into_std();
        let mut last = self.last();
        last.session
            .take_if(|session| now >= session.ends_at().into());
        let next = last.session.as_ref().map(|session| session.ends_at());
        next.map(|at| std::time::Instant::from(at).into())
    }
}

impl DtlsConnector {
    async fn handshake(
        &self,
        mut udp: UdpConnection,
        version: ProtocolVersion,
        offered: Option<CachedCertificate>,
    ) -> io::Result<DtlsConnection> {
        let now = Instant::now().into_std();
        let last = self.last().session.clone().filter(|_| self.resumes);
        let started = Session::client(&self.setup(version, offered), last.as_ref(), now);
        let (session, output) = started.map_err(io_error)?;
        let heard = udp.unproved();
        let mut connection = DtlsConnection {
            udp,
            session,
            send: VecDeque::new(),
            received: VecDeque::new(),
            connected: false,
            closed: false,
            alert: None,
            reason: None,
            failed: None,
            // LwM2M 1.0 does not say what comes of an alert.
            outlasts_alerts: self.outlasts_alerts || version == ProtocolVersion::V1_0,
            buffer: vec![0; MAX_DATAGRAM],
        };
        connection.take(output);
        while !connection.connected {
            let step = connection.step().await;
            step.map_err(|error| connection.with_alerts(error))?;
        }
        connection.udp.proved(heard);
        connection.flush().await;
        Ok(connection)
    }
}

fn ended_by(alert: Alert) -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionAborted, alert)
}

/// A DTLS session with one server. Dropping it tells the server that it is over.
pub struct DtlsConnection {
    udp: UdpConnection,
    session: Session,
    send: VecDeque<Vec<u8>>,
    received: VecDeque<Vec<u8>>,
    connected: bool,
    closed: bool,
    /// The last that nobody was told of. During the handshake it is mostly not encrypted, so that it
    /// may be forged.
    alert: Option<Alert>,
    /// The last fatal one that came during the handshake and was not encrypted.
    reason: Option<Alert>,
    failed: Option<Error>,
    outlasts_alerts: bool,
    buffer: Vec<u8>,
}

impl fmt::Debug for DtlsConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DtlsConnection")
            .field("udp", &self.udp)
            .finish_non_exhaustive()
    }
}

impl DtlsConnection {
    /// Whether it goes on with the session of an earlier connection, and did no full handshake.
    pub fn is_resumed(&self) -> bool {
        self.session.is_resumed()
    }

    /// The most that a record carries, if the client has asked for that
    /// ([`DtlsConnector::with_max_fragment_length`]) and the server has agreed.
    pub fn max_fragment_length(&self) -> Option<MaxFragmentLength> {
        self.session.max_fragment_length()
    }

    /// The error of a handshake, with the alerts that came during it. A fatal one is why nothing else
    /// came, and hides no other reason.
    fn with_alerts(&self, error: io::Error) -> io::Error {
        let error = match self.reason {
            Some(alert) if error.kind() == io::ErrorKind::TimedOut => {
                io::Error::new(error.kind(), alert)
            }
            _ => error,
        };
        match self.alert {
            Some(alert) if Alert::of(&error) != self.alert => alert.beside(error),
            _ => error,
        }
    }

    /// The certificates that it relies on still count: otherwise it is over (LwM2M Transport 1.1.1, section
    /// 5.2.8.6).
    fn check_revoked(&self) -> io::Result<()> {
        match self.session.is_revoked() {
            true => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                refused(PeerRejected::CertificateRevoked),
            )),
            false => Ok(()),
        }
    }

    /// Waits for something to happen to the session. It can be dropped and called again.
    async fn step(&mut self) -> io::Result<()> {
        // The server is told why, before this ends.
        self.flush().await;
        if let Some(error) = &self.failed {
            return Err(io_error(error.clone()));
        }
        if self.closed {
            return Err(ended_by(CLOSE_NOTIFY));
        }
        // What changes from here on is not missed.
        let changed = self.session.relied().map(Relied::changed);
        self.check_revoked()?;
        let output = tokio::select! {
            () = or_never(changed) => return self.check_revoked(),
            length = self.udp.receive(&mut self.buffer) => {
                let datagram = self.buffer.get(..length?).unwrap_or_default();
                self.session.receive(datagram, Instant::now().into_std())
            }
            () = sleep_until(self.session.timeout.into()) => {
                self.session.handle_timeout(Instant::now().into_std())
            }
        };
        // In a session they are no records of it, and anyone can send them (RFC 6347, section
        // 4.1.2.7).
        if !self.connected {
            self.take_plain_alerts(&output.plain_alerts)?;
        }
        self.take(output);
        Ok(())
    }

    /// Takes the alerts of a handshake that were not encrypted. An error is its end.
    fn take_plain_alerts(&mut self, alerts: &[ReceivedAlert]) -> io::Result<()> {
        for alert in alerts {
            let (level, description) = (alert.level(), Alert(alert.description()));
            self.alert = Some(description);
            if level == FATAL {
                self.reason = self.alert;
            }
            if !self.outlasts_alerts && fails_handshake(level, description.0) {
                // LwM2M Transport 1.1, section 5.2.9.
                return Err(ended_by(description));
            }
        }
        Ok(())
    }

    fn take(&mut self, output: Output) {
        self.send.extend(output.send);
        self.received.extend(output.received);
        self.connected |= output.connected;
        self.closed |= output.closed;
        self.alert = output.alert.or(self.alert);
        self.failed = self.failed.take().or(output.failed);
    }

    /// A datagram that is not sent is one that is lost.
    async fn flush(&mut self) {
        while let Some(datagram) = self.send.front() {
            let _ = self.udp.send(datagram).await;
            self.send.pop_front();
        }
    }
}

impl Connection for DtlsConnection {
    async fn receive(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        loop {
            self.check_revoked()?;
            if let Some(data) = self.received.pop_front() {
                return Ok(copy(&data, buffer));
            }
            self.step().await?;
        }
    }

    async fn receive_or_alert(&mut self, buffer: &mut [u8]) -> io::Result<Received> {
        loop {
            self.check_revoked()?;
            if let Some(alert) = self.alert.take() {
                return Ok(Received::Alert(alert));
            }
            if let Some(data) = self.received.pop_front() {
                return Ok(Received::Datagram(copy(&data, buffer)));
            }
            self.step().await?;
        }
    }

    async fn send(&mut self, datagram: &[u8]) -> io::Result<()> {
        self.check_revoked()?;
        let output = self.session.send(datagram, Instant::now().into_std())?;
        self.take(output);
        self.flush().await;
        Ok(())
    }

    fn is_session(&self) -> bool {
        true
    }

    fn is_worn(&self) -> bool {
        self.session.is_worn
    }
}

impl Drop for DtlsConnection {
    fn drop(&mut self) {
        for datagram in self.session.close() {
            self.udp.send_now(&datagram);
        }
    }
}
