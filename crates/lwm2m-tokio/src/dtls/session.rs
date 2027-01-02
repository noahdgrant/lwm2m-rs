//! One session with one peer, of a client or of a server.

use std::{
    io,
    sync::Arc,
    time::{Duration, Instant},
};

use dtls::{
    CachedCertificate, CertificateError, Config, ConfigBuilder, Credentials, Dtls, DtlsCertificate,
    Error, PeerRejected, PeerVerifier, PskResolver, ReceivedAlert, SecurityError,
    VerifiedClientHello,
    crypto::{Dtls12CipherSuite, SignatureScheme, rust_crypto::default_provider},
};

use lwm2m_core::dtls::{HandshakeParams, MaxFragmentLength};

use super::{
    Certificate, CertificateKeyPair, CertificateUrl, PreSharedKey, RawKeyPair,
    cached::Accepted,
    credentials::{Claim, Identity},
    revoked::Relied,
    trust::{Stored, Verifier},
};
use crate::Alert;

/// The most a record can carry (RFC 6347, section 4.1.1).
pub const MAX_PLAINTEXT: usize = 1 << 14;

/// The largest datagram that is taken: a record that is full, and what protects it.
pub const MAX_DATAGRAM: usize = MAX_PLAINTEXT + 2048;

/// How long a handshake may take for a client, from the first message that it sends.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(60);

/// The same for a server. Only when its time is over does it tell a client that the pre-shared key is not
/// right (RFC 7925, section 6), so it is a little shorter: our own clients then still wait for it.
pub const SERVER_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(55);

/// The most bytes that wait to be sent, as far as whole datagrams go. That is more than a flight has.
const MAX_QUEUED_TO_SEND: u16 = 11_500;

/// How many records with data are kept until the handshake is done, or until all of their datagram has
/// been read. Those after them are dropped.
const MAX_QUEUED: usize = 5;

/// The most memory for the messages of a handshake that wait for those before them or for the rest of
/// their fragments, and for the buffers that wait to be used again. A message larger than this never
/// gets through. With certificates of 4,000 bytes on both sides nine of ten handshakes
/// were done over a network that loses a quarter of all datagrams, and more room did not help.
const MAX_QUEUED_BYTES: usize = 8 * 1024;

/// The part of the configuration that a client and a server share, for a handshake that has this time.
///
/// The limit on the size of a datagram only holds for the handshake.
pub fn configure(handshake: HandshakeParams, time: Duration) -> ConfigBuilder {
    let size = handshake.max_datagram();
    Config::builder()
        .with_crypto_provider(default_provider())
        .handshake_timeout(time)
        .flight_start_rto(handshake.first_wait())
        // So that the time above always ends a handshake. With the default the last is mostly not sent.
        .flight_retries(handshake.retransmissions(time))
        .mtu(size.into())
        .max_queue_tx(MAX_QUEUED_TO_SEND.div_ceil(size).into())
        .max_queue_rx(MAX_QUEUED)
        .max_queue_rx_bytes(MAX_QUEUED_BYTES)
        // Whoever has the session decides which of them end a handshake.
        .ignore_unprotected_alerts(true)
}

/// The signatures that a client takes in certificates: ECDSA with these hashes, as DTLS 1.2 reads them,
/// whatever the curve is (RFC 5246, section 7.4.1.4.1). They are those of [`path`](super::path).
///
/// The library says the last one only in signature_algorithms_cert (RFC 8446, section 4.2.3), as it does not
/// verify the handshake with it. A server cannot say it: a CertificateRequest has no such extension.
const IN_CERTIFICATES: [SignatureScheme; 3] = [
    SignatureScheme::ECDSA_SECP256R1_SHA256,
    SignatureScheme::ECDSA_SECP384R1_SHA384,
    SignatureScheme::ECDSA_SECP521R1_SHA512,
];

/// What sessions are made with.
#[derive(Clone)]
pub struct Setup {
    /// An error is that of each session. What an account has is checked before, and if that lets
    /// something through that the library does not take, only the connection fails.
    config: Result<Arc<Config>, Error>,
    /// What to show, and who decides on what the peer shows. Without it there are only pre-shared
    /// keys.
    own: Option<(Own, Arc<dyn PeerVerifier>)>,
    /// What a client asks its server for. With only pre-shared keys the configuration has it.
    server_name: Option<String>,
    /// What a session relies on, if that can be revoked. Such a setup is for one session.
    pub relied: Option<Relied>,
    /// The certificates that the side which begins has accepted of the other. Such a setup is for one session too.
    accepted: Option<Accepted>,
}

/// How a client and its server prove who they are. It is one way and no other: with a pre-shared key
/// beside a public key, a server could pick that and never show its own public key.
#[derive(Clone)]
pub enum Proof {
    PreSharedKey(Vec<u8>, PreSharedKey),
    RawPublicKey(RawKeyPair, Stored),
    Certificate(CertificateKeyPair, Verifier),
}

/// The cipher suites with a pre-shared key, by their numbers.
const WITH_PRE_SHARED_KEY: [Dtls12CipherSuite; 2] = [
    Dtls12CipherSuite::PSK_AES128_CCM_8,
    Dtls12CipherSuite::ECDHE_PSK_CHACHA20_POLY1305_SHA256,
];

/// The cipher suites with raw public keys and certificates.
const WITH_PUBLIC_KEY: [Dtls12CipherSuite; 4] = [
    Dtls12CipherSuite::ECDHE_ECDSA_AES128_CCM_8,
    Dtls12CipherSuite::ECDHE_ECDSA_AES128_GCM_SHA256,
    Dtls12CipherSuite::ECDHE_ECDSA_AES256_GCM_SHA384,
    Dtls12CipherSuite::ECDHE_ECDSA_CHACHA20_POLY1305_SHA256,
];

/// All cipher suites, with those with CBC. The library has those only when they are named. It takes
/// them only from a client that has none of the others, and offers them to a device after the others.
/// They need datagrams of 101 bytes, and [`configure`] has more.
///
/// Without the feature `cbc` the library does not have them.
pub fn suites_with_cbc() -> Vec<Dtls12CipherSuite> {
    #[cfg(feature = "cbc")]
    let with_cbc = [
        Dtls12CipherSuite::PSK_AES128_CBC_SHA256,
        Dtls12CipherSuite::ECDHE_ECDSA_AES128_CBC_SHA256,
    ];
    #[cfg(not(feature = "cbc"))]
    let with_cbc = [];
    [&WITH_PRE_SHARED_KEY[..], &WITH_PUBLIC_KEY, &with_cbc].concat()
}

impl Proof {
    /// Whether the other one shows and expects the same.
    pub fn is_same(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::PreSharedKey(identity, key), Self::PreSharedKey(other, others)) => {
                identity == other && key.to_vec() == others.to_vec()
            }
            (Self::RawPublicKey(own, server), Self::RawPublicKey(other, others)) => {
                own.public_key() == other.public_key() && server == others
            }
            (Self::Certificate(own, server), Self::Certificate(other, others)) => {
                own.chain() == other.chain() && server.is_same(others)
            }
            _ => false,
        }
    }

    /// The certificate of the server itself, if that is known in full, for
    /// [`ClientOptions::cached`]. A raw public key is so short that the two hellos with its hash would be
    /// longer than what that saves.
    pub fn known(&self) -> Option<CachedCertificate> {
        let Self::Certificate(_, server) = self else {
            return None;
        };
        Some(CachedCertificate::x509(&[server.certificate()?.as_der()]))
    }

    /// Those of the cipher suites with these numbers that go with this.
    pub fn suites(&self, numbers: &[u16]) -> Vec<Dtls12CipherSuite> {
        let possible = match self {
            Self::PreSharedKey(..) => &WITH_PRE_SHARED_KEY[..],
            Self::RawPublicKey(..) | Self::Certificate(..) => &WITH_PUBLIC_KEY[..],
        };
        let chosen = possible.iter().copied();
        chosen
            .filter(|suite| numbers.contains(&suite.as_u16()))
            .collect()
    }
}

/// What this side can show, of which it has at least one. It takes the same kinds of the peer.
#[derive(Clone)]
pub struct Own {
    pub raw_public_key: Option<RawKeyPair>,
    pub certificate: Option<CertificateKeyPair>,
}

/// What a client can have beside its proof.
#[derive(Default)]
pub struct ClientOptions<'a> {
    /// What it offers in place of all the cipher suites that go with its proof.
    pub suites: Option<&'a [Dtls12CipherSuite]>,
    /// What it asks for, which is one of [`name_to_ask_for`](lwm2m_core::dtls::name_to_ask_for). With a
    /// certificate it is that of the [`Verifier`].
    pub server_name: Option<String>,
    pub worn_after: Option<u64>,
    /// The most that a record is to carry, which the server is asked for.
    pub max_fragment_length: Option<MaxFragmentLength>,
    pub handshake: HandshakeParams,
    /// Where a server can get its certificate. Without one the library asks no server.
    pub certificate_url: Option<CertificateUrl>,
    /// The certificates of the server that the server need not send. They are checked as what has just come.
    pub cached: Option<CachedCertificate>,
    /// Whether the next client can go on with its session.
    pub keeps_session: bool,
}

impl Setup {
    /// `config` has the pre-shared keys, if there are any.
    pub fn new(config: ConfigBuilder, own: Option<(Own, Arc<dyn PeerVerifier>)>) -> Self {
        let certificate = own.as_ref().and_then(|(own, _)| own.certificate.as_ref());
        let authorities = certificate.into_iter().flat_map(|own| own.authorities());
        let config = config
            .intermediates(authorities)
            // It is so by default. A server must not take a client that shows no key.
            .require_client_certificate(true)
            .build();
        Self {
            config: config.map(Arc::new),
            own,
            server_name: None,
            relied: None,
            accepted: None,
        }
    }

    /// Of a client.
    pub fn client(proof: Proof, options: ClientOptions<'_>) -> Self {
        let ClientOptions {
            suites,
            server_name,
            worn_after,
            max_fragment_length,
            handshake,
            certificate_url,
            cached,
            keeps_session,
        } = options;
        let mut config = configure(handshake, HANDSHAKE_TIMEOUT).keep_session(keeps_session);
        if let Some(records) = worn_after {
            config = config.aead_encryption_limit(records);
        }
        if let Some(suites) = suites {
            config = config.dtls12_cipher_suites(suites);
        }
        if let Some(size) = max_fragment_length {
            config = config.max_fragment_length(match size {
                MaxFragmentLength::Bytes512 => dtls::MaxFragmentLength::Bytes512,
                MaxFragmentLength::Bytes1024 => dtls::MaxFragmentLength::Bytes1024,
                MaxFragmentLength::Bytes2048 => dtls::MaxFragmentLength::Bytes2048,
                MaxFragmentLength::Bytes4096 => dtls::MaxFragmentLength::Bytes4096,
            });
        }
        if let Some(CertificateUrl(url)) = certificate_url {
            config = config.client_certificate_url(url);
        }
        match proof {
            Proof::PreSharedKey(identity, key) => {
                if let Some(name) = server_name {
                    config = config.with_server_name(name);
                }
                Self::new(config.with_psk_client(identity, Arc::new(Only(key))), None)
            }
            Proof::RawPublicKey(own, server) => {
                let own = Own {
                    raw_public_key: Some(own),
                    certificate: None,
                };
                Self {
                    server_name,
                    ..Self::new(config, Some((own, Arc::new(Pinned(server)))))
                }
            }
            Proof::Certificate(own, server) => {
                let own = Own {
                    raw_public_key: None,
                    certificate: Some(own),
                };
                config = config.with_chain_signature_algorithms(&IN_CERTIFICATES);
                let server_name = server.name_to_ask_for().map(str::to_owned);
                if let Some(cached) = cached {
                    config = config.cached_certificates(&[cached]);
                }
                let server = server.of_session();
                Self {
                    server_name,
                    relied: server.relied.clone(),
                    accepted: Some(server.accepted.clone()),
                    ..Self::new(config, Some((own, Arc::new(server))))
                }
            }
        }
    }

    /// The same for one session, in which this decides on what the peer shows, and keeps what that relies on.
    pub fn of_session(&self, verifier: Arc<dyn PeerVerifier>, relied: Relied) -> Self {
        let own = self.own.as_ref().map(|(own, _)| (own.clone(), verifier));
        Self {
            own,
            relied: Some(relied),
            ..self.clone()
        }
    }

    /// Of a server that connects to a device, which `device` decides on. It offers these cipher suites,
    /// or all but those with CBC, and asks for this name. It need not send the certificates in `cached`, and those
    /// that were accepted are in `accepted`.
    pub fn to_device(
        own: Own,
        device: Arc<dyn PeerVerifier>,
        suites: Option<&[Dtls12CipherSuite]>,
        name: Option<String>,
        handshake: HandshakeParams,
        (cached, accepted): (Option<CachedCertificate>, Accepted),
    ) -> Self {
        let mut config = configure(handshake, HANDSHAKE_TIMEOUT);
        if let Some(cached) = cached {
            config = config.cached_certificates(&[cached]);
        }
        if let Some(suites) = suites {
            config = config.dtls12_cipher_suites(suites);
        }
        Self {
            server_name: name,
            accepted: Some(accepted),
            ..Self::new(config, Some((own, device)))
        }
    }

    fn make(&self, now: Instant) -> Result<Dtls, Error> {
        let config = self.config.clone()?;
        let Some((own, verifier)) = &self.own else {
            return Ok(Dtls::new_12_psk(config, now));
        };
        let mut credentials = Credentials::new(verifier.clone());
        if let Some(keys) = &own.raw_public_key {
            let public_key = keys.public_key().as_der().to_vec();
            credentials = credentials.with_raw_public_key(public_key, keys.private_key().to_vec());
        }
        if let Some(keys) = &own.certificate {
            // Those of the authorities are in the configuration.
            credentials = credentials.with_certificate(DtlsCertificate {
                certificate: keys.certificate().as_der().to_vec(),
                private_key: keys.private_key().to_vec(),
            });
        }
        if let Some(name) = &self.server_name {
            credentials = credentials.with_server_name(name.clone());
        }
        Dtls::new_12_with_credentials(config, credentials, now)
    }
}

/// The key of a client that has one.
pub struct Only(pub PreSharedKey);

impl PskResolver for Only {
    fn resolve(&self, _: &[u8]) -> Option<Vec<u8>> {
        Some(self.0.to_vec())
    }
}

/// The raw public key that a client's server has to show, of which the client has all or a hash
/// (LwM2M Transport 1.1, section 5.2.8.2).
struct Pinned(Stored);

impl PeerVerifier for Pinned {
    fn verify_raw_public_key(&self, public_key: &[u8]) -> Result<Option<String>, PeerRejected> {
        if self.0.is_key(public_key) {
            Ok(None)
        } else {
            Err(PeerRejected::CertificateUnknown)
        }
    }
}

/// What a session has to give after something was done to it.
#[derive(Default)]
pub struct Output {
    /// The datagrams to send.
    pub send: Vec<Vec<u8>>,
    /// What the peer sent, one for each record.
    pub received: Vec<Vec<u8>>,
    /// Whether the handshake is done.
    pub connected: bool,
    /// Whether the peer has closed the session.
    pub closed: bool,
    /// The last alert of the peer that was encrypted, whether it ended the session or not.
    pub alert: Option<Alert>,
    /// The alerts that were not encrypted, of which there are at most 8. They may be from anyone, and
    /// have ended nothing.
    pub plain_alerts: Vec<ReceivedAlert>,
    /// What ended the session. What there is to send still tells the peer why.
    pub failed: Option<Error>,
}

pub struct Session {
    dtls: Dtls,
    /// What the peer has shown, if that was not a pre-shared key.
    shown: Option<Identity>,
    /// Whether there should be a new session, as this one has protected as many records as its key
    /// is good for. The library says so once.
    pub is_worn: bool,
    /// When to call [`Self::handle_timeout`].
    pub timeout: Instant,
    relied: Option<Relied>,
    accepted: Option<Accepted>,
}

impl Session {
    fn new(dtls: Dtls, now: Instant) -> Self {
        Self {
            dtls,
            shown: None,
            is_worn: false,
            timeout: now,
            relied: None,
            accepted: None,
        }
    }

    /// Of a client, which asks its server to go on with the `last` session, if that can still be. If it
    /// cannot, or the server does not, the handshake is a full one.
    pub fn client(
        setup: &Setup,
        last: Option<&dtls::Session>,
        now: Instant,
    ) -> Result<(Self, Output), Error> {
        let mut dtls = setup.make(now)?;
        dtls.set_active(true);
        if let Some(last) = last {
            // The verifier is asked again about what the server has shown then.
            dtls.resume(last);
        }
        let mut session = Self::new(dtls, now);
        session.relied.clone_from(&setup.relied);
        session.accepted.clone_from(&setup.accepted);
        let output = session.handle_timeout(now);
        Ok((session, output))
    }

    /// Of a server, for a client that has sent this.
    pub fn server(
        setup: &Setup,
        hello: &VerifiedClientHello,
        now: Instant,
    ) -> Result<(Self, Output), Error> {
        let mut session = Self::new(setup.make(now)?, now);
        session.relied.clone_from(&setup.relied);
        let result = session.dtls.handle_client_hello(hello, now);
        let output = session.after(result);
        Ok((session, output))
    }

    /// Whether its handshake began with this ClientHello.
    pub fn began_with(&self, hello: &VerifiedClientHello) -> bool {
        self.dtls.client_random() == Some(hello.random())
    }

    /// Who the peer has proved to be, once connected. It is there once. A client with a pre-shared key
    /// does not learn that of its server: it is whoever has the same key.
    pub fn take_peer(&mut self) -> Option<Claim> {
        if let Some(identity) = self.dtls.peer_psk_identity() {
            return Some(Claim::with_pre_shared_key(identity));
        }
        Some(Claim {
            identity: self.shown.take()?,
            endpoint: self.dtls.peer_name().map(Arc::from),
        })
    }

    /// What the next client can go on with, if the server lets it.
    pub fn kept(&self) -> Option<dtls::Session> {
        self.dtls.session()
    }

    /// The certificates of the peer for the next session to remember, once connected. They are there once.
    pub fn take_accepted(&self) -> Option<CachedCertificate> {
        self.accepted.as_ref()?.take()
    }

    /// The certificates that it relies on, if it does on any that can be revoked.
    pub fn relied(&self) -> Option<&Relied> {
        self.relied.as_ref()
    }

    /// Whether one of those was revoked since.
    pub fn is_revoked(&self) -> bool {
        self.relied.as_ref().is_some_and(Relied::is_revoked)
    }

    /// The most that a record carries, if the two have agreed on that.
    pub fn max_fragment_length(&self) -> Option<MaxFragmentLength> {
        Some(match self.dtls.max_fragment_length()? {
            dtls::MaxFragmentLength::Bytes512 => MaxFragmentLength::Bytes512,
            dtls::MaxFragmentLength::Bytes1024 => MaxFragmentLength::Bytes1024,
            dtls::MaxFragmentLength::Bytes2048 => MaxFragmentLength::Bytes2048,
            dtls::MaxFragmentLength::Bytes4096 => MaxFragmentLength::Bytes4096,
        })
    }

    /// Whether it goes on with an earlier one.
    pub fn is_resumed(&self) -> bool {
        self.dtls.is_resumed()
    }

    /// Whether this side has started it.
    pub fn is_client(&self) -> bool {
        self.dtls.is_active()
    }

    /// Of a client that does what [`Setup`] does not let one do.
    #[cfg(test)]
    pub fn of(mut dtls: Dtls, now: Instant) -> (Self, Output) {
        dtls.handle_timeout(now).unwrap();
        dtls.set_active(true);
        let mut session = Self::new(dtls, now);
        let output = session.handle_timeout(now);
        (session, output)
    }

    /// Takes a datagram from the peer.
    pub fn receive(&mut self, datagram: &[u8], now: Instant) -> Output {
        let result =
            (self.dtls.handle_timeout(now)).and_then(|()| self.dtls.handle_packet(datagram));
        self.after(result)
    }

    /// Encrypts what is to be sent to the peer, once connected. What is too long for a record is an
    /// error, and the session goes on.
    pub fn send(&mut self, data: &[u8], now: Instant) -> io::Result<Output> {
        self.dtls.handle_timeout(now).map_err(io_error)?;
        self.dtls.send_application_data(data).map_err(io_error)?;
        Ok(self.output())
    }

    pub fn handle_timeout(&mut self, now: Instant) -> Output {
        let result = self.dtls.handle_timeout(now);
        self.after(result)
    }

    /// Also after an error there is something to send: the alert to a peer that is refused.
    fn after(&mut self, result: Result<(), Error>) -> Output {
        Output {
            failed: result.err(),
            ..self.output()
        }
    }

    /// Ends the session, or its handshake, and gives what tells the peer (RFC 5246, section 7.2.1).
    pub fn close(&mut self) -> Vec<Vec<u8>> {
        self.dtls
            .close()
            .map_or_else(|_| Vec::new(), |()| self.output().send)
    }

    fn output(&mut self) -> Output {
        let mut output = Output::default();
        let mut buffer = vec![0; 2048];
        loop {
            match self.dtls.poll_output(&mut buffer) {
                dtls::Output::Packet(datagram) => output.send.push(datagram.to_vec()),
                dtls::Output::ApplicationData(data) => output.received.push(data.to_vec()),
                dtls::Output::Connected => output.connected = true,
                dtls::Output::PeerRawPublicKey(key) => {
                    self.shown = Some(Identity::RawPublicKey(key.into()));
                }
                dtls::Output::PeerCert(der) => {
                    let certificate = Certificate::new(der).ok();
                    self.shown = certificate.map(|it| Identity::Certificate(it.into()));
                }
                dtls::Output::CloseNotify => output.closed = true,
                dtls::Output::NewHandshakeDue => self.is_worn = true,
                dtls::Output::BufferTooSmall { needed } => buffer.resize(needed, 0),
                dtls::Output::Timeout(at) => {
                    self.timeout = at.into();
                    while let Some(alert) = self.dtls.poll_alert() {
                        match alert.is_protected() {
                            true => output.alert = Some(Alert(alert.description())),
                            false => output.plain_alerts.push(alert),
                        }
                    }
                    return output;
                }
                _ => {}
            }
        }
    }
}

/// The library's error as an application sees it, which does not depend on the library.
pub fn io_error(error: Error) -> io::Error {
    match error {
        Error::Timeout(_) => io::Error::new(
            io::ErrorKind::TimedOut,
            "the DTLS handshake was not completed in time",
        ),
        Error::RecordTooLarge => io::Error::new(
            io::ErrorKind::InvalidInput,
            "larger than a DTLS record can be",
        ),
        Error::SecurityError(SecurityError::FatalAlert { description }) => {
            io::Error::new(io::ErrorKind::ConnectionAborted, Alert(description))
        }
        Error::CertificateError(CertificateError::PeerRejected(reason)) => {
            io::Error::new(io::ErrorKind::PermissionDenied, refused(reason))
        }
        // What this side is to show. The key pairs are checked when they are made.
        Error::CertificateError(
            error @ (CertificateError::NoCredentials
            | CertificateError::PrivateKeyMismatch
            | CertificateError::CompressedPublicKey
            | CertificateError::OwnChainNotInOrder(_)
            | CertificateError::OwnCertificateNotVersion3(_)
            | CertificateError::KeyUsageForbidsSigning),
        ) => io::Error::new(
            io::ErrorKind::InvalidInput,
            Error::CertificateError(error).to_string(),
        ),
        error => io::Error::new(io::ErrorKind::ConnectionAborted, error.to_string()),
    }
}

/// Why whoever has started a handshake does not go on with the other side.
pub fn refused(reason: PeerRejected) -> &'static str {
    match reason {
        PeerRejected::BadCertificate => "a certificate of the other side is malformed or forged",
        PeerRejected::UnsupportedCertificate => {
            "a certificate of the other side is not for this, or signed in a way that is not supported"
        }
        PeerRejected::CertificateExpired => {
            "a certificate of the other side is expired or not valid yet, or the time is not known"
        }
        PeerRejected::CertificateRevoked => "a certificate of the other side was revoked",
        PeerRejected::UnknownCa => {
            "no authority that is trusted has signed the certificate of the other side"
        }
        _ => {
            "the other side has another public key, certificate or name than is expected, or one that its \
             authority may not sign"
        }
    }
}
