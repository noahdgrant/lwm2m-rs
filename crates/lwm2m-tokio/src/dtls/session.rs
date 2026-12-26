//! One session with one peer, of a client or of a server.

use std::{
    io,
    sync::Arc,
    time::{Duration, Instant},
};

use dimpl::{
    CertificateError, Config, ConfigBuilder, Credentials, Dtls, Error, PeerRejected, PeerVerifier,
    PskResolver, SecurityError,
};

use super::{Certificate, CertificateKeyPair, PreSharedKey, RawKeyPair, RawPublicKey, cookie};
use crate::Alert;

/// The most a record can carry (RFC 6347, section 4.1.1).
pub const MAX_PLAINTEXT: usize = 1 << 14;

/// The largest datagram that is taken: a record that is full, and what protects it.
pub const MAX_DATAGRAM: usize = MAX_PLAINTEXT + 2048;

/// How long a handshake may take. It is also how long a message is sent again for: after 1 second,
/// and then twice as long each time.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(60);
const RETRANSMISSIONS: usize = 5;

/// How many datagrams of a handshake are kept until those before them arrive. A message in more
/// fragments than this never gets through.
const MAX_QUEUED: usize = 5;

/// The most memory for them, and for the buffers that wait to be used again. A message larger than
/// this never gets through. With certificates of 4,000 bytes on both sides nine of ten handshakes
/// were done over a network that loses a quarter of all datagrams, and more room did not help.
const MAX_QUEUED_BYTES: usize = 8 * 1024;

/// The part of the configuration that a client and a server share.
///
/// The library's limit on the size of a datagram only holds for the handshake: 1150 bytes, which
/// fit in every IPv6 network with room to spare.
pub fn configure() -> ConfigBuilder {
    Config::builder()
        .with_crypto_provider(cookie::provider())
        .handshake_timeout(HANDSHAKE_TIMEOUT)
        .flight_retries(RETRANSMISSIONS)
        .max_queue_rx(MAX_QUEUED)
        .max_queue_rx_bytes(MAX_QUEUED_BYTES)
        // It is on by default, and of no use here.
        .srtp_profiles(&[])
}

/// What sessions are made with.
#[derive(Clone)]
pub struct Setup {
    config: Arc<Config>,
    /// What to show, and who decides on what the peer shows. Without it there are only pre-shared
    /// keys.
    own: Option<(Own, Arc<dyn PeerVerifier>)>,
}

/// What this side can show, of which it has at least one. It takes the same kinds of the peer.
#[derive(Clone)]
pub struct Own {
    pub raw_public_key: Option<RawKeyPair>,
    pub certificate: Option<CertificateKeyPair>,
}

impl Setup {
    /// `config` has the pre-shared keys, if there are any.
    pub fn new(config: ConfigBuilder, own: Option<(Own, Arc<dyn PeerVerifier>)>) -> Self {
        let config = config
            // It is so by default. A server must not take a client that shows no key.
            .require_client_certificate(true)
            .build()
            .expect("the configuration does not depend on the parameters");
        Self {
            config: Arc::new(config),
            own,
        }
    }

    /// Of a client with a pre-shared key, and no other way.
    pub fn pre_shared_key(identity: Vec<u8>, key: PreSharedKey) -> Self {
        Self::new(
            configure().with_psk_client(identity, Arc::new(Only(key))),
            None,
        )
    }

    /// Of a client with a raw public key, and no other way: with a pre-shared key beside it, a
    /// server could pick that and never show its own public key.
    pub fn raw_public_key(own: RawKeyPair, server: RawPublicKey) -> Self {
        let own = Own {
            raw_public_key: Some(own),
            certificate: None,
        };
        let server = server.as_der().to_vec();
        Self::new(configure(), Some((own, Arc::new(Pinned(server)))))
    }

    /// Of a client with a certificate, and no other way.
    pub fn certificate(own: CertificateKeyPair, server: Certificate) -> Self {
        let own = Own {
            raw_public_key: None,
            certificate: Some(own),
        };
        let server = server.as_der().to_vec();
        Self::new(configure(), Some((own, Arc::new(Pinned(server)))))
    }

    fn make(&self, now: Instant) -> Result<Dtls, Error> {
        let config = self.config.clone();
        let Some((own, verifier)) = &self.own else {
            return Ok(Dtls::new_12_psk(config, now));
        };
        let mut credentials = Credentials::new(verifier.clone());
        if let Some(keys) = &own.raw_public_key {
            let public_key = keys.public_key().as_der().to_vec();
            credentials = credentials.with_raw_public_key(public_key, keys.private_key().to_vec());
        }
        if let Some(keys) = &own.certificate {
            let chain = vec![keys.certificate().as_der().to_vec()];
            credentials = credentials.with_certificate_chain(chain, keys.private_key().to_vec());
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

/// What a client's server has to show: its raw public key or its certificate, of which the client has
/// all (LwM2M Transport 1.1, sections 5.2.8.2 and 5.2.8.7). A client only takes the kind that it
/// shows itself.
struct Pinned(Vec<u8>);

impl Pinned {
    fn check(&self, shown: &[u8]) -> Result<(), PeerRejected> {
        if shown == self.0 {
            Ok(())
        } else {
            Err(PeerRejected::CertificateUnknown)
        }
    }
}

impl PeerVerifier for Pinned {
    fn verify_raw_public_key(&self, public_key: &[u8]) -> Result<(), PeerRejected> {
        self.check(public_key)
    }

    fn verify_certificate(&self, chain: &[&[u8]]) -> Result<(), PeerRejected> {
        // What comes after the server's own is for those who follow it to an authority.
        self.check(chain.first().copied().unwrap_or_default())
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
    /// What ended the session. What there is to send still tells the peer why.
    pub failed: Option<Error>,
}

pub struct Session {
    dtls: Dtls,
    /// When to call [`Self::handle_timeout`].
    pub timeout: Instant,
}

impl Session {
    pub fn client(setup: &Setup, now: Instant) -> Result<(Self, Output), Error> {
        let mut session = Self::server(setup, now)?;
        session.dtls.set_active(true);
        let output = session.handle_timeout(now);
        Ok((session, output))
    }

    pub fn server(setup: &Setup, now: Instant) -> Result<Self, Error> {
        let mut dtls = setup.make(now)?;
        dtls.handle_timeout(now)?;
        Ok(Self { dtls, timeout: now })
    }

    /// Of a client that does what [`Setup`] does not let one do.
    #[cfg(test)]
    pub fn of(mut dtls: Dtls, now: Instant) -> (Self, Output) {
        dtls.handle_timeout(now).unwrap();
        dtls.set_active(true);
        let mut session = Self { dtls, timeout: now };
        let output = session.handle_timeout(now);
        (session, output)
    }

    /// Takes a datagram from the peer.
    pub fn receive(&mut self, datagram: &[u8], now: Instant) -> Output {
        let result =
            (self.dtls.handle_timeout(now)).and_then(|()| self.dtls.handle_packet(datagram));
        self.after(result)
    }

    /// Encrypts what is to be sent to the peer, once connected.
    pub fn send(&mut self, data: &[u8], now: Instant) -> io::Result<Output> {
        if data.len() > MAX_PLAINTEXT {
            let error = "larger than a DTLS record can be";
            return Err(io::Error::new(io::ErrorKind::InvalidInput, error));
        }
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

    /// Ends the session, and gives what tells the peer. Before it is connected that is nothing.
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
                dimpl::Output::Packet(datagram) => output.send.push(datagram.to_vec()),
                dimpl::Output::ApplicationData(data) => output.received.push(data.to_vec()),
                dimpl::Output::Connected => output.connected = true,
                dimpl::Output::CloseNotify => output.closed = true,
                dimpl::Output::BufferTooSmall { needed } => buffer.resize(needed, 0),
                dimpl::Output::Timeout(at) => {
                    self.timeout = at.into();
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
        Error::SecurityError(SecurityError::FatalAlert { description }) => {
            io::Error::new(io::ErrorKind::ConnectionAborted, Alert(description))
        }
        Error::CertificateError(CertificateError::PeerRejected(_)) => io::Error::new(
            io::ErrorKind::PermissionDenied,
            "the server has another public key or certificate than the one that is known",
        ),
        error => io::Error::new(io::ErrorKind::ConnectionAborted, error.to_string()),
    }
}
