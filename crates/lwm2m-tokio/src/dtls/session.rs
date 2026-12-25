//! One session with one peer, of a client or of a server.

use std::{
    io,
    panic::AssertUnwindSafe,
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant},
};

use dimpl::{Config, ConfigBuilder, Dtls, Error, PskResolver, SecurityError};

use super::{PreSharedKey, cookie};

/// The most a record can carry (RFC 6347, section 4.1.1).
pub const MAX_PLAINTEXT: usize = 1 << 14;

/// The largest datagram that is taken: a record that is full, and what protects it.
pub const MAX_DATAGRAM: usize = MAX_PLAINTEXT + 2048;

/// How long a handshake may take. It is also how long a message is sent again for: after 1 second,
/// and then twice as long each time.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(60);
const RETRANSMISSIONS: usize = 5;

/// How many datagrams of a handshake are kept until those before them arrive. A message in more
/// fragments than this never gets through, and each one kept can cost 20 kB.
const MAX_QUEUED: usize = 4;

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
        // It is on by default, and of no use here.
        .srtp_profiles(&[])
}

type Lookup = dyn Fn(&[u8]) -> Option<PreSharedKey> + Send + Sync;

/// Finds keys for `dimpl`, and notes whose was found last.
pub struct Keys {
    lookup: AssertUnwindSafe<Box<Lookup>>,
    found: Mutex<Option<Arc<[u8]>>>,
}

impl Keys {
    pub fn new(lookup: impl Fn(&[u8]) -> Option<PreSharedKey> + Send + Sync + 'static) -> Self {
        Self {
            lookup: AssertUnwindSafe(Box::new(lookup)),
            found: Mutex::new(None),
        }
    }

    /// The identity whose key was found since the last call.
    pub fn take_found(&self) -> Option<Arc<[u8]>> {
        self.found
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }
}

impl PskResolver for Keys {
    /// For an identity with no key `dimpl` goes on with a random one. The handshake then fails as
    /// it does with a wrong key, so that nobody can find out which identities there are.
    fn resolve(&self, identity: &[u8]) -> Option<Vec<u8>> {
        let key = (self.lookup.0)(identity)?;
        *self.found.lock().unwrap_or_else(PoisonError::into_inner) = Some(identity.into());
        Some(key.0)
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
}

pub struct Session {
    dtls: Dtls,
    /// When to call [`Self::handle_timeout`].
    pub timeout: Instant,
}

impl Session {
    pub fn client(config: Arc<Config>, now: Instant) -> Result<(Self, Output), Error> {
        let mut session = Self::server(config, now)?;
        session.dtls.set_active(true);
        let output = session.handle_timeout(now)?;
        Ok((session, output))
    }

    pub fn server(config: Arc<Config>, now: Instant) -> Result<Self, Error> {
        let mut dtls = Dtls::new_12_psk(config, now);
        dtls.handle_timeout(now)?;
        Ok(Self { dtls, timeout: now })
    }

    /// Takes a datagram from the peer. An error ends the session.
    pub fn receive(&mut self, datagram: &[u8], now: Instant) -> Result<Output, Error> {
        self.dtls.handle_timeout(now)?;
        self.dtls.handle_packet(datagram)?;
        Ok(self.output())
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

    pub fn handle_timeout(&mut self, now: Instant) -> Result<Output, Error> {
        self.dtls.handle_timeout(now)?;
        Ok(self.output())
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
                    self.timeout = at;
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
        Error::SecurityError(SecurityError::FatalAlert { description }) => io::Error::new(
            io::ErrorKind::ConnectionAborted,
            format!("the peer ended the DTLS session with alert {description}"),
        ),
        error => io::Error::new(io::ErrorKind::ConnectionAborted, error.to_string()),
    }
}
