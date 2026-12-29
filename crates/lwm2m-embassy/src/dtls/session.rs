use alloc::{boxed::Box, vec, vec::Vec};
use core::time::Duration;

use dtls::{Arc, Config, Instant, Output, PskClient, PskResolver, crypto::Dtls12CipherSuite};
use lwm2m_core::{
    dtls::{FATAL, fails_handshake},
    registration::ProtocolVersion,
};

use super::{DtlsFailure, PreSharedKey, crypto};

/// The most a record can carry (RFC 6347, section 4.1.1).
const MAX_PLAINTEXT: usize = 1 << 14;

/// How long a handshake may take, from the first message.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(60);

/// How often a message is sent again at most: after 1 second, and then after twice as long each time.
/// The library makes each wait up to a quarter shorter or longer, and gives up after the last. With one
/// less the waits can be over after 47 seconds. These take 95 at least, so the time above always ends a
/// handshake, and the last is mostly not sent.
const RETRANSMISSIONS: usize = 6;

/// How many datagrams wait to be sent, and how many records with data are kept until the handshake is
/// done, or until all of their datagram has been read. A flight with a pre-shared key has at most three
/// messages, which fit in one or two datagrams.
const MAX_QUEUED: usize = 5;

/// How many bytes are kept of handshake messages that wait for those before them or for the rest of
/// their fragments. What all of a handshake takes
/// is limited by a few times this, whatever is forged.
const MAX_QUEUED_BYTES: usize = 4 * 1024;

/// What sessions with a server are made with.
#[derive(Clone)]
pub(crate) struct Setup {
    config: Arc<Config>,
    outlasts_alerts: bool,
}

/// What a session with the server that has this key is made with. The key and the name were checked
/// before. If that let something through that the library does not take, only the session fails.
pub(crate) fn configure(key: PreSharedKey, version: ProtocolVersion) -> Result<Setup, DtlsFailure> {
    let PreSharedKey {
        identity,
        key,
        server_name,
        outlasts_alerts,
    } = key;
    // Where there are no atomics, this Arc cannot take a `dyn` in another way.
    let key = Arc::from(Box::new(Key(key)) as Box<dyn PskResolver>);
    let mut config = Config::builder()
        .with_crypto_provider(crypto::provider())
        .dtls12_cipher_suites(&[Dtls12CipherSuite::PSK_AES128_CCM_8])
        .handshake_timeout(HANDSHAKE_TIMEOUT)
        .flight_retries(RETRANSMISSIONS)
        .max_queue_rx(MAX_QUEUED)
        .max_queue_rx_bytes(MAX_QUEUED_BYTES)
        .max_queue_tx(MAX_QUEUED)
        // The session decides which of them end a handshake.
        .ignore_unprotected_alerts(true)
        // It is on by default, and of no use here.
        .srtp_profiles(&[])
        .with_psk_client(identity, key);
    if let Some(name) = server_name {
        config = config.with_psk_server_name(name);
    }
    let config = config.build();
    let config = config.map(Arc::new).map_err(|_| DtlsFailure::Unusable)?;
    Ok(Setup {
        config,
        // LwM2M 1.0 does not say what comes of an alert.
        outlasts_alerts: outlasts_alerts || version == ProtocolVersion::V1_0,
    })
}

struct Key(Vec<u8>);

impl PskResolver for Key {
    /// It is only asked for the client's own identity.
    fn resolve(&self, _: &[u8]) -> Option<Vec<u8>> {
        Some(self.0.clone())
    }
}

/// What a session has to give after something was done to it.
pub(crate) enum Said<'a> {
    /// A datagram to send.
    Send(&'a [u8]),
    /// The handshake is done.
    Connected,
    /// What the server sent.
    Received(&'a [u8]),
    /// The last alert that the server sent, of a session that goes on.
    Alert(u8),
}

/// A session with a server. An error of a method is its end.
pub(crate) struct Session {
    dtls: PskClient,
    pub is_connected: bool,
    /// The last alert that nobody was told of. During the handshake it is mostly not encrypted, so
    /// that it may be forged.
    pub alert: Option<u8>,
    /// The last fatal one that came during the handshake and was not encrypted.
    reason: Option<u8>,
    /// Whether a handshake goes on after an alert that ends it and was not encrypted.
    outlasts_alerts: bool,
    /// When to call [`Self::handle_timeout`].
    pub timeout: Duration,
}

fn instant(now: Duration) -> Instant {
    Instant::from_nanos(u64::try_from(now.as_nanos()).unwrap_or(u64::MAX))
}

impl Session {
    /// It starts with the first [`Self::handle_timeout`], which is due. `fill` fills a slice from
    /// the application's source of randomness, and all that is random in the session comes from that.
    pub fn new(setup: Setup, fill: impl FnOnce(&mut [u8]), now: Duration) -> Box<Self> {
        let mut seed = [0; 32];
        fill(&mut seed);
        Box::new(Self {
            dtls: PskClient::with_random_seed(setup.config, seed, instant(now)),
            is_connected: false,
            alert: None,
            reason: None,
            outlasts_alerts: setup.outlasts_alerts,
            timeout: now,
        })
    }

    /// Takes a datagram from the server, which is at the start of the buffer and has this length.
    /// The rest of the work is done in the buffer.
    pub fn receive(
        &mut self,
        length: usize,
        buffer: &mut [u8],
        now: Duration,
        said: impl FnMut(Said<'_>),
    ) -> Result<(), DtlsFailure> {
        self.advance(now)?;
        let datagram = buffer.get(..length).unwrap_or_default();
        let result = self.dtls.handle_packet(datagram);
        while let Some(alert) = self.dtls.poll_alert() {
            let description = alert.description();
            if !alert.is_protected() {
                if self.is_connected {
                    // It is no record of the session, and anyone can send it (RFC 6347, section
                    // 4.1.2.7).
                    continue;
                }
                if alert.level() == FATAL {
                    self.reason = Some(description);
                }
                if !self.outlasts_alerts && fails_handshake(alert.level(), description) {
                    // LwM2M Transport 1.1, section 5.2.9.
                    self.alert = Some(description);
                    return Err(match description {
                        0 => DtlsFailure::Closed,
                        alert => DtlsFailure::Alert(alert),
                    });
                }
            }
            self.alert = Some(description);
        }
        result?;
        self.poll(buffer, said)
    }

    /// Encrypts what is to be sent to the server, once connected. What is too long for that is
    /// lost.
    pub fn send(
        &mut self,
        data: &[u8],
        buffer: &mut [u8],
        now: Duration,
        said: impl FnMut(Said<'_>),
    ) -> Result<(), DtlsFailure> {
        if data.len() > MAX_PLAINTEXT {
            return Ok(());
        }
        self.advance(now)?;
        self.dtls.send_application_data(data)?;
        self.poll(buffer, said)
    }

    pub fn handle_timeout(
        &mut self,
        buffer: &mut [u8],
        now: Duration,
        said: impl FnMut(Said<'_>),
    ) -> Result<(), DtlsFailure> {
        self.advance(now)?;
        self.poll(buffer, said)
    }

    /// Does what is due. When the time for the handshake is over, a fatal alert that came says why.
    fn advance(&mut self, now: Duration) -> Result<(), DtlsFailure> {
        let result = self.dtls.handle_timeout(instant(now));
        result.map_err(|error| match (error.into(), self.reason) {
            (DtlsFailure::TimedOut, Some(alert)) => DtlsFailure::Alert(alert),
            (failure, _) => failure,
        })
    }

    /// Gives what tells the server that this is the end. Before it is connected that is nothing.
    pub fn close(mut self: Box<Self>, buffer: &mut [u8], said: impl FnMut(Said<'_>)) {
        if self.is_connected && self.dtls.close().is_ok() {
            let _ = self.poll(buffer, said);
        }
    }

    fn poll(
        &mut self,
        buffer: &mut [u8],
        mut said: impl FnMut(Said<'_>),
    ) -> Result<(), DtlsFailure> {
        let mut is_closed = false;
        // For what the buffer is too short for.
        let mut longer = Vec::new();
        loop {
            let buffer = match longer.is_empty() {
                true => &mut *buffer,
                false => &mut longer[..],
            };
            match self.dtls.poll_output(buffer) {
                Output::Packet(datagram) => said(Said::Send(datagram)),
                Output::ApplicationData(data) => said(Said::Received(data)),
                Output::Connected => {
                    self.is_connected = true;
                    said(Said::Connected);
                }
                Output::CloseNotify => is_closed = true,
                Output::BufferTooSmall { needed } => longer = vec![0; needed],
                Output::Timeout(at) => {
                    self.timeout = Duration::from_nanos(at.as_nanos());
                    if is_closed {
                        return Err(DtlsFailure::Closed);
                    }
                    if self.is_connected
                        && let Some(alert) = self.alert.take()
                    {
                        said(Said::Alert(alert));
                    }
                    return Ok(());
                }
                _ => {}
            }
        }
    }
}
