use alloc::{boxed::Box, vec, vec::Vec};
use core::time::Duration;

use dtls::{
    Arc, Config, Dtls12Client, Error, Instant, Output, PskResolver, crypto::Dtls12CipherSuite,
};
use lwm2m_core::{
    dtls::{FATAL, MaxFragmentLength, fails_handshake},
    registration::ProtocolVersion,
};

use super::{DtlsFailure, DtlsKeys, Options, crypto};

/// How long a handshake may take, from the first message.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(60);

/// How many datagrams wait to be sent, and how many records with data are kept until the handshake is
/// done, or until all of their datagram has been read. A flight has at most five messages, with raw public
/// keys, which go in one or two datagrams of the usual size. They may be in more: what does not fit
/// here goes out as soon as there is room.
const MAX_QUEUED: usize = 5;

/// How many bytes are kept of handshake messages that wait for those before them or for the rest of
/// their fragments. What all of a handshake takes
/// is limited by a few times this, whatever is forged.
const MAX_QUEUED_BYTES: usize = 4 * 1024;

/// What sessions with a server are made with.
#[derive(Clone)]
pub(crate) struct Setup {
    config: Arc<Config>,
    /// Without it there is a pre-shared key, which the configuration has.
    #[cfg(feature = "raw-public-keys")]
    credentials: Option<dtls::Credentials>,
    outlasts_alerts: bool,
}

#[cfg(feature = "raw-public-keys")]
impl Setup {
    pub fn has_raw_public_keys(&self) -> bool {
        self.credentials.is_some()
    }
}

/// What a session with the server that has these keys is made with. The key and the name were checked
/// before. If that let something through that the library does not take, only the session fails.
pub(crate) fn configure(keys: DtlsKeys, version: ProtocolVersion) -> Result<Setup, DtlsFailure> {
    #[cfg(feature = "raw-public-keys")]
    let mut credentials = None;
    let (config, options) = match keys {
        DtlsKeys::PreSharedKey(key) => {
            // Where there are no atomics, this Arc cannot take a `dyn` in another way.
            let resolver = Arc::from(Box::new(Key(key.key)) as Box<dyn PskResolver>);
            let config = Config::builder()
                .with_crypto_provider(crypto::provider())
                .dtls12_cipher_suites(&[Dtls12CipherSuite::PSK_AES128_CCM_8])
                .with_psk_client(key.identity, resolver);
            (config, key.options)
        }
        #[cfg(feature = "raw-public-keys")]
        DtlsKeys::RawPublicKeys(keys) => {
            let provider = crypto::raw::tried_provider().map_err(|_| DtlsFailure::Unusable)?;
            let config = Config::builder()
                .with_validated_crypto_provider(provider)
                .dtls12_cipher_suites(&[Dtls12CipherSuite::ECDHE_ECDSA_AES128_CCM_8]);
            let options = keys.options.clone();
            credentials = Some(keys.into_credentials());
            (config, options)
        }
    };
    let Options {
        server_name,
        outlasts_alerts,
        worn_after,
        max_fragment_length,
        handshake,
    } = options;
    let mut config = config
        .handshake_timeout(HANDSHAKE_TIMEOUT)
        .flight_start_rto(handshake.first_wait())
        // So that the time above always ends a handshake. With the default the last is mostly not sent.
        .flight_retries(handshake.retransmissions(HANDSHAKE_TIMEOUT))
        .mtu(handshake.max_datagram().into())
        .max_queue_rx(MAX_QUEUED)
        .max_queue_rx_bytes(MAX_QUEUED_BYTES)
        .max_queue_tx(MAX_QUEUED)
        .keep_session(true)
        // The session decides which of them end a handshake.
        .ignore_unprotected_alerts(true);
    if let Some(name) = server_name {
        config = config.with_server_name(name);
    }
    if let Some(records) = worn_after {
        config = config.aead_encryption_limit(records);
    }
    if let Some(size) = max_fragment_length {
        config = config.max_fragment_length(match size {
            MaxFragmentLength::Bytes512 => dtls::MaxFragmentLength::Bytes512,
            MaxFragmentLength::Bytes1024 => dtls::MaxFragmentLength::Bytes1024,
            MaxFragmentLength::Bytes2048 => dtls::MaxFragmentLength::Bytes2048,
            MaxFragmentLength::Bytes4096 => dtls::MaxFragmentLength::Bytes4096,
        });
    }
    let config = config.build();
    let config = config.map(Arc::new).map_err(|_| DtlsFailure::Unusable)?;
    Ok(Setup {
        config,
        #[cfg(feature = "raw-public-keys")]
        credentials,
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
    dtls: Dtls12Client,
    pub is_connected: bool,
    /// Whether there should be a new session, as this one has protected as many records as its key
    /// is good for (RFC 9325, section 4.4). The library says so once.
    pub is_worn: bool,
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
    ///
    /// The server is asked to go on with the `last` session (RFC 5246, section 7.3), if that is with
    /// the same key and name and not older than a day.
    pub fn new(
        setup: Setup,
        fill: impl FnOnce(&mut [u8]),
        last: Option<&dtls::Session>,
        now: Duration,
    ) -> Result<Box<Self>, DtlsFailure> {
        let mut seed = [0; 32];
        fill(&mut seed);
        let start = instant(now);
        #[cfg(feature = "raw-public-keys")]
        let mut dtls = match setup.credentials {
            Some(credentials) => {
                Dtls12Client::with_credentials(setup.config, credentials, seed, start)
                    .map_err(|_| DtlsFailure::Unusable)?
            }
            None => Dtls12Client::with_random_seed(setup.config, seed, start),
        };
        #[cfg(not(feature = "raw-public-keys"))]
        let mut dtls = Dtls12Client::with_random_seed(setup.config, seed, start);
        if let Some(last) = last {
            // Otherwise it is a full handshake.
            dtls.resume(last);
        }
        Ok(Box::new(Self {
            dtls,
            is_connected: false,
            is_worn: false,
            alert: None,
            reason: None,
            outlasts_alerts: setup.outlasts_alerts,
            timeout: now,
        }))
    }

    /// What the next one can go on with, once connected.
    pub fn kept(&self) -> Option<dtls::Session> {
        self.dtls.session()
    }

    /// Takes a datagram from the server, which is at the start of the buffer and has this length.
    /// The rest of the work is done in the buffer.
    ///
    /// `now` is asked again after a datagram of the handshake: with raw public keys it may take a second or
    /// more to work on that, and the wait for an answer begins when the next flight is sent (RFC 6347,
    /// section 4.2.4.1).
    pub fn receive(
        &mut self,
        length: usize,
        buffer: &mut [u8],
        now: impl Fn() -> Duration,
        said: impl FnMut(Said<'_>),
    ) -> Result<(), DtlsFailure> {
        if let Err(failure) = self.advance(now()) {
            return self.fail(failure, buffer, said);
        }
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
        let result = match result {
            Ok(()) if !self.is_connected => self.advance(now()),
            result => result.map_err(DtlsFailure::from),
        };
        match result {
            Ok(()) => self.poll(buffer, said),
            Err(failure) => self.fail(failure, buffer, said),
        }
    }

    /// Encrypts what is to be sent to the server, once connected. What is too long for a record is not
    /// sent, so nothing is said then, and the session goes on.
    pub fn send(
        &mut self,
        data: &[u8],
        buffer: &mut [u8],
        now: Duration,
        said: impl FnMut(Said<'_>),
    ) -> Result<(), DtlsFailure> {
        if let Err(failure) = self.advance(now) {
            return self.fail(failure, buffer, said);
        }
        match self.dtls.send_application_data(data) {
            Err(Error::RecordTooLarge) => Ok(()),
            Err(error) => self.fail(error.into(), buffer, said),
            Ok(_) => self.poll(buffer, said),
        }
    }

    pub fn handle_timeout(
        &mut self,
        buffer: &mut [u8],
        now: Duration,
        said: impl FnMut(Said<'_>),
    ) -> Result<(), DtlsFailure> {
        match self.advance(now) {
            Ok(()) => self.poll(buffer, said),
            Err(failure) => self.fail(failure, buffer, said),
        }
    }

    /// Ends the session with this, and tells the server why, if there is an alert for that (RFC 5246,
    /// section 7.2.2).
    fn fail(
        &mut self,
        failure: DtlsFailure,
        buffer: &mut [u8],
        mut said: impl FnMut(Said<'_>),
    ) -> Result<(), DtlsFailure> {
        let _ = self.poll(buffer, |output| {
            if matches!(output, Said::Send(_)) {
                said(output);
            }
        });
        Err(failure)
    }

    /// Does what is due. When the time for the handshake is over, a fatal alert that came says why.
    fn advance(&mut self, now: Duration) -> Result<(), DtlsFailure> {
        let result = self.dtls.handle_timeout(instant(now));
        result.map_err(|error| match (error.into(), self.reason) {
            (DtlsFailure::TimedOut, Some(alert)) => DtlsFailure::Alert(alert),
            (failure, _) => failure,
        })
    }

    /// Gives what tells the server that this is the end, also of a handshake (RFC 5246, section 7.2.1).
    pub fn close(mut self: Box<Self>, buffer: &mut [u8], said: impl FnMut(Said<'_>)) {
        if self.dtls.close().is_ok() {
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
                Output::NewHandshakeDue => self.is_worn = true,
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

#[cfg(test)]
mod tests {
    use core::cell::Cell;

    use dtls::{
        ConfigBuilder, Dtls, SessionStore, SessionTicketKey, crypto::rust_crypto::default_provider,
    };

    use lwm2m_core::dtls::HandshakeParams;

    use super::*;
    use crate::PreSharedKey;

    /// Gives the datagrams that the server sends, and the data that it has got.
    fn poll(server: &mut Dtls) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
        let (mut sent, mut received) = (Vec::new(), Vec::new());
        let mut buffer = vec![0; 20_000];
        loop {
            match server.poll_output(&mut buffer) {
                Output::Packet(datagram) => sent.push(datagram.to_vec()),
                Output::ApplicationData(data) => received.push(data.to_vec()),
                Output::Timeout(_) => return (sent, received),
                _ => {}
            }
        }
    }

    /// Keeps it if it is a datagram to send.
    fn note(sent: &mut Vec<Vec<u8>>, said: Said<'_>) {
        if let Said::Send(datagram) = said {
            sent.push(datagram.to_vec());
        }
    }

    /// With a store a server says the ID of each session, which the device needs to go on with one.
    struct Forgetful;

    impl SessionStore for Forgetful {
        fn insert(&self, _: dtls::Session) {}

        fn get(&self, _: &[u8]) -> Option<dtls::Session> {
            None
        }

        fn remove(&self, _: &[u8]) {}
    }

    /// A device and its server, once connected.
    fn connected(now: Duration) -> (Box<Session>, Dtls) {
        let with_store = |config: ConfigBuilder| config.session_store(Arc::new(Forgetful));
        connected_to(with_store, None, now)
    }

    /// RFC 7925, appendix C.
    #[test]
    fn a_handshake_goes_in_datagrams_of_the_size_that_is_set() {
        let now = Duration::from_secs(1);
        for (size, expected) in [(1150, 1000..=1150), (508, 400..=508)] {
            let handshake = HandshakeParams::DEFAULT.with_max_datagram(size);
            let key = PreSharedKey::new([b'a'; 1024], [7; 16]).unwrap();
            let key = key.with_handshake(handshake);
            let (_, _, longest) = connected_as(key, |config| config, None, now, Duration::ZERO);
            assert!(expected.contains(&longest), "{longest}");
        }
    }

    /// RFC 6347, section 4.2.4.1. Otherwise a device that computes for longer than it waits sends each
    /// flight twice.
    #[test]
    fn the_wait_for_an_answer_begins_once_the_computing_is_done() {
        let key = PreSharedKey::new("device", [7; 16]).unwrap();
        let computing = Duration::from_secs(3);
        connected_as(key, |config| config, None, computing, computing);
    }

    /// It takes seconds on a microcontroller.
    #[cfg(feature = "raw-public-keys")]
    #[test]
    fn the_cryptography_of_raw_public_keys_is_tried_out_once_for_all_servers() {
        use p256::pkcs8::{EncodePrivateKey, EncodePublicKey};

        use super::crypto::raw::tests::MADE;
        use crate::{RawKeyPair, RawPublicKey, RawPublicKeys};

        let keys = |number| {
            let key = p256::SecretKey::from_slice(&[number; 32]).unwrap();
            let public = key.public_key().to_public_key_der().unwrap();
            let public = RawPublicKey::new(public.into_vec()).unwrap();
            let private = key.to_pkcs8_der().unwrap().as_bytes().to_vec();
            RawPublicKeys::new(RawKeyPair::new(public.clone(), private).unwrap(), public)
        };
        configure(keys(1).into(), ProtocolVersion::V1_1).unwrap();
        // Another test may have been the first.
        let made = MADE.get();
        assert!(made <= 1);
        for number in 1..5 {
            configure(keys(number).into(), ProtocolVersion::V1_1).unwrap();
        }
        assert_eq!(MADE.get(), made);
    }

    /// The same with a server that has this too. The device asks it to go on with the last session.
    fn connected_to(
        with: impl FnOnce(ConfigBuilder) -> ConfigBuilder,
        last: Option<&dtls::Session>,
        now: Duration,
    ) -> (Box<Session>, Dtls) {
        let key = PreSharedKey::new("device", [7; 16]).unwrap();
        let (device, server, _) = connected_as(key, with, last, now, Duration::ZERO);
        (device, server)
    }

    /// The same with this key, and with a device that computes for this long when it gets a datagram. It also
    /// gives how long the longest datagram of the device was.
    fn connected_as(
        key: PreSharedKey,
        with: impl FnOnce(ConfigBuilder) -> ConfigBuilder,
        last: Option<&dtls::Session>,
        mut now: Duration,
        computing: Duration,
    ) -> (Box<Session>, Dtls, usize) {
        let setup = configure(key.into(), ProtocolVersion::V1_1).unwrap();
        let seed = 1 + u8::from(last.is_some());
        let mut device = Session::new(setup, |it| it.fill(seed), last, now).unwrap();
        let config = Config::builder()
            .with_crypto_provider(default_provider())
            .dtls12_cipher_suites(&[Dtls12CipherSuite::PSK_AES128_CCM_8])
            .with_psk_server(None, Arc::new(Key(vec![7; 16])));
        let mut server = Dtls::new_12_psk(Arc::new(with(config).build().unwrap()), instant(now));
        server.handle_timeout(instant(now)).unwrap();

        let mut buffer = vec![0; 20_000];
        let mut sent = Vec::new();
        let result = device.handle_timeout(&mut buffer, now, |said| note(&mut sent, said));
        result.unwrap();
        let mut longest = 0;
        while !device.is_connected {
            assert!(!sent.is_empty(), "the handshake has stopped");
            for datagram in core::mem::take(&mut sent) {
                longest = longest.max(datagram.len());
                server.handle_packet(&datagram).unwrap();
            }
            for datagram in poll(&mut server).0 {
                buffer[..datagram.len()].copy_from_slice(&datagram);
                let said = |said: Said<'_>| note(&mut sent, said);
                let clock = Cell::new(now);
                // The first time that it asks is before the computing.
                let ask = || clock.replace(now + computing);
                (device.receive(datagram.len(), &mut buffer, ask, said)).unwrap();
                now += computing;
                let least = HandshakeParams::DEFAULT.first_wait() * 7 / 10;
                assert!(device.is_connected || device.timeout >= now + least);
            }
        }
        // When a session goes on, the last message is that of the device.
        for datagram in sent {
            server.handle_packet(&datagram).unwrap();
        }
        poll(&mut server);
        (device, server, longest)
    }

    /// RFC 5246, section 7.2.1.
    #[test]
    fn a_server_is_told_that_the_device_gives_up_a_handshake() {
        let now = Duration::from_secs(1);
        let key = PreSharedKey::new("device", [7; 16]).unwrap();
        let setup = configure(key.into(), ProtocolVersion::V1_1).unwrap();
        let mut device = Session::new(setup, |it| it.fill(1), None, now).unwrap();
        let mut buffer = vec![0; 2_000];
        device.handle_timeout(&mut buffer, now, |_| {}).unwrap();
        let mut sent = Vec::new();
        device.close(&mut buffer, |said| note(&mut sent, said));
        assert_eq!(sent.len(), 1);
        // A warning with close_notify, in the clear.
        assert_eq!((sent[0][0], &sent[0][13..]), (21, &[1, 0][..]));
    }

    /// RFC 7925, section 7, and RFC 5077: for a server that has no room to keep a session.
    #[test]
    fn a_session_goes_on_with_a_ticket_when_the_server_keeps_nothing() {
        let now = Duration::from_secs(1);
        let key = SessionTicketKey::new(&default_provider(), instant(now)).unwrap();
        let with_tickets =
            |config: ConfigBuilder| config.session_ticket_keys(core::slice::from_ref(&key));
        let (device, server) = connected_to(with_tickets, None, now);
        assert!(!server.is_resumed());
        let last = device.kept().unwrap();
        let (_, server) = connected_to(with_tickets, Some(&last), now);
        assert!(server.is_resumed());
    }

    /// RFC 7925, appendix B.
    #[test]
    fn the_nonce_in_a_record_is_its_epoch_and_its_number() {
        let now = Duration::from_secs(1);
        let (mut device, _server) = connected(now);
        let mut buffer = vec![0; 2_000];
        let mut sent = Vec::new();
        for _ in 0..3 {
            let said = |said: Said<'_>| note(&mut sent, said);
            device.send(b"up", &mut buffer, now, said).unwrap();
        }
        assert_eq!(sent.len(), 3);
        for datagram in sent {
            assert_eq!(datagram[3..5], [0, 1]);
            assert_eq!(datagram[13..21], datagram[3..11]);
        }
    }

    /// RFC 5246, appendix F.1.4. So the session asks to be called then, and has nothing more to go on with.
    #[test]
    fn a_session_that_goes_on_for_a_day_forgets_its_secret() {
        const DAY: Duration = Duration::from_secs(24 * 60 * 60);
        let start = Duration::from_secs(1);
        let (mut device, _server) = connected(start);
        let mut buffer = vec![0; 2_000];
        let mut pass = |device: &mut Session, until: Duration| {
            while device.timeout <= until {
                let now = device.timeout;
                (device.handle_timeout(&mut buffer, now, |_| {})).unwrap();
                assert!(device.timeout > now);
            }
        };
        pass(&mut device, start + DAY - Duration::from_millis(1));
        assert!(device.kept().is_some());
        assert!(device.timeout <= start + DAY);
        pass(&mut device, start + DAY);
        assert!(device.kept().is_none());
    }

    #[test]
    fn what_is_too_long_for_a_record_is_not_sent_and_the_session_goes_on() {
        let now = Duration::from_secs(1);
        let (mut device, mut server) = connected(now);
        let mut buffer = vec![0; 20_000];

        // The most is 2^14 bytes (RFC 5246, section 6.2.1).
        for (length, is_sent) in [(1 << 14, true), ((1 << 14) + 1, false), (5, true)] {
            let data = vec![3; length];
            let mut datagrams = Vec::new();
            let said = |said: Said<'_>| note(&mut datagrams, said);
            let result = device.send(&data, &mut buffer, now, said);
            assert_eq!(result, Ok(()));
            assert_eq!(datagrams.len(), usize::from(is_sent), "{length}");
            for datagram in datagrams {
                server.handle_packet(&datagram).unwrap();
                assert_eq!(poll(&mut server).1, core::slice::from_ref(&data));
            }
        }
    }
}
