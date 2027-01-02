//! DTLS 1.2 with pre-shared or raw public keys: what coaps is on UDP.

mod crypto;
#[cfg(feature = "raw-public-keys")]
mod raw;
mod session;

use alloc::{string::String, vec::Vec};
use core::fmt;

use dtls::{Error, SecurityError};
use lwm2m_core::dtls::{HandshakeParams, MaxFragmentLength, name_to_ask_for};

#[cfg(feature = "raw-public-keys")]
pub use raw::{InvalidRawPublicKey, RawKeyPair, RawPublicKey, RawPublicKeys};
pub(crate) use session::{Said, Session, Setup, configure};

/// The longest key that is taken, in bytes. The specification asks for 64 (LwM2M Transport 1.1,
/// section 5.2.8.1).
const MAX_KEY: usize = 256;

/// The longest identity, in bytes. The specification asks for 128 (LwM2M Transport 1.1, section
/// 5.2.8.1).
const MAX_IDENTITY: usize = 1024;

/// The keys for a server over DTLS, which [`Remote::secure`](crate::Remote::secure) takes.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum DtlsKeys {
    /// The device and the server have the same key.
    PreSharedKey(PreSharedKey),
    /// Each has a key pair, and knows the public key of the other.
    #[cfg(feature = "raw-public-keys")]
    RawPublicKeys(RawPublicKeys),
}

impl From<PreSharedKey> for DtlsKeys {
    fn from(key: PreSharedKey) -> Self {
        Self::PreSharedKey(key)
    }
}

/// What a session has whatever the keys are.
#[derive(Clone)]
struct Options {
    server_name: Option<String>,
    outlasts_alerts: bool,
    worn_after: Option<u64>,
    max_fragment_length: Option<MaxFragmentLength>,
    handshake: HandshakeParams,
}

impl Options {
    const DEFAULT: Self = Self {
        server_name: None,
        outlasts_alerts: false,
        worn_after: None,
        max_fragment_length: None,
        handshake: HandshakeParams::DEFAULT,
    };
}

/// A key that the device and one server both have, the identity that tells the server which key it is,
/// and the name of that server if it has to be told.
///
/// Its `Debug` output does not have the key. The key is not wiped from memory after use.
#[derive(Clone)]
pub struct PreSharedKey {
    identity: Vec<u8>,
    key: Vec<u8>,
    options: Options,
}

impl PreSharedKey {
    /// An identity of 1 to 1024 bytes, of which servers have to support 128, and a key of 1 to 256.
    ///
    /// The identity is sent without encryption. Most servers take text, and many want the name that
    /// the device registers with.
    ///
    /// The key should have 16 bytes or more, be random, and be of one device only (LwM2M Transport
    /// 1.1, sections 5.2.1 and 5.2.8.1): whoever records a handshake can try out keys on it, so a
    /// password is not safe.
    pub fn new(
        identity: impl Into<Vec<u8>>,
        key: impl Into<Vec<u8>>,
    ) -> Result<Self, InvalidPreSharedKey> {
        let (identity, key) = (identity.into(), key.into());
        if identity.is_empty() || identity.len() > MAX_IDENTITY {
            return Err(InvalidPreSharedKey::Identity);
        }
        if key.is_empty() || key.len() > MAX_KEY {
            return Err(InvalidPreSharedKey::Key);
        }
        Ok(Self {
            identity,
            key,
            options: Options::DEFAULT,
        })
    }

    /// Has each session be replaced after this many records, and not after the 2^23 that the cipher
    /// suite allows. It is for tests.
    #[doc(hidden)]
    pub fn worn_after(mut self, records: u64) -> Self {
        self.options.worn_after = Some(records);
        self
    }

    /// Asks the server for this name at the start of the handshake (Server Name Indication, RFC 6066,
    /// section 3), so that a host with several servers knows which one is meant, and whose keys count.
    ///
    /// It is a DNS name, and anything else is [`InvalidPreSharedKey::ServerName`]. Only an IP address is
    /// taken too: the server is then not asked for any name, as the extension does not allow an address.
    ///
    /// **Anyone on the way can read the name**, and so learns which server the device connects to.
    /// Without this none is sent, though RFC 7252, section 9.1.3, says that devices should support it, so
    /// that a host with several servers knows which keys to use: LwM2M does not ask for the name with a
    /// pre-shared key (LwM2M Transport 1.1, section 5.2.8.1), so whoever needs it says so here.
    ///
    /// It makes the first two datagrams of a handshake longer, by 9 bytes and its length, which is at
    /// most 253: they still fit in the default [`Buffers`](crate::Buffers).
    pub fn with_server_name(mut self, name: &str) -> Result<Self, InvalidPreSharedKey> {
        let name = name_to_ask_for(name).map_err(|_| InvalidPreSharedKey::ServerName)?;
        self.options.server_name = name.map(String::from);
        Ok(self)
    }

    /// Asks the server for records that carry no more than this (max_fragment_length, RFC 6066, section 4),
    /// so that [`Buffers`](crate::Buffers) can be smaller (RFC 7925, section 15). They need 29 bytes more
    /// than a record carries. A server that does not have the extension goes on with larger ones, and what
    /// is too long for the buffers is lost.
    ///
    /// The messages of the client have to fit too: **give [`MaxFragmentLength::bytes`] to
    /// [`limit_messages`](lwm2m_core::blockwise::Params::limit_messages) of its `transfers`**. A message that
    /// does not fit into a record is not sent.
    pub fn with_max_fragment_length(mut self, size: MaxFragmentLength) -> Self {
        self.options.max_fragment_length = Some(size);
        self
    }

    /// How long a handshake waits for an answer before it sends again, and how large its datagrams are (RFC
    /// 7925, section 11 and appendix C). It is over after 60 seconds all the same.
    pub fn with_handshake(mut self, handshake: HandshakeParams) -> Self {
        self.options.handshake = handshake;
        self
    }

    /// Has a handshake go on after an alert that ends it and is not encrypted, as all are until the
    /// handshake is almost done. It still has its 60 seconds, and when it was not completed by then
    /// the alert says why.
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
    pub fn outlast_alerts(mut self) -> Self {
        self.options.outlasts_alerts = true;
        self
    }
}

impl fmt::Debug for PreSharedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let identity = self.identity.escape_ascii();
        write!(f, "PreSharedKey {{ identity: \"{identity}\", ")?;
        if let Some(name) = &self.options.server_name {
            write!(f, "server_name: {name:?}, ")?;
        }
        f.write_str(".. }")
    }
}

/// What is wrong with a [`PreSharedKey`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum InvalidPreSharedKey {
    /// The identity is empty, or longer than 1024 bytes.
    Identity,
    /// The key is empty, or longer than 256 bytes.
    Key,
    /// The name of the server is neither a DNS name nor an IP address.
    ServerName,
}

impl fmt::Display for InvalidPreSharedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Identity => write!(f, "an identity has 1 to {MAX_IDENTITY} bytes"),
            Self::Key => write!(f, "a key has 1 to {MAX_KEY} bytes"),
            Self::ServerName => f.write_str("the name of the server is not a DNS name"),
        }
    }
}

impl core::error::Error for InvalidPreSharedKey {}

/// Why a DTLS session with a server could not be made, or has ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DtlsFailure {
    /// The handshake was not completed in 60 seconds. The server cannot be reached, or it does not
    /// know the identity or has another key for it: some servers do not answer then, as nobody
    /// should find out which identities there are.
    TimedOut,
    /// The server ended it with this alert (RFC 5246, section 7.2). A server may say 115 when it
    /// does not know the identity. 51 is for an identity that it does not know and for a wrong key
    /// alike (RFC 4279, section 2, and RFC 7925, section 6), and is what our own server says.
    ///
    /// During the handshake an alert is not protected, so anyone can forge it. It ends a handshake
    /// of a client of LwM2M 1.1 all the same, if the table in LwM2M Transport 1.1, section 5.2.9,
    /// says so. For other alerts, for a client of LwM2M 1.0 and with
    /// [`PreSharedKey::outlast_alerts`] the handshake goes on for its 60 seconds, and this says
    /// that it was not completed in that time and which fatal alert came last.
    Alert(u8),
    /// The server closed the session, or the handshake, such as when it stops.
    Closed,
    /// The server did something that is not allowed, or that the client does not support, such as to
    /// choose another cipher suite.
    Refused,
    /// The server has shown another raw public key than the one it has to have, and was told so (LwM2M
    /// Transport 1.1, section 5.2.8.2).
    #[cfg(feature = "raw-public-keys")]
    OtherPublicKey,
    /// The key, or the name of the server that goes with it, cannot be used, so nothing was sent.
    /// What makes the keys refuses what is known to be of no use, so this is not expected.
    Unusable,
}

impl DtlsFailure {
    /// The alert that the server has sent with it. Closing is one too (RFC 5246, section 7.2.1).
    pub(crate) fn alert(self) -> Option<u8> {
        match self {
            Self::Alert(alert) => Some(alert),
            Self::Closed => Some(0),
            Self::TimedOut | Self::Refused | Self::Unusable => None,
            #[cfg(feature = "raw-public-keys")]
            Self::OtherPublicKey => None,
        }
    }
}

impl fmt::Display for DtlsFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TimedOut => f.write_str("the DTLS handshake was not completed in time"),
            Self::Alert(alert) => write!(
                f,
                "there is no DTLS session, and the server sent alert {alert}"
            ),
            Self::Closed => f.write_str("the server closed the DTLS session"),
            Self::Refused => f.write_str("the server does not do DTLS as the client needs it"),
            #[cfg(feature = "raw-public-keys")]
            Self::OtherPublicKey => f.write_str("the server has another public key"),
            Self::Unusable => f.write_str("the key or the name of the server cannot be used"),
        }
    }
}

impl core::error::Error for DtlsFailure {}

impl From<Error> for DtlsFailure {
    fn from(error: Error) -> Self {
        match error {
            Error::Timeout(_) => Self::TimedOut,
            Error::SecurityError(SecurityError::FatalAlert { description }) => {
                Self::Alert(description)
            }
            Error::ConnectionClosed => Self::Closed,
            #[cfg(feature = "raw-public-keys")]
            Error::CertificateError(dtls::CertificateError::PeerRejected(_)) => {
                Self::OtherPublicKey
            }
            _ => Self::Refused,
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::{format, vec};
    use core::time::Duration;

    use lwm2m_client::objects::{Credentials, SecurityAccount};
    use lwm2m_core::registration::ProtocolVersion;

    use super::*;
    use crate::coaps_server;

    #[test]
    fn a_key_and_its_identity_have_limits() {
        let new = |identity, key| PreSharedKey::new(vec![1; identity], vec![2; key]).map(|_| ());
        assert_eq!(new(1, 1), Ok(()));
        assert_eq!(new(MAX_IDENTITY, MAX_KEY), Ok(()));
        for length in [0, MAX_IDENTITY + 1] {
            assert_eq!(new(length, 16), Err(InvalidPreSharedKey::Identity));
        }
        for length in [0, MAX_KEY + 1] {
            assert_eq!(new(1, length), Err(InvalidPreSharedKey::Key));
        }
    }

    #[test]
    fn a_key_is_not_in_the_debug_output() {
        let key = PreSharedKey::new("dev", "SECRET").unwrap();
        assert_eq!(
            format!("{key:?}"),
            r#"PreSharedKey { identity: "dev", .. }"#
        );
        let key = key.with_server_name("example.com.").unwrap();
        assert_eq!(
            format!("{key:?}"),
            r#"PreSharedKey { identity: "dev", server_name: "example.com", .. }"#
        );
    }

    /// The pauses before a message is sent again are random, so there are many handshakes.
    #[test]
    fn a_handshake_that_is_not_answered_ends_after_its_time_and_not_before() {
        for number in 0..100 {
            let key = PreSharedKey::new("dev", "SECRET").unwrap();
            let config = configure(key.into(), ProtocolVersion::V1_1).unwrap();
            let start = Duration::from_secs(5);
            let mut session = Session::new(config, |seed| seed.fill(number), None, start).unwrap();
            let mut now = start;
            let failure = loop {
                if let Err(failure) = session.handle_timeout(&mut [0; 1280], now, |_| ()) {
                    break failure;
                }
                assert!(session.timeout > now, "a time that has passed");
                now = session.timeout;
            };
            assert_eq!(failure, DtlsFailure::TimedOut);
            assert_eq!(now, start + Duration::from_secs(60));
        }
    }

    /// RFC 7925, section 11.
    #[test]
    fn a_client_waits_as_long_as_it_is_told_before_it_sends_again() {
        let start = Duration::from_secs(5);
        for (first, least) in [(1_000, 4), (9_000, 2), (100, 7)] {
            let handshake = HandshakeParams::DEFAULT.with_first_wait(Duration::from_millis(first));
            let key = PreSharedKey::new("dev", "SECRET").unwrap();
            let config =
                configure(key.with_handshake(handshake).into(), ProtocolVersion::V1_1).unwrap();
            let mut session = Session::new(config, |seed| seed.fill(7), None, start).unwrap();
            let (mut now, mut waits) = (start, Vec::new());
            let mut before = start;
            loop {
                let mut has_sent = false;
                let said = |said: Said<'_>| has_sent |= matches!(said, Said::Send(_));
                if session.handle_timeout(&mut [0; 1280], now, said).is_err() {
                    break;
                }
                if has_sent && now > start {
                    waits.push(u64::try_from((now - before).as_millis()).unwrap());
                    before = now;
                }
                now = session.timeout;
            }
            assert_eq!(now, start + Duration::from_secs(60));
            assert!(waits.len() >= least, "{waits:?}");
            // Each is twice the one before, and up to a quarter shorter or longer.
            for (number, wait) in waits.iter().enumerate() {
                let expected = first << number;
                let is_near = (expected * 74 / 100..=expected * 126 / 100).contains(wait);
                assert!(is_near, "{waits:?}");
            }
        }
    }

    /// What a session sends first whose source gives this.
    fn first_datagram(source: [u8; 32]) -> Vec<u8> {
        let key = PreSharedKey::new("dev", "SECRET").unwrap();
        let config = configure(key.into(), ProtocolVersion::V1_1).unwrap();
        let mut session = Session::new(
            config,
            |seed| seed.copy_from_slice(&source),
            None,
            Duration::ZERO,
        )
        .unwrap();
        let mut sent = Vec::new();
        let said = |said: Said<'_>| {
            if let Said::Send(datagram) = said {
                sent.extend_from_slice(datagram);
            }
        };
        (session.handle_timeout(&mut [0; 1280], Duration::ZERO, said)).unwrap();
        sent
    }

    #[test]
    fn the_random_numbers_of_a_session_come_from_the_source_of_its_client_alone() {
        let first = first_datagram([1; 32]);
        assert_eq!(first_datagram([1; 32]), first);
        // Each byte of it counts.
        for at in 0..32 {
            let mut other = [1; 32];
            other[at] = 2;
            assert_ne!(first_datagram(other), first, "{at}");
        }
    }

    /// The name in the first datagram that is sent with this key.
    fn asked(key: PreSharedKey) -> Result<Option<String>, DtlsFailure> {
        let config = configure(key.into(), ProtocolVersion::V1_1)?;
        let mut session = Session::new(config, |seed| seed.fill(7), None, Duration::ZERO).unwrap();
        let mut sent = Vec::new();
        let said = |said: Said<'_>| {
            if let Said::Send(datagram) = said {
                sent.push(datagram.to_vec());
            }
        };
        session.handle_timeout(&mut [0; 1280], Duration::ZERO, said)?;
        assert_eq!(sent.len(), 1);
        // The record, the message, the version and the random come before what has a length.
        let mut rest = &sent[0][13 + 12 + 2 + 32..];
        let mut take = |length_size: usize| {
            let (length, after) = rest.split_at(length_size);
            let length = length
                .iter()
                .fold(0, |all, byte| all << 8 | usize::from(*byte));
            let (data, after) = after.split_at(length);
            rest = after;
            data
        };
        // The session, the cookie, the cipher suites and the compression.
        for length_size in [1, 1, 2, 1] {
            take(length_size);
        }
        let mut extensions = take(2);
        while let [a, b, c, d, after @ ..] = extensions {
            let (data, after) = after.split_at(u16::from_be_bytes([*c, *d]).into());
            if [*a, *b] == [0, 0] {
                // The length of the list, the type of the name, and its length.
                return Ok(Some(String::from_utf8(data[5..].to_vec()).unwrap()));
            }
            extensions = after;
        }
        Ok(None)
    }

    #[test]
    fn whatever_an_account_has_as_a_name_a_handshake_begins_or_the_account_is_refused() {
        let label = "a".repeat(63);
        let longest = format!("{label}.{label}.{label}.{}", &label[2..]);
        let names = [
            "example.com",
            "example.com.",
            "192.0.2.1",
            "192.0.2.1.",
            "[192.0.2.1]",
            "192.0.2.256",
            "192.0.2",
            "1",
            "0x7f.1",
            "0x7f000001",
            "2001:db8::1",
            "2001:db8::1.",
            "[2001:db8::1]",
            "[2001:db8::1].",
            "::ffff:192.0.2.1",
            "fe80::1%eth0",
            "",
            ".",
            "..",
            "a..b",
            "a..",
            ".a",
            "b\u{fc}cher.example",
            "a\0",
            &label,
            &format!("{label}a"),
            &longest,
            &format!("{longest}."),
            &format!("{longest}a"),
        ];
        for name in names {
            let credentials = Credentials::PreSharedKey {
                identity: b"dev".to_vec(),
                key: vec![2; 16],
            };
            let mut account = SecurityAccount::server(1, "coaps://192.0.2.9", credentials);
            account.handshake.server_name = Some(name.into());
            let asked = coaps_server(&account).map(|(_, _, key)| asked(key));
            let expected = name_to_ask_for(name).ok();
            let expected = expected.map(|name| Ok(name.map(String::from)));
            assert_eq!(asked, expected, "{name:?}");
        }
    }

    #[test]
    fn a_name_that_only_the_library_refuses_is_a_failure_and_no_panic() {
        let mut key = PreSharedKey::new("dev", "SECRET").unwrap();
        key.options.server_name = Some("192.0.2.1".into());
        assert_eq!(asked(key), Err(DtlsFailure::Unusable));
    }
}
