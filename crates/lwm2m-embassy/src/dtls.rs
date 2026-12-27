//! DTLS 1.2 with pre-shared keys: what coaps is on UDP.

mod crypto;
mod random;
mod session;

use alloc::vec::Vec;
use core::fmt;

use dimpl::{Error, SecurityError};

pub(crate) use session::{Said, Session, configure};

/// The longest key that is taken, in bytes. The specification asks for 64 (LwM2M Transport 1.1,
/// section 5.2.8.1).
const MAX_KEY: usize = 256;

/// The longest identity, in bytes. The specification asks for 128 (LwM2M Transport 1.1, section
/// 5.2.8.1).
const MAX_IDENTITY: usize = 1024;

/// A key that the device and one server both have, and the identity that tells the server which key
/// it is.
///
/// Its `Debug` output does not have the key. The key is not wiped from memory after use.
#[derive(Clone)]
pub struct PreSharedKey {
    identity: Vec<u8>,
    key: Vec<u8>,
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
        Ok(Self { identity, key })
    }
}

impl fmt::Debug for PreSharedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let identity = self.identity.escape_ascii();
        write!(f, "PreSharedKey {{ identity: \"{identity}\", .. }}")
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
}

impl fmt::Display for InvalidPreSharedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Identity => write!(f, "an identity has 1 to {MAX_IDENTITY} bytes"),
            Self::Key => write!(f, "a key has 1 to {MAX_KEY} bytes"),
        }
    }
}

impl core::error::Error for InvalidPreSharedKey {}

/// Why a DTLS session with a server could not be made, or has ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DtlsFailure {
    /// The handshake was not completed in 60 seconds. The server cannot be reached, or it does not
    /// know the identity or has another key for it: many servers do not answer then, as nobody
    /// should find out which identities there are. When the server has sent a fatal alert meanwhile
    /// this is [`Alert`](Self::Alert).
    TimedOut,
    /// The server ended it with this alert (RFC 5246, section 7.2). A server may say 115 when it
    /// does not know the identity, and 51 when it does not want to say so (RFC 4279, section 2).
    ///
    /// During the handshake an alert is not protected, so anyone can forge it. It then does not end
    /// the handshake, which goes on for its 60 seconds, and this says that it was not completed in
    /// that time and which fatal alert came last.
    Alert(u8),
    /// The server closed the session, such as when it stops.
    Closed,
    /// The server did something that is not allowed, or that the client does not support, such as to
    /// choose another cipher suite.
    Refused,
}

impl DtlsFailure {
    /// The alert that the server has sent with it. Closing is one too (RFC 5246, section 7.2.1).
    pub(crate) fn alert(self) -> Option<u8> {
        match self {
            Self::Alert(alert) => Some(alert),
            Self::Closed => Some(0),
            Self::TimedOut | Self::Refused => None,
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
            _ => Self::Refused,
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::{format, vec};

    use super::*;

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
    }
}
