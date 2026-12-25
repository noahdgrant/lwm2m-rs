//! DTLS 1.2 with pre-shared keys: what coaps is on UDP.

mod client;
mod cookie;
mod record;
mod server;
mod session;
mod sessions;

use std::fmt;

use lwm2m_core::{bootstrap::BootstrapRequest, registration::Register};
use lwm2m_server::{Access, Refusal, Registration, bootstrap};

pub use client::{DtlsConnection, DtlsConnector};
pub use server::{DtlsConfig, DtlsPeer, DtlsServer};

use crate::InvalidServer;

/// The longest key that is taken, in bytes. The specification asks for 64 (LwM2M Transport 1.1,
/// section 5.2.8.1).
const MAX_KEY: usize = 256;

/// The longest identity a client can have, in bytes. The specification asks for 128 (LwM2M
/// Transport 1.1, section 5.2.8.1).
const MAX_IDENTITY: usize = 1024;

/// A key that a client and its server both have.
///
/// Its `Debug` output does not have the key.
#[derive(Clone)]
pub struct PreSharedKey(Vec<u8>);

impl PreSharedKey {
    /// A key of 1 to 256 bytes. It should have 16 or more, be random, and be of one client only
    /// (LwM2M Transport 1.1, sections 5.2.1 and 5.2.8.1): whoever records a handshake can try out
    /// keys on it, so a password is not safe.
    pub fn new(key: impl Into<Vec<u8>>) -> Result<Self, DtlsError> {
        let key = key.into();
        if key.is_empty() || key.len() > MAX_KEY {
            return Err(DtlsError::Key);
        }
        Ok(Self(key))
    }
}

impl fmt::Debug for PreSharedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PreSharedKey(..)")
    }
}

/// Something DTLS cannot be set up with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DtlsError {
    /// The text is not a server's host and port.
    Server(InvalidServer),
    /// The identity is empty, or longer than 1024 bytes.
    Identity,
    /// The key is empty, or longer than 256 bytes.
    Key,
}

impl fmt::Display for DtlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Server(error) => error.fmt(f),
            Self::Identity => write!(f, "an identity has 1 to {MAX_IDENTITY} bytes"),
            Self::Key => write!(f, "a key has 1 to {MAX_KEY} bytes"),
        }
    }
}

impl std::error::Error for DtlsError {}

impl From<InvalidServer> for DtlsError {
    fn from(error: InvalidServer) -> Self {
        Self::Server(error)
    }
}

/// Lets a client register and be bootstrapped under the name that is its identity, and no other. A
/// client that sends no name gets that one.
///
/// It is what [`Server::new`](crate::Server::new) and
/// [`BootstrapServer::new`](crate::BootstrapServer::new) use for a [`DtlsServer`]. The
/// specification also allows a table that says which name an identity has (LwM2M Transport 1.1,
/// section 5.2.6): for that, implement [`Access`] or [`bootstrap::Access`] with
/// [`DtlsPeer::identity`].
#[derive(Clone, Copy, Debug, Default)]
pub struct EndpointIsIdentity;

/// The name of a client that sent this one, if it is its identity.
fn name_of(from: &DtlsPeer, sent: Option<&str>) -> Result<String, Refusal> {
    let identity = str::from_utf8(from.identity()).map_err(|_| Refusal::UnknownEndpoint)?;
    match sent {
        Some(name) if name != identity => Err(Refusal::UnknownEndpoint),
        _ => Ok(identity.to_owned()),
    }
}

impl bootstrap::Access<DtlsPeer> for EndpointIsIdentity {
    fn endpoint(&mut self, from: &DtlsPeer, request: &BootstrapRequest) -> Result<String, Refusal> {
        name_of(from, request.endpoint.as_deref())
    }
}

impl Access<DtlsPeer> for EndpointIsIdentity {
    fn register(&mut self, from: &DtlsPeer, parameters: &Register) -> Result<String, Refusal> {
        name_of(from, parameters.endpoint.as_deref())
    }

    fn owns(&mut self, from: &DtlsPeer, registration: &Registration<DtlsPeer>) -> bool {
        from.identity() == registration.address.identity()
    }
}

#[cfg(test)]
mod tests;
