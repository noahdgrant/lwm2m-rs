//! DTLS 1.2 with pre-shared keys, raw public keys and certificates: what coaps is on UDP.

mod cached;
mod calls;
mod certificate;
mod client;
mod credentials;
mod listener;
mod names;
mod path;
mod raw;
mod revoked;
mod server;
mod session;
mod sessions;
mod store;
mod trust;
mod url;

use std::fmt;

use lwm2m_core::{bootstrap::BootstrapRequest, registration::Register};
use lwm2m_server::{Access, Refusal, Registration, bootstrap};
use zeroize::Zeroizing;

pub use calls::DtlsDevice;
pub use certificate::{Certificate, CertificateKeyPair};
pub use client::{DtlsConnection, DtlsConnector};
pub use credentials::{DtlsCredentials, DtlsIdentity};
pub use listener::DtlsListener;
pub use raw::{RawKeyPair, RawPublicKey};
pub use revoked::{RevokedCertificate, RevokedCertificates};
pub use server::{DtlsConfig, DtlsHandle, DtlsPeer, DtlsServer};
pub use store::{DtlsSession, DtlsSessionStore};
pub(crate) use trust::Stored;
pub use trust::{CertificateChecks, ServerCertificate};
pub use url::CertificateUrl;

use crate::InvalidServer;

/// The longest key that is taken, in bytes. The specification asks for 64 (LwM2M Transport 1.1,
/// section 5.2.8.1).
const MAX_KEY: usize = 256;

/// The longest identity a client can have, in bytes. The specification asks for 128 (LwM2M
/// Transport 1.1, section 5.2.8.1).
const MAX_IDENTITY: usize = 1024;

/// How many certificates of authorities a side can show after its own. The library takes no more.
const MAX_AUTHORITIES: usize = 31;

/// A key that a client and its server both have.
///
/// Its `Debug` output does not have the key, which is wiped from memory when this is dropped.
#[derive(Clone)]
pub struct PreSharedKey(Zeroizing<Vec<u8>>);

impl PreSharedKey {
    /// A key of 1 to 256 bytes. It should have 16 or more, be random, and be of one client only
    /// (LwM2M Transport 1.1, sections 5.2.1 and 5.2.8.1): whoever records a handshake can try out
    /// keys on it, so a password is not safe.
    pub fn new(key: impl Into<Vec<u8>>) -> Result<Self, DtlsError> {
        let key = Zeroizing::new(key.into());
        if key.is_empty() || key.len() > MAX_KEY {
            return Err(DtlsError::Key);
        }
        Ok(Self(key))
    }

    fn to_vec(&self) -> Vec<u8> {
        self.0.to_vec()
    }
}

impl fmt::Debug for PreSharedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PreSharedKey(..)")
    }
}

/// Something DTLS cannot be set up with.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DtlsError {
    /// The text is not a server's host and port.
    Server(InvalidServer),
    /// The identity is empty, or longer than 1024 bytes.
    Identity,
    /// The pre-shared key is empty, or longer than 256 bytes.
    Key,
    /// The public key is not a SubjectPublicKeyInfo in DER, or not of the curve P-256 or P-384.
    PublicKey,
    /// The certificate is not one of X.509, version 3, in DER, or its key is not of the curve P-256
    /// or P-384.
    Certificate,
    /// The private key is not a OneAsymmetricKey or an ECPrivateKey in DER, or not of one of these
    /// curves.
    PrivateKey,
    /// The private key is not that of the public key, or of the certificate.
    KeyPair,
    /// The public key to show, or that of the certificate, is a compressed point. DTLS 1.2 only has
    /// uncompressed ones (RFC 8422, sections 5.1.2 and 5.6).
    CompressedKey,
    /// The certificate to show does not allow its key to sign: it has a key usage without
    /// digitalSignature (RFC 5246, sections 7.4.2 and 7.4.6).
    KeyUsage,
    /// The certificate is not that of an authority: it may not sign others.
    Authority,
    /// The name of who signed a revoked certificate is not one in DER.
    Issuer,
    /// The certificate usage needs an authority that is trusted in any case, and there is none:
    /// see [`CertificateChecks`].
    NoAuthorities,
    /// There are more than 31 certificates of authorities to show: see
    /// [`CertificateKeyPair::with_authorities`].
    TooManyAuthorities,
    /// Of the certificates of authorities to show, one is not that of who has signed the one before it: see
    /// [`CertificateKeyPair::with_authorities`].
    AuthoritiesOrder,
    /// There is no URL for the certificate of the client, or one that is not an absolute URL of HTTP or
    /// HTTPS, or is too long: see [`CertificateUrl`].
    CertificateUrl,
    /// The hash of a certificate or a public key does not have the length of one.
    Hash,
    /// The name of the server is not a DNS name.
    ServerName,
    /// None of the cipher suites is there for these credentials.
    CipherSuites,
}

impl fmt::Display for DtlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Server(error) => error.fmt(f),
            Self::Identity => write!(f, "an identity has 1 to {MAX_IDENTITY} bytes"),
            Self::Key => write!(f, "a key has 1 to {MAX_KEY} bytes"),
            Self::PublicKey => f.write_str("not a public key of P-256 or P-384 in DER"),
            Self::Certificate => {
                f.write_str("not a certificate of X.509 in DER, with a key of P-256 or P-384")
            }
            Self::PrivateKey => f.write_str("not a private key of P-256 or P-384 in DER"),
            Self::KeyPair => f.write_str("the private key is not that of the public key"),
            Self::CompressedKey => f.write_str("the public key to show is a compressed point"),
            Self::KeyUsage => f.write_str("the certificate does not allow its key to sign"),
            Self::Authority => f.write_str("not a certificate of an authority"),
            Self::Issuer => f.write_str("not the name of an authority in DER"),
            Self::NoAuthorities => f.write_str("there is no authority that is trusted in any case"),
            Self::TooManyAuthorities => write!(
                f,
                "at most {MAX_AUTHORITIES} certificates of authorities can be shown"
            ),
            Self::AuthoritiesOrder => f.write_str(
                "each certificate to show has to be that of who has signed the one before it",
            ),
            Self::CertificateUrl => {
                f.write_str("not a URL of HTTP or HTTPS for a certificate, of up to 255 bytes")
            }
            Self::Hash => f.write_str("not as long as the hash of a certificate or public key"),
            Self::ServerName => f.write_str("the name of the server is not a DNS name"),
            Self::CipherSuites => f.write_str("none of the cipher suites is supported here"),
        }
    }
}

impl std::error::Error for DtlsError {}

impl From<InvalidServer> for DtlsError {
    fn from(error: InvalidServer) -> Self {
        Self::Server(error)
    }
}

/// Lets a client register and be bootstrapped under the [name](DtlsPeer::endpoint) that its
/// identity has, and no other. A client that sends no name gets that one.
///
/// For a pre-shared key the name is the identity. For a raw public key and a certificate it is what
/// the application says, which can be [the name in the certificate](Certificate::endpoint_name): see
/// [`DtlsCredentials`]. It is what it says in the handshake of the session:
/// once a key has another name, a client with a new session has to register under that, and can no
/// longer update or end its registration under the old one.
///
/// It is the same once a client has a renewed certificate, or another key: that is another identity.
/// Its next Update is refused (4.04), and it has to register again, as our clients do by themselves.
/// That replaces the registration before, and what waited there for a client in Queue Mode is not
/// sent any more.
///
/// It is what [`Server::new`](crate::Server::new) and
/// [`BootstrapServer::new`](crate::BootstrapServer::new) use for a [`DtlsServer`]. The
/// specification also allows a table that says which name an identity has (LwM2M Transport 1.1,
/// section 5.2.6): for that, implement [`Access`] or [`bootstrap::Access`] with
/// [`DtlsPeer::identity`].
#[derive(Clone, Copy, Debug, Default)]
pub struct EndpointIsIdentity;

/// The name of a client that sent this one, if it is that of its identity.
fn name_of(from: &DtlsPeer, sent: Option<&str>) -> Result<String, Refusal> {
    let name = from.endpoint().ok_or(Refusal::UnknownEndpoint)?;
    match sent {
        Some(sent) if sent != name => Err(Refusal::UnknownEndpoint),
        _ => Ok(name.to_owned()),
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
        // The name too: the application may have given the identity another one since.
        from.identity() == registration.address.identity()
            && from.endpoint() == Some(&registration.endpoint)
    }
}

#[cfg(test)]
mod tests;
