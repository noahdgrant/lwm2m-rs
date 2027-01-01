//! Where a server can get the certificate of a client.

use dtls::{
    ClientCertificateUrl, Config, ConfigError, Error, crypto::rust_crypto::default_provider,
};

use super::DtlsError;

/// Where a server can get the certificate of a client, which then need not send it (RFC 6066, section 5,
/// and RFC 7925, section 4.4.5): see
/// [`DtlsConnector::with_certificate_url`](crate::DtlsConnector::with_certificate_url).
///
/// Each URL is an absolute one of HTTP or HTTPS, with up to 255 characters of ASCII and no user. The
/// hash beside it is the SHA-1 hash of what is there, as the extension has no other. Nothing checks here
/// that it is that of the certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertificateUrl(pub(super) ClientCertificateUrl);

impl CertificateUrl {
    /// A URL for each certificate in DER: first that of the client, and then those of the authorities in
    /// their order, as in [`CertificateKeyPair`](crate::CertificateKeyPair). There are 1 to 32.
    ///
    /// It is [`DtlsError::CertificateUrl`] when a server could not use one.
    pub fn for_each(certificates: &[(&str, [u8; 20])]) -> Result<Self, DtlsError> {
        Self::checked(ClientCertificateUrl::certificates(certificates))
    }

    /// One URL for all of them, as a PkiPath in DER (RFC 6066, section 10.1). In that the certificate of
    /// the client is the last one. The hash is that of all of it.
    ///
    /// It is [`DtlsError::CertificateUrl`] when a server could not use it.
    pub fn for_all(url: &str, sha1: [u8; 20]) -> Result<Self, DtlsError> {
        Self::checked(ClientCertificateUrl::pki_path(url, sha1))
    }

    fn checked(url: ClientCertificateUrl) -> Result<Self, DtlsError> {
        let config = Config::builder().with_crypto_provider(default_provider());
        match config.client_certificate_url(url.clone()).build() {
            Err(Error::ConfigError(ConfigError::InvalidClientCertificateUrl)) => {
                Err(DtlsError::CertificateUrl)
            }
            _ => Ok(Self(url)),
        }
    }
}
