//! Certificates of X.509 (RFC 5280).

use std::fmt;

use x509_cert::{
    certificate::Version,
    der::{Decode, Encode},
};

use super::{DtlsError, RawKeyPair, RawPublicKey};

/// A certificate of X.509, version 3, in DER, as `openssl x509 -outform DER` writes it and the
/// Security object has it (LwM2M Transport 1.1, section 5.2.8.3).
///
/// Its key is of the elliptic curve P-256, which each LwM2M device with certificates can use, or of
/// P-384. That it is one says nothing of whether to trust it.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Certificate {
    der: Vec<u8>,
    public_key: RawPublicKey,
}

impl Certificate {
    /// It is [`DtlsError::Certificate`] when it is not such a certificate.
    pub fn new(der: impl Into<Vec<u8>>) -> Result<Self, DtlsError> {
        let der = der.into();
        let contents =
            x509_cert::Certificate::from_der(&der).map_err(|_| DtlsError::Certificate)?;
        let fields = contents.tbs_certificate();
        if fields.version() != Version::V3 {
            return Err(DtlsError::Certificate);
        }
        let public_key = (fields.subject_public_key_info().to_der().ok())
            .and_then(|key| RawPublicKey::new(key).ok())
            .ok_or(DtlsError::Certificate)?;
        Ok(Self { der, public_key })
    }

    /// The certificate in DER.
    pub fn as_der(&self) -> &[u8] {
        &self.der
    }

    /// The key that it is about.
    pub fn public_key(&self) -> &RawPublicKey {
        &self.public_key
    }
}

/// Whose it is, and who signed it.
impl fmt::Debug for Certificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut out = f.debug_struct("Certificate");
        // It is not kept as it was read, which takes several times the memory.
        if let Ok(contents) = x509_cert::Certificate::from_der(&self.der) {
            let fields = contents.tbs_certificate();
            out.field("subject", &fields.subject().to_string())
                .field("issuer", &fields.issuer().to_string());
        }
        out.finish_non_exhaustive()
    }
}

/// A certificate, and the private key that belongs to it.
///
/// Its `Debug` output does not have the private key, which is wiped from memory when this is
/// dropped.
#[derive(Clone)]
pub struct CertificateKeyPair {
    certificate: Certificate,
    keys: RawKeyPair,
}

impl CertificateKeyPair {
    /// `private_key` is as [`RawKeyPair::new`] takes it, and the errors are the same.
    pub fn new(
        certificate: Certificate,
        private_key: impl Into<Vec<u8>>,
    ) -> Result<Self, DtlsError> {
        let keys = RawKeyPair::new(certificate.public_key.clone(), private_key)?;
        Ok(Self { certificate, keys })
    }

    /// What the other side is shown.
    pub fn certificate(&self) -> &Certificate {
        &self.certificate
    }

    pub(super) fn private_key(&self) -> &[u8] {
        self.keys.private_key()
    }
}

impl fmt::Debug for CertificateKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CertificateKeyPair")
            .field("certificate", &self.certificate)
            .finish_non_exhaustive()
    }
}
