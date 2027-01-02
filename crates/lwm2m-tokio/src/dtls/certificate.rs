//! Certificates of X.509 (RFC 5280).

use std::{fmt, sync::Arc, time::Instant};

use dtls::{CertificateError, Config, Dtls, DtlsCertificate};
use x509_cert::{
    certificate::Version,
    der::{Decode, Encode, Error},
    ext::pkix::KeyUsage,
};

use super::{DtlsError, MAX_AUTHORITIES, RawKeyPair, RawPublicKey, names};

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

    /// The endpoint name of the client that it is about, if it says one and no more.
    ///
    /// That is the one DNS name or URI in its Subject Alternative Name, such as
    /// `urn:dev:ops:32473-1`. When it has no such extension it is the Common Name of its subject, as
    /// Leshan has it (RFC 7925, section 4.4.2). With several names, or a wildcard, it is `None`: an
    /// application that has such certificates has to say itself which name counts.
    ///
    /// It is worth no more than who signed the certificate: anyone can make one with any name. Nor does
    /// a certificate say for which names its authority may sign, which
    /// [`with_certificate_authorities`](crate::DtlsCredentials::with_certificate_authorities) checks
    /// before it asks for the name.
    pub fn endpoint_name(&self) -> Option<String> {
        names::endpoint_name(&self.read().ok()?)
    }

    /// The Common Name of its subject, if it has exactly one.
    ///
    /// **It is there to be shown, and not to know a client by.** It is also given beside a Subject
    /// Alternative Name, which then says who it is and may say something else. Of the name constraints
    /// of an authority only those on directory names say anything of it, as a part of the subject. So
    /// one that may only sign for some DNS names or addresses can put any name here. Use [`endpoint_name`](Self::endpoint_name) for that.
    pub fn common_name(&self) -> Option<String> {
        names::common_name(&self.read().ok()?)
    }

    /// Whether its key may sign the handshake (RFC 5280, section 4.2.1.3).
    fn may_sign_handshakes(&self) -> Result<bool, DtlsError> {
        let contents = self.read().map_err(|_| DtlsError::Certificate)?;
        let usage = contents.tbs_certificate().get_extension::<KeyUsage>();
        let usage = usage.map_err(|_| DtlsError::Certificate)?;
        Ok(usage.is_none_or(|(_, usage)| usage.digital_signature()))
    }

    /// What it says. That is not kept, as it takes several times the memory.
    pub(super) fn read(&self) -> Result<x509_cert::Certificate, Error> {
        x509_cert::Certificate::from_der(&self.der)
    }
}

/// Whose it is, and who signed it.
impl fmt::Debug for Certificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut out = f.debug_struct("Certificate");
        if let Ok(contents) = self.read() {
            let fields = contents.tbs_certificate();
            out.field("subject", &fields.subject().to_string())
                .field("issuer", &fields.issuer().to_string());
        }
        out.finish_non_exhaustive()
    }
}

/// A certificate, and the private key that belongs to it. It can have the certificates of the
/// authorities that the other side needs to follow it.
///
/// Each should be signed with ECDSA, and SHA-256 or SHA-384. The other side lists the signatures that it takes in
/// certificates, and one with another is not shown to it: the handshake ends with a handshake_failure (RFC 5246,
/// sections 7.4.2 and 7.4.6). That is so too when the other side knows the certificate itself and only
/// compares it. Of ours a client lists SHA-256, SHA-384 and SHA-512, and a server the first two.
///
/// Its `Debug` output does not have the private key, which is wiped from memory when this is
/// dropped.
#[derive(Clone)]
pub struct CertificateKeyPair {
    certificate: Certificate,
    keys: RawKeyPair,
    authorities: Vec<Certificate>,
}

impl CertificateKeyPair {
    /// `private_key` is as [`RawKeyPair::new`] takes it, and the errors are the same. It is also
    /// [`DtlsError::KeyUsage`] when the certificate does not allow its key to sign.
    pub fn new(
        certificate: Certificate,
        private_key: impl Into<Vec<u8>>,
    ) -> Result<Self, DtlsError> {
        let keys = RawKeyPair::new(certificate.public_key.clone(), private_key)?;
        if !certificate.may_sign_handshakes()? {
            return Err(DtlsError::KeyUsage);
        }
        Ok(Self {
            certificate,
            keys,
            authorities: Vec::new(),
        })
    }

    /// Also shows these certificates: first that of who signed this one, then that of who signed
    /// that, and so on. The last, which the other side has to know, can be left out (RFC 5246,
    /// section 7.4.2). In another order
    /// [`DtlsConnector::with_certificate`](crate::DtlsConnector::with_certificate) and
    /// [`DtlsServer::bind_with_credentials`](crate::DtlsServer::bind_with_credentials) fail.
    ///
    /// All of them are sent in each handshake. They should have 4,000 bytes at most, and be no more
    /// than three, as many peers take no more. Ours take [`Certificate`]s of authorities of P-256 and
    /// P-384 only. No more than 31 can be sent: with more, the two fail too.
    pub fn with_authorities(self, authorities: impl IntoIterator<Item = Certificate>) -> Self {
        Self {
            authorities: authorities.into_iter().collect(),
            ..self
        }
    }

    /// Whether all of it can be sent, and is in order.
    pub(super) fn check(&self) -> Result<(), DtlsError> {
        if self.authorities.len() > MAX_AUTHORITIES {
            return Err(DtlsError::TooManyAuthorities);
        }
        if self.authorities.is_empty() {
            return Ok(());
        }
        // The library knows when two names are the same (RFC 5280, section 7.1).
        let config = Config::builder().intermediates(self.authorities());
        let config = config.build().map_err(|_| DtlsError::Certificate)?;
        let certificate = DtlsCertificate {
            certificate: self.certificate.as_der().to_vec(),
            private_key: self.private_key().to_vec(),
        };
        match Dtls::new_12(Arc::new(config), certificate, Instant::now()) {
            Ok(_) => Ok(()),
            Err(dtls::Error::CertificateError(CertificateError::OwnChainNotInOrder(_))) => {
                Err(DtlsError::AuthoritiesOrder)
            }
            Err(_) => Err(DtlsError::Certificate),
        }
    }

    /// What the other side is shown.
    pub fn certificate(&self) -> &Certificate {
        &self.certificate
    }

    /// All that is shown, in DER.
    pub(super) fn chain(&self) -> Vec<Vec<u8>> {
        let shown = std::iter::once(&self.certificate).chain(&self.authorities);
        shown.map(|shown| shown.as_der().to_vec()).collect()
    }

    /// What is shown after the certificate, in DER.
    pub(super) fn authorities(&self) -> impl Iterator<Item = Vec<u8>> {
        (self.authorities.iter()).map(|authority| authority.as_der().to_vec())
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
