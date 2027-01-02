//! Raw public keys (RFC 7250): a key pair, without a certificate that says whose it is.

use std::fmt;

use dtls::crypto::{Buf, SignatureAlgorithm, rust_crypto::default_provider};
use x509_cert::{der::Decode, spki::SubjectPublicKeyInfoRef};
use zeroize::Zeroizing;

use super::DtlsError;

/// A public key as a client and a server show it to each other: a SubjectPublicKeyInfo in DER, as
/// `openssl pkey -pubout -outform DER` writes it and the Security object has it (LwM2M Transport
/// 1.1, section 5.2.8.2).
///
/// It is of the elliptic curve P-256, which each LwM2M device with raw public keys can use, or of
/// P-384.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RawPublicKey(Vec<u8>);

impl RawPublicKey {
    /// It is [`DtlsError::PublicKey`] when it is not such a key.
    pub fn new(der: impl Into<Vec<u8>>) -> Result<Self, DtlsError> {
        let der = der.into();
        (default_provider().signature_verification)
            .check_public_key(&der)
            .map_err(|_| DtlsError::PublicKey)?;
        Ok(Self(der))
    }

    /// The key in DER.
    pub fn as_der(&self) -> &[u8] {
        &self.0
    }

    /// Whether its point is uncompressed (RFC 5480, section 2.2).
    fn is_uncompressed(&self) -> bool {
        SubjectPublicKeyInfoRef::from_der(&self.0)
            .is_ok_and(|key| key.subject_public_key.raw_bytes().first() == Some(&4))
    }
}

impl fmt::Debug for RawPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RawPublicKey({})", Hex(&self.0))
    }
}

/// A public key, and the private key that belongs to it.
///
/// Its `Debug` output does not have the private key, which this wipes from memory when it is
/// dropped.
#[derive(Clone)]
pub struct RawKeyPair {
    public_key: RawPublicKey,
    private_key: Zeroizing<Vec<u8>>,
}

impl RawKeyPair {
    /// `private_key` is in DER. That is a OneAsymmetricKey (PKCS #8, RFC 5958), as LwM2M asks for
    /// and `openssl pkcs8 -topk8 -nocrypt -outform DER` writes, or an ECPrivateKey (RFC 5915),
    /// which is what the example in LwM2M Core 1.1, table F.-4 has.
    ///
    /// It is [`DtlsError::PrivateKey`] when it is neither, and [`DtlsError::KeyPair`] when it is
    /// the private key of another public key. With a compressed point in the public key it is
    /// [`DtlsError::CompressedKey`].
    pub fn new(
        public_key: RawPublicKey,
        private_key: impl Into<Vec<u8>>,
    ) -> Result<Self, DtlsError> {
        if !public_key.is_uncompressed() {
            return Err(DtlsError::CompressedKey);
        }
        let private_key = Zeroizing::new(private_key.into());
        let mut key = (default_provider().key_provider)
            .load_private_key(&private_key)
            .map_err(|_| DtlsError::PrivateKey)?;
        // Without this the other side finds out, which tells the application nothing.
        let digest = default_provider()
            .digest(key.hash_algorithm(), &[])
            .map_err(|_| DtlsError::PrivateKey)?;
        let mut signature = Buf::new();
        key.sign_digest(&digest, &mut signature)
            .map_err(|_| DtlsError::PrivateKey)?;
        (default_provider().signature_verification)
            .verify_signature_with_public_key(
                &public_key.0,
                &digest,
                &signature,
                SignatureAlgorithm::ECDSA,
            )
            .map_err(|_| DtlsError::KeyPair)?;
        Ok(Self {
            public_key,
            private_key,
        })
    }

    /// What the other side has to know.
    pub fn public_key(&self) -> &RawPublicKey {
        &self.public_key
    }

    pub(super) fn private_key(&self) -> &[u8] {
        &self.private_key
    }
}

impl fmt::Debug for RawKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RawKeyPair")
            .field("public_key", &self.public_key)
            .finish_non_exhaustive()
    }
}

/// Bytes in hex.
pub struct Hex<'a>(pub &'a [u8]);

impl fmt::Display for Hex<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}
