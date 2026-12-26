//! Raw public keys (RFC 7250): a key pair, without a certificate that says whose it is.

use std::fmt;

use dimpl::{
    CryptoError,
    crypto::{Buf, HashAlgorithm, SignatureAlgorithm},
};
use zeroize::Zeroizing;

use super::{DtlsError, cookie::provider};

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
        // There is no signature here. The library only finds that out once it has read the key, and
        // each curve goes with a hash of its own.
        let is_key = |hash| verify(&der, &[], hash) == Err(CryptoError::InvalidSignatureFormat);
        if is_key(HashAlgorithm::SHA256) || is_key(HashAlgorithm::SHA384) {
            Ok(Self(der))
        } else {
            Err(DtlsError::PublicKey)
        }
    }

    /// The key in DER.
    pub fn as_der(&self) -> &[u8] {
        &self.0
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
    /// which is what the example in LwM2M Core 1.1, table F.-4 has. The first is better: a copy of an
    /// ECPrivateKey may stay in memory each time that it is used.
    ///
    /// It is [`DtlsError::PrivateKey`] when it is neither, and [`DtlsError::KeyPair`] when it is
    /// the private key of another public key.
    pub fn new(
        public_key: RawPublicKey,
        private_key: impl Into<Vec<u8>>,
    ) -> Result<Self, DtlsError> {
        let private_key = Zeroizing::new(private_key.into());
        let mut key = (provider().key_provider)
            .load_private_key(&private_key)
            .map_err(|_| DtlsError::PrivateKey)?;
        // Without this the other side finds out, which tells the application nothing.
        let hash = key.hash_algorithm();
        let mut signature = Buf::new();
        key.sign(&[], hash, &mut signature)
            .map_err(|_| DtlsError::PrivateKey)?;
        verify(&public_key.0, &signature, hash).map_err(|_| DtlsError::KeyPair)?;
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

/// Whether this is a signature of nothing with the private key of `public_key`.
fn verify(public_key: &[u8], signature: &[u8], hash: HashAlgorithm) -> Result<(), CryptoError> {
    let ecdsa = SignatureAlgorithm::ECDSA;
    (provider().signature_verification).verify_signature_with_public_key(
        public_key,
        &[],
        signature,
        hash,
        ecdsa,
    )
}

/// Bytes in hex.
pub struct Hex<'a>(pub &'a [u8]);

impl fmt::Display for Hex<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}
