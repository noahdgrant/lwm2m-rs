//! What TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8 needs besides, with raw public keys of the curve P-256 (RFC
//! 7252, section 9.1.3.2).

use alloc::{boxed::Box, vec::Vec};
use core::{cell::OnceCell, fmt};

use dtls::{
    CryptoError, CryptoOperation, Error,
    crypto::{
        ActiveKeyExchange, Buf, CryptoProvider, Digest, Dtls12CipherSuite, FillRandom,
        HashAlgorithm, KeyProvider, NamedGroup, SignatureAlgorithm, SignatureVerifier, SigningKey,
        SupportedKxGroup, ValidatedCryptoProvider,
    },
};
use embassy_sync::blocking_mutex::CriticalSectionMutex;
use p256::{
    AffinePoint, FieldBytes, PublicKey, SecretKey, ecdh,
    ecdsa::{
        self, Signature, VerifyingKey,
        signature::hazmat::{PrehashSigner, PrehashVerifier},
    },
    elliptic_curve::point::AffineCoordinates,
    pkcs8::DecodePrivateKey,
};

use super::{Ccm8Suite, failed};

/// What [`provider`] gives, once it was tried out.
static TRIED: CriticalSectionMutex<OnceCell<ValidatedCryptoProvider>> =
    CriticalSectionMutex::new(OnceCell::new());

/// The cryptography, which is the same for all servers, and is tried out the first time that this is
/// called. That computes for long, and nothing waits for it with the interrupts off: two threads may both
/// do it.
pub fn tried_provider() -> Result<ValidatedCryptoProvider, Error> {
    if let Some(tried) = TRIED.lock(|tried| tried.get().cloned()) {
        return Ok(tried);
    }
    let tried = provider().validated()?;
    TRIED.lock(|first| {
        // Another thread may have been faster. Theirs is the same.
        let _ = first.set(tried.clone());
    });
    Ok(tried)
}

/// The one without this is for sessions with a pre-shared key, as all that a provider has is tried out.
fn provider() -> CryptoProvider {
    #[cfg(test)]
    tests::MADE.set(tests::MADE.get() + 1);
    CryptoProvider {
        kx_groups: &[&P256],
        signature_verification: &Ecdsa,
        key_provider: &Ecdsa,
        cipher_suites: &[
            &Ccm8Suite(Dtls12CipherSuite::ECDHE_ECDSA_AES128_CCM_8),
            &Ccm8Suite(Dtls12CipherSuite::PSK_AES128_CCM_8),
        ],
        ..super::provider()
    }
}

/// All that a SubjectPublicKeyInfo in DER has before the coordinates of an uncompressed point of P-256.
/// There is no other way to write it (RFC 5480, sections 2.1.1 and 2.2).
pub const BEFORE_COORDINATES: &[u8] = &[
    0x30, 89, // SEQUENCE
    0x30, 19, // SEQUENCE
    0x06, 7, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, // id-ecPublicKey
    0x06, 8, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, // secp256r1
    0x03, 66, 0, // BIT STRING
    4, // Uncompressed
];

/// From a SubjectPublicKeyInfo (RFC 5480) with an uncompressed point.
pub fn read_public_key(der: &[u8]) -> Option<PublicKey> {
    read_coordinates(der.strip_prefix(BEFORE_COORDINATES)?)
}

/// `None` when they are not those of a point on the curve.
fn read_coordinates(bytes: &[u8]) -> Option<PublicKey> {
    let (x, y) = bytes.split_at_checked(32)?;
    let (x, y) = (FieldBytes::try_from(x).ok()?, FieldBytes::try_from(y).ok()?);
    let point: Option<_> = AffinePoint::from_coordinates(&x, &y).into();
    PublicKey::from_affine(point?).ok()
}

/// From a OneAsymmetricKey (PKCS #8, RFC 5958) or an ECPrivateKey (RFC 5915).
pub fn read_private_key(der: &[u8]) -> Option<SecretKey> {
    (SecretKey::from_pkcs8_der(der).ok()).or_else(|| SecretKey::from_sec1_der(der).ok())
}

#[derive(Debug)]
struct P256;

const WRONG_SHARE: CryptoError = CryptoError::InvalidPublicKey(NamedGroup::Secp256r1);

impl SupportedKxGroup for P256 {
    fn name(&self) -> NamedGroup {
        NamedGroup::Secp256r1
    }

    fn start_exchange(&self, _: Buf) -> Result<Box<dyn ActiveKeyExchange>, CryptoError> {
        Err(failed(CryptoOperation::FillRandom))
    }

    fn start_exchange_with_rng(
        &self,
        mut buffer: Buf,
        rng: &mut FillRandom<'_>,
    ) -> Result<Box<dyn ActiveKeyExchange>, CryptoError> {
        loop {
            let mut bytes = FieldBytes::default();
            rng(&mut bytes)?;
            // One in 2^32 is none: zero, or no less than the order of the group (FIPS 186-5, appendix A.2.2).
            if let Ok(key) = SecretKey::from_bytes(&bytes) {
                buffer.clear();
                buffer.extend_from_slice(&key.public_key().to_sec1_bytes());
                return Ok(Box::new(Exchange { key, share: buffer }));
            }
        }
    }
}

struct Exchange {
    key: SecretKey,
    share: Buf,
}

impl fmt::Debug for Exchange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Exchange")
    }
}

impl ActiveKeyExchange for Exchange {
    fn pub_key(&self) -> &[u8] {
        &self.share
    }

    fn complete(self: Box<Self>, theirs: &[u8], out: &mut Buf) -> Result<(), CryptoError> {
        // Only the uncompressed form (RFC 8422, section 5.4.1), and only if it is on the curve (section
        // 5.11).
        let theirs = theirs.strip_prefix(&[4]).and_then(read_coordinates);
        let theirs = theirs.ok_or(WRONG_SHARE)?;
        let secret = ecdh::diffie_hellman(self.key.to_nonzero_scalar(), theirs.as_affine());
        out.clear();
        out.extend_from_slice(secret.raw_secret_bytes());
        Ok(())
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::Secp256r1
    }
}

#[derive(Debug)]
struct Ecdsa;

fn verifying_key(der: &[u8]) -> Result<VerifyingKey, CryptoError> {
    let key = read_public_key(der).ok_or(CryptoError::UnsupportedPublicKeyAlgorithm)?;
    Ok(key.into())
}

impl SignatureVerifier for Ecdsa {
    /// There are no certificates, and this says so.
    fn verify_signature(
        &self,
        _: &[u8],
        _: &Digest,
        _: &[u8],
        _: SignatureAlgorithm,
    ) -> Result<(), CryptoError> {
        Err(CryptoError::UnsupportedPublicKeyAlgorithm)
    }

    fn verify_signature_with_public_key(
        &self,
        public_key: &[u8],
        digest: &Digest,
        signature: &[u8],
        _: SignatureAlgorithm,
    ) -> Result<(), CryptoError> {
        let signature =
            Signature::from_der(signature).map_err(|_| CryptoError::InvalidSignatureFormat)?;
        (verifying_key(public_key)?.verify_prehash(digest.as_ref(), &signature))
            .map_err(|_| failed(CryptoOperation::VerifySignature))
    }

    fn check_public_key(&self, public_key: &[u8]) -> Result<(), CryptoError> {
        verifying_key(public_key).map(drop)
    }
}

impl KeyProvider for Ecdsa {
    fn load_private_key(&self, der: &[u8]) -> Result<Box<dyn SigningKey>, CryptoError> {
        let key = read_private_key(der).ok_or(CryptoError::InvalidPrivateKey)?;
        Ok(Box::new(Signer(key.into())))
    }
}

struct Signer(ecdsa::SigningKey);

impl fmt::Debug for Signer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Signer")
    }
}

impl SigningKey for Signer {
    /// It needs no random numbers (RFC 6979).
    fn sign_digest(&mut self, digest: &Digest, out: &mut Buf) -> Result<(), CryptoError> {
        let signature: Signature =
            (self.0.sign_prehash(digest.as_ref())).map_err(|_| failed(CryptoOperation::Sign))?;
        out.clear();
        out.extend_from_slice(signature.to_der().as_bytes());
        Ok(())
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ECDSA
    }

    /// The library compares it with what the device is to show. Without this it makes a signature for that and
    /// verifies it, for each session.
    fn public_key(&self) -> Option<Vec<u8>> {
        let point = self.0.verifying_key().to_sec1_point(false);
        // The 4 before them is there already.
        let coordinates = point.as_bytes().strip_prefix(&[4])?;
        Some([BEFORE_COORDINATES, coordinates].concat())
    }

    fn hash_algorithm(&self) -> HashAlgorithm {
        HashAlgorithm::SHA256
    }

    fn supported_hash_algorithms(&self) -> &[HashAlgorithm] {
        &[HashAlgorithm::SHA256]
    }
}

#[cfg(test)]
pub mod tests {
    extern crate std;

    use alloc::vec::Vec;
    use core::cell::Cell;

    use p256::{elliptic_curve::sec1::ToSec1Point, pkcs8::EncodePublicKey};

    use super::*;

    std::thread_local! {
        /// How often this thread has made the provider, which has then to be tried out.
        pub static MADE: Cell<usize> = const { Cell::new(0) };
    }

    /// With what comes of these random numbers, in turn.
    fn exchange(numbers: &[u8]) -> Box<dyn ActiveKeyExchange> {
        let mut numbers = numbers.iter();
        let mut random = |bytes: &mut [u8]| {
            bytes.fill(*numbers.next().unwrap());
            Ok(())
        };
        let exchange = P256.start_exchange_with_rng(Buf::new(), &mut random);
        exchange.unwrap()
    }

    /// Otherwise each session computes for twice as long.
    #[test]
    fn a_private_key_knows_its_public_key() {
        let key = SecretKey::from_slice(&[7; 32]).unwrap();
        let expected = key.public_key().to_public_key_der().unwrap();
        let signer = Signer(key.into());
        assert_eq!(signer.public_key().as_deref(), Some(expected.as_bytes()));
    }

    /// Zero, and what is above the order of the group.
    #[test]
    fn random_numbers_that_are_no_key_are_not_used() {
        let shares = [&[5][..], &[0, 5], &[255, 0, 5]].map(|numbers| {
            let exchange = exchange(numbers);
            Vec::from(exchange.pub_key())
        });
        assert_eq!(shares[0], shares[1]);
        assert_eq!(shares[0], shares[2]);
    }

    /// RFC 8422, sections 5.4.1 and 5.11.
    #[test]
    fn only_a_whole_point_on_the_curve_is_a_share() {
        let other = exchange(&[6]);
        let share = other.pub_key();
        let mut secrets = [Buf::new(), Buf::new()];
        exchange(&[5]).complete(share, &mut secrets[0]).unwrap();
        let first = exchange(&[5]);
        let back = Vec::from(first.pub_key());
        exchange(&[6]).complete(&back, &mut secrets[1]).unwrap();
        assert_eq!(secrets[0].as_ref(), secrets[1].as_ref());
        assert_eq!(secrets[0].len(), 32);

        let key = PublicKey::from_sec1_bytes(share).unwrap();
        let compressed = key.to_sec1_point(true);
        let mut wrong = alloc::vec![Vec::new(), alloc::vec![0], compressed.as_bytes().to_vec()];
        for length in 0..share.len() {
            wrong.push(share[..length].to_vec());
        }
        wrong.push([share, &[0]].concat());
        // Each bit of the form, and one of each byte of the coordinates.
        for (at, bit) in (0..8).map(|bit| (0, bit)).chain((1..65).map(|at| (at, 0))) {
            let mut changed = share.to_vec();
            changed[at] ^= 1 << bit;
            wrong.push(changed);
        }
        // That is not on the curve, and the largest number is no coordinate.
        wrong.push([&[4][..], &[0; 64]].concat());
        wrong.push([&[4][..], &[255; 64]].concat());
        for share in wrong {
            let result = exchange(&[5]).complete(&share, &mut Buf::new());
            assert_eq!(result, Err(WRONG_SHARE), "{share:?}");
        }
    }
}
