//! The cryptography of TLS_PSK_WITH_AES_128_CCM_8, and nothing else but for raw public keys: that of
//! `dtls-rs` has all that it can do, which takes much more of the flash.

#[cfg(feature = "raw-public-keys")]
pub mod raw;

use alloc::boxed::Box;

use ccm::{
    Ccm, KeyInit as _,
    aead::AeadInOut,
    consts::{U8, U12},
};
use dtls::{
    CryptoError, CryptoOperation,
    crypto::{
        Aad, Buf, Cipher, CryptoProvider, Dtls12CipherSuite, HashAlgorithm, HashContext,
        HashProvider, HmacProvider, KeyProvider, Nonce, SecureRandom, SignatureAlgorithm,
        SignatureVerifier, SigningKey, SupportedDtls12CipherSuite, TmpBuf,
    },
};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

pub fn provider() -> CryptoProvider {
    CryptoProvider {
        kx_groups: &[],
        signature_verification: &NoCertificates,
        key_provider: &NoCertificates,
        secure_random: &NoRandom,
        hash_provider: &Sha256Only,
        hmac_provider: &Sha256Only,
        cipher_suites: &[&Ccm8Suite(Dtls12CipherSuite::PSK_AES128_CCM_8)],
        dtls13_cipher_suites: &[],
    }
}

fn failed(operation: CryptoOperation) -> CryptoError {
    CryptoError::OperationFailed(operation)
}

/// Each session has a seed of its own from the application, and draws nothing from here.
#[derive(Debug)]
struct NoRandom;

impl SecureRandom for NoRandom {
    fn fill(&self, _: &mut [u8]) -> Result<(), CryptoError> {
        Err(failed(CryptoOperation::FillRandom))
    }
}

#[derive(Debug)]
struct NoCertificates;

impl SignatureVerifier for NoCertificates {
    fn verify_signature(
        &self,
        _: &[u8],
        _: &dtls::crypto::Digest,
        _: &[u8],
        _: SignatureAlgorithm,
    ) -> Result<(), CryptoError> {
        Err(failed(CryptoOperation::VerifySignature))
    }

    fn check_public_key(&self, _: &[u8]) -> Result<(), CryptoError> {
        Err(CryptoError::UnsupportedPublicKeyAlgorithm)
    }
}

impl KeyProvider for NoCertificates {
    fn load_private_key(&self, _: &[u8]) -> Result<Box<dyn SigningKey>, CryptoError> {
        Err(failed(CryptoOperation::Sign))
    }
}

#[derive(Debug)]
struct Sha256Only;

#[derive(Debug)]
struct Hash(Sha256);

impl HashContext for Hash {
    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    fn clone_and_finalize(&self, out: &mut Buf) {
        out.clear();
        out.extend_from_slice(&self.0.clone().finalize());
    }
}

impl HashProvider for Sha256Only {
    fn create_hash(&self, algorithm: HashAlgorithm) -> Option<Box<dyn HashContext>> {
        (algorithm == HashAlgorithm::SHA256).then(|| Box::new(Hash(Sha256::new())) as _)
    }
}

impl HmacProvider for Sha256Only {
    fn hmac(
        &self,
        hash: HashAlgorithm,
        key: &[u8],
        data: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        if hash != HashAlgorithm::SHA256 {
            return Err(CryptoError::UnsupportedHmacHash(hash));
        }
        let mut mac = Hmac::<Sha256>::new_from_slice(key)
            .map_err(|_| failed(CryptoOperation::ComputeHmac))?;
        mac.update(data);
        out.get_mut(..32)
            .ok_or(failed(CryptoOperation::ComputeHmac))?
            .copy_from_slice(&mac.finalize().into_bytes());
        Ok(32)
    }
}

/// One of those with AES-128-CCM-8, which differ only in how the two agree on the keys.
#[derive(Debug)]
struct Ccm8Suite(Dtls12CipherSuite);

impl SupportedDtls12CipherSuite for Ccm8Suite {
    fn suite(&self) -> Dtls12CipherSuite {
        self.0
    }

    fn hash_algorithm(&self) -> HashAlgorithm {
        HashAlgorithm::SHA256
    }

    fn key_lengths(&self) -> (usize, usize, usize) {
        (0, 16, 4)
    }

    fn explicit_nonce_len(&self) -> usize {
        8
    }

    fn tag_len(&self) -> usize {
        8
    }

    fn create_cipher(&self, key: &[u8]) -> Result<Box<dyn Cipher>, CryptoError> {
        let cipher = Ccm::new_from_slice(key).map_err(|_| failed(CryptoOperation::CreateCipher))?;
        Ok(Box::new(Ccm8(cipher)))
    }
}

struct Ccm8(Ccm<aes::Aes128, U8, U12>);

impl core::fmt::Debug for Ccm8 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Ccm8")
    }
}

impl Cipher for Ccm8 {
    fn encrypt(&mut self, plaintext: &mut Buf, aad: Aad, nonce: Nonce) -> Result<(), CryptoError> {
        let tag = self
            .0
            .encrypt_inout_detached(&nonce.0.into(), &aad, plaintext.as_mut().into())
            .map_err(|_| failed(CryptoOperation::Encrypt))?;
        plaintext.extend_from_slice(&tag);
        Ok(())
    }

    fn decrypt(
        &mut self,
        ciphertext: &mut TmpBuf,
        aad: Aad,
        nonce: Nonce,
    ) -> Result<(), CryptoError> {
        let Some((_, tag)) = ciphertext.as_ref().split_last_chunk::<8>() else {
            return Err(failed(CryptoOperation::Decrypt));
        };
        let tag = (*tag).into();
        ciphertext.truncate(ciphertext.len().saturating_sub(8));
        self.0
            .decrypt_inout_detached(&nonce.0.into(), &aad, ciphertext.as_mut().into(), &tag)
            .map_err(|_| failed(CryptoOperation::Decrypt))
    }
}
