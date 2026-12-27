//! Warnings that are protected by a session, which the DTLS library does not send by itself.

use dimpl::{
    Config, CryptoError,
    crypto::{
        Aad, Buf, Cipher, CryptoProvider, Dtls12CipherSuite, HashAlgorithm, Nonce,
        SupportedDtls12CipherSuite, TmpBuf,
    },
};

/// The content types (RFC 5246, section 6.2.1).
const ALERT: u8 = 21;
const APPLICATION_DATA: u8 = 23;

/// Protects application data of two bytes as an alert. No message of CoAP is as short.
#[derive(Debug)]
struct Alerting<T>(T);

impl SupportedDtls12CipherSuite for Alerting<&'static dyn SupportedDtls12CipherSuite> {
    fn suite(&self) -> Dtls12CipherSuite {
        self.0.suite()
    }

    fn hash_algorithm(&self) -> HashAlgorithm {
        self.0.hash_algorithm()
    }

    fn key_lengths(&self) -> (usize, usize, usize) {
        self.0.key_lengths()
    }

    fn explicit_nonce_len(&self) -> usize {
        self.0.explicit_nonce_len()
    }

    fn tag_len(&self) -> usize {
        self.0.tag_len()
    }

    fn create_cipher(&self, key: &[u8]) -> Result<Box<dyn Cipher>, CryptoError> {
        Ok(Box::new(Alerting(self.0.create_cipher(key)?)))
    }
}

impl Cipher for Alerting<Box<dyn Cipher>> {
    fn encrypt(&mut self, text: &mut Buf, mut aad: Aad, nonce: Nonce) -> Result<(), CryptoError> {
        // The content type comes after the epoch and the sequence number (section 6.2.3.3).
        if aad.0[8] == APPLICATION_DATA && text.len() == 2 {
            aad.0[8] = ALERT;
        }
        self.0.encrypt(text, aad, nonce)
    }

    fn decrypt(&mut self, text: &mut TmpBuf, aad: Aad, nonce: Nonce) -> Result<(), CryptoError> {
        self.0.decrypt(text, aad, nonce)
    }
}

/// The cryptography of a server whose application data of two bytes [`as_alert`] makes an alert.
pub fn provider() -> CryptoProvider {
    let mut provider = Config::default().crypto_provider().clone();
    let suites = provider.cipher_suites.iter().map(|suite| {
        let suite: &'static dyn SupportedDtls12CipherSuite = Box::leak(Box::new(Alerting(*suite)));
        suite
    });
    provider.cipher_suites = Vec::leak(suites.collect());
    provider
}

/// The alert that a record with application data of two bytes is, its level and its description.
pub fn as_alert(mut record: Vec<u8>) -> Vec<u8> {
    assert_eq!(record[0], APPLICATION_DATA);
    record[0] = ALERT;
    record
}
