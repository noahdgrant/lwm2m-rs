//! Raw public keys, and what both ends make of them.

use std::sync::Arc;

use dtls::{Credentials, PeerRejected, PeerVerifier};
use lwm2m_embassy::{RawKeyPair, RawPublicKey, RawPublicKeys};
use p256::{
    SecretKey,
    pkcs8::{EncodePrivateKey, EncodePublicKey},
};

/// A key pair.
pub struct Pair {
    pub public: Vec<u8>,
    pub private: Vec<u8>,
}

/// Always the same one for a number.
pub fn pair(number: u8) -> Pair {
    let key = SecretKey::from_slice(&[number; 32]).unwrap();
    let public = key.public_key().to_public_key_der().unwrap();
    Pair {
        public: public.into_vec(),
        private: key.to_pkcs8_der().unwrap().as_bytes().to_vec(),
    }
}

/// What a device has with this key whose server has that one.
pub fn keys(own: u8, server: u8) -> RawPublicKeys {
    let (own, server) = (pair(own), pair(server));
    let public_key = RawPublicKey::new(own.public).unwrap();
    RawPublicKeys::new(
        RawKeyPair::new(public_key, own.private).unwrap(),
        RawPublicKey::new(server.public).unwrap(),
    )
}

struct Knows(Vec<u8>);

impl PeerVerifier for Knows {
    fn verify_raw_public_key(&self, public_key: &[u8]) -> Result<Option<String>, PeerRejected> {
        match public_key == self.0 {
            true => Ok(None),
            false => Err(PeerRejected::CertificateUnknown),
        }
    }
}

/// What a server has with this key that knows a device with that one.
pub fn shown(own: u8, device: u8) -> Credentials {
    let own = pair(own);
    Credentials::new(Arc::new(Knows(pair(device).public)))
        .with_raw_public_key(own.public, own.private)
}
