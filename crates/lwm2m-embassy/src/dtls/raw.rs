//! Raw public keys (RFC 7250): a key pair, without a certificate that says whose it is.

use alloc::{boxed::Box, string::String, vec::Vec};
use core::fmt;

use dtls::{Arc, Credentials, PeerRejected, PeerVerifier};
use lwm2m_core::dtls::{HandshakeParams, MaxFragmentLength, PublicKeyIdentifier, name_to_ask_for};

use super::{
    DtlsKeys, Options,
    crypto::raw::{BEFORE_COORDINATES, read_private_key, read_public_key},
};

/// A public key as a client and a server show it to each other: a SubjectPublicKeyInfo in DER, as
/// `openssl pkey -pubout -outform DER` writes it and the Security object has it (LwM2M Transport
/// 1.1, section 5.2.8.2).
///
/// It is of the elliptic curve P-256, which each LwM2M server with raw public keys can use (RFC 7252,
/// section 9.1.3.2). There is no other here.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RawPublicKey(Vec<u8>);

impl RawPublicKey {
    /// It is [`InvalidRawPublicKey::PublicKey`] when it is not such a key.
    ///
    /// Neither side can use a key whose point is compressed, as DTLS has only the other form (RFC 8422,
    /// section 5.1.2). That is [`InvalidRawPublicKey::CompressedKey`].
    pub fn new(der: impl Into<Vec<u8>>) -> Result<Self, InvalidRawPublicKey> {
        let der = der.into();
        if read_public_key(&der).is_some() {
            return Ok(Self(der));
        }
        Err(match is_compressed(&der) {
            true => InvalidRawPublicKey::CompressedKey,
            false => InvalidRawPublicKey::PublicKey,
        })
    }

    /// The key in DER.
    pub fn as_der(&self) -> &[u8] {
        &self.0
    }
}

/// Whether it is as long as a key of P-256 whose point has one coordinate, and the sign of the other, and
/// says the same of its algorithm as one with both.
fn is_compressed(der: &[u8]) -> bool {
    const ALGORITHM: core::ops::Range<usize> = 2..23;
    der.len() == 59
        && der.starts_with(&[0x30, 57])
        && der[ALGORITHM] == BEFORE_COORDINATES[ALGORITHM]
}

impl fmt::Debug for RawPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RawPublicKey(")?;
        (self.0.iter()).try_for_each(|byte| write!(f, "{byte:02x}"))?;
        f.write_str(")")
    }
}

/// A public key, and the private key that belongs to it.
///
/// Its `Debug` output does not have the private key. That is not wiped from memory after use.
#[derive(Clone)]
pub struct RawKeyPair {
    public_key: RawPublicKey,
    private_key: Vec<u8>,
}

impl RawKeyPair {
    /// `private_key` is in DER. That is a OneAsymmetricKey (PKCS #8, RFC 5958), as LwM2M asks for
    /// and `openssl pkcs8 -topk8 -nocrypt -outform DER` writes, or an ECPrivateKey (RFC 5915),
    /// which is what the example in LwM2M Core 1.1, table F.-4 has.
    ///
    /// It is [`InvalidRawPublicKey::PrivateKey`] when it is neither, and
    /// [`InvalidRawPublicKey::KeyPair`] when it is the private key of another public key.
    pub fn new(
        public_key: RawPublicKey,
        private_key: impl Into<Vec<u8>>,
    ) -> Result<Self, InvalidRawPublicKey> {
        let private_key = private_key.into();
        let key = read_private_key(&private_key).ok_or(InvalidRawPublicKey::PrivateKey)?;
        // Without this the server finds out, which tells the application nothing.
        if read_public_key(&public_key.0) != Some(key.public_key()) {
            return Err(InvalidRawPublicKey::KeyPair);
        }
        Ok(Self {
            public_key,
            private_key,
        })
    }

    /// What the server has to know.
    pub fn public_key(&self) -> &RawPublicKey {
        &self.public_key
    }
}

impl fmt::Debug for RawKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RawKeyPair")
            .field("public_key", &self.public_key)
            .finish_non_exhaustive()
    }
}

/// What the device knows of the public key of its server.
#[derive(Clone, Debug)]
enum Known {
    Whole(RawPublicKey),
    Identifier(PublicKeyIdentifier),
}

/// The key pair of the device, the public key that the server has to show, and the name of that server
/// if it has to be told.
#[derive(Clone)]
pub struct RawPublicKeys {
    own: RawKeyPair,
    server: Known,
    pub(super) options: Options,
}

impl RawPublicKeys {
    /// The server knows the device by the public key in `own`. The device goes on with a server only if
    /// that shows exactly the public key `server`, and has the private key of it (LwM2M Transport 1.1,
    /// section 5.2.8.2). Otherwise it tells it so with an alert, and the session has failed with
    /// [`DtlsFailure::OtherPublicKey`](crate::DtlsFailure::OtherPublicKey).
    pub fn new(own: RawKeyPair, server: RawPublicKey) -> Self {
        Self::knowing(own, Known::Whole(server))
    }

    /// The same when the device knows the server by the identifier of its public key (RFC 7252, section
    /// 9.1.3.2.1), and not by the key itself. Each byte of it has to be the same.
    pub fn with_identifier(own: RawKeyPair, server: PublicKeyIdentifier) -> Self {
        Self::knowing(own, Known::Identifier(server))
    }

    fn knowing(own: RawKeyPair, server: Known) -> Self {
        Self {
            own,
            server,
            options: Options::DEFAULT,
        }
    }

    /// Has each session be replaced after this many records. It is for tests.
    #[doc(hidden)]
    pub fn worn_after(mut self, records: u64) -> Self {
        self.options.worn_after = Some(records);
        self
    }

    /// Asks the server for this name at the start of the handshake, as
    /// [`PreSharedKey::with_server_name`](crate::PreSharedKey::with_server_name) does. Without this none is
    /// sent. Anyone on the way can read it. What is neither a DNS name nor an IP address is
    /// [`InvalidRawPublicKey::ServerName`].
    pub fn with_server_name(mut self, name: &str) -> Result<Self, InvalidRawPublicKey> {
        let name = name_to_ask_for(name).map_err(|_| InvalidRawPublicKey::ServerName)?;
        self.options.server_name = name.map(String::from);
        Ok(self)
    }

    /// Asks the server for records that carry no more than this: see
    /// [`PreSharedKey::with_max_fragment_length`](crate::PreSharedKey::with_max_fragment_length).
    pub fn with_max_fragment_length(mut self, size: MaxFragmentLength) -> Self {
        self.options.max_fragment_length = Some(size);
        self
    }

    /// How long a handshake waits for an answer before it sends again, and how large its datagrams are:
    /// see [`PreSharedKey::with_handshake`](crate::PreSharedKey::with_handshake).
    ///
    /// This handshake has signatures and a key exchange. A server that is slow with them needs a longer
    /// first wait (RFC 7925, section 11).
    pub fn with_handshake(mut self, handshake: HandshakeParams) -> Self {
        self.options.handshake = handshake;
        self
    }

    /// Has a handshake go on after an alert that ends it and is not encrypted: see
    /// [`PreSharedKey::outlast_alerts`](crate::PreSharedKey::outlast_alerts), also for what it breaks.
    pub fn outlast_alerts(mut self) -> Self {
        self.options.outlasts_alerts = true;
        self
    }

    /// What a handshake shows, and what it checks of the server.
    pub(super) fn into_credentials(self) -> Credentials {
        // Where there are no atomics, this Arc cannot take a `dyn` in another way.
        let verifier = Arc::from(Box::new(Pinned(self.server)) as Box<dyn PeerVerifier>);
        let (public_key, private_key) = (self.own.public_key.0, self.own.private_key);
        Credentials::new(verifier).with_raw_public_key(public_key, private_key)
    }
}

impl fmt::Debug for RawPublicKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut text = f.debug_struct("RawPublicKeys");
        text.field("own", &self.own.public_key)
            .field("server", &self.server);
        if let Some(name) = &self.options.server_name {
            text.field("server_name", name);
        }
        text.finish_non_exhaustive()
    }
}

impl From<RawPublicKeys> for DtlsKeys {
    fn from(keys: RawPublicKeys) -> Self {
        Self::RawPublicKeys(keys)
    }
}

/// The raw public key that the server has to show.
struct Pinned(Known);

impl PeerVerifier for Pinned {
    fn verify_raw_public_key(&self, public_key: &[u8]) -> Result<Option<String>, PeerRejected> {
        let is_right = match &self.0 {
            Known::Whole(known) => public_key == known.as_der(),
            Known::Identifier(known) => known.is_of(public_key),
        };
        match is_right {
            true => Ok(None),
            false => Err(PeerRejected::CertificateUnknown),
        }
    }
}

/// What is wrong with [`RawPublicKeys`], or with a key for them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum InvalidRawPublicKey {
    /// It is no public key of the curve P-256 in DER.
    PublicKey,
    /// The point of the public key is compressed.
    CompressedKey,
    /// It is no private key of the curve P-256 in DER.
    PrivateKey,
    /// The private key is that of another public key.
    KeyPair,
    /// The name of the server is neither a DNS name nor an IP address.
    ServerName,
}

impl fmt::Display for InvalidRawPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::PublicKey => "this is no public key of P-256 in DER",
            Self::CompressedKey => "the point of the public key is compressed",
            Self::PrivateKey => "this is no private key of P-256 in DER",
            Self::KeyPair => "the private key is that of another public key",
            Self::ServerName => "the name of the server is not a DNS name",
        })
    }
}

impl core::error::Error for InvalidRawPublicKey {}

#[cfg(test)]
mod tests {
    use alloc::{format, vec};

    use p256::{
        SecretKey,
        pkcs8::{EncodePrivateKey, EncodePublicKey},
    };

    use super::*;

    /// The client's keys in the example of LwM2M Core 1.1, table F.-4. The private key is an ECPrivateKey,
    /// though the table says that it is PKCS #8.
    const PUBLIC: &str = "3059301306072a8648ce3d020106082a8648ce3d03010703420004a09dcb1bc739e7f19afa9adcb1\
        944968bfba73efcec29b50486eb44d1b29c193449970a3736830cb2bd5d7ec05d2bd1fc07b6df5e48b54ce77a6a7229c3a\
        91c2";
    const PRIVATE: &str = "307702010104209f352da16495748e146fcb5370b8e96d292ced5567a8fae55a22bb67d91651b8a0\
        0a06082a8648ce3d030107a14403420004a09dcb1bc739e7f19afa9adcb1944968bfba73efcec29b50486eb44d1b29c193\
        449970a3736830cb2bd5d7ec05d2bd1fc07b6df5e48b54ce77a6a7229c3a91c2";

    fn decode(hex: &str) -> Vec<u8> {
        let byte = |at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap();
        (0..hex.len()).step_by(2).map(byte).collect()
    }

    fn public() -> RawPublicKey {
        RawPublicKey::new(decode(PUBLIC)).unwrap()
    }

    /// Another key pair, whose private key is a OneAsymmetricKey.
    fn other() -> (RawPublicKey, Vec<u8>) {
        let key = SecretKey::from_slice(&[7; 32]).unwrap();
        let public = key.public_key().to_public_key_der().unwrap().into_vec();
        let private = key.to_pkcs8_der().unwrap().as_bytes().to_vec();
        (RawPublicKey::new(public).unwrap(), private)
    }

    #[test]
    fn a_key_pair_is_taken_in_both_forms_that_a_private_key_has() {
        let pair = RawKeyPair::new(public(), decode(PRIVATE)).unwrap();
        assert_eq!(pair.public_key().as_der(), decode(PUBLIC));
        let (public, private) = other();
        let pair = RawKeyPair::new(public.clone(), private).unwrap();
        assert_eq!(*pair.public_key(), public);
    }

    #[test]
    fn a_private_key_of_another_public_key_is_refused() {
        let pair = RawKeyPair::new(other().0, decode(PRIVATE));
        assert_eq!(pair.map(drop), Err(InvalidRawPublicKey::KeyPair));
        let pair = RawKeyPair::new(public(), other().1);
        assert_eq!(pair.map(drop), Err(InvalidRawPublicKey::KeyPair));
    }

    /// RFC 8422, section 5.1.2.
    #[test]
    fn a_compressed_point_is_refused() {
        let whole = decode(PUBLIC);
        let mut compressed = whole[..59].to_vec();
        // The lengths of all and of the bits, and the sign of the other coordinate.
        (compressed[1], compressed[24], compressed[26]) = (57, 34, 2 + (whole[90] & 1));
        let result = RawPublicKey::new(compressed);
        assert_eq!(result, Err(InvalidRawPublicKey::CompressedKey));
    }

    #[test]
    fn what_is_no_key_is_refused() {
        let public = decode(PUBLIC);
        let refused = Err(InvalidRawPublicKey::PublicKey);
        let private = Err(InvalidRawPublicKey::PrivateKey);
        for length in 0..public.len() {
            assert_eq!(RawPublicKey::new(&public[..length]), refused, "{length}");
        }
        for at in 0..public.len() {
            let mut changed = public.clone();
            changed[at] ^= 1;
            assert!(RawPublicKey::new(changed).is_err(), "{at}");
        }
        assert_eq!(RawPublicKey::new([&public[..], &[0]].concat()), refused);
        for key in [decode(PRIVATE), other().1] {
            for length in 0..key.len() {
                let pair = RawKeyPair::new(self::public(), &key[..length]);
                assert_eq!(pair.map(drop), private, "{length}");
            }
            for at in 0..key.len() {
                let mut changed = key.clone();
                changed[at] ^= 1;
                let _ = RawKeyPair::new(self::public(), changed);
            }
        }
        // Of Ed25519 (RFC 8410).
        let other_kind = "302a300506032b657003210041f98d4ffcafa9e78bf8b6ae76025aa862f503f357d46beb0f78d348093beaa8";
        assert_eq!(RawPublicKey::new(decode(other_kind)), refused);
    }

    #[test]
    fn a_private_key_is_not_in_the_debug_output() {
        let pair = RawKeyPair::new(public(), decode(PRIVATE)).unwrap();
        let keys = RawPublicKeys::new(pair.clone(), other().0);
        let keys = keys.with_server_name("example.com").unwrap();
        assert_eq!(
            format!("{pair:?}"),
            format!("RawKeyPair {{ public_key: RawPublicKey({PUBLIC}), .. }}")
        );
        let server = &keys.server;
        assert_eq!(
            format!("{keys:?}"),
            format!(
                "RawPublicKeys {{ own: RawPublicKey({PUBLIC}), server: {server:?}, server_name: \"example.com\", .. }}"
            )
        );
        let wrong = keys.with_server_name("two words").map(drop);
        assert_eq!(wrong, Err(InvalidRawPublicKey::ServerName));
    }

    #[test]
    fn only_the_whole_key_of_the_server_is_taken() {
        let identifier = PublicKeyIdentifier::sha_256_120(&decode(PUBLIC));
        let mut wrong = vec![other().0.0, Vec::new(), decode(PUBLIC)[..90].to_vec()];
        wrong.push([decode(PUBLIC), vec![0]].concat());
        for at in 0..decode(PUBLIC).len() {
            let mut changed = decode(PUBLIC);
            changed[at] ^= 1;
            wrong.push(changed);
        }
        for known in [Known::Whole(public()), Known::Identifier(identifier)] {
            let pinned = Pinned(known);
            assert_eq!(pinned.verify_raw_public_key(&decode(PUBLIC)), Ok(None));
            for key in &wrong {
                let refused = Err(PeerRejected::CertificateUnknown);
                assert_eq!(pinned.verify_raw_public_key(key), refused);
            }
        }
    }
}
