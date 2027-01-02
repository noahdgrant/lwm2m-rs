//! The identifier of a raw public key.

use alloc::vec::Vec;
use core::{error, fmt};

use sha2::{Digest, Sha256};

/// A hash of a raw public key, which is a SubjectPublicKeyInfo in DER, in the binary format of RFC 6920,
/// section 6. It is what a barcode on a device or a list from its factory can have in place of the key
/// (RFC 7252, section 9.1.3.2.1).
///
/// A key has another identifier with its point compressed than uncompressed, as these are not the same bytes.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PublicKeyIdentifier {
    suite: u8,
    /// With zeros after what the suite has of it.
    hash: [u8; 32],
}

impl PublicKeyIdentifier {
    /// Takes `sha-256-120`, which is 16 bytes, and the longer `sha-256-128` and `sha-256`. Everything else is
    /// an error, also the shorter ones, which RFC 7252 does not recommend.
    pub fn new(binary: &[u8]) -> Result<Self, NoPublicKeyIdentifier> {
        let (header, known) = binary.split_first().ok_or(NoPublicKeyIdentifier)?;
        // The two highest bits are reserved, and ignored (RFC 6920, section 6).
        let suite = header & 0x3f;
        if length(suite) != Some(known.len()) {
            return Err(NoPublicKeyIdentifier);
        }
        let mut hash = [0; 32];
        hash.iter_mut()
            .zip(known)
            .for_each(|(to, from)| *to = *from);
        Ok(Self { suite, hash })
    }

    /// That with all of this SHA-256 hash of a public key in DER, as an account has with the Matching Type 1
    /// (`/0/x/13`).
    pub fn of_hash(hash: [u8; 32]) -> Self {
        Self {
            suite: SHA_256,
            hash,
        }
    }

    /// The identifier `sha-256-120` of a public key in DER, to look for it among those that are known.
    pub fn sha_256_120(public_key: &[u8]) -> Self {
        Self::with_suite(SHA_256_120, public_key)
    }

    fn with_suite(suite: u8, public_key: &[u8]) -> Self {
        let mut hash: [u8; 32] = Sha256::digest(public_key).into();
        let length = length(suite).unwrap_or(0);
        hash.iter_mut().skip(length).for_each(|byte| *byte = 0);
        Self { suite, hash }
    }

    /// Whether it is that of this public key in DER.
    pub fn is_of(&self, public_key: &[u8]) -> bool {
        Self::with_suite(self.suite, public_key) == *self
    }

    /// The identifier in the binary format.
    pub fn to_bytes(&self) -> Vec<u8> {
        let hash = self.hash.iter().take(length(self.suite).unwrap_or(0));
        [self.suite].iter().chain(hash).copied().collect()
    }
}

impl fmt::Debug for PublicKeyIdentifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PublicKeyIdentifier(")?;
        for byte in self.to_bytes() {
            write!(f, "{byte:02x}")?;
        }
        f.write_str(")")
    }
}

const SHA_256: u8 = 1;
const SHA_256_120: u8 = 3;

/// How many bytes of the hash an identifier has (RFC 6920, section 9.4).
const fn length(suite: u8) -> Option<usize> {
    match suite {
        SHA_256 => Some(32),
        2 => Some(16),
        SHA_256_120 => Some(15),
        _ => None,
    }
}

/// These bytes are no identifier of a public key, or too short a one: see [`PublicKeyIdentifier::new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoPublicKeyIdentifier;

impl fmt::Display for NoPublicKeyIdentifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("not an identifier of a public key with 120 bits or more")
    }
}

impl error::Error for NoPublicKeyIdentifier {}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;
    use core::str;

    use super::*;

    fn bytes(hex: &str) -> Vec<u8> {
        let hex: Vec<u8> = hex.bytes().filter(u8::is_ascii_hexdigit).collect();
        let byte = |two: &[u8]| u8::from_str_radix(str::from_utf8(two).unwrap(), 16).unwrap();
        hex.chunks(2).map(byte).collect()
    }

    /// RFC 6920, section 8.2.
    #[test]
    fn a_public_key_has_the_identifier_of_the_rfc() {
        let key = bytes(
            "30820122300d06092a864886f70d01010105000382010f003082010a0282010100a25f83da9bd9f17a3a3667bafd5a94
             0ecf16d55a553a5ed403b1658e6dcfa3b7dba4e7cc0f52c67d351dc468c2bd7b9ddbe40ad710cdf95320ee0dd7566e5b
             7aae2c5f830a193c725896d686e80ee694eb5cf2903ef3a88a8856b6cd3638762297b16b3c9c07f34f9708a1bc29389b
             81062b7460387a932f39be1234096e0b5710b7a37bf2c6eed6c1e5ecaec59c8314f46b58e2def2ffc97707e3f34c97cf
             1a289e38a1b3934175a1a4763f4d78d744d61ae3cee25dc5784cb531222ec74b8c6f56785ca1c4c01dcae5b944d7e990
             9cbceeb0a2b1dcda6da00ff6ad1e2c12a2a766603e36d49141c2f2e769392c9dd2dfb5a34495487c876489ddbf0501ee
             dd0203010001",
        );
        let identifier = bytes("0353 2690 57e1 2fe2 b74b a07c 8925 60a2");
        assert_eq!(
            PublicKeyIdentifier::sha_256_120(&key).to_bytes(),
            identifier
        );
        assert!(PublicKeyIdentifier::new(&identifier).unwrap().is_of(&key));
    }

    #[test]
    fn an_identifier_is_as_long_as_its_kind_says_and_not_short() {
        let key = *b"a key in DER";
        let hash = Sha256::digest(key);
        for (suite, length) in [(1, 32), (2, 16), (3, 15)] {
            let of = |length: usize| [&[suite], &hash[..length]].concat();
            let identifier = PublicKeyIdentifier::new(&of(length)).unwrap();
            assert!(identifier.is_of(&key));
            assert!(!identifier.is_of(&key[1..]));
            // What is reserved says nothing.
            let mut reserved = of(length);
            reserved[0] |= 0xc0;
            assert_eq!(PublicKeyIdentifier::new(&reserved).unwrap(), identifier);
            assert!(PublicKeyIdentifier::new(&of(length - 1)).is_err());
            assert!(PublicKeyIdentifier::new(&[&of(length)[..], &[0]].concat()).is_err());
        }
        let whole = PublicKeyIdentifier::of_hash(hash.into());
        assert_eq!(
            Ok(whole),
            PublicKeyIdentifier::new(&[&[1], &hash[..]].concat())
        );
        assert!(whole.is_of(&key));
        // The shorter ones, and what is not known.
        for (suite, length) in [(0, 15), (4, 12), (5, 8), (6, 4), (7, 32), (63, 15)] {
            let identifier = [&[suite], &hash[..length]].concat();
            assert!(PublicKeyIdentifier::new(&identifier).is_err());
        }
        assert!(PublicKeyIdentifier::new(&[]).is_err());
        assert!(PublicKeyIdentifier::new(&[3]).is_err());
    }
}
