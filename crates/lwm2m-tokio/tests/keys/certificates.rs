//! Certificates for the tests, which are made as they run.
#![allow(dead_code)] // Each test has some of it.

use p256::ecdsa::signature::Signer;

use super::Keys;

/// The tags of DER (ITU-T X.690).
const BOOLEAN: u8 = 0x01;
const INTEGER: u8 = 0x02;
const BIT_STRING: u8 = 0x03;
const OCTET_STRING: u8 = 0x04;
const OBJECT_IDENTIFIER: u8 = 0x06;
const UTF8_STRING: u8 = 0x0C;
const GENERALIZED_TIME: u8 = 0x18;
const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;

/// What a certificate says before it is signed.
#[derive(Clone)]
pub struct Template {
    subject: String,
    public_key: Vec<u8>,
    from: &'static str,
    to: &'static str,
    /// Each with its header.
    extensions: Vec<Vec<u8>>,
}

impl Template {
    /// Of an endpoint with this Common Name, or without one when it is empty. It has no extensions.
    pub fn new(subject: &str, keys: &Keys) -> Self {
        Self {
            subject: subject.to_owned(),
            public_key: keys.public(),
            from: "20200101000000Z",
            to: "20991231235959Z",
            extensions: Vec::new(),
        }
    }

    /// The certificate, which its own key signs.
    pub fn self_signed(&self, keys: &Keys) -> Vec<u8> {
        self.signed_by(&self.subject, keys)
    }

    /// The certificate that an issuer with this name and these keys makes of it.
    pub fn signed_by(&self, issuer: &str, keys: &Keys) -> Vec<u8> {
        let private = keys.private();
        let (algorithm, signature): (&[u8], _) = if let Some(key) = scalar(&private, 32) {
            // ecdsa-with-SHA256 (RFC 5758, section 3.2).
            (&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 4, 3, 2], {
                let key = p256::ecdsa::SigningKey::from_slice(key).unwrap();
                Box::new(move |data: &[u8]| {
                    let signature: p256::ecdsa::Signature = key.sign(data);
                    signature.to_der().as_bytes().to_vec()
                }) as Box<dyn Fn(&[u8]) -> Vec<u8>>
            })
        } else {
            // ecdsa-with-SHA384.
            (&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 4, 3, 3], {
                let key = scalar(&private, 48).unwrap();
                let key = p384::ecdsa::SigningKey::from_slice(key).unwrap();
                Box::new(move |data: &[u8]| {
                    let signature: p384::ecdsa::Signature = key.sign(data);
                    signature.to_der().as_bytes().to_vec()
                })
            })
        };
        self.finished(issuer, algorithm, signature)
    }

    /// The same with any algorithm.
    pub fn finished(
        &self,
        issuer: &str,
        algorithm: &[u8],
        sign: impl Fn(&[u8]) -> Vec<u8>,
    ) -> Vec<u8> {
        let algorithm = tlv(SEQUENCE, &[&tlv(OBJECT_IDENTIFIER, &[algorithm])]);
        let time = |time: &str| tlv(GENERALIZED_TIME, &[time.as_bytes()]);
        let extensions: Vec<_> = self.extensions.iter().map(Vec::as_slice).collect();
        let extensions = match &extensions[..] {
            [] => Vec::new(),
            extensions => tlv(0xA3, &[&tlv(SEQUENCE, extensions)]),
        };
        let to_be_signed = tlv(
            SEQUENCE,
            &[
                // Version 3.
                &tlv(0xA0, &[&tlv(INTEGER, &[&[2]])]),
                &tlv(INTEGER, &[&[1]]),
                &algorithm,
                &name(issuer),
                &tlv(SEQUENCE, &[&time(self.from), &time(self.to)]),
                &name(&self.subject),
                &self.public_key,
                &extensions,
            ],
        );
        let signature = tlv(BIT_STRING, &[&[0], &sign(&to_be_signed)]);
        tlv(SEQUENCE, &[&to_be_signed, &algorithm, &signature])
    }

    /// An extension of `2.5.29`, with this last number (RFC 5280, section 4.2.1).
    pub fn extension(mut self, number: u8, critical: bool, value: &[u8]) -> Self {
        let critical = if critical {
            tlv(BOOLEAN, &[&[0xFF]])
        } else {
            Vec::new()
        };
        self.extensions.push(tlv(
            SEQUENCE,
            &[
                &tlv(OBJECT_IDENTIFIER, &[&[0x55, 0x1D, number]]),
                &critical,
                &tlv(OCTET_STRING, &[value]),
            ],
        ));
        self
    }

    /// Of an authority: Basic Constraints with the bit for it.
    pub fn authority(self) -> Self {
        let authority = tlv(BOOLEAN, &[&[0xFF]]);
        self.extension(19, true, &tlv(SEQUENCE, &[&authority]))
    }

    /// Makes it this long at least, with an extension that nobody knows.
    pub fn padded(self, length: usize) -> Self {
        self.extension(99, false, &vec![0; length])
    }
}

/// The private key in an ECPrivateKey (RFC 5915), which a OneAsymmetricKey also has, when it is this
/// long.
fn scalar(private: &[u8], length: u8) -> Option<&[u8]> {
    let before = [INTEGER, 1, 1, OCTET_STRING, length];
    let at = (private.windows(5)).position(|part| part == before)? + 5;
    private.get(at..at + usize::from(length))
}

fn tlv(tag: u8, contents: &[&[u8]]) -> Vec<u8> {
    let contents = contents.concat();
    let length = u16::try_from(contents.len()).unwrap();
    let [high, low] = length.to_be_bytes();
    let header = match length {
        0..=127 => vec![tag, low],
        128..=255 => vec![tag, 0x81, low],
        _ => vec![tag, 0x82, high, low],
    };
    [header, contents].concat()
}

/// A name with only a Common Name.
fn name(common_name: &str) -> Vec<u8> {
    if common_name.is_empty() {
        return tlv(SEQUENCE, &[]);
    }
    let common_name = tlv(UTF8_STRING, &[common_name.as_bytes()]);
    let attribute = [&tlv(OBJECT_IDENTIFIER, &[&[0x55, 4, 3]])[..], &common_name];
    tlv(SEQUENCE, &[&tlv(SET, &[&tlv(SEQUENCE, &attribute)])])
}
