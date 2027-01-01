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
const GENERALIZED_TIME: u8 = 0x18;
pub const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;

/// The tags of text in a name (RFC 5280, section 4.1.2.4).
pub const UTF8_STRING: u8 = 0x0C;
pub const PRINTABLE_STRING: u8 = 0x13;
pub const TELETEX_STRING: u8 = 0x14;
pub const IA5_STRING: u8 = 0x16;

/// The types of attributes in a name, without tag and length (RFC 5280, appendix A.1).
pub const COMMON_NAME: &[u8] = &[0x55, 4, 3];
pub const COUNTRY: &[u8] = &[0x55, 4, 6];
pub const ORGANIZATION: &[u8] = &[0x55, 4, 10];
pub const ORGANIZATIONAL_UNIT: &[u8] = &[0x55, 4, 11];
pub const DOMAIN_COMPONENT: &[u8] = &[9, 0x92, 0x26, 0x89, 0x93, 0xF2, 0x2C, 0x64, 1, 25];

/// The bits of a Key Usage for a signature of what is no certificate, and for one of a certificate
/// (RFC 5280, section 4.2.1.3).
pub const SIGNS: u8 = 0x80;
pub const SIGNS_CERTIFICATES: u8 = 0x04;

/// The last number of what an Extended Key Usage can say (RFC 5280, section 4.2.1.12).
pub const SERVER_AUTH: u8 = 1;
pub const CLIENT_AUTH: u8 = 2;

/// The tags of the names in a Subject Alternative Name (RFC 5280, section 4.2.1.6).
pub const DNS_NAME: u8 = 0x82;
pub const DIRECTORY_NAME: u8 = 0xA4;
pub const URI: u8 = 0x86;
pub const IP_ADDRESS: u8 = 0x87;

/// ecdsa-with-SHA256, ecdsa-with-SHA384 and ecdsa-with-SHA512 (RFC 5758, section 3.2).
pub const ECDSA_SHA256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 4, 3, 2];
pub const ECDSA_SHA384: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 4, 3, 3];
pub const ECDSA_SHA512: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 4, 3, 4];

/// What a certificate says before it is signed.
#[derive(Clone)]
pub struct Template {
    serial_number: u8,
    /// In DER.
    subject: Vec<u8>,
    public_key: Vec<u8>,
    from: &'static str,
    to: &'static str,
    /// Each with its header.
    extensions: Vec<Vec<u8>>,
}

impl Template {
    /// Of an endpoint with this Common Name, or with one for each line. It has no extensions.
    pub fn new(subject: &str, keys: &Keys) -> Self {
        Self {
            serial_number: 1,
            subject: name(subject),
            public_key: keys.public(),
            from: "20200101000000Z",
            to: "20991231235959Z",
            extensions: Vec::new(),
        }
    }

    /// The certificate, which its own key signs.
    pub fn self_signed(&self, keys: &Keys) -> Vec<u8> {
        self.signed_as(&self.subject, keys)
    }

    /// With this public key, in DER.
    pub fn with_public_key(self, public_key: Vec<u8>) -> Self {
        Self { public_key, ..self }
    }

    /// With this serial number, which is 1 without it.
    pub fn numbered(self, serial_number: u8) -> Self {
        Self {
            serial_number,
            ..self
        }
    }

    /// With this name, which [`directory_name`] makes.
    pub fn called(self, subject: &[u8]) -> Self {
        let subject = subject.to_vec();
        Self { subject, ..self }
    }

    /// The certificate that an issuer with this name and these keys makes of it.
    pub fn signed_by(&self, issuer: &str, keys: &Keys) -> Vec<u8> {
        self.signed_as(&name(issuer), keys)
    }

    /// The same with the name of the issuer in DER.
    pub fn signed_as(&self, issuer: &[u8], keys: &Keys) -> Vec<u8> {
        let private = keys.private();
        let (algorithm, signature): (&[u8], _) = if let Some(key) = scalar(&private, 32) {
            (ECDSA_SHA256, {
                let key = p256::ecdsa::SigningKey::from_slice(key).unwrap();
                Box::new(move |data: &[u8]| {
                    let signature: p256::ecdsa::Signature = key.sign(data);
                    signature.to_der().as_bytes().to_vec()
                }) as Box<dyn Fn(&[u8]) -> Vec<u8>>
            })
        } else {
            (ECDSA_SHA384, {
                let key = scalar(&private, 48).unwrap();
                let key = p384::ecdsa::SigningKey::from_slice(key).unwrap();
                Box::new(move |data: &[u8]| {
                    let signature: p384::ecdsa::Signature = key.sign(data);
                    signature.to_der().as_bytes().to_vec()
                })
            })
        };
        self.finished_as(issuer, algorithm, signature)
    }

    /// The same with any algorithm.
    pub fn finished(
        &self,
        issuer: &str,
        algorithm: &[u8],
        sign: impl Fn(&[u8]) -> Vec<u8>,
    ) -> Vec<u8> {
        self.finished_as(&name(issuer), algorithm, sign)
    }

    fn finished_as(
        &self,
        issuer: &[u8],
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
                &tlv(INTEGER, &[&[self.serial_number]]),
                &algorithm,
                issuer,
                &tlv(SEQUENCE, &[&time(self.from), &time(self.to)]),
                &self.subject,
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

    /// The same, of one that can have so many authorities below it.
    pub fn authority_over(self, authorities: u8) -> Self {
        let authority = tlv(BOOLEAN, &[&[0xFF]]);
        let below = tlv(INTEGER, &[&[authorities]]);
        self.extension(19, true, &tlv(SEQUENCE, &[&authority, &below]))
    }

    /// With this Key Usage.
    pub fn usage(self, bits: u8) -> Self {
        let unused = u8::try_from(bits.trailing_zeros()).unwrap();
        self.extension(15, true, &tlv(BIT_STRING, &[&[unused, bits]]))
    }

    /// With an Extended Key Usage that says only this.
    pub fn purpose(self, purpose: u8) -> Self {
        let purpose = [0x2B, 6, 1, 5, 5, 7, 3, purpose];
        let purpose = tlv(OBJECT_IDENTIFIER, &[&purpose]);
        self.extension(37, false, &tlv(SEQUENCE, &[&purpose]))
    }

    /// With a Subject Alternative Name that has these, each with its tag.
    pub fn names(self, names: &[(u8, &[u8])]) -> Self {
        let names: Vec<_> = names.iter().map(|(tag, name)| tlv(*tag, &[name])).collect();
        let names: Vec<_> = names.iter().map(Vec::as_slice).collect();
        self.extension(17, false, &tlv(SEQUENCE, &names))
    }

    /// Of an authority that can only sign for this DNS name and those below it.
    pub fn only_for(self, name: &str) -> Self {
        self.constrained(&[(DNS_NAME, name.as_bytes())], &[])
    }

    /// Of an authority with name constraints: the names that it may sign for, and those that it may
    /// not (RFC 5280, section 4.2.1.10). Each has its tag, and an address has its mask.
    pub fn constrained(self, permitted: &[(u8, &[u8])], excluded: &[(u8, &[u8])]) -> Self {
        let subtrees = |tag, names: &[(u8, &[u8])]| {
            let names: Vec<_> = (names.iter())
                .map(|(form, name)| tlv(SEQUENCE, &[&tlv(*form, &[name])]))
                .collect();
            let names: Vec<_> = names.iter().map(Vec::as_slice).collect();
            if names.is_empty() {
                Vec::new()
            } else {
                tlv(tag, &names)
            }
        };
        let both = [&subtrees(0xA0, permitted)[..], &subtrees(0xA1, excluded)];
        self.extension(30, true, &tlv(SEQUENCE, &both))
    }

    /// Valid between these times, such as `20200101000000Z`.
    pub fn valid(self, from: &'static str, to: &'static str) -> Self {
        Self { from, to, ..self }
    }

    /// Makes it this long at least, with an extension that nobody knows.
    pub fn padded(self, length: usize) -> Self {
        self.extension(99, false, &vec![0; length])
    }
}

/// The private key in an ECPrivateKey (RFC 5915), which a OneAsymmetricKey also has, when it is this
/// long.
pub fn scalar(private: &[u8], length: u8) -> Option<&[u8]> {
    let before = [INTEGER, 1, 1, OCTET_STRING, length];
    let at = (private.windows(5)).position(|part| part == before)? + 5;
    private.get(at..at + usize::from(length))
}

/// A value in DER.
pub fn tlv(tag: u8, contents: &[&[u8]]) -> Vec<u8> {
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

/// A name with only a Common Name, or with one for each line.
pub fn name(common_names: &str) -> Vec<u8> {
    let parts: Vec<_> = (common_names.lines())
        .map(|name| [(COMMON_NAME, UTF8_STRING, name.as_bytes())])
        .collect();
    let parts: Vec<_> = parts.iter().map(|part| &part[..]).collect();
    directory_name(&parts)
}

/// The type of an attribute, and the tag and the bytes of its value.
pub type Attribute<'a> = (&'a [u8], u8, &'a [u8]);

/// A name in DER, of relative names that have one attribute or more each (RFC 5280, section 4.1.2.4).
pub fn directory_name(parts: &[&[Attribute<'_>]]) -> Vec<u8> {
    let parts: Vec<_> = (parts.iter())
        .map(|part| {
            let attributes = part.iter().map(|(attribute, tag, value)| {
                let attribute = tlv(OBJECT_IDENTIFIER, &[attribute]);
                tlv(SEQUENCE, &[&attribute, &tlv(*tag, &[value])])
            });
            let mut attributes: Vec<_> = attributes.collect();
            // A set is in order in DER.
            attributes.sort();
            tlv(SET, &[&attributes.concat()])
        })
        .collect();
    tlv(SEQUENCE, &[&parts.concat()])
}
