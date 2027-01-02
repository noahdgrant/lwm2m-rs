use alloc::{string::String, vec::Vec};

/// How a client checks its server in the handshake of DTLS, what it asks for and what it
/// offers: the resources 13 to 16 of an instance of the Security object (0), beside its
/// [`Credentials`](super::Credentials) (LwM2M Core 1.1, table E.1-2). LwM2M 1.0 has none of them, and
/// is as the default.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct HandshakeOptions {
    /// What the Server Public Key is (Matching Type, 13).
    pub matching: Matching,
    /// The name that the client asks the server for, with every kind of credentials, and that has to
    /// be in its certificate (SNI, 14). It is a DNS name (RFC 6066, section 3), and anyone on the way
    /// can read it.
    ///
    /// Without it that is the host of the server's URI. The drivers of this project then ask for that
    /// with certificates only (LwM2M Transport 1.1, section 5.2.8.3). RFC 7252, section 9.1.3, says that
    /// devices should support this with the others too, so that a host with several servers knows which
    /// keys to use: a server that needs it has its name here.
    pub server_name: Option<String>,
    /// What the Server Public Key is for (Certificate Usage, 15).
    pub usage: CertificateUsage,
    /// The only cipher suites to offer, by their numbers in the registry of IANA: 0xC0A8 is
    /// TLS_PSK_WITH_AES_128_CCM_8 (DTLS/TLS Ciphersuite, 16). When it is empty, the client offers
    /// all that it has.
    pub cipher_suites: Vec<u16>,
}

/// What is in the Server Public Key of an instance of the Security object (LwM2M Core 1.1, table
/// E.1-2, resource 13).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Matching {
    /// The certificate or the public key itself (0).
    #[default]
    Exact,
    /// Its hash with SHA-256 (1).
    Sha256,
    /// Its hash with SHA-384 (2).
    Sha384,
    /// Its hash with SHA-512 (3).
    Sha512,
}

/// What the certificate or the public key in the Server Public Key of an instance of the Security
/// object is for (LwM2M Transport 1.1, section 5.2.8.7).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CertificateUsage {
    /// It is of an authority that has to be among those that lead from the server's certificate to
    /// an authority that the client trusts in any case ("CA constraint", 0).
    CaConstraint,
    /// It is the server's own, which also has to lead to an authority that the client trusts in any
    /// case ("service certificate constraint", 1).
    ServiceCertificateConstraint,
    /// It is of the authority that the server's certificate has to lead to ("trust anchor
    /// assertion", 2).
    TrustAnchorAssertion,
    /// It is the server's own, and it does not matter who signed it ("domain-issued certificate",
    /// 3). LwM2M 1.0 has only this.
    ///
    /// With this and with the second, a certificate of which only the key is known also has to have the
    /// name of the server (section 5.2.8.3).
    #[default]
    DomainIssuedCertificate,
}

impl Matching {
    const ALL: [Self; 4] = [Self::Exact, Self::Sha256, Self::Sha384, Self::Sha512];

    /// The one with this number.
    pub fn from_number(number: u64) -> Option<Self> {
        Self::ALL.get(usize::try_from(number).ok()?).copied()
    }

    /// Its number.
    pub fn number(self) -> u64 {
        self as u64
    }
}

impl CertificateUsage {
    const ALL: [Self; 4] = [
        Self::CaConstraint,
        Self::ServiceCertificateConstraint,
        Self::TrustAnchorAssertion,
        Self::DomainIssuedCertificate,
    ];

    /// The one with this number.
    pub fn from_number(number: u64) -> Option<Self> {
        Self::ALL.get(usize::try_from(number).ok()?).copied()
    }

    /// Its number.
    pub fn number(self) -> u64 {
        self as u64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_numbers_are_those_of_the_specification() {
        for number in 0..4 {
            let matching = Matching::from_number(number).unwrap();
            assert_eq!(matching.number(), number);
            let usage = CertificateUsage::from_number(number).unwrap();
            assert_eq!(usage.number(), number);
        }
        for number in [4, 256, 1 << 32, u64::MAX] {
            assert_eq!(Matching::from_number(number), None);
            assert_eq!(CertificateUsage::from_number(number), None);
        }
        assert_eq!(Matching::Sha384.number(), 2);
        assert_eq!(CertificateUsage::CaConstraint.number(), 0);
        assert_eq!(CertificateUsage::TrustAnchorAssertion.number(), 2);
        let default = HandshakeOptions::default();
        assert_eq!((default.matching.number(), default.usage.number()), (0, 3));
    }
}
