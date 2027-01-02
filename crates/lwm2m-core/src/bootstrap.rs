//! What a client and a bootstrap server both need: the parameters of a Bootstrap-Request, as its
//! Uri-Query options carry them (LwM2M Transport 1.1, section 6.4.2), and credentials.

mod handshake;

use alloc::{
    borrow::ToOwned,
    string::{String, ToString},
    vec::Vec,
};
use core::fmt;

use coap_lite::Packet;

pub use self::handshake::{CertificateUsage, HandshakeOptions, Matching};
use crate::{
    data::DataFormat,
    registration::{ENDPOINT, ParameterError, ProtocolVersion, add, find},
};

/// The Uri-Path of a Bootstrap-Request, and of a Bootstrap-Finish.
pub const BOOTSTRAP_PATH: &str = "bs";

const PREFERRED_FORMAT: &str = "pct";

/// The parameters of a Bootstrap-Request.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct BootstrapRequest {
    /// The client's name. LwM2M 1.0 requires it. From 1.1 on it may be left out when the server
    /// knows the client by its credentials.
    pub endpoint: Option<String>,
    /// The format the client prefers to be configured in: [`DataFormat::SenmlCbor`],
    /// [`DataFormat::SenmlJson`] or [`DataFormat::Tlv`]. LwM2M 1.0 does not have it.
    pub preferred_format: Option<DataFormat>,
}

impl BootstrapRequest {
    /// The parameters of a client that has no preference.
    pub fn new(endpoint: impl Into<String>) -> Self {
        Self {
            endpoint: Some(endpoint.into()),
            preferred_format: None,
        }
    }

    /// Adds the parameters to a Bootstrap-Request of a client that speaks this version. For 1.0
    /// that is only the name.
    pub fn write(
        &self,
        request: &mut Packet,
        version: ProtocolVersion,
    ) -> Result<(), ParameterError> {
        let is_1_0 = version == ProtocolVersion::V1_0;
        match &self.endpoint {
            Some(endpoint) => add(request, ENDPOINT, endpoint)?,
            None if is_1_0 => return Err(ParameterError::Missing(ENDPOINT)),
            None => {}
        }
        if let Some(format) = self.preferred_format
            && !is_1_0
        {
            if !is_for_bootstrap(format) {
                return Err(ParameterError::Invalid(PREFERRED_FORMAT));
            }
            let number = format.content_format().to_string();
            add(request, PREFERRED_FORMAT, &number)?;
        }
        Ok(())
    }

    /// Reads the parameters of a Bootstrap-Request, which does not say the client's version.
    pub fn read(request: &Packet) -> Result<Self, ParameterError> {
        let endpoint = find(request, ENDPOINT)?.map(str::to_owned);
        let preferred_format = find(request, PREFERRED_FORMAT)?.map(|number| {
            // The parser of numbers takes a sign.
            let valid = number.bytes().all(|byte| byte.is_ascii_digit());
            let number = valid.then(|| number.parse().ok()).flatten();
            let number = number.ok_or(ParameterError::Invalid(PREFERRED_FORMAT))?;
            DataFormat::from_content_format(number)
                .filter(|format| is_for_bootstrap(*format))
                .ok_or(ParameterError::UnsupportedFormat)
        });
        Ok(Self {
            endpoint,
            preferred_format: preferred_format.transpose()?,
        })
    }
}

/// Whether a client may prefer the format (LwM2M Core 1.1, table 6.1.7.1.-1).
fn is_for_bootstrap(format: DataFormat) -> bool {
    matches!(
        format,
        DataFormat::SenmlCbor | DataFormat::SenmlJson | DataFormat::Tlv
    )
}

/// How a client and a server prove who they are: the Security Mode of an instance of the Security
/// object (0), with what that needs (LwM2M Core 1.1, table E.1-2, and LwM2M Transport 1.1, section
/// 5.2.8).
///
/// The `Debug` output does not have the secret keys.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Credentials {
    /// Neither does, and nothing is encrypted (NoSec, 3).
    None,
    /// Both have the same key (0).
    PreSharedKey {
        /// What tells the server which key it is.
        identity: Vec<u8>,
        /// The key.
        key: Vec<u8>,
    },
    /// Each has a key pair, and knows the other's public key (1). The keys are in DER.
    RawPublicKey {
        /// The client's public key.
        public_key: Vec<u8>,
        /// The client's private key.
        private_key: Vec<u8>,
        /// The server's public key.
        server_public_key: Vec<u8>,
    },
    /// Each has a certificate (2). They and the key are in DER.
    Certificate {
        /// The client's certificate.
        certificate: Vec<u8>,
        /// The client's private key.
        private_key: Vec<u8>,
        /// The server's certificate, or what it is checked with.
        server_certificate: Vec<u8>,
    },
}

impl Credentials {
    /// The credentials in the resources 2 to 5 of an instance of the Security object: Security
    /// Mode, Public Key or Identity, Server Public Key and Secret Key.
    ///
    /// `None` when the mode is not one of these, or something that it needs is empty.
    pub fn from_resources(
        mode: i64,
        public_key: Vec<u8>,
        server_public_key: Vec<u8>,
        secret_key: Vec<u8>,
    ) -> Option<Self> {
        let is_whole = !public_key.is_empty() && !secret_key.is_empty();
        let knows_server = is_whole && !server_public_key.is_empty();
        match mode {
            0 if is_whole => Some(Self::PreSharedKey {
                identity: public_key,
                key: secret_key,
            }),
            1 if knows_server => Some(Self::RawPublicKey {
                public_key,
                private_key: secret_key,
                server_public_key,
            }),
            2 if knows_server => Some(Self::Certificate {
                certificate: public_key,
                private_key: secret_key,
                server_certificate: server_public_key,
            }),
            3 => Some(Self::None),
            _ => None,
        }
    }

    /// What [`from_resources`](Self::from_resources) reads: the mode, and the other three.
    pub fn to_resources(&self) -> (i64, [Vec<u8>; 3]) {
        let (mode, parts) = match self {
            Self::None => (3, [&[][..], &[], &[]]),
            Self::PreSharedKey { identity, key } => (0, [&identity[..], &[], key]),
            Self::RawPublicKey {
                public_key,
                private_key,
                server_public_key,
            } => (1, [&public_key[..], server_public_key, private_key]),
            Self::Certificate {
                certificate,
                private_key,
                server_certificate,
            } => (2, [&certificate[..], server_certificate, private_key]),
        };
        (mode, parts.map(<[u8]>::to_vec))
    }
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => f.write_str("None"),
            Self::PreSharedKey { identity, .. } => {
                write!(
                    f,
                    "PreSharedKey {{ identity: \"{}\", .. }}",
                    identity.escape_ascii()
                )
            }
            Self::RawPublicKey { .. } => f.write_str("RawPublicKey { .. }"),
            Self::Certificate { .. } => f.write_str("Certificate { .. }"),
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;

    use coap_lite::CoapOption;

    use super::*;
    use ParameterError::*;
    use ProtocolVersion::*;

    fn request(queries: &[&str]) -> Packet {
        let mut packet = Packet::new();
        for query in queries {
            packet.add_option(CoapOption::UriQuery, query.as_bytes().to_vec());
        }
        packet
    }

    fn written(
        parameters: &BootstrapRequest,
        version: ProtocolVersion,
    ) -> Result<Vec<String>, ParameterError> {
        let mut packet = Packet::new();
        parameters.write(&mut packet, version)?;
        let queries = packet.get_option(CoapOption::UriQuery).into_iter();
        let queries = queries.flatten().cloned();
        Ok(queries
            .map(|query| String::from_utf8(query).unwrap())
            .collect())
    }

    #[test]
    fn the_parameters_are_written_as_each_version_has_them() {
        let mut parameters = BootstrapRequest::new("dev");
        assert_eq!(written(&parameters, V1_1).unwrap(), ["ep=dev"]);
        parameters.preferred_format = Some(DataFormat::SenmlCbor);
        assert_eq!(written(&parameters, V1_1).unwrap(), ["ep=dev", "pct=112"]);
        assert_eq!(written(&parameters, V1_0).unwrap(), ["ep=dev"]);

        parameters.preferred_format = Some(DataFormat::Text);
        assert_eq!(written(&parameters, V1_1), Err(Invalid("pct")));
        parameters.endpoint = None;
        parameters.preferred_format = None;
        assert_eq!(written(&parameters, V1_1).unwrap(), [""; 0]);
        assert_eq!(written(&parameters, V1_0), Err(Missing("ep")));
    }

    #[test]
    fn the_parameters_are_read_and_unknown_ones_are_skipped() {
        let read = BootstrapRequest::read(&request(&["pct=11542", "foo=bar", "ep=dev"]));
        let mut expected = BootstrapRequest::new("dev");
        expected.preferred_format = Some(DataFormat::Tlv);
        assert_eq!(read, Ok(expected));
        let read = BootstrapRequest::read(&request(&[])).unwrap();
        assert_eq!((read.endpoint, read.preferred_format), (None, None));
    }

    #[test]
    fn credentials_are_what_their_resources_say() {
        let [a, b, c] = [b"a", b"b", b"c"].map(|part| part.to_vec());
        for mode in 0..=2 {
            let read = |parts: [&Vec<u8>; 3]| {
                let [public, server, secret] = parts.map(Clone::clone);
                Credentials::from_resources(mode, public, server, secret)
            };
            let credentials = read([&a, &b, &c]).unwrap();
            let server = if mode == 0 { Vec::new() } else { b.clone() };
            let parts = [a.clone(), server, c.clone()];
            assert_eq!(credentials.to_resources(), (mode, parts));
            let nothing = Vec::new();
            assert_eq!(read([&nothing, &b, &c]), None);
            assert_eq!(read([&a, &b, &nothing]), None);
            assert_eq!(read([&a, &nothing, &c]).is_some(), mode == 0);
        }
        let read = |mode| Credentials::from_resources(mode, Vec::new(), Vec::new(), Vec::new());
        assert_eq!(read(3), Some(Credentials::None));
        assert_eq!(read(4), None);
        assert_eq!(read(-1), None);
    }

    #[test]
    fn secret_keys_are_not_in_the_debug_output() {
        for mode in 0..=2 {
            let public = b"public".to_vec();
            let secret = b"SECRET".to_vec();
            let credentials =
                Credentials::from_resources(mode, public, b"server".to_vec(), secret).unwrap();
            let shown = format!("{credentials:?}");
            // As text and as the numbers of its bytes.
            assert!(
                !shown.contains("SECRET") && !shown.contains("83"),
                "{shown}"
            );
        }
    }

    #[test]
    fn malformed_parameters_are_refused() {
        for (queries, error) in [
            (&["ep="][..], Invalid("ep")),
            (&["ep=a", "ep=b"], Repeated("ep")),
            (&["ep=a", "pct"], Invalid("pct")),
            (&["ep=a", "pct=+112"], Invalid("pct")),
            (&["ep=a", "pct=70000"], Invalid("pct")),
            (&["ep=a", "pct=0"], UnsupportedFormat),
            (&["ep=a", "pct=11544"], UnsupportedFormat),
        ] {
            let read = BootstrapRequest::read(&request(queries));
            assert_eq!(read, Err(error), "{queries:?}");
        }
    }
}
