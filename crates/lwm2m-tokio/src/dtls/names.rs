//! Whose certificate it is.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use x509_cert::{
    Certificate,
    der::{Error, oid::ObjectIdentifier},
    ext::pkix::{SubjectAltName, name::GeneralName},
};

/// id-at-commonName (RFC 5280, appendix A.1).
const COMMON_NAME: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.3");

/// The server that a client wants: what has to be in its certificate (LwM2M Transport 1.1, section
/// 5.2.8.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ServerName {
    /// Without a dot at its end.
    Dns(String),
    Ip(IpAddr),
}

impl ServerName {
    /// `host` is as a URI has it, so an IPv6 address may be in brackets.
    pub fn new(host: &str) -> Self {
        let address = host
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'));
        // The scope of a link-local address is of this device only.
        let address = address.unwrap_or(host).split('%').next();
        match address.unwrap_or_default().parse() {
            Ok(address) => Self::Ip(address),
            Err(_) => Self::Dns(host.strip_suffix('.').unwrap_or(host).to_owned()),
        }
    }

    /// The name to ask the server for, which cannot be an address (RFC 6066, section 3).
    pub fn to_ask_for(&self) -> Option<&str> {
        match self {
            Self::Dns(name) => Some(name),
            Self::Ip(_) => None,
        }
    }

    /// Whether it is a DNS name that one can ask for: its labels have letters, digits and hyphens,
    /// and also underscores, which some networks have.
    pub fn is_dns_name(&self) -> bool {
        let is_label = |label: &str| {
            let known = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_');
            (1..=63).contains(&label.len()) && label.bytes().all(known)
        };
        self.to_ask_for()
            .is_some_and(|name| name.len() <= 253 && name.split('.').all(is_label))
    }

    /// Whether the certificate is of this server. With a Subject Alternative Name only that counts,
    /// and otherwise the one Common Name (RFC 7252, section 9.1.3.3). A wildcard is of no server
    /// (RFC 7925, section 4.4.1).
    pub fn is_in(&self, certificate: &Certificate) -> bool {
        match alternative_names(certificate) {
            Ok(Some(names)) => names.iter().any(|name| match name {
                GeneralName::DnsName(name) => self.is(name.as_ref()),
                GeneralName::IpAddress(bytes) => {
                    let address = bytes.as_bytes();
                    let address = (<[u8; 4]>::try_from(address)
                        .map(|ip| Ipv4Addr::from(ip).into()))
                    .or_else(|_| <[u8; 16]>::try_from(address).map(|ip| Ipv6Addr::from(ip).into()));
                    address.is_ok_and(|address| *self == Self::Ip(address))
                }
                GeneralName::UniformResourceIdentifier(uri) => {
                    host(uri.as_ref()).is_some_and(|host| self.is(host))
                }
                _ => false,
            }),
            Ok(None) => common_name(certificate).is_some_and(|name| self.is(&name)),
            Err(_) => false,
        }
    }

    fn is(&self, name: &str) -> bool {
        match (self, Self::new(name)) {
            (Self::Dns(wanted), Self::Dns(name)) => wanted.eq_ignore_ascii_case(&name),
            (Self::Ip(wanted), Self::Ip(address)) => *wanted == address,
            _ => false,
        }
    }
}

/// The host of a CoAP URI, which is what the URI of a server is.
fn host(uri: &str) -> Option<&str> {
    let (scheme, rest) = uri.split_once("://")?;
    if !["coap", "coaps"]
        .iter()
        .any(|known| scheme.eq_ignore_ascii_case(known))
    {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next()?;
    let end = authority.rfind(']').map_or(0, |end| end + 1);
    let port = authority.get(end..)?.find(':');
    authority.get(..port.map_or(authority.len(), |port| end + port))
}

fn alternative_names(certificate: &Certificate) -> Result<Option<Vec<GeneralName>>, Error> {
    let extension = certificate
        .tbs_certificate()
        .get_extension::<SubjectAltName>()?;
    Ok(extension.map(|(_, names)| names.0))
}

/// The Common Name of whom it is about, if there is exactly one.
pub fn common_name(certificate: &Certificate) -> Option<String> {
    let subject = certificate.tbs_certificate().subject();
    if subject
        .iter()
        .filter(|part| part.oid == COMMON_NAME)
        .count()
        != 1
    {
        return None;
    }
    Some(subject.common_name().ok()??.value().into_owned())
}

/// The name of the client that it is about: see
/// [`Certificate::endpoint_name`](super::Certificate::endpoint_name).
pub fn endpoint_name(certificate: &Certificate) -> Option<String> {
    let name = match alternative_names(certificate).ok()? {
        Some(names) => {
            let mut names = names.into_iter().filter_map(|name| match name {
                GeneralName::DnsName(name) => Some(name.to_string()),
                GeneralName::UniformResourceIdentifier(uri) => Some(uri.to_string()),
                _ => None,
            });
            let name = names.next()?;
            if names.next().is_some() {
                return None;
            }
            name
        }
        None => common_name(certificate)?,
    };
    (!name.is_empty() && !name.contains('*')).then_some(name)
}

/// Whether it has a Subject Alternative Name.
pub fn has_alternative_names(certificate: &Certificate) -> bool {
    !matches!(alternative_names(certificate), Ok(None))
}
