//! Whose certificate it is.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use lwm2m_core::dtls::name_to_ask_for;
use x509_cert::{
    Certificate,
    der::{Error, oid::ObjectIdentifier},
    ext::pkix::{NameConstraints, SubjectAltName, name::GeneralName},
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

    /// The name to ask the server for. It is not there for an address (RFC 6066, section 3), nor for
    /// what is no DNS name.
    pub fn to_ask_for(&self) -> Option<&str> {
        match self {
            Self::Dns(name) => (name_to_ask_for(name).ok().flatten()).filter(|known| known == name),
            Self::Ip(_) => None,
        }
    }

    /// Whether it is neither a DNS name nor an address.
    pub fn is_malformed(&self) -> bool {
        matches!(self, Self::Dns(_)) && self.to_ask_for().is_none()
    }

    /// Whether the certificate is of this server, by a name that counts (RFC 7252, section
    /// 9.1.3.3). One with a wildcard in any name is of no server (RFC 7925, section 4.4.1).
    pub fn is_in(&self, certificate: &Certificate, forms: Forms) -> bool {
        let Ok(names) = names(certificate) else {
            return false;
        };
        if has_wildcard(certificate, &names) {
            return false;
        }
        let mut names = names.iter().filter(|name| forms.count(name));
        names.any(|name| match name {
            Name::Dns(name) | Name::Common(name) => self.is(name),
            Name::Uri(uri) => host(uri).is_some_and(|host| self.is(host)),
            Name::Ip(address) => *self == Self::Ip(*address),
        })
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

/// A name in a certificate that a server or a client can be known by.
enum Name {
    Dns(String),
    Ip(IpAddr),
    Uri(String),
    Common(String),
}

/// The names of whom the certificate is about. With a Subject Alternative Name they are in that, and
/// otherwise it is the one Common Name.
fn names(certificate: &Certificate) -> Result<Vec<Name>, Error> {
    let fields = certificate.tbs_certificate();
    let Some((_, names)) = fields.get_extension::<SubjectAltName>()? else {
        return Ok(common_name(certificate)
            .map(Name::Common)
            .into_iter()
            .collect());
    };
    let names = names.0.into_iter().filter_map(|name| match name {
        GeneralName::DnsName(name) => Some(Name::Dns(name.to_string())),
        GeneralName::UniformResourceIdentifier(uri) => Some(Name::Uri(uri.to_string())),
        GeneralName::IpAddress(bytes) => {
            let bytes = bytes.as_bytes();
            let v4 = <[u8; 4]>::try_from(bytes).map(|ip| Ipv4Addr::from(ip).into());
            let v6 = || <[u8; 16]>::try_from(bytes).map(|ip| Ipv6Addr::from(ip).into());
            v4.or_else(|_| v6()).ok().map(Name::Ip)
        }
        _ => None,
    });
    Ok(names.collect())
}

/// Whether there is a wildcard in a DNS name of the certificate, which these are the names of. The
/// Common Name can be one too, also where it does not count, and it can be any other text.
fn has_wildcard(certificate: &Certificate, names: &[Name]) -> bool {
    let is_dns_name = |name: &str| matches!(name_to_ask_for(&name.replace('*', "a")), Ok(Some(_)));
    let in_common_name =
        common_name(certificate).is_some_and(|name| name.contains('*') && is_dns_name(&name));
    in_common_name
        || names.iter().any(|name| match name {
            Name::Dns(name) => name.contains('*'),
            Name::Uri(uri) => host(uri).is_some_and(|host| host.contains('*')),
            Name::Ip(_) | Name::Common(_) => false,
        })
}

/// Which forms of names count in a certificate.
///
/// An authority can be allowed to sign only for some names (RFC 5280, section 4.2.1.10). Its
/// constraints are only compared with names of their own form, and one of any other form is valid.
/// But the same server can be named in several forms. So below such an authority a name only counts
/// in a form that its constraints are about, and that was compared with them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Forms {
    dns: bool,
    v4: bool,
    v6: bool,
    /// Those that constraints cannot confine here: webpki refuses all URIs when a constraint is about
    /// URIs, and does not know Common Names.
    others: bool,
}

impl Forms {
    /// Where nothing constrains names.
    pub const ALL: Self = Self {
        dns: true,
        v4: true,
        v6: true,
        others: true,
    };

    /// Those that still count below an authority with these constraints. Each authority on the way
    /// has to be about a form: otherwise one could widen what the one before it may do.
    pub fn below(self, constraints: &NameConstraints) -> Self {
        let subtrees = [
            &constraints.permitted_subtrees,
            &constraints.excluded_subtrees,
        ];
        let bases = || {
            let subtrees = subtrees.into_iter().flatten().flatten();
            subtrees.map(|subtree| &subtree.base)
        };
        // An address and its mask.
        let is_about = |length: usize| {
            bases().any(|base| {
                matches!(base, GeneralName::IpAddress(range) if range.as_bytes().len() == length)
            })
        };
        Self {
            dns: self.dns && bases().any(|base| matches!(base, GeneralName::DnsName(_))),
            v4: self.v4 && is_about(8),
            v6: self.v6 && is_about(32),
            others: false,
        }
    }

    /// The one place that decides whether anybody is known by a name.
    fn count(self, name: &Name) -> bool {
        match name {
            // Anything can be written as a DNS name, such as an address, which was then compared as
            // text.
            Name::Dns(name) => self.dns && (self.others || name_to_ask_for(name) == Ok(Some(name))),
            Name::Ip(IpAddr::V4(_)) => self.v4,
            Name::Ip(IpAddr::V6(_)) => self.v6,
            Name::Uri(_) | Name::Common(_) => self.others,
        }
    }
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

/// The names that a client can have an endpoint name from.
fn endpoint_names(certificate: &Certificate) -> Result<Vec<Name>, Error> {
    let mut names = names(certificate)?;
    names.retain(|name| !matches!(name, Name::Ip(_)));
    Ok(names)
}

/// The name of the client that it is about: see
/// [`Certificate::endpoint_name`](super::Certificate::endpoint_name).
pub fn endpoint_name(certificate: &Certificate) -> Option<String> {
    let mut names = endpoint_names(certificate).ok()?.into_iter();
    let (Some(Name::Dns(name) | Name::Uri(name) | Name::Common(name)), None) =
        (names.next(), names.next())
    else {
        return None;
    };
    (!name.is_empty() && !name.contains('*')).then_some(name)
}

/// Whether each name that a client can have an endpoint name from counts. The application reads them
/// from the certificate, which does not say what its authority may sign.
pub fn endpoint_names_count(certificate: &Certificate, forms: Forms) -> bool {
    endpoint_names(certificate).is_ok_and(|names| names.iter().all(|name| forms.count(name)))
}
