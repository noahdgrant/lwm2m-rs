use alloc::{borrow::Cow, string::String, vec::Vec};
use core::net::{Ipv4Addr, Ipv6Addr};

use lwm2m_core::coap::{CoapOption, Packet};

/// The most bytes that an option of a URI can have (RFC 7252, section 5.10).
const MAX_OPTION: usize = 255;

/// The URI of a server, in its parts (RFC 7252, section 6). It is for what connects to the server of a
/// [`SecurityAccount`](crate::objects::SecurityAccount).
///
/// Percent-encoding is decoded. The path and the query are not here: the client puts them in its
/// requests, when it knows the URI ([`Client::set_server_uri`](crate::Client::set_server_uri)).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ServerUri<'a> {
    /// As it stands in the URI, such as `coaps`. It is the same in upper case.
    pub scheme: &'a str,
    /// A name or an address. An IPv6 address has no brackets, and nothing else has a colon.
    pub host: Cow<'a, str>,
    /// `None` for the one of the scheme, which is 5683 for `coap` and 5684 for `coaps`. It is never 0.
    pub port: Option<u16>,
    destination: Destination,
}

impl<'a> ServerUri<'a> {
    /// `None` when it is not one: it is not absolute, has a fragment or no host, or has a user.
    pub fn parse(uri: &'a str) -> Option<Self> {
        let (scheme, rest) = uri.split_once("://")?;
        if scheme.is_empty() || rest.contains('#') {
            return None;
        }
        let (rest, query) = match rest.split_once('?') {
            Some((rest, query)) => (rest, Some(query)),
            None => (rest, None),
        };
        let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
        let (host, port, host_option) = match authority.strip_prefix('[') {
            Some(rest) => {
                let (host, port) = rest.split_once(']')?;
                host.parse::<Ipv6Addr>().ok()?;
                let port = match port {
                    "" => port,
                    _ => port.strip_prefix(':')?,
                };
                (Cow::Borrowed(host), port, None)
            }
            None => {
                let (host, port) = authority.split_once(':').unwrap_or((authority, ""));
                if host.contains(['@', '[', ']']) {
                    return None;
                }
                let host_option = option_for(host);
                let host = decode(host)?;
                // What connects would take the colon for that of a port, or of an IPv6 address.
                if host.is_empty() || host.contains(':') {
                    return None;
                }
                (host, port, host_option)
            }
        };
        let port = match port {
            "" => None,
            // The parser of numbers takes a sign.
            _ if !port.bytes().all(|byte| byte.is_ascii_digit()) => return None,
            _ => Some(port.parse().ok().filter(|port| *port != 0)?),
        };
        let option = |value| {
            let value = decode(value)?.into_owned();
            (value.len() <= MAX_OPTION).then_some(value)
        };
        let mut segments = Vec::new();
        for segment in path.split('/') {
            // Neither may be in an option (RFC 7252, section 5.10.1).
            match option(segment)? {
                dot if dot == "." => {}
                dots if dots == ".." => {
                    segments.pop();
                }
                segment => segments.push(segment),
            }
        }
        // That of a slash at the end, where the path goes on.
        segments.pop_if(|last| last.is_empty());
        let query = query.map(|query| query.split('&').map(option).collect());
        Some(Self {
            scheme,
            host,
            port,
            destination: Destination {
                host: host_option,
                path: segments,
                query: query.unwrap_or(Some(Vec::new()))?,
                is_secure: is_secure(scheme),
            },
        })
    }
}

/// A part of a URI without its percent-encoding. `None` when that is wrong, or is not UTF-8.
fn decode(part: &str) -> Option<Cow<'_, str>> {
    if !part.contains('%') {
        return Some(Cow::Borrowed(part));
    }
    let mut value = Vec::new();
    let mut parts = part.split('%');
    value.extend_from_slice(parts.next()?.as_bytes());
    for part in parts {
        let (code, rest) = part.split_at_checked(2)?;
        if !code.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return None;
        }
        value.push(u8::from_str_radix(code, 16).ok()?);
        value.extend_from_slice(rest.as_bytes());
    }
    Some(Cow::Owned(String::from_utf8(value).ok()?))
}

/// What the URI of the server has each request say (RFC 7252, section 6.4).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Destination {
    host: Option<String>,
    /// Where the paths of LwM2M, such as `/rd`, are below.
    path: Vec<String>,
    query: Vec<String>,
    /// Whether a security protocol says who the device is. What nobody has said is not so.
    is_secure: bool,
}

/// Whether this is the scheme of a URI over DTLS or TLS.
fn is_secure(scheme: &str) -> bool {
    let secure = scheme.get(..5);
    secure.is_some_and(|secure| secure.eq_ignore_ascii_case("coaps"))
}

impl Destination {
    /// Nothing for what is no URI of a server.
    pub(crate) fn of(uri: &str) -> Self {
        let scheme = uri.split_once("://").map(|(scheme, _)| scheme);
        Self {
            is_secure: scheme.is_some_and(is_secure),
            ..ServerUri::parse(uri).map_or_else(Self::default, |parts| parts.destination)
        }
    }

    /// Whether the server can know who the device is. It may leave out its name only when the security
    /// protocol gives the server the same (LwM2M Core 1.1.1, section 7.3.1). LwM2M 1.0 always has it.
    pub(crate) fn knows(&self, name: Option<&str>) -> bool {
        self.is_secure || name.is_some()
    }

    /// The same security, and only this host.
    pub(crate) fn with_host(&self, host: &str) -> Self {
        Self {
            host: option_for(host),
            is_secure: self.is_secure,
            ..Self::default()
        }
    }

    pub(crate) fn set_secure(&mut self, is_secure: bool) {
        self.is_secure = is_secure;
    }

    /// Has a request say which host it is for.
    pub(crate) fn set_host(&self, request: &mut Packet) {
        if let Some(host) = &self.host {
            request.add_option(CoapOption::UriHost, host.as_bytes().to_vec());
        }
    }

    /// Puts the path of a request below that of the URI, and has it start with its query. It is for
    /// those to a path that the specification has, and not to one that the server gave, which is
    /// whole.
    pub(crate) fn set_base(&self, request: &mut Packet) {
        for (option, base) in [
            (CoapOption::UriPath, &self.path),
            (CoapOption::UriQuery, &self.query),
        ] {
            if base.is_empty() {
                continue;
            }
            let own = request.get_option(option).cloned().unwrap_or_default();
            let base = base.iter().map(|value| value.as_bytes().to_vec());
            request.set_option(option, base.chain(own).collect());
        }
    }
}

/// The value of the Uri-Host option for this host of a URI: in lower case, and then with its
/// percent-encoding decoded (RFC 7252, section 6.4). `None` for an address, which is the default (section
/// 5.10.1), and for what is no host.
fn option_for(host: &str) -> Option<String> {
    // Only an IPv6 address has a colon.
    if host.contains(':') || host.parse::<Ipv4Addr>().is_ok() {
        return None;
    }
    let value = decode(&host.to_ascii_lowercase())?.into_owned();
    (1..=MAX_OPTION).contains(&value.len()).then_some(value)
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use alloc::string::ToString;

    #[test]
    fn a_uri_says_where_a_server_is_and_what_its_requests_say() {
        for (uri, host, port, path, query) in [
            ("coap://example.com", "example.com", None, "", ""),
            (
                "coap://[2001:db8::1]:1234/",
                "2001:db8::1",
                Some(1234),
                "",
                "",
            ),
            ("coap://192.0.2.1:", "192.0.2.1", None, "", ""),
            ("coap://a%2Eexample/b/c", "a.example", None, "b c", ""),
            ("coap://a/b/?c=d&e", "a", None, "b", "c=d e"),
            ("coap://a?c=/?", "a", None, "", "c=/?"),
            (
                "coap://a/%C3%BC%2F/c%26?d%26",
                "a",
                None,
                "\u{fc}/ c&",
                "d&",
            ),
            // RFC 7252, section 6.4, resolves the URI first, and 5.10.1 has no option of dots.
            ("coap://a/../b/./c/%2e%2E/d", "a", None, "b d", ""),
            ("coap://a//b", "a", None, " b", ""),
        ] {
            let parts = ServerUri::parse(uri).unwrap();
            assert_eq!((&*parts.host, parts.port), (host, port), "{uri}");
            assert_eq!(parts.destination.path.join(" "), path, "{uri}");
            assert_eq!(parts.destination.query.join(" "), query, "{uri}");
        }
        for uri in [
            "",
            "example.com",
            "://a",
            "coap://",
            "coap://:5683",
            "coap:///rd",
            "coap://a:0",
            "coap://a:+1",
            "coap://a:65536",
            "coap://a#b",
            "coap://a/b?c#d",
            "coap://me@a",
            "coap://::1",
            "coap://[::1",
            "coap://[::1]1",
            "coap://[a]",
            "coap://a%3A1",
            "coap://a%",
            "coap://a/%4",
            "coap://a/%ff",
            "coap://a?%zz",
            &std::format!("coap://a/{}", "b".repeat(256)),
        ] {
            assert_eq!(ServerUri::parse(uri), None, "{uri}");
        }
    }

    #[test]
    fn the_option_has_the_name_in_lower_case_and_decoded() {
        for (host, value) in [
            ("LwM2M.Example.COM", Some("lwm2m.example.com")),
            ("b%C3%BCcher.example", Some("b\u{fc}cher.example")),
            // Only what is not encoded is put in lower case.
            ("%41B%43", Some("AbC")),
            ("1.2.3", Some("1.2.3")),
            ("192.0.2.1", None),
            ("[2001:db8::1]", None),
            ("2001:db8::1", None),
            ("fe80::1%eth0", None),
            ("", None),
            ("a%", None),
            ("a%4", None),
            ("a%+1", None),
            ("a%zz", None),
            ("a%ff", None),
            ("a%\u{fc}", None),
        ] {
            assert_eq!(option_for(host).as_deref(), value, "{host}");
        }
        assert!(option_for(&"a".repeat(255)).is_some());
        assert_eq!(option_for(&"a".repeat(256)), None);
        assert_eq!(
            option_for(&"%61".repeat(255)),
            Some("a".repeat(255).to_string())
        );
    }
}
