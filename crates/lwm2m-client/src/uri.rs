use alloc::{string::String, vec::Vec};
use core::net::Ipv4Addr;

use lwm2m_core::coap::{CoapOption, Packet};

/// The host of a URI as it stands there, with the brackets of an IPv6 address.
pub(crate) fn host_of(uri: &str) -> &str {
    let rest = uri.split_once("://").map_or(uri, |(_, rest)| rest);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    match authority.find(']') {
        Some(end) => authority.get(..=end).unwrap_or_default(),
        None => authority.split(':').next().unwrap_or_default(),
    }
}

/// The value of the Uri-Host option for this host of a URI: in lower case, and then with its
/// percent-encoding decoded (RFC 7252, section 6.4). `None` for an address, which is the default (section
/// 5.10.1), and for what is no host.
pub(crate) fn option_for(host: &str) -> Option<String> {
    // Only an IPv6 address has a colon.
    if host.contains(':') || host.parse::<Ipv4Addr>().is_ok() {
        return None;
    }
    let mut value = Vec::new();
    let mut parts = host.split('%');
    value.extend_from_slice(parts.next()?.to_ascii_lowercase().as_bytes());
    for part in parts {
        let (code, rest) = part.split_at_checked(2)?;
        if !code.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return None;
        }
        value.push(u8::from_str_radix(code, 16).ok()?);
        value.extend_from_slice(rest.to_ascii_lowercase().as_bytes());
    }
    // Section 5.10.
    let value = String::from_utf8(value).ok()?;
    (1..=255).contains(&value.len()).then_some(value)
}

/// Has a request say which host it is for.
pub(crate) fn set(request: &mut Packet, host: Option<&str>) {
    if let Some(host) = host {
        request.add_option(CoapOption::UriHost, host.as_bytes().to_vec());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;

    #[test]
    fn the_host_is_between_the_scheme_and_the_port() {
        for (uri, host) in [
            ("coap://example.com", "example.com"),
            ("coap://Example.com:5683/path?a=b#c", "Example.com"),
            ("coaps://example.com?a://b", "example.com"),
            ("coap://[2001:db8::1]:5683/", "[2001:db8::1]"),
            ("coap://[2001:db8::1", "[2001"),
            ("coap://192.0.2.1:5683", "192.0.2.1"),
            ("example.com:5683", "example.com"),
            ("coap://", ""),
            ("", ""),
        ] {
            assert_eq!(host_of(uri), host, "{uri}");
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
