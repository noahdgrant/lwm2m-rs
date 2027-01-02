//! Whose certificate it is.

use super::{
    super::names::{Forms, ServerName},
    *,
};
use crate::keys::{DNS_NAME, IP_ADDRESS, Template, URI};

type Names<'a> = &'a [(u8, &'a [u8])];

/// Of an endpoint with this Common Name, and with a Subject Alternative Name if there are any names.
fn certificate(common_name: &str, names: Names<'_>) -> Certificate {
    let mut template = Template::new(common_name, &DEVICE);
    if !names.is_empty() {
        template = template.names(names);
    }
    Certificate::new(template.self_signed(&DEVICE)).unwrap()
}

#[test]
fn a_server_has_a_certificate_with_its_name() {
    let is_of = |host: &str, common_name: &str, names: Names<'_>| {
        let certificate = certificate(common_name, names).read().unwrap();
        ServerName::new(host).is_in(&certificate, Forms::ALL)
    };
    let name = (DNS_NAME, &b"example.com"[..]);
    for host in ["example.com", "EXAMPLE.com", "example.com."] {
        assert!(is_of(host, "example.com", &[]), "{host}");
        assert!(is_of(host, "", &[name]), "{host}");
        assert!(is_of(host, "", &[(DNS_NAME, b"other.com"), name]), "{host}");
        assert!(is_of(host, "", &[(URI, b"coaps://Example.com:5684/rd")]));
    }
    for host in ["example.org", "a.example.com", "com", "192.0.2.1", ""] {
        assert!(!is_of(host, "example.com", &[]), "{host}");
        assert!(!is_of(host, "example.com", &[name]), "{host}");
    }
    // The Common Name does not count beside a Subject Alternative Name, whatever that has.
    assert!(!is_of(
        "example.com",
        "example.com",
        &[(DNS_NAME, b"other.com")]
    ));
    assert!(!is_of(
        "example.com",
        "example.com",
        &[(0x81, b"me@other.com")]
    ));
    // A wildcard is of no server.
    assert!(!is_of("a.example.com", "", &[(DNS_NAME, b"*.example.com")]));
    assert!(!is_of("a.example.com", "*.example.com", &[]));
    assert!(!is_of("*.example.com", "", &[(DNS_NAME, b"a.example.com")]));
    // Of another scheme, and with the host in the wrong place.
    for uri in [
        &b"https://example.com"[..],
        b"example.com",
        b"coaps://other.com/example.com",
        b"coaps://example.com@other.com",
        b"coaps://other.com?coaps://example.com",
        b"urn:example.com",
    ] {
        assert!(
            !is_of("example.com", "", &[(URI, uri)]),
            "{}",
            uri.escape_ascii()
        );
    }
}

/// RFC 7925, section 4.4.1, and RFC 7252, section 9.1.3.3.
#[test]
fn a_certificate_with_a_wildcard_in_any_name_is_of_no_server() {
    let is_of = |common_name: &str, names: Names<'_>| {
        let certificate = certificate(common_name, names).read().unwrap();
        ServerName::new("example.com").is_in(&certificate, Forms::ALL)
    };
    let right = (DNS_NAME, &b"example.com"[..]);
    for other in [
        (DNS_NAME, &b"*.example.com"[..]),
        (DNS_NAME, b"*"),
        (DNS_NAME, b"a*.example.org"),
        (URI, b"coaps://*.example.com"),
    ] {
        assert!(!is_of("", &[right, other]), "{other:?}");
        assert!(!is_of("", &[other, right]), "{other:?}");
    }
    assert!(!is_of("*.example.com", &[right]));
    // What is no DNS name has no wildcard.
    for common_name in ["example.com", "Server * of ours", ""] {
        assert!(is_of(common_name, &[right]), "{common_name}");
    }
    assert!(is_of("", &[right, (URI, b"coaps://example.com/*")]));
}

#[test]
fn a_server_without_a_name_has_a_certificate_with_its_address() {
    let is_of = |host: &str, common_name: &str, names: Names<'_>| {
        let certificate = certificate(common_name, names).read().unwrap();
        ServerName::new(host).is_in(&certificate, Forms::ALL)
    };
    let v6 = [0x20, 1, 0xD, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    for (host, bytes) in [("192.0.2.1", &[192, 0, 2, 1][..]), ("[2001:db8::1]", &v6)] {
        assert!(is_of(host, "", &[(IP_ADDRESS, bytes)]), "{host}");
        assert!(is_of(host, host, &[]), "{host}");
        let uri = format!("coaps://{host}:5684");
        assert!(is_of(host, "", &[(URI, uri.as_bytes())]), "{host}");
        assert!(!is_of(host, "192.0.2.2", &[(IP_ADDRESS, &[192, 0, 2, 2])]));
        // No address at all.
        assert!(!is_of(host, "", &[(IP_ADDRESS, &[192, 0, 2])]));
        assert!(!is_of("example.com", "", &[(IP_ADDRESS, bytes)]));
    }
    assert!(is_of("2001:DB8:0::1", "", &[(IP_ADDRESS, &v6)]));
}

#[test]
fn a_server_is_asked_for_by_a_dns_name_only() {
    let asked = |name: Option<&str>, host: &str| {
        let own = certificate("server", &[]);
        let mut server = ServerCertificate::exactly(own);
        if let Some(name) = name {
            server = server.with_server_name(name);
        }
        let verifier = server.verifier(host)?;
        Ok(verifier.name_to_ask_for().map(str::to_owned))
    };
    assert_eq!(asked(None, "example.com."), Ok(Some("example.com".into())));
    assert_eq!(asked(None, "my_server"), Ok(Some("my_server".into())));
    for address in ["192.0.2.1", "[2001:db8::1]", "2001:db8::1"] {
        assert_eq!(asked(None, address), Ok(None));
        assert_eq!(
            asked(Some("example.com"), address),
            Ok(Some("example.com".into()))
        );
    }
    // It connects by its address then, and has this in its certificate.
    assert_eq!(asked(Some("192.0.2.1"), "example.com"), Ok(None));
    let long = "a".repeat(64);
    for name in [
        "",
        "*.example.com",
        "a..b",
        "exa mple.com",
        "b\u{fc}cher.example",
        &long,
    ] {
        assert_eq!(
            asked(Some(name), "192.0.2.1"),
            Err(DtlsError::ServerName),
            "{name}"
        );
    }
}

#[test]
fn a_certificate_says_one_name_of_a_client_or_none() {
    let urn = b"urn:dev:ops:32473-1";
    for (common_name, names, expected) in [
        ("device", &[][..], Some("device")),
        ("", &[], None),
        ("device*", &[], None),
        (
            "",
            &[(DNS_NAME, &b"device.example"[..])],
            Some("device.example"),
        ),
        ("", &[(URI, urn)], Some("urn:dev:ops:32473-1")),
        // The Common Name does not count beside a Subject Alternative Name.
        ("device", &[(URI, urn)], Some("urn:dev:ops:32473-1")),
        ("device", &[(0x81, b"me@example.com")], None),
        (
            "device",
            &[(URI, urn), (IP_ADDRESS, &[192, 0, 2, 1])],
            Some("urn:dev:ops:32473-1"),
        ),
        // Nobody knows which.
        ("device", &[(DNS_NAME, b"a"), (DNS_NAME, b"b")], None),
        ("device", &[(DNS_NAME, b"a"), (URI, urn)], None),
        ("device", &[(DNS_NAME, b"*.example")], None),
    ] {
        let name = certificate(common_name, names).endpoint_name();
        assert_eq!(name.as_deref(), expected, "{common_name} {names:?}");
    }
    assert_eq!(
        certificate("device", &[(URI, urn)])
            .common_name()
            .as_deref(),
        Some("device")
    );
    // Two Common Names.
    let two = certificate("a\nb", &[]);
    assert_eq!((two.common_name(), two.endpoint_name()), (None, None));
}
