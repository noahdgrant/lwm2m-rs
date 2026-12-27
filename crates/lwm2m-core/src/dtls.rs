//! The little of a DTLS 1.2 datagram that has to be read before a session gets it, and the name that a
//! client asks its server for. The sessions themselves are not here.

use alloc::vec::Vec;
use core::{fmt, net::IpAddr};

/// The content type of handshake messages (RFC 5246, section 6.2.1).
pub const HANDSHAKE: u8 = 22;
const ALERT: u8 = 21;
const WARNING: u8 = 1;
const FATAL: u8 = 2;
/// The type of a ClientHello (RFC 5246, section 7.4).
pub const CLIENT_HELLO: u8 = 1;
/// How long a record is without its fragment.
const HEADER: usize = 13;

/// A record (RFC 6347, section 4.1).
#[derive(Clone, Copy, Debug)]
pub struct Record<'a> {
    /// What the fragment is, such as [`HANDSHAKE`].
    pub content_type: u8,
    /// How often the keys have changed. In 0 nothing is encrypted.
    pub epoch: u16,
    /// The number of the record in its epoch.
    pub sequence: [u8; 6],
    /// What it carries.
    pub fragment: &'a [u8],
}

impl Record<'_> {
    /// Whether it is an alert that anyone could have sent.
    pub fn is_plain_alert(&self) -> bool {
        self.epoch == 0 && self.content_type == ALERT
    }

    /// Whether it has a ClientHello, or a part of one, that is not encrypted.
    pub fn is_client_hello(&self) -> bool {
        self.epoch == 0
            && self.content_type == HANDSHAKE
            && self.fragment.first() == Some(&CLIENT_HELLO)
    }
}

/// The name to ask a server for at the start of a handshake (Server Name Indication, RFC 6066, section
/// 3), of what its account or its URI says.
///
/// That is a DNS name, without a dot at its end. `None` is for an IP address, also one in brackets:
/// the server is not asked for by that, as the extension does not allow it. Anything else is an error,
/// also an IP address with a dot at its end: that is no address, and without the dot no name.
pub fn name_to_ask_for(server: &str) -> Result<Option<&str>, NoServerName> {
    let address = server
        .strip_prefix('[')
        .and_then(|server| server.strip_suffix(']'));
    // The scope of a link-local address is of this device only.
    let address = address.unwrap_or(server).split('%').next();
    if address.is_some_and(|address| address.parse::<IpAddr>().is_ok()) {
        return Ok(None);
    }
    let name = server.strip_suffix('.').unwrap_or(server);
    // Letters, digits and hyphens, and also underscores, which some networks have.
    let is_known = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_');
    let is_label = |label: &str| (1..=63).contains(&label.len()) && label.bytes().all(is_known);
    // Without its dot it can be an address after all.
    let is_address = name.parse::<IpAddr>().is_ok();
    match name.len() <= 253 && name.split('.').all(is_label) && !is_address {
        true => Ok(Some(name)),
        false => Err(NoServerName),
    }
}

/// What should say which server it is has neither a DNS name nor an IP address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoServerName;

impl fmt::Display for NoServerName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("neither a DNS name nor an IP address")
    }
}

impl core::error::Error for NoServerName {}

/// The alerts of a datagram that anyone could have sent (RFC 5246, section 7.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlainAlerts {
    /// The description of the last one, whether it is a warning or fatal.
    pub last: u8,
    /// The description of the last fatal one.
    pub fatal: Option<u8>,
    /// The description of the first after which a client of LwM2M 1.1 has to consider the handshake
    /// failed: one that the table in LwM2M Transport 1.1, section 5.2.9, has as "Fail" or "Retry".
    pub end: Option<u8>,
    /// The datagram without them.
    pub rest: Vec<u8>,
}

/// Whether a client of LwM2M 1.1 has to consider the handshake failed after an alert of this level
/// and description: those that the table in LwM2M Transport 1.1, section 5.2.9, has as "Fail" or
/// "Retry".
///
/// The table says nothing of levels. By RFC 5246, section 7.2.2, most of these alerts are always
/// fatal. For some, such as 42 to 46, no level is set, and the sender chooses: one that is about to
/// close the connection has to send it as fatal, so a warning says that the handshake can go on,
/// and does not fail it. close_notify closes the connection at any level (section 7.2.1), and
/// user_canceled and no_renegotiation are generally or always warnings, so these three fail it as
/// warnings too.
///
/// The table has 86 as internal_error. That is 80, and 86 is inappropriate_fallback (RFC 7507), so
/// both count.
const fn fails_handshake(level: u8, description: u8) -> bool {
    match description {
        0 | 90 | 100 => true,
        10 | 20..=22 | 40 | 42..=51 | 70 | 71 | 80 | 86 | 111..=115 => level == FATAL,
        _ => false,
    }
}

/// Takes the alerts out of a datagram that anyone could have sent, if it has any. Whoever ends a
/// handshake because of one lets anyone end it.
pub fn take_plain_alerts(datagram: &[u8]) -> Option<PlainAlerts> {
    let (mut last, mut fatal, mut end) = (None, None, None);
    let mut rest = Vec::new();
    let mut after = datagram;
    for record in records(datagram) {
        let whole = take(&mut after, HEADER + record.fragment.len())?;
        match record.fragment {
            [level @ (WARNING | FATAL), description, ..] if record.is_plain_alert() => {
                last = Some(*description);
                if *level == FATAL {
                    fatal = last;
                }
                if fails_handshake(*level, *description) {
                    end = end.or(last);
                }
            }
            _ => rest.extend(whole),
        }
    }
    rest.extend(after);
    let last = last?;
    Some(PlainAlerts {
        last,
        fatal,
        end,
        rest,
    })
}

/// The records of a datagram, up to the first that is cut short.
pub fn records(mut datagram: &[u8]) -> impl Iterator<Item = Record<'_>> {
    core::iter::from_fn(move || {
        let content_type = take(&mut datagram, 1)?.first().copied()?;
        let _version = take(&mut datagram, 2)?;
        let epoch = u16::from_be_bytes(take_array(&mut datagram)?);
        let sequence = take_array(&mut datagram)?;
        let length = u16::from_be_bytes(take_array(&mut datagram)?);
        let fragment = take(&mut datagram, length.into())?;
        Some(Record {
            content_type,
            epoch,
            sequence,
            fragment,
        })
    })
}

fn take<'a>(bytes: &mut &'a [u8], length: usize) -> Option<&'a [u8]> {
    bytes.split_off(..length)
}

fn take_array<const N: usize>(bytes: &mut &[u8]) -> Option<[u8; N]> {
    take(bytes, N)?.try_into().ok()
}

#[cfg(test)]
mod tests {
    use alloc::{format, string::String};

    use super::*;

    /// LwM2M Transport 1.1, section 5.2.9.
    #[test]
    fn an_alert_fails_a_handshake_as_the_table_says() {
        let fail = [42, 43, 44, 45, 46, 48, 49, 112, 113, 114, 115];
        // With 80, which is the number of internal_error that the table has as 86.
        let retry = [
            0, 10, 20, 21, 22, 40, 47, 50, 51, 70, 71, 80, 86, 90, 100, 111,
        ];
        for description in 0..=u8::MAX {
            let ends = |level| {
                let start = [21, 254, 253, 0, 0, 0, 0, 0, 0, 0, 1, 0, 2];
                let alert = [&start[..], &[level, description]].concat();
                let alerts = take_plain_alerts(&alert).unwrap();
                assert_eq!(alerts.last, description);
                assert_eq!(alerts.fatal.is_some(), level == FATAL);
                assert!(alerts.end.is_none_or(|end| end == description));
                alerts.end.is_some()
            };
            let is_listed = fail.contains(&description) || retry.contains(&description);
            assert_eq!(ends(FATAL), is_listed, "{description}");
            let is_warning = [0, 90, 100].contains(&description);
            assert_eq!(ends(WARNING), is_warning, "{description}");
        }
    }

    #[test]
    fn a_server_is_asked_for_by_a_dns_name_only() {
        let label = String::from_iter(['a'; 63]);
        let longest = format!("{label}.{label}.{label}.{}", &label[2..]);
        for (server, name) in [
            ("example.com", "example.com"),
            ("example.com.", "example.com"),
            ("localhost", "localhost"),
            ("my_server", "my_server"),
            ("xn--bcher-kva.example", "xn--bcher-kva.example"),
            (&label, &label),
            (&longest, &longest),
            (&format!("{longest}."), &longest),
            // None of these is an address in the usual form, which is the only one that counts.
            ("1", "1"),
            ("192.0.2", "192.0.2"),
            ("192.0.2.1.5", "192.0.2.1.5"),
            ("192.0.2.256", "192.0.2.256"),
            ("192.0.2.01", "192.0.2.01"),
            ("0x7f.1", "0x7f.1"),
            ("0x7f000001.", "0x7f000001"),
        ] {
            assert_eq!(name_to_ask_for(server), Ok(Some(name)));
        }
        for address in [
            "192.0.2.1",
            "2001:db8::1",
            "[2001:db8::1]",
            "fe80::1%eth0",
            "[fe80::1%25eth0]",
        ] {
            assert_eq!(name_to_ask_for(address), Ok(None), "{address}");
        }
        for malformed in [
            "",
            ".",
            "..",
            ".a",
            "a..b",
            "example.com..",
            // An address has no dot at its end.
            "192.0.2.1.",
            "192.0.2.1..",
            "[192.0.2.1].",
            "2001:db8::1.",
            "[2001:db8::1].",
            "[2001:db8::1",
            "*.example.com",
            "exa mple.com",
            "b\u{fc}cher.example",
            "example.com:5684",
            "[example.com]",
            "a\0",
            &format!("{label}a"),
            &format!("{longest}a"),
            &format!("{longest}a."),
        ] {
            assert_eq!(name_to_ask_for(malformed), Err(NoServerName), "{malformed}");
        }
    }
}
