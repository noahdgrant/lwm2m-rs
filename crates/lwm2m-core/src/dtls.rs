//! The little of a DTLS 1.2 datagram that has to be read before a session gets it, and the name that a
//! client asks its server for. The sessions themselves are not here.

#[cfg(feature = "raw-public-keys")]
mod identifier;

use core::{fmt, net::IpAddr, time::Duration};

#[cfg(feature = "raw-public-keys")]
pub use identifier::{NoPublicKeyIdentifier, PublicKeyIdentifier};

/// The content type of handshake messages (RFC 5246, section 6.2.1).
pub const HANDSHAKE: u8 = 22;
const WARNING: u8 = 1;
/// The level of an alert that says that there is no connection any more (RFC 5246, section 7.2).
pub const FATAL: u8 = 2;
/// The type of a ClientHello (RFC 5246, section 7.4).
const CLIENT_HELLO: u8 = 1;

/// A record (RFC 6347, section 4.1).
#[derive(Clone, Copy, Debug)]
pub struct Record<'a> {
    /// What the fragment is, such as [`HANDSHAKE`].
    pub content_type: u8,
    /// How often the keys have changed. In 0 nothing is encrypted.
    pub epoch: u16,
    /// What it carries.
    pub fragment: &'a [u8],
}

impl Record<'_> {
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

/// The most that a record can carry, which a client with little memory asks its server for
/// (max_fragment_length, RFC 6066, section 4, and RFC 7925, section 15). Without it that is 16,384 bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MaxFragmentLength {
    /// 512 bytes.
    Bytes512,
    /// 1,024 bytes.
    Bytes1024,
    /// 2,048 bytes.
    Bytes2048,
    /// 4,096 bytes.
    Bytes4096,
}

impl MaxFragmentLength {
    /// The size in bytes, which is also the most that a CoAP message can have: see
    /// [`limit_messages`](crate::blockwise::Params::limit_messages).
    pub const fn bytes(self) -> usize {
        512 << self as usize
    }
}

/// How a handshake goes over the network: how long it waits for an answer, and how large its datagrams
/// are. The defaults are for most networks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HandshakeParams {
    /// In milliseconds.
    first_wait: u32,
    max_datagram: u16,
}

impl HandshakeParams {
    /// 1 second (RFC 6347, section 4.2.4.1), and 1,150 bytes, which fit in every IPv6 network.
    pub const DEFAULT: Self = Self {
        first_wait: 1_000,
        max_datagram: 1150,
    };

    /// How long to wait until what has no answer is sent again. Each wait after that is twice as long,
    /// and each is up to a quarter shorter or longer, at random. Below 100 milliseconds it is that, and
    /// above 60 seconds that.
    ///
    /// For a slow network, or a peer that computes slowly, RFC 7925, section 11, recommends 9 seconds:
    /// fewer messages then go again without need, and after a loss it takes longer. Less than 1 second is
    /// only for a network that is known to be fast and never full.
    pub const fn with_first_wait(self, wait: Duration) -> Self {
        let first_wait = match wait.as_millis() {
            0..100 => 100,
            millis @ 100..60_000 => millis as u32,
            _ => 60_000,
        };
        Self { first_wait, ..self }
    }

    /// The most bytes of a datagram of the handshake, without the headers of UDP and IP. Give what the
    /// path to the peer is known to carry (RFC 7925, appendix C): larger ones are cut by the network, or
    /// lost. Below 508 it is that, which every IPv4 network carries, and above 1,472 that, which is the
    /// most over Ethernet.
    ///
    /// What is sent after the handshake is not cut: see
    /// [`limit_messages`](crate::blockwise::Params::limit_messages).
    pub const fn with_max_datagram(self, bytes: u16) -> Self {
        let max_datagram = match bytes {
            0..508 => 508,
            508..=1472 => bytes,
            _ => 1472,
        };
        Self {
            max_datagram,
            ..self
        }
    }

    /// See [`with_first_wait`](Self::with_first_wait).
    pub const fn first_wait(self) -> Duration {
        Duration::from_millis(self.first_wait as u64)
    }

    /// See [`with_max_datagram`](Self::with_max_datagram).
    pub const fn max_datagram(self) -> u16 {
        self.max_datagram
    }

    /// How often something has to be sent again at most for a handshake to end by its `time`, in whole
    /// seconds, and not earlier as there is nothing more to wait for: also when each wait is the shortest.
    pub const fn retransmissions(self, time: Duration) -> usize {
        // At least 100 milliseconds, so this ends soon.
        let mut wait = self.first_wait as u64;
        let mut all = wait;
        let mut count = 0;
        while all * 3 < time.as_secs() * 4_000 {
            wait *= 2;
            all += wait;
            count += 1;
        }
        count
    }
}

impl Default for HandshakeParams {
    fn default() -> Self {
        Self::DEFAULT
    }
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
pub const fn fails_handshake(level: u8, description: u8) -> bool {
    match description {
        0 | 90 | 100 => matches!(level, WARNING | FATAL),
        10 | 20..=22 | 40 | 42..=51 | 70 | 71 | 80 | 86 | 111..=115 => level == FATAL,
        _ => false,
    }
}

/// The records of a datagram, up to the first that is cut short.
pub fn records(mut datagram: &[u8]) -> impl Iterator<Item = Record<'_>> {
    core::iter::from_fn(move || {
        let content_type = take(&mut datagram, 1)?.first().copied()?;
        let _version = take(&mut datagram, 2)?;
        let epoch = u16::from_be_bytes(take_array(&mut datagram)?);
        let _sequence = take(&mut datagram, 6)?;
        let length = u16::from_be_bytes(take_array(&mut datagram)?);
        let fragment = take(&mut datagram, length.into())?;
        Some(Record {
            content_type,
            epoch,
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

    #[test]
    fn a_handshake_sends_as_often_as_its_time_needs() {
        let after =
            |millis| HandshakeParams::DEFAULT.with_first_wait(Duration::from_millis(millis));
        let minute = Duration::from_secs(60);
        assert_eq!(after(1_000), HandshakeParams::DEFAULT);
        for (first, count) in [(1_000, 6), (9_000, 3), (100, 9), (60_000, 1)] {
            let params = after(first);
            assert_eq!(params.first_wait(), Duration::from_millis(first));
            assert_eq!(params.retransmissions(minute), count, "{first}");
            // The shortest waits that there can be, with one more and one less.
            let shortest = |count: u32| first * 3 / 4 * (2_u64.pow(count) - 1);
            let count = u32::try_from(count).unwrap();
            assert!(shortest(count + 1) >= 60_000 && shortest(count) < 60_000);
        }
        assert_eq!(HandshakeParams::DEFAULT.retransmissions(Duration::ZERO), 0);
    }

    #[test]
    fn a_handshake_has_no_wait_or_datagram_that_is_of_no_use() {
        let waits = |wait| {
            let params = HandshakeParams::DEFAULT.with_first_wait(wait);
            params.first_wait()
        };
        assert_eq!(waits(Duration::ZERO), Duration::from_millis(100));
        assert_eq!(waits(Duration::MAX), Duration::from_secs(60));
        for (bytes, expected) in [(0, 508), (507, 508), (509, 509), (1472, 1472), (9000, 1472)] {
            let params = HandshakeParams::DEFAULT.with_max_datagram(bytes);
            assert_eq!(params.max_datagram(), expected);
        }
    }

    /// LwM2M Transport 1.1, section 5.2.9.
    #[test]
    fn an_alert_fails_a_handshake_as_the_table_says() {
        let fail = [42, 43, 44, 45, 46, 48, 49, 112, 113, 114, 115];
        // With 80, which is the number of internal_error that the table has as 86.
        let retry = [
            0, 10, 20, 21, 22, 40, 47, 50, 51, 70, 71, 80, 86, 90, 100, 111,
        ];
        for description in 0..=u8::MAX {
            let ends = |level| fails_handshake(level, description);
            let is_listed = fail.contains(&description) || retry.contains(&description);
            assert_eq!(ends(FATAL), is_listed, "{description}");
            let is_warning = [0, 90, 100].contains(&description);
            assert_eq!(ends(WARNING), is_warning, "{description}");
            // There is no such level.
            assert!(!ends(0) && !ends(3), "{description}");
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

    /// RFC 6066, section 4.
    #[test]
    fn a_record_has_the_size_that_the_extension_says() {
        let all = [
            (MaxFragmentLength::Bytes512, 512),
            (MaxFragmentLength::Bytes1024, 1024),
            (MaxFragmentLength::Bytes2048, 2048),
            (MaxFragmentLength::Bytes4096, 4096),
        ];
        for (size, bytes) in all {
            assert_eq!(size.bytes(), bytes);
        }
    }
}
