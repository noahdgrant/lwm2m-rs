//! The little of a DTLS 1.2 datagram that has to be read before a session gets it. The sessions
//! themselves are not here.

use alloc::vec::Vec;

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

/// The alerts of a datagram that anyone could have sent (RFC 5246, section 7.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlainAlerts {
    /// The description of the last one, whether it is a warning or fatal.
    pub last: u8,
    /// The description of the last fatal one.
    pub fatal: Option<u8>,
    /// The datagram without them.
    pub rest: Vec<u8>,
}

/// Takes the alerts out of a datagram that anyone could have sent, if it has any. A handshake should
/// not end because of one, or anyone could end it.
pub fn take_plain_alerts(datagram: &[u8]) -> Option<PlainAlerts> {
    let (mut last, mut fatal) = (None, None);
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
            }
            _ => rest.extend(whole),
        }
    }
    rest.extend(after);
    let last = last?;
    Some(PlainAlerts { last, fatal, rest })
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
