//! What a server reads of a datagram before there is a session, and what it answers.

pub use lwm2m_core::dtls::{HANDSHAKE, Record, records, take_plain_alerts};

use lwm2m_core::dtls::CLIENT_HELLO;

const ALERT: u8 = 21;
const FATAL: u8 = 2;
/// The alert of a server that has no version in common with the client (RFC 5246, section 7.2.2).
const PROTOCOL_VERSION: u8 = 70;
/// The extension with the versions of a client that may have DTLS 1.3 (RFC 8446, section 4.2.1).
const SUPPORTED_VERSIONS: [u8; 2] = [0, 43];

const SERVER_HELLO: u8 = 2;
const HELLO_VERIFY_REQUEST: u8 = 3;
/// How long a record is without its fragment (RFC 6347, section 4.1).
const RECORD_HEADER: usize = 13;
const DTLS_1_0: [u8; 2] = [0xFE, 0xFF];
const DTLS_1_2: [u8; 2] = [0xFE, 0xFD];

/// What of a ClientHello decides whether there is a handshake (RFC 6347, section 4.2.1).
pub struct ClientHello<'a> {
    version: [u8; 2],
    pub random: [u8; 32],
    pub cookie: &'a [u8],
    /// Its number among the client's handshake messages.
    pub message: u16,
    record_sequence: [u8; 6],
    before_cookie: &'a [u8],
    after_cookie: &'a [u8],
}

impl<'a> ClientHello<'a> {
    /// Reads one that is complete. One in fragments cannot be answered without keeping them, for
    /// an address that may not be the sender's.
    pub fn read(record: &Record<'a>) -> Option<Self> {
        if !record.is_client_hello() {
            return None;
        }
        let mut rest = record.fragment;
        let _type = take(&mut rest, 1)?;
        let length: [u8; 3] = take_array(&mut rest)?;
        let message = u16::from_be_bytes(take_array(&mut rest)?);
        let offset: [u8; 3] = take_array(&mut rest)?;
        let fragment_length: [u8; 3] = take_array(&mut rest)?;
        let [high, middle, low] = length;
        let body_length = u32::from_be_bytes([0, high, middle, low]);
        if offset != [0; 3]
            || fragment_length != length
            || u32::try_from(rest.len()) != Ok(body_length)
        {
            return None;
        }
        let body = rest;
        let version = take_array(&mut rest)?;
        let random = take_array(&mut rest)?;
        let session_id = take_vector(&mut rest)?;
        let before_cookie = body.get(..2 + 32 + 1 + session_id.len())?;
        let cookie = take_vector(&mut rest)?;
        Some(Self {
            version,
            random,
            cookie,
            message,
            record_sequence: record.sequence,
            before_cookie,
            after_cookie: rest,
        })
    }

    /// Whether the client has DTLS 1.2. One that offers a higher version takes 1.2 too (RFC 5246, appendix
    /// E.1), and the numbers go down. One with DTLS 1.3 has its versions in an extension, where 1.2 may be
    /// missing (RFC 9147, section 5.3).
    pub fn has_dtls_1_2(&self) -> bool {
        self.version <= DTLS_1_2
            && (self.supported_versions())
                .is_none_or(|versions| versions.chunks(2).any(|version| version == DTLS_1_2))
    }

    /// What the extension has, if it is there and can be read. Whether the rest is right is for the
    /// library to see.
    fn supported_versions(&self) -> Option<&'a [u8]> {
        let mut rest = self.after_cookie;
        let _suites = take_long_vector(&mut rest)?;
        let _compression = take_vector(&mut rest)?;
        let mut extensions = take_long_vector(&mut rest)?;
        loop {
            let extension: [u8; 2] = take_array(&mut extensions)?;
            let mut data = take_long_vector(&mut extensions)?;
            if extension == SUPPORTED_VERSIONS {
                return take_vector(&mut data);
            }
        }
    }

    /// The alert for a client without DTLS 1.2 (RFC 7925, section 18). It is shorter than any
    /// ClientHello, and needs nothing to be kept.
    pub fn refuse_version(&self) -> Vec<u8> {
        // An older client may drop a record with a version that it does not have.
        let version = match self.version {
            DTLS_1_0 => DTLS_1_0,
            _ => DTLS_1_2,
        };
        [
            &[ALERT][..],
            &version,
            &[0, 0],
            &self.record_sequence,
            &[0, 2, FATAL, PROTOCOL_VERSION],
        ]
        .concat()
    }

    /// The same with this number and no cookie, as the client sent it before it had one.
    pub fn without_cookie(&self, message: u16) -> Vec<u8> {
        let body = [self.before_cookie, &[0], self.after_cookie].concat();
        handshake(CLIENT_HELLO, message, self.record_sequence, &body)
    }

    /// The HelloVerifyRequest that gives the client a cookie to repeat this with. Its record has
    /// the number of the one it answers, as the section says.
    pub fn verify_request(&self, cookie: &[u8; 32]) -> Vec<u8> {
        // The version is DTLS 1.0 whatever the server supports.
        let body = [&DTLS_1_0[..], &[32], cookie].concat();
        handshake(
            HELLO_VERIFY_REQUEST,
            self.message,
            self.record_sequence,
            &body,
        )
    }
}

/// Whether this datagram of a server begins with a ServerHello, by which it has taken a ClientHello.
pub fn begins_with_server_hello(datagram: &[u8]) -> bool {
    records(datagram).next().is_some_and(|first| {
        first.epoch == 0
            && first.content_type == HANDSHAKE
            && first.fragment.first() == Some(&SERVER_HELLO)
    })
}

/// The first record of a datagram, whole.
pub fn first_record(datagram: &[u8]) -> Option<&[u8]> {
    let length = records(datagram).next()?.fragment.len();
    datagram.get(..RECORD_HEADER + length)
}

/// A record with one handshake message, which is no longer than a datagram.
fn handshake(message_type: u8, message: u16, record_sequence: [u8; 6], body: &[u8]) -> Vec<u8> {
    let length = u16::try_from(body.len()).unwrap_or(u16::MAX);
    let [high, low] = length.to_be_bytes();
    let record_length = length.saturating_add(12).to_be_bytes();
    [
        &[HANDSHAKE][..],
        &DTLS_1_2,
        &[0, 0],
        &record_sequence,
        &record_length,
        &[message_type, 0, high, low],
        &message.to_be_bytes(),
        &[0, 0, 0, 0, high, low],
        body,
    ]
    .concat()
}

fn take<'a>(bytes: &mut &'a [u8], length: usize) -> Option<&'a [u8]> {
    bytes.split_off(..length)
}

fn take_array<const N: usize>(bytes: &mut &[u8]) -> Option<[u8; N]> {
    take(bytes, N)?.try_into().ok()
}

/// Bytes with their number in front, which takes two.
fn take_long_vector<'a>(bytes: &mut &'a [u8]) -> Option<&'a [u8]> {
    let length = u16::from_be_bytes(take_array(bytes)?);
    take(bytes, length.into())
}

/// Bytes with their number in front.
fn take_vector<'a>(bytes: &mut &'a [u8]) -> Option<&'a [u8]> {
    let length = take(bytes, 1)?.first().copied()?;
    take(bytes, length.into())
}
