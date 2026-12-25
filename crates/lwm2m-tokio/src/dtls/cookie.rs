//! The cookies that prove a client is where its datagrams say, with nothing kept for one that has
//! not (RFC 6347, section 4.2.1).
//!
//! `dimpl` has cookies too, but keeps a whole session while it waits for one, and does not tie it
//! to an address. So the cookie is made and checked here, in the way `dimpl` does it, and a session
//! is made once it is right. That session has to be brought to where it would be had it sent the
//! cookie itself, as the number of each message goes in what the handshake proves. For that it
//! gets the ClientHello without a cookie first, and the secret of this cookie as its own.

use std::{
    cell::Cell,
    net::IpAddr,
    time::{Duration, Instant},
};

use dimpl::{
    CryptoError, CryptoOperation,
    crypto::{CryptoProvider, HmacProvider, SecureRandom, rust_crypto},
};

use super::record::ClientHello;
use crate::UdpPeer;

/// A cookie is good for one to two of these.
const PERIOD: Duration = Duration::from_secs(60);

pub type Secret = [u8; 32];

/// Makes and checks cookies.
pub struct Cookies {
    secret: Secret,
    start: Instant,
    hmac: &'static dyn HmacProvider,
}

impl Cookies {
    /// # Panics
    ///
    /// When the operating system has no randomness.
    pub fn new(now: Instant) -> Self {
        let mut secret = Secret::default();
        getrandom::fill(&mut secret).expect("the operating system should give randomness");
        Self {
            secret,
            start: now,
            hmac: provider().hmac_provider,
        }
    }

    /// The cookie for a client that has none.
    pub fn make(&self, from: &UdpPeer, hello: &ClientHello<'_>, now: Instant) -> Option<Secret> {
        let secret = self.secret_of(from, self.period(now))?;
        self.hmac(&secret, &hello.random)
    }

    /// The secret that the cookie of this ClientHello was made with, if it was made here, for this
    /// address and random, and not long ago.
    pub fn check(&self, from: &UdpPeer, hello: &ClientHello<'_>, now: Instant) -> Option<Secret> {
        if hello.cookie.len() != 32 {
            return None;
        }
        let period = self.period(now);
        [Some(period), period.checked_sub(1)]
            .into_iter()
            .flatten()
            .find_map(|period| {
                let secret = self.secret_of(from, period)?;
                let cookie = self.hmac(&secret, &hello.random)?;
                // In the same time wherever they differ.
                let difference = (cookie.iter().zip(hello.cookie))
                    .fold(0, |difference, (ours, theirs)| difference | (ours ^ theirs));
                (difference == 0).then_some(secret)
            })
    }

    fn period(&self, now: Instant) -> u64 {
        now.saturating_duration_since(self.start).as_secs() / PERIOD.as_secs()
    }

    fn secret_of(&self, from: &UdpPeer, period: u64) -> Option<Secret> {
        let address = from.address();
        let ip = match address.ip() {
            IpAddr::V4(ip) => ip.to_ipv6_mapped(),
            IpAddr::V6(ip) => ip,
        };
        let port = address.port().to_be_bytes();
        let data = [&period.to_be_bytes()[..], &ip.octets(), &port].concat();
        self.hmac(&self.secret, &data)
    }

    fn hmac(&self, key: &Secret, data: &[u8]) -> Option<Secret> {
        self.hmac.hmac_sha256(key, data).ok()
    }
}

thread_local! {
    static COOKIE_SECRET: Cell<Option<Secret>> = const { Cell::new(None) };
}

/// Runs `first`, in which a new session of `dimpl` draws the secret of its cookies and gets this.
pub fn with_secret<T>(secret: Secret, first: impl FnOnce() -> T) -> T {
    COOKIE_SECRET.set(Some(secret));
    let result = first();
    COOKIE_SECRET.set(None);
    result
}

/// The cryptography of every session.
pub fn provider() -> CryptoProvider {
    CryptoProvider {
        secure_random: &Randomness,
        ..rust_crypto::default_provider()
    }
}

/// The operating system's randomness, but for a secret that is set with [`with_secret`].
#[derive(Debug)]
struct Randomness;

impl SecureRandom for Randomness {
    fn fill(&self, bytes: &mut [u8]) -> Result<(), CryptoError> {
        if bytes.len() == size_of::<Secret>()
            && let Some(secret) = COOKIE_SECRET.take()
        {
            bytes.copy_from_slice(&secret);
            return Ok(());
        }
        getrandom::fill(bytes)
            .map_err(|_| CryptoError::OperationFailed(CryptoOperation::FillRandom))
    }
}
