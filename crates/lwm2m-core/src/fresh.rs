//! Whether a request was made just now, and not held back on its way (LwM2M Transport 1.1, section
//! 5.7, and RFC 9175, section 2.3).

use core::time::Duration;

use crate::{
    blockwise::{Admission, ECHO},
    coap::{CoapOption, MessageClass, Packet, RequestType},
    random::Random,
};

/// As hard to guess as is recommended (RFC 9175, section 5).
type Nonce = [u8; 8];

/// The Echo values that the peer was given and may still use. There is one of these for each peer, so
/// that a value counts only for the one that got it.
///
/// Those are at most two, however many requests come: a value is given out for the first half of the
/// time that it counts, and the next is made only after that. So each has at least the other half
/// left when the peer gets it.
pub struct Fresh {
    /// How long a value counts. `None` when none is asked for.
    within: Option<Duration>,
    /// The newest first, with when it was made.
    values: [Option<(Nonce, Duration)>; 2],
}

impl Fresh {
    /// `within` is how long a value counts. Without it every request is taken.
    pub fn new(within: Option<Duration>) -> Self {
        Self {
            within,
            values: [None; 2],
        }
    }

    /// What to do with a request. One that changes something and has none of the values is refused with
    /// one that counts.
    pub fn admit(
        &mut self,
        request: &Packet,
        random: &mut impl Random,
        now: Duration,
    ) -> Admission {
        match self.has_to_ask(request, now) {
            false => Admission::Take,
            true => Admission::Echo(self.value(random, now)),
        }
    }

    /// Whether the peer has to send the request again with an Echo option.
    pub fn has_to_ask(&self, request: &Packet, now: Duration) -> bool {
        let Some(within) = self.within else {
            return false;
        };
        let sent = request.get_first_option(ECHO);
        let mut values = self.values.iter().flatten();
        let is_fresh = values.any(|(value, made)| {
            now.saturating_sub(*made) < within && sent.is_some_and(|sent| sent == value)
        });
        changes_something(request) && !is_fresh
    }

    /// The value for the peer to send.
    fn value(&mut self, random: &mut impl Random, now: Duration) -> Nonce {
        let half = self.within.unwrap_or_default() / 2;
        match self.values[0] {
            Some((value, made)) if now.saturating_sub(made) < half => value,
            newest => {
                let mut value = Nonce::default();
                random.fill(&mut value);
                self.values = [Some((value, now)), newest];
                value
            }
        }
    }

    /// Forgets the values, which are only for the connection that they were sent on.
    pub fn forget(&mut self) {
        self.values = [None; 2];
    }
}

/// Whether it is one of these, whatever it is to:
///
/// - a Write, an Execute, a Create or a Delete. A Write-Attributes is not: it is the only PUT
///   without a format and with a query.
/// - a Bootstrap-Write, a Bootstrap-Delete or a Bootstrap-Finish.
/// - a Register, an Update, a De-register, a Send or a Bootstrap-Request.
fn changes_something(request: &Packet) -> bool {
    match request.header.code {
        MessageClass::Request(RequestType::Put) => {
            request.get_option(CoapOption::ContentFormat).is_some()
                || request.get_option(CoapOption::UriQuery).is_none()
        }
        MessageClass::Request(RequestType::Post | RequestType::Delete | RequestType::IPatch) => {
            true
        }
        _ => false,
    }
}
