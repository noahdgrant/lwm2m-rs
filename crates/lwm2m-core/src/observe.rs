//! Observe (RFC 7641): the option that both sides use, and the order of notifications.
//!
//! The one that observes sends a request with [`Action::Register`]. Each notification is one more
//! response to it, with its token and a [`sequence`] number, which an [`Order`] tells the late ones
//! by.

use core::time::Duration;

use coap_lite::{CoapOption, Packet, option_value::OptionValueU32};

use crate::options;

/// A sequence number has 24 bits.
const MODULUS: u32 = 1 << 24;

/// How long after a notification the next one is newer whatever its number is (RFC 7641, section
/// 3.4).
const MAX_AGE: Duration = Duration::from_secs(128);

/// What the Observe option of a request asks for (RFC 7641, section 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// To observe what the request is for.
    Register,
    /// To end the observation that was made with the request's token.
    Deregister,
}

/// What a request asks for, if it has an Observe option with a value that means something.
///
/// Without one it is a request like any other: the option is elective, so one that is not
/// understood is ignored (RFC 7252, section 5.4.1).
pub fn action(request: &Packet) -> Option<Action> {
    match value(request)? {
        0 => Some(Action::Register),
        1 => Some(Action::Deregister),
        _ => None,
    }
}

/// Gives a request an Observe option, in place of any it has.
pub fn set_action(request: &mut Packet, action: Action) {
    let value = match action {
        Action::Register => 0,
        Action::Deregister => 1,
    };
    set_value(request, value);
}

/// The sequence number of a notification, if it has one. A response without one is not a
/// notification, or is the last (RFC 7641, section 4.2).
pub fn sequence(response: &Packet) -> Option<u32> {
    value(response)
}

/// Makes a response a notification, with the lowest 24 bits of a number that has to be higher for
/// each notification with the same token.
pub fn set_sequence(response: &mut Packet, number: u32) {
    set_value(response, number % MODULUS);
}

fn value(packet: &Packet) -> Option<u32> {
    let value = options::first(packet, CoapOption::Observe)?;
    Some((value.iter()).fold(0, |number, byte| number << 8 | u32::from(*byte)))
}

fn set_value(packet: &mut Packet, value: u32) {
    packet.clear_option(CoapOption::Observe);
    packet.add_option_as(CoapOption::Observe, OptionValueU32(value));
}

/// Tells which notifications of one observation are late (RFC 7641, section 3.4).
#[derive(Clone, Copy, Debug, Default)]
pub struct Order {
    /// The number of the newest one, and when it came.
    newest: Option<(u32, Duration)>,
}

impl Order {
    /// Whether there was one, which shows that the peer observes.
    pub(crate) fn has_begun(&self) -> bool {
        self.newest.is_some()
    }

    /// Whether the notification with this [`sequence`] number, which comes now, was sent after
    /// all that came before. If so it is the newest from now on. If not it is to be ignored.
    pub fn accept(&mut self, sequence: u32, now: Duration) -> bool {
        let newer = self.newest.is_none_or(|(newest, at)| {
            // With what is lower wrapped around, as numbers do.
            let ahead = sequence.wrapping_sub(newest) % MODULUS;
            (1..MODULUS / 2).contains(&ahead) || now.saturating_sub(at) > MAX_AGE
        });
        if newer {
            self.newest = Some((sequence, now));
        }
        newer
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn an_action_is_read_as_it_was_written() {
        let mut request = Packet::new();
        assert_eq!(action(&request), None);
        for (wanted, value) in [(Action::Register, vec![]), (Action::Deregister, vec![1])] {
            set_action(&mut request, wanted);
            assert_eq!(action(&request), Some(wanted));
            let options = request.get_option(CoapOption::Observe).unwrap();
            assert_eq!(options.iter().collect::<vec::Vec<_>>(), [&value]);
        }
    }

    #[test]
    fn an_option_that_is_not_understood_is_ignored() {
        for value in [vec![2], vec![0, 0, 0, 0], vec![0, 0, 0, 1]] {
            let mut packet = Packet::new();
            packet.add_option(CoapOption::Observe, value.clone());
            assert_eq!(action(&packet), None, "{value:?}");
            // The second is one too many also when the first is wrong.
            packet.add_option(CoapOption::Observe, vec![1]);
            assert_eq!(action(&packet), None, "{value:?}");
        }
        let mut packet = Packet::new();
        packet.add_option(CoapOption::Observe, vec![1]);
        packet.add_option(CoapOption::Observe, vec![2]);
        // Only the first counts.
        assert_eq!(action(&packet), Some(Action::Deregister));
        assert_eq!(sequence(&packet), Some(1));
    }

    #[test]
    fn a_sequence_number_has_24_bits() {
        let mut response = Packet::new();
        assert_eq!(sequence(&response), None);
        for (number, sent) in [(0, 0), (0xFF_FFFF, 0xFF_FFFF), (0x100_0005, 5)] {
            set_sequence(&mut response, number);
            assert_eq!(sequence(&response), Some(sent));
        }
    }

    #[test]
    fn a_notification_is_newer_when_its_number_is_a_little_higher() {
        const HALF: u32 = 1 << 23;
        const LAST: u32 = (1 << 24) - 1;
        let now = Duration::from_secs(1000);
        for (newest, next, newer) in [
            (5, 6, true),
            (5, 5, false),
            (5, 4, false),
            (0, HALF - 1, true),
            (0, HALF, false),
            (0, HALF + 1, false),
            (HALF, 0, false),
            (HALF + 1, 0, true),
            (LAST, 0, true),
            (0, LAST, false),
        ] {
            let mut order = Order::default();
            assert!(order.accept(newest, now));
            assert_eq!(order.accept(next, now), newer, "{newest}, {next}");
            // A late one does not count as the newest.
            assert!(!order.accept(newest, now));
        }
    }

    #[test]
    fn after_128_seconds_any_number_is_newer() {
        let start = Duration::from_secs(1000);
        let mut order = Order::default();
        assert!(order.accept(9, start));
        assert!(!order.accept(3, start + MAX_AGE));
        let later = start + MAX_AGE + Duration::from_millis(1);
        assert!(order.accept(3, later));
        assert!(!order.accept(2, later));
    }
}
