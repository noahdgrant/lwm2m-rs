//! What this side has of the certificates of one peer, which that need not send again (cached_info, RFC 7924, and
//! RFC 7925, section 4.4).

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use dtls::CachedCertificate;

/// The most bytes of certificates that are remembered of one peer.
pub const MAX_REMEMBERED: usize = 8 * 1024;

/// Of how many devices a server remembers the certificates, which are 2 MiB at most.
pub const MAX_DEVICES: usize = 256;

/// The certificates that were accepted in one handshake, as the peer has shown them. It has proved that it has
/// the private key only once the handshake is done.
#[derive(Clone, Default)]
pub struct Accepted(Arc<Mutex<Option<CachedCertificate>>>);

impl Accepted {
    pub fn set(&self, chain: &[&[u8]]) {
        let length: usize = chain.iter().map(|der| der.len()).sum();
        let is_short = length <= MAX_REMEMBERED;
        *self.get() = is_short.then(|| CachedCertificate::x509(chain));
    }

    pub fn take(&self) -> Option<CachedCertificate> {
        self.get().take()
    }

    fn get(&self) -> MutexGuard<'_, Option<CachedCertificate>> {
        // Nothing here panics half way.
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Whether the peer can do with the extension, which a client need not send (RFC 7924, section 4).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Use {
    /// It was not tried yet, or the peer had other certificates than were offered.
    #[default]
    Unknown,
    /// A handshake was done in which the peer had what was offered.
    Works,
    /// That was so, and a later handshake with an offer failed. The next one is without.
    Paused,
    /// The first that failed did so before any was done. It is not tried again.
    Never,
}

/// Of one peer: the certificates that it has shown last, and whether to offer them.
#[derive(Clone, Default)]
pub struct Cached {
    last: Option<CachedCertificate>,
    usage: Use,
}

/// One handshake, which has failed until [`Self::complete`].
pub struct Attempt {
    pub offered: Option<CachedCertificate>,
    before: Use,
}

impl Cached {
    /// Gives what to offer in the handshake that begins now. `known` is what there is when nothing is
    /// remembered.
    pub fn begin(&mut self, known: Option<CachedCertificate>) -> Attempt {
        let before = self.usage;
        let last = self.last.take();
        let may_offer = matches!(before, Use::Unknown | Use::Works);
        let offered = last.or(known).filter(|_| may_offer);
        if offered.is_some() {
            self.usage = match before {
                Use::Works => Use::Paused,
                _ => Use::Never,
            };
        }
        Attempt { offered, before }
    }
}

impl Attempt {
    /// The handshake is done, in which the peer has shown `accepted`. Gives what is known of it now.
    ///
    /// The library does not say whether the peer has left anything out. One that has the extension does when
    /// the two are the same, but not when it goes on with a session, where it shows nothing.
    pub fn complete(self, accepted: Option<CachedCertificate>, is_resumed: bool) -> Cached {
        let is_used = self.offered.is_some() && self.offered == accepted && !is_resumed;
        let usage = match self.before {
            Use::Unknown if is_used => Use::Works,
            Use::Paused => Use::Works,
            before => before,
        };
        Cached {
            last: accepted,
            usage,
        }
    }
}

/// The same of each device that a server connects to, by its endpoint name.
#[derive(Default)]
pub struct Devices {
    known: BTreeMap<Arc<str>, (u64, Cached)>,
    count: u64,
}

impl Devices {
    /// That of this device, and of no other.
    pub fn get(&self, endpoint: &str) -> Cached {
        let known = self.known.get(endpoint);
        known.map(|(_, cached)| cached.clone()).unwrap_or_default()
    }

    /// Takes the place of the one that was changed longest ago when there is no room.
    pub fn set(&mut self, endpoint: &Arc<str>, cached: Cached) {
        self.count += 1;
        self.known.insert(endpoint.clone(), (self.count, cached));
        if self.known.len() > MAX_DEVICES {
            let oldest = self.known.iter().min_by_key(|(_, (count, _))| *count);
            if let Some(oldest) = oldest.map(|(endpoint, _)| endpoint.clone()) {
                self.known.remove(&oldest);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn of(byte: u8) -> Option<CachedCertificate> {
        Some(CachedCertificate::x509(&[&[byte]]))
    }

    /// Whether each of these handshakes has an offer. Each is done unless it is `None`, with what the peer
    /// shows, and whether it goes on with a session.
    fn offers(known: Option<u8>, handshakes: &[Option<(u8, bool)>]) -> Vec<bool> {
        let mut cached = Cached::default();
        let offers = handshakes.iter().map(|done| {
            let attempt = cached.begin(known.and_then(of));
            let offers = attempt.offered.is_some();
            if let Some((shown, is_resumed)) = *done {
                cached = attempt.complete(of(shown), is_resumed);
            }
            offers
        });
        offers.collect()
    }

    const DONE: Option<(u8, bool)> = Some((1, false));
    const RESUMED: Option<(u8, bool)> = Some((1, true));
    const FAILED: Option<(u8, bool)> = None;

    #[test]
    fn a_peer_that_never_used_an_offer_gets_none_after_a_handshake_that_failed() {
        // What the account has, and what was remembered.
        for (known, first, offered) in [
            (Some(1), FAILED, [true, false, false, false]),
            (None, DONE, [false, true, false, false]),
            // Another certificate than was offered shows nothing, nor does a session that goes on.
            (Some(2), DONE, [true, true, false, false]),
            (Some(1), RESUMED, [true, true, false, false]),
        ] {
            let second = if first == FAILED { DONE } else { FAILED };
            assert_eq!(offers(known, &[first, second, DONE, DONE]), offered);
        }
        assert_eq!(offers(None, &[FAILED, DONE, DONE]), [false, false, true]);
    }

    #[test]
    fn a_peer_that_has_used_an_offer_gets_none_until_one_handshake_is_done_without() {
        let handshakes = [DONE, FAILED, FAILED, DONE, DONE, FAILED, RESUMED, DONE];
        let offered = [true, true, false, false, true, true, false, true];
        assert_eq!(offers(Some(1), &handshakes), offered);
    }

    #[test]
    fn as_many_devices_are_remembered_as_there_is_room_for() {
        let mut devices = Devices::default();
        let name = |number: usize| Arc::from(number.to_string());
        let shows = |devices: &Devices, number| devices.get(&name(number)).last;
        let cached = |byte| Cached {
            last: of(byte),
            usage: Use::Works,
        };
        for number in 0..MAX_DEVICES {
            devices.set(&name(number), cached(1));
        }
        devices.set(&name(0), cached(2));
        assert!(shows(&devices, 1).is_some());
        devices.set(&name(MAX_DEVICES), cached(3));
        assert_eq!(devices.known.len(), MAX_DEVICES);
        // The first was changed since.
        assert_eq!(shows(&devices, 0), of(2));
        assert_eq!(shows(&devices, 1), None);
        assert_eq!(shows(&devices, 2), of(1));
        assert_eq!(shows(&devices, MAX_DEVICES), of(3));
    }
}
