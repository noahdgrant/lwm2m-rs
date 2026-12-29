use alloc::{
    collections::{BTreeMap, BTreeSet},
    vec::Vec,
};
use core::time::Duration;

use lwm2m_core::blockwise::Transfers;

use crate::{RegistrationId, Request, request::Expected};

/// What the server calls a request to a device. No other request to any device of the server has
/// it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RequestId(u64);

/// A request that has not ended.
pub(crate) struct Pending {
    pub device: RegistrationId,
    /// When to give up on it. `None` while it waits for a device that sleeps with no limit.
    pub expires: Option<Duration>,
    /// The same, had it not waited for a request that nobody acknowledged.
    pub allowed_until: Option<Duration>,
    /// Whether it has a limit also while the device sleeps.
    pub limited: bool,
    pub token: Vec<u8>,
    pub expected: Expected,
    /// Whether it is the request that makes an observation.
    pub observes: bool,
    /// Whether that observation has had values, and is started again.
    pub again: bool,
    pub stage: Stage,
}

pub(crate) enum Stage {
    /// It waits for those before it, or for the device to wake.
    Waiting(Request),
    /// It was given to the message layer of the peer that has the device's address.
    Sent {
        message_id: u16,
        /// Whether the device has it, and only its answer is still to come.
        acknowledged: bool,
        /// When a message with its token was last sent, once one was.
        last_sent: Option<Duration>,
    },
}

/// The requests to all devices that have not ended.
#[derive(Default)]
pub(crate) struct Requests {
    next: u64,
    all: BTreeMap<RequestId, Pending>,
    by_expiry: BTreeSet<(Duration, RequestId)>,
    /// Those of each device that has any. Their IDs are in the order they were made.
    by_device: BTreeMap<RegistrationId, BTreeSet<RequestId>>,
}

impl Requests {
    pub fn add(&mut self, pending: Pending) -> RequestId {
        let id = RequestId(self.next);
        self.next += 1;
        self.add_as(id, pending);
        id
    }

    /// Adds one more with the ID of one that has ended.
    pub fn add_as(&mut self, id: RequestId, pending: Pending) {
        self.by_expiry.extend(pending.expires.map(|at| (at, id)));
        self.by_device.entry(pending.device).or_default().insert(id);
        self.all.insert(id, pending);
    }

    pub fn remove(&mut self, id: RequestId) -> Option<Pending> {
        let pending = self.all.remove(&id)?;
        if let Some(at) = pending.expires {
            self.by_expiry.remove(&(at, id));
        }
        if let Some(ids) = self.by_device.get_mut(&pending.device) {
            ids.remove(&id);
            if ids.is_empty() {
                self.by_device.remove(&pending.device);
            }
        }
        Some(pending)
    }

    pub fn get_mut(&mut self, id: RequestId) -> Option<&mut Pending> {
        self.all.get_mut(&id)
    }

    pub fn get(&self, id: RequestId) -> Option<&Pending> {
        self.all.get(&id)
    }

    /// How many of a device the application made. Those that start an observation again are not
    /// among them: the application did not ask for them, and may ask for as much as ever.
    pub fn count(&self, device: &RegistrationId) -> usize {
        self.of(device)
            .filter(|(_, pending)| !pending.again)
            .count()
    }

    /// Those of a device, in the order they were made.
    pub fn of(&self, device: &RegistrationId) -> impl Iterator<Item = (RequestId, &Pending)> {
        let ids = self.by_device.get(device).into_iter().flatten();
        ids.filter_map(|id| Some((*id, self.all.get(id)?)))
    }

    /// Sets when those of a device end that wait and have no limit while it sleeps.
    pub fn set_expiry(&mut self, device: &RegistrationId, expires: Option<Duration>) {
        self.set_expiry_of(device, expires, |_| true);
    }

    /// Gives those more time that wait to start an observation again.
    pub fn extend_restarts(&mut self, device: &RegistrationId, expires: Duration) {
        self.set_expiry_of(device, Some(expires), |pending| pending.again);
    }

    fn set_expiry_of(
        &mut self,
        device: &RegistrationId,
        expires: Option<Duration>,
        which: impl Fn(&Pending) -> bool,
    ) {
        for id in self.by_device.get(device).into_iter().flatten() {
            let Some(pending) = self.all.get_mut(id) else {
                continue;
            };
            let waits = matches!(pending.stage, Stage::Waiting(_));
            if pending.limited || !waits || !which(pending) {
                continue;
            }
            if let Some(at) = pending.expires {
                self.by_expiry.remove(&(at, *id));
            }
            self.by_expiry.extend(expires.map(|at| (at, *id)));
            pending.expires = expires;
            pending.allowed_until = expires;
        }
    }

    /// Gives those of a device that wait for a request that nobody acknowledged as much time from when
    /// that does not count any more, but no more than `longest` past the time they had.
    pub fn wait_for_room(
        &mut self,
        device: &RegistrationId,
        room_at: Duration,
        timeout: Duration,
        longest: Duration,
    ) {
        for id in self.by_device.get(device).into_iter().flatten() {
            let Some(pending) = self.all.get_mut(id) else {
                continue;
            };
            let waits = matches!(pending.stage, Stage::Waiting(_));
            let (Some(at), Some(allowed), true) = (
                pending.expires.filter(|_| !pending.limited),
                pending.allowed_until,
                waits,
            ) else {
                continue;
            };
            let wanted = room_at.saturating_add(timeout);
            let expires = wanted.min(allowed.saturating_add(longest));
            if expires > at {
                self.by_expiry.remove(&(at, *id));
                self.by_expiry.insert((expires, *id));
                pending.expires = Some(expires);
            }
        }
    }

    /// Whether one of a device waits to be sent.
    pub fn has_waiting(&self, device: &RegistrationId) -> bool {
        let mut requests = self.of(device);
        requests.any(|(_, pending)| matches!(pending.stage, Stage::Waiting(_)))
    }

    /// Gives those of a device that wait, and make no observation, to its next registration.
    pub fn hand_over(&mut self, from: &RegistrationId, to: RegistrationId) {
        let waits =
            |pending: &Pending| matches!(pending.stage, Stage::Waiting(_)) && !pending.observes;
        let of_device = self.of(from).filter(|(_, pending)| waits(pending));
        let ids: BTreeSet<_> = of_device.map(|(id, _)| id).collect();
        for id in &ids {
            if let Some(pending) = self.all.get_mut(id) {
                pending.device = to;
            }
        }
        if let Some(left) = self.by_device.get_mut(from) {
            left.retain(|id| !ids.contains(id));
            if left.is_empty() {
                self.by_device.remove(from);
            }
        }
        if !ids.is_empty() {
            self.by_device.insert(to, ids);
        }
    }

    /// Notes that a datagram of these transfers went to a device. It may be one of the
    /// transmissions of a request, or ask for the rest of its response.
    pub fn note_sent(
        &mut self,
        device: &RegistrationId,
        datagram: &[u8],
        transfers: &Transfers,
        now: Duration,
    ) {
        let Some((&[first, code, ..], rest)) = datagram.split_first_chunk::<4>() else {
            return;
        };
        // RFC 7252, section 3.
        let token = rest.get(..usize::from(first & 0xF)).unwrap_or_default();
        if (1..32).contains(&code)
            && let Some(token) = transfers.token_of(token)
            && let Some(id) = self.by_token(device, token)
            && let Some(pending) = self.all.get_mut(&id)
            && let Stage::Sent { last_sent, .. } = &mut pending.stage
        {
            *last_sent = Some(now);
        }
    }

    pub fn last_sent(&self, id: RequestId) -> Option<Duration> {
        match self.all.get(&id)?.stage {
            Stage::Sent { last_sent, .. } => last_sent,
            Stage::Waiting(_) => None,
        }
    }

    /// The one of a device that was sent with this token.
    pub fn by_token(&self, device: &RegistrationId, sent: &[u8]) -> Option<RequestId> {
        let sent = self.sent(device).find(|(_, _, token)| *token == sent);
        sent.map(|(id, ..)| id)
    }

    /// The one of a device that was sent with this message ID.
    pub fn by_message(&self, device: &RegistrationId, sent: u16) -> Option<RequestId> {
        let sent = self
            .sent(device)
            .find(|(_, message_id, _)| *message_id == sent);
        sent.map(|(id, ..)| id)
    }

    fn sent(&self, device: &RegistrationId) -> impl Iterator<Item = (RequestId, u16, &[u8])> {
        self.of(device)
            .filter_map(|(id, pending)| match pending.stage {
                Stage::Sent { message_id, .. } => Some((id, message_id, &pending.token[..])),
                Stage::Waiting(_) => None,
            })
    }

    /// The next to send to a device where at most `limit` may be unacknowledged. What the
    /// application asks for goes before the observations that start again.
    pub fn next_to_send(&self, device: &RegistrationId, limit: usize) -> Option<RequestId> {
        let mut unacknowledged = 0;
        let (mut first, mut again) = (None, None);
        for (id, pending) in self.of(device) {
            match pending.stage {
                Stage::Waiting(_) if pending.again => again = again.or(Some(id)),
                Stage::Waiting(_) => first = first.or(Some(id)),
                Stage::Sent { acknowledged, .. } => unacknowledged += usize::from(!acknowledged),
            }
        }
        first.or(again).filter(|_| unacknowledged < limit)
    }

    pub fn next_expiry(&self) -> Option<Duration> {
        self.by_expiry.first().map(|(at, _)| *at)
    }

    /// One whose time has passed, if any has.
    pub fn expired(&self, now: Duration) -> Option<RequestId> {
        self.by_expiry
            .first()
            .filter(|(at, _)| *at <= now)
            .map(|(_, id)| *id)
    }
}
