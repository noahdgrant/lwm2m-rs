use alloc::{
    collections::{BTreeMap, BTreeSet},
    vec::Vec,
};
use core::time::Duration;

use lwm2m_core::coap::Packet;

use crate::{RegistrationId, request::Expected};

/// What the server calls a request to a device. No other request to any device of the server has
/// it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RequestId(u64);

/// A request that has not ended.
pub(crate) struct Pending {
    pub device: RegistrationId,
    /// When to give up on it.
    pub expires: Duration,
    pub expected: Expected,
    /// Whether it is the request that makes an observation.
    pub observes: bool,
    pub stage: Stage,
}

pub(crate) enum Stage {
    /// It waits for those before it.
    Waiting(Packet),
    /// It was given to the message layer of the peer that has the device's address.
    Sent {
        message_id: u16,
        token: Vec<u8>,
        /// Whether the device has it, and only its answer is still to come.
        acknowledged: bool,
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
        self.by_expiry.insert((pending.expires, id));
        self.by_device.entry(pending.device).or_default().insert(id);
        self.all.insert(id, pending);
        id
    }

    pub fn remove(&mut self, id: RequestId) -> Option<Pending> {
        let pending = self.all.remove(&id)?;
        self.by_expiry.remove(&(pending.expires, id));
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

    pub fn count(&self, device: &RegistrationId) -> usize {
        self.by_device.get(device).map_or(0, BTreeSet::len)
    }

    /// Those of a device, in the order they were made.
    pub fn of(&self, device: &RegistrationId) -> impl Iterator<Item = (RequestId, &Pending)> {
        let ids = self.by_device.get(device).into_iter().flatten();
        ids.filter_map(|id| Some((*id, self.all.get(id)?)))
    }

    /// The one of a device that was sent with this token.
    pub fn by_token(&self, device: &RegistrationId, sent: &[u8]) -> Option<RequestId> {
        self.sent(device, |_, token| token == sent)
    }

    /// The one of a device that was sent with this message ID.
    pub fn by_message(&self, device: &RegistrationId, sent: u16) -> Option<RequestId> {
        self.sent(device, |message_id, _| message_id == sent)
    }

    fn sent(
        &self,
        device: &RegistrationId,
        wanted: impl Fn(u16, &[u8]) -> bool,
    ) -> Option<RequestId> {
        self.of(device)
            .find(|(_, pending)| match &pending.stage {
                Stage::Sent {
                    message_id, token, ..
                } => wanted(*message_id, token),
                Stage::Waiting(_) => false,
            })
            .map(|(id, _)| id)
    }

    /// The next to send to a device where at most `limit` may be unacknowledged.
    pub fn next_to_send(&self, device: &RegistrationId, limit: usize) -> Option<RequestId> {
        let mut unacknowledged = 0;
        for (id, pending) in self.of(device) {
            match pending.stage {
                Stage::Waiting(_) => return (unacknowledged < limit).then_some(id),
                Stage::Sent { acknowledged, .. } => unacknowledged += usize::from(!acknowledged),
            }
        }
        None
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
