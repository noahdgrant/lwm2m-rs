use std::{collections::BTreeMap, sync::Arc};

use lwm2m_core::data::Node;
use lwm2m_server::{Answer, ObservationEnd, ObservationId, RequestError};
use tokio::sync::{
    Notify,
    broadcast::{self, error::RecvError},
    oneshot,
};
use tokio::time::Instant;

use crate::{runtime::Clock, server::nodes_of};

/// How many notifications of one observation are kept for a reader that is slow to take them.
pub const NOTIFICATION_CAPACITY: usize = 16;

/// What an observation gives next.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub enum Notification {
    /// The device sent new values.
    Values(Vec<Node>),
    /// The reader was too slow, and lost this many of the oldest. The newest are still to come.
    Missed(u64),
    /// The device sent new values that could not be had. Those of the next change still come,
    /// unless [`Ended`](Self::Ended) is next.
    Failed(RequestError),
    /// The observation has ended, and this is the last.
    Ended(ObservationEnd),
}

/// What a device sends of what [`Server::observe`](crate::Server::observe) observes.
///
/// It goes on when the device registers again. Dropping it ends the observation, and the device is
/// told.
#[derive(Debug)]
#[must_use = "dropping it ends the observation"]
pub struct Notifications {
    received: broadcast::Receiver<Next>,
    fresh_until: Option<Instant>,
    ended: bool,
    abandoned: Arc<Notify>,
}

impl Notifications {
    /// Waits for the next. `None` comes after [`Notification::Ended`], or when the driver has
    /// ended.
    ///
    /// Dropping the future loses nothing.
    pub async fn next(&mut self) -> Option<Notification> {
        if self.ended {
            return None;
        }
        let (next, fresh_until) = match self.received.recv().await {
            Ok((notification, fresh_until)) => (Some(notification), fresh_until),
            Err(RecvError::Lagged(missed)) => (Some(Notification::Missed(missed)), None),
            Err(RecvError::Closed) => (None, None),
        };
        self.fresh_until = fresh_until;
        self.ended = matches!(next, None | Some(Notification::Ended(_)));
        next
    }

    /// Until when the values that came last may be taken for the actual state of the device: the
    /// first ones, until [`next`](Self::next) has given others. After that they must not be (RFC
    /// 7641, section 3.3.1), and nothing else says so. The device decides how long that is, as
    /// [`Answer::fresh_until`] says.
    ///
    /// `None` when `next` gave anything else since: then nothing says that they still are.
    pub fn fresh_until(&self) -> Option<Instant> {
        self.fresh_until
    }
}

impl Drop for Notifications {
    fn drop(&mut self) {
        if !self.ended {
            // First, so that the driver finds that nobody receives.
            self.received = broadcast::channel(1).1;
            self.abandoned.notify_one();
        }
    }
}

/// With until when it is fresh, if it has values.
type Next = (Notification, Option<Instant>);

/// The first values, and then the others.
type First = Result<(Vec<Node>, Notifications), RequestError>;

pub(crate) type Observed = oneshot::Sender<First>;

enum Observer {
    /// It waits for the first values.
    Waiting(Observed),
    Reading(broadcast::Sender<Next>),
}

/// Who gets what each observation gives.
pub(crate) struct Observers {
    all: BTreeMap<ObservationId, Observer>,
    abandoned: Arc<Notify>,
    clock: Clock,
}

impl Observers {
    pub fn new(abandoned: Arc<Notify>, clock: Clock) -> Self {
        Self {
            all: BTreeMap::new(),
            abandoned,
            clock,
        }
    }

    /// The values, and until when they are fresh.
    fn values(&self, answer: Answer) -> Result<(Vec<Node>, Instant), RequestError> {
        let fresh_until = self.clock.instant(answer.fresh_until);
        Ok((nodes_of(answer)?, fresh_until))
    }

    pub fn add(&mut self, id: ObservationId, reply: Observed) {
        self.all.insert(id, Observer::Waiting(reply));
    }

    pub fn first(&mut self, id: ObservationId, result: Result<Answer, RequestError>) {
        let Some(Observer::Waiting(reply)) = self.all.remove(&id) else {
            return;
        };
        let values = result.and_then(|answer| self.values(answer));
        let first = values.map(|(nodes, fresh_until)| {
            let (sender, received) = broadcast::channel(NOTIFICATION_CAPACITY);
            self.all.insert(id, Observer::Reading(sender));
            let notifications = Notifications {
                received,
                fresh_until: Some(fresh_until),
                ended: false,
                abandoned: Arc::clone(&self.abandoned),
            };
            (nodes, notifications)
        });
        // When nobody waits any more, the notifications are dropped, which ends the observation.
        let _ = reply.send(first);
    }

    pub fn next(&mut self, id: ObservationId, result: Result<Answer, RequestError>) {
        if let Some(Observer::Reading(sender)) = self.all.get(&id) {
            let next = match result.and_then(|answer| self.values(answer)) {
                Ok((nodes, fresh_until)) => (Notification::Values(nodes), Some(fresh_until)),
                Err(error) => (Notification::Failed(error), None),
            };
            // It fails when nobody listens.
            let _ = sender.send(next);
        }
    }

    pub fn end(&mut self, id: ObservationId, reason: ObservationEnd) {
        if let Some(Observer::Reading(sender)) = self.all.remove(&id) {
            let _ = sender.send((Notification::Ended(reason), None));
        }
    }

    /// Takes away those that nobody waits for any more.
    pub fn take_abandoned(&mut self) -> Vec<ObservationId> {
        let mut abandoned = Vec::new();
        self.all.retain(|id, observer| {
            let gone = match observer {
                Observer::Waiting(reply) => reply.is_closed(),
                Observer::Reading(sender) => sender.receiver_count() == 0,
            };
            if gone {
                abandoned.push(*id);
            }
            !gone
        });
        abandoned
    }
}
