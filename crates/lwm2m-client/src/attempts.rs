use core::time::Duration;

use crate::Retry;

/// Which attempt of a [`Retry`] is under way.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Attempts {
    /// Of the current sequence, from 1.
    pub(crate) attempt: u32,
    /// From 1.
    sequence: u32,
}

impl Attempts {
    pub fn first() -> Self {
        Self {
            attempt: 1,
            sequence: 1,
        }
    }

    /// Counts one that failed. Gives how long to wait for the next, or `None` when it was the last.
    pub fn failed(&mut self, retry: &Retry) -> Option<Duration> {
        if self.attempt < retry.count {
            let doublings = 1u32.checked_shl(self.attempt - 1).unwrap_or(u32::MAX);
            self.attempt += 1;
            Some(retry.timer.saturating_mul(doublings))
        } else if self.sequence < retry.sequence_count {
            self.attempt = 1;
            self.sequence += 1;
            Some(retry.sequence_delay)
        } else {
            None
        }
    }
}

/// How long the device waits at most because a server says so. It could send the device away for 136
/// years otherwise.
const LONGEST_BUSY: Duration = Duration::from_secs(86_400);

/// How long to wait when the device would wait for `delay` by itself, and a server that is busy says
/// for how long to leave it alone (RFC 7252, section 5.9.3.4). The later counts.
pub(crate) fn with_busy(delay: Duration, retry_after: Option<Duration>) -> Duration {
    delay.max(retry_after.unwrap_or_default().min(LONGEST_BUSY))
}
