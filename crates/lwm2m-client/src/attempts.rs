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
