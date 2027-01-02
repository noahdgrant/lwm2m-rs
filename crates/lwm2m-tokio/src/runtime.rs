//! What the drivers of the client and of the server share.

use std::{fmt, time::Duration};

use lwm2m_core::random::Random;
use tokio::{
    sync::{mpsc, oneshot},
    time::Instant,
};

/// How many events are kept for a receiver that is slow to take them.
pub const EVENT_CAPACITY: usize = 1024;

/// How many commands may wait for the driver.
pub(crate) const COMMAND_CAPACITY: usize = 64;

/// The largest datagram UDP can carry, so that none is cut short.
pub(crate) const MAX_DATAGRAM: usize = 65_535;

/// The driver has ended, or was dropped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Closed;

impl fmt::Display for Closed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the driver has ended")
    }
}

impl std::error::Error for Closed {}

/// The time as the state machines count it.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Clock {
    start: Instant,
}

impl Clock {
    pub fn new() -> Self {
        Self {
            start: Instant::now(),
        }
    }

    pub fn now(&self) -> Duration {
        self.start.elapsed()
    }

    pub fn instant(&self, time: Duration) -> Instant {
        // What is too far away for an `Instant` is as good as never.
        const YEARS: Duration = Duration::from_secs(30 * 365 * 24 * 60 * 60);
        (self.start.checked_add(time)).unwrap_or_else(|| self.start + YEARS)
    }

    /// The time of this clock at that moment.
    pub fn time(&self, at: Instant) -> Duration {
        at.saturating_duration_since(self.start)
    }

    /// Waits for a time, or for ever when there is none.
    pub async fn wait_until(&self, time: Option<Duration>) {
        match time {
            Some(time) => tokio::time::sleep_until(self.instant(time)).await,
            None => std::future::pending().await,
        }
    }
}

/// Keeps an error that does not go away from taking all of the processor: after several in a row
/// there is a pause after each.
#[derive(Debug, Default)]
pub(crate) struct ErrorPause {
    errors: u32,
    until: Option<Instant>,
}

impl ErrorPause {
    const TOLERATED: u32 = 16;
    const PAUSE: Duration = Duration::from_millis(100);

    pub fn succeeded(&mut self) {
        *self = Self::default();
    }

    pub fn failed(&mut self) {
        self.errors = self.errors.saturating_add(1);
        if self.errors > Self::TOLERATED {
            self.until = Some(Instant::now() + Self::PAUSE);
        }
    }

    /// Waits for the end of the pause, if there is one. It can be dropped and called again.
    pub async fn wait(&self) {
        if let Some(until) = self.until {
            tokio::time::sleep_until(until).await;
        }
    }
}

/// The operating system's randomness.
#[derive(Clone)]
pub(crate) struct OsRandom;

impl Random for OsRandom {
    /// # Panics
    ///
    /// When the operating system has no randomness: with a token that can be guessed it would not
    /// be safe to go on.
    fn fill(&mut self, bytes: &mut [u8]) {
        getrandom::fill(bytes).expect("the operating system should give randomness");
    }
}

/// Sends the driver a command and waits for its answer.
pub(crate) async fn ask<C, T>(
    commands: &mpsc::Sender<C>,
    command: impl FnOnce(oneshot::Sender<T>) -> C,
) -> Result<T, Closed> {
    let (reply, answer) = oneshot::channel();
    tell(commands, command(reply)).await?;
    answer.await.map_err(|_| Closed)
}

/// Sends the driver a command that has no answer.
pub(crate) async fn tell<C>(commands: &mpsc::Sender<C>, command: C) -> Result<(), Closed> {
    commands.send(command).await.map_err(|_| Closed)
}
