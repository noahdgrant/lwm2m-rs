//! Runs the demos of [Eclipse Leshan](https://github.com/eclipse-leshan/leshan), for tests.
//!
//! `scripts/interop.sh` runs the tests: they need Java, the demos and a user namespace. To add
//! one, start with a [`Network`], and wait for a line of a log, an event or an answer, never for
//! time. Everything that waits panics after [`PATIENCE`]. What the demos print is in the output of
//! a test that fails.
#![cfg(target_os = "linux")]

mod bootstrap;
mod client;
mod files;
mod network;
mod process;
mod server;

use std::{future::Future, time::Duration};

pub use bootstrap::LeshanBootstrapServer;
pub use client::LeshanClient;
pub use files::file;
pub use network::Network;
pub use server::{ClientCredentials, LeshanServer};

/// How long something may take before the test fails. It is long, as a busy machine can be slow.
pub const PATIENCE: Duration = Duration::from_secs(60);

/// Waits for `future`, and panics when it takes longer than [`PATIENCE`].
pub async fn soon<T>(what: &str, future: impl Future<Output = T>) -> T {
    match tokio::time::timeout(PATIENCE, future).await {
        Ok(output) => output,
        Err(_) => panic!("waited too long for {what}"),
    }
}
