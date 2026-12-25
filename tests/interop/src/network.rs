use std::{marker::PhantomData, process::Command};

use nix::sched::{CloneFlags, unshare};

/// A network of the test's own, with only a loopback interface.
///
/// Leshan's server only starts with its default ports, so each test needs its own, and tests can
/// then run at the same time. The thread that makes it is in it, with the threads and processes
/// that thread starts from then on. So it is for `#[tokio::test]` as it is by default, with one
/// thread, and comes before any socket.
pub struct Network {
    /// It is the thread's.
    not_send: PhantomData<*const ()>,
}

impl Network {
    /// Moves this thread into a new network.
    #[expect(clippy::new_without_default, reason = "it changes the thread")]
    pub fn new() -> Self {
        unshare(CloneFlags::CLONE_NEWNET)
            .expect("no right to make a network: run scripts/interop.sh");
        let up = Command::new("ip")
            .args(["link", "set", "lo", "up"])
            .status()
            .expect("ip, of iproute2, runs");
        assert!(up.success(), "the loopback interface is not up");
        Self {
            not_send: PhantomData,
        }
    }
}
