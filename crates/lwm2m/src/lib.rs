//! Lightweight M2M (LwM2M) client and server in Rust.
//!
//! This crate re-exports the others, each behind a feature of the same name. For a
//! microcontroller, turn the default features off and `client` on.
//!
//! With an operating system, start from `tokio`: its `Client` and `Server` have the sockets and
//! the timers, and take their parameters from the other modules. The feature `dtls` gives it coaps.

#![no_std]

#[cfg(feature = "client")]
pub use lwm2m_client as client;
pub use lwm2m_core as core;
#[cfg(feature = "server")]
pub use lwm2m_server as server;
#[cfg(feature = "tokio")]
pub use lwm2m_tokio as tokio;
