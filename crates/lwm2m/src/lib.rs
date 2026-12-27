//! Lightweight M2M (LwM2M) client and server in Rust.
//!
//! This crate re-exports the others, each behind a feature of the same name. For a
//! microcontroller, turn the default features off and `embassy` on, or only `client` when it does
//! not run Embassy.
//!
//! With an operating system, start from `tokio`: its `Client` and `Server` have the sockets and
//! the timers, and take their parameters from the other modules. The feature `dtls` gives it coaps.
//!
//! The feature `firmware-update` adds the Firmware Update object, `client::firmware`. It is not on by
//! default.
//!
//! The feature `cbc` gives a server on Tokio the cipher suites with CBC, which LwM2M asks of it and
//! which are weaker. It is on by default. A server uses them only with a client that has no other,
//! offers them last to a device that it connects to, and can turn them off.
//!
//! The [README](https://github.com/noahdgrant/lwm2m-rs#readme) has a client and a server to start
//! from, and says what is supported. The crates are [`lwm2m-core`](https://docs.rs/lwm2m-core),
//! [`lwm2m-client`](https://docs.rs/lwm2m-client), [`lwm2m-server`](https://docs.rs/lwm2m-server),
//! [`lwm2m-tokio`](https://docs.rs/lwm2m-tokio) and
//! [`lwm2m-embassy`](https://docs.rs/lwm2m-embassy).

#![no_std]
#![cfg_attr(docsrs, feature(doc_cfg))]

#[cfg(feature = "client")]
pub use lwm2m_client as client;
pub use lwm2m_core as core;
#[cfg(feature = "embassy")]
pub use lwm2m_embassy as embassy;
#[cfg(feature = "server")]
pub use lwm2m_server as server;
#[cfg(feature = "tokio")]
pub use lwm2m_tokio as tokio;

/// Compiles the examples in the README.
#[cfg(all(doctest, feature = "tokio"))]
#[doc = include_str!("../README.md")]
struct Readme;
