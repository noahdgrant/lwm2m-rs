//! The LwM2M server: the devices that registered, and the requests sent to them.
//!
//! [`Server`] accepts registrations, keeps the devices registered, sends them [`Request`]s,
//! observes them, and takes what they send by themselves.
//! [`BootstrapServer`](bootstrap::BootstrapServer) gives devices the servers to register with.
//!
//! It does no I/O and needs only `alloc`, as [`lwm2m_core`] does.
//! [`lwm2m-tokio`](https://docs.rs/lwm2m-tokio) runs it on Tokio, and
//! [`lwm2m-client`](https://docs.rs/lwm2m-client) is a client.

#![no_std]

extern crate alloc;

mod access;
pub mod bootstrap;
mod model;
mod observation;
mod pending;
mod probed;
mod registry;
mod request;
mod server;

pub use access::{Access, AnyNameFromAnywhere, NamesByAddress, Refusal};
pub use model::well_known_type;
pub use observation::{ObservationEnd, ObservationId, Observe};
pub use pending::RequestId;
pub use registry::{ParseRegistrationIdError, Registration, RegistrationId};
pub use request::{Answer, Content, Request, RequestError, Unreadable};
pub use server::{Config, Event, Server};

/// Compiles and runs the example in the README.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;
