//! The LwM2M server: the devices that registered, and the requests sent to them.
//!
//! [`Server`] accepts registrations, keeps the devices registered, and sends them [`Request`]s.
//! [`BootstrapServer`](bootstrap::BootstrapServer) gives devices the servers to register with.
//!
//! It does no I/O and needs only `alloc`, as [`lwm2m_core`] does.

#![no_std]

extern crate alloc;

mod access;
pub mod bootstrap;
mod model;
mod pending;
mod registry;
mod request;
mod server;

pub use access::{Access, AllowAll, Refusal};
pub use model::well_known_type;
pub use pending::RequestId;
pub use registry::{ParseRegistrationIdError, Registration, RegistrationId};
pub use request::{Answer, Content, Request, RequestError, Unreadable};
pub use server::{Config, Event, Server};
