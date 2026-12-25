//! The LwM2M server: the devices that registered, and the requests sent to them.
//!
//! [`Server`] accepts registrations, and keeps the devices registered.
//!
//! It does no I/O and needs only `alloc`, as [`lwm2m_core`] does.

#![no_std]

extern crate alloc;

mod access;
mod registry;
mod server;

pub use access::{Access, AllowAll, Refusal};
pub use registry::{Registration, RegistrationId};
pub use server::{Config, Event, Server};
