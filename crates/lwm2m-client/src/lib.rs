//! The LwM2M client: what runs on a device.
//!
//! [`Client`] registers with a server, and keeps the registration alive.
//!
//! It does no I/O and needs only `alloc`, as [`lwm2m_core`] does.

#![no_std]

extern crate alloc;

mod client;

pub use client::{Client, Config, Event, Failure, RegistrationError, Request, Retry};
