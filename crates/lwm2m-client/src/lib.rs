//! The LwM2M client: what runs on a device.
//!
//! [`Client`] registers with a server, keeps the registration alive, and answers the server's
//! requests. What the device has is in its [`Objects`], each of which is an [`Object`]. Which
//! servers there are can come from a bootstrap server: see [`bootstrap`]. For a device that has
//! several servers, or bootstraps, an [`Endpoint`](endpoint::Endpoint) does all of it in the order
//! that the specification sets.
//!
//! ```
//! use core::time::Duration;
//!
//! use lwm2m_client::{
//!     Client, Config, Contents, Definition, Error, Object, Request, Resource,
//!     objects::{Device, Server},
//! };
//! use lwm2m_core::{data::ValueType, registration::Register};
//!
//! /// An IPSO Temperature (3303) with its Sensor Value (5700).
//! struct Temperature {
//!     celsius: f64,
//! }
//!
//! const TEMPERATURE: Definition<'static> =
//!     Definition::new(3303, &[Resource::read(5700, ValueType::Float).mandatory()]);
//!
//! impl Object for Temperature {
//!     fn definition(&self) -> Definition<'_> {
//!         TEMPERATURE
//!     }
//!
//!     fn read(
//!         &mut self,
//!         _instance: u16,
//!         _resource: u16,
//!         _request: &mut Request<Contents>,
//!     ) -> Result<Contents, Error> {
//!         Ok(self.celsius.into())
//!     }
//!
//!     // The sensor is part of the device.
//!     fn delete(&mut self, _instance: u16, _request: &mut Request) -> Result<(), Error> {
//!         Err(Error::NotAllowed)
//!     }
//! }
//!
//! let mut objects = (
//!     Server::new(1, 300),
//!     Device::default(),
//!     Temperature { celsius: 21.5 },
//! );
//! // Use the device's cryptographically secure source here.
//! let random = |bytes: &mut [u8]| bytes.fill(4);
//! let parameters = Register::new("my-device", 300);
//! let mut client = Client::new(parameters, &mut objects, Config::default(), random)?;
//!
//! let now = Duration::ZERO;
//! client.register(now);
//! while let Some(datagram) = client.poll_transmit(now) {
//!     // Send it to the server, and give what comes back to `client.receive`.
//! #   assert!(!datagram.is_empty());
//! }
//! // The application has its objects to itself between the calls.
//! objects.2.celsius = 22.0;
//! # Ok::<(), lwm2m_client::RegistrationError>(())
//! ```
//!
//! What each of several servers may do is up to the Access Control object, `objects::AccessControl`,
//! with the feature `access-control`. **Without the feature a device can have only one server**, the
//! bootstrap server not counted (LwM2M Core 1.1.1, section 8). With it, and no instances of that object,
//! each may do everything, but for this: **a device of LwM2M 1.0 with several servers has to have
//! instances of an Access Control object** (LwM2M 1.0.2, section 7.3.1.3). While there are none no server may do more than a Discover.
//!
//! It does no I/O and needs only `alloc`, as [`lwm2m_core`] does.
//! [`lwm2m-tokio`](https://docs.rs/lwm2m-tokio) runs it on Tokio, and
//! [`lwm2m-server`](https://docs.rs/lwm2m-server) is a server.

#![no_std]

extern crate alloc;

mod access;
mod alert;
mod attempts;
pub mod bootstrap;
mod client;
mod dispatch;
pub mod endpoint;
#[cfg(feature = "firmware-update")]
pub mod firmware;
mod later;
mod object;
pub mod objects;
mod observation;
mod uri;

pub use alert::needs_credentials;
pub use client::{
    AccountState, Client, Config, Event, Failure, RegistrationError, Retry, SendValuesError, Sleep,
};
pub use later::{Answer, Request, Ticket};
#[cfg(feature = "firmware-update")]
pub use object::Piece;
pub use object::{
    CanWrite, Contents, Definition, Error, Object, Objects, Operations, Range, Resource, Values,
};
pub use uri::ServerUri;

/// Compiles and runs the example in the README.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;
