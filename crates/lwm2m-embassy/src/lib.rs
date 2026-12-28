//! The LwM2M client on a microcontroller: [`lwm2m_client`] with the UDP sockets and the timers of
//! [Embassy](https://embassy.dev).
//!
//! [`Client`] registers with a server and answers its requests with the application's objects. It
//! goes on through a lost link, and registers again when the device has a new address. [`Bootstrap`]
//! gets the servers from a bootstrap server, for a device that does not know them. [`Endpoint`] does
//! both for all the servers of a device, and decides when to do which. A device that only uses the
//! one does not have the code of the others in its flash.
//!
//! ```no_run
//! use embassy_futures::join::join;
//! use embassy_net::{IpEndpoint, Stack};
//! use lwm2m_client::objects::{Device, Server};
//! use lwm2m_core::registration::Register;
//! use lwm2m_embassy::{Buffers, Client, default_client_config};
//!
//! /// `random` fills a slice from the hardware's random number generator.
//! async fn lwm2m(stack: Stack<'static>, server: IpEndpoint, random: fn(&mut [u8])) {
//!     let client = Client::new(
//!         Register::new("my-device", 300),
//!         (Server::new(1, 300), Device::default()),
//!         default_client_config(),
//!         random,
//!     )
//!     .expect("the registration can be sent");
//!     client.register();
//!
//!     let mut buffers: Buffers = Buffers::new();
//!     let application = async {
//!         loop {
//!             let _event = client.next_event().await;
//!             // Show whether `client.is_registered()`, or do what the server wrote.
//!         }
//!     };
//!     join(client.run(stack, server, &mut buffers), application).await;
//! }
//! ```
//!
//! # What the application has to have
//!
//! - A heap, which is a `#[global_allocator]`. The client is `no_std`, but keeps what it knows
//!   there.
//! - A task that runs the network stack, with room in its `StackResources` for one more socket. An
//!   [`Endpoint`] needs one for each server, and one for the bootstrap server.
//! - A time driver of `embassy-time`, which nearly every HAL of Embassy has. Its time has to go on
//!   while the device sleeps.
//! - The address of the server. If all it has is a name, it asks for the address with
//!   `Stack::dns_query` (the `dns` feature of `embassy-net`), and again when the server no longer
//!   answers there: [`Client::run`] can be stopped and run with another. [`Endpoint::run`] asks for it
//!   each time.
//!
//! # Limits
//!
//! There is no DTLS yet, so everything is sent in the clear and neither end knows who the other
//! is. A datagram that comes from another address than the server's is dropped, but the address of a
//! datagram can be forged. That goes for a bootstrap too: the keys that a bootstrap server gives are
//! sent in the clear.
//!
//! By default a server gets all that the specification gives it, such as an Update each time it asks
//! for one. So anyone who forges its address can have the device send all the time, and bootstrap and
//! write its flash. [`protected`](lwm2m_client::endpoint::Config::protected) of each configuration
//! has limits against that: see [`lwm2m_client::endpoint`](lwm2m_client::endpoint#protections).
//!
//! # Features
//!
//! `proto-ipv4` and `medium-ethernet` are on by default, and `proto-ipv6` is not. Each turns on the
//! one of `embassy-net` that has its name. A server with an IPv4 address needs `proto-ipv4` of this
//! crate, and one with an IPv6 address `proto-ipv6`. Turning it on in `embassy-net` alone is not
//! enough: the client then takes the network to be down, and sends nothing. For another medium turn
//! it on in `embassy-net`, and `medium-ethernet` off here.

#![no_std]

extern crate alloc;

mod bootstrap;
mod client;
mod endpoint;
mod time;

pub use bootstrap::{
    Bootstrap, BootstrapError, Bootstrapped, coap_server, default_bootstrap_config,
};
pub use client::{Buffers, Client, default_client_config};
pub use endpoint::{Endpoint, EndpointBuffers, StartError, default_endpoint_config};
pub use time::instant;

/// Compiles the example in the README.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;
