//! The parts of LwM2M that a client and a server share.
//!
//! Nothing here does I/O, reads a clock or needs an operating system: the caller passes in
//! the bytes it received and the time, and sends the bytes it is given. It needs `alloc`.
//!
//! The client is in [`lwm2m-client`](https://docs.rs/lwm2m-client) and the server in
//! [`lwm2m-server`](https://docs.rs/lwm2m-server). [`lwm2m`](https://docs.rs/lwm2m) has all of them.
//!
//! # What may change in any release
//!
//! The message layer is public for those crates, which take only the version of this one that is
//! released with them. It may change in any release, also where the version says that nothing
//! breaks: [`blockwise`], [`exchange`], [`coap`], [`dtls`], [`observe`], and each function that reads or
//! writes a [`Packet`](coap::Packet), such as [`Register::read`](registration::Register::read).
//! What the crates above give their users of it does not: [`exchange::Params`],
//! [`exchange::SendError`], [`blockwise::Params`], [`blockwise::BlockSize`] and
//! [`blockwise::Failure`].

#![no_std]

pub mod arguments;
pub mod attributes;
pub mod blockwise;
pub mod bootstrap;
pub mod discover;
pub mod dtls;
pub mod exchange;
#[doc(hidden)]
pub mod fresh;

/// CoAP messages: the types LwM2M messages are built from.
pub use coap_lite as coap;

extern crate alloc;

pub mod data;
mod limit;
pub mod links;
pub mod observe;
mod options;
pub mod path;
pub mod random;
pub mod registration;
pub mod status;

/// Compiles and runs the example in the README.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;
