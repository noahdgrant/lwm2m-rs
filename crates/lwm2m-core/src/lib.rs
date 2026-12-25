//! The parts of LwM2M that a client and a server share.
//!
//! Nothing here does I/O, reads a clock or needs an operating system: the caller passes in
//! the bytes it received and the time, and sends the bytes it is given. It needs `alloc`.

#![no_std]

pub mod arguments;
pub mod attributes;
pub mod blockwise;
pub mod bootstrap;
pub mod discover;
pub mod exchange;

/// CoAP messages: the types LwM2M messages are built from.
pub use coap_lite as coap;

extern crate alloc;

pub mod data;
mod limit;
pub mod links;
pub mod observe;
pub mod path;
pub mod random;
pub mod registration;
