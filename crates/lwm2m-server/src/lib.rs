//! The LwM2M server: the devices that registered, and the requests sent to them.
//!
//! It does no I/O and needs only `alloc`, as [`lwm2m_core`] does.

#![no_std]
