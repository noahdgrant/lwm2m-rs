//! The client and the server of this repository with those of Leshan. `scripts/interop.sh` runs
//! them.
#![cfg(target_os = "linux")]

mod authority;
mod bootstrap;
mod connectivity;
mod dtls;
mod embassy;
mod firmware;
mod json_1_0;
#[path = "../../../../crates/lwm2m-tokio/tests/keys/mod.rs"]
mod keys;
mod notifications;
mod observation;
mod oma;
mod ours;
mod queue_mode;
mod registration;
mod requests_from_leshan;
mod requests_to_leshan;
mod send;
mod test_object;
