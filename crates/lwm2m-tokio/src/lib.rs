//! Runs the LwM2M client and server on Tokio: the sockets, the timers and the randomness.
//!
//! [`Client`] and [`Server`] are handles, cheap to clone. Each comes with a driver, which has the
//! connection and the state machine, and does the work while its `run` is polled. It is a future
//! and not a task that is already running, so that the application picks where it runs, sees when
//! it ends, and can ask for the events before the first can happen.
//!
//! The driver of a client has the application's objects ([`lwm2m_client::Object`]) and answers the
//! server from them. The application changes them through the handle.
//!
//! ```no_run
//! use lwm2m_client::objects::{Device, Server};
//! use lwm2m_core::registration::Register;
//! use lwm2m_tokio::{Client, UdpConnector};
//!
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! let (client, driver) = Client::new(
//!     UdpConnector::new("leshan.example.com:5683")?,
//!     Register::new("my-device", 300),
//!     (Server::new(1, 300), Device::default()),
//! )?;
//! let mut events = client.events()?;
//! tokio::spawn(driver.run());
//!
//! client.register().await?;
//! println!("{:?}", events.recv().await?);
//! client
//!     .with_objects(|(_, device)| device.battery_level = Some(80))
//!     .await?;
//! # Ok(())
//! # }
//! ```
//!
//! The state machines are in [`lwm2m_client`] and [`lwm2m_server`], and what they share in
//! [`lwm2m_core`]. [`lwm2m`](https://docs.rs/lwm2m) has all of them in one crate.
//!
//! # Bootstrap
//!
//! [`Bootstrap`] asks a bootstrap server for the servers to register with, and
//! [`BootstrapServer`] is one. [`AccountConnector`] connects to a server that a device has an
//! account of. [`Bootstrap::run_with_store`] is for a device that may fail to store what it is given.
//!
//! [`Endpoint`] does all of it: it registers with each server in the order that the specification
//! sets, and bootstraps when it has to.
//!
//! What a bootstrap gives may be keys, so it should be over DTLS as well. The device then has a key
//! for the bootstrap server from the start, and gets only the configuration of its own identity.
//!
//! # Security
//!
//! By default a device does all that the specification has a server ask of it, however often that is:
//! each Update, each new registration, each bootstrap. Over UDP alone anyone who forges the server's
//! address can ask for it too. [`protected`](lwm2m_client::endpoint::Config::protected) of each
//! configuration has limits against that: see
//! [`lwm2m_client::endpoint`](lwm2m_client::endpoint#protections).
//!
//! Over UDP alone anyone can read and forge everything, and send any endpoint name. So a server and a
//! bootstrap server over UDP are only made with a choice of the names they take. Where the network
//! authenticates the devices, [`NamesByAddress`](lwm2m_server::NamesByAddress) says which may come
//! from which addresses, as the specification asks (LwM2M Transport 1.1, section 5.3). It encrypts
//! nothing. [`AnyNameFromAnywhere`](lwm2m_server::AnyNameFromAnywhere) takes each client for the
//! endpoint it says it is, and a bootstrap server then gives it the configuration of that one, with
//! its keys. With the feature `dtls`, on by default,
#![cfg_attr(feature = "dtls", doc = "[`DtlsConnector`] and [`DtlsServer`]")]
#![cfg_attr(not(feature = "dtls"), doc = "`DtlsConnector` and `DtlsServer`")]
//! take the place of [`UdpConnector`] and [`UdpServer`]: DTLS 1.2, with a pre-shared key for each
//! client. What to know of it:
//!
//! - There are no Connection IDs (RFC 9146) and sessions are not resumed. A client whose address
//!   changes does a full handshake. It [notices](UdpConnector#when-the-device-gets-another-address)
//!   a new address of its own soon, but one that a NAT gives it only when its next Update gets no
//!   answer. Until then the server cannot reach it.
//! - The server does not have TLS_PSK_WITH_AES_128_CBC_SHA256, which the specification asks of it
//!   (LwM2M Transport 1.1, section 5.2.8.1). A client that has no other suite cannot connect.
//! - The protocol is that of the crate `dimpl`, with the cryptography of the RustCrypto crates. No
//!   independent audit of `dimpl` is known.
//! - Before a handshake is done anyone can forge an [`Alert`], so one that is not encrypted does not
//!   end the handshake. It goes on for its 60 seconds, as the server may still answer, and only when
//!   it fails is the alert the reason. An [`Endpoint`] whose server says that the credentials are
//!   wrong bootstraps, no more often than its limits say, and goes on trying with those it has.
//!   What a forged one can cost is in [`lwm2m_client::endpoint`].
//! - `dimpl` does not say which alerts it gets that end nothing, such as a warning.
//! - Keys are not wiped from memory after use, and are there for as long as a session is.
//!
//! # Limits
//!
//! - A driver never waits for the application. Events go to each receiver of a
//!   [`broadcast`](tokio::sync::broadcast) channel, and a receiver that falls more than
//!   [`EVENT_CAPACITY`] behind loses the oldest: its next `recv` says how many
//!   ([`Lagged`](tokio::sync::broadcast::error::RecvError::Lagged)), and the handle's methods say
//!   how things are now.
//! - Those events may be large. [`max_values`] and [`max_request_body`] limit one Send, and not all
//!   that a slow receiver has not taken: 1,024 Sends of 16 KiB can take some 350 MB.
//! - An observation keeps [`NOTIFICATION_CAPACITY`] notifications for its reader, which loses the
//!   oldest past that and is told so. The room for them, about 2 KiB, is taken from the start: some
//!   200 MB at the limit of 100,000 observations ([`max_all_observations`]).
//! - A handle's methods wait while many others are being served. Dropping such a future is fine at
//!   any time. What it asked for may still be done, but a request to a device that was not sent yet
//!   is not sent.
//! - The driver ends once every handle is dropped. Then, or when the driver is dropped, the
//!   events end after those already there, and what still waits for an answer gets [`Closed`].
//!
//! [`max_all_observations`]: lwm2m_server::Config::max_all_observations
//! [`max_request_body`]: lwm2m_core::blockwise::Params::max_request_body
//! [`max_values`]: lwm2m_server::Config::max_values

#![cfg_attr(docsrs, feature(doc_cfg))]

mod account;
#[cfg(all(test, target_os = "linux"))]
mod address_tests;
mod bootstrap;
mod bootstrap_server;
mod client;
#[cfg(feature = "dtls")]
mod dtls;
mod endpoint;
mod observation;
mod runtime;
mod server;
mod transport;
mod udp;

pub use account::{AccountConnection, AccountConnector, UnsupportedAccount};
pub use bootstrap::{
    Bootstrap, BootstrapError, BootstrapEvent, Bootstrapped, FinishAnswer, default_bootstrap_config,
};
pub use bootstrap_server::{BootstrapHandle, BootstrapServer, BootstrapStartError};
pub use client::{Client, ClientDriver, ClientError, ClientEvent, default_client_config};
#[cfg(feature = "dtls")]
pub use dtls::{
    DtlsConfig, DtlsConnection, DtlsConnector, DtlsError, DtlsPeer, DtlsServer, EndpointIsIdentity,
    PreSharedKey,
};
pub use endpoint::{Endpoint, EndpointDriver, EndpointEvent};
pub use observation::{NOTIFICATION_CAPACITY, Notification, Notifications};
pub use runtime::{Closed, EVENT_CAPACITY};
pub use server::{DeviceId, Server, ServerDriver, ServerError};
pub use transport::{AccessNotChosen, Alert, Connection, Connector, ServerTransport};
pub use udp::{InvalidServer, UdpConnection, UdpConnector, UdpPeer, UdpServer};

/// Compiles and runs the example in the README.
#[cfg(all(doctest, feature = "dtls"))]
#[doc = include_str!("../README.md")]
struct Readme;
