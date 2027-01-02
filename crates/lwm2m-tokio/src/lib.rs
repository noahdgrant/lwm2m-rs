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
//! LwM2M 1.0 lets the bootstrap server start one, with [`BootstrapServer::handle`], when the
//! device's [`Config::listen`](lwm2m_client::endpoint::Config::listen) allows it. That needs a connection
//! that the device has made,
#![cfg_attr(
    feature = "dtls",
    doc = "or one that the server makes: [`DtlsHandle`] connects to a device with a [`DtlsListener`]."
)]
#![cfg_attr(
    not(feature = "dtls"),
    doc = "or with the feature `dtls` one that the server makes."
)]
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
//! take the place of [`UdpConnector`] and [`UdpServer`]: DTLS 1.2, with a pre-shared key, a raw
//! public key or a certificate for each client. What to know of it:
//!
//! - There are no Connection IDs (RFC 9146), so a client whose address changes does another handshake. It
//!   goes on with its last session, if the server still has that, which needs no public keys and fewer
//!   messages (RFC 7925, section 7). Nothing of a session is stored, so after a restart the handshake is a
//!   full one. The client [notices](UdpConnector#when-the-device-gets-another-address)
//!   a new address of its own soon, but one that a NAT gives it only when its next Update gets no
//!   answer. Until then the server cannot reach it.
//! - The specification asks a server for TLS_PSK_WITH_AES_128_CBC_SHA256 and
//!   TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256 (LwM2M Transport 1.1, sections 5.2.8.1 to 5.2.8.3).
//!   They are weaker than the others, so a server uses them only with a client that has no other,
//!   and offers them last to a device that it connects to. If none of your devices needs them, turn
//!   them off with `DtlsCredentials::without_cbc_cipher_suites`, or leave out the feature `cbc`,
//!   which is on by default. Our client never offers them.
//! - A certificate is one that the other side knows, or it leads to an authority that is trusted
//!   there. It has to be valid now, by the clock of the system
#![cfg_attr(
    feature = "dtls",
    doc = "  or [another one](CertificateChecks::with_clock): without the time none is accepted."
)]
#![cfg_attr(
    not(feature = "dtls"),
    doc = "  or another one: without the time none is accepted."
)]
#![cfg_attr(
    feature = "dtls",
    doc = "  Nothing asks an authority whether it has revoked one. The application gives those that are\n  revoked, such as from an update, and can change that [list](RevokedCertificates) at any time."
)]
#![cfg_attr(
    not(feature = "dtls"),
    doc = "  Nothing asks an authority whether it has revoked one. The application can\n  say which are, and that list is part of the feature `dtls`."
)]
//! - Name constraints on directory names, such as `O=Factory`, are not in the library that follows
//!   certificates to an authority, `rustls-webpki`. It refuses every certificate below an authority with
//!   one. If yours has one, add [these lines](#name-constraints-on-directory-names) to your workspace.
//! - The protocol is that of the crate `dtls-rs`, with the cryptography of the RustCrypto crates. Nobody
//!   has audited `dtls-rs`.
//! - An [`Alert`] of the server ends a handshake of a client of LwM2M 1.1, if it is one of those
//!   after which that has to consider the handshake failed (LwM2M Transport 1.1, section 5.2.9).
//!   Before a handshake is done anyone can forge one, so **anyone who can send datagrams to the
//!   device from the address of its server can keep it from ever registering**, with an alert for
//!   each handshake, while the server works. With `outlast_alerts` of the
#![cfg_attr(
    feature = "dtls",
    doc = "  [`DtlsConnector`](DtlsConnector::outlast_alerts) or the [`AccountConnector`](AccountConnector::outlast_alerts)"
)]
#![cfg_attr(
    not(feature = "dtls"),
    doc = "  `DtlsConnector` or the `AccountConnector`"
)]
//!   an alert does not do that: the handshake then goes on for its 60 seconds, as the server may
//!   still answer, and only when it fails is the last fatal alert the reason. That is always so for
//!   a client of LwM2M 1.0, whose text does not say what comes of an alert. Other forged messages
//!   can still make a handshake fail, which DTLS 1.2 cannot prevent. An [`Endpoint`] whose server
//!   says that the credentials are wrong bootstraps, no more often than its limits say, and goes on
//!   trying with those it has. What a forged alert can cost is in [`lwm2m_client::endpoint`].
//! - A client of LwM2M 1.0 that connects to its server always compares the name with the
//!   certificate (LwM2M 1.0.2, section 7.1.9). One of 1.1 does not when it knows the certificate in
//!   full (LwM2M Transport 1.1, section 5.2.8.3).
//! - The Server object has the last alert that came from its server (`/1/x/11`), also one that ends
//!   nothing, such as a warning. Of those of a handshake it gets only the last, once the handshake is
//!   over, whatever came of it. So a server that observes it is not notified of each that somebody
//!   forges. In a session one that is not encrypted is ignored.
//! - The pre-shared keys and the private keys that this crate holds are wiped from memory when it is
//!   done with them, and so is a private key that `dtls-rs` has for a session. Its copies of a
//!   pre-shared key may not be, and the keys in the Security object are not.
//!
//! ## Name constraints on directory names
//!
//! An authority may only sign for some names when its certificate says so (RFC 5280, section 4.2.1.10).
//! Below one with such a constraint on directory names every certificate is refused, also a right one.
//! These lines in the `Cargo.toml` of your workspace have `rustls-webpki` from
//! [a fork](https://github.com/noahdgrant/webpki) that compares them. Cargo takes them only from there,
//! so this crate cannot bring them:
//!
//! ```toml
//! [patch.crates-io]
//! rustls-webpki = { git = "https://github.com/noahdgrant/webpki", rev = "53d30a4db8c9c88664ed8d2615fc38678127a303" }
//! ```
//!
//! They replace `rustls-webpki` for everything in your workspace, `rustls` included if you have it. It also
//! stays at that commit: **later fixes of `rustls-webpki` on crates.io do not get to you** until you change
//! the lines or take them out.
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

mod accept;
mod account;
#[cfg(all(test, target_os = "linux"))]
mod address_tests;
mod bootstrap;
mod bootstrap_server;
mod client;
#[cfg(feature = "dtls")]
mod dtls;
mod endpoint;
#[cfg(all(test, feature = "dtls"))]
#[path = "../tests/keys/mod.rs"]
mod keys;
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
    Certificate, CertificateChecks, CertificateKeyPair, CertificateUrl, DtlsConfig, DtlsConnection,
    DtlsConnector, DtlsCredentials, DtlsDevice, DtlsError, DtlsHandle, DtlsIdentity, DtlsListener,
    DtlsPeer, DtlsServer, DtlsSession, DtlsSessionStore, EndpointIsIdentity, PreSharedKey,
    RawKeyPair, RawPublicKey, RevokedCertificate, RevokedCertificates, ServerCertificate,
};
pub use endpoint::{Endpoint, EndpointDriver, EndpointEvent};
#[cfg(feature = "dtls")]
pub use lwm2m_core::{
    bootstrap::{CertificateUsage, Matching},
    dtls::{HandshakeParams, MaxFragmentLength, NoPublicKeyIdentifier, PublicKeyIdentifier},
};
pub use observation::{NOTIFICATION_CAPACITY, Notification, Notifications};
pub use runtime::{Closed, EVENT_CAPACITY};
pub use server::{DeviceId, Server, ServerDriver, ServerError};
pub use transport::{AccessNotChosen, Alert, Connection, Connector, Received, ServerTransport};
pub use udp::{InvalidServer, UdpConnection, UdpConnector, UdpPeer, UdpServer};

/// Compiles and runs the example in the README.
#[cfg(all(doctest, feature = "dtls"))]
#[doc = include_str!("../README.md")]
struct Readme;
