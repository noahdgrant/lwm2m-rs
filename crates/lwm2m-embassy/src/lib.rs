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
//! # DTLS
//!
//! With the [feature](#features) `dtls` a server can be reached over `coaps`: DTLS 1.2 with a
//! pre-shared key, or with [raw public keys](#raw-public-keys). `Remote::secure` has the address and a
//! `PreSharedKey`, and goes where an address alone would: to [`Client::run`], [`Bootstrap::run`] and
//! [`Endpoint::run`]. `coaps_server` makes it from an account that a bootstrap server has given.
//!
//! ```
//! # #[cfg(feature = "dtls")]
//! # fn example() -> Result<(), lwm2m_embassy::InvalidPreSharedKey> {
//! use embassy_net::Ipv4Address;
//! use lwm2m_embassy::{PreSharedKey, Remote};
//!
//! let key = [0; 16]; // From where the device keeps it.
//! let key = PreSharedKey::new("my-device", key)?;
//! let server = Remote::secure((Ipv4Address::new(192, 0, 2, 1), 5684), key);
//! # let _ = server;
//! # Ok(())
//! # }
//! ```
//!
//! The identity of the key, here `my-device`, has to be the endpoint name that the client registers
//! with, unless the server has a table that says otherwise (LwM2M Transport 1.1, section 5.2.6). A
//! server refuses any other name with 4.00, which is a `RegisterFailed` although there is
//! a session.
//!
//! A host with several servers may have to be told which one is meant: `PreSharedKey::with_server_name`,
//! which `coaps_server` does with what is in SNI (`/0/x/14`) of an account. Anyone on the way can read
//! that name.
//!
//! The only cipher suite for these keys is `TLS_PSK_WITH_AES_128_CCM_8`, which every LwM2M server that
//! takes them has to have (LwM2M Transport 1.1, section 5.2.8.1). There are no certificates and no
//! Connection ID (RFC 9146).
//!
//! The device is always the client of DTLS. **Server Initiated Bootstrap of LwM2M 1.0, where the
//! bootstrap server connects to the device (LwM2M 1.0.2, section 7.1.6), is not supported over DTLS.**
//! It is optional, 1.1 does not have it, and the other side of the handshake would take flash and RAM
//! that a small device does not have to spare. A bootstrap server can start a bootstrap in a session
//! that the device has made, if the application lets it with [`listen`](lwm2m_client::endpoint::Config::listen).
//!
//! A session is made when there is something to send, and again when it is needed:
//!
//! - When the device has a new address, or the server has ended the session, the client registers
//!   again in a new one. With the same address as before the session goes on.
//! - A server that has lost the session, such as in a restart, says nothing, or what it says cannot
//!   be trusted. That is noticed when a Register, an Update or a confirmable notification gets no
//!   answer, after 93 seconds by default. The client then registers again in a new session. A Send
//!   that gets no answer leads to an Update, which finds out after another 93 seconds. While Sends
//!   go on without an answer there is not an Update for each: see
//!   [`lwm2m_client::Client::send_values`].
//!   Until the client has one of these to send the server cannot reach it.
//! - Once the client has deregistered, or a bootstrap is over, the server is told that the session
//!   has ended. When the future of a `run` is dropped it is not.
//!
//! A new session goes on with the secret of the last one with that server, if the server still has it
//! (RFC 7925, section 7). Its handshake has fewer messages, and the session has keys of its own. The
//! secret is in memory only, for 24 hours from the full handshake at most (RFC 5246, appendix F.1.4). It
//! goes when a handshake fails, when `run` gets a server at another address or port, and when the account of
//! an [`Endpoint`] changes. Each bootstrap of an [`Endpoint`] begins with a full handshake.
//!
//! **After the 24 hours it only goes while `run` is polled.** A [`Client`], a [`Bootstrap`] or an [`Endpoint`]
//! that does not run any more, or that waits for its `store`, keeps the secret until it goes on or is dropped.
//! So drop one that is not needed for that long.
//!
//! A device with smaller [`Buffers`] asks for records that fit, with
//! `PreSharedKey::with_max_fragment_length` (RFC 7925, section 15).
//!
//! With a key that is not the server's there is no session, and registering fails like with a server
//! that does not answer. `Client::dtls_failure` says more, as far as the server does: some do not
//! answer then.
//!
//! The Server object has the last alert that came from its server (`/1/x/11`), also one that ends
//! nothing, such as a warning. The Server object gets the last of those of a handshake once that is
//! over, whatever came of it, so that a server that observes it is not notified of each. In a session
//! one that is not encrypted is ignored.
//!
//! An alert of the server ends a handshake of a client of LwM2M 1.1, if it is one of those after
//! which that has to consider the handshake failed (LwM2M Transport 1.1, section 5.2.9), and
//! `Client::dtls_failure` has it. In a handshake it is not encrypted, so **anyone who can send
//! datagrams to the device from the address of its server can keep it from ever registering**, with
//! an alert for each handshake, while the server works. With `PreSharedKey::outlast_alerts` an
//! alert does not do that: the handshake then goes on for its 60 seconds, and only when it is not
//! done by then does `Client::dtls_failure` have the last fatal alert that came. That is always so
//! for a client of LwM2M 1.0, whose text does not say what comes of an alert. Other forged messages
//! can still make a handshake fail, which DTLS 1.2 cannot prevent. An [`Endpoint`] goes to its
//! bootstrap server if an alert says that the credentials are wrong
//! ([`lwm2m_client::needs_credentials`]), no more often than its limits allow, and goes on trying
//! with those that it has.
//!
//! ## Raw public keys
//!
//! With the [feature](#features) `raw-public-keys` the device can have a key pair and the public key of
//! its server in place of a pre-shared key. CoAP has these as mandatory (RFC 7252, section 9), so a
//! device needs the feature to have all that the specification asks for.
//!
//! ```
//! # #[cfg(feature = "raw-public-keys")]
//! # fn example(public: &[u8], private: &[u8], servers: &[u8]) -> Result<(), lwm2m_embassy::InvalidRawPublicKey> {
//! use embassy_net::Ipv4Address;
//! use lwm2m_embassy::{RawKeyPair, RawPublicKey, RawPublicKeys, Remote};
//!
//! // All in DER, from where the device keeps them.
//! let own = RawKeyPair::new(RawPublicKey::new(public)?, private)?;
//! let keys = RawPublicKeys::new(own, RawPublicKey::new(servers)?);
//! let server = Remote::secure((Ipv4Address::new(192, 0, 2, 1), 5684), keys);
//! # let _ = server;
//! # Ok(())
//! # }
//! ```
//!
//! `dtls_server` makes it from an account with raw public keys (1 in `/0/x/2`), and from one with a
//! pre-shared key too. All that this page says of a `PreSharedKey` and its sessions is so for
//! `RawPublicKeys`, which has the same settings.
//!
//! - The cipher suite is `TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8`, and the only curve is P-256 (RFC 7252,
//!   section 9.1.3.2). The server has to have them too.
//! - The server can also be known by the identifier of its public key (RFC 7252, section 9.1.3.2.1), with
//!   `RawPublicKeys::with_identifier`, or in an account by the SHA-256 hash of the key (Matching Type 1,
//!   `/0/x/13`). An account with a SHA-384 or a SHA-512 hash is refused.
//! - With a server that shows another key there is no session, and `Client::dtls_failure` has
//!   `DtlsFailure::OtherPublicKey`.
//! - It takes more. In the example for the DWM3001CDK that is 58 KiB of flash. In an emulated Cortex-M4F,
//!   the session alone took 5.2 KiB of the heap at most in its handshake, and not 2.8 KiB, and 11.4 KiB of
//!   the stack, and not 8.5 KiB.
//! - It computes for long, and **nothing else in the same executor runs meanwhile**. These are the
//!   numbers with `opt-level = "z"` in that emulator, and the least that they take at 64 MHz:
//!
//!   | When | Instructions | At 64 MHz |
//!   |---|---|---|
//!   | Before the first session since the chip started, where the cryptography is tried out | 72 million | 1.1 s |
//!   | Before each session, for the keys of its account | 56 million | 0.9 s |
//!   | In a handshake, nearly all of it for one datagram | 59 million | 0.9 s |
//!   | In one that goes on with an earlier session | 0.4 million | 6 ms |
//!
//!   So the first connection takes 2 seconds at once and then 0.9, each other server 0.9 and 0.9, and a
//!   new session with the same server 0.9, and 0.9 more when it does not go on with the last one. Other
//!   tasks run between these steps, also when an `Endpoint` does them for several servers, but not
//!   between the first two in the table. A watchdog has to wait for clearly longer than 2 seconds, or
//!   longer still with a slower clock.
//!
//! ## The randomness has to be good
//!
//! Each session has a ChaCha12 generator of its own, whose seed is 32 bytes of the `random` of its
//! client. That has to be a cryptographically secure source, such as the hardware's: one that nobody can
//! guess, and that does not give the same again, not after a restart and not to another client. A
//! counter, the time or the serial number of the chip is not.
//!
//! Every record has 8 random bytes as its nonce. If these repeat with the same keys, whoever listens
//! learns what the two records say, and can forge others. If the device starts with the same numbers
//! as before, whoever recorded that session can play the server's side of it again: the device then
//! takes what the server wrote and executed at the time once more.
//!
//! The clients also take the tokens of their messages from `random`, and those are no secret without
//! DTLS. So never give two clients clones of a generator that go on with the same numbers: what one
//! sends in the clear is then what the sessions of the other are made from. Clones have to draw from
//! one source, as those of a reference to it do.
//!
//! ## Keys stay in memory
//!
//! Keys are not wiped from memory after use: not the pre-shared and the private ones, their copies in the objects
//! and in each session, or those that a session makes from them. Memory that is free again can still
//! have them.
//!
//! ## What it takes
//!
//! These are not settings, and are chosen for a chip with 128 KiB of RAM:
//!
//! - A handshake has 60 seconds. What is not answered is sent again after about a second, and then
//!   after twice as long each time.
//! - At most 5 datagrams wait, each way, and those of a handshake that is not authenticated yet have
//!   at most 4 KiB. What comes past that is dropped.
//!
//! Nothing protects a handshake before both ends have shown that they have the key. Whoever can send
//! datagrams from the server's address can hold it up, or have it fail, for as long as they go on.
//! The device tries again as for a server that does not answer.
//!
//! The READMEs of the [examples](https://github.com/noahdgrant/lwm2m-rs/tree/main/examples) say what
//! that is in flash, heap and stack.
//!
//! # Limits
//!
//! Without a key everything is sent in the clear, and neither end knows who the other is. A datagram
//! that comes from another address than the server's is dropped, but the address of a datagram can be
//! forged. That goes for a bootstrap too: the keys that a bootstrap server gives are then sent in the
//! clear.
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
//!
//! `raw-public-keys` is off by default, and turns `dtls` on too: see [there](#raw-public-keys). Without it
//! a device has nothing of elliptic curves in its flash.
//!
//! `dtls` is off by default, and [`coaps`](#dtls) needs it. A device without it has none of it in its
//! flash. A dependency of it has the crate `getrandom`, which does not build for a microcontroller by
//! itself, though nothing calls it. So the application needs this in its `.cargo/config.toml`:
//!
//! ```toml
//! [target.thumbv7em-none-eabihf]
//! rustflags = ["--cfg", 'getrandom_backend="custom"']
//! ```

#![no_std]

extern crate alloc;

mod bootstrap;
mod client;
#[cfg(feature = "dtls")]
mod dtls;
mod endpoint;
mod link;
mod time;

#[cfg(feature = "dtls")]
pub use bootstrap::coaps_server;
#[cfg(feature = "raw-public-keys")]
pub use bootstrap::dtls_server;
pub use bootstrap::{
    Bootstrap, BootstrapError, Bootstrapped, coap_server, default_bootstrap_config,
};
pub use client::{Buffers, Client, default_client_config};
#[cfg(feature = "dtls")]
pub use dtls::{DtlsFailure, DtlsKeys, InvalidPreSharedKey, PreSharedKey};
#[cfg(feature = "raw-public-keys")]
pub use dtls::{InvalidRawPublicKey, RawKeyPair, RawPublicKey, RawPublicKeys};
pub use endpoint::{Endpoint, EndpointBuffers, StartError, default_endpoint_config};
pub use link::Remote;
#[cfg(feature = "dtls")]
pub use lwm2m_core::dtls::{HandshakeParams, MaxFragmentLength};
#[cfg(feature = "raw-public-keys")]
pub use lwm2m_core::dtls::{NoPublicKeyIdentifier, PublicKeyIdentifier};
pub use time::instant;

/// Compiles the example in the README.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;
