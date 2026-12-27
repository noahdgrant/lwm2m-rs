# lwm2m-server

A Lightweight M2M (LwM2M) server. It accepts the registrations of devices, sends requests to them, observes them, and takes what they send. It also has a bootstrap server, which tells devices the servers to register with.

It is `no_std` with `alloc`, and does no I/O: you give it the datagrams received and the time, and send the datagrams it gives back. With Tokio, [`lwm2m-tokio`](https://crates.io/crates/lwm2m-tokio) does that for you.

```rust
use std::{net::SocketAddr, time::Duration};

use lwm2m_server::{Access, Config, Event, NamesByAddress, Server};

/// Takes a datagram. `now` is the time since the server started.
fn received<R: lwm2m_core::random::Random, P: Access<SocketAddr>>(
    server: &mut Server<SocketAddr, R, P>,
    from: SocketAddr,
    datagram: &[u8],
    now: Duration,
) {
    server.receive(from, datagram, now);
    while let Some(event) = server.poll_event() {
        if let Event::Registered { id, .. } = event {
            println!("{id} registered");
        }
    }
    while let Some((to, datagram)) = server.poll_transmit(now) {
        println!("send {} bytes to {to}", datagram.len());
    }
    // At `server.poll_timeout`, call `server.handle_timeout`, and look at the same two again.
}

fn main() {
    // Use a cryptographically secure source here.
    let random = |bytes: &mut [u8]| bytes.fill(4);
    let from = SocketAddr::from(([192, 0, 2, 1], 5683));
    // Which names may come from which addresses.
    let access = NamesByAddress::new(move |address: &SocketAddr, name: &str| {
        address.ip() == from.ip() && name == "my-device"
    });
    let mut server = Server::with_access(Config::default(), random, access);
    // A CoAP ping, which gets a reset.
    received(&mut server, from, &[0x40, 0, 0, 1], Duration::ZERO);
}
```

A client can send any endpoint name, so neither this server nor the bootstrap server, which gives out the keys of an endpoint, can be made without what checks the name. With a secure transport that is an `Access` of yours, which compares it with the identity. Without one, on a network that authenticates the devices, it is `NamesByAddress`, with a function that says which names may come from which addresses. `AnyNameFromAnywhere` checks nothing, and takes every client for the endpoint it says it is: that is for tests, and for networks that authenticate nobody.

What is supported, what is not and how it is tested is in the [README of the repository](https://github.com/noahdgrant/lwm2m-rs#what-is-supported). The oldest supported Rust is 1.89. The license is [MIT](https://github.com/noahdgrant/lwm2m-rs/blob/main/LICENSE).
