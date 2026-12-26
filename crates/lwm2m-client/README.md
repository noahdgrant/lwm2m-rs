# lwm2m-client

A Lightweight M2M (LwM2M) client, which is what runs on a device. It registers with a server, keeps the registration alive, and answers the server's requests from the objects you give it. It notifies the server of what it observes, and can send values that the server did not ask for. In Queue Mode it says when the device may sleep. It can get its servers from a bootstrap server, and register with several in the order that the specification sets. With the feature `access-control` it has the Access Control object, which says what each of them may do.

It is `no_std` with `alloc`, and does no I/O: you give it the datagrams received and the time, and send the datagrams it gives back. With Tokio, [`lwm2m-tokio`](https://crates.io/crates/lwm2m-tokio) does that for you.

```rust
use std::time::Duration;

use lwm2m_client::{
    Client, Config,
    objects::{Device, Server},
};
use lwm2m_core::registration::Register;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // The objects of the device. The crate's documentation shows how to write your own.
    let mut objects = (Server::new(1, 300), Device::default());
    // Use the device's cryptographically secure source here.
    let random = |bytes: &mut [u8]| bytes.fill(4);
    let parameters = Register::new("my-device", 300);
    let mut client = Client::new(parameters, &mut objects, Config::default(), random)?;

    // The time since the device started, or any other clock that only goes forward.
    let now = Duration::ZERO;
    client.register(now);
    while let Some(datagram) = client.poll_transmit(now) {
        println!("send {} bytes to the server", datagram.len());
    }
    // Then wait for a datagram, and give it to `client.receive`, or until `client.poll_timeout`,
    // and call `client.handle_timeout`. After each, look at `poll_transmit` and `poll_event`.
    Ok(())
}
```

It has the Device object ready made, and those about the network of the device and where it is: Connectivity Monitoring, Location and Connectivity Statistics. Your code gives the values. Each client has to have the Server and the Device object, and without one of them it is not built.

With the feature `firmware-update` it has the [Firmware Update object](https://docs.rs/lwm2m-client/latest/lwm2m_client/firmware/index.html). A server pushes a package, which goes to your code piece by piece, or gives the URI of one. Your code stores the package, checks its signature and installs it. Without the feature none of that is in the flash of a device.

What is supported, what is not and how it is tested is in the [README of the repository](https://github.com/noahdgrant/lwm2m-rs#what-is-supported). The oldest supported Rust is 1.89. The license is [MIT](https://github.com/noahdgrant/lwm2m-rs/blob/main/LICENSE).
