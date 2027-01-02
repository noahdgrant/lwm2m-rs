# lwm2m-embassy

Runs a Lightweight M2M (LwM2M) client on a microcontroller with [Embassy](https://embassy.dev): the UDP sockets and the timers. It is `no_std` with `alloc`, so it needs a heap.

It registers with a server, answers its requests from the objects you give it, and registers again when the device has a new address.

<!-- x-release-please-start-version -->

```toml
[dependencies]
embassy-futures = "0.1"
embassy-net = "0.8"
embassy-time = "0.5"
lwm2m-client = "0.1.0"
lwm2m-core = "0.1.0"
lwm2m-embassy = "0.1.0"
```

<!-- x-release-please-end -->

The versions of `embassy-net` and `embassy-time` have to be these: `Client::run` takes the network stack of `embassy-net` 0.8, which runs on the timers of `embassy-time` 0.5. `cargo add` gives a newer `embassy-net`, whose stack is another type.

```rust,no_run
use embassy_futures::join::join;
use embassy_net::{IpEndpoint, Stack};
use lwm2m_client::objects::{Device, Server};
use lwm2m_core::registration::Register;
use lwm2m_embassy::{Buffers, Client, default_client_config};

/// `random` fills a slice from the hardware's random number generator.
async fn lwm2m(stack: Stack<'static>, server: IpEndpoint, random: fn(&mut [u8])) {
    let client = Client::new(
        Register::new("my-device", 300),
        (Server::new(1, 300), Device::default()),
        default_client_config(),
        random,
    )
    .expect("the registration can be sent");
    client.register();

    let mut buffers: Buffers = Buffers::new();
    let application = async {
        loop {
            let _event = client.next_event().await;
            // Show whether `client.is_registered()`, or do what the server wrote.
        }
    };
    join(client.run(stack, server, &mut buffers), application).await;
}
```

When a value changes, say so with `client.values_changed(path)`. Without that, a server that observes it is notified only when an attribute, such as `pmax`, has the client look. `client.send_values` sends values that the server did not ask for.

At most 16 events wait for `next_event`. Then a new one takes the place of the oldest that is about a message of the server, such as a write or a notification, or of the oldest of all if there is none of these. An event about a message never takes the place of another kind. There is one for each notification that the server has, so take them all the time, as above.

With `queue_mode` in the registration, `client.may_sleep()` waits until the device may sleep and says until when. The server keeps its requests meanwhile.

`Bootstrap` has a bootstrap server configure the device, for one that does not know its servers, or whose server tells it to do that again. The application stores what changes, and only then does the device have it and is the bootstrap server told. When it cannot be stored, the device keeps what it had and tries again later. The [documentation of `Bootstrap`](https://docs.rs/lwm2m-embassy/latest/lwm2m_embassy/struct.Bootstrap.html) has a device that does all of this. One that does not use it has none of it in its flash.

`Endpoint` does all of this for a device with several servers, or with a bootstrap server: it registers with each in the order that the specification sets, and bootstraps when it has to. With several servers its objects need an Access Control object, `AccessControl` of the feature `access-control` or one of its own, or it does not start. It runs in one task, with a socket for each server and one for the bootstrap server. The application says how many sockets there are, and a configuration with more servers than that is refused. The [documentation of `Endpoint`](https://docs.rs/lwm2m-embassy/latest/lwm2m_embassy/struct.Endpoint.html) has an example. It too costs no flash when it is not used.

With the feature `firmware-update` of `lwm2m-client`, a server can [update the firmware](https://docs.rs/lwm2m-client/latest/lwm2m_client/firmware/index.html). A task of yours writes each piece of the package to the flash, and the server waits meanwhile. [This test](https://github.com/noahdgrant/lwm2m-rs/blob/main/crates/lwm2m-embassy/tests/firmware.rs) shows it with `embassy-boot`. The object takes some 14 KiB of flash in the example for the STM32 Nucleo board. Your code has to check the signature of the package: without DTLS, anyone on the network can send one.

There are examples for a [DWM3001CDK](https://github.com/noahdgrant/lwm2m-rs/tree/main/examples/dwm3001cdk), with an nRF52833, and for an [STM32 Nucleo board](https://github.com/noahdgrant/lwm2m-rs/tree/main/examples/stm32-nucleo), which say how much flash and RAM they take. The first has run on its board, and `Bootstrap` was tried there in a changed copy, but `Endpoint` was not. The second only builds, and has not. The tests run on a computer.

With the feature `dtls` a server can be reached over `coaps`, with a pre-shared key: give `run` a `Remote::secure(address, PreSharedKey::new(identity, key)?)` in place of the address. With the feature `raw-public-keys` it can also be `RawPublicKeys::new(own_key_pair, servers_key)`, or `RawPublicKeys::with_identifier` with a hash of the server's key, which a device needs for all that CoAP has as mandatory (RFC 7252, section 9). That goes for `Client`, `Bootstrap` and `Endpoint`. Without it everything is sent in the clear, also the keys that a bootstrap server gives, and anyone on the network can read and forge it.

| DTLS | |
|---|---|
| DTLS 1.2 with TLS_PSK_WITH_AES_128_CCM_8 | Yes |
| DTLS 1.2 with raw public keys and TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8, on the curve P-256. They take 58 KiB of flash more in the example for the DWM3001CDK | With the feature `raw-public-keys` |
| For registration and for bootstrap, and a key of its own for each server | Yes |
| A new session when the server has lost or ended it, or the device has a new address | Yes |
| To ask for a server by its name (SNI), with `with_server_name` of the keys or by its account. Anyone on the way can read it | Yes |
| A new session goes on with the last one (RFC 7925, section 7), from memory and for 24 hours at most | Yes |
| Small records, for a device with little memory, with `with_max_fragment_length` of the keys | Yes |
| Certificates, other cipher suites, DTLS 1.3 | No |
| To be the DTLS server of a bootstrap server that connects to the device (an optional mode of LwM2M 1.0) | No |
| Connection ID | No |

The randomness that the application gives has to be good enough for keys. The [documentation](https://docs.rs/lwm2m-embassy/latest/lwm2m_embassy/#dtls) says what follows if it is not, and what the application needs in its `.cargo/config.toml`.

By default the device also does all that the specification has a server ask of it, however often. So a server, and without DTLS anyone who forges its address, can empty its battery or wear out its flash. `default_endpoint_config().protected()` has [limits against that](https://github.com/noahdgrant/lwm2m-rs#protections), which each break a rule of the specification.

What is supported, what is not and how it is tested is in the [README of the repository](https://github.com/noahdgrant/lwm2m-rs#what-is-supported). The oldest supported Rust is 1.89. The license is [MIT](https://github.com/noahdgrant/lwm2m-rs/blob/main/LICENSE).
