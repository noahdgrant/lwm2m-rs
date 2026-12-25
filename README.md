# lwm2m-rs

A [Lightweight M2M](https://omaspecworks.org/what-is-oma-specworks/iot/lightweight-m2m-lwm2m/) (LwM2M) client and server in Rust, with no C dependencies.

> **Status:** just started, and not usable yet. The [milestones](https://github.com/noahdgrant/lwm2m-rs/milestones) say what comes when.

## Goals

- A client and a server, as libraries, built on the same protocol code.
- LwM2M 1.1 first, compatible with 1.0.
- A client that runs on microcontrollers: `no_std` with `alloc`.
- Rust all the way down, DTLS included.
- Tested in both directions against [Eclipse Leshan](https://github.com/eclipse-leshan/leshan).

## Crates

| Crate | What it holds | `no_std` |
|---|---|---|
| [`lwm2m`](crates/lwm2m) | The one to depend on: re-exports the others | With only `client` or `server` on |
| [`lwm2m-core`](crates/lwm2m-core) | What client and server share: CoAP exchanges, paths, data formats | Yes |
| [`lwm2m-client`](crates/lwm2m-client) | The client: bootstrap, registration, and the objects of a device | Yes |
| [`lwm2m-server`](crates/lwm2m-server) | The server: the device registry, requests to devices and observations, and a bootstrap server | Yes |
| [`lwm2m-tokio`](crates/lwm2m-tokio) | Sockets, DTLS and timers for both, on Tokio | No |

Only `lwm2m-tokio` does I/O. The others are state machines: they take the bytes received and the time, and give back the bytes to send.

## Try it

A server that observes the Device object of each device that registers, and a client with a sensor and a light that registers with it over UDP until Ctrl-C:

```sh
cargo run -p lwm2m-tokio --example server
cargo run -p lwm2m-tokio --example client
```

With that server running, a bootstrap server, and a client that gets from it which server to register with:

```sh
cargo run -p lwm2m-tokio --example bootstrap_server
cargo run -p lwm2m-tokio --example bootstrap_client
```

The server and the client over DTLS, with a pre-shared key:

```sh
cargo run -p lwm2m-tokio --example server 'coaps://[::]:5684' my-device 000102030405060708090a0b0c0d0e0f
cargo run -p lwm2m-tokio --example client coaps://localhost:5684 my-device 300 000102030405060708090a0b0c0d0e0f
```

And a client that has only a key for its bootstrap server, and gets from it the one for that server:

```sh
cargo run -p lwm2m-tokio --example bootstrap_server 'coaps://[::]:5784' coaps://localhost:5684 my-device 0f0e0d0c0b0a09080706050403020100 000102030405060708090a0b0c0d0e0f
cargo run -p lwm2m-tokio --example bootstrap_client coaps://localhost:5784 my-device 0f0e0d0c0b0a09080706050403020100
```

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE)
