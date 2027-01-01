# lwm2m-core

What a Lightweight M2M (LwM2M) client and server share: CoAP messages with their retransmissions and block-wise transfers, object paths and links, the parameters of a registration, and the data formats.

You need this crate by itself only to work with LwM2M payloads or to write a client or a server of your own. Otherwise start from [`lwm2m`](https://crates.io/crates/lwm2m).

<!-- x-release-please-start-version -->

The message layer may change in any release: `blockwise`, `exchange`, `coap`, `observe`, and what reads or writes a `Packet`. It is there for the crates of this repository, which take exactly the version of `lwm2m-core` they are released with. If you build on it, do the same: `lwm2m-core = "=0.2.0"`.

<!-- x-release-please-end -->

It is `no_std` with `alloc`, and does no I/O.

```rust
use lwm2m_core::{
    data::{DataFormat, DecodeOptions, Node, Value, ValueType},
    path::Path,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let manufacturer = Path::Resource(3, 0, 0);
    let nodes = [Node::new(manufacturer, Value::String("Example".into()))];
    let payload = DataFormat::SenmlJson.encode(manufacturer, None, &nodes)?;

    // Some formats do not say of what type a value is, so the reader has to.
    let types = |_object, _resource| Some(ValueType::String);
    let read = DataFormat::SenmlJson.decode(manufacturer, &payload, DecodeOptions::default(), types)?;
    assert_eq!(read, nodes);
    Ok(())
}
```

What is supported, what is not and how it is tested is in the [README of the repository](https://github.com/noahdgrant/lwm2m-rs#what-is-supported). The oldest supported Rust is 1.89. The license is [MIT](https://github.com/noahdgrant/lwm2m-rs/blob/main/LICENSE).
