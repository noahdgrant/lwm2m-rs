# LwM2M client on an STM32 Nucleo-F429ZI

It registers over the Ethernet port with a server without security, and has one object of its own: the blue LED, as an IPSO Light Control (3311) that the server can switch. The green LED is on while the board is registered.

> **It has not run on the board yet.** It builds in CI, and the crate it uses, [`lwm2m-embassy`](../../crates/lwm2m-embassy), is tested on a computer against the server of this repository.

With a server on the same network, such as the one of `cargo run -p lwm2m-tokio --example server`, [probe-rs](https://probe.rs) and the board on USB:

```sh
cd examples/stm32-nucleo
LWM2M_SERVER=192.168.1.10 cargo run --release
```

The board gets its own address with DHCP.

## Size

What `scripts/example.sh` says, with Rust 1.100 and `opt-level = "s"`:

| | Flash | RAM that is set aside |
|---|---|---|
| With the client | 321 KiB | 85 KiB |
| Only the network (`--no-default-features`) | 24 KiB | 13 KiB |

Of the RAM, 64 KiB is the heap and 6 KiB the socket's buffers. The rest of the board's 192 KiB is for the stack.

The client takes less of the heap than that. Measured with the objects of this example in an emulated Cortex-M4F, with another program that has both ends of the network in it:

| | Heap |
|---|---|
| Registered | 2.3 KiB |
| The most while it is read and written | 4.2 KiB |
| The most that was found with a server that means harm | 37 KiB |

For the last one, the server had the client keep all that its limits allow: a Write that never ends, an answer to an Update that never ends, a location of 500 bytes, attributes and the last 8 answers. It then sent some 25 kinds of requests at the limits, such as values of 2 bytes, 32 options, and deeply nested JSON and CBOR. The most came from a Create of 32 instances in 4 KiB of SenML JSON, one with a long string. The client answered them all, also with a heap of 40 KiB. That is no guarantee that there is nothing worse, and objects that hold more, or have larger values to read, take more.

The heap was measured before the client could be observed. A server that observes makes it hold more: the values of up to 8 observations, and of up to 4 stored notifications besides the last of each.

The stack was at most 7.2 KiB deeper than that of the task that runs the client. Interrupts, and objects with many resources, take more.
