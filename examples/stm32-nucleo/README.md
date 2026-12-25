# LwM2M client on an STM32 Nucleo-F429ZI

It registers over the Ethernet port with a server without security, and has one object of its own: the blue LED, as an IPSO Light Control (3311) that the server can switch. The green LED is on while the board is registered.

> **It has not run on the board yet.** It builds in CI, and the crate it uses, [`lwm2m-embassy`](../../crates/lwm2m-embassy), is tested on a computer against the server of this repository.

With a server on the same network, such as the one of `cargo run -p lwm2m-tokio --example server`, [probe-rs](https://probe.rs) and the board on USB:

```sh
cd examples/stm32-nucleo
LWM2M_SERVER=192.168.1.10 cargo run --release
```

The board gets its own address with DHCP.

With `--features bootstrap`, `LWM2M_SERVER` is the address of a bootstrap server on port 5783, which gives the board the server to register with. That one has to be at an IPv4 address, not a name, and without a key. The board keeps it in memory only, and asks again after each reset.

## Size

What `scripts/example.sh` says, with Rust 1.100 and `opt-level = "s"`:

| | Flash | RAM that is set aside |
|---|---|---|
| With the client | 351 KiB | 85 KiB |
| With bootstrap too (`--features bootstrap`) | 398 KiB | 86 KiB |
| Only the network (`--no-default-features`) | 24 KiB | 13 KiB |

Of the RAM, 64 KiB is the heap and 6 KiB the socket's buffers. The rest of the board's 192 KiB is for the stack.

The client takes less of the heap than that. Measured with the objects of this example in an emulated Cortex-M4F, with another program that has both ends of the network in it:

| | Heap |
|---|---|
| Registered | 2.4 KiB |
| The most while it is read, written and observed, and sends values | 7.7 KiB |
| The most that was found with a server that means harm | 43 KiB |

For the last one, the server had the client keep all that its limits allow: 8 observations of the largest objects, 4 stored notifications, large notifications that it never fetched, a Write that never ends, answers to an Update and a Send that never end, a location of 500 bytes, attributes, the longest text that the Device object takes, and the last 8 answers. It then sent some 35 requests at the limits, such as values of 2 bytes, 32 options, and deeply nested JSON and CBOR. The most came from a Create of 32 instances in 4 KiB of SenML JSON, one with a long string. The client answered them all, also with a heap of 48 KiB. That is no guarantee that there is nothing worse, and objects that hold more, or have larger values to read, take more.

A third program, with the client alone, had a server do such things at random, 150 times 100 steps, together with reads and writes of several objects in one request. The most was 42.4 KiB, and 40.6 KiB without those. All of them ended with the heap of 64 KiB. With one of 48 KiB the memory ran out, with those requests and without: the heap is in pieces before it is full.

Each observation keeps a copy of the values that it reports. The Device object takes no text of more than 64 bytes from a server for that reason. An object of your own should limit what a server can write to it too: without that limit, two strings of 4,000 bytes in the Device object, observed twice, used up the heap of 64 KiB.

A bootstrap has the heap for itself here, as there is no client yet. Measured in the same way, with the limits of `default_bootstrap_config`:

| | Heap |
|---|---|
| The bootstrap server is about to configure the board | 2.5 KiB |
| The most while it gives the board one server with a pre-shared key | 6.8 KiB |
| After that | 3.4 KiB |
| The most that was found with a bootstrap server that means harm | 29.3 KiB |

For the last one, a program had such a server do 100 things at random, 1,000 times: fill the accounts up to the limit in several bootstraps, write many small instances or a few large values, leave a Write unfinished, read and discover all of it, send nested or malformed JSON and CBOR, and finish with accounts that are consistent and with some that are not. It ended with a heap of 48 KiB too, in 400 of those runs, and not with one of 32 KiB. This is no guarantee either.

Two limits came of it. The accounts may take 4 KiB in all, whatever number of bootstraps they came in: without that, 15 bootstraps used 68 KiB. And a Bootstrap-Read is refused when its answer has more than 2 KiB of text, as JSON takes six bytes for some characters of one: without that, and with two answers kept, one bootstrap used 74 KiB. A client that runs meanwhile, for another server, takes its own share.

The stack was at most 8.3 KiB deeper than that of the task that runs the client, without a bootstrap. Interrupts, and objects with many resources, take more.
