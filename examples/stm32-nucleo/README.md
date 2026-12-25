# LwM2M client on an STM32 Nucleo-F429ZI

It registers over the Ethernet port with a server without security, and has one object of its own: the blue LED, as an IPSO Light Control (3311) that the server can switch. The green LED is on while the board is registered.

> **It has not run on the board yet.** It builds in CI, and the crate it uses, [`lwm2m-embassy`](../../crates/lwm2m-embassy), is tested on a computer against the server of this repository. It has run on another board: see the [example for the DWM3001CDK](../dwm3001cdk), with what it took of the memory there.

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
| With bootstrap too (`--features bootstrap`) | 403 KiB | 86 KiB |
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
| The most while it gives the board one server with a pre-shared key | 5.7 KiB |
| After that | 3.4 KiB |
| The most that was found with a bootstrap server that means harm | 36.6 KiB |

The last one is the worst that was found, not a bound. It was looked for in two ways, with everything that the limits allow kept at once: accounts from several bootstraps, many small instances, the last 8 answers, and a Write that never ends.

- On purpose: a program filled the accounts, wrote as many instances of the Server object as were taken, with one to five numbers each and a text that JSON has to escape, and then read all of it again and again. This found the most, while it answered such a read.
- At random: the program had the server do 100 things, 3,000 times, and 400 things, 600 times. Each time some things came often and others never: up to 15 bootstraps before, small and large writes, nested or malformed JSON and CBOR, reads and discovers in each format, deletes, and ends that are consistent or not, some of which the board could not store. The most was 35.6 KiB.

With a heap of 48 KiB both ended too, 1,500 times at random. With one of 40 KiB the memory ran out.

What `default_bootstrap_config` limits is what makes the difference. The accounts, and what a bootstrap server has written before it is done, may each take 4 KiB, where each value and each instance counts and not only its text. A Bootstrap-Read is refused when its answer has more than 64 values or 2 KiB of text. With only the text counted, 15 bootstraps with small accounts and a few reads used up a heap of 64 KiB. A client that runs meanwhile, for another server, takes its own share, and so does a `store` that copies the objects.

The stack was at most 8.3 KiB deeper than that of the task that runs the client, without a bootstrap. Interrupts, and objects with many resources, take more.
