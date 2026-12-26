# LwM2M client on an STM32 Nucleo-F429ZI

It registers over the Ethernet port with a server without security, and has one object of its own: the blue LED, as an IPSO Light Control (3311) that the server can switch. The green LED is on while the board is registered.

> **It has not run on the board yet.** It builds in CI, and the crate it uses, [`lwm2m-embassy`](../../crates/lwm2m-embassy), is tested on a computer against the server of this repository. It has run on another board, but without the `Endpoint` that `--features bootstrap` uses: see the [example for the DWM3001CDK](../dwm3001cdk), with what it took of the memory there.

With a server on the same network, such as the one of `cargo run -p lwm2m-tokio --example server`, [probe-rs](https://probe.rs) and the board on USB:

```sh
cd examples/stm32-nucleo
LWM2M_SERVER=192.168.1.10 cargo run --release
```

The board gets its own address with DHCP.

With `--features bootstrap`, `LWM2M_SERVER` is the address of a bootstrap server on port 5783, which gives the board one or two servers to register with. Those have to be at IPv4 addresses, not names, and without a key. A bootstrap server that gives the board more of them is told that it cannot have that. The green LED is on while the board is registered with any. The board keeps its servers in memory only, and asks again after each reset.

With `--features dtls` the server is reached over DTLS on port 5684, or the bootstrap server on 5784, with the pre-shared key that is there when this is built: `LWM2M_IDENTITY`, and `LWM2M_KEY` in hex. Without them they are `my-device` and `000102030405060708090a0b0c0d0e0f`, which everyone knows, so that is for a test only. The identity is the endpoint name of the board too, as a server compares the two. A product has a key of its own in each device. The servers that a bootstrap server gives the board can then have keys too.

## Size

What `scripts/example.sh` says, with Rust 1.100 and `opt-level = "s"`:

| | Flash | RAM that is set aside |
|---|---|---|
| With the client | 361 KiB | 86 KiB |
| With bootstrap and two servers (`--features bootstrap`) | 444 KiB | 161 KiB |
| With the client and DTLS (`--features dtls`) | 454 KiB | 102 KiB |
| With bootstrap, two servers and DTLS (`--features bootstrap,dtls`) | 538 KiB | 185 KiB |
| Only the network (`--no-default-features`) | 24 KiB | 13 KiB |

Of the RAM, 64 KiB is the heap and 6 KiB the socket's buffers. With bootstrap and two servers they are 128 KiB, and 16 KiB for three sockets. With DTLS the heap of the client is 80 KiB, and that of bootstrap 152 KiB: [below](#with-dtls) is why.

The stack is not in these 192 KiB of RAM. It has the 64 KiB of the CCM to itself, which only the processor gets to, and no DMA. Next to a heap of 152 KiB there would be some 7 KiB for it, and it takes 17 KiB. That is set in `.cargo/config.toml`. Like the rest of this example it is built, and has not run on the board.

The client takes less of the heap than that. Measured with the objects of this example in an emulated Cortex-M4F, with another program that has both ends of the network in it:

| | Heap |
|---|---|
| Registered | 2.4 KiB |
| The most while it is read, written and observed, and sends values | 7.7 KiB |
| The most that was found with a server that means harm | 43 KiB |

For the last one, the server had the client keep all that its limits allow: 8 observations of the largest objects, 4 stored notifications, large notifications that it never fetched, a Write that never ends, answers to an Update and a Send that never end, a location of 500 bytes, attributes, the longest text that the Device object takes, and the last 8 answers. It then sent some 35 requests at the limits, such as values of 2 bytes, 32 options, and deeply nested JSON and CBOR. The most came from a Create of 32 instances in 4 KiB of SenML JSON, one with a long string. The client answered them all, also with a heap of 48 KiB. That is no guarantee that there is nothing worse, and objects that hold more, or have larger values to read, take more.

A third program, with the client alone, had a server do such things at random, 150 times 100 steps, together with reads and writes of several objects in one request. The most was 42.4 KiB, and 40.6 KiB without those. All of them ended with the heap of 64 KiB. With one of 48 KiB the memory ran out, with those requests and without: the heap is in pieces before it is full.

Each observation keeps a copy of the values that it reports. The Device object takes no text of more than 64 bytes from a server for that reason. An object of your own should limit what a server can write to it too: without that limit, two strings of 4,000 bytes in the Device object, observed twice, used up the heap of 64 KiB.

With bootstrap the board has an `Endpoint`, with a client for each server. Its heap was measured in the same way, with two servers and a bootstrap server, and with the limits of `default_endpoint_config`:

| | Heap |
|---|---|
| The bootstrap server is about to configure the board | 2.7 KiB |
| Registered with both servers | 8.6 KiB |
| The most while both read, write and observe, and are sent values | 14.4 KiB |
| The most while it bootstraps again meanwhile, and makes a copy of the objects to store | 21.7 KiB |
| The most that was found when all three mean harm | 110.2 KiB |

For the last one, both servers did what the one above did, while the bootstrap server had many small instances written, read them again and again, and left a Write without its end. All padded their requests with options that nobody knows. They did so at random, 200 or 400 steps in each course, and then all at once. A heap of 112 KiB ran out of memory in three courses, as it is in pieces before it is full. One of 128 KiB, which the example has, was enough for all of the 4,100 that were run with it, those three included. That is no guarantee either.

No single limit makes up that figure. It is the bodies in blocks, the last answers and the copies of what is observed, for each server. This is what 100 courses of 200 steps took at most with other limits:

| | Heap |
|---|---|
| The limits of `default_endpoint_config` | 99.4 KiB |
| One server besides the bootstrap server, and not two | 64.1 KiB |
| `client.transfers.max_transfers` 1, and not 2 | 93.0 KiB |
| `client.transfers.max_request_body` 2 KiB, and not 4 KiB | 94.9 KiB |
| `max_remembered` 4, and not 8 | 97.5 KiB |
| `client.max_observations` 4, and not 8 | 99.4 KiB |
| All four, with `client.max_values` 16, `client.max_stored_notifications` 1 and `max_outstanding` 4 | 86.0 KiB |
| The same, with 2 observations and 2 answers remembered | 77.1 KiB |

What one limit saves depends on the courses. In another 100, `max_transfers` 1 saved 14.2 KiB and not 6.4 KiB, and a `max_request_body` of 2 KiB saved nothing.

Smaller blocks do not help: with 512 bytes the most was 120 KiB, as more answers are then kept to be fetched in blocks.

So a chip with 128 KiB of RAM in all should have one server besides the bootstrap server: `S` of the `Endpoint` is 2, and its sockets take 11 KiB. What is not heap or sockets takes some 16 KiB in this example, most of it for the network. With the limits as they are, a heap of 72 KiB ran out of memory and one of 80 KiB did not in 300 courses. With all those of the table lowered (4 observations, 4 answers), 64 KiB ran out and 72 KiB did not. For two servers with the lowest limits of the table 96 KiB was enough, but that leaves nothing for the stack.

A `Bootstrap` without an `Endpoint`, which has the heap for itself, takes less:

| | Heap |
|---|---|
| The bootstrap server is about to configure the board | 2.5 KiB |
| The most while it gives the board one server with a pre-shared key | 5.7 KiB |
| After that | 3.4 KiB |
| The most that was found with a bootstrap server that means harm | 44.9 KiB |

The last one is the worst that was found, not a bound. A program filled the accounts in 15 bootstraps, had many small instances written, kept the last 8 answers and a Write that never ends, and padded its requests with options that nobody knows. The most came while it read all of it again and again. Heaps of 48, 50 and 52 KiB ran out of memory with that, as they are in pieces before they are full. One of 56 KiB did not, nor in 600 other courses at random. Have 64 KiB for it.

What `default_bootstrap_config` limits is what makes the difference. The accounts, and what a bootstrap server has written before it is done, may each take 4 KiB, where each value and each instance counts and not only its text. A Bootstrap-Read is refused when its answer has more than 64 values or 2 KiB of text. With only the text counted, 15 bootstraps with small accounts and a few reads used up a heap of 64 KiB.

The stack was at most 8.3 KiB deeper than that of the task that runs the client, without a bootstrap. An `Endpoint` that three such servers did their worst to took at most 10.5 KiB. Interrupts, and objects with many resources, take more.

## With DTLS

This was measured in an emulated Cortex-M4F too, with a program that runs `lwm2m-embassy` on Embassy with the objects of this example. Its IP packets went to the servers of this repository on the computer. "Once registered" is with one observation. The stack is all of it, with that of the program and the interrupts.

| | Heap | Heap with DTLS | Stack | Stack with DTLS |
|---|---|---|---|---|
| `Client`, once registered | 5.2 KiB | 8.8 KiB | 7.5 KiB | 11.1 KiB |
| `Endpoint`, once registered with one server, and the bootstrap is over | 7.9 KiB | 11.9 KiB | 12.6 KiB | 16.9 KiB |
| `Endpoint`, the most until then | 10.4 KiB | 17.7 KiB | | |

So each session takes some 4 KiB of the heap, and 4.5 KiB once it has carried large datagrams. During a bootstrap there are two for a while. Forged datagrams make it take more: after 20,000 of them, which did not end the session, it kept 7.1 KiB, and had 9.7 KiB at most.

A handshake takes more while someone forges datagrams of the server, as nothing in it can be checked yet. The most that was found is 15.2 KiB for the session alone, in 1,500 courses with several records in a datagram, parts of messages of any length, and datagrams before and between the genuine ones. With all else that the client then has, count some 17.5 KiB. Longer courses did not take more. The client's heap has 80 KiB for that: what a server that means harm made it hold without DTLS, 43 KiB, and this.

With bootstrap and two servers all three can mean harm at the same time, once they have their keys. The program of the table above did that again, with a true session for each:

| | Heap |
|---|---|
| The most in 100 courses without DTLS | 97.9 KiB |
| The most in 100 courses with DTLS | 121.1 KiB |

**A heap of 128 KiB is not enough for that.** It ran out in course 31, with 113 KiB in use, as it is in pieces before it is full. One of 144 KiB was enough for the 100. The example has 152 KiB, which was enough for 250 courses, with the same 121.1 KiB at most. In these courses nobody forged datagrams during a handshake, which comes on top. None of this is a guarantee.

This board has room for that, with the stack in the CCM, so it keeps its two servers and its limits. A chip that has not should have one server besides the bootstrap server, or lower limits: the tables above say what each saves without DTLS.
