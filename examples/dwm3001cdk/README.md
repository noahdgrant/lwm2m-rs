# LwM2M client on a DWM3001CDK

It registers over the nRF52833's own USB with a server on the computer there, without security. For the computer the board is a network interface (CDC-NCM). Its objects are the temperature inside the chip, as an IPSO Temperature (3303) that is read every 10 seconds, and the blue LED (D10), as an IPSO Light Control (3311) that the server can switch. The green LED (D9) is on while the board is registered.

## Run it

Connect both USB ports: J9 is the debug probe, and J20 the network. The board is 192.168.77.2, and the server has to be at 192.168.77.1. On Linux with NetworkManager this gives the computer that address, once and for all, and no route but the one to the board:

```sh
nmcli connection add type ethernet con-name dwm3001cdk ethernet.mac-address 02:00:00:00:77:01 \
  ipv4.method manual ipv4.addresses 192.168.77.1/24 ipv4.never-default yes ipv6.method disabled
```

`nmcli connection delete dwm3001cdk` takes that back. Then, with [probe-rs](https://probe.rs):

```sh
cd examples/dwm3001cdk
cargo run --release
```

This writes the flash of the board that the probe is on. With only one probe connected probe-rs takes that one, whatever board it belongs to, so look first that it is this one. With several, name it: `probe-rs list` shows them, and `cargo run --release -- --probe VID:PID:SERIAL` takes one.

The first start also writes to the chip's UICR, which keeps its settings when the flash is written again, where that is still erased: that P0.18 is the reset pin, and on chips of build code B or later that debugging stays allowed (`APPROTECT` is `HwDisabled`). It does not turn `APPROTECT` on. Embassy does this in `embassy_nrf::init`.

And in another terminal, in the root of the repository and once the interface is there, a server:

```sh
cargo run -p lwm2m-tokio --example server coap://192.168.77.1:5683
```

A watchdog starts the board again when it hangs. If the program that was on the board before had one with other settings, that one goes on, and resets the board once.

There are four features:

- `dtls`: the board reaches the server over DTLS, with a pre-shared key. See below.
- `raw-public-keys`: the same with [raw public keys](#with-raw-public-keys) in place of the pre-shared key.
- `queue-mode`: the board registers in Queue Mode, and gives up its address for a minute when it may sleep.
- `soak`: for a run of days. The board says over the debug probe (RTT) each minute how long it has run, what it takes of the heap and the stack, and what has happened, and after a fault which one it was, or after a panic where in the code it was, as there is no room for its text. It also sends each temperature, takes another address every 20 minutes, and has an object with a value of up to 4,000 bytes. A `HardFault at 0x20000000, called from 0x20000001` right after flashing is not the program's: it is the end of the routine with which probe-rs writes the flash. It does not fit into the flash together with `raw-public-keys`: that would take 46 KiB more than there is.

## With DTLS

This has been built, and has not run on the board. The board has the identity and the key, in hex, that are there when it is built:

```sh
export CARGO_PROFILE_RELEASE_OPT_LEVEL=z
LWM2M_IDENTITY=my-device LWM2M_KEY=$(openssl rand -hex 16) cargo run --release --features dtls
```

It only fits into the 512 KiB of flash with that `opt-level`.

Without them they are `my-device` and `000102030405060708090a0b0c0d0e0f`, which everyone knows, so that is for a test only. The identity is the endpoint name of the board too, as a server compares the two; without DTLS the name is the number of the chip. A product has a key of its own in each device, and keeps it where nobody can read it. The server then is this, with the same identity and key:

```sh
cargo run -p lwm2m-tokio --example server coaps://192.168.77.1:5684 my-device 000102030405060708090a0b0c0d0e0f
```

The key exchange and the nonces draw from the random number generator of the chip, with its bias correction on.

### With raw public keys

CoAP has raw public keys as mandatory (RFC 7252, section 9). This has been built, and has not run on the board:

```sh
export CARGO_PROFILE_RELEASE_OPT_LEVEL=z
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out board.pem
LWM2M_PRIVATE_KEY=$(openssl pkcs8 -topk8 -nocrypt -in board.pem -outform DER | xxd -p -c 0) \
LWM2M_PUBLIC_KEY=$(openssl pkey -in board.pem -pubout -outform DER | xxd -p -c 0) \
LWM2M_SERVER_PUBLIC_KEY=$(openssl pkey -pubin -in server.pem -outform DER | xxd -p -c 0) \
LWM2M_IDENTITY=my-device cargo run --release --features raw-public-keys
```

`server.pem` is the public key of the server. That has to be one that takes raw public keys, such as Leshan's, or one made with `lwm2m-tokio`: the example server here has pre-shared keys only. Without these variables the board has the keys of an example in the LwM2M specification, and expects a key from the tests of this repository, which everyone knows.

The board computes for 2 seconds or more before it first connects, and for 0.9 seconds or more before each later connection and in each handshake that does not go on with the last session, as the emulator counts its instructions. It does nothing else meanwhile, and its watchdog waits for 8 seconds.

**Fewer than 5 KiB of the 512 KiB of flash are left**, and that only as `.cargo/config.toml` has the smaller SHA-256 of the crate `sha2`. An application with more to do needs a larger chip, or has to leave something out. When this example no longer fits, the linker ends the build with `will not fit in region 'FLASH'`, and `scripts/example.sh` says what that means.

## Size

What `scripts/example.sh` says, with Rust 1.100 and `opt-level = "s"`, or `"z"` with DTLS:

| | Flash | RAM that is set aside |
|---|---|---|
| With the client | 440 KiB | 79 KiB |
| With the client and DTLS (`--features dtls`) | 449 KiB | 103 KiB |
| With the client and raw public keys (`--features raw-public-keys`) | 507 KiB | 103 KiB |
| With the client and DTLS for a run of days (`--features soak,dtls`) | 494 KiB | 107 KiB |
| Only the network (`--no-default-features`) | 27 KiB | 14 KiB |

Of the RAM, 56 KiB is the heap, and 80 KiB with DTLS, as a handshake can take 15 KiB of it when someone forges datagrams. The README of the [STM32 example](../stm32-nucleo#with-dtls) says what DTLS takes of the heap and the stack, in an emulator. The rest of the chip's 128 KiB is for the stack.

This is what it took on the board, with the `soak` feature, which measures it. The column on the right is from an emulated Cortex-M4F with the objects of the [STM32 example](../stm32-nucleo), whose README says how that was measured. The objects and the requests were not the same in both.

| | On the board | Emulated |
|---|---|---|
| Heap before it registers | 2.7 KiB | |
| Heap while registered and observed | 5.7 KiB | 2.4 KiB |
| The most heap with the server of this repository | 14.0 KiB | 7.7 KiB |
| The same, with values of 4,000 bytes read and written in blocks | 20.0 KiB | |
| The most heap found with a server that means harm | 34.1 KiB | 43 KiB |
| The most stack below the task that runs the client | 8.3 KiB | 8.3 KiB |

The server that means harm sent random requests at the limits for 11 minutes, to a build with a heap of 48 KiB and without the large value. That is much less than was tried in the emulator, where random requests did use up a heap of 48 KiB, though not one of 64 KiB. The 56 KiB here is between the two, and is no guarantee.

The stack was at most 13.1 KiB in all, with interrupts, and at least 45 KiB is there for it. With DTLS 25 KiB is, or 21 KiB with `soak` too, and that has not run on the board. A handshake with raw public keys takes some 3 KiB more of it than one with a pre-shared key, and 2.5 KiB more of the heap. That was measured in the emulator, for the DTLS session alone.

## What has run on the board

With the server of this repository and with [Eclipse Leshan](https://github.com/eclipse-leshan/leshan) 2.0.0-M18, with the `soak` feature, for minutes at a time:

- Registration, Read, Write, Discover, Observe with notifications, and Send. With Leshan in TLV, SenML JSON and SenML CBOR.
- Values of 4,000 bytes written and read in blocks, and of 2,900 bytes with Leshan.
- Queue Mode: a request that came while the board had no address waited for it, and was answered once it woke.
- A server that starts again and has forgotten the board: the next Send or Update is refused, and the board registers again.
- A link that is lost for 20 seconds and returns: the registration goes on. The board's USB was switched off for that in its registers. The cable was not pulled.

It then ran for four hours with the `soak` feature and the server of this repository, which made eight requests every 10 seconds, with 4,000 bytes in blocks among them. There was no fault and no reset, and the heap did not grow: in each 20 minutes its lowest reading was 6.3 KiB, and the most was 20.0 KiB from the first minute on.

- Some 11,200 requests were answered, and none failed.
- The board took another address 12 times, and registered again each time.
- For 30 seconds the computer took the link down. The registration went on, and the request that waited was answered after 38 seconds.
- For 5 minutes there was no server, as it had been stopped with the session that had started it. In that time two Sends, the registration and two attempts to register again failed. These are the only failures. The board registered at its next attempt, some 3 minutes after the server was back.

The build without `soak`, as `cargo run --release` makes it, registered with the example server and was read. It ran for about two minutes.

Bootstrap was tried with a changed copy of this example that is not in the repository, with the bootstrap server of `lwm2m-tokio` and with Leshan's, without keys. Both gave the board its server, and it registered there. That took at most 5.9 KiB of the heap, and 2.7 KiB of stack below the task.

It has not run for days, over any network but USB, or with a computer that is not Linux.
