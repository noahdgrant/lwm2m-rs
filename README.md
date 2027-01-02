# lwm2m-rs

Lightweight M2M (LwM2M) is a protocol of OMA SpecWorks to manage IoT devices and read their data, built on CoAP. A device runs a client, which registers with a server, and the server then reads, writes and executes what the device has.

This is a client and a server for it in Rust, as libraries. No dependency compiles C code. The protocol crates need no operating system (`no_std` with `alloc`), `lwm2m-tokio` runs them on Tokio, and `lwm2m-embassy` runs the client on a microcontroller with Embassy.

It is new. The API can change until 1.0.

## Start

<!-- x-release-please-start-version -->

```toml
[dependencies]
lwm2m = "0.1.0"
tokio = { version = "1", features = ["macros", "rt", "sync", "time"] }
```

<!-- x-release-please-end -->

### A server

It waits for devices, and reads the Device object and a temperature of each one that registers.

```rust,no_run
use lwm2m::{
    core::{data::ValueType, path::Path},
    server::{AnyNameFromAnywhere, Config, Event, RegistrationId, well_known_type},
    tokio::{Server, UdpPeer, UdpServer},
};
use tokio::sync::broadcast::error::RecvError;

/// The IPSO Temperature object (3303), with its Sensor Value (5700).
const TEMPERATURE: Path = Path::Resource(3303, 0, 5700);

/// The types of resources. A device may send a value as text, which does not say of what type it
/// is. Without a type here, such a value of an object of your own is a `Value::Opaque`.
fn model(object: u16, resource: u16) -> Option<ValueType> {
    match (object, resource) {
        (3303, 5700) => Some(ValueType::Float),
        _ => well_known_type(object, resource),
    }
}

async fn show(server: Server<UdpPeer>, id: RegistrationId) {
    for path in [Path::Instance(3, 0), TEMPERATURE] {
        match server.read(id, path).await {
            Ok(nodes) => {
                for node in nodes {
                    println!("{} = {:?}", node.path, node.value);
                }
            }
            Err(error) => println!("{path}: {error}"),
        }
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let transport = UdpServer::bind("[::]:5683").await?;
    // For a test: see below.
    let access = AnyNameFromAnywhere;
    let (server, driver) = Server::with_access(transport, Config::default(), access);
    let driver = driver.with_model(model);
    let mut events = server.events()?;
    // The driver does the work, so it has to run.
    tokio::spawn(driver.run());

    loop {
        match events.recv().await {
            Ok(Event::Registered { id, .. }) => {
                println!("{id} registered");
                // In a task of its own, so that a device that is slow or sleeps does not hold up
                // the others.
                tokio::spawn(show(server.clone(), id));
            }
            Ok(_) => {}
            // This was too slow to take them all.
            Err(RecvError::Lagged(missed)) => println!("missed {missed} events"),
            Err(RecvError::Closed) => return Ok(()),
        }
    }
}
```

### A client

It has the Server and Device objects that every device has, and a temperature of its own.

```rust,no_run
use std::time::Duration;

use lwm2m::{
    client::{
        Contents, Definition, Error, Object, Request, Resource,
        objects::{Device, Server},
    },
    core::{data::ValueType, path::Path, registration::Register},
    tokio::{Client, UdpConnector},
};
use tokio::sync::broadcast::error::RecvError;

/// The IPSO Temperature object (3303), with its Sensor Value (5700).
struct Temperature {
    celsius: f64,
}

const TEMPERATURE: Definition<'static> =
    Definition::new(3303, &[Resource::read(5700, ValueType::Float).mandatory()]);

impl Object for Temperature {
    fn definition(&self) -> Definition<'_> {
        TEMPERATURE
    }

    fn read(
        &mut self,
        _instance: u16,
        _resource: u16,
        _request: &mut Request<Contents>,
    ) -> Result<Contents, Error> {
        Ok(self.celsius.into())
    }

    // The sensor is part of the device. A bootstrap server that deletes everything is told that it stays.
    fn delete(&mut self, _instance: u16, _request: &mut Request) -> Result<(), Error> {
        Err(Error::NotAllowed)
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut device = Device::default();
    device.manufacturer = Some("Example".into());
    // 300 is the lifetime of the registration in seconds, which the client renews in time. The one
    // in the Server object counts, as the server can change it. The one in `Register` is ignored.
    let objects = (Server::new(1, 300), device, Temperature { celsius: 20.0 });
    let connector = UdpConnector::new("localhost:5683")?;
    let (client, driver) = Client::new(connector, Register::new("my-device", 300), objects)?;
    let mut events = client.events()?;
    tokio::spawn(driver.run());
    // What goes wrong is an event too. `register` only starts it.
    tokio::spawn(async move {
        loop {
            match events.recv().await {
                Ok(event) => println!("{event:?}"),
                Err(RecvError::Lagged(missed)) => println!("missed {missed} events"),
                Err(RecvError::Closed) => break,
            }
        }
    });
    client.register().await?;

    loop {
        tokio::time::sleep(Duration::from_secs(1)).await;
        // Read your sensor here.
        client
            .with_objects(|(_, _, temperature)| temperature.celsius += 0.1)
            .await?;
        // If the server observes it, it is notified.
        client.values_changed(Path::Resource(3303, 0, 5700)).await?;
    }
}
```

Start the server first, and then the client in another terminal. The client prints `Client(Registered)`, or after one to one and a half minutes that no server answered. The server prints this, with another ID:

```text
Wx-Y0HsxzIPN3wcZ registered
/3/0/0 = String("Example")
/3/0/11/0 = Integer(0)
/3/0/16 = String("U")
/3303/0/5700 = Float(20.0)
```

This is plain UDP, which anyone on the network can read and forge. With `AnyNameFromAnywhere` the server takes every client for the endpoint it says it is, and a bootstrap server like that gives anyone who knows a name the keys of that device. Use DTLS outside of a test: `DtlsServer` and `DtlsConnector` take the place of `UdpServer` and `UdpConnector`, and `Server::new` that of `Server::with_access`, as the key says which device it is. The [README of `lwm2m-tokio`](https://github.com/noahdgrant/lwm2m-rs/blob/main/crates/lwm2m-tokio/README.md) shows how. If your network authenticates the devices instead, as a private mobile network can, give the server a `NamesByAddress` in place of `AnyNameFromAnywhere`, also shown there: a function of yours that says which names may come from which addresses.

### More examples

With a clone of the repository, these run a server that observes each device, and a client with a sensor and a light:

```sh
cargo run -p lwm2m-tokio --example server
cargo run -p lwm2m-tokio --example client
```

The server prints the values of the Device object, which it observes. The client prints what happens. When it ends, with Ctrl-C, the server prints that the device deregistered.

The same over DTLS, with a pre-shared key:

```sh
cargo run -p lwm2m-tokio --example server 'coaps://[::]:5684' my-device 000102030405060708090a0b0c0d0e0f
cargo run -p lwm2m-tokio --example client coaps://localhost:5684 my-device 300 000102030405060708090a0b0c0d0e0f
```

With the first of those servers running, a bootstrap server, and a client that gets from it which servers to register with:

```sh
cargo run -p lwm2m-tokio --example bootstrap_server
cargo run -p lwm2m-tokio --example bootstrap_client
```

With the DTLS server running, a client that has only a key for its bootstrap server, and gets from it the one for that server:

```sh
cargo run -p lwm2m-tokio --example bootstrap_server 'coaps://[::]:5784' coaps://localhost:5684 my-device 0f0e0d0c0b0a09080706050403020100 000102030405060708090a0b0c0d0e0f
cargo run -p lwm2m-tokio --example bootstrap_client coaps://localhost:5784 my-device 0f0e0d0c0b0a09080706050403020100
```

For a microcontroller there are examples for a [DWM3001CDK](https://github.com/noahdgrant/lwm2m-rs/tree/main/examples/dwm3001cdk), with an nRF52833, and for an [STM32 Nucleo board](https://github.com/noahdgrant/lwm2m-rs/tree/main/examples/stm32-nucleo). They say how much flash and RAM they take. The [README of `lwm2m-embassy`](https://github.com/noahdgrant/lwm2m-rs/blob/main/crates/lwm2m-embassy/README.md) shows how to use the crate.

## What is supported

Much of LwM2M 1.0.2 and 1.1.1 is there, and not all of it. [Conformance](https://github.com/noahdgrant/lwm2m-rs/blob/main/CONFORMANCE.md) goes through the lists of the specifications item by item, with the tests that show it or a note that none does, and says what is mandatory and missing. It does the same for each rule in the text of LwM2M, RFC 6690 (Link Format), RFC 7252 (CoAP), RFC 7641 (Observe), RFC 7925 (the profile of DTLS for small devices), RFC 7959 (Block-Wise), RFC 8132 (FETCH and iPATCH) and RFC 8428 (SenML). `scripts/conformance.sh` runs these tests, and says how it went for each item and rule. That is our own claim. A certificate only comes from OMA SpecWorks, and there is none.

| | Client | Server |
|---|---|---|
| Registration as LwM2M 1.0 and as 1.1 | Yes | Yes. It speaks 1.1 with a client of a later 1.x |
| Register, Update, Deregister | Yes | Yes |
| Registering again when the device gets another IP address | Yes | |
| Read, Write, Execute, Create, Delete, Discover, Write-Attributes | Yes | Yes |
| The links of CoRE at `/.well-known/core`, without filters | Yes | Yes |
| Read-Composite, Write-Composite and Observe-Composite | Yes | Yes |
| Queue Mode, which in LwM2M 1.0 the server can turn on and off | Yes | Yes |
| Observe and Notify | Yes | Yes. It goes on when a device registers again, and says until when a value may be taken for the actual one |
| Send | Yes | Yes |
| When to try again after 5.03 (Service Unavailable) | It goes by it for its registration and its bootstrap, for a day at most. The failure of a Send has it, and the application sends it again. It says so itself while a bootstrap changes something | The error of the request has it. The application sends it again |
| Bootstrap, over UDP and DTLS | Yes | Yes |
| Bootstrap-Discover and Bootstrap-Read | Yes | Yes |
| Bootstrap-Write and Bootstrap-Delete of any object | Yes, also of an object of your own | Yes |
| Bootstrap that the bootstrap server starts, as in LwM2M 1.0 | Yes, when the application allows it | Yes |
| Several servers in their order, and bootstrap when registration fails | Yes | |
| Access rights for each server, with the Access Control object | Yes | |
| Text, opaque, CBOR, TLV, SenML JSON and SenML CBOR | Yes | Yes |
| The JSON of LwM2M 1.0 | Yes | Yes |
| Block-wise transfers | Yes | Yes |
| The name of the server in each request (Uri-Host), for one with several names at one address | Yes | It is taken, and makes no difference |
| The Echo option (RFC 9175), so that a request which someone held back is not done later, nor one in blocks whose last was held back | Yes. It asks for it when the application says so, a bootstrap server too, and answers a server that asks | Yes. It asks for it when the application says so, and answers a client that asks |
| Connectivity Monitoring, Location and Connectivity Statistics objects | Yes | As any other object |
| Firmware Update object, by push and pull | Yes, with the feature `firmware-update` | As any other object |
| UDP over IPv4 and IPv6 | Yes | Yes. What was sent to a multicast or a broadcast address is dropped, on Linux and Android |
| DTLS 1.2 with pre-shared keys | Yes | Yes |
| DTLS 1.2 with raw public keys | Yes, and on Embassy with the feature `raw-public-keys` | Yes, also on one port with the others |
| DTLS 1.2 with certificates, known to the other side or signed by an authority | Yes, on Tokio | Yes, also on one port with the others |
| The name of the server that is meant, for a host with several (SNI). Anyone on the way can read it | Yes, that in the account, which is refused when it is neither a DNS name nor an IP address. Without one the host in the URI, with certificates only | It has the same keys and certificate for each name |
| Without DTLS, only names that may come from the client's address | | Yes. The application says which, or that it takes any name from anywhere: there is no default |
| A bootstrap when a DTLS alert says that the credentials are wrong | Yes | |
| On a microcontroller with Embassy | Yes, with bootstrap and several servers, over UDP and DTLS | No |

The client comes with the Security, Server and Device objects, Connectivity Monitoring, Location and Connectivity Statistics, and Firmware Update. You write the others, as in the example above. Your code gives the values, and sets the clock when a server writes the time, if you let it. An object that a device does not use takes no flash. The Server and the Device object are mandatory: without one of them a client is not built, and an `Endpoint` does not start, with an error that names it. On the STM32 example Connectivity Monitoring takes 3.4 KB, Location 2.3 KB and Connectivity Statistics 1.5 KB. With [Firmware Update](https://docs.rs/lwm2m-client/latest/lwm2m_client/firmware/index.html) a package goes piece by piece to your code, which stores and installs it, such as with `embassy-boot` or in a file, and the package is never in memory as a whole. **Your code has to check its signature.** A device with several servers, or a bootstrap server, uses the `Endpoint` of `lwm2m-tokio` or of `lwm2m-embassy`: it registers with each in the order that the specification sets, and bootstraps when it has none, when registration fails, or when a server asks for it. Bootstraps that do not help are less and less often, down to one a day, also while another server is registered with. A server that all attempts have failed with is tried again after a day, where the specification has the device give up on it. That can be turned off. What a bootstrap changes is stored by the application first, and only then does the device have it and is the bootstrap server told. When the account of the bootstrap server may only be kept for a time, the `Endpoint` deletes it after that, also when the device has no other, and your code stores that too. After a restart your code says how much of the time is left, or it begins again. An application can also run a client for each by itself.

A bootstrap server can write these objects, also what the other servers can only read. It can set the clock if you let servers do that, and begin a firmware download. A write of what only the device can say, such as the state of an update, is taken, and the value stays that of the device. A Bootstrap-Delete of everything takes away their instances, but for the Device object and its own account. That goes for Firmware Update too: then no server can update the firmware, until the bootstrap server writes the instance again, your code brings it back, or the device restarts and your code makes the object anew. **It can also write and delete what is in an object of your own**, with the methods that you wrote for the servers. When these refuse a write or a delete, the bootstrap is refused, so one that writes to an object without them never succeeds. **Many bootstrap servers begin with a Delete of everything. Then an instance that your `delete` does not take away has the bootstrap refused**, unless the bootstrap server writes it again. So let a bootstrap server delete it, also when the other servers cannot, or turn on `only_configurable`. [The documentation](https://docs.rs/lwm2m-client/latest/lwm2m_client/trait.Object.html#bootstrap) says more. `only_configurable` turns that off.

LwM2M 1.0 also lets a bootstrap server configure a device that did not ask. `BootstrapHandle::start` does that, with a device whose address the application knows. Our `Endpoint` takes it with `listen` in its configuration, which is off by default. It then keeps a connection to its bootstrap server, once it has tried the servers it knows. Over DTLS each bootstrap has a session of its own: our server refuses to start one in a session that something was sent in, and our `Endpoint` makes a new one some seconds after each. When a start fails our server ends the session, and tells the device again until it has another, so that one which heard nothing does not wait in it for a day. Nothing is sent over the connection while it is idle, so a NAT on the way, or a bootstrap server that restarts, can make the device deaf to it unnoticed, until the device bootstraps by itself. On Tokio the bootstrap server can make the DTLS connection instead, which is off until you give the device a port for it, with `EndpointDriver::with_dtls_listener`. Our bootstrap server does so with `DtlsHandle::connect`. Only the key in the device's bootstrap account opens that port, and there are limits to what anyone else can cost the device: the documentation of [`DtlsListener`](https://docs.rs/lwm2m-tokio/latest/lwm2m_tokio/struct.DtlsListener.html) has them. While such a bootstrap goes on, the other servers get no answers, for 8 minutes at most. Later versions of LwM2M do not have this: there a server that the device is registered with tells it to bootstrap.

What each of several servers may do is up to the Access Control object, with the feature `access-control`. **Without that object among its objects a device can have only one server**, and the bootstrap server besides (LwM2M Core 1.1.1, section 8): it does not start with several, and refuses a bootstrap that gives it several. An object 2 of the application's own counts too. The client then checks each request, notification and Send against it. A bootstrap server writes the rights, or the application has them from the start, and the owner of an instance can change them. While the object has no instances each server may do everything. In LwM2M 1.0 a device with several servers needs rights: a bootstrap that gives it several and no rights is refused, also without the feature, and with such a configuration from elsewhere no server can do more than a Discover. The rights that a server has go when a bootstrap server deletes its account, and those to an instance when its owner deletes it. With the account goes also what only that server had access to. That can be an instance of the Access Control object itself, if no other server owns it: **then other servers lose the rights that it holds, and nobody is told.** **So the object can get empty again**, when the last ones go in this way, or when the bootstrap server deletes them. In no other way do the last ones go. `keep_last_rights` and `keep_rights` are against that. An application with an object 2 of its own has to say that it checks by itself (`Object::checks_access`) when this feature is on, or no server has any right.

### Protections

By default a device does what the specification says, to the letter. Some of that lets a server empty its battery, wear out its flash or lock it out. **Without DTLS anyone who forges the server's address can do that too.** These settings are against it. Each breaks a rule of the specification, so all are off:

| Setting | What it is for | The rule it breaks |
|---|---|---|
| `limit_updates` | At most one Update each 10 seconds after the first 8, however often a server asks | Each Registration Update Trigger has an Update (Core E.2) |
| `limit_disables` | At most one registration a minute after the first 4, however often a server disables itself | The device registers again after the Disable Timeout (Core E.2) |
| `shortest_lifetime` | No server can write a lifetime that has the device send all the time | A server can write any (Core 6.2 and E.2) |
| `limit_triggers` | A server that asks for one bootstrap after another waits, from a minute up to an hour | The device bootstraps when a server asks for it (Core E.2) |
| `keep_last_account` | A device always knows a server that it can reach | The account of the bootstrap server goes when its time is over (Core 6.1.3.3) |
| `only_configurable` | A bootstrap changes an object of your own only if you say so, does not set the clock, and begins no firmware download | A bootstrap server writes and deletes any object (Core 6.1.7.5 and 6.1.7.6) |
| `keep_last_rights` | No server can open the device to all others when it deletes something | The rights to an instance go when its owner deletes it (Core 8.1.2.2) |
| `keep_rights` | A bootstrap opens the device to all servers only when it deletes all rights at once, servers whose accounts it deletes and writes again keep their rights, and no server loses rights because the account of another is deleted | The rights that a server has go when its account is deleted, with each instance that only it can access (Transport 5.2.5), and each by itself can be deleted (Core 6.1.7.6) |

`free_slot_early` breaks a rule too, but protects nothing: with it the next request does not wait for one that nobody acknowledged until 247 seconds after that was first sent (RFC 7252, section 4.7). So a device or a server is back 1 to 3 minutes sooner after an outage over plain UDP, and sends more into a network that may be overloaded.

A device or a server that acknowledges requests and never answers them gets 1 byte a second on average (RFC 7252, section 4.7). So after a request of 1000 bytes the next can wait for some 12 minutes, until an answer to anything comes. `probing_rate` sets another rate for a network that can bear it.

A server removes a registration when its lifetime is over. `grace` of its configuration has it wait longer for a late Update, which breaks a rule too (Core 6.2) and is 0 by default.

This turns on all of the ones in the table, with 20 seconds as the shortest lifetime. The configurations of a client and of a bootstrap have it too:

```rust
use lwm2m::client::endpoint::Config;

let config = Config::default().protected();
```

[Conformance](https://github.com/noahdgrant/lwm2m-rs/blob/main/CONFORMANCE.md#protections-off-by-default) says what happens with and without each. The limits to memory, sizes and counts are always on.

LwM2M asks a server for the cipher suites TLS_PSK_WITH_AES_128_CBC_SHA256 and TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256, which are weaker than the others. Our server has them, and uses them only with a client that has no other. A bootstrap server that connects to a device offers them last, and cannot tell a device that picks one although it has better from one that has nothing else. Our client never offers them. If all your devices have better ones, turn these two off with [`DtlsCredentials::without_cbc_cipher_suites`](https://docs.rs/lwm2m-tokio/latest/lwm2m_tokio/struct.DtlsCredentials.html), whose documentation says what they risk, or leave out the feature `cbc`, which is on by default.

Where to protect more would break a MUST of LwM2M, the default is what the text says, and a setting protects more. So a DTLS alert of its server ends a handshake of our client when that registers as LwM2M 1.1. **Anyone who can send datagrams from the address of the server can forge one for each handshake, and so keep the device from ever registering, while the server works.** `outlast_alerts` of the connector, or of the keys on Embassy, is against forged alerts: the handshake then goes on for its 60 seconds. Other forged messages can still make it fail, which DTLS 1.2 cannot prevent. A client that registers as LwM2M 1.0 always needs the name of its server in the certificate of that, and one of 1.1 does not when it knows the certificate in full. [Conformance](https://github.com/noahdgrant/lwm2m-rs/blob/main/CONFORMANCE.md#what-the-application-can-have-otherwise) lists these settings.

### What is not

- A bootstrap server that connects over DTLS to a device on a microcontroller, as one of LwM2M 1.0 may. The device would have to be a DTLS server too, which takes flash and RAM for an optional mode. There it can only start a bootstrap in a session that the device has made to wait for that, as our `Endpoint` does with `listen`.
- The Echo option with Leshan 2.0.0-M18, which does not know it. Asking for it is off by default. Once your code turns it on, Leshan's servers cannot write to a client or bootstrap it, and Leshan's client cannot register or bootstrap with a server.
- LwM2M 1.2. A client that registers as 1.2 is refused.
- Getting a firmware package from the URI that a server gives. The application does that, and the Firmware Update object says how it went.
- A change for later. A server can give a value that it writes in SenML a time, and that is when it is to change. Our client changes a value at once when the time is 0, or a relative one that has passed. It answers 4.00 to one after now, and to any time since the Unix epoch, also when it has passed, as a device may have no clock to tell.
- More than one Observe-Composite of a device at a time in our server. One can have as many paths as you like. When its values take more than one block, the device has to send an ETag option with them, as our client does and Leshan's does not. Without it nobody can tell the values from those of a Read-Composite, so your code gets an error in their place.
- To ask anybody whether a certificate has been revoked (OCSP), lists of an authority (CRLs), and enrollment of certificates (EST). Your application can say which are revoked, such as after an update, with `RevokedCertificates`.
- Certificates below an authority that may only sign for some directory names, unless your workspace has the two lines below.
- Another certificate for each name that clients ask a server for. A server has one.
- DTLS with certificates on a microcontroller.
- DTLS Connection ID. A client whose address changes needs a new handshake. It does that by itself when the address is its own. One that a NAT gives it, it cannot see, and it finds out when its next Update gets no answer.
- To resume a DTLS session after a restart, or where a server connects to a device. Otherwise our clients and servers do, for 24 hours from the full handshake at most.
- DTLS with a peer that does not have the Extended Master Secret (RFC 7627). It cannot connect. Nor can our client connect to a server that does not acknowledge the extension `renegotiation_info` (RFC 5746).
- A bootstrap at once for a client whose pre-shared key or raw public key the server refuses. Our server says so with a DTLS alert: decrypt_error for a pre-shared key, whether the identity or the key is wrong, 55 seconds after the handshake began, and handshake_failure for a raw public key. The specification has a client try again after both, so it bootstraps only once all attempts have failed. The alerts after which it would bootstrap at once are for certificates, and must not be used with raw public keys. For a wrong pre-shared key Leshan's server says nothing.
- CoAP over TCP, SMS and non-IP transports, and OSCORE.

DTLS is done by our own crate [`dtls-rs`](https://github.com/noahdgrant/dtls-rs), with the cryptography of the RustCrypto crates. Nobody has audited it, and it is not on crates.io yet. It comes from dimpl, by Martin Algesten and contributors, and most of its code is theirs. Certificates are followed to an authority with [`rustls-webpki`](https://crates.io/crates/rustls-webpki). It does not have name constraints on directory names, such as `O=Factory` (RFC 5280, section 4.2.1.10), and refuses every certificate below an authority with one. If yours has one, add these lines to the `Cargo.toml` of your workspace, for [a fork](https://github.com/noahdgrant/webpki) that compares them. Cargo takes them from nowhere else:

```toml
[patch.crates-io]
rustls-webpki = { git = "https://github.com/noahdgrant/webpki", rev = "53d30a4db8c9c88664ed8d2615fc38678127a303" }
```

This replaces `rustls-webpki` for everything in your workspace, `rustls` included if you have it. It also stays at that commit: **later fixes of `rustls-webpki` on crates.io do not get to you** until you change the lines or take them out.

The tests of this repository run with these lines, and those of `lwm2m-tokio` also without them.

## How it is tested

- Against [Eclipse Leshan](https://github.com/eclipse-leshan/leshan) 2.0.0-M18 in both directions, on each change: our client with its server, and our server with its client. Over UDP the tests cover registration, bootstrap, and the device operations in each data format. Over DTLS they cover registration, a read, and bootstrap, with pre-shared keys, with raw public keys and with certificates that both sides know, all on one port of our server, and a bootstrap that gives raw public keys or certificates to a device that has a pre-shared key. Our client also asks for a name (SNI) with each kind of credentials, which shows that Leshan's server takes such a client, not that it does anything with the name. The client for microcontrollers registers with Leshan's server and is configured by its bootstrap server, with a pre-shared key and with raw public keys. They also cover certificates that an authority has signed, in both directions, with each of the four usages for Leshan's client, and a bootstrap that gives the authority. Leshan's client also connects with only the cipher suites with CBC, with each kind of credentials, unless our server has turned them off. When somebody on the way takes the better suites out of what it offers, it does not connect. It does not offer encrypt-then-MAC, so that is not tested here. That our bootstrap server connects to a device with only these suites is not either, as Leshan does not have that: our tests have a device made for it, and the tests of `dtls-rs` have OpenSSL. Observe is tested in both directions over UDP, with attributes, blocks and stored notifications from our client, and Send in both directions too, with a history and blocks from our client. Our server goes on with its observations when Leshan's client is killed and starts again. Composite reads, writes and observations are tested in both directions. Our bootstrap server also asks its client what it has, with Bootstrap-Discover and Bootstrap-Read. A server that tells a registered device to bootstrap again is tested in both directions. Leshan's bootstrap server deletes everything that our client has, but it cannot write other objects than those with accounts and rights: that is tested with messages made by hand and with our own server. A bootstrap that the bootstrap server starts is not, as Leshan does not have it: that is tested with our client and our server only. Leshan's server pushes a firmware package of 400 KiB to our client, as opaque bytes and in TLV, has it installed, cancels it, and gives a URI. It also reads and observes the network, the location and the statistics of our client, and starts and stops the counting. Queue Mode is tested in both directions as well: our client says when it may sleep, does not hear Leshan's server then, and gets the request that waited once it wakes. The client of `lwm2m-embassy` registers with Leshan's server over DTLS, is read and written, gets a new address, and gets its key from Leshan's bootstrap server, while some datagrams are lost, repeated or late. The Echo option is tested between our own client and servers. With Leshan there is only the test that its client and its server cannot go on when it is asked for.
- With unit tests of the protocol crates. They read no clock, so each test sets the time itself, and does not wait. Block-wise transfers also go over a simulated link that loses, repeats, delays and reorders datagrams.
- With a device whose servers have different rights: each operation with the right it takes and with all others, and every CoAP method and kind of path from a server that has none, which may not get to the objects. In random sequences of what servers, objects that answer late, a bootstrap server and restarts do, no server may get a right that neither the bootstrap server nor an owner gave it, unless all rights are gone. They may only go in a way that the specification has, and with the protections on only when the bootstrap server deletes all at once. What a deleted account takes with it in random bootstraps is compared with a model written from the specification. Leshan's bootstrap server also writes the rights, and Leshan's server is then refused what it may not do.
- With a device that has several servers and a bootstrap server, against servers of the test that accept, refuse or are silent: the order, the delays and retries, and what a bootstrap changes. It is run over UDP against our own servers too, on Tokio and on Embassy. There the bootstrap server also starts by itself, and on Tokio over DTLS as well, where it also connects to a device that has no session, with each kind of credentials, and fails to with a wrong key or without leave.
- With a device on Tokio that gets another address, loses its network or has two servers, over UDP and DTLS on Linux. The test says which address the system picks. That a device notices it on macOS and Windows was not tested.
- With DTLS alerts made by hand, warnings and forged ones too, against our client on Tokio and on Embassy. Of another implementation, only the alert was tried with which Leshan's server refuses a certificate that its authority has not signed, and only that the application gets to know it. For a wrong pre-shared key Leshan's server sends none.
- With a simulation of a client that is observed, on each change the same 400 random courses of lost messages, new connections, blocks and changes. A model says what the server has to get. In some of the courses with losses the client also sends Updates and values of its own, and no more requests may be outstanding at a time than the configuration says. The simulation counts them itself, by what goes over the network: one that nobody acknowledged for 247 seconds, also after the client has given it up.
- With a simulation of our client and our server over a link that loses nothing but is slow, on each change the same 600 random courses of reads, Updates, De-registers and restarts of the device: neither may wait long for the other.
- With our client and our server for eight days in the time of the test, on each change: the message IDs of both come round, and what they keep in memory does not grow.
- `lwm2m-embassy` on a computer, against our server and our bootstrap server, with two network stacks of Embassy and a time that the test sets. Over DTLS each of the first datagrams is lost, repeated or late in turn, for registration, for bootstrap and for a device with several servers. Sessions are lost and ended, the address changes, keys are wrong and datagrams are forged. Registration and bootstrap are tested with raw public keys too. Our server also pushes a firmware package there, which `embassy-boot` writes to a flash in memory that takes long to erase. The bootloader itself is not run, and no firmware was updated on a real device.
- With random input to the protocol crates, on each change the same, half of it to devices with the [protections](#protections): no payload, parameter or message may make them panic, stay behind their timers, take more memory than their limits allow, or have more requests outstanding than they may. Nor may a device with several servers register or bootstrap again before its time, whatever they answer and configure, and there is a limit to how many bootstraps it may start by itself in ten days, and with the protections to how many a server may trigger. An object may not wait for the rest of a value whose server is gone. No request that changes something may be sent again after its registration, nor any after a newer one when only one may be outstanding, and of the accounts of one server none may wait for more than one request of each other. Another device, with several accounts of two servers, has its calls made in any order and minutes late: no more requests may be outstanding to a server than the configuration says, no Register of a client that is gone may leave after a newer one, and in the end each server has a registration as soon as no request from before counts. That does not cover `lwm2m-embassy`, or `lwm2m-tokio` and its DTLS, but for the name constraints on directory names in certificates, which a model checks.
- On one microcontroller, by hand and not on each change: the [example for the DWM3001CDK](https://github.com/noahdgrant/lwm2m-rs/tree/main/examples/dwm3001cdk) over USB, with our server, once for four hours, and for minutes at a time with Leshan's. Bootstrap was tried with both, in a changed copy. Its README says what was tried, and what it took of the memory.

The example for the STM32 Nucleo board has not run on its board. The protocol crates, `lwm2m-embassy` and both examples are built for a Cortex-M4F on each change.

## Crates

| Crate | What it holds | `no_std` |
|---|---|---|
| [`lwm2m`](https://docs.rs/lwm2m) | The one to depend on: re-exports the others | With `client`, `server` or `embassy` on, and not `tokio` |
| [`lwm2m-core`](https://docs.rs/lwm2m-core) | What client and server share: CoAP exchanges, paths, data formats | Yes |
| [`lwm2m-client`](https://docs.rs/lwm2m-client) | The client: bootstrap, registration with one or several servers, the objects of a device, notifications and Send | Yes |
| [`lwm2m-server`](https://docs.rs/lwm2m-server) | The server: the device registry, requests to devices and observations, and a bootstrap server | Yes |
| [`lwm2m-embassy`](https://docs.rs/lwm2m-embassy) | Sockets and timers for the client and its bootstrap on a microcontroller, on Embassy | Yes |
| [`lwm2m-tokio`](https://docs.rs/lwm2m-tokio) | Sockets, DTLS and timers for both, on Tokio | No |

All crates are released together with one version, and take exactly that version of each other. They follow [Semantic Versioning](https://semver.org), except for the message layer of `lwm2m-core`, which [its documentation](https://docs.rs/lwm2m-core) names.

Only `lwm2m-tokio` and `lwm2m-embassy` do I/O. The others are state machines: they take the bytes received and the time, and give back the bytes to send.

`lwm2m` has a feature for each of the others, `client`, `server`, `tokio` and `embassy`, and also `dtls`, `cbc` for the weaker cipher suites of a server, `raw-public-keys` for those with `embassy`, and `firmware-update` and `access-control` for those objects. All but `embassy` and these three are on by default. For a device without an operating system, with `client` in place of `embassy` when it does not run Embassy:

<!-- x-release-please-start-version -->

```toml
lwm2m = { version = "0.1.0", default-features = false, features = ["embassy"] }
```

<!-- x-release-please-end -->

The oldest supported Rust is 1.89.

## More

- [Conformance](https://github.com/noahdgrant/lwm2m-rs/blob/main/CONFORMANCE.md): what is there of LwM2M 1.0.2 and 1.1.1
- [Changes](https://github.com/noahdgrant/lwm2m-rs/blob/main/CHANGELOG.md)
- [Contributing](https://github.com/noahdgrant/lwm2m-rs/blob/main/CONTRIBUTING.md)
- [How to report a vulnerability](https://github.com/noahdgrant/lwm2m-rs/blob/main/SECURITY.md)
- [License: MIT](https://github.com/noahdgrant/lwm2m-rs/blob/main/LICENSE)
