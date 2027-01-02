# lwm2m-tokio

Runs a Lightweight M2M (LwM2M) client and server on Tokio: the sockets, the timers, and DTLS 1.2 with pre-shared keys, raw public keys and certificates.

[`lwm2m`](https://crates.io/crates/lwm2m) re-exports this crate with those it needs, and its README has a client and a server over UDP. This is both over DTLS, in one program:

<!-- x-release-please-start-version -->

```toml
[dependencies]
lwm2m-client = "0.1.0"
lwm2m-core = "0.1.0"
lwm2m-server = "0.1.0"
lwm2m-tokio = "0.1.0"
tokio = { version = "1", features = ["macros", "rt"] }
```

<!-- x-release-please-end -->

```rust
use lwm2m_client::objects::{Device, Server as ServerObject};
use lwm2m_core::{path::Path, registration::Register};
use lwm2m_server::{Config, Event};
use lwm2m_tokio::{Client, DtlsConnector, DtlsServer, PreSharedKey, Server};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Give each device a random key of its own.
    let key = PreSharedKey::new([7; 16])?;

    let known = key.clone();
    let keys = move |identity: &[u8]| (identity == b"my-device").then(|| known.clone());
    let transport = DtlsServer::bind("127.0.0.1:0", keys).await?;
    let address = transport.local_addr()?;
    let (server, driver) = Server::new(transport, Config::default());
    let mut events = server.events()?;
    tokio::spawn(driver.run());

    let mut device = Device::default();
    device.manufacturer = Some("Example".into());
    // The endpoint name has to be the identity of the key.
    let connector = DtlsConnector::new(&address.to_string(), "my-device", key)?;
    let objects = (ServerObject::new(1, 300), device);
    let (client, driver) = Client::new(connector, Register::new("my-device", 300), objects)?;
    tokio::spawn(driver.run());
    client.register().await?;

    let Event::Registered { id, .. } = events.recv().await? else {
        return Err("not a registration".into());
    };
    for node in server.read(id, Path::Resource(3, 0, 0)).await? {
        println!("{} = {:?}", node.path, node.value);
    }
    Ok(())
}
```

Over DTLS a device can only register, and be bootstrapped, under the name that is its identity. With `UdpServer` in place of `DtlsServer` there is no identity, and `Server::new` and `BootstrapServer::new` do not compile: `with_access` takes your choice of the names that may come. If your network authenticates the devices, and none can send from the address of another, say which names may come from which addresses. A name from elsewhere is answered with 4.00. `BootstrapServer::with_access` takes the same.

```rust,no_run
use std::{collections::BTreeMap, net::IpAddr};

use lwm2m_server::{Config, NamesByAddress};
use lwm2m_tokio::{Server, UdpPeer, UdpServer};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let table = BTreeMap::from([("my-device", IpAddr::from([192, 0, 2, 1]))]);
    let access = NamesByAddress::new(move |from: &UdpPeer, name: &str| {
        table.get(name) == Some(&from.address().ip())
    });
    let transport = UdpServer::bind("[::]:5683").await?;
    let (_server, driver) = Server::with_access(transport, Config::default(), access);
    driver.run().await;
    Ok(())
}
```

`AnyNameFromAnywhere` in its place takes any name from anyone, and a bootstrap server then gives anyone the keys of that device. It is for tests, and for networks that authenticate nobody.

With raw public keys the client is a `DtlsConnector::with_raw_public_key`, which has a key pair of its own and the public key of its server. The server is a `DtlsServer::bind_with_credentials`: the application says which endpoint a public key belongs to. It can take every kind of credentials on one port. Each side can also know the other by the identifier of its key, which is short enough for a barcode: `PublicKeyIdentifier`. The keys are in DER, as the Security object has them, and of the curve P-256 or P-384:

```sh
openssl ecparam -name prime256v1 -genkey -noout -out key.pem
openssl pkey -in key.pem -pubout -outform DER -out public.der
openssl pkcs8 -topk8 -nocrypt -in key.pem -outform DER -out private.der
```

Certificates go the same way, with `DtlsConnector::with_certificate`. A server takes those that it knows, with `DtlsCredentials::with_certificates`, or all that an authority has signed, with `DtlsCredentials::with_certificate_authorities`. The endpoint name can then be the one in the certificate. A client can also know its server's certificate, or only the authority, with `ServerCertificate::signed_by`: then the name of the server has to be in the certificate. That is also so when it knows only the public key in the certificate, and always for a client of LwM2M 1.0. **The device needs to know the time**, as no certificate is accepted before or after its dates. Nothing asks whether one has been revoked: your application says so, with `CertificateChecks::with_revoked`, and can change that list while a client or a server runs. Open sessions with one that is added to it end. This makes a certificate that its own key signs, which is for both sides to know:

```sh
openssl req -x509 -key key.pem -subj /CN=my-device -days 3650 -outform DER -out certificate.der
```

A host with several servers may have to be told which one is meant (Server Name Indication). A client with certificates tells it the host that it connects to, if that is a DNS name. With a pre-shared key or raw public keys it does so only with `DtlsConnector::with_server_name`, or when the account of the server has a name (`/0/x/14`): **anyone on the way can read it**.

A device in Queue Mode, with `queue_mode` in its registration, sleeps between its messages, and the server keeps the requests to it meanwhile. `client.may_sleep()` waits until the device may sleep, and says until when.

A client with little memory asks for small records, with `with_max_fragment_length` of the connectors. Our servers then send shorter messages by themselves, and the client has to have the limit in its configuration too, with `limit_messages`.

When the device gets another IP address the client registers again, over DTLS after a new handshake. That goes on with the last session, if the server still has it, so it needs no public keys and fewer messages. A server keeps 10,000 sessions for that, in memory and for 24 hours at most: `max_kept_sessions` of `DtlsConfig` changes that, `session_tickets` has the clients keep them, and `DtlsCredentials::with_session_store` is for a store of your own. `without_resumption` of the connectors has a client do a full handshake each time, which has forward secrecy where the cipher suite has.

In such a full handshake the server need not send its certificates again, if it can leave them out (RFC 7924): the client remembers those of the last one, and checks them anew. `without_cached_certificates` turns that off, as the hash that the client sends tells anyone on the way that it has been there before. A server that never used it and fails a handshake with it gets it no more. A server that connects to a device does the same with the certificates of that.

The client asks the system for its address every 30 seconds, which sends nothing, and before it sends. `check_address` of the connectors changes that, such as for a device in Queue Mode, which only needs the second.

A device with several servers, or a bootstrap server, uses `Endpoint` in place of `Client`. It has the accounts of the servers in its Security and Server objects, registers with each in the order that the specification sets, and bootstraps when it has to. With several servers its objects need an Access Control object, `AccessControl` of the feature `access-control` or one of its own, or it does not start. With `listen` in its configuration its bootstrap server can also start by itself, which `BootstrapServer::handle` is for on the other side. With a `DtlsListener` too, that server need not wait for the device to connect: `DtlsServer::handle` is for that.

The specification asks a server for two cipher suites with CBC, which are weaker than the others. It uses them only with a client that has nothing better, and offers them last to a device that it connects to. If none of your devices needs them, turn them off with `DtlsCredentials::without_cbc_cipher_suites`, whose documentation says what they risk, or leave out the feature `cbc`, which is on by default.

A DTLS alert of the server ends a handshake of a client of LwM2M 1.1, as LwM2M has it. Anyone who can send datagrams from the address of the server can forge one for each handshake, and so keep the client from ever registering, while the server works. With `outlast_alerts` of the connectors the handshake goes on for its 60 seconds, and a forged alert does not end it. Other forged messages can still make it fail, which DTLS 1.2 cannot prevent.

The feature `dtls` is on by default. DTLS is done by [`dtls-rs`](https://github.com/noahdgrant/dtls-rs), which nobody has audited. The crate's documentation says more on security and on limits.

Certificates are followed to an authority with [`rustls-webpki`](https://crates.io/crates/rustls-webpki). It does not have name constraints on directory names, such as `O=Factory` (RFC 5280, section 4.2.1.10), and refuses every certificate below an authority with one. If yours has one, add these lines to the `Cargo.toml` of your workspace, for [a fork](https://github.com/noahdgrant/webpki) that compares them. Cargo takes them from nowhere else:

```toml
[patch.crates-io]
rustls-webpki = { git = "https://github.com/noahdgrant/webpki", rev = "53d30a4db8c9c88664ed8d2615fc38678127a303" }
```

This replaces `rustls-webpki` for everything in your workspace, `rustls` included if you have it. It also stays at that commit: **later fixes of `rustls-webpki` on crates.io do not get to you** until you change the lines or take them out.

What is supported, what is not and how it is tested is in the [README of the repository](https://github.com/noahdgrant/lwm2m-rs#what-is-supported). The oldest supported Rust is 1.89. The license is [MIT](https://github.com/noahdgrant/lwm2m-rs/blob/main/LICENSE).
