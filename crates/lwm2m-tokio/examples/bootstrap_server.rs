//! Tells devices to register with one server, and prints what happens:
//! `bootstrap_server [address] [server] [endpoint] [key] [server-key]`.
//!
//! The address is `coap://address:port`, for every device that asks, or `coaps://address:port` for
//! DTLS. That is for one device, and needs its endpoint name, which is its identity too, and its
//! key here, in hex.
//!
//! The server is as devices reach it, such as `coap://192.0.2.1:5683`. When it is a `coaps` one the
//! device is given `server-key` for it, also in hex, which takes a `coaps` address here too.

mod hex;

use std::{error::Error, fmt::Display};

use lwm2m_core::{bootstrap::BootstrapRequest, path::Path};
use lwm2m_server::{
    AnyNameFromAnywhere, Refusal,
    bootstrap::{Access, Account, Config, Configuration, Credentials, Event, Provider},
};
use lwm2m_tokio::{BootstrapServer, DtlsServer, PreSharedKey, ServerTransport, UdpServer};
use tokio::sync::broadcast::error::RecvError;

fn configuration(account: &Account) -> Configuration {
    Configuration::new()
        .delete(Path::Object(0))
        .delete(Path::Object(1))
        .server(account)
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn Error>> {
    let mut args = std::env::args().skip(1);
    let address = args.next().unwrap_or("coap://[::]:5783".into());
    let server = args.next().unwrap_or("coap://localhost:5683".into());

    let is_secure = server
        .get(..8)
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("coaps://"));

    if let Some(address) = address.strip_prefix("coaps://") {
        let endpoint = args.next().ok_or("coaps needs an endpoint and a key")?;
        let key = PreSharedKey::new(hex::decode(&args.next().ok_or("coaps needs a key")?)?)?;
        let credentials = match args.next() {
            Some(key) => Credentials::PreSharedKey {
                identity: endpoint.clone().into_bytes(),
                key: hex::decode(&key)?,
            },
            None if is_secure => return Err("a coaps server needs a server-key".into()),
            None => Credentials::None,
        };
        let account = Account::new(1, server, credentials);
        let identity = endpoint.clone();
        let keys = move |asked: &[u8]| (asked == identity.as_bytes()).then(|| key.clone());
        let transport = DtlsServer::bind(address, keys).await?;
        println!("listening on {} with DTLS", transport.local_addr()?);
        // The name in the request is the identity: nobody gets the key of another device.
        let provider = move |_: &_, request: &BootstrapRequest| match &request.endpoint {
            Some(name) if *name == endpoint => Ok(configuration(&account)),
            _ => Err(Refusal::UnknownEndpoint),
        };
        run(BootstrapServer::new(transport, Config::default(), provider)).await
    } else {
        // Nobody proves who they are, and anyone can read what is sent, so no keys are given here.
        if is_secure {
            return Err("a coaps server needs a key, which is only given over DTLS".into());
        }
        let account = Account::new(1, server, Credentials::None);
        let address = address.strip_prefix("coap://").unwrap_or(&address);
        let transport = UdpServer::bind(address).await?;
        println!("listening on {}", transport.local_addr()?);
        let provider = move |_: &_, _: &BootstrapRequest| Ok(configuration(&account));
        let (config, access) = (Config::default(), AnyNameFromAnywhere);
        run(BootstrapServer::with_access(
            transport, config, provider, access,
        ))
        .await
    }
}

async fn run<T, P, C>(server: BootstrapServer<T, P, C>) -> Result<(), Box<dyn Error>>
where
    T: ServerTransport<Peer: Display>,
    P: Provider<T::Peer> + Send + 'static,
    C: Access<T::Peer> + Send + 'static,
{
    let mut events = server.events();
    tokio::spawn(server.run());
    loop {
        match events.recv().await {
            Ok(Event::Finished {
                address, endpoint, ..
            }) => {
                println!("{endpoint} at {address} is configured");
            }
            Ok(event) => println!("{event:?}"),
            Err(RecvError::Lagged(missed)) => println!("missed {missed} events"),
            Err(RecvError::Closed) => return Ok(()),
        }
    }
}
