//! Gets its servers from a bootstrap server, and registers with them until Ctrl-C:
//! `bootstrap_client [bootstrap-server] [endpoint] [key]`.
//!
//! The bootstrap server is `coap://host:port`, or `coaps://host:port` for DTLS. That needs the key
//! that the device has for it, in hex, and has the endpoint name as the identity.
//!
//! It keeps what it was given in memory only. A device stores it, and next time it starts with it.

mod hex;

use std::time::Duration;

use lwm2m_client::{
    endpoint::Config,
    objects::{Credentials, Device, Security, SecurityAccount, Server},
};
use lwm2m_core::registration::Register;
use lwm2m_tokio::{AccountConnector, Endpoint};
use tokio::time::timeout;

type Objects = (Security, Server, Device);

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let server = args.next().unwrap_or("coap://localhost:5783".into());
    let name = args.next().unwrap_or("lwm2m-rs".into());

    // What the device has from the factory.
    let credentials = match args.next() {
        Some(key) => Credentials::PreSharedKey {
            identity: name.clone().into_bytes(),
            key: hex::decode(&key)?,
        },
        None => Credentials::None,
    };
    let account = SecurityAccount::bootstrap(server, credentials);
    let mut server = Server::default();
    // A server can have the device bootstrap again.
    server.can_bootstrap = true;
    let objects = (Security::new(account), server, Device::default());

    let (endpoint, driver) = Endpoint::new(
        |objects: &Objects, instance| AccountConnector::new(&objects.0.accounts[&instance]),
        Register::new(name, 300),
        objects,
        Config::default(),
    )?;
    let driver = driver.with_store(|_, changes, _| {
        for (path, change) in changes.iter() {
            println!("{path}: {change:?}");
        }
        std::future::ready(Ok(()))
    });
    let mut events = endpoint.events()?;
    tokio::spawn(driver.run());
    tokio::spawn(async move {
        while let Ok(event) = events.recv().await {
            println!("{event:?}");
        }
    });
    endpoint.start().await?;
    tokio::signal::ctrl_c().await?;
    timeout(Duration::from_secs(5), endpoint.deregister()).await??;
    Ok(())
}
