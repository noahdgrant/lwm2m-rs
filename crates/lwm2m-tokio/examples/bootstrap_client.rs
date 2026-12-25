//! Gets its server from a bootstrap server, and registers with it until Ctrl-C:
//! `bootstrap_client [bootstrap-server] [endpoint] [key]`.
//!
//! The bootstrap server is `coap://host:port`, or `coaps://host:port` for DTLS. That needs the key
//! that the device has for it, in hex, and has the endpoint name as the identity.
//!
//! It keeps what it was given in memory only. A device stores it, and next time it starts with it.

mod hex;

use std::time::Duration;

use lwm2m_client::objects::{Credentials, Device, Security, SecurityAccount, Server};
use lwm2m_core::{bootstrap::BootstrapRequest, registration::Register};
use lwm2m_tokio::{AccountConnector, Bootstrap, Client, default_client_config};
use tokio::time::timeout;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let server = args.next().unwrap_or("coap://localhost:5783".into());
    let endpoint = args.next().unwrap_or("lwm2m-rs".into());

    // What the device has from the factory.
    let credentials = match args.next() {
        Some(key) => Credentials::PreSharedKey {
            identity: endpoint.clone().into_bytes(),
            key: hex::decode(&key)?,
        },
        None => Credentials::None,
    };
    let account = SecurityAccount::bootstrap(server, credentials);
    let connector = AccountConnector::new(&account)?;
    let mut objects = (Security::new(account), Server::default(), Device::default());

    let bootstrap = Bootstrap::new(connector, BootstrapRequest::new(endpoint.clone()))?;
    let mut events = bootstrap.events();
    tokio::spawn(async move {
        while let Ok(event) = events.recv().await {
            println!("{event:?}");
        }
    });
    let done = bootstrap.run(&mut objects).await?;
    for (path, change) in done.changes.iter() {
        println!("{path}: {change:?}");
    }
    tokio::spawn(done.answer.send());

    // A device with several servers has a client for each.
    let server = done.servers.first().ok_or("no server")?;
    println!("registering with {}", server.uri);
    let connector = AccountConnector::new(&objects.0.accounts[&server.security_instance])?;
    let lifetime = objects.1.accounts[&server.server_instance].lifetime;
    let mut config = default_client_config();
    config.server_instance = server.server_instance;
    let parameters = Register::new(endpoint, lifetime);
    let (client, driver) = Client::with_config(connector, parameters, objects, config)?;
    let mut events = client.events()?;
    tokio::spawn(driver.run());
    tokio::spawn(async move {
        while let Ok(event) = events.recv().await {
            println!("{event:?}");
        }
    });
    client.register().await?;
    tokio::signal::ctrl_c().await?;
    timeout(Duration::from_secs(5), client.deregister()).await??;
    Ok(())
}
