//! Registers with a server until Ctrl-C: `client [server] [endpoint] [lifetime]`.

use std::time::Duration;

use lwm2m_core::registration::Register;
use lwm2m_tokio::{Client, UdpConnector};
use tokio::{sync::broadcast::error::RecvError, time::timeout};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let server = args.next().unwrap_or("localhost:5683".into());
    let endpoint = args.next().unwrap_or("lwm2m-rs".into());
    let lifetime = args.next().map_or(Ok(300), |lifetime| lifetime.parse())?;

    let (client, driver) = Client::new(
        UdpConnector::new(&server)?,
        Register::new(endpoint, lifetime),
        "</1/0>,</3/0>".parse()?,
    )?;
    let mut events = client.events()?;
    tokio::spawn(driver.run());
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
    tokio::signal::ctrl_c().await?;
    timeout(Duration::from_secs(5), client.deregister()).await??;
    Ok(())
}
