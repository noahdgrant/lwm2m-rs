//! Accepts registrations and prints what happens: `server [address]`.

use lwm2m_server::{Config, Event};
use lwm2m_tokio::{Server, UdpServer};
use tokio::sync::broadcast::error::RecvError;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let address = std::env::args().nth(1);
    let transport = UdpServer::bind(address.as_deref().unwrap_or("[::]:5683")).await?;
    println!("listening on {}", transport.local_addr()?);

    let (server, driver) = Server::new(transport, Config::default());
    let mut events = server.events()?;
    tokio::spawn(driver.run());

    loop {
        match events.recv().await {
            Ok(Event::Registered { id, .. }) => {
                if let Some(device) = server.by_id(id.as_str()).await? {
                    let (name, address) = (&device.endpoint, device.address);
                    println!("{name} registered from {address} with {}", device.objects);
                }
            }
            Ok(Event::Updated(id)) => println!("{id} updated"),
            Ok(Event::Deregistered(device)) => println!("{} deregistered", device.endpoint),
            Ok(Event::Expired(device)) => println!("{} expired", device.endpoint),
            Ok(_) => {}
            Err(RecvError::Lagged(missed)) => println!("missed {missed} events"),
            Err(RecvError::Closed) => return Ok(()),
        }
    }
}
