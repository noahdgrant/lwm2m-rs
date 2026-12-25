//! Accepts registrations, prints what happens and what devices send, and observes the Device object
//! of each device that registers: `server [address]`.

use lwm2m_core::{data::Node, path::Path};
use lwm2m_server::{Config, Event, RegistrationId};
use lwm2m_tokio::{Notification, Server, ServerError, UdpServer};
use tokio::sync::broadcast::error::RecvError;

/// The only instance of the Device object.
const DEVICE: Path = Path::Instance(3, 0);

fn print(from: &str, nodes: Vec<Node>) {
    for node in nodes {
        println!("{from} {} = {:?}", node.path, node.value);
    }
}

async fn show(server: Server, id: RegistrationId) -> Result<(), ServerError> {
    let Some(device) = server.by_id(id).await? else {
        return Ok(());
    };
    let (name, address) = (&device.endpoint, device.address);
    println!("{name} registered from {address} with {}", device.objects);
    let (first, mut notifications) = match server.observe(id, DEVICE).await {
        Ok(observed) => observed,
        Err(error) => {
            println!("{name} {DEVICE}: {error}");
            return Ok(());
        }
    };
    print(name, first);
    while let Some(notification) = notifications.next().await {
        match notification {
            Notification::Values(nodes) => print(name, nodes),
            Notification::Ended(reason) => println!("{name} {DEVICE}: {reason}"),
            other => println!("{name} {DEVICE}: {other:?}"),
        }
    }
    Ok(())
}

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
            // In a task of its own, so that a device that is slow does not hold up the others.
            Ok(Event::Registered { id, .. }) => drop(tokio::spawn(show(server.clone(), id))),
            Ok(Event::Updated(id)) => println!("{id} updated"),
            Ok(Event::Sent { id, nodes }) => print(&id.to_string(), nodes),
            Ok(Event::Deregistered(device)) => println!("{} deregistered", device.endpoint),
            Ok(Event::Expired(device)) => println!("{} expired", device.endpoint),
            Ok(_) => {}
            Err(RecvError::Lagged(missed)) => println!("missed {missed} events"),
            Err(RecvError::Closed) => return Ok(()),
        }
    }
}
