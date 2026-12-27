//! Accepts registrations, prints what happens and what devices send, and observes the Device object
//! of each device that registers: `server [address] [identity] [key]`.
//!
//! The address is `coap://address:port`, or `coaps://address:port` for DTLS. That needs the
//! identity of the one client that may register, and its key, in hex.

mod hex;

use std::{error::Error, fmt::Display};

use lwm2m_core::{data::Node, path::Path};
use lwm2m_server::{
    Access, AnyNameFromAnywhere, Config, Event, ObservationEnd, RegistrationId, RequestError,
};
use lwm2m_tokio::{
    DtlsServer, Notification, PreSharedKey, Server, ServerDriver, ServerError, ServerTransport,
    UdpServer,
};
use tokio::sync::broadcast::error::RecvError;

/// The only instance of the Device object.
const DEVICE: Path = Path::Instance(3, 0);

fn print(from: &str, nodes: Vec<Node>) {
    for node in nodes {
        println!("{from} {} = {:?}", node.path, node.value);
    }
}

async fn show<A>(server: Server<A>, id: RegistrationId) -> Result<(), ServerError>
where
    A: Clone + Ord + Display,
{
    let Some(device) = server.by_id(id).await? else {
        return Ok(());
    };
    let (name, address) = (&device.endpoint, device.address);
    println!("{name} registered from {address} with {}", device.objects);
    loop {
        // By name, as the device may have registered again since.
        let (first, mut notifications) = match server.observe(name, DEVICE).await {
            Ok(observed) => observed,
            // It goes on from the registration before.
            Err(ServerError::Request(RequestError::AlreadyObserved(_))) => return Ok(()),
            Err(error) => {
                println!("{name} {DEVICE}: {error}");
                return Ok(());
            }
        };
        print(name, first);
        let end = loop {
            match notifications.next().await {
                Some(Notification::Values(nodes)) => print(name, nodes),
                Some(Notification::Ended(reason)) => break reason,
                Some(other) => println!("{name} {DEVICE}: {other:?}"),
                None => return Ok(()),
            }
        };
        println!("{name} {DEVICE}: {end}");
        // The device registered, so no event says when to observe it again.
        if !matches!(end, ObservationEnd::NotRestarted(_)) {
            return Ok(());
        }
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn Error>> {
    let mut args = std::env::args().skip(1);
    let address = args.next().unwrap_or("coap://[::]:5683".into());
    if let Some(address) = address.strip_prefix("coaps://") {
        let identity = args.next().ok_or("coaps needs an identity and a key")?;
        let key = args.next().ok_or("coaps needs a key")?;
        let key = PreSharedKey::new(hex::decode(&key)?)?;
        let keys = move |asked: &[u8]| (asked == identity.as_bytes()).then(|| key.clone());
        let transport = DtlsServer::bind(address, keys).await?;
        println!("listening on {} with DTLS", transport.local_addr()?);
        // A device registers only under the name that is its identity.
        run(Server::new(transport, Config::default())).await
    } else {
        let address = address.strip_prefix("coap://").unwrap_or(&address);
        let transport = UdpServer::bind(address).await?;
        println!("listening on {}", transport.local_addr()?);
        // Nobody proves who they are, so this is for a test. Where the network authenticates the
        // devices, `NamesByAddress` takes the place of this.
        let access = AnyNameFromAnywhere;
        run(Server::with_access(transport, Config::default(), access)).await
    }
}

async fn run<T, P>(
    (server, driver): (Server<T::Peer>, ServerDriver<T, P>),
) -> Result<(), Box<dyn Error>>
where
    T: ServerTransport<Peer: Display>,
    P: Access<T::Peer> + Send + 'static,
{
    let mut events = server.events()?;
    tokio::spawn(driver.run());

    loop {
        match events.recv().await {
            // In a task of its own, so that a device that is slow does not hold up the others.
            Ok(Event::Registered { id, .. }) => drop(tokio::spawn(show(server.clone(), id))),
            Ok(Event::Updated(id)) => println!("{id} updated"),
            // Only of devices in Queue Mode.
            Ok(Event::FellAsleep(id)) => println!("{id} sleeps: requests wait"),
            Ok(Event::Awoke(id)) => println!("{id} is awake"),
            Ok(Event::Sent { id, nodes, .. }) => print(&id.to_string(), nodes),
            Ok(Event::Deregistered(device)) => println!("{} deregistered", device.endpoint),
            Ok(Event::Expired(device)) => println!("{} expired", device.endpoint),
            Ok(_) => {}
            Err(RecvError::Lagged(missed)) => println!("missed {missed} events"),
            Err(RecvError::Closed) => return Ok(()),
        }
    }
}
