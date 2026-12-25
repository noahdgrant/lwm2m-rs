//! Our side of the tests.

use std::time::Duration;

use lwm2m_interop::soon;
use lwm2m_server::{Config, Event, Registration};
use lwm2m_tokio::{Server, UdpPeer, UdpServer};
use tokio::sync::broadcast::Receiver;

use crate::test_object;

/// What the client calls itself.
pub const NAME: &str = "my-device";

/// Our server, which ends a registration as soon as its lifetime does.
pub async fn our_server(host: &str) -> (Server, Receiver<Event<UdpPeer>>) {
    let transport = UdpServer::bind(format!("{host}:5683")).await.unwrap();
    let mut config = Config::default();
    config.grace = Duration::ZERO;
    let (server, driver) = Server::new(transport, config);
    let driver = driver.with_model(test_object::or_well_known);
    let events = server.events().unwrap();
    tokio::spawn(driver.run());
    (server, events)
}

pub async fn next(events: &mut Receiver<Event<UdpPeer>>) -> Event<UdpPeer> {
    soon("an event of our server", events.recv()).await.unwrap()
}

/// Waits for a client to register.
pub async fn registered(
    server: &Server,
    events: &mut Receiver<Event<UdpPeer>>,
) -> Registration<UdpPeer> {
    match next(events).await {
        Event::Registered { id, replaced: None } => {
            (server.by_id(id).await.unwrap()).expect("it is registered")
        }
        other => panic!("{other:?}"),
    }
}
