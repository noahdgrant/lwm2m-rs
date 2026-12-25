//! Tells every device that asks to register with one server, and prints what happens:
//! `bootstrap_server [address] [server]`.
//!
//! The server is as devices reach it, such as `coap://192.0.2.1:5683`.

use lwm2m_core::{bootstrap::BootstrapRequest, path::Path};
use lwm2m_server::{
    Refusal,
    bootstrap::{Account, Config, Configuration, Credentials, Event},
};
use lwm2m_tokio::{BootstrapServer, UdpPeer, UdpServer};
use tokio::sync::broadcast::error::RecvError;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let address = args.next().unwrap_or("[::]:5783".into());
    let server = args.next().unwrap_or("coap://localhost:5683".into());

    let account = Account::new(1, server, Credentials::None);
    let provider = move |_: &UdpPeer, request: &BootstrapRequest| {
        // Over UDP nobody proves who they are, so give no keys here.
        if request.endpoint.is_none() {
            return Err(Refusal::UnknownEndpoint);
        }
        Ok(Configuration::new()
            .delete(Path::Object(0))
            .delete(Path::Object(1))
            .server(&account))
    };
    let transport = UdpServer::bind(address.as_str()).await?;
    println!("listening on {}", transport.local_addr()?);
    let server = BootstrapServer::new(transport, Config::default(), provider);
    let mut events = server.events();
    tokio::spawn(server.run());

    loop {
        match events.recv().await {
            Ok(Event::Finished { address, endpoint }) => {
                let name = endpoint.unwrap_or_default();
                println!("{name} at {address} is configured");
            }
            Ok(event) => println!("{event:?}"),
            Err(RecvError::Lagged(missed)) => println!("missed {missed} events"),
            Err(RecvError::Closed) => return Ok(()),
        }
    }
}
