//! Registers with a server until Ctrl-C: `client [server] [endpoint] [lifetime] [key]`.
//!
//! The server is `coap://host:port`, or `coaps://host:port` for DTLS. That needs the key, in hex,
//! and has the endpoint name as the identity.
//!
//! It has a temperature that changes (`/3303/0/5700`), and a light that the server can switch
//! (`/3311/0/5850`).

mod hex;

use std::time::Duration;

use lwm2m_client::{
    Contents, Definition, Error, Object, Request, Resource, Values,
    objects::{Device, Server},
};
use lwm2m_core::{
    data::{Value, ValueType},
    path::Path,
    registration::Register,
};
use lwm2m_tokio::{Client, Connector, DtlsConnector, PreSharedKey, UdpConnector};
use tokio::{sync::broadcast::error::RecvError, time::timeout};

/// An IPSO Temperature.
struct Temperature {
    celsius: f64,
}

const TEMPERATURE: Definition<'static> = Definition::new(
    3303,
    &[
        Resource::read(5700, ValueType::Float).mandatory(),
        Resource::read(5701, ValueType::String),
    ],
);

impl Object for Temperature {
    fn definition(&self) -> Definition<'_> {
        TEMPERATURE
    }

    fn read(
        &mut self,
        _instance: u16,
        resource: u16,
        _request: &mut Request<Contents>,
    ) -> Result<Contents, Error> {
        match resource {
            5700 => Ok(self.celsius.into()),
            5701 => Ok("Cel".into()),
            _ => Err(Error::NotFound),
        }
    }

    fn delete(&mut self, _instance: u16, _request: &mut Request) -> Result<(), Error> {
        Err(Error::NotAllowed)
    }
}

/// An IPSO Light Control.
struct Light {
    on: bool,
}

const LIGHT: Definition<'static> = Definition::new(
    3311,
    &[Resource::read_write(5850, ValueType::Boolean).mandatory()],
);

impl Object for Light {
    fn definition(&self) -> Definition<'_> {
        LIGHT
    }

    fn read(
        &mut self,
        _instance: u16,
        _resource: u16,
        _request: &mut Request<Contents>,
    ) -> Result<Contents, Error> {
        Ok(self.on.into())
    }

    fn write(
        &mut self,
        _instance: u16,
        values: Values,
        _request: &mut Request,
    ) -> Result<(), Error> {
        if let Some(Contents::Single(Value::Boolean(on))) = values.get(&5850) {
            self.on = *on;
            println!("the light is {}", if self.on { "on" } else { "off" });
        }
        Ok(())
    }

    fn delete(&mut self, _instance: u16, _request: &mut Request) -> Result<(), Error> {
        Err(Error::NotAllowed)
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let server = args.next().unwrap_or("coap://localhost:5683".into());
    let endpoint = args.next().unwrap_or("lwm2m-rs".into());
    let lifetime = args.next().map_or(Ok(300), |lifetime| lifetime.parse())?;

    let parameters = Register::new(endpoint.clone(), lifetime);
    if let Some(server) = server.strip_prefix("coaps://") {
        let key = args.next().ok_or("coaps needs a key")?;
        let key = PreSharedKey::new(hex::decode(&key)?)?;
        run(DtlsConnector::new(server, endpoint, key)?, parameters).await
    } else {
        let server = server.strip_prefix("coap://").unwrap_or(&server);
        run(UdpConnector::new(server)?, parameters).await
    }
}

async fn run(
    connector: impl Connector,
    parameters: Register,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut device = Device::default();
    device.manufacturer = Some("lwm2m-rs".into());
    // Every device has to have the Server and the Device object.
    let objects = (
        Server::new(1, parameters.lifetime),
        device,
        Temperature { celsius: 20.0 },
        Light { on: false },
    );
    let (client, driver) = Client::new(connector, parameters, objects)?;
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
    let mut every_second = tokio::time::interval(Duration::from_secs(1));
    loop {
        tokio::select! {
            stopped = tokio::signal::ctrl_c() => break stopped?,
            _ = every_second.tick() => {
                // The sensor. It warms up while the light is on.
                client
                    .with_objects(|(_, _, temperature, light)| {
                        let towards = if light.on { 30.0 } else { 20.0 };
                        temperature.celsius += (towards - temperature.celsius) / 10.0;
                    })
                    .await?;
                client.values_changed(Path::Resource(3303, 0, 5700)).await?;
            }
        }
    }
    timeout(Duration::from_secs(5), client.deregister()).await??;
    Ok(())
}
