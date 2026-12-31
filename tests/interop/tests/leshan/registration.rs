use std::time::{Duration, Instant};

use lwm2m_client::{
    Contents, Definition, Error, Event as ClientEvent, Object, Request, Resource,
    objects::{Device, Server as ServerObject},
};
use lwm2m_core::{
    data::ValueType,
    path::Path,
    registration::{ProtocolVersion, Register},
};
use lwm2m_interop::{LeshanClient, LeshanServer, Network, soon};
use lwm2m_server::{Config, Event};
use lwm2m_tokio::{Client, UdpConnector};
use serde_json::json;

use crate::ours::{NAME, next, our_server, our_server_with, registered};

/// Two IPSO Temperatures.
struct Temperatures;

const TEMPERATURES: Definition<'static> =
    Definition::new(3303, &[Resource::read(5700, ValueType::Float).mandatory()]).multiple();

impl Object for Temperatures {
    fn definition(&self) -> Definition<'_> {
        TEMPERATURES
    }

    fn instances(&self) -> Vec<u16> {
        vec![0, 1]
    }

    fn read(
        &mut self,
        _instance: u16,
        _resource: u16,
        _request: &mut Request<Contents>,
    ) -> Result<Contents, Error> {
        Ok(21.5.into())
    }

    fn delete(&mut self, _instance: u16, _request: &mut Request) -> Result<(), Error> {
        Err(Error::NotAllowed)
    }
}

#[tokio::test]
async fn our_client_registers_with_leshan_over_ipv4() {
    our_client_registers_with_leshan("127.0.0.1", ProtocolVersion::V1_1).await;
}

#[tokio::test]
async fn our_client_registers_with_leshan_over_ipv6() {
    our_client_registers_with_leshan("[::1]", ProtocolVersion::V1_1).await;
}

/// Each request has the name in a Uri-Host option.
#[tokio::test]
async fn our_client_registers_with_leshan_by_its_name() {
    our_client_registers_with_leshan("localhost", ProtocolVersion::V1_1).await;
}

#[tokio::test]
async fn our_client_registers_with_leshan_as_1_0_over_ipv4() {
    our_client_registers_with_leshan("127.0.0.1", ProtocolVersion::V1_0).await;
}

#[tokio::test]
async fn our_client_registers_with_leshan_as_1_0_over_ipv6() {
    our_client_registers_with_leshan("[::1]", ProtocolVersion::V1_0).await;
}

async fn our_client_registers_with_leshan(host: &str, version: ProtocolVersion) {
    let network = Network::new();
    let mut leshan = LeshanServer::start(&network).await;
    let path = format!("/api/clients/{NAME}");

    let mut parameters = Register::new(NAME, 300);
    parameters.version = version;
    let objects = (ServerObject::new(1, 300), Device::default(), Temperatures);
    let connector = UdpConnector::new(&format!("{host}:5683")).unwrap();
    let (client, driver) = Client::new(connector, parameters, objects).unwrap();
    let mut events = client.events().unwrap();
    tokio::spawn(driver.run());
    let mut next = async || match soon("an event of our client", events.recv()).await {
        Ok(lwm2m_tokio::ClientEvent::Client(event)) => event,
        other => panic!("{other:?}"),
    };

    client.register().await.unwrap();
    assert_eq!(next().await, ClientEvent::Registered);
    let id = leshan.event("REGISTRATION", NAME).await["registrationId"].clone();
    let (status, registration) = leshan.request("GET", &path, None).await;
    assert_eq!(status, 200);
    assert_eq!(registration["registrationId"], id);
    assert_eq!(registration["lwM2mVersion"], version.to_string());
    assert_eq!(registration["lifetime"], 300);
    assert_eq!(registration["bindingMode"], "U");
    assert_eq!(
        registration["availableInstances"],
        json!({"1": [0], "3": [0], "3303": [0, 1]})
    );

    client
        .with_objects(|(server, ..)| server.accounts.get_mut(&0).unwrap().lifetime = 600)
        .await
        .unwrap();
    assert_eq!(next().await, ClientEvent::Updated);
    leshan.event("UPDATED", NAME).await;
    let (_, registration) = leshan.request("GET", &path, None).await;
    assert_eq!(registration["registrationId"], id);
    assert_eq!(registration["lifetime"], 600);

    // Leshan goes by the Updates, so a Write that is refused changes nothing there either.
    let resource = format!("{path}/1/0/1?format=TEXT");
    for (lifetime, answer, expected) in [(-1, "BAD_REQUEST(400)", 600), (120, "CHANGED(204)", 120)]
    {
        let value = json!({"id": 1, "kind": "singleResource", "type": "INTEGER", "value": lifetime.to_string()});
        let (_, answered) = leshan.request("PUT", &resource, Some(&value)).await;
        assert_eq!(answered["status"], answer);
        if lifetime == expected {
            let written = ClientEvent::Written(Path::Resource(1, 0, 1));
            assert_eq!(next().await, written);
            assert_eq!(next().await, ClientEvent::Updated);
            leshan.event("UPDATED", NAME).await;
        }
        let (_, registration) = leshan.request("GET", &path, None).await;
        assert_eq!(registration["registrationId"], id);
        assert_eq!(registration["lifetime"], expected);
    }

    client.deregister().await.unwrap();
    assert_eq!(next().await, ClientEvent::Deregistered);
    leshan.event("DEREGISTRATION", NAME).await;
    let gone = format!("No registered client with id '{NAME}'");
    assert_eq!(leshan.request("GET", &path, None).await, (400, json!(gone)));
}

#[tokio::test]
async fn leshans_client_registers_with_us_over_ipv4() {
    leshans_client_registers_with_us("127.0.0.1").await;
}

#[tokio::test]
async fn leshans_client_registers_with_us_over_ipv6() {
    leshans_client_registers_with_us("[::1]").await;
}

async fn leshans_client_registers_with_us(host: &str) {
    let network = Network::new();
    let (server, mut events) = our_server(host).await;
    let url = format!("coap://{host}:5683");
    let mut leshan = LeshanClient::start(&network, &url, NAME, &["-l", "600"]);

    let registration = registered(&server, &mut events).await;
    assert_eq!(registration.endpoint, NAME);
    assert_eq!(registration.parameters.version, ProtocolVersion::V1_1);
    assert_eq!(registration.parameters.lifetime, 600);
    // The objects the demo has. Its Security object is not for the server to see.
    assert_eq!(
        registration.objects.to_string(),
        "</>;rt=\"oma.lwm2m\";ct=\"60 110 112 11542 11543\",</1/0>,</3>;ver=1.2,</3/0>,</6/0>,\
         </3303>;ver=1.1,</3303/0>,</3442/0>"
    );
    leshan.wait_for_log("Registered with location").await;

    leshan.command("update").await;
    assert_eq!(next(&mut events).await, Event::Updated(registration.id));
    leshan.wait_for_log("Registration update succeed").await;

    let log = leshan.stop().await;
    let answered = |line: &String| line.contains("De-register response DELETED(202)");
    assert!(log.iter().any(answered), "{log:?}");
    match next(&mut events).await {
        Event::Deregistered(ended) => assert_eq!(ended.id, registration.id),
        other => panic!("{other:?}"),
    }
    assert_eq!(server.registrations().await.unwrap(), []);
}

#[tokio::test]
async fn leshans_client_expires_when_it_is_killed() {
    let network = Network::new();
    let (server, mut events) = our_server("127.0.0.1").await;
    // Longer than it takes to kill it, so that there is no Update.
    let args = ["-l", "10"];
    let started = Instant::now();
    let leshan = LeshanClient::start(&network, "coap://127.0.0.1:5683", NAME, &args);

    let registration = registered(&server, &mut events).await;
    leshan.kill().await;
    match next(&mut events).await {
        Event::Expired(ended) => {
            assert_eq!(ended.id, registration.id);
            assert!(started.elapsed() >= Duration::from_secs(10), "too early");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(server.registrations().await.unwrap(), []);
}

/// When a later version can, this fails, and the docs that say so have to change.
#[tokio::test]
async fn leshans_client_cannot_register_with_us_when_we_ask_for_the_echo_option() {
    let network = Network::new();
    let mut config = Config::default();
    config.fresh_within = Some(Duration::from_secs(60));
    let (server, _events) = our_server_with("127.0.0.1", config).await;
    let mut leshan = LeshanClient::start(&network, "coap://127.0.0.1:5683", NAME, &[]);
    leshan
        .wait_for_log("Registration failed: UNAUTHORIZED(401)")
        .await;
    assert_eq!(server.registrations().await.unwrap(), []);
}
