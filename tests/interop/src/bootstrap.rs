use std::{net::Ipv4Addr, time::Duration};

use lwm2m_core::{
    bootstrap::{BOOTSTRAP_PATH, BootstrapRequest},
    coap::{CoapOption, MessageClass, Packet, RequestType},
    registration::ProtocolVersion,
};
use serde_json::{Value, json};
use tokio::{net::UdpSocket, sync::mpsc::UnboundedReceiver, time::timeout};

use crate::{
    Network,
    process::Demo,
    server::{events, request},
    soon,
};

const PROBE: &str = "probe";
const WEB_PORT: u16 = 8081;

/// Leshan's bootstrap server demo, for CoAP on port [`PORT`](Self::PORT) of every address, and for
/// CoAP over DTLS on [`SECURE_PORT`](Self::SECURE_PORT). It can run next to a [`LeshanServer`](crate::LeshanServer). It is killed when this is dropped.
pub struct LeshanBootstrapServer {
    _demo: Demo,
    events: UnboundedReceiver<(String, Value)>,
}

impl LeshanBootstrapServer {
    /// Its port for CoAP.
    pub const PORT: u16 = 5783;

    /// Its port for CoAP over DTLS.
    pub const SECURE_PORT: u16 = 5784;

    /// Starts it, and waits until it is ready.
    pub async fn start(_: &Network) -> Self {
        let args = ["-lp", "5783", "-slp", "5784", "-wp", "8081"];
        let mut demo = Demo::start("bsserver", &args);
        demo.wait_for_log("Web server started").await;
        let events = events(WEB_PORT).await.expect("the server has events");
        let mut server = Self {
            _demo: demo,
            events,
        };
        soon("the first event", server.probe()).await;
        server
    }

    /// Asks until there is an event of it, as [`LeshanServer`](crate::LeshanServer) does.
    async fn probe(&mut self) {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("a socket");
        for message_id in 0.. {
            let mut packet = Packet::new();
            packet.header.message_id = message_id;
            packet.header.code = MessageClass::Request(RequestType::Post);
            packet.add_option(CoapOption::UriPath, BOOTSTRAP_PATH.into());
            (BootstrapRequest::new(PROBE).write(&mut packet, ProtocolVersion::V1_1))
                .expect("the parameters are valid");
            let datagram = packet.to_bytes().expect("it is small");
            let to = (Ipv4Addr::LOCALHOST, Self::PORT);
            (socket.send_to(&datagram, to).await).expect("it is sent");

            let event = self.next_session_event("failed", PROBE);
            if timeout(Duration::from_secs(1), event).await.is_ok() {
                return;
            }
        }
    }

    /// Sets what a client gets, as the demo's REST API has it.
    pub async fn configure(&self, endpoint: &str, configuration: &Value) {
        let path = format!("/api/bootstrap/{endpoint}");
        let (status, answer) = request(WEB_PORT, "POST", &path, Some(configuration)).await;
        assert_eq!(status, 200, "{answer}");
    }

    /// Sets the pre-shared key a client has for this server, in hex. Its identity is its name.
    pub async fn set_key(&self, endpoint: &str, key: &str) {
        let details = json!({"identity": endpoint, "key": key});
        let security = json!({"endpoint": endpoint, "tls": {"mode": "psk", "details": details}});
        let path = "/api/security/clients/";
        let (status, answer) = request(WEB_PORT, "PUT", path, Some(&security)).await;
        assert_eq!(status, 200, "{answer}");
    }

    /// Waits for an event about the session of a client, such as `finished` or `failed`, and
    /// returns its message. The events before it are gone.
    pub async fn session_event(&mut self, name: &str, endpoint: &str) -> String {
        let what = format!("the session of {endpoint} to be {name}");
        soon(&what, self.next_session_event(name, endpoint)).await
    }

    async fn next_session_event(&mut self, name: &str, endpoint: &str) -> String {
        loop {
            let (_, data) = self.events.recv().await.expect("the server is running");
            if data["name"] == name && data["endpoint"] == endpoint {
                return data["message"].as_str().unwrap_or_default().to_owned();
            }
        }
    }
}
