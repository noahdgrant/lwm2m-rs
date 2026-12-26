use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr},
    time::Duration,
};

use base64::{Engine, prelude::BASE64_STANDARD};
use lwm2m_core::{
    coap::{CoapOption, ContentFormat, MessageClass, Packet, RequestType},
    registration::{REGISTER_PATH, Register},
};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpStream, UdpSocket},
    sync::mpsc::{self, UnboundedReceiver},
    time::timeout,
};

use crate::{Network, process::Demo, soon};

const PROBE: &str = "probe";
const WEB_PORT: u16 = 8080;

/// Leshan's server demo, on its default ports of every address: 5683 for CoAP, and 5684 for CoAP
/// over DTLS. It is killed when this is dropped.
///
/// A client called `probe` is registered with it.
pub struct LeshanServer {
    demo: Demo,
    events: UnboundedReceiver<(String, Value)>,
}

impl LeshanServer {
    /// Starts it, and waits until it is ready.
    pub async fn start(network: &Network) -> Self {
        Self::start_with(network, &[]).await
    }

    /// The same with the demo's options, such as those of its certificate.
    pub async fn start_with(_: &Network, args: &[&str]) -> Self {
        let mut demo = Demo::start("server", args);
        demo.wait_for_log("Web server started").await;
        let events = events(WEB_PORT).await.expect("the server has events");
        let mut server = Self { demo, events };
        soon("the first event", server.probe()).await;
        server
    }

    /// Leshan answers a request for the events a moment before it adds who asked to those who get
    /// them. So this registers until there is an event of it.
    async fn probe(&mut self) {
        let socket = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0))
            .await
            .expect("a socket");
        for message_id in 0.. {
            let mut register = Packet::new();
            register.header.message_id = message_id;
            register.header.code = MessageClass::Request(RequestType::Post);
            register.add_option(CoapOption::UriPath, REGISTER_PATH.into());
            register.set_content_format(ContentFormat::ApplicationLinkFormat);
            (Register::new(PROBE, 3600).write(&mut register)).expect("the parameters are valid");
            register.payload = b"</3/0>".to_vec();
            let datagram = register.to_bytes().expect("it is small");
            (socket.send_to(&datagram, (Ipv6Addr::LOCALHOST, 5683)).await).expect("it is sent");

            let event = self.next_event("REGISTRATION", PROBE);
            if timeout(Duration::from_secs(1), event).await.is_ok() {
                return;
            }
        }
    }

    /// Waits for a line that has `text` in it, and returns it. The lines before it are gone.
    pub async fn wait_for_log(&mut self, text: &str) -> String {
        self.demo.wait_for_log(text).await
    }

    /// Waits for an event about a client, and returns its data. The events before it are gone.
    ///
    /// They are `REGISTRATION`, `UPDATED`, `DEREGISTRATION`, which is also for a lifetime that
    /// ended, `AWAKE`, `SLEEPING`, `NOTIFICATION`, `SEND`, and `REQUEST_RESPONSE` for a request that
    /// waited for a client to wake.
    pub async fn event(&mut self, name: &str, endpoint: &str) -> Value {
        let what = format!("the event {name} of {endpoint}");
        soon(&what, self.next_event(name, endpoint)).await
    }

    async fn next_event(&mut self, name: &str, endpoint: &str) -> Value {
        loop {
            let (event, data) = self.events.recv().await.expect("the server is running");
            let of = [
                &data["endpoint"],
                &data["registration"]["endpoint"],
                &data["ep"],
            ];
            if event == name && of.iter().any(|of| *of == endpoint) {
                return data;
            }
        }
    }

    /// Its raw public key, a SubjectPublicKeyInfo in DER: that of the certificate that is in the
    /// demo. With keys as options and no certificate this version does not start.
    pub async fn public_key(&self) -> Vec<u8> {
        base64(&self.security().await["certificate"]["pubkey"]["b64Der"])
    }

    /// Its certificate in DER, which is in the demo too: it is signed by its own key, is also that
    /// of an authority, and has the Common Name `localhost`.
    pub async fn certificate(&self) -> Vec<u8> {
        base64(&self.security().await["certificate"]["b64Der"])
    }

    async fn security(&self) -> Value {
        let (status, answer) = self.request("GET", "/api/server/security", None).await;
        assert_eq!(status, 200, "{answer}");
        answer
    }

    /// Sets how a client proves over DTLS who it is, as the demo's REST API has it.
    pub async fn set_credentials(&self, endpoint: &str, credentials: &ClientCredentials<'_>) {
        set_credentials(WEB_PORT, endpoint, credentials).await;
    }

    /// Calls the REST API, such as `GET` of `/api/clients/my-device/3/0/0`. Returns the status and
    /// the body, which is a string when it is not JSON.
    ///
    /// A `body` that is a string is sent as it is, such as the arguments of an Execute, and any
    /// other as JSON.
    pub async fn request(&self, method: &str, path: &str, body: Option<&Value>) -> (u16, Value) {
        request(WEB_PORT, method, path, body).await
    }
}

fn base64(text: &Value) -> Vec<u8> {
    let text = text.as_str().expect("it has this");
    BASE64_STANDARD.decode(text).expect("it is Base64")
}

/// What a demo knows a client by.
pub enum ClientCredentials<'a> {
    /// A pre-shared key. Its identity is the client's name.
    PreSharedKey(&'a [u8]),
    /// A raw public key, a SubjectPublicKeyInfo in DER.
    RawPublicKey(&'a [u8]),
    /// A certificate, whose Common Name is the client's name. The demo also has to trust it: without
    /// options it trusts any.
    Certificate,
}

pub(crate) async fn set_credentials(
    port: u16,
    endpoint: &str,
    credentials: &ClientCredentials<'_>,
) {
    let hex = |bytes: &[u8]| -> String { bytes.iter().map(|byte| format!("{byte:02x}")).collect() };
    let (mode, details) = match credentials {
        ClientCredentials::PreSharedKey(key) => {
            ("psk", json!({"identity": endpoint, "key": hex(key)}))
        }
        ClientCredentials::RawPublicKey(key) => ("rpk", json!({"key": hex(key)})),
        ClientCredentials::Certificate => ("x509", json!({})),
    };
    let security = json!({"endpoint": endpoint, "tls": {"mode": mode, "details": details}});
    let path = "/api/security/clients/";
    let (status, answer) = request(port, "PUT", path, Some(&security)).await;
    assert_eq!(status, 200, "{answer}");
}

/// Calls the REST API of a demo, as [`LeshanServer::request`] says.
pub(crate) async fn request(
    port: u16,
    method: &str,
    path: &str,
    body: Option<&Value>,
) -> (u16, Value) {
    let body = match body {
        Some(Value::String(text)) => text.clone(),
        Some(json) => json.to_string(),
        None => String::new(),
    };
    let what = format!("the answer to {method} {path}");
    let (status, answer) = soon(&what, async {
        let (status, mut stream) = http(port, method, path, "*/*", &body).await?;
        let mut answer = Vec::new();
        stream.read_to_end(&mut answer).await?;
        io::Result::Ok((status, answer))
    })
    .await
    .expect("the server answers");
    println!("{method} {path}: {status} {}", answer.escape_ascii());
    let answer =
        serde_json::from_slice(&answer).unwrap_or_else(|_| String::from_utf8_lossy(&answer).into());
    (status, answer)
}

/// Subscribes to the events of a demo, each with its name and data.
pub(crate) async fn events(port: u16) -> io::Result<UnboundedReceiver<(String, Value)>> {
    let request = http(port, "GET", "/api/event", "text/event-stream", "");
    let (status, stream) = soon("the events", request).await?;
    assert_eq!(status, 200);
    let (sender, events) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        let mut lines = stream.lines();
        let mut name = String::new();
        while let Ok(Some(line)) = lines.next_line().await {
            if let Some(event) = line.strip_prefix("event: ") {
                name = event.to_owned();
            } else if let Some(data) = line.strip_prefix("data: ") {
                println!("event {name}: {data}");
                let data = serde_json::from_str(data).unwrap_or_default();
                // It fails when the test is done with the server.
                let _ = sender.send((name.clone(), data));
            }
        }
    });
    Ok(events)
}

/// Sends a request, and returns the status and what is left to read: the body, up to the end.
async fn http(
    port: u16,
    method: &str,
    path: &str,
    accept: &str,
    body: &str,
) -> io::Result<(u16, BufReader<TcpStream>)> {
    let mut stream = BufReader::new(TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await?);
    // With HTTP 1.0 the body comes as it is, and the connection ends with it.
    let request = format!(
        "{method} {path} HTTP/1.0\r\nHost: localhost\r\nAccept: {accept}\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).await?;
    let mut head = String::new();
    while !head.ends_with("\r\n\r\n") {
        if stream.read_line(&mut head).await? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
    }
    let status = head.split(' ').nth(1).and_then(|code| code.parse().ok());
    Ok((status.ok_or(io::ErrorKind::InvalidData)?, stream))
}
