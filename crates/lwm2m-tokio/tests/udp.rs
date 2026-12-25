//! The client and the server over real sockets on this machine.

use std::{net::SocketAddr, time::Duration};

use lwm2m_client::Event as Said;
use lwm2m_core::{
    coap::{CoapOption, MessageClass, MessageType, Packet, RequestType, ResponseType},
    registration::{Register, Update},
};
use lwm2m_server::{Config, Event};
use lwm2m_tokio::{
    Client, ClientDriver, ClientError, ClientEvent, Closed, Server, UdpConnector, UdpPeer,
    UdpServer, default_client_config,
};
use tokio::{
    net::UdpSocket,
    sync::{
        broadcast::{Receiver as Events, error::RecvError},
        mpsc::error::TryRecvError,
    },
    task::JoinHandle,
    time::timeout,
};

async fn serve(address: &str) -> (Server, Events<Event<UdpPeer>>, SocketAddr) {
    let transport = UdpServer::bind(address).await.unwrap();
    let address = transport.local_addr().unwrap();
    let (server, driver) = Server::new(transport, Config::default());
    let events = server.events().unwrap();
    tokio::spawn(driver.run());
    (server, events, address)
}

fn client(server: impl ToString, endpoint: &str) -> (Client, ClientDriver<UdpConnector>) {
    Client::new(
        UdpConnector::new(&server.to_string()).unwrap(),
        Register::new(endpoint, 300),
        "</1/0>,</3/0>".parse().unwrap(),
    )
    .unwrap()
}

async fn start(server: impl ToString, endpoint: &str) -> (Client, Events<ClientEvent>) {
    run(client(server, endpoint)).await
}

/// Starts a client that gives up on an answer soon, for a server that is not there at first.
async fn start_impatient(server: impl ToString) -> (Client, Events<ClientEvent>) {
    let mut config = default_client_config();
    config.exchange.ack_timeout = Duration::from_millis(50);
    config.exchange.max_retransmit = 2;
    config.retry.timer = Duration::from_millis(50);
    config.retry.sequence_delay = Duration::from_millis(50);
    let client = Client::with_config(
        UdpConnector::new(&server.to_string()).unwrap(),
        Register::new("device", 300),
        "</1/0>,</3/0>".parse().unwrap(),
        config,
    );
    run(client.unwrap()).await
}

async fn run(
    (client, driver): (Client, ClientDriver<UdpConnector>),
) -> (Client, Events<ClientEvent>) {
    let events = client.events().unwrap();
    tokio::spawn(driver.run());
    client.register().await.unwrap();
    (client, events)
}

/// Waits until the client says this.
async fn wait_for(events: &mut Events<ClientEvent>, wanted: impl Fn(&Said) -> bool) {
    loop {
        if let ClientEvent::Client(event) = events.recv().await.unwrap()
            && wanted(&event)
        {
            return;
        }
    }
}

async fn registered(events: &mut Events<ClientEvent>) {
    wait_for(events, |event| *event == Said::Registered).await;
}

async fn registers_at(bind: &str, host: &str) {
    let (server, mut server_events, address) = serve(bind).await;
    let (client, mut events) = start(format!("{host}:{}", address.port()), "device").await;
    registered(&mut events).await;

    let event = server_events.recv().await.unwrap();
    let device = server.by_endpoint("device").await.unwrap().unwrap();
    assert!(matches!(event, Event::Registered { id, replaced: None } if id == device.id));
    assert_eq!(device.objects.objects.len(), 2);

    client.deregister().await.unwrap();
    assert!(!client.is_registered().await.unwrap());
    assert!(server.registrations().await.unwrap().is_empty());
}

#[tokio::test]
async fn a_client_registers_and_deregisters_over_ipv4() {
    registers_at("127.0.0.1:0", "127.0.0.1").await;
}

#[tokio::test]
async fn a_client_registers_and_deregisters_over_ipv6() {
    registers_at("[::1]:0", "[::1]").await;
}

#[tokio::test]
async fn a_client_finds_the_server_by_name() {
    // The name may have an IPv6 address too, where no server is.
    let (_server, _events, address) = serve("127.0.0.1:0").await;
    let (_client, mut events) = start_impatient(format!("localhost:{}", address.port())).await;
    registered(&mut events).await;
}

#[tokio::test]
async fn a_wildcard_ipv6_socket_serves_ipv6() {
    registers_at("[::]:0", "[::1]").await;
}

// The answer to a request that was sent to 127.0.0.2 would come from 127.0.0.1 if the server left
// it to the system, and the client's socket would not take it.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_wildcard_socket_answers_from_the_address_that_was_asked() {
    registers_at("0.0.0.0:0", "127.0.0.2").await;
    registers_at("[::]:0", "127.0.0.2").await;
}

#[tokio::test]
async fn what_a_client_changes_reaches_the_server() {
    let (server, mut server_events, address) = serve("127.0.0.1:0").await;
    let (client, mut events) = start(address, "device").await;
    registered(&mut events).await;
    server_events.recv().await.unwrap();

    let mut change = Update::default();
    change.lifetime = Some(60);
    client.change(change).await.unwrap();
    let event = server_events.recv().await.unwrap();
    assert!(matches!(event, Event::Updated(_)));
    let device = server.by_endpoint("device").await.unwrap().unwrap();
    assert_eq!(device.parameters.lifetime, 60);
    let expires = server.instant(device.expires_at.unwrap());
    assert!(expires > tokio::time::Instant::now() + Duration::from_secs(60));

    let too_many = format!("</1/0>{}", ",</3/0>".repeat(1000));
    let error = client.set_objects(too_many.parse().unwrap()).await;
    assert!(matches!(error, Err(ClientError::Registration(_))));

    let id = device.id;
    assert!(server.remove(id.as_str()).await.unwrap().is_some());
    assert!(server.by_id(id.as_str()).await.unwrap().is_none());
    // The server does not know the next Update, so the client registers again.
    client.update().await.unwrap();
    wait_for(&mut events, |event| {
        matches!(event, Said::RegistrationLost(_))
    })
    .await;
    registered(&mut events).await;
}

#[tokio::test]
async fn bytes_that_are_no_message_do_not_stop_the_server() {
    let (_server, _events, address) = serve("127.0.0.1:0").await;
    let stranger = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    for bytes in [&b""[..], b"\x40", &[0xFF; 1500], &[0x40; 60_000]] {
        stranger.send_to(bytes, address).await.unwrap();
    }
    // One that is gone when its answer arrives.
    let gone = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    gone.send_to(&[0x40, 0, 0, 1], address).await.unwrap();
    drop(gone);

    let (_client, mut events) = start(address, "device").await;
    registered(&mut events).await;
}

#[tokio::test]
async fn a_client_registers_once_there_is_a_server() {
    // Nobody listens there, so the system says that the connection is refused.
    let address = {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket.local_addr().unwrap()
    };
    let (_client, mut events) = start_impatient(address).await;
    for _ in 0..2 {
        wait_for(&mut events, |event| {
            matches!(
                event,
                Said::RegisterFailed {
                    retry_at: Some(_),
                    ..
                }
            )
        })
        .await;
    }
    let (_server, _events, _) = serve(&address.to_string()).await;
    registered(&mut events).await;
}

#[tokio::test]
async fn reconnecting_registers_again_from_another_port() {
    let (server, _events, address) = serve("127.0.0.1:0").await;
    let (client, mut events) = start(address, "device").await;
    registered(&mut events).await;
    let before = server.by_endpoint("device").await.unwrap().unwrap();
    client.reconnect().await.unwrap();
    registered(&mut events).await;
    let after = server.by_endpoint("device").await.unwrap().unwrap();
    assert_ne!(before.id, after.id);
    assert_ne!(before.address.address(), after.address.address());
}

#[tokio::test]
async fn a_slow_receiver_misses_events_and_stops_nothing() {
    let (server, mut slow, address) = serve("127.0.0.1:0").await;
    let (client, mut events) = start(address, "device").await;
    registered(&mut events).await;
    for _ in 0..lwm2m_tokio::EVENT_CAPACITY {
        client.update().await.unwrap();
        wait_for(&mut events, |event| *event == Said::Updated).await;
    }
    assert_eq!(slow.recv().await, Err(RecvError::Lagged(1)));
    assert!(slow.recv().await.is_ok());
    assert_eq!(server.registrations().await.unwrap().len(), 1);
}

#[tokio::test]
async fn a_driver_ends_with_its_last_handle() {
    let transport = UdpServer::bind("127.0.0.1:0").await.unwrap();
    let address = transport.local_addr().unwrap();
    let (server, driver) = Server::new(transport, Config::default());
    let mut server_events = server.events().unwrap();
    let server_task = tokio::spawn(driver.run());
    let (client, driver) = client(address, "device");
    let mut events = client.events().unwrap();
    let client_task = tokio::spawn(driver.run());
    client.register().await.unwrap();
    registered(&mut events).await;

    let other = client.clone();
    drop(client);
    assert!(other.is_registered().await.unwrap());
    drop(other);
    client_task.await.unwrap();
    assert!(matches!(events.recv().await, Err(RecvError::Closed)));

    drop(server);
    server_task.await.unwrap();
    assert!(server_events.recv().await.is_ok());
    assert_eq!(server_events.recv().await, Err(RecvError::Closed));
    // The port is free again.
    UdpSocket::bind(address).await.unwrap();
}

#[tokio::test]
async fn handles_know_when_the_driver_is_gone() {
    let (client, driver) = client("127.0.0.1:1", "device");
    let mut events = client.events().unwrap();
    let asking = tokio::spawn({
        let client = client.clone();
        async move { client.deregister().await }
    });
    drop(driver);
    assert_eq!(asking.await.unwrap(), Err(ClientError::Closed));
    assert_eq!(client.register().await, Err(Closed));
    assert_eq!(client.is_registered().await, Err(Closed));
    assert!(matches!(client.events(), Err(Closed)));
    assert!(matches!(events.recv().await, Err(RecvError::Closed)));
}

#[tokio::test]
async fn a_question_that_is_called_off_leaves_the_driver_working() {
    let (server, driver) = {
        let transport = UdpServer::bind("127.0.0.1:0").await.unwrap();
        Server::new(transport, Config::default())
    };
    // More than the commands that fit, with nobody to take them yet.
    let asking: Vec<JoinHandle<_>> = (0..200)
        .map(|_| {
            let server = server.clone();
            tokio::spawn(async move { server.registrations().await })
        })
        .collect();
    tokio::task::yield_now().await;
    for task in &asking {
        task.abort();
    }
    for task in asking {
        assert!(task.await.unwrap_err().is_cancelled());
    }
    tokio::spawn(driver.run());
    assert!(server.registrations().await.unwrap().is_empty());
}

#[tokio::test]
async fn requests_can_be_asked_for_before_the_driver_runs() {
    let (client, driver) = client("127.0.0.1:1", "device");
    let mut requests = client.requests().await.unwrap();
    // Another call that has to wait for room, and is dropped, does not end the first receiver.
    while timeout(Duration::ZERO, client.update()).await.is_ok() {}
    assert!(timeout(Duration::ZERO, client.requests()).await.is_err());
    tokio::spawn(driver.run());
    client.is_registered().await.unwrap();
    assert_eq!(requests.try_recv(), Err(TryRecvError::Empty));
}

/// A server made of a socket, which accepts the client's Register. Returns where the client is.
async fn accept(socket: &UdpSocket) -> SocketAddr {
    let (request, from) = receive(socket).await;
    let mut created = Packet::new();
    created.header.set_type(MessageType::Acknowledgement);
    created.header.code = MessageClass::Response(ResponseType::Created);
    created.header.message_id = request.header.message_id;
    created.set_token(request.get_token().to_vec());
    created.add_option(CoapOption::LocationPath, b"rd".to_vec());
    let bytes = created.to_bytes().unwrap();
    socket.send_to(&bytes, from).await.unwrap();
    from
}

async fn receive(socket: &UdpSocket) -> (Packet, SocketAddr) {
    let mut buffer = [0; 2048];
    let (length, from) = socket.recv_from(&mut buffer).await.unwrap();
    (Packet::from_bytes(&buffer[..length]).unwrap(), from)
}

async fn read(socket: &UdpSocket, client: SocketAddr, id: u16) {
    let mut request = Packet::new();
    request.header.set_type(MessageType::Confirmable);
    request.header.code = MessageClass::Request(RequestType::Get);
    request.header.message_id = id;
    request.set_token(vec![7]);
    request.add_option(CoapOption::UriPath, b"3".to_vec());
    let bytes = request.to_bytes().unwrap();
    socket.send_to(&bytes, client).await.unwrap();
}

#[tokio::test]
async fn every_request_of_the_server_gets_an_answer() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (client, mut events) = start(socket.local_addr().unwrap(), "device").await;
    let from = accept(&socket).await;
    registered(&mut events).await;
    let code = |packet: &Packet| packet.header.code;

    // Nobody takes requests.
    read(&socket, from, 1).await;
    let (answer, _) = receive(&socket).await;
    assert_eq!(
        code(&answer),
        MessageClass::Response(ResponseType::NotFound)
    );

    let mut requests = client.requests().await.unwrap();
    // The driver has the receiver once it has answered something later.
    client.is_registered().await.unwrap();
    read(&socket, from, 2).await;
    let request = requests.recv().await.unwrap();
    let mut content = Packet::new();
    content.header.code = MessageClass::Response(ResponseType::Content);
    client.respond(&request, content.clone()).await.unwrap();
    let (answer, _) = receive(&socket).await;
    assert_eq!(code(&answer), MessageClass::Response(ResponseType::Content));
    assert_eq!(answer.get_token(), [7]);
    let again = client.respond(&request, content).await;
    assert!(matches!(again, Err(ClientError::Response(_))));

    // The application takes none of them, until there is no more room.
    for id in 0..65 {
        read(&socket, from, 100 + id).await;
    }
    let (answer, _) = receive(&socket).await;
    assert_eq!(answer.header.message_id, 164);
    let unavailable = MessageClass::Response(ResponseType::ServiceUnavailable);
    assert_eq!(code(&answer), unavailable);
}

#[tokio::test]
async fn registering_calls_off_deregistering() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (client, mut events) = start(socket.local_addr().unwrap(), "device").await;
    accept(&socket).await;
    registered(&mut events).await;
    let leaving = tokio::spawn({
        let client = client.clone();
        async move { client.deregister().await }
    });
    let (request, _) = receive(&socket).await;
    let delete = MessageClass::Request(RequestType::Delete);
    assert_eq!(request.header.code, delete);
    client.register().await.unwrap();
    assert_eq!(leaving.await.unwrap(), Err(ClientError::CalledOff));
}
