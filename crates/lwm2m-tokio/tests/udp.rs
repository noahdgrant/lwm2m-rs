//! The client and the server over real sockets on this machine.

use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use lwm2m_client::{
    Contents, Definition, Error, Event as Said, Failure, Object, Request, Resource,
    SendValuesError, Ticket,
    objects::{Device, Server as ServerObject},
};
use lwm2m_core::{
    coap::{CoapOption, MessageClass, MessageType, Packet, RequestType, ResponseType},
    data::{DataFormat, Node, ValueType},
    observe,
    path::Path,
    registration::{ProtocolVersion, Register, Update},
    status::StatusCode,
};
use lwm2m_server::{AnyNameFromAnywhere, Config, Event, NamesByAddress, Observe, RequestError};
use lwm2m_tokio::{
    Client, ClientDriver, ClientError, ClientEvent, Closed, Connector, Notification, Server,
    ServerError, UdpConnector, UdpPeer, UdpServer, default_client_config,
};
use tokio::{
    net::UdpSocket,
    sync::{
        broadcast::{Receiver as Events, error::RecvError},
        mpsc,
    },
    task::JoinHandle,
};

type Objects = (ServerObject, Device, Slow);
type Driver = ClientDriver<UdpConnector, Objects>;

/// An object that has each Read answered by who receives the ticket.
struct Slow {
    reads: mpsc::UnboundedSender<Ticket<Contents>>,
    instances: Vec<u16>,
}

impl Object for Slow {
    fn definition(&self) -> Definition<'_> {
        const RESOURCES: &[Resource] = &[Resource::read(0, ValueType::Integer)];
        Definition::new(9, RESOURCES).multiple()
    }

    fn instances(&self) -> Vec<u16> {
        self.instances.clone()
    }

    fn read(
        &mut self,
        _instance: u16,
        _resource: u16,
        request: &mut Request<Contents>,
    ) -> Result<Contents, Error> {
        let _ = self.reads.send(request.later()?);
        Err(Error::Later)
    }

    fn delete(&mut self, _instance: u16, _request: &mut Request) -> Result<(), Error> {
        Err(Error::NotAllowed)
    }
}

fn objects() -> Objects {
    let (reads, _) = mpsc::unbounded_channel();
    let mut device = Device::default();
    device.manufacturer = Some("Example".into());
    let slow = Slow {
        reads,
        instances: vec![],
    };
    (ServerObject::new(1, 300), device, slow)
}

async fn serve(address: &str) -> (Server, Events<Event<UdpPeer>>, SocketAddr) {
    let transport = UdpServer::bind(address).await.unwrap();
    let address = transport.local_addr().unwrap();
    let (server, driver) = Server::with_access(transport, Config::default(), AnyNameFromAnywhere);
    let events = server.events().unwrap();
    tokio::spawn(driver.run());
    (server, events, address)
}

fn client(server: impl ToString, endpoint: &str) -> (Client<Objects>, Driver) {
    Client::new(
        UdpConnector::new(&server.to_string()).unwrap(),
        Register::new(endpoint, 300),
        objects(),
    )
    .unwrap()
}

async fn start(server: impl ToString, endpoint: &str) -> (Client<Objects>, Events<ClientEvent>) {
    run(client(server, endpoint)).await
}

/// Starts a client that gives up on an answer soon, for a server that is not there at first.
async fn start_impatient(server: impl ToString) -> (Client<Objects>, Events<ClientEvent>) {
    let mut config = default_client_config();
    config.transfers.exchange.ack_timeout = Duration::from_millis(50);
    config.transfers.exchange.max_retransmit = 2;
    // Or the next Register waits for the last.
    config.transfers.exchange.free_slot_early = true;
    config.retry.timer = Duration::from_millis(50);
    config.retry.sequence_delay = Duration::from_millis(50);
    let client = Client::with_config(
        UdpConnector::new(&server.to_string()).unwrap(),
        Register::new("device", 300),
        objects(),
        config,
    );
    run(client.unwrap()).await
}

async fn run(
    (client, driver): (Client<Objects>, Driver),
) -> (Client<Objects>, Events<ClientEvent>) {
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
    assert!(matches!(event, Event::Registered { id, replaced: None, .. } if id == device.id));
    assert!(
        device
            .objects
            .to_string()
            .ends_with(",</1>;ver=1.1,</1/0>,</3>;ver=1.1,</3/0>,</9>")
    );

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
async fn a_client_registers_only_under_a_name_that_may_come_from_its_address() {
    let access = NamesByAddress::new(|from: &UdpPeer, name: &str| {
        name == "device" && from.address().ip() == IpAddr::from([127, 0, 0, 1])
    });
    // Of both protocols, so the socket has the client's address as an IPv6 one.
    let transport = UdpServer::bind("[::]:0").await.unwrap();
    let port = transport.local_addr().unwrap().port();
    let (server, driver) = Server::with_access(transport, Config::default(), access);
    tokio::spawn(driver.run());
    let address = format!("127.0.0.1:{port}");

    let (_client, mut events) = start(&address, "device").await;
    registered(&mut events).await;
    let (_other, mut events) = start(&address, "another").await;
    wait_for(&mut events, |event| {
        assert_ne!(*event, Said::Registered);
        matches!(event, Said::RegisterFailed { failure: Failure::Refused { code, .. }, .. }
            if *code == StatusCode::BAD_REQUEST)
    })
    .await;
    let registered = server.registrations().await.unwrap();
    assert_eq!(registered.len(), 1);
    assert_eq!(registered[0].endpoint, "device");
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

    let before = tokio::time::Instant::now();
    client
        .with_objects(|(server, _, slow)| {
            server.accounts.get_mut(&0).unwrap().lifetime = 60;
            slow.instances.push(4);
        })
        .await
        .unwrap();
    let event = server_events.recv().await.unwrap();
    assert!(matches!(event, Event::Updated(_)));
    let device = server.by_endpoint("device").await.unwrap().unwrap();
    assert_eq!(device.parameters.lifetime, 60);
    let expires = server.instant(device.expires_at.unwrap());
    let lifetime = Duration::from_secs(60);
    assert!(before + lifetime <= expires);
    assert!(expires <= tokio::time::Instant::now() + lifetime);

    assert!(device.objects.to_string().ends_with(",</9/4>"));

    let mut change = Update::default();
    change.sms_number = Some("123".into());
    client.change(change).await.unwrap();
    let event = server_events.recv().await.unwrap();
    assert!(matches!(event, Event::Updated(_)));
    let mut change = Update::default();
    change.sms_number = Some("1".repeat(2000));
    let error = client.change(change).await;
    assert!(matches!(error, Err(ClientError::Registration(_))));

    let id = device.id;
    assert!(server.remove(id).await.unwrap().is_some());
    assert!(server.by_id(id).await.unwrap().is_none());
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
    let (server, driver) = Server::with_access(transport, Config::default(), AnyNameFromAnywhere);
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
        Server::with_access(transport, Config::default(), AnyNameFromAnywhere)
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

/// A server made of a socket, which accepts the client's Register. Returns where the client is.
async fn accept(socket: &UdpSocket) -> SocketAddr {
    let (request, from) = receive(socket).await;
    reply(socket, from, &request, ResponseType::Created).await;
    from
}

async fn reply(socket: &UdpSocket, client: SocketAddr, request: &Packet, code: ResponseType) {
    let mut reply = Packet::new();
    reply.header.set_type(MessageType::Acknowledgement);
    reply.header.code = MessageClass::Response(code);
    reply.header.message_id = request.header.message_id;
    reply.set_token(request.get_token().to_vec());
    if code == ResponseType::Created {
        reply.add_option(CoapOption::LocationPath, b"rd".to_vec());
    }
    let bytes = reply.to_bytes().unwrap();
    socket.send_to(&bytes, client).await.unwrap();
}

async fn receive(socket: &UdpSocket) -> (Packet, SocketAddr) {
    let mut buffer = [0; 2048];
    let (length, from) = socket.recv_from(&mut buffer).await.unwrap();
    (Packet::from_bytes(&buffer[..length]).unwrap(), from)
}

async fn read(socket: &UdpSocket, client: SocketAddr, id: u16, path: &str) {
    let mut request = Packet::new();
    request.header.set_type(MessageType::Confirmable);
    request.header.code = MessageClass::Request(RequestType::Get);
    request.header.message_id = id;
    request.set_token(vec![7]);
    for segment in path.split('/').skip(1) {
        request.add_option(CoapOption::UriPath, segment.into());
    }
    let bytes = request.to_bytes().unwrap();
    socket.send_to(&bytes, client).await.unwrap();
}

#[tokio::test]
async fn the_objects_answer_now_or_later() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (client, mut events) = start(socket.local_addr().unwrap(), "device").await;
    let from = accept(&socket).await;
    registered(&mut events).await;
    let content = MessageClass::Response(ResponseType::Content);

    read(&socket, from, 1, "/3/0/0").await;
    let (answer, _) = receive(&socket).await;
    assert_eq!(answer.header.code, content);
    assert_eq!(answer.get_token(), [7]);
    assert_eq!(answer.payload, b"Example");
    let changed = client
        .with_objects(|(_, device, _)| device.manufacturer.replace("Other".into()))
        .await;
    assert_eq!(changed.unwrap().as_deref(), Some("Example"));
    read(&socket, from, 2, "/3/0/0").await;
    assert_eq!(receive(&socket).await.0.payload, b"Other");

    let (reads, mut asked) = mpsc::unbounded_channel();
    client
        .with_objects(|(_, _, slow)| {
            slow.reads = reads;
            slow.instances.push(0);
        })
        .await
        .unwrap();
    // The new instance.
    let (update, _) = receive(&socket).await;
    assert!(update.payload.ends_with(b"</9/0>"));
    reply(&socket, from, &update, ResponseType::Changed).await;
    read(&socket, from, 3, "/9/0/0").await;
    let (acknowledgement, _) = receive(&socket).await;
    assert_eq!(acknowledgement.header.code, MessageClass::Empty);
    let ticket = asked.recv().await.unwrap();
    client.answer(ticket, Ok(5.into())).await.unwrap();
    let (answer, _) = receive(&socket).await;
    assert_eq!(answer.header.code, content);
    assert_eq!(answer.payload, b"5");
}

#[tokio::test]
async fn the_server_is_notified_of_what_it_observes() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (client, mut events) = start(socket.local_addr().unwrap(), "device").await;
    let from = accept(&socket).await;
    registered(&mut events).await;
    let battery = Path::Resource(3, 0, 9);
    let set = async |level| {
        (client.with_objects(move |(_, device, _)| device.battery_level = Some(level)))
            .await
            .unwrap();
        client.values_changed(battery).await.unwrap();
    };

    set(80).await;
    let mut get = Packet::new();
    get.header.message_id = 1;
    get.header.code = MessageClass::Request(RequestType::Get);
    get.set_token(vec![7]);
    for segment in ["3", "0", "9"] {
        get.add_option(CoapOption::UriPath, segment.into());
    }
    observe::set_action(&mut get, observe::Action::Register);
    (socket.send_to(&get.to_bytes().unwrap(), from).await).unwrap();
    let (first, _) = receive(&socket).await;
    assert_eq!(first.payload, b"80");
    wait_for(&mut events, |event| *event == Said::Observed(battery)).await;

    set(79).await;
    let (second, _) = receive(&socket).await;
    assert_eq!(second.payload, b"79");
    assert_eq!(second.get_token(), [7]);
    assert!(observe::sequence(&second) > observe::sequence(&first));
    let mut acknowledgement = Packet::new();
    acknowledgement.header.code = MessageClass::Empty;
    (acknowledgement.header).set_type(MessageType::Acknowledgement);
    acknowledgement.header.message_id = second.header.message_id;
    let acknowledgement = acknowledgement.to_bytes().unwrap();
    socket.send_to(&acknowledgement, from).await.unwrap();
    wait_for(
        &mut events,
        |event| matches!(event, Said::Notified { path, .. } if *path == battery),
    )
    .await;
}

#[tokio::test]
async fn our_server_observes_our_client() {
    let (server, mut server_events, address) = serve("127.0.0.1:0").await;
    let (client, mut events) = start(address, "device").await;
    registered(&mut events).await;
    assert!(matches!(
        server_events.recv().await.unwrap(),
        Event::Registered { .. }
    ));
    let manufacturer = Path::Resource(3, 0, 0);
    let named = |name: &str| vec![Node::new(manufacturer, name.into())];
    for path in [manufacturer, Path::Instance(3, 0)] {
        let set = async |name: &str| {
            let name = Some(name.to_owned());
            (client.with_objects(move |(_, device, _)| device.manufacturer = name))
                .await
                .unwrap();
            client.values_changed(manufacturer).await.unwrap();
        };
        set("Example").await;
        let (first, mut notifications) = server.observe("device", path).await.unwrap();
        assert!(first.contains(&named("Example")[0]));
        wait_for(&mut events, |event| *event == Said::Observed(path)).await;

        // The second takes several blocks.
        for name in ["short", &"long".repeat(1000), "short again"] {
            set(name).await;
            match notifications.next().await {
                Some(Notification::Values(nodes)) => assert!(nodes.contains(&named(name)[0])),
                other => panic!("{other:?}"),
            }
        }
        drop(notifications);
        wait_for(&mut events, |event| *event == Said::ObservationEnded(path)).await;
    }
}

#[tokio::test]
async fn values_are_sent_and_the_answer_is_waited_for() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (client, mut events) = start(socket.local_addr().unwrap(), "device").await;
    let from = accept(&socket).await;
    registered(&mut events).await;
    let send = |level: i32| {
        let node = Node::new(Path::Resource(3, 0, 9), level.into());
        client.send_values(vec![node], DataFormat::SenmlJson)
    };

    let muted = ClientError::Values(SendValuesError::Muted);
    assert_eq!(send(80).await, Err(muted));
    (client.with_objects(|(server, ..)| {
        server.accounts.get_mut(&0).unwrap().mute_send = Some(false);
    }))
    .await
    .unwrap();

    for (code, expected) in [
        (ResponseType::Changed, None),
        (ResponseType::BadRequest, Some(StatusCode::BAD_REQUEST)),
    ] {
        let answer = async {
            let (request, _) = receive(&socket).await;
            assert_eq!(request.payload, br#"[{"bn":"/","n":"3/0/9","v":79}]"#);
            let busy = ClientError::Values(SendValuesError::InProgress);
            assert_eq!(send(78).await, Err(busy));
            reply(&socket, from, &request, code).await;
        };
        let (sent, ()) = tokio::join!(send(79), answer);
        let refused = match sent {
            Ok(()) => None,
            Err(ClientError::Send(Failure::Refused { code, .. })) => Some(code),
            Err(other) => panic!("{other:?}"),
        };
        assert_eq!(refused, expected);
    }
}

#[tokio::test]
async fn our_client_sends_our_server_values() {
    let (server, mut server_events, address) = serve("127.0.0.1:0").await;
    let (client, mut events) = start(address, "device").await;
    registered(&mut events).await;
    let Event::Registered { id: device, .. } = server_events.recv().await.unwrap() else {
        panic!("it is not registered");
    };
    let battery = Path::Resource(3, 0, 9);
    let muted = client
        .send_values(vec![Node::new(battery, 80.into())], DataFormat::SenmlCbor)
        .await;
    assert_eq!(muted, Err(ClientError::Values(SendValuesError::Muted)));
    let mute_send = Path::Resource(1, 0, 23);
    let on = Node::new(mute_send, false.into());
    server.write("device", mute_send, [on]).await.unwrap();

    for format in [DataFormat::SenmlJson, DataFormat::SenmlCbor] {
        // The second is a history that takes several blocks.
        for minutes in [1, 200] {
            let measured = (0..minutes).rev().map(|minute| {
                let node = Node::new(battery, (minute % 100).into());
                node.with_age(Duration::from_secs(60 * (minute as u64 + 1)))
            });
            let name = Node::new(Path::Resource(3, 0, 0), "Example".into());
            let values: Vec<_> = measured.chain([name]).collect();
            assert_eq!(client.send_values(values.clone(), format).await, Ok(()));
            match server_events.recv().await.unwrap() {
                Event::Sent { id, nodes, .. } => assert_eq!((id, nodes), (device, values)),
                other => panic!("{other:?}"),
            }
        }
    }
}

#[tokio::test]
async fn our_server_observes_several_objects_of_our_client_at_once() {
    let (server, _server_events, address) = serve("127.0.0.1:0").await;
    let (client, mut events) = start(address, "device").await;
    registered(&mut events).await;
    let manufacturer = Path::Resource(3, 0, 0);
    let lifetime = Path::Resource(1, 0, 1);
    let both = |name: &str| {
        [
            Node::new(lifetime, 300.into()),
            Node::new(manufacturer, name.into()),
        ]
    };
    let what = Observe::composite([manufacturer, lifetime]);
    let (first, mut notifications) = server.observe("device", what).await.unwrap();
    assert_eq!(first, both("Example"));
    // The second takes several blocks. A composite read waits for them, and they for it.
    for name in ["short", &"long".repeat(1000), "short again"] {
        let new = Some(name.to_owned());
        (client.with_objects(move |(_, device, _)| device.manufacturer = new))
            .await
            .unwrap();
        client.values_changed(manufacturer).await.unwrap();
        match notifications.next().await {
            Some(Notification::Values(nodes)) => assert_eq!(nodes, both(name)),
            other => panic!("{other:?}"),
        }
        let read = server.read_composite("device", [manufacturer, lifetime]);
        assert_eq!(read.await.unwrap(), both(name));
    }
    drop(notifications);
    wait_for(&mut events, |event| {
        matches!(event, Said::CompositeObservationEnded { .. })
    })
    .await;
}

#[tokio::test]
async fn our_server_reads_and_writes_several_objects_of_our_client_at_once() {
    let (server, _server_events, address) = serve("127.0.0.1:0").await;
    let (_client, mut events) = start(address, "device").await;
    registered(&mut events).await;
    let manufacturer = Path::Resource(3, 0, 0);
    let utc_offset = Path::Resource(3, 0, 14);
    let min_period = Path::Resource(1, 0, 2);
    let written = |offset: &str, period: i32| {
        [
            Node::new(utc_offset, offset.into()),
            Node::new(min_period, period.into()),
        ]
    };
    let read = async || {
        let paths = [utc_offset, min_period, manufacturer];
        server.read_composite("device", paths).await.unwrap()
    };
    // What has no value yet is left out.
    let name = Node::new(manufacturer, "Example".into());
    assert_eq!(read().await, vec![name.clone()]);

    let values = written("+01:00", 10);
    let answer = server.write_composite("device", values.clone()).await;
    assert_eq!(answer, Ok(()));
    let nodes = read().await;
    assert_eq!(nodes.len(), 3);
    for node in values.iter().chain([&name]) {
        assert!(nodes.contains(node), "{nodes:?}");
    }

    // The device does not let its manufacturer be written, and then writes nothing.
    let refused = written("+02:00", 20).into_iter().chain([name]);
    let refused: Vec<_> = refused.collect();
    match server.write_composite("device", refused).await {
        Err(ServerError::Request(RequestError::Refused { code, .. })) => {
            assert_eq!(code, StatusCode::METHOD_NOT_ALLOWED);
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(read().await, nodes);
}

#[tokio::test]
async fn a_device_in_queue_mode_sleeps_and_the_server_waits_for_it() {
    // Both take it to be awake for the same time.
    const AWAKE: Duration = Duration::from_millis(300);
    let transport = UdpServer::bind("127.0.0.1:0").await.unwrap();
    let address = transport.local_addr().unwrap();
    let mut config = Config::default();
    config.awake_time = AWAKE;
    let (server, driver) = Server::with_access(transport, config, AnyNameFromAnywhere);
    let mut server_events = server.events().unwrap();
    tokio::spawn(driver.run());

    let mut parameters = Register::new("device", 300);
    parameters.queue_mode = true;
    let mut config = default_client_config();
    config.awake_time = AWAKE;
    let connector = UdpConnector::new(&address.to_string()).unwrap();
    let client = Client::with_config(connector, parameters, objects(), config);
    let (client, mut events) = run(client.unwrap()).await;
    registered(&mut events).await;

    let until = client.may_sleep().await.unwrap().expect("it has to wake");
    assert!(until > tokio::time::Instant::now() + Duration::from_secs(100));
    loop {
        if let Event::FellAsleep(_) = server_events.recv().await.unwrap() {
            break;
        }
    }
    let manufacturer = Path::Resource(3, 0, 0);
    let (read, ()) = tokio::join!(server.read("device", manufacturer), async {
        // The server says nothing of it until the device is awake.
        client.update().await.unwrap();
        wait_for(&mut events, |event| *event == Said::Updated).await;
    });
    assert_eq!(read.unwrap().len(), 1);
    assert!(client.may_sleep().await.unwrap().is_some());

    // One that is not registered may sleep for as long as it likes.
    client.deregister().await.unwrap();
    assert_eq!(client.may_sleep().await, Ok(None));
}

/// Takes a while to connect, as a handshake does, or fails to.
struct Slowly {
    socket: UdpConnector,
    takes: Duration,
    works: Arc<AtomicBool>,
}

impl Connector for Slowly {
    type Connection = <UdpConnector as Connector>::Connection;

    async fn connect(&self, version: ProtocolVersion) -> io::Result<Self::Connection> {
        tokio::time::sleep(self.takes).await;
        if !self.works.load(Ordering::Relaxed) {
            return Err(io::ErrorKind::NetworkUnreachable.into());
        }
        self.socket.connect(version).await
    }
}

#[tokio::test]
async fn a_device_does_not_sleep_while_it_connects_but_does_without_a_network() {
    let (_server, _server_events, address) = serve("127.0.0.1:0").await;
    let works = Arc::new(AtomicBool::new(true));
    let connector = Slowly {
        socket: UdpConnector::new(&address.to_string()).unwrap(),
        takes: Duration::from_millis(300),
        works: Arc::clone(&works),
    };
    let mut config = default_client_config();
    config.awake_time = Duration::from_millis(50);
    config.transfers.exchange.ack_timeout = Duration::from_millis(200);
    config.transfers.exchange.max_retransmit = 2;
    let mut parameters = Register::new("device", 300);
    parameters.queue_mode = true;
    let (client, driver) = Client::with_config(connector, parameters, objects(), config).unwrap();
    let mut events = client.events().unwrap();
    tokio::spawn(driver.run());
    client.register().await.unwrap();
    registered(&mut events).await;
    client.may_sleep().await.unwrap();

    // It woke with another address.
    client.reconnect().await.unwrap();
    client.may_sleep().await.unwrap();
    let said = std::iter::from_fn(|| events.try_recv().ok());
    let is_registered = |event| matches!(event, ClientEvent::Client(Said::Registered));
    assert_eq!(said.map(is_registered).filter(|is| *is).count(), 1);

    works.store(false, Ordering::Relaxed);
    client.reconnect().await.unwrap();
    let until = client.may_sleep().await.unwrap().expect("it tries again");
    assert!(until > tokio::time::Instant::now());
    let mut said = std::iter::from_fn(|| events.try_recv().ok());
    assert!(said.any(|event| {
        matches!(event, ClientEvent::Client(Said::RegisterFailed { retry_at, .. })
            if retry_at.map(|at| client.instant(at)) == Some(until))
    }));
}

#[tokio::test]
async fn what_the_server_does_is_an_event() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (_client, mut events) = start(socket.local_addr().unwrap(), "device").await;
    let from = accept(&socket).await;
    registered(&mut events).await;
    let mut reboot = Packet::new();
    reboot.header.set_type(MessageType::Confirmable);
    reboot.header.code = MessageClass::Request(RequestType::Post);
    for segment in ["3", "0", "4"] {
        reboot.add_option(CoapOption::UriPath, segment.into());
    }
    let bytes = reboot.to_bytes().unwrap();
    socket.send_to(&bytes, from).await.unwrap();
    let executed = Said::Executed(Path::Resource(3, 0, 4));
    wait_for(&mut events, |event| *event == executed).await;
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
