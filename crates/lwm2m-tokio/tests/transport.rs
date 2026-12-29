//! The drivers over transports that fail, with time that passes only when nothing else happens.

use std::{collections::VecDeque, io, pin::pin, sync::Mutex, time::Duration};

use lwm2m_client::{
    Event as Said, Failure,
    endpoint::Config as EndpointConfig,
    objects::{Credentials, Device, Security, SecurityAccount, Server as ServerObject},
};
use lwm2m_core::{
    bootstrap::BootstrapRequest,
    coap::{
        CoapOption, ContentFormat, MessageClass, MessageType, Packet, RequestType, ResponseType,
    },
    data::{DataFormat, Node},
    path::Path,
    registration::{ProtocolVersion, Register},
};
use lwm2m_server::{AnyNameFromAnywhere, Config, Event};
use lwm2m_tokio::{
    AccessNotChosen, Bootstrap, Client, ClientError, ClientEvent, Connection, Connector, Endpoint,
    EndpointEvent, Server, ServerTransport, default_bootstrap_config,
};
use tokio::{
    sync::{broadcast, mpsc},
    time::{Instant, timeout},
};

/// A connection the test has the other end of.
struct Pipe {
    sent: mpsc::UnboundedSender<Vec<u8>>,
    received: mpsc::UnboundedReceiver<Vec<u8>>,
    /// Nothing can be sent before.
    works_from: Instant,
    /// It takes until then to connect.
    opens_at: Instant,
    /// What it fails with once the other end is gone.
    fails_with: io::ErrorKind,
    is_session: bool,
}

struct ServerEnd {
    sent: mpsc::UnboundedReceiver<Vec<u8>>,
    received: mpsc::UnboundedSender<Vec<u8>>,
}

fn pipe() -> (Pipe, ServerEnd) {
    let (sent, from_client) = mpsc::unbounded_channel();
    let (to_client, received) = mpsc::unbounded_channel();
    let end = ServerEnd {
        sent: from_client,
        received: to_client,
    };
    let pipe = Pipe {
        sent,
        received,
        works_from: Instant::now(),
        opens_at: Instant::now(),
        fails_with: io::ErrorKind::ConnectionAborted,
        is_session: false,
    };
    (pipe, end)
}

impl Connection for Pipe {
    async fn receive(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let datagram = self.received.recv().await;
        let datagram = datagram.ok_or(self.fails_with)?;
        buffer[..datagram.len()].copy_from_slice(&datagram);
        Ok(datagram.len())
    }

    async fn send(&mut self, datagram: &[u8]) -> io::Result<()> {
        if Instant::now() < self.works_from {
            return Err(io::ErrorKind::NetworkUnreachable.into());
        }
        let sent = self.sent.send(datagram.to_vec());
        sent.map_err(|_| self.fails_with.into())
    }

    fn is_session(&self) -> bool {
        self.is_session
    }
}

impl ServerEnd {
    /// Accepts the next Register.
    async fn accept(&mut self) {
        let request = self.sent.recv().await.unwrap();
        let request = Packet::from_bytes(&request).unwrap();
        assert_eq!(
            request.header.code,
            MessageClass::Request(RequestType::Post)
        );
        let mut created = Packet::new();
        created.header.set_type(MessageType::Acknowledgement);
        created.header.code = MessageClass::Response(ResponseType::Created);
        created.header.message_id = request.header.message_id;
        created.set_token(request.get_token().to_vec());
        created.add_option(CoapOption::LocationPath, b"rd".to_vec());
        self.received.send(created.to_bytes().unwrap()).unwrap();
    }

    /// Executes Disable of the only server.
    fn disable(&self) {
        let mut disable = Packet::new();
        disable.header.set_type(MessageType::Confirmable);
        disable.header.code = MessageClass::Request(RequestType::Post);
        for segment in ["1", "0", "4"] {
            disable.add_option(CoapOption::UriPath, segment.into());
        }
        self.received.send(disable.to_bytes().unwrap()).unwrap();
    }
}

/// Makes these connections, and fails when there is none left.
struct Script(Mutex<VecDeque<Option<Pipe>>>);

impl Connector for Script {
    type Connection = Pipe;

    async fn connect(&self, _: ProtocolVersion) -> io::Result<Pipe> {
        let next = self.0.lock().unwrap().pop_front().flatten();
        let next = next.ok_or(io::ErrorKind::HostUnreachable)?;
        tokio::time::sleep_until(next.opens_at).await;
        Ok(next)
    }
}

type Objects = (ServerObject, Device);

fn objects() -> Objects {
    (ServerObject::new(1, 300), Device::default())
}

async fn start(
    connections: impl IntoIterator<Item = Option<Pipe>>,
) -> (Client<Objects>, broadcast::Receiver<ClientEvent>) {
    let script = Script(Mutex::new(connections.into_iter().collect()));
    let (client, driver) = Client::new(script, Register::new("device", 300), objects()).unwrap();
    let events = client.events().unwrap();
    tokio::spawn(driver.run());
    client.register().await.unwrap();
    (client, events)
}

async fn wait_for(
    events: &mut broadcast::Receiver<ClientEvent>,
    wanted: impl Fn(&ClientEvent) -> bool,
) {
    while !wanted(&events.recv().await.unwrap()) {}
}

fn is_registered(event: &ClientEvent) -> bool {
    matches!(event, ClientEvent::Client(Said::Registered))
}

#[tokio::test(start_paused = true)]
async fn a_client_that_cannot_connect_tries_for_ever_with_pauses() {
    const FAILURES: u32 = 100;
    let (pipe, mut server) = pipe();
    let start_time = Instant::now();
    let connections = (0..FAILURES).map(|_| None).chain([Some(pipe)]);
    let (_client, mut events) = start(connections).await;
    for _ in 0..FAILURES {
        wait_for(&mut events, |event| {
            matches!(event, ClientEvent::Disconnected(_))
        })
        .await;
    }
    // 5 for each Register, with the waits between them of the retry timer.
    assert!(start_time.elapsed() > Duration::from_secs(60 * 60));
    server.accept().await;
    wait_for(&mut events, is_registered).await;
}

#[tokio::test(start_paused = true)]
async fn a_client_whose_connection_ends_registers_again_at_once() {
    let ((first, mut server), (second, mut next_server)) = (pipe(), pipe());
    let (_client, mut events) = start([Some(first), Some(second)]).await;
    server.accept().await;
    wait_for(&mut events, is_registered).await;

    let lost_at = Instant::now();
    drop(server);
    next_server.accept().await;
    wait_for(&mut events, is_registered).await;
    assert!(lost_at.elapsed() < Duration::from_secs(1));
}

#[tokio::test(start_paused = true)]
async fn a_register_goes_on_when_it_could_not_connect_at_first() {
    let (pipe, mut server) = pipe();
    let start_time = Instant::now();
    let (_client, mut events) = start([None, Some(pipe)]).await;
    server.accept().await;
    let event = events.recv().await.unwrap();
    assert!(matches!(event, ClientEvent::Disconnected(_)), "{event:?}");
    // It did not fail: a retransmission made the next connection.
    let event = events.recv().await.unwrap();
    assert!(is_registered(&event), "{event:?}");
    assert!(start_time.elapsed() <= Duration::from_secs(3));
}

#[tokio::test(start_paused = true)]
async fn a_register_that_never_left_does_not_hold_up_the_next() {
    let ((mut first, _first_server), (second, mut server)) = (pipe(), pipe());
    let start_time = Instant::now();
    first.works_from = start_time + Duration::from_secs(1000);
    let (_client, mut events) = start([Some(first), Some(second)]).await;
    server.accept().await;
    wait_for(&mut events, is_registered).await;
    // It gave up on the first after 93 seconds at most, and then waited for the retry timer.
    assert!(start_time.elapsed() < Duration::from_secs(93 + 61));
}

/// Has a device bootstrap over these connections.
fn bootstrap(connections: impl IntoIterator<Item = Option<Pipe>>) {
    let script = Script(Mutex::new(connections.into_iter().collect()));
    let bootstrap = Bootstrap::new(script, BootstrapRequest::new("device")).unwrap();
    tokio::spawn(async move {
        let account = SecurityAccount::bootstrap("coap://192.0.2.1", Credentials::None);
        let mut objects = (
            Security::new(account),
            ServerObject::default(),
            Device::default(),
        );
        bootstrap.run(&mut objects).await.map(drop)
    });
}

#[tokio::test(start_paused = true)]
async fn a_device_that_moves_does_not_wait_for_a_request_from_its_last_address() {
    for is_bootstrap in [false, true] {
        // At first it cannot connect from the new address, until that attempt has failed.
        for failures in [0, 5] {
            let ((mut first, mut server), (second, mut next_server)) = (pipe(), pipe());
            first.fails_with = io::ErrorKind::AddrNotAvailable;
            let connections = [Some(first)].into_iter();
            let connections = connections.chain((0..failures).map(|_| None));
            let connections = connections.chain([Some(second)]);
            let client = match is_bootstrap {
                false => Some(start(connections).await),
                true => {
                    bootstrap(connections);
                    None
                }
            };
            server.sent.recv().await.unwrap();
            let moved_at = Instant::now();
            drop(server);
            next_server.sent.recv().await.unwrap();
            let took = moved_at.elapsed().as_secs();
            let expected = if failures == 0 { 0..1 } else { 62..93 + 61 };
            assert!(
                expected.contains(&took),
                "{is_bootstrap} {failures}: {took}"
            );
            drop(client);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_bootstrap_that_fails_after_a_move_and_before_there_is_a_connection_does_not_wait() {
    let ((mut first, mut server), (mut second, _second_server)) = (pipe(), pipe());
    let (third, mut next_server) = pipe();
    first.fails_with = io::ErrorKind::AddrNotAvailable;
    second.opens_at = Instant::now() + Duration::from_secs(1000);
    bootstrap([Some(first), Some(second), Some(third)]);
    // All transmissions of the Bootstrap-Request.
    for _ in 0..5 {
        server.sent.recv().await.unwrap();
    }
    let moved_at = Instant::now();
    drop(server);
    next_server.sent.recv().await.unwrap();
    assert!(moved_at.elapsed() < Duration::from_secs(93 + 61));
}

#[tokio::test(start_paused = true)]
async fn a_client_that_is_told_to_reconnect_sends_its_register_again_at_once() {
    let ((first, mut server), (second, mut next_server)) = (pipe(), pipe());
    let (client, _events) = start([Some(first), Some(second)]).await;
    server.sent.recv().await.unwrap();
    let told_at = Instant::now();
    client.reconnect().await.unwrap();
    next_server.accept().await;
    assert!(told_at.elapsed() < Duration::from_secs(1));
}

#[tokio::test(start_paused = true)]
async fn a_bootstrap_request_waits_only_for_one_that_can_still_be_acknowledged() {
    let took = async |never_leaves: bool, is_session: bool| {
        let ((mut first, _first_server), (second, mut server)) = (pipe(), pipe());
        let start_time = Instant::now();
        if never_leaves {
            first.works_from = start_time + Duration::from_secs(1000);
        }
        first.is_session = is_session;
        bootstrap([Some(first), Some(second)]);
        server.sent.recv().await.unwrap();
        start_time.elapsed().as_secs()
    };
    assert!(took(true, false).await < 93 + 61);
    assert!(took(false, true).await < 93 + 61);
    assert!(took(false, false).await >= 247);
}

#[tokio::test(start_paused = true)]
async fn a_client_does_not_wait_in_a_session_for_a_request_of_the_last() {
    let took = async |is_session: bool| {
        let ((mut first, mut server), (mut second, mut next_server)) = (pipe(), pipe());
        first.is_session = is_session;
        second.is_session = is_session;
        let (client, mut events) = start([Some(first), Some(second)]).await;
        let set = |(server, _): &mut Objects| {
            server.accounts.get_mut(&0).unwrap().disable_timeout = Some(1);
        };
        client.with_objects(set).await.unwrap();
        server.accept().await;
        wait_for(&mut events, is_registered).await;
        let disabled_at = Instant::now();
        // It gets no answer to the De-register.
        server.disable();
        next_server.accept().await;
        disabled_at.elapsed().as_secs()
    };
    assert!(took(true).await < 96);
    assert!(took(false).await >= 247);
}

#[tokio::test(start_paused = true)]
async fn a_registered_client_that_cannot_reconnect_registers_again() {
    let ((first, mut server), (second, mut next_server)) = (pipe(), pipe());
    let (client, mut events) = start([Some(first), None, Some(second)]).await;
    server.accept().await;
    wait_for(&mut events, is_registered).await;

    client.reconnect().await.unwrap();
    let event = events.recv().await.unwrap();
    assert!(matches!(event, ClientEvent::Disconnected(_)), "{event:?}");
    let event = events.recv().await.unwrap();
    let ClientEvent::Client(Said::RegistrationLost(failure)) = event else {
        panic!("{event:?}");
    };
    assert_eq!(failure, Failure::Disconnected);
    next_server.accept().await;
    let event = events.recv().await.unwrap();
    assert!(is_registered(&event), "{event:?}");
}

impl ServerEnd {
    /// Answers with 2.04.
    fn change(&self, request: &Packet) {
        let mut changed = Packet::new();
        changed.header.set_type(MessageType::Acknowledgement);
        changed.header.code = MessageClass::Response(ResponseType::Changed);
        changed.header.message_id = request.header.message_id;
        changed.set_token(request.get_token().to_vec());
        self.received.send(changed.to_bytes().unwrap()).unwrap();
    }

    /// Takes what is sent, and answers nothing until then. Answers the next request with 2.04, and
    /// gives its path.
    async fn answer_from(&mut self, from: Instant) -> Vec<u8> {
        loop {
            let request = Packet::from_bytes(&self.sent.recv().await.unwrap()).unwrap();
            if Instant::now() < from {
                continue;
            }
            self.change(&request);
            let path = request.get_first_option(CoapOption::UriPath).unwrap();
            return path.clone();
        }
    }
}

#[tokio::test(start_paused = true)]
async fn an_update_that_is_due_waits_for_a_send_that_was_lost() {
    let nodes = || vec![Node::new(Path::Resource(1, 0, 1), 300.into())];
    let registered = Instant::now();
    // The Update is due 93 seconds before the lifetime ends.
    let (sends_at, back) = (Duration::from_secs(205), Duration::from_secs(214));

    let (first, mut server) = pipe();
    let (client, mut events) = start([Some(first)]).await;
    server.accept().await;
    wait_for(&mut events, is_registered).await;
    let unmute = |objects: &mut Objects| {
        objects.0.accounts.get_mut(&0).unwrap().mute_send = Some(false);
    };
    client.with_objects(unmute).await.unwrap();
    tokio::time::sleep_until(registered + sends_at).await;
    let (sent, answered) = tokio::join!(
        client.send_values(nodes(), DataFormat::SenmlCbor),
        server.answer_from(registered + back)
    );
    assert_eq!(sent, Ok(()));
    assert_eq!(answered, b"dp");
}

/// The server serves all but Sends, and the application sends again whenever it can.
#[tokio::test(start_paused = true)]
async fn a_server_that_never_answers_a_send_costs_one_update_and_no_connection() {
    let (first, mut server) = pipe();
    // There is no other connection to be had.
    let (client, mut events) = start([Some(first)]).await;
    server.accept().await;
    wait_for(&mut events, is_registered).await;
    let unmute = |objects: &mut Objects| {
        objects.0.accounts.get_mut(&0).unwrap().mute_send = Some(false);
    };
    client.with_objects(unmute).await.unwrap();
    let served = tokio::spawn(async move {
        let mut updates = 0;
        while let Some(datagram) = server.sent.recv().await {
            let request = Packet::from_bytes(&datagram).unwrap();
            let path = request.get_first_option(CoapOption::UriPath).unwrap();
            if path == b"rd" {
                let post = MessageClass::Request(RequestType::Post);
                updates += u32::from(request.header.code == post);
                server.change(&request);
            }
        }
        updates
    });
    // The lifetime of 300 seconds asks for an Update after 207.
    let mut failures = Vec::new();
    let started = Instant::now();
    while started.elapsed() < Duration::from_secs(100) {
        let nodes = vec![Node::new(Path::Resource(1, 0, 1), 300.into())];
        let sent = client.send_values(nodes, DataFormat::SenmlCbor).await;
        failures.push(sent);
    }
    let timed_out = Err(ClientError::Send(Failure::TimedOut));
    assert_eq!(failures, [timed_out.clone(), timed_out]);
    drop((client, events));
    assert_eq!(served.await.unwrap(), 1);
}

type ManyObjects = (Security, ServerObject, Device);

/// One with one server, which makes these connections to it.
fn endpoint<const N: usize>(connections: [Pipe; N]) -> Endpoint<ManyObjects> {
    let mut objects = (
        Security::default(),
        ServerObject::new(1, 300),
        Device::default(),
    );
    let account = SecurityAccount::server(1, "coap://192.0.2.1", Credentials::None);
    objects.0.accounts.insert(0, account);
    objects.1.accounts.get_mut(&0).unwrap().mute_send = Some(false);
    let pipes = Mutex::new(VecDeque::from(connections));
    let connect = move |_: &ManyObjects, _| {
        let next = VecDeque::from([pipes.lock().unwrap().pop_front()]);
        io::Result::Ok(Script(Mutex::new(next)))
    };
    let parameters = Register::new("device", 300);
    let config = lwm2m_client::endpoint::Config::default();
    let (endpoint, driver) = Endpoint::new(connect, parameters, objects, config).unwrap();
    tokio::spawn(driver.run());
    endpoint
}

#[tokio::test(start_paused = true)]
async fn a_register_of_an_endpoint_that_never_left_does_not_hold_up_the_next() {
    let ((mut first, _first_server), (second, mut server)) = (pipe(), pipe());
    let start_time = Instant::now();
    first.works_from = start_time + Duration::from_secs(1000);
    let endpoint = endpoint([first, second]);
    endpoint.start().await.unwrap();
    server.accept().await;
    assert!(start_time.elapsed() < Duration::from_secs(93 + 61));
}

#[tokio::test(start_paused = true)]
async fn what_an_endpoint_could_not_send_while_it_connected_does_not_hold_up_the_next() {
    let ((mut first, mut server), (mut second, _second_server)) = (pipe(), pipe());
    let (third, mut next_server) = pipe();
    first.fails_with = io::ErrorKind::AddrNotAvailable;
    second.opens_at = Instant::now() + Duration::from_secs(1000);
    let endpoint = endpoint([first, second, third]);
    let mut events = endpoint.events().unwrap();
    endpoint.start().await.unwrap();
    server.accept().await;
    while !endpoint.is_registered(1).await.unwrap() {
        tokio::task::yield_now().await;
    }
    drop(server);
    while !matches!(
        events.recv().await.unwrap(),
        EndpointEvent::Disconnected { .. }
    ) {}
    endpoint.deregister().await.unwrap_err();
    let failed_at = Instant::now();
    endpoint.start().await.unwrap();
    next_server.accept().await;
    assert!(failed_at.elapsed() < Duration::from_secs(1));
}

#[tokio::test(start_paused = true)]
async fn an_endpoint_that_moves_does_not_wait_for_a_request_from_before_its_start() {
    let ((mut first, mut server), (second, mut next_server)) = (pipe(), pipe());
    // As a UDP socket does when the device has another address.
    first.fails_with = io::ErrorKind::AddrNotAvailable;
    let endpoint = endpoint([first, second]);
    endpoint.start().await.unwrap();
    server.accept().await;
    while !endpoint.is_registered(1).await.unwrap() {
        tokio::task::yield_now().await;
    }
    endpoint.update().await.unwrap();
    server.sent.recv().await.unwrap();
    endpoint.start().await.unwrap();
    let moved_at = Instant::now();
    drop(server);
    next_server.accept().await;
    assert!(moved_at.elapsed() < Duration::from_secs(1));
}

#[tokio::test(start_paused = true)]
async fn an_update_of_an_endpoint_waits_for_a_send_that_was_lost() {
    let (first, mut server) = pipe();
    let endpoint = endpoint([first]);
    let registered = Instant::now();
    endpoint.start().await.unwrap();
    server.accept().await;
    tokio::time::sleep_until(registered + Duration::from_secs(205)).await;
    let nodes = vec![Node::new(Path::Resource(1, 0, 1), 300.into())];
    let (sent, answered) = tokio::join!(
        endpoint.send_values(1, nodes, DataFormat::SenmlCbor),
        server.answer_from(registered + Duration::from_secs(214))
    );
    assert_eq!(sent, Ok(()));
    assert_eq!(answered, b"dp");
}

/// Accepts each Register, and then ends the connection.
struct Fickle;

impl Connector for Fickle {
    type Connection = Pipe;

    async fn connect(&self, _: ProtocolVersion) -> io::Result<Pipe> {
        let (pipe, mut server) = pipe();
        tokio::spawn(async move { server.accept().await });
        Ok(pipe)
    }
}

#[tokio::test(start_paused = true)]
async fn a_server_that_ends_each_connection_once_registered_is_tried_less_and_less_often() {
    let (client, driver) = Client::new(Fickle, Register::new("device", 300), objects()).unwrap();
    let mut events = client.events().unwrap();
    tokio::spawn(driver.run());
    client.register().await.unwrap();
    let mut registered = 0;
    let hour = Duration::from_secs(60 * 60);
    let _ = timeout(hour, async {
        loop {
            wait_for(&mut events, is_registered).await;
            registered += 1;
        }
    })
    .await;
    // Twice at 0, then at 1, 3, 7, 15, 30, 31, 33, 37 and 45 minutes, and again from 60.
    assert!((11..=12).contains(&registered), "{registered} times");
}

/// Notes for which version of LwM2M it is to connect, and never does.
struct Versions(mpsc::UnboundedSender<ProtocolVersion>);

impl Connector for Versions {
    type Connection = Pipe;

    async fn connect(&self, version: ProtocolVersion) -> io::Result<Pipe> {
        let _ = self.0.send(version);
        Err(io::ErrorKind::HostUnreachable.into())
    }
}

#[tokio::test(start_paused = true)]
async fn a_connector_is_told_which_version_of_lwm2m_the_client_has() {
    for version in [ProtocolVersion::V1_0, ProtocolVersion::V1_1] {
        let mut parameters = Register::new("device", 300);
        parameters.version = version;
        let (note, mut noted) = mpsc::unbounded_channel();
        let (client, driver) = Client::new(Versions(note), parameters.clone(), objects()).unwrap();
        tokio::spawn(driver.run());
        client.register().await.unwrap();
        // Also when it tries again.
        for _ in 0..3 {
            assert_eq!(noted.recv().await, Some(version));
        }

        let account = SecurityAccount::bootstrap("coap://192.0.2.1", Credentials::None);
        let mut objects = (Security::new(account),);
        let mut config = default_bootstrap_config();
        config.version = version;
        let (note, mut noted) = mpsc::unbounded_channel();
        let request = BootstrapRequest::new("device");
        let bootstrap = Bootstrap::with_config(Versions(note), request, config).unwrap();
        let mut run = pin!(bootstrap.run(&mut objects));
        for _ in 0..3 {
            tokio::select! {
                _ = &mut run => panic!("it goes on without a connection"),
                told = noted.recv() => assert_eq!(told, Some(version)),
            }
        }

        let account = SecurityAccount::server(1, "coap://192.0.2.1", Credentials::None);
        let (note, mut noted) = mpsc::unbounded_channel();
        let (endpoint, driver) = Endpoint::new(
            move |_: &_, _| Ok::<_, io::Error>(Versions(note.clone())),
            parameters,
            (
                Security::new(account),
                ServerObject::new(1, 300),
                Device::default(),
            ),
            EndpointConfig::default(),
        )
        .unwrap();
        tokio::spawn(driver.run());
        endpoint.start().await.unwrap();
        for _ in 0..3 {
            assert_eq!(noted.recv().await, Some(version));
        }
    }
}

/// Makes connections that end once something was sent.
struct Refusing;

struct Refused {
    sent: bool,
}

impl Connector for Refusing {
    type Connection = Refused;

    async fn connect(&self, _: ProtocolVersion) -> io::Result<Refused> {
        Ok(Refused { sent: false })
    }
}

impl Connection for Refused {
    async fn receive(&mut self, _: &mut [u8]) -> io::Result<usize> {
        if self.sent {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        std::future::pending().await
    }

    async fn send(&mut self, _: &[u8]) -> io::Result<()> {
        self.sent = true;
        Ok(())
    }
}

#[tokio::test(start_paused = true)]
async fn a_server_that_ends_each_connection_is_tried_less_and_less_often() {
    let parameters = Register::new("device", 300);
    let (client, driver) = Client::new(Refusing, parameters, objects()).unwrap();
    let mut events = client.events().unwrap();
    tokio::spawn(driver.run());
    client.register().await.unwrap();

    let (mut connections, mut failures) = (0, 0);
    let hour = tokio::time::sleep(Duration::from_secs(60 * 60));
    tokio::pin!(hour);
    loop {
        tokio::select! {
            () = &mut hour => break,
            event = events.recv() => match event.unwrap() {
                ClientEvent::Disconnected(_) => connections += 1,
                ClientEvent::Client(Said::RegisterFailed { failure, .. }) => {
                    assert_eq!(failure, Failure::Disconnected);
                    failures += 1;
                }
                event => panic!("{event:?}"),
            },
        }
    }
    // At 0, 1, 3, 7, 15, 30, 31, 33, 37 and 45 minutes, and again from 60.
    assert!((10..=11).contains(&failures), "{failures} failures");
    assert_eq!(connections, failures);

    client.register().await.unwrap();
    let ended = timeout(Duration::from_secs(93), client.deregister()).await;
    assert!(ended.is_ok());
}

#[tokio::test(start_paused = true)]
async fn a_server_that_disables_itself_is_left_without_a_connection() {
    let ((first, mut server), (second, mut next_server)) = (pipe(), pipe());
    let (client, mut events) = start([Some(first), Some(second)]).await;
    client
        .with_objects(|(server, _)| {
            server.accounts.get_mut(&0).unwrap().disable_timeout = Some(600);
        })
        .await
        .unwrap();
    server.accept().await;
    wait_for(&mut events, is_registered).await;

    server.disable();
    let executed = Packet::from_bytes(&server.sent.recv().await.unwrap()).unwrap();
    let changed = MessageClass::Response(ResponseType::Changed);
    assert_eq!(executed.header.code, changed);

    // The answer to the De-register is a message of its own, which is still acknowledged.
    let deregister = Packet::from_bytes(&server.sent.recv().await.unwrap()).unwrap();
    let mut deleted = Packet::new();
    deleted.header.set_type(MessageType::Confirmable);
    deleted.header.code = MessageClass::Response(ResponseType::Deleted);
    deleted.header.message_id = 77;
    deleted.set_token(deregister.get_token().to_vec());
    server.received.send(deleted.to_bytes().unwrap()).unwrap();
    let acknowledgement = Packet::from_bytes(&server.sent.recv().await.unwrap()).unwrap();
    assert_eq!(acknowledgement.header.message_id, 77);
    assert_eq!(server.sent.recv().await, None);
    wait_for(&mut events, |event| {
        matches!(event, ClientEvent::Client(Said::Disabled { .. }))
    })
    .await;

    let disabled_at = Instant::now();
    next_server.accept().await;
    wait_for(&mut events, is_registered).await;
    assert!(disabled_at.elapsed() >= Duration::from_secs(599));
}

#[tokio::test(start_paused = true)]
async fn deregistering_ends_when_the_connection_does() {
    let (first, mut server) = pipe();
    let (client, mut events) = start([Some(first)]).await;
    server.accept().await;
    wait_for(&mut events, is_registered).await;
    let ending = async {
        server.sent.recv().await.unwrap();
        drop(server);
    };
    let (result, ()) = tokio::join!(client.deregister(), ending);
    let failed = ClientError::Deregister(Failure::Disconnected);
    assert_eq!(result, Err(failed));
}

#[tokio::test(start_paused = true)]
async fn a_client_that_gets_no_answer_makes_a_new_connection() {
    let ((silent, _first), (second, mut server)) = (pipe(), pipe());
    let (client, mut events) = start([Some(silent), Some(second)]).await;
    let failed_at = Instant::now() + Duration::from_secs(93);
    wait_for(&mut events, |event| match event {
        ClientEvent::Client(Said::RegisterFailed {
            failure, retry_at, ..
        }) => {
            assert_eq!(*failure, Failure::TimedOut);
            assert!(client.instant(retry_at.unwrap()) <= failed_at + Duration::from_secs(61));
            true
        }
        _ => false,
    })
    .await;
    server.accept().await;
    wait_for(&mut events, is_registered).await;
}

#[tokio::test(start_paused = true)]
async fn an_update_is_sent_before_the_lifetime_ends() {
    let (pipe, mut server) = pipe();
    let (_client, mut events) = start([Some(pipe)]).await;
    server.accept().await;
    wait_for(&mut events, is_registered).await;
    let update = timeout(Duration::from_secs(300), server.sent.recv()).await;
    assert!(update.unwrap().is_some());
}

/// Fails to receive this many times, then receives a Register, then nothing.
struct Failing {
    errors: u32,
    register: Option<Vec<u8>>,
}

impl ServerTransport for Failing {
    type Peer = u8;
    type Access = AccessNotChosen;

    async fn receive(&mut self, buffer: &mut [u8]) -> io::Result<(usize, u8)> {
        if self.errors > 0 {
            self.errors -= 1;
            return Err(io::ErrorKind::ConnectionReset.into());
        }
        let Some(register) = self.register.take() else {
            return std::future::pending().await;
        };
        buffer[..register.len()].copy_from_slice(&register);
        Ok((register.len(), 1))
    }

    async fn send(&mut self, _: &u8, _: &[u8]) -> io::Result<()> {
        Err(io::ErrorKind::HostUnreachable.into())
    }
}

#[tokio::test(start_paused = true)]
async fn errors_of_the_transport_do_not_stop_the_server() {
    let mut register = Packet::new();
    register.header.set_type(MessageType::Confirmable);
    register.header.code = MessageClass::Request(RequestType::Post);
    register.add_option(CoapOption::UriPath, b"rd".to_vec());
    let parameters = Register::new("device", 60);
    parameters.write(&mut register).unwrap();
    register.set_content_format(ContentFormat::ApplicationLinkFormat);
    register.payload = b"</1/0>,</3/0>".to_vec();
    let transport = Failing {
        errors: 100,
        register: Some(register.to_bytes().unwrap()),
    };

    let start_time = Instant::now();
    let (server, driver) = Server::with_access(transport, Config::default(), AnyNameFromAnywhere);
    let mut events = server.events().unwrap();
    tokio::spawn(driver.run());
    let event = events.recv().await.unwrap();
    assert!(matches!(event, Event::Registered { .. }));
    // It does not spin on an error that stays.
    assert!(start_time.elapsed() > Duration::from_secs(5));

    let event = events.recv().await.unwrap();
    assert!(matches!(event, Event::Expired(device) if device.address == 1));
}
