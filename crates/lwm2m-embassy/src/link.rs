//! What carries the datagrams to one server and back: a socket, and a DTLS session when there is a
//! key for it.

#[cfg(feature = "dtls")]
use alloc::boxed::Box;
use core::{
    task::{Context, Poll},
    time::Duration,
};

use embassy_futures::poll_once;
use embassy_net::{
    IpAddress, IpEndpoint, Stack,
    udp::{PacketMetadata, UdpMetadata, UdpSocket},
};
use lwm2m_client::Event;
use lwm2m_core::registration::ProtocolVersion;

#[cfg(feature = "dtls")]
use crate::dtls::{DtlsFailure, DtlsKeys, Said, Session, Setup, configure};
#[cfg(feature = "dtls")]
use crate::time::now;

/// The server of a socket that has none.
const NOWHERE: IpEndpoint = {
    #[cfg(feature = "proto-ipv4")]
    let nowhere = IpAddress::Ipv4(core::net::Ipv4Addr::UNSPECIFIED);
    #[cfg(not(feature = "proto-ipv4"))]
    let nowhere = IpAddress::Ipv6(core::net::Ipv6Addr::UNSPECIFIED);
    IpEndpoint {
        addr: nowhere,
        port: 0,
    }
};

/// Where a server is, and with what it is reached: over CoAP without security, or with
/// a key over DTLS.
///
/// The address alone, such as an [`IpEndpoint`] or what makes one, is a server without security.
/// `Remote::secure`, with the [feature](crate#features) `dtls`, has a key.
#[derive(Clone, Debug)]
pub struct Remote {
    endpoint: IpEndpoint,
    #[cfg(feature = "dtls")]
    keys: Option<DtlsKeys>,
}

impl<T: Into<IpEndpoint>> From<T> for Remote {
    fn from(endpoint: T) -> Self {
        Self {
            endpoint: endpoint.into(),
            #[cfg(feature = "dtls")]
            keys: None,
        }
    }
}

#[cfg(feature = "dtls")]
impl Remote {
    /// The server at this address, over CoAP with [DTLS](crate#dtls). The key is a
    /// [`PreSharedKey`](crate::PreSharedKey), or with the [feature](crate#features) `raw-public-keys`
    /// those of a `RawPublicKeys`. The port of LwM2M over DTLS is 5684.
    pub fn secure(endpoint: impl Into<IpEndpoint>, key: impl Into<DtlsKeys>) -> Self {
        Self {
            endpoint: endpoint.into(),
            keys: Some(key.into()),
        }
    }
}

impl Remote {
    /// Whether it is reached over DTLS, which tells the server who the device is.
    pub(crate) fn is_secure(&self) -> bool {
        #[cfg(feature = "dtls")]
        return self.keys.is_some();
        #[cfg(not(feature = "dtls"))]
        false
    }
}

/// What comes over a link.
pub(crate) enum Arrived<'a> {
    Datagram(&'a [u8]),
    /// There is a new session. Without DTLS that is never said.
    #[cfg(feature = "dtls")]
    Connected,
    /// There is no session any more, or none could be made. The next datagram that is sent begins
    /// another.
    #[cfg(feature = "dtls")]
    Failed {
        was_connected: bool,
        failure: DtlsFailure,
    },
    /// The last alert that the server has sent, which is not why anything ended. A handshake says so
    /// once, when it is over, however many came, or when the network has changed.
    #[cfg(feature = "dtls")]
    Alert(u8),
}

/// The last session, for the next handshake to go on with, and where its server is.
#[cfg(feature = "dtls")]
#[derive(Default)]
pub(crate) struct Last(Option<(IpEndpoint, dtls::Session)>);

#[cfg(feature = "dtls")]
impl Last {
    /// That of this server. One of another is dropped, which wipes its secret.
    fn of(&mut self, server: IpEndpoint) -> Option<dtls::Session> {
        self.0.take_if(|(other, _)| *other != server);
        self.0.as_ref().map(|(_, session)| session.clone())
    }

    /// Forgets it if it is too old to go on with (RFC 5246, appendix F.1.4), and gives when it will be.
    pub fn forget_old(&mut self, now: Duration) -> Option<Duration> {
        let end = |session: &dtls::Session| Duration::from_nanos(session.ends_at().as_nanos());
        self.0.take_if(|(_, session)| end(session) <= now);
        self.0.as_ref().map(|(_, session)| end(session))
    }

    pub fn is_there(&self) -> bool {
        self.0.is_some()
    }
}

/// What uses a link.
pub(crate) trait Machine {
    /// Fills this from the application's source of randomness.
    #[cfg(feature = "dtls")]
    fn random(&mut self, bytes: &mut [u8]);

    /// The last session with this server, which the next handshake goes on with. There is none after
    /// a handshake that failed.
    #[cfg(feature = "dtls")]
    fn last_session(&mut self) -> &mut Last;

    fn arrived(&mut self, arrived: Arrived<'_>);
}

/// A session with the server, or what makes one.
#[cfg(feature = "dtls")]
struct Secure {
    /// Or why there can be no session.
    config: Result<Setup, DtlsFailure>,
    session: Option<Box<Session>>,
    /// Whether the last session has ended, or could not be made, and nobody has asked yet.
    has_failed: bool,
    /// Whether a handshake from this port has come to nothing.
    needs_port: bool,
}

pub(crate) struct Link<'a> {
    socket: UdpSocket<'a>,
    pub server: IpEndpoint,
    /// That of the device, while there is a network. What is sent without one is lost.
    pub address: Option<IpAddress>,
    #[cfg(feature = "dtls")]
    secure: Option<Secure>,
    /// What [`Self::has_computed`] gives.
    #[cfg(feature = "raw-public-keys")]
    has_computed: bool,
}

/// Gives the machine what a session says, or its end. Gives whether a datagram has left with it.
#[cfg(feature = "dtls")]
fn step(
    socket: &UdpSocket<'_>,
    server: IpEndpoint,
    has_network: bool,
    secure: &mut Secure,
    machine: &mut impl Machine,
    action: impl FnOnce(&mut Session, &mut dyn FnMut(Said<'_>)) -> Result<(), DtlsFailure>,
) -> bool {
    let Some(session) = &mut secure.session else {
        return false;
    };
    let to = has_network.then_some(server);
    let mut has_left = false;
    let was_connecting = !session.is_connected;
    let has_failed = &mut secure.has_failed;
    let result = action(session, &mut |said| match said {
        Said::Send(datagram) => has_left |= transmit(socket, to, datagram),
        Said::Connected => {
            *has_failed = false;
            machine.arrived(Arrived::Connected);
        }
        Said::Received(data) => machine.arrived(Arrived::Datagram(data)),
        Said::Alert(alert) => machine.arrived(Arrived::Alert(alert)),
    });
    if was_connecting && session.is_connected {
        *machine.last_session() = Last(session.kept().map(|session| (server, session)));
    }
    if let Err(failure) = result {
        let was_connected = session.is_connected;
        if !was_connected {
            *machine.last_session() = Last(None);
        }
        let alert = session.alert.filter(|_| failure.alert() != session.alert);
        secure.session = None;
        secure.has_failed = true;
        secure.needs_port |= !was_connected;
        machine.arrived(Arrived::Failed {
            was_connected,
            failure,
        });
        if let Some(alert) = alert {
            machine.arrived(Arrived::Alert(alert));
        }
    }
    has_left
}

/// Whether a datagram is from this server, and was sent to this address of the device. The stack also
/// gives those that were sent to a multicast or a broadcast address, and no request has to be taken
/// from one (RFC 7252, section 11.3). Over DTLS there is no multicast at all (section 8.1).
fn is_from(datagram: &UdpMetadata, server: &IpEndpoint, address: Option<IpAddress>) -> bool {
    datagram.endpoint == *server
        && (datagram.local_address).is_none_or(|sent_to| Some(sent_to) == address)
}

/// Sends a datagram, if there is a network, and gives whether the network stack has taken it. One that
/// there is no room for is lost, as it may be on its way. Waiting for room would let the server make the
/// device hold more and more answers.
fn transmit(socket: &UdpSocket<'_>, to: Option<IpEndpoint>, datagram: &[u8]) -> bool {
    to.is_some_and(|to| matches!(poll_once(socket.send_to(datagram, to)), Poll::Ready(Ok(()))))
}

impl<'a> Link<'a> {
    /// One that goes nowhere.
    pub fn new(
        stack: Stack<'a>,
        received_metadata: &'a mut [PacketMetadata],
        received: &'a mut [u8],
        sent_metadata: &'a mut [PacketMetadata],
        sent: &'a mut [u8],
    ) -> Self {
        Self {
            socket: UdpSocket::new(stack, received_metadata, received, sent_metadata, sent),
            server: NOWHERE,
            address: None,
            #[cfg(feature = "dtls")]
            secure: None,
            #[cfg(feature = "raw-public-keys")]
            has_computed: false,
        }
    }

    /// Goes to this server from now on, from a new port, as a client of this version of LwM2M. The
    /// version is only for DTLS.
    #[cfg_attr(not(feature = "dtls"), expect(unused_variables))]
    pub fn open(&mut self, server: Remote, version: ProtocolVersion) {
        self.bind();
        self.server = server.endpoint;
        #[cfg(feature = "dtls")]
        {
            self.secure = server.keys.map(|keys| Secure {
                config: configure(keys, version),
                session: None,
                has_failed: false,
                needs_port: false,
            });
        }
    }

    /// Has a new port, and nothing that came to the one before.
    fn bind(&mut self) {
        self.socket.close();
        let bound = self.socket.bind(0);
        debug_assert!(bound.is_ok(), "a closed socket can be bound to a free port");
    }

    /// Where to send to, while there is a network.
    fn to(&self) -> Option<IpEndpoint> {
        self.address.map(|_| self.server)
    }

    pub fn poll_receive_ready(&self, cx: &mut Context<'_>) -> Poll<()> {
        self.socket.poll_recv_ready(cx)
    }

    pub async fn wait_receive_ready(&self) {
        self.socket.wait_recv_ready().await;
    }

    /// Waits until all that was sent has left.
    pub async fn flush(&mut self) {
        self.socket.flush().await;
    }

    /// Whether all that was sent has left.
    pub fn is_flushed(&mut self) -> bool {
        poll_once(self.socket.flush()).is_ready()
    }

    /// Takes a datagram, if there is one.
    pub fn receive(&mut self, buffer: &mut [u8], machine: &mut impl Machine) -> bool {
        let Poll::Ready(received) = poll_once(self.socket.recv_from(buffer)) else {
            return false;
        };
        let Ok((length, from)) = received else {
            return true;
        };
        if !is_from(&from, &self.server, self.address) {
            return true;
        }
        #[cfg(feature = "dtls")]
        {
            #[cfg(feature = "raw-public-keys")]
            {
                self.has_computed |= self.has_raw_public_keys() && self.is_connecting();
            }
            let (server, has_network) = (self.server, self.address.is_some());
            if let Some(secure) = &mut self.secure {
                step(
                    &self.socket,
                    server,
                    has_network,
                    secure,
                    machine,
                    |session, said| session.receive(length, buffer, now, said),
                );
                return true;
            }
        }
        let datagram = buffer.get(..length).unwrap_or_default();
        machine.arrived(Arrived::Datagram(datagram));
        true
    }

    /// Sends a datagram, and gives whether it has left. It is lost when there is no session yet, which
    /// it then begins. The buffer is only for DTLS.
    #[cfg_attr(not(feature = "dtls"), expect(unused_variables))]
    pub fn send(&mut self, datagram: &[u8], buffer: &mut [u8], machine: &mut impl Machine) -> bool {
        #[cfg(feature = "dtls")]
        let (server, has_network) = (self.server, self.address.is_some());
        #[cfg(feature = "dtls")]
        if let Some(secure) = &mut self.secure {
            return match &secure.session {
                Some(session) if session.is_connected => step(
                    &self.socket,
                    server,
                    has_network,
                    secure,
                    machine,
                    |session, said| session.send(datagram, buffer, now(), said),
                ),
                Some(_) => false,
                None => {
                    self.connect(buffer, machine);
                    false
                }
            };
        }
        transmit(&self.socket, self.to(), datagram)
    }

    /// Whether it has made a session with raw public keys, or got a datagram of its handshake, since
    /// [`Self::forget_computed`]. Each may compute for long.
    pub fn has_computed(&self) -> bool {
        #[cfg(feature = "raw-public-keys")]
        return self.has_computed;
        #[cfg(not(feature = "raw-public-keys"))]
        false
    }

    /// To be called before the other tasks run.
    pub fn forget_computed(&mut self) {
        #[cfg(feature = "raw-public-keys")]
        {
            self.has_computed = false;
        }
    }

    /// Whether datagrams get to the server as soon as they are sent. Otherwise there has to be a
    /// session first.
    pub fn is_plain(&self) -> bool {
        #[cfg(feature = "dtls")]
        return self.secure.is_none();
        #[cfg(not(feature = "dtls"))]
        true
    }
}

/// What only DTLS has.
#[cfg(feature = "dtls")]
impl Link<'_> {
    /// Begins a handshake, if there is a network and no session. After one that came to nothing it is
    /// from a new port, so that late datagrams of the earlier handshake do not reach the new one.
    pub fn connect(&mut self, buffer: &mut [u8], machine: &mut impl Machine) {
        let to = self.to();
        if let Some(secure) = &mut self.secure
            && secure.session.is_none()
            && to.is_some()
        {
            let last = machine.last_session().of(self.server);
            let session = secure.config.clone().and_then(|config| {
                Session::new(config, |seed| machine.random(seed), last.as_ref(), now())
            });
            match session {
                Ok(session) => secure.session = Some(session),
                Err(failure) => {
                    secure.has_failed = true;
                    machine.arrived(Arrived::Failed {
                        was_connected: false,
                        failure,
                    });
                    return;
                }
            }
            if core::mem::take(&mut secure.needs_port) {
                self.bind();
            }
            #[cfg(feature = "raw-public-keys")]
            {
                self.has_computed |= self.has_raw_public_keys();
            }
            self.handle_timeout(buffer, machine);
        }
    }

    /// Does what is due.
    pub fn handle_timeout(&mut self, buffer: &mut [u8], machine: &mut impl Machine) {
        if self.poll_timeout().is_some_and(|at| at <= now()) {
            let (server, has_network) = (self.server, self.address.is_some());
            if let Some(secure) = &mut self.secure {
                step(
                    &self.socket,
                    server,
                    has_network,
                    secure,
                    machine,
                    |session, said| session.handle_timeout(buffer, now(), said),
                );
            }
        }
    }

    /// Does what is due while there is no network, and gives when there is more: a session forgets its
    /// secret when it is too old (RFC 5246, appendix F.1.4). A handshake has no time meanwhile.
    pub fn handle_timeout_offline(
        &mut self,
        buffer: &mut [u8],
        machine: &mut impl Machine,
    ) -> Option<Duration> {
        if !self.is_connected() {
            return None;
        }
        self.handle_timeout(buffer, machine);
        self.poll_timeout()
    }

    #[cfg(feature = "raw-public-keys")]
    fn has_raw_public_keys(&self) -> bool {
        let setup = self.secure.as_ref().map(|secure| &secure.config);
        setup.is_some_and(|setup| (setup.as_ref()).is_ok_and(Setup::has_raw_public_keys))
    }

    fn session(&self) -> Option<&Session> {
        self.secure.as_ref()?.session.as_deref()
    }

    pub fn poll_timeout(&self) -> Option<Duration> {
        Some(self.session()?.timeout)
    }

    pub fn is_connecting(&self) -> bool {
        self.session().is_some_and(|session| !session.is_connected)
    }

    /// Whether datagrams get to the server now. Without a key they always do.
    pub fn is_connected(&self) -> bool {
        self.is_plain() || self.session().is_some_and(|session| session.is_connected)
    }

    /// Takes note that the network is back. A session goes on when the device has the same address
    /// as before, and otherwise there has to be a new one: without the Connection ID of RFC 9146
    /// the server knows it by the address. So does a handshake, which had no time meanwhile. The
    /// machine still gets its last alert.
    pub fn network_is_back(&mut self, is_same_address: bool, machine: &mut impl Machine) {
        let goes_on = is_same_address && self.is_connected();
        let is_connecting = self.is_connecting();
        if let Some(secure) = &mut self.secure
            && !goes_on
        {
            secure.needs_port |= is_connecting;
            let session = secure.session.take();
            if let Some(alert) = session.and_then(|session| session.alert) {
                machine.arrived(Arrived::Alert(alert));
            }
        }
    }

    /// Ends the session, if there is one, and tells the server.
    pub fn close(&mut self, buffer: &mut [u8]) {
        let to = self.to();
        let is_connecting = self.is_connecting();
        if let Some(secure) = &mut self.secure
            && let Some(session) = secure.session.take()
        {
            secure.needs_port |= is_connecting;
            session.close(buffer, |said| {
                if let Said::Send(datagram) = said {
                    transmit(&self.socket, to, datagram);
                }
            });
        }
    }

    /// Whether the session should be replaced.
    pub fn is_worn(&self) -> bool {
        self.session().is_some_and(|session| session.is_worn)
    }

    /// Ends the session, but not a handshake, which is new anyway.
    pub fn renew(&mut self, buffer: &mut [u8]) {
        if self.is_connected() {
            self.close(buffer);
        }
    }

    /// Whether the last session has failed, since the last call.
    pub fn take_failed(&mut self) -> bool {
        let secure = self.secure.as_mut();
        secure.is_some_and(|secure| core::mem::take(&mut secure.has_failed))
    }
}

/// Without DTLS there is nothing to do.
#[cfg(not(feature = "dtls"))]
impl Link<'_> {
    pub fn connect(&mut self, _buffer: &mut [u8], _machine: &mut impl Machine) {}

    pub fn handle_timeout(&mut self, _buffer: &mut [u8], _machine: &mut impl Machine) {}

    pub fn poll_timeout(&self) -> Option<Duration> {
        None
    }

    pub fn is_connected(&self) -> bool {
        true
    }

    pub fn is_connecting(&self) -> bool {
        false
    }

    pub fn network_is_back(&mut self, _is_same_address: bool, _machine: &mut impl Machine) {}

    pub fn close(&mut self, _buffer: &mut [u8]) {}

    pub fn is_worn(&self) -> bool {
        false
    }

    pub fn renew(&mut self, _buffer: &mut [u8]) {}

    pub fn take_failed(&mut self) -> bool {
        false
    }
}

/// What the events of a client say about its session.
#[derive(Default)]
pub(crate) struct Ending {
    /// It has to end before anything else is sent.
    pub now: bool,
    /// It has to end once all is sent.
    pub then: bool,
}

impl Ending {
    pub fn note(&mut self, event: &Event) {
        use lwm2m_client::Failure::{Expired, TimedOut};

        match event {
            // The server may not have the session any more. A new one is how to find out.
            Event::RegisterFailed { failure, .. } | Event::RegistrationLost(failure) => {
                self.now |= matches!(failure, TimedOut | Expired);
            }
            Event::Disabled { .. } | Event::Deregistered | Event::DeregisterFailed(_) => {
                self.then = true;
            }
            _ => {}
        }
    }
}
