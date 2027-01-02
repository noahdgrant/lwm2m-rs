//! Plain UDP: nothing is encrypted, and nobody proves who they are.

use std::{
    fmt,
    future::poll_fn,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, Mutex, PoisonError},
    task::{Context, Poll},
    time::Duration,
};

use lwm2m_core::registration::ProtocolVersion;
use tokio::{
    io::ReadBuf,
    net::{ToSocketAddrs, UdpSocket, lookup_host},
    time::{Instant, sleep_until},
};

use crate::{
    AccessNotChosen, Connection, Connector, ServerTransport, runtime::ErrorPause,
    transport::NEW_ADDRESS,
};

/// How often a connection asks for the device's address, unless the application says otherwise.
const CHECK_EVERY: Duration = Duration::from_secs(30);

/// The least there is between two checks, so that many datagrams in a row do not each have one.
const LEAST_PAUSE: Duration = Duration::from_secs(1);

/// How often the system is asked before another address counts as a change. One that spreads its
/// traffic over several ways can pick another address for each socket, and the first answer with the
/// old one ends the asking. With 8 ways that are as likely, all answers are another once in 10^14
/// checks. Whether a socket with the old address can still connect says nothing: it can as well
/// after a move to another network, for as long as the one before is up.
const TIMES_ASKED: usize = 256;

/// Connects a client to its server over UDP.
///
/// # When the device gets another address
///
/// The server sends to the address that the device registered from, so the client has to register
/// again from a new one (LwM2M Transport 1.1, section 6.4.3). A connection asks the system which
/// address it would use for the server now, every 30 seconds and before it sends, though not more
/// than once a second. That sends nothing. When it is another address than that of the connection,
/// the connection ends, and the client makes a new one at once.
///
/// - Without a network there is no address, and nothing changes. When the device then has the
///   address from before, the connection goes on.
/// - An address that only works on the link, or on the device itself, is no new one for a server that
///   is further away. A system can pick one for a moment when a network comes up.
/// - What counts is the address that the system picks for this server. Others may come and go. One
///   that is still there and not picked any more, such as of the network that the device was in
///   before, or a temporary IPv6 address after its time, counts as changed. With temporary
///   addresses that is about once a day, and the server has to observe again each time.
/// - The device cannot see that a NAT on the way gives it another address outside. It finds out when
///   its next Update gets no answer.
/// - A client that has already given up on its server for a while, such as after a long time without
///   a network, has no connection. It registers when it would have tried again, from the address it
///   has then.
///
/// [`check_address`](Self::check_address) changes how often it asks.
#[derive(Debug)]
pub struct UdpConnector {
    host: String,
    /// That of the server, if this is not what a DTLS connector sends with.
    uri: String,
    port: u16,
    known: Known,
    /// What the name stands for in a test.
    #[cfg(all(test, target_os = "linux"))]
    resolved: Option<Vec<SocketAddr>>,
    pub(crate) check_every: Option<Duration>,
    open: Open,
}

/// Opens a socket that is connected to a server, from the address that the system picks for it.
/// That sends nothing.
#[derive(Clone)]
struct Open(Arc<OpenSocket>);

type OpenSocket = dyn Fn(SocketAddr) -> io::Result<std::net::UdpSocket> + Send + Sync;

impl fmt::Debug for Open {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Open(..)")
    }
}

/// What is known of the addresses of a server.
#[derive(Debug, Default)]
struct Addresses {
    /// Where nobody has answered since they were last tried. None but those that the name has.
    silent: Vec<SocketAddr>,
    /// The last that has answered.
    answered: Option<SocketAddr>,
}

/// The same for all connectors that go on from each other.
#[derive(Clone, Debug, Default)]
struct Known(Arc<Mutex<Addresses>>);

impl Known {
    fn lock(&self) -> std::sync::MutexGuard<'_, Addresses> {
        // Nothing here panics half way.
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Puts them in the order to try them in: the one that has answered, and then those that are not
    /// known to be silent. Once all are, it begins anew.
    fn sort(&self, addresses: &mut [SocketAddr]) {
        let mut known = self.lock();
        known.silent.retain(|silent| addresses.contains(silent));
        if addresses.iter().all(|it| known.silent.contains(it)) {
            known.silent.clear();
        }
        // It keeps the order of the system among the others (RFC 6724, section 6).
        addresses.sort_by_key(|it| (known.silent.contains(it), known.answered != Some(*it)));
    }

    /// Counts as silent until it answers.
    fn tried(&self, address: SocketAddr) {
        let mut known = self.lock();
        if !known.silent.contains(&address) {
            known.silent.push(address);
        }
    }

    fn answered(&self, address: SocketAddr) {
        let mut known = self.lock();
        known.silent.retain(|silent| *silent != address);
        known.answered = Some(address);
    }
}

impl UdpConnector {
    /// `server` is a host name or an IP address, and a port, such as `leshan.example.com:5683`,
    /// `[2001:db8::1]:5683` or `[fe80::1%eth0]:5683`. It is an error if it is not of that form.
    ///
    /// A name is resolved for each connection. When it has several addresses, a connection is to one
    /// where nobody was silent the last time, until all were (RFC 6724, section 2). One that has
    /// answered comes first. UDP does not say that nobody is there, so a silent one costs all the time
    /// that a Register or a DTLS handshake has.
    pub fn new(server: &str) -> Result<Self, InvalidServer> {
        let (host, port) = server.rsplit_once(':').ok_or(InvalidServer)?;
        let bracketed = host
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'));
        // Without brackets, the last part of an IPv6 address would be taken for the port.
        if bracketed.unwrap_or(host).is_empty()
            || bracketed.is_none() && host.contains([':', '[', ']'])
        {
            return Err(InvalidServer);
        }
        let port: u16 = port.parse().map_err(|_| InvalidServer)?;
        if port == 0 {
            return Err(InvalidServer);
        }
        Ok(Self {
            uri: format!("coap://{server}"),
            host: bracketed.unwrap_or(host).to_owned(),
            port,
            known: Known::default(),
            #[cfg(all(test, target_os = "linux"))]
            resolved: None,
            check_every: Some(CHECK_EVERY),
            open: Open(Arc::new(open)),
        })
    }

    /// How often a connection checks whether the device has another address, at most once a second.
    /// It is 30 seconds without this.
    ///
    /// `None` does not turn it off: the connection then only checks before it sends. That is for a
    /// device in Queue Mode, which then does not wake for it: its server sends nothing before the device does. Any other device
    /// cannot be reached from the change of its address until its next message, which may be an
    /// Update.
    pub fn check_address(self, every: Option<Duration>) -> Self {
        Self {
            check_every: every.map(|every| every.max(LEAST_PAUSE)),
            ..self
        }
    }

    /// Whether the other one is for the same server.
    pub(crate) fn has_server_of(&self, other: &Self) -> bool {
        (&self.host, self.port) == (&other.host, other.port)
    }

    /// A connector for a name that stands for these addresses.
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn resolved_to(self, addresses: &[SocketAddr]) -> Self {
        Self {
            resolved: Some(addresses.to_vec()),
            ..self
        }
    }

    async fn resolve(&self) -> io::Result<Vec<SocketAddr>> {
        #[cfg(all(test, target_os = "linux"))]
        if let Some(addresses) = &self.resolved {
            return Ok(addresses.clone());
        }
        Ok(lookup_host((self.host.as_str(), self.port))
            .await?
            .collect())
    }

    /// A connector in the network of a test.
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn in_network(
        self,
        open: impl Fn(SocketAddr) -> io::Result<std::net::UdpSocket> + Send + Sync + 'static,
    ) -> Self {
        Self {
            open: Open(Arc::new(open)),
            ..self
        }
    }
}

/// The text is not a host and a port.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct InvalidServer;

impl fmt::Display for InvalidServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("not a server's host and port, such as example.com:5683 or [::1]:5683")
    }
}

impl std::error::Error for InvalidServer {}

impl Connector for UdpConnector {
    type Connection = UdpConnection;

    async fn connect(&self, _: ProtocolVersion) -> io::Result<UdpConnection> {
        let mut addresses = self.resolve().await?;
        self.known.sort(&mut addresses);
        let mut result = Err(io::Error::new(
            io::ErrorKind::NotFound,
            "the server's name has no address",
        ));
        for address in addresses {
            self.known.tried(address);
            result = self.connect_to(address);
            if result.is_ok() {
                break;
            }
        }
        result
    }

    fn server_host(&self) -> Option<&str> {
        Some(&self.host)
    }

    fn server_uri(&self) -> Option<&str> {
        Some(&self.uri)
    }

    fn go_on_from(&mut self, earlier: &Self) {
        if self.has_server_of(earlier) {
            self.known = earlier.known.clone();
        }
    }
}

impl UdpConnector {
    fn connect_to(&self, server: SocketAddr) -> io::Result<UdpConnection> {
        let socket = (self.open.0)(server)?;
        // Kept, as some systems give a socket another address later.
        let local = socket.local_addr()?.ip();
        Ok(UdpConnection {
            socket: UdpSocket::from_std(socket)?,
            pause: ErrorPause::default(),
            server,
            unheard: Some(self.known.clone()),
            local,
            check_every: self.check_every,
            checked_at: Instant::now(),
            has_moved: false,
            open: self.open.clone(),
        })
    }
}

fn open(server: SocketAddr) -> io::Result<std::net::UdpSocket> {
    let any: IpAddr = match server {
        SocketAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        SocketAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
    };
    let socket = std::net::UdpSocket::bind((any, 0))?;
    socket.set_nonblocking(true)?;
    // From here on the socket only receives what comes from there.
    socket.connect(server)?;
    Ok(socket)
}

/// A socket for one server, from a port of its own.
#[derive(Debug)]
pub struct UdpConnection {
    socket: UdpSocket,
    pause: ErrorPause,
    server: SocketAddr,
    /// Where to note that the server has answered, until it has.
    unheard: Option<Known>,
    /// The address of the device that the server knows.
    local: IpAddr,
    check_every: Option<Duration>,
    checked_at: Instant,
    /// Whether the device has another address now, which ends the connection.
    has_moved: bool,
    open: Open,
}

impl Connection for UdpConnection {
    async fn receive(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let mut datagram = ReadBuf::new(buffer);
        while !self.has_moved {
            let check_at = (self.check_every).and_then(|every| self.checked_at.checked_add(every));
            let socket = &self.socket;
            tokio::select! {
                received = receive(&mut self.pause, |context| {
                    socket.poll_recv(context, &mut datagram)
                }) => {
                    received?;
                    self.heard();
                    return Ok(datagram.filled().len());
                }
                () = sleep_until(check_at.unwrap_or(self.checked_at)), if check_at.is_some() => {}
            }
            self.check_address();
        }
        Err(io::Error::new(
            NEW_ADDRESS,
            "the device has another address now",
        ))
    }

    async fn send(&mut self, datagram: &[u8]) -> io::Result<()> {
        // The server would not know who it is from, and could not answer.
        if self.checked_at.elapsed() >= LEAST_PAUSE {
            self.check_address();
        }
        if self.has_moved {
            return Err(NEW_ADDRESS.into());
        }
        // An error may be of an ICMP message about the datagram before. The system reports it in place
        // of sending this one, and only once.
        if self.socket.send(datagram).await.is_err() {
            self.socket.send(datagram).await?;
        }
        Ok(())
    }
}

impl UdpConnection {
    /// Notes that the server has answered.
    fn heard(&mut self) {
        if let Some(known) = self.unheard.take() {
            known.answered(self.server);
        }
    }

    /// Has a datagram not count as an answer, as anyone can send one. `Heard` is for when it is proved.
    #[cfg(feature = "dtls")]
    pub(crate) fn unproved(&mut self) -> Heard {
        Heard(self.unheard.take())
    }

    /// The server has proved itself.
    #[cfg(feature = "dtls")]
    pub(crate) fn proved(&mut self, heard: Heard) {
        self.unheard = heard.0;
        self.heard();
    }

    /// Finds out whether the system would use another address for the server now. When it has none,
    /// such as without a network, that is no other.
    fn check_address(&mut self) {
        let is_other = || {
            let picked = (self.open.0)(self.server).and_then(|socket| socket.local_addr());
            picked.is_ok_and(|picked| {
                picked.ip() != self.local && reaches(picked.ip(), self.server.ip())
            })
        };
        self.has_moved = (0..TIMES_ASKED).all(|_| is_other());
        self.checked_at = Instant::now();
    }

    /// Sends a datagram without waiting, where that may be. If it fails the datagram is lost.
    #[cfg(feature = "dtls")]
    pub(crate) fn send_now(&self, datagram: &[u8]) {
        if self.socket.try_send(datagram).is_err() {
            let _ = self.socket.try_send(datagram);
        }
    }
}

/// What to note once a server has proved itself.
#[cfg(feature = "dtls")]
pub(crate) struct Heard(Option<Known>);

/// Whether a server can answer to this address of the device. It cannot to one of a smaller scope
/// than its own (RFC 4007, section 9), such as a link-local one, unless it is on that link itself.
fn reaches(address: IpAddr, server: IpAddr) -> bool {
    /// How far an address goes: nowhere, on the device, on the link, or further.
    fn scope(address: IpAddr) -> u8 {
        let (is_on_link, address) = match address.to_canonical() {
            IpAddr::V4(v4) => (v4.is_link_local(), IpAddr::V4(v4)),
            IpAddr::V6(v6) => (v6.is_unicast_link_local(), IpAddr::V6(v6)),
        };
        match address {
            _ if address.is_unspecified() => 0,
            _ if address.is_loopback() => 1,
            _ if is_on_link => 2,
            _ => 3,
        }
    }
    let scope_of_address = scope(address);
    scope_of_address > 0 && scope_of_address >= scope(server)
}

/// Copies as much of the data as fits, and returns how much that is.
#[cfg(feature = "dtls")]
pub(crate) fn copy(data: &[u8], buffer: &mut [u8]) -> usize {
    let length = data.len().min(buffer.len());
    buffer[..length].copy_from_slice(&data[..length]);
    length
}

/// Waits for a datagram, past the errors that do not end a connection.
///
/// Nearly none does. The system gives the socket an error for an ICMP message about a datagram that
/// was sent, and there are many of those: which one depends on the system, and not all have an
/// `ErrorKind`. Anyone on the way can send them, and the server may be back for the next datagram.
async fn receive(
    pause: &mut ErrorPause,
    mut poll: impl FnMut(&mut Context<'_>) -> Poll<io::Result<()>>,
) -> io::Result<()> {
    loop {
        pause.wait().await;
        match poll_fn(&mut poll).await {
            Ok(()) => {
                pause.succeeded();
                return Ok(());
            }
            // The socket has lost its server, as some systems do to one of a suspended application.
            Err(error) if error.kind() == io::ErrorKind::NotConnected => return Err(error),
            Err(_) => pause.failed(),
        }
    }
}

/// The socket of a server.
#[derive(Debug)]
pub struct UdpServer {
    socket: UdpSocket,
}

impl UdpServer {
    /// Opens a socket at `address`. The port of LwM2M without security is 5683.
    ///
    /// `0.0.0.0` is every IPv4 address of the machine. `[::]` is every IPv6 one, and on most
    /// systems, Linux among them, every IPv4 one too.
    ///
    /// An answer has to come from the address its request was sent to (RFC 7252, section 5.3.2).
    /// With several addresses that holds on Linux and Android. Elsewhere the system picks the
    /// address an answer comes from: bind a single one if it picks another.
    ///
    /// On Linux and Android a datagram that was sent to a multicast or a broadcast address is dropped,
    /// also when it is for DTLS (RFC 7252, sections 8.1 and 11.3). Elsewhere the socket does not say
    /// where one was sent to: there a firewall has to keep them out.
    pub async fn bind(address: impl ToSocketAddrs) -> io::Result<Self> {
        let socket = UdpSocket::bind(address).await?;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        local::enable(&socket)?;
        Ok(Self { socket })
    }

    /// The address of the socket, with the port the system picked if the one asked for was 0.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// Sends a datagram without waiting. If it fails the datagram is lost.
    #[cfg(feature = "dtls")]
    pub(crate) fn send_now(&self, to: &UdpPeer, datagram: &[u8]) {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let _ = local::send_now(&self.socket, to, datagram);
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let _ = self.socket.try_send_to(datagram, to.address);
    }
}

/// A client of a [`UdpServer`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct UdpPeer {
    address: SocketAddr,
    /// The address of ours it sent to, where that is known.
    local: Option<IpAddr>,
}

impl UdpPeer {
    /// The client's address. For an IPv4 client that is an IPv4 one, also when the socket is an
    /// IPv6 one that takes both.
    pub fn address(&self) -> SocketAddr {
        let mut address = self.address;
        // Leaves the scope of an IPv6 address as it is.
        if let IpAddr::V4(ip) = address.ip().to_canonical() {
            address.set_ip(ip.into());
        }
        address
    }
}

/// A client that has not sent anything yet, for
/// [`BootstrapHandle::start`](crate::BootstrapHandle::start). One that has is the peer in the events:
/// it also says which address of the server the client knows.
impl From<SocketAddr> for UdpPeer {
    fn from(address: SocketAddr) -> Self {
        let local = None;
        Self { address, local }
    }
}

impl fmt::Display for UdpPeer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.address().fmt(f)
    }
}

impl ServerTransport for UdpServer {
    type Peer = UdpPeer;
    type Access = AccessNotChosen;

    fn find(&mut self, peer: UdpPeer) -> io::Result<UdpPeer> {
        let bound = self.socket.local_addr()?;
        let UdpPeer { mut address, local } = peer;
        // As the socket gives the address of a client.
        match (bound, address.ip()) {
            (SocketAddr::V6(_), IpAddr::V4(ip)) => address.set_ip(ip.to_ipv6_mapped().into()),
            (SocketAddr::V4(_), IpAddr::V6(ip)) => {
                let ip = ip.to_ipv4_mapped().ok_or(io::ErrorKind::AddrNotAvailable)?;
                address = (ip, address.port()).into();
            }
            _ => {}
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let local = match local {
            Some(local) => Some(local),
            None if !bound.ip().is_unspecified() => Some(bound.ip()),
            None => {
                // Sends nothing: it asks the system which address it would send from.
                let socket = std::net::UdpSocket::bind((bound.ip(), 0))?;
                socket.connect(address)?;
                Some(socket.local_addr()?.ip())
            }
        };
        Ok(UdpPeer { address, local })
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    async fn receive(&mut self, buffer: &mut [u8]) -> io::Result<(usize, UdpPeer)> {
        local::receive(&self.socket, buffer).await
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    async fn send(&mut self, to: &UdpPeer, datagram: &[u8]) -> io::Result<()> {
        local::send(&self.socket, to, datagram).await
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    async fn receive(&mut self, buffer: &mut [u8]) -> io::Result<(usize, UdpPeer)> {
        let (length, address) = self.socket.recv_from(buffer).await?;
        let local = None;
        Ok((length, UdpPeer { address, local }))
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    async fn send(&mut self, to: &UdpPeer, datagram: &[u8]) -> io::Result<()> {
        self.socket.send_to(datagram, to.address).await.map(drop)
    }
}

/// Datagrams with the address of ours that they are sent to or from.
#[cfg(any(target_os = "linux", target_os = "android"))]
mod local {
    use std::{
        io::{self, IoSlice, IoSliceMut},
        net::{IpAddr, Ipv4Addr, SocketAddr},
        os::fd::AsRawFd,
    };

    use nix::{
        cmsg_space, libc,
        sys::socket::{
            ControlMessage, ControlMessageOwned, MsgFlags, SockaddrStorage, recvmsg, sendmsg,
            setsockopt, sockopt,
        },
    };
    use tokio::{io::Interest, net::UdpSocket};

    use super::UdpPeer;

    /// Asks for the address each datagram was sent to.
    pub fn enable(socket: &UdpSocket) -> io::Result<()> {
        match socket.local_addr()? {
            SocketAddr::V4(_) => setsockopt(socket, sockopt::Ipv4PacketInfo, &true)?,
            SocketAddr::V6(_) => {
                // For the IPv4 datagrams of such a socket too, as mapped addresses.
                setsockopt(socket, sockopt::Ipv6RecvPacketInfo, &true)?;
                // Only this tells the broadcast address of a network from others. All else goes on
                // without it.
                let _ = setsockopt(socket, sockopt::Ipv4PacketInfo, &true);
            }
        }
        Ok(())
    }

    /// The next datagram that was sent to an address of this machine, and to no other machine. No
    /// request has to be taken that came by multicast (RFC 7252, section 11.3).
    pub async fn receive(socket: &UdpSocket, buffer: &mut [u8]) -> io::Result<(usize, UdpPeer)> {
        loop {
            if let Some(received) = receive_any(socket, buffer).await? {
                return Ok(received);
            }
        }
    }

    /// `None` for one that was sent to more than this machine.
    async fn receive_any(
        socket: &UdpSocket,
        buffer: &mut [u8],
    ) -> io::Result<Option<(usize, UdpPeer)>> {
        let mut control = cmsg_space!(libc::in6_pktinfo, libc::in_pktinfo);
        let receive = || {
            let mut parts = [IoSliceMut::new(buffer)];
            let message = recvmsg::<SockaddrStorage>(
                socket.as_raw_fd(),
                &mut parts,
                Some(&mut control),
                MsgFlags::empty(),
            )?;
            let address = message
                .address
                .and_then(|address| socket_address(&address))
                .ok_or(io::ErrorKind::InvalidData)?;
            let (local, is_shared) = sent_to(message.cmsgs()?);
            Ok((!is_shared).then_some((message.bytes, UdpPeer { address, local })))
        };
        socket.async_io(Interest::READABLE, receive).await
    }

    /// The address of ours that a datagram was sent to, and whether it was to others too.
    pub(super) fn sent_to(
        controls: impl Iterator<Item = ControlMessageOwned>,
    ) -> (Option<IpAddr>, bool) {
        let mut local = None;
        let mut is_shared = false;
        for control in controls {
            match control {
                ControlMessageOwned::Ipv4PacketInfo(info) => {
                    // The address of ours for it, which is another one than it was sent to when that is
                    // a multicast or a broadcast one.
                    is_shared |= info.ipi_addr.s_addr != info.ipi_spec_dst.s_addr;
                    let bits = u32::from_be(info.ipi_spec_dst.s_addr);
                    // An IPv6 socket needs the mapped one, which it has too.
                    local.get_or_insert(IpAddr::V4(Ipv4Addr::from_bits(bits)));
                }
                ControlMessageOwned::Ipv6PacketInfo(info) => {
                    let address = IpAddr::V6(info.ipi6_addr.s6_addr.into());
                    is_shared |= address.to_canonical().is_multicast();
                    local = Some(address);
                }
                _ => {}
            }
        }
        (local, is_shared)
    }

    pub async fn send(socket: &UdpSocket, to: &UdpPeer, datagram: &[u8]) -> io::Result<()> {
        let send = || send_now(socket, to, datagram);
        socket.async_io(Interest::WRITABLE, send).await
    }

    /// Fails when it would have to wait.
    pub fn send_now(socket: &UdpSocket, to: &UdpPeer, datagram: &[u8]) -> io::Result<()> {
        let (v4, v6);
        let control = match to.local {
            Some(IpAddr::V4(local)) => {
                v4 = libc::in_pktinfo {
                    ipi_ifindex: 0,
                    ipi_spec_dst: libc::in_addr {
                        s_addr: local.to_bits().to_be(),
                    },
                    ipi_addr: libc::in_addr { s_addr: 0 },
                };
                Some(ControlMessage::Ipv4PacketInfo(&v4))
            }
            Some(IpAddr::V6(local)) => {
                v6 = libc::in6_pktinfo {
                    ipi6_addr: libc::in6_addr {
                        s6_addr: local.octets(),
                    },
                    ipi6_ifindex: 0,
                };
                Some(ControlMessage::Ipv6PacketInfo(&v6))
            }
            None => None,
        };
        let address = SockaddrStorage::from(to.address);
        sendmsg(
            socket.as_raw_fd(),
            &[IoSlice::new(datagram)],
            control.as_slice(),
            MsgFlags::empty(),
            Some(&address),
        )?;
        Ok(())
    }

    fn socket_address(address: &SockaddrStorage) -> Option<SocketAddr> {
        let v4 = address.as_sockaddr_in().map(|v4| SocketAddr::from(*v4));
        v4.or_else(|| address.as_sockaddr_in6().map(|v6| SocketAddr::from(*v6)))
    }
}

#[cfg(test)]
mod tests {
    use lwm2m_client::objects::{Credentials, SecurityAccount};
    use tokio::time::timeout;

    use super::*;

    #[cfg(target_os = "linux")]
    #[tokio::test(start_paused = true)]
    async fn no_icmp_error_ends_a_connection() {
        use nix::errno::Errno;
        // What Linux makes of ICMP and ICMPv6 messages.
        let mut errors = vec![
            Errno::EACCES,
            Errno::ECONNREFUSED,
            Errno::EHOSTDOWN,
            Errno::EHOSTUNREACH,
            Errno::EMSGSIZE,
            Errno::ENETUNREACH,
            Errno::ENONET,
            Errno::ENOPROTOOPT,
            Errno::EOPNOTSUPP,
            Errno::EPROTO,
        ];
        let mut pause = ErrorPause::default();
        let result = receive(&mut pause, |_| {
            Poll::Ready(errors.pop().map_or(Ok(()), |error| Err(error.into())))
        });
        assert!(result.await.is_ok());
    }

    #[tokio::test]
    async fn a_datagram_is_sent_although_the_one_before_was_refused() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = server.local_addr().unwrap();
        drop(server);
        let connector = UdpConnector::new(&address.to_string()).unwrap();
        let mut connection = connector.connect(ProtocolVersion::V1_1).await.unwrap();
        connection.send(b"refused").await.unwrap();
        let server = UdpSocket::bind(address).await.unwrap();
        connection.send(b"taken").await.unwrap();
        let mut buffer = [0; 16];
        let length = server.recv(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..length], b"taken");
    }

    #[tokio::test(start_paused = true)]
    async fn an_error_that_stays_does_not_take_all_of_the_processor() {
        let mut pause = ErrorPause::default();
        let mut calls = 0;
        let fail = |_: &mut Context<'_>| {
            calls += 1;
            Poll::Ready(Err(io::ErrorKind::PermissionDenied.into()))
        };
        let hour = Duration::from_secs(60 * 60);
        assert!(timeout(hour, receive(&mut pause, fail)).await.is_err());
        assert!(calls < 40_000, "{calls} calls");
    }

    #[tokio::test(start_paused = true)]
    async fn a_socket_without_its_server_ends_the_connection() {
        let start = Instant::now();
        let mut pause = ErrorPause::default();
        let result = receive(&mut pause, |_| {
            Poll::Ready(Err(io::ErrorKind::NotConnected.into()))
        });
        assert!(result.await.is_err());
        assert_eq!(start.elapsed(), Duration::ZERO);
    }

    // On the loopback device, which broadcasts to 127.255.255.255.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_datagram_that_was_sent_to_more_than_the_server_is_dropped() {
        for bound in ["0.0.0.0:0", "[::]:0"] {
            let mut server = UdpServer::bind(bound).await.unwrap();
            let port = server.local_addr().unwrap().port();
            let client = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            client.set_broadcast(true).unwrap();
            for shared in ["127.255.255.255", "255.255.255.255", "224.0.0.1"] {
                client.send_to(shared.as_bytes(), (shared, port)).unwrap();
            }
            for own in ["127.0.0.1", "127.0.0.2"] {
                client.send_to(own.as_bytes(), (own, port)).unwrap();
                let mut buffer = [0; 32];
                let (length, peer) = server.receive(&mut buffer).await.unwrap();
                let received = core::str::from_utf8(&buffer[..length]);
                assert_eq!(received, Ok(own), "{bound}");
                assert_eq!(peer.address(), client.local_addr().unwrap());
                // It answers from there.
                let local = peer.local.map(|local| local.to_canonical());
                assert_eq!(local, Some(own.parse().unwrap()));
            }
        }
    }

    // No multicast goes over the loopback device with IPv6, so this is what the socket says of one.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_datagram_by_multicast_is_known_with_ipv6_too() {
        use nix::{libc, sys::socket::ControlMessageOwned};
        for (to, is_shared) in [
            ("ff02::fd", true),
            ("ff05::fd", true),
            ("::ffff:224.0.1.187", true),
            ("2001:db8::1", false),
            ("::ffff:192.0.2.1", false),
        ] {
            let address: std::net::Ipv6Addr = to.parse().unwrap();
            let info = libc::in6_pktinfo {
                ipi6_addr: libc::in6_addr {
                    s6_addr: address.octets(),
                },
                ipi6_ifindex: 0,
            };
            let control = ControlMessageOwned::Ipv6PacketInfo(info);
            let sent_to = local::sent_to([control].into_iter());
            assert_eq!(sent_to, (Some(address.into()), is_shared), "{to}");
        }
    }

    #[test]
    fn a_connector_says_which_host_it_is_for() {
        for (server, host) in [("a.example:1", "a.example"), ("[::1]:1", "::1")] {
            let connector = UdpConnector::new(server).unwrap();
            assert_eq!(connector.server_host(), Some(host));
            let uri = format!("coap://{server}");
            assert_eq!(connector.server_uri(), Some(&*uri));
            assert!(!connector.is_secure());
        }
        let account = |uri: &str| {
            let account = SecurityAccount::server(1, uri, Credentials::None);
            crate::AccountConnector::new(&account).unwrap()
        };
        let account = account("coap://a.example/b");
        assert_eq!(account.server_host(), Some("a.example"));
        assert_eq!(account.server_uri(), Some("coap://a.example/b"));
        assert!(!account.is_secure());
    }

    #[test]
    fn a_server_is_a_host_and_a_port() {
        for (text, host) in [
            ("example.com:5683", "example.com"),
            ("192.0.2.1:5683", "192.0.2.1"),
            ("[2001:db8::1]:5683", "2001:db8::1"),
            ("[fe80::1%eth0]:5683", "fe80::1%eth0"),
        ] {
            let connector = UdpConnector::new(text).unwrap();
            assert_eq!((connector.host.as_str(), connector.port), (host, 5683));
        }
        for text in [
            "",
            "example.com",
            "example.com:",
            "example.com:coap",
            "example.com:0",
            "example.com:70000",
            ":5683",
            "[]:5683",
            "::1",
            "[::1]",
            "2001:db8::1:5683",
            "coap://example.com:5683",
        ] {
            assert_eq!(UdpConnector::new(text).err(), Some(InvalidServer), "{text}");
        }
    }

    #[test]
    fn an_address_that_the_server_cannot_answer_to_is_no_new_one() {
        for (address, server, expected) in [
            ("192.0.2.7", "198.51.100.1", true),
            ("10.0.0.7", "198.51.100.1", true),
            ("169.254.0.7", "198.51.100.1", false),
            ("169.254.0.7", "169.254.0.1", true),
            ("127.0.0.1", "198.51.100.1", false),
            ("127.0.0.7", "127.0.0.1", true),
            ("0.0.0.0", "198.51.100.1", false),
            ("0.0.0.0", "127.0.0.1", false),
            ("2001:db8::7", "2001:db8:1::1", true),
            ("fe80::7", "2001:db8:1::1", false),
            ("fe80::7", "fe80::1", true),
            ("2001:db8::7", "fe80::1", true),
            ("::1", "2001:db8:1::1", false),
            ("::", "::1", false),
            ("::ffff:192.0.2.7", "::ffff:198.51.100.1", true),
            ("::ffff:169.254.0.7", "::ffff:198.51.100.1", false),
        ] {
            let reaches = reaches(address.parse().unwrap(), server.parse().unwrap());
            assert_eq!(reaches, expected, "{address} for {server}");
        }
    }

    #[test]
    fn an_ipv4_client_of_an_ipv6_socket_has_an_ipv4_address() {
        for (address, shown) in [
            ("[::ffff:192.0.2.1]:7", "192.0.2.1:7"),
            ("[2001:db8::1]:7", "[2001:db8::1]:7"),
            ("[fe80::1%3]:7", "[fe80::1%3]:7"),
        ] {
            let address = address.parse().unwrap();
            let peer = UdpPeer {
                address,
                local: None,
            };
            assert_eq!(peer.to_string(), shown);
        }
    }
}
