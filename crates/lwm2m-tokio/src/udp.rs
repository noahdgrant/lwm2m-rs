//! Plain UDP: nothing is encrypted, and nobody proves who they are.

use std::{
    fmt,
    future::poll_fn,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::atomic::{AtomicUsize, Ordering},
    task::{Context, Poll},
};

use lwm2m_server::AllowAll;
use tokio::{
    io::ReadBuf,
    net::{ToSocketAddrs, UdpSocket, lookup_host},
};

use crate::{Connection, Connector, ServerTransport, runtime::ErrorPause};

/// Connects a client to its server over UDP.
#[derive(Debug)]
pub struct UdpConnector {
    host: String,
    port: u16,
    /// How many connections were tried.
    tried: AtomicUsize,
}

impl UdpConnector {
    /// `server` is a host name or an IP address, and a port, such as `leshan.example.com:5683`,
    /// `[2001:db8::1]:5683` or `[fe80::1%eth0]:5683`. It is an error if it is not of that form.
    ///
    /// A name is resolved for each connection. When it has several addresses, each connection
    /// starts with the one after the last one's, as UDP does not say which of them answers.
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
            host: bracketed.unwrap_or(host).to_owned(),
            port,
            tried: AtomicUsize::new(0),
        })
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

    async fn connect(&self) -> io::Result<UdpConnection> {
        let mut addresses: Vec<SocketAddr> = lookup_host((self.host.as_str(), self.port))
            .await?
            .collect();
        let tried = self.tried.fetch_add(1, Ordering::Relaxed);
        let first = tried.checked_rem(addresses.len()).unwrap_or(0);
        addresses.rotate_left(first);
        let mut result = Err(io::Error::new(
            io::ErrorKind::NotFound,
            "the server's name has no address",
        ));
        for address in addresses {
            result = connect(address).await;
            if result.is_ok() {
                break;
            }
        }
        result
    }
}

async fn connect(server: SocketAddr) -> io::Result<UdpConnection> {
    let any: IpAddr = match server {
        SocketAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        SocketAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
    };
    let socket = UdpSocket::bind((any, 0)).await?;
    // From here on the socket only receives what comes from there.
    socket.connect(server).await?;
    let pause = ErrorPause::default();
    Ok(UdpConnection { socket, pause })
}

/// A socket for one server, from a port of its own.
#[derive(Debug)]
pub struct UdpConnection {
    socket: UdpSocket,
    pause: ErrorPause,
}

impl Connection for UdpConnection {
    async fn receive(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let mut datagram = ReadBuf::new(buffer);
        let socket = &self.socket;
        receive(&mut self.pause, |context| {
            socket.poll_recv(context, &mut datagram)
        })
        .await?;
        Ok(datagram.filled().len())
    }

    async fn send(&mut self, datagram: &[u8]) -> io::Result<()> {
        // An error may be of an ICMP message about the datagram before. The system reports it in place
        // of sending this one, and only once.
        if self.socket.send(datagram).await.is_err() {
            self.socket.send(datagram).await?;
        }
        Ok(())
    }
}

impl UdpConnection {
    /// Sends a datagram without waiting, where that may be. If it fails the datagram is lost.
    #[cfg(feature = "dtls")]
    pub(crate) fn send_now(&self, datagram: &[u8]) {
        if self.socket.try_send(datagram).is_err() {
            let _ = self.socket.try_send(datagram);
        }
    }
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
    type Access = AllowAll;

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
            // For the IPv4 datagrams of such a socket too, as mapped addresses.
            SocketAddr::V6(_) => setsockopt(socket, sockopt::Ipv6RecvPacketInfo, &true)?,
        }
        Ok(())
    }

    pub async fn receive(socket: &UdpSocket, buffer: &mut [u8]) -> io::Result<(usize, UdpPeer)> {
        let mut control = cmsg_space!(libc::in6_pktinfo);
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
            let local = message.cmsgs()?.find_map(|control| match control {
                ControlMessageOwned::Ipv4PacketInfo(info) => {
                    let bits = u32::from_be(info.ipi_spec_dst.s_addr);
                    Some(IpAddr::V4(Ipv4Addr::from_bits(bits)))
                }
                ControlMessageOwned::Ipv6PacketInfo(info) => {
                    Some(IpAddr::V6(info.ipi6_addr.s6_addr.into()))
                }
                _ => None,
            });
            // Nothing can be sent from a multicast address.
            let local = local.filter(|local| !local.to_canonical().is_multicast());
            Ok((message.bytes, UdpPeer { address, local }))
        };
        socket.async_io(Interest::READABLE, receive).await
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
    use std::time::Duration;

    use tokio::time::{Instant, timeout};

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
        let mut connection = connect(address).await.unwrap();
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
