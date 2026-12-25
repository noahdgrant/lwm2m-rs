//! Plain UDP: nothing is encrypted, and nobody proves who they are.

use std::{
    fmt, io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::atomic::{AtomicUsize, Ordering},
};

use tokio::net::{ToSocketAddrs, UdpSocket, lookup_host};

use crate::{Connection, Connector, ServerTransport};

/// Connects a client to its server over UDP.
#[derive(Debug)]
pub struct UdpConnector {
    server: String,
    /// How many connections were tried.
    tried: AtomicUsize,
}

impl UdpConnector {
    /// `server` is a host name or an IP address, and a port, such as `leshan.example.com:5683` or
    /// `[2001:db8::1]:5683`.
    ///
    /// A name is resolved for each connection. When it has several addresses, each connection
    /// starts with the one after the last one's, as UDP does not say which of them answers.
    pub fn new(server: impl Into<String>) -> Self {
        Self {
            server: server.into(),
            tried: AtomicUsize::new(0),
        }
    }
}

impl Connector for UdpConnector {
    type Connection = UdpConnection;

    async fn connect(&self) -> io::Result<UdpConnection> {
        let mut addresses: Vec<SocketAddr> = lookup_host(&self.server).await?.collect();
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
    Ok(UdpConnection { socket })
}

/// A socket for one server, from a port of its own.
#[derive(Debug)]
pub struct UdpConnection {
    socket: UdpSocket,
}

impl Connection for UdpConnection {
    async fn receive(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        loop {
            match self.socket.recv(buffer).await {
                // An ICMP message about a datagram that was sent. The server may be back for the
                // next one.
                Err(error) if is_unreachable(error.kind()) => {}
                result => return result,
            }
        }
    }

    async fn send(&mut self, datagram: &[u8]) -> io::Result<()> {
        self.socket.send(datagram).await.map(drop)
    }
}

fn is_unreachable(error: io::ErrorKind) -> bool {
    matches!(
        error,
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::NetworkUnreachable
    )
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
}

/// A client of a [`UdpServer`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct UdpPeer {
    address: SocketAddr,
    /// The address of ours it sent to, where that is known.
    local: Option<IpAddr>,
}

impl UdpPeer {
    /// The client's address.
    pub fn address(&self) -> SocketAddr {
        self.address
    }
}

impl fmt::Display for UdpPeer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.address.fmt(f)
    }
}

impl ServerTransport for UdpServer {
    type Peer = UdpPeer;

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
        let send = || {
            sendmsg(
                socket.as_raw_fd(),
                &[IoSlice::new(datagram)],
                control.as_slice(),
                MsgFlags::empty(),
                Some(&address),
            )?;
            Ok(())
        };
        socket.async_io(Interest::WRITABLE, send).await
    }

    fn socket_address(address: &SockaddrStorage) -> Option<SocketAddr> {
        let v4 = address.as_sockaddr_in().map(|v4| SocketAddr::from(*v4));
        v4.or_else(|| address.as_sockaddr_in6().map(|v6| SocketAddr::from(*v6)))
    }
}
