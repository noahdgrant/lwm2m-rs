//! What carries the datagrams.

use std::{
    error::Error,
    fmt::{self, Debug},
    future::Future,
    io,
};

use lwm2m_server::{Access, bootstrap};

/// The kind of the error with which a connection ends because the device has another address.
pub(crate) const NEW_ADDRESS: io::ErrorKind = io::ErrorKind::AddrNotAvailable;

/// The server has ended a DTLS session, or refused a handshake, with the alert of this number
/// (RFC 5246, section 7.2), such as 115 for an identity that it does not know.
///
/// It is inside the [`io::Error`] of the connection, where [`of`](Self::of) finds it. A transport of
/// your own can put it there too, with `io::Error::new`. An [`Endpoint`](crate::Endpoint) then acts
/// on it ([`lwm2m_client::endpoint::Endpoint::alert_received`]), and a [`Client`](crate::Client)
/// only notes it in its Server object.
///
/// It can also be a device that a server connects to (`DtlsHandle`).
///
/// Before a handshake is done anyone can forge one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Alert(pub u8);

impl Alert {
    /// The alert that is the reason for this error, if one is.
    pub fn of(error: &io::Error) -> Option<Self> {
        error.get_ref()?.downcast_ref().copied()
    }
}

impl fmt::Display for Alert {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "the other side ended the DTLS session with alert {}",
            self.0
        )
    }
}

impl Error for Alert {}

/// Makes a client's connections to its server.
pub trait Connector: Send + Sync + 'static {
    /// What it makes.
    type Connection: Connection;

    /// Makes a new connection, with nothing left of the one before: it finds the server's address
    /// again, and a secure transport does its handshake.
    ///
    /// It has to end, with an error if the server does not answer, which has the [`Alert`] if one
    /// came. The client then tries again when it next has something to send, which its
    /// retransmissions and [`Retry`](lwm2m_client::Retry) space out.
    fn connect(&self) -> impl Future<Output = io::Result<Self::Connection>> + Send;
}

/// A client's connection to its server. Dropping it closes it.
///
/// Over a secure transport it is one security context. When that ends the connection does too, and
/// the client registers again on the next (LwM2M Transport 1.1, section 6.4.3).
pub trait Connection: Send + 'static {
    /// Waits for the next datagram, puts it in `buffer` and returns its length.
    ///
    /// An error ends the connection. One that the next datagram may not have, such as that nobody
    /// listens at the server's port yet, is not to be returned: a Register that waits for its
    /// answer then fails, and the next one waits as [`Retry`](lwm2m_client::Retry) says.
    ///
    /// An error of the kind [`AddrNotAvailable`](io::ErrorKind::AddrNotAvailable) says that the
    /// device has another address than the server knows. Then a new connection is made at once, and
    /// what the client was doing starts again on it, as after [`Client::reconnect`](crate::Client::reconnect).
    ///
    /// The future is dropped and made again often, which must lose nothing. It is always polled
    /// while the connection is in use, so a transport with timers of its own runs them here.
    fn receive(&mut self, buffer: &mut [u8]) -> impl Future<Output = io::Result<usize>> + Send;

    /// Sends a datagram. If it fails the datagram is lost, as any can be.
    ///
    /// The driver does nothing else until this ends, not even for a time limit of its own. A
    /// transport that would have to wait long drops the datagram instead.
    fn send(&mut self, datagram: &[u8]) -> impl Future<Output = io::Result<()>> + Send;
}

/// Carries a server's datagrams, from and to all its clients.
pub trait ServerTransport: Send + 'static {
    /// Where a datagram came from. An answer goes back there.
    ///
    /// Over a secure transport it has the identity of the client, which
    /// [`Access`](lwm2m_server::Access) checks, and something that is new with each session, as
    /// [`lwm2m_server::Server`] says.
    type Peer: Clone + Debug + Ord + Send + Sync + 'static;

    /// Decides who may register and which endpoint asks to be bootstrapped, unless the application
    /// does ([`Server::new`](crate::Server::new),
    /// [`BootstrapServer::new`](crate::BootstrapServer::new)). Over a secure transport it ties the
    /// endpoint name to the identity (LwM2M Transport 1.1, section 5.2.6).
    type Access: Access<Self::Peer> + bootstrap::Access<Self::Peer> + Default + Send + 'static;

    /// Waits for the next datagram, puts it in `buffer`, and returns its length and where it came
    /// from.
    ///
    /// An error does not stop the server, which calls this again. What concerns one client alone,
    /// such as a handshake that failed, is not an error.
    ///
    /// The future is dropped and made again often, which must lose nothing. A transport with
    /// timers of its own runs them here.
    fn receive(
        &mut self,
        buffer: &mut [u8],
    ) -> impl Future<Output = io::Result<(usize, Self::Peer)>> + Send;

    /// Finds a client that the application names, and that may not have sent anything yet, so that
    /// the server can send to it first ([`BootstrapHandle::start`](crate::BootstrapHandle::start)).
    /// Gives the peer that its answers will come from.
    ///
    /// An error says that nothing can be sent to it. It may not wait for the client. By default the
    /// peer is taken as it is.
    fn find(&mut self, peer: Self::Peer) -> io::Result<Self::Peer> {
        Ok(peer)
    }

    /// Whether the server may start a bootstrap with this client, which [`find`](Self::find) gave. Over
    /// a secure transport each needs a session of its own (LwM2M 1.0.2, section 5.2.5), so it may not
    /// once a datagram was sent or received in this one. By default it always may, as is right without
    /// security.
    fn is_unused(&self, peer: &Self::Peer) -> bool {
        let _ = peer;
        true
    }

    /// Says that a bootstrap which the server has started with this client has failed, so that the
    /// client may not know. Over a secure transport its session cannot be used for another
    /// ([`is_unused`](Self::is_unused)): end it, and see that the client learns of that also when it
    /// hears nothing now, or it goes on waiting in it. By default nothing happens, as is right without
    /// security.
    fn give_up(&mut self, peer: &Self::Peer) {
        let _ = peer;
    }

    /// Sends a datagram. If it fails the datagram is lost, as any can be.
    ///
    /// The driver does nothing else until this ends, not even for a time limit of its own. A
    /// transport that would have to wait long drops the datagram instead.
    fn send(
        &mut self,
        to: &Self::Peer,
        datagram: &[u8],
    ) -> impl Future<Output = io::Result<()>> + Send;
}
