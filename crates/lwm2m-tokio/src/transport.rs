//! What carries the datagrams.

use std::{
    error::Error,
    fmt::{self, Debug},
    future::Future,
    io,
};

use lwm2m_core::{bootstrap::BootstrapRequest, registration::Register};
use lwm2m_server::{Access, Refusal, Registration, bootstrap};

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
        write!(f, "the server ended the DTLS session with alert {}", self.0)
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

    /// The host of the server's URI. When it is a name, each request of a [`Client`](crate::Client)
    /// carries it (RFC 7252, section 6.4), so that a server with several names at one address knows which
    /// one is meant. By default nothing says it.
    ///
    /// A connector that wraps another has to pass this on. An [`Endpoint`](crate::Endpoint) and a
    /// [`Bootstrap`](crate::Bootstrap) do not ask: they go by the URI of the account.
    fn server_host(&self) -> Option<&str> {
        None
    }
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

    /// Whether it is a security context, such as a DTLS session. By default it is not.
    ///
    /// An acknowledgement only counts in the one that the request went in (RFC 7252, section 9.1.1).
    /// So the client does not wait in a new one for a request that nobody acknowledged in the last,
    /// as it does without security ([`nstart`](lwm2m_core::exchange::Params::nstart)).
    ///
    /// A transport that has sessions and does not say so only has the client wait for longer than it
    /// has to. So one that wraps another has to pass this on. An [`Endpoint`](crate::Endpoint) does not
    /// ask: it goes by the URI of the account, where `coaps` has sessions.
    fn is_session(&self) -> bool {
        false
    }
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
    /// does. Over a secure transport it ties the endpoint name to the identity (LwM2M Transport 1.1,
    /// section 5.2.6).
    ///
    /// [`Server::new`](crate::Server::new) and [`BootstrapServer::new`](crate::BootstrapServer::new)
    /// use its `Default`. A transport that knows no identity has [`AccessNotChosen`] here, which has
    /// none, so that the application has to choose.
    type Access: Access<Self::Peer> + bootstrap::Access<Self::Peer> + Send + 'static;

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

/// An access that a transport brings with it: each with a `Default`. It only is there for what the
/// compiler says when there is none.
#[diagnostic::on_unimplemented(
    message = "this transport cannot check endpoint names, so the application has to choose",
    note = "use `with_access` in place of `new`, with a `NamesByAddress` or `AnyNameFromAnywhere` of `lwm2m-server`"
)]
pub trait FromTransport: Default {}

#[diagnostic::do_not_recommend]
impl<P: Default> FromTransport for P {}

/// Says that a transport cannot check endpoint names, as [`UdpServer`](crate::UdpServer) cannot. The
/// application then has to say which names it takes, with `with_access` of
/// [`Server`](crate::Server::with_access) and
/// [`BootstrapServer`](crate::BootstrapServer::with_access):
///
/// - [`NamesByAddress`](lwm2m_server::NamesByAddress) compares the name with what the network
///   authenticated, as the specification asks (LwM2M Transport 1.1, section 5.3).
/// - [`AnyNameFromAnywhere`](lwm2m_server::AnyNameFromAnywhere) checks nothing.
///
/// There is no value of this type, and it has no `Default`, so `new` of these two does not compile:
///
/// ```compile_fail,E0277
/// # async fn example() -> std::io::Result<()> {
/// let transport = lwm2m_tokio::UdpServer::bind("[::]:5683").await?;
/// let (server, driver) = lwm2m_tokio::Server::new(transport, Default::default());
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Copy, Debug)]
pub enum AccessNotChosen {}

impl<A> Access<A> for AccessNotChosen {
    fn register(&mut self, _: &A, _: &Register) -> Result<String, Refusal> {
        match *self {}
    }

    fn owns(&mut self, _: &A, _: &Registration<A>) -> bool {
        match *self {}
    }
}

impl<A> bootstrap::Access<A> for AccessNotChosen {
    fn endpoint(&mut self, _: &A, _: &BootstrapRequest) -> Result<String, Refusal> {
        match *self {}
    }
}
