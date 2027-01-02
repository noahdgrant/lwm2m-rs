//! What carries the datagrams.

use std::{
    error::Error,
    fmt::{self, Debug},
    future::Future,
    io,
};

use lwm2m_core::{
    bootstrap::BootstrapRequest,
    registration::{ProtocolVersion, Register},
};
use lwm2m_server::{Access, Refusal, Registration, bootstrap};
use tokio::time::Instant;

/// The kind of the error with which a connection ends because the device has another address.
pub(crate) const NEW_ADDRESS: io::ErrorKind = io::ErrorKind::AddrNotAvailable;

/// The server has sent the DTLS alert of this number (RFC 5246, section 7.2), such as 115 for an
/// identity that it does not know.
///
/// When it is why a session has ended, or a handshake has failed, it is inside the [`io::Error`] of
/// the connection, where [`of`](Self::of) finds it. A transport of your own can put it there too,
/// with `io::Error::new`. An [`Endpoint`](crate::Endpoint) then acts on it
/// ([`lwm2m_client::endpoint::Endpoint::alert_received`]), and a [`Client`](crate::Client) only
/// notes it in its Server object. One that ends nothing, such as a warning, comes from
/// [`Connection::receive_or_alert`].
///
/// It can also be a device that a server connects to (`DtlsHandle`).
///
/// Before a handshake is done anyone can forge one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Alert(pub u8);

impl Alert {
    /// The alert that is the reason for this error, if one is.
    pub fn of(error: &io::Error) -> Option<Self> {
        let inner = error.get_ref()?;
        match inner.downcast_ref::<Beside>() {
            Some(beside) => Self::of(&beside.error),
            None => inner.downcast_ref().copied(),
        }
    }

    /// The last alert that came before this error, if one did: the reason for it, or one that is only
    /// [`beside`](Self::beside) it.
    pub fn last_before(error: &io::Error) -> Option<Self> {
        let beside = error.get_ref()?.downcast_ref::<Beside>();
        beside.map(|beside| beside.alert).or(Self::of(error))
    }

    /// The same error, with this alert as the last that came before it, and not as the reason: an
    /// [`Endpoint`](crate::Endpoint) then has it in its Server object, and does not act on it.
    pub fn beside(self, error: io::Error) -> io::Error {
        io::Error::new(error.kind(), Beside { error, alert: self })
    }
}

/// An error, and an alert that is not the reason for it.
#[derive(Debug)]
struct Beside {
    error: io::Error,
    alert: Alert,
}

impl fmt::Display for Beside {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.error, f)
    }
}

impl Error for Beside {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.error)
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
    ///
    /// `version` is the one that the client registers or bootstraps as. A connector that is made of
    /// another one gives it that. Over DTLS two things depend on it: a client of LwM2M 1.0 needs
    /// the name of its server also in a certificate that it knows in full (LwM2M 1.0.2, section
    /// 7.1.9), and one of 1.1 ends a handshake after an alert, though anyone can forge that (LwM2M
    /// Transport 1.1, sections 5.2.8.3 and 5.2.9).
    fn connect(
        &self,
        version: ProtocolVersion,
    ) -> impl Future<Output = io::Result<Self::Connection>> + Send;

    /// The host of the server's URI. When it is a name, each request of a [`Client`](crate::Client)
    /// carries it (RFC 7252, section 6.4), so that a server with several names at one address knows which
    /// one is meant. By default nothing says it.
    ///
    /// A connector that wraps another has to pass this on. An [`Endpoint`](crate::Endpoint) and a
    /// [`Bootstrap`](crate::Bootstrap) do not ask: they go by the URI of the account.
    fn server_host(&self) -> Option<&str> {
        None
    }

    /// The whole URI of the server, for a connector that knows it, as an
    /// [`AccountConnector`](crate::AccountConnector) does. The requests carry its path and its query too
    /// then ([`lwm2m_client::Client::set_server_uri`]), and nothing asks for
    /// [`server_host`](Self::server_host).
    fn server_uri(&self) -> Option<&str> {
        None
    }

    /// Whether its connections have a security protocol that tells the server who the device is, such as
    /// DTLS. By default they do not, and a [`Client`](crate::Client) needs an endpoint name then, unless
    /// the [`server_uri`](Self::server_uri) is a `coaps` one ([`lwm2m_client::Client::set_secure`]).
    ///
    /// A connector that wraps another has to pass this on.
    fn is_secure(&self) -> bool {
        false
    }

    /// Takes over what an `earlier` connector of the same account has left for the next connection, such
    /// as a DTLS session to go on with, or which address of the server did not answer. An [`Endpoint`](crate::Endpoint) calls it, as it has a connector
    /// made for each connection. What belongs to another server or to other credentials must not be taken.
    /// By default nothing is.
    ///
    /// A connector that wraps another has to pass this on.
    fn go_on_from(&mut self, earlier: &Self)
    where
        Self: Sized,
    {
        let _ = earlier;
    }

    /// Forgets what there is for the next connection and is too old for that by now, such as a DTLS session
    /// after 24 hours (RFC 5246, appendix F.1.4). Gives when there is something to forget next. By default
    /// there never is.
    ///
    /// A [`Client`](crate::Client), an [`Endpoint`](crate::Endpoint) and a [`Bootstrap`](crate::Bootstrap)
    /// call it then, while they run. A connector that wraps another has to pass this on, and who uses a
    /// connector without these has to call it, or drop the connector.
    fn forget_old(&self) -> Option<Instant> {
        None
    }
}

/// What comes over a [`Connection`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Received {
    /// A datagram of this length.
    Datagram(usize),
    /// A DTLS alert that has not ended the connection.
    Alert(Alert),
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

    /// The same, and also gives the alerts of the server that end nothing, which the Server object
    /// then has (`/1/x/11`). The clients of this crate call this one.
    ///
    /// By default there are none. A connection that is made of another one has to pass this on, or
    /// they are lost. One with alerts of its own gives those of a handshake only once that is done, and
    /// of these only the last: anyone can forge them, as many as they like.
    fn receive_or_alert(
        &mut self,
        buffer: &mut [u8],
    ) -> impl Future<Output = io::Result<Received>> + Send {
        async { self.receive(buffer).await.map(Received::Datagram) }
    }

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

    /// Whether it is a security context that should be replaced, as its keys have protected about as
    /// much as they are good for (RFC 9325, section 4.4). Once this is so it stays so. By default it never
    /// is.
    ///
    /// The client then makes a new connection as soon as nothing is under way, and registers again. The
    /// one before is dropped for that, which has to tell the server. A transport that wraps another has
    /// to pass this on.
    fn is_worn(&self) -> bool {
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

    /// What a client has proved to be, so that it is the same in each of its sessions and of no other
    /// client: see [`lwm2m_server::Server::set_identity`]. By default no client has proved anything,
    /// as is right without security.
    fn identity(peer: &Self::Peer) -> Option<Vec<u8>> {
        let _ = peer;
        None
    }

    /// The most bytes of a message that the client can take in this session, if that is known: see
    /// [`lwm2m_server::Server::set_max_message`]. By default it is not, and the server has what its
    /// configuration says.
    fn max_message(peer: &Self::Peer) -> Option<usize> {
        let _ = peer;
        None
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
