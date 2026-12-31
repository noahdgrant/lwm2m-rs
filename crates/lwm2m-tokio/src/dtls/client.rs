use std::{collections::VecDeque, fmt, io, sync::Arc, time::Duration};

use tokio::time::{Instant, sleep_until};

use super::{
    DtlsError, MAX_IDENTITY, PreSharedKey,
    record::take_plain_fatal_alert,
    session::{Keys, MAX_DATAGRAM, Output, Session, configure, io_error},
};
use crate::{Alert, Connection, Connector, UdpConnection, UdpConnector, udp::copy};

/// The alert that says that the session is over (RFC 5246, section 7.2.1).
const CLOSE_NOTIFY: Alert = Alert(0);

/// Connects a client to its server over DTLS 1.2, with a pre-shared key.
///
/// Each connection starts with a full handshake, which has 60 seconds. A server that does not
/// know the identity, or has another key for it, may answer nothing at all, as
/// [`DtlsServer`](crate::DtlsServer) does: then it ends after that time. One that refuses with an
/// alert does not end it sooner, as anyone can forge that. The error then has the [`Alert`].
///
/// The cipher suites are TLS_PSK_WITH_AES_128_CCM_8, which every server has to support, and
/// TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256. The server has to support the Extended Master
/// Secret (RFC 7627).
pub struct DtlsConnector {
    pub(crate) udp: UdpConnector,
    config: Arc<dimpl::Config>,
}

impl fmt::Debug for DtlsConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DtlsConnector")
            .field("udp", &self.udp)
            .finish_non_exhaustive()
    }
}

impl DtlsConnector {
    /// `server` is as in [`UdpConnector::new`]. The port of LwM2M over DTLS is 5684.
    ///
    /// `identity` tells the server which key it is, and is sent without encryption. It has up to
    /// 1024 bytes, of which servers have to support 128. Most take text, and many want the name
    /// the client registers with.
    pub fn new(
        server: &str,
        identity: impl Into<Vec<u8>>,
        key: PreSharedKey,
    ) -> Result<Self, DtlsError> {
        let udp = UdpConnector::new(server)?;
        let identity = identity.into();
        if identity.is_empty() || identity.len() > MAX_IDENTITY {
            return Err(DtlsError::Identity);
        }
        let keys = Keys::new(move |_| Some(key.clone()));
        let config = configure()
            .with_psk_client(identity, Arc::new(keys))
            .build()
            .expect("the configuration does not depend on the parameters");
        let config = Arc::new(config);
        Ok(Self { udp, config })
    }

    /// How often a connection checks whether the device has another address: see
    /// [`UdpConnector::check_address`]. With another address the session ends, and the next one starts
    /// with a new handshake.
    pub fn check_address(self, every: Option<Duration>) -> Self {
        let udp = self.udp.check_address(every);
        Self { udp, ..self }
    }
}

impl Connector for DtlsConnector {
    type Connection = DtlsConnection;

    async fn connect(&self) -> io::Result<DtlsConnection> {
        let udp = self.udp.connect().await?;
        let now = Instant::now().into_std();
        let (session, output) = Session::client(self.config.clone(), now).map_err(io_error)?;
        let mut connection = DtlsConnection {
            udp,
            session,
            send: output.send.into(),
            received: VecDeque::new(),
            connected: false,
            closed: false,
            alert: None,
            buffer: vec![0; MAX_DATAGRAM],
        };
        while !connection.connected {
            let step = connection.step().await;
            step.map_err(|error| match connection.alert {
                Some(alert) if error.kind() == io::ErrorKind::TimedOut => {
                    io::Error::new(error.kind(), alert)
                }
                _ => error,
            })?;
        }
        connection.flush().await;
        Ok(connection)
    }

    fn server_host(&self) -> Option<&str> {
        self.udp.server_host()
    }
}

/// A DTLS session with one server. Dropping it tells the server that it is over.
pub struct DtlsConnection {
    udp: UdpConnection,
    session: Session,
    send: VecDeque<Vec<u8>>,
    received: VecDeque<Vec<u8>>,
    connected: bool,
    closed: bool,
    /// The last that came during the handshake and was not encrypted, so that it may be forged.
    alert: Option<Alert>,
    buffer: Vec<u8>,
}

impl fmt::Debug for DtlsConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DtlsConnection")
            .field("udp", &self.udp)
            .finish_non_exhaustive()
    }
}

impl DtlsConnection {
    /// Waits for something to happen to the session. It can be dropped and called again.
    async fn step(&mut self) -> io::Result<()> {
        self.flush().await;
        if self.closed {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                CLOSE_NOTIFY,
            ));
        }
        let output = tokio::select! {
            length = self.udp.receive(&mut self.buffer) => {
                let datagram = self.buffer.get(..length?).unwrap_or_default();
                // The library would end the handshake.
                let alert = take_plain_fatal_alert(datagram).filter(|_| !self.connected);
                let datagram = match &alert {
                    Some((alert, rest)) => {
                        self.alert = Some(Alert(*alert));
                        if rest.is_empty() {
                            return Ok(());
                        }
                        rest
                    }
                    None => datagram,
                };
                self.session.receive(datagram, Instant::now().into_std())
            }
            () = sleep_until(self.session.timeout.into()) => {
                self.session.handle_timeout(Instant::now().into_std())
            }
        };
        self.take(output.map_err(io_error)?);
        Ok(())
    }

    fn take(&mut self, output: Output) {
        self.send.extend(output.send);
        self.received.extend(output.received);
        self.connected |= output.connected;
        self.closed |= output.closed;
    }

    /// A datagram that is not sent is one that is lost.
    async fn flush(&mut self) {
        while let Some(datagram) = self.send.front() {
            let _ = self.udp.send(datagram).await;
            self.send.pop_front();
        }
    }
}

impl Connection for DtlsConnection {
    async fn receive(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        loop {
            if let Some(data) = self.received.pop_front() {
                return Ok(copy(&data, buffer));
            }
            self.step().await?;
        }
    }

    async fn send(&mut self, datagram: &[u8]) -> io::Result<()> {
        let output = self.session.send(datagram, Instant::now().into_std())?;
        self.take(output);
        self.flush().await;
        Ok(())
    }

    fn is_session(&self) -> bool {
        true
    }
}

impl Drop for DtlsConnection {
    fn drop(&mut self) {
        for datagram in self.session.close() {
            self.udp.send_now(&datagram);
        }
    }
}
