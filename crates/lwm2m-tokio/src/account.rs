use std::{fmt, io, time::Duration};

use lwm2m_client::objects::{Credentials, SecurityAccount};

use crate::{Connection, Connector, UdpConnection, UdpConnector};
#[cfg(feature = "dtls")]
use crate::{DtlsConnection, DtlsConnector, PreSharedKey};

/// The port of a `coap` URI that has none (RFC 7252, section 6.1).
const COAP_PORT: u16 = 5683;

/// The port of a `coaps` URI that has none (RFC 7252, section 6.2).
#[cfg(feature = "dtls")]
const COAPS_PORT: u16 = 5684;

/// Connects a client to a server that the device has an account of: an instance of the
/// [`Security`](lwm2m_client::objects::Security) object, which says where the server is and with
/// what credentials.
///
/// It takes `coap` URIs with [`Credentials::None`], and with the feature `dtls` also `coaps` URIs
/// with [`Credentials::PreSharedKey`]. A URI without security never goes with a key, nor the other
/// way round.
#[derive(Debug)]
pub struct AccountConnector(Kind);

#[derive(Debug)]
enum Kind {
    Udp(UdpConnector),
    #[cfg(feature = "dtls")]
    Dtls(DtlsConnector),
}

impl AccountConnector {
    /// The connector for an account. It is an error when the URI, or the credentials for it, are
    /// not among those it takes.
    pub fn new(account: &SecurityAccount) -> Result<Self, UnsupportedAccount> {
        let unsupported = || UnsupportedAccount {
            uri: account.uri.clone(),
        };
        let (scheme, rest) = account.uri.split_once("://").ok_or_else(unsupported)?;
        // An empty path is the same as none.
        let authority = rest.strip_suffix('/').unwrap_or(rest);
        if authority.contains(['/', '?', '#', '@', '%']) {
            return Err(unsupported());
        }
        let kind = match &account.credentials {
            Credentials::None if scheme.eq_ignore_ascii_case("coap") => {
                let server = with_port(authority, COAP_PORT);
                Kind::Udp(UdpConnector::new(&server).map_err(|_| unsupported())?)
            }
            #[cfg(feature = "dtls")]
            Credentials::PreSharedKey { identity, key } if scheme.eq_ignore_ascii_case("coaps") => {
                let server = with_port(authority, COAPS_PORT);
                let key = PreSharedKey::new(key.clone()).map_err(|_| unsupported())?;
                let connector = DtlsConnector::new(&server, identity.clone(), key);
                Kind::Dtls(connector.map_err(|_| unsupported())?)
            }
            _ => return Err(unsupported()),
        };
        Ok(Self(kind))
    }

    /// How often a connection checks whether the device has another address: see
    /// [`UdpConnector::check_address`].
    pub fn check_address(self, every: Option<Duration>) -> Self {
        Self(match self.0 {
            Kind::Udp(connector) => Kind::Udp(connector.check_address(every)),
            #[cfg(feature = "dtls")]
            Kind::Dtls(connector) => Kind::Dtls(connector.check_address(every)),
        })
    }
}

/// The host and the port of a URI's authority, with this port when it has none.
fn with_port(authority: &str, port: u16) -> String {
    let host_end = authority.rfind(']').map_or(0, |end| end + 1);
    let after = authority.get(host_end..).unwrap_or_default();
    match after.split_once(':') {
        None => format!("{authority}:{port}"),
        Some((_, "")) => format!("{authority}{port}"),
        Some(_) => authority.to_owned(),
    }
}

impl Connector for AccountConnector {
    type Connection = AccountConnection;

    async fn connect(&self) -> io::Result<AccountConnection> {
        Ok(AccountConnection(match &self.0 {
            Kind::Udp(connector) => Carrier::Udp(connector.connect().await?),
            #[cfg(feature = "dtls")]
            Kind::Dtls(connector) => Carrier::Dtls(Box::new(connector.connect().await?)),
        }))
    }

    fn server_host(&self) -> Option<&str> {
        match &self.0 {
            Kind::Udp(connector) => connector.server_host(),
            #[cfg(feature = "dtls")]
            Kind::Dtls(connector) => connector.server_host(),
        }
    }
}

/// What an [`AccountConnector`] makes.
#[derive(Debug)]
pub struct AccountConnection(Carrier);

#[derive(Debug)]
enum Carrier {
    Udp(UdpConnection),
    #[cfg(feature = "dtls")]
    Dtls(Box<DtlsConnection>),
}

impl Connection for AccountConnection {
    async fn receive(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match &mut self.0 {
            Carrier::Udp(connection) => connection.receive(buffer).await,
            #[cfg(feature = "dtls")]
            Carrier::Dtls(connection) => connection.receive(buffer).await,
        }
    }

    async fn send(&mut self, datagram: &[u8]) -> io::Result<()> {
        match &mut self.0 {
            Carrier::Udp(connection) => connection.send(datagram).await,
            #[cfg(feature = "dtls")]
            Carrier::Dtls(connection) => connection.send(datagram).await,
        }
    }

    fn is_session(&self) -> bool {
        match &self.0 {
            Carrier::Udp(connection) => connection.is_session(),
            #[cfg(feature = "dtls")]
            Carrier::Dtls(connection) => connection.is_session(),
        }
    }
}

/// The server of an account cannot be reached here: its URI is malformed or of another scheme, or
/// the credentials are not for it.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct UnsupportedAccount {
    /// The URI of the account.
    pub uri: String,
}

impl fmt::Display for UnsupportedAccount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "the server {:?} cannot be reached with these credentials",
            self.uri
        )
    }
}

impl std::error::Error for UnsupportedAccount {}

#[cfg(test)]
mod tests {
    use super::*;

    fn is_supported(uri: &str, credentials: Credentials) -> bool {
        AccountConnector::new(&SecurityAccount::server(1, uri, credentials)).is_ok()
    }

    fn pre_shared_key(identity: &[u8], length: usize) -> Credentials {
        Credentials::PreSharedKey {
            identity: identity.to_vec(),
            key: vec![1; length],
        }
    }

    fn raw_public_key() -> Credentials {
        Credentials::RawPublicKey {
            public_key: vec![1; 91],
            private_key: vec![2; 121],
            server_public_key: vec![3; 91],
        }
    }

    fn certificate() -> Credentials {
        Credentials::Certificate {
            certificate: vec![1; 300],
            private_key: vec![2; 121],
            server_certificate: vec![3; 300],
        }
    }

    #[test]
    fn the_port_of_a_uri_may_be_left_out() {
        for (authority, expected) in [
            ("example.com", "example.com:5683"),
            ("example.com:", "example.com:5683"),
            ("example.com:1234", "example.com:1234"),
            ("[::1]", "[::1]:5683"),
            ("[::1]:1234", "[::1]:1234"),
        ] {
            assert_eq!(with_port(authority, COAP_PORT), expected);
        }
    }

    #[test]
    fn how_often_the_address_is_checked_goes_to_the_connector() {
        let every = Some(Duration::from_secs(7));
        let connector = |uri, credentials| {
            let account = SecurityAccount::server(1, uri, credentials);
            let connector = AccountConnector::new(&account).unwrap();
            connector.check_address(every)
        };
        let udp = connector("coap://localhost", Credentials::None);
        assert!(matches!(udp.0, Kind::Udp(udp) if udp.check_every == every));
        #[cfg(feature = "dtls")]
        {
            let dtls = connector("coaps://localhost", pre_shared_key(b"dev", 16));
            assert!(matches!(dtls.0, Kind::Dtls(dtls) if dtls.udp.check_every == every));
        }
    }

    #[test]
    fn an_account_is_supported_when_its_uri_and_credentials_go_together() {
        for uri in ["coap://localhost", "COAP://127.0.0.1:1234/", "coap://[::1]"] {
            assert!(is_supported(uri, Credentials::None), "{uri}");
        }
        for uri in [
            "",
            "localhost",
            "coap://",
            "coap://localhost:0",
            "coap://localhost/rd",
            "coap://localhost?a",
            "coap://localhost#a",
            "coap://me@localhost",
            "coap://::1",
            "coaps://localhost",
            "coap+tcp://localhost",
        ] {
            assert!(!is_supported(uri, Credentials::None), "{uri}");
        }
        assert!(!is_supported(
            "coap://localhost",
            pre_shared_key(b"dev", 16)
        ));
    }

    #[test]
    fn an_account_with_a_key_is_supported_when_its_uri_is_secure() {
        for uri in [
            "coaps://localhost",
            "COAPS://127.0.0.1:1234/",
            "coaps://[::1]",
        ] {
            let supported = is_supported(uri, pre_shared_key(b"dev", 16));
            assert_eq!(supported, cfg!(feature = "dtls"), "{uri}");
        }
        // The port that it has with none in the URI (RFC 7252, section 6.2).
        #[cfg(feature = "dtls")]
        {
            let credentials = pre_shared_key(b"dev", 16);
            let account = SecurityAccount::server(1, "coaps://localhost", credentials);
            let connector = AccountConnector::new(&account).unwrap();
            assert!(format!("{connector:?}").contains("port: 5684"));
        }
        for (uri, credentials) in [
            ("coaps://localhost/rd", pre_shared_key(b"dev", 16)),
            ("coaps+tcp://localhost", pre_shared_key(b"dev", 16)),
            ("coaps://localhost", pre_shared_key(b"", 16)),
            ("coaps://localhost", pre_shared_key(b"dev", 0)),
            ("coaps://localhost", pre_shared_key(b"dev", 1000)),
            // These are in the Security object, and DTLS does not have them.
            ("coaps://localhost", raw_public_key()),
            ("coaps://localhost", certificate()),
            ("coap://localhost", raw_public_key()),
            ("coap://localhost", certificate()),
        ] {
            assert!(
                !is_supported(uri, credentials.clone()),
                "{uri} {credentials:?}"
            );
        }
    }
}
