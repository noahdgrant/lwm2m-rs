use std::{fmt, io, time::Duration};

use lwm2m_client::objects::{Credentials, SecurityAccount};

#[cfg(feature = "dtls")]
use crate::{
    Certificate, CertificateKeyPair, DtlsConnection, DtlsConnector, DtlsError, PreSharedKey,
    RawKeyPair, RawPublicKey,
};
use crate::{Connection, Connector, UdpConnection, UdpConnector};

/// The port of a `coap` URI that has none (RFC 7252, section 6.1).
const COAP_PORT: u16 = 5683;

/// The port of a `coaps` URI that has none (RFC 7252, section 6.2).
#[cfg(feature = "dtls")]
const COAPS_PORT: u16 = 5684;

/// The resources of the Security object that have the keys (LwM2M Core 1.1, appendix E.1).
#[cfg(feature = "dtls")]
const PUBLIC_KEY_OR_IDENTITY: u16 = 3;
#[cfg(feature = "dtls")]
const SERVER_PUBLIC_KEY: u16 = 4;
#[cfg(feature = "dtls")]
const SECRET_KEY: u16 = 5;

/// Connects a client to a server that the device has an account of: an instance of the
/// [`Security`](lwm2m_client::objects::Security) object, which says where the server is and with
/// what credentials.
///
/// It takes `coap` URIs with [`Credentials::None`], and with the feature `dtls` also `coaps` URIs
/// with each of the others. The server has to show exactly the certificate that is in
/// [`Credentials::Certificate`]. A URI without security
/// never goes with a key, nor the other way round. An account has one kind of keys, and only that
/// one is used.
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
    /// not among those it takes, and when a key is malformed or is not that of the other. The error
    /// names the resource then.
    pub fn new(account: &SecurityAccount) -> Result<Self, UnsupportedAccount> {
        let unsupported = || UnsupportedAccount {
            uri: account.uri.clone(),
            resource: None,
        };
        #[cfg(feature = "dtls")]
        let wrong = |resource| {
            move |error| UnsupportedAccount {
                uri: account.uri.clone(),
                // A connector is given the server too, which may be what is wrong.
                resource: (!matches!(error, DtlsError::Server(_))).then_some(resource),
            }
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
                let key = PreSharedKey::new(key.clone()).map_err(wrong(SECRET_KEY))?;
                let connector = DtlsConnector::new(&server, identity.clone(), key);
                Kind::Dtls(connector.map_err(wrong(PUBLIC_KEY_OR_IDENTITY))?)
            }
            #[cfg(feature = "dtls")]
            Credentials::RawPublicKey {
                public_key,
                private_key,
                server_public_key,
            } if scheme.eq_ignore_ascii_case("coaps") => {
                let server = with_port(authority, COAPS_PORT);
                let public_key =
                    RawPublicKey::new(&public_key[..]).map_err(wrong(PUBLIC_KEY_OR_IDENTITY))?;
                let own =
                    RawKeyPair::new(public_key, &private_key[..]).map_err(wrong(SECRET_KEY))?;
                let server_public_key =
                    RawPublicKey::new(&server_public_key[..]).map_err(wrong(SERVER_PUBLIC_KEY))?;
                let connector = DtlsConnector::with_raw_public_key(&server, own, server_public_key);
                Kind::Dtls(connector.map_err(|_| unsupported())?)
            }
            #[cfg(feature = "dtls")]
            Credentials::Certificate {
                certificate,
                private_key,
                server_certificate,
            } if scheme.eq_ignore_ascii_case("coaps") => {
                let server = with_port(authority, COAPS_PORT);
                let certificate =
                    Certificate::new(&certificate[..]).map_err(wrong(PUBLIC_KEY_OR_IDENTITY))?;
                let own = CertificateKeyPair::new(certificate, &private_key[..])
                    .map_err(wrong(SECRET_KEY))?;
                let server_certificate =
                    Certificate::new(&server_certificate[..]).map_err(wrong(SERVER_PUBLIC_KEY))?;
                let connector = DtlsConnector::with_certificate(&server, own, server_certificate);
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
}

/// The server of an account cannot be reached here: its URI is malformed or of another scheme, the
/// credentials are not for it, or a key among them is of no use.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct UnsupportedAccount {
    /// The URI of the account.
    pub uri: String,
    /// The resource of the Security object (0) whose value is of no use, when it is one of the
    /// keys: 3 for the Public Key or Identity, 4 for the Server Public Key and 5 for the Secret
    /// Key. It is 5 too when that is not the private key of the public key or certificate in 3.
    pub resource: Option<u16>,
}

impl fmt::Display for UnsupportedAccount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "the server {:?} cannot be reached with these credentials",
            self.uri
        )?;
        match self.resource {
            Some(5) => f.write_str(
                ": the Secret Key (/0/x/5) is malformed, or not that of what is in /0/x/3",
            ),
            Some(resource) => write!(f, ": what is in /0/x/{resource} is malformed"),
            None => Ok(()),
        }
    }
}

impl std::error::Error for UnsupportedAccount {}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "dtls")]
    use crate::keys::{DEVICE, OTHER, SERVER, Template};

    fn is_supported(uri: &str, credentials: Credentials) -> bool {
        AccountConnector::new(&SecurityAccount::server(1, uri, credentials)).is_ok()
    }

    fn pre_shared_key(identity: &[u8], length: usize) -> Credentials {
        Credentials::PreSharedKey {
            identity: identity.to_vec(),
            key: vec![1; length],
        }
    }

    #[cfg(feature = "dtls")]
    fn raw_public_key(public_key: &[u8], private_key: &[u8], server: &[u8]) -> Credentials {
        Credentials::RawPublicKey {
            public_key: public_key.to_vec(),
            private_key: private_key.to_vec(),
            server_public_key: server.to_vec(),
        }
    }

    #[cfg(feature = "dtls")]
    fn certificate(certificate: &[u8], private_key: &[u8], server: &[u8]) -> Credentials {
        Credentials::Certificate {
            certificate: certificate.to_vec(),
            private_key: private_key.to_vec(),
            server_certificate: server.to_vec(),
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
        for (uri, credentials) in [
            ("coaps://localhost/rd", pre_shared_key(b"dev", 16)),
            ("coaps+tcp://localhost", pre_shared_key(b"dev", 16)),
            ("coaps://localhost", pre_shared_key(b"", 16)),
            ("coaps://localhost", pre_shared_key(b"dev", 0)),
            ("coaps://localhost", pre_shared_key(b"dev", 1000)),
        ] {
            assert!(
                !is_supported(uri, credentials.clone()),
                "{uri} {credentials:?}"
            );
        }
    }

    #[cfg(feature = "dtls")]
    #[test]
    fn an_account_with_raw_public_keys_is_supported_when_its_uri_is_secure() {
        let (public, private) = (DEVICE.public(), DEVICE.private());
        let right = raw_public_key(&public, &private, &SERVER.public());
        assert!(is_supported("coaps://localhost", right.clone()));
        assert!(is_supported("coaps://[::1]:1234/", right.clone()));
        assert!(!is_supported("coap://localhost", right.clone()));
        assert!(!is_supported("coaps://localhost/rd", right));
    }

    #[cfg(feature = "dtls")]
    #[test]
    fn an_account_with_certificates_is_supported_when_its_uri_is_secure() {
        let own = Template::new("device", &DEVICE).self_signed(&DEVICE);
        let server = Template::new("server", &SERVER).self_signed(&SERVER);
        let right = certificate(&own, &DEVICE.private(), &server);
        assert!(is_supported("coaps://localhost", right.clone()));
        assert!(is_supported("coaps://[::1]:1234/", right.clone()));
        assert!(!is_supported("coap://localhost", right));
    }

    #[cfg(feature = "dtls")]
    #[test]
    fn an_account_with_a_key_of_no_use_names_its_resource() {
        let resource = |uri, credentials: &Credentials| {
            let account = SecurityAccount::server(1, uri, credentials.clone());
            let error = AccountConnector::new(&account).unwrap_err();
            let named = error.resource.map(|resource| format!("/0/x/{resource}"));
            assert!(named.is_none_or(|named| error.to_string().contains(&named)));
            // No byte of a key is in the error: these would be there as numbers or in hex.
            assert!(!format!("{error:?} {error}").contains("48, 119"));
            assert!(!format!("{error:?} {error}").contains("3077"));
            error.resource
        };
        let (public, private) = (DEVICE.public(), DEVICE.private());
        let (server, ed25519) = (SERVER.public(), crate::keys::ed25519());
        for (expected, public, private, server) in [
            (3, &b""[..], &private[..], &server[..]),
            (3, &ed25519, &private, &server),
            (3, &public[..90], &private, &server),
            (5, &public, b"", &server),
            (5, &public, &private[..100], &server),
            // The two keys the wrong way round.
            (3, &private, &public, &server),
            // The private key of another.
            (5, &public, &OTHER.private(), &server),
            (4, &public, &private, b""),
            (4, &public, &private, &ed25519),
        ] {
            let credentials = raw_public_key(public, private, server);
            assert_eq!(resource("coaps://localhost", &credentials), Some(expected));
        }
        let certified = Template::new("device", &DEVICE).self_signed(&DEVICE);
        for (expected, own, private, server) in [
            (3, &b""[..], &private[..], &certified[..]),
            // A raw public key, which is not in a certificate.
            (3, &public, &private, &certified),
            (5, &certified, &OTHER.private(), &certified),
            (5, &certified, &private[..100], &certified),
            (4, &certified, &private, b""),
            (4, &certified, &private, &server),
        ] {
            let credentials = certificate(own, private, server);
            assert_eq!(resource("coaps://localhost", &credentials), Some(expected));
        }
        for (expected, identity, length) in [(3, &b""[..], 16), (5, b"dev", 0), (5, b"dev", 1000)] {
            let credentials = pre_shared_key(identity, length);
            assert_eq!(resource("coaps://localhost", &credentials), Some(expected));
        }
        // Nothing is wrong with the keys of these.
        for (uri, credentials) in [
            ("coaps://localhost:0", pre_shared_key(b"dev", 16)),
            (
                "coaps://localhost:0",
                raw_public_key(&public, &private, &server),
            ),
            ("coap://localhost", raw_public_key(b"", b"", b"")),
        ] {
            assert_eq!(resource(uri, &credentials), None);
        }
    }
}
