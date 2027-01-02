use std::{fmt, io, time::Duration};

use lwm2m_client::{
    ServerUri,
    objects::{Credentials, SecurityAccount},
};
use lwm2m_core::registration::ProtocolVersion;

#[cfg(feature = "dtls")]
use crate::{
    Certificate, CertificateChecks, CertificateKeyPair, CertificateUrl, CertificateUsage,
    DtlsConnection, DtlsConnector, DtlsError, HandshakeParams, MaxFragmentLength, PreSharedKey,
    RawKeyPair, RawPublicKey, ServerCertificate, dtls::Stored,
};
use crate::{Connection, Connector, Received, UdpConnection, UdpConnector};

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

/// And those that say more of how a server is checked.
#[cfg(feature = "dtls")]
const SNI: u16 = 14;
#[cfg(feature = "dtls")]
const CERTIFICATE_USAGE: u16 = 15;
#[cfg(feature = "dtls")]
const CIPHER_SUITES: u16 = 16;

/// Connects a client to a server that the device has an account of: an instance of the
/// [`Security`](lwm2m_client::objects::Security) object, which says where the server is and with
/// what credentials.
///
/// It takes `coap` URIs with [`Credentials::None`], and with the feature `dtls` also `coaps` URIs
/// with each of the others. A URI without security never goes with a key, nor the other way round.
/// An account has one kind of keys, and only that one is used.
///
/// The server of [`Credentials::Certificate`] is checked as the account says (LwM2M Transport 1.1,
/// section 5.2.8.7). By default it has to show exactly the certificate that is there, and for a
/// client of LwM2M 1.0 that also has to have the name of the server
/// ([`connect`](Connector::connect)).
///
/// The name in SNI (`/0/x/14`) is what the server is asked for, with every kind of credentials (LwM2M
/// Core 1.1, appendix E.1). An IP address is no name to ask for (RFC 6066, section 3), so nothing is
/// asked for then, and anything else that is not a DNS name is an error. Without SNI the host in the URI
/// is asked for with certificates only, if it is a DNS name (LwM2M Transport 1.1, section 5.2.8.3).
/// **Anyone on the way can read the name**, and so learns which server the device connects to: leave
/// SNI out where a server with a pre-shared key or raw public keys does not need it. RFC 7252, section
/// 9.1.3, says that devices should support it, so that a host with several servers knows which keys to
/// use. But LwM2M asks for it with certificates only, so the host in the URI is not given away with the
/// others: a server that needs it has its name in the account.
///
/// **An account with a pre-shared key whose SNI is neither a DNS name nor an IP address worked in version
/// 0.1.0**, which did not look at it. It is an error now, also when it is stored on a device from before.
#[derive(Debug)]
pub struct AccountConnector(
    Kind,
    /// The URI.
    String,
);

#[derive(Debug)]
enum Kind {
    Udp(UdpConnector),
    #[cfg(feature = "dtls")]
    Dtls(Box<DtlsConnector>),
}

impl AccountConnector {
    /// The connector for an account. It is an error when the URI, or the credentials for it, are
    /// not among those it takes, and when a key is malformed or is not that of the other. The error
    /// names the resource then.
    ///
    /// Certificates are checked with the time of the system. An account whose certificate usage needs
    /// an authority that is trusted in any case is an error here.
    #[cfg_attr(
        feature = "dtls",
        doc = "[`with_checks`](Self::with_checks) is for the rest."
    )]
    pub fn new(account: &SecurityAccount) -> Result<Self, UnsupportedAccount> {
        #[cfg(feature = "dtls")]
        return Self::with_checks(account, &CertificateChecks::new());
        #[cfg(not(feature = "dtls"))]
        Self::make(account)
    }

    /// The same with another clock, or with authorities that are trusted in any case, for an account
    /// with certificates.
    #[cfg(feature = "dtls")]
    pub fn with_checks(
        account: &SecurityAccount,
        checks: &CertificateChecks,
    ) -> Result<Self, UnsupportedAccount> {
        Self::make(account, checks)
    }

    fn make(
        account: &SecurityAccount,
        #[cfg(feature = "dtls")] checks: &CertificateChecks,
    ) -> Result<Self, UnsupportedAccount> {
        let unsupported = || UnsupportedAccount {
            uri: account.uri.clone(),
            resource: None,
        };
        #[cfg(feature = "dtls")]
        let wrong = |resource| {
            move |error| UnsupportedAccount {
                uri: account.uri.clone(),
                // A connector is given the server too, which may be what is wrong.
                resource: match error {
                    DtlsError::Server(_) => None,
                    // The private key is given with it, and is right.
                    DtlsError::CompressedKey | DtlsError::KeyUsage => Some(PUBLIC_KEY_OR_IDENTITY),
                    _ => Some(resource),
                },
            }
        };
        let uri = ServerUri::parse(&account.uri).ok_or_else(unsupported)?;
        let scheme = uri.scheme;
        let kind = match &account.credentials {
            Credentials::None if scheme.eq_ignore_ascii_case("coap") => {
                let server = host_and_port(&uri, COAP_PORT);
                Kind::Udp(UdpConnector::new(&server).map_err(|_| unsupported())?)
            }
            #[cfg(feature = "dtls")]
            Credentials::PreSharedKey { identity, key } if scheme.eq_ignore_ascii_case("coaps") => {
                let server = host_and_port(&uri, COAPS_PORT);
                let key = PreSharedKey::new(key.clone()).map_err(wrong(SECRET_KEY))?;
                let connector = DtlsConnector::new(&server, identity.clone(), key);
                let connector = connector.map_err(wrong(PUBLIC_KEY_OR_IDENTITY))?;
                Kind::Dtls(with_options(connector, account)?)
            }
            #[cfg(feature = "dtls")]
            Credentials::RawPublicKey {
                public_key,
                private_key,
                server_public_key,
            } if scheme.eq_ignore_ascii_case("coaps") => {
                let server = host_and_port(&uri, COAPS_PORT);
                let public_key =
                    RawPublicKey::new(&public_key[..]).map_err(wrong(PUBLIC_KEY_OR_IDENTITY))?;
                let own =
                    RawKeyPair::new(public_key, &private_key[..]).map_err(wrong(SECRET_KEY))?;
                // The others are about who has signed a certificate.
                if account.handshake.usage != CertificateUsage::DomainIssuedCertificate {
                    return Err(wrong(CERTIFICATE_USAGE)(DtlsError::PublicKey));
                }
                let matching = account.handshake.matching;
                let stored = Stored::new(matching, server_public_key.clone());
                let stored = stored.map_err(wrong(SERVER_PUBLIC_KEY))?;
                if matches!(stored, Stored::Certificate(_)) {
                    return Err(wrong(SERVER_PUBLIC_KEY)(DtlsError::PublicKey));
                }
                let connector = DtlsConnector::with_stored_public_key(&server, own, stored);
                let connector = connector.map_err(|_| unsupported())?;
                Kind::Dtls(with_options(connector, account)?)
            }
            #[cfg(feature = "dtls")]
            Credentials::Certificate {
                certificate,
                private_key,
                server_certificate,
            } if scheme.eq_ignore_ascii_case("coaps") => {
                let server = host_and_port(&uri, COAPS_PORT);
                let certificate =
                    Certificate::new(&certificate[..]).map_err(wrong(PUBLIC_KEY_OR_IDENTITY))?;
                let own = CertificateKeyPair::new(certificate, &private_key[..])
                    .map_err(wrong(SECRET_KEY))?;
                let options = &account.handshake;
                let expected = ServerCertificate::new(
                    options.usage,
                    options.matching,
                    server_certificate.clone(),
                );
                let expected = expected
                    .map_err(wrong(SERVER_PUBLIC_KEY))?
                    .with_checks(checks.clone());
                let connector = DtlsConnector::with_certificate(&server, own, expected);
                let connector = connector.map_err(wrong(CERTIFICATE_USAGE))?;
                Kind::Dtls(with_options(connector, account)?)
            }
            _ => return Err(unsupported()),
        };
        Ok(Self(kind, account.uri.clone()))
    }

    /// How often a connection checks whether the device has another address: see
    /// [`UdpConnector::check_address`].
    pub fn check_address(self, every: Option<Duration>) -> Self {
        Self(
            match self.0 {
                Kind::Udp(connector) => Kind::Udp(connector.check_address(every)),
                #[cfg(feature = "dtls")]
                Kind::Dtls(connector) => Kind::Dtls(Box::new(connector.check_address(every))),
            },
            self.1,
        )
    }

    /// Has a DTLS handshake go on after an alert that ends it and that anyone could have forged,
    /// which can keep the device from ever registering: see [`DtlsConnector::outlast_alerts`].
    /// Without DTLS it changes nothing.
    #[cfg(feature = "dtls")]
    pub fn outlast_alerts(self) -> Self {
        Self(
            match self.0 {
                Kind::Udp(connector) => Kind::Udp(connector),
                Kind::Dtls(connector) => Kind::Dtls(Box::new(connector.outlast_alerts())),
            },
            self.1,
        )
    }

    /// Asks the server for small records: see [`DtlsConnector::with_max_fragment_length`], also for what
    /// else has to be set then. Without DTLS it changes nothing.
    #[cfg(feature = "dtls")]
    pub fn with_max_fragment_length(self, size: MaxFragmentLength) -> Self {
        Self(
            match self.0 {
                Kind::Udp(connector) => Kind::Udp(connector),
                Kind::Dtls(connector) => {
                    Kind::Dtls(Box::new(connector.with_max_fragment_length(size)))
                }
            },
            self.1,
        )
    }

    /// How a DTLS handshake goes over the network: see [`DtlsConnector::with_handshake`]. Without DTLS it
    /// changes nothing.
    #[cfg(feature = "dtls")]
    pub fn with_handshake(self, handshake: HandshakeParams) -> Self {
        Self(
            match self.0 {
                Kind::Udp(connector) => Kind::Udp(connector),
                Kind::Dtls(connector) => Kind::Dtls(Box::new(connector.with_handshake(handshake))),
            },
            self.1,
        )
    }

    /// Lets a server get the certificate of the device from this URL: see
    /// [`DtlsConnector::with_certificate_url`]. Without a certificate it changes nothing.
    #[cfg(feature = "dtls")]
    pub fn with_certificate_url(self, url: CertificateUrl) -> Self {
        Self(
            match self.0 {
                Kind::Udp(connector) => Kind::Udp(connector),
                Kind::Dtls(connector) => Kind::Dtls(Box::new(connector.with_certificate_url(url))),
            },
            self.1,
        )
    }

    /// Has each connection over DTLS start with a full handshake: see
    /// [`DtlsConnector::without_resumption`]. Without DTLS it changes nothing.
    #[cfg(feature = "dtls")]
    pub fn without_resumption(self) -> Self {
        Self(
            match self.0 {
                Kind::Udp(connector) => Kind::Udp(connector),
                Kind::Dtls(connector) => Kind::Dtls(Box::new(connector.without_resumption())),
            },
            self.1,
        )
    }

    /// Has the device never tell its server which certificates of it the device has: see
    /// [`DtlsConnector::without_cached_certificates`]. Without a certificate it changes nothing.
    #[cfg(feature = "dtls")]
    pub fn without_cached_certificates(self) -> Self {
        Self(
            match self.0 {
                Kind::Udp(connector) => Kind::Udp(connector),
                Kind::Dtls(connector) => {
                    Kind::Dtls(Box::new(connector.without_cached_certificates()))
                }
            },
            self.1,
        )
    }
}

#[cfg(all(test, target_os = "linux"))]
impl AccountConnector {
    /// The name in the URI then stands for these addresses. It is for plain UDP.
    pub(crate) fn resolved_to(self, addresses: &[std::net::SocketAddr]) -> Self {
        let kind = match self.0 {
            Kind::Udp(connector) => Kind::Udp(connector.resolved_to(addresses)),
            #[cfg(feature = "dtls")]
            Kind::Dtls(connector) => Kind::Dtls(connector),
        };
        Self(kind, self.1)
    }
}

#[cfg(feature = "dtls")]
impl AccountConnector {
    /// What there is for a server with DTLS.
    pub(crate) fn into_dtls(self) -> Option<DtlsConnector> {
        match self.0 {
            Kind::Udp(_) => None,
            Kind::Dtls(connector) => Some(*connector),
        }
    }
}

/// The connector with the name and the only cipher suites that the account has, if it has any.
#[cfg(feature = "dtls")]
fn with_options(
    mut connector: DtlsConnector,
    account: &SecurityAccount,
) -> Result<Box<DtlsConnector>, UnsupportedAccount> {
    let wrong = |resource| {
        move |_| UnsupportedAccount {
            uri: account.uri.clone(),
            resource: Some(resource),
        }
    };
    let options = &account.handshake;
    if let Some(name) = &options.server_name {
        connector = connector.with_server_name(name).map_err(wrong(SNI))?;
    }
    if !options.cipher_suites.is_empty() {
        let limited = connector.with_cipher_suites(&options.cipher_suites);
        connector = limited.map_err(wrong(CIPHER_SUITES))?;
    }
    Ok(Box::new(connector))
}

/// The host and the port of a URI, with this port when it has none.
fn host_and_port(uri: &ServerUri<'_>, port: u16) -> String {
    let port = uri.port.unwrap_or(port);
    match &uri.host {
        host if host.contains(':') => format!("[{host}]:{port}"),
        host => format!("{host}:{port}"),
    }
}

impl Connector for AccountConnector {
    type Connection = AccountConnection;

    async fn connect(&self, version: ProtocolVersion) -> io::Result<AccountConnection> {
        Ok(AccountConnection(match &self.0 {
            Kind::Udp(connector) => Carrier::Udp(connector.connect(version).await?),
            #[cfg(feature = "dtls")]
            Kind::Dtls(connector) => Carrier::Dtls(Box::new(connector.connect(version).await?)),
        }))
    }

    fn server_host(&self) -> Option<&str> {
        match &self.0 {
            Kind::Udp(connector) => connector.server_host(),
            #[cfg(feature = "dtls")]
            Kind::Dtls(connector) => connector.server_host(),
        }
    }

    fn server_uri(&self) -> Option<&str> {
        Some(&self.1)
    }

    fn is_secure(&self) -> bool {
        match &self.0 {
            Kind::Udp(connector) => connector.is_secure(),
            #[cfg(feature = "dtls")]
            Kind::Dtls(connector) => connector.is_secure(),
        }
    }

    fn go_on_from(&mut self, earlier: &Self) {
        match (&mut self.0, &earlier.0) {
            (Kind::Udp(connector), Kind::Udp(earlier)) => connector.go_on_from(earlier),
            #[cfg(feature = "dtls")]
            (Kind::Dtls(connector), Kind::Dtls(earlier)) => connector.go_on_from(earlier),
            #[cfg(feature = "dtls")]
            _ => {}
        }
    }

    #[cfg(feature = "dtls")]
    fn forget_old(&self) -> Option<tokio::time::Instant> {
        match &self.0 {
            Kind::Udp(connector) => connector.forget_old(),
            Kind::Dtls(connector) => connector.forget_old(),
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

    async fn receive_or_alert(&mut self, buffer: &mut [u8]) -> io::Result<Received> {
        match &mut self.0 {
            Carrier::Udp(connection) => connection.receive_or_alert(buffer).await,
            #[cfg(feature = "dtls")]
            Carrier::Dtls(connection) => connection.receive_or_alert(buffer).await,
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

    fn is_worn(&self) -> bool {
        match &self.0 {
            Carrier::Udp(connection) => connection.is_worn(),
            #[cfg(feature = "dtls")]
            Carrier::Dtls(connection) => connection.is_worn(),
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
    /// Key. It is 5 too when that is not the private key of the public key or certificate in 3, and 4
    /// when that should be of an authority and is not.
    ///
    /// It can also be 14 for an SNI that is neither a DNS name nor an IP address, 15 for a Certificate Usage that needs an authority that is
    /// trusted in any case, when there is none, or that is not for raw public keys, and 16 when none
    /// of the cipher suites is there.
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
            Some(15) => f.write_str(
                ": the Certificate Usage (/0/x/15) is not for raw public keys, or needs an authority \
                 that is trusted in any case",
            ),
            Some(16) => f.write_str(": none of the cipher suites in /0/x/16 is there"),
            Some(resource) => write!(f, ": what is in /0/x/{resource} is of no use"),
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
    #[cfg(feature = "dtls")]
    use lwm2m_client::objects::{HandshakeOptions, Matching};
    #[cfg(feature = "dtls")]
    use sha2::{Digest, Sha256};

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
            let uri = format!("coap://{authority}");
            let uri = ServerUri::parse(&uri).unwrap();
            assert_eq!(host_and_port(&uri, COAP_PORT), expected);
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
        for uri in [
            "coap://localhost",
            "COAP://127.0.0.1:1234/",
            "coap://[::1]",
            "coap://local%68ost/a?b",
        ] {
            assert!(is_supported(uri, Credentials::None), "{uri}");
        }
        for uri in [
            "",
            "localhost",
            "coap://",
            "coap://localhost:0",
            "coap://localhost/%",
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
            ("coaps://localhost/%", pre_shared_key(b"dev", 16)),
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
        assert!(!is_supported("coaps://localhost/%", right));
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
        // DTLS 1.2 does not have a compressed point, and the private key is right.
        let compressed = DEVICE.compressed();
        let credentials = raw_public_key(&compressed, &private, &server);
        assert_eq!(resource("coaps://localhost", &credentials), Some(3));
        let certified = Template::new("device", &DEVICE).self_signed(&DEVICE);
        let compressed = Template::new("device", &DEVICE).with_public_key(compressed);
        for (expected, own, private, server) in [
            (
                3,
                &compressed.self_signed(&DEVICE)[..],
                &private[..],
                &certified[..],
            ),
            (3, &b""[..], &private[..], &certified[..]),
            // A raw public key, which is not in a certificate.
            (3, &public, &private, &certified),
            (5, &certified, &OTHER.private(), &certified),
            (5, &certified, &private[..100], &certified),
            (4, &certified, &private, b""),
            (4, &certified, &private, &ed25519),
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

    /// The resource that an account with these options is refused for, on a device that trusts
    /// `authority` in any case.
    #[cfg(feature = "dtls")]
    fn refused(
        credentials: &Credentials,
        authority: Option<&Certificate>,
        change: impl Fn(&mut HandshakeOptions),
    ) -> Option<u16> {
        let mut checks = CertificateChecks::new();
        if let Some(authority) = authority {
            checks = checks.with_authority(authority.clone()).unwrap();
        }
        let mut account = SecurityAccount::server(1, "coaps://localhost", credentials.clone());
        change(&mut account.handshake);
        let error = AccountConnector::with_checks(&account, &checks).err()?;
        Some(error.resource.expect("a resource"))
    }

    #[cfg(feature = "dtls")]
    #[test]
    fn an_account_says_how_the_certificate_of_its_server_is_checked() {
        use CertificateUsage::*;

        let own = Template::new("device", &DEVICE).self_signed(&DEVICE);
        let server = Template::new("localhost", &SERVER).self_signed(&SERVER);
        let authority = Template::new("root", &OTHER).authority();
        let authority = authority.self_signed(&OTHER);
        let trusted = Certificate::new(&authority[..]).unwrap();
        let with = |stored: &[u8]| certificate(&own, &DEVICE.private(), stored);

        // These two need an authority that the account does not have.
        for (usage, stored) in [
            (CaConstraint, &authority),
            (ServiceCertificateConstraint, &server),
        ] {
            let change = |options: &mut HandshakeOptions| options.usage = usage;
            assert_eq!(refused(&with(stored), None, change), Some(15));
            assert_eq!(refused(&with(stored), Some(&trusted), change), None);
        }
        let anchor = |options: &mut HandshakeOptions| options.usage = TrustAnchorAssertion;
        assert_eq!(refused(&with(&authority), None, anchor), None);
        assert_eq!(refused(&with(&OTHER.public()), None, anchor), None);
        // This one can sign for nobody.
        assert_eq!(refused(&with(&server), None, anchor), Some(4));

        let hashed = |options: &mut HandshakeOptions| options.matching = Matching::Sha256;
        let hash = Sha256::digest(&server).to_vec();
        assert_eq!(refused(&with(&hash), None, hashed), None);
        assert_eq!(refused(&with(&hash[1..]), None, hashed), Some(4));
        assert_eq!(refused(&with(&hash), None, |_| ()), Some(4));

        for (name, expected) in [("lwm2m.example.com", None), ("two words", Some(14))] {
            let named = |options: &mut HandshakeOptions| options.server_name = Some(name.into());
            assert_eq!(refused(&with(&server), None, named), expected, "{name}");
        }
    }

    #[cfg(feature = "dtls")]
    #[test]
    fn an_account_with_raw_public_keys_can_have_the_hash_of_its_servers() {
        let with = |server: &[u8]| raw_public_key(&DEVICE.public(), &DEVICE.private(), server);
        let hashed = |options: &mut HandshakeOptions| options.matching = Matching::Sha256;
        let hash = Sha256::digest(SERVER.public()).to_vec();
        assert_eq!(refused(&with(&hash), None, hashed), None);
        assert_eq!(refused(&with(&SERVER.public()), None, hashed), Some(4));
        // A certificate is no raw public key, and nobody has signed one.
        let certified = Template::new("server", &SERVER).self_signed(&SERVER);
        assert_eq!(refused(&with(&certified), None, |_| ()), Some(4));
        let anchor = |options: &mut HandshakeOptions| {
            options.usage = CertificateUsage::TrustAnchorAssertion;
        };
        assert_eq!(refused(&with(&SERVER.public()), None, anchor), Some(15));
    }

    #[cfg(feature = "dtls")]
    #[test]
    fn an_account_can_have_only_some_cipher_suites() {
        // TLS_PSK_WITH_AES_128_CCM_8, and TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8.
        let (shared, public) = (0xC0A8, 0xC0AE);
        let keys = pre_shared_key(b"dev", 16);
        let raw = raw_public_key(&DEVICE.public(), &DEVICE.private(), &SERVER.public());
        for (credentials, suites, expected) in [
            (&keys, &[][..], None),
            (&keys, &[shared], None),
            (&keys, &[public, shared], None),
            // One for another kind of keys, and one that is not here.
            (&keys, &[public], Some(16)),
            (&keys, &[0xC0A0], Some(16)),
            (&raw, &[public], None),
            (&raw, &[shared], Some(16)),
        ] {
            let change = |options: &mut HandshakeOptions| options.cipher_suites = suites.into();
            let refused = refused(credentials, None, change);
            assert_eq!(refused, expected, "{suites:X?}");
        }
    }
}
