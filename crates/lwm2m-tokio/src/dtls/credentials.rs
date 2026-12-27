//! Whom a server trusts, and who a client has proved to be.

use std::{
    fmt,
    panic::AssertUnwindSafe,
    sync::{Arc, Mutex, PoisonError},
};

use dimpl::{PeerRejected, PeerVerifier, PskResolver, crypto::Dtls12CipherSuite};

use super::{
    Certificate, CertificateChecks, CertificateKeyPair, MAX_IDENTITY, PreSharedKey, RawKeyPair,
    raw::Hex,
    trust::{Shown, Verifier},
};

type FindKey = dyn Fn(&[u8]) -> Option<PreSharedKey> + Send + Sync;
type FindEndpoint = dyn Fn(&[u8]) -> Option<String> + Send + Sync;
type FindOwner = dyn Fn(&Certificate) -> Option<String> + Send + Sync;

/// How a [`DtlsServer`](crate::DtlsServer) and its clients prove to each other who they are. A
/// server can take several kinds on one port, and each client picks one that it has.
///
/// Without any, no client can connect.
///
/// ```no_run
/// use std::{collections::HashMap, fs};
///
/// use lwm2m_tokio::{DtlsConfig, DtlsCredentials, DtlsServer, RawKeyPair, RawPublicKey};
///
/// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let public_key = RawPublicKey::new(fs::read("server-public.der")?)?;
/// let own = RawKeyPair::new(public_key, fs::read("server-private.der")?)?;
/// let mut devices = HashMap::new();
/// devices.insert(fs::read("my-device-public.der")?, "my-device".to_owned());
///
/// let credentials =
///     DtlsCredentials::new().with_raw_public_keys(own, move |key| devices.get(key).cloned());
/// let transport =
///     DtlsServer::bind_with_credentials("[::]:5684", credentials, DtlsConfig::default()).await?;
/// # Ok(())
/// # }
/// ```
#[derive(Default)]
pub struct DtlsCredentials {
    pub(super) pre_shared_keys: Option<Box<FindKey>>,
    pub(super) raw_public_keys: Option<(RawKeyPair, Box<FindEndpoint>)>,
    pub(super) certificate: Option<CertificateKeyPair>,
    pub(super) owners: Owners,
    /// What is taken in place of all that go with these.
    pub(super) suites: Option<Vec<Dtls12CipherSuite>>,
    /// Whether clients that have nothing better get a cipher suite with CBC.
    #[cfg(feature = "cbc")]
    pub(super) cbc: bool,
}

/// Whose certificates are taken.
#[derive(Default)]
pub struct Owners {
    /// Those that the application knows.
    known: AssertUnwindSafe<Option<Box<FindOwner>>>,
    /// Those that lead to an authority.
    signed: AssertUnwindSafe<Option<(CertificateChecks, Box<FindOwner>)>>,
    /// The one there is, for a device that lets its bootstrap server connect to it.
    pub(super) server: Option<Verifier>,
}

impl DtlsCredentials {
    /// None yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// Takes clients with a pre-shared key (LwM2M Transport 1.1, section 5.2.8.1). `keys` gives the
    /// key of an identity, as [`DtlsServer::bind`](crate::DtlsServer::bind) says.
    pub fn with_pre_shared_keys(
        self,
        keys: impl Fn(&[u8]) -> Option<PreSharedKey> + Send + Sync + 'static,
    ) -> Self {
        Self {
            pre_shared_keys: Some(Box::new(keys)),
            ..self
        }
    }

    /// Takes clients with a raw public key (LwM2M Transport 1.1, section 5.2.8.2). `own` is what
    /// the server shows them: each needs its public key.
    ///
    /// `endpoints` gives the endpoint name of the client with this public key, a
    /// SubjectPublicKeyInfo in DER, and `None` for a key that is not known, which is refused. Look
    /// for the whole key, and not for a part of it. A key has two forms, with a compressed point and
    /// with an uncompressed one, as LwM2M devices have it (RFC 7925, section 4.4). They are not the
    /// same bytes, and so two keys here and two [identities](DtlsIdentity). The name is the only one that the client can
    /// register under, unless the application has an [`Access`](lwm2m_server::Access) of its own
    /// (section 5.2.6).
    ///
    /// It is called as `keys` is for pre-shared keys: in the middle of a handshake, before the
    /// client has proved that it has the private key. Public keys are not secret, and whoever shows
    /// one learns from the answer whether the server knows it.
    ///
    /// It is only asked in a handshake. When a key is removed, or gets another name, a session that
    /// was made with it goes on as it was, until it ends by itself or the client does another
    /// handshake.
    pub fn with_raw_public_keys(
        self,
        own: RawKeyPair,
        endpoints: impl Fn(&[u8]) -> Option<String> + Send + Sync + 'static,
    ) -> Self {
        Self {
            raw_public_keys: Some((own, Box::new(endpoints))),
            ..self
        }
    }

    /// Takes clients with a certificate that the application knows (LwM2M Transport 1.1, section
    /// 5.2.8.3). `own` is what the server shows them: each needs its certificate.
    ///
    /// `endpoints` gives the endpoint name of the client with this certificate, and `None` for one
    /// that is not known, which is refused. It is called as in
    /// [`with_raw_public_keys`](Self::with_raw_public_keys), and the name is used as there.
    ///
    /// **Of the rest only the dates are checked**: not who signed the certificate, nor what it is
    /// for. So look for the whole certificate, or its whole public key, and never for a name in it:
    /// anyone can make a certificate with any name. The time is that of the system, or of the clock of
    /// the checks in [`with_certificate_authorities`](Self::with_certificate_authorities) when the
    /// server has those too.
    pub fn with_certificates(
        mut self,
        own: CertificateKeyPair,
        endpoints: impl Fn(&Certificate) -> Option<String> + Send + Sync + 'static,
    ) -> Self {
        self.certificate = Some(own);
        self.owners.known = AssertUnwindSafe(Some(Box::new(endpoints)));
        self
    }

    /// Takes clients with a certificate that leads to an authority in `checks` (LwM2M Transport 1.1,
    /// section 5.2.8.3), each of them signed by the next and valid now. The client can show three
    /// between its own and that of the authority at most. When its certificate says what it is for,
    /// that has to be a client, and a certificate of an authority is not taken.
    ///
    /// When one of the authorities may only sign for some names, the names in the client's certificate
    /// have to be of a form that this was compared with, and otherwise the client is refused:
    /// see [`CertificateChecks::with_authority`]. That is for the DNS names, the URIs, and the Common
    /// Name when there is no Subject Alternative Name. An application that goes by anything else in the
    /// certificate has to know itself that the authority may say that.
    ///
    /// `own` is as in [`with_certificates`](Self::with_certificates). A server can have both, with one
    /// certificate of its own: the last that is given. A client is first looked for among those that
    /// are known.
    ///
    /// `endpoints` gives the endpoint name of the client with this certificate. It is only asked once
    /// the certificate has been followed to the authority, so it can go by what is in it:
    /// [`Certificate::endpoint_name`] is the name that it says. `None` refuses the client. That is
    /// also how to refuse one that has been revoked: nothing here asks the authority whether it still
    /// stands by a certificate.
    ///
    /// ```
    /// use lwm2m_tokio::{Certificate, CertificateChecks, CertificateKeyPair, DtlsCredentials, DtlsError};
    ///
    /// fn credentials(
    ///     own: CertificateKeyPair,
    ///     authority: Certificate,
    /// ) -> Result<DtlsCredentials, DtlsError> {
    ///     let checks = CertificateChecks::new().with_authority(authority)?;
    ///     Ok(DtlsCredentials::new().with_certificate_authorities(own, checks, |certificate| {
    ///         certificate.endpoint_name()
    ///     }))
    /// }
    /// ```
    pub fn with_certificate_authorities(
        mut self,
        own: CertificateKeyPair,
        checks: CertificateChecks,
        endpoints: impl Fn(&Certificate) -> Option<String> + Send + Sync + 'static,
    ) -> Self {
        self.certificate = Some(own);
        self.owners.signed = AssertUnwindSafe(Some((checks, Box::new(endpoints))));
        self
    }

    /// Takes the one server that a device knows, when that is the one that connects.
    pub(super) fn with_server_certificate(
        mut self,
        own: CertificateKeyPair,
        server: Verifier,
    ) -> Self {
        self.certificate = Some(own);
        self.owners.server = Some(server);
        self
    }

    /// Also takes clients that have no cipher suite but TLS_PSK_WITH_AES_128_CBC_SHA256 or
    /// TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256. The specification says that a server has these two
    /// (LwM2M Transport 1.1, sections 5.2.8.1 to 5.2.8.3), and in the same place that a client should
    /// not use the first. They go with the kinds of credentials that the server has.
    ///
    /// **They are weaker than the others, so turn them on only for devices that need them.** With
    /// such a suite, how long a server takes to refuse a forged record can give away what is in the
    /// records of others (RFC 7457, section 2.4). `dimpl` is written so that it does not, but cannot
    /// promise it: for one, nothing in Rust makes sure that a compiler keeps such code as it was
    /// written. The documentation of `ConfigBuilder::dtls12_cipher_suites` in
    /// [our fork of it](https://github.com/noahdgrant/dimpl) says all that is not promised.
    ///
    /// A client that has any of the other suites gets that, in whatever order it says them. With one
    /// that offers encrypt-then-MAC (RFC 7366) that is used, and a forged record is then refused
    /// before any of it is decrypted.
    /// [`DtlsConnector`](crate::DtlsConnector) never offers a suite with CBC.
    ///
    /// ```
    /// # use lwm2m_tokio::{DtlsCredentials, PreSharedKey};
    /// # fn example(keys: impl Fn(&[u8]) -> Option<PreSharedKey> + Send + Sync + 'static) {
    /// let credentials =
    ///     DtlsCredentials::new().with_pre_shared_keys(keys).with_weak_cbc_cipher_suites();
    /// # }
    /// ```
    #[cfg(feature = "cbc")]
    pub fn with_weak_cbc_cipher_suites(self) -> Self {
        Self { cbc: true, ..self }
    }
}

impl fmt::Debug for DtlsCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut debug = f.debug_struct("DtlsCredentials");
        #[cfg(feature = "cbc")]
        debug.field("weak_cbc_cipher_suites", &self.cbc);
        debug
            .field("pre_shared_keys", &self.pre_shared_keys.is_some())
            .field(
                "raw_public_keys",
                &self.raw_public_keys.as_ref().map(|(own, _)| own),
            )
            .field("certificate", &self.certificate)
            .field(
                "authorities",
                &self.owners.signed.as_ref().map(|(checks, _)| checks),
            )
            .finish()
    }
}

/// What a client has proved to have. One of another kind is never equal, whatever its bytes are.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum DtlsIdentity<'a> {
    /// The pre-shared key of this identity.
    PreSharedKey(&'a [u8]),
    /// The private key of this raw public key, a SubjectPublicKeyInfo in DER.
    RawPublicKey(&'a [u8]),
    /// The private key of this certificate. When a client gets a new certificate that is another
    /// identity, also with the same name and key.
    Certificate(&'a Certificate),
}

impl fmt::Debug for DtlsIdentity<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PreSharedKey(identity) => {
                write!(f, "PreSharedKey(\"{}\")", identity.escape_ascii())
            }
            Self::RawPublicKey(key) => write!(f, "RawPublicKey({})", Hex(key)),
            Self::Certificate(certificate) => certificate.fmt(f),
        }
    }
}

/// A [`DtlsIdentity`] to keep.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Identity {
    PreSharedKey(Arc<[u8]>),
    RawPublicKey(Arc<[u8]>),
    Certificate(Arc<Certificate>),
}

impl Identity {
    pub fn get(&self) -> DtlsIdentity<'_> {
        match self {
            Self::PreSharedKey(identity) => DtlsIdentity::PreSharedKey(identity),
            Self::RawPublicKey(key) => DtlsIdentity::RawPublicKey(key),
            Self::Certificate(certificate) => DtlsIdentity::Certificate(certificate),
        }
    }
}

/// Who a client says it is, which its handshake then has to prove.
#[derive(Clone)]
pub struct Claim {
    pub identity: Identity,
    /// The endpoint name that this identity has, if it has one.
    pub endpoint: Option<Arc<str>>,
}

/// Answers `dimpl` for a server, and notes who was found last.
pub struct Clients {
    pre_shared_keys: AssertUnwindSafe<Option<Box<FindKey>>>,
    endpoints: AssertUnwindSafe<Option<Box<FindEndpoint>>>,
    owners: Owners,
    found: Mutex<Option<Claim>>,
}

impl Clients {
    pub fn new(
        pre_shared_keys: Option<Box<FindKey>>,
        endpoints: Option<Box<FindEndpoint>>,
        owners: Owners,
    ) -> Self {
        Self {
            pre_shared_keys: AssertUnwindSafe(pre_shared_keys),
            endpoints: AssertUnwindSafe(endpoints),
            owners,
            found: Mutex::new(None),
        }
    }

    /// Who was found since the last call.
    pub fn take_found(&self) -> Option<Claim> {
        self.found
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }

    fn note(&self, claim: Claim) {
        *self.found.lock().unwrap_or_else(PoisonError::into_inner) = Some(claim);
    }

    /// The key of this identity, and who proves to have it.
    pub fn find_key(&self, identity: &[u8]) -> Option<(PreSharedKey, Claim)> {
        if !(1..=MAX_IDENTITY).contains(&identity.len()) {
            return None;
        }
        let key = self.pre_shared_keys.as_ref()?(identity)?;
        let claim = Claim {
            identity: Identity::PreSharedKey(identity.into()),
            endpoint: str::from_utf8(identity).ok().map(Arc::from),
        };
        Some((key, claim))
    }
}

impl Owners {
    /// The endpoint name of the client that has shown this.
    fn endpoint(&self, shown: &Shown) -> Result<String, PeerRejected> {
        if let Some(server) = &self.server {
            return server.check(shown).map(|()| String::new());
        }
        let signed = self.signed.as_ref();
        let known = self.known.as_ref();
        if let Some(endpoint) = known.and_then(|known| known(&shown.own)) {
            match signed {
                Some((checks, _)) => checks.is_valid(&shown.own)?,
                None => CertificateChecks::new().is_valid(&shown.own)?,
            }
            return Ok(endpoint);
        }
        let (checks, endpoints) = signed.ok_or(PeerRejected::CertificateUnknown)?;
        checks.follow_client(shown)?;
        endpoints(&shown.own).ok_or(PeerRejected::AccessDenied)
    }
}

impl PskResolver for Clients {
    /// For an identity with no key `dimpl` goes on with a random one. The handshake then fails with the
    /// same alert as with a wrong key. Its time does not show how long this took, if that was less than
    /// 100 milliseconds.
    fn resolve(&self, identity: &[u8]) -> Option<Vec<u8>> {
        let (key, claim) = self.find_key(identity)?;
        self.note(claim);
        Some(key.to_vec())
    }
}

impl PeerVerifier for Clients {
    fn verify_raw_public_key(&self, public_key: &[u8]) -> Result<(), PeerRejected> {
        let endpoints = self.endpoints.as_ref();
        let endpoint = endpoints
            .and_then(|endpoints| endpoints(public_key))
            .ok_or(PeerRejected::CertificateUnknown)?;
        self.note(Claim {
            identity: Identity::RawPublicKey(public_key.into()),
            endpoint: Some(endpoint.into()),
        });
        Ok(())
    }
    fn verify_certificate(&self, chain: &[&[u8]]) -> Result<(), PeerRejected> {
        let shown = Shown::read(chain)?;
        let endpoint = self.owners.endpoint(&shown)?;
        self.note(Claim {
            identity: Identity::Certificate(shown.own.into()),
            endpoint: Some(endpoint.into()),
        });
        Ok(())
    }
}

/// Takes a device to be the one that the server connects to, and no other that it knows.
pub struct Expected {
    pub clients: Arc<Clients>,
    pub endpoint: Arc<str>,
}

impl Expected {
    fn compare(&self, checked: Result<(), PeerRejected>) -> Result<(), PeerRejected> {
        checked?;
        match self.clients.take_found() {
            Some(claim) if claim.endpoint.as_ref() == Some(&self.endpoint) => {
                self.clients.note(claim);
                Ok(())
            }
            _ => Err(PeerRejected::AccessDenied),
        }
    }
}

impl PeerVerifier for Expected {
    fn verify_raw_public_key(&self, public_key: &[u8]) -> Result<(), PeerRejected> {
        self.compare(self.clients.verify_raw_public_key(public_key))
    }

    fn verify_certificate(&self, chain: &[&[u8]]) -> Result<(), PeerRejected> {
        self.compare(self.clients.verify_certificate(chain))
    }
}
