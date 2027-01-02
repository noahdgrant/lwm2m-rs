//! Whom a server trusts, and who a client has proved to be.

use std::{collections::BTreeSet, fmt, panic::AssertUnwindSafe, sync::Arc};

use dtls::{PeerRejected, PeerVerifier, PskResolver, crypto::Dtls12CipherSuite};

use lwm2m_core::dtls::HandshakeParams;

use super::{
    Certificate, CertificateChecks, CertificateKeyPair, MAX_IDENTITY, PreSharedKey, RawKeyPair,
    cached::Accepted,
    names::{Forms, ServerName},
    raw::Hex,
    revoked::{Name, Relied, RevokedCertificates},
    store::{DtlsSessionStore, Given},
    trust::{Shown, Verifier},
};

/// It gets the identity, and the name of the server that the client asks for.
type FindKey = dyn Fn(&[u8], Option<&str>) -> Option<PreSharedKey> + Send + Sync;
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
    /// Of a device that lets its server connect. That of a server is in its
    /// [`DtlsConfig`](crate::DtlsConfig).
    pub(super) handshake: HandshakeParams,
    /// Whether clients and devices that have nothing better than a cipher suite with CBC are refused.
    pub(super) without_cbc: bool,
    /// Where sessions are kept, if not as [`DtlsConfig`](crate::DtlsConfig) says.
    pub(super) store: Option<Arc<Given>>,
}

/// Whose certificates are taken.
#[derive(Default)]
pub struct Owners {
    /// Those that the application knows.
    known: AssertUnwindSafe<Option<Box<FindOwner>>>,
    /// Those that lead to an authority.
    signed: AssertUnwindSafe<Option<(CertificateChecks, Box<FindOwner>)>>,
    /// The one there is, for a device that lets its bootstrap server connect to it.
    server: Option<Verifier>,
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
        self.with_pre_shared_keys_by_name(move |identity, _| keys(identity))
    }

    /// The same for a server with several names, where a client can have another key for each (RFC 7925,
    /// section 4.2). `keys` also gets the name of the server that the client asks for (Server Name
    /// Indication, RFC 6066, section 3), in lower case, or `None` if it asks for none. The last of the
    /// two functions that is given counts.
    ///
    /// Most clients ask for no name: LwM2M does not want it with a pre-shared key (LwM2M Transport 1.1,
    /// section 5.2.8.1). Ours do when they are told to
    /// ([`DtlsConnector::with_server_name`](crate::DtlsConnector::with_server_name)). Nor is there one
    /// when the server connects to a device ([`DtlsHandle::connect`](crate::DtlsHandle::connect)).
    ///
    /// **The name only finds the key. It does not say who the client is**, and anyone can send any. Who it
    /// is the [identity](DtlsIdentity) says alone: with the same one under another name it is the same
    /// client, and its new session replaces the one before. So an identity has to be of one client under
    /// all names.
    ///
    /// ```
    /// use lwm2m_tokio::{DtlsCredentials, PreSharedKey};
    ///
    /// # fn example(find: impl Fn(&str, &[u8]) -> Option<PreSharedKey> + Send + Sync + 'static) {
    /// let credentials = DtlsCredentials::new()
    ///     .with_pre_shared_keys_by_name(move |identity, name| find(name?, identity));
    /// # }
    /// ```
    pub fn with_pre_shared_keys_by_name(
        self,
        keys: impl Fn(&[u8], Option<&str>) -> Option<PreSharedKey> + Send + Sync + 'static,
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
    /// for the whole key or for its [identifier](crate::PublicKeyIdentifier), and not for a part of it. A key has two forms, with a compressed point and
    /// with an uncompressed one, as LwM2M devices have it (RFC 7925, section 4.4). They are not the
    /// same bytes, and so two keys here and two [identities](DtlsIdentity). The name is the only one that the client can
    /// register under, unless the application has an [`Access`](lwm2m_server::Access) of its own
    /// (section 5.2.6).
    ///
    /// It is called as `keys` is for pre-shared keys: in the middle of a handshake, before the
    /// client has proved that it has the private key. Public keys are not secret, and whoever shows
    /// one learns from the answer whether the server knows it.
    ///
    /// It is only asked in a handshake, also in one that goes on with an earlier session. When a key is removed,
    /// or gets another name, a session that was made with it goes on as it was, until it ends by itself or the
    /// client does another handshake. [`DtlsHandle::end_session`](crate::DtlsHandle::end_session) ends it at
    /// once.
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
    /// also how to refuse one that has been revoked, beside [`CertificateChecks::with_revoked`]: nothing here
    /// asks the authority whether it still stands by a certificate. `endpoints` is only asked in a handshake,
    /// and [`DtlsHandle::end_session`](crate::DtlsHandle::end_session) ends the session that there is. The list
    /// does both.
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

    /// Keeps sessions here, for clients that come back, and not as
    /// [`max_kept_sessions`](crate::DtlsConfig::max_kept_sessions) says. Servers that a client takes for the
    /// same one can share a store: give each a clone of an `Arc` in a type of your own. They need the same
    /// credentials then.
    ///
    /// It has nothing of a client that has a [ticket](crate::DtlsConfig::session_tickets).
    pub fn with_session_store(self, store: impl DtlsSessionStore) -> Self {
        Self {
            store: Some(Arc::new(Given::new(store))),
            ..self
        }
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

    /// Refuses clients that have no cipher suite but TLS_PSK_WITH_AES_128_CBC_SHA256 or
    /// TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256. Without this a server takes them, as the
    /// specification says that it has to have these two (LwM2M Transport 1.1, sections 5.2.8.1 to
    /// 5.2.8.3; LwM2M 1.0.2, sections 7.1.7 to 7.1.9). In the same place it says that a client
    /// should not use the first. They go with the kinds of credentials that the server has.
    ///
    /// It holds for both roles of DTLS. When the server connects to a device
    /// ([`DtlsHandle::connect`](crate::DtlsHandle::connect)) it offers these two after all others,
    /// and with this not at all: a device that has nothing else cannot be reached then.
    ///
    /// **They are weaker than the others, so turn them off unless you have devices that need
    /// them.** With such a suite, how long a server takes to refuse a forged record can give away
    /// what is in the records of others (RFC 7457, section 2.4). `dtls-rs` is written so that it does
    /// not, but cannot promise it: for one, nothing in Rust makes sure that a compiler keeps such
    /// code as it was written. The documentation of `ConfigBuilder::dtls12_cipher_suites` in
    /// [that crate](https://github.com/noahdgrant/dtls-rs) says all that is not promised.
    ///
    /// Only the clients that have nothing better are at risk. One that has any of the other suites
    /// gets that, in whatever order it says them, and nobody on the way can change that: a
    /// handshake whose ClientHello was altered fails (RFC 5246, section 7.4.9). When the server
    /// connects to a device, the device chooses. **One that chooses CBC although it has better
    /// cannot be told from one that has nothing else.** Again nobody on the way can bring that
    /// about.
    ///
    /// With a client or device that has encrypt-then-MAC (RFC 7366) that is used, and a forged
    /// record is then refused before any of it is decrypted.
    /// [`DtlsConnector`](crate::DtlsConnector) never offers a suite with CBC.
    ///
    /// Without the feature `cbc`, which is on by default, no server has them, and the code for them
    /// is not there. This then changes nothing.
    ///
    /// ```
    /// # use lwm2m_tokio::{DtlsCredentials, PreSharedKey};
    /// # fn example(keys: impl Fn(&[u8]) -> Option<PreSharedKey> + Send + Sync + 'static) {
    /// let credentials =
    ///     DtlsCredentials::new().with_pre_shared_keys(keys).without_cbc_cipher_suites();
    /// # }
    /// ```
    pub fn without_cbc_cipher_suites(self) -> Self {
        Self {
            without_cbc: true,
            ..self
        }
    }

    /// Whether clients and devices that have nothing better get a cipher suite with CBC.
    pub(super) fn has_cbc(&self) -> bool {
        cfg!(feature = "cbc") && !self.without_cbc
    }
}

impl fmt::Debug for DtlsCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut debug = f.debug_struct("DtlsCredentials");
        debug
            .field("cbc_cipher_suites", &self.has_cbc())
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

impl From<DtlsIdentity<'_>> for Identity {
    fn from(identity: DtlsIdentity<'_>) -> Self {
        match identity {
            DtlsIdentity::PreSharedKey(identity) => Self::PreSharedKey(identity.into()),
            DtlsIdentity::RawPublicKey(key) => Self::RawPublicKey(key.into()),
            DtlsIdentity::Certificate(certificate) => Self::Certificate(certificate.clone().into()),
        }
    }
}

/// Who a client is.
#[derive(Clone)]
pub struct Claim {
    pub identity: Identity,
    /// The endpoint name that this identity has, if it has one.
    pub endpoint: Option<Arc<str>>,
}

impl Claim {
    /// Of a client with the pre-shared key of this identity.
    pub fn with_pre_shared_key(identity: &[u8]) -> Self {
        Self {
            identity: Identity::PreSharedKey(identity.into()),
            endpoint: str::from_utf8(identity).ok().map(Arc::from),
        }
    }
}

/// Answers `dtls-rs` for a server.
pub struct Clients {
    pre_shared_keys: AssertUnwindSafe<Option<Box<FindKey>>>,
    endpoints: AssertUnwindSafe<Option<Box<FindEndpoint>>>,
    owners: Owners,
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
        }
    }

    /// The list that those with a certificate are compared with.
    pub fn revoked(&self) -> Option<&RevokedCertificates> {
        let signed = self.owners.signed.as_ref();
        let server = self.owners.server.as_ref();
        (server.and_then(Verifier::revoked))
            .or_else(|| signed.and_then(|(checks, _)| checks.revoked()))
    }

    /// The key of this identity, for the server that the client asks for.
    pub fn find_key(&self, identity: &[u8], server_name: Option<&str>) -> Option<PreSharedKey> {
        if !(1..=MAX_IDENTITY).contains(&identity.len()) {
            return None;
        }
        let server_name = server_name.map(str::to_ascii_lowercase);
        self.pre_shared_keys.as_ref()?(identity, server_name.as_deref())
    }
}

impl Owners {
    /// The endpoint name of the client that has shown this, and what that relies on.
    fn endpoint(&self, shown: &Shown) -> Result<(String, BTreeSet<Name>), PeerRejected> {
        if let Some(server) = &self.server {
            return Ok((String::new(), server.check(shown)?));
        }
        let signed = self.signed.as_ref();
        if let Some((checks, _)) = signed {
            checks.refuse_revoked(shown)?;
        }
        let known = self.known.as_ref();
        if let Some(endpoint) = known.and_then(|known| known(&shown.own)) {
            match signed {
                Some((checks, _)) => checks.is_valid(&shown.own)?,
                None => CertificateChecks::new().is_valid(&shown.own)?,
            }
            return Ok((endpoint, shown.names.clone()));
        }
        let (checks, endpoints) = signed.ok_or(PeerRejected::CertificateUnknown)?;
        let relied = checks.follow_client(shown)?;
        let endpoint = endpoints(&shown.own).ok_or(PeerRejected::AccessDenied)?;
        Ok((endpoint, &relied | &shown.names))
    }
}

impl PskResolver for Clients {
    /// For an identity with no key `dtls-rs` goes on with a random one. The handshake then fails with the
    /// same alert as with a wrong key, when the time for it is over.
    fn resolve(&self, identity: &[u8]) -> Option<Vec<u8>> {
        self.resolve_for_server(identity, None)
    }

    fn resolve_for_server(&self, identity: &[u8], server_name: Option<&str>) -> Option<Vec<u8>> {
        self.find_key(identity, server_name).map(|key| key.to_vec())
    }
}

impl PeerVerifier for Clients {
    /// Gives the endpoint name, which the session then has.
    fn verify_raw_public_key(&self, public_key: &[u8]) -> Result<Option<String>, PeerRejected> {
        let endpoints = self.endpoints.as_ref();
        let endpoint = endpoints
            .and_then(|endpoints| endpoints(public_key))
            .ok_or(PeerRejected::CertificateUnknown)?;
        Ok(Some(endpoint))
    }

    fn verify_certificate(&self, chain: &[&[u8]]) -> Result<Option<String>, PeerRejected> {
        let (endpoint, _) = self.owners.endpoint(&Shown::read(chain)?)?;
        Ok(Some(endpoint))
    }
}

/// The same in one handshake, whose session then relies on what was shown in it.
pub struct InSession {
    pub clients: Arc<Clients>,
    pub relied: Relied,
}

impl PeerVerifier for InSession {
    fn verify_raw_public_key(&self, public_key: &[u8]) -> Result<Option<String>, PeerRejected> {
        self.clients.verify_raw_public_key(public_key)
    }

    fn verify_certificate(&self, chain: &[&[u8]]) -> Result<Option<String>, PeerRejected> {
        let (endpoint, relied) = self.clients.owners.endpoint(&Shown::read(chain)?)?;
        self.relied.set(relied);
        Ok(Some(endpoint))
    }
}

/// Takes a device to be the one that the server connects to, and no other that it knows.
pub struct Expected {
    pub clients: Arc<dyn PeerVerifier>,
    pub endpoint: Arc<str>,
    /// What the certificate has to have, if the endpoint name is a DNS name.
    pub name: Option<ServerName>,
    pub accepted: Accepted,
}

impl Expected {
    fn compare(&self, endpoint: Option<String>) -> Result<Option<String>, PeerRejected> {
        if endpoint.as_deref() == Some(&*self.endpoint) {
            Ok(endpoint)
        } else {
            Err(PeerRejected::AccessDenied)
        }
    }
}

impl PeerVerifier for Expected {
    fn verify_raw_public_key(&self, public_key: &[u8]) -> Result<Option<String>, PeerRejected> {
        self.compare(self.clients.verify_raw_public_key(public_key)?)
    }

    fn verify_certificate(&self, chain: &[&[u8]]) -> Result<Option<String>, PeerRejected> {
        if let Some(name) = &self.name {
            // The server is the DTLS client here, which has to compare the name also when it knows
            // the certificate (LwM2M 1.0.2, sections 7.1.6 and 7.1.9).
            let shown = Shown::read(chain)?;
            let own = shown.own.read().map_err(|_| PeerRejected::BadCertificate)?;
            if !name.is_in(&own, Forms::ALL) {
                return Err(PeerRejected::CertificateUnknown);
            }
        }
        let endpoint = self.compare(self.clients.verify_certificate(chain)?)?;
        self.accepted.set(chain);
        Ok(endpoint)
    }
}
