//! What a certificate has to be to be trusted.

use std::{
    cell::Cell,
    collections::BTreeSet,
    fmt,
    panic::AssertUnwindSafe,
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use dtls::{CachedCertificate, PeerRejected, PeerVerifier};
use lwm2m_core::{
    bootstrap::{CertificateUsage, Matching},
    registration::ProtocolVersion,
};
use sha2::{Digest, Sha256, Sha384, Sha512};

use super::{
    Certificate, DtlsError, RawPublicKey,
    names::{self, Forms, ServerName},
    path::{self, Anchor, MAX_CHAIN, Peer},
    revoked::{Name, Relied, RevokedCertificates},
};

type Clock = dyn Fn() -> Option<SystemTime> + Send + Sync;

/// What certificates are checked with: the time, the authorities that are trusted in any case, and what was
/// revoked.
///
/// The time is that of the system, unless [`with_clock`](Self::with_clock) gives another. **Without a
/// time no certificate is accepted**, as nobody could say whether it is expired (LwM2M Transport 1.1,
/// section 5.2.8.5).
#[derive(Clone)]
pub struct CertificateChecks {
    authorities: Vec<Certificate>,
    clock: Arc<AssertUnwindSafe<Box<Clock>>>,
    /// Without a list nothing of it has to be kept for a session.
    revoked: Option<RevokedCertificates>,
}

impl CertificateChecks {
    /// With the time of the system, no authorities, and nothing that was revoked.
    pub fn new() -> Self {
        Self {
            authorities: Vec::new(),
            clock: Arc::new(AssertUnwindSafe(Box::new(|| Some(SystemTime::now())))),
            revoked: None,
        }
    }

    /// Also trusts what this authority has signed, and those that it has signed as authorities. It
    /// is [`DtlsError::Authority`] when the certificate is not that of an authority, which says so in
    /// its Basic Constraints, and in its Key Usage if it has one.
    ///
    /// An authority has a key of P-256 or P-384, and signs with SHA-256, SHA-384 or SHA-512 (RFC 7925,
    /// section 4.4.4). Nothing else that it signed is taken, and that is not found out here. It is the
    /// same for authorities that peers show.
    ///
    /// # When an authority may only sign for some names
    ///
    /// The certificate of an authority can have name constraints (RFC 5280, section 4.2.1.10): this
    /// one, or one between it and the peer. By that section they say nothing of names of another form,
    /// such as a URI when they are about DNS names. Here such a name does not count, as it would be a
    /// way around them. What counts is a DNS name when they are about DNS names, and an IP address when
    /// they are about those of its version. That has to be so for each authority on the way that has
    /// constraints, whether they permit names or exclude some.
    ///
    /// **A URI and a Common Name never count then**, nor an address that is written as a DNS name. So
    /// clients with names such as `urn:dev:ops:32473-1` cannot have an authority with name
    /// constraints. Constraints on URIs refuse each certificate that has one.
    ///
    /// Those on directory names, such as `O=Factory`, refuse every certificate below the authority, unless
    /// your workspace has [these lines](crate#name-constraints-on-directory-names). What follows is with
    /// them.
    ///
    /// Constraints on directory names are then compared with the subject of each certificate
    /// below, and with the directory names in its Subject Alternative Name (section 7.1). Nobody is
    /// known here by such a name, so an authority also needs constraints on DNS names or IP addresses
    /// for one that counts. Without those it can sign for no client, and only for a server whose
    /// certificate a client of LwM2M 1.1 knows.
    ///
    /// Letters of ASCII are the same in both cases, and spaces beside each other are one. A value with
    /// other characters, or of an attribute that is not known to be compared so, is only the same when
    /// it is so in each byte. If it is not, nobody can say whether it is the same, and the certificate
    /// is refused. So it is when several attributes stand in one relative name and one of them differs.
    pub fn with_authority(mut self, authority: Certificate) -> Result<Self, DtlsError> {
        self.authorities.push(of_authority(authority)?);
        Ok(self)
    }

    /// Takes the time from this, and not from the system. It is called in each handshake where the
    /// other side shows a certificate.
    ///
    /// It is for a device whose system does not know the time by itself, or not always. Where a
    /// server writes that to the Current Time of the Device object (`/3/0/13`), the application can
    /// give it from there, with what has gone by since. It has to be `None` until there is a time, and
    /// then the handshake fails. A time that is too early lets a certificate in that is long expired,
    /// so who can set the time matters as much as the authorities do.
    pub fn with_clock(
        self,
        clock: impl Fn() -> Option<SystemTime> + Send + Sync + 'static,
    ) -> Self {
        Self {
            clock: Arc::new(AssertUnwindSafe(Box::new(clock))),
            ..self
        }
    }

    /// Refuses the certificates in this list, which the application can change at any time (LwM2M Transport
    /// 1.1.1, section 5.2.8.6, and RFC 7925, section 4.4.3). Without this nobody finds out that one was
    /// revoked.
    ///
    /// It counts for each certificate that the other side shows, for an authority that is trusted here,
    /// and for what an account has of its server, also when that is the whole certificate. What it does to a
    /// client and its sessions is in the documentation of [`RevokedCertificates`].
    ///
    /// In [`DtlsCredentials::with_certificate_authorities`](crate::DtlsCredentials::with_certificate_authorities)
    /// it counts for the clients of a server in the same way: in each handshake, also in one that goes on with an
    /// earlier session, and for the sessions that they have, which end when the list changes. A client is told
    /// so once. Its registration stays until its lifetime is over, unless the application
    /// [removes](crate::Server::remove) it. A request that waits for its answer fails as with any client that has
    /// gone: when its time is over, or at once when the registration is removed. It counts there for clients
    /// that the application knows by [`with_certificates`](crate::DtlsCredentials::with_certificates) too, if the
    /// server has both.
    pub fn with_revoked(self, revoked: RevokedCertificates) -> Self {
        let revoked = Some(revoked);
        Self { revoked, ..self }
    }

    pub(super) fn revoked(&self) -> Option<&RevokedCertificates> {
        self.revoked.as_ref()
    }

    fn refuse(&self, names: &BTreeSet<Name>) -> Result<(), PeerRejected> {
        self.revoked().map_or(Ok(()), |list| list.refuse(names))
    }

    /// Since the Unix epoch. No certificate is valid without it.
    fn now(&self) -> Result<Duration, PeerRejected> {
        let now = (self.clock.0)().and_then(|now| now.duration_since(UNIX_EPOCH).ok());
        now.ok_or(PeerRejected::CertificateExpired)
    }

    /// Whether a certificate that is known in full is valid now.
    pub(super) fn is_valid(&self, certificate: &Certificate) -> Result<(), PeerRejected> {
        certificate.is_valid_at(self.now()?)
    }

    /// Whether the certificate of a client leads to one of the authorities, and may say who it is. Gives what
    /// that relies on beside what was shown.
    pub(super) fn follow_client(&self, shown: &Shown) -> Result<BTreeSet<Name>, PeerRejected> {
        let malformed = |_| PeerRejected::BadCertificate;
        let own = shown.own.read().map_err(malformed)?;
        self.follow(shown, &self.anchors(), Peer::Client, |_, forms| {
            known(names::endpoint_names_count(&own, forms))
        })
    }

    /// Whether nothing that a peer has shown was revoked. It can be there and not be needed.
    pub(super) fn refuse_revoked(&self, shown: &Shown) -> Result<(), PeerRejected> {
        self.refuse(&shown.names)
    }

    fn anchors(&self) -> Vec<Anchor<'_>> {
        self.authorities.iter().map(Anchor::Authority).collect()
    }

    /// Gives what it has relied on beside what was shown.
    fn follow(
        &self,
        shown: &Shown,
        anchors: &[Anchor<'_>],
        peer: Peer,
        accept: impl Fn(&[&Certificate], Forms) -> Result<(), PeerRejected>,
    ) -> Result<BTreeSet<Name>, PeerRejected> {
        let relied = Cell::new(BTreeSet::new());
        let accept = |through: &[&Certificate], forms| {
            // The last one may not have been shown.
            let names = through.last().map(|last| Name::all_of(last.as_der()));
            let names = names.into_iter().flatten().collect();
            self.refuse(&names)?;
            accept(through, forms)?;
            relied.set(names);
            Ok(())
        };
        let (own, others) = (&shown.own, &shown.others);
        path::follow(own, others, anchors, peer, self.now()?, accept)?;
        Ok(relied.into_inner())
    }
}

fn known(known: bool) -> Result<(), PeerRejected> {
    known.then_some(()).ok_or(PeerRejected::CertificateUnknown)
}

impl Default for CertificateChecks {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for CertificateChecks {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CertificateChecks")
            .field("authorities", &self.authorities)
            .field("revoked", &self.revoked)
            .finish_non_exhaustive()
    }
}

fn of_authority(certificate: Certificate) -> Result<Certificate, DtlsError> {
    match certificate.may_sign() {
        Ok(Some(_)) => Ok(certificate),
        _ => Err(DtlsError::Authority),
    }
}

/// The certificates that a peer has shown.
pub struct Shown {
    pub own: Certificate,
    others: Vec<Certificate>,
    /// What tells each of them from others, also of those that cannot be used here.
    pub names: BTreeSet<Name>,
}

impl Shown {
    pub fn read(chain: &[&[u8]]) -> Result<Self, PeerRejected> {
        let [own, others @ ..] = chain else {
            return Err(PeerRejected::BadCertificate);
        };
        if chain.len() > MAX_CHAIN {
            return Err(PeerRejected::CertificateUnknown);
        }
        let own = Certificate::new(*own).map_err(|_| PeerRejected::BadCertificate)?;
        let names = chain.iter().copied().flat_map(Name::all_of).collect();
        // One that cannot be used here may still be there for others.
        let others = others.iter();
        let others = others
            .filter_map(|der| Certificate::new(*der).ok())
            .collect();
        Ok(Self { own, others, names })
    }
}

/// What is known of a certificate or of a public key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Stored {
    Certificate(Certificate),
    PublicKey(RawPublicKey),
    /// Of the certificate or of its SubjectPublicKeyInfo, which nobody says.
    Hash(Matching, Vec<u8>),
}

impl Stored {
    pub fn new(matching: Matching, stored: Vec<u8>) -> Result<Self, DtlsError> {
        let length = match matching {
            Matching::Exact => {
                return match Certificate::new(&stored[..]) {
                    Ok(certificate) => Ok(Self::Certificate(certificate)),
                    Err(error) => RawPublicKey::new(stored)
                        .map(Self::PublicKey)
                        .map_err(|_| error),
                };
            }
            Matching::Sha256 => 32,
            Matching::Sha384 => 48,
            Matching::Sha512 => 64,
            _ => return Err(DtlsError::Hash),
        };
        if stored.len() == length {
            Ok(Self::Hash(matching, stored))
        } else {
            Err(DtlsError::Hash)
        }
    }

    fn is_of(&self, certificate: &Certificate) -> bool {
        self.is_certificate(certificate) || self.is_key(certificate.public_key().as_der())
    }

    /// Whether it is of the whole certificate, and not of its key alone.
    fn is_certificate(&self, certificate: &Certificate) -> bool {
        match self {
            Self::Certificate(known) => known == certificate,
            Self::PublicKey(_) => false,
            Self::Hash(matching, known) => hash(*matching, certificate.as_der()) == *known,
        }
    }

    /// Whether it is of this SubjectPublicKeyInfo.
    pub fn is_key(&self, key: &[u8]) -> bool {
        match self {
            Self::Certificate(_) => false,
            Self::PublicKey(known) => known.as_der() == key,
            Self::Hash(matching, known) => hash(*matching, key) == *known,
        }
    }
}

fn hash(matching: Matching, bytes: &[u8]) -> Vec<u8> {
    match matching {
        Matching::Sha256 => Sha256::digest(bytes).to_vec(),
        Matching::Sha384 => Sha384::digest(bytes).to_vec(),
        Matching::Sha512 => Sha512::digest(bytes).to_vec(),
        _ => bytes.to_vec(),
    }
}

/// What a client knows of the certificate of its server, for
/// [`DtlsConnector::with_certificate`](crate::DtlsConnector::with_certificate).
///
/// A [`Certificate`] can be given in its place, which is then the server's own.
#[derive(Clone, Debug)]
pub struct ServerCertificate {
    usage: CertificateUsage,
    stored: Stored,
    name: Option<ServerName>,
    checks: CertificateChecks,
}

impl ServerCertificate {
    /// The server has to show exactly this certificate. Who signed it does not matter, nor what
    /// names it has: "domain-issued certificate".
    ///
    /// Only a client of LwM2M 1.0 also compares [the name](Self::with_server_name) (LwM2M 1.0.2,
    /// section 7.1.9).
    pub fn exactly(certificate: Certificate) -> Self {
        let usage = CertificateUsage::DomainIssuedCertificate;
        Self::of(usage, Stored::Certificate(certificate))
    }

    fn of(usage: CertificateUsage, stored: Stored) -> Self {
        Self {
            usage,
            stored,
            name: None,
            checks: CertificateChecks::new(),
        }
    }

    /// The server has to show a certificate with its name that this authority has signed, or one that
    /// leads to it: "trust anchor assertion". It is [`DtlsError::Authority`] when it is not that of an
    /// authority.
    pub fn signed_by(authority: Certificate) -> Result<Self, DtlsError> {
        let usage = CertificateUsage::TrustAnchorAssertion;
        let stored = Stored::Certificate(of_authority(authority)?);
        Ok(Self::of(usage, stored))
    }

    /// What the resources 4, 13 and 15 of an instance of the Security object say (LwM2M Transport
    /// 1.1, section 5.2.8.7). `stored` is the Server Public Key: a certificate or a public key in DER,
    /// or with a `matching` that says so the hash of one.
    ///
    /// [`CaConstraint`](CertificateUsage::CaConstraint) and
    /// [`ServiceCertificateConstraint`](CertificateUsage::ServiceCertificateConstraint) also need
    /// [`with_checks`](Self::with_checks), with an authority that is trusted in any case.
    ///
    /// A public key, or the hash of one, says nothing but that. With
    /// [`TrustAnchorAssertion`](CertificateUsage::TrustAnchorAssertion) it is then not known until
    /// when the authority is valid, nor for [which names](CertificateChecks::with_authority) it may
    /// sign, as it could show another certificate with the same key. Store the certificate where
    /// that matters. When it is the server's own key, its certificate also has to have [the
    /// name](Self::with_server_name) of the server, which one that is known in full, or by its
    /// hash, need not have (section 5.2.8.3). So for a server whose certificate has no name, store
    /// the certificate, or the hash of all of it. A client of LwM2M 1.0 always needs the name
    /// (LwM2M 1.0.2, section 7.1.9).
    pub fn new(
        usage: CertificateUsage,
        matching: Matching,
        stored: impl Into<Vec<u8>>,
    ) -> Result<Self, DtlsError> {
        let stored = Stored::new(matching, stored.into())?;
        if usage == CertificateUsage::TrustAnchorAssertion
            && let Stored::Certificate(authority) = &stored
        {
            of_authority(authority.clone())?;
        }
        Ok(Self::of(usage, stored))
    }

    /// The name that the certificate has to have, and that the server is asked for. Without this it
    /// is the host that the client connects to. It is for a server that is found by its IP address,
    /// or behind another name.
    ///
    /// A certificate that has to have the name may have others, but none with a wildcard: with one it is
    /// refused (RFC 7925, section 4.4.1).
    ///
    /// The certificate is checked in the same way when the bootstrap server connects to the device.
    /// It then has to have this name too, or the host of the bootstrap server's account. Only one
    /// that is known in full, or by its hash, does without it then, also for a device of LwM2M 1.0:
    /// that asks for the name when the device is the DTLS client (LwM2M 1.0.2, section 7.1.9).
    pub fn with_server_name(self, name: &str) -> Self {
        Self {
            name: Some(ServerName::new(name)),
            ..self
        }
    }

    /// The time, what was revoked, and for the two usages that need them the authorities that are trusted
    /// in any case.
    pub fn with_checks(self, checks: CertificateChecks) -> Self {
        Self { checks, ..self }
    }

    /// Of a client that connects to this host.
    pub(super) fn verifier(self, host: &str) -> Result<Verifier, DtlsError> {
        let name = self.name.clone().unwrap_or_else(|| ServerName::new(host));
        if self.name.is_some() && name.is_malformed() {
            return Err(DtlsError::ServerName);
        }
        let constrains = matches!(
            self.usage,
            CertificateUsage::CaConstraint | CertificateUsage::ServiceCertificateConstraint
        );
        if constrains && self.checks.authorities.is_empty() {
            return Err(DtlsError::NoAuthorities);
        }
        Ok(Verifier {
            expected: self,
            name,
            always_has_name: false,
        })
    }
}

impl From<Certificate> for ServerCertificate {
    fn from(certificate: Certificate) -> Self {
        Self::exactly(certificate)
    }
}

/// Decides for a client whether it is talking with its server.
#[derive(Clone, Debug)]
pub struct Verifier {
    expected: ServerCertificate,
    name: ServerName,
    /// Whether a certificate that is known in full has to have the name too.
    always_has_name: bool,
}

impl Verifier {
    /// Whether the other one expects the same of a server. The clocks are not compared, nor what was
    /// revoked.
    pub fn is_same(&self, other: &Self) -> bool {
        let of = |it: &Self| {
            let ServerCertificate {
                usage,
                stored,
                checks,
                ..
            } = it.expected.clone();
            (usage, stored, checks.authorities, it.name.clone())
        };
        of(self) == of(other)
    }

    /// The same for a server with another name.
    pub fn with_server_name(self, name: &str) -> Result<Self, DtlsError> {
        self.expected.with_server_name(name).verifier(name)
    }

    /// The same for a client of this version. One of LwM2M 1.0 compares the name whatever it knows
    /// of the certificate (LwM2M 1.0.2, section 7.1.9), and later ones do not when they know all of
    /// it (LwM2M Transport 1.1, section 5.2.8.3). A device that lets its server connect is the DTLS
    /// server then, and that section asks for the name only of the DTLS client.
    pub fn of_version(self, version: ProtocolVersion) -> Self {
        Self {
            always_has_name: version == ProtocolVersion::V1_0,
            ..self
        }
    }

    /// The certificate that the server shows, if it is known in full.
    pub fn certificate(&self) -> Option<&Certificate> {
        let is_of_server = matches!(
            self.expected.usage,
            CertificateUsage::ServiceCertificateConstraint
                | CertificateUsage::DomainIssuedCertificate
        );
        match &self.expected.stored {
            Stored::Certificate(certificate) if is_of_server => Some(certificate),
            _ => None,
        }
    }

    pub fn revoked(&self) -> Option<&RevokedCertificates> {
        self.expected.checks.revoked()
    }

    /// The name to ask the server for (RFC 6066, section 3).
    pub fn name_to_ask_for(&self) -> Option<&str> {
        self.name.to_ask_for()
    }

    /// What decides in one handshake, and what its session then relies on.
    pub fn of_session(self) -> Deciding {
        let relied = self.revoked().cloned().map(Relied::new);
        Deciding {
            verifier: self,
            relied,
            accepted: Accepted::default(),
        }
    }

    /// Gives all that this relies on.
    pub fn check(&self, shown: &Shown) -> Result<BTreeSet<Name>, PeerRejected> {
        let ServerCertificate {
            usage,
            stored,
            checks,
            ..
        } = &self.expected;
        checks.refuse_revoked(shown)?;
        let is_known = || known(stored.is_of(&shown.own));
        let has_name = |forms| {
            let own = shown.own.read().map_err(|_| PeerRejected::BadCertificate)?;
            known(self.name.is_in(&own, forms))
        };
        // Only the certificate itself does without the name, and not for a client of LwM2M 1.0. Its
        // key alone does not, as it can be in another certificate (LwM2M Transport 1.1, section
        // 5.2.8.3).
        let is_certificate_or_has_name = |forms| {
            if stored.is_certificate(&shown.own) && !self.always_has_name {
                Ok(())
            } else {
                has_name(forms)
            }
        };
        let mut relied = match usage {
            CertificateUsage::CaConstraint => {
                checks.follow(shown, &checks.anchors(), Peer::Server, |through, forms| {
                    known(through.iter().any(|authority| stored.is_of(authority)))?;
                    has_name(forms)
                })
            }
            CertificateUsage::ServiceCertificateConstraint => {
                is_known()?;
                checks.follow(shown, &checks.anchors(), Peer::Server, |_, forms| {
                    is_certificate_or_has_name(forms)
                })
            }
            CertificateUsage::TrustAnchorAssertion => {
                let anchors: Vec<_> = match stored {
                    Stored::Certificate(authority) => vec![Anchor::Authority(authority)],
                    Stored::PublicKey(key) => vec![Anchor::PublicKey(key.as_der())],
                    // A server that is known by a hash has to show the authority (RFC 7671, section
                    // 5.2.2).
                    Stored::Hash(..) => {
                        let known = shown.others.iter().filter(|other| stored.is_of(other));
                        known.map(Anchor::Authority).collect()
                    }
                };
                // Of this authority nothing else is known.
                let key = match stored {
                    Stored::PublicKey(key) => Some(Name::of_key(key.as_der())),
                    _ => None,
                };
                let key = key.into_iter().collect();
                checks.refuse(&key)?;
                let accept = |_: &[&Certificate], forms| has_name(forms);
                let relied = checks.follow(shown, &anchors, Peer::Server, accept);
                relied.map(|relied| &relied | &key)
            }
            CertificateUsage::DomainIssuedCertificate => {
                is_known()?;
                checks.is_valid(&shown.own)?;
                is_certificate_or_has_name(Forms::ALL).map(|()| BTreeSet::new())
            }
            _ => Err(PeerRejected::CertificateUnknown),
        }?;
        relied.extend(shown.names.iter().cloned());
        Ok(relied)
    }
}

/// A [`Verifier`] in one handshake.
pub struct Deciding {
    verifier: Verifier,
    pub relied: Option<Relied>,
    pub accepted: Accepted,
}

/// The most bytes of certificates that a client remembers of its server.
pub const MAX_REMEMBERED: usize = 8 * 1024;

/// The certificates that were accepted in one handshake, as the server has shown them. The server has proved
/// that it has the private key only once the handshake is done.
#[derive(Clone, Default)]
pub struct Accepted(Arc<Mutex<Option<CachedCertificate>>>);

impl Accepted {
    fn set(&self, chain: &[&[u8]]) {
        let length: usize = chain.iter().map(|der| der.len()).sum();
        let is_short = length <= MAX_REMEMBERED;
        *self.get() = is_short.then(|| CachedCertificate::x509(chain));
    }

    pub fn take(&self) -> Option<CachedCertificate> {
        self.get().take()
    }

    fn get(&self) -> std::sync::MutexGuard<'_, Option<CachedCertificate>> {
        // Nothing here panics half way.
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl PeerVerifier for Deciding {
    fn verify_certificate(&self, chain: &[&[u8]]) -> Result<Option<String>, PeerRejected> {
        let relied = self.verifier.check(&Shown::read(chain)?)?;
        if let Some(kept) = &self.relied {
            kept.set(relied);
        }
        self.accepted.set(chain);
        Ok(None)
    }
}
