//! Which certificates do not count any more, though everything in them is right.

use std::{
    collections::BTreeSet,
    fmt,
    sync::{Arc, Mutex, PoisonError},
};

use dtls::PeerRejected;
use sha2::{Digest, Sha256};
use tokio::sync::watch;
use x509_cert::{
    der::{Decode, Encode},
    name::Name as Issuer,
};

use super::{Certificate, DtlsError};

/// What tells a certificate from others, as an authority that revokes it would say it.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Name {
    /// The SHA-256 of who signed it, in DER, and its serial number without the zeros before it. Each session
    /// has some of these, so they are short.
    Serial([u8; 32]),
    /// The SHA-256 of its SubjectPublicKeyInfo.
    PublicKey([u8; 32]),
}

impl Name {
    fn of_serial(issuer: &Issuer, number: &[u8]) -> Option<Self> {
        let zeros = number.iter().take_while(|byte| **byte == 0).count();
        let hash = Sha256::new().chain_update(issuer.to_der().ok()?);
        let hash = hash.chain_update(number.get(zeros..)?);
        Some(Self::Serial(hash.finalize().into()))
    }

    /// That of a key that is a SubjectPublicKeyInfo.
    pub fn of_key(key: &[u8]) -> Self {
        Self::PublicKey(Sha256::digest(key).into())
    }

    /// All that the certificate in `der` can be named by. There is nothing when it is none.
    pub fn all_of(der: &[u8]) -> impl Iterator<Item = Self> + use<> {
        let read = x509_cert::Certificate::from_der(der).ok();
        let names = read.map(|read| {
            let fields = read.tbs_certificate();
            let serial = Self::of_serial(fields.issuer(), fields.serial_number().as_bytes());
            let key = fields.subject_public_key_info().to_der().ok();
            [serial, key.map(|key| Self::of_key(&key))]
        });
        names.into_iter().flatten().flatten()
    }
}

/// A certificate that was revoked, for [`RevokedCertificates`].
///
/// It is named without having all of it, in one of two ways:
///
/// - **By who signed it and its serial number**, as an authority does in its lists (RFC 5280, section 5.3).
///   That is this certificate, and no other.
/// - **By its public key**, which is every certificate with that key, whoever signs it and when. It is for a
///   key that somebody else has got to know. It is the only way for an account that has just the public key
///   of its server, or the hash of one: whoever has the private key can make another certificate for it.
///
/// There is no way to name it by the hash of the whole certificate. Of an ECDSA signature anyone can make another
/// one that is right too, and with that the same certificate has another hash.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct RevokedCertificate(Name);

impl RevokedCertificate {
    /// The one with this serial number that this authority has signed. `issuer` is the name of the authority
    /// in DER, with the same bytes as the certificate has it, and `serial_number` has its highest byte first.
    /// It is [`DtlsError::Issuer`] when that is not a name.
    pub fn new(issuer: &[u8], serial_number: &[u8]) -> Result<Self, DtlsError> {
        let issuer = Issuer::from_der(issuer).map_err(|_| DtlsError::Issuer)?;
        let name = Name::of_serial(&issuer, serial_number);
        name.map(Self).ok_or(DtlsError::Issuer)
    }

    /// This one, by who signed it and its serial number.
    pub fn of(certificate: &Certificate) -> Result<Self, DtlsError> {
        let read = certificate.read().map_err(|_| DtlsError::Certificate)?;
        let fields = read.tbs_certificate();
        let name = Name::of_serial(fields.issuer(), fields.serial_number().as_bytes());
        name.map(Self).ok_or(DtlsError::Certificate)
    }

    /// Each with the public key that has this SHA-256. It is that of the SubjectPublicKeyInfo in DER, as
    /// [`RawPublicKey::as_der`](crate::RawPublicKey::as_der) gives it.
    pub fn with_public_key(sha256: [u8; 32]) -> Self {
        Self(Name::PublicKey(sha256))
    }
}

impl fmt::Debug for RevokedCertificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let hex = |bytes: &[u8]| super::raw::Hex(bytes).to_string();
        match &self.0 {
            Name::Serial(hash) => {
                let hash = hex(hash);
                write!(f, "RevokedCertificate(number, SHA-256 {hash})")
            }
            Name::PublicKey(hash) => {
                write!(f, "RevokedCertificate(public key, SHA-256 {})", hex(hash))
            }
        }
    }
}

/// The certificates that do not count any more, such as of a server whose private key was stolen.
/// [`CertificateChecks::with_revoked`](crate::CertificateChecks::with_revoked) takes it.
///
/// **Nothing here asks anybody for them**: the application has to know them, such as from an update of its
/// software. That is the way of small devices, which need neither OCSP nor lists of an authority (RFC 7925,
/// section 4.4.3).
///
/// A clone is the same list, so the application keeps one and can change it while its clients run. That
/// counts at once:
///
/// - A server that shows such a certificate is refused with the alert certificate_revoked (44). So it is with
///   one of an authority on the way to it, and with an authority that the device trusts.
/// - A session with a server that has shown one ends, and no other goes on with it. The client then connects
///   again, and the handshake fails. What follows is what a client does after any that failed: it tries again,
///   and an [`Endpoint`](crate::Endpoint) asks its bootstrap server for other credentials (LwM2M Transport
///   1.1.1, section 5.2.8.6).
/// - A server does the same with its clients, when it has the list in
///   [`with_certificate_authorities`](crate::DtlsCredentials::with_certificate_authorities): it refuses such a
///   client, and ends the session that it has.
///
/// Nobody can send a device other credentials when the certificate of its bootstrap server is revoked. They
/// then have to come in another way, such as also with an update (the same section).
///
/// ```
/// use lwm2m_client::objects::SecurityAccount;
/// use lwm2m_tokio::{
///     AccountConnector, CertificateChecks, DtlsError, RevokedCertificate, RevokedCertificates,
///     UnsupportedAccount,
/// };
///
/// // Give this to `Endpoint::new` or `Bootstrap::new` with what they ask of a connector.
/// fn connector(
///     account: &SecurityAccount,
///     revoked: &RevokedCertificates,
/// ) -> Result<AccountConnector, UnsupportedAccount> {
///     let checks = CertificateChecks::new().with_revoked(revoked.clone());
///     AccountConnector::with_checks(account, &checks)
/// }
///
/// // And this is for when the software was updated.
/// fn updated(
///     revoked: &RevokedCertificates,
///     from_update: &[(Vec<u8>, Vec<u8>)],
/// ) -> Result<(), DtlsError> {
///     let all = from_update
///         .iter()
///         .map(|(issuer, serial_number)| RevokedCertificate::new(issuer, serial_number));
///     revoked.replace(all.collect::<Result<Vec<_>, _>>()?);
///     Ok(())
/// }
/// ```
#[derive(Clone)]
pub struct RevokedCertificates(Arc<watch::Sender<BTreeSet<Name>>>);

impl RevokedCertificates {
    /// None yet.
    pub fn new() -> Self {
        Self(Arc::new(watch::Sender::new(BTreeSet::new())))
    }

    /// Has this one too from now on.
    pub fn add(&self, revoked: RevokedCertificate) {
        self.0.send_modify(|list| {
            list.insert(revoked.0);
        });
    }

    /// Has these from now on, and none of those before.
    pub fn replace(&self, revoked: impl IntoIterator<Item = RevokedCertificate>) {
        let list = revoked.into_iter().map(|revoked| revoked.0).collect();
        self.0.send_replace(list);
    }

    /// Whether any of them is revoked.
    pub(super) fn has_any(&self, names: &BTreeSet<Name>) -> bool {
        let list = self.0.borrow();
        names.iter().any(|name| list.contains(name))
    }

    pub(super) fn refuse(&self, names: &BTreeSet<Name>) -> Result<(), PeerRejected> {
        match self.has_any(names) {
            true => Err(PeerRejected::CertificateRevoked),
            false => Ok(()),
        }
    }

    /// Ends once it has changed since this was called, also when it is only waited for later.
    pub(super) fn changed(&self) -> impl Future<Output = ()> + Send + use<> {
        let mut changes = self.0.subscribe();
        // It keeps the list, so that there is always somebody who can change it.
        let list = self.clone();
        async move {
            let _ = changes.changed().await;
            drop(list);
        }
    }
}

/// Whether a list has changed since it was last looked at, if there is one.
pub struct Changes(Option<(RevokedCertificates, watch::Receiver<BTreeSet<Name>>)>);

impl Changes {
    pub fn of(list: Option<&RevokedCertificates>) -> Self {
        // It keeps the list, so that there is always somebody who can change it.
        Self(list.map(|list| (list.clone(), list.0.subscribe())))
    }

    /// Whether it has, which this says once for each time.
    pub fn take(&mut self) -> bool {
        let Some((_, changes)) = &mut self.0 else {
            return false;
        };
        let has_changed = changes.has_changed().unwrap_or(false);
        if has_changed {
            changes.mark_unchanged();
        }
        has_changed
    }

    /// Ends once [`Self::take`] has something to say.
    pub async fn wait(&self) {
        match &self.0 {
            Some((_, changes)) => drop(changes.clone().changed().await),
            None => std::future::pending().await,
        }
    }
}

impl Default for RevokedCertificates {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for RevokedCertificates {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self.0.borrow().len();
        write!(f, "RevokedCertificates({count})")
    }
}

/// What a session relies on: the certificates that its peer has shown, and the authority that they led to.
/// The library asks for them in each handshake, and a session goes on for longer than that.
#[derive(Clone)]
pub struct Relied {
    revoked: RevokedCertificates,
    names: Arc<Mutex<BTreeSet<Name>>>,
}

impl Relied {
    /// On nothing yet.
    pub fn new(revoked: RevokedCertificates) -> Self {
        Self {
            revoked,
            names: Arc::default(),
        }
    }

    pub fn set(&self, names: BTreeSet<Name>) {
        *self.names() = names;
    }

    fn names(&self) -> std::sync::MutexGuard<'_, BTreeSet<Name>> {
        // Nothing here panics half way.
        self.names.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether any of it was revoked since.
    pub fn is_revoked(&self) -> bool {
        self.revoked.has_any(&self.names())
    }

    /// As [`RevokedCertificates::changed`].
    pub fn changed(&self) -> impl Future<Output = ()> + Send + use<> {
        self.revoked.changed()
    }
}

/// Waits for this, and for ever when there is nothing that could change.
pub async fn or_never(changed: Option<impl Future<Output = ()>>) {
    match changed {
        Some(changed) => changed.await,
        None => std::future::pending().await,
    }
}
