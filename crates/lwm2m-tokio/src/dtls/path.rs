//! Whether a certificate leads to an authority that is trusted (RFC 5280, section 6).

use std::{
    cell::Cell,
    sync::atomic::{AtomicU32, Ordering},
    time::Duration,
};

use dtls::{
    PeerRejected,
    crypto::{HashAlgorithm, SignatureAlgorithm, rust_crypto::default_provider},
};
use rustls_pki_types::{
    AlgorithmIdentifier, CertificateDer, InvalidSignature, SignatureVerificationAlgorithm,
    TrustAnchor, UnixTime, alg_id,
};
use webpki::{EndEntityCert, KeyUsage as Purpose, VerifiedPath, anchor_from_trusted_cert};
use x509_cert::{
    der::{Decode, Encode, Error, asn1::AnyRef},
    ext::pkix::{BasicConstraints, KeyUsage, NameConstraints},
};

use super::{Certificate, names::Forms};

/// The most certificates that a peer may show. At least three have to be taken without that of the
/// authority (RFC 7925, section 4.4.4), which some send too.
pub const MAX_CHAIN: usize = 4;

#[cfg(test)]
thread_local! {
    static LOOKED_AT: Cell<u32> = const { Cell::new(0) };
}

/// How many signatures have been looked at in this thread since the last call.
#[cfg(test)]
pub fn looked_at() -> u32 {
    LOOKED_AT.take()
}

/// The most signatures that are looked at for one peer. A chain that is as long as it can be needs
/// 3 or 4, and more when there are several authorities with one name.
const MAX_SIGNATURES: u32 = 8;

/// The peer whose certificate it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Peer {
    Client,
    Server,
}

/// What a certificate can lead to.
pub enum Anchor<'a> {
    /// An authority, whose certificate is known.
    Authority(&'a Certificate),
    /// One of which only the public key is known, a SubjectPublicKeyInfo in DER.
    PublicKey(&'a [u8]),
}

/// Follows the certificate of a peer to one of `anchors`, through some of the others that it has
/// shown. `accept` is given the authorities on the way, that of the anchor last if it is known, and
/// the forms of names that count below them. When it refuses them, another way is looked for.
pub fn follow(
    leaf: &Certificate,
    others: &[Certificate],
    anchors: &[Anchor<'_>],
    peer: Peer,
    now: Duration,
    accept: impl Fn(&[&Certificate], Forms) -> Result<(), PeerRejected>,
) -> Result<(), PeerRejected> {
    let signatures = AtomicU32::new(0);
    let der = CertificateDer::from(leaf.as_der());
    let entity = EndEntityCert::try_from(&der).map_err(|error| reason(&error))?;
    let shown: Vec<_> = (others.iter())
        .map(|other| CertificateDer::from(other.as_der()))
        .collect();
    let search = |anchor: TrustAnchor<'_>, authority: Option<&Certificate>| {
        // What webpki does not look at. It is only asked about a path whose signatures are right.
        let refused = Cell::new(None);
        let check = |path: &VerifiedPath<'_>| {
            let through = path.intermediate_certificates().filter_map(|on_the_way| {
                let der = on_the_way.der();
                others.iter().find(|other| other.as_der() == &der[..])
            });
            let mut through: Vec<_> = through.collect();
            let result = is_allowed(leaf, &through, authority, now).and_then(|forms| {
                through.extend(authority);
                accept(&through, forms)
            });
            refused.set(result.err());
            // Its other errors are not for this one.
            result.map_err(|_| webpki::Error::UnknownIssuer)
        };
        let schemes = SCHEMES.each_ref().map(|scheme| Counted {
            scheme,
            signatures: &signatures,
        });
        let schemes = schemes
            .each_ref()
            .map(|it| it as &dyn SignatureVerificationAlgorithm);
        let purpose = match peer {
            Peer::Client => Purpose::client_auth(),
            Peer::Server => Purpose::server_auth(),
        };
        let anchors = [anchor];
        let found = entity.verify_for_usage(
            &schemes,
            &anchors,
            &shown,
            UnixTime::since_unix_epoch(now),
            purpose,
            None,
            Some(&check),
        );
        found.map(drop).map_err(|error| match refused.take() {
            Some(refused) if matches!(error, webpki::Error::UnknownIssuer) => refused,
            _ => reason(&error),
        })
    };

    // Why the last one was refused that is more than another authority.
    let mut refused = PeerRejected::UnknownCa;
    let mut try_one = |anchor: TrustAnchor<'_>, authority: Option<&Certificate>| match search(
        anchor, authority,
    ) {
        Ok(()) => true,
        Err(why) => {
            if why != PeerRejected::UnknownCa {
                refused = why;
            }
            false
        }
    };
    for anchor in anchors {
        match anchor {
            Anchor::Authority(authority) => {
                let der = CertificateDer::from(authority.as_der());
                if let Ok(anchor) = anchor_from_trusted_cert(&der)
                    && try_one(anchor, Some(authority))
                {
                    return Ok(());
                }
            }
            Anchor::PublicKey(key) => {
                let Some(key) = contents(key) else {
                    continue;
                };
                // It says nothing of its name, so it can be who signed any of them.
                for signed in std::iter::once(leaf).chain(others) {
                    let Some(issuer) = signed.issuer() else {
                        continue;
                    };
                    let anchor = TrustAnchor {
                        subject: contents(&issuer).unwrap_or_default().into(),
                        subject_public_key_info: key.into(),
                        name_constraints: None,
                    };
                    if try_one(anchor, None) {
                        return Ok(());
                    }
                }
            }
        }
    }
    Err(refused)
}

/// Whether each certificate on the way may do what it does there. webpki does not look at Key Usage,
/// and takes an anchor for what it is given as. The forms of names that count are the result.
fn is_allowed(
    leaf: &Certificate,
    through: &[&Certificate],
    authority: Option<&Certificate>,
    now: Duration,
) -> Result<Forms, PeerRejected> {
    let malformed = |_| PeerRejected::BadCertificate;
    let leaf = leaf.read().map_err(malformed)?;
    // A client or a server signs the handshake (RFC 7925, section 4.4.4).
    let usage = leaf.tbs_certificate().get_extension::<KeyUsage>();
    if usage
        .map_err(malformed)?
        .is_some_and(|(_, usage)| !usage.digital_signature())
    {
        return Err(PeerRejected::UnsupportedCertificate);
    }
    if let Some(authority) = authority {
        authority.is_valid_at(now)?;
        if authority.may_sign().map_err(malformed)? < Some(through.len()) {
            return Err(PeerRejected::CertificateUnknown);
        }
    }
    let mut forms = Forms::ALL;
    for on_the_way in through.iter().copied().chain(authority) {
        if on_the_way.may_sign().map_err(malformed)?.is_none() {
            return Err(PeerRejected::UnsupportedCertificate);
        }
        let read = on_the_way.read().map_err(malformed)?;
        let constraints = read.tbs_certificate().get_extension::<NameConstraints>();
        if let Some((_, constraints)) = constraints.map_err(malformed)? {
            forms = forms.below(&constraints);
        }
    }
    Ok(forms)
}

impl Certificate {
    /// How many more certificates of authorities can follow this one on the way to that of a
    /// peer, if it is of an authority (RFC 5280, sections 4.2.1.3 and 4.2.1.9).
    pub(super) fn may_sign(&self) -> Result<Option<usize>, Error> {
        let read = self.read()?;
        let fields = read.tbs_certificate();
        let Some((_, constraints)) = fields.get_extension::<BasicConstraints>()? else {
            return Ok(None);
        };
        let usage = fields.get_extension::<KeyUsage>()?;
        if !constraints.ca || usage.is_some_and(|(_, usage)| !usage.key_cert_sign()) {
            return Ok(None);
        }
        let length = constraints.path_len_constraint;
        Ok(Some(length.map_or(usize::MAX, usize::from)))
    }

    /// Whether its dates include this time, since the Unix epoch.
    pub(super) fn is_valid_at(&self, now: Duration) -> Result<(), PeerRejected> {
        let read = self.read().map_err(|_| PeerRejected::BadCertificate)?;
        let validity = read.tbs_certificate().validity();
        let (from, to) = (validity.not_before, validity.not_after);
        if (from.to_unix_duration()..=to.to_unix_duration()).contains(&now) {
            Ok(())
        } else {
            Err(PeerRejected::CertificateExpired)
        }
    }

    /// The name of who signed it, in DER.
    fn issuer(&self) -> Option<Vec<u8>> {
        self.read().ok()?.tbs_certificate().issuer().to_der().ok()
    }
}

/// What is in a value in DER, without its tag and length.
fn contents(der: &[u8]) -> Option<&[u8]> {
    Some(AnyRef::from_der(der).ok()?.value())
}

/// What the peer is told of why it is refused.
fn reason(error: &webpki::Error) -> PeerRejected {
    use webpki::Error::*;
    match error {
        CertExpired { .. } | CertNotValidYet { .. } | InvalidCertValidity => {
            PeerRejected::CertificateExpired
        }
        UnknownIssuer => PeerRejected::UnknownCa,
        CaUsedAsEndEntity
        | EndEntityUsedAsCa
        | EmptyEkuExtension
        | RequiredEkuNotFoundContext(_)
        | SignatureAlgorithmMismatch
        | UnsupportedSignatureAlgorithmContext(_)
        | UnsupportedSignatureAlgorithmForPublicKeyContext(_)
        | UnsupportedCriticalExtension
        | UnsupportedCertVersion => PeerRejected::UnsupportedCertificate,
        NameConstraintViolation
        | PathLenConstraintViolated
        | MaximumNameConstraintComparisonsExceeded
        | MaximumPathBuildCallsExceeded
        | MaximumPathDepthExceeded
        | MaximumSignatureChecksExceeded => PeerRejected::CertificateUnknown,
        _ => PeerRejected::BadCertificate,
    }
}

/// How a certificate can be signed: the curve of the authority's key, and the hash.
#[derive(Debug)]
struct Scheme {
    public_key: AlgorithmIdentifier,
    signature: AlgorithmIdentifier,
    hash: HashAlgorithm,
}

const fn scheme(
    public_key: AlgorithmIdentifier,
    signature: AlgorithmIdentifier,
    hash: HashAlgorithm,
) -> Scheme {
    Scheme {
        public_key,
        signature,
        hash,
    }
}

/// ECDSA with SHA-256 or a stronger hash (RFC 7925, section 4.4.4), whatever the curve is: many tools
/// sign with SHA-256 unless they are told otherwise. SHA-512 is not offered to a peer.
static SCHEMES: [Scheme; 4] = {
    use alg_id::{ECDSA_P256, ECDSA_P384, ECDSA_SHA256, ECDSA_SHA384};
    const SHA256: HashAlgorithm = HashAlgorithm::SHA256;
    const SHA384: HashAlgorithm = HashAlgorithm::SHA384;
    [
        scheme(ECDSA_P256, ECDSA_SHA256, SHA256),
        scheme(ECDSA_P384, ECDSA_SHA384, SHA384),
        scheme(ECDSA_P384, ECDSA_SHA256, SHA256),
        scheme(ECDSA_P256, ECDSA_SHA384, SHA384),
    ]
};

/// The SubjectPublicKeyInfo with this algorithm and point (RFC 5480, section 2).
fn whole(algorithm: &[u8], point: &[u8]) -> Option<Vec<u8>> {
    // All that is right is shorter than 128 bytes, so each length has one byte.
    let short = |length: usize| u8::try_from(length).ok().filter(|length| *length < 128);
    let bits = [3, short(point.len() + 1)?, 0];
    let algorithm = [&[0x30, short(algorithm.len())?], algorithm].concat();
    let length = short(algorithm.len() + bits.len() + point.len())?;
    Some([&[0x30, length], &algorithm[..], &bits, point].concat())
}

/// Looks at signatures, and at no more than [`MAX_SIGNATURES`]: whoever connects can send
/// certificates that look right until then.
#[derive(Debug)]
struct Counted<'a> {
    scheme: &'static Scheme,
    signatures: &'a AtomicU32,
}

impl SignatureVerificationAlgorithm for Counted<'_> {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        if self.signatures.fetch_add(1, Ordering::Relaxed) >= MAX_SIGNATURES {
            return Err(InvalidSignature);
        }
        #[cfg(test)]
        LOOKED_AT.set(LOOKED_AT.get() + 1);
        let public_key = whole(&self.scheme.public_key, public_key).ok_or(InvalidSignature)?;
        let provider = default_provider();
        let digest = provider
            .digest(self.scheme.hash, message)
            .map_err(|_| InvalidSignature)?;
        let verification = provider.signature_verification;
        verification
            .verify_signature_with_public_key(
                &public_key,
                &digest,
                signature,
                SignatureAlgorithm::ECDSA,
            )
            .map_err(|_| InvalidSignature)
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        self.scheme.public_key
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        self.scheme.signature
    }
}
