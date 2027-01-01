//! The sessions that clients can go on with.

use std::{fmt, panic::AssertUnwindSafe, time::Instant};

use dtls::SessionStore;

/// What a [`DtlsServer`](crate::DtlsServer) keeps of a session, so that its client can go on with it
/// in another handshake, which needs no public keys (RFC 5246, section 7.3). It has the secret of the
/// session, which nothing here gives away, and what the client has shown.
///
/// A clone is the same one. The secret is wiped from memory when the last is dropped.
#[derive(Clone, Debug)]
pub struct DtlsSession(pub(super) dtls::Session);

impl DtlsSession {
    /// What a client asks for it by. Anybody on the way can read that.
    pub fn id(&self) -> &[u8] {
        self.0.id()
    }

    /// When its full handshake was done. It is good for 24 hours from then (RFC 5246, appendix F.1.4).
    pub fn started_at(&self) -> Instant {
        self.0.started_at().into()
    }

    /// Whether both are of a client with the same identity, raw public key or certificate.
    pub fn is_of_client_of(&self, other: &Self) -> bool {
        self.0.has_peer_of(&other.0)
    }
}

/// Where a [`DtlsServer`](crate::DtlsServer) keeps its sessions, if not in a store of its own: see
/// [`DtlsCredentials::with_session_store`](crate::DtlsCredentials::with_session_store).
///
/// A session comes here at the end of a full handshake, so only from a client that has proved who it
/// is. An application that makes one of these sees to these points:
///
/// - It has a limit. A session has the certificates of its client in it.
/// - It has one session of each client, the newest ([`DtlsSession::is_of_client_of`]), or one client
///   can push out all others.
/// - It drops what it takes out, also after 24 hours, as only that wipes the secret.
///
/// It is called in the middle of a handshake, and all clients wait for it. It need not look at whether
/// the client may still come in: the server asks the
/// [`DtlsCredentials`](crate::DtlsCredentials) again.
pub trait DtlsSessionStore: Send + Sync + 'static {
    /// Keeps a session, by its [`id`](DtlsSession::id).
    fn insert(&self, session: DtlsSession);

    /// The session with this ID, which stays here. Anybody can ask for any.
    fn get(&self, id: &[u8]) -> Option<DtlsSession>;

    /// Forgets the session with this ID, if it is here: it has failed, or is too old.
    fn remove(&self, id: &[u8]);
}

/// One of an application, as `dtls-rs` has it.
pub struct Given(AssertUnwindSafe<Box<dyn DtlsSessionStore>>);

impl Given {
    pub fn new(store: impl DtlsSessionStore) -> Self {
        Self(AssertUnwindSafe(Box::new(store)))
    }
}

impl fmt::Debug for Given {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Given(..)")
    }
}

impl SessionStore for Given {
    fn insert(&self, session: dtls::Session) {
        self.0.insert(DtlsSession(session));
    }

    fn get(&self, id: &[u8]) -> Option<dtls::Session> {
        self.0.get(id).map(|session| session.0)
    }

    fn remove(&self, id: &[u8]) {
        self.0.remove(id);
    }
}
