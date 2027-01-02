//! The sessions of a server with all its clients, with no socket and no clock.

use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet, VecDeque},
    io,
    net::{IpAddr, Ipv6Addr},
    sync::Arc,
    time::{Duration, Instant},
};

use dtls::{
    HelloVerdict, MemorySessionStore, NamedGroup, PeerVerifier, SessionTicketKey,
    VerifiedClientHello,
    crypto::{Dtls12CipherSuite, rust_crypto::default_provider},
    verify_client_hello,
};
use lwm2m_core::dtls::{HandshakeParams, records};

use super::{
    DtlsConfig, DtlsCredentials, DtlsPeer,
    cached::Devices,
    calls::Call,
    credentials::{Claim, Clients, Identity, InSession},
    revoked::{Relied, RevokedCertificates},
    session::{
        MAX_DATAGRAM, Output, Own, SERVER_HANDSHAKE_TIMEOUT, Session, Setup, configure,
        suites_with_cbc,
    },
    store::Keep,
};
use crate::UdpPeer;

/// The largest datagram that is taken for a handshake. All that a client sends in one fits in it.
pub const MAX_HANDSHAKE_DATAGRAM: usize = 2048;

/// How many bytes a client may send in all for one handshake. With the longest identity a client
/// needs 1.5 kB, less with a raw public key, and 0.5 kB more than its certificate has. It repeats
/// that 6 times at most, and mostly not once.
const MAX_HANDSHAKE_BYTES: usize = 16 * 1024;

/// A cookie is good for one to two of these.
const COOKIE_PERIOD: Duration = Duration::from_secs(60);

/// The curves for the key exchange. The server takes the first that the client has, and just the first
/// when the client does not say which it has (RFC 8422, section 4). So that is the one which every
/// client has to have (LwM2M Transport 1.1, section 5.2.3).
const GROUPS: [NamedGroup; 3] = [
    NamedGroup::Secp256r1,
    NamedGroup::X25519,
    NamedGroup::Secp384r1,
];

/// How long a key makes session tickets. For as long again it opens them, and then it has to be gone
/// (RFC 9325, section 3.4).
const TICKET_KEY_TIME: Duration = Duration::from_secs(24 * 60 * 60);

/// For how long a client can go on with a session (RFC 5246, appendix F.1.4).
const KEPT_TIME: Duration = Duration::from_secs(24 * 60 * 60);

/// How long it is at least until something is looked at again, whoever says when.
const LEAST_PAUSE: Duration = Duration::from_secs(1);

/// A session is found by the address its datagrams come from. With Connection IDs (RFC 9146) it
/// will be found by those as well, and move: only this type would change.
pub struct Sessions {
    pub(super) limits: DtlsConfig,
    /// `None` while no handshake is taken.
    pub(super) trust: Option<Arc<Trust>>,
    /// What session tickets are sealed with, from the newest. There is none without tickets.
    ticket_keys: Vec<SessionTicketKey>,
    /// Whether all clients are the same one, so that a new session replaces any other.
    has_one_client: bool,
    /// What the secrets of the cookies are made of, and since when.
    cookie_key: ([u8; 32], Instant),
    /// There is at most one for an address, beside the session it may have. That one goes on until
    /// the handshake is done, as anyone can start one (RFC 6347, section 4.2.8).
    handshakes: BTreeMap<UdpPeer, Handshake>,
    /// The handshakes that this side has started, with a device at each address.
    pub(super) calls: BTreeMap<UdpPeer, Call>,
    /// The certificates of those devices.
    pub(super) devices: Devices,
    /// What came of them.
    pub(super) called: VecDeque<(u64, io::Result<DtlsPeer>)>,
    /// When to look for sessions in the store that are over. It is in [`Self::timers`]. `None` when there is
    /// nothing in the store.
    forget_kept_at: Option<Instant>,
    /// The handshakes of each network, from the oldest.
    by_network: BTreeMap<Ipv6Addr, BTreeSet<(u64, UdpPeer)>>,
    sessions: BTreeMap<u64, Established>,
    by_address: BTreeMap<UdpPeer, u64>,
    by_identity: BTreeMap<Identity, u64>,
    /// Of the sessions that were given up, by the address of the client, which has none since.
    farewells: BTreeMap<UdpPeer, Farewell>,
    pub(super) timers: BTreeSet<(Instant, Timer)>,
    /// The clients whose session was ended while there were handshakes, and how many handshakes there had been
    /// then. One of those may have asked for the credentials before.
    shut_out: Vec<(Identity, u64)>,
    /// How many handshakes there were. Each has its number, and so has the session it becomes.
    pub(super) count: u64,
    pub(super) send: VecDeque<(UdpPeer, Vec<u8>)>,
    received: VecDeque<(DtlsPeer, Vec<u8>)>,
}

/// Whom the server trusts, and what it shows them.
pub struct Trust {
    setup: Setup,
    pub clients: Arc<Clients>,
    pub own: Own,
    /// What it takes, and offers a device that it connects to. `None` is all but those with CBC.
    pub suites: Option<Vec<Dtls12CipherSuite>>,
    pub handshake: HandshakeParams,
    has_pre_shared_keys: bool,
    /// The sessions that clients can go on with.
    store: Option<Arc<dyn Keep>>,
}

impl Trust {
    /// It keeps this many sessions, if the application does not have a store for them.
    fn new(credentials: DtlsCredentials, max_kept_sessions: usize) -> Self {
        let every_suite = credentials.has_cbc().then(suites_with_cbc);
        let DtlsCredentials {
            pre_shared_keys,
            raw_public_keys,
            certificate,
            owners,
            suites,
            handshake,
            without_cbc: _,
            store,
        } = credentials;
        let (raw_public_key, endpoints) = raw_public_keys.unzip();
        let own = Own {
            raw_public_key,
            certificate,
        };
        let has_own = own.raw_public_key.is_some() || own.certificate.is_some();
        // The library needs one of the two. Without any, no key is found.
        let has_pre_shared_keys = pre_shared_keys.is_some() || !has_own;
        let clients = Arc::new(Clients::new(pre_shared_keys, endpoints, owners));
        let suites = suites.or(every_suite);
        let in_memory = || Arc::new(MemorySessionStore::new(max_kept_sessions)) as _;
        let store =
            (store.map(|given| given as _)).or_else(|| (max_kept_sessions > 0).then(in_memory));
        Self::with(
            clients,
            own,
            suites,
            handshake,
            has_pre_shared_keys,
            store,
            &[],
        )
    }

    /// The same one, which gives tickets with the first of these keys and takes those of all.
    fn with_ticket_keys(&self, keys: &[SessionTicketKey]) -> Self {
        Self::with(
            self.clients.clone(),
            self.own.clone(),
            self.suites.clone(),
            self.handshake,
            self.has_pre_shared_keys,
            self.store.clone(),
            keys,
        )
    }

    fn with(
        clients: Arc<Clients>,
        own: Own,
        suites: Option<Vec<Dtls12CipherSuite>>,
        handshake: HandshakeParams,
        has_pre_shared_keys: bool,
        store: Option<Arc<dyn Keep>>,
        ticket_keys: &[SessionTicketKey],
    ) -> Self {
        let mut config = configure(handshake, SERVER_HANDSHAKE_TIMEOUT)
            .kx_groups(&GROUPS)
            .max_handshake_bytes(MAX_HANDSHAKE_BYTES)
            .session_ticket_keys(ticket_keys);
        if let Some(store) = &store {
            config = config.session_store(store.clone());
        }
        if has_pre_shared_keys {
            config = config.with_psk_server(None, clients.clone());
        }
        if let Some(suites) = &suites {
            config = config.dtls12_cipher_suites(suites);
        }
        let has_own = own.raw_public_key.is_some() || own.certificate.is_some();
        let shown = has_own.then(|| (own.clone(), clients.clone() as Arc<dyn PeerVerifier>));
        Self {
            setup: Setup::new(config, shown),
            clients,
            own,
            suites,
            handshake,
            has_pre_shared_keys,
            store,
        }
    }
}

impl Trust {
    /// What decides in the next handshake, and what its session then relies on, if there is a list of what was
    /// revoked.
    pub fn in_session(&self) -> (Arc<dyn PeerVerifier>, Option<Relied>) {
        let clients = self.clients.clone();
        let Some(relied) = clients.revoked().cloned().map(Relied::new) else {
            return (clients, None);
        };
        let in_session = InSession {
            clients,
            relied: relied.clone(),
        };
        (Arc::new(in_session), Some(relied))
    }
}

struct Handshake {
    number: u64,
    session: Session,
    /// When it has something to do. It is in [`Sessions::timers`].
    timer: Instant,
}

/// How long until a client is told again that its session was given up. It doubles each time.
const LEAST_REMINDER: Duration = Duration::from_secs(10);
const LONGEST_REMINDER: Duration = Duration::from_secs(60 * 60);

/// What a client may not have heard: that its session was given up.
struct Farewell {
    given_up_at: Instant,
    identity: Identity,
    /// The alert, always the same record: the client takes it once.
    alert: Vec<Vec<u8>>,
    /// When to send it again. It is in [`Sessions::timers`].
    at: Instant,
    pause: Duration,
    /// When there is no more use in that. `None` when it is too far away for the clock.
    until: Option<Instant>,
}

struct Established {
    peer: DtlsPeer,
    session: Session,
    /// Whether the client has sent any data. It then has the end of the handshake, and nothing left
    /// to send that is not encrypted.
    heard: bool,
    /// Whether this side has sent any.
    has_sent: bool,
    /// When it ends unless the client sends something. It is in [`Sessions::timers`].
    ends_at: Option<Instant>,
    /// When the library has something to do, or before that. It is in [`Sessions::timers`].
    library_at: Instant,
}

/// A handshake that is done.
pub struct Made {
    pub number: u64,
    pub session: Session,
    pub claim: Claim,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Timer {
    Handshake(UdpPeer),
    Call(UdpPeer),
    Session(u64),
    Farewell(UdpPeer),
    /// It is time for another key for tickets.
    TicketKey,
    /// The library has something to do for a session.
    Library(u64),
    /// A session that is kept for its client is over.
    KeptSessions,
}

impl Sessions {
    /// # Panics
    ///
    /// When the operating system has no randomness.
    pub fn new(limits: DtlsConfig, mut credentials: DtlsCredentials, now: Instant) -> Self {
        credentials.handshake = limits.handshake;
        let mut cookie_key = [0; 32];
        getrandom::fill(&mut cookie_key).expect("the operating system should give randomness");
        let trust = Trust::new(credentials, limits.max_kept_sessions);
        let has_tickets = limits.session_tickets;
        let mut sessions = Self {
            limits,
            trust: Some(Arc::new(trust)),
            ticket_keys: Vec::new(),
            has_one_client: false,
            cookie_key: (cookie_key, now),
            handshakes: BTreeMap::new(),
            calls: BTreeMap::new(),
            devices: Devices::default(),
            called: VecDeque::new(),
            forget_kept_at: None,
            by_network: BTreeMap::new(),
            sessions: BTreeMap::new(),
            by_address: BTreeMap::new(),
            by_identity: BTreeMap::new(),
            farewells: BTreeMap::new(),
            timers: BTreeSet::new(),
            shut_out: Vec::new(),
            count: 0,
            send: VecDeque::new(),
            received: VecDeque::new(),
        };
        if has_tickets {
            sessions.renew_ticket_key(now);
        }
        // A store of the application can have some already.
        sessions.forget_kept(now);
        sessions
    }

    /// Has the store forget the sessions that are over, so that no secret stays for longer than it is good for
    /// (RFC 5246, appendix F.1.4).
    fn forget_kept(&mut self, now: Instant) {
        let store = self.trust.as_ref().and_then(|trust| trust.store.as_ref());
        let next = store.and_then(|store| store.remove_over(now));
        self.forget_kept_at = next.map(|at| not_before(at, now));
        (self.timers).extend(self.forget_kept_at.map(|at| (at, Timer::KeptSessions)));
    }

    /// A session has come to the store, if there is one.
    fn has_kept(&mut self, now: Instant) {
        let has_store = (self.trust.as_ref()).is_some_and(|trust| trust.store.is_some());
        if has_store && self.forget_kept_at.is_none() {
            self.forget_kept_at = now.checked_add(KEPT_TIME);
            (self.timers).extend(self.forget_kept_at.map(|at| (at, Timer::KeptSessions)));
        }
    }

    /// Lets the library do what is due in a session, such as to forget its secret.
    fn library_timeout(&mut self, number: u64, now: Instant) {
        let Some(established) = self.sessions.get_mut(&number) else {
            return;
        };
        let output = established.session.handle_timeout(now);
        established.library_at = not_before(established.session.timeout, now);
        let timer = (established.library_at, Timer::Library(number));
        self.timers.insert(timer);
        self.go_on(number, output, now);
    }

    /// Makes a new key for session tickets, and drops the one before the last, which wipes it.
    fn renew_ticket_key(&mut self, now: Instant) {
        self.ticket_keys.truncate(1);
        // Without randomness there are no new tickets.
        if let Ok(key) = SessionTicketKey::new(&default_provider(), now) {
            self.ticket_keys.insert(0, key);
        }
        if let Some(trust) = &mut self.trust {
            *trust = Arc::new(trust.with_ticket_keys(&self.ticket_keys));
        }
        let next = now.checked_add(TICKET_KEY_TIME);
        (self.timers).extend(next.map(|at| (at, Timer::TicketKey)));
    }

    /// How many keys there are for tickets.
    #[cfg(test)]
    pub fn ticket_keys(&self) -> usize {
        self.ticket_keys.len()
    }

    /// Whether a session of this ID is kept for its client.
    #[cfg(test)]
    pub fn has_kept_session(&self, id: &[u8]) -> bool {
        let store = self.trust.as_ref().and_then(|trust| trust.store.as_ref());
        store.is_some_and(|store| store.get(id).is_some())
    }

    /// When the library has something to do in this session.
    #[cfg(test)]
    pub fn library_at(&self, peer: &DtlsPeer) -> Instant {
        self.sessions[&peer.session].session.timeout
    }

    /// Of a device that lets its bootstrap server connect. It has at most one session, the last that
    /// was made. A handshake only begins with [`Self::begin`].
    pub fn of_device(max_handshakes: usize, idle_timeout: Duration, now: Instant) -> Self {
        let limits = DtlsConfig {
            max_handshakes,
            max_sessions: 1,
            idle_timeout,
            // Each is for one bootstrap.
            max_kept_sessions: 0,
            session_tickets: false,
            // Each handshake has that of its credentials.
            handshake: HandshakeParams::DEFAULT,
        };
        Self {
            trust: None,
            has_one_client: true,
            ..Self::new(limits, DtlsCredentials::new(), now)
        }
    }

    /// Has a handshake begin with what [`Self::receive`] has given. It goes by these credentials, and the
    /// others go on with their own.
    pub fn begin(
        &mut self,
        from: UdpPeer,
        hello: &VerifiedClientHello,
        credentials: DtlsCredentials,
        now: Instant,
    ) {
        self.start(from, hello, &Trust::new(credentials, 0), now);
    }

    /// Takes a datagram that came from this address. It gives a hello that a handshake can begin with, when
    /// there are no credentials for that yet.
    pub fn receive(
        &mut self,
        from: UdpPeer,
        datagram: &[u8],
        now: Instant,
    ) -> Option<VerifiedClientHello> {
        let first = records(datagram).next()?;
        if first.is_client_hello() {
            return self.hello(from, datagram, now);
        }
        let calling = self.calls.contains_key(&from);
        if calling {
            self.answered(from, datagram, now);
            if !self.calls.contains_key(&from) {
                return None;
            }
        }
        // Until a new handshake is done the session before it goes on. What is encrypted may be of
        // either, and each drops what is not its own.
        let handshaking = self.handshakes.contains_key(&from);
        if !(handshaking || calling) || first.epoch != 0 {
            self.session(from, datagram, now);
        }
        if handshaking {
            self.handshake(from, datagram, now);
        }
        None
    }

    /// The session that the client of this one has now.
    pub fn current(&self, peer: &DtlsPeer) -> Option<DtlsPeer> {
        let number = self.by_identity.get(&peer.identity)?;
        self.sessions.get(number).map(|there| there.peer.clone())
    }

    /// Whether this session is there, and neither side has sent anything in it.
    pub fn is_unused(&self, peer: &DtlsPeer) -> bool {
        let established = self.sessions.get(&peer.session);
        established.is_some_and(|established| !established.heard && !established.has_sent)
    }

    /// Encrypts what is to be sent to a client.
    pub fn send(&mut self, to: &DtlsPeer, data: &[u8], now: Instant) -> io::Result<()> {
        let established = (self.sessions.get_mut(&to.session))
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "the session has ended"))?;
        let output = established.session.send(data, now)?;
        established.has_sent = true;
        self.send
            .extend(output.send.into_iter().map(|sent| (to.address, sent)));
        Ok(())
    }

    /// Does what is due.
    pub fn handle_timeout(&mut self, now: Instant) {
        while let Some((at, timer)) = self.timers.first().copied()
            && at <= now
        {
            self.timers.pop_first();
            match timer {
                Timer::Session(number) => self.end(number, true),
                Timer::Farewell(address) => self.remind(address, now),
                Timer::Call(address) => self.call_again(address, now),
                Timer::TicketKey => self.renew_ticket_key(now),
                Timer::Library(number) => self.library_timeout(number, now),
                Timer::KeptSessions => self.forget_kept(now),
                Timer::Handshake(address) => {
                    if let Some(handshake) = self.handshakes.get_mut(&address) {
                        let output = handshake.session.handle_timeout(now);
                        self.after_handshake(address, output, now);
                    }
                }
            }
        }
    }

    /// When to call [`Self::handle_timeout`].
    pub fn poll_timeout(&self) -> Option<Instant> {
        self.timers.first().map(|(at, _)| *at)
    }

    /// The next datagram to send. It is there until [`Self::sent`] is called.
    pub fn next_to_send(&self) -> Option<&(UdpPeer, Vec<u8>)> {
        self.send.front()
    }

    pub fn sent(&mut self) {
        self.send.pop_front();
    }

    /// The next message from a client.
    pub fn poll_received(&mut self) -> Option<(DtlsPeer, Vec<u8>)> {
        self.received.pop_front()
    }

    /// Whether this session has not ended.
    pub fn is_there(&self, peer: &DtlsPeer) -> bool {
        self.sessions.contains_key(&peer.session)
    }

    /// Ends this session, and tells the client.
    pub fn end_session(&mut self, peer: &DtlsPeer) {
        self.end(peer.session, true);
    }

    /// Ends the session of the client with this identity, and tells it. A handshake with it that has begun comes
    /// to nothing. Gives whether there was a session.
    pub fn end_session_of(&mut self, identity: Identity) -> bool {
        let number = self.by_identity.get(&identity).copied();
        if let Some(number) = number {
            self.drop_received(number);
            self.end(number, true);
        }
        self.forget_shut_out();
        if !(self.handshakes.is_empty() && self.calls.is_empty()) {
            self.shut_out.retain(|(other, _)| *other != identity);
            self.shut_out.push((identity, self.count));
        }
        number.is_some()
    }

    /// Forgets whom no handshake of before is left of.
    fn forget_shut_out(&mut self) {
        if !self.shut_out.is_empty() {
            let handshakes = self.handshakes.values().map(|handshake| handshake.number);
            let first = handshakes
                .chain(self.calls.values().map(Call::number))
                .min();
            (self.shut_out).retain(|(_, last)| first.is_some_and(|first| first <= *last));
        }
    }

    /// The list of what was revoked, for those with certificates.
    pub fn revoked(&self) -> Option<&RevokedCertificates> {
        self.trust.as_ref()?.clients.revoked()
    }

    fn drop_received(&mut self, number: u64) {
        self.received.retain(|(peer, _)| peer.session != number);
    }

    /// Ends this session, and tells the client until it has another, as it may not hear anything now.
    /// The client may only wait in it, and would not notice.
    pub fn give_up(&mut self, peer: &DtlsPeer, now: Instant) {
        let Some(mut established) = self.remove(peer.session) else {
            return;
        };
        let alert = established.session.close();
        self.say(peer.address, &alert);
        while self.farewells.len() >= self.limits.max_sessions.max(1) {
            let oldest = self.farewells.iter().min_by_key(|(_, it)| it.given_up_at);
            let Some(address) = oldest.map(|(address, _)| *address) else {
                break;
            };
            self.forget_farewell(&address);
        }
        self.forget_farewell(&peer.address);
        let Some(at) = now.checked_add(LEAST_REMINDER) else {
            return;
        };
        let farewell = Farewell {
            given_up_at: now,
            identity: peer.identity.clone(),
            alert,
            at,
            pause: LEAST_REMINDER,
            until: now.checked_add(self.limits.idle_timeout),
        };
        self.timers.insert((at, Timer::Farewell(peer.address)));
        self.farewells.insert(peer.address, farewell);
    }

    fn say(&mut self, to: UdpPeer, alert: &[Vec<u8>]) {
        (self.send).extend(alert.iter().map(|sent| (to, sent.clone())));
    }

    /// Tells a client once more that its session was given up.
    fn remind(&mut self, address: UdpPeer, now: Instant) {
        let Some(mut farewell) = self.farewells.remove(&address) else {
            return;
        };
        farewell.pause = farewell.pause.saturating_mul(2).min(LONGEST_REMINDER);
        let next = now.checked_add(farewell.pause);
        let is_over = farewell.until.is_some_and(|until| until <= now);
        if let Some(at) = next.filter(|_| !is_over) {
            self.say(address, &farewell.alert);
            farewell.at = at;
            self.timers.insert((at, Timer::Farewell(address)));
            self.farewells.insert(address, farewell);
        }
    }

    fn forget_farewell(&mut self, address: &UdpPeer) {
        if let Some(farewell) = self.farewells.remove(address) {
            self.timers
                .remove(&(farewell.at, Timer::Farewell(*address)));
        }
    }

    /// Ends every session, and tells the clients.
    pub fn close(&mut self) {
        while let Some((&number, _)) = self.sessions.first_key_value() {
            self.end(number, true);
        }
    }

    /// Ends every session whose peer has shown a certificate that was revoked since, and forgets what has come
    /// in it. A handshake where that is so can go on, and comes to nothing.
    pub fn end_revoked(&mut self) {
        let sessions = self.sessions.iter();
        let sessions = sessions.filter(|(_, established)| established.session.is_revoked());
        for number in sessions.map(|(number, _)| *number).collect::<Vec<_>>() {
            self.drop_received(number);
            self.end(number, true);
        }
    }

    /// Ends every handshake that a client has started.
    pub fn close_handshakes(&mut self) {
        while let Some((&address, _)) = self.handshakes.first_key_value() {
            self.drop_handshake(&address);
        }
    }

    /// Ends all there is, and forgets what has come.
    pub fn forget(&mut self) {
        self.close_handshakes();
        self.close();
        self.received.clear();
    }

    /// Whether there is nothing of any client.
    pub fn is_empty(&self) -> bool {
        self.handshakes.is_empty() && self.sessions.is_empty() && self.received.is_empty()
    }

    /// Takes a ClientHello. Nothing is kept until it has a cookie that was sent to its address.
    fn hello(
        &mut self,
        from: UdpPeer,
        datagram: &[u8],
        now: Instant,
    ) -> Option<VerifiedClientHello> {
        if datagram.len() > MAX_HANDSHAKE_DATAGRAM {
            return None;
        }
        let session = self.by_address.get(&from);
        let session = session.and_then(|number| self.sessions.get(number));
        let hello = match self.verify(&from, datagram, now) {
            HelloVerdict::Verified(hello) => hello,
            HelloVerdict::SendCookie(request) => {
                self.send.push_back((from, request));
                return None;
            }
            HelloVerdict::Refuse(alert) => {
                // Somebody else could end a handshake that is under way with it, by sending such a hello
                // from the address of the other side. For that one it goes on until it has the last
                // message of this side, which only shows when it sends something in the session.
                if !self.handshakes.contains_key(&from)
                    && !self.calls.contains_key(&from)
                    && session.is_none_or(|session| session.heard)
                {
                    self.send.push_back((from, alert));
                }
                return None;
            }
            HelloVerdict::Ignore => return None,
        };
        // It is this side's own, which somebody has sent back. With a pre-shared key both sides have
        // the same, so this side would take itself for the device.
        if (self.calls.values()).any(|call| call.session.began_with(&hello)) {
            return None;
        }
        if (self.handshakes.get(&from)).is_some_and(|known| known.session.began_with(&hello)) {
            self.handshake(from, datagram, now);
            return None;
        }
        // One that is late, of the handshake that made the session.
        if session.is_some_and(|known| known.session.began_with(&hello)) {
            return None;
        }
        let Some(trust) = self.trust.clone() else {
            return Some(hello);
        };
        self.start(from, &hello, &trust, now);
        None
    }

    fn verify(&self, from: &UdpPeer, datagram: &[u8], now: Instant) -> HelloVerdict {
        let (key, start) = &self.cookie_key;
        let period = now.saturating_duration_since(*start).as_secs() / COOKIE_PERIOD.as_secs();
        let provider = default_provider();
        let hmac = provider.hmac_provider;
        let secret = |period: u64| hmac.hmac_sha256(key, &period.to_be_bytes());
        // The one before the first is one that no cookie is made with.
        let (Ok(current), Ok(last)) = (secret(period), secret(period.wrapping_sub(1))) else {
            return HelloVerdict::Ignore;
        };
        let address = from.address();
        let ip = match address.ip() {
            IpAddr::V4(ip) => ip.to_ipv6_mapped(),
            IpAddr::V6(ip) => ip,
        };
        let address = [&ip.octets()[..], &address.port().to_be_bytes()].concat();
        verify_client_hello(&provider, &[current, last], &address, datagram)
    }

    /// Begins a handshake with a client that is at this address.
    fn start(&mut self, from: UdpPeer, hello: &VerifiedClientHello, trust: &Trust, now: Instant) {
        let started = match trust.in_session() {
            (verifier, Some(relied)) => {
                Session::server(&trust.setup.of_session(verifier, relied), hello, now)
            }
            (_, None) => Session::server(&trust.setup, hello, now),
        };
        let Ok((session, output)) = started else {
            return;
        };
        self.drop_handshake(&from);
        while self.handshakes.len() >= self.limits.max_handshakes.max(1) {
            let Some(address) = self.least_needed() else {
                break;
            };
            self.drop_handshake(&address);
        }
        self.count += 1;
        let timer = session.timeout;
        self.by_network
            .entry(network(&from))
            .or_default()
            .insert((self.count, from));
        self.timers.insert((timer, Timer::Handshake(from)));
        let handshake = Handshake {
            number: self.count,
            session,
            timer,
        };
        self.handshakes.insert(from, handshake);
        self.after_handshake(from, output, now);
    }

    fn handshake(&mut self, from: UdpPeer, datagram: &[u8], now: Instant) {
        if let Some(handshake) = self.handshakes.get_mut(&from)
            && datagram.len() <= MAX_HANDSHAKE_DATAGRAM
        {
            let output = handshake.session.receive(datagram, now);
            self.after_handshake(from, output, now);
        }
    }

    fn after_handshake(&mut self, from: UdpPeer, output: Output, now: Instant) {
        // An alert that is not encrypted is not looked at, as it may be from anyone. A client that gives
        // up on a handshake starts another, or it ends by itself.
        if output.failed.is_some() {
            self.drop_handshake(&from);
            // Which tells a client that is refused.
            self.send
                .extend(output.send.into_iter().map(|sent| (from, sent)));
            return;
        }
        if output.connected {
            self.has_kept(now);
            if let Some(mut handshake) = self.drop_handshake(&from)
                && let Some(claim) = handshake.session.take_peer()
            {
                let made = Made {
                    number: handshake.number,
                    session: handshake.session,
                    claim,
                };
                // The client is told, and there is nobody else to tell.
                let _ = self.establish(from, made, output, now);
            }
            return;
        }
        self.send
            .extend(output.send.into_iter().map(|sent| (from, sent)));
        if let Some(handshake) = self.handshakes.get_mut(&from) {
            let timer = Timer::Handshake(from);
            self.timers.remove(&(handshake.timer, timer));
            handshake.timer = handshake.session.timeout;
            self.timers.insert((handshake.timer, timer));
        }
    }

    /// The handshake that makes room for another: the oldest of the network that has the most, so
    /// that one host cannot keep the others from connecting. The oldest, as those that will be
    /// completed mostly are before it is their turn.
    fn least_needed(&self) -> Option<UdpPeer> {
        self.by_network
            .values()
            .filter_map(|handshakes| Some((handshakes.len(), handshakes.first()?)))
            .max_by_key(|(count, (number, _))| (*count, Reverse(*number)))
            .map(|(_, (_, address))| *address)
    }

    fn drop_handshake(&mut self, address: &UdpPeer) -> Option<Handshake> {
        let handshake = self.handshakes.remove(address)?;
        let network = network(address);
        if let Some(others) = self.by_network.get_mut(&network) {
            others.remove(&(handshake.number, *address));
            if others.is_empty() {
                self.by_network.remove(&network);
            }
        }
        self.timers
            .remove(&(handshake.timer, Timer::Handshake(*address)));
        Some(handshake)
    }

    /// Makes a session of a handshake that is done: the client has proved that it has the key. It is
    /// an error when it may not come in any more, and when there is no room for it.
    pub(super) fn establish(
        &mut self,
        from: UdpPeer,
        made: Made,
        output: Output,
        now: Instant,
    ) -> io::Result<DtlsPeer> {
        let Made {
            number,
            mut session,
            claim: Claim { identity, endpoint },
        } = made;
        // What it was let in for may not count any more.
        let is_shut_out =
            (self.shut_out.iter()).any(|(other, last)| *other == identity && number <= *last);
        self.forget_shut_out();
        if is_shut_out || session.is_revoked() {
            let send = output.send.into_iter().chain(session.close());
            self.send.extend(send.map(|sent| (from, sent)));
            let error = "its certificate was revoked, or its session ended, during the handshake";
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, error));
        }
        // This one takes the place of the client's last session, and of the address's. When the
        // client has started it they are not told, as it is not there any more.
        let tell = session.is_client();
        let replaced = [
            self.by_address.get(&from).copied(),
            self.by_identity.get(&identity).copied(),
        ];
        for number in replaced.into_iter().flatten() {
            self.end(number, tell);
        }
        // It has understood, or is somewhere else.
        let known = self.farewells.iter();
        let known = known.filter(|(address, it)| **address == from || it.identity == identity);
        for address in known.map(|(address, _)| *address).collect::<Vec<_>>() {
            self.forget_farewell(&address);
        }
        if self.has_one_client {
            while let Some((&number, _)) = self.sessions.first_key_value() {
                self.end(number, false);
            }
        }
        let mut send = output.send;
        let full = self.sessions.len() >= self.limits.max_sessions;
        if full {
            // It has to have the end of the handshake to understand that it is over.
            send.extend(session.close());
        }
        self.send.extend(send.into_iter().map(|sent| (from, sent)));
        if full {
            let error = "the server has no room for another session";
            return Err(io::Error::new(io::ErrorKind::QuotaExceeded, error));
        }

        let peer = DtlsPeer {
            session: number,
            address: from,
            identity: identity.clone(),
            endpoint,
            max_fragment_length: session.max_fragment_length(),
        };
        // Not at all when that is too far away for the clock.
        let ends_at = now.checked_add(self.limits.idle_timeout);
        self.by_address.insert(from, number);
        self.by_identity.insert(identity, number);
        self.timers
            .extend(ends_at.map(|at| (at, Timer::Session(number))));
        let library_at = not_before(session.timeout, now);
        self.timers.insert((library_at, Timer::Library(number)));
        let established = Established {
            peer: peer.clone(),
            session,
            heard: false,
            has_sent: false,
            ends_at,
            library_at,
        };
        self.sessions.insert(number, established);
        self.take(number, output.received, now);
        if output.closed {
            self.end(number, false);
        }
        Ok(peer)
    }

    fn session(&mut self, from: UdpPeer, datagram: &[u8], now: Instant) {
        let Some(&number) = self.by_address.get(&from) else {
            // It may be of a client that does not know that its session was given up. What anyone sends
            // from its address gets no more back than it has itself.
            if let Some(farewell) = self.farewells.get(&from)
                && records(datagram).next().is_some_and(|it| it.epoch != 0)
                && datagram.len() >= farewell.alert.iter().map(Vec::len).sum()
            {
                let alert = farewell.alert.clone();
                self.say(from, &alert);
            }
            return;
        };
        let Some(established) = self.sessions.get_mut(&number) else {
            return;
        };
        // The library keeps the buffers it copies records to, as large as they ever were, and what is
        // not encrypted makes it use several, whoever sent it. What is encrypted and forged only
        // uses one. So the two kinds are not taken together, or all could be made large.
        let limit = if established.heard {
            MAX_DATAGRAM
        } else {
            MAX_HANDSHAKE_DATAGRAM
        };
        if datagram.len() > limit
            || established.heard && records(datagram).any(|record| record.epoch == 0)
        {
            return;
        }
        // Nothing that is not encrypted with the session's key is an error.
        let output = established.session.receive(datagram, now);
        self.go_on(number, output, now);
    }

    /// Does what there is to do after something was done to a session.
    fn go_on(&mut self, number: u64, output: Output, now: Instant) {
        if output.failed.is_some() {
            return self.end(number, false);
        }
        if let Some(established) = self.sessions.get(&number) {
            let to = established.peer.address;
            self.send
                .extend(output.send.into_iter().map(|sent| (to, sent)));
        }
        self.take(number, output.received, now);
        if output.closed {
            self.end(number, false);
        }
    }

    /// Passes on what a client sent, which shows that it is there.
    fn take(&mut self, number: u64, received: Vec<Vec<u8>>, now: Instant) {
        let Some(established) = self.sessions.get_mut(&number) else {
            return;
        };
        if received.is_empty() {
            return;
        }
        established.heard = true;
        let timer = Timer::Session(number);
        if let Some(at) = established.ends_at {
            self.timers.remove(&(at, timer));
        }
        established.ends_at = now.checked_add(self.limits.idle_timeout);
        self.timers
            .extend(established.ends_at.map(|at| (at, timer)));
        let peer = &established.peer;
        self.received
            .extend(received.into_iter().map(|data| (peer.clone(), data)));
    }

    /// Ends a session. What the client sends in it from now on is dropped.
    fn end(&mut self, number: u64, tell: bool) {
        let Some(mut established) = self.remove(number) else {
            return;
        };
        if tell {
            let sent = established.session.close();
            self.say(established.peer.address, &sent);
        }
    }

    fn remove(&mut self, number: u64) -> Option<Established> {
        let established = self.sessions.remove(&number)?;
        let DtlsPeer {
            address, identity, ..
        } = &established.peer;
        self.by_address.remove(address);
        self.by_identity.remove(identity);
        if let Some(at) = established.ends_at {
            self.timers.remove(&(at, Timer::Session(number)));
        }
        self.timers
            .remove(&(established.library_at, Timer::Library(number)));
        Some(established)
    }
}

/// This time, or a little after now if that is later.
fn not_before(at: Instant, now: Instant) -> Instant {
    (now.checked_add(LEAST_PAUSE)).map_or(at, |least| at.max(least))
}

/// What one host has to itself: an IPv4 address, or an IPv6 prefix of 64 bits.
pub fn network(address: &UdpPeer) -> Ipv6Addr {
    match address.address().ip() {
        IpAddr::V4(ip) => ip.to_ipv6_mapped(),
        IpAddr::V6(ip) => Ipv6Addr::from_bits(ip.to_bits() >> 64 << 64),
    }
}
