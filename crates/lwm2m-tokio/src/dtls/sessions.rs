//! The sessions of a server with all its clients, with no socket and no clock.

use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet, VecDeque},
    io,
    net::{IpAddr, Ipv6Addr},
    sync::Arc,
    time::{Duration, Instant},
};

use dimpl::{NamedGroup, PeerVerifier, ReceivedAlert, crypto::Dtls12CipherSuite};

use super::{
    DtlsConfig, DtlsCredentials, DtlsPeer,
    calls::Call,
    cookie::{Cookies, Secret, with_secret},
    credentials::{Claim, Clients, Identity},
    record::{ClientHello, begins_with_server_hello, first_record, records},
    session::{MAX_DATAGRAM, Output, Own, Session, Setup, configure, suites_with_cbc},
};
use crate::UdpPeer;

/// The largest datagram that is taken for a handshake. All that a client sends in one fits in it.
pub const MAX_HANDSHAKE_DATAGRAM: usize = 2048;

/// How many records a datagram may have during a handshake. Each takes the library memory and time,
/// however small it is. A client with a pre-shared key never has more to send at once than a
/// ClientKeyExchange, a ChangeCipherSpec and a Finished.
const MAX_HANDSHAKE_RECORDS: usize = 3;

/// The same for a server that takes raw public keys or certificates. Such a client also has a
/// Certificate and a CertificateVerify.
const MAX_HANDSHAKE_RECORDS_WITH_KEYS: usize = 5;

/// How many bytes a client may send in all for one handshake. With the longest identity a client
/// needs 1.5 kB, less with a raw public key, and 0.5 kB more than its certificate has. It repeats
/// that 5 times at most, and mostly not once.
const MAX_HANDSHAKE_BYTES: usize = 16 * 1024;

/// How many HelloVerifyRequests a client may have been sent before the ClientHello that has a
/// cookie. It gets another when the cookie was too old, or lost with a server that restarted.
const MAX_VERIFY_REQUESTS: u16 = 4;

/// The curves for the key exchange. The server takes the first that the client has, and just the first
/// when the client does not say which it has (RFC 8422, section 4). So that is the one which every
/// client has to have (LwM2M Transport 1.1, section 5.2.3).
const GROUPS: [NamedGroup; 3] = [
    NamedGroup::Secp256r1,
    NamedGroup::X25519,
    NamedGroup::Secp384r1,
];

/// A session is found by the address its datagrams come from. With Connection IDs (RFC 9146) it
/// will be found by those as well, and move: only this type would change.
pub struct Sessions {
    pub(super) limits: DtlsConfig,
    /// `None` while no handshake is taken.
    pub(super) trust: Option<Arc<Trust>>,
    /// Whether all clients are the same one, so that a new session replaces any other.
    has_one_client: bool,
    cookies: Cookies,
    /// There is at most one for an address, beside the session it may have. That one goes on until
    /// the handshake is done, as anyone can start one (RFC 6347, section 4.2.8).
    handshakes: BTreeMap<UdpPeer, Handshake>,
    /// The handshakes that this side has started, with a device at each address.
    pub(super) calls: BTreeMap<UdpPeer, Call>,
    /// What came of them.
    pub(super) called: VecDeque<(u64, io::Result<DtlsPeer>)>,
    /// The handshakes of each network, from the oldest.
    by_network: BTreeMap<Ipv6Addr, BTreeSet<(u64, UdpPeer)>>,
    sessions: BTreeMap<u64, Established>,
    by_address: BTreeMap<UdpPeer, u64>,
    by_identity: BTreeMap<Identity, u64>,
    /// Of the sessions that were given up, by the address of the client, which has none since.
    farewells: BTreeMap<UdpPeer, Farewell>,
    pub(super) timers: BTreeSet<(Instant, Timer)>,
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
    max_records: usize,
}

impl Trust {
    fn new(credentials: DtlsCredentials) -> Self {
        let every_suite = credentials.has_cbc().then(suites_with_cbc);
        let DtlsCredentials {
            pre_shared_keys,
            raw_public_keys,
            certificate,
            owners,
            suites,
            without_cbc: _,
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
        let mut config = configure().kx_groups(&GROUPS);
        if has_pre_shared_keys {
            config = config.with_psk_server(None, clients.clone());
        }
        let suites = suites.or(every_suite);
        if let Some(suites) = &suites {
            config = config.dtls12_cipher_suites(suites);
        }
        let max_records = if has_own {
            MAX_HANDSHAKE_RECORDS_WITH_KEYS
        } else {
            MAX_HANDSHAKE_RECORDS
        };
        let shown = has_own.then(|| (own.clone(), clients.clone() as Arc<dyn PeerVerifier>));
        Self {
            setup: Setup::new(config, shown),
            clients,
            own,
            suites,
            max_records,
        }
    }
}

struct Handshake {
    number: u64,
    /// The client's, which tells one handshake from the next.
    random: [u8; 32],
    trust: Arc<Trust>,
    /// Who the client says it is.
    claim: Option<Claim>,
    session: Session,
    /// How much the client has sent, without the alerts that are not encrypted.
    bytes: usize,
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
    /// The client's in the handshake, when it has started that.
    random: Option<[u8; 32]>,
    session: Session,
    /// Whether the client has sent any data. It then has the end of the handshake, and nothing left
    /// to send that is not encrypted.
    heard: bool,
    /// Whether this side has sent any.
    has_sent: bool,
    /// When it ends unless the client sends something. It is in [`Sessions::timers`].
    ends_at: Option<Instant>,
}

/// A handshake that is done.
pub struct Made {
    pub number: u64,
    pub random: Option<[u8; 32]>,
    pub session: Session,
    pub claim: Claim,
}

enum Hello {
    /// The client has no version of DTLS that this side has.
    OtherVersion,
    /// It does not have a cookie that is good.
    NoCookie,
    /// It is of a handshake that is under way.
    Repeated,
    Useless,
    /// A handshake can begin with it. Its cookie was made with this.
    New(Secret),
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Timer {
    Handshake(UdpPeer),
    Call(UdpPeer),
    Session(u64),
    Farewell(UdpPeer),
}

impl Sessions {
    pub fn new(limits: DtlsConfig, credentials: DtlsCredentials, now: Instant) -> Self {
        Self {
            limits,
            trust: Some(Arc::new(Trust::new(credentials))),
            has_one_client: false,
            cookies: Cookies::new(now),
            handshakes: BTreeMap::new(),
            calls: BTreeMap::new(),
            called: VecDeque::new(),
            by_network: BTreeMap::new(),
            sessions: BTreeMap::new(),
            by_address: BTreeMap::new(),
            by_identity: BTreeMap::new(),
            farewells: BTreeMap::new(),
            timers: BTreeSet::new(),
            count: 0,
            send: VecDeque::new(),
            received: VecDeque::new(),
        }
    }

    /// Of a device that lets its bootstrap server connect. It has at most one session, the last that
    /// was made. A handshake only begins with [`Self::begin`].
    pub fn of_device(max_handshakes: usize, idle_timeout: Duration, now: Instant) -> Self {
        let limits = DtlsConfig {
            max_handshakes,
            max_sessions: 1,
            idle_timeout,
        };
        Self {
            trust: None,
            has_one_client: true,
            ..Self::new(limits, DtlsCredentials::new(), now)
        }
    }

    /// Has a handshake begin with this datagram, for which [`Self::begins`] says that it can. It goes
    /// by these credentials, and the others go on with their own.
    pub fn begin(
        &mut self,
        from: UdpPeer,
        datagram: &[u8],
        credentials: DtlsCredentials,
        now: Instant,
    ) {
        self.trust = Some(Arc::new(Trust::new(credentials)));
        self.receive(from, datagram, now);
        self.trust = None;
    }

    /// Whether a handshake would begin with this datagram, from a client that is at this address.
    pub fn begins(&self, from: &UdpPeer, datagram: &[u8], now: Instant) -> bool {
        let first = records(datagram).next();
        let hello = first.as_ref().and_then(ClientHello::read);
        datagram.len() <= MAX_HANDSHAKE_DATAGRAM
            && hello.is_some_and(|hello| matches!(self.look(from, &hello, now), Hello::New(_)))
    }

    /// Takes a datagram that came from this address.
    pub fn receive(&mut self, from: UdpPeer, datagram: &[u8], now: Instant) {
        let Some(first) = records(datagram).next() else {
            return;
        };
        if first.is_client_hello() {
            if let Some(hello) = ClientHello::read(&first) {
                self.hello(from, &hello, datagram, now);
            }
            return;
        }
        let calling = self.calls.contains_key(&from);
        if calling {
            self.answered(from, datagram, now);
            if !self.calls.contains_key(&from) {
                return;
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

    /// What there is to do with a ClientHello.
    fn look(&self, from: &UdpPeer, hello: &ClientHello<'_>, now: Instant) -> Hello {
        if !hello.has_dtls_1_2() {
            return Hello::OtherVersion;
        }
        let Some(secret) = self.cookies.check(from, hello, now) else {
            return Hello::NoCookie;
        };
        // It is this side's own, which somebody has sent back. With a pre-shared key both sides have
        // the same, so this side would take itself for the device.
        if (self.calls.values()).any(|call| call.random() == hello.random) {
            return Hello::Useless;
        }
        if (self.handshakes.get(from)).is_some_and(|known| known.random == hello.random) {
            return Hello::Repeated;
        }
        // One that is late, of the handshake that made the session.
        let session = (self.by_address.get(from)).and_then(|number| self.sessions.get(number));
        // A client that has a cookie has had a HelloVerifyRequest for each message before this.
        if session.is_some_and(|known| known.random == Some(hello.random))
            || !(1..=MAX_VERIFY_REQUESTS).contains(&hello.message)
        {
            return Hello::Useless;
        }
        Hello::New(secret)
    }

    /// Takes a ClientHello. Nothing is kept until it has a cookie that was sent to its address.
    fn hello(&mut self, from: UdpPeer, hello: &ClientHello<'_>, datagram: &[u8], now: Instant) {
        if datagram.len() > MAX_HANDSHAKE_DATAGRAM {
            return;
        }
        let secret = match self.look(&from, hello, now) {
            Hello::New(secret) => secret,
            Hello::Repeated => return self.handshake(from, datagram, now),
            Hello::Useless => return,
            Hello::OtherVersion => {
                // Somebody else could end a handshake that is under way with it, by sending such a hello
                // from the address of the other side. For that one it goes on until it has the last
                // message of this side, which only shows when it sends something in the session.
                let session = self.by_address.get(&from);
                let session = session.and_then(|number| self.sessions.get(number));
                if !self.handshakes.contains_key(&from)
                    && !self.calls.contains_key(&from)
                    && session.is_none_or(|session| session.heard)
                {
                    self.send.push_back((from, hello.refuse_version()));
                }
                return;
            }
            Hello::NoCookie => {
                if hello.message < MAX_VERIFY_REQUESTS
                    && let Some(cookie) = self.cookies.make(&from, hello, now)
                {
                    self.send.push_back((from, hello.verify_request(&cookie)));
                }
                return;
            }
        };
        let Some(trust) = self.trust.clone() else {
            return;
        };
        let Ok(mut session) = Session::server(&trust.setup, now) else {
            return;
        };
        let answered = with_secret(secret, || {
            (0..hello.message).all(|message| {
                // Its HelloVerifyRequest is the one the client has had already.
                let output = session.receive(&hello.without_cookie(message), now);
                output.failed.is_none()
            })
        });
        if !answered {
            return;
        }
        // The library takes what it can read, and drops the rest without a word. It only gets the hello
        // that was looked at, and has to take that now: so it cannot go by another one later, such as
        // this side's own behind something else.
        let Some(record) = first_record(datagram) else {
            return;
        };
        let output = session.receive(record, now);
        let takes = (output.send.first()).is_some_and(|sent| begins_with_server_hello(sent));
        if !takes && output.failed.is_none() {
            return;
        }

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
            random: hello.random,
            trust,
            claim: None,
            session,
            bytes: record.len(),
            timer,
        };
        self.handshakes.insert(from, handshake);
        self.after_handshake(from, output, now);
    }

    fn handshake(&mut self, from: UdpPeer, datagram: &[u8], now: Instant) {
        if let Some(handshake) = self.handshakes.get_mut(&from) {
            if datagram.len() > MAX_HANDSHAKE_DATAGRAM
                || records(datagram).count() > handshake.trust.max_records
            {
                return;
            }
            if handshake.bytes + datagram.len() > MAX_HANDSHAKE_BYTES {
                return;
            }
            let output = handshake.session.receive(datagram, now);
            // Alerts that are not encrypted do not count: with them anyone could use up what the
            // client may send.
            let alerts = output.plain_alerts.iter().map(ReceivedAlert::record_len);
            handshake.bytes += datagram.len().saturating_sub(alerts.sum());
            self.after_handshake(from, output, now);
        }
    }

    fn after_handshake(&mut self, from: UdpPeer, output: Output, now: Instant) {
        // Whoever was found is of this handshake, and must not be left there for the next.
        if let Some(handshake) = self.handshakes.get_mut(&from)
            && let Some(claim) = handshake.trust.clients.take_found()
        {
            handshake.claim = Some(claim);
        }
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
            if let Some(handshake) = self.drop_handshake(&from)
                && let Some(claim) = handshake.claim
            {
                let made = Made {
                    number: handshake.number,
                    random: Some(handshake.random),
                    session: handshake.session,
                    claim,
                };
                self.establish(from, made, output, now);
            }
            return;
        }
        self.send
            .extend(output.send.into_iter().map(|sent| (from, sent)));
        if let Some(handshake) = self.handshakes.get_mut(&from) {
            let timer = Timer::Handshake(from);
            self.timers.remove(&(handshake.timer, timer));
            // Never at once again, whatever the session says.
            handshake.timer = handshake
                .session
                .timeout
                .max(now + Duration::from_millis(1));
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

    /// Makes a session of a handshake that is done: the client has proved that it has the key. `None`
    /// when there is no room for it.
    pub(super) fn establish(
        &mut self,
        from: UdpPeer,
        made: Made,
        output: Output,
        now: Instant,
    ) -> Option<DtlsPeer> {
        let Made {
            number,
            random,
            mut session,
            claim: Claim { identity, endpoint },
        } = made;
        // This one takes the place of the client's last session, and of the address's. When the
        // client has started it they are not told, as it is not there any more.
        let tell = random.is_none();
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
            return None;
        }

        let peer = DtlsPeer {
            session: number,
            address: from,
            identity: identity.clone(),
            endpoint,
        };
        // Not at all when that is too far away for the clock.
        let ends_at = now.checked_add(self.limits.idle_timeout);
        self.by_address.insert(from, number);
        self.by_identity.insert(identity, number);
        self.timers
            .extend(ends_at.map(|at| (at, Timer::Session(number))));
        let established = Established {
            peer: peer.clone(),
            random,
            session,
            heard: false,
            has_sent: false,
            ends_at,
        };
        self.sessions.insert(number, established);
        self.take(number, output.received, now);
        if output.closed {
            self.end(number, false);
        }
        Some(peer)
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
        if output.failed.is_some() {
            return self.end(number, false);
        }
        self.send
            .extend(output.send.into_iter().map(|sent| (from, sent)));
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
        Some(established)
    }
}

/// What one host has to itself: an IPv4 address, or an IPv6 prefix of 64 bits.
pub fn network(address: &UdpPeer) -> Ipv6Addr {
    match address.address().ip() {
        IpAddr::V4(ip) => ip.to_ipv6_mapped(),
        IpAddr::V6(ip) => Ipv6Addr::from_bits(ip.to_bits() >> 64 << 64),
    }
}
