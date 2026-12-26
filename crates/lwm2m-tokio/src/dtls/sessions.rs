//! The sessions of a server with all its clients, with no socket and no clock.

use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet, VecDeque},
    io,
    net::{IpAddr, Ipv6Addr},
    sync::Arc,
    time::{Duration, Instant},
};

use dimpl::PeerVerifier;

#[cfg(feature = "cbc")]
use super::session::with_cbc;
use super::{
    DtlsConfig, DtlsCredentials, DtlsPeer,
    cookie::{Cookies, with_secret},
    credentials::{Claim, Clients, Identity},
    record::{ClientHello, records},
    session::{MAX_DATAGRAM, Output, Own, Session, Setup, configure},
};
use crate::UdpPeer;

/// The largest datagram that is taken for a handshake. All that a client sends in one fits in it.
const MAX_HANDSHAKE_DATAGRAM: usize = 2048;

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

/// A session is found by the address its datagrams come from. With Connection IDs (RFC 9146) it
/// will be found by those as well, and move: only this type would change.
pub struct Sessions {
    limits: DtlsConfig,
    setup: Setup,
    clients: Arc<Clients>,
    max_records: usize,
    cookies: Cookies,
    /// There is at most one for an address, beside the session it may have. That one goes on until
    /// the handshake is done, as anyone can start one (RFC 6347, section 4.2.8).
    handshakes: BTreeMap<UdpPeer, Handshake>,
    /// The handshakes of each network, from the oldest.
    by_network: BTreeMap<Ipv6Addr, BTreeSet<(u64, UdpPeer)>>,
    sessions: BTreeMap<u64, Established>,
    by_address: BTreeMap<UdpPeer, u64>,
    by_identity: BTreeMap<Identity, u64>,
    timers: BTreeSet<(Instant, Timer)>,
    /// How many handshakes there were. Each has its number, and so has the session it becomes.
    count: u64,
    send: VecDeque<(UdpPeer, Vec<u8>)>,
    received: VecDeque<(DtlsPeer, Vec<u8>)>,
}

struct Handshake {
    number: u64,
    /// The client's, which tells one handshake from the next.
    random: [u8; 32],
    /// Who the client says it is.
    claim: Option<Claim>,
    session: Session,
    /// How much the client has sent.
    bytes: usize,
    /// When it has something to do. It is in [`Sessions::timers`].
    timer: Instant,
}

struct Established {
    peer: DtlsPeer,
    random: [u8; 32],
    session: Session,
    /// Whether the client has sent any data. It then has the end of the handshake, and nothing left
    /// to send that is not encrypted.
    heard: bool,
    /// When it ends unless the client sends something. It is in [`Sessions::timers`].
    ends_at: Option<Instant>,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Timer {
    Handshake(UdpPeer),
    Session(u64),
}

impl Sessions {
    pub fn new(limits: DtlsConfig, credentials: DtlsCredentials, now: Instant) -> Self {
        let DtlsCredentials {
            pre_shared_keys,
            raw_public_keys,
            certificate,
            owners,
            #[cfg(feature = "cbc")]
            cbc,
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
        let mut config = configure();
        if has_pre_shared_keys {
            config = config.with_psk_server(None, clients.clone());
        }
        #[cfg(feature = "cbc")]
        if cbc {
            config = with_cbc(config);
        }
        let max_records = if has_own {
            MAX_HANDSHAKE_RECORDS_WITH_KEYS
        } else {
            MAX_HANDSHAKE_RECORDS
        };
        let own = has_own.then(|| (own, clients.clone() as Arc<dyn PeerVerifier>));
        Self {
            limits,
            setup: Setup::new(config, own),
            clients,
            max_records,
            cookies: Cookies::new(now),
            handshakes: BTreeMap::new(),
            by_network: BTreeMap::new(),
            sessions: BTreeMap::new(),
            by_address: BTreeMap::new(),
            by_identity: BTreeMap::new(),
            timers: BTreeSet::new(),
            count: 0,
            send: VecDeque::new(),
            received: VecDeque::new(),
        }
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
        // An alert that is not encrypted may be from anyone. A client that gives up on a handshake
        // starts another, or it ends by itself.
        if records(datagram).any(|record| record.is_plain_alert()) {
            return;
        }
        // Until a new handshake is done the session before it goes on. What is encrypted may be of
        // either, and each drops what is not its own.
        let handshaking = self.handshakes.contains_key(&from);
        if !handshaking || first.epoch != 0 {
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

    /// Encrypts what is to be sent to a client.
    pub fn send(&mut self, to: &DtlsPeer, data: &[u8], now: Instant) -> io::Result<()> {
        let established = (self.sessions.get_mut(&to.session))
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "the session has ended"))?;
        let output = established.session.send(data, now)?;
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

    /// Ends every session, and tells the clients.
    pub fn close(&mut self) {
        while let Some((&number, _)) = self.sessions.first_key_value() {
            self.end(number, true);
        }
    }

    /// Takes a ClientHello. Nothing is kept until it has a cookie that was sent to its address.
    fn hello(&mut self, from: UdpPeer, hello: &ClientHello<'_>, datagram: &[u8], now: Instant) {
        if datagram.len() > MAX_HANDSHAKE_DATAGRAM {
            return;
        }
        let Some(secret) = self.cookies.check(&from, hello, now) else {
            if hello.message < MAX_VERIFY_REQUESTS
                && let Some(cookie) = self.cookies.make(&from, hello, now)
            {
                self.send.push_back((from, hello.verify_request(&cookie)));
            }
            return;
        };
        if (self.handshakes.get(&from)).is_some_and(|known| known.random == hello.random) {
            return self.handshake(from, datagram, now);
        }
        // One that is late, of the handshake that made the session.
        if self
            .by_address
            .get(&from)
            .and_then(|number| self.sessions.get(number))
            .is_some_and(|known| known.random == hello.random)
        {
            return;
        }
        // A client that has a cookie has had a HelloVerifyRequest for each message before this.
        if !(1..=MAX_VERIFY_REQUESTS).contains(&hello.message) {
            return;
        }
        let Ok(mut session) = Session::server(&self.setup, now) else {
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
            claim: None,
            session,
            bytes: 0,
            timer,
        };
        self.handshakes.insert(from, handshake);
        self.handshake(from, datagram, now);
    }

    fn handshake(&mut self, from: UdpPeer, datagram: &[u8], now: Instant) {
        if datagram.len() > MAX_HANDSHAKE_DATAGRAM || records(datagram).count() > self.max_records {
            return;
        }
        if let Some(handshake) = self.handshakes.get_mut(&from) {
            handshake.bytes += datagram.len();
            if handshake.bytes > MAX_HANDSHAKE_BYTES {
                return;
            }
            let output = handshake.session.receive(datagram, now);
            self.after_handshake(from, output, now);
        }
    }

    fn after_handshake(&mut self, from: UdpPeer, output: Output, now: Instant) {
        // Whoever was found is of this handshake, and must not be left there for the next.
        if let Some(claim) = self.clients.take_found()
            && let Some(handshake) = self.handshakes.get_mut(&from)
        {
            handshake.claim = Some(claim);
        }
        if output.failed.is_some() {
            self.drop_handshake(&from);
            // Which tells a client that is refused.
            self.send
                .extend(output.send.into_iter().map(|sent| (from, sent)));
            return;
        }
        if output.connected {
            return self.establish(from, output, now);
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

    /// Makes a session of a handshake that is done: the client has proved that it has the key.
    fn establish(&mut self, from: UdpPeer, output: Output, now: Instant) {
        let Some(mut handshake) = self.drop_handshake(&from) else {
            return;
        };
        let Some(Claim { identity, endpoint }) = handshake.claim.take() else {
            return;
        };
        // This one takes the place of the client's last session, and of the address's. They are
        // not told: the client is not there any more, or it would not have started this one.
        let replaced = [
            self.by_address.get(&from).copied(),
            self.by_identity.get(&identity).copied(),
        ];
        for number in replaced.into_iter().flatten() {
            self.end(number, false);
        }
        let mut send = output.send;
        let full = self.sessions.len() >= self.limits.max_sessions;
        if full {
            // It has to have the end of the handshake to understand that it is over.
            send.extend(handshake.session.close());
        }
        self.send.extend(send.into_iter().map(|sent| (from, sent)));
        if full {
            return;
        }

        let number = handshake.number;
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
            peer,
            random: handshake.random,
            session: handshake.session,
            heard: false,
            ends_at,
        };
        self.sessions.insert(number, established);
        self.take(number, output.received, now);
        if output.closed {
            self.end(number, false);
        }
    }

    fn session(&mut self, from: UdpPeer, datagram: &[u8], now: Instant) {
        let Some(&number) = self.by_address.get(&from) else {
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
        let Some(mut established) = self.sessions.remove(&number) else {
            return;
        };
        let DtlsPeer {
            address, identity, ..
        } = &established.peer;
        self.by_address.remove(address);
        self.by_identity.remove(identity);
        if let Some(at) = established.ends_at {
            self.timers.remove(&(at, Timer::Session(number)));
        }
        if tell {
            let sent = established.session.close();
            self.send
                .extend(sent.into_iter().map(|sent| (*address, sent)));
        }
    }
}

/// What one host has to itself: an IPv4 address, or an IPv6 prefix of 64 bits.
fn network(address: &UdpPeer) -> Ipv6Addr {
    match address.address().ip() {
        IpAddr::V4(ip) => ip.to_ipv6_mapped(),
        IpAddr::V6(ip) => Ipv6Addr::from_bits(ip.to_bits() >> 64 << 64),
    }
}
