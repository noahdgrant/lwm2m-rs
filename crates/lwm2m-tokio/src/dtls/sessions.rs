//! The sessions of a server with all its clients, with no socket and no clock.

use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet, VecDeque},
    io,
    net::{IpAddr, Ipv6Addr},
    sync::Arc,
    time::{Duration, Instant},
};

use dimpl::Error;

use super::{
    DtlsConfig, DtlsPeer, MAX_IDENTITY, PreSharedKey,
    cookie::{Cookies, with_secret},
    record::{ClientHello, records},
    session::{Keys, MAX_DATAGRAM, Output, Session, configure},
};
use crate::UdpPeer;

/// The largest datagram that is taken for a handshake. All that a client sends in one with a
/// pre-shared key fits in it.
const MAX_HANDSHAKE_DATAGRAM: usize = 2048;

/// How many records a datagram may have during a handshake. The library takes 5 kB for each, however
/// small it is. A client never has more to send at once than a ClientKeyExchange, a ChangeCipherSpec
/// and a Finished.
const MAX_HANDSHAKE_RECORDS: usize = 3;

/// How many bytes a client may send in all for one handshake. The library keeps the buffers it
/// copies records to, and each stays as large as it ever was. With the longest identity a client
/// needs 1.5 kB, and it repeats that 5 times at most.
const MAX_HANDSHAKE_BYTES: usize = 16 * 1024;

/// How many HelloVerifyRequests a client may have been sent before the ClientHello that has a
/// cookie. It gets another when the cookie was too old, or lost with a server that restarted.
const MAX_VERIFY_REQUESTS: u16 = 4;

/// A session is found by the address its datagrams come from. With Connection IDs (RFC 9146) it
/// will be found by those as well, and move: only this type would change.
pub struct Sessions {
    limits: DtlsConfig,
    config: Arc<dimpl::Config>,
    keys: Arc<Keys>,
    cookies: Cookies,
    /// There is at most one for an address, beside the session it may have. That one goes on until
    /// the handshake is done, as anyone can start one (RFC 6347, section 4.2.8).
    handshakes: BTreeMap<UdpPeer, Handshake>,
    /// The handshakes of each network, from the oldest.
    by_network: BTreeMap<Ipv6Addr, BTreeSet<(u64, UdpPeer)>>,
    sessions: BTreeMap<u64, Established>,
    by_address: BTreeMap<UdpPeer, u64>,
    by_identity: BTreeMap<Arc<[u8]>, u64>,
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
    /// Whose key the client says it has.
    identity: Option<Arc<[u8]>>,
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
    pub fn new(
        limits: DtlsConfig,
        keys: impl Fn(&[u8]) -> Option<PreSharedKey> + Send + Sync + 'static,
        now: Instant,
    ) -> Self {
        let keys = Arc::new(Keys::new(move |identity: &[u8]| {
            (1..=MAX_IDENTITY)
                .contains(&identity.len())
                .then(|| keys(identity))
                .flatten()
        }));
        let config = configure()
            .with_psk_server(None, keys.clone())
            .build()
            .expect("the configuration does not depend on the parameters");
        Self {
            limits,
            config: Arc::new(config),
            keys,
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
                        let result = handshake.session.handle_timeout(now);
                        self.after_handshake(address, result, now);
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
        let Ok(mut session) = Session::server(self.config.clone(), now) else {
            return;
        };
        let answered = with_secret(secret, || {
            (0..hello.message).try_for_each(|message| {
                // Its HelloVerifyRequest is the one the client has had already.
                session
                    .receive(&hello.without_cookie(message), now)
                    .map(drop)
            })
        });
        if answered.is_err() {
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
            identity: None,
            session,
            bytes: 0,
            timer,
        };
        self.handshakes.insert(from, handshake);
        self.handshake(from, datagram, now);
    }

    fn handshake(&mut self, from: UdpPeer, datagram: &[u8], now: Instant) {
        if datagram.len() > MAX_HANDSHAKE_DATAGRAM
            || records(datagram).count() > MAX_HANDSHAKE_RECORDS
        {
            return;
        }
        if let Some(handshake) = self.handshakes.get_mut(&from) {
            handshake.bytes += datagram.len();
            if handshake.bytes > MAX_HANDSHAKE_BYTES {
                return;
            }
            let result = handshake.session.receive(datagram, now);
            if let Some(identity) = self.keys.take_found() {
                handshake.identity = Some(identity);
            }
            self.after_handshake(from, result, now);
        }
    }

    fn after_handshake(&mut self, from: UdpPeer, result: Result<Output, Error>, now: Instant) {
        let Ok(output) = result else {
            self.drop_handshake(&from);
            return;
        };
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
        let Some(identity) = handshake.identity.take() else {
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
        let Ok(output) = established.session.receive(datagram, now) else {
            return self.end(number, false);
        };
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
