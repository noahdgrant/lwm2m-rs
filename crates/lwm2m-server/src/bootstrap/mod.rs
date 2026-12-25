//! A server that gives clients their configuration: which servers to register with, and what else
//! they need (LwM2M Core 1.1, section 6.1).

mod configuration;
#[cfg(test)]
mod tests;

use alloc::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    string::{String, ToString},
    vec::Vec,
};
use core::time::Duration;

use lwm2m_core::bootstrap::BOOTSTRAP_PATH;
pub use lwm2m_core::bootstrap::BootstrapRequest;
use lwm2m_core::{
    blockwise::{self, Transfers},
    coap::{CoapOption, MessageClass, Packet, RequestType, ResponseType},
    data::DecodeOptions,
    path::Path,
    random::Random,
    registration::ParameterError,
};

pub use configuration::{Account, Configuration, Credentials};

use crate::{
    AllowAll, Refusal, RequestError,
    request::{Expected, message},
    server::{TOKEN_LENGTH, check_options, response, take_due},
};

/// Says which endpoint a client is, as [`Access`](crate::Access) does for a client that registers.
///
/// A name proves nothing: any client can send any name, and gets the keys that are in the
/// configuration of that endpoint. Over a secure transport the name has to be checked against the
/// identity that the transport authenticated (LwM2M Transport 1.1, section 5.2.6). For that, make
/// the identity a part of the server's address type `A`, so that it is in `from`.
///
/// A closure that takes the same is one, such as one that looks the identity up in a table. Then:
///
/// - Refuse a name that is not one of the identity's with [`Refusal::UnknownEndpoint`]: the answer
///   to it has to be 4.00 (the same section).
/// - Give each endpoint one identity. A bootstrap is of an endpoint, so of two identities with the
///   same one each can end the bootstrap of the other that is under way.
pub trait Access<A> {
    /// Gives the endpoint name of the client that sent this Bootstrap-Request, or refuses it.
    ///
    /// `request` has the name the client sent. It may be left out when the identity says it.
    fn endpoint(&mut self, from: &A, request: &BootstrapRequest) -> Result<String, Refusal>;
}

impl<A, F> Access<A> for F
where
    F: FnMut(&A, &BootstrapRequest) -> Result<String, Refusal>,
{
    fn endpoint(&mut self, from: &A, request: &BootstrapRequest) -> Result<String, Refusal> {
        self(from, request)
    }
}

/// Every client is the endpoint it says it is, and one that does not say is refused.
///
/// Over plain `coap` there is nothing else to go by. Anyone who knows a name then gets the
/// configuration of that endpoint, and can end a bootstrap of it that is under way.
impl<A> Access<A> for AllowAll {
    fn endpoint(&mut self, _: &A, request: &BootstrapRequest) -> Result<String, Refusal> {
        request.endpoint.clone().ok_or(Refusal::UnknownEndpoint)
    }
}

/// Gives each client its configuration.
///
/// A closure that takes the same is one.
pub trait Provider<A> {
    /// The configuration for the client that sent this Bootstrap-Request, or why it gets none.
    ///
    /// The endpoint name in `request` is the one that the server's [`Access`] gave, also when the
    /// client sent none. Give only what is for that endpoint.
    ///
    /// Over plain `coap` anyone on the path can read the keys in it, and send the client to a
    /// server of their own (LwM2M Core 1.1, section 6.1.5).
    fn configuration(
        &mut self,
        from: &A,
        request: &BootstrapRequest,
    ) -> Result<Configuration, Refusal>;
}

impl<A, F> Provider<A> for F
where
    F: FnMut(&A, &BootstrapRequest) -> Result<Configuration, Refusal>,
{
    fn configuration(
        &mut self,
        from: &A,
        request: &BootstrapRequest,
    ) -> Result<Configuration, Refusal> {
        self(from, request)
    }
}

/// How a bootstrap server behaves, and how much clients can make it store. Start from the default,
/// and set the fields that differ.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Config {
    /// How CoAP messages are sent, and how much is remembered for each address.
    pub transfers: blockwise::Params,
    /// How many clients can be configured at a time. Past it a Bootstrap-Request is answered
    /// 5.03. Each holds what is still to be sent of its configuration.
    pub max_sessions: usize,
    /// How many addresses of clients that are not being configured are remembered, at least 1.
    /// When there is one more, the oldest is forgotten. Each is forgotten anyway after
    /// [`exchange_lifetime`](lwm2m_core::exchange::Params::exchange_lifetime): it is only
    /// remembered to recognise a message that is repeated.
    pub max_unregistered_addresses: usize,
    /// How long a client may take for each request before the session fails.
    pub request_timeout: Duration,
}

impl Default for Config {
    /// 1,000 clients at a time and 1,000 other addresses, 2 minutes for each request, and answers
    /// and requests of at most 4 KiB, as clients send little.
    fn default() -> Self {
        let mut transfers = blockwise::Params::default();
        transfers.max_response_body = 4096;
        transfers.max_request_body = 4096;
        transfers.max_transfers = 1;
        Self {
            transfers,
            max_sessions: 1_000,
            max_unregistered_addresses: 1_000,
            request_timeout: Duration::from_secs(120),
        }
    }
}

/// A request to a client that is configured.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Step {
    /// A Bootstrap-Delete of this.
    Delete(Path),
    /// A Bootstrap-Write to this.
    Write(Path),
    /// The Bootstrap-Finish.
    Finish,
}

/// What happened. Each [`Started`](Self::Started) is followed by one of the others for the same
/// address.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub enum Event<A> {
    /// A client asked for its configuration, and is sent it.
    #[non_exhaustive]
    Started {
        /// Where the client is.
        address: A,
        /// Its name.
        endpoint: String,
    },
    /// The client has its configuration, and found it consistent.
    #[non_exhaustive]
    Finished {
        /// Where the client is.
        address: A,
        /// Its name.
        endpoint: String,
    },
    /// The client did not take its configuration. No more is sent to it, and it asks again if it
    /// wants to. There was no [`Started`](Self::Started) when the configuration cannot be sent at
    /// all: the client was answered 5.00.
    #[non_exhaustive]
    Failed {
        /// Where the client is.
        address: A,
        /// Its name.
        endpoint: String,
        /// What went wrong.
        step: Step,
        /// Why. A client answers [`Step::Finish`] with 4.06 when what it now has is not consistent
        /// (LwM2M Core 1.1, section 6.1.6, and LwM2M Transport 1.1, table 6.4.2.-1).
        error: RequestError,
    },
    /// A client asked for its configuration again before it had all of it, from this address or
    /// another, and no more of the former one is sent. It starts from the beginning, or a
    /// [`Failed`](Self::Failed) follows when the new one cannot be sent.
    #[non_exhaustive]
    Abandoned {
        /// Where the client was.
        address: A,
        /// The name it had.
        endpoint: String,
    },
}

/// The requests of a configuration, or the one that cannot be sent.
type Encoded = Result<Vec<(Step, Packet)>, (Step, RequestError)>;

/// A client that is being configured.
struct Session {
    endpoint: String,
    /// What is still to be sent, the next first.
    steps: VecDeque<(Step, Packet)>,
    /// What was sent and is not answered.
    sent: Sent,
}

struct Sent {
    step: Step,
    message_id: u16,
    token: Vec<u8>,
    expires: Duration,
}

struct Peer {
    transfers: Transfers,
    session: Option<Session>,
    /// When to forget the address, if it has no session. It is in [`BootstrapServer::idle`] then.
    forget_at: Option<Duration>,
    /// When there is something to do for it. It is in [`BootstrapServer::timers`] then.
    timer: Option<Duration>,
    /// Whether it is in [`BootstrapServer::ready`].
    ready: bool,
}

/// The clients that a bootstrap server configures.
///
/// A client asks with a Bootstrap-Request, and its [`Provider`] says what it gets. Each request of
/// that is sent once the client has answered the one before it, and the Bootstrap-Finish last
/// (LwM2M Core 1.1, section 6.1.3.3). The first that the client refuses ends it, but for a delete:
/// a client answers 4.00 when there is nothing to delete, and does not say that this is why.
///
/// An endpoint is configured once at a time. When it asks again, as after a restart, what was under
/// way ends. When that was at another address, it ends only if the new configuration can be sent.
///
/// It is a state machine as [`Server`](crate::Server) is, and `A` is the address of a client as
/// there: over a secure transport it has the client's identity, and something new with each session
/// of that transport.
///
/// It sends no Bootstrap-Read or Bootstrap-Discover, and does not start a bootstrap by itself: only
/// a client does.
pub struct BootstrapServer<A, R, P, C = AllowAll> {
    config: Config,
    random: R,
    provider: P,
    access: C,
    peers: BTreeMap<A, Peer>,
    /// The peers that have a session, by the name of the endpoint.
    sessions: BTreeMap<String, A>,
    /// The peers with no session, the oldest first.
    idle: BTreeSet<(Duration, A)>,
    timers: BTreeSet<(Duration, A)>,
    /// The peers that may have something to send.
    ready: VecDeque<A>,
    events: VecDeque<Event<A>>,
}

impl<A: Clone + Ord, R: Random, P: Provider<A>> BootstrapServer<A, R, P> {
    /// A server that configures clients as `provider` says, and takes each for the endpoint it says
    /// it is: see [`AllowAll`]. That is for plain `coap` only.
    pub fn new(config: Config, random: R, provider: P) -> Self {
        Self::with_access(config, random, provider, AllowAll)
    }
}

impl<A: Clone + Ord, R: Random, P: Provider<A>, C: Access<A>> BootstrapServer<A, R, P, C> {
    /// A server where `access` says which endpoint a client is.
    pub fn with_access(config: Config, random: R, provider: P, access: C) -> Self {
        Self {
            config,
            random,
            provider,
            access,
            peers: BTreeMap::new(),
            sessions: BTreeMap::new(),
            idle: BTreeSet::new(),
            timers: BTreeSet::new(),
            ready: VecDeque::new(),
            events: VecDeque::new(),
        }
    }

    /// How many clients are being configured.
    pub fn sessions(&self) -> usize {
        self.sessions.len()
    }

    /// Takes a datagram that came from this address.
    pub fn receive(&mut self, from: A, datagram: &[u8], now: Duration) {
        if !self.peers.contains_key(&from) {
            self.add_peer(from.clone());
        }
        if let Some(peer) = self.peers.get_mut(&from) {
            peer.transfers.receive(datagram, now);
        }
        self.handle_transfers(&from, now);
    }

    /// Does what is due.
    pub fn handle_timeout(&mut self, now: Duration) {
        while let Some(address) = take_due(&mut self.timers, now) {
            let Some(peer) = self.peers.get_mut(&address) else {
                continue;
            };
            peer.timer = None;
            peer.transfers.handle_timeout(now);
            self.handle_transfers(&address, now);
            let sent = self.sent(&address);
            if sent.is_some_and(|sent| sent.expires <= now) {
                self.fail(&address, RequestError::TimedOut);
                self.settle(&address, now);
            }
        }
        while let Some(address) = take_due(&mut self.idle, now) {
            self.forget(&address);
        }
    }

    /// When to call [`handle_timeout`](Self::handle_timeout), if nothing happens before.
    pub fn poll_timeout(&self) -> Option<Duration> {
        let first = |timers: &BTreeSet<(Duration, A)>| timers.first().map(|(at, _)| *at);
        first(&self.timers)
            .into_iter()
            .chain(first(&self.idle))
            .min()
    }

    /// The next datagram to send now, and the address to send it to.
    pub fn poll_transmit(&mut self, now: Duration) -> Option<(A, Vec<u8>)> {
        while let Some(address) = self.ready.pop_front() {
            let Some(peer) = self.peers.get_mut(&address) else {
                continue;
            };
            peer.ready = false;
            if let Some(datagram) = peer.transfers.poll_transmit(now) {
                // Behind the others, so that none has to wait for all of another's.
                self.schedule(&address);
                return Some((address, datagram));
            }
        }
        None
    }

    /// What happened next.
    pub fn poll_event(&mut self) -> Option<Event<A>> {
        self.events.pop_front()
    }

    fn add_peer(&mut self, address: A) {
        let mut seed = [0; 4];
        self.random.fill(&mut seed);
        let peer = Peer {
            transfers: Transfers::new(self.config.transfers, u32::from_ne_bytes(seed)),
            session: None,
            forget_at: None,
            timer: None,
            ready: false,
        };
        self.peers.insert(address, peer);
    }

    /// Notes what an address that was used needs from now on.
    fn settle(&mut self, address: &A, now: Duration) {
        self.schedule(address);
        let Some(peer) = self.peers.get_mut(address) else {
            return;
        };
        if peer.session.is_some() {
            if let Some(at) = peer.forget_at.take() {
                self.idle.remove(&(at, address.clone()));
            }
            return;
        }
        if peer.forget_at.is_some() {
            return;
        }
        let lifetime = self.config.transfers.exchange.exchange_lifetime();
        let at = now.saturating_add(lifetime);
        peer.forget_at = Some(at);
        while self.idle.len() >= self.config.max_unregistered_addresses.max(1) {
            let Some((_, oldest)) = self.idle.pop_first() else {
                break;
            };
            self.forget(&oldest);
        }
        self.idle.insert((at, address.clone()));
    }

    /// Forgets an address, which is not in `idle` any more.
    fn forget(&mut self, address: &A) {
        if let Some(at) = self.peers.remove(address).and_then(|peer| peer.timer) {
            self.timers.remove(&(at, address.clone()));
        }
    }

    /// Notes when a peer that was used needs attention.
    fn schedule(&mut self, address: &A) {
        let Some(peer) = self.peers.get_mut(address) else {
            return;
        };
        let expires = peer.session.as_ref().map(|session| session.sent.expires);
        let timer = peer.transfers.poll_timeout().into_iter().chain(expires);
        let timer = timer.min();
        if timer != peer.timer {
            if let Some(at) = peer.timer {
                self.timers.remove(&(at, address.clone()));
            }
            self.timers.extend(timer.map(|at| (at, address.clone())));
            peer.timer = timer;
        }
        if !peer.ready {
            peer.ready = true;
            self.ready.push_back(address.clone());
        }
    }

    fn sent(&self, address: &A) -> Option<&Sent> {
        let session = self.peers.get(address)?.session.as_ref()?;
        Some(&session.sent)
    }

    fn handle_transfers(&mut self, address: &A, now: Duration) {
        while let Some(peer) = self.peers.get_mut(address)
            && let Some(event) = peer.transfers.poll_event()
        {
            let (id, error) = match event {
                blockwise::Event::Request(request) => {
                    self.handle_request(address, &request, now);
                    continue;
                }
                blockwise::Event::Response(response) => {
                    self.handle_response(address, response, now);
                    continue;
                }
                blockwise::Event::Rejected(id) => (id, RequestError::Rejected),
                blockwise::Event::TimedOut(id) => (id, RequestError::TimedOut),
                blockwise::Event::Failed(id, failure) => (id, RequestError::Transfer(failure)),
                _ => continue,
            };
            if self.sent(address).is_some_and(|sent| sent.message_id == id) {
                self.fail(address, error);
            }
        }
        self.settle(address, now);
    }

    fn handle_request(&mut self, address: &A, request: &Packet, now: Duration) {
        if let Err(refused) = check_options(request) {
            if let Some(refused) = refused {
                self.respond(address, request, refused);
            }
            return;
        }
        let path = request.get_option(CoapOption::UriPath);
        let mut path = path.into_iter().flatten();
        let code = match (path.next(), path.next()) {
            (Some(bs), None) if bs == BOOTSTRAP_PATH.as_bytes() => match request.header.code {
                MessageClass::Request(RequestType::Post) => {
                    self.handle_bootstrap(address, request, now);
                    return;
                }
                _ => ResponseType::MethodNotAllowed,
            },
            _ => ResponseType::NotFound,
        };
        self.respond(address, request, response(code));
    }

    fn respond(&mut self, address: &A, request: &Packet, response: Packet) {
        if let Some(peer) = self.peers.get_mut(address) {
            // It fails only when the peer leaves too many responses unacknowledged. Then it gets
            // none, as if the response were lost.
            let _ = peer.transfers.respond(request, response);
        }
    }

    /// Ends the session at an address, if there is one, because its client starts over.
    fn abandon(&mut self, address: &A) {
        if let Some(session) = self.end(address) {
            self.events.push_back(Event::Abandoned {
                address: address.clone(),
                endpoint: session.endpoint,
            });
        }
    }

    /// Takes a Bootstrap-Request (LwM2M Core 1.1, section 6.1.7.1).
    fn handle_bootstrap(&mut self, address: &A, packet: &Packet, now: Duration) {
        let (endpoint, encoded) = match self.configuration(address, packet) {
            Ok(accepted) => accepted,
            Err(refused) => return self.respond(address, packet, refused),
        };
        self.abandon(address);
        let steps = match encoded {
            Ok(steps) => steps,
            Err((step, error)) => {
                let address = address.clone();
                self.respond(
                    &address,
                    packet,
                    response(ResponseType::InternalServerError),
                );
                self.events.push_back(Event::Failed {
                    address,
                    endpoint,
                    step,
                    error,
                });
                return;
            }
        };
        let elsewhere = self.sessions.get(&endpoint).cloned();
        if let Some(former) = &elsewhere {
            self.abandon(former);
        }
        self.respond(address, packet, response(ResponseType::Changed));
        self.events.push_back(Event::Started {
            address: address.clone(),
            endpoint: endpoint.clone(),
        });
        let mut finish = message(RequestType::Post, None, Path::Root);
        finish.add_option(CoapOption::UriPath, BOOTSTRAP_PATH.into());
        let mut steps = VecDeque::from(steps);
        steps.push_back((Step::Finish, finish));
        self.send_next(address, endpoint, steps, now);
        if let Some(former) = elsewhere {
            // This address first: it could be forgotten to make room for the other.
            self.settle(address, now);
            self.settle(&former, now);
        }
    }

    /// Which endpoint the client is and the requests that configure it, or the answer when it is
    /// refused.
    fn configuration(&mut self, address: &A, packet: &Packet) -> Result<(String, Encoded), Packet> {
        let mut request = BootstrapRequest::read(packet).map_err(|error| {
            let mut refused = response(match error {
                ParameterError::UnsupportedFormat => ResponseType::UnsupportedContentFormat,
                _ => ResponseType::BadRequest,
            });
            refused.payload = error.to_string().into_bytes();
            refused
        })?;
        let refuse = |refusal| {
            response(match refusal {
                Refusal::UnknownEndpoint => ResponseType::BadRequest,
                Refusal::Forbidden => ResponseType::Forbidden,
            })
        };
        let endpoint = self.access.endpoint(address, &request).map_err(refuse)?;
        let is_new = self.sent(address).is_none() && !self.sessions.contains_key(&endpoint);
        if is_new && self.sessions.len() >= self.config.max_sessions {
            return Err(response(ResponseType::ServiceUnavailable));
        }
        request.endpoint = Some(endpoint.clone());
        let configuration = self.provider.configuration(address, &request);
        let configuration = configuration.map_err(refuse)?;
        Ok((endpoint, configuration.encode(request.preferred_format)))
    }

    fn handle_response(&mut self, address: &A, response: Packet, now: Duration) {
        let Some(sent) = self.sent(address) else {
            return;
        };
        if sent.token != response.get_token() {
            return;
        }
        let step = sent.step;
        // Clients answer 4.00 when there is nothing to delete, the only code there is for a
        // failure of it (LwM2M Transport 1.1, table 6.4.2.-1). What it leaves shows at the Bootstrap-Finish.
        let is_missing = matches!(step, Step::Delete(_))
            && [ResponseType::BadRequest, ResponseType::NotFound]
                .map(MessageClass::Response)
                .contains(&response.header.code);
        let expected = Expected::Nothing(match step {
            Step::Delete(_) => ResponseType::Deleted,
            Step::Write(_) | Step::Finish => ResponseType::Changed,
        });
        // There are no values to read.
        let options = DecodeOptions::default();
        if !is_missing && let Err(error) = expected.read(response, options, |_, _| None) {
            return self.fail(address, error);
        }
        let Some(session) = self.end(address) else {
            return;
        };
        if step == Step::Finish {
            self.events.push_back(Event::Finished {
                address: address.clone(),
                endpoint: session.endpoint,
            });
        } else {
            self.send_next(address, session.endpoint, session.steps, now);
        }
    }

    /// Sends the next request of a session, which goes on with it.
    fn send_next(
        &mut self,
        address: &A,
        endpoint: String,
        mut steps: VecDeque<(Step, Packet)>,
        now: Duration,
    ) {
        let Some((step, mut packet)) = steps.pop_front() else {
            return;
        };
        let Some(peer) = self.peers.get_mut(address) else {
            return;
        };
        let mut token = [0; TOKEN_LENGTH];
        self.random.fill(&mut token);
        packet.set_token(token.to_vec());
        match peer.transfers.send(packet) {
            Ok(message_id) => {
                let expires = now.saturating_add(self.config.request_timeout);
                let sent = Sent {
                    step,
                    message_id,
                    token: token.to_vec(),
                    expires,
                };
                self.sessions.insert(endpoint.clone(), address.clone());
                peer.session = Some(Session {
                    endpoint,
                    steps,
                    sent,
                });
            }
            Err(error) => self.events.push_back(Event::Failed {
                address: address.clone(),
                endpoint,
                step,
                error: RequestError::NotSent(error),
            }),
        }
    }

    fn fail(&mut self, address: &A, error: RequestError) {
        if let Some(session) = self.end(address) {
            self.events.push_back(Event::Failed {
                address: address.clone(),
                endpoint: session.endpoint,
                step: session.sent.step,
                error,
            });
        }
    }

    /// Takes the session of an address away, if it has one.
    fn end(&mut self, address: &A) -> Option<Session> {
        let peer = self.peers.get_mut(address)?;
        let session = peer.session.take()?;
        peer.transfers.forget(&session.sent.token);
        self.sessions.remove(&session.endpoint);
        Some(session)
    }
}
