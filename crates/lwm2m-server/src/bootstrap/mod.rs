//! A server that gives clients their configuration: which servers to register with, and what else
//! they need (LwM2M Core 1.1, section 6.1).

mod configuration;
#[cfg(test)]
mod tests;

use alloc::{
    boxed::Box,
    collections::{BTreeMap, BTreeSet, VecDeque},
    format,
    string::{String, ToString},
    vec::Vec,
};
use core::{fmt, time::Duration};

use lwm2m_core::bootstrap::BOOTSTRAP_PATH;
pub use lwm2m_core::bootstrap::BootstrapRequest;
use lwm2m_core::{
    blockwise::{self, Body, Transfers},
    coap::{CoapOption, MessageClass, Packet, RequestType, ResponseType},
    data::DecodeOptions,
    fresh::Fresh,
    links,
    path::Path,
    random::Random,
    registration::ParameterError,
    status::StatusCode,
};

pub use configuration::{
    Account, Answers, CertificateUsage, Configuration, Credentials, HandshakeOptions, Matching,
};

use crate::{
    Answer, AnyNameFromAnywhere, Content, Refusal, RequestError,
    probed::{FindIdentity, FindMaxMessage, Probed, with_max_message},
    request::{Expected, message},
    server::{TOKEN_LENGTH, response, take_due},
    well_known_type,
};

/// Says which endpoint a client is, as [`Access`](crate::Access) does for a client that registers.
///
/// A name proves nothing: any client can send any name, and gets the keys that are in the
/// configuration of that endpoint. Over a secure transport the name has to be checked against the
/// identity that the transport authenticated (LwM2M Transport 1.1, section 5.2.6). For that, make
/// the identity a part of the server's address type `A`, so that it is in `from`. Without one it has
/// to be checked against what the network authenticated (section 5.3), for which there is
/// [`NamesByAddress`](crate::NamesByAddress).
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
/// Anyone who knows a name then gets the configuration of that endpoint, with the keys in it, and can
/// end a bootstrap of it that is under way. Over plain `coap` only the network can say more of a
/// client, and [`NamesByAddress`](crate::NamesByAddress) compares the name with that.
impl<A> Access<A> for AnyNameFromAnywhere {
    fn endpoint(&mut self, _: &A, request: &BootstrapRequest) -> Result<String, Refusal> {
        request.endpoint.clone().ok_or(Refusal::UnknownEndpoint)
    }
}

/// Gives each client its configuration.
///
/// A closure that takes the same as [`configuration`](Self::configuration) is one. What the client
/// has does not matter to it.
///
/// One that asks first, to give an account to a client that has none and leave the others as they
/// are:
///
/// ```
/// use lwm2m_core::{bootstrap::BootstrapRequest, discover::Link, path::Path};
/// use lwm2m_server::{
///     Refusal,
///     bootstrap::{Account, Answers, Configuration, Credentials, Provider},
/// };
///
/// struct Careful;
///
/// impl<A> Provider<A> for Careful {
///     fn configuration(
///         &mut self,
///         _: &A,
///         _: &BootstrapRequest,
///     ) -> Result<Configuration, Refusal> {
///         Ok(Configuration::new().discover(Path::Root))
///     }
///
///     fn answered(
///         &mut self,
///         _: &A,
///         _: &BootstrapRequest,
///         answers: &Answers,
///     ) -> Result<Configuration, Refusal> {
///         let links = &answers.links;
///         if links.iter().any(|link| link.short_server_id == Some(1)) {
///             return Ok(Configuration::new());
///         }
///         // Every client has the account of its bootstrap server, the one with no Short Server ID.
///         // One that does not say where could lose it to what is written.
///         let is_bootstrap = |link: &Link| {
///             matches!(link.path, Path::Instance(0, _)) && link.short_server_id.is_none()
///         };
///         if !links.iter().any(is_bootstrap) {
///             return Err(Refusal::Forbidden);
///         }
///         let mut account = Account::new(1, "coap://example.com", Credentials::None);
///         // Where the client has nothing.
///         let is_free = |id: &u16| {
///             let used = [Path::Instance(0, *id), Path::Instance(1, *id)];
///             !links.iter().any(|link| used.contains(&link.path))
///         };
///         account.instance = (0..u16::MAX).find(is_free).ok_or(Refusal::Forbidden)?;
///         Ok(Configuration::new().server(&account))
///     }
/// }
/// # let ask = |text: &str| {
/// #     let mut answers = Answers::default();
/// #     answers.links = lwm2m_core::discover::decode(text, Default::default()).unwrap();
/// #     Careful.answered(&(), &BootstrapRequest::new("device"), &answers)
/// # };
/// # assert!(ask("").is_err());
/// # assert!(ask("</>;lwm2m=1.1,</0>,</3/0>").is_err());
/// # assert!(ask("</>;lwm2m=1.1,</0/1>;ssid=2,</1/1>;ssid=2,</3/0>").is_err());
/// # let given = ask("</0/0>,</1/1>").unwrap();
/// # assert_eq!(format!("{given:?}"), "[Write(Instance(0, 2)), Write(Instance(1, 2))]");
/// ```
pub trait Provider<A> {
    /// The configuration for the client that sent this Bootstrap-Request, or that the application
    /// has the server [`start`](BootstrapServer::start) with, or why it gets none.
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

    /// What to go on with, once the client has done all of a configuration that asks something
    /// ([`Configuration::discover`] and [`Configuration::read`]). When this one asks nothing, the
    /// Bootstrap-Finish follows it. The default changes nothing more.
    ///
    /// `request` is the one that [`configuration`](Self::configuration) got. `answers` has all that
    /// the client said in this bootstrap: of what was asked twice, the last answer. It is what the
    /// client had when it was asked, also if it was sent a delete or a write since. It says nothing
    /// of an object or an instance that the client did not have.
    ///
    /// When this asks again it is called again, up to [`Config::max_rounds`].
    ///
    /// When it refuses, the client is sent no more, and [`Event::Refused`] says so. There is no
    /// message to tell the client: without a Bootstrap-Finish the bootstrap has failed for it once
    /// its own time for that is over (LwM2M Core 1.1, section 6.1.3.3). The specification has it
    /// keep the account of its bootstrap server then, and does not say what becomes of the rest of
    /// what it was sent.
    ///
    /// So refuse before the first delete or write. The client of `lwm2m-client` is as it was before
    /// in any case, but others may keep what they were sent, as Leshan's does.
    fn answered(
        &mut self,
        from: &A,
        request: &BootstrapRequest,
        answers: &Answers,
    ) -> Result<Configuration, Refusal> {
        let _ = (from, request, answers);
        Ok(Configuration::new())
    }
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
    /// How many links and values a client that is asked what it has may answer with, in all answers
    /// of a bootstrap together. Past it the bootstrap fails. They are held until its end, and each
    /// is of up to 136 bytes where a pointer has 64 bits, besides its text.
    ///
    /// The length of one answer is limited by
    /// [`max_response_body`](blockwise::Params::max_response_body) in [`transfers`](Self::transfers).
    pub max_values: usize,
    /// How many addresses of clients that are not being configured are remembered, at least 1.
    /// When there is one more, the oldest is forgotten. Each is forgotten anyway after
    /// [`exchange_lifetime`](lwm2m_core::exchange::Params::exchange_lifetime): it is only
    /// remembered to recognise a message that is repeated. As many clients that do not respond are
    /// remembered over their sessions ([`BootstrapServer::set_identity`]).
    pub max_unregistered_addresses: usize,
    /// How many configurations that ask something the provider may give in one bootstrap, the first
    /// one included, which is always allowed. Past it the bootstrap fails with
    /// [`RequestError::TooManyRounds`], so that it does not go on for ever.
    /// What was deleted and written before that may stay so, as after a refusal
    /// ([`Provider::answered`]).
    pub max_rounds: usize,
    /// How long a client may take for each request before the session fails. The time that the first
    /// waits for one of a session before, which the client did not acknowledge or respond to, does not
    /// count ([`nstart`](lwm2m_core::exchange::Params::nstart),
    /// [`probing_rate`](lwm2m_core::exchange::Params::probing_rate)).
    pub request_timeout: Duration,
    /// Has a client show that a Bootstrap-Request is no older than this. The default is `None`: one
    /// counts whenever it arrives.
    ///
    /// It is what [`Config::fresh_within`](crate::Config::fresh_within) is for the other requests of
    /// clients, which says what to set, what it costs and that it is worth little without DTLS. Each
    /// Bootstrap-Request has the client configured from the beginning, and ends what is under way.
    /// Someone who holds one back could otherwise do that later.
    ///
    /// **A client that does not know the Echo option cannot bootstrap then**, as Leshan's client
    /// 2.0.0-M18: it gets 4.01 each time. A bootstrap that the application has the server
    /// [`start`](BootstrapServer::start) takes no request, so this does not matter to it.
    ///
    /// Neither [`Access`] nor the [`Provider`] is asked before the client has shown it, and there is
    /// no event.
    pub fresh_within: Option<Duration>,
}

impl Default for Config {
    /// 1,000 clients at a time and 1,000 other addresses, 2 minutes for each request, answers and
    /// requests of at most 4 KiB, as clients send little, 500 links and values of each client, and 10
    /// rounds of questions.
    fn default() -> Self {
        let mut transfers = blockwise::Params::default();
        transfers.max_response_body = 4096;
        transfers.max_request_body = 4096;
        transfers.max_transfers = 1;
        Self {
            transfers,
            max_sessions: 1_000,
            max_values: 500,
            max_rounds: 10,
            max_unregistered_addresses: 1_000,
            request_timeout: Duration::from_secs(120),
            fresh_within: None,
        }
    }
}

/// A request to a client that is configured.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Step {
    /// A Bootstrap-Discover of this.
    Discover(Path),
    /// A Bootstrap-Read of this.
    Read(Path),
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
    /// A client asked for its configuration, or the application had the server
    /// [`start`](BootstrapServer::start), and it is sent.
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
    /// The client did not take its configuration, or did not say what it was asked. No more is sent
    /// to it, and it asks again if it wants to. There was no [`Started`](Self::Started) when the
    /// first configuration cannot be sent at all: the client was answered 5.00.
    #[non_exhaustive]
    Failed {
        /// Where the client is.
        address: A,
        /// Its name.
        endpoint: String,
        /// What went wrong.
        step: Step,
        /// Why. A client answers [`Step::Finish`] with 4.06 when what it now has is not consistent
        /// (LwM2M Core 1.1, section 6.1.6, and LwM2M Transport 1.1, table 6.4.2.-1). After 5.03 the
        /// error says how long to wait before the next [`start`](BootstrapServer::start), if the
        /// application had the server do that.
        error: RequestError,
    },
    /// The provider refused the client once it had answered: see [`Provider::answered`]. No more is
    /// sent to it, and it was sent no Bootstrap-Finish.
    #[non_exhaustive]
    Refused {
        /// Where the client is.
        address: A,
        /// Its name.
        endpoint: String,
        /// Why.
        refusal: Refusal,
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

/// Why [`BootstrapServer::start`] did not start.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub enum StartError {
    /// The [`Access`] or the [`Provider`] refused it.
    Refused(Refusal),
    /// The endpoint, or the client at this address, is being configured already. That goes on.
    UnderWay,
    /// [`Config::max_sessions`] clients are being configured.
    TooManySessions,
    /// The configuration cannot be sent.
    #[non_exhaustive]
    Configuration {
        /// What of it.
        step: Step,
        /// Why.
        error: RequestError,
    },
}

impl fmt::Display for StartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(Refusal::UnknownEndpoint) => f.write_str("the endpoint is not known"),
            Self::Refused(Refusal::Forbidden) => f.write_str("the endpoint may not be configured"),
            Self::UnderWay => f.write_str("the client is being configured already"),
            Self::TooManySessions => f.write_str("too many clients are being configured"),
            Self::Configuration { error, .. } => {
                write!(f, "the configuration cannot be sent: {error}")
            }
        }
    }
}

impl core::error::Error for StartError {}

/// The requests of a configuration, or the one that cannot be sent.
type Encoded = Result<Vec<(Step, Packet)>, (Step, RequestError)>;

/// A client that is being configured.
struct Session {
    course: Course,
    /// What was sent and is not answered.
    sent: Sent,
}

/// What a session goes on with.
struct Course {
    endpoint: String,
    request: BootstrapRequest,
    /// What is still to be sent, the next first. The Bootstrap-Finish is last, unless the provider
    /// is to say what follows.
    steps: VecDeque<(Step, Packet)>,
    answers: Answers,
    /// How many configurations asked something.
    rounds: usize,
}

impl Course {
    fn new(endpoint: String, request: BootstrapRequest, steps: Vec<(Step, Packet)>) -> Self {
        let mut course = Self {
            endpoint,
            request,
            steps: VecDeque::new(),
            answers: Answers::default(),
            rounds: 0,
        };
        course.go_on(steps);
        course
    }

    /// Sets the requests of the next configuration.
    fn go_on(&mut self, steps: Vec<(Step, Packet)>) {
        let asks = question(&steps).is_some();
        self.steps = steps.into();
        if asks {
            self.rounds = self.rounds.saturating_add(1);
        } else {
            let mut finish = message(RequestType::Post, None, Path::Root);
            finish.add_option(CoapOption::UriPath, BOOTSTRAP_PATH.into());
            self.steps.push_back((Step::Finish, finish));
        }
    }
}

struct Sent {
    step: Step,
    message_id: u16,
    token: Vec<u8>,
    expires: Duration,
}

struct Peer {
    transfers: Transfers,
    /// What it has proved to be: see [`BootstrapServer::set_identity`].
    identity: Option<Vec<u8>>,
    /// The Echo values that were sent there.
    fresh: Fresh,
    session: Option<Session>,
    /// When to forget the address, if it has no session. It is in [`BootstrapServer::idle`] then.
    forget_at: Option<Duration>,
    /// When there is something to do for it. It is in [`BootstrapServer::timers`] then.
    timer: Option<Duration>,
    /// Whether it is in [`BootstrapServer::ready`].
    ready: bool,
}

/// The first step that asks something.
fn question(steps: &[(Step, Packet)]) -> Option<Step> {
    let mut steps = steps.iter().map(|(step, _)| *step);
    steps.find(|step| matches!(step, Step::Discover(_) | Step::Read(_)))
}

/// The clients that a bootstrap server configures.
///
/// A client asks with a Bootstrap-Request, and its [`Provider`] says what it gets. Each request of
/// that is sent once the client has answered the one before it, and the Bootstrap-Finish last
/// (LwM2M Core 1.1, section 6.1.3.3). The first that the client refuses ends it, but for a delete:
/// a client answers 4.00 when there is nothing to delete, and does not say that this is why.
///
/// The configuration can depend on what the client has, which the provider can have it asked first:
/// see [`Provider::answered`]. An answer that cannot be read ends the bootstrap too, but 4.04 says
/// that the client has no such thing. That is not so for a Bootstrap-Discover of [`Path::Root`]:
/// every client has something, so one that answers it with 4.04 did not do it.
///
/// An endpoint is configured once at a time. When it asks again, as after a restart, what was under
/// way ends. When that was at another address, it ends only if the new configuration can be sent.
///
/// It is a state machine as [`Server`](crate::Server) is, and `A` is the address of a client as
/// there: over a secure transport it has the client's identity, and something new with each session
/// of that transport.
///
/// It does not start a bootstrap by itself: a client asks for one, or the application has it
/// [`start`](Self::start) one, which is only for clients that take one they did not ask for.
pub struct BootstrapServer<A, R, P, C> {
    config: Config,
    random: R,
    provider: P,
    access: C,
    identity: FindIdentity<A>,
    max_message: FindMaxMessage<A>,
    probed: Probed,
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

impl<A: Clone + Ord, R: Random, P: Provider<A>, C: Access<A>> BootstrapServer<A, R, P, C> {
    /// A server that configures clients as `provider` says, where `access` says which endpoint a
    /// client is. Over a secure transport that is an [`Access`] of yours, which goes by the client's
    /// identity. Without one it is [`NamesByAddress`](crate::NamesByAddress), or
    /// [`AnyNameFromAnywhere`], which gives anyone who knows a name the configuration of that
    /// endpoint.
    pub fn with_access(config: Config, random: R, provider: P, access: C) -> Self {
        Self {
            config,
            random,
            provider,
            access,
            identity: Box::new(|_| None),
            max_message: Box::new(|_| None),
            probed: Probed::default(),
            peers: BTreeMap::new(),
            sessions: BTreeMap::new(),
            idle: BTreeSet::new(),
            timers: BTreeSet::new(),
            ready: VecDeque::new(),
            events: VecDeque::new(),
        }
    }

    /// Sets what gives who the peer at an address has proved to be, in bytes, so that it is the same in
    /// each session of a peer and of no other. Over a secure transport set it: a peer that acknowledges
    /// requests and never responds may be sent no more than
    /// [`probing_rate`](lwm2m_core::exchange::Params::probing_rate) (RFC 7252, section 4.7), and with it
    /// what was sent in the last session still counts in the next. Give nothing that a peer only
    /// claims, such as its address or its name, as then anyone could slow down another. By default no
    /// address has one, and each counts by itself.
    ///
    /// Up to [`Config::max_unregistered_addresses`] peers are remembered so, each until that is over. Past it the
    /// one goes that would be over first. There is one for each identity, so a few peers cannot push
    /// out the others.
    pub fn set_identity(
        &mut self,
        identity: impl Fn(&A) -> Option<Vec<u8>> + Send + Sync + 'static,
    ) {
        self.identity = Box::new(identity);
    }

    /// Sets what gives the most bytes of a message that the peer at an address can take, if that is known,
    /// such as where its DTLS session has small records (RFC 6066, section 4, and
    /// [`MaxFragmentLength::bytes`](lwm2m_core::dtls::MaxFragmentLength::bytes)). The blocks are then as
    /// small as that takes: see [`limit_messages`](blockwise::Params::limit_messages). By default nothing
    /// is known of any.
    pub fn set_max_message(
        &mut self,
        max_message: impl Fn(&A) -> Option<usize> + Send + Sync + 'static,
    ) {
        self.max_message = Box::new(max_message);
    }

    /// Configures a client that has not asked for it: the Server Initiated Bootstrap of LwM2M 1.0
    /// (LwM2M 1.0.2, section 5.2.3.4). It goes on as if the client had sent `request` from this
    /// address, with the same [`Access`], [`Provider`] and [`Config`], and the events say what comes
    /// of it. An error says that nothing was sent, and there is no event then.
    ///
    /// How the application knows where the client is, and that it is ready, is left open by the
    /// specification. Take the address only from a source you trust: whoever chooses it has this
    /// server send there, and learns from the events whether somebody answers. Over plain `coap`
    /// whoever answers there gets the whole configuration, with its keys, so give none over it.
    ///
    /// `address` has to be the one that the client's answers come from. Over a secure transport there
    /// has to be a session with the client already, as nothing here makes one.
    ///
    /// A client that does not answer costs what one message and its repetitions do. After about a
    /// minute and a half by default there is an [`Event::Failed`] with [`RequestError::TimedOut`],
    /// and until then it counts for [`Config::max_sessions`].
    ///
    /// The client may still have the changes of a start that has failed here, for up to
    /// [`exchange_lifetime`](lwm2m_core::exchange::Params::exchange_lifetime), and goes on with them.
    /// So have the configuration begin with a delete of `/`, or wait for longer than that. A client
    /// of this project then answers 5.03 (Service Unavailable), for at least as long as that
    /// bootstrap has lasted there. With the default parameters a quarter of an hour is enough after
    /// one that has failed. After several in a row it can take a little more than an hour.
    ///
    /// Most clients do not take this, and refuse the first request. From LwM2M 1.1 on it is no
    /// longer in the specification: there a server that the client is registered with executes its
    /// Bootstrap-Request Trigger (`/1/x/9`), and the client asks (LwM2M Core 1.1, section 6.1.3.4).
    pub fn start(
        &mut self,
        address: A,
        request: &BootstrapRequest,
        now: Duration,
    ) -> Result<(), StartError> {
        let accepted = self.configuration(&address, request.clone(), false)?;
        let (endpoint, request, encoded) = accepted;
        let steps = encoded.map_err(|(step, error)| StartError::Configuration { step, error })?;
        if !self.peers.contains_key(&address) {
            self.add_peer(address.clone());
        }
        self.begin(&address, Course::new(endpoint, request, steps), now);
        self.settle(&address, now);
        Ok(())
    }

    /// Whether the client at this address is being configured.
    pub fn is_configuring(&self, address: &A) -> bool {
        self.sent(address).is_some()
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
            let (fresh, random) = (&mut peer.fresh, &mut self.random);
            let admit = |request: &Packet| fresh.admit(request, random, now);
            let body = |_: &Packet| Body::Whole(usize::MAX);
            self.probed
                .apply(peer.identity.as_ref(), &mut peer.transfers);
            peer.transfers.receive_as(datagram, now, admit, body);
            let limit = self.config.max_unregistered_addresses;
            (self.probed).note(peer.identity.as_ref(), &peer.transfers, now, limit);
        }
        self.handle_transfers(&from, now);
    }

    /// Does what is due.
    pub fn handle_timeout(&mut self, now: Duration) {
        self.probed.forget_until(now);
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
            if let Some(peer) = self.peers.get_mut(&address) {
                // The next bootstrap from there would ask more of a device that does not respond.
                let until = peer.transfers.probing().until();
                if until > now && peer.identity.is_none() {
                    peer.forget_at = Some(until);
                    self.idle.insert((until, address));
                    continue;
                }
            }
            self.forget(&address);
        }
    }

    /// When to call [`handle_timeout`](Self::handle_timeout), if nothing happens before.
    pub fn poll_timeout(&self) -> Option<Duration> {
        let first = |timers: &BTreeSet<(Duration, A)>| timers.first().map(|(at, _)| *at);
        first(&self.timers)
            .into_iter()
            .chain(first(&self.idle))
            .chain(self.probed.next_end())
            .min()
    }

    /// The next datagram to send now, and the address to send it to.
    pub fn poll_transmit(&mut self, now: Duration) -> Option<(A, Vec<u8>)> {
        while let Some(address) = self.ready.pop_front() {
            let Some(peer) = self.peers.get_mut(&address) else {
                continue;
            };
            peer.ready = false;
            self.probed
                .apply(peer.identity.as_ref(), &mut peer.transfers);
            let datagram = peer.transfers.poll_transmit(now);
            let limit = self.config.max_unregistered_addresses;
            (self.probed).note(peer.identity.as_ref(), &peer.transfers, now, limit);
            if let Some(datagram) = datagram {
                // Behind the others, so that none has to wait for all of another's.
                self.settle(&address, now);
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
        let transfers = with_max_message(self.config.transfers, (self.max_message)(&address));
        let peer = Peer {
            transfers: Transfers::new(transfers, u32::from_ne_bytes(seed)),
            identity: (self.identity)(&address),
            fresh: Fresh::new(self.config.fresh_within),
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
        // No Message ID may be used again there in that time (RFC 7252, section 4.4).
        let lifetime = self.config.transfers.exchange.exchange_lifetime();
        let at = now.saturating_add(lifetime);
        if let Some(before) = peer.forget_at.replace(at) {
            self.idle.remove(&(before, address.clone()));
        }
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
                blockwise::Event::Failed(id, failure) => (id, failure.into()),
                _ => continue,
            };
            if self.sent(address).is_some_and(|sent| sent.message_id == id) {
                self.fail(address, error);
            }
        }
        self.settle(address, now);
    }

    fn handle_request(&mut self, address: &A, request: &Packet, now: Duration) {
        if let Some(links) = links::well_known(request, || format!("</{BOOTSTRAP_PATH}>")) {
            self.respond(address, request, links);
            return;
        }
        let path = request.get_option(CoapOption::UriPath);
        let mut path = path.into_iter().flatten();
        let code = match (path.next(), path.next()) {
            // The only method that there is. It comes before the path (RFC 7252, section 5.8).
            _ if request.header.code != MessageClass::Request(RequestType::Post) => {
                ResponseType::MethodNotAllowed
            }
            (Some(bs), None) if bs == BOOTSTRAP_PATH.as_bytes() => {
                self.handle_bootstrap(address, request, now);
                return;
            }
            _ => ResponseType::NotFound,
        };
        self.respond(address, request, response(code));
    }

    fn respond(&mut self, address: &A, request: &Packet, response: Packet) {
        if let Some(peer) = self.peers.get_mut(address) {
            // It fails only when the request is not confirmable, and too many messages were sent to
            // the peer in a short time. Then it gets none, as if the response were lost.
            let _ = peer.transfers.respond(request, response);
        }
    }

    /// Ends the session at an address, if there is one, because its client starts over.
    fn abandon(&mut self, address: &A) {
        if let Some(session) = self.end(address) {
            self.events.push_back(Event::Abandoned {
                address: address.clone(),
                endpoint: session.course.endpoint,
            });
        }
    }

    /// Takes a Bootstrap-Request (LwM2M Core 1.1, section 6.1.7.1).
    fn handle_bootstrap(&mut self, address: &A, packet: &Packet, now: Duration) {
        let request = match BootstrapRequest::read(packet) {
            Ok(request) => request,
            Err(error) => {
                let mut refused = response(match error {
                    ParameterError::UnsupportedFormat => ResponseType::UnsupportedContentFormat,
                    _ => ResponseType::BadRequest,
                });
                refused.payload = error.to_string().into_bytes();
                return self.respond(address, packet, refused);
            }
        };
        let (endpoint, request, encoded) = match self.configuration(address, request, true) {
            Ok(accepted) => accepted,
            Err(refused) => {
                let refused = response(match refused {
                    StartError::Refused(Refusal::UnknownEndpoint) => ResponseType::BadRequest,
                    StartError::Refused(Refusal::Forbidden) => ResponseType::Forbidden,
                    _ => ResponseType::ServiceUnavailable,
                });
                return self.respond(address, packet, refused);
            }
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
        self.begin(address, Course::new(endpoint, request, steps), now);
        if let Some(former) = elsewhere {
            // This address first: it could be forgotten to make room for the other.
            self.settle(address, now);
            self.settle(&former, now);
        }
    }

    /// Starts a session, where there is none.
    fn begin(&mut self, address: &A, course: Course, now: Duration) {
        self.events.push_back(Event::Started {
            address: address.clone(),
            endpoint: course.endpoint.clone(),
        });
        self.send_next(address, course, now);
    }

    /// Which endpoint the client is, what it asks with and the requests that configure it, or why
    /// it gets none. `starts_over` says whether it may be under way already.
    fn configuration(
        &mut self,
        address: &A,
        mut request: BootstrapRequest,
        starts_over: bool,
    ) -> Result<(String, BootstrapRequest, Encoded), StartError> {
        let endpoint = (self.access.endpoint(address, &request)).map_err(StartError::Refused)?;
        let is_new = self.sent(address).is_none() && !self.sessions.contains_key(&endpoint);
        if !is_new && !starts_over {
            return Err(StartError::UnderWay);
        }
        if is_new && self.sessions.len() >= self.config.max_sessions {
            return Err(StartError::TooManySessions);
        }
        request.endpoint = Some(endpoint.clone());
        let configuration = self.provider.configuration(address, &request);
        let configuration = configuration.map_err(StartError::Refused)?;
        let encoded = configuration.encode(request.preferred_format);
        Ok((endpoint, request, encoded))
    }

    fn handle_response(&mut self, address: &A, response: Packet, now: Duration) {
        let max_values = self.config.max_values;
        let peer = self.peers.get_mut(address);
        let Some(session) = peer.and_then(|peer| peer.session.as_mut()) else {
            return;
        };
        if session.sent.token != response.get_token() {
            return;
        }
        let step = session.sent.step;
        let answers = &mut session.course.answers;
        answers.forget(step);
        let options =
            DecodeOptions::default().with_max_values(max_values.saturating_sub(answers.len()));
        match read_answer(step, response, now, options) {
            Ok(content) => answers.add(step, content),
            Err(error) => return self.fail(address, error),
        }
        let Some(Session { mut course, .. }) = self.end(address) else {
            return;
        };
        if step == Step::Finish {
            self.events.push_back(Event::Finished {
                address: address.clone(),
                endpoint: course.endpoint,
            });
            return;
        }
        if course.steps.is_empty() {
            let request = &course.request;
            let configuration = match self.provider.answered(address, request, &course.answers) {
                Ok(configuration) => configuration,
                Err(refusal) => {
                    self.events.push_back(Event::Refused {
                        address: address.clone(),
                        endpoint: course.endpoint,
                        refusal,
                    });
                    return;
                }
            };
            let steps = configuration.encode(request.preferred_format);
            let is_last_round = course.rounds >= self.config.max_rounds;
            let steps = steps.and_then(|steps| match question(&steps) {
                Some(step) if is_last_round => Err((step, RequestError::TooManyRounds)),
                _ => Ok(steps),
            });
            match steps {
                Ok(steps) => course.go_on(steps),
                Err((step, error)) => {
                    self.events.push_back(Event::Failed {
                        address: address.clone(),
                        endpoint: course.endpoint,
                        step,
                        error,
                    });
                    return;
                }
            }
        }
        self.send_next(address, course, now);
    }

    /// Sends the next request of a session, which goes on with it.
    fn send_next(&mut self, address: &A, mut course: Course, now: Duration) {
        let Some((step, mut packet)) = course.steps.pop_front() else {
            return;
        };
        let Some(peer) = self.peers.get_mut(address) else {
            return;
        };
        let mut token = [0; TOKEN_LENGTH];
        self.random.fill(&mut token);
        packet.set_token(token.to_vec());
        self.probed
            .apply(peer.identity.as_ref(), &mut peer.transfers);
        match peer.transfers.send(packet) {
            Ok(message_id) => {
                // It may wait for one of the session before that the client did not acknowledge.
                let sent_at = peer.transfers.room_at(false).map_or(now, |at| at.max(now));
                let expires = sent_at.saturating_add(self.config.request_timeout);
                let sent = Sent {
                    step,
                    message_id,
                    token: token.to_vec(),
                    expires,
                };
                let endpoint = course.endpoint.clone();
                self.sessions.insert(endpoint, address.clone());
                peer.session = Some(Session { course, sent });
            }
            Err(error) => self.events.push_back(Event::Failed {
                address: address.clone(),
                endpoint: course.endpoint,
                step,
                error: RequestError::NotSent(error),
            }),
        }
    }

    fn fail(&mut self, address: &A, error: RequestError) {
        if let Some(session) = self.end(address) {
            self.events.push_back(Event::Failed {
                address: address.clone(),
                endpoint: session.course.endpoint,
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
        self.sessions.remove(&session.course.endpoint);
        Some(session)
    }
}

/// Reads the answer to a step.
fn read_answer(
    step: Step,
    mut response: Packet,
    now: Duration,
    options: DecodeOptions<'_>,
) -> Result<Content, RequestError> {
    let code = StatusCode::from(u8::from(response.header.code));
    let (is_missing, expected) = match step {
        // Every client has something.
        Step::Discover(Path::Root) => (false, Expected::Links),
        Step::Discover(_) => (code == StatusCode::NOT_FOUND, Expected::Links),
        Step::Read(path) => (
            code == StatusCode::NOT_FOUND,
            Expected::Nodes(path, None, None),
        ),
        // Clients answer 4.00 when there is nothing to delete, the only code there is for a
        // failure of it (LwM2M Transport 1.1, table 6.4.2.-1). What it leaves shows at the
        // Bootstrap-Finish.
        Step::Delete(_) => (
            code.counts_as(StatusCode::BAD_REQUEST) || code == StatusCode::NOT_FOUND,
            Expected::Nothing(ResponseType::Deleted),
        ),
        Step::Write(_) | Step::Finish => (false, Expected::Nothing(ResponseType::Changed)),
    };
    if is_missing {
        return Ok(Content::Done);
    }
    // The examples of LwM2M 1.0.2, section 5.2.7.3, have the version with no link, which a server
    // may accept (LwM2M Core 1.1, section 6.1.7.3).
    if matches!(step, Step::Discover(_)) && response.payload.starts_with(b"lwm2m=") {
        response.payload.splice(..0, *b"</>;");
    }
    // The objects that can be read are among these.
    let Answer { content, .. } = expected.read(response, now, options, well_known_type)?;
    Ok(content)
}
