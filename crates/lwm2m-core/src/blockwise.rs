//! Block-wise transfers (RFC 7959): requests and responses with a body too large for one
//! message.
//!
//! [`Transfers`] is used in place of [`Exchanges`], with the same methods. The caller sends
//! and receives whole requests and responses, and never sees a block. What it costs is memory
//! for whole bodies, which [`Params`] limits.
//!
//! A request with a large body goes in several, each with a part of it (Block1). The answer
//! to the last of them is the answer to the request. A large response is fetched with several
//! requests, each answered with a part of it (Block2), and is kept until the peer has it all.
//!
//! A request with [`Action::Register`] observes (RFC 7641). The notifications come after its
//! response, whole and in order: a late one is ignored, and so is the rest of a large one when a
//! newer one comes. The one that is observed sends each with [`Transfers::notify`], which keeps the
//! rest of a large one for the peer to fetch.
//!
//! A peer keeps one large response for each URI (RFC 7959, section 2.4), and the answers to two
//! FETCH requests to one URI are of different things. So there is one such request at a time, and
//! the rest of a large notification of a FETCH is asked for once there is none. But the peer
//! notifies when it wants, and that may take the place of what is being fetched. So while the peer may
//! notify of what a FETCH observes, a large answer to any is only put together from blocks with the
//! same ETag option, and without one it is [`Failure::Untagged`].

#[cfg(feature = "pieces")]
mod pieces;

use alloc::{
    collections::{LinkedList, VecDeque},
    format,
    vec::Vec,
};
use core::time::Duration;

use coap_lite::{
    CoapOption, MessageClass, MessageType, Packet, RequestType, ResponseType,
    option_value::OptionValueU32,
};

use crate::{
    exchange::{self, Exchanges, OpenMessage, Probing, SendError},
    observe::{self, Action, Order},
    options::{self, REQUEST_TAG},
    status::StatusCode,
};

#[doc(hidden)]
pub use crate::options::ECHO;

/// What to do with a request that comes in blocks.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Body {
    /// Put it together, up to this many bytes, and hand it over as an [`Event::Request`].
    Whole(usize),
    /// Hand over each block as an [`Event::Piece`].
    #[cfg(feature = "pieces")]
    Pieces,
}

/// What to do with a request before anything else is done with it.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admission {
    /// Take it.
    Take,
    /// Refuse it with 4.01 and this Echo option, for the peer to send it again with that (RFC 9175,
    /// section 2.3).
    Echo([u8; 8]),
    /// Ignore it, as [`Transfers::ignore`] does.
    Ignore,
}

impl Body {
    /// The most that is put together. One that is whole in its first block is never too large.
    fn limit(self) -> usize {
        match self {
            Self::Whole(limit) => limit,
            #[cfg(feature = "pieces")]
            Self::Pieces => usize::MAX,
        }
    }
}

/// The size of a block (RFC 7959, section 2.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum BlockSize {
    /// 16 bytes.
    B16,
    /// 32 bytes.
    B32,
    /// 64 bytes.
    B64,
    /// 128 bytes.
    B128,
    /// 256 bytes.
    B256,
    /// 512 bytes.
    B512,
    /// 1024 bytes.
    B1024,
}

impl BlockSize {
    const ALL: [Self; 7] = [
        Self::B16,
        Self::B32,
        Self::B64,
        Self::B128,
        Self::B256,
        Self::B512,
        Self::B1024,
    ];

    /// The size in bytes.
    pub fn bytes(self) -> usize {
        16 << self as usize
    }

    /// The next smaller one, if there is one.
    fn smaller(self) -> Option<Self> {
        Self::ALL.into_iter().rfind(|size| *size < self)
    }
}

/// The limits and preferences of block-wise transfers with one peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Params {
    /// Those of the messages that carry the blocks.
    pub exchange: exchange::Params,
    /// The size of the blocks sent and asked for. A body no larger is sent whole. The peer may
    /// make it smaller, and so does a message with long options, which has to stay within
    /// [`max_message`](exchange::Params::max_message).
    pub block_size: BlockSize,
    /// Whether a request says that `block_size` is wanted before the response shows that it
    /// is large: a GET, a FETCH, and any request that is itself sent in blocks. Without it the
    /// first block of a response may be larger than `block_size`. With it a peer that has no
    /// block-wise transfers refuses the request, with 4.02 (Bad Option).
    pub negotiate_early: bool,
    /// The largest response that is received in blocks, in bytes. A larger one is
    /// [`Failure::TooLarge`].
    pub max_response_body: usize,
    /// The largest body of a request that is received in blocks, in bytes. A larger one is
    /// refused with 4.13 (Request Entity Too Large), which says this size. The peer can make this
    /// side hold [`max_transfers`](Self::max_transfers) of them.
    pub max_request_body: usize,
    /// How many requests the peer may be sending in blocks at a time, and separately how many
    /// responses are kept for it to fetch. One request more is refused with 4.13. One response
    /// more ends the one kept longest without use.
    ///
    /// A response being received is not counted: there is at most one for each request sent, and
    /// for each observation.
    pub max_transfers: usize,
    /// How long a transfer may wait for the peer to go on with it.
    pub idle_timeout: Duration,
}

impl Default for Params {
    /// Blocks of 1024 bytes, not negotiated early, bodies of up to 64 KiB both ways, 4
    /// transfers, and an idle timeout of 247 seconds, the RFC's EXCHANGE_LIFETIME.
    fn default() -> Self {
        Self {
            exchange: exchange::Params::default(),
            block_size: BlockSize::B1024,
            negotiate_early: false,
            max_response_body: 64 * 1024,
            max_request_body: 64 * 1024,
            max_transfers: 4,
            idle_timeout: Duration::from_secs(247),
        }
    }
}

impl Params {
    /// Has no message that is sent be longer than this, such as where a DTLS session has small records:
    /// a message is in one record, and is not split over several (RFC 7252, section 9.1). Use
    /// [`MaxFragmentLength::bytes`](crate::dtls::MaxFragmentLength::bytes) then, on both ends.
    ///
    /// Larger blocks than leave the usual room for the options are not asked for any more either. Those
    /// that are sent are smaller still where the options are long.
    pub fn limit_messages(&mut self, bytes: usize) {
        self.exchange.max_message = self.exchange.max_message.min(bytes);
        // As much room beside a block as there is beside the largest.
        let has_room = |size: &BlockSize| {
            size.bytes() * exchange::MAX_MESSAGE / BlockSize::B1024.bytes() <= bytes
        };
        let largest = BlockSize::ALL.into_iter().rfind(has_room);
        self.block_size = self.block_size.min(largest.unwrap_or(BlockSize::B16));
    }

    /// Whether a request can be sent, in blocks as small as it takes.
    #[doc(hidden)]
    pub fn check(&self, request: Packet) -> Result<(), SendError> {
        Transfers::new(*self, 0).send(request).map(|_| ())
    }

    fn fits(&self, message: &Packet) -> bool {
        fits(message, self.exchange.message_limit())
    }
}

/// What happened. A message ID is the one [`Transfers::send`] or [`Transfers::respond`]
/// returned, whichever block it is about.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub enum Event {
    /// The peer asks for something. Answer with [`Transfers::respond`].
    Request(Packet),
    /// The answer to a request that was sent, which has the same token.
    Response(Packet),
    /// The peer has the whole message with this ID. The answer to a request is still to come.
    Acknowledged(u16),
    /// The peer has no use for the message with this ID. A request gets no answer.
    Rejected(u16),
    /// The peer acknowledged no transmission of the message with this ID, or did not go on
    /// with its transfer. A request gets no answer.
    TimedOut(u16),
    /// The transfer of the request with this ID, or of its response, cannot go on. The request
    /// gets no answer, and the peer may have acted on it.
    Failed(u16, Failure),
    /// One more response to a request that observes, with its token. When it is an error or has no
    /// [`sequence`](observe::sequence) number, it is the last and the observation has ended.
    Notification(Packet),
    /// A large notification of the observation with this token could not be had whole.
    #[non_exhaustive]
    NotificationLost {
        /// The token of the request that observes.
        token: Vec<u8>,
        /// Why the transfer cannot go on. `None` when the peer did not go on with it.
        failure: Option<Failure>,
        /// Whether it was the last, so that the observation has ended. If not, it goes on.
        last: bool,
    },
    /// The peer has asked for the last block of a large response or notification, with this token,
    /// and is sent it. Nothing tells whether that block arrives: a peer that misses it asks again.
    Fetched(Vec<u8>),
    /// The peer has repeated a request that began an observation, after a newer message went out with
    /// its token: see [`exchange::Event::Repeated`].
    Repeated(Vec<u8>),
    /// A request to observe with this token was answered with an error here, and is not told of
    /// otherwise. The peer takes an observation that had the token for over (RFC 7641, section 4.1).
    Refused(Vec<u8>),
    /// A block of a request that is not put together. Answer it with [`Transfers::respond`], with
    /// 2.31 (Continue) if there are more, as the peer sends the next one only then. An error ends
    /// the request.
    #[cfg(feature = "pieces")]
    #[doc(hidden)]
    Piece {
        /// Which request it is of. The first block has a new one.
        transfer: u32,
        /// Where the block starts.
        offset: usize,
        /// Whether it is not the last.
        more: bool,
        /// How large the whole is, if the peer says so.
        size: Option<usize>,
        /// The request, with the block as its payload.
        request: Packet,
    },
    /// No more comes of a request in pieces, and its last block was not answered with success: the
    /// peer began again, or did not go on, or a piece was answered with an error.
    #[cfg(feature = "pieces")]
    #[doc(hidden)]
    PiecesEnded(u32),
}

/// Why a transfer cannot go on.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Failure {
    /// The response is larger than [`Params::max_response_body`], or the body has more blocks
    /// than can be numbered.
    TooLarge,
    /// The response changed between two blocks, or the peer no longer has the rest of it. Asking
    /// again may work.
    Changed,
    /// The answer does not fit the block it is for. The peer broke the protocol, or the network
    /// repeated an old message so late that it is no longer remembered.
    Invalid,
    /// The response to a FETCH comes in blocks with no ETag option, and the peer observes with a
    /// FETCH, or has not confirmed that it does not any more. It may have put a notification in the
    /// place of the response, or the other way round, and nothing would tell. So the rest was not
    /// asked for.
    Untagged,
    /// A response has the option with this number, which is critical and not understood, so it was
    /// rejected (RFC 7252, section 5.4.1).
    Option(u16),
}

/// The value of a Block1 or Block2 option (RFC 7959, section 2.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Block {
    num: u32,
    more: bool,
    size: BlockSize,
}

/// A block option has the reserved size.
#[derive(Debug, PartialEq, Eq)]
struct ReservedSize;

impl Block {
    /// The block of `size` at `offset`, a multiple of it. `None` if its number is too large.
    fn at(offset: usize, more: bool, size: BlockSize) -> Option<Self> {
        let num = u32::try_from(offset / size.bytes()).ok()?;
        (num < 1 << 20).then_some(Self { num, more, size })
    }

    fn read(packet: &Packet, option: CoapOption) -> Result<Option<Self>, ReservedSize> {
        let Some(value) = options::first(packet, option) else {
            return Ok(None);
        };
        let value = value
            .iter()
            .fold(0, |value, byte| value << 8 | u32::from(*byte));
        let size = BlockSize::ALL.get((value & 7) as usize);
        Ok(Some(Self {
            num: value >> 4,
            more: value & 8 != 0,
            size: *size.ok_or(ReservedSize)?,
        }))
    }

    fn write(self, packet: &mut Packet, option: CoapOption) {
        let value = self.num << 4 | u32::from(self.more) << 3 | self.size as u32;
        packet.add_option_as(option, OptionValueU32(value));
    }

    fn offset(self) -> usize {
        // At most 2^20 blocks of 2^10 bytes.
        self.num as usize * self.size.bytes()
    }
}

type Options = Vec<(u16, LinkedList<Vec<u8>>)>;

fn pick(packet: &Packet, wanted: impl Fn(CoapOption) -> bool) -> Options {
    packet
        .options()
        .filter(|(number, values)| wanted(CoapOption::from(**number)) && !values.is_empty())
        .map(|(number, values)| (*number, values.clone()))
        .collect()
}

/// What tells one transfer with a peer from another (RFC 7959, sections 2.4 and 2.5, and RFC
/// 9175, section 3.3): what every request of it has the same.
#[derive(Clone, PartialEq)]
struct Key {
    code: u8,
    /// The URI, options such as Accept, and any this does not know.
    options: Options,
    tag: Options,
}

impl Key {
    fn of(request: &Packet) -> Self {
        let same = |option| {
            !matches!(
                option,
                // These may be left out of the requests after the first.
                CoapOption::Block1
                    | CoapOption::Block2
                    | CoapOption::Observe
                    | CoapOption::ContentFormat
                    | CoapOption::IfMatch
                    | CoapOption::IfNoneMatch
                    | CoapOption::ETag
            )
            // Not those marked NoCacheKey, such as Size1 (RFC 7252, section 5.4.6).
            && u16::from(option) & 0x1e != 0x1c
        };
        Self {
            code: request.header.code.into(),
            options: pick(request, |option| same(option) && option != REQUEST_TAG),
            tag: pick(request, |option| option == REQUEST_TAG),
        }
    }

    fn differs_only_in_tag(&self, other: &Self) -> bool {
        self.code == other.code && self.options == other.options
    }
}

/// The one of these Block2 options with the smaller size. Each block of a request may have one, and
/// the response has to do for all (RFC 7959, section 2.4).
fn smaller(one: Option<Block>, other: Option<Block>) -> Option<Block> {
    one.into_iter().chain(other).min_by_key(|block| block.size)
}

/// The options of the URI.
fn resource(request: &Packet) -> Options {
    pick(request, |option| {
        matches!(
            option,
            CoapOption::UriHost | CoapOption::UriPort | CoapOption::UriPath | CoapOption::UriQuery
        )
    })
}

/// The message with no payload and without some options.
fn without(packet: &Packet, dropped: &[CoapOption]) -> Packet {
    let mut copy = Packet::new();
    copy.header = packet.header.clone();
    copy.set_token(packet.get_token().to_vec());
    for (number, values) in packet.options() {
        let option = CoapOption::from(*number);
        if !dropped.contains(&option) {
            copy.set_option(option, values.clone());
        }
    }
    copy
}

/// The options of a request that tell of its blocks.
const OF_REQUEST_BLOCKS: [CoapOption; 4] = [
    CoapOption::Block1,
    CoapOption::Block2,
    CoapOption::Size1,
    REQUEST_TAG,
];

/// The block of `size` at `offset`, and whether more follow.
fn cut(body: &[u8], offset: usize, size: BlockSize) -> (Vec<u8>, bool) {
    let rest = body.get(offset..).unwrap_or_default();
    match rest.get(..size.bytes()) {
        Some(block) => (block.to_vec(), rest.len() > block.len()),
        None => (rest.to_vec(), false),
    }
}

fn size_option(packet: &Packet, option: CoapOption) -> Option<usize> {
    let size = packet.get_first_option_as::<OptionValueU32>(option)?.ok()?;
    usize::try_from(size.0).ok()
}

fn set_size_option(packet: &mut Packet, option: CoapOption, size: usize) {
    if let Ok(size) = u32::try_from(size) {
        packet.add_option_as(option, OptionValueU32(size));
    }
}

/// Whether both have the option and it is not the same.
fn differs(one: &Packet, other: &Packet, option: CoapOption) -> bool {
    match (one.get_first_option(option), other.get_first_option(option)) {
        (Some(one), Some(other)) => one != other,
        _ => false,
    }
}

fn is_fetch(request: &Packet) -> bool {
    request.header.code == MessageClass::Request(RequestType::Fetch)
}

/// Whether it is a request to observe. One for a later block is not (RFC 7959, section 2.6).
fn registers(request: &Packet) -> bool {
    let reads = [RequestType::Get, RequestType::Fetch].map(MessageClass::Request);
    // The size may be the reserved one.
    let block = options::first(request, CoapOption::Block2);
    let is_later = block.is_some_and(|value| match value.split_last() {
        Some((last, higher)) => last >> 4 > 0 || higher.iter().any(|byte| *byte > 0),
        None => false,
    });
    observe::action(request) == Some(Action::Register)
        && reads.contains(&request.header.code)
        && !is_later
}

/// Whether the request takes the place of a body that is still being sent to the same resource, also
/// without a Block1 option (RFC 7959, sections 2.2 and 2.5). A GET has no body, and changes nothing.
fn has_body(request: &Packet) -> bool {
    request.header.code != MessageClass::Request(RequestType::Get)
}

/// Whether the code is 2.xx.
fn succeeded(response: &Packet) -> bool {
    u8::from(response.header.code) >> 5 == 2
}

/// Puts the Echo option of a response in the request it is to, which is to be sent again if this
/// returns `true` (RFC 9175, section 2.3). A request that has one already is not, so that a peer
/// that is never content gets each only twice.
fn take_echo(request: &mut Packet, response: &Packet) -> bool {
    if response.header.code != MessageClass::Response(ResponseType::Unauthorized)
        || request.get_option(ECHO).is_some()
    {
        return false;
    }
    replace_echo(request, response)
}

/// Puts the Echo option of a response in a request, in place of any it has. Returns whether there
/// is one.
fn replace_echo(request: &mut Packet, response: &Packet) -> bool {
    match response.get_first_option(ECHO) {
        Some(value) => {
            request.clear_option(ECHO);
            request.add_option(ECHO, value.clone());
            true
        }
        None => false,
    }
}

/// A request sent, until its whole response is here.
struct Outgoing {
    /// The ID of its first message, which the caller knows it by.
    id: u16,
    /// The ID of its last message.
    message_id: u16,
    resource: Options,
    /// With the whole body, until the response comes in blocks.
    request: Packet,
    /// Where the block of the request sent last starts.
    offset: usize,
    size: BlockSize,
    /// The first block of the response, with all the blocks so far as its payload.
    response: Option<Packet>,
    /// The next block is still to be sent.
    due: bool,
    /// When to give up, while the peer owes an answer that only this layer waits for.
    expires: Option<Duration>,
    /// Of a request that observes, or a notification, once its response comes in blocks: the
    /// token of the observation, which may not be used to ask for them (RFC 7959, section 3.4).
    observation: Option<Vec<u8>>,
    /// Whether it is a notification that is fetched, and not a request of the caller.
    notification: bool,
    /// Whether its last block was sent again with a newer Echo option.
    renewed: bool,
}

/// A request that observes, while notifications of it may come.
///
/// It can go from one [`Transfers`] to another with [`Transfers::take_observation`].
pub struct Observation {
    request: Packet,
    order: Order,
    /// Its last notification has begun, and the rest is fetched.
    ending: bool,
    interrupted: bool,
}

impl Observation {
    /// Whether a part of a large notification had arrived when it was taken, which is lost. Also
    /// when the request that observes had no whole response yet.
    pub fn was_interrupted(&self) -> bool {
        self.interrupted
    }

    /// Whether that was the last notification. Nothing more follows, and
    /// [`Transfers::resume`] does nothing.
    pub fn has_ended(&self) -> bool {
        self.ending
    }

    fn token(&self) -> &[u8] {
        self.request.get_token()
    }
}

/// A request that ends an observation.
struct Cancel {
    message_id: u16,
    request: Packet,
    /// Whether the peer is known to have had the request that observes. Otherwise that may still
    /// arrive after this one.
    begun: bool,
}

/// What to do after a response.
enum Next {
    /// Send the next block, or ask for it.
    Block,
    Response(Packet),
    Fail(Failure),
}

impl Outgoing {
    fn new(request: Packet, size: BlockSize) -> Self {
        Self {
            id: 0,
            message_id: 0,
            resource: resource(&request),
            request,
            offset: 0,
            size,
            response: None,
            due: false,
            expires: None,
            observation: None,
            notification: false,
            renewed: false,
        }
    }

    /// Whether to send the last block of the request again, with the newer Echo option of this
    /// response: the value that all blocks had was good for the first, and got too old on the way.
    /// That is done once, so that it ends.
    fn renew_echo(&mut self, response: &Packet) -> bool {
        let is_last = self.uploads() && self.offset > 0 && !self.midway();
        let renews = !self.renewed
            && is_last
            && response.header.code == MessageClass::Response(ResponseType::Unauthorized)
            && replace_echo(&mut self.request, response);
        self.renewed |= renews;
        renews
    }

    /// The token the caller knows it by.
    fn token(&self) -> &[u8] {
        match &self.observation {
            Some(token) => token,
            None => self.request.get_token(),
        }
    }

    /// Whether the body of the request is sent in blocks and has not been sent whole.
    fn uploads(&self) -> bool {
        self.response.is_none() && self.request.payload.len() > self.size.bytes()
    }

    /// Whether the peer owes only the next step of the transfer, not the response.
    fn midway(&self) -> bool {
        let sent = self.offset.saturating_add(self.size.bytes());
        self.response.is_some() || sent < self.request.payload.len()
    }

    /// Makes the blocks as small as they have to be for the next message.
    fn fit(&mut self, params: &Params) {
        while let Some(message) = self.message(params.negotiate_early)
            && !message.payload.is_empty()
            && !params.fits(&message)
            && let Some(smaller) = self.size.smaller()
        {
            self.size = smaller;
        }
    }

    /// The next message. `None` if the block has a number that is too large.
    fn message(&self, early: bool) -> Option<Packet> {
        if let Some(response) = &self.response {
            // No payload (RFC 7959, section 3.3), and nothing the first message settled.
            let mut message = without(
                &self.request,
                &[
                    CoapOption::Observe,
                    CoapOption::IfMatch,
                    CoapOption::IfNoneMatch,
                    CoapOption::ETag,
                ],
            );
            let block = Block::at(response.payload.len(), false, self.size)?;
            block.write(&mut message, CoapOption::Block2);
            return Some(message);
        }
        let body = &self.request.payload;
        let (payload, more) = cut(body, self.offset, self.size);
        let mut message = if self.offset == 0 {
            without(&self.request, &[])
        } else {
            // Not to be used after the first block (RFC 7959, section 2.10).
            without(&self.request, &[CoapOption::IfNoneMatch])
        };
        if self.uploads() {
            Block::at(self.offset, more, self.size)?.write(&mut message, CoapOption::Block1);
            if self.offset == 0 {
                // Some peers need it to take more than the first block.
                set_size_option(&mut message, CoapOption::Size1, body.len());
            }
        }
        let large_response = matches!(
            self.request.header.code,
            MessageClass::Request(RequestType::Get | RequestType::Fetch)
        );
        if early && !more && (large_response || self.uploads()) {
            let block = Block::at(0, false, self.size)?;
            block.write(&mut message, CoapOption::Block2);
        }
        message.payload = payload;
        Some(message)
    }

    /// `tagged` is whether blocks count only with an ETag option.
    fn receive(&mut self, response: Packet, params: &Params, tagged: bool) -> Next {
        let Ok(block1) = Block::read(&response, CoapOption::Block1) else {
            return Next::Fail(Failure::Invalid);
        };
        if self.response.is_some() {
            return self.receive_block(response, params, tagged);
        }
        // Another block than the last that was sent has not been answered here.
        let sent = self.offset / self.size.bytes();
        if block1.is_some_and(|block| !self.notification && block.num as usize != sent) {
            return Next::Fail(Failure::Invalid);
        }
        let smaller = block1.map(|block| block.size);
        if self.midway() && succeeded(&response) {
            self.offset += self.size.bytes();
            self.size = self.size.min(smaller.unwrap_or(self.size));
            return Next::Block;
        }
        let too_large = MessageClass::Response(ResponseType::RequestEntityTooLarge);
        if response.header.code == too_large
            && let Some(smaller) = smaller
        {
            // A hint to try that size (RFC 7959, section 2.9.3), unless the body is too large
            // in any size.
            let body = self.request.payload.len();
            let max = size_option(&response, CoapOption::Size1).unwrap_or(body);
            if smaller.bytes() < body.min(self.size.bytes()) && body <= max {
                self.offset = 0;
                self.size = smaller;
                return Next::Block;
            }
        }
        self.receive_block(response, params, tagged)
    }

    /// Takes the response, or a block of it.
    fn receive_block(&mut self, mut response: Packet, params: &Params, tagged: bool) -> Next {
        let block = match Block::read(&response, CoapOption::Block2) {
            Ok(block) => block,
            Err(_) => return Next::Fail(Failure::Invalid),
        };
        let code = response.header.code;
        if code == MessageClass::Response(ResponseType::Continue) {
            // Nothing is left to send, so it answers an earlier block or makes no sense.
            return Next::Fail(Failure::Invalid);
        }
        if let Some(first) = &self.response {
            let first_block = block.is_none_or(|block| block.num == 0);
            let only_block = first_block && block.is_none_or(|block| !block.more);
            let tag = first.get_first_option(CoapOption::ETag);
            // One block with a tag and one without are of two versions too (RFC 7959, section 2.4).
            let other_tag = tag != response.get_first_option(CoapOption::ETag);
            let same_tag = tag.is_some() && !other_tag;
            let says = StatusCode::from(u8::from(code));
            let is_gone = says.counts_as(StatusCode::BAD_REQUEST)
                || says == StatusCode::REQUEST_ENTITY_INCOMPLETE;
            if !succeeded(&response) && (code != first.header.code || block.is_none()) {
                // The request was good before, so with these it is the block that cannot be had.
                // A later block is of a response that took the place of the first.
                if is_gone || !first_block {
                    return Next::Fail(Failure::Changed);
                }
                // An answer of its own, not a part of the first.
                self.response = None;
            } else if code != first.header.code
                || other_tag
                || differs(first, &response, CoapOption::ContentFormat)
                || tagged && !same_tag
                // What had more blocks is now one.
                || only_block && !same_tag
                // The same error again, from its start: an answer to the request for a later block.
                || first_block && !succeeded(&response)
            {
                return Next::Fail(Failure::Changed);
            }
        }
        let received = self
            .response
            .as_ref()
            .map_or(0, |first| first.payload.len());
        let Some(block) = block else {
            // Without the option it is the only block.
            return if received == 0 {
                Next::Response(whole(response))
            } else {
                Next::Fail(Failure::Invalid)
            };
        };
        if block.offset() != received || block.more && response.payload.len() != block.size.bytes()
        {
            return Next::Fail(Failure::Invalid);
        }
        let size = received.saturating_add(response.payload.len());
        // Not the size that it says, which changes nothing (RFC 7959, section 4).
        if (block.more || received > 0) && size > params.max_response_body {
            return Next::Fail(Failure::TooLarge);
        }
        let tag = response.get_first_option(CoapOption::ETag);
        if tagged && block.more && tag.is_none() {
            return Next::Fail(Failure::Untagged);
        }
        let whole_response = match self.response.take() {
            Some(mut first) => {
                first.payload.append(&mut response.payload);
                // Each block says anew how long the whole is fresh (RFC 7959, section 2.10).
                first.clear_option(CoapOption::MaxAge);
                if let Some(max_age) = response.get_option(CoapOption::MaxAge) {
                    first.set_option(CoapOption::MaxAge, max_age.clone());
                }
                first
            }
            None => response,
        };
        if !block.more {
            return Next::Response(whole(whole_response));
        }
        if received == 0 {
            self.size = params.block_size;
            self.request.payload = Vec::new();
        }
        self.size = self.size.min(block.size);
        self.response = Some(whole_response);
        Next::Block
    }
}

/// The message without what tells of blocks.
fn whole(mut packet: Packet) -> Packet {
    let payload = core::mem::take(&mut packet.payload);
    let mut packet = without(
        &packet,
        &[CoapOption::Block1, CoapOption::Block2, CoapOption::Size2],
    );
    packet.payload = payload;
    packet
}

/// A request the peer sends in blocks.
struct Upload {
    key: Key,
    /// The first block, with all the blocks so far as its payload.
    request: Packet,
    /// What it says of the blocks of the response.
    block2: Option<Block>,
    /// `None` until the time is known.
    expires: Option<Duration>,
}

/// A response the peer fetches in blocks.
struct Kept {
    key: Key,
    /// Of the request that it answers.
    token: Vec<u8>,
    response: Packet,
    /// When the peer last asked for a block of it, or was sent the first.
    asked_at: Option<Duration>,
    /// `None` until the time is known.
    expires: Option<Duration>,
}

/// What was taken from a request given to the caller, which its response depends on.
struct Asked {
    id: u16,
    token: Vec<u8>,
    key: Key,
    /// Where the last block of the request starts.
    offset: usize,
    block1: Option<Block>,
    block2: Option<Block>,
}

/// Who gets the notifications of an observation: the peer, with the token of the request that it
/// observes with, in blocks no larger than it asked for (RFC 7959, section 2.6).
#[derive(Clone)]
pub struct Observer {
    token: Vec<u8>,
    key: Key,
    size: BlockSize,
}

impl Observer {
    /// The token of the request.
    pub fn token(&self) -> &[u8] {
        &self.token
    }

    /// Whether the requests are the same but for their tokens, so that only one large response is
    /// kept for both.
    #[doc(hidden)]
    pub fn is_same(&self, other: &Self) -> bool {
        self.key == other.key
    }
}

/// The requests and responses exchanged with one peer, of any size. See
/// [`exchange`] for how to drive it.
pub struct Transfers {
    params: Params,
    exchanges: Exchanges,
    requests: Vec<Outgoing>,
    observations: Vec<Observation>,
    /// The requests that end an observation, with their message IDs, until the peer has them.
    cancels: Vec<Cancel>,
    uploads: Vec<Upload>,
    /// The requests that are handed over in pieces.
    #[cfg(feature = "pieces")]
    streams: Vec<pieces::Stream>,
    #[cfg(feature = "pieces")]
    next_stream: u32,
    /// The one longest without use first.
    kept: VecDeque<Kept>,
    /// The oldest first.
    asked: VecDeque<Asked>,
    /// The IDs of messages the caller does not know of. An event about one that is not of a request
    /// under way is not for the caller. There may be `max_remembered`, and more only while an event
    /// can still come for each.
    hidden: VecDeque<u16>,
    /// The Request-Tag of the next request sent in blocks.
    next_tag: u32,
    /// Tells the token of the next notification fetched in blocks from that of the observation.
    next_fetch: u32,
    /// How many FETCH requests may have the peer notify. Each counts from when it is sent until the
    /// peer says that it does not observe, or not any more: its answer has no sequence number, or
    /// the one to the cancellation, or it ends the observation with a notification. When that is
    /// lost, or such a notification comes while another FETCH is under way, it counts for good.
    fetch_observes: usize,
    events: VecDeque<Event>,
    /// What there is to note when a request is answered with an error.
    watch: Option<fn(&Packet) -> u8>,
    refused: u8,
    /// The request that was last refused with an Echo option, and what `watch` says of it. That is
    /// no error once the request is taken, and is one if it never is.
    challenged: Option<(Key, u8)>,
}

impl Transfers {
    /// With no message sent or received. For `seed` see [`Exchanges::new`]. The Request-Tag
    /// options are counted from it too, so that they are not the same after each restart.
    pub fn new(params: Params, seed: u32) -> Self {
        Self {
            params,
            exchanges: Exchanges::new(params.exchange, seed),
            requests: Vec::new(),
            observations: Vec::new(),
            cancels: Vec::new(),
            uploads: Vec::new(),
            #[cfg(feature = "pieces")]
            streams: Vec::new(),
            #[cfg(feature = "pieces")]
            next_stream: 0,
            kept: VecDeque::new(),
            asked: VecDeque::new(),
            hidden: VecDeque::new(),
            next_tag: seed,
            next_fetch: 0,
            fetch_observes: 0,
            events: VecDeque::new(),
            watch: None,
            refused: 0,
            challenged: None,
        }
    }

    /// What is left when nothing new is to be sent or taken any more, but the peer has not
    /// acknowledged a request. That is sent again until it does.
    #[doc(hidden)]
    pub fn into_unheard(self) -> Self {
        Self {
            exchanges: self.exchanges.into_unheard(),
            ..Self::new(self.params, 0)
        }
    }

    /// See [`Exchanges::give_up_requests`].
    #[doc(hidden)]
    pub fn give_up_requests(&mut self, is_it: impl Fn(&Packet) -> bool) {
        self.exchanges.give_up_requests(is_it);
    }

    /// Sends a request, or a response with no request to answer, which is not split: see
    /// [`notify`](Self::notify). Returns the message ID it was given, which the events about it
    /// carry.
    ///
    /// Its Block1, Block2, Size1 and Request-Tag options are replaced.
    ///
    /// When the peer answers it with 4.01 and an Echo option, it is sent once more, from its first
    /// block, with that option (RFC 9175, section 2.3). Only the answer to that is an event. An Echo
    /// option in any other response is not used.
    ///
    /// A transfer that stops halfway ends with [`Event::TimedOut`]. A request the peer has whole
    /// may still never be answered: [`Event::Acknowledged`] says so of a confirmable one. Give up
    /// on it with [`forget`](Self::forget).
    ///
    /// One with [`Action::Register`] observes, unless its response is an error or has no
    /// [`sequence`](observe::sequence) number, or never comes. The [`Event::Notification`]s follow
    /// the response until [`cancel`](Self::cancel) or [`forget`](Self::forget). For each
    /// observation up to [`Params::max_response_body`] is held while a large notification is
    /// received, so limit how many there are. The blocks are asked for with tokens made from that
    /// of the request, which are as hard to guess.
    pub fn send(&mut self, mut packet: Packet) -> Result<u16, SendError> {
        self.skip_ids();
        if !matches!(u8::from(packet.header.code), 1..=31) {
            let id = self.exchanges.send(packet)?;
            self.hidden.retain(|hidden| *hidden != id);
            return Ok(id);
        }
        let token = packet.get_token();
        if self.is_used(token) || self.observation(token).is_some() {
            return Err(SendError::TokenInUse);
        }
        if self.requests.len() >= self.params.exchange.max_outstanding {
            return Err(SendError::Full);
        }
        let body = core::mem::take(&mut packet.payload);
        let mut request = without(&packet, &OF_REQUEST_BLOCKS);
        request.payload = body;
        let mut outgoing = Outgoing::new(request, self.params.block_size);
        let early = self.params.negotiate_early;
        outgoing.fit(&self.params);
        if outgoing.uploads() {
            let last = outgoing.request.payload.len() - 1;
            if Block::at(last, false, outgoing.size).is_none() {
                return Err(SendError::TooLarge);
            }
        }
        if has_body(&outgoing.request) && self.is_uploading(&outgoing.resource) {
            return Err(SendError::InProgress);
        }
        if outgoing.uploads() {
            self.tag(&mut outgoing.request);
            outgoing.fit(&self.params);
        }
        if is_fetch(&outgoing.request) && self.is_fetching(&outgoing.resource) {
            return Err(SendError::InProgress);
        }
        let message = outgoing.message(early).ok_or(SendError::TooLarge)?;
        let id = self.exchanges.send(message)?;
        self.hidden.retain(|hidden| *hidden != id);
        outgoing.id = id;
        outgoing.message_id = id;
        if observe::action(&outgoing.request) == Some(Action::Register) {
            if is_fetch(&outgoing.request) {
                self.fetch_observes = self.fetch_observes.saturating_add(1);
            }
            self.observe(Observation {
                request: outgoing.request.clone(),
                order: Order::default(),
                ending: false,
                interrupted: false,
            });
        }
        self.requests.push(outgoing);
        Ok(id)
    }

    /// From now on notes what `watch` says, as bits, of each request that is answered with an error,
    /// by the caller or here: one in blocks may never get to the caller. Also of one that would be,
    /// and is ignored as it is not confirmable.
    #[doc(hidden)]
    pub fn watch_refused(&mut self, watch: fn(&Packet) -> u8) {
        self.watch = Some(watch);
    }

    /// All that was noted since it was taken last.
    #[doc(hidden)]
    pub fn refused(&self) -> u8 {
        self.refused | self.challenged.as_ref().map_or(0, |(_, seen)| *seen)
    }

    /// The same, and forgets it.
    #[doc(hidden)]
    pub fn take_refused(&mut self) -> u8 {
        let refused = self.refused();
        self.refused = 0;
        self.challenged = None;
        refused
    }

    /// Notes a request that is refused with an Echo option.
    fn note_challenged(&mut self, request: &Packet) {
        let Some(watch) = self.watch else {
            return;
        };
        let key = Key::of(request);
        let other = self.challenged.take();
        // Another that was not sent again until now counts as refused.
        let other = other.filter(|(other, _)| !other.differs_only_in_tag(&key));
        self.refused |= other.map_or(0, |(_, seen)| seen);
        self.challenged = Some((key, watch(request)));
    }

    /// Every answer to a request passes here, also one that then cannot be sent.
    fn note_refused(&mut self, request: &Packet, response: &Packet) {
        if let Some(watch) = self.watch
            && u8::from(response.header.code) >> 5 >= 4
        {
            self.refused |= watch(request);
        }
    }

    /// Answers a request, with its token. Returns the message ID when the response goes in a
    /// message of its own, whose events carry it, and `None` when it goes in the request's
    /// acknowledgement, which has none.
    ///
    /// The ID is that of the first block of a large response. The rest is kept for the peer to
    /// ask for, and [`Event::Fetched`] tells when it has asked for the last of it.
    ///
    /// A large response with no ETag option is given one, made from its body, so that the peer
    /// does not join blocks of two responses.
    pub fn respond(
        &mut self,
        request: &Packet,
        response: Packet,
    ) -> Result<Option<u16>, SendError> {
        self.note_refused(request, &response);
        #[cfg(feature = "pieces")]
        self.answer_piece(request, succeeded(&response));
        let asked = self.asked(request);
        let (key, block1, block2) = match asked.and_then(|index| self.asked.get(index)) {
            Some(asked) => (asked.key.clone(), asked.block1, asked.block2),
            None => (Key::of(request), None, None),
        };
        let size = self.answer_size(block2);
        let offset = match block2 {
            Some(block) if succeeded(&response) => block.offset(),
            _ => 0,
        };
        let (response, mut message, more) = split(response, offset, size, self.room())?;
        if let Some(mut block) = block1 {
            // With the bit, the response is not the final one (RFC 7959, section 2.3).
            block.more &= message.header.code == MessageClass::Response(ResponseType::Continue);
            block.write(&mut message, CoapOption::Block1);
        }
        self.skip_ids();
        let id = self.exchanges.respond(request, message)?;
        self.hidden.retain(|hidden| Some(*hidden) != id);

        if let Some(index) = asked {
            self.asked.remove(index);
        }
        self.keep(key, request.get_token(), more.then_some(response));
        Ok(id)
    }

    /// Who observes with this request. Take it before the request is
    /// [answered](Self::respond).
    pub fn observer(&self, request: &Packet) -> Observer {
        let asked = self.asked(request).and_then(|index| self.asked.get(index));
        Observer {
            token: request.get_token().to_vec(),
            key: asked.map_or_else(|| Key::of(request), |asked| asked.key.clone()),
            size: self.answer_size(asked.and_then(|asked| asked.block2)),
        }
    }

    /// Sends a notification: one more response, with a
    /// [`sequence`](crate::observe::set_sequence) number unless it is the last, in a message of
    /// the type it has. Returns the message ID it was given, which the events about it carry.
    ///
    /// Of a large one that is the first block, as in [`respond`](Self::respond). The rest is kept
    /// for the peer to ask for, in place of what is left of any response to the same request.
    pub fn notify(&mut self, observer: &Observer, response: Packet) -> Result<u16, SendError> {
        let kind = response.header.get_type();
        let (response, mut message, more) = split(response, 0, observer.size, self.room())?;
        message.header.set_type(kind);
        message.set_token(observer.token.clone());
        self.skip_ids();
        let id = self.exchanges.send(message)?;
        self.hidden.retain(|hidden| *hidden != id);
        self.keep(
            observer.key.clone(),
            &observer.token,
            more.then_some(response),
        );
        Ok(id)
    }

    /// Whether the rest of a large notification, or of the first response, is kept for this
    /// observer. The next notification takes its place, so one that comes before the peer has
    /// fetched it all has the peer start again.
    #[doc(hidden)]
    pub fn is_kept(&self, observer: &Observer) -> bool {
        self.kept.iter().any(|kept| kept.key == observer.key)
    }

    /// When the peer last asked for a block of what [is kept](Self::is_kept) for this observer, or
    /// was sent the first.
    #[doc(hidden)]
    pub fn fetched_at(&self, observer: &Observer) -> Option<Duration> {
        let kept = self.kept.iter().find(|kept| kept.key == observer.key)?;
        kept.asked_at
    }

    /// Where the record of a request is that depends on how it came.
    fn asked(&self, request: &Packet) -> Option<usize> {
        self.asked.iter().position(|asked| {
            asked.id == request.header.message_id && asked.token == request.get_token()
        })
    }

    /// The most bytes of a response before it gets its token and a Block1 option.
    fn room(&self) -> usize {
        let limit = self.params.exchange.message_limit();
        limit.saturating_sub(OF_ANSWER)
    }

    /// The size of the blocks that answer a request with this Block2 option.
    fn answer_size(&self, block2: Option<Block>) -> BlockSize {
        let wanted = block2.map_or(self.params.block_size, |block| block.size);
        wanted.min(self.params.block_size)
    }

    /// Keeps the response that the peer is to fetch the rest of, in place of any for the same
    /// request.
    fn keep(&mut self, key: Key, token: &[u8], response: Option<Packet>) {
        self.kept.retain(|kept| kept.key != key);
        if let Some(response) = response
            && self.params.max_transfers > 0
        {
            if self.kept.len() >= self.params.max_transfers {
                self.kept.pop_front();
            }
            self.kept.push_back(Kept {
                key,
                token: token.to_vec(),
                response,
                asked_at: None,
                expires: None,
            });
        }
    }

    /// Tells the peer its request arrived, when the response will take a while, so that it
    /// does not send the request again.
    pub fn acknowledge(&mut self, request: &Packet) {
        self.exchanges.acknowledge(request);
    }

    /// Forgets that a request arrived, for one that is not answered now but may be when the peer
    /// sends it again: the repeated one is another [`Event::Request`]. Of one that came in blocks
    /// the peer has to send only the last again.
    pub fn ignore(&mut self, request: &Packet) {
        self.exchanges.ignore(request);
        let index = self.asked(request);
        let Some(asked) = index.and_then(|index| self.asked.remove(index)) else {
            return;
        };
        #[cfg(feature = "pieces")]
        if self.ignore_piece(request) {
            return;
        }
        let to = resource(request);
        let restarted = (self.uploads.iter()).any(|upload| resource(&upload.request) == to);
        if asked.offset > 0 && !restarted && self.uploads.len() < self.params.max_transfers {
            let mut request = request.clone();
            request.payload.truncate(asked.offset);
            self.uploads.push(Upload {
                key: asked.key,
                request,
                block2: asked.block2,
                expires: None,
            });
        }
    }

    /// Sends only plain reads again, for when the peer has registered anew, has moved or is gone: see
    /// [`Exchanges::keep_reads`]. Requests that end observations are not sent any more, but for the one
    /// that is under way. A peer that did not get one is told when it sends its next notification,
    /// which is rejected.
    #[doc(hidden)]
    pub fn keep_reads(&mut self) {
        for cancel in self.cancels.drain(..) {
            self.exchanges.let_go(cancel.request.get_token());
        }
        self.exchanges.keep_reads();
    }

    /// Drops the large response or notification that [is kept](Self::is_kept) for this observer.
    /// When the peer asks for the next block, a GET is a [`Event::Request`] again, and anything else
    /// is refused with 4.08.
    #[doc(hidden)]
    pub fn forget_response(&mut self, observer: &Observer) {
        self.kept.retain(|kept| kept.key != observer.key);
    }

    /// Gives up on the request with this token: no more of it is sent, and a response to it is
    /// rejected. If it observes, the observation ends once the peer sends a notification and that
    /// is rejected.
    ///
    /// A message of it that was sent stays outstanding, and may keep others waiting: see
    /// [`Params::nstart`](crate::exchange::Params::nstart).
    pub fn forget(&mut self, token: &[u8]) {
        self.stop(token, Exchanges::forget);
    }

    /// The same, but the message of it that was sent last is sent again until the peer acknowledges
    /// it. So one that was lost does not keep others waiting for long.
    #[doc(hidden)]
    pub fn let_go(&mut self, token: &[u8]) {
        self.stop(token, Exchanges::let_go);
    }

    fn stop(&mut self, token: &[u8], end: impl Fn(&mut Exchanges, &[u8])) {
        end(&mut self.exchanges, token);
        self.cancels
            .retain(|cancel| cancel.request.get_token() != token);
        self.observations
            .retain(|observation| observation.token() != token);
        let exchanges = &mut self.exchanges;
        self.requests.retain(|request| {
            let other = request.token() != token;
            if !other {
                // That of the blocks may be another.
                end(exchanges, request.request.get_token());
            }
            other
        });
    }

    /// Whether the peer is being told that the observation with this token is over.
    #[doc(hidden)]
    pub fn is_cancelling(&self, token: &[u8]) -> bool {
        let mut cancels = self.cancels.iter();
        cancels.any(|cancel| cancel.request.get_token() == token)
    }

    /// Whether the observation has to wait before it can be [`resume`](Self::resume)d and
    /// [`cancel`](Self::cancel)led: a FETCH to the same URI is under way, and the answer to the
    /// cancellation could take the place of its response.
    #[doc(hidden)]
    pub fn is_in_the_way(&self, observation: &Observation) -> bool {
        is_fetch(&observation.request) && self.is_fetching(&resource(&observation.request))
    }

    /// How many FETCH requests may have this peer notify. It may do so from another address too: see
    /// [`expect_fetch_notifications`](Self::expect_fetch_notifications).
    #[doc(hidden)]
    pub fn fetch_observes(&self) -> usize {
        self.fetch_observes
    }

    /// Takes that the peer may notify of what so many more FETCH requests observe, which it had at
    /// another address.
    #[doc(hidden)]
    pub fn expect_fetch_notifications(&mut self, requests: usize) {
        self.fetch_observes = self.fetch_observes.saturating_add(requests);
    }

    /// Whether a request given to [`send`](Self::send) now goes out at once. Otherwise it waits for
    /// others that are outstanding, also those that [`cancel`](Self::cancel) made and those that were
    /// given up: see [`Params::nstart`](crate::exchange::Params::nstart).
    pub fn has_room(&self) -> bool {
        self.exchanges.has_room()
    }

    /// See [`Exchanges::has_room_in_queue_mode`].
    #[doc(hidden)]
    pub fn has_room_in_queue_mode(&self) -> bool {
        self.exchanges.has_room_in_queue_mode()
    }

    /// See [`Exchanges::room_at`].
    #[doc(hidden)]
    pub fn room_at(&self, in_queue_mode: bool) -> Option<Duration> {
        self.exchanges.room_at(in_queue_mode)
    }

    /// See [`Exchanges::waits_until`].
    #[doc(hidden)]
    pub fn waits_until(&self) -> Option<Duration> {
        self.exchanges.waits_until()
    }

    /// See [`Exchanges::is_waiting`].
    #[doc(hidden)]
    pub fn is_waiting(&self, token: &[u8]) -> bool {
        self.exchanges.is_waiting(token)
    }

    /// See [`Exchanges::has_outstanding`].
    #[doc(hidden)]
    pub fn has_outstanding(&self, now: Duration) -> bool {
        self.exchanges.has_outstanding(now)
    }

    /// See [`Exchanges::requests_until`].
    #[doc(hidden)]
    pub fn requests_until(&self) -> impl Iterator<Item = Duration> {
        self.exchanges.requests_until()
    }

    /// See [`Exchanges::open_messages`].
    #[doc(hidden)]
    pub fn open_messages(&self) -> impl Iterator<Item = OpenMessage> {
        self.exchanges.open_messages()
    }

    /// See [`Exchanges::set_elsewhere`].
    #[doc(hidden)]
    pub fn set_elsewhere(&mut self, open: Vec<OpenMessage>) {
        self.exchanges.set_elsewhere(open);
    }

    /// See [`Exchanges::respond_at`].
    #[doc(hidden)]
    pub fn respond_at(&self, request: &Packet) -> Option<Duration> {
        self.exchanges.respond_at(request)
    }

    /// See [`Exchanges::respond_later`]. It is [notified](Self::notify) then, and what was kept of the
    /// answer before is dropped now.
    #[doc(hidden)]
    pub fn respond_later(&mut self, request: &Packet) {
        self.exchanges.respond_later(request);
        let asked = self.asked(request);
        let asked = asked.and_then(|index| self.asked.remove(index));
        let key = asked.map_or_else(|| Key::of(request), |asked| asked.key);
        self.keep(key, request.get_token(), None);
    }

    /// See [`Exchanges::drop_responses`].
    #[doc(hidden)]
    pub fn drop_responses(&mut self) -> Vec<u16> {
        self.exchanges.drop_responses()
    }

    /// See [`Exchanges::notify_at`].
    #[doc(hidden)]
    pub fn notify_at(&self, confirmable: bool, due: Duration) -> Option<Duration> {
        self.exchanges.notify_at(confirmable, due)
    }

    /// See [`Exchanges::supersede`].
    #[doc(hidden)]
    pub fn supersede(&mut self, id: u16) -> bool {
        self.exchanges.supersede(id)
    }

    /// See [`Exchanges::unacknowledged_since`].
    #[doc(hidden)]
    pub fn unacknowledged_since(&self) -> Option<Duration> {
        self.exchanges.unacknowledged_since()
    }

    /// See [`Exchanges::probing`].
    #[doc(hidden)]
    pub fn probing(&self) -> Probing {
        self.exchanges.probing()
    }

    /// See [`Exchanges::set_probing`].
    #[doc(hidden)]
    pub fn set_probing(&mut self, probing: Probing) {
        self.exchanges.set_probing(probing);
    }

    /// See [`Exchanges::free_by`].
    #[doc(hidden)]
    pub fn free_by(&self) -> Option<Duration> {
        self.exchanges.free_by()
    }

    /// Takes that a datagram that [`poll_transmit`](Self::poll_transmit) has just given could not be
    /// sent: see [`Exchanges::not_sent`].
    pub fn not_sent(&mut self, datagram: &[u8]) {
        self.exchanges.not_sent(datagram);
    }

    /// When the request with this token, or the block of it that is on its way, was last sent,
    /// while that waits for its acknowledgement.
    #[doc(hidden)]
    pub fn last_sent(&self, token: &[u8]) -> Option<Duration> {
        self.exchanges.last_sent(token)
    }

    /// Ends the observation made with this token as [`forget`](Self::forget) does, and tells the
    /// peer now, with a request that no event is about (RFC 7641, section 3.6). When there is no
    /// room for it, or the peer never gets it, the peer learns it from its next notification.
    pub fn cancel(&mut self, token: &[u8]) {
        let observation = self.take_observation(token);
        self.let_go(token);
        if let Some(mut observation) = observation.filter(|observation| !observation.ending) {
            observe::set_action(&mut observation.request, Action::Deregister);
            // So that it does not wait for ever for an answer.
            let header = &mut observation.request.header;
            header.set_type(MessageType::Confirmable);
            let begun = observation.order.has_begun();
            self.send_cancel(observation.request, begun);
        }
    }

    /// Takes the observation made with this token away, for [`resume`](Self::resume). What has
    /// arrived of a large notification is dropped, and [`Observation::was_interrupted`] says so.
    ///
    /// Before the first response this gives up on the request that observes too, as
    /// [`let_go`](Self::let_go) does: there is no event for it.
    #[doc(hidden)]
    pub fn take_observation(&mut self, token: &[u8]) -> Option<Observation> {
        let index = self.observation(token)?;
        let mut observation = self.observations.remove(index);
        observation.interrupted = self.is_used(token);
        self.let_go(token);
        Some(observation)
    }

    /// Takes the notifications of an observation that was made in another [`Transfers`], such as
    /// that of the address the peer had before.
    #[doc(hidden)]
    pub fn resume(&mut self, observation: Observation) {
        self.let_go(observation.token());
        if !observation.ending {
            self.observe(observation);
        }
    }

    /// Tells the time, as each call that takes it does. [`send`](Self::send), [`respond`](Self::respond)
    /// and [`notify`](Self::notify) go by the last that was told, to not use a message ID again too
    /// soon. See [`Exchanges::send`].
    pub fn note_time(&mut self, now: Duration) {
        self.exchanges.note_time(now);
    }

    /// Takes a datagram from the peer. Gives whether it acknowledges, rejects or answers a request
    /// that was sent, or a block of one, as
    /// [`Exchanges::receive`](crate::exchange::Exchanges::receive) does.
    pub fn receive(&mut self, datagram: &[u8], now: Duration) -> bool {
        let body = |_: &Packet| Body::Whole(usize::MAX);
        self.receive_as(datagram, now, |_| Admission::Take, body)
    }

    /// Takes a datagram from the peer, as [`receive`](Self::receive) does.
    ///
    /// `admit` is asked about each request. If it comes in blocks, it is asked about the first, and
    /// about the last, which has the request done. What is held of one stays when a block is not
    /// taken, so that the last can come again. It is not asked when the peer fetches the rest of a
    /// large response. Of a request that is refused here for its options it only decides whether that
    /// is ignored instead.
    ///
    /// `body` says what to do with a request that comes in blocks, from any one of its messages. It
    /// is not asked again about one that is handed over in pieces.
    #[doc(hidden)]
    pub fn receive_as(
        &mut self,
        datagram: &[u8],
        now: Duration,
        mut admit: impl FnMut(&Packet) -> Admission,
        mut body: impl FnMut(&Packet) -> Body,
    ) -> bool {
        self.drop_idle(now);
        let answers = self.exchanges.receive(datagram, now);
        self.take_events(now, &mut admit, &mut body);
        self.send_due();
        answers
    }

    /// Sends again what was not acknowledged in time, or gives up on it, and ends the
    /// transfers the peer does not go on with.
    pub fn handle_timeout(&mut self, now: Duration) {
        self.exchanges.handle_timeout(now);
        let body = &mut |_: &Packet| Body::Whole(usize::MAX);
        self.take_events(now, &mut |_| Admission::Take, body);
        self.drop_idle(now);
        let (idle, requests) = core::mem::take(&mut self.requests)
            .into_iter()
            .partition(|request| request.expires.is_some_and(|expires| expires <= now));
        self.requests = requests;
        for request in idle {
            self.exchanges.forget(request.request.get_token());
            self.fail(request, None, Event::TimedOut);
        }
    }

    /// Whether no message waits to be sent, or to be acknowledged. The rest of a large body may still
    /// be to come, or to be fetched.
    #[doc(hidden)]
    pub fn is_idle(&self) -> bool {
        self.exchanges.is_idle()
    }

    /// Whether the same goes for the rest of each large body, and for the responses to all requests. So
    /// nothing is lost when the connection ends now.
    #[doc(hidden)]
    pub fn is_settled(&self) -> bool {
        #[cfg(feature = "pieces")]
        if !self.streams.is_empty() {
            return false;
        }
        self.is_idle()
            && self.requests.is_empty()
            && self.uploads.is_empty()
            && self.kept.is_empty()
    }

    /// When to call [`handle_timeout`](Self::handle_timeout), if nothing happens before.
    pub fn poll_timeout(&self) -> Option<Duration> {
        let uploads = self.uploads.iter().filter_map(|upload| upload.expires);
        let kept = self.kept.iter().filter_map(|kept| kept.expires);
        let requests = self.requests.iter().filter_map(|request| request.expires);
        #[cfg(feature = "pieces")]
        let uploads = uploads.chain(self.streams.iter().filter_map(|stream| stream.expires));
        uploads
            .chain(kept)
            .chain(requests)
            .chain(self.exchanges.poll_timeout())
            .min()
    }

    /// The next datagram to send now.
    pub fn poll_transmit(&mut self, now: Duration) -> Option<Vec<u8>> {
        self.note_time(now);
        self.send_due();
        let expires = now.saturating_add(self.params.idle_timeout);
        for kept in &mut self.kept {
            // It is on its way until the peer asks for more.
            kept.asked_at.get_or_insert(now);
            kept.expires.get_or_insert(expires);
        }
        for upload in &mut self.uploads {
            upload.expires.get_or_insert(expires);
        }
        #[cfg(feature = "pieces")]
        for stream in &mut self.streams {
            stream.expires.get_or_insert(expires);
        }
        for request in &mut self.requests {
            // A confirmable message is timed by its retransmissions until it is acknowledged.
            let confirmable = request.request.header.get_type() == MessageType::Confirmable;
            if !confirmable && !request.due && request.midway() {
                request.expires.get_or_insert(expires);
            }
        }
        self.exchanges.poll_transmit(now)
    }

    /// What happened next.
    pub fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    /// The token that the caller gave the request under way that is now sent with this one. They
    /// differ while the rest of a large response to a request that observes is asked for (RFC 7959,
    /// section 3.4).
    #[doc(hidden)]
    pub fn token_of(&self, sent: &[u8]) -> Option<&[u8]> {
        Some(self.requests[self.outgoing(sent)?].token())
    }

    /// The request whose next response has this token.
    fn outgoing(&self, token: &[u8]) -> Option<usize> {
        self.requests
            .iter()
            .position(|request| request.request.get_token() == token)
    }

    /// Whether a request under way has this token, or had it when the caller sent it.
    fn is_used(&self, token: &[u8]) -> bool {
        self.requests
            .iter()
            .any(|request| request.token() == token || request.request.get_token() == token)
    }

    fn observation(&self, token: &[u8]) -> Option<usize> {
        self.observations
            .iter()
            .position(|observation| observation.token() == token)
    }

    /// Whether the last notification of the observation with this token is being fetched.
    fn is_ending(&self, token: &[u8]) -> bool {
        self.observations
            .iter()
            .any(|observation| observation.ending && observation.token() == token)
    }

    fn observe(&mut self, observation: Observation) {
        self.exchanges.expect(observation.token());
        self.observations.push(observation);
    }

    fn send_cancel(&mut self, request: Packet, begun: bool) {
        // One too large for a message is not sent.
        if request.payload.len() <= self.params.block_size.bytes() {
            self.skip_ids();
            if let Ok(id) = self.exchanges.send(request.clone()) {
                self.hide(id);
                self.cancels.push(Cancel {
                    message_id: id,
                    request,
                    begun,
                });
            }
        }
    }

    /// A token for the blocks of a notification. It is that of the observation with some bits
    /// changed, so whoever has not seen that cannot guess it.
    fn fetch_token(&mut self, observation: &[u8]) -> Vec<u8> {
        loop {
            self.next_fetch = self.next_fetch.wrapping_add(1).max(1);
            let mut token = observation.to_vec();
            token.resize(8, 0);
            let changed = token.iter_mut().rev();
            for (byte, change) in changed.zip(self.next_fetch.to_le_bytes()) {
                *byte ^= change;
            }
            if !self.is_used(&token) && self.observation(&token).is_none() {
                return token;
            }
        }
    }

    fn tag(&mut self, request: &mut Packet) {
        request.add_option(REQUEST_TAG, self.next_tag.to_be_bytes().to_vec());
        self.next_tag = self.next_tag.wrapping_add(1);
    }

    /// Notes the new tag of a request with the observation that it makes, whose notifications are
    /// fetched with the options of the request (RFC 7959, section 2.4).
    fn note_tag(&mut self, request: &Outgoing) {
        let index = self.observation(request.token());
        if let Some(index) = index
            && let Some(observation) = self.observations.get_mut(index)
            && let Some(tag) = request.request.get_option(REQUEST_TAG)
        {
            observation.request.set_option(REQUEST_TAG, tag.clone());
        }
    }

    /// Whether a FETCH to the resource is under way, also one that ends an observation, or the rest
    /// of a notification of one.
    fn is_fetching(&self, to: &Options) -> bool {
        let is_fetch_to = |request: &Packet, of: &Options| is_fetch(request) && of == to;
        let mut requests = self.requests.iter();
        let mut cancels = self.cancels.iter().map(|cancel| &cancel.request);
        requests.any(|other| is_fetch_to(&other.request, &other.resource))
            || cancels.any(|request| is_fetch_to(request, &resource(request)))
    }

    /// Whether it is the rest of a notification that waits for another FETCH to the same URI.
    fn has_to_wait(&self, request: &Outgoing) -> bool {
        let is_before =
            |other: &Outgoing| !other.notification && other.resource == request.resource;
        request.notification
            && is_fetch(&request.request)
            && (self.requests.iter()).any(|other| is_fetch(&other.request) && is_before(other))
    }

    /// Whether another large request to the resource is under way. The Request-Tag option keeps
    /// them apart only at a peer that heeds it.
    fn is_uploading(&self, resource: &Options) -> bool {
        self.requests
            .iter()
            .any(|request| request.uploads() && request.resource == *resource)
    }

    /// Keeps the IDs of the requests under way from being given to another message.
    fn skip_ids(&mut self) {
        let requests = &self.requests;
        self.exchanges.skip_ids(|id| {
            requests
                .iter()
                .any(|request| request.id == id || request.message_id == id)
        });
    }

    /// Sends the next block of each transfer that waits to go on, while there is room.
    fn send_due(&mut self) {
        let is_next = |this: &Self, request: &Outgoing| request.due && !this.has_to_wait(request);
        while let Some(index) = (self.requests.iter()).position(|request| is_next(self, request)) {
            self.skip_ids();
            let mut request = self.requests.remove(index);
            // The Echo option may be a longer one now.
            request.fit(&self.params);
            let sent = match request.message(self.params.negotiate_early) {
                Some(message) => self.exchanges.send(message),
                None => Err(SendError::TooLarge),
            };
            match sent {
                Ok(id) => {
                    request.message_id = id;
                    request.due = false;
                    self.requests.push(request);
                    self.hide(id);
                }
                Err(SendError::Full | SendError::TooFast) => {
                    // Tried again after the next event.
                    self.requests.push(request);
                    return;
                }
                Err(_) => {
                    let failure = Failure::TooLarge;
                    self.fail(request, Some(failure.clone()), |id| {
                        Event::Failed(id, failure.clone())
                    });
                }
            }
        }
    }

    fn drop_idle(&mut self, now: Duration) {
        let live = |expires: Option<Duration>| expires.is_none_or(|expires| expires > now);
        self.uploads.retain(|upload| live(upload.expires));
        self.kept.retain(|kept| live(kept.expires));
        #[cfg(feature = "pieces")]
        self.end_idle_streams(now);
    }

    fn take_events(
        &mut self,
        now: Duration,
        admit: &mut dyn FnMut(&Packet) -> Admission,
        body: &mut dyn FnMut(&Packet) -> Body,
    ) {
        while let Some(event) = self.exchanges.poll_event() {
            match event {
                exchange::Event::Request(packet) => self.receive_request(packet, admit, body, now),
                exchange::Event::Response(packet) => self.receive_response(packet, now),
                exchange::Event::Notification(packet) => self.receive_notification(packet, now),
                exchange::Event::BadOption {
                    response,
                    option,
                    answers,
                } => match answers {
                    true => self.lose_response(&response, option, now),
                    false => self.lose_notification(&response, option, now),
                },
                exchange::Event::Acknowledged(id) => self.receive_acknowledgement(id, now),
                exchange::Event::Rejected(id) => self.end(id, Event::Rejected),
                exchange::Event::TimedOut(id) => self.end(id, Event::TimedOut),
                exchange::Event::Repeated(token) => self.events.push_back(Event::Repeated(token)),
            }
        }
    }

    fn hide(&mut self, id: u16) {
        // Of an earlier message, as IDs come round.
        self.hidden.retain(|hidden| *hidden != id);
        if self.hidden.len() >= self.params.exchange.max_remembered {
            let exchanges = &self.exchanges;
            self.hidden.retain(|hidden| exchanges.is_sent(*hidden));
        }
        self.hidden.push_back(id);
    }

    /// The ID of a message that is not of a request under way, if the caller knows it.
    fn known(&self, message_id: u16) -> Option<u16> {
        (!self.hidden.contains(&message_id)).then_some(message_id)
    }

    /// Ends the request that sent the message with this ID, if one did, with an event that has the
    /// ID the caller knows, if any.
    fn end(&mut self, message_id: u16, event: impl Fn(u16) -> Event) {
        self.cancels
            .retain(|cancel| cancel.message_id != message_id);
        let index = self
            .requests
            .iter()
            .position(|request| request.message_id == message_id);
        match index {
            Some(index) => {
                let request = self.requests.remove(index);
                self.fail(request, None, event);
            }
            None => self.events.extend(self.known(message_id).map(event)),
        }
    }

    /// Notes that a request, which is not among the others any more, has no response. One that was
    /// to observe does not.
    fn fail(&mut self, request: Outgoing, failure: Option<Failure>, event: impl Fn(u16) -> Event) {
        let token = request.token().to_vec();
        if request.notification {
            let last = self.is_ending(&token);
            if last {
                self.forget(&token);
            }
            let lost = Event::NotificationLost {
                token,
                failure,
                last,
            };
            self.events.push_back(lost);
        } else {
            self.stop_observing(&token);
            self.events.push_back(event(request.id));
        }
    }

    /// Ends the observation with this token, if there is one, after something of it was lost.
    fn stop_observing(&mut self, token: &[u8]) {
        let index = self.observation(token);
        let observation = index.and_then(|index| self.observations.get(index));
        if observation.is_some_and(|it| it.order.has_begun() && is_fetch(&it.request)) {
            // Until the peer confirms that, it is in the way of others.
            self.cancel(token);
        } else {
            self.forget(token);
        }
    }

    /// Ends the request that a response was to which was rejected for this option.
    fn lose_response(&mut self, response: &Packet, option: u16, now: Duration) {
        let sequence = observe::sequence(response).filter(|_| succeeded(response));
        let mut cancels = self.cancels.iter();
        let is_to = |cancel: &Cancel| cancel.request.get_token() == response.get_token();
        if let Some(index) = cancels.position(is_to) {
            self.cancels.remove(index);
            return;
        }
        if let Some(index) = self.outgoing(response.get_token()) {
            let request = self.requests.remove(index);
            let was_fetched = request.response.is_some();
            let failure = Failure::Option(option);
            self.lose(request, was_fetched, sequence, failure, now);
        }
    }

    /// Notes that a notification was rejected for this option. The Reset that a confirmable one got
    /// has the peer end the observation (RFC 7641, section 3.6), so it is over here too.
    fn lose_notification(&mut self, response: &Packet, option: u16, now: Duration) {
        let token = response.get_token();
        let index = self.observation(token);
        let Some(observation) = index.and_then(|index| self.observations.get_mut(index)) else {
            return;
        };
        if observation.ending {
            // Sent before the last, or a copy of that.
            return;
        }
        let sequence = observe::sequence(response).filter(|_| succeeded(response));
        let is_late = sequence.is_some_and(|sequence| !observation.order.accept(sequence, now));
        let last = response.header.get_type() == MessageType::Confirmable || sequence.is_none();
        if is_late && !last {
            return;
        }
        // The first response, whose rest is still being fetched. Its request is the caller's.
        let mut requests = self.requests.iter();
        let first = requests.position(|request| request.token() == token && !request.notification);
        let failure = Failure::Option(option);
        match first {
            Some(_) if !last => {}
            Some(index) => {
                let request = self.requests.remove(index);
                self.exchanges.let_go(request.request.get_token());
                self.fail(request, None, |id| Event::Failed(id, failure.clone()));
            }
            None => {
                if last {
                    self.stop_observing(token);
                }
                self.events.push_back(Event::NotificationLost {
                    token: token.to_vec(),
                    failure: Some(failure),
                    last,
                });
            }
        }
    }

    fn receive_acknowledgement(&mut self, message_id: u16, now: Duration) {
        let mut cancels = self.cancels.iter();
        let cancel = cancels.position(|cancel| cancel.message_id == message_id);
        if let Some(cancel) = cancel {
            // That is all it is for. The answer may never come.
            let request = self.cancels.remove(cancel).request;
            self.exchanges.forget(request.get_token());
            return;
        }
        let mut requests = self.requests.iter_mut();
        let id = match requests.find(|request| request.message_id == message_id) {
            Some(request) if request.midway() => {
                request.expires = Some(now.saturating_add(self.params.idle_timeout));
                return;
            }
            Some(request) => Some(request.id),
            None => self.known(message_id),
        };
        self.events.extend(id.map(Event::Acknowledged));
    }

    fn receive_notification(&mut self, response: Packet, now: Duration) {
        let Some(index) = self.observation(response.get_token()) else {
            return;
        };
        if self.is_ending(response.get_token()) {
            // Sent before the last, or a copy of that.
            return;
        }
        let sequence = observe::sequence(&response).filter(|_| succeeded(&response));
        if let Some(sequence) = sequence
            && let Some(observation) = self.observations.get_mut(index)
            && !observation.order.accept(sequence, now)
        {
            return;
        }
        // It takes the place of what is still being fetched.
        let token = response.get_token();
        let older = self.requests.iter().position(|r| r.token() == token);
        let older = older.map(|index| self.requests.remove(index));
        if let Some(older) = &older {
            self.exchanges.let_go(older.request.get_token());
        }
        let Some(observation) = self.observations.get(index) else {
            return;
        };
        let mut request = observation.request.clone();
        request.payload = Vec::new();
        let mut fetch = Outgoing::new(request, self.params.block_size);
        fetch.notification = older.as_ref().is_none_or(|older| older.notification);
        fetch.id = older.map_or(0, |older| older.id);
        self.go_on(fetch, response, now);
    }

    fn receive_response(&mut self, response: Packet, now: Duration) {
        let cancels = &mut self.cancels;
        let cancel = cancels
            .iter()
            .position(|cancel| cancel.request.get_token() == response.get_token());
        if let Some(cancel) = cancel {
            let mut cancel = cancels.remove(cancel);
            if take_echo(&mut cancel.request, &response) {
                return self.send_cancel(cancel.request, cancel.begun);
            }
            // What it still notified of came before this, and nothing fetched from now on is of that.
            if is_fetch(&cancel.request)
                && cancel.begun
                && succeeded(&response)
                && observe::sequence(&response).is_none()
            {
                self.fetch_observes = self.fetch_observes.saturating_sub(1);
            }
            return;
        }
        if let Some(index) = self.outgoing(response.get_token()) {
            let request = self.requests.remove(index);
            self.go_on(request, response, now);
        }
    }

    /// Takes a response to a request, which is not among the others any more.
    fn go_on(&mut self, mut request: Outgoing, response: Packet, now: Duration) {
        // The first block of a notification answers nothing that was sent.
        let answers = !request.notification || request.response.is_some();
        if answers && take_echo(&mut request.request, &response) {
            if request.response.is_none() {
                request.offset = 0;
            }
            if request.uploads() {
                // The blocks sent before are not of it.
                request.request.clear_option(REQUEST_TAG);
                self.tag(&mut request.request);
                self.note_tag(&request);
            }
            request.due = true;
            request.expires = None;
            self.requests.push(request);
            return;
        }
        if answers && request.renew_echo(&response) {
            request.due = true;
            request.expires = None;
            self.requests.push(request);
            return;
        }
        let was_uploading = request.uploads();
        let rejected = whole_if_error(&response);
        let first = request.response.as_ref();
        let first_code = first.map(|first| first.header.code);
        let was_fetched = first_code.is_some();
        let sequence = observe::sequence(&response).filter(|_| succeeded(&response));
        // The peer does not observe, or not any more, if this is its answer (RFC 7641, sections 3.1
        // and 3.2).
        let is_over = !was_fetched
            && sequence.is_none()
            && is_fetch(&request.request)
            && if request.notification {
                // The answer to another FETCH may be from before this, and a notification may have
                // taken the place of its rest.
                !self.is_fetching(&request.resource)
            } else {
                observe::action(&request.request) == Some(Action::Register)
            };
        let observes = self.fetch_observes.saturating_sub(is_over.into());
        let tagged = observes > 0 && is_fetch(&request.request);
        let next = request.receive(response, &self.params, tagged);
        // Otherwise it asks for the next block of the request.
        if !matches!(next, Next::Block) || request.response.is_some() {
            self.fetch_observes = observes;
        }
        match next {
            Next::Block => {
                if !was_uploading && request.uploads() {
                    // One sent whole that now has to go in blocks may be in the way of another.
                    if self.is_uploading(&request.resource)
                        && let Some(rejected) = rejected
                    {
                        self.events.push_back(Event::Response(rejected));
                        return;
                    }
                    self.tag(&mut request.request);
                    self.note_tag(&request);
                }
                if request.response.is_some() && !was_fetched {
                    self.start(&request, sequence, now);
                    let token = request.request.get_token().to_vec();
                    if self.observation(&token).is_some() {
                        let other = self.fetch_token(&token);
                        request.request.set_token(other);
                        request.observation = Some(token);
                    }
                }
                request.due = true;
                request.expires = None;
                self.requests.push(request);
            }
            Next::Response(mut response) => {
                if !was_fetched {
                    self.start(&request, sequence, now);
                } else if !succeeded(&response) || self.is_ending(request.token()) {
                    // An error may be to the request for a block, not to the one that observes.
                    if request.notification
                        && !succeeded(&response)
                        && first_code != Some(response.header.code)
                    {
                        self.fail(request, Some(Failure::Changed), Event::Rejected);
                        return;
                    }
                    self.forget(request.token());
                }
                response.set_token(request.token().to_vec());
                self.events.push_back(if request.notification {
                    Event::Notification(response)
                } else {
                    Event::Response(response)
                });
            }
            Next::Fail(failure) => self.lose(request, was_fetched, sequence, failure, now),
        }
    }

    /// Ends a request, which is not among the others any more, after a response with this sequence
    /// number that is no use. `was_fetched` is whether a block of the response had come before.
    fn lose(
        &mut self,
        request: Outgoing,
        was_fetched: bool,
        sequence: Option<u32>,
        failure: Failure,
        now: Duration,
    ) {
        // The last notification may fail with its first block.
        if !was_fetched
            && request.notification
            && sequence.is_none()
            && let Some(index) = self.observation(request.token())
            && let Some(observation) = self.observations.get_mut(index)
        {
            observation.ending = true;
        }
        if !was_fetched && !request.notification && sequence.is_some() {
            // It observes, though the values are lost.
            self.start(&request, sequence, now);
        }
        self.fail(request, Some(failure.clone()), |id| {
            Event::Failed(id, failure.clone())
        });
    }

    /// Notes that the response to a request has come, or its first block, with this sequence
    /// number. Without one there is no observation, or no more. That of a notification is kept
    /// while the rest is fetched, so that the end is told with it.
    fn start(&mut self, request: &Outgoing, sequence: Option<u32>, now: Duration) {
        let token = request.request.get_token();
        let Some(index) = self.observation(token) else {
            return;
        };
        match (sequence, self.observations.get_mut(index)) {
            (Some(sequence), Some(observation)) => {
                // It is the newest already when it is a notification.
                observation.order.accept(sequence, now);
            }
            (None, Some(observation)) if request.notification && request.response.is_some() => {
                observation.ending = true;
            }
            _ => self.forget(token),
        }
    }

    fn receive_request(
        &mut self,
        mut packet: Packet,
        admit: &mut dyn FnMut(&Packet) -> Admission,
        body: &mut dyn FnMut(&Packet) -> Body,
        now: Duration,
    ) {
        let checked = options::check(&mut packet);
        let of_proxy = [CoapOption::ProxyUri, CoapOption::ProxyScheme];
        let is_proxied = (of_proxy.into_iter()).any(|option| packet.get_option(option).is_some());
        if checked.is_err() || is_proxied {
            if matches!(admit(&packet), Admission::Ignore) {
                return self.exchanges.ignore(&packet);
            }
            let Err(option) = checked else {
                // RFC 7252, section 5.10.2.
                return self.reply(&packet, bare(ResponseType::ProxyingNotSupported));
            };
            let mut refusal = bare(ResponseType::BadOption);
            // It fits in the smallest block, whatever size was asked for (RFC 7959, section 2.4).
            refusal.payload = format!("option {option}").into_bytes();
            return match packet.header.get_type() {
                MessageType::Confirmable => self.reply(&packet, refusal),
                // One that is not confirmable is rejected, with no word (sections 4.3 and 5.4.1).
                _ => self.note_refused(&packet, &refusal),
            };
        }
        let blocks = Block::read(&packet, CoapOption::Block1)
            .and_then(|block1| Ok((block1, Block::read(&packet, CoapOption::Block2)?)));
        let Ok((block1, block2)) = blocks else {
            return self.reply(&packet, bare(ResponseType::BadRequest));
        };
        let later = block2.filter(|block| block.num > 0);
        // The last block has the request done, which may be long after the first. One that is not
        // taken leaves the others for when it comes again.
        if later.is_none() && block1.is_none_or(|block| block.num == 0 || !block.more) {
            match admit(&packet) {
                Admission::Take => {}
                Admission::Echo(value) => {
                    let mut refusal = bare(ResponseType::Unauthorized);
                    refusal.add_option(ECHO, value.to_vec());
                    self.note_challenged(&packet);
                    return self.answer(&packet, refusal);
                }
                Admission::Ignore => return self.exchanges.ignore(&packet),
            }
        }
        if later.is_none() && block1.map_or(has_body(&packet), |block| block.num == 0) {
            self.end_uploads(&packet, block1.is_some());
        }
        let key = Key::of(&packet);
        let mut block2 = block2;
        let mut packet = match (block1, later) {
            (None, None) => packet,
            (Some(_), Some(_)) => return self.reply(&packet, bare(ResponseType::BadRequest)),
            (Some(block), None) => {
                #[cfg(feature = "pieces")]
                if self.has_stream(&packet) {
                    return self.receive_piece(packet, block, block2, now);
                }
                let body = body(&packet);
                #[cfg(feature = "pieces")]
                if body == Body::Pieces && (block.num > 0 || block.more) {
                    return self.receive_piece(packet, block, block2, now);
                }
                let limit = body.limit().min(self.params.max_request_body);
                let Some((packet, asked)) = self.receive_upload(packet, block, block2, limit, now)
                else {
                    return;
                };
                block2 = asked;
                packet
            }
            (None, Some(block)) => {
                if let Some(message) = self.next_kept(&packet, block, now) {
                    return self.reply(&packet, message);
                }
                // What a GET is answered with can be had again. The ETag option tells the peer
                // if it is not the same.
                if packet.header.code != MessageClass::Request(RequestType::Get) {
                    let incomplete = bare(ResponseType::RequestEntityIncomplete);
                    return self.reply(&packet, incomplete);
                }
                packet
            }
        };
        let challenged = self.challenged.as_ref();
        if challenged.is_some_and(|(challenged, _)| challenged.differs_only_in_tag(&key)) {
            self.challenged = None;
        }
        if block1.is_some() || block2.is_some() || !key.tag.is_empty() {
            self.remember_asked(&packet, key, block1, block2);
        } else {
            self.forget_asked(&packet);
        }
        if later.is_some() {
            // It is for a block, which cannot be observed (RFC 7959, section 2.6).
            packet.clear_option(CoapOption::Observe);
        }
        let body = core::mem::take(&mut packet.payload);
        let mut request = without(&packet, &OF_REQUEST_BLOCKS);
        request.payload = body;
        self.events.push_back(Event::Request(request));
    }

    /// Notes what the response to a request depends on.
    fn remember_asked(
        &mut self,
        request: &Packet,
        key: Key,
        block1: Option<Block>,
        block2: Option<Block>,
    ) {
        self.forget_asked(request);
        if self.asked.len() >= self.params.exchange.max_outstanding {
            self.asked.pop_front();
        }
        self.asked.push_back(Asked {
            id: request.header.message_id,
            token: request.get_token().to_vec(),
            key,
            offset: block1.map_or(0, Block::offset),
            block1: block1.map(|block| self.limited(block)),
            block2,
        });
    }

    /// Drops what is left of an earlier request with the same ID and token, never answered.
    fn forget_asked(&mut self, request: &Packet) {
        let (id, token) = (request.header.message_id, request.get_token());
        self.asked
            .retain(|asked| asked.id != id || asked.token != token);
    }

    /// The Block1 option that answers one received: with the size wanted for the next blocks.
    fn limited(&self, block: Block) -> Block {
        Block {
            size: block.size.min(self.params.block_size),
            ..block
        }
    }

    /// Ends what the peer has not finished sending to this resource, for a request with a new body
    /// (RFC 7959, section 2.5). That goes for one with another method, other options or another
    /// Request-Tag too: most likely the peer has given up the old one.
    fn end_uploads(&mut self, request: &Packet, in_blocks: bool) {
        let to = resource(request);
        self.uploads
            .retain(|upload| resource(&upload.request) != to);
        #[cfg(feature = "pieces")]
        self.end_stream_like(request, in_blocks);
        #[cfg(not(feature = "pieces"))]
        let _ = in_blocks;
    }

    /// The refusal of a request in blocks while there are too many others. One that fits in a message is
    /// still taken (RFC 7252, section 5.9.2.9).
    fn in_one_block(&self) -> Packet {
        let mut refusal = bare(ResponseType::RequestEntityTooLarge);
        let limit = self.params.block_size.bytes();
        set_size_option(
            &mut refusal,
            CoapOption::Size1,
            limit.min(self.params.max_request_body),
        );
        refusal
    }

    /// Takes a block of a request, with its Block2 option. Returns the request once it is whole, and
    /// what it says of the blocks of its response.
    fn receive_upload(
        &mut self,
        packet: Packet,
        block: Block,
        block2: Option<Block>,
        limit: usize,
        now: Duration,
    ) -> Option<(Packet, Option<Block>)> {
        let key = Key::of(&packet);
        let index = self.uploads.iter().position(|upload| upload.key == key);
        // Put back when the block is one that goes on with it.
        let upload = index.map(|index| self.uploads.swap_remove(index));
        if block.more && packet.payload.len() != block.size.bytes() {
            self.reply(&packet, bare(ResponseType::BadRequest));
            return None;
        }
        let received = upload
            .as_ref()
            .map_or(0, |upload| upload.request.payload.len());
        let mismatch = upload
            .as_ref()
            .is_some_and(|upload| differs(&upload.request, &packet, CoapOption::ContentFormat));
        if block.offset() != received || mismatch {
            self.reply(&packet, bare(ResponseType::RequestEntityIncomplete));
            return None;
        }
        let size = received.saturating_add(packet.payload.len());
        // Not the size that it says, which changes nothing (RFC 7959, section 4).
        if size > limit {
            let mut refusal = bare(ResponseType::RequestEntityTooLarge);
            set_size_option(&mut refusal, CoapOption::Size1, limit);
            self.reply(&packet, refusal);
            return None;
        }
        let held = self.uploads.len();
        #[cfg(feature = "pieces")]
        let held = held + self.streams.len();
        if block.more && held >= self.params.max_transfers {
            self.reply(&packet, self.in_one_block());
            return None;
        }
        if block.more {
            let mut answer = bare(ResponseType::Continue);
            self.limited(block).write(&mut answer, CoapOption::Block1);
            self.reply(&packet, answer);
        }
        let mut last = packet;
        let block2 = smaller(upload.as_ref().and_then(|upload| upload.block2), block2);
        let request = match upload {
            Some(mut upload) => {
                upload.request.payload.append(&mut last.payload);
                // The response goes to the last message.
                upload.request.set_token(last.get_token().to_vec());
                upload.request.header = last.header;
                upload.request
            }
            None => last,
        };
        if !block.more {
            return Some((request, block2));
        }
        self.uploads.push(Upload {
            key,
            request,
            block2,
            expires: Some(now.saturating_add(self.params.idle_timeout)),
        });
        None
    }

    /// The block asked for of a response kept, which is dropped after its last.
    fn next_kept(&mut self, request: &Packet, block: Block, now: Duration) -> Option<Packet> {
        let key = Key::of(request);
        let index = self.kept.iter().position(|kept| kept.key == key)?;
        let mut kept = self.kept.remove(index)?;
        let size = block.size.min(self.params.block_size);
        let message = if block.offset() < kept.response.payload.len() {
            block_of(&kept.response, block.offset(), size, self.room())
        } else {
            None
        };
        let (message, more) = message.unwrap_or_else(|| (bare(ResponseType::BadRequest), true));
        if more {
            kept.asked_at = Some(now);
            kept.expires = Some(now.saturating_add(self.params.idle_timeout));
            self.kept.push_back(kept);
        } else {
            self.events.push_back(Event::Fetched(kept.token));
        }
        Some(message)
    }

    fn reply(&mut self, request: &Packet, response: Packet) {
        self.note_refused(request, &response);
        self.answer(request, response);
    }

    fn answer(&mut self, request: &Packet, response: Packet) {
        // It fails only when too much is outstanding. The peer then asks again.
        self.skip_ids();
        let is_refused = !succeeded(&response) && registers(request);
        let Ok(id) = self.exchanges.respond(request, response) else {
            return;
        };
        if let Some(id) = id {
            self.hide(id);
        }
        if is_refused {
            let token = request.get_token().to_vec();
            self.events.push_back(Event::Refused(token));
        }
    }
}

/// A response that is only a code.
fn bare(code: ResponseType) -> Packet {
    let mut packet = Packet::new();
    packet.header.code = MessageClass::Response(code);
    packet
}

/// The response as the caller gets it, if it is an error.
fn whole_if_error(response: &Packet) -> Option<Packet> {
    (!succeeded(response)).then(|| whole(response.clone()))
}

/// The response, with an ETag option if it takes blocks, then the message with the block of it at
/// `offset`, and whether more follow.
fn split(
    mut response: Packet,
    offset: usize,
    size: BlockSize,
    room: usize,
) -> Result<(Packet, Packet, bool), SendError> {
    let body = core::mem::take(&mut response.payload);
    let mut response = without(
        &response,
        &[CoapOption::Block1, CoapOption::Block2, CoapOption::Size2],
    );
    response.payload = body;
    let length = response.payload.len();
    if length <= size.bytes() && offset == 0 && (length == 0 || fits(&response, room)) {
        let message = response.clone();
        return Ok((response, message, false));
    }
    if response.get_first_option(CoapOption::ETag).is_none() {
        let tag = fingerprint(&response.payload).to_be_bytes();
        response.add_option(CoapOption::ETag, tag.to_vec());
    }
    let (message, more) = if offset < length {
        let last = Block::at(length - 1, false, size);
        last.ok_or(SendError::TooLarge)?;
        block_of(&response, offset, size, room).ok_or(SendError::TooLarge)?
    } else {
        (bare(ResponseType::BadRequest), false)
    };
    Ok((response, message, more))
}

/// What a response gets after it was cut: a token, and a Block1 option.
const OF_ANSWER: usize = 8 + 5;

/// Whether a message has no more bytes than this.
fn fits(message: &Packet, limit: usize) -> bool {
    message.to_bytes_with_limit(limit).is_ok()
}

/// The message with the block of a response at `offset`, and whether more follow. The block is
/// smaller than `size` when the message would have more bytes than `room`. `None` if the block has a
/// number that is too large.
fn block_of(
    response: &Packet,
    offset: usize,
    size: BlockSize,
    room: usize,
) -> Option<(Packet, bool)> {
    let block = block_of_size(response, offset, size)?;
    match size.smaller() {
        Some(smaller) if !fits(&block.0, room) => block_of(response, offset, smaller, room),
        _ => Some(block),
    }
}

fn block_of_size(response: &Packet, offset: usize, size: BlockSize) -> Option<(Packet, bool)> {
    let (payload, more) = cut(&response.payload, offset, size);
    let mut message = if offset == 0 {
        let mut message = without(response, &[]);
        set_size_option(&mut message, CoapOption::Size2, response.payload.len());
        message
    } else {
        without(response, &[CoapOption::Observe])
    };
    Block::at(offset, more, size)?.write(&mut message, CoapOption::Block2);
    message.payload = payload;
    Some((message, more))
}

/// FNV-1a, to tell one body from the next. It is no protection against a body made to collide.
fn fingerprint(body: &[u8]) -> u64 {
    body.iter().fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
        (hash ^ u64::from(*byte)).wrapping_mul(0x100_0000_01b3)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::observe::{self, Action};
    use alloc::{format, string::String, vec};

    const START: Duration = Duration::from_secs(1000);
    const IDLE: Duration = Duration::from_secs(247);

    fn params(block_size: BlockSize) -> Params {
        Params {
            block_size,
            ..Params::default()
        }
    }

    fn transfers(block_size: BlockSize) -> Transfers {
        Transfers::new(params(block_size), 0x1234_5678)
    }

    #[test]
    fn a_cancellation_waits_for_the_request_that_observes_and_that_no_one_acknowledged() {
        let (mut client, get) = observing();
        client.cancel(b"status");
        assert!(sent(&mut client, START).is_empty());
        let again = client.poll_timeout().unwrap();
        client.handle_timeout(again);
        assert_eq!(sent(&mut client, again), core::slice::from_ref(&get));
        // The answer is to the request that observes, though the tokens are the same.
        let mut first = notification(1, 7, body(9));
        first.header.set_type(MessageType::Confirmable);
        receive(&mut client, &first);
        let sent = sent(&mut client, again);
        assert_eq!(sent.len(), 2);
        assert_eq!(observe::action(&sent[1]), Some(Action::Deregister));
        assert!(events(&mut client).is_empty());
    }

    /// Bytes of which no two blocks are the same.
    fn body(length: usize) -> Vec<u8> {
        (0..length).map(|i| (i % 251) as u8).collect()
    }

    fn request(method: RequestType, path: &str, payload: Vec<u8>) -> Packet {
        let mut packet = Packet::new();
        packet.header.code = MessageClass::Request(method);
        packet.set_token(path.as_bytes().to_vec());
        packet.add_option(CoapOption::UriPath, path.as_bytes().to_vec());
        packet.payload = payload;
        packet
    }

    fn response(code: ResponseType, payload: Vec<u8>) -> Packet {
        let mut packet = bare(code);
        packet.payload = payload;
        packet
    }

    fn with(mut packet: Packet, option: CoapOption, num: u32, more: bool, size: usize) -> Packet {
        let size = BlockSize::ALL.into_iter().find(|s| s.bytes() == size);
        let size = size.unwrap();
        Block { num, more, size }.write(&mut packet, option);
        packet
    }

    /// The method or the code of a message, and its block options as RFC 7959, section 3,
    /// writes them.
    fn show(packet: &Packet) -> String {
        let mut text = match packet.header.code {
            MessageClass::Request(method) => format!("{method:?}"),
            _ => packet.header.get_code(),
        };
        for (name, option) in [(1, CoapOption::Block1), (2, CoapOption::Block2)] {
            if let Some(block) = Block::read(packet, option).unwrap() {
                let (more, size) = (u8::from(block.more), block.size.bytes());
                text += &format!(" {name}:{}/{more}/{size}", block.num);
            }
        }
        text
    }

    fn sent(transfers: &mut Transfers, now: Duration) -> Vec<Packet> {
        core::iter::from_fn(|| transfers.poll_transmit(now))
            .map(|datagram| Packet::from_bytes(&datagram).unwrap())
            .collect()
    }

    fn only(transfers: &mut Transfers) -> Packet {
        let mut packets = sent(transfers, START);
        assert_eq!(packets.len(), 1);
        packets.remove(0)
    }

    fn events(transfers: &mut Transfers) -> Vec<Event> {
        core::iter::from_fn(|| transfers.poll_event()).collect()
    }

    fn receive(transfers: &mut Transfers, packet: &Packet) {
        transfers.receive(&packet.to_bytes().unwrap(), START);
    }

    /// A request received, the only event.
    fn asked(transfers: &mut Transfers) -> Packet {
        match &events(transfers)[..] {
            [Event::Request(request)] => request.clone(),
            other => panic!("{other:?}"),
        }
    }

    /// A response received, the only event.
    fn answered(transfers: &mut Transfers) -> Packet {
        match &events(transfers)[..] {
            [Event::Response(response)] => response.clone(),
            other => panic!("{other:?}"),
        }
    }

    fn empty(kind: MessageType, id: u16) -> Packet {
        let mut packet = Packet::new();
        packet.header.code = MessageClass::Empty;
        packet.header.set_type(kind);
        packet.header.message_id = id;
        packet
    }

    /// Gives a message with this ID from a hand-made client, and returns the only answer.
    fn ask(server: &mut Transfers, mut packet: Packet, id: u16) -> Packet {
        packet.header.message_id = id;
        receive(server, &packet);
        only(server)
    }

    /// Answers the message sent last, as a hand-made server.
    fn answer(client: &mut Transfers, to: &Packet, mut packet: Packet) {
        packet.header.set_type(MessageType::Acknowledgement);
        packet.header.message_id = to.header.message_id;
        packet.set_token(to.get_token().to_vec());
        receive(client, &packet);
    }

    /// Two peers, and what crosses between them.
    struct Pair {
        client: Transfers,
        server: Transfers,
        now: Duration,
        log: Vec<String>,
        /// The requests the server was given.
        requests: Vec<Packet>,
        /// Which datagrams, counted from 0, are lost.
        lost: Vec<usize>,
        count: usize,
        /// The most bytes that a datagram may have, and what the longest had.
        limit: usize,
        longest: usize,
    }

    impl Pair {
        fn new(client: Params, server: Params) -> Self {
            Self {
                client: Transfers::new(client, 1),
                server: Transfers::new(server, 2),
                now: START,
                log: vec![],
                requests: vec![],
                lost: vec![],
                count: 0,
                limit: exchange::MAX_MESSAGE,
                longest: 0,
            }
        }

        /// Until there is nothing more to send. The server answers each request with
        /// `respond`.
        fn run(&mut self, respond: impl Fn(&Packet) -> Packet) -> Vec<Event> {
            let mut happened = vec![];
            loop {
                let mut idle = true;
                while let Some(datagram) = self.client.poll_transmit(self.now) {
                    idle = false;
                    self.carry(&datagram, true);
                }
                while let Some(event) = self.server.poll_event() {
                    if let Event::Request(request) = event {
                        let response = respond(&request);
                        self.server.respond(&request, response).unwrap();
                        self.requests.push(request);
                    }
                }
                while let Some(datagram) = self.server.poll_transmit(self.now) {
                    idle = false;
                    self.carry(&datagram, false);
                }
                happened.extend(events(&mut self.client));
                if idle {
                    match self.client.exchanges.poll_timeout() {
                        Some(timeout) => {
                            self.now = timeout;
                            self.client.handle_timeout(timeout);
                        }
                        None => return happened,
                    }
                }
            }
        }

        fn carry(&mut self, datagram: &[u8], to_server: bool) {
            // RFC 7252, section 4.6.
            assert!(datagram.len() <= self.limit, "{}", datagram.len());
            self.longest = self.longest.max(datagram.len());
            let lost = self.lost.contains(&self.count);
            self.count += 1;
            let text = show(&Packet::from_bytes(datagram).unwrap());
            self.log
                .push(if lost { format!("lost {text}") } else { text });
            if !lost && to_server {
                self.server.receive(datagram, self.now);
            } else if !lost {
                self.client.receive(datagram, self.now);
            }
        }

        fn get(&mut self, length: usize) {
            let get = request(RequestType::Get, "status", vec![]);
            let id = self.client.send(get).unwrap();
            let happened = self.run(|_| response(ResponseType::Content, body(length)));
            let [Event::Response(response)] = &happened[..] else {
                panic!("{id}: {happened:?}");
            };
            assert_eq!(response.payload, body(length));
            assert_eq!(show(response), "2.05");
            assert_eq!(response.get_token(), b"status");
            assert_eq!(self.requests.len(), 1);
            assert!(self.client.requests.is_empty() && self.server.kept.is_empty());
        }
    }

    #[test]
    fn a_get_in_blocks_goes_as_in_figure_2() {
        let mut pair = Pair::new(params(BlockSize::B1024), params(BlockSize::B128));
        pair.get(300);
        assert_eq!(
            pair.log,
            [
                "Get",
                "2.05 2:0/1/128",
                "Get 2:1/0/128",
                "2.05 2:1/1/128",
                "Get 2:2/0/128",
                "2.05 2:2/0/128",
            ]
        );
    }

    #[test]
    fn a_get_with_early_negotiation_goes_as_in_figure_3() {
        let client = Params {
            negotiate_early: true,
            ..params(BlockSize::B64)
        };
        let mut pair = Pair::new(client, params(BlockSize::B1024));
        pair.get(350);
        let mut expected = vec![];
        for num in 0..6 {
            expected.push(format!("Get 2:{num}/0/64"));
            expected.push(format!("2.05 2:{num}/{}/64", u8::from(num < 5)));
        }
        assert_eq!(pair.log, expected);
    }

    #[test]
    fn a_get_with_late_negotiation_goes_as_in_figure_4() {
        let mut pair = Pair::new(params(BlockSize::B64), params(BlockSize::B128));
        pair.get(350);
        assert_eq!(
            pair.log,
            [
                "Get",
                "2.05 2:0/1/128",
                "Get 2:2/0/64",
                "2.05 2:2/1/64",
                "Get 2:3/0/64",
                "2.05 2:3/1/64",
                "Get 2:4/0/64",
                "2.05 2:4/1/64",
                "Get 2:5/0/64",
                "2.05 2:5/0/64",
            ]
        );
    }

    #[test]
    fn lost_messages_are_sent_again_as_in_figures_5_and_6() {
        let mut pair = Pair::new(params(BlockSize::B64), params(BlockSize::B128));
        pair.lost = vec![2];
        pair.get(350);
        assert_eq!(
            pair.log[2..5],
            ["lost Get 2:2/0/64", "Get 2:2/0/64", "2.05 2:2/1/64"]
        );

        let mut pair = Pair::new(params(BlockSize::B64), params(BlockSize::B128));
        pair.lost = vec![3];
        pair.get(350);
        assert_eq!(
            pair.log[2..6],
            [
                "Get 2:2/0/64",
                "lost 2.05 2:2/1/64",
                "Get 2:2/0/64",
                "2.05 2:2/1/64",
            ]
        );
    }

    #[test]
    fn a_put_in_blocks_goes_as_in_figure_7() {
        let mut pair = Pair::new(params(BlockSize::B128), params(BlockSize::B1024));
        let mut put = request(RequestType::Put, "options", body(300));
        put.add_option(CoapOption::ContentFormat, vec![42]);
        pair.client.send(put.clone()).unwrap();
        let happened = pair.run(|_| bare(ResponseType::Changed));
        assert!(matches!(&happened[..], [Event::Response(r)] if show(r) == "2.04"));
        assert_eq!(
            pair.log,
            [
                "Put 1:0/1/128",
                "2.31 1:0/1/128",
                "Put 1:1/1/128",
                "2.31 1:1/1/128",
                "Put 1:2/0/128",
                "2.04 1:2/0/128",
            ]
        );
        let [received] = &mut pair.requests[..] else {
            panic!("not one request");
        };
        received.header.message_id = 0;
        assert_eq!(*received, put);
    }

    #[test]
    fn a_put_to_a_stateless_server_goes_as_in_figure_8() {
        let mut client = transfers(BlockSize::B128);
        let put = request(RequestType::Put, "options", body(300));
        client.send(put).unwrap();
        for (num, more) in [(0, true), (1, true), (2, false)] {
            assert!(events(&mut client).is_empty());
            let block = only(&mut client);
            let expected = format!("Put 1:{num}/{}/128", u8::from(more));
            assert_eq!(show(&block), expected);
            let changed = bare(ResponseType::Changed);
            answer(
                &mut client,
                &block,
                with(changed, CoapOption::Block1, num, false, 128),
            );
        }
        assert_eq!(show(&answered(&mut client)), "2.04");
    }

    #[test]
    fn a_put_with_a_smaller_size_negotiated_goes_as_in_figure_9() {
        let mut pair = Pair::new(params(BlockSize::B128), params(BlockSize::B32));
        let put = request(RequestType::Put, "options", body(200));
        pair.client.send(put).unwrap();
        pair.run(|_| bare(ResponseType::Changed));
        assert_eq!(
            pair.log,
            [
                "Put 1:0/1/128",
                "2.31 1:0/1/32",
                "Put 1:4/1/32",
                "2.31 1:4/1/32",
                "Put 1:5/1/32",
                "2.31 1:5/1/32",
                "Put 1:6/0/32",
                "2.04 1:6/0/32",
            ]
        );
        assert_eq!(pair.requests[0].payload, body(200));
    }

    #[test]
    fn a_post_with_both_goes_as_in_figure_10() {
        let mut pair = Pair::new(params(BlockSize::B128), params(BlockSize::B128));
        let post = request(RequestType::Post, "soap", body(300));
        pair.client.send(post).unwrap();
        let happened = pair.run(|_| response(ResponseType::Changed, body(500)));
        assert!(matches!(&happened[..], [Event::Response(r)] if r.payload == body(500)));
        assert_eq!(
            pair.log,
            [
                "Post 1:0/1/128",
                "2.31 1:0/1/128",
                "Post 1:1/1/128",
                "2.31 1:1/1/128",
                "Post 1:2/0/128",
                "2.04 1:2/0/128 2:0/1/128",
                "Post 2:1/0/128",
                "2.04 2:1/1/128",
                "Post 2:2/0/128",
                "2.04 2:2/1/128",
                "Post 2:3/0/128",
                "2.04 2:3/0/128",
            ]
        );
        assert_eq!(pair.requests.len(), 1);
        assert_eq!(pair.requests[0].payload, body(300));
    }

    #[test]
    fn a_post_with_both_and_early_negotiation_is_answered_as_in_figure_11() {
        let mut server = transfers(BlockSize::B1024);
        let post = |num: usize| {
            let block = body(300).chunks(128).nth(num).unwrap().to_vec();
            let post = request(RequestType::Post, "soap", block);
            with(post, CoapOption::Block1, num as u32, num < 2, 128)
        };
        assert_eq!(show(&ask(&mut server, post(0), 1)), "2.31 1:0/1/128");
        assert_eq!(show(&ask(&mut server, post(1), 2)), "2.31 1:1/1/128");
        let mut last = with(post(2), CoapOption::Block2, 0, false, 64);
        last.header.message_id = 3;
        receive(&mut server, &last);
        let whole = asked(&mut server);
        assert_eq!((show(&whole), &whole.payload), ("Post".into(), &body(300)));
        let changed = response(ResponseType::Changed, body(250));
        server.respond(&whole, changed).unwrap();
        assert_eq!(show(&only(&mut server)), "2.04 1:2/0/128 2:0/1/64");
        for (num, expected) in [(1, "2.04 2:1/1/64"), (2, "2.04 2:2/1/64")] {
            let next = request(RequestType::Post, "soap", vec![]);
            let next = with(next, CoapOption::Block2, num, false, 64);
            assert_eq!(show(&ask(&mut server, next, 3 + num as u16)), expected);
        }
        let next = request(RequestType::Post, "soap", vec![]);
        let next = with(next, CoapOption::Block2, 3, false, 64);
        let last = ask(&mut server, next, 6);
        assert_eq!(show(&last), "2.04 2:3/0/64");
        assert_eq!(last.payload, body(250)[192..]);
    }

    #[test]
    fn a_response_has_the_smallest_blocks_that_any_block_of_the_request_asked_for() {
        for (asked_for, expected) in [
            ([Some(32), None, None], 32),
            ([None, Some(16), None], 16),
            ([Some(16), None, Some(64)], 16),
            ([Some(64), None, Some(32)], 32),
            ([None, None, None], 128),
        ] {
            let mut server = transfers(BlockSize::B128);
            for (num, size) in asked_for.into_iter().enumerate() {
                let part = request(RequestType::Post, "a", body(16));
                let mut part = with(part, CoapOption::Block1, num as u32, num < 2, 16);
                if let Some(size) = size {
                    part = with(part, CoapOption::Block2, 0, false, size);
                }
                part.header.message_id = num as u16;
                receive(&mut server, &part);
                if num < 2 {
                    let next = format!("2.31 1:{num}/1/16");
                    assert_eq!(show(&only(&mut server)), next);
                }
            }
            let whole = asked(&mut server);
            let changed = response(ResponseType::Changed, body(300));
            server.respond(&whole, changed).unwrap();
            let expected = format!("2.04 1:2/0/16 2:0/1/{expected}");
            assert_eq!(show(&only(&mut server)), expected, "{asked_for:?}");
        }
    }

    #[test]
    fn early_negotiation_of_a_request_in_blocks_is_on_its_last() {
        let early = Params {
            negotiate_early: true,
            ..params(BlockSize::B64)
        };
        let mut pair = Pair::new(early, params(BlockSize::B1024));
        let post = request(RequestType::Post, "soap", body(100));
        pair.client.send(post).unwrap();
        // One that is not large, and not for content, does not need it.
        let post = request(RequestType::Post, "reboot", vec![]);
        pair.client.send(post).unwrap();
        pair.run(|_| bare(ResponseType::Changed));
        assert_eq!(pair.log[0], "Post 1:0/1/64");
        assert!(pair.log.contains(&"Post 1:1/0/64 2:0/0/64".into()));
        assert!(pair.log.contains(&"Post".into()));
    }

    #[test]
    fn the_first_block_says_the_size_of_the_body() {
        let mut client = transfers(BlockSize::B16);
        let mut put = request(RequestType::Put, "a", body(300));
        put.add_option(CoapOption::IfNoneMatch, vec![]);
        client.send(put).unwrap();
        let first = only(&mut client);
        assert_eq!(size_option(&first, CoapOption::Size1), Some(300));
        assert_eq!(first.get_option(CoapOption::Size1).unwrap().len(), 1);
        assert!(first.get_first_option(CoapOption::IfNoneMatch).is_some());
        answer(&mut client, &first, bare(ResponseType::Continue));
        let second = only(&mut client);
        assert_eq!(size_option(&second, CoapOption::Size1), None);
        assert!(second.get_first_option(CoapOption::IfNoneMatch).is_none());

        let mut server = transfers(BlockSize::B16);
        receive(&mut server, &request(RequestType::Get, "a", vec![]));
        let get = asked(&mut server);
        let content = response(ResponseType::Content, body(300));
        server.respond(&get, content).unwrap();
        let first = only(&mut server);
        assert_eq!(size_option(&first, CoapOption::Size2), Some(300));
        assert_eq!(first.get_option(CoapOption::Size2).unwrap().len(), 1);
    }

    #[test]
    fn a_body_of_one_block_is_sent_whole() {
        let mut pair = Pair::new(params(BlockSize::B64), params(BlockSize::B64));
        let post = request(RequestType::Post, "a", body(64));
        pair.client.send(post).unwrap();
        let happened = pair.run(|_| response(ResponseType::Changed, body(64)));
        assert_eq!(pair.log, ["Post", "2.04"]);
        assert_eq!(pair.requests[0].payload, body(64));
        assert!(matches!(&happened[..], [Event::Response(r)] if r.payload == body(64)));
    }

    #[test]
    fn the_size_may_get_smaller_at_any_block() {
        let mut client = transfers(BlockSize::B128);
        let put = request(RequestType::Put, "a", body(300));
        client.send(put).unwrap();
        let block = only(&mut client);
        let next = bare(ResponseType::Continue);
        let next = with(next, CoapOption::Block1, 0, true, 128);
        answer(&mut client, &block, next);
        let block = only(&mut client);
        assert_eq!(show(&block), "Put 1:1/1/128");
        let next = bare(ResponseType::Continue);
        let next = with(next, CoapOption::Block1, 1, true, 16);
        answer(&mut client, &block, next);
        let block = only(&mut client);
        assert_eq!(show(&block), "Put 1:16/1/16");
        assert_eq!(block.payload, body(300)[256..272]);

        // As the receiver of a request.
        let mut server = transfers(BlockSize::B1024);
        let put = |from: usize, to: usize, size: usize| {
            let put = request(RequestType::Put, "a", body(300)[from..to].to_vec());
            let num = (from / size) as u32;
            with(put, CoapOption::Block1, num, to < 300, size)
        };
        assert_eq!(
            show(&ask(&mut server, put(0, 256, 256), 1)),
            "2.31 1:0/1/256"
        );
        assert_eq!(
            show(&ask(&mut server, put(256, 288, 32), 2)),
            "2.31 1:8/1/32"
        );
        receive(&mut server, &put(288, 300, 32));
        assert_eq!(asked(&mut server).payload, body(300));

        // As the receiver of a response: the server answers with less than it was asked for.
        let mut client = transfers(BlockSize::B128);
        client.send(request(RequestType::Get, "a", vec![])).unwrap();
        for (from, to, size, asks) in [
            (0, 128, 128, "Get"),
            (128, 160, 32, "Get 2:1/0/128"),
            (160, 170, 32, "Get 2:5/0/32"),
        ] {
            let get = only(&mut client);
            assert_eq!(show(&get), asks);
            let content = response(ResponseType::Content, body(170)[from..to].to_vec());
            let num = (from / size) as u32;
            let content = with(content, CoapOption::Block2, num, to < 170, size);
            answer(&mut client, &get, content);
        }
        assert_eq!(answered(&mut client).payload, body(170));

        // As the sender of a response.
        let mut server = transfers(BlockSize::B1024);
        let get = |num, size| {
            let get = request(RequestType::Get, "a", vec![]);
            with(get, CoapOption::Block2, num, false, size)
        };
        receive(&mut server, &get(0, 128));
        let whole = asked(&mut server);
        let content = response(ResponseType::Content, body(300));
        server.respond(&whole, content).unwrap();
        assert_eq!(show(&only(&mut server)), "2.05 2:0/1/128");
        let block = ask(&mut server, get(4, 32), 9);
        assert_eq!(show(&block), "2.05 2:4/1/32");
        assert_eq!(block.payload, body(300)[128..160]);
    }

    #[test]
    fn a_refusal_with_a_smaller_size_starts_the_request_again_with_it() {
        let mut client = transfers(BlockSize::B128);
        let refusal = |size| {
            let refusal = bare(ResponseType::RequestEntityTooLarge);
            with(refusal, CoapOption::Block1, 0, true, size)
        };
        // Sent whole at first.
        let put = request(RequestType::Put, "a", body(100));
        client.send(put).unwrap();
        let block = only(&mut client);
        assert_eq!(show(&block), "Put");
        answer(&mut client, &block, refusal(64));
        let block = only(&mut client);
        assert_eq!(show(&block), "Put 1:0/1/64");
        assert_eq!(size_option(&block, CoapOption::Size1), Some(100));
        // The same size is no reason to try again.
        answer(&mut client, &block, refusal(64));
        assert_eq!(show(&answered(&mut client)), "4.13");
        assert!(sent(&mut client, START).is_empty());

        // Nor is a smaller one when the whole is too large.
        let put = request(RequestType::Put, "a", body(100));
        client.send(put).unwrap();
        let block = only(&mut client);
        let mut refusal = refusal(64);
        set_size_option(&mut refusal, CoapOption::Size1, 99);
        answer(&mut client, &block, refusal);
        let response = answered(&mut client);
        assert_eq!(size_option(&response, CoapOption::Size1), Some(99));
    }

    #[test]
    fn an_error_ends_a_request_in_blocks() {
        let mut client = transfers(BlockSize::B16);
        client
            .send(request(RequestType::Put, "a", body(40)))
            .unwrap();
        let block = only(&mut client);
        let incomplete = bare(ResponseType::RequestEntityIncomplete);
        answer(&mut client, &block, incomplete);
        assert_eq!(show(&answered(&mut client)), "4.08");
        assert!(sent(&mut client, START).is_empty());
        // The token and the path are free again.
        client
            .send(request(RequestType::Put, "a", body(40)))
            .unwrap();
    }

    #[test]
    fn a_request_out_of_sequence_is_incomplete_and_can_start_again() {
        let mut server = transfers(BlockSize::B16);
        let put = |num: u32, more| {
            let put = request(RequestType::Put, "a", vec![num as u8; 16]);
            with(put, CoapOption::Block1, num, more, 16)
        };
        // Never begun.
        assert_eq!(show(&ask(&mut server, put(1, true), 1)), "4.08");
        // A block is missing.
        assert_eq!(show(&ask(&mut server, put(0, true), 2)), "2.31 1:0/1/16");
        assert_eq!(show(&ask(&mut server, put(2, false), 3)), "4.08");
        // The first block again, in the middle.
        assert_eq!(show(&ask(&mut server, put(0, true), 4)), "2.31 1:0/1/16");
        assert_eq!(show(&ask(&mut server, put(1, true), 5)), "2.31 1:1/1/16");
        assert_eq!(show(&ask(&mut server, put(0, true), 6)), "2.31 1:0/1/16");
        receive(&mut server, &put(1, false));
        let whole = asked(&mut server);
        assert_eq!(whole.payload, [[0; 16], [1; 16]].concat());
        // It has the ID of the last message, which the response is for.
        assert_eq!(whole.header.message_id, 0);
    }

    #[test]
    fn the_more_bit_of_a_request_for_a_block_is_ignored() {
        let mut server = transfers(BlockSize::B16);
        let get = |num| {
            let get = request(RequestType::Get, "a", vec![]);
            with(get, CoapOption::Block2, num, true, 16)
        };
        receive(&mut server, &get(0));
        let whole = asked(&mut server);
        let content = response(ResponseType::Content, body(40));
        server.respond(&whole, content).unwrap();
        assert_eq!(show(&only(&mut server)), "2.05 2:0/1/16");
        for (num, expected) in [(1, "2.05 2:1/1/16"), (2, "2.05 2:2/0/16")] {
            let block = ask(&mut server, get(num), num as u16);
            assert_eq!(show(&block), expected);
            let start = num as usize * 16;
            assert_eq!(block.payload, body(40)[start..40.min(start + 16)]);
        }
    }

    #[test]
    fn a_block_that_is_not_the_last_is_answered_with_continue_and_nothing_else() {
        let mut server = transfers(BlockSize::B16);
        let put = request(RequestType::Put, "a", body(16));
        let put = with(put, CoapOption::Block1, 0, true, 16);
        // Also when the peer says how it wants the blocks of the response.
        let answer = ask(&mut server, with(put, CoapOption::Block2, 0, false, 16), 1);
        assert_eq!(show(&answer), "2.31 1:0/1/16");
        assert!(answer.payload.is_empty());
        assert_eq!(answer.options().count(), 1);
        // Nothing is done with it yet.
        assert!(events(&mut server).is_empty());
    }

    #[test]
    fn a_transfer_ends_with_its_last_block_whatever_its_size_was_said_to_be() {
        for said in [1, 40, 1000] {
            let mut server = transfers(BlockSize::B16);
            let put = |num: usize| {
                let end = 40.min(num * 16 + 16);
                let put = request(RequestType::Put, "a", body(40)[num * 16..end].to_vec());
                let mut put = with(put, CoapOption::Block1, num as u32, num < 2, 16);
                set_size_option(&mut put, CoapOption::Size1, said);
                put
            };
            for num in [0, 1] {
                let next = ask(&mut server, put(num), num as u16 + 1);
                assert_eq!(next.header.get_code(), "2.31", "{said}");
            }
            receive(&mut server, &put(2));
            assert_eq!(asked(&mut server).payload, body(40));

            let mut client = transfers(BlockSize::B16);
            client.send(request(RequestType::Get, "a", vec![])).unwrap();
            for num in 0..3 {
                assert!(events(&mut client).is_empty());
                let get = only(&mut client);
                let end = 40.min(num * 16 + 16);
                let content = body(40)[num * 16..end].to_vec();
                let content = response(ResponseType::Content, content);
                let mut content = with(content, CoapOption::Block2, num as u32, num < 2, 16);
                set_size_option(&mut content, CoapOption::Size2, said);
                answer(&mut client, &get, content);
            }
            assert_eq!(answered(&mut client).payload, body(40));
        }
    }

    #[test]
    fn the_rest_of_a_response_is_asked_for_with_the_options_of_the_request() {
        let mut client = transfers(BlockSize::B16);
        let mut post = request(RequestType::Post, "a", body(5));
        post.add_option(CoapOption::UriQuery, b"b=1".to_vec());
        post.add_option(CoapOption::ContentFormat, vec![42]);
        post.add_option(CoapOption::Accept, vec![110]);
        client.send(post.clone()).unwrap();
        for num in 0..2 {
            let asks = only(&mut client);
            for option in [
                CoapOption::UriPath,
                CoapOption::UriQuery,
                CoapOption::ContentFormat,
                CoapOption::Accept,
            ] {
                assert_eq!(asks.get_option(option), post.get_option(option), "{num}");
            }
            // The body was sent with the first (RFC 7959, section 3.3).
            assert_eq!(asks.payload.len(), if num == 0 { 5 } else { 0 });
            let content = response(ResponseType::Changed, body(16));
            let content = with(content, CoapOption::Block2, num, num == 0, 16);
            answer(&mut client, &asks, content);
        }
        answered(&mut client);
    }

    #[test]
    fn each_block_says_the_format_of_the_whole() {
        let mut client = transfers(BlockSize::B16);
        let mut server = transfers(BlockSize::B16);
        let mut post = request(RequestType::Post, "a", body(40));
        post.add_option(CoapOption::ContentFormat, vec![42]);
        client.send(post).unwrap();
        let format = |packet: &Packet| packet.get_first_option(CoapOption::ContentFormat).cloned();
        let mut responses = 0;
        while responses < 3 {
            let block = only(&mut client);
            assert_eq!(format(&block), Some(vec![42]));
            receive(&mut server, &block);
            for event in events(&mut server) {
                if let Event::Request(whole) = event {
                    let mut content = response(ResponseType::Changed, body(40));
                    content.add_option(CoapOption::ContentFormat, vec![60]);
                    server.respond(&whole, content).unwrap();
                }
            }
            let answer = only(&mut server);
            if answer.header.get_code() != "2.31" {
                assert_eq!(format(&answer), Some(vec![60]));
                responses += 1;
            }
            receive(&mut client, &answer);
        }
        assert_eq!(answered(&mut client).payload, body(40));
    }

    #[test]
    fn the_blocks_of_several_transfers_are_not_outstanding_together() {
        let mut client = transfers(BlockSize::B16);
        for path in ["a", "b"] {
            let put = request(RequestType::Put, path, body(40));
            client.send(put).unwrap();
        }
        let mut blocks = 0;
        // Each that is sent waits for the answer to the one before.
        while let [block] = &sent(&mut client, START)[..] {
            blocks += 1;
            let code = match blocks {
                5.. => ResponseType::Changed,
                _ => ResponseType::Continue,
            };
            answer(&mut client, block, bare(code));
        }
        assert_eq!(blocks, 6);
        assert_eq!(events(&mut client).len(), 2);
        assert!(client.requests.is_empty());
    }

    #[test]
    fn blocks_to_a_peer_that_does_not_respond_wait_as_any_request() {
        // RFC 7252, section 4.7. The peer responds to the first block, and then only acknowledges.
        let mut client = transfers(BlockSize::B512);
        for path in ["a", "b", "c", "d", "e", "f"] {
            client
                .send(request(RequestType::Put, path, body(4000)))
                .unwrap();
        }
        let first = &sent(&mut client, START)[0];
        answer(&mut client, first, bare(ResponseType::Continue));
        let (mut now, mut bytes) = (START, 0);
        while now <= START + Duration::from_secs(1500) {
            for packet in sent(&mut client, now) {
                bytes += packet.to_bytes().unwrap().len();
                let mut acknowledgement = Packet::new();
                let header = &mut acknowledgement.header;
                header.set_type(MessageType::Acknowledgement);
                header.code = MessageClass::Empty;
                header.message_id = packet.header.message_id;
                client.receive(&acknowledgement.to_bytes().unwrap(), now);
            }
            now += Duration::from_secs(1);
            client.handle_timeout(now);
        }
        assert!((1000..1500 + 247 + 550).contains(&bytes), "{bytes}");
    }

    #[test]
    fn blocks_with_another_content_format_are_not_joined() {
        let mut server = transfers(BlockSize::B16);
        let put = |num, more, format| {
            let mut put = request(RequestType::Put, "a", body(16));
            put.add_option(CoapOption::ContentFormat, vec![format]);
            with(put, CoapOption::Block1, num, more, 16)
        };
        ask(&mut server, put(0, true, 42), 1);
        assert_eq!(show(&ask(&mut server, put(1, false, 43), 2)), "4.08");
        assert!(server.uploads.is_empty());
    }

    #[test]
    fn a_block_that_does_not_say_its_format_is_of_the_one_before() {
        let mut server = transfers(BlockSize::B16);
        let mut first = request(RequestType::Put, "a", body(16));
        first.add_option(CoapOption::ContentFormat, vec![42]);
        ask(&mut server, with(first, CoapOption::Block1, 0, true, 16), 1);
        let last = request(RequestType::Put, "a", body(16));
        receive(&mut server, &with(last, CoapOption::Block1, 1, false, 16));
        let whole = asked(&mut server);
        assert_eq!(whole.payload, body(16).repeat(2));
        let format = whole.get_first_option(CoapOption::ContentFormat);
        assert_eq!(format, Some(&vec![42]));

        // When only a later one says it, the whole has none.
        let first = request(RequestType::Put, "b", body(16));
        ask(&mut server, with(first, CoapOption::Block1, 0, true, 16), 2);
        let mut last = request(RequestType::Put, "b", body(16));
        last.header.message_id = 3;
        last.add_option(CoapOption::ContentFormat, vec![42]);
        receive(&mut server, &with(last, CoapOption::Block1, 1, false, 16));
        let whole = asked(&mut server);
        assert_eq!(whole.payload, body(16).repeat(2));
        assert_eq!(whole.get_first_option(CoapOption::ContentFormat), None);
    }

    #[test]
    fn requests_to_different_paths_can_be_interleaved() {
        let mut server = transfers(BlockSize::B16);
        let put = |path: &str, num, more| {
            let put = request(RequestType::Put, path, path.as_bytes().repeat(16));
            with(put, CoapOption::Block1, num, more, 16)
        };
        ask(&mut server, put("a", 0, true), 1);
        ask(&mut server, put("b", 0, true), 2);
        ask(&mut server, put("a", 1, true), 3);
        for (path, num, length) in [("b", 1, 32), ("a", 2, 48)] {
            let mut last = put(path, num, false);
            last.header.message_id = 10 + num as u16;
            receive(&mut server, &last);
            assert_eq!(asked(&mut server).payload, path.repeat(length).as_bytes());
        }

        // Both ends at once, in both directions.
        let mut pair = Pair::new(params(BlockSize::B16), params(BlockSize::B16));
        for path in ["a", "b", "c"] {
            let post = request(RequestType::Post, path, path.repeat(50).into_bytes());
            pair.client.send(post).unwrap();
        }
        let happened = pair.run(|request| response(ResponseType::Changed, request.payload.clone()));
        assert_eq!(happened.len(), 3);
        for event in happened {
            let Event::Response(response) = event else {
                panic!("{event:?}");
            };
            assert_eq!(response.payload, response.get_token().repeat(50));
        }
        assert_eq!(pair.requests.len(), 3);
    }

    #[test]
    fn a_second_large_request_to_the_same_path_has_to_wait() {
        let mut client = transfers(BlockSize::B16);
        let put = |token: &[u8], length| {
            let mut put = request(RequestType::Put, "a", body(length));
            put.set_token(token.to_vec());
            put
        };
        client.send(put(b"1", 20)).unwrap();
        assert_eq!(client.send(put(b"1", 5)), Err(SendError::TokenInUse));
        assert_eq!(client.send(put(b"2", 20)), Err(SendError::InProgress));
        let mut post = put(b"2", 20);
        post.header.code = MessageClass::Request(RequestType::Post);
        assert_eq!(client.send(post), Err(SendError::InProgress));
        // Also a small one, as it would end the other at the peer. A GET would not.
        assert_eq!(client.send(put(b"2", 5)), Err(SendError::InProgress));
        let mut get = request(RequestType::Get, "a", vec![]);
        get.set_token(b"4".to_vec());
        client.send(get).unwrap();
        client.forget(b"1");
        client.send(put(b"2", 5)).unwrap();
        client.send(put(b"3", 20)).unwrap();
    }

    #[test]
    fn a_new_body_ends_one_to_the_same_resource_that_is_not_whole() {
        let begin = || {
            let mut server = transfers(BlockSize::B16);
            for (num, path) in ["a", "b"].iter().enumerate() {
                let put = with(
                    request(RequestType::Put, path, body(16)),
                    CoapOption::Block1,
                    0,
                    true,
                    16,
                );
                let next = ask(&mut server, put, num as u16 + 1);
                assert_eq!(show(&next), "2.31 1:0/1/16");
            }
            server
        };
        let last = |path| {
            let put = request(RequestType::Put, path, body(5));
            with(put, CoapOption::Block1, 1, false, 16)
        };
        let numbered = |mut packet: Packet, id| {
            packet.header.message_id = id;
            packet
        };
        let small = |method| request(method, "a", body(5));
        let block = |packet| with(packet, CoapOption::Block1, 0, true, 16);
        let mut other_format = request(RequestType::Put, "a", body(16));
        other_format.add_option(CoapOption::Accept, vec![1]);
        for new in [
            small(RequestType::Put),
            small(RequestType::Post),
            small(RequestType::Delete),
            block(request(RequestType::Post, "a", body(16))),
            block(other_format),
        ] {
            let mut server = begin();
            receive(&mut server, &numbered(new.clone(), 7));
            events(&mut server);
            sent(&mut server, START);
            // What comes late of the old one does not have it done.
            assert_eq!(show(&ask(&mut server, last("a"), 9)), "4.08", "{new:?}");
            assert!(events(&mut server).is_empty());
            // One to another resource goes on.
            receive(&mut server, &numbered(last("b"), 10));
            assert_eq!(asked(&mut server).payload.len(), 21);
        }
        // To read it is no new body, nor is what has another query to the same resource.
        let mut query = small(RequestType::Put);
        query.add_option(CoapOption::UriQuery, b"pmin=1".to_vec());
        for other in [small(RequestType::Get), query] {
            let mut server = begin();
            receive(&mut server, &numbered(other, 7));
            events(&mut server);
            receive(&mut server, &numbered(last("a"), 8));
            assert_eq!(asked(&mut server).payload.len(), 21);
        }
    }

    #[test]
    fn a_request_that_is_ignored_does_not_go_on_beside_a_newer_one_to_its_resource() {
        let mut server = transfers(BlockSize::B16);
        let block = |method, num, more| {
            let part = request(method, "a", body(16));
            with(part, CoapOption::Block1, num, more, 16)
        };
        ask(&mut server, block(RequestType::Put, 0, true), 1);
        let mut last = block(RequestType::Put, 1, false);
        last.header.message_id = 2;
        receive(&mut server, &last);
        let whole = asked(&mut server);
        ask(&mut server, block(RequestType::Post, 0, true), 3);
        server.ignore(&whole);
        assert_eq!(server.uploads.len(), 1);
        assert_eq!(show(&ask(&mut server, last, 2)), "4.08");
        receive(&mut server, &block(RequestType::Post, 1, false));
        assert_eq!(show(&asked(&mut server)), "Post");
    }

    #[test]
    fn a_response_that_acknowledges_another_block_fails() {
        for (num, size, is_good) in [(1, 0, true), (0, 0, false), (2, 0, false), (1, 7, false)] {
            let mut client = transfers(BlockSize::B16);
            let put = request(RequestType::Put, "a", body(40));
            client.send(put).unwrap();
            let first = only(&mut client);
            let next = bare(ResponseType::Continue);
            answer(
                &mut client,
                &first,
                with(next, CoapOption::Block1, 0, true, 16),
            );
            let second = only(&mut client);
            let mut next = bare(ResponseType::Continue);
            next.add_option(CoapOption::Block1, vec![num << 4 | 1 << 3 | size]);
            answer(&mut client, &second, next);
            let failed = events(&mut client);
            assert_eq!(failed.is_empty(), is_good, "{num} {size}: {failed:?}");
            if !is_good {
                assert!(matches!(failed[..], [Event::Failed(_, Failure::Invalid)]));
            }
        }
    }

    #[test]
    fn a_request_refused_whole_does_not_go_in_blocks_beside_another() {
        let mut params = params(BlockSize::B64);
        params.exchange.nstart = 2;
        let mut client = Transfers::new(params, 1);
        for token in [1, 2] {
            let mut put = request(RequestType::Put, "a", body(40));
            put.set_token(vec![token]);
            client.send(put).unwrap();
        }
        let messages = sent(&mut client, START);
        assert_eq!(messages.len(), 2);
        for message in &messages {
            let refusal = bare(ResponseType::RequestEntityTooLarge);
            let refusal = with(refusal, CoapOption::Block1, 0, true, 16);
            answer(&mut client, message, refusal);
        }
        // The first goes on, and the second gets the refusal.
        assert_eq!(show(&only(&mut client)), "Put 1:0/1/16");
        let refused = answered(&mut client);
        assert_eq!(
            (show(&refused), refused.get_token()),
            ("4.13".into(), &[2][..])
        );
    }

    #[test]
    fn a_response_that_changes_halfway_is_noticed() {
        let content = |num, more, tag: u8, format: u8| {
            let mut content = response(ResponseType::Content, body(16));
            content.add_option(CoapOption::ETag, vec![tag]);
            content.add_option(CoapOption::ContentFormat, vec![format]);
            with(content, CoapOption::Block2, num, more, 16)
        };
        for (tag, format) in [(2, 42), (1, 43)] {
            let mut client = transfers(BlockSize::B16);
            let id = client.send(request(RequestType::Get, "a", vec![])).unwrap();
            let get = only(&mut client);
            answer(&mut client, &get, content(0, true, 1, 42));
            let get = only(&mut client);
            answer(&mut client, &get, content(1, false, tag, format));
            assert_eq!(events(&mut client), [Event::Failed(id, Failure::Changed)]);
            assert!(client.requests.is_empty());
        }
    }

    #[test]
    fn a_block_with_a_tag_and_one_without_are_not_of_one_response() {
        for (first, second) in [(Some(1), None), (None, Some(1))] {
            let mut client = transfers(BlockSize::B16);
            let id = client.send(request(RequestType::Get, "a", vec![])).unwrap();
            for (num, tag) in [first, second].into_iter().enumerate() {
                let get = only(&mut client);
                let mut content = response(ResponseType::Content, body(16));
                if let Some(tag) = tag {
                    content.add_option(CoapOption::ETag, vec![tag]);
                }
                let content = with(content, CoapOption::Block2, num as u32, num == 0, 16);
                answer(&mut client, &get, content);
            }
            assert_eq!(events(&mut client), [Event::Failed(id, Failure::Changed)]);
        }
    }

    /// RFC 7959, section 2.10.
    #[test]
    fn each_block_says_anew_how_long_the_response_is_fresh() {
        for (last, expected) in [(Some(vec![20]), Some(vec![20])), (None, None)] {
            let mut client = transfers(BlockSize::B16);
            client.send(request(RequestType::Get, "a", vec![])).unwrap();
            for (num, more, max_age) in [(0, true, Some(vec![60])), (1, false, last)] {
                let get = only(&mut client);
                let mut content = response(ResponseType::Content, body(16));
                if let Some(max_age) = max_age {
                    content.add_option(CoapOption::MaxAge, max_age);
                }
                let content = with(content, CoapOption::Block2, num, more, 16);
                answer(&mut client, &get, content);
            }
            let [Event::Response(whole)] = &events(&mut client)[..] else {
                panic!("it is not whole");
            };
            let max_age = whole.get_first_option(CoapOption::MaxAge);
            assert_eq!(max_age, expected.as_ref());
        }
    }

    #[test]
    fn a_large_error_response_is_whole() {
        let mut pair = Pair::new(params(BlockSize::B16), params(BlockSize::B16));
        let get = request(RequestType::Get, "a", vec![]);
        pair.client.send(get).unwrap();
        let happened = pair.run(|_| response(ResponseType::BadRequest, body(40)));
        let [Event::Response(error)] = &happened[..] else {
            panic!("{happened:?}");
        };
        assert_eq!((show(error), &error.payload), ("4.00".into(), &body(40)));
    }

    #[test]
    fn an_error_halfway_is_the_response_and_fetched_whole() {
        let mut client = transfers(BlockSize::B16);
        client.send(request(RequestType::Get, "a", vec![])).unwrap();
        let get = only(&mut client);
        let content = response(ResponseType::Content, body(16));
        let content = with(content, CoapOption::Block2, 0, true, 16);
        answer(&mut client, &get, content);
        let error = response(ResponseType::InternalServerError, vec![1; 16]);
        let error = with(error, CoapOption::Block2, 0, true, 16);
        let get = only(&mut client);
        answer(&mut client, &get, error);
        let get = only(&mut client);
        assert_eq!(show(&get), "Get 2:1/0/16");
        let error = response(ResponseType::InternalServerError, vec![2; 4]);
        let error = with(error, CoapOption::Block2, 1, false, 16);
        answer(&mut client, &get, error);
        let error = answered(&mut client);
        assert_eq!(show(&error), "5.00");
        assert_eq!(error.payload, [&[1; 16][..], &[2; 4]].concat());
    }

    #[test]
    fn a_response_whose_rest_the_peer_no_longer_has_is_changed() {
        for (method, code) in [
            // It is shorter now, or was dropped.
            (RequestType::Get, ResponseType::BadRequest),
            (RequestType::Post, ResponseType::RequestEntityIncomplete),
        ] {
            let mut pair = Pair::new(params(BlockSize::B16), params(BlockSize::B16));
            let id = pair.client.send(request(method, "a", vec![])).unwrap();
            receive(&mut pair.server, &only(&mut pair.client));
            let asked = asked(&mut pair.server);
            let content = response(ResponseType::Content, body(40));
            pair.server.respond(&asked, content).unwrap();
            receive(&mut pair.client, &only(&mut pair.server));
            pair.server.kept.clear();
            let happened = pair.run(|_| response(ResponseType::Content, body(4)));
            assert_eq!(happened, [Event::Failed(id, Failure::Changed)], "{code:?}");
            assert!(pair.log.contains(&bare(code).header.get_code()));
        }
    }

    #[test]
    fn a_response_replaced_by_another_of_any_kind_is_changed() {
        let first = |code| with(response(code, body(16)), CoapOption::Block2, 0, true, 16);
        let later = |code| with(response(code, body(16)), CoapOption::Block2, 1, true, 16);
        let only = |code| with(response(code, body(4)), CoapOption::Block2, 0, false, 16);
        let (content, missing) = (ResponseType::Content, ResponseType::NotFound);
        for (first, second) in [
            // Another large one took the place of the first.
            (first(content), later(missing)),
            (first(missing), later(content)),
            // It fits in one block now.
            (first(content), response(content, body(4))),
            (first(content), only(content)),
            // The rest of an error is gone.
            (first(missing), bare(ResponseType::BadRequest)),
            (
                first(ResponseType::BadRequest),
                bare(ResponseType::BadRequest),
            ),
            // The same large error came again in place of its rest.
            (first(missing), first(missing)),
        ] {
            let mut client = transfers(BlockSize::B16);
            let id = client.send(request(RequestType::Get, "a", vec![])).unwrap();
            for block in [&first, &second] {
                let get = sent(&mut client, START).remove(0);
                answer(&mut client, &get, block.clone());
            }
            let expected = [Event::Failed(id, Failure::Changed)];
            assert_eq!(events(&mut client), expected, "{second:?}");
        }
    }

    #[test]
    fn a_stale_continue_is_not_the_response() {
        let mut client = transfers(BlockSize::B16);
        let mut put = request(RequestType::Put, "a", body(40));
        put.header.set_type(MessageType::NonConfirmable);
        let id = client.send(put).unwrap();
        // The first block is answered twice, and the second not at all.
        for number in 1..=3 {
            assert!(events(&mut client).is_empty());
            only(&mut client);
            let next = bare(ResponseType::Continue);
            let mut next = with(next, CoapOption::Block1, number / 2, true, 16);
            next.header.set_type(MessageType::NonConfirmable);
            next.header.message_id = number as u16;
            next.set_token(b"a".to_vec());
            receive(&mut client, &next);
        }
        assert_eq!(events(&mut client), [Event::Failed(id, Failure::Invalid)]);
        assert!(client.requests.is_empty());
    }

    #[test]
    fn two_large_responses_to_one_path_are_not_joined() {
        let mut pair = Pair::new(params(BlockSize::B16), params(BlockSize::B16));
        for token in [1, 2] {
            let mut post = request(RequestType::Post, "a", vec![]);
            post.set_token(vec![token]);
            pair.client.send(post).unwrap();
        }
        let happened = pair.run(|post| {
            let token = post.get_token()[0];
            response(ResponseType::Changed, vec![token; 40])
        });
        assert_eq!(happened.len(), 2);
        let mut whole = 0;
        for event in happened {
            match event {
                Event::Response(response) => {
                    assert_eq!(response.payload, [response.get_token()[0]; 40]);
                    whole += 1;
                }
                Event::Failed(_, Failure::Changed) => {}
                other => panic!("{other:?}"),
            }
        }
        assert!(whole > 0);
    }

    #[test]
    fn a_late_block_of_a_forgotten_request_is_not_joined_to_the_next() {
        let mut server = transfers(BlockSize::B16);
        // So that the next does not wait for the block that was given up.
        let mut params = params(BlockSize::B16);
        params.exchange.nstart = 2;
        let mut client = Transfers::new(params, 0x1234_5678);
        client
            .send(request(RequestType::Put, "a", vec![b'A'; 32]))
            .unwrap();
        receive(&mut server, &only(&mut client));
        receive(&mut client, &only(&mut server));
        let late = only(&mut client);
        client.forget(b"a");
        client
            .send(request(RequestType::Put, "a", vec![b'B'; 32]))
            .unwrap();
        receive(&mut server, &only(&mut client));
        let next = only(&mut server);
        // The one given up holds no memory.
        assert_eq!(server.uploads.len(), 1);
        receive(&mut server, &late);
        assert_eq!(show(&only(&mut server)), "4.08");
        receive(&mut client, &next);
        receive(&mut server, &only(&mut client));
        assert_eq!(asked(&mut server).payload, [b'B'; 32]);
    }

    #[test]
    fn a_request_in_blocks_has_a_tag_of_its_own_in_every_message() {
        let mut tags = vec![];
        let mut client = transfers(BlockSize::B16);
        for _ in 0..2 {
            let mut post = request(RequestType::Post, "a", body(20));
            // Not the caller's.
            post.add_option(REQUEST_TAG, vec![1]);
            client.send(post).unwrap();
            let mut messages = vec![];
            let created = response(ResponseType::Created, body(16));
            for answer_with in [
                bare(ResponseType::Continue),
                with(created.clone(), CoapOption::Block2, 0, true, 16),
                with(created, CoapOption::Block2, 1, false, 16),
            ] {
                let message = only(&mut client);
                answer(&mut client, &message, answer_with);
                messages.push(message);
            }
            answered(&mut client);
            assert_eq!(show(&messages[2]), "Post 2:1/0/16");
            let tag = messages[0].get_option(REQUEST_TAG).unwrap();
            assert_eq!(tag.len(), 1);
            assert!(
                messages
                    .iter()
                    .all(|m| m.get_option(REQUEST_TAG) == Some(tag))
            );
            tags.push(tag.clone());
        }
        assert_ne!(tags[0], tags[1]);

        // One sent whole needs none, until it has to go in blocks.
        client
            .send(request(RequestType::Put, "a", body(16)))
            .unwrap();
        assert_eq!(only(&mut client).get_option(REQUEST_TAG), None);
        let mut client = transfers(BlockSize::B64);
        client
            .send(request(RequestType::Put, "a", body(40)))
            .unwrap();
        let message = only(&mut client);
        let refusal = bare(ResponseType::RequestEntityTooLarge);
        let refusal = with(refusal, CoapOption::Block1, 0, true, 16);
        answer(&mut client, &message, refusal);
        assert!(only(&mut client).get_option(REQUEST_TAG).is_some());
    }

    #[test]
    fn the_last_block_of_an_ignored_request_brings_it_again() {
        let mut server = transfers(BlockSize::B16);
        let put = |num, more| {
            let mut put = request(RequestType::Put, "a", vec![num as u8; 16]);
            put.add_option(REQUEST_TAG, vec![9]);
            with(put, CoapOption::Block1, num, more, 16)
        };
        ask(&mut server, put(0, true), 1);
        for _ in 0..2 {
            let mut last = put(1, false);
            last.header.message_id = 2;
            receive(&mut server, &last);
            let whole = asked(&mut server);
            assert_eq!(whole.payload, [[0; 16], [1; 16]].concat());
            assert_eq!(whole.get_option(REQUEST_TAG), None);
            server.ignore(&whole);
            assert!(sent(&mut server, START).is_empty());
            assert_eq!(server.poll_timeout(), Some(START + IDLE));
        }
    }

    #[test]
    fn an_ignored_request_does_not_replace_or_add_to_the_transfers_open() {
        let put = |path: &str, num, byte| {
            let put = request(RequestType::Put, path, vec![byte; 16]);
            with(put, CoapOption::Block1, num, num == 0, 16)
        };
        // Sent again from the start before the first is ignored.
        let mut server = transfers(BlockSize::B16);
        ask(&mut server, put("a", 0, 1), 1);
        receive(&mut server, &put("a", 1, 1));
        let old = asked(&mut server);
        ask(&mut server, put("a", 0, 2), 2);
        server.ignore(&old);
        assert_eq!(server.uploads.len(), 1);
        let mut last = put("a", 1, 2);
        last.header.message_id = 3;
        receive(&mut server, &last);
        assert_eq!(asked(&mut server).payload, [2; 32]);

        // The others took its place.
        let mut server = transfers(BlockSize::B16);
        ask(&mut server, put("a", 0, 1), 1);
        receive(&mut server, &put("a", 1, 1));
        let old = asked(&mut server);
        for (path, id) in [("b", 2), ("c", 3), ("d", 4), ("e", 5)] {
            ask(&mut server, put(path, 0, 1), id);
        }
        server.ignore(&old);
        assert_eq!(server.uploads.len(), 4);
        assert!(
            server
                .uploads
                .iter()
                .all(|upload| upload.key != Key::of(&old))
        );
    }

    #[test]
    fn a_reset_for_an_earlier_block_does_not_end_the_request() {
        let mut client = transfers(BlockSize::B16);
        let mut put = request(RequestType::Put, "a", body(20));
        put.header.set_type(MessageType::NonConfirmable);
        let id = client.send(put).unwrap();
        only(&mut client);
        let reply = |code, id| {
            let mut reply = bare(code);
            reply.header.set_type(MessageType::NonConfirmable);
            reply.header.message_id = id;
            reply.set_token(b"a".to_vec());
            reply
        };
        receive(&mut client, &reply(ResponseType::Continue, 1));
        only(&mut client);
        receive(&mut client, &empty(MessageType::Reset, id));
        assert!(events(&mut client).is_empty());
        receive(&mut client, &reply(ResponseType::Changed, 2));
        assert_eq!(show(&answered(&mut client)), "2.04");
    }

    #[test]
    fn a_large_response_has_an_etag_of_its_body() {
        let tag = |payload: Vec<u8>, own: Option<u8>| {
            let mut server = transfers(BlockSize::B16);
            receive(&mut server, &request(RequestType::Get, "a", vec![]));
            let get = asked(&mut server);
            let mut content = response(ResponseType::Content, payload);
            if let Some(own) = own {
                content.add_option(CoapOption::ETag, vec![own]);
            }
            server.respond(&get, content).unwrap();
            let first = only(&mut server);
            let next = request(RequestType::Get, "a", vec![]);
            let next = with(next, CoapOption::Block2, 1, false, 16);
            let next = ask(&mut server, next, 9);
            let tag = first.get_first_option(CoapOption::ETag).unwrap();
            assert_eq!(next.get_first_option(CoapOption::ETag), Some(tag));
            tag.clone()
        };
        assert_eq!(tag(vec![1; 40], None), tag(vec![1; 40], None));
        assert_ne!(tag(vec![1; 40], None), tag(vec![2; 40], None));
        assert_eq!(tag(vec![1; 40], Some(7)), [7]);
    }

    /// A request to observe, as it was received, and who observes with it.
    fn observed(server: &mut Transfers, get: &Packet) -> Observer {
        let mut get = get.clone();
        observe::set_action(&mut get, Action::Register);
        receive(server, &get);
        let get = asked(server);
        assert_eq!(observe::action(&get), Some(Action::Register));
        let observer = server.observer(&get);
        server.respond(&get, bare(ResponseType::Content)).unwrap();
        only(server);
        observer
    }

    fn to_send(length: usize, sequence: u32) -> Packet {
        let mut packet = response(ResponseType::Content, body(length));
        observe::set_sequence(&mut packet, sequence);
        packet
    }

    #[test]
    fn a_large_notification_is_fetched_as_in_figure_13() {
        let mut server = transfers(BlockSize::B1024);
        let get = request(RequestType::Get, "icon", vec![]);
        let early = with(get.clone(), CoapOption::Block2, 0, false, 64);
        let observer = observed(&mut server, &early);
        assert_eq!(observer.token(), b"icon");

        let id = server.notify(&observer, to_send(150, 5)).unwrap();
        let first = only(&mut server);
        assert_eq!(show(&first), "2.05 2:0/1/64");
        assert_eq!(first.header.message_id, id);
        assert_eq!(first.header.get_type(), MessageType::Confirmable);
        assert_eq!(first.get_token(), b"icon");
        assert_eq!(observe::sequence(&first), Some(5));
        receive(&mut server, &empty(MessageType::Acknowledgement, id));
        assert_eq!(events(&mut server), [Event::Acknowledged(id)]);

        let mut whole = first.payload;
        for (num, more) in [(1, 1), (2, 0)] {
            assert!(server.is_kept(&observer));
            let mut next = with(get.clone(), CoapOption::Block2, num, false, 64);
            next.set_token(vec![num as u8]);
            let block = ask(&mut server, next, 100 + num as u16);
            assert_eq!(show(&block), format!("2.05 2:{num}/{more}/64"));
            assert_eq!(block.get_token(), [num as u8]);
            assert_eq!(observe::sequence(&block), None);
            whole.extend(block.payload);
        }
        assert_eq!(whole, body(150));
        assert!(!server.is_kept(&observer));
        assert_eq!(events(&mut server), [Event::Fetched(b"icon".to_vec())]);
    }

    #[test]
    fn a_notification_takes_the_place_of_the_one_before() {
        let mut server = transfers(BlockSize::B64);
        let get = request(RequestType::Get, "a", vec![]);
        let observer = observed(&mut server, &get);
        let mut now = START;
        let mut next = |server: &mut Transfers| {
            // Two that are not confirmable are 3 seconds apart (RFC 7641, section 4.5.1).
            now += exchange::SPACING;
            let mut sent = sent(server, now);
            assert_eq!(sent.len(), 1);
            sent.remove(0)
        };
        for (length, is_kept) in [(100, true), (150, true), (64, false)] {
            let mut large = to_send(length, 1);
            large.header.set_type(MessageType::NonConfirmable);
            server.notify(&observer, large).unwrap();
            let sent = next(&mut server);
            assert_eq!(sent.header.get_type(), MessageType::NonConfirmable);
            assert_eq!(sent.get_first_option(CoapOption::ETag).is_some(), is_kept);
            assert_eq!(server.is_kept(&observer), is_kept, "{length}");
            assert!(server.kept.len() <= 1);
        }
        // A reset of one that is not confirmable is told too.
        let id = server.notify(&observer, to_send(1, 2)).unwrap();
        next(&mut server);
        receive(&mut server, &empty(MessageType::Reset, id));
        assert_eq!(events(&mut server), [Event::Rejected(id)]);
    }

    #[test]
    fn a_block_cannot_be_observed() {
        let mut server = transfers(BlockSize::B64);
        let get = request(RequestType::Get, "a", vec![]);
        let mut get = with(get, CoapOption::Block2, 1, false, 64);
        observe::set_action(&mut get, Action::Register);
        receive(&mut server, &get);
        assert_eq!(observe::action(&asked(&mut server)), None);
    }

    #[test]
    fn two_large_errors_to_one_path_are_not_joined() {
        let mut server = transfers(BlockSize::B16);
        let mut tags = vec![];
        for id in [1, 2] {
            let mut post = request(RequestType::Post, "a", vec![]);
            post.header.message_id = id;
            receive(&mut server, &post);
            let post = asked(&mut server);
            let error = response(ResponseType::BadRequest, vec![id as u8; 40]);
            server.respond(&post, error).unwrap();
            let first = only(&mut server);
            tags.push(first.get_first_option(CoapOption::ETag).unwrap().clone());
        }
        assert_ne!(tags[0], tags[1]);
    }

    #[test]
    fn the_block_options_of_an_unanswered_request_are_not_used_for_a_later_one() {
        let mut server = transfers(BlockSize::B16);
        let get = request(RequestType::Get, "a", vec![]);
        let second = with(get.clone(), CoapOption::Block2, 1, false, 16);
        receive(&mut server, &second);
        asked(&mut server);
        // The ID may be used again by now.
        let later = START + Duration::from_secs(400);
        server.receive(&get.to_bytes().unwrap(), later);
        let get = asked(&mut server);
        let content = response(ResponseType::Content, body(40));
        server.respond(&get, content).unwrap();
        assert_eq!(show(&sent(&mut server, later)[0]), "2.05 2:0/1/16");
    }

    #[test]
    fn a_get_for_a_block_no_longer_kept_is_answered_from_a_new_response() {
        let mut server = transfers(BlockSize::B16);
        let ask_for = |server: &mut Transfers, num, id| {
            let get = request(RequestType::Get, "a", vec![]);
            let mut get = with(get, CoapOption::Block2, num, false, 16);
            get.header.message_id = id;
            receive(server, &get);
        };
        ask_for(&mut server, 1, 1);
        let get = asked(&mut server);
        assert_eq!(show(&get), "Get");
        let content = response(ResponseType::Content, body(60));
        server.respond(&get, content.clone()).unwrap();
        let block = only(&mut server);
        assert_eq!(show(&block), "2.05 2:1/1/16");
        assert_eq!(block.payload, body(60)[16..32]);
        // The rest comes from what is now kept.
        ask_for(&mut server, 2, 2);
        assert_eq!(show(&only(&mut server)), "2.05 2:2/1/16");

        // Past the end, and an error.
        for (id, answer, expected) in [
            (3, content, "4.00"),
            (4, bare(ResponseType::NotFound), "4.04"),
        ] {
            server.kept.clear();
            ask_for(&mut server, 4, id);
            let get = asked(&mut server);
            server.respond(&get, answer).unwrap();
            assert_eq!(show(&only(&mut server)), expected);
        }

        // Another method may not be repeated.
        let post = request(RequestType::Post, "a", vec![]);
        let post = with(post, CoapOption::Block2, 1, false, 16);
        assert_eq!(show(&ask(&mut server, post, 5)), "4.08");
        assert!(events(&mut server).is_empty());
    }

    #[test]
    fn a_block_past_the_end_of_a_kept_response_is_a_bad_request() {
        let mut server = transfers(BlockSize::B16);
        receive(&mut server, &request(RequestType::Get, "a", vec![]));
        let get = asked(&mut server);
        let content = response(ResponseType::Content, body(32));
        server.respond(&get, content).unwrap();
        only(&mut server);
        for (num, expected) in [(2, "4.00"), (0xF_FFFF, "4.00"), (1, "2.05 2:1/0/16")] {
            let next = request(RequestType::Get, "a", vec![]);
            let next = with(next, CoapOption::Block2, num, false, 16);
            assert_eq!(show(&ask(&mut server, next, num as u16)), expected);
        }
        assert!(server.kept.is_empty());
    }

    #[test]
    fn a_request_that_is_too_large_is_refused_with_the_largest_size() {
        let limited = Params {
            max_request_body: 40,
            ..params(BlockSize::B16)
        };
        let mut server = Transfers::new(limited, 1);
        let put = |num| {
            let put = request(RequestType::Put, "a", body(16));
            with(put, CoapOption::Block1, num, true, 16)
        };
        // Once it is, and not when the peer says so (RFC 7959, section 4).
        let mut first = put(0);
        set_size_option(&mut first, CoapOption::Size1, 41);
        assert_eq!(show(&ask(&mut server, first, 2)), "2.31 1:0/1/16");
        assert_eq!(show(&ask(&mut server, put(1), 3)), "2.31 1:1/1/16");
        let refusal = ask(&mut server, put(2), 4);
        assert_eq!(show(&refusal), "4.13");
        assert_eq!(size_option(&refusal, CoapOption::Size1), Some(40));
        assert!(server.uploads.is_empty());
    }

    #[test]
    fn a_response_that_is_too_large_is_given_up() {
        let limited = Params {
            max_response_body: 40,
            ..params(BlockSize::B16)
        };
        for (announced, blocks) in [(Some(41), 3), (None, 3)] {
            let mut client = Transfers::new(limited, 1);
            let id = client.send(request(RequestType::Get, "a", vec![])).unwrap();
            for num in 0..blocks {
                assert!(events(&mut client).is_empty());
                let get = only(&mut client);
                let mut content = response(ResponseType::Content, body(16));
                if let Some(size) = announced {
                    set_size_option(&mut content, CoapOption::Size2, size);
                }
                let content = with(content, CoapOption::Block2, num, true, 16);
                answer(&mut client, &get, content);
            }
            assert_eq!(events(&mut client), [Event::Failed(id, Failure::TooLarge)]);
            assert!(sent(&mut client, START).is_empty());
        }
    }

    #[test]
    fn a_peer_can_hold_only_so_many_transfers_open() {
        let mut server = transfers(BlockSize::B16);
        let put = |path: usize| {
            let put = request(RequestType::Put, &format!("{path}"), body(16));
            with(put, CoapOption::Block1, 0, true, 16)
        };
        for path in 0..4 {
            assert_eq!(
                show(&ask(&mut server, put(path), path as u16)),
                "2.31 1:0/1/16"
            );
        }
        let refusal = ask(&mut server, put(4), 4);
        assert_eq!(show(&refusal), "4.13");
        assert_eq!(size_option(&refusal, CoapOption::Size1), Some(16));
        // One of those open can start again.
        assert_eq!(show(&ask(&mut server, put(0), 5)), "2.31 1:0/1/16");

        // Responses make room for the next, and requests never answered are forgotten.
        for id in 100..300 {
            let get = request(RequestType::Get, &format!("{id}"), vec![]);
            let mut get = with(get, CoapOption::Block2, 0, false, 16);
            get.header.message_id = id;
            receive(&mut server, &get);
            let get = asked(&mut server);
            if id < 200 {
                let content = response(ResponseType::Content, body(100));
                server.respond(&get, content).unwrap();
                only(&mut server);
            }
        }
        assert_eq!(server.kept.len(), 4);
        assert_eq!(server.asked.len(), 64);
    }

    #[test]
    fn a_transfer_the_peer_abandons_is_dropped() {
        let mut server = transfers(BlockSize::B16);
        let put = |num| {
            let put = request(RequestType::Put, "a", body(16));
            with(put, CoapOption::Block1, num, true, 16)
        };
        ask(&mut server, put(0), 1);
        let mut get = request(RequestType::Get, "a", vec![]);
        get.header.message_id = 2;
        receive(&mut server, &get);
        let get = asked(&mut server);
        let content = response(ResponseType::Content, body(100));
        server.respond(&get, content).unwrap();
        only(&mut server);

        assert_eq!(server.poll_timeout(), Some(START + IDLE));
        server.handle_timeout(START + IDLE - Duration::from_nanos(1));
        assert_eq!((server.uploads.len(), server.kept.len()), (1, 1));
        server.handle_timeout(START + IDLE);
        assert_eq!((server.uploads.len(), server.kept.len()), (0, 0));
        assert_eq!(server.poll_timeout(), None);
        assert!(events(&mut server).is_empty());
        assert_eq!(show(&ask(&mut server, put(1), 3)), "4.08");
    }

    #[test]
    fn a_request_the_peer_stops_answering_halfway_times_out_with_its_first_id() {
        // Never acknowledged.
        let mut client = transfers(BlockSize::B16);
        let id = client
            .send(request(RequestType::Put, "a", body(40)))
            .unwrap();
        let block = only(&mut client);
        answer(&mut client, &block, bare(ResponseType::Continue));
        let second = only(&mut client);
        assert_ne!(second.header.message_id, id);
        while let Some(timeout) = client.poll_timeout() {
            client.handle_timeout(timeout);
            sent(&mut client, timeout);
        }
        assert_eq!(events(&mut client), [Event::TimedOut(id)]);

        // Acknowledged, and then nothing.
        let mut client = transfers(BlockSize::B16);
        let id = client
            .send(request(RequestType::Put, "a", body(40)))
            .unwrap();
        only(&mut client);
        let acknowledgement = empty(MessageType::Acknowledgement, id);
        receive(&mut client, &acknowledgement);
        assert!(events(&mut client).is_empty());
        assert_eq!(client.poll_timeout(), Some(START + IDLE));
        client.handle_timeout(START + IDLE);
        assert_eq!(events(&mut client), [Event::TimedOut(id)]);
        assert_eq!(client.poll_timeout(), None);

        // Not confirmable, so never sent again.
        let mut client = transfers(BlockSize::B16);
        let mut put = request(RequestType::Put, "a", body(40));
        put.header.set_type(MessageType::NonConfirmable);
        let id = client.send(put).unwrap();
        only(&mut client);
        client.handle_timeout(client.poll_timeout().unwrap());
        assert_eq!(events(&mut client), [Event::TimedOut(id)]);
    }

    #[test]
    fn the_events_of_a_transfer_have_the_first_id() {
        for kind in [MessageType::Acknowledgement, MessageType::Reset] {
            let mut client = transfers(BlockSize::B16);
            let id = client
                .send(request(RequestType::Put, "a", body(20)))
                .unwrap();
            let block = only(&mut client);
            answer(&mut client, &block, bare(ResponseType::Continue));
            let last = only(&mut client);
            receive(&mut client, &empty(kind, last.header.message_id));
            let (expected, open) = match kind {
                MessageType::Reset => (Event::Rejected(id), 0),
                _ => (Event::Acknowledged(id), 1),
            };
            assert_eq!(events(&mut client), [expected]);
            assert_eq!(client.requests.len(), open);
            // How long the last answer takes is for the caller to judge.
            assert_eq!(client.poll_timeout(), None);
        }
    }

    #[test]
    fn a_reset_for_a_message_the_caller_does_not_know_is_not_an_event() {
        let mut server = transfers(BlockSize::B16);
        let mut put = request(RequestType::Put, "a", body(16));
        put.header.set_type(MessageType::NonConfirmable);
        let next = ask(&mut server, with(put, CoapOption::Block1, 0, true, 16), 1);
        receive(
            &mut server,
            &empty(MessageType::Reset, next.header.message_id),
        );
        assert!(events(&mut server).is_empty());
        // One it knows is.
        let mut notification = response(ResponseType::Content, vec![]);
        notification.header.set_type(MessageType::NonConfirmable);
        let id = server.send(notification).unwrap();
        receive(&mut server, &empty(MessageType::Reset, id));
        assert_eq!(events(&mut server), [Event::Rejected(id)]);
    }

    #[test]
    fn a_late_reset_for_a_block_is_not_an_event_however_many_blocks_followed() {
        let mut peer = transfers(BlockSize::B16);
        let mut put = request(RequestType::Put, "a", body(16));
        put.header.set_type(MessageType::NonConfirmable);
        let next = ask(&mut peer, with(put, CoapOption::Block1, 0, true, 16), 1);
        assert_eq!(next.header.get_type(), MessageType::NonConfirmable);
        // Those of a confirmable request do not count to the messages that a reset may be for.
        let blocks = 2 * peer.params.exchange.max_remembered;
        let upload = request(RequestType::Put, "b", body(16 * (blocks + 2)));
        peer.send(upload).unwrap();
        for _ in 0..=blocks {
            let block = only(&mut peer);
            answer(&mut peer, &block, bare(ResponseType::Continue));
        }
        assert!(events(&mut peer).is_empty());
        receive(
            &mut peer,
            &empty(MessageType::Reset, next.header.message_id),
        );
        assert_eq!(events(&mut peer), []);
        // Those that nothing can come for any more are forgotten.
        assert!(peer.hidden.len() <= peer.params.exchange.max_remembered);
    }

    #[test]
    fn the_ids_that_are_hidden_have_a_limit_when_they_come_round() {
        let mut peer = transfers(BlockSize::B16);
        let limit = peer.params.exchange.max_remembered;
        let mut now = START;
        let mut put = request(RequestType::Put, "a", body(16));
        put.header.set_type(MessageType::NonConfirmable);
        for id in 0..limit as u16 {
            let block = with(put.clone(), CoapOption::Block1, 0, true, 16);
            ask(&mut peer, block, id);
        }
        // Only confirmable blocks from then on, so that a reset may still come for each of those.
        let mut ids = 0;
        while ids < 3 << 16 {
            let upload = request(RequestType::Put, "b", body(16 * 4000));
            peer.send(upload).unwrap();
            loop {
                now += Duration::from_millis(5);
                let block = sent(&mut peer, now).remove(0);
                ids += 1;
                let block1 = Block::read(&block, CoapOption::Block1).unwrap().unwrap();
                let code = match block1.more {
                    true => ResponseType::Continue,
                    false => ResponseType::Changed,
                };
                answer(&mut peer, &block, bare(code));
                assert!(peer.hidden.len() <= limit + 1, "{}", peer.hidden.len());
                if !block1.more {
                    break;
                }
            }
            assert_eq!(events(&mut peer).len(), 1);
        }
    }

    #[test]
    fn a_block_waits_until_an_id_may_be_used_again() {
        let mut client = transfers(BlockSize::B16);
        client
            .send(request(RequestType::Put, "a", body(40)))
            .unwrap();
        let block = only(&mut client);
        let refused = loop {
            let mut content = response(ResponseType::Content, vec![]);
            content.header.set_type(MessageType::NonConfirmable);
            match client.send(content) {
                Ok(_) => sent(&mut client, START),
                Err(error) => break error,
            };
        };
        assert_eq!(refused, SendError::TooFast);
        answer(&mut client, &block, bare(ResponseType::Continue));
        assert_eq!(sent(&mut client, START), []);
        assert!(events(&mut client).is_empty());
        let at = client.poll_timeout().unwrap();
        assert!(at > START + IDLE && at < START + IDLE + Duration::from_secs(5));
        client.handle_timeout(at);
        let next = sent(&mut client, at).remove(0);
        let block1 = Block::read(&next, CoapOption::Block1).unwrap().unwrap();
        assert_eq!(block1.num, 1);
    }

    #[test]
    fn an_id_of_a_request_under_way_is_not_given_out_again() {
        let mut client = transfers(BlockSize::B16);
        let id = client.send(request(RequestType::Get, "a", vec![])).unwrap();
        only(&mut client);
        client.requests[0].message_id = id.wrapping_add(2);
        client.exchanges.forget(b"a");
        for expected in [1, 3] {
            // As if all the others had been used since.
            let mut content = response(ResponseType::Content, vec![]);
            content.header.set_type(MessageType::NonConfirmable);
            assert_eq!(client.send(content), Ok(id.wrapping_add(expected)));
        }
    }

    #[test]
    fn a_forgotten_transfer_sends_no_more() {
        let mut client = transfers(BlockSize::B16);
        client
            .send(request(RequestType::Put, "a", body(40)))
            .unwrap();
        let block = only(&mut client);
        client.forget(b"a");
        answer(&mut client, &block, bare(ResponseType::Continue));
        assert!(sent(&mut client, START).is_empty());
        assert!(events(&mut client).is_empty());
        assert_eq!(client.poll_timeout(), None);
    }

    #[test]
    fn a_block_waits_until_there_is_room_to_send_it() {
        let mut small = params(BlockSize::B16);
        small.exchange.max_outstanding = 1;
        let mut client = Transfers::new(small, 1);
        client
            .send(request(RequestType::Put, "a", body(20)))
            .unwrap();
        let block = only(&mut client);
        // Acknowledged first, which makes room for another message.
        let mut acknowledgement = empty(MessageType::Acknowledgement, block.header.message_id);
        receive(&mut client, &acknowledgement);
        let notification = response(ResponseType::Content, vec![]);
        client.send(notification).unwrap();
        let notification = only(&mut client);
        let mut next = bare(ResponseType::Continue);
        next.header.set_type(MessageType::NonConfirmable);
        next.header.message_id = 9;
        next.set_token(b"a".to_vec());
        receive(&mut client, &next);
        assert!(sent(&mut client, START).is_empty());
        acknowledgement.header.message_id = notification.header.message_id;
        receive(&mut client, &acknowledgement);
        assert_eq!(show(&only(&mut client)), "Put 1:1/0/16");
    }

    #[test]
    fn block_options_that_cannot_be_used_are_refused() {
        let ask_with = |kind, option, values: &[&[u8]], payload| {
            let mut server = transfers(BlockSize::B16);
            let mut put = request(RequestType::Put, "a", body(payload));
            put.header.set_type(kind);
            for value in values {
                put.add_option(option, value.to_vec());
            }
            receive(&mut server, &put);
            assert!(events(&mut server).is_empty());
            let replies = sent(&mut server, START);
            replies.iter().map(show).collect::<Vec<_>>()
        };
        let con = MessageType::Confirmable;
        for option in [CoapOption::Block1, CoapOption::Block2] {
            // The reserved size, a value of 4 bytes, and the option twice.
            assert_eq!(ask_with(con, option, &[&[0x07]], 16), ["4.00"]);
            assert_eq!(ask_with(con, option, &[&[0, 0, 0, 0]], 16), ["4.02"]);
            assert_eq!(ask_with(con, option, &[&[0], &[0]], 16), ["4.02"]);
            let non = MessageType::NonConfirmable;
            assert!(ask_with(non, option, &[&[0], &[0]], 16).is_empty());
        }
        // More to come, with less or more than a block.
        for payload in [0, 15, 17] {
            let refused = ask_with(con, CoapOption::Block1, &[&[0x08]], payload);
            assert_eq!(refused, ["4.00"]);
        }
        // The same of a later block.
        for payload in [0, 15, 17] {
            let mut server = transfers(BlockSize::B16);
            let block = |num, length| {
                let put = request(RequestType::Put, "a", body(length));
                with(put, CoapOption::Block1, num, true, 16)
            };
            assert_eq!(show(&ask(&mut server, block(0, 16), 1)), "2.31 1:0/1/16");
            assert_eq!(show(&ask(&mut server, block(1, payload), 2)), "4.00");
            assert!(events(&mut server).is_empty());
        }
        // The largest number there is.
        let last = ask_with(con, CoapOption::Block1, &[&[0xFF, 0xFF, 0xF6]], 16);
        assert_eq!(last, ["4.08"]);
    }

    const CRITICAL: u16 = 65001;

    fn with_critical(mut packet: Packet) -> Packet {
        packet.add_option(CoapOption::from(CRITICAL), vec![1]);
        packet
    }

    #[test]
    fn a_block_of_a_request_is_refused_for_an_option_that_is_not_understood() {
        let mut server = transfers(BlockSize::B16);
        let put = request(RequestType::Put, "a", body(16));
        let put = with(put, CoapOption::Block1, 0, true, 16);
        receive(&mut server, &with_critical(put.clone()));
        let refusal = only(&mut server);
        assert_eq!(show(&refusal), "4.02");
        assert_eq!(refusal.payload, b"option 65001");
        // Also the longest is in one block of the smallest size.
        let mut get = with(
            request(RequestType::Get, "a", vec![]),
            CoapOption::Block2,
            0,
            false,
            16,
        );
        get.add_option(CoapOption::from(u16::MAX), vec![]);
        let refusal = ask(&mut server, get, 9);
        assert_eq!(show(&refusal), "4.02");
        assert!(refusal.payload.len() <= 16);
        let mut quiet = with_critical(put.clone());
        quiet.header.set_type(MessageType::NonConfirmable);
        quiet.header.message_id = 1;
        receive(&mut server, &quiet);
        assert!(sent(&mut server, START).is_empty());
        assert!(server.uploads.is_empty());

        let mut proxied = put;
        proxied.header.message_id = 2;
        proxied.add_option(CoapOption::ProxyScheme, b"coap".to_vec());
        receive(&mut server, &proxied);
        assert_eq!(show(&only(&mut server)), "5.05");
        assert!(events(&mut server).is_empty());
    }

    #[test]
    fn a_request_that_is_to_be_ignored_is_not_refused_for_its_options() {
        let mut server = transfers(BlockSize::B16);
        let get = with_critical(request(RequestType::Get, "a", vec![]));
        let datagram = get.to_bytes().unwrap();
        let body = |_: &Packet| Body::Whole(usize::MAX);
        server.receive_as(&datagram, START, |_| Admission::Ignore, body);
        assert!(sent(&mut server, START).is_empty());
        // It is refused when it comes again.
        server.receive_as(&datagram, START, |_| Admission::Take, body);
        assert_eq!(show(&only(&mut server)), "4.02");
    }

    #[test]
    fn a_transfer_ends_at_a_block_with_an_option_that_is_not_understood() {
        // The answer to a block of the request.
        let mut client = transfers(BlockSize::B16);
        let id = client
            .send(request(RequestType::Put, "a", body(40)))
            .unwrap();
        let block = only(&mut client);
        let next = with(
            bare(ResponseType::Continue),
            CoapOption::Block1,
            0,
            true,
            16,
        );
        answer(&mut client, &block, with_critical(next));
        let failed = Event::Failed(id, Failure::Option(CRITICAL));
        assert_eq!(events(&mut client), [failed]);
        assert!(client.requests.is_empty());
        assert!(sent(&mut client, START).is_empty());

        // The second block of the response, in a message of its own.
        let mut client = transfers(BlockSize::B16);
        let id = client.send(request(RequestType::Get, "a", vec![])).unwrap();
        let get = only(&mut client);
        let content = |num, more| {
            let content = response(ResponseType::Content, body(16));
            with(content, CoapOption::Block2, num, more, 16)
        };
        answer(&mut client, &get, content(0, true));
        let get = only(&mut client);
        receive(
            &mut client,
            &empty(MessageType::Acknowledgement, get.header.message_id),
        );
        // Two Block2 options, of which the second counts as not understood.
        let mut second = with(content(1, false), CoapOption::Block2, 1, false, 16);
        second.set_token(get.get_token().to_vec());
        second.header.message_id = 77;
        receive(&mut client, &second);
        assert_eq!(only(&mut client), empty(MessageType::Reset, 77));
        let failed = Event::Failed(id, Failure::Option(CoapOption::Block2.into()));
        assert_eq!(events(&mut client), [failed]);
        assert!(client.requests.is_empty());
        assert_eq!(client.poll_timeout(), None);
    }

    #[test]
    fn a_response_with_the_wrong_block_fails() {
        for (num, more, length, value) in [
            // Not the first, and not a whole block.
            (1, true, 16, None),
            (0, true, 15, None),
            // The reserved size.
            (0, false, 16, Some(vec![0x07])),
        ] {
            let mut client = transfers(BlockSize::B16);
            let id = client.send(request(RequestType::Get, "a", vec![])).unwrap();
            let get = only(&mut client);
            let mut content = response(ResponseType::Content, body(length));
            match value {
                Some(value) => content.add_option(CoapOption::Block2, value),
                None => content = with(content, CoapOption::Block2, num, more, 16),
            }
            answer(&mut client, &get, content);
            assert_eq!(events(&mut client), [Event::Failed(id, Failure::Invalid)]);
        }

        // The first block again, no block, or one that is not whole, instead of the second of the
        // same response.
        let tagged = |length| {
            let mut content = response(ResponseType::Content, body(length));
            content.add_option(CoapOption::ETag, vec![1]);
            content
        };
        let first = with(tagged(16), CoapOption::Block2, 0, true, 16);
        let short = with(tagged(15), CoapOption::Block2, 1, true, 16);
        for second in [first.clone(), tagged(16), short] {
            let mut client = transfers(BlockSize::B16);
            let id = client.send(request(RequestType::Get, "a", vec![])).unwrap();
            let get = only(&mut client);
            answer(&mut client, &get, first.clone());
            let get = only(&mut client);
            answer(&mut client, &get, second);
            assert_eq!(events(&mut client), [Event::Failed(id, Failure::Invalid)]);
        }
    }

    #[test]
    fn a_body_with_more_blocks_than_can_be_numbered_is_not_sent() {
        let mut client = transfers(BlockSize::B16);
        let largest = 16 << 20;
        let put = |length| request(RequestType::Put, "a", vec![0; length]);
        assert_eq!(client.send(put(largest + 1)), Err(SendError::TooLarge));
        client.send(put(largest)).unwrap();
    }

    #[test]
    fn a_large_registration_is_sent_in_blocks() {
        let mut pair = Pair::new(Params::default(), Params::default());
        let links = "</3/0>,".repeat(500).into_bytes();
        let mut register = request(RequestType::Post, "rd", links.clone());
        register.add_option(CoapOption::UriQuery, b"ep=device".to_vec());
        register.add_option(CoapOption::ContentFormat, vec![40]);
        pair.client.send(register).unwrap();
        let happened = pair.run(|_| {
            let mut created = bare(ResponseType::Created);
            created.add_option(CoapOption::LocationPath, b"rd".to_vec());
            created.add_option(CoapOption::LocationPath, b"5a3f".to_vec());
            created
        });
        let [Event::Response(created)] = &happened[..] else {
            panic!("{happened:?}");
        };
        assert_eq!(show(created), "2.01");
        let location = created.get_option(CoapOption::LocationPath).unwrap();
        assert_eq!(location.len(), 2);
        assert_eq!(pair.requests.len(), 1);
        assert_eq!(pair.requests[0].payload, links);
        let query = pair.requests[0].get_first_option(CoapOption::UriQuery);
        assert_eq!(query.unwrap(), b"ep=device");
        assert_eq!(pair.log.len(), 8);
    }

    fn limited(bytes: usize) -> Params {
        let mut params = Params::default();
        params.limit_messages(bytes);
        params
    }

    /// RFC 6066, section 4, and RFC 7252, section 4.6.
    #[test]
    fn a_limit_on_the_messages_leaves_room_beside_the_blocks() {
        for (limit, size) in [
            (4096, BlockSize::B1024),
            (1152, BlockSize::B1024),
            (1151, BlockSize::B512),
            (1024, BlockSize::B512),
            (512, BlockSize::B256),
            (20, BlockSize::B16),
            (0, BlockSize::B16),
        ] {
            let params = limited(limit);
            assert_eq!(params.block_size, size, "{limit}");
            assert_eq!(
                params.exchange.max_message,
                limit.min(exchange::MAX_MESSAGE)
            );
        }
        // What was smaller stays.
        let mut params = params(BlockSize::B16);
        params.limit_messages(1024);
        params.limit_messages(4096);
        assert_eq!(params.block_size, BlockSize::B16);
        assert_eq!(params.exchange.max_message, 1024);
    }

    /// RFC 7252, section 9.1: a message is in one record. So the blocks get smaller as the name gets
    /// longer, and no message is ever longer than the limit.
    #[test]
    fn a_registration_with_a_long_name_keeps_to_the_limit() {
        for limit in [128, 512, 1024] {
            let (mut longest, mut sizes) = (0, vec![]);
            let links = "</3/0>,".repeat(200).into_bytes();
            let first_refused = (0..).find(|length| {
                let mut pair = Pair::new(limited(limit), Params::default());
                let mut register = request(RequestType::Post, "rd", links.clone());
                let mut name = vec![b'a'; *length];
                // As an option has no more than 255 bytes.
                while !name.is_empty() {
                    let rest = name.split_off(name.len().min(200));
                    register.add_option(CoapOption::UriQuery, name);
                    name = rest;
                }
                let checked = limited(limit).check(register.clone());
                let sent = pair.client.send(register);
                assert_eq!(checked, sent.clone().map(|_| ()));
                if let Err(error) = sent {
                    assert_eq!(error, SendError::TooLarge);
                    assert_eq!(pair.client.poll_transmit(START), None);
                    return true;
                }
                let first = pair.client.poll_transmit(START).unwrap();
                let block = Packet::from_bytes(&first).unwrap();
                let block = Block::read(&block, CoapOption::Block1).unwrap().unwrap();
                if sizes.last() != Some(&block.size) {
                    sizes.push(block.size);
                }
                pair.carry(&first, true);
                pair.limit = limit;
                let happened = pair.run(|_| bare(ResponseType::Created));
                assert!(matches!(happened[..], [Event::Response(_)]), "{happened:?}");
                assert_eq!(pair.requests[0].payload, links);
                longest = longest.max(first.len()).max(pair.longest);
                false
            });
            // None was smaller than it had to be, down to the smallest.
            assert_eq!(longest, limit);
            let largest = limited(limit).block_size;
            let all = BlockSize::ALL.into_iter().rev();
            assert_eq!(sizes, all.filter(|s| *s <= largest).collect::<Vec<_>>());
            assert!(first_refused.unwrap() > limit - 80);
        }
    }

    /// The same for what a server answers, and for a peer that asks for larger blocks.
    #[test]
    fn a_response_with_long_options_keeps_to_the_limit() {
        for length in 0..=225 {
            let early = Params {
                negotiate_early: true,
                ..Params::default()
            };
            let mut pair = Pair::new(early, limited(512));
            pair.limit = 512;
            let get = request(RequestType::Get, "status", vec![]);
            pair.client.send(get).unwrap();
            let happened = pair.run(|_| {
                let mut content = response(ResponseType::Content, body(900));
                for _ in 0..2 {
                    content.add_option(CoapOption::LocationQuery, vec![b'a'; length]);
                }
                content
            });
            let [Event::Response(content)] = &happened[..] else {
                panic!("{length}: {happened:?}");
            };
            assert_eq!(content.payload, body(900));
        }
        let mut server = Transfers::new(limited(512), 1);
        let get = request(RequestType::Get, "status", vec![]);
        server.receive(&get.to_bytes().unwrap(), START);
        let [Event::Request(get)] = &events(&mut server)[..] else {
            panic!();
        };
        let mut content = response(ResponseType::Content, body(900));
        for _ in 0..2 {
            content.add_option(CoapOption::LocationQuery, vec![b'a'; 250]);
        }
        assert_eq!(server.respond(get, content), Err(SendError::TooLarge));
        // It can still say so.
        let failed = bare(ResponseType::InternalServerError);
        server.respond(get, failed).unwrap();
    }

    #[test]
    fn bytes_that_are_not_blocks_never_panic() {
        // Each datagram is a valid one with a byte changed.
        let mut server = transfers(BlockSize::B16);
        let put = request(RequestType::Put, "a", body(16));
        let put = with(put, CoapOption::Block1, 1, true, 16);
        let get = request(RequestType::Get, "a", vec![]);
        let get = with(get, CoapOption::Block2, 0xF_FFFF, false, 1024);
        let mut id = 0u16;
        for datagram in [put.to_bytes().unwrap(), get.to_bytes().unwrap()] {
            for index in 0..datagram.len() {
                for value in 0..=255 {
                    let mut changed = datagram.clone();
                    let [high, low] = id.to_be_bytes();
                    (changed[2], changed[3]) = (high, low);
                    changed[index] = value;
                    id = id.wrapping_add(1);
                    server.receive(&changed, START);
                    for event in events(&mut server) {
                        if let Event::Request(request) = event {
                            let content = response(ResponseType::Content, body(50));
                            let _ = server.respond(&request, content);
                        }
                    }
                    while server.poll_transmit(START).is_some() {}
                }
            }
        }
        assert!(server.uploads.len() <= 4 && server.kept.len() <= 4);
    }

    /// One that has sent a request which observes, and that request.
    fn observing() -> (Transfers, Packet) {
        let mut client = transfers(BlockSize::B64);
        let mut get = request(RequestType::Get, "status", vec![]);
        observe::set_action(&mut get, Action::Register);
        client.send(get).unwrap();
        let sent = only(&mut client);
        assert_eq!(observe::action(&sent), Some(Action::Register));
        (client, sent)
    }

    /// One that observes, and has the first value.
    fn observes() -> Transfers {
        let (mut client, get) = observing();
        answer(&mut client, &get, notification(1, 0, body(9)));
        assert_eq!(answered(&mut client).payload, body(9));
        client
    }

    /// A confirmable one of the observation, with its message ID.
    fn notification(sequence: u32, id: u16, payload: Vec<u8>) -> Packet {
        let mut packet = response(ResponseType::Content, payload);
        packet.set_token(b"status".to_vec());
        packet.header.message_id = id;
        observe::set_sequence(&mut packet, sequence);
        packet
    }

    fn first_block(sequence: u32, id: u16, tag: u8) -> Packet {
        let mut packet = notification(sequence, id, vec![tag; 64]);
        packet.add_option(CoapOption::ETag, vec![tag]);
        with(packet, CoapOption::Block2, 0, true, 64)
    }

    fn last_block(tag: u8) -> Packet {
        let mut packet = response(ResponseType::Content, vec![tag; 9]);
        packet.add_option(CoapOption::ETag, vec![tag]);
        with(packet, CoapOption::Block2, 1, false, 64)
    }

    /// The payloads of the notifications that came.
    fn notified(client: &mut Transfers) -> Vec<Vec<u8>> {
        let payload = |event| match event {
            Event::Notification(packet) => {
                assert_eq!(packet.get_token(), b"status");
                assert!(observe::sequence(&packet).is_some());
                assert!(packet.get_option(CoapOption::Block2).is_none());
                packet.payload
            }
            other => panic!("{other:?}"),
        };
        events(client).into_iter().map(payload).collect()
    }

    /// Whether a message is a reset of the one with this ID.
    fn is_reset(packet: &Packet, id: u16) -> bool {
        packet.header.get_type() == MessageType::Reset && packet.header.message_id == id
    }

    #[test]
    fn notifications_come_once_and_in_order() {
        let mut client = observes();
        for (sequence, id, wanted) in [(3, 1, true), (3, 1, false), (2, 2, false), (4, 3, true)] {
            receive(
                &mut client,
                &notification(sequence, id, vec![sequence as u8]),
            );
            let expected = if wanted {
                vec![vec![sequence as u8]]
            } else {
                vec![]
            };
            assert_eq!(notified(&mut client), expected, "{id}");
            // Also a late one is acknowledged.
            let reply = only(&mut client);
            assert_eq!(reply, empty(MessageType::Acknowledgement, id));
        }
        let mut unconfirmed = notification(5, 4, vec![5]);
        unconfirmed.header.set_type(MessageType::NonConfirmable);
        receive(&mut client, &unconfirmed);
        assert_eq!(notified(&mut client), [[5]]);
        assert!(sent(&mut client, START).is_empty());
        assert_eq!(client.poll_timeout(), None);
    }

    #[test]
    fn a_large_first_value_is_fetched_with_another_token() {
        let (mut client, get) = observing();
        answer(&mut client, &get, first_block(1, 0, 7));
        let block = only(&mut client);
        assert_eq!(show(&block), "Get 2:1/0/64");
        assert_eq!(block.get_option(CoapOption::Observe), None);
        assert_ne!(block.get_token(), b"status");
        assert_eq!(block.get_token().len(), 8);
        assert_eq!(client.token_of(block.get_token()), Some(&b"status"[..]));
        assert_eq!(client.token_of(b"status"), None);
        answer(&mut client, &block, last_block(7));
        assert_eq!(client.token_of(block.get_token()), None);
        let whole = answered(&mut client);
        assert_eq!(
            (&whole.payload, whole.get_token()),
            (&vec![7; 73], &b"status"[..])
        );
        assert_eq!(observe::sequence(&whole), Some(1));

        receive(&mut client, &notification(2, 1, vec![2]));
        assert_eq!(notified(&mut client), [[2]]);
    }

    #[test]
    fn a_large_notification_gives_way_to_a_newer_one() {
        let mut client = observes();
        receive(&mut client, &first_block(2, 1, 2));
        let [_, old] = &sent(&mut client, START)[..] else {
            panic!("no block is asked for");
        };
        receive(&mut client, &first_block(3, 2, 3));
        // The answer comes too late, and what is late does not stop what is newer.
        answer(&mut client, old, last_block(2));
        receive(&mut client, &first_block(2, 3, 2));
        let [_, _, new] = &sent(&mut client, START)[..] else {
            panic!("no block is asked for");
        };
        assert_ne!(old.get_token(), new.get_token());
        assert!(events(&mut client).is_empty());
        answer(&mut client, new, last_block(3));
        assert_eq!(notified(&mut client), [[3; 73]]);
        assert!(client.requests.is_empty());
        assert_eq!(client.poll_timeout(), None);
    }

    #[test]
    fn a_notification_during_the_first_value_takes_its_place() {
        for (newer, code) in [
            (notification(2, 1, vec![2]), "2.05"),
            (
                {
                    let mut gone = response(ResponseType::NotFound, vec![]);
                    gone.set_token(b"status".to_vec());
                    gone.header.message_id = 1;
                    gone
                },
                "4.04",
            ),
        ] {
            let (mut client, get) = observing();
            answer(&mut client, &get, first_block(1, 0, 1));
            only(&mut client);
            receive(&mut client, &newer);
            let answer = answered(&mut client);
            assert_eq!(answer.header.get_code(), code);
            assert_eq!(answer.payload, newer.payload);
            assert!(client.requests.is_empty());
        }
    }

    #[test]
    fn an_error_ends_an_observation_and_so_does_a_value_with_no_number() {
        let mut plain = response(ResponseType::Content, body(9));
        for ended in [response(ResponseType::NotFound, vec![]), plain.clone()] {
            let mut client = observes();
            let mut last = ended.clone();
            last.set_token(b"status".to_vec());
            last.header.message_id = 1;
            receive(&mut client, &last);
            assert_eq!(events(&mut client), [Event::Notification(last)]);
            only(&mut client);
            receive(&mut client, &notification(9, 2, vec![]));
            assert!(events(&mut client).is_empty());
            assert!(is_reset(&only(&mut client), 2));
        }

        // The response to the request itself.
        let (mut client, get) = observing();
        plain.set_token(b"status".to_vec());
        answer(&mut client, &get, plain);
        assert_eq!(answered(&mut client).payload, body(9));
        receive(&mut client, &notification(9, 2, vec![]));
        assert!(is_reset(&only(&mut client), 2));
        assert!(client.observations.is_empty());
    }

    #[test]
    fn a_notification_that_nobody_wants_is_rejected() {
        let mut client = observes();
        client.forget(b"status");
        for (id, kind) in [
            (1, MessageType::Confirmable),
            (2, MessageType::NonConfirmable),
        ] {
            let mut unwanted = notification(9, id, vec![]);
            unwanted.header.set_type(kind);
            receive(&mut client, &unwanted);
            assert!(is_reset(&only(&mut client), id));
        }
        // A late response that is no notification needs no reset.
        let mut late = response(ResponseType::Content, vec![]);
        late.header.set_type(MessageType::NonConfirmable);
        receive(&mut client, &late);
        assert!(sent(&mut client, START).is_empty());
        assert!(events(&mut client).is_empty());
    }

    #[test]
    fn an_observation_is_cancelled_with_its_token() {
        // It is answered, or only acknowledged, or rejected, or nothing comes.
        for end in 0..4 {
            let mut client = observes();
            receive(&mut client, &first_block(2, 1, 2));
            let block = sent(&mut client, START).pop().unwrap();
            client.cancel(b"status");
            // That for the block has no answer yet, so the peer may still be sent no other.
            assert!(sent(&mut client, START).is_empty());
            answer(&mut client, &block, last_block(2));
            let cancel = only(&mut client);
            assert_eq!(cancel.get_token(), b"status");
            assert_eq!(observe::action(&cancel), Some(Action::Deregister));
            let id = cancel.header.message_id;
            match end {
                0 => answer(
                    &mut client,
                    &cancel,
                    response(ResponseType::Content, body(9)),
                ),
                1 => receive(&mut client, &empty(MessageType::Acknowledgement, id)),
                2 => receive(&mut client, &empty(MessageType::Reset, id)),
                _ => {
                    while let Some(at) = client.poll_timeout() {
                        client.handle_timeout(at);
                        sent(&mut client, at);
                    }
                }
            }
            assert!(events(&mut client).is_empty());
            assert!(client.cancels.is_empty() && client.requests.is_empty());
            assert_eq!(client.poll_timeout(), None);
            // The token is free again.
            let get = request(RequestType::Get, "status", vec![]);
            client.send(get).unwrap();
        }
    }

    #[test]
    fn a_notification_that_crosses_the_cancel_does_not_stop_it() {
        let mut client = observes();
        client.cancel(b"status");
        let cancel = only(&mut client);
        receive(&mut client, &notification(2, 1, vec![2]));
        assert_eq!(only(&mut client), empty(MessageType::Acknowledgement, 1));
        // The same message again, as another would be a second one that is outstanding.
        let again = client.poll_timeout().unwrap();
        client.handle_timeout(again);
        assert_eq!(sent(&mut client, again), core::slice::from_ref(&cancel));
        answer(
            &mut client,
            &cancel,
            response(ResponseType::Content, vec![]),
        );
        assert_eq!(client.poll_timeout(), None);
        assert!(events(&mut client).is_empty() && client.cancels.is_empty());
    }

    #[test]
    fn a_large_notification_that_is_lost_does_not_end_the_observation() {
        let gone = response(ResponseType::NotFound, vec![]);
        for (end, expected) in [
            (Some(last_block(9)), Some(Failure::Changed)),
            (Some(gone), Some(Failure::Changed)),
            (None, None),
        ] {
            let mut client = observes();
            receive(&mut client, &first_block(2, 1, 2));
            let [_, block] = &sent(&mut client, START)[..] else {
                panic!("no block is asked for");
            };
            match end {
                Some(end) => answer(&mut client, block, end),
                None => {
                    let id = block.header.message_id;
                    receive(&mut client, &empty(MessageType::Acknowledgement, id));
                    let idle = client.poll_timeout().unwrap();
                    assert_eq!(idle, START + IDLE);
                    client.handle_timeout(idle);
                }
            }
            let lost = Event::NotificationLost {
                token: b"status".to_vec(),
                failure: expected,
                last: false,
            };
            assert_eq!(events(&mut client), [lost]);
            receive(&mut client, &notification(3, 2, vec![3]));
            assert_eq!(notified(&mut client), [[3]]);
        }
    }

    #[test]
    fn a_notification_with_an_option_that_is_not_understood_is_lost() {
        let lost = |last| Event::NotificationLost {
            token: b"status".to_vec(),
            failure: Some(Failure::Option(CRITICAL)),
            last,
        };
        // The reset of a confirmable one ends the observation at the peer.
        let mut client = observes();
        receive(&mut client, &with_critical(notification(2, 1, vec![2])));
        assert_eq!(only(&mut client), empty(MessageType::Reset, 1));
        assert_eq!(events(&mut client), [lost(true)]);
        assert!(client.observations.is_empty());
        receive(&mut client, &notification(3, 2, vec![3]));
        assert_eq!(only(&mut client), empty(MessageType::Reset, 2));
        assert!(events(&mut client).is_empty());

        // Nothing tells the peer of another, so the observation goes on, unless that was the last.
        let quiet = |mut packet: Packet| {
            packet.header.set_type(MessageType::NonConfirmable);
            with_critical(packet)
        };
        let mut client = observes();
        receive(&mut client, &quiet(notification(3, 1, vec![3])));
        assert_eq!(events(&mut client), [lost(false)]);
        // One that is late is no loss.
        receive(&mut client, &quiet(notification(2, 2, vec![2])));
        assert!(events(&mut client).is_empty());
        assert!(sent(&mut client, START).is_empty());
        receive(&mut client, &notification(4, 3, vec![4]));
        assert_eq!(notified(&mut client), [[4]]);
        only(&mut client);
        let mut last = notification(5, 4, vec![]);
        last.clear_option(CoapOption::Observe);
        receive(&mut client, &quiet(last));
        assert_eq!(events(&mut client), [lost(true)]);
        assert!(client.observations.is_empty());
    }

    #[test]
    fn a_rejected_notification_ends_the_request_whose_first_value_is_being_fetched() {
        for kind in [MessageType::Confirmable, MessageType::NonConfirmable] {
            let mut client = transfers(BlockSize::B64);
            let mut get = request(RequestType::Get, "status", vec![]);
            observe::set_action(&mut get, Action::Register);
            let id = client.send(get).unwrap();
            let get = only(&mut client);
            answer(&mut client, &get, first_block(1, 0, 1));
            let fetch = only(&mut client);
            let mut rejected = with_critical(notification(2, 1, vec![2]));
            rejected.header.set_type(kind);
            receive(&mut client, &rejected);
            if kind == MessageType::Confirmable {
                assert_eq!(only(&mut client), empty(MessageType::Reset, 1));
                let failed = Event::Failed(id, Failure::Option(CRITICAL));
                assert_eq!(events(&mut client), [failed]);
                assert!(client.requests.is_empty() && client.observations.is_empty());
                // Sent again until the peer has it, as it counts as outstanding until then.
                assert!(client.poll_timeout().is_some());
                answer(&mut client, &fetch, last_block(1));
                assert!(events(&mut client).is_empty());
                assert_eq!(client.poll_timeout(), None);
            } else {
                // The value that is fetched may still come.
                assert!(events(&mut client).is_empty());
                answer(&mut client, &fetch, last_block(1));
                assert_eq!(answered(&mut client).payload.len(), 73);
            }
        }
    }

    #[test]
    fn a_first_answer_with_an_option_that_is_not_understood_ends_the_observation() {
        let (mut client, get) = observing();
        answer(
            &mut client,
            &get,
            with_critical(notification(1, 0, vec![1])),
        );
        let [Event::Failed(_, Failure::Option(CRITICAL))] = &events(&mut client)[..] else {
            panic!("it did not fail");
        };
        // The peer observes, and learns from the reset of the next that it is over.
        receive(&mut client, &notification(2, 5, vec![2]));
        assert_eq!(only(&mut client), empty(MessageType::Reset, 5));
        assert!(events(&mut client).is_empty());
    }

    #[test]
    fn a_cancellation_is_sent_again_when_what_comes_is_a_notification_that_is_rejected() {
        for kind in [MessageType::Confirmable, MessageType::NonConfirmable] {
            let mut client = observes();
            client.cancel(b"status");
            let cancel = only(&mut client);
            let mut rejected = with_critical(notification(2, 1, vec![2]));
            rejected.header.set_type(kind);
            receive(&mut client, &rejected);
            if kind == MessageType::Confirmable {
                assert_eq!(only(&mut client), empty(MessageType::Reset, 1));
            }
            let again = client.poll_timeout().unwrap();
            client.handle_timeout(again);
            assert_eq!(sent(&mut client, again), [cancel]);
            assert!(events(&mut client).is_empty());
        }
    }

    #[test]
    fn a_first_block_that_is_no_use_ends_the_observation_only_when_it_is_the_last() {
        // It is over the limit, or it is shorter than its option says.
        let too_large = first_block(2, 1, 2);
        let mut invalid = first_block(2, 1, 2);
        invalid.payload.truncate(10);
        for (block, failure) in [(too_large, Failure::TooLarge), (invalid, Failure::Invalid)] {
            let mut value = block.clone();
            value.clear_option(CoapOption::Observe);
            let mut error = value.clone();
            error.header.code = MessageClass::Response(ResponseType::NotFound);
            for (notification, last) in [(block, false), (value, true), (error, true)] {
                let mut client = observes();
                client.params.max_response_body = 15;
                receive(&mut client, &notification);
                let lost = Event::NotificationLost {
                    token: b"status".to_vec(),
                    failure: Some(failure.clone()),
                    last,
                };
                assert_eq!(events(&mut client), [lost]);
                assert_eq!(client.observations.is_empty(), last);
            }
        }
    }

    #[test]
    fn nothing_follows_a_large_last_notification_that_is_lost() {
        for taken in [false, true] {
            let mut client = observes();
            let mut last = first_block(2, 1, 2);
            last.clear_option(CoapOption::Observe);
            receive(&mut client, &last);
            let [_, block] = &sent(&mut client, START)[..] else {
                panic!("no block is asked for");
            };
            if taken {
                let observation = client.take_observation(b"status").unwrap();
                assert!(observation.was_interrupted() && observation.has_ended());
                client.resume(observation);
                assert!(events(&mut client).is_empty());
            } else {
                let gone = response(ResponseType::NotFound, vec![]);
                answer(&mut client, block, gone);
                let lost = Event::NotificationLost {
                    token: b"status".to_vec(),
                    failure: Some(Failure::Changed),
                    last: true,
                };
                assert_eq!(events(&mut client), [lost]);
            }
            assert!(client.observations.is_empty() && client.requests.is_empty());
            receive(&mut client, &notification(3, 2, vec![3]));
            assert!(is_reset(&only(&mut client), 2));
        }
    }

    #[test]
    fn a_first_value_that_cannot_be_had_whole_observes_nothing() {
        let (mut client, get) = observing();
        answer(&mut client, &get, first_block(1, 0, 1));
        let block = only(&mut client);
        answer(&mut client, &block, last_block(9));
        let [Event::Failed(id, Failure::Changed)] = events(&mut client)[..] else {
            panic!("it did not fail");
        };
        assert_eq!(id, get.header.message_id);
        receive(&mut client, &notification(2, 1, vec![]));
        assert!(is_reset(&only(&mut client), 1));
    }

    #[test]
    fn an_observation_goes_on_at_another_address() {
        let mut old = observes();
        receive(&mut old, &notification(5, 1, vec![5]));
        old.poll_event();
        only(&mut old);
        let observation = old.take_observation(b"status").unwrap();
        assert!(!observation.was_interrupted());
        receive(&mut old, &notification(6, 2, vec![6]));
        assert!(is_reset(&only(&mut old), 2));

        let mut new = transfers(BlockSize::B64);
        new.resume(observation);
        receive(&mut new, &notification(4, 1, vec![4]));
        receive(&mut new, &notification(7, 2, vec![7]));
        assert_eq!(notified(&mut new), [[7]]);
        sent(&mut new, START);
        receive(&mut new, &first_block(8, 3, 8));
        let [_, block] = &sent(&mut new, START)[..] else {
            panic!("no block is asked for");
        };
        assert_eq!(show(block), "Get 2:1/0/64");
        assert_eq!(block.get_option(CoapOption::UriPath).unwrap().len(), 1);
        let observation = new.take_observation(b"status").unwrap();
        assert!(observation.was_interrupted());
    }

    #[test]
    fn the_token_of_an_observation_is_in_use() {
        let mut client = observes();
        let get = request(RequestType::Get, "status", vec![]);
        assert_eq!(client.send(get.clone()), Err(SendError::TokenInUse));
        client.forget(b"status");
        client.send(get).unwrap();
    }

    fn asks_for(echo: &[u8]) -> Packet {
        let mut refusal = bare(ResponseType::Unauthorized);
        refusal.add_option(ECHO, echo.to_vec());
        refusal
    }

    fn echo(packet: &Packet) -> Option<&[u8]> {
        packet.get_first_option(ECHO).map(Vec::as_slice)
    }

    #[test]
    fn a_request_is_sent_once_more_with_the_echo_option_of_its_refusal() {
        let mut client = transfers(BlockSize::B64);
        let id = client.send(request(RequestType::Put, "a", body(20)));
        let first = only(&mut client);
        assert_eq!(echo(&first), None);
        answer(&mut client, &first, asks_for(b"one"));
        assert!(events(&mut client).is_empty());
        let second = only(&mut client);
        assert_eq!(echo(&second), Some(&b"one"[..]));
        assert_eq!(second.payload, first.payload);
        assert_eq!(second.get_token(), first.get_token());
        assert_ne!(second.header.message_id, first.header.message_id);

        // It has only one more try, whatever the peer says.
        answer(&mut client, &second, asks_for(b"two"));
        assert_eq!(show(&answered(&mut client)), "4.01");
        assert!(sent(&mut client, START).is_empty() && client.requests.is_empty());

        // What ends it has the ID that the caller knows. Nothing is left for the next request.
        let id = id.unwrap();
        for option in [None, Some(&b"x"[..])] {
            client
                .send(request(RequestType::Put, "a", body(20)))
                .unwrap();
            let next = only(&mut client);
            assert_eq!(echo(&next), None);
            assert_ne!(next.header.message_id, id);
            if let Some(option) = option {
                answer(&mut client, &next, asks_for(option));
                let again = only(&mut client).header.message_id;
                receive(&mut client, &empty(MessageType::Reset, again));
                let rejected = Event::Rejected(next.header.message_id);
                assert_eq!(events(&mut client), [rejected]);
            } else {
                answer(&mut client, &next, bare(ResponseType::Changed));
                assert_eq!(show(&answered(&mut client)), "2.04");
            }
        }
    }

    #[test]
    fn an_echo_option_that_is_malformed_or_not_in_a_4_01_sends_nothing_again() {
        let mut in_success = bare(ResponseType::Changed);
        in_success.add_option(ECHO, b"later".to_vec());
        let mut in_another_error = bare(ResponseType::Forbidden);
        in_another_error.add_option(ECHO, b"later".to_vec());
        let not_used = [
            bare(ResponseType::Unauthorized),
            asks_for(b""),
            asks_for(&[7; 41]),
            in_success,
            in_another_error,
        ];
        let mut client = transfers(BlockSize::B64);
        for response in not_used {
            client
                .send(request(RequestType::Post, "a", vec![]))
                .unwrap();
            let post = only(&mut client);
            let code = show(&response);
            answer(&mut client, &post, response);
            assert_eq!(show(&answered(&mut client)), code);
            assert!(sent(&mut client, START).is_empty());
        }
        for length in [1, 40] {
            client
                .send(request(RequestType::Post, "a", vec![]))
                .unwrap();
            let post = only(&mut client);
            answer(&mut client, &post, asks_for(&[7; 40][..length]));
            let again = only(&mut client);
            assert_eq!(echo(&again).unwrap().len(), length);
            answer(&mut client, &again, bare(ResponseType::Changed));
            answered(&mut client);
        }
    }

    /// Also when the peer only says then that the request has to go in blocks.
    #[test]
    fn the_rest_of_a_notification_is_asked_for_with_the_tag_that_the_request_had_last() {
        for length in [150, 40] {
            let mut client = transfers(BlockSize::B64);
            let mut fetch = request(RequestType::Fetch, "a", body(length));
            observe::set_action(&mut fetch, Action::Register);
            client.send(fetch).unwrap();
            let first = only(&mut client);
            let refusal = match length {
                150 => asks_for(b"one"),
                _ => with(
                    bare(ResponseType::RequestEntityTooLarge),
                    CoapOption::Block1,
                    0,
                    false,
                    16,
                ),
            };
            answer(&mut client, &first, refusal);
            let mut block = only(&mut client);
            let tag = block.get_option(REQUEST_TAG).cloned();
            assert!(tag.is_some());
            assert_ne!(first.get_option(REQUEST_TAG), tag.as_ref());
            loop {
                let of = Block::read(&block, CoapOption::Block1).unwrap().unwrap();
                if !of.more {
                    break;
                }
                let mut go_on = bare(ResponseType::Continue);
                of.write(&mut go_on, CoapOption::Block1);
                answer(&mut client, &block, go_on);
                block = only(&mut client);
            }
            let values = |sequence| {
                let mut values = response(ResponseType::Content, body(10));
                observe::set_sequence(&mut values, sequence);
                values
            };
            answer(&mut client, &block, values(1));
            answered(&mut client);

            let mut large = with(values(2), CoapOption::Block2, 0, true, 64);
            large.payload = body(64);
            large.add_option(CoapOption::ETag, vec![1]);
            large.set_token(b"a".to_vec());
            large.header.set_type(MessageType::NonConfirmable);
            large.header.message_id = 0x7777;
            receive(&mut client, &large);
            assert_eq!(only(&mut client).get_option(REQUEST_TAG), tag.as_ref());
        }
    }

    #[test]
    fn a_large_request_begins_again_with_the_echo_option_in_each_block() {
        // Refused at its first, a middle and its last block.
        for refused in 0..3 {
            let mut client = transfers(BlockSize::B64);
            client
                .send(request(RequestType::Put, "a", body(150)))
                .unwrap();
            let next = |client: &mut Transfers, block: &Packet| {
                let num = Block::read(block, CoapOption::Block1).unwrap().unwrap();
                let mut go_on = bare(ResponseType::Continue);
                num.write(&mut go_on, CoapOption::Block1);
                answer(client, block, go_on);
                only(client)
            };
            let mut block = only(&mut client);
            for _ in 0..refused {
                block = next(&mut client, &block);
            }
            let tag = block.get_option(REQUEST_TAG).cloned();
            answer(&mut client, &block, asks_for(b"one"));
            let mut block = only(&mut client);
            let mut whole: Vec<u8> = Vec::new();
            for expected in ["Put 1:0/1/64", "Put 1:1/1/64", "Put 1:2/0/64"] {
                assert_eq!(show(&block), expected);
                assert_eq!(echo(&block), Some(&b"one"[..]));
                // So that its blocks are not taken for those of before.
                assert_ne!(block.get_option(REQUEST_TAG), tag.as_ref());
                assert_eq!(block.get_option(REQUEST_TAG).unwrap().len(), 1);
                whole.extend(&block.payload);
                if expected != "Put 1:2/0/64" {
                    block = next(&mut client, &block);
                }
            }
            assert_eq!(whole, body(150));
            answer(&mut client, &block, bare(ResponseType::Changed));
            assert_eq!(show(&answered(&mut client)), "2.04");
        }
    }

    /// RFC 7252, section 4.6.
    #[test]
    fn a_message_with_long_options_has_smaller_blocks_and_fits_in_a_packet() {
        // The path takes so many bytes, in segments of 100.
        for (path, length, blocks) in [(0, 1024, 1), (300, 1024, 2), (300, 900, 2), (900, 600, 5)] {
            let params = params(BlockSize::B1024);
            let mut pair = Pair::new(params, params);
            let segments = path / 100;
            let mut put = request(RequestType::Put, "a", body(length));
            for _ in 0..segments {
                put.add_option(CoapOption::UriPath, vec![b'x'; 100]);
            }
            pair.client.send(put).unwrap();
            let happened = pair.run(|_| {
                let mut large = response(ResponseType::Content, body(length));
                for _ in 0..segments {
                    large.add_option(CoapOption::LocationPath, vec![b'y'; 100]);
                }
                large
            });
            assert_eq!(pair.requests[0].payload, body(length));
            assert!(
                matches!(&happened[..], [Event::Response(it)] if it.payload == body(length)),
                "{happened:?}"
            );
            // Those of the request, and those of the response.
            assert_eq!(pair.count, 2 * (2 * blocks - 1), "{path} {length}");
        }
    }

    #[test]
    fn a_request_in_blocks_has_room_for_its_tag_whatever_its_options_take() {
        for length in 0..=255 {
            let mut client = transfers(BlockSize::B1024);
            let mut put = request(RequestType::Put, "a", body(3000));
            put.add_option(CoapOption::UriPath, vec![b'x'; length]);
            assert!(client.send(put).is_ok(), "{length}");
            let first = only(&mut client).to_bytes().unwrap();
            assert!(first.len() <= exchange::MAX_MESSAGE, "{length}");
        }
    }

    #[test]
    fn the_rest_of_a_large_response_is_asked_for_again_with_the_echo_option() {
        let mut client = transfers(BlockSize::B64);
        client.send(request(RequestType::Get, "a", vec![])).unwrap();
        let get = only(&mut client);
        let large = response(ResponseType::Content, body(100));
        let (_, first, _) = split(large.clone(), 0, BlockSize::B64, exchange::MAX_MESSAGE).unwrap();
        let (_, last, _) = split(large, 64, BlockSize::B64, exchange::MAX_MESSAGE).unwrap();
        answer(&mut client, &get, first);
        let block = only(&mut client);
        answer(&mut client, &block, asks_for(b"one"));
        let block = only(&mut client);
        assert_eq!(show(&block), "Get 2:1/0/64");
        assert_eq!(echo(&block), Some(&b"one"[..]));
        answer(&mut client, &block, last);
        assert_eq!(answered(&mut client).payload, body(100));
    }

    #[test]
    fn an_observation_begins_and_ends_with_the_echo_option_it_is_asked_for() {
        let (mut client, get) = observing();
        answer(&mut client, &get, asks_for(b"one"));
        let again = only(&mut client);
        assert_eq!(observe::action(&again), Some(Action::Register));
        assert_eq!(echo(&again), Some(&b"one"[..]));
        let mut value = response(ResponseType::Content, vec![1]);
        observe::set_sequence(&mut value, 1);
        answer(&mut client, &again, value);
        answered(&mut client);
        receive(&mut client, &notification(2, 1, vec![2]));
        assert_eq!(notified(&mut client), [[2]]);
        sent(&mut client, START);

        client.cancel(b"status");
        let cancel = only(&mut client);
        answer(&mut client, &cancel, asks_for(b"two"));
        let again = only(&mut client);
        assert_eq!(observe::action(&again), Some(Action::Deregister));
        assert_eq!(echo(&again), Some(&b"two"[..]));
        answer(&mut client, &again, asks_for(b"three"));
        assert!(sent(&mut client, START).is_empty() && client.cancels.is_empty());

        // A notification answers no request, so there is none to send again.
        let mut client = observes();
        let mut last = asks_for(b"four");
        last.header.set_type(MessageType::Confirmable);
        last.header.message_id = 9;
        last.set_token(b"status".to_vec());
        receive(&mut client, &last);
        assert!(client.requests.is_empty() && client.observations.is_empty());
        assert_eq!(show(&only(&mut client)), "0.00");
    }

    #[test]
    fn a_request_is_admitted_with_its_first_and_its_last_block() {
        let mut server = transfers(BlockSize::B64);
        let block = |num, more, echo: &[u8]| {
            let put = request(RequestType::Put, "a", vec![num as u8; 64]);
            let mut put = with(put, CoapOption::Block1, num, more, 64);
            put.add_option(ECHO, echo.to_vec());
            put
        };
        let mut id = 0;
        let mut ask = |server: &mut Transfers, mut packet: Packet, admission| {
            id += 1;
            packet.header.message_id = id;
            let datagram = packet.to_bytes().unwrap();
            let mut asked = 0;
            let admit = |_: &Packet| {
                asked += 1;
                admission
            };
            server.receive_as(&datagram, START, admit, |_| Body::Whole(usize::MAX));
            (asked, sent(server, START).pop())
        };
        let (asked, taken) = ask(&mut server, block(0, true, b"new"), Admission::Take);
        assert_eq!(
            (asked, show(&taken.unwrap()).as_str()),
            (1, "2.31 1:0/1/64")
        );
        // One that was held back does not end what is on its way.
        let old = || block(0, true, b"old");
        let (_, refusal) = ask(&mut server, old(), Admission::Echo([7; 8]));
        let refusal = refusal.unwrap();
        assert_eq!(show(&refusal), "4.01");
        assert_eq!(echo(&refusal), Some(&[7; 8][..]));
        assert_eq!(ask(&mut server, old(), Admission::Ignore), (1, None));
        assert!(events(&mut server).is_empty());
        // Those between are not looked at.
        let (asked, _) = ask(&mut server, block(1, true, b"x"), Admission::Ignore);
        assert_eq!(asked, 0);
        // The last is, and can come again.
        let last = || block(2, false, b"x");
        assert_eq!(ask(&mut server, last(), Admission::Ignore), (1, None));
        let (asked, refusal) = ask(&mut server, last(), Admission::Echo([8; 8]));
        assert_eq!((asked, show(&refusal.unwrap()).as_str()), (1, "4.01"));
        assert!(events(&mut server).is_empty());
        assert_eq!(ask(&mut server, last(), Admission::Take), (1, None));
        assert_eq!(super::tests::asked(&mut server).payload.len(), 192);
    }

    #[test]
    fn the_last_block_is_sent_again_once_when_the_echo_option_got_too_old() {
        for refused_again in [false, true] {
            let mut client = transfers(BlockSize::B64);
            client
                .send(request(RequestType::Put, "a", body(100)))
                .unwrap();
            let first = only(&mut client);
            answer(&mut client, &first, asks_for(b"one"));
            let first = only(&mut client);
            let go_on = with(
                bare(ResponseType::Continue),
                CoapOption::Block1,
                0,
                true,
                64,
            );
            answer(&mut client, &first, go_on);
            let last = only(&mut client);
            assert_eq!(echo(&last), Some(&b"one"[..]));
            answer(&mut client, &last, asks_for(b"two"));
            let again = only(&mut client);
            assert_eq!(show(&again), "Put 1:1/0/64");
            assert_eq!(echo(&again), Some(&b"two"[..]));
            assert_eq!(again.get_option(ECHO).unwrap().len(), 1);
            assert_eq!(again.get_option(REQUEST_TAG), last.get_option(REQUEST_TAG));
            assert_eq!(again.payload, last.payload);
            let (end, code) = match refused_again {
                true => (asks_for(b"three"), "4.01"),
                false => (bare(ResponseType::Changed), "2.04"),
            };
            answer(&mut client, &again, end);
            assert_eq!(show(&answered(&mut client)), code);
            assert!(sent(&mut client, START).is_empty());
        }
    }
}
