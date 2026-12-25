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
//! FETCH requests to one URI are of different things. So there is one such request at a time. When
//! the peer begins a large notification of another observation meanwhile, what was fetched may be
//! of both, and is asked for again from the start, up to 3 times. After that it is
//! [`Failure::Changed`]. If the blocks have no ETag option, the response is kept back for as long
//! as a notification that is lost and sent again once may take, 3 seconds by default. One that
//! comes later than that, or never, leaves no sign that the response is of both. Nor does a large
//! answer to a request that begins or ends an observation, when it is lost.

use alloc::{
    collections::{LinkedList, VecDeque},
    vec::Vec,
};
use core::time::Duration;

use coap_lite::{
    CoapOption, MessageClass, MessageType, Packet, RequestType, ResponseType,
    option_value::OptionValueU32,
};

use crate::{
    exchange::{self, Exchanges, SendError},
    observe::{self, Action, Order},
};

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
}

/// The limits and preferences of block-wise transfers with one peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    /// Those of the messages that carry the blocks.
    pub exchange: exchange::Params,
    /// The size of the blocks sent and asked for. A body no larger is sent whole. The peer may
    /// make it smaller.
    pub block_size: BlockSize,
    /// Whether a request says that `block_size` is wanted before the response shows that it
    /// is large: a GET, a FETCH, and any request that is itself sent in blocks. Without it the
    /// first block of a response may be larger than `block_size`. With it a peer that has no
    /// block-wise transfers refuses the request, with 4.02 (Bad Option).
    pub negotiate_early: bool,
    /// The largest response that is received in blocks, in bytes. A larger one is
    /// [`Failure::TooLarge`].
    pub max_body: usize,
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
            max_body: 64 * 1024,
            max_request_body: 64 * 1024,
            max_transfers: 4,
            idle_timeout: Duration::from_secs(247),
        }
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
    /// The peer has the whole message with this ID. The answer to a request is still to come. It
    /// can come twice for a FETCH, the second time when the answer is only kept back.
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
}

/// Why a transfer cannot go on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Failure {
    /// The response is larger than [`Params::max_body`], or the body has more blocks than can
    /// be numbered.
    TooLarge,
    /// The response changed between two blocks, or the peer no longer has the rest of it. Asking
    /// again may work.
    Changed,
    /// The peer broke the protocol: its answer does not fit the block it is for.
    Invalid,
}

/// The value of a Block1 or Block2 option (RFC 7959, section 2.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Block {
    num: u32,
    more: bool,
    size: BlockSize,
}

/// Why a block option cannot be used.
#[derive(Debug, PartialEq, Eq)]
enum BadBlock {
    /// It is there twice or is too long, which makes it an option that is not recognised
    /// (RFC 7252, sections 5.4.3 and 5.4.5).
    Option,
    /// It has the reserved size.
    Size,
}

impl Block {
    /// The block of `size` at `offset`, a multiple of it. `None` if its number is too large.
    fn at(offset: usize, more: bool, size: BlockSize) -> Option<Self> {
        let num = u32::try_from(offset / size.bytes()).ok()?;
        (num < 1 << 20).then_some(Self { num, more, size })
    }

    fn read(packet: &Packet, option: CoapOption) -> Result<Option<Self>, BadBlock> {
        let mut values = packet.get_option(option).into_iter().flatten();
        let Some(value) = values.next() else {
            return Ok(None);
        };
        if value.len() > 3 || values.next().is_some() {
            return Err(BadBlock::Option);
        }
        let value = value
            .iter()
            .fold(0, |value, byte| value << 8 | u32::from(*byte));
        let size = BlockSize::ALL.get((value & 7) as usize);
        Ok(Some(Self {
            num: value >> 4,
            more: value & 8 != 0,
            size: *size.ok_or(BadBlock::Size)?,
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

/// Request-Tag (RFC 9175, section 3.2), which coap-lite has no name for. It tells the blocks of
/// one request from those of another to the same resource.
const REQUEST_TAG: CoapOption = CoapOption::Unknown(292);

type Options = Vec<(u16, LinkedList<Vec<u8>>)>;

fn options(packet: &Packet, wanted: impl Fn(CoapOption) -> bool) -> Options {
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
            options: options(request, |option| same(option) && option != REQUEST_TAG),
            tag: options(request, |option| option == REQUEST_TAG),
        }
    }

    fn differs_only_in_tag(&self, other: &Self) -> bool {
        self.code == other.code && self.options == other.options
    }
}

/// The options of the URI.
fn resource(request: &Packet) -> Options {
    options(request, |option| {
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

/// Whether the code is 2.xx.
fn succeeded(response: &Packet) -> bool {
    u8::from(response.header.code) >> 5 == 2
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
    /// The body of a FETCH whose response comes in blocks, to ask for it again.
    body: Vec<u8>,
    /// The Observe option of the first response, which one asked for again does not have.
    sequence: Option<LinkedList<Vec<u8>>>,
    /// How many times it was asked for again from the start.
    repeats: u8,
    /// It is to be asked for again, and has not been.
    waiting: bool,
    /// Nobody wants the response any more, but until it comes the peer may still begin it, so no
    /// other FETCH may be sent.
    abandoned: bool,
    /// The peer sent the first block of another response since the request was sent, so the next
    /// blocks may be of that.
    suspect: bool,
    /// Every block so far has an ETag option.
    tagged: bool,
    /// The whole response, until `expires`, while it may still turn out to be of two.
    settling: Option<Packet>,
}

/// How many times a response is asked for again from the start.
const MAX_REPEATS: u8 = 3;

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
    /// How many times it may be sent again when what comes is a notification.
    repeats: u8,
}

/// Enough for the notifications that were under way when it was sent. A peer that sends more is
/// told by the reset of the next.
const CANCEL_REPEATS: u8 = 3;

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
            body: Vec::new(),
            sequence: None,
            repeats: 0,
            waiting: false,
            abandoned: false,
            suspect: false,
            tagged: true,
            settling: None,
        }
    }

    /// Gives it the place of an older one of the same observation. That may be of the caller's
    /// request, which this then answers.
    fn replace(&mut self, older: &Self) {
        if !older.notification {
            self.notification = false;
            self.id = older.id;
        }
    }

    /// Whether the peer may be at work on it, so that no other FETCH to the resource may be sent.
    fn is_fetching(&self) -> bool {
        is_fetch(&self.request) && !self.waiting && self.settling.is_none()
    }

    /// Whether only this layer waits for what the peer owes.
    fn owed(&self) -> bool {
        self.repeats > 0 || self.midway()
    }

    /// Goes back to the start. The rest is as the caller asked, but it does not observe.
    fn start_again(&mut self, token: Vec<u8>, params: &Params) {
        let response = self.settling.take().or(self.response.take());
        self.response = None;
        if self.sequence.is_none() {
            let sequence =
                response.and_then(|first| first.get_option(CoapOption::Observe).cloned());
            self.sequence = sequence;
        }
        let known = self.token().to_vec();
        self.request = without(&self.request, &[CoapOption::Observe, REQUEST_TAG]);
        self.request.set_token(token);
        self.request.payload = self.body.clone();
        self.observation = Some(known);
        self.offset = 0;
        self.size = params.block_size;
        self.repeats += 1;
        self.due = true;
        self.waiting = true;
        self.suspect = false;
        self.tagged = true;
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

    fn receive(&mut self, response: Packet, params: &Params) -> Next {
        if self.response.is_some() {
            return self.receive_block(response, params);
        }
        let hint = Block::read(&response, CoapOption::Block1);
        let smaller = hint.ok().flatten().map(|block| block.size);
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
        self.receive_block(response, params)
    }

    /// Takes the response, or a block of it.
    fn receive_block(&mut self, mut response: Packet, params: &Params) -> Next {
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
            let same_tag = first.get_first_option(CoapOption::ETag).is_some()
                && first.get_first_option(CoapOption::ETag)
                    == response.get_first_option(CoapOption::ETag);
            let gone = [
                ResponseType::BadRequest,
                ResponseType::RequestEntityIncomplete,
            ];
            if !succeeded(&response) && (code != first.header.code || block.is_none()) {
                // The request was good before, so with these it is the block that cannot be had.
                // A later block is of a response that took the place of the first.
                if gone.map(MessageClass::Response).contains(&code) || !first_block {
                    return Next::Fail(Failure::Changed);
                }
                // An answer of its own, not a part of the first.
                self.response = None;
            } else if code != first.header.code
                || differs(first, &response, CoapOption::ETag)
                || differs(first, &response, CoapOption::ContentFormat)
                // What had more blocks is now one.
                || only_block && !same_tag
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
        self.tagged &= response.get_first_option(CoapOption::ETag).is_some();
        let size = received.saturating_add(response.payload.len());
        let announced = size_option(&response, CoapOption::Size2).unwrap_or(0);
        if (block.more || received > 0) && size > params.max_body
            || block.more && announced > params.max_body
        {
            return Next::Fail(Failure::TooLarge);
        }
        let whole_response = match self.response.take() {
            Some(mut first) => {
                first.payload.append(&mut response.payload);
                first
            }
            None => response,
        };
        if !block.more {
            return Next::Response(whole(whole_response));
        }
        if received == 0 {
            self.size = params.block_size;
            let body = core::mem::take(&mut self.request.payload);
            // That of a notification has it already.
            if is_fetch(&self.request) && !body.is_empty() {
                self.body = body;
            }
        }
        self.size = self.size.min(block.size);
        self.response = Some(whole_response);
        Next::Block
    }
}

fn is_fetch(request: &Packet) -> bool {
    request.header.code == MessageClass::Request(RequestType::Fetch)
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
    /// `None` until the time is known.
    expires: Option<Duration>,
}

/// A response the peer fetches in blocks.
struct Kept {
    key: Key,
    /// Of the request that it answers.
    token: Vec<u8>,
    response: Packet,
    /// When the peer last asked for a block of it.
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
    /// The one longest without use first.
    kept: VecDeque<Kept>,
    /// The oldest first.
    asked: VecDeque<Asked>,
    /// The last IDs of messages the caller does not know of, as many as `max_remembered`. An
    /// event about one that is not of a request under way is not for the caller.
    hidden: VecDeque<u16>,
    /// The Request-Tag of the next request sent in blocks.
    next_tag: u32,
    /// Tells the token of the next notification fetched in blocks from that of the observation.
    next_fetch: u32,
    /// Whether the datagram being received begins a response that the peer may have mixed up with
    /// another under way.
    collided: bool,
    /// The FETCH requests that the peer began a large response to in the last
    /// [`settling_time`](Self::settling_time), by token, and when.
    begun: Vec<(Vec<u8>, Duration)>,
    /// A FETCH was given up since the last datagram, which the peer may still answer.
    dropped: bool,
    /// An observation made with a FETCH was given up here, and the peer may not know.
    stray: bool,
    events: VecDeque<Event>,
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
            kept: VecDeque::new(),
            asked: VecDeque::new(),
            hidden: VecDeque::new(),
            next_tag: seed,
            next_fetch: 0,
            collided: false,
            begun: Vec::new(),
            dropped: false,
            stray: false,
            events: VecDeque::new(),
        }
    }

    /// Sends a request, or a response with no request to answer, which is not split: see
    /// [`notify`](Self::notify). Returns the message ID it was given, which the events about it
    /// carry.
    ///
    /// Its Block1, Block2, Size1 and Request-Tag options are replaced.
    ///
    /// A transfer that stops halfway ends with [`Event::TimedOut`]. A request the peer has whole
    /// may still never be answered: [`Event::Acknowledged`] says so of a confirmable one. Give up
    /// on it with [`forget`](Self::forget).
    ///
    /// One with [`Action::Register`] observes, unless its response is an error or has no
    /// [`sequence`](observe::sequence) number, or never comes. The [`Event::Notification`]s follow
    /// the response until [`cancel`](Self::cancel) or [`forget`](Self::forget). For each
    /// observation up to [`Params::max_body`] is held while a large notification is received, and
    /// as much again for one made with a FETCH, so limit how many there are. The blocks are asked
    /// for with tokens made from that of the request, which are as hard to guess.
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
        if outgoing.uploads() {
            let last = outgoing.request.payload.len() - 1;
            if Block::at(last, false, outgoing.size).is_none() {
                return Err(SendError::TooLarge);
            }
            if self.is_uploading(&outgoing.resource) {
                return Err(SendError::InProgress);
            }
            self.tag(&mut outgoing.request);
        }
        if is_fetch(&outgoing.request)
            && self.requests.iter().any(|request| {
                (request.waiting || request.is_fetching()) && request.resource == outgoing.resource
            })
        {
            return Err(SendError::InProgress);
        }
        let message = outgoing
            .message(self.params.negotiate_early)
            .ok_or(SendError::TooLarge)?;
        let id = self.exchanges.send(message)?;
        self.hidden.retain(|hidden| *hidden != id);
        outgoing.id = id;
        outgoing.message_id = id;
        if observe::action(&outgoing.request) == Some(Action::Register) {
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
        let (response, mut message, more) = split(response, offset, size)?;
        if let Some(block) = block1 {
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
        let (response, mut message, more) = split(response, 0, observer.size)?;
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
    pub fn is_kept(&self, observer: &Observer) -> bool {
        self.kept.iter().any(|kept| kept.key == observer.key)
    }

    /// When the peer last asked for a block of what [is kept](Self::is_kept) for this observer.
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
        let restarted = self.uploads.iter().any(|upload| upload.key == asked.key);
        if asked.offset > 0 && !restarted && self.uploads.len() < self.params.max_transfers {
            let mut request = request.clone();
            request.payload.truncate(asked.offset);
            self.uploads.push(Upload {
                key: asked.key,
                request,
                expires: None,
            });
        }
    }

    /// Sends the requests that end observations no more, for when another peer may have the address.
    /// A peer that did not get its one is told when it sends its next notification, which is
    /// rejected.
    pub fn forget_cancels(&mut self) {
        for cancel in self.cancels.drain(..) {
            self.exchanges.forget(cancel.request.get_token());
        }
        let exchanges = &mut self.exchanges;
        self.requests.retain(|request| {
            if request.abandoned {
                exchanges.forget(request.request.get_token());
            }
            !request.abandoned
        });
    }

    /// Gives up on the request with this token: no more of it is sent, and a response to it is
    /// rejected. If it observes, the observation ends once the peer sends a notification and that
    /// is rejected.
    pub fn forget(&mut self, token: &[u8]) {
        self.stray |= self.observations.iter().any(|observation| {
            observation.token() == token && !observation.ending && is_fetch(&observation.request)
        });
        self.end_token(token);
    }

    fn end_token(&mut self, token: &[u8]) {
        self.exchanges.forget(token);
        self.cancels
            .retain(|cancel| cancel.request.get_token() != token);
        self.observations
            .retain(|observation| observation.token() != token);
        let exchanges = &mut self.exchanges;
        let dropped = &mut self.dropped;
        self.requests.retain(|request| {
            let other = request.token() != token;
            if !other {
                *dropped |= request.is_fetching();
                // That of the blocks may be another.
                exchanges.forget(request.request.get_token());
            }
            other
        });
    }

    /// Whether a request given to [`send`](Self::send) now goes out at once. Otherwise it waits for
    /// the peer to acknowledge others, also those that [`cancel`](Self::cancel) made.
    pub fn has_room(&self) -> bool {
        self.exchanges.has_room()
    }

    /// Ends the observation made with this token as [`forget`](Self::forget) does, and tells the
    /// peer now, with a request that no event is about (RFC 7641, section 3.6). When there is no
    /// room for it, or the peer never gets it, the peer learns it from its next notification.
    pub fn cancel(&mut self, token: &[u8]) {
        let observation = self.take_observation(token);
        self.forget(token);
        if let Some(mut observation) = observation.filter(|observation| !observation.ending) {
            observe::set_action(&mut observation.request, Action::Deregister);
            // So that it does not wait for ever for an answer.
            let header = &mut observation.request.header;
            header.set_type(MessageType::Confirmable);
            self.send_cancel(observation.request, CANCEL_REPEATS);
        }
    }

    /// Takes the observation made with this token away, for [`resume`](Self::resume). What has
    /// arrived of a large notification is dropped, and [`Observation::was_interrupted`] says so.
    ///
    /// Before the first response this gives up on the request that observes too, as
    /// [`forget`](Self::forget) does: there is no event for it.
    pub fn take_observation(&mut self, token: &[u8]) -> Option<Observation> {
        let index = self.observation(token)?;
        let mut observation = self.observations.remove(index);
        observation.interrupted = self.is_used(token);
        self.end_token(token);
        Some(observation)
    }

    /// Takes the notifications of an observation that was made in another [`Transfers`], such as
    /// that of the address the peer had before.
    pub fn resume(&mut self, observation: Observation) {
        self.forget(observation.token());
        if !observation.ending {
            self.observe(observation);
        }
    }

    /// Takes a datagram from the peer. Gives whether it acknowledges, rejects or answers a request
    /// that was sent, or a block of one, as
    /// [`Exchanges::receive`](crate::exchange::Exchanges::receive) does.
    pub fn receive(&mut self, datagram: &[u8], now: Duration) -> bool {
        self.receive_limited(datagram, now, |_| usize::MAX)
    }

    /// Takes a datagram from the peer, as [`receive`](Self::receive) does. `limit` gives how large
    /// the body of a request may be when it comes in blocks, from any one of its messages. It
    /// counts where it is lower than [`Params::max_request_body`].
    pub fn receive_limited(
        &mut self,
        datagram: &[u8],
        now: Duration,
        limit: impl Fn(&Packet) -> usize,
    ) -> bool {
        self.drop_idle(now);
        if core::mem::take(&mut self.dropped) {
            self.note_begun(Vec::new(), now);
        }
        self.collided = self.collide(datagram, now);
        let answers = self.exchanges.receive(datagram, now);
        self.take_events(now, &limit);
        self.send_due();
        answers
    }

    /// Sends again what was not acknowledged in time, or gives up on it, and ends the
    /// transfers the peer does not go on with.
    pub fn handle_timeout(&mut self, now: Duration) {
        self.exchanges.handle_timeout(now);
        self.take_events(now, &|_| usize::MAX);
        self.drop_idle(now);
        let (idle, requests) = core::mem::take(&mut self.requests)
            .into_iter()
            .partition(|request| request.expires.is_some_and(|expires| expires <= now));
        self.requests = requests;
        for mut request in idle {
            if let Some(response) = request.settling.take() {
                self.deliver(&request, response);
                continue;
            }
            self.exchanges.forget(request.request.get_token());
            self.fail(request, None, Event::TimedOut);
        }
        self.send_due();
    }

    /// When to call [`handle_timeout`](Self::handle_timeout), if nothing happens before.
    pub fn poll_timeout(&self) -> Option<Duration> {
        let uploads = self.uploads.iter().filter_map(|upload| upload.expires);
        let kept = self.kept.iter().filter_map(|kept| kept.expires);
        let requests = self.requests.iter().filter_map(|request| request.expires);
        uploads
            .chain(kept)
            .chain(requests)
            .chain(self.exchanges.poll_timeout())
            .min()
    }

    /// The next datagram to send now.
    pub fn poll_transmit(&mut self, now: Duration) -> Option<Vec<u8>> {
        self.send_due();
        let expires = now.saturating_add(self.params.idle_timeout);
        for kept in &mut self.kept {
            kept.expires.get_or_insert(expires);
        }
        for upload in &mut self.uploads {
            upload.expires.get_or_insert(expires);
        }
        for request in &mut self.requests {
            // A confirmable message is timed by its retransmissions until it is acknowledged.
            let confirmable = request.request.header.get_type() == MessageType::Confirmable;
            if !confirmable && !request.due && request.owed() {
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

    fn send_cancel(&mut self, request: Packet, repeats: u8) {
        let is_fetch = is_fetch(&request);
        // One too large for a message is not sent.
        if request.payload.len() <= self.params.block_size.bytes() {
            self.skip_ids();
            if let Ok(id) = self.exchanges.send(request.clone()) {
                self.hide(id);
                self.cancels.push(Cancel {
                    message_id: id,
                    request,
                    repeats,
                });
                return;
            }
        }
        self.stray |= is_fetch;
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

    /// Whether another large request to the resource is under way. The Request-Tag option keeps
    /// them apart only at a peer that heeds it.
    fn is_uploading(&self, resource: &Options) -> bool {
        self.requests
            .iter()
            .any(|request| !request.waiting && request.uploads() && request.resource == *resource)
    }

    /// Whether a request that is due has to wait for another to the same resource.
    fn is_blocked(&self, request: &Outgoing) -> bool {
        request.waiting
            && (request.uploads() && self.is_uploading(&request.resource)
                || self
                    .requests
                    .iter()
                    .any(|other| other.is_fetching() && other.resource == request.resource))
    }

    /// Whether the peer may at any time send a notification that it does not tell from the
    /// response to this request: one of another observation made with a FETCH to the resource, or
    /// of one that it may not know has ended.
    fn is_shared(&self, request: &Outgoing, now: Duration) -> bool {
        is_fetch(&request.request)
            && (self.stray
                // An observation may have ended just now, and its last notification be late.
                || self.begun.iter().any(|(token, at)| {
                    token.is_empty() && now < at.saturating_add(self.settling_time())
                })
                || self.cancels.iter().any(|cancel| is_fetch(&cancel.request))
                || self.observations.iter().any(|observation| {
                    is_fetch(&observation.request)
                        && observation.token() != request.token()
                        && resource(&observation.request) == request.resource
                }))
    }

    /// Looks whether a datagram begins a large response that no request under way is for: a
    /// notification, or the answer to a request that ends an observation. The peer may have
    /// dropped the one it kept for a FETCH to the same resource (RFC 7959, section 2.4), and which
    /// of the two it has now cannot be told, as datagrams can overtake each other. So each such
    /// request under way starts again. Gives whether there is one.
    fn collide(&mut self, datagram: &[u8], now: Duration) -> bool {
        let requests = self.requests.iter().map(|request| &request.request);
        let observations = self.observations.iter().map(|other| &other.request);
        if !requests.chain(observations).any(is_fetch)
            // Before it is parsed, as the exchanges do.
            || exchange::count_options(datagram)
                .is_none_or(|count| count > self.params.exchange.max_options)
        {
            return false;
        }
        let Ok(response) = Packet::from_bytes(datagram) else {
            return false;
        };
        let token = response.get_token().to_vec();
        let is_response = matches!(u8::from(response.header.code) >> 5, 2..=5);
        if !is_response || self.outgoing(&token).is_some() {
            return false;
        }
        let more = match Block::read(&response, CoapOption::Block2) {
            Ok(None) => false,
            Ok(Some(block)) if block.num == 0 => block.more,
            _ => return false,
        };
        let observations = self.observations.iter().map(|other| &other.request);
        let cancels = self.cancels.iter().map(|cancel| &cancel.request);
        let request = observations.chain(cancels).find(|r| r.get_token() == token);
        if request.is_some_and(|request| !is_fetch(request)) {
            return false;
        }
        // `None` for one that was forgotten here, but not yet by the peer.
        let of = request.map(resource);
        let is_known = request.is_some();
        let hit = self.requests.iter().filter(|request| {
            is_fetch(&request.request)
                && !request.waiting
                && request.token() != token
                && of.as_ref().is_none_or(|of| *of == request.resource)
                && (more || response.payload.len() > request.size.bytes())
        });
        let hit: Vec<_> = hit.map(|r| r.request.get_token().to_vec()).collect();
        for token in &hit {
            let Some(index) = self.outgoing(token) else {
                continue;
            };
            let mut request = self.requests.remove(index);
            if request.settling.is_some()
                && let Some(newer) = self
                    .requests
                    .iter_mut()
                    .find(|r| r.token() == request.token())
            {
                // That is asked for again in place of both.
                newer.repeats = newer
                    .repeats
                    .max(request.repeats.saturating_add(u8::from(newer.waiting)));
                newer.replace(&request);
            } else if request.response.is_none() && request.settling.is_none() {
                request.suspect = true;
                self.requests.push(request);
            } else {
                self.ask_again(request, now);
            }
        }
        if !more {
            return !hit.is_empty();
        }
        let of = if is_known { token } else { Vec::new() };
        self.note_begun(of.clone(), now);
        // One that was dropped since, such as for a newer one, is not among the requests.
        !hit.is_empty() || self.begun.iter().any(|(other, _)| *other != of)
    }

    /// Notes that the peer began a large response to the FETCH with this token, or to one that is
    /// not known, which is empty.
    fn note_begun(&mut self, token: Vec<u8>, now: Duration) {
        let time = self.settling_time();
        self.begun
            .retain(|(other, at)| *other != token && now < at.saturating_add(time));
        self.begun.push((token, now));
    }

    /// How long a sign that the peer has mixed two responses up may take to come: one that was
    /// lost and sent again once is here by then.
    fn settling_time(&self) -> Duration {
        let exchange = &self.params.exchange;
        exchange.ack_timeout.saturating_add(exchange.ack_random())
    }

    /// Asks for a response again from the start, once no other request is in the way. The request
    /// is not among the others any more.
    fn ask_again(&mut self, mut request: Outgoing, now: Duration) {
        self.exchanges.forget(request.request.get_token());
        if request.repeats >= MAX_REPEATS {
            let failure = Failure::Changed;
            self.fail(request, Some(failure), |id| Event::Failed(id, failure));
            return;
        }
        // Another token, so that a late answer to what was sent is not taken for the new one.
        let known = request.token().to_vec();
        let token = self.fetch_token(&known);
        request.start_again(token, &self.params);
        if request.uploads() {
            self.tag(&mut request.request);
        }
        request.expires = Some(now.saturating_add(self.params.idle_timeout));
        self.requests.push(request);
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
        while let Some(index) = self
            .requests
            .iter()
            .position(|request| request.due && !self.is_blocked(request))
        {
            self.skip_ids();
            let mut request = self.requests.remove(index);
            let sent = match request.message(self.params.negotiate_early) {
                Some(message) => self.exchanges.send(message),
                None => Err(SendError::TooLarge),
            };
            match sent {
                Ok(id) => {
                    request.message_id = id;
                    request.due = false;
                    if core::mem::take(&mut request.waiting) {
                        request.expires = None;
                    }
                    self.requests.push(request);
                    self.hide(id);
                }
                Err(SendError::Full) => {
                    // Tried again after the next event.
                    self.requests.push(request);
                    return;
                }
                Err(_) => {
                    let failure = Failure::TooLarge;
                    self.fail(request, Some(failure), |id| Event::Failed(id, failure));
                }
            }
        }
    }

    fn drop_idle(&mut self, now: Duration) {
        let live = |expires: Option<Duration>| expires.is_none_or(|expires| expires > now);
        self.uploads.retain(|upload| live(upload.expires));
        self.kept.retain(|kept| live(kept.expires));
    }

    fn take_events(&mut self, now: Duration, limit: &dyn Fn(&Packet) -> usize) {
        while let Some(event) = self.exchanges.poll_event() {
            match event {
                exchange::Event::Request(packet) => {
                    let limit = limit(&packet).min(self.params.max_request_body);
                    self.receive_request(packet, limit, now);
                }
                exchange::Event::Response(packet) => self.receive_response(packet, now),
                exchange::Event::Notification(packet) => self.receive_notification(packet, now),
                exchange::Event::Acknowledged(id) => self.receive_acknowledgement(id, now),
                exchange::Event::Rejected(id) => self.end(id, Event::Rejected),
                exchange::Event::TimedOut(id) => self.end(id, Event::TimedOut),
            }
        }
    }

    fn hide(&mut self, id: u16) {
        if self.hidden.len() >= self.params.exchange.max_remembered {
            self.hidden.pop_front();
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
        let stray = &mut self.stray;
        self.cancels.retain(|cancel| {
            let ended = cancel.message_id == message_id;
            *stray |= ended && is_fetch(&cancel.request);
            !ended
        });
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
    fn fail(
        &mut self,
        mut request: Outgoing,
        failure: Option<Failure>,
        event: impl Fn(u16) -> Event,
    ) {
        let token = request.token().to_vec();
        self.dropped |= request.is_fetching();
        if request.abandoned {
            return;
        }
        if self
            .requests
            .iter()
            .any(|r| r.token() == token && r.settling.is_some() && !r.notification)
        {
            // The caller has no answer yet, and no notification may come before it.
            self.replace_held(&mut request);
        }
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
            self.forget(&token);
            self.events.push_back(event(request.id));
        }
    }

    fn receive_acknowledgement(&mut self, message_id: u16, now: Duration) {
        let mut cancels = self.cancels.iter();
        let cancel = cancels.position(|cancel| cancel.message_id == message_id);
        if let Some(cancel) = cancel {
            // That is all it is for. The answer may never come.
            let request = self.cancels.remove(cancel).request;
            self.exchanges.forget(request.get_token());
            if is_fetch(&request) {
                self.note_begun(Vec::new(), now);
            }
            return;
        }
        let mut requests = self.requests.iter_mut();
        let id = match requests.find(|request| request.message_id == message_id) {
            Some(request) if request.owed() => {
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
        // The peer may still begin the response to one that was asked for again.
        let is_asked =
            |older: &Outgoing| older.repeats > 0 && older.is_fetching() && older.response.is_none();
        // It takes the place of what is still being fetched. What is whole and only kept back stays
        // until its time, or there would be no value while they come faster than that. Of two such
        // the first stays.
        let token = response.get_token();
        let mut same = (0..)
            .zip(&self.requests)
            .filter(|(_, r)| r.token() == token);
        let older = match (same.next(), same.next()) {
            (Some((_, held)), newer) if held.settling.is_some() => newer,
            (older, _) => older,
        };
        let older = older.map(|(index, _): (usize, _)| index);
        let mut older = older.map(|index| self.requests.remove(index));
        let first = Block::read(&response, CoapOption::Block2).ok().flatten();
        if let Some(mut older) = older.take_if(|older| {
            // The answer to that is as new, or it is asked for once more.
            let is_asked = older.repeats > 0 && older.settling.is_none();
            is_asked && sequence.is_some() && first.is_some_and(|block| block.more)
        }) {
            older.sequence = response.get_option(CoapOption::Observe).cloned();
            if older.response.is_some() {
                self.ask_again(older, now);
            } else {
                older.suspect = !older.waiting;
                self.requests.push(older);
            }
            return;
        }
        if let Some(older) = &older {
            self.dropped |= older.is_fetching();
            if !is_asked(older) {
                self.exchanges.forget(older.request.get_token());
            }
        }
        let Some(observation) = self.observations.get(index) else {
            return;
        };
        let mut request = observation.request.clone();
        let body = core::mem::take(&mut request.payload);
        let mut fetch = Outgoing::new(request, self.params.block_size);
        if is_fetch(&fetch.request) {
            fetch.body = body;
        }
        fetch.suspect = self.collided || older.as_ref().is_some_and(is_asked);
        fetch.notification = older.as_ref().is_none_or(|older| older.notification);
        fetch.id = older.as_ref().map_or(0, |older| older.id);
        if let Some(mut older) = older.filter(is_asked) {
            // Known by the token it was sent with, as the other has the observation's.
            older.observation = None;
            older.abandoned = true;
            self.requests.push(older);
        }
        self.go_on(fetch, response, now);
    }

    fn receive_response(&mut self, response: Packet, now: Duration) {
        let cancels = &mut self.cancels;
        let cancel = cancels
            .iter()
            .position(|cancel| cancel.request.get_token() == response.get_token());
        if let Some(cancel) = cancel {
            let cancel = cancels.remove(cancel);
            if is_fetch(&cancel.request) {
                self.note_begun(Vec::new(), now);
            }
            // One in the acknowledgement answers the request, whatever it has. Another with a
            // sequence number is a notification, sent before the peer had the request.
            let answers = response.header.get_type() == MessageType::Acknowledgement;
            if !answers && observe::sequence(&response).is_some() {
                if cancel.repeats > 0 {
                    self.send_cancel(cancel.request, cancel.repeats - 1);
                } else {
                    self.stray |= is_fetch(&cancel.request);
                }
            }
            return;
        }
        if let Some(index) = self.outgoing(response.get_token()) {
            let request = self.requests.remove(index);
            if request.abandoned {
                self.dropped = true;
                return;
            }
            self.go_on(request, response, now);
        }
    }

    /// Takes a response to a request, which is not among the others any more.
    fn go_on(&mut self, mut request: Outgoing, response: Packet, now: Duration) {
        let was_uploading = request.uploads();
        let rejected = whole_if_error(&response);
        let first = request.response.as_ref();
        let first_code = first.map(|first| first.header.code);
        let was_fetched = first_code.is_some();
        let sequence = observe::sequence(&response).filter(|_| succeeded(&response));
        match request.receive(response, &self.params) {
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
                }
                let begins = request.response.is_some() && !was_fetched;
                if begins {
                    self.start(&request, sequence, now);
                    let token = request.request.get_token().to_vec();
                    if self.observation(&token).is_some() {
                        let other = self.fetch_token(&token);
                        request.request.set_token(other);
                        request.observation = Some(token);
                    }
                }
                if begins && is_fetch(&request.request) {
                    self.note_begun(request.token().to_vec(), now);
                }
                if begins && request.suspect && is_fetch(&request.request) {
                    self.ask_again(request, now);
                    return;
                }
                request.due = true;
                request.expires = None;
                self.requests.push(request);
            }
            Next::Response(mut response) => {
                if !was_fetched && request.repeats == 0 {
                    self.start(&request, sequence, now);
                } else if !succeeded(&response) {
                    // An error may be to the request for a block, not to the one that observes.
                    if request.notification && first_code != Some(response.header.code) {
                        self.fail(request, Some(Failure::Changed), Event::Rejected);
                        return;
                    }
                } else if let Some(sequence) = &request.sequence {
                    response.set_option(CoapOption::Observe, sequence.clone());
                }
                if was_fetched
                    && succeeded(&response)
                    && !request.tagged
                    && self.is_shared(&request, now)
                {
                    // Nothing in it tells whether it is all of one. The other notification that
                    // would may be late, or lost and then sent again.
                    request.expires = Some(now.saturating_add(self.settling_time()));
                    request.settling = Some(response);
                    if !request.notification {
                        // The peer owes nothing more, so others need not wait for it.
                        self.events.push_back(Event::Acknowledged(request.id));
                    }
                    self.requests.push(request);
                    return;
                }
                self.replace_held(&mut request);
                self.deliver(&request, response);
            }
            Next::Fail(Failure::Changed | Failure::Invalid)
                if (was_fetched || request.repeats > 0) && self.is_shared(&request, now) =>
            {
                self.ask_again(request, now);
            }
            Next::Fail(failure) => {
                // The last notification may fail with its first block.
                if !was_fetched
                    && request.repeats == 0
                    && request.notification
                    && sequence.is_none()
                    && let Some(index) = self.observation(request.token())
                    && let Some(observation) = self.observations.get_mut(index)
                {
                    observation.ending = true;
                }
                self.fail(request, Some(failure), |id| Event::Failed(id, failure));
            }
        }
    }

    /// Drops an older value of the same observation that is kept back, as this one comes first.
    fn replace_held(&mut self, request: &mut Outgoing) {
        let is_held = |r: &mut Outgoing| r.settling.is_some() && r.token() == request.token();
        let held: Vec<_> = self.requests.extract_if(.., is_held).collect();
        for held in held {
            request.replace(&held);
        }
    }

    /// Hands over the whole response to a request, which is not among the others any more.
    fn deliver(&mut self, request: &Outgoing, mut response: Packet) {
        let later = request.observation.is_some();
        // A newer one that is still fetched may be the last.
        let is_last = self.is_ending(request.token()) && !self.is_used(request.token());
        if later && (!succeeded(&response) || is_last) {
            self.end_token(request.token());
        }
        response.set_token(request.token().to_vec());
        self.events.push_back(if request.notification {
            Event::Notification(response)
        } else {
            Event::Response(response)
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
            _ => self.end_token(token),
        }
    }

    fn receive_request(&mut self, packet: Packet, limit: usize, now: Duration) {
        let blocks = Block::read(&packet, CoapOption::Block1)
            .and_then(|block1| Ok((block1, Block::read(&packet, CoapOption::Block2)?)));
        let (block1, block2) = match blocks {
            Ok(blocks) => blocks,
            Err(BadBlock::Size) => return self.reply(&packet, bare(ResponseType::BadRequest)),
            Err(BadBlock::Option) => {
                // A non-confirmable one is ignored (RFC 7252, section 5.4.1).
                if packet.header.get_type() == MessageType::Confirmable {
                    self.reply(&packet, bare(ResponseType::BadOption));
                }
                return;
            }
        };
        let later = block2.filter(|block| block.num > 0);
        let key = Key::of(&packet);
        let offset = block1.map_or(0, Block::offset);
        let mut packet = match (block1, later) {
            (None, None) => packet,
            (Some(_), Some(_)) => return self.reply(&packet, bare(ResponseType::BadRequest)),
            (Some(block), None) => match self.receive_upload(packet, block, limit, now) {
                Some(packet) => packet,
                None => return,
            },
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
        let (id, token) = (packet.header.message_id, packet.get_token().to_vec());
        // Of an earlier request, never answered.
        self.asked
            .retain(|asked| asked.id != id || asked.token != token);
        if block1.is_some() || block2.is_some() || !key.tag.is_empty() {
            if self.asked.len() >= self.params.exchange.max_outstanding {
                self.asked.pop_front();
            }
            self.asked.push_back(Asked {
                id,
                token,
                key,
                offset,
                block1: block1.map(|block| self.limited(block)),
                block2,
            });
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

    /// The Block1 option that answers one received: with the size wanted for the next blocks.
    fn limited(&self, block: Block) -> Block {
        Block {
            size: block.size.min(self.params.block_size),
            ..block
        }
    }

    /// Takes a block of a request. Returns the request once it is whole.
    fn receive_upload(
        &mut self,
        packet: Packet,
        block: Block,
        limit: usize,
        now: Duration,
    ) -> Option<Packet> {
        let key = Key::of(&packet);
        let index = self.uploads.iter().position(|upload| upload.key == key);
        // Put back when the block is one that goes on with it.
        let upload = index.map(|index| self.uploads.swap_remove(index));
        if block.more && packet.payload.len() != block.size.bytes() {
            self.reply(&packet, bare(ResponseType::BadRequest));
            return None;
        }
        let upload = upload.filter(|_| block.num > 0);
        if block.num == 0 {
            // The first block starts again whatever there was (RFC 7959, section 2.5). One with
            // another Request-Tag was most likely given up.
            self.uploads
                .retain(|upload| !upload.key.differs_only_in_tag(&key));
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
        let announced = size_option(&packet, CoapOption::Size1).unwrap_or(0);
        if size.max(announced) > limit {
            let mut refusal = bare(ResponseType::RequestEntityTooLarge);
            set_size_option(&mut refusal, CoapOption::Size1, limit);
            self.reply(&packet, refusal);
            return None;
        }
        if block.more && self.uploads.len() >= self.params.max_transfers {
            // No Size1 option: it is not the size that is too large.
            self.reply(&packet, bare(ResponseType::RequestEntityTooLarge));
            return None;
        }
        if block.more {
            let mut answer = bare(ResponseType::Continue);
            self.limited(block).write(&mut answer, CoapOption::Block1);
            self.reply(&packet, answer);
        }
        let mut last = packet;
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
            return Some(request);
        }
        self.uploads.push(Upload {
            key,
            request,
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
            block_of(&kept.response, block.offset(), size)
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
        // It fails only when too much is outstanding. The peer then asks again.
        self.skip_ids();
        if let Ok(Some(id)) = self.exchanges.respond(request, response) {
            self.hide(id);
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
) -> Result<(Packet, Packet, bool), SendError> {
    let body = core::mem::take(&mut response.payload);
    let mut response = without(
        &response,
        &[CoapOption::Block1, CoapOption::Block2, CoapOption::Size2],
    );
    response.payload = body;
    let length = response.payload.len();
    if length <= size.bytes() && offset == 0 {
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
        block_of(&response, offset, size).ok_or(SendError::TooLarge)?
    } else {
        (bare(ResponseType::BadRequest), false)
    };
    Ok((response, message, more))
}

/// The message with the block of a response at `offset`, and whether more follow. `None` if the
/// block has a number that is too large.
fn block_of(response: &Packet, offset: usize, size: BlockSize) -> Option<(Packet, bool)> {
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
    }

    #[test]
    fn a_body_of_one_block_is_sent_whole() {
        let mut pair = Pair::new(params(BlockSize::B64), params(BlockSize::B64));
        let post = request(RequestType::Post, "a", body(64));
        pair.client.send(post).unwrap();
        pair.run(|_| response(ResponseType::Changed, body(64)));
        assert_eq!(pair.log, ["Post", "2.04"]);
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
        client.send(put(b"2", 5)).unwrap();
        client.forget(b"1");
        client.send(put(b"3", 20)).unwrap();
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
        let (mut client, mut server) = (transfers(BlockSize::B16), transfers(BlockSize::B16));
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
        for (length, is_kept) in [(100, true), (150, true), (64, false)] {
            let mut large = to_send(length, 1);
            large.header.set_type(MessageType::NonConfirmable);
            server.notify(&observer, large).unwrap();
            let sent = only(&mut server);
            assert_eq!(sent.header.get_type(), MessageType::NonConfirmable);
            assert_eq!(sent.get_first_option(CoapOption::ETag).is_some(), is_kept);
            assert_eq!(server.is_kept(&observer), is_kept, "{length}");
            assert!(server.kept.len() <= 1);
        }
        // A reset of one that is not confirmable is told too.
        let id = server.notify(&observer, to_send(1, 2)).unwrap();
        only(&mut server);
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
        // As soon as the peer says so.
        let mut first = put(0);
        set_size_option(&mut first, CoapOption::Size1, 41);
        let refusal = ask(&mut server, first, 1);
        assert_eq!(show(&refusal), "4.13");
        assert_eq!(size_option(&refusal, CoapOption::Size1), Some(40));
        // Or once it is.
        assert_eq!(show(&ask(&mut server, put(0), 2)), "2.31 1:0/1/16");
        assert_eq!(show(&ask(&mut server, put(1), 3)), "2.31 1:1/1/16");
        assert_eq!(show(&ask(&mut server, put(2), 4)), "4.13");
        assert!(server.uploads.is_empty());
    }

    #[test]
    fn a_response_that_is_too_large_is_given_up() {
        let limited = Params {
            max_body: 40,
            ..params(BlockSize::B16)
        };
        for (announced, blocks) in [(Some(41), 1), (None, 3)] {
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
        assert_eq!(size_option(&refusal, CoapOption::Size1), None);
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
        // The largest number there is.
        let last = ask_with(con, CoapOption::Block1, &[&[0xFF, 0xFF, 0xF6]], 16);
        assert_eq!(last, ["4.08"]);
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

        // The first block again, or no block, instead of the second of the same response.
        let mut content = response(ResponseType::Content, body(16));
        content.add_option(CoapOption::ETag, vec![1]);
        let first = with(content.clone(), CoapOption::Block2, 0, true, 16);
        for second in [first.clone(), content] {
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

    /// A client with two observations of the same resource made with a FETCH, `a` and `b`.
    fn fetches() -> Transfers {
        let mut client = transfers(BlockSize::B64);
        for token in [b"a", b"b"] {
            let mut fetch = request(RequestType::Fetch, "", token.to_vec());
            fetch.set_token(token.to_vec());
            observe::set_action(&mut fetch, Action::Register);
            client.send(fetch).unwrap();
            let sent = only(&mut client);
            let mut first = notification(1, 0, token.to_vec());
            first.set_token(vec![]);
            answer(&mut client, &sent, first);
            answered(&mut client);
        }
        client
    }

    /// The first block of a large notification with no ETag option, of one of the two.
    fn begins(client: &mut Transfers, of: u8, sequence: u32, id: u16) {
        let mut first = notification(sequence, id, vec![of; 64]);
        first.set_token(vec![of]);
        receive(client, &with(first, CoapOption::Block2, 0, true, 64));
    }

    /// What was sent, but for acknowledgements.
    fn requested(client: &mut Transfers, now: Duration) -> Vec<Packet> {
        let mut packets = sent(client, now);
        packets.retain(|packet| packet.header.code != MessageClass::Empty);
        packets
    }

    /// Answers a FETCH, or a request for the rest of a large response, with a part of a body of
    /// 73 times the byte.
    fn serve(client: &mut Transfers, to: &Packet, of: u8) {
        let block = Block::read(to, CoapOption::Block2).unwrap();
        let first = block.is_none_or(|block| block.num == 0);
        let part = response(ResponseType::Content, vec![of; if first { 64 } else { 9 }]);
        let num = u32::from(!first);
        answer(client, to, with(part, CoapOption::Block2, num, first, 64));
    }

    /// The first bytes and the lengths of the notifications that came, by token.
    fn values(client: &mut Transfers) -> Vec<(Vec<u8>, Vec<u8>)> {
        let value = |event| match event {
            Event::Notification(packet) | Event::Response(packet) => {
                assert!(observe::sequence(&packet).is_some());
                (packet.get_token().to_vec(), packet.payload)
            }
            other => panic!("{other:?}"),
        };
        let mut events = events(client);
        events.retain(|event| !matches!(event, Event::Acknowledged(_)));
        events.into_iter().map(value).collect()
    }

    #[test]
    fn two_large_notifications_of_one_uri_are_fetched_one_after_the_other() {
        let mut client = fetches();
        begins(&mut client, b'a', 2, 1);
        assert_eq!(show(&requested(&mut client, START)[0]), "Fetch 2:1/0/64");
        begins(&mut client, b'b', 2, 2);
        // The block that was asked for may be of either.
        for of in *b"ab" {
            let whole = requested(&mut client, START);
            assert_eq!(whole.len(), 1);
            assert_eq!(
                (show(&whole[0]), &whole[0].payload),
                ("Fetch".into(), &vec![of])
            );
            assert_eq!(whole[0].get_option(CoapOption::Observe), None);
            serve(&mut client, &whole[0], of);
            let rest = requested(&mut client, START);
            assert_eq!(show(&rest[0]), "Fetch 2:1/0/64");
            serve(&mut client, &rest[0], of);
        }
        // Not before a late sign that they are mixed would have come.
        assert_eq!(values(&mut client), []);
        assert_eq!(client.poll_timeout(), Some(START + Duration::from_secs(3)));
        client.handle_timeout(START + Duration::from_secs(3));
        let whole = b"ab".map(|of| (vec![of], vec![of; 73]));
        assert_eq!(values(&mut client), whole);
        assert!(client.requests.is_empty());
    }

    #[test]
    fn a_large_notification_that_is_told_of_late_undoes_a_mixed_one() {
        let mut client = fetches();
        begins(&mut client, b'a', 2, 1);
        let rest = requested(&mut client, START).remove(0);
        // The peer has begun the other, but that datagram is late.
        serve(&mut client, &rest, b'b');
        assert_eq!(values(&mut client), []);
        begins(&mut client, b'b', 2, 2);
        for of in *b"ab" {
            for _ in 0..2 {
                let asked = requested(&mut client, START).remove(0);
                serve(&mut client, &asked, of);
            }
        }
        client.handle_timeout(START + Duration::from_secs(3));
        let whole = b"ab".map(|of| (vec![of], vec![of; 73]));
        assert_eq!(values(&mut client), whole);
    }

    #[test]
    fn a_response_with_an_etag_in_each_block_is_given_at_once() {
        let mut client = fetches();
        let mut first = first_block(2, 1, b'a');
        first.set_token(b"a".to_vec());
        receive(&mut client, &first);
        let rest = requested(&mut client, START).remove(0);
        answer(&mut client, &rest, last_block(b'a'));
        assert_eq!(values(&mut client), [(vec![b'a'], vec![b'a'; 73])]);
    }

    #[test]
    fn a_response_that_is_always_mixed_up_is_lost() {
        let mut client = fetches();
        begins(&mut client, b'a', 2, 1);
        for id in 2..5 {
            begins(&mut client, b'b', u32::from(id), id);
            // That of `a` goes first, as it has waited longer.
            let asked = requested(&mut client, START).pop().unwrap();
            assert_eq!(asked.payload, b"a");
            serve(&mut client, &asked, b'a');
        }
        assert!(events(&mut client).is_empty());
        begins(&mut client, b'b', 5, 5);
        let lost = Event::NotificationLost {
            token: b"a".to_vec(),
            failure: Some(Failure::Changed),
            last: false,
        };
        assert_eq!(events(&mut client), [lost]);
        // The other is fetched now.
        for _ in 0..2 {
            let asked = requested(&mut client, START).pop().unwrap();
            serve(&mut client, &asked, b'b');
        }
        client.handle_timeout(START + Duration::from_secs(3));
        assert_eq!(values(&mut client), [(vec![b'b'], vec![b'b'; 73])]);
    }

    #[test]
    fn a_response_that_is_asked_for_again_in_vain_times_out() {
        let mut client = fetches();
        begins(&mut client, b'a', 2, 1);
        begins(&mut client, b'b', 2, 2);
        let asked = requested(&mut client, START).pop().unwrap();
        receive(
            &mut client,
            &empty(MessageType::Acknowledgement, asked.header.message_id),
        );
        // The answer to that never comes.
        client.handle_timeout(START + IDLE);
        let lost = |token: &[u8]| Event::NotificationLost {
            token: token.to_vec(),
            failure: None,
            last: false,
        };
        assert_eq!(events(&mut client), [lost(b"b"), lost(b"a")]);
        assert!(client.requests.is_empty());
        assert_eq!(client.poll_timeout(), None);
    }

    #[test]
    fn a_fetch_waits_for_another_to_the_same_uri() {
        let mut client = transfers(BlockSize::B64);
        let fetch = |token: u8| {
            let mut fetch = request(RequestType::Fetch, "", vec![token]);
            fetch.set_token(vec![token]);
            fetch
        };
        client.send(fetch(b'a')).unwrap();
        assert_eq!(client.send(fetch(b'b')), Err(SendError::InProgress));
        let asked = only(&mut client);
        serve(&mut client, &asked, b'a');
        assert_eq!(client.send(fetch(b'b')), Err(SendError::InProgress));
        let rest = only(&mut client);
        serve(&mut client, &rest, b'a');
        // Nothing else can be in it, as nothing is observed.
        assert_eq!(answered(&mut client).payload, [b'a'; 73]);
        client.send(fetch(b'b')).unwrap();
    }

    #[test]
    fn a_first_value_that_is_asked_for_again_still_observes() {
        let mut client = fetches();
        client.forget(b"b");
        let mut fetch = request(RequestType::Fetch, "", b"b".to_vec());
        fetch.set_token(b"b".to_vec());
        observe::set_action(&mut fetch, Action::Register);
        client.send(fetch).unwrap();
        let asked = only(&mut client);
        // Before the first answer.
        begins(&mut client, b'a', 2, 1);
        let mut first = response(ResponseType::Content, vec![b'b'; 64]);
        observe::set_sequence(&mut first, 7);
        answer(
            &mut client,
            &asked,
            with(first, CoapOption::Block2, 0, true, 64),
        );
        for of in *b"ab" {
            for _ in 0..2 {
                let asked = requested(&mut client, START).remove(0);
                assert_eq!(asked.get_option(CoapOption::Observe), None);
                serve(&mut client, &asked, of);
            }
        }
        client.handle_timeout(START + Duration::from_secs(3));
        let whole = b"ab".map(|of| (vec![of], vec![of; 73]));
        assert_eq!(values(&mut client), whole);
        begins(&mut client, b'b', 8, 9);
        assert_eq!(requested(&mut client, START).len(), 1);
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
            sent(&mut client, START);
            client.cancel(b"status");
            // That for the block has no answer yet, and is given up.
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
        only(&mut client);
        receive(&mut client, &notification(2, 1, vec![2]));
        let [_, again] = &sent(&mut client, START)[..] else {
            panic!("it is not cancelled again");
        };
        assert_eq!(observe::action(again), Some(Action::Deregister));
        answer(&mut client, again, response(ResponseType::Content, vec![]));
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
    fn a_first_block_that_is_no_use_ends_the_observation_only_when_it_is_the_last() {
        // Its size is over the limit, or it is shorter than its option says.
        let mut too_large = first_block(2, 1, 2);
        set_size_option(&mut too_large, CoapOption::Size2, 70_000);
        let mut invalid = first_block(2, 1, 2);
        invalid.payload.truncate(10);
        for (block, failure) in [(too_large, Failure::TooLarge), (invalid, Failure::Invalid)] {
            let mut value = block.clone();
            value.clear_option(CoapOption::Observe);
            let mut error = value.clone();
            error.header.code = MessageClass::Response(ResponseType::NotFound);
            for (notification, last) in [(block, false), (value, true), (error, true)] {
                let mut client = observes();
                receive(&mut client, &notification);
                let lost = Event::NotificationLost {
                    token: b"status".to_vec(),
                    failure: Some(failure),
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
}
