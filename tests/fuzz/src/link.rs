//! The network between two state machines, and the time.

use std::{collections::VecDeque, time::Duration};

use lwm2m_core::{
    blockwise::{BlockSize, ECHO, Params},
    coap::{
        CoapOption, ContentFormat, MessageClass, MessageType, Packet, RequestType, ResponseType,
    },
    observe::{self, Action},
};

use crate::{case::Case, rng::Rng};

/// What the network does to datagrams.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Quality {
    /// Each arrives once, in order.
    Good,
    /// Some are lost, repeated, late or in another order.
    Poor,
    /// Some are also not what was sent, or were not sent at all.
    Hostile,
}

/// The datagrams on their way.
pub struct Link {
    pub quality: Quality,
    on_the_way: VecDeque<(usize, Vec<u8>)>,
    /// Some of those that were sent before, to change or repeat.
    seen: Vec<(usize, Vec<u8>)>,
}

/// What a CoAP message is made of.
const WORDS: &[&str] = &[
    // An empty message, a request, and a response.
    "\u{40}\u{0}\u{0}\u{1}",
    "\u{44}\u{1}\u{0}\u{1}",
    "\u{60}\u{45}\u{0}\u{1}",
    // Options with an extended number and length.
    "\u{0D}",
    "\u{0E}",
    "\u{1}\u{8}",
];

/// What options may be added to a message, by number. Each is one that something reads.
const OPTIONS: &[u16] = &[
    1, 3, 4, 5, 6, 7, 8, 11, 12, 14, 15, 17, 20, 23, 27, 28, 35, 39, 60, 252, 258, 292, 2049, 65000,
];

impl Link {
    pub fn new(quality: Quality) -> Self {
        Self {
            quality,
            on_the_way: VecDeque::new(),
            seen: Vec::new(),
        }
    }

    pub fn send(&mut self, rng: &mut Rng, to: usize, datagram: Vec<u8>) {
        assert!(
            datagram.len() <= Packet::MAX_SIZE,
            "a datagram is too large"
        );
        if self.quality == Quality::Good {
            return self.on_the_way.push_back((to, datagram));
        }
        if self.seen.len() < 16 {
            self.seen.push((to, datagram.clone()));
        } else {
            let at = rng.below(16);
            self.seen[at] = (to, datagram.clone());
        }
        if rng.percent(5) {
            self.on_the_way.push_back((to, datagram.clone()));
        }
        if rng.percent(90) {
            self.on_the_way.push_back((to, datagram));
        }
        while self.on_the_way.len() > 64 {
            self.on_the_way.pop_front();
        }
    }

    /// The next to arrive, and where.
    pub fn arrive(&mut self, rng: &mut Rng) -> Option<(usize, Vec<u8>)> {
        if self.quality == Quality::Good {
            return self.on_the_way.pop_front();
        }
        if self.quality == Quality::Hostile && !self.seen.is_empty() && rng.percent(15) {
            let (to, mut datagram) = rng.pick(&self.seen);
            change(rng, &mut datagram);
            return Some((to, datagram));
        }
        let at = match rng.percent(80) {
            true => 0,
            false => rng.below(self.on_the_way.len().max(1)),
        };
        let (to, mut datagram) = self.on_the_way.remove(at)?;
        if self.quality == Quality::Hostile && rng.percent(5) {
            change(rng, &mut datagram);
        }
        Some((to, datagram))
    }

    /// From now on it works, and what was on its way is lost.
    pub fn heal(&mut self) {
        *self = Self::new(Quality::Good);
    }
}

/// A message that has the shortest option again and again, or as many others: each is one byte,
/// and takes hundreds in memory.
fn flood_of_options(rng: &mut Rng) -> Vec<u8> {
    let kind = rng.pick(&[0x40, 0x50, 0x60]);
    let code = rng.pick(&[1, 2, 3, 69]);
    let mut datagram = vec![kind, code, rng.below(256) as u8, rng.below(256) as u8];
    let count = rng.pick(&[30, 100, 1148]);
    datagram.resize(4 + count, rng.pick(&[0x00, 0x10]));
    datagram
}

/// Changes a datagram: its bytes, or the message in it.
fn change(rng: &mut Rng, datagram: &mut Vec<u8>) {
    if rng.percent(5) {
        *datagram = flood_of_options(rng);
        return;
    }
    if rng.percent(40) {
        return rng.mutate(datagram, WORDS);
    }
    let Ok(mut message) = Packet::from_bytes(datagram) else {
        return rng.mutate(datagram, WORDS);
    };
    for _ in 0..1 + rng.below(3) {
        match rng.below(8) {
            0 => {
                let codes = [
                    0, 1, 2, 3, 4, 5, 6, 7, 65, 66, 68, 69, 95, 128, 132, 136, 141, 160,
                ];
                message.header.code = MessageClass::from(rng.pick(&codes));
            }
            1 => message.header.set_type(rng.pick(&[
                MessageType::Confirmable,
                MessageType::NonConfirmable,
                MessageType::Acknowledgement,
                MessageType::Reset,
            ])),
            2 => message.header.message_id = message.header.message_id.wrapping_add(1),
            3 => {
                message.payload = match rng.percent(50) {
                    true => rng.bytes(1100),
                    false => Vec::new(),
                }
            }
            4 => rng.mutate(&mut message.payload, &[]),
            5 => {
                let number = rng.pick(OPTIONS);
                message.clear_option(CoapOption::from(number));
            }
            _ => {
                let option = CoapOption::from(rng.pick(OPTIONS));
                let value = option_value(rng);
                message.add_option(option, value);
            }
        }
    }
    if let Ok(bytes) = message.to_bytes() {
        *datagram = bytes;
    }
}

/// Mostly a small number, such as a block or a format.
pub fn option_value(rng: &mut Rng) -> Vec<u8> {
    match rng.below(4) {
        0 => rng.bytes(12),
        1 => vec![rng.below(256) as u8, rng.below(256) as u8],
        2 => rng
            .pick(&["rd", "0", "3", "1", "pmin=1", "ep=device-1"])
            .into(),
        _ => vec![rng.below(256) as u8],
    }
}

/// Sets an option to a number, in the shortest form: 0 has no bytes (RFC 7252, section 3.2).
pub fn set(message: &mut Packet, option: CoapOption, number: u16) {
    let bytes = number.to_be_bytes().into_iter();
    let bytes = bytes.skip_while(|byte| *byte == 0).collect();
    message.set_option(option, [bytes].into());
}

/// Leaves only the first block of a large body, as a notification has it. The other side asks for
/// the rest (RFC 7959, section 2.6).
pub fn first_block(message: &mut Packet) {
    if message.payload.len() > 1024 {
        message.payload.truncate(1024);
        // Number 0 of blocks of 1024 bytes, and more follow.
        message.set_option(CoapOption::Block2, [vec![0x0E]].into());
    }
}

/// A request that nothing in particular was meant with.
pub fn any_request(rng: &mut Rng) -> Packet {
    let path = rng.path();
    let method = rng.pick(&[
        RequestType::Get,
        RequestType::Post,
        RequestType::Put,
        RequestType::Delete,
        RequestType::Fetch,
        RequestType::Patch,
        RequestType::IPatch,
    ]);
    let mut request = rng.request(method, path);
    for _ in 0..rng.below(4) {
        let option = CoapOption::from(rng.pick(OPTIONS));
        let value = option_value(rng);
        // Those are for the transfers to set, and not their caller.
        if !matches!(option, CoapOption::Block1 | CoapOption::Block2) {
            request.add_option(option, value);
        }
    }
    if rng.percent(50) {
        request.payload = rng.bytes(200);
        request.set_content_format(ContentFormat::ApplicationSenmlCBOR);
    }
    request
}

/// Limits that are easy to reach, and the default ones for the rest.
pub fn params(rng: &mut Rng) -> Params {
    let mut params = Params::default();
    params.block_size = rng.pick(&[
        BlockSize::B16,
        BlockSize::B64,
        BlockSize::B128,
        BlockSize::B512,
        BlockSize::B1024,
    ]);
    params.exchange.max_message = rng.pick(&[128, 512, 1152]);
    params.negotiate_early = rng.percent(30);
    params.max_response_body = rng.pick(&[2048, 8192]);
    params.max_request_body = rng.pick(&[2048, 8192]);
    params.max_transfers = 1 + rng.below(4);
    params.idle_timeout = Duration::from_secs(rng.pick(&[10, 247]));
    params.exchange.nstart = 1 + rng.below(3);
    params.exchange.max_outstanding = rng.pick(&[4, 16]);
    params.exchange.max_remembered = rng.pick(&[8, 32]);
    params.exchange.max_options = rng.pick(&[20, 32]);
    params
}

/// How new what changes something has to be, with enough time for one that is sent again at once.
pub fn fresh_within(rng: &mut Rng) -> Option<Duration> {
    rng.pick(&[None, Some(10), Some(1000)])
        .map(Duration::from_secs)
}

/// How long a request counts that nobody acknowledges (EXCHANGE_LIFETIME: RFC 7252, sections 4.7 and
/// 4.8.2).
pub const COUNTS: Duration = Duration::from_secs(247);

/// The confirmable requests that one side sent the other, by what went over the network alone.
#[derive(Default)]
pub struct Outstanding(Vec<Asked>);

struct Asked {
    message_id: u16,
    token: Vec<u8>,
    first_sent: Duration,
    /// Whether it ends an observation, so that a notification does not answer it.
    stops: bool,
    is_heard: bool,
    /// Whether it changes something, or begins an observation.
    changes: bool,
    /// Whether the registration it was for has ended, or has another address.
    is_over: bool,
}

impl Outstanding {
    /// How many there are at this time.
    pub fn count(&self, now: Duration) -> usize {
        let counts = |asked: &&Asked| !asked.is_heard && asked.first_sent + COUNTS > now;
        self.0.iter().filter(counts).count()
    }

    /// Notes a datagram that leaves, and checks that no more are outstanding than may be.
    pub fn sent(&mut self, case: &mut Case, datagram: &[u8], nstart: usize, now: Duration) {
        self.sent_with(case, datagram, nstart, 0, now);
    }

    /// The same when there are others outstanding on other connections to the same peer.
    pub fn sent_with(
        &mut self,
        case: &mut Case,
        datagram: &[u8],
        nstart: usize,
        others: usize,
        now: Duration,
    ) {
        let packet = Packet::from_bytes(datagram).expect("a message");
        self.0.retain(|asked| asked.first_sent + COUNTS > now);
        let MessageClass::Request(method) = packet.header.code else {
            return;
        };
        if packet.header.get_type() != MessageType::Confirmable {
            return;
        }
        let (message_id, token) = (packet.header.message_id, packet.get_token());
        let is_it = |asked: &Asked| asked.message_id == message_id && asked.token == token;
        if let Some(at) = self.0.iter().position(is_it) {
            let asked = &self.0[at];
            assert!(
                !asked.changes || !asked.is_over,
                "{message_id} is sent again after its registration"
            );
            assert!(
                nstart > 1 || at + 1 == self.0.len(),
                "{message_id} is sent again after a newer one"
            );
            return;
        }
        let action = observe::action(&packet);
        let is_read = matches!(method, RequestType::Get | RequestType::Fetch);
        self.0.push(Asked {
            message_id,
            token: packet.get_token().to_vec(),
            first_sent: now,
            stops: action == Some(Action::Deregister),
            is_heard: false,
            changes: !is_read || action == Some(Action::Register),
            is_over: false,
        });
        let count = self.count(now) + others;
        assert!(count <= nstart, "{count} are outstanding at {now:?}");
        if count == nstart {
            case.count("as many outstanding as may be");
        }
    }

    /// Notes a datagram that arrives. It may answer less than this takes it to, but not more.
    pub fn received(&mut self, datagram: &[u8]) {
        let Ok(packet) = Packet::from_bytes(datagram) else {
            return;
        };
        let ends = matches!(
            packet.header.get_type(),
            MessageType::Acknowledgement | MessageType::Reset
        );
        // Also a code that has no name (RFC 7252, section 12.1). An option that is too long is none
        // (section 5.4.3).
        // One in an acknowledgement answers only the message with its ID (section 5.3.2): the blocks of a
        // large request can have the same token.
        let answers = !ends && matches!(u8::from(packet.header.code), 64..192);
        let observe = packet.get_first_option(CoapOption::Observe);
        let is_notification = observe.is_some_and(|value| value.len() <= 3);
        for asked in &mut self.0 {
            asked.is_heard |= ends && asked.message_id == packet.header.message_id
                || answers
                    && asked.token == packet.get_token()
                    && !(asked.stops && is_notification);
        }
    }

    /// The registration that all of them were for has ended, or has another address.
    pub fn end_registration(&mut self) {
        for asked in &mut self.0 {
            asked.is_over = true;
        }
    }

    /// There is a new connection.
    pub fn clear(&mut self) {
        self.0.clear();
    }
}

/// Notes a datagram that refuses a request until it is shown to be new.
pub fn count_challenge(case: &mut Case, datagram: &[u8]) {
    let packet = Packet::from_bytes(datagram).expect("a message");
    if packet.get_option(ECHO).is_some()
        && packet.header.code == MessageClass::Response(ResponseType::Unauthorized)
    {
        case.count("asked to show that it is new");
    }
}

/// The most memory that one peer can have transfers with these limits hold, twice over: what is
/// received and what is kept for it to fetch, and the messages.
pub fn transfers_limit(params: &Params) -> usize {
    let bodies = params.max_transfers * (params.max_request_body + params.max_response_body);
    let messages = params.exchange.max_outstanding + params.exchange.max_remembered;
    2 * bodies + 2 * messages * Packet::MAX_SIZE
}

/// The most memory to receive a datagram of this length, besides the values that are read from it:
/// its options, which take some 300 bytes each, and a body that it completes.
pub fn receive_limit(params: &Params, length: usize) -> usize {
    let options = 2 * params.exchange.max_options * 320;
    options + 2 * (params.max_response_body + params.max_request_body) + 8 * length + 8192
}

/// Where the time begins. The caller may count from anything.
pub fn start(rng: &mut Rng) -> Duration {
    Duration::from_secs(rng.pick(&[0, 1000, 1 << 40]))
}

/// How much time passes: mostly little, and by chance exactly until something is due.
pub fn pass(rng: &mut Rng, now: Duration, due: Option<Duration>) -> Duration {
    match rng.below(20) {
        0..12 => now + rng.millis(200),
        12..15 => now + rng.millis(5000),
        15 => now + rng.millis(400_000),
        _ => due.map_or(now, |due| due.max(now)),
    }
}

/// Lets a state machine do what is due and give what it has, and checks that it is done then: one
/// whose next time stays in the past has its caller go round for ever.
pub fn settle<T>(
    case: &mut Case,
    machine: &mut T,
    now: Duration,
    due: impl Fn(&T) -> Option<Duration>,
    handle: impl Fn(&mut T),
    mut drain: impl FnMut(&mut Case, &mut T),
) {
    // One thing that is due may bring about another.
    for _ in 0..4 {
        let is_due = due(machine).is_some_and(|due| due <= now);
        if is_due {
            handle(machine);
            case.count("timeouts");
        }
        drain(case, machine);
        if due(machine).is_none_or(|due| due > now) {
            return;
        }
    }
    panic!("{:?} stays before {now:?}", due(machine));
}
