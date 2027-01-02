use alloc::{
    collections::{BTreeMap, BTreeSet},
    string::String,
    vec::Vec,
};
use core::{fmt, str::FromStr, time::Duration};

use lwm2m_core::{
    data::{Node, Value},
    links::{ObjectId, ObjectLinks},
    path::Path,
    random::Random,
    registration::Register,
};

const ID_LENGTH: usize = 16;

/// The characters of an ID. All may be in a path as they are (RFC 3986, section 2.3).
const ID_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// What the server calls a registration. It is new with each Register.
///
/// It is random, so that nobody can guess it. Without a secure transport, whoever knows it can
/// update and end the registration.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RegistrationId([u8; ID_LENGTH]);

impl RegistrationId {
    pub(crate) fn new(random: &mut impl Random) -> Self {
        let mut id = [0; ID_LENGTH];
        random.fill(&mut id);
        // 6 bits of each byte: 96 in all.
        Self(id.map(|byte| ID_ALPHABET[usize::from(byte & 63)]))
    }

    /// The ID as text, as it is in the location the client was given.
    pub fn as_str(&self) -> &str {
        // Each byte is of ID_ALPHABET.
        core::str::from_utf8(&self.0).unwrap_or_default()
    }
}

/// The text is not a [`RegistrationId`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ParseRegistrationIdError;

impl fmt::Display for ParseRegistrationIdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("not the ID of a registration")
    }
}

impl core::error::Error for ParseRegistrationIdError {}

impl TryFrom<&[u8]> for RegistrationId {
    type Error = ParseRegistrationIdError;

    fn try_from(text: &[u8]) -> Result<Self, Self::Error> {
        let id: [u8; ID_LENGTH] = text.try_into().map_err(|_| ParseRegistrationIdError)?;
        let valid = id.iter().all(|byte| ID_ALPHABET.contains(byte));
        valid.then_some(Self(id)).ok_or(ParseRegistrationIdError)
    }
}

impl FromStr for RegistrationId {
    type Err = ParseRegistrationIdError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        text.as_bytes().try_into()
    }
}

impl fmt::Debug for RegistrationId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RegistrationId({self})")
    }
}

impl fmt::Display for RegistrationId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A client that is registered.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Registration<A> {
    /// The registration's ID.
    pub id: RegistrationId,
    /// The client's name, which no other registration has.
    pub endpoint: String,
    /// Where the last Register or Update came from, which is where requests go. Another client may
    /// have the address since then: [`Server::by_address`](crate::Server::by_address) says who
    /// has it now, if that is known.
    pub address: A,
    /// The parameters, with the changes of each Update.
    pub parameters: Register,
    /// The objects the client has.
    pub objects: ObjectLinks,
    /// The objects that the client has listed with a version that cannot be read, and their
    /// instances. They are not in [`objects`](Self::objects).
    pub left_out: Vec<ObjectId>,
    /// When the registration ends if no Update comes, with
    /// [`Config::grace`](crate::Config::grace) in it. `None` when it does not end by itself.
    pub expires_at: Option<Duration>,
    /// When a device in Queue Mode goes to sleep if it is not heard before. `None` when it sleeps,
    /// or is not in Queue Mode: [`is_asleep`](Self::is_asleep) says which.
    pub awake_until: Option<Duration>,
    /// What the device has said since it registered that it can fetch a firmware package with.
    pub(crate) protocols: Option<Protocols>,
}

/// The Firmware Update Protocol Support of a device (`/5/0/8`), a bit for each (LwM2M Core 1.1.1, table
/// E.6-2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Protocols(u8);

impl Protocols {
    const INSTANCE: Path = Path::Instance(5, 0);
    const PATH: Path = Path::Resource(5, 0, 8);

    /// What a device has that says nothing: CoAP "is the default setting".
    const DEFAULT: Self = Self(1);

    /// The scheme of each, by its number.
    const SCHEMES: [&str; 6] = ["coap", "coaps", "http", "https", "coap+tcp", "coaps+tcp"];

    /// For a number that is not one of those.
    const OTHER: u8 = 1 << 7;

    /// The one of these paths that the whole resource is at, if one is. That of an instance of it alone does
    /// not say what the others are.
    pub fn asked(paths: &[Path]) -> Option<Path> {
        let mut paths = paths.iter().copied();
        paths.find(|path| path.contains(&Self::PATH))
    }

    /// Those in the answer to a request for this path. One that leaves the resource out says that the device
    /// does not have it, if it has the instance.
    pub fn answered(path: Path, nodes: &[Node]) -> Option<Self> {
        let is_in = |path: Path| nodes.iter().any(|node| path.contains(&node.path));
        if is_in(Self::PATH) {
            return Self::said(nodes);
        }
        (Self::INSTANCE.contains(&path) || is_in(Self::INSTANCE)).then_some(Self::DEFAULT)
    }

    /// Those when a request for this path is answered with 4.04.
    pub fn not_found(path: Path) -> Option<Self> {
        (path == Self::PATH).then_some(Self::DEFAULT)
    }

    /// Those in values that the device gives, if it gives the resource.
    pub fn said(nodes: &[Node]) -> Option<Self> {
        let bits = (nodes.iter())
            .filter(|node| Self::PATH.contains(&node.path))
            .map(|node| match node.value {
                // With no instances it is what is there by default.
                Value::Empty => Some(Self::DEFAULT.0),
                Value::Integer(number @ 0..=5) => Some(1 << number),
                Value::Integer(_) => Some(Self::OTHER),
                _ => None,
            });
        bits.reduce(|all, bit| Some(all? | bit?))?.map(Self)
    }

    /// Whether the device may fetch this. Only one of a protocol that it is known not to have is not.
    pub fn allow(self, uri: &str) -> bool {
        let Some((scheme, _)) = uri.split_once(':') else {
            return true;
        };
        let known = Self::SCHEMES
            .iter()
            .position(|known| known.eq_ignore_ascii_case(scheme));
        self.0 & known.map_or(Self::OTHER, |number| 1 << number) != 0
    }
}

impl<A> Registration<A> {
    /// Whether the device is in Queue Mode and may not be reached until it is heard again: see
    /// [Queue Mode](crate::Server#queue-mode).
    pub fn is_asleep(&self) -> bool {
        self.parameters.queue_mode && self.awake_until.is_none()
    }
}

/// The registrations, and the ways to find them.
pub(crate) struct Registry<A> {
    by_id: BTreeMap<RegistrationId, Registration<A>>,
    by_endpoint: BTreeMap<String, RegistrationId>,
    by_expiry: BTreeSet<(Duration, RegistrationId)>,
    /// Those with a [`Registration::awake_until`].
    awake: BTreeSet<(Duration, RegistrationId)>,
}

impl<A> Registry<A> {
    pub fn new() -> Self {
        Self {
            by_id: BTreeMap::new(),
            by_endpoint: BTreeMap::new(),
            by_expiry: BTreeSet::new(),
            awake: BTreeSet::new(),
        }
    }

    pub fn iter(&self) -> impl ExactSizeIterator<Item = &Registration<A>> {
        self.by_id.values()
    }

    pub fn len(&self) -> usize {
        self.by_id.len()
    }

    pub fn get(&self, id: &RegistrationId) -> Option<&Registration<A>> {
        self.by_id.get(id)
    }

    /// Finds an ID in what a peer sent.
    pub fn find(&self, id: &[u8]) -> Option<&Registration<A>> {
        self.get(&id.try_into().ok()?)
    }

    pub fn by_endpoint(&self, endpoint: &str) -> Option<&Registration<A>> {
        self.get(self.by_endpoint.get(endpoint)?)
    }

    /// Adds a registration, whose ID and endpoint name no other may have.
    pub fn insert(&mut self, registration: Registration<A>) {
        let id = registration.id;
        self.by_endpoint.insert(registration.endpoint.clone(), id);
        self.by_expiry
            .extend(registration.expires_at.map(|at| (at, id)));
        self.awake
            .extend(registration.awake_until.map(|at| (at, id)));
        self.by_id.insert(id, registration);
    }

    pub fn remove(&mut self, id: &RegistrationId) -> Option<Registration<A>> {
        let registration = self.by_id.remove(id)?;
        self.by_endpoint.remove(&registration.endpoint);
        if let Some(at) = registration.expires_at {
            self.by_expiry.remove(&(at, *id));
        }
        if let Some(at) = registration.awake_until {
            self.awake.remove(&(at, *id));
        }
        Some(registration)
    }

    pub fn set_protocols(&mut self, id: &RegistrationId, protocols: Protocols) {
        if let Some(registration) = self.by_id.get_mut(id) {
            registration.protocols = Some(protocols);
        }
    }

    pub fn set_awake_until(&mut self, id: &RegistrationId, until: Option<Duration>) {
        if let Some(registration) = self.by_id.get_mut(id) {
            if let Some(at) = registration.awake_until {
                self.awake.remove(&(at, *id));
            }
            self.awake.extend(until.map(|at| (at, *id)));
            registration.awake_until = until;
        }
    }

    /// The device that goes to sleep first, and when.
    pub fn next_asleep(&self) -> Option<(Duration, RegistrationId)> {
        self.awake.first().copied()
    }

    pub fn next_expiry(&self) -> Option<Duration> {
        self.by_expiry.first().map(|(at, _)| *at)
    }

    /// Whose lifetime has ended, if any has.
    pub fn expired(&self, now: Duration) -> Option<RegistrationId> {
        self.by_expiry
            .first()
            .filter(|(at, _)| *at <= now)
            .map(|(_, id)| *id)
    }
}
