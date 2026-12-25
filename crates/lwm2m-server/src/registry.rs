use alloc::{
    collections::{BTreeMap, BTreeSet},
    string::String,
};
use core::{fmt, str::FromStr, time::Duration};

use lwm2m_core::{links::ObjectLinks, random::Random, registration::Register};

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
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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
    /// When the registration ends if no Update comes, with
    /// [`Config::grace`](crate::Config::grace) in it. `None` when it does not end by itself.
    pub expires_at: Option<Duration>,
}

/// The registrations, and the ways to find them.
pub(crate) struct Registry<A> {
    by_id: BTreeMap<RegistrationId, Registration<A>>,
    by_endpoint: BTreeMap<String, RegistrationId>,
    by_expiry: BTreeSet<(Duration, RegistrationId)>,
}

impl<A> Registry<A> {
    pub fn new() -> Self {
        Self {
            by_id: BTreeMap::new(),
            by_endpoint: BTreeMap::new(),
            by_expiry: BTreeSet::new(),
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
        self.by_id.insert(id, registration);
    }

    pub fn remove(&mut self, id: &RegistrationId) -> Option<Registration<A>> {
        let registration = self.by_id.remove(id)?;
        self.by_endpoint.remove(&registration.endpoint);
        if let Some(at) = registration.expires_at {
            self.by_expiry.remove(&(at, *id));
        }
        Some(registration)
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
