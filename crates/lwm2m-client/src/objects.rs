//! The objects every device has, and those about its network and where it is, ready made (LwM2M
//! Core 1.1, appendix E).
//!
//! A device has the ones that it is given, and the others take no flash.
//!
//! An application that needs more of them than this can have its own in their place.

mod configure;
mod connectivity;
#[cfg(feature = "certificates")]
mod handshake;
mod location;

use alloc::{borrow::ToOwned, collections::BTreeMap, string::String, vec::Vec};
use core::ops::RangeInclusive;

pub use self::{
    connectivity::{ConnectivityMonitoring, ConnectivityStatistics, NetworkBearer},
    location::{Location, Position},
};
#[cfg(feature = "access-control")]
pub use crate::access::{AccessControl, AccessControlInstance, AccessRights};
pub use lwm2m_core::bootstrap::Credentials;
#[cfg(feature = "certificates")]
pub use lwm2m_core::bootstrap::{CertificateUsage, HandshakeOptions, Matching};
#[cfg(feature = "certificates")]
use lwm2m_core::dtls::name_to_ask_for;
use lwm2m_core::{
    arguments::Arguments,
    data::{Value, ValueType},
    links::Version,
    path::Path,
    registration::ProtocolVersion,
};

use crate::{
    bootstrap::Change,
    later::Request,
    object::{CanWrite, Contents, Definition, Error, Object, Resource, Values},
};

/// The bindings of a client that is reached over UDP.
const UDP: &str = "U";

/// How many accounts a bootstrap server can make, in each of the two objects that have them.
const MAX_ACCOUNTS: usize = 16;

/// The IDs a server can have (LwM2M Core 1.1, table E.1-2).
const SHORT_SERVER_IDS: RangeInclusive<u16> = 1..=65534;

/// The longest that a DNS name can be, in text and with a dot at its end (RFC 1035, section 2.3.4).
#[cfg(feature = "certificates")]
const MAX_SERVER_NAME: usize = 254;

/// The most cipher suites that an account can have. There are some 20 for DTLS 1.2 and devices.
#[cfg(feature = "certificates")]
const MAX_CIPHER_SUITES: usize = 32;

/// The Security object (0): where the servers are, and the credentials for them.
///
/// The application puts the account of the bootstrap server in it, and
/// [`Bootstrap`](crate::bootstrap::Bootstrap) those of the others. Give it to a
/// [`Client`](crate::Client) among the other objects or not: no server sees it.
///
/// It has the resources 0 to 5 and 10 to 12, and with the feature `certificates` also 13 to 16, which
/// say more of how a server is checked. Without that these are skipped when a bootstrap server
/// writes them, as are those about SMS. A server that is to be reached over OSCORE is refused, as it
/// would be reached without in its place.
///
/// A bootstrap server that writes an account with credentials and an SNI (14) that is neither a DNS
/// name nor an IP address has its Bootstrap-Finish refused with 4.06, and the device keeps the accounts
/// that it has. Nobody could be asked for that name, so the account would be of no use.
///
/// With a client of LwM2M 1.0 it is version 1.0 of the object, which knows nothing of OSCORE.
///
/// The `Debug` output does not have the secret keys.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Security {
    /// Each server, by its instance ID.
    pub accounts: BTreeMap<u16, SecurityAccount>,
    /// Whether the client speaks LwM2M 1.0.
    is_1_0: bool,
}

/// One server, as an instance of the [`Security`] object.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct SecurityAccount {
    /// Where the server is, such as `coaps://server.example.com`.
    pub uri: String,
    /// Whether it is a bootstrap server. There can be one.
    pub is_bootstrap: bool,
    /// The credentials for it.
    pub credentials: Credentials,
    /// The number the device knows the server by, which is that in the [`ServerInstance`] for it. A
    /// bootstrap server has none.
    pub short_server_id: Option<u16>,
    /// For how many seconds a bootstrap waits before it begins (Client Hold Off Time).
    pub hold_off: Option<u32>,
    /// For how many seconds the account of a bootstrap server is kept after a bootstrap. Without it,
    /// or with 0, that is for ever. An [`Endpoint`](crate::endpoint::Endpoint) then
    /// [deletes it](crate::endpoint).
    pub account_timeout: Option<u32>,
    /// How the server is checked, and what is offered to it.
    #[cfg(feature = "certificates")]
    pub handshake: HandshakeOptions,
}

impl SecurityAccount {
    /// A server to register with.
    pub fn server(short_server_id: u16, uri: impl Into<String>, credentials: Credentials) -> Self {
        Self {
            uri: uri.into(),
            is_bootstrap: false,
            credentials,
            short_server_id: Some(short_server_id),
            hold_off: None,
            account_timeout: None,
            #[cfg(feature = "certificates")]
            handshake: HandshakeOptions::default(),
        }
    }

    /// A bootstrap server.
    pub fn bootstrap(uri: impl Into<String>, credentials: Credentials) -> Self {
        Self {
            is_bootstrap: true,
            short_server_id: None,
            ..Self::server(0, uri, credentials)
        }
    }

    /// The account with these values, some of which may be those of one there was. `None` when it
    /// is not one that the object can have.
    fn read(mut values: Values) -> Option<Self> {
        #[cfg(feature = "certificates")]
        let handshake = handshake::read(&mut values)?;
        let mut take = |resource| match values.remove(&resource) {
            Some(Contents::Single(value)) => Some(value),
            _ => None,
        };
        let uri = match take(0)? {
            Value::String(uri) if !uri.is_empty() => uri,
            _ => return None,
        };
        let Value::Boolean(is_bootstrap) = take(1)? else {
            return None;
        };
        let Value::Integer(mode) = take(2)? else {
            return None;
        };
        let [public_key, server_public_key, secret_key] = [3, 4, 5].map(|resource| {
            // They are mandatory, and mean nothing without security.
            match take(resource) {
                Some(Value::Opaque(bytes)) => bytes,
                _ => Vec::new(),
            }
        });
        let mut number = |resource| match take(resource) {
            Some(Value::Integer(number)) => Some(number),
            _ => None,
        };
        let short_server_id = match number(10) {
            // Some send one that is not allowed.
            _ if is_bootstrap => None,
            id => Some(
                u16::try_from(id?)
                    .ok()
                    .filter(|id| SHORT_SERVER_IDS.contains(id))?,
            ),
        };
        let mut seconds = |resource| match number(resource) {
            Some(seconds) => u32::try_from(seconds).ok().map(Some),
            None => Some(None),
        };
        let (hold_off, account_timeout) = (seconds(11)?, seconds(12)?);
        match take(17) {
            None | Some(Value::ObjectLink(u16::MAX, u16::MAX)) => {}
            Some(_) => return None,
        }
        let credentials =
            Credentials::from_resources(mode, public_key, server_public_key, secret_key)?;
        // The drivers refuse such an account, and the bootstrap server can still correct it now.
        #[cfg(feature = "certificates")]
        if credentials != Credentials::None
            && let Some(name) = &handshake.server_name
        {
            name_to_ask_for(name).ok()?;
        }
        Some(Self {
            uri,
            is_bootstrap,
            credentials,
            short_server_id,
            hold_off,
            account_timeout,
            #[cfg(feature = "certificates")]
            handshake,
        })
    }

    /// What [`read`](Self::read) reads.
    fn values(&self) -> Values {
        let (mode, [public_key, server_public_key, secret_key]) = self.credentials.to_resources();
        let number = |number: Option<u32>| number.map(|number| i64::from(number).into());
        let values = [
            (0, Some(self.uri.clone().into())),
            (1, Some(self.is_bootstrap.into())),
            (2, Some(mode.into())),
            (3, Some(public_key.into())),
            (4, Some(server_public_key.into())),
            (5, Some(secret_key.into())),
            (10, number(self.short_server_id.map(u32::from))),
            (11, number(self.hold_off)),
            (12, number(self.account_timeout)),
        ];
        let values = values.into_iter();
        #[cfg(feature = "certificates")]
        let values = values.chain(handshake::values(&self.handshake));
        values
            .filter_map(|(resource, contents)| Some((resource, contents?)))
            .collect()
    }
}

const SECURITY: Definition<'static> = Definition::new(
    0,
    &[
        Resource::bootstrap(0, ValueType::String)
            .mandatory()
            .within(0, 255),
        Resource::bootstrap(1, ValueType::Boolean).mandatory(),
        Resource::bootstrap(2, ValueType::Integer)
            .mandatory()
            .within(0, 4),
        Resource::bootstrap(3, ValueType::Opaque).mandatory(),
        Resource::bootstrap(4, ValueType::Opaque).mandatory(),
        Resource::bootstrap(5, ValueType::Opaque).mandatory(),
        // From 1 to 65534, but some send another for a bootstrap server, where it means nothing.
        Resource::bootstrap(10, ValueType::Integer),
        Resource::bootstrap(11, ValueType::Integer),
        Resource::bootstrap(12, ValueType::Integer),
        #[cfg(feature = "certificates")]
        Resource::bootstrap(13, ValueType::Unsigned).within(0, 3),
        #[cfg(feature = "certificates")]
        Resource::bootstrap(14, ValueType::String),
        #[cfg(feature = "certificates")]
        Resource::bootstrap(15, ValueType::Unsigned).within(0, 3),
        #[cfg(feature = "certificates")]
        Resource::bootstrap(16, ValueType::Unsigned).multiple(),
        Resource::bootstrap(17, ValueType::ObjectLink),
    ],
)
.with_version(Version(1, 1))
.multiple()
.configurable();

/// Does the changes to the accounts of an object. `values` gives what an account has, and `read` is
/// the other way round. `None` when one cannot be, or there are more than `max`.
pub(crate) fn configured<T: Clone>(
    accounts: &BTreeMap<u16, T>,
    changes: &BTreeMap<u16, Change>,
    max: usize,
    values: impl Fn(&T) -> Values,
    read: impl Fn(Values) -> Option<T>,
) -> Option<BTreeMap<u16, T>> {
    let mut accounts = accounts.clone();
    for (instance, change) in changes {
        let new = match change {
            Change::Delete => {
                accounts.remove(instance);
                continue;
            }
            Change::Replace(new) => new.clone(),
            Change::Update(new) => {
                let mut held = values(accounts.get(instance)?);
                held.extend(new.clone());
                held
            }
        };
        accounts.insert(*instance, read(new)?);
    }
    (accounts.len() <= max).then_some(accounts)
}

impl Security {
    /// One server, as instance 0.
    pub fn new(account: SecurityAccount) -> Self {
        Self {
            accounts: BTreeMap::from([(0, account)]),
            is_1_0: false,
        }
    }

    fn configured(
        &self,
        changes: &BTreeMap<u16, Change>,
    ) -> Option<BTreeMap<u16, SecurityAccount>> {
        let accounts = &self.accounts;
        configured(
            accounts,
            changes,
            MAX_ACCOUNTS,
            SecurityAccount::values,
            SecurityAccount::read,
        )
    }
}

impl Object for Security {
    fn definition(&self) -> Definition<'_> {
        match self.is_1_0 {
            true => SECURITY.of_1_0(12),
            false => SECURITY,
        }
    }

    fn client_is(&mut self, version: ProtocolVersion, _binding: Option<&str>) {
        self.is_1_0 = version == ProtocolVersion::V1_0;
    }

    fn instances(&self) -> Vec<u16> {
        self.accounts.keys().copied().collect()
    }

    fn has(&self, instance: u16, resource: u16) -> bool {
        (self.accounts.get(&instance)).is_some_and(|account| match resource {
            0..=5 => true,
            10 => account.short_server_id.is_some(),
            11 => account.hold_off.is_some(),
            12 => account.account_timeout.is_some(),
            #[cfg(feature = "certificates")]
            13..=16 => (handshake::values(&account.handshake).into_iter())
                .any(|(id, contents)| id == resource && contents.is_some()),
            _ => false,
        })
    }

    /// Only the client itself asks, and never for the secret key.
    fn read(
        &mut self,
        instance: u16,
        resource: u16,
        _request: &mut Request<Contents>,
    ) -> Result<Contents, Error> {
        if resource == 5 {
            return Err(Error::Unauthorized);
        }
        let account = self.accounts.get(&instance).ok_or(Error::NotFound)?;
        account.values().remove(&resource).ok_or(Error::NotFound)
    }

    fn hidden_size(&self, instance: u16, resource: u16) -> Option<usize> {
        match self.accounts.get(&instance)?.values().get(&resource)? {
            Contents::Single(Value::Opaque(bytes)) => Some(bytes.len()),
            Contents::Single(Value::String(text)) => Some(text.len()),
            _ => Some(0),
        }
    }

    fn accepts(&self, changes: &BTreeMap<u16, Change>) -> bool {
        self.configured(changes).is_some()
    }

    fn configure(&mut self, changes: BTreeMap<u16, Change>) {
        if let Some(accounts) = self.configured(&changes) {
            self.accounts = accounts;
        }
    }

    /// Only a bootstrap server deletes one, with `configure`.
    fn delete(&mut self, _instance: u16, _request: &mut Request) -> Result<(), Error> {
        Err(Error::NotAllowed)
    }
}

/// The Server object (1): what the device knows of each server it registers with.
///
/// A server can write its lifetime and its binding, execute Registration Update Trigger, and execute
/// Disable. The [`Client`](crate::Client) of that server acts on all of these. It can turn Send on, by
/// writing false to Mute Send (23). No server can create or delete an account, but a bootstrap server
/// can.
///
/// By default a server can write any lifetime, and trigger any number of Updates, as the specification
/// has it. With one second the device sends Updates all the time. There are limits for a device that
/// has to be protected against that: [`Config::protected`](crate::Config::protected).
///
/// When [`can_bootstrap`](Self::can_bootstrap) is set, a server can also execute Bootstrap-Request
/// Trigger (9). Then the application has to [bootstrap](crate::bootstrap) once it gets
/// [`Event::Executed`](crate::Event::Executed) with it.
///
/// An [`Endpoint`](crate::endpoint::Endpoint) does that, and also what follows here.
///
/// A server can do the same with the account of another. It is answered 2.04, but its client does
/// not act on that, as it is not its registration: the application gets
/// [`Event::Written`](crate::Event::Written) or [`Event::Executed`](crate::Event::Executed) with
/// the path. It then has to call the other server's client:
/// [`objects_changed`](crate::Client::objects_changed) for the lifetime,
/// [`update`](crate::Client::update) for the trigger, and for a Disable
/// [`deregister`](crate::Client::deregister), and [`register`](crate::Client::register) when the
/// time is over.
///
/// With a client of LwM2M 1.0 it is version 1.0 of the object, with the resources up to 8. The later
/// ones are not there then, also not for the device itself: an
/// [`Endpoint`](crate::endpoint::Endpoint) goes by its configuration, whatever a [`ServerInstance`]
/// has for them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Server {
    /// Each server, by its instance ID.
    pub accounts: BTreeMap<u16, ServerInstance>,
    /// Whether a server can have the device bootstrap (Bootstrap-Request Trigger, 9). The device
    /// needs the account of a bootstrap server for it.
    pub can_bootstrap: bool,
    /// Whether the client speaks LwM2M 1.0.
    is_1_0: bool,
}

/// One server, as an instance of the [`Server`] object.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ServerInstance {
    /// The number the device knows the server by, from 1 to 65534.
    pub short_server_id: u16,
    /// For how many seconds a registration lasts without an Update. With 0 it does not end.
    ///
    /// The client renews it at half the time or later, but no more often than
    /// [`Config::shortest_lifetime`](crate::Config::shortest_lifetime) allows.
    pub lifetime: u32,
    /// The `pmin` of an observation that has none, in seconds.
    pub default_min_period: Option<u32>,
    /// The `pmax` of an observation that has none, in seconds.
    pub default_max_period: Option<u32>,
    /// For how many seconds a Disable is. Without it that is a day.
    pub disable_timeout: Option<u32>,
    /// Whether notifications are to be kept while the server cannot be reached.
    pub store_notifications: bool,
    /// Whether [`Client::send_values`](crate::Client::send_values) is off, which it also is
    /// without this.
    pub mute_send: Option<bool>,
    /// How the device is reached (Binding, 7), as in the `b` of a Register: `U` for UDP.
    ///
    /// From LwM2M 1.1 on it is a list of what the server supports, such as `UT` or `T`. The server
    /// can write any, and the [`Client`](crate::Client) goes on as it is: UDP counts as supported
    /// also when there is no `U` (LwM2M Core 1.1, section 6.2.1.2).
    ///
    /// In LwM2M 1.0 the client registers with it, and it also says whether the device is in Queue
    /// Mode, as in `UQ`. The server can only write one that the device supports.
    ///
    /// Leave it `None`, and the client sets it to what its registration parameters say. An
    /// application that stores the accounts stores this too, as a server may have written it.
    pub binding: Option<String>,
    /// The number of the last DTLS alert that came from this server, also when it ended nothing
    /// (TLS-DTLS Alert Code, 11), such as 115 for an identity that it does not know. The client sets
    /// it ([`Client::alert_received`](crate::Client::alert_received)), and servers can read it.
    ///
    /// Before a handshake is done anyone can forge an alert, so it is a hint and no proof.
    pub tls_alert: Option<u8>,
    /// The place of this server in the order that the device registers in, the lowest first
    /// (Registration Priority Order, 13). Without it, or with [`Client`](crate::Client) alone, the
    /// device registers with this server whatever comes of the others.
    ///
    /// This and the fields after it are for an [`Endpoint`](crate::endpoint::Endpoint), and only a
    /// bootstrap server can write them (LwM2M Core 1.1, section 6.2.1.1).
    pub registration_order: Option<u64>,
    /// For how many seconds the device waits once it is this server's turn, until it has registered
    /// with it (Initial Registration Delay Timer, 14). Without it that is 0.
    pub registration_delay: Option<u32>,
    /// Whether the servers after this one in the order have to wait until the device could register
    /// with it (Registration Failure Block, 15). Without it that is not so.
    pub block_on_failure: Option<bool>,
    /// Whether to bootstrap when the device cannot register with this server (Bootstrap on
    /// Registration Failure, 16). Without it that is so, but not on a device that registers as LwM2M
    /// 1.0.
    pub bootstrap_on_failure: Option<bool>,
    /// [`Retry::count`](crate::Retry::count) for this server (Communication Retry Count, 17). Each
    /// wait is twice the one before, so with a large count the attempts go on for years, and the
    /// device does not take the server for failed before.
    pub retry_count: Option<u32>,
    /// [`Retry::timer`](crate::Retry::timer) for this server, in seconds (Communication Retry
    /// Timer, 18).
    pub retry_timer: Option<u32>,
    /// [`Retry::sequence_delay`](crate::Retry::sequence_delay) for this server, in seconds
    /// (Communication Sequence Delay Timer, 19). With the greatest value there is one sequence.
    pub sequence_delay: Option<u32>,
    /// [`Retry::sequence_count`](crate::Retry::sequence_count) for this server (Communication
    /// Sequence Retry Count, 20).
    pub sequence_count: Option<u32>,
}

impl ServerInstance {
    /// A server that the device is reached from over UDP, with the specification's defaults.
    pub fn new(short_server_id: u16, lifetime: u32) -> Self {
        Self {
            short_server_id,
            lifetime,
            default_min_period: None,
            default_max_period: None,
            disable_timeout: None,
            store_notifications: true,
            mute_send: None,
            binding: None,
            tls_alert: None,
            registration_order: None,
            registration_delay: None,
            block_on_failure: None,
            bootstrap_on_failure: None,
            retry_count: None,
            retry_timer: None,
            sequence_delay: None,
            sequence_count: None,
        }
    }

    /// The account with these values, some of which may be those of one there was. `None` when it
    /// is not one that the object can have.
    fn read(mut values: Values) -> Option<Self> {
        let mut take = |resource| match values.remove(&resource) {
            Some(Contents::Single(value)) => Some(value),
            _ => None,
        };
        let Value::Integer(id) = take(0)? else {
            return None;
        };
        let Value::Integer(lifetime) = take(1)? else {
            return None;
        };
        let mut account = Self::new(id.try_into().ok()?, lifetime.try_into().ok()?);
        for (resource, field) in [
            (15, &mut account.block_on_failure),
            (16, &mut account.bootstrap_on_failure),
        ] {
            if let Some(Value::Boolean(value)) = take(resource) {
                *field = Some(value);
            }
        }
        // It is the client's to set, but a bootstrap server may write back what it has read.
        if let Some(Value::Unsigned(alert)) = take(11) {
            account.tls_alert = Some(alert.try_into().ok()?);
        }
        if let Some(Value::Unsigned(order)) = take(13) {
            account.registration_order = Some(order);
        }
        for (resource, field) in [
            (14, &mut account.registration_delay),
            (17, &mut account.retry_count),
            (18, &mut account.retry_timer),
            (19, &mut account.sequence_delay),
            (20, &mut account.sequence_count),
        ] {
            if let Some(Value::Unsigned(value)) = take(resource) {
                // More than 136 years is as good as that.
                *field = Some(value.try_into().unwrap_or(u32::MAX));
            }
        }
        if let Some(Value::String(binding)) = take(7) {
            account.binding = Some(Some(binding).filter(|binding| is_binding(binding))?);
        }
        account.write(values).ok()?;
        Some(account)
    }

    /// What [`read`](Self::read) reads.
    fn values(&self) -> Values {
        let number = |number: Option<u32>| number.map(|number| i64::from(number).into());
        let unsigned = |number: Option<u32>| number.map(|number| unsigned(number.into()));
        [
            (0, number(Some(self.short_server_id.into()))),
            (1, number(Some(self.lifetime))),
            (2, number(self.default_min_period)),
            (3, number(self.default_max_period)),
            (5, number(self.disable_timeout)),
            (6, Some(self.store_notifications.into())),
            (7, self.binding.clone().map(Into::into)),
            (11, unsigned(self.tls_alert.map(u32::from))),
            (13, self.registration_order.map(self::unsigned)),
            (14, unsigned(self.registration_delay)),
            (15, self.block_on_failure.map(Into::into)),
            (16, self.bootstrap_on_failure.map(Into::into)),
            (17, unsigned(self.retry_count)),
            (18, unsigned(self.retry_timer)),
            (19, unsigned(self.sequence_delay)),
            (20, unsigned(self.sequence_count)),
            (23, self.mute_send.map(Into::into)),
        ]
        .into_iter()
        .filter_map(|(resource, contents)| Some((resource, contents?)))
        .collect()
    }

    /// The optional resource with this ID.
    fn optional(&mut self, resource: u16) -> Option<&mut Option<u32>> {
        match resource {
            2 => Some(&mut self.default_min_period),
            3 => Some(&mut self.default_max_period),
            5 => Some(&mut self.disable_timeout),
            _ => None,
        }
    }

    fn write(&mut self, values: Values) -> Result<(), Error> {
        for (resource, contents) in values {
            match (resource, contents) {
                (1, Contents::Single(Value::Integer(seconds))) => {
                    let seconds = seconds.try_into().map_err(|_| Error::BadRequest)?;
                    self.lifetime = seconds;
                }
                (6, Contents::Single(Value::Boolean(store))) => self.store_notifications = store,
                (23, Contents::Single(Value::Boolean(mute))) => self.mute_send = Some(mute),
                (7, Contents::Single(Value::String(binding)))
                    if is_binding(&binding) || self.binding.as_ref() == Some(&binding) =>
                {
                    self.binding = Some(binding);
                }
                (_, Contents::Single(Value::Integer(seconds))) => {
                    let value = self.optional(resource).ok_or(Error::BadRequest)?;
                    *value = Some(seconds.try_into().map_err(|_| Error::BadRequest)?);
                }
                _ => return Err(Error::BadRequest),
            }
        }
        Ok(())
    }
}

/// Whether this can be a Binding: the letters of LwM2M 1.0 and 1.1, each once at most, with one of
/// a transport. The object does not know the version, so whoever writes to it checks the rest.
fn is_binding(text: &str) -> bool {
    let mut letters = text.chars().enumerate();
    text.contains(|letter| "UTSN".contains(letter))
        && letters.all(|(at, letter)| "UTSNQ".contains(letter) && text.find(letter) == Some(at))
}

fn unsigned(number: u64) -> Contents {
    Value::Unsigned(number).into()
}

const SERVER: Definition<'static> = Definition::new(
    1,
    &[
        Resource::read(0, ValueType::Integer)
            .mandatory()
            .within(1, 65534),
        Resource::read_write(1, ValueType::Integer).mandatory(),
        Resource::read_write(2, ValueType::Integer),
        Resource::read_write(3, ValueType::Integer),
        Resource::execute(4),
        Resource::read_write(5, ValueType::Integer),
        Resource::read_write(6, ValueType::Boolean).mandatory(),
        Resource::read_write(7, ValueType::String).mandatory(),
        Resource::execute(8).mandatory(),
        Resource::execute(9),
        Resource::read(11, ValueType::Unsigned).within(0, 255),
        Resource::bootstrap(13, ValueType::Unsigned),
        Resource::bootstrap(14, ValueType::Unsigned),
        Resource::bootstrap(15, ValueType::Boolean),
        Resource::bootstrap(16, ValueType::Boolean),
        Resource::bootstrap(17, ValueType::Unsigned),
        Resource::bootstrap(18, ValueType::Unsigned),
        Resource::bootstrap(19, ValueType::Unsigned),
        Resource::bootstrap(20, ValueType::Unsigned),
        Resource::read_write(23, ValueType::Boolean),
    ],
)
.with_version(Version(1, 1))
.multiple()
.configurable();

impl Server {
    /// One server, as instance 0. The arguments are those of [`ServerInstance::new`].
    pub fn new(short_server_id: u16, lifetime: u32) -> Self {
        let account = ServerInstance::new(short_server_id, lifetime);
        Self {
            accounts: BTreeMap::from([(0, account)]),
            can_bootstrap: false,
            is_1_0: false,
        }
    }

    fn configured(&self, changes: &BTreeMap<u16, Change>) -> Option<BTreeMap<u16, ServerInstance>> {
        configured(
            &self.accounts,
            changes,
            MAX_ACCOUNTS,
            ServerInstance::values,
            ServerInstance::read,
        )
    }

    fn account(&mut self, instance: u16) -> Result<&mut ServerInstance, Error> {
        self.accounts.get_mut(&instance).ok_or(Error::NotFound)
    }
}

impl Object for Server {
    fn definition(&self) -> Definition<'_> {
        match self.is_1_0 {
            true => SERVER.of_1_0(8),
            false => SERVER,
        }
    }

    fn client_is(&mut self, version: ProtocolVersion, _binding: Option<&str>) {
        self.is_1_0 = version == ProtocolVersion::V1_0;
    }

    fn instances(&self) -> Vec<u16> {
        self.accounts.keys().copied().collect()
    }

    fn has(&self, instance: u16, resource: u16) -> bool {
        self.accounts
            .get(&instance)
            .is_some_and(|account| match resource {
                2 => account.default_min_period.is_some(),
                3 => account.default_max_period.is_some(),
                5 => account.disable_timeout.is_some(),
                9 => self.can_bootstrap,
                11 => account.tls_alert.is_some(),
                13 => account.registration_order.is_some(),
                14 => account.registration_delay.is_some(),
                15 => account.block_on_failure.is_some(),
                16 => account.bootstrap_on_failure.is_some(),
                17 => account.retry_count.is_some(),
                18 => account.retry_timer.is_some(),
                19 => account.sequence_delay.is_some(),
                20 => account.sequence_count.is_some(),
                23 => account.mute_send.is_some(),
                _ => true,
            })
    }

    fn read(
        &mut self,
        instance: u16,
        resource: u16,
        _request: &mut Request<Contents>,
    ) -> Result<Contents, Error> {
        let mut values = self.account(instance)?.values();
        // It is mandatory. No client has said what it is yet.
        values.entry(7).or_insert_with(|| UDP.to_owned().into());
        values.remove(&resource).ok_or(Error::NotFound)
    }

    fn write(
        &mut self,
        instance: u16,
        values: Values,
        _request: &mut Request,
    ) -> Result<(), Error> {
        let account = self.account(instance)?;
        let mut new = account.clone();
        new.write(values)?;
        *account = new;
        Ok(())
    }

    fn can_write(&self, changes: &BTreeMap<u16, Values>, _server: u16) -> CanWrite {
        let mut changes = changes.iter();
        let written = changes.try_for_each(|(instance, values)| {
            let account = self.accounts.get(instance).ok_or(Error::NotFound)?;
            account.clone().write(values.clone())
        });
        written.into()
    }

    fn replace(
        &mut self,
        instance: u16,
        values: Values,
        _request: &mut Request,
    ) -> Result<(), Error> {
        let account = self.account(instance)?;
        let mut new = ServerInstance {
            default_min_period: None,
            default_max_period: None,
            disable_timeout: None,
            mute_send: None,
            ..account.clone()
        };
        new.write(values)?;
        *account = new;
        Ok(())
    }

    fn execute(
        &mut self,
        instance: u16,
        _resource: u16,
        _arguments: &Arguments,
        _request: &mut Request,
    ) -> Result<(), Error> {
        self.account(instance).map(|_| ())
    }

    fn accepts(&self, changes: &BTreeMap<u16, Change>) -> bool {
        self.configured(changes).is_some()
    }

    fn configure(&mut self, changes: BTreeMap<u16, Change>) {
        if let Some(accounts) = self.configured(&changes) {
            self.accounts = accounts;
        }
    }

    fn alert_received(&mut self, instance: u16, alert: u8) {
        if let Some(account) = self.accounts.get_mut(&instance) {
            account.tls_alert = Some(alert);
        }
    }

    fn default_binding(&mut self, instance: u16, binding: &str) {
        if let Some(account) = self.accounts.get_mut(&instance) {
            account.binding.get_or_insert_with(|| binding.to_owned());
        }
    }

    /// Only a bootstrap server deletes one, with `configure`.
    fn delete(&mut self, _instance: u16, _request: &mut Request) -> Result<(), Error> {
        Err(Error::NotAllowed)
    }
}

/// The Device object (3): what the device is, and how it is doing.
///
/// A bootstrap server can write all of it but the [`clock`](Self::clock), also what no other server
/// can. What the application sets after that takes its place, such as a new battery level. A
/// Bootstrap-Write of the whole instance leaves what it does not have as it is, but for the UTC
/// offset and the time zone. No bootstrap deletes the instance (LwM2M Core 1.1, section 6.1.7.6).
///
/// Set the fields that the device has something for, and the server sees those. They are public so
/// that the application can change them at any time. One that is out of its range the server does not
/// get, but a 5.00, also when it reads the whole object.
///
/// The object only says that it will reboot, reset or clear its errors. The application has to
/// do it when it gets [`Event::Executed`](crate::Event::Executed) with one of
/// [`REBOOT`](Self::REBOOT) and [`FACTORY_RESET`](Self::FACTORY_RESET), once all there is to send
/// is sent, and with [`RESET_ERRORS`](Self::RESET_ERRORS) look again at what is wrong.
///
/// Its Supported Binding and Modes (16) are those of the [`Client`](crate::Client), which tells the
/// object ([`Object::client_is`]), and `U` before. A bootstrap server cannot write another. With a
/// client of LwM2M 1.0 the object is version 1.0, which has the same resources.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Device {
    /// Manufacturer (0).
    pub manufacturer: Option<String>,
    /// Model Number (1).
    pub model_number: Option<String>,
    /// Serial Number (2).
    pub serial_number: Option<String>,
    /// Firmware Version (3).
    pub firmware_version: Option<String>,
    /// Whether the server can execute Factory Reset (5).
    pub can_factory_reset: bool,
    /// Available Power Sources (6): the kind of each, from 0 to 7, by an ID of the application's.
    pub power_sources: BTreeMap<u16, i64>,
    /// Power Source Voltage (7), in mV, by the ID of the power source. One without a source of the same ID
    /// is not there for a server, as it would not know what it is about (LwM2M Core 1.1.1, appendix E.4).
    pub power_source_voltages: BTreeMap<u16, i64>,
    /// Power Source Current (8), in mA, by the ID of the power source, as the voltage.
    pub power_source_currents: BTreeMap<u16, i64>,
    /// Battery Level (9), in percent.
    pub battery_level: Option<u8>,
    /// Memory Free (10), in kilobytes.
    pub memory_free: Option<u32>,
    /// Error Code (11): what is wrong, each from 1 to 8, by an ID of the application's. An error keeps
    /// its ID until it is gone, and then only that ID goes, so that a server that knows of one can
    /// tell which it was. With none the server reads one 0, with the ID 0, which is no error.
    pub errors: BTreeMap<u16, u8>,
    /// Current Time (13): what gives the seconds since the Unix epoch.
    pub clock: Option<fn() -> i64>,
    /// Sets the [`clock`](Self::clock) to the seconds since the Unix epoch that a server writes. An
    /// error is the answer to the server, and then nothing of what it wrote is taken. Without this,
    /// or without a clock, a server cannot write the time and gets 4.05.
    ///
    /// The time is what the server says, and may be any. A bootstrap server can set it too, once the
    /// bootstrap is done, so some seconds late. **Nobody is told when that fails**: a bootstrap is done
    /// as a whole or not at all, and this may not be undone. Without this a write of a bootstrap server
    /// is taken and the time stays that of the clock, as only the device can say it. Without a clock a
    /// write of the time by itself gets 4.00, and in one of the whole object the time is left out.
    /// To [apply](crate::bootstrap::Changes::apply) the changes to a copy calls this too. With
    /// [`bootstrap::Config::only_configurable`](crate::bootstrap::Config::only_configurable) a bootstrap
    /// server cannot set it: a write of the time gets 4.00, and in a write of the whole object the time
    /// is left out.
    pub set_clock: Option<fn(i64) -> Result<(), Error>>,
    /// UTC Offset (14), such as `+01:00`.
    ///
    /// A server can write it, in one of the forms of ISO 8601: `Z`, `+01`, `+0100` and `+01:00`, or
    /// with a `-`. Anything else gets 4.00. What the application sets is not checked.
    pub utc_offset: Option<String>,
    /// Timezone (15), such as `Europe/Paris`.
    ///
    /// A server can write it, in at most 64 bytes, when it has the form of a name in the IANA time zone
    /// database. Anything else gets 4.00. Whether the database has the name is for
    /// [`knows_timezone`](Self::knows_timezone) to say. What the application sets is not checked.
    pub timezone: Option<String>,
    /// Whether the time zone database of the device has this name, for one that has a database. When
    /// it does not, the server that writes it gets 4.00. Without this, each name that has the form of
    /// one is taken.
    pub knows_timezone: Option<fn(&str) -> bool>,
    /// Supported Binding and Modes (16), once the client has said it.
    binding: Option<String>,
    /// Device Type (17).
    pub device_type: Option<String>,
    /// Hardware Version (18).
    pub hardware_version: Option<String>,
    /// Software Version (19).
    pub software_version: Option<String>,
    /// Battery Status (20), from 0 to 6.
    pub battery_status: Option<u8>,
    /// Memory Total (21), in kilobytes.
    pub memory_total: Option<u32>,
    /// Whether the client speaks LwM2M 1.0.
    is_1_0: bool,
}

/// The resources of the Device object, with this one for the time.
const fn device(time: Resource) -> [Resource; 22] {
    [
        Resource::read(0, ValueType::String),
        Resource::read(1, ValueType::String),
        Resource::read(2, ValueType::String),
        Resource::read(3, ValueType::String),
        Resource::execute(4).mandatory(),
        Resource::execute(5),
        Resource::read(6, ValueType::Integer)
            .multiple()
            .within(0, 7),
        Resource::read(7, ValueType::Integer).multiple(),
        Resource::read(8, ValueType::Integer).multiple(),
        Resource::read(9, ValueType::Integer).within(0, 100),
        Resource::read(10, ValueType::Integer),
        Resource::read(11, ValueType::Integer)
            .multiple()
            .mandatory()
            .within(0, 8),
        Resource::execute(12),
        time.fixed(),
        Resource::read_write(14, ValueType::String),
        Resource::read_write(15, ValueType::String),
        Resource::read(16, ValueType::String).mandatory(),
        Resource::read(17, ValueType::String),
        Resource::read(18, ValueType::String),
        Resource::read(19, ValueType::String),
        Resource::read(20, ValueType::Integer).within(0, 6),
        Resource::read(21, ValueType::Integer),
    ]
}

const DEVICE: Definition<'static> = {
    const RESOURCES: &[Resource] = &device(Resource::read_write(13, ValueType::Time));
    Definition::new(3, RESOURCES)
        .with_version(Version(1, 1))
        .configurable()
};

/// That of a device that cannot set its clock: what time it is, only it can say.
const DEVICE_WITH_FIXED_TIME: Definition<'static> = {
    const RESOURCES: &[Resource] = &device(Resource::read(13, ValueType::Time));
    Definition::new(3, RESOURCES)
        .with_version(Version(1, 1))
        .configurable()
};

impl Default for Device {
    /// A device that is reached over UDP, and says nothing else.
    fn default() -> Self {
        Self {
            manufacturer: None,
            model_number: None,
            serial_number: None,
            firmware_version: None,
            can_factory_reset: false,
            power_sources: BTreeMap::new(),
            power_source_voltages: BTreeMap::new(),
            power_source_currents: BTreeMap::new(),
            battery_level: None,
            memory_free: None,
            errors: BTreeMap::new(),
            clock: None,
            set_clock: None,
            utc_offset: None,
            timezone: None,
            knows_timezone: None,
            binding: None,
            device_type: None,
            hardware_version: None,
            software_version: None,
            battery_status: None,
            memory_total: None,
            is_1_0: false,
        }
    }
}

impl Device {
    /// What the server executes to have the device reboot.
    pub const REBOOT: Path = Path::Resource(3, 0, 4);
    /// What the server executes to have the device go back to how it left the factory.
    pub const FACTORY_RESET: Path = Path::Resource(3, 0, 5);
    /// What the server executes to have the device forget its errors. The object has cleared
    /// [`errors`](Self::errors) by then.
    pub const RESET_ERRORS: Path = Path::Resource(3, 0, 12);

    /// What the resource holds, if the device has it.
    fn contents(&self, resource: u16) -> Option<Contents> {
        let text = |text: &Option<String>| text.clone().map(Contents::from);
        let number = |number: Option<i64>| number.map(Contents::from);
        let numbers = |numbers: &BTreeMap<u16, i64>| {
            let copied = numbers.iter().map(|(id, number)| (*id, *number));
            (!numbers.is_empty()).then(|| copied.collect::<Contents>())
        };
        let of_sources = |given: &BTreeMap<u16, i64>| {
            let mut given = given.clone();
            given.retain(|id, _| self.power_sources.contains_key(id));
            numbers(&given)
        };
        match resource {
            0 => text(&self.manufacturer),
            1 => text(&self.model_number),
            2 => text(&self.serial_number),
            3 => text(&self.firmware_version),
            6 => numbers(&self.power_sources),
            7 => of_sources(&self.power_source_voltages),
            8 => of_sources(&self.power_source_currents),
            9 => number(self.battery_level.map(i64::from)),
            10 => number(self.memory_free.map(i64::from)),
            11 if self.errors.is_empty() => Some([(0, 0i64)].into_iter().collect()),
            11 => {
                let errors = self.errors.iter();
                Some(errors.map(|(id, error)| (*id, i64::from(*error))).collect())
            }
            13 => self.clock.map(|clock| Value::Time(clock()).into()),
            14 => text(&self.utc_offset),
            15 => text(&self.timezone),
            16 => Some(self.binding.as_deref().unwrap_or(UDP).to_owned().into()),
            17 => text(&self.device_type),
            18 => text(&self.hardware_version),
            19 => text(&self.software_version),
            20 => number(self.battery_status.map(i64::from)),
            21 => number(self.memory_total.map(i64::from)),
            _ => None,
        }
    }

    /// Whether a server can write this UTC offset (14) or time zone (15).
    fn takes(&self, resource: u16, text: &str) -> bool {
        match resource {
            14 => is_utc_offset(text),
            _ => is_timezone(text) && self.knows_timezone.is_none_or(|knows| knows(text)),
        }
    }

    /// Whether a server can write the time.
    fn has_settable_clock(&self) -> bool {
        self.clock.is_some() && self.set_clock.is_some()
    }

    fn set_time(&self, time: Option<i64>) -> Result<(), Error> {
        match (time, self.set_clock) {
            (None, _) => Ok(()),
            (Some(time), Some(set_clock)) if self.has_settable_clock() => set_clock(time),
            _ => Err(Error::NotAllowed),
        }
    }
}

/// The longest name of a time zone that a server can write, in bytes. The device keeps it, and a copy
/// for each observation of it. The longest in the database has 32.
const MAX_TIMEZONE: usize = 64;

/// Whether this is an offset from UTC as ISO 8601 has it: `Z`, or a sign and the hours, with or
/// without the minutes and a colon before them. There is no `-` for no offset.
fn is_utc_offset(text: &str) -> bool {
    if text == "Z" {
        return true;
    }
    let below = |digits: &[u8], end: u8| match digits {
        [tens @ b'0'..=b'9', ones @ b'0'..=b'9'] => (tens - b'0') * 10 + ones - b'0' < end,
        _ => false,
    };
    let (sign, hours, minutes) = match *text.as_bytes() {
        [sign, a, b] => (sign, [a, b], *b"00"),
        [sign, a, b, c, d] | [sign, a, b, b':', c, d] => (sign, [a, b], [c, d]),
        _ => return false,
    };
    let is_none = (hours, minutes) == (*b"00", *b"00");
    (sign == b'+' || sign == b'-' && !is_none) && below(&hours, 24) && below(&minutes, 60)
}

/// Whether this has the form of a name in the IANA time zone database: parts of letters, digits and a
/// few signs, with a slash between, none of which is `.` or `..`, or starts with a `-`.
fn is_timezone(text: &str) -> bool {
    let is_part = |part: &str| {
        let allowed = |byte: u8| byte.is_ascii_alphanumeric() || b"._+-".contains(&byte);
        !matches!(part, "" | "." | "..") && !part.starts_with('-') && part.bytes().all(allowed)
    };
    text.len() <= MAX_TIMEZONE && text.split('/').all(is_part)
}

/// What a server writes to the Device object.
struct Written {
    time: Option<i64>,
    utc_offset: Option<String>,
    timezone: Option<String>,
}

impl Written {
    fn read(mut values: Values, device: &Device) -> Result<Self, Error> {
        let time = match values.remove(&13) {
            Some(Contents::Single(Value::Time(time))) => Some(time),
            Some(_) => return Err(Error::BadRequest),
            None => None,
        };
        let mut text = |resource| match values.remove(&resource) {
            Some(Contents::Single(Value::String(text))) if device.takes(resource, &text) => {
                Ok(Some(text))
            }
            Some(_) => Err(Error::BadRequest),
            None => Ok(None),
        };
        let (utc_offset, timezone) = (text(14)?, text(15)?);
        let written = Self {
            time,
            utc_offset,
            timezone,
        };
        (values.is_empty().then_some(written)).ok_or(Error::BadRequest)
    }
}

impl Object for Device {
    fn definition(&self) -> Definition<'_> {
        let definition = match self.has_settable_clock() {
            true => DEVICE,
            false => DEVICE_WITH_FIXED_TIME,
        };
        match self.is_1_0 {
            true => definition.of_1_0(22),
            false => definition,
        }
    }

    fn client_is(&mut self, version: ProtocolVersion, binding: Option<&str>) {
        self.is_1_0 = version == ProtocolVersion::V1_0;
        if let Some(binding) = binding {
            self.binding = Some(binding.to_owned());
        }
    }

    fn has(&self, _instance: u16, resource: u16) -> bool {
        match resource {
            4 | 12 => true,
            5 => self.can_factory_reset,
            _ => self.contents(resource).is_some(),
        }
    }

    fn read(
        &mut self,
        _instance: u16,
        resource: u16,
        _request: &mut Request<Contents>,
    ) -> Result<Contents, Error> {
        self.contents(resource).ok_or(Error::NotFound)
    }

    fn write(
        &mut self,
        _instance: u16,
        values: Values,
        _request: &mut Request,
    ) -> Result<(), Error> {
        let written = Written::read(values, self)?;
        self.set_time(written.time)?;
        self.utc_offset = written.utc_offset.or(self.utc_offset.take());
        self.timezone = written.timezone.or(self.timezone.take());
        Ok(())
    }

    fn can_write(&self, changes: &BTreeMap<u16, Values>, _server: u16) -> CanWrite {
        let mut can_write = CanWrite::Yes;
        for values in changes.values() {
            match Written::read(values.clone(), self) {
                Err(error) => return CanWrite::No(error),
                Ok(Written { time: None, .. }) => {}
                // Only the application knows whether it takes the time.
                Ok(_) if self.has_settable_clock() => can_write = CanWrite::CannotTell,
                Ok(_) => return CanWrite::No(Error::NotAllowed),
            }
        }
        can_write
    }

    fn replace(
        &mut self,
        _instance: u16,
        values: Values,
        _request: &mut Request,
    ) -> Result<(), Error> {
        let written = Written::read(values, self)?;
        self.set_time(written.time)?;
        (self.utc_offset, self.timezone) = (written.utc_offset, written.timezone);
        Ok(())
    }

    fn execute(
        &mut self,
        _instance: u16,
        resource: u16,
        _arguments: &Arguments,
        _request: &mut Request,
    ) -> Result<(), Error> {
        if resource == 12 {
            self.errors.clear();
        }
        Ok(())
    }

    fn accepts(&self, changes: &BTreeMap<u16, Change>) -> bool {
        let mut device = Self {
            knows_timezone: self.knows_timezone,
            binding: self.binding.clone(),
            ..Self::default()
        };
        configure::configure(&mut device, changes).is_some()
    }

    fn configure(&mut self, changes: BTreeMap<u16, Change>) {
        configure::configure(self, &changes);
    }

    /// Nobody does (LwM2M Core 1.1, sections 6.1.7.6 and 6.3.7).
    fn delete(&mut self, _instance: u16, _request: &mut Request) -> Result<(), Error> {
        Err(Error::NotAllowed)
    }
}
