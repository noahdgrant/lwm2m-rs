use alloc::{collections::BTreeMap, vec::Vec};
use core::ops::{BitAnd, BitOr};

use lwm2m_core::{
    data::{Value, ValueType},
    path::Path,
};

use super::Right;
use crate::{
    bootstrap::{Change, view::ACCESS_CONTROL},
    later::Request,
    object::{CanWrite, Contents, Definition, Error, Object, Resource, Values},
    objects::configured,
};

/// The instance of an object that rights to create are about, and the owner of what only a
/// bootstrap server manages (LwM2M Core 1.1, table 8.1.2.1.-1).
const MAX_ID: u16 = u16::MAX;

/// The ID of the rights of each server that has none of its own.
const DEFAULT: u16 = 0;

/// For how many servers a peer may write rights to an instance: as many as there can be accounts, and
/// the default. The client itself adds those of a new owner to that.
pub(crate) const MAX_RIGHTS: usize = 17;

/// Whether a server writes more rights than it may to an instance that has these. It may write what is
/// there back, but not put others in the place of those that the client has added.
fn is_too_many(new: &Contents, there: &BTreeMap<u16, AccessRights>) -> bool {
    let Contents::Multiple(new) = new else {
        return false;
    };
    new.len() > MAX_RIGHTS && !new.keys().all(|server| there.contains_key(server))
}

/// The Access Control object (2): which server may do what (LwM2M Core 1.1, section 8).
///
/// It is for a device with several servers. Add it to the objects, and every
/// [`Client`](crate::Client) with those objects checks each request of its server, each
/// notification and each [`send_values`](crate::Client::send_values).
///
/// # Without instances
///
/// Then each server may do everything, as without the object. So a device with one server that is
/// given another needs nothing until a bootstrap server writes the first instance.
///
/// **A device of LwM2M 1.0 needs instances once it has several servers** (LwM2M 1.0.2, section 7.3.1.3).
/// A bootstrap that gives it several servers and no instances is
/// [refused](crate::bootstrap::Inconsistency::AccessControl). When the application sets the device up
/// like that, no server has a right to anything (sections 7.3.1.2.1 and 7.3.2.1): each request but a
/// Discover is refused with 4.01. So such an application gives the rights too, as below.
///
/// With one server a device of LwM2M 1.0 needs none. When there are instances all the same, a Create
/// takes its right, and only the owner of an instance changes it. All else that server may do.
///
/// # With instances
///
/// From the first instance on **a server has no right to what no instance is about**. The
/// specification has no other default. It goes for all that the device has when it starts, such as
/// its Device object, which nobody owns until an instance says who. So whoever writes the first
/// one has to write one for each instance of an object that a server is to get to. That is a
/// bootstrap server, or the application, from the factory:
///
/// ```
/// use lwm2m_client::objects::{AccessControl, AccessControlInstance, AccessRights};
///
/// let mut access = AccessControl::default();
/// // Server 1 has all rights to the Device object, and says who else has any. Server 2 can read it.
/// access.put(AccessControlInstance::new(3, 0, 1).grant(2, AccessRights::READ));
/// // Server 1 can create instances of object 3303. It owns those that it creates.
/// access.put(AccessControlInstance::to_create(3303).grant(1, AccessRights::CREATE));
/// ```
///
/// - A Read of an object, and a Read-Composite, leave out the instances that the server may not
///   read. What it wrote, executed or deleted without the right is refused with 4.01, and a
///   Write-Composite as a whole. A Discover takes no right, so each server can see what there is.
/// - An observation ends with 4.01 once the server may not read what it observes any more. What was
///   stored for it is not sent. What was sent before is repeated until the server
///   acknowledges it or the message times out.
/// - An instance of this object can be read and written by its owner. Others can read it when
///   another instance gives them that right, and never write it.
/// - A server that creates an instance of an object owns it, and gets an instance of this object
///   for it. That goes when the instance is deleted, unless it is the last of this object, as without
///   any each server has all rights.
/// - **When its owner deletes the instance, also the last one goes**, as the specification has it (LwM2M
///   Core 1.1, section 8.1.2.2). So a server that owns the last thing that there are rights about can
///   open the device for the others. With
///   [`Config::keep_last_rights`](crate::Config::keep_last_rights) it cannot.
/// - When a bootstrap server deletes the account of a server, the rights of that server go as well,
///   and with them each instance that it owned and nobody else had access to, such as that of the
///   device's Firmware Update object (LwM2M Transport 1.1, section 5.2.5). What the bootstrap server
///   has written stays, and so does the Device object (3). An instance of this object can go in
///   this way too, when no other server owns it, and then **other servers lose the rights that it
///   holds**: see [`Bootstrap`](crate::bootstrap::Bootstrap#rights). **The last rights can go in
///   this way too**, and then each server has all. With `keep_rights` of the
///   [`bootstrap::Config`](crate::bootstrap::Config) they do not, and what the device brings stays,
///   as do the rights of others.
/// - With one server, a client that registers with LwM2M 1.0 gives it all rights whatever there is
///   here. From 1.1 on the instances count for a single server as well.
///
/// When the application makes instances of objects itself while this has instances, it has to
/// [`put`](Self::put) one for each. That is also so for one that a server created, when the object
/// answered [later](crate::Error::Later) than the client waits.
///
/// # Storing it
///
/// It belongs to the configuration, and is lost on a restart unless the application stores it: with
/// the changes of a [bootstrap](crate::bootstrap::Event::Finished), and again after each
/// [`Event::Written`](crate::Event::Written), [`Event::Created`](crate::Event::Created) and
/// [`Event::Deleted`](crate::Event::Deleted) with a path in object 2.
///
/// Without instances each server has all rights. That can be so on purpose: the application made none,
/// or the last one went as the servers and the bootstrap server have it. Nothing else needs to be stored
/// to know that: such a device stores that this has no instances. But it must not begin without any
/// because it cannot read what it stored, or found only a part. Have it begin with one that gives
/// nobody anything then, which only a bootstrap server can change:
///
/// ```
/// use lwm2m_client::objects::{AccessControl, AccessControlInstance};
///
/// let mut access = AccessControl::default();
/// access.put(AccessControlInstance::new(3, 0, 65535));
/// ```
///
/// # In an object of the application
///
/// An object around this one has to pass on
/// [`Object::access_control`](crate::Object::access_control). If it does not, no server has any
/// right once this has an instance.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct AccessControl {
    /// The rights to each instance of an object, by the ID they have here.
    pub instances: BTreeMap<u16, AccessControlInstance>,
    /// How many instances a bootstrap server and the servers can make. A Create is refused with
    /// 5.00 when there would be no room for the rights to what it makes, and a configuration that
    /// has more as not consistent. The default is 64.
    ///
    /// Objects that answer a Create [later](crate::Error::Later) can bring it over this, by those
    /// that wait at the same time. Each check looks at all instances, and compares them with each
    /// other, so with some hundreds a request takes much longer.
    ///
    /// A server can write the rights of at most 16 servers and the default to an instance. So can a
    /// bootstrap server, and those of servers with an account on top, up to 34 in all. When the owner of an
    /// instance loses its account, the client may have to add the rights of the new one (LwM2M Transport
    /// 1.1, section 5.2.5, point 3), and does that also when there are as many already. A server can
    /// write these back. They go with the account of their server, but not when that was written in the
    /// same bootstrap and another took its place without a Delete. So a bootstrap server can have them add
    /// up over many bootstraps, and what limits them then is
    /// [`max_stored_size`](crate::bootstrap::Config::max_stored_size).
    pub max_instances: usize,
}

/// The rights to one instance of an object, or to create instances of it, as an instance of
/// [`AccessControl`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct AccessControlInstance {
    /// The object (0).
    pub object: u16,
    /// Its instance (1). 65535 is for the right to create one.
    pub instance: u16,
    /// What each server may do (2), by its Short Server ID. What is at 0 goes for all servers that
    /// have none here and are not the owner.
    pub rights: BTreeMap<u16, AccessRights>,
    /// The Short Server ID of the server that can change this (3). It has all rights to the
    /// instance, unless `rights` says something else of it. With 65535 only a bootstrap server can
    /// change it.
    pub owner: u16,
}

/// What a server may do to an instance of an object. Add them up with `|`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AccessRights(u16);

impl AccessRights {
    /// Nothing.
    pub const NONE: Self = Self(0);
    /// Read it, observe it and write its attributes.
    pub const READ: Self = Self(1);
    /// Write it.
    pub const WRITE: Self = Self(1 << 1);
    /// Execute its resources.
    pub const EXECUTE: Self = Self(1 << 2);
    /// Delete it.
    pub const DELETE: Self = Self(1 << 3);
    /// Create an instance. It only counts in [`AccessControlInstance::to_create`].
    pub const CREATE: Self = Self(1 << 4);

    /// The rights with these bits, as they are in the resource (LwM2M Core 1.1, table E.3-2).
    /// Those that mean nothing are kept.
    pub const fn from_bits(bits: u16) -> Self {
        Self(bits)
    }

    /// The bits of the resource.
    pub const fn bits(self) -> u16 {
        self.0
    }

    /// Whether all of these are among them.
    pub const fn contains(self, rights: Self) -> bool {
        self.0 & rights.0 == rights.0
    }
}

impl BitOr for AccessRights {
    type Output = Self;

    fn bitor(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

impl BitAnd for AccessRights {
    type Output = Self;

    fn bitand(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }
}

impl From<Right> for AccessRights {
    fn from(right: Right) -> Self {
        match right {
            Right::Read => Self::READ,
            Right::Write => Self::WRITE,
            Right::Execute => Self::EXECUTE,
            Right::Delete => Self::DELETE,
            Right::Create => Self::CREATE,
        }
    }
}

/// All that there are to an instance.
const ALL: AccessRights = AccessRights(0b1111);

impl AccessControlInstance {
    /// The rights to an instance of an object, all of which the owner has.
    pub fn new(object: u16, instance: u16, owner: u16) -> Self {
        Self {
            object,
            instance,
            rights: BTreeMap::new(),
            owner,
        }
    }

    /// The right to create instances of an object. Nobody has it yet: [`grant`](Self::grant)
    /// [`AccessRights::CREATE`]. The default at 0 does not count for it.
    pub fn to_create(object: u16) -> Self {
        Self::new(object, MAX_ID, MAX_ID)
    }

    /// The same, but this server has these rights and no others. With 0 it is each server that
    /// `rights` has nothing for, but the owner.
    pub fn grant(mut self, short_server_id: u16, rights: AccessRights) -> Self {
        self.rights.insert(short_server_id, rights);
        self
    }

    /// Whether the server can change it. What is about the object itself only a bootstrap can (LwM2M
    /// Core 1.1, section 8.1.2.1).
    fn is_managed_by(&self, server: u16) -> bool {
        // No server has the number of the bootstrap interface, 65535.
        self.instance != MAX_ID && self.owner == server
    }

    /// The rights of a server to the instance (LwM2M Core 1.1, section 8.2.1).
    pub(crate) fn rights_of(&self, server: u16) -> AccessRights {
        let own = self.rights.get(&server);
        let default = || match self.owner == server {
            true => ALL,
            false => self.rights.get(&DEFAULT).copied().unwrap_or_default(),
        };
        own.copied().unwrap_or_else(default)
    }

    /// The instance with these values, some of which may be those of one there was. `None` when it
    /// is not one that the object can have.
    pub(crate) fn read(mut values: Values) -> Option<Self> {
        let mut number = |resource| match values.remove(&resource)? {
            Contents::Single(Value::Integer(number)) => u16::try_from(number).ok(),
            _ => None,
        };
        let object = number(0)?;
        let mut new = Self::new(object, number(1)?, number(3)?);
        if let Some(rights) = values.remove(&2) {
            new.rights = read_rights(rights)?;
        }
        Some(new)
    }

    /// What [`read`](Self::read) reads.
    pub(crate) fn values(&self) -> Values {
        let number = |number: u16| Contents::from(i64::from(number));
        let mut values = Values::from([
            (0, number(self.object)),
            (1, number(self.instance)),
            (3, number(self.owner)),
        ]);
        if !self.rights.is_empty() {
            let rights = self.rights.iter();
            let rights = rights.map(|(server, rights)| (*server, i64::from(rights.0)));
            values.insert(2, rights.collect());
        }
        values
    }

    /// Takes what a server writes.
    fn write(&mut self, values: Values) -> Result<(), Error> {
        for (resource, contents) in values {
            match (resource, contents) {
                (2, rights) if is_too_many(&rights, &self.rights) => {
                    return Err(Error::BadRequest);
                }
                (2, rights) => self.rights = read_rights(rights).ok_or(Error::BadRequest)?,
                (3, Contents::Single(Value::Integer(owner))) => {
                    self.owner = owner.try_into().map_err(|_| Error::BadRequest)?;
                }
                _ => return Err(Error::BadRequest),
            }
        }
        Ok(())
    }
}

fn read_rights(contents: Contents) -> Option<BTreeMap<u16, AccessRights>> {
    let Contents::Multiple(values) = contents else {
        return None;
    };
    let mut rights = BTreeMap::new();
    for (server, value) in values {
        let Value::Integer(bits) = value else {
            return None;
        };
        rights.insert(server, AccessRights(bits.try_into().ok()?));
    }
    Some(rights)
}

impl Default for AccessControl {
    /// Without instances, with which each server may do everything.
    fn default() -> Self {
        Self {
            instances: BTreeMap::new(),
            max_instances: 64,
        }
    }
}

impl AccessControl {
    /// Puts these rights in the place of those to the same instance of the same object, or at the
    /// first ID that is free. Returns the ID, or `None` when all are taken.
    ///
    /// Afterwards tell each client, or the [`Endpoint`](crate::endpoint::Endpoint):
    /// [`objects_changed`](crate::Client::objects_changed), and
    /// [`values_changed`](crate::Client::values_changed) with the path of object 2, so that a server
    /// that has lost a right is not notified any more.
    pub fn put(&mut self, rights: AccessControlInstance) -> Option<u16> {
        let same = self.about(rights.object, rights.instance).next();
        let id = match same {
            Some(same) => same,
            None => (0..MAX_ID).find(|id| !self.instances.contains_key(id))?,
        };
        self.instances.insert(id, rights);
        Some(id)
    }

    /// The IDs of the rights to an instance of an object. More than one is a mistake, and the first
    /// counts.
    fn about(&self, object: u16, instance: u16) -> impl Iterator<Item = u16> {
        let about = self
            .instances
            .iter()
            .filter(move |(_, rights)| (rights.object, rights.instance) == (object, instance));
        about.map(|(id, _)| *id)
    }

    /// Whether this server owns the instance, and so the rights to it.
    pub(super) fn is_owner(&self, server: Option<u16>, object: u16, instance: u16) -> bool {
        let about = self.about(object, instance).next();
        let about = about.and_then(|id| self.instances.get(&id));
        about.is_some_and(|rights| Some(rights.owner) == server)
    }

    /// Takes away the rights to an instance that is gone (LwM2M Core 1.1, section 8.1.2.2). With
    /// `keep_last` the last of all stay, as without any each server has all rights. Returns the IDs
    /// they had.
    pub(super) fn forget(&mut self, object: u16, instance: u16, keep_last: bool) -> Vec<u16> {
        let mut gone: Vec<_> = self.about(object, instance).collect();
        if keep_last && gone.len() == self.instances.len() {
            gone.pop();
        }
        for id in &gone {
            self.instances.remove(id);
        }
        gone
    }

    /// The rights of a server to an instance of an object. Of an instance of this object the owner
    /// has all, and nobody else may write it.
    fn rights(&self, object: u16, instance: u16, server: u16) -> AccessRights {
        if object == ACCESS_CONTROL
            && (self.instances.get(&instance)).is_some_and(|it| it.is_managed_by(server))
        {
            return ALL;
        }
        let about = self.about(object, instance).next();
        let about = about.and_then(|id| self.instances.get(&id));
        let rights = about.map_or(AccessRights::NONE, |about| about.rights_of(server));
        match object {
            ACCESS_CONTROL => rights & AccessRights::READ,
            _ => rights,
        }
    }

    /// See [`permitted`](super::permitted).
    pub(super) fn permitted(&self, object: u16, right: Right, server: u16) -> Option<Vec<u16>> {
        if right == Right::Create {
            // Neither the default nor the owner counts here (LwM2M Core 1.1, section 8.2.1).
            let about = self.about(object, MAX_ID).next();
            let rights = about.and_then(|id| self.instances.get(&id)?.rights.get(&server));
            let may = rights.is_some_and(|rights| rights.contains(AccessRights::CREATE));
            return (!may).then(Vec::new);
        }
        let instances: Vec<u16> = match object {
            ACCESS_CONTROL => self.instances.keys().copied().collect(),
            _ => (self.instances.values())
                .filter(|rights| rights.object == object && rights.instance != MAX_ID)
                .map(|rights| rights.instance)
                .collect(),
        };
        let may = |instance: &u16| {
            let rights = self.rights(object, *instance, server);
            rights.contains(right.into())
        };
        Some(instances.into_iter().filter(may).collect())
    }

    fn configured(
        &self,
        changes: &BTreeMap<u16, Change>,
    ) -> Option<BTreeMap<u16, AccessControlInstance>> {
        let instances = configured(
            &self.instances,
            changes,
            // Those of servers may have taken it over the limit.
            self.max_instances.max(self.instances.len()),
            AccessControlInstance::values,
            AccessControlInstance::read,
        )?;
        // Two about the same would leave open which of them counts.
        // Not sorted, which would take some KiB of flash.
        let is_clear = instances.iter().enumerate().all(|(index, (_, rights))| {
            let target = (rights.object, rights.instance);
            let mut others = instances.values().skip(index + 1);
            others.all(|other| (other.object, other.instance) != target)
        });
        is_clear.then_some(instances)
    }

    fn written(&self, instance: u16, values: Values) -> Result<AccessControlInstance, Error> {
        let mut new = self
            .instances
            .get(&instance)
            .ok_or(Error::NotFound)?
            .clone();
        new.write(values)?;
        Ok(new)
    }
}

pub(super) fn path(id: u16) -> Path {
    Path::Instance(ACCESS_CONTROL, id)
}

const DEFINITION: Definition<'static> = Definition::new(
    ACCESS_CONTROL,
    &[
        Resource::read(0, ValueType::Integer)
            .mandatory()
            .within(1, 65534),
        Resource::read(1, ValueType::Integer)
            .mandatory()
            .within(0, 65535),
        Resource::read_write(2, ValueType::Integer)
            .multiple()
            .within(0, 65535),
        Resource::read_write(3, ValueType::Integer)
            .mandatory()
            .within(0, 65535),
    ],
)
.multiple()
.configurable();

impl Object for AccessControl {
    fn definition(&self) -> Definition<'_> {
        DEFINITION
    }

    fn instances(&self) -> Vec<u16> {
        self.instances.keys().copied().collect()
    }

    fn has(&self, instance: u16, resource: u16) -> bool {
        let rights = self.instances.get(&instance);
        rights.is_some_and(|it| resource != 2 || !it.rights.is_empty())
    }

    fn read(
        &mut self,
        instance: u16,
        resource: u16,
        _request: &mut Request<Contents>,
    ) -> Result<Contents, Error> {
        let rights = self.instances.get(&instance).ok_or(Error::NotFound)?;
        rights.values().remove(&resource).ok_or(Error::NotFound)
    }

    fn write(
        &mut self,
        instance: u16,
        values: Values,
        _request: &mut Request,
    ) -> Result<(), Error> {
        let new = self.written(instance, values)?;
        self.instances.insert(instance, new);
        Ok(())
    }

    fn can_write(&self, changes: &BTreeMap<u16, Values>, _server: u16) -> CanWrite {
        let mut changes = changes.iter();
        let written = changes.try_for_each(|(instance, values)| {
            let new = self.written(*instance, values.clone());
            new.map(|_| ())
        });
        written.into()
    }

    fn replace(
        &mut self,
        instance: u16,
        mut values: Values,
        request: &mut Request,
    ) -> Result<(), Error> {
        let none = || Contents::Multiple(BTreeMap::new());
        values.entry(2).or_insert_with(none);
        self.write(instance, values, request)
    }

    fn accepts(&self, changes: &BTreeMap<u16, Change>) -> bool {
        self.configured(changes).is_some()
    }

    fn configure(&mut self, changes: BTreeMap<u16, Change>) {
        if let Some(instances) = self.configured(&changes) {
            self.instances = instances;
        }
    }

    fn access_control(&mut self) -> Option<&mut AccessControl> {
        Some(self)
    }

    /// Only a bootstrap server deletes one, with `configure`.
    fn delete(&mut self, _instance: u16, _request: &mut Request) -> Result<(), Error> {
        Err(Error::NotAllowed)
    }
}
