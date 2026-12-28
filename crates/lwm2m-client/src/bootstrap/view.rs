use alloc::{collections::BTreeMap, string::String, vec::Vec};

use lwm2m_core::data::Value;

#[cfg(feature = "access-control")]
use super::rights;
use super::{Change, Changes};
use crate::{
    dispatch,
    later::Request,
    object::{Contents, Definition, Object, Objects, Operations, Resource},
};

pub(crate) const SECURITY: u16 = 0;
pub(crate) const SERVER: u16 = 1;
pub(crate) const ACCESS_CONTROL: u16 = 2;
pub(crate) const OSCORE: u16 = 21;

/// Resources of the Security object (LwM2M Core 1.1, table E.1-2).
const SERVER_URI: u16 = 0;
const IS_BOOTSTRAP: u16 = 1;
const SHORT_SERVER_ID: u16 = 10;
pub(crate) const HOLD_OFF: u16 = 11;
pub(crate) const ACCOUNT_TIMEOUT: u16 = 12;
const OSCORE_LINK: u16 = 17;

/// The resource of the Server object with its Short Server ID (LwM2M Core 1.1, table E.2-2).
const OWN_SHORT_SERVER_ID: u16 = 0;

/// What an object is told of who asks. No instance of the Server object has this ID.
pub(crate) const BOOTSTRAP_SERVER: u16 = u16::MAX;

pub(crate) fn find(objects: &mut dyn Objects, id: u16) -> Option<&mut dyn Object> {
    let mut index = 0;
    while objects.get(index)?.definition().id != id {
        index += 1;
    }
    objects.get(index)
}

/// The objects as they are once the changes are made.
pub(crate) struct View<'a> {
    pub objects: &'a mut dyn Objects,
    pub changes: &'a Changes,
}

/// Whether a bootstrap server can write and delete the instances of an object. That is every one (LwM2M
/// Core 1.1, sections 6.1.7.5 and 6.1.7.6), unless the application wants `only_configurable` ones.
///
/// One with accounts or rights has to be configurable, as the bootstrap goes by what it takes. One
/// that says that it is, and does not even take no changes, has another inside whose definition it
/// passes on without the rest. It would refuse the whole bootstrap in the end. The accounts and the
/// rights are not asked: they may hold something that only a bootstrap can put right.
pub(crate) fn is_open_to_bootstrap(object: &dyn Object, only_configurable: bool) -> bool {
    let definition = object.definition();
    let is_account = matches!(definition.id, SECURITY | SERVER | ACCESS_CONTROL | OSCORE);
    match definition.configurable {
        true => is_account || object.accepts(&BTreeMap::new()),
        false => !is_account && !only_configurable,
    }
}

impl View<'_> {
    /// Whether a bootstrap server can write and delete the instances of this object.
    pub fn is_open_to_bootstrap(&mut self, id: u16, only_configurable: bool) -> bool {
        find(self.objects, id).is_some_and(|object| is_open_to_bootstrap(object, only_configurable))
    }

    /// What an object is, if the device has it.
    pub fn definition<T>(&mut self, id: u16, look: impl FnOnce(Definition<'_>) -> T) -> Option<T> {
        find(self.objects, id).map(|object| look(object.definition()))
    }

    /// The IDs of the objects there are, each once.
    pub fn objects(&mut self) -> Vec<u16> {
        let mut ids = Vec::new();
        while let Some(object) = self.objects.get(ids.len()) {
            ids.push(object.definition().id);
        }
        ids.sort_unstable();
        ids.dedup();
        ids
    }

    /// Whether the object has the instance without the changes.
    pub fn was_there(&mut self, object: u16, instance: u16) -> bool {
        find(self.objects, object).is_some_and(|found| found.instances().contains(&instance))
    }

    pub fn instances(&mut self, object: u16) -> Vec<u16> {
        let mut instances =
            find(self.objects, object).map_or(Vec::new(), |object| dispatch::instances(object));
        for (instance, change) in self.changes.of(object).into_iter().flatten() {
            match (instances.binary_search(instance), change) {
                (Err(index), Change::Replace(_) | Change::Update(_)) => {
                    instances.insert(index, *instance);
                }
                (Ok(index), Change::Delete) => drop(instances.remove(index)),
                _ => {}
            }
        }
        #[cfg(feature = "access-control")]
        if object == ACCESS_CONTROL {
            let changes = self.changes;
            let is_there =
                |id: &u16| !changes.rights.has_settled(*id) || rights::entry(*id, self).is_some();
            instances.retain(is_there);
        }
        instances
    }

    pub fn contents(
        &mut self,
        object: u16,
        instance: u16,
        resource: &Resource,
    ) -> Option<Contents> {
        #[cfg(feature = "access-control")]
        if object == ACCESS_CONTROL && self.changes.rights.has_settled(instance) {
            return rights::entry(instance, self)?.values().remove(&resource.id);
        }
        self.held(object, instance, resource)
    }

    /// The same, without what is settled about the rights.
    pub(super) fn held(
        &mut self,
        object: u16,
        instance: u16,
        resource: &Resource,
    ) -> Option<Contents> {
        match self.changes.get(object, instance) {
            Some(Change::Delete) => return None,
            Some(Change::Replace(values)) => return values.get(&resource.id).cloned(),
            Some(Change::Update(values)) if values.contains_key(&resource.id) => {
                return values.get(&resource.id).cloned();
            }
            Some(Change::Update(_)) | None => {}
        }
        if !(resource.is_readable() || resource.operations == Operations::Bootstrap) {
            return None;
        }
        let object = find(self.objects, object)?;
        if !object.instances().contains(&instance) || !object.has(instance, resource.id) {
            return None;
        }
        let mut request = Request::new(BOOTSTRAP_SERVER, None);
        let contents = object.read(instance, resource.id, &mut request).ok()?;
        resource.fit(contents)
    }

    /// How much a resource holds, when that is not in the changes and no server can read it. An
    /// object of the application may not expect to be asked for its value.
    pub fn hidden_size(
        &mut self,
        object: u16,
        instance: u16,
        resource: &Resource,
    ) -> Option<usize> {
        if matches!(
            self.changes.get(object, instance),
            Some(Change::Delete | Change::Replace(_))
        ) {
            return None;
        }
        find(self.objects, object)?.hidden_size(instance, resource.id)
    }

    /// Whether it is known what a resource holds without that.
    pub fn is_countable(&self, object: u16, instance: u16, resource: &Resource) -> bool {
        resource.is_readable()
            || match self.changes.get(object, instance) {
                Some(Change::Replace(values) | Change::Update(values)) => {
                    values.contains_key(&resource.id)
                }
                Some(Change::Delete) | None => false,
            }
    }

    fn value(&mut self, object: u16, instance: u16, id: u16) -> Option<Value> {
        let resource = self.definition(object, |definition| {
            let mut resources = definition.resources.iter();
            resources.find(|resource| resource.id == id).copied()
        });
        match self.contents(object, instance, &resource??)? {
            Contents::Single(value) => Some(value),
            Contents::Multiple(_) => None,
        }
    }

    fn number(&mut self, object: u16, instance: u16, resource: u16) -> Option<i64> {
        match self.value(object, instance, resource)? {
            Value::Integer(number) => Some(number),
            Value::Unsigned(number) => number.try_into().ok(),
            _ => None,
        }
    }

    /// A number of seconds in an instance of the Security object, if it says any.
    pub fn seconds(&mut self, instance: u16, resource: u16) -> Option<u32> {
        let seconds = self.number(SECURITY, instance, resource)?;
        u32::try_from(seconds).ok().filter(|seconds| *seconds > 0)
    }

    /// A number in an instance of the Server object that is not negative.
    pub fn of_server(&mut self, instance: u16, resource: u16) -> Option<u64> {
        match self.value(SERVER, instance, resource)? {
            Value::Integer(number) => number.try_into().ok(),
            Value::Unsigned(number) => Some(number),
            _ => None,
        }
    }

    pub fn is_true(&mut self, instance: u16, resource: u16) -> Option<bool> {
        match self.value(SERVER, instance, resource)? {
            Value::Boolean(value) => Some(value),
            _ => None,
        }
    }

    /// The instances of the Security object that are about a bootstrap server.
    pub fn bootstrap_accounts(&mut self) -> Vec<u16> {
        let mut instances = self.instances(SECURITY);
        instances.retain(|instance| self.is_bootstrap(*instance));
        instances
    }

    pub fn is_bootstrap(&mut self, instance: u16) -> bool {
        self.value(SECURITY, instance, IS_BOOTSTRAP) == Some(Value::Boolean(true))
    }

    /// The Short Server ID in an instance of the Security or the Server object, if it is one.
    pub fn short_server_id(&mut self, object: u16, instance: u16) -> Option<u16> {
        let resource = match object {
            SECURITY => SHORT_SERVER_ID,
            _ => OWN_SHORT_SERVER_ID,
        };
        let id = self.number(object, instance, resource)?;
        u16::try_from(id)
            .ok()
            .filter(|id| (1..dispatch::RESERVED_ID).contains(id))
    }

    pub fn uri(&mut self, instance: u16) -> Option<String> {
        match self.value(SECURITY, instance, SERVER_URI)? {
            Value::String(uri) => Some(uri),
            _ => None,
        }
    }

    /// The instance of the OSCORE object that an instance of the Security object links to.
    pub fn oscore(&mut self, instance: u16) -> Option<u16> {
        match self.value(SECURITY, instance, OSCORE_LINK)? {
            Value::ObjectLink(OSCORE, instance) if instance != dispatch::RESERVED_ID => {
                Some(instance)
            }
            _ => None,
        }
    }
}
