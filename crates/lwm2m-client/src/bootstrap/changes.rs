use alloc::collections::{BTreeMap, btree_map};
use core::fmt;

use lwm2m_core::path::Path;

use super::{Inconsistency, view::find};
use crate::object::{Objects, Values};

/// What a bootstrap server does to an instance of an object.
///
/// Its `Debug` output says which resources there are, and not what they hold: that can be a key.
#[derive(Clone, PartialEq)]
pub enum Change {
    /// It is not there any more.
    Delete,
    /// It has these values and no others, whether it was there or not. What a bootstrap server
    /// cannot write ([`Resource::fixed`](crate::Resource::fixed)) is for the object to set.
    Replace(Values),
    /// It was there, and gets these values. Its other resources stay as they are.
    Update(Values),
}

impl fmt::Debug for Change {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (name, values) = match self {
            Self::Delete => return f.write_str("Delete"),
            Self::Replace(values) => ("Replace", values),
            Self::Update(values) => ("Update", values),
        };
        f.write_str(name)?;
        f.debug_set().entries(values.keys()).finish()
    }
}

/// What a bootstrap server changed, as a whole: it is the difference between the objects before
/// and after.
///
/// It has the keys of the device, which its `Debug` output does not show.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Changes {
    /// By object and instance.
    of: BTreeMap<u16, BTreeMap<u16, Change>>,
    /// Whether the bootstrap server wants each server to have all rights. It does once it deletes
    /// the whole Access Control object, and does not once a write of rights is refused. `None` when
    /// it said nothing, or has since written rights or got another error that may be about them.
    #[cfg(feature = "access-control")]
    opens: Option<bool>,
}

impl Changes {
    /// Each instance that changed, in order, with what became of it.
    pub fn iter(&self) -> impl Iterator<Item = (Path, &Change)> {
        self.of.iter().flat_map(|(object, instances)| {
            let instances = instances.iter();
            instances.map(|(instance, change)| (Path::Instance(*object, *instance), change))
        })
    }

    /// Whether nothing changed.
    pub fn is_empty(&self) -> bool {
        self.of.is_empty()
    }

    /// The changes of one object, by instance.
    pub fn of(&self, object: u16) -> Option<&BTreeMap<u16, Change>> {
        self.of.get(&object)
    }

    /// Gives the objects the changes, as a bootstrap does. They get all of them, or none when one
    /// does not [accept](crate::Object::accepts) its own or is not there, which is the error.
    ///
    /// It is for an application that stores its objects whole: with
    /// [`Bootstrap::store_first`](super::Bootstrap::store_first) those do not have the changes yet
    /// when it stores them, but a copy can.
    pub fn apply(&self, objects: &mut dyn Objects) -> Result<(), Inconsistency> {
        self.check(objects)?;
        for (id, changes) in &self.of {
            if let Some(object) = find(objects, *id) {
                object.configure(changes.clone());
            }
        }
        // A server may have got rights since the bootstrap server finished, when an object said only
        // then that it made something. As the only ones they would take all from the others.
        #[cfg(feature = "access-control")]
        if self.opens == Some(true)
            && let Some(object) = find(objects, super::view::ACCESS_CONTROL)
            && let Some(control) = object.access_control()
        {
            control.instances.clear();
        }
        Ok(())
    }

    /// Whether each object takes its changes.
    pub(super) fn check(&self, objects: &mut dyn Objects) -> Result<(), Inconsistency> {
        for (id, changes) in &self.of {
            if !find(objects, *id).is_some_and(|object| object.accepts(changes)) {
                return Err(Inconsistency::Object(*id));
            }
        }
        #[cfg(feature = "access-control")]
        if crate::access::would_open(self, objects) {
            return Err(Inconsistency::AccessControl);
        }
        Ok(())
    }

    /// Whether the bootstrap server wants each server to have all rights, if it said.
    #[cfg(feature = "access-control")]
    pub(crate) fn opens(&self) -> Option<bool> {
        self.opens
    }

    #[cfg(feature = "access-control")]
    pub(super) fn set_opens(&mut self, opens: Option<bool>) {
        self.opens = opens;
    }

    pub(super) fn get(&self, object: u16, instance: u16) -> Option<&Change> {
        self.of.get(&object)?.get(&instance)
    }

    /// Deletes an instance. `there` is whether the object has it without these changes.
    pub(super) fn delete(&mut self, object: u16, instance: u16, there: bool) {
        if there {
            self.set(object, instance, Change::Delete);
        } else if let Some(instances) = self.of.get_mut(&object) {
            instances.remove(&instance);
            if instances.is_empty() {
                self.of.remove(&object);
            }
        }
    }

    /// Has an instance be as it was.
    pub(super) fn restore(&mut self, object: u16, instance: u16, change: Option<Change>) {
        match change {
            Some(change) => self.set(object, instance, change),
            None => self.delete(object, instance, false),
        }
    }

    pub(super) fn replace(&mut self, object: u16, instance: u16, values: Values) {
        self.set(object, instance, Change::Replace(values));
    }

    /// Writes to an instance, and makes it when it is not there. `there` is as for
    /// [`delete`](Self::delete).
    pub(super) fn update(&mut self, object: u16, instance: u16, values: Values, there: bool) {
        match self.of.entry(object).or_default().entry(instance) {
            btree_map::Entry::Occupied(mut entry) => match entry.get_mut() {
                Change::Replace(held) | Change::Update(held) => held.extend(values),
                deleted @ Change::Delete => *deleted = Change::Replace(values),
            },
            btree_map::Entry::Vacant(entry) => {
                entry.insert(if there {
                    Change::Update(values)
                } else {
                    Change::Replace(values)
                });
            }
        }
    }

    fn set(&mut self, object: u16, instance: u16, change: Change) {
        let instances = self.of.entry(object).or_default();
        instances.insert(instance, change);
    }
}
