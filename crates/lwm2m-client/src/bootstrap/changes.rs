use alloc::{
    collections::{BTreeMap, btree_map},
    vec::Vec,
};
use core::fmt;

use lwm2m_core::path::Path;

use super::{
    Inconsistency, operate,
    view::{find, is_of_servers},
};
use crate::object::{Objects, Values};

/// What a bootstrap server does to an instance of an object.
///
/// Its `Debug` output says which resources there are, and not what they hold: that can be a key.
#[derive(Clone, PartialEq)]
pub enum Change {
    /// It is not there any more.
    Delete,
    /// It has these values and no others, whether it was there or not. What only the
    /// device can say ([`Resource::fixed`](crate::Resource::fixed)) is not among them, and stays as it is.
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
    /// Whether these may leave the device without rights only when `opens` says so
    /// ([`Config::keep_rights`](super::Config)).
    #[cfg(feature = "access-control")]
    keeps_rights: bool,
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

    /// Gives a copy of the objects the changes, as a bootstrap does. They get all of them, or none
    /// when one does not [accept](crate::Object::accepts) its own, which is the error. An object that is
    /// not [configurable](crate::Definition::configurable) gets them as writes, creates and deletes. When
    /// it refuses one, that is the error too, and what such objects have done before stays
    /// ([`Object`](crate::Object#bootstrap)).
    ///
    /// It is for an application that stores its objects whole: with
    /// [`Bootstrap::store_first`](super::Bootstrap::store_first) those do not have the changes yet
    /// when it stores them, but a copy can.
    ///
    /// The copy need not have all the objects. **The changes to one that it does not have are left
    /// out, and that is no error**: [`missing`](Self::missing) says which objects those are. The
    /// device has them until it restarts, unless the application stores them in another way, from
    /// [`of`](Self::of). It is an error only when it is an object with accounts or with rights:
    /// Security (0), Server (1), Access Control (2) or OSCORE (21).
    pub fn apply(&self, objects: &mut dyn Objects) -> Result<(), Inconsistency> {
        let mut missing = self.missing(objects).into_iter();
        if let Some(id) = missing.find(|id| is_of_servers(*id)) {
            return Err(Inconsistency::Object(id));
        }
        self.check_those(objects)?;
        self.give(objects)
    }

    /// The objects that a bootstrap server changed and that are not among these, by ID. These are
    /// what [`apply`](Self::apply) leaves out.
    pub fn missing(&self, objects: &mut dyn Objects) -> Vec<u16> {
        let ids = self.of.keys().copied();
        ids.filter(|id| find(objects, *id).is_none()).collect()
    }

    /// Gives the objects of the device the changes: all of them, or none, but for what
    /// [`give`](Self::give) says.
    pub(super) fn apply_all(&self, objects: &mut dyn Objects) -> Result<(), Inconsistency> {
        self.check(objects)?;
        self.give(objects)
    }

    /// Those that are not configurable may refuse something only now, so they are first. Then the
    /// others have nothing yet, and only what these have done before stays. One that is configurable has
    /// said that it takes its changes. If it keeps an instance all the same that it was to delete, that
    /// is an error too, so the accounts and the rights are last.
    fn give(&self, objects: &mut dyn Objects) -> Result<(), Inconsistency> {
        for turn in 0..3 {
            for (id, changes) in &self.of {
                let Some(object) = find(objects, *id) else {
                    continue;
                };
                let is_configurable = object.definition().configurable;
                let its_turn = match is_configurable {
                    false => 0,
                    true if is_of_servers(*id) => 2,
                    true => 1,
                };
                if turn != its_turn {
                    continue;
                }
                let is_done = match is_configurable {
                    false => operate::configure(object, changes).is_ok(),
                    true => {
                        object.configure(changes.clone());
                        let there = object.instances();
                        !(changes.iter())
                            .any(|(id, change)| *change == Change::Delete && there.contains(id))
                    }
                };
                if !is_done {
                    return Err(Inconsistency::Object(*id));
                }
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

    /// Whether each object is there and takes its changes.
    pub(super) fn check(&self, objects: &mut dyn Objects) -> Result<(), Inconsistency> {
        if let Some(id) = self.missing(objects).first() {
            return Err(Inconsistency::Object(*id));
        }
        self.check_those(objects)
    }

    /// Whether each object that is there takes its changes.
    fn check_those(&self, objects: &mut dyn Objects) -> Result<(), Inconsistency> {
        for (id, changes) in &self.of {
            let accepts =
                find(objects, *id).is_none_or(|object| match object.definition().configurable {
                    true => object.accepts(changes),
                    false => operate::accepts(object, changes),
                });
            if !accepts {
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

    /// Whether the device may be left without rights, which it has now if `had_any`.
    #[cfg(feature = "access-control")]
    pub(crate) fn may_open(&self, had_any: bool) -> bool {
        self.opens.unwrap_or(!self.keeps_rights || !had_any)
    }

    /// The same, but they may leave the device without rights only when the bootstrap server has asked
    /// for that as a whole.
    #[cfg(feature = "access-control")]
    pub(super) fn keeping_rights(mut self, keeps_rights: bool) -> Self {
        self.keeps_rights = keeps_rights;
        self
    }

    #[cfg(feature = "access-control")]
    pub(super) fn set_opens(&mut self, opens: Option<bool>) {
        self.opens = opens;
    }

    pub(crate) fn get(&self, object: u16, instance: u16) -> Option<&Change> {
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
