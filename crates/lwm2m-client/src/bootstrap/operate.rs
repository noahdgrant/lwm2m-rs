//! What a bootstrap server does to an object that is not
//! [configurable](crate::Definition::configurable): what a server that may do everything does, with the
//! operations that the object has for that.

use alloc::collections::BTreeMap;

use super::{Change, view::BOOTSTRAP_SERVER};
use crate::{
    later::Request,
    object::{CanWrite, Error, Object, Operations, Resource, Values},
};

/// Whether the object can take a value for this resource. What a server can only read is what the
/// device says.
pub(super) fn is_writable(resource: &Resource) -> bool {
    resource.is_writable() || resource.operations == Operations::Bootstrap
}

/// Whether the object takes these changes, as far as can be told without doing them.
pub(super) fn accepts(object: &dyn Object, changes: &BTreeMap<u16, Change>) -> bool {
    let there = object.instances();
    let definition = object.definition();
    let mut writes = BTreeMap::new();
    for (instance, change) in changes {
        let (Change::Replace(values) | Change::Update(values)) = change else {
            continue;
        };
        if there.contains(instance) {
            if !values.is_empty() {
                writes.insert(*instance, values.clone());
            }
            continue;
        }
        let is_missing = |resource: &Resource| {
            resource.mandatory && resource.is_writable() && !values.contains_key(&resource.id)
        };
        if definition.resources.iter().any(is_missing) {
            return false;
        }
    }
    writes.is_empty() || !matches!(object.can_write(&writes, BOOTSTRAP_SERVER), CanWrite::No(_))
}

/// Does these changes, each that the object takes.
pub(super) fn configure(object: &mut dyn Object, changes: BTreeMap<u16, Change>) {
    for (instance, change) in changes {
        let is_there = object.instances().contains(&instance);
        // There is nobody to tell what came of it.
        let _ = match change {
            Change::Delete if is_there => {
                object.delete(instance, &mut Request::new(BOOTSTRAP_SERVER, None))
            }
            Change::Delete => Ok(()),
            Change::Replace(values) if is_there => replace(object, instance, values),
            Change::Update(values) if is_there => write(object, instance, values),
            Change::Replace(values) | Change::Update(values) => {
                let new = BTreeMap::from([(instance, values)]);
                object.create(new, &mut Request::new(BOOTSTRAP_SERVER, None))
            }
        };
    }
}

/// Writes the values also when the object cannot clear the others.
fn replace(object: &mut dyn Object, instance: u16, values: Values) -> Result<(), Error> {
    let mut request = Request::new(BOOTSTRAP_SERVER, None);
    match object.replace(instance, values.clone(), &mut request) {
        Err(Error::NotAllowed) => write(object, instance, values),
        result => result,
    }
}

fn write(object: &mut dyn Object, instance: u16, values: Values) -> Result<(), Error> {
    if values.is_empty() {
        return Ok(());
    }
    object.write(instance, values, &mut Request::new(BOOTSTRAP_SERVER, None))
}
