use alloc::vec::Vec;
use core::cmp::Reverse;

use super::{
    Change, Changes,
    view::{ACCESS_CONTROL, OSCORE, SECURITY, SERVER, View, find},
};
use crate::{
    dispatch::{self, DEVICE},
    object::{Objects, Values},
    objects::{AccessControlInstance, AccessRights},
};

/// What there was of an instance in the changes, by object and instance.
type Before = (u16, u16, Option<Change>);

/// When what a server leaves behind is taken away.
#[derive(Clone, Copy, PartialEq)]
enum When {
    /// At the Bootstrap-Delete of its account, as the specification has it.
    Deleted,
    /// At the end of the session.
    Finished,
}

/// Whether the rights are in our own Access Control object, and it is configurable. That of an
/// application has its own way.
fn are_ours(objects: &mut dyn Objects) -> bool {
    find(objects, ACCESS_CONTROL)
        .is_some_and(|object| object.definition().configurable && object.access_control().is_some())
}

/// Takes away the rights of the servers that have an account now, and none after these changes, and
/// what nobody else can get to, at the end of a session.
///
/// What the bootstrap server said about an instance counts in whichever order it did: one that it
/// wrote stays, and one that other rights are about. So does the instance of an object that can have
/// no other, as that is the device's own, such as Firmware Update. Without rights to it no server gets
/// to it. Nothing may be left of the rights after this: no sentence of the specification asks for it,
/// so [`Changes::check`] refuses that then.
///
/// `before` gets what has to be restored for the session to go on.
pub(super) fn clean_up(
    only_configurable: bool,
    changes: &mut Changes,
    objects: &mut dyn Objects,
    before: &mut Vec<Before>,
) {
    if !are_ours(objects) {
        return;
    }
    if changes.opens() == Some(true) {
        // Also those that servers have made since: with one left, the others had no rights.
        let ids = find(objects, ACCESS_CONTROL).map(|object| object.instances());
        for id in ids.unwrap_or_default() {
            changes.delete(ACCESS_CONTROL, id, true);
        }
        return;
    }
    let gone = accounts(&Changes::default(), objects);
    take_from(
        gone,
        When::Finished,
        only_configurable,
        changes,
        objects,
        before,
    );
}

/// Takes away the rights of these servers, whose accounts the bootstrap server has just deleted, and
/// what only they could get to (LwM2M Transport 1.1, section 5.2.5, points 2 and 3). What it has
/// written in this session stays, and [`clean_up`] looks at that.
pub(super) fn unbootstrap(
    gone: Vec<u16>,
    only_configurable: bool,
    changes: &mut Changes,
    objects: &mut dyn Objects,
) {
    if are_ours(objects) {
        let mut before = Vec::new();
        take_from(
            gone,
            When::Deleted,
            only_configurable,
            changes,
            objects,
            &mut before,
        );
    }
}

fn take_from(
    mut gone: Vec<u16>,
    when: When,
    only_configurable: bool,
    changes: &mut Changes,
    objects: &mut dyn Objects,
    before: &mut Vec<Before>,
) {
    let accounts = accounts(changes, objects);
    gone.retain(|server| !accounts.contains(server));
    if gone.is_empty() {
        return;
    }

    let mut lost = Vec::new();
    let mut view = View { objects, changes };
    for id in view.instances(ACCESS_CONTROL) {
        if when == When::Deleted && is_written(changes, (ACCESS_CONTROL, id)) {
            continue;
        }
        let mut view = View { objects, changes };
        // What cannot be one is refused in the end.
        let Some(mut entry) = entry(id, &mut view) else {
            continue;
        };
        let there = view.was_there(ACCESS_CONTROL, id);
        let rights = entry.rights.len();
        entry.rights.retain(|server, _| !gone.contains(server));
        let is_owner = gone.contains(&entry.owner);
        if entry.rights.len() == rights && !is_owner {
            continue;
        }
        let held = changes.get(ACCESS_CONTROL, id).cloned();
        before.push((ACCESS_CONTROL, id, held));
        let is_idle = (entry.rights.values()).all(|rights| *rights == AccessRights::NONE);
        // At a Bootstrap-Delete only what the server owns goes.
        let is_unmanaged = when == When::Finished && entry.owner == dispatch::RESERVED_ID;
        if is_idle && (is_owner || is_unmanaged) {
            if is_owner {
                lost.push((entry.object, entry.instance));
            }
            changes.delete(ACCESS_CONTROL, id, there);
            if when == When::Finished {
                // Also when there were none before: that the bootstrap server wrote these and no
                // others does not ask for a device that is open.
                changes.set_opens(Some(false));
            }
            continue;
        }
        if is_owner {
            // Nobody manages who may create, and the default does not count there. As a right of
            // its own it would.
            let heir = match entry.instance {
                dispatch::RESERVED_ID => None,
                _ => heir(&entry, &accounts),
            };
            entry.owner = heir.unwrap_or(dispatch::RESERVED_ID);
            if let Some(heir) = heir {
                // As the owner it would have all rights without its own.
                let rights = rights_of(&entry, heir);
                entry.rights.insert(heir, rights);
            }
        }
        changes.replace(ACCESS_CONTROL, id, entry.values());
    }
    if lost.is_empty() {
        return;
    }
    let mut view = View { objects, changes };
    let ids = view.instances(ACCESS_CONTROL).into_iter();
    let others: Vec<_> = ids.filter_map(|id| entry(id, &mut view)).collect();
    for target in lost {
        if !(others.iter()).any(|other| (other.object, other.instance) == target) {
            delete(target, when, only_configurable, changes, objects, before);
        }
    }
}

/// What a bootstrap server writes to a part of the rights, with what these are about. Meanwhile a
/// server can delete that, and create something else whose rights get this ID.
pub(super) fn with_target(id: u16, mut values: Values, view: &mut View<'_>) -> Values {
    let resources = view.definition(ACCESS_CONTROL, |definition| definition.resources.to_vec());
    for resource in resources
        .iter()
        .flatten()
        .filter(|resource| resource.id <= 1)
    {
        if !values.contains_key(&resource.id)
            && let Some(contents) = view.contents(ACCESS_CONTROL, id, resource)
        {
            values.insert(resource.id, contents);
        }
    }
    values
}

/// The Short Server IDs that there are accounts of after these changes.
pub(super) fn accounts(changes: &Changes, objects: &mut dyn Objects) -> Vec<u16> {
    let mut view = View { objects, changes };
    let mut instances = view.instances(SECURITY);
    instances.retain(|instance| !view.is_bootstrap(*instance));
    let ids = instances.into_iter();
    ids.filter_map(|instance| view.short_server_id(SECURITY, instance))
        .collect()
}

fn entry(id: u16, view: &mut View<'_>) -> Option<AccessControlInstance> {
    let resources = view.definition(ACCESS_CONTROL, |definition| definition.resources.to_vec())?;
    let values = resources.iter().filter_map(|resource| {
        let contents = view.contents(ACCESS_CONTROL, id, resource)?;
        Some((resource.id, contents))
    });
    AccessControlInstance::read(values.collect::<Values>())
}

/// Its own rights, or the default.
fn rights_of(entry: &AccessControlInstance, server: u16) -> AccessRights {
    let rights = entry.rights.get(&server).or_else(|| entry.rights.get(&0));
    rights.copied().unwrap_or_default()
}

/// Who is to own it next, of the servers that have an account and any right: the one that may both
/// write and delete before one that may do either. Of those that are the same, the lowest.
fn heir(entry: &AccessControlInstance, accounts: &[u16]) -> Option<u16> {
    let may = |server, right| u8::from(rights_of(entry, server).contains(right));
    let servers = accounts.iter().copied();
    servers
        .filter(|server| rights_of(entry, *server) != AccessRights::NONE)
        .max_by_key(|server| {
            let sum = may(*server, AccessRights::WRITE) + may(*server, AccessRights::DELETE);
            (sum, Reverse(*server))
        })
}

fn is_written(changes: &Changes, (object, instance): (u16, u16)) -> bool {
    matches!(
        changes.get(object, instance),
        Some(Change::Replace(_) | Change::Update(_))
    )
}

/// Deletes an instance as a Bootstrap-Delete does. An account stays, and so do the Device object and
/// what the bootstrap server wrote. At the end of a session so does each other that can only have one
/// instance.
fn delete(
    target @ (object, instance): (u16, u16),
    when: When,
    only_configurable: bool,
    changes: &mut Changes,
    objects: &mut dyn Objects,
    before: &mut Vec<Before>,
) {
    if is_written(changes, target) {
        return;
    }
    let mut view = View { objects, changes };
    let multiple = view.definition(object, |definition| definition.multiple);
    if (when == When::Deleted || multiple == Some(true))
        && view.is_open_to_bootstrap(object, only_configurable)
        && !matches!(object, SECURITY | SERVER | ACCESS_CONTROL | DEVICE | OSCORE)
        && view.instances(object).contains(&instance)
    {
        let there = view.was_there(object, instance);
        before.push((object, instance, changes.get(object, instance).cloned()));
        changes.delete(object, instance, there);
    }
}
