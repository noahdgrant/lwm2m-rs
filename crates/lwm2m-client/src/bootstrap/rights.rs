//! What becomes of the rights when a server loses its account in a bootstrap.
//!
//! This is the one place that says so, and each function here says which of these rules it does.
//!
//! # What the text demands
//!
//! LwM2M Transport 1.1, section 5.2.5 (and 1.0.2, section E.1.3) is about a Delete: "when the Delete
//! operation is sent via the Bootstrap Interface, the Client MUST execute the following procedure".
//! Here S is a server whose account that Delete takes away. Whether a server can access an instance
//! is as Core 1.1, section 8.2.1 has it: by its own rights, and without any it can do all as the
//! owner, and as another what the default says. A server whose own rights are none cannot access it.
//!
//! - **T1.** "The Server Object Instance, which the deleted Security Object referred to, MUST be
//!   deleted." The session does that.
//! - **T2.** An instance "that can be accessed only by" S, "i.e., the LwM2M Server is Access Control
//!   Owner and the LwM2M Server can access the Object Instance only": it "and the corresponding
//!   Access Control Object Instance MUST be deleted".
//! - **T3.** An instance that "can be accessed by multiple LwM2M Servers including" S: "The ACL
//!   Resource Instance for the LwM2M Server [...] MUST be deleted."
//! - **T4.** The same, and S is the owner: "the Access Control Owner MUST be changed to another LwM2M
//!   Server", the one with "highest sum of each number assigned to an access right (Write: 1, Delete:
//!   1)", and one of them if several have the same.
//!
//! So an instance that S cannot access is not in the text, and all about it stays: what was refused to
//! S stays refused when its account is written again. With T3 a server can get more than it had, when
//! the default gives more than its own rights did.
//!
//! # How we read it
//!
//! - **R1.** Each right that is not none counts as access, also that of a server without an account,
//!   and the default, which is for any server.
//! - **R2.** T3 also goes for an instance that only S can access and does not own. Its rights are of no
//!   use to anybody else.
//! - **R3.** Rights to create are about an object and not about an instance of it. T3 goes for them,
//!   as a server without an account is to create nothing. T2 does not: they stay, owned by nobody
//!   (65535), as Core 1.1, section 8.2.1 has the owner of these.
//! - **R4.** T4 when no other server with an account can access it: then nobody owns it. The new owner
//!   gets the rights it had as its own, or it would have all by being the owner.
//! - **R5.** The Device object (3) stays, as no Delete affects it (Core 1.1, section 6.1.7.6), and so
//!   does an instance of an object that the bootstrap server itself cannot delete. The rights go.
//!
//! # What we do not do
//!
//! - **N1.** T2 has an instance of the objects 0, 1, 2 and 21 deleted too, and we keep it: only its
//!   rights go. **This breaks the MUST.** Such an instance is the account of another server, or its
//!   keys, or the rights to something else. With it that server would lose the device because a third
//!   one is deleted. The bootstrap server can delete each of them by itself.
//!
//! # Where two sentences contradict each other
//!
//! A bootstrap server that writes something for a server and then deletes the account that the server
//! had wants it for the account that it writes next. Core 1.1, section 6.1.7.5 has what it writes
//! written, and T2 to T4 would take it away at once.
//!
//! - **W1.** So what it has written in this bootstrap stays: the rights (resource 2), the owner
//!   (resource 3), each by itself, and the instance of another object. What it has not written goes,
//!   also an owner that T4 has put in the place of one that it wrote.
//! - **W2.** When the owner stays by that, so do its own rights, as without them it would have all.
//! - **W3.** That is not so for an account that it has itself written in this bootstrap, and then
//!   deleted. What it wrote was for that one, so T2 to T4 go for all of it.
//!
//! # Where the text is silent
//!
//! - **S1.** A server is replaced, or its account becomes another one, without a Delete. At the end of
//!   the bootstrap the rights of each server go that had an account before it and has none then, so
//!   that no later server with this ID gets them. That is also so for what stayed by W1. Each instance
//!   that only it could access is deleted, but only if a server can have made it: its object can have
//!   several and is configurable, and the bootstrap server has not written it.
//! - **S2.** No rights at all means that each server may do everything. So the last may only go where a
//!   sentence has them go: by T2, or because the bootstrap server deleted them (Core 1.1, section
//!   6.1.7.6), or because their owner deleted what they are about (Core 1.1, section 8.1.2.2). When
//!   they would go by S1, or the bootstrap server wrote some that then went by T2, or was refused some,
//!   the Bootstrap-Finish gets 4.06. The same goes for rights that a server has got in the place of
//!   those, about something else.
//! - **S3.** Servers go on during a bootstrap, and the device has none of its changes yet. All that the
//!   bootstrap server asks is done in its order, and a Delete at once, also what goes by T2. **Nothing
//!   that is deleted comes back**, whatever a server makes of it before the end. T3 and T4 change rights
//!   that stay. So that they do not undo what a server changes in these, they are done anew at
//!   each request of the bootstrap server, one Delete after another, to all rights that the device has
//!   by then and that the bootstrap server has not written. When only S has access by then, T2 goes for
//!   them, but not for an instance that the bootstrap server has written.
//!
//! With [`Config::keep_rights`](super::Config) there is only S1 and S2, and the last rights only go
//! when the bootstrap server deletes the whole object.

use alloc::{
    collections::{BTreeMap, BTreeSet},
    vec::Vec,
};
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

/// The resources of the Access Control object that W1 is about.
const RIGHTS: u16 = 2;
const OWNER: u16 = 3;

/// What there was of an instance in the changes, by object and instance.
type Before = (u16, u16, Option<Change>);

/// A Bootstrap-Delete that has taken accounts away.
#[derive(Clone, Debug, PartialEq)]
struct Step {
    /// The servers that have none any more, and whether the bootstrap server had itself written the
    /// account (W3).
    gone: BTreeMap<u16, bool>,
    /// Those that have one after it.
    accounts: Vec<u16>,
}

/// An instance that rights are about, by object and instance.
type Target = (u16, u16);

/// What a bootstrap has done to the rights, by ID.
#[derive(Clone, Debug, Default, PartialEq)]
pub(super) struct Record {
    /// What the bootstrap server has written of those that are in the changes, by resource (W1).
    written: BTreeMap<u16, BTreeSet<u16>>,
    /// What those of the device were about that it has deleted by themselves.
    deleted: BTreeMap<u16, Option<Target>>,
    /// The same of those that it has not written, and that T2 to T4 have changed or deleted.
    taken: BTreeMap<u16, Target>,
    steps: Vec<Step>,
}

impl Record {
    /// The bootstrap server writes this resource of an instance, or all with `None`.
    pub fn write(&mut self, id: u16, resource: Option<u16>) {
        self.deleted.remove(&id);
        self.taken.remove(&id);
        let written = self.written.entry(id).or_default();
        match resource {
            Some(resource) => drop(written.insert(resource)),
            None => written.extend([RIGHTS, OWNER]),
        }
    }

    /// The bootstrap server deletes an instance.
    pub fn delete(&mut self, id: u16, objects: &mut dyn Objects) {
        self.written.remove(&id);
        self.taken.remove(&id);
        self.deleted.insert(id, target_now(id, objects));
    }

    /// Whether a sentence has these rights go, which the device has now (S2).
    pub fn may_go(&self, id: u16, objects: &mut dyn Objects) -> bool {
        let now = target_now(id, objects);
        let deleted = self.deleted.get(&id).copied().flatten();
        now.is_some() && (now == deleted || now.as_ref() == self.taken.get(&id))
    }
}

/// What an instance is about without the changes.
fn target_now(id: u16, objects: &mut dyn Objects) -> Option<Target> {
    let changes = &Changes::default();
    entry(id, &mut View { objects, changes }).map(|entry| (entry.object, entry.instance))
}

/// Whether the rights are in our own Access Control object, and it is configurable. That of an
/// application has its own way.
fn are_ours(objects: &mut dyn Objects) -> bool {
    find(objects, ACCESS_CONTROL)
        .is_some_and(|object| object.definition().configurable && object.access_control().is_some())
}

/// The servers with an account before a Bootstrap-Delete, and whether the bootstrap server has itself
/// written it (W3).
pub(super) fn accounts_before(changes: &Changes, objects: &mut dyn Objects) -> BTreeMap<u16, bool> {
    let at_first = accounts(&Changes::default(), objects);
    let mut there = BTreeMap::new();
    for (instance, id) in instances(changes, objects) {
        let is_new = matches!(changes.get(SECURITY, instance), Some(Change::Replace(_)));
        *there.entry(id).or_default() |= is_new || !at_first.contains(&id);
    }
    there
}

/// Does T2 to T4 after a Bootstrap-Delete, for those of these servers that have no account any more.
pub(super) fn unbootstrap(
    mut gone: BTreeMap<u16, bool>,
    only_configurable: bool,
    changes: &mut Changes,
    objects: &mut dyn Objects,
) {
    if !are_ours(objects) {
        return;
    }
    let accounts = accounts(changes, objects);
    gone.retain(|server, _| !accounts.contains(server));
    if gone.is_empty() {
        return;
    }
    let step = Step { gone, accounts };
    let ids = View { objects, changes }.instances(ACCESS_CONTROL);
    for (target, is_new) in make(&step, &ids, changes, objects) {
        // W1, W3
        if is_new || !is_written(changes, target) {
            delete_lost(target, only_configurable, changes, objects);
        }
    }
    changes.rights.steps.push(step);
}

/// Does S3: does T2 to T4 of each Delete until now anew, to the rights that the device has by now.
pub(super) fn catch_up(only_configurable: bool, changes: &mut Changes, objects: &mut dyn Objects) {
    if changes.rights.steps.is_empty() {
        return;
    }
    for (id, target) in changes.rights.taken.clone() {
        let is_deleted = changes.get(ACCESS_CONTROL, id) == Some(&Change::Delete);
        // Others that have got the ID since were never deleted.
        let is_same = target_now(id, objects).is_none_or(|now| now == target);
        if !(is_deleted && is_same) {
            changes.rights.taken.remove(&id);
            changes.restore(ACCESS_CONTROL, id, None);
        }
    }
    let mut ids = View { objects, changes }.instances(ACCESS_CONTROL);
    ids.retain(|id| !changes.rights.written.contains_key(id));
    for step in changes.rights.steps.clone() {
        for (target, _) in make(&step, &ids, changes, objects) {
            if !is_written(changes, target) {
                delete_lost(target, only_configurable, changes, objects);
            }
        }
    }
}

/// Changes these rights as [`becomes`] says. Returns what those that go are about, and whether the
/// bootstrap server had itself written the account of its owner.
fn make(
    step: &Step,
    ids: &[u16],
    changes: &mut Changes,
    objects: &mut dyn Objects,
) -> Vec<(Target, bool)> {
    let mut lost = Vec::new();
    for id in ids.iter().copied() {
        // What cannot be one is refused in the end.
        let Some(entry) = entry(id, &mut View { objects, changes }) else {
            continue;
        };
        let written = changes.rights.written.get(&id);
        let new = becomes(&entry, written, step);
        if new.as_ref() == Some(&entry) {
            continue;
        }
        let target = (entry.object, entry.instance);
        if changes.get(ACCESS_CONTROL, id).is_none() {
            changes.rights.taken.insert(id, target);
        }
        if let Some(new) = new {
            if new.owner != entry.owner
                && let Some(written) = changes.rights.written.get_mut(&id)
            {
                written.remove(&OWNER); // W1
            }
            changes.replace(ACCESS_CONTROL, id, new.values());
            continue;
        }
        let there = View { objects, changes }.was_there(ACCESS_CONTROL, id);
        changes.delete(ACCESS_CONTROL, id, there);
        if changes.rights.written.contains_key(&id) {
            changes.rights.delete(id, objects);
            changes.set_opens(Some(false)); // S2
        }
        lost.push((target, step.gone[&entry.owner]));
    }
    lost
}

/// Deletes an instance whose rights have gone by T2, unless there are others to it.
fn delete_lost(
    target: Target,
    only_configurable: bool,
    changes: &mut Changes,
    objects: &mut dyn Objects,
) {
    if !is_about(target, changes, objects) {
        delete(target, only_configurable, changes, objects);
    }
}

/// What T2 to T4 make of these rights, of which the bootstrap server has `written` some resources.
/// `None` when they go, and what they are about with them.
fn becomes(
    entry: &AccessControlInstance,
    written: Option<&BTreeSet<u16>>,
    Step { gone, accounts }: &Step,
) -> Option<AccessControlInstance> {
    let is_kept = |resource, server| {
        let is_new = gone[&server];
        !is_new && written.is_some_and(|written| written.contains(&resource)) // W1, W3
    };
    let can_access = |server: &u16| entry.rights_of(*server) != AccessRights::NONE;
    let had_access: Vec<u16> = gone.keys().copied().filter(can_access).collect();
    let owner = entry.owner;
    let was_owner = had_access.contains(&owner);
    let stays_owner = was_owner && is_kept(OWNER, owner);

    let mut new = entry.clone();
    for server in had_access {
        // W1, W2
        if !is_kept(RIGHTS, server) && !(stays_owner && server == owner) {
            new.rights.remove(&server); // T3
        }
    }
    if was_owner && !stays_owner {
        let is_shared = (new.rights.values()).any(|rights| *rights != AccessRights::NONE);
        let is_written = written.is_some_and(|written| !written.is_empty()) && !gone[&owner]; // W1, W3
        let is_to_create = entry.instance == dispatch::RESERVED_ID; // R3
        if !is_shared && !is_written && !is_to_create {
            return None; // T2
        }
        pass_on(&mut new, accounts); // T4
    }
    Some(new)
}

/// Does S1 at the end of a session. S2 is for [`Changes::check`].
///
/// `before` gets what has to be restored for the session to go on.
pub(super) fn clean_up(changes: &mut Changes, objects: &mut dyn Objects, before: &mut Vec<Before>) {
    if !are_ours(objects) {
        return;
    }
    if changes.opens() == Some(true) {
        // Also those that servers have made since: with one left, the others had no rights.
        let ids = find(objects, ACCESS_CONTROL).map(|object| object.instances());
        for id in ids.unwrap_or_default() {
            let held = changes.get(ACCESS_CONTROL, id).cloned();
            before.push((ACCESS_CONTROL, id, held));
            changes.delete(ACCESS_CONTROL, id, true);
        }
        return;
    }
    let mut gone = accounts(&Changes::default(), objects);
    let accounts = accounts(changes, objects);
    gone.retain(|server| !accounts.contains(server));
    if gone.is_empty() {
        return;
    }
    let mut lost = Vec::new();
    for id in (View { objects, changes }).instances(ACCESS_CONTROL) {
        let mut view = View { objects, changes };
        // What cannot be one is refused in the end.
        let Some(mut entry) = entry(id, &mut view) else {
            continue;
        };
        let there = view.was_there(ACCESS_CONTROL, id);
        let was = entry.clone();
        entry.rights.retain(|server, _| !gone.contains(server));
        let is_owner = gone.contains(&entry.owner);
        if entry == was && !is_owner {
            continue;
        }
        let held = changes.get(ACCESS_CONTROL, id).cloned();
        before.push((ACCESS_CONTROL, id, held));
        let is_idle = (entry.rights.values()).all(|rights| *rights == AccessRights::NONE);
        if is_idle && (is_owner || entry.owner == dispatch::RESERVED_ID) {
            if is_owner {
                lost.push((entry.object, entry.instance));
            }
            changes.delete(ACCESS_CONTROL, id, there);
            changes.set_opens(Some(false)); // S2
            continue;
        }
        if is_owner {
            pass_on(&mut entry, &accounts);
        }
        changes.replace(ACCESS_CONTROL, id, entry.values());
    }
    for target in lost {
        let multiple = (View { objects, changes }).definition(target.0, |it| it.multiple);
        if multiple == Some(true)
            && !is_written(changes, target)
            && !is_about(target, changes, objects)
        {
            // Whatever the bootstrap server may delete, it has not deleted this.
            let only_configurable = true;
            before.extend(delete(target, only_configurable, changes, objects));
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
fn accounts(changes: &Changes, objects: &mut dyn Objects) -> Vec<u16> {
    let instances = instances(changes, objects).into_iter();
    instances.map(|(_, server)| server).collect()
}

/// The instances of the Security object that are about a server, with its Short Server ID.
fn instances(changes: &Changes, objects: &mut dyn Objects) -> Vec<(u16, u16)> {
    let mut view = View { objects, changes };
    let mut instances = view.instances(SECURITY);
    instances.retain(|instance| !view.is_bootstrap(*instance));
    let ids = instances.into_iter();
    ids.filter_map(|instance| Some((instance, view.short_server_id(SECURITY, instance)?)))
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

/// Changes the owner, who has no account any more (T4 and R4), to one of these servers.
fn pass_on(entry: &mut AccessControlInstance, accounts: &[u16]) {
    // Nobody manages who may create, and the default does not count there. As a right of its own it
    // would.
    let heir = match entry.instance {
        dispatch::RESERVED_ID => None,
        _ => heir(entry, accounts),
    };
    entry.owner = heir.unwrap_or(dispatch::RESERVED_ID);
    if let Some(heir) = heir {
        let rights = own_or_default(entry, heir);
        entry.rights.insert(heir, rights);
    }
}

fn own_or_default(entry: &AccessControlInstance, server: u16) -> AccessRights {
    let rights = entry.rights.get(&server).or_else(|| entry.rights.get(&0));
    rights.copied().unwrap_or_default()
}

/// Who is to own it next, of the servers that have an account and any right: the one that may both
/// write and delete before one that may do either. Of those that are the same, the lowest.
fn heir(entry: &AccessControlInstance, accounts: &[u16]) -> Option<u16> {
    let may = |server, right| u8::from(own_or_default(entry, server).contains(right));
    let servers = accounts.iter().copied();
    servers
        .filter(|server| own_or_default(entry, *server) != AccessRights::NONE)
        .max_by_key(|server| {
            let sum = may(*server, AccessRights::WRITE) + may(*server, AccessRights::DELETE);
            (sum, Reverse(*server))
        })
}

/// Whether there are still rights to this instance.
fn is_about(target: Target, changes: &Changes, objects: &mut dyn Objects) -> bool {
    let mut view = View { objects, changes };
    let mut ids = view.instances(ACCESS_CONTROL).into_iter();
    ids.any(|id| entry(id, &mut view).is_some_and(|entry| (entry.object, entry.instance) == target))
}

fn is_written(changes: &Changes, (object, instance): Target) -> bool {
    matches!(
        changes.get(object, instance),
        Some(Change::Replace(_) | Change::Update(_))
    )
}

/// Deletes an instance as a Bootstrap-Delete does, but for what stays by R5 and N1. Returns what there was
/// of it in the changes if it was there.
fn delete(
    (object, instance): Target,
    only_configurable: bool,
    changes: &mut Changes,
    objects: &mut dyn Objects,
) -> Option<Before> {
    let mut view = View { objects, changes };
    if matches!(object, SECURITY | SERVER | ACCESS_CONTROL | DEVICE | OSCORE)
        || !view.is_open_to_bootstrap(object, only_configurable)
        || !view.instances(object).contains(&instance)
    {
        return None;
    }
    let there = view.was_there(object, instance);
    let held = changes.get(object, instance).cloned();
    changes.delete(object, instance, there);
    Some((object, instance, held))
}
