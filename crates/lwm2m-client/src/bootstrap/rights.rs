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
//!   gets the rights it has without that as its own, or it would have all by being the owner.
//! - **R5.** The Device object (3) stays, as no Delete affects it (Core 1.1, section 6.1.7.6), and so
//!   does an instance of an object that the bootstrap server itself cannot delete. The rights go.
//! - **R6.** T2 to T4 are not for the objects 0 and 21: they "MUST NOT be accessible by any other
//!   LwM2M Server" (Core 1.1, sections E.1 and E.9), so S cannot access an instance of them, whatever
//!   the rights to it say. Those stay until S1.
//!
//! # What we do not do
//!
//! - **N1.** An instance of the Access Control object (2) stays, and only the rights to it go. T2 has it
//!   go too when only S has rights to it and no other server owns it. But it holds the rights of other
//!   servers to something else. They would lose these, and the Bootstrap-Finish would be accepted all
//!   the same, so nobody would hear of it. When S owns it, T4 has it changed and not deleted.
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
//! - **S3.** Servers go on during a bootstrap, and the device has none of its changes yet. The text says
//!   what to do "when the Delete operation is sent". So what goes and what changes is settled then, once,
//!   by what the device has then. **What is deleted does not come back**, whatever a server makes of it
//!   before the end, and what a server makes or takes away after the Delete stays as it leaves it. A
//!   right that T3 takes away is the one that S had then. If S has another at the end, that is new. T4
//!   does not change an owner that a server has changed since.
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

/// An instance that rights are about, by object and instance.
type Target = (u16, u16);

/// What T2 to T4 have settled about rights that the device has. The device keeps them until the end, and
/// servers can change them (S3).
#[derive(Clone, Debug, Default, PartialEq)]
struct Settled {
    /// What they are about. Others can get the ID.
    about: Target,
    goes: bool,
    /// The rights that servers without an account had.
    lost: BTreeMap<u16, AccessRights>,
    owner: Option<NewOwner>,
}

#[derive(Clone, Debug, PartialEq)]
struct NewOwner {
    before: u16,
    now: u16,
    /// Whether it gets the rights that it has as its own (R4).
    gets_own: bool,
}

impl Settled {
    /// What there is to be of these rights, which the device has now.
    fn of(&self, mut entry: AccessControlInstance) -> Option<AccessControlInstance> {
        if target(&entry) != self.about {
            return Some(entry);
        }
        if self.goes {
            return None;
        }
        (entry.rights).retain(|server, rights| self.lost.get(server) != Some(rights));
        if let Some(owner) = &self.owner
            && owner.before == entry.owner
        {
            entry.owner = owner.now;
            if owner.gets_own {
                let rights = own_or_default(&entry, owner.now);
                entry.rights.insert(owner.now, rights);
            }
        }
        Some(entry)
    }
}

/// What a bootstrap has done to the rights, by ID.
#[derive(Clone, Debug, Default, PartialEq)]
pub(super) struct Record {
    /// What the bootstrap server has written of those that are in the changes, by resource (W1).
    written: BTreeMap<u16, BTreeSet<u16>>,
    /// What those of the device were about that it has deleted by themselves.
    deleted: BTreeMap<u16, Option<Target>>,
    settled: BTreeMap<u16, Settled>,
}

impl Record {
    pub fn has_settled(&self, id: u16) -> bool {
        self.settled.contains_key(&id)
    }

    /// The bootstrap server deletes an instance.
    pub fn delete(&mut self, id: u16, objects: &mut dyn Objects) {
        self.written.remove(&id);
        self.settled.remove(&id);
        self.deleted.insert(id, target_now(id, objects));
    }

    /// Whether a sentence has these rights go, which the device has now (S2).
    pub fn may_go(&self, id: u16, objects: &mut dyn Objects) -> bool {
        let now = target_now(id, objects);
        let settled = self.settled.get(&id).filter(|settled| settled.goes);
        let deleted = self.deleted.get(&id).copied().flatten();
        now.is_some() && (now == deleted || now == settled.map(|settled| settled.about))
    }
}

fn target(entry: &AccessControlInstance) -> Target {
    (entry.object, entry.instance)
}

/// What an instance is about without the changes.
fn target_now(id: u16, objects: &mut dyn Objects) -> Option<Target> {
    let changes = &Changes::default();
    held(id, &mut View { objects, changes }).map(|entry| target(&entry))
}

/// The bootstrap server writes this resource of an instance, or all with `None`. What it writes is not
/// settled any more.
pub(super) fn write(
    id: u16,
    resource: Option<u16>,
    changes: &mut Changes,
    objects: &mut dyn Objects,
) {
    let was_there = target_now(id, objects).is_some();
    let is_there = (View { objects, changes }).instances(ACCESS_CONTROL);
    if was_there && !is_there.contains(&id) {
        changes.delete(ACCESS_CONTROL, id, true);
        changes.rights.settled.remove(&id);
    }
    let record = &mut changes.rights;
    record.deleted.remove(&id);
    let written = record.written.entry(id).or_default();
    match resource {
        Some(resource) => drop(written.insert(resource)),
        None => written.extend([RIGHTS, OWNER]),
    }
    if let Some(settled) = record.settled.get_mut(&id) {
        match resource {
            Some(RIGHTS) => {
                settled.lost.clear();
                if let Some(owner) = &mut settled.owner {
                    owner.gets_own = false;
                }
            }
            Some(OWNER) => settled.owner = None,
            Some(_) => {}
            None => drop(record.settled.remove(&id)),
        }
    }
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
    let mut lost = Vec::new();
    for id in (View { objects, changes }).instances(ACCESS_CONTROL) {
        let mut view = View { objects, changes };
        // What cannot be one is refused in the end.
        let (Some(entry), Some(held)) = (entry(id, &mut view), held(id, &mut view)) else {
            continue;
        };
        if matches!(entry.object, SECURITY | OSCORE) {
            continue; // R6
        }
        let about = target(&entry);
        let there = view.was_there(ACCESS_CONTROL, id);
        let record = &mut changes.rights;
        let new = becomes(&entry, record.written.get(&id), &gone, &accounts);
        if new.is_none() {
            lost.push((about, gone[&entry.owner]));
            if record.written.contains_key(&id) {
                record.delete(id, objects);
                changes.delete(ACCESS_CONTROL, id, there);
                changes.set_opens(Some(false)); // S2
                continue;
            }
        }
        if new.as_ref() == Some(&entry) {
            continue;
        }
        let settled = record.settled.entry(id).or_default();
        if settled.about != about {
            *settled = Settled::default();
            settled.about = about;
        }
        let Some(new) = new else {
            settled.goes = true;
            continue;
        };
        let rights = entry.rights.into_iter();
        (settled.lost).extend(rights.filter(|(server, _)| !new.rights.contains_key(server)));
        if new.owner != entry.owner {
            settled.owner = Some(NewOwner {
                before: held.owner,
                now: new.owner,
                gets_own: new.owner != dispatch::RESERVED_ID,
            });
            if let Some(written) = record.written.get_mut(&id) {
                written.remove(&OWNER); // W1
            }
        }
    }
    for (target, is_new) in lost {
        let is_kept = is_written(changes, target) && !is_new; // W1, W3
        if !is_kept && !is_about(target, changes, objects) {
            delete(target, only_configurable, changes, objects);
        }
    }
}

/// What T2 to T4 make of these rights, of which the bootstrap server has `written` some resources.
/// `None` when they go, and what they are about with them.
fn becomes(
    entry: &AccessControlInstance,
    written: Option<&BTreeSet<u16>>,
    gone: &BTreeMap<u16, bool>,
    accounts: &[u16],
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

/// Has the changes say what is settled, and does S1, at the end of a session. S2 is for [`Changes::check`].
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
    for (id, settled) in changes.rights.settled.clone() {
        let mut view = View { objects, changes };
        let Some(held) = held(id, &mut view).filter(|held| target(held) == settled.about) else {
            continue;
        };
        before.push((ACCESS_CONTROL, id, changes.get(ACCESS_CONTROL, id).cloned()));
        match settled.of(held) {
            Some(new) => changes.replace(ACCESS_CONTROL, id, new.values()),
            None => changes.delete(ACCESS_CONTROL, id, true),
        }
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
                lost.push(target(&entry));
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
            && target.0 != SERVER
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

/// The rights with an ID after the changes, and after what is settled.
pub(super) fn entry(id: u16, view: &mut View<'_>) -> Option<AccessControlInstance> {
    let held = held(id, view)?;
    match view.changes.rights.settled.get(&id) {
        Some(settled) => settled.of(held),
        None => Some(held),
    }
}

/// The same, before what is settled.
fn held(id: u16, view: &mut View<'_>) -> Option<AccessControlInstance> {
    let resources = view.definition(ACCESS_CONTROL, |definition| definition.resources.to_vec())?;
    let values = resources.iter().filter_map(|resource| {
        let contents = view.held(ACCESS_CONTROL, id, resource)?;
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
    ids.any(|id| entry(id, &mut view).is_some_and(|entry| self::target(&entry) == target))
}

fn is_written(changes: &Changes, (object, instance): Target) -> bool {
    matches!(
        changes.get(object, instance),
        Some(Change::Replace(_) | Change::Update(_))
    )
}

/// Deletes an instance as a Bootstrap-Delete does, but for what stays by R5. Returns what there was of it in
/// the changes if it was there.
fn delete(
    (object, instance): Target,
    only_configurable: bool,
    changes: &mut Changes,
    objects: &mut dyn Objects,
) -> Option<Before> {
    let mut view = View { objects, changes };
    if matches!(object, SECURITY | ACCESS_CONTROL | DEVICE | OSCORE)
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
