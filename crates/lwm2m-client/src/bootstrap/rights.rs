//! What becomes of the rights when a server loses its account in a bootstrap.
//!
//! This is the one place that says so, and each function here says which of these rules it does.
//!
//! What the bootstrap server does is in the changes, and the device has it at the end. From when it asks
//! for the first one until then no other server begins to make or delete anything, or to write rights:
//! see [`Client::hold_rights`](crate::Client::hold_rights). What an object has begun for one before that
//! is answered or given up before the first change is done: see
//! [`Bootstrap::wait_for_rights`](super::Bootstrap::wait_for_rights). So no other server changes what
//! the changes go by, and they alone say what the rights are to be. Only the application can still
//! change something.
//!
//! # What the text demands
//!
//! LwM2M Transport 1.1, section 5.2.5 (and 1.0.2, section E.1.3), "when the Delete operation is sent
//! via the Bootstrap Interface". S is a server whose account that takes away. Whether it can access an
//! instance is as Core 1.1, section 8.2.1 has it: by its own rights, and without any it can do all as
//! the owner, and as another what the default says.
//!
//! - **T1.** "The Server Object Instance, which the deleted Security Object referred to, MUST be
//!   deleted." The session does that.
//! - **T2.** An instance that only S can access, and that S owns: it "and the corresponding Access
//!   Control Object Instance MUST be deleted".
//! - **T3.** An instance that S and others can access: "The ACL Resource Instance for the LwM2M Server
//!   [...] MUST be deleted."
//! - **T4.** The same, and S owns it: "the Access Control Owner MUST be changed to another LwM2M
//!   Server", the one with "highest sum of each number assigned to an access right (Write: 1, Delete:
//!   1)".
//!
//! What S cannot access is not in the text, and all about it stays.
//!
//! # How we read it
//!
//! - **R1.** Each right that is not none counts as access, also that of a server without an account,
//!   and the default.
//! - **R2.** T3 also goes for an instance that only S can access and does not own.
//! - **R3.** Rights to create are about no instance. T3 goes for them, and T2 does not: they stay, owned
//!   by nobody (65535), as Core 1.1, section 8.2.1 has it.
//! - **R4.** T4 when no other server with an account can access it: then nobody owns it. The new owner
//!   gets the rights it has without that as its own, or it would have all by being the owner. The limit to
//!   how many rights an instance has is for what a peer writes, and not for these ([`has_too_many`]).
//! - **R5.** The Device object (3) stays, as no Delete affects it (Core 1.1, section 6.1.7.6), and so
//!   does an instance of an object that the bootstrap server itself cannot delete. The rights go. When
//!   an object is asked to delete one and does not, the Bootstrap-Finish gets 4.06.
//! - **R6.** No server can access the objects 0 and 21 (Core 1.1, sections E.1 and E.9), whatever the
//!   rights to them say. So those stay until S1.
//! - **R7.** T2 to T4 also go for an instance of the Access Control object (2), as the text has no
//!   exception. **The owner in it can access it too**, whatever another instance says of it: that one
//!   manages it (Core 1.1, section 8.1.2.2, and E.3, resource 3), so it reads and writes it. That is not
//!   so for rights to create, which only a bootstrap changes (8.1.2.1). So T2 is only for one that S or
//!   nobody (65535) owns, or a server whose account the same Delete takes, as `/0` does with all. An
//!   owner without an account counts, as in R1 and for the same reason: the bootstrap server may still
//!   write its account. When the owner in it is another, the rights to it are for that one by T4, unless
//!   somebody has a higher sum. Its own number is 1, for Write.
//! - **R8.** With one that goes by T2 go the rights that it holds, whoever has them. What these are about
//!   stays, unless T2 goes for that too. No server can access it then (Core 1.1, section 8.2.1), or each
//!   can when there are no rights left at all (S2). Nobody is told.
//! - **R9.** T2 to T4 ask what there is when the Delete comes. So the instances of object 2 can be about
//!   each other, or one about itself, and their IDs make no difference: first each is looked at by
//!   itself, and then goes what those that went by T2 were about. Rights that go only then have still
//!   counted as such.
//!
//!   For the same reason the order of several Deletes can make a difference, where the first changes who
//!   can access what the second is about. Two of these cases, with `/2/1`, by which S has the rights to
//!   `/2/0`, and other servers with rights in `/2/0`:
//!   - S owns `/2/0` too. When S goes first, that goes, and what it is about stays for the others. When
//!     the others go first, only S can access that as well, and it goes with S.
//!   - Another server owns `/2/0`. When S goes first, that one gets the rights to it by T4, and takes
//!     both along when it goes. When it goes first, `/2/0` gets another owner, who can access it when S
//!     goes.
//!
//! # Where two sentences contradict each other
//!
//! Core 1.1, section 6.1.7.5 has what the bootstrap server writes written, and T2 to T4 would take it
//! away when it deletes an account after that.
//!
//! - **W1.** What it has written in this bootstrap stays: the rights (resource 2), the owner (resource
//!   3) and what they are about, each by itself, and an instance of any object of which it has written
//!   something.
//! - **W2.** When the owner stays by that, so do its own rights, as without them it would have all.
//! - **W3.** That is not so for an account that it has itself written in this bootstrap. What it wrote
//!   was for that one, so T2 to T4 go for all of it.
//!
//! # Where the text is silent
//!
//! - **S1.** A server is replaced without a Delete. At the end the rights of each server go that had an
//!   account before the bootstrap and has none then, so that no later server with this ID gets them.
//!   Each instance that only it could access is deleted, but only if a server can have made it: its
//!   object can have several and is configurable, and the bootstrap server has not written it. So none of
//!   object 2 is, as no server makes one itself.
//! - **S2.** No rights at all means that each server may do everything. So the last only go when the
//!   bootstrap server deletes them, or by T2. When they would go by S1, or the bootstrap server wrote
//!   some that then went by T2, or was refused some, the Bootstrap-Finish gets 4.06.
//!
//! With [`Config::keep_rights`](super::Config) there is only S1 and S2, so also nothing of R7 and R8, and the
//! last rights only go when the bootstrap server deletes the whole object.

use alloc::{
    collections::{BTreeMap, BTreeSet},
    vec::Vec,
};
use core::cmp::Reverse;

use lwm2m_core::data::Value;

use super::{
    Change, Changes,
    view::{ACCESS_CONTROL, OSCORE, SECURITY, SERVER, View, find},
};
use crate::{
    access::MAX_RIGHTS,
    dispatch::{self, DEVICE},
    object::{Contents, Objects, Values},
    objects::{AccessControlInstance, AccessRights},
};

const RIGHTS: u16 = 2;
const OWNER: u16 = 3;

/// What the owner in an instance of the Access Control object can do with that instance (R7).
const MANAGES: AccessRights =
    AccessRights::from_bits(AccessRights::READ.bits() | AccessRights::WRITE.bits());

/// What there was of an instance in the changes, by object and instance.
type Before = (u16, u16, Option<Change>);

/// An instance that rights are about, by object and instance.
type Target = (u16, u16);

/// The resources that the bootstrap server has written (W1), by the ID of the rights. All of them are
/// noted as [`RIGHTS`] and [`OWNER`].
#[derive(Default)]
pub(super) struct Written(BTreeMap<u16, BTreeSet<u16>>);

impl Written {
    /// It writes this resource, or all with `None`.
    pub fn note(&mut self, id: u16, resource: Option<u16>) {
        let written = self.0.entry(id).or_default();
        match resource {
            Some(resource) => drop(written.insert(resource)),
            None => written.extend([RIGHTS, OWNER]),
        }
    }

    pub fn forget(&mut self, id: u16) {
        self.0.remove(&id);
    }
}

fn target(entry: &AccessControlInstance) -> Target {
    (entry.object, entry.instance)
}

/// Whether the rights are in our own Access Control object, and it is configurable. That of an
/// application has its own way.
fn are_ours(objects: &mut dyn Objects) -> bool {
    find(objects, ACCESS_CONTROL)
        .is_some_and(|object| object.definition().configurable && object.access_control().is_some())
}

/// Whether the bootstrap server writes more rights to an instance than it may.
///
/// Those of servers with an account do not count to the limit, as the client may have added them (R4),
/// and a bootstrap server can write back what it has read. Accounts from before the bootstrap are such
/// too, as it may write the rights before it writes these again.
///
/// Most go with the account, by T3 or S1. But those that the client added for a server stay when its
/// account came in the same bootstrap and another takes its place there without a Delete. So a bootstrap
/// server can have them add up over many bootstraps, and what limits them then is
/// [`max_stored_size`](super::Config::max_stored_size).
pub(super) fn has_too_many(
    written: &BTreeMap<u16, Values>,
    changes: &Changes,
    objects: &mut dyn Objects,
) -> bool {
    if !are_ours(objects) {
        return false;
    }
    let mut accounts = self::accounts(changes, objects);
    accounts.extend(self::accounts(&Changes::default(), objects));
    written.values().any(|new| {
        let Some(Contents::Multiple(rights)) = new.get(&RIGHTS) else {
            return false;
        };
        let others = rights.keys().filter(|server| !accounts.contains(server));
        others.count() > MAX_RIGHTS || rights.len() > 2 * MAX_RIGHTS
    })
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
    written: &mut Written,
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
    let managers = managers(changes, objects);
    let mut lost = Vec::new();
    for id in (View { objects, changes }).instances(ACCESS_CONTROL) {
        let mut view = View { objects, changes };
        let mut values = values(id, &mut view);
        let entry = legible(&values);
        if matches!(entry.object, SECURITY | OSCORE) {
            continue; // R6
        }
        let manager = match target(&entry) {
            (ACCESS_CONTROL, about) => managers.get(&about).copied(),
            _ => None,
        };
        let Some(new) = becomes(&entry, manager, written.0.get(&id), &gone, &accounts) else {
            lost.push((target(&entry), gone[&entry.owner]));
            let there = view.was_there(ACCESS_CONTROL, id);
            changes.delete(ACCESS_CONTROL, id, there);
            if written.0.remove(&id).is_some() {
                changes.set_opens(Some(false)); // S2
            }
            continue;
        };
        if new == entry {
            continue;
        }
        if let Some(Contents::Multiple(rights)) = values.get_mut(&RIGHTS) {
            rights.retain(|server, _| new.rights.contains_key(server));
        }
        if new.owner != entry.owner {
            values.insert(OWNER, i64::from(new.owner).into());
            if let Some(written) = written.0.get_mut(&id) {
                written.remove(&OWNER); // W1
            }
            // R4
            if let Some(own) = new.rights.get(&new.owner)
                && let Contents::Multiple(rights) = values
                    .entry(RIGHTS)
                    .or_insert_with(|| Contents::Multiple(BTreeMap::new()))
            {
                let own = || i64::from(own.bits()).into();
                rights.entry(new.owner).or_insert_with(own);
            }
        }
        changes.replace(ACCESS_CONTROL, id, values);
    }
    // R9: all are chosen before the first goes.
    lost.retain(|(target, is_new)| {
        let is_written = match *target {
            // The changes also have what T3 and T4 made of these.
            (ACCESS_CONTROL, id) => written.0.get(&id).is_some_and(|it| !it.is_empty()),
            target => is_written(changes, target),
        };
        let is_kept = is_written && !is_new; // W1, W3
        !is_kept && !is_about(*target, changes, objects)
    });
    for (target, _) in lost {
        delete(target, only_configurable, changes, objects);
        if target.0 == ACCESS_CONTROL && written.0.remove(&target.1).is_some() {
            changes.set_opens(Some(false)); // S2
        }
    }
}

/// What T2 to T4 make of these rights, of which the bootstrap server has `written` some resources.
/// `None` when they go, and what they are about with them. The `manager` is who can access that without
/// them (R7).
fn becomes(
    entry: &AccessControlInstance,
    manager: Option<u16>,
    written: Option<&BTreeSet<u16>>,
    gone: &BTreeMap<u16, bool>,
    accounts: &[u16],
) -> Option<AccessControlInstance> {
    let is_kept = |resource, server| {
        let is_new = gone[&server];
        !is_new && written.is_some_and(|written| written.contains(&resource)) // W1, W3
    };
    let can_access =
        |server: &u16| entry.rights_of(*server) != AccessRights::NONE || manager == Some(*server);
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
        let is_shared = (new.rights.values()).any(|rights| *rights != AccessRights::NONE)
            || manager.is_some_and(|manager| !gone.contains_key(&manager));
        let is_written = written.is_some_and(|written| !written.is_empty()) && !gone[&owner]; // W1, W3
        let is_to_create = entry.instance == dispatch::RESERVED_ID; // R3
        if !is_shared && !is_written && !is_to_create {
            return None; // T2
        }
        pass_on(&mut new, manager, accounts); // T4
    }
    Some(new)
}

/// Does S1, at the end of a session. S2 is for [`Changes::check`].
///
/// `before` gets what has to be restored for the session to go on.
pub(super) fn clean_up(changes: &mut Changes, objects: &mut dyn Objects, before: &mut Vec<Before>) {
    if !are_ours(objects) {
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
                lost.push(target(&entry));
            }
            changes.delete(ACCESS_CONTROL, id, there);
            changes.set_opens(Some(false)); // S2
            continue;
        }
        if is_owner {
            pass_on(&mut entry, None, &accounts);
        }
        changes.replace(ACCESS_CONTROL, id, entry.values());
    }
    for target in lost {
        let multiple = (View { objects, changes }).definition(target.0, |it| it.multiple);
        if multiple == Some(true)
            && !matches!(target.0, SERVER | ACCESS_CONTROL)
            && !is_written(changes, target)
            && !is_about(target, changes, objects)
        {
            // Whatever the bootstrap server may delete, it has not deleted this.
            let only_configurable = true;
            before.extend(delete(target, only_configurable, changes, objects));
        }
    }
}

/// Who can read and write the instances of the Access Control object as the owner in each (R7), by ID.
fn managers(changes: &Changes, objects: &mut dyn Objects) -> BTreeMap<u16, u16> {
    let mut view = View { objects, changes };
    let ids = view.instances(ACCESS_CONTROL).into_iter();
    let entries = ids.map(|id| (id, legible(&values(id, &mut view))));
    let managed = entries.filter(|(_, entry)| {
        entry.owner != dispatch::RESERVED_ID && entry.instance != dispatch::RESERVED_ID
    });
    managed.map(|(id, entry)| (id, entry.owner)).collect()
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

/// What there is to be of the rights with this ID.
pub(super) fn values(id: u16, view: &mut View<'_>) -> Values {
    let resources = view.definition(ACCESS_CONTROL, |definition| definition.resources.to_vec());
    let resources = resources.iter().flatten();
    let values = resources.filter_map(|resource| {
        let contents = view.contents(ACCESS_CONTROL, id, resource)?;
        Some((resource.id, contents))
    });
    values.collect()
}

/// The same, unless the bootstrap server has written something that cannot be. That is refused in the
/// end.
fn entry(id: u16, view: &mut View<'_>) -> Option<AccessControlInstance> {
    AccessControlInstance::read(values(id, view))
}

/// The same, with what cannot be read as something that nobody has, but for a right. The bootstrap
/// server may still correct it, and what a Delete does to the rest is done once.
fn legible(values: &Values) -> AccessControlInstance {
    let number = |resource| match values.get(&resource) {
        Some(Contents::Single(Value::Integer(number))) => u16::try_from(*number).ok(),
        _ => None,
    };
    let number = |resource| number(resource).unwrap_or(dispatch::RESERVED_ID);
    let mut entry = AccessControlInstance::new(number(0), number(1), number(OWNER));
    if let Some(Contents::Multiple(rights)) = values.get(&RIGHTS) {
        let rights = rights.iter().map(|(server, value)| {
            let bits = match value {
                Value::Integer(bits) => u16::try_from(*bits).ok(),
                _ => None,
            };
            (
                *server,
                bits.map_or(AccessRights::READ, AccessRights::from_bits),
            )
        });
        entry.rights.extend(rights);
    }
    entry
}

/// Changes the owner, who has no account any more (T4 and R4), to one of these servers.
fn pass_on(entry: &mut AccessControlInstance, manager: Option<u16>, accounts: &[u16]) {
    // Nobody manages who may create, and the default does not count there. As a right of its own it
    // would.
    let heir = match entry.instance {
        dispatch::RESERVED_ID => None,
        _ => heir(entry, manager, accounts),
    };
    entry.owner = heir.unwrap_or(dispatch::RESERVED_ID);
    if let Some(heir) = heir {
        let rights = own_or_default(entry, heir);
        let rights = match manager == Some(heir) {
            true => rights | MANAGES,
            false => rights,
        };
        entry.rights.entry(heir).or_insert(rights);
    }
}

fn own_or_default(entry: &AccessControlInstance, server: u16) -> AccessRights {
    let rights = entry.rights.get(&server).or_else(|| entry.rights.get(&0));
    rights.copied().unwrap_or_default()
}

/// Who is to own it next, of the servers that have an account and any right: the one that may both
/// write and delete before one that may do either. Of those that are the same, the lowest.
fn heir(entry: &AccessControlInstance, manager: Option<u16>, accounts: &[u16]) -> Option<u16> {
    let rights = |server| match manager == Some(server) {
        true => own_or_default(entry, server) | MANAGES,
        false => own_or_default(entry, server),
    };
    let may = |server, right| u8::from(rights(server).contains(right));
    let servers = accounts.iter().copied();
    servers
        .filter(|server| rights(*server) != AccessRights::NONE)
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
    if matches!(object, SECURITY | DEVICE | OSCORE)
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
