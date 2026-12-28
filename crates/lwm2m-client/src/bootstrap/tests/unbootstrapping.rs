//! What becomes of the rights and the instances of a server that loses its account, in random
//! bootstraps, against a plain model of LwM2M Transport 1.1, section 5.2.5. The model has been
//! written from the text and from the list at the top of `bootstrap/rights.rs`, whose names of rules
//! it uses, and shares nothing with what it checks.
//!
//! It does each thing when it comes, to what there is to be then, and never again: "when the Delete
//! operation is sent [...], the Client MUST execute the following procedure". What servers do in between
//! is done to what the device has, and as much to what there is to be.

extern crate std;

use alloc::{collections::BTreeSet, rc::Rc};
use core::cell::RefCell;

use super::*;
use crate::objects::{AccessControl, AccessControlInstance as Rights, AccessRights};

/// How many random bootstraps there are, one after another, in each test.
const SEEDS: u64 = 200;

const ALL: u16 = 0b1111;
const DELETE: u16 = 0b1000;
const NOBODY: u16 = 65535;
const TO_CREATE: u16 = 65535;

/// Several, which can be configured. A server can have made each.
const LIGHT: u16 = 3311;
/// Several, of an application that has written nothing for a bootstrap server.
const LOCK: u16 = 3400;
/// Only one, which the device brings.
const CLOCK: u16 = 3500;
const DEVICE: u16 = 3;

type About = (u16, u16);
type There = Rc<RefCell<BTreeSet<About>>>;

/// The instances of an object, of which only counts which there are.
struct Things(u16, There);

impl Things {
    fn change(&mut self, instance: u16, is_there: bool) {
        let mut there = self.1.borrow_mut();
        match is_there {
            true => there.insert((self.0, instance)),
            false => there.remove(&(self.0, instance)),
        };
    }
}

impl Object for Things {
    fn definition(&self) -> Definition<'_> {
        const RESOURCES: &[Resource] = &[Resource::read_write(0, ValueType::Integer)];
        let definition = Definition::new(self.0, RESOURCES);
        match self.0 {
            LIGHT => definition.multiple().configurable(),
            LOCK => definition.multiple(),
            _ => definition.configurable(),
        }
    }

    fn instances(&self) -> Vec<u16> {
        let there = self.1.borrow();
        let of = there.iter().filter(|(object, _)| *object == self.0);
        of.map(|(_, instance)| *instance).collect()
    }

    fn read(&mut self, _: u16, _: u16, _: &mut Request<Contents>) -> Result<Contents, Error> {
        Ok(1.into())
    }

    fn write(&mut self, _: u16, _: Values, _: &mut Request) -> Result<(), Error> {
        Ok(())
    }

    fn create(&mut self, new: BTreeMap<u16, Values>, _: &mut Request) -> Result<(), Error> {
        new.keys().for_each(|instance| self.change(*instance, true));
        Ok(())
    }

    fn delete(&mut self, instance: u16, _: &mut Request) -> Result<(), Error> {
        self.change(instance, false);
        Ok(())
    }

    fn accepts(&self, _: &BTreeMap<u16, Change>) -> bool {
        true
    }

    fn configure(&mut self, changes: BTreeMap<u16, Change>) {
        for (instance, change) in changes {
            self.change(instance, change != Change::Delete);
        }
    }
}

/// An instance of the Access Control object.
#[derive(Clone, Debug, PartialEq)]
struct Entry {
    about: About,
    acl: BTreeMap<u16, u16>,
    owner: u16,
    /// What the bootstrap server has written of it. Core, section 6.1.7.5: it is written "regardless"
    /// of what is there, so what a server does to that is over with the end.
    acl_is_written: bool,
    owner_is_written: bool,
    /// Whether it has written the instance, and not only these.
    is_whole: bool,
    /// Whether the owner is one that the bootstrap server has written, and not one of T4 since.
    owner_is_its: bool,
    /// Whether the owner is one of T4, which has no more rights than it has without that (R4).
    is_heir: bool,
}

impl Entry {
    fn new(about: About, owner: u16, acl: BTreeMap<u16, u16>) -> Self {
        Self {
            about,
            acl,
            owner,
            acl_is_written: false,
            owner_is_written: false,
            is_whole: false,
            owner_is_its: false,
            is_heir: false,
        }
    }

    fn is_written(&self) -> bool {
        self.acl_is_written || self.owner_is_written
    }

    /// Core, section 8.2.1, in its order.
    fn access(&self, server: u16) -> u16 {
        let is_owner = self.owner == server && !self.is_heir;
        if is_owner && !self.acl.contains_key(&server) {
            return ALL;
        }
        if let Some(own) = self.acl.get(&server) {
            return *own;
        }
        self.acl.get(&0).copied().unwrap_or(0)
    }

    /// Says what an owner of T4 may do, as the device has to.
    fn say_heir(&mut self) {
        if self.is_heir {
            let bits = self.access(self.owner);
            self.acl.insert(self.owner, bits);
            self.is_heir = false;
        }
    }

    fn rights(&self) -> Rights {
        let rights = Rights::new(self.about.0, self.about.1, self.owner);
        self.acl.iter().fold(rights, |rights, (server, bits)| {
            rights.grant(*server, AccessRights::from_bits(*bits))
        })
    }
}

/// An account, and whether the bootstrap server has written it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Account {
    server: u16,
    is_new: bool,
}

/// What there is, or what there is to be.
#[derive(Clone, Debug, Default, PartialEq)]
struct State {
    /// By their instance of the Security object.
    accounts: BTreeMap<u16, Account>,
    entries: BTreeMap<u16, Entry>,
    things: BTreeSet<About>,
}

impl State {
    fn servers(&self) -> BTreeSet<u16> {
        let accounts = self.accounts.values();
        accounts.map(|account| account.server).collect()
    }

    fn is_about(&self, about: About) -> bool {
        self.entries.values().any(|entry| entry.about == about)
    }
}

#[derive(Clone, Copy, Debug)]
struct Protections {
    keep_rights: bool,
    only_configurable: bool,
}

/// What a bootstrap makes of a device.
#[derive(Debug)]
struct Model {
    protections: Protections,
    /// What the device has now.
    device: State,
    /// What it is to have.
    state: State,
    /// The instances of other objects that the bootstrap server has written.
    written: BTreeSet<About>,
    /// What is deleted that the device has: instances, the rights with an ID, and rights by T2, which
    /// is not about others that get the ID.
    no_things: BTreeSet<About>,
    no_rights: BTreeMap<u16, About>,
    lost: BTreeMap<u16, About>,
    /// The rights that servers had when T3 took them, and the owners that T4 changed. When a server
    /// makes the very same again the device cannot tell.
    taken: BTreeSet<(u16, u16, u16)>,
    owners: BTreeSet<(u16, u16)>,
    /// Whether the bootstrap server wants a device without rights, if it said.
    opens: Option<bool>,
}

impl Model {
    fn begin(mut device: State, protections: Protections) -> Self {
        for account in device.accounts.values_mut() {
            account.is_new = false;
        }
        for entry in device.entries.values_mut() {
            *entry = Entry::new(entry.about, entry.owner, entry.acl.clone());
        }
        Self {
            protections,
            state: device.clone(),
            device,
            written: BTreeSet::new(),
            no_things: BTreeSet::new(),
            no_rights: BTreeMap::new(),
            lost: BTreeMap::new(),
            taken: BTreeSet::new(),
            owners: BTreeSet::new(),
            opens: None,
        }
    }

    fn can_be_changed(&self, object: u16) -> bool {
        object != LOCK || !self.protections.only_configurable
    }

    /// Core, section 6.1.7.6.
    fn delete_rights(&mut self, id: u16) {
        self.state.entries.remove(&id);
        self.forget(id);
        if let Some(entry) = self.device.entries.get(&id) {
            self.no_rights.insert(id, entry.about);
        }
    }

    /// What was deleted under this ID does not count any more.
    fn forget(&mut self, id: u16) {
        self.no_rights.remove(&id);
        self.lost.remove(&id);
    }

    fn delete_thing(&mut self, about: About) {
        self.state.things.remove(&about);
        self.written.remove(&about);
        match self.device.things.contains(&about) {
            true => self.no_things.insert(about),
            false => self.no_things.remove(&about),
        };
    }

    fn delete_all_rights(&mut self) {
        for id in self.state.entries.clone().into_keys() {
            self.delete_rights(id);
        }
        self.opens = Some(true);
    }

    fn delete_things(&mut self, object: impl Fn(u16) -> bool) {
        for about in self.state.things.clone() {
            if object(about.0) && self.can_be_changed(about.0) {
                self.delete_thing(about);
            }
        }
    }

    /// A Bootstrap-Delete of these accounts.
    fn delete_accounts(&mut self, instances: &[u16]) {
        let gone = instances.iter();
        let gone: BTreeSet<_> = gone
            .filter_map(|instance| self.state.accounts.remove(instance))
            .collect();
        if self.protections.keep_rights {
            return;
        }
        let left = self.state.servers();
        for (id, entry) in self.state.entries.clone() {
            // Points 2 and 3 are about what can be accessed by the server: any other stays.
            let can_access = gone.iter().filter(|it| entry.access(it.server) != 0);
            let servers: Vec<Account> = can_access.copied().collect();
            if servers.is_empty() {
                continue;
            }
            let rights = servers
                .iter()
                .map(|it| (id, it.server, entry.access(it.server)));
            self.taken.extend(rights);
            match unbootstrapped(&entry, &servers, &left) {
                Ok(new) => {
                    if new.owner != entry.owner {
                        self.owners.insert((id, entry.owner));
                    }
                    self.state.entries.insert(id, new);
                }
                Err(owner) => self.lose(id, &entry, owner),
            }
        }
    }

    /// Point 2: "the Object Instance and the corresponding Access Control Object Instance MUST be
    /// deleted".
    fn lose(&mut self, id: u16, entry: &Entry, owner: Account) {
        let about = entry.about;
        if entry.acl_is_written || entry.owner_is_its || entry.is_whole {
            self.delete_rights(id);
            self.opens = Some(false); // S2
        } else {
            self.state.entries.remove(&id);
            self.lost.insert(id, about);
        }
        // Core, section 6.1.7.5: what is written is to be there (W1), but for W3. Section 6.1.7.6: the
        // Device object cannot be deleted (R5).
        let is_kept = self.written.contains(&about) && !owner.is_new;
        if !is_kept && about.0 != DEVICE && self.can_be_changed(about.0) {
            let is_there = self.state.things.contains(&about);
            is_there.then(|| self.delete_thing(about));
        }
    }

    /// A server makes these rights of those with this ID.
    fn change_rights(&mut self, id: u16, new: &Entry) {
        let old = self.device.entries.insert(id, new.clone()).unwrap();
        let planned = self.state.entries.get_mut(&id);
        let Some(planned) = planned.filter(|it| !it.is_whole && it.about == new.about) else {
            return;
        };
        if !planned.acl_is_written {
            for server in [0, 101, 102, 103] {
                let bits = new.acl.get(&server);
                if bits != old.acl.get(&server) {
                    planned.acl.remove(&server);
                    planned.acl.extend(bits.map(|bits| (server, *bits)));
                }
            }
        }
        if !planned.owner_is_its && new.owner != old.owner {
            (planned.owner, planned.is_heir) = (new.owner, false);
        }
    }

    /// Whether nobody can tell the rights that a server makes from those that a Delete has changed.
    fn is_the_same_again(&self, id: u16, old: &Entry, new: &Entry) -> bool {
        let rights = new
            .acl
            .iter()
            .filter(|(it, bits)| old.acl.get(it) != Some(bits));
        let mut rights = rights.map(|(server, bits)| (id, *server, *bits));
        rights.any(|it| self.taken.contains(&it))
            || old.owner != new.owner && self.owners.contains(&(id, new.owner))
    }

    /// What there is after a Bootstrap-Finish, or `None` when it is refused.
    fn finish(&self) -> Option<State> {
        let mut end = self.state.clone();
        end.entries.values_mut().for_each(Entry::say_heir);
        if end.accounts.is_empty() {
            return None;
        }
        if self.opens == Some(true) {
            end.entries.clear();
            return Some(end);
        }
        // S1.
        let mut opens = self.opens;
        let left = end.servers();
        let gone: BTreeSet<_> = self.device.servers().difference(&left).copied().collect();
        let mut lost = Vec::new();
        for (id, mut entry) in end.entries.clone() {
            let was_there = entry.acl.len();
            entry.acl.retain(|server, _| !gone.contains(server));
            let is_owner = gone.contains(&entry.owner);
            if entry.acl.len() == was_there && !is_owner {
                continue;
            }
            let is_of_no_use = entry.acl.values().all(|bits| *bits == 0);
            if is_of_no_use && (is_owner || entry.owner == NOBODY) {
                end.entries.remove(&id);
                opens = Some(false);
                if is_owner {
                    lost.push(entry.about);
                }
                continue;
            }
            if is_owner {
                change_owner(&mut entry, &left);
                entry.say_heir();
            }
            end.entries.insert(id, entry);
        }
        for about in lost {
            if about.0 == LIGHT && !self.written.contains(&about) && !end.is_about(about) {
                end.things.remove(&about);
            }
        }
        // S2.
        let may_go = |(id, entry): (&u16, &Entry)| {
            let mut deleted = [&self.no_rights, &self.lost].into_iter();
            !self.protections.keep_rights && deleted.any(|it| it.get(id) == Some(&entry.about))
        };
        let may_open = opens.unwrap_or(self.device.entries.iter().all(may_go));
        (!end.entries.is_empty() || may_open).then_some(end)
    }
}

/// Transport, section 5.2.5, for rights by which these `servers` can access something and have no
/// account any more. When point 2 has them go, the account of their owner is the error.
fn unbootstrapped(
    entry: &Entry,
    servers: &[Account],
    left: &BTreeSet<u16>,
) -> Result<Entry, Account> {
    // Core, section 6.1.7.5: "the Client MUST write the values included in the payload" (W1). That is not
    // for an account that is itself written and deleted (W3).
    let is_kept = |is_written: bool, account: &Account| is_written && !account.is_new;
    let owner = servers.iter().find(|it| it.server == entry.owner);
    let stays_owner = owner.is_some_and(|owner| is_kept(entry.owner_is_written, owner));

    // Point 3: "The ACL Resource Instance for the LwM2M Server [...] MUST be deleted."
    let mut new = entry.clone();
    for account in servers {
        let is_own = stays_owner && account.server == entry.owner; // W2
        if !is_own && !is_kept(entry.acl_is_written, account) {
            new.acl.remove(&account.server);
        }
    }
    let Some(owner) = owner.filter(|_| !stays_owner) else {
        return Ok(new);
    };

    // Point 2: "the LwM2M Server is Access Control Owner and the LwM2M Server can access the Object
    // Instance only". The right to create is about no instance (R3).
    let is_only_its = new.acl.values().all(|bits| *bits == 0);
    if is_only_its && !is_kept(entry.is_written(), owner) && entry.about.1 != TO_CREATE {
        return Err(*owner);
    }
    change_owner(&mut new, left);
    Ok(new)
}

/// Point 3: "the Access Control Owner MUST be changed to another LwM2M Server", who "has highest sum of
/// each number assigned to an access right (Write: 1, Delete: 1)". Without any it is R3 or R4.
fn change_owner(entry: &mut Entry, servers: &BTreeSet<u16>) {
    let mut highest = 0;
    let mut owner = NOBODY;
    for server in servers.iter().filter(|_| entry.about.1 != TO_CREATE) {
        let rights = entry.access(*server);
        let sum = 1 + (rights >> 1 & 1) + (rights >> 3 & 1);
        if rights != 0 && sum > highest {
            (highest, owner) = (sum, *server);
        }
    }
    (entry.owner, entry.owner_is_written) = (owner, false);
    entry.is_heir = owner != NOBODY;
}

/// Numbers that are the same each time.
struct Dice(u64);

impl Dice {
    fn below(&mut self, limit: u16) -> u16 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 32) as u16 % limit
    }

    fn percent(&mut self, percent: u16) -> bool {
        self.below(100) < percent
    }

    fn pick<T: Copy>(&mut self, of: &[T]) -> Option<T> {
        let limit = u16::try_from(of.len()).unwrap();
        (limit > 0).then(|| of[usize::from(self.below(limit))])
    }

    fn server(&mut self) -> u16 {
        101 + self.below(3)
    }

    fn acl(&mut self, about: About) -> BTreeMap<u16, u16> {
        let mut acl = BTreeMap::new();
        for server in [0, 101, 102, 103] {
            if self.percent(35) {
                let bits = match about.1 {
                    TO_CREATE => [0, 0b10000][usize::from(self.below(2))],
                    _ => [0, 1, 2, 8, ALL][usize::from(self.below(5))],
                };
                acl.insert(server, bits);
            }
        }
        acl
    }

    fn about(&mut self) -> About {
        match self.below(8) {
            0 => (CLOCK, 0),
            1 => (DEVICE, 0),
            2 => (LIGHT, TO_CREATE),
            3 | 4 => (LOCK, self.below(2)),
            _ => (LIGHT, self.below(3)),
        }
    }

    fn entry(&mut self) -> Entry {
        let about = self.about();
        let owner = match about.1 {
            TO_CREATE if self.percent(70) => NOBODY,
            _ if self.percent(10) => NOBODY,
            _ => self.server(),
        };
        let acl = self.acl(about);
        Entry::new(about, owner, acl)
    }
}

/// What came about, so that this shows when the runs no longer get to it.
#[derive(Debug, Default)]
struct Happened {
    finished: u32,
    refused: u32,
    opened: u32,
    unbootstrapped: u32,
    deleted_by_a_server: u32,
    created_by_a_server: u32,
    changed_by_a_server: u32,
}

struct Run {
    setup: Setup,
    model: Model,
    there: There,
    dice: Dice,
    log: Vec<String>,
}

impl Run {
    fn new(seed: u64, protections: Protections) -> Self {
        let mut dice = Dice((seed + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let config = Config {
            keep_rights: protections.keep_rights,
            only_configurable: protections.only_configurable,
            ..Config::default()
        };
        let account = SecurityAccount::bootstrap(BOOTSTRAP_URI, Credentials::None);
        let mut setup = Setup::with(config, account);
        let mut device = State::default();
        for (instance, server) in [(1, 101), (2, 102), (3, 103)] {
            if instance != 1 && dice.percent(40) {
                continue;
            }
            let account = SecurityAccount::server(server, URI, Credentials::None);
            setup.security.accounts.insert(instance, account);
            let account = ServerInstance::new(server, 600);
            setup.server.accounts.insert(instance, account);
            let is_new = false;
            let account = Account { server, is_new };
            device.accounts.insert(instance, account);
        }
        let all = [(LIGHT, 0), (LIGHT, 1), (LIGHT, 2), (LOCK, 0), (LOCK, 1)];
        device.things.extend(all);
        device.things.retain(|_| dice.percent(70));
        device.things.insert((CLOCK, 0));
        let mut access = AccessControl::default();
        for id in 0..dice.below(6) {
            let entry = dice.entry();
            // Some ID is free between others.
            if id != 1 && !device.is_about(entry.about) {
                access.instances.insert(id, entry.rights());
                device.entries.insert(id, entry);
            }
        }
        let there: There = Rc::new(RefCell::new(device.things.clone()));
        setup.more.push(Box::new(access));
        for object in [LIGHT, LOCK, CLOCK] {
            setup.more.push(Box::new(Things(object, there.clone())));
        }
        let mut run = Self {
            setup: setup.accepted(),
            model: Model::begin(device, protections),
            there,
            dice,
            log: Vec::new(),
        };
        run.note(|run| format!("{:?}", run.model.device));
        run
    }

    fn note(&mut self, what: impl FnOnce(&Self) -> String) {
        let what = what(self);
        self.log.push(what);
    }

    fn access(&mut self) -> &mut AccessControl {
        self.setup.more[0].access_control().unwrap()
    }

    /// A Bootstrap-Delete of this, and whether it is done.
    fn delete(&mut self, path: &str) -> bool {
        self.note(|_| format!("delete {path}"));
        let answer = self.setup.delete(path);
        if answer == ResponseType::BadRequest {
            assert!(self.model.protections.only_configurable, "{path}");
        }
        answer == ResponseType::Deleted
    }

    /// The bootstrap server looks at what there is by now.
    fn look(&mut self) {
        let state = &self.model.state;
        let entries: Vec<u16> = state.entries.keys().copied().collect();
        assert_eq!(shown(&mut self.setup, 2), entries);
        for object in [LIGHT, LOCK, CLOCK] {
            let things = state.things.iter().filter(|it| it.0 == object);
            let things: Vec<_> = things.map(|(_, instance)| *instance).collect();
            assert_eq!(shown(&mut self.setup, object), things, "/{object}");
        }
    }

    fn step(&mut self, happened: &mut Happened) {
        match self.dice.below(27) {
            21 | 22 => return self.a_server_deletes(happened),
            23 | 24 => return self.a_server_creates(happened),
            25 | 26 => return self.a_server_changes_rights(happened),
            _ => self.look(),
        }
        let state = &self.model.state;
        let ids: Vec<u16> = state.entries.keys().copied().collect();
        let accounts: Vec<u16> = state.accounts.keys().copied().collect();
        match self.dice.below(20) {
            0..4 => {
                if let Some(instance) = self.dice.pick(&accounts) {
                    assert!(self.delete(&format!("/0/{instance}")));
                    self.model.delete_accounts(&[instance]);
                    happened.unbootstrapped += 1;
                }
            }
            4 => {
                assert!(self.delete("/0"));
                self.model.delete_accounts(&accounts);
                happened.unbootstrapped += 1;
            }
            5 if self.dice.percent(50) => {
                assert!(self.delete("/"));
                self.model.delete_all_rights();
                self.model.delete_things(|_| true);
                self.model.delete_accounts(&accounts);
            }
            6 if self.dice.percent(50) => {
                assert!(self.delete("/2"));
                self.model.delete_all_rights();
            }
            7 | 8 => {
                if let Some(id) = self.dice.pick(&ids) {
                    assert!(self.delete(&format!("/2/{id}")));
                    self.model.delete_rights(id);
                }
            }
            9..13 => self.write_account(),
            13 | 14 => self.write_entry(),
            15 => self.write_part(&ids),
            16 => self.write_thing(),
            17 if self.dice.percent(30) => {
                self.note(|_| "refused rights".to_string());
                let nodes = [of(2, 0, 3), of(2, 1, 0), of(2, 3, "nobody")];
                assert_eq!(self.setup.write("/2/0", &nodes), ResponseType::BadRequest);
                self.model.opens = Some(false);
            }
            18 => {
                let object = self.dice.pick(&[LIGHT, LOCK, CLOCK]).unwrap();
                if self.delete(&format!("/{object}")) {
                    self.model.delete_things(|it| it == object);
                }
            }
            _ => self.finish(happened),
        }
    }

    fn write_account(&mut self) {
        let server = self.dice.server();
        // Mostly where it was, and at times where another is. There is only one of each.
        let instance = match self.dice.percent(75) {
            true => server - 100,
            false => 1 + self.dice.below(3),
        };
        let mut others = self.model.state.accounts.iter();
        if others.any(|(id, account)| *id != instance && account.server == server) {
            return;
        }
        self.note(|_| format!("account {server} as {instance}"));
        self.setup.write_server(instance, server.into());
        let is_new = true;
        let account = Account { server, is_new };
        self.model.state.accounts.insert(instance, account);
    }

    fn write_entry(&mut self) {
        let mut entry = self.dice.entry();
        (entry.acl_is_written, entry.owner_is_written) = (true, true);
        (entry.is_whole, entry.owner_is_its) = (true, true);
        // In the place of what there is, or where none ever was.
        let entries = &self.model.state.entries;
        let same = entries.iter().find(|(_, it)| it.about == entry.about);
        let next = 100 + u16::try_from(self.log.len()).unwrap();
        let id = same.map_or(next, |(id, _)| *id);
        self.note(|_| format!("rights {id} {entry:?}"));
        let number = |resource, value: u16| {
            let path = Path::Resource(2, id, resource);
            Node::new(path, i64::from(value).into())
        };
        let mut nodes = vec![
            number(0, entry.about.0),
            number(1, entry.about.1),
            number(3, entry.owner),
        ];
        nodes.extend(acl_nodes(id, &entry.acl));
        let written = self.setup.write(&format!("/2/{id}"), &nodes);
        assert_eq!(written, ResponseType::Changed);
        self.wrote_rights(id, entry);
    }

    fn wrote_rights(&mut self, id: u16, entry: Entry) {
        self.model.forget(id);
        self.model.state.entries.insert(id, entry);
        if self.model.opens == Some(true) {
            self.model.opens = None;
        }
    }

    /// Only the rights, or only the owner.
    fn write_part(&mut self, ids: &[u16]) {
        let Some(id) = self.dice.pick(ids) else {
            return;
        };
        let mut entry = self.model.state.entries[&id].clone();
        let (resource, nodes) = match self.dice.percent(60) {
            true => {
                entry.acl = self.dice.acl(entry.about);
                (entry.acl_is_written, entry.is_heir) = (true, false);
                (2, acl_nodes(id, &entry.acl))
            }
            false => {
                (entry.owner, entry.is_heir) = (self.dice.server(), false);
                (entry.owner_is_written, entry.owner_is_its) = (true, true);
                let owner = i64::from(entry.owner).into();
                (3, vec![Node::new(Path::Resource(2, id, 3), owner)])
            }
        };
        self.note(|_| format!("part {id}/{resource} {entry:?}"));
        let written = self.setup.write(&format!("/2/{id}/{resource}"), &nodes);
        assert_eq!(written, ResponseType::Changed);
        self.wrote_rights(id, entry);
    }

    fn write_thing(&mut self) {
        let about @ (object, instance) = self.dice.about();
        if object == DEVICE || instance == TO_CREATE || !self.model.can_be_changed(object) {
            return;
        }
        self.note(|_| format!("write {about:?}"));
        let node = Node::new(Path::Resource(object, instance, 0), 1.into());
        let written = self.setup.write(&format!("/{object}/{instance}"), &[node]);
        assert_eq!(written, ResponseType::Changed);
        self.model.state.things.insert(about);
        self.model.written.insert(about);
        self.model.no_things.remove(&about);
    }

    /// Core, section 8.1.2.2.
    fn a_server_deletes(&mut self, happened: &mut Happened) {
        let device = &self.model.device;
        let servers: Vec<_> = device.servers().into_iter().collect();
        let things: Vec<_> = device.things.iter().copied().collect();
        let (Some(server), Some(about)) = (self.dice.pick(&servers), self.dice.pick(&things))
        else {
            return;
        };
        let device = &self.model.device;
        let rights = device.entries.iter().find(|(_, it)| it.about == about);
        let rights = rights.map(|(id, entry)| (*id, entry.clone()));
        let may = match &rights {
            Some((_, entry)) => entry.access(server) & DELETE != 0,
            None => device.entries.is_empty(),
        };
        // Of what is written in part and then has nothing to be a part of, the rules say nothing.
        let planned = |(id, _): &(u16, Entry)| self.model.state.entries.get(id);
        let is_part = rights
            .as_ref()
            .and_then(planned)
            .is_some_and(|entry| !entry.is_whole && (entry.acl_is_written || entry.owner_is_its));
        if !may || about.0 == CLOCK || is_part {
            return;
        }
        self.note(|_| format!("server {server} deletes {about:?}"));
        happened.deleted_by_a_server += 1;
        self.there.borrow_mut().remove(&about);
        self.model.device.things.remove(&about);
        if !self.model.written.contains(&about) {
            self.model.state.things.remove(&about);
        }
        // Of a server that is not the owner the last rights stay.
        if let Some((id, entry)) = rights
            && (entry.owner == server || self.model.device.entries.len() > 1)
        {
            self.access().instances.remove(&id);
            self.model.device.entries.remove(&id);
            let entries = &mut self.model.state.entries;
            if entries
                .get(&id)
                .is_some_and(|it| !it.is_whole && it.about == about)
            {
                entries.remove(&id);
            }
        }
    }

    /// Core, section 8.2.1: what the owner makes of it.
    fn a_server_changes_rights(&mut self, happened: &mut Happened) {
        let ids: Vec<u16> = self.model.device.entries.keys().copied().collect();
        let Some(id) = self.dice.pick(&ids) else {
            return;
        };
        let old = self.model.device.entries[&id].clone();
        let mut entry = old.clone();
        match self.dice.percent(70) {
            true => entry.acl = self.dice.acl(entry.about),
            false => entry.owner = self.dice.server(),
        }
        if self.model.is_the_same_again(id, &old, &entry) {
            return;
        }
        self.note(|_| format!("a server makes rights {id} {entry:?}"));
        happened.changed_by_a_server += 1;
        self.access().instances.insert(id, entry.rights());
        self.model.change_rights(id, &entry);
    }

    /// Core, section 8.1.2.2.
    fn a_server_creates(&mut self, happened: &mut Happened) {
        let about = (LIGHT, self.dice.below(3));
        let model = &self.model;
        let servers: Vec<_> = model.device.servers().into_iter().collect();
        let is_there = model.device.things.contains(&about)
            || model.device.is_about(about)
            || model.state.is_about(about);
        // The first ID that is free is that of the new rights.
        let id = (0..).find(|id| !model.device.entries.contains_key(id));
        let id = id.unwrap();
        // As with rights that are the same again.
        let is_again = model.owners.iter().any(|(of, _)| *of == id);
        if is_there || is_again || model.device.entries.is_empty() {
            return;
        }
        let Some(server) = self.dice.pick(&servers) else {
            return;
        };
        self.note(|_| format!("server {server} creates {about:?} with rights {id}"));
        happened.created_by_a_server += 1;
        let entry = Entry::new(about, server, BTreeMap::new());
        self.access().instances.insert(id, entry.rights());
        self.there.borrow_mut().insert(about);
        let model = &mut self.model;
        let is_deleted = model.no_rights.contains_key(&id) || model.lost.get(&id) == Some(&about);
        if !is_deleted && !model.state.entries.contains_key(&id) {
            model.state.entries.insert(id, entry.clone());
        }
        if !model.no_things.contains(&about) {
            model.state.things.insert(about);
        }
        model.device.entries.insert(id, entry);
        model.device.things.insert(about);
    }

    fn finish(&mut self, happened: &mut Happened) {
        self.look();
        self.note(|_| "finish".to_string());
        let expected = self.model.finish();
        let answer = self.setup.finish();
        let is_done = answer == ResponseType::Changed;
        assert_eq!(is_done, expected.is_some(), "{answer:?}");
        let end = expected.unwrap_or_else(|| self.model.device.clone());
        let rights = end.entries.iter().map(|(id, entry)| (*id, entry.rights()));
        let rights: BTreeMap<_, _> = rights.collect();
        assert_eq!(self.access().instances, rights);
        assert_eq!(*self.there.borrow(), end.things);
        let accounts = end
            .accounts
            .iter()
            .map(|(id, account)| (*id, account.server));
        let there = self.setup.server.accounts.iter();
        let there = there.map(|(id, account)| (*id, account.short_server_id));
        assert!(there.eq(accounts));
        self.setup.event();
        if !is_done {
            happened.refused += 1;
            return;
        }
        happened.finished += 1;
        happened.opened += u32::from(end.entries.is_empty());
        // The next one begins with what there is now.
        self.model = Model::begin(end, self.model.protections);
        self.setup.start().unwrap();
        let request = self.setup.sent();
        self.setup.receive(&reply(&request, ResponseType::Changed));
        assert_eq!(self.setup.event(), Event::Started);
    }
}

fn acl_nodes(id: u16, acl: &BTreeMap<u16, u16>) -> Vec<Node> {
    if acl.is_empty() {
        return vec![Node::new(Path::Resource(2, id, 2), Value::Empty)];
    }
    let nodes = acl.iter().map(|(server, bits)| {
        let path = Path::ResourceInstance(2, id, 2, *server);
        Node::new(path, i64::from(*bits).into())
    });
    nodes.collect()
}

/// Shows what led to a failure.
impl Drop for Run {
    fn drop(&mut self) {
        if std::thread::panicking() {
            std::eprintln!("{:#?}\n{:#?}", self.log, self.model);
        }
    }
}

fn check(protections: Protections) {
    let mut happened = Happened::default();
    for seed in 0..SEEDS {
        let mut run = Run::new(seed, protections);
        for _ in 0..25 {
            run.step(&mut happened);
        }
        run.finish(&mut happened);
    }
    let Happened {
        finished,
        refused,
        opened,
        unbootstrapped,
        deleted_by_a_server,
        created_by_a_server,
        changed_by_a_server,
    } = happened;
    let servers = deleted_by_a_server
        .min(created_by_a_server)
        .min(changed_by_a_server);
    let least = [finished, refused, opened, unbootstrapped, servers];
    assert!(least.iter().all(|count| *count > 5), "{happened:?}");
}

#[test]
fn what_an_account_takes_with_it_is_what_the_text_says() {
    check(Protections {
        keep_rights: false,
        only_configurable: false,
    });
}

#[test]
fn what_an_account_takes_with_it_waits_for_the_end_with_the_protections() {
    for only_configurable in [false, true] {
        check(Protections {
            keep_rights: true,
            only_configurable,
        });
    }
}

/// Two servers, 101 and 102, with these rights by ID and one thing of each object, by default and
/// with all protections.
fn both(rights: &[(u16, Rights)]) -> [(Setup, There, bool); 2] {
    [false, true].map(|is_protected| {
        let config = match is_protected {
            true => Config::default().protected(),
            false => Config::default(),
        };
        let account = SecurityAccount::bootstrap(BOOTSTRAP_URI, Credentials::None);
        let mut setup = Setup::with(config, account);
        for (instance, server) in [(1, 101), (2, 102)] {
            let account = SecurityAccount::server(server, URI, Credentials::None);
            setup.security.accounts.insert(instance, account);
            let account = ServerInstance::new(server, 600);
            setup.server.accounts.insert(instance, account);
        }
        let things = [(LIGHT, 0), (LOCK, 0), (CLOCK, 0)];
        let there: There = Rc::new(RefCell::new(things.into()));
        let mut access = AccessControl::default();
        access.instances.extend(rights.iter().cloned());
        setup.more.push(Box::new(access));
        for object in [LIGHT, LOCK, CLOCK] {
            setup.more.push(Box::new(Things(object, there.clone())));
        }
        (setup.accepted(), there, is_protected)
    })
}

/// The instances that a Bootstrap-Discover shows.
fn shown(setup: &mut Setup, object: u16) -> Vec<u16> {
    let links = setup.discover(&format!("/{object}"));
    let instances = links.split(',').filter_map(|link| {
        let path = link.split_once(&format!("</{object}/"))?.1;
        path.split_once('>')?.0.parse().ok()
    });
    instances.collect()
}

fn access(setup: &mut Setup) -> &mut BTreeMap<u16, Rights> {
    &mut setup.more[0].access_control().unwrap().instances
}

/// The rights after a bootstrap that is accepted.
fn done(mut setup: Setup) -> Vec<Rights> {
    assert_eq!(setup.finish(), ResponseType::Changed);
    access(&mut setup).values().cloned().collect()
}

#[test]
fn a_server_that_was_refused_everything_gets_nothing_by_a_new_account() {
    let everything = AccessRights::from_bits(ALL);
    let of_another = Rights::new(LIGHT, 0, 102).grant(0, everything);
    let own = Rights::new(LOCK, 0, 101).grant(0, everything);
    let rights = [of_another, own].map(|rights| rights.grant(101, AccessRights::NONE));
    let by_id = [(0, rights[0].clone()), (1, rights[1].clone())];
    for (mut setup, _, _) in both(&by_id) {
        assert_eq!(setup.delete("/0/1"), ResponseType::Deleted);
        setup.write_server(1, 101);
        assert_eq!(done(setup), rights);
    }
}

#[test]
fn a_server_with_less_than_the_default_gets_the_default_by_a_new_account() {
    let default = Rights::new(LIGHT, 0, 102).grant(0, AccessRights::from_bits(ALL));
    let less = default.clone().grant(101, AccessRights::READ);
    for (mut setup, _, is_protected) in both(&[(0, less.clone())]) {
        assert_eq!(setup.delete("/0/1"), ResponseType::Deleted);
        setup.write_server(1, 101);
        let expected = if is_protected { &less } else { &default };
        assert_eq!(done(setup), slice::from_ref(expected));
    }
}

#[test]
fn a_server_that_is_replaced_without_a_delete_takes_no_object_of_the_application_with_it() {
    let others = Rights::new(DEVICE, 0, 102);
    let rights = [
        (0, Rights::new(LOCK, 0, 101)),
        (1, Rights::new(CLOCK, 0, 101)),
        (2, others.clone()),
    ];
    for (mut setup, there, _) in both(&rights) {
        setup.write_server(1, 103);
        assert_eq!(done(setup), slice::from_ref(&others));
        assert!(there.borrow().contains(&(LOCK, 0)) && there.borrow().contains(&(CLOCK, 0)));
    }
}

#[test]
fn an_owner_that_was_not_written_goes_though_the_rights_were() {
    let read = |server| Rights::new(LIGHT, 0, 101).grant(server, AccessRights::READ);
    for (written, owner) in [(101, NOBODY), (102, 102)] {
        for (mut setup, there, is_protected) in both(&[(0, Rights::new(LIGHT, 0, 101))]) {
            let nodes = acl_nodes(0, &BTreeMap::from([(written, 1)]));
            assert_eq!(setup.write("/2/0/2", &nodes), ResponseType::Changed);
            assert_eq!(setup.delete("/0/1"), ResponseType::Deleted);
            setup.write_server(1, 101);
            let mut expected = read(written);
            if !is_protected {
                expected.owner = owner;
            }
            assert_eq!(done(setup), [expected]);
            assert!(there.borrow().contains(&(LIGHT, 0)));
        }
    }
}

#[test]
fn an_owner_that_was_written_keeps_its_rights_and_gets_no_more() {
    let mut rights = Rights::new(LIGHT, 0, 102).grant(101, AccessRights::READ);
    for (mut setup, _, _) in both(&[(0, rights.clone())]) {
        let owner = [Node::new(Path::Resource(2, 0, 3), 101.into())];
        assert_eq!(setup.write("/2/0/3", &owner), ResponseType::Changed);
        assert_eq!(setup.delete("/0/1"), ResponseType::Deleted);
        setup.write_server(1, 101);
        rights.owner = 101;
        assert_eq!(done(setup), slice::from_ref(&rights));
    }
}

#[test]
fn what_is_written_for_an_account_goes_when_the_bootstrap_server_deletes_that_too() {
    let others = Rights::new(DEVICE, 0, 102);
    for (mut setup, there, is_protected) in both(&[(0, others.clone())]) {
        setup.write_server(3, 103);
        let mut entry = vec![Node::new(Path::Resource(2, 7, 3), 103.into())];
        for (resource, value) in [(0, LIGHT), (1, 0)] {
            let path = Path::Resource(2, 7, resource);
            entry.push(Node::new(path, i64::from(value).into()));
        }
        assert_eq!(setup.write("/2/7", &entry), ResponseType::Changed);
        let light = [Node::new(Path::Resource(LIGHT, 0, 0), 1.into())];
        assert_eq!(setup.write("/3311/0", &light), ResponseType::Changed);
        assert_eq!(setup.delete("/0/3"), ResponseType::Deleted);
        let mut expected = vec![others.clone()];
        if is_protected {
            expected.push(Rights::new(LIGHT, 0, 103));
        }
        assert_eq!(done(setup), expected);
        assert_eq!(there.borrow().contains(&(LIGHT, 0)), is_protected);
    }
}

#[test]
fn rights_that_are_written_for_an_account_that_is_deleted_then_do_not_leave_the_device_open() {
    for (mut setup, _, is_protected) in both(&[]) {
        setup.write_server(3, 103);
        let entry = [(0, LIGHT), (1, 0), (3, 103)];
        let entry = entry.map(|(resource, value)| {
            let path = Path::Resource(2, 7, resource);
            Node::new(path, i64::from(value).into())
        });
        assert_eq!(setup.write("/2/7", &entry), ResponseType::Changed);
        assert_eq!(setup.delete("/0/3"), ResponseType::Deleted);
        if is_protected {
            // They stay, and keep it closed.
            assert_eq!(done(setup), [Rights::new(LIGHT, 0, 103)]);
        } else {
            setup.refused_as(Inconsistency::AccessControl);
            assert_eq!(setup.delete("/2"), ResponseType::Deleted);
            assert_eq!(done(setup), []);
        }
    }
}

#[test]
fn what_servers_do_during_a_bootstrap_is_not_undone_by_a_deleted_account() {
    let read = AccessRights::READ;
    let shared = Rights::new(LIGHT, 0, 102).grant(101, read).grant(103, read);
    let owned = Rights::new(LOCK, 0, 101);
    let mut setups = both(&[(0, shared.clone()), (1, owned.clone())]);
    let (setup, there, _) = &mut setups[0];
    assert_eq!(setup.delete("/0/1"), ResponseType::Deleted);
    // The owner has changed who may do what. What it gave to the server that goes, goes.
    access(setup).insert(0, Rights::new(LIGHT, 0, 102).grant(101, read));
    // The other one is deleted, and what server 102 makes gets the ID of its rights.
    there.borrow_mut().remove(&(LOCK, 0));
    there.borrow_mut().insert((LOCK, 1));
    access(setup).insert(1, Rights::new(LOCK, 1, 102));
    setup.write_server(1, 101);
    assert_eq!(setup.finish(), ResponseType::Changed);
    let expected = [Rights::new(LIGHT, 0, 102), Rights::new(LOCK, 1, 102)];
    assert!(access(setup).values().eq(&expected));
    assert!(there.borrow().contains(&(LOCK, 1)));
}

#[test]
fn what_is_deleted_does_not_come_back_by_what_a_server_makes_of_it_meanwhile() {
    let other = Rights::new(DEVICE, 0, 102);
    let rights = [(0, Rights::new(LIGHT, 0, 101)), (1, other.clone())];
    let made = [
        Rights::new(LIGHT, 0, 101).grant(0, AccessRights::READ),
        Rights::new(LIGHT, 0, 101).grant(102, AccessRights::from_bits(ALL)),
        Rights::new(LIGHT, 0, 102),
    ];
    for made in made {
        // Nothing more, by default, or also each of these.
        for path in ["", "/", "/2", "/3311"] {
            for (mut setup, there, is_protected) in both(&rights) {
                assert_eq!(setup.delete("/0/1"), ResponseType::Deleted);
                access(&mut setup).insert(0, made.clone());
                if !path.is_empty() {
                    assert_eq!(setup.delete(path), ResponseType::Deleted);
                }
                setup.write_server(2, 102);
                let nodes = [(0, DEVICE), (1, 0), (3, 102)].map(|(id, value)| {
                    let path = Path::Resource(2, 1, id);
                    Node::new(path, i64::from(value).into())
                });
                assert_eq!(setup.write("/2/1", &nodes), ResponseType::Changed);
                let end = done(setup);
                if !is_protected {
                    assert_eq!(end, slice::from_ref(&other), "{path} {made:?}");
                }
                let stays = is_protected && !matches!(path, "/" | "/3311");
                let is_there = there.borrow().contains(&(LIGHT, 0));
                assert!(stays || !is_there, "{path} {made:?}");
            }
        }
    }
}

#[test]
fn rights_that_a_server_changes_after_they_are_deleted_do_not_keep_a_bootstrap_from_its_end() {
    for path in ["/2/0", "/0/1"] {
        let [(mut setup, _, _), _] = both(&[(0, Rights::new(LIGHT, 0, 101))]);
        assert_eq!(setup.delete(path), ResponseType::Deleted);
        let made = Rights::new(LIGHT, 0, 101).grant(0, AccessRights::READ);
        access(&mut setup).insert(0, made);
        assert_eq!(done(setup), []);
    }
}

#[test]
fn an_owner_that_the_text_has_put_there_goes_with_its_account_too() {
    for (mut setup, there, is_protected) in both(&[(0, Rights::new(DEVICE, 0, 102))]) {
        setup.write_server(3, 103);
        let mut entry = [(0, LIGHT), (1, 0), (3, 103)]
            .map(|(id, value)| Node::new(Path::Resource(2, 7, id), i64::from(value).into()))
            .to_vec();
        entry.extend(acl_nodes(7, &BTreeMap::from([(0, 2)])));
        assert_eq!(setup.write("/2/7", &entry), ResponseType::Changed);
        assert_eq!(setup.delete("/0/3"), ResponseType::Deleted);
        assert_eq!(setup.delete("/0/1"), ResponseType::Deleted);
        setup.write_server(1, 101);
        let owner = if is_protected { 103 } else { 102 };
        assert_eq!(done(setup)[1].owner, owner);
        assert!(there.borrow().contains(&(LIGHT, 0)));
    }
}

#[test]
fn rights_of_which_nothing_is_left_that_was_written_go_with_the_only_server_that_has_any() {
    let other = Rights::new(DEVICE, 0, 102);
    let rights = Rights::new(LIGHT, 0, 102).grant(101, AccessRights::WRITE);
    let [(mut setup, there, _), _] = both(&[(0, rights), (1, other.clone())]);
    setup.write_server(3, 103);
    let owner = [Node::new(Path::Resource(2, 0, 3), 103.into())];
    assert_eq!(setup.write("/2/0/3", &owner), ResponseType::Changed);
    assert_eq!(setup.delete("/0/3"), ResponseType::Deleted);
    assert_eq!(setup.delete("/0/1"), ResponseType::Deleted);
    assert_eq!(done(setup), [other]);
    assert!(!there.borrow().contains(&(LIGHT, 0)));
}

#[test]
fn an_account_that_only_a_deleted_server_could_get_to_goes_and_has_to_be_written_again() {
    let other = Rights::new(DEVICE, 0, 102);
    let rights = [(0, Rights::new(1, 2, 101)), (1, other.clone())];
    for (mut setup, _, is_protected) in both(&rights) {
        assert_eq!(setup.delete("/0/1"), ResponseType::Deleted);
        if !is_protected {
            let account = Path::Instance(0, 2);
            setup.refused_as(Inconsistency::Unpaired(account));
            setup.write_server(2, 102);
        }
        assert_eq!(setup.finish(), ResponseType::Changed);
        assert!(access(&mut setup).values().eq([&other]));
        assert!(setup.server.accounts.contains_key(&2));
    }
}

#[test]
fn rights_to_what_no_server_can_get_to_do_not_open_the_device_as_the_last() {
    for (mut setup, _, _) in both(&[(0, Rights::new(21, 2, 101))]) {
        assert_eq!(setup.delete("/0/1"), ResponseType::Deleted);
        setup.refused_as(Inconsistency::AccessControl);
    }
}

#[test]
fn what_a_server_makes_after_its_account_was_deleted_stays_when_that_is_written_again() {
    let others = [
        Rights::to_create(LIGHT).grant(101, AccessRights::CREATE),
        Rights::new(DEVICE, 0, 102),
    ];
    let rights = [(0, others[0].clone()), (1, others[1].clone())];
    for (mut setup, there, _) in both(&rights) {
        assert_eq!(setup.delete("/0/1"), ResponseType::Deleted);
        setup.write_server(1, 101);
        let made = Rights::new(LIGHT, 5, 101);
        there.borrow_mut().insert((LIGHT, 5));
        access(&mut setup).insert(2, made.clone());
        assert_eq!(setup.finish(), ResponseType::Changed);
        assert_eq!(access(&mut setup)[&2], made);
        assert!(there.borrow().contains(&(LIGHT, 5)));
    }
}

#[test]
fn what_a_server_makes_of_rights_after_a_deleted_account_has_changed_them_is_its_own() {
    let (read, write) = (AccessRights::READ, AccessRights::WRITE);
    let rights = Rights::new(LIGHT, 0, 101).grant(101, read).grant(102, read);
    // Another right for the server, and another owner.
    let more = rights.clone().grant(101, write);
    let mut given = rights.clone();
    given.owner = 103;
    let stays = Rights::new(LIGHT, 0, 102)
        .grant(101, write)
        .grant(102, read);
    let owned = Rights::new(LIGHT, 0, 103).grant(102, read);
    for (made, expected) in [(more, stays), (given, owned)] {
        let [(mut setup, _, _), _] = both(&[(0, rights.clone())]);
        assert_eq!(setup.delete("/0/1"), ResponseType::Deleted);
        setup.write_server(1, 101);
        access(&mut setup).insert(0, made);
        assert_eq!(done(setup), [expected]);
    }
}

#[test]
fn a_bootstrap_server_can_write_again_what_has_gone_with_an_account() {
    let read = AccessRights::READ;
    let rights = Rights::new(LIGHT, 0, 101).grant(101, read).grant(102, read);
    let [(mut setup, _, _), _] = both(&[(0, rights.clone())]);
    assert_eq!(setup.delete("/0/1"), ResponseType::Deleted);
    setup.write_server(1, 101);
    let nodes = acl_nodes(0, &BTreeMap::from([(101, 1), (102, 1)]));
    assert_eq!(setup.write("/2/0/2", &nodes), ResponseType::Changed);
    let owner = [Node::new(Path::Resource(2, 0, 3), 101.into())];
    assert_eq!(setup.write("/2/0/3", &owner), ResponseType::Changed);
    assert_eq!(done(setup), [rights]);
}

#[test]
fn a_part_of_rights_that_have_gone_with_an_account_is_not_enough() {
    let rights = [
        (0, Rights::new(LIGHT, 0, 101)),
        (1, Rights::new(DEVICE, 0, 102)),
    ];
    let [(mut setup, _, _), _] = both(&rights);
    assert_eq!(setup.delete("/0/1"), ResponseType::Deleted);
    let owner = [Node::new(Path::Resource(2, 0, 3), 102.into())];
    assert_eq!(setup.write("/2/0/3", &owner), ResponseType::Changed);
    setup.refused_as(Inconsistency::Object(2));
}

#[test]
fn rights_that_have_got_the_id_of_others_do_not_go_when_the_account_is_deleted_again() {
    let read = AccessRights::READ;
    let rights = [
        (0, Rights::new(LIGHT, 0, 101)),
        (1, Rights::new(DEVICE, 0, 102)),
    ];
    let [(mut setup, _, _), _] = both(&rights);
    assert_eq!(setup.delete("/0/1"), ResponseType::Deleted);
    let made = Rights::new(LIGHT, 1, 102).grant(101, read);
    access(&mut setup).insert(0, made);
    setup.write_server(1, 101);
    assert_eq!(setup.delete("/0/1"), ResponseType::Deleted);
    let expected = [Rights::new(LIGHT, 1, 102), rights[1].1.clone()];
    assert_eq!(done(setup), expected);
}

/// The specification has these deleted too.
#[test]
fn the_rights_of_others_stay_though_only_a_deleted_server_could_get_to_them() {
    let others = Rights::new(LIGHT, 0, NOBODY).grant(102, AccessRights::READ);
    for (mut setup, _, _) in both(&[(0, others.clone()), (1, Rights::new(2, 0, 101))]) {
        assert_eq!(setup.delete("/0/1"), ResponseType::Deleted);
        assert_eq!(done(setup), slice::from_ref(&others));
    }
}

#[test]
fn a_right_that_is_taken_away_during_a_bootstrap_does_not_come_back() {
    let read = AccessRights::READ;
    let rights = Rights::new(LIGHT, 0, 102).grant(101, read).grant(103, read);
    // The bootstrap server writes nothing of these rights, or only the owner.
    for is_written in [false, true] {
        for (mut setup, _, is_protected) in both(&[(0, rights.clone())]) {
            if is_written {
                let owner = [Node::new(Path::Resource(2, 0, 3), 102.into())];
                assert_eq!(setup.write("/2/0/3", &owner), ResponseType::Changed);
            }
            assert_eq!(setup.delete("/0/1"), ResponseType::Deleted);
            let left = Rights::new(LIGHT, 0, 102).grant(101, read);
            access(&mut setup).insert(0, left.clone());
            setup.write_server(1, 101);
            let expected = match is_protected {
                true => left,
                false => Rights::new(LIGHT, 0, 102),
            };
            assert_eq!(done(setup), [expected]);
        }
    }
}

#[test]
fn rights_that_a_server_has_got_meanwhile_are_not_the_last_to_go() {
    // Each of these would take away what has the same ID.
    for path in ["/2/0", "/0/1"] {
        for (mut setup, _, _) in both(&[(0, Rights::new(LIGHT, 0, 101))]) {
            assert_eq!(setup.delete(path), ResponseType::Deleted);
            let new = Rights::new(LIGHT, 1, 102);
            access(&mut setup).insert(0, new.clone());
            match path {
                "/2/0" => setup.refused_as(Inconsistency::AccessControl),
                _ => assert_eq!(done(setup), [new]),
            }
        }
    }
}

#[test]
fn the_next_owner_is_who_may_write_and_delete() {
    let (read, write, delete) = (
        AccessRights::READ,
        AccessRights::WRITE,
        AccessRights::DELETE,
    );
    let cases = [
        (delete, write | delete, 103),
        (write, write | delete, 103),
        // Each of these counts by itself, and no other right does.
        (read, delete, 103),
        (read, write, 103),
        (AccessRights::EXECUTE | read, delete, 103),
        // The same, and so the lowest.
        (write, delete, 102),
        (delete, write, 102),
    ];
    for (of_102, of_103, owner) in cases {
        let rights = Rights::new(LIGHT, 0, 101)
            .grant(102, of_102)
            .grant(103, of_103);
        for (mut setup, _, _) in both(&[(0, rights.clone())]) {
            setup.write_server(3, 103);
            assert_eq!(setup.delete("/0/1"), ResponseType::Deleted);
            let mut expected = rights.clone();
            expected.owner = owner;
            assert_eq!(done(setup), [expected]);
        }
    }
}
