//! What becomes of the rights and the instances of a server that loses its account, in random
//! bootstraps, against a plain model of LwM2M Transport 1.1, section 5.2.5. The model has been
//! written from the text and from the list at the top of `bootstrap/rights.rs`, whose names of rules
//! it uses, and shares nothing with what it checks.
//!
//! It does each thing when it comes, to what there is to be then, and never again: "when the Delete
//! operation is sent [...], the Client MUST execute the following procedure".

extern crate std;

use alloc::{collections::BTreeSet, rc::Rc};
use core::cell::RefCell;

use super::*;
use crate::objects::{AccessControl, AccessControlInstance as Rights, AccessRights};

/// How many random bootstraps there are, one after another, in each test.
const SEEDS: u64 = 200;

const ALL: u16 = 0b1111;
const NOBODY: u16 = 65535;
const TO_CREATE: u16 = 65535;

/// Several, which can be configured. A server can have made each.
const LIGHT: u16 = 3311;
/// Several, of an application that has written nothing for a bootstrap server.
const LOCK: u16 = 3400;
/// Only one, which the device brings.
const CLOCK: u16 = 3500;
const DEVICE: u16 = 3;
const SERVER: u16 = 1;
const ACCESS_CONTROL: u16 = 2;
const OSCORE: u16 = 21;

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
    /// Whether it has no owner, as the bootstrap server has left it out. It is nobody then, until it is
    /// corrected.
    is_bad: bool,
    /// The resources that the bootstrap server has written, but for an owner that T4 has changed since.
    written: BTreeSet<u16>,
    /// Whether it has written any.
    is_touched: bool,
}

impl Entry {
    fn new(about: About, owner: u16, acl: BTreeMap<u16, u16>) -> Self {
        Self {
            about,
            acl,
            owner,
            is_bad: false,
            written: BTreeSet::new(),
            is_touched: false,
        }
    }

    fn write(&mut self, resources: impl IntoIterator<Item = u16>) {
        self.written.extend(resources);
        self.is_touched = true;
    }

    /// Core, section 8.2.1, in its order.
    fn access(&self, server: u16) -> u16 {
        if self.owner == server && !self.acl.contains_key(&server) {
            return ALL;
        }
        if let Some(own) = self.acl.get(&server) {
            return *own;
        }
        self.acl.get(&0).copied().unwrap_or(0)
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
    /// The Short Server IDs in the Server object.
    names: BTreeMap<u16, u16>,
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
    /// What the device has until the end.
    device: State,
    /// What it is to have.
    state: State,
    /// The instances of other objects that the bootstrap server has written.
    written: BTreeSet<About>,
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
            opens: None,
        }
    }

    fn can_be_changed(&self, object: u16) -> bool {
        object != LOCK || !self.protections.only_configurable
    }

    /// Core, section 6.1.7.6.
    fn delete_thing(&mut self, about: About) {
        if about.0 == ACCESS_CONTROL
            && let Some(entry) = self.state.entries.remove(&about.1)
            && entry.is_touched
        {
            self.opens = Some(false); // S2
        }
        self.state.things.remove(&about);
        if about.0 == SERVER {
            self.state.names.remove(&about.1);
        }
        self.written.remove(&about);
    }

    fn delete_all_rights(&mut self) {
        self.state.entries.clear();
        self.opens = Some(true);
    }

    fn delete_things(&mut self, object: impl Fn(u16) -> bool) {
        for about in self.state.things.clone() {
            if object(about.0) && self.can_be_changed(about.0) {
                self.delete_thing(about);
            }
        }
    }

    /// A Bootstrap-Delete of these accounts. Gives how many rights went as what others were about.
    fn delete_accounts(&mut self, instances: &[u16]) -> u32 {
        let gone = instances.iter();
        let gone: BTreeSet<_> = gone
            .filter_map(|instance| self.state.accounts.remove(instance))
            .collect();
        // Point 1.
        for (instance, server) in self.state.names.clone() {
            if gone.iter().any(|account| account.server == server) {
                self.delete_thing((SERVER, instance));
            }
        }
        if self.protections.keep_rights {
            return 0;
        }
        let left = self.state.servers();
        // The owners in the instances of Access Control: Core, section 8.1.2.2, "MUST only be managed by
        // the LwM2M Server declared as the "Access Control Owner" in it". Rights to create are managed
        // by the bootstrap server only (8.1.2.1).
        let managed = self.state.entries.iter();
        let managed = managed.filter(|(_, it)| it.owner != NOBODY && it.about.1 != TO_CREATE);
        let managers: BTreeMap<About, u16> = managed
            .map(|(id, entry)| ((ACCESS_CONTROL, *id), entry.owner))
            .collect();
        let mut lost = Vec::new();
        for (id, entry) in self.state.entries.clone() {
            // Points 2 and 3 are about what can be accessed by the server: any other stays.
            let manager = managers.get(&entry.about).copied();
            let can_access = |it: &&Account| {
                let is_manager = manager == Some(it.server);
                entry.about.0 != OSCORE && (entry.access(it.server) != 0 || is_manager)
            };
            let servers: Vec<Account> = gone.iter().filter(can_access).copied().collect();
            if servers.is_empty() {
                continue;
            }
            match unbootstrapped(&entry, manager, &servers, &left) {
                Ok(new) => drop(self.state.entries.insert(id, new)),
                // Point 2: "the Object Instance and the corresponding Access Control Object Instance
                // MUST be deleted".
                Err(owner) => {
                    self.state.entries.remove(&id);
                    if entry.is_touched {
                        self.opens = Some(false); // S2
                    }
                    lost.push((entry.about, owner));
                }
            }
        }
        // "If there is an Object Instance that can be accessed only by" the server is asked of all before
        // any is deleted (R9), and of each object there is, also of Access Control (R7).
        lost.retain(|(about, owner)| {
            // Core, section 6.1.7.5: what is written is to be there (W1), but for W3. Section 6.1.7.6:
            // the Device object cannot be deleted (R5).
            let is_kept = self.is_written(*about) && !owner.is_new;
            let stays = about.0 == DEVICE || !self.can_be_changed(about.0);
            !is_kept && !stays && !self.state.is_about(*about)
        });
        let before = self.state.entries.len();
        for (about, _) in lost {
            self.delete_thing(about);
        }
        (before - self.state.entries.len()) as u32
    }

    fn is_written(&self, about: About) -> bool {
        let entry = self.state.entries.get(&about.1);
        match about.0 {
            ACCESS_CONTROL => entry.is_some_and(|entry| !entry.written.is_empty()),
            _ => self.written.contains(&about),
        }
    }

    /// What there is after a Bootstrap-Finish, or `None` when it is refused.
    fn finish(&self) -> Option<State> {
        let mut end = self.state.clone();
        let accounts = end.accounts.iter();
        let is_paired = accounts
            .map(|(id, account)| (id, &account.server))
            .eq(&end.names);
        if end.accounts.is_empty() || !is_paired || end.entries.values().any(|it| it.is_bad) {
            return None;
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
                change_owner(&mut entry, None, &left);
            }
            end.entries.insert(id, entry);
        }
        for about in lost {
            if about.0 == LIGHT && !self.written.contains(&about) && !end.is_about(about) {
                end.things.remove(&about);
            }
        }
        // Nobody could tell which of two about the same counts.
        let abouts: BTreeSet<_> = end.entries.values().map(|entry| entry.about).collect();
        // S2.
        let had_none = self.device.entries.is_empty();
        let may_open = opens.unwrap_or(!self.protections.keep_rights || had_none);
        let is_open = end.entries.is_empty();
        (abouts.len() == end.entries.len() && (!is_open || may_open)).then_some(end)
    }
}

/// Transport, section 5.2.5, for rights by which these `servers` can access something and have no
/// account any more. When point 2 has them go, the account of their owner is the error.
fn unbootstrapped(
    entry: &Entry,
    manager: Option<u16>,
    servers: &[Account],
    left: &BTreeSet<u16>,
) -> Result<Entry, Account> {
    // Core, section 6.1.7.5: "the Client MUST write the values included in the payload" (W1). That is not
    // for an account that is itself written and deleted (W3).
    let is_kept = |is_written: bool, account: &Account| is_written && !account.is_new;
    let owner = servers.iter().find(|it| it.server == entry.owner);
    let stays_owner = owner.is_some_and(|owner| is_kept(entry.written.contains(&3), owner));

    // Point 3: "The ACL Resource Instance for the LwM2M Server [...] MUST be deleted."
    let mut new = entry.clone();
    for account in servers {
        let is_own = stays_owner && account.server == entry.owner; // W2
        if !is_own && !is_kept(entry.written.contains(&2), account) {
            new.acl.remove(&account.server);
        }
    }
    let Some(owner) = owner.filter(|_| !stays_owner) else {
        return Ok(new);
    };

    // Point 2: "the LwM2M Server is Access Control Owner and the LwM2M Server can access the Object
    // Instance only". The right to create is about no instance (R3).
    // Who manages an instance of Access Control can access it too, but not one that goes as well.
    let is_managed = manager.is_some_and(|it| servers.iter().all(|gone| gone.server != it));
    let is_only_its = new.acl.values().all(|bits| *bits == 0) && !is_managed;
    if is_only_its && !is_kept(!entry.written.is_empty(), owner) && entry.about.1 != TO_CREATE {
        return Err(*owner);
    }
    change_owner(&mut new, manager, left);
    Ok(new)
}

/// Point 3: "the Access Control Owner MUST be changed to another LwM2M Server", who "has highest sum of
/// each number assigned to an access right (Write: 1, Delete: 1)". Without any it is R3 or R4.
fn change_owner(entry: &mut Entry, manager: Option<u16>, servers: &BTreeSet<u16>) {
    let mut highest = 0;
    let mut owner = (NOBODY, 0);
    for server in servers.iter().filter(|_| entry.about.1 != TO_CREATE) {
        // Who manages it reads and writes it.
        let managing = if manager == Some(*server) { 0b11 } else { 0 };
        let rights = entry.access(*server) | managing;
        let sum = 1 + (rights >> 1 & 1) + (rights >> 3 & 1);
        if rights != 0 && sum > highest {
            (highest, owner) = (sum, (*server, rights));
        }
    }
    entry.owner = owner.0;
    entry.written.remove(&3);
    if owner.0 != NOBODY {
        entry.acl.entry(owner.0).or_insert(owner.1);
    }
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
        101 + self.below(4)
    }

    fn acl(&mut self, about: About) -> BTreeMap<u16, u16> {
        let mut acl = BTreeMap::new();
        for server in [0, 101, 102, 103, 104] {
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
        match self.below(16) {
            0 => (CLOCK, 0),
            1 => (DEVICE, 0),
            2 => (LIGHT, TO_CREATE),
            3 | 4 => (SERVER, 1 + self.below(4)),
            5 | 12..16 => (ACCESS_CONTROL, self.below(6)),
            6 => (OSCORE, self.below(2)),
            7 | 8 => (LOCK, self.below(2)),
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
        // Rights to rights are often of one server only, so that they go with it.
        let acl = match about.0 {
            ACCESS_CONTROL if self.percent(60) => BTreeMap::new(),
            _ => self.acl(about),
        };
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
    /// Rights that went as what other rights were about.
    lost_rights: u32,
}

struct Run {
    setup: Setup,
    model: Model,
    there: There,
    dice: Dice,
    log: Vec<String>,
    is_small: bool,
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
            device.names.insert(instance, server);
            device.things.insert((SERVER, instance));
        }
        let all = [(LIGHT, 0), (LIGHT, 1), (LIGHT, 2), (LOCK, 0), (LOCK, 1)];
        device
            .things
            .extend(all.into_iter().filter(|_| dice.percent(70)));
        device.things.insert((CLOCK, 0));
        let mut access = AccessControl::default();
        // Some have only rights and those to them, so that the last ones go.
        let is_small = dice.percent(30);
        for id in 0..dice.below(7) {
            let mut entry = dice.entry();
            if is_small {
                entry = match id {
                    0 => {
                        let owner = if dice.percent(60) { NOBODY } else { 101 };
                        Entry::new((LIGHT, 0), owner, BTreeMap::from([(102, 1)]))
                    }
                    // The owner has all, or is refused everything.
                    2 => {
                        let refused = dice.percent(25).then_some((101, 0));
                        Entry::new((ACCESS_CONTROL, 0), 101, refused.into_iter().collect())
                    }
                    _ => continue,
                };
            }
            // Some ID is free between others.
            if id != 1 && !device.is_about(entry.about) {
                access.instances.insert(id, entry.rights());
                device.entries.insert(id, entry);
            }
        }
        let there: There = Rc::new(RefCell::new(
            device
                .things
                .iter()
                .copied()
                .filter(|it| it.0 != SERVER)
                .collect(),
        ));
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
            is_small,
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
        for object in [LIGHT, LOCK, CLOCK, SERVER] {
            let things = state.things.iter().filter(|it| it.0 == object);
            let things: Vec<_> = things.map(|(_, instance)| *instance).collect();
            assert_eq!(shown(&mut self.setup, object), things, "/{object}");
        }
        if entries.is_empty() {
            return;
        }
        // Also what they say.
        let format = DataFormat::SenmlCbor;
        let answer = self.setup.get("/2", format.content_format());
        let kind = |_, _| Some(ValueType::Integer);
        let path = Path::Object(ACCESS_CONTROL);
        let read = format.decode(path, &answer.payload, DecodeOptions::default(), kind);
        let read: BTreeSet<_> = read.unwrap().into_iter().map(|it| numbers(&it)).collect();
        let mut expected = BTreeSet::new();
        for (id, entry) in &self.model.state.entries {
            let mut of = vec![
                (0, entry.about.0.into()),
                (1, entry.about.1.into()),
                (3, entry.owner.into()),
            ];
            if entry.is_bad {
                of.pop();
            }
            expected.extend(
                of.into_iter()
                    .map(|(it, value)| (Path::Resource(2, *id, it), value)),
            );
            let acl = entry.acl.iter();
            expected.extend(acl.map(|(server, bits)| {
                (Path::ResourceInstance(2, *id, 2, *server), i64::from(*bits))
            }));
        }
        assert_eq!(read, expected);
    }

    fn step(&mut self, happened: &mut Happened) {
        self.look();
        let state = &self.model.state;
        let ids: Vec<u16> = state.entries.keys().copied().collect();
        let accounts: Vec<u16> = state.accounts.keys().copied().collect();
        match self.dice.below(22) {
            0..4 => {
                if let Some(instance) = self.dice.pick(&accounts) {
                    assert!(self.delete(&format!("/0/{instance}")));
                    happened.lost_rights += self.model.delete_accounts(&[instance]);
                    happened.unbootstrapped += 1;
                }
            }
            4 => {
                assert!(self.delete("/0"));
                happened.lost_rights += self.model.delete_accounts(&accounts);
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
                    self.model.state.entries.remove(&id);
                }
            }
            9..13 => self.write_account(),
            13 | 14 => self.write_entry(),
            15 => self.write_part(&ids, &[0, 1, 2, 2, 2, 3, 3]),
            16 => self.write_thing(),
            19 => self.delete_who_has_rights_to_rights(happened),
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

    /// Deletes the account of a server that has rights to others, of which some are written, and at times
    /// the account too.
    fn delete_who_has_rights_to_rights(&mut self, happened: &mut Happened) {
        let state = &self.model.state;
        let accounts = state.accounts.iter();
        let accounts: BTreeMap<_, _> = accounts.map(|(id, it)| (it.server, *id)).collect();
        let to_rights = state.entries.values().filter_map(|entry| {
            let is_there = state.entries.contains_key(&entry.about.1);
            let account = accounts.get(&entry.owner)?;
            (entry.about.0 == ACCESS_CONTROL && is_there).then_some((*account, entry.about.1))
        });
        let to_rights: Vec<_> = to_rights.collect();
        let Some((account, id)) = self.dice.pick(&to_rights) else {
            return;
        };
        if self.dice.percent(70) {
            self.write_part(&[id], &[2, 2, 2, 0, 3]);
        }
        if self.dice.percent(50) {
            let server = self.model.state.accounts[&account].server;
            self.write_account_of(server, account);
        }
        assert!(self.delete(&format!("/0/{account}")));
        happened.lost_rights += self.model.delete_accounts(&[account]);
        happened.unbootstrapped += 1;
        if self.dice.percent(50) {
            self.write_account();
            self.finish(happened);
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
        self.write_account_of(server, instance);
    }

    fn write_account_of(&mut self, server: u16, instance: u16) {
        self.note(|_| format!("account {server} as {instance}"));
        self.setup.write_server(instance, server.into());
        let is_new = true;
        let account = Account { server, is_new };
        let state = &mut self.model.state;
        state.accounts.insert(instance, account);
        state.names.insert(instance, server);
        state.things.insert((SERVER, instance));
        self.model.written.insert((SERVER, instance));
    }

    fn write_entry(&mut self) {
        let mut entry = self.dice.entry();
        entry.is_bad = self.dice.percent(10);
        if entry.is_bad {
            entry.owner = NOBODY;
        }
        entry.write(0..4);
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
        if entry.is_bad {
            nodes.pop();
        }
        nodes.extend(acl_nodes(id, &entry.acl));
        let written = self.setup.write(&format!("/2/{id}"), &nodes);
        assert_eq!(written, ResponseType::Changed);
        self.wrote_rights(id, entry);
    }

    fn wrote_rights(&mut self, id: u16, entry: Entry) {
        self.model.state.entries.insert(id, entry);
        if self.model.opens == Some(true) {
            self.model.opens = None;
        }
    }

    /// One of these resources.
    fn write_part(&mut self, ids: &[u16], resources: &[u16]) {
        let Some(id) = self.dice.pick(ids) else {
            return;
        };
        let mut entry = self.model.state.entries[&id].clone();
        let resource = self.dice.pick(resources).unwrap();
        let about = self.dice.about();
        let value = match resource {
            0 => {
                entry.about.0 = about.0;
                about.0.into()
            }
            1 => {
                entry.about.1 = about.1;
                about.1.into()
            }
            2 => {
                entry.acl = self.dice.acl(entry.about);
                0
            }
            _ => {
                entry.is_bad = false;
                entry.owner = self.dice.server();
                entry.owner.into()
            }
        };
        let nodes = match resource {
            2 => acl_nodes(id, &entry.acl),
            _ => vec![Node::new(Path::Resource(2, id, resource), i64::into(value))],
        };
        entry.write([resource]);
        self.note(|_| format!("part {id}/{resource} {entry:?}"));
        let written = self.setup.write(&format!("/2/{id}/{resource}"), &nodes);
        assert_eq!(written, ResponseType::Changed);
        self.wrote_rights(id, entry);
    }

    fn write_thing(&mut self) {
        let about @ (object, instance) = self.dice.about();
        let is_ours = matches!(object, DEVICE | SERVER | ACCESS_CONTROL | OSCORE);
        if is_ours || instance == TO_CREATE || !self.model.can_be_changed(object) {
            return;
        }
        self.note(|_| format!("write {about:?}"));
        let node = Node::new(Path::Resource(object, instance, 0), 1.into());
        let written = self.setup.write(&format!("/{object}/{instance}"), &[node]);
        assert_eq!(written, ResponseType::Changed);
        self.model.state.things.insert(about);
        self.model.written.insert(about);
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
        let mut things = end.things.clone();
        things.retain(|about| about.0 != SERVER);
        assert_eq!(*self.there.borrow(), things);
        let there = self.setup.server.accounts.iter();
        let there = there.map(|(id, account)| (id, &account.short_server_id));
        assert!(there.eq(&end.names));
        self.setup.event();
        if !is_done {
            happened.refused += 1;
            return;
        }
        happened.finished += 1;
        happened.opened += u32::from(end.entries.is_empty());
        // The next one begins with what there is now.
        self.model = Model::begin(end, self.model.protections);
        again(&mut self.setup);
    }
}

/// Begins another bootstrap.
fn again(setup: &mut Setup) {
    setup.start().unwrap();
    let request = setup.sent();
    setup.receive(&reply(&request, ResponseType::Changed));
    assert_eq!(setup.event(), Event::Started);
}

fn numbers(node: &Node) -> (Path, i64) {
    match node.value {
        Value::Integer(value) => (node.path, value),
        _ => panic!("{node:?}"),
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

/// Gives how many rights went as what others were about.
fn check(protections: Protections) -> u32 {
    let mut happened = Happened::default();
    for seed in 0..SEEDS {
        let mut run = Run::new(seed, protections);
        if run.is_small {
            run.delete_who_has_rights_to_rights(&mut happened);
        }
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
        lost_rights,
    } = happened;
    let least = [finished, refused, opened, unbootstrapped];
    assert!(least.iter().all(|count| *count > 5), "{happened:?}");
    lost_rights
}

#[test]
fn what_an_account_takes_with_it_is_what_the_text_says() {
    let lost_rights = check(Protections {
        keep_rights: false,
        only_configurable: false,
    });
    assert!(lost_rights > 5, "{lost_rights}");
}

#[test]
fn what_an_account_takes_with_it_waits_for_the_end_with_the_protections() {
    for only_configurable in [false, true] {
        let lost_rights = check(Protections {
            keep_rights: true,
            only_configurable,
        });
        assert_eq!(lost_rights, 0);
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
fn the_rights_of_others_go_with_the_only_server_that_could_get_to_them_unless_they_are_kept() {
    let others = Rights::new(LIGHT, 0, NOBODY).grant(102, AccessRights::READ);
    let more = Rights::new(DEVICE, 0, 102);
    let rights = [
        (0, others.clone()),
        (1, Rights::new(ACCESS_CONTROL, 0, 101)),
        (2, more.clone()),
    ];
    for (mut setup, there, is_protected) in both(&rights) {
        assert_eq!(setup.delete("/0/1"), ResponseType::Deleted);
        let expected = match is_protected {
            true => vec![others.clone(), more.clone()],
            false => vec![more.clone()],
        };
        assert_eq!(done(setup), expected);
        // What they were about was not only for the server that is gone.
        assert!(there.borrow().contains(&(LIGHT, 0)));
    }
}

#[test]
fn the_last_rights_can_go_as_what_a_deleted_server_had_rights_to_unless_they_are_kept() {
    let others = Rights::new(LIGHT, 0, NOBODY).grant(102, AccessRights::READ);
    let rights = [
        (0, others.clone()),
        (1, Rights::new(ACCESS_CONTROL, 0, 101)),
    ];
    for (mut setup, _, is_protected) in both(&rights) {
        assert_eq!(setup.delete("/0/1"), ResponseType::Deleted);
        let expected = if is_protected {
            slice::from_ref(&others)
        } else {
            &[]
        };
        assert_eq!(done(setup), expected);
    }
}

#[test]
fn rights_to_rights_that_another_server_can_get_to_as_well_only_change_their_owner() {
    let others = Rights::new(LIGHT, 0, 102);
    let shared = Rights::new(ACCESS_CONTROL, 0, 101).grant(102, AccessRights::READ);
    for (mut setup, _, _) in both(&[(0, others.clone()), (1, shared.clone())]) {
        assert_eq!(setup.delete("/0/1"), ResponseType::Deleted);
        let mut shared = shared.clone();
        shared.owner = 102;
        assert_eq!(done(setup), [others.clone(), shared]);
    }
}

/// What rights are about: other rights, by their place in the list, or something else.
#[derive(Clone, Copy)]
enum Of {
    Rights(usize),
    Thing(u16),
}

/// Each order of the numbers below this.
fn orders(count: u16) -> Vec<Vec<u16>> {
    let Some(last) = count.checked_sub(1) else {
        return vec![vec![]];
    };
    let with_last = orders(last).into_iter().flat_map(|order| {
        (0..=order.len()).map(move |place| {
            let mut order = order.clone();
            order.insert(place, last);
            order
        })
    });
    with_last.collect()
}

#[test]
fn rights_to_rights_go_in_a_chain_whatever_their_ids_are() {
    use Of::{Rights as Entry, Thing};
    // What each is about, its owner, and the owner when the account of 101 has gone, if it is there
    // then. Server 102 can read what nobody owns. Then whether the light stays.
    type Case<'a> = (&'a [(Of, u16, Option<u16>)], bool);
    let device = (Thing(DEVICE), 102, Some(102));
    let light = (Thing(LIGHT), 102, Some(102));
    let cases: [Case<'_>; 11] = [
        // Of 101 are the first two. So the second and the third go, and the fourth is not about it.
        (
            &[
                (Entry(1), 101, None),
                (Entry(2), 101, None),
                (Entry(3), NOBODY, None),
                light,
            ],
            true,
        ),
        // All are, and so all goes.
        (
            &[
                (Entry(1), 101, None),
                (Entry(2), 101, None),
                (Thing(LIGHT), 101, None),
                device,
            ],
            false,
        ),
        // What the second is about is not asked again once it is gone.
        (
            &[
                (Entry(1), 101, None),
                (Entry(2), NOBODY, None),
                (Thing(LIGHT), 101, None),
                device,
            ],
            false,
        ),
        (
            &[
                (Entry(1), 102, Some(102)),
                (Entry(2), 101, None),
                (Thing(LIGHT), NOBODY, None),
                device,
            ],
            true,
        ),
        // The owner in the third can get to that, and so owns the rights to it next. In the second it is
        // 101 when the account goes.
        (
            &[(Entry(1), 101, None), (Entry(2), 101, None), light, device],
            true,
        ),
        (
            &[
                (Entry(1), 102, Some(102)),
                (Entry(2), 101, Some(102)),
                light,
            ],
            true,
        ),
        // About each other.
        (&[(Entry(1), 101, None), (Entry(0), 101, None), light], true),
        (
            &[(Entry(1), 101, None), (Entry(0), NOBODY, None), light],
            true,
        ),
        (
            &[
                (Entry(1), 101, Some(102)),
                (Entry(0), 102, Some(102)),
                light,
            ],
            true,
        ),
        // About themselves.
        (
            &[(Entry(0), 101, None), (Entry(1), 102, Some(102)), light],
            true,
        ),
        // Server 102 could get to the light too when the account went, by what goes only then.
        (
            &[
                (Entry(1), 101, None),
                (Thing(LIGHT), NOBODY, None),
                (Thing(LIGHT), 101, None),
                device,
            ],
            true,
        ),
    ];
    let read = AccessRights::READ;
    for (case, (entries, light_stays)) in cases.iter().enumerate() {
        for ids in orders(entries.len() as u16) {
            let mut rights = BTreeMap::new();
            let mut expected = BTreeMap::new();
            for ((of, owner, next), id) in entries.iter().zip(&ids) {
                let about = match *of {
                    Entry(place) => (ACCESS_CONTROL, ids[place]),
                    Thing(object) => (object, 0),
                };
                let mut entry = Rights::new(about.0, about.1, *owner);
                if *owner == NOBODY {
                    entry = entry.grant(102, read);
                }
                rights.insert(*id, entry.clone());
                if let Some(next) = next {
                    if next != owner {
                        entry.owner = *next;
                        entry = entry.grant(*next, read | AccessRights::WRITE);
                    }
                    expected.insert(*id, entry);
                }
            }
            let list: Vec<_> = rights.into_iter().collect();
            let [(mut setup, there, _), _] = both(&list);
            assert_eq!(setup.delete("/0/1"), ResponseType::Deleted);
            assert_eq!(setup.finish(), ResponseType::Changed);
            assert_eq!(*access(&mut setup), expected, "case {case}, {ids:?}");
            let has_light = there.borrow().contains(&(LIGHT, 0));
            assert_eq!(has_light, *light_stays, "case {case}, {ids:?}");
        }
    }
}

#[test]
fn the_last_rights_stay_when_another_server_owns_them_whoever_had_rights_to_them() {
    // Also when that one has no account (R1).
    for owner in [102, 104] {
        let others = Rights::new(LIGHT, 0, owner);
        let to_them = Rights::new(ACCESS_CONTROL, 0, 101);
        for (mut setup, there, is_protected) in both(&[(0, others.clone()), (1, to_them)]) {
            assert_eq!(setup.delete("/0/1"), ResponseType::Deleted);
            let both = AccessRights::READ | AccessRights::WRITE;
            let next = match owner {
                102 => Rights::new(ACCESS_CONTROL, 0, 102).grant(102, both),
                _ => Rights::new(ACCESS_CONTROL, 0, NOBODY),
            };
            let mut expected = vec![others.clone()];
            expected.extend((!is_protected).then_some(next));
            assert_eq!(done(setup), expected);
            assert!(there.borrow().contains(&(LIGHT, 0)));
        }
    }
}

/// The rights, and whether the light is there, after these Deletes on a device that has an account of 103
/// too, and a new account.
fn after(rights: &[(u16, Rights)], paths: &[&str]) -> (BTreeMap<u16, Rights>, bool) {
    let [(mut setup, there, _), _] = both(rights);
    setup.write_server(3, 103);
    for path in paths {
        assert_eq!(setup.delete(path), ResponseType::Deleted);
    }
    setup.write_server(5, 105);
    assert_eq!(setup.finish(), ResponseType::Changed);
    let has_light = there.borrow().contains(&(LIGHT, 0));
    (access(&mut setup).clone(), has_light)
}

const ORDERS: [&[&str]; 3] = [&["/0/1", "/0/2"], &["/0/2", "/0/1"], &["/0"]];

#[test]
fn rights_and_those_to_them_go_with_both_accounts_in_whatever_order_these_are_deleted() {
    let rights = [
        (0, Rights::new(LIGHT, 0, 102)),
        (1, Rights::new(ACCESS_CONTROL, 0, 101)),
    ];
    for paths in ORDERS {
        assert_eq!(after(&rights, paths), (BTreeMap::new(), false), "{paths:?}");
    }
}

/// The first Delete changes who can get to what the second is about.
#[test]
fn the_order_of_the_deletes_counts_where_the_text_has_the_first_change_who_has_access() {
    let read = AccessRights::READ;
    let to_them = (1, Rights::new(ACCESS_CONTROL, 0, 101));
    // Server 102 can still get to the light when 101 goes, and not when it has gone before.
    let rights = [
        (0, Rights::new(LIGHT, 0, 101).grant(102, read)),
        to_them.clone(),
    ];
    let has_light = ORDERS.map(|paths| after(&rights, paths).1);
    assert_eq!(has_light, [true, false, false]);

    // When 101 goes first, 102 owns both and takes both along. When 102 does, 103 owns the first, and
    // then the second too.
    let rights = [(0, Rights::new(LIGHT, 0, 102).grant(103, read)), to_them];
    let [first, second] = [ORDERS[0], ORDERS[1]].map(|paths| after(&rights, paths));
    assert_eq!(first, (BTreeMap::new(), true));
    let of_103 = [
        (0, Rights::new(LIGHT, 0, 103).grant(103, read)),
        (
            1,
            Rights::new(ACCESS_CONTROL, 0, 103).grant(103, read | AccessRights::WRITE),
        ),
    ];
    assert_eq!(second, (of_103.into(), true));
}

#[test]
fn rights_that_were_written_stay_when_only_a_deleted_server_could_get_to_them() {
    let others = Rights::new(LIGHT, 0, NOBODY).grant(102, AccessRights::READ);
    let rights = [
        (0, others.clone()),
        (1, Rights::new(ACCESS_CONTROL, 0, 101)),
    ];
    for (mut setup, _, _) in both(&rights) {
        let nodes = acl_nodes(0, &BTreeMap::from([(103, 1)]));
        assert_eq!(setup.write("/2/0/2", &nodes), ResponseType::Changed);
        assert_eq!(setup.delete("/0/1"), ResponseType::Deleted);
        let written = Rights::new(LIGHT, 0, NOBODY).grant(103, AccessRights::READ);
        assert_eq!(done(setup), [written]);
    }
}

#[test]
fn rights_that_only_changed_with_the_accounts_are_not_taken_for_written_ones() {
    let shared = Rights::new(LIGHT, 0, 101).grant(102, AccessRights::READ);
    let more = Rights::new(DEVICE, 0, 102);
    // Its own change is made before the others are looked at, or after.
    for (id, other) in [(0, 1), (1, 0)] {
        let mut rights = [
            (id, shared.clone()),
            (other, Rights::new(ACCESS_CONTROL, id, 101)),
            (2, more.clone()),
        ];
        rights.sort_by_key(|(id, _)| *id);
        let [(mut setup, there, _), _] = both(&rights);
        assert_eq!(setup.delete("/0/1"), ResponseType::Deleted);
        assert_eq!(done(setup), slice::from_ref(&more));
        assert!(there.borrow().contains(&(LIGHT, 0)));
    }
}

#[test]
fn written_rights_that_go_with_an_account_that_was_written_too_do_not_leave_the_device_open() {
    let rights = [
        (0, Rights::new(LIGHT, 0, NOBODY)),
        (
            1,
            Rights::new(ACCESS_CONTROL, 0, 101).grant(103, AccessRights::READ),
        ),
    ];
    for is_written in [false, true] {
        let [(mut setup, _, _), _] = both(&rights);
        if is_written {
            let nodes = acl_nodes(0, &BTreeMap::from([(102, 1)]));
            assert_eq!(setup.write("/2/0/2", &nodes), ResponseType::Changed);
        }
        // The new server becomes the owner of the second, which the bootstrap server has not written.
        setup.write_server(3, 103);
        assert_eq!(setup.delete("/0/1"), ResponseType::Deleted);
        assert_eq!(shown(&mut setup, ACCESS_CONTROL), [0, 1]);
        assert_eq!(setup.delete("/0/3"), ResponseType::Deleted);
        assert!(shown(&mut setup, ACCESS_CONTROL).is_empty());
        if is_written {
            setup.refused_as(Inconsistency::AccessControl);
            assert_eq!(setup.delete("/2"), ResponseType::Deleted);
        }
        assert_eq!(done(setup), []);
    }
}

#[test]
fn rights_to_rights_stay_behind_when_their_server_is_replaced_without_a_delete() {
    let others = Rights::new(LIGHT, 0, 102);
    let rights = [
        (0, others.clone()),
        (1, Rights::new(ACCESS_CONTROL, 0, 101)),
    ];
    for (mut setup, _, _) in both(&rights) {
        setup.write_server(1, 103);
        assert_eq!(done(setup), slice::from_ref(&others));
    }
}

#[test]
fn rights_in_an_object_of_the_application_stay_with_what_only_a_deleted_server_could_get_to() {
    let rights = [
        (
            0,
            Rights::new(LIGHT, 0, NOBODY).grant(102, AccessRights::READ),
        ),
        (1, Rights::new(ACCESS_CONTROL, 0, 101)),
    ];
    let values = rights.map(|(id, rights)| (id, rights.values()));
    for (mut setup, there, _) in both(&[]) {
        // It says nothing of being ours, and has these.
        setup.more.remove(0);
        setup.access = Some(super::AccessControl(values.clone().into()));
        assert_eq!(setup.delete("/0/1"), ResponseType::Deleted);
        assert_eq!(setup.finish(), ResponseType::Changed);
        assert_eq!(setup.access.unwrap().0, BTreeMap::from(values.clone()));
        assert!(there.borrow().contains(&(LIGHT, 0)));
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

/// One of the numbers of rights: 0 and 1 are what they are about, and 3 is the owner.
fn number(id: u16, resource: u16, value: i64) -> Node {
    Node::new(Path::Resource(2, id, resource), value.into())
}

fn rights(about: About, owner: u16, own: &[u16]) -> Rights {
    let rights = Rights::new(about.0, about.1, owner);
    let own = own.iter();
    own.fold(rights, |rights, it| rights.grant(*it, AccessRights::READ))
}

#[test]
fn an_owner_by_the_default_gets_no_more_when_its_account_was_written_again_before() {
    let [(mut setup, _, _), _] = both(&[(0, rights((LIGHT, 0), 101, &[0, 102, 103]))]);
    setup.write_server(3, 103);
    assert_eq!(setup.finish(), ResponseType::Changed);
    setup.event();
    again(&mut setup);
    assert_eq!(setup.delete("/0/3"), ResponseType::Deleted);
    setup.write_server(3, 103);
    setup.write_server(2, 104);
    assert_eq!(setup.delete("/0/1"), ResponseType::Deleted);
    setup.write_server(1, 101);
    assert_eq!(done(setup), [rights((LIGHT, 0), 103, &[0, 103])]);
}

#[test]
fn an_owner_that_the_text_has_put_there_twice_gets_no_more() {
    let all = AccessRights::from_bits(ALL);
    let of_101 = rights((LIGHT, 0), 101, &[0]).grant(102, all);
    let [(mut setup, _, _), _] = both(&[(0, of_101)]);
    for _ in 0..2 {
        for (path, instance, server) in [("/0/2", 2, 102), ("/0/1", 1, 101)] {
            assert_eq!(setup.delete(path), ResponseType::Deleted);
            setup.write_server(instance, server);
        }
    }
    assert_eq!(done(setup), [rights((LIGHT, 0), 102, &[0, 102])]);
}

#[test]
fn what_the_rights_are_about_can_be_changed_after_a_deleted_account_has_changed_them() {
    let [(mut setup, _, _), _] = both(&[(0, rights((LIGHT, 0), 101, &[101, 102]))]);
    assert_eq!(setup.delete("/0/1"), ResponseType::Deleted);
    setup.write_server(1, 101);
    let instance = [number(0, 1, 1)];
    assert_eq!(setup.write("/2/0/1", &instance), ResponseType::Changed);
    assert_eq!(done(setup), [rights((LIGHT, 1), 102, &[102])]);
}

#[test]
fn rights_without_an_owner_can_be_corrected() {
    for is_written_first in [false, true] {
        let [(mut setup, _, _), _] = both(&[(0, rights((LIGHT, 0), 102, &[101]))]);
        // Without an owner.
        let right = Node::new(Path::ResourceInstance(2, 0, 2, 101), 1.into());
        let bad = [number(0, 0, LIGHT.into()), number(0, 1, 0), right];
        if is_written_first {
            assert_eq!(setup.write("/2/0", &bad), ResponseType::Changed);
        }
        assert_eq!(setup.delete("/0/1"), ResponseType::Deleted);
        setup.write_server(1, 101);
        if !is_written_first {
            let bad = &bad[..2];
            assert_eq!(setup.write("/2/0", bad), ResponseType::Changed);
        }
        assert_eq!(setup.finish(), ResponseType::NotAcceptable);
        let owner = [number(0, 3, 102)];
        assert_eq!(setup.write("/2/0/3", &owner), ResponseType::Changed);
        assert_eq!(setup.finish(), ResponseType::Changed);
        // What the bootstrap server has written stays (W1), and what was there went with the account.
        let own: &[u16] = if is_written_first { &[101] } else { &[] };
        let there: Vec<_> = access(&mut setup).values().cloned().collect();
        assert_eq!(there, [rights((LIGHT, 0), 102, own)]);
    }
}

#[test]
fn what_only_a_deleted_server_could_get_to_stays_when_there_are_new_rights_to_it() {
    let [(mut setup, there, _), _] = both(&[(0, rights((LIGHT, 0), 101, &[]))]);
    let new = [
        number(7, 0, LIGHT.into()),
        number(7, 1, 0),
        number(7, 3, 102),
    ];
    assert_eq!(setup.write("/2/7", &new), ResponseType::Changed);
    assert_eq!(setup.delete("/0/1"), ResponseType::Deleted);
    assert_eq!(done(setup), [rights((LIGHT, 0), 102, &[])]);
    assert!(there.borrow().contains(&(LIGHT, 0)));
}

#[test]
fn rights_that_are_written_and_deleted_leave_nothing_to_others_that_get_their_id() {
    let other = rights((DEVICE, 0), 102, &[]);
    let [(mut setup, _, _), _] = both(&[(0, other.clone())]);
    let new = [
        number(1, 0, LIGHT.into()),
        number(1, 1, 0),
        number(1, 3, 101),
    ];
    assert_eq!(setup.write("/2/1", &new), ResponseType::Changed);
    assert_eq!(setup.delete("/2/1"), ResponseType::Deleted);
    // The bootstrap server has changed nothing now, so servers can make something.
    let until = setup.call(|bootstrap, _, _| bootstrap.holds_rights_until());
    assert_eq!(until, None);
    access(&mut setup).insert(1, rights((LIGHT, 0), 101, &[]));
    assert_eq!(setup.delete("/0/1"), ResponseType::Deleted);
    setup.write_server(1, 101);
    assert_eq!(done(setup), [other]);
}

/// The limit to how many rights an instance has is for what a peer writes (R4). LwM2M Transport 1.1,
/// section 5.2.5, point 3 has the client change the owner whatever there is.
#[test]
fn an_owner_that_the_text_puts_there_gets_its_rights_also_when_there_are_as_many_as_can_be_written()
{
    // Those of 16 servers without an account, and the default.
    let ids: Vec<u16> = [0].into_iter().chain(200..216).collect();
    let full = rights((LIGHT, 0), 101, &ids);
    for (mut setup, there, _) in both(&[(0, full.clone())]) {
        assert_eq!(setup.delete("/0/1"), ResponseType::Deleted);
        let mut with_heir = full.clone();
        with_heir.owner = 102;
        // What it had by the default.
        with_heir = with_heir.grant(102, AccessRights::READ);
        assert_eq!(with_heir.rights.len(), 18);
        assert_eq!(done(setup), [with_heir]);
        assert!(there.borrow().contains(&(LIGHT, 0)));
    }
}
