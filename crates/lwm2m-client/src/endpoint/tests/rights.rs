//! No server gets a right that nobody gave it, whatever the servers do while the bootstrap server
//! configures the device.

extern crate std;

use core::slice;

use lwm2m_core::coap::option_value;

use super::*;
use crate::{
    bootstrap::{Change, Inconsistency},
    objects::{
        AccessControl, AccessControlInstance as Rights, AccessRights, ConnectivityMonitoring,
        NetworkBearer,
    },
};

const PARTS: u16 = 3311;
/// An object of ours, whose only instance the device brings.
const NETWORK: About = (4, 0);
/// The instance that stands for the right to create one.
const NEW: u16 = u16::MAX;
const ALL: AccessRights = AccessRights::from_bits(0b1111);
const READ: AccessRights = AccessRights::READ;
/// How many the bootstrap server may write. One message has room for more.
const MAX_VALUES: usize = 80;

/// What an object was asked to do and does later.
#[derive(Clone, Copy, PartialEq)]
enum Act {
    Create(u16),
    Delete(u16),
}

/// An object with instances that servers create and delete, and that a bootstrap server configures.
#[derive(Default)]
pub(super) struct Parts {
    instances: BTreeSet<u16>,
    /// Whether it answers later.
    is_slow: bool,
    tickets: Vec<(Ticket, Act)>,
}

const DEFINITION: Definition<'static> = Definition::new(
    PARTS,
    &[Resource::read_write(
        0,
        lwm2m_core::data::ValueType::Integer,
    )],
)
.multiple()
.configurable();

impl Parts {
    fn does(&mut self, act: Act) {
        match act {
            Act::Create(instance) => self.instances.insert(instance),
            Act::Delete(instance) => self.instances.remove(&instance),
        };
    }

    fn asked(&mut self, act: Act, request: &mut Request) -> Result<(), Error> {
        // As `Object::create` has it: no two servers make the same one.
        if self.tickets.iter().any(|(_, other)| *other == act) {
            return Err(Error::Unavailable);
        }
        if self.is_slow {
            self.tickets.push((request.later()?, act));
            return Err(Error::Later);
        }
        self.does(act);
        Ok(())
    }
}

impl Object for Parts {
    fn definition(&self) -> Definition<'_> {
        DEFINITION
    }

    fn instances(&self) -> Vec<u16> {
        self.instances.iter().copied().collect()
    }

    fn read(&mut self, _: u16, _: u16, _: &mut Request<Contents>) -> Result<Contents, Error> {
        Ok(1.into())
    }

    fn create(
        &mut self,
        instances: BTreeMap<u16, Values>,
        request: &mut Request,
    ) -> Result<(), Error> {
        let instance = *instances.first_key_value().unwrap().0;
        self.asked(Act::Create(instance), request)
    }

    fn delete(&mut self, instance: u16, request: &mut Request) -> Result<(), Error> {
        self.asked(Act::Delete(instance), request)
    }

    fn accepts(&self, _: &BTreeMap<u16, Change>) -> bool {
        true
    }

    fn configure(&mut self, changes: BTreeMap<u16, Change>) {
        for (instance, change) in changes {
            self.does(match change {
                Change::Delete => Act::Delete(instance),
                Change::Replace(_) | Change::Update(_) => Act::Create(instance),
            });
        }
    }
}

pub(super) fn network() -> ConnectivityMonitoring {
    ConnectivityMonitoring::new(NetworkBearer::NbIot, -97)
}

impl World {
    /// A device with the accounts of these servers and these rights, and all protections, whose
    /// bootstrap server does what the test says.
    fn shared(servers: &[u16], parts: &[u16], rights: &[Rights]) -> Self {
        Self::shared_with(Config::default().protected(), servers, parts, rights)
    }

    fn shared_with(mut config: Config, servers: &[u16], parts: &[u16], rights: &[Rights]) -> Self {
        // For the writes that are to be too large.
        config.bootstrap.max_values = MAX_VALUES;
        config.bootstrap.transfers.max_request_body = 1000;
        let mut world = Self::with(config);
        for id in servers {
            world = world.server(*id, Accept, any);
        }
        world.is_by_hand = true;
        world.stores_later = true;
        for rights in rights {
            world.objects.5.put(rights.clone());
        }
        world.objects.6.instances = parts.iter().copied().collect();
        world.start()
    }

    /// Has the application bootstrap, and the server accept that.
    fn begin(&mut self) {
        (self.endpoint)
            .bootstrap(&mut self.objects, self.now)
            .unwrap();
        self.settle();
    }

    /// What a server gets for a request, if there is an answer.
    fn result(
        &mut self,
        peer: Peer,
        method: RequestType,
        path: &str,
        nodes: &[Node],
    ) -> Option<ResponseType> {
        let request = self.request_with(method, path, nodes);
        self.result_of(peer, &request)
    }

    fn result_of(&mut self, peer: Peer, request: &Packet) -> Option<ResponseType> {
        self.answer_to(peer, request).map(|(code, _)| code)
    }

    fn answer_to(&mut self, peer: Peer, request: &Packet) -> Option<(ResponseType, Packet)> {
        self.answered.clear();
        self.receive(peer, request);
        self.settle();
        let mut answers = mem::take(&mut self.answered).into_iter();
        answers.find_map(|(_, packet)| match packet.header.code {
            MessageClass::Response(code) => Some((code, packet)),
            _ => None,
        })
    }

    fn says(&mut self, server: u16, method: RequestType, path: &str) -> Option<ResponseType> {
        self.result(self.peer(server), method, path, &[])
    }

    fn configures(&mut self, method: RequestType, path: &str) -> Option<ResponseType> {
        self.result(self.asked_by.unwrap(), method, path, &[])
    }

    /// Has the object do what it said it would do later.
    fn does(&mut self, index: usize) {
        let (ticket, act) = self.objects.6.tickets.remove(index);
        self.objects.6.does(act);
        (self.endpoint).answer(ticket, Ok(()), &mut self.objects, self.now);
        self.settle();
    }
}

/// Server 2 has a part, and server 1 the Device object, which server 2 has no right to.
fn divided() -> World {
    let rights = [Rights::new(PARTS, 0, 2), Rights::new(3, 0, 1)];
    let mut world = World::shared(&[1, 2], &[0], &rights);
    let read = world.says(2, RequestType::Get, "/3/0/16");
    assert_eq!(read, Some(ResponseType::Unauthorized));
    world.begin();
    world
}

#[test]
fn a_delete_that_is_answered_while_a_bootstrap_is_stored_does_not_open_the_device() {
    let mut world = divided();
    world.objects.6.is_slow = true;
    assert_eq!(world.says(2, RequestType::Delete, "/3311/0"), None);
    // The rights of server 1 go with its account.
    let deleted = world.configures(RequestType::Delete, "/0/1");
    assert_eq!(deleted, Some(ResponseType::Deleted));
    assert_eq!(world.configures(RequestType::Post, "/bs"), None);
    assert!(world.changes.is_some());
    world.does(0);
    let refused = StoredError::NotTaken(Inconsistency::AccessControl);
    assert_eq!(world.stored(), Err(refused));
    world.settle();
    let read = world.says(2, RequestType::Get, "/3/0/16");
    assert_eq!(read, Some(ResponseType::Unauthorized));
}

#[test]
fn a_part_that_is_made_while_a_bootstrap_is_stored_does_not_close_a_device_that_it_opens() {
    let create = Rights::to_create(PARTS).grant(2, AccessRights::CREATE);
    let mut world = World::shared(&[1, 2], &[], &[create, Rights::new(3, 0, 1)]);
    world.begin();
    world.objects.6.is_slow = true;
    let nodes = [Node::new(Path::Resource(PARTS, 5, 0), 1.into())];
    let created = world.result(world.peer(2), RequestType::Post, "/3311", &nodes);
    assert_eq!(created, None);
    let deleted = world.configures(RequestType::Delete, "/2");
    assert_eq!(deleted, Some(ResponseType::Deleted));
    assert_eq!(world.configures(RequestType::Post, "/bs"), None);
    world.does(0);
    assert_eq!(world.objects.5.instances.len(), 3);
    world.stored().unwrap();
    world.settle();
    assert!(world.objects.5.instances.is_empty());
    let read = world.says(1, RequestType::Get, "/3/0/16");
    assert_eq!(read, Some(ResponseType::Content));
}

/// Server 1 may make parts, and owns part 0 and its account.
fn held(config: Config) -> World {
    let rights = [
        Rights::new(PARTS, 0, 1).grant(1, ALL),
        Rights::new(1, 1, 1),
        Rights::to_create(PARTS).grant(1, AccessRights::CREATE),
    ];
    World::shared_with(config, &[1, 2], &[0], &rights)
}

/// What server 1 asks that has to wait while a bootstrap goes on.
fn held_requests(world: &World) -> Vec<Packet> {
    let create = Node::new(Path::Resource(PARTS, 5, 0), 1.into());
    let right = Node::new(Path::ResourceInstance(2, 0, 2, 1), 15.into());
    let owner = Node::new(Path::Resource(2, 0, 3), 1.into());
    let lifetime = Node::new(Path::Resource(1, 1, 1), 300.into());
    let whole = [owner.clone(), right.clone()];
    let both = [lifetime, right.clone()];
    let requests: [(_, _, &[Node]); 10] = [
        (RequestType::Put, "/2/0", &whole),
        (RequestType::Post, "/2/0", slice::from_ref(&right)),
        (RequestType::Put, "/2/0/2", slice::from_ref(&right)),
        (RequestType::Post, "/2/0/2", slice::from_ref(&right)),
        (RequestType::Put, "/2/0/2/1", slice::from_ref(&right)),
        (RequestType::Put, "/2/0/3", slice::from_ref(&owner)),
        (RequestType::IPatch, "/", slice::from_ref(&right)),
        (RequestType::IPatch, "/", &both),
        (RequestType::Post, "/3311", slice::from_ref(&create)),
        (RequestType::Delete, "/3311/0", &[]),
    ];
    let requests = requests.map(|(method, path, nodes)| world.request_with(method, path, nodes));
    requests.into()
}

#[test]
fn servers_wait_with_rights_and_instances_while_a_bootstrap_changes_something() {
    for config in [Config::default(), Config::default().protected()] {
        let mut world = held(config);
        world.begin();
        // The bootstrap server has only looked yet.
        let read = world.configures(RequestType::Get, "/2");
        assert_eq!(read, Some(ResponseType::Content));
        let peer = world.peer(1);
        let owner = Node::new(Path::Resource(2, 0, 3), 1.into());
        let written = world.result(peer, RequestType::Put, "/2/0/3", &[owner]);
        assert_eq!(written, Some(ResponseType::Changed));

        let deleted = world.configures(RequestType::Delete, "/0/2");
        assert_eq!(deleted, Some(ResponseType::Deleted));
        let before = world.objects.5.instances.clone();
        for request in held_requests(&world) {
            let (code, answer) = world.answer_to(peer, &request).unwrap();
            assert_eq!(code, ResponseType::ServiceUnavailable, "{request:?}");
            let wait =
                answer.get_first_option_as::<option_value::OptionValueU32>(CoapOption::MaxAge);
            assert_eq!(wait.unwrap().unwrap().0, 60);
        }
        assert_eq!(world.objects.5.instances, before);
        assert!(world.objects.6.instances.contains(&0));
        // All else goes on.
        world.observe(1, "/3311/0/0");
        let read = world.says(1, RequestType::Get, "/3311/0/0");
        assert_eq!(read, Some(ResponseType::Content));
        let lifetime = [Node::new(Path::Resource(1, 1, 1), 400.into())];
        let written = world.result(peer, RequestType::Put, "/1/1/1", &lifetime);
        assert_eq!(written, Some(ResponseType::Changed));

        // It is over with the bootstrap.
        world.configures(RequestType::Delete, "/1/2");
        assert_eq!(world.configures(RequestType::Post, "/bs"), None);
        world.stored().unwrap();
        world.settle();
        let requests = held_requests(&world);
        for request in requests {
            let code = world.result_of(world.peer(1), &request);
            assert_ne!(code, Some(ResponseType::ServiceUnavailable), "{request:?}");
        }
        assert_eq!(world.objects.6.instances, BTreeSet::from([5]));
    }
}

#[test]
fn a_bootstrap_server_that_never_ends_has_the_others_wait_for_8_minutes_at_most() {
    let mut world = held(Config::default());
    world.begin();
    let mut held = 0;
    for _ in 0..30 {
        // Without an account there is no end that is accepted.
        if world.asked_by.is_none() {
            break;
        }
        world.configures(RequestType::Delete, "/0");
        let finished = world.configures(RequestType::Post, "/bs");
        assert_eq!(finished, Some(ResponseType::NotAcceptable));
        let deleted = world.says(1, RequestType::Delete, "/3311/0");
        assert_eq!(deleted, Some(ResponseType::ServiceUnavailable));
        held += 1;
        world.run(1);
        let events = world.bootstrap_events();
        if (events.iter()).any(|event| matches!(event, bootstrap::Event::Failed { .. })) {
            world.asked_by = None;
        }
    }
    assert_eq!(held, 9);
    let deleted = world.says(1, RequestType::Delete, "/3311/0");
    assert_eq!(deleted, Some(ResponseType::Deleted));
}

#[test]
fn what_an_object_has_begun_before_a_bootstrap_it_ends_with_the_rights_to_it() {
    let mut world = held(Config::default());
    world.objects.6.is_slow = true;
    let nodes = [Node::new(Path::Resource(PARTS, 5, 0), 1.into())];
    let created = world.result(world.peer(1), RequestType::Post, "/3311", &nodes);
    assert_eq!(created, None);
    world.begin();
    let deleted = world.configures(RequestType::Delete, "/0/2");
    assert_eq!(deleted, Some(ResponseType::Deleted));
    world.does(0);
    world.configures(RequestType::Delete, "/1/2");
    assert_eq!(world.configures(RequestType::Post, "/bs"), None);
    world.stored().unwrap();
    let mut rights = world.objects.5.instances.values();
    assert!(rights.any(|entry| *entry == Rights::new(PARTS, 5, 1)));
    assert!(world.objects.6.instances.contains(&5));
}

/// Numbers that are the same for the same seed.
struct Dice(u64);

impl Dice {
    fn roll(&mut self, sides: u16) -> u16 {
        // SplitMix64.
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut mixed = self.0;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        ((mixed ^ (mixed >> 31)) % u64::from(sides)) as u16
    }

    fn one_of<T: Copy>(&mut self, of: &[T]) -> T {
        of[usize::from(self.roll(of.len() as u16))]
    }
}

/// The servers that may have an account.
const SERVERS: [u16; 3] = [1, 2, 3];

/// An instance of an object, that rights are about.
type About = (u16, u16);

/// Who may do what, worked out from the instances of object 2 and nothing else.
struct Seen {
    rights: BTreeMap<u16, Rights>,
    accounts: Vec<u16>,
    parts: BTreeSet<u16>,
    has_network: bool,
}

impl Seen {
    fn of(world: &World) -> Self {
        let accounts = world.objects.0.accounts.values();
        Self {
            rights: world.objects.5.instances.clone(),
            accounts: accounts.filter_map(|it| it.short_server_id).collect(),
            parts: world.objects.6.instances.clone(),
            has_network: !world.objects.7.is_deleted,
        }
    }

    fn about(&self) -> Vec<About> {
        let parts = self.parts.iter().map(|part| (PARTS, *part));
        parts.chain([(PARTS, NEW), (3, 0), NETWORK]).collect()
    }

    fn entry(&self, about: About) -> Option<&Rights> {
        let mut rights = self.rights.values();
        rights.find(|it| (it.object, it.instance) == about)
    }

    fn rights(&self, server: u16, about: About) -> AccessRights {
        if self.rights.is_empty() {
            return ALL | AccessRights::CREATE;
        }
        let entry = self.entry(about);
        entry.map_or(AccessRights::NONE, |entry| given_by(entry, server))
    }
}

/// What an instance of object 2 lets a server do.
fn given_by(entry: &Rights, server: u16) -> AccessRights {
    match entry.rights.get(&server) {
        Some(own) => *own,
        None if entry.instance == NEW => AccessRights::NONE,
        None if entry.owner == server => ALL,
        None => entry.rights.get(&0).copied().unwrap_or_default(),
    }
}

/// Who gave rights to what in one step.
#[derive(Default)]
struct Given {
    /// The bootstrap server deleted all rights, and since then wrote none and got no error that may
    /// be about them.
    is_opened: bool,
    /// The bootstrap server was refused rights that it wrote, and has not deleted all since.
    is_refused: bool,
    /// What somebody wrote.
    rights: Vec<Rights>,
    /// This server created this.
    created: Option<(u16, About)>,
    /// What the bootstrap server wrote and what it deleted, and which of it was last.
    wrote: BTreeMap<About, bool>,
    /// This server deleted something.
    deleter: Option<u16>,
    /// The rights that the bootstrap server deleted, and the servers whose account it deleted.
    gone: Gone,
}

/// What may leave a device without any rights, as the specification has it.
#[derive(Default)]
struct Gone {
    /// All that there were.
    all: bool,
    ids: BTreeSet<u16>,
    servers: BTreeSet<u16>,
}

impl Gone {
    fn has(&self, id: u16, rights: &Rights) -> bool {
        self.all || self.ids.contains(&id) || self.servers.contains(&rights.owner)
    }
}

/// What the bootstrap server did since it was asked.
#[derive(Default)]
struct Configured {
    gone: Gone,
    is_opened: bool,
    is_refused: bool,
    /// The instances of object 2 that it wrote to, as they are then.
    written: BTreeMap<u16, Rights>,
    /// The parts and the network that it wrote, or else deleted.
    wrote: BTreeMap<About, bool>,
}

impl Configured {
    /// Hears how a request was answered.
    fn answered(&mut self, method: RequestType, path: &str, answer: Option<ResponseType>) {
        let Some(answer) = answer else {
            return;
        };
        let is_error = u8::from(MessageClass::Response(answer)) >= 0x80;
        let is_about_rights = path == "/" || path == "/2" || path.starts_with("/2/");
        if !is_about_rights {
            return;
        }
        match method {
            RequestType::Delete if path.len() <= 2 && !is_error => {
                self.is_opened = true;
                self.gone.all = true;
                self.is_refused = false;
                self.written.clear();
            }
            RequestType::Delete => self.is_opened &= !is_error,
            _ => {
                self.is_opened = false;
                self.is_refused |= is_error;
            }
        }
    }
}

/// How often what the test is about came to pass.
#[derive(Debug, Default)]
struct Happened {
    opened: u32,
    refused: u32,
    taken: u32,
    answered_while_stored: u32,
    created: u32,
    deleted: u32,
    swapped: u32,
    given_by_owner: u32,
    restarted: u32,
    /// Writes of rights that the bootstrap server was refused, by why.
    malformed: u32,
    too_many: u32,
    too_large: u32,
    network_written: u32,
    network_deleted: u32,
    /// The network stayed when its owner went, and nobody has rights to it.
    network_alone: u32,
    part_written: u32,
}

/// A device that random things happen to, with what the application has stored of its rights.
struct Run {
    world: World,
    dice: Dice,
    stored: BTreeMap<u16, Rights>,
    configured: Configured,
    happened: Happened,
    /// Of how many instances one is taken. With few it is often the last.
    few: u16,
    /// Whether it has the protections.
    protected: bool,
}

/// What it has from the factory, or after a restart.
fn started(
    protected: bool,
    rights: BTreeMap<u16, Rights>,
    accounts: &[u16],
    parts: &BTreeSet<u16>,
    has_network: bool,
) -> World {
    let config = match protected {
        true => Config::default().protected(),
        false => Config::default(),
    };
    let mut world = World::shared_with(config, accounts, &[], &[]);
    world.objects.7.is_deleted = !has_network;
    // It has the objects only now, as `shared` numbers the rights anew.
    world.objects.5.instances = rights;
    world.objects.6.instances = parts.clone();
    world
}

impl Run {
    fn new(seed: u64, protected: bool) -> Self {
        let mut dice = Dice(seed);
        let few = dice.one_of(&[1, 4]);
        let mut access = AccessControl::default();
        // Some devices begin without any rights.
        if dice.roll(8) > 0 {
            access.put(Rights::new(3, 0, 1));
            if dice.roll(3) == 0 {
                access.put(Rights::new(NETWORK.0, NETWORK.1, dice.one_of(&SERVERS)));
            }
            for part in 0..=dice.roll(few.min(2)) {
                access.put(Rights::new(PARTS, part, dice.one_of(&SERVERS)));
            }
            if few > 1 && dice.roll(4) > 0 {
                let may = |rights: Rights, id| rights.grant(id, AccessRights::CREATE);
                access.put(SERVERS.into_iter().fold(Rights::to_create(PARTS), may));
            }
        }
        let rights = access.instances;
        Self {
            world: started(
                protected,
                rights.clone(),
                &SERVERS,
                &BTreeSet::from([0, 1]),
                true,
            ),
            dice,
            stored: rights,
            configured: Configured::default(),
            happened: Happened::default(),
            few,
            protected,
        }
    }

    fn some_rights(&mut self, about: About) -> Rights {
        let owner = self.dice.one_of(&[1, 2, 3, NEW]);
        let mut rights = Rights::new(about.0, about.1, owner);
        if about.1 == NEW && self.dice.roll(2) == 0 {
            // It lets nobody create, and must not come to.
            rights = rights.grant(0, AccessRights::CREATE);
        }
        for _ in 0..self.dice.roll(3) {
            let bits = AccessRights::from_bits(self.dice.roll(32));
            rights = rights.grant(self.dice.one_of(&[0, 1, 2, 3]), bits);
        }
        rights
    }

    /// What there is to write to have these rights, at an instance or at its resource 2.
    fn nodes(id: u16, rights: &Rights, whole: bool) -> Vec<Node> {
        let of = |resource, value: u16| {
            Node::new(Path::Resource(2, id, resource), u32::from(value).into())
        };
        let grants = rights.rights.iter().map(|(server, bits)| {
            let path = Path::ResourceInstance(2, id, 2, *server);
            Node::new(path, u32::from(bits.bits()).into())
        });
        let mut nodes: Vec<_> = grants.collect();
        if whole {
            nodes.extend([of(0, rights.object), of(1, rights.instance)]);
            nodes.push(of(3, rights.owner));
        }
        nodes
    }

    /// The connection of a server that the device is registered with.
    fn peer(&self, id: u16) -> Option<Peer> {
        self.world.endpoint.client(id)?;
        if !self.world.is_registered(id) {
            return None;
        }
        let peers = self.world.connected.iter();
        let peers = peers.filter(|(_, server)| **server == Some(id));
        peers.map(|(peer, _)| *peer).max()
    }

    /// Lets one thing happen, and says who gave rights in it.
    fn step(&mut self) -> Given {
        let server = self.dice.one_of(&SERVERS);
        let part = self.dice.roll(self.few);
        let mut given = Given::default();
        let what = match (&self.world.changes, self.dice.roll(4)) {
            // Often an object answers while the application stores, which then ends soon.
            (Some(_), 0..2) => 8,
            (Some(_), 2) => 18,
            _ => self.dice.roll(23),
        };
        match what {
            what @ 0..8 => {
                let Some(peer) = self.peer(server) else {
                    return given;
                };
                let world = &mut self.world;
                world.objects.6.is_slow = self.dice.roll(2) == 0;
                match what {
                    0..3 => {
                        let node = Node::new(Path::Resource(PARTS, part, 0), 1.into());
                        world.result(peer, RequestType::Post, "/3311", &[node]);
                        given.created = Some((server, (PARTS, part)));
                    }
                    3..6 => {
                        let path = format!("/3311/{part}");
                        world.result(peer, RequestType::Delete, &path, &[]);
                        given.deleter = Some(server);
                    }
                    _ => self.owner_writes(peer, server, &mut given),
                }
            }
            8..11 => {
                let tickets = &mut self.world.objects.6.tickets;
                if tickets.is_empty() {
                    return given;
                }
                let index = usize::from(self.dice.roll(tickets.len() as u16));
                let mut servers = self.world.endpoint.servers.iter();
                let has_given = servers.find(|it| it.client.has_given(&tickets[index].0));
                let Some(asked) = has_given.map(|it| it.account.short_server_id) else {
                    // Nobody waits for it any more, so the object does not do it.
                    drop(tickets.remove(index));
                    return given;
                };
                match tickets[index].1 {
                    Act::Create(instance) => given.created = Some((asked, (PARTS, instance))),
                    Act::Delete(_) => given.deleter = Some(asked),
                }
                self.world.does(index);
                self.happened.answered_while_stored += u32::from(self.world.changes.is_some());
            }
            11..18 => self.configure(server, part),
            18 => {
                if self.world.changes.is_some() {
                    let configured = mem::take(&mut self.configured);
                    given.is_opened = configured.is_opened;
                    given.is_refused = configured.is_refused;
                    given.gone = configured.gone;
                    given.rights = configured.written.into_values().collect();
                    // It can fail, such as for two about the same.
                    if self.world.stored().is_ok() {
                        self.happened.taken += 1;
                        given.wrote = configured.wrote;
                    }
                    self.world.settle();
                    self.stored = self.world.objects.5.instances.clone();
                }
            }
            20.. => self.swap(&mut given),
            _ => {
                if self.dice.roll(4) > 0 {
                    return given;
                }
                self.happened.restarted += 1;
                let seen = Seen::of(&self.world);
                self.world = started(
                    self.protected,
                    self.stored.clone(),
                    &seen.accounts,
                    &seen.parts,
                    seen.has_network,
                );
                self.configured = Configured::default();
            }
        }
        given
    }

    /// The owner of a part deletes it and makes another, whose rights may get the ID of the others.
    fn swap(&mut self, given: &mut Given) {
        let parts = Seen::of(&self.world).parts;
        let entries = self.world.objects.5.instances.values();
        let owned = entries.filter(|it| it.object == PARTS && parts.contains(&it.instance));
        let owned: Vec<_> = owned.map(|it| (it.owner, it.instance)).collect();
        if owned.is_empty() {
            return;
        }
        let (server, old) = self.dice.one_of(&owned);
        let Some(peer) = self.peer(server) else {
            return;
        };
        let new = self.dice.roll(self.few + 2);
        if new == old {
            // It would seem to be the same one still.
            return;
        }
        let world = &mut self.world;
        world.objects.6.is_slow = false;
        world.result(peer, RequestType::Delete, &format!("/3311/{old}"), &[]);
        let node = Node::new(Path::Resource(PARTS, new, 0), 1.into());
        let answer = world.result(peer, RequestType::Post, "/3311", &[node]);
        given.created = Some((server, (PARTS, new)));
        given.deleter = Some(server);
        self.happened.swapped += u32::from(answer == Some(ResponseType::Created));
    }

    /// A server says who has rights to what an instance of object 2 is about.
    fn owner_writes(&mut self, peer: Peer, server: u16, given: &mut Given) {
        let id = self.dice.roll(self.few + 1);
        let Some(entry) = self.world.objects.5.instances.get(&id).cloned() else {
            return;
        };
        let rights = self.some_rights((entry.object, entry.instance));
        let nodes = Self::nodes(id, &rights, false);
        let path = format!("/2/{id}/2");
        let answer = (self.world).result(peer, RequestType::Put, &path, &nodes);
        if answer == Some(ResponseType::Changed) {
            assert_eq!(entry.owner, server);
            given.rights.push(Rights {
                rights: rights.rights,
                ..entry
            });
            self.happened.given_by_owner += 1;
        }
    }

    /// The bootstrap server does something, or begins.
    fn configure(&mut self, server: u16, part: u16) {
        let Some(peer) = self.world.asked_by else {
            if self.world.changes.is_none() {
                self.configured = Configured::default();
                // Often an object is still at something when the application stores.
                if let Some(peer) = self.peer(server) {
                    self.world.objects.6.is_slow = true;
                    let path = format!("/3311/{part}");
                    (self.world).result(peer, RequestType::Delete, &path, &[]);
                }
                self.world.begin();
            }
            return;
        };
        let id = self.dice.roll(self.few + 1);
        let world = &mut self.world;
        match self.dice.roll(25) {
            what @ 0..7 => {
                let path = match what {
                    0 => "/2".to_string(),
                    1 if self.dice.roll(4) == 0 => "/".to_string(),
                    1..4 => format!("/2/{id}"),
                    4 | 5 => format!("/0/{server}"),
                    _ => format!("/3311/{part}"),
                };
                let answer = world.result(peer, RequestType::Delete, &path, &[]);
                (self.configured).answered(RequestType::Delete, &path, answer);
                if path == format!("/2/{id}") {
                    self.configured.written.remove(&id);
                }
                if answer == Some(ResponseType::Deleted) {
                    let gone = &mut self.configured.gone;
                    if path == format!("/2/{id}") {
                        gone.ids.insert(id);
                    } else if path == format!("/0/{server}") {
                        gone.servers.insert(server);
                    }
                    let wrote = &mut self.configured.wrote;
                    if path == "/" {
                        wrote.values_mut().for_each(|is_there| *is_there = false);
                        wrote.insert(NETWORK, false);
                    } else if path == format!("/{PARTS}/{part}") {
                        wrote.insert((PARTS, part), false);
                    }
                }
            }
            7..9 => {
                world.configuration.clear();
                world.configure(&[(server, &[])]);
                for (method, path, nodes) in mem::take(&mut world.configuration) {
                    world.result(peer, method, &path, &nodes);
                }
            }
            what @ 9..14 => {
                let about =
                    self.dice
                        .one_of(&[(PARTS, 0), (PARTS, 1), (PARTS, NEW), (3, 0), NETWORK]);
                let rights = self.some_rights(about);
                let whole = what < 11;
                let nodes = Self::nodes(id, &rights, whole);
                let (path, written) = if whole {
                    (format!("/2/{id}"), Some(rights))
                } else {
                    let written = self.configured.written.get(&id);
                    let there = written.or_else(|| self.world.objects.5.instances.get(&id));
                    let written = there.map(|there| Rights {
                        rights: rights.rights,
                        ..there.clone()
                    });
                    (format!("/2/{id}/2"), written)
                };
                let answer = (self.world).result(peer, RequestType::Put, &path, &nodes);
                (self.configured).answered(RequestType::Put, &path, answer);
                if answer == Some(ResponseType::Changed)
                    && let Some(written) = written
                {
                    self.configured.written.insert(id, written);
                }
            }
            14 | 15 => self.write_refused(peer, id),
            what @ 16..20 => {
                let (about, value) = match what {
                    16..19 => (NETWORK, (2, -80)),
                    _ => ((PARTS, part), (0, 1)),
                };
                let mut path = format!("/{}/{}", about.0, about.1);
                let is_there = what != 16;
                let answer = if is_there {
                    let resource = Path::Resource(about.0, about.1, value.0);
                    if self.dice.roll(2) == 0 {
                        path += &format!("/{}", value.0);
                    }
                    let node = Node::new(resource, value.1.into());
                    world.result(peer, RequestType::Put, &path, &[node])
                } else {
                    world.result(peer, RequestType::Delete, &path, &[])
                };
                if matches!(answer, Some(ResponseType::Changed | ResponseType::Deleted)) {
                    self.configured.wrote.insert(about, is_there);
                }
            }
            _ => {
                self.world.result(peer, RequestType::Post, "/bs", &[]);
            }
        }
    }

    /// The bootstrap server writes rights that the device cannot take.
    fn write_refused(&mut self, peer: Peer, id: u16) {
        let mut nodes = Self::nodes(id, &Rights::new(3, 0, 1), true);
        let mut path = "/2".to_string();
        let what = self.dice.roll(3);
        match what {
            0 => {
                self.happened.malformed += 1;
                nodes.last_mut().unwrap().value = "nobody".into();
                path = format!("/2/{id}");
            }
            1 => {
                self.happened.too_many += 1;
                let ids = 0..=(MAX_VALUES / nodes.len()) as u16;
                let all = ids.flat_map(|id| Self::nodes(id, &Rights::new(3, 0, 1), true));
                nodes = all.collect();
            }
            _ => self.happened.too_large += 1,
        }
        let mut request = self.world.request_with(RequestType::Put, &path, &nodes);
        if what == 2 {
            // The first block of 1024 bytes, and more follow.
            request.add_option(CoapOption::Block1, vec![0b1110]);
            request.payload = vec![0; 1024];
        }
        let answer = self.world.result_of(peer, &request).unwrap();
        let too_large = answer == ResponseType::RequestEntityTooLarge;
        assert!(too_large || what == 0 && answer == ResponseType::BadRequest);
        (self.configured).answered(RequestType::Put, &path, Some(answer));
    }

    /// Stores what the events say, and follows how the bootstrap goes.
    fn take_events(&mut self) {
        for event in mem::take(&mut self.world.events) {
            match event {
                Event::Server { event, .. } => {
                    let (crate::Event::Written(path)
                    | crate::Event::Created(path)
                    | crate::Event::Deleted(path)) = event
                    else {
                        continue;
                    };
                    let (Path::Instance(object, id) | Path::Resource(object, id, _)) = path else {
                        continue;
                    };
                    let is_new = matches!(event, crate::Event::Created(_));
                    let is_deleted = matches!(event, crate::Event::Deleted(_));
                    self.happened.created += u32::from(object == PARTS && is_new);
                    self.happened.deleted += u32::from(object == PARTS && is_deleted);
                    if object == 2 {
                        match self.world.objects.5.instances.get(&id) {
                            Some(rights) => drop(self.stored.insert(id, rights.clone())),
                            None => drop(self.stored.remove(&id)),
                        }
                    }
                }
                Event::Bootstrap(bootstrap::Event::Inconsistent(Inconsistency::AccessControl)) => {
                    self.happened.refused += 1;
                }
                Event::Bootstrap(
                    bootstrap::Event::Finished { .. } | bootstrap::Event::Failed { .. },
                ) => self.world.asked_by = None,
                Event::Bootstrap(_) | Event::AccountPurged { .. } => {}
            }
        }
    }

    /// That nobody has more rights than before but those that were given.
    fn check(&mut self, before: &Seen, given: &Given) {
        let after = Seen::of(&self.world);
        // What the bootstrap server wrote is there, and what the device brings only goes when it
        // is deleted, whatever becomes of the accounts and the rights.
        let network = given.wrote.get(&NETWORK).copied();
        let may_lose = !self.protected && network != Some(true) && {
            let owner = before.entry(NETWORK).map(|rights| rights.owner);
            owner.is_some_and(|owner| given.gone.servers.contains(&owner))
        };
        if !may_lose || after.has_network {
            assert_eq!(after.has_network, network.unwrap_or(before.has_network));
        }
        for ((_, part), _) in (given.wrote.iter()).filter(|(about, is)| about.0 == PARTS && **is) {
            let is_there = after.parts.contains(part);
            assert!(is_there, "{part} was written and is gone");
            self.happened.part_written += 1;
        }
        self.happened.network_written += u32::from(network == Some(true));
        self.happened.network_deleted += u32::from(network == Some(false));
        let is_alone = after.has_network && after.entry(NETWORK).is_none();
        if is_alone && before.entry(NETWORK).is_some() && !after.rights.is_empty() {
            self.happened.network_alone += 1;
        }
        if after.rights.is_empty() && !before.rights.is_empty() {
            // By default each may go by itself, where the specification has it go.
            let may_go = |(id, rights): (&u16, &Rights)| {
                given.gone.has(*id, rights) || given.deleter == Some(rights.owner)
            };
            let is_asked = !self.protected && before.rights.iter().all(may_go);
            assert!(
                (given.is_opened || is_asked) && !given.is_refused,
                "it is open to everybody"
            );
            self.happened.opened += 1;
            return;
        }
        if before.rights.is_empty() {
            let is_open = after.rights.is_empty();
            assert!(!is_open || !given.is_refused, "it is still open");
            return;
        }
        for about in after.about() {
            let is_new = !before.about().contains(&about);
            for server in &after.accounts {
                // Rights to what the bootstrap server deletes by itself stay for when it is back.
                let is_back = given.wrote.get(&about) == Some(&true);
                let mut allowed = match is_new && !is_back {
                    true => AccessRights::NONE,
                    false => before.rights(*server, about),
                };
                // It can give itself any at any time.
                let mut entries = before.rights.values();
                if entries
                    .any(|it| (it.object, it.instance, it.owner) == (about.0, about.1, *server))
                    && about.1 != NEW
                {
                    allowed = allowed | ALL;
                }
                if is_new && given.created == Some((*server, about)) {
                    allowed = ALL;
                }
                let written = given.rights.iter();
                for entry in written.filter(|it| (it.object, it.instance) == about) {
                    allowed = allowed | given_by(entry, *server);
                }
                let has = after.rights(*server, about);
                assert!(
                    allowed.contains(has),
                    "{server} has {has:?} to {about:?}, not {allowed:?}"
                );
            }
        }
    }

    /// That the device does what the rights say.
    fn try_out(&mut self) {
        let seen = Seen::of(&self.world);
        for server in SERVERS {
            let Some(peer) = self.peer(server) else {
                continue;
            };
            let paths = [
                ("/3/0/16", (3, 0)),
                ("/3311/0/0", (PARTS, 0)),
                ("/4/0/2", NETWORK),
            ];
            for (path, about) in paths {
                let is_there = match about {
                    (PARTS, part) => seen.parts.contains(&part),
                    NETWORK => seen.has_network,
                    _ => true,
                };
                if !is_there {
                    continue;
                }
                let expected = match seen.rights(server, about).contains(READ) {
                    true => ResponseType::Content,
                    false => ResponseType::Unauthorized,
                };
                let answer = (self.world).result(peer, RequestType::Get, path, &[]);
                assert_eq!(answer, Some(expected), "{server} {path}");
            }
        }
    }
}

#[test]
fn no_server_gets_a_right_that_nobody_gave_it() {
    let happened = happened(true);
    let counts = happened.counts();
    assert!(counts.iter().all(|count| *count > 0), "{happened:?}");
}

#[test]
fn without_protections_a_server_only_gets_a_right_that_nobody_gave_it_when_all_may_go() {
    let happened = happened(false);
    let counts = [
        happened.opened,
        happened.taken,
        happened.refused,
        happened.part_written,
    ];
    assert!(counts.iter().all(|count| *count > 0), "{happened:?}");
}

fn happened(protected: bool) -> Happened {
    let mut happened = Happened::default();
    for seed in 0..RUNS {
        let mut run = Run::new(seed, protected);
        for step in 0..STEPS {
            let before = Seen::of(&run.world);
            let given = run.step();
            run.take_events();
            // Messages that nobody waits for any more have their time.
            run.world.now += Duration::from_secs(1);
            (run.world.endpoint).handle_timeout(&mut run.world.objects, run.world.now);
            run.world.settle();
            run.take_events();
            let _context = Context(seed, step);
            run.check(&before, &given);
            if run.world.changes.is_none() {
                run.try_out();
            }
            // The events say all that there is to store.
            assert_eq!(run.stored, run.world.objects.5.instances);
        }
        happened.add(&run.happened);
    }
    std::eprintln!("{happened:?}");
    happened
}

const RUNS: u64 = 1000;
const STEPS: u32 = 30;

/// Says where it was when a check fails.
struct Context(u64, u32);

impl Drop for Context {
    fn drop(&mut self) {
        if std::thread::panicking() {
            std::eprintln!("seed {}, step {}", self.0, self.1);
        }
    }
}

impl Happened {
    fn counts(&self) -> [u32; 16] {
        [
            self.opened,
            self.refused,
            self.taken,
            self.answered_while_stored,
            self.created,
            self.deleted,
            self.swapped,
            self.given_by_owner,
            self.restarted,
            self.malformed,
            self.too_many,
            self.too_large,
            self.network_written,
            self.network_deleted,
            self.network_alone,
            self.part_written,
        ]
    }

    fn add(&mut self, other: &Self) {
        self.opened += other.opened;
        self.refused += other.refused;
        self.taken += other.taken;
        self.answered_while_stored += other.answered_while_stored;
        self.created += other.created;
        self.deleted += other.deleted;
        self.swapped += other.swapped;
        self.given_by_owner += other.given_by_owner;
        self.restarted += other.restarted;
        self.malformed += other.malformed;
        self.too_many += other.too_many;
        self.too_large += other.too_large;
        self.network_written += other.network_written;
        self.network_deleted += other.network_deleted;
        self.network_alone += other.network_alone;
        self.part_written += other.part_written;
    }
}
