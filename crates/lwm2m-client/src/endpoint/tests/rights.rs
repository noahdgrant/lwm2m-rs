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

impl Act {
    fn part(self) -> u16 {
        match self {
            Self::Create(part) | Self::Delete(part) => part,
        }
    }
}

/// One that has no answer yet.
struct Open {
    ticket: Ticket,
    act: Act,
    is_done: bool,
}

/// An object with instances that servers create and delete, and that a bootstrap server configures.
#[derive(Default)]
pub(super) struct Parts {
    instances: BTreeSet<u16>,
    /// Whether it answers later.
    is_slow: bool,
    /// Whether it does at once what it answers later.
    is_eager: bool,
    tickets: Vec<Open>,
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
        if self.tickets.iter().any(|open| open.act == act) {
            return Err(Error::Unavailable);
        }
        // What it is asked about the same instance it does one after the other.
        let is_busy = (self.tickets.iter()).any(|open| open.act.part() == act.part());
        if self.is_slow || is_busy {
            self.tickets.push(Open {
                ticket: request.later()?,
                act,
                is_done: self.is_eager,
            });
            if self.is_eager {
                self.does(act);
            }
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

    fn shared_with(config: Config, servers: &[u16], parts: &[u16], rights: &[Rights]) -> Self {
        Self::to_share(config, servers, parts, rights).start()
    }

    /// The same before it is started.
    fn to_share(mut config: Config, servers: &[u16], parts: &[u16], rights: &[Rights]) -> Self {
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
        world
    }

    /// Has the application bootstrap, and the server accept that.
    fn begin(&mut self) {
        (self.endpoint)
            .bootstrap(&mut self.objects, self.now)
            .unwrap();
        self.settle();
    }

    /// How many connections the device has made without anything to send since this was called last.
    fn connects_since(&mut self) -> usize {
        let log = self.log();
        log.iter().filter(|what| what.ends_with("connect")).count()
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
        self.receive(peer, request);
        self.settle();
        self.answer_since(request)
    }

    /// The answer to a request that was sent before, if it has come.
    fn answer_since(&mut self, request: &Packet) -> Option<(ResponseType, Packet)> {
        let is_answer = |(_, packet): &(u16, Packet)| {
            packet.get_token() == request.get_token()
                && matches!(packet.header.code, MessageClass::Response(_))
        };
        let index = self.answered.iter().position(is_answer)?;
        let (_, packet) = self.answered.remove(index);
        match packet.header.code {
            MessageClass::Response(code) => Some((code, packet)),
            _ => None,
        }
    }

    /// Who owns an instance of object 2, as the bootstrap server reads it.
    fn owner_seen(&mut self, id: u16) -> Option<u16> {
        let path = Path::Instance(2, id);
        let format = DataFormat::SenmlCbor;
        let mut request = self.request(RequestType::Get, &path.to_string());
        let accept = OptionValueU16(format.content_format());
        request.add_option_as(CoapOption::Accept, accept);
        let (_, answer) = self.answer_to(self.asked_by?, &request)?;
        let options = lwm2m_core::data::DecodeOptions::default();
        let nodes = format
            .decode(path, &answer.payload, options, |_, _| None)
            .ok()?;
        let owner = nodes
            .iter()
            .find(|it| it.path == Path::Resource(2, id, 3))?;
        match owner.value {
            Value::Integer(owner) => u16::try_from(owner).ok(),
            Value::Unsigned(owner) => u16::try_from(owner).ok(),
            _ => None,
        }
    }

    fn code_since(&mut self, request: &Packet) -> Option<ResponseType> {
        self.answer_since(request).map(|(code, _)| code)
    }

    /// Has the bootstrap server ask for its first change, which has to wait.
    fn first_change(&mut self, method: RequestType, path: &str) -> Packet {
        let request = self.request(method, path);
        assert_eq!(self.result_of(self.asked_by.unwrap(), &request), None);
        request
    }

    fn creates(&mut self, server: u16, part: u16) -> Option<ResponseType> {
        let node = Node::new(Path::Resource(PARTS, part, 0), 1.into());
        self.result(self.peer(server), RequestType::Post, "/3311", &[node])
    }

    /// Has the bootstrap server end it, and the application store that.
    fn finishes(&mut self) {
        assert_eq!(self.configures(RequestType::Post, "/bs"), None);
        self.stored().unwrap();
        self.settle();
    }

    /// What the instances of object 2 say of a part.
    fn rights_to(&self, part: u16) -> Vec<Rights> {
        let entries = self.objects.5.instances.values();
        let entries = entries.filter(|it| (it.object, it.instance) == (PARTS, part));
        entries.cloned().collect()
    }

    fn open_until(&self, server: u16) -> Option<Duration> {
        let client = self.endpoint.client(server).unwrap();
        client.rights_open_until()
    }

    fn says(&mut self, server: u16, method: RequestType, path: &str) -> Option<ResponseType> {
        self.result(self.peer(server), method, path, &[])
    }

    fn configures(&mut self, method: RequestType, path: &str) -> Option<ResponseType> {
        self.result(self.asked_by.unwrap(), method, path, &[])
    }

    /// Has the object do what it said it would do later.
    fn does(&mut self, index: usize) {
        let open = self.objects.6.tickets.remove(index);
        if !open.is_done {
            self.objects.6.does(open.act);
        }
        (self.endpoint).answer(open.ticket, Ok(()), &mut self.objects, self.now);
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
fn a_delete_that_is_answered_during_a_bootstrap_does_not_open_the_device() {
    let mut world = divided();
    world.objects.6.is_slow = true;
    assert_eq!(world.says(2, RequestType::Delete, "/3311/0"), None);
    // The rights of server 1 go with its account.
    let deleted = world.first_change(RequestType::Delete, "/0/1");
    world.does(0);
    assert_eq!(world.code_since(&deleted), Some(ResponseType::Deleted));
    // The last rights would go. The bootstrap server hears of it, as they were gone when it began.
    let finished = world.configures(RequestType::Post, "/bs");
    assert_eq!(finished, Some(ResponseType::NotAcceptable));
    let read = world.says(2, RequestType::Get, "/3/0/16");
    assert_eq!(read, Some(ResponseType::Unauthorized));
}

#[test]
fn a_part_that_is_made_during_a_bootstrap_does_not_close_a_device_that_it_opens() {
    let create = Rights::to_create(PARTS).grant(2, AccessRights::CREATE);
    let mut world = World::shared(&[1, 2], &[], &[create, Rights::new(3, 0, 1)]);
    world.begin();
    world.objects.6.is_slow = true;
    assert_eq!(world.creates(2, 5), None);
    let deleted = world.first_change(RequestType::Delete, "/2");
    world.does(0);
    assert_eq!(world.objects.5.instances.len(), 3);
    assert_eq!(world.code_since(&deleted), Some(ResponseType::Deleted));
    world.finishes();
    assert!(world.objects.5.instances.is_empty());
    let read = world.says(1, RequestType::Get, "/3/0/16");
    assert_eq!(read, Some(ResponseType::Content));
}

/// Server 1 may make parts, and owns part 0 and its account.
fn held(config: Config) -> World {
    to_hold(config).start()
}

fn to_hold(config: Config) -> World {
    let rights = [
        Rights::new(PARTS, 0, 1).grant(1, ALL),
        Rights::new(1, 1, 1),
        Rights::to_create(PARTS).grant(1, AccessRights::CREATE),
    ];
    World::to_share(config, &[1, 2], &[0], &rights)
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

/// Server 1 owns part 0, that server 2 can read and server 3 can do all with. Server 2 may make parts.
/// The object does all at once, and answers later. A bootstrap has begun.
fn answering_later(config: Config) -> World {
    let rights = [
        Rights::new(PARTS, 0, 1).grant(2, READ).grant(3, ALL),
        Rights::to_create(PARTS).grant(2, AccessRights::CREATE),
        Rights::new(3, 0, 3),
    ];
    let mut world = World::shared_with(config, &[1, 2, 3], &[0], &rights);
    world.objects.6.is_slow = true;
    world.objects.6.is_eager = true;
    world.begin();
    world
}

/// By default, and with the protections.
fn configs() -> [Config; 2] {
    [Config::default(), Config::default().protected()]
}

#[test]
fn nobody_gets_rights_to_a_part_that_was_made_anew_when_a_bootstrap_began() {
    for config in configs() {
        let mut world = answering_later(config);
        assert_eq!(world.says(1, RequestType::Delete, "/3311/0"), None);
        assert_eq!(world.creates(2, 0), None);
        let deleted = world.first_change(RequestType::Delete, "/0/1");
        world.does(0);
        assert_eq!(world.code_since(&deleted), None);
        world.does(0);
        assert_eq!(world.code_since(&deleted), Some(ResponseType::Deleted));
        world.finishes();
        assert_eq!(world.rights_to(0), [Rights::new(PARTS, 0, 2)]);
        let read = world.says(3, RequestType::Get, "/3311/0/0");
        assert_eq!(read, Some(ResponseType::Unauthorized));
        let read = world.says(2, RequestType::Get, "/3311/0/0");
        assert_eq!(read, Some(ResponseType::Content));
    }
}

#[test]
fn a_part_that_is_made_when_a_bootstrap_begins_has_rights_after_it() {
    for config in configs() {
        // Whichever is answered first.
        for first in [0, 1] {
            let mut world = answering_later(config.clone());
            assert_eq!(world.says(1, RequestType::Delete, "/3311/0"), None);
            assert_eq!(world.creates(2, 5), None);
            let deleted = world.first_change(RequestType::Delete, "/0/1");
            world.does(first);
            world.does(0);
            assert_eq!(world.code_since(&deleted), Some(ResponseType::Deleted));
            world.finishes();
            assert_eq!(world.rights_to(0), []);
            assert_eq!(world.rights_to(5), [Rights::new(PARTS, 5, 2)]);
        }
    }
}

#[test]
fn rights_to_a_part_that_is_deleted_when_a_bootstrap_begins_do_not_come_back() {
    for config in configs() {
        let mut world = answering_later(config);
        assert_eq!(world.says(1, RequestType::Delete, "/3311/0"), None);
        let deleted = world.first_change(RequestType::Delete, "/0/1");
        world.does(0);
        assert_eq!(world.code_since(&deleted), Some(ResponseType::Deleted));
        world.finishes();
        assert_eq!(world.rights_to(0), []);
        assert!(world.objects.6.instances.is_empty());
    }
}

#[test]
fn what_an_object_has_begun_before_a_bootstrap_it_ends_with_the_rights_to_it() {
    for config in configs() {
        let mut world = held(config);
        world.objects.6.is_slow = true;
        assert_eq!(world.creates(1, 6), None);
        assert!(world.open_until(1).is_some());
        assert_eq!(world.open_until(2), None);
        world.begin();
        // It may look around meanwhile.
        let read = world.configures(RequestType::Get, "/2");
        assert_eq!(read, Some(ResponseType::Content));
        let deleted = world.first_change(RequestType::Delete, "/0/2");
        // Nothing new begins, so it does not wait for longer.
        let before = world.open_until(1);
        for request in held_requests(&world) {
            let code = world.result_of(world.peer(1), &request);
            assert_eq!(code, Some(ResponseType::ServiceUnavailable), "{request:?}");
        }
        assert_eq!(world.open_until(1), before);
        world.does(0);
        assert_eq!(world.open_until(1), None);
        assert_eq!(world.code_since(&deleted), Some(ResponseType::Deleted));
        world.finishes();
        assert_eq!(world.rights_to(6), [Rights::new(PARTS, 6, 1)]);
        assert!(world.objects.6.instances.contains(&6));
    }
}

/// How long an object has to answer.
const PATIENCE: Duration = Duration::from_secs(93);

#[test]
fn an_object_that_never_answers_does_not_stop_a_bootstrap() {
    for config in configs() {
        let mut world = held(config);
        world.objects.6.is_slow = true;
        let node = Node::new(Path::Resource(PARTS, 5, 0), 1.into());
        let create = world.request_with(RequestType::Post, "/3311", &[node]);
        assert_eq!(world.result_of(world.peer(1), &create), None);
        let over_at = world.now + PATIENCE;
        assert_eq!(world.open_until(1), Some(over_at));
        world.now += Duration::from_secs(10);
        world.begin();
        let deleted = world.first_change(RequestType::Delete, "/0/2");
        while world.now < over_at {
            assert_eq!(world.code_since(&deleted), None);
            world.now = world.endpoint.poll_timeout().unwrap();
            (world.endpoint).handle_timeout(&mut world.objects, world.now);
            world.settle();
        }
        assert_eq!(world.now, over_at);
        let refused = world.code_since(&create);
        assert_eq!(refused, Some(ResponseType::ServiceUnavailable));
        assert_eq!(world.code_since(&deleted), Some(ResponseType::Deleted));

        // The object makes it all the same. Nobody has rights to it.
        world.does(0);
        world.finishes();
        assert_eq!(world.rights_to(5), []);
        for method in [RequestType::Get, RequestType::Delete] {
            let answer = world.says(1, method, "/3311/5");
            assert_eq!(answer, Some(ResponseType::Unauthorized));
        }
    }
}

#[test]
fn an_answer_that_comes_too_late_changes_no_rights() {
    for config in configs() {
        for is_create in [true, false] {
            let mut world = held(config.clone());
            world.objects.6.is_slow = true;
            let asked = match is_create {
                true => world.creates(1, 5),
                false => world.says(1, RequestType::Delete, "/3311/0"),
            };
            assert_eq!(asked, None);
            let before = world.objects.5.instances.clone();
            world.begin();
            let deleted = world.first_change(RequestType::Delete, "/0/2");
            // The object is faster than the timer.
            world.now += PATIENCE;
            world.does(0);
            assert_eq!(world.objects.5.instances, before);
            assert_eq!(world.code_since(&deleted), Some(ResponseType::Deleted));
            world.finishes();
            assert_eq!(world.objects.5.instances, before);
        }
    }
}

#[test]
fn a_first_change_waits_for_what_each_of_the_servers_has_asked() {
    let mut world = answering_later(Config::default());
    assert_eq!(world.says(1, RequestType::Delete, "/3311/0"), None);
    world.now += Duration::from_secs(10);
    assert_eq!(world.creates(2, 5), None);
    let over_at = world.now + PATIENCE;
    let deleted = world.first_change(RequestType::Delete, "/0/1");
    while world.code_since(&deleted).is_none() {
        world.now = world.endpoint.poll_timeout().unwrap();
        (world.endpoint).handle_timeout(&mut world.objects, world.now);
        world.settle();
    }
    assert_eq!(world.now, over_at);
}

#[test]
fn a_first_change_waits_for_all_that_one_server_has_asked() {
    let mut world = held(Config::default());
    world.objects.6.is_slow = true;
    assert_eq!(world.creates(1, 5), None);
    world.now += Duration::from_secs(10);
    assert_eq!(world.creates(1, 6), None);
    assert_eq!(world.open_until(1), Some(world.now + PATIENCE));
    world.begin();
    let deleted = world.first_change(RequestType::Delete, "/0/2");
    world.does(0);
    assert_eq!(world.code_since(&deleted), None);
    world.does(0);
    assert_eq!(world.code_since(&deleted), Some(ResponseType::Deleted));
}

/// Server 1 has access to all there is, and may make parts. The bootstrap server may start, and an
/// object is at a part.
fn listening_and_busy(mut config: Config) -> World {
    config.listen = true;
    busy(held(config))
}

/// The same with a bootstrap server over DTLS.
fn listening_and_busy_over_dtls() -> World {
    let mut world = to_hold(super::listening());
    let account = world.objects.0.accounts.get_mut(&0).unwrap();
    account.uri = "coaps://server-0.example.com".to_string();
    busy(world.start())
}

fn busy(mut world: World) -> World {
    world.objects.6.is_slow = true;
    assert_eq!(world.creates(1, 5), None);
    world.asked_by = world.bootstrap_peer();
    world
}

#[test]
fn rights_that_are_refused_while_the_first_change_waits_do_not_open_the_device() {
    for config in configs() {
        for is_by_server in [false, true] {
            let mut world = listening_and_busy(config.clone());
            if !is_by_server {
                world.begin();
            }
            let deleted = world.first_change(RequestType::Delete, "/2");
            let mut large = world.request(RequestType::Put, "/2");
            large.add_option(CoapOption::Block1, vec![0b1110]);
            large.payload = vec![0; 1024];
            let refused = world.result_of(world.asked_by.unwrap(), &large);
            assert_eq!(refused, Some(ResponseType::RequestEntityTooLarge));
            world.does(0);
            assert_eq!(world.code_since(&deleted), Some(ResponseType::Deleted));
            let started = |event: &bootstrap::Event| *event == bootstrap::Event::Started;
            assert!(world.bootstrap_events().iter().any(started));
            let finished = world.configures(RequestType::Post, "/bs");
            assert_eq!(finished, Some(ResponseType::NotAcceptable));

            // It can still ask for that, once nothing is refused after it.
            let deleted = world.configures(RequestType::Delete, "/2");
            assert_eq!(deleted, Some(ResponseType::Deleted));
            world.finishes();
            assert!(world.objects.5.instances.is_empty());
        }
    }
}

#[test]
fn a_bootstrap_that_waited_to_start_says_at_once_that_it_has() {
    let mut world = listening_and_busy(Config::default());
    world.first_change(RequestType::Delete, "/2");
    world.events.clear();
    let open = world.objects.6.tickets.remove(0);
    (world.endpoint).answer(open.ticket, Ok(()), &mut world.objects, world.now);
    let mut events = core::iter::from_fn(|| world.endpoint.poll_event());
    assert!(events.any(|event| event == Event::Bootstrap(bootstrap::Event::Started)));
}

#[test]
fn a_first_change_that_waits_is_answered_when_the_device_bootstraps_by_itself() {
    let mut world = listening_and_busy(Config::default());
    let peer = world.asked_by;
    let first = world.first_change(RequestType::Delete, "/2");
    world.log.clear();
    world.begin();
    let refused = world.code_since(&first);
    assert_eq!(refused, Some(ResponseType::ServiceUnavailable));
    assert_eq!(world.bootstraps().len(), 1);
    assert_eq!(world.bootstrap_peer(), peer);
    // This one waits for the object too.
    let deleted = world.first_change(RequestType::Delete, "/0/2");
    world.does(0);
    assert_eq!(world.code_since(&deleted), Some(ResponseType::Deleted));
    world.finishes();
    assert_eq!(world.rights_to(5), [Rights::new(PARTS, 5, 1)]);
}

#[test]
fn a_first_change_that_waits_keeps_its_dtls_session() {
    let mut world = listening_and_busy_over_dtls();
    let first = world.first_change(RequestType::Delete, "/2");
    world.log();
    world.run(1);
    assert_eq!(world.connects_since(), 0);
    world.does(0);
    assert_eq!(world.code_since(&first), Some(ResponseType::Deleted));
    world.finishes();
    // The next bootstrap needs a session of its own.
    world.run(1);
    assert_eq!(world.connects_since(), 1);
}

#[test]
fn a_first_change_that_waited_and_is_refused_uses_up_its_dtls_session() {
    let mut world = listening_and_busy_over_dtls();
    // Nothing more comes from the server then, as it does not acknowledge the answer.
    let mut first = world.request(RequestType::Put, "/0/2/0/0/0");
    first.header.set_type(MessageType::NonConfirmable);
    assert_eq!(world.result_of(world.asked_by.unwrap(), &first), None);
    world.log();
    world.does(0);
    let refused = world.code_since(&first);
    assert!(refused.is_some_and(|code| code.is_error()), "{refused:?}");
    assert!(!world.endpoint.is_bootstrapping());
    assert_eq!(world.connects_since(), 0);
    world.run(1);
    assert_eq!(world.connects_since(), 1);
}

#[test]
fn a_device_that_bootstraps_by_itself_takes_a_new_dtls_session_for_it() {
    let mut world = listening_and_busy_over_dtls();
    let peer = world.asked_by;
    world.first_change(RequestType::Delete, "/2");
    world.log.clear();
    world.begin();
    assert_eq!(world.bootstraps().len(), 1);
    assert!(world.bootstrap_peer().is_some_and(|new| Some(new) != peer));
    let deleted = world.first_change(RequestType::Delete, "/0/2");
    world.does(0);
    assert_eq!(world.code_since(&deleted), Some(ResponseType::Deleted));
    world.finishes();
}

#[test]
fn a_first_change_that_waits_goes_on_when_the_other_server_is_gone() {
    let mut world = held(Config::default());
    world.objects.6.is_slow = true;
    assert_eq!(world.creates(1, 5), None);
    world.begin();
    let deleted = world.first_change(RequestType::Delete, "/0/2");
    let peer = world.peer(1);
    world.connected.remove(&peer);
    (world.endpoint).disconnected(peer, &mut world.objects, world.now);
    world.settle();
    assert_eq!(world.code_since(&deleted), Some(ResponseType::Deleted));
}

#[test]
fn a_request_in_blocks_that_is_half_there_when_a_bootstrap_begins_waits_too() {
    for config in configs() {
        let is_long = |request: &Packet| request.payload.len() > 16;
        let mut requests = held_requests(&held(config.clone()));
        requests.retain(is_long);
        let of = |object: &[u8]| {
            let paths = (requests.iter()).filter_map(|it| it.get_option(CoapOption::UriPath));
            paths.filter(|path| path.front().unwrap() == object).count()
        };
        assert!(of(b"2") > 0 && of(b"3311") > 0);
        for request in &requests {
            let mut world = held(config.clone());
            let peer = world.peer(1);
            let block = |world: &World, number: usize| {
                let mut block = request.clone();
                let own = world.request(RequestType::Get, "/");
                block.header.message_id = own.header.message_id;
                block.set_token(own.get_token().to_vec());
                let mut rest = request.payload.chunks(16).skip(number);
                block.payload = rest.next().unwrap().to_vec();
                let more = u8::from(rest.next().is_some());
                block.add_option(CoapOption::Block1, vec![(number as u8) << 4 | more << 3]);
                block
            };
            let count = request.payload.len().div_ceil(16);
            world.begin();
            for number in 0..count - 1 {
                let block = block(&world, number);
                let answer = world.result_of(peer, &block);
                assert_eq!(answer, Some(ResponseType::Continue));
            }
            let before = world.objects.5.instances.clone();
            let deleted = world.configures(RequestType::Delete, "/0/2");
            assert_eq!(deleted, Some(ResponseType::Deleted));
            let last = block(&world, count - 1);
            let answer = world.result_of(peer, &last);
            assert_eq!(
                answer,
                Some(ResponseType::ServiceUnavailable),
                "{request:?}"
            );
            assert_eq!(world.objects.5.instances, before);
            world.finishes();
        }
    }
}

#[test]
fn a_server_loses_its_rights_when_only_a_deleted_one_could_get_to_them() {
    for config in configs() {
        let is_kept = config.bootstrap.keep_rights;
        let rights = [
            Rights::new(PARTS, 0, NEW).grant(2, READ),
            Rights::new(2, 0, 1),
            Rights::new(3, 0, 2),
        ];
        let mut world = World::shared_with(config, &[1, 2], &[0], &rights);
        let read = world.says(2, RequestType::Get, "/3311/0/0");
        assert_eq!(read, Some(ResponseType::Content));
        world.begin();
        let deleted = world.configures(RequestType::Delete, "/0/1");
        assert_eq!(deleted, Some(ResponseType::Deleted));
        world.finishes();
        // The part is there, and nobody has access to it.
        assert!(world.objects.6.instances.contains(&0));
        let expected = match is_kept {
            true => ResponseType::Content,
            false => ResponseType::Unauthorized,
        };
        let read = world.says(2, RequestType::Get, "/3311/0/0");
        assert_eq!(read, Some(expected));
        let read = world.says(2, RequestType::Get, "/3/0/16");
        assert_eq!(read, Some(ResponseType::Content));
    }
}

#[test]
fn a_server_still_manages_the_rights_that_it_owns_when_one_that_had_rights_to_them_is_deleted() {
    for config in configs() {
        let rights = [
            Rights::new(PARTS, 0, 2),
            Rights::new(2, 0, 1),
            Rights::new(3, 0, 2),
        ];
        let mut world = World::shared_with(config, &[1, 2], &[0], &rights);
        world.begin();
        let deleted = world.configures(RequestType::Delete, "/0/1");
        assert_eq!(deleted, Some(ResponseType::Deleted));
        world.finishes();
        let read = world.says(2, RequestType::Get, "/2/0");
        assert_eq!(read, Some(ResponseType::Content));
        let right = Node::new(Path::ResourceInstance(2, 0, 2, 2), 15.into());
        let written = world.result(world.peer(2), RequestType::Put, "/2/0/2", &[right]);
        assert_eq!(written, Some(ResponseType::Changed));
        let read = world.says(2, RequestType::Get, "/3311/0/0");
        assert_eq!(read, Some(ResponseType::Content));
    }
}

#[test]
fn rights_that_another_server_owns_keep_the_device_closed_when_one_that_had_rights_to_them_is_deleted()
 {
    for config in configs() {
        let rights = [Rights::new(PARTS, 0, 2), Rights::new(2, 0, 1)];
        let mut world = World::shared_with(config, &[1, 2, 3], &[0], &rights);
        for is_done in [false, true] {
            if is_done {
                world.begin();
                let deleted = world.configures(RequestType::Delete, "/0/1");
                assert_eq!(deleted, Some(ResponseType::Deleted));
                world.finishes();
            }
            let read = world.says(3, RequestType::Get, "/3311/0/0");
            assert_eq!(read, Some(ResponseType::Unauthorized), "{is_done}");
        }
    }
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
    /// Whether an account went that the bootstrap server had itself written. What it wrote for that
    /// goes too.
    own: bool,
}

impl Gone {
    fn has(&self, id: u16, rights: &Rights) -> bool {
        self.all || self.ids.contains(&id) || self.servers.contains(&rights.owner)
    }

    /// The account of this server goes, while there are these rights by ID. An instance of object 2 that
    /// only it can access goes too, whoever has rights by that ("the Object Instance and the
    /// corresponding Access Control Object Instance MUST be deleted": LwM2M Transport 1.1, section
    /// 5.2.5). The owner in an instance can access it (Core 1.1, section 8.1.2.2).
    fn server(&mut self, server: u16, rights: &BTreeMap<u16, Rights>) {
        self.servers.insert(server);
        // One that has gone may have left what it owned to another.
        let is_gone = |owner| self.servers.contains(&owner);
        let owned = (rights.values()).filter(|it| it.object == 2 && is_gone(it.owner));
        let lost = owned.map(|it| it.instance).filter(|id| {
            let managed = rights.get(id).filter(|it| it.instance != NEW);
            managed.is_none_or(|it| it.owner == NEW || is_gone(it.owner))
        });
        let lost: Vec<_> = lost.collect();
        self.ids.extend(lost);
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
    /// The servers whose account it wrote.
    accounts: BTreeSet<u16>,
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

/// What a request of the bootstrap server is to do.
enum Effect {
    Nothing,
    /// It is refused.
    Refused,
    /// It writes these rights, with all else of the instance or without.
    Rights {
        id: u16,
        rights: Rights,
        whole: bool,
    },
    /// It writes a part or the network, or else deletes it.
    Thing(About, bool),
    DeleteRights(u16),
    Account(u16),
    DeleteAccount(u16),
    DeleteAll,
}

/// A request of the bootstrap server that has no answer yet.
struct Asked {
    request: Packet,
    method: RequestType,
    path: String,
    effect: Effect,
}

/// How often what the test is about came to pass.
#[derive(Debug, Default)]
struct Happened {
    opened: u32,
    refused: u32,
    taken: u32,
    /// Objects that answered while the first change waited, and that did not answer in time.
    answered_in_time: u32,
    given_up: u32,
    /// Requests that were refused while the first change waited.
    refused_meanwhile: u32,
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
    /// The first change, while it waits.
    waiting: Option<Asked>,
    /// What was answered meanwhile. The bootstrap server asked for it after that one.
    meanwhile: Vec<(Asked, ResponseType)>,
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
        let kind = dice.roll(8);
        if kind == 1 {
            // Few, of which the first can go with the account of the server that has the second.
            access.put(Rights::new(3, 0, dice.one_of(&[1, NEW])).grant(1, ALL));
            access.put(Rights::new(2, 0, 2));
        } else if kind > 1 {
            access.put(Rights::new(3, 0, 1));
            if dice.roll(3) == 0 {
                access.put(Rights::new(2, dice.roll(3), dice.one_of(&SERVERS)));
            }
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
            waiting: None,
            meanwhile: Vec::new(),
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
            // The application is often soon done.
            (Some(_), 0..2) => 18,
            // And an object often soon answers what a bootstrap waits for.
            (None, 0) if self.waiting.is_some() => 8,
            _ => self.dice.roll(24),
        };
        match what {
            what @ 0..8 => {
                let Some(peer) = self.peer(server) else {
                    return given;
                };
                let world = &mut self.world;
                world.objects.6.is_slow = self.dice.roll(2) == 0;
                world.objects.6.is_eager = self.dice.roll(2) == 0;
                match what {
                    0..3 => {
                        let node = Node::new(Path::Resource(PARTS, part, 0), 1.into());
                        let answer = world.result(peer, RequestType::Post, "/3311", &[node]);
                        if answer == Some(ResponseType::Created) {
                            given.created = Some((server, (PARTS, part)));
                        }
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
                // It does one thing after the other with the same part.
                let part = tickets[index].act.part();
                let first = tickets.iter().position(|open| open.act.part() == part);
                let index = first.unwrap();
                let mut servers = self.world.endpoint.servers.iter();
                let asked = servers.find(|it| it.client.has_given(&tickets[index].ticket));
                let asked = asked.unwrap().account.short_server_id;
                match tickets[index].act {
                    Act::Create(instance) => given.created = Some((asked, (PARTS, instance))),
                    Act::Delete(_) => given.deleter = Some(asked),
                }
                let waited = self.waiting.is_some();
                self.world.does(index);
                self.happened.answered_in_time += u32::from(waited);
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
            20..23 => self.swap(&mut given),
            23 => self.world.now += Duration::from_secs(60),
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
                self.waiting = None;
                self.meanwhile.clear();
            }
        }
        given
    }

    /// Has the object undo what nobody waits for any more.
    fn give_up(&mut self) {
        let endpoint = &self.world.endpoint;
        let awaits =
            |open: &Open| (endpoint.servers.iter()).any(|it| it.client.awaits(&open.ticket));
        let parts = &mut self.world.objects.6;
        let (open, given_up): (Vec<_>, Vec<_>) =
            mem::take(&mut parts.tickets).into_iter().partition(awaits);
        parts.tickets = open;
        self.happened.given_up += given_up.len() as u32;
        for open in given_up.iter().filter(|open| open.is_done) {
            parts.does(match open.act {
                Act::Create(part) => Act::Delete(part),
                Act::Delete(part) => Act::Create(part),
            });
        }
    }

    /// Hears what became of the first change, if it waited for this.
    fn hear(&mut self) {
        let Some(asked) = self.waiting.take() else {
            return;
        };
        match self.world.code_since(&asked.request) {
            Some(code) => {
                self.answered(asked, code);
                for (asked, code) in mem::take(&mut self.meanwhile) {
                    self.happened.refused_meanwhile += 1;
                    self.answered(asked, code);
                }
            }
            None if self.world.asked_by.is_some() => self.waiting = Some(asked),
            None => self.meanwhile.clear(),
        }
    }

    /// Has the bootstrap server ask for something.
    fn ask(&mut self, method: RequestType, path: &str, nodes: &[Node], effect: Effect) {
        let request = self.world.request_with(method, path, nodes);
        self.ask_with(request, method, path, effect);
    }

    fn ask_with(&mut self, request: Packet, method: RequestType, path: &str, effect: Effect) {
        let answer = (self.world).result_of(self.world.asked_by.unwrap(), &request);
        let asked = Asked {
            request,
            method,
            path: path.to_string(),
            effect,
        };
        match answer {
            Some(code) if self.waiting.is_some() => self.meanwhile.push((asked, code)),
            Some(code) => self.answered(asked, code),
            // Any other while one waits is lost.
            None if self.waiting.is_none() => self.waiting = Some(asked),
            None => {}
        }
    }

    /// Notes what a request has done.
    fn answered(&mut self, asked: Asked, code: ResponseType) {
        let configured = &mut self.configured;
        configured.answered(asked.method, &asked.path, Some(code));
        if !matches!(code, ResponseType::Changed | ResponseType::Deleted) {
            if let Effect::DeleteRights(id) = asked.effect {
                configured.written.remove(&id);
            }
            return;
        }
        let configured = &mut self.configured;
        match asked.effect {
            Effect::Nothing => {}
            Effect::Refused => panic!("{} was taken", asked.path),
            Effect::Rights { id, rights, whole } => {
                let there = configured.written.get(&id);
                let there = there.or_else(|| self.world.objects.5.instances.get(&id));
                let written = match (whole, there.cloned()) {
                    (true, _) => rights,
                    // The owner may be another since an account was deleted, as it can see.
                    (false, Some(there)) => Rights {
                        rights: rights.rights,
                        owner: self.world.owner_seen(id).unwrap_or(there.owner),
                        ..there
                    },
                    (false, None) => return,
                };
                self.configured.written.insert(id, written);
            }
            Effect::Thing(about, is_there) => {
                configured.wrote.insert(about, is_there);
            }
            Effect::DeleteRights(id) => {
                configured.written.remove(&id);
                configured.gone.ids.insert(id);
            }
            Effect::Account(server) => {
                configured.accounts.insert(server);
            }
            Effect::DeleteAccount(server) => {
                configured.gone.own |= configured.accounts.contains(&server);
                let mut there = self.world.objects.5.instances.clone();
                there.extend(configured.written.clone());
                configured.gone.server(server, &there);
            }
            Effect::DeleteAll => {
                let wrote = &mut configured.wrote;
                wrote.values_mut().for_each(|is_there| *is_there = false);
                wrote.insert(NETWORK, false);
            }
        }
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
        if answer == Some(ResponseType::Created) {
            given.created = Some((server, (PARTS, new)));
        }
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
        if self.world.asked_by.is_none() {
            if self.world.changes.is_none() {
                self.configured = Configured::default();
                // Often an object is still at something when a bootstrap begins.
                if let Some(peer) = self.peer(server) {
                    self.world.objects.6.is_slow = true;
                    self.world.objects.6.is_eager = self.dice.roll(2) == 0;
                    let path = format!("/3311/{part}");
                    (self.world).result(peer, RequestType::Delete, &path, &[]);
                }
                self.world.begin();
            }
            return;
        }
        let id = self.dice.roll(self.few + 1);
        let what = match self.waiting {
            // Its next request is often one that is refused at once.
            Some(_) if self.dice.roll(2) == 0 => 14,
            _ => self.dice.roll(25),
        };
        match what {
            what @ 0..7 => {
                let (path, effect) = match what {
                    0 => ("/2".to_string(), Effect::Nothing),
                    1 if self.dice.roll(4) == 0 => ("/".to_string(), Effect::DeleteAll),
                    1..4 => (format!("/2/{id}"), Effect::DeleteRights(id)),
                    4 | 5 => (format!("/0/{server}"), Effect::DeleteAccount(server)),
                    _ => (format!("/3311/{part}"), Effect::Thing((PARTS, part), false)),
                };
                self.ask(RequestType::Delete, &path, &[], effect);
            }
            7..9 => {
                self.world.configuration.clear();
                self.world.configure(&[(server, &[])]);
                for (method, path, nodes) in mem::take(&mut self.world.configuration) {
                    self.ask(method, &path, &nodes, Effect::Account(server));
                }
            }
            what @ 9..14 => {
                let about = self.dice.one_of(&[
                    (PARTS, 0),
                    (PARTS, 1),
                    (PARTS, NEW),
                    (3, 0),
                    NETWORK,
                    (2, id),
                    (2, 0),
                ]);
                let rights = self.some_rights(about);
                let whole = what < 11;
                let nodes = Self::nodes(id, &rights, whole);
                let path = match whole {
                    true => format!("/2/{id}"),
                    false => format!("/2/{id}/2"),
                };
                let effect = Effect::Rights { id, rights, whole };
                self.ask(RequestType::Put, &path, &nodes, effect);
            }
            14 | 15 => self.write_refused(id),
            what @ 16..20 => {
                let (about, value) = match what {
                    16..19 => (NETWORK, (2, -80)),
                    _ => ((PARTS, part), (0, 1)),
                };
                let mut path = format!("/{}/{}", about.0, about.1);
                if what == 16 {
                    let effect = Effect::Thing(about, false);
                    return self.ask(RequestType::Delete, &path, &[], effect);
                }
                let resource = Path::Resource(about.0, about.1, value.0);
                if self.dice.roll(2) == 0 {
                    path += &format!("/{}", value.0);
                }
                let node = Node::new(resource, value.1.into());
                self.ask(RequestType::Put, &path, &[node], Effect::Thing(about, true));
            }
            _ if self.waiting.is_none() => {
                self.world.configures(RequestType::Post, "/bs");
            }
            _ => {}
        }
    }

    /// The bootstrap server writes rights that the device cannot take.
    fn write_refused(&mut self, id: u16) {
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
        self.ask_with(request, RequestType::Put, &path, Effect::Refused);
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
                Event::Bootstrap(bootstrap::Event::Finished { .. }) => self.world.asked_by = None,
                Event::Bootstrap(bootstrap::Event::Failed { .. }) => {
                    // The device begins the next one by itself.
                    self.world.asked_by = None;
                    self.configured = Configured::default();
                }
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
        let loses_own = !self.protected && given.gone.own;
        let owner = before.entry(NETWORK).map(|rights| rights.owner);
        let is_owner_gone = owner.is_some_and(|owner| given.gone.servers.contains(&owner));
        let may_lose = loses_own || !self.protected && network != Some(true) && is_owner_gone;
        if !may_lose || after.has_network {
            assert_eq!(after.has_network, network.unwrap_or(before.has_network));
        }
        for ((_, part), _) in (given.wrote.iter()).filter(|(about, is)| about.0 == PARTS && **is) {
            let is_there = loses_own || after.parts.contains(part);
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
            let maker = given.created.filter(|(_, it)| *it == about);
            for server in &after.accounts {
                // Rights that there were before the part stay, but not when a server makes it.
                let mut allowed = match maker {
                    Some((maker, _)) if maker == *server => ALL,
                    Some(_) => AccessRights::NONE,
                    None => before.rights(*server, about),
                };
                // A server whose account is written anew has what the default gives, but for where it
                // had nothing.
                if !self.protected
                    && given.gone.servers.contains(server)
                    && allowed != AccessRights::NONE
                    && let Some(entry) = before.entry(about)
                {
                    allowed = allowed | entry.rights.get(&0).copied().unwrap_or_default();
                }
                // An owner can give itself any at any time.
                let is_owner = before.entry(about).is_some_and(|it| it.owner == *server);
                if is_owner && maker.is_none() && about.1 != NEW {
                    allowed = allowed | ALL;
                }
                let written = given.rights.iter();
                for entry in written.filter(|it| (it.object, it.instance) == about) {
                    allowed = allowed | given_by(entry, *server);
                    // An owner whose account is written anew is as any other.
                    if about.1 != NEW {
                        allowed = allowed | entry.rights.get(&0).copied().unwrap_or_default();
                    }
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
            run.hear();
            run.give_up();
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
    fn counts(&self) -> [u32; 18] {
        [
            self.opened,
            self.refused,
            self.taken,
            self.answered_in_time,
            self.given_up,
            self.refused_meanwhile,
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
        self.answered_in_time += other.answered_in_time;
        self.given_up += other.given_up;
        self.refused_meanwhile += other.refused_meanwhile;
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

#[test]
fn a_connection_on_which_a_first_change_waits_is_still_one_that_listens() {
    for mut world in [
        listening_and_busy(Config::default()),
        listening_and_busy_over_dtls(),
    ] {
        world.first_change(RequestType::Delete, "/2");
        assert!(world.endpoint.is_listening(world.asked_by.unwrap()));
    }
}

#[test]
fn a_first_change_that_waited_too_long_and_is_refused_uses_up_its_dtls_session() {
    let mut world = listening_and_busy_over_dtls();
    let mut first = world.request(RequestType::Put, "/0/2/0/0/0");
    first.header.set_type(MessageType::NonConfirmable);
    assert_eq!(world.result_of(world.asked_by.unwrap(), &first), None);
    world.log();
    // The object never answers.
    world.run(10);
    let refused = world.code_since(&first);
    assert!(refused.is_some_and(|code| code.is_error()), "{refused:?}");
    assert!(!world.endpoint.is_bootstrapping());
    assert_eq!(world.connects_since(), 1);
}

#[test]
fn a_first_change_that_waits_right_after_a_bootstrap_keeps_its_dtls_session() {
    let mut world = listening_and_busy_over_dtls();
    world.does(0);
    world.begin();
    world.asked_by = world.bootstrap_peer();
    world.finishes();
    assert_eq!(world.creates(1, 6), None);
    // While the last answer may still have to be sent again.
    let first = world.first_change(RequestType::Delete, "/2");
    world.run(1);
    world.does(0);
    assert_eq!(world.code_since(&first), Some(ResponseType::Deleted));
}
