//! Devices and servers that know each other by their raw public keys.

use std::{
    future::poll_fn,
    pin::pin,
    task::{Context, Poll, Waker},
};

use embassy_time::MockDriver;
use lwm2m_core::{bootstrap::Matching, dtls::HandshakeParams};
use lwm2m_embassy::{PublicKeyIdentifier, RawKeyPair, RawPublicKey, RawPublicKeys, dtls_server};

use sha2::{Digest, Sha256};

use super::*;
use crate::raw_keys::{keys, pair, shown};

const DEVICE_KEY: u8 = 1;
const SERVER_KEY: u8 = 2;
const OTHER_KEY: u8 = 3;
/// What `dtls-rs` has as the longest datagram of a server.
const USUAL: usize = 1150;

/// A world whose server knows [`DEVICE_KEY`], and whose device goes there with these keys.
fn with_keys(keys: RawPublicKeys, longest: usize) -> (World, Front) {
    let mut world = World::new();
    world.stop_client();
    world.server = Rc::new(RefCell::new(test_server()));
    let server = Rc::clone(&world.server);
    let credentials = shown(SERVER_KEY, DEVICE_KEY);
    let front = Front::start_with(&mut world, SECURE_PORT, credentials, longest, server);
    world.remote = Remote::secure((SERVER, SECURE_PORT), keys);
    world.run_client();
    world.listen();
    (world, front)
}

/// RFC 7252, section 9.1.3.2. The name goes along, and after the session has ended the next one goes on
/// with it (RFC 7925, section 7).
#[test]
fn a_device_registers_with_raw_public_keys_and_goes_on_with_its_session() {
    let name = "lwm2m.example.com";
    let keys = keys(DEVICE_KEY, SERVER_KEY).with_server_name(name).unwrap();
    let (mut world, front) = with_keys(keys, USUAL);
    world.client.register();
    assert_eq!(world.until_event(1), Event::Registered);
    assert_eq!(world.client.dtls_failure(), None);
    assert_works(&mut world, &front);
    world.events();
    front.order.signal(Order::Close);
    assert_eq!(
        world.until_event(5),
        Event::RegistrationLost(Failure::Disconnected)
    );
    world.until(100, |world| world.client.is_registered());
    assert_works(&mut world, &front);
    assert_eq!(*front.resumed.borrow(), [false, true]);
    let asked_for = Some(name.to_owned());
    assert_eq!(*front.names.borrow(), [asked_for.clone(), asked_for]);
}

/// The handshake has more and longer messages than one with a pre-shared key. In small datagrams they
/// come in many parts.
#[test]
fn it_registers_with_raw_public_keys_whichever_datagram_is_lost_repeated_or_late() {
    for longest in [USUAL, 200] {
        for fault in faults() {
            let size = u16::try_from(longest).unwrap();
            let handshake = HandshakeParams::DEFAULT.with_max_datagram(size);
            let keys = keys(DEVICE_KEY, SERVER_KEY).with_handshake(handshake);
            let (mut world, front) = with_keys(keys, longest);
            set_fault(&front, fault);
            world.client.register();
            world.until(60, |world| world.client.is_registered());
            assert_eq!(world.events(), [Event::Registered], "{longest} {fault:?}");
            assert_works(&mut world, &front);
            assert_eq!(front.connected.borrow().len(), 1, "{longest} {fault:?}");
        }
    }
}

/// The public key in the ClientKeyExchange of a datagram, if that has one (RFC 8422, section 5.7).
fn ephemeral_key(mut datagram: &[u8]) -> Option<Vec<u8>> {
    while let [kind, _, _, _, epoch, _, _, _, _, _, _, high, low, rest @ ..] = datagram {
        let (record, next) = rest.split_at(u16::from_be_bytes([*high, *low]).into());
        // After the header of the message there is the length of the point.
        if (*kind, *epoch, record[0]) == (22, 0, 16) {
            return Some(record[13..].to_vec());
        }
        datagram = next;
    }
    None
}

/// RFC 7925, section 9.
#[test]
fn each_handshake_of_a_device_has_an_ephemeral_key_of_its_own() {
    let (mut world, front) = with_keys(keys(DEVICE_KEY, SERVER_KEY), USUAL);
    let seen = Rc::<RefCell<Vec<Vec<u8>>>>::default();
    let to = Rc::clone(&seen);
    front.to_server.with(move |datagram| {
        to.borrow_mut().extend(ephemeral_key(datagram));
        datagram.to_vec()
    });
    world.client.register();
    world.until(10, |world| world.client.is_registered());
    // A server that has forgotten the session makes the next handshake a whole one.
    front.order.signal(Order::Forget);
    world.settle();
    world.client.update();
    world.until(400, |_| front.connected.borrow().len() == 2);
    assert_eq!(*front.resumed.borrow(), [false, false]);
    let seen = seen.borrow();
    assert_eq!(seen.len(), 2);
    assert!(seen.iter().all(|key| key.len() == 65));
    assert_ne!(seen[0], seen[1]);
}

#[test]
fn it_registers_with_raw_public_keys_over_a_bad_link() {
    for longest in [USUAL, 200] {
        for seed in 0..20 {
            let (mut world, front) = with_keys(keys(DEVICE_KEY, SERVER_KEY), longest);
            set_bad_link(&front, seed);
            world.client.register();
            world.until(900, |world| world.client.is_registered());
        }
    }
}

/// The alerts that the device sends from now on, without encryption.
fn alerts_to(front: &Front) -> Rc<RefCell<Vec<Vec<u8>>>> {
    let alerts = Rc::<RefCell<Vec<Vec<u8>>>>::default();
    let heard = Rc::clone(&alerts);
    front.to_server.with(move |datagram| {
        if datagram[0] == 21 {
            heard.borrow_mut().push(datagram[13..].to_vec());
        }
        datagram.to_vec()
    });
    alerts
}

/// LwM2M Transport 1.1, section 5.2.8.2.
#[test]
fn a_device_refuses_a_server_with_another_raw_public_key_and_tells_it() {
    let (mut world, front) = with_keys(keys(DEVICE_KEY, OTHER_KEY), USUAL);
    let alerts = alerts_to(&front);
    world.client.register();
    world.settle();
    let failure = world.client.dtls_failure();
    assert_eq!(failure, Some(DtlsFailure::OtherPublicKey));
    // handshake_failure
    assert_eq!(*alerts.borrow(), [[2, 40]]);
    assert_eq!(noted_alert(&world), None);
    assert!(front.connected.borrow().is_empty());
    let failed = world.until_event(100);
    assert!(matches!(failed, Event::RegisterFailed { .. }), "{failed:?}");
    assert_eq!(world.registration(), None);
}

/// RFC 7252, section 9.1.3.2.1.
#[test]
fn a_device_can_know_its_server_by_the_identifier_of_its_key() {
    for (server, is_right) in [(SERVER_KEY, true), (OTHER_KEY, false)] {
        let own = pair(DEVICE_KEY);
        let own = RawKeyPair::new(RawPublicKey::new(own.public).unwrap(), own.private).unwrap();
        let identifier = PublicKeyIdentifier::sha_256_120(&pair(server).public);
        let keys = RawPublicKeys::with_identifier(own, identifier);
        let (mut world, front) = with_keys(keys, USUAL);
        world.client.register();
        if is_right {
            assert_eq!(world.until_event(1), Event::Registered);
            assert_works(&mut world, &front);
        } else {
            world.settle();
            let failure = world.client.dtls_failure();
            assert_eq!(failure, Some(DtlsFailure::OtherPublicKey));
            assert!(front.connected.borrow().is_empty());
        }
    }
}

/// Flips the last bit of the signature in a ServerKeyExchange, if the datagram has one (RFC 8422, section 5.4).
fn with_another_signature(datagram: &[u8]) -> Vec<u8> {
    let mut changed = datagram.to_vec();
    let mut at = 0;
    while let Some(
        [
            kind,
            _,
            _,
            _,
            epoch,
            _,
            _,
            _,
            _,
            _,
            _,
            high,
            low,
            message,
            ..,
        ],
    ) = datagram.get(at..)
    {
        let next = at + 13 + usize::from(u16::from_be_bytes([*high, *low]));
        if (*kind, *epoch, *message) == (22, 0, 12) {
            changed[next - 1] ^= 1;
        }
        at = next;
    }
    changed
}

/// RFC 8422, section 5.4: the client verifies the signature with the public key of the server. Without that
/// anyone could show the public key, which is no secret.
#[test]
fn a_device_refuses_a_server_that_does_not_have_the_private_key_and_tells_it() {
    let (mut world, front) = with_keys(keys(DEVICE_KEY, SERVER_KEY), USUAL);
    let changed = Rc::<Cell<usize>>::default();
    let counts = Rc::clone(&changed);
    front.to_device.with(move |datagram| {
        let other = with_another_signature(datagram);
        counts.set(counts.get() + usize::from(other != datagram));
        other
    });
    let alerts = alerts_to(&front);
    world.client.register();
    world.settle();
    assert_eq!(changed.get(), 1);
    assert_eq!(world.client.dtls_failure(), Some(DtlsFailure::Refused));
    // decrypt_error
    assert_eq!(*alerts.borrow(), [[2, 51]]);
    assert!(front.connected.borrow().is_empty());
    let failed = world.until_event(100);
    assert!(matches!(failed, Event::RegisterFailed { .. }), "{failed:?}");
    assert_eq!(world.registration(), None);
}

/// RFC 6066, section 4.
#[test]
fn a_device_with_raw_public_keys_asks_for_small_records() {
    let keys = keys(DEVICE_KEY, SERVER_KEY).with_max_fragment_length(MaxFragmentLength::Bytes512);
    let (mut world, front) = with_keys(keys, USUAL);
    world.client.register();
    assert_eq!(world.until_event(1), Event::Registered);
    let asked_for = Some(dtls::MaxFragmentLength::Bytes512);
    assert_eq!(*front.records.borrow(), [asked_for]);
}

/// RFC 7925, section 11. By default it would have sent again after 1 to 2 seconds.
#[test]
fn a_handshake_with_raw_public_keys_waits_as_long_as_it_is_told() {
    let handshake = HandshakeParams::DEFAULT.with_first_wait(Duration::from_secs(9));
    let keys = keys(DEVICE_KEY, SERVER_KEY).with_handshake(handshake);
    let (mut world, front) = with_keys(keys, USUAL);
    front.to_device.set(|_| Fate::Lost);
    world.client.register();
    world.pass(6);
    assert_eq!(front.to_server.count.get(), 1);
    world.pass(6);
    assert_eq!(front.to_server.count.get(), 2);
}

/// LwM2M Transport 1.1, section 5.2.9.
#[test]
fn a_device_whose_raw_public_key_the_server_does_not_know_is_told() {
    for outlasts in [false, true] {
        let mut keys = keys(OTHER_KEY, SERVER_KEY);
        if outlasts {
            keys = keys.outlast_alerts();
        }
        let (mut world, front) = with_keys(keys, USUAL);
        world.client.register();
        world.settle();
        let refused = Some(DtlsFailure::Alert(40));
        // With the other setting it goes on for its 60 seconds.
        let expected = refused.filter(|_| !outlasts);
        assert_eq!(world.client.dtls_failure(), expected);
        world.until(70, |world| world.client.dtls_failure() == refused);
        assert!(front.connected.borrow().is_empty());
        assert_eq!(world.registration(), None);
    }
}

/// RFC 9325, section 4.4.
#[test]
fn a_worn_session_with_raw_public_keys_is_replaced() {
    let (mut world, front) = with_keys(keys(DEVICE_KEY, SERVER_KEY).worn_after(10), USUAL);
    world.client.register();
    assert_eq!(world.until_event(1), Event::Registered);
    for _ in 0..8 {
        assert_works(&mut world, &front);
    }
    world.until(100, |_| front.connected.borrow().len() > 1);
    assert!(front.resumed.borrow().ends_with(&[true]));
}

/// The one that the bootstrap server writes (Security Mode 1), for a server with this key.
fn account(id: u16, port: u16, server: u8) -> Account {
    let own = pair(DEVICE_KEY);
    let credentials = Credentials::RawPublicKey {
        public_key: own.public,
        private_key: own.private,
        server_public_key: pair(server).public,
    };
    let uri = format!("coaps://{SERVER}:{port}");
    let mut account = Account::new(id, uri, credentials);
    account.lifetime = LIFETIME;
    account
}

/// For a bootstrap server and three others.
const SOCKETS: usize = 4;
const SERVERS: [(u16, u8); 3] = [
    (SECURE_PORT, SERVER_KEY),
    (SECOND_PORT, OTHER_KEY),
    (5686, 6),
];

/// How often the device may still run, if there is a limit.
#[derive(Default)]
struct Turns {
    left: Cell<Option<usize>>,
    waker: RefCell<Option<Waker>>,
}

impl Turns {
    fn give(&self, turns: Option<usize>) {
        self.left.set(turns);
        self.waker.take().inspect(Waker::wake_by_ref);
    }

    /// Whether there is one, which is then gone.
    fn take(&self, cx: &Context<'_>) -> bool {
        let left = self.left.get();
        if left == Some(0) {
            *self.waker.borrow_mut() = Some(cx.waker().clone());
            return false;
        }
        self.left.set(left.map(|left| left - 1));
        true
    }
}

thread_local!(static SEEDS: Cell<usize> = const { Cell::new(0) });

/// As [`count`], and notes each seed: a session of the device takes one when it is made.
fn note_seed(bytes: &mut [u8]) {
    SEEDS.set(SEEDS.get() + usize::from(bytes.len() == 32));
    count(bytes);
}

/// A device that has raw public keys for the bootstrap server, and its servers.
struct Provided {
    world: World,
    endpoint: Rc<Endpoint<Objects, Random, SOCKETS>>,
    events: Rc<RefCell<Vec<EndpointEvent>>>,
    provisioning: Front,
    servers: Vec<Front>,
    turns: Rc<Turns>,
}

/// The bootstrap server gives the device the first of [`SERVERS`], and `write` adds each of their accounts.
fn provided(
    number: usize,
    config: lwm2m_client::endpoint::Config,
    write: impl Fn(Configuration, Account) -> Configuration + 'static,
) -> Provided {
    const FACTORY_KEY: u8 = 4;
    const PROVISIONING_KEY: u8 = 5;
    let mut world = quiet_world();
    let mut fronts = Vec::new();
    for (port, key) in &SERVERS[..number] {
        let server = Rc::new(RefCell::new(test_server()));
        if fronts.is_empty() {
            world.server = Rc::clone(&server);
        }
        let credentials = shown(*key, DEVICE_KEY);
        let front = Front::start_with(&mut world, *port, credentials, USUAL, server);
        fronts.push(front);
    }
    let provider = move |_: &_, _: &BootstrapRequest| {
        let mut configuration = Configuration::new().delete(Path::Root);
        for (id, (port, key)) in (1..).zip(&SERVERS[..number]) {
            configuration = write(configuration, account(id, *port, *key));
        }
        Ok(configuration)
    };
    let provisions = BootstrapServer::with_access(
        bootstrap::Config::default(),
        count as Random,
        provider,
        AnyNameFromAnywhere,
    );
    let credentials = shown(PROVISIONING_KEY, FACTORY_KEY);
    let provisioning =
        Front::start_with(&mut world, BOOTSTRAP_PORT, credentials, USUAL, provisions);

    let own = pair(FACTORY_KEY);
    let credentials = Credentials::RawPublicKey {
        public_key: own.public,
        private_key: own.private,
        server_public_key: pair(PROVISIONING_KEY).public,
    };
    let uri = format!("coaps://{SERVER}:{BOOTSTRAP_PORT}");
    let objects: Objects = (
        Security::new(SecurityAccount::bootstrap(uri, credentials)),
        Server::default(),
        Device::default(),
        AccessControl::default(),
    );
    let parameters = Register::new("device", LIFETIME);
    let endpoint = Endpoint::new(parameters, objects, config, note_seed as Random);
    let endpoint = Rc::new(endpoint.unwrap());
    let events = Rc::<RefCell<Vec<_>>>::default();
    let (listens, to) = (Rc::clone(&endpoint), Rc::clone(&events));
    world.spawn(async move {
        loop {
            let event = listens.next_event().await;
            to.borrow_mut().push(event);
        }
    });
    let turns = Rc::<Turns>::default();
    let (runs, stack, limit) = (Rc::clone(&endpoint), world.device, Rc::clone(&turns));
    world.spawn(async move {
        let mut buffers = EndpointBuffers::<SOCKETS, 1280>::new();
        let address = move |objects: &Objects, instance| {
            let (_, port, keys) = dtls_server(objects.0.accounts.get(&instance)?)?;
            Some(Remote::secure((SERVER, port), keys))
        };
        let store = |_: &_, _: &_, _| ready(Ok::<_, ()>(()));
        let mut run = pin!(runs.run(stack, &mut buffers, address, store));
        poll_fn(|cx| match limit.take(cx) {
            true => run.as_mut().poll(cx),
            false => Poll::Pending,
        })
        .await
    });
    endpoint.start().unwrap();
    Provided {
        world,
        endpoint,
        events,
        provisioning,
        servers: fronts,
        turns,
    }
}

/// LwM2M Core 1.1, appendix E.1: Matching Type 1 has the SHA-256 hash of the key.
#[test]
fn an_endpoint_registers_with_a_server_of_which_a_bootstrap_gives_the_hash() {
    for (server, is_right) in [(SERVER_KEY, true), (OTHER_KEY, false)] {
        let mut it = provided(1, default_endpoint_config(), move |to, mut account| {
            account.handshake.matching = Matching::Sha256;
            if let Credentials::RawPublicKey {
                server_public_key, ..
            } = &mut account.credentials
            {
                *server_public_key = Sha256::digest(pair(server).public).to_vec();
            }
            to.server(&account)
        });
        let connected = Rc::clone(&it.servers[0].connected);
        if is_right {
            it.world.until(30, |_| it.endpoint.is_registered(1));
        } else {
            it.world.pass(30);
            assert!(!it.endpoint.is_registered(1));
        }
        assert_eq!(connected.borrow().is_empty(), !is_right);
    }
}

/// LwM2M Core 1.1, appendix E.1. The device has raw public keys for the bootstrap server too, which then
/// gives it others, and the name of the server.
#[test]
fn an_endpoint_registers_with_the_raw_public_keys_that_a_bootstrap_gives_it() {
    const NAME: &str = "lwm2m.example.com";
    let mut it = provided(1, default_endpoint_config(), |to, mut account| {
        account.handshake.server_name = Some(NAME.to_owned());
        to.server(&account)
    });
    let (world, front) = (&mut it.world, &it.servers[0]);
    world.until(30, |_| it.endpoint.is_registered(1));
    assert_eq!(it.provisioning.connected.borrow().len(), 1);
    assert_eq!(*it.provisioning.names.borrow(), [None]);
    assert_eq!(*front.names.borrow(), [Some(NAME.to_owned())]);
    world.send(&Request::read(Path::Object(3)));
    front.order.signal(Order::Go);
    world.until(5, |world| world.answer().is_some());
}

/// Gives the device one turn after the other until this is so. Each time all datagrams are there that the
/// servers had to send. In no turn may it make two sessions, or complete two.
#[track_caller]
fn one_by_one(it: &mut Provided, mut done: impl FnMut(&Provided) -> bool) {
    it.turns.give(Some(0));
    let count = |it: &Provided| {
        let completed = it.servers.iter().chain([&it.provisioning]);
        let completed = completed.map(|front| front.connected.borrow().len());
        [SEEDS.get(), completed.sum()]
    };
    while !done(it) {
        it.world.settle();
        let before = count(it);
        it.turns.give(Some(1));
        it.world.settle();
        let after = count(it);
        assert!(after[0] <= before[0] + 1 && after[1] <= before[1] + 1);
        MockDriver::get().advance(embassy_time::Duration::from_millis(10));
    }
    it.turns.give(None);
}

/// Each session computes for a second or more on a microcontroller, and a watchdog waits: when the device
/// gets its servers, and when all of its sessions have ended at once, with the server of each still there or not.
#[test]
fn an_endpoint_lets_other_tasks_run_between_the_sessions_of_its_servers() {
    let mut it = provided(3, default_endpoint_config(), |to, it| to.server(&it));
    let are_registered = |it: &Provided| (1..=3).all(|id| it.endpoint.is_registered(id));
    one_by_one(&mut it, are_registered);
    for address in [77, 78] {
        if address == 78 {
            for front in &it.servers {
                front.order.signal(Order::Forget);
            }
            it.world.settle();
        }
        let other = Ipv4Address::new(10, 0, 0, address);
        let config = ConfigV4::Static(common::address(other));
        it.world.device.set_config_v4(config);
        let sessions = 1 + usize::from(address - 76);
        one_by_one(&mut it, |it| {
            let mut servers = it.servers.iter();
            servers.all(|front| front.connected.borrow().len() == sessions) && are_registered(it)
        });
        // With the one of the bootstrap server, which the device keeps.
        assert_eq!(SEEDS.get(), 4 * sessions);
    }
}

/// The account of a server, with all that the Server object can hold.
fn with_all_values(to: Configuration, account: Account) -> Configuration {
    let id = account.instance;
    let node = |resource, value| Node::new(Path::Resource(1, id, resource), value);
    let numbers = [2, 3].map(|it| node(it, Value::Integer(1)));
    let more = [5].map(|it| node(it, Value::Integer(600)));
    let times = [13, 14, 17, 18, 19, 20].map(|it| node(it, Value::Unsigned(5)));
    let switches = [15, 16, 23].map(|it| node(it, Value::Boolean(false)));
    let all = numbers.into_iter().chain(more).chain(times).chain(switches);
    // What an instance has goes when it is written again.
    let first = [
        node(0, Value::Integer(id.into())),
        node(1, Value::Integer(LIFETIME.into())),
        node(6, Value::Boolean(true)),
        node(7, Value::String("U".to_owned())),
    ];
    to.server(&account)
        .write(Path::Instance(1, id), all.chain(first))
}

/// What the documentation of [`lwm2m_embassy::default_bootstrap_config`] says.
#[test]
fn three_servers_with_raw_public_keys_fit_unless_their_accounts_have_all_values() {
    type Write = fn(Configuration, Account) -> Configuration;
    let usual: Write = |to, account| to.server(&account);
    for (write, values, stored, is_taken) in [
        (usual, 64, 4 * 1024, true),
        (with_all_values, 64, 5 * 1024, false),
        (with_all_values, 96, 4 * 1024, false),
        (with_all_values, 96, 5 * 1024, true),
    ] {
        let mut config = default_endpoint_config();
        let limits = &mut config.bootstrap;
        assert_eq!((limits.max_values, limits.max_stored_size), (64, 4 * 1024));
        (limits.max_values, limits.max_stored_size) = (values, stored);
        let mut it = provided(3, config, write);
        it.world.pass(20);
        let registered = (1..=3).filter(|id| it.endpoint.is_registered(*id)).count();
        let events = it.events.borrow();
        assert_eq!(registered, if is_taken { 3 } else { 0 }, "{events:?}");
    }
}
