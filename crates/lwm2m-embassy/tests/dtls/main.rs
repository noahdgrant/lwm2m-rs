//! Devices that have keys, and servers behind DTLS on another network stack.

#![cfg(feature = "dtls")]

#[path = "../common/mod.rs"]
mod common;
#[cfg(feature = "raw-public-keys")]
mod raw;
#[cfg(feature = "raw-public-keys")]
mod raw_keys;
mod secure;
mod warnings;

use std::{
    cell::{Cell, RefCell},
    collections::HashSet,
    convert::Infallible,
    future::{pending, ready},
    rc::Rc,
    time::Duration,
};

use common::{DEVICE, LIFETIME, Random, SERVER, World, address, count, test_server};
use embassy_futures::select::select;
use embassy_net::{ConfigV4, IpEndpoint, Ipv4Address};
use embassy_sync::{blocking_mutex::raw::NoopRawMutex, signal::Signal};
use embassy_time::Instant;
use lwm2m_client::{
    AccountState, Event, Failure,
    bootstrap::{Changes, Failure as BootstrapFailure},
    endpoint::Event as EndpointEvent,
    objects::{AccessControl, Credentials, Device, Security, SecurityAccount, Server},
};
use lwm2m_core::{
    bootstrap::BootstrapRequest,
    data::{DataFormat, Node, Value},
    path::Path,
    registration::{ProtocolVersion, Register, Update},
};
use lwm2m_embassy::{
    Bootstrap, BootstrapError, Bootstrapped, Buffers, Client, DtlsFailure, Endpoint,
    EndpointBuffers, MaxFragmentLength, PreSharedKey, Remote, coaps_server,
    default_bootstrap_config, default_client_config, default_endpoint_config,
};
use lwm2m_server::{
    AnyNameFromAnywhere, Content, Request, RequestError,
    bootstrap::{self, Account, BootstrapServer, Configuration},
};
use secure::{Fate, Front, Heard, Order};

type Said = bootstrap::Event<IpEndpoint>;

const ON: Path = Path::Resource(3311, 0, 5850);
const SECURE_PORT: u16 = 5684;
const SECOND_PORT: u16 = 5685;
const BOOTSTRAP_PORT: u16 = 5784;

const IDENTITY: &str = "device";
const KEY: &[u8] = b"0123456789abcdef";
const SECOND_KEY: &[u8] = b"another key, for another";
const BOOTSTRAP_KEY: &[u8] = b"the key of the factory";

type Objects = (Security, Server, Device, AccessControl);

/// A world whose server is there over DTLS, and whose client goes there with this key.
fn with_key(key: &[u8]) -> (World, Front) {
    with(PreSharedKey::new(IDENTITY, key).unwrap())
}

/// The same, and a handshake of the client goes on whatever alerts come that anyone can send.
fn that_outlasts_alerts() -> (World, Front) {
    with(PreSharedKey::new(IDENTITY, KEY).unwrap().outlast_alerts())
}

fn with(key: PreSharedKey) -> (World, Front) {
    goes_with(World::new(), key)
}

/// The same with a client of this version.
fn of_version(version: ProtocolVersion) -> (World, Front) {
    let mut parameters = Register::new("device", LIFETIME);
    parameters.version = version;
    registers_with(parameters)
}

/// The same with a client that registers with these parameters.
fn registers_with(parameters: Register) -> (World, Front) {
    let mut world = World::new();
    world.replace_client(parameters);
    goes_with(world, PreSharedKey::new(IDENTITY, KEY).unwrap())
}

fn goes_with(mut world: World, key: PreSharedKey) -> (World, Front) {
    world.stop_client();
    // The one that the world has already is without security.
    world.server = Rc::new(RefCell::new(test_server()));
    let server = Rc::clone(&world.server);
    let front = Front::start(&mut world, SECURE_PORT, IDENTITY, KEY, server);
    world.remote = Remote::secure((SERVER, SECURE_PORT), key);
    world.run_client();
    world.listen();
    (world, front)
}

/// One whose client is registered.
#[track_caller]
fn registered() -> (World, Front) {
    let (mut world, front) = with_key(KEY);
    world.client.register();
    assert_eq!(world.until_event(1), Event::Registered);
    (world, front)
}

/// LwM2M Core 1.1.1, section 7.3.1. This server goes by names alone, and so refuses it.
#[test]
fn a_device_with_a_key_registers_without_a_name() {
    for uri in [None, Some("coap://a")] {
        let mut parameters = Register::new("device", LIFETIME);
        parameters.endpoint = None;
        let (mut world, _front) = registers_with(parameters);
        world.settle();
        if let Some(uri) = uri {
            world.client.set_server_uri(uri);
        }
        world.client.register();
        let event = world.until_event(1);
        let Event::RegisterFailed { failure, .. } = &event else {
            panic!("{event:?}");
        };
        assert!(matches!(failure, Failure::Refused { .. }), "{failure:?}");
    }
}

/// How long a registration lasts whose Update does not come by itself in these tests.
const LONG_LIFETIME: u32 = 3000;

/// One whose client is registered, and has no Update to send for a long time.
#[track_caller]
fn registered_for_long() -> (World, Front) {
    let (mut world, front) = registers_with(Register::new("device", LONG_LIFETIME));
    world.client.register();
    assert_eq!(world.until_event(1), Event::Registered);
    (world, front)
}

fn send(world: &World) {
    world.client.with_objects(|(server, ..)| {
        server.accounts.get_mut(&0).unwrap().mute_send = Some(false);
    });
    let values = [Node::new(ON, Value::Boolean(true))];
    let sent = world.client.send_values(&values, DataFormat::SenmlCbor);
    sent.unwrap();
}

/// The alert that the Server object of a client has.
fn noted_alert(world: &World) -> Option<u8> {
    (world.client).with_objects(|(server, ..)| server.accounts[&0].tls_alert)
}

/// Reads and writes, both ways through the session.
#[track_caller]
fn assert_works(world: &mut World, front: &Front) {
    let on = Node::new(ON, Value::Boolean(true));
    for (request, expected) in [
        (Request::write(ON, vec![on.clone()]), Content::Done),
        (Request::read(ON), Content::Nodes(vec![on])),
    ] {
        world.send(&request);
        front.order.signal(Order::Go);
        let mut answer = None;
        world.until(30, |world| {
            answer = world.answer();
            answer.is_some()
        });
        assert_eq!(answer, Some(expected));
    }
}

#[test]
fn it_registers_with_its_key_and_the_server_gets_to_the_objects() {
    let (mut world, front) = registered();
    assert_eq!(world.client.dtls_failure(), None);
    let registration = world.registration().unwrap();
    assert_eq!(*front.connected.borrow(), [registration.address]);
    let identities = front.identities();
    assert!(!identities.is_empty() && identities.iter().all(|it| it == IDENTITY.as_bytes()));
    assert_works(&mut world, &front);
    // Nothing is due but the Update.
    let runs = world.client_runs;
    world.pass(100);
    assert!(world.client_runs - runs < 5, "it keeps the processor busy");
    world.events();
    assert_eq!(world.until_event(LIFETIME.into()), Event::Updated);
    assert_eq!(front.connected.borrow().len(), 1);
}

#[test]
fn the_server_is_asked_for_the_name_that_goes_with_the_key() {
    let label = "a".repeat(63);
    let longest = format!("{label}.{label}.{label}.{}", &label[2..]);
    let mut without = 0;
    for name in [None, Some("lwm2m.example.com"), Some(&longest)] {
        let mut key = PreSharedKey::new(IDENTITY, KEY).unwrap();
        if let Some(name) = name {
            key = key.with_server_name(name).unwrap();
        }
        let (mut world, front) = with(key);
        let sent = Rc::new(RefCell::new(Vec::new()));
        let lengths = Rc::clone(&sent);
        front.to_server.with(move |datagram| {
            lengths.borrow_mut().push(datagram.len());
            datagram.to_vec()
        });
        world.client.register();
        assert_eq!(world.until_event(1), Event::Registered);
        assert_eq!(*front.names.borrow(), [name.map(str::to_owned)]);
        assert_works(&mut world, &front);

        // The first is a whole message, and so is the second, which has a cookie.
        let (first, second) = (sent.borrow()[0], sent.borrow()[1]);
        match name {
            Some(name) => assert_eq!(first, without + 9 + name.len()),
            None => without = first,
        }
        assert!(first < second && second < 500, "{first} {second}");
    }
}

/// RFC 7925, section 15. Nothing is longer than a socket needs that has room for these records only, in the
/// handshake or after it, and large values still come through.
#[test]
fn a_device_with_small_records_gets_and_sends_no_long_datagram() {
    /// What DTLS adds to a datagram: see [`Buffers`].
    const OVERHEAD: usize = 29;
    let size = MaxFragmentLength::Bytes512;
    let mut config = default_client_config();
    config.transfers.limit_messages(size.bytes());
    let key = PreSharedKey::new(IDENTITY, KEY).unwrap();
    let key = key.with_max_fragment_length(size);
    let (mut world, front) = goes_with(World::with_config(config), key);
    // As our server does by itself, which knows what the session has.
    (world.server.borrow_mut()).set_max_message(move |_| Some(size.bytes()));
    let longest = Rc::new(Cell::new(0));
    for way in [&front.to_server, &front.to_device] {
        let longest = Rc::clone(&longest);
        way.with(move |datagram| {
            longest.set(longest.get().max(datagram.len()));
            datagram.to_vec()
        });
    }
    let long = "ACME ".repeat(180);
    // The server of these tests does not know that it is text.
    let manufacturer = Node::new(
        Path::Resource(3, 0, 0),
        Value::Opaque(long.clone().into_bytes()),
    );
    world.client.with_objects(|(_, _, device)| {
        device.manufacturer = Some(long);
    });
    world.client.register();
    assert_eq!(world.until_event(1), Event::Registered);
    let read = Request::read(manufacturer.path);
    let write = Request::write(manufacturer.path, vec![manufacturer.clone()]);
    for (request, is_read) in [(read, true), (write, false)] {
        world.send(&request);
        front.order.signal(Order::Go);
        let mut answer = None;
        world.until(30, |world| {
            answer = world.result();
            answer.is_some()
        });
        match answer.unwrap() {
            Ok(answer) => assert_eq!(answer.content, Content::Nodes(vec![manufacturer.clone()])),
            // It cannot be written, which the device says once it has all of it.
            Err(error) => assert!(!is_read && matches!(error, RequestError::Refused { .. })),
        }
    }
    let asked_for = Some(dtls::MaxFragmentLength::Bytes512);
    assert_eq!(*front.records.borrow(), [asked_for]);
    let longest = longest.get();
    assert!(
        (300..=size.bytes() + OVERHEAD).contains(&longest),
        "{longest}"
    );
    assert_works(&mut world, &front);
}

/// What happens to one datagram of a handshake or shortly after, and which way it goes.
fn faults() -> impl Iterator<Item = (bool, usize, Fate)> {
    [true, false].into_iter().flat_map(|to_server| {
        (0..7).flat_map(move |index| {
            [Fate::Lost, Fate::Twice, Fate::Late].map(|fate| (to_server, index, fate))
        })
    })
}

fn set_fault(front: &Front, (to_server, index, fate): (bool, usize, Fate)) {
    let way = match to_server {
        true => &front.to_server,
        false => &front.to_device,
    };
    way.set(move |now| if now == index { fate } else { Fate::Arrives });
}

#[test]
fn it_registers_whichever_datagram_is_lost_repeated_or_late() {
    for fault in faults() {
        let (mut world, front) = with_key(KEY);
        set_fault(&front, fault);
        world.client.register();
        world.until(60, |world| world.client.is_registered());
        assert_eq!(world.events(), [Event::Registered], "{fault:?}");
        assert_works(&mut world, &front);
        assert_eq!(front.connected.borrow().len(), 1, "{fault:?}");
        assert!(world.client.is_registered());
    }
}

/// A quarter is lost, and a quarter is repeated or late.
fn set_bad_link(front: &Front, seed: usize) {
    let fate = |seed: usize| {
        move |index: usize| match (seed + index).wrapping_mul(0x9E37_79B1) >> 7 & 7 {
            0 | 1 => Fate::Lost,
            2 => Fate::Twice,
            3 => Fate::Late,
            _ => Fate::Arrives,
        }
    };
    front.to_server.set(fate(seed * 1000));
    front.to_device.set(fate(seed * 1000 + 500));
}

#[test]
fn it_registers_over_a_bad_link() {
    for seed in 0..20 {
        let (mut world, front) = with_key(KEY);
        set_bad_link(&front, seed);
        world.client.register();
        world.until(600, |world| world.client.is_registered());
    }
}

#[test]
fn a_wrong_key_fails_and_says_why() {
    is_refused(with_key(b"not the one"));
}

#[test]
fn an_identity_that_the_server_does_not_know_fails_as_a_wrong_key_does() {
    is_refused(with(PreSharedKey::new("stranger", KEY).unwrap()));
}

#[track_caller]
fn is_refused((mut world, front): (World, Front)) {
    world.client.register();
    // The server waits for the right key until the time for the handshake is over.
    let failed = world.until_event(100);
    let Event::RegisterFailed {
        failure, retry_at, ..
    } = failed
    else {
        panic!("{failed:?}");
    };
    assert_eq!(failure, Failure::TimedOut);
    assert!(retry_at.is_some());
    assert_eq!(world.client.dtls_failure(), Some(DtlsFailure::Alert(51)));
    assert_eq!(noted_alert(&world), Some(51));
    assert!(front.connected.borrow().is_empty());
    assert_eq!(world.registration(), None);
}

/// RFC 5246, section 7.2.2.
#[test]
fn a_server_is_told_why_the_client_ends_a_handshake() {
    let (mut world, front) = with_key(KEY);
    front.to_device.set(|_| Fate::Lost);
    let alerts = Rc::<RefCell<Vec<Vec<u8>>>>::default();
    let heard = Rc::clone(&alerts);
    front.to_server.with(move |datagram| {
        if datagram[0] == 21 {
            heard.borrow_mut().push(datagram[13..].to_vec());
        }
        datagram.to_vec()
    });
    world.client.register();
    world.pass(1);
    front.order.signal(Order::Forge(wrong_hello()));
    world.settle();
    assert_eq!(world.client.dtls_failure(), Some(DtlsFailure::Refused));
    // illegal_parameter, as nobody has offered this cipher suite (RFC 5246, section 7.4.1.3).
    assert_eq!(*alerts.borrow(), [[2, 47]]);
}

#[test]
fn a_server_that_does_not_answer_is_said_to_have_timed_out() {
    let (mut world, front) = with_key(KEY);
    front.to_device.set(|_| Fate::Lost);
    world.client.register();
    let failed = world.until_event(100);
    assert!(matches!(failed, Event::RegisterFailed { .. }), "{failed:?}");
    assert_eq!(world.client.dtls_failure(), Some(DtlsFailure::TimedOut));

    front.to_device.set(|_| Fate::Arrives);
    assert_eq!(world.until_event(100), Event::Registered);
    assert_eq!(world.client.dtls_failure(), None);
}

#[test]
fn a_session_that_the_server_has_lost_is_noticed_and_there_is_another() {
    let (mut world, front) = registered();
    let before = world.registration().unwrap().id;
    front.order.signal(Order::Forget);
    // The Update that is due in the meantime gets no answer.
    let lost = Event::RegistrationLost(Failure::TimedOut);
    assert_eq!(world.until_event(u64::from(LIFETIME) + 100), lost);
    assert_eq!(world.until_event(5), Event::Registered);
    assert_ne!(world.registration().unwrap().id, before);
    assert_works(&mut world, &front);
    // It asks for the earlier session, which the server does not have (RFC 5246, section 7.3).
    assert_eq!(*front.resumed.borrow(), [false, false]);
}

/// The server may just not have got it. A new session would cost a handshake and a Register, and the
/// server would have to observe again.
#[test]
fn a_send_that_gets_no_answer_does_not_end_a_session_that_works() {
    let (mut world, front) = registered_for_long();
    let before = world.registration().unwrap().id;
    front.to_server.set(|_| Fate::Lost);
    send(&world);
    assert_eq!(world.until_event(94), Event::SendFailed(Failure::TimedOut));
    front.to_server.set(|_| Fate::Arrives);
    // The Update waits until the request that nobody acknowledged is 247 seconds old (RFC 7252, section
    // 4.7), as this is still its session.
    world.pass(190);
    assert_eq!(world.events(), [Event::Updated]);
    assert_eq!(world.registration().unwrap().id, before);
    assert_eq!(front.connected.borrow().len(), 1);
    assert_works(&mut world, &front);
}

/// A Send does not tell why it got no answer, but the Update after it does.
#[test]
fn an_update_after_a_send_finds_out_that_the_session_is_lost() {
    let (mut world, front) = registered_for_long();
    let before = world.registration().unwrap().id;
    front.order.signal(Order::Forget);
    world.settle();
    send(&world);
    assert_eq!(world.until_event(94), Event::SendFailed(Failure::TimedOut));
    // The Update waits as above, and times out too.
    let lost = Event::RegistrationLost(Failure::TimedOut);
    assert_eq!(world.until_event(280), lost);
    assert_eq!(world.until_event(5), Event::Registered);
    assert_ne!(world.registration().unwrap().id, before);
    assert_eq!(front.connected.borrow().len(), 2);
    send(&world);
    assert_eq!(world.until_event(5), Event::Sent);
}

/// LwM2M Transport 1.1, section 5.2.9.
#[test]
fn an_alert_ends_a_handshake_of_the_device_at_once() {
    let mut warning = ALERT;
    warning[13] = 1;
    let mut close_notify = warning;
    close_notify[14] = 0;
    for (alert, failure) in [
        (ALERT, Some(DtlsFailure::Alert(40))),
        (UNKNOWN_IDENTITY, Some(DtlsFailure::Alert(115))),
        // This one is a warning too.
        (close_notify, Some(DtlsFailure::Closed)),
        (warning, None),
    ] {
        let (mut world, front) = with_key(KEY);
        front.to_device.set(|_| Fate::Lost);
        world.client.register();
        world.pass(1);
        front.order.signal(Order::Forge(alert.into()));
        world.settle();
        assert_eq!(world.client.dtls_failure(), failure);
        let noted = failure.map(|_| alert[14]);
        assert_eq!(noted_alert(&world), noted);
        // It tries again, with a new handshake if that one is over.
        front.to_device.set(|_| Fate::Arrives);
        world.until(200, |world| world.client.is_registered());
        assert_eq!(world.client.dtls_failure(), None);
        let handshakes = 1 + usize::from(failure.is_some());
        assert_eq!(front.to_server.peers.borrow().len(), handshakes);
    }
}

/// This alert, as a fatal one or as a warning.
fn plain_alert(level: u8, description: u8) -> [u8; 15] {
    let mut alert = ALERT;
    (alert[13], alert[14]) = (level, description);
    alert
}

/// The table in LwM2M Transport 1.1, section 5.2.9, asks for no more, and LwM2M 1.0 has no such
/// table.
#[test]
fn an_alert_ends_only_the_handshakes_that_the_text_ends() {
    for (level, description, ends) in [
        // "Retry", with internal_error under the number that it has.
        (2, 40, true),
        (2, 80, true),
        // "Fail".
        (2, 48, true),
        (2, 115, true),
        // These are warnings by themselves.
        (1, 0, true),
        (1, 90, true),
        (1, 100, true),
        // "Ignore".
        (2, 30, false),
        (2, 41, false),
        (2, 60, false),
        (2, 110, false),
        // Not in the table.
        (2, 109, false),
        (2, 120, false),
        // Only a warning.
        (1, 115, false),
    ] {
        for version in [ProtocolVersion::V1_0, ProtocolVersion::V1_1] {
            let (mut world, front) = of_version(version);
            front.to_device.set(|_| Fate::Lost);
            world.client.register();
            world.pass(1);
            let alert = plain_alert(level, description);
            front.order.signal(Order::Forge(alert.into()));
            world.settle();
            let alert = match description {
                0 => DtlsFailure::Closed,
                description => DtlsFailure::Alert(description),
            };
            let ends = ends && version == ProtocolVersion::V1_1;
            let failure = world.client.dtls_failure();
            assert_eq!(failure, ends.then_some(alert), "{alert:?}, {version:?}");
            if !ends {
                // Its 60 seconds are over, and a fatal one is the reason.
                world.pass(60);
                let reason = match level {
                    2 => alert,
                    _ => DtlsFailure::TimedOut,
                };
                assert_eq!(world.client.dtls_failure(), Some(reason), "{version:?}");
            }
            assert_eq!(noted_alert(&world), Some(description));
        }
    }
}

/// The version has to get from each of them to the session, as it does from a [`Client`].
#[test]
fn an_alert_ends_no_handshake_of_an_endpoint_or_a_bootstrap_of_lwm2m_1_0() {
    for (version, handshakes) in [(ProtocolVersion::V1_0, 1), (ProtocolVersion::V1_1, 2)] {
        let mut parameters = Register::new("device", LIFETIME);
        parameters.version = version;
        // In 1.0 a device with more than one also needs access rights.
        let accounts = vec![account(2, SECOND_PORT, SECOND_KEY)];
        let config = default_endpoint_config();
        let mut it = Several::given(accounts.clone(), remote, parameters, config);
        it.second.to_device.set(|_| Fate::Lost);
        it.world.pass(1);
        it.second.order.signal(Order::Forge(ALERT.into()));
        it.world.settle();
        it.second.to_device.set(|_| Fate::Arrives);
        let endpoint = &it.endpoint;
        it.world.until(300, |_| endpoint.is_registered(2));
        let peers = it.second.to_server.peers.borrow().len();
        assert_eq!(peers, handshakes, "{version:?}");
        // There is one world at a time.
        drop(it);

        let mut world = quiet_world();
        let front = provision_with(&mut world, accounts);
        front.to_device.set(|_| Fate::Lost);
        let outcome = bootstrap_as(version, &mut world, None);
        world.pass(1);
        front.order.signal(Order::Forge(ALERT.into()));
        world.settle();
        front.to_device.set(|_| Fate::Arrives);
        world.until(300, |_| outcome.borrow().is_some());
        assert!(outcome.take().unwrap().0.is_ok());
        let peers = front.to_server.peers.borrow().len();
        assert_eq!(peers, handshakes, "{version:?}");
    }
}

/// What the text of LwM2M costs where somebody can send to the device as its servers: no server has
/// to be away for it.
#[test]
fn forged_alerts_keep_an_endpoint_from_its_servers_unless_it_outlasts_them() {
    for (remote, registers) in [
        (remote as fn(&_) -> _, false),
        (remote_that_outlasts_alerts, true),
    ] {
        let parameters = Register::new("device", LIFETIME);
        let mut it = Several::connected_by(remote, parameters, default_endpoint_config());
        for front in [&it.first, &it.second] {
            front
                .to_device
                .with(|datagram| [&UNKNOWN_IDENTITY, datagram].concat());
        }
        if registers {
            it.until_registered(60);
        }
        it.world.pass(6 * 60 * 60);
        for server in [1, 2] {
            assert_eq!(it.endpoint.is_registered(server), registers);
        }
    }
}

#[test]
fn nobody_can_stop_a_handshake_that_outlasts_alerts_with_a_forged_one() {
    let (mut world, front) = that_outlasts_alerts();
    // The answer comes after the alert.
    front.to_device.set(|_| Fate::Lost);
    world.client.register();
    world.pass(1);
    front.order.signal(Order::Forge(ALERT.into()));
    world.settle();
    assert_eq!(world.client.dtls_failure(), None);
    front.to_device.set(|_| Fate::Arrives);
    assert_eq!(world.until_event(5), Event::Registered);
    assert_eq!(front.to_server.peers.borrow().len(), 1);
    assert_eq!(front.connected.borrow().len(), 1);
    assert_eq!(world.client.dtls_failure(), None);
    assert_eq!(noted_alert(&world), Some(40));
}

/// Neither does what comes beside the alert in its datagram get lost.
#[test]
fn a_server_is_heard_beside_a_forged_alert() {
    let (mut world, front) = that_outlasts_alerts();
    front.to_device.with(|datagram| [&ALERT, datagram].concat());
    world.client.register();
    // The one before the encrypted answer comes when the device has a session.
    assert_eq!(world.until_event(5), Event::Registered);
    assert_eq!(front.to_server.peers.borrow().len(), 1);
    assert_works(&mut world, &front);
    assert_eq!(noted_alert(&world), Some(40));
}

/// A warning is noted, and is not why the handshake failed. Nor does it hide the alert that is.
#[test]
fn a_warning_is_not_why_a_handshake_of_the_device_failed_and_hides_nothing() {
    let mut warning = UNKNOWN_IDENTITY;
    warning[13] = 1;
    for (alerts, failure) in [
        (vec![warning], DtlsFailure::TimedOut),
        (vec![ALERT, warning], DtlsFailure::Alert(40)),
    ] {
        let (mut world, front) = that_outlasts_alerts();
        front.to_device.set(|_| Fate::Lost);
        world.client.register();
        world.pass(1);
        for alert in alerts {
            front.order.signal(Order::Forge(alert.into()));
            world.settle();
        }
        world.pass(58);
        // Not each that anyone can send, but the last once the handshake is over.
        assert_eq!(noted_alert(&world), None);
        world.pass(1);
        assert_eq!(world.client.dtls_failure(), Some(failure));
        assert_eq!(noted_alert(&world), Some(115));
    }
}

/// The handshake is over then, also at the same address, as it had no time meanwhile.
#[test]
fn an_alert_of_a_handshake_that_a_change_of_the_network_ends_is_noted() {
    for is_same_address in [true, false] {
        let (mut world, front) = that_outlasts_alerts();
        front.to_device.set(|_| Fate::Lost);
        world.client.register();
        world.pass(1);
        front.order.signal(Order::Forge(ALERT.into()));
        world.settle();
        assert_eq!(noted_alert(&world), None);
        if is_same_address {
            world.plug(false);
            world.pass(1);
            world.plug(true);
        } else {
            let other = Ipv4Address::new(10, 0, 0, 77);
            world.device.set_config_v4(ConfigV4::Static(address(other)));
        }
        world.pass(1);
        assert_eq!(noted_alert(&world), Some(40), "{is_same_address}");
        front.to_device.set(|_| Fate::Arrives);
        world.until(100, |world| world.client.is_registered());
        assert_eq!(noted_alert(&world), Some(40), "{is_same_address}");
    }
}

/// In a session a warning is noted when it is protected, and ends nothing.
#[test]
fn the_server_object_has_a_warning_of_a_session_that_goes_on() {
    let (mut world, front) = registered();
    front.order.signal(Order::Warn(90));
    world.settle();
    assert_eq!(noted_alert(&world), Some(90));
    for alert in [ALERT, UNKNOWN_IDENTITY] {
        front.order.signal(Order::Forge(alert.into()));
        world.settle();
    }
    assert_eq!(noted_alert(&world), Some(90));
    front.order.signal(Order::Warn(100));
    world.settle();
    assert_eq!(noted_alert(&world), Some(100));
    assert_works(&mut world, &front);
    assert_eq!(front.connected.borrow().len(), 1);
    assert_eq!(world.client.dtls_failure(), None);
}

#[test]
fn a_handshake_that_came_to_nothing_has_the_last_alert_and_the_next_a_new_port() {
    let (mut world, front) = that_outlasts_alerts();
    front.to_device.set(|_| Fate::Lost);
    world.client.register();
    world.pass(1);
    for alert in [ALERT, UNKNOWN_IDENTITY] {
        front.order.signal(Order::Forge(alert.into()));
        world.settle();
    }
    world.pass(50);
    assert_eq!(world.client.dtls_failure(), None);
    world.pass(10);
    let failure = Some(DtlsFailure::Alert(115));
    assert_eq!(world.client.dtls_failure(), failure);
    assert_eq!(noted_alert(&world), Some(115));
    front.to_device.set(|_| Fate::Arrives);
    // The first attempt has to end before the next.
    world.until(200, |world| world.client.is_registered());
    assert_eq!(world.client.dtls_failure(), None);
    let peers = front.to_server.peers.borrow().clone();
    assert_eq!(peers.len(), 2);
    assert_eq!(*front.connected.borrow(), peers[1..]);
}

#[test]
fn a_handshake_after_an_outage_in_one_has_a_new_port() {
    let (mut world, front) = with_key(KEY);
    front.to_device.set(|_| Fate::Lost);
    world.client.register();
    world.pass(1);
    world.plug(false);
    world.pass(1);
    front.to_device.set(|_| Fate::Arrives);
    world.plug(true);
    assert_eq!(world.until_event(5), Event::Registered);
    let peers = front.to_server.peers.borrow().clone();
    assert_eq!(peers.len(), 2);
    assert_eq!(*front.connected.borrow(), peers[1..]);
}

/// The client gives up on leaving while it has a handshake with the server that does not answer.
#[test]
fn a_handshake_after_one_that_the_client_gave_up_has_a_new_port() {
    let (mut world, front) = registered();
    front.to_device.set(|_| Fate::Lost);
    world.client.deregister();
    world.pass(50);
    let other = Ipv4Address::new(10, 0, 0, 77);
    world.device.set_config_v4(ConfigV4::Static(address(other)));
    let failed = Event::DeregisterFailed(Failure::TimedOut);
    assert_eq!(world.until_event(94), failed);
    front.to_device.set(|_| Fate::Arrives);
    world.client.register();
    assert_eq!(world.until_event(5), Event::Registered);
    let peers = front.to_server.peers.borrow().clone();
    assert_eq!(peers.len(), 3);
    assert_eq!(front.connected.borrow().last(), peers.last());
}

/// What the client had to say to nobody does not end the session of a later run.
#[test]
fn a_run_begins_without_notes_of_what_was_before() {
    let datagrams = |deregister: bool| {
        let (mut world, front) = with_key(KEY);
        world.stop_client();
        if deregister {
            world.client.deregister();
        }
        world.client.register();
        world.run_client();
        world.until(5, |world| world.client.is_registered());
        front.to_server.count.get()
    };
    assert_eq!(datagrams(true), datagrams(false));
}

#[test]
fn it_registers_again_when_the_server_ends_the_session() {
    let (mut world, front) = registered();
    front.order.signal(Order::Close);
    let lost = Event::RegistrationLost(Failure::Disconnected);
    assert_eq!(noted_alert(&world), None);
    assert_eq!(world.until_event(1), lost);
    // close_notify.
    assert_eq!(noted_alert(&world), Some(0));
    assert_eq!(world.until_event(5), Event::Registered);
    assert_works(&mut world, &front);
    assert_eq!(*front.resumed.borrow(), [false, true]);
}

/// RFC 5246, section 7.3, and RFC 7925, section 7.
#[test]
fn it_goes_on_with_its_session_whichever_datagram_is_lost_repeated_or_late() {
    for (to_server, index, fate) in faults() {
        let (mut world, front) = registered();
        front.order.signal(Order::Close);
        let lost = Event::RegistrationLost(Failure::Disconnected);
        assert_eq!(world.until_event(1), lost);
        let way = match to_server {
            true => &front.to_server,
            false => &front.to_device,
        };
        let fault = (to_server, way.count.get() + index, fate);
        set_fault(&front, fault);
        world.until(60, |world| world.client.is_registered());
        assert_works(&mut world, &front);
        assert_eq!(*front.resumed.borrow(), [false, true], "{fault:?}");
    }
}

/// What made it fail may be the session, so the next one does without (RFC 5246, section 7.2.2).
#[test]
fn after_a_handshake_that_failed_the_next_one_is_a_full_one() {
    let (mut world, front) = registered();
    front.to_device.set(|_| Fate::Lost);
    let other = Ipv4Address::new(10, 0, 0, 77);
    world.device.set_config_v4(ConfigV4::Static(address(other)));
    world.pass(1);
    front.order.signal(Order::Forge(wrong_hello()));
    world.settle();
    assert_eq!(world.client.dtls_failure(), Some(DtlsFailure::Refused));
    front.to_device.set(|_| Fate::Arrives);
    world.until(100, |world| world.client.is_registered());
    assert_eq!(*front.resumed.borrow(), [false, false]);
}

const DAY: u32 = 24 * 60 * 60;

/// RFC 5246, appendix F.1.4. The client has nothing else to do by then, and its session goes on.
#[test]
fn it_forgets_its_last_session_after_a_day() {
    for has_network in [true, false] {
        let (mut world, front) = registers_with(Register::new("device", 3 * DAY));
        assert!(!world.client.has_kept_session());
        world.client.register();
        assert_eq!(world.until_event(1), Event::Registered);
        world.plug(has_network);
        world.skip(u64::from(DAY) - 60);
        assert!(world.client.has_kept_session());
        world.skip(60);
        assert!(!world.client.has_kept_session());
        world.plug(true);
        world.pass(5);
        assert_works(&mut world, &front);
        assert_eq!(front.connected.borrow().len(), 1);
    }
}

/// What one server has given is not for another, also with the same key (RFC 5246, section 7.4.1.2).
#[test]
fn it_asks_no_other_server_to_go_on_with_its_session() {
    let (mut world, first) = registered();
    let server = Rc::new(RefCell::new(test_server()));
    let second = Front::start(&mut world, SECOND_PORT, IDENTITY, KEY, server);
    for (front, port, asks) in [
        (&first, SECURE_PORT, true),
        (&second, SECOND_PORT, false),
        (&second, SECOND_PORT, true),
        (&first, SECURE_PORT, false),
    ] {
        let asked = front.asks();
        let handshakes = front.connected.borrow().len();
        world.stop_client();
        let key = PreSharedKey::new(IDENTITY, KEY).unwrap();
        world.remote = Remote::secure((SERVER, port), key);
        world.run_client();
        world.client.register();
        world.until(5, |_| front.connected.borrow().len() > handshakes);
        assert_eq!(*asked.borrow(), [asks], "{port}");
    }
}

/// RFC 9325, section 4.4, and LwM2M Transport 1.1, section 6.4.3.
#[test]
fn a_session_that_has_sent_as_much_as_its_key_is_good_for_is_replaced_once_nothing_is_under_way() {
    let key = PreSharedKey::new(IDENTITY, KEY).unwrap().worn_after(10);
    let (mut world, front) = with(key);
    world.client.register();
    assert_eq!(world.until_event(1), Event::Registered);
    for _ in 0..10 {
        // All that the device sends is a Send that waits for its answer.
        front.to_device.set(|_| Fate::Lost);
        send(&world);
        world.settle();
        assert_eq!(front.connected.borrow().len(), 1);
        front.to_device.set(|_| Fate::Arrives);
        assert_eq!(world.until_event(10), Event::Sent);
        world.settle();
        if front.connected.borrow().len() == 2 {
            break;
        }
    }
    assert_eq!(front.connected.borrow().len(), 2, "there is no new session");
    // Nothing was lost, and the server was told of the end of the last one.
    assert_eq!(world.events(), [Event::Registered]);
    let connected = front.connected.borrow()[0];
    assert_eq!(*front.closed.borrow(), [connected]);
    assert_works(&mut world, &front);
    // That has keys of its own, which is what the limit is for, but no key exchange.
    assert_eq!(*front.resumed.borrow(), [false, true]);
}

#[test]
fn a_new_address_has_a_new_session_and_the_same_one_does_not() {
    let (mut world, front) = registered();
    world.plug(false);
    world.pass(30);
    world.plug(true);
    assert_eq!(world.until_event(1), Event::Updated);
    assert_eq!(front.connected.borrow().len(), 1);

    let other = Ipv4Address::new(10, 0, 0, 77);
    world.device.set_config_v4(ConfigV4::Static(address(other)));
    assert_eq!(world.until_event(5), Event::Registered);
    let registration = world.registration().unwrap();
    assert_eq!(registration.address.addr, other.into());
    assert_eq!(front.connected.borrow().last(), Some(&registration.address));
    assert_works(&mut world, &front);
    assert_eq!(*front.resumed.borrow(), [false, true]);
}

#[test]
fn an_outage_in_the_handshake_does_not_last_longer_than_it_takes() {
    let (mut world, front) = with_key(KEY);
    front.to_device.set(|_| Fate::Lost);
    world.client.register();
    world.pass(3);
    world.plug(false);
    world.pass(20);
    front.to_device.set(|_| Fate::Arrives);
    world.plug(true);
    // It does not wait for a retransmission.
    assert_eq!(world.until_event(2), Event::Registered);
}

#[test]
fn deregistering_ends_the_session() {
    let (mut world, front) = registered();
    let first = world.registration().unwrap().address;
    world.client.deregister();
    assert_eq!(world.until_event(1), Event::Deregistered);
    world.settle();
    assert_eq!(*front.closed.borrow(), [first]);
    assert_eq!(world.registration(), None);

    world.client.register();
    assert_eq!(world.until_event(5), Event::Registered);
    assert_works(&mut world, &front);
}

#[test]
fn a_server_that_disables_itself_has_no_session_meanwhile() {
    let (mut world, front) = registered();
    world.client.with_objects(|(server, ..)| {
        server.accounts.get_mut(&0).unwrap().disable_timeout = Some(60);
    });
    world.send(&Request::execute(Path::Resource(1, 0, 4), ""));
    front.order.signal(Order::Go);
    world.until(5, |world| world.answer().is_some());
    let mut disabled = false;
    world.until(5, |world| {
        let mut events = world.events().into_iter();
        disabled |= events.any(|event| matches!(event, Event::Disabled { .. }));
        disabled
    });
    world.pass(1);
    assert_eq!(front.closed.borrow().len(), 1);
    world.pass(50);
    assert!(!world.client.is_registered());
    world.until(20, |world| world.client.is_registered());
    assert_works(&mut world, &front);
}

/// RFC 7252, section 8.1: there is no multicast over DTLS. What was sent to more than the device is not
/// taken, also when it is of the session.
#[test]
fn a_request_over_dtls_that_was_sent_to_more_than_the_device_is_not_done() {
    let (mut world, front) = registered_for_long();
    let ways = [
        Ipv4Address::new(224, 0, 0, 1),
        Ipv4Address::BROADCAST,
        Ipv4Address::new(10, 0, 0, 255),
        DEVICE,
    ];
    let first = front.to_device.count.get();
    front.to_device.set(move |index| {
        let to = ways.get(index - first).copied();
        to.map_or(Fate::Arrives, |to| Fate::To(to.into()))
    });
    // Each time that it is sent again it goes another way.
    world.send(&Request::write(ON, vec![Node::new(ON, true.into())]));
    front.order.signal(Order::Go);
    for (index, to) in ways.into_iter().enumerate() {
        world.until(60, |_| front.to_device.count.get() > first + index);
        world.settle();
        let is_on = world.client.with_objects(|(_, light, _)| light.on);
        assert_eq!(is_on, to == DEVICE, "{to}");
    }
}

/// Records and messages of all kinds, none of them from the server, and random bytes.
fn forged() -> impl Iterator<Item = Vec<u8>> {
    (0..2000_u32).map(|number| {
        let mut bytes = number.wrapping_mul(0x9E37_79B1).to_be_bytes().repeat(100);
        let length = bytes.len();
        if number % 4 != 0 {
            let epoch = (number % 4 == 1).into();
            let content = [20, 21, 22, 23][(number / 4 % 4) as usize];
            let sequence = (number % 97) as u8;
            let header = [content, 254, 253, 0, epoch, 0, 0, 0, 0, 0, sequence];
            bytes[..11].copy_from_slice(&header);
            bytes[11..13].copy_from_slice(&((length - 13) as u16).to_be_bytes());
            // A handshake message of some kind: a part of one, or all.
            let kind = [2, 3, 12, 14, 20][(number % 5) as usize];
            let body = ((length - 25) as u32).to_be_bytes();
            bytes[13] = kind;
            bytes[14..17].copy_from_slice(&body[1..]);
            bytes[17..19].copy_from_slice(&[0, (number % 7) as u8]);
            bytes[19..22].fill(0);
            bytes[22..25].copy_from_slice(&body[1..]);
        }
        bytes
    })
}

#[test]
fn forged_datagrams_do_not_end_a_session() {
    let (mut world, front) = registered();
    for datagram in forged() {
        front.order.signal(Order::Forge(datagram));
        world.settle();
    }
    assert_eq!(world.events(), []);
    assert_works(&mut world, &front);
    assert_eq!(front.connected.borrow().len(), 1);
}

#[test]
fn forged_datagrams_in_a_handshake_do_no_more_than_delay_it() {
    let (mut world, front) = with_key(KEY);
    // The device has sent its first message, and waits.
    front.to_device.set(|_| Fate::Lost);
    world.client.register();
    world.pass(1);
    for datagram in forged() {
        front.order.signal(Order::Forge(datagram));
        world.settle();
    }
    front.to_device.set(|_| Fate::Arrives);
    world.until(200, |world| world.client.is_registered());
    assert_works(&mut world, &front);
}

/// Whether the device may have slept by now.
fn sleeps(world: &mut World) -> Rc<Cell<bool>> {
    let slept = Rc::new(Cell::new(false));
    let (client, set) = (Rc::clone(&world.client), Rc::clone(&slept));
    world.spawn(async move {
        client.may_sleep().await;
        set.set(true);
        pending::<()>().await
    });
    slept
}

#[test]
fn a_device_does_not_sleep_before_its_session_is_there() {
    let (mut world, front) = with_key(KEY);
    let mut change = Update::default();
    change.queue_mode = Some(true);
    world.client.change(&change).unwrap();
    front.to_device.set(|index| match index {
        0..3 => Fate::Lost,
        _ => Fate::Arrives,
    });
    world.client.register();
    let slept = sleeps(&mut world);
    world.until(30, |world| {
        assert!(!slept.get());
        world.client.is_registered()
    });
    world.until(100, |_| slept.get());
}

/// After an attempt that failed the device waits, and could sleep, but not while a handshake goes on.
#[test]
fn a_device_that_waits_for_its_next_attempt_does_not_sleep_in_a_handshake() {
    let (mut world, front) = with_key(KEY);
    front.to_device.set(|_| Fate::Lost);
    let mut change = Update::default();
    change.queue_mode = Some(true);
    world.client.change(&change).unwrap();
    world.client.register();
    // The first handshake fails, and the last transmission of the Register begins another.
    world.pass(20);
    front.order.signal(Order::Forge(wrong_hello()));
    let failed = world.until_event(100);
    assert!(matches!(failed, Event::RegisterFailed { .. }), "{failed:?}");
    let slept = sleeps(&mut world);
    world.pass(1);
    assert!(!slept.get());
    world.until(100, |_| slept.get());
}

/// What the device knows from the factory.
fn objects() -> Objects {
    let credentials = Credentials::PreSharedKey {
        identity: b"factory".to_vec(),
        key: BOOTSTRAP_KEY.to_vec(),
    };
    let uri = format!("coaps://{SERVER}:{BOOTSTRAP_PORT}");
    let account = SecurityAccount::bootstrap(uri, credentials);
    let mut server = Server::default();
    server.can_bootstrap = true;
    (
        Security::new(account),
        server,
        Device::default(),
        AccessControl::default(),
    )
}

fn remote(account: &SecurityAccount) -> Option<Remote> {
    let (host, port, key) = coaps_server(account)?;
    let host: Ipv4Address = host.parse().unwrap();
    Some(Remote::secure((host, port), key))
}

/// The same, with handshakes that outlast alerts.
fn remote_that_outlasts_alerts(account: &SecurityAccount) -> Option<Remote> {
    let (_, port, key) = coaps_server(account)?;
    Some(Remote::secure((SERVER, port), key.outlast_alerts()))
}

/// The same, with sessions that are to be replaced soon.
fn remote_that_wears(account: &SecurityAccount) -> Option<Remote> {
    let (_, port, key) = coaps_server(account)?;
    Some(Remote::secure((SERVER, port), key.worn_after(10)))
}

fn account(id: u16, port: u16, key: &[u8]) -> Account {
    let credentials = Credentials::PreSharedKey {
        identity: IDENTITY.into(),
        key: key.to_vec(),
    };
    let uri = format!("coaps://{SERVER}:{port}");
    let mut account = Account::new(id, uri, credentials);
    account.lifetime = LIFETIME;
    account
}

/// A client goes on after a bootstrap has changed its key, also when it had given up and the first
/// handshake with the new key fails.
#[test]
fn a_client_that_has_given_up_registers_with_the_key_that_a_bootstrap_gives_it() {
    let mut world = quiet_world();
    let server = Rc::new(RefCell::new(test_server()));
    let front = Front::start(&mut world, SECURE_PORT, IDENTITY, KEY, server);
    let account = |key: &[u8]| {
        let credentials = Credentials::PreSharedKey {
            identity: IDENTITY.into(),
            key: key.to_vec(),
        };
        SecurityAccount::server(1, format!("coaps://{SERVER}:{SECURE_PORT}"), credentials)
    };
    let mut security = Security::default();
    security.accounts.insert(1, account(SECOND_KEY));
    let mut config = default_client_config();
    (config.retry.count, config.retry.sequence_count) = (2, 1);
    let client = Client::new(
        Register::new("device", LIFETIME),
        (
            security,
            Server::new(1, LIFETIME),
            Device::default(),
            AccessControl::default(),
        ),
        config,
        count as Random,
    );
    let client = Rc::new(client.unwrap());
    let again = Rc::new(Signal::<NoopRawMutex, ()>::new());
    let (runs, stops, stack) = (Rc::clone(&client), Rc::clone(&again), world.device);
    world.spawn(async move {
        let mut buffers = Buffers::<1280>::new();
        loop {
            let server = runs.with_objects(|(security, ..)| {
                let mut accounts = security.accounts.values();
                remote(accounts.next().unwrap()).unwrap()
            });
            select(runs.run(stack, server, &mut buffers), stops.wait()).await;
        }
    });
    let (listens, has_given_up) = (Rc::clone(&client), Rc::new(Cell::new(false)));
    let gives_up = Rc::clone(&has_given_up);
    world.spawn(async move {
        loop {
            if let Event::RegisterFailed { retry_at: None, .. } = listens.next_event().await {
                gives_up.set(true);
            }
        }
    });
    client.register();
    world.until(1000, |_| has_given_up.get());

    // The bootstrap has it in another instance.
    client.with_objects(|(security, ..)| {
        security.accounts.clear();
        security.accounts.insert(2, account(KEY));
    });
    let state = client.bootstrapped(&Changes::default());
    assert_eq!(state, AccountState::Renewed);
    front.to_device.set(|_| Fate::Lost);
    again.signal(());
    world.pass(61);
    assert!(client.dtls_failure().is_some());
    front.to_device.set(|_| Fate::Arrives);
    world.until(1000, |_| client.is_registered());
}

/// A bootstrap server that gives the device two others.
fn provision(world: &mut World) -> Front {
    provision_with(world, two_accounts())
}

fn two_accounts() -> Vec<Account> {
    vec![
        account(1, SECURE_PORT, KEY),
        account(2, SECOND_PORT, SECOND_KEY),
    ]
}

/// One that gives the device these.
fn provision_with(world: &mut World, accounts: Vec<Account>) -> Front {
    let provider = move |_: &_, _: &BootstrapRequest| {
        let configuration = Configuration::new().delete(Path::Root);
        Ok(accounts.iter().fold(configuration, Configuration::server))
    };
    let server = BootstrapServer::with_access(
        bootstrap::Config::default(),
        count as Random,
        provider,
        AnyNameFromAnywhere,
    );
    Front::start(world, BOOTSTRAP_PORT, "factory", BOOTSTRAP_KEY, server)
}

type Ended = Result<Bootstrapped, BootstrapError<Infallible>>;
type Outcome = Rc<RefCell<Option<(Ended, Option<DtlsFailure>, Objects)>>>;

/// Runs a bootstrap once, with this in place of the key from the factory if there is one.
fn bootstrap(world: &mut World, key: Option<&'static [u8]>) -> Outcome {
    bootstrap_as(ProtocolVersion::V1_1, world, key)
}

fn bootstrap_as(
    version: ProtocolVersion,
    world: &mut World,
    key: Option<&'static [u8]>,
) -> Outcome {
    let outcome = Outcome::default();
    let (to, stack) = (Rc::clone(&outcome), world.device);
    world.spawn(async move {
        let mut objects = objects();
        if let Some(other) = key {
            let account = objects.0.accounts.get_mut(&0).unwrap();
            let identity = b"factory".to_vec();
            let key = other.to_vec();
            account.credentials = Credentials::PreSharedKey { identity, key };
        }
        let server = remote(&objects.0.accounts[&0]).unwrap();
        let mut buffers = Buffers::<1280>::new();
        let parameters = BootstrapRequest::new("device");
        let mut config = default_bootstrap_config();
        config.version = version;
        let mut device = Bootstrap::new(parameters, config, count as Random).unwrap();
        let store = async |_: &Bootstrapped, _: &Objects| Ok(());
        let run = device.run(stack, server, &mut buffers, &mut objects, store);
        let ended = run.await;
        *to.borrow_mut() = Some((ended, device.dtls_failure(), objects));
        pending().await
    });
    outcome
}

fn quiet_world() -> World {
    let mut world = World::new();
    world.stop_client();
    world
}

#[test]
fn a_device_gets_its_keys_whichever_datagram_is_lost_repeated_or_late() {
    let no_fault = (true, 0, Fate::Arrives);
    for fault in faults().chain([no_fault]) {
        let mut world = quiet_world();
        let front = provision(&mut world);
        set_fault(&front, fault);
        let outcome = bootstrap(&mut world, None);
        world.until(60, |_| outcome.borrow().is_some());
        let (ended, failure, objects) = outcome.take().unwrap();
        let done = ended.unwrap_or_else(|error| panic!("{fault:?}: {error}"));
        assert_eq!((done.servers.len(), failure), (2, None), "{fault:?}");
        let mut accounts = objects.0.accounts.values();
        assert!(accounts.any(|account| account.credentials
            == Credentials::PreSharedKey {
                identity: IDENTITY.into(),
                key: SECOND_KEY.to_vec(),
            }));
        // The device says that it is done.
        world.settle();
        assert_eq!(front.connected.borrow().len(), 1, "{fault:?}");
        assert_eq!(front.closed.borrow().len(), 1, "{fault:?}");
    }
}

#[test]
fn a_bootstrap_with_a_wrong_key_fails_and_says_why() {
    let mut world = quiet_world();
    let front = provision(&mut world);
    let outcome = bootstrap(&mut world, Some(b"wrong"));
    world.until(100, |_| outcome.borrow().is_some());
    let (ended, failure, _) = outcome.take().unwrap();
    let Err(BootstrapError::Failed { failure: why, .. }) = ended else {
        panic!("{ended:?}");
    };
    assert_eq!(why, BootstrapFailure::TimedOut);
    assert_eq!(failure, Some(DtlsFailure::Alert(51)));
    assert!(front.connected.borrow().is_empty());
}

/// Nothing acknowledges a request of a session that is over (RFC 7252, section 9.1.1), so the next run
/// waits only for its retry timer, and not for the 247 seconds of section 4.7.
#[test]
fn a_bootstrap_over_dtls_does_not_wait_for_a_request_of_the_run_before() {
    const APPLICATION_DATA: u8 = 23;
    let mut world = quiet_world();
    let front = provision(&mut world);
    // The handshake is done, and the server does not take what comes after it.
    front.to_server.with(|datagram| {
        let mut datagram = datagram.to_vec();
        if datagram[0] == APPLICATION_DATA {
            *datagram.last_mut().unwrap() ^= 1;
        }
        datagram
    });
    let failed = Rc::new(Cell::new(false));
    let finished = Rc::new(Cell::new(false));
    let (fails, finishes) = (Rc::clone(&failed), Rc::clone(&finished));
    let stack = world.device;
    let began = Instant::now();
    world.spawn(async move {
        let mut objects = objects();
        let server = remote(&objects.0.accounts[&0]).unwrap();
        let mut buffers = Buffers::<1280>::new();
        let parameters = BootstrapRequest::new("device");
        let config = default_bootstrap_config();
        let mut device = Bootstrap::new(parameters, config, count as Random).unwrap();
        let store = async |_: &Bootstrapped, _: &Objects| Ok::<_, Infallible>(());
        let run = device.run(stack, server.clone(), &mut buffers, &mut objects, store);
        let Err(BootstrapError::Failed { failure, .. }) = run.await else {
            panic!("the server has not got the request");
        };
        assert_eq!(failure, BootstrapFailure::TimedOut);
        fails.set(true);
        let run = device.run(stack, server, &mut buffers, &mut objects, store);
        run.await.unwrap();
        finishes.set(true);
        pending().await
    });
    world.until(100, |_| failed.get());
    assert_eq!(front.connected.borrow().len(), 1);
    front.to_server.with(<[u8]>::to_vec);
    world.until(100, |_| finished.get());
    assert!(Instant::now() - began < embassy_time::Duration::from_secs(200));
    assert_eq!(*front.resumed.borrow(), [false, true]);
}

/// RFC 5246, appendix F.1.4. The bootstrap waits for the network meanwhile, or for its next
/// attempt, which is two days later.
#[test]
fn a_bootstrap_forgets_its_last_session_after_a_day() {
    let all = [true, false].map(|has_network| {
        [(DAY - 60, true), (DAY, false)].map(|(seconds, is_there)| (has_network, seconds, is_there))
    });
    for (has_network, seconds, is_there) in all.into_iter().flatten() {
        let mut world = quiet_world();
        let front = provision(&mut world);
        front.to_device.set(|index| match index {
            // The handshake, and no answer to the request.
            0..3 => Fate::Arrives,
            _ => Fate::Lost,
        });
        let stop = Rc::new(Signal::<NoopRawMutex, ()>::new());
        let kept = Rc::new(Cell::new(None));
        let (stops, to, stack) = (Rc::clone(&stop), Rc::clone(&kept), world.device);
        world.spawn(async move {
            let mut objects = objects();
            let server = remote(&objects.0.accounts[&0]).unwrap();
            let mut buffers = Buffers::<1280>::new();
            let parameters = BootstrapRequest::new("device");
            let mut config = default_bootstrap_config();
            config.retry.count = 1;
            config.retry.sequence_count = 2;
            config.retry.sequence_delay = Duration::from_secs((2 * DAY).into());
            let mut device = Bootstrap::new(parameters, config, count as Random).unwrap();
            let store = async |_: &Bootstrapped, _: &Objects| Ok::<_, Infallible>(());
            let attempts = async {
                loop {
                    let server = server.clone();
                    let run = device.run(stack, server, &mut buffers, &mut objects, store);
                    assert!(run.await.is_err(), "the server does not answer");
                }
            };
            select(attempts, stops.wait()).await;
            to.set(Some(device.has_kept_session()));
            pending().await
        });
        world.until(5, |_| front.connected.borrow().len() == 1);
        world.pass(1);
        world.plug(has_network);
        // The first attempt has failed by then.
        world.pass(300);
        world.skip(u64::from(seconds) - 300);
        stop.signal(());
        world.settle();
        assert_eq!(kept.get(), Some(is_there), "{has_network} {seconds}");
        assert_eq!(front.connected.borrow().len(), 1);
    }
}

/// What one server has given is not for another, also with the same key (RFC 5246, section 7.4.1.2).
#[test]
fn a_bootstrap_asks_no_other_server_to_go_on_with_its_session() {
    let mut world = quiet_world();
    let mut start = |port| {
        let server = Rc::new(RefCell::new(test_server()));
        let front = Front::start(&mut world, port, "factory", BOOTSTRAP_KEY, server);
        front.asks()
    };
    let (first, second) = (start(BOOTSTRAP_PORT), start(SECOND_PORT));
    let ended = Rc::new(Cell::new(false));
    let (ends, stack) = (Rc::clone(&ended), world.device);
    world.spawn(async move {
        let mut objects = objects();
        let mut buffers = Buffers::<1280>::new();
        let parameters = BootstrapRequest::new("device");
        let config = default_bootstrap_config();
        let mut device = Bootstrap::new(parameters, config, count as Random).unwrap();
        let store = async |_: &Bootstrapped, _: &Objects| Ok::<_, Infallible>(());
        for port in [BOOTSTRAP_PORT, BOOTSTRAP_PORT, SECOND_PORT] {
            let key = PreSharedKey::new("factory", BOOTSTRAP_KEY).unwrap();
            let server = Remote::secure((SERVER, port), key);
            let run = device.run(stack, server, &mut buffers, &mut objects, store);
            assert!(run.await.is_err(), "it is no bootstrap server");
        }
        ends.set(true);
        pending().await
    });
    world.until(1000, |_| ended.get());
    assert_eq!(*first.borrow(), [false, true]);
    assert_eq!(*second.borrow(), [false]);
}

/// A bootstrap server that says what it has seen.
fn heard(world: &mut World) -> (Front, Rc<RefCell<Vec<Said>>>) {
    let provider = |_: &_, _: &BootstrapRequest| {
        let configuration = Configuration::new().delete(Path::Root);
        Ok(configuration.server(&account(1, SECURE_PORT, KEY)))
    };
    let server = BootstrapServer::with_access(
        bootstrap::Config::default(),
        count as Random,
        provider,
        AnyNameFromAnywhere,
    );
    let events = Rc::<RefCell<Vec<_>>>::default();
    let machine = Heard {
        server,
        events: Rc::clone(&events),
    };
    let front = Front::start(world, BOOTSTRAP_PORT, "factory", BOOTSTRAP_KEY, machine);
    (front, events)
}

fn has_finished(events: &RefCell<Vec<Said>>) -> bool {
    let events = events.borrow();
    events
        .iter()
        .any(|event| matches!(event, Said::Finished { .. }))
}

/// A fatal alert that nobody has signed, such as of a server without the key, or of anyone else.
const ALERT: [u8; 15] = [21, 254, 253, 0, 0, 0, 0, 0, 0, 0, 9, 0, 2, 2, 40];
/// The same that says unknown_psk_identity (RFC 4279, section 2).
const UNKNOWN_IDENTITY: [u8; 15] = [21, 254, 253, 0, 0, 0, 0, 0, 0, 0, 9, 0, 2, 2, 115];

/// A ServerHello with TLS_RSA_WITH_NULL_MD5, which nobody has asked for. It ends a handshake at once.
fn wrong_hello() -> Vec<u8> {
    let mut hello = vec![22, 254, 253, 0, 0, 0, 0, 0, 0, 0, 9, 0, 50];
    hello.extend([2, 0, 0, 38, 0, 0, 0, 0, 0, 0, 0, 38, 254, 253]);
    hello.extend([7; 32]);
    hello.extend([0, 0, 1, 0]);
    hello
}

#[test]
fn a_bootstrap_server_gets_its_last_answer_after_a_handshake_that_failed() {
    let mut world = quiet_world();
    let (front, events) = heard(&mut world);
    front.to_device.set(|_| Fate::Lost);
    let outcome = bootstrap(&mut world, None);
    world.pass(1);
    front.order.signal(Order::Forge(wrong_hello()));
    world.settle();
    front.to_device.set(|_| Fate::Arrives);
    world.until(100, |_| outcome.borrow().is_some());
    let (ended, failure, _) = outcome.take().unwrap();
    assert!(ended.is_ok(), "{ended:?}");
    assert_eq!(failure, None);
    assert_eq!(front.to_server.peers.borrow().len(), 2, "the same port");
    world.settle();
    assert!(has_finished(&events), "{:?}", events.borrow());
}

#[test]
fn a_bootstrap_does_not_wait_for_a_server_that_has_ended_the_session() {
    let mut world = quiet_world();
    let (front, events) = heard(&mut world);
    let outcome = bootstrap(&mut world, None);
    world.until(10, |_| has_finished(&events));
    // It would answer again if the server asked again.
    assert!(outcome.borrow().is_none());
    front.order.signal(Order::Close);
    world.settle();
    assert!(outcome.take().unwrap().0.is_ok());
}

/// The bootstrap server and two others.
const SOCKETS: usize = 3;

type TestEndpoint = Rc<Endpoint<Objects, Random, SOCKETS>>;

struct Several {
    world: World,
    endpoint: TestEndpoint,
    events: Rc<RefCell<Vec<EndpointEvent>>>,
    provisioning: Front,
    first: Front,
    second: Front,
    second_server: Rc<RefCell<common::TestServer>>,
}

impl Several {
    /// A device from the factory, and three servers.
    fn new() -> Self {
        Self::with(Register::new("device", LIFETIME), default_endpoint_config())
    }

    fn with(parameters: Register, config: lwm2m_client::endpoint::Config) -> Self {
        Self::connected_by(remote, parameters, config)
    }

    fn connected_by(
        remote: fn(&SecurityAccount) -> Option<Remote>,
        parameters: Register,
        config: lwm2m_client::endpoint::Config,
    ) -> Self {
        Self::given(two_accounts(), remote, parameters, config)
    }

    /// The same, and the device gets these accounts.
    fn given(
        accounts: Vec<Account>,
        remote: fn(&SecurityAccount) -> Option<Remote>,
        parameters: Register,
        config: lwm2m_client::endpoint::Config,
    ) -> Self {
        let mut world = quiet_world();
        let provisioning = provision_with(&mut world, accounts);
        world.server = Rc::new(RefCell::new(test_server()));
        let server = Rc::clone(&world.server);
        let first = Front::start(&mut world, SECURE_PORT, IDENTITY, KEY, server);
        let second_server = Rc::new(RefCell::new(test_server()));
        let server = Rc::clone(&second_server);
        let second = Front::start(&mut world, SECOND_PORT, IDENTITY, SECOND_KEY, server);
        let endpoint = Endpoint::new(parameters, objects(), config, count as Random);
        let endpoint: TestEndpoint = Rc::new(endpoint.unwrap());

        let events = Rc::<RefCell<Vec<_>>>::default();
        let (listens, to) = (Rc::clone(&endpoint), Rc::clone(&events));
        world.spawn(async move {
            loop {
                let event = listens.next_event().await;
                to.borrow_mut().push(event);
            }
        });
        let (runs, stack) = (Rc::clone(&endpoint), world.device);
        world.spawn(async move {
            let mut buffers = EndpointBuffers::<SOCKETS>::new();
            let address =
                move |objects: &Objects, instance| remote(objects.0.accounts.get(&instance)?);
            let store = |_: &_, _: &_, _| ready(Ok::<_, ()>(()));
            runs.run(stack, &mut buffers, address, store).await
        });
        endpoint.start().unwrap();
        Self {
            world,
            endpoint,
            events,
            provisioning,
            first,
            second,
            second_server,
        }
    }

    /// The alerts that the Server object has, by Short Server ID.
    fn noted_alerts(&self) -> Vec<(u16, Option<u8>)> {
        self.endpoint.with_objects(|objects| {
            let accounts = objects.1.accounts.values();
            accounts
                .map(|it| (it.short_server_id, it.tls_alert))
                .collect()
        })
    }

    #[track_caller]
    fn until_registered(&mut self, seconds: u64) {
        let endpoint = &self.endpoint;
        (self.world).until(seconds, |_| {
            endpoint.is_registered(1) && endpoint.is_registered(2)
        });
    }
}

#[test]
fn an_endpoint_bootstraps_and_each_server_gets_its_own_key() {
    let mut it = Several::new();
    it.until_registered(5);
    assert!(it.world.registration().is_some());
    let second = it.second_server.borrow();
    assert!(second.by_endpoint("device").is_some());
    drop(second);
    let identities = |front: &Front| HashSet::<_>::from_iter(front.identities());
    assert_eq!(identities(&it.provisioning), [b"factory".to_vec()].into());
    for front in [&it.first, &it.second] {
        assert_eq!(identities(front), [IDENTITY.into()].into());
        assert_eq!(front.connected.borrow().len(), 1);
    }
    // The bootstrap server is done with after a while.
    it.world.pass(10);
    assert_eq!(it.provisioning.closed.borrow().len(), 1);
    it.world.send(&Request::read(Path::Object(3)));
    it.first.order.signal(Order::Go);
    it.world.until(5, |world| world.answer().is_some());
}

#[test]
fn an_endpoint_registers_with_all_whichever_datagram_is_lost_repeated_or_late() {
    for fault in faults() {
        let mut it = Several::new();
        for front in [&it.provisioning, &it.first, &it.second] {
            set_fault(front, fault);
        }
        it.until_registered(120);
        assert_eq!(it.provisioning.connected.borrow().len(), 1, "{fault:?}");
    }
}

#[test]
fn an_endpoint_goes_on_with_the_others_when_one_session_ends() {
    let mut it = Several::new();
    it.until_registered(5);
    it.world.settle();
    it.events.take();
    it.second.order.signal(Order::Close);
    it.world.settle();
    it.until_registered(5);
    it.world.settle();
    for event in it.events.take() {
        let EndpointEvent::Server {
            short_server_id, ..
        } = event
        else {
            panic!("{event:?}");
        };
        assert_eq!(short_server_id, 2);
    }
    assert_eq!(it.first.connected.borrow().len(), 1);
    assert_eq!(it.second.connected.borrow().len(), 2);
    // close_notify.
    assert_eq!(it.noted_alerts(), [(1, None), (2, Some(0))]);

    // One that has forgotten the session is found out with the next Update.
    it.first.order.signal(Order::Forget);
    it.world.pass(u64::from(LIFETIME) + 100);
    it.until_registered(5);
    assert_eq!(*it.first.resumed.borrow(), [false, false]);
    assert_eq!(*it.second.resumed.borrow(), [false, true]);
}

/// What was with the earlier keys goes with them (LwM2M Transport 1.1, section 5.2.1).
#[test]
fn an_endpoint_begins_anew_with_a_server_whose_account_a_bootstrap_has_written() {
    let mut it = Several::new();
    it.until_registered(5);
    it.world.pass(10);
    it.endpoint.bootstrap().unwrap();
    let first = Rc::clone(&it.first.connected);
    it.world.until(30, |_| first.borrow().len() == 2);
    it.until_registered(5);
    for front in [&it.provisioning, &it.first, &it.second] {
        assert_eq!(*front.resumed.borrow(), [false, false]);
    }
}

/// What is over is forgotten, and a device that is bootstrapped often does not keep more and more.
#[test]
fn an_endpoint_has_only_the_sessions_of_the_accounts_that_it_has() {
    let mut it = Several::new();
    it.until_registered(5);
    it.world.pass(10);
    let kept = it.endpoint.kept_sessions();
    assert!((2..=3).contains(&kept), "{kept}");
    for count in 2..5 {
        it.endpoint.bootstrap().unwrap();
        let first = Rc::clone(&it.first.connected);
        it.world.until(30, |_| first.borrow().len() == count);
        it.until_registered(5);
        it.world.pass(10);
        assert_eq!(it.endpoint.kept_sessions(), kept);
    }
}

/// RFC 5246, appendix F.1.4. The endpoint has nothing else to do by then.
#[test]
fn an_endpoint_forgets_its_last_sessions_after_a_day() {
    for has_network in [true, false] {
        let mut accounts = two_accounts();
        accounts.iter_mut().for_each(|it| it.lifetime = 3 * DAY);
        let parameters = Register::new("device", 3 * DAY);
        let mut it = Several::given(accounts, remote, parameters, default_endpoint_config());
        it.until_registered(5);
        it.world.pass(30);
        it.world.plug(has_network);
        it.world.skip(u64::from(DAY) - 60);
        assert!(it.endpoint.kept_sessions() >= 2);
        it.world.skip(60);
        assert_eq!(it.endpoint.kept_sessions(), 0);
        // The sessions that are open go on.
        it.world.plug(true);
        it.world.pass(5);
        it.until_registered(5);
        for front in [&it.first, &it.second] {
            assert_eq!(front.connected.borrow().len(), 1);
        }
    }
}

#[test]
fn an_endpoint_replaces_a_session_that_has_sent_as_much_as_its_key_is_good_for() {
    let parameters = Register::new("device", LIFETIME);
    let mut it = Several::connected_by(remote_that_wears, parameters, default_endpoint_config());
    it.until_registered(5);
    it.world.pass(10);
    it.events.take();
    let on = Request::read(Path::Object(3));
    for _ in 0..10 {
        if it.first.connected.borrow().len() == 2 {
            break;
        }
        it.world.send(&on);
        it.first.order.signal(Order::Go);
        it.world.until(5, |world| world.answer().is_some());
        it.world.settle();
    }
    it.until_registered(5);
    it.world.settle();
    assert_eq!(*it.first.resumed.borrow(), [false, true]);
    let connected = it.first.connected.borrow()[0];
    assert_eq!(*it.first.closed.borrow(), [connected]);
    assert_eq!(it.second.connected.borrow().len(), 1);
    let events = it.events.take();
    assert!(
        matches!(
            &events[..],
            [EndpointEvent::Server {
                short_server_id: 1,
                event: Event::Registered,
                ..
            }]
        ),
        "{events:?}"
    );
}

#[test]
fn an_endpoint_finds_out_with_the_update_after_a_send_that_a_session_is_lost() {
    let mut accounts = two_accounts();
    for account in &mut accounts {
        account.lifetime = LONG_LIFETIME;
    }
    let parameters = Register::new("device", LONG_LIFETIME);
    let mut it = Several::given(accounts, remote, parameters, default_endpoint_config());
    it.until_registered(5);
    it.world.pass(10);
    it.second.order.signal(Order::Forget);
    it.world.settle();
    it.events.take();
    let values = [Node::new(
        Path::Resource(3, 0, 0),
        Value::String("a".into()),
    )];
    it.endpoint.with_objects(|objects| {
        let accounts = objects.1.accounts.values_mut();
        accounts.for_each(|account| account.mute_send = Some(false));
    });
    let sent = (it.endpoint).send_values(2, &values, DataFormat::SenmlCbor);
    sent.unwrap();
    let second = &it.second;
    // The Send times out. The Update after it waits until that is 247 seconds old, and times out too.
    (it.world).until(345, |_| second.connected.borrow().len() == 2);
    it.until_registered(5);
    it.world.settle();
    let events = it.events.take();
    let of_second = |event| match event {
        EndpointEvent::Server {
            short_server_id: 2,
            event,
            ..
        } => Some(event),
        _ => None,
    };
    let events = Vec::from_iter(events.into_iter().filter_map(of_second));
    let expected = [
        Event::SendFailed(Failure::TimedOut),
        Event::RegistrationLost(Failure::TimedOut),
        Event::Registered,
    ];
    assert_eq!(events, expected);
    assert_eq!(it.first.connected.borrow().len(), 1);
}

/// As [`a_device_that_waits_for_its_next_attempt_does_not_sleep_in_a_handshake`].
#[test]
fn an_endpoint_does_not_sleep_in_a_handshake() {
    let mut parameters = Register::new("device", LIFETIME);
    parameters.queue_mode = true;
    let mut it = Several::with(parameters, default_endpoint_config());
    it.second.to_device.set(|_| Fate::Lost);
    it.world.pass(20);
    it.second.order.signal(Order::Forge(wrong_hello()));
    let failed = |event: &EndpointEvent| {
        matches!(
            event,
            EndpointEvent::Server {
                short_server_id: 2,
                event: Event::RegisterFailed { .. },
                ..
            }
        )
    };
    let events = Rc::clone(&it.events);
    it.world.until(200, |_| events.borrow().iter().any(failed));
    let slept = Rc::new(Cell::new(false));
    let (endpoint, set) = (Rc::clone(&it.endpoint), Rc::clone(&slept));
    it.world.spawn(async move {
        endpoint.may_sleep().await;
        set.set(true);
        pending::<()>().await
    });
    let second = Some(2);
    let failure = || it.endpoint.dtls_failure(second);
    assert_eq!(failure(), Some(DtlsFailure::Refused));
    // The first server lets it sleep before the second handshake is given up.
    it.world.until(100, |_| slept.get());
    assert_eq!(failure(), Some(DtlsFailure::TimedOut));
}

/// There is nothing to send over it, so only the session itself says that it is there.
#[test]
fn an_endpoint_that_listens_keeps_a_session_with_the_bootstrap_server() {
    let mut config = default_endpoint_config();
    config.listen = true;
    let mut it = Several::with(Register::new("device", LIFETIME), config);
    it.until_registered(5);
    it.world.pass(60);
    // The one that it has asked in is of no use for another bootstrap, so there is a second.
    assert_eq!(it.provisioning.connected.borrow().len(), 2);
    assert_eq!(it.provisioning.closed.borrow().len(), 1);

    it.provisioning.order.signal(Order::Close);
    let provisioning = &it.provisioning;
    (it.world).until(100, |_| provisioning.connected.borrow().len() == 3);
}

#[test]
fn an_endpoint_notes_a_warning_of_a_session_that_goes_on() {
    let mut it = Several::new();
    it.until_registered(5);
    it.world.settle();
    it.events.take();
    it.second.order.signal(Order::Warn(90));
    it.world.settle();
    assert_eq!(it.noted_alerts(), [(1, None), (2, Some(90))]);
    assert_eq!(it.events.take(), []);
    assert_eq!(it.second.connected.borrow().len(), 1);
}

#[test]
fn an_endpoint_notes_the_alert_of_a_handshake_that_a_new_address_ends() {
    let parameters = Register::new("device", LIFETIME);
    let config = default_endpoint_config();
    let mut it = Several::connected_by(remote_that_outlasts_alerts, parameters, config);
    it.second.to_device.set(|_| Fate::Lost);
    it.world.pass(20);
    it.second.order.signal(Order::Forge(ALERT.into()));
    it.world.settle();
    assert_eq!(it.noted_alerts(), [(1, None), (2, None)]);
    let other = Ipv4Address::new(10, 0, 0, 77);
    let config = ConfigV4::Static(address(other));
    it.world.device.set_config_v4(config);
    it.world.pass(5);
    assert_eq!(it.noted_alerts(), [(1, None), (2, Some(40))]);
}

#[test]
fn an_endpoint_with_a_new_address_has_new_sessions() {
    let mut it = Several::new();
    it.until_registered(5);
    it.world.pass(10);
    it.world.plug(false);
    it.world.pass(20);
    it.world.plug(true);
    it.world.pass(1);
    assert_eq!(it.first.connected.borrow().len(), 1);

    let other = Ipv4Address::new(10, 0, 0, 77);
    let config = ConfigV4::Static(address(other));
    it.world.device.set_config_v4(config);
    it.world.pass(5);
    it.until_registered(1);
    let registration = it.world.registration().unwrap();
    assert_eq!(registration.address.addr, other.into());
    for front in [&it.first, &it.second] {
        assert_eq!(*front.resumed.borrow(), [false, true]);
    }
    assert_eq!(it.provisioning.connected.borrow().len(), 1);
}

#[test]
fn an_endpoint_says_which_server_it_has_no_session_with() {
    let mut it = Several::new();
    it.second.to_device.set(|_| Fate::Lost);
    it.world.pass(70);
    assert!(it.endpoint.is_registered(1));
    assert!(!it.endpoint.is_registered(2));
    let failure = |id| it.endpoint.dtls_failure(id);
    assert_eq!(failure(None), None);
    assert_eq!(failure(Some(1)), None);
    assert_eq!(failure(Some(2)), Some(DtlsFailure::TimedOut));
    it.second.to_device.set(|_| Fate::Arrives);
    it.until_registered(300);
    assert_eq!(it.endpoint.dtls_failure(Some(2)), None);
}

#[test]
fn an_endpoint_whose_server_does_not_know_its_key_asks_the_bootstrap_server() {
    // Any other alert may be over by the next attempt, as may silence.
    let mut warning = UNKNOWN_IDENTITY;
    warning[13] = 1;
    let cases = [
        (None, 1),
        (Some(ALERT), 1),
        (Some(warning), 1),
        (Some(UNKNOWN_IDENTITY), 2),
    ];
    let remotes = [remote, remote_that_outlasts_alerts];
    for (remote, (alert, bootstraps)) in remotes
        .map(|remote| cases.map(|case| (remote, case)))
        .concat()
    {
        let mut config = default_endpoint_config();
        config.bootstrap_pause = Duration::from_secs(10);
        let mut it = Several::connected_by(remote, Register::new("device", LIFETIME), config);
        it.second.to_device.set(|_| Fate::Lost);
        it.world.pass(20);
        if let Some(alert) = alert {
            it.second.order.signal(Order::Forge(alert.into()));
        }
        // The handshake is over by then, and long before all attempts are.
        it.world.pass(45);
        assert_eq!(it.provisioning.connected.borrow().len(), bootstraps);
        assert!(it.endpoint.is_registered(1));
        if bootstraps == 1 {
            // A bootstrap writes the accounts anew.
            let noted = alert.map(|alert| alert[14]);
            assert_eq!(it.noted_alerts(), [(1, None), (2, noted)]);
        }
        it.second.to_device.set(|_| Fate::Arrives);
        it.until_registered(300);
        assert_eq!(it.provisioning.connected.borrow().len(), bootstraps);
    }
}

#[test]
fn an_endpoint_that_deregisters_ends_its_sessions() {
    let mut it = Several::new();
    it.until_registered(5);
    it.world.pass(10);
    it.endpoint.deregister();
    let endpoint = &it.endpoint;
    it.world.until(5, |_| !endpoint.is_active());
    it.world.settle();
    for front in [&it.first, &it.second] {
        assert_eq!(front.closed.borrow().len(), 1);
    }
    assert_eq!(it.world.registration(), None);
}

/// That nothing is sent in the clear in any other test is for [`secure::Way`] to see.
#[test]
fn an_account_with_a_key_and_one_without_are_not_taken_for_each_other() {
    let mut objects = objects();
    let account = objects.0.accounts.get_mut(&0).unwrap();
    assert_eq!(lwm2m_embassy::coap_server(account), None);
    account.credentials = Credentials::None;
    assert!(remote(account).is_none());
}

/// An object that takes no more changes once it says so.
#[derive(Default)]
struct Fickle {
    is_closed: Cell<bool>,
}

impl lwm2m_client::Object for Fickle {
    fn definition(&self) -> lwm2m_client::Definition<'_> {
        const DEFINITION: lwm2m_client::Definition<'static> = lwm2m_client::Definition::new(
            3311,
            &[lwm2m_client::Resource::read_write(
                5850,
                lwm2m_core::data::ValueType::Boolean,
            )],
        )
        .configurable();
        DEFINITION
    }

    fn read(
        &mut self,
        _: u16,
        _: u16,
        _: &mut lwm2m_client::Request<lwm2m_client::Contents>,
    ) -> Result<lwm2m_client::Contents, lwm2m_client::Error> {
        Ok(true.into())
    }

    fn delete(&mut self, _: u16, _: &mut lwm2m_client::Request) -> Result<(), lwm2m_client::Error> {
        Err(lwm2m_client::Error::NotAllowed)
    }

    fn accepts(
        &self,
        _: &std::collections::BTreeMap<u16, lwm2m_client::bootstrap::Change>,
    ) -> bool {
        !self.is_closed.get()
    }
}

#[test]
fn a_bootstrap_server_is_told_over_dtls_when_an_object_refuses_what_was_stored() {
    let mut world = quiet_world();
    let provider = |_: &_, _: &BootstrapRequest| {
        let on = Node::new(ON, Value::Boolean(true));
        let configuration = Configuration::new().delete(Path::Root);
        let configuration = configuration.write(Path::Instance(3311, 0), [on]);
        Ok(configuration.server(&account(1, SECURE_PORT, KEY)))
    };
    let server = BootstrapServer::with_access(
        bootstrap::Config::default(),
        count as Random,
        provider,
        AnyNameFromAnywhere,
    );
    let events = Rc::<RefCell<Vec<_>>>::default();
    let machine = Heard {
        server,
        events: Rc::clone(&events),
    };
    let _front = Front::start(
        &mut world,
        BOOTSTRAP_PORT,
        "factory",
        BOOTSTRAP_KEY,
        machine,
    );
    let ended = Rc::<RefCell<Option<Ended>>>::default();
    let (done, stack) = (Rc::clone(&ended), world.device);
    world.spawn(async move {
        let (security, server, about, _) = objects();
        let mut objects = (security, server, about, Fickle::default());
        let server = remote(&objects.0.accounts[&0]).unwrap();
        let mut buffers = Buffers::<1280>::new();
        let parameters = BootstrapRequest::new("device");
        let config = default_bootstrap_config();
        let mut device = Bootstrap::new(parameters, config, count as Random).unwrap();
        let store = async |_: &Bootstrapped, objects: &(Security, Server, Device, Fickle)| {
            objects.3.is_closed.set(true);
            Ok(())
        };
        let run = device.run(stack, server, &mut buffers, &mut objects, store);
        let result = run.await;
        *done.borrow_mut() = Some(result);
        pending().await
    });
    world.until(10, |_| ended.borrow().is_some());
    let result = ended.take().unwrap();
    let Err(BootstrapError::Failed { failure, .. }) = result else {
        panic!("{result:?}");
    };
    assert!(
        matches!(failure, BootstrapFailure::NotTaken(_)),
        "{failure:?}"
    );
    world.settle();
    let events = events.borrow();
    let told = |event: &Said| matches!(event, Said::Failed { .. });
    assert!(events.iter().any(told), "{events:?}");
}
