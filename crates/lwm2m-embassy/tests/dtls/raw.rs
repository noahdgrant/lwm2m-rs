//! Devices and servers that know each other by their raw public keys.

use lwm2m_core::dtls::HandshakeParams;
use lwm2m_embassy::{RawPublicKeys, dtls_server};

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

/// LwM2M Transport 1.1, section 5.2.8.2.
#[test]
fn a_device_refuses_a_server_with_another_raw_public_key_and_tells_it() {
    let (mut world, front) = with_keys(keys(DEVICE_KEY, OTHER_KEY), USUAL);
    let alerts = Rc::<RefCell<Vec<Vec<u8>>>>::default();
    let heard = Rc::clone(&alerts);
    front.to_server.with(move |datagram| {
        if datagram[0] == 21 {
            heard.borrow_mut().push(datagram[13..].to_vec());
        }
        datagram.to_vec()
    });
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
fn account(server: u8) -> Account {
    let own = pair(DEVICE_KEY);
    let credentials = Credentials::RawPublicKey {
        public_key: own.public,
        private_key: own.private,
        server_public_key: pair(server).public,
    };
    let uri = format!("coaps://{SERVER}:{SECURE_PORT}");
    let mut account = Account::new(1, uri, credentials);
    account.lifetime = LIFETIME;
    account
}

/// LwM2M Core 1.1, appendix E.1. The device has raw public keys for the bootstrap server too, which then
/// gives it others.
#[test]
fn an_endpoint_registers_with_the_raw_public_keys_that_a_bootstrap_gives_it() {
    const FACTORY_KEY: u8 = 4;
    const PROVISIONING_KEY: u8 = 5;
    let mut world = quiet_world();
    let server = Rc::new(RefCell::new(test_server()));
    world.server = Rc::clone(&server);
    let credentials = shown(SERVER_KEY, DEVICE_KEY);
    let front = Front::start_with(&mut world, SECURE_PORT, credentials, USUAL, server);
    let provider = |_: &_, _: &BootstrapRequest| {
        let configuration = Configuration::new().delete(Path::Root);
        Ok(configuration.server(&account(SERVER_KEY)))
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
    );
    let endpoint = Endpoint::new(
        Register::new("device", LIFETIME),
        objects,
        default_endpoint_config(),
        count as Random,
    );
    let endpoint = Rc::new(endpoint.unwrap());
    let (runs, stack) = (Rc::clone(&endpoint), world.device);
    world.spawn(async move {
        let mut buffers = EndpointBuffers::<2, 1280>::new();
        let address = move |objects: &Objects, instance| {
            let (_, port, keys) = dtls_server(objects.0.accounts.get(&instance)?)?;
            Some(Remote::secure((SERVER, port), keys))
        };
        let store = |_: &_, _: &_, _| ready(Ok::<_, ()>(()));
        runs.run(stack, &mut buffers, address, store).await
    });
    endpoint.start().unwrap();
    world.until(30, |_| endpoint.is_registered(1));
    assert_eq!(provisioning.connected.borrow().len(), 1);
    assert_eq!(front.connected.borrow().len(), 1);
    world.send(&Request::read(Path::Object(3)));
    front.order.signal(Order::Go);
    world.until(5, |world| world.answer().is_some());
}
