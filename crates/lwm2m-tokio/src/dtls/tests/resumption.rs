//! Handshakes that go on with an earlier session.

use std::collections::{BTreeMap as Map, BTreeSet};

use super::{
    certificates::{own, servers},
    raw_public_keys::HERE,
    *,
};

const ELSEWHERE: &str = "192.0.2.5:9";
const DAY: Duration = Duration::from_secs(24 * 60 * 60);

/// Whom the server takes, which a test can change, by what each shows, with the name of each.
type Known = Arc<Mutex<Map<Vec<u8>, String>>>;

/// A server of all kinds, and its devices: one of each.
struct Parts {
    known: Known,
    credentials: DtlsCredentials,
    /// What each shows, and how it connects.
    devices: [(Vec<u8>, Proof); 3],
}

fn parts() -> Parts {
    let certified = own("my device", &DEVICE);
    let expected = servers().certificate().clone();
    let expected = ServerCertificate::from(expected).verifier("localhost");
    let devices = [
        (
            b"device".to_vec(),
            Proof::PreSharedKey(b"device".into(), key(&KEY)),
        ),
        (
            DEVICE.public().to_vec(),
            Proof::RawPublicKey(pair(&DEVICE), Stored::PublicKey(public_key(&SERVER))),
        ),
        (
            certified.certificate().as_der().to_vec(),
            Proof::Certificate(certified, expected.unwrap()),
        ),
    ];
    let known = devices
        .iter()
        .map(|(shown, _)| (shown.clone(), "device".to_owned()));
    let known: Known = Arc::new(Mutex::new(known.collect()));
    let find = || {
        let known = Arc::clone(&known);
        move |shown: &[u8]| known.lock().unwrap().get(shown).cloned()
    };
    let (keys, raw, certificates) = (find(), find(), find());
    let credentials = DtlsCredentials::new()
        // The name is the key here, if it is another.
        .with_pre_shared_keys(move |identity| {
            keys(identity).map(|name| match name.as_str() {
                "device" => key(&KEY),
                other => key(other.as_bytes()),
            })
        })
        .with_raw_public_keys(pair(&SERVER), raw)
        .with_certificates(servers(), move |shown| certificates(shown.as_der()));
    Parts {
        known,
        credentials,
        devices,
    }
}

pub(super) fn keeping(proof: &Proof) -> Setup {
    let options = ClientOptions {
        keeps_session: true,
        ..ClientOptions::default()
    };
    Setup::client(proof.clone(), options)
}

/// A client that asks the server to go on with this session.
pub(super) fn again(from: &str, setup: &Setup, last: &Device, now: Instant) -> Device {
    let last = last.session.kept();
    assert!(last.is_some(), "the client has kept nothing");
    Device::of(from, Session::client(setup, last.as_ref(), now).unwrap())
}

/// LwM2M Transport 1.1, section 6.5, and RFC 7925, section 7.
#[test]
fn a_client_goes_on_with_its_last_session_and_is_still_who_it_was() {
    let now = Instant::now();
    let Parts {
        credentials,
        devices,
        ..
    } = parts();
    let mut server = Sessions::new(DtlsConfig::default(), credentials, now);
    for (_, proof) in &devices {
        let setup = keeping(proof);
        let mut first = Device::start(HERE, &setup, now);
        let peer = connect(&mut server, &mut first, now);
        assert!(!first.session.is_resumed());

        // As after the device has slept, and has another address.
        let later = now + Duration::from_secs(60 * 60);
        let mut second = again(ELSEWHERE, &setup, &first, later);
        let next = connect(&mut server, &mut second, later);
        assert!(second.session.is_resumed());
        assert_eq!(next.identity(), peer.identity());
        assert_eq!(next.endpoint(), Some("device"));
        // It is another session for all else, and the only one of this client.
        assert_ne!(next, peer);
        assert!(!server.is_there(&peer));
        assert!(works(&mut server, &mut second, &next, later));

        // And once more with the same one.
        let mut third = again(HERE, &setup, &second, later);
        connect(&mut server, &mut third, later);
        assert!(third.session.is_resumed());
    }
}

/// The credentials are asked again, whatever the kind.
#[test]
fn whoever_may_not_come_in_any_more_does_not_with_an_earlier_session() {
    let now = Instant::now();
    let Parts {
        known,
        credentials,
        devices,
    } = parts();
    let mut server = Sessions::new(DtlsConfig::default(), credentials, now);
    for (shown, proof) in &devices {
        let setup = keeping(proof);
        let mut first = Device::start(HERE, &setup, now);
        connect(&mut server, &mut first, now);

        let removed = known.lock().unwrap().remove(shown);
        let mut second = again(ELSEWHERE, &setup, &first, now);
        exchange(&mut server, &mut second, now);
        assert!(!second.connected);
        // It is refused as if it had asked for a full handshake.
        let end = now + Duration::from_secs(55);
        server.handle_timeout(end);
        exchange(&mut server, &mut second, end);
        assert!(second.failed.is_some());

        // Once it is there again it can go on, as nobody has used the session.
        known
            .lock()
            .unwrap()
            .extend(Some((shown.clone(), removed.unwrap())));
        let mut third = again(ELSEWHERE, &setup, &first, end);
        connect(&mut server, &mut third, end);
        assert!(third.session.is_resumed());
    }
}

#[test]
fn a_client_whose_key_has_changed_needs_a_full_handshake_with_the_new_one() {
    let now = Instant::now();
    let Parts {
        known,
        credentials,
        devices,
    } = parts();
    let mut server = Sessions::new(DtlsConfig::default(), credentials, now);
    let old = keeping(&devices[0].1);
    let mut first = Device::start(HERE, &old, now);
    connect(&mut server, &mut first, now);

    let other = "another key";
    (known.lock().unwrap()).insert(b"device".into(), other.to_owned());
    let mut second = again(HERE, &old, &first, now);
    exchange(&mut server, &mut second, now);
    assert!(!second.connected);
    // The client does not ask for a session of another key.
    let new = Proof::PreSharedKey(b"device".into(), key(other.as_bytes()));
    let mut third = again(ELSEWHERE, &keeping(&new), &first, now);
    connect(&mut server, &mut third, now);
    assert!(!third.session.is_resumed());
}

#[test]
fn a_client_whose_key_has_another_name_now_has_that_in_an_earlier_session_too() {
    let now = Instant::now();
    let Parts {
        known,
        credentials,
        devices,
    } = parts();
    let mut server = Sessions::new(DtlsConfig::default(), credentials, now);
    for (shown, proof) in &devices[1..] {
        let setup = keeping(proof);
        let mut first = Device::start(HERE, &setup, now);
        connect(&mut server, &mut first, now);
        (known.lock().unwrap()).insert(shown.clone(), "renamed".into());
        let mut second = again(HERE, &setup, &first, now);
        let peer = connect(&mut server, &mut second, now);
        assert!(second.session.is_resumed());
        assert_eq!(peer.endpoint(), Some("renamed"));
    }
}

/// RFC 5246, appendix F.1.4. To go on with a session does not make it younger.
#[test]
fn a_session_is_good_for_a_day_after_its_full_handshake() {
    let start = Instant::now();
    let Parts {
        credentials,
        devices,
        ..
    } = parts();
    let mut server = Sessions::new(DtlsConfig::default(), credentials, start);
    let setup = keeping(&devices[0].1);
    let mut last = Device::start(HERE, &setup, start);
    connect(&mut server, &mut last, start);
    for (hours, is_resumed) in [(12, true), (23, true), (25, false), (48, true)] {
        let now = start + Duration::from_secs(hours * 60 * 60);
        let mut next = again(HERE, &setup, &last, now);
        connect(&mut server, &mut next, now);
        assert_eq!(next.session.is_resumed(), is_resumed, "{hours}");
        last = next;
    }
}

/// Connects each of these one after the other, and then each again. Gives which could go on.
fn resumed(limits: DtlsConfig, credentials: DtlsCredentials, names: &[&str]) -> Vec<bool> {
    let now = Instant::now();
    let mut server = Sessions::new(limits, credentials, now);
    let setup = |name: &&str| {
        let proof = Proof::PreSharedKey((*name).into(), key(&KEY));
        keeping(&proof)
    };
    let setups: Vec<_> = names.iter().map(setup).collect();
    let first: Vec<_> = setups
        .iter()
        .map(|setup| {
            let mut device = Device::start(HERE, setup, now);
            connect(&mut server, &mut device, now);
            device
        })
        .collect();
    let second = setups.iter().zip(&first).map(|(setup, first)| {
        // The server may have given it nothing to keep.
        let last = first.session.kept();
        let started = Session::client(setup, last.as_ref(), now).unwrap();
        let mut device = Device::of(ELSEWHERE, started);
        connect(&mut server, &mut device, now);
        device.session.is_resumed()
    });
    second.collect()
}

#[test]
fn a_server_keeps_as_many_sessions_as_it_is_told_and_the_newest() {
    let mut limits = DtlsConfig::default();
    let both = ["one", "two"];
    for (most, expected) in [(0, [false, false]), (1, [false, false]), (2, [true, true])] {
        limits.max_kept_sessions = most;
        let resumed = resumed(limits.clone(), pre_shared_keys(), &both);
        // With room for one, the full handshake of the first has put out the second.
        assert_eq!(resumed, expected, "{most}");
    }
    // One client does not take the place of another.
    let many = ["one", "two", "two", "two"];
    limits.max_kept_sessions = 2;
    assert!(resumed(limits, pre_shared_keys(), &many)[0]);
}

fn with_tickets_only() -> DtlsConfig {
    DtlsConfig {
        max_kept_sessions: 0,
        session_tickets: true,
        ..DtlsConfig::default()
    }
}

/// RFC 5077. The server has nothing of the session then.
#[test]
fn a_server_gives_tickets_if_it_is_told_to() {
    assert!(!DtlsConfig::default().session_tickets);
    assert_eq!(
        resumed(with_tickets_only(), pre_shared_keys(), &["one"]),
        [true]
    );
}

/// The credentials are asked again with a ticket too.
#[test]
fn a_ticket_lets_nobody_in_who_may_not_come_in_any_more() {
    let now = Instant::now();
    let Parts {
        known,
        credentials,
        devices,
    } = parts();
    let limits = with_tickets_only();
    let mut server = Sessions::new(limits, credentials, now);
    for (shown, proof) in &devices {
        let setup = keeping(proof);
        let mut first = Device::start(HERE, &setup, now);
        let peer = connect(&mut server, &mut first, now);
        let mut second = again(HERE, &setup, &first, now);
        let next = connect(&mut server, &mut second, now);
        assert!(second.session.is_resumed());
        assert_eq!(next.identity(), peer.identity());
        assert_eq!(next.endpoint(), Some("device"));
        known.lock().unwrap().remove(shown);
        let mut third = again(ELSEWHERE, &setup, &second, now);
        exchange(&mut server, &mut third, now);
        assert!(!third.connected);
    }
}

/// RFC 9325, section 3.4. A key makes tickets for a day, and opens them for another.
#[test]
fn the_key_of_the_tickets_is_another_one_each_day() {
    let start = Instant::now();
    let limits = DtlsConfig {
        idle_timeout: 10 * DAY,
        ..with_tickets_only()
    };
    let mut server = server(limits, start);
    let proof = Proof::PreSharedKey(b"device".into(), key(&KEY));
    let setup = keeping(&proof);
    let hour = Duration::from_secs(60 * 60);
    // Long after the first key is gone, tickets still work, also over the change.
    for day in 1..5 {
        let change = start + day * DAY;
        assert_eq!(server.poll_timeout(), Some(change));
        let before = change - hour;
        let mut first = Device::start(HERE, &setup, before);
        connect(&mut server, &mut first, before);
        server.handle_timeout(change);
        for after in [hour, 22 * hour] {
            let now = change + after;
            let mut second = again(HERE, &setup, &first, now);
            connect(&mut server, &mut second, now);
            assert!(second.session.is_resumed(), "{day}");
        }
        assert!(server.ticket_keys() <= 2);
    }
}

#[derive(Default)]
struct OwnStore {
    sessions: Mutex<Map<Vec<u8>, DtlsSession>>,
    asked: Mutex<BTreeSet<&'static str>>,
}

impl DtlsSessionStore for Arc<OwnStore> {
    fn insert(&self, session: DtlsSession) {
        self.asked.lock().unwrap().insert("insert");
        let mut sessions = self.sessions.lock().unwrap();
        sessions.retain(|_, other| !other.is_of_client_of(&session));
        sessions.insert(session.id().to_vec(), session);
    }

    fn get(&self, id: &[u8]) -> Option<DtlsSession> {
        self.asked.lock().unwrap().insert("get");
        self.sessions.lock().unwrap().get(id).cloned()
    }

    fn remove(&self, id: &[u8]) {
        self.asked.lock().unwrap().insert("remove");
        self.sessions.lock().unwrap().remove(id);
    }

    fn remove_over(&self, now: Instant) -> Option<Instant> {
        let mut sessions = self.sessions.lock().unwrap();
        sessions.retain(|_, session| now < session.ends_at());
        sessions.values().map(DtlsSession::ends_at).min()
    }
}

/// Two servers with one store are one to a client.
#[test]
fn an_application_can_have_a_store_of_its_own() {
    let start = Instant::now();
    let store = Arc::new(OwnStore::default());
    let limits = DtlsConfig {
        max_kept_sessions: 0,
        ..DtlsConfig::default()
    };
    let make = || {
        let credentials = pre_shared_keys().with_session_store(Arc::clone(&store));
        Sessions::new(limits.clone(), credentials, start)
    };
    let (mut one, mut other) = (make(), make());
    let proof = Proof::PreSharedKey(b"device".into(), key(&KEY));
    let setup = keeping(&proof);
    let mut first = Device::start(HERE, &setup, start);
    connect(&mut one, &mut first, start);
    let mut second = again(HERE, &setup, &first, start);
    connect(&mut other, &mut second, start);
    assert!(second.session.is_resumed());
    let kept = store.sessions.lock().unwrap().values().next().cloned();
    assert_eq!(kept.unwrap().started_at(), start);

    // The client still asks for it then, by its own clock, and the server has it taken out.
    let late = start + DAY;
    let slow = late - Duration::from_millis(1);
    let last = second.session.kept();
    let started = Session::client(&setup, last.as_ref(), slow).unwrap();
    let mut third = Device::of(HERE, started);
    connect(&mut one, &mut third, late);
    assert!(!third.session.is_resumed());
    let asked = store.asked.lock().unwrap().clone();
    assert_eq!(asked, BTreeSet::from(["get", "insert", "remove"]));
    assert_eq!(store.sessions.lock().unwrap().len(), 1);
}

/// Does what is due until then, each thing when it is.
fn pass(server: &mut Sessions, end: Instant) {
    while let Some(at) = server.poll_timeout().filter(|at| *at <= end) {
        server.handle_timeout(at);
    }
}

/// RFC 5246, appendix F.1.4. No client comes back, and the session itself is still open.
#[test]
fn a_server_forgets_a_session_after_a_day_though_nobody_asks_for_it() {
    let start = Instant::now();
    let end = start + DAY;
    let own = Arc::new(OwnStore::default());
    let with_own = pre_shared_keys().with_session_store(Arc::clone(&own));
    for credentials in [pre_shared_keys(), with_own] {
        let limits = DtlsConfig {
            idle_timeout: 10 * DAY,
            ..DtlsConfig::default()
        };
        let mut server = Sessions::new(limits, credentials, start);
        let setup = keeping(&Proof::PreSharedKey(b"device".into(), key(&KEY)));
        let mut device = Device::start(HERE, &setup, start);
        let peer = connect(&mut server, &mut device, start);
        let id = device.session.kept().unwrap().id().to_vec();
        pass(&mut server, end - Duration::from_millis(1));
        assert!(server.has_kept_session(&id));
        // The library has the secret too, and wants to be called to forget it.
        assert_eq!(server.library_at(&peer), end);
        pass(&mut server, end);
        assert!(!server.has_kept_session(&id));
        assert!(server.library_at(&peer) > end);
        device.session.handle_timeout(end);
        assert!(device.session.kept().is_none());
        assert!(works(&mut server, &mut device, &peer, end));
    }
    assert!(own.sessions.lock().unwrap().is_empty());
}

/// LwM2M Transport 1.1, section 5.2.1. The server ends a session that it hears nothing in after 25 hours by
/// default, when the session is too old to go on with. With an idle time that is over before, the client
/// still can.
#[test]
fn a_session_that_ended_as_nothing_came_goes_on_when_its_day_is_not_over() {
    let start = Instant::now();
    let setup = keeping(&Proof::PreSharedKey(b"device".into(), key(&KEY)));
    let by_default = DtlsConfig::default().idle_timeout;
    for (idle_timeout, is_resumed) in [(DAY / 2, true), (by_default, false)] {
        let limits = DtlsConfig {
            idle_timeout,
            ..DtlsConfig::default()
        };
        let mut server = Sessions::new(limits, pre_shared_keys(), start);
        let mut device = Device::start(HERE, &setup, start);
        let peer = connect(&mut server, &mut device, start);
        let end = start + idle_timeout;
        pass(&mut server, end - Duration::from_millis(1));
        assert!(server.current(&peer).is_some());
        pass(&mut server, end);
        assert!(server.current(&peer).is_none());
        let mut next = again(HERE, &setup, &device, end);
        connect(&mut server, &mut next, end);
        assert_eq!(next.session.is_resumed(), is_resumed, "{idle_timeout:?}");
    }
}

/// Each session goes at its own time, and one that is made when the store is empty again does too.
#[test]
fn a_server_forgets_one_session_after_the_other() {
    let start = Instant::now();
    let hour = Duration::from_secs(60 * 60);
    let mut server = server(DtlsConfig::default(), start);
    let mut kept = Vec::new();
    for (at, identity) in [(0, "one"), (5, "two"), (60, "three")] {
        let at = start + at * hour;
        pass(&mut server, at);
        let proof = Proof::PreSharedKey(identity.into(), key(&KEY));
        let mut device = Device::start(HERE, &keeping(&proof), at);
        connect(&mut server, &mut device, at);
        kept.push((at, device.session.kept().unwrap().id().to_vec()));
    }
    // The first two are gone, each after its day, as what follows shows for the third.
    assert!(!server.has_kept_session(&kept[0].1) && !server.has_kept_session(&kept[1].1));
    let (at, id) = &kept[2];
    pass(&mut server, *at + DAY - Duration::from_millis(1));
    assert!(server.has_kept_session(id));
    pass(&mut server, *at + DAY);
    assert!(!server.has_kept_session(id));
}

/// What a store of the application has from before, such as of an earlier server.
#[test]
fn a_server_has_a_store_forget_what_is_too_old_when_it_begins() {
    let start = Instant::now();
    let store = Arc::new(OwnStore::default());
    let make = |now| {
        let credentials = pre_shared_keys().with_session_store(Arc::clone(&store));
        Sessions::new(DtlsConfig::default(), credentials, now)
    };
    let mut first = make(start);
    let setup = keeping(&Proof::PreSharedKey(b"device".into(), key(&KEY)));
    connect(&mut first, &mut Device::start(HERE, &setup, start), start);
    drop(first);
    let hour = Duration::from_secs(60 * 60);
    let mut second = make(start + hour);
    assert_eq!(store.sessions.lock().unwrap().len(), 1);
    pass(&mut second, start + DAY);
    assert!(store.sessions.lock().unwrap().is_empty());
}

/// A store that always gives the same time does not take all of the processor.
#[test]
fn a_server_asks_a_store_once_a_second_at_most() {
    struct Past(Arc<Mutex<u32>>);
    impl DtlsSessionStore for Past {
        fn insert(&self, _: DtlsSession) {}

        fn get(&self, _: &[u8]) -> Option<DtlsSession> {
            None
        }

        fn remove(&self, _: &[u8]) {}

        fn remove_over(&self, now: Instant) -> Option<Instant> {
            *self.0.lock().unwrap() += 1;
            Some(now)
        }
    }
    let start = Instant::now();
    let asked = Arc::new(Mutex::new(0));
    let credentials = pre_shared_keys().with_session_store(Past(Arc::clone(&asked)));
    let mut server = Sessions::new(DtlsConfig::default(), credentials, start);
    pass(&mut server, start + Duration::from_secs(10));
    assert_eq!(*asked.lock().unwrap(), 11);
}

/// The store stays when the key of the tickets is another one.
#[test]
fn a_server_goes_on_with_a_kept_session_after_the_key_of_its_tickets_has_changed() {
    let start = Instant::now();
    let limits = DtlsConfig {
        session_tickets: true,
        ..DtlsConfig::default()
    };
    let mut server = server(limits, start);
    // A ticket with this identity would be too long, so the server keeps the session.
    let identity = vec![b'x'; MAX_IDENTITY];
    let setup = keeping(&Proof::PreSharedKey(identity, key(&KEY)));
    let before = start + DAY - Duration::from_secs(60);
    pass(&mut server, before);
    let mut first = Device::start(HERE, &setup, before);
    connect(&mut server, &mut first, before);
    assert!(server.has_kept_session(first.session.kept().unwrap().id()));
    pass(&mut server, start + DAY);
    assert_eq!(server.ticket_keys(), 2);
    let mut second = again(HERE, &setup, &first, start + DAY);
    connect(&mut server, &mut second, start + DAY);
    assert!(second.session.is_resumed());
}

/// A server without the session, such as one that was started again.
#[test]
fn a_server_that_does_not_have_the_session_does_a_full_handshake() {
    let now = Instant::now();
    for (_, proof) in &parts().devices {
        let setup = keeping(proof);
        let server = || Sessions::new(DtlsConfig::default(), parts().credentials, now);
        let mut first = Device::start(HERE, &setup, now);
        connect(&mut server(), &mut first, now);
        let mut second = again(HERE, &setup, &first, now);
        connect(&mut server(), &mut second, now);
        assert!(!second.session.is_resumed());
    }
}
