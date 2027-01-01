//! The name that a client asks its server for (RFC 6066, section 3).

use lwm2m_client::objects::{Credentials, SecurityAccount};
use lwm2m_core::{dtls::name_to_ask_for, registration::ProtocolVersion};

use super::{
    certificates::{own, servers, with_certificates},
    raw_public_keys::{HERE, never_connects},
    *,
};
use crate::AccountConnector;

const SERVER_NAME: usize = 0;
const NAME: &str = "lwm2m.example.com";

/// The account of a device with each kind of credentials, all of which [`server`] knows.
fn accounts(uri: &str) -> [SecurityAccount; 3] {
    let shared = Credentials::PreSharedKey {
        identity: b"device".to_vec(),
        key: KEY.to_vec(),
    };
    let raw = Credentials::RawPublicKey {
        public_key: DEVICE.public(),
        private_key: DEVICE.private(),
        server_public_key: SERVER.public(),
    };
    let certified = Credentials::Certificate {
        certificate: own("my device", &DEVICE).certificate().as_der().to_vec(),
        private_key: DEVICE.private(),
        server_certificate: servers().certificate().as_der().to_vec(),
    };
    [shared, raw, certified].map(|credentials| SecurityAccount::server(1, uri, credentials))
}

fn server(now: Instant) -> Sessions {
    let credentials = with_certificates(with_raw_public_keys(pre_shared_keys()));
    Sessions::new(DtlsConfig::default(), credentials, now)
}

/// The name in the only datagram that is sent, which has to be a whole ClientHello.
fn name_in(sent: &[Vec<u8>]) -> Option<String> {
    assert_eq!(sent.len(), 1);
    let data = extensions(&sent[0]).remove(&SERVER_NAME)?;
    // The length of the list, the type of the name, and its length.
    let (lengths, name) = data.split_at(5);
    let length = u16::try_from(name.len()).unwrap();
    let mut expected = (length + 3).to_be_bytes().to_vec();
    expected.push(0);
    expected.extend(length.to_be_bytes());
    assert_eq!(lengths, expected);
    Some(String::from_utf8(name.to_vec()).unwrap())
}

/// The name that a device with this account asks for, which it asks again with the cookie. It then
/// talks with the server.
fn asked(account: &SecurityAccount) -> Option<String> {
    let now = Instant::now();
    let connector = AccountConnector::new(account).unwrap().into_dtls();
    let mut device = Device::start(
        HERE,
        &connector.unwrap().setup(ProtocolVersion::V1_1, None),
        now,
    );
    let mut server = server(now);
    let name = name_in(&device.sent);
    for hello in device.take_sent() {
        server.receive(device.address, &hello, now);
    }
    for (_, cookie) in take_sent(&mut server) {
        device.receive(&cookie, now);
    }
    assert_eq!(name_in(&device.sent), name);
    let peer = connect(&mut server, &mut device, now);
    assert_eq!(peer.endpoint(), Some("device"));
    assert!(works(&mut server, &mut device, &peer, now));
    name
}

#[test]
fn a_device_asks_for_the_name_of_its_account_with_each_kind_of_credentials() {
    let label = "a".repeat(63);
    let longest = format!("{label}.{label}.{label}.{}", "a".repeat(61));
    for uri in ["coaps://192.0.2.9", "coaps://other.example.com"] {
        for mut account in accounts(uri) {
            for (name, expected) in [
                (NAME, NAME),
                ("lwm2m.example.com.", NAME),
                (&longest, &longest),
            ] {
                account.handshake.server_name = Some(name.into());
                assert_eq!(asked(&account).as_deref(), Some(expected));
            }
        }
    }
}

#[test]
fn without_a_name_in_its_account_a_device_asks_for_the_host_only_with_a_certificate() {
    let [shared, raw, certified] = accounts("coaps://lwm2m.example.com:5684");
    assert_eq!(asked(&shared), None);
    assert_eq!(asked(&raw), None);
    assert_eq!(asked(&certified).as_deref(), Some(NAME));
    for uri in ["coaps://192.0.2.9", "coaps://[2001:db8::1]:5684"] {
        for account in accounts(uri) {
            assert_eq!(asked(&account), None, "{uri}");
        }
    }
}

#[test]
fn an_address_is_not_asked_for_and_what_is_no_name_is_refused() {
    for mut account in accounts("coaps://192.0.2.9") {
        for address in ["192.0.2.1", "2001:db8::1", "[2001:db8::1]"] {
            account.handshake.server_name = Some(address.into());
            assert_eq!(asked(&account), None, "{address}");
        }
        for name in ["", "two words", "b\u{fc}cher.example", "a..b", "a..", "*.a"] {
            account.handshake.server_name = Some(name.into());
            let error = AccountConnector::new(&account).unwrap_err();
            assert_eq!(error.resource, Some(14), "{name}");
        }
    }
}

/// What somebody may write as a name. [`name_to_ask_for`] has its own tests of what each is.
fn odd_names() -> Vec<String> {
    let label = "a".repeat(63);
    let longest = format!("{label}.{label}.{label}.{}", &label[2..]);
    let odd = [
        "example.com",
        "192.0.2.1",
        "[192.0.2.1]",
        "192.0.2.256",
        "192.0.2.01",
        "192.0.2",
        "192.0.2.1.5",
        "1",
        "example.1",
        "0x7f.1",
        "0x7f000001",
        "0300.0250.1",
        "2001:db8::1",
        "[2001:db8::1]",
        "[2001:db8::1",
        "::ffff:192.0.2.1",
        "fe80::1%eth0",
        "[fe80::1%25eth0]",
        "",
        ".",
        "a..b",
        ".a",
        "b\u{fc}cher.example",
        "\u{ff11}.example",
        "a\0",
        "\0",
        "two words",
        "urn:dev:os:1",
        &label,
        &format!("{label}a"),
        &longest,
        &format!("{longest}a"),
    ];
    // Each also with a dot at its end, and with two.
    let odd = odd
        .into_iter()
        .flat_map(|name| ["", ".", ".."].map(|dots| format!("{name}{dots}")));
    odd.collect()
}

#[test]
fn whatever_an_account_has_as_a_name_a_handshake_begins_or_the_account_is_refused() {
    let now = Instant::now();
    for mut account in accounts("coaps://192.0.2.9") {
        for name in odd_names() {
            account.handshake.server_name = Some(name.clone());
            let asked = AccountConnector::new(&account).map(|connector| {
                let setup = connector
                    .into_dtls()
                    .unwrap()
                    .setup(ProtocolVersion::V1_1, None);
                let (_, output) = Session::client(&setup, None, now).unwrap();
                name_in(&output.send)
            });
            let expected = name_to_ask_for(&name);
            let expected = expected.map(|name| name.map(str::to_owned)).map_err(|_| 14);
            let asked = asked.map_err(|error| error.resource.unwrap());
            assert_eq!(asked, expected, "{name:?}");
        }
    }
}

/// The two have to be the same, or an account is taken with which no session can be made.
#[test]
fn the_library_takes_the_names_that_are_asked_for_and_no_others() {
    let takes = |name: &str| {
        let resolver = Arc::new(Only(key(&KEY)));
        let config = configure(HandshakeParams::DEFAULT, HANDSHAKE_TIMEOUT)
            .with_psk_client(b"device".to_vec(), resolver);
        config.with_server_name(name).build().is_ok()
    };
    for name in odd_names() {
        let expected = name_to_ask_for(&name) == Ok(Some(&name));
        assert_eq!(takes(&name), expected, "{name:?}");
    }
}

#[test]
fn a_name_that_only_the_library_refuses_is_an_error_and_no_panic() {
    let proof = Proof::PreSharedKey(b"device".to_vec(), key(&KEY));
    let setup = Setup::client(
        proof,
        ClientOptions {
            server_name: Some("192.0.2.1".into()),
            ..ClientOptions::default()
        },
    );
    assert!(Session::client(&setup, None, Instant::now()).is_err());
}

/// RFC 7925, section 4.2.
#[test]
fn a_server_can_have_a_key_for_each_name_that_a_client_asks_for() {
    let now = Instant::now();
    let keys = [
        (Some("a.example"), [1; 16]),
        (Some("b.example"), [2; 16]),
        (None, [3; 16]),
    ];
    let find = move |identity: &[u8], name: Option<&str>| {
        let found = keys.iter().find(|(known, _)| *known == name);
        found
            .filter(|_| identity == b"device")
            .map(|(_, secret)| key(secret))
    };
    let setup = |name: Option<&str>, secret: &[u8]| {
        let options = ClientOptions {
            server_name: name.map(str::to_owned),
            keeps_session: true,
            ..ClientOptions::default()
        };
        Setup::client(Proof::PreSharedKey(b"device".into(), key(secret)), options)
    };
    let credentials = || DtlsCredentials::new().with_pre_shared_keys_by_name(find);
    let server = || Sessions::new(DtlsConfig::default(), credentials(), now);
    for (name, secret) in keys {
        let mut server = server();
        let setup = setup(name, &secret);
        let mut device = Device::start(HERE, &setup, now);
        let peer = connect(&mut server, &mut device, now);
        assert_eq!(peer.identity(), DtlsIdentity::PreSharedKey(b"device"));
        // Also when it goes on with its session.
        let last = device.session.kept().unwrap();
        let again = Session::client(&setup, Some(&last), now).unwrap();
        let mut device = Device::of(HERE, again);
        connect(&mut server, &mut device, now);
        assert!(device.session.is_resumed());
    }
    // Upper and lower case are the same in a name.
    let mut device = Device::start(HERE, &setup(Some("B.Example"), &[2; 16]), now);
    connect(&mut server(), &mut device, now);
    // The key of another name, and a name that is not known.
    for name in [Some("b.example"), None, Some("c.example")] {
        let mut device = Device::start(HERE, &setup(name, &[1; 16]), now);
        never_connects(&mut server(), &mut device, now);
    }
}

/// LwM2M 1.0.2, section 7.1.6.
#[test]
fn a_server_asks_a_device_for_its_endpoint_name_with_each_kind_of_credentials() {
    let now = Instant::now();
    let to = HERE.parse().unwrap();
    for device in [
        DtlsDevice::with_pre_shared_key(to, "device"),
        DtlsDevice::with_raw_public_key(to, "device"),
        DtlsDevice::with_certificate(to, "device"),
    ] {
        let mut server = server(now);
        server.call(address(HERE), &device, now).unwrap();
        let sent = take_sent(&mut server).into_iter();
        let sent: Vec<_> = sent.map(|(_, datagram)| datagram).collect();
        assert_eq!(name_in(&sent).as_deref(), Some("device"), "{device:?}");
    }
    // What is no DNS name cannot be asked for.
    for identity in [&b"urn:dev:os:1"[..], b"192.0.2.1", b"\xFF"] {
        let device = DtlsDevice::with_pre_shared_key(to, identity);
        let mut server = server(now);
        server.call(address(HERE), &device, now).unwrap();
        let sent = take_sent(&mut server).into_iter();
        let sent: Vec<_> = sent.map(|(_, datagram)| datagram).collect();
        assert_eq!(name_in(&sent), None);
    }
}
