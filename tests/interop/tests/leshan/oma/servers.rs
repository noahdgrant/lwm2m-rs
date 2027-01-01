//! A device with two servers (950 and 951), of which one is Leshan's and the other ours.

use lwm2m_client::{
    endpoint::Config as EndpointConfig,
    objects::{
        AccessControl, AccessControlInstance, AccessRights, Credentials, Security, SecurityAccount,
        Server as ServerObject,
    },
};
use lwm2m_core::{registration::ProtocolVersion, status::StatusCode};
use lwm2m_interop::Network;
use lwm2m_server::Config;
use lwm2m_tokio::{AccountConnector, Endpoint};

use super::{Asker, VERSIONS, device_object, register, server_object};

#[tokio::test]
async fn our_client_has_leshans_server_and_ours_as_in_oma_cases_950_and_951() {
    for version in VERSIONS {
        has_two_servers(version).await;
    }
}

async fn has_two_servers(version: ProtocolVersion) {
    let network = Network::new();
    let mut first = Asker::leshan(&network).await;
    let mut second = Asker::ours("127.0.0.1:5693", Config::default()).await;

    let mut security = Security::default();
    let mut server = server_object();
    for (instance, id, port) in [(0, 1, 5683), (2, 2, 5693)] {
        let uri = format!("coap://127.0.0.1:{port}");
        let account = SecurityAccount::server(id, uri, Credentials::None);
        security.accounts.insert(instance, account);
    }
    let other = ServerObject::new(2, 86400).accounts.remove(&0).unwrap();
    server.accounts.insert(1, other);
    let all =
        AccessRights::READ | AccessRights::WRITE | AccessRights::EXECUTE | AccessRights::DELETE;
    let mut rights = AccessControl::default();
    rights.instances = [
        AccessControlInstance::new(1, 0, 1).grant(1, all),
        AccessControlInstance::new(1, 1, 2).grant(2, all),
        AccessControlInstance::new(3, 0, u16::MAX)
            .grant(1, all)
            .grant(2, all),
    ]
    .into_iter()
    .zip(0..)
    .map(|(rights, instance)| (instance, rights))
    .collect();
    let (endpoint, driver) = Endpoint::new(
        |objects: &(Security, _, _, _), instance| {
            AccountConnector::new(&objects.0.accounts[&instance])
        },
        register(version),
        (security, server, device_object(), rights),
        EndpointConfig::default(),
    )
    .unwrap();
    tokio::spawn(driver.run());
    endpoint.start().await.unwrap();
    for asker in [&mut first, &mut second] {
        let seen = asker.registered().await;
        assert_eq!((seen.lifetime, seen.version), (86400, version.to_string()));
        let objects: Vec<u16> = seen.objects.keys().copied().collect();
        assert_eq!(objects, [1, 2, 3]);
        assert_eq!(seen.objects[&1], [0, 1]);
    }

    // Each has an account of its own.
    let unauthorized = StatusCode::UNAUTHORIZED;
    for (asker, own, other) in [(&first, "/1/0/0", "/1/1/0"), (&second, "/1/1/0", "/1/0/0")] {
        assert!(asker.read(own, None).await.is_ok());
        assert_eq!(asker.read(other, None).await, Err(unauthorized));
    }

    let periods = [("2", "10"), ("15", "50")];
    for (asker, (pmin, pmax)) in [&first, &second].into_iter().zip(periods) {
        let attributes = format!("pmin={pmin}&pmax={pmax}");
        let written = asker.write_attributes("/3/0", &attributes).await;
        assert_eq!(written, Ok(()));
    }
    for (asker, (pmin, pmax)) in [&first, &second].into_iter().zip(periods) {
        let links = asker.discover("/3/0").await.unwrap();
        let (at, attributes) = &links[0];
        assert_eq!(at, "/3/0");
        let expected = [("pmax", pmax), ("pmin", pmin)];
        let expected = expected.map(|(name, value)| (name.into(), value.into()));
        assert_eq!(*attributes, expected.into());
        for resource in [0, 1, 2, 3, 11, 16] {
            let at = format!("/3/0/{resource}");
            let (_, attributes) = links.iter().find(|(link, _)| *link == at).unwrap();
            assert!(!attributes.contains_key("pmin"), "{links:?}");
        }
    }
}
