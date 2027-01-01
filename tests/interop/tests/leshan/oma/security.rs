//! DTLS with Leshan's server (401 and 402). Ours has both clients over DTLS in `bootstrap`, and a
//! server with another name (403) is in the tests of `dtls`.

use lwm2m_client::{
    endpoint::Config as EndpointConfig,
    objects::{Credentials, Security, SecurityAccount},
};
use lwm2m_core::{data::DataFormat, registration::Register};
use lwm2m_interop::{ClientCredentials, Network};
use lwm2m_tokio::{AccountConnector, Endpoint};

use super::{Asker, device_object, node, server_object};
use crate::{
    bootstrap::{KEY, certificate, pre_shared_key},
    keys::OTHER,
    ours::NAME,
};

/// With a key, and then with certificates.
#[tokio::test]
async fn our_client_talks_with_leshan_over_dtls_as_in_oma_cases_401_and_402() {
    let network = Network::new();
    let mut asker = Asker::leshan(&network).await;
    for is_certified in [false, true] {
        let Asker::Leshan(leshan) = &asker else {
            unreachable!();
        };
        let credentials: Credentials = if is_certified {
            let of_client = ClientCredentials::Certificate;
            leshan.set_credentials(NAME, &of_client).await;
            certificate(&OTHER, leshan.certificate().await)
        } else {
            let of_client = ClientCredentials::PreSharedKey(&KEY);
            leshan.set_credentials(NAME, &of_client).await;
            pre_shared_key(KEY)
        };
        let account = SecurityAccount::server(1, "coaps://127.0.0.1:5684", credentials);
        let (endpoint, driver) = Endpoint::new(
            |objects: &(Security, _, _), instance| {
                AccountConnector::new(&objects.0.accounts[&instance])
            },
            Register::new(NAME, 86400),
            (Security::new(account), server_object(), device_object()),
            EndpointConfig::default(),
        )
        .unwrap();
        tokio::spawn(driver.run());
        endpoint.start().await.unwrap();
        asker.registered().await;
        let read = asker.read("/3/0", Some(DataFormat::Tlv)).await.unwrap();
        for expected in [node("/3/0/0", "Example"), node("/3/0/11/0", 0)] {
            assert!(read.contains(&expected), "{read:?}");
        }
        endpoint.deregister().await.unwrap();
        asker.gone().await;
    }
}
