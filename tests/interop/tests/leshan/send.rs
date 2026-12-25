//! Our client sends values to Leshan's server, which did not ask for them.

use std::time::Duration;

use lwm2m_client::SendValuesError;
use lwm2m_core::{
    data::{DataFormat, Node},
    path::Path,
};
use lwm2m_interop::Network;
use lwm2m_tokio::ClientError;
use serde_json::json;

use crate::notifications::{NAME, Observed, TYPE, VALUE};

const FORMATS: [DataFormat; 2] = [DataFormat::SenmlJson, DataFormat::SenmlCbor];

/// Has Leshan write Mute Send.
async fn mute(observed: &Observed, mute: bool) {
    let path = format!("/api/clients/{NAME}/1/0/23");
    let body = json!({"id": 23, "kind": "singleResource", "value": mute, "type": "boolean"});
    let (status, answer) = observed.leshan.request("PUT", &path, Some(&body)).await;
    assert_eq!(status, 200, "{answer}");
    assert_eq!(answer["status"], "CHANGED(204)", "{answer}");
}

#[tokio::test]
async fn leshan_turns_send_on_and_takes_values() {
    let network = Network::new();
    let mut observed = Observed::start(&network).await;
    let nodes = [
        Node::new(VALUE, 21.5.into()),
        Node::new(Path::Resource(3, 0, 16), "U".into()),
    ];
    let send = |observed: &Observed, format| {
        let client = observed.client.clone();
        let nodes = nodes.to_vec();
        async move { client.send_values(nodes, format).await }
    };
    let muted = Err(ClientError::Values(SendValuesError::Muted));
    assert_eq!(send(&observed, FORMATS[0]).await, muted);
    mute(&observed, false).await;
    for format in FORMATS {
        assert_eq!(send(&observed, format).await, Ok(()));
        let event = observed.leshan.event("SEND", NAME).await;
        assert_eq!(event["val"]["/3303/0/5700"]["value"], "21.5");
        assert_eq!(event["val"]["/3/0/16"]["value"], "U");
    }
    mute(&observed, true).await;
    assert_eq!(send(&observed, FORMATS[0]).await, muted);
}

/// What a device measured while it had no connection, each second.
fn history(seconds: u32) -> Vec<Node> {
    let measured = (0..seconds).map(|second| {
        let age = Duration::from_secs((seconds - second).into());
        Node::new(VALUE, second.into()).with_age(age)
    });
    measured.collect()
}

#[tokio::test]
async fn leshan_takes_a_history() {
    let network = Network::new();
    let mut observed = Observed::start(&network).await;
    mute(&observed, false).await;
    for format in FORMATS {
        // The second is larger than a block.
        for seconds in [3, 100] {
            let sent = observed.client.send_values(history(seconds), format).await;
            assert_eq!(sent, Ok(()));
            // It answers once it has read all of it. The API shows only the oldest.
            let event = observed.leshan.event("SEND", NAME).await;
            assert_eq!(event["val"][VALUE.to_string()]["value"], "0.0");
        }
    }
}

#[tokio::test]
async fn leshan_takes_a_value_larger_than_a_block() {
    let network = Network::new();
    let mut observed = Observed::start(&network).await;
    mute(&observed, false).await;
    for format in FORMATS {
        let long = "a".repeat(3000);
        let node = Node::new(TYPE, long.as_str().into());
        assert_eq!(
            observed.client.send_values(vec![node], format).await,
            Ok(())
        );
        let event = observed.leshan.event("SEND", NAME).await;
        assert_eq!(event["val"][TYPE.to_string()]["value"], long.as_str());
    }
}
