use lwm2m_core::{
    data::{DataFormat, Node, Value},
    path::Path,
};
use lwm2m_interop::{LeshanClient, Network, soon};
use lwm2m_server::{Event, ObservationEnd, Observe};
use lwm2m_tokio::{Notification, Notifications};

use crate::ours::{NAME, next, our_server, registered};

const URL: &str = "coap://127.0.0.1:5683";
/// The demo notifies of it every few seconds.
const TEMPERATURE: Path = Path::Resource(3303, 0, 5700);
/// A string of Leshan's object for tests, that can be written.
const TEXT: Path = Path::Resource(3442, 0, 110);

/// In a format that says what the types are.
fn typed(path: Path) -> Observe {
    Observe::new(path).with_format(DataFormat::SenmlCbor)
}

async fn values(notifications: &mut Notifications) -> Vec<Node> {
    match soon("a notification", notifications.next()).await {
        Some(Notification::Values(nodes)) => nodes,
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn we_observe_leshans_client() {
    let network = Network::new();
    let (server, mut events) = our_server("127.0.0.1").await;
    let mut leshan = LeshanClient::start(&network, URL, NAME, &["-v"]);
    registered(&server, &mut events).await;

    let (first, mut temperature) = server.observe(NAME, typed(TEMPERATURE)).await.unwrap();
    let mut last = first;
    for _ in 0..2 {
        assert!(
            matches!(
                last[..],
                [Node {
                    path: TEMPERATURE,
                    value: Value::Float(_),
                    ..
                }]
            ),
            "{last:?}"
        );
        last = values(&mut temperature).await;
    }
    drop(temperature);
    leshan.wait_for_log("remove observe relation").await;
    // It can be observed once more.
    let (_, mut temperature) = server.observe(NAME, typed(TEMPERATURE)).await.unwrap();
    values(&mut temperature).await;

    // These come in blocks.
    let text = |letter: &str| vec![Node::new(TEXT, Value::String(letter.repeat(5000)))];
    server.write(NAME, TEXT, text("a")).await.unwrap();
    let (first, mut long) = server.observe(NAME, typed(TEXT)).await.unwrap();
    assert_eq!(first, text("a"));
    for letter in ["b", "c"] {
        server.write(NAME, TEXT, text(letter)).await.unwrap();
        assert_eq!(values(&mut long).await, text(letter));
    }

    leshan.stop().await;
    let mut end = async || loop {
        match soon("the end", long.next()).await {
            Some(Notification::Ended(reason)) => return reason,
            other => assert!(other.is_some()),
        }
    };
    assert_eq!(end().await, ObservationEnd::NotRegistered);
}

#[tokio::test]
async fn an_observation_goes_on_when_leshans_client_starts_again() {
    let network = Network::new();
    let (server, mut events) = our_server("127.0.0.1").await;
    let leshan = LeshanClient::start(&network, URL, NAME, &[]);
    registered(&server, &mut events).await;
    let (_, mut temperature) = server.observe(NAME, typed(TEMPERATURE)).await.unwrap();
    let (_, mut text) = server.observe(NAME, typed(TEXT)).await.unwrap();
    values(&mut temperature).await;

    // It has no time to say so, and has forgotten what it is to notify of.
    leshan.kill().await;
    let mut leshan = LeshanClient::start(&network, URL, NAME, &["-v"]);
    match next(&mut events).await {
        Event::Registered { replaced, .. } => assert!(replaced.is_some()),
        other => panic!("{other:?}"),
    }
    // The text does not change by itself, so this is what there is now.
    let nodes = values(&mut text).await;
    assert!(matches!(nodes[..], [Node { path: TEXT, .. }]), "{nodes:?}");
    let written = vec![Node::new(TEXT, Value::String("written".into()))];
    server.write(NAME, TEXT, written.clone()).await.unwrap();
    assert_eq!(values(&mut text).await, written);

    drop(temperature);
    leshan.wait_for_log("remove observe relation").await;
    leshan.stop().await;
    let end = soon("the end", text.next()).await;
    let ended = Notification::Ended(ObservationEnd::NotRegistered);
    assert_eq!(end, Some(ended));
}

#[tokio::test]
async fn leshans_client_sends_us_values() {
    let network = Network::new();
    let (server, mut events) = our_server("127.0.0.1").await;
    let mut leshan = LeshanClient::start(&network, URL, NAME, &[]);
    let registration = registered(&server, &mut events).await;
    leshan.wait_for_log("Registered with location").await;

    for format in ["SENML_CBOR", "SENML_JSON"] {
        let command = format!("send -c={format} current-value /3/0/0 {TEMPERATURE}");
        leshan.command(&command).await;
        match next(&mut events).await {
            Event::Sent { id, nodes, .. } => {
                assert_eq!(id, registration.id);
                assert!(
                    matches!(
                        &nodes[..],
                        [
                            Node {
                                path: Path::Resource(3, 0, 0),
                                value: Value::String(_),
                                ..
                            },
                            Node {
                                path: TEMPERATURE,
                                value: Value::Float(_),
                                ..
                            },
                        ]
                    ),
                    "{nodes:?}"
                );
            }
            other => panic!("{other:?}"),
        }
    }
}
