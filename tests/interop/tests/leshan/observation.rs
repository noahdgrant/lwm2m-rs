use lwm2m_core::{
    data::{DataFormat, Node, Value},
    path::Path,
};
use lwm2m_interop::{LeshanClient, Network, soon};
use lwm2m_server::{Event, ObservationEnd, Observe};
use lwm2m_tokio::{Notification, Notifications};

use crate::{
    ours::{NAME, next, our_server, registered},
    test_object::sorted,
};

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
async fn we_observe_several_values_of_leshans_client_at_once() {
    const OFFSET: Path = Path::Resource(3, 0, 14);
    let network = Network::new();
    let (server, mut events) = our_server("127.0.0.1").await;
    let mut leshan = LeshanClient::start(&network, URL, NAME, &["-v"]);
    registered(&server, &mut events).await;
    let nodes = |zone: &str, text: &str| {
        let node = |path, text: &str| Node::new(path, Value::String(text.into()));
        vec![node(OFFSET, zone), node(TEXT, text)]
    };
    for format in [DataFormat::SenmlJson, DataFormat::SenmlCbor] {
        let mut last = nodes("+01:00", "short");
        server.write_composite(NAME, last.clone()).await.unwrap();
        let what = Observe::composite([OFFSET, TEXT]).with_format(format);
        let (first, mut both) = server.observe(NAME, what).await.unwrap();
        assert_eq!(sorted(first), last);

        // Each comes with the other, also in blocks.
        let long = "long".repeat(1000);
        for (index, new) in [
            (0, nodes("+02:00", "short")),
            (1, nodes("+02:00", &long)),
            (0, nodes("+03:00", &long)),
        ] {
            last.clone_from(&new);
            let changed = new[index].clone();
            server
                .write(NAME, changed.path, [changed.clone()])
                .await
                .unwrap();
            assert_eq!(sorted(values(&mut both).await), last);
        }
        drop(both);
        leshan.wait_for_log("remove observe relation").await;
    }
}

/// The client keeps one large answer to all composite operations, and sends no ETag option.
#[tokio::test]
async fn two_large_composite_observations_of_leshans_client_are_not_mixed() {
    const OFFSET: Path = Path::Resource(3, 0, 14);
    const ZONE: Path = Path::Resource(3, 0, 15);
    let network = Network::new();
    let (server, mut events) = our_server("127.0.0.1").await;
    let _leshan = LeshanClient::start(&network, URL, NAME, &["-v"]);
    registered(&server, &mut events).await;

    let text = |letter: &str| Node::new(TEXT, Value::String(letter.repeat(5000)));
    server.write(NAME, TEXT, [text("a")]).await.unwrap();
    let mut observed = Vec::new();
    for other in [OFFSET, ZONE] {
        let (first, notifications) = server
            .observe(NAME, Observe::composite([TEXT, other]))
            .await
            .unwrap();
        assert!(first.contains(&text("a")));
        assert!(first.iter().any(|node| node.path == other));
        observed.push((other, notifications));
    }
    for letter in ["b", "c", "d"] {
        // The client notifies of both at once.
        server.write(NAME, TEXT, [text(letter)]).await.unwrap();
        for (other, notifications) in &mut observed {
            let nodes = values(notifications).await;
            assert_eq!(nodes.len(), 2);
            assert!(nodes.contains(&text(letter)));
            assert!(nodes.iter().any(|node| node.path == *other));
        }
    }
    // A large answer to a request is not mixed with them either.
    let read = server.read_composite(NAME, [TEXT]).await.unwrap();
    assert_eq!(read, [text("d")]);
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
            Event::Sent { id, nodes } => {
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
