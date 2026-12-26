use lwm2m_core::{
    blockwise::Failure,
    data::{DataFormat, Node, Value},
    path::Path,
};
use lwm2m_interop::{LeshanClient, Network, soon};
use lwm2m_server::{Event, ObservationEnd, Observe, RequestError};
use lwm2m_tokio::{Notification, Notifications, ServerError};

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

/// Its client keeps one large answer to all composite operations, and sends no ETag option that
/// would tell it from another.
#[tokio::test]
async fn we_observe_several_values_of_leshans_client_at_once() {
    const OFFSET: Path = Path::Resource(3, 0, 14);
    let network = Network::new();
    let (server, mut events) = our_server("127.0.0.1").await;
    let mut leshan = LeshanClient::start(&network, URL, NAME, &["-v"]);
    registered(&server, &mut events).await;
    let node = |path, text: &str| Node::new(path, Value::String(text.into()));
    for format in [DataFormat::SenmlJson, DataFormat::SenmlCbor] {
        let mut last = vec![node(OFFSET, "+01:00"), node(TEXT, "short")];
        server.write_composite(NAME, last.clone()).await.unwrap();
        let what = Observe::composite([OFFSET, TEXT]).with_format(format);
        let (first, mut both) = server.observe(NAME, what).await.unwrap();
        assert_eq!(sorted(first), last);

        // Each comes with the other.
        for (index, text) in [(0, "+02:00"), (1, "other"), (0, "+03:00")] {
            last[index] = node(last[index].path, text);
            let changed = last[index].clone();
            server.write(NAME, changed.path, [changed]).await.unwrap();
            assert_eq!(sorted(values(&mut both).await), last);
        }

        let long = node(TEXT, &"long".repeat(1000));
        server.write(NAME, TEXT, [long.clone()]).await.unwrap();
        let untagged = RequestError::Transfer(Failure::Untagged);
        let lost = soon("a notification", both.next()).await;
        assert_eq!(lost, Some(Notification::Failed(untagged.clone())));
        let read = server.read_composite(NAME, [TEXT]).await;
        assert_eq!(read, Err(ServerError::Request(untagged)));
        // One by one there is no doubt.
        assert_eq!(server.read(NAME, TEXT).await.unwrap(), [long]);

        last[1] = node(TEXT, "short");
        server.write(NAME, TEXT, [last[1].clone()]).await.unwrap();
        assert_eq!(sorted(values(&mut both).await), last);
        drop(both);
        leshan.wait_for_log("remove observe relation").await;

        // It has said that it does not notify any more.
        let long = node(TEXT, &"again".repeat(1000));
        server.write(NAME, TEXT, [long.clone()]).await.unwrap();
        let read = server.read_composite(NAME, [TEXT]).await;
        assert_eq!(read, Ok(vec![long]));
    }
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
