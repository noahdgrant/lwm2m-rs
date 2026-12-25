use std::time::Duration;

use lwm2m_core::path::Path;
use lwm2m_interop::{LeshanClient, Network, soon};
use lwm2m_server::Event;
use lwm2m_tokio::{Notification, UdpPeer};
use tokio::sync::broadcast::Receiver;

use crate::ours::{NAME, next, our_server_that_waits, registered};

const MANUFACTURER: Path = Path::Resource(3, 0, 0);
/// The demo changes it every few seconds.
const TEMPERATURE: Path = Path::Resource(3303, 0, 5700);
/// Much shorter than the demo's own, so that it is there when we take it to sleep.
const AWAKE: Duration = Duration::from_millis(500);

async fn falls_asleep(events: &mut Receiver<Event<UdpPeer>>) {
    loop {
        match next(events).await {
            Event::FellAsleep(_) => return,
            Event::Awoke(_) | Event::Updated(_) => {}
            other => panic!("{other:?}"),
        }
    }
}

#[tokio::test]
async fn requests_wait_for_leshans_client_in_queue_mode() {
    let network = Network::new();
    let (server, mut events) = our_server_that_waits("127.0.0.1", AWAKE).await;
    let url = "coap://127.0.0.1:5683";
    let mut leshan = LeshanClient::start(&network, url, NAME, &["-q"]);
    let registration = registered(&server, &mut events).await;
    assert!(registration.parameters.queue_mode);
    leshan.wait_for_log("Registered with location").await;
    falls_asleep(&mut events).await;

    let (read, ()) = tokio::join!(server.read(NAME, MANUFACTURER), async {
        // It stays so until the client sends something.
        let device = server.by_id(registration.id).await.unwrap().unwrap();
        assert!(device.is_asleep());
        leshan.command("update").await;
        assert!(matches!(next(&mut events).await, Event::Updated(_)));
        assert!(matches!(next(&mut events).await, Event::Awoke(_)));
    });
    assert_eq!(read.unwrap().len(), 1);

    falls_asleep(&mut events).await;
    let (observed, ()) = tokio::join!(server.observe(NAME, TEMPERATURE), async {
        leshan.command("update").await;
    });
    let (_, mut temperature) = observed.unwrap();
    // A notification wakes it too.
    falls_asleep(&mut events).await;
    assert!(matches!(next(&mut events).await, Event::Awoke(_)));
    let notification = soon("a notification", temperature.next()).await;
    assert!(matches!(notification, Some(Notification::Values(_))));
}
