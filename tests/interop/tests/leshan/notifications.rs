//! Leshan's server observes our client.

use lwm2m_client::{
    Contents, Definition, Error, Event, Object, Request, Resource,
    objects::{Device, Server as ServerObject},
};
use lwm2m_core::{data::ValueType, path::Path, registration::Register};
use lwm2m_interop::{LeshanServer, Network, soon};
use lwm2m_tokio::{Client, ClientEvent, UdpConnector};
use serde_json::Value;
use tokio::sync::broadcast::Receiver;

pub const NAME: &str = "my-device";
pub const VALUE: Path = Path::Resource(3303, 0, 5700);
pub const TYPE: Path = Path::Resource(3303, 0, 5750);

/// An IPSO Temperature, with an Application Type.
pub struct Temperature {
    celsius: f64,
    application: String,
}

impl Object for Temperature {
    fn definition(&self) -> Definition<'_> {
        const RESOURCES: &[Resource] = &[
            Resource::read(5700, ValueType::Float).mandatory(),
            Resource::read(5750, ValueType::String),
        ];
        Definition::new(3303, RESOURCES)
    }

    fn read(
        &mut self,
        _instance: u16,
        resource: u16,
        _request: &mut Request<Contents>,
    ) -> Result<Contents, Error> {
        Ok(match resource {
            5700 => self.celsius.into(),
            _ => self.application.clone().into(),
        })
    }

    fn delete(&mut self, _instance: u16, _request: &mut Request) -> Result<(), Error> {
        Err(Error::NotAllowed)
    }
}

pub type Objects = (ServerObject, Device, Temperature);

pub struct Observed {
    pub leshan: LeshanServer,
    pub client: Client<Objects>,
    events: Receiver<ClientEvent>,
}

impl Observed {
    /// Our client, registered with Leshan.
    pub async fn start(network: &Network) -> Self {
        let leshan = LeshanServer::start(network).await;
        let mut server = ServerObject::new(1, 300);
        server.accounts.get_mut(&0).unwrap().disable_timeout = Some(3);
        let temperature = Temperature {
            celsius: 20.0,
            application: "indoor".into(),
        };
        let objects = (server, Device::default(), temperature);
        let connector = UdpConnector::new("127.0.0.1:5683").unwrap();
        let (client, driver) = Client::new(connector, Register::new(NAME, 300), objects).unwrap();
        let events = client.events().unwrap();
        tokio::spawn(driver.run());
        client.register().await.unwrap();
        let mut observed = Self {
            leshan,
            client,
            events,
        };
        observed.registered().await;
        observed
    }

    async fn registered(&mut self) {
        self.wait_for(|event| *event == Event::Registered).await;
        self.leshan.event("REGISTRATION", NAME).await;
    }

    async fn wait_for(&mut self, wanted: impl Fn(&Event) -> bool) {
        loop {
            let event = soon("an event of our client", self.events.recv()).await;
            if matches!(event.unwrap(), ClientEvent::Client(event) if wanted(&event)) {
                return;
            }
        }
    }

    /// Waits until Leshan has acknowledged a notification of this.
    async fn acknowledged(&mut self, wanted: Path) {
        self.wait_for(|event| matches!(event, Event::Notified { path, .. } if *path == wanted))
            .await;
    }

    /// Calls the REST API about a path of our client, which has to work.
    async fn request(&self, method: &str, path: &str) -> Value {
        let path = format!("/api/clients/{NAME}{path}");
        let (status, answer) = self.leshan.request(method, &path, None).await;
        assert_eq!(status, 200, "{method} {path}: {answer}");
        answer
    }

    async fn observe(&self, path: &str, format: &str) {
        let answer = self
            .request("POST", &format!("{path}/observe?format={format}"))
            .await;
        assert_eq!(answer["status"], "CONTENT(205)", "{answer}");
    }

    async fn set(&self, celsius: f64) {
        self.client
            .with_objects(move |(_, _, temperature)| temperature.celsius = celsius)
            .await
            .unwrap();
        self.client.values_changed(VALUE).await.unwrap();
    }

    /// What Leshan is notified of next.
    async fn notified(&mut self, path: Path) -> Value {
        let mut event = self.leshan.event("NOTIFICATION", NAME).await;
        assert_eq!(event["res"], path.to_string());
        event["val"].take()
    }

    /// The same, for the temperature.
    async fn celsius(&mut self) -> f64 {
        let notified = self.notified(VALUE).await;
        // The API has the value as text.
        let value = notified["value"]
            .as_str()
            .and_then(|text| text.parse().ok());
        value.unwrap_or_else(|| panic!("{notified}"))
    }
}

#[tokio::test]
async fn leshan_observes_our_client_in_each_format() {
    let network = Network::new();
    let mut observed = Observed::start(&network).await;
    let mut celsius = 20.0;
    for format in ["TEXT", "CBOR", "SENML_JSON", "SENML_CBOR", "TLV"] {
        observed.observe("/3303/0/5700", format).await;
        for _ in 0..2 {
            celsius += 0.5;
            observed.set(celsius).await;
            assert_eq!(observed.celsius().await, celsius, "{format}");
            observed.acknowledged(VALUE).await;
        }
        observed
            .request("DELETE", "/3303/0/5700/observe?active")
            .await;
        observed
            .wait_for(|event| *event == Event::ObservationEnded(VALUE))
            .await;
    }
}

#[tokio::test]
async fn leshan_forgets_an_observation_and_rejects_the_next_notification() {
    let network = Network::new();
    let mut observed = Observed::start(&network).await;
    observed.observe("/3303/0/5700", "TEXT").await;
    observed.request("DELETE", "/3303/0/5700/observe").await;
    observed.set(1.0).await;
    observed
        .wait_for(|event| *event == Event::ObservationEnded(VALUE))
        .await;
}

#[tokio::test]
async fn leshan_fetches_a_large_notification_in_blocks() {
    let network = Network::new();
    let mut observed = Observed::start(&network).await;
    for (path, format) in [
        (TYPE, "TEXT"),
        (Path::Instance(3303, 0), "SENML_CBOR"),
        (Path::Object(3303), "TLV"),
    ] {
        observed.observe(&path.to_string(), format).await;
        for letter in ["a", "b"] {
            let long = letter.repeat(3000);
            let new = long.clone();
            (observed.client)
                .with_objects(move |(_, _, temperature)| temperature.application = new)
                .await
                .unwrap();
            observed.client.values_changed(TYPE).await.unwrap();
            let notified = observed.notified(path).await.to_string();
            // Leshan does not know this resource, and TLV does not say what type it is.
            let long = match format {
                "TLV" => long.bytes().map(|byte| format!("{byte:x}")).collect(),
                _ => long,
            };
            assert!(notified.contains(&long), "{format}: {notified}");
        }
        observed
            .request("DELETE", &format!("{path}/observe?active"))
            .await;
    }
}

#[tokio::test]
async fn leshan_sets_the_attributes_of_what_it_observes() {
    let network = Network::new();
    let mut observed = Observed::start(&network).await;
    let attributes = "/3303/0/5700/attributes?pmin=1&pmax=2&gt=30";
    let answer = observed.request("PUT", attributes).await;
    assert_eq!(answer["status"], "CHANGED(204)", "{answer}");
    observed.observe("/3303/0/5700", "SENML_JSON").await;
    // Nothing changes, and it is notified each two seconds.
    for _ in 0..2 {
        assert_eq!(observed.celsius().await, 20.0);
    }
}

#[tokio::test]
async fn leshan_gets_what_was_stored_while_it_was_disabled_in_json() {
    leshan_gets_what_was_stored_while_it_was_disabled("SENML_JSON").await;
}

#[tokio::test]
async fn leshan_gets_what_was_stored_while_it_was_disabled_in_cbor() {
    leshan_gets_what_was_stored_while_it_was_disabled("SENML_CBOR").await;
}

async fn leshan_gets_what_was_stored_while_it_was_disabled(format: &str) {
    let network = Network::new();
    let mut observed = Observed::start(&network).await;
    observed.observe("/3303/0/5700", format).await;
    // Leshan may see the De-register before it is done with the answer, and then says that the
    // request was cancelled. So what it says does not count, but the event does.
    let disable = format!("/api/clients/{NAME}/1/0/4");
    observed.leshan.request("POST", &disable, None).await;
    observed
        .wait_for(|event| matches!(event, Event::Disabled { .. }))
        .await;
    for celsius in [1.0, 2.0, 3.0] {
        observed.set(celsius).await;
    }
    observed.registered().await;
    observed.observe("/3303/0/5700", format).await;
    // The newest is what the API shows of it.
    assert_eq!(observed.celsius().await, 3.0);
    observed.acknowledged(VALUE).await;
}

#[tokio::test]
async fn leshan_observes_several_paths_in_one_request() {
    let network = Network::new();
    let mut observed = Observed::start(&network).await;
    let paths = "/composite/observe?paths=/3303/0/5700,/1/0/1";
    for format in ["SENML_JSON", "SENML_CBOR"] {
        let query = format!("{paths}&pathformat={format}&nodeformat={format}");
        let answer = observed.request("POST", &query).await;
        assert_eq!(answer["status"], "CONTENT(205)", "{answer}");
        for celsius in [1.5, 2.5] {
            observed.set(celsius).await;
            let event = observed.leshan.event("NOTIFICATION", NAME).await;
            assert_eq!(event["kind"], "composite");
            assert_eq!(
                event["val"]["/3303/0/5700"]["value"],
                celsius.to_string(),
                "{event}"
            );
            assert_eq!(event["val"]["/1/0/1"]["value"], "300", "{event}");
            observed
                .wait_for(|event| matches!(event, Event::CompositeNotified { .. }))
                .await;
        }
        let cancel = format!("{paths}&active");
        observed.request("DELETE", &cancel).await;
        observed
            .wait_for(|event| matches!(event, Event::CompositeObservationEnded { .. }))
            .await;
    }
}

#[tokio::test]
async fn leshan_gets_what_was_stored_of_several_paths_and_in_blocks() {
    let network = Network::new();
    let mut observed = Observed::start(&network).await;
    let observe = "/composite/observe?paths=/3303/0/5700,/3303/0/5750\
                   &pathformat=SENML_CBOR&nodeformat=SENML_CBOR";
    observed.request("POST", observe).await;
    // As in the test of one path, what Leshan says does not count.
    let disable = format!("/api/clients/{NAME}/1/0/4");
    observed.leshan.request("POST", &disable, None).await;
    observed
        .wait_for(|event| matches!(event, Event::Disabled { .. }))
        .await;
    let long = "x".repeat(700);
    let new = long.clone();
    (observed.client)
        .with_objects(move |(_, _, temperature)| temperature.application = new)
        .await
        .unwrap();
    for celsius in [1.0, 2.0, 3.0] {
        observed.set(celsius).await;
    }
    observed.registered().await;
    observed.request("POST", observe).await;
    // Of several paths the API shows the oldest, which Leshan takes for the newest.
    for expected in ["1.0", "4.0"] {
        let event = observed.leshan.event("NOTIFICATION", NAME).await;
        assert_eq!(event["val"]["/3303/0/5700"]["value"], expected, "{event}");
        assert_eq!(event["val"]["/3303/0/5750"]["value"], long, "{event}");
        observed
            .wait_for(|event| matches!(event, Event::CompositeNotified { .. }))
            .await;
        observed.set(4.0).await;
    }
}
