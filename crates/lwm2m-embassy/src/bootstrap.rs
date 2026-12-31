use alloc::vec::Vec;
use core::{fmt, mem, task::Poll, time::Duration};

use embassy_futures::{
    poll_once,
    select::{select, select3},
};
use embassy_net::{
    IpAddress, IpEndpoint, Stack,
    udp::{PacketMetadata, UdpSocket},
};
use embassy_time::{Instant, Timer};
use lwm2m_client::{
    Objects,
    bootstrap::{self, Changes, Config, Event, Failure, Inconsistency, ServerAccount, StoredError},
    objects::{Credentials, SecurityAccount},
};
use lwm2m_core::{bootstrap::BootstrapRequest, random::Random, registration::ParameterError};

use crate::{
    client::{
        Buffers, DATAGRAMS, default_client_config, is_from, is_sent, own_address, until,
        until_changed,
    },
    time::{instant, now},
};

/// For how long the last answer is sent again if it was lost. The bootstrap server sends its
/// request again after at most 3 seconds (RFC 7252, section 4.8), and after twice that the next
/// time.
const LINGER: embassy_time::Duration = embassy_time::Duration::from_secs(5);

/// How long the last datagrams have to leave. The network stack asks again for the address of a
/// neighbour after a second.
const FAREWELL: embassy_time::Duration = embassy_time::Duration::from_secs(3);

/// The port of a `coap` URI that has none (RFC 7252, section 6.1).
const COAP_PORT: u16 = 5683;

/// The specifications' values, except that the device never gives up, and keeps less than
/// [`Config::default`] does.
///
/// It tries again as a client with [`default_client_config`] does. The bootstrap server can write 64
/// values and 2 KiB in all, where each instance counts as 64 bytes more. What is past that is
/// refused with 4.13 (Request Entity Too Large). It can send one body in blocks at a time, and the
/// answers to its last 8 messages are remembered.
///
/// What it wrote may take 4 KiB of memory until the bootstrap is done, and after it so may the
/// accounts, with those the device had from before: `max_stored_size` says how that is counted. A
/// configuration with more is refused with 4.06 (Not Acceptable). Without that, a server that has
/// the device bootstrap again and again could have it keep more each time.
///
/// The accounts of a server are some 20 values and 800 bytes of that, so this is enough for two or
/// three servers with pre-shared keys. Make `max_values`, `max_configuration_size`, `transfers.max_request_body` and
/// `max_stored_size` larger for more, for certificates, or for other objects that the bootstrap
/// server is to write.
///
/// [`Config::protected`] of it turns on what protects the device and breaks a rule of the
/// specification.
pub fn default_bootstrap_config() -> Config {
    const MAX_CONFIGURATION: usize = 2 * 1024;
    let client = default_client_config();
    let mut config = Config::default();
    config.retry = client.retry;
    config.transfers = client.transfers;
    config.transfers.max_request_body = MAX_CONFIGURATION;
    // The bootstrap server waits for each answer.
    config.transfers.max_transfers = 1;
    config.max_configuration_size = MAX_CONFIGURATION;
    config.max_values = 64;
    config.max_stored_size = 4 * 1024;
    config
}

/// Why a [`Bootstrap::run`] ended with nothing. `E` is the error of the application's storage.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub enum BootstrapError<E> {
    /// The objects have no account of a bootstrap server.
    NoAccount,
    /// The attempt failed. The objects are as they were, but with [`Failure::NotTaken`]: then what
    /// objects of the application have done before one refused stays, such as instances that they have
    /// deleted ([`Object`](lwm2m_client::Object#bootstrap)). The storage has all the changes, so store the
    /// objects as they are. A [`Client`](crate::Client) that goes on with them has to be told
    /// ([`Event::Failed`]). An [`Endpoint`](crate::Endpoint) does all but the storing by itself.
    #[non_exhaustive]
    Failed {
        /// Why.
        failure: Failure,
        /// What was wrong with the configuration when the bootstrap server last said that it was
        /// done, if it did. It was told, and did not correct that.
        inconsistency: Option<Inconsistency>,
        /// When the next attempt is, which the next [`Bootstrap::run`] waits for. `None` when this
        /// was the last that [`Config::retry`] allows: the next run then starts over at once.
        retry_at: Option<Instant>,
    },
    /// The application did not store the changes. The objects are as they were, and the bootstrap
    /// server was not told that it is done.
    #[non_exhaustive]
    NotStored {
        /// What the application's storage said.
        error: E,
        /// When the next attempt is, as for [`Failed`](Self::Failed).
        retry_at: Option<Instant>,
    },
}

impl<E: fmt::Display> fmt::Display for BootstrapError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoAccount => f.write_str("the device has no account of a bootstrap server"),
            Self::Failed { failure, .. } => write!(f, "the bootstrap failed: {failure:?}"),
            Self::NotStored { error, .. } => write!(f, "the changes were not stored: {error}"),
        }
    }
}

impl<E: fmt::Debug + fmt::Display> core::error::Error for BootstrapError<E> {}

/// What a bootstrap came to. Once [`Bootstrap::run`] has returned it, the objects have it.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct Bootstrapped {
    /// What changed.
    pub changes: Changes,
    /// The servers to register with, at least one.
    pub servers: Vec<ServerAccount>,
    /// How long the account of the bootstrap server may be kept from now on. **The application has to
    /// call [`purge_account`](lwm2m_client::bootstrap::purge_account) then** (LwM2M Core 1.1, section
    /// 6.1.3.3), also when the device has restarted since: store when that is with the changes. The
    /// objects are the application's again, so this does not do it. An
    /// [`Endpoint`](crate::Endpoint) does. `None` when it stays.
    pub account_timeout: Option<Duration>,
}

/// Has a bootstrap server configure a device: see [`lwm2m_client::bootstrap`], which says when a
/// device does that. An [`Endpoint`](crate::Endpoint) does so by itself, and registers with the
/// servers. This is for an application that does it in its own way.
///
/// There is no DTLS in this crate yet. So the keys that a bootstrap server gives are sent in the
/// clear, and anyone on the path can read them, or send the device to a server of their own.
///
/// This device bootstraps when it has no server that it can reach, and when its server tells it to.
/// It has one server at a time, and addresses that need no name server.
///
/// ```no_run
/// use core::{convert::Infallible, net::IpAddr};
///
/// use embassy_futures::select::select3;
/// use embassy_net::{IpEndpoint, Stack};
/// use embassy_time::{Duration, Instant, Timer};
/// use lwm2m_client::{
///     Event, bootstrap,
///     objects::{Credentials, Device, Security, SecurityAccount, Server},
/// };
/// use lwm2m_core::{bootstrap::BootstrapRequest, path::Path, registration::Register};
/// use lwm2m_embassy::{
///     Bootstrap, Bootstrapped, Buffers, Client, coap_server, default_bootstrap_config,
///     default_client_config,
/// };
///
/// type Objects = (Security, Server, Device);
///
/// async fn store(done: &Bootstrapped, objects: &Objects) -> Result<(), Infallible> {
///     // The objects are as they were, and get the changes once they are stored.
///     let mut after = objects.clone();
///     // They are all there, and have just said that they take them.
///     let _ = done.changes.apply(&mut after);
///     // Write `after.0`, `after.1` and `done.account_timeout` to the flash here, all or nothing.
///     Ok(())
/// }
///
/// fn address(account: &SecurityAccount) -> Option<IpEndpoint> {
///     let (host, port) = coap_server(account)?;
///     // A name is for `Stack::dns_query`.
///     match host.parse().ok()? {
///         IpAddr::V4(address) => Some((address, port).into()),
///         IpAddr::V6(_) => None,
///     }
/// }
///
/// /// `random` fills a slice from the hardware's random number generator.
/// async fn lwm2m(stack: Stack<'static>, random: fn(&mut [u8])) {
///     // From the factory. When the device has stored accounts, it starts with those.
///     let account = SecurityAccount::bootstrap("coap://192.0.2.1", Credentials::None);
///     let mut objects = (Security::new(account), Server::default(), Device::default());
///     objects.1.can_bootstrap = true;
///
///     let parameters = BootstrapRequest::new("my-device");
///     let mut bootstrap = Bootstrap::new(parameters, default_bootstrap_config(), random)
///         .expect("the request can be sent");
///     let mut buffers: Buffers = Buffers::new();
///     let mut wanted = false;
///     // When the account of the bootstrap server has to go.
///     let mut purge_at = None;
///     loop {
///         if purge_at.is_some_and(|at| at <= Instant::now()) {
///             bootstrap::purge_account(&mut objects);
///             // Store `objects.0` here.
///             objects.1.can_bootstrap = false;
///             purge_at = None;
///         }
///         // One with a key, or a URI of `coaps`, is not one that this device can reach.
///         let server = bootstrap::servers(&mut objects).into_iter().find_map(|server| {
///             let account = &objects.0.accounts[&server.security_instance];
///             Some((address(account)?, server.server_instance))
///         });
///         let mut accounts = objects.0.accounts.values();
///         let bootstrap_server = accounts.find(|account| account.is_bootstrap).and_then(address);
///         let (server, server_instance) = match (server, bootstrap_server) {
///             (Some(server), None) => server,
///             (Some(server), Some(_)) if !wanted => server,
///             (_, Some(from)) => {
///                 // When it fails, the device goes on with the server it has.
///                 wanted = false;
///                 let run = bootstrap.run(stack, from, &mut buffers, &mut objects, store);
///                 // The run after one that failed waits until it is time to try again.
///                 if let Ok(done) = run.await {
///                     purge_at = done.account_timeout.map(|timeout| {
///                         Instant::now() + Duration::from_secs(timeout.as_secs())
///                     });
///                     if !done.servers.iter().any(|server| {
///                         address(&objects.0.accounts[&server.security_instance]).is_some()
///                     }) {
///                         // The bootstrap server has to be given another one first.
///                         Timer::after(Duration::from_secs(900)).await;
///                     }
///                 }
///                 continue;
///             }
///             // Nobody can be reached, until the device is given another account.
///             (None, None) => return,
///         };
///
///         let mut config = default_client_config();
///         config.server_instance = server_instance;
///         let lifetime = objects.1.accounts[&server_instance].lifetime;
///         let parameters = Register::new("my-device", lifetime);
///         let client = Client::new(parameters, objects, config, random)
///             .expect("the registration can be sent");
///         client.register();
///         let triggered = async {
///             // Bootstrap-Request Trigger, resource 9 of the Server object.
///             while !matches!(client.next_event().await, Event::Executed(Path::Resource(1, _, 9))) {}
///             // The answer is still on its way, and is sent again if it is lost.
///             Timer::after(Duration::from_secs(5)).await;
///             wanted = true;
///         };
///         let purge = Timer::at(purge_at.unwrap_or(Instant::MAX));
///         select3(client.run(stack, server, &mut buffers), triggered, purge).await;
///         objects = client.into_objects();
///     }
/// }
/// ```
pub struct Bootstrap<R> {
    machine: bootstrap::Bootstrap<R>,
    /// The server of the last run, and the device's address then.
    last: Option<(IpEndpoint, IpAddress)>,
    /// Whether the server has begun to configure the device in the last run, so that the next has to
    /// begin anew, on its new socket.
    has_begun: bool,
}

impl<R: Random> Bootstrap<R> {
    /// One that has not run. An error says that the parameters cannot be sent.
    ///
    /// Start from [`default_bootstrap_config`] for `config`: with [`Config::default`] the bootstrap
    /// server can make the device hold more than most microcontrollers have.
    ///
    /// `random` is the device's cryptographically secure source, such as its hardware one.
    pub fn new(
        parameters: BootstrapRequest,
        config: Config,
        random: R,
    ) -> Result<Self, ParameterError> {
        let machine = bootstrap::Bootstrap::new(parameters, config, random)?;
        // The application has the objects back by the time that is over.
        let machine = machine.store_first().leave_account();
        Ok(Self {
            machine,
            last: None,
            has_begun: false,
        })
    }

    /// Makes one attempt to bootstrap with the server at this address, over CoAP without security,
    /// and says how it ended.
    ///
    /// Run it again after [`BootstrapError::Failed`] or [`BootstrapError::NotStored`], with the same
    /// objects. It waits until the time that said, and tries again with a new socket. When the server
    /// acknowledged nothing it waits for 247 seconds from the first message, if that is longer
    /// ([`nstart`](lwm2m_core::exchange::Params::nstart)). In between the application can do something
    /// else, or ask for the address of the server again. That wait counts on when the future is
    /// dropped, so that a device does not ask too often. After any other end, or when the last
    /// attempt has failed, the next run starts over. To start over before that, make a new `Bootstrap`.
    ///
    /// Once the bootstrap server has said that it is done, `store` gets what changed and the objects
    /// as they were, and has to store what the device needs after a restart. To store them whole,
    /// [apply](Changes::apply) the changes to a copy. Only when that is done do the objects change,
    /// and is the server told. When it fails, or the future is dropped before, the objects are still
    /// as they were, with the account of the bootstrap server, and the attempt has failed.
    ///
    /// The future can be dropped half-way through `store`, and the device can lose its power. So
    /// have it store all or nothing, such as with a mark that is written last.
    ///
    /// After the answer this goes on for 5 seconds, to answer again if it was lost. `store` should
    /// take no more than 2 seconds for that: the server's pauses double, and when it has asked for
    /// longer its next request may come later than this waits. It then takes the bootstrap as
    /// failed, and the device has the changes.
    ///
    /// When the attempt fails it goes on until the last datagrams have left, such as the one that tells the
    /// server that the objects do not take the changes, but for no more than 3 seconds. They are not sent
    /// again.
    ///
    /// The network may come and go. An attempt begins once there is one, however long that takes,
    /// and when the device gets another address meanwhile it asks again from there. When the server
    /// had begun to configure the device, that attempt has failed. As for
    /// [`Client::run`](crate::Client::run), nothing is sent to a server whose address is of a
    /// protocol that is off in this crate's [features](crate#features), and `stack` has room for one
    /// task that waits for its changes. The two can have the same `buffers`, one after the other.
    ///
    /// # Panics
    ///
    /// When `stack` has no room for another socket.
    pub async fn run<O: Objects, E, const N: usize>(
        &mut self,
        stack: Stack<'_>,
        server: impl Into<IpEndpoint>,
        buffers: &mut Buffers<N>,
        objects: &mut O,
        store: impl AsyncFnOnce(&Bootstrapped, &O) -> Result<(), E>,
    ) -> Result<Bootstrapped, BootstrapError<E>> {
        let server = server.into();
        let Self {
            machine,
            last,
            has_begun,
        } = self;
        // What is left of a run that was dropped. If the server had begun, that attempt failed, also
        // when it was being stored.
        machine.not_stored(now());
        // The next attempt asks the same server from the same address, so it waits for the last request
        // as if there had been no new socket.
        let begins_anew = mem::take(has_begun) || !machine.has_outstanding(now());
        *last = last.filter(|(asked, _)| *asked == server && !begins_anew);
        if last.is_none() {
            machine.reconnected(now());
        }
        while machine.poll_event().is_some() {}
        if !machine.is_active() {
            let started = machine.start(objects, now());
            started.map_err(|_| BootstrapError::NoAccount)?;
        }

        let Buffers {
            received,
            sent,
            datagram,
        } = buffers;
        let mut received_metadata = [PacketMetadata::EMPTY; DATAGRAMS];
        let mut sent_metadata = [PacketMetadata::EMPTY; DATAGRAMS];
        let mut socket = UdpSocket::new(
            stack,
            &mut received_metadata,
            received.as_flattened_mut(),
            &mut sent_metadata,
            sent.as_flattened_mut(),
        );
        let bound = socket.bind(0);
        debug_assert!(bound.is_ok(), "a new socket can be bound to a free port");

        let mut address = None;
        // Whether the server configures the device.
        let mut configuring = false;
        let mut inconsistency = None;
        let done = 'attempt: loop {
            let own = own_address(&stack, &server);
            if own != address {
                address = own;
                if let Some(own) = own {
                    let goes_on = configuring || machine.has_outstanding(now());
                    if last.is_some_and(|(_, last)| own != last || !goes_on) {
                        machine.reconnected(now());
                    }
                    *last = Some((server, own));
                }
            }
            if address.is_none() && !configuring {
                // The time of a request that is not sent does not begin.
                until_changed(&stack, &server, address).await;
                continue;
            }

            receive(machine, &socket, (&server, address), datagram, objects);
            if machine.poll_timeout().is_some_and(|at| at <= now()) {
                machine.handle_timeout(objects, now());
            }
            while let Some(event) = machine.poll_event() {
                match event {
                    Event::Started => {
                        configuring = true;
                        *has_begun = true;
                    }
                    Event::Inconsistent(what) => inconsistency = Some(what),
                    Event::Finished {
                        changes,
                        servers,
                        account_timeout,
                        ..
                    } => {
                        break 'attempt Bootstrapped {
                            changes,
                            servers,
                            account_timeout,
                        };
                    }
                    Event::Failed {
                        failure, retry_at, ..
                    } => {
                        // It may be the acknowledgement of why it failed.
                        transmit_all(machine, &mut socket, &server, address.is_some()).await;
                        return Err(BootstrapError::Failed {
                            failure,
                            inconsistency,
                            retry_at: retry_at.map(instant),
                        });
                    }
                    _ => {}
                }
            }
            transmit(machine, &socket, &server, address.is_some());
            select3(
                socket.wait_recv_ready(),
                until(machine.poll_timeout()),
                until_changed(&stack, &server, address),
            )
            .await;
        };

        let stored = store(&done, objects).await;
        if let Err(error) = stored {
            machine.not_stored(now());
            let retry_at = match machine.poll_event() {
                Some(Event::Failed { retry_at, .. }) => retry_at.map(instant),
                _ => None,
            };
            return Err(BootstrapError::NotStored { error, retry_at });
        }
        if let Err(StoredError::NotTaken(what)) = machine.stored(&done.changes, objects, now()) {
            // An object is not what it was, though nobody else has it.
            let is_up = own_address(&stack, &server).is_some();
            transmit_all(machine, &mut socket, &server, is_up).await;
            let retry_at = match machine.poll_event() {
                Some(Event::Failed { retry_at, .. }) => retry_at.map(instant),
                _ => None,
            };
            return Err(BootstrapError::Failed {
                failure: Failure::NotTaken(what),
                inconsistency,
                retry_at,
            });
        }
        let end = Instant::now() + LINGER;
        while Instant::now() < end {
            // The server has no more rights, so nothing gets to any object.
            let own = own_address(&stack, &server);
            receive(machine, &socket, (&server, own), datagram, objects);
            let is_up = own.is_some();
            transmit(machine, &socket, &server, is_up);
            select(socket.wait_recv_ready(), Timer::at(end)).await;
        }
        Ok(done)
    }
}

/// Takes the datagrams there are.
fn receive<R: Random>(
    machine: &mut bootstrap::Bootstrap<R>,
    socket: &UdpSocket<'_>,
    (server, address): (&IpEndpoint, Option<IpAddress>),
    buffer: &mut [u8],
    objects: &mut dyn Objects,
) {
    while let Poll::Ready(received) = poll_once(socket.recv_from(buffer)) {
        if let Ok((length, from)) = received
            && is_from(&from, server, address)
        {
            let datagram = buffer.get(..length).unwrap_or_default();
            machine.receive(datagram, objects, now());
        }
    }
}

/// Sends what there is to send. One that there is no network or no room for is lost, as it may be
/// on its way.
fn transmit<R: Random>(
    machine: &mut bootstrap::Bootstrap<R>,
    socket: &UdpSocket<'_>,
    server: &IpEndpoint,
    is_up: bool,
) {
    loop {
        let now = now();
        let Some(datagram) = machine.poll_transmit(now) else {
            break;
        };
        if !is_up || !is_sent(socket, &datagram, *server) {
            machine.not_sent(&datagram);
        }
    }
}

/// Does the same, and waits until it has left. What has not by the time that the socket is dropped is
/// lost.
async fn transmit_all<R: Random>(
    machine: &mut bootstrap::Bootstrap<R>,
    socket: &mut UdpSocket<'_>,
    server: &IpEndpoint,
    is_up: bool,
) {
    transmit(machine, socket, server, is_up);
    select(socket.flush(), Timer::after(FAREWELL)).await;
}

/// The host and the port of a server that the device has an account of, for
/// [`Client::run`](crate::Client::run) and [`Bootstrap::run`].
///
/// The host is an address, or a name to ask a name server for. An IPv6 address has no brackets.
///
/// `None` when the server cannot be reached with this crate: the URI is malformed or not of `coap`,
/// or there are credentials. Do not connect to it in another way then, as that would be without the
/// security that the account asks for.
pub fn coap_server(account: &SecurityAccount) -> Option<(&str, u16)> {
    let (scheme, rest) = account.uri.split_once("://")?;
    if account.credentials != Credentials::None || !scheme.eq_ignore_ascii_case("coap") {
        return None;
    }
    // An empty path is the same as none.
    let authority = rest.strip_suffix('/').unwrap_or(rest);
    if authority.contains(['/', '?', '#', '@', '%']) {
        return None;
    }
    let (host, port) = match authority.strip_prefix('[') {
        Some(rest) => {
            let (host, port) = rest.split_once(']')?;
            host.parse::<core::net::Ipv6Addr>().ok()?;
            let port = match port {
                "" => port,
                _ => port.strip_prefix(':')?,
            };
            (host, port)
        }
        None => authority.split_once(':').unwrap_or((authority, "")),
    };
    let port = match port {
        "" => COAP_PORT,
        // The parser of numbers takes a sign.
        _ if !port.bytes().all(|byte| byte.is_ascii_digit()) => return None,
        _ => port.parse().ok().filter(|port| *port != 0)?,
    };
    (!host.is_empty()).then_some((host, port))
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;

    #[test]
    fn a_uri_says_where_a_server_is() {
        for (uri, expected) in [
            ("coap://192.0.2.1", Some(("192.0.2.1", 5683))),
            ("COAP://example.com:1234/", Some(("example.com", 1234))),
            ("coap://example.com:", Some(("example.com", 5683))),
            ("coap://[2001:db8::1]", Some(("2001:db8::1", 5683))),
            ("coap://[2001:db8::1]:1234", Some(("2001:db8::1", 1234))),
            ("coaps://192.0.2.1", None),
            ("192.0.2.1", None),
            ("coap://", None),
            ("coap://:5683", None),
            ("coap://192.0.2.1:0", None),
            ("coap://192.0.2.1:+1", None),
            ("coap://192.0.2.1:65536", None),
            ("coap://192.0.2.1/rd", None),
            ("coap://me@192.0.2.1", None),
            ("coap://2001:db8::1", None),
            ("coap://[2001:db8::1", None),
            ("coap://[2001:db8::1]1234", None),
            ("coap://[example.com]", None),
        ] {
            let account = SecurityAccount::server(1, uri, Credentials::None);
            assert_eq!(coap_server(&account), expected, "{uri}");
        }
    }

    #[test]
    fn a_server_with_a_key_is_not_reached_without_it() {
        let key = Credentials::PreSharedKey {
            identity: vec![1],
            key: vec![2; 16],
        };
        for uri in ["coap://192.0.2.1", "coaps://192.0.2.1"] {
            let account = SecurityAccount::server(1, uri, key.clone());
            assert_eq!(coap_server(&account), None);
        }
    }
}
