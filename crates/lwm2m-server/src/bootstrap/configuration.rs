use alloc::{string::String, vec::Vec};
use core::fmt;

pub use lwm2m_core::bootstrap::{CertificateUsage, Credentials, HandshakeOptions, Matching};
use lwm2m_core::{
    coap::{CoapOption, Packet, RequestType},
    data::{DataFormat, EncodeError, Node, Value},
    discover::Link,
    path::Path,
};

use super::{Encoded, Step};
use crate::{
    Content, RequestError,
    request::{LINK_FORMAT, encode_values, message, set_number},
};

const SECURITY: u16 = 0;
const SERVER: u16 = 1;
const ACCESS_CONTROL: u16 = 2;

/// What a client is given: what is deleted and written on it, in the order it is said here. It can
/// also ask the client what it has: see [`Provider::answered`](super::Provider::answered).
///
/// The `Debug` output has the paths and not the values, some of which may be keys.
///
/// ```
/// use lwm2m_core::path::Path;
/// use lwm2m_server::bootstrap::{Account, Configuration, Credentials};
///
/// let configuration = Configuration::new()
///     .delete(Path::Object(0))
///     .delete(Path::Object(1))
///     .server(&Account::new(1, "coap://example.com", Credentials::None));
/// ```
#[derive(Clone, Default, PartialEq)]
pub struct Configuration {
    pub(super) parts: Vec<Part>,
    format: Option<DataFormat>,
}

#[derive(Clone, PartialEq)]
pub(super) enum Part {
    Discover(Path),
    Read(Path),
    Delete(Path),
    Write(Path, Vec<Node>),
}

impl Configuration {
    /// One that changes nothing.
    pub fn new() -> Self {
        Self::default()
    }

    /// Asks which instances the client has of an object, or with [`Path::Root`] of all objects:
    /// a Bootstrap-Discover (LwM2M Core 1.1, section 6.1.7.3). The answer goes to
    /// [`Provider::answered`](super::Provider::answered), in [`Answers::links`].
    ///
    /// The instances of the Security and the Server object say which server they are for. The
    /// account of the bootstrap server is the instance of the Security object that does not.
    ///
    /// A client that answers 4.04 has no such object. For [`Path::Root`] that is an error.
    pub fn discover(mut self, path: Path) -> Self {
        self.parts.push(Part::Discover(path));
        self
    }

    /// Asks for the values of the Server object (1) or the Access Control object (2), or of one
    /// instance of them, as no other can be read: a Bootstrap-Read (LwM2M Core 1.1, section
    /// 6.1.7.4). The answer goes to [`Provider::answered`](super::Provider::answered), in
    /// [`Answers::nodes`].
    ///
    /// LwM2M 1.0 does not have it, and a client that refuses it gets no configuration. The answer
    /// to a [`discover`](Self::discover) of [`Path::Root`] says the version of the client. One that
    /// answers 4.04 has no such object or instance.
    ///
    /// The answer is in the format that the configuration is written in, which has to be TLV, SenML
    /// CBOR or SenML JSON.
    pub fn read(mut self, path: Path) -> Self {
        self.parts.push(Part::Read(path));
        self
    }

    /// Deletes an object instance, all those of an object, or with [`Path::Root`] all there are
    /// (LwM2M Core 1.1, section 6.1.7.6).
    ///
    /// The client keeps the account of the bootstrap server and its Device object. The session
    /// goes on when a client answers 4.00 or 4.04, as it does when there is nothing to delete.
    ///
    /// **To delete the Access Control object (2), also with [`Path::Root`], gives each server of
    /// the device all rights**, unless the configuration writes rights after it (LwM2M Core 1.1,
    /// section 8). To take away some, delete their instances. A client of this project refuses to
    /// finish when none would be left in that way, or when it has answered something after the Delete
    /// with an error that may be about rights, such as to a Delete of `/2/7` that is not there.
    pub fn delete(mut self, path: Path) -> Self {
        self.parts.push(Part::Delete(path));
        self
    }

    /// Writes to an object, an object instance or a resource, which need not be there yet (LwM2M
    /// Core 1.1, section 6.1.7.5).
    pub fn write(mut self, path: Path, nodes: impl IntoIterator<Item = Node>) -> Self {
        let nodes = nodes.into_iter().collect();
        self.parts.push(Part::Write(path, nodes));
        self
    }

    /// Writes the account of a server that the client then registers with: an instance of the
    /// Security object (0) and one of the Server object (1).
    ///
    /// It does not write Mute Send (23) of the second. A device with the client of `lwm2m-client`
    /// then sends no values by itself until its server writes `false` there, or this configuration
    /// does, with a [`write`](Self::write) of that resource after this.
    pub fn server(self, account: &Account) -> Self {
        let instance = account.instance;
        let node =
            |object, resource, value| Node::new(Path::Resource(object, instance, resource), value);
        let id = Value::Integer(account.short_server_id.into());
        let (mode, [public_key, server_public_key, secret_key]) =
            account.credentials.to_resources();
        let security = [
            node(SECURITY, 0, account.uri.clone().into()),
            node(SECURITY, 1, false.into()),
            node(SECURITY, 2, mode.into()),
            node(SECURITY, 3, public_key.into()),
            node(SECURITY, 4, server_public_key.into()),
            node(SECURITY, 5, secret_key.into()),
            node(SECURITY, 10, id.clone()),
        ];
        let handshake = handshake(instance, &account.handshake);
        let server = [
            node(SERVER, 0, id),
            node(SERVER, 1, Value::Integer(account.lifetime.into())),
            node(SERVER, 6, account.store_notifications.into()),
            node(SERVER, 7, String::from("U").into()),
        ];
        let security = security.into_iter().chain(handshake);
        self.write(Path::Instance(SECURITY, instance), security)
            .write(Path::Instance(SERVER, instance), server)
    }

    /// Writes and reads in this format, whatever the client prefers. Otherwise it is the one that
    /// the client prefers, and [`DataFormat::Tlv`] when it does not say, as LwM2M 1.0 does not.
    pub fn with_format(mut self, format: DataFormat) -> Self {
        self.format = Some(format);
        self
    }

    /// The requests that do this, with no tokens yet.
    pub(super) fn encode(&self, preferred: Option<DataFormat>) -> Encoded {
        let format = self.format.or(preferred).unwrap_or(DataFormat::Tlv);
        self.parts
            .iter()
            .map(|part| {
                let step = part.step();
                match part.encode(format) {
                    Ok(packet) => Ok((step, packet)),
                    Err(error) => Err((step, error)),
                }
            })
            .collect()
    }
}

/// The resources of the Security object that say how a server is checked. What is as the default is
/// not written, as a client may not have them, and one of LwM2M 1.0 does not.
fn handshake(instance: u16, options: &HandshakeOptions) -> impl Iterator<Item = Node> {
    let node = |path, value| Node::new(path, value);
    let resource = move |resource| Path::Resource(SECURITY, instance, resource);
    let default = HandshakeOptions::default();
    let matching = (options.matching != default.matching).then(|| {
        let number = Value::Unsigned(options.matching.number());
        node(resource(13), number)
    });
    let name = options.server_name.clone();
    let name = name.map(|name| node(resource(14), name.into()));
    let usage = (options.usage != default.usage).then(|| {
        let number = Value::Unsigned(options.usage.number());
        node(resource(15), number)
    });
    let suites = (0..).zip(options.cipher_suites.clone());
    let suites = suites.map(move |(id, suite)| {
        let path = Path::ResourceInstance(SECURITY, instance, 16, id);
        node(path, Value::Unsigned(suite.into()))
    });
    matching.into_iter().chain(name).chain(usage).chain(suites)
}

impl Part {
    fn step(&self) -> Step {
        match self {
            Self::Discover(path) => Step::Discover(*path),
            Self::Read(path) => Step::Read(*path),
            Self::Delete(path) => Step::Delete(*path),
            Self::Write(path, _) => Step::Write(*path),
        }
    }

    /// The paths have no alternate path: the server does not know it yet (LwM2M Transport 1.1,
    /// section 6.4.2).
    fn encode(&self, format: DataFormat) -> Result<Packet, RequestError> {
        match self {
            Self::Discover(path) => {
                let right = matches!(path, Path::Root | Path::Object(_));
                if !right || !path.is_valid() {
                    return Err(RequestError::Path(*path));
                }
                let mut packet = message(RequestType::Get, None, *path);
                set_number(&mut packet, CoapOption::Accept, LINK_FORMAT);
                Ok(packet)
            }
            Self::Read(path) => {
                let (Path::Object(object) | Path::Instance(object, _)) = path else {
                    return Err(RequestError::Path(*path));
                };
                if !matches!(*object, SERVER | ACCESS_CONTROL) || !path.is_valid() {
                    return Err(RequestError::Path(*path));
                }
                // LwM2M Transport 1.1, table 6.4.2.-1.
                if !matches!(
                    format,
                    DataFormat::Tlv | DataFormat::SenmlCbor | DataFormat::SenmlJson
                ) {
                    return Err(RequestError::Encode(EncodeError::Format));
                }
                let mut packet = message(RequestType::Get, None, *path);
                set_number(&mut packet, CoapOption::Accept, format.content_format());
                Ok(packet)
            }
            Self::Delete(path) => {
                let right = matches!(path, Path::Root | Path::Object(_) | Path::Instance(..));
                if !right || !path.is_valid() {
                    return Err(RequestError::Path(*path));
                }
                Ok(message(RequestType::Delete, None, *path))
            }
            Self::Write(path, nodes) => {
                if matches!(path, Path::Root | Path::ResourceInstance(..)) {
                    return Err(RequestError::Path(*path));
                }
                let payload = encode_values(format, *path, None, nodes);
                let mut packet = message(RequestType::Put, None, *path);
                set_number(
                    &mut packet,
                    CoapOption::ContentFormat,
                    format.content_format(),
                );
                packet.payload = payload.map_err(RequestError::Encode)?;
                Ok(packet)
            }
        }
    }
}

/// What a client said it has, when a [`Configuration`] asked: see
/// [`Provider::answered`](super::Provider::answered).
#[derive(Clone, Debug, Default, PartialEq)]
#[non_exhaustive]
pub struct Answers {
    /// The objects and the instances, from each [`Configuration::discover`].
    pub links: Vec<Link>,
    /// The values, from each [`Configuration::read`].
    pub nodes: Vec<Node>,
}

impl Answers {
    /// Drops what an earlier answer said of a path that is asked for again.
    pub(super) fn forget(&mut self, asked: Step) {
        match asked {
            Step::Discover(path) => self.links.retain(|link| !path.contains(&link.path)),
            Step::Read(path) => self.nodes.retain(|node| !path.contains(&node.path)),
            _ => {}
        }
    }

    pub(super) fn len(&self) -> usize {
        self.links.len().saturating_add(self.nodes.len())
    }

    /// Takes the answer to a step, and leaves out what that did not ask for: a Bootstrap-Read may
    /// also be answered with what an object link links to, as a Read (LwM2M Core 1.1, table
    /// 7.4.5.-4).
    pub(super) fn add(&mut self, asked: Step, content: Content) {
        match (asked, content) {
            (Step::Discover(path), Content::Links(mut links)) => {
                // The root has the version of LwM2M in each answer.
                links.retain(|link| match link.path {
                    Path::Root => true,
                    Path::Object(_) | Path::Instance(..) => path.contains(&link.path),
                    _ => false,
                });
                if links.iter().any(|link| link.path == Path::Root) {
                    self.links.retain(|link| link.path != Path::Root);
                }
                self.links.append(&mut links);
            }
            (Step::Read(path), Content::Nodes(mut nodes)) => {
                nodes.retain(|node| path.contains(&node.path));
                self.nodes.append(&mut nodes);
            }
            _ => {}
        }
    }
}

impl fmt::Debug for Configuration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list()
            .entries(self.parts.iter().map(Part::step))
            .finish()
    }
}

/// A server that a client is to register with.
///
/// The `Debug` output does not have the secret keys.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Account {
    /// The server's Short Server ID, from 1 to 65534.
    pub short_server_id: u16,
    /// Where the server is, such as `coaps://example.com:5684`.
    pub uri: String,
    /// How the client and the server prove who they are.
    pub credentials: Credentials,
    /// How the client checks the server, and what it offers. A client of LwM2M 1.0 does not have
    /// this, and may skip it or refuse the account.
    pub handshake: HandshakeOptions,
    /// For how long the client registers, in seconds.
    pub lifetime: u32,
    /// Whether the client keeps notifications for when it cannot reach the server (Notification
    /// Storing When Disabled or Offline).
    pub store_notifications: bool,
    /// The ID of the two instances. What the client has there is replaced, so it must not be
    /// where the client has the account of the bootstrap server, if that is to stay.
    pub instance: u16,
}

impl Account {
    /// A server with a lifetime of a day, that notifications are kept for, and whose instances have
    /// its Short Server ID as theirs.
    pub fn new(short_server_id: u16, uri: impl Into<String>, credentials: Credentials) -> Self {
        Self {
            short_server_id,
            uri: uri.into(),
            credentials,
            handshake: HandshakeOptions::default(),
            lifetime: 86_400,
            store_notifications: true,
            instance: short_server_id,
        }
    }
}
