use alloc::{string::String, vec::Vec};
use core::fmt;

pub use lwm2m_core::bootstrap::Credentials;
use lwm2m_core::{
    coap::{CoapOption, Packet, RequestType},
    data::{DataFormat, Node, Value},
    path::Path,
};

use super::{Encoded, Step};
use crate::{
    RequestError,
    request::{message, set_number},
};

const SECURITY: u16 = 0;
const SERVER: u16 = 1;

/// What a client is given: what is deleted and written on it, in the order it is said here.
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
    Delete(Path),
    Write(Path, Vec<Node>),
}

impl Configuration {
    /// One that changes nothing.
    pub fn new() -> Self {
        Self::default()
    }

    /// Deletes an object instance, all those of an object, or with [`Path::Root`] all there are
    /// (LwM2M Core 1.1, section 6.1.7.6).
    ///
    /// The client keeps the account of the bootstrap server and its Device object. The session
    /// goes on when a client answers 4.00 or 4.04, as it does when there is nothing to delete.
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
        let server = [
            node(SERVER, 0, id),
            node(SERVER, 1, Value::Integer(account.lifetime.into())),
            node(SERVER, 6, account.store_notifications.into()),
            node(SERVER, 7, String::from("U").into()),
        ];
        self.write(Path::Instance(SECURITY, instance), security)
            .write(Path::Instance(SERVER, instance), server)
    }

    /// Writes in this format, whatever the client prefers. Otherwise it is the one that the client
    /// prefers, and [`DataFormat::Tlv`] when it does not say, as LwM2M 1.0 does not.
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

impl Part {
    fn step(&self) -> Step {
        match self {
            Self::Delete(path) => Step::Delete(*path),
            Self::Write(path, _) => Step::Write(*path),
        }
    }

    /// The paths have no alternate path: the server does not know it yet (LwM2M Transport 1.1,
    /// section 6.4.2).
    fn encode(&self, format: DataFormat) -> Result<Packet, RequestError> {
        match self {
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
                let payload = format.encode(*path, None, nodes);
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
            lifetime: 86_400,
            store_notifications: true,
            instance: short_server_id,
        }
    }
}
