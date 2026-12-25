//! What a bootstrap server does in one session. It is all kept apart from the objects until the
//! session ends well, so that one that does not leaves nothing behind.

use alloc::{collections::BTreeMap, vec::Vec};

use lwm2m_core::{
    bootstrap::BOOTSTRAP_PATH,
    coap::{CoapOption, MessageClass, Packet, RequestType, ResponseType},
    data::{DataFormat, DecodeError, DecodeOptions, Node, Value, ValueType},
    discover::{self, Link},
    links::Version,
    path::Path,
    registration::ProtocolVersion,
};

use super::{
    Changes, INSTANCE_SIZE, Inconsistency, ServerAccount,
    view::{ACCESS_CONTROL, ACCOUNT_TIMEOUT, OSCORE, SECURITY, SERVER, View, find},
};
use crate::{
    dispatch::{self, LINK_FORMAT, Refusal},
    object::{Contents, Objects, Resource},
};

/// How much a bootstrap server can write: see [`Config`](super::Config).
pub(super) struct Limits {
    pub size: usize,
    pub values: usize,
    pub stored: usize,
}

pub(super) struct Session {
    /// The instance of the Security object that the bootstrap server is in.
    account: u16,
    version: ProtocolVersion,
    /// What a Read is answered in when it does not say.
    format: DataFormat,
    changes: Changes,
    /// How much was written, also what was deleted since, as
    /// [`Config::max_configuration_size`](super::Config) counts it.
    size: usize,
    max_size: usize,
    max_stored: usize,
    /// How many values may still be written.
    values_left: usize,
    /// Whether the server wrote access rights that this device cannot take.
    lost_access_rights: bool,
}

/// What a session that ended well comes to.
pub(super) struct Outcome {
    pub changes: Changes,
    pub servers: Vec<ServerAccount>,
    pub account_timeout: Option<u32>,
}

/// What became of a request.
pub(super) enum Answer {
    /// It is answered, and the session goes on.
    Done(Packet),
    /// It is a Bootstrap-Finish. The objects have the changes when it is accepted.
    Finished(Result<Outcome, Inconsistency>),
}

impl From<Refusal> for ResponseType {
    fn from(refusal: Refusal) -> Self {
        match refusal {
            Refusal::Code(code) => code,
            // Nothing that is asked of an object here has a later answer.
            Refusal::Later(_) => Self::InternalServerError,
        }
    }
}

impl Session {
    pub fn new(
        account: u16,
        version: ProtocolVersion,
        format: Option<DataFormat>,
        limits: Limits,
    ) -> Self {
        let default = match version {
            ProtocolVersion::V1_0 => DataFormat::Tlv,
            _ => DataFormat::SenmlCbor,
        };
        Self {
            account,
            version,
            format: format.unwrap_or(default),
            changes: Changes::default(),
            size: 0,
            max_size: limits.size,
            max_stored: limits.stored,
            values_left: limits.values,
            lost_access_rights: false,
        }
    }

    /// Does what a request asks (LwM2M Transport 1.1, table 6.4.2.-1).
    pub fn handle(&mut self, request: &Packet, objects: &mut dyn Objects) -> Answer {
        let answer = self.answer(request, objects);
        answer.unwrap_or_else(|code| Answer::Done(dispatch::response(code)))
    }

    fn answer(
        &mut self,
        request: &Packet,
        objects: &mut dyn Objects,
    ) -> Result<Answer, ResponseType> {
        dispatch::check_options(request)?;
        let MessageClass::Request(method) = request.header.code else {
            return Err(ResponseType::MethodNotAllowed);
        };
        let segments = request.get_option(CoapOption::UriPath).into_iter();
        let segments: Vec<&str> = segments
            .flatten()
            .map(|segment| core::str::from_utf8(segment).unwrap_or("?"))
            .collect();
        if segments == [BOOTSTRAP_PATH] {
            return match method {
                RequestType::Post if request.payload.is_empty() => {
                    Ok(Answer::Finished(self.finish(objects)))
                }
                RequestType::Post => Err(ResponseType::BadRequest),
                _ => Err(ResponseType::MethodNotAllowed),
            };
        }
        let path = Path::from_segments(segments);
        let mut view = View {
            objects,
            changes: &self.changes,
        };
        let response = match method {
            RequestType::Get => {
                let path = path.map_err(|_| ResponseType::NotFound)?;
                match dispatch::number(request, CoapOption::Accept)? {
                    Some(LINK_FORMAT) => self.discover(path, &mut view)?,
                    accept => self.read(path, accept, &mut view)?,
                }
            }
            RequestType::Put => {
                let path = path.map_err(|_| ResponseType::BadRequest)?;
                self.write(path, request, objects)?;
                dispatch::response(ResponseType::Changed)
            }
            RequestType::Delete => {
                let path = path.map_err(|_| ResponseType::BadRequest)?;
                self.delete(path, objects)?;
                dispatch::response(ResponseType::Deleted)
            }
            _ => return Err(ResponseType::MethodNotAllowed),
        };
        Ok(Answer::Done(response))
    }

    /// A Bootstrap-Discover (LwM2M Core 1.1, section 6.1.7.3).
    fn discover(&self, path: Path, view: &mut View<'_>) -> Result<Packet, ResponseType> {
        let ids = match path {
            Path::Root => view.objects(),
            Path::Object(object) => Vec::from([object]),
            _ => return Err(ResponseType::BadRequest),
        };
        let mut root = Link::new(Path::Root);
        root.enabler_version = Some(match self.version {
            ProtocolVersion::V1_0 => Version(1, 0),
            _ => Version(1, 1),
        });
        let mut links = Vec::from([root]);
        for id in ids {
            let version = view.definition(id, |definition| definition.version);
            let version = version.ok_or(ResponseType::NotFound)?;
            let version = (version != Version(1, 0)).then_some(version);
            let instances = view.instances(id);
            if version.is_some() || instances.is_empty() {
                let mut link = Link::new(Path::Object(id));
                link.version = version;
                links.push(link);
            }
            for instance in instances {
                let mut link = Link::new(Path::Instance(id, instance));
                match id {
                    SECURITY => self.name_server(&mut link, instance, view),
                    SERVER => link.short_server_id = view.short_server_id(SERVER, instance),
                    OSCORE => {
                        let mut accounts = view.instances(SECURITY).into_iter();
                        if let Some(of) = accounts.find(|of| view.oscore(*of) == Some(instance)) {
                            self.name_server(&mut link, of, view);
                        }
                    }
                    _ => {}
                }
                links.push(link);
            }
        }
        let payload = discover::encode(&links).into_bytes();
        Ok(dispatch::content(LINK_FORMAT, payload))
    }

    /// Says which server an instance of the Security object is about, unless it is the bootstrap
    /// server, which has no Short Server ID.
    fn name_server(&self, link: &mut Link, account: u16, view: &mut View<'_>) {
        if !view.is_bootstrap(account) {
            link.short_server_id = view.short_server_id(SECURITY, account);
            // LwM2M 1.0 does not have it.
            if self.version != ProtocolVersion::V1_0 {
                link.server_uri = view.uri(account);
            }
        }
    }

    /// A Bootstrap-Read, which only the Server and the Access Control objects can have (LwM2M
    /// Core 1.1, section 6.1.7.4).
    fn read(
        &self,
        path: Path,
        accept: Option<u16>,
        view: &mut View<'_>,
    ) -> Result<Packet, ResponseType> {
        let (object, instance) = match path {
            Path::Object(object @ (SERVER | ACCESS_CONTROL)) => (object, None),
            Path::Instance(object @ (SERVER | ACCESS_CONTROL), instance) => {
                (object, Some(instance))
            }
            _ => return Err(ResponseType::MethodNotAllowed),
        };
        let format = match accept {
            None => self.format,
            Some(number) => DataFormat::from_content_format(number)
                .filter(|format| {
                    matches!(
                        format,
                        DataFormat::Tlv | DataFormat::SenmlCbor | DataFormat::SenmlJson
                    )
                })
                .ok_or(ResponseType::NotAcceptable)?,
        };
        let resources = view.definition(object, |definition| definition.resources.to_vec());
        let resources = resources.ok_or(ResponseType::NotFound)?;
        let mut instances = view.instances(object);
        if let Some(instance) = instance {
            instances.retain(|there| *there == instance);
            if instances.is_empty() {
                return Err(ResponseType::NotFound);
            }
        }
        let mut nodes = Vec::new();
        for instance in instances {
            let before = nodes.len();
            for resource in &resources {
                let path = Path::Resource(object, instance, resource.id);
                match view.contents(object, instance, resource) {
                    Some(Contents::Single(value)) => nodes.push(Node::new(path, value)),
                    Some(Contents::Multiple(values)) if values.is_empty() => {
                        nodes.push(Node::new(path, Value::Empty));
                    }
                    Some(Contents::Multiple(values)) => {
                        nodes.extend(values.into_iter().map(|(id, value)| {
                            let path = Path::ResourceInstance(object, instance, resource.id, id);
                            Node::new(path, value)
                        }));
                    }
                    None => {}
                }
            }
            // Only TLV can say that an instance is there and empty.
            if nodes.len() == before && format == DataFormat::Tlv {
                nodes.push(Node::new(Path::Instance(object, instance), Value::Empty));
            }
        }
        // The server may have written it, and JSON makes six bytes of one.
        let text = nodes.iter().map(|node| match &node.value {
            Value::String(text) => escaped_len(text),
            _ => 0,
        });
        if text.sum::<usize>() > self.max_size {
            return Err(ResponseType::InternalServerError);
        }
        // The names are those of the specification also when the device has an alternate path
        // (LwM2M Transport 1.1, section 6.4.1).
        let payload = format.encode(path, None, &nodes);
        let payload = payload.map_err(|_| ResponseType::InternalServerError)?;
        Ok(dispatch::content(format.content_format(), payload))
    }

    /// A Bootstrap-Write (LwM2M Core 1.1, section 6.1.7.5).
    fn write(
        &mut self,
        path: Path,
        request: &Packet,
        objects: &mut dyn Objects,
    ) -> Result<(), ResponseType> {
        const BAD_REQUEST: ResponseType = ResponseType::BadRequest;
        let (object, instance, id) = match path {
            Path::Object(object) => (object, None, None),
            Path::Instance(object, instance) => (object, Some(instance), None),
            Path::Resource(object, instance, id) => (object, Some(instance), Some(id)),
            Path::Root | Path::ResourceInstance(..) => return Err(BAD_REQUEST),
        };
        let target = find(objects, object).filter(|found| found.definition().configurable);
        let Some(target) = target else {
            self.lost_access_rights |= object == ACCESS_CONTROL;
            return Err(BAD_REQUEST);
        };
        let definition = target.definition();
        let multiple = definition.multiple;
        let resources: Vec<Resource> = (definition.resources.iter())
            .filter(|resource| resource.value_type.is_some())
            .copied()
            .collect();
        let there = target.instances();

        let format = dispatch::number(request, CoapOption::ContentFormat)?;
        let format = format.ok_or(BAD_REQUEST)?;
        let format = dispatch::known_format(format, self.version)
            .ok_or(ResponseType::UnsupportedContentFormat)?;
        let value_type = |_, id| -> Option<ValueType> {
            resources
                .iter()
                .find(|resource| resource.id == id)?
                .value_type
        };
        let options = DecodeOptions::default().with_max_values(self.values_left);
        let nodes = format
            .decode(path, &request.payload, options, value_type)
            .map_err(|error| match error {
                DecodeError::TooManyValues => ResponseType::RequestEntityTooLarge,
                _ => BAD_REQUEST,
            })?;
        let values_left = self.values_left.saturating_sub(nodes.len());
        let mut written = dispatch::gather(nodes, &resources)?;
        if let Some(instance) = instance {
            let values = written.entry(instance).or_default();
            if let Some(id) = id
                && values.is_empty()
            {
                let resource = resources.iter().find(|resource| resource.id == id);
                if !resource.is_some_and(|resource| resource.multiple) {
                    return Err(BAD_REQUEST);
                }
                values.insert(id, Contents::Multiple(BTreeMap::new()));
            }
        }
        let allowed = |instance: &u16| *instance != dispatch::RESERVED_ID;
        if !written.keys().all(allowed) || (!multiple && written.keys().any(|id| *id != 0)) {
            return Err(BAD_REQUEST);
        }
        let size = written.len().saturating_mul(INSTANCE_SIZE);
        let size = size.saturating_add(request.payload.len());
        let size = self.size.saturating_add(size);
        if size > self.max_size {
            return Err(ResponseType::RequestEntityTooLarge);
        }
        self.size = size;
        self.values_left = values_left;

        for (instance, values) in written {
            if id.is_some() {
                let there = there.contains(&instance);
                self.changes.update(object, instance, values, there);
            } else {
                self.changes.replace(object, instance, values);
            }
        }
        Ok(())
    }

    /// A Bootstrap-Delete (LwM2M Core 1.1, section 6.1.7.6). The Device object, the account of the
    /// bootstrap server and what is not configurable stay when they are among others, and are
    /// refused by themselves.
    fn delete(&mut self, path: Path, objects: &mut dyn Objects) -> Result<(), ResponseType> {
        const BAD_REQUEST: ResponseType = ResponseType::BadRequest;
        let mut view = View {
            objects: &mut *objects,
            changes: &self.changes,
        };
        let own_oscore = view.oscore(self.account);
        let stays = |object, instance| {
            object == dispatch::DEVICE
                || object == SECURITY && instance == self.account
                || object == OSCORE && Some(instance) == own_oscore
        };
        let mut targets = Vec::new();
        match path {
            Path::Root => {
                for object in view.objects() {
                    if view.definition(object, |definition| definition.configurable) == Some(true) {
                        let instances = view.instances(object).into_iter();
                        targets.extend(instances.map(|instance| (object, instance)));
                    }
                }
            }
            Path::Object(object) | Path::Instance(object, _) => {
                if view.definition(object, |definition| definition.configurable) != Some(true) {
                    return Err(BAD_REQUEST);
                }
                let mut instances = view.instances(object);
                if let Path::Instance(_, instance) = path {
                    instances.retain(|there| *there == instance);
                    if instances.is_empty() || stays(object, instance) {
                        return Err(BAD_REQUEST);
                    }
                }
                targets.extend(instances.into_iter().map(|instance| (object, instance)));
            }
            Path::Resource(..) | Path::ResourceInstance(..) => return Err(BAD_REQUEST),
        }
        targets.retain(|(object, instance)| !stays(*object, *instance));

        // An instance of the Server object goes with that of the Security object it is paired with
        // (LwM2M Transport 1.1, section 5.2.5).
        let mut orphans = Vec::new();
        for (object, instance) in &targets {
            if *object == SECURITY
                && !view.is_bootstrap(*instance)
                && let Some(id) = view.short_server_id(SECURITY, *instance)
            {
                let mut servers = view.instances(SERVER);
                servers.retain(|server| view.short_server_id(SERVER, *server) == Some(id));
                orphans.extend(servers.into_iter().map(|server| (SERVER, server)));
            }
        }
        for (object, instance) in targets.into_iter().chain(orphans) {
            let there =
                find(objects, object).is_some_and(|object| object.instances().contains(&instance));
            self.changes.delete(object, instance, there);
        }
        Ok(())
    }

    /// A Bootstrap-Finish: checks the configuration, and gives it to the objects (LwM2M Core 1.1,
    /// sections 6.1.3.3 and 6.1.6).
    fn finish(&mut self, objects: &mut dyn Objects) -> Result<Outcome, Inconsistency> {
        // A server that is told no can go on with the changes as they were.
        let mut changes = self.changes.clone();
        self.replace_account(&mut changes, objects);
        let mut view = View {
            objects: &mut *objects,
            changes: &changes,
        };
        let accounts = view.bootstrap_accounts();
        if accounts.len() > 1 {
            return Err(Inconsistency::BootstrapServers);
        }
        let account_timeout = accounts
            .first()
            .and_then(|instance| view.seconds(*instance, ACCOUNT_TIMEOUT));
        let servers = server_accounts(&mut view)?;
        if servers.is_empty() {
            return Err(Inconsistency::NoServer);
        }
        if self.lost_access_rights && servers.len() > 1 {
            return Err(Inconsistency::AccessControl);
        }
        if stored_size(&mut view) > self.max_stored {
            return Err(Inconsistency::TooLarge);
        }
        for (id, changes) in changes.objects() {
            if !find(objects, *id).is_some_and(|object| object.accepts(changes)) {
                return Err(Inconsistency::Object(*id));
            }
        }
        for (id, changes) in changes.objects() {
            if let Some(object) = find(objects, *id) {
                object.configure(changes.clone());
            }
        }
        Ok(Outcome {
            changes,
            servers,
            account_timeout,
        })
    }

    /// Takes away the account that the bootstrap server has when it wrote another in its place:
    /// there can be only one, and no Bootstrap-Delete does it.
    fn replace_account(&self, changes: &mut Changes, objects: &mut dyn Objects) {
        let mut view = View {
            objects,
            changes: &self.changes,
        };
        let accounts = view.bootstrap_accounts();
        let untouched = self.changes.get(SECURITY, self.account).is_none();
        if untouched && accounts.len() == 2 && accounts.contains(&self.account) {
            let oscore = view.oscore(self.account);
            let there = oscore.is_some_and(|oscore| view.was_there(OSCORE, oscore));
            changes.delete(SECURITY, self.account, true);
            if let Some(oscore) = oscore {
                changes.delete(OSCORE, oscore, there);
            }
        }
    }
}

/// How long a text is in JSON at most (RFC 8259, section 7).
fn escaped_len(text: &str) -> usize {
    let len = |byte| match byte {
        0..0x20 => 6,
        b'"' | b'\\' => 2,
        _ => 1,
    };
    text.bytes().map(len).sum()
}

/// How much the objects hold of what a bootstrap server can write: see
/// [`Config::max_stored_size`](super::Config).
fn stored_size(view: &mut View<'_>) -> usize {
    let len = |value: &Value| match value {
        Value::String(text) => text.len(),
        Value::Opaque(bytes) => bytes.len(),
        _ => 0,
    };
    let mut size: usize = 0;
    for object in view.objects() {
        let resources = view.definition(object, |definition| {
            let resources = definition.configurable.then_some(definition.resources);
            resources.unwrap_or_default().to_vec()
        });
        let resources = resources.unwrap_or_default();
        if resources.is_empty() {
            continue;
        }
        for instance in view.instances(object) {
            size = size.saturating_add(INSTANCE_SIZE);
            for resource in &resources {
                size = size.saturating_add(match view.contents(object, instance, resource) {
                    Some(Contents::Single(value)) => len(&value),
                    Some(Contents::Multiple(values)) => values.values().map(len).sum(),
                    None => 0,
                });
            }
        }
    }
    size
}

/// The servers to register with, once each has the two instances that it takes.
pub(super) fn server_accounts(view: &mut View<'_>) -> Result<Vec<ServerAccount>, Inconsistency> {
    let mut servers = BTreeMap::new();
    for instance in view.instances(SERVER) {
        let id = view.short_server_id(SERVER, instance);
        let id = id.filter(|id| servers.insert(*id, instance).is_none());
        id.ok_or(Inconsistency::ShortServerId(Path::Instance(
            SERVER, instance,
        )))?;
    }
    let mut accounts: Vec<ServerAccount> = Vec::new();
    for instance in view.instances(SECURITY) {
        if view.is_bootstrap(instance) {
            continue;
        }
        let path = Path::Instance(SECURITY, instance);
        let id = view.short_server_id(SECURITY, instance);
        let id = id.filter(|id| accounts.iter().all(|other| other.short_server_id != *id));
        let id = id.ok_or(Inconsistency::ShortServerId(path))?;
        accounts.push(ServerAccount {
            short_server_id: id,
            uri: view.uri(instance).unwrap_or_default(),
            security_instance: instance,
            server_instance: servers.remove(&id).ok_or(Inconsistency::Unpaired(path))?,
        });
    }
    match servers.first_key_value() {
        Some((_, instance)) => Err(Inconsistency::Unpaired(Path::Instance(SERVER, *instance))),
        None => Ok(accounts),
    }
}
