//! What a bootstrap server does in one session. It is all kept apart from the objects until the
//! session ends well, so that one that does not leaves nothing behind.

use alloc::{collections::BTreeMap, string::String, vec::Vec};
use core::mem;

use lwm2m_core::{
    bootstrap::BOOTSTRAP_PATH,
    coap::{CoapOption, MessageClass, Packet, RequestType, ResponseType},
    data::{DataFormat, DecodeOptions, Node, Value, ValueType},
    discover::{self, Link},
    links::{self, Version},
    path::Path,
    registration::{Bindings, ProtocolVersion},
};

#[cfg(feature = "access-control")]
use super::rights;
use super::{
    Change, Changes, INSTANCE_SIZE, Inconsistency, ServerAccount, VALUE_SIZE, operate,
    view::{
        ACCESS_CONTROL, ACCOUNT_TIMEOUT, OSCORE, SECURITY, SERVER, View, find, is_open_to_bootstrap,
    },
};
#[cfg(feature = "access-control")]
use crate::access::Refused;
use crate::{
    access,
    dispatch::{self, BINDING, Dispatcher, LINK_FORMAT, Refusal, wrong},
    object::{Contents, Objects, Resource, Values},
};

/// What an instance is counted as in [`Config::max_configuration_size`](super::Config), besides
/// the payload it came in.
const WRITTEN_INSTANCE_SIZE: usize = 64;

/// Why a server cannot write more.
const NO_ROOM: &str = "the device has no room for all that it is to keep";

/// How much a bootstrap server can write: see [`Config`](super::Config).
pub(super) struct Limits {
    pub size: usize,
    pub values: usize,
    pub stored: usize,
    pub servers: usize,
    pub only_configurable: bool,
    #[cfg(feature = "access-control")]
    pub keep_rights: bool,
    /// Whether the objects have the changes before the Bootstrap-Finish is answered.
    pub applies: bool,
}

pub(super) struct Session {
    /// The instance of the Security object that the bootstrap server is in.
    account: u16,
    version: ProtocolVersion,
    /// What a Read is answered in when it does not say.
    format: DataFormat,
    changes: Changes,
    #[cfg(feature = "access-control")]
    written: rights::Written,
    /// How much was written, also what was deleted since, as
    /// [`Config::max_configuration_size`](super::Config) counts it.
    size: usize,
    max_size: usize,
    /// How much may be held at a time, here and by the objects.
    max_stored: usize,
    /// How many values may still be written.
    values_left: usize,
    max_values: usize,
    max_servers: usize,
    only_configurable: bool,
    #[cfg(feature = "access-control")]
    keep_rights: bool,
    applies: bool,
    /// Whether the server wrote access rights that this device cannot take.
    lost_access_rights: bool,
    /// The instances that the last Bootstrap-Delete of everything had to leave, as their objects are not
    /// open to a bootstrap server, though the application has not asked for that.
    left: Vec<(u16, u16)>,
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
    /// It is a Bootstrap-Finish. When it is accepted, the objects have the changes, or are to have them
    /// ([`Limits::applies`]), and the session has nothing any more.
    Finished(Result<Outcome, Inconsistency>),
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
            #[cfg(feature = "access-control")]
            changes: Changes::default().keeping_rights(limits.keep_rights),
            #[cfg(not(feature = "access-control"))]
            changes: Changes::default(),
            #[cfg(feature = "access-control")]
            written: rights::Written::default(),
            size: 0,
            max_size: limits.size,
            max_stored: limits.stored,
            values_left: limits.values,
            max_values: limits.values,
            max_servers: limits.servers,
            only_configurable: limits.only_configurable,
            #[cfg(feature = "access-control")]
            keep_rights: limits.keep_rights,
            applies: limits.applies,
            lost_access_rights: false,
            left: Vec::new(),
        }
    }

    /// Whether the objects are to get something else than they have.
    pub fn has_changes(&self) -> bool {
        !self.changes.is_empty()
    }

    /// Hears what the errors were about that requests got since the last time.
    #[cfg(feature = "access-control")]
    pub fn note_refused(&mut self, refused: Refused) {
        if refused.wrote_rights() {
            self.changes.set_opens(Some(false));
        } else if refused.may_be_about_rights() && self.changes.opens() == Some(true) {
            // It has not asked for all rights then. That does no harm to a device that is open.
            self.changes.set_opens(None);
        }
    }

    /// Does what a request asks (LwM2M Transport 1.1, table 6.4.2.-1).
    pub fn handle(&mut self, request: &Packet, objects: &mut dyn Objects) -> Answer {
        let answer = self.answer(request, objects);
        answer.unwrap_or_else(|refusal| Answer::Done(Dispatcher::refuse(refusal)))
    }

    fn answer(&mut self, request: &Packet, objects: &mut dyn Objects) -> Result<Answer, Refusal> {
        const NOT_ALLOWED: Refusal = Refusal::Code(ResponseType::MethodNotAllowed);
        let MessageClass::Request(method) = request.header.code else {
            return Err(NOT_ALLOWED);
        };
        if let Some(mut response) = links::well_known(request, String::new) {
            if response.header.code == MessageClass::Response(ResponseType::Content) {
                // What a Bootstrap-Discover of all gives.
                let changes = &self.changes;
                response = self.discover(Path::Root, &mut View { objects, changes })?;
            }
            return Ok(Answer::Done(response));
        }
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
                RequestType::Post => Err(wrong("a Bootstrap-Finish has no payload")),
                _ => Err(NOT_ALLOWED),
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
                match dispatch::number(request, CoapOption::Accept) {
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
            _ => return Err(NOT_ALLOWED),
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
        // Written one by one, as they take more memory than their text.
        let mut payload = String::new();
        let mut add = |link| {
            if !payload.is_empty() {
                payload.push(',');
            }
            payload.push_str(&discover::encode(&[link]));
            if payload.len() > self.max_size {
                return Err(ResponseType::InternalServerError);
            }
            Ok(())
        };
        add(root)?;
        for id in ids {
            let version = view.definition(id, |definition| definition.version);
            let version = version.ok_or(ResponseType::NotFound)?;
            let version = (version != Version(1, 0)).then_some(version);
            let instances = view.instances(id);
            if version.is_some() || instances.is_empty() {
                let mut link = Link::new(Path::Object(id));
                link.version = version;
                add(link)?;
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
                add(link)?;
            }
        }
        Ok(dispatch::content(LINK_FORMAT, payload.into_bytes()))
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
        let mut size: usize = 0;
        // Checked before there are more: the server may have written what it reads here.
        let mut add = |nodes: &mut Vec<Node>, path, value: Value| {
            size = size.saturating_add(escaped_len(&value));
            if nodes.len() >= self.max_values || size > self.max_size {
                return Err(ResponseType::InternalServerError);
            }
            nodes.push(Node::new(path, value));
            Ok(())
        };
        for instance in instances {
            let before = nodes.len();
            for resource in &resources {
                let path = Path::Resource(object, instance, resource.id);
                match view.contents(object, instance, resource) {
                    Some(Contents::Single(value)) => add(&mut nodes, path, value)?,
                    Some(Contents::Multiple(values)) if values.is_empty() => {
                        add(&mut nodes, path, Value::Empty)?;
                    }
                    Some(Contents::Multiple(values)) => {
                        for (id, value) in values {
                            let path = Path::ResourceInstance(object, instance, resource.id, id);
                            add(&mut nodes, path, value)?;
                        }
                    }
                    None => {}
                }
            }
            // Only TLV can say that an instance is there and empty.
            if nodes.len() == before && format == DataFormat::Tlv {
                let path = Path::Instance(object, instance);
                add(&mut nodes, path, Value::Empty)?;
            }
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
    ) -> Result<(), Refusal> {
        let too_large =
            |why: &'static str| Refusal::Because(ResponseType::RequestEntityTooLarge, why.into());
        let (object, instance, id) = match path {
            Path::Object(object) => (object, None, None),
            Path::Instance(object, instance) => (object, Some(instance), None),
            Path::Resource(object, instance, id) => (object, Some(instance), Some(id)),
            Path::Root | Path::ResourceInstance(..) => {
                return Err(wrong(
                    "only an object, an instance and a resource are written",
                ));
            }
        };
        let only_configurable = self.only_configurable;
        let mut view = View {
            objects: &mut *objects,
            changes: &self.changes,
        };
        let is_there = instance.is_some_and(|id| view.instances(object).contains(&id));
        let target =
            find(objects, object).filter(|found| is_open_to_bootstrap(*found, only_configurable));
        let Some(target) = target else {
            self.lost_access_rights |= object == ACCESS_CONTROL;
            return Err(wrong("the object is not there, or not to be configured"));
        };
        let definition = target.definition();
        let multiple = definition.multiple;
        // What the device says itself. A write of it is taken, and the value is the one that the device
        // has: State (3) of Firmware Update "is set by the LwM2M Client" (LwM2M Core 1.1.1, appendix E.6).
        let is_own = |resource: &Resource| {
            let is_fixed = definition.configurable && resource.fixed;
            !only_configurable && is_fixed && !operate::is_writable(resource)
        };
        let own: Vec<Resource> = (definition.resources.iter())
            .filter(|resource| is_own(resource))
            .copied()
            .collect();
        // What is not taken. An optional one is left out, as one that the object does not have, and a
        // write of another is refused.
        let is_left_out = |resource: &&Resource| match only_configurable {
            true => resource.fixed,
            false => !definition.configurable && !operate::is_writable(resource),
        };
        let left_out: Vec<Resource> = (definition.resources.iter())
            .filter(is_left_out)
            .copied()
            .collect();
        let resources: Vec<Resource> = (definition.resources.iter())
            .filter(|resource| resource.value_type.is_some())
            .copied()
            .collect();
        let there = target.instances();
        // An object is asked only about the instances that it has.
        let has_it = instance
            .zip(id)
            .is_some_and(|(instance, id)| there.contains(&instance) && target.has(instance, id));

        let format = dispatch::known_format(dispatch::content_format(request)?, self.version)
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
            .map_err(dispatch::undecoded)?;
        dispatch::check_times(&nodes)?;
        let values_left = self.values_left.saturating_sub(nodes.len());
        if size_of_nodes(&nodes) > self.max_stored {
            return Err(too_large(NO_ROOM));
        }
        for node in &nodes {
            if let Value::CoreLink(text) = &node.value {
                // What they are to may come later, as with an object link.
                let mut links = links::linked_instances(text, options);
                links
                    .try_for_each(|link| link.map(drop))
                    .map_err(dispatch::not_links)?;
            }
        }
        let mut written = dispatch::gather(nodes, &resources)?;
        for resource in left_out {
            let mut is_written = id == Some(resource.id);
            for values in written.values_mut() {
                let had = values.remove(&resource.id).is_some();
                is_written |= had && resource.mandatory;
            }
            if is_written {
                let why = alloc::format!("the resource {} cannot be written", resource.id);
                return Err(wrong(why));
            }
        }
        for resource in &own {
            // An instance cannot be made with what only the device can say.
            if id == Some(resource.id) && !(is_there && (has_it || resource.mandatory)) {
                return Err(wrong("the device does not have the resource"));
            }
            for values in written.values_mut() {
                values.remove(&resource.id);
            }
        }
        if let Some(instance) = instance {
            let values = written.entry(instance).or_default();
            let is_own = |id| own.iter().any(|resource| resource.id == id);
            if let Some(id) = id
                && !is_own(id)
                && values.is_empty()
            {
                let resource = resources.iter().find(|resource| resource.id == id);
                if !resource.is_some_and(|resource| resource.multiple) {
                    return Err(wrong("there is no value"));
                }
                values.insert(id, Contents::Multiple(BTreeMap::new()));
            }
        }
        let allowed = |instance: &u16| *instance != dispatch::RESERVED_ID;
        if !written.keys().all(allowed) || (!multiple && written.keys().any(|id| *id != 0)) {
            return Err(wrong("the object cannot have the instance"));
        }
        let size = written.len().saturating_mul(WRITTEN_INSTANCE_SIZE);
        let size = size.saturating_add(request.payload.len());
        let size = self.size.saturating_add(size);
        if size > self.max_size {
            return Err(too_large("too much is written"));
        }
        let held = self.changes.iter().map(|(path, change)| match change {
            // It is to go.
            _ if id.is_none() && replaces(&written, object, path) => 0,
            Change::Replace(values) | Change::Update(values) => size_of_values(values),
            Change::Delete => VALUE_SIZE,
        });
        let new = written.values().map(size_of_values);
        if held.chain(new).fold(0, usize::saturating_add) > self.max_stored {
            return Err(too_large(NO_ROOM));
        }
        #[cfg(feature = "access-control")]
        if object == ACCESS_CONTROL && rights::has_too_many(&written, &self.changes, objects) {
            return Err(too_large("too many access rights"));
        }
        self.size = size;
        self.values_left = values_left;

        #[cfg(feature = "access-control")]
        if object == ACCESS_CONTROL && self.changes.opens() == Some(true) {
            self.changes.set_opens(None);
        }
        for (instance, values) in written {
            #[cfg(feature = "access-control")]
            if object == ACCESS_CONTROL {
                self.written.note(instance, id);
                let mut whole = match id {
                    Some(_) => {
                        let changes = &self.changes;
                        rights::values(instance, &mut View { objects, changes })
                    }
                    None => Values::new(),
                };
                whole.extend(values);
                self.changes.replace(object, instance, whole);
                continue;
            }
            if id.is_some() {
                if values.is_empty() {
                    // It is of the device itself, which is not told.
                    continue;
                }
                let there = there.contains(&instance);
                self.changes.update(object, instance, values, there);
            } else {
                self.changes.replace(object, instance, values);
            }
        }
        Ok(())
    }

    /// A Bootstrap-Delete (LwM2M Core 1.1, section 6.1.7.6). The Device object, the account of the
    /// bootstrap server and what is not open to it stay when they are among others, and are
    /// refused by themselves.
    ///
    /// An object may still refuse to delete an instance, and says so only when it gets the changes: see
    /// [`Changes::give`]. What is not even asked is noted here. Both are for the Bootstrap-Finish to say.
    fn delete(&mut self, path: Path, objects: &mut dyn Objects) -> Result<(), Refusal> {
        #[cfg(feature = "access-control")]
        let accounts = rights::accounts_before(&self.changes, objects);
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
                self.left.clear();
                for object in view.objects() {
                    let instances = view.instances(object).into_iter();
                    let instances = instances.map(|instance| (object, instance));
                    let is_configurable = view.definition(object, |it| it.configurable);
                    if view.is_open_to_bootstrap(object, self.only_configurable) {
                        targets.extend(instances);
                    } else if !self.only_configurable || is_configurable == Some(true) {
                        self.left.extend(instances);
                    }
                }
                self.left.retain(|(object, id)| !stays(*object, *id));
            }
            Path::Object(object) | Path::Instance(object, _) => {
                if !view.is_open_to_bootstrap(object, self.only_configurable) {
                    return Err(wrong("the object is not there, or not to be configured"));
                }
                let mut instances = view.instances(object);
                if let Path::Instance(_, instance) = path {
                    instances.retain(|there| *there == instance);
                    if instances.is_empty() || stays(object, instance) {
                        return Err(wrong("the instance is not there, or has to stay"));
                    }
                }
                targets.extend(instances.into_iter().map(|instance| (object, instance)));
            }
            Path::Resource(..) | Path::ResourceInstance(..) => {
                return Err(wrong("only an object and an instance are deleted"));
            }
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
            #[cfg(feature = "access-control")]
            if object == ACCESS_CONTROL {
                self.written.forget(instance);
            }
            self.changes.delete(object, instance, there);
        }
        #[cfg(feature = "access-control")]
        if matches!(path, Path::Root | Path::Object(ACCESS_CONTROL))
            && find(objects, ACCESS_CONTROL).is_some_and(|object| object.definition().configurable)
        {
            self.changes.set_opens(Some(true));
        }
        #[cfg(feature = "access-control")]
        if !self.keep_rights
            && matches!(
                path,
                Path::Root | Path::Object(SECURITY) | Path::Instance(SECURITY, _)
            )
        {
            rights::unbootstrap(
                accounts,
                self.only_configurable,
                &mut self.written,
                &mut self.changes,
                objects,
            );
        }
        Ok(())
    }

    /// A Bootstrap-Finish: checks the configuration, and gives it (LwM2M Core 1.1, sections 6.1.3.3
    /// and 6.1.6).
    fn finish(&mut self, objects: &mut dyn Objects) -> Result<Outcome, Inconsistency> {
        // Not a copy, for which a small device may have no room.
        let mut changes = mem::take(&mut self.changes);
        #[cfg(feature = "access-control")]
        let opens = changes.opens();
        #[cfg_attr(not(feature = "access-control"), expect(unused_mut))]
        let mut replaced = self.replace_account(&mut changes, objects);
        #[cfg(feature = "access-control")]
        rights::clean_up(&mut changes, objects, &mut replaced);
        let checked = self.check(&changes, objects).and_then(|checked| {
            if self.applies {
                changes.apply_all(objects)?;
            }
            Ok(checked)
        });
        match checked {
            Ok((servers, account_timeout)) => Ok(Outcome {
                changes,
                servers,
                account_timeout,
            }),
            Err(inconsistency) => {
                // The server can go on with the changes as they were.
                for (object, instance, change) in replaced.into_iter().rev() {
                    changes.restore(object, instance, change);
                }
                #[cfg(feature = "access-control")]
                changes.set_opens(opens);
                self.changes = changes;
                Err(inconsistency)
            }
        }
    }

    /// Whether the objects can have the changes. Gives the servers to register with then, and how
    /// long the account of the bootstrap server may be kept.
    fn check(
        &self,
        changes: &Changes,
        objects: &mut dyn Objects,
    ) -> Result<(Vec<ServerAccount>, Option<u32>), Inconsistency> {
        let mut view = View {
            objects: &mut *objects,
            changes,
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
        if servers.len() > self.max_servers {
            return Err(Inconsistency::TooManyServers);
        }
        if self.lost_access_rights && servers.len() > 1
            || access::lacks_rights(self.version, servers.len(), &mut view)
        {
            return Err(Inconsistency::AccessControl);
        }
        if servers.len() > 1 && !access::can_have_several(&mut view) {
            return Err(Inconsistency::NeedsAccessControl);
        }
        // What a Bootstrap-Delete has to take, and nothing can.
        let mut left = self.left.iter();
        if let Some((object, _)) = left.find(|(object, id)| view.was_there(*object, *id)) {
            return Err(Inconsistency::Object(*object));
        }
        if stored_size(&mut view) > self.max_stored {
            return Err(Inconsistency::TooLarge);
        }
        if !self.takes_bindings(changes) {
            return Err(Inconsistency::Object(SERVER));
        }
        changes.check(objects)?;
        Ok((servers, account_timeout))
    }

    /// Whether a device that is reached over UDP can have each Binding that was written to the
    /// Server object. From LwM2M 1.1 on the `U` may be missing, as a client has to assume that the
    /// server supports UDP all the same (LwM2M Core 1.1, section 6.2.1.2). In LwM2M 1.0 the device
    /// would have to register with what it does not have (LwM2M 1.0.2, section 5.3.1).
    fn takes_bindings(&self, changes: &Changes) -> bool {
        let mut written = changes.of(SERVER).into_iter().flatten();
        written.all(|(_, change)| {
            let (Change::Replace(values) | Change::Update(values)) = change else {
                return true;
            };
            let Some(Contents::Single(Value::String(binding))) = values.get(&BINDING) else {
                return true;
            };
            binding.contains('U')
                || self.version != ProtocolVersion::V1_0
                    && Bindings::read(binding, self.version).is_ok()
        })
    }

    /// Takes away the account that the bootstrap server has when it wrote another in its place:
    /// there can be only one, and no Bootstrap-Delete does it. Returns what there was of these
    /// instances in `changes`.
    fn replace_account(
        &self,
        changes: &mut Changes,
        objects: &mut dyn Objects,
    ) -> Vec<(u16, u16, Option<Change>)> {
        let mut view = View { objects, changes };
        let mut replaced = Vec::new();
        let accounts = view.bootstrap_accounts();
        let untouched = view.changes.get(SECURITY, self.account).is_none();
        if untouched && accounts.len() == 2 && accounts.contains(&self.account) {
            let oscore = view.oscore(self.account);
            let there = oscore.is_some_and(|oscore| view.was_there(OSCORE, oscore));
            changes.delete(SECURITY, self.account, true);
            replaced.push((SECURITY, self.account, None));
            if let Some(oscore) = oscore {
                replaced.push((OSCORE, oscore, changes.get(OSCORE, oscore).cloned()));
                changes.delete(OSCORE, oscore, there);
            }
        }
        replaced
    }
}

/// How long the text or the bytes of a value are in JSON at most: six for one of a text (RFC 8259,
/// section 7), and four for three in Base64.
fn escaped_len(value: &Value) -> usize {
    let len = |byte| match byte {
        0..0x20 => 6,
        b'"' | b'\\' => 2,
        _ => 1,
    };
    match value {
        Value::String(text) | Value::CoreLink(text) => text.bytes().map(len).sum(),
        Value::Opaque(bytes) => bytes.len().div_ceil(3).saturating_mul(4),
        _ => 0,
    }
}

/// Whether these values of an object take the place of the instance with this path.
fn replaces(written: &BTreeMap<u16, Values>, object: u16, path: Path) -> bool {
    matches!(path, Path::Instance(of, instance) if of == object && written.contains_key(&instance))
}

/// What a value is counted as, as [`Config::max_stored_size`](super::Config) says. An instance is
/// [`INSTANCE_SIZE`] more, and so is a resource that has instances.
fn size_of_value(value: &Value) -> usize {
    let content = match value {
        Value::String(text) | Value::CoreLink(text) => text.len(),
        Value::Opaque(bytes) => bytes.len(),
        _ => 0,
    };
    content.saturating_add(VALUE_SIZE)
}

fn size_of_contents(contents: &Contents) -> usize {
    match contents {
        Contents::Single(value) => size_of_value(value),
        Contents::Multiple(values) => {
            (values.values().map(size_of_value)).fold(INSTANCE_SIZE, usize::saturating_add)
        }
    }
}

fn size_of_values(values: &Values) -> usize {
    (values.values().map(size_of_contents)).fold(INSTANCE_SIZE, usize::saturating_add)
}

/// What the values of a payload are counted as once they are put together.
fn size_of_nodes(nodes: &[Node]) -> usize {
    let mut maps = Vec::new();
    for node in nodes {
        match node.path {
            Path::Instance(_, instance) | Path::Resource(_, instance, _) => {
                maps.push((instance, None));
            }
            Path::ResourceInstance(_, instance, id, _) => {
                maps.extend([(instance, None), (instance, Some(id))]);
            }
            Path::Root | Path::Object(_) => {}
        }
    }
    maps.sort_unstable();
    maps.dedup();
    let values = nodes.iter().map(|node| size_of_value(&node.value));
    values.fold(
        maps.len().saturating_mul(INSTANCE_SIZE),
        usize::saturating_add,
    )
}

/// How much the objects hold of what a bootstrap server can write: see
/// [`Config::max_stored_size`](super::Config).
fn stored_size(view: &mut View<'_>) -> usize {
    let mut size: usize = 0;
    for object in view.objects() {
        let is_changed = view.changes.of(object).is_some();
        let resources = view.definition(object, |definition| {
            let resources = definition.resources.iter().filter(|resource| {
                match definition.configurable {
                    true => (definition.multiple || is_changed) && !resource.fixed,
                    // It limits by itself what servers can make of it.
                    false => is_changed && operate::is_writable(resource),
                }
            });
            resources.copied().collect::<Vec<_>>()
        });
        let resources = resources.unwrap_or_default();
        if resources.is_empty() {
            continue;
        }
        for instance in view.instances(object) {
            size = size.saturating_add(INSTANCE_SIZE);
            for resource in &resources {
                let held = match view.is_countable(object, instance, resource) {
                    true => {
                        (view.contents(object, instance, resource).as_ref()).map(size_of_contents)
                    }
                    false => (view.hidden_size(object, instance, resource))
                        .map(|length| length.saturating_add(VALUE_SIZE)),
                };
                size = size.saturating_add(held.unwrap_or(0));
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
