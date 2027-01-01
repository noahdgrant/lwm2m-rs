//! Does what the server's requests ask of the objects (LwM2M Core 1.1, section 6.3, and LwM2M
//! Transport 1.1, section 6.4.4).

use alloc::{
    borrow::Cow,
    boxed::Box,
    collections::{BTreeMap, BTreeSet},
    string::ToString,
    vec::Vec,
};
use core::time::Duration;

use lwm2m_core::{
    arguments::Arguments,
    attributes::{AttributeChanges, Attributes},
    coap::{
        CoapOption, MessageClass, Packet, RequestType, ResponseType,
        option_value::{OptionValueU16, OptionValueU32},
    },
    data::{DataFormat, DecodeError, DecodeOptions, EncodeError, Node, Value, ValueType},
    discover::{self, Link},
    links::{self, AlternatePath, ObjectId, ObjectLink, ObjectLinks, ParseLinksError, Version},
    observe::{self, Action},
    path::Path,
    registration::{Bindings, ProtocolVersion},
};

#[cfg(feature = "firmware-update")]
use crate::object::Piece;
use crate::{
    Config, Event,
    access::{self, Need, Origins, Permitted, Right},
    bootstrap::view::ACCESS_CONTROL,
    later::{Request, TicketId},
    object::{CanWrite, Contents, Error, Object, Objects, Operations, Resource, Values},
};

/// The objects no server gets to: Security and OSCORE.
const HIDDEN_OBJECTS: [u16; 2] = [0, 21];

/// The Server object, its Lifetime and its Binding.
const SERVER: u16 = 1;
const LIFETIME: u16 = 1;
pub(crate) const BINDING: u16 = 7;

pub(crate) const DEVICE: u16 = 3;

/// The ID nothing may have.
pub(crate) const RESERVED_ID: u16 = u16::MAX;

/// The Content-Format of CoRE Link Format.
pub(crate) const LINK_FORMAT: u16 = 40;

/// The formats a client need not support, and this one does (LwM2M Core 1.1, section 7.4).
const OPTIONAL_FORMATS: [DataFormat; 4] = [
    DataFormat::SenmlCbor,
    DataFormat::SenmlJson,
    DataFormat::Cbor,
    DataFormat::Tlv,
];

/// What a client of LwM2M 1.0 lists (LwM2M 1.0.2, section 5.3.1). That it has TLV is a matter of
/// course.
const OPTIONAL_FORMATS_1_0: [DataFormat; 1] = [DataFormat::Json];

/// What became of a request.
pub(crate) enum Outcome {
    Answered(Reply),
    /// An object has no answer yet.
    Later(Later),
}

/// The answer to a request.
pub(crate) struct Reply {
    pub(crate) response: Packet,
    /// What happened.
    pub(crate) events: Vec<Event>,
    /// What was read, if it was a Read.
    pub(crate) reading: Option<Reading>,
    /// What the response has something of.
    #[cfg_attr(
        not(feature = "access-control"),
        expect(dead_code, reason = "nothing is checked")
    )]
    pub(crate) origins: Origins,
}

impl Reply {
    fn code(code: ResponseType) -> Self {
        Self::new(response(code))
    }

    fn new(response: Packet) -> Self {
        Self {
            response,
            events: Vec::new(),
            reading: None,
            origins: Origins::default(),
        }
    }
}

/// What is read or observed.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Scope {
    One(Path),
    /// That of a composite operation: all that can be read at these paths and below them.
    Composite(BTreeSet<Path>),
}

impl Scope {
    /// The path that all of it is at or below, which its payload is for.
    pub(crate) fn base(&self) -> Path {
        match self {
            Self::One(path) => *path,
            Self::Composite(_) => Path::Root,
        }
    }

    pub(crate) fn is_composite(&self) -> bool {
        matches!(self, Self::Composite(_))
    }

    /// Whether it can have more than one resource, so that one that cannot be read does not keep the
    /// others from the server.
    pub(crate) fn can_lack_some(&self) -> bool {
        !matches!(
            self,
            Self::One(Path::Resource(..) | Path::ResourceInstance(..))
        )
    }

    /// Whether some of it is at this path, above it or below it.
    pub(crate) fn touches(&self, path: &Path) -> bool {
        let touches = |of: &Path| path.contains(of) || of.contains(path);
        match self {
            Self::One(of) => touches(of),
            Self::Composite(paths) => paths.iter().any(touches),
        }
    }

    pub(crate) fn observed(&self) -> Event {
        match self {
            Self::One(path) => Event::Observed(*path),
            Self::Composite(paths) => Event::CompositeObserved {
                paths: paths.iter().copied().collect(),
            },
        }
    }

    pub(crate) fn notified(&self, at: Duration) -> Event {
        match self {
            Self::One(path) => Event::Notified { path: *path, at },
            Self::Composite(paths) => Event::CompositeNotified {
                paths: paths.iter().copied().collect(),
                at,
            },
        }
    }

    pub(crate) fn ended(&self) -> Event {
        match self {
            Self::One(path) => Event::ObservationEnded(*path),
            Self::Composite(paths) => Event::CompositeObservationEnded {
                paths: paths.iter().copied().collect(),
            },
        }
    }
}

/// What a Read is answered with.
#[derive(Debug, PartialEq)]
pub(crate) struct Reading {
    pub(crate) scope: Scope,
    pub(crate) format: DataFormat,
    pub(crate) values: Found,
}

/// The values that were read.
#[derive(Debug, Default, PartialEq)]
pub(crate) struct Found {
    pub(crate) nodes: Vec<Node>,
    /// Whether one is left out that an object could not say now, and may later.
    pub(crate) lacks_some: bool,
}

/// The answer of an object that is still to come.
#[derive(Debug, PartialEq)]
pub(crate) struct Later {
    pub(crate) id: TicketId,
    pub(crate) then: Then,
}

/// What to do with the answer.
#[derive(Debug, PartialEq)]
pub(crate) enum Then {
    /// It is what this resource holds. Handle the request again with it.
    Read(Place),
    /// It says whether this is done.
    Conclude(Box<Done>),
}

/// An object, an instance of it and a resource.
pub(crate) type Place = (u16, u16, u16);

/// What a request came to.
#[derive(Debug, PartialEq)]
pub(crate) struct Done {
    response: Packet,
    events: Vec<Event>,
    /// The resources that a Write brings about, and were not there.
    new: Vec<Path>,
    reading: Option<Reading>,
    origins: Origins,
    /// Who asked for it, as [`Asking::server`].
    server: u16,
}

impl Done {
    fn new(response: Packet, events: Vec<Event>, server: u16) -> Self {
        Self {
            response,
            events,
            new: Vec::new(),
            reading: None,
            origins: Origins::default(),
            server,
        }
    }

    /// What this changes.
    pub(crate) fn touched(&self) -> impl Iterator<Item = Path> {
        self.events.iter().filter_map(Event::touched)
    }

    /// Whether this changes which instances there are, or who may do what.
    pub(crate) fn changes_rights(&self) -> bool {
        self.events.iter().any(|event| match event {
            Event::Created(_) | Event::Deleted(_) => true,
            Event::Written(path) => object_id(path) == Some(ACCESS_CONTROL),
            _ => false,
        })
    }

    /// Whether this creates the instance.
    pub(crate) fn creates(&self, path: Path) -> bool {
        self.events.contains(&Event::Created(path))
    }
}

/// What the objects are asked for one request.
pub(crate) struct Asking<'a> {
    pub(crate) server: u16,
    /// The ticket of the next question. There is none when no more requests may wait.
    pub(crate) next: Option<&'a mut TicketId>,
    /// What the objects answered later, if that is all there is to know. These are not asked
    /// again.
    pub(crate) read: &'a BTreeMap<Place, Result<Contents, Error>>,
    /// Whether another request that waits creates the instance.
    pub(crate) reserved: &'a dyn Fn(Path) -> bool,
    /// How many seconds a server is told to wait that wants to make or delete an instance, or write
    /// rights, while these are held.
    pub(crate) held: Option<u32>,
    /// What the objects were asked to change. They may have changed something there also when they
    /// refused, or answer later.
    pub(crate) touched: Vec<Path>,
}

impl Asking<'_> {
    /// Asks an object.
    fn ask<T, A>(
        &mut self,
        question: impl FnOnce(&mut Request<T>) -> Result<A, Error>,
    ) -> Result<A, NoAnswer> {
        let id = self.next.as_deref_mut().map(|next| {
            let id = *next;
            next.number = next.number.wrapping_add(1);
            id
        });
        let mut request = Request::new(self.server, id);
        question(&mut request).map_err(|error| match (&error, id) {
            (Error::Later, Some(id)) if !request.is_untouched() => NoAnswer::Later(id),
            _ => NoAnswer::Refused(error),
        })
    }

    fn check_held(&self) -> Result<(), Refusal> {
        self.held
            .map_or(Ok(()), |seconds| Err(Refusal::Held(seconds)))
    }

    /// Asks an object to do something, which then comes to `done`.
    fn conclude(
        &mut self,
        done: Done,
        action: impl FnOnce(&mut Request) -> Result<(), Error>,
    ) -> Answer {
        if done.changes_rights() {
            self.check_held()?;
        }
        self.touched.extend(done.touched());
        match self.ask(action) {
            Ok(()) => Ok(done),
            Err(none) => Err(none.then(Then::Conclude(Box::new(done)))),
        }
    }
}

/// Why an object does not answer.
enum NoAnswer {
    Later(TicketId),
    Refused(Error),
}

impl NoAnswer {
    /// What that does to the request. `then` is what to do with a later answer.
    fn then(self, then: Then) -> Refusal {
        match self {
            Self::Later(id) => Refusal::Later(Later { id, then }),
            Self::Refused(error) => error.into(),
        }
    }
}

/// Why a request is not done.
#[derive(Debug, PartialEq)]
pub(crate) enum Refusal {
    Later(Later),
    /// A bootstrap is under way, and the server may try again after so many seconds.
    Held(u32),
    Code(ResponseType),
    /// What is wrong, for the person who reads it (RFC 7252, section 5.5.2). It is of the request
    /// alone, or of what the server has the right to: another server may read it, too.
    Because(ResponseType, Cow<'static, str>),
}

use Refusal::Code;

/// Refuses a request that is wrong.
pub(crate) fn wrong(why: impl Into<Cow<'static, str>>) -> Refusal {
    Refusal::Because(ResponseType::BadRequest, why.into())
}

impl From<ResponseType> for Refusal {
    fn from(code: ResponseType) -> Self {
        Code(code)
    }
}

impl From<Error> for Refusal {
    fn from(error: Error) -> Self {
        Code(match error {
            Error::BadRequest => ResponseType::BadRequest,
            Error::Unauthorized => ResponseType::Unauthorized,
            Error::NotFound => ResponseType::NotFound,
            Error::NotAllowed => ResponseType::MethodNotAllowed,
            Error::Incomplete => ResponseType::RequestEntityIncomplete,
            Error::TooLarge => ResponseType::RequestEntityTooLarge,
            // Later without a ticket is an error of the object's.
            Error::Internal | Error::Later => ResponseType::InternalServerError,
            Error::Unavailable => ResponseType::ServiceUnavailable,
        })
    }
}

type Answer = Result<Done, Refusal>;

/// How a Write changes what is there.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Replace,
    /// It leaves what the request does not have.
    Partial,
}

/// Answers one server's requests, and keeps the attributes it wrote.
pub(crate) struct Dispatcher {
    root: Option<AlternatePath>,
    version: ProtocolVersion,
    /// What the application says that the device can be reached over.
    supported: Bindings,
    /// By the path they were set at. None is empty.
    attributes: BTreeMap<Path, Attributes>,
    max_attribute_paths: usize,
    max_values: usize,
    /// The shortest lifetime that a server can write, in seconds.
    shortest_lifetime: u32,
    #[cfg(feature = "access-control")]
    keep_last_rights: bool,
    /// How many times the attributes changed.
    revision: u32,
}

impl Dispatcher {
    pub(crate) fn new(
        root: Option<AlternatePath>,
        version: ProtocolVersion,
        supported: Bindings,
        config: &Config,
    ) -> Self {
        Self {
            root,
            version,
            supported,
            attributes: BTreeMap::new(),
            max_attribute_paths: config.max_attribute_paths,
            max_values: config.max_values,
            shortest_lifetime: config.shortest_lifetime,
            #[cfg(feature = "access-control")]
            keep_last_rights: config.keep_last_rights,
            revision: 0,
        }
    }

    pub(crate) fn set_supported(&mut self, supported: Bindings) {
        self.supported = supported;
    }

    pub(crate) fn version(&self) -> ProtocolVersion {
        self.version
    }

    /// Another number each time an attribute changed.
    pub(crate) fn revision(&self) -> u32 {
        self.revision
    }

    /// The attributes that apply to a path: its own, then those set above it (LwM2M Core 1.1,
    /// section 5.1.1).
    pub(crate) fn applying(&self, path: &Path) -> Attributes {
        // The longer a path below another is, the later it is.
        let set = self.attributes.range(..=*path).rev();
        let above = set.filter(|(of, _)| of.contains(path));
        above.fold(Attributes::default(), |attributes, (_, set)| {
            attributes.or(*set)
        })
    }

    /// The links of a Register.
    pub(crate) fn links(&self, objects: &mut dyn Objects) -> ObjectLinks {
        let mut links = ObjectLinks::default();
        if let Some(root) = &self.root {
            links = links.with_alternate_path(root.clone());
        }
        let formats: &[DataFormat] = match self.version {
            ProtocolVersion::V1_0 => &OPTIONAL_FORMATS_1_0,
            _ => &OPTIONAL_FORMATS,
        };
        links.content_formats = formats
            .iter()
            .map(|format| format.content_format())
            .collect();
        let mut seen = Vec::from(HIDDEN_OBJECTS);
        let mut index = 0;
        while let Some(object) = objects.get(index) {
            index += 1;
            let definition = object.definition();
            let (id, version) = (definition.id, definition.version);
            if seen.contains(&id) {
                continue;
            }
            seen.push(id);
            let instances = instances(object);
            let version = (version != Version(1, 0)).then_some(version);
            if version.is_some() || instances.is_empty() {
                let id = ObjectId::Object(id);
                links.objects.push(ObjectLink { id, version });
            }
            links.objects.extend(instances.iter().map(|instance| {
                let id = ObjectId::Instance(id, *instance);
                ObjectLink { id, version: None }
            }));
        }
        links
    }

    /// Forgets the attributes of what is not in `links`, so that a new instance with the ID of an
    /// old one does not have them.
    pub(crate) fn forget_missing(&mut self, links: &ObjectLinks) {
        self.retain_attributes(|path| match path {
            Path::Root | Path::Object(_) => true,
            path => {
                let mut listed = links.objects.iter();
                listed.any(|link| {
                    matches!(link.id, ObjectId::Instance(..)) && Path::from(link.id).contains(path)
                })
            }
        });
    }

    fn retain_attributes(&mut self, wanted: impl Fn(&Path) -> bool) {
        let before = self.attributes.len();
        self.attributes.retain(|path, _| wanted(path));
        if self.attributes.len() != before {
            self.revision = self.revision.wrapping_add(1);
        }
    }

    /// Has the objects do what a request asks. Its payload may be gone afterwards, unless the
    /// request is to be handled again.
    pub(crate) fn handle(
        &mut self,
        request: &mut Packet,
        asking: &mut Asking<'_>,
        objects: &mut dyn Objects,
    ) -> Outcome {
        let answer = self.answer(request, asking, objects);
        self.outcome(answer, objects)
    }

    fn outcome(&mut self, answer: Answer, objects: &mut dyn Objects) -> Outcome {
        match answer {
            Ok(done) => self.settle(done, objects),
            Err(Refusal::Later(later)) => Outcome::Later(later),
            Err(Refusal::Held(seconds)) => {
                // RFC 7252, section 5.9.3.4.
                let mut reply = Reply::code(ResponseType::ServiceUnavailable);
                set_max_age(&mut reply.response, seconds);
                Outcome::Answered(reply)
            }
            Err(refusal) => Outcome::Answered(Reply::new(Self::refuse(refusal))),
        }
    }

    /// The resource that the first message of a large Write is to, and where the value starts in
    /// its payload and how long it is, if the object takes it in pieces.
    #[cfg(feature = "firmware-update")]
    pub(crate) fn in_pieces(
        &self,
        request: &Packet,
        objects: &mut dyn Objects,
    ) -> Option<(Place, (usize, Option<usize>))> {
        let MessageClass::Request(RequestType::Put | RequestType::Post) = request.header.code
        else {
            return None;
        };
        let Ok(Path::Resource(object, instance, id)) = self.path(request) else {
            return None;
        };
        // The right is checked with the first piece, to which there is an answer.
        let target = Target::find(objects, object, Some(instance), Need::Nothing).ok()?;
        let resource = target.resource(id).ok()?;
        // One with a range comes whole, so that its length is checked before the object has any of it.
        let fits = resource.in_pieces
            && resource.range.is_none()
            && resource.is_writable()
            && !resource.multiple
            && resource.value_type == Some(ValueType::Opaque)
            && !HIDDEN_OBJECTS.contains(&object);
        if !fits || request.get_option(CoapOption::UriQuery).is_some() {
            return None;
        }
        let format = number(request, CoapOption::ContentFormat)?;
        let format = known_format(format, self.version)?;
        let start = format.opaque_start(id, &request.payload)?;
        Some(((object, instance, id), start))
    }

    /// Whether the object may be given the first piece of a value. It is not told of one that it
    /// may not.
    #[cfg(feature = "firmware-update")]
    pub(crate) fn takes_pieces(
        &self,
        (object, instance, _): Place,
        server: u16,
        objects: &mut dyn Objects,
    ) -> Result<(), Refusal> {
        let need = self.need_of(Right::Write, server);
        Target::find(objects, object, Some(instance), need).map(|_| ())
    }

    /// Gives an object a piece of a value, for which the server needs the right each time.
    #[cfg(feature = "firmware-update")]
    pub(crate) fn write_piece(
        &mut self,
        (object, instance, id): Place,
        piece: Piece,
        asking: &mut Asking<'_>,
        objects: &mut dyn Objects,
    ) -> Outcome {
        let done = match piece.is_last {
            true => {
                let written = Event::Written(Path::Resource(object, instance, id));
                Done::new(
                    response(ResponseType::Changed),
                    [written].into(),
                    asking.server,
                )
            }
            false => Done::new(response(ResponseType::Continue), Vec::new(), asking.server),
        };
        let need = self.need(Right::Write, asking);
        let target = Target::find(objects, object, Some(instance), need);
        let answer = target.and_then(|target| {
            asking.conclude(done, |request| {
                target.object.write_piece(instance, id, piece, request)
            })
        });
        self.outcome(answer, objects)
    }

    /// Ends a request that an object said yes to.
    pub(crate) fn settle(&mut self, mut done: Done, objects: &mut dyn Objects) -> Outcome {
        if !are_there(&done.new, objects) {
            return Outcome::Answered(Reply::code(ResponseType::InternalServerError));
        }
        #[cfg(feature = "access-control")]
        let keep_last = self.keep_last_rights;
        #[cfg(not(feature = "access-control"))]
        let keep_last = false;
        let followed = access::follow(&done.events, done.server, keep_last, objects);
        done.events.extend(followed);
        for event in &done.events {
            if let Event::Deleted(path) = event {
                self.retain_attributes(|of| !path.contains(of));
            }
        }
        Outcome::Answered(Reply {
            response: done.response,
            events: done.events,
            reading: done.reading,
            origins: done.origins,
        })
    }

    /// The answer to a request that is refused, such as by an object later.
    pub(crate) fn refuse(refusal: impl Into<Refusal>) -> Packet {
        response(match refusal.into() {
            Code(code) => code,
            Refusal::Because(code, why) => {
                let mut refused = response(code);
                refused.payload = why.into_owned().into_bytes();
                return refused;
            }
            Refusal::Held(_) => ResponseType::ServiceUnavailable,
            Refusal::Later(_) => ResponseType::InternalServerError,
        })
    }

    fn answer(
        &mut self,
        request: &mut Packet,
        asking: &mut Asking<'_>,
        objects: &mut dyn Objects,
    ) -> Answer {
        // It comes before the path, whatever that is (RFC 7252, section 5.8).
        let MessageClass::Request(method) = request.header.code else {
            return Err(Code(ResponseType::MethodNotAllowed));
        };
        let is_known = match method {
            RequestType::Get | RequestType::Put | RequestType::Post | RequestType::Delete => true,
            RequestType::Fetch | RequestType::IPatch => self.version != ProtocolVersion::V1_0,
            RequestType::Patch | RequestType::UnKnown => false,
        };
        if !is_known {
            return Err(Code(ResponseType::MethodNotAllowed));
        }
        if self.version != ProtocolVersion::V1_0 && self.is_of_all(request) {
            match method {
                RequestType::Fetch => return self.read_composite(request, asking, objects),
                RequestType::IPatch => return self.write_composite(request, asking, objects),
                _ => {}
            }
        }
        // The links of the Register, which each server has already.
        if let Some(response) = links::well_known(request, || self.links(objects).to_string()) {
            return Ok(Done::new(response, Vec::new(), asking.server));
        }
        let path = self.path(request)?;
        if let Some(object) = object_id(&path)
            && HIDDEN_OBJECTS.contains(&object)
        {
            return Err(Code(ResponseType::Unauthorized));
        }
        match method {
            RequestType::Get => match number(request, CoapOption::Accept) {
                Some(LINK_FORMAT) => self.discover(path, asking, objects),
                accept => self.read(path, accept, asking, objects),
            },
            RequestType::Put => {
                let has_format = number(request, CoapOption::ContentFormat).is_some();
                let has_query = request.get_option(CoapOption::UriQuery).is_some();
                match (has_format, has_query) {
                    (true, false) => self.write(path, Mode::Replace, request, asking, objects),
                    (false, true) => self.write_attributes(path, request, asking, objects),
                    // Neither, or no telling which.
                    _ => Err(wrong("a PUT has either a Content-Format or attributes")),
                }
            }
            RequestType::Post => self.post(path, request, asking, objects),
            RequestType::Delete => {
                let need = self.need(Right::Delete, asking);
                delete(path, need, asking, objects)
            }
            _ => Err(Code(ResponseType::MethodNotAllowed)),
        }
    }

    /// A Create, a Write or an Execute, which the target and the format tell apart (LwM2M Transport
    /// 1.1, table 6.4.4.-1).
    fn post(
        &mut self,
        path: Path,
        request: &mut Packet,
        asking: &mut Asking<'_>,
        objects: &mut dyn Objects,
    ) -> Answer {
        const NOT_ALLOWED: Refusal = Code(ResponseType::MethodNotAllowed);
        let format = number(request, CoapOption::ContentFormat);
        let has_no_format = format.is_none();
        // Nothing but a resource has its values in plain text.
        let has_arguments = has_no_format || format == Some(DataFormat::Text.content_format());
        let (object, instance, id) = match path {
            // No right is looked at (LwM2M Core 1.1, section 8.2.3).
            Path::Root => return Err(NOT_ALLOWED),
            Path::Object(_) if has_arguments => return Err(NOT_ALLOWED),
            Path::Object(object) => return self.create(object, request, asking, objects),
            Path::Instance(object, instance) => (object, instance, None),
            Path::Resource(object, instance, id)
            | Path::ResourceInstance(object, instance, id, _) => (object, instance, Some(id)),
        };
        let is_execute = match path {
            Path::Resource(_, _, id) => {
                let target = Target::find(objects, object, Some(instance), Need::Nothing)?;
                has_no_format || target.is_for_execute(id)
            }
            Path::ResourceInstance(..) => has_no_format,
            _ => has_arguments,
        };
        if !is_execute {
            return self.write(path, Mode::Partial, request, asking, objects);
        }
        // The right comes first, and then whether it can be done (LwM2M Core 1.1, sections 8.2 and
        // 8.2.2).
        let need = self.need(Right::Execute, asking);
        let target = Target::find(objects, object, Some(instance), need)?;
        if let Some(id) = id {
            target.resource(id)?;
        }
        match path {
            Path::Resource(_, _, id) if target.is_for_execute(id) => {
                if !target.object.has(instance, id) {
                    return Err(Code(ResponseType::NotFound));
                }
                let arguments = self.arguments(path, request)?;
                execute(target, instance, id, &arguments, asking)
            }
            _ => Err(NOT_ALLOWED),
        }
    }

    /// The arguments of an Execute. In LwM2M 1.0 they are plain text only (LwM2M 1.0.2, section 8.2.5).
    fn arguments(&self, resource: Path, request: &Packet) -> Result<Arguments, Refusal> {
        const TEXT: DataFormat = DataFormat::Text;
        let format = number(request, CoapOption::ContentFormat);
        let payload = &request.payload;
        let arguments = match format.map_or(Some(TEXT), DataFormat::from_content_format) {
            _ if payload.is_empty() => Some(Arguments::new()),
            Some(TEXT) => {
                let text = core::str::from_utf8(payload).ok();
                text.and_then(|text| text.parse().ok())
            }
            Some(format) if self.version != ProtocolVersion::V1_0 => {
                let root = self.root.as_ref();
                format.decode_arguments(resource, payload, root).ok()
            }
            _ => None,
        };
        arguments.ok_or(wrong("not arguments of an Execute"))
    }

    /// What it takes for the server that asks to do this.
    fn need(&self, right: Right, asking: &Asking<'_>) -> Need {
        self.need_of(right, asking.server)
    }

    fn need_of(&self, right: Right, server: u16) -> Need {
        Need::Right(right, server, self.version)
    }

    /// What the request is about, which has to be under the alternate path. One that is no path of
    /// LwM2M is not allowed, whatever is done to it (LwM2M Transport 1.1, section 6.4.4).
    fn path(&self, request: &Packet) -> Result<Path, Refusal> {
        let segments = request.get_option(CoapOption::UriPath);
        let mut segments = segments
            .into_iter()
            .flatten()
            .map(|segment| core::str::from_utf8(segment).unwrap_or("?"));
        if let Some(root) = &self.root {
            let mut root = root.as_str().split('/').skip(1);
            if !root.all(|expected| segments.next() == Some(expected)) {
                return Err(Code(ResponseType::NotFound));
            }
        }
        Path::from_segments(segments).map_err(|_| Code(ResponseType::MethodNotAllowed))
    }

    /// Whether the request is to `/`, or to the alternate path. The composite operations have the
    /// paths in the payload, and LwM2M 1.1 does not say which of the two they are sent to.
    fn is_of_all(&self, request: &Packet) -> bool {
        let segments = request.get_option(CoapOption::UriPath);
        let mut segments = segments.into_iter().flatten();
        segments.all(Vec::is_empty) || self.path(request) == Ok(Path::Root)
    }

    fn read(
        &self,
        path: Path,
        accept: Option<u16>,
        asking: &mut Asking<'_>,
        objects: &mut dyn Objects,
    ) -> Answer {
        let (target, resource) = readable(path, self.need(Right::Read, asking), objects)?;
        // The type of the one value there is.
        let single = resource.and_then(|resource| {
            let of_instance = matches!(path, Path::ResourceInstance(..));
            let single = of_instance || !resource.multiple;
            resource.value_type.filter(|_| single)
        });
        let format = self.format(accept, single)?;
        let values = read_nodes(path, target, resource, format, None, asking)?;
        let nodes = &values.nodes;
        let content = self.values(path, accept, format, nodes)?;
        let mut done = Done::new(content, Vec::new(), asking.server);
        done.origins = Origins::of(nodes);
        done.reading = Some(Reading {
            scope: Scope::One(path),
            format,
            values,
        });
        Ok(done)
    }

    /// The answer to a Read with these values.
    fn values(
        &self,
        base: Path,
        accept: Option<u16>,
        format: DataFormat,
        nodes: &[Node],
    ) -> Result<Packet, Refusal> {
        let content = self.content(base, format, nodes);
        content.map_err(|error| {
            Code(match error {
                // Such as a number that is not finite, which only some formats have.
                EncodeError::Value(_) if accept.is_some() => ResponseType::NotAcceptable,
                _ => ResponseType::InternalServerError,
            })
        })
    }

    /// Reads again what was read before in this format, for a notification. That is to be sent when
    /// something has changed (LwM2M Core 1.1, section 6.4.2), so what cannot be read is left out,
    /// unless it is all there is.
    pub(crate) fn read_again(
        &self,
        scope: &Scope,
        format: DataFormat,
        asking: &mut Asking<'_>,
        objects: &mut dyn Objects,
    ) -> Result<Found, Refusal> {
        let path = match scope {
            Scope::One(path) => *path,
            Scope::Composite(paths) => return self.read_all(paths, format, asking, objects),
        };
        let (target, resource) = readable(path, self.need(Right::Read, asking), objects)?;
        let left_out = Some(Vec::new());
        read_nodes(path, target, resource, format, left_out, asking)
    }

    /// Which instances of an object the server may read.
    pub(crate) fn readable_instances(
        &self,
        object: u16,
        server: u16,
        objects: &mut dyn Objects,
    ) -> Permitted {
        access::permitted(objects, object, self.need_of(Right::Read, server))
    }

    /// Answers a Read-Composite, and the request of an Observe-Composite or its cancellation (LwM2M
    /// Core 1.1, sections 6.3.8, 6.4.4 and 6.4.5).
    fn read_composite(
        &self,
        request: &Packet,
        asking: &mut Asking<'_>,
        objects: &mut dyn Objects,
    ) -> Answer {
        let format = composite_format(request)?;
        let paths = format.decode_paths(&request.payload, self.decode_options());
        let paths = paths.map_err(undecoded_composite)?;
        // A list in SenML has at least one record (RFC 8428, section 2).
        if paths.is_empty() {
            return Err(wrong("there are no paths"));
        }
        let paths: BTreeSet<_> = paths.into_iter().collect();
        let accept = number(request, CoapOption::Accept);
        let format = match accept {
            None => format,
            Some(accept) => senml(accept).ok_or(Code(ResponseType::NotAcceptable))?,
        };
        let values = self.read_all(&paths, format, asking, objects)?;
        let content = self.values(Path::Root, accept, format, &values.nodes)?;
        let mut done = Done::new(content, Vec::new(), asking.server);
        done.origins = Origins::of(&values.nodes);
        // A Read has no use for them, and they may be large.
        if observe::action(request) == Some(Action::Register) {
            done.reading = Some(Reading {
                scope: Scope::Composite(paths),
                format,
                values,
            });
        }
        Ok(done)
    }

    /// The values at these paths and below them, without what is not there or cannot be read (LwM2M
    /// Core 1.1, sections 6.3.8 and 8.2.2). Each is there once, however often it is asked for.
    fn read_all(
        &self,
        paths: &BTreeSet<Path>,
        format: DataFormat,
        asking: &mut Asking<'_>,
        objects: &mut dyn Objects,
    ) -> Result<Found, Refusal> {
        let mut nodes = Vec::new();
        let mut lacks_some = false;
        let is_hidden = |path| object_id(path).is_some_and(|id| HIDDEN_OBJECTS.contains(&id));
        let mut unauthorized = paths.iter().any(is_hidden);
        let mut authorized = false;
        let mut seen = Vec::from(HIDDEN_OBJECTS);
        let mut index = 0;
        while let Some(object) = objects.get(index) {
            index += 1;
            let id = object.definition().id;
            if seen.contains(&id) {
                continue;
            }
            seen.push(id);
            let need = self.need(Right::Read, asking);
            let mut target = Target::find(objects, id, None, need)?;
            let all = paths.contains(&Path::Root) || paths.contains(&Path::Object(id));
            for instance in instances(target.object) {
                let all = all || paths.contains(&Path::Instance(id, instance));
                let at = |id| Path::Resource(target.id, instance, id);
                let below = |id, of| Path::ResourceInstance(target.id, instance, id, of);
                let mut some = (paths.range(at(0)..=at(u16::MAX)))
                    .chain(paths.range(below(0, 0)..=below(u16::MAX, u16::MAX)));
                if !all && some.next().is_none() {
                    continue;
                }
                if !target.may(instance) {
                    unauthorized = true;
                    continue;
                }
                let (mut is_denied, mut is_read) = (false, false);
                for resource in target.resources.clone() {
                    let below = |of| Path::ResourceInstance(id, instance, resource.id, of);
                    let all = all || paths.contains(&Path::Resource(id, instance, resource.id));
                    let mut some = paths.range(below(0)..=below(u16::MAX));
                    let wanted = all || some.next().is_some();
                    if !wanted
                        || !resource.is_readable()
                        || !target.object.has(instance, resource.id)
                    {
                        continue;
                    }
                    let mut read = Vec::new();
                    match target.read_into(instance, &resource, asking, &mut read) {
                        Err(refusal @ (Refusal::Later(_) | Refusal::Held(_))) => {
                            return Err(refusal);
                        }
                        Err(Code(ResponseType::Unauthorized)) => is_denied = true,
                        Err(Code(code) | Refusal::Because(code, _)) => {
                            // The server could not tell from no value that too many wait.
                            if asking.next.is_none() && code == ResponseType::ServiceUnavailable {
                                return Err(Code(code));
                            }
                            lacks_some |= is_for_now(code);
                        }
                        Ok(()) => {
                            is_read = true;
                            nodes.extend(read.into_iter().filter(|node| {
                                let wanted = all || paths.contains(&node.path);
                                wanted && node.value != Value::Empty
                            }));
                        }
                    }
                }
                unauthorized |= is_denied;
                authorized |= is_read || !is_denied;
            }
        }
        // Only when there is a right to no instance of it (LwM2M Core 1.1, section 8.2.1).
        if unauthorized && !authorized {
            return Err(Code(ResponseType::Unauthorized));
        }
        // What the format cannot have would cost the server the others.
        nodes.retain(|node| {
            let alone = format.encode(node.path, None, core::slice::from_ref(node));
            alone.is_ok()
        });
        nodes.shrink_to_fit();
        Ok(Found { nodes, lacks_some })
    }

    /// Answers a Write-Composite, which is done whole or not at all (LwM2M Core 1.1, section 6.3.9).
    fn write_composite(
        &self,
        request: &mut Packet,
        asking: &mut Asking<'_>,
        objects: &mut dyn Objects,
    ) -> Answer {
        let format = composite_format(request)?;
        let mut types = BTreeMap::new();
        let mut index = 0;
        while let Some(object) = objects.get(index) {
            index += 1;
            let definition = object.definition();
            for resource in definition.resources {
                let place = (definition.id, resource.id);
                types.entry(place).or_insert(resource.value_type);
            }
        }
        let value_type = |object, id| types.get(&(object, id)).copied().flatten();
        let options = self.decode_options();
        let nodes = format.decode(Path::Root, &request.payload, options, value_type);
        let nodes = nodes.map_err(undecoded_composite)?;
        // A list in SenML has at least one record (RFC 8428, section 2).
        if nodes.is_empty() {
            return Err(wrong("there are no values"));
        }
        check_times(&nodes)?;

        let mut by_object = BTreeMap::<u16, Vec<Node>>::new();
        for node in nodes {
            let object = object_id(&node.path).ok_or(wrong(NOT_OF_A_RESOURCE))?;
            by_object.entry(object).or_default().push(node);
        }
        if HIDDEN_OBJECTS.iter().any(|id| by_object.contains_key(id)) {
            return Err(Code(ResponseType::Unauthorized));
        }
        let need = self.need(Right::Write, asking);
        let mut writes = Vec::new();
        for (object, nodes) in by_object {
            let target = Target::find(objects, object, None, need)?;
            let there = instances(target.object);
            for node in &nodes {
                let (Path::Resource(_, instance, id) | Path::ResourceInstance(_, instance, id, _)) =
                    node.path
                else {
                    return Err(wrong(NOT_OF_A_RESOURCE));
                };
                if there.binary_search(&instance).is_err() {
                    return Err(Code(ResponseType::NotFound));
                }
                if !target.may(instance) {
                    return Err(Code(ResponseType::Unauthorized));
                }
                if !target.resource(id)?.is_writable() {
                    return Err(Code(ResponseType::MethodNotAllowed));
                }
            }
            writes.push((object, gather(nodes, &target.resources)?));
        }
        let mut new = Vec::new();
        for (object, changes) in &mut writes {
            for (instance, values) in changes {
                self.check_links(values, objects)?;
                let mut target = Target::find(objects, *object, Some(*instance), need)?;
                target.merge(*instance, values, asking)?;
                new.extend(target.brought(*instance, values));
                self.check_binding((*object, *instance), values, asking.server, objects)?;
                self.check_lifetime((*object, *instance), values, asking.server, objects)?;
            }
        }
        if writes.iter().any(|(object, _)| *object == ACCESS_CONTROL) {
            asking.check_held()?;
        }
        // The values are read, and may be large.
        request.payload = Vec::new();

        // The rights to all of it are checked above. What is written may change them, which does not
        // stop it half-way.
        let need = Need::Nothing;
        let mut done = Done::new(response(ResponseType::Changed), Vec::new(), asking.server);
        let written = |object, instance| Event::Written(Path::Instance(object, instance));
        if let [(object, changes)] = writes.as_mut_slice()
            && changes.len() == 1
            && let Some((instance, values)) = changes.pop_first()
        {
            done.events.push(written(*object, instance));
            done.new = new;
            let target = Target::find(objects, *object, Some(instance), need)?;
            return asking.conclude(done, |request| {
                target.object.write(instance, values, request)
            });
        }

        // Whoever cannot tell beforehand is first: when it refuses, nothing is done yet.
        let mut untold = None;
        for (index, (object, changes)) in writes.iter().enumerate() {
            let target = Target::find(objects, *object, None, need)?;
            match target.object.can_write(changes, asking.server) {
                CanWrite::Yes => {}
                CanWrite::No(error) => return Err(error.into()),
                CanWrite::CannotTell if untold.is_none() && changes.len() == 1 => {
                    untold = Some(index);
                }
                CanWrite::CannotTell => return Err(Code(ResponseType::MethodNotAllowed)),
            }
        }
        if let Some(index) = untold {
            writes.swap(0, index);
        }
        let writes = writes.into_iter().flat_map(|(object, changes)| {
            let changes = changes.into_iter();
            changes.map(move |(instance, values)| (object, instance, values))
        });
        for (object, instance, values) in writes {
            let target = Target::find(objects, object, Some(instance), need);
            let result = target.and_then(|target| {
                let new = target.brought(instance, &values);
                let mut request = Request::new(asking.server, None);
                asking.touched.push(Path::Instance(object, instance));
                target.object.write(instance, values, &mut request)?;
                Ok(new)
            });
            // It may have said that it can, or that it did, and not have. The events tell what is
            // written.
            let is_done = match result {
                Err(refusal) if done.events.is_empty() => return Err(refusal),
                Err(_) => false,
                Ok(new) => {
                    done.events.push(written(object, instance));
                    are_there(&new, objects)
                }
            };
            if !is_done {
                done.response = response(ResponseType::InternalServerError);
                break;
            }
        }
        Ok(done)
    }

    fn decode_options(&self) -> DecodeOptions<'_> {
        DecodeOptions::default()
            .with_root(self.root.as_ref())
            .with_max_values(self.max_values)
    }

    /// The response with these values.
    pub(crate) fn content(
        &self,
        path: Path,
        format: DataFormat,
        nodes: &[Node],
    ) -> Result<Packet, EncodeError> {
        let payload = format.encode(path, self.root.as_ref(), nodes)?;
        Ok(content(format.content_format(), payload))
    }

    /// The format to answer in. `single` is the type of the value when there is exactly one.
    fn format(
        &self,
        accept: Option<u16>,
        single: Option<ValueType>,
    ) -> Result<DataFormat, Refusal> {
        let Some(accept) = accept else {
            return Ok(match single {
                Some(ValueType::Opaque) => DataFormat::Opaque,
                Some(_) => DataFormat::Text,
                None if self.version == ProtocolVersion::V1_0 => DataFormat::Tlv,
                None => DataFormat::SenmlCbor,
            });
        };
        known_format(accept, self.version)
            .filter(|format| match format {
                DataFormat::Text | DataFormat::Cbor => single.is_some(),
                DataFormat::Opaque => single == Some(ValueType::Opaque),
                _ => true,
            })
            .ok_or(Code(ResponseType::NotAcceptable))
    }

    /// Answers a Discover, which each server may do (LwM2M Core 1.1, table 8.2.-1).
    fn discover(&self, path: Path, asking: &mut Asking<'_>, objects: &mut dyn Objects) -> Answer {
        let need = Need::Nothing;
        let mut links = Vec::new();
        match path {
            Path::Root | Path::ResourceInstance(..) => {
                return Err(Code(ResponseType::MethodNotAllowed));
            }
            Path::Object(object) => {
                let mut target = Target::find(objects, object, None, need)?;
                let mut link = self.link(path);
                let version = target.object.definition().version;
                link.version = (version != Version(1, 0)).then_some(version);
                links.push(link);
                for instance in instances(target.object) {
                    self.discover_instance(&mut target, instance, asking, &mut links)?;
                }
            }
            Path::Instance(object, instance) => {
                let mut target = Target::find(objects, object, Some(instance), need)?;
                self.discover_instance(&mut target, instance, asking, &mut links)?;
            }
            Path::Resource(object, instance, id) => {
                let mut target = Target::find(objects, object, Some(instance), need)?;
                let resource = target.resource(id)?;
                if !target.object.has(instance, id) {
                    return Err(Code(ResponseType::NotFound));
                }
                let mut link = Link::new(path);
                // Of this one also those that are set above it.
                link.attributes = self.applying(&path);
                if resource.multiple {
                    let mut ids = target.resource_instances(instance, id, asking)?;
                    link.dimension = u16::try_from(ids.len()).ok();
                    links.push(link);
                    // LwM2M 1.0 has no such paths (LwM2M 1.0.2, section 5.4.2).
                    if self.version == ProtocolVersion::V1_0 {
                        ids.clear();
                    }
                    links.extend(ids.into_iter().map(|resource_instance| {
                        self.link(Path::ResourceInstance(
                            object,
                            instance,
                            id,
                            resource_instance,
                        ))
                    }));
                } else {
                    links.push(link);
                }
            }
        }
        let payload = discover::encode(&links).into_bytes();
        Ok(Done::new(
            content(LINK_FORMAT, payload),
            Vec::new(),
            asking.server,
        ))
    }

    fn discover_instance(
        &self,
        target: &mut Target<'_>,
        instance: u16,
        asking: &mut Asking<'_>,
        links: &mut Vec<Link>,
    ) -> Result<(), Refusal> {
        links.push(self.link(Path::Instance(target.id, instance)));
        for resource in target.resources.clone() {
            if !target.object.has(instance, resource.id) {
                continue;
            }
            let mut link = self.link(Path::Resource(target.id, instance, resource.id));
            if resource.multiple {
                let ids = target.resource_instances(instance, resource.id, asking)?;
                link.dimension = u16::try_from(ids.len()).ok();
            }
            links.push(link);
        }
        Ok(())
    }

    /// The link of a path, with the attributes set there.
    fn link(&self, path: Path) -> Link {
        let mut link = Link::new(path);
        link.attributes = self.attributes_of(&path);
        link
    }

    fn attributes_of(&self, path: &Path) -> Attributes {
        self.attributes.get(path).copied().unwrap_or_default()
    }

    fn write_attributes(
        &mut self,
        path: Path,
        request: &Packet,
        asking: &mut Asking<'_>,
        objects: &mut dyn Objects,
    ) -> Answer {
        let (object, instance) = match path {
            Path::Root => return Err(Code(ResponseType::MethodNotAllowed)),
            // It takes no right (LwM2M Core 1.1, section 8.2.3).
            Path::Object(object) => (object, None),
            Path::Instance(object, instance)
            | Path::Resource(object, instance, _)
            | Path::ResourceInstance(object, instance, ..) => (object, Some(instance)),
        };
        let need = self.need(Right::Read, asking);
        let mut target = Target::find(objects, object, instance, need)?;
        let mut numeric = true;
        if let Path::Resource(_, instance, id) | Path::ResourceInstance(_, instance, id, _) = path {
            let resource = target.resource(id)?;
            if !target.object.has(instance, id) {
                return Err(Code(ResponseType::NotFound));
            }
            if !resource.is_readable() {
                return Err(Code(ResponseType::MethodNotAllowed));
            }
            if let Path::ResourceInstance(.., resource_instance) = path {
                if !resource.multiple {
                    return Err(Code(ResponseType::MethodNotAllowed));
                }
                let ids = target.resource_instances(instance, id, asking)?;
                if !ids.contains(&resource_instance) {
                    return Err(Code(ResponseType::NotFound));
                }
            }
            numeric = matches!(
                resource.value_type,
                Some(ValueType::Integer | ValueType::Unsigned | ValueType::Float | ValueType::Time)
            );
        }
        let changes = AttributeChanges::read(request);
        let changes = changes.map_err(|error| wrong(error.to_string()))?;
        // The thresholds are for numbers, and what is not one is as an object is here.
        let level = if numeric { path } else { Path::Object(object) };
        if !changes.allowed_at(&level) {
            return Err(wrong("the path cannot have one of the attributes"));
        }

        self.revision = self.revision.wrapping_add(1);
        let mut attributes = self.attributes_of(&path);
        attributes.apply(&changes);
        if attributes == Attributes::default() {
            self.attributes.remove(&path);
        } else if self.attributes.len() < self.max_attribute_paths
            || self.attributes.contains_key(&path)
        {
            self.attributes.insert(path, attributes);
        } else {
            let why = "too many paths have attributes".into();
            return Err(Refusal::Because(ResponseType::InternalServerError, why));
        }
        Ok(Done::new(
            response(ResponseType::Changed),
            Vec::new(),
            asking.server,
        ))
    }

    fn write(
        &self,
        path: Path,
        mode: Mode,
        request: &mut Packet,
        asking: &mut Asking<'_>,
        objects: &mut dyn Objects,
    ) -> Answer {
        let (object, instance, id) = match path {
            Path::Root | Path::Object(_) => return Err(Code(ResponseType::MethodNotAllowed)),
            Path::Instance(object, instance) => (object, instance, None),
            Path::Resource(object, instance, id)
            | Path::ResourceInstance(object, instance, id, _) => (object, instance, Some(id)),
        };
        let need = self.need(Right::Write, asking);
        let mut target = Target::find(objects, object, Some(instance), need)?;
        if let Some(id) = id {
            let resource = target.resource(id)?;
            let of_instance = matches!(path, Path::ResourceInstance(..));
            if !resource.is_writable() || (of_instance && !resource.multiple) {
                return Err(Code(ResponseType::MethodNotAllowed));
            }
        }
        let nodes = self.decode(path, true, request, &target.resources)?;
        let mut values = match gather(nodes, &target.resources)?.pop_first() {
            Some((_, values)) => values,
            None => Values::new(),
        };
        if let Some(id) = id
            && values.is_empty()
        {
            // An empty payload is a resource with no instances, or else not a value.
            let multiple = target.resource(id)?.multiple && matches!(path, Path::Resource(..));
            if !multiple {
                return Err(wrong("there is no value"));
            }
            values.insert(id, Contents::Multiple(BTreeMap::new()));
        }
        for id in values.keys() {
            if !target.resource(*id)?.is_writable() {
                return Err(Code(ResponseType::MethodNotAllowed));
            }
        }
        if let Path::ResourceInstance(_, instance, id, resource_instance) = path {
            let ids = target.resource_instances(instance, id, asking)?;
            if !ids.contains(&resource_instance) {
                return Err(Code(ResponseType::NotFound));
            }
        }
        self.check_links(&values, objects)?;
        if mode == Mode::Partial || matches!(path, Path::ResourceInstance(..)) {
            let mut target = Target::find(objects, object, Some(instance), need)?;
            target.merge(instance, &mut values, asking)?;
        }
        self.check_binding((object, instance), &values, asking.server, objects)?;
        self.check_lifetime((object, instance), &values, asking.server, objects)?;
        // The values are read, and may be large.
        request.payload = Vec::new();

        let target = Target::find(objects, object, Some(instance), need)?;
        let mut done = Done::new(
            response(ResponseType::Changed),
            [Event::Written(path)].into(),
            asking.server,
        );
        done.new = target.brought(instance, &values);
        if id.is_none() && mode == Mode::Replace {
            asking.conclude(done, |request| {
                target.object.replace(instance, values, request)
            })
        } else if values.is_empty() {
            Ok(done)
        } else {
            asking.conclude(done, |request| {
                target.object.write(instance, values, request)
            })
        }
    }

    fn create(
        &self,
        object: u16,
        request: &mut Packet,
        asking: &mut Asking<'_>,
        objects: &mut dyn Objects,
    ) -> Answer {
        let need = self.need(Right::Create, asking);
        let mut target = Target::find(objects, object, None, need)?;
        // The client gives the others their values, and ignores what the payload has for them
        // whatever it is (LwM2M Core 1.1.1, section 8.2.3).
        target.resources.retain(Resource::is_writable);
        let there = instances(target.object);
        let taken = |id: u16| {
            there.binary_search(&id).is_ok() || (asking.reserved)(Path::Instance(object, id))
        };
        let multiple = target.object.definition().multiple;
        let free = (0..RESERVED_ID).find(|id| !taken(*id));
        let free = free.ok_or(wrong("there is no ID for another instance"))?;

        let path = Path::Object(object);
        let decoded = self.decode(path, true, request, &target.resources);
        // Whether the client chooses the ID, and has to say which.
        let (nodes, assigned) = match decoded {
            Ok(nodes) if nodes.is_empty() => (nodes, true),
            Ok(nodes) => (nodes, false),
            Err(DecodeFailure::NoInstance) => {
                let path = Path::Instance(object, free);
                (self.decode(path, false, request, &target.resources)?, true)
            }
            Err(failure) => return Err(failure.into()),
        };
        let mut new = gather(nodes, &target.resources)?;
        if assigned {
            new.entry(free).or_default();
        }
        for (instance, values) in &mut new {
            // The one that it can have is there, so it is no target for a Create (LwM2M Transport
            // 1.1.1, table 6.7.-3). An ID that is there is a bad request (LwM2M Core 1.1.1, section
            // 8.2.3).
            if !multiple && !there.is_empty() && !taken(*instance) {
                return Err(Code(ResponseType::MethodNotAllowed));
            }
            if taken(*instance) || !(multiple || *instance == 0) {
                return Err(wrong("the instance is there, or the object cannot have it"));
            }
            let missing = target
                .resources
                .iter()
                .find(|resource| resource.mandatory && !values.contains_key(&resource.id));
            if let Some(Resource { id, .. }) = missing {
                let why = alloc::format!("the mandatory resource {id} is missing");
                return Err(wrong(why));
            }
        }
        for values in new.values() {
            self.check_links(values, objects)?;
        }
        if !access::has_room(objects, new.len()) {
            return Err(Code(ResponseType::InternalServerError));
        }

        let mut created = response(ResponseType::Created);
        // Where it is (RFC 7252, section 5.8.2). There is no way to say that of several.
        if let [instance] = *new.keys().copied().collect::<Vec<_>>() {
            let root = self.root.as_ref().map_or("", AlternatePath::as_str);
            let root = root.split('/').skip(1).map(Into::into);
            let ids = [object, instance].map(|id| alloc::format!("{id}"));
            for segment in root.chain(ids) {
                created.add_option(CoapOption::LocationPath, segment.into_bytes());
            }
        }
        let events = new.keys();
        let events = events.map(|instance| Event::Created(Path::Instance(object, *instance)));
        let done = Done::new(created, events.collect(), asking.server);
        // The values are read, and may be large.
        request.payload = Vec::new();
        let target = Target::find(objects, object, None, need)?;
        asking.conclude(done, |request| target.object.create(new, request))
    }

    /// Refuses a Binding of the Server object that is not one the LwM2M version has, and in LwM2M 1.0
    /// one that the device does not support. The one that is there may always be written back.
    ///
    /// In LwM2M 1.0 the device is reached over all that it says, and registers with it (LwM2M 1.0.2,
    /// sections 5.3.1 and 5.3.1.1). Later it is what the server supports, which UDP always counts as,
    /// and the registration stays as it is (LwM2M Core 1.1, section 6.2.1.2).
    fn check_binding(
        &self,
        (object, instance): (u16, u16),
        values: &Values,
        server: u16,
        objects: &mut dyn Objects,
    ) -> Result<(), Refusal> {
        let Some(Contents::Single(Value::String(text))) = values.get(&BINDING) else {
            return Ok(());
        };
        if object != SERVER {
            return Ok(());
        }
        let is_usable = Bindings::read(text, self.version).is_ok_and(|(new, _)| {
            self.version != ProtocolVersion::V1_0 || common(new, self.supported) == Some(new)
        });
        if is_usable {
            return Ok(());
        }
        let target = Target::find(objects, SERVER, Some(instance), Need::Nothing)?;
        let mut request = Request::new(server, None);
        match target.object.read(instance, BINDING, &mut request) {
            Ok(Contents::Single(Value::String(held))) if held == *text => Ok(()),
            _ => Err(wrong("the device cannot have this binding")),
        }
    }

    /// Refuses a Lifetime of the Server object that is shorter than the application wants
    /// ([`Config::shortest_lifetime`]). The one that is there may always be written back.
    fn check_lifetime(
        &self,
        (object, instance): (u16, u16),
        values: &Values,
        server: u16,
        objects: &mut dyn Objects,
    ) -> Result<(), Refusal> {
        let Some(Contents::Single(Value::Integer(seconds))) = values.get(&LIFETIME) else {
            return Ok(());
        };
        if object != SERVER || !(1..self.shortest_lifetime.into()).contains(seconds) {
            return Ok(());
        }
        let target = Target::find(objects, SERVER, Some(instance), Need::Nothing)?;
        let mut request = Request::new(server, None);
        match target.object.read(instance, LIFETIME, &mut request) {
            Ok(Contents::Single(Value::Integer(held))) if held == *seconds => Ok(()),
            _ => Err(wrong("the lifetime is shorter than the device takes")),
        }
    }

    /// Checks that object links are to what is there, or to nothing (LwM2M Core 1.1, section
    /// 6.3.3), and so are those of a Corelnk that are to an instance (appendix C, table C.-2). The
    /// others that it has may be to anything.
    ///
    /// It is for what a server writes, before what the object holds beside it is added.
    fn check_links(&self, values: &Values, objects: &mut dyn Objects) -> Result<(), Refusal> {
        let values = values.values().flat_map(|contents| {
            let (single, multiple) = match contents {
                Contents::Single(value) => (Some(value), None),
                Contents::Multiple(values) => (None, Some(values.values())),
            };
            single.into_iter().chain(multiple.into_iter().flatten())
        });
        for value in values {
            match value {
                Value::ObjectLink(object, instance) => check_link((*object, *instance), objects)?,
                Value::CoreLink(text) => {
                    for link in links::linked_instances(text, self.decode_options()) {
                        check_link(link.map_err(not_links)?, objects)?;
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Reads the values in the request. They are not `numbered` when it leaves the choice of the
    /// instance, which `base` then is, to the client.
    fn decode(
        &self,
        base: Path,
        numbered: bool,
        request: &Packet,
        resources: &[Resource],
    ) -> Result<Vec<Node>, DecodeFailure> {
        let format = content_format(request).map_err(DecodeFailure::Refused)?;
        let unsupported = Code(ResponseType::UnsupportedContentFormat);
        let format = known_format(format, self.version);
        let format = format.ok_or(DecodeFailure::Refused(unsupported))?;
        let value_type = |_, id| {
            let resource = resources.iter().find(|resource| resource.id == id)?;
            resource.value_type
        };
        let payload = &request.payload;
        let options = self.decode_options();
        let nodes = if numbered {
            format.decode(base, payload, options, value_type)
        } else {
            format.decode_unnumbered(base, payload, options, value_type)
        };
        let nodes = nodes.map_err(|error| match error {
            DecodeError::NoInstance => DecodeFailure::NoInstance,
            error => DecodeFailure::Refused(undecoded(error)),
        })?;
        let is_known = |node: &&Node| match node.path {
            Path::Resource(_, _, id) | Path::ResourceInstance(_, _, id, _) => {
                resources.iter().any(|resource| resource.id == id)
            }
            _ => true,
        };
        check_times(nodes.iter().filter(is_known)).map_err(DecodeFailure::Refused)?;
        Ok(nodes)
    }
}

/// Refuses values that a request changes at a time that may be to come, as nothing here waits (RFC
/// 8428, section 4.9).
///
/// A time above 0 is one after now, or one since the Unix epoch (section 4.5.3). The latter may have
/// passed, but a client need not have a clock to tell.
pub(crate) fn check_times<'a>(nodes: impl IntoIterator<Item = &'a Node>) -> Result<(), Refusal> {
    match nodes.into_iter().any(|node| node.time > Some(0.0)) {
        true => Err(wrong("a value is for a time to come")),
        false => Ok(()),
    }
}

/// Why a value or a path is not one that a composite operation can have.
const NOT_OF_A_RESOURCE: &str = "a value is not of a resource or its instance";

/// The answer to a payload that cannot be read.
pub(crate) fn undecoded(error: DecodeError) -> Refusal {
    let code = match error {
        // RFC 7252, section 5.9.2.9. The size it may have is not one in bytes.
        DecodeError::TooManyValues => ResponseType::RequestEntityTooLarge,
        _ => ResponseType::BadRequest,
    };
    Refusal::Because(code, error.to_string().into())
}

/// The same before the rights are looked at. It does not say what type a resource has.
fn undecoded_composite(error: DecodeError) -> Refusal {
    match error {
        DecodeError::Value(_) => wrong("a value cannot be read"),
        error => undecoded(error),
    }
}

/// The answer to a Corelnk that cannot be read.
pub(crate) fn not_links(error: ParseLinksError) -> Refusal {
    let code = match error {
        ParseLinksError::TooManyLinks => ResponseType::RequestEntityTooLarge,
        _ => ResponseType::BadRequest,
    };
    Refusal::Because(code, error.to_string().into())
}

/// Checks that a link to an instance is to one that is there, to an object that is, or to nothing.
fn check_link(link: (u16, u16), objects: &mut dyn Objects) -> Result<(), Refusal> {
    let (object, instance) = match link {
        (RESERVED_ID, RESERVED_ID) => return Ok(()),
        (object, RESERVED_ID) => (object, None),
        (object, instance) => (object, Some(instance)),
    };
    Target::find(objects, object, instance, Need::Nothing)
        .map(|_| ())
        .map_err(|_| wrong("an object link cannot be used"))
}

/// The number of the format of the payload, which has to be there.
pub(crate) fn content_format(request: &Packet) -> Result<u16, Refusal> {
    let format = number(request, CoapOption::ContentFormat);
    format.ok_or(wrong("there is no Content-Format"))
}

/// The format of the payload of a composite operation (LwM2M Transport 1.1, tables 6.4.4.-1 and
/// 6.4.5.-1).
fn composite_format(request: &Packet) -> Result<DataFormat, Refusal> {
    senml(content_format(request)?).ok_or(Code(ResponseType::UnsupportedContentFormat))
}

/// The format with this number, if composite operations have it.
fn senml(number: u16) -> Option<DataFormat> {
    DataFormat::from_content_format(number)
        .filter(|format| matches!(format, DataFormat::SenmlJson | DataFormat::SenmlCbor))
}

enum DecodeFailure {
    /// The values are of an instance that the payload does not say the ID of.
    NoInstance,
    Refused(Refusal),
}

impl From<DecodeFailure> for Refusal {
    fn from(failure: DecodeFailure) -> Self {
        match failure {
            DecodeFailure::NoInstance => undecoded(DecodeError::NoInstance),
            DecodeFailure::Refused(refusal) => refusal,
        }
    }
}

/// The bindings that are in both, if there is one.
pub(crate) fn common(one: Bindings, other: Bindings) -> Option<Bindings> {
    let mut common = one;
    common.udp &= other.udp;
    common.tcp &= other.tcp;
    common.sms &= other.sms;
    common.non_ip &= other.non_ip;
    (common.udp || common.tcp || common.sms || common.non_ip).then_some(common)
}

/// An object that a request is about.
struct Target<'a> {
    id: u16,
    object: &'a mut dyn Object,
    resources: Vec<Resource>,
    /// See [`access::permitted`].
    permitted: Permitted,
}

impl<'a> Target<'a> {
    /// The object with this ID, which has to have the instance, and the server the right to it.
    ///
    /// Without an instance the right to create is checked. Any other is not, as an object may have
    /// instances that the server has it to: only do what [`may`](Self::may) allows then.
    fn find(
        objects: &'a mut dyn Objects,
        id: u16,
        instance: Option<u16>,
        need: Need,
    ) -> Result<Self, Refusal> {
        const NOT_FOUND: Refusal = Code(ResponseType::NotFound);
        let permitted = access::permitted(objects, id, need);
        let mut index = 0;
        while objects.get(index).ok_or(NOT_FOUND)?.definition().id != id {
            index += 1;
        }
        let object = objects.get(index).ok_or(NOT_FOUND)?;
        if instance.is_some_and(|instance| !object.instances().contains(&instance)) {
            return Err(NOT_FOUND);
        }
        let resources = object.definition().resources.to_vec();
        let target = Self {
            id,
            object,
            resources,
            permitted,
        };
        let is_allowed = match (instance, need) {
            (Some(instance), _) => target.may(instance),
            (None, Need::Right(Right::Create, ..)) => target.permitted.is_all(),
            (None, _) => true,
        };
        is_allowed
            .then_some(target)
            .ok_or(Code(ResponseType::Unauthorized))
    }

    /// Whether the server has the right to the instance that the target was asked for with.
    fn may(&self, instance: u16) -> bool {
        self.permitted.has(instance)
    }

    fn resource(&self, id: u16) -> Result<Resource, Refusal> {
        let mut resources = self.resources.iter();
        let resource = resources.find(|resource| resource.id == id);
        resource.copied().ok_or(Code(ResponseType::NotFound))
    }

    fn is_for_execute(&self, id: u16) -> bool {
        let resource = self.resource(id);
        resource.is_ok_and(|resource| resource.operations == Operations::Execute)
    }

    /// Reads the resources of an instance that can be read and are there. One that is refused goes
    /// to `left_out`, and without that ends it.
    fn read_instance(
        &mut self,
        instance: u16,
        asking: &mut Asking<'_>,
        nodes: &mut Vec<Node>,
        left_out: &mut Option<Vec<ResponseType>>,
    ) -> Result<(), Refusal> {
        let before = nodes.len();
        for resource in self.resources.clone() {
            if resource.is_readable() && self.object.has(instance, resource.id) {
                match (
                    self.read_into(instance, &resource, asking, nodes),
                    &mut *left_out,
                ) {
                    (Err(Code(ResponseType::NotFound)), _) => {}
                    (Err(Code(code)), Some(left_out)) => left_out.push(code),
                    (result, _) => result?,
                }
            }
        }
        if nodes.len() == before {
            let path = Path::Instance(self.id, instance);
            nodes.push(Node::new(path, Value::Empty));
        }
        Ok(())
    }

    fn read_into(
        &mut self,
        instance: u16,
        resource: &Resource,
        asking: &mut Asking<'_>,
        nodes: &mut Vec<Node>,
    ) -> Result<(), Refusal> {
        let path = Path::Resource(self.id, instance, resource.id);
        match self.contents(instance, resource, asking)? {
            Contents::Single(value) => nodes.push(Node::new(path, value)),
            Contents::Multiple(values) if values.is_empty() => {
                nodes.push(Node::new(path, Value::Empty));
            }
            Contents::Multiple(values) => nodes.extend(values.into_iter().map(|(id, value)| {
                let path = Path::ResourceInstance(self.id, instance, resource.id, id);
                Node::new(path, value)
            })),
        }
        Ok(())
    }

    fn contents(
        &mut self,
        instance: u16,
        resource: &Resource,
        asking: &mut Asking<'_>,
    ) -> Result<Contents, Refusal> {
        let of = (self.id, instance, resource.id);
        let contents = match asking.read.get(&of) {
            Some(answered) => answered.clone()?,
            None => {
                let object = &mut self.object;
                let read = asking.ask(|request| object.read(instance, resource.id, request));
                read.map_err(|none| none.then(Then::Read(of)))?
            }
        };
        let fitting = resource.fit(contents);
        fitting.ok_or(Code(ResponseType::InternalServerError))
    }

    /// The IDs of the instances of a resource, which has none when it is not found.
    fn resource_instances(
        &mut self,
        instance: u16,
        id: u16,
        asking: &mut Asking<'_>,
    ) -> Result<Vec<u16>, Refusal> {
        let ids = match asking.read.get(&(self.id, instance, id)) {
            Some(Ok(Contents::Multiple(values))) => Ok(values.keys().copied().collect()),
            Some(Ok(Contents::Single(_))) => Ok(Vec::new()),
            Some(Err(error)) => Err(error.clone().into()),
            None => {
                let object = &mut self.object;
                let ids = asking.ask(|request| object.resource_instances(instance, id, request));
                ids.map_err(|none| none.then(Then::Read((self.id, instance, id))))
            }
        };
        match ids {
            Err(Code(ResponseType::NotFound)) => Ok(Vec::new()),
            ids => ids,
        }
    }

    /// The resources that these values bring about, and are not there.
    fn brought(&self, instance: u16, values: &Values) -> Vec<Path> {
        let new = values.iter().filter(|(id, contents)| {
            let nothing = matches!(contents, Contents::Multiple(values) if values.is_empty());
            !nothing && !self.object.has(instance, **id)
        });
        new.map(|(id, _)| Path::Resource(self.id, instance, *id))
            .collect()
    }

    /// Adds to the multiple-instance resources what they hold and `values` does not replace.
    fn merge(
        &mut self,
        instance: u16,
        values: &mut Values,
        asking: &mut Asking<'_>,
    ) -> Result<(), Refusal> {
        for (id, contents) in values {
            let Contents::Multiple(new) = contents else {
                continue;
            };
            let resource = self.resource(*id)?;
            if !self.object.has(instance, *id) {
                continue;
            }
            let held = match self.contents(instance, &resource, asking) {
                Err(Code(ResponseType::NotFound)) => continue,
                held => held?,
            };
            if let Contents::Multiple(mut held) = held {
                held.append(new);
                *new = held;
            }
        }
        Ok(())
    }
}

/// The object to read this of, and the resource when it is about one, if it can be read.
fn readable(
    path: Path,
    need: Need,
    objects: &mut dyn Objects,
) -> Result<(Target<'_>, Option<Resource>), Refusal> {
    let (object, instance) = match path {
        Path::Root => return Err(Code(ResponseType::MethodNotAllowed)),
        Path::Object(object) => (object, None),
        Path::Instance(object, instance)
        | Path::Resource(object, instance, _)
        | Path::ResourceInstance(object, instance, ..) => (object, Some(instance)),
    };
    let target = Target::find(objects, object, instance, need)?;
    let (Path::Resource(_, instance, id) | Path::ResourceInstance(_, instance, id, _)) = path
    else {
        return Ok((target, None));
    };
    let resource = target.resource(id)?;
    let of_instance = matches!(path, Path::ResourceInstance(..));
    if !resource.is_readable() || (of_instance && !resource.multiple) {
        return Err(Code(ResponseType::MethodNotAllowed));
    }
    if !target.object.has(instance, id) {
        return Err(Code(ResponseType::NotFound));
    }
    Ok((target, Some(resource)))
}

/// The value as the format has it, if the server may be sent it: it is of a resource that can be
/// read, of an instance that the server knows of from the links it has, and may read (LwM2M Core 1.1,
/// section 6.4.6).
pub(crate) fn reportable(
    node: &Node,
    server: u16,
    (known, version): (&ObjectLinks, ProtocolVersion),
    objects: &mut dyn Objects,
) -> Option<Node> {
    let (Path::Resource(object, instance, id) | Path::ResourceInstance(object, instance, id, _)) =
        node.path
    else {
        return None;
    };
    let registered = ObjectId::Instance(object, instance);
    if !known.objects.iter().any(|link| link.id == registered) {
        return None;
    }
    let need = Need::Right(Right::Read, server, version);
    let target = Target::find(objects, object, Some(instance), need).ok()?;
    let resource = target.resource(id).ok().filter(Resource::is_readable)?;
    let value = node.value.clone();
    let contents = match node.path {
        Path::ResourceInstance(.., id) => Contents::Multiple([(id, value)].into()),
        _ => Contents::Single(value),
    };
    let value = match resource.fit(contents)? {
        Contents::Single(value) => value,
        Contents::Multiple(values) => values.into_values().next()?,
    };
    let fitting = Node::new(node.path, value);
    Some(match node.time {
        Some(time) => fitting.with_time(time),
        None => fitting,
    })
}

/// The values at a path that is [`readable`], as the format has them.
fn read_nodes(
    path: Path,
    mut target: Target<'_>,
    resource: Option<Resource>,
    format: DataFormat,
    mut left_out: Option<Vec<ResponseType>>,
    asking: &mut Asking<'_>,
) -> Result<Found, Refusal> {
    let mut nodes = Vec::new();
    match (path, resource) {
        (Path::Resource(_, instance, _), Some(resource)) => {
            target.read_into(instance, &resource, asking, &mut nodes)?;
        }
        (Path::ResourceInstance(_, instance, ..), Some(resource)) => {
            target.read_into(instance, &resource, asking, &mut nodes)?;
            nodes.retain(|node| node.path == path);
            if nodes.is_empty() {
                return Err(Code(ResponseType::NotFound));
            }
        }
        (Path::Instance(_, instance), _) => {
            target.read_instance(instance, asking, &mut nodes, &mut left_out)?;
        }
        _ => {
            let mut instances = instances(target.object);
            instances.retain(|instance| target.may(*instance));
            for instance in instances {
                target.read_instance(instance, asking, &mut nodes, &mut left_out)?;
            }
            // The others have no way to say that an instance is there and empty.
            if format != DataFormat::Tlv {
                nodes.retain(|node| !matches!(node.path, Path::Instance(..)));
            }
        }
    }
    let left_out = left_out.unwrap_or_default();
    // One that may be there later is why, if there is one.
    let reason = left_out.iter().max_by_key(|code| is_for_now(**code));
    let has_none = |nodes: &[Node]| {
        let mut paths = nodes.iter().map(|node| node.path);
        paths.all(|path| matches!(path, Path::Instance(..)))
    };
    match reason {
        Some(code) if has_none(&nodes) => Err(Code(*code)),
        reason => Ok(Found {
            nodes,
            lacks_some: reason.is_some_and(|code| is_for_now(*code)),
        }),
    }
}

/// Whether what an object refuses with this may be there later.
pub(crate) fn is_for_now(code: ResponseType) -> bool {
    u8::from(MessageClass::Response(code)) >> 5 == 5
}

/// Whether the instances have these resources.
fn are_there(resources: &[Path], objects: &mut dyn Objects) -> bool {
    resources.iter().all(|path| match *path {
        Path::Resource(object, instance, id) => {
            let target = Target::find(objects, object, Some(instance), Need::Nothing);
            // The instance may be gone since.
            target.map_or(true, |target| target.object.has(instance, id))
        }
        _ => true,
    })
}

fn delete(path: Path, need: Need, asking: &mut Asking<'_>, objects: &mut dyn Objects) -> Answer {
    // The Device object has to stay (LwM2M Core 1.1, section 6.3.7).
    let Path::Instance(object, instance) = path else {
        return Err(Code(ResponseType::MethodNotAllowed));
    };
    let target = Target::find(objects, object, Some(instance), need)?;
    if object == DEVICE {
        return Err(Code(ResponseType::MethodNotAllowed));
    }
    let events = [Event::Deleted(path)].into();
    let done = Done::new(response(ResponseType::Deleted), events, asking.server);
    asking.conclude(done, |request| target.object.delete(instance, request))
}

fn execute(
    target: Target<'_>,
    instance: u16,
    id: u16,
    arguments: &Arguments,
    asking: &mut Asking<'_>,
) -> Answer {
    let path = Path::Resource(target.id, instance, id);
    let events = [Event::Executed(path)].into();
    let done = Done::new(response(ResponseType::Changed), events, asking.server);
    asking.conclude(done, |request| {
        target.object.execute(instance, id, arguments, request)
    })
}

/// The IDs of an object's instances, each once and in order.
pub(crate) fn instances(object: &dyn Object) -> Vec<u16> {
    let mut instances = object.instances();
    instances.sort_unstable();
    instances.dedup();
    instances
}

/// Puts the values of a payload together, by instance and resource, without those of resources
/// the object does not have (LwM2M Core 1.1, section 6.3.3). One that is out
/// of its range is refused.
pub(crate) fn gather(
    nodes: Vec<Node>,
    resources: &[Resource],
) -> Result<BTreeMap<u16, Values>, Refusal> {
    let mut instances = BTreeMap::<u16, Values>::new();
    for node in nodes {
        let (instance, id, resource_instance) = match node.path {
            Path::Instance(_, instance) => {
                instances.entry(instance).or_default();
                continue;
            }
            Path::Resource(_, instance, id) => (instance, id, None),
            Path::ResourceInstance(_, instance, id, of) => (instance, id, Some(of)),
            Path::Root | Path::Object(_) => return Err(wrong(NOT_OF_A_RESOURCE)),
        };
        let values = instances.entry(instance).or_default();
        let Some(resource) = resources.iter().find(|resource| resource.id == id) else {
            continue;
        };
        if !resource.allows(&node.value) {
            let why = alloc::format!("a value of the resource {id} is out of its range");
            return Err(wrong(why));
        }
        let added = match (resource_instance, node.value) {
            // It may come beside values, which it takes nothing from.
            (None, Value::Empty) if resource.multiple => {
                values
                    .entry(id)
                    .or_insert_with(|| Contents::Multiple(BTreeMap::new()));
                true
            }
            (None, value) if !resource.multiple && value != Value::Empty => {
                values.insert(id, Contents::Single(value)).is_none()
            }
            (Some(of), value) if resource.multiple => values
                .entry(id)
                .or_insert_with(|| Contents::Multiple(BTreeMap::new()))
                .add(of, value)
                .is_some(),
            _ => false,
        };
        // It is there twice, or is multiple and should not be, or the other way round.
        if !added {
            let why = alloc::format!("the resource {id} is there twice, or not as it is defined");
            return Err(wrong(why));
        }
    }
    Ok(instances)
}

/// The value of an option that is a number of up to two bytes, as every one that gets here is.
pub(crate) fn number(request: &Packet, option: CoapOption) -> Option<u16> {
    let value = request.get_first_option_as::<OptionValueU16>(option)?;
    value.ok().map(|value| value.0)
}

pub(crate) fn object_id(path: &Path) -> Option<u16> {
    match *path {
        Path::Root => None,
        Path::Object(object)
        | Path::Instance(object, _)
        | Path::Resource(object, ..)
        | Path::ResourceInstance(object, ..) => Some(object),
    }
}

/// The format with this number, if a client of this version may use it. From LwM2M 1.1 on it must
/// not use the JSON of 1.0 (LwM2M Core 1.1, section 7.4.5).
pub(crate) fn known_format(number: u16, version: ProtocolVersion) -> Option<DataFormat> {
    DataFormat::from_content_format(number)
        .filter(|format| *format != DataFormat::Json || version == ProtocolVersion::V1_0)
}

pub(crate) fn response(code: ResponseType) -> Packet {
    let mut response = Packet::new();
    response.header.code = MessageClass::Response(code);
    response
}

/// Says for how many seconds a response is good, unless that is what it is good for without the
/// option (RFC 7252, sections 5.4.4 and 5.10.5).
pub(crate) fn set_max_age(response: &mut Packet, seconds: u32) {
    const DEFAULT: u32 = 60;
    response.clear_option(CoapOption::MaxAge);
    if seconds != DEFAULT {
        response.add_option_as(CoapOption::MaxAge, OptionValueU32(seconds));
    }
}

pub(crate) fn content(format: u16, payload: Vec<u8>) -> Packet {
    let mut content = response(ResponseType::Content);
    let format = match format.to_be_bytes() {
        [0, 0] => Vec::new(),
        [0, low] => Vec::from([low]),
        bytes => bytes.into(),
    };
    content.add_option(CoapOption::ContentFormat, format);
    content.payload = payload;
    content
}
