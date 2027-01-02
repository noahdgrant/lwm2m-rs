use alloc::{string::String, vec::Vec};
use core::{fmt, time::Duration};

use lwm2m_core::{
    attributes::{AttributeChanges, AttributeError},
    blockwise::Failure,
    coap::{
        CoapOption, MessageClass, MessageType, Packet, RequestType, ResponseType,
        option_value::OptionValueU16,
    },
    data::{DataFormat, DecodeError, DecodeOptions, EncodeError, Node, Value, ValueType},
    discover::{self, Link},
    exchange::SendError,
    links::{AlternatePath, ParseLinksError},
    path::Path,
    registration::ProtocolVersion,
    status::{StatusCode, max_age, retry_after},
};

use crate::{ObservationId, Registration, registry::Protocols};

/// The CoAP Content-Format number of CoRE Link Format.
pub(crate) const LINK_FORMAT: u16 = 40;

/// What a device is asked to do (LwM2M Core 1.1, section 6.3).
///
/// ```
/// use core::time::Duration;
/// use lwm2m_core::{data::{DataFormat, Node, Value}, path::Path};
/// use lwm2m_server::Request;
///
/// let read = Request::read(Path::Instance(3, 0)).with_format(DataFormat::SenmlCbor);
/// let offset = Path::Resource(3, 0, 14);
/// let write = Request::write(offset, [Node::new(offset, Value::String("+01:00".into()))])
///     .with_timeout(Duration::from_secs(10));
/// ```
#[derive(Clone, Debug, PartialEq)]
pub struct Request {
    operation: Operation,
    format: Option<DataFormat>,
    timeout: Option<Duration>,
}

#[derive(Clone, Debug, PartialEq)]
enum Operation {
    Read(Path),
    Discover(Path),
    Write(Path, Vec<Node>),
    Update(Path, Vec<Node>),
    WriteAttributes(Path, AttributeChanges),
    Execute(Path, String),
    Create(u16, Vec<Node>),
    CreateUnnumbered(u16, Vec<Node>),
    Delete(Path),
    ReadComposite(Vec<Path>),
    WriteComposite(Vec<Node>),
}

impl Operation {
    /// Where the message goes.
    fn path(&self) -> Path {
        match self {
            Self::Read(path)
            | Self::Discover(path)
            | Self::Write(path, _)
            | Self::Update(path, _)
            | Self::WriteAttributes(path, _)
            | Self::Execute(path, _)
            | Self::Delete(path) => *path,
            Self::Create(object, _) | Self::CreateUnnumbered(object, _) => Path::Object(*object),
            Self::ReadComposite(_) | Self::WriteComposite(_) => Path::Root,
        }
    }
}

impl Request {
    /// Reads an object, an instance, a resource or a resource instance. A device of LwM2M 1.0 has
    /// no paths of resource instances (LwM2M 1.0.2, section 5.4.1): read the resource.
    ///
    /// The answer has [`Content::Nodes`]. The device picks the format, unless
    /// [`with_format`](Self::with_format) does. In all but TLV the nodes may also have what an
    /// object link in the answer links to (LwM2M Core 1.1, table 7.4.5.-4, and LwM2M 1.0.2,
    /// section 6.4.4), so look at their paths.
    pub fn read(path: Path) -> Self {
        Self::new(Operation::Read(path))
    }

    /// Asks which instances and resources an object, an instance or a resource has, and the
    /// attributes of each. The answer has [`Content::Links`].
    pub fn discover(path: Path) -> Self {
        Self::new(Operation::Discover(path))
    }

    /// Replaces an instance, a resource or a resource instance with `nodes`: what these do not
    /// have is gone after it. See [`with_format`](Self::with_format).
    ///
    /// A device of LwM2M 1.0 has no paths of resource instances (LwM2M 1.0.2, section 5.4.3): to
    /// write some and keep the others, use [`partial_update`](Self::partial_update).
    pub fn write(path: Path, nodes: impl Into<Vec<Node>>) -> Self {
        Self::new(Operation::Write(path, nodes.into()))
    }

    /// Writes `nodes` to an instance, and leaves its other resources as they are: the Partial Update
    /// of a Write (LwM2M Core 1.1, section 6.3.3). Of a resource with instances, those that
    /// `nodes` does not have stay too.
    pub fn partial_update(instance: Path, nodes: impl Into<Vec<Node>>) -> Self {
        Self::new(Operation::Update(instance, nodes.into()))
    }

    /// Sets and unsets attributes of anything but [`Path::Root`].
    pub fn write_attributes(path: Path, changes: AttributeChanges) -> Self {
        Self::new(Operation::WriteAttributes(path, changes))
    }

    /// Executes a resource. The arguments are empty for none, or as LwM2M Core 1.1, section
    /// 6.3.5, has them: digits with commas between, each with a value if it needs one, such as
    /// `0='https://example.com',1`. [`Arguments`](lwm2m_core::arguments::Arguments) makes such
    /// text.
    pub fn execute(resource: Path, arguments: impl Into<String>) -> Self {
        Self::new(Operation::Execute(resource, arguments.into()))
    }

    /// Creates the instances of the object that `nodes` has.
    pub fn create(object: u16, nodes: impl Into<Vec<Node>>) -> Self {
        Self::new(Operation::Create(object, nodes.into()))
    }

    /// Creates an instance of the object, and lets the device pick its ID, which the answer has
    /// in [`Content::Created`].
    ///
    /// The paths of `nodes` all need the same instance ID, whichever it is: it is not sent. The
    /// format is TLV, which not every device from LwM2M 1.1 on takes.
    pub fn create_unnumbered(object: u16, nodes: impl Into<Vec<Node>>) -> Self {
        Self::new(Operation::CreateUnnumbered(object, nodes.into()))
    }

    /// Deletes an instance.
    pub fn delete(instance: Path) -> Self {
        Self::new(Operation::Delete(instance))
    }

    /// Reads what is at each of these paths, which may be in different objects, with one request
    /// (LwM2M Core 1.1, section 6.3.8). [`Path::Root`] stands for all objects.
    ///
    /// The answer has [`Content::Nodes`]. It leaves out what the device does not have or does not
    /// let the server read, and may have what was not asked for, so look at their paths.
    ///
    /// Only one is sent to a device at a time, as it keeps only one large answer to them (RFC 7959,
    /// section 2.4). The next waits for the answer, and holds up the requests to the device that
    /// were made after it.
    ///
    /// When one that was sent is given up, after its time-out or by
    /// [`Server::cancel`](crate::Server::cancel), the device may still answer it while it is asked
    /// for the blocks of the next. If it sends no ETag option, a string or an opaque value of the
    /// next can then be put together from both answers, with no error. Not so while the device is
    /// observed at [several paths](crate::Observe::composite): then what is large ends with an error
    /// when it cannot be told from another.
    ///
    /// Not every device takes it: it is not in LwM2M 1.0, and a device of 1.1 need not have it.
    /// One that does not refuses it, which is [`RequestError::Refused`].
    pub fn read_composite(paths: impl Into<Vec<Path>>) -> Self {
        Self::new(Operation::ReadComposite(paths.into()))
    }

    /// Writes `nodes`, which may be of different objects, with one request (LwM2M Core 1.1, section
    /// 6.3.9). Each is a resource or a resource instance. The device writes all of them or none.
    /// What `nodes` does not have stays as it is, also the other instances of a resource. Give each
    /// path once: which of two values counts is for the device to say.
    ///
    /// Not every device takes it, as for [`read_composite`](Self::read_composite).
    pub fn write_composite(nodes: impl Into<Vec<Node>>) -> Self {
        Self::new(Operation::WriteComposite(nodes.into()))
    }

    fn new(operation: Operation) -> Self {
        Self {
            operation,
            format: None,
            timeout: None,
        }
    }

    /// The format of what is written, or in which a Read is to be answered. The other operations
    /// have only one.
    ///
    /// Without it, what is written is in a format every client of the device's LwM2M version has:
    /// TLV for 1.0, and from 1.1 on plain text or opaque for a single value. For more than that
    /// 1.1 guarantees none, so it is one the device lists: SenML CBOR, SenML JSON or TLV, the
    /// first of them that can hold the values. Only TLV can hold none, as
    /// in a Write that empties an instance. A device that lists none of them is sent SenML CBOR.
    ///
    /// The composite operations are only in SenML CBOR and SenML JSON, and both what is sent and
    /// the answer are in the same. Without a format it is SenML CBOR, or SenML JSON for a device
    /// that lists that and not the other.
    pub fn with_format(mut self, format: DataFormat) -> Self {
        self.format = Some(format);
        self
    }

    /// How long until it ends with [`RequestError::TimedOut`] if there is no answer, in place of
    /// [`Config::request_timeout`](crate::Config::request_timeout). It counts from when the
    /// request is given to the server, so it has the time the request waits for others in it, also
    /// for one that the device never acknowledged or responded to ([`Config::request_timeout`](crate::Config::request_timeout)
    /// leaves that out), and for a device that sleeps. If the device sleeps all that time, the end is
    /// [`RequestError::Asleep`]. For a device that wakes once a day, give more than a day or leave
    /// it out: see [Queue Mode](crate::Server#queue-mode).
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    pub(crate) fn timeout(&self) -> Option<Duration> {
        self.timeout
    }

    /// Each Package URI of the Firmware Update object that it writes (`/5/0/1`).
    fn package_uris(&self) -> impl Iterator<Item = &str> {
        let nodes = match &self.operation {
            Operation::Write(_, nodes)
            | Operation::Update(_, nodes)
            | Operation::Create(_, nodes)
            | Operation::CreateUnnumbered(_, nodes)
            | Operation::WriteComposite(nodes) => &nodes[..],
            _ => &[],
        };
        nodes
            .iter()
            .filter_map(|node| match (node.path, &node.value) {
                (Path::Resource(5, _, 1), Value::String(uri)) => Some(uri.as_str()),
                _ => None,
            })
    }

    /// The message, without a token, and how to read its answer.
    pub(crate) fn encode<A>(
        &self,
        registration: &Registration<A>,
    ) -> Result<(Packet, Expected), RequestError> {
        let path = self.operation.path();
        if !path.is_valid() {
            return Err(RequestError::Path(path));
        }
        if let Some(protocols) = registration.protocols
            && !self.package_uris().all(|uri| protocols.allow(uri))
        {
            return Err(RequestError::Protocol);
        }
        let root = registration.objects.alternate_path();
        let message = |method, path| message(method, root, path);
        let changed = |packet| (packet, Expected::Nothing(ResponseType::Changed));
        match &self.operation {
            Operation::Read(path) => {
                not_root(path)?;
                let mut packet = message(RequestType::Get, *path);
                if let Some(format) = self.format {
                    set_number(&mut packet, CoapOption::Accept, format.content_format());
                }
                Ok((
                    packet,
                    Expected::Nodes(*path, self.format, Protocols::asked(&[*path])),
                ))
            }
            Operation::Discover(path) => {
                not_root(path)?;
                if let Path::ResourceInstance(..) = path {
                    return Err(RequestError::Path(*path));
                }
                let mut packet = message(RequestType::Get, *path);
                set_number(&mut packet, CoapOption::Accept, LINK_FORMAT);
                Ok((packet, Expected::Links))
            }
            Operation::Write(path, nodes) => {
                if let Path::Root | Path::Object(_) = path {
                    return Err(RequestError::Path(*path));
                }
                let mut packet = message(RequestType::Put, *path);
                self.set_nodes(&mut packet, registration, *path, nodes)?;
                Ok(changed(packet))
            }
            // The same request to a resource would execute it.
            Operation::Update(path, nodes) => {
                is_instance(path)?;
                let mut packet = message(RequestType::Post, *path);
                self.set_nodes(&mut packet, registration, *path, nodes)?;
                Ok(changed(packet))
            }
            Operation::WriteAttributes(path, changes) => {
                if !changes.allowed_at(path) {
                    return Err(RequestError::Path(*path));
                }
                let mut packet = message(RequestType::Put, *path);
                changes
                    .write(&mut packet)
                    .map_err(RequestError::Attributes)?;
                // With no query it would write an empty value.
                if packet.get_option(CoapOption::UriQuery).is_none() {
                    return Err(RequestError::Empty);
                }
                Ok(changed(packet))
            }
            Operation::Execute(path, arguments) => {
                let Path::Resource(..) = path else {
                    return Err(RequestError::Path(*path));
                };
                let mut packet = message(RequestType::Post, *path);
                if !arguments.is_empty() {
                    if !is_argument_list(arguments) {
                        return Err(RequestError::Arguments);
                    }
                    let format = DataFormat::Text.content_format();
                    set_number(&mut packet, CoapOption::ContentFormat, format);
                    packet.payload = arguments.clone().into_bytes();
                }
                Ok(changed(packet))
            }
            Operation::Create(object, nodes) => {
                let path = Path::Object(*object);
                let mut packet = message(RequestType::Post, path);
                self.set_nodes(&mut packet, registration, path, nodes)?;
                Ok((packet, Expected::Created(*object)))
            }
            Operation::CreateUnnumbered(object, nodes) => {
                if self.format.is_some_and(|format| format != DataFormat::Tlv) {
                    return Err(RequestError::Encode(EncodeError::Format));
                }
                let instance = match nodes.first().map(|node| node.path) {
                    Some(
                        Path::Instance(_, instance)
                        | Path::Resource(_, instance, _)
                        | Path::ResourceInstance(_, instance, ..),
                    ) => instance,
                    _ => 0,
                };
                let mut packet = message(RequestType::Post, Path::Object(*object));
                let base = Path::Instance(*object, instance);
                packet.payload = DataFormat::Tlv
                    .encode(base, root, nodes)
                    .map_err(RequestError::Encode)?;
                let format = DataFormat::Tlv.content_format();
                set_number(&mut packet, CoapOption::ContentFormat, format);
                Ok((packet, Expected::Created(*object)))
            }
            Operation::Delete(path) => {
                is_instance(path)?;
                let packet = message(RequestType::Delete, *path);
                Ok((packet, Expected::Nothing(ResponseType::Deleted)))
            }
            Operation::ReadComposite(paths) => {
                if paths.is_empty() {
                    return Err(RequestError::Empty);
                }
                if let Some(path) = paths.iter().find(|path| !path.is_valid()) {
                    return Err(RequestError::Path(*path));
                }
                let format = self.composite_format(registration)?;
                let mut packet = message(RequestType::Fetch, Path::Root);
                packet.payload = format
                    .encode_paths(root, paths)
                    .map_err(RequestError::Encode)?;
                let number = format.content_format();
                set_number(&mut packet, CoapOption::ContentFormat, number);
                set_number(&mut packet, CoapOption::Accept, number);
                Ok((
                    packet,
                    Expected::Nodes(Path::Root, Some(format), Protocols::asked(paths)),
                ))
            }
            Operation::WriteComposite(nodes) => {
                if nodes.is_empty() {
                    return Err(RequestError::Empty);
                }
                // The formats would leave it out, and it would seem to be written.
                if let Some(empty) = nodes.iter().find(|node| node.value == Value::Empty) {
                    return Err(RequestError::Encode(EncodeError::Value(empty.path)));
                }
                let format = self.composite_format(registration)?;
                let mut packet = message(RequestType::IPatch, Path::Root);
                packet.payload = format
                    .encode(Path::Root, root, nodes)
                    .map_err(RequestError::Encode)?;
                let number = format.content_format();
                set_number(&mut packet, CoapOption::ContentFormat, number);
                Ok(changed(packet))
            }
        }
    }

    /// One of the two that the composite operations have (LwM2M Transport 1.1, table 6.4.4.-1).
    fn composite_format<A>(
        &self,
        registration: &Registration<A>,
    ) -> Result<DataFormat, RequestError> {
        let [cbor, json] = [DataFormat::SenmlCbor, DataFormat::SenmlJson];
        let lists = |format: DataFormat| {
            let listed = &registration.objects.content_formats;
            listed.contains(&format.content_format())
        };
        match self.format {
            Some(format) if format == cbor || format == json => Ok(format),
            Some(_) => Err(RequestError::Encode(EncodeError::Format)),
            None if lists(json) && !lists(cbor) => Ok(json),
            None => Ok(cbor),
        }
    }

    fn set_nodes<A>(
        &self,
        packet: &mut Packet,
        registration: &Registration<A>,
        path: Path,
        nodes: &[Node],
    ) -> Result<(), RequestError> {
        let single = matches!(nodes, [node] if node.path == path && node.value != Value::Empty);
        let formats = match self.format {
            Some(format) => Vec::from([format]),
            None => default_formats(registration, single),
        };
        let root = registration.objects.alternate_path();
        let mut first_error = EncodeError::Format;
        for (index, format) in formats.into_iter().enumerate() {
            match encode_values(format, path, root, nodes) {
                Ok(payload) => {
                    set_number(packet, CoapOption::ContentFormat, format.content_format());
                    packet.payload = payload;
                    return Ok(());
                }
                Err(error) if index == 0 => first_error = error,
                Err(_) => {}
            }
        }
        Err(RequestError::Encode(first_error))
    }
}

/// Writes the values of a request. Only TLV can have none (RFC 8428, section 3, and LwM2M 1.0.2,
/// section 6.4.4). In the JSON of LwM2M 1.0 there are times only in a notification.
pub(crate) fn encode_values(
    format: DataFormat,
    path: Path,
    root: Option<&AlternatePath>,
    nodes: &[Node],
) -> Result<Vec<u8>, EncodeError> {
    let payload = format.encode(path, root, nodes)?;
    let timed = nodes.iter().find(|node| node.time.is_some());
    if let Some(node) = timed.filter(|_| format == DataFormat::Json) {
        return Err(EncodeError::Time(node.path));
    }
    let is_list = matches!(
        format,
        DataFormat::SenmlJson | DataFormat::SenmlCbor | DataFormat::Json
    );
    if is_list && payload.is_empty() {
        return Err(EncodeError::Value(path));
    }
    Ok(payload)
}

/// The formats to write in, the best first.
fn default_formats<A>(registration: &Registration<A>, single: bool) -> Vec<DataFormat> {
    if registration.parameters.version == ProtocolVersion::V1_0 {
        return Vec::from([DataFormat::Tlv]);
    }
    let mut formats = Vec::new();
    if single {
        // The first holds only opaque values, and the second any that has no time.
        formats.extend([DataFormat::Opaque, DataFormat::Text]);
    }
    let listed = &registration.objects.content_formats;
    formats.extend(
        [
            DataFormat::SenmlCbor,
            DataFormat::SenmlJson,
            DataFormat::Tlv,
        ]
        .into_iter()
        .filter(|format| listed.contains(&format.content_format())),
    );
    if formats.is_empty() {
        formats.push(DataFormat::SenmlCbor);
    }
    formats
}

pub(crate) fn message(method: RequestType, root: Option<&AlternatePath>, path: Path) -> Packet {
    let mut packet = Packet::new();
    // As all of this interface are, but that an Execute need not be (LwM2M Transport 1.1,
    // section 6.4).
    packet.header.set_type(MessageType::Confirmable);
    packet.header.code = MessageClass::Request(method);
    let root = root.map_or("", AlternatePath::as_str);
    let path = alloc::format!("{root}{path}");
    for segment in path.split('/').filter(|segment| !segment.is_empty()) {
        packet.add_option(CoapOption::UriPath, segment.into());
    }
    packet
}

pub(crate) fn set_number(packet: &mut Packet, option: CoapOption, number: u16) {
    packet.add_option_as(option, OptionValueU16(number));
}

fn not_root(path: &Path) -> Result<(), RequestError> {
    match path {
        Path::Root => Err(RequestError::Path(*path)),
        _ => Ok(()),
    }
}

fn is_instance(path: &Path) -> Result<(), RequestError> {
    match path {
        Path::Instance(..) => Ok(()),
        _ => Err(RequestError::Path(*path)),
    }
}

/// Whether these are arguments of an Execute (LwM2M Core 1.1, section 6.3.5).
fn is_argument_list(text: &str) -> bool {
    let mut rest = text.as_bytes();
    loop {
        let [b'0'..=b'9', after @ ..] = rest else {
            return false;
        };
        rest = after;
        if let [b'=', b'\'', value @ ..] = rest {
            let allowed =
                |byte: &u8| matches!(byte, b'!' | 0x23..=0x26 | 0x28..=0x5B | 0x5D..=0x7E);
            let length = value.iter().take_while(|byte| allowed(byte)).count();
            let Some([b'\'', after @ ..]) = value.get(length..) else {
                return false;
            };
            rest = after;
        }
        match rest {
            [] => return true,
            [b',', after @ ..] => rest = after,
            _ => return false,
        }
    }
}

/// What a device answered.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct Answer {
    /// What it says.
    pub content: Content,
    /// The format its values came in, if it has values.
    pub format: Option<DataFormat>,
    /// Until when what it says may be taken for the actual state of the device, on the clock of the
    /// caller. After that it must not be (RFC 7641, section 3.3.1): the device should have sent
    /// something newer, and may be gone. When something newer comes before that, it counts no more.
    ///
    /// This is when the answer came, or its last block, and its Max-Age option. Without the option
    /// that is 60 seconds (RFC 7252, section 5.10.5), also for a device that notifies less often.
    pub fresh_until: Duration,
}

/// What is in an [`Answer`].
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub enum Content {
    /// The values a Read asked for. There are none when an object has no instance. An answer without
    /// a payload has none either, but when it says that it is in text or opaque: then it is one value
    /// that is empty.
    ///
    /// A resource that the server's model does not have
    /// ([`Server::set_model`](crate::Server::set_model)) has what the format alone says, which in
    /// text and TLV is always [`Value::Opaque`].
    Nodes(Vec<Node>),
    /// The answer to a Discover.
    Links(Vec<Link>),
    /// The ID of the instance that was created, if the device says it.
    Created(Option<u16>),
    /// It is done, and there is no more to say.
    Done,
}

/// Why a request has no answer, or not the one it asked for.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub enum RequestError {
    /// There is no such registration, or it has ended. If it ended after the request was sent,
    /// the device may have acted on it, or may still, as it can be on its way.
    NotRegistered,
    /// Another client has registered, or sent an Update or a De-register, from the device's address
    /// since the device did, and may still be there. A request could reach that one. It stays so
    /// when that client has no registration, until the device is heard again. If the request was sent
    /// before, the device may have acted on it, or may still.
    AddressTaken,
    /// The device has another address since the request was sent. An answer from it would not
    /// count, and the device may have acted on the request, or may still.
    Moved,
    /// [`Config::max_requests`](crate::Config::max_requests) of the device are under way.
    TooManyRequests,
    /// [`Config::max_observations`](crate::Config::max_observations) or
    /// [`Config::max_all_observations`](crate::Config::max_all_observations) is reached.
    TooManyObservations,
    /// The provider of a bootstrap still asked the device something after
    /// [`Config::max_rounds`](crate::bootstrap::Config::max_rounds). It was not sent.
    TooManyRounds,
    /// The device is observed at the same path or paths, and in the same format. That may be done
    /// only once at a time (RFC 7641, section 3.1).
    AlreadyObserved(ObservationId),
    /// The device has this composite observation, and may have only one at a time: see
    /// [`Observe::composite`](crate::Observe::composite). Nothing was sent.
    CompositeObserved(ObservationId),
    /// The operation is not for what this path is of, or the path has an ID of 65535, which
    /// nothing has.
    Path(Path),
    /// A composite operation with no path or no value, or a Write-Attributes that changes nothing.
    Empty,
    /// The values, or the paths of a composite operation, cannot be put in the format.
    Encode(EncodeError),
    /// The arguments of an Execute are not as they have to be.
    Arguments,
    /// The attributes cannot be written.
    Attributes(AttributeError),
    /// It writes a Package URI (`/5/0/1`) with a protocol that the device does not have, as its answer to
    /// a Read or an Observe of `/5/0/8`, or of what is above it, has said since it registered. A server
    /// must not send it that (LwM2M Core 1.1.1, appendix E.6). Until the device has said it, nothing is
    /// known.
    Protocol,
    /// The message cannot be sent.
    NotSent(SendError),
    /// There was no answer in time. The device may have acted on the request, or may still. It may also
    /// not have been sent, as it waited for others all the time.
    TimedOut,
    /// The device is in Queue Mode and slept until the time of the request was over. It was not
    /// sent.
    Asleep,
    /// The device has no use for the message: it answered with a Reset.
    Rejected,
    /// The request, or its answer, is too large for one message, and its parts could not be
    /// brought together. The device may have acted on the request.
    Transfer(Failure),
    /// The device refuses.
    #[non_exhaustive]
    Refused {
        /// The status code, such as 4.04.
        code: StatusCode,
        /// What the device says to a person, which is often nothing.
        diagnostic: String,
        /// With 5.03 (Service Unavailable), how long after the answer to try again. The device says
        /// it in the Max-Age option (RFC 7252, section 5.9.3.4). It is 60 seconds when the option is
        /// not there or malformed (section 5.10.5). With any other code it is `None`.
        ///
        /// The server does not send the request again by itself: wait for this long, and then do.
        /// A device can say anything from nothing to 136 years, so have your own least and longest
        /// wait, and give up after some attempts.
        retry_after: Option<Duration>,
    },
    /// The device's answer is not one to the request, or cannot be read. The device may have acted
    /// on the request.
    #[non_exhaustive]
    Unreadable {
        /// What is wrong with it.
        reason: Unreadable,
    },
}

/// Why the answer of a device cannot be read.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Unreadable {
    /// It is a success, but not one that this operation has.
    Code,
    /// It has the option with this number, which is critical and not understood, so it was rejected
    /// (RFC 7252, section 5.4.1).
    Option(u16),
    /// It is in the format with this number, which is not supported here. `None` when it
    /// does not say its format, and none was asked for.
    Format(Option<u16>),
    /// The values cannot be read, such as when one is not of its resource's type.
    Data(DecodeError),
    /// The links of a Discover cannot be read.
    Links(ParseLinksError),
}

impl fmt::Display for Unreadable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Code => f.write_str("its code is not one for the operation"),
            Self::Option(number) => write!(f, "option {number} is not understood"),
            Self::Format(Some(number)) => write!(f, "format {number} is not supported"),
            Self::Format(None) => f.write_str("its format is not said"),
            Self::Data(error) => error.fmt(f),
            Self::Links(error) => error.fmt(f),
        }
    }
}

impl fmt::Display for RequestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotRegistered => f.write_str("the device is not registered"),
            Self::AddressTaken => f.write_str("another client has the address of the device"),
            Self::Moved => f.write_str("the address of the device changed"),
            Self::TooManyRequests => f.write_str("too many requests to the device are under way"),
            Self::TooManyObservations => f.write_str("too many observations are being made"),
            Self::TooManyRounds => f.write_str("the device is asked too many times in a bootstrap"),
            Self::AlreadyObserved(_) => f.write_str("the same is observed already"),
            Self::CompositeObserved(_) => {
                f.write_str("the device has another composite observation already")
            }
            Self::Path(path) => write!(f, "the operation cannot be done on {path}"),
            Self::Empty => f.write_str("there is nothing to read or write"),
            Self::Encode(error) => error.fmt(f),
            Self::Arguments => f.write_str("the arguments are malformed"),
            Self::Attributes(error) => error.fmt(f),
            Self::Protocol => {
                f.write_str("the device cannot fetch a package with the protocol of this URI")
            }
            Self::NotSent(error) => error.fmt(f),
            Self::Asleep => f.write_str("the device slept, and the request was not sent"),
            Self::TimedOut => f.write_str("the device did not answer in time"),
            Self::Rejected => f.write_str("the device rejected the message"),
            Self::Transfer(_) => f.write_str("the transfer of a large body failed"),
            Self::Refused {
                code, diagnostic, ..
            } if diagnostic.is_empty() => {
                write!(f, "the device refused with {code}")
            }
            Self::Refused {
                code, diagnostic, ..
            } => {
                write!(f, "the device refused with {code}: {diagnostic}")
            }
            Self::Unreadable { reason } => {
                write!(f, "the answer of the device cannot be read: {reason}")
            }
        }
    }
}

impl core::error::Error for RequestError {}

impl From<Failure> for RequestError {
    fn from(failure: Failure) -> Self {
        match failure {
            Failure::Option(number) => Self::Unreadable {
                reason: Unreadable::Option(number),
            },
            failure => Self::Transfer(failure),
        }
    }
}

impl RequestError {
    /// For `lwm2m-tokio`: the error for content of another operation, which no answer has.
    #[doc(hidden)]
    pub fn not_asked_for() -> Self {
        let reason = Unreadable::Code;
        Self::Unreadable { reason }
    }
}

/// Whether the code is 2.xx.
pub(crate) fn succeeded(response: &Packet) -> bool {
    // Not the variants of MessageClass, which has no names for newer codes.
    u8::from(response.header.code) >> 5 == 2
}

/// What an error says to a person. With a Content-Format its payload is something else (RFC 7252,
/// section 5.5.1), unless that says that it is text too, as in the refusals of Leshan.
pub(crate) fn diagnostic(response: &Packet) -> String {
    const TEXT: u16 = 0;
    let format = response.get_first_option_as::<OptionValueU16>(CoapOption::ContentFormat);
    match format {
        None | Some(Ok(OptionValueU16(TEXT))) => {
            String::from_utf8_lossy(&response.payload).into_owned()
        }
        Some(_) => String::new(),
    }
}

/// What the answer to a request is when it succeeds.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Expected {
    /// Those at a path, in the format that was asked for, if one was. Last is the path in the request that
    /// has the [`Protocols`] of the device, if one has them.
    Nodes(Path, Option<DataFormat>, Option<Path>),
    Links,
    /// An instance of this object.
    Created(u16),
    Nothing(ResponseType),
}

impl Expected {
    /// `now` is when it came.
    pub fn read(
        self,
        packet: Packet,
        now: Duration,
        options: DecodeOptions<'_>,
        value_type: impl Fn(u16, u16) -> Option<ValueType>,
    ) -> Result<Answer, RequestError> {
        if !succeeded(&packet) {
            return Err(RequestError::Refused {
                code: u8::from(packet.header.code).into(),
                diagnostic: diagnostic(&packet),
                retry_after: retry_after(&packet),
            });
        }
        match self.content(&packet, options, value_type) {
            Ok((content, format)) => Ok(Answer {
                content,
                format,
                fresh_until: now.saturating_add(max_age(&packet)),
            }),
            Err(reason) => Err(RequestError::Unreadable { reason }),
        }
    }

    fn content(
        self,
        packet: &Packet,
        options: DecodeOptions<'_>,
        value_type: impl Fn(u16, u16) -> Option<ValueType>,
    ) -> Result<(Content, Option<DataFormat>), Unreadable> {
        let code = match self {
            Self::Nodes(..) | Self::Links => ResponseType::Content,
            Self::Created(_) => ResponseType::Created,
            Self::Nothing(code) => code,
        };
        let expected = StatusCode::from(u8::from(MessageClass::Response(code)));
        let code = StatusCode::from(u8::from(packet.header.code));
        if !code.counts_as(expected) {
            return Err(Unreadable::Code);
        }
        if !code.is_known() {
            // It says that it is done, and no more.
            return match self {
                Self::Nodes(..) | Self::Links => Err(Unreadable::Code),
                Self::Created(_) => Ok((Content::Created(None), None)),
                Self::Nothing(_) => Ok((Content::Done, None)),
            };
        }
        let format = packet.get_first_option_as::<OptionValueU16>(CoapOption::ContentFormat);
        let format = format.and_then(Result::ok).map(|format| format.0);
        let content = match self {
            Self::Nodes(path, asked, _) => {
                let known = match format {
                    Some(number) => DataFormat::from_content_format(number),
                    None => asked,
                };
                // The answer may be empty, such as that of an object with no instances (LwM2M
                // Transport 1.1, section 6.4.4, and LwM2M 1.0.2, section 8.2.5), though these
                // formats have a list also of nothing. In a format for one value it is that value.
                let is_list = matches!(
                    known,
                    Some(DataFormat::SenmlJson | DataFormat::SenmlCbor | DataFormat::Json)
                );
                if packet.payload.is_empty() && (format.is_none() || is_list) {
                    return Ok((Content::Nodes(Vec::new()), known));
                }
                let format = known.ok_or(Unreadable::Format(format))?;
                let base = match format {
                    // For what object links link to.
                    DataFormat::SenmlJson | DataFormat::SenmlCbor | DataFormat::Json => Path::Root,
                    _ => path,
                };
                let nodes = format.decode(base, &packet.payload, options, value_type);
                let nodes = nodes.map_err(Unreadable::Data)?;
                return Ok((Content::Nodes(nodes), Some(format)));
            }
            Self::Links => {
                if format.is_some_and(|format| format != LINK_FORMAT) {
                    return Err(Unreadable::Format(format));
                }
                let text = core::str::from_utf8(&packet.payload)
                    .map_err(|_| Unreadable::Links(ParseLinksError::Format))?;
                let mut links = discover::decode(text, options).map_err(Unreadable::Links)?;
                if links.is_empty() && options.root.is_some() {
                    // Some devices leave out the alternate path.
                    links = discover::decode(text, options.with_root(None))
                        .map_err(Unreadable::Links)?;
                }
                Content::Links(links)
            }
            Self::Created(object) => Content::Created(created(packet, options.root, object)),
            Self::Nothing(_) => Content::Done,
        };
        Ok((content, None))
    }
}

/// The instance that the answer to a Create says was created.
fn created(packet: &Packet, root: Option<&AlternatePath>, object: u16) -> Option<u16> {
    let segments = packet.get_option(CoapOption::LocationPath)?;
    let mut segments = segments
        .iter()
        .map(|segment| core::str::from_utf8(segment).ok())
        .collect::<Option<Vec<_>>>()?;
    // Some devices leave out the alternate path.
    let root = root.map_or("", AlternatePath::as_str).split('/').skip(1);
    let root: Vec<&str> = root.collect();
    if segments.starts_with(&root) {
        segments.drain(..root.len());
    }
    match Path::from_segments(segments) {
        Ok(Path::Instance(id, instance)) if id == object => Some(instance),
        _ => None,
    }
}
