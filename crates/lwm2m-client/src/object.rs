//! How an application describes its objects, and answers for them.

use alloc::{
    boxed::Box,
    collections::{BTreeMap, btree_map},
    vec::Vec,
};

use lwm2m_core::{
    arguments::Arguments,
    data::{Value, ValueType},
    links::Version,
    registration::ProtocolVersion,
};

use crate::{bootstrap::Change, later::Request};

/// An object of the device: its instances, and what their resources do.
///
/// The client asks the object only for what its [`definition`](Self::definition) allows, and
/// answers the server itself for the rest: it checks paths, operations, and the types and
/// [ranges](Resource::within) of values, reads and writes the data formats, and answers a Discover.
/// So an object with one sensor is
///
/// ```
/// use lwm2m_client::{Contents, Definition, Error, Object, Request, Resource};
/// use lwm2m_core::data::ValueType;
///
/// const TEMPERATURE: Definition<'static> =
///     Definition::new(3303, &[Resource::read(5700, ValueType::Float).mandatory()]);
///
/// struct Temperature {
///     celsius: f64,
/// }
///
/// impl Object for Temperature {
///     fn definition(&self) -> Definition<'_> {
///         TEMPERATURE
///     }
///
///     fn read(
///         &mut self,
///         _instance: u16,
///         _resource: u16,
///         _request: &mut Request<Contents>,
///     ) -> Result<Contents, Error> {
///         Ok(self.celsius.into())
///     }
///
///     // The sensor is part of the device. See below for what that means to a bootstrap server.
///     fn delete(&mut self, _instance: u16, _request: &mut Request) -> Result<(), Error> {
///         Err(Error::NotAllowed)
///     }
/// }
/// ```
///
/// Each operation gets the [`Request`] it is for, with which an object that has no answer yet can
/// give it later.
///
/// Security (0) and OSCORE (21) can be objects like any other, but no server gets to them. Only a
/// bootstrap server does: see [`configure`](Self::configure).
///
/// # Bootstrap
///
/// By the specification a bootstrap server can write and delete the instances of every object, also
/// what the other servers can only read, and a Delete of everything takes away all of them but the
/// Device object and its own account (LwM2M Core 1.1, sections 6.1.7.5 and 6.1.7.6). **So a bootstrap
/// server can change and delete what is in an object of your own**, with the methods that it has for
/// the servers: [`create`](Self::create), [`write`](Self::write), [`replace`](Self::replace) and
/// [`delete`](Self::delete). They are called once the bootstrap is done, also for
/// [`Changes::apply`](crate::bootstrap::Changes::apply) to a copy, and [`Request::server`] is 65535
/// then. There is no [`later`](Request::later) in any of these. What they cannot do:
///
/// - **When `write`, `create` or `delete` refuses something, so does the whole bootstrap**: the bootstrap
///   server is told that it is not consistent (4.06), and that this object is why is in the
///   [event](crate::bootstrap::Inconsistency::Object). So a bootstrap that writes to an object which has
///   neither `write` nor `create` never succeeds. The objects that are not configurable are done first, so
///   the others are as they were, with the accounts and the rights. **But what these have done before
///   stays**, also the instances that they have deleted. An object that has
///   [`can_write`](Self::can_write) is asked about the writes before any is done.
/// - **`delete` has refused when the instance is still there after it**, whatever it returned. The
///   bootstrap server got 2.02 for the Bootstrap-Delete itself, as nothing is done before the end. It is
///   the same for a Delete of everything, of this instance, or of the account of the only server that could
///   access it (LwM2M Transport 1.1, section 5.2.5). It is no error when the bootstrap server has
///   written the instance again since. **So an object that refuses keeps the device from any bootstrap that
///   begins with a Delete of everything**, which many do.
/// - A new instance that lacks a mandatory resource which can be written is refused in the same way.
/// - A write of an instance does not clear what it leaves out, unless there is a
///   [`replace`](Self::replace) that does.
/// - A value of a resource that a server can only read is the device's own. A write of the resource gets
///   4.00, and so does one of an instance with it when it is mandatory. An optional one is left out.
///
/// To let only a bootstrap server delete an instance, look at who asks:
///
/// ```
/// # use lwm2m_client::{Contents, Definition, Error, Object, Request};
/// # struct Light { is_deleted: bool }
/// # impl Object for Light {
/// # fn definition(&self) -> Definition<'_> { Definition::new(3311, &[]) }
/// # fn read(&mut self, _: u16, _: u16, _: &mut Request<Contents>) -> Result<Contents, Error> {
/// #     Err(Error::NotFound)
/// # }
/// fn instances(&self) -> Vec<u16> {
///     if self.is_deleted { vec![] } else { vec![0] }
/// }
///
/// fn delete(&mut self, _instance: u16, request: &mut Request) -> Result<(), Error> {
///     if request.server() != 65535 {
///         return Err(Error::NotAllowed);
///     }
///     self.is_deleted = true;
///     Ok(())
/// }
/// # }
/// ```
///
/// An object that is to do it as a whole, and take what servers can only read, says that it is
/// [`configurable`](Definition::configurable). An object with accounts or rights (0, 1, 2 or 21) has to,
/// or a write to it is refused with 4.00.
///
/// With [`bootstrap::Config::only_configurable`](crate::bootstrap::Config::only_configurable) nothing
/// else is open to a bootstrap server: a write to another object is refused with 4.00, and a Delete of
/// everything leaves it as it is, which is no error then.
///
/// A configurable object has [`accepts`](Self::accepts) and [`configure`](Self::configure). What
/// only the device can know, such as what a sensor measures, is [`fixed`](Resource::fixed):
///
/// ```
/// use std::collections::BTreeMap;
///
/// use lwm2m_client::{
///     Contents, Definition, Error, Object, Request, Resource, Values, bootstrap::Change,
/// };
/// use lwm2m_core::data::{Value, ValueType};
///
/// const TEMPERATURE: Definition<'static> = Definition::new(
///     3303,
///     &[
///         Resource::read(5700, ValueType::Float).mandatory().fixed(),
///         // Where the sensor is, which a server can only read.
///         Resource::read(5750, ValueType::String),
///     ],
/// )
/// .configurable();
///
/// #[derive(Clone, Default)]
/// struct Temperature {
///     celsius: f64,
///     place: Option<String>,
///     is_deleted: bool,
/// }
///
/// impl Temperature {
///     /// The object with these changes, or `None` when it cannot have them.
///     fn configured(&self, changes: &BTreeMap<u16, Change>) -> Option<Self> {
///         let mut object = self.clone();
///         // It can only be instance 0.
///         for change in changes.values() {
///             object.is_deleted = *change == Change::Delete;
///             let values = match change {
///                 Change::Delete => continue,
///                 Change::Replace(values) => {
///                     object.place = None;
///                     values
///                 }
///                 Change::Update(values) => values,
///             };
///             match values.get(&5750) {
///                 Some(Contents::Single(Value::String(place))) if place.len() <= 32 => {
///                     object.place = Some(place.clone());
///                 }
///                 Some(_) => return None,
///                 None => {}
///             }
///         }
///         Some(object)
///     }
/// }
///
/// impl Object for Temperature {
///     fn definition(&self) -> Definition<'_> {
///         TEMPERATURE
///     }
///
///     fn instances(&self) -> Vec<u16> {
///         if self.is_deleted { vec![] } else { vec![0] }
///     }
///
///     fn has(&self, _instance: u16, resource: u16) -> bool {
///         resource == 5700 || self.place.is_some()
///     }
///
///     fn read(
///         &mut self,
///         _instance: u16,
///         resource: u16,
///         _request: &mut Request<Contents>,
///     ) -> Result<Contents, Error> {
///         match resource {
///             5700 => Ok(self.celsius.into()),
///             _ => self.place.clone().map(Contents::from).ok_or(Error::NotFound),
///         }
///     }
///
///     fn accepts(&self, changes: &BTreeMap<u16, Change>) -> bool {
///         self.configured(changes).is_some()
///     }
///
///     fn configure(&mut self, changes: BTreeMap<u16, Change>) {
///         if let Some(configured) = self.configured(&changes) {
///             *self = configured;
///         }
///     }
///
///     // For the servers. A bootstrap server has `configure`.
///     fn delete(&mut self, _instance: u16, _request: &mut Request) -> Result<(), Error> {
///         Err(Error::NotAllowed)
///     }
/// }
/// # let mut object = Temperature::default();
/// # let place = |place: &str| Change::Update(Values::from([(5750, place.into())]));
/// # object.configure(BTreeMap::from([(0, place("cellar"))]));
/// # assert_eq!(object.place.as_deref(), Some("cellar"));
/// # assert!(!object.accepts(&BTreeMap::from([(0, place(&"x".repeat(33)))])));
/// # object.configure(BTreeMap::from([(0, Change::Delete)]));
/// # assert!(object.instances().is_empty());
/// ```
///
/// An object with one of ours inside, whose definition it passes on, has to pass on these two as
/// well. Otherwise a write to it is refused, and a Delete of everything cannot take it away, so that the
/// Bootstrap-Finish gets 4.06. One with our accounts or rights inside (0, 1, 2 or 21) then has a
/// bootstrap that writes to it or deletes it refused as a whole.
pub trait Object {
    /// What the object is. It has to be the same each time.
    fn definition(&self) -> Definition<'_>;

    /// The IDs of the instances there are now, which is instance 0 unless this says otherwise.
    ///
    /// The server is told when they change, once the client knows: see
    /// [`Client::objects_changed`](crate::Client::objects_changed).
    fn instances(&self) -> Vec<u16> {
        Vec::from([0])
    }

    /// Whether an instance has this resource of the definition, which it does unless this says
    /// otherwise. An optional one may come and go.
    fn has(&self, _instance: u16, _resource: u16) -> bool {
        true
    }

    /// What the resource holds now. It has to be of the type that the definition says, or the
    /// server gets 5.00.
    ///
    /// The client also calls this for a multiple-instance resource that can be written and not
    /// read, to add to what it holds. The server does not see that.
    ///
    /// When the server reads a whole instance or object, a resource that is
    /// [`Error::NotFound`] is left out. Any other error is the answer to the whole Read. A
    /// Read-Composite leaves out each resource that has an error (LwM2M Core 1.1, section 6.3.8), and
    /// so does a notification of an instance or an object: see [`Client`](crate::Client#observations).
    ///
    /// One request may read a resource more than once: when another resource of the instance or
    /// the object is answered [later](Error::Later), those that were not are read again. So a read
    /// should not change what the resource holds, such as clear a counter.
    ///
    /// The client reads the lifetime and the Disable Timeout of the Server object (1) for itself,
    /// and does not wait for them.
    fn read(
        &mut self,
        instance: u16,
        resource: u16,
        request: &mut Request<Contents>,
    ) -> Result<Contents, Error>;

    /// The IDs of the instances of a multiple-instance resource, for a Discover. This reads
    /// the resource unless there is a cheaper way. A later answer is what the resource holds.
    fn resource_instances(
        &mut self,
        instance: u16,
        resource: u16,
        request: &mut Request<Contents>,
    ) -> Result<Vec<u16>, Error> {
        match self.read(instance, resource, request)? {
            Contents::Multiple(values) => Ok(values.into_keys().collect()),
            Contents::Single(_) => Ok(Vec::new()),
        }
    }

    /// Changes some resources of an instance, and leaves the others as they are.
    ///
    /// The definition allows all of `values` to be written, and they have the types it says. What
    /// a multiple-instance resource holds is all it is to hold from now on.
    ///
    /// When one of them cannot be taken, change none, and return why. That goes for each: they may
    /// be of optional resources that [`has`](Self::has) says the instance does not have. Then it
    /// is to have them. If `has` still says no after this returned `Ok`, the server gets 5.00.
    ///
    /// In SenML a value can have a time, which is when it is to change (RFC 8428, section 4.9). No
    /// change waits here, so the server gets 4.00 when that is above 0, and nothing is written. That
    /// is a time after now, and any time since the Unix epoch, also when it has passed: a client may
    /// have no clock to tell the two apart.
    ///
    /// A server may write to several instances with one request, all or none of them. For that each
    /// object is asked [`can_write`](Self::can_write) first. The server gets 4.05 for most such
    /// requests to an object that does not have it: see [`CanWrite::CannotTell`].
    ///
    /// Unless [`replace`](Self::replace) says otherwise, this also does what is left of a Write
    /// that replaces the instance.
    ///
    /// The values are whole in memory. The server gets 4.13 for more than
    /// [`Params::max_request_body`], which is 64 KiB by default. It may be sending several such
    /// bodies at a time, up to [`Params::max_transfers`].
    ///
    /// [`Params::max_request_body`]: lwm2m_core::blockwise::Params::max_request_body
    /// [`Params::max_transfers`]: lwm2m_core::blockwise::Params::max_transfers
    fn write(
        &mut self,
        _instance: u16,
        _values: Values,
        _request: &mut Request,
    ) -> Result<(), Error> {
        Err(Error::NotAllowed)
    }

    /// Takes the next piece of a large value that a server writes to a resource that is
    /// [`in_pieces`](Resource::in_pieces). What is answered goes to the server, which sends the next
    /// piece only then. So the object can take its time, with [`later`](Request::later).
    ///
    /// A value has a piece with the [`offset`](Piece::offset) 0, and each other begins where the
    /// one before ended. After [`Piece::is_last`] the value is whole. A value that fits in one
    /// message comes with [`write`](Self::write), and so does one in a format that cannot be taken
    /// apart, such as SenML, up to the size that `write` takes. What a bootstrap server writes comes
    /// whole in any case.
    ///
    /// An error ends the transfer, and the server gets it. When a transfer ends before the last
    /// piece is answered with `Ok`, there is a [`write_ended`](Self::write_ended).
    ///
    /// Another server may write at the same time, also to the same resource. [`Request::server`]
    /// tells them apart, and there is one transfer at a time for each. An object that has room for
    /// one value has to refuse the first piece of the second.
    ///
    /// An object that passes this on to another one has to pass on `write_ended` too.
    ///
    /// The servers that observe something else of the instance are told when the first and the last
    /// piece change it. For a change with any other piece, such as of a progress, call
    /// [`values_changed`](crate::Client::values_changed).
    #[cfg(feature = "firmware-update")]
    fn write_piece(
        &mut self,
        _instance: u16,
        _resource: u16,
        _piece: Piece,
        _request: &mut Request,
    ) -> Result<(), Error> {
        Err(Error::NotAllowed)
    }

    /// Says that no more comes of a value that this `server` was writing with
    /// [`write_piece`](Self::write_piece), and that it is not whole. The server stopped, or began
    /// again, or its connection or its registration ended, or it was refused a piece, also by this
    /// object, or it was told that an answer took too long, or the [client was
    /// closed](crate::Client::close).
    #[cfg(feature = "firmware-update")]
    fn write_ended(&mut self, _instance: u16, _resource: u16, _server: u16) {}

    /// Whether the object can take all of these values, by instance.
    ///
    /// It is asked when a server writes to several instances at once, of this object or of others
    /// too. Such a Write-Composite is all or nothing (LwM2M Core 1.1, section 6.3.9), so nothing is
    /// written until each object has answered. Then each instance gets its [`write`](Self::write).
    ///
    /// Change nothing here. After [`CanWrite::Yes`] each `write` has to take its values, also those
    /// of optional resources that the instance does not have yet, and at once: there is no
    /// [`later`](Request::later) in it. If one fails after others are done, the server gets 5.00.
    /// For what always takes a while, answer `No` with [`Error::Unavailable`].
    ///
    /// The values are as `write` gets them, and `server` is the [`Request::server`] of it. `write`
    /// has to refuse all that this refuses, as this is not asked when one instance is written alone.
    ///
    /// Unless this says otherwise it is [`CanWrite::CannotTell`].
    fn can_write(&self, _changes: &BTreeMap<u16, Values>, _server: u16) -> CanWrite {
        CanWrite::CannotTell
    }

    /// Replaces an instance (LwM2M Core 1.1, section 6.3.3). It is a [`write`](Self::write), after
    /// which the instance has none of the optional resources that can be written and are not in
    /// `values`. The mandatory ones stay as they are.
    ///
    /// Unless this says otherwise it is a `write` when there is nothing to clear, and refused with
    /// 4.05 when there is: an optional resource that can be written, that [`has`](Self::has) says
    /// is there, and that is not in `values`. An object that can clear those has a `replace` of
    /// its own.
    fn replace(
        &mut self,
        instance: u16,
        values: Values,
        request: &mut Request,
    ) -> Result<(), Error> {
        let left = self.definition().resources.iter().any(|resource| {
            let optional = resource.is_writable() && !resource.mandatory;
            optional && !values.contains_key(&resource.id) && self.has(instance, resource.id)
        });
        if left {
            return Err(Error::NotAllowed);
        }
        self.write(instance, values, request)
    }

    /// Does what an executable resource is for.
    ///
    /// The answer to the server is only sent after this returns. What ends the client, such as a
    /// reboot, is for the application to do once it got
    /// [`Event::Executed`](crate::Event::Executed), and has sent all there is to send.
    fn execute(
        &mut self,
        _instance: u16,
        _resource: u16,
        _arguments: &Arguments,
        _request: &mut Request,
    ) -> Result<(), Error> {
        Err(Error::NotAllowed)
    }

    /// Makes new instances, with these IDs and values. It is nearly always one.
    ///
    /// Make all of them or none: when one cannot be made, make no other, and return why (LwM2M
    /// Core 1.1, section 6.3.6).
    ///
    /// No ID is one of [`instances`](Self::instances). The ID is 0 when the object has at most one
    /// instance. All mandatory resources that can be written are in the values. Those that can
    /// only be read are for the object to set.
    ///
    /// An object that makes instances [later](Error::Later) has to check that it is not making one
    /// with the same ID already, and refuse then, such as with [`Error::Unavailable`]. The client
    /// only keeps apart the Creates that wait in it: it does not know of those of another server's
    /// client, nor of one that it has given up and the object is still at. The rights of the server to
    /// what it makes come with the answer, and not when that is too late: see [`Request`].
    ///
    /// The object has to limit how many instances it takes.
    fn create(
        &mut self,
        _instances: BTreeMap<u16, Values>,
        _request: &mut Request,
    ) -> Result<(), Error> {
        Err(Error::NotAllowed)
    }

    /// Removes an instance, or says that it cannot be, such as with [`Error::NotAllowed`]. The client never
    /// asks for this of Device (3).
    ///
    /// There is no default, as it is for the application to choose. The specification has a bootstrap server
    /// delete any instance (LwM2M Core 1.1, section 6.1.7.6). When one is to go and is still there after
    /// this, the bootstrap is refused: see [above](Self#bootstrap). For an object that is
    /// [`configurable`](Definition::configurable) only the other servers get here.
    ///
    /// The rights to the instance go with the answer. An object that answers [later](Error::Later) has
    /// to do that before it makes another with the same ID, which these rights would go for until
    /// then. They stay when the answer is too late: see [`Request`].
    fn delete(&mut self, instance: u16, request: &mut Request) -> Result<(), Error>;

    /// This object, if it is the [`AccessControl`](crate::objects::AccessControl) of this crate, or
    /// has that inside: which server may do what. An object around it has to pass this on. It has to
    /// be the same each time.
    ///
    /// It is only asked of the object with the ID 2. When that has instances and gives `None` here,
    /// **no server has any right**, and all it asks is refused with 4.01: the client cannot tell
    /// what the instances say. An application with an Access Control object of its own says so with
    /// [`checks_access`](Self::checks_access).
    #[cfg(feature = "access-control")]
    fn access_control(&mut self) -> Option<&mut crate::objects::AccessControl> {
        None
    }

    /// Whether this is an Access Control object of the application's own, for which the application
    /// checks by itself what each server may do, with [`Request::server`]. The client checks nothing
    /// then, but that a device of LwM2M 1.0 with several servers has an instance of it before any of
    /// them creates something (LwM2M 1.0.2, section 7.3.1.2.1).
    ///
    /// It is only asked of an object with the ID 2 without an
    /// [`access_control`](Self::access_control).
    #[cfg(feature = "access-control")]
    fn checks_access(&self) -> bool {
        false
    }

    /// How many bytes of text or of opaque value a resource holds that no server can read, such as
    /// a key. A bootstrap counts it to the memory that the objects take
    /// ([`bootstrap::Config::max_stored_size`](crate::bootstrap::Config::max_stored_size)). It
    /// counts the others by reading them.
    ///
    /// Without this, or with `None`, the resource counts as nothing. An object that has the
    /// [`Security`](crate::objects::Security) of this crate inside should pass this on to it.
    fn hidden_size(&self, _instance: u16, _resource: u16) -> Option<usize> {
        None
    }

    /// Whether the object can take all of these changes of a bootstrap server, by instance.
    ///
    /// It is asked at the end of a bootstrap, of an object that is
    /// [`configurable`](Definition::configurable). When it says no, nothing of the whole
    /// configuration is done, and the bootstrap server is told that it is not consistent.
    ///
    /// The values have the types and ranges that the definition says. Nothing else about them is
    /// checked: they may be of any resource that has values, also of one that a server can only
    /// read, and mandatory ones may be missing. There are none of a resource that is
    /// [`fixed`](Resource::fixed), unless a server can write it. Limit how many instances there
    /// can be.
    ///
    /// Say no to the [`Change::Delete`] of an instance that cannot go: it may not be there after
    /// `configure`.
    ///
    /// It is also asked with no changes at all, and has to say yes to that. Otherwise the object
    /// counts as one that is not configurable, and a write to it is refused at once. So an object
    /// that has one of this crate inside, and passes on its definition, has to pass on this and
    /// [`configure`](Self::configure) too, or neither is done.
    fn accepts(&self, _changes: &BTreeMap<u16, Change>) -> bool {
        false
    }

    /// Does what a bootstrap server wants, which [`accepts`](Self::accepts) has just said yes to.
    fn configure(&mut self, _changes: BTreeMap<u16, Change>) {}

    /// Takes note that the server of this instance has sent a DTLS alert, by the number of its
    /// description. Only the Server object (1) is told, for its TLS-DTLS Alert Code (11). One that
    /// does not have that resource needs nothing here.
    ///
    /// It may be a warning that ends nothing. Anyone on the network can forge one, as often as they
    /// like. So do not store it in flash each time.
    fn alert_received(&mut self, _instance: u16, _alert: u8) {}

    /// Takes the Binding (7) that the server of this instance has unless something else was set on
    /// purpose, as the `b` of a Register has it. Only the Server object (1) is told, each time that
    /// its client looks at the objects.
    fn default_binding(&mut self, _instance: u16, _binding: &str) {}

    /// Takes the version of LwM2M that the client speaks, and the Supported Binding and Modes (16) that
    /// the Device object (3) is to show. That is as the `b` of a Register has it: with Queue Mode `UQ`
    /// in LwM2M 1.0, and `U` in 1.1. It is `None` when a [`Bootstrap`](crate::bootstrap::Bootstrap) was
    /// not told ([`Config::binding`](crate::bootstrap::Config::binding)).
    ///
    /// Each object is told, and by default does nothing. One that has other resources in LwM2M 1.0 can
    /// have another [`definition`](Self::definition) from then on, as those of
    /// [`objects`](crate::objects) do. Before the first time an object does not know, and those are
    /// as in 1.1. One that has another object inside passes it on.
    ///
    /// A [`Client`](crate::Client) calls it when it is made, and each time that it looks at the objects:
    /// after each datagram, when its time is up, and in
    /// [`objects_changed`](crate::Client::objects_changed). So call that one after you put another object
    /// in the place of one. A `Bootstrap` calls it when it starts or begins to listen, and an
    /// [`Endpoint`](crate::endpoint::Endpoint) when it starts.
    fn client_is(&mut self, _version: ProtocolVersion, _binding: Option<&str>) {}
}

/// Tells each object what the client is: see [`Object::client_is`].
pub(crate) fn tell(objects: &mut dyn Objects, version: ProtocolVersion, binding: Option<&str>) {
    let mut index = 0;
    while let Some(object) = objects.get(index) {
        object.client_is(version, binding);
        index += 1;
    }
}

/// What an object answers to [`Object::can_write`]. It can be made from a `Result`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CanWrite {
    /// It takes the values.
    Yes,
    /// It does not, and the server gets this error. Nothing is written.
    No(Error),
    /// Only a `write` can tell. One instance of one such object can still be written together with
    /// others: it is written first, so that nothing is done yet when it refuses. It has to answer
    /// at once, too: for [`later`](Request::later) the server gets 5.03. The server has to write
    /// more of them one by one, and gets 4.05.
    CannotTell,
}

impl From<Result<(), Error>> for CanWrite {
    fn from(result: Result<(), Error>) -> Self {
        match result {
            Ok(()) => Self::Yes,
            Err(error) => Self::No(error),
        }
    }
}

/// A part of a large value. See [`Object::write_piece`].
#[cfg(feature = "firmware-update")]
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Piece {
    /// Where in the value it begins.
    pub offset: usize,
    /// The bytes. There may be none.
    pub bytes: Vec<u8>,
    /// Whether the value ends with it.
    pub is_last: bool,
    /// How long the whole value is. `None` when the server does not say, and what it says may be
    /// wrong.
    pub size: Option<usize>,
}

/// Values for the resources of an instance, by the resource's ID.
pub type Values = BTreeMap<u16, Contents>;

/// Why an object does not do what it is asked, or not yet.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// There is no answer yet. The object has taken a [`Ticket`](crate::Ticket) for it with
    /// [`Request::later`].
    ///
    /// Without a ticket, or as the later answer itself, it is an [`Internal`](Self::Internal)
    /// error.
    Later,
    /// 4.00: the values or the arguments are not ones the object takes.
    BadRequest,
    /// 4.01: this server ([`Request::server`]) may not do this. It is also the answer when the instances of a
    /// multiple-instance resource cannot be changed.
    Unauthorized,
    /// 4.04: there is no such thing now.
    NotFound,
    /// 4.05: the object does not do this.
    NotAllowed,
    /// 4.08: what comes before this piece is not there, so the server has to begin again.
    Incomplete,
    /// 4.13: there is no room for it.
    TooLarge,
    /// 5.00: it did not work.
    Internal,
    /// 5.03: it cannot be done now, and may be later. For what the object has begun, there is
    /// [`Later`](Self::Later).
    Unavailable,
}

/// What an [`Object`] is.
///
/// It can be a constant, or be put together at run time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Definition<'a> {
    /// The object's ID. It may not be 65535.
    pub id: u16,
    /// The object's version, which the server is told unless it is 1.0.
    pub version: Version,
    /// Whether there may be other instances than 0.
    pub multiple: bool,
    /// The resources it has or may have. Leave out the optional ones it never has.
    pub resources: &'a [Resource],
    /// Whether a bootstrap server writes and deletes its instances with [`Object::configure`]. For an
    /// object that is not it does so with what the object has for servers, or not at all: see
    /// [`Object`](Object#bootstrap).
    pub configurable: bool,
}

/// A resource of a [`Definition`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Resource {
    /// The resource's ID. It may not be 65535.
    pub id: u16,
    /// What a server can do with it.
    pub operations: Operations,
    /// The type of its values. `None` if it can only be executed.
    pub value_type: Option<ValueType>,
    /// Whether it has instances of its own.
    pub multiple: bool,
    /// Whether each instance of the object has it. A Create that lacks a mandatory resource which
    /// can be written is refused.
    pub mandatory: bool,
    /// Whether its values are for the device to say, and not for a bootstrap server: see
    /// [`fixed`](Self::fixed).
    pub fixed: bool,
    /// What its values can be, if the object says it: see [`within`](Self::within).
    pub range: Option<Range>,
    /// Whether a large value of it comes with [`Object::write_piece`]. With a [`range`](Self::range)
    /// it comes whole all the same.
    #[cfg(feature = "firmware-update")]
    pub in_pieces: bool,
}

/// What the values of a [`Resource`] can be: Range or Enumeration in the table of an object (LwM2M
/// Core 1.1, appendix D).
///
/// Of a number or a time this is about the number, and of a text or bytes about how many bytes there
/// are. It says nothing of a boolean or a link.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Range {
    /// From the first to the second, with both.
    Within(i64, i64),
    /// One of these.
    OneOf(&'static [i64]),
}

/// What a server can do with a [`Resource`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Operations {
    /// Read it.
    Read,
    /// Write it.
    Write,
    /// Read it and write it.
    ReadWrite,
    /// Execute it.
    Execute,
    /// Nothing. It has a value for the device itself, which only a bootstrap server writes.
    Bootstrap,
}

impl<'a> Definition<'a> {
    /// An object in version 1.0 that has only instance 0.
    pub const fn new(id: u16, resources: &'a [Resource]) -> Self {
        Self {
            id,
            version: Version(1, 0),
            multiple: false,
            resources,
            configurable: false,
        }
    }

    /// The same, in another version.
    pub const fn with_version(mut self, version: Version) -> Self {
        self.version = version;
        self
    }

    /// The same, but that may have any instances.
    pub const fn multiple(mut self) -> Self {
        self.multiple = true;
        self
    }

    /// The one that a client of LwM2M 1.0 has: in version 1.0, with the resources up to this one.
    pub(crate) fn of_1_0(mut self, last: u16) -> Self {
        let mut resources = self.resources.iter();
        let end = resources.position(|resource| resource.id > last);
        self.resources = end.map_or(self.resources, |end| self.resources.split_at(end).0);
        self.with_version(Version(1, 0))
    }

    /// The same, but that has [`Object::accepts`] and [`Object::configure`] for a bootstrap server.
    pub const fn configurable(mut self) -> Self {
        self.configurable = true;
        self
    }
}

impl Resource {
    /// An optional resource with one value that can be read.
    pub const fn read(id: u16, value_type: ValueType) -> Self {
        Self::new(id, Operations::Read, Some(value_type))
    }

    /// An optional resource with one value that can be written, but not read.
    pub const fn write(id: u16, value_type: ValueType) -> Self {
        Self::new(id, Operations::Write, Some(value_type))
    }

    /// An optional resource with one value that can be read and written.
    pub const fn read_write(id: u16, value_type: ValueType) -> Self {
        Self::new(id, Operations::ReadWrite, Some(value_type))
    }

    /// An optional resource that can be executed.
    pub const fn execute(id: u16) -> Self {
        Self::new(id, Operations::Execute, None)
    }

    /// An optional resource with one value that only a bootstrap server can write.
    pub const fn bootstrap(id: u16, value_type: ValueType) -> Self {
        Self::new(id, Operations::Bootstrap, Some(value_type))
    }

    /// The same, but mandatory.
    pub const fn mandatory(mut self) -> Self {
        self.mandatory = true;
        self
    }

    /// The same, but with instances of its own.
    pub const fn multiple(mut self) -> Self {
        self.multiple = true;
        self
    }

    /// The same, but that is for the device to say, of an object that a bootstrap server can otherwise
    /// [configure](Definition::configurable). It changes nothing for the other servers.
    ///
    /// When no server can write it, it is what only the device knows, such as what a sensor measures. A
    /// Bootstrap-Write of it is taken, as the specification has it (LwM2M Core 1.1, section 6.1.7.5), and
    /// the value there is stays that of the device: the object is not told. In an instance that is not
    /// there it gets 4.00, as the device has no value for it. **When a server can write it,
    /// a bootstrap server can too**, and the object gets the value.
    ///
    /// With [`bootstrap::Config::only_configurable`](crate::bootstrap::Config::only_configurable) a
    /// bootstrap server can write no resource that is `fixed`, also when a server can. A write of the
    /// resource gets 4.00. In one of a whole instance it is left out when it is optional, as one that the
    /// object does not have, and gets 4.00 when it is mandatory.
    pub const fn fixed(mut self) -> Self {
        self.fixed = true;
        self
    }

    /// The same, but with a [`Range`]: each value is from `min` to `max`, or that many bytes long.
    ///
    /// A server that writes another gets 4.00, before the object is asked, and nothing of what it
    /// wrote is taken (LwM2M Core 1.1, section 6.3.3). That holds for each write, a Create and a
    /// Bootstrap-Write too. When the object itself gives another, that is an error of the client, as
    /// one of a wrong type is: a server that reads it gets 5.00.
    ///
    /// ```
    /// use lwm2m_client::Resource;
    /// use lwm2m_core::data::ValueType;
    ///
    /// // In percent.
    /// const DIMMER: Resource = Resource::read_write(5851, ValueType::Integer).within(0, 100);
    /// // Up to 32 bytes.
    /// const NAME: Resource = Resource::read_write(5750, ValueType::String).within(0, 32);
    /// // A key of 128 or 256 bits.
    /// const KEY: Resource = Resource::write(26241, ValueType::Opaque).one_of(&[16, 32]);
    /// ```
    pub const fn within(mut self, min: i64, max: i64) -> Self {
        self.range = Some(Range::Within(min, max));
        self
    }

    /// The same, but each value is one of these, or as many bytes long. See
    /// [`within`](Self::within).
    pub const fn one_of(mut self, allowed: &'static [i64]) -> Self {
        self.range = Some(Range::OneOf(allowed));
        self
    }

    /// The same, but a value that is larger than a message comes piece by piece, with
    /// [`Object::write_piece`], and is never in memory as a whole. It has to be a resource with one
    /// value of [`ValueType::Opaque`] that can be written.
    ///
    /// With a [`Range`] this changes nothing: the value comes whole, so that its length is checked
    /// before the object has any of it.
    #[cfg(feature = "firmware-update")]
    pub const fn in_pieces(mut self) -> Self {
        self.in_pieces = true;
        self
    }

    const fn new(id: u16, operations: Operations, value_type: Option<ValueType>) -> Self {
        Self {
            id,
            operations,
            value_type,
            multiple: false,
            mandatory: false,
            fixed: false,
            range: None,
            #[cfg(feature = "firmware-update")]
            in_pieces: false,
        }
    }

    pub(crate) fn is_readable(&self) -> bool {
        matches!(self.operations, Operations::Read | Operations::ReadWrite)
    }

    pub(crate) fn is_writable(&self) -> bool {
        matches!(self.operations, Operations::Write | Operations::ReadWrite)
    }

    /// Whether the value is in the range, if there is one.
    pub(crate) fn allows(&self, value: &Value) -> bool {
        let Some(range) = self.range else {
            return true;
        };
        let number = match value {
            Value::Integer(number) | Value::Time(number) => i128::from(*number),
            Value::Unsigned(number) => i128::from(*number),
            Value::Float(number) => {
                return match range {
                    Range::Within(min, max) => (min as f64..=max as f64).contains(number),
                    Range::OneOf(allowed) => allowed.iter().any(|it| *it as f64 == *number),
                };
            }
            Value::String(text) => text.len() as i128,
            Value::Opaque(bytes) => bytes.len() as i128,
            _ => return true,
        };
        match range {
            Range::Within(min, max) => (min.into()..=max.into()).contains(&number),
            Range::OneOf(allowed) => allowed.iter().any(|it| i128::from(*it) == number),
        }
    }

    /// What the resource holds, in its type, unless it cannot hold this.
    pub(crate) fn fit(&self, contents: Contents) -> Option<Contents> {
        let value_type = self.value_type?;
        let fit = |value| convert(value, value_type).filter(|value| self.allows(value));
        match contents {
            Contents::Single(value) if !self.multiple => fit(value).map(Contents::Single),
            Contents::Multiple(values) if self.multiple => {
                let mut fitted = BTreeMap::new();
                for (id, value) in values {
                    fitted.insert(id, fit(value)?);
                }
                Some(Contents::Multiple(fitted))
            }
            _ => None,
        }
    }
}

/// The value in this type, if it is of it or is the same number in it.
fn convert(value: Value, to: ValueType) -> Option<Value> {
    if value.value_type() == Some(to) {
        return Some(value);
    }
    let number = match value {
        Value::Integer(number) => i128::from(number),
        Value::Unsigned(number) => i128::from(number),
        _ => return None,
    };
    /// Up to here an `f64` has every whole number.
    const EXACT: i128 = 1 << f64::MANTISSA_DIGITS;
    match to {
        ValueType::Integer => number.try_into().ok().map(Value::Integer),
        ValueType::Unsigned => number.try_into().ok().map(Value::Unsigned),
        ValueType::Time => number.try_into().ok().map(Value::Time),
        ValueType::Float if (-EXACT..=EXACT).contains(&number) => Some(Value::Float(number as f64)),
        _ => None,
    }
}

/// What a resource holds.
///
/// It is made from a [`Value`] or what makes one, such as `21.5.into()`, and for a
/// multiple-instance resource by collecting IDs with values.
///
/// A whole number, of [`Value::Integer`] or [`Value::Unsigned`], may be given for a resource of
/// any type of number or a time, if that can hold it.
#[derive(Clone, Debug, PartialEq)]
pub enum Contents {
    /// The value of a single-instance resource.
    Single(Value),
    /// The values of the instances of a multiple-instance resource, by ID. There may be none.
    Multiple(BTreeMap<u16, Value>),
}

impl<T: Into<Value>> From<T> for Contents {
    fn from(value: T) -> Self {
        Self::Single(value.into())
    }
}

impl<T: Into<Value>> FromIterator<(u16, T)> for Contents {
    fn from_iter<I: IntoIterator<Item = (u16, T)>>(values: I) -> Self {
        let values = values.into_iter().map(|(id, value)| (id, value.into()));
        Self::Multiple(by_id(values))
    }
}

/// Collects them. `collect` would sort them first, and that code takes kilobytes of flash.
pub(crate) fn by_id<T>(all: impl IntoIterator<Item = (u16, T)>) -> BTreeMap<u16, T> {
    let mut by_id = BTreeMap::new();
    for (id, it) in all {
        by_id.insert(id, it);
    }
    by_id
}

impl Contents {
    /// Adds a value at an instance, or `None` when there is one already or this is not multiple.
    pub(crate) fn add(&mut self, id: u16, value: Value) -> Option<()> {
        match self {
            Self::Single(_) => None,
            Self::Multiple(values) => match values.entry(id) {
                btree_map::Entry::Vacant(entry) => {
                    entry.insert(value);
                    Some(())
                }
                btree_map::Entry::Occupied(_) => None,
            },
        }
    }
}

/// The objects of a device.
///
/// It is a tuple of up to 12 objects, or an array or a `Vec` of one type of object. That type can
/// be `Box<dyn Object + Send>` or `&mut dyn Object`, for any number of different ones. Without the
/// `Send`, what runs the client cannot go to another thread, as `tokio::spawn` asks. When two have
/// the same ID, the first counts.
///
/// The client borrows them for each call, so that the application can use them in between.
pub trait Objects {
    /// The object at this index. They count from 0, with no gap.
    fn get(&mut self, index: usize) -> Option<&mut dyn Object>;
}

impl<T: Object> Objects for [T] {
    fn get(&mut self, index: usize) -> Option<&mut dyn Object> {
        self.get_mut(index).map(|object| object as &mut dyn Object)
    }
}

impl<T: Object, const N: usize> Objects for [T; N] {
    fn get(&mut self, index: usize) -> Option<&mut dyn Object> {
        Objects::get(self.as_mut_slice(), index)
    }
}

impl<T: Object> Objects for Vec<T> {
    fn get(&mut self, index: usize) -> Option<&mut dyn Object> {
        Objects::get(self.as_mut_slice(), index)
    }
}

impl<T: Objects + ?Sized> Objects for &mut T {
    fn get(&mut self, index: usize) -> Option<&mut dyn Object> {
        (**self).get(index)
    }
}

impl<T: Objects + ?Sized> Objects for Box<T> {
    fn get(&mut self, index: usize) -> Option<&mut dyn Object> {
        (**self).get(index)
    }
}

macro_rules! objects_for_tuples {
    ($($name:ident $index:tt)+) => {
        objects_for_tuples!(@shorter [] $($name $index)+);
    };
    (@shorter [$($name:ident $index:tt)*]) => {};
    (@shorter [$($name:ident $index:tt)*] $next:ident $next_index:tt $($rest:tt)*) => {
        impl<$($name: Object,)* $next: Object> Objects for ($($name,)* $next,) {
            fn get(&mut self, index: usize) -> Option<&mut dyn Object> {
                match index {
                    $($index => Some(&mut self.$index),)*
                    $next_index => Some(&mut self.$next_index),
                    _ => None,
                }
            }
        }
        objects_for_tuples!(@shorter [$($name $index)* $next $next_index] $($rest)*);
    };
}

objects_for_tuples!(A 0 B 1 C 2 D 3 E 4 F 5 G 6 H 7 I 8 J 9 K 10 L 11);

/// All of the trait, so that none of its defaults hide what the object behind does.
macro_rules! object_behind {
    ($pointer:ty) => {
        impl<T: Object + ?Sized> Object for $pointer {
            fn definition(&self) -> Definition<'_> {
                (**self).definition()
            }
            fn instances(&self) -> Vec<u16> {
                (**self).instances()
            }
            fn has(&self, instance: u16, resource: u16) -> bool {
                (**self).has(instance, resource)
            }
            fn read(
                &mut self,
                instance: u16,
                resource: u16,
                request: &mut Request<Contents>,
            ) -> Result<Contents, Error> {
                (**self).read(instance, resource, request)
            }
            fn resource_instances(
                &mut self,
                instance: u16,
                resource: u16,
                request: &mut Request<Contents>,
            ) -> Result<Vec<u16>, Error> {
                (**self).resource_instances(instance, resource, request)
            }
            fn write(
                &mut self,
                instance: u16,
                values: Values,
                request: &mut Request,
            ) -> Result<(), Error> {
                (**self).write(instance, values, request)
            }
            #[cfg(feature = "firmware-update")]
            fn write_piece(
                &mut self,
                instance: u16,
                resource: u16,
                piece: Piece,
                request: &mut Request,
            ) -> Result<(), Error> {
                (**self).write_piece(instance, resource, piece, request)
            }
            #[cfg(feature = "firmware-update")]
            fn write_ended(&mut self, instance: u16, resource: u16, server: u16) {
                (**self).write_ended(instance, resource, server);
            }
            fn can_write(&self, changes: &BTreeMap<u16, Values>, server: u16) -> CanWrite {
                (**self).can_write(changes, server)
            }
            fn replace(
                &mut self,
                instance: u16,
                values: Values,
                request: &mut Request,
            ) -> Result<(), Error> {
                (**self).replace(instance, values, request)
            }
            fn execute(
                &mut self,
                instance: u16,
                resource: u16,
                arguments: &Arguments,
                request: &mut Request,
            ) -> Result<(), Error> {
                (**self).execute(instance, resource, arguments, request)
            }
            fn create(
                &mut self,
                instances: BTreeMap<u16, Values>,
                request: &mut Request,
            ) -> Result<(), Error> {
                (**self).create(instances, request)
            }
            fn delete(&mut self, instance: u16, request: &mut Request) -> Result<(), Error> {
                (**self).delete(instance, request)
            }
            #[cfg(feature = "access-control")]
            fn access_control(&mut self) -> Option<&mut crate::objects::AccessControl> {
                (**self).access_control()
            }
            #[cfg(feature = "access-control")]
            fn checks_access(&self) -> bool {
                (**self).checks_access()
            }
            fn hidden_size(&self, instance: u16, resource: u16) -> Option<usize> {
                (**self).hidden_size(instance, resource)
            }
            fn accepts(&self, changes: &BTreeMap<u16, Change>) -> bool {
                (**self).accepts(changes)
            }
            fn configure(&mut self, changes: BTreeMap<u16, Change>) {
                (**self).configure(changes);
            }
            fn alert_received(&mut self, instance: u16, alert: u8) {
                (**self).alert_received(instance, alert);
            }
            fn default_binding(&mut self, instance: u16, binding: &str) {
                (**self).default_binding(instance, binding);
            }
            fn client_is(&mut self, version: ProtocolVersion, binding: Option<&str>) {
                (**self).client_is(version, binding);
            }
        }
    };
}

object_behind!(&mut T);
object_behind!(Box<T>);
