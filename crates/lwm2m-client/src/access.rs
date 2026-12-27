//! Whether a server may do what it asks (LwM2M Core 1.1, section 8.2).
//!
//! A server's request gets to an object through a `Target` of the dispatcher, which is only made
//! with a [`Need`]. So an operation cannot leave out to say which right it takes.
//!
//! Without the feature `access-control` each server may do everything.
//!
//! That is also so while the Access Control object has no instances. So the last one only goes where
//! the specification has it go. There are two places that take any away:
//!
//! - [`AccessControl::forget`], for all that a server deletes, at once or once the object answers. It
//!   keeps the last, unless its owner has deleted what it is about. With
//!   [`Config::keep_last_rights`](crate::Config::keep_last_rights) it does so also then.
//! - [`Changes::check`](crate::bootstrap::Changes), for all that a bootstrap changes: when the
//!   server finishes, and again when the changes are stored and the objects get them. It refuses
//!   those that take the last one away ([`opens`]), unless the bootstrap server has deleted the whole
//!   object, or each instance, or the account of its owner. It also refuses them when a write of rights
//!   got an error, and the bootstrap server has not deleted the whole object since. With
//!   [`Config::keep_rights`](crate::bootstrap::Config::keep_rights) only that counts, and any error
//!   that may be about rights does. The errors are noted where every answer to the bootstrap server
//!   passes, also those of the block-wise transfer, whose requests the session never hears of: see
//!   [`Refused`].
//!
//! After a restart there is what was stored, so that holds as long as that is all of it.

#[cfg(feature = "access-control")]
mod object;

use alloc::vec::Vec;

#[cfg(feature = "access-control")]
use core::mem;

#[cfg(feature = "access-control")]
use lwm2m_core::{
    blockwise::{Observer, Transfers},
    bootstrap::BOOTSTRAP_PATH,
    coap::{CoapOption, MessageClass, Packet, RequestType},
};
use lwm2m_core::{data::Node, path::Path, registration::ProtocolVersion};

use crate::{Event, object::Objects};

#[cfg(feature = "access-control")]
pub use object::{AccessControl, AccessControlInstance, AccessRights};

/// A right that an operation takes (LwM2M Core 1.1, table 8.2.-1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Right {
    /// For a Read, an Observe, a notification, a Write-Attributes and a Send.
    Read,
    Write,
    Execute,
    Delete,
    /// To an object, and not to an instance.
    Create,
}

/// What a server has to have to get to an object.
#[derive(Clone, Copy, Debug)]
#[cfg_attr(
    not(feature = "access-control"),
    expect(dead_code, reason = "nothing is checked")
)]
pub(crate) enum Need {
    /// Nothing, as for a Discover.
    Nothing,
    /// This right. The server is the one with this instance of the Server object, and is spoken to
    /// in this version.
    Right(Right, u16, ProtocolVersion),
}

/// The instances of an object that a server may do something to. Without the feature it takes no
/// memory, and what looks at it is not compiled in.
pub(crate) struct Permitted {
    /// `None` is all, also those that are not there yet, and so the answer when it may create one.
    #[cfg(feature = "access-control")]
    only: Option<Vec<u16>>,
}

impl Permitted {
    pub(crate) const ALL: Self = Self {
        #[cfg(feature = "access-control")]
        only: None,
    };

    pub(crate) fn is_all(&self) -> bool {
        #[cfg(feature = "access-control")]
        return self.only.is_none();
        #[cfg(not(feature = "access-control"))]
        true
    }

    #[cfg_attr(
        not(feature = "access-control"),
        expect(unused_variables, reason = "nothing is checked")
    )]
    pub(crate) fn has(&self, instance: u16) -> bool {
        #[cfg(feature = "access-control")]
        return (self.only.as_ref()).is_none_or(|only| only.contains(&instance));
        #[cfg(not(feature = "access-control"))]
        true
    }
}

/// The instances of an object that a server may do this to.
#[cfg(feature = "access-control")]
pub(crate) fn permitted(objects: &mut dyn Objects, object: u16, need: Need) -> Permitted {
    use crate::bootstrap::{
        Changes,
        view::{SERVER, View},
    };

    let Need::Right(right, server, version) = need else {
        return Permitted::ALL;
    };
    if !is_on(objects) {
        return Permitted::ALL;
    }
    let changes = Changes::default();
    let mut view = View {
        objects,
        changes: &changes,
    };
    // The only server there is has all rights there (LwM2M 1.0.2, sections 7.3 and 7.3.2.1). From
    // 1.1 on what the object says goes for it too.
    if version == ProtocolVersion::V1_0 && view.instances(SERVER).len() == 1 {
        return Permitted::ALL;
    }
    let server = view.short_server_id(SERVER, server);
    let only = match (server, control(objects)) {
        (Some(server), Some(control)) => control.permitted(object, right, server),
        _ => Some(Vec::new()),
    };
    Permitted { only }
}

#[cfg(not(feature = "access-control"))]
pub(crate) fn permitted(_: &mut dyn Objects, _: u16, _: Need) -> Permitted {
    Permitted::ALL
}

/// Whether an Access Control object says anything. Also when it is not ours and does not say that it
/// checks by itself: most likely it has ours inside, and does not pass that on.
#[cfg(feature = "access-control")]
fn is_on(objects: &mut dyn Objects) -> bool {
    use crate::bootstrap::view::{ACCESS_CONTROL, find};

    let Some(object) = find(objects, ACCESS_CONTROL) else {
        return false;
    };
    match object.access_control() {
        Some(control) => !control.instances.is_empty(),
        None => !object.checks_access() && !object.instances().is_empty(),
    }
}

/// The Access Control object, if there is one that says anything. Without instances each server has
/// all rights (LwM2M Core 1.1, sections 8 and 8.2.1).
#[cfg(feature = "access-control")]
fn control(objects: &mut dyn Objects) -> Option<&mut AccessControl> {
    use crate::bootstrap::view::{ACCESS_CONTROL, find};

    let control = find(objects, ACCESS_CONTROL)?.access_control()?;
    (!control.instances.is_empty()).then_some(control)
}

/// Whether every server would get all rights without the bootstrap server having asked for it, when
/// there were `before` instances and are `after`. `asked` is what it said, if it did. If it did not,
/// each of them was deleted by itself, or with the account of its owner, or by its owner. That is
/// enough by the specification, but not when the application `keeps` the rights.
#[cfg(feature = "access-control")]
fn opens(before: usize, after: usize, asked: Option<bool>, keeps: bool) -> bool {
    after == 0 && !asked.unwrap_or(before == 0 || !keeps)
}

/// The same for these changes of a bootstrap. An object that checks by itself has its own way, and
/// one that is not configurable stays as it is.
#[cfg(feature = "access-control")]
pub(crate) fn would_open(
    changes: &crate::bootstrap::Changes,
    keeps: bool,
    objects: &mut dyn Objects,
) -> bool {
    use crate::bootstrap::view::{ACCESS_CONTROL, View, find};

    let object = find(objects, ACCESS_CONTROL)
        .filter(|object| !object.checks_access() && object.definition().configurable);
    let Some(object) = object else {
        return false;
    };
    let before = object.instances().len();
    let after = View { objects, changes }.instances(ACCESS_CONTROL).len();
    opens(before, after, changes.opens(), keeps)
}

/// What requests of the bootstrap server were about that got an error, whatever part of the client
/// answered them.
///
/// One that cannot be parsed, or has too many options, is not among them. It gets a reset and no
/// answer, and nobody knows what it was about.
#[cfg(feature = "access-control")]
#[derive(Clone, Copy)]
pub(crate) struct Refused(u8);

#[cfg(feature = "access-control")]
impl Refused {
    const ANY: u8 = 1;
    const WRITE: u8 = 2;

    /// Has these transfers note it.
    pub(crate) fn watch(transfers: &mut Transfers) {
        transfers.watch_refused(Self::of);
    }

    /// What was noted since it was taken last.
    pub(crate) fn seen(transfers: &Transfers) -> Self {
        Self(transfers.refused())
    }

    /// The same, and forgets it.
    pub(crate) fn take(transfers: &mut Transfers) -> Self {
        Self(transfers.take_refused())
    }

    /// It is about rights unless the path is clearly that of another object, or of the
    /// Bootstrap-Finish. A normal bootstrap gets errors there: it deletes what the device does not
    /// have. What cannot be read counts.
    fn of(request: &Packet) -> u8 {
        let mut segments = request
            .get_option(CoapOption::UriPath)
            .into_iter()
            .flatten();
        let first = segments.next().map(|segment| str::from_utf8(segment));
        let is_elsewhere = match first {
            Some(Ok(BOOTSTRAP_PATH)) => true,
            Some(Ok(first)) => match Path::from_segments([first]) {
                Ok(Path::Object(object)) => object != crate::bootstrap::view::ACCESS_CONTROL,
                _ => false,
            },
            Some(Err(_)) | None => false,
        };
        match request.header.code {
            _ if is_elsewhere => 0,
            MessageClass::Request(RequestType::Get | RequestType::Delete) => Self::ANY,
            _ => Self::ANY | Self::WRITE,
        }
    }

    pub(crate) fn may_be_about_rights(self) -> bool {
        self.0 & Self::ANY != 0
    }

    /// Whether one of them was to give rights.
    pub(crate) fn wrote_rights(self) -> bool {
        self.0 & Self::WRITE != 0
    }
}

/// Whether there is room for the rights to this many new instances.
#[cfg(feature = "access-control")]
pub(crate) fn has_room(objects: &mut dyn Objects, new: usize) -> bool {
    control(objects)
        .is_none_or(|control| control.instances.len().saturating_add(new) <= control.max_instances)
}

#[cfg(not(feature = "access-control"))]
pub(crate) fn has_room(_: &mut dyn Objects, _: usize) -> bool {
    true
}

/// Has the rights to instances come and go with them (LwM2M Core 1.1, section 8.1.2.2), after these
/// events of a request of the server with this instance of the Server object. Returns what that did.
/// The last instance stays unless that server owns it, and with `keep_last` also then.
#[cfg(feature = "access-control")]
pub(crate) fn follow(
    events: &[Event],
    server: u16,
    keep_last: bool,
    objects: &mut dyn Objects,
) -> Vec<Event> {
    use crate::bootstrap::{
        Changes,
        view::{SERVER, View},
    };

    let mut followed = Vec::new();
    for event in events {
        match *event {
            Event::Created(Path::Instance(object, instance)) => {
                let changes = Changes::default();
                let mut view = View {
                    objects: &mut *objects,
                    changes: &changes,
                };
                if let Some(owner) = view.short_server_id(SERVER, server)
                    && let Some(control) = control(objects)
                {
                    let rights = AccessControlInstance::new(object, instance, owner);
                    let id = control.put(rights);
                    followed.extend(id.map(|id| Event::Created(object::path(id))));
                }
            }
            Event::Deleted(Path::Instance(object, instance)) => {
                let changes = Changes::default();
                let mut view = View {
                    objects: &mut *objects,
                    changes: &changes,
                };
                let server = view.short_server_id(SERVER, server);
                if let Some(control) = control(objects) {
                    let keep_last = keep_last || !control.is_owner(server, object, instance);
                    let removed = control.forget(object, instance, keep_last).into_iter();
                    followed.extend(removed.map(|id| Event::Deleted(object::path(id))));
                }
            }
            _ => {}
        }
    }
    followed
}

#[cfg(not(feature = "access-control"))]
pub(crate) fn follow(_: &[Event], _: u16, _: bool, _: &mut dyn Objects) -> Vec<Event> {
    Vec::new()
}

/// Whether who may do what is said at this path, above it or below it, so that a change there may
/// take a right from a server.
#[cfg(feature = "access-control")]
pub(crate) fn is_said_at(path: Path) -> bool {
    use crate::bootstrap::view::ACCESS_CONTROL;

    path == Path::Root || Path::Object(ACCESS_CONTROL).contains(&path)
}

#[cfg(not(feature = "access-control"))]
pub(crate) fn is_said_at(_: Path) -> bool {
    false
}

/// Where a server may see something else once what is at this path has changed.
#[cfg(feature = "access-control")]
pub(crate) fn reach(path: Path) -> Path {
    match is_said_at(path) {
        true => Path::Root,
        false => path,
    }
}

#[cfg(not(feature = "access-control"))]
pub(crate) fn reach(path: Path) -> Path {
    path
}

/// The instances that an answer has something of. Without the feature it takes no memory.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct Origins(#[cfg(feature = "access-control")] Vec<(u16, u16)>);

impl Origins {
    #[cfg_attr(
        not(feature = "access-control"),
        expect(unused_variables, reason = "nothing is checked")
    )]
    pub(crate) fn of(nodes: &[Node]) -> Self {
        #[cfg(feature = "access-control")]
        {
            let instances = nodes.iter().filter_map(|node| match node.path {
                Path::Root | Path::Object(_) => None,
                Path::Instance(object, instance)
                | Path::Resource(object, instance, _)
                | Path::ResourceInstance(object, instance, ..) => Some((object, instance)),
            });
            // Those of one instance follow each other.
            let mut origins: Vec<_> = instances.collect();
            origins.dedup();
            Self(origins)
        }
        #[cfg(not(feature = "access-control"))]
        Self()
    }
}

/// What the large answers have that the server has not fetched all of, so that those go to which it
/// loses the right (LwM2M Core 1.1, section 8.2).
#[cfg(feature = "access-control")]
#[derive(Default)]
pub(crate) struct Kept {
    /// There are no more than `transfers` keeps answers.
    answers: Vec<(Observer, Origins)>,
    /// Whether rights may have changed since the last look.
    pub(crate) is_told: bool,
}

#[cfg(feature = "access-control")]
impl Kept {
    /// Notes what the last answer to this request has.
    pub(crate) fn note(&mut self, observer: Observer, origins: Origins, transfers: &Transfers) {
        (self.answers).retain(|(other, _)| !other.is_same(&observer) && transfers.is_kept(other));
        if transfers.is_kept(&observer) {
            self.answers.push((observer, origins));
        }
    }

    /// Drops the answers with something that the server may not read any more, and gives those.
    pub(crate) fn look(
        &mut self,
        transfers: &mut Transfers,
        mut may: impl FnMut(u16, u16) -> bool,
    ) -> Vec<Observer> {
        if !mem::take(&mut self.is_told) {
            return Vec::new();
        }
        let is_lost = |(_, origins): &mut (Observer, Origins)| {
            !origins
                .0
                .iter()
                .all(|(object, instance)| may(*object, *instance))
        };
        let lost = self.answers.extract_if(.., is_lost);
        let lost = lost.map(|(observer, _)| observer).collect::<Vec<_>>();
        for observer in &lost {
            transfers.forget_response(observer);
        }
        lost
    }
}
