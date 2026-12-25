//! Large values that a server writes, which an object takes piece by piece.

use alloc::vec::Vec;
use core::{mem, time::Duration};

use lwm2m_core::{
    blockwise::{Body, Event},
    path::Path,
    random::Random,
};

use super::{Client, State};
use crate::{
    dispatch::{Dispatcher, Place, check_options},
    object::{Error, Objects, Piece},
};

/// What the client knows of the values that come in pieces.
#[derive(Default)]
pub(super) struct Uploads {
    /// Those that came to an object. Some may be done.
    known: Vec<Upload>,
    /// The resources of those that ended when there was no object at hand to be told.
    lost: Vec<Place>,
    /// The instances that may have changed with no event that says so, for the clients of other
    /// servers. Each is there once, so there is no more than the objects have.
    changed: Vec<Path>,
}

/// A value that comes in pieces.
struct Upload {
    /// Which transfer of the server it is.
    transfer: u32,
    place: Place,
    /// How many bytes of the first block are not of the value.
    skip: usize,
    /// How long the value is, if the format says so.
    length: Option<usize>,
}

impl<R: Random> Client<R> {
    /// Takes a datagram.
    pub(super) fn receive_pieces(
        &mut self,
        datagram: &[u8],
        objects: &mut dyn Objects,
        now: Duration,
    ) {
        // Any server may begin again with this one.
        self.end_lost_uploads(objects);
        let dispatcher = &self.dispatcher;
        self.transfers.receive_as(datagram, now, |request| {
            match dispatcher.in_pieces(request, objects) {
                Some(_) => Body::Pieces,
                None => Body::Whole(usize::MAX),
            }
        });
    }

    pub(super) fn handle_upload(&mut self, event: Event, objects: &mut dyn Objects, now: Duration) {
        match event {
            Event::Piece {
                transfer,
                offset,
                more,
                size,
                mut request,
            } => {
                // As for any other request.
                if !matches!(
                    self.state,
                    State::Registered(_) | State::Deregistering { .. }
                ) {
                    return self.transfers.ignore(&request);
                }
                if offset == 0
                    && let Err(refusal) = check_options(&request)
                {
                    // Before the object knows of it.
                    let _ = self.respond(&request, Dispatcher::refuse(refusal));
                    return;
                }
                if offset == 0
                    && let Some((place, (skip, length))) =
                        self.dispatcher.in_pieces(&request, objects)
                {
                    let transfers = &self.transfers;
                    let known = &mut self.uploads.known;
                    known.retain(|upload| transfers.is_receiving(upload.transfer));
                    known.push(Upload {
                        transfer,
                        place,
                        skip,
                        length: length.or(size),
                    });
                }
                let mut bytes = mem::take(&mut request.payload);
                let mut known = self.uploads.known.iter();
                let upload = known.find(|upload| upload.transfer == transfer);
                let Some(&Upload {
                    place,
                    skip,
                    length,
                    ..
                }) = upload
                else {
                    let refusal = Dispatcher::refuse(Error::Incomplete);
                    let _ = self.respond(&request, refusal);
                    return;
                };
                if offset == 0 {
                    bytes.drain(..skip.min(bytes.len()));
                }
                let piece = Piece {
                    offset: offset.saturating_sub(skip),
                    bytes,
                    is_last: !more,
                    size: length,
                };
                let end = piece.offset.saturating_add(piece.bytes.len());
                if skip > 0 && length.is_some_and(|length| end > length || !more && end < length) {
                    // The format says another length than there is.
                    if offset == 0 {
                        // The object knows nothing of it.
                        self.uploads.known.pop();
                    }
                    let refusal = Dispatcher::refuse(Error::BadRequest);
                    let _ = self.respond(&request, refusal);
                    return;
                }
                let expires = now.saturating_add(self.patience);
                self.ask_with(
                    request,
                    expires,
                    None,
                    objects,
                    now,
                    |dispatcher, request, asking, objects| {
                        dispatcher.write_piece(request, place, piece, asking, objects)
                    },
                );
                if offset == 0 {
                    // What is beside it may say that a value is on its way.
                    self.changed_beside(place);
                }
            }
            Event::PiecesEnded(transfer) => {
                let known = &mut self.uploads.known;
                if let Some(index) = known.iter().position(|upload| upload.transfer == transfer) {
                    let place = known.swap_remove(index).place;
                    self.end_upload(place, objects);
                }
            }
            _ => {}
        }
    }

    /// Notes that the values on their way do not come any more, for when the connection or the
    /// registration ends. What the server still sends of them is refused.
    pub(super) fn lose_uploads(&mut self) {
        for upload in self.uploads.known.drain(..) {
            if self.transfers.is_receiving(upload.transfer) {
                self.uploads.lost.push(upload.place);
            }
        }
    }

    pub(super) fn has_lost_uploads(&self) -> bool {
        !self.uploads.lost.is_empty()
    }

    /// Tells the objects of what was lost.
    pub(super) fn end_lost_uploads(&mut self, objects: &mut dyn Objects) {
        for place in mem::take(&mut self.uploads.lost) {
            self.end_upload(place, objects);
        }
    }

    fn end_upload(&mut self, (object, instance, resource): Place, objects: &mut dyn Objects) {
        let mut index = 0;
        while let Some(found) = objects.get(index) {
            if found.definition().id == object {
                found.write_ended(instance, resource, self.server_instance);
                break;
            }
            index += 1;
        }
        self.changed_beside((object, instance, resource));
    }

    fn changed_beside(&mut self, (object, instance, _): Place) {
        let path = Path::Instance(object, instance);
        self.changed(path);
        if !self.uploads.changed.contains(&path) {
            self.uploads.changed.push(path);
        }
    }

    /// Takes what the clients of other servers are to be told of.
    pub(super) fn take_changed_beside(&mut self) -> Vec<Path> {
        mem::take(&mut self.uploads.changed)
    }
}
