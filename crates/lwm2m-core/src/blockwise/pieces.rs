//! Requests in blocks that are handed over block by block, and never held whole.

use alloc::vec::Vec;
use core::time::Duration;

use coap_lite::{CoapOption, Packet, ResponseType};

use super::{
    Block, Event, Key, Transfers, bare, differs, resource, size_option, smaller, whole, without,
};

/// A request that is handed over block by block.
pub(super) struct Stream {
    id: u32,
    key: Key,
    /// The first block, without its payload.
    first: Packet,
    /// What it says of the blocks of the response.
    block2: Option<Block>,
    /// Where the next block starts.
    next: usize,
    /// The block that the caller has yet to answer.
    asked: Option<Asked>,
    /// `None` until the time is known.
    pub(super) expires: Option<Duration>,
}

struct Asked {
    id: u16,
    token: Vec<u8>,
    offset: usize,
    more: bool,
}

impl Stream {
    fn waits_for(&self, request: &Packet) -> bool {
        self.asked.as_ref().is_some_and(|asked| {
            asked.id == request.header.message_id && asked.token == request.get_token()
        })
    }
}

/// The path that a request is to.
fn path(request: &Packet) -> impl Iterator<Item = &Vec<u8>> {
    let segments = request.get_option(CoapOption::UriPath);
    segments.into_iter().flatten()
}

impl Transfers {
    /// Whether the request with this [`Event::Piece::transfer`] is still being received, as far as
    /// the caller knows: it is until its [`Event::PiecesEnded`] is taken.
    #[doc(hidden)]
    pub fn is_receiving(&self, transfer: u32) -> bool {
        let ended = Event::PiecesEnded(transfer);
        self.streams.iter().any(|stream| stream.id == transfer) || self.events.contains(&ended)
    }

    pub(super) fn has_stream(&self, request: &Packet) -> bool {
        let key = Key::of(request);
        self.streams.iter().any(|stream| stream.key == key)
    }

    /// Ends the request in pieces to the same resource, for one that takes its place. One in blocks
    /// does so with any query, as there is only one in pieces to a path.
    pub(super) fn end_stream_like(&mut self, request: &Packet, in_blocks: bool) {
        self.end_streams(|stream| match in_blocks {
            true => path(&stream.first).eq(path(request)),
            false => resource(&stream.first) == resource(request),
        });
    }

    /// Ends those that the peer did not go on with.
    pub(super) fn end_idle_streams(&mut self, now: Duration) {
        self.end_streams(|stream| stream.expires.is_some_and(|expires| expires <= now));
    }

    fn end_streams(&mut self, ends: impl Fn(&Stream) -> bool) {
        let events = &mut self.events;
        self.streams.retain(|stream| {
            let ends = ends(stream);
            if ends {
                events.push_back(Event::PiecesEnded(stream.id));
            }
            !ends
        });
    }

    /// Hands over a block, if it is the next of its request. One that is not changes nothing, as it
    /// may be an old one that the network repeats.
    pub(super) fn receive_piece(
        &mut self,
        packet: Packet,
        block: Block,
        block2: Option<Block>,
        now: Duration,
    ) {
        if block.more && packet.payload.len() != block.size.bytes() {
            return self.reply(&packet, bare(ResponseType::BadRequest));
        }
        if block.num == 0 {
            if self.uploads.len() + self.streams.len() >= self.params.max_transfers {
                return self.reply(&packet, self.in_one_block());
            }
            self.next_stream = self.next_stream.wrapping_add(1);
            self.streams.push(Stream {
                id: self.next_stream,
                key: Key::of(&packet),
                first: without(&packet, &[]),
                block2: None,
                next: 0,
                asked: None,
                expires: None,
            });
        }
        let key = Key::of(&packet);
        let stream = self.streams.iter_mut().find(|stream| {
            stream.key == key
                && stream.asked.is_none()
                && stream.next == block.offset()
                && !differs(&stream.first, &packet, CoapOption::ContentFormat)
        });
        let Some(stream) = stream else {
            return self.reply(&packet, bare(ResponseType::RequestEntityIncomplete));
        };
        stream.next = stream.next.saturating_add(packet.payload.len());
        stream.asked = Some(Asked {
            id: packet.header.message_id,
            token: packet.get_token().to_vec(),
            offset: block.offset(),
            more: block.more,
        });
        stream.expires = Some(now.saturating_add(self.params.idle_timeout));
        stream.block2 = smaller(stream.block2, block2);
        let (transfer, block2) = (stream.id, stream.block2);
        self.remember_asked(&packet, key, Some(block), block2);
        let size = size_option(&packet, CoapOption::Size1);
        self.events.push_back(Event::Piece {
            transfer,
            offset: block.offset(),
            more: block.more,
            size,
            request: whole(packet),
        });
    }

    /// Takes note of the answer to a piece. One that is an error ends the request.
    pub(super) fn answer_piece(&mut self, request: &Packet, succeeded: bool) {
        let mut streams = self.streams.iter_mut();
        let Some(index) = streams.position(|stream| stream.waits_for(request)) else {
            return;
        };
        let stream = &mut self.streams[index];
        let more = stream.asked.take().is_some_and(|asked| asked.more);
        if succeeded && more {
            // The peer has the time from now on.
            stream.expires = None;
            return;
        }
        let stream = self.streams.swap_remove(index);
        if !succeeded {
            self.events.push_back(Event::PiecesEnded(stream.id));
        }
    }

    /// Goes back to before a piece was handed over. Returns whether the request was one.
    pub(super) fn ignore_piece(&mut self, request: &Packet) -> bool {
        let mut streams = self.streams.iter_mut();
        let Some(index) = streams.position(|stream| stream.waits_for(request)) else {
            return false;
        };
        let stream = &mut self.streams[index];
        stream.next = stream.asked.take().map_or(0, |asked| asked.offset);
        if stream.next == 0 {
            self.streams.swap_remove(index);
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use alloc::{vec, vec::Vec};
    use core::time::Duration;

    use coap_lite::{CoapOption, MessageClass, MessageType, Packet, RequestType, ResponseType};

    use super::super::{Admission, BlockSize, Body, Event, Params, Transfers};

    const NOW: Duration = Duration::from_secs(5);

    fn transfers(block_size: BlockSize) -> Transfers {
        let params = Params {
            block_size,
            ..Params::default()
        };
        Transfers::new(params, 1)
    }

    /// A block of `size` bytes, with its number.
    fn block(id: u16, number: u8, more: bool, size: BlockSize) -> Vec<u8> {
        let mut packet = Packet::new();
        packet.header.set_type(MessageType::Confirmable);
        packet.header.code = MessageClass::Request(RequestType::Put);
        packet.header.message_id = id;
        packet.set_token(id.to_be_bytes().to_vec());
        packet.add_option(CoapOption::UriPath, b"a".to_vec());
        let exponent = size.bytes().trailing_zeros() as u8 - 4;
        let option = number << 4 | u8::from(more) << 3 | exponent;
        packet.add_option(CoapOption::Block1, vec![option]);
        packet.payload = vec![number; size.bytes()];
        packet.to_bytes().unwrap()
    }

    fn receive(transfers: &mut Transfers, datagram: &[u8], now: Duration) {
        transfers.receive_as(datagram, now, |_| Admission::Take, |_| Body::Pieces);
    }

    fn piece(transfers: &mut Transfers) -> (u32, usize, Packet) {
        match transfers.poll_event() {
            Some(Event::Piece {
                transfer,
                offset,
                request,
                ..
            }) => (transfer, offset, request),
            other => panic!("{other:?}"),
        }
    }

    fn respond(transfers: &mut Transfers, request: &Packet, code: ResponseType) -> Packet {
        let mut response = Packet::new();
        response.header.code = MessageClass::Response(code);
        transfers.respond(request, response).unwrap();
        sent(transfers)
    }

    fn sent(transfers: &mut Transfers) -> Packet {
        Packet::from_bytes(&transfers.poll_transmit(NOW).unwrap()).unwrap()
    }

    #[test]
    fn the_peer_is_told_of_the_size_that_is_wanted_and_may_change_to_it() {
        let mut transfers = transfers(BlockSize::B32);
        receive(&mut transfers, &block(1, 0, true, BlockSize::B64), NOW);
        let (first, offset, request) = piece(&mut transfers);
        assert_eq!(offset, 0);
        let answer = respond(&mut transfers, &request, ResponseType::Continue);
        assert_eq!(answer.header.get_code(), "2.31");
        let option = answer.get_first_option(CoapOption::Block1);
        assert_eq!(option, Some(&vec![1 << 3 | 1]));
        // The number counts in blocks of the new size (RFC 7959, section 2.5).
        receive(&mut transfers, &block(2, 2, false, BlockSize::B32), NOW);
        let (transfer, offset, request) = piece(&mut transfers);
        assert_eq!((transfer, offset), (first, 64));
        respond(&mut transfers, &request, ResponseType::Changed);
        assert!(!transfers.is_receiving(first));
        assert_eq!(transfers.poll_event(), None);
        assert_eq!(transfers.poll_timeout(), None);
    }

    /// RFC 7959, section 2.9.3.
    #[test]
    fn a_request_in_pieces_that_there_is_no_room_for_is_told_what_size_there_is() {
        let params = Params {
            max_transfers: 0,
            ..Params::default()
        };
        let mut transfers = Transfers::new(params, 1);
        receive(&mut transfers, &block(1, 0, true, BlockSize::B32), NOW);
        assert_eq!(transfers.poll_event(), None);
        let answer = sent(&mut transfers);
        assert_eq!(answer.header.get_code(), "4.13");
        let size = answer.get_first_option(CoapOption::Size1);
        assert_eq!(size, Some(&vec![4, 0]));
    }

    #[test]
    fn a_response_other_than_continue_is_the_final_one() {
        let codes = [
            (ResponseType::Continue, true),
            (ResponseType::Changed, false),
            (ResponseType::InternalServerError, false),
        ];
        for (code, more) in codes {
            let mut transfers = transfers(BlockSize::B32);
            receive(&mut transfers, &block(1, 0, true, BlockSize::B32), NOW);
            let (_, _, request) = piece(&mut transfers);
            let answer = respond(&mut transfers, &request, code);
            let option = answer.get_first_option(CoapOption::Block1);
            assert_eq!(option, Some(&vec![u8::from(more) << 3 | 1]));
        }
    }

    #[test]
    fn a_response_to_pieces_has_the_blocks_that_the_first_asked_for() {
        let mut transfers = transfers(BlockSize::B32);
        let first = block(1, 0, true, BlockSize::B32);
        let mut first = Packet::from_bytes(&first).unwrap();
        first.add_option(CoapOption::Block2, vec![]);
        receive(&mut transfers, &first.to_bytes().unwrap(), NOW);
        let (_, _, request) = piece(&mut transfers);
        respond(&mut transfers, &request, ResponseType::Continue);
        receive(&mut transfers, &block(2, 1, false, BlockSize::B32), NOW);
        let (_, _, request) = piece(&mut transfers);
        let mut response = Packet::new();
        response.header.code = MessageClass::Response(ResponseType::Changed);
        response.payload = vec![0; 20];
        transfers.respond(&request, response).unwrap();
        assert_eq!(sent(&mut transfers).payload.len(), 16);
    }

    #[test]
    fn a_block_is_handed_over_once_while_it_is_not_answered() {
        let mut transfers = transfers(BlockSize::B32);
        let datagram = block(1, 0, true, BlockSize::B32);
        receive(&mut transfers, &datagram, NOW);
        let (_, _, request) = piece(&mut transfers);
        receive(&mut transfers, &datagram, NOW);
        assert_eq!(transfers.poll_event(), None);
        // The peer has no reason to send the next one now.
        receive(&mut transfers, &block(2, 1, true, BlockSize::B32), NOW);
        assert_eq!(transfers.poll_event(), None);
        assert_eq!(sent(&mut transfers).header.get_code(), "4.08");
        respond(&mut transfers, &request, ResponseType::Continue);
        receive(&mut transfers, &block(3, 1, true, BlockSize::B32), NOW);
        assert_eq!(piece(&mut transfers).1, 32);
    }

    #[test]
    fn a_piece_that_is_not_as_long_as_it_says_is_refused() {
        let mut transfers = transfers(BlockSize::B32);
        let mut id = 0;
        for number in [0, 1] {
            for length in [0, 31, 33] {
                id += 1;
                let datagram = block(id, number, true, BlockSize::B32);
                let mut wrong = Packet::from_bytes(&datagram).unwrap();
                wrong.payload.resize(length, 0);
                receive(&mut transfers, &wrong.to_bytes().unwrap(), NOW);
                assert_eq!(transfers.poll_event(), None);
                assert_eq!(sent(&mut transfers).header.get_code(), "4.00");
            }
            // The right one is still taken.
            id += 1;
            let datagram = block(id, number, true, BlockSize::B32);
            receive(&mut transfers, &datagram, NOW);
            let (_, offset, request) = piece(&mut transfers);
            assert_eq!(offset, usize::from(number) * 32);
            respond(&mut transfers, &request, ResponseType::Continue);
        }
    }

    #[test]
    fn a_block_that_is_ignored_can_come_again() {
        let mut transfers = transfers(BlockSize::B32);
        for number in [0, 1] {
            let datagram = block(number.into(), number, true, BlockSize::B32);
            receive(&mut transfers, &datagram, NOW);
            let (_, _, request) = piece(&mut transfers);
            transfers.ignore(&request);
            receive(&mut transfers, &datagram, NOW);
            let (_, offset, request) = piece(&mut transfers);
            assert_eq!(offset, usize::from(number) * 32);
            respond(&mut transfers, &request, ResponseType::Continue);
        }
        assert_eq!(transfers.poll_event(), None);
    }

    #[test]
    fn the_time_for_the_next_block_counts_from_the_answer() {
        let mut transfers = transfers(BlockSize::B32);
        receive(&mut transfers, &block(1, 0, true, BlockSize::B32), NOW);
        let (transfer, _, request) = piece(&mut transfers);
        respond(&mut transfers, &request, ResponseType::Continue);
        let later = NOW + Duration::from_secs(50);
        transfers.handle_timeout(later);
        let end = transfers.poll_timeout().unwrap();
        assert!(end >= NOW + Params::default().idle_timeout);
        transfers.handle_timeout(end - Duration::from_nanos(1));
        assert!(transfers.is_receiving(transfer));
        transfers.handle_timeout(end);
        assert!(transfers.is_receiving(transfer));
        assert_eq!(transfers.poll_event(), Some(Event::PiecesEnded(transfer)));
        assert!(!transfers.is_receiving(transfer));
        assert_eq!(transfers.poll_timeout(), None);
    }
}
