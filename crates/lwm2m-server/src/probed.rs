//! What is remembered of devices that do not respond, for as long as it holds something back.

use alloc::{
    boxed::Box,
    collections::{BTreeMap, BTreeSet},
    vec::Vec,
};
use core::time::Duration;

use lwm2m_core::{
    blockwise::{self, BlockSize, Transfers},
    exchange::Probing,
};

use crate::server::take_due;

/// Gives who the peer at an address has proved to be, if it has.
pub(crate) type FindIdentity<A> = Box<dyn Fn(&A) -> Option<Vec<u8>> + Send + Sync>;

/// Gives the largest blocks that the peer at an address can take, if that is known.
pub(crate) type FindBlockSize<A> = Box<dyn Fn(&A) -> Option<BlockSize> + Send + Sync>;

/// The same with blocks that are no larger than this.
pub(crate) fn with_blocks(
    mut params: blockwise::Params,
    largest: Option<BlockSize>,
) -> blockwise::Params {
    params.block_size = largest.map_or(params.block_size, |size| size.min(params.block_size));
    params
}

/// How much each peer was sent that it has not responded to, by what it has proved to be, so that it
/// counts on in the next session of the same peer. PROBING_RATE is for the peer (RFC 7252, section
/// 4.7), and what is outstanding for a session (section 9.1.1), so that is not here.
///
/// There is one for each identity, whatever that does. Past the limit the one goes that would be over
/// first. So a peer that does little does not push out one that was sent much, and nobody pushes out
/// more than as many as there are identities that it has the keys of.
#[derive(Default)]
pub(crate) struct Probed {
    known: BTreeMap<Vec<u8>, Probing>,
    /// The same by when they are over.
    ends: BTreeSet<(Duration, Vec<u8>)>,
}

impl Probed {
    /// Has the transfers go on with what is known of this peer.
    pub fn apply(&self, identity: Option<&Vec<u8>>, transfers: &mut Transfers) {
        if let Some(known) = identity.and_then(|identity| self.known.get(identity)) {
            transfers.set_probing(*known);
        }
    }

    /// Takes what the transfers know of this peer, which [`apply`](Self::apply) was called for before.
    pub fn note(
        &mut self,
        identity: Option<&Vec<u8>>,
        transfers: &Transfers,
        now: Duration,
        limit: usize,
    ) {
        self.forget_until(now);
        let Some(identity) = identity else {
            return;
        };
        let probing = transfers.probing();
        if self.known.get(identity) == Some(&probing) {
            return;
        }
        if let Some(before) = self.known.remove(identity) {
            self.ends.remove(&(before.until(), identity.clone()));
        }
        if probing.is_over(now) {
            return;
        }
        while self.known.len() >= limit.max(1)
            && let Some((_, first)) = self.ends.pop_first()
        {
            self.known.remove(&first);
        }
        self.known.insert(identity.clone(), probing);
        self.ends.insert((probing.until(), identity.clone()));
    }

    /// Forgets those that are over.
    pub fn forget_until(&mut self, now: Duration) {
        while let Some(identity) = take_due(&mut self.ends, now) {
            self.known.remove(&identity);
        }
    }

    /// When the next one is over.
    pub fn next_end(&self) -> Option<Duration> {
        self.ends.first().map(|(at, _)| *at)
    }
}
