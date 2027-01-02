//! What forged datagrams make a device keep while it has no session yet. It counts all memory that is
//! in use, so this is the only test here.

#![cfg(feature = "dtls")]

mod common;
#[cfg(feature = "raw-public-keys")]
#[path = "dtls/raw_keys.rs"]
mod raw_keys;
#[path = "dtls/secure.rs"]
#[expect(dead_code, reason = "for the other tests")]
mod secure;
#[path = "dtls/warnings.rs"]
mod warnings;

use std::{cell::RefCell, rc::Rc};

use common::{SERVER, TestServer, World, test_server};
use lwm2m_embassy::{PreSharedKey, Remote};
use peak_alloc::PeakAlloc;
use secure::{Fate, Front, Order};

#[global_allocator]
static MEMORY: PeakAlloc = PeakAlloc;

const PORT: u16 = 5684;
const KEY: &[u8] = b"0123456789abcdef";

/// A part of the message after the one that the device waits for, in 1,200 bytes (RFC 6347, section
/// 4.2.2). It has to keep it until that one is there.
fn part_of_the_next_message(offset: u8) -> Vec<u8> {
    let mut record = vec![0; 1200];
    record[..11].copy_from_slice(&[22, 254, 253, 0, 0, 0, 0, 0, 0, 0, offset]);
    record[11..13].copy_from_slice(&1187_u16.to_be_bytes());
    // A ServerKeyExchange of 2,000 bytes, and 1,175 of them.
    record[13..25].copy_from_slice(&[12, 0, 7, 208, 0, 1, 0, 0, offset, 0, 4, 151]);
    record
}

/// What a device goes to the server with, and the server's side of it.
type Start = fn(&mut World, Rc<RefCell<TestServer>>) -> (Front, Remote);

fn with_a_pre_shared_key(world: &mut World, server: Rc<RefCell<TestServer>>) -> (Front, Remote) {
    let front = Front::start(world, PORT, "device", KEY, server);
    let key = PreSharedKey::new("device", KEY).unwrap();
    (front, Remote::secure((SERVER, PORT), key))
}

#[cfg(feature = "raw-public-keys")]
fn with_raw_public_keys(world: &mut World, server: Rc<RefCell<TestServer>>) -> (Front, Remote) {
    use raw_keys::{keys, shown};

    let front = Front::start_with(world, PORT, shown(2, 1), 1150, server);
    (front, Remote::secure((SERVER, PORT), keys(1, 2)))
}

#[test]
fn forged_datagrams_in_a_handshake_take_no_more_than_their_limit() {
    let starts: &[Start] = &[
        with_a_pre_shared_key,
        #[cfg(feature = "raw-public-keys")]
        with_raw_public_keys,
    ];
    for start in starts {
        let mut world = World::new();
        world.stop_client();
        let server = Rc::new(RefCell::new(test_server()));
        world.server = Rc::clone(&server);
        let (front, remote) = start(&mut world, server);
        world.remote = remote;
        world.run_client();
        front.to_device.set(|_| Fate::Lost);
        world.client.register();
        world.pass(1);

        let before = MEMORY.current_usage();
        let mut most = 0;
        for offset in 0..100 {
            let forged = part_of_the_next_message(offset);
            front.order.signal(Order::Forge(forged));
            world.settle();
            most = most.max(MEMORY.current_usage().saturating_sub(before));
        }
        // They were kept, but no more of them than 4 KiB.
        println!("{most}");
        assert!((2048..5120).contains(&most), "{most} bytes");

        front.to_device.set(|_| Fate::Arrives);
        world.until(400, |world| world.client.is_registered());
    }
}
