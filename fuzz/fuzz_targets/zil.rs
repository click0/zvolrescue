//! One block of an intent log, taken apart under a checksum that passes.
//!
//! A log block is verified by the checksum it carries inside itself,
//! seeded with the checksum of the pointer that led to it. A byte
//! flipped in a finished block is a block that does not verify — which
//! is how a chain ends, and reads as nothing: the records behind the
//! checksum are never met. So the block is made of the input and sealed
//! after (`zil::encode::from_input`): its records, how much of it it
//! says is used, its byte order, its size, the pointer to the next are
//! the input's, and the checksum is right. What the reader then has to
//! do is take apart records that are wrong and say they are right,
//! without a panic or a read past the block.
//!
//! The chain itself — blocks read from a pool, one leading to the next —
//! is walked by the target `pool`, two of whose pools went down with
//! writes in their intent logs.
#![no_main]

use libfuzzer_sys::fuzz_target;
use zfs_read::zil;

fuzz_target!(|data: &[u8]| {
    let Some((raw, bp)) = zil::encode::from_input(data) else {
        return;
    };
    if let Some((records, _)) = zil::records_in(&raw, &bp) {
        // A record is its header at the least: 32 bytes.
        assert!(
            records <= raw.len() / 32,
            "{records} record(s) in a block of {} bytes",
            raw.len()
        );
    }
});
