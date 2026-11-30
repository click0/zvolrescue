//! The set of ranges a space map is replayed into, against the plainest
//! model there is: one flag for each unit of a small space.
//!
//! Each four bytes of input are a step — add or remove, where, how much
//! — done to both. After every step the set must hold exactly what the
//! flags hold, in ranges that are sorted, apart, and not empty; and it
//! must answer `intersects` as the flags do. A second set is given the
//! same steps at the top of the address space, where an end that wraps
//! would put a range before its own start.
#![no_main]

use libfuzzer_sys::fuzz_target;
use zfs_ondisk::spacemap::{self, Ranges};
use zfs_ondisk::Endian;

const SPACE: usize = 512;

fuzz_target!(|data: &[u8]| {
    let mut set = Ranges::new();
    let mut high = Ranges::new();
    // The last unit of the space is the last address there is, so a
    // range that runs past it has nowhere to end but there.
    let top = u64::MAX - SPACE as u64 + 1;
    let mut model = [false; SPACE];
    for step in data.chunks_exact(4).take(256) {
        let start = usize::from(u16::from_le_bytes([step[1], step[2]])) % SPACE;
        // Within the space the flags are of.
        let len = (usize::from(step[3]) % 96).min(SPACE - start);
        let add = step[0] & 1 == 0;
        if add {
            set.add(start as u64, len as u64);
            high.add(top + start as u64, len as u64);
        } else {
            set.remove(start as u64, len as u64);
            high.remove(top + start as u64, len as u64);
        }
        for flag in model.iter_mut().skip(start).take(len) {
            *flag = add;
        }

        let ranges = set.to_vec();
        let mut held = [false; SPACE];
        let mut before = None;
        for (a, b) in &ranges {
            assert!(a < b, "an empty range: {ranges:?}");
            assert!(before.is_none_or(|end| end < *a), "not apart: {ranges:?}");
            before = Some(*b);
            for flag in held.iter_mut().skip(*a as usize).take((*b - *a) as usize) {
                *flag = true;
            }
        }
        assert!(held == model, "after {step:?}: {ranges:?}");
        assert_eq!(set.bytes(), model.iter().filter(|f| **f).count() as u64);
        assert_eq!(set.len(), ranges.len());
        let probe = usize::from(step[0] >> 1) * 4 % SPACE;
        let plen = usize::from(step[3] >> 4);
        assert_eq!(
            set.intersects(probe as u64, plen as u64),
            model.iter().skip(probe).take(plen).any(|f| *f),
            "intersects({probe}, {plen}) of {ranges:?}"
        );
        // The same steps at the top hold the same units, but for the
        // last address, which no range's end can be past.
        let mut held = [false; SPACE];
        for (a, b) in high.to_vec() {
            assert!(a < b && a >= top, "at the top: {:?}", high.to_vec());
            for flag in held
                .iter_mut()
                .skip((a - top) as usize)
                .take((b - a) as usize)
            {
                *flag = true;
            }
        }
        assert!(
            held[..SPACE - 1] == model[..SPACE - 1],
            "at the top: {:?}",
            high.to_vec()
        );
    }
    // And a map decoded from the same bytes, replayed at any base.
    let shift = u32::from(data.first().copied().unwrap_or(9) % 24);
    let entries = spacemap::entries(data, shift, Endian::Little);
    for base in [0, 1 << 40, u64::MAX - 4096] {
        let mut replayed = Ranges::new();
        replayed.replay(&entries, base);
        let _ = (replayed.bytes(), replayed.len());
        let mut before = None;
        for (a, b) in replayed.to_vec() {
            assert!(a < b && before.is_none_or(|end| end < a));
            before = Some(b);
        }
    }
});
