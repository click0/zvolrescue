//! Objects whose blocks are the input, under checksums that pass: a ZAP
//! of either kind read whole, in part and by name, and an array of
//! dnodes read as an object set's is.
//!
//! The `zap` target gives one block to the parser of one block. Here
//! the blocks are stored in a pool the way a writer stores them — each
//! with its checksum in the pointer to it, under a dnode of one or two
//! levels — and the reader that walks a fat ZAP from its header through
//! its pointer table to its leaves and their chains is given all of it:
//! every block it follows a number to is one the input wrote.
#![no_main]

use std::cell::RefCell;

use libfuzzer_sys::fuzz_target;
use zfs_ondisk::dmu::encode::DnodeSpec;
use zfs_ondisk::dmu::{ot, DnodePhys};
use zfs_ondisk::Endian;
use zfs_read::dmu::{DnodeArray, ObjectReader};
use zfs_read::fixture::{Alloc, Pool};
use zfs_read::pool::{assemble, PoolAssembly};
use zfs_read::vdev::scan_device;
use zfs_read::zap;
use zfs_read::zio::PoolReader;
use zvolrescue_io::{BlockSource, MemSource};

/// A member long enough for its labels and two megabytes of blocks.
const SIZE: u64 = 7 << 20;
/// Where the blocks go: past nothing, the member holds only them.
const START: u64 = 0x1_0000;

thread_local! {
    /// The member with its labels and nothing else, and the pool they
    /// describe: made once, copied for every input.
    static BASE: RefCell<Option<(Vec<u8>, PoolAssembly)>> = const { RefCell::new(None) };
}

fn base() -> (Vec<u8>, PoolAssembly) {
    BASE.with(|b| {
        b.borrow_mut()
            .get_or_insert_with(|| {
                let pool = Pool::mirror("tank", 0x0b1ec75, 9).txgs(&[(100, 1)]);
                let image = pool.member_image(0, SIZE);
                let source = MemSource::new(image.clone());
                let scans = vec![scan_device(&source).ok()];
                let assembly = assemble(&scans)
                    .into_iter()
                    .next()
                    .expect("the pool of the labels");
                (image, assembly)
            })
            .clone()
    })
}

fuzz_target!(|data: &[u8]| {
    let [shape, kind, rest @ ..] = data else {
        return;
    };
    // Blocks of 512 bytes to 16 KiB, of which a fat ZAP's are the
    // larger; one level, or two with eight pointers to a block.
    let block = 512usize << (shape & 7).min(5);
    let two_levels = shape & 8 != 0;
    let blocks: Vec<&[u8]> = rest
        .chunks(block)
        .take(if two_levels { 24 } else { 3 })
        .collect();
    if blocks.is_empty() {
        return;
    }
    let (image, assembly) = base();
    let mut members = vec![image];
    let mut alloc = Alloc::new(START);
    let otype = if kind & 1 == 0 {
        ot::DIRECTORY_CONTENTS
    } else {
        ot::DNODE
    };
    let mut pointers: Vec<[u8; 128]> = blocks
        .iter()
        .map(|b| {
            let mut whole = b.to_vec();
            whole.resize(block, 0);
            alloc.put(&mut members, &whole, otype, 0, 100)
        })
        .collect();
    if two_levels {
        pointers = pointers
            .chunks(8)
            .map(|group| {
                let mut indirect = vec![0u8; 1024];
                for (i, bp) in group.iter().enumerate() {
                    indirect[i * 128..(i + 1) * 128].copy_from_slice(bp);
                }
                alloc.put(&mut members, &indirect, otype, 1, 100)
            })
            .collect();
    }
    let raw = DnodeSpec {
        object_type: otype,
        indblkshift: 10,
        nlevels: if two_levels { 2 } else { 1 },
        datablksz: block as u64,
        // What the dnode says of its length is the input's to say too.
        maxblkid: if kind & 2 == 0 {
            blocks.len() as u64 - 1
        } else {
            u64::from(*kind) << (kind & 0x30)
        },
        blkptrs: pointers,
        ..DnodeSpec::default()
    }
    .build();
    let Ok(dnode) = DnodePhys::parse(&raw, Endian::Little) else {
        return;
    };
    let source = MemSource::new(members.remove(0));
    let reader = PoolReader::new(&assembly, vec![Some(&source as &dyn BlockSource)]);

    let obj = ObjectReader::new(&reader, dnode.clone(), Endian::Little);
    let _ = (
        obj.logical_size(),
        obj.data_blocks(),
        obj.read_range(0, 3 * block),
    );
    if let Ok(entries) = zap::read_zap(&obj) {
        for e in entries.iter().take(32) {
            let _ = (e.value.as_u64(), e.value.as_str(), e.name_is_text());
            let _ = zap::lookup(&obj, &e.name);
        }
    }
    if let Ok(read) = zap::read_zap_partial(&obj) {
        let _ = (read.entries.len(), read.lost.len());
    }
    for name in ["a", "bb", "", "name that is in no pool", "\u{e9}"] {
        let _ = zap::lookup(&obj, name);
    }

    // The same blocks as the dnodes of an object set.
    let array = DnodeArray::new(&reader, dnode, Endian::Little);
    let _ = (array.slots_per_block(), array.max_object());
    let mut at = 0;
    for _ in 0..48 {
        let _ = array.get(at);
        if let Ok(o) = array.object(at) {
            let _ = (o.logical_size(), o.locate(0), o.locate(u64::from(*kind)));
            let _ = o.read_range(0, 512);
            let _ = zap::read_zap_partial(&o);
        }
        let next = array.next_object(at);
        if next <= at {
            break;
        }
        at = next;
    }
    for objnum in [u64::MAX, u64::MAX / 2, 1 << 40, array.max_object()] {
        let _ = (
            array.get(objnum),
            array.block(objnum).map(|b| b.0.len()),
            array.next_object(objnum),
        );
    }
});
