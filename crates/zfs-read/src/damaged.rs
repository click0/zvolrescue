//! Fixture pools with damage under their checksums, from a string of
//! bytes: what the fuzz target `pool` reads, and what the example
//! `mkdamaged` writes out as member images for the programs themselves.
//!
//! The first byte chooses the pool ([`POOLS`] of them: a mirror, a
//! raidz2, a filesystem tree, a removed vdev, a checkpoint, two
//! top-level vdevs of mirrors and of raidz, a deduplicated volume, a
//! filesystem on raidz1, a volume no uberblock leads to, and volumes
//! whose every block is there, compressed with lz4 and with gzip). Then come
//! records of `site: u16, offset: u16, how: u8, bytes…`, each one change
//! to one thing the build stores ([`fixture::mutating`]): a block before
//! its checksum is taken, a label before it is sealed. The top four bits
//! of `how` are the number of bytes less one, bit 3 says the offset is
//! in 8-byte words, the low three say what is done with them
//! ([`Change::apply`]). An input of the one byte is the pool as built.

use std::cell::RefCell;
use std::collections::BTreeMap;

use zfs_ondisk::label::LABEL_SIZE;

use crate::fixture::{self, mutating, Pool, Site};

/// Member size: what the unit tests of the same fixtures use.
pub const SIZE: u64 = 64 * LABEL_SIZE;
/// How many pools there are to choose from.
pub const POOLS: u8 = 12;
/// How many changes one input makes at most: a pool with more wrong
/// with it than that reads as noise at the first block.
pub const MAX_CHANGES: usize = 24;

/// Build pool `n % POOLS`. Runs under [`mutating`] or not; the same
/// either way.
pub fn build(n: u8) -> Vec<Vec<u8>> {
    let txgs = [
        (100, 1_757_100_000),
        (101, 1_757_100_005),
        (102, 1_757_100_010),
    ];
    match n % POOLS {
        0 => {
            fixture::destroyed_zvol_members(&mut Pool::mirror("tank", 0x4242, 12).txgs(&txgs), SIZE)
                .0
        }
        1 => {
            fixture::destroyed_zvol_members(
                &mut Pool::raidz("tank", 0x4243, 12, 4, 2).txgs(&txgs),
                SIZE,
            )
            .0
        }
        2 => fixture::zpl_members(&mut Pool::mirror("tank", 0x4244, 12).txgs(&txgs), SIZE),
        3 => fixture::removed_vdev_members(&mut Pool::mirror("tank", 0x4245, 12).txgs(&txgs), SIZE),
        4 => fixture::checkpointed_members(
            &mut Pool::mirror("tank", 0x4246, 12).txgs(&[(100, 1), (200, 2)]),
            SIZE,
            (100, 1),
        ),
        5 => fixture::configured_two_top_members("tank", 0x4247, 12, [2, 3], &[(100, 1)], SIZE).1,
        6 => fixture::two_top_raidz_members("tank", 0x4248, [9, 12], &[(100, 1)], SIZE),
        7 => fixture::dedup_zvol_members(&mut Pool::mirror("tank", 0x4249, 9).txgs(&txgs), SIZE).0,
        8 => fixture::zpl_members_with(
            &mut Pool::raidz("tank", 0x424a, 12, 3, 1).txgs(&txgs),
            SIZE,
            fixture::Matching::MixedCase,
            fixture::Spill::Attributes,
        ),
        9 => fixture::carved_zvol_members(
            &mut Pool::mirror_of("tank", 0x424b, 12, 3).txgs(&txgs),
            SIZE,
        ),
        10 => {
            fixture::dense_volume_members(
                &mut Pool::mirror("tank", 0x424c, 12).txgs(&[(100, 1)]),
                fixture::Dense {
                    bytes: 256 << 10,
                    blocksize: 4096,
                    compression: zfs_ondisk::blkptr::Compression::Lz4,
                },
            )
            .0
        }
        _ => {
            fixture::dense_volume_members(
                &mut Pool::raidz("tank", 0x424d, 9, 3, 1).txgs(&[(100, 1)]),
                fixture::Dense {
                    bytes: 128 << 10,
                    blocksize: 8192,
                    compression: zfs_ondisk::blkptr::Compression::Gzip(6),
                },
            )
            .0
        }
    }
}

thread_local! {
    /// What each pool stores, in the order it stores it: learnt from one
    /// build of each, so that a record's `site` always names something.
    static SITES: RefCell<BTreeMap<u8, Vec<Site>>> = const { RefCell::new(BTreeMap::new()) };
}

/// What pool `n` stores, in the order it stores it.
pub fn sites_of(n: u8) -> Vec<Site> {
    let n = n % POOLS;
    if let Some(s) = SITES.with(|s| s.borrow().get(&n).cloned()) {
        return s;
    }
    let seen = std::rc::Rc::new(RefCell::new(Vec::new()));
    let note = seen.clone();
    mutating(
        move |site, _| {
            let mut v = note.borrow_mut();
            if !v.contains(&site) {
                v.push(site);
            }
        },
        || build(n),
    );
    let v = seen.borrow().clone();
    SITES.with(|s| s.borrow_mut().insert(n, v.clone()));
    v
}

/// One change to one stored thing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    /// What is changed.
    pub site: Site,
    /// Where in it, modulo its length.
    pub offset: usize,
    /// What is done there ([`Change::apply`]), modulo 5.
    pub how: u8,
    /// The bytes it is done with.
    pub bytes: Vec<u8>,
}

impl Change {
    /// Make the change to `block`.
    pub fn apply(&self, block: &mut [u8]) {
        apply(self, block)
    }
}

fn apply(c: &Change, block: &mut [u8]) {
    if block.is_empty() {
        return;
    }
    let at = c.offset % block.len();
    match c.how % 5 {
        // Store the bytes.
        0 => {
            for (i, b) in c.bytes.iter().enumerate() {
                if let Some(x) = block.get_mut(at + i) {
                    *x = *b;
                }
            }
        }
        // Flip them.
        1 => {
            for (i, b) in c.bytes.iter().enumerate() {
                if let Some(x) = block.get_mut(at + i) {
                    *x ^= *b;
                }
            }
        }
        // Store them at the 8-byte word the offset is in: a field.
        2 => {
            let at = at & !7;
            for (i, b) in c.bytes.iter().enumerate() {
                if let Some(x) = block.get_mut(at + i) {
                    *x = *b;
                }
            }
        }
        // A whole word of ones: the largest number a field holds.
        3 => {
            let at = at & !7;
            for x in block.iter_mut().skip(at).take(8) {
                *x = 0xff;
            }
        }
        // Copy 128 bytes — a block pointer's worth — from where the
        // first two bytes say to here: one thing named twice.
        _ => {
            let from = c
                .bytes
                .iter()
                .take(2)
                .fold(0usize, |a, b| (a << 8) | *b as usize)
                * 8
                % block.len();
            let piece: Vec<u8> = block.iter().skip(from).take(128).copied().collect();
            for (i, b) in piece.iter().enumerate() {
                if let Some(x) = block.get_mut(at + i) {
                    *x = *b;
                }
            }
        }
    }
}

/// The pool an input names and the changes it makes to it; `None` for
/// an input of no bytes.
pub fn changes(input: &[u8]) -> Option<(u8, Vec<Change>)> {
    let (&first, mut rest) = input.split_first()?;
    let n = first % POOLS;
    let sites = sites_of(n);
    let mut out = Vec::new();
    while out.len() < MAX_CHANGES && !sites.is_empty() {
        let [s0, s1, o0, o1, how, tail @ ..] = rest else {
            break;
        };
        let len = (1 + (how >> 4) as usize).min(tail.len());
        let (bytes, after) = tail.split_at(len);
        rest = after;
        out.push(Change {
            site: sites[u16::from_le_bytes([*s0, *s1]) as usize % sites.len()],
            // In 8-byte words when bit 3 says so: every word of a
            // 128 KiB block can then be named with sixteen bits.
            offset: u16::from_le_bytes([*o0, *o1]) as usize * if how & 8 != 0 { 8 } else { 1 },
            how: how & 7,
            bytes: bytes.to_vec(),
        });
    }
    Some((n, out))
}

/// The member images of the pool `input` describes, damage and all.
pub fn members(input: &[u8]) -> Option<Vec<Vec<u8>>> {
    let (n, list) = changes(input)?;
    let mut by_site: BTreeMap<Site, Vec<Change>> = BTreeMap::new();
    for c in list {
        by_site.entry(c.site).or_default().push(c);
    }
    Some(mutating(
        move |site, block| {
            for c in by_site.get(&site).into_iter().flatten() {
                c.apply(block);
            }
        },
        || build(n),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vdev::scan_device;
    use zvolrescue_io::MemSource;

    /// An input of one byte is the pool as built, every pool there is;
    /// a change is made where it says, under a checksum that passes; and
    /// outside `mutating` a build is what it always was.
    #[test]
    fn an_input_is_a_pool_and_its_changes() {
        for n in 0..POOLS {
            let plain = build(n);
            assert_eq!(members(&[n]).unwrap(), plain, "pool {n}");
            assert!(!sites_of(n).is_empty());
        }
        assert!(members(&[]).is_none());
        // Site 0 of pool 0 is its first block: flip a byte of it. The
        // image differs, and its labels still verify.
        let (n, list) = changes(&[0, 0, 0, 0x10, 0, 0x01, 0xff]).unwrap();
        assert_eq!(n, 0);
        assert_eq!(
            list,
            vec![Change {
                site: Site::Block(0),
                offset: 0x10,
                how: 1,
                bytes: vec![0xff],
            }]
        );
        let changed = members(&[0, 0, 0, 0x10, 0, 0x01, 0xff]).unwrap();
        assert_ne!(changed, build(0));
        let scan = scan_device(&MemSource::new(changed[0].clone())).unwrap();
        assert_eq!(scan.verified_labels(), 4);
        assert_eq!(build(0), members(&[0]).unwrap());
    }
}
