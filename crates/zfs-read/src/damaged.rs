//! Fixture pools with damage under their checksums, from a string of
//! bytes: what the fuzz target `pool` reads, and what the example
//! `mkdamaged` writes out as member images for the programs themselves.
//!
//! The first byte chooses the pool ([`POOLS`] of them: a mirror, a
//! raidz2, a filesystem tree, a removed vdev, a checkpoint, two
//! top-level vdevs of mirrors and of raidz, a deduplicated volume, a
//! filesystem on raidz1, a volume no uberblock leads to, volumes whose
//! every block is there, compressed with lz4 and with gzip, a volume
//! and a filesystem that went down with writes in their intent logs,
//! and a mirror with a hole after it where a log device was).
//! Then come records of `site: u16, offset: u16, how: u8, bytes…`, each
//! one change to one thing the build stores ([`fixture::mutating`]): a
//! block before its checksum is taken, a label before it is sealed, a
//! block of an intent log before the checksum it carries is. The top four bits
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
pub const POOLS: u8 = 15;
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
        11 => {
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
        // The sample volume with a chain of three blocks in its intent
        // log: writes of the transaction groups after the last synced.
        12 => {
            let mut pool = Pool::mirror("tank", 0x424e, 12).txgs(&txgs);
            let mut members = vec![vec![0u8; SIZE as usize]; 2];
            let mut a = fixture::Alloc::new(0x20_0000);
            a.log_left = Some(103);
            a.log_chain = true;
            fixture::build_sample_mos(&mut pool, &mut members, &mut a);
            for (i, m) in members.iter_mut().enumerate() {
                pool.write_labels(i, m);
            }
            members
        }
        // And a filesystem with one write in its.
        13 => fixture::zpl_members_damaged(
            &mut Pool::mirror("tank", 0x424f, 12).txgs(&txgs),
            SIZE,
            fixture::ZplDamage::LogLeft,
        ),
        // A mirror, and after it the hole a log device leaves when it
        // is taken out of a pool: the labels count two top-level vdevs
        // and describe one, `device_removal` is not active, and what
        // says the other is a hole is the pool's own configuration in
        // its MOS — a block like any other, and as open to change.
        _ => {
            use zfs_ondisk::nvlist::{encode::list, Value};
            let mut pool = Pool::mirror("tank", 0x4250, 12).txgs(&txgs);
            let mut members = vec![vec![0u8; SIZE as usize]; 2];
            let mut a = fixture::Alloc::new(0x20_0000);
            a.config = Some(list(vec![
                ("name", Value::String("tank".into())),
                (
                    "vdev_tree",
                    Value::List(list(vec![
                        ("type", Value::String("root".into())),
                        ("id", Value::Uint64(0)),
                        (
                            "children",
                            Value::ListArray(vec![list(vec![
                                ("type", Value::String("hole".into())),
                                ("id", Value::Uint64(1)),
                                ("guid", Value::Uint64(0)),
                                ("is_hole", Value::Uint64(1)),
                            ])]),
                        ),
                    ])),
                ),
            ]));
            fixture::build_sample_mos(&mut pool, &mut members, &mut a);
            pool.vdev_children = 2;
            for (i, m) in members.iter_mut().enumerate() {
                pool.write_labels(i, m);
            }
            members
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

    /// A change to a block of an intent log is under the checksum the
    /// block carries: the chain is still walked to its end, and what the
    /// change made of a record is what is counted. Made to the block as
    /// the members hold it, it is a block that does not verify, which is
    /// where a chain ends — and nothing behind that was reached.
    #[test]
    fn a_change_to_a_log_block_is_under_its_own_checksum() {
        use crate::dsl;
        use crate::pool::assemble;
        use crate::zio::PoolReader;
        use zvolrescue_io::BlockSource;

        // The log pool's volume dataset, read at the pool's newest
        // transaction group, and what its intent log holds.
        let log_of = |members: Vec<Vec<u8>>| {
            let sources: Vec<MemSource> = members.into_iter().map(MemSource::new).collect();
            let scans: Vec<_> = sources.iter().map(|s| scan_device(s).ok()).collect();
            let pool = assemble(&scans).into_iter().next().expect("a pool");
            let devices: Vec<Option<&dyn BlockSource>> = sources
                .iter()
                .map(|s| Some(s as &dyn BlockSource))
                .collect();
            let reader = PoolReader::new(&pool, devices);
            let candidates = dsl::txg_candidates(&reader, &scans, &pool, &[]);
            let newest = candidates.last().expect("a transaction group");
            let mos = dsl::open_mos_at(&reader, newest).expect("its MOS");
            let tree = dsl::walk(&mos, &pool.name).expect("its datasets");
            let ds = tree
                .datasets
                .iter()
                .find(|d| d.name == "tank/vm/disk0")
                .expect("the volume");
            crate::zil::intent_log(&reader, ds, newest.ub.txg).expect("a log")
        };
        const LOG_POOL: u8 = 12;
        let sites = sites_of(LOG_POOL);
        let logs: Vec<usize> = (0..sites.len())
            .filter(|i| matches!(sites[*i], Site::Log(_)))
            .collect();
        assert_eq!(logs.len(), 3, "{sites:?}");
        let built = log_of(build(LOG_POOL));
        assert_eq!((built.blocks, built.records), (3, 7), "{built:?}");
        assert_eq!(built.txgs, Some((103, 104)), "{built:?}");
        assert_eq!(built.cut_short, None);

        // The transaction group of the first record of the first block:
        // a word of the block, 184 bytes of chain header and two words
        // of the record in. Stored as one byte, 0x70 for 103.
        let site = (logs[0] as u16).to_le_bytes();
        let at = (184u16 + 16).to_le_bytes();
        let input = [LOG_POOL, site[0], site[1], at[0], at[1], 0x00, 0x70];
        let changed = log_of(members(&input).unwrap());
        assert_eq!((changed.blocks, changed.records), (3, 7), "{changed:?}");
        assert_eq!(changed.txgs, Some((103, 112)), "{changed:?}");

        // A length no record has, in the second block: the chain is cut
        // there, and said to be.
        let site = (logs[1] as u16).to_le_bytes();
        let at = (184u16 + 8).to_le_bytes();
        let input = [LOG_POOL, site[0], site[1], at[0], at[1], 0x00, 0x21];
        let cut = log_of(members(&input).unwrap());
        assert_eq!((cut.blocks, cut.records), (2, 3), "{cut:?}");
        assert!(cut.cut_short.is_some(), "{cut:?}");
    }
}
