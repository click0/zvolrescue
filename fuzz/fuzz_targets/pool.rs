//! A whole pool, read the way the programs read one, with its metadata
//! damaged *under* checksums that pass.
//!
//! A byte flipped in a finished image is refused by the checksum of the
//! block it is in, and nothing behind that refusal is exercised. Here
//! the damage goes in while the pool is built (`fixture::mutating`):
//! each block is changed before its checksum is taken for the pointer
//! to it, each label before it is sealed. What the reader then meets is
//! metadata that is wrong and says it is right — a dnode with another
//! shape, a ZAP with other lengths, a pointer to somewhere else, a
//! label with another tree — which is what its parsers and walkers have
//! to survive without a panic, a hang, or memory without bound.
//!
//! The input: one byte for the pool (a mirror, a raidz, a filesystem
//! tree, a removed vdev, a hole, a checkpoint, two top-level vdevs, …),
//! then
//! records of `site: u16, offset: u16, how: u8, bytes…` — what to store
//! where (`zfs_read::damaged`). An input of the one byte is the pool as
//! built. The example `mkdamaged` writes the same pool out as member
//! images, for the programs themselves to be run over what was found.
#![no_main]

use std::io;

use libfuzzer_sys::fuzz_target;
use zfs_read::damaged;
use zfs_read::dmu::DnodeArray;
use zfs_read::dsl;
use zfs_read::pool::{assemble, select_uberblock, uberblock_candidates, TxgSelect};
use zfs_read::vdev::scan_device;
use zfs_read::zio::PoolReader;
use zfs_read::{carve, lineage, spacemap, zap, zil, zpl, zvol};
use zvolrescue_io::{BlockSink, BlockSource, MemSource};

/// A sink that keeps nothing and takes only so much: a volume whose
/// damaged size says a petabyte is not a petabyte of work for a run.
struct Counting {
    taken: u64,
    calls: u64,
}

const SINK_BYTES: u64 = 96 << 20;
const SINK_CALLS: u64 = 20_000;

impl Counting {
    fn take(&mut self, len: u64) -> io::Result<()> {
        self.taken = self.taken.saturating_add(len);
        self.calls += 1;
        if self.taken > SINK_BYTES || self.calls > SINK_CALLS {
            return Err(io::Error::other("enough"));
        }
        Ok(())
    }
}

impl BlockSink for Counting {
    fn write_at(&mut self, _offset: u64, buf: &[u8]) -> io::Result<()> {
        self.take(buf.len() as u64)
    }
    fn zeros(&mut self, _offset: u64, len: u64) -> io::Result<()> {
        self.take(len)
    }
    fn finish(&mut self, _len: u64) -> io::Result<()> {
        Ok(())
    }
}

/// `ZR_FUZZ_SAY=1` prints what a run read, to see that a pool as built
/// is read to its files and not refused at the first step.
fn say(what: impl FnOnce() -> String) {
    static SAY: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    if *SAY.get_or_init(|| std::env::var_os("ZR_FUZZ_SAY").is_some()) {
        eprintln!("{}", what());
    }
}

/// Everything the programs ask of a pool, through one reader.
fn tour(members: Vec<Vec<u8>>) {
    let sources: Vec<MemSource> = members.into_iter().map(MemSource::new).collect();
    let scans: Vec<_> = sources.iter().map(|s| scan_device(s).ok()).collect();
    for scan in scans.iter().flatten() {
        let _ = (
            scan.config(),
            scan.config_verified(),
            scan.newest_txg(),
            scan.oldest_txg(),
        );
    }
    let devices = || -> Vec<Option<&dyn BlockSource>> {
        sources
            .iter()
            .map(|s| Some(s as &dyn BlockSource))
            .collect()
    };
    let bases = vec![0u64; sources.len()];
    // What a scan of raw space makes of the first member: the quarter
    // megabyte the fixtures store their metadata in, plain and lz4, so
    // that a block damaged under its checksum is met by the reader that
    // has no pointer to check it against. (All of a member under every
    // codec is a third of a second, and the scan's own target is
    // `dnode`.)
    let data_at = zfs_ondisk::blkptr::LABEL_START_SIZE + 0x20_0000;
    let opts = carve::Options {
        range: Some((data_at, data_at + (256 << 10))),
        codecs: vec![carve::Codec::Lz4],
        ..carve::Options::default()
    };
    for (i, source) in sources.iter().enumerate().take(1) {
        let Ok(scan) = carve::scan_member(source, i, 12, &opts) else {
            continue;
        };
        let _ = (
            scan.counts.ranked(),
            scan.counts.by_profile(),
            scan.slots_examined,
        );
        for hit in scan.hits.iter().take(32) {
            let _ = (carve::score(hit), carve::rank(hit, None));
        }
        for hit in scan.datasets.iter().take(8) {
            let _ = carve::root_at(source, hit.offset, hit.found);
        }
    }
    for mut pool in assemble(&scans) {
        let _ = (pool.readable(), pool.missing_tops(), pool.vacant_leaves());
        // What the pool itself says was taken out of it, noted before
        // anything is read, as the programs note it: a hole is no
        // missing vdev, and what was on a removed one is read where the
        // pool moved it. The configuration that says so is a block of
        // the MOS, and here it may say anything.
        let gone = dsl::gone_tops_of(&scans, devices(), &bases, &pool, &[]);
        pool.note_gone(gone);
        let _ = (
            pool.readable(),
            pool.missing_tops(),
            pool.missing_top_count(),
            pool.hole_tops.len(),
        );
        let labelled = uberblock_candidates(&scans, &pool);
        let _ = select_uberblock(&labelled, TxgSelect::Newest);
        let _ = select_uberblock(&labelled, TxgSelect::Before(1_757_100_006));
        let reader = PoolReader::new(&pool, devices());
        let candidates = dsl::txg_candidates(&reader, &scans, &pool, &[]);
        say(|| {
            format!(
                "pool {} readable={} candidates={}",
                pool.name,
                pool.readable(),
                candidates.len()
            )
        });
        let _ = dsl::pool_config(&scans, devices(), &bases, &pool, &[]);
        let mut opened = 0;
        for c in candidates.iter().rev() {
            let Ok(mos) = dsl::open_mos_at(&reader, c) else {
                continue;
            };
            // Every group of a ring is one walk; three are enough to
            // meet what differs between them.
            opened += 1;
            if opened > 3 {
                break;
            }
            let _ = c.time();
            read_mos(&reader, &pool, &mos, c.ub.txg);
        }
        for pair in candidates.windows(2).take(3) {
            let _ = lineage::compare_at(&reader, &pair[0], &pair[1])
                .map(|c| c.parted.map(|p| p.says(pair[0].ub.txg, pair[1].ub.txg)));
        }
        let _ = (reader.mismatches(), reader.removed_vdevs());
    }
}

fn read_mos(
    reader: &PoolReader<'_>,
    pool: &zfs_read::pool::PoolAssembly,
    mos: &DnodeArray<'_, '_>,
    txg: u64,
) {
    let _ = dsl::pool_features(mos);
    let _ = dsl::checkpoint_of(mos);
    let _ = dsl::object_directory(mos);
    let _ = dsl::removed_at(mos);
    let _ = dsl::removed_since(mos, pool);
    dsl::load_removed_vdevs(reader, mos, None);
    let space = spacemap::read(reader, pool, mos);
    let _ = (space.trustworthy(), space.allocated(0, 0x20_0000, 4096));
    let Ok(tree) = dsl::walk(mos, &pool.name) else {
        say(|| format!("txg {txg}: no tree"));
        return;
    };
    say(|| {
        format!(
            "txg {txg}: {} datasets, {} errors",
            tree.datasets.len(),
            tree.errors.len()
        )
    });
    let _ = dsl::pending(mos, &tree.datasets).total();
    let _ = (
        tree.root_unread(),
        tree.unread_at("tank/vm"),
        tree.unread_why("tank"),
    );
    for ds in tree.datasets.iter().take(16) {
        let _ =
            dsl::read_properties(mos, ds).map(|p| p.iter().map(|p| p.value.to_display()).count());
        let _ = dsl::read_encryption(mos, ds.dir_object);
        let _ = zil::intent_log(reader, ds, txg).map(|l| l.says(&ds.name, txg, true));
        if ds.phys.bp.is_hole() {
            continue;
        }
        // Whichever the dataset says it is, both readers are asked: a
        // damaged type is exactly what one of them is given.
        if let Ok((obj, _)) = zvol::open_volume(reader, ds) {
            let facts = zvol::volume_facts(reader, ds).ok();
            let size = ds.volsize.or(facts.map(|f| f.0)).unwrap_or(1 << 25);
            let _ = (
                zvol::data_end(&obj, size),
                zvol::tail_said(&obj, size),
                obj.logical_size(),
                obj.data_blocks(),
            );
            // The image is hashed whole, holes included, so a run costs
            // what the volume's size says: the first megabyte is taken
            // the way `dump` takes it, and blocks further in are asked
            // for one at a time.
            let mut sink = Counting { taken: 0, calls: 0 };
            let r = zvol::extract(
                &obj,
                size.min(1 << 20),
                &mut sink,
                zvol::OnError::Zero,
                |_, _| {},
            );
            let last = obj.dnode().maxblkid;
            for blkid in [
                0,
                1,
                2,
                3,
                last / 2,
                last.saturating_sub(1),
                last,
                last.saturating_add(1),
                u64::MAX,
            ] {
                let _ = obj.locate(blkid);
                let _ = obj.read_blkid_checked(blkid);
            }
            let _ = obj.read_range(size.saturating_sub(4096), 8192);
            say(|| {
                format!(
                    "  {}: volume of {size}, {} taken, ok={}",
                    ds.name,
                    sink.taken,
                    r.is_ok()
                )
            });
            let _ = carve::assess(&obj, 8).agreement();
        }
        if let Ok(fs) = zpl::open_filesystem(reader, ds) {
            let _ = (fs.normalization(), fs.case_insensitive());
            let entries = zpl::walk(&fs, fs.root, "", true);
            say(|| format!("  {}: {} entries", ds.name, entries.len()));
            for e in entries.iter().take(64) {
                let _ = (e.file_type(), e.path_is_text());
                let Some(z) = &e.znode else {
                    continue;
                };
                let _ = fs.xattrs(z);
                let _ = fs.symlink_target(e.object, z);
                if let Ok(obj) = fs.object(e.object) {
                    let _ = obj.read_range(0, 8192);
                    let _ = zap::read_zap_partial(&obj);
                }
                let _ = fs.resolve(&e.raw_path);
            }
            let _ = fs.lookup("docs/hello.txt");
        }
    }
}

fuzz_target!(|data: &[u8]| {
    say(|| format!("{:#?}", damaged::changes(data)));
    if let Some(members) = damaged::members(data) {
        tour(members);
    }
});
