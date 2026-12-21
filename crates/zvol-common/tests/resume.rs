//! An extraction stopped at any block and taken up again comes to what
//! one that was never stopped comes to: the image, its hash, and what
//! the run says of the image — the ranges it lost, and the blocks that
//! nothing verified. Each of those is a count someone has to remember to
//! carry through the state file, and one was not.

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use zfs_ondisk::blkptr::{BlkPtr, Compression, LABEL_START_SIZE};
use zfs_ondisk::dmu::ot;
use zfs_ondisk::Endian;
use zfs_read::dmu::ObjectReader;
use zfs_read::dsl::{open_mos, walk};
use zfs_read::fixture::{dense_volume_members, mutating, Dense, Pool, Site};
use zfs_read::hash::Extra;
use zfs_read::pool::assemble;
use zfs_read::vdev::scan_device;
use zfs_read::zio::PoolReader;
use zfs_read::zvol::{extract_from, open_volume, OnError, Report};
use zvol_common::resume::{self, Lost, Saver, State};
use zvol_common::scratch::Scratch;
use zvolrescue_io::{BlockSource, MemSource};

const BLOCKSIZE: u64 = 4096;
const BLOCKS: u64 = 32;
/// Blocks overwritten on every member: two together, and one that
/// nothing verifies among those that are, so is read as it is.
const GONE: [u64; 5] = [3, 4, 9, 20, 31];

/// Blocks whose pointers name no checksum: `checksum=off`, half way
/// through the volume's life.
fn unchecked(blkid: u64) -> bool {
    blkid % 5 == 1
}

/// The volume's data pointers, in the order of its blocks, with every
/// one [`unchecked`] names stripped of its checksum.
fn strip_checksums(site: Site, bytes: &mut [u8]) {
    if !matches!(site, Site::Block(_)) || !bytes.len().is_multiple_of(128) {
        return;
    }
    let of_data = |b: &[u8]| {
        BlkPtr::parse(b, Endian::Little)
            .is_ok_and(|bp| !bp.is_hole() && bp.level == 0 && bp.object_type == ot::ZVOL)
    };
    if !bytes.chunks(128).take(4).all(of_data) {
        return;
    }
    for (i, b) in bytes.chunks_mut(128).enumerate() {
        if of_data(b) && unchecked(i as u64) {
            // `blk_prop` is the seventh word, the checksum its sixth
            // byte; 2 is `ZIO_CHECKSUM_OFF`.
            b[48 + 5] = 2;
        }
    }
}

/// One run into `out`, stopped once `stop_at` blocks are done, and what
/// the run says of the image: a dump, as the programs make one.
fn run(
    obj: &ObjectReader<'_, '_>,
    out: &Path,
    expected: &State,
    resume: bool,
    stop_at: Option<u64>,
) -> (Report, Option<u64>) {
    let (start, digests, mut sink, earlier): (u64, _, _, Lost) = resume::open(
        "test",
        "tank/vm/disk0",
        out,
        expected,
        Extra::none(),
        resume,
        true,
    )
    .unwrap();
    let stop = AtomicBool::new(stop_at == Some(start));
    let mut saver = Saver::new(out, expected, start);
    let mut report = extract_from(
        obj,
        expected.volsize,
        &mut sink,
        OnError::Zero,
        start,
        digests,
        Some(&stop),
        |done, _, _, _| stop.store(Some(done) == stop_at, Ordering::Relaxed),
    )
    .unwrap();
    let resume_at = saver.conclude(&report, &earlier, start);
    earlier.into_report(&mut report);
    (report, resume_at)
}

#[test]
fn an_extraction_stopped_at_any_block_comes_to_the_same() {
    let mut pool = Pool::mirror("tank", 0x4252, 12).txgs(&[(100, 1)]);
    let dense = Dense {
        bytes: BLOCKS * BLOCKSIZE,
        blocksize: BLOCKSIZE as usize,
        compression: Compression::Off,
    };
    let (mut members, _) = mutating(strip_checksums, || dense_volume_members(&mut pool, dense));

    // Read once as built, to know where the blocks are.
    let with = |members: &[Vec<u8>], f: &mut dyn FnMut(&ObjectReader<'_, '_>, u64)| {
        let sources: Vec<MemSource> = members.iter().cloned().map(MemSource::new).collect();
        let scans: Vec<_> = sources.iter().map(|s| scan_device(s).ok()).collect();
        let pool = assemble(&scans).into_iter().next().unwrap();
        let ub = scans[0].as_ref().unwrap().labels[0]
            .best()
            .unwrap()
            .ub
            .clone();
        let devices: Vec<Option<&dyn BlockSource>> = sources
            .iter()
            .map(|s| Some(s as &dyn BlockSource))
            .collect();
        let reader = PoolReader::new(&pool, devices);
        let tree = walk(&open_mos(&reader, &ub).unwrap(), "tank").unwrap();
        let ds = tree.get("tank/vm/disk0").unwrap();
        let (obj, _) = open_volume(&reader, ds).unwrap();
        f(&obj, ds.volsize.unwrap());
    };
    let mut at = Vec::new();
    with(&members, &mut |obj, _| {
        for blkid in GONE {
            let bp = obj.locate(blkid).unwrap().unwrap();
            at.extend(bp.dvas().map(|d| (LABEL_START_SIZE + d.offset) as usize));
        }
    });
    for m in &mut members {
        for &at in &at {
            m[at..at + 512].fill(0xa5);
        }
    }

    let dir = Scratch::new("zvol-common-resume", "any-block");
    with(&members, &mut |obj, volsize| {
        let expected = State {
            version: 1,
            dataset: "tank/vm/disk0".into(),
            dataset_guid: "0x1".into(),
            txg: 100,
            volsize,
            blocksize: BLOCKSIZE,
            blocks_done: 0,
            lost: Lost::default(),
            prefix_sha256: None,
        };
        let whole = dir.join("whole.img");
        let (want, resume_at) = run(obj, &whole, &expected, false, None);
        assert_eq!(resume_at, None);
        let image = std::fs::read(&whole).unwrap();
        // What there is to carry: it is all there, or the rest says
        // nothing.
        let read_as_it_is = GONE.iter().filter(|b| unchecked(**b)).count() as u64;
        assert!(read_as_it_is > 0);
        assert_eq!(want.blocks_total, BLOCKS);
        assert_eq!(want.blocks_zeroed, GONE.len() as u64 - read_as_it_is);
        assert_eq!(
            want.blocks_unverified,
            (0..BLOCKS).filter(|b| unchecked(*b)).count() as u64
        );
        assert_eq!(want.bad[0].len, 2 * BLOCKSIZE, "{:?}", want.bad);

        let out = dir.join("x.img");
        let says = |r: &Report| {
            (
                r.sha256.clone(),
                r.bad.clone(),
                r.unlisted,
                (r.blocks_zeroed, r.blocks_salvaged, r.blocks_unverified),
            )
        };
        // One stop at every block, and a second at some block after it.
        for first in 0..BLOCKS {
            for second in [None, Some(first + 1), Some(first + 7)] {
                let (r, resume_at) = run(obj, &out, &expected, false, Some(first));
                assert_eq!(r.interrupted_at, Some(first));
                assert_eq!(resume_at, Some(first));
                if let Some(at) = second.filter(|at| *at < BLOCKS) {
                    let (_, resume_at) = run(obj, &out, &expected, true, Some(at));
                    assert_eq!(resume_at, Some(at));
                }
                let (got, resume_at) = run(obj, &out, &expected, true, None);
                let stops = format!("stopped at {first}, {second:?}");
                assert_eq!(resume_at, None, "{stops}");
                assert_eq!(says(&got), says(&want), "{stops}");
                assert!(std::fs::read(&out).unwrap() == image, "{stops}");
                assert!(!resume::path(&out).exists(), "{stops}");
            }
        }
    });
}
