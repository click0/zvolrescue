//! Extracting a volume's data object into a sparse image.

use std::sync::atomic::{AtomicBool, Ordering};

use zfs_ondisk::blkptr::{BlkPtr, Compression};
use zfs_ondisk::dmu::{ObjsetPhys, ObjsetType};
use zfs_ondisk::Endian;
use zvolrescue_io::{trace, BlockSink};

use crate::dmu::{DnodeArray, ObjectReader};
use crate::dsl::{Dataset, ZVOL_OBJ};
use crate::hash::{Digests, Extra};
use crate::zio::{PoolReader, ReadError};
use zfs_ondisk::checksum::Verify;
use zfs_ondisk::compress::decompress;

/// What to do with a block that cannot be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnError {
    /// Write zeros, record the range, continue (default).
    Zero,
    /// Stop at the first unreadable block.
    Abort,
}

/// One unreadable range: bytes that follow one another and could not
/// be read for one reason — a block, part of one, or a run of blocks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BadRange {
    /// Byte offset in the volume.
    pub offset: u64,
    /// Length in bytes.
    pub len: u64,
    /// Block id: of the first block, when the range is a run of them.
    pub blkid: u64,
    /// Why.
    pub reason: String,
}

/// The most unreadable ranges an extraction lists ([`Report::bad`]):
/// the ones past it are counted ([`Report::unlisted`]), not kept. A
/// volume with one of two top-level vdevs gone has every other run of
/// its blocks unreadable, and each was a record in memory, a line on
/// the terminal and an entry of the evidence log: 64 524 of them for
/// half a gibibyte of 4 KiB blocks, about 65 GiB of memory by the end
/// of a terabyte. Enough for every bad sector of a disk that can be
/// imaged at all.
pub const MAX_BAD_LISTED: usize = 10_000;

/// Unreadable ranges that are not in a list: how many, and their bytes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Unlisted {
    /// Ranges, each a run of bytes lost for one reason.
    pub ranges: u64,
    /// The bytes of them all.
    pub bytes: u64,
}

impl Unlisted {
    /// Whether every range is listed.
    pub fn is_none(&self) -> bool {
        self.ranges == 0
    }
}

/// Add `range`, which follows every range before it, to `bad`: joined
/// to the last when it goes on where that one ends, for the same
/// reason; listed while the list is under [`MAX_BAD_LISTED`]; counted
/// in `unlisted` otherwise. `open` is where the range counted last
/// ends, and why, so that a run going on past the list is one range
/// there too.
pub fn lose(
    bad: &mut Vec<BadRange>,
    unlisted: &mut Unlisted,
    open: &mut Option<(u64, String)>,
    range: BadRange,
) {
    if unlisted.is_none() {
        if let Some(last) = bad.last_mut() {
            if last.offset.checked_add(last.len) == Some(range.offset)
                && last.reason == range.reason
            {
                last.len += range.len;
                return;
            }
        }
        if bad.len() < MAX_BAD_LISTED {
            bad.push(range);
            return;
        }
    }
    unlisted.bytes = unlisted.bytes.saturating_add(range.len);
    let end = range.offset.saturating_add(range.len);
    match open {
        Some((at, why)) if *at == range.offset && *why == range.reason => *at = end,
        _ => {
            unlisted.ranges += 1;
            *open = Some((end, range.reason));
        }
    }
}

/// Outcome of an extraction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// Bytes the image represents (`volsize`).
    pub volsize: u64,
    /// Data block size.
    pub blocksize: u64,
    /// Blocks in `0..=maxblkid`.
    pub blocks_total: u64,
    /// Blocks read whole.
    pub blocks_read: u64,
    /// Those among them that nothing verified: their pointers name no
    /// checksum (`checksum=off`), and what a member gave was written.
    pub blocks_unverified: u64,
    /// Blocks that were holes.
    pub blocks_holes: u64,
    /// Blocks written as zeros because they could not be read.
    pub blocks_zeroed: u64,
    /// Blocks written with only their unreadable sectors zeroed (SPEC
    /// F-33): a member refused part of the block and gave the rest.
    /// What was kept is unverified — the checksum covers the whole
    /// block — and each zeroed range is in `bad`.
    pub blocks_salvaged: u64,
    /// Bytes of real data written.
    pub bytes_written: u64,
    /// Unreadable ranges, in order: at most [`MAX_BAD_LISTED`] of them,
    /// each as long as what was lost goes on for one reason.
    pub bad: Vec<BadRange>,
    /// The ranges after those, counted and not listed.
    pub unlisted: Unlisted,
    /// True when `OnError::Abort` stopped the extraction early, or a
    /// device's refusal did (SPEC F-33, N-10).
    pub aborted: bool,
    /// The device refusal that stopped the extraction, when one did
    /// (SPEC F-33, N-10): the incident, as the ledger recorded it.
    pub stopped_by_medium: Option<String>,
    /// The block the extraction was about to read when it was asked to
    /// stop (a SIGINT, through the flag [`extract_from`] takes): every
    /// block before it is in the image, and a resume starts here. `None`
    /// when nothing asked.
    pub interrupted_at: Option<u64>,
    /// How long the image is: the bytes the digests cover, which the
    /// output was finished to — `volsize`, or the prefix before the
    /// block an abort or a signal stopped at. A file is that long; a
    /// device holds the image in its first that many bytes.
    pub image_bytes: u64,
    /// The output refused the image: a write, or finishing it to its
    /// length — a full disk, a quota, the end of a device. What it said.
    ///
    /// A refused write stops the run as a signal does: `interrupted_at`
    /// is the block the output would not take, the image holds the
    /// blocks before it, and a resume — once there is room — starts
    /// there. It used to end the run as an error of the pool's, exit 3
    /// "unrecoverable", with no state to resume from and a record that
    /// named no output, while the image lay half written on the disk.
    pub output_failed: Option<String>,
    /// The image was finished: made `image_bytes` long and flushed to
    /// the medium. When it was not — the output refused that too —
    /// nothing says which of the blocks it was given are on it, and no
    /// resume state may count them.
    pub finished: bool,
    /// SHA-256 of the full `volsize` image (holes as zeros), lowercase hex.
    pub sha256: String,
    /// SHA-1 of the same image, when it was asked for (SPEC F-53).
    pub sha1: Option<String>,
    /// MD5 of the same image, when it was asked for (SPEC F-53).
    pub md5: Option<String>,
}

/// The longest image there can be: no file and no device is longer
/// than a signed offset counts. A size past it is no volume's — a
/// forged `size` property, a `--size` typed with too many digits — and
/// an extraction of it was not refused: it hashed the zeros of the hole
/// after the last block, 2^64 bytes of them, with nothing to say it
/// would never end.
pub const MAX_VOLSIZE: u64 = i64::MAX as u64;

/// A volume whose size runs this far past its last block is said to on
/// standard error before it is read ([`tail_said`]).
pub const TAIL_NOTE: u64 = 1 << 30;

/// Where the last block of `obj` ends within a volume of `volsize`
/// bytes: what follows is a hole to the volume's end.
///
/// The last block is the last the dnode's tree addresses
/// ([`DnodePhys::blocks`](zfs_ondisk::dmu::DnodePhys::blocks)), not
/// what its largest block id alone says: a damaged id put the end of
/// the data at the end of the volume, and the hole it hid was read a
/// block at a time with no word of it.
pub fn data_end(obj: &ObjectReader<'_, '_>, volsize: u64) -> u64 {
    obj.dnode()
        .blocks()
        .saturating_mul(obj.dnode().datablksz())
        .min(volsize)
}

/// What to say before reading a volume that ends in a long hole: the
/// zeros of it are hashed with the rest of the image, at the rate a
/// hash goes, and for a thin volume that is most of the run — minutes
/// in which no block is read and the count of blocks does not move.
/// `None` for a hole under [`TAIL_NOTE`].
pub fn tail_said(obj: &ObjectReader<'_, '_>, volsize: u64) -> Option<String> {
    let end = data_end(obj, volsize);
    let tail = volsize - end;
    (tail >= TAIL_NOTE).then(|| {
        format!(
            "{volsize} bytes, and its last block ends at byte {end}: the {tail} bytes after it are a hole, hashed as zeros once the blocks are done (no block is read then; SIGINT stops the run where --resume takes it up)"
        )
    })
}

/// Where an interrupted run stopped, in words: at a block, or — every
/// block done — in the hole after the last one, which read "at block
/// 640 of 640" for a run a terabyte of zeros past it.
pub fn interrupted_said(at: u64, blocks_total: u64) -> String {
    if at >= blocks_total {
        format!(
            "after its last block, in the hole that ends the volume (all {blocks_total} block(s) are written)"
        )
    } else {
        format!("at block {at} of {blocks_total}")
    }
}

/// Open the dataset's objset and return its data object plus block size.
pub fn open_volume<'r, 'a>(
    reader: &'r PoolReader<'a>,
    ds: &Dataset,
) -> Result<(ObjectReader<'r, 'a>, Endian), ReadError> {
    if ds.phys.bp.is_hole() {
        return Err(ReadError::Hole);
    }
    let block = reader.read_block(&ds.phys.bp, false)?;
    let os = ObjsetPhys::parse(&block.data, ds.phys.bp.endian)?;
    if os.os_type != ObjsetType::Zvol {
        return Err(ReadError::Io(format!(
            "{} is {}, not a volume{}",
            ds.name,
            os.os_type.described(),
            if os.os_type == ObjsetType::Zfs {
                "; its files come out with zvolfiles extract, its objects with zvolfiles objects"
            } else {
                ""
            }
        )));
    }
    let objs = DnodeArray::new(reader, os.meta_dnode, ds.phys.bp.endian);
    let data = objs.object(ZVOL_OBJ)?;
    if data.dnode().is_free() {
        return Err(ReadError::Io(format!("{}: data object is free", ds.name)));
    }
    Ok((data, ds.phys.bp.endian))
}

/// `volsize` (from the volume's properties ZAP) and `volblocksize` (the
/// data object's block size), read now — for example after the dataset
/// keys were installed, when `list` could not read them.
pub fn volume_facts(reader: &PoolReader<'_>, ds: &Dataset) -> Result<(u64, u64), ReadError> {
    let block = reader.read_block(&ds.phys.bp, false)?;
    let os = ObjsetPhys::parse(&block.data, ds.phys.bp.endian)?;
    let objs = DnodeArray::new(reader, os.meta_dnode, ds.phys.bp.endian);
    let data = objs.get(ZVOL_OBJ)?;
    if data.is_free() {
        return Err(ReadError::Io(format!("{}: data object is free", ds.name)));
    }
    let props = crate::zap::read_zap(&objs.object(crate::dsl::ZVOL_ZAP_OBJ)?)?;
    let volsize = props
        .iter()
        .find(|e| e.name == "size")
        .and_then(|e| e.value.as_u64())
        .ok_or_else(|| ReadError::Io(format!("{}: volume properties have no size", ds.name)))?;
    Ok((volsize, data.datablksz()))
}

/// Extract `obj` (a volume's data object) to `sink`, producing a
/// `volsize`-byte image. Blocks are visited in order; holes are skipped,
/// unreadable blocks handled per `on_error`. `progress` is called after
/// every block with `(blocks done, blocks total)`.
pub fn extract(
    obj: &ObjectReader<'_, '_>,
    volsize: u64,
    sink: &mut dyn BlockSink,
    on_error: OnError,
    mut progress: impl FnMut(u64, u64),
) -> Result<Report, ReadError> {
    extract_from(
        obj,
        volsize,
        sink,
        on_error,
        0,
        Digests::new(Extra::none()),
        None,
        |done, total, _: &Report, _: &Digests| progress(done, total),
    )
}

/// Like [`extract`], also taking the legacy digests `extra` names
/// (SPEC F-53). One pass over the bytes either way.
pub fn extract_hashing(
    obj: &ObjectReader<'_, '_>,
    volsize: u64,
    sink: &mut dyn BlockSink,
    on_error: OnError,
    extra: Extra,
    mut progress: impl FnMut(u64, u64),
) -> Result<Report, ReadError> {
    extract_from(
        obj,
        volsize,
        sink,
        on_error,
        0,
        Digests::new(extra),
        None,
        |done, total, _: &Report, _: &Digests| progress(done, total),
    )
}

/// Like [`extract`], resuming at block `start_block` with `digests`
/// already fed the first `start_block * blocksize` bytes of the image
/// (read back from the partial output). Counters cover only the blocks
/// visited now.
///
/// `stop` is looked at before every block: once it is set the loop ends
/// there, the report says so in `interrupted_at`, and everything before
/// that block is in the sink. It is how a SIGINT ends a run that can be
/// resumed instead of killing one that cannot.
///
/// `progress` is also given the report so far, for a caller that records
/// what the blocks done have lost along with how many are done, and the
/// digests of the image so far — of exactly the blocks done — for one
/// that records what they came to.
#[allow(clippy::too_many_arguments)]
pub fn extract_from(
    obj: &ObjectReader<'_, '_>,
    volsize: u64,
    sink: &mut dyn BlockSink,
    on_error: OnError,
    start_block: u64,
    mut digests: Digests,
    stop: Option<&AtomicBool>,
    mut progress: impl FnMut(u64, u64, &Report, &Digests),
) -> Result<Report, ReadError> {
    let bs = obj.dnode().datablksz();
    if bs == 0 {
        return Err(ReadError::Io(
            "volume data object has zero block size".into(),
        ));
    }
    if volsize > MAX_VOLSIZE {
        return Err(ReadError::Io(format!(
            "a volume of {volsize} bytes is more than a file or a device can hold ({MAX_VOLSIZE})"
        )));
    }
    // Blocks that lie inside volsize; the tree may extend past it.
    let blocks_in_volume = volsize.div_ceil(bs);
    // No more of them than the dnode's tree addresses: past it there is
    // nothing to locate, and the rest of the volume is the hole that
    // ends it, hashed below without asking for a block.
    let blocks_total = obj.dnode().blocks().min(blocks_in_volume);
    let mut report = Report {
        volsize,
        blocksize: bs,
        blocks_total,
        blocks_read: 0,
        blocks_unverified: 0,
        blocks_holes: 0,
        blocks_zeroed: 0,
        blocks_salvaged: 0,
        bytes_written: 0,
        bad: Vec::new(),
        unlisted: Unlisted::default(),
        aborted: false,
        stopped_by_medium: None,
        interrupted_at: None,
        image_bytes: 0,
        output_failed: None,
        finished: false,
        sha256: String::new(),
        sha1: None,
        md5: None,
    };
    let zeros = vec![0u8; bs as usize];
    let mut hashed_to = (start_block * bs).min(volsize);
    // Where the unreadable range counted last ends, once the list is
    // full ([`lose`]).
    let mut open = None;
    trace!(
        "zvol",
        "extract: volsize {volsize} blocksize {bs} maxblkid {} -> {blocks_total} blocks, starting at {start_block}",
        obj.dnode().maxblkid
    );
    for blkid in start_block..blocks_total {
        if stop.is_some_and(|s| s.load(Ordering::Relaxed)) {
            trace!("zvol", "blkid {blkid}: interrupted, stopping here");
            report.interrupted_at = Some(blkid);
            break;
        }
        let offset = blkid * bs;
        let take = (volsize - offset).min(bs) as usize;
        let located = obj.locate(blkid);
        let other_size = |len: u64| {
            ReadError::Io(format!(
                "block {blkid} is {len} bytes, and the volume's blocks are {bs}"
            ))
        };
        let result = match &located {
            Ok(None) => Ok(None),
            // A block of another size than the volume's is not one of
            // its blocks: padded or cut to fit, it was written into the
            // image as read, and nothing said so. Its pointer says so
            // before a member is asked for it, as for any object
            // (`ObjectReader::read_blkid`).
            Ok(Some(bp)) if bp.lsize != bs => Err(other_size(bp.lsize)),
            Ok(Some(bp)) => obj.reader().read_block(bp, false).and_then(|b| {
                if b.data.len() == bs as usize {
                    let unverified = b.unverified();
                    Ok(Some((b.data, unverified)))
                } else {
                    Err(other_size(b.data.len() as u64))
                }
            }),
            Err(e) => Err(e.clone()),
        };
        match result {
            Ok(None) => {
                if let Err(e) = sink.zeros(offset, take as u64) {
                    refused(&mut report, blkid, offset, &e);
                    break;
                }
                report.blocks_holes += 1;
                digests.update(&zeros[..take]);
            }
            Ok(Some((mut data, unverified))) => {
                data.resize(bs as usize, 0);
                if let Err(e) = sink.write_at(offset, &data[..take]) {
                    refused(&mut report, blkid, offset, &e);
                    break;
                }
                report.blocks_read += 1;
                report.blocks_unverified += u64::from(unverified);
                report.bytes_written += take as u64;
                digests.update(&data[..take]);
            }
            Err(e) => {
                trace!("zvol", "blkid {blkid} @ {offset}: UNREADABLE: {e}");
                // A device refused a read and the medium policy stops
                // the run here: the range is logged, nothing is read
                // again — not in pieces, not by sector, not from another
                // copy — and the operator decides (SPEC F-33, N-10).
                if let ReadError::Medium { stop: true, .. } = &e {
                    report.bad.push(BadRange {
                        offset,
                        len: take as u64,
                        blkid,
                        reason: e.to_string(),
                    });
                    report.aborted = true;
                    report.stopped_by_medium = Some(e.to_string());
                    break;
                }
                if on_error == OnError::Abort {
                    report.bad.push(BadRange {
                        offset,
                        len: take as u64,
                        blkid,
                        reason: e.to_string(),
                    });
                    report.aborted = true;
                    break;
                }
                // A member that refused part of the block may still give
                // the rest (SPEC F-33): keep every sector it will, zero
                // only what it will not, and say which is which.
                // Not of a block that is not the volume's: it reads whole
                // and verifies, as what it is.
                let bp = located
                    .as_ref()
                    .ok()
                    .and_then(|b| b.as_ref())
                    .filter(|bp| bp.lsize == bs);
                match bp.and_then(|bp| salvage(obj.reader(), bp, &e)) {
                    Some(Salvaged::Whole(mut data)) => {
                        // The retry read every sector and the checksum
                        // agrees: a transient failure, and a whole block.
                        trace!("zvol", "blkid {blkid}: read whole on retry, verified");
                        data.resize(bs as usize, 0);
                        if let Err(e) = sink.write_at(offset, &data[..take]) {
                            refused(&mut report, blkid, offset, &e);
                            break;
                        }
                        report.blocks_read += 1;
                        report.bytes_written += take as u64;
                        digests.update(&data[..take]);
                    }
                    Some(Salvaged::Partial(mut data, ranges)) => {
                        data.resize(bs as usize, 0);
                        let within: Vec<(u64, u64)> = ranges
                            .into_iter()
                            .filter(|&(start, _)| start < take as u64)
                            .map(|(start, len)| (start, len.min(take as u64 - start)))
                            .collect();
                        let lost: u64 = within.iter().map(|&(_, l)| l).sum();
                        if lost >= take as u64 {
                            // Every sector refused: nothing was kept, so the
                            // block is zeroed, not salvaged — and no "rest of
                            // the block was read".
                            if let Err(e) = sink.zeros(offset, take as u64) {
                                refused(&mut report, blkid, offset, &e);
                                break;
                            }
                            lose(
                                &mut report.bad,
                                &mut report.unlisted,
                                &mut open,
                                BadRange {
                                    offset,
                                    len: take as u64,
                                    blkid,
                                    reason: format!(
                                        "sector(s) unreadable: {e}; none of the block could be read"
                                    ),
                                },
                            );
                            report.blocks_zeroed += 1;
                            digests.update(&zeros[..take]);
                        } else {
                            if let Err(e) = sink.write_at(offset, &data[..take]) {
                                refused(&mut report, blkid, offset, &e);
                                break;
                            }
                            for (start, len) in within {
                                lose(
                                    &mut report.bad,
                                    &mut report.unlisted,
                                    &mut open,
                                    BadRange {
                                        offset: offset + start,
                                        len,
                                        blkid,
                                        reason: format!(
                                            "sector(s) unreadable: {e}; the rest of the block was read and kept unverified (the checksum covers the whole block)"
                                        ),
                                    },
                                );
                            }
                            trace!(
                                "zvol",
                                "blkid {blkid}: salvaged, {lost} of {take} bytes zeroed"
                            );
                            report.blocks_salvaged += 1;
                            report.bytes_written += take as u64 - lost;
                            digests.update(&data[..take]);
                        }
                    }
                    None => {
                        if let Err(e) = sink.zeros(offset, take as u64) {
                            refused(&mut report, blkid, offset, &e);
                            break;
                        }
                        lose(
                            &mut report.bad,
                            &mut report.unlisted,
                            &mut open,
                            BadRange {
                                offset,
                                len: take as u64,
                                blkid,
                                reason: match bp {
                                    Some(bp) if matches!(e, ReadError::Io(_)) => {
                                        format!("{e}; {}", why_not_salvaged(obj.reader(), bp))
                                    }
                                    _ => e.to_string(),
                                },
                            },
                        );
                        report.blocks_zeroed += 1;
                        digests.update(&zeros[..take]);
                    }
                }
            }
        }
        hashed_to = offset + take as u64;
        progress(blkid + 1, blocks_total, &report, &digests);
    }
    if !report.aborted && report.interrupted_at.is_none() {
        // Everything past the last block is implicit zeros — which for a
        // thin volume can be terabytes of hashing, so the stop flag is
        // looked at here too: a signal used to go unheard until the end.
        // Interrupted here, every block is done and a resume starts at
        // the tail.
        let mut rest = volsize - hashed_to;
        let mut chunks = 0u32;
        // Stopped in the tail, the digests are those of the blocks, not
        // of some of the zeros after them: the image ends at the blocks.
        let at_tail = digests.clone();
        while rest > 0 {
            chunks = chunks.wrapping_add(1);
            if chunks.is_multiple_of(64) && stop.is_some_and(|s| s.load(Ordering::Relaxed)) {
                trace!(
                    "zvol",
                    "interrupted while hashing the zeros after block {blocks_total}"
                );
                report.interrupted_at = Some(blocks_total);
                digests = at_tail;
                break;
            }
            let n = rest.min(bs) as usize;
            digests.update(&zeros[..n]);
            rest -= n as u64;
        }
        if report.interrupted_at.is_none() {
            report.image_bytes = volsize;
            finish(sink, &mut report);
        }
    }
    if report.aborted {
        // Stopped by `--strict` or by the medium at block `hashed_to /
        // bs`: the digests have taken every block before it, holes
        // included, so the image is made exactly that long. Left as it
        // was, it ended at the last block written — short of a trailing
        // hole the hash had counted — and its recorded hash was that of
        // no file there is, a `verify` FAIL on an image nobody touched.
        report.image_bytes = hashed_to;
        finish(sink, &mut report);
    }
    if let Some(at) = report.interrupted_at {
        // The image holds the blocks before `at` and is exactly that
        // long, holes included, so a resume can read them back to hash
        // them; finishing it to the whole volume would have claimed
        // bytes nobody wrote.
        report.image_bytes = at.saturating_mul(bs).min(volsize);
        finish(sink, &mut report);
    }
    let done = digests.finish();
    report.sha256 = done.sha256;
    report.sha1 = done.sha1;
    report.md5 = done.md5;
    Ok(report)
}

/// The output would not take block `blkid`: the run stops there, as a
/// signal would stop it, and the image is the blocks before it.
fn refused(report: &mut Report, blkid: u64, offset: u64, e: &std::io::Error) {
    trace!(
        "zvol",
        "blkid {blkid} @ {offset}: the output refused it: {e}"
    );
    report.output_failed = Some(format!(
        "the output refused block {blkid}, at byte {offset}: {e}"
    ));
    report.interrupted_at = Some(blkid);
}

/// Make the image `report.image_bytes` long and flush it. An output that
/// refuses this too leaves the image unfinished, and says so: what it
/// was given before is not known to be on it.
fn finish(sink: &mut dyn BlockSink, report: &mut Report) {
    match sink.finish(report.image_bytes) {
        Ok(()) => report.finished = true,
        Err(e) => {
            let unfinished = format!(
                "the output could not be finished to {} bytes: {e}",
                report.image_bytes
            );
            report.output_failed = Some(match report.output_failed.take() {
                Some(first) => format!("{first}; and {unfinished}"),
                None => unfinished,
            });
        }
    }
}

/// What a salvage of a block that could not be read whole came to.
enum Salvaged {
    /// Every sector read on retry and the block verifies.
    Whole(Vec<u8>),
    /// Some sectors are gone; the rest is here, unverified.
    Partial(Vec<u8>, Vec<(u64, u64)>),
}

/// Try to keep what the members will still give of a block they
/// refused (SPEC F-33). A sector one copy, mirror side or raidz column
/// refused is taken from another that has it, or rebuilt from parity
/// ([`PoolReader::salvage_copies`]). When nothing is left missing and
/// the checksum agrees the block is whole — compressed or not. When
/// something is, only an uncompressed, unencrypted block is kept in
/// part: a checksum mismatch says nothing about *which* bytes are
/// wrong, a compressed block cannot be decompressed in part, and
/// ciphertext cannot be decrypted in part.
fn salvage(reader: &PoolReader<'_>, bp: &BlkPtr, e: &ReadError) -> Option<Salvaged> {
    // A device's refusal is never read around (N-10): with
    // `--device-may-fail` the block is zeroed whole, once. A raidz that
    // lost more columns than it has parity says `Unrecoverable`; the
    // salvage finds out whether a member refused sectors of them.
    if !matches!(e, ReadError::Io(_) | ReadError::Unrecoverable(_))
        || bp.is_encrypted()
        || bp.embedded_payload().is_some()
    {
        return None;
    }
    let (data, bad) = reader.salvage_copies(bp).ok()?;
    if bad.is_empty() {
        // Nothing was refused in the end. Only a checksum makes that a
        // block; without one it is a read that happened to work.
        if reader.verify(bp, &data) != Verify::Ok {
            return None;
        }
        if bp.compression == Compression::Off {
            return Some(Salvaged::Whole(data));
        }
        return decompress(bp.compression, &data, bp.lsize as usize)
            .ok()
            .map(Salvaged::Whole);
    }
    if bp.compression != Compression::Off {
        return None;
    }
    Some(Salvaged::Partial(data, bad))
}

/// Why an I/O failure on this block was not salvaged, for the record.
fn why_not_salvaged(reader: &PoolReader<'_>, bp: &BlkPtr) -> String {
    if bp.is_encrypted() {
        return "ciphertext cannot be decrypted in part, so the whole block is zeros".into();
    }
    if bp.compression != Compression::Off {
        return format!(
            "compressed ({}): a partial block cannot be decompressed, so the whole block is zeros",
            bp.compression.name()
        );
    }
    match reader.salvage_copies(bp) {
        Err(err) => format!("not salvaged: {err}"),
        Ok(_) => "not salvaged".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dsl::{open_mos, walk};
    use crate::fixture::{build_sample_mos, zvol_pattern, Alloc, Pool};
    use crate::pool::assemble;
    use crate::vdev::scan_device;
    use zfs_ondisk::blkptr::LABEL_START_SIZE;
    use zfs_ondisk::label::LABEL_SIZE;
    use zvolrescue_io::{BlockSource, FlakySource, MemSink, MemSource};

    const SIZE: u64 = 64 * LABEL_SIZE;

    fn build() -> (
        Vec<MemSource>,
        crate::pool::PoolAssembly,
        zfs_ondisk::uberblock::Uberblock,
        u64,
    ) {
        let mut pool = Pool::mirror("tank", 0x4242, 12).txgs(&[(100, 1)]);
        let mut members = vec![vec![0u8; SIZE as usize]];
        let mut a = Alloc::new(0x20_0000);
        build_sample_mos(&mut pool, &mut members, &mut a);
        pool.write_labels(0, &mut members[0]);
        let data_off = crate::fixture::SAMPLE_ZVOL_BLOCK0_OFFSET;
        let sources: Vec<MemSource> = members.into_iter().map(MemSource::new).collect();
        let scans: Vec<_> = sources.iter().map(|s| scan_device(s).ok()).collect();
        let ub = scans[0].as_ref().unwrap().labels[0]
            .best()
            .unwrap()
            .ub
            .clone();
        let assembly = assemble(&scans).into_iter().next().unwrap();
        (sources, assembly, ub, data_off)
    }

    fn expected_image() -> Vec<u8> {
        // Blocks 0 and 2 carry the pattern, 1 and 3 are holes, the rest of
        // the 32 MiB volume is zeros.
        let mut img = vec![0u8; 32 << 20];
        img[..8192].copy_from_slice(&zvol_pattern(0));
        img[16384..24576].copy_from_slice(&zvol_pattern(2));
        img
    }

    /// Holes go out as zeros as the run reaches them, for a sink where
    /// nothing reads back as zeros by itself. A device written densely
    /// got them only at the end, and a run that died before it, after a
    /// state had counted the blocks around them, left the disk's old
    /// bytes in the prefix a resume took as the image.
    #[test]
    fn holes_reach_a_dense_sink_as_the_run_goes() {
        let (s, a, ub, _) = build();
        let reader = PoolReader::new(&a, vec![Some(&s[0] as &dyn BlockSource)]);
        let mos = open_mos(&reader, &ub).unwrap();
        let tree = walk(&mos, "tank").unwrap();
        let ds = tree.get("tank/vm/disk0").unwrap();
        let (obj, _) = open_volume(&reader, ds).unwrap();
        // What the disk held before, under the volume's three blocks:
        // no hole of it reads as zeros.
        let mut sink = MemSink {
            data: vec![0xaa; 24576],
            writes: Vec::new(),
        };
        extract(
            &obj,
            ds.volsize.unwrap(),
            &mut sink,
            OnError::Zero,
            |_, _| {},
        )
        .unwrap();
        assert_eq!(&sink.data[..24576], &expected_image()[..24576]);
    }

    /// A size no image can have is refused before a block is read: the
    /// zeros after the last block were hashed for it, 2^64 bytes of
    /// them. And a volume that ends in a long hole is said to, as a run
    /// stopped in that hole is said to have stopped there.
    #[test]
    fn a_size_no_image_has_is_refused_and_a_long_tail_is_said() {
        let (s, a, ub, _) = build();
        let reader = PoolReader::new(&a, vec![Some(&s[0] as &dyn BlockSource)]);
        let mos = open_mos(&reader, &ub).unwrap();
        let tree = walk(&mos, "tank").unwrap();
        let ds = tree.get("tank/vm/disk0").unwrap();
        let (obj, _) = open_volume(&reader, ds).unwrap();
        for size in [u64::MAX, MAX_VOLSIZE + 1] {
            let mut sink = MemSink::default();
            let e = extract(&obj, size, &mut sink, OnError::Zero, |_, _| {}).unwrap_err();
            assert!(
                e.to_string()
                    .contains("more than a file or a device can hold"),
                "{e}"
            );
            assert!(sink.writes.is_empty());
        }
        // Three blocks of 8 KiB, the last at 16384.
        assert_eq!(data_end(&obj, 32 << 20), 24576);
        assert_eq!(data_end(&obj, 20000), 20000);
        assert_eq!(tail_said(&obj, 32 << 20), None);
        let said = tail_said(&obj, 3 << 30).expect("a hole of nearly 3 GiB");
        assert!(
            said.starts_with("3221225472 bytes, and its last block ends at byte 24576: the 3221200896 bytes after it are a hole"),
            "{said}"
        );
        assert_eq!(interrupted_said(3, 640), "at block 3 of 640");
        assert_eq!(
            interrupted_said(640, 640),
            "after its last block, in the hole that ends the volume (all 640 block(s) are written)"
        );
    }

    /// What is lost block after block for one reason is one range, as
    /// long as it goes on; the list holds the first ranges and the rest
    /// are counted, a run past the list as one range there too. Each
    /// unreadable block was a record of its own, without end.
    #[test]
    fn unreadable_ranges_are_joined_and_the_list_is_bounded() {
        let range = |offset: u64, len: u64, why: &str| BadRange {
            offset,
            len,
            blkid: offset / 4096,
            reason: why.into(),
        };
        let (mut bad, mut unlisted, mut open) = (Vec::new(), Unlisted::default(), None);
        let mut add = |r: BadRange, bad: &mut Vec<BadRange>, unlisted: &mut Unlisted| {
            lose(bad, unlisted, &mut open, r)
        };
        add(range(0, 4096, "gone"), &mut bad, &mut unlisted);
        add(range(4096, 4096, "gone"), &mut bad, &mut unlisted);
        // The same bytes on, for another reason; then a gap.
        add(range(8192, 4096, "checksum"), &mut bad, &mut unlisted);
        add(range(16384, 4096, "checksum"), &mut bad, &mut unlisted);
        // Part of a block, and the block after it.
        add(range(24576 + 512, 3584, "sector"), &mut bad, &mut unlisted);
        add(range(28672, 1024, "sector"), &mut bad, &mut unlisted);
        let got: Vec<(u64, u64, u64)> = bad.iter().map(|b| (b.blkid, b.offset, b.len)).collect();
        assert_eq!(
            got,
            [
                (0, 0, 8192),
                (2, 8192, 4096),
                (4, 16384, 4096),
                (6, 25088, 4608)
            ]
        );
        assert!(unlisted.is_none());

        // Fill the list with ranges that do not touch, then go past it.
        let mut at = 1 << 20;
        while bad.len() < MAX_BAD_LISTED {
            add(range(at, 4096, "gone"), &mut bad, &mut unlisted);
            at += 8192;
        }
        // The last listed range still grows while what is lost goes on.
        add(range(at - 4096, 4096, "gone"), &mut bad, &mut unlisted);
        assert_eq!(bad.last().unwrap().len, 8192);
        assert!(unlisted.is_none());
        // Past the list: three blocks in a row are one range, a fourth
        // apart is another, and none is listed.
        at += 8192;
        for i in 0..3 {
            add(range(at + i * 4096, 4096, "gone"), &mut bad, &mut unlisted);
        }
        add(range(at + (1 << 20), 4096, "gone"), &mut bad, &mut unlisted);
        assert_eq!(bad.len(), MAX_BAD_LISTED);
        assert_eq!((unlisted.ranges, unlisted.bytes), (2, 4 * 4096));
        // Nothing joins the list once anything is past it.
        let end = bad.last().map(|b| b.offset + b.len).unwrap();
        add(range(end, 4096, "gone"), &mut bad, &mut unlisted);
        assert_eq!(bad.last().unwrap().len, 8192);
        assert_eq!(unlisted.ranges, 3);
    }

    #[test]
    fn extracts_sparse_volume_with_correct_hash() {
        let (s, a, ub, _) = build();
        let reader = PoolReader::new(&a, vec![Some(&s[0] as &dyn BlockSource)]);
        let mos = open_mos(&reader, &ub).unwrap();
        let tree = walk(&mos, "tank").unwrap();
        let ds = tree.get("tank/vm/disk0").unwrap();
        let (obj, _) = open_volume(&reader, ds).unwrap();
        let mut sink = MemSink::default();
        let mut calls = 0;
        let r = extract(
            &obj,
            ds.volsize.unwrap(),
            &mut sink,
            OnError::Zero,
            |_, _| calls += 1,
        )
        .unwrap();
        assert_eq!(r.blocks_total, 3);
        assert_eq!((r.blocks_read, r.blocks_holes, r.blocks_zeroed), (2, 1, 0));
        assert_eq!(r.bytes_written, 16384);
        assert_eq!(calls, 3);
        assert!(r.bad.is_empty() && !r.aborted);
        let want = expected_image();
        assert_eq!(sink.data, want);
        assert_eq!(sink.writes, vec![(0, 8192), (16384, 8192)]);
        let mut h = Digests::new(Extra::none());
        h.update(&want);
        assert_eq!(r.sha256, h.finish().sha256);
        // A filesystem is refused.
        assert!(open_volume(&reader, tree.get("tank/vm").unwrap()).is_err());
    }

    /// A largest block id past the blocks the dnode's tree addresses is
    /// not the volume's last block: the blocks are those of the tree,
    /// and what follows is the hole that ends the volume, said before
    /// it is hashed. Taken at its word, an id damaged to 2^41 put the
    /// end of the data at the end of the volume: every block of the
    /// hole was located, through no pointer, and nothing said so.
    #[test]
    fn a_block_id_past_the_tree_is_not_where_the_data_ends() {
        let (s, a, ub, _) = build();
        let reader = PoolReader::new(&a, vec![Some(&s[0] as &dyn BlockSource)]);
        let mos = open_mos(&reader, &ub).unwrap();
        let tree = walk(&mos, "tank").unwrap();
        let ds = tree.get("tank/vm/disk0").unwrap();
        let (obj, endian) = open_volume(&reader, ds).unwrap();
        let mut damaged = obj.dnode().clone();
        damaged.maxblkid = 0x300_0000_0002;
        let damaged = ObjectReader::new(&reader, damaged, endian);
        assert_eq!((obj.dnode().blocks(), damaged.dnode().blocks()), (3, 3));
        for size in [32 << 20, 3 << 30] {
            assert_eq!(data_end(&damaged, size), 24576);
            assert_eq!(tail_said(&damaged, size), tail_said(&obj, size));
        }
        let read = |obj: &ObjectReader<'_, '_>| {
            let mut sink = MemSink::default();
            let r = extract(obj, 32 << 20, &mut sink, OnError::Zero, |_, _| {}).unwrap();
            (r.blocks_total, r.blocks_holes, r.sha256, sink.data)
        };
        let got = read(&damaged);
        assert_eq!((got.0, got.1), (3, 1));
        assert!(got == read(&obj));
    }

    #[test]
    fn unreadable_block_zeroed_or_aborted() {
        let (s, a, ub, data_off) = build();
        let mut img = s[0].clone();
        img.bytes_mut()[(LABEL_START_SIZE + data_off) as usize + 5] ^= 0xff; // damage block 0
        let reader = PoolReader::new(&a, vec![Some(&img as &dyn BlockSource)]);
        let mos = open_mos(&reader, &ub).unwrap();
        let tree = walk(&mos, "tank").unwrap();
        let ds = tree.get("tank/vm/disk0").unwrap();
        let (obj, _) = open_volume(&reader, ds).unwrap();

        let mut sink = MemSink::default();
        let r = extract(
            &obj,
            ds.volsize.unwrap(),
            &mut sink,
            OnError::Zero,
            |_, _| {},
        )
        .unwrap();
        assert_eq!(r.blocks_zeroed, 1);
        assert_eq!(r.bad.len(), 1);
        assert_eq!(
            (r.bad[0].blkid, r.bad[0].offset, r.bad[0].len),
            (0, 0, 8192)
        );
        assert!(r.bad[0].reason.contains("checksum"));
        assert_eq!(&sink.data[..8192], &[0u8; 8192][..]);
        assert_eq!(&sink.data[16384..24576], &zvol_pattern(2)[..]);
        assert_eq!(sink.data.len(), 32 << 20);

        let mut sink = MemSink::default();
        let r = extract(
            &obj,
            ds.volsize.unwrap(),
            &mut sink,
            OnError::Abort,
            |_, _| {},
        )
        .unwrap();
        assert!(r.aborted);
        assert_eq!(r.blocks_read, 0);
        assert!(sink.data.is_empty());
    }

    /// An extraction stopped at a bad block leaves an image whose hash is
    /// the one recorded: the hole before the bad block is in both. It
    /// used to end at the last block written, short of the hole the
    /// digest had taken.
    #[test]
    fn an_aborted_image_is_what_its_hash_says() {
        use sha2::{Digest, Sha256};
        let (s, a, ub, _) = build();
        let reader = PoolReader::new(&a, vec![Some(&s[0] as &dyn BlockSource)]);
        let mos = open_mos(&reader, &ub).unwrap();
        let tree = walk(&mos, "tank").unwrap();
        let ds = tree.get("tank/vm/disk0").unwrap();
        let (obj, _) = open_volume(&reader, ds).unwrap();
        let at = obj.locate(2).unwrap().expect("block 2 is written").dva[0].offset;
        let mut img = s[0].clone();
        img.bytes_mut()[(LABEL_START_SIZE + at) as usize + 5] ^= 0xff;
        let reader = PoolReader::new(&a, vec![Some(&img as &dyn BlockSource)]);
        let mos = open_mos(&reader, &ub).unwrap();
        let tree = walk(&mos, "tank").unwrap();
        let ds = tree.get("tank/vm/disk0").unwrap();
        let (obj, _) = open_volume(&reader, ds).unwrap();
        let mut sink = MemSink::default();
        let r = extract(
            &obj,
            ds.volsize.unwrap(),
            &mut sink,
            OnError::Abort,
            |_, _| {},
        )
        .unwrap();
        assert!(r.aborted);
        assert_eq!((r.blocks_read, r.blocks_holes), (1, 1));
        assert_eq!(sink.data.len(), 16384, "block 0 and the hole after it");
        let hex: String = Sha256::digest(&sink.data)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(r.sha256, hex);
    }

    /// An output that will not take a block stops the run there as a
    /// signal does — the report names the block and why, the image is the
    /// blocks before it, made that long — and one that will not finish
    /// says so too: an error of the pool's, exit 3, it was not.
    #[test]
    fn an_output_that_refuses_stops_the_run_at_that_block() {
        struct Full {
            inner: MemSink,
            room: u64,
            finishes: bool,
        }
        impl BlockSink for Full {
            fn write_at(&mut self, offset: u64, buf: &[u8]) -> std::io::Result<()> {
                if offset + buf.len() as u64 > self.room {
                    return Err(std::io::Error::other("no space left"));
                }
                self.inner.write_at(offset, buf)
            }
            fn finish(&mut self, len: u64) -> std::io::Result<()> {
                if !self.finishes {
                    return Err(std::io::Error::other("cannot flush"));
                }
                self.inner.finish(len)
            }
        }
        let (s, a, ub, _) = build();
        let reader = PoolReader::new(&a, vec![Some(&s[0] as &dyn BlockSource)]);
        let mos = open_mos(&reader, &ub).unwrap();
        let tree = walk(&mos, "tank").unwrap();
        let ds = tree.get("tank/vm/disk0").unwrap();
        let (obj, _) = open_volume(&reader, ds).unwrap();
        let mut sink = Full {
            inner: MemSink::default(),
            room: 8192,
            finishes: true,
        };
        let r = extract(
            &obj,
            ds.volsize.unwrap(),
            &mut sink,
            OnError::Zero,
            |_, _| {},
        )
        .unwrap();
        assert_eq!(r.interrupted_at, Some(2));
        assert_eq!(
            r.output_failed.as_deref(),
            Some("the output refused block 2, at byte 16384: no space left")
        );
        assert!(r.finished && !r.aborted);
        assert_eq!((r.blocks_read, r.blocks_holes), (1, 1));
        assert_eq!(r.image_bytes, 16384);
        let mut want = Digests::new(Extra::none());
        want.update(&expected_image()[..16384]);
        assert_eq!(r.sha256, want.finish().sha256);

        let mut sink = Full {
            inner: MemSink::default(),
            room: u64::MAX,
            finishes: false,
        };
        let r = extract(
            &obj,
            ds.volsize.unwrap(),
            &mut sink,
            OnError::Zero,
            |_, _| {},
        )
        .unwrap();
        assert_eq!(r.interrupted_at, None);
        assert!(!r.finished);
        assert_eq!(
            r.output_failed.as_deref(),
            Some("the output could not be finished to 33554432 bytes: cannot flush")
        );
    }

    /// `extract_hashing` is `extract` with the legacy digests taken in
    /// the same pass: the image is the same, and each digest is what
    /// the written bytes hash to.
    #[test]
    fn hashing_as_it_goes_gives_the_digests_of_the_image_written() {
        let (s, a, ub, _) = build();
        let reader = PoolReader::new(&a, vec![Some(&s[0] as &dyn BlockSource)]);
        let mos = open_mos(&reader, &ub).unwrap();
        let tree = walk(&mos, "tank").unwrap();
        let ds = tree.get("tank/vm/disk0").unwrap();
        let (obj, _) = open_volume(&reader, ds).unwrap();
        let extra = Extra {
            md5: true,
            sha1: true,
        };
        let mut sink = MemSink::default();
        let r = extract_hashing(
            &obj,
            ds.volsize.unwrap(),
            &mut sink,
            OnError::Zero,
            extra,
            |_, _| {},
        )
        .unwrap();
        assert_eq!(sink.data, expected_image());
        let mut direct = Digests::new(extra);
        direct.update(&sink.data);
        let direct = direct.finish();
        assert_eq!(r.sha256, direct.sha256);
        assert!(r.sha1.is_some() && r.md5.is_some());
        assert_eq!((r.sha1, r.md5), (direct.sha1, direct.md5));

        // Not asked for: not there.
        let mut sink = MemSink::default();
        let r = extract_hashing(
            &obj,
            ds.volsize.unwrap(),
            &mut sink,
            OnError::Zero,
            Extra::none(),
            |_, _| {},
        )
        .unwrap();
        assert_eq!((r.sha1, r.md5), (None, None));
        assert_eq!(r.sha256, direct.sha256);
    }

    /// A member with a bad sector refuses the whole 8 KiB read that
    /// touches it. With no other copy, the block used to become 8 KiB
    /// of zeros; now it is the 7.5 KiB the disk will still give, the
    /// one sector zeroed and named (SPEC F-33).
    #[test]
    fn a_bad_sector_costs_its_sector_and_not_its_block() {
        let (s, a, ub, data_off) = build();
        let bad_at = LABEL_START_SIZE + data_off + 1024 + 7;
        let flaky = FlakySource::new(s[0].clone(), vec![(bad_at, 100)]);
        let reader = PoolReader::new(&a, vec![Some(&flaky as &dyn BlockSource)]);
        let mos = open_mos(&reader, &ub).unwrap();
        let tree = walk(&mos, "tank").unwrap();
        let ds = tree.get("tank/vm/disk0").unwrap();
        let (obj, _) = open_volume(&reader, ds).unwrap();

        let mut sink = MemSink::default();
        let r = extract(
            &obj,
            ds.volsize.unwrap(),
            &mut sink,
            OnError::Zero,
            |_, _| {},
        )
        .unwrap();
        assert_eq!(
            (r.blocks_read, r.blocks_salvaged, r.blocks_zeroed),
            (1, 1, 0)
        );
        assert_eq!(r.bytes_written, 16384 - 512);
        assert_eq!(r.bad.len(), 1);
        assert_eq!(
            (r.bad[0].blkid, r.bad[0].offset, r.bad[0].len),
            (0, 1024, 512)
        );
        assert!(
            r.bad[0].reason.contains("sector(s) unreadable")
                && r.bad[0].reason.contains("kept unverified"),
            "{}",
            r.bad[0].reason
        );
        let mut want = expected_image();
        want[1024..1536].fill(0);
        assert_eq!(sink.data, want);
        let mut h = Digests::new(Extra::none());
        h.update(&want);
        assert_eq!(r.sha256, h.finish().sha256);

        // --strict does not salvage: the block is refused whole.
        let mut sink = MemSink::default();
        let r = extract(
            &obj,
            ds.volsize.unwrap(),
            &mut sink,
            OnError::Abort,
            |_, _| {},
        )
        .unwrap();
        assert!(r.aborted);
        assert_eq!((r.bad[0].offset, r.bad[0].len), (0, 8192));
    }

    /// A deduplicated volume (SPEC F-28): its pointers carry the dedup
    /// bit and a dedup-capable checksum, and they are read as the
    /// pointers they are — no table is consulted, and the image is the
    /// one the plain volume gives.
    #[test]
    fn a_deduplicated_volume_is_read_through_its_pointers() {
        let mut pool = Pool::mirror("tank", 0x4242, 12).txgs(&[(100, 1)]);
        let mut members = vec![vec![0u8; SIZE as usize]];
        let mut a = Alloc::new(0x20_0000);
        a.dedup = true;
        build_sample_mos(&mut pool, &mut members, &mut a);
        pool.write_labels(0, &mut members[0]);
        let sources: Vec<MemSource> = members.into_iter().map(MemSource::new).collect();
        let scans: Vec<_> = sources.iter().map(|s| scan_device(s).ok()).collect();
        let ub = scans[0].as_ref().unwrap().labels[0]
            .best()
            .unwrap()
            .ub
            .clone();
        let assembly = assemble(&scans).into_iter().next().unwrap();
        let reader = PoolReader::new(&assembly, vec![Some(&sources[0] as &dyn BlockSource)]);
        let mos = open_mos(&reader, &ub).unwrap();
        let tree = walk(&mos, "tank").unwrap();
        let ds = tree.get("tank/vm/disk0").unwrap();
        let (obj, _) = open_volume(&reader, ds).unwrap();
        let bps: Vec<_> = obj
            .dnode()
            .blkptr
            .iter()
            .filter(|bp| !bp.is_hole())
            .collect();
        assert_eq!(bps.len(), 2);
        for bp in &bps {
            assert!(bp.dedup, "{bp:?}");
            assert_eq!(bp.checksum, zfs_ondisk::blkptr::Checksum::Sha256);
            assert!(bp.checksum.dedup_capable());
        }
        let mut sink = MemSink::default();
        let r = extract(
            &obj,
            ds.volsize.unwrap(),
            &mut sink,
            OnError::Zero,
            |_, _| {},
        )
        .unwrap();
        assert_eq!(
            (r.blocks_read, r.blocks_salvaged, r.blocks_zeroed),
            (2, 0, 0)
        );
        assert!(r.bad.is_empty());
        assert_eq!(sink.data, expected_image());
    }

    /// A block every sector of which is refused is zeroed, not salvaged:
    /// nothing of it was kept, and its reason no longer says "the rest of
    /// the block was read".
    #[test]
    fn a_block_with_no_sector_left_is_zeroed_not_salvaged() {
        let (s, a, ub, data_off) = build();
        let flaky = FlakySource::new(s[0].clone(), vec![(LABEL_START_SIZE + data_off, 8192)]);
        let reader = PoolReader::new(&a, vec![Some(&flaky as &dyn BlockSource)]);
        let mos = open_mos(&reader, &ub).unwrap();
        let tree = walk(&mos, "tank").unwrap();
        let ds = tree.get("tank/vm/disk0").unwrap();
        let (obj, _) = open_volume(&reader, ds).unwrap();
        let mut sink = MemSink::default();
        let r = extract(
            &obj,
            ds.volsize.unwrap(),
            &mut sink,
            OnError::Zero,
            |_, _| {},
        )
        .unwrap();
        assert_eq!(
            (r.blocks_read, r.blocks_salvaged, r.blocks_zeroed),
            (1, 0, 1)
        );
        assert_eq!((r.bad[0].offset, r.bad[0].len), (0, 8192));
        assert!(
            r.bad[0].reason.contains("none of the block"),
            "{}",
            r.bad[0].reason
        );
        assert_eq!(&sink.data[..8192], &[0u8; 8192][..]);
    }

    /// A mirror heals a bad sector from its other side, and nothing is
    /// salvaged: what could be read whole and verified is.
    #[test]
    fn a_mirror_heals_a_bad_sector_before_anything_is_salvaged() {
        let mut pool = Pool::mirror("tank", 0x4242, 12).txgs(&[(100, 1)]);
        let mut members = vec![vec![0u8; SIZE as usize], vec![0u8; SIZE as usize]];
        let mut a = Alloc::new(0x20_0000);
        build_sample_mos(&mut pool, &mut members, &mut a);
        for (i, m) in members.iter_mut().enumerate() {
            pool.write_labels(i, m);
        }
        let data_off = crate::fixture::SAMPLE_ZVOL_BLOCK0_OFFSET;
        let bad_at = LABEL_START_SIZE + data_off + 4096;
        let sources: Vec<MemSource> = members.into_iter().map(MemSource::new).collect();
        let scans: Vec<_> = sources.iter().map(|s| scan_device(s).ok()).collect();
        let ub = scans[0].as_ref().unwrap().labels[0]
            .best()
            .unwrap()
            .ub
            .clone();
        let assembly = assemble(&scans).into_iter().next().unwrap();
        let flaky = FlakySource::new(sources[0].clone(), vec![(bad_at, 512)]);
        let reader = PoolReader::new(
            &assembly,
            vec![
                Some(&flaky as &dyn BlockSource),
                Some(&sources[1] as &dyn BlockSource),
            ],
        );
        let mos = open_mos(&reader, &ub).unwrap();
        let tree = walk(&mos, "tank").unwrap();
        let ds = tree.get("tank/vm/disk0").unwrap();
        let (obj, _) = open_volume(&reader, ds).unwrap();
        let mut sink = MemSink::default();
        let r = extract(
            &obj,
            ds.volsize.unwrap(),
            &mut sink,
            OnError::Zero,
            |_, _| {},
        )
        .unwrap();
        assert_eq!(
            (r.blocks_read, r.blocks_salvaged, r.blocks_zeroed),
            (2, 0, 0)
        );
        assert!(r.bad.is_empty());
        assert_eq!(sink.data, expected_image());
    }

    /// Both sides of a mirror refuse a sector of the block, not the same
    /// one: neither copy reads whole, and the side that lost least was
    /// kept with its hole though the other side had it. Laid over each
    /// other the sides give the block whole, and it verifies.
    #[test]
    fn mirror_sides_fill_each_others_refused_sectors() {
        let mut pool = Pool::mirror("tank", 0x4242, 12).txgs(&[(100, 1)]);
        let mut members = vec![vec![0u8; SIZE as usize], vec![0u8; SIZE as usize]];
        let mut a = Alloc::new(0x20_0000);
        build_sample_mos(&mut pool, &mut members, &mut a);
        for (i, m) in members.iter_mut().enumerate() {
            pool.write_labels(i, m);
        }
        let data_off = crate::fixture::SAMPLE_ZVOL_BLOCK0_OFFSET;
        let sources: Vec<MemSource> = members.into_iter().map(MemSource::new).collect();
        let scans: Vec<_> = sources.iter().map(|s| scan_device(s).ok()).collect();
        let ub = scans[0].as_ref().unwrap().labels[0]
            .best()
            .unwrap()
            .ub
            .clone();
        let assembly = assemble(&scans).into_iter().next().unwrap();
        let side0 = FlakySource::new(
            sources[0].clone(),
            vec![(LABEL_START_SIZE + data_off + 4096, 512)],
        );
        let side1 = FlakySource::new(
            sources[1].clone(),
            vec![(LABEL_START_SIZE + data_off + 512, 512)],
        );
        let reader = PoolReader::new(
            &assembly,
            vec![
                Some(&side0 as &dyn BlockSource),
                Some(&side1 as &dyn BlockSource),
            ],
        );
        let mos = open_mos(&reader, &ub).unwrap();
        let tree = walk(&mos, "tank").unwrap();
        let ds = tree.get("tank/vm/disk0").unwrap();
        let (obj, _) = open_volume(&reader, ds).unwrap();
        let mut sink = MemSink::default();
        let r = extract(
            &obj,
            ds.volsize.unwrap(),
            &mut sink,
            OnError::Zero,
            |_, _| {},
        )
        .unwrap();
        assert_eq!(
            (r.blocks_read, r.blocks_salvaged, r.blocks_zeroed),
            (2, 0, 0)
        );
        assert!(r.bad.is_empty(), "{:?}", r.bad);
        assert_eq!(sink.data, expected_image());
    }

    /// The mirror of [`a_mirror_heals_a_bad_sector_before_anything_is_salvaged`]
    /// with the flaky side a *device*: a pool with one side reading
    /// from a mirror member, the other from a disk that refuses a
    /// read (SPEC F-33, N-10).
    fn mirror_with_a_device(
        ledger: std::sync::Arc<zvolrescue_io::medium::Ledger>,
        bad: Vec<(u64, u64)>,
    ) -> (
        FlakySource<MemSource>,
        MemSource,
        crate::pool::PoolAssembly,
        zfs_ondisk::uberblock::Uberblock,
    ) {
        let mut pool = Pool::mirror("tank", 0x4242, 12).txgs(&[(100, 1)]);
        let mut members = vec![vec![0u8; SIZE as usize], vec![0u8; SIZE as usize]];
        let mut a = Alloc::new(0x20_0000);
        build_sample_mos(&mut pool, &mut members, &mut a);
        for (i, m) in members.iter_mut().enumerate() {
            pool.write_labels(i, m);
        }
        let sources: Vec<MemSource> = members.into_iter().map(MemSource::new).collect();
        let scans: Vec<_> = sources.iter().map(|s| scan_device(s).ok()).collect();
        let ub = scans[0].as_ref().unwrap().labels[0]
            .best()
            .unwrap()
            .ub
            .clone();
        let assembly = assemble(&scans).into_iter().next().unwrap();
        let device = FlakySource::new(sources[0].clone(), bad).as_device("/dev/da0", ledger);
        (device, sources[1].clone(), assembly, ub)
    }

    fn extract_all(
        reader: &PoolReader<'_>,
        ub: &zfs_ondisk::uberblock::Uberblock,
    ) -> (Report, MemSink) {
        let mos = open_mos(reader, ub).unwrap();
        let tree = walk(&mos, "tank").unwrap();
        let ds = tree.get("tank/vm/disk0").unwrap();
        let (obj, _) = open_volume(reader, ds).unwrap();
        let mut sink = MemSink::default();
        let r = extract(
            &obj,
            ds.volsize.unwrap(),
            &mut sink,
            OnError::Zero,
            |_, _| {},
        )
        .unwrap();
        (r, sink)
    }

    /// A device that refuses a read stops the extraction there, even
    /// though the other side of the mirror holds the block: the
    /// operator is told first and decides (SPEC F-33, N-10). The device
    /// was asked once — no pieces, no sectors, no retry.
    #[test]
    fn a_device_that_refuses_a_read_stops_the_extraction_even_under_a_mirror() {
        use zvolrescue_io::medium::Ledger;
        let ledger = std::sync::Arc::new(Ledger::stop_at_first());
        let data_off = crate::fixture::SAMPLE_ZVOL_BLOCK0_OFFSET;
        let bad_at = LABEL_START_SIZE + data_off + 4096;
        let (device, other, assembly, ub) =
            mirror_with_a_device(ledger.clone(), vec![(bad_at, 512)]);
        let reader = PoolReader::new(
            &assembly,
            vec![
                Some(&device as &dyn BlockSource),
                Some(&other as &dyn BlockSource),
            ],
        );
        let (r, _sink) = extract_all(&reader, &ub);
        assert!(r.aborted, "the run stops at the first refused read");
        let why = r
            .stopped_by_medium
            .as_deref()
            .expect("the incident is named");
        assert!(
            why.starts_with("medium refused a read, stopping: /dev/da0"),
            "{why}"
        );
        assert!(
            why.contains(&format!("at byte {}", LABEL_START_SIZE + data_off)),
            "{why}"
        );
        assert_eq!(
            (r.blocks_read, r.blocks_salvaged, r.blocks_zeroed),
            (0, 0, 0)
        );
        assert_eq!(r.bad.len(), 1);
        assert_eq!(
            (r.bad[0].blkid, r.bad[0].offset, r.bad[0].len),
            (0, 0, 8192)
        );
        assert_eq!(r.bad[0].reason, why);
        assert_eq!(
            device.reads_touching(bad_at),
            1,
            "the refused address was asked for once: {:?}",
            device.reads()
        );
        assert_eq!(ledger.incidents().len(), 1);
        assert!(ledger.stopped().is_some());
        assert!(matches!(
            reader.medium_stop(),
            Some(ReadError::Medium { stop: true, .. })
        ));
    }

    /// With `--device-may-fail` the refusal is skipped: the mirror heals
    /// the block from its other side, the image is whole, the incident
    /// is on record — and the device was still asked once.
    #[test]
    fn with_device_may_fail_the_mirror_heals_and_nothing_is_read_twice() {
        use zvolrescue_io::medium::Ledger;
        let ledger = std::sync::Arc::new(Ledger::may_fail());
        let data_off = crate::fixture::SAMPLE_ZVOL_BLOCK0_OFFSET;
        let bad_at = LABEL_START_SIZE + data_off + 4096;
        let (device, other, assembly, ub) =
            mirror_with_a_device(ledger.clone(), vec![(bad_at, 512)]);
        let reader = PoolReader::new(
            &assembly,
            vec![
                Some(&device as &dyn BlockSource),
                Some(&other as &dyn BlockSource),
            ],
        );
        let (r, sink) = extract_all(&reader, &ub);
        assert!(!r.aborted);
        assert!(r.stopped_by_medium.is_none());
        assert_eq!(
            (r.blocks_read, r.blocks_salvaged, r.blocks_zeroed),
            (2, 0, 0)
        );
        assert!(r.bad.is_empty());
        assert_eq!(sink.data, expected_image());
        assert_eq!(device.reads_touching(bad_at), 1, "{:?}", device.reads());
        let incidents = ledger.incidents();
        assert_eq!(incidents.len(), 1);
        assert!(!incidents[0].stopped);
        assert!(reader.medium_stop().is_none());
    }

    /// With `--device-may-fail` and no other copy, the block is zeroed
    /// whole, once, with the incident as its reason: nothing is salvaged
    /// from a device, in pieces or by sector.
    #[test]
    fn with_device_may_fail_and_no_other_copy_the_block_is_zeroed_once() {
        use zvolrescue_io::medium::Ledger;
        let ledger = std::sync::Arc::new(Ledger::may_fail());
        let (s, a, ub, data_off) = build();
        let bad_at = LABEL_START_SIZE + data_off + 1024 + 7;
        let device = FlakySource::new(s[0].clone(), vec![(bad_at, 100)])
            .as_device("/dev/da0", ledger.clone());
        let reader = PoolReader::new(&a, vec![Some(&device as &dyn BlockSource)]);
        let (r, sink) = extract_all(&reader, &ub);
        assert!(!r.aborted);
        assert_eq!(
            (r.blocks_read, r.blocks_salvaged, r.blocks_zeroed),
            (1, 0, 1)
        );
        assert_eq!(r.bad.len(), 1);
        assert_eq!((r.bad[0].offset, r.bad[0].len), (0, 8192));
        assert!(
            r.bad[0]
                .reason
                .starts_with("medium refused a read, skipped: /dev/da0"),
            "{}",
            r.bad[0].reason
        );
        assert_eq!(device.reads_touching(bad_at), 1, "{:?}", device.reads());
        let mut want = expected_image();
        want[..8192].fill(0);
        assert_eq!(sink.data, want);
    }

    /// The allowance of `--device-may-fail` is spent per incident: the
    /// one that reaches the limit stops the run like the first would
    /// have without the flag.
    #[test]
    fn the_last_allowed_incident_stops_a_device_that_may_fail() {
        use zvolrescue_io::medium::Ledger;
        let ledger = std::sync::Arc::new(Ledger::may_fail());
        for n in 1..Ledger::MAY_FAIL_LIMIT {
            ledger.record(
                std::path::Path::new("/dev/da0"),
                (n as u64) << 20,
                4096,
                &std::io::Error::from_raw_os_error(5),
            );
        }
        let (s, a, ub, data_off) = build();
        let bad_at = LABEL_START_SIZE + data_off + 8192 + 4096;
        let device = FlakySource::new(s[0].clone(), vec![(bad_at, 512)])
            .as_device("/dev/da0", ledger.clone());
        let reader = PoolReader::new(&a, vec![Some(&device as &dyn BlockSource)]);
        let (r, _sink) = extract_all(&reader, &ub);
        assert!(r.aborted);
        assert!(r.stopped_by_medium.is_some());
        // Block 0 came out; block 2 is where the disk was asked and refused.
        assert_eq!((r.blocks_read, r.bad.len()), (1, 1));
        assert_eq!(r.bad[0].blkid, 2);
        assert_eq!(ledger.incidents().len(), Ledger::MAY_FAIL_LIMIT);
        assert_eq!(device.reads_touching(bad_at), 1);
    }

    /// A read that fails once and then gives every sector is a block
    /// only because its checksum says so: it is counted as read, not
    /// as salvaged.
    #[test]
    fn a_failure_that_clears_on_retry_is_a_verified_block() {
        struct Once {
            inner: MemSource,
            at: (u64, u64),
            tripped: std::cell::Cell<bool>,
        }
        impl BlockSource for Once {
            fn size(&self) -> u64 {
                self.inner.size()
            }
            fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<()> {
                let end = offset + buf.len() as u64;
                if !self.tripped.get() && self.at.0 < end && offset < self.at.0 + self.at.1 {
                    self.tripped.set(true);
                    return Err(std::io::Error::from_raw_os_error(5));
                }
                self.inner.read_at(offset, buf)
            }
            fn read_at_salvaging(
                &self,
                offset: u64,
                buf: &mut [u8],
            ) -> std::io::Result<Vec<(u64, u64)>> {
                zvolrescue_io::salvage(&mut |o, b| self.read_at(o, b), offset, buf)
            }
        }
        let (s, a, ub, data_off) = build();
        let once = Once {
            inner: s[0].clone(),
            at: (LABEL_START_SIZE + data_off + 100, 1),
            tripped: std::cell::Cell::new(false),
        };
        let reader = PoolReader::new(&a, vec![Some(&once as &dyn BlockSource)]);
        let mos = open_mos(&reader, &ub).unwrap();
        let tree = walk(&mos, "tank").unwrap();
        let ds = tree.get("tank/vm/disk0").unwrap();
        let (obj, _) = open_volume(&reader, ds).unwrap();
        let mut sink = MemSink::default();
        let r = extract(
            &obj,
            ds.volsize.unwrap(),
            &mut sink,
            OnError::Zero,
            |_, _| {},
        )
        .unwrap();
        assert!(once.tripped.get(), "the first read did fail");
        assert_eq!(
            (r.blocks_read, r.blocks_salvaged, r.blocks_zeroed),
            (2, 0, 0)
        );
        assert!(r.bad.is_empty());
        assert_eq!(sink.data, expected_image());
    }

    /// A pointer whose block is not the volume's block size is refused,
    /// and stays refused: the salvage of a block a member refused in
    /// part was tried on it too, read it whole, found its checksum
    /// right — it is right, for a block of another size — and wrote it
    /// into the image, padded or cut to fit, as a block read.
    #[test]
    fn a_block_of_another_size_is_not_brought_back_by_the_salvage() {
        use crate::fixture::{mutating, Site};
        use std::cell::Cell;
        use std::rc::Rc;

        // The pointer to block 0 is the one with block 0's address: its
        // `blk_prop` has the logical size in sectors, less one, in the
        // low 16 bits.
        for sectors in [1u64, 8, 32] {
            let made = Rc::new(Cell::new(0));
            let seen = made.clone();
            let change = move |site: Site, bytes: &mut [u8]| {
                if !matches!(site, Site::Block(_)) {
                    return;
                }
                let word = |b: &[u8], at: usize| {
                    u64::from_le_bytes(b[at..at + 8].try_into().expect("eight bytes"))
                };
                let dva = crate::fixture::SAMPLE_ZVOL_BLOCK0_OFFSET >> 9;
                for at in (0..bytes.len().saturating_sub(127)).step_by(64) {
                    let prop = word(bytes, at + 48);
                    if word(bytes, at + 8) == dva && prop & 0xffff == 15 {
                        let prop = (prop & !0xffff) | (sectors - 1);
                        bytes[at + 48..at + 56].copy_from_slice(&prop.to_le_bytes());
                        seen.set(seen.get() + 1);
                    }
                }
            };
            let (s, a, ub, _) = mutating(change, build);
            assert_eq!(made.get(), 1, "the pointer to block 0 was met once");
            let reader = PoolReader::new(&a, vec![Some(&s[0] as &dyn BlockSource)]);
            let (r, sink) = extract_all(&reader, &ub);
            assert_eq!(
                (r.blocks_read, r.blocks_zeroed, r.blocks_salvaged),
                (1, 1, 0),
                "{sectors} sector(s)"
            );
            let mut want = expected_image();
            want[..8192].fill(0);
            assert!(sink.data == want, "{sectors} sector(s)");
            assert_eq!((r.bad.len(), r.bad[0].blkid, r.bad[0].len), (1, 0, 8192));
            assert!(
                r.bad[0].reason.ends_with(&format!(
                    "block 0 is {} bytes, and the volume's blocks are 8192",
                    sectors * 512
                )),
                "{}",
                r.bad[0].reason
            );
        }
    }

    /// A pool of two mirrors: the MOS on `mirror-0`, the volume's data on
    /// `mirror-1`. The image is the same as from a one-top pool, and it
    /// still is with one side of each mirror gone. With every member of
    /// `mirror-1` gone nothing describes that top, and its blocks are
    /// refused by name rather than read from anywhere else.
    #[test]
    fn a_volume_whose_data_is_on_another_top_reads_across_both() {
        use crate::fixture::two_top_mirror_members;
        let (tops, members) = two_top_mirror_members("tank", 0x7070, 12, [2, 3], &[(100, 1)], SIZE);
        assert_eq!((tops.len(), members.len()), (2, 5));
        let sources: Vec<MemSource> = members.into_iter().map(MemSource::new).collect();
        let run = |present: &[bool]| {
            let scans: Vec<_> = sources
                .iter()
                .zip(present)
                .map(|(s, &p)| if p { scan_device(s).ok() } else { None })
                .collect();
            let ub = scans.iter().flatten().next().expect("a scan").labels[0]
                .best()
                .unwrap()
                .ub
                .clone();
            let assembly = assemble(&scans).into_iter().next().expect("one pool");
            let devices: Vec<Option<&dyn BlockSource>> = sources
                .iter()
                .zip(present)
                .map(|(s, &p)| p.then_some(s as &dyn BlockSource))
                .collect();
            let reader = PoolReader::new(&assembly, devices);
            let mos = open_mos(&reader, &ub).unwrap();
            let tree = walk(&mos, "tank").unwrap();
            let ds = tree.get("tank/vm/disk0").unwrap();
            let (obj, _) = open_volume(&reader, ds).unwrap();
            let mut sink = MemSink::default();
            let r = extract(
                &obj,
                ds.volsize.unwrap(),
                &mut sink,
                OnError::Zero,
                |_, _| {},
            )
            .unwrap();
            (assembly.missing_tops(), r, sink.data)
        };
        let (missing, r, data) = run(&[true; 5]);
        assert!(missing.is_empty());
        assert_eq!((r.blocks_read, r.blocks_zeroed), (2, 0));
        assert_eq!(data, expected_image());

        // One side of each mirror gone: the other sides answer.
        let (missing, r, data) = run(&[true, false, false, true, false]);
        assert!(missing.is_empty());
        assert_eq!((r.blocks_read, r.blocks_zeroed), (2, 0));
        assert_eq!(data, expected_image());

        // mirror-1 gone entirely: the MOS still lists the volume, and its
        // data blocks name a top nothing describes.
        let (missing, r, _) = run(&[true, true, false, false, false]);
        assert_eq!(missing, vec![1]);
        assert_eq!((r.blocks_read, r.blocks_zeroed), (0, 2));
        assert!(
            r.bad[0].reason.contains("unknown top-level vdev 1"),
            "{}",
            r.bad[0].reason
        );
    }

    #[test]
    fn resuming_mid_way_yields_the_same_image_and_hash() {
        let (s, a, ub, _) = build();
        let reader = PoolReader::new(&a, vec![Some(&s[0] as &dyn BlockSource)]);
        let mos = open_mos(&reader, &ub).unwrap();
        let tree = walk(&mos, "tank").unwrap();
        let ds = tree.get("tank/vm/disk0").unwrap();
        let (obj, _) = open_volume(&reader, ds).unwrap();
        let volsize = ds.volsize.unwrap();
        let mut full = MemSink::default();
        let whole = extract(&obj, volsize, &mut full, OnError::Zero, |_, _| {}).unwrap();
        // Simulate a run that stopped after 2 blocks: keep its prefix,
        // hash it back, continue from block 2.
        let mut partial = MemSink {
            data: full.data[..2 * 8192].to_vec(),
            ..Default::default()
        };
        // Resuming takes the legacy digests too: the prefix goes into
        // each of them before the rest of the image does.
        let extra = Extra {
            md5: true,
            sha1: true,
        };
        let mut h = Digests::new(extra);
        h.update(&partial.data);
        let rest = extract_from(
            &obj,
            volsize,
            &mut partial,
            OnError::Zero,
            2,
            h,
            None,
            |_, _, _: &Report, _: &Digests| {},
        )
        .unwrap();
        assert_eq!(partial.data, full.data);
        assert_eq!(rest.sha256, whole.sha256);
        let mut direct = Digests::new(extra);
        direct.update(&full.data);
        let direct = direct.finish();
        assert_eq!((rest.sha1, rest.md5), (direct.sha1, direct.md5));
        assert_eq!((rest.blocks_read, rest.blocks_holes), (1, 0)); // block 2 only
    }

    /// A SIGINT reaches the loop as a flag, and the loop ends at the
    /// block it was about to read: the report names that block, the
    /// sink holds every block before it, and an extraction resumed
    /// there completes the image with the hash of a straight run — the
    /// state a killed run could only have written five seconds ago.
    #[test]
    fn an_interrupt_ends_the_run_where_a_resume_can_take_it_up() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let (s, a, ub, _) = build();
        let reader = PoolReader::new(&a, vec![Some(&s[0] as &dyn BlockSource)]);
        let mos = open_mos(&reader, &ub).unwrap();
        let tree = walk(&mos, "tank").unwrap();
        let ds = tree.get("tank/vm/disk0").unwrap();
        let (obj, _) = open_volume(&reader, ds).unwrap();
        let volsize = ds.volsize.unwrap();
        let mut full = MemSink::default();
        let whole = extract(&obj, volsize, &mut full, OnError::Zero, |_, _| {}).unwrap();

        // The flag goes up once block 0 is done — as a signal would
        // between two blocks — and block 1 is never looked at.
        let flag = AtomicBool::new(false);
        let mut sink = MemSink::default();
        let stopped = extract_from(
            &obj,
            volsize,
            &mut sink,
            OnError::Zero,
            0,
            Digests::new(Extra::none()),
            Some(&flag),
            |done, _, _: &Report, _: &Digests| {
                if done == 1 {
                    flag.store(true, Ordering::Relaxed);
                }
            },
        )
        .unwrap();
        assert_eq!(stopped.interrupted_at, Some(1));
        assert_eq!((stopped.blocks_read, stopped.blocks_holes), (1, 0));
        assert!(!stopped.aborted && stopped.bad.is_empty());
        assert_eq!(sink.writes, vec![(0, 8192)]);

        // A flag already up before the first block stops before it.
        let mut none = MemSink::default();
        let at_once = extract_from(
            &obj,
            volsize,
            &mut none,
            OnError::Zero,
            0,
            Digests::new(Extra::none()),
            Some(&flag),
            |_, _, _: &Report, _: &Digests| {},
        )
        .unwrap();
        assert_eq!(at_once.interrupted_at, Some(0));
        assert!(none.writes.is_empty());

        // Resumed at the block the report names, with the prefix hashed
        // back: the image and its hash are those of the straight run.
        let mut h = Digests::new(Extra::none());
        h.update(&sink.data[..8192]);
        let rest = extract_from(
            &obj,
            volsize,
            &mut sink,
            OnError::Zero,
            stopped.interrupted_at.unwrap(),
            h,
            None,
            |_, _, _: &Report, _: &Digests| {},
        )
        .unwrap();
        assert_eq!(rest.interrupted_at, None);
        assert_eq!(sink.data, full.data);
        assert_eq!(rest.sha256, whole.sha256);
        assert_eq!((rest.blocks_read, rest.blocks_holes), (1, 1));

        // A volume far larger than its last block — a thin volume, or a
        // size taken from a filesystem inside it — spends its time
        // hashing the zeros after the blocks. A stop asked for then is
        // heard there: every block is done, a resume starts at the tail,
        // and the image is not finished to a length it was never given.
        let mut tail = MemSink::default();
        let flag = AtomicBool::new(false);
        let big = extract_from(
            &obj,
            volsize << 30,
            &mut tail,
            OnError::Zero,
            0,
            Digests::new(Extra::none()),
            Some(&flag),
            |done, total, _: &Report, _: &Digests| {
                if done == total {
                    flag.store(true, Ordering::Relaxed);
                }
            },
        )
        .unwrap();
        let blocks = big.blocks_total;
        assert_eq!(big.interrupted_at, Some(blocks));
        assert_eq!(tail.data.len() as u64, blocks * 8192);
    }
}
