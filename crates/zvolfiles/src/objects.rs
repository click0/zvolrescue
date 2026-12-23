//! `zvolfiles objects` — one file per object (Z-08).
//!
//! The fallback for when the POSIX metadata is too damaged to walk: the
//! root directory ZAP unreadable, the master node gone, names that lead
//! nowhere. The objects themselves are still there, and their contents
//! are what someone came for; the names can be worked out afterwards
//! from what is inside them.

use std::io::{Seek, SeekFrom, Write};
use std::path::Path;
use zvol_common::{errln, outln};

use serde::Serialize;
use sha2::{Digest, Sha256};
use zvol_common::evidence::FileRef;
use zvol_common::{exit, Format, Global, PoolSpec};

use crate::common::{with_dataset, AtArgs, PassedOver, Zeroed, NO_BLOCK_SIZE};
use crate::out::{OutError, OutTree};

fn no_blocks(n: &u64) -> bool {
    *n == 0
}

#[derive(Debug, Serialize)]
struct ObjectOut {
    object: u64,
    #[serde(rename = "type")]
    kind: String,
    type_code: u8,
    blocksize: u64,
    maxblkid: u64,
    size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    sha256: Option<String>,
    /// Why an object that was written has no `sha256`: a hole at its end
    /// longer than is hashed.
    #[serde(skip_serializing_if = "Option::is_none")]
    not_hashed: Option<String>,
    /// Blocks that could not be read and were written as zeros.
    errors: u64,
    /// Which, and why (Z-06).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    zeroed: Vec<Zeroed>,
    /// Blocks that nothing verified: their pointers name no checksum
    /// (`checksum=off`), and what a member gave was written.
    #[serde(skip_serializing_if = "no_blocks")]
    unverified: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    /// The error was a refusal (exit 5).
    #[serde(skip)]
    refused: bool,
}

/// One block of the dnode array as read, or why it did not read.
type HeldBlock = Result<(Vec<u8>, zfs_ondisk::Endian), String>;

/// Objects `first..=last` that could not be looked at, and why.
#[derive(Debug, Serialize)]
struct Unread {
    first: u64,
    last: u64,
    /// The block of the dnode array they are in.
    block: u64,
    reason: String,
}

#[derive(Debug, Serialize)]
struct ObjectsOut {
    dataset: String,
    txg: u64,
    /// Newer transaction groups passed over for `txg`, and why.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    passed_over: Vec<PassedOver>,
    /// What the intent log holds that was not applied: the objects are
    /// the dataset's as `txg` left them, without these.
    #[serde(skip_serializing_if = "Option::is_none")]
    intent_log: Option<serde_json::Value>,
    /// Top-level vdevs removed from the pool (`zpool remove`) since
    /// `txg`: what that group has on them is read through the mapping
    /// the removal left, and from the removed device where it is given.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    removed_since: Vec<u64>,
    /// The transaction group of the pool checkpoint (`zpool
    /// checkpoint`), when the pool has one: read at it, the dataset is
    /// as it was then.
    #[serde(skip_serializing_if = "Option::is_none")]
    checkpoint_txg: Option<u64>,
    /// Where the header is that the transaction group was read from,
    /// when no uberblock led to it: one `zvolcarve roots` found, given
    /// with `--roots` (SPEC F-64). No checksum vouches for it.
    #[serde(skip_serializing_if = "Option::is_none")]
    carved_root: Option<zvol_common::members::CarvedOut>,
    output: std::path::PathBuf,
    objects: Vec<ObjectOut>,
    /// Objects whose contents were written.
    written: usize,
    /// Objects with at least one block written as zeros.
    incomplete: usize,
    /// Blocks written that nothing verified (`checksum=off`), over
    /// every object.
    #[serde(skip_serializing_if = "no_blocks")]
    unverified_blocks: u64,
    /// What of the dataset's own metadata could not be read: the reason
    /// to be here rather than in `extract` (Z-08).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    damaged: Vec<String>,
    /// Objects that could not be looked at: their dnode block did not
    /// read, or their dnode did not parse.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    unread: Vec<Unread>,
    /// A signal ended the run (exit 6); objects after the last listed
    /// were not looked at.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    interrupted: bool,
    /// `--strict` ended the run at this block (exit 4); objects after
    /// the last listed were not looked at.
    #[serde(skip_serializing_if = "Option::is_none")]
    stopped: Option<String>,
}

/// What a written object came to.
struct Written {
    /// Of the whole object, or why it was not taken.
    sha256: Result<String, String>,
    zeroed: Vec<Zeroed>,
    /// Blocks read that nothing verified (`checksum=off`).
    unverified: u64,
}

/// How writing one object can end short of it.
enum WriteError {
    Out(OutError),
    /// `--strict`, and a block that could not be read: the run ends.
    Strict(String),
}

impl From<OutError> for WriteError {
    fn from(e: OutError) -> WriteError {
        WriteError::Out(e)
    }
}

/// Run `objects`.
pub fn run(
    g: &Global,
    spec: &PoolSpec,
    dataset: &str,
    at: &AtArgs,
    output: &Path,
    strict: bool,
) -> u8 {
    // A dataset that claims a great many objects takes long; a signal
    // ends the run at the next object, with the index of what was done.
    let interrupt = zvol_common::interrupt_flag();
    let result = with_dataset(spec, dataset, at, true, |fs, opened| {
        let tree = OutTree::open(g, spec, at, opened, output)?;
        // To the end of the array's blocks, not of what its meta-dnode
        // says it has: the two are one on a pool nothing is wrong with.
        let max = fs.objects.end_object();
        let per = fs.objects.slots_per_block().max(1);
        let mut objects = Vec::new();
        let mut unread: Vec<Unread> = Vec::new();
        let mut stopped = None;
        let mut obj = 0;
        // The array a block at a time: a block that does not read loses
        // every object in it, and says so. Each object that did not read
        // was passed over without a word — 32 files of a dataset gone,
        // exit 0 with `--strict` too, and none at all when the indirect
        // block over the array was the one lost.
        let mut held: Option<(u64, HeldBlock)> = None;
        while obj <= max {
            if interrupt.load(std::sync::atomic::Ordering::Relaxed) || stopped.is_some() {
                break;
            }
            let blk = obj / per;
            if held.as_ref().is_none_or(|(b, _)| *b != blk) {
                held = Some((blk, fs.objects.block(obj).map_err(|e| e.to_string())));
            }
            let (block, endian) = match &held.as_ref().expect("just held").1 {
                Ok(b) => (&b.0, b.1),
                Err(e) => {
                    let last = (blk + 1).saturating_mul(per).saturating_sub(1).min(max);
                    errln!(
                        "zvolfiles: objects {obj}–{last}: their dnode block {blk} could not be read: {e}"
                    );
                    if strict {
                        stopped = Some(format!("objects {obj}–{last}: dnode block {blk}: {e}"));
                    }
                    unread.push(Unread {
                        first: obj,
                        last,
                        block: blk,
                        reason: e.clone(),
                    });
                    obj = last.saturating_add(1);
                    continue;
                }
            };
            let d = match fs.objects.parse_in(block, endian, obj) {
                Ok(d) => d,
                Err(e) => {
                    unread.push(Unread {
                        first: obj,
                        last: obj,
                        block: blk,
                        reason: format!("its dnode does not parse: {e}"),
                    });
                    if strict {
                        stopped = Some(format!("object {obj}: its dnode does not parse: {e}"));
                    }
                    obj += 1;
                    continue;
                }
            };
            // A large dnode owns the slots that follow it, and those hold
            // the rest of its bonus buffer rather than objects of their
            // own (Z-10). Stepping by one would dump whatever those
            // attribute bytes happen to parse as, as an object that was
            // never there.
            let next = obj + 1 + u64::from(d.extra_slots);
            if d.is_free() {
                obj = next;
                continue;
            }
            let mut record = ObjectOut {
                object: obj,
                kind: d.type_name(),
                type_code: d.object_type,
                blocksize: d.datablksz(),
                maxblkid: d.maxblkid,
                size: d.datablksz().saturating_mul(d.maxblkid.saturating_add(1)),
                sha256: None,
                not_hashed: None,
                errors: 0,
                zeroed: Vec::new(),
                unverified: 0,
                error: None,
                refused: false,
            };
            if d.datablksz() == 0 {
                record.error = Some(format!("{NO_BLOCK_SIZE}; not written"));
                if strict {
                    stopped = Some(format!("object {obj}: {NO_BLOCK_SIZE}"));
                }
                objects.push(record);
                obj = next;
                continue;
            }
            match write_object(fs, &tree, obj, record.size, output, strict, &interrupt) {
                Ok(Written {
                    sha256,
                    zeroed,
                    unverified,
                }) => {
                    if let Some(first) = zeroed.first() {
                        errln!(
                            "zvolfiles: object {obj}: {} run(s) of bytes written as zeros, the first {}–{} (block {}): {} (the index lists each)",
                            zeroed.len(),
                            first.offset,
                            first.offset + first.length,
                            first.block,
                            first.reason
                        );
                    }
                    match sha256 {
                        Ok(sha) => record.sha256 = Some(sha),
                        Err(why) => record.not_hashed = Some(why),
                    }
                    record.errors = zeroed.len() as u64;
                    record.zeroed = zeroed;
                    record.unverified = unverified;
                }
                Err(WriteError::Out(e)) => {
                    record.refused = matches!(e, OutError::Refused(_));
                    record.error = Some(e.to_string());
                }
                // It said "stop at the first block that cannot be read",
                // and went on to the next object.
                Err(WriteError::Strict(why)) => {
                    record.error = Some(format!("{why}; --strict stops the run here"));
                    stopped = Some(format!("object {obj}: {why}"));
                }
            }
            objects.push(record);
            obj = next;
        }
        let written = objects.iter().filter(|o| o.error.is_none()).count();
        let incomplete = objects.iter().filter(|o| o.errors > 0).count();
        let unverified_blocks = objects.iter().map(|o| o.unverified).sum();
        Ok((
            ObjectsOut {
                dataset: dataset.to_string(),
                txg: opened.txg,
                output: output.to_path_buf(),
                passed_over: opened.passed_over.clone(),
                intent_log: opened.intent_log.clone(),
                removed_since: opened.removed_since.clone(),
                checkpoint_txg: opened.checkpoint_txg,
                carved_root: opened.carved_root.clone(),
                objects,
                written,
                incomplete,
                unverified_blocks,
                damaged: fs.damaged.clone(),
                unread,
                interrupted: interrupt.load(std::sync::atomic::Ordering::Relaxed),
                stopped,
            },
            opened.members.inputs(),
            opened.members.ledger.clone(),
            tree,
        ))
    });
    let (out, paths, ledger, tree) = match result {
        Ok(v) => v,
        // Nothing was produced — the members did not open, or the
        // dataset was not reached — but a device may have refused a
        // read on the way, and that ends the run the same way as one
        // refused later (SPEC F-33, N-10).
        Err(code) => return zvol_common::end_early(g, "zvolfiles", spec, code),
    };

    let json = serde_json::to_value(&out).expect("serialisable");
    // Under a name no earlier run took, as `extract` names its manifest:
    // a second run into the same directory — another TXG, `--strict`
    // after one without — replaced the first run's index, the one record
    // of what that run wrote.
    let index = std::iter::once("objects.json".to_string())
        .chain((1..).map(|n| format!("objects.{n}.json")))
        .map(|name| output.join(name))
        .find(|p| std::fs::symlink_metadata(p).is_err())
        .expect("an unbounded supply of names");
    let wrote = tree.create(&index).and_then(|mut f| {
        f.write_all((serde_json::to_string_pretty(&json).expect("serialisable") + "\n").as_bytes())
            .map_err(|e| OutError::Failed(format!("{}: {e}", index.display())))
    });
    // Said once, and the run still ends on the record with every object
    // it wrote.
    let index_failed = match wrote {
        Ok(()) => None,
        Err(e) => {
            errln!("zvolfiles: the index was not written: {e}");
            Some(if matches!(e, OutError::Refused(_)) {
                exit::REFUSED
            } else {
                exit::USAGE
            })
        }
    };
    match g.format {
        Format::Json => {
            zvol_common::stream::json(&serde_json::to_string_pretty(&json).expect("serialisable"))
        }
        Format::Text => {
            outln!(
                "{} at txg {}: {} object(s), {} written -> {}",
                out.dataset,
                out.txg,
                out.objects.len(),
                out.written,
                out.output.display()
            );
            if out.unverified_blocks > 0 {
                outln!(
                    "  UNVERIFIED: {} block(s) carry no checksum (checksum=off): written as the members gave them, and checked by nothing (the index's unverified)",
                    out.unverified_blocks
                );
            }
            for o in &out.objects {
                outln!(
                    "  {:>6} {:<28} {:>10} bytes{}",
                    o.object,
                    o.kind,
                    o.size,
                    o.error
                        .as_ref()
                        .map_or(String::new(), |e| format!("  ({e})"))
                );
            }
            for u in &out.unread {
                outln!(
                    "  {:>6} not read{}: {} (dnode block {})",
                    u.first,
                    if u.last > u.first {
                        format!(" through {}", u.last)
                    } else {
                        String::new()
                    },
                    u.reason,
                    u.block
                );
            }
            if index_failed.is_some() {
                outln!("  index: NOT WRITTEN ({})", index.display());
            } else {
                outln!("  index: {}", index.display());
            }
        }
    }
    let refused = out.objects.iter().filter(|o| o.refused).count();
    if refused > 0 {
        errln!(
            "zvolfiles: {refused} object(s) refused: the path holds something this run reads (exit 5)"
        );
    }
    if out.interrupted {
        errln!("zvolfiles: interrupted; the index lists the objects written (exit 6)");
    }
    if let Some(at) = &out.stopped {
        errln!("zvolfiles: --strict: {at}; the run stops here, and the index lists the objects written (exit 4)");
    }
    let code = if let Some(c) = index_failed {
        c
    } else if out.interrupted {
        exit::INTERRUPTED
    } else if refused > 0 {
        exit::REFUSED
    } else if out.incomplete > 0
        || out.written < out.objects.len()
        || out.stopped.is_some()
        || !out.unread.is_empty()
        || PassedOver::any_unread(&out.passed_over)
    {
        exit::PARTIAL
    } else {
        0
    };
    // Every object written, with its hash, beside the index (COMPANIONS
    // §1.3): the index alone was the record's output.
    let mut written: Vec<FileRef> = if index_failed.is_none() {
        FileRef::hashed(&index).into_iter().collect()
    } else {
        Vec::new()
    };
    written.extend(out.objects.iter().filter(|o| o.error.is_none()).map(|o| {
        let at = output.join("objects").join(format!("{:06}.bin", o.object));
        match &o.sha256 {
            Some(sha) => FileRef::known(&at, sha),
            // Written and not hashed: on the record all the same,
            // at the size it has.
            None => FileRef::stat(&at),
        }
    }));
    // A device refused a read: every incident on stderr, and the stop —
    // when one stopped the run — as the exit code (SPEC F-33, N-10).
    let code = zvol_common::report_medium(&ledger).unwrap_or(code);
    g.log_evidence_with_incidents(
        "zvolfiles",
        &json,
        code,
        &paths,
        written,
        &ledger.incidents(),
    )
}

/// Write one object's blocks to `DIR/objects/NNNNN.bin`.
fn write_object(
    fs: &zfs_read::zpl::Filesystem<'_, '_>,
    tree: &OutTree,
    object: u64,
    size: u64,
    output: &Path,
    strict: bool,
    stop: &std::sync::atomic::AtomicBool,
) -> Result<Written, WriteError> {
    let fail = OutError::Failed;
    let obj = fs.object(object).map_err(|e| fail(e.to_string()))?;
    let bs = obj.dnode().datablksz().max(512);
    let path = output.join("objects").join(format!("{object:06}.bin"));
    // Past its last block with data the object is a hole: its zeros
    // need no read, and a run of them that long is said — a forged
    // block count of 2^40 hashed for weeks without a word.
    let (data_end, known) = crate::common::data_end(&obj, bs);
    let not_hashed = crate::common::not_hashed(size, data_end);
    if let Some(why) = &not_hashed {
        errln!(
            "zvolfiles: object {object}: {why}; its last block with data ends at byte {data_end}"
        );
    } else if size.saturating_sub(data_end) > crate::common::TAIL_NOTE {
        errln!(
            "zvolfiles: object {object}: {size} bytes by its block count, and its last block with data ends at byte {data_end}: the rest is a hole, hashed as zeros (a sparse object, or a damaged block count; SIGINT stops the run)"
        );
    } else if !known && size.min(data_end) > crate::common::TAIL_NOTE {
        errln!(
            "zvolfiles: object {object}: {size} bytes by its block count, and its block pointers could not say where its last block with data is: every block is looked for (SIGINT stops the run)"
        );
    }
    let mut file = tree.create_sized(&path, size)?;
    let mut hasher = Sha256::new();
    let mut zeroed = Vec::new();
    let mut unverified = 0u64;
    let zeros = vec![0u8; bs as usize];
    // Cut short, the file holds the blocks before the cut and is made
    // exactly that long: at the object's whole length, the zeros after
    // the cut would read as the object's.
    let cut = |file: &std::fs::File, blkid: u64, why: String| -> String {
        match file.set_len((blkid * bs).min(size)) {
            Ok(()) => why,
            Err(e) => format!("{why}; and it could not be cut there: {e}"),
        }
    };
    // Past its last block with data there is nothing to put in it, only
    // the zeros to hash.
    let end = if not_hashed.is_some() {
        data_end.min(size)
    } else {
        size
    };
    for blkid in 0..end.div_ceil(bs) {
        if stop.load(std::sync::atomic::Ordering::Relaxed) {
            let why = format!("interrupted at block {blkid}, the file holding those before it");
            return Err(fail(cut(&file, blkid, why)).into());
        }
        let read = if blkid.saturating_mul(bs) >= data_end {
            Ok(zeros.clone())
        } else {
            obj.read_blkid_checked(blkid).map(|(chunk, unchecked)| {
                unverified += u64::from(unchecked);
                chunk
            })
        };
        let chunk = match read {
            Ok(b) => b,
            Err(e) => {
                if strict {
                    let why = format!("block {blkid}: {e}");
                    return Err(WriteError::Strict(cut(&file, blkid, why)));
                }
                zeroed.push(Zeroed {
                    block: blkid,
                    offset: blkid * bs,
                    length: bs,
                    reason: e.to_string(),
                });
                zeros.clone()
            }
        };
        hasher.update(&chunk);
        // A hole, or a block of zeros, is left a hole.
        if chunk.iter().any(|&b| b != 0) {
            file.seek(SeekFrom::Start(blkid * bs))
                .and_then(|_| file.write_all(&chunk))
                .map_err(|e| {
                    let why = format!(
                        "{}: {e}, at block {blkid}, the file holding those before it",
                        path.display()
                    );
                    fail(cut(&file, blkid, why))
                })?;
        }
    }
    let sha256 = match not_hashed {
        Some(why) => Err(why),
        None => Ok(hasher
            .finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()),
    };
    Ok(Written {
        sha256,
        zeroed,
        unverified,
    })
}
