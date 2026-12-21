//! `zvolfiles extract` — the tree out as files (Z-03, Z-05, Z-06).
//!
//! Every block goes through the pool reader, so a block that cannot be
//! read or does not verify is a hole of zeros in the output and a line
//! in the manifest, never a silent short file. `--strict` stops at the
//! first one instead.

use std::collections::BTreeSet;
use std::io::{Seek, SeekFrom, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use zvol_common::{errln, outln};

use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

use serde::Serialize;
use zfs_ondisk::zpl::{FileType, Time, Znode};
use zfs_read::zpl::{walk_from, Entry, Filesystem};
use zvol_common::evidence::FileRef;
use zvol_common::timefmt::iso8601_ns;
use zvol_common::{exit, Format, Global, PoolSpec};

use crate::common::{
    resolve_path_or_why, with_dataset, AtArgs, PassedOver, Rdev, Zeroed, NO_BLOCK_SIZE, TAIL_NOTE,
};
use crate::out::{OutError, OutTree};

/// Options of an `extract` run.
pub struct Options {
    pub paths: Vec<std::ffi::OsString>,
    pub output: PathBuf,
    pub strict: bool,
    pub preserve: String,
}

/// One line of `manifest.json` (Z-05).
#[derive(Debug, Serialize)]
pub struct Extracted {
    pub path: String,
    /// The path's exact bytes as hex, present only when the name is not
    /// UTF-8 and `path` therefore shows something else (Z-09). The file
    /// is written under these bytes either way.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path_hex: Option<String>,
    pub object: u64,
    #[serde(rename = "type")]
    pub kind: String,
    pub mode: String,
    pub size: u64,
    pub uid: u64,
    pub gid: u64,
    /// Project id, present only where the dataset keeps one (Z-10).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub projid: Option<u64>,
    /// Modification time, in seconds either side of the epoch.
    pub mtime: i64,
    /// All four times to the nanosecond (Z-05); absent when the metadata
    /// could not be read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub times: Option<Times>,
    /// A character or block device's number, which a device file is
    /// nothing without.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rdev: Option<Rdev>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Why a file that was written has no `sha256`: a hole at its end
    /// longer than is hashed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_hashed: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// A symbolic link's target as the bytes it is, in hex, present only
    /// when they are not UTF-8 and `target` therefore shows something
    /// else. So with every `*_hex` below: a path beside it that is not
    /// text, in its exact bytes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_hex: Option<String>,
    /// The earlier path this one is a hard link to (Z-07).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hardlink_to: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hardlink_to_hex: Option<String>,
    /// Where under the output directory this entry was written, when not
    /// at its path: the path is longer than the system takes, and the
    /// entry went under a short name instead — `.zvolfiles-deep`, its
    /// object number, its own name — or lies under a directory that did.
    /// Absent where nothing was put there: an entry not made, or one
    /// that failed before its file was.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub written_as: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub written_as_hex: Option<String>,
    /// Where it was written, for the evidence record.
    #[serde(skip)]
    pub written_to: Option<PathBuf>,
    /// The earlier path this one is the same file as, written as a copy:
    /// the output's filesystem took no further name for it. Its later
    /// names are links to this copy.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub copy_of: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub copy_of_hex: Option<String>,
    /// Extended attributes, recorded rather than applied (Z-04).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub xattrs: Vec<Xattr>,
    /// Sets of extended attributes that could not be read at all.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub xattr_errors: Vec<String>,
    /// What of a directory's contents could not be read: the entries in
    /// it are missing from the tree, and from this manifest.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub contents_errors: Vec<String>,
    /// Blocks that could not be read whole and were written as zeros,
    /// in whole or in part.
    pub errors: u64,
    /// Which bytes those are, and why (Z-06).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub zeroed: Vec<Zeroed>,
    /// Blocks of the file that nothing verified: their pointers name no
    /// checksum (`checksum=off`), and what a member gave was written.
    #[serde(skip_serializing_if = "no_blocks")]
    pub unverified: u64,
    /// Recorded here and not made: a fifo, a device or a socket, which
    /// this build does not make. Not a failure — the dataset is whole —
    /// and so not counted as one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_made: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// The error was a refusal: writing it would have reached what the
    /// run reads (exit 5).
    #[serde(skip)]
    pub refused: bool,
}

/// A file's four times, as text to the nanosecond.
#[derive(Debug, Serialize)]
pub struct Times {
    pub atime: String,
    pub mtime: String,
    pub ctime: String,
    pub crtime: String,
}

impl Times {
    fn of(z: &Znode) -> Times {
        let t = |t: Time| iso8601_ns(t.secs, t.nanos);
        Times {
            atime: t(z.atime),
            mtime: t(z.mtime),
            ctime: t(z.ctime),
            crtime: t(z.crtime),
        }
    }
}

/// One extended attribute, as the manifest records it.
///
/// The value is in exactly one of two fields, and which one it is in
/// says what it is. Writing hex into the same field that holds text
/// leaves the two indistinguishable: `"deadbeef"` is a perfectly good
/// four-byte value and a perfectly good eight-character one, and a
/// manifest that cannot tell a reader which it meant has made something
/// up. A reader that wants the value and finds `value` absent is
/// missing it loudly, which is the outcome to prefer.
///
/// The name has no such pair. An extended-attribute name that is not
/// UTF-8 loses its exact bytes before this point — `xattr=sa` packs the
/// names into an nvlist, and nvlist strings are decoded lossily
/// throughout this workspace — so there is nothing here to record. Such
/// a name is not something ZFS or any platform this runs on produces.
#[derive(Debug, Serialize)]
pub struct Xattr {
    pub name: String,
    /// The value as text, when every byte of it is text and none is a
    /// NUL. Absent when it is not: see `value_hex`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    /// The value's exact bytes as hex, present when and only when
    /// `value` is absent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value_hex: Option<String>,
    /// The value's length on disk; absent when the attribute's own
    /// metadata did not read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
    /// How much of it is recorded, present only when that is less: a
    /// value is read up to 64 KiB.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recorded: Option<usize>,
    /// Why the value could not be read; neither `value` nor `value_hex`
    /// is there then. An unreadable value was recorded as an empty one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// The first name an object was written under, so a later name for the
/// same object becomes a hard link to it rather than a second copy.
#[derive(Debug, Clone)]
struct Written {
    path: String,
    /// The path's bytes, where it is not text.
    path_hex: Option<String>,
    /// Where it was written: at its path, or under a short name.
    out: PathBuf,
    sha256: Option<String>,
    /// Why it has none.
    not_hashed: Option<String>,
    /// What of it was written as zeros: the same bytes under every name.
    zeroed: Vec<Zeroed>,
    /// Its blocks that nothing verified, the same under every name.
    unverified: u64,
}

type WrittenObjects = std::collections::BTreeMap<u64, Written>;

#[derive(Debug, Serialize)]
struct ManifestOut {
    dataset: String,
    txg: u64,
    /// Newer transaction groups passed over for `txg`, and why.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    passed_over: Vec<PassedOver>,
    /// What the intent log holds that was not applied: the tree is the
    /// dataset as `txg` left it, without these.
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
    output: PathBuf,
    files: Vec<Extracted>,
    directories: usize,
    /// Entries not read whole: a file with a block written as zeros or
    /// extended attributes missing, a directory with entries missing.
    incomplete: usize,
    /// Entries that could not be written at all.
    failed: usize,
    /// Files written as hard links to an earlier path.
    hardlinks: usize,
    /// Blocks written that nothing verified (`checksum=off`), over
    /// every file, each counted once whatever its names.
    #[serde(skip_serializing_if = "no_blocks")]
    unverified_blocks: u64,
    /// Entries written away from their paths (`written_as`), which are
    /// longer than the system takes: those that were written, not every
    /// one that was to be.
    #[serde(skip_serializing_if = "is_zero")]
    written_short: usize,
    /// The directory they went under, for the summary.
    #[serde(skip)]
    deep: Option<String>,
    /// Fifos, devices and sockets: recorded, not made.
    #[serde(skip_serializing_if = "is_zero")]
    special: usize,
    /// `--strict` ended the run at this block (exit 4): the file it was
    /// in is `failed`, and nothing after it was looked at.
    #[serde(skip_serializing_if = "Option::is_none")]
    stopped: Option<String>,
    /// A SIGINT ended the run (exit 6): every entry listed before it is
    /// as recorded, the one it cut is `failed` with the reason, and
    /// nothing after it was looked at. Re-run with `--path` for the
    /// rest.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    interrupted: bool,
    /// What `--preserve` asked for and the platform would not do, each
    /// reason once: ownership as anyone but root, a time past what the
    /// clock can hold.
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    not_restored: BTreeSet<String>,
    /// The `--path`s that are not in the dataset at this transaction
    /// group, each with why (exit 3); the others are written.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    not_found: Vec<String>,
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

fn no_blocks(n: &u64) -> bool {
    *n == 0
}

/// "1 entry", "2 entries".
fn entries(n: usize) -> String {
    format!("{n} entr{}", if n == 1 { "y" } else { "ies" })
}

/// What `--preserve` asked to put back (Z-03).
#[derive(Debug, Clone, Copy, Default)]
pub struct Preserve {
    times: bool,
    mode: bool,
    owner: bool,
}

impl Preserve {
    /// `times`, `mode` and `owner`, comma-separated; `none` for nothing.
    /// Anything else is a usage error: `--preserve bogus,owner` used to
    /// be taken, and turned off the mode it did not name.
    pub fn parse(list: &str) -> Result<Preserve, String> {
        let mut p = Preserve::default();
        for item in list.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            match item {
                "times" => p.times = true,
                "mode" => p.mode = true,
                "owner" => p.owner = true,
                "none" => {}
                other => {
                    return Err(format!(
                        "--preserve {list}: {other:?} is not one of times, mode, owner, none"
                    ))
                }
            }
        }
        Ok(p)
    }
}

/// The metadata of one written path, put back after its contents — and
/// for a directory after everything in it, deepest first, so that
/// writing a child neither bumps a restored time nor meets a directory
/// already made read-only.
#[derive(Debug, Clone)]
struct Meta {
    path: PathBuf,
    mode: u32,
    mtime: Time,
    atime: Time,
    uid: u64,
    gid: u64,
    /// Written as a file holding a link's target.
    link_target: bool,
}

impl Meta {
    fn of(path: &Path, z: &zfs_ondisk::zpl::Znode) -> Meta {
        Meta {
            path: path.to_path_buf(),
            mode: z.permissions(),
            mtime: z.mtime,
            atime: z.atime,
            uid: z.uid,
            gid: z.gid,
            link_target: z.file_type() == FileType::Symlink,
        }
    }

    /// Times first, then the owner, then the mode: `chown` clears the
    /// set-id bits, and a mode can take away the access a time needs.
    ///
    /// The set-user-ID and set-group-ID bits are kept only on a file
    /// whose owner was put back too: on a file the extraction owns —
    /// root's, most often — they would make a program of the dataset
    /// run as root. A file holding a link's target is not a program at
    /// all and is never executable, whatever mode the link had.
    fn restore(&self, p: Preserve, notes: &mut BTreeSet<String>) {
        if p.times {
            match (system_time(self.mtime), system_time(self.atime)) {
                (Some(m), Some(a)) => {
                    let t = std::fs::FileTimes::new().set_modified(m).set_accessed(a);
                    if let Err(e) = std::fs::File::open(&self.path).and_then(|f| f.set_times(t)) {
                        notes.insert(format!("times: {e}"));
                    }
                }
                _ => {
                    notes.insert("times: a time this platform's clock cannot hold".into());
                }
            }
        }
        let mut owned = false;
        #[cfg(unix)]
        if p.owner {
            match (u32::try_from(self.uid), u32::try_from(self.gid)) {
                (Ok(u), Ok(g)) => match std::os::unix::fs::chown(&self.path, Some(u), Some(g)) {
                    Ok(()) => owned = true,
                    Err(e) => {
                        notes.insert(format!("owner: {e}"));
                    }
                },
                _ => {
                    notes.insert("owner: an id wider than 32 bits".into());
                }
            }
        }
        if p.mode {
            let mode = if self.link_target {
                0o644
            } else if owned {
                self.mode
            } else {
                self.mode & !0o6000
            };
            if let Err(e) = set_mode(&self.path, mode) {
                notes.insert(format!("mode: {e}"));
            }
        }
    }
}

/// A file's time as the clock holds it: before the epoch too, and to
/// the nanosecond. `None` for one the platform cannot hold.
fn system_time(t: Time) -> Option<std::time::SystemTime> {
    use std::time::{Duration, UNIX_EPOCH};
    let whole = if t.secs >= 0 {
        UNIX_EPOCH.checked_add(Duration::from_secs(t.secs.unsigned_abs()))
    } else {
        UNIX_EPOCH.checked_sub(Duration::from_secs(t.secs.unsigned_abs()))
    };
    whole?.checked_add(Duration::from_nanos(u64::from(t.nanos)))
}

/// One path component, as the operating system spells names.
///
/// On Unix a file name is any byte string without `/` or NUL, so the
/// bytes go through unchanged and a file keeps the name it had, whatever
/// `utf8only` was set to. Elsewhere a name is text, and one that is not
/// text cannot be written at all — which is said rather than mangled.
#[cfg(unix)]
fn os_component(part: &[u8]) -> Option<std::ffi::OsString> {
    use std::os::unix::ffi::OsStringExt;
    Some(std::ffi::OsString::from_vec(part.to_vec()))
}

#[cfg(not(unix))]
fn os_component(part: &[u8]) -> Option<std::ffi::OsString> {
    std::str::from_utf8(part).ok().map(std::ffi::OsString::from)
}

/// A path from the dataset, made safe to join onto the output directory.
///
/// A name from damaged metadata is not to be trusted with the shape of
/// the filesystem it is being written into: anything that would climb
/// out of the output directory, or start from its root, is refused.
///
/// The path arrives as bytes rather than as text, because that is what
/// it is on disk (Z-09).
/// Every component must be one a file can have: an empty one or a `.`
/// is refused rather than skipped, because skipping it made two
/// different paths of the dataset one path of the output.
fn safe_join(root: &Path, path: &[u8]) -> Option<PathBuf> {
    let mut out = root.to_path_buf();
    for part in path.split(|&b| b == b'/') {
        if !zfs_read::zpl::is_component(part) {
            return None;
        }
        out.push(os_component(part)?);
    }
    Some(out)
}

/// Where entries whose paths are longer than the system takes are
/// written instead, under the output directory — unless the dataset has
/// an entry of that name in its root ([`deep_name`]).
const DEEP: &str = ".zvolfiles-deep";

/// The directory short names go under: [`DEEP`], or the first of
/// `.zvolfiles-deep.1`, `.zvolfiles-deep.2`, … that no entry in the
/// dataset's root is called, as the manifest's name is found. A dataset
/// with a file of the name had every entry that was to go under it
/// refused — "a file is in the way of a directory" — and one with a
/// directory of the name had them written into it, among its own.
/// Letter case is not told apart: the output may be on a filesystem
/// that does not.
fn deep_name(root_names: &[Vec<u8>]) -> String {
    let free = |name: &str| {
        !root_names
            .iter()
            .any(|n| n.eq_ignore_ascii_case(name.as_bytes()))
    };
    std::iter::once(DEEP.to_string())
        .chain((1u64..).map(|n| format!("{DEEP}.{n}")))
        .find(|name| free(name))
        .expect("an unbounded supply of names")
}

/// The longest path the system takes, in bytes, with its NUL.
const PATH_MAX: usize = if cfg!(target_os = "linux") {
    4096
} else {
    1024
};

/// Where an entry goes — under the output directory by its path, or,
/// below a directory that went to a short name, under that one — and
/// whether that is somewhere other than its path.
fn place(root: &Path, raw: &[u8], moved: &[(Vec<u8>, PathBuf)]) -> Option<(PathBuf, bool)> {
    match moved
        .iter()
        .filter(|(dir, _)| under(dir, raw))
        .max_by_key(|(dir, _)| dir.len())
    {
        Some((dir, to)) => Some((safe_join(to, &raw[dir.len() + 1..])?, true)),
        None => Some((safe_join(root, raw)?, false)),
    }
}

/// The short name for an entry whose path is longer than the system
/// takes: `.zvolfiles-deep/OBJECT/NAME` — `deep`, then its own name kept
/// under a directory named by its object number. A file with two names
/// that are both too long is one object twice: the second goes under
/// `OBJECT.2`, and so on — under `OBJECT` alone it came to the path of
/// the first and was refused as "already written at this path".
fn short_place(deep: &Path, object: u64, raw: &[u8], taken: &BTreeSet<PathBuf>) -> Option<PathBuf> {
    let name = raw.rsplit(|&b| b == b'/').next()?;
    let mut n = 1u64;
    loop {
        let dir = if n == 1 {
            object.to_string()
        } else {
            format!("{object}.{n}")
        };
        let to = safe_join(&deep.join(dir), name)?;
        if !taken.contains(&to) {
            return Some(to);
        }
        n += 1;
    }
}

/// Whether the system would refuse `path` for its length.
fn too_long(path: &Path) -> bool {
    std::path::absolute(path).is_ok_and(|p| p.as_os_str().len() >= PATH_MAX)
}

/// How a file's copy can end short of the file.
enum CopyError {
    /// The file could not be made: nothing is at its path.
    NotMade(OutError),
    /// It could not be written, or the run was interrupted.
    Out(OutError),
    /// `--strict`, and a block that could not be read: the run ends.
    Strict(String),
}

impl From<OutError> for CopyError {
    fn from(e: OutError) -> CopyError {
        CopyError::Out(e)
    }
}

/// What a copied file came to.
struct Copied {
    /// Of the whole file, or why it was not taken.
    sha256: Result<String, String>,
    zeroed: Vec<Zeroed>,
    /// Blocks read that nothing verified (`checksum=off`).
    unverified: u64,
}

/// Record `length` bytes at `offset` as zeros, merged into the run
/// before when it is the same failure going on: a forged size over a
/// block size of nothing is one entry, not one per block.
fn zero(zeroed: &mut Vec<Zeroed>, block: u64, offset: u64, length: u64, reason: String) {
    if let Some(last) = zeroed.last_mut() {
        if last.offset + last.length == offset && last.reason == reason {
            last.length += length;
            return;
        }
    }
    zeroed.push(Zeroed {
        block,
        offset,
        length,
        reason,
    });
}

/// Copy one file's blocks out, zeroing what cannot be read (Z-06).
#[allow(clippy::too_many_arguments)]
fn copy_file(
    fs: &Filesystem<'_, '_>,
    tree: &OutTree,
    object: u64,
    size: u64,
    to: &Path,
    shown: &str,
    strict: bool,
    stop: &AtomicBool,
) -> Result<Copied, CopyError> {
    let fail = |e: String| OutError::Failed(e);
    let obj = fs.object(object).map_err(|e| fail(e.to_string()))?;
    let bs = obj.dnode().datablksz().max(512);
    // Past its last block a file is a hole, and its zeros need no read.
    // The last block is the last one its pointers have, where they say:
    // a forged block count of 2^40 was 2^40 blocks located through no
    // pointer at all, for days and without a word.
    let unplaced = obj.dnode().datablksz() == 0 && size > 0;
    if unplaced && strict {
        return Err(CopyError::Strict(NO_BLOCK_SIZE.to_string()));
    }
    let (blocks_end, known) = if unplaced {
        (0, true)
    } else {
        crate::common::data_end(&obj, bs)
    };
    let not_hashed = crate::common::not_hashed(size, blocks_end);
    if let Some(why) = &not_hashed {
        errln!("zvolfiles: {shown}: {why}; its last block with data ends at byte {blocks_end}");
    } else if size.saturating_sub(blocks_end) > TAIL_NOTE {
        errln!(
            "zvolfiles: {shown}: {size} bytes, and its last block with data ends at byte {blocks_end}: the rest is a hole, hashed as zeros (a sparse file, or a damaged size or block count; SIGINT stops the run)"
        );
    } else if !known && size.min(blocks_end) > TAIL_NOTE {
        errln!(
            "zvolfiles: {shown}: {size} bytes, and its block pointers could not say where its last block with data is: every block to its size is looked for (SIGINT stops the run)"
        );
    }
    let mut file = tree.create_sized(to, size).map_err(CopyError::NotMade)?;
    let mut hasher = Sha256::new();
    let mut written = 0u64;
    let mut zeroed = Vec::new();
    let mut unverified = 0u64;
    if unplaced {
        zero(&mut zeroed, 0, 0, size, NO_BLOCK_SIZE.to_string());
    }
    let zeros = vec![0u8; bs as usize];
    // A file cut short — by a signal, by `--strict` or by an output that
    // refused a write — holds the bytes before the cut, holes among them,
    // and is made exactly that long: left at the file's whole length, the
    // zeros after the cut would read as the file's.
    let cut = |file: &std::fs::File, at: u64, why: String| -> String {
        match file.set_len(at) {
            Ok(()) => why,
            Err(e) => format!("{why}; and it could not be made {at} bytes long: {e}"),
        }
    };
    // The file is as long as it is to be: past its last block with data
    // there is nothing to put in it, only the zeros to hash.
    let end = if not_hashed.is_some() {
        blocks_end.min(size)
    } else {
        size
    };
    while written < end {
        if stop.load(Ordering::Relaxed) {
            return Err(fail(cut(
                &file,
                written,
                format!("interrupted after {written} of {size} bytes, which the file holds"),
            ))
            .into());
        }
        let want = (size - written).min(bs) as usize;
        let blkid = written / bs;
        let read = if written >= blocks_end {
            Ok(None)
        } else {
            obj.read_blkid_checked(blkid).map(|(chunk, unchecked)| {
                unverified += u64::from(unchecked);
                Some(chunk)
            })
        };
        let piece: Vec<u8> = match read {
            Ok(None) => zeros[..want].to_vec(),
            Ok(Some(mut chunk)) if chunk.len() < want => {
                // Shorter than the file has here — a block size of
                // nothing, or a block that is not the size its dnode
                // says. Taken as it came, the copy stopped there: a short
                // file, the hash of what it held, and no error at all.
                let reason = format!(
                    "the block holds {} of the {want} bytes the file has here",
                    chunk.len()
                );
                if strict {
                    return Err(CopyError::Strict(cut(
                        &file,
                        written,
                        format!("block {blkid}: {reason}"),
                    )));
                }
                let had = chunk.len() as u64;
                zero(&mut zeroed, blkid, written + had, want as u64 - had, reason);
                chunk.resize(want, 0);
                chunk
            }
            Ok(Some(mut chunk)) => {
                chunk.truncate(want);
                chunk
            }
            Err(e) => {
                if strict {
                    return Err(CopyError::Strict(cut(
                        &file,
                        written,
                        format!(
                            "block {blkid} (bytes {written}–{}): {e}",
                            written + want as u64
                        ),
                    )));
                }
                zero(&mut zeroed, blkid, written, want as u64, e.to_string());
                zeros[..want].to_vec()
            }
        };
        hasher.update(&piece);
        // Holes stay holes: a block of zeros is left unwritten and the
        // length set at the end. A file of 256 MiB with one block used
        // to take 256 MiB of the disk it was extracted to.
        if piece.iter().any(|&b| b != 0) {
            file.seek(SeekFrom::Start(written))
                .and_then(|_| file.write_all(&piece))
                .map_err(|e| {
                    let why = format!(
                        "{}: {e}, after {written} of {size} bytes, which the file holds",
                        to.display()
                    );
                    fail(cut(&file, written, why))
                })?;
        }
        written += want as u64;
    }
    let sha256 = match not_hashed {
        Some(why) => Err(why),
        None => Ok(hasher
            .finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()),
    };
    Ok(Copied {
        sha256,
        zeroed,
        unverified,
    })
}

/// Whether `path` is inside the directory `dir`, both as bytes; the
/// root, empty, holds everything.
fn under(dir: &[u8], path: &[u8]) -> bool {
    (dir.is_empty() && !path.is_empty())
        || (path.len() > dir.len() && path.starts_with(dir) && path[dir.len()] == b'/')
}

/// Everything one `extract` run keeps track of as it goes.
#[derive(Default)]
struct Run {
    files: Vec<Extracted>,
    directories: usize,
    /// Z-07: an object already written under another name is linked to
    /// rather than copied, so the tree keeps the shape it had.
    written_objects: WrittenObjects,
    /// Every output path written so far: two entries of a damaged
    /// dataset can still come to one path, and the second would be
    /// written over the first while the manifest listed both.
    taken: BTreeSet<PathBuf>,
    dirs: Vec<Meta>,
    not_restored: BTreeSet<String>,
    /// Directories that were not written, as bytes and as shown. What
    /// is under one is not written either: the children of a directory
    /// refused for taking another's path went into that other one —
    /// a 0700 directory's files into a 0755 one.
    unwritten_dirs: Vec<(Vec<u8>, String, u64)>,
    /// `--strict` ended the run, at this file and block.
    stopped: Option<String>,
    /// Directories written under a short name, as their path's bytes and
    /// where they went: what is under one goes under it.
    moved: Vec<(Vec<u8>, PathBuf)>,
    /// The directory short names go under ([`deep_name`]), once one was
    /// needed.
    deep: Option<String>,
}

/// Run `extract`.
pub fn run(g: &Global, spec: &PoolSpec, dataset: &str, at: &AtArgs, opts: &Options) -> u8 {
    // From here a SIGINT ends the run at the next entry, or the next
    // block of the file being written, with the manifest saying which.
    let interrupt = zvol_common::interrupt_flag();
    let preserve = match Preserve::parse(&opts.preserve) {
        Ok(p) => p,
        Err(e) => {
            errln!("zvolfiles: {e}");
            return exit::USAGE;
        }
    };
    let result = with_dataset(spec, dataset, at, false, |fs, opened| {
        // Every path looked up before anything is made: one not there
        // made the output directory, empty, and then ended the run —
        // the paths that were there not written either. Those are now
        // written, the rest named (exit 3); when none is there, nothing
        // is made at all.
        let mut found = Vec::new();
        let mut not_found = Vec::new();
        for p in &opts.paths {
            match resolve_path_or_why(fs, p, opened.txg) {
                Ok(r) => found.push((p, r)),
                Err(why) => {
                    errln!("zvolfiles: {why}");
                    not_found.push(why);
                }
            }
        }
        if !opts.paths.is_empty() && found.is_empty() {
            return Err(exit::UNRECOVERABLE);
        }
        let tree = OutTree::open(g, spec, at, opened, &opts.output)?;

        // Nothing given means the whole dataset. A path is taken as the
        // dataset spells it (Z-09) — `./sub` is `sub`, and a name found
        // by folding case is written under the name on disk — and one
        // inside another given is written once, with the other: both
        // used to be written, the second refused as a path already
        // taken, and the run ended 4 over a tree that was whole.
        let mut roots: Vec<(u64, Vec<u8>)> = Vec::new();
        if opts.paths.is_empty() {
            roots.push((fs.root, Vec::new()));
        }
        let shown = |raw: &[u8]| {
            if raw.is_empty() {
                "/".to_string()
            } else {
                String::from_utf8_lossy(raw).into_owned()
            }
        };
        for (p, (obj, raw)) in found {
            if let Some((_, outer)) = roots.iter().find(|(_, r)| *r == raw || under(r, &raw)) {
                errln!(
                    "zvolfiles: --path {}: {} --path {}; written once",
                    p.to_string_lossy(),
                    if *outer == raw {
                        "the same path as"
                    } else {
                        "within"
                    },
                    shown(outer)
                );
                continue;
            }
            roots.retain(|(_, r)| {
                let inside = under(&raw, r);
                if inside {
                    errln!(
                        "zvolfiles: --path {}: within --path {}; written once",
                        shown(r),
                        p.to_string_lossy()
                    );
                }
                !inside
            });
            roots.push((obj, raw));
        }

        let mut run = Run::default();
        for (obj, raw_prefix) in roots {
            if interrupt.load(Ordering::Relaxed) || run.stopped.is_some() {
                break;
            }
            let prefix = String::from_utf8_lossy(&raw_prefix).into_owned();
            let (znode, error) = match fs.znode(obj) {
                Ok(z) => (Some(z), None),
                Err(e) => (None, Some(e.to_string())),
            };
            // A directory whose own metadata did not decode is still one
            // by its object's type, and its entries are read from that
            // object, not from the metadata: a full extraction walked it
            // by the type its parent's entry gives, and `--path` naming
            // it wrote nothing under it and named nothing either.
            let is_dir = match &znode {
                Some(z) => z.file_type() == FileType::Dir,
                None => fs.object(obj).is_ok_and(|o| {
                    o.dnode().object_type == zfs_ondisk::dmu::ot::DIRECTORY_CONTENTS
                }),
            };
            // The path itself, a file or a directory: the directory a
            // `--path` named was made with the extraction's time and mode
            // and recorded nowhere, and an empty one not made at all.
            // The dataset's root is the output directory, and is not.
            if raw_prefix.is_empty() && !is_dir {
                // The dataset's root, which is the output directory, is
                // not one: nothing is under it to write. It was handed on
                // as a file to write, and its path — none — was "not one
                // a file can have here".
                let why = match (&znode, &error) {
                    (Some(z), _) => format!("its metadata says {:?}", z.file_type()),
                    (None, Some(e)) => e.clone(),
                    (None, None) => "its metadata is unreadable".into(),
                };
                let e = Entry {
                    raw_path: Vec::new(),
                    path: String::new(),
                    object: obj,
                    znode: None,
                    error: None,
                    walked_at: None,
                    contents_errors: Vec::new(),
                };
                let note = format!(
                    "the dataset's root, object {obj}, does not read as a directory ({why}); its objects come out with zvolfiles objects"
                );
                errln!("zvolfiles: {note}");
                run.files.push(failed(&e, &note));
                if opts.strict {
                    run.stopped = Some(note);
                }
                continue;
            }
            if !raw_prefix.is_empty() || !is_dir {
                let e = Entry {
                    raw_path: raw_prefix.clone(),
                    path: prefix.clone(),
                    object: obj,
                    znode,
                    error,
                    walked_at: None,
                    contents_errors: Vec::new(),
                };
                extract_entry(fs, &tree, &e, opts, preserve, &mut run, &interrupt);
            }
            if is_dir {
                for e in walk_from(fs, obj, &prefix, &raw_prefix, true, Some(&interrupt)) {
                    if interrupt.load(Ordering::Relaxed) || run.stopped.is_some() {
                        break;
                    }
                    // What of the start's own contents did not read: on
                    // the record written for it just above, or — for the
                    // dataset's root, which is the output directory and
                    // has none — on one of its own, written nowhere.
                    if e.object == obj && e.raw_path == raw_prefix {
                        match run.files.last_mut() {
                            Some(r) if !raw_prefix.is_empty() && r.object == obj => {
                                r.contents_errors.extend(e.contents_errors.iter().cloned())
                            }
                            _ => run.files.push(match &e.znode {
                                Some(z) => record_of(fs, &e, z),
                                None => {
                                    failed(&e, e.error.as_deref().unwrap_or("metadata unreadable"))
                                }
                            }),
                        }
                        if opts.strict {
                            stop_if_unread(&e, &mut run);
                        }
                        continue;
                    }
                    extract_entry(fs, &tree, &e, opts, preserve, &mut run, &interrupt);
                }
            }
        }
        // Directories last, deepest first: their contents are written.
        for m in run.dirs.iter().rev() {
            m.restore(preserve, &mut run.not_restored);
        }
        // What `--preserve` could not restore is in the manifest; `-q`
        // leaves the notes out.
        for n in run.not_restored.iter().filter(|_| !g.quiet) {
            errln!("zvolfiles: --preserve: {n} (the manifest records what each file had)");
        }
        let interrupted = interrupt.load(Ordering::Relaxed);
        if interrupted {
            errln!(
                "zvolfiles: interrupted; the manifest lists what was written, re-run with --path for the rest (exit 6)"
            );
        }
        if let Some(at) = &run.stopped {
            errln!(
                "zvolfiles: --strict: {at}; the run stops here, and the manifest lists what was written (exit 4)"
            );
        }
        let files = run.files;
        let incomplete = files
            .iter()
            .filter(|f| {
                f.errors > 0
                    || !f.xattr_errors.is_empty()
                    || !f.contents_errors.is_empty()
                    || f.xattrs.iter().any(|x| x.error.is_some())
            })
            .count();
        let failed = files.iter().filter(|f| f.error.is_some()).count();
        let refused = files.iter().filter(|f| f.refused).count();
        if refused > 0 {
            errln!(
                "zvolfiles: {} refused: the path holds something this run reads (exit 5)",
                entries(refused)
            );
        }
        let hardlinks = files.iter().filter(|f| f.hardlink_to.is_some()).count();
        let unverified_blocks = files
            .iter()
            .filter(|f| f.hardlink_to.is_none())
            .map(|f| f.unverified)
            .sum();
        // What was written there: a fifo recorded and not made, and an
        // entry that failed, were counted as written under it.
        let written_short = files
            .iter()
            .filter(|f| f.written_as.is_some() && f.error.is_none() && f.not_made.is_none())
            .count();
        let special = files.iter().filter(|f| f.not_made.is_some()).count();
        Ok((
            ManifestOut {
                dataset: dataset.to_string(),
                txg: opened.txg,
                output: opts.output.clone(),
                passed_over: opened.passed_over.clone(),
                intent_log: opened.intent_log.clone(),
                removed_since: opened.removed_since.clone(),
                checkpoint_txg: opened.checkpoint_txg,
                carved_root: opened.carved_root.clone(),
                files,
                directories: run.directories,
                incomplete,
                failed,
                hardlinks,
                unverified_blocks,
                written_short,
                deep: run.deep,
                special,
                stopped: run.stopped,
                interrupted,
                not_restored: run.not_restored,
                not_found,
            },
            opened.members.inputs(),
            opened.members.ledger.clone(),
            tree,
            refused,
            run.taken,
        ))
    });
    let (out, paths, ledger, tree, refused, taken) = match result {
        Ok(v) => v,
        // Nothing was produced — the members did not open, or the
        // dataset was not reached — but a device may have refused a
        // read on the way, and that ends the run the same way as one
        // refused later (SPEC F-33, N-10).
        Err(code) => return zvol_common::end_early(g, "zvolfiles", spec, code),
    };

    let json = serde_json::to_value(&out).expect("serialisable");
    // The manifest goes beside the tree under a name neither the tree
    // nor an earlier run took: a dataset with a `manifest.json` of its
    // own had that file replaced by the manifest, which then vouched for
    // its hash, and a second run — `--path` for what the first did not
    // finish — wrote over the first run's manifest, the one record of
    // what that run wrote.
    let manifest = std::iter::once("manifest.json".to_string())
        .chain((1..).map(|n| format!("manifest.{n}.json")))
        .map(|name| opts.output.join(name))
        .find(|p| !taken.contains(p) && std::fs::symlink_metadata(p).is_err())
        .expect("an unbounded supply of names");
    let wrote = tree.create(&manifest).and_then(|mut f| {
        f.write_all((serde_json::to_string_pretty(&json).expect("serialisable") + "\n").as_bytes())
            .map_err(|e| OutError::Failed(format!("{}: {e}", manifest.display())))
    });
    // A manifest that could not be written is said once — its path was
    // in the message twice — and the run still ends on the record, with
    // every file it did write: it returned before the record, and the
    // files were on record nowhere.
    let manifest_failed = match wrote {
        Ok(()) => None,
        Err(e) => {
            errln!("zvolfiles: the manifest was not written: {e}");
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
            // What was written: a record that failed, was refused or is
            // a device recorded and not made is no file in the tree, and
            // was counted as one.
            let written = out
                .files
                .iter()
                .filter(|f| f.kind != "d" && f.error.is_none() && f.not_made.is_none())
                .count();
            outln!(
                "{} at txg {}: {} file(s), {} director{} -> {}",
                out.dataset,
                out.txg,
                written,
                out.directories,
                if out.directories == 1 { "y" } else { "ies" },
                out.output.display()
            );
            if out.incomplete > 0 {
                outln!(
                    "  {} not read whole: blocks written as zeros, extended attributes or directory entries missing",
                    entries(out.incomplete)
                );
            }
            if out.failed > 0 {
                outln!("  {} could not be written", entries(out.failed));
            }
            if out.hardlinks > 0 {
                outln!("  {} hard link(s)", out.hardlinks);
            }
            if out.unverified_blocks > 0 {
                outln!(
                    "  UNVERIFIED: {} block(s) of {} carry no checksum (checksum=off): written as the members gave them, and checked by nothing (the manifest's unverified)",
                    out.unverified_blocks,
                    entries(out.files.iter().filter(|f| f.unverified > 0).count())
                );
            }
            if out.written_short > 0 {
                outln!(
                    "  {} written under {}: their paths are longer than the system takes (the manifest's written_as)",
                    entries(out.written_short),
                    out.deep.as_deref().unwrap_or(DEEP)
                );
            }
            if out.special > 0 {
                outln!(
                    "  {} fifo(s), device(s) or socket(s) recorded in the manifest, not made",
                    out.special
                );
            }
            if let Some(at) = &out.stopped {
                outln!("  STOPPED (--strict, exit 4) at {at}");
            }
            if out.interrupted {
                outln!("  INTERRUPTED (exit 6): the entries above are what was written; re-run with --path for the rest");
            }
            for n in &out.not_found {
                outln!("  NOT FOUND (exit 3): {n}");
            }
            // `-v` names each entry the counts above are of.
            if g.verbose > 0 {
                for f in &out.files {
                    if let Some(why) = not_whole(f) {
                        outln!("    {}: {why}", f.path);
                    }
                }
            }
            if manifest_failed.is_some() {
                outln!("  manifest: NOT WRITTEN ({})", manifest.display());
            } else {
                outln!("  manifest: {}", manifest.display());
            }
        }
    }
    let code = if let Some(c) = manifest_failed {
        c
    } else if out.interrupted {
        exit::INTERRUPTED
    } else if refused > 0 {
        exit::REFUSED
    } else if !out.not_found.is_empty() {
        exit::UNRECOVERABLE
    } else if out.failed > 0
        || out.incomplete > 0
        || out.stopped.is_some()
        || PassedOver::any_unread(&out.passed_over)
    {
        exit::PARTIAL
    } else {
        0
    };
    // Every file written, with the hash taken as it was written, beside
    // the manifest (COMPANIONS §1.3: every tool lists what it writes).
    // The manifest alone was the record's one output, and `zvolreport
    // verify` passed a tree whose files had been changed or deleted.
    // A name that is not text is recorded with its bytes beside it, as
    // the manifest has it: such files, and every file under a directory
    // so named, were left out, and changing them passed `verify`.
    let mut written: Vec<FileRef> = if manifest_failed.is_none() {
        FileRef::hashed(&manifest).into_iter().collect()
    } else {
        Vec::new()
    };
    written.extend(
        out.files
            .iter()
            .filter(|f| f.error.is_none())
            .filter_map(|f| {
                let at = match (&f.written_to, &f.path_hex) {
                    (Some(to), _) => to.clone(),
                    (None, Some(h)) => out.output.join(zvol_common::evidence::path_from_hex(h)?),
                    (None, None) => out.output.join(&f.path),
                };
                match &f.sha256 {
                    Some(sha) => Some(FileRef::known(&at, sha)),
                    // Written and not hashed: on the record all the same,
                    // at the size it has.
                    None => f.not_hashed.as_ref().map(|_| FileRef::stat(&at)),
                }
            }),
    );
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

/// Why an entry is not in the tree whole, for `-v`: what could not be
/// written, or what of it could not be read.
fn not_whole(f: &Extracted) -> Option<String> {
    if let Some(e) = &f.error {
        return Some(format!("not written: {e}"));
    }
    let mut why = Vec::new();
    if f.errors > 0 {
        why.push(format!("{} block(s) written as zeros", f.errors));
    }
    why.extend(
        f.contents_errors
            .iter()
            .map(|e| format!("entries missing: {e}")),
    );
    why.extend(
        f.xattr_errors
            .iter()
            .map(|e| format!("extended attributes: {e}")),
    );
    why.extend(f.xattrs.iter().filter_map(|x| {
        Some(format!(
            "extended attribute {}: {}",
            x.name,
            x.error.as_ref()?
        ))
    }));
    (!why.is_empty()).then(|| why.join("; "))
}

/// What the manifest records of an entry whose metadata was read.
fn record_of(fs: &Filesystem<'_, '_>, e: &Entry, z: &Znode) -> Extracted {
    let xattrs = xattrs_of(fs, z);
    Extracted {
        path: e.path.clone(),
        path_hex: path_hex(e),
        object: e.object,
        kind: z.file_type().as_char().to_string(),
        mode: format!("{:04o}", z.permissions()),
        size: z.size,
        uid: z.uid,
        gid: z.gid,
        projid: z.projid,
        mtime: z.mtime.secs,
        times: Some(Times::of(z)),
        rdev: Rdev::of(z),
        sha256: None,
        not_hashed: None,
        target: None,
        target_hex: None,
        hardlink_to: None,
        hardlink_to_hex: None,
        copy_of: None,
        copy_of_hex: None,
        written_as: None,
        written_as_hex: None,
        written_to: None,
        xattrs: xattrs.0,
        xattr_errors: xattrs.1,
        contents_errors: e.contents_errors.clone(),
        errors: 0,
        zeroed: Vec::new(),
        unverified: 0,
        not_made: None,
        error: None,
        refused: false,
    }
}

/// Write one entry out and record what happened to it.
fn extract_entry(
    fs: &Filesystem<'_, '_>,
    tree: &OutTree,
    e: &Entry,
    opts: &Options,
    preserve: Preserve,
    run: &mut Run,
    stop: &AtomicBool,
) {
    let before = run.files.len();
    write_entry(fs, tree, e, opts, preserve, run, stop);
    if opts.strict && run.files.len() > before {
        stop_if_unread(e, run);
    }
}

/// `--strict` stops at the first thing that cannot be read, not only at
/// a file's block: an entry whose metadata does not decode, a directory
/// whose entries do not all read, an extended attribute that does not.
/// It went on past each of them, to exit 4 at the end.
fn stop_if_unread(e: &Entry, run: &mut Run) {
    if run.stopped.is_some() {
        return;
    }
    let Some(f) = run.files.last() else {
        return;
    };
    let why = if e.znode.is_none() {
        f.error.clone()
    } else {
        f.contents_errors
            .first()
            .map(|c| format!("entries not read: {c}"))
            .or_else(|| {
                f.xattr_errors
                    .first()
                    .map(|x| format!("extended attributes not read: {x}"))
            })
            .or_else(|| {
                f.xattrs.iter().find_map(|x| {
                    Some(format!(
                        "extended attribute {} not read: {}",
                        x.name,
                        x.error.as_ref()?
                    ))
                })
            })
    };
    if let Some(why) = why {
        run.stopped = Some(format!("{}: {why}", f.path));
    }
}

/// [`extract_entry`], before `--strict` has its say.
fn write_entry(
    fs: &Filesystem<'_, '_>,
    tree: &OutTree,
    e: &Entry,
    opts: &Options,
    preserve: Preserve,
    run: &mut Run,
    stop: &AtomicBool,
) {
    if let Some((_, dir, obj)) = run
        .unwritten_dirs
        .iter()
        .find(|(d, _, _)| under(d, &e.raw_path))
    {
        let why = format!(
            "inside {dir}, object {obj}, which was not written; the object is under `objects`"
        );
        run.files.push(match &e.znode {
            Some(z) => Extracted {
                error: Some(why),
                ..record_of(fs, e, z)
            },
            None => failed(e, &why),
        });
        return;
    }
    let Some(z) = &e.znode else {
        run.files.push(failed(
            e,
            e.error.as_deref().unwrap_or("metadata unreadable"),
        ));
        return;
    };
    let is_dir = z.file_type() == FileType::Dir;
    let mut record = record_of(fs, e, z);
    // Not written, and when it is a directory, nothing under it is.
    let reject = |run: &mut Run, mut record: Extracted, why: String| {
        record.error = Some(why);
        nowhere(&mut record);
        if is_dir {
            run.unwritten_dirs
                .push((e.raw_path.clone(), e.path.clone(), e.object));
        }
        run.files.push(record);
    };
    if let Some(first) = &e.walked_at {
        record.error = Some(format!(
            "the same directory as {first}, whose contents are written there and not again (a directory has one name: this is damage)"
        ));
        run.files.push(record);
        return;
    }
    let Some((mut to, mut elsewhere)) = place(&opts.output, &e.raw_path, &run.moved) else {
        reject(
            run,
            record,
            "the path is not one a file can have here; the object is under `objects`".into(),
        );
        return;
    };
    // A path the system does not take: "File name too long", and
    // nothing under a directory so named was written, exit 4. It goes to
    // a short name under the output directory instead, and what is under
    // it goes under that, by the names it has.
    if too_long(&to) {
        let deep = run.deep.get_or_insert_with(|| {
            // What the root holds, as far as it reads: what of it does
            // not read is not written, and takes no name.
            let names = fs
                .read_dir_partial(fs.root)
                .map(|read| read.entries.into_iter().map(|e| e.raw).collect::<Vec<_>>())
                .unwrap_or_default();
            deep_name(&names)
        });
        let short = short_place(
            &opts.output.join(deep.as_str()),
            e.object,
            &e.raw_path,
            &run.taken,
        );
        if let Some(short) = short.filter(|s| !too_long(s)) {
            if is_dir {
                run.moved.push((e.raw_path.clone(), short.clone()));
            }
            to = short;
            elsewhere = true;
        }
    }
    // Every entry that is not at its path says where it is: one under a
    // directory that moved, as much as the directory.
    if elsewhere {
        // With its bytes beside it where a name in it is not text, as
        // `path` has them: the text alone named no file.
        let at = to
            .strip_prefix(&opts.output)
            .ok()
            .map(zvol_common::evidence::PathText::of);
        record.written_as_hex = at.as_ref().and_then(|p| p.path_hex.clone());
        record.written_as = at.map(|p| p.path);
    }
    record.written_to = Some(to.clone());
    if !run.taken.insert(to.clone()) {
        reject(
            run,
            record,
            "another entry of the dataset was already written at this path; the object is under `objects`".into(),
        );
        return;
    }
    let fail = |record: &mut Extracted, err: OutError| {
        record.refused = matches!(err, OutError::Refused(_));
        record.error = Some(err.to_string());
    };
    match z.file_type() {
        // Counted when made: one that was not is `failed`, and was a
        // directory in the summary too.
        FileType::Dir => match tree.dir(&to) {
            Ok(()) => run.directories += 1,
            Err(err) => {
                fail(&mut record, err);
                nowhere(&mut record);
                run.unwritten_dirs
                    .push((e.raw_path.clone(), e.path.clone(), e.object));
            }
        },
        FileType::Symlink => match fs.symlink_target(e.object, z) {
            Ok(t) => {
                record.target = Some(String::from_utf8_lossy(&t).into_owned());
                record.target_hex = hex_if_not_text(&t);
                // Written as a file holding the target rather than as a
                // symbolic link: a link out of a recovered tree would
                // point at whatever happens to be there now.
                match tree.create(&to) {
                    Ok(mut f) => match f.write_all(&t) {
                        // The hash of what was written, as for a file:
                        // the evidence record lists it among the outputs.
                        Ok(()) => record.sha256 = Some(zvol_common::evidence::sha256_hex(&t)),
                        Err(err) => fail(
                            &mut record,
                            OutError::Failed(format!("{}: {err}", to.display())),
                        ),
                    },
                    Err(err) => {
                        fail(&mut record, err);
                        nowhere(&mut record);
                    }
                }
            }
            Err(err) => {
                record.error = Some(err.to_string());
                nowhere(&mut record);
            }
        },
        FileType::Regular => {
            // The same object under a second name is a hard link, and
            // reading its blocks again would only prove that twice.
            // Why this name is a copy and no link, said once it is one.
            let mut copied_for = None;
            if let Some(first) = run.written_objects.get(&e.object).cloned() {
                match tree.hard_link(&first.out, &to) {
                    Ok(None) => {
                        // The same bytes, zeros and all: the second name
                        // said `errors 0` for a file the first name said
                        // had blocks written as zeros.
                        record.hardlink_to = Some(first.path.clone());
                        record.hardlink_to_hex = first.path_hex.clone();
                        record.sha256 = first.sha256.clone();
                        record.not_hashed = first.not_hashed.clone();
                        record.errors = first.zeroed.len() as u64;
                        record.zeroed = first.zeroed;
                        record.unverified = first.unverified;
                        run.files.push(record);
                        return;
                    }
                    // A file with more names than the output's filesystem
                    // takes: the names past its limit went unwritten,
                    // exit 4. This one is written again from the pool,
                    // and the names after it are links to it.
                    Ok(Some(why)) => {
                        copied_for = Some(why);
                        record.copy_of = Some(first.path.clone());
                        record.copy_of_hex = first.path_hex.clone();
                    }
                    Err(err) => {
                        fail(&mut record, err);
                        nowhere(&mut record);
                        run.files.push(record);
                        return;
                    }
                }
            }
            match copy_file(fs, tree, e.object, z.size, &to, &e.path, opts.strict, stop) {
                Ok(copied) => {
                    if let (Some(why), Some(first)) = (&copied_for, &record.copy_of) {
                        errln!(
                            "zvolfiles: {}: no link to {first} ({why}); written as a copy, its later names linked to the copy",
                            e.path
                        );
                    }
                    if let Some(first) = copied.zeroed.first() {
                        errln!(
                            "zvolfiles: {}: {} run(s) of bytes written as zeros, the first {}–{}: {} (the manifest lists each)",
                            e.path,
                            copied.zeroed.len(),
                            first.offset,
                            first.offset + first.length,
                            first.reason
                        );
                    }
                    match copied.sha256 {
                        Ok(sha) => record.sha256 = Some(sha),
                        Err(why) => record.not_hashed = Some(why),
                    }
                    record.errors = copied.zeroed.len() as u64;
                    record.zeroed = copied.zeroed.clone();
                    record.unverified = copied.unverified;
                    // Only now, and only for an object that has more
                    // names to come: the hash is what a later link
                    // records, and reading the blocks again would prove
                    // the same thing twice (Z-07).
                    if z.links > 1 {
                        run.written_objects.insert(
                            e.object,
                            Written {
                                path: e.path.clone(),
                                path_hex: path_hex(e),
                                out: to.clone(),
                                sha256: record.sha256.clone(),
                                not_hashed: record.not_hashed.clone(),
                                zeroed: copied.zeroed,
                                unverified: copied.unverified,
                            },
                        );
                    }
                }
                Err(CopyError::NotMade(err)) => {
                    fail(&mut record, err);
                    nowhere(&mut record);
                }
                Err(CopyError::Out(err)) => fail(&mut record, err),
                // The run ends here: what is in the file is the bytes
                // before the block, and the manifest says so.
                Err(CopyError::Strict(why)) => {
                    record.error = Some(format!(
                        "{why}; --strict stops the run here, and the file holds the bytes before it"
                    ));
                    run.stopped = Some(format!("{}: {why}", e.path));
                }
            }
        }
        // There is no call for these without the platform's library,
        // and a fifo or a device made by a recovery is not evidence of
        // anything: recorded, with the device's number, and not made.
        // Counted as failures, they ended every extraction of a whole
        // dataset that held one with exit 4.
        FileType::Fifo | FileType::CharDevice | FileType::BlockDevice | FileType::Socket => {
            let what = match z.file_type() {
                FileType::Fifo => "a fifo",
                FileType::CharDevice => "a character device",
                FileType::BlockDevice => "a block device",
                _ => "a socket",
            };
            run.taken.remove(&to);
            nowhere(&mut record);
            record.not_made = Some(format!(
                "{what}: recorded here, not made (this build writes files, directories and links)"
            ));
        }
        other => {
            record.error = Some(format!("not written: {other:?}"));
            nowhere(&mut record);
        }
    }
    if record.error.is_none() && record.not_made.is_none() {
        if is_dir {
            run.dirs.push(Meta::of(&to, z));
        } else {
            Meta::of(&to, z).restore(preserve, &mut run.not_restored);
        }
    }
    run.files.push(record);
}

/// The exact bytes of a path, but only where printing them lost
/// something; a name that is text needs no second spelling.
fn path_hex(e: &Entry) -> Option<String> {
    hex_if_not_text(&e.raw_path)
}

/// Bytes from the pool as hex, where they are not UTF-8 and the text
/// made of them is therefore not them.
pub(crate) fn hex_if_not_text(raw: &[u8]) -> Option<String> {
    std::str::from_utf8(raw)
        .is_err()
        .then(|| raw.iter().map(|b| format!("{b:02x}")).collect())
}

/// Nothing of this entry was put anywhere: it says no place it is at.
/// A fifo recorded and not made, and an entry refused before its file
/// was made, named a path under the short names that does not exist.
fn nowhere(record: &mut Extracted) {
    record.written_as = None;
    record.written_as_hex = None;
    record.written_to = None;
}

fn failed(e: &Entry, why: &str) -> Extracted {
    Extracted {
        path: e.path.clone(),
        path_hex: path_hex(e),
        object: e.object,
        kind: "?".into(),
        mode: "????".into(),
        size: 0,
        uid: 0,
        gid: 0,
        // Nothing was read, so nothing is claimed about a project.
        projid: None,
        mtime: 0,
        times: None,
        rdev: None,
        sha256: None,
        not_hashed: None,
        target: None,
        target_hex: None,
        hardlink_to: None,
        hardlink_to_hex: None,
        copy_of: None,
        copy_of_hex: None,
        written_as: None,
        written_as_hex: None,
        written_to: None,
        xattrs: Vec::new(),
        xattr_errors: Vec::new(),
        contents_errors: e.contents_errors.clone(),
        errors: 0,
        zeroed: Vec::new(),
        unverified: 0,
        not_made: None,
        error: Some(why.to_string()),
        refused: false,
    }
}

/// Restore the permission bits, where the platform has them.
#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
}

#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32) -> std::io::Result<()> {
    Ok(())
}

/// Extended attributes as the manifest records them (Z-04).
///
/// Recorded, not applied: setting an extended attribute needs the
/// platform's own call, and this workspace links no system libraries.
/// The manifest is where a recovery reads them back from, and a value
/// that is text is written as text so it can be read at all.
fn xattrs_of(fs: &Filesystem<'_, '_>, z: &Znode) -> (Vec<Xattr>, Vec<String>) {
    let read = fs.xattrs(z);
    let values = read
        .values
        .into_iter()
        .map(|x| {
            let bytes = &x.value;
            let (value, value_hex) = if x.error.is_some() {
                (None, None)
            } else {
                match std::str::from_utf8(bytes) {
                    Ok(t) if !t.contains('\0') => (Some(t.to_string()), None),
                    _ => (
                        None,
                        Some(bytes.iter().map(|b| format!("{b:02x}")).collect()),
                    ),
                }
            };
            Xattr {
                name: x.name,
                value,
                value_hex,
                bytes: x.size,
                recorded: (x.error.is_none() && x.size.is_some_and(|s| (bytes.len() as u64) < s))
                    .then_some(bytes.len()),
                error: x.error,
            }
        })
        .collect();
    (values, read.errors)
}

#[cfg(test)]
mod tests {
    use super::{
        deep_name, hex_if_not_text, place, safe_join, short_place, too_long, Meta, Preserve,
        PATH_MAX,
    };
    use std::collections::BTreeSet;
    use std::path::{Path, PathBuf};

    /// Below a directory written under a short name, an entry goes
    /// under that name by the rest of its path; the deepest one wins.
    /// And a second name of one object, too long as well, gets a place
    /// of its own.
    #[test]
    fn what_is_under_a_moved_directory_goes_with_it() {
        let root = Path::new("/out");
        let moved = vec![
            (b"a/b".to_vec(), PathBuf::from("/out/.zvolfiles-deep/7/b")),
            (
                b"a/b/c/d".to_vec(),
                PathBuf::from("/out/.zvolfiles-deep/9/d"),
            ),
        ];
        let at = |raw: &[u8]| place(root, raw, &moved);
        assert_eq!(at(b"a/x"), Some((PathBuf::from("/out/a/x"), false)));
        assert_eq!(
            at(b"a/b/c/f"),
            Some((PathBuf::from("/out/.zvolfiles-deep/7/b/c/f"), true))
        );
        assert_eq!(
            at(b"a/b/c/d/e"),
            Some((PathBuf::from("/out/.zvolfiles-deep/9/d/e"), true))
        );
        // A name that only begins like a moved directory is not under it.
        assert_eq!(at(b"a/bc"), Some((PathBuf::from("/out/a/bc"), false)));
        assert!(!too_long(Path::new("/out/a")));
        assert!(too_long(&PathBuf::from(format!(
            "/{}",
            "x".repeat(PATH_MAX)
        ))));

        let mut taken = BTreeSet::new();
        let deep = &root.join(deep_name(&[]));
        let first = short_place(deep, 500, b"deep/dir/name", &taken).unwrap();
        assert_eq!(first, Path::new("/out/.zvolfiles-deep/500/name"));
        taken.insert(first);
        assert_eq!(
            short_place(deep, 500, b"other/dir/name", &taken).as_deref(),
            Some(Path::new("/out/.zvolfiles-deep/500.2/name"))
        );
        assert_eq!(
            short_place(deep, 500, b"deep/dir/other", &taken).as_deref(),
            Some(Path::new("/out/.zvolfiles-deep/500/other"))
        );
    }

    /// The directory short names go under is one the dataset's root has
    /// no entry called: with a file of the name every entry that was to
    /// go under it failed, and with a directory they went in among its
    /// own. Not by letter case either, and not only the first name.
    #[test]
    fn short_names_go_under_a_name_the_dataset_does_not_have() {
        let names =
            |n: &[&str]| -> Vec<Vec<u8>> { n.iter().map(|s| s.as_bytes().to_vec()).collect() };
        assert_eq!(
            deep_name(&names(&["a", "manifest.json"])),
            ".zvolfiles-deep"
        );
        assert_eq!(deep_name(&names(&[".zvolfiles-deep"])), ".zvolfiles-deep.1");
        assert_eq!(
            deep_name(&names(&[".ZVOLFILES-deep", ".zvolfiles-deep.1"])),
            ".zvolfiles-deep.2"
        );
        // A name that only begins like it takes nothing.
        assert_eq!(
            deep_name(&names(&[".zvolfiles-deep.1", ".zvolfiles-deeper"])),
            ".zvolfiles-deep"
        );
    }

    /// Bytes that are text have no second spelling; bytes that are not
    /// have their own beside the text made of them.
    #[test]
    fn what_is_not_text_has_its_bytes_beside_it() {
        assert_eq!(hex_if_not_text(b"../etc/passwd"), None);
        assert_eq!(hex_if_not_text("теки".as_bytes()), None);
        assert_eq!(
            hex_if_not_text(b"\xff\xfe/bin").as_deref(),
            Some("fffe2f62696e")
        );
    }

    /// The set-id bits go only with the owner, a link's target is never
    /// executable, and a time is put back as the dataset had it; an item
    /// `--preserve` does not know is refused.
    #[cfg(unix)]
    #[test]
    fn what_preserve_puts_back() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = zvol_common::scratch::Scratch::new("zvolfiles-meta", "preserve");
        let f = dir.join("prog");
        std::fs::write(&f, b"#!/bin/sh\n").unwrap();
        let at = |secs| zfs_ondisk::zpl::Time { secs, nanos: 0 };
        let meta = |link_target| Meta {
            path: f.clone(),
            mode: 0o4755,
            mtime: at(1_757_100_001),
            atime: at(1_757_100_002),
            uid: u64::MAX,
            gid: 0,
            link_target,
        };
        let p = Preserve::parse("times,mode").unwrap();
        let mut notes = BTreeSet::new();
        meta(false).restore(p, &mut notes);
        let m = std::fs::metadata(&f).unwrap();
        assert_eq!(m.permissions().mode() & 0o7777, 0o755);
        assert_eq!(m.mtime(), 1_757_100_001);
        meta(true).restore(p, &mut notes);
        assert_eq!(
            std::fs::metadata(&f).unwrap().permissions().mode() & 0o7777,
            0o644
        );
        assert!(notes.is_empty(), "{notes:?}");
        // An owner that cannot be set is said once, and set-id stays off.
        let mut notes = BTreeSet::new();
        meta(false).restore(Preserve::parse("mode,owner").unwrap(), &mut notes);
        assert_eq!(
            std::fs::metadata(&f).unwrap().permissions().mode() & 0o7777,
            0o755
        );
        assert_eq!(notes.len(), 1, "{notes:?}");
        // Before the epoch is before it, to the nanosecond: read as an
        // unsigned count, a day before 1970 was the year 584 554 051 223,
        // and "a time past what this platform's clock holds".
        let mut old = meta(false);
        old.mtime = zfs_ondisk::zpl::Time {
            secs: -86_400,
            nanos: 123_456_789,
        };
        let mut notes = BTreeSet::new();
        old.restore(p, &mut notes);
        assert!(notes.is_empty(), "{notes:?}");
        let m = std::fs::metadata(&f).unwrap();
        assert_eq!((m.mtime(), m.mtime_nsec()), (-86_400, 123_456_789));
        // One no clock holds is at most a note, never a panic.
        for secs in [i64::MAX, i64::MIN] {
            let mut far = meta(false);
            far.mtime = at(secs);
            let mut notes = BTreeSet::new();
            far.restore(p, &mut notes);
            assert!(notes.len() <= 1, "{notes:?}");
        }
        assert!(Preserve::parse("bogus,owner").is_err());
        assert!(Preserve::parse("none").is_ok());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A path whose components could not all be names of files is not
    /// joined at all: an empty or `.` component used to be skipped, so
    /// `a//b` and `a/./b` became `a/b`, written over the real one.
    #[test]
    fn a_path_joins_only_when_every_component_is_a_name() {
        let root = Path::new("/out");
        assert_eq!(
            safe_join(root, b"sub/deep.txt").as_deref(),
            Some(Path::new("/out/sub/deep.txt"))
        );
        for bad in [
            &b""[..],
            b"/etc/passwd",
            b"a//b",
            b"a/./b",
            b"a/../b",
            b"..",
            b"a/b\0c",
            b"a/",
        ] {
            assert_eq!(
                safe_join(root, bad),
                None,
                "{:?}",
                String::from_utf8_lossy(bad)
            );
        }
    }
}
