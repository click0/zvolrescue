//! `zvolcarve scan` — read the members through and record what could be
//! a volume (C-01, C-04, C-05, C-08, C-13…C-18).

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use zvol_common::errln;

use clap::Args;
use zfs_ondisk::carve::{Profile, Reject};
use zfs_ondisk::dmu::{object_type_name, ot, DnodePhys};
use zfs_ondisk::Endian;
use zfs_read::carve::{assess_against, rank, scan_member, Codec, Options as ScanOptions};
use zfs_read::dmu::ObjectReader;
use zfs_read::zio::PoolReader;
use zvol_common::evidence::FileRef;
use zvol_common::members::{choose_pool, open_members};
use zvol_common::resume::{replace, tmp_path};
use zvol_common::{exit, Format, Global, PoolSpec, WriteGuard};
use zvolrescue_io::BlockSource;

use crate::model::{
    to_hex, AssessmentOut, Bucket, Candidate, ContentsOut, Histograms, Index, Owner, ProfileOut,
    Progress, Rejection, SpaceOut, StartByPointers, State, INDEX, INDEX_VERSION, STATE,
};

/// The search profile, on the command line (C-13, C-16, C-17, C-18).
#[derive(Debug, Args)]
pub struct ProfileArgs {
    /// Data block size of the volume being looked for.
    #[arg(long, value_name = "BYTES")]
    pub volblocksize: Option<u64>,
    /// Tree depth (`dn_nlevels`) of the volume being looked for.
    #[arg(long, value_name = "N")]
    pub levels: Option<u8>,
    /// Birth transaction group window, as FROM..TO.
    #[arg(long, value_name = "FROM..TO")]
    pub txg: Option<String>,
    /// Estimated size range in bytes, as MIN..MAX.
    #[arg(long, value_name = "MIN..MAX")]
    pub size: Option<String>,
    /// Object type to look for: `zvol` (the default, unless a profile
    /// names one), `file`, or a numeric `dn_type`. `any` follows every
    /// type the scan recognises. Given here, it wins over the profile.
    #[arg(long, value_name = "TYPE")]
    pub dnode_type: Option<String>,
    /// Read the profile from a JSON file; command-line fields win.
    #[arg(long, value_name = "FILE")]
    pub profile: Option<PathBuf>,
    /// Take `volblocksize`, and `size` as the most it can be, from a
    /// volume the pool still has, or had in a transaction group that
    /// still reads: in most incidents the lost volume was made like its
    /// neighbours (C-17).
    #[arg(long, value_name = "DATASET")]
    pub like: Option<String>,
    /// Treat profile fields as hard filters, not as hints (C-18).
    #[arg(long)]
    pub strict_profile: bool,
}

/// Options of a `scan` run.
pub struct Options {
    pub output: PathBuf,
    pub profile: ProfileArgs,
    pub range: Option<String>,
    pub resume: bool,
    pub full_assess: bool,
    pub max_hits: usize,
    pub sample: Option<usize>,
    pub compressed: String,
}

/// `FROM..TO`, both optional around the dots.
fn range_pair(s: &str, what: &str) -> Result<(u64, u64), String> {
    let (a, b) = s
        .split_once("..")
        .ok_or_else(|| format!("--{what} {s}: expected FROM..TO"))?;
    let from = if a.trim().is_empty() {
        0
    } else {
        a.trim()
            .parse()
            .map_err(|_| format!("--{what} {s}: {a} is not a number"))?
    };
    let to = if b.trim().is_empty() {
        u64::MAX
    } else {
        b.trim()
            .parse()
            .map_err(|_| format!("--{what} {s}: {b} is not a number"))?
    };
    if from > to {
        return Err(format!("--{what} {s}: {from} is above {to}"));
    }
    Ok((from, to))
}

/// `START-END` for `--range`.
fn byte_range(s: &str) -> Result<(u64, u64), String> {
    let (a, b) = s
        .split_once('-')
        .ok_or_else(|| format!("--range {s}: expected START-END"))?;
    let start = a
        .trim()
        .parse()
        .map_err(|_| format!("--range {s}: {a} is not a number"))?;
    let end = b
        .trim()
        .parse()
        .map_err(|_| format!("--range {s}: {b} is not a number"))?;
    if start >= end {
        return Err(format!("--range {s}: the range is empty"));
    }
    Ok((start, end))
}

fn dnode_type_code(name: &str) -> Result<Option<u8>, String> {
    match name {
        "any" => Ok(None),
        "zvol" => Ok(Some(ot::ZVOL)),
        "file" => Ok(Some(ot::PLAIN_FILE_CONTENTS)),
        other => other
            .parse::<u8>()
            .map(Some)
            .map_err(|_| format!("--dnode-type {other}: not a known type or a number")),
    }
}

/// The profile as a JSON document, for `--profile` (C-16).
///
/// A key it does not know is refused, not passed over: `"volblocksize"`
/// misspelt searched for every block size, and said nothing.
#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileFile {
    volblocksize: Option<u64>,
    levels: Option<u8>,
    txg: Option<[u64; 2]>,
    size: Option<[u64; 2]>,
    dnode_type: Option<String>,
}

/// For each member, the top-level mirror whose leaf it is, if any (C-09).
pub(crate) fn mirror_groups(
    pool: Option<&zfs_read::pool::PoolAssembly>,
    n: usize,
) -> Vec<Option<u64>> {
    let mut groups = vec![None; n];
    let Some(pool) = pool else {
        return groups;
    };
    for top in &pool.tops {
        let flat = top.tree.children.iter().all(|c| c.children.is_empty());
        if matches!(top.kind.as_str(), "mirror" | "spare" | "replacing") && flat {
            for m in &top.members {
                if let Some(slot) = m.present.and_then(|i| groups.get_mut(i)) {
                    *slot = Some(top.id);
                }
            }
        }
    }
    groups
}

/// Build the profile from the file, the command line and `--like`, in
/// that order of precedence.
fn build_profile(
    args: &ProfileArgs,
    like: Option<(u64, u64)>,
) -> Result<(Profile, ProfileOut), String> {
    let mut p = Profile::default();
    let mut profile_named_a_type = false;
    if let Some(path) = &args.profile {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let f: ProfileFile = serde_json::from_str(&text)
            .map_err(|e| format!("{}: not a search profile: {e}", path.display()))?;
        // A range whose start is past its end holds nothing, and a search
        // for it found nothing, exit 3, as though there were nothing to
        // find.
        for (key, range) in [("txg", f.txg), ("size", f.size)] {
            if let Some([lo, hi]) = range {
                if lo > hi {
                    return Err(format!(
                        "{}: {key} [{lo}, {hi}]: the range is empty, its start is past its end",
                        path.display()
                    ));
                }
            }
        }
        p.volblocksize = f.volblocksize;
        p.levels = f.levels;
        p.txg = f.txg.map(|t| (t[0], t[1]));
        p.size = f.size.map(|s| (s[0], s[1]));
        if let Some(t) = f.dnode_type {
            p.dnode_type = dnode_type_code(&t)?;
            profile_named_a_type = true;
        }
    }
    // A sibling that still exists knows these better than memory does.
    // What it knows is how the lost volume was made, not how much of it
    // was written, and a dnode is measured by the second: its size here
    // is one block past the highest ever written, and the depth of its
    // tree is what that block needed. Taken as the sibling's exact size
    // and depth, the volume made like it — with a tail never written, as
    // a VM's disk has — failed the profile it was the reason for: 0.45
    // behind forty objects of other kinds, and gone with
    // `--strict-profile`. The size is the most it can be; the depth is
    // the lost volume's own, and is not taken.
    if let Some((bs, size)) = like {
        p.volblocksize = Some(bs);
        p.size = Some((0, size));
    }
    if let Some(bs) = args.volblocksize {
        p.volblocksize = Some(bs);
    }
    if let Some(l) = args.levels {
        p.levels = Some(l);
    }
    if let Some(t) = &args.txg {
        p.txg = Some(range_pair(t, "txg")?);
    }
    if let Some(s) = &args.size {
        p.size = Some(range_pair(s, "size")?);
    }
    // The command line wins, as for every other field: an explicit
    // `--dnode-type zvol` used to lose to a profile's `file`, being the
    // same word as the default. Without either, it is a volume that is
    // looked for — a profile that named no type searched every one.
    match &args.dnode_type {
        Some(t) => p.dnode_type = dnode_type_code(t)?,
        None if !profile_named_a_type => p.dnode_type = dnode_type_code("zvol")?,
        None => {}
    }
    // A value no dnode the scan keeps can have — `--levels 0`, a block
    // size of 0, type 0 — is the same slip as a range that is empty: it
    // searched, found nothing, and exited 3.
    if let Some(why) = p.matches_nothing() {
        return Err(format!("the profile can match nothing: {why}"));
    }
    let out = ProfileOut {
        dnode_type: p.dnode_type.map(object_type_name),
        volblocksize: p.volblocksize,
        levels: p.levels,
        txg: p.txg.map(|(a, b)| [a, b]),
        size: p.size.map(|(a, b)| [a, b]),
        strict: args.strict_profile,
    };
    Ok((p, out))
}

/// Run `scan`.
pub fn run(g: &Global, spec: &PoolSpec, opts: &Options) -> u8 {
    // From here a SIGINT ends the scan at the next chunk with the state
    // file saying where. One that comes while the members are still being
    // opened is acted on when the scan begins, at its first chunk; a
    // second is the default action, for a run that never gets there.
    let interrupt = zvol_common::interrupt_flag();
    // A surface scan is what a disk with defects survives least: a
    // block device is refused unless the operator allowed it (SPEC
    // N-10) — before it is opened, so not even its labels are read.
    if !spec.surface_scan_on_device {
        if let Some(dev) = spec
            .members()
            .ok()
            .into_iter()
            .flatten()
            .find(|p| zvol_common::evidence::Kind::of(p).is_device())
        {
            errln!(
                "zvolcarve: {}: a block device is not scanned (SPEC N-10): a surface scan is what a disk with defects survives least. \
                 Image it with a tool for failing media and scan the image; --surface-scan-on-device overrides.",
                dev.display()
            );
            return exit::REFUSED;
        }
    }
    let members = match open_members(spec) {
        Ok(m) => m,
        Err(code) => return zvol_common::end_early(g, "zvolcarve", spec, code),
    };
    // A carve does not need a pool to assemble — that is rather the
    // point — but when one does, its ashift and its reader are what make
    // the compressed pass and the tree walk possible.
    let pool = choose_pool(members.pools.clone(), spec.pool_guid.as_deref()).ok();

    // --like reads the numbers off a dataset that is still there.
    let like = match (&opts.profile.like, &pool) {
        (Some(name), Some(p)) => {
            let reader = PoolReader::new(p, members.devices()).with_base_offsets(&members.bases());
            match like_dataset(&reader, &members.scans, p, &members.roots, name) {
                Ok(v) => Some(v),
                Err(e) => {
                    errln!("zvolcarve: --like {name}: {e}");
                    return zvol_common::end_early(g, "zvolcarve", spec, exit::USAGE);
                }
            }
        }
        (Some(name), None) => {
            errln!("zvolcarve: --like {name}: no pool assembled from these members");
            return zvol_common::end_early(g, "zvolcarve", spec, exit::UNRECOVERABLE);
        }
        (None, _) => None,
    };

    let (mut profile, mut profile_out) = match build_profile(&opts.profile, like) {
        Ok(p) => p,
        Err(e) => {
            errln!("zvolcarve: {e}");
            return exit::USAGE;
        }
    };
    // A sample is a look at what is there, not a search for something:
    // it follows every type and filters nothing, because the point is
    // to see the shape of the disk before deciding what to ask for.
    if opts.sample.is_some() {
        profile = Profile::default();
        profile_out = ProfileOut::default();
    }
    let codecs: Vec<Codec> = if opts.compressed == "none" {
        Vec::new()
    } else {
        let mut v = Vec::new();
        for name in opts.compressed.split(',').map(str::trim) {
            match Codec::named(name) {
                Some(c) => v.push(c),
                None => {
                    errln!(
                        "zvolcarve: --compressed {name}: not a compression this build knows (lz4, lzjb, gzip, zstd, none)"
                    );
                    return exit::USAGE;
                }
            }
        }
        v
    };
    let compressed: Vec<String> = codecs.iter().map(|c| c.as_str().to_string()).collect();
    let range = match &opts.range {
        // Dnodes sit on 512-byte slots, and a start between two of them
        // put every slot of the range off by the difference: `--range
        // 1000-…` found nothing. The start is taken down to its slot.
        Some(s) => match byte_range(s) {
            Ok((a, b)) => Some((a / 512 * 512, b)),
            Err(e) => {
                errln!("zvolcarve: {e}");
                return exit::USAGE;
            }
        },
        None => None,
    };
    // A resume goes on with the range the scan was started with. One
    // given again may end elsewhere — a scan resumed to the end of a
    // range is how a long one is done in parts — but it starts where the
    // scan did, or the part between was never read and nothing said so.
    let range = if !opts.resume {
        range
    } else {
        let recorded = std::fs::read_to_string(opts.output.join(STATE))
            .ok()
            .and_then(|t| serde_json::from_str::<State>(&t).ok())
            .and_then(|s| s.range);
        match (range, recorded) {
            (None, Some([a, b])) => Some((a, b)),
            (Some((a, b)), recorded) => {
                let started = recorded.map_or(0, |[a, _]| a);
                if a != started {
                    errln!(
                        "zvolcarve: --resume --range {a}-{b}: the scan began at byte {started}; a resume goes on from where it got to, to the end of a range that starts there (scan into another directory for another range)"
                    );
                    return exit::USAGE;
                }
                Some((a, b))
            }
            (None, None) => None,
        }
    };
    // A range past the end of every member asks for nothing: it was
    // read as "0 bytes, nothing found" and exited 3, an answer about the
    // evidence to a question that was not about it.
    let largest = members
        .sources
        .iter()
        .flatten()
        .map(|s| s.size())
        .max()
        .unwrap_or(0);
    if let Some((a, _)) = range.filter(|(a, _)| *a >= largest) {
        errln!(
            "zvolcarve: --range starts at byte {a}, past the end of every member (the largest is {largest} bytes)"
        );
        return exit::USAGE;
    }

    // The workspace must never be the evidence — asked before anything
    // is created, so a workspace named after a member is refused rather
    // than failing later on some unrelated error.
    // ... and neither may anything written inside it: a member lying in
    // the workspace as `candidates.json` was replaced by the index.
    let mut reads = spec.reads();
    reads.extend(members.paths.iter().cloned());
    reads.extend(opts.profile.profile.iter().cloned());
    let guard = WriteGuard::new(g, &reads);
    for (what, path) in [
        ("-o", opts.output.clone()),
        ("to write", opts.output.join(INDEX)),
        ("to write", tmp_path(&opts.output.join(INDEX))),
        ("to write", opts.output.join(STATE)),
        ("to write", tmp_path(&opts.output.join(STATE))),
    ] {
        if let Err(code) = guard.refuse("zvolcarve", what, &path) {
            return zvol_common::end_early(g, "zvolcarve", spec, code);
        }
    }
    if let Err(e) = std::fs::create_dir_all(&opts.output) {
        errln!("zvolcarve: {}: {e}", opts.output.display());
        return zvol_common::end_early(g, "zvolcarve", spec, exit::USAGE);
    }

    // What a resume goes on from. A state or an index that is there and
    // cannot be read is refused: taken as nothing, the scan began again
    // from the first byte, said nothing, and wrote its own state over the
    // one that knew where the hours of work before had got to. One that
    // is not there at all is a scan that never began, and is said.
    let state_path = opts.output.join(STATE);
    let index_path = opts.output.join(INDEX);
    let unreadable = |path: &std::path::Path, why: String| {
        errln!(
            "zvolcarve: --resume: {}: {why}; it says where the scan got to, and is left as it is (scan into another directory to start over)",
            path.display()
        );
        exit::USAGE
    };
    // Without --resume the workspace is written anew. Over a scan that
    // did not finish that is hours of reading gone, and the place a
    // resume would have gone on from: a directory name used twice, or
    // --resume forgotten, threw both away without a word. Such a
    // workspace is left as it is. A finished scan is replaced, as an
    // image is by the next dump to the same file, and said to be.
    if !opts.resume {
        let unfinished = std::fs::read_to_string(&state_path)
            .ok()
            .and_then(|t| serde_json::from_str::<State>(&t).ok())
            .is_some_and(|s| !s.complete);
        let held = crate::model::load_index(&opts.output).ok();
        // A sample ends where it has enough, and is a look at the disk:
        // the scan it was a look for is what comes next.
        let sample = held.as_ref().is_some_and(|i| i.histograms.is_some());
        if unfinished && !sample {
            errln!(
                "zvolcarve: -o {}: it holds a scan that did not finish, and {} says where it got to; --resume goes on with it. To start over, scan into another directory or remove that file",
                opts.output.display(),
                state_path.display()
            );
            return exit::USAGE;
        }
        if let Some(i) = held.filter(|_| !g.quiet) {
            errln!(
                "zvolcarve: -o {}: the index of an earlier {} is there ({} candidate(s)); it is replaced",
                opts.output.display(),
                if sample { "sample" } else { "scan" },
                i.candidates.len()
            );
        }
    }
    let mut state_read = false;
    let previous: State = if !opts.resume {
        State::default()
    } else {
        match std::fs::read_to_string(&state_path) {
            Ok(t) => match serde_json::from_str(&t) {
                Ok(s) => {
                    state_read = true;
                    s
                }
                Err(e) => return unreadable(&state_path, format!("not a scan state: {e}")),
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if !g.quiet {
                    errln!(
                        "zvolcarve: --resume: no {} to go on from; scanning from the start",
                        state_path.display()
                    );
                }
                State::default()
            }
            Err(e) => return unreadable(&state_path, e.to_string()),
        }
    };
    // A state that parses is not yet one of this scan: of another
    // version, of fewer members than are given, or with a place past the
    // end of a member, it was taken as it stood — the member with no
    // entry read from byte 0, the one past its end not at all — and the
    // scan ended "complete".
    if state_read {
        if let Err(why) = state_fits(&previous, &members) {
            return unreadable(&state_path, why);
        }
    }

    // A resume adds to what the earlier run found; replacing the index
    // would throw away the part of the member that was already read.
    // With no state there is nothing to add to: the scan starts over,
    // as it says, and an index left there is replaced — added to, its
    // slots and bytes were counted twice.
    let earlier = if state_read && std::fs::symlink_metadata(&index_path).is_ok() {
        match crate::model::load_index(&opts.output) {
            Ok(i) => Some(i),
            Err(e) => {
                let shown = format!("{}: ", index_path.display());
                let why = e.strip_prefix(&shown).unwrap_or(&e).to_string();
                return unreadable(&index_path, why);
            }
        }
    } else if state_read && previous.reached.iter().any(|r| *r > 0) {
        // The state of a scan that had read something, and nothing of
        // what it found: gone on with, the part read before was in no
        // index, and the index said it was the whole.
        return unreadable(
            &state_path,
            format!("{} that goes with it is not there", index_path.display()),
        );
    } else {
        None
    };
    // And it is a resume of that scan, or nothing: resumed with another
    // pool's members it skipped as many of their bytes as the first run
    // had read of its own, and signed the index with the new pool's
    // name over the old one's candidates.
    if let Some(i) = &earlier {
        let guid = pool
            .as_ref()
            .map_or_else(|| "-".into(), |p| format!("{:#018x}", p.guid));
        let same_members = i.members.len() == members.paths.len()
            && i.members
                .iter()
                .zip(&members.paths)
                .all(|(a, b)| a == b || zvol_common::same_file(a, b));
        // The range may differ: a resume goes on from where each member
        // got to, to the end of the range it is given.
        // The pool's GUID, where the scan had one: begun before it was
        // known, through a layout without one, it is told by its members.
        let differs = if i.pool_guid != guid && i.pool_guid != zvol_common::NO_POOL_GUID {
            Some(format!("pool {} there, {guid} here", i.pool_guid))
        } else if !same_members {
            Some("other members, or the same in another order".into())
        } else if i.profile != profile_out {
            Some("another search profile".into())
        } else if let Some(there) = i.compressed.as_ref().filter(|c| **c != compressed) {
            // What is tried decides what is found: the second half of a
            // member read with other compressions than the first is the
            // index of no scan there is.
            let list = |l: &[String]| {
                if l.is_empty() {
                    "none".to_string()
                } else {
                    l.join(",")
                }
            };
            Some(format!(
                "--compressed {} there, {} here",
                list(there),
                list(&compressed)
            ))
        } else {
            None
        };
        if let Some(why) = differs {
            errln!(
                "zvolcarve: --resume: {} is a scan of something else ({why}); resume it as it was started, or scan into another directory",
                opts.output.display()
            );
            return exit::USAGE;
        }
    }
    // What the allocator has given out, read once: a candidate whose
    // space is free is a race worth running, and one whose space went
    // elsewhere is not (C-06).
    let space = pool.as_ref().and_then(|p| {
        let reader = PoolReader::new(p, members.devices()).with_base_offsets(&members.bases());
        // The newest TXG whose object set reads: a ring slot with
        // nothing behind it (a forged txg, a sync whose MOS never
        // reached the disk) is not where the allocator's state is.
        let mos = zfs_read::pool::uberblock_candidates(&members.scans, p)
            .into_iter()
            .find_map(|c| zfs_read::dsl::open_mos(&reader, &c.ub).ok())?;
        Some(zfs_read::spacemap::read(&reader, p, &mos))
    });
    if !g.quiet {
        for w in space.iter().flat_map(|s| &s.skipped) {
            errln!("zvolcarve: {w}");
        }
    }

    let mut candidates: Vec<Candidate> = earlier
        .as_ref()
        .map(|i| i.candidates.clone())
        .unwrap_or_default();
    let mut rejected: std::collections::BTreeMap<Reject, u64> = std::collections::BTreeMap::new();
    if let Some(i) = &earlier {
        for r in &i.rejected {
            if let Some(reason) = Reject::ALL.iter().find(|x| x.as_str() == r.reason) {
                *rejected.entry(*reason).or_insert(0) += r.count;
            }
        }
    }
    let mut datasets_met = earlier.as_ref().map_or(0, |i| i.datasets_met);
    let mut bytes_read = earlier.as_ref().map_or(0, |i| i.bytes_read);
    let mut unreadable = earlier.as_ref().map_or(0, |i| i.unreadable_bytes);
    let mut slots = earlier.as_ref().map_or(0, |i| i.slots_examined);
    let mut reached = vec![0u64; members.paths.len()];
    let mut counted = vec![0u64; members.paths.len()];
    let mut cuts: Vec<Option<[u64; 2]>> = vec![None; members.paths.len()];
    let mut complete = true;
    // C-09: the leaves of a mirror are copies of one another, and a
    // dnode met at the same place in two of them is one candidate. It
    // was listed — and walked — once per member.
    let groups = mirror_groups(pool.as_ref(), members.paths.len());
    let base_of = |i: usize| members.base_offsets.get(i).copied().unwrap_or(0);
    // Keyed by where in the vdev and what, and holding the member it was
    // first met on. The candidates an interrupted run already listed are
    // in it: a resume that met them again on the other side of the
    // mirror listed every one twice — 2644 candidates became 5288.
    let mut seen_in_mirror: std::collections::BTreeMap<(u64, u64, u64, String), usize> =
        std::collections::BTreeMap::new();
    // And with the copies folded into them: a resume that knew where a
    // candidate was and not where its copies were met each copy again
    // on the other side as a place of its own — a third copy, on the
    // other member, where a scan in one pass counts a duplicate.
    for c in &candidates {
        let print = print_of_listed(c);
        let places = std::iter::once((c.device, c.offset, c.slot))
            .chain(c.copies.iter().map(|k| (k.device, k.offset, k.slot)));
        for (device, offset, slot) in places {
            if let Some(g) = groups.get(device).copied().flatten() {
                seen_in_mirror
                    .entry((
                        g,
                        offset.saturating_sub(base_of(device)),
                        slot,
                        print.clone(),
                    ))
                    .or_insert(device);
            }
        }
    }
    let mut mirror_duplicates = earlier.as_ref().map_or(0, |i| i.mirror_duplicates);
    // And a dnode met again somewhere else, byte for byte: the pool
    // writes a block of dnodes two or three times over, and each copy
    // was a candidate of its own — the same volume twice in the list,
    // walked twice, 42 candidates for 21 states of three volumes. Keyed
    // by the dnode's bytes, holding the candidate it is: those an
    // interrupted run listed included, with the copies it had found.
    let mut ditto_copies = earlier.as_ref().map_or(0, |i| i.ditto_copies);
    let mut by_bytes: std::collections::HashMap<String, usize> = candidates
        .iter()
        .enumerate()
        .map(|(n, c)| (print_of_listed(c), n))
        .collect();
    // A member no label, uberblock or hint places is read from byte 0,
    // and a compressed block is looked for every 2^ashift bytes from
    // there: a vdev on a partition at sector 63 had none of its blocks
    // tried, and `--compressed lz4` found nothing — with no word, while
    // `zeropoint` found the start in a second. Its block pointers are
    // asked the same way here, and a start they agree on is used.
    let mut starts: Vec<u64> = (0..members.paths.len()).map(base_of).collect();
    let mut by_pointers: Vec<StartByPointers> = Vec::new();
    if spec.hints.is_none() && !codecs.is_empty() {
        for (i, src) in members.sources.iter().enumerate() {
            let placed = members
                .scans
                .get(i)
                .and_then(Option::as_ref)
                .is_none_or(|s| s.config_verified() || s.newest_txg().is_some());
            let Some(src) = src.as_ref().filter(|_| starts[i] == 0 && !placed) else {
                continue;
            };
            // A resume goes on with the start the scan it resumes found:
            // asked again, the pointers were looked for over the whole
            // member each time, gigabytes for a range of megabytes.
            if let Some(b) = earlier.as_ref().and_then(|e| {
                e.starts_by_pointers
                    .iter()
                    .find(|b| b.member == members.paths[i])
            }) {
                starts[i] = b.base;
                by_pointers.push(b.clone());
                continue;
            }
            match start_by_pointers(src, i, &codecs, range, &interrupt) {
                Start::At(b) if b.base != 0 => {
                    errln!(
                        "zvolcarve: {}: no label says where the vdev starts; its block pointers put it at byte {} ({} of {} probes agree, as `zvolcarve zeropoint` would say), and compressed blocks are looked for from there. Reading a candidate needs the same base in --hints",
                        members.paths[i].display(),
                        b.base,
                        b.confirmed,
                        b.tried
                    );
                    starts[i] = b.base;
                    by_pointers.push(StartByPointers {
                        member: members.paths[i].clone(),
                        base: b.base,
                        confirmed: b.confirmed,
                        tried: b.tried,
                    });
                }
                // Byte 0, which is what was assumed, or no pointer to ask.
                Start::At(_) | Start::Unasked => {}
                // Pointers there are, and they do not agree on a start:
                // said, since what follows depends on it. It was thrown
                // away without a word, and the scan ended 0 with a list
                // of almost nothing.
                Start::Unsettled(seen) => {
                    let step = 1u64 << crate::member_ashift(pool.as_ref(), i);
                    errln!(
                        "zvolcarve: {}: no label says where the vdev starts, and its block pointers do not settle it ({seen}); `zvolcarve zeropoint` lists the candidates, and --hints takes the base. {}",
                        members.paths[i].display(),
                        if step == 512 {
                            "Compressed blocks are looked for at every sector, so none is missed for it".to_string()
                        } else {
                            format!("Compressed blocks are looked for every {step} bytes from byte 0: those of a vdev that starts elsewhere are missed")
                        }
                    );
                }
            }
        }
    }

    // What the dataset dnodes met on each member lead to, those an
    // earlier run met with them (C-11): a resume reads on from where
    // that run stopped, and named its candidates by the datasets it met
    // itself — a candidate whose dataset lay before that point had no
    // dataset, and no name, where a scan in one pass gives it both.
    let mut owners_met: Vec<Vec<Owner>> = (0..members.paths.len())
        .map(|i| previous.owners.get(i).cloned().unwrap_or_default())
        .collect();
    for (i, src) in members.sources.iter().enumerate() {
        let Some(src) = src else {
            continue;
        };
        let from = previous.reached.get(i).copied().unwrap_or(0);
        let count_from = previous.counted.get(i).copied().unwrap_or(0).max(from);
        let cut_before = previous.cut.get(i).copied().flatten();
        counted[i] = count_from;
        cuts[i] = cut_before;
        // Interrupted on an earlier member: this one keeps what an
        // earlier run reached, and the state says the scan is not done.
        if interrupt.load(Ordering::Relaxed) {
            reached[i] = from;
            complete = false;
            continue;
        }
        let member_range = match (range, from) {
            (Some((a, b)), f) => Some((a.max(f), b)),
            (None, 0) => None,
            (None, f) => Some((f, src.size())),
        };
        if let Some((a, _)) = range.filter(|(a, _)| *a >= src.size()) {
            errln!(
                "zvolcarve: {}: --range starts at byte {a}, past its end ({} bytes); not scanned",
                members.paths[i].display(),
                src.size()
            );
            reached[i] = from;
            continue;
        }
        if !g.quiet {
            errln!(
                "zvolcarve: scanning {} ({} bytes){}",
                members.paths[i].display(),
                src.size(),
                member_range.map_or(String::new(), |(a, b)| format!(" from {a} to {b}"))
            );
        }
        let scan = match scan_member(
            src,
            i,
            crate::member_ashift(pool.as_ref(), i),
            &ScanOptions {
                profile: profile.clone(),
                strict_profile: opts.profile.strict_profile,
                range: member_range,
                codecs: codecs.clone(),
                max_hits: opts.sample.unwrap_or(opts.max_hits),
                stop: Some(interrupt.clone()),
                vdev_start: starts[i],
                count_from,
                ..ScanOptions::default()
            },
        ) {
            Ok(mut s) => {
                // In the order they lie on the member, so that where a
                // walk is cut short divides the walked from the rest.
                s.hits.sort_by_key(|h| (h.offset, h.slot));
                s
            }
            Err(e) => {
                errln!("zvolcarve: {}: {e}", members.paths[i].display());
                return zvol_common::end_early(g, "zvolcarve", spec, exit::EVIDENCE);
            }
        };
        bytes_read += scan.bytes_read;
        unreadable += scan.unreadable_bytes;
        datasets_met += scan
            .datasets
            .iter()
            .filter(|d| d.offset >= count_from)
            .count();
        slots += scan.slots_examined;
        reached[i] = scan.resume_at;
        counted[i] = count_from.max(scan.resume_at);
        cuts[i] = None;
        if scan.stopped_early {
            complete = false;
        }
        for (r, n) in &scan.counts.0 {
            *rejected.entry(*r).or_insert(0) += n;
        }
        // Walking a candidate's tree needs a pool to read through. Where
        // none assembled, the candidates are still recorded — the scan
        // is the part that could only be done here.
        let reader = pool.as_ref().map(|p| crate::primed_reader(p, &members));
        // Which dataset each data object belonged to, worked out once per
        // member: asked of every candidate in turn, it read every dataset's
        // object set again for each — thousands of candidates by hundreds
        // of datasets on a ztest pool of 192 MiB, ten minutes of lz4, and
        // no signal heard.
        let (met, not_asked_from) = reader
            .as_ref()
            .map(|r| dataset_owners(r, &scan.datasets, &interrupt))
            .unwrap_or((Vec::new(), None));
        // In the order they were met, each once: a resume reads again
        // from the first candidate it did not walk.
        let mut known: std::collections::BTreeSet<Owner> = owners_met[i].iter().cloned().collect();
        for owner in met {
            if known.insert(owner.clone()) {
                owners_met[i].push(owner);
            }
        }
        let owners = &owners_met[i];
        // A signal that comes while the candidates are being walked
        // leaves the rest of them for the resume: listed as they were,
        // each was a candidate with nothing walked, scored as nothing,
        // and a resume — which starts past them — never looked again.
        let mut cut_at: Option<[u64; 2]> = None;
        // The limit was met in the chunk the scan stopped after: the
        // first `limit` hits past what an earlier run listed are this
        // run's, and a resume goes on from the one after them. The scan
        // used to stop inside the chunk, and its resume — from the
        // chunk's start — met the same hits, reached the same limit, and
        // never got further; the run ended 6 and said nothing.
        let limit = opts.sample.unwrap_or(opts.max_hits);
        let mut limited_at: Option<[u64; 2]> = None;
        if scan.capped {
            let listed = |h: &&zfs_read::carve::Hit| {
                cut_before.is_some_and(|[o, s]| (h.offset, h.slot) < (o, s))
            };
            limited_at = scan
                .hits
                .iter()
                .filter(|h| !listed(h))
                .nth(limit)
                .map(|h| [h.offset, h.slot]);
            if limited_at.is_some() || scan.stopped_early {
                let by = limited_at.map_or(scan.resume_at, |[o, _]| o);
                if opts.sample.is_some() {
                    if !g.quiet {
                        errln!(
                            "zvolcarve: {}: a sample of the first {limit} hit(s), to byte {by}",
                            members.paths[i].display()
                        );
                    }
                } else {
                    errln!(
                        "zvolcarve: {}: {limit} hit(s), the --max-hits limit, by byte {by}; the rest of it was not scanned, and --resume continues there (exit 6)",
                        members.paths[i].display()
                    );
                }
            }
        }
        for hit in &scan.hits {
            if limited_at.is_some_and(|[o, s]| (hit.offset, hit.slot) >= (o, s)) {
                break;
            }
            // Before where an earlier run's walk was cut: listed by it.
            if cut_before.is_some_and(|[o, s]| (hit.offset, hit.slot) < (o, s)) {
                continue;
            }
            if interrupt.load(Ordering::Relaxed) {
                cut_at = Some([hit.offset, hit.slot]);
                break;
            }
            let bytes = dnode_bytes(&hit.dnode);
            let print = print_of(&bytes);
            if let Some(g) = groups[i] {
                let key = (
                    g,
                    hit.offset.saturating_sub(base_of(i)),
                    hit.slot,
                    print.clone(),
                );
                match seen_in_mirror.get(&key) {
                    // The other side of the mirror: one candidate.
                    Some(&first) if first != i => {
                        mirror_duplicates += 1;
                        continue;
                    }
                    // This member, read again by a resume: the earlier
                    // listing stands.
                    Some(_) => continue,
                    None => {
                        seen_in_mirror.insert(key, i);
                    }
                }
            }
            let named = name_from_datasets(owners, hit);
            if let Some(&first) = by_bytes.get(&print) {
                let c = &mut candidates[first];
                let here = (hit.device, hit.offset, hit.slot);
                let known = (c.device, c.offset, c.slot) == here
                    || c.copies
                        .iter()
                        .any(|k| (k.device, k.offset, k.slot) == here);
                // Read again by a resume: listed already, as the
                // candidate or as one of its copies.
                if known {
                    continue;
                }
                c.copies.push(crate::model::CopyOut {
                    device: hit.device,
                    path: members.paths[hit.device].clone(),
                    offset: hit.offset,
                    slot: hit.slot,
                    found: hit.found.as_str().to_string(),
                });
                // The dataset that points at this copy, where none was
                // met for the first.
                if c.dataset_guid.is_none() {
                    if let Some((g, t)) = named {
                        c.dataset_guid = Some(format!("{g:#018x}"));
                        c.dataset_creation_txg = Some(t);
                    }
                }
                ditto_copies += 1;
                continue;
            }
            let assessed = reader.as_ref().map(|r| {
                let obj = ObjectReader::new(r, hit.dnode.clone(), Endian::Little);
                assess_against(
                    &obj,
                    if opts.full_assess { 0 } else { 256 },
                    space.as_ref(),
                    Some(interrupt.as_ref()),
                )
            });
            if interrupt.load(Ordering::Relaxed) {
                // Its walk was cut short: not a verdict on it.
                cut_at = Some([hit.offset, hit.slot]);
                if let Some(g) = groups[i] {
                    seen_in_mirror.remove(&(
                        g,
                        hit.offset.saturating_sub(base_of(i)),
                        hit.slot,
                        print,
                    ));
                }
                break;
            }
            // C-12: what is inside usually says how large the volume was
            // made, which the dnode cannot. Once a signal has come the
            // rest of the candidates are recorded as they are, at once.
            let contents = reader
                .as_ref()
                .filter(|_| !interrupt.load(Ordering::Relaxed))
                .map(|r| {
                    let obj = ObjectReader::new(r, hit.dnode.clone(), Endian::Little);
                    contents_of(&obj)
                })
                .unwrap_or_default();
            let id = format!("c{:04}", candidates.len() + 1);
            by_bytes.insert(print, candidates.len());
            candidates.push(Candidate {
                id,
                device: hit.device,
                path: members.paths[hit.device].clone(),
                offset: hit.offset,
                slot: hit.slot,
                found: hit.found.as_str().to_string(),
                dnode_type: hit.dnode.type_name(),
                dnode_type_code: hit.dnode.object_type,
                volblocksize: hit.dnode.datablksz(),
                levels: hit.dnode.nlevels,
                maxblkid: hit.dnode.maxblkid,
                implied_size: Profile::implied_size(&hit.dnode),
                birth: Profile::birth(&hit.dnode),
                score: rank(hit, assessed.as_ref()),
                profile_misses: hit.misses.iter().map(|m| m.as_str().to_string()).collect(),
                assessment: assessed.map(|a| AssessmentOut {
                    blocks_total: a.blocks_total,
                    blocks_verified: a.blocks_verified,
                    blocks_holes: a.blocks_holes,
                    blocks_failed: a.blocks_failed,
                    birth: a.birth.map(|(x, y)| [x, y]),
                    sampled: a.sampled,
                    blocks_allocated: a.blocks_allocated,
                    blocks_free: a.blocks_free,
                    blocks_unknown: a.blocks_unknown,
                    agreement: a.agreement(),
                }),
                contents,
                dataset_guid: named.map(|(g, _)| format!("{g:#018x}")),
                dataset_creation_txg: named.map(|(_, t)| t),
                dataset_name: None,
                dataset_volsize: None,
                dataset_last_txg: None,
                dnode_hex: to_hex(&bytes),
                copies: Vec::new(),
            });
        }
        if let Some([at, slot]) = cut_at.or(limited_at) {
            reached[i] = reached[i].min(at / 512 * 512);
            cuts[i] = Some([at, slot]);
            complete = false;
        }
        // A signal came while the datasets were being asked: those not
        // asked are on the part of the member this run read, and a
        // resume that went on past them would not meet them again. It
        // reads on from the first of them — nothing there is listed or
        // counted twice — and asks them.
        if let Some(at) = not_asked_from {
            reached[i] = reached[i].min(at / 512 * 512);
            cuts[i] = cuts[i].or(cut_before);
            complete = false;
        }
    }

    // A resumed scan re-reads the chunk it stopped inside, so the same
    // candidate can be met twice. It is one candidate.
    candidates.sort_by_key(|c| (c.device, c.offset, c.slot));
    candidates.dedup_by(|a, b| (a.device, a.offset, a.slot) == (b.device, b.offset, b.slot));
    // Best first, and by id where they tie, so two runs read the same.
    candidates.sort_by(|a, b| {
        b.score
            .partial_cmp(&a.score)
            .unwrap_or(std::cmp::Ordering::Equal)
            // And by where it was found where they tie: the order it was
            // found in is not the same for a scan done in one pass and
            // one resumed, and the ids were not either.
            .then((a.device, a.offset, a.slot).cmp(&(b.device, b.offset, b.slot)))
    });
    for (n, c) in candidates.iter_mut().enumerate() {
        c.id = format!("c{:04}", n + 1);
    }

    let histograms = opts.sample.map(|_| histograms_of(&candidates));

    let mut by_reason: Vec<Rejection> = rejected
        .iter()
        .map(|(r, n)| Rejection {
            reason: r.as_str().to_string(),
            count: *n,
            profile: r.is_profile(),
        })
        .collect();
    by_reason.sort_by(|a, b| b.count.cmp(&a.count).then(a.reason.cmp(&b.reason)));

    let index = Index {
        index_version: INDEX_VERSION,
        pool: pool.as_ref().map_or_else(|| "-".into(), |p| p.name.clone()),
        pool_guid: pool
            .as_ref()
            .map_or_else(|| "-".into(), |p| format!("{:#018x}", p.guid)),
        members: members.paths.clone(),
        profile: profile_out,
        compressed: Some(compressed),
        rejected_by_profile: by_reason
            .iter()
            .filter(|r| r.profile)
            .map(|r| r.count)
            .sum(),
        rejected: by_reason,
        bytes_read,
        unreadable_bytes: unreadable,
        mirror_duplicates,
        ditto_copies,
        slots_examined: slots,
        datasets_met,
        space: space.as_ref().map(|s| SpaceOut {
            vdevs_read: s.trustworthy(),
            allocated_bytes: s.vdevs.values().map(|v| v.allocated.bytes()).sum(),
            skipped: s.skipped.clone(),
            may_lag: s.may_lag,
        }),
        histograms,
        starts_by_pointers: by_pointers,
        progress: Some(Progress {
            complete,
            range: range.map(|(a, b)| [a, b]),
            reached: reached.clone(),
            member_bytes: members
                .sources
                .iter()
                .map(|s| s.as_ref().map_or(0, |s| s.size()))
                .collect(),
        }),
        candidates,
    };

    // The index as one value is several times the index, and it is
    // only the evidence record and `-f json` that take it as one: a run
    // with neither holds no second copy. A scan of a pool in use — a
    // candidate for every file it ever held — was most of a gigabyte
    // for every forty thousand of them.
    let json = if g.evidence_log.is_some() || matches!(g.format, Format::Json) {
        serde_json::to_value(&index).expect("serialisable")
    } else {
        serde_json::Value::Null
    };
    let index_path = opts.output.join(INDEX);
    // Whole or not at all, both of them, and the end of the run on the
    // record when it is not: a disk that filled up left half an index
    // over the one an earlier scan had made, and a scan of hours with
    // nothing in the evidence log.
    let unwritten = |path: &std::path::Path, e: std::io::Error| {
        errln!("zvolcarve: {}: {e}", path.display());
        zvol_common::end_run(
            g,
            "zvolcarve",
            &json,
            exit::USAGE,
            &members.inputs(),
            Vec::new(),
            &members.ledger,
        )
    };
    // Written as it is made: the text of it whole, beside the index it
    // is the text of, was the index held twice.
    let written = zvol_common::resume::replace_with(&index_path, |file| {
        serde_json::to_writer_pretty(&mut *file, &index)?;
        file.write_all(b"\n")
    });
    if let Err(e) = written {
        return unwritten(&index_path, e);
    }
    if interrupt.load(Ordering::Relaxed) {
        errln!(
            "zvolcarve: interrupted; the state file says where each member's scan stopped, --resume continues there (exit 6)"
        );
    }
    let state_path = opts.output.join(STATE);
    let state = State {
        index_version: INDEX_VERSION,
        reached,
        complete,
        range: range.map(|(a, b)| [a, b]),
        counted,
        cut: if cuts.iter().any(Option::is_some) {
            cuts
        } else {
            Vec::new()
        },
        // Nothing is named after a scan that is done.
        owners: if complete || owners_met.iter().all(Vec::is_empty) {
            Vec::new()
        } else {
            owners_met
        },
    };
    let text = serde_json::to_string_pretty(&state).expect("serialisable") + "\n";
    if let Err(e) = replace(&state_path, text.as_bytes()) {
        return unwritten(&state_path, e);
    }

    match g.format {
        Format::Json => {
            zvol_common::stream::json(&serde_json::to_string_pretty(&json).expect("serialisable"))
        }
        Format::Text => crate::list::print(
            &index,
            &crate::roots::Names::load_or_say(&opts.output),
            g.verbose > 0,
        ),
    }
    // Exit 6: a scan that stopped early left a state file to go on
    // from (COMPANIONS §1.2). Exit 4: it went to the end, but not over
    // every byte — what lay in the unreadable ones was not searched.
    // Exit 3: nothing found, as the manual has always said; a scan that
    // turned up no candidate exited 0.
    // A sample that reached its size did what it was asked: it is a
    // look at the disk, not a search left half done.
    let sampled = opts.sample.is_some() && !interrupt.load(Ordering::Relaxed);
    let code = if !complete && !sampled {
        exit::INTERRUPTED
    } else if index.candidates.is_empty() {
        exit::UNRECOVERABLE
    } else if unreadable > 0 {
        exit::PARTIAL
    } else {
        0
    };
    // The code it says is the code it exits with: "(exit 4)" was said
    // over a run that found nothing and exited 3.
    if unreadable > 0 {
        errln!(
            "zvolcarve: {unreadable} byte(s) could not be read and were not searched; a candidate there is missed (exit {code})"
        );
    }
    let written = [index_path, state_path]
        .iter()
        .filter_map(|p| FileRef::hashed(p).ok())
        .collect();
    // A device refused a read: every incident on stderr, and the stop —
    // when one stopped the run — as the exit code (SPEC F-33, N-10).
    // A member that did not open is said, and so is the code: the run
    // is of the members that did, as `zvolrescue` says it (exit 2); it
    // ended 0.
    let code = if code == 0 && members.any_failed() {
        exit::EVIDENCE
    } else {
        code
    };
    let code = zvol_common::report_medium(&members.ledger).unwrap_or(code);
    g.log_evidence_with_incidents(
        "zvolcarve",
        &json,
        code,
        &members.inputs(),
        written,
        &members.ledger.incidents(),
    )
}

/// Whether a state that parsed is the state of a scan of these members
/// by this build, or why not.
fn state_fits(state: &State, members: &zvol_common::members::Members) -> Result<(), String> {
    if state.index_version != INDEX_VERSION {
        return Err(format!(
            "state version {}; this build reads version {INDEX_VERSION}",
            state.index_version
        ));
    }
    let n = members.paths.len();
    for (what, len) in [
        ("reached", Some(state.reached.len())),
        (
            "counted",
            (!state.counted.is_empty()).then_some(state.counted.len()),
        ),
        ("cut", (!state.cut.is_empty()).then_some(state.cut.len())),
    ] {
        if let Some(len) = len.filter(|l| *l != n) {
            return Err(format!(
                "its `{what}` is of {len} member(s), and {n} are given"
            ));
        }
    }
    if let Some([a, b]) = state.range {
        if a >= b {
            return Err(format!("its range, {a}-{b}, is empty"));
        }
    }
    for (i, src) in members.sources.iter().enumerate() {
        let Some(size) = src.as_ref().map(|s| s.size()) else {
            continue;
        };
        let places = [
            ("reached", state.reached.get(i).copied()),
            ("counted", state.counted.get(i).copied()),
            (
                "cut",
                state
                    .cut
                    .get(i)
                    .copied()
                    .flatten()
                    .map(|[offset, _]| offset),
            ),
        ];
        for (what, at) in places {
            if let Some(at) = at.filter(|at| *at > size) {
                return Err(format!(
                    "its `{what}` puts the scan of {} at byte {at}, past its end ({size} bytes)",
                    members.paths[i].display()
                ));
            }
        }
    }
    Ok(())
}

/// The dnode's own bytes, as the index stores them.
/// What stands for a dnode's bytes where two are asked whether they are
/// the same: their SHA-256.
///
/// A dnode is met in every copy of its block and on every side of a
/// mirror, and each place it was met is remembered, so that a resume
/// lists none of them twice. Remembered by the bytes themselves — in
/// hex, a kilobyte for a plain dnode and thirty for a large one — that
/// was a third of what a scan held.
fn print_of(bytes: &[u8]) -> String {
    zvol_common::evidence::sha256_hex(bytes)
}

/// [`print_of`] the dnode of a candidate an earlier run listed. A
/// record whose dnode is not hex is the dnode of nothing met here.
fn print_of_listed(c: &Candidate) -> String {
    match c.dnode_bytes() {
        Ok(bytes) => print_of(&bytes),
        Err(_) => format!("not a dnode: {}", c.dnode_hex),
    }
}

fn dnode_bytes(d: &DnodePhys) -> Vec<u8> {
    zfs_ondisk::dmu::encode::DnodeSpec {
        object_type: d.object_type,
        indblkshift: d.indblkshift,
        nlevels: d.nlevels,
        datablksz: d.datablksz(),
        maxblkid: d.maxblkid,
        blkptrs: d.blkptr.iter().map(|b| *b.raw()).collect(),
        bonus_type: d.bonus_type,
        bonus: d.bonus.clone(),
        spill: d.spill.as_ref().map(|s| *s.raw()),
        extra_slots: d.extra_slots,
    }
    .build()
}

/// `volblocksize` and `volsize` of a volume the pool still has, for
/// `--like` (C-17).
///
/// Newest transaction group first, and the first one that has the
/// dataset wins. A sibling that was itself destroyed a moment ago is
/// still a far better source for these numbers than the operator's
/// memory, and refusing to look one transaction group back would throw
/// that away for nothing.
fn like_dataset(
    reader: &PoolReader<'_>,
    scans: &[Option<zfs_read::vdev::DeviceScan>],
    pool: &zfs_read::pool::PoolAssembly,
    roots: &[zfs_read::pool::CarvedRoot],
    name: &str,
) -> Result<(u64, u64), String> {
    // With the pool checkpoint: a sibling destroyed since is whole
    // there. And with the headers `--roots` gave, which name the
    // sibling where no uberblock is left to (SPEC F-64).
    let candidates = zfs_read::dsl::txg_candidates(reader, scans, pool, roots);
    if candidates.is_empty() {
        return Err("no verified uberblock".into());
    }
    let mut looked = 0;
    for c in &candidates {
        let Ok(mos) = zfs_read::dsl::open_mos_at(reader, c) else {
            continue;
        };
        let Ok(tree) = zfs_read::dsl::walk(&mos, &pool.name) else {
            continue;
        };
        looked += 1;
        let Some(ds) = tree.datasets.iter().find(|d| d.name == name) else {
            continue;
        };
        // A filesystem has neither number: it was "I/O error: … data
        // object is free", as though the pool had failed to read.
        if let Some(kind) = ds.kind.filter(|k| *k != zfs_ondisk::dmu::ObjsetType::Zvol) {
            return Err(format!(
                "it is {}, not a volume: a volume's block size and size are what are taken",
                kind.described()
            ));
        }
        let said = |e: zfs_read::zio::ReadError| match e {
            zfs_read::zio::ReadError::Io(m) => m,
            e => e.to_string(),
        };
        let (volsize, volblocksize) = zfs_read::zvol::volume_facts(reader, ds).map_err(said)?;
        return Ok((volblocksize, volsize));
    }
    Err(format!(
        "no such dataset in any of the {looked} readable transaction group(s)"
    ))
}

/// What the sampled hits look like (C-19).
///
/// A carve on a pool that has lived for years meets far more metadata
/// than belongs to what is being looked for, and the operator often
/// does not know the block size or tree depth of the thing they lost.
/// These are the numbers actually on the disk, so a profile can be
/// picked from them instead of from memory.
fn histograms_of(candidates: &[Candidate]) -> Histograms {
    fn bars<T: Ord + std::fmt::Display>(values: impl Iterator<Item = T>) -> Vec<Bucket> {
        let mut counts: BTreeMap<T, u64> = BTreeMap::new();
        for v in values {
            *counts.entry(v).or_insert(0) += 1;
        }
        let mut out: Vec<Bucket> = counts
            .into_iter()
            .map(|(v, n)| Bucket {
                value: v.to_string(),
                count: n,
            })
            .collect();
        // Most common first, then by name, so two runs read the same.
        out.sort_by(|a, b| b.count.cmp(&a.count).then(a.value.cmp(&b.value)));
        out
    }
    Histograms {
        sampled: candidates.len(),
        dnode_type: bars(candidates.iter().map(|c| c.dnode_type.clone())),
        volblocksize: bars(candidates.iter().map(|c| c.volblocksize)),
        levels: bars(candidates.iter().map(|c| c.levels)),
        // Thousands: a pool's transaction groups run to millions, and a
        // bar per group would be a list, not a histogram.
        txg: bars(candidates.iter().map(|c| {
            let base = c.birth / 1000 * 1000;
            format!("{base}..{}", base + 999)
        })),
    }
}

/// The data object of each dataset dnode the scan met, by the first DVA
/// of its first block, with the dataset's GUID and creation TXG: what
/// [`name_from_datasets`] matches a candidate against. A dataset's bonus
/// points at its object set, and the object set's `ZVOL_OBJ` is the data
/// of a volume. Read once per member, and not past a signal: with what
/// was found comes where on the member the first dataset not asked is,
/// when a signal left any.
fn dataset_owners(
    reader: &PoolReader<'_>,
    datasets: &[zfs_read::carve::Hit],
    interrupt: &std::sync::atomic::AtomicBool,
) -> (Vec<Owner>, Option<u64>) {
    let mut out = Vec::new();
    for (n, ds) in datasets.iter().enumerate() {
        if interrupt.load(Ordering::Relaxed) {
            return (out, datasets[n..].iter().map(|d| d.offset).min());
        }
        let Ok(phys) = zfs_ondisk::dsl::DslDatasetPhys::parse(&ds.dnode.bonus, Endian::Little)
        else {
            continue;
        };
        if phys.bp.is_hole() {
            continue;
        }
        let Ok(block) = reader.read_block(&phys.bp, false) else {
            continue;
        };
        let Ok(os) = zfs_ondisk::dmu::ObjsetPhys::parse(&block.data, phys.bp.endian) else {
            continue;
        };
        let objs = zfs_read::dmu::DnodeArray::new(reader, os.meta_dnode, phys.bp.endian);
        let Ok(data) = objs.get(zfs_read::dsl::ZVOL_OBJ) else {
            continue;
        };
        let Some(theirs) = data.blkptr.iter().find(|b| !b.is_hole()) else {
            continue;
        };
        let at = theirs.dva[0];
        out.push(Owner {
            vdev: at.vdev,
            offset: at.offset,
            asize: at.asize,
            gang: at.gang,
            guid: phys.guid,
            creation_txg: phys.creation_txg,
        });
    }
    (out, None)
}

/// The dataset whose objset still points at this candidate (C-11).
///
/// A carved dnode carries no name: names live in the DSL directory
/// chain in the MOS, which is what a carve cannot reach. What can be
/// reached is a dataset dnode the scan happened to meet — its bonus
/// points at an objset, and if that objset's data object is this one,
/// the candidate belonged to that dataset. The GUID and creation
/// transaction group are enough to match it against a timeline. A head
/// dataset and its snapshots can all point at the same objset on a pool
/// this small; the newest is the one worth reporting, the first met of
/// those as new.
fn name_from_datasets(owners: &[Owner], candidate: &zfs_read::carve::Hit) -> Option<(u64, u64)> {
    let want = candidate.dnode.blkptr.iter().find(|b| !b.is_hole())?.dva[0];
    owners
        .iter()
        .filter(|o| {
            (o.vdev, o.offset, o.asize, o.gang) == (want.vdev, want.offset, want.asize, want.gang)
        })
        .fold(None, |best: Option<(u64, u64)>, o| match best {
            Some((_, t)) if t >= o.creation_txg => best,
            _ => Some((o.guid, o.creation_txg)),
        })
}

/// What a candidate's own bytes say it holds (C-12).
///
/// The reads go through the pool like any other, so a block that does
/// not verify is not offered as a signature. Nothing here is trusted:
/// it bounds a guess about the size, and `dump` still verifies every
/// block it writes.
fn contents_of(obj: &ObjectReader<'_, '_>) -> Vec<ContentsOut> {
    // Each block once. The formats asked about keep what says so within
    // a few sectors of each other, and every one of the dozen reads
    // fetched its block again, verified it again and decompressed it
    // again: a block of 128 KiB a dozen times over for every candidate,
    // which was half of what a scan of a pool in use took.
    let held: RefCell<BTreeMap<u64, Option<Vec<u8>>>> = RefCell::new(BTreeMap::new());
    let bs = obj.dnode().datablksz();
    let read = |at: u64, len: usize| -> Option<Vec<u8>> {
        let end = at.checked_add(len as u64).filter(|_| bs != 0)?;
        let mut out = Vec::with_capacity(len);
        let mut pos = at;
        while pos < end {
            let blkid = pos / bs;
            let within = (pos % bs) as usize;
            let take = (bs - within as u64).min(end - pos) as usize;
            let mut held = held.borrow_mut();
            let block = held
                .entry(blkid)
                .or_insert_with(|| obj.read_blkid(blkid).ok())
                .as_ref()?;
            out.extend_from_slice(block.get(within..within + take)?);
            pos += take as u64;
        }
        Some(out)
    };
    zfs_ondisk::signature::identify(&read)
        .into_iter()
        .map(|f| ContentsOut {
            kind: f.kind.as_str().to_string(),
            at: f.at,
            size: f.size,
            label: f.label,
        })
        .collect()
}

/// What a member's block pointers say of where its vdev starts.
enum Start {
    /// They agree on this base.
    At(zfs_read::pointers::Base),
    /// There was none to ask, or too few agreed anywhere to say.
    Unasked,
    /// They agree on none: the bases they were closest to, for the
    /// operator.
    Unsettled(String),
}

/// Where a member's vdev starts by its own block pointers (SPEC F-63),
/// as `zvolcarve zeropoint` finds it: every sector tried, a few
/// thousand pointers read, and each candidate start tested by whether
/// the blocks they name hash right there. Only a start the probes agree
/// on — enough of them, and twice as many as on any other that has
/// agreements of its own: a base one metaslab on reads the second copy
/// of every block that has one, and those are the first base's.
fn start_by_pointers(
    src: &dyn BlockSource,
    device: usize,
    codecs: &[Codec],
    range: Option<(u64, u64)>,
    stop: &std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> Start {
    // Within the range the scan was asked for: the probes are looked for
    // where the candidates will be, and a scan of 4 MiB read the whole
    // member — 3.4 GB — to find them.
    let scan = scan_member(
        src,
        device,
        9,
        &ScanOptions {
            codecs: codecs.to_vec(),
            max_hits: 4096,
            range,
            stop: Some(stop.clone()),
            ..ScanOptions::default()
        },
    );
    let Ok(scan) = scan else {
        return Start::Unasked;
    };
    let probes = zfs_read::pointers::anchors(&scan);
    let Ok(found) =
        zfs_read::pointers::search(src, &probes, &zfs_read::pointers::Options::default())
    else {
        return Start::Unasked;
    };
    // A base one or two probes agree at is what chance gives, and the
    // members of a raidz have nothing else: a DVA there is no offset on
    // a member. Not a contest worth a word.
    if found
        .first()
        .is_none_or(|b| b.confirmed < zfs_read::pointers::ENOUGH)
    {
        return Start::Unasked;
    }
    match zfs_read::pointers::settled(src, &found, &probes) {
        Some(b) => Start::At(b),
        None => Start::Unsettled(
            found
                .iter()
                .take(3)
                .map(|b| format!("byte {}: {} of {} probes", b.base, b.confirmed, b.tried))
                .collect::<Vec<_>>()
                .join("; "),
        ),
    }
}
