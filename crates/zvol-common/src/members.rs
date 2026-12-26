//! Opening the members of a POOLSPEC, with every recovery path the tool
//! has for labels that are not where they should be.
//!
//! One place decides how a member is found: labels at offset 0, a
//! partition table, the zero point an uberblock confirms (SPEC F-61), a
//! member asserted into a leaf its siblings name (F-62), or a layout
//! given by hand (F-65, F-66). Every binary opens members through here,
//! so a companion cannot end up reading a pool differently from the tool
//! that found it.

use std::path::PathBuf;

use zfs_read::bind::{bind_by_reading, Verdict};
use zfs_read::dsl::gone_tops_of;
use zfs_read::hints::{group_at, ordered_groups, search_order, LayoutHints};
use zfs_read::pool::{assemble, Candidate, CarvedRoot, PoolAssembly};
use zfs_read::vdev::DeviceScan;
use zfs_read::zeropoint::scan_with_recovered_base_opts;
use zfs_read::zio::PoolReader;
use zvolrescue_io::medium::Ledger;
use zvolrescue_io::{BlockSource, FileSource};

use crate::{evidence, exit, hints, PoolSpec};

/// The members of a POOLSPEC after opening and scanning.
pub struct Members {
    /// Open sources, kept alive for reading (`None` where opening failed).
    pub sources: Vec<Option<FileSource>>,
    /// Scan results in the same order.
    pub scans: Vec<Option<DeviceScan>>,
    /// Pools assembled from the scans.
    pub pools: Vec<PoolAssembly>,
    /// Member paths in the same order.
    pub paths: Vec<PathBuf>,
    /// Where each member's vdev begins, indexed like the scans.
    pub base_offsets: Vec<u64>,
    /// Files read besides the members: the imagers' maps (SPEC F-72),
    /// the layout `--hints` gave (F-65) and the headers `--roots` gave
    /// (F-64).
    pub map_files: Vec<PathBuf>,
    /// The object-set headers of `--roots`, read again from the members
    /// they are on (SPEC F-64): transaction groups the pool is read at
    /// beside those of its uberblocks. Empty without `--roots`.
    pub roots: Vec<CarvedRoot>,
    /// The run's ledger of refused device reads (SPEC F-33, N-10):
    /// what to report, and whether the run was stopped.
    pub ledger: std::sync::Arc<Ledger>,
}

impl Members {
    /// Everything read from disk for the evidence record: the members,
    /// any imager's map read alongside one (SPEC F-72), and the hints.
    pub fn inputs(&self) -> Vec<PathBuf> {
        let mut v = self.paths.clone();
        v.extend(self.map_files.iter().cloned());
        v
    }

    /// Sources as trait objects, indexed like the scans.
    pub fn devices(&self) -> Vec<Option<&dyn BlockSource>> {
        self.sources
            .iter()
            .map(|s| s.as_ref().map(|s| s as &dyn BlockSource))
            .collect()
    }

    /// Where each member's vdev begins, indexed like the scans. Non-zero
    /// for a member whose labels were found somewhere other than the start
    /// of what was opened (SPEC F-61), or as a layout hint states.
    pub fn bases(&self) -> Vec<u64> {
        self.base_offsets.clone()
    }

    /// True when at least one member could not be opened or scanned.
    pub fn any_failed(&self) -> bool {
        self.scans.iter().any(|s| s.is_none())
    }

    /// Every transaction group `pool` can be read at, newest first: of
    /// its uberblocks, of the headers `--roots` gave, and its
    /// checkpoint ([`zfs_read::dsl::txg_candidates`]).
    pub fn candidates(&self, reader: &PoolReader<'_>, pool: &PoolAssembly) -> Vec<Candidate> {
        zfs_read::dsl::txg_candidates(reader, &self.scans, pool, &self.roots)
    }

    /// What a run says, once, of the place it reads the pool at when
    /// that is a header found in raw space and no uberblock.
    pub fn carved_said(&self, c: &Candidate) -> Option<String> {
        let root = c.carved.as_ref()?;
        Some(format!(
            "txg {} is read from the object-set header found at byte {} of {} (--roots), not from an uberblock: \
             no checksum vouches for the header itself, every block under it is verified by its own; \
             when the group was written is not known",
            root.txg,
            root.offset,
            self.paths[root.device].display()
        ))
    }

    /// The same place, for a run's record.
    pub fn carved_record(&self, c: &Candidate) -> Option<CarvedOut> {
        let root = c.carved.as_ref()?;
        Some(CarvedOut {
            member: self.paths[root.device].clone(),
            offset: root.offset,
            found: root.found.as_str().to_string(),
        })
    }
}

/// Where the header a run read the pool from is (SPEC F-64): in a run's
/// output and record as `carved_root`.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct CarvedOut {
    /// The member it is on.
    pub member: PathBuf,
    /// Byte offset in that member.
    pub offset: u64,
    /// `plaintext`, or the compression of the block it is in.
    pub found: String,
}

/// The time of a transaction group as a run writes it: of its
/// uberblock, or `unknown` for a header found in raw space, which says
/// none.
pub fn time_said(c: &Candidate) -> String {
    c.time()
        .map_or_else(|| "unknown".to_string(), crate::timefmt::iso8601)
}

/// The name of the file `zvolcarve roots` writes into its workspace.
pub const ROOTS_FILE: &str = "roots.json";

/// How `zvolcarve roots` begins the error of a header it found and could
/// not walk, for want of a layout to place a DVA by: no pool was tried
/// from it, which is not a pool tried and found wanting.
pub const NO_LAYOUT: &str = "no layout:";

/// What of a `roots.json` a run reads the pool by.
#[derive(serde::Deserialize)]
struct RootsFile {
    version: u32,
    #[serde(default)]
    roots: Vec<RootEntry>,
    #[serde(default)]
    newest: Option<RootEntry>,
}

#[derive(serde::Deserialize)]
struct RootEntry {
    member: String,
    offset: u64,
    found: String,
    birth: u64,
    #[serde(default)]
    datasets: usize,
    #[serde(default)]
    error: Option<String>,
}

impl RootEntry {
    /// Found with no layout to walk it by: whether a pool comes out of
    /// it is for the run that has one to say.
    fn unwalked(&self) -> bool {
        self.error
            .as_deref()
            .is_some_and(|e| e.starts_with(NO_LAYOUT))
    }
}

/// The headers a `roots.json` lists that a pool walked out of, or that
/// were found with no layout to walk them by, each read again from the
/// member it is on (SPEC F-64); and how many are of the second kind.
///
/// The file says where a header is and what it led to when it was
/// found; the header itself is taken from the member, where it is now.
/// One that is no longer there — another image, the same one written
/// since — is refused, with the file: it is not of these members. One
/// walked to nothing is passed over. One `roots` had no layout for —
/// a pool with no label, whose layout is in `--hints` here and was not
/// there — is taken: its pool is found or not by this run, as at an
/// uberblock, and a raidz's member order is searched from it.
fn load_roots(
    file: &std::path::Path,
    paths: &[PathBuf],
    sources: &[Option<FileSource>],
) -> Result<(Vec<CarvedRoot>, usize), String> {
    let text =
        std::fs::read_to_string(file).map_err(|e| format!("--roots {}: {e}", file.display()))?;
    let parsed: RootsFile = serde_json::from_str(&text).map_err(|e| {
        format!(
            "--roots {}: not what `zvolcarve roots` writes ({e})",
            file.display()
        )
    })?;
    if parsed.version != 1 {
        return Err(format!(
            "--roots {}: version {} of the file, and this build reads version 1",
            file.display(),
            parsed.version
        ));
    }
    let mut roots: Vec<CarvedRoot> = Vec::new();
    let mut unwalked = 0;
    // The newest first, wherever the ranking put it: of two headers of
    // one transaction group the first given is the one read.
    for e in parsed.newest.iter().chain(&parsed.roots) {
        if e.datasets == 0 && !e.unwalked() {
            continue;
        }
        let named = std::path::Path::new(&e.member);
        let Some(device) = paths
            .iter()
            .position(|p| p == named || crate::same_file(p, named))
        else {
            return Err(format!(
                "--roots {}: its header of txg {} is on {}, which is not among the members given",
                file.display(),
                e.birth,
                crate::text::shown(&e.member)
            ));
        };
        if roots
            .iter()
            .any(|r| r.device == device && r.offset == e.offset)
        {
            continue;
        }
        let Some(found) = zfs_read::carve::Found::named(&e.found) else {
            return Err(format!(
                "--roots {}: a header found as {:?}, which is no way this build finds one",
                file.display(),
                e.found
            ));
        };
        let Some(src) = sources[device].as_ref() else {
            // The member did not open, and that has been said.
            continue;
        };
        let not_there = || {
            format!(
                "--roots {}: no object-set header of txg {} at byte {} of {}: the file is not of these members as they are now",
                file.display(),
                e.birth,
                e.offset,
                paths[device].display()
            )
        };
        let objset = match zfs_read::carve::root_at(src, e.offset, found) {
            Ok(Some(o)) => o,
            Ok(None) => return Err(not_there()),
            Err(err) => {
                return Err(format!(
                    "--roots {}: byte {} of {}: {err}",
                    file.display(),
                    e.offset,
                    paths[device].display()
                ))
            }
        };
        let txg = CarvedRoot::txg_of(&objset);
        if txg != e.birth {
            return Err(not_there());
        }
        if e.datasets == 0 {
            unwalked += 1;
        }
        roots.push(CarvedRoot {
            device,
            offset: e.offset,
            found,
            txg,
            objset,
        });
    }
    Ok((roots, unwalked))
}

/// Try the orders a layout leaves open and keep the one the checksums
/// accept (SPEC F-66).
fn search_layout(
    layout: &LayoutHints,
    scans: &[Option<DeviceScan>],
    devices: &[Option<&dyn BlockSource>],
    bases: &[u64],
    roots: &[CarvedRoot],
) -> Result<LayoutHints, u8> {
    let mut out = layout.clone();
    // Every group whose order is open, a raidz inside a mirror too: only
    // the top-level vdevs were looked at, and a layout of the shape
    // ztest makes — raidz groups under a mirror — was read in the order
    // written, wrong or not, without a word.
    let groups = ordered_groups(layout);
    if groups.is_empty() {
        say!("--search-order: no raidz or draid group in the layout leaves an order to search");
    }
    for group in groups {
        let n = group_at(layout, &group).map_or(0, |g| g.members.len());
        // Which group, where there is more than one or it is not a top.
        let which = if group.len() > 1 {
            format!(
                " (group {})",
                group
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join("/")
            )
        } else {
            String::new()
        };
        let trials = search_order(&out, &group, scans, devices, bases, roots).map_err(|e| {
            say!("--search-order{which}: {e}");
            exit::USAGE
        })?;
        match trials.split_first() {
            None => {
                say!("--search-order{which}: no order of {n} members reads this pool at all");
                return Err(exit::UNRECOVERABLE);
            }
            Some((best, rest)) => {
                let ties = rest
                    .iter()
                    .filter(|t| t.mismatches == best.mismatches)
                    .count();
                say!(
                    "--search-order{which}: {} order(s) read, best has {} checksum mismatch(es){}",
                    trials.len(),
                    best.mismatches,
                    if ties > 0 {
                        format!(" — {ties} other order(s) are just as good, taking the first")
                    } else {
                        String::new()
                    }
                );
                out = best.layout.clone();
            }
        }
    }
    Ok(out)
}

/// The layout a run reads through, for its evidence record: the hints
/// file, whether the order was searched for, and every top-level vdev
/// with its members by name, in the order read — the order
/// `--search-order` settled on being one no argument names.
fn layout_record(
    layout: &LayoutHints,
    paths: &[PathBuf],
    file: &std::path::Path,
    searched: bool,
) -> serde_json::Value {
    fn top(t: &zfs_read::hints::TopHint, paths: &[PathBuf]) -> serde_json::Value {
        let mut v = serde_json::json!({
            "kind": t.kind,
            "members": t
                .members
                .iter()
                .map(|m| m.and_then(|i| paths.get(i)).map(|p| p.display().to_string()))
                .collect::<Vec<_>>(),
        });
        for (key, value) in [
            ("nparity", t.nparity),
            ("draid_ndata", t.draid_ndata),
            ("draid_nspares", t.draid_nspares),
            ("draid_ngroups", t.draid_ngroups),
            ("ashift", t.ashift),
        ] {
            if let Some(n) = value {
                v[key] = n.into();
            }
        }
        if !t.children.is_empty() {
            v["children"] = t.children.iter().map(|c| top(c, paths)).collect();
        }
        v
    }
    serde_json::json!({
        "hints": file.display().to_string(),
        "search_order": searched,
        "ashift": layout.ashift,
        "tops": layout.tops.iter().map(|t| top(t, paths)).collect::<Vec<_>>(),
    })
}

/// Give each member the hints place its vdev's start: its labels and
/// uberblocks are there, which the hints say. Read where the search of
/// the member had placed it — or had not, a vdev 100 MiB into its image
/// — a member the hints placed offered no uberblock, and the pool had
/// no transaction group to be read at (exit 3).
pub fn place_hinted(
    hinted: &[u64],
    scans: &mut [Option<DeviceScan>],
    devices: &[Option<&dyn BlockSource>],
    bases: &mut [u64],
) {
    for (i, b) in hinted.iter().enumerate() {
        if *b == 0 {
            continue;
        }
        bases[i] = *b;
        let elsewhere = scans[i].as_ref().is_none_or(|s| s.base != *b);
        if let (true, Some(src)) = (elsewhere, devices[i]) {
            if let Ok(mut s) = zfs_read::vdev::scan_device_at(src, *b) {
                s.base_source = Some("hints");
                scans[i] = Some(s);
            }
        }
    }
}

/// A hand-written layout with what it left out filled in, ready to read
/// through.
pub struct Hinted {
    /// The layout, named.
    pub layout: LayoutHints,
    /// The assembly it makes.
    pub pool: PoolAssembly,
    /// The pool's own configuration, where its MOS read through the
    /// layout ([`zfs_read::dsl::pool_config`]).
    pub config: Option<zfs_ondisk::nvlist::NvList>,
}

/// Say which pool a hand-written layout is of.
///
/// The pool's name is the first part of every dataset's: one the hints
/// do not give is the labels', where any member's verifies, and else
/// the pool's own configuration in its MOS, as is its GUID. Left as
/// "?", `dump tank/vm/disk0` found no dataset of that name — they were
/// all `?/…` — and the pool was "?", GUID 0, in the header, the JSON
/// and the record, while its datasets were named from the MOS.
///
/// A GUID the hints do give is the pool's or is refused: the
/// configuration read through this very layout is the pool's own word
/// on it. One of another pool was taken — the hints of the last case,
/// a digit dropped — and went into every record of the run as the pool
/// that was read, and into the label `--emit-label` wrote.
pub fn identify_hinted(
    mut layout: LayoutHints,
    scans: &[Option<DeviceScan>],
    devices: &[Option<&dyn BlockSource>],
    bases: &[u64],
    roots: &[CarvedRoot],
) -> Result<Hinted, String> {
    let config =
        zfs_read::dsl::pool_config(scans, devices.to_vec(), bases, &layout.assemble(), roots);
    let own = config.as_ref().and_then(|c| c.u64("pool_guid"));
    if let (Some(given), Some(own)) = (layout.guid, own) {
        if given != own {
            return Err(format!(
                "hints: guid 0x{given:016x} is not this pool's: its own configuration, read through this layout, says 0x{own:016x}"
            ));
        }
    }
    layout.name = layout
        .name
        .take()
        .or_else(|| scans.iter().flatten().find_map(|s| s.config()?.name))
        .or_else(|| Some(config.as_ref()?.str("name")?.to_string()));
    layout.guid = layout
        .guid
        .or_else(|| scans.iter().flatten().find_map(|s| s.config()?.pool_guid))
        .or(own);
    let pool = layout.assemble();
    Ok(Hinted {
        layout,
        pool,
        config,
    })
}

/// Apply every `--assume-member`: put a member whose labels are gone into
/// a leaf slot the configuration leaves vacant (SPEC F-62).
fn bind_assumed(
    spec: &PoolSpec,
    paths: &[PathBuf],
    pools: &mut [PoolAssembly],
    scans: &[Option<DeviceScan>],
    devices: &[Option<&dyn BlockSource>],
    bases: &mut [u64],
) -> Result<(), u8> {
    let assumed = spec.assumed().map_err(|e| {
        say!("{e}");
        exit::USAGE
    })?;
    for (path, guid) in assumed {
        let Some(device) = paths.iter().position(|p| *p == path) else {
            say!(
                "--assume-member {}: not among the members given",
                path.display()
            );
            return Err(exit::USAGE);
        };
        // With several pools the assertion applies to the one that is
        // short of a leaf; refuse when more than one could take it.
        let takers: Vec<usize> = pools
            .iter()
            .enumerate()
            .filter(|(_, p)| !p.vacant_leaves().is_empty())
            .map(|(i, _)| i)
            .collect();
        let pool = match takers.len() {
            1 => takers[0],
            0 if pools.is_empty() => {
                // Nothing at all could be assembled: the assertion has no
                // configuration to attach to, which is unreadable
                // evidence rather than a mistake by the operator.
                say!(
                    "--assume-member {}: no ZFS pool found on the given members — at least one member whose labels survive is needed to say what the pool looks like",
                    path.display()
                );
                return Err(exit::EVIDENCE);
            }
            0 => {
                // "No pool is missing a member" is only true when no pool
                // is missing a whole top-level vdev either. A leaf slot
                // exists to be filled because some present member's
                // configuration describes it; a vdev nothing describes
                // has no slots at all, and saying nothing is missing is
                // the one answer that is certainly wrong — the labels
                // carry `vdev_children`, so the count is known.
                if let Some((name, tops)) = pool_missing_a_whole_top(pools) {
                    let which = tops
                        .iter()
                        .map(|id| format!("#{id}"))
                        .collect::<Vec<_>>()
                        .join(", ");
                    say!(
                        "--assume-member {}: pool \"{name}\" is missing top-level vdev {which} entirely, not a member of one",
                        path.display()
                    );
                    say!(
                        "nothing present describes that vdev, so there is no leaf to place this member in. Give a member whose labels survive from it, or describe it with --hints (SPEC F-65)."
                    );
                    // The same reasoning as the branch above: the
                    // operator's assertion is sound and the command line
                    // is well formed. What is short is the evidence, so
                    // this is exit 2 and not a usage error.
                    return Err(exit::EVIDENCE);
                }
                say!(
                    "--assume-member {}: no scanned pool is missing a member",
                    path.display()
                );
                return Err(exit::USAGE);
            }
            n => {
                say!(
                    "--assume-member {}: {n} pools are missing members; scan them separately",
                    path.display()
                );
                return Err(exit::USAGE);
            }
        };
        // Several leaves vacant and no name given: try each of them and
        // let the checksums say which one this member is (SPEC F-62).
        // No GUID given: work out which leaf this member is by reading
        // through it. A named leaf is the user's assertion and stands as
        // given — every block read through it is checksum-verified all
        // the same.
        if guid.is_none() {
            if scans
                .get(device)
                .and_then(Option::as_ref)
                .is_some_and(|s| s.surface_scan_refused)
            {
                say!(
                    "--assume-member {}: a block device is not searched for where its vdev begins (SPEC N-10); it is tried at byte {} only. Image it, or --surface-scan-on-device",
                    path.display(),
                    bases[device]
                );
            }
            match bind_by_reading(&mut pools[pool], scans, devices, bases, device) {
                Verdict::Bound(b, fitting) => {
                    say!(
                        "{}: read as leaf {:#018x} of {} — the metadata walk verifies through it{}{}",
                        path.display(),
                        b.guid,
                        pools[pool].tops[b.top].name,
                        if fitting > 1 {
                            format!(" ({fitting} leaves of that mirror fit; they hold the same bytes)")
                        } else {
                            String::new()
                        },
                        if b.base != bases[device] {
                            format!(
                                ", with its vdev at byte {} (nothing on the member confirmed a base; the siblings' asize bounded the search and the walk confirmed this one — SPEC F-62)",
                                b.base
                            )
                        } else {
                            String::new()
                        }
                    );
                    bases[device] = b.base;
                    continue;
                }
                Verdict::Ambiguous(fits) => {
                    // Every one of them reads, so the pool comes back
                    // whichever is chosen and each block is still
                    // checksum-verified. Take the first, and say plainly
                    // that the evidence did not choose — if this member
                    // is later needed in its true slot, =GUID pins it.
                    let first = fits[0].guid;
                    say!(
                        "{}: {} leaves of {} read equally well; taking {:#018x}. Name one with =GUID to pin it. Candidates:",
                        path.display(),
                        fits.len(),
                        pools[pool].tops[fits[0].top].name,
                        first
                    );
                    for b in &fits {
                        errln!("  {:#018x}  {}", b.guid, pools[pool].tops[b.top].name);
                    }
                    if pools[pool].bind_member(device, Some(first)).is_err() {
                        return Err(exit::USAGE);
                    }
                    bases[device] = fits[0].base;
                    continue;
                }
                Verdict::Nothing => {
                    say!(
                        "--assume-member {}: nothing reads through this member — it is not one of the {} leaves pool {:?} is missing. Name one with =GUID to assert it anyway.",
                        path.display(),
                        pools[pool].vacant_leaves().len(),
                        pools[pool].name
                    );
                    return Err(exit::USAGE);
                }
            }
        }
        match pools[pool].bind_member(device, guid) {
            Ok(g) => say!(
                "{}: assumed to be leaf {g:#018x} of pool {:?}; its blocks are still verified by checksum",
                path.display(),
                pools[pool].name
            ),
            Err(e) => {
                say!("--assume-member {}: {e}", path.display());
                return Err(exit::USAGE);
            }
        }
    }
    Ok(())
}

/// The first assembled pool that is short of a whole top-level vdev,
/// with the ids of the ones nothing describes.
///
/// The difference this draws is the whole of the message it feeds. A
/// *leaf* slot exists because some present member's configuration names
/// it, so a member can be asserted into it (SPEC F-62). A top-level vdev
/// that nothing present describes has no slots at all — and the labels
/// carry `vdev_children`, so "nothing is missing" is knowably false.
fn pool_missing_a_whole_top(pools: &[PoolAssembly]) -> Option<(String, Vec<u64>)> {
    pools.iter().find_map(|p| {
        let tops = p.missing_tops();
        (!tops.is_empty()).then(|| (p.name.clone(), tops))
    })
}

/// Open every member named in `spec`, scan it, and assemble pools.
/// Refuse a pool whose active read-incompatible features this build
/// cannot account for (SPEC F-70).
///
/// The label lists, under `features_for_read`, the read-incompatible
/// features that are *in use* — the pool itself saying what a reader
/// must understand. A feature named there and not implemented here
/// means the bytes may be read under assumptions that no longer hold,
/// and the checksums will not object: they are the checksums of
/// whatever blocks the wrong geometry lands on, and those agree with
/// themselves. So this refuses rather than warns.
///
/// `scan` is deliberately not routed through here. Its job is to survey
/// a disk and say what is on it, which includes saying this.
fn refuse_unaccounted_features(
    scans: &[Option<zfs_read::vdev::DeviceScan>],
    ignore: bool,
) -> Result<(), u8> {
    let mut active: Vec<String> = scans
        .iter()
        .flatten()
        .filter_map(|s| s.config())
        .flat_map(|c| c.features_for_read)
        .collect();
    active.sort();
    active.dedup();
    let unaccounted = zfs_ondisk::features::unaccounted(&active);
    if unaccounted.is_empty() {
        return Ok(());
    }
    for (name, s) in &unaccounted {
        match s {
            zfs_ondisk::features::Support::No(why) => {
                say!("{name}: not implemented.");
                say!("  {why}.");
            }
            _ => say!("{name}: unknown to this build, and the pool says it is in use."),
        }
    }
    if ignore {
        say!("reading anyway (--ignore-unknown-features).");
        say!("  what comes out may be wrong in a way no checksum catches.");
        return Ok(());
    }
    say!(
        "refusing this pool: {} active feature(s) above are unaccounted for.",
        unaccounted.len()
    );
    say!("  reading past them would answer confidently and perhaps wrongly.");
    say!("  `scan` still reports what is on the disk.");
    say!("  --ignore-unknown-features reads anyway.");
    Err(exit::UNRECOVERABLE)
}

/// Open every member named in `spec`, scan it, and assemble pools.
pub fn open_members(spec: &PoolSpec) -> Result<Members, u8> {
    let named = spec.members().map_err(|e| {
        say!("{e}");
        exit::USAGE
    })?;
    // The same file named twice — the same path, or a link to it — is
    // one member, read once: `zvolcarve scan` searched it twice and
    // listed every candidate on it twice, without a word.
    let mut paths: Vec<PathBuf> = Vec::with_capacity(named.len());
    for p in named {
        if let Some(first) = paths.iter().find(|k| crate::same_file(k, &p)) {
            say!("{} is {} again; read once", p.display(), first.display());
            continue;
        }
        paths.push(p);
    }
    // F-68: this tool reads a device and a copy of one the same way,
    // and writes to neither. The next tool the operator reaches for —
    // `zpool import -F`, a filesystem repair — does write, so it is
    // worth saying once which of the two is on the table (SPEC §4.1).
    let devices = paths
        .iter()
        .filter(|p| evidence::Kind::of(p).is_device())
        .count();
    if devices > 0 {
        say!(
            "{devices} of {} input(s) are devices, not images. \
             Nothing here writes to them; the next tool might.",
            paths.len()
        );
    }
    let open = spec
        .open_opts()
        .and_then(|o| o.for_inputs(&paths, "members"))
        .map_err(|e| {
            say!("{e}");
            exit::USAGE
        })?;
    let mut sources = Vec::with_capacity(paths.len());
    let mut scans = Vec::with_capacity(paths.len());
    for p in &paths {
        let opened = open.open(p).and_then(|src| {
            if let Some(m) = src.map() {
                say!(
                    "{}: the imager's map says {}{}",
                    p.display(),
                    m.said(),
                    if m.unreadable().is_empty() {
                        ""
                    } else {
                        "; they are refused, not trusted (SPEC F-72)"
                    }
                );
                // A map and an image that are not of one size are not
                // known to be of one disk.
                if let Some(misfit) = m.misfit() {
                    say!("{}: the imager's map: {misfit}", p.display());
                }
            }
            let scan = scan_with_recovered_base_opts(&src, open.surface_scan_on_device)?;
            if scan.surface_scan_refused {
                say!(
                    "{}: labels do not verify, and a block device is not searched for anchors (SPEC N-10) — \
                     image it and scan the image, or --surface-scan-on-device",
                    p.display()
                );
            }
            if scan.base != 0 {
                say!(
                    "{}: vdev starts at byte {} ({})",
                    p.display(),
                    scan.base,
                    scan.base_source.unwrap_or("confirmed by checksum")
                );
            }
            Ok((src, scan))
        });
        match opened {
            Ok((src, s)) => {
                scans.push(Some(s));
                sources.push(Some(src));
            }
            Err(e) => {
                say!("{}: {e}", p.display());
                scans.push(None);
                sources.push(None);
            }
        }
        // A device that refused a label read has stopped the run
        // already (SPEC F-33, N-10): go no further. The caller ends the
        // run through `end_early`, which reports the incident once and
        // writes the record; nothing is printed here so that it is not
        // printed twice.
        if open.ledger.stopped().is_some() {
            return Err(exit::MEDIUM);
        }
    }
    if scans.iter().all(|s| s.is_none()) {
        return Err(exit::EVIDENCE);
    }
    refuse_unaccounted_features(&scans, spec.ignore_unknown_features)?;
    // The headers `zvolcarve roots` found, where the run was given them
    // (SPEC F-64): read before the layout is named, because a pool with
    // no label and no uberblock says its own name and GUID nowhere but
    // in the MOS such a header leads to.
    let roots_file = spec.roots_file();
    let roots = match &roots_file {
        Some(file) => {
            let (roots, unwalked) = load_roots(file, &paths, &sources).map_err(|e| {
                say!("{e}");
                exit::USAGE
            })?;
            if open.ledger.stopped().is_some() {
                return Err(exit::MEDIUM);
            }
            let mut txgs: Vec<u64> = roots.iter().map(|r| r.txg).collect();
            txgs.sort_unstable();
            txgs.dedup();
            match (txgs.first(), txgs.last()) {
                (Some(a), Some(b)) => say!(
                    "{}: {} object-set header(s) {}, of txg {a}{}: transaction groups to read at beside those of the uberblocks",
                    file.display(),
                    roots.len(),
                    match unwalked {
                        0 => "a pool walked out of".to_string(),
                        n if n == roots.len() => {
                            "found with no layout to walk them by, which this run walks".to_string()
                        }
                        n => format!(
                            "a pool walked out of, or found with no layout to walk them by ({n}), which this run walks"
                        ),
                    },
                    if a == b { String::new() } else { format!(" to {b}") }
                ),
                _ => say!(
                    "{}: no object-set header in it that a pool walked out of, nor one found with no layout to walk it by: nothing to read at is added",
                    file.display()
                ),
            }
            roots
        }
        None => Vec::new(),
    };
    let mut bases: Vec<u64> = scans
        .iter()
        .map(|s| s.as_ref().map_or(0, |s| s.base))
        .collect();
    // A hand-written layout replaces the labels' account of the topology
    // (SPEC F-65). The uberblocks still come from the members themselves:
    // where no label survives, they are the ones the zero-point search
    // confirmed by their own checksums.
    let mut pools = match &spec.hints {
        Some(file) => {
            let hints = hints::load(file, &paths).map_err(|e| {
                say!("{e}");
                exit::USAGE
            })?;
            let devices: Vec<Option<&dyn BlockSource>> = sources
                .iter()
                .map(|s| s.as_ref().map(|s| s as &dyn BlockSource))
                .collect();
            place_hinted(&hints.bases, &mut scans, &devices, &mut bases);
            let mut layout = hints.layout;
            if spec.search_order {
                layout = search_layout(&layout, &scans, &devices, &bases, &roots)?;
            }
            let Hinted { layout, pool, .. } =
                identify_hinted(layout, &scans, &devices, &bases, &roots).map_err(|e| {
                    say!("{e}");
                    exit::USAGE
                })?;
            crate::evidence::note_layout(layout_record(&layout, &paths, file, spec.search_order));
            say!(
                "reading through the layout in {}: {}",
                file.display(),
                pool.tops
                    .iter()
                    .map(|t| format!("{} of {}", t.name, t.members.len()))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            vec![pool]
        }
        None => {
            let pools = assemble(&scans);
            refuse_twins(&pools, &scans, &paths)?;
            pools
        }
    };
    let devices: Vec<Option<&dyn BlockSource>> = sources
        .iter()
        .map(|s| s.as_ref().map(|s| s as &dyn BlockSource))
        .collect();
    // A top-level vdev no label describes is missing, unless the pool
    // itself says it was removed or is a hole (SPEC F-69). Asked before
    // anything judges what is missing, so that `--assume-member` does
    // not refuse a leaf on account of a vdev that is gone on purpose.
    for pool in &mut pools {
        let gone = gone_tops_of(&scans, devices.clone(), &bases, pool, &roots);
        pool.note_gone(gone);
    }
    bind_assumed(spec, &paths, &mut pools, &scans, &devices, &mut bases)?;
    drop(devices);
    // The reads above — a removed vdev's mapping, a layout searched
    // for, a leaf bound by reading — go through the pool, and a device
    // may have refused one of them and stopped the run. That is the
    // same stop as one during the labels: go no further, and let the
    // caller's end of run report it (SPEC F-33, N-10).
    if open.ledger.stopped().is_some() {
        return Err(exit::MEDIUM);
    }
    Ok(Members {
        sources,
        scans,
        pools,
        paths,
        base_offsets: bases,
        map_files: open
            .map_files()
            .into_iter()
            .chain(spec.hints.clone())
            .chain(roots_file)
            .collect(),
        roots,
        ledger: open.ledger.clone(),
    })
}

/// Two members that are one disk: the same leaf of the same pool, in
/// two files — an image taken twice, a disk and its image. A read went
/// to whichever was named first and the other was never looked at, so
/// the same two files in the other order gave another volume, each with
/// exit 0. Which of them is the disk to read is the operator's to say;
/// the same file under two names is no question and passes.
fn refuse_twins(
    pools: &[PoolAssembly],
    scans: &[Option<DeviceScan>],
    paths: &[PathBuf],
) -> Result<(), u8> {
    let newest_uberblock = |i: usize| {
        scans[i]
            .as_ref()
            .and_then(|s| {
                s.labels
                    .iter()
                    .flat_map(|l| &l.uberblocks)
                    .filter(|u| u.checksum == zfs_ondisk::checksum::ChecksumStatus::Ok)
                    .map(|u| u.ub.txg)
                    .max()
            })
            .unwrap_or(0)
    };
    let mut refused = false;
    for pool in pools {
        let live: Vec<(usize, u64, u64)> = pool
            .devices
            .iter()
            .filter(|i| !pool.stale.iter().any(|m| m.device == **i))
            .filter_map(|&i| {
                let c = scans[i].as_ref()?.config()?;
                Some((i, c.guid?, c.txg.unwrap_or(0)))
            })
            .collect();
        for (n, &(a, leaf, a_txg)) in live.iter().enumerate() {
            for &(b, other, b_txg) in &live[n + 1..] {
                if other != leaf || crate::same_file(&paths[a], &paths[b]) {
                    continue;
                }
                say!(
                    "{} and {} are the same disk of pool {} (leaf {leaf:#x}): labels at txg {a_txg} and {b_txg}, newest uberblock txg {} and {}; give the one to read",
                    paths[a].display(),
                    paths[b].display(),
                    pool.name,
                    newest_uberblock(a),
                    newest_uberblock(b)
                );
                refused = true;
            }
        }
    }
    if refused {
        Err(exit::USAGE)
    } else {
        Ok(())
    }
}

/// What a run says when the transaction group it reads is the pool
/// checkpoint.
pub fn checkpoint_said(txg: u64, time: u64) -> String {
    format!(
        "txg {txg} ({}) is the pool checkpoint (zpool checkpoint): the pool as it was then, kept whole until the checkpoint is discarded",
        crate::timefmt::iso8601(time)
    )
}

/// Say, once, that the transaction group a run reads is from before a
/// device removal (`zpool remove`), and give the top-level vdevs that
/// were still devices at it, for the run's record. Empty, and nothing
/// said, when the group is from after every removal the pool has had —
/// as nearly every one is.
///
/// Such a group reads, where it was refused before: through the mapping
/// the removal left, and from the removed device when that is among the
/// members. What that covers and what it does not is not something a
/// run should leave to be found out block by block.
pub fn say_before_removal(
    quiet: bool,
    mos: &zfs_read::dmu::DnodeArray<'_, '_>,
    pool: &PoolAssembly,
    txg: u64,
) -> Vec<u64> {
    let ids = zfs_read::dsl::removed_since(mos, pool);
    if !ids.is_empty() && !quiet {
        say!("{}", before_removal_said(&ids, pool, txg));
    }
    ids
}

/// The sentence [`say_before_removal`] says.
pub fn before_removal_said(ids: &[u64], pool: &PoolAssembly, txg: u64) -> String {
    let names = |ids: &[u64]| {
        ids.iter()
            .map(|id| format!("#{id}"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let (given, absent): (Vec<u64>, Vec<u64>) = ids.iter().partition(|id| pool.former_of(**id));
    let device = match (given.is_empty(), absent.is_empty()) {
        (false, true) => "which is among the members and is read for it".to_string(),
        (true, _) => {
            "and that device is not among the members — name it with them to have such a block read"
                .to_string()
        }
        (false, false) => format!(
            "which for {} is among the members and is read for it, and for {} is not",
            names(&given),
            names(&absent)
        ),
    };
    format!(
        "txg {txg} is from before top-level vdev {} {} removed from the pool (zpool remove): what it has there is read through the mapping the removal left, which holds what was still allocated when the removal ended. A block freed before that was never copied: it is on the removed device only, {device}",
        names(ids),
        if ids.len() == 1 { "was" } else { "were" },
    )
}

/// Pick the pool named by `--pool-guid`, or the only one found.
pub fn choose_pool(pools: Vec<PoolAssembly>, guid: Option<&str>) -> Result<PoolAssembly, u8> {
    match guid {
        Some(g) => {
            let g = g.trim_start_matches("0x");
            let want = u64::from_str_radix(g, 16).map_err(|_| {
                say!("--pool-guid must be hexadecimal");
                exit::USAGE
            })?;
            pools.into_iter().find(|p| p.guid == want).ok_or_else(|| {
                say!("no scanned member belongs to pool guid {want:#x}");
                exit::EVIDENCE
            })
        }
        None => match pools.len() {
            0 => {
                say!("no ZFS pool found on the given members");
                Err(exit::EVIDENCE)
            }
            1 => Ok(pools.into_iter().next().expect("one")),
            n => {
                say!("{n} pools found; choose one with --pool-guid:");
                for p in &pools {
                    errln!("  {:#018x}  {:?}", p.guid, p.name);
                }
                Err(exit::USAGE)
            }
        },
    }
}

#[cfg(test)]
mod assume_member_tests {
    use super::pool_missing_a_whole_top;
    use zfs_read::pool::PoolAssembly;

    fn pool(name: &str, children: Option<u64>, tops_present: &[u64]) -> PoolAssembly {
        PoolAssembly {
            name: name.into(),
            guid: 1,
            state: None,
            txg: None,
            vdev_children: children,
            features_for_read: Vec::new(),
            tops: tops_present
                .iter()
                .map(|id| zfs_read::pool::TopVdev {
                    id: *id,
                    guid: 0,
                    name: format!("mirror-{id}"),
                    kind: "mirror".into(),
                    nparity: None,
                    ashift: Some(12),
                    members: Vec::new(),
                    tree: Default::default(),
                })
                .collect(),
            removed_tops: Vec::new(),
            hole_tops: Vec::new(),
            removed_maps: Default::default(),
            former: Vec::new(),
            hosts: Vec::new(),
            host_txgs: Vec::new(),
            devices: Vec::new(),
            stale: Vec::new(),
        }
    }

    /// The case the damage matrix found: a pool whose labels say it has
    /// two top-level vdevs, with members for one. Answering "no pool is
    /// missing a member" there is knowably false — the count is in the
    /// labels that were read.
    #[test]
    fn a_pool_short_of_a_whole_top_is_named() {
        let pools = [pool("tank", Some(2), &[1])];
        assert_eq!(
            pool_missing_a_whole_top(&pools),
            Some(("tank".to_string(), vec![0]))
        );
    }

    /// A pool with every top accounted for says nothing, whatever is
    /// wrong inside those tops: that is a vacant *leaf*, which is a
    /// different message and a different answer.
    #[test]
    fn a_pool_with_every_top_present_is_not_named() {
        let pools = [pool("tank", Some(2), &[0, 1])];
        assert_eq!(pool_missing_a_whole_top(&pools), None);
    }

    /// Labels that do not carry `vdev_children` cannot say anything is
    /// missing, and must not pretend to.
    #[test]
    fn without_a_count_nothing_is_claimed() {
        let pools = [pool("tank", None, &[0])];
        assert_eq!(pool_missing_a_whole_top(&pools), None);
    }

    /// With several pools the one that is short is the one named.
    #[test]
    fn the_pool_that_is_short_is_the_one_named() {
        let pools = [pool("whole", Some(1), &[0]), pool("short", Some(3), &[2])];
        assert_eq!(
            pool_missing_a_whole_top(&pools),
            Some(("short".to_string(), vec![0, 1]))
        );
    }
}

/// The refusal on a feature this build cannot account for (SPEC F-70),
/// on scans of real fixture members rather than on strings.
#[cfg(test)]
mod unaccounted_feature_tests {
    use super::refuse_unaccounted_features;
    use zfs_ondisk::label::LABEL_SIZE;
    use zfs_read::fixture::{build_sample_mos, Alloc, Pool};
    use zfs_read::vdev::{scan_device, DeviceScan};
    use zvolrescue_io::MemSource;

    const SIZE: u64 = 64 * LABEL_SIZE;

    fn scans_claiming(features: &[&str]) -> Vec<Option<DeviceScan>> {
        let mut pool = Pool::mirror("tank", 0x4242, 12).txgs(&[(100, 1)]);
        for f in features {
            pool = pool.with_feature(f);
        }
        let mut members = vec![vec![0u8; SIZE as usize]];
        let mut a = Alloc::new(0x20_0000);
        build_sample_mos(&mut pool, &mut members, &mut a);
        pool.write_labels(0, &mut members[0]);
        let src = MemSource::new(members.remove(0));
        vec![scan_device(&src).ok()]
    }

    #[test]
    fn a_pool_whose_features_are_all_accounted_for_is_not_refused() {
        assert_eq!(
            refuse_unaccounted_features(&scans_claiming(&[]), false),
            Ok(())
        );
    }

    #[test]
    fn a_known_but_unimplemented_feature_is_refused() {
        let scans = scans_claiming(&["org.openzfs:raidz_expansion"]);
        assert_eq!(
            refuse_unaccounted_features(&scans, false),
            Err(crate::exit::UNRECOVERABLE)
        );
    }

    #[test]
    fn a_feature_this_build_has_never_heard_of_is_refused_too() {
        let scans = scans_claiming(&["org.example:not_a_real_feature"]);
        assert_eq!(
            refuse_unaccounted_features(&scans, false),
            Err(crate::exit::UNRECOVERABLE)
        );
    }

    /// The override reads anyway; the cost is stated on stderr, which
    /// is not what this checks.
    #[test]
    fn the_override_reads_anyway() {
        let scans = scans_claiming(&["org.openzfs:raidz_expansion", "org.example:unknown"]);
        assert_eq!(refuse_unaccounted_features(&scans, true), Ok(()));
    }

    /// A member that could not be scanned contributes nothing to the
    /// list and does not by itself refuse the pool.
    #[test]
    fn an_unscanned_member_says_nothing_about_features() {
        let mut scans = scans_claiming(&[]);
        scans.push(None);
        assert_eq!(refuse_unaccounted_features(&scans, false), Ok(()));
    }
}
