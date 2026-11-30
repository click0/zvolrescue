//! `list`: datasets, volumes and snapshots of a pool at a TXG.

use std::path::PathBuf;
use zvol_common::text::shown;
use zvol_common::{errln, outln};

use serde::Serialize;
use zfs_ondisk::dmu::ObjsetType;
use zfs_read::dmu::DnodeArray;
use zfs_read::dsl::{
    open_mos_at, pool_features, read_properties, walk, Dataset, DatasetTree, PoolFeature, Property,
    PropertyValue,
};
use zfs_read::pool::{select_uberblock, Candidate, TxgSelect};
use zfs_read::zio::{PoolReader, ReadError};

use zvol_common::members::{choose_pool, open_members};
use zvol_common::timefmt::{iso8601, parse_timestamp};
use zvol_common::{exit, Format, Global, PoolSpec};

/// Options of the `list` command.
pub struct Options {
    /// Exact TXG.
    pub txg: Option<u64>,
    /// Newest TXG at or before this time.
    pub before: Option<String>,
    /// Compare against this TXG.
    pub diff: Option<u64>,
    /// Include snapshots.
    pub recursive: bool,
    /// Report the properties each dataset has set (SPEC F-14).
    pub properties: bool,
}

#[derive(Debug, Serialize)]
struct DatasetOut {
    name: String,
    #[serde(rename = "type")]
    kind: String,
    guid: String,
    object: u64,
    creation_txg: u64,
    creation_time: u64,
    created: String,
    referenced_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    volsize: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    volblocksize: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    encryption: Option<EncryptionOut>,
    /// Properties set on this dataset, when `--properties` was given.
    /// Absent and empty mean different things — nothing was asked for,
    /// and nothing is set — so an empty list is still written out.
    #[serde(skip_serializing_if = "Option::is_none")]
    properties: Option<Vec<PropertyOut>>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    warnings: Vec<String>,
}

#[derive(Debug, Serialize)]
struct PropertyOut {
    name: String,
    value: serde_json::Value,
    /// What the number means, where this build can show its working.
    #[serde(skip_serializing_if = "Option::is_none")]
    means: Option<String>,
}

#[derive(Debug, Serialize)]
struct EncryptionOut {
    suite: String,
    keyformat: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    keylocation: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pbkdf2_iters: Option<u64>,
    key_guid: String,
    key_version: u64,
    encryption_root_dir_object: u64,
    crypto_key_object: u64,
}

#[derive(Debug, Serialize)]
struct DiffOut {
    txg: u64,
    time: String,
    created_since: Vec<DatasetOut>,
    destroyed_since: Vec<DatasetOut>,
}

/// A TXG the rings carry at which the pool does not read: its object
/// set, or the dataset tree under it, matches no block. What a sync
/// leaves behind when its uberblocks reached the members and its MOS did
/// not — or a ring slot forged outright. Passed over for an older one.
/// One feature of the pool, as `list` reports it.
#[derive(Debug, Serialize)]
struct FeatureOut {
    /// `org:name`, as the MOS keys it.
    guid: String,
    /// `active` when something holds it, `enabled` otherwise.
    state: &'static str,
    /// What holds it.
    refcount: u64,
    /// A pool that has it active cannot be read without it.
    for_read: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    enabled_txg: Option<u64>,
}

impl From<PoolFeature> for FeatureOut {
    fn from(f: PoolFeature) -> Self {
        FeatureOut {
            state: if f.refcount > 0 { "active" } else { "enabled" },
            guid: f.guid,
            refcount: f.refcount,
            for_read: f.for_read,
            enabled_txg: f.enabled_txg,
        }
    }
}

#[derive(Debug, Serialize)]
struct UnreadableAt {
    txg: u64,
    error: String,
}

#[derive(Debug, Serialize)]
struct ListOut {
    pool: String,
    pool_guid: String,
    members: Vec<PathBuf>,
    txg: u64,
    time: String,
    /// Verified TXGs available on the scanned members, newest first:
    /// those of the uberblock rings and the pool checkpoint — and, with
    /// `--roots`, those of the headers found in raw space.
    available_txgs: Vec<u64>,
    /// Those of `available_txgs` that are no uberblock's: each is a
    /// header `zvolcarve roots` found (SPEC F-64). No checksum vouches
    /// for such a header and it says no time.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    carved_txgs: Vec<u64>,
    /// Where the header is that `txg` was read from, when it is one of
    /// them; `time` is then `unknown`.
    #[serde(skip_serializing_if = "Option::is_none")]
    carved_root: Option<zvol_common::members::CarvedOut>,
    /// The TXG of the pool checkpoint (`zpool checkpoint`), when the
    /// pool has one: the pool as it was then is kept whole, and `--txg`
    /// reads it. It is among `available_txgs`.
    #[serde(skip_serializing_if = "Option::is_none")]
    checkpoint_txg: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    checkpoint_time: Option<String>,
    /// TXGs newer than `txg` at which the pool does not read (newest
    /// first), passed over for it.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    unreadable_at: Vec<UnreadableAt>,
    /// Top-level vdevs removed from the pool (`zpool remove`) since
    /// `txg`: what that group has on them is read through the mapping
    /// the removal left, and from the removed device where it is given.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    removed_since: Vec<u64>,
    /// The features the pool has enabled at `txg`, from its MOS — what
    /// `zpool get feature@…` reports as `active` (something holds it)
    /// or `enabled` — by GUID. One not here is disabled.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    features: Vec<FeatureOut>,
    /// Why the features could not be read, where they could not: the
    /// listing does not depend on them.
    #[serde(skip_serializing_if = "Option::is_none")]
    features_error: Option<String>,
    datasets: Vec<DatasetOut>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    errors: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    diff: Option<DiffOut>,
}

fn kind_name(d: &Dataset) -> String {
    let base = match d.kind {
        Some(ObjsetType::Zfs) => "filesystem",
        Some(ObjsetType::Zvol) => "volume",
        Some(ObjsetType::Meta) => "meta",
        Some(ObjsetType::Other) => "other",
        Some(ObjsetType::None) | Some(ObjsetType::Unknown(_)) => "unknown",
        None => "unreadable",
    };
    if d.snapshot {
        format!("snapshot({base})")
    } else {
        base.to_string()
    }
}

fn property_out(p: &Property) -> PropertyOut {
    PropertyOut {
        name: p.name.clone(),
        value: match &p.value {
            PropertyValue::Number(v) => serde_json::Value::from(*v),
            other => serde_json::Value::from(other.to_display()),
        },
        means: p.meaning.clone(),
    }
}

fn dataset_out(d: &Dataset, properties: Option<Vec<Property>>) -> DatasetOut {
    DatasetOut {
        name: d.name.clone(),
        kind: kind_name(d),
        guid: format!("{:#018x}", d.guid),
        object: d.object,
        creation_txg: d.creation_txg,
        creation_time: d.creation_time,
        created: iso8601(d.creation_time),
        referenced_bytes: d.referenced_bytes,
        volsize: d.volsize,
        volblocksize: d.volblocksize,
        encryption: d.encryption.as_ref().map(|e| EncryptionOut {
            suite: e.suite_name(),
            keyformat: e.keyformat_name(),
            keylocation: e.keylocation.clone(),
            pbkdf2_iters: e.pbkdf2_iters,
            key_guid: format!("{:#018x}", e.key_guid),
            key_version: e.key_version,
            encryption_root_dir_object: e.root_ddobj,
            crypto_key_object: e.crypto_key_obj,
        }),
        properties: properties.map(|ps| ps.iter().map(property_out).collect()),
        warnings: d.warnings.clone(),
    }
}

fn human(bytes: u64) -> String {
    const UNITS: [&str; 6] = ["", "K", "M", "G", "T", "P"];
    let mut v = bytes as f64;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{bytes}")
    } else if v >= 100.0 {
        format!("{v:.0}{}", UNITS[u])
    } else {
        format!("{v:.1}{}", UNITS[u])
    }
}

fn print_text(out: &ListOut) {
    outln!(
        "pool {:?} guid {}: txg {} ({}), {} verified txg(s) available{}",
        out.pool,
        out.pool_guid,
        out.txg,
        match &out.carved_root {
            Some(_) => "time unknown",
            None => out.time.as_str(),
        },
        out.available_txgs.len() - out.carved_txgs.len(),
        match out.carved_txgs.len() {
            0 => String::new(),
            n => format!(", and {n} of object-set headers found in raw space (--roots)"),
        }
    );
    if let Some(root) = &out.carved_root {
        outln!(
            "  read from the object-set header at byte {} of {} ({}), not from an uberblock",
            root.offset,
            root.member.display(),
            root.found
        );
    }
    match (out.checkpoint_txg, &out.checkpoint_time) {
        (Some(txg), _) if txg == out.txg => {
            outln!("  this is the pool checkpoint: the pool as it was then, kept whole")
        }
        (Some(txg), Some(time)) => outln!(
            "  pool checkpoint: txg {txg} ({time}), the pool as it was then, kept whole: --txg {txg}"
        ),
        _ => {}
    }
    if !out.features.is_empty() {
        let active = out.features.iter().filter(|f| f.state == "active").count();
        outln!(
            "  features: {active} active, {} enabled",
            out.features.len() - active
        );
    }
    if let Some(e) = &out.features_error {
        outln!("  features: unreadable ({e})");
    }
    let width = out
        .datasets
        .iter()
        .map(|d| d.name.len())
        .max()
        .unwrap_or(4)
        .max(4);
    outln!(
        "{:<width$}  {:<18}  {:<18}  {:>12}  {:<20}  {:>8}  {:>8}  {:>6}  ENCRYPTION",
        "NAME",
        "TYPE",
        "GUID",
        "CREATED_TXG",
        "CREATED",
        "REFER",
        "VOLSIZE",
        "VOLBLK"
    );
    for d in &out.datasets {
        outln!(
            "{:<width$}  {:<18}  {:<18}  {:>12}  {:<20}  {:>8}  {:>8}  {:>6}  {}",
            shown(&d.name),
            d.kind,
            d.guid,
            d.creation_txg,
            d.created,
            human(d.referenced_bytes),
            d.volsize.map_or("-".to_string(), human),
            d.volblocksize.map_or("-".to_string(), human),
            d.encryption.as_ref().map_or("-".to_string(), |e| format!(
                "{} key={}{}",
                e.suite,
                e.keyformat,
                e.keylocation
                    .as_ref()
                    .map_or(String::new(), |l| format!(" ({l})"))
            )),
        );
        for p in d.properties.iter().flatten() {
            outln!(
                "{:<width$}  property: {} = {}{}",
                "",
                shown(&p.name),
                // A JSON string prints itself with quotes; a property
                // value is not quoted on the disk or in `zfs get`.
                p.value
                    .as_str()
                    .map_or_else(|| p.value.to_string(), |text| shown(text).into_owned()),
                p.means
                    .as_ref()
                    .map_or(String::new(), |m| format!(" ({m})"))
            );
        }
        for w in &d.warnings {
            outln!("{:<width$}  warning: {w}", "");
        }
    }
    for e in &out.errors {
        outln!("error: {e}");
    }
    if let Some(diff) = &out.diff {
        outln!();
        outln!("compared with txg {} ({}):", diff.txg, diff.time);
        if diff.created_since.is_empty() && diff.destroyed_since.is_empty() {
            outln!("  no datasets created or destroyed");
        }
        for d in &diff.created_since {
            outln!(
                "  created    {:<width$}  {}  txg {}",
                shown(&d.name),
                d.kind,
                d.creation_txg
            );
        }
        for d in &diff.destroyed_since {
            outln!(
                "  destroyed  {:<width$}  {}  guid {}  -> zvolrescue dump {} … --txg {}",
                shown(&d.name),
                d.kind,
                d.guid,
                d.name,
                diff.txg
            );
        }
    }
}

/// Why a transaction group does not list.
enum NoList {
    /// The pool does not read there.
    Read(ReadError),
    /// The pool reads, and the root of its dataset tree does not.
    Tree(String),
}

impl NoList {
    /// A device refused a read and the run stops (N-10).
    fn stopped(&self) -> bool {
        matches!(self, NoList::Read(ReadError::Medium { .. }))
    }
}

impl std::fmt::Display for NoList {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NoList::Read(e) => write!(f, "{e}"),
            NoList::Tree(why) => write!(f, "the dataset tree does not read: {why}"),
        }
    }
}

fn walk_at<'r, 'a>(
    reader: &'r PoolReader<'a>,
    c: &Candidate,
    name: &str,
) -> Result<(DnodeArray<'r, 'a>, DatasetTree), NoList> {
    let mos = open_mos_at(reader, c).map_err(NoList::Read)?;
    let tree = walk(&mos, name).map_err(NoList::Read)?;
    // A tree whose root did not read lists nothing, and is not a pool
    // with no datasets: taken for the newest that reads it was an
    // empty table, a line of error and exit 0, with older transaction
    // groups that list everything never tried.
    if let Some(why) = tree.root_unread() {
        return Err(NoList::Tree(why.to_string()));
    }
    Ok((mos, tree))
}

/// The properties `d` has set, or the reason there are none to show.
///
/// An unreadable properties ZAP is not a reason to fail the listing:
/// everything else about the dataset is already in hand, so the failure
/// is reported in place of the properties and the row still prints.
fn properties_of(mos: &DnodeArray<'_, '_>, d: &Dataset) -> Vec<Property> {
    match read_properties(mos, d) {
        Ok(ps) => ps,
        Err(e) => vec![Property {
            name: "(unreadable)".into(),
            value: PropertyValue::Text(e.to_string()),
            meaning: None,
        }],
    }
}

/// What is added to "no verified uberblock" when the run was given
/// headers to read at and none of them served.
pub fn no_root_said(spec: &PoolSpec) -> &'static str {
    if spec.roots.is_some() {
        ", and --roots gave no object-set header to read at in their place"
    } else {
        ""
    }
}

/// Run `list`.
pub fn run(g: &Global, spec: &PoolSpec, opts: &Options) -> u8 {
    let sel = match (opts.txg, &opts.before) {
        (Some(t), _) => TxgSelect::Exact(t),
        (None, Some(b)) => match parse_timestamp(b) {
            Some(ts) => TxgSelect::Before(ts),
            None => {
                errln!(
                    "zvolrescue: --before wants an RFC 3339 time (YYYY-MM-DDTHH:MM[:SS][Z|±HH:MM]; UTC without an offset), a date that exists, or Unix seconds"
                );
                return exit::USAGE;
            }
        },
        (None, None) => TxgSelect::Newest,
    };
    let members = match open_members(spec) {
        Ok(x) => x,
        Err(code) => return zvol_common::end_early(g, "zvolrescue", spec, code),
    };
    let pool = match choose_pool(members.pools.clone(), spec.pool_guid.as_deref()) {
        Ok(p) => p,
        Err(code) => return zvol_common::end_early(g, "zvolrescue", spec, code),
    };
    let reader = PoolReader::new(&pool, members.devices()).with_base_offsets(&members.bases());
    // The uberblock rings' and the pool checkpoint, which no ring holds
    // once the pool has gone on for a while: a volume destroyed after a
    // checkpoint was whole there, and no run knew of the place.
    // And the headers `--roots` gave, where no uberblock leads to their
    // transaction groups (SPEC F-64).
    let candidates = members.candidates(&reader, &pool);
    let carved_txgs: Vec<u64> = candidates
        .iter()
        .filter(|c| c.carved.is_some())
        .map(|c| c.ub.txg)
        .collect();
    let checkpoint = candidates.iter().find(|c| c.checkpoint).map(|c| &c.ub);
    let checkpoint_txg = checkpoint.map(|u| u.txg);
    let checkpoint_time = checkpoint.map(|u| iso8601(u.timestamp));
    // `--txg` means that one. The newest, or the newest before a time,
    // means the newest that *reads* (F-10): a TXG the rings carry and
    // no block matches — a sync whose uberblocks reached the members
    // and whose MOS did not, a slot forged outright — verifies like any
    // other and leads nowhere. It is passed over, said on stderr and
    // listed in the record, for the next older one, the way `dump`
    // passes over a TXG that names a dataset it cannot read.
    let pick: Vec<&Candidate> = match sel {
        TxgSelect::Exact(_) => select_uberblock(&candidates, sel).into_iter().collect(),
        TxgSelect::Newest => candidates.iter().collect(),
        // A header found in raw space says no time: it is at or
        // before none.
        TxgSelect::Before(ts) => candidates
            .iter()
            .filter(|c| c.time().is_some_and(|t| t <= ts))
            .collect(),
    };
    if pick.is_empty() {
        if candidates.is_empty() {
            // Nothing was asked for that could not be had: there is no
            // verified uberblock at all, and "matches the requested TXG;
            // available: " with an empty list said neither.
            errln!(
                "zvolrescue: no verified uberblock on these members{}",
                no_root_said(spec)
            );
        } else if let TxgSelect::Before(ts) = sel {
            // A time was asked for, and the answer is in times: it
            // named the TXGs there are, which said nothing of when.
            match candidates
                .iter()
                .filter_map(|c| Some((c.time()?, c.ub.txg)))
                .min()
            {
                Some((time, txg)) => errln!(
                    "zvolrescue: no verified uberblock at or before {}; the oldest is txg {txg} at {}",
                    iso8601(ts),
                    iso8601(time)
                ),
                // Every one of them is a header found in raw space.
                None => errln!(
                    "zvolrescue: --before chooses by the time an uberblock says, and no uberblock is left: a header of --roots says none; --txg N reads one of {}",
                    carved_txgs
                        .iter()
                        .map(|t| t.to_string())
                        .collect::<Vec<_>>()
                        .join(" ")
                ),
            }
        } else {
            errln!(
                "zvolrescue: no verified uberblock matches the requested TXG; available: {}",
                candidates
                    .iter()
                    .map(|c| c.ub.txg.to_string())
                    .collect::<Vec<_>>()
                    .join(" ")
            );
        }
        return zvol_common::end_early(g, "zvolrescue", spec, exit::UNRECOVERABLE);
    }
    let mut unreadable = Vec::new();
    let mut found = None;
    for (i, c) in pick.iter().enumerate() {
        match walk_at(&reader, c, &pool.name) {
            Ok(t) => {
                found = Some((*c, t));
                break;
            }
            Err(e) => {
                // A device that refused a read has stopped the run
                // (N-10): no older TXG is tried on it.
                let stopped = e.stopped();
                let more = !stopped && i + 1 < pick.len();
                // One TXG asked for by name gets the verdict below and
                // not a progress line first.
                if !g.quiet && pick.len() > 1 {
                    errln!(
                        "zvolrescue: txg {}: unreadable ({e}){}",
                        c.ub.txg,
                        if more { "; trying an older TXG" } else { "" }
                    );
                }
                unreadable.push(UnreadableAt {
                    txg: c.ub.txg,
                    error: e.to_string(),
                });
                if stopped {
                    break;
                }
            }
        }
    }
    let Some((chosen, (mos, tree))) = found else {
        let newest = &pick[0];
        let first = unreadable.first().expect("one TXG was tried");
        if unreadable.len() == 1 {
            errln!(
                "zvolrescue: cannot read the pool at txg {}: {}",
                first.txg,
                first.error
            );
        } else {
            errln!(
                "zvolrescue: cannot read the pool at any of {} verified TXG(s) (newest: txg {}: {})",
                unreadable.len(),
                first.txg,
                first.error
            );
        }
        // The run ends the way every run ends: a device may have
        // refused a read on the way to the dataset tree, and that
        // is exit 7 and an incident on record, not a bare 3.
        let out = ListOut {
            pool: pool.name.clone(),
            pool_guid: format!("{:#018x}", pool.guid),
            members: members.paths.clone(),
            txg: newest.ub.txg,
            time: zvol_common::members::time_said(newest),
            available_txgs: candidates.iter().map(|c| c.ub.txg).collect(),
            carved_txgs,
            carved_root: members.carved_record(newest),
            checkpoint_txg,
            checkpoint_time,
            unreadable_at: unreadable,
            removed_since: Vec::new(),
            features: Vec::new(),
            features_error: None,
            datasets: Vec::new(),
            errors: Vec::new(),
            diff: None,
        };
        let json = serde_json::to_value(&out).expect("serialisable");
        if g.format == Format::Json {
            println!(
                "{}",
                serde_json::to_string_pretty(&json).expect("serialisable")
            );
        }
        return finish(g, &members, &json, exit::UNRECOVERABLE);
    };
    let keep = |d: &Dataset| opts.recursive || !d.snapshot;
    // A transaction group from before a device removal listed without a
    // word, exit 0, while half the blocks of its volumes were on a vdev
    // the run did not know.
    let removed_since =
        zvol_common::members::say_before_removal(g.quiet, &mos, &pool, chosen.ub.txg);
    if let (false, Some(said)) = (g.quiet, members.carved_said(chosen)) {
        errln!("zvolrescue: {said}");
    }
    let (features, features_error) = match pool_features(&mos) {
        Ok(fs) => (fs.into_iter().map(FeatureOut::from).collect(), None),
        Err(e) => (Vec::new(), Some(e.to_string())),
    };
    let mut out = ListOut {
        pool: pool.name.clone(),
        pool_guid: format!("{:#018x}", pool.guid),
        members: members.paths.clone(),
        txg: chosen.ub.txg,
        time: zvol_common::members::time_said(chosen),
        available_txgs: candidates.iter().map(|c| c.ub.txg).collect(),
        carved_txgs,
        carved_root: members.carved_record(chosen),
        checkpoint_txg,
        checkpoint_time,
        unreadable_at: unreadable,
        removed_since,
        features,
        features_error,
        datasets: tree
            .datasets
            .iter()
            .filter(|d| keep(d))
            .map(|d| dataset_out(d, opts.properties.then(|| properties_of(&mos, d))))
            .collect(),
        errors: tree.errors.clone(),
        diff: None,
    };
    let mut code = 0;
    if let Some(other_txg) = opts.diff {
        match select_uberblock(&candidates, TxgSelect::Exact(other_txg)) {
            None => {
                errln!("zvolrescue: --diff txg {other_txg} has no verified uberblock");
                code = exit::UNRECOVERABLE;
            }
            Some(other) => match walk_at(&reader, other, &pool.name).map(|(_, t)| t) {
                Err(e) => {
                    errln!("zvolrescue: cannot read the pool at txg {other_txg}: {e}");
                    code = exit::UNRECOVERABLE;
                }
                Ok(other_tree) => {
                    let here: Vec<&Dataset> = tree.datasets.iter().filter(|d| keep(d)).collect();
                    let there: Vec<&Dataset> =
                        other_tree.datasets.iter().filter(|d| keep(d)).collect();
                    out.diff = Some(DiffOut {
                        txg: other_txg,
                        time: zvol_common::members::time_said(other),
                        created_since: here
                            .iter()
                            .filter(|d| !there.iter().any(|o| o.guid == d.guid))
                            .map(|d| dataset_out(d, None))
                            .collect(),
                        destroyed_since: there
                            .iter()
                            .filter(|d| !here.iter().any(|o| o.guid == d.guid))
                            .map(|d| dataset_out(d, None))
                            .collect(),
                    });
                }
            },
        }
    }
    let json = serde_json::to_value(&out).expect("serialisable");
    match g.format {
        Format::Json => println!(
            "{}",
            serde_json::to_string_pretty(&json).expect("serialisable")
        ),
        Format::Text => print_text(&out),
    }
    // A newer TXG did not read and an older one is listed: the list may
    // be older than the pool's newest state, as `dump` and zvolfiles say
    // after the same.
    if let Some(newest) = out.unreadable_at.first() {
        errln!(
            "zvolrescue: listed at txg {}; txg {} did not read and was passed over, so what is listed may be older than the pool's newest state (exit 4)",
            out.txg,
            newest.txg
        );
        if code == 0 {
            code = exit::PARTIAL;
        }
    }
    // What is listed is not all there is: a part of the tree that did
    // not read is named in the list and is not a list that succeeded.
    if !out.errors.is_empty() {
        errln!(
            "zvolrescue: {} part(s) of the dataset tree did not read at txg {}; what is listed is not all there is (exit 4). An older TXG may list them: --txg",
            out.errors.len(),
            out.txg
        );
        if code == 0 {
            code = exit::PARTIAL;
        }
    }
    finish(g, &members, &json, code)
}

/// The end of every `list`, early or not: the medium incidents on
/// stderr and the stop, when one stopped the run, as the exit code
/// (SPEC F-33, N-10); then the evidence record, with them. `list`
/// writes nothing but its report on stdout.
fn finish(
    g: &Global,
    members: &zvol_common::members::Members,
    json: &serde_json::Value,
    code: u8,
) -> u8 {
    let code = if code == 0 && members.any_failed() {
        exit::EVIDENCE
    } else {
        code
    };
    zvol_common::end_run(
        g,
        "zvolrescue",
        json,
        code,
        &members.inputs(),
        Vec::new(),
        &members.ledger,
    )
}

#[cfg(test)]
mod properties_tests {
    use super::*;
    use zfs_ondisk::label::LABEL_SIZE;
    use zfs_read::dsl::open_mos;
    use zfs_read::fixture::{build_sample_mos, Alloc, Pool};
    use zfs_read::pool::assemble;
    use zfs_read::vdev::scan_device;
    use zvolrescue_io::{BlockSource, MemSource};

    /// A properties object that cannot be read is one row saying so,
    /// not a dataset that silently has no properties and not a `list`
    /// that dies on the one dataset whose ZAP is gone.
    #[test]
    fn an_unreadable_properties_object_is_one_row_that_says_so() {
        let mut pool = Pool::mirror("tank", 0x4242, 12).txgs(&[(100, 1)]);
        let mut members = vec![vec![0u8; (64 * LABEL_SIZE) as usize]];
        let mut a = Alloc::new(0x20_0000);
        build_sample_mos(&mut pool, &mut members, &mut a);
        pool.write_labels(0, &mut members[0]);
        let source = MemSource::new(members.remove(0));
        let scans = vec![scan_device(&source).ok()];
        let ub = scans[0].as_ref().expect("scan").labels[0]
            .best()
            .expect("ub")
            .ub
            .clone();
        let assembly = assemble(&scans).into_iter().next().expect("one pool");
        let reader = PoolReader::new(&assembly, vec![Some(&source as &dyn BlockSource)]);
        let mos = open_mos(&reader, &ub).expect("MOS");
        let tree = walk(&mos, "tank").expect("tree");
        let disk0 = tree.get("tank/vm/disk0").expect("the volume");

        let intact = properties_of(&mos, disk0);
        assert_eq!(intact.len(), 3, "{intact:?}");
        assert_eq!(intact[0].name, "compression");

        let mut broken = disk0.clone();
        broken.props_zapobj = 999_999;
        let rows = properties_of(&mos, &broken);
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!(rows[0].name, "(unreadable)");
        assert!(
            matches!(&rows[0].value, PropertyValue::Text(t) if !t.is_empty()),
            "{rows:?}"
        );
        assert_eq!(rows[0].meaning, None);
    }
}
