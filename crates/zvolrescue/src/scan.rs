//! `scan`: what is on these devices — labels, configuration, uberblocks,
//! TXG window, and the pools that can be assembled from them.
//!
//! Verbosity drives the detail: `-v` lists every uberblock and corrupt ring
//! slot; `-vv` prints the full configuration nvlist of each device's best
//! label.

use std::path::{Path, PathBuf};
use zvol_common::{errln, outln};

use serde::Serialize;
use serde_json::{json, Map, Value as Json};
use zfs_ondisk::checksum::ChecksumStatus;
use zfs_ondisk::geom::GeomMeta;
use zfs_ondisk::label::{pool_state_name, LabelConfig};
use zfs_ondisk::nvlist::{NvList, Value};
use zfs_read::dsl::gone_tops_of;
use zfs_read::pool::{assemble, PoolAssembly};
use zfs_read::vdev::{DeviceScan, LabelScan};
use zfs_read::zeropoint::{
    find as find_zero_point, geom_metadata, partition_table, scan_with_recovered_base_opts, Search,
};
use zvolrescue_io::{BlockSource, FileSource};

use zvol_common::timefmt::iso8601;
use zvol_common::{evidence, exit, Format, Global, OpenOpts, WriteGuard};

#[derive(Debug, Serialize)]
struct UberblockOut {
    slot: usize,
    txg: u64,
    timestamp: u64,
    time: String,
    version: u64,
    guid_sum: String,
    rootbp_birth: u64,
    endian: &'static str,
    checksum: &'static str,
    mmp: bool,
    checkpoint_txg: u64,
}

#[derive(Debug, Serialize)]
struct CorruptSlot {
    slot: usize,
    reason: String,
}

#[derive(Debug, Serialize)]
struct LabelOut {
    index: usize,
    offset: u64,
    config_checksum: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    config_error: Option<String>,
    label_txg: Option<u64>,
    slot_shift: u32,
    slots: usize,
    valid: usize,
    verified: usize,
    empty_slots: usize,
    corrupt_slots: usize,
    best_txg: Option<u64>,
    best_time: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    uberblocks: Vec<UberblockOut>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    corrupt: Vec<CorruptSlot>,
}

#[derive(Debug, Serialize)]
struct ConfigOut {
    name: Option<String>,
    pool_guid: Option<String>,
    state: Option<&'static str>,
    txg: Option<u64>,
    version: Option<u64>,
    vdev_guid: Option<String>,
    top_guid: Option<String>,
    top_vdev: Option<String>,
    ashift: Option<u64>,
    vdev_children: Option<u64>,
    hostid: Option<String>,
    hostname: Option<String>,
    features_for_read: Vec<String>,
    /// Active read-incompatible features this build cannot account for
    /// (SPEC F-70). Present whenever there are any: `scan` is the
    /// command that says what is on a disk, and this is on it.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    unaccounted_features: Vec<String>,
}

#[derive(Debug, Serialize)]
struct DeviceOut {
    path: PathBuf,
    size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    best_label: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    config: Option<ConfigOut>,
    /// Full nvlist of the best label (only with `-vv`).
    #[serde(skip_serializing_if = "Option::is_none")]
    nvlist: Option<Json>,
    labels: Vec<LabelOut>,
    /// Highest verified TXG across all labels — where `zpool import` would start.
    newest_txg: Option<u64>,
    /// Lowest verified TXG still present — how far back a rollback could reach.
    oldest_txg: Option<u64>,
    /// Zero points confirmed from uberblock checksums, best first. Filled
    /// in when the labels cannot say where the vdev starts, or on request.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    zero_point: Vec<ZeroPointOut>,
    /// The labels do not verify and the surface was not searched for
    /// anchors: a block device, without `--surface-scan-on-device`
    /// (SPEC N-10).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    surface_scan_refused: bool,
    /// Where this device's vdev begins, when that is not offset 0.
    #[serde(skip_serializing_if = "Option::is_none")]
    vdev_base: Option<u64>,
    /// How that was arrived at.
    #[serde(skip_serializing_if = "Option::is_none")]
    vdev_base_from: Option<&'static str>,
    /// The partition table of a whole-disk image, if it has one.
    #[serde(skip_serializing_if = "Option::is_none")]
    partitions: Option<TableOut>,
    /// Bytes the vdev occupies from its base, when something said it is
    /// shorter than what was opened: a partition's length, or the
    /// provider size GEOM metadata records (SPEC F-71).
    #[serde(skip_serializing_if = "Option::is_none")]
    vdev_size: Option<u64>,
    /// GEOM metadata in the device's last sector (SPEC F-71).
    #[serde(skip_serializing_if = "Option::is_none")]
    geom: Option<GeomOut>,
    /// What the imager's map says of this image (SPEC F-72), when one
    /// was given with `--map`.
    #[serde(skip_serializing_if = "Option::is_none")]
    map: Option<MapOut>,
    /// Every device node an operating system would offer this device
    /// or its partitions under, from what the disk itself says:
    /// `/dev/gpt/NAME`, `/dev/gptid/GUID`, `/dev/label/NAME`, and the
    /// Linux `by-partlabel`/`by-partuuid` forms. A pool's labels record
    /// one of these as a member's `path`, so a member whose own labels
    /// are gone can be matched to the leaf its siblings describe.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    names: Vec<String>,
}

/// What an imager could not read of an image (SPEC F-72).
#[derive(Debug, Clone, Serialize)]
struct MapOut {
    /// The mapfile.
    path: PathBuf,
    /// Bytes the imager did not finish.
    unreadable_bytes: u64,
    /// Ranges it did not finish, `[start, len]`, merged.
    unreadable: Vec<(u64, u64)>,
    /// Bytes per map status: `+` finished, `-` bad sector, `/`
    /// non-scraped, `*` non-trimmed, `?` non-tried.
    by_status: std::collections::BTreeMap<char, u64>,
    /// Label positions (0..=3) the unfinished ranges touch: where the
    /// pool's own account of itself was never read.
    labels_touched: Vec<usize>,
    /// What the map says was not read, in words.
    #[serde(skip)]
    said: String,
    /// Bytes the map describes past the image's end: it is the map of
    /// a larger disk, or the image was cut short. The counts above are
    /// of the image's own bytes.
    #[serde(skip_serializing_if = "is_zero")]
    beyond_image: u64,
    /// Those of them the map marks as read, which the image does not
    /// hold.
    #[serde(skip_serializing_if = "is_zero")]
    beyond_image_read: u64,
    /// That, in words.
    #[serde(skip)]
    misfit: Option<String>,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

/// What a GEOM class left in a provider's last sector (SPEC F-71).
#[derive(Debug, Clone, Serialize)]
struct GeomOut {
    class: &'static str,
    version: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    provsize: Option<u64>,
    /// The device node the class offered: `/dev/label/NAME`,
    /// `/dev/mirror/NAME`.
    #[serde(skip_serializing_if = "Option::is_none")]
    device: Option<String>,
}

fn geom_out(m: &GeomMeta) -> GeomOut {
    GeomOut {
        class: m.class,
        version: m.version,
        name: m.name.clone(),
        provsize: m.provsize,
        device: m.device_name(),
    }
}

/// How `scan` should look for a vdev's zero point (SPEC F-61).
#[derive(Debug, Default, Clone)]
pub struct ZeroPointOpts {
    /// Search every member, not only those whose labels are unusable.
    pub always: bool,
    /// Search the whole member instead of its first and last 64 MiB.
    pub whole: bool,
    /// Physical sizes to assume for the vdev when testing rear labels.
    pub psize_hints: Vec<u64>,
}

#[derive(Debug, Serialize)]
struct PartitionOut {
    index: usize,
    start: u64,
    length: u64,
    kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    /// The unique partition GUID: `gptid` on FreeBSD, `partuuid` on
    /// Linux.
    #[serde(skip_serializing_if = "Option::is_none")]
    guid: Option<String>,
    zfs: bool,
    /// GEOM metadata in the partition's last sector, when a class was
    /// configured on the partition itself (SPEC F-71).
    #[serde(skip_serializing_if = "Option::is_none")]
    geom: Option<GeomOut>,
}

#[derive(Debug, Serialize)]
struct TableOut {
    scheme: &'static str,
    sector: u64,
    partitions: Vec<PartitionOut>,
}

#[derive(Debug, Serialize)]
struct ZeroPointOut {
    /// Confirmed vdev base: subtract it from a physical offset.
    base: u64,
    /// Number of uberblocks whose checksum verified for this base.
    anchors: usize,
    /// Labels the anchors came from, e.g. `["L0", "L1"]`.
    labels: Vec<String>,
    /// TXG range the anchors cover.
    oldest_txg: u64,
    newest_txg: u64,
    /// Vdev size implied by a rear-label anchor, when one was found.
    #[serde(skip_serializing_if = "Option::is_none")]
    psize: Option<u64>,
    /// Logical birth of the root pointer in the newest anchor: the MOS
    /// this base would be read through.
    rootbp_birth: u64,
}

#[derive(Debug, Serialize)]
struct MemberOut {
    guid: String,
    path: Option<String>,
    present: Option<PathBuf>,
    /// A scanned device that carries this member's `path` as one of its
    /// own names — a GPT label, a `gptid`, a `glabel` — while no label
    /// on it says which leaf it is (SPEC F-71). The name is the disk's
    /// own account of what it was called; the binding is still
    /// confirmed by reading, which is what `--assume-member` does.
    #[serde(skip_serializing_if = "Option::is_none")]
    named_by: Option<PathBuf>,
    /// A dRAID's distributed spare: no device of its own, its slices on
    /// the dRAID's other children. It was listed as a member missing.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    distributed_spare: bool,
}

/// The GUIDs of the distributed spares under `node`.
fn distributed_spares(node: &zfs_ondisk::label::VdevNode, out: &mut Vec<u64>) {
    if node.kind == "dspare" {
        out.push(node.guid);
    }
    for c in &node.children {
        distributed_spares(c, out);
    }
}

/// A vdev as a layout template: the same shape `--hints` takes, so the
/// scan of a healthy pool can be kept and used to read a damaged one.
#[derive(Debug, Serialize)]
struct TreeOut {
    kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    nparity: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    draid_ndata: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    draid_nspares: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    draid_ngroups: Option<u64>,
    /// On the top-level vdev only, as the hints take it: its own
    /// `ashift`, which need not be the next vdev's.
    #[serde(skip_serializing_if = "Option::is_none")]
    ashift: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    members: Option<Vec<Option<String>>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    children: Option<Vec<TreeOut>>,
}

fn tree_out(
    node: &zfs_ondisk::label::VdevNode,
    members: &[MemberOut],
    ashift: Option<u64>,
) -> TreeOut {
    let leaf_path = |guid: u64| {
        members
            .iter()
            .find(|m| m.guid == hex(guid))
            .and_then(|m| m.present.as_ref())
            .map(|p| p.display().to_string())
    };
    let nested = node.children.iter().any(|c| !c.children.is_empty());
    TreeOut {
        kind: node.kind.clone(),
        nparity: node.nparity,
        draid_ndata: node.draid_ndata,
        draid_nspares: node.draid_nspares,
        draid_ngroups: node.draid_ngroups,
        ashift,
        // A disk that is a vdev by itself — a stripe's top, or a leaf
        // beside a spare inside a dRAID — is its own one member. It was
        // written with none, and the hints take no vdev without them:
        // the template of such a pool was no layout.
        members: if node.children.is_empty() {
            Some(vec![leaf_path(node.guid)])
        } else {
            (!nested).then(|| node.children.iter().map(|c| leaf_path(c.guid)).collect())
        },
        children: nested.then(|| {
            node.children
                .iter()
                .map(|c| tree_out(c, members, None))
                .collect()
        }),
    }
}

#[derive(Debug, Serialize)]
struct TopOut {
    id: u64,
    guid: String,
    name: String,
    kind: String,
    nparity: Option<u64>,
    ashift: Option<u64>,
    readable: bool,
    members: Vec<MemberOut>,
    /// The vdev as a layout template, in the shape `--hints` takes.
    tree: TreeOut,
}

#[derive(Debug, Serialize)]
struct PoolOut {
    name: String,
    guid: String,
    state: Option<&'static str>,
    txg: Option<u64>,
    vdev_children: Option<u64>,
    missing_tops: Vec<u64>,
    /// How many are missing: more than `missing_tops` lists when a label
    /// claims more top-level vdevs than it is worth naming one by one.
    missing_top_count: u64,
    /// Top-level vdevs the pool's own configuration says were removed
    /// (SPEC F-69): counted, described by no label, and not missing.
    /// Their blocks live on the vdevs that remain and are read through
    /// the mapping each left in the MOS.
    removed_tops: Vec<u64>,
    /// Top-level vdevs that are holes: where a log device was, and was
    /// removed. Counted so that the vdevs after them keep their ids,
    /// described by no label, holding nothing of the pool — and not
    /// missing.
    hole_tops: Vec<u64>,
    /// `device_removal` is active. When `missing_tops` is not empty as
    /// well, the MOS could not be asked which of them were removed —
    /// or they really are missing.
    device_removal: bool,
    readable: bool,
    hosts: Vec<HostOut>,
    devices: Vec<PathBuf>,
    tops: Vec<TopOut>,
    stale: Vec<StaleOut>,
    /// Devices this pool does not account for whose disk names contain
    /// the pool's name (SPEC F-71): `tank-d2` on a disk with no labels,
    /// next to a pool called `tank`. A hint about where the disk
    /// belonged, not evidence of it — nothing binds on this.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    name_hints: Vec<NameHintOut>,
    /// `hints`: the pool as read through the layout `--hints` gave (SPEC
    /// F-65), as `list` and `dump` read it with the same file, in place
    /// of what the labels assembled of it; absent, the labels'.
    #[serde(skip_serializing_if = "Option::is_none")]
    layout: Option<&'static str>,
}

#[derive(Debug, Serialize)]
struct NameHintOut {
    device: PathBuf,
    name: String,
}

/// Whether a member's recorded `path` and a device's name are the same
/// node. Labels record `/dev/gpt/tank-d0`; older ones, or ones written
/// on Linux, may drop the `/dev/`.
fn same_node(path: &str, name: &str) -> bool {
    let tail = |s: &str| s.strip_prefix("/dev/").unwrap_or(s).to_string();
    tail(path) == tail(name)
}

/// Every name each scanned device answers to, in device order.
fn device_names(out: &DeviceOut) -> Vec<String> {
    out.names.clone()
}

#[derive(Debug, Serialize)]
struct StaleOut {
    device: PathBuf,
    guid: Option<String>,
    txg: Option<u64>,
    reason: String,
}

#[derive(Debug, Serialize)]
struct HostOut {
    hostid: Option<String>,
    hostname: Option<String>,
}

#[derive(Debug, Serialize)]
struct ScanOut {
    devices: Vec<DeviceOut>,
    pools: Vec<PoolOut>,
}

fn hex(v: u64) -> String {
    format!("{v:#018x}")
}

/// Generic nvlist → JSON, for `-vv`.
fn nv_json(nv: &NvList) -> Json {
    let mut m = Map::new();
    for (name, v) in &nv.pairs {
        m.insert(name.clone(), value_json(v));
    }
    Json::Object(m)
}

fn value_json(v: &Value) -> Json {
    match v {
        Value::Boolean => Json::Bool(true),
        Value::Bool(b) => Json::Bool(*b),
        Value::Int(i) => json!(i),
        Value::Uint64(u) => json!(u),
        Value::Int64(i) => json!(i),
        Value::Double(d) => json!(d),
        Value::String(s) => Json::String(s.clone()),
        Value::Bytes(b) => json!(b),
        Value::IntArray(a) => json!(a),
        Value::Uint64Array(a) => json!(a),
        Value::Int64Array(a) => json!(a),
        Value::BoolArray(a) => json!(a),
        Value::StringArray(a) => json!(a),
        Value::List(l) => nv_json(l),
        Value::ListArray(a) => Json::Array(a.iter().map(nv_json).collect()),
        Value::Unknown { type_code, nelem } => json!({"unknown_type": type_code, "nelem": nelem}),
    }
}

fn config_out(c: &LabelConfig) -> ConfigOut {
    ConfigOut {
        name: c.name.clone(),
        pool_guid: c.pool_guid.map(hex),
        state: c.state.map(pool_state_name),
        txg: c.txg,
        version: c.version,
        vdev_guid: c.guid.map(hex),
        top_guid: c.top_guid.map(hex),
        top_vdev: c.tree.as_ref().map(|t| t.display_name()),
        ashift: c.ashift(),
        vdev_children: c.vdev_children,
        hostid: c.hostid.map(hex),
        hostname: c.hostname.clone(),
        features_for_read: c.features_for_read.clone(),
        unaccounted_features: zfs_ondisk::features::unaccounted(&c.features_for_read)
            .into_iter()
            .map(|(n, _)| n.to_string())
            .collect(),
    }
}

fn label_out(l: &LabelScan, detail: bool) -> LabelOut {
    let best = l.best();
    let empty_slots = l.empty_slots();
    let corrupt_slots = l.invalid.len() - empty_slots;
    let corrupt = if detail {
        l.invalid
            .iter()
            .filter(|(_, e)| *e != zfs_ondisk::ParseError::BadMagic(0))
            .map(|(slot, e)| CorruptSlot {
                slot: *slot,
                reason: e.to_string(),
            })
            .collect()
    } else {
        Vec::new()
    };
    let uberblocks = if detail {
        let mut list: Vec<UberblockOut> = l
            .uberblocks
            .iter()
            .map(|s| UberblockOut {
                slot: s.slot,
                txg: s.ub.txg,
                timestamp: s.ub.timestamp,
                time: iso8601(s.ub.timestamp),
                version: s.ub.version,
                guid_sum: hex(s.ub.guid_sum),
                rootbp_birth: s.ub.rootbp_birth(),
                endian: match s.ub.endian {
                    zfs_ondisk::Endian::Little => "little",
                    zfs_ondisk::Endian::Big => "big",
                },
                checksum: s.checksum.as_str(),
                mmp: s.ub.mmp_magic != 0,
                checkpoint_txg: s.ub.checkpoint_txg,
            })
            .collect();
        list.sort_by_key(|u| std::cmp::Reverse((u.txg, u.timestamp)));
        list
    } else {
        Vec::new()
    };
    LabelOut {
        index: l.index,
        offset: l.offset,
        config_checksum: l.phys_checksum.as_str(),
        config_error: l.config_error.as_ref().map(|e| e.to_string()),
        label_txg: l.config.as_ref().and_then(|c| c.u64("txg")),
        slot_shift: l.slot_shift,
        slots: l.slots,
        valid: l.uberblocks.len(),
        verified: l
            .uberblocks
            .iter()
            .filter(|s| s.checksum == ChecksumStatus::Ok)
            .count(),
        empty_slots,
        corrupt_slots,
        best_txg: best.map(|s| s.ub.txg),
        best_time: best.map(|s| iso8601(s.ub.timestamp)),
        uberblocks,
        corrupt,
    }
}

fn device_out(
    path: &Path,
    scan: &Option<DeviceScan>,
    size: u64,
    error: Option<String>,
    verbose: u8,
) -> DeviceOut {
    let mut out = DeviceOut {
        path: path.to_path_buf(),
        size,
        error,
        best_label: None,
        config: None,
        nvlist: None,
        labels: Vec::new(),
        newest_txg: None,
        oldest_txg: None,
        zero_point: Vec::new(),
        surface_scan_refused: false,
        vdev_base: None,
        vdev_base_from: None,
        partitions: None,
        vdev_size: None,
        geom: None,
        map: None,
        names: Vec::new(),
    };
    if let Some(s) = scan {
        out.vdev_base = (s.base != 0).then_some(s.base);
        out.vdev_base_from = s.base_source;
        out.vdev_size = (s.psize != s.size.saturating_sub(s.base)).then_some(s.psize);
        out.best_label = s.best_label;
        out.config = s.config().as_ref().map(config_out);
        if verbose >= 2 {
            out.nvlist = s
                .best_label
                .and_then(|i| s.labels[i].config.as_ref())
                .map(nv_json);
        }
        out.labels = s
            .labels
            .iter()
            .map(|l| label_out(l, verbose >= 1))
            .collect();
        out.newest_txg = s.newest_txg();
        out.oldest_txg = s.oldest_txg();
    }
    out
}

fn pool_out(p: &PoolAssembly, paths: &[PathBuf], names: &[Vec<String>]) -> PoolOut {
    // A device that carries the name a vacant leaf was recorded under.
    // Only a device that is not already a member of some pool and has
    // no verified configuration of its own is a candidate: a device
    // whose labels say what it is needs no name to say so.
    let unplaced: Vec<usize> = (0..paths.len())
        .filter(|&i| !p.devices.contains(&i) && !p.stale.iter().any(|m| m.device == i))
        .collect();
    let named_by = |path: &Option<String>| -> Option<PathBuf> {
        let path = path.as_deref()?;
        unplaced
            .iter()
            .find(|&&i| names[i].iter().any(|n| same_node(path, n)))
            .map(|&i| paths[i].clone())
    };
    let mut spares = Vec::new();
    for t in &p.tops {
        distributed_spares(&t.tree, &mut spares);
    }
    let member_out = |m: &zfs_read::pool::Member| MemberOut {
        guid: hex(m.guid),
        path: m.path.clone(),
        present: m.present.map(|i| paths[i].clone()),
        named_by: m.present.is_none().then(|| named_by(&m.path)).flatten(),
        distributed_spare: spares.contains(&m.guid),
    };
    let claimed: Vec<PathBuf> = p
        .tops
        .iter()
        .flat_map(|t| t.members.iter())
        .filter(|m| m.present.is_none())
        .filter_map(|m| named_by(&m.path))
        .collect();
    let pool_name = p.name.to_ascii_lowercase();
    let name_hints: Vec<NameHintOut> = unplaced
        .iter()
        .filter(|&&i| !claimed.contains(&paths[i]))
        .flat_map(|&i| {
            names[i]
                .iter()
                .filter(|n| {
                    let tail = n.rsplit('/').next().unwrap_or(n).to_ascii_lowercase();
                    !pool_name.is_empty() && tail.contains(&pool_name)
                })
                .map(move |n| NameHintOut {
                    device: paths[i].clone(),
                    name: n.clone(),
                })
        })
        .collect();
    PoolOut {
        name_hints,
        layout: None,
        name: p.name.clone(),
        guid: hex(p.guid),
        state: p.state.map(pool_state_name),
        txg: p.txg,
        vdev_children: p.vdev_children,
        missing_tops: p.missing_tops(),
        missing_top_count: p.missing_top_count(),
        removed_tops: p.removed_tops.clone(),
        hole_tops: p.hole_tops.clone(),
        device_removal: p
            .features_for_read
            .iter()
            .any(|f| f == "com.delphix:device_removal"),
        readable: p.readable(),
        hosts: p
            .hosts
            .iter()
            .map(|(id, name)| HostOut {
                hostid: id.map(hex),
                hostname: name.clone(),
            })
            .collect(),
        devices: p.devices.iter().map(|&i| paths[i].clone()).collect(),
        stale: p
            .stale
            .iter()
            .map(|m| StaleOut {
                device: paths[m.device].clone(),
                guid: m.guid.map(hex),
                txg: m.txg,
                reason: m.reason.clone(),
            })
            .collect(),
        tops: p
            .tops
            .iter()
            .map(|t| TopOut {
                id: t.id,
                guid: hex(t.guid),
                name: t.name.clone(),
                kind: t.kind.clone(),
                nparity: t.nparity,
                ashift: t.ashift,
                readable: t.readable(),
                members: t.members.iter().map(member_out).collect(),
                tree: tree_out(
                    &t.tree,
                    &t.members.iter().map(member_out).collect::<Vec<_>>(),
                    t.ashift,
                ),
            })
            .collect(),
    }
}

/// One line for a GEOM class found in a last sector.
fn print_geom(indent: &str, m: &GeomOut, vdev_size: Option<u64>) {
    let mut line = format!(
        "{indent}GEOM::{} v{} in the last sector",
        m.class.to_uppercase(),
        m.version
    );
    if let Some(d) = &m.device {
        line.push_str(&format!(": this was {d}"));
    }
    if let Some(p) = m.provsize {
        line.push_str(&format!(", provider {p} bytes"));
    }
    match m.class {
        "eli" => line.push_str(
            "; the member is geli-encrypted — attach it on a copy (geli attach) and scan the plaintext provider",
        ),
        "label" | "mirror" | "stripe" | "concat" | "raid3" | "raid" | "journal" | "cache"
        | "virstor" | "shsec" => {
            if let Some(v) = vdev_size {
                line.push_str(&format!("; the vdev is {v} bytes and its rear labels were read there"));
            }
        }
        _ => {}
    }
    outln!("{line}");
}

fn print_text(out: &ScanOut, verbose: u8) {
    for d in &out.devices {
        outln!("{}: {} bytes", d.path.display(), d.size);
        if let Some(e) = &d.error {
            outln!("  error: {e}");
            if d.surface_scan_refused {
                outln!(
                    "  zero point: not searched — a block device is not searched for anchors (SPEC N-10); image it and scan the image, or --surface-scan-on-device"
                );
            }
            continue;
        }
        if let Some(t) = &d.partitions {
            outln!(
                "  {} table, {}-byte sectors, {} partition(s):",
                t.scheme,
                t.sector,
                t.partitions.len()
            );
            for p in &t.partitions {
                outln!(
                    "    {:>2}  {:>14} + {:>14}  {}{}{}",
                    p.index,
                    p.start,
                    p.length,
                    p.kind,
                    match (&p.name, &p.guid) {
                        (Some(n), Some(g)) => format!("  {n:?}  gptid {g}"),
                        (Some(n), None) => format!("  {n:?}"),
                        (None, Some(g)) => format!("  gptid {g}"),
                        (None, None) => String::new(),
                    },
                    if p.zfs {
                        "  <- a ZFS partition type"
                    } else {
                        ""
                    },
                );
            }
        }
        if let (Some(base), Some(from)) = (d.vdev_base, d.vdev_base_from) {
            outln!("  this member's vdev begins at byte {base} ({from})");
        }
        if let Some(m) = &d.geom {
            print_geom("  ", m, d.vdev_size);
        }
        if let Some(t) = &d.partitions {
            for p in &t.partitions {
                if let Some(m) = &p.geom {
                    print_geom(&format!("    partition {}: ", p.index), m, None);
                }
            }
        }
        if !d.names.is_empty() {
            outln!("  named: {}", d.names.join("  "));
        }
        if let Some(m) = &d.map {
            outln!(
                "  imager's map {}: it says {}{}{}",
                m.path.display(),
                m.said,
                if m.labels_touched.is_empty() {
                    String::new()
                } else {
                    format!(
                        ", touching label(s) {}",
                        m.labels_touched
                            .iter()
                            .map(|i| format!("L{i}"))
                            .collect::<Vec<_>>()
                            .join(",")
                    )
                },
                if m.unreadable.is_empty() {
                    ""
                } else {
                    "; they are refused, not trusted (SPEC F-72)"
                }
            );
            if let Some(misfit) = &m.misfit {
                outln!("    {misfit}");
            }
        }
        match &d.config {
            Some(c) => {
                outln!(
                    "  pool {:?} guid {}  state {}  label txg {}  host {:?} ({})",
                    c.name.as_deref().unwrap_or("?"),
                    c.pool_guid.as_deref().unwrap_or("?"),
                    c.state.unwrap_or("?"),
                    c.txg.map_or("?".to_string(), |t| t.to_string()),
                    c.hostname.as_deref().unwrap_or("?"),
                    c.hostid.as_deref().unwrap_or("?"),
                );
                outln!(
                    "  vdev guid {}  ashift {}  in {} (top guid {}, pool has {} top-level vdev(s))",
                    c.vdev_guid.as_deref().unwrap_or("?"),
                    c.ashift.map_or("?".to_string(), |a| a.to_string()),
                    c.top_vdev.as_deref().unwrap_or("?"),
                    c.top_guid.as_deref().unwrap_or("?"),
                    c.vdev_children.map_or("?".to_string(), |n| n.to_string()),
                );
                if verbose >= 1 && !c.features_for_read.is_empty() {
                    outln!("  features_for_read: {}", c.features_for_read.join(" "));
                }
                // Not behind -v: a feature in use that this build cannot
                // account for is the difference between an answer and a
                // guess, and `scan` is where an operator looks first.
                if !c.unaccounted_features.is_empty() {
                    outln!(
                        "  NOT ACCOUNTED FOR: {} — reading this pool needs \
                         --ignore-unknown-features, and may be wrong (SPEC F-70)",
                        c.unaccounted_features.join(" ")
                    );
                }
            }
            None => outln!("  no readable ZFS label configuration"),
        }
        for l in &d.labels {
            let best = match (l.best_txg, &l.best_time) {
                (Some(t), Some(ts)) => format!("best txg {t} ({ts})"),
                _ => "no valid uberblocks".to_string(),
            };
            outln!(
                "  L{} @ {:>12}: config {}{}, uberblocks {}/{} valid ({} verified, {} empty, {} corrupt), {}{}",
                l.index,
                l.offset,
                l.config_checksum,
                l.label_txg.map_or(String::new(), |t| format!(" txg {t}")),
                l.valid,
                l.slots,
                l.verified,
                l.empty_slots,
                l.corrupt_slots,
                best,
                if d.best_label == Some(l.index) { "  <- best" } else { "" },
            );
            if let Some(e) = &l.config_error {
                outln!("      config: {e}");
            }
            for c in &l.corrupt {
                outln!("      slot {:>3}  {}", c.slot, c.reason);
            }
            for u in &l.uberblocks {
                outln!(
                    "      slot {:>3}  txg {:>12}  {}  v{}  rootbp birth {}  checksum {}{}{}",
                    u.slot,
                    u.txg,
                    u.time,
                    u.version,
                    u.rootbp_birth,
                    u.checksum,
                    if u.mmp { "  mmp" } else { "" },
                    if u.checkpoint_txg != 0 {
                        format!("  checkpoint {}", u.checkpoint_txg)
                    } else {
                        String::new()
                    }
                );
            }
        }
        match (d.oldest_txg, d.newest_txg) {
            (Some(lo), Some(hi)) => outln!("  verified txg window: {lo}..={hi}"),
            _ => outln!("  no verified ZFS uberblocks found"),
        }
        for z in &d.zero_point {
            outln!(
                "  zero point: base {} confirmed by {} uberblock checksum(s) in {}, txg {}..={}, vdev size {}, root pointer born txg {}",
                z.base,
                z.anchors,
                z.labels.join(","),
                z.oldest_txg,
                z.newest_txg,
                z.psize
                    .map_or("unknown".to_string(), |p| p.to_string()),
                z.rootbp_birth,
            );
        }
        if d.surface_scan_refused {
            outln!(
                "  zero point: not searched — a block device is not searched for anchors (SPEC N-10); image it and scan the image, or --surface-scan-on-device"
            );
        } else if d.config.is_none() && d.zero_point.is_empty() && d.error.is_none() {
            outln!("  zero point: no uberblock anchor found either");
        }
        if let Some(nv) = &d.nvlist {
            outln!("  label nvlist (L{}):", d.best_label.unwrap_or(0));
            let pretty = serde_json::to_string_pretty(nv).expect("serialisable");
            for line in pretty.lines() {
                outln!("    {line}");
            }
        }
    }
    for p in &out.pools {
        outln!();
        outln!(
            "pool {:?} guid {}: state {}, newest label txg {}, {} top-level vdev(s), {}",
            p.name,
            p.guid,
            p.state.unwrap_or("?"),
            p.txg.map_or("?".to_string(), |t| t.to_string()),
            p.vdev_children.map_or("?".to_string(), |n| n.to_string()),
            if p.readable() {
                "READABLE from scanned members"
            } else {
                "NOT readable from scanned members"
            }
        );
        if p.layout.is_some() {
            outln!("  assembled through the layout in --hints, not from its labels (SPEC F-65)");
        }
        for h in &p.hosts {
            outln!(
                "  seen on host {:?} ({})",
                h.hostname.as_deref().unwrap_or("?"),
                h.hostid.as_deref().unwrap_or("?")
            );
        }
        for t in &p.tops {
            outln!(
                "  {} (guid {}, ashift {}){}",
                t.name,
                t.guid,
                t.ashift.map_or("?".to_string(), |a| a.to_string()),
                if t.readable() { "" } else { "  NOT READABLE" }
            );
            for m in &t.members {
                outln!(
                    "    {} {:<24} {}",
                    m.guid,
                    m.path.as_deref().unwrap_or("-"),
                    match (&m.present, &m.named_by) {
                        (Some(p), _) => format!("present: {}", p.display()),
                        (None, _) if m.distributed_spare => {
                            "distributed spare: its slices lie on the dRAID's other children".to_string()
                        }
                        (None, Some(d)) => format!(
                            "MISSING; {} is named {} on its own disk (SPEC F-71) — bind it with --assume-member {}={} and the read confirms or refuses it",
                            d.display(),
                            m.path.as_deref().unwrap_or("-"),
                            d.display(),
                            m.guid
                        ),
                        (None, None) => "MISSING".to_string(),
                    }
                );
            }
        }
        for h in &p.name_hints {
            outln!(
                "  hint: {} is named {}, which contains this pool's name; a name says where a disk was, not what it is — nothing binds on it",
                h.device.display(),
                h.name
            );
        }
        for id in &p.removed_tops {
            outln!(
                "  top-level vdev #{id}: removed; its blocks live on the vdevs that remain and are read through the mapping it left in the MOS (SPEC F-69)"
            );
        }
        for id in &p.hole_tops {
            outln!(
                "  top-level vdev #{id}: a hole; a log device was removed from here, and nothing of the pool is on it"
            );
        }
        for id in &p.missing_tops {
            outln!("  top-level vdev #{id}: no scanned member describes it  MISSING");
        }
        let unlisted = p
            .missing_top_count
            .saturating_sub(p.missing_tops.len() as u64);
        if unlisted > 0 {
            outln!("  … and {unlisted} more top-level vdev(s) MISSING");
        }
        // A removed vdev is counted by `vdev_children` like any other and
        // has no member to find. The pool's configuration object is what
        // tells it from one whose disks were not given, and it was asked
        // above; a vdev still listed as missing here is one the MOS could
        // not vouch for — because it could not be read, or because the
        // vdev really is missing.
        if p.device_removal && !p.missing_tops.is_empty() {
            outln!(
                "  note: device_removal is active and the MOS could not say whether the vdev(s) above were removed; reading the pool at a txg whose MOS survives is what settles it (SPEC F-69)"
            );
        }
        for m in &p.stale {
            outln!(
                "  {} {} NOT USED: {}",
                m.guid.as_deref().unwrap_or("?"),
                m.device.display(),
                m.reason
            );
        }
    }
}

impl PoolOut {
    fn readable(&self) -> bool {
        self.readable
    }
}

impl TopOut {
    fn readable(&self) -> bool {
        self.readable
    }
}

/// Look for the vdev base of one member with [`zfs_read::zeropoint`].
fn zero_points(
    src: &FileSource,
    opts: &ZeroPointOpts,
    surface_scan_on_device: bool,
) -> (Vec<ZeroPointOut>, bool) {
    let search = Search {
        windows: if opts.whole {
            vec![(0, src.size())]
        } else {
            Vec::new()
        },
        psize_hints: opts.psize_hints.clone(),
        surface_scan_on_device,
        ..Search::default()
    };
    let found = match find_zero_point(src, &search) {
        Ok(f) => f,
        // The one refusal the search makes on its own: a block device
        // without --surface-scan-on-device (SPEC N-10).
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => return (Vec::new(), true),
        Err(_) => return (Vec::new(), false),
    };
    let out = found
        .iter()
        .map(|z| {
            let mut labels: Vec<String> = z
                .anchors
                .iter()
                .map(|a| match a.label {
                    Some(l) => format!("L{l}"),
                    None => "L?".to_string(),
                })
                .collect();
            labels.sort();
            labels.dedup();
            ZeroPointOut {
                base: z.base,
                anchors: z.anchors.len(),
                labels,
                oldest_txg: z.anchors.iter().map(|a| a.ub.txg).min().unwrap_or(0),
                newest_txg: z.newest_txg(),
                psize: z.implied_psize(),
                rootbp_birth: z.best().map(|a| a.ub.rootbp_birth()).unwrap_or(0),
            }
        })
        .collect();
    (out, false)
}

/// What `scan --emit-label` should write (SPEC F-67).
#[derive(Debug, Default, Clone)]
pub struct EmitOpts {
    /// Layout template to build the label from.
    pub hints: Option<PathBuf>,
    /// Where to write the label image.
    pub emit_label: Option<PathBuf>,
    /// Which member of the layout, as `TOP:LEAF`.
    pub emit_for: Option<String>,
    /// Which of the four label positions to seal it for.
    pub emit_label_index: Option<usize>,
}

/// Write the label of one member of a layout (SPEC F-67).
///
/// The bytes go where the operator asked and nowhere else: this never
/// touches an input, and the file it writes is to place on a *copy* of
/// the disk.
///
/// The label is the pool's own where the pool says what it is: its
/// configuration, read from the MOS through the layout, has the GUID of
/// the pool and of every vdev, their sizes and metaslab arrays and the
/// features a reader has to know, and a label is that configuration
/// seen from one member. The layout says which member the file is.
/// Written from the layout alone, the label named a pool "recovered",
/// GUID 0, where the run that wrote it had just shown the pool's own
/// name and GUID; and with those given it was still a label OpenZFS
/// does not take — no `features_for_read`, and vdev GUIDs made up here,
/// whose sum is not the one every uberblock records.
///
/// Where the configuration does not read, or does not hold the vdev in
/// the shape the layout gives it, the label is the template it was:
/// what the layout knows — pool name, TXG, vdev type, parity, ashift,
/// member order — with synthetic vdev GUIDs, and the geometry says so
/// and why.
fn emit_label(
    g: &Global,
    devices: &[PathBuf],
    opts: &EmitOpts,
    hinted: &zvol_common::members::Hinted,
    txg: Option<u64>,
    psize: u64,
) -> Result<Vec<PathBuf>, String> {
    let Some(out) = &opts.emit_label else {
        return Ok(Vec::new());
    };
    let layout = &hinted.layout;
    let (top, leaf) = match &opts.emit_for {
        None => (0usize, 0usize),
        Some(spec) => {
            let (t, l) = spec
                .split_once(':')
                .ok_or_else(|| format!("--emit-for {spec}: expected TOP:LEAF"))?;
            (
                t.trim()
                    .parse()
                    .map_err(|_| format!("--emit-for {spec}: TOP is not a number"))?,
                l.trim()
                    .parse()
                    .map_err(|_| format!("--emit-for {spec}: LEAF is not a number"))?,
            )
        }
    };
    let hint_top = layout.tops.get(top).ok_or_else(|| {
        format!(
            "--emit-for: the layout has {} top-level vdev(s)",
            layout.tops.len()
        )
    })?;
    // The members of a nested top are those of its groups, numbered in
    // vdev order as the layout lists them.
    let leaves = hint_top.leaves();
    if leaf >= leaves.len() {
        return Err(format!(
            "--emit-for: top {top} has {} member(s)",
            leaves.len()
        ));
    }
    let index = opts.emit_label_index.unwrap_or(0);
    // Both files were checked against what the run reads before this
    // was called.
    let meta = geometry_path(out);
    let own = match &hinted.config {
        Some(config) => zfs_read::hints::label_from_config(
            config,
            layout.name.as_deref(),
            top,
            leaf,
            leaves.len(),
        ),
        None => Err("the pool's configuration did not read through the layout".into()),
    };
    let (nv, template) = match own {
        Ok(nv) => (nv, None),
        Err(why) => (
            zfs_read::hints::label_nvlist(layout, top, leaf, txg.unwrap_or(0), None),
            Some(why),
        ),
    };
    let img = zfs_read::hints::label_image(&nv, index, psize)?;
    std::fs::write(out, &img).map_err(|e| format!("{}: {e}", out.display()))?;
    let guid = |key: &str| nv.u64(key).map(hex);
    // Reading settles the order of a raidz or a dRAID, where a member
    // in the wrong place fails checksums. The sides of a mirror hold
    // the same bytes: which of them a file is, only the layout says.
    let twin = {
        let group = group_of(hint_top, leaf);
        matches!(group.kind.as_str(), "mirror" | "replacing" | "spare") && group.members.len() > 1
    };
    let note = match &template {
        None => format!(
            "the pool's own configuration, read from its MOS through the layout: the GUIDs, sizes and features the pool recorded{}; place on a copy of the disk, never on the evidence",
            if twin {
                "; the members of a mirror hold the same bytes, so which of them this one is rests on the order in the layout alone"
            } else {
                ""
            }
        ),
        Some(why) => format!(
            "template only: synthetic vdev GUIDs, no feature flags ({why}); place on a copy of the disk, never on the evidence"
        ),
    };
    let mut json = json!({
        "label_index": index,
        "label_bytes": img.len(),
        "sealed_for_vdev_size": psize,
        "top": top,
        "leaf": leaf,
        "pool": nv.str("name"),
        "pool_guid": guid("pool_guid"),
        "top_guid": guid("top_guid"),
        "vdev_guid": guid("guid"),
        "config": if template.is_none() { "pool" } else { "template" },
        "ashift": layout.ashift_of(top),
        "txg": nv.u64("txg").filter(|t| *t != 0).or(txg),
        "kind": hint_top.kind,
        "nparity": hint_top.nparity,
        "draid_ndata": hint_top.draid_ndata,
        "draid_nspares": hint_top.draid_nspares,
        "draid_ngroups": hint_top.draid_ngroups,
        "members": leaves
            .iter()
            .map(|m| m.map(|i| devices[i].display().to_string()))
            .collect::<Vec<_>>(),
        "note": note,
    });
    if let Some(features) = nv.list("features_for_read") {
        json["features_for_read"] = features
            .pairs
            .iter()
            .map(|(name, _)| name.clone())
            .collect::<Vec<_>>()
            .into();
    }
    std::fs::write(
        &meta,
        serde_json::to_string_pretty(&json).expect("serialisable") + "\n",
    )
    .map_err(|e| format!("{}: {e}", meta.display()))?;
    if !g.quiet {
        errln!(
            "zvolrescue: wrote L{index} of {}:{} to {} ({} bytes) and its geometry to {}: {}",
            top,
            leaf,
            out.display(),
            img.len(),
            meta.display(),
            match &template {
                None => "the pool's own configuration, from its MOS".to_string(),
                Some(why) => format!("a template with made-up vdev GUIDs — {why}"),
            }
        );
    }
    Ok(vec![out.clone(), meta])
}

/// The group of a vdev that leaf `leaf` of it, in vdev order, is
/// directly in: the vdev itself, or a group nested in it.
fn group_of(top: &zfs_read::hints::TopHint, leaf: usize) -> &zfs_read::hints::TopHint {
    fn walk<'t>(
        g: &'t zfs_read::hints::TopHint,
        leaf: &mut usize,
    ) -> Option<&'t zfs_read::hints::TopHint> {
        if g.children.is_empty() {
            if *leaf < g.members.len() {
                return Some(g);
            }
            *leaf -= g.members.len();
            return None;
        }
        g.children.iter().find_map(|c| walk(c, leaf))
    }
    let mut at = leaf;
    walk(top, &mut at).unwrap_or(top)
}

/// Where `--emit-label FILE` puts the geometry: `FILE.json`, as the
/// manual says. It was `FILE` with its extension replaced, so
/// `--emit-label case.lbl` wrote over a `case.json` beside it that was
/// nobody's to write, and a label named `*.json` had to be refused.
fn geometry_path(label: &Path) -> PathBuf {
    let mut p = label.as_os_str().to_owned();
    p.push(".json");
    PathBuf::from(p)
}

/// The GUIDs of a pool read through a layout, from its own configuration
/// in the MOS: the layout names none, and the assembly made of it has
/// synthetic ones in their place (`0x1117…`), which `scan` would report
/// as the vdevs'. A top-level vdev or a leaf the configuration does not
/// describe at the same place keeps its synthetic GUID.
fn guids_from_config(pool: &mut zfs_read::pool::PoolAssembly, config: &zfs_ondisk::nvlist::NvList) {
    let Some(tops) = config
        .list("vdev_tree")
        .and_then(|t| t.list_array("children"))
    else {
        return;
    };
    for top in &mut pool.tops {
        let Some(c) = tops.iter().find(|c| c.u64("id") == Some(top.id)) else {
            continue;
        };
        if let Some(g) = c.u64("guid") {
            top.guid = g;
            top.tree.guid = g;
        }
        // The leaves, where the configuration has them directly under the
        // top-level vdev as the layout does: the tree and the members are
        // matched by GUID, so both take the same one.
        let leaves = c.list_array("children").unwrap_or(&[]);
        if leaves.len() == top.members.len() && top.tree.children.len() == leaves.len() {
            for ((m, node), l) in top
                .members
                .iter_mut()
                .zip(top.tree.children.iter_mut())
                .zip(leaves)
            {
                if let (Some(g), true) = (l.u64("guid"), node.guid == m.guid) {
                    m.guid = g;
                    node.guid = g;
                }
            }
        }
    }
}

/// Run `scan`.
pub fn run(
    g: &Global,
    devices: &[PathBuf],
    open: &OpenOpts,
    zp: &ZeroPointOpts,
    emit: &EmitOpts,
) -> u8 {
    // A device named twice — its path and a link to it — is scanned once,
    // as every other command reads it once.
    let mut once: Vec<PathBuf> = Vec::with_capacity(devices.len());
    for p in devices {
        match once.iter().find(|k| zvol_common::same_file(k, p)) {
            Some(first) => errln!(
                "zvolrescue: {} is {} again; read once",
                p.display(),
                first.display()
            ),
            None => once.push(p.clone()),
        }
    }
    let devices = &once[..];
    // A layout that does not parse is the run's to refuse before it
    // scans anything: without `--emit-label` nothing read the file, and
    // `scan --hints` passed one no other command would take.
    if let Some(Err(e)) = emit
        .hints
        .as_ref()
        .map(|f| zvol_common::hints::load(f, devices))
    {
        errln!("zvolrescue: {e}");
        return exit::USAGE;
    }
    let open = &match open.for_inputs(devices, "devices") {
        Ok(o) => o,
        Err(e) => {
            errln!("zvolrescue: {e}");
            return exit::USAGE;
        }
    };
    let mut scans: Vec<Option<DeviceScan>> = Vec::with_capacity(devices.len());
    let mut outs: Vec<DeviceOut> = Vec::with_capacity(devices.len());
    // Kept open past the loop: telling a removed top-level vdev from a
    // missing one means asking the pool's MOS (SPEC F-69).
    let mut sources: Vec<Option<FileSource>> = Vec::with_capacity(devices.len());
    for path in devices {
        let (scan, size, error, zero_point, surface_scan_refused, table, source) =
            match open.open(path) {
                Ok(src) => {
                    let (scan, error) =
                        match scan_with_recovered_base_opts(&src, open.surface_scan_on_device) {
                            Ok(s) => (Some(s), None),
                            Err(e) => (None, Some(e.to_string())),
                        };
                    let table = partition_table(&src).ok().flatten();
                    // A member whose four label configurations are all
                    // unusable still has its uberblock rings, and one slot
                    // fixes the base (SPEC F-61).
                    let unusable = scan.as_ref().is_none_or(|s| s.config().is_none());
                    let (zero_point, surface_scan_refused) = if zp.always || unusable {
                        zero_points(&src, zp, open.surface_scan_on_device)
                    } else {
                        (Vec::new(), false)
                    };
                    let surface_scan_refused = surface_scan_refused
                        || scan.as_ref().is_some_and(|s| s.surface_scan_refused);
                    (
                        scan,
                        src.size(),
                        error,
                        zero_point,
                        surface_scan_refused,
                        table,
                        Some(src),
                    )
                }
                Err(e) => (None, 0, Some(e.to_string()), Vec::new(), false, None, None),
            };
        let mut out = device_out(path, &scan, size, error, g.verbose);
        out.zero_point = zero_point;
        out.surface_scan_refused = surface_scan_refused;
        // What the disk says it is called (SPEC F-71): the GEOM class in
        // its last sector, and the name and GUID of each partition, with
        // any GEOM class configured on the partition itself.
        let src = source.as_ref();
        out.map = src.and_then(|s| s.map()).map(|m| {
            let labels_touched = out
                .labels
                .iter()
                .filter(|l| m.touches(l.offset, zfs_ondisk::label::LABEL_SIZE))
                .map(|l| l.index)
                .collect();
            MapOut {
                path: open
                    .maps
                    .iter()
                    .find(|(mem, _)| mem == path)
                    .map(|(_, f)| f.clone())
                    .unwrap_or_default(),
                unreadable_bytes: m.unreadable_bytes(),
                said: m.said(),
                unreadable: m.unreadable().to_vec(),
                by_status: m.by_status.clone(),
                labels_touched,
                beyond_image: m.beyond,
                beyond_image_read: m.beyond_read,
                misfit: m.misfit(),
            }
        });
        let geom_at = |end: u64| src.and_then(|s| geom_metadata(s, end).ok().flatten());
        out.geom = geom_at(size).map(|m| geom_out(&m));
        let mut names: Vec<String> = Vec::new();
        out.partitions = table.map(|t| TableOut {
            scheme: t.scheme,
            sector: t.sector,
            partitions: t
                .partitions
                .into_iter()
                .map(|p| {
                    names.extend(p.device_names());
                    let geom = geom_at(p.start + p.length).map(|m| geom_out(&m));
                    names.extend(geom.as_ref().and_then(|m| m.device.clone()));
                    PartitionOut {
                        index: p.index,
                        start: p.start,
                        length: p.length,
                        kind: p.kind,
                        name: p.name,
                        guid: p.guid,
                        zfs: p.zfs,
                        geom,
                    }
                })
                .collect(),
        });
        names.extend(out.geom.as_ref().and_then(|m| m.device.clone()));
        names.dedup();
        out.names = names;
        outs.push(out);
        scans.push(scan);
        sources.push(source);
        // The run is stopped: the devices after this one are not opened
        // (SPEC F-33, N-10).
        if open.ledger.stopped().is_some() {
            break;
        }
    }
    let mut assembled = assemble(&scans);
    {
        let opened: Vec<Option<&dyn BlockSource>> = sources
            .iter()
            .map(|s| s.as_ref().map(|s| s as &dyn BlockSource))
            .collect();
        let bases: Vec<u64> = scans
            .iter()
            .map(|s| s.as_ref().map_or(0, |s| s.base))
            .collect();
        for pool in &mut assembled {
            let gone = gone_tops_of(&scans, opened.clone(), &bases, pool, &[]);
            pool.note_gone(gone);
        }
    }
    // A layout given by hand is how `list` and `dump` read the pool with
    // the same file (SPEC F-65), and `scan --hints` reported only what
    // the labels assembled — no pool at all on members whose label
    // configurations are gone, where the others read it whole. The pool
    // read through the layout takes the place of the labels' account of
    // it, the members where the hints place them.
    let mut hinted_at = None;
    if let Some(Ok(hints)) = emit
        .hints
        .as_ref()
        .map(|f| zvol_common::hints::load(f, devices))
    {
        let opened: Vec<Option<&dyn BlockSource>> = sources
            .iter()
            .map(|s| s.as_ref().map(|s| s as &dyn BlockSource))
            .collect();
        let mut at: Vec<u64> = scans
            .iter()
            .map(|s| s.as_ref().map_or(0, |s| s.base))
            .collect();
        zvol_common::members::place_hinted(&hints.bases, &mut scans, &opened, &mut at);
        match zvol_common::members::identify_hinted(hints.layout, &scans, &opened, &at, &[]) {
            Ok(h) => {
                let mut pool = h.pool;
                if let Some(config) = &h.config {
                    guids_from_config(&mut pool, config);
                }
                let gone = gone_tops_of(&scans, opened.clone(), &at, &pool, &[]);
                pool.note_gone(gone);
                assembled.retain(|p| p.guid != pool.guid && p.name != pool.name);
                assembled.insert(0, pool);
                hinted_at = Some(0);
            }
            Err(e) => errln!("zvolrescue: {e}"),
        }
    }
    let names: Vec<Vec<String>> = outs.iter().map(device_names).collect();
    let pools: Vec<PoolOut> = assembled
        .iter()
        .enumerate()
        .map(|(i, p)| {
            let mut out = pool_out(p, devices, &names);
            if hinted_at == Some(i) {
                out.layout = Some("hints");
                out.vdev_children = out.vdev_children.or(Some(p.tops.len() as u64));
            }
            out
        })
        .collect();
    let out = ScanOut {
        devices: outs,
        pools,
    };

    let json = serde_json::to_value(&out).expect("serialisable");
    match g.format {
        Format::Json => {
            zvol_common::stream::json(&serde_json::to_string_pretty(&json).expect("serialisable"))
        }
        Format::Text => print_text(&out, g.verbose),
    }
    let mut written: Vec<evidence::FileRef> = Vec::new();
    let read = || {
        let mut read = devices.to_vec();
        read.extend(open.map_files());
        read
    };
    // The members are read by now, and what was found is on the record
    // whatever becomes of the label: a run whose label was refused or
    // could not be written ended with nothing in the evidence log.
    let without_label = |code: u8| {
        zvol_common::end_run(
            g,
            "zvolrescue",
            &json,
            code,
            &read(),
            Vec::new(),
            &open.ledger,
        )
    };
    if let Some(label) = &emit.emit_label {
        // The label is for a *copy* of the disk, and so is its geometry:
        // a member, the hints, a map, a device under any of them or a log
        // is refused before either file is written (exit 5).
        let mut reads = devices.to_vec();
        reads.extend(emit.hints.iter().cloned());
        for (member, map) in &open.maps {
            reads.push(member.clone());
            reads.push(map.clone());
        }
        let guard = WriteGuard::new(g, &reads);
        for path in [label.clone(), geometry_path(label)] {
            if let Err(code) = guard.refuse("zvolrescue", "--emit-label", &path) {
                return without_label(code);
            }
        }
        // Seal it for the size of the vdev on each member, the smallest of
        // them: the rear labels' position depends on it, and a label
        // sealed for the wrong size verifies nowhere. That is the bytes
        // from where the vdev begins — where the hints place it, or the
        // scan found it — to the end of its partition or of the device:
        // a member 1 MiB into a whole-disk image had its labels sealed for
        // the whole image, and the rear ones verified at neither end.
        let hints = match emit
            .hints
            .as_ref()
            .map(|f| zvol_common::hints::load(f, devices))
        {
            Some(Ok(h)) => h,
            Some(Err(e)) => {
                errln!("zvolrescue: {e}");
                return without_label(exit::USAGE);
            }
            None => {
                errln!("zvolrescue: --emit-label needs the layout: --hints FILE");
                return without_label(exit::USAGE);
            }
        };
        let bases = hints.bases.clone();
        let psize = out
            .devices
            .iter()
            .enumerate()
            .map(|(i, d)| {
                let base = bases
                    .get(i)
                    .copied()
                    .filter(|b| *b != 0)
                    .or(d.vdev_base)
                    .unwrap_or(0);
                let partition = d.partitions.as_ref().and_then(|t| {
                    t.partitions
                        .iter()
                        .find(|p| p.start == base)
                        .map(|p| p.length)
                });
                match (partition, d.vdev_size) {
                    (Some(len), _) => len,
                    (None, Some(len)) if Some(base) == d.vdev_base.or(Some(0)) => len,
                    _ => d.size.saturating_sub(base),
                }
            })
            .min()
            .unwrap_or(0);
        // The TXG the labels would have carried: the newest any member
        // verified, whether that came from a ring inside a label or from
        // an anchor found without one.
        let txg = out
            .devices
            .iter()
            .filter_map(|d| {
                d.newest_txg
                    .into_iter()
                    .chain(d.zero_point.iter().map(|z| z.newest_txg))
                    .max()
            })
            .max();
        // Which pool the layout is of, by the pool's own word: its
        // configuration in the MOS, read through the layout, with the
        // members where the hints place them.
        let hinted = {
            let opened: Vec<Option<&dyn BlockSource>> = sources
                .iter()
                .map(|s| s.as_ref().map(|s| s as &dyn BlockSource))
                .collect();
            let mut at: Vec<u64> = scans
                .iter()
                .map(|s| s.as_ref().map_or(0, |s| s.base))
                .collect();
            zvol_common::members::place_hinted(&hints.bases, &mut scans, &opened, &mut at);
            match zvol_common::members::identify_hinted(hints.layout, &scans, &opened, &at, &[]) {
                Ok(h) => h,
                Err(e) => {
                    errln!("zvolrescue: {e}");
                    return without_label(exit::USAGE);
                }
            }
        };
        match emit_label(g, devices, emit, &hinted, txg, psize) {
            Ok(files) => written.extend(
                files
                    .iter()
                    .filter_map(|p| evidence::FileRef::hashed(p).ok()),
            ),
            Err(e) => {
                errln!("zvolrescue: {e}");
                return without_label(exit::USAGE);
            }
        }
    }
    let mut code = if out.devices.iter().any(|d| d.error.is_some()) {
        exit::EVIDENCE
    } else {
        0
    };
    if out.devices.iter().any(|d| d.surface_scan_refused) {
        code = code.max(exit::REFUSED);
    }
    // A device refused a read: every incident on stderr, and the stop —
    // when one stopped the run — as the exit code (SPEC F-33, N-10).
    if let Some(medium) = zvol_common::report_medium(&open.ledger) {
        code = medium;
    }
    let inputs = read();
    g.log_evidence_with_incidents(
        "zvolrescue",
        &json,
        code,
        &inputs,
        written,
        &open.ledger.incidents(),
    )
}
