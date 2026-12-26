//! Walking the Meta Object Set into a dataset tree.
//!
//! Path: uberblock root pointer → MOS objset → dnode array → object 1
//! (the object directory ZAP) → `root_dataset` → DSL directory → children
//! ZAP and head dataset → recurse. Each head dataset's objset block gives
//! its type (filesystem / volume) and each dataset's `snapnames` ZAP gives
//! its snapshots.

use std::collections::BTreeSet;
use std::rc::Rc;

use zfs_ondisk::dmu::{ObjsetPhys, ObjsetType, OT_NEWTYPE};
use zfs_ondisk::dsl::{BpobjPhys, DeadlistPhys, DslDatasetPhys, DslDirPhys};
use zfs_ondisk::indirect::{self, Mapping, MappingPhys};
use zfs_ondisk::label::VdevNode;
use zfs_ondisk::nvlist::{self, NvList};
use zfs_ondisk::uberblock::Uberblock;
use zfs_ondisk::zap::Value;
use zfs_ondisk::Endian;

use crate::dmu::{DnodeArray, ObjectReader};
use crate::pool::{root_candidates, Candidate, CarvedRoot, PoolAssembly};
use crate::vdev::DeviceScan;
use crate::zap::read_zap;
use crate::zio::{PoolReader, ReadError};
use zvolrescue_io::{trace, BlockSource};

/// MOS object number of the object directory.
pub const OBJECT_DIRECTORY: u64 = 1;
/// Object-directory entry holding the pool checksum salt (`DMU_POOL_CHECKSUM_SALT`).
pub const CHECKSUM_SALT: &str = "org.illumos:checksum_salt";
/// Object-directory entry naming the packed nvlist of the pool's current
/// configuration (`DMU_POOL_CONFIG`).
pub const CONFIG: &str = "config";
/// Object-directory entry naming the ZAP of read-incompatible features,
/// each with the number of things that hold it active.
pub const FEATURES_FOR_READ: &str = "features_for_read";
/// Object-directory entry naming the ZAP of the features a pool can be
/// read without, each with the number of things that hold it active.
pub const FEATURES_FOR_WRITE: &str = "features_for_write";
/// Object-directory entry naming the ZAP of the transaction group each
/// feature was enabled in (`com.delphix:enabled_txg`).
pub const FEATURE_ENABLED_TXG: &str = "feature_enabled_txg";
/// Object-directory entry holding the uberblock a pool checkpoint put
/// aside (`DMU_POOL_ZPOOL_CHECKPOINT`): `uberblock_t` as an array of
/// 64-bit words.
pub const ZPOOL_CHECKPOINT: &str = "com.delphix:zpool_checkpoint";
/// Object number of the data object inside a zvol objset (`ZVOL_OBJ`).
pub const ZVOL_OBJ: u64 = 1;
/// Object number of the properties ZAP inside a zvol objset (`ZVOL_ZAP_OBJ`).
pub const ZVOL_ZAP_OBJ: u64 = 2;
/// Recursion bound on DSL directory depth.
pub const MAX_DEPTH: usize = 64;

/// ZAP attribute of a zapified DSL directory naming its DSL crypto key
/// object (`DD_FIELD_CRYPTO_KEY_OBJ`).
pub const CRYPTO_KEY_OBJ: &str = "com.datto:crypto_key_obj";

/// What an encrypted dataset's on-disk metadata says about its key,
/// read without any key: the DSL crypto key ZAP (`dsl_crypt.h`) of the
/// dataset's directory plus the key properties of its encryption root.
/// Wrapped keys, IV and MAC are kept for the unwrap step of phase 3.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Encryption {
    /// MOS object of the DSL crypto key ZAP.
    pub crypto_key_obj: u64,
    /// `DSL_CRYPTO_SUITE`: `ZIO_CRYPT_*` code (3..=5 AES-CCM, 6..=8 AES-GCM).
    pub suite: u64,
    /// `DSL_CRYPTO_GUID`: identifies the key (shared by clones).
    pub key_guid: u64,
    /// `DSL_CRYPTO_VERSION` (absent on the initial on-disk format = 0).
    pub key_version: u64,
    /// `DSL_CRYPTO_ROOT_DDOBJ`: directory of the encryption root, which
    /// holds the key properties below.
    pub root_ddobj: u64,
    /// `keyformat`, stored in the crypto key ZAP: 1 raw, 2 hex, 3 passphrase.
    pub keyformat: Option<u64>,
    /// `keylocation` property of the encryption root (`prompt` or a
    /// `file://` URI); the one value that lives in the directory's props ZAP.
    pub keylocation: Option<String>,
    /// `pbkdf2iters` (passphrase keys), from the crypto key ZAP.
    pub pbkdf2_iters: Option<u64>,
    /// `pbkdf2salt` (passphrase keys), the 64-bit salt as stored in the
    /// crypto key ZAP.
    pub pbkdf2_salt: Option<u64>,
    /// `DSL_CRYPTO_IV` (12 bytes) used to wrap the keys.
    pub iv: Vec<u8>,
    /// `DSL_CRYPTO_MAC` (16 bytes) of the wrapped keys.
    pub mac: Vec<u8>,
    /// `DSL_CRYPTO_MASTER_KEY_1`: the wrapped master key.
    pub wrapped_master_key: Vec<u8>,
    /// `DSL_CRYPTO_HMAC_KEY_1`: the wrapped HMAC key (64 bytes).
    pub wrapped_hmac_key: Vec<u8>,
}

impl Encryption {
    /// `zio_crypt_table` name of the suite.
    pub fn suite_name(&self) -> String {
        match self.suite {
            3 => "aes-128-ccm".into(),
            4 => "aes-192-ccm".into(),
            5 => "aes-256-ccm".into(),
            6 => "aes-128-gcm".into(),
            7 => "aes-192-gcm".into(),
            8 => "aes-256-gcm".into(),
            other => format!("suite-{other}"),
        }
    }

    /// `keyformat` property name.
    pub fn keyformat_name(&self) -> String {
        match self.keyformat {
            Some(1) => "raw".into(),
            Some(2) => "hex".into(),
            Some(3) => "passphrase".into(),
            Some(other) => format!("keyformat-{other}"),
            None => "?".into(),
        }
    }
}

/// Read the encryption facts of DSL directory `dir_obj`, or `None` when
/// the directory is not zapified or carries no crypto key object (an
/// unencrypted dataset).
pub fn read_encryption(
    mos: &DnodeArray<'_, '_>,
    dir_obj: u64,
) -> Result<Option<Encryption>, ReadError> {
    let dn = mos.get(dir_obj)?;
    // dmu_object_zapify() turns the directory dnode into a ZAP of type
    // DMU_OTN_ZAP_METADATA; a plain DMU_OT_DSL_DIR has no attributes.
    if dn.object_type & OT_NEWTYPE == 0 || dn.object_type & 0x1f != 4 {
        return Ok(None);
    }
    let attrs = read_zap(&mos.object(dir_obj)?)?;
    let Some(key_obj) = attrs
        .iter()
        .find(|e| e.name == CRYPTO_KEY_OBJ)
        .and_then(|e| e.value.as_u64())
    else {
        return Ok(None);
    };
    let entries = read_zap(&mos.object(key_obj)?)?;
    let u64_of = |name: &str| {
        entries
            .iter()
            .find(|e| e.name == name)
            .and_then(|e| e.value.as_u64())
    };
    let bytes_of = |name: &str| -> Vec<u8> {
        match entries.iter().find(|e| e.name == name).map(|e| &e.value) {
            Some(Value::Bytes(b)) => b.clone(),
            Some(Value::Ints { raw, .. }) => raw.clone(),
            _ => Vec::new(),
        }
    };
    let root_ddobj = u64_of("DSL_CRYPTO_ROOT_DDOBJ").unwrap_or(dir_obj);
    let mut enc = Encryption {
        crypto_key_obj: key_obj,
        suite: u64_of("DSL_CRYPTO_SUITE").unwrap_or(0),
        key_guid: u64_of("DSL_CRYPTO_GUID").unwrap_or(0),
        key_version: u64_of("DSL_CRYPTO_VERSION").unwrap_or(0),
        root_ddobj,
        keyformat: u64_of("keyformat"),
        keylocation: None,
        pbkdf2_iters: u64_of("pbkdf2iters"),
        pbkdf2_salt: u64_of("pbkdf2salt"),
        iv: bytes_of("DSL_CRYPTO_IV"),
        mac: bytes_of("DSL_CRYPTO_MAC"),
        wrapped_master_key: bytes_of("DSL_CRYPTO_MASTER_KEY_1"),
        wrapped_hmac_key: bytes_of("DSL_CRYPTO_HMAC_KEY_1"),
    };
    // keylocation is an ordinary property of the encryption root.
    let root = read_dir(mos, root_ddobj)?;
    if root.props_zapobj != 0 {
        let props = read_zap(&mos.object(root.props_zapobj)?)?;
        enc.keylocation = props
            .iter()
            .find(|e| e.name == "keylocation")
            .and_then(|e| e.value.as_str());
    }
    trace!(
        "dsl",
        "dir {dir_obj}: encrypted, crypto key obj {key_obj} suite {} ({}) guid {:#x} version {} root dir {root_ddobj} keyformat {} keylocation {:?} pbkdf2iters {:?}",
        enc.suite,
        enc.suite_name(),
        enc.key_guid,
        enc.key_version,
        enc.keyformat_name(),
        enc.keylocation,
        enc.pbkdf2_iters
    );
    Ok(Some(enc))
}

/// A dataset as seen at one TXG.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dataset {
    /// Full name, e.g. `tank/vm/disk0` or `tank/vm/disk0@snap`.
    pub name: String,
    /// MOS object number of the `DMU_OT_DSL_DATASET` dnode.
    pub object: u64,
    /// MOS object number of the owning DSL directory.
    pub dir_object: u64,
    /// `ds_guid`.
    pub guid: u64,
    /// Objset type, or `None` when the objset block could not be read.
    pub kind: Option<ObjsetType>,
    /// Snapshot rather than head dataset.
    pub snapshot: bool,
    /// `ds_creation_txg`.
    pub creation_txg: u64,
    /// `ds_creation_time` (Unix seconds).
    pub creation_time: u64,
    /// `ds_referenced_bytes`.
    pub referenced_bytes: u64,
    /// `ds_prev_snap_obj`.
    pub prev_snap_obj: u64,
    /// `dd_origin_obj` of the directory: the origin snapshot, if any.
    pub origin_obj: u64,
    /// A clone: the origin is a snapshot of some other dataset.
    ///
    /// Not the same as `origin_obj != 0`. OpenZFS gives every ordinary
    /// dataset an origin as well — the pool's own hidden `$ORIGIN`
    /// snapshot — so what makes a dataset a clone is an origin that is
    /// *not* that one (`dsl_dir_is_clone`).
    pub clone: bool,
    /// MOS object of the directory's properties ZAP.
    pub props_zapobj: u64,
    /// `volsize` for volumes, from the zvol objset's properties ZAP.
    pub volsize: Option<u64>,
    /// `volblocksize` for volumes: the data object's block size.
    pub volblocksize: Option<u64>,
    /// Encryption facts when the dataset is encrypted (no key needed).
    pub encryption: Option<Encryption>,
    /// The dataset's own `dsl_dataset_phys_t`.
    pub phys: DslDatasetPhys,
    /// Problems met while describing this dataset (never fatal).
    pub warnings: Vec<String>,
    /// The facts above that could not be read, by name: `type`,
    /// `volsize`, `volblocksize`, `encryption`. One that is `None` here
    /// is not known to be absent — what a history must not take for a
    /// change.
    pub unknown: Vec<&'static str>,
}

/// One property as a dataset's own ZAP holds it (SPEC F-14).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Property {
    /// The name exactly as the ZAP stores it, suffixes and all. A
    /// property received with the dataset rather than set on it is a
    /// second entry under a suffixed name, and renaming it here would
    /// lose the difference.
    pub name: String,
    /// The value as stored.
    pub value: PropertyValue,
    /// What the number means, where this build can show its working
    /// (`zfs_ondisk::props`). `None` leaves the number to speak.
    pub meaning: Option<String>,
}

/// A property value as the ZAP holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PropertyValue {
    /// An integer: every property ZFS defines itself, and the form a
    /// user property never takes.
    Number(u64),
    /// Text: user properties, and the few of ZFS's own that are names
    /// or paths rather than numbers.
    Text(String),
    /// Bytes that are not text, kept as they are rather than mangled.
    Raw(Vec<u8>),
}

impl PropertyValue {
    /// From what the ZAP holds.
    ///
    /// A single integer is a number. Several — which ZFS does not write
    /// for any property of its own, but a ZAP can hold — are shown as
    /// the list they are rather than as a debug dump. Bytes are text
    /// when they decode as such, with the trailing NUL of their on-disk
    /// form gone, and kept raw when they do not: a user property is a
    /// string on the disk, and mangling one to make it print would say
    /// something the pool does not.
    pub fn from_zap(value: Value) -> PropertyValue {
        match value {
            Value::U64(v) => PropertyValue::Number(v),
            Value::U64Array(a) if a.len() == 1 => PropertyValue::Number(a[0]),
            Value::U64Array(a) => {
                PropertyValue::Text(a.iter().map(u64::to_string).collect::<Vec<_>>().join(","))
            }
            Value::Bytes(b) => {
                let text = b.strip_suffix(&[0]).unwrap_or(&b);
                match std::str::from_utf8(text) {
                    Ok(t) => PropertyValue::Text(t.to_string()),
                    Err(_) => PropertyValue::Raw(b),
                }
            }
            Value::Ints { raw, .. } => PropertyValue::Raw(raw),
        }
    }

    /// How to print it.
    pub fn to_display(&self) -> String {
        match self {
            PropertyValue::Number(v) => v.to_string(),
            PropertyValue::Text(t) => t.clone(),
            PropertyValue::Raw(b) => b
                .iter()
                .map(|x| format!("{x:02x}"))
                .collect::<Vec<_>>()
                .join(""),
        }
    }
}

/// Read the properties set on `dataset` (SPEC F-14).
///
/// Only what was *set here* is on disk. A property nobody set is
/// inherited from an ancestor or is the pool's default, and neither is
/// written down anywhere — so this reports what the dataset holds and
/// leaves the rest to be read off the ancestors, which are in the same
/// tree. A snapshot has a ZAP of its own and it is usually empty: its
/// properties are its dataset's.
///
/// An unreadable or absent ZAP yields no properties rather than an
/// error for the head cases, because a dataset with none set has object
/// 0 here and that is not a failure.
pub fn read_properties(
    mos: &DnodeArray<'_, '_>,
    dataset: &Dataset,
) -> Result<Vec<Property>, ReadError> {
    let object = if dataset.snapshot {
        dataset.phys.props_obj
    } else {
        dataset.props_zapobj
    };
    if object == 0 {
        return Ok(Vec::new());
    }
    let entries = read_zap(&mos.object(object)?)?;
    trace!(
        "dsl",
        "{}: properties object {object}, {} entry(ies)",
        dataset.name,
        entries.len()
    );
    Ok(entries
        .into_iter()
        .map(|e| {
            let name = e.name;
            let value = PropertyValue::from_zap(e.value);
            let meaning = match &value {
                PropertyValue::Number(v) => zfs_ondisk::props::describe(&name, *v),
                _ => None,
            };
            Property {
                name,
                value,
                meaning,
            }
        })
        .collect())
}

/// Everything found in one MOS walk.
#[derive(Debug, Clone, Default)]
pub struct DatasetTree {
    /// Pool name (the root directory's name).
    pub pool_name: String,
    /// Datasets and snapshots in traversal order (parents before children,
    /// heads before their snapshots).
    pub datasets: Vec<Dataset>,
    /// Directories or datasets that could not be read, with the reason.
    pub errors: Vec<String>,
    /// Parts of the tree that could not be read, by the name they are
    /// under: what is there is not known from this tree — which is not
    /// the same as not there.
    pub unread: Vec<(String, Unread)>,
}

/// Which part of a directory's subtree could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unread {
    /// The directory itself: the dataset, its snapshots, its children.
    All,
    /// Its head dataset, and so the dataset and its snapshots.
    Head,
    /// Its children ZAP, and so everything below it.
    Children,
    /// The list of its snapshots, and so every one of them.
    Snapshots,
}

impl DatasetTree {
    /// Whether `name` lies where this tree could not be read.
    pub fn unread_at(&self, name: &str) -> bool {
        self.unread_part(name).is_some()
    }

    /// The part of the tree that could not be read and that `name` lies
    /// in, if it does.
    fn unread_part(&self, name: &str) -> Option<&str> {
        self.unread
            .iter()
            .find(|(u, what)| {
                let rest = name.strip_prefix(u.as_str());
                let own = rest.is_some_and(|r| r.is_empty() || r.starts_with('@'));
                let below = rest.is_some_and(|r| r.starts_with('/'));
                match what {
                    Unread::All => own || below,
                    Unread::Head => own,
                    Unread::Children => below,
                    Unread::Snapshots => rest.is_some_and(|r| r.starts_with('@')),
                }
            })
            .map(|(u, _)| u.as_str())
    }

    /// Why `name` cannot be told from this tree, when it lies where the
    /// tree did not read: what the walk said of that part. A dataset
    /// that is not among [`datasets`](Self::datasets) is absent only
    /// when this is `None`; where it is not, a run that took the
    /// dataset for absent went on to an older transaction group and
    /// read that one as though it were the newest there is.
    pub fn unread_why(&self, name: &str) -> Option<String> {
        let part = self.unread_part(name)?;
        let prefix = format!("{part}: ");
        Some(
            self.errors
                .iter()
                .find(|e| e.starts_with(&prefix))
                .cloned()
                .unwrap_or_else(|| format!("{part}: that part of the dataset tree did not read")),
        )
    }

    /// What did not read of the tree at `root` and below it, in the
    /// walk's words: a run over every dataset there has not come to the
    /// ones these held. The lists of snapshots count only with
    /// `snapshots`, for a run over those.
    pub fn unread_below(&self, root: &str, snapshots: bool) -> Vec<String> {
        let below = |name: &str| {
            name.strip_prefix(root)
                .is_some_and(|r| r.is_empty() || r.starts_with(['/', '@']))
        };
        let mut out: Vec<String> = Vec::new();
        for (part, what) in &self.unread {
            let of_snapshots = *what == Unread::Snapshots || part.contains('@');
            if !below(part) || (of_snapshots && !snapshots) {
                continue;
            }
            let prefix = format!("{part}: ");
            let mut said = self
                .errors
                .iter()
                .filter(|e| e.starts_with(&prefix))
                .peekable();
            if said.peek().is_none() {
                out.push(format!(
                    "{part}: that part of the dataset tree did not read"
                ));
            }
            for e in said {
                if !out.contains(e) {
                    out.push(e.clone());
                }
            }
        }
        out
    }

    /// The error the walk met at the root of the tree, when nothing of
    /// it read: no dataset at all, the pool's own among them. Such a
    /// tree is not a pool with no datasets.
    pub fn root_unread(&self) -> Option<&str> {
        match self.datasets.is_empty() {
            true => self.errors.first().map(String::as_str),
            false => None,
        }
    }
}

impl DatasetTree {
    /// Find by full name.
    pub fn get(&self, name: &str) -> Option<&Dataset> {
        self.datasets.iter().find(|d| d.name == name)
    }
}

/// Open the MOS behind `ub` and return its dnode array.
pub fn open_mos<'r, 'a>(
    reader: &'r PoolReader<'a>,
    ub: &Uberblock,
) -> Result<DnodeArray<'r, 'a>, ReadError> {
    let rootbp = zfs_ondisk::blkptr::BlkPtr::parse(&ub.rootbp, ub.endian)?;
    trace!(
        "dsl",
        "open MOS at txg {}: rootbp lsize {} psize {} {} {} birth {} dva0 vdev {} off {:#x}",
        ub.txg,
        rootbp.lsize,
        rootbp.psize,
        rootbp.compression.name(),
        rootbp.checksum.name(),
        rootbp.birth,
        rootbp.dva[0].vdev,
        rootbp.dva[0].offset
    );
    let block = reader.read_block(&rootbp, false)?;
    let os = ObjsetPhys::parse(&block.data, rootbp.endian)?;
    open_mos_objset(reader, os, rootbp.endian)
}

/// Open the MOS a candidate leads to: behind its uberblock, or under the
/// header found in raw space that it is (SPEC F-64).
pub fn open_mos_at<'r, 'a>(
    reader: &'r PoolReader<'a>,
    c: &Candidate,
) -> Result<DnodeArray<'r, 'a>, ReadError> {
    match &c.carved {
        Some(root) => {
            trace!(
                "dsl",
                "open MOS at txg {}: the header found at byte {} of device {} ({})",
                root.txg,
                root.offset,
                root.device,
                root.found.as_str()
            );
            open_mos_objset(reader, root.objset.clone(), Endian::Little)
        }
        None => open_mos(reader, &c.ub),
    }
}

/// What the MOS says of the read-incompatible features the labels say
/// nothing of. A pool's labels list the features active for read
/// (`features_for_read`), and the reader takes them from there; a pool
/// read through `--hints` has no label to take them from, and read
/// 2.4's gang headers as 512 bytes, zeroing every block behind one. The
/// MOS keeps the same list, with the count of what holds each feature
/// active: one held by anything is active at this transaction group.
fn learn_features(
    reader: &PoolReader<'_>,
    mos: &DnodeArray<'_, '_>,
    entries: &[zfs_ondisk::zap::Entry],
) {
    if reader.dynamic_gang() {
        return;
    }
    let Some(obj) = entries
        .iter()
        .find(|e| e.name == FEATURES_FOR_READ)
        .and_then(|e| e.value.as_u64())
    else {
        return;
    };
    match mos.object(obj).and_then(|o| read_zap(&o)) {
        Ok(features) => {
            let active = features.iter().any(|f| {
                f.name == "com.klarasystems:dynamic_gang_header"
                    && f.value.as_u64().is_some_and(|n| n > 0)
            });
            if active {
                trace!(
                    "dsl",
                    "the MOS has dynamic_gang_header active, and no label said so: gang headers are sized by their vdev"
                );
                reader.set_dynamic_gang();
            }
        }
        Err(e) => trace!(
            "dsl",
            "features_for_read (object {obj}) unreadable: gang headers stay 512 bytes: {e}"
        ),
    }
}

/// One feature a pool has enabled, as its MOS records it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolFeature {
    /// Its GUID, `org:name` (`com.delphix:async_destroy`).
    pub guid: String,
    /// What holds it active; 0 is enabled and not in use.
    pub refcount: u64,
    /// Whether a pool that has it active cannot be read without it
    /// (`features_for_read`, against `features_for_write`).
    pub for_read: bool,
    /// The transaction group it was enabled in, where the pool keeps
    /// that (`feature_enabled_txg`).
    pub enabled_txg: Option<u64>,
}

/// Every feature the pool has enabled, from the MOS at the transaction
/// group it was opened at: `features_for_read` and `features_for_write`,
/// each a ZAP of a feature's GUID and the count of what holds it active
/// — one that is not in either is disabled. This is what `zpool get
/// feature@…` reports as `active` or `enabled`, read from the pool and
/// not from a label. A pool from before feature flags (version < 5000)
/// has neither, and none.
pub fn pool_features(mos: &DnodeArray<'_, '_>) -> Result<Vec<PoolFeature>, ReadError> {
    let dir = object_directory(mos)?;
    let find = |name: &str| dir.iter().find(|(n, _)| n == name).map(|(_, o)| *o);
    let enabled_txg: Vec<(String, u64)> = match find(FEATURE_ENABLED_TXG) {
        Some(obj) => read_zap(&mos.object(obj)?)?
            .into_iter()
            .filter_map(|e| e.value.as_u64().map(|v| (e.name, v)))
            .collect(),
        None => Vec::new(),
    };
    let mut out = Vec::new();
    for (name, for_read) in [(FEATURES_FOR_READ, true), (FEATURES_FOR_WRITE, false)] {
        let Some(obj) = find(name) else { continue };
        for e in read_zap(&mos.object(obj)?)? {
            let Some(refcount) = e.value.as_u64() else {
                return Err(ReadError::Io(format!("{name}: {} is not a count", e.name)));
            };
            let txg = enabled_txg
                .iter()
                .find(|(n, _)| *n == e.name)
                .map(|(_, t)| *t);
            out.push(PoolFeature {
                guid: e.name,
                refcount,
                for_read,
                enabled_txg: txg,
            });
        }
    }
    out.sort_by(|a, b| a.guid.cmp(&b.guid));
    Ok(out)
}

/// The same, from an objset already in hand rather than one reached
/// through an uberblock's root pointer (SPEC F-64).
///
/// A pool whose uberblock rings are all gone has no root pointer to
/// follow, and the only way to the MOS is to find its `objset_phys_t`
/// in raw space and start from there. Everything after that — the
/// object directory, the checksum salt, the DSL — is the same work, so
/// it is the same code; what differs is only how the objset arrived.
pub fn open_mos_objset<'r, 'a>(
    reader: &'r PoolReader<'a>,
    os: ObjsetPhys,
    endian: Endian,
) -> Result<DnodeArray<'r, 'a>, ReadError> {
    trace!(
        "dsl",
        "MOS objset: type {} meta-dnode datablksz {} nlevels {} maxblkid {}",
        os.os_type.name(),
        os.meta_dnode.datablksz(),
        os.meta_dnode.nlevels,
        os.meta_dnode.maxblkid
    );
    if os.os_type != ObjsetType::Meta {
        return Err(ReadError::Io(format!(
            "root objset is {} not meta",
            os.os_type.name()
        )));
    }
    let mos = DnodeArray::new(reader, os.meta_dnode, endian);
    // The salt lives in the object directory, which is never itself
    // salted-checksummed; load it before anything else is read.
    let mut config = None;
    match mos.object(OBJECT_DIRECTORY).and_then(|o| read_zap(&o)) {
        Ok(entries) => {
            config = entries
                .iter()
                .find(|e| e.name == CONFIG)
                .and_then(|e| e.value.as_u64());
            let salt = entries
                .iter()
                .find(|e| e.name == CHECKSUM_SALT)
                .and_then(|e| match &e.value {
                    Value::Bytes(b) if b.len() == 32 => {
                        let mut s = [0u8; 32];
                        s.copy_from_slice(b);
                        Some(s)
                    }
                    _ => None,
                });
            trace!(
                "dsl",
                "checksum salt: {}",
                if salt.is_some() { "present" } else { "absent" }
            );
            reader.set_salt(salt);
            learn_features(reader, &mos, &entries);
        }
        Err(e) => trace!(
            "dsl",
            "object directory unreadable while looking for the checksum salt: {e}"
        ),
    }
    load_removed_vdevs(reader, &mos, config);
    Ok(mos)
}

/// Install the mappings of every top-level vdev that was removed from
/// this pool, so pointers that still name one can be translated (F-69).
///
/// `config` is the object the MOS object directory names as `config`,
/// which the caller has usually just read.
///
/// No label describes a removed vdev — removing it is what took its
/// members away — so the only account of it is the pool's own: the
/// packed configuration nvlist in the MOS, written at the transaction
/// group this MOS belongs to. A transaction group from before the
/// removal has no indirect vdev in its configuration and installs
/// nothing here; what its pointers into that vdev are read through is
/// the mapping the reader began with, the newest configuration's
/// ([`PoolAssembly::removed_maps`]).
///
/// Failure is not fatal and not silent. A pool that never had a vdev
/// removed has nothing here to find, and one that did but whose
/// configuration cannot be read is no worse off than before: its
/// pointers into the removed vdev are refused by name, which is what
/// they were.
pub fn load_removed_vdevs(reader: &PoolReader<'_>, mos: &DnodeArray<'_, '_>, config: Option<u64>) {
    let Some(config) = config else {
        trace!(
            "indirect",
            "no `config` object: nothing here says a vdev was removed"
        );
        return;
    };
    let nv = match read_packed_nvlist(mos, config) {
        Ok(nv) => nv,
        Err(e) => {
            trace!("indirect", "config object {config} unreadable: {e}");
            return;
        }
    };
    let Some(tree) = nv.list("vdev_tree") else {
        trace!("indirect", "config object {config} has no vdev_tree");
        return;
    };
    for child in tree.list_array("children").unwrap_or(&[]) {
        let node = VdevNode::from_nvlist(child);
        if node.kind != "indirect" {
            continue;
        }
        let Some(object) = node.indirect_object else {
            trace!(
                "indirect",
                "vdev {} is indirect but names no mapping object",
                node.id
            );
            continue;
        };
        match read_indirect_mapping(mos, object) {
            Ok(m) => reader.set_removed_mapping(node.id as u32, m),
            Err(e) => trace!(
                "indirect",
                "vdev {}: mapping object {object} unreadable: {e}",
                node.id
            ),
        }
    }
}

/// The pool checkpoint this MOS holds, when it holds one: the uberblock
/// `zpool checkpoint` put aside in the object directory.
///
/// From then until the checkpoint is discarded nothing the pool held is
/// freed, so the pool reads at that uberblock exactly as it was — a
/// volume destroyed since, whole — long after the transaction group has
/// left every uberblock ring. No label says a pool has one: the feature
/// is not among those a label names, and the uberblocks in the rings
/// carry `ub_checkpoint_txg` only after a rewind to it.
///
/// The words are the uberblock's fields as the host that wrote them had
/// them; a ZAP keeps integers in one byte order whatever the host's, so
/// they are numbers here and are laid out little-endian to be parsed.
/// The root pointer says for itself how the block it leads to is
/// written.
pub fn checkpoint_of(mos: &DnodeArray<'_, '_>) -> Result<Option<Uberblock>, ReadError> {
    let entries = mos.object(OBJECT_DIRECTORY).and_then(|o| read_zap(&o))?;
    let Some(entry) = entries.iter().find(|e| e.name == ZPOOL_CHECKPOINT) else {
        return Ok(None);
    };
    let Value::U64Array(words) = &entry.value else {
        return Err(ReadError::Io(format!(
            "{ZPOOL_CHECKPOINT} is not an array of 64-bit words"
        )));
    };
    let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    let ub =
        Uberblock::parse(&bytes).map_err(|e| ReadError::Io(format!("{ZPOOL_CHECKPOINT}: {e}")))?;
    if ub.txg == 0 {
        return Err(ReadError::Io(format!(
            "{ZPOOL_CHECKPOINT} is an uberblock of txg 0"
        )));
    }
    Ok(Some(ub))
}

/// Every transaction group the pool can be read at, newest first: those
/// of the uberblock rings ([`uberblock_candidates`]), those of the
/// headers found in raw space that the run was given (`roots`, SPEC
/// F-64) and, when the pool has one, its checkpoint.
///
/// The checkpoint is asked of the newest transaction group whose MOS
/// opens and whose object directory reads — the pool as an import would
/// find it. That MOS is read through `reader`, which keeps what it
/// reads: the run that goes on to read the same group asks no device
/// for it again (SPEC N-10). A checkpoint that was discarded is not
/// looked for in older groups: what it kept has been freed since.
///
/// Where the checkpoint's transaction group is still in a ring, that
/// candidate is the checkpoint and is marked; otherwise it is one more,
/// in its place by number.
pub fn txg_candidates(
    reader: &PoolReader<'_>,
    scans: &[Option<DeviceScan>],
    pool: &PoolAssembly,
    roots: &[CarvedRoot],
) -> Vec<Candidate> {
    let mut candidates = root_candidates(scans, pool, roots);
    let mut found = None;
    for c in &candidates {
        let kept = open_mos_at(reader, c).and_then(|mos| checkpoint_of(&mos));
        match kept {
            Ok(Some(ub)) if ub.txg >= c.ub.txg => trace!(
                "txg",
                "the MOS at txg {} keeps a checkpoint of txg {}, which is not before it: not taken",
                c.ub.txg,
                ub.txg
            ),
            Ok(Some(ub)) => found = Some((ub, c.device, c.label)),
            Ok(None) => trace!("txg", "the MOS at txg {} keeps no checkpoint", c.ub.txg),
            Err(e) => {
                trace!(
                    "txg",
                    "txg {}: whether there is a checkpoint did not read: {e}",
                    c.ub.txg
                );
                // A device that refused a read has stopped the run.
                if reader.medium_stop().is_none() {
                    continue;
                }
            }
        }
        break;
    }
    let Some((ub, device, label)) = found else {
        return candidates;
    };
    trace!("txg", "pool checkpoint: txg {} ({})", ub.txg, ub.timestamp);
    match candidates.iter_mut().find(|c| c.ub.txg == ub.txg) {
        Some(c) if c.ub.rootbp == ub.rootbp => c.checkpoint = true,
        // Two trees under one number, as an import with rewind leaves:
        // the ring's is what that number has meant to every run so far.
        Some(c) => trace!(
            "txg",
            "the ring holds another tree as txg {}: the checkpoint is not offered beside it",
            c.ub.txg
        ),
        None => {
            let at = candidates
                .iter()
                .position(|c| c.ub.txg < ub.txg)
                .unwrap_or(candidates.len());
            candidates.insert(
                at,
                Candidate {
                    ub,
                    device,
                    label,
                    checkpoint: true,
                    carved: None,
                },
            );
        }
    }
    candidates
}

/// The top-level vdevs the configuration of this MOS has as removed:
/// the ids of its indirect vdevs.
pub fn removed_at(mos: &DnodeArray<'_, '_>) -> Result<Vec<u64>, ReadError> {
    tops_of_kind(mos, "indirect")
}

/// The top-level vdevs the configuration of this MOS has as holes:
/// where a log device was, and was taken out. A hole holds nothing —
/// what a log device held was in the intent log, and removing it waits
/// for that to be applied — and leaves no mapping.
pub fn holes_at(mos: &DnodeArray<'_, '_>) -> Result<Vec<u64>, ReadError> {
    tops_of_kind(mos, "hole")
}

fn tops_of_kind(mos: &DnodeArray<'_, '_>, kind: &str) -> Result<Vec<u64>, ReadError> {
    let dir = object_directory(mos)?;
    let config = dir
        .iter()
        .find(|(n, _)| n == CONFIG)
        .map(|(_, v)| *v)
        .ok_or_else(|| ReadError::Io("object directory has no config".into()))?;
    let nv = read_packed_nvlist(mos, config)?;
    let tree = nv
        .list("vdev_tree")
        .ok_or_else(|| ReadError::Io(format!("config object {config} has no vdev_tree")))?;
    Ok(tree
        .list_array("children")
        .unwrap_or(&[])
        .iter()
        .map(VdevNode::from_nvlist)
        .filter(|n| n.kind == kind)
        .map(|n| n.id)
        .collect())
}

/// Which of the pool's removed top-level vdevs were still devices at
/// the transaction group `mos` is of: the pool says they were removed,
/// and this configuration does not yet. What that group has on them is
/// read through a mapping written after it, which holds what was
/// allocated when the removal ended and nothing that was freed before.
///
/// Empty when the configuration here does not read: nothing is said of
/// a removal that cannot be dated.
pub fn removed_since(mos: &DnodeArray<'_, '_>, pool: &PoolAssembly) -> Vec<u64> {
    if pool.removed_tops.is_empty() {
        return Vec::new();
    }
    let Ok(at) = removed_at(mos) else {
        return Vec::new();
    };
    pool.removed_tops
        .iter()
        .copied()
        .filter(|id| !at.contains(id))
        .collect()
}

/// What the pool itself says of the top-level vdevs no label
/// describes: those that were removed, with the mapping each left, and
/// those that are holes.
#[derive(Default)]
pub struct Gone {
    /// Removed vdevs that held data (indirect vdevs), and where their
    /// blocks went.
    pub removed: Vec<(u64, Rc<Mapping>)>,
    /// Holes: where a log device was.
    pub holes: Vec<u64>,
}

/// Which of a pool's undescribed top-level vdevs were taken out of it,
/// asked of the pool itself (SPEC F-69).
///
/// The labels count such a vdev in `vdev_children` and describe it
/// nowhere, so from the labels alone it is indistinguishable from a
/// member that was not given. The pool's configuration object in the
/// MOS is the only account that tells them apart, and this asks it
/// whenever there is something to ask about: an undescribed vdev. A
/// healthy pool with every member present never opens its MOS for
/// this. It was asked only where `device_removal` is active, which
/// every pool with an indirect vdev has — and a pool that gave up its
/// log device has a hole and no such feature: its hole was a vdev
/// missing, and the pool, every block of which read, "not readable".
///
/// Asked of the newest transaction group at which the configuration
/// reads, as the pool itself is then read (SPEC F-10) and as its
/// checkpoint and its configuration are asked for ([`txg_candidates`],
/// [`pool_config`]). It was asked of the newest group alone: where
/// that one's MOS did not open, the hole of a pool that read whole at
/// the group before it stayed a vdev missing, and the pool "not
/// readable".
///
/// Best-effort by design: a pool no MOS of which can be reached says
/// nothing, and the ids stay missing, which they may well be. Reading
/// the pool is what finds out.
pub fn gone_tops_of(
    scans: &[Option<DeviceScan>],
    devices: Vec<Option<&dyn BlockSource>>,
    bases: &[u64],
    pool: &PoolAssembly,
    roots: &[CarvedRoot],
) -> Gone {
    // A layout written by hand says which vdevs were taken out (SPEC
    // F-65): those have their mappings asked for as the undescribed
    // ones of a pool read by its labels have.
    let said_removed = pool
        .removed_tops
        .iter()
        .any(|id| !pool.removed_maps.contains_key(id));
    if !said_removed && pool.missing_tops().is_empty() {
        return Gone::default();
    }
    let candidates = root_candidates(scans, pool, roots);
    if candidates.is_empty() {
        trace!(
            "indirect",
            "pool {:?}: no verified uberblock, so which vdevs were removed stays unknown",
            pool.name
        );
        return Gone::default();
    }
    let reader = PoolReader::new(pool, devices).with_base_offsets(bases);
    for c in &candidates {
        // Opening the MOS loads the mappings of its indirect vdevs into
        // the reader; the holes are read from the same configuration.
        match open_mos_at(&reader, c).and_then(|mos| holes_at(&mos)) {
            Ok(holes) => {
                let removed: Vec<(u64, Rc<Mapping>)> = reader
                    .removed_mappings()
                    .into_iter()
                    .map(|(v, m)| (u64::from(v), m))
                    .collect();
                trace!(
                    "indirect",
                    "pool {:?}: the MOS at txg {} says top-level vdev(s) {:?} were removed, and {:?} are holes",
                    pool.name,
                    c.ub.txg,
                    removed.iter().map(|(v, _)| *v).collect::<Vec<_>>(),
                    holes
                );
                return Gone { removed, holes };
            }
            Err(e) => {
                trace!(
                    "indirect",
                    "pool {:?}: at txg {} which vdevs were removed did not read, and the group before it is asked: {e}",
                    pool.name,
                    c.ub.txg
                );
                // A device that refused a read has stopped the run.
                if reader.medium_stop().is_some() {
                    break;
                }
            }
        }
    }
    trace!(
        "indirect",
        "pool {:?}: no transaction group says which vdevs were removed, so that stays unknown",
        pool.name
    );
    Gone::default()
}

/// The removed vdevs of [`gone_tops_of`] alone.
pub fn removed_tops_of(
    scans: &[Option<DeviceScan>],
    devices: Vec<Option<&dyn BlockSource>>,
    bases: &[u64],
    pool: &PoolAssembly,
    roots: &[CarvedRoot],
) -> Vec<(u64, Rc<Mapping>)> {
    gone_tops_of(scans, devices, bases, pool, roots).removed
}

/// The pool's own configuration: the nvlist its MOS keeps under
/// `config`, at the newest TXG that reads through `pool`. It is what
/// the labels were written from — the pool's name and GUID, every vdev
/// with its GUID and the numbers its space is laid out by, the features
/// a reader has to know — and it is there when every label is gone: a
/// pool read through a hand-written layout says by it what it is
/// (SPEC F-65, F-67). Where no uberblock is left either, a header found
/// in raw space leads to it as well (`roots`, F-64).
pub fn pool_config(
    scans: &[Option<DeviceScan>],
    devices: Vec<Option<&dyn BlockSource>>,
    bases: &[u64],
    pool: &PoolAssembly,
    roots: &[CarvedRoot],
) -> Option<NvList> {
    let candidates = root_candidates(scans, pool, roots);
    let reader = PoolReader::new(pool, devices).with_base_offsets(bases);
    candidates.iter().find_map(|c| {
        let mos = open_mos_at(&reader, c).ok()?;
        let dir = object_directory(&mos).ok()?;
        let config = dir.iter().find(|(n, _)| n == CONFIG).map(|(_, v)| *v)?;
        read_packed_nvlist(&mos, config).ok()
    })
}

/// Read a `DMU_OT_PACKED_NVLIST` object.
///
/// The object's data is padded out to a block boundary; its bonus holds
/// the length that is really nvlist, so the padding is not handed to
/// the parser as though it were data.
fn read_packed_nvlist(mos: &DnodeArray<'_, '_>, object: u64) -> Result<NvList, ReadError> {
    let obj = mos.object(object)?;
    let stored = obj.dnode().endian.u64_at(&obj.dnode().bonus, 0);
    let len = stored
        .filter(|n| *n > 0 && *n <= obj.logical_size())
        .unwrap_or_else(|| obj.logical_size());
    let bytes = obj.read_range(0, len as usize)?;
    nvlist::parse_packed(&bytes).map_err(|e| ReadError::Io(format!("packed nvlist: {e}")))
}

/// Read one removed vdev's mapping object: `vdev_indirect_mapping_phys_t`
/// in the bonus, the entries in the data.
fn read_indirect_mapping(mos: &DnodeArray<'_, '_>, object: u64) -> Result<Mapping, ReadError> {
    let obj = mos.object(object)?;
    let endian = obj.dnode().endian;
    let phys = MappingPhys::parse(&obj.dnode().bonus, endian)
        .map_err(|e| ReadError::Io(format!("mapping bonus: {e}")))?;
    let len = phys
        .num_entries
        .saturating_mul(indirect::ENTRY_SIZE as u64)
        .min(obj.logical_size());
    trace!(
        "indirect",
        "mapping object {object}: {} entry(ies), max offset {:#x}, {} byte(s) mapped",
        phys.num_entries,
        phys.max_offset,
        phys.bytes_mapped
    );
    let data = obj.read_range(0, len as usize)?;
    Mapping::parse(&data, phys.num_entries, endian)
        .map_err(|e| ReadError::Io(format!("mapping entries: {e}")))
}

/// Read the object directory of the MOS as `(name, object)` pairs.
pub fn object_directory(mos: &DnodeArray<'_, '_>) -> Result<Vec<(String, u64)>, ReadError> {
    let obj = mos.object(OBJECT_DIRECTORY)?;
    Ok(read_zap(&obj)?
        .into_iter()
        .filter_map(|e| e.value.as_u64().map(|v| (e.name, v)))
        .collect())
}

/// Walk the whole dataset tree of the pool named `pool_name` from its MOS.
pub fn walk(mos: &DnodeArray<'_, '_>, pool_name: &str) -> Result<DatasetTree, ReadError> {
    let dir = object_directory(mos)?;
    trace!(
        "dsl",
        "object directory: {}",
        dir.iter()
            .map(|(n, v)| format!("{n}={v}"))
            .collect::<Vec<_>>()
            .join(" ")
    );
    let root = dir
        .iter()
        .find(|(n, _)| n == "root_dataset")
        .map(|(_, v)| *v)
        .ok_or_else(|| ReadError::Io("object directory has no root_dataset".into()))?;
    // A pool whose name nothing gave — a hand-written layout without one,
    // no label to read it from — is named by its own configuration, kept
    // in the MOS: every dataset was `?/…`, and none could be asked for by
    // the name it has.
    let from_config = (pool_name == "?")
        .then(|| {
            let config = dir.iter().find(|(n, _)| n == CONFIG).map(|(_, v)| *v)?;
            let nv = read_packed_nvlist(mos, config).ok()?;
            nv.str("name").map(str::to_string)
        })
        .flatten();
    let pool_name = from_config.as_deref().unwrap_or(pool_name);
    let mut tree = DatasetTree {
        pool_name: pool_name.to_string(),
        ..Default::default()
    };
    let origin_snap = origin_snapshot(mos, root);
    trace!("dsl", "$ORIGIN snapshot object: {origin_snap}");
    let mut seen = BTreeSet::new();
    walk_dir(mos, root, pool_name, 0, origin_snap, &mut tree, &mut seen);
    Ok(tree)
}

/// The object of `$ORIGIN@$ORIGIN`, the snapshot every dataset that is
/// not a clone descends from, or 0 when the pool has none.
///
/// It lives in a directory the walk skips (`$`-prefixed names are MOS
/// bookkeeping, not datasets), but its object number is what separates a
/// clone from an ordinary dataset, so it is looked up once per walk. A
/// pool that predates the mechanism simply has no `$ORIGIN`; then every
/// non-zero origin is a real one.
fn origin_snapshot(mos: &DnodeArray<'_, '_>, root_dir_obj: u64) -> u64 {
    let Ok(root) = read_dir(mos, root_dir_obj) else {
        return 0;
    };
    if root.child_dir_zapobj == 0 {
        return 0;
    }
    let Ok(children) = mos.object(root.child_dir_zapobj).and_then(|o| read_zap(&o)) else {
        return 0;
    };
    let Some(dir_obj) = children
        .iter()
        .find(|e| e.name == "$ORIGIN")
        .and_then(|e| e.value.as_u64())
    else {
        return 0;
    };
    let Ok(dir) = read_dir(mos, dir_obj) else {
        return 0;
    };
    if dir.head_dataset_obj == 0 {
        return 0;
    }
    read_dataset(mos, dir.head_dataset_obj).map_or(0, |d| d.prev_snap_obj)
}

fn walk_dir(
    mos: &DnodeArray<'_, '_>,
    dir_obj: u64,
    name: &str,
    depth: usize,
    origin_snap: u64,
    tree: &mut DatasetTree,
    seen: &mut BTreeSet<u64>,
) {
    if depth > MAX_DEPTH || !seen.insert(dir_obj) {
        tree.errors
            .push(format!("{name}: directory {dir_obj} revisited or too deep"));
        if depth > MAX_DEPTH {
            tree.unread.push((name.to_string(), Unread::All));
        }
        return;
    }
    let dir = match read_dir(mos, dir_obj) {
        Ok(d) => d,
        Err(e) => {
            trace!("dsl", "dir {dir_obj} ({name}): unreadable: {e}");
            tree.errors
                .push(format!("{name}: DSL directory {dir_obj}: {e}"));
            tree.unread.push((name.to_string(), Unread::All));
            return;
        }
    };
    trace!(
        "dsl",
        "dir {dir_obj} ({name}): head {} children zap {} props zap {} origin {} parent {}",
        dir.head_dataset_obj,
        dir.child_dir_zapobj,
        dir.props_zapobj,
        dir.origin_obj,
        dir.parent_obj
    );
    if dir.head_dataset_obj != 0 {
        match describe(mos, dir.head_dataset_obj, name, &dir, origin_snap) {
            Ok(mut head) => {
                let snaps = snapshots(mos, &head, name, origin_snap, tree);
                tree.datasets.push(head.clone());
                for s in snaps {
                    tree.datasets.push(s);
                }
                head.warnings.clear();
            }
            Err(e) => {
                tree.errors
                    .push(format!("{name}: dataset {}: {e}", dir.head_dataset_obj));
                // The head and its snapshots are unknown here; the
                // children below are walked as usual.
                tree.unread.push((name.to_string(), Unread::Head));
            }
        }
    }
    if dir.child_dir_zapobj == 0 {
        return;
    }
    let children = match mos.object(dir.child_dir_zapobj).and_then(|o| read_zap(&o)) {
        Ok(c) => c,
        Err(e) => {
            tree.errors.push(format!(
                "{name}: children ZAP {}: {e}",
                dir.child_dir_zapobj
            ));
            tree.unread.push((name.to_string(), Unread::Children));
            return;
        }
    };
    for child in children {
        let Value::U64(obj) = child.value else {
            continue;
        };
        // The MOS bookkeeping directories are not datasets.
        if child.name.starts_with('$') {
            continue;
        }
        let child_name = format!("{name}/{}", child.name);
        walk_dir(mos, obj, &child_name, depth + 1, origin_snap, tree, seen);
    }
}

/// Read a `dsl_dir_phys_t` from MOS object `obj`.
pub fn read_dir(mos: &DnodeArray<'_, '_>, obj: u64) -> Result<DslDirPhys, ReadError> {
    let d = mos.get(obj)?;
    Ok(DslDirPhys::parse(&d.bonus, d.endian)?)
}

/// Read a `dsl_dataset_phys_t` from MOS object `obj`.
pub fn read_dataset(mos: &DnodeArray<'_, '_>, obj: u64) -> Result<DslDatasetPhys, ReadError> {
    let d = mos.get(obj)?;
    Ok(DslDatasetPhys::parse(&d.bonus, d.endian)?)
}

fn describe(
    mos: &DnodeArray<'_, '_>,
    obj: u64,
    name: &str,
    dir: &DslDirPhys,
    origin_snap: u64,
) -> Result<Dataset, ReadError> {
    let phys = read_dataset(mos, obj)?;
    trace!(
        "dsl",
        "dataset {obj} ({name}): guid {:#x} creation txg {} snapnames {} prev {} next {} bp {}",
        phys.guid,
        phys.creation_txg,
        phys.snapnames_zapobj,
        phys.prev_snap_obj,
        phys.next_snap_obj,
        if phys.bp.is_hole() {
            "HOLE".to_string()
        } else {
            format!(
                "vdev {} off {:#x} birth {}",
                phys.bp.dva[0].vdev, phys.bp.dva[0].offset, phys.bp.birth
            )
        }
    );
    let mut warnings = Vec::new();
    let mut unknown = Vec::new();
    let mut volsize = None;
    let mut volblocksize = None;
    let encryption = match read_encryption(mos, phys.dir_obj) {
        Ok(e) => e,
        Err(e) => {
            warnings.push(format!("encryption metadata: {e}"));
            unknown.push("encryption");
            None
        }
    };
    let kind = if phys.bp.is_hole() {
        None
    } else {
        match mos.reader().read_block(&phys.bp, false) {
            Ok(b) => match ObjsetPhys::parse(&b.data, phys.bp.endian) {
                Ok(os) => {
                    if os.os_type == ObjsetType::Zvol {
                        let objs =
                            DnodeArray::new(mos.reader(), os.meta_dnode.clone(), phys.bp.endian);
                        match objs.get(ZVOL_OBJ) {
                            Ok(d) if !d.is_free() => volblocksize = Some(d.datablksz()),
                            Ok(_) => {
                                warnings.push("zvol data object is free".into());
                                unknown.push("volblocksize");
                            }
                            Err(e) => {
                                warnings.push(format!("zvol data object: {e}"));
                                unknown.push("volblocksize");
                            }
                        }
                        match objs.object(ZVOL_ZAP_OBJ).and_then(|o| read_zap(&o)) {
                            Ok(entries) => {
                                volsize = entries
                                    .iter()
                                    .find(|e| e.name == "size")
                                    .and_then(|e| e.value.as_u64());
                                if volsize.is_none() {
                                    warnings.push("zvol properties have no size".into());
                                    unknown.push("volsize");
                                }
                            }
                            Err(e) => {
                                warnings.push(format!("zvol properties: {e}"));
                                unknown.push("volsize");
                            }
                        }
                    }
                    Some(os.os_type)
                }
                Err(e) => {
                    warnings.push(format!("objset header: {e}"));
                    unknown.extend(["type", "volsize", "volblocksize"]);
                    None
                }
            },
            Err(e) => {
                warnings.push(format!("objset block: {e}"));
                unknown.extend(["type", "volsize", "volblocksize"]);
                None
            }
        }
    };
    Ok(Dataset {
        name: name.to_string(),
        object: obj,
        dir_object: phys.dir_obj,
        guid: phys.guid,
        kind,
        snapshot: phys.is_snapshot(),
        creation_txg: phys.creation_txg,
        creation_time: phys.creation_time,
        referenced_bytes: phys.referenced_bytes,
        prev_snap_obj: phys.prev_snap_obj,
        origin_obj: dir.origin_obj,
        clone: dir.origin_obj != 0 && dir.origin_obj != origin_snap,
        props_zapobj: dir.props_zapobj,
        volsize,
        volblocksize,
        encryption,
        phys,
        warnings,
        unknown,
    })
}

///
/// What cannot be read is put in `tree` as unread: dropped without a
/// word, a snapshot whose list did not read at one transaction group was
/// "destroyed" there and "made" again at the next.
fn snapshots(
    mos: &DnodeArray<'_, '_>,
    head: &Dataset,
    name: &str,
    origin_snap: u64,
    tree: &mut DatasetTree,
) -> Vec<Dataset> {
    let mut out = Vec::new();
    if head.phys.snapnames_zapobj == 0 {
        return out;
    }
    let entries = match mos
        .object(head.phys.snapnames_zapobj)
        .and_then(|o| read_zap(&o))
    {
        Ok(e) => e,
        Err(e) => {
            tree.errors.push(format!(
                "{name}: snapshot names ZAP {}: {e}",
                head.phys.snapnames_zapobj
            ));
            tree.unread.push((name.to_string(), Unread::Snapshots));
            return out;
        }
    };
    let dir = DslDirPhys {
        origin_obj: head.origin_obj,
        props_zapobj: head.props_zapobj,
        ..Default::default()
    };
    for e in entries {
        let Value::U64(obj) = e.value else { continue };
        let snap_name = format!("{name}@{}", e.name);
        match describe(mos, obj, &snap_name, &dir, origin_snap) {
            Ok(mut d) => {
                d.snapshot = true;
                out.push(d);
            }
            Err(err) => {
                tree.errors
                    .push(format!("{snap_name}: dataset {obj}: {err}"));
                tree.unread.push((snap_name, Unread::Head));
            }
        }
    }
    out.sort_by_key(|d| d.creation_txg);
    out
}

/// Byte order and reader access needed by the walk.
impl<'r, 'a> DnodeArray<'r, 'a> {
    /// The pool reader this array reads through.
    pub fn reader(&self) -> &'r PoolReader<'a> {
        self.meta_reader()
    }
}

/// Convenience: an [`ObjectReader`] for a MOS object by number.
pub fn mos_object<'r, 'a>(
    mos: &DnodeArray<'r, 'a>,
    obj: u64,
) -> Result<ObjectReader<'r, 'a>, ReadError> {
    mos.object(obj)
}

/// Byte order of MOS structures.
pub fn mos_endian(mos: &DnodeArray<'_, '_>) -> Endian {
    mos.endian()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixture::{build_sample_mos, destroyed_zvol_members, Alloc, Pool};
    use crate::pool::assemble;
    use crate::vdev::scan_device;
    use zfs_ondisk::blkptr;
    use zfs_ondisk::label::LABEL_SIZE;
    use zvolrescue_io::{BlockSource, MemSource};

    const SIZE: u64 = 64 * LABEL_SIZE;

    /// A dataset that is not in the tree is absent only where the tree
    /// read: where it did not, the walk's own word for that part is why
    /// the dataset cannot be told. And a tree with nothing in it and an
    /// error at its root is not a pool with no datasets.
    #[test]
    fn what_did_not_read_says_why_a_name_cannot_be_told() {
        let tree = DatasetTree {
            pool_name: "tank".to_string(),
            datasets: Vec::new(),
            errors: vec![
                "tank/other: dataset 9: every copy failed its checksum".to_string(),
                "tank/vm: DSL directory 71: every copy failed its checksum".to_string(),
            ],
            unread: vec![
                ("tank/other".to_string(), Unread::Head),
                ("tank/vm".to_string(), Unread::All),
            ],
        };
        assert_eq!(
            tree.unread_why("tank/vm/disk0").as_deref(),
            Some("tank/vm: DSL directory 71: every copy failed its checksum")
        );
        assert_eq!(
            tree.unread_why("tank/other@s").as_deref(),
            Some("tank/other: dataset 9: every copy failed its checksum")
        );
        assert_eq!(tree.unread_why("tank/other/below"), None);
        assert_eq!(tree.unread_why("tank/vmx"), None);
        assert_eq!(
            tree.root_unread(),
            Some("tank/other: dataset 9: every copy failed its checksum")
        );
        let empty = DatasetTree {
            pool_name: "tank".to_string(),
            datasets: Vec::new(),
            errors: Vec::new(),
            unread: Vec::new(),
        };
        assert_eq!(empty.root_unread(), None, "a pool with nothing in it");
    }

    /// What did not read covers what it says and no more: a name that
    /// only starts the same, `tank/vm2` beside `tank/vm`, is not under it.
    #[test]
    fn an_unread_part_covers_its_own_names_only() {
        let tree = |what| DatasetTree {
            unread: vec![("tank/vm".to_string(), what)],
            ..Default::default()
        };
        let names = [
            "tank/vm",
            "tank/vm@a",
            "tank/vm/disk0",
            "tank/vm/disk0@a",
            "tank/vm2",
            "tank",
        ];
        let covered = |what| names.map(|n| tree(what).unread_at(n));
        assert_eq!(covered(Unread::All), [true, true, true, true, false, false]);
        assert_eq!(
            covered(Unread::Head),
            [true, true, false, false, false, false]
        );
        assert_eq!(
            covered(Unread::Children),
            [false, false, true, true, false, false]
        );
        assert_eq!(
            covered(Unread::Snapshots),
            [false, true, false, false, false, false]
        );
        // One snapshot that did not read is that snapshot.
        let one = DatasetTree {
            unread: vec![("tank/vm@a".to_string(), Unread::Head)],
            ..Default::default()
        };
        assert!(one.unread_at("tank/vm@a"));
        assert!(!one.unread_at("tank/vm@ab"));
        assert!(!one.unread_at("tank/vm"));
    }

    /// A pool whose MOS describes: tank (fs), tank/vm (fs), tank/vm/disk0
    /// (zvol) with snapshot @before, and a $MOS bookkeeping dir.
    fn build() -> (Vec<MemSource>, crate::pool::PoolAssembly, Uberblock) {
        let mut pool = Pool::mirror("tank", 0x4242, 12).txgs(&[(100, 1)]);
        let mut members = vec![vec![0u8; SIZE as usize]];
        let mut a = Alloc::new(0x20_0000);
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
        (sources, assembly, ub)
    }

    /// The properties a dataset has set, user properties included
    /// (SPEC F-14).
    #[test]
    fn reads_the_properties_a_dataset_has_set() {
        let (s, a, ub) = build();
        let dyns: Vec<Option<&dyn BlockSource>> =
            s.iter().map(|x| Some(x as &dyn BlockSource)).collect();
        let reader = PoolReader::new(&a, dyns);
        let mos = open_mos(&reader, &ub).unwrap();
        let tree = walk(&mos, "tank").unwrap();

        let volume = tree.get("tank/vm/disk0").expect("the volume");
        let props = read_properties(&mos, volume).expect("properties");
        assert_eq!(
            props,
            vec![
                Property {
                    name: "compression".into(),
                    value: PropertyValue::Number(15),
                    meaning: Some("lz4".into()),
                },
                Property {
                    name: "checksum".into(),
                    value: PropertyValue::Number(12),
                    meaning: Some("skein".into()),
                },
                // A user property: a string, no meaning to add, and the
                // trailing NUL of its on-disk form gone.
                Property {
                    name: "org.example:ticket".into(),
                    value: PropertyValue::Text("RT-4471".into()),
                    meaning: None,
                },
            ]
        );

        // A dataset that set none has none — which is not the same as
        // having no properties: those are inherited or defaults, and
        // neither is written down anywhere on the disk.
        let parent = tree.get("tank/vm").expect("the parent filesystem");
        assert_eq!(read_properties(&mos, parent).unwrap(), Vec::new());

        // A snapshot has a ZAP of its own, and this one is empty: its
        // properties are the volume's.
        let snap = tree.get("tank/vm/disk0@before").expect("the snapshot");
        assert!(snap.snapshot);
        assert_eq!(read_properties(&mos, snap).unwrap(), Vec::new());
    }

    #[test]
    fn walks_the_dataset_tree() {
        let (s, a, ub) = build();
        let dyns: Vec<Option<&dyn BlockSource>> =
            s.iter().map(|x| Some(x as &dyn BlockSource)).collect();
        let reader = PoolReader::new(&a, dyns);
        let mos = open_mos(&reader, &ub).unwrap();
        let dir = object_directory(&mos).unwrap();
        assert!(dir.contains(&("root_dataset".to_string(), 2)));
        let tree = walk(&mos, "tank").unwrap();
        assert!(tree.errors.is_empty(), "{:?}", tree.errors);
        let names: Vec<&str> = tree.datasets.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(
            names,
            vec!["tank", "tank/vm", "tank/vm/disk0", "tank/vm/disk0@before"]
        );
        let disk0 = tree.get("tank/vm/disk0").unwrap();
        assert_eq!(disk0.kind, Some(ObjsetType::Zvol));
        assert_eq!(disk0.creation_txg, 30);
        assert_eq!(disk0.guid, 0xa3);
        assert!(!disk0.snapshot);
        assert_eq!(disk0.volsize, Some(32 << 20));
        assert_eq!(disk0.volblocksize, Some(8192));
        assert_eq!(tree.get("tank/vm").unwrap().volsize, None);
        let snap = tree.get("tank/vm/disk0@before").unwrap();
        assert!(snap.snapshot);
        assert_eq!(snap.creation_txg, 25);
        assert_eq!(tree.get("tank").unwrap().kind, Some(ObjsetType::Zfs));
        assert!(tree.datasets.iter().all(|d| d.warnings.is_empty()));
    }

    fn reader_for<'a>(s: &'a MemSource, a: &crate::pool::PoolAssembly) -> PoolReader<'a> {
        PoolReader::new(a, vec![Some(s as &dyn BlockSource)])
    }

    #[test]
    fn damaged_objset_blocks_leave_datasets_untyped() {
        let (s, a, ub) = build();
        // The first allocation is the filesystem objset block shared by
        // tank and tank/vm; the zvol's objset comes later and stays intact.
        let mut img = s[0].clone();
        let off = (blkptr::LABEL_START_SIZE + 0x20_0000) as usize;
        for b in img.bytes_mut()[off..off + 4096].iter_mut() {
            *b ^= 0x55;
        }
        let reader = reader_for(&img, &a);
        let mos = open_mos(&reader, &ub).unwrap();
        let tree = walk(&mos, "tank").unwrap();
        assert_eq!(tree.datasets.len(), 4);
        for name in ["tank", "tank/vm"] {
            let d = tree.get(name).unwrap();
            assert!(d.kind.is_none());
            assert!(d.warnings.iter().any(|w| w.contains("objset block")));
        }
        assert_eq!(
            tree.get("tank/vm/disk0").unwrap().kind,
            Some(ObjsetType::Zvol)
        );
    }

    #[test]
    fn damaged_dnode_block_fails_the_walk_not_the_process() {
        let (s, a, ub) = build();
        let reader = reader_for(&s[0], &a);
        // Find the MOS dnode block through the root pointer.
        let rootbp = blkptr::BlkPtr::parse(&ub.rootbp, ub.endian).unwrap();
        let os = ObjsetPhys::parse(
            &reader.read_block(&rootbp, false).unwrap().data,
            rootbp.endian,
        )
        .unwrap();
        let dnode_off = os.meta_dnode.blkptr[0].dva[0].offset;
        let mut img = s[0].clone();
        let off = (blkptr::LABEL_START_SIZE + dnode_off) as usize;
        img.bytes_mut()[off + 100] ^= 0xff;
        let reader = reader_for(&img, &a);
        let mos = open_mos(&reader, &ub).unwrap();
        assert_eq!(walk(&mos, "tank").unwrap_err(), ReadError::AllCopiesBad);
    }

    #[test]
    fn destroyed_volume_is_gone_at_newest_txg_but_present_before() {
        let mut pool = Pool::mirror("tank", 0x4343, 12).txgs(&[(100, 1), (101, 2), (102, 3)]);
        let (members, destroyed_at, last_with) = destroyed_zvol_members(&mut pool, SIZE);
        assert_eq!((destroyed_at, last_with), (102, 101));
        let sources: Vec<MemSource> = members.into_iter().map(MemSource::new).collect();
        let scans: Vec<_> = sources.iter().map(|s| scan_device(s).ok()).collect();
        let assembly = assemble(&scans).into_iter().next().unwrap();
        let candidates = crate::pool::uberblock_candidates(&scans, &assembly);
        assert_eq!(
            candidates.iter().map(|c| c.ub.txg).collect::<Vec<_>>(),
            vec![102, 101, 100]
        );
        let reader = PoolReader::new(
            &assembly,
            vec![
                Some(&sources[0] as &dyn BlockSource),
                Some(&sources[1] as &dyn BlockSource),
            ],
        );
        let at = |txg: u64| {
            let c = crate::pool::select_uberblock(&candidates, crate::pool::TxgSelect::Exact(txg))
                .unwrap();
            walk(&open_mos(&reader, &c.ub).unwrap(), "tank").unwrap()
        };
        let newest = at(102);
        assert!(newest.get("tank/vm/disk0").is_none());
        assert_eq!(newest.datasets.len(), 2);
        let older = at(101);
        assert!(older.get("tank/vm/disk0").is_some());
        assert!(older.get("tank/vm/disk0@before").is_some());
        assert_eq!(at(100).datasets.len(), 4);
    }

    #[test]
    fn salted_pool_reads_blake3_volume_after_salt_lookup() {
        use crate::zvol::{extract, open_volume, OnError};
        use zvolrescue_io::MemSink;
        let mut pool = Pool::mirror("tank", 0x5a17, 12).txgs(&[(100, 1)]);
        let mut members = vec![vec![0u8; SIZE as usize]];
        let mut a = Alloc::new(0x20_0000);
        a.salt = Some([0x42u8; 32]);
        build_sample_mos(&mut pool, &mut members, &mut a);
        pool.write_labels(0, &mut members[0]);
        let src = MemSource::new(members.remove(0));
        let scans = vec![scan_device(&src).ok()];
        let ub = scans[0].as_ref().unwrap().labels[0]
            .best()
            .unwrap()
            .ub
            .clone();
        let assembly = assemble(&scans).into_iter().next().unwrap();
        let reader = PoolReader::new(&assembly, vec![Some(&src as &dyn BlockSource)]);
        assert!(reader.salt().is_none());
        let mos = open_mos(&reader, &ub).unwrap();
        assert_eq!(reader.salt(), Some([0x42u8; 32]));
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
        assert_eq!(
            r.sha256,
            "febfe0108392728dbde89ee63f9f25419a0192ac04420db3ad88b0032a088585"
        );
        // Without the salt the same blocks cannot be verified.
        reader.set_salt(None);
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
        // And it says why: the algorithm is read here, the salt is what
        // is missing. It said "not supported yet".
        assert!(
            r.bad[0]
                .reason
                .contains("blake3 checksum: keyed with the pool's salt"),
            "{}",
            r.bad[0].reason
        );
    }
}

/// How much space is held by things ZFS has finished with but not freed
/// (COMPANIONS T-07).
///
/// Four places account for it. The pool's `free_bpobj` holds blocks
/// queued for freeing but not yet handed back to the allocator, its
/// `sync_bplist` those whose freeing was deferred to the next transaction
/// group, and its `bptree_obj` the datasets destroyed in the background
/// and not yet freed; each dataset's deadlist holds the blocks its
/// successors stopped using. The two in the middle were not read: a
/// volume of 32 MiB destroyed and still on disk was "0 byte(s) not yet
/// freed".
/// While either still accounts for a block, that block has not been
/// reallocated — which is the difference between a destroyed dataset
/// that can still be recovered and one that cannot.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Pending {
    /// Bytes the pool's free bpobj still accounts for.
    pub free_bpobj_bytes: u64,
    /// Block pointers it holds.
    pub free_bpobj_blkptrs: u64,
    /// Bytes the deferred-free list (`sync_bplist`) still accounts for.
    pub deferred_bytes: u64,
    /// Bytes of datasets destroyed in the background (`bptree_obj`) not
    /// yet freed.
    pub destroying_bytes: u64,
    /// Bytes all readable deadlists account for, from their headers.
    pub deadlist_bytes: u64,
    /// The same, added up from the block-pointer objects those
    /// deadlists actually name.
    ///
    /// ZFS maintains the two independently — the header total is kept
    /// as entries are added, the objects hold the entries — so they
    /// have to agree, and a disagreement is this reader's fault rather
    /// than the pool's.
    pub bpobj_bytes: u64,
    /// How many deadlists were read.
    pub deadlists: usize,
    /// Deadlists whose header total and whose objects disagree — both
    /// read whole, and they differ.
    pub inconsistent: usize,
    /// Deadlists whose header read and whose own objects did not, at
    /// this TXG: the header stands, unverified. An older transaction
    /// group's objects are free to reuse from the next one on, so at
    /// every TXG but the newest this is a matter of course, and a total
    /// with a piece missing is not a total that disagrees with anything.
    pub unverified: usize,
    /// Datasets whose deadlist could not be read.
    pub unreadable: usize,
}

impl Pending {
    /// Everything still held, in bytes.
    pub fn total(&self) -> u64 {
        self.free_bpobj_bytes
            .saturating_add(self.deferred_bytes)
            .saturating_add(self.destroying_bytes)
            .saturating_add(self.deadlist_bytes)
    }
}

/// Read the pending-free accounting of one transaction group.
pub fn pending(mos: &DnodeArray<'_, '_>, datasets: &[Dataset]) -> Pending {
    let mut out = Pending::default();
    if let Ok(dir) = object_directory(mos) {
        let bonus_of = |name: &str| {
            dir.iter()
                .find(|(n, _)| n == name)
                .and_then(|(_, obj)| mos.get(*obj).ok())
        };
        if let Some(d) = bonus_of("free_bpobj") {
            if let Ok(b) = BpobjPhys::parse(&d.bonus, d.endian) {
                out.free_bpobj_bytes = b.bytes;
                out.free_bpobj_blkptrs = b.num_blkptrs;
            }
        }
        if let Some(d) = bonus_of("sync_bplist") {
            if let Ok(b) = BpobjPhys::parse(&d.bonus, d.endian) {
                out.deferred_bytes = b.bytes;
            }
        }
        if let Some(d) = bonus_of("bptree_obj") {
            if let Ok(b) = zfs_ondisk::dsl::BptreePhys::parse(&d.bonus, d.endian) {
                out.destroying_bytes = b.bytes;
            }
        }
    }
    // A deadlist object can be named by more than one dataset's chain,
    // and counting it twice would overstate what is still held.
    let mut seen = BTreeSet::new();
    for ds in datasets {
        if ds.phys.deadlist_obj == 0 || !seen.insert(ds.phys.deadlist_obj) {
            continue;
        }
        let Ok(d) = mos.get(ds.phys.deadlist_obj) else {
            out.unreadable += 1;
            continue;
        };
        let Ok(dl) = DeadlistPhys::parse(&d.bonus, d.endian) else {
            out.unreadable += 1;
            continue;
        };
        out.deadlist_bytes = out.deadlist_bytes.saturating_add(dl.used);
        out.deadlists += 1;
        // What the deadlist's own entries come to. Each entry is a
        // transaction group naming a block-pointer object; one object
        // can appear under several transaction groups, and is space
        // once. Anything on the way that does not read leaves the
        // header unverified rather than contradicted: a sum with a
        // piece missing is not the deadlist's own number.
        let entries = mos
            .object(ds.phys.deadlist_obj)
            .and_then(|obj| read_zap(&obj));
        let Ok(entries) = entries else {
            trace!(
                "dsl",
                "deadlist {}: header says {} byte(s), its entries do not read at this TXG",
                ds.phys.deadlist_obj,
                dl.used
            );
            out.unverified += 1;
            continue;
        };
        let objects: BTreeSet<u64> = entries.iter().filter_map(|e| e.value.as_u64()).collect();
        let mut theirs = Some(0u64);
        for o in objects {
            theirs = theirs.and_then(|t| bpobj_bytes(mos, o).map(|b| t.saturating_add(b)));
        }
        let Some(theirs) = theirs else {
            trace!(
                "dsl",
                "deadlist {}: header says {} byte(s), one of its objects does not read at this TXG",
                ds.phys.deadlist_obj,
                dl.used
            );
            out.unverified += 1;
            continue;
        };
        out.bpobj_bytes = out.bpobj_bytes.saturating_add(theirs);
        if theirs != dl.used {
            trace!(
                "dsl",
                "deadlist {}: header says {} byte(s), its objects come to {theirs}",
                ds.phys.deadlist_obj,
                dl.used
            );
            out.inconsistent += 1;
        }
    }
    out
}

/// How much space a block-pointer object accounts for, with everything
/// filed under it.
///
/// `bpo_bytes` covers the pointers a bpobj holds itself. A bpobj can
/// also swallow whole others — that is how a deadlist is merged into
/// another — and their space is in *their* headers, not in the parent's.
/// Stopping at the parent therefore undercounts, which is exactly what
/// a deadlist's own total will not agree with.
/// Bytes the block-pointer object `object` accounts for: its header's
/// `bpo_bytes`. That number already covers the objects filed under it —
/// `bpobj_enqueue_subobj` adds a swallowed object's space to the
/// parent's header as it files it, whether it copies the pointers in or
/// lists the object under `bpo_subobjs` — so the children are not read
/// again: adding them would count their space twice. `None` when the
/// object does not read: a total is the object's own number or nothing.
fn bpobj_bytes(mos: &DnodeArray<'_, '_>, object: u64) -> Option<u64> {
    if object == 0 {
        return Some(0);
    }
    let d = mos.get(object).ok()?;
    let p = BpobjPhys::parse(&d.bonus, d.endian).ok()?;
    Some(p.bytes)
}

#[cfg(test)]
mod pending_tests {
    use super::*;
    use crate::fixture::{
        zpl_members, zpl_members_deadlist_naming, Pool, ZPL_BPOBJ_CHILD_BYTES,
        ZPL_BPOBJ_PARENT_BYTES, ZPL_DEADLIST_BYTES,
    };
    use crate::pool::{assemble, uberblock_candidates};
    use crate::vdev::scan_device;
    use crate::zio::PoolReader;
    use zvolrescue_io::{BlockSource, MemSource};

    /// T-07: a deadlist's total is the headers of the objects it names,
    /// and nothing under them.
    ///
    /// A block-pointer object that has swallowed another — which is how
    /// deadlists are merged — carries that other's space in its own
    /// header: `bpobj_enqueue_subobj` adds the swallowed object's bytes
    /// to the parent's as it files it under `bpo_subobjs`. The deadlist's
    /// running total was built the same way. Following the children and
    /// adding them again counts their space twice; the fixture's parent
    /// says 1500 with a 500-byte child under it, and the deadlist 1500.
    #[test]
    fn a_deadlist_adds_up_through_the_objects_filed_under_its_own() {
        let mut pool = Pool::mirror("tank", 0x5eed_0000_0000_0004, 12)
            .txgs(&[(4816228, 1757100000), (4816229, 1757100005)]);
        let members = zpl_members(&mut pool, 64 * 1024 * 1024);
        let sources: Vec<MemSource> = members.into_iter().map(MemSource::new).collect();
        let scans: Vec<_> = sources
            .iter()
            .map(|s| Some(scan_device(s).expect("scan")))
            .collect();
        let assembled = assemble(&scans);
        let pool = assembled.first().expect("a pool");
        let devices: Vec<Option<&dyn BlockSource>> = sources
            .iter()
            .map(|s| Some(s as &dyn BlockSource))
            .collect();
        let reader = PoolReader::new(pool, devices);
        let ub = uberblock_candidates(&scans, pool)
            .into_iter()
            .next()
            .expect("an uberblock")
            .ub;
        let mos = open_mos(&reader, &ub).expect("mos");
        let tree = walk(&mos, "tank").expect("walk");

        let p = pending(&mos, &tree.datasets);
        assert_eq!(p.deadlists, 1, "{p:?}");
        assert_eq!(p.deadlist_bytes, ZPL_DEADLIST_BYTES);
        assert_eq!(p.bpobj_bytes, ZPL_DEADLIST_BYTES, "{p:?}");
        assert_eq!(p.inconsistent, 0, "{p:?}");
        assert_eq!(p.unverified, 0, "{p:?}");
        assert_eq!(p.unreadable, 0, "{p:?}");
        // The child is there, under the parent, and its share is inside
        // the parent's number: adding it again would read this much.
        assert_ne!(
            p.bpobj_bytes,
            ZPL_BPOBJ_PARENT_BYTES + ZPL_BPOBJ_CHILD_BYTES
        );
    }

    /// A deadlist whose entry names an object that does not read is a
    /// header nobody could check, not a header that was checked and
    /// found wrong. The two were one number once: an older TXG whose
    /// deadlist objects had been reused read as a disagreement, and
    /// the cross-check against ztest called the pool inconsistent.
    #[test]
    fn an_entry_that_does_not_read_leaves_the_header_unverified() {
        let mut pool = Pool::mirror("tank", 0x5eed_0000_0000_0005, 12)
            .txgs(&[(4816228, 1757100000), (4816229, 1757100005)]);
        let members = zpl_members_deadlist_naming(&mut pool, 64 * 1024 * 1024, 10_000);
        let sources: Vec<MemSource> = members.into_iter().map(MemSource::new).collect();
        let scans: Vec<_> = sources
            .iter()
            .map(|s| Some(scan_device(s).expect("scan")))
            .collect();
        let assembled = assemble(&scans);
        let pool = assembled.first().expect("a pool");
        let devices: Vec<Option<&dyn BlockSource>> = sources
            .iter()
            .map(|s| Some(s as &dyn BlockSource))
            .collect();
        let reader = PoolReader::new(pool, devices);
        let ub = uberblock_candidates(&scans, pool)
            .into_iter()
            .next()
            .expect("an uberblock")
            .ub;
        let mos = open_mos(&reader, &ub).expect("mos");
        let tree = walk(&mos, "tank").expect("walk");

        let p = pending(&mos, &tree.datasets);
        assert_eq!(p.deadlists, 1, "{p:?}");
        assert_eq!(p.deadlist_bytes, ZPL_DEADLIST_BYTES, "{p:?}");
        assert_eq!(p.unverified, 1, "{p:?}");
        assert_eq!(p.inconsistent, 0, "{p:?}");
        assert_eq!(p.bpobj_bytes, 0, "{p:?}");
        assert_eq!(p.total(), ZPL_DEADLIST_BYTES);
    }
}

/// A pool read from the headers of its MOS found in raw space, where no
/// uberblock leads to them (SPEC F-64).
#[cfg(test)]
mod carved_root_tests {
    use super::*;
    use crate::carve::{root_at, scan_member, Found, Options};
    use crate::fixture::{destroyed_zvol_members, zero_uberblock_rings, Pool};
    use crate::pool::{assemble, select_uberblock, TxgSelect};
    use crate::vdev::scan_device;
    use zfs_ondisk::label::LABEL_SIZE;
    use zvolrescue_io::MemSource;

    const SIZE: u64 = 64 * LABEL_SIZE;

    /// The headers lying plain on a member, as `zvolcarve roots` finds
    /// them, newest first.
    fn roots_on(src: &MemSource, device: usize) -> Vec<CarvedRoot> {
        let opts = Options {
            codecs: Vec::new(),
            collect_hits: false,
            ..Options::default()
        };
        let mut roots: Vec<CarvedRoot> = scan_member(src, device, 12, &opts)
            .expect("the member reads")
            .roots
            .into_iter()
            .map(|r| CarvedRoot {
                device,
                offset: r.offset,
                found: r.found,
                txg: CarvedRoot::txg_of(&r.objset),
                objset: r.objset,
            })
            .collect();
        roots.sort_by_key(|r| std::cmp::Reverse(r.txg));
        roots
    }

    fn names_at(reader: &PoolReader<'_>, c: &Candidate) -> Vec<String> {
        let mos = open_mos_at(reader, c).expect("the MOS opens");
        let tree = walk(&mos, "tank").expect("the dataset tree");
        tree.datasets.into_iter().map(|d| d.name).collect()
    }

    /// With every uberblock ring zeroed the pool has no transaction
    /// group to be read at, and with the headers found on its members
    /// it has theirs: each opens, and names what the pool held then —
    /// the volume destroyed since, at the older of them. Such a
    /// candidate says no time, and is at or before none.
    #[test]
    fn a_pool_is_read_at_the_headers_found_where_no_uberblock_is_left() {
        let mut pool = Pool::mirror("tank", 0x4242, 12).txgs(&[(100, 1), (200, 2)]);
        let (mut members, newest, previous) = destroyed_zvol_members(&mut pool, SIZE);
        for m in &mut members {
            zero_uberblock_rings(m);
        }
        let sources: Vec<MemSource> = members.into_iter().map(MemSource::new).collect();
        let scans: Vec<_> = sources.iter().map(|s| scan_device(s).ok()).collect();
        let pool = assemble(&scans).into_iter().next().expect("one pool");
        let devices: Vec<Option<&dyn BlockSource>> = sources
            .iter()
            .map(|s| Some(s as &dyn BlockSource))
            .collect();
        let reader = PoolReader::new(&pool, devices);
        assert!(txg_candidates(&reader, &scans, &pool, &[]).is_empty());

        let roots = roots_on(&sources[0], 0);
        let candidates = txg_candidates(&reader, &scans, &pool, &roots);
        assert_eq!(
            candidates.iter().map(|c| c.ub.txg).collect::<Vec<_>>(),
            [newest, previous]
        );
        assert!(candidates.iter().all(|c| c.carved.is_some()));
        assert!(candidates.iter().all(|c| c.time().is_none()));
        assert!(select_uberblock(&candidates, TxgSelect::Before(u64::MAX)).is_none());
        assert_eq!(
            select_uberblock(&candidates, TxgSelect::Exact(previous)).map(|c| c.ub.txg),
            Some(previous)
        );
        let now = names_at(&reader, &candidates[0]);
        let then = names_at(&reader, &candidates[1]);
        assert!(!now.iter().any(|n| n == "tank/vm/disk0"), "{now:?}");
        assert!(then.iter().any(|n| n == "tank/vm/disk0"), "{then:?}");

        // Read again where it was found, it is the header it was; and
        // where there is none, none.
        let r = &roots[0];
        assert_eq!(
            root_at(&sources[0], r.offset, Found::Plaintext).expect("reads"),
            Some(r.objset.clone())
        );
        assert_eq!(
            root_at(&sources[0], r.offset + 512, Found::Plaintext).expect("reads"),
            None
        );
    }

    /// Where the uberblock of a transaction group is left, it is what
    /// that group is read by: it leads to the same MOS and vouches for
    /// it. A header is taken for the groups no uberblock is of.
    #[test]
    fn a_header_does_not_stand_in_for_an_uberblock_that_is_there() {
        let mut pool = Pool::mirror("tank", 0x4242, 12).txgs(&[(100, 1), (200, 2)]);
        let (members, newest, previous) = destroyed_zvol_members(&mut pool, SIZE);
        let sources: Vec<MemSource> = members.into_iter().map(MemSource::new).collect();
        let scans: Vec<_> = sources.iter().map(|s| scan_device(s).ok()).collect();
        let pool = assemble(&scans).into_iter().next().expect("one pool");
        let devices: Vec<Option<&dyn BlockSource>> = sources
            .iter()
            .map(|s| Some(s as &dyn BlockSource))
            .collect();
        let reader = PoolReader::new(&pool, devices);
        let roots = roots_on(&sources[0], 0);
        assert_eq!(roots.len(), 2);
        let candidates = txg_candidates(&reader, &scans, &pool, &roots);
        assert_eq!(
            candidates
                .iter()
                .map(|c| (c.ub.txg, c.carved.is_some()))
                .collect::<Vec<_>>(),
            [(newest, false), (previous, false)]
        );
        // One of a group between the two is one more, in its place.
        let mut between = roots[1].clone();
        between.txg = 150;
        let candidates = txg_candidates(&reader, &scans, &pool, &[between]);
        assert_eq!(
            candidates
                .iter()
                .map(|c| (c.ub.txg, c.time()))
                .collect::<Vec<_>>(),
            [(newest, Some(2)), (150, None), (previous, Some(1))]
        );
        // And the line of history is told through it as through any.
        let cmp =
            crate::lineage::compare_at(&reader, &candidates[1], &candidates[0]).expect("both open");
        assert!(cmp.parted.is_none(), "{:?}", cmp.parted);
    }
}

/// Telling a removed top-level vdev from a missing one (SPEC F-69).
/// The pool checkpoint as one more transaction group to read at.
#[cfg(test)]
mod checkpoint_tests {
    use super::*;
    use crate::fixture::{build_sample_mos, checkpointed_members, Alloc, Pool};
    use crate::pool::assemble;
    use crate::vdev::scan_device;
    use zfs_ondisk::label::LABEL_SIZE;
    use zvolrescue_io::MemSource;

    const SIZE: u64 = 64 * LABEL_SIZE;

    fn candidates_of(members: Vec<Vec<u8>>) -> (Vec<Candidate>, Vec<String>) {
        let sources: Vec<MemSource> = members.into_iter().map(MemSource::new).collect();
        let scans: Vec<_> = sources.iter().map(|s| scan_device(s).ok()).collect();
        let pool = assemble(&scans).into_iter().next().expect("one pool");
        let devices: Vec<Option<&dyn BlockSource>> = sources
            .iter()
            .map(|s| Some(s as &dyn BlockSource))
            .collect();
        let reader = PoolReader::new(&pool, devices);
        let candidates = txg_candidates(&reader, &scans, &pool, &[]);
        // What the checkpoint has that the newest group has not.
        let names = candidates
            .iter()
            .find(|c| c.checkpoint)
            .map(|c| {
                let mos = open_mos(&reader, &c.ub).expect("the checkpoint's MOS");
                let tree = walk(&mos, "tank").expect("its dataset tree");
                tree.datasets.into_iter().map(|d| d.name).collect()
            })
            .unwrap_or_default();
        (candidates, names)
    }

    /// A checkpoint whose transaction group has left the ring is in no
    /// label: the MOS keeps its uberblock, and the pool reads there as
    /// it was — the volume destroyed since, among its datasets. Nothing
    /// looked, and `zdb -k` showed whole what no run could reach.
    #[test]
    fn the_checkpoint_is_one_more_transaction_group() {
        let mut pool = Pool::mirror("tank", 0x4242, 12).txgs(&[(200, 2)]);
        let members = checkpointed_members(&mut pool, SIZE, (100, 1));
        let (candidates, names) = candidates_of(members);
        assert_eq!(
            candidates
                .iter()
                .map(|c| (c.ub.txg, c.ub.timestamp, c.checkpoint))
                .collect::<Vec<_>>(),
            [(200, 2, false), (100, 1, true)]
        );
        assert_eq!(candidates[1].ub.checkpoint_txg, 100);
        assert!(names.iter().any(|n| n == "tank/vm/disk0"), "{names:?}");
    }

    /// Just after it was taken the checkpoint's group is still in the
    /// ring: that candidate is the checkpoint, and is not there twice.
    #[test]
    fn a_checkpoint_still_in_the_ring_is_that_candidate() {
        let mut pool = Pool::mirror("tank", 0x4242, 12).txgs(&[(100, 1), (200, 2)]);
        let members = checkpointed_members(&mut pool, SIZE, (100, 1));
        let (candidates, names) = candidates_of(members);
        assert_eq!(
            candidates
                .iter()
                .map(|c| (c.ub.txg, c.checkpoint))
                .collect::<Vec<_>>(),
            [(200, false), (100, true)]
        );
        assert!(names.iter().any(|n| n == "tank/vm/disk0"), "{names:?}");
    }

    /// A pool without one has the ring's candidates and no other.
    #[test]
    fn a_pool_without_a_checkpoint_has_the_rings_alone() {
        let mut pool = Pool::mirror("tank", 0x4242, 12).txgs(&[(100, 1)]);
        let mut members = vec![vec![0u8; SIZE as usize], vec![0u8; SIZE as usize]];
        let mut a = Alloc::new(0x20_0000);
        build_sample_mos(&mut pool, &mut members, &mut a);
        for (i, m) in members.iter_mut().enumerate() {
            pool.write_labels(i, m);
        }
        let (candidates, _) = candidates_of(members);
        assert_eq!(candidates.len(), 1);
        assert!(!candidates[0].checkpoint);
    }

    /// What the directory keeps under the name is checked for what it
    /// is: an uberblock of a group before the one that keeps it.
    #[test]
    fn a_checkpoint_that_is_not_before_its_keeper_is_not_taken() {
        let mut pool = Pool::mirror("tank", 0x4242, 12).txgs(&[(200, 2)]);
        let members = checkpointed_members(&mut pool, SIZE, (100, 1));
        // The same pool, its newest group numbered below the checkpoint.
        let mut early = Pool::mirror("tank", 0x4242, 12).txgs(&[(50, 2)]);
        early.rootbp = pool.rootbp;
        let members: Vec<Vec<u8>> = members
            .into_iter()
            .enumerate()
            .map(|(i, mut m)| {
                // Other uberblocks than the first pool's are in the way.
                for off in zfs_ondisk::label::label_offsets(SIZE).expect("large enough") {
                    let ring = (off + zfs_ondisk::label::UBERBLOCK_RING_OFFSET) as usize;
                    m[ring..ring + zfs_ondisk::label::UBERBLOCK_RING_SIZE as usize].fill(0);
                }
                early.write_labels(i, &mut m);
                m
            })
            .collect();
        let (candidates, _) = candidates_of(members);
        assert_eq!(
            candidates
                .iter()
                .map(|c| (c.ub.txg, c.checkpoint))
                .collect::<Vec<_>>(),
            [(50, false)]
        );
    }
}

#[cfg(test)]
mod removed_tops_tests {
    use super::*;
    use crate::fixture::{build_sample_mos, removed_vdev_members, Alloc, Pool};
    use crate::pool::assemble;
    use crate::vdev::scan_device;
    use zfs_ondisk::blkptr::{BlkPtr, LABEL_START_SIZE};
    use zfs_ondisk::label::LABEL_SIZE;
    use zvolrescue_io::MemSource;

    const SIZE: u64 = 64 * LABEL_SIZE;

    fn scan_all(members: Vec<Vec<u8>>) -> (Vec<MemSource>, Vec<Option<DeviceScan>>) {
        let sources: Vec<MemSource> = members.into_iter().map(MemSource::new).collect();
        let scans = sources.iter().map(|s| scan_device(s).ok()).collect();
        (sources, scans)
    }

    fn ask(
        sources: &[MemSource],
        scans: &[Option<DeviceScan>],
        pool: &PoolAssembly,
    ) -> Vec<(u64, Rc<Mapping>)> {
        let devices: Vec<Option<&dyn BlockSource>> = sources
            .iter()
            .map(|s| Some(s as &dyn BlockSource))
            .collect();
        let bases = vec![0u64; sources.len()];
        removed_tops_of(scans, devices, &bases, pool, &[])
    }

    fn ids(removed: &[(u64, Rc<Mapping>)]) -> Vec<u64> {
        removed.iter().map(|(id, _)| *id).collect()
    }

    /// From the labels alone vdev 1 is missing; the MOS says it was
    /// removed, and once the assembly is told, the pool is readable.
    #[test]
    fn the_mos_names_the_removed_top_and_the_pool_becomes_readable() {
        let mut pool = Pool::mirror("tank", 0x4242, 12).txgs(&[(100, 1)]);
        let members = removed_vdev_members(&mut pool, SIZE);
        let (sources, scans) = scan_all(members);
        let mut assembly = assemble(&scans).into_iter().next().expect("one pool");
        assert_eq!(assembly.missing_tops(), vec![1]);
        assert!(!assembly.readable());

        let removed = ask(&sources, &scans, &assembly);
        assert_eq!(ids(&removed), vec![1]);
        assembly.note_removed_tops(removed);
        assert_eq!(assembly.missing_tops(), Vec::<u64>::new());
        assert!(assembly.readable());

        // The configuration that says so is this transaction group's
        // own: nothing was removed since it.
        let devices: Vec<Option<&dyn BlockSource>> = sources
            .iter()
            .map(|s| Some(s as &dyn BlockSource))
            .collect();
        let reader = PoolReader::new(&assembly, devices);
        let ub = scans[0].as_ref().unwrap().labels[0]
            .best()
            .unwrap()
            .ub
            .clone();
        let mos = open_mos(&reader, &ub).unwrap();
        assert_eq!(removed_at(&mos).unwrap(), vec![1]);
        assert_eq!(removed_since(&mos, &assembly), Vec::<u64>::new());
    }

    /// A pool that gave up its log device has a hole where it was:
    /// counted by the labels, described by none, and in the pool's
    /// configuration by its type. It has no `device_removal` to ask
    /// on account of — a log device is not removed that way — and was
    /// not asked: the hole was a vdev missing, and a pool every block
    /// of which read was not readable.
    #[test]
    fn the_mos_names_a_hole_and_the_pool_is_readable() {
        use zfs_ondisk::nvlist::{encode::list, Value};

        let mut pool = Pool::mirror("tank", 0x4242, 12).txgs(&[(100, 1)]);
        let mut members = vec![vec![0u8; SIZE as usize], vec![0u8; SIZE as usize]];
        let mut a = Alloc::new(0x20_0000);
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
        build_sample_mos(&mut pool, &mut members, &mut a);
        pool.vdev_children = 2;
        for (i, m) in members.iter_mut().enumerate() {
            pool.write_labels(i, m);
        }
        let (sources, scans) = scan_all(members);
        let mut assembly = assemble(&scans).into_iter().next().expect("one pool");
        assert!(!assembly
            .features_for_read
            .iter()
            .any(|f| f == "com.delphix:device_removal"));
        assert_eq!(assembly.missing_tops(), vec![1]);
        assert!(!assembly.readable());

        let devices: Vec<Option<&dyn BlockSource>> = sources
            .iter()
            .map(|s| Some(s as &dyn BlockSource))
            .collect();
        let bases = vec![0u64; sources.len()];
        let gone = gone_tops_of(&scans, devices, &bases, &assembly, &[]);
        assert_eq!((ids(&gone.removed), &gone.holes), (vec![], &vec![1]));
        assembly.note_gone(gone);
        assert_eq!(assembly.hole_tops, vec![1]);
        assert!(assembly.missing_tops().is_empty());
        assert!(assembly.readable());
        // A hole is no removal to date a transaction group by.
        assert!(assembly.removed_tops.is_empty());
    }

    /// The newest transaction group's MOS does not open, and the pool
    /// reads whole at the one before it: the hole is asked of that one.
    /// It was asked of the newest alone, and `scan` said of such a pool
    /// "NOT readable", its hole a vdev MISSING, while `list` and `dump`
    /// read all of it.
    #[test]
    fn a_hole_is_asked_of_the_newest_group_that_reads() {
        use crate::fixture::build_sample_mos_variant;
        use zfs_ondisk::nvlist::{encode::list, Value};

        let mut pool = Pool::mirror("tank", 0x4242, 12).txgs(&[(100, 1), (101, 2)]);
        let mut members = vec![vec![0u8; SIZE as usize], vec![0u8; SIZE as usize]];
        // Two trees from one allocator, as a pool writes one group
        // after another: the second where the first left off.
        let mut a = Alloc::new(0x20_0000);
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
        let older = build_sample_mos_variant(&mut members, &mut a, true);
        a.born = Some(101);
        let newer = build_sample_mos_variant(&mut members, &mut a, true);
        pool.rootbp = Some(older);
        pool.rootbp_by_txg = vec![(101, newer)];
        pool.vdev_children = 2;
        // The newest group's MOS, taken away on both sides.
        let bp = BlkPtr::parse(&newer, Endian::Little).expect("root pointer");
        let at = (LABEL_START_SIZE + bp.dva[0].offset) as usize;
        for m in &mut members {
            m[at..at + bp.psize as usize].fill(0);
        }
        for (i, m) in members.iter_mut().enumerate() {
            pool.write_labels(i, m);
        }
        let (sources, scans) = scan_all(members);
        let mut assembly = assemble(&scans).into_iter().next().expect("one pool");
        assert_eq!(assembly.missing_tops(), vec![1]);
        let devices: Vec<Option<&dyn BlockSource>> = sources
            .iter()
            .map(|s| Some(s as &dyn BlockSource))
            .collect();
        let bases = vec![0u64; sources.len()];
        // The newest group does not open …
        let candidates = root_candidates(&scans, &assembly, &[]);
        assert_eq!(candidates[0].ub.txg, 101);
        let reader = PoolReader::new(&assembly, devices.clone());
        assert!(open_mos_at(&reader, &candidates[0]).is_err());
        assert!(open_mos_at(&reader, &candidates[1]).is_ok());
        // … and the one before it says what the labels cannot.
        let gone = gone_tops_of(&scans, devices, &bases, &assembly, &[]);
        assert_eq!((ids(&gone.removed), &gone.holes), (vec![], &vec![1]));
        assembly.note_gone(gone);
        assert!(assembly.missing_tops().is_empty());
        assert!(assembly.readable());
    }

    /// A transaction group whose configuration has no indirect vdev,
    /// read on a pool that has had one removed since: it is from before
    /// the removal, and is said to be.
    #[test]
    fn a_txg_from_before_the_removal_is_told_from_one_after() {
        let mut pool = Pool::mirror("tank", 0x4242, 12).txgs(&[(100, 1)]);
        let mut members = vec![vec![0u8; SIZE as usize], vec![0u8; SIZE as usize]];
        let mut a = Alloc::new(0x20_0000);
        a.plain_config = true;
        build_sample_mos(&mut pool, &mut members, &mut a);
        for (i, m) in members.iter_mut().enumerate() {
            pool.write_labels(i, m);
        }
        let (sources, scans) = scan_all(members);
        let mut assembly = assemble(&scans).into_iter().next().expect("one pool");
        let devices: Vec<Option<&dyn BlockSource>> = sources
            .iter()
            .map(|s| Some(s as &dyn BlockSource))
            .collect();
        let reader = PoolReader::new(&assembly, devices);
        let ub = scans[0].as_ref().unwrap().labels[0]
            .best()
            .unwrap()
            .ub
            .clone();
        let mos = open_mos(&reader, &ub).unwrap();
        assert_eq!(removed_at(&mos).unwrap(), Vec::<u64>::new());
        assert_eq!(removed_since(&mos, &assembly), Vec::<u64>::new());
        // What a newer configuration would have said of the pool.
        assembly.vdev_children = Some(2);
        assembly.note_removed_tops([(1, Rc::new(Mapping::default()))]);
        assert_eq!(removed_since(&mos, &assembly), vec![1]);
    }

    /// A pool whose name nothing gave is named by its configuration in
    /// the MOS: its datasets were `?/…`, and none could be asked for by
    /// the name it has.
    #[test]
    fn a_pool_of_no_given_name_is_named_by_its_configuration() {
        let mut pool = Pool::mirror("tank", 0x4242, 12).txgs(&[(100, 1)]);
        let members = removed_vdev_members(&mut pool, SIZE);
        let (sources, scans) = scan_all(members);
        let mut assembly = assemble(&scans).into_iter().next().expect("one pool");
        assembly.note_removed_tops(ask(&sources, &scans, &assembly));
        let devices: Vec<Option<&dyn BlockSource>> = sources
            .iter()
            .map(|s| Some(s as &dyn BlockSource))
            .collect();
        let reader = PoolReader::new(&assembly, devices);
        let ub = scans[0].as_ref().unwrap().labels[0]
            .best()
            .unwrap()
            .ub
            .clone();
        let mos = open_mos(&reader, &ub).unwrap();
        let tree = walk(&mos, "?").unwrap();
        assert_eq!(tree.pool_name, "tank");
        assert!(tree.datasets.iter().any(|d| d.name == "tank/vm/disk0"));
        assert!(tree.datasets.iter().all(|d| !d.name.starts_with('?')));
    }

    /// With the MOS unreachable the question has no answer, and the
    /// vdev stays missing — which it may be. This is the branch a CLI
    /// run cannot reach on demand.
    #[test]
    fn without_a_reachable_mos_the_vdev_stays_missing() {
        let mut pool = Pool::mirror("tank", 0x4242, 12).txgs(&[(100, 1)]);
        let mut members = removed_vdev_members(&mut pool, SIZE);
        // Find the MOS through a label, then take it away on both sides.
        let (probe, scans) = scan_all(members.clone());
        let ub = scans[0].as_ref().expect("scan").labels[0]
            .best()
            .expect("ub")
            .ub
            .clone();
        let rootbp = BlkPtr::parse(&ub.rootbp, ub.endian).expect("root pointer");
        let at = (LABEL_START_SIZE + rootbp.dva[0].offset) as usize;
        drop(probe);
        for m in &mut members {
            m[at..at + rootbp.psize as usize].fill(0);
        }
        let (sources, scans) = scan_all(members);
        let mut assembly = assemble(&scans).into_iter().next().expect("one pool");
        assert_eq!(assembly.missing_tops(), vec![1]);

        let removed = ask(&sources, &scans, &assembly);
        assert_eq!(ids(&removed), Vec::<u64>::new());
        assembly.note_removed_tops(removed);
        assert_eq!(assembly.missing_tops(), vec![1]);
        assert!(!assembly.readable());
    }

    /// Nothing undescribed means nothing to ask, whatever the labels
    /// claim about features: the answer is empty before any block is
    /// read.
    #[test]
    fn a_pool_with_every_top_described_has_nothing_to_ask() {
        let mut pool = Pool::mirror("tank", 0x4242, 12)
            .txgs(&[(100, 1)])
            .with_feature("com.delphix:device_removal");
        let mut members = vec![vec![0u8; SIZE as usize], vec![0u8; SIZE as usize]];
        let mut a = Alloc::new(0x20_0000);
        build_sample_mos(&mut pool, &mut members, &mut a);
        for (i, m) in members.iter_mut().enumerate() {
            pool.write_labels(i, m);
        }
        let (sources, scans) = scan_all(members);
        let assembly = assemble(&scans).into_iter().next().expect("one pool");
        assert!(assembly.missing_tops().is_empty());
        assert_eq!(ids(&ask(&sources, &scans, &assembly)), Vec::<u64>::new());
    }
}

/// What a property value looks like, from what the ZAP holds (SPEC F-14).
#[cfg(test)]
mod property_value_tests {
    use super::*;

    #[test]
    fn integers_are_numbers_and_several_are_a_list() {
        assert_eq!(
            PropertyValue::from_zap(Value::U64(7)),
            PropertyValue::Number(7)
        );
        assert_eq!(
            PropertyValue::from_zap(Value::U64Array(vec![7])),
            PropertyValue::Number(7)
        );
        assert_eq!(
            PropertyValue::from_zap(Value::U64Array(vec![1, 2, 3])),
            PropertyValue::Text("1,2,3".into())
        );
    }

    #[test]
    fn text_loses_its_nul_and_bytes_that_are_not_text_stay_raw() {
        assert_eq!(
            PropertyValue::from_zap(Value::Bytes(b"RT-4471\0".to_vec())),
            PropertyValue::Text("RT-4471".into())
        );
        assert_eq!(
            PropertyValue::from_zap(Value::Bytes(b"plain".to_vec())),
            PropertyValue::Text("plain".into())
        );
        let raw = vec![0xff, 0xfe, 0x00];
        assert_eq!(
            PropertyValue::from_zap(Value::Bytes(raw.clone())),
            PropertyValue::Raw(raw)
        );
        assert_eq!(
            PropertyValue::from_zap(Value::Ints {
                intlen: 2,
                raw: vec![1, 2]
            }),
            PropertyValue::Raw(vec![1, 2])
        );
        assert_eq!(PropertyValue::Raw(vec![0xab, 0x01]).to_display(), "ab01");
    }
}

#[cfg(test)]
mod mos_features_tests {
    use super::*;
    use crate::fixture::{build_sample_mos, Alloc, Pool};
    use crate::pool::{assemble, uberblock_candidates};
    use crate::vdev::scan_device;
    use zfs_ondisk::blkptr::BlkPtr;
    use zfs_ondisk::dmu::ot;
    use zfs_ondisk::label::LABEL_SIZE;
    use zvolrescue_io::{BlockSource, MemSource};

    const SIZE: u64 = 64 * LABEL_SIZE;
    const DGH: &str = "com.klarasystems:dynamic_gang_header";

    /// A mirror whose MOS holds `dynamic_gang_header` with `count`
    /// holders and whose labels name no feature, and a 4 KiB gang header
    /// with five children, as OpenZFS 2.4 writes it: what a pool read
    /// through `--hints` is, its labels' account of the pool replaced.
    fn pool_with(count: u64) -> (Vec<MemSource>, BlkPtr) {
        let mut pool = Pool::mirror("tank", 0x9a9a, 12).txgs(&[(100, 1)]);
        let mut images: Vec<Vec<u8>> = (0..2).map(|_| vec![0u8; SIZE as usize]).collect();
        let mut alloc = Alloc::new(0x20_0000);
        alloc.mos_features = vec![(DGH, count)];
        build_sample_mos(&mut pool, &mut images, &mut alloc);
        let payload: Vec<u8> = (0..20480u32).map(|i| (i % 251) as u8).collect();
        let bp = alloc.put_gang_sized(&mut images, &payload, &[4096; 5], ot::ZVOL, 100, 4096);
        for (i, img) in images.iter_mut().enumerate() {
            pool.write_labels(i, img);
        }
        let bp = BlkPtr::parse(&bp, Endian::Little).unwrap();
        (images.into_iter().map(MemSource::new).collect(), bp)
    }

    /// The labels say nothing of the feature, and the MOS does: once the
    /// MOS is open, the header is read at its 4 KiB and every pointer in
    /// it followed. Before, it was read at 512 bytes, failed its checksum
    /// on every copy, and every block behind such a header was zeroed —
    /// nine of the eleven volumes of the golden image read through
    /// `--hints` with every label's configuration gone.
    #[test]
    fn a_feature_no_label_names_is_taken_from_the_mos() {
        let (sources, bp) = pool_with(1);
        let scans: Vec<_> = sources.iter().map(|s| scan_device(s).ok()).collect();
        let pool = assemble(&scans).into_iter().next().expect("one pool");
        assert!(!pool.features_for_read.iter().any(|f| f == DGH));
        let devices: Vec<Option<&dyn BlockSource>> = sources
            .iter()
            .map(|s| Some(s as &dyn BlockSource))
            .collect();
        let reader = PoolReader::new(&pool, devices);
        assert!(!reader.dynamic_gang());
        assert!(reader.read_block(&bp, false).is_err());

        let ub = uberblock_candidates(&scans, &pool).remove(0).ub;
        open_mos(&reader, &ub).expect("the MOS opens");
        assert!(reader.dynamic_gang());
        let block = reader.read_block(&bp, false).expect("the gang block reads");
        assert_eq!(block.data.len(), 20480);
    }

    /// A feature the MOS lists with nothing holding it is enabled, not
    /// active: gang headers stay what they always were.
    #[test]
    fn a_feature_nothing_holds_leaves_the_headers_as_they_were() {
        let (sources, _) = pool_with(0);
        let scans: Vec<_> = sources.iter().map(|s| scan_device(s).ok()).collect();
        let pool = assemble(&scans).into_iter().next().expect("one pool");
        let devices: Vec<Option<&dyn BlockSource>> = sources
            .iter()
            .map(|s| Some(s as &dyn BlockSource))
            .collect();
        let reader = PoolReader::new(&pool, devices);
        let ub = uberblock_candidates(&scans, &pool).remove(0).ub;
        open_mos(&reader, &ub).expect("the MOS opens");
        assert!(!reader.dynamic_gang());
    }

    /// The features the MOS lists are what `pool_features` gives: each
    /// with the count of what holds it, read-incompatible where it is in
    /// `features_for_read`; a pool whose object directory names no such
    /// ZAP has none.
    #[test]
    fn the_features_are_the_mos_features_with_their_counts() {
        for count in [0, 3] {
            let (sources, _) = pool_with(count);
            let scans: Vec<_> = sources.iter().map(|s| scan_device(s).ok()).collect();
            let pool = assemble(&scans).into_iter().next().expect("one pool");
            let devices: Vec<Option<&dyn BlockSource>> = sources
                .iter()
                .map(|s| Some(s as &dyn BlockSource))
                .collect();
            let reader = PoolReader::new(&pool, devices);
            let ub = uberblock_candidates(&scans, &pool).remove(0).ub;
            let mos = open_mos(&reader, &ub).expect("the MOS opens");
            assert_eq!(
                pool_features(&mos).expect("the features read"),
                vec![PoolFeature {
                    guid: DGH.into(),
                    refcount: count,
                    for_read: true,
                    enabled_txg: None,
                }]
            );
        }
        let mut pool = Pool::mirror("tank", 0x9a9a, 12).txgs(&[(100, 1)]);
        let mut images: Vec<Vec<u8>> = (0..2).map(|_| vec![0u8; SIZE as usize]).collect();
        build_sample_mos(&mut pool, &mut images, &mut Alloc::new(0x20_0000));
        for (i, img) in images.iter_mut().enumerate() {
            pool.write_labels(i, img);
        }
        let sources: Vec<MemSource> = images.into_iter().map(MemSource::new).collect();
        let scans: Vec<_> = sources.iter().map(|s| scan_device(s).ok()).collect();
        let pool = assemble(&scans).into_iter().next().expect("one pool");
        let devices: Vec<Option<&dyn BlockSource>> = sources
            .iter()
            .map(|s| Some(s as &dyn BlockSource))
            .collect();
        let reader = PoolReader::new(&pool, devices);
        let ub = uberblock_candidates(&scans, &pool).remove(0).ub;
        let mos = open_mos(&reader, &ub).expect("the MOS opens");
        assert_eq!(pool_features(&mos).expect("read"), vec![]);
    }
}
