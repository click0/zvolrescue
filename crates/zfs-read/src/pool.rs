//! Assemble scanned members into pools and report their topology.

use std::collections::BTreeMap;
use std::rc::Rc;

use zfs_ondisk::checksum::ChecksumStatus;
use zfs_ondisk::indirect::Mapping;
use zfs_ondisk::label::{LabelConfig, VdevNode};
use zfs_ondisk::uberblock::Uberblock;

use crate::vdev::DeviceScan;
use zvolrescue_io::trace;

/// A leaf vdev of a top-level vdev and whether it was among the scanned devices.
#[derive(Debug, Clone)]
pub struct Member {
    /// Leaf vdev GUID.
    pub guid: u64,
    /// `path` recorded in the configuration, if any.
    pub path: Option<String>,
    /// Index into the scanned device list when present.
    pub present: Option<usize>,
}

/// A top-level vdev reconstructed from the labels that describe it.
#[derive(Debug, Clone)]
pub struct TopVdev {
    /// `id` among top-level vdevs.
    pub id: u64,
    /// GUID.
    pub guid: u64,
    /// `mirror-0`, `raidz2-1`, or the leaf path for a single-disk top.
    pub name: String,
    /// `type`.
    pub kind: String,
    /// `nparity` for raidz/draid.
    pub nparity: Option<u64>,
    /// `ashift`.
    pub ashift: Option<u64>,
    /// Leaves in configuration order.
    pub members: Vec<Member>,
    /// The full vdev subtree (mirrors and raidz may nest, as ztest pools do).
    pub tree: VdevNode,
}

impl TopVdev {
    /// Whether enough leaves are present to read this vdev.
    pub fn readable(&self) -> bool {
        node_readable(&self.tree, &self.members)
    }
}

/// Whether the leaf `guid` under `node` is a dRAID's distributed spare.
fn is_dspare(node: &VdevNode, guid: u64) -> bool {
    (node.kind == "dspare" && node.guid == guid) || node.children.iter().any(|c| is_dspare(c, guid))
}

/// Recursive readability: a leaf must be present, a mirror needs one
/// readable child, raidz/draid tolerate up to `nparity` unreadable ones.
pub fn node_readable(node: &VdevNode, members: &[Member]) -> bool {
    // A distributed spare is no device: its slices lie on the dRAID's
    // other children, which are counted as they are. Taken for a leaf
    // that had to be present, it was always missing, and the `spare`
    // vdev OpenZFS puts it in with a failed disk was unreadable with it.
    if node.kind == "dspare" {
        return true;
    }
    if node.children.is_empty() {
        return members
            .iter()
            .any(|m| m.guid == node.guid && m.present.is_some());
    }
    let readable = node
        .children
        .iter()
        .filter(|c| node_readable(c, members))
        .count();
    let missing = node.children.len() - readable;
    match node.kind.as_str() {
        "mirror" | "spare" | "replacing" => readable >= 1,
        "raidz" | "draid" => missing as u64 <= node.nparity.unwrap_or(0),
        _ => missing == 0,
    }
}

/// A pool seen across the scanned devices.
#[derive(Debug, Clone)]
pub struct PoolAssembly {
    /// Pool name from the newest label.
    pub name: String,
    /// Pool GUID.
    pub guid: u64,
    /// `state` from the newest label.
    pub state: Option<u64>,
    /// Highest label `txg` seen.
    pub txg: Option<u64>,
    /// Number of top-level vdevs the pool has according to its labels.
    pub vdev_children: Option<u64>,
    /// `features_for_read` of the newest label: the read-incompatible
    /// features the pool says are *active* (SPEC F-70).
    pub features_for_read: Vec<String>,
    /// Top-level vdevs for which at least one member was scanned.
    pub tops: Vec<TopVdev>,
    /// Top-level vdevs the pool's own configuration says were removed
    /// (SPEC F-69): counted in `vdev_children`, described by no label —
    /// removal is what took their members away — and not missing. Only
    /// the MOS knows, or whoever wrote the layout by hand and kept a
    /// removed vdev's place in it (SPEC F-65); otherwise empty until
    /// [`PoolAssembly::note_removed_tops`] has been told.
    pub removed_tops: Vec<u64>,
    /// Top-level vdev ids that are holes: where a log device was, and
    /// was taken out (`zpool remove`). A hole keeps the place so that
    /// the vdevs after it keep the ids a block pointer names them by:
    /// `vdev_children` counts it, no label describes it, nothing of the
    /// pool is on it — and it is not missing. The pool's configuration
    /// in its MOS says which they are (`type: "hole"`), or the layout
    /// written by hand does (SPEC F-65).
    pub hole_tops: Vec<u64>,
    /// The mapping each of [`removed_tops`](Self::removed_tops) left
    /// behind, as the newest configuration that reads has it. A reader
    /// starts with these: a transaction group from before the removal
    /// has the vdev as a device in its own configuration and no mapping,
    /// and its blocks there were refused as on an unknown vdev though
    /// the removal had copied them to the vdevs that remain. Every block
    /// read through a mapping is verified by its checksum like any
    /// other, so a mapping written later than the pointer misleads no
    /// read: what it does not have, or has differently, does not verify.
    pub removed_maps: BTreeMap<u64, Rc<Mapping>>,
    /// Scanned devices that were a top-level vdev's own until `zpool
    /// remove` took the vdev out of the pool. The removal copies what is
    /// allocated and leaves the device as it was, under a label of txg 0
    /// that names the indirect vdev standing in its place: a block freed
    /// before the removal ended was never copied, and is here only.
    pub former: Vec<FormerMember>,
    /// Distinct `(hostid, hostname)` pairs seen in labels.
    pub hosts: Vec<(Option<u64>, Option<String>)>,
    /// The newest label TXG each of [`hosts`](Self::hosts) was seen at,
    /// index for index: when that host last had the pool. Every host was
    /// dated at the newest label's TXG, whichever label named it.
    pub host_txgs: Vec<u64>,
    /// Indices of scanned devices that belong to this pool.
    pub devices: Vec<usize>,
    /// Scanned devices carrying this pool's GUID whose label does not
    /// describe part of the committed configuration: `txg 0` labels of a
    /// device that was being attached or replaced, or a top-level vdev
    /// superseded by a newer label with the same id. Reads never use them.
    pub stale: Vec<StaleMember>,
}

/// A scanned device excluded from the assembled topology.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaleMember {
    /// Index into the scanned device list.
    pub device: usize,
    /// Leaf vdev GUID from its label.
    pub guid: Option<u64>,
    /// Label `txg`.
    pub txg: Option<u64>,
    /// Why it was set aside.
    pub reason: String,
}

/// A scanned device `zpool remove` took out of the pool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormerMember {
    /// Index into the scanned device list.
    pub device: usize,
    /// `id` of the top-level vdev it was a device of, indirect now.
    pub top: u64,
    /// Leaf vdev GUID from its label.
    pub guid: u64,
}

/// Top-level vdev ids a DVA can name: its vdev field is 24 bits wide
/// (`SPA_VDEVBITS`).
pub const MAX_TOP_VDEVS: u64 = 1 << 24;

/// How many missing top-level vdevs [`PoolAssembly::missing_tops`] names
/// one by one; [`PoolAssembly::missing_top_count`] has the rest.
pub const MISSING_TOPS_LISTED: usize = 1024;

impl PoolAssembly {
    /// Top-level vdev ids that no scanned device described and the pool
    /// does not say were removed — the first [`MISSING_TOPS_LISTED`] of
    /// them. A pool that is missing more is told by its count.
    pub fn missing_tops(&self) -> Vec<u64> {
        let Some(n) = self.vdev_children else {
            return Vec::new();
        };
        (0..n)
            .filter(|id| !self.tops.iter().any(|t| t.id == *id))
            .filter(|id| !self.removed_tops.contains(id))
            .filter(|id| !self.hole_tops.contains(id))
            .take(MISSING_TOPS_LISTED)
            .collect()
    }

    /// How many top-level vdevs [`missing_tops`](Self::missing_tops)
    /// would name without its bound.
    pub fn missing_top_count(&self) -> u64 {
        let Some(n) = self.vdev_children else {
            return 0;
        };
        let mut known: Vec<u64> = self
            .tops
            .iter()
            .map(|t| t.id)
            .chain(self.removed_tops.iter().copied())
            .chain(self.hole_tops.iter().copied())
            .filter(|&id| id < n)
            .collect();
        known.sort_unstable();
        known.dedup();
        n - known.len() as u64
    }

    /// Record which of the undescribed top-level vdevs were removed,
    /// and the mapping each left. Ids that a label does describe are
    /// ignored: a label is a member that exists, and the MOS is believed
    /// only about what none does.
    pub fn note_removed_tops(&mut self, removed: impl IntoIterator<Item = (u64, Rc<Mapping>)>) {
        self.removed_maps = removed
            .into_iter()
            .filter(|(id, _)| !self.tops.iter().any(|t| t.id == *id))
            .collect();
        // What a hand-written layout said was taken out stays so, where
        // its MOS did not read to say where the blocks went.
        let mut known: Vec<u64> = std::mem::take(&mut self.removed_tops)
            .into_iter()
            .filter(|id| !self.tops.iter().any(|t| t.id == *id))
            .chain(self.removed_maps.keys().copied())
            .collect();
        known.sort_unstable();
        known.dedup();
        self.removed_tops = known;
    }

    /// Record what the pool said of its undescribed top-level vdevs
    /// ([`crate::dsl::gone_tops_of`]): the removed and the holes.
    pub fn note_gone(&mut self, gone: crate::dsl::Gone) {
        self.note_removed_tops(gone.removed);
        self.note_holes(gone.holes);
    }

    /// Record which of the undescribed top-level vdevs are holes. As
    /// with a removed vdev, a label is believed over the MOS: an id a
    /// member describes is that member's vdev.
    pub fn note_holes(&mut self, holes: impl IntoIterator<Item = u64>) {
        let mut known: Vec<u64> = std::mem::take(&mut self.hole_tops)
            .into_iter()
            .chain(holes)
            .filter(|id| !self.tops.iter().any(|t| t.id == *id))
            .collect();
        known.sort_unstable();
        known.dedup();
        self.hole_tops = known;
    }

    /// Whether a device removed from top-level vdev `top` is among the
    /// scanned ones.
    pub fn former_of(&self, top: u64) -> bool {
        self.former.iter().any(|f| f.top == top)
    }

    /// True when every top-level vdev is known and readable.
    pub fn readable(&self) -> bool {
        self.missing_tops().is_empty() && self.tops.iter().all(TopVdev::readable)
    }

    /// Leaves the configuration names but no scanned device carries, as
    /// `(top index, member index)`. These are the slots a member whose
    /// labels are gone could belong to (SPEC F-62).
    pub fn vacant_leaves(&self) -> Vec<(usize, usize)> {
        self.tops
            .iter()
            .enumerate()
            .flat_map(|(t, top)| {
                top.members
                    .iter()
                    .enumerate()
                    .filter(|(_, m)| m.present.is_none())
                    .map(move |(m, _)| (t, m))
            })
            .collect()
    }

    /// Put scanned device `device` into a leaf slot the configuration
    /// leaves vacant.
    ///
    /// `guid` names the leaf; without it the pool must have exactly one
    /// vacant leaf. Nothing about the device is checked here — the caller
    /// is asserting an identity the labels can no longer state, and every
    /// block read through it is still verified by its checksum.
    pub fn bind_member(&mut self, device: usize, guid: Option<u64>) -> Result<u64, BindError> {
        let vacant = self.vacant_leaves();
        let (t, m) = match guid {
            Some(g) => *vacant
                .iter()
                .find(|&&(t, m)| self.tops[t].members[m].guid == g)
                .ok_or(BindError::NoSuchVacantLeaf(g))?,
            None => match vacant.len() {
                0 => return Err(BindError::NothingVacant),
                1 => vacant[0],
                n => return Err(BindError::Ambiguous(n)),
            },
        };
        self.tops[t].members[m].present = Some(device);
        if !self.devices.contains(&device) {
            self.devices.push(device);
            self.devices.sort_unstable();
        }
        let guid = self.tops[t].members[m].guid;
        trace!(
            "pool",
            "device {device} bound to leaf {guid:#x} of {} by assertion, not by a label",
            self.tops[t].name
        );
        Ok(guid)
    }
}

/// Why a member could not be bound to a vacant leaf.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BindError {
    /// The pool's configuration accounts for every leaf already.
    NothingVacant,
    /// Several leaves are vacant and none was named.
    Ambiguous(usize),
    /// No vacant leaf has that GUID.
    NoSuchVacantLeaf(u64),
}

impl std::fmt::Display for BindError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BindError::NothingVacant => {
                write!(f, "every leaf of this pool is already accounted for")
            }
            BindError::Ambiguous(n) => write!(
                f,
                "{n} leaves are missing; name the one this member is, by guid"
            ),
            BindError::NoSuchVacantLeaf(g) => {
                write!(f, "no missing leaf has guid {g:#018x}")
            }
        }
    }
}

/// Group scanned devices by pool GUID and rebuild each pool's topology.
///
/// `scans[i]` is `None` for devices that could not be read; they are
/// simply absent from every pool.
pub fn assemble(scans: &[Option<DeviceScan>]) -> Vec<PoolAssembly> {
    let configs: Vec<(usize, LabelConfig)> = scans
        .iter()
        .enumerate()
        .filter_map(|(i, s)| s.as_ref().and_then(DeviceScan::config).map(|c| (i, c)))
        .filter(|(_, c)| c.pool_guid.is_some())
        .collect();

    let mut by_pool: BTreeMap<u64, Vec<&(usize, LabelConfig)>> = BTreeMap::new();
    for entry in &configs {
        by_pool
            .entry(entry.1.pool_guid.unwrap_or(0))
            .or_default()
            .push(entry);
    }

    let mut pools = Vec::new();
    for (guid, entries) in by_pool {
        // Newest label wins for pool-level facts.
        let newest = entries
            .iter()
            .max_by_key(|(_, c)| c.txg.unwrap_or(0))
            .map(|(_, c)| c)
            .expect("non-empty group");

        // Top-level vdevs: keyed by top guid, described by the newest label
        // that carries that tree. A label with txg 0 was written by
        // vdev_label_init for a device being attached, replaced or added
        // as a spare and never committed: it describes nothing.
        let mut stale = Vec::new();
        let mut former = Vec::new();
        let mut tops: BTreeMap<u64, (u64, &VdevNode)> = BTreeMap::new();
        for (i, c) in &entries {
            let txg = c.txg.unwrap_or(0);
            if txg == 0 {
                // `zpool remove` relabels the device it has emptied the
                // same way, and the tree that label carries is the
                // indirect vdev left in its place. Such a device was
                // said never to have been part of the pool; it was, and
                // it still holds what the pool had on it.
                let removed_from = c.tree.as_ref().filter(|t| t.kind == "indirect");
                let reason = match removed_from {
                    Some(t) => {
                        if let Some(guid) = c.guid {
                            former.push(FormerMember {
                                device: *i,
                                top: t.id,
                                guid,
                            });
                        }
                        format!(
                            "label txg 0 naming indirect vdev #{}: the device was removed from the pool (zpool remove); it is read only for blocks of transaction groups from before the removal that the removal did not copy",
                            t.id
                        )
                    }
                    None => "label txg 0: device was being attached/replaced, never part of a committed configuration".into(),
                };
                stale.push(StaleMember {
                    device: *i,
                    guid: c.guid,
                    txg: c.txg,
                    reason,
                });
                continue;
            }
            if let Some(tree) = &c.tree {
                let e = tops.entry(tree.guid).or_insert((txg, tree));
                if txg > e.0 {
                    *e = (txg, tree);
                }
            }
        }
        // Two tops with the same id: the older one was replaced or removed.
        let mut by_id: BTreeMap<u64, (u64, u64)> = BTreeMap::new();
        for (guid, (txg, tree)) in &tops {
            let e = by_id.entry(tree.id).or_insert((*txg, *guid));
            if *txg > e.0 {
                *e = (*txg, *guid);
            }
        }
        let superseded: Vec<u64> = tops
            .iter()
            .filter(|(guid, (_, tree))| by_id[&tree.id].1 != **guid)
            .map(|(guid, _)| *guid)
            .collect();
        for guid in superseded {
            let (txg, tree) = tops.remove(&guid).expect("present");
            for (i, c) in &entries {
                if c.top_guid == Some(guid) {
                    stale.push(StaleMember {
                        device: *i,
                        guid: c.guid,
                        txg: c.txg,
                        reason: format!(
                            "label txg {txg} describes top-level vdev #{} (guid {guid:#x}) superseded by a newer label",
                            tree.id
                        ),
                    });
                }
            }
        }
        // A label whose own leaf the newest configuration of its top-level
        // vdev no longer names: the disk was detached or replaced while it
        // was out of the machine, and it kept the labels it had —
        // vdev_label_init erases them only on a device that is there. The
        // top-level vdev is the same one (a detach hands the mirror's guid
        // to the survivor), so the newer tree describes it and this device
        // is set aside, not listed beside the survivor as if it belonged.
        for (i, c) in &entries {
            if stale.iter().any(|m| m.device == *i) {
                continue;
            }
            let (Some(top_guid), Some(leaf)) = (c.top_guid, c.guid) else {
                continue;
            };
            if let Some((newest_txg, tree)) = tops.get(&top_guid) {
                let named = tree.guid == leaf || tree.leaves().iter().any(|l| l.guid == leaf);
                if !named {
                    stale.push(StaleMember {
                        device: *i,
                        guid: c.guid,
                        txg: c.txg,
                        reason: format!(
                            "label txg {} names leaf {leaf:#x} that top-level vdev #{}'s newest configuration (txg {newest_txg}) no longer has: detached or replaced",
                            c.txg.unwrap_or(0),
                            tree.id
                        ),
                    });
                }
            }
        }
        let leaf_owner = |leaf_guid: u64| -> Option<usize> {
            entries
                .iter()
                .filter(|(i, _)| !stale.iter().any(|m| m.device == *i))
                .find(|(_, c)| c.guid == Some(leaf_guid))
                .map(|(i, _)| *i)
        };
        let mut tops: Vec<TopVdev> = tops
            .into_values()
            .map(|(_, tree)| TopVdev {
                id: tree.id,
                guid: tree.guid,
                name: tree.display_name(),
                kind: tree.kind.clone(),
                nparity: tree.nparity,
                ashift: tree.ashift,
                members: tree
                    .leaves()
                    .into_iter()
                    .map(|leaf| Member {
                        guid: leaf.guid,
                        path: leaf.path.clone(),
                        present: leaf_owner(leaf.guid),
                    })
                    .collect(),
                tree: tree.clone(),
            })
            .collect();
        tops.sort_by_key(|t| t.id);

        let mut hosts: Vec<(Option<u64>, Option<String>)> = Vec::new();
        let mut host_txgs: Vec<u64> = Vec::new();
        for (_, c) in &entries {
            let h = (c.hostid, c.hostname.clone());
            let at = c.txg.unwrap_or(0);
            match hosts.iter().position(|x| *x == h) {
                Some(i) => host_txgs[i] = host_txgs[i].max(at),
                None => {
                    hosts.push(h);
                    host_txgs.push(at);
                }
            }
        }

        trace!(
            "pool",
            "pool {:?} guid {guid:#x}: {} member(s) scanned, {} top-level vdev(s) described of {:?}",
            newest.name.as_deref().unwrap_or("?"),
            entries.len(),
            tops.len(),
            newest.vdev_children
        );
        for t in &tops {
            for m in &t.members {
                trace!(
                    "pool",
                    "  {} leaf {:#x} {:?}: {}",
                    t.name,
                    m.guid,
                    m.path,
                    match m.present {
                        Some(i) => format!("device #{i}"),
                        // Never a device, and so never one that is
                        // missing: its slices are on the dRAID's others.
                        None if is_dspare(&t.tree, m.guid) => {
                            "a distributed spare, no device".to_string()
                        }
                        None => "MISSING".to_string(),
                    }
                );
            }
        }
        pools.push(PoolAssembly {
            name: newest.name.clone().unwrap_or_default(),
            guid,
            state: newest.state,
            txg: entries.iter().filter_map(|(_, c)| c.txg).max(),
            // More top-level vdevs than a DVA can name is a label no pool
            // wrote: 2^40 of them made `missing_tops` a list of 8 TiB, and
            // `scan` and `list` aborted. Such a count is no count.
            vdev_children: newest.vdev_children.filter(|&n| n <= MAX_TOP_VDEVS),
            features_for_read: newest.features_for_read.clone(),
            tops,
            removed_tops: Vec::new(),
            hole_tops: Vec::new(),
            removed_maps: BTreeMap::new(),
            former,
            hosts,
            host_txgs,
            devices: entries.iter().map(|(i, _)| *i).collect(),
            stale,
        });
    }
    pools
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixture::Pool;
    use crate::vdev::scan_device;
    use zfs_ondisk::label::LABEL_SIZE;
    use zvolrescue_io::MemSource;

    fn scan(img: Vec<u8>) -> Option<DeviceScan> {
        scan_device(&MemSource::new(img)).ok()
    }

    #[test]
    fn a_member_without_labels_can_be_bound_to_the_vacant_leaf() {
        // Sibling labels describe both leaves; only one device carries
        // them, and the other is the label-less member to bind.
        let pool = Pool::mirror("tank", 0x1000, 12).txgs(&[(100, 1)]);
        let scans = vec![None, scan(pool.member_image(1, 8 * LABEL_SIZE))];
        let mut p = assemble(&scans).into_iter().next().expect("one pool");
        assert_eq!(p.vacant_leaves(), vec![(0, 0)]);

        let guid = p.bind_member(0, None).expect("one vacant leaf");
        assert_eq!(guid, p.tops[0].members[0].guid);
        assert_eq!(p.tops[0].members[0].present, Some(0));
        assert!(p.devices.contains(&0));
        assert!(p.vacant_leaves().is_empty());
        assert!(p.readable());
        // The same on a raidz2 that has lost more members than parity
        // covers: binding the label-less ones makes it readable again.
        let rz = Pool::raidz("tank", 0x1000, 12, 4, 2).txgs(&[(100, 1)]);
        let scans = vec![None, None, None, scan(rz.member_image(3, 8 * LABEL_SIZE))];
        let mut p = assemble(&scans).into_iter().next().expect("one pool");
        assert!(!p.readable());
        let g0 = p.tops[0].members[0].guid;
        let g1 = p.tops[0].members[1].guid;
        p.bind_member(0, Some(g0)).expect("leaf 0");
        p.bind_member(1, Some(g1)).expect("leaf 1");
        assert!(p.readable());
    }

    #[test]
    fn binding_needs_a_vacant_leaf_and_a_name_when_several_are_vacant() {
        let pool = Pool::raidz("tank", 0x1000, 12, 4, 2).txgs(&[(100, 1)]);
        let scans = vec![None, None, scan(pool.member_image(2, 8 * LABEL_SIZE)), None];
        let mut p = assemble(&scans).into_iter().next().expect("one pool");
        assert_eq!(p.vacant_leaves().len(), 3);
        assert_eq!(p.bind_member(0, None), Err(BindError::Ambiguous(3)));
        assert_eq!(
            p.bind_member(0, Some(0xdead)),
            Err(BindError::NoSuchVacantLeaf(0xdead))
        );
        let want = p.tops[0].members[3].guid;
        assert_eq!(p.bind_member(0, Some(want)), Ok(want));
        // The leaf that is now taken cannot be claimed twice, and a pool
        // that is complete has nothing to offer.
        assert_eq!(
            p.bind_member(1, Some(want)),
            Err(BindError::NoSuchVacantLeaf(want))
        );

        let full = Pool::mirror("tank", 0x1000, 12).txgs(&[(100, 1)]);
        let scans = vec![
            scan(full.member_image(0, 8 * LABEL_SIZE)),
            scan(full.member_image(1, 8 * LABEL_SIZE)),
        ];
        let mut p = assemble(&scans).into_iter().next().expect("one pool");
        assert_eq!(p.bind_member(0, None), Err(BindError::NothingVacant));
    }

    #[test]
    fn mirror_with_one_member_missing() {
        let pool = Pool::mirror("tank", 0x1000, 12).txgs(&[(100, 1)]);
        let scans = vec![scan(pool.member_image(0, 8 * LABEL_SIZE)), None];
        let pools = assemble(&scans);
        assert_eq!(pools.len(), 1);
        let p = &pools[0];
        assert_eq!(p.name, "tank");
        assert_eq!(p.tops.len(), 1);
        assert_eq!(p.tops[0].name, "mirror-0");
        assert_eq!(p.tops[0].members.len(), 2);
        assert_eq!(p.tops[0].members[0].present, Some(0));
        assert_eq!(p.tops[0].members[1].present, None);
        assert!(p.tops[0].readable());
        assert!(p.readable());
    }

    #[test]
    fn txg_zero_label_is_stale_not_a_top() {
        // A device that was being attached: same pool GUID, label txg 0,
        // no verified uberblocks (what vdev_label_init leaves behind).
        let pool = Pool::mirror("tank", 0x1000, 12).txgs(&[(100, 1)]);
        let mut attaching = Pool::mirror("tank", 0x1000, 12);
        attaching.members[0].guid = 0xdead_0001;
        attaching.members[1].guid = 0xdead_0002;
        let scans = vec![
            scan(attaching.member_image(0, 8 * LABEL_SIZE)),
            scan(pool.member_image(0, 8 * LABEL_SIZE)),
            scan(pool.member_image(1, 8 * LABEL_SIZE)),
        ];
        let pools = assemble(&scans);
        assert_eq!(pools.len(), 1);
        let p = &pools[0];
        assert_eq!(p.tops.len(), 1);
        assert_eq!(p.tops[0].members.len(), 2);
        assert_eq!(p.tops[0].members[0].present, Some(1));
        assert_eq!(p.tops[0].members[1].present, Some(2));
        assert_eq!(p.stale.len(), 1);
        assert_eq!(p.stale[0].device, 0);
        assert_eq!(p.stale[0].txg, Some(0));
        assert!(p.stale[0].reason.contains("txg 0"));
        assert_eq!(p.devices.len(), 3);
    }

    /// A disk pulled from a mirror before `zpool detach` ran keeps the
    /// labels it had as a mirror member: the same top-level guid, an
    /// older txg, a leaf the survivor's configuration no longer names
    /// (a detach hands the mirror's guid to the survivor, which is then
    /// a plain disk). Met on a kernel-made pool in REALWORLD-TESTS B8:
    /// the copy was listed beside the survivor as if it belonged.
    #[test]
    fn a_member_detached_while_out_is_stale() {
        let before = Pool::mirror("tank", 0x2000, 12).txgs(&[(34, 1)]);
        let mut after = Pool::mirror("tank", 0x2000, 12).txgs(&[(59, 2)]);
        after.kind = "disk".into();
        let survivor_guid = after.top_guid();
        after.members = vec![crate::fixture::Member {
            guid: survivor_guid,
            path: "/dev/gpt/tank-d1".into(),
        }];
        let scans = vec![
            scan(before.member_image(0, 8 * LABEL_SIZE)),
            scan(after.member_image(0, 8 * LABEL_SIZE)),
        ];
        let pools = assemble(&scans);
        assert_eq!(pools.len(), 1);
        let p = &pools[0];
        assert_eq!(p.txg, Some(59));
        assert_eq!(p.tops.len(), 1);
        assert_eq!(p.tops[0].kind, "disk");
        assert_eq!(p.tops[0].members.len(), 1);
        assert_eq!(p.tops[0].members[0].present, Some(1));
        assert_eq!(p.stale.len(), 1);
        assert_eq!(p.stale[0].device, 0);
        assert_eq!(p.stale[0].txg, Some(34));
        assert!(
            p.stale[0].reason.contains("detached"),
            "{}",
            p.stale[0].reason
        );
        assert!(p.readable());
    }

    #[test]
    fn two_pools_and_a_missing_top() {
        let a = Pool::mirror("a", 0x1, 12).txgs(&[(5, 1)]);
        let mut b = Pool::mirror("b", 0x2, 9).txgs(&[(9, 1)]);
        b.vdev_children = 2;
        let scans = vec![
            scan(a.member_image(1, 8 * LABEL_SIZE)),
            scan(b.member_image(0, 8 * LABEL_SIZE)),
            scan(a.member_image(0, 8 * LABEL_SIZE)),
        ];
        let pools = assemble(&scans);
        assert_eq!(pools.len(), 2);
        assert_eq!(pools[0].name, "a");
        assert_eq!(pools[0].devices, vec![0, 2]);
        assert!(pools[0].readable());
        assert_eq!(pools[1].name, "b");
        assert_eq!(pools[1].missing_tops(), vec![1]);
        assert!(!pools[1].readable());
    }
}

/// How to pick the TXG to read a pool at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxgSelect {
    /// Highest verified TXG.
    Newest,
    /// Exactly this TXG.
    Exact(u64),
    /// Highest TXG whose uberblock timestamp is at or before this Unix time.
    Before(u64),
}

#[cfg(test)]
mod removed_tops_tests {
    use super::*;

    fn pool(children: u64, described: &[u64]) -> PoolAssembly {
        PoolAssembly {
            name: "tank".into(),
            guid: 1,
            state: None,
            txg: None,
            vdev_children: Some(children),
            features_for_read: vec!["com.delphix:device_removal".into()],
            tops: described
                .iter()
                .map(|id| TopVdev {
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
            removed_maps: BTreeMap::new(),
            former: Vec::new(),
            hosts: Vec::new(),
            host_txgs: Vec::new(),
            devices: Vec::new(),
            stale: Vec::new(),
        }
    }

    fn gone(ids: &[u64]) -> Vec<(u64, Rc<Mapping>)> {
        ids.iter()
            .map(|id| (*id, Rc::new(Mapping::default())))
            .collect()
    }

    /// Counted, undescribed, and — once the pool has said so — not
    /// missing. A vdev a label does describe is a member that exists,
    /// whatever the MOS says about its id.
    #[test]
    fn a_removed_top_is_not_missing_and_a_described_one_is_not_removed() {
        let mut p = pool(4, &[0, 2]);
        assert_eq!(p.missing_tops(), vec![1, 3]);
        p.note_removed_tops(gone(&[3, 0, 3]));
        assert_eq!(p.removed_tops, vec![3]);
        assert_eq!(p.removed_maps.keys().copied().collect::<Vec<_>>(), [3]);
        assert_eq!(p.missing_tops(), vec![1]);
        assert_eq!(p.missing_top_count(), 1);
    }

    /// A hole is counted and undescribed like a removed vdev, and is no
    /// more missing than one: nothing of the pool was ever to be read
    /// from it. A label that describes the id is believed over it.
    #[test]
    fn a_hole_is_not_missing() {
        let mut p = pool(3, &[0, 2]);
        assert_eq!(p.missing_tops(), vec![1]);
        assert!(!p.readable());
        p.note_holes([1, 2, 1]);
        assert_eq!(p.hole_tops, vec![1]);
        assert!(p.missing_tops().is_empty());
        assert_eq!(p.missing_top_count(), 0);
        assert!(p.removed_tops.is_empty());
    }

    /// A label may claim any number of top-level vdevs. The missing ones
    /// are named up to a bound and counted past it, without a list of
    /// them all: 2^40 of them was an allocation of 8 TiB, and an abort.
    #[test]
    fn a_vast_vdev_count_is_counted_not_listed() {
        let p = pool(MAX_TOP_VDEVS, &[0, 2]);
        assert_eq!(p.missing_tops().len(), MISSING_TOPS_LISTED);
        assert_eq!(p.missing_tops()[..2], [1, 3]);
        assert_eq!(p.missing_top_count(), MAX_TOP_VDEVS - 2);
        assert!(!p.readable());
    }
}

/// A verified uberblock available for a pool, with where it was found.
#[derive(Debug, Clone)]
pub struct Candidate {
    /// The uberblock.
    pub ub: Uberblock,
    /// Scanned device index: of the label it is in, or — for a pool
    /// checkpoint no ring holds any more — of the label whose uberblock
    /// led to the MOS that keeps it.
    pub device: usize,
    /// Label index on that device.
    pub label: usize,
    /// It is the pool checkpoint (`zpool checkpoint`): the pool as it
    /// was at this transaction group is kept whole, nothing of it freed,
    /// until the checkpoint is discarded.
    /// [`uberblock_candidates`] reads labels and cannot know;
    /// [`txg_candidates`](crate::dsl::txg_candidates) says.
    pub checkpoint: bool,
    /// It is no uberblock at all: the object-set header of the MOS,
    /// found in raw space (SPEC F-64). `ub` then stands in for one — it
    /// carries the transaction group and nothing else that is true: no
    /// root pointer, no time. Opened with
    /// [`open_mos_at`](crate::dsl::open_mos_at), asked the time with
    /// [`time`](Self::time).
    pub carved: Option<CarvedRoot>,
}

/// The object-set header of a MOS found in raw space, which a pool is
/// read from when no uberblock leads to it (SPEC F-64).
///
/// An uberblock vouches for the header it points at: its root pointer
/// carries the header's checksum, and the uberblock its own. Nothing
/// vouches for a header that was found — it is one because it parses as
/// one and a pool walks out of it. Every block under it is verified by
/// the pointer that names it, as under any other.
#[derive(Debug, Clone)]
pub struct CarvedRoot {
    /// Scanned device index of the member it is on.
    pub device: usize,
    /// Byte offset in that member.
    pub offset: u64,
    /// How it lies there: plain, or in a compressed block.
    pub found: crate::carve::Found,
    /// The transaction group it is of: the newest birth among the
    /// pointers of its meta-dnode. A MOS is written in every group that
    /// is synced, and the block it changed carries that group.
    pub txg: u64,
    /// The header.
    pub objset: zfs_ondisk::dmu::ObjsetPhys,
}

impl CarvedRoot {
    /// The transaction group a header is of.
    pub fn txg_of(objset: &zfs_ondisk::dmu::ObjsetPhys) -> u64 {
        objset
            .meta_dnode
            .blkptr
            .iter()
            .filter(|b| !b.is_hole())
            .map(|b| b.birth)
            .max()
            .unwrap_or(0)
    }

    /// The candidate it makes.
    fn candidate(&self) -> Candidate {
        Candidate {
            ub: Uberblock {
                endian: zfs_ondisk::Endian::Little,
                version: 0,
                txg: self.txg,
                guid_sum: 0,
                timestamp: 0,
                rootbp: [0; zfs_ondisk::blkptr::SIZE],
                software_version: 0,
                mmp_magic: 0,
                mmp_delay: 0,
                mmp_config: 0,
                checkpoint_txg: 0,
            },
            device: self.device,
            label: 0,
            checkpoint: false,
            carved: Some(self.clone()),
        }
    }
}

impl Candidate {
    /// When the transaction group was synced, as its uberblock says. A
    /// header found in raw space has no uberblock and says no time: the
    /// MOS does not keep one.
    pub fn time(&self) -> Option<u64> {
        self.carved.is_none().then_some(self.ub.timestamp)
    }
}

/// Every place `pool` can be entered at, one per TXG, newest first: the
/// verified uberblocks of its members ([`uberblock_candidates`]) and
/// the headers found in raw space that the run was given.
///
/// A header of a transaction group an uberblock is of is not taken: the
/// uberblock leads to the same MOS, and vouches for it. Of two headers
/// of one group the first given is kept — they are given best first.
pub fn root_candidates(
    scans: &[Option<DeviceScan>],
    pool: &PoolAssembly,
    roots: &[CarvedRoot],
) -> Vec<Candidate> {
    let mut out = uberblock_candidates(scans, pool);
    for r in roots {
        if out.iter().any(|c| c.ub.txg == r.txg) {
            trace!(
                "txg",
                "header at byte {} of device {}: txg {} is had already",
                r.offset,
                r.device,
                r.txg
            );
            continue;
        }
        let at = out
            .iter()
            .position(|c| c.ub.txg < r.txg)
            .unwrap_or(out.len());
        out.insert(at, r.candidate());
    }
    out
}

/// Every checksum-verified uberblock of `pool` across its scanned members,
/// one per TXG, newest first.
///
/// Of two with one TXG that name different trees, the tree OpenZFS would
/// take is kept (`vdev_uberblock_compare`): that of the later timestamp,
/// then of the higher multihost sequence. The first one met was kept, so
/// which tree a run read — two uberblocks of one TXG can name different
/// ones, after a rewind import — followed the order the members were
/// named in.
///
/// Of those that name that tree, the one the sync wrote is given: the
/// lowest multihost sequence, then the earliest timestamp. A multihost
/// heartbeat is the same TXG and the same tree written again, every
/// second the pool sits idle, and its time is not when the TXG was
/// synced: taking the latest dated the newest TXG of an idle pool at
/// its last heartbeat, and `--before` passed it over.
pub fn uberblock_candidates(scans: &[Option<DeviceScan>], pool: &PoolAssembly) -> Vec<Candidate> {
    // Per TXG: the uberblock OpenZFS would take, and for each tree met
    // the uberblock its sync wrote.
    struct OneTxg {
        taken: Uberblock,
        synced: Vec<Candidate>,
    }
    let mut by_txg: BTreeMap<u64, OneTxg> = BTreeMap::new();
    for &dev in &pool.devices {
        let Some(scan) = scans.get(dev).and_then(|s| s.as_ref()) else {
            continue;
        };
        for label in &scan.labels {
            for slot in &label.uberblocks {
                if slot.checksum != ChecksumStatus::Ok || slot.ub.txg == 0 {
                    continue;
                }
                let found = Candidate {
                    ub: slot.ub.clone(),
                    device: dev,
                    label: label.index,
                    checkpoint: false,
                    carved: None,
                };
                let Some(one) = by_txg.get_mut(&slot.ub.txg) else {
                    by_txg.insert(
                        slot.ub.txg,
                        OneTxg {
                            taken: slot.ub.clone(),
                            synced: vec![found],
                        },
                    );
                    continue;
                };
                if preferred(&slot.ub, &one.taken) {
                    one.taken = slot.ub.clone();
                }
                match one
                    .synced
                    .iter_mut()
                    .find(|c| c.ub.rootbp == slot.ub.rootbp)
                {
                    Some(c) if written_first(&slot.ub, &c.ub) => *c = found,
                    Some(_) => {}
                    None => one.synced.push(found),
                }
            }
        }
    }
    let out: Vec<Candidate> = by_txg
        .into_values()
        .rev()
        .filter_map(|one| {
            one.synced
                .into_iter()
                .find(|c| c.ub.rootbp == one.taken.rootbp)
        })
        .collect();
    trace!(
        "txg",
        "verified uberblocks: {}",
        out.iter()
            .map(|c| format!("{}@dev{}/L{}", c.ub.txg, c.device, c.label))
            .collect::<Vec<_>>()
            .join(" ")
    );
    out
}

/// The multihost sequence of an uberblock: 0 for the one a sync wrote,
/// counted up by each heartbeat after it.
fn mmp_seq(u: &Uberblock) -> u64 {
    const MMP_MAGIC: u64 = 0xa11c_ea11;
    const MMP_SEQ_VALID: u64 = 0x2;
    if u.mmp_magic == MMP_MAGIC && u.mmp_config & MMP_SEQ_VALID != 0 {
        (u.mmp_config >> 32) & 0xffff
    } else {
        0
    }
}

/// Whether `a` was written before `b`, both of one TXG and one tree: the
/// sync's before any heartbeat, then the earlier.
fn written_first(a: &Uberblock, b: &Uberblock) -> bool {
    (mmp_seq(a), a.timestamp) < (mmp_seq(b), b.timestamp)
}

/// Whether `a` is the uberblock OpenZFS takes over `b` of the same TXG:
/// the later timestamp, then the higher multihost sequence where both
/// carry one.
fn preferred(a: &Uberblock, b: &Uberblock) -> bool {
    (a.timestamp, mmp_seq(a)) > (b.timestamp, mmp_seq(b))
}

/// Choose among `candidates` (newest first) per `sel`.
pub fn select_uberblock(candidates: &[Candidate], sel: TxgSelect) -> Option<&Candidate> {
    match sel {
        TxgSelect::Newest => candidates.first(),
        TxgSelect::Exact(txg) => candidates.iter().find(|c| c.ub.txg == txg),
        // A header found in raw space says no time, and is at or
        // before none.
        TxgSelect::Before(ts) => candidates
            .iter()
            .find(|c| c.time().is_some_and(|t| t <= ts)),
    }
}

#[cfg(test)]
mod same_txg_tests {
    use super::*;
    use zfs_ondisk::Endian;

    fn ub(timestamp: u64, mmp: Option<u64>) -> Uberblock {
        Uberblock {
            endian: Endian::Little,
            version: 5000,
            txg: 7,
            guid_sum: 1,
            timestamp,
            rootbp: [0; zfs_ondisk::blkptr::SIZE],
            software_version: 0,
            mmp_magic: mmp.map_or(0, |_| 0xa11c_ea11),
            mmp_delay: 0,
            mmp_config: mmp.map_or(0, |seq| (seq << 32) | 0x2),
            checkpoint_txg: 0,
        }
    }

    /// Of two uberblocks of one TXG the later is taken, then the one of
    /// the higher multihost sequence — whichever member was named first.
    #[test]
    fn of_two_uberblocks_of_one_txg_the_later_is_taken() {
        assert!(preferred(&ub(20, None), &ub(10, None)));
        assert!(!preferred(&ub(10, None), &ub(20, None)));
        assert!(preferred(&ub(10, Some(3)), &ub(10, Some(2))));
        assert!(!preferred(&ub(10, Some(2)), &ub(10, Some(3))));
        assert!(
            !preferred(&ub(10, None), &ub(10, None)),
            "a tie keeps the first"
        );
    }

    /// The candidates of a mirror whose two members carry `a` and `b` as
    /// their uberblocks, `(txg, timestamp, multihost sequence, tree)`.
    fn candidates_of(
        a: &[(u64, u64, Option<u64>, u8)],
        b: &[(u64, u64, Option<u64>, u8)],
    ) -> Vec<Candidate> {
        use crate::fixture::Pool;
        use crate::vdev::scan_device;
        use zfs_ondisk::label::{label_offsets, UBERBLOCK_RING_OFFSET};
        use zvolrescue_io::MemSource;

        let pool = Pool::mirror("tank", 0x7a11, 12);
        let images: Vec<Vec<u8>> = [a, b]
            .iter()
            .enumerate()
            .map(|(i, ubs)| {
                let mut p = pool.clone();
                p.uberblocks = ubs.iter().map(|u| (u.0, u.1)).collect();
                let mut img = p.member_image(i, 64 << 20);
                // The tree each names, and the multihost words: written
                // over the slot the fixture made, and sealed again.
                for label in label_offsets(img.len() as u64).expect("large enough") {
                    for (n, (_, _, seq, tree)) in ubs.iter().enumerate() {
                        let at = (label + UBERBLOCK_RING_OFFSET) as usize + n * 4096;
                        let slot = &mut img[at..at + 4096];
                        slot[40 + 96] = *tree;
                        if let Some(seq) = seq {
                            slot[40 + 128 + 8..][..8]
                                .copy_from_slice(&0xa11c_ea11u64.to_le_bytes());
                            slot[40 + 128 + 24..][..8]
                                .copy_from_slice(&((seq << 32) | 0x2).to_le_bytes());
                        }
                        zfs_ondisk::checksum::seal_label(slot, at as u64);
                    }
                }
                img
            })
            .collect();
        let sources: Vec<MemSource> = images.into_iter().map(MemSource::new).collect();
        let scans: Vec<_> = sources.iter().map(|s| scan_device(s).ok()).collect();
        let assembly = assemble(&scans).into_iter().next().expect("one pool");
        uberblock_candidates(&scans, &assembly)
    }

    /// A multihost heartbeat is the TXG's own tree written again, later:
    /// the TXG is dated by the uberblock its sync wrote. Dated by the
    /// heartbeat, the newest TXG of a pool idle for an hour was an hour
    /// younger than it is, and `--before` took the one before it.
    #[test]
    fn a_heartbeat_does_not_date_the_txg() {
        let synced = [(100, 1000, Some(0), 1), (101, 1010, Some(0), 1)];
        let mut beaten = synced.to_vec();
        beaten.push((101, 4610, Some(7), 1));
        let c = candidates_of(&beaten, &synced);
        assert_eq!(
            c.iter()
                .map(|c| (c.ub.txg, c.ub.timestamp))
                .collect::<Vec<_>>(),
            [(101, 1010), (100, 1000)]
        );
        assert_eq!(
            select_uberblock(&c, TxgSelect::Before(1020)).map(|c| c.ub.txg),
            Some(101),
            "synced ten seconds before the time asked"
        );
        // Whichever member is read first.
        let c = candidates_of(&synced, &beaten);
        assert_eq!(c[0].ub.timestamp, 1010);
    }

    /// Two trees under one TXG number, as an import with rewind leaves
    /// on members it did not write to: the tree is the one OpenZFS takes,
    /// the later, and the date is that tree's own — not the earliest of
    /// the TXG.
    #[test]
    fn of_two_trees_of_one_txg_the_date_is_that_of_the_one_taken() {
        let c = candidates_of(&[(101, 1010, None, 1)], &[(101, 2000, None, 2)]);
        assert_eq!(c.len(), 1);
        assert_eq!((c[0].ub.timestamp, c[0].ub.rootbp[96]), (2000, 2));
        // A heartbeat of the first tree, later than the second: the
        // first is the one taken, and dated by its sync.
        let c = candidates_of(
            &[(101, 1010, Some(0), 1), (101, 4610, Some(3), 1)],
            &[(101, 2000, Some(0), 2)],
        );
        assert_eq!((c[0].ub.timestamp, c[0].ub.rootbp[96]), (1010, 1));
    }
}
