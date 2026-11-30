//! dRAID arithmetic: any group shape a label can name, and where the
//! rows of a block lie under it.
//!
//! `Config::new` is given every combination, valid or not, and must
//! refuse rather than panic. For one it accepts, a block at any offset
//! is laid out and the layout held to its own rules: the data columns
//! add up to the block, every column is on a child the vdev has, no
//! child holds two columns of a row, and a distributed spare stands for
//! a child that exists.
#![no_main]

use libfuzzer_sys::fuzz_target;
use zfs_ondisk::draid;

fuzz_target!(|data: &[u8]| {
    let [nd, np, ns, ch, ng, sh, sz, o0, o1, o2, o3, sp, ..] = data else {
        return;
    };
    let (ndata, nparity, nspares) = (u64::from(*nd % 20), u64::from(*np % 5), u64::from(*ns % 6));
    let (children, ngroups) = (u64::from(*ch), u64::from(*ng));
    let Ok(cfg) = draid::Config::new(ndata, nparity, nspares, children, ngroups) else {
        return;
    };
    assert_eq!(cfg.groupwidth, ndata + nparity);
    assert_eq!(cfg.ndisks, children - nspares);
    let ashift = 9 + u32::from(*sh % 5);
    let unit = 1u64 << ashift;
    let psize = (1 + u64::from(*sz)) * unit;
    let offset = u64::from(u32::from_le_bytes([*o0, *o1, *o2, *o3])) * unit;

    let asize = cfg.asize(psize, ashift);
    assert_eq!(asize % (cfg.groupwidth * unit), 0);
    assert!(cfg.asize_to_psize(asize) >= psize);
    // A block starts where an allocation of the vdev can: on a row of
    // its group.
    let offset = offset - offset % (cfg.groupwidth * unit);
    let rows = cfg.map(offset, psize, ashift);
    assert!((1..=2).contains(&rows.len()));
    let mut data_bytes = 0;
    for row in &rows {
        assert_eq!(row.cols.len() as u64, cfg.groupwidth);
        let mut on = vec![false; children as usize];
        for col in &row.cols {
            assert!(col.devidx < children, "{row:?}");
            assert!(
                !std::mem::replace(&mut on[col.devidx as usize], true),
                "one child twice: {row:?}"
            );
            assert_eq!(col.size % unit, 0);
        }
        data_bytes += row.data().iter().map(|c| c.size).sum::<u64>();
    }
    assert_eq!(data_bytes, psize, "{rows:?}");

    for index in 0..children {
        assert!(cfg.permute(offset >> ashift, index) < children);
    }
    match cfg.spare_child(u64::from(*sp), offset) {
        Some(child) => assert!(u64::from(*sp) < nspares && child < children),
        None => assert!(u64::from(*sp) >= nspares),
    }
    let _ = draid::spare_id_from_name(&String::from_utf8_lossy(data));
});
