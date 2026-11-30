//! RAIDZ arithmetic on any geometry a label can name: where the columns
//! of a block lie, and that parity made from them gives back any columns
//! taken away, up to as many as there are parities.
//!
//! The first bytes choose the geometry, the block and what is lost; the
//! rest is the block's content, repeated to its length. A layout that
//! breaks its own rules, or a reconstruction that is refused or returns
//! other bytes, is a panic here.
#![no_main]

use libfuzzer_sys::fuzz_target;
use zfs_ondisk::raidz;

fuzz_target!(|data: &[u8]| {
    let [a, b, c, d, o0, o1, o2, o3, lost, picks @ ..] = data else {
        return;
    };
    let nparity = 1 + u64::from(*a % 3);
    let dcols = nparity + 1 + u64::from(*b % 14);
    let ashift = 9 + u32::from(*c % 5);
    let unit = 1u64 << ashift;
    let psize = (1 + u64::from(*d % 96)) * unit;
    let offset = u64::from(u32::from_le_bytes([*o0, *o1, *o2, *o3])) * unit;

    let m = raidz::map(offset, psize, ashift, dcols, nparity);
    assert_eq!(m.nparity as u64, nparity);
    assert_eq!(m.data().iter().map(|c| c.size).sum::<u64>(), psize, "{m:?}");
    assert!(
        m.parity().iter().all(|p| p.size == m.data()[0].size),
        "{m:?}"
    );
    assert!(
        m.asize >= m.cols.iter().map(|c| c.size).sum::<u64>(),
        "{m:?}"
    );
    assert_eq!(m.asize % ((nparity + 1) * unit), 0, "{m:?}");
    let mut on = vec![false; dcols as usize];
    for col in &m.cols[..m.acols] {
        assert!(
            !std::mem::replace(&mut on[col.devidx as usize], true),
            "one child twice: {m:?}"
        );
        assert_eq!(col.offset % unit, 0);
        assert_eq!(col.size % unit, 0);
    }

    // The block, cut into its data columns.
    let mut fill = picks.iter().copied().chain(std::iter::repeat(0x5a)).cycle();
    let original: Vec<Vec<u8>> = m
        .data()
        .iter()
        .map(|c| (0..c.size).map(|_| fill.next().unwrap_or(0)).collect())
        .collect();
    let parity = raidz::generate_parity(&original, nparity as usize);
    assert_eq!(parity.len(), nparity as usize);

    // Take away up to `nparity` columns, parity or data, and ask for
    // the data back.
    let total = nparity as usize + original.len();
    let want = usize::from(*lost) % (nparity as usize + 1);
    let mut gone: Vec<usize> = Vec::new();
    for p in picks.iter().take(8) {
        let i = usize::from(*p) % total;
        if gone.len() < want && !gone.contains(&i) {
            gone.push(i);
        }
    }
    let mut damaged = original.clone();
    let mut kept: Vec<Option<Vec<u8>>> = parity.into_iter().map(Some).collect();
    let mut missing = Vec::new();
    for i in &gone {
        if *i < nparity as usize {
            kept[*i] = None;
        } else {
            let col = *i - nparity as usize;
            damaged[col].fill(0xa5);
            missing.push(col);
        }
    }
    missing.sort_unstable();
    raidz::reconstruct(&mut damaged, &kept, &missing).unwrap_or_else(|e| {
        panic!(
            "{nparity} parities, {} data columns, lost {gone:?}: {e:?}",
            original.len()
        )
    });
    assert!(
        damaged == original,
        "{nparity} parities, lost {gone:?}: other bytes came back"
    );
});
