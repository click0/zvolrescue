//! What a volume holds, told from its first megabytes: every
//! superblock `zvolreport` and `zvolcarve` recognise (ext, swap, XFS,
//! btrfs, NTFS, FAT32, UFS2, LUKS, a GPT, a ZFS label), read from bytes
//! that are none of them, or one of them with any field it has.
//!
//! The input is the front of the volume; what lies past it does not
//! read, as past the end of a short volume.
#![no_main]

use libfuzzer_sys::fuzz_target;
use zfs_ondisk::signature;

fuzz_target!(|data: &[u8]| {
    let whole = |at: u64, len: usize| -> Option<Vec<u8>> {
        let at = usize::try_from(at).ok()?;
        data.get(at..at.checked_add(len)?).map(<[u8]>::to_vec)
    };
    for found in signature::identify(&whole) {
        let _ = format!("{found:?}");
    }
    // The same bytes as a superblock wherever one is looked for: the
    // first byte says how far in the input begins.
    let Some((&skip, rest)) = data.split_first() else {
        return;
    };
    let base = u64::from(skip) * 512;
    let shifted = |at: u64, len: usize| -> Option<Vec<u8>> {
        let at = usize::try_from(at.checked_sub(base)?).ok()?;
        rest.get(at..at.checked_add(len)?).map(<[u8]>::to_vec)
    };
    for found in signature::identify(&shifted) {
        let _ = format!("{found:?}");
    }
});
