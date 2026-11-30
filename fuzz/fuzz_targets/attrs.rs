//! What hangs off a parsed header and the existing targets stop short
//! of: system attributes placed by a layout, directory entries, the
//! attribute registry, a ZAP's pointer table and the values of its
//! entries, embedded checksums, block pointers taken apart, and the
//! zero-point search told where its slot was found.
#![no_main]

use libfuzzer_sys::fuzz_target;
use zfs_ondisk::blkptr::{self, BlkPtr, Checksum};
use zfs_ondisk::{checksum, zap, zeropoint, zpl, Endian};

fuzz_target!(|data: &[u8]| {
    let word = |at: usize| -> u64 {
        data.get(at..at + 8)
            .map_or(0, |b| u64::from_le_bytes(b.try_into().unwrap_or([0; 8])))
    };
    for endian in [Endian::Little, Endian::Big] {
        // A system-attribute buffer, laid out by a layout made of the
        // input's own bytes, with lengths from a registry made of them.
        if let Ok(header) = zpl::parse_sa_header(data, endian) {
            let layout: Vec<u16> = data
                .iter()
                .rev()
                .take(24)
                .map(|b| u16::from(*b % 32))
                .collect();
            let lengths = |num: u16| -> Option<u16> {
                data.get(usize::from(num)).map(|b| u16::from(*b % 5) * 8)
            };
            for (_, value) in zpl::place_attrs(data, &header, &layout, &lengths, endian) {
                let _ = zpl::attr_u64(&value, endian);
                let _ = zpl::Time::from_attr(&value, endian);
            }
        }
        let _ = zpl::sa_endian(data);
        let _ = zpl::dirent(word(0));
        let _ = zpl::registered_attr(word(8));

        // A ZAP block of any kind, and everything an entry can be asked.
        let _ = zap::block_type(data, endian);
        let _ = zap::embedded_ptrtbl(data, endian);
        let _ = zap::ptrtbl_block(data, endian);
        if let Ok(entries) = zap::parse_micro(data, endian) {
            for e in &entries {
                let _ = (e.value.as_u64(), e.value.as_str(), e.name_is_text());
            }
        }
        if let Ok(leaf) = zap::parse_leaf(data, endian) {
            let _ = format!("{leaf:?}");
        }

        // A block pointer taken apart, and the block it would name held
        // against the bytes that follow it.
        if let Ok(bp) = BlkPtr::parse(data, endian) {
            let _ = (
                bp.is_hole(),
                bp.uses_crypt(),
                bp.is_encrypted(),
                bp.crypt_params(),
            );
            let _ = (
                bp.physical_birth_or_logical(),
                bp.dvas().count(),
                bp.embedded_payload(),
                bp.raw(),
            );
            let body = data.get(blkptr::SIZE..).unwrap_or(&[]);
            let expected = [word(96), word(104), word(112), word(120)];
            for kind in [
                Checksum::Fletcher2,
                Checksum::Fletcher4,
                Checksum::Sha256,
                Checksum::Sha512,
                Checksum::Skein,
                Checksum::Edonr,
                Checksum::Blake3,
                Checksum::Off,
            ] {
                let _ = checksum::verify_block(
                    kind,
                    body,
                    endian,
                    &expected,
                    None,
                    data.len() % 2 == 0,
                );
                let _ = checksum::compute(kind, body, endian);
            }
        }
        let _ = blkptr::logical_birth(data, endian);
    }
    let _ = blkptr::gang_nblkptrs(data.len());

    // Embedded checksums: of what the input is, and of the input sealed.
    let _ = checksum::verify_label(data, word(0));
    let _ = checksum::verify_gang_header(data, word(0), word(8), word(16));
    let _ = checksum::verify_gang_header_crypt(data, word(0), word(8), word(16));
    if data.len() >= 64 {
        let mut sealed = data.to_vec();
        checksum::seal_label(&mut sealed, word(0));
        assert!(
            matches!(
                checksum::verify_label(&sealed, word(0)),
                checksum::ChecksumStatus::Ok
            ),
            "a label sealed does not verify"
        );
    }

    // An uberblock slot found at any place of a member of any size.
    let (physical, psize) = (word(0) >> 16, word(8) >> 16);
    for size in [None, Some(psize)] {
        let _ = zeropoint::confirm_slot_thorough(data, physical, size);
        let _ = zeropoint::confirm_against_base(data, physical, word(16) >> 16, size);
        let _ = zeropoint::slot_offsets(word(24), 10 + (word(32) % 4) as u32, size);
    }
});
