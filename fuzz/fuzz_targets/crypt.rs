//! The keys of an encrypted dataset and the blocks under them: a
//! wrapped key of any length under any suite, key material as text, and
//! a block of any type decrypted with keys of the suite's length.
//!
//! No input here is authentic — a fuzzer does not forge a GCM tag — so
//! what is exercised is everything before the tag is checked: lengths
//! taken from the pool, the block cut into what is encrypted and what is
//! only authenticated (a dnode block's bonus buffers, an object set's
//! header, an intent-log block's records), and the refusal itself.
#![no_main]

use libfuzzer_sys::fuzz_target;
use zfs_ondisk::blkptr::{self, BlkPtr};
use zfs_ondisk::Endian;
use zfs_read::crypt::{self, DatasetKeys, KeyMaterial};
use zfs_read::dsl::Encryption;

fuzz_target!(|data: &[u8]| {
    let [suite, version, lens, format, rest @ ..] = data else {
        return;
    };
    let suite = u64::from(*suite % 12);
    let take = |from: &mut &[u8], n: usize| -> Vec<u8> {
        let n = n.min(from.len());
        let (head, tail) = from.split_at(n);
        *from = tail;
        head.to_vec()
    };
    let mut rest = rest;
    let word = |b: &[u8]| b.iter().take(8).fold(0u64, |a, x| (a << 8) | u64::from(*x));

    // What a dataset's key object holds, each length as the input says.
    let iv = take(
        &mut rest,
        if lens & 1 == 0 {
            12
        } else {
            usize::from(lens >> 4)
        },
    );
    let mac = take(
        &mut rest,
        if lens & 2 == 0 {
            16
        } else {
            usize::from(lens >> 3)
        },
    );
    let master = take(
        &mut rest,
        if lens & 4 == 0 {
            32
        } else {
            usize::from(*lens)
        },
    );
    let hmac = take(
        &mut rest,
        if lens & 8 == 0 {
            64
        } else {
            usize::from(*lens) / 2
        },
    );
    let wkey: [u8; crypt::WRAPPING_KEY_LEN] =
        std::array::from_fn(|i| master.get(i).copied().unwrap_or(7) ^ 0x5c);
    let enc = Encryption {
        crypto_key_obj: 1,
        suite,
        key_guid: word(&mac),
        key_version: u64::from(*version % 3),
        root_ddobj: 2,
        keyformat: Some(u64::from(*format % 5)),
        keylocation: None,
        // Few iterations: the derivation is the pool's to make long, and
        // nothing here is about how long.
        pbkdf2_iters: Some(u64::from(*format >> 5)),
        pbkdf2_salt: Some(word(&iv)),
        iv,
        mac,
        wrapped_master_key: master.clone(),
        wrapped_hmac_key: hmac.clone(),
    };
    let _ = (
        enc.suite_name(),
        enc.keyformat_name(),
        crypt::suite_key_len(suite),
    );
    let _ = crypt::unwrap_keys(&enc, &wkey);
    let text = String::from_utf8_lossy(&master).into_owned();
    for material in [
        KeyMaterial::Raw(wkey.to_vec()),
        KeyMaterial::Hex(text.clone()),
        KeyMaterial::Hex("5c".repeat(32)),
        KeyMaterial::Passphrase(text),
    ] {
        let _ = material.keyformat();
        if let Ok(w) = crypt::wrapping_key(&material, &enc) {
            let _ = crypt::unwrap_keys(&enc, &w);
        }
    }

    // Keys of the suite's own length, and a block under any pointer.
    let Some(len) = crypt::suite_key_len(suite) else {
        return;
    };
    let keys = DatasetKeys {
        suite,
        key_guid: 1,
        version: u64::from(*version % 3),
        master: (0..len)
            .map(|i| master.get(i).copied().unwrap_or(0x11))
            .collect(),
        hmac: (0..crypt::HMAC_KEY_LEN)
            .map(|i| hmac.get(i).copied().unwrap_or(0x22))
            .collect(),
    };
    let _ = format!("{keys:?}");
    let pointer = take(&mut rest, blkptr::SIZE);
    for endian in [Endian::Little, Endian::Big] {
        let Ok(bp) = BlkPtr::parse(&pointer, endian) else {
            continue;
        };
        if let Some((salt, _, _)) = crypt::block_params(&bp) {
            let _ = crypt::derive_block_key(&keys, &salt);
        }
        let _ = crypt::decrypt_block(&keys, &bp, rest);
    }
});
