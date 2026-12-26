//! Seeds for the fuzz targets (fuzz/): one well-formed instance of each
//! structure, built with the same encoders the unit tests use, so that
//! the fuzzer starts from something the parser accepts rather than from
//! noise it rejects in the first byte.
//!
//!     cargo run -p zfs-ondisk --example fuzz-seeds -- fuzz/seeds
//!
//! The output is committed; regenerate it when an encoder changes.

use std::fs;
use std::path::Path;

use zfs_ondisk::blkptr::encode::Builder;
use zfs_ondisk::dmu::encode::DnodeSpec;
use zfs_ondisk::nvlist::encode::{list, pack};
use zfs_ondisk::nvlist::Value;
use zfs_ondisk::{dmu, dsl, uberblock, zap};

fn put(dir: &Path, target: &str, name: &str, bytes: &[u8]) {
    let d = dir.join(target);
    fs::create_dir_all(&d).unwrap();
    fs::write(d.join(name), bytes).unwrap();
}

fn main() {
    let out = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "fuzz/seeds".into());
    let out = Path::new(&out);

    // A label's configuration: the shape `scan` reads on every member.
    let leaf = |id: u64, path: &str| {
        list(vec![
            ("type", Value::String("disk".into())),
            ("id", Value::Uint64(id)),
            ("guid", Value::Uint64(0x1234_5678_0000 + id)),
            ("path", Value::String(path.into())),
        ])
    };
    let tree = list(vec![
        ("type", Value::String("mirror".into())),
        ("id", Value::Uint64(0)),
        ("guid", Value::Uint64(0xfeed_face)),
        ("ashift", Value::Uint64(12)),
        ("asize", Value::Uint64(1 << 30)),
        (
            "children",
            Value::ListArray(vec![leaf(0, "/dev/gpt/a"), leaf(1, "/dev/gpt/b")]),
        ),
    ]);
    let config = list(vec![
        ("version", Value::Uint64(5000)),
        ("name", Value::String("tank".into())),
        ("state", Value::Uint64(0)),
        ("txg", Value::Uint64(4816229)),
        ("pool_guid", Value::Uint64(0xdead_beef)),
        ("top_guid", Value::Uint64(0xfeed_face)),
        ("guid", Value::Uint64(0x1234_5678_0000)),
        ("vdev_children", Value::Uint64(1)),
        ("vdev_tree", Value::List(tree)),
        (
            "features_for_read",
            Value::List(list(vec![("com.delphix:hole_birth", Value::Boolean)])),
        ),
    ]);
    put(out, "nvlist", "label-config", &pack(&config));

    // A block pointer with two DVAs, and one embedded.
    let bp = Builder::new()
        .dva(0, 0, 0x4000, 0x2000, false)
        .dva(1, 0, 0x8000, 0x2000, false)
        .sizes(0x4000, 0x2000)
        .props(15, 7, dmu::ot::OBJSET, 0)
        .births(3, 3, 1)
        .cksum([1, 2, 3, 4]);
    put(
        out,
        "blkptr",
        "two-dvas",
        &bp.0
            .iter()
            .flat_map(|w| w.to_le_bytes())
            .collect::<Vec<_>>(),
    );
    let emb = Builder::new().embedded(b"hello, embedded", 15, 2, dmu::ot::PLAIN_FILE_CONTENTS);
    put(
        out,
        "blkptr",
        "embedded",
        &emb.0
            .iter()
            .flat_map(|w| w.to_le_bytes())
            .collect::<Vec<_>>(),
    );

    // A dnode with one block pointer and a bonus, and an objset header.
    let spec = DnodeSpec {
        object_type: dmu::ot::PLAIN_FILE_CONTENTS,
        indblkshift: 17,
        nlevels: 1,
        datablksz: 0x20000,
        maxblkid: 0,
        blkptrs: vec![bp
            .0
            .iter()
            .flat_map(|w| w.to_le_bytes())
            .collect::<Vec<_>>()
            .try_into()
            .unwrap()],
        bonus_type: 17, // DMU_OT_ZNODE
        bonus: vec![0u8; 64],
        ..Default::default()
    };
    let dnode = spec.build();
    put(out, "dnode", "plain-file", &dnode);
    put(out, "dnode", "objset", &dmu::encode::objset(&dnode, 1));

    // A microzap, a fat ZAP header and a leaf.
    put(
        out,
        "zap",
        "micro",
        &zap::encode::micro(512, &[("root_dataset", 2), ("config", 1)]),
    );
    put(
        out,
        "zap",
        "fat-header",
        &zap::encode::fat_header(4096, 1, 2),
    );
    put(
        out,
        "zap",
        "leaf",
        &zap::encode::leaf(
            4096,
            &[
                ("a", 8, 1u64.to_le_bytes().to_vec()),
                ("bb", 1, b"x".to_vec()),
            ],
        ),
    );

    // An uberblock slot: magic, version, txg, guid sum, timestamp, root bp.
    let mut ub = vec![0u8; 1024];
    ub[..8].copy_from_slice(&uberblock::MAGIC.to_le_bytes());
    ub[8..16].copy_from_slice(&5000u64.to_le_bytes());
    ub[16..24].copy_from_slice(&4816229u64.to_le_bytes());
    ub[24..32].copy_from_slice(&0xdead_beefu64.to_le_bytes());
    ub[32..40].copy_from_slice(&1_700_000_000u64.to_le_bytes());
    for (i, w) in bp.0.iter().enumerate() {
        ub[40 + i * 8..48 + i * 8].copy_from_slice(&w.to_le_bytes());
    }
    put(out, "uberblock", "slot", &ub);

    // Bonus buffers.
    put(
        out,
        "bonus",
        "dsl-dir",
        &dsl::encode::dsl_dir(&dsl::DslDirPhys::default()),
    );
    put(out, "bonus", "znode", &vec![0u8; 264]);

    // Compressed blocks: lz4 (15) in ZFS's framing — a big-endian
    // length, then the block — and zle (14): one byte above 64 is that
    // many minus 64 zeros.
    let plain = b"abababababababababababababababab".repeat(4);
    let block = lz4_flex::block::compress(&plain);
    let mut lz4 = vec![15, plain.len() as u8, (plain.len() >> 8) as u8, 0];
    lz4.extend_from_slice(&(block.len() as u32).to_be_bytes());
    lz4.extend_from_slice(&block);
    put(out, "compress", "lz4", &lz4);
    let zle = vec![14, 66, 0, 0, 0x81];
    put(out, "compress", "zle", &zle);

    // A GPT header alone, and a GEOM label sector.
    let mut gpt = vec![0u8; 512];
    gpt[..8].copy_from_slice(b"EFI PART");
    gpt[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
    gpt[12..16].copy_from_slice(&92u32.to_le_bytes());
    gpt[24..32].copy_from_slice(&1u64.to_le_bytes());
    gpt[72..80].copy_from_slice(&2u64.to_le_bytes());
    gpt[80..84].copy_from_slice(&128u32.to_le_bytes());
    gpt[84..88].copy_from_slice(&128u32.to_le_bytes());
    put(out, "part", "gpt-header", &gpt);
    let mut glabel = vec![0u8; 512];
    glabel[..12].copy_from_slice(b"GEOM::LABEL\0");
    glabel[16..20].copy_from_slice(&2u32.to_le_bytes());
    glabel[20..24].copy_from_slice(b"tank");
    glabel[36..44].copy_from_slice(&((64u64 << 20) + 512).to_le_bytes());
    put(out, "part", "glabel", &glabel);

    // RAIDZ and dRAID arithmetic: a geometry, a block, what is lost.
    // raidz2 of six at ashift 12, eight sectors, two columns gone.
    put(
        out,
        "raidz",
        "raidz2-two-lost",
        &[1, 3, 3, 7, 0x10, 0, 0, 0, 2, 2, 5, b'z', b'f', b's'],
    );
    // raidz1 of three past the first megabyte, where parity and the
    // first data column change places.
    put(
        out,
        "raidz",
        "raidz1-swapped",
        &[0, 1, 0, 2, 0x00, 0x08, 0, 0, 1, 1, 9, 9],
    );
    // draid1:8d:10c:1s, one group; and draid2:4d:11c:2s of three.
    put(
        out,
        "draid",
        "8d-10c-1s",
        &[8, 1, 1, 10, 1, 3, 4, 0, 0, 0, 0, 0],
    );
    put(
        out,
        "draid",
        "4d-11c-2s",
        &[4, 2, 2, 11, 3, 0, 40, 9, 9, 0, 0, 1],
    );

    // The front of a volume with an ext superblock, as the sample
    // volume of the fixtures has: the magic, 4 KiB blocks, 8192 of them.
    let mut ext = vec![0u8; 2048];
    ext[1024 + 0x38..1024 + 0x3a].copy_from_slice(&0xef53u16.to_le_bytes());
    ext[1024 + 0x18..1024 + 0x1c].copy_from_slice(&2u32.to_le_bytes());
    ext[1024 + 0x04..1024 + 0x08].copy_from_slice(&8192u32.to_le_bytes());
    ext[1024 + 0x78..1024 + 0x7f].copy_from_slice(b"fixture");
    put(out, "signature", "ext", &ext);
    let mut ntfs = vec![0u8; 512];
    ntfs[3..11].copy_from_slice(b"NTFS    ");
    ntfs[11..13].copy_from_slice(&512u16.to_le_bytes());
    ntfs[13] = 8;
    ntfs[0x28..0x30].copy_from_slice(&(1u64 << 21).to_le_bytes());
    put(out, "signature", "ntfs", &ntfs);
    let mut xfs = vec![0u8; 512];
    xfs[0..4].copy_from_slice(b"XFSB");
    xfs[4..8].copy_from_slice(&4096u32.to_be_bytes());
    xfs[8..16].copy_from_slice(&(1u64 << 18).to_be_bytes());
    put(out, "signature", "xfs", &xfs);

    // Steps of a range set: add, add beside it, take the middle out.
    put(
        out,
        "ranges",
        "add-add-remove",
        &[0, 16, 0, 32, 0, 48, 0, 16, 1, 24, 0, 8, 0, 0, 1, 95],
    );

    // What `attrs` takes apart is what the other targets parse: the
    // same block pointer, the same ZAP blocks, the same uberblock.
    let bp_seed: Vec<u8> = bp.0.iter().flat_map(|w| w.to_le_bytes()).collect();
    put(out, "attrs", "blkptr", &bp_seed);
    put(
        out,
        "attrs",
        "micro",
        &zap::encode::micro(512, &[("a", 1), ("bb", 2)]),
    );
    put(out, "attrs", "uberblock", &ub);

    // The pool target: the first byte is the pool, and nothing after it
    // is the pool as built. One with a change, to show the shape: site
    // 0, offset 0x10, store two bytes.
    for n in 0..15u8 {
        put(out, "pool", &format!("pool-{n}"), &[n]);
    }
    put(
        out,
        "pool",
        "pool-0-one-change",
        &[0, 0, 0, 0x10, 0, 0x10, 0xff, 0xff],
    );

    // One block of an intent log (`zil`): the first byte says how the
    // block is made of the rest — its byte order, its size, whether it
    // is sealed — the second its place in the chain, and what follows
    // is its records: each a header of four words (kind, length,
    // transaction group, sequence) and a body.
    let record = |kind: u64, txg: u64, seq: u64, body: &[u64], big: bool| -> Vec<u8> {
        [kind, 32 + 8 * body.len() as u64, txg, seq]
            .iter()
            .chain(body)
            .flat_map(|w| {
                if big {
                    w.to_be_bytes()
                } else {
                    w.to_le_bytes()
                }
            })
            .collect()
    };
    let seed = |flags: u8, seq: u8, records: &[Vec<u8>]| -> Vec<u8> {
        let mut v = vec![flags, seq];
        v.extend(records.iter().flatten());
        v
    };
    const WRITE: u64 = 9;
    const TRUNCATE: u64 = 10;
    let write = record(WRITE, 11, 1, &[8, 0, 4096, 0], false);
    put(
        out,
        "zil",
        "one-write",
        &seed(0, 1, std::slice::from_ref(&write)),
    );
    put(
        out,
        "zil",
        "three-kinds",
        &seed(
            0,
            1,
            &[
                write.clone(),
                record(TRUNCATE, 11, 2, &[8, 8192, 4096], false),
                // A create by a name matched without regard to case.
                record(1 | 1 << 63, 12, 3, &[1, 9, 0o100644, 0, 0, 0], false),
            ],
        ),
    );
    put(
        out,
        "zil",
        "big-endian",
        &seed(1, 1, &[record(WRITE, 11, 1, &[8, 0, 4096, 0], true)]),
    );
    // Four times the least size, and said to be used to its end.
    put(
        out,
        "zil",
        "four-blocks-used",
        &seed(0x40 | 3 << 3, 2, &[write]),
    );
    // Over the whole block, its header too: two bytes of its padding.
    put(out, "zil", "whole-block", &[4, 1, 0, 0]);
    put(out, "zil", "header-only", &[0, 9]);

    // The text a run is given, the first byte saying which: a ddrescue
    // map (0), a layout by hand whose members are named m0… (1), a time
    // (2), a list of digests (3), a name to print (4).
    put(
        out,
        "text",
        "mapfile",
        b"\x00# Mapfile. Created by GNU ddrescue version 1.27\n# current_pos  current_status  current_pass\n0x00100000     +               1\n#      pos        size  status\n0x00000000  0x00100000  +\n0x00100000  0x00001000  -\n0x00101000  0x03EFF000  +\n",
    );
    put(
        out,
        "text",
        "hints-raidz",
        b"\x01{\"name\": \"tank\", \"ashift\": 12, \"tops\": [{\"kind\": \"raidz\", \"nparity\": 1, \"members\": [\"m0\", null, {\"path\": \"m2\", \"base\": 4096}]}]}",
    );
    put(
        out,
        "text",
        "hints-draid-and-mirror",
        b"\x01{\"guid\": \"0x4242\", \"tops\": [{\"kind\": \"draid\", \"ashift\": 9, \"nparity\": 1, \"draid_ndata\": 2, \"draid_nspares\": 1, \"draid_ngroups\": 1, \"members\": [\"m0\", \"m1\", \"m2\", \"m3\"]}, {\"kind\": \"mirror\", \"ashift\": 12, \"members\": [\"m4\", \"m5\"]}]}",
    );
    // A pool two vdevs were taken out of, each keeping its place, and
    // a vdev whose `ashift` is its own.
    put(
        out,
        "text",
        "hints-hole-and-indirect",
        b"\x01{\"name\": \"tank\", \"ashift\": 12, \"tops\": [{\"kind\": \"mirror\", \"members\": [\"m0\", \"m1\"]}, {\"kind\": \"hole\"}, {\"kind\": \"indirect\", \"comment\": \"removed\"}, {\"kind\": \"mirror\", \"ashift\": 9, \"members\": [\"m2\", \"m3\"]}]}",
    );
    // Vdevs that nest: a raidz with a slot a spare stands in and one
    // being replaced, and a mirror of two single devices.
    put(
        out,
        "text",
        "hints-spare-and-replacing",
        b"\x01{\"tops\": [{\"kind\": \"raidz\", \"ashift\": 12, \"nparity\": 2, \"children\": [{\"kind\": \"disk\", \"members\": [\"m0\"]}, {\"kind\": \"spare\", \"members\": [\"m1\", \"m2\"]}, {\"kind\": \"replacing\", \"members\": [null, \"m3\"]}, {\"kind\": \"file\", \"members\": [{\"path\": \"m4\", \"base\": 0}]}]}, {\"kind\": \"file\", \"ashift\": 9, \"members\": [\"m5\"]}]}",
    );
    put(out, "text", "time", b"\x022025-09-05T19:20:00Z");
    put(out, "text", "digests", b"\x03sha1,md5");
    put(out, "text", "name", b"\x04tank/vm/disk0\x1b[1A@before");

    // Objects made of the input's blocks: the first byte is the shape
    // (bits 0-2 the block size from 512 up, bit 3 two levels), the second
    // what the object is. A fat ZAP of a header and one leaf, 4 KiB
    // each; a microzap of one block; and a block of two dnodes.
    let fat = [
        vec![3u8, 0],
        zap::encode::fat_header(4096, 1, 2),
        zap::encode::leaf(
            4096,
            &[
                ("a", 8, 1u64.to_be_bytes().to_vec()),
                ("bb", 1, b"x".to_vec()),
            ],
        ),
    ]
    .concat();
    put(out, "objects", "fat-zap", &fat);
    put(
        out,
        "objects",
        "microzap",
        &[
            vec![0u8, 0],
            zap::encode::micro(512, &[("a", 1), ("bb", 2)]),
        ]
        .concat(),
    );
    put(
        out,
        "objects",
        "two-dnodes",
        &[vec![1u8, 1], dnode.clone(), dnode.clone()].concat(),
    );
    put(
        out,
        "objects",
        "fat-zap-two-levels",
        &[vec![3u8 | 8, 0], fat[2..].to_vec()].concat(),
    );

    // An encrypted dataset's key and one block: the suite (8 is
    // aes-256-gcm), the key's version, which lengths are the usual ones
    // (0: all), the key format; then IV, MAC, wrapped master key, wrapped
    // HMAC key, a block pointer, the block.
    let mut crypt = vec![8u8, 1, 0, 2];
    crypt.extend((0..12 + 16 + 32 + 64).map(|i| (i * 7) as u8));
    crypt.extend(bp.0.iter().flat_map(|w| w.to_le_bytes()));
    crypt.extend([0x5au8; 512]);
    put(out, "crypt", "aes-256-gcm", &crypt);
    crypt[0] = 4;
    put(out, "crypt", "aes-128-ccm", &crypt);

    // A seed the parser rejects is a seed wasted, so each is read back
    // by the parser its target calls before it is written.
    use zfs_ondisk::{compress, geom, nvlist, Endian};
    assert!(nvlist::parse_packed(&pack(&config)).is_ok(), "nvlist seed");
    let bp_bytes: Vec<u8> = bp.0.iter().flat_map(|w| w.to_le_bytes()).collect();
    assert!(
        zfs_ondisk::blkptr::BlkPtr::parse(&bp_bytes, Endian::Little).is_ok(),
        "blkptr seed"
    );
    assert!(
        dmu::DnodePhys::parse(&dnode, Endian::Little).is_ok(),
        "dnode seed"
    );
    assert!(
        dmu::ObjsetPhys::parse(&dmu::encode::objset(&dnode, 1), Endian::Little).is_ok(),
        "objset seed"
    );
    assert!(
        zap::parse_micro(&zap::encode::micro(512, &[("a", 1)]), Endian::Little).is_ok(),
        "microzap seed"
    );
    assert!(
        zap::parse_fat_header(&zap::encode::fat_header(4096, 1, 2), Endian::Little).is_ok(),
        "fat seed"
    );
    assert!(uberblock::Uberblock::parse(&ub).is_ok(), "uberblock seed");
    assert!(
        dsl::DslDirPhys::parse(
            &dsl::encode::dsl_dir(&dsl::DslDirPhys::default()),
            Endian::Little
        )
        .is_ok(),
        "dsl seed"
    );
    assert_eq!(
        compress::lz4(&lz4[4..], plain.len()).as_deref(),
        Ok(&plain[..]),
        "lz4 seed"
    );
    assert_eq!(
        compress::zle(&zle[4..], 66).map(|v| v.len()),
        Ok(66),
        "zle seed"
    );
    assert!(geom::parse(&glabel).is_some(), "glabel seed");
    use zfs_ondisk::signature;
    for (name, image) in [("ext", &ext), ("ntfs", &ntfs), ("xfs", &xfs)] {
        let read = |at: u64, len: usize| {
            image
                .get(at as usize..at as usize + len)
                .map(<[u8]>::to_vec)
        };
        assert!(!signature::identify(&read).is_empty(), "{name} seed");
    }
    assert!(
        zfs_ondisk::draid::Config::new(8, 1, 1, 10, 1).is_ok()
            && zfs_ondisk::draid::Config::new(4, 2, 2, 11, 3).is_ok(),
        "draid seeds"
    );
    eprintln!("seeds written to {} and read back", out.display());
}
