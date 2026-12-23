//! The command line, end to end, on fixture members written to disk.

use std::path::Path;
use std::process::Command;

use zfs_read::fixture::{
    zpl_members, zpl_members_damaged, zpl_members_with, zpl_spilled, Matching, Pool, Spill,
    ZplDamage,
};
use zvol_common::scratch::Scratch;

/// A directory for one test, removed when the test ends.
fn scratch(name: &str) -> Scratch {
    Scratch::new("zvolfiles-cli", name)
}

/// The fixture's two mirror members, written to `dir` under `names`.
fn members(dir: &Path, names: [&str; 2]) -> Vec<String> {
    let mut pool = Pool::mirror("tank", 0x5eed_0000_0000_0004, 12)
        .txgs(&[(4816228, 1757100000), (4816229, 1757100005)]);
    zpl_members(&mut pool, 64 * 1024 * 1024)
        .iter()
        .zip(names)
        .map(|(m, name)| {
            let p = dir.join(name);
            std::fs::write(&p, m).expect("write member");
            p.to_string_lossy().into_owned()
        })
        .collect()
}

fn run(args: &[&str]) -> (i32, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_zvolfiles"))
        .args(args)
        .output()
        .expect("run zvolfiles");
    (
        out.status.code().expect("exit code"),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// A filesystem of a pool no uberblock leads to is read at an
/// object-set header `zvolcarve roots` found (`--roots`, SPEC F-64):
/// the same files, and the run says what it read from. Without the
/// file there was no transaction group to read at.
#[test]
fn a_filesystem_is_read_at_a_header_found_where_no_uberblock_is_left() {
    use zfs_read::fixture::{roots_json, zero_uberblock_rings};
    let dir = scratch("roots");
    let mut pool = Pool::mirror("tank", 0x5eed_0000_0000_0004, 12)
        .txgs(&[(4816228, 1757100000), (4816229, 1757100005)]);
    let mut images = zpl_members(&mut pool, 64 * 1024 * 1024);
    let m: Vec<String> = (0..2)
        .map(|i| {
            dir.join(format!("member{i}.img"))
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    let write = |images: &[Vec<u8>]| {
        for (p, img) in m.iter().zip(images) {
            std::fs::write(p, img).expect("write member");
        }
    };
    write(&images);
    let listed = |more: &[&str]| -> (i32, serde_json::Value, String) {
        let mut args = vec![
            "-f",
            "json",
            "list",
            "tank/fs",
            "-R",
            m[0].as_str(),
            m[1].as_str(),
        ];
        args.extend(more);
        let out = Command::new(env!("CARGO_BIN_EXE_zvolfiles"))
            .args(&args)
            .output()
            .expect("run zvolfiles");
        (
            out.status.code().expect("exit code"),
            serde_json::from_slice(&out.stdout).unwrap_or(serde_json::Value::Null),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };
    let (code, before, err) = listed(&[]);
    assert_eq!(code, 0, "{err}");

    for img in &mut images {
        zero_uberblock_rings(img);
    }
    write(&images);
    let (code, _, err) = listed(&[]);
    assert_eq!(code, 3, "{err}");
    assert!(
        err.contains("no verified uberblock on these members"),
        "{err}"
    );

    let roots = dir.join("roots.json").to_string_lossy().into_owned();
    std::fs::write(&roots, roots_json(&images, &m)).unwrap();
    let (code, after, err) = listed(&["--roots", &roots]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(after["files"], before["files"], "{after}");
    assert_eq!(after["carved_root"]["member"], m[0].as_str(), "{after}");
    assert!(before.get("carved_root").is_none(), "{before}");
    assert!(
        err.contains("is read from the object-set header found at byte")
            && err.contains("not from an uberblock"),
        "{err}"
    );

    let out = dir.join("out").to_string_lossy().into_owned();
    let (code, err) = run(&[
        "-q", "extract", "tank/fs", "--roots", &roots, "-o", &out, &m[0], &m[1],
    ]);
    assert_eq!(code, 0, "{err}");
    assert!(dir.join("out/hello.txt").is_file());
    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.join("out/manifest.json")).unwrap()).unwrap();
    assert_eq!(manifest["carved_root"], after["carved_root"], "{manifest}");
}

/// What is already in the output directory is never written through: a
/// symbolic link to a member, or to a directory outside the tree, is
/// replaced and what it pointed at is untouched. A member lying there
/// under the name of a file in the dataset is refused (exit 5) rather
/// than truncated to that file. A second run over the same tree works.
#[test]
fn extract_never_writes_through_what_is_in_its_way() {
    let dir = scratch("in-the-way");
    let m = members(&dir, ["member0.img", "member1.img"]);
    let before = std::fs::read(&m[1]).unwrap();
    let out = dir.join("out");
    let outside = dir.join("outside");
    std::fs::create_dir_all(&out).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    std::os::unix::fs::symlink(&m[1], out.join("spilled.txt")).unwrap();
    std::os::unix::fs::symlink(&outside, out.join("sub")).unwrap();
    let o = out.to_string_lossy().into_owned();
    for _ in 0..2 {
        let (code, err) = run(&["-q", "extract", "tank/fs", &m[0], &m[1], "-o", &o]);
        assert_eq!(code, 0, "{err}");
    }
    assert_eq!(
        std::fs::read(&m[1]).unwrap(),
        before,
        "a member was written"
    );
    assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 0);

    // A member in the output directory, named like a file of the dataset.
    let named = dir.join("hello.txt");
    std::fs::copy(&m[1], &named).unwrap();
    let named = named.to_string_lossy().into_owned();
    let d = dir.to_string_lossy().into_owned();
    let (code, err) = run(&["-q", "extract", "tank/fs", &m[0], &named, "-o", &d]);
    assert_eq!(code, 5, "{err}");
    assert!(err.contains("refused"), "{err}");
    assert_eq!(
        std::fs::read(&named).unwrap(),
        before,
        "the member was written"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

/// `objects` writes into its directory by the same rules.
#[test]
fn objects_never_writes_through_what_is_in_its_way() {
    let dir = scratch("objects");
    let m = members(&dir, ["member0.img", "member1.img"]);
    let before = std::fs::read(&m[1]).unwrap();
    let out = dir.join("out");
    std::fs::create_dir_all(&out).unwrap();
    std::os::unix::fs::symlink(&m[1], out.join("objects.json")).unwrap();
    let o = out.to_string_lossy().into_owned();
    let (code, err) = run(&["-q", "objects", "tank/fs", &m[0], &m[1], "-o", &o]);
    assert!(code == 0 || code == 4, "{code}: {err}");
    assert_eq!(
        std::fs::read(&m[1]).unwrap(),
        before,
        "a member was written"
    );
    // The link is something there already: left as it is, and the index
    // goes under a name nothing has, as a second run's does.
    assert!(std::fs::symlink_metadata(out.join("objects.json"))
        .unwrap()
        .file_type()
        .is_symlink());
    let first: serde_json::Value =
        serde_json::from_slice(&std::fs::read(out.join("objects.1.json")).unwrap()).unwrap();
    assert!(first["objects"].as_array().is_some_and(|o| !o.is_empty()));
    let (code, err) = run(&["-q", "objects", "tank/fs", &m[0], &m[1], "-o", &o]);
    assert!(code == 0 || code == 4, "{code}: {err}");
    let again: serde_json::Value =
        serde_json::from_slice(&std::fs::read(out.join("objects.2.json")).unwrap()).unwrap();
    assert_eq!(again["objects"], first["objects"]);
    assert_eq!(
        std::fs::read(out.join("objects.1.json")).unwrap(),
        serde_json::to_vec_pretty(&first)
            .map(|mut v| {
                v.push(b'\n');
                v
            })
            .unwrap(),
        "the first run's index is as it wrote it"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

/// `objects` is for a dataset whose POSIX metadata is gone, and it used
/// to need that metadata: a master node that no longer verified made
/// `objects` exit 3 with every file object intact. It now writes them,
/// says what was lost, and `list` — which does need the tree — still
/// says it cannot.
#[test]
fn objects_does_not_need_the_master_node() {
    let dir = scratch("no-master");
    let m = members(&dir, ["member0.img", "member1.img"]);
    // The fixture's master-node ZAP block, on both members.
    for p in &m {
        let mut b = std::fs::read(p).unwrap();
        b[0x60_0040..0x60_0048].copy_from_slice(b"JUNKJUNK");
        std::fs::write(p, b).unwrap();
    }
    let (code, err) = run(&["-q", "list", "tank/fs", &m[0], &m[1]]);
    assert_eq!(code, 3, "{err}");
    let out = dir.join("objs");
    let o = out.to_string_lossy().into_owned();
    let (code, err) = run(&["-q", "objects", "tank/fs", &m[0], &m[1], "-o", &o]);
    assert_eq!(code, 4, "{err}");
    assert!(err.contains("master node"), "{err}");
    let index: serde_json::Value =
        serde_json::from_slice(&std::fs::read(out.join("objects.json")).unwrap()).unwrap();
    assert_eq!(
        index["written"],
        index["objects"].as_array().unwrap().len(),
        "{index}"
    );
    assert!(index["damaged"][0]
        .as_str()
        .unwrap()
        .contains("master node"));
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A transaction group at which the dataset tree does not read where
/// the dataset would be is passed over as one that did not read, with
/// the reason: it was "no dataset", as at the group where the dataset
/// truly is not, and a run that then read an older one ended 0.
#[test]
fn a_dataset_under_a_part_of_the_tree_that_did_not_read_is_not_absent() {
    use zfs_ondisk::label::LABEL_SIZE;
    use zfs_read::fixture::{lose_children_list, objset_reused_members, Pool};
    let dir = scratch("tree-unread");
    let mut pool = Pool::mirror("tank", 0x4242, 12).txgs(&[(100, 1), (200, 2), (300, 3)]);
    // The volume is destroyed at 300 and there at 200 and 100.
    let mut images = objset_reused_members(&mut pool, 64 * LABEL_SIZE).members;
    assert!(lose_children_list(&mut images, 200, "tank/vm") > 0);
    let m: Vec<String> = images
        .iter()
        .enumerate()
        .map(|(i, img)| {
            let p = dir.join(format!("member{i}.img"));
            std::fs::write(&p, img).unwrap();
            p.to_string_lossy().into_owned()
        })
        .collect();
    let (code, err) = run(&["list", "tank/vm/disk0", &m[0], &m[1]]);
    assert!(err.contains("txg 300: no dataset tank/vm/disk0"), "{err}");
    assert!(
        err.contains("txg 200: the dataset tree does not read where tank/vm/disk0 would be")
            && err.contains("tank/vm: children ZAP"),
        "{err}"
    );
    assert!(!err.contains("txg 200: no dataset"), "{err}");
    // At 100 it is there, and is a volume: the wrong command.
    assert_eq!(code, 1, "{err}");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A block of the dataset's dnodes that does not read loses every
/// object in it, and `objects` says which: it passed over each without a
/// word, "0 object(s)", exit 0 — with `--strict` too.
#[test]
fn objects_says_which_objects_a_lost_dnode_block_took() {
    let dir = scratch("lost-dnodes");
    let m = members_without(&dir, zfs_read::fixture::ZPL_BIG_DNODE_XATTR.as_bytes());
    let out = dir.join("objs");
    let o = out.to_string_lossy().into_owned();
    let (code, err) = run(&["-q", "objects", "tank/fs", &m[0], &m[1], "-o", &o]);
    assert_eq!(code, 4, "{err}");
    assert!(err.contains("dnode block 0 could not be read"), "{err}");
    let index: serde_json::Value =
        serde_json::from_slice(&std::fs::read(out.join("objects.json")).unwrap()).unwrap();
    assert_eq!(index["unread"][0]["first"], 0, "{index}");
    assert_eq!(index["unread"][0]["block"], 0, "{index}");
    let o2 = dir.join("objs2").to_string_lossy().into_owned();
    let (code, err) = run(&[
        "-q", "objects", "tank/fs", &m[0], &m[1], "-o", &o2, "--strict",
    ]);
    assert_eq!(code, 4, "{err}");
    assert!(err.contains("--strict"), "{err}");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Times come back as the dataset had them, a file of mostly holes takes
/// the space of its blocks only, and `--preserve` refuses what it does
/// not know rather than quietly turning the mode off.
#[test]
fn extract_puts_back_times_and_keeps_holes() {
    use std::os::unix::fs::MetadataExt;
    let dir = scratch("times-holes");
    let m = members(&dir, ["member0.img", "member1.img"]);
    let out = dir.join("out");
    let o = out.to_string_lossy().into_owned();
    let (code, err) = run(&["-q", "extract", "tank/fs", &m[0], &m[1], "-o", &o]);
    assert_eq!(code, 0, "{err}");
    let hello = std::fs::metadata(out.join("hello.txt")).unwrap();
    // The fixture's files were written at 2025-09-05T19:20:01Z.
    assert_eq!(hello.mtime(), 1_757_100_001);
    for e in std::fs::read_dir(&out).unwrap().flatten() {
        let md = e.metadata().unwrap();
        if md.is_file() {
            assert!(
                md.blocks() * 512 <= md.len().max(4096) + 4096,
                "{:?}",
                e.path()
            );
        }
    }
    let (code, err) = run(&[
        "-q",
        "extract",
        "tank/fs",
        &m[0],
        &m[1],
        "-o",
        &o,
        "--preserve",
        "bogus,owner",
    ]);
    assert_eq!(code, 1, "{err}");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// `list --path` naming a file lists that file, as `extract --path`
/// takes it; it was walked as a directory, "object is not a ZAP", exit 4.
#[test]
fn list_of_a_file_is_that_file() {
    let dir = scratch("list-file");
    let m = members(&dir, ["member0.img", "member1.img"]);
    let out = Command::new(env!("CARGO_BIN_EXE_zvolfiles"))
        .args([
            "-q",
            "-f",
            "json",
            "list",
            "tank/fs",
            &m[0],
            &m[1],
            "--path",
            "hello.txt",
        ])
        .output()
        .expect("run");
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let files = v["files"].as_array().unwrap();
    assert_eq!(files.len(), 1, "{v}");
    assert_eq!(files[0]["path"], "hello.txt");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A spill block that does not read loses what was kept there, not the
/// file: its contents are written, the error is on its record and the
/// run is partial (exit 4). `list --path` of it says the same; the whole
/// file was missing, and `list` said "object is not a ZAP".
#[test]
fn an_unreadable_spill_block_loses_its_attributes_not_the_file() {
    let dir = scratch("spill");
    let mut pool = Pool::mirror("tank", 0x5eed_0000_0000_0004, 12)
        .txgs(&[(4816228, 1757100000), (4816229, 1757100005)]);
    let m: Vec<String> = zpl_members_with(
        &mut pool,
        64 * 1024 * 1024,
        Matching::Exact,
        Spill::Unreadable,
    )
    .iter()
    .enumerate()
    .map(|(i, m)| {
        let p = dir.join(format!("member{i}.img"));
        std::fs::write(&p, m).expect("write member");
        p.to_string_lossy().into_owned()
    })
    .collect();
    let out = dir.join("out");
    let (code, err) = run(&[
        "-q",
        "extract",
        "tank/fs",
        &m[0],
        &m[1],
        "-o",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 4, "{err}");
    assert_eq!(
        std::fs::read(out.join("spilled.txt")).unwrap(),
        zpl_spilled()
    );
    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(out.join("manifest.json")).unwrap()).unwrap();
    let rec = manifest["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["path"] == "spilled.txt")
        .expect("its record");
    assert!(rec.get("error").is_none(), "{rec}");
    assert!(
        rec["xattr_errors"][0]
            .as_str()
            .is_some_and(|e| e.contains("spill block")),
        "{rec}"
    );
    let listed = Command::new(env!("CARGO_BIN_EXE_zvolfiles"))
        .args([
            "-q",
            "-f",
            "json",
            "list",
            "tank/fs",
            &m[0],
            &m[1],
            "--path",
            "spilled.txt",
        ])
        .output()
        .expect("run");
    assert_eq!(listed.status.code(), Some(4));
    let v: serde_json::Value = serde_json::from_slice(&listed.stdout).unwrap();
    let files = v["files"].as_array().unwrap();
    assert_eq!(files.len(), 1, "{v}");
    assert!(
        files[0]["xattr_errors"].to_string().contains("spill block"),
        "{v}"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A path is taken as the dataset spells it: `./sub` is `sub`, and the
/// directory it names is made with its own metadata (it was neither
/// recorded nor given its time). A path inside another one given is
/// written once, not refused as taken (exit 4), and one that is not
/// there says so, and that an older TXG may still have it.
#[test]
fn paths_are_taken_as_the_dataset_spells_them() {
    use std::os::unix::fs::MetadataExt;
    let dir = scratch("paths");
    let m = members(&dir, ["member0.img", "member1.img"]);
    let out = dir.join("out");
    let o = out.to_string_lossy().into_owned();
    let (code, err) = run(&[
        "-q",
        "extract",
        "tank/fs",
        &m[0],
        &m[1],
        "-o",
        &o,
        "--path",
        "./sub",
        "--path",
        "sub/deep.txt",
        "--path",
        "/hello.txt",
        "--path",
        "hello.txt",
    ]);
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("the same path as --path"), "{err}");
    assert_eq!(
        std::fs::read(out.join("sub/deep.txt")).unwrap(),
        zfs_read::fixture::zpl_deep()
    );
    assert_eq!(
        std::fs::metadata(out.join("sub")).unwrap().mtime(),
        1_757_100_001
    );
    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(out.join("manifest.json")).unwrap()).unwrap();
    let paths: Vec<&str> = manifest["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["path"].as_str().unwrap())
        .collect();
    assert_eq!(paths, ["sub", "sub/deep.txt", "hello.txt"], "{manifest}");
    assert_eq!(manifest["directories"], 1);
    let (code, err) = run(&[
        "-q", "extract", "tank/fs", &m[0], &m[1], "-o", &o, "--path", "nosuch",
    ]);
    assert_eq!(code, 3, "{err}");
    assert!(
        err.contains("no such file or directory at txg") && err.contains("older --txg"),
        "{err}"
    );
    // Nothing is made for a run with no path there, and a path that is
    // not there no longer stops the others: the output directory was
    // made empty, and the paths that were there were not written.
    let fresh = dir.join("fresh");
    let f = fresh.to_string_lossy().into_owned();
    let (code, err) = run(&[
        "-q", "extract", "tank/fs", &m[0], &m[1], "-o", &f, "--path", "nosuch",
    ]);
    assert_eq!(code, 3, "{err}");
    assert!(!fresh.exists(), "the output directory was made");
    let (code, err) = run(&[
        "-q",
        "extract",
        "tank/fs",
        &m[0],
        &m[1],
        "-o",
        &f,
        "--path",
        "nosuch",
        "--path",
        "hello.txt",
    ]);
    assert_eq!(code, 3, "{err}");
    assert_eq!(
        std::fs::read(fresh.join("hello.txt")).unwrap(),
        zfs_read::fixture::zpl_hello()
    );
    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(fresh.join("manifest.json")).unwrap()).unwrap();
    assert!(
        manifest["not_found"][0]
            .as_str()
            .unwrap()
            .contains("--path nosuch"),
        "{manifest}"
    );
    // A name under a file is said as that: it was "object is not a ZAP".
    let (code, err) = run(&[
        "-q",
        "list",
        "tank/fs",
        &m[0],
        &m[1],
        "--path",
        "hello.txt/x",
    ]);
    assert_eq!(code, 3, "{err}");
    assert!(err.contains("hello.txt is not a directory"), "{err}");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A filesystem destroyed after a pool checkpoint is whole at the
/// checkpoint, whose uberblock the MOS keeps when its transaction group
/// has left the rings. It was "in none of the transaction group(s)
/// read". The checkpoint is one more group: the dataset is looked for
/// there last, `--txg` reads it, and the run says where it read.
#[test]
fn a_dataset_destroyed_since_the_checkpoint_is_read_at_it() {
    use zfs_read::fixture::{build_sample_mos_variant, checkpoint_words, Alloc};
    let dir = scratch("checkpoint");
    let mut pool = Pool::mirror("tank", 0x5eed_0000_0000_0004, 12).txgs(&[(100, 1757100000)]);
    let mut members = zpl_members(&mut pool, 64 * 1024 * 1024);
    let then = pool.rootbp.expect("the MOS the filesystem is in");
    // The pool went on: a tree without tank/fs, past what the first
    // one wrote, that keeps the checkpoint; the ring holds it alone.
    let mut a = Alloc::new(0x200_0000);
    a.checkpoint = Some(checkpoint_words(100, 1757100000, &then));
    a.born = Some(200);
    let now = build_sample_mos_variant(&mut members, &mut a, false);
    pool.uberblocks = vec![(200, 1757100005)];
    pool.rootbp = Some(now);
    let m: Vec<String> = members
        .iter_mut()
        .enumerate()
        .map(|(i, img)| {
            pool.write_labels(i, img);
            let p = dir.join(format!("member{i}.img"));
            std::fs::write(&p, img).expect("write member");
            p.to_string_lossy().into_owned()
        })
        .collect();

    let (code, doc) = json_of(&["-f", "json", "list", "tank/fs", &m[0], &m[1]]);
    assert_eq!(code, 0, "{doc}");
    assert_eq!(
        (&doc["txg"], &doc["checkpoint_txg"]),
        (&100.into(), &100.into()),
        "{doc}"
    );
    assert_eq!(doc["passed_over"][0]["txg"], 200, "{doc}");
    assert_eq!(doc["passed_over"][0]["unread"], false, "{doc}");
    assert!(
        doc["files"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["path"] == "hello.txt"),
        "{doc}"
    );
    let (code, err) = run(&["list", "tank/fs", &m[0], &m[1]]);
    assert_eq!(code, 0, "{err}");
    assert!(
        err.contains("txg 200: no dataset tank/fs")
            && err.contains("txg 100 (2025-09-05T19:20:00Z) is the pool checkpoint"),
        "{err}"
    );
    // Asked for by number, it is that group.
    let (code, doc) = json_of(&[
        "-f", "json", "list", "tank/fs", &m[0], &m[1], "--txg", "100",
    ]);
    assert_eq!(code, 0, "{doc}");
    assert_eq!(doc["txg"], 100, "{doc}");
    assert!(doc.get("passed_over").is_none(), "{doc}");
}

/// Members whose first copy of `name`, on each, is flipped: the
/// directory block holding the name no longer verifies.
fn members_without(dir: &Path, name: &[u8]) -> Vec<String> {
    let m = members(dir, ["member0.img", "member1.img"]);
    for p in &m {
        let mut b = std::fs::read(p).unwrap();
        let at = b
            .windows(name.len())
            .position(|w| w == name)
            .expect("the name is on the member");
        b[at] ^= 0xff;
        std::fs::write(p, b).unwrap();
    }
    m
}

fn json_of(args: &[&str]) -> (i32, serde_json::Value) {
    let out = Command::new(env!("CARGO_BIN_EXE_zvolfiles"))
        .args(args)
        .output()
        .expect("run zvolfiles");
    (
        out.status.code().expect("exit code"),
        serde_json::from_slice(&out.stdout).expect("json on stdout"),
    )
}

/// A directory whose contents did not read is said on its own entry,
/// with its metadata: it was listed a second time, as `?` with no mode
/// or time, and counted as one more entry. The dataset's root, which
/// nothing lists, gets an entry of its own. `extract` writes the
/// directory, records why it is empty and counts it as not read whole,
/// not as a file that could not be written.
#[test]
fn a_directory_that_did_not_read_is_said_on_its_own_entry() {
    let dir = scratch("dir-unread");
    let m = members_without(&dir, b"deep.txt");
    let (code, v) = json_of(&[
        "-q",
        "-f",
        "json",
        "list",
        "--recursive",
        "tank/fs",
        &m[0],
        &m[1],
    ]);
    assert_eq!(code, 4, "{v}");
    let subs: Vec<&serde_json::Value> = v["files"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["path"] == "sub")
        .collect();
    assert_eq!(subs.len(), 1, "{v}");
    assert_eq!(
        (subs[0]["type"].as_str(), subs[0]["mode"].as_str()),
        (Some("d"), Some("0755"))
    );
    assert!(
        subs[0]["contents_errors"][0]
            .as_str()
            .unwrap()
            .starts_with("directory: "),
        "{v}"
    );
    let out = dir.join("out");
    let (code, v) = json_of(&[
        "-q",
        "-f",
        "json",
        "extract",
        "tank/fs",
        &m[0],
        &m[1],
        "-o",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 4, "{v}");
    assert_eq!(
        (
            v["failed"].as_u64(),
            v["incomplete"].as_u64(),
            v["directories"].as_u64()
        ),
        (Some(0), Some(1), Some(1)),
        "{v}"
    );
    let sub = v["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["path"] == "sub")
        .unwrap();
    assert!(
        sub.get("error").is_none() && sub["contents_errors"].is_array(),
        "{sub}"
    );
    assert!(out.join("sub").is_dir());
    // The summary counts what was written: the record of what did not
    // read was one more file.
    let text = Command::new(env!("CARGO_BIN_EXE_zvolfiles"))
        .args(["extract", "tank/fs", &m[0], &m[1], "-o"])
        .arg(dir.join("out2"))
        .output()
        .expect("run zvolfiles");
    let text = String::from_utf8_lossy(&text.stdout);
    assert!(text.contains(": 6 file(s), 1 directory ->"), "{text}");
    std::fs::remove_dir_all(&dir).unwrap();

    let dir = scratch("root-unread");
    let m = members_without(&dir, b"hello.txt");
    let (code, v) = json_of(&["-q", "-f", "json", "list", "tank/fs", &m[0], &m[1]]);
    assert_eq!(code, 4, "{v}");
    let files = v["files"].as_array().unwrap();
    assert_eq!(files.len(), 1, "{v}");
    assert_eq!(
        (files[0]["path"].as_str(), files[0]["type"].as_str()),
        (Some("."), Some("d"))
    );
    assert!(files[0]["contents_errors"].is_array(), "{v}");
    let out = dir.join("out");
    let (code, v) = json_of(&[
        "-q",
        "-f",
        "json",
        "extract",
        "tank/fs",
        &m[0],
        &m[1],
        "-o",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 4, "{v}");
    assert_eq!(
        (v["failed"].as_u64(), v["incomplete"].as_u64()),
        (Some(0), Some(1)),
        "{v}"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A second run into the same directory — `--path` for what the first
/// did not finish — keeps the first run's manifest, the one record of
/// what that run wrote.
#[test]
fn a_second_run_keeps_the_first_runs_manifest() {
    let dir = scratch("two-runs");
    let m = members(&dir, ["member0.img", "member1.img"]);
    let out = dir.join("out");
    let o = out.to_string_lossy().into_owned();
    let (code, err) = run(&["-q", "extract", "tank/fs", &m[0], &m[1], "-o", &o]);
    assert_eq!(code, 0, "{err}");
    let first = std::fs::read(out.join("manifest.json")).unwrap();
    let (code, err) = run(&[
        "-q",
        "extract",
        "tank/fs",
        &m[0],
        &m[1],
        "-o",
        &o,
        "--path",
        "hello.txt",
    ]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(std::fs::read(out.join("manifest.json")).unwrap(), first);
    let second: serde_json::Value =
        serde_json::from_slice(&std::fs::read(out.join("manifest.1.json")).unwrap()).unwrap();
    assert_eq!(second["files"].as_array().unwrap().len(), 1, "{second}");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A block that does not verify is a run of zeros the manifest names —
/// which block, which bytes, why — and `--strict` ends the run there
/// (exit 4), where it went on to the next file.
#[test]
fn zeroed_bytes_are_named_and_strict_stops() {
    let dir = scratch("strict");
    let m = members(&dir, ["member0.img", "member1.img"]);
    let deep = zfs_read::fixture::zpl_deep();
    for p in &m {
        let mut b = std::fs::read(p).unwrap();
        let at = b
            .windows(deep.len())
            .position(|w| w == deep.as_slice())
            .expect("deep.txt is on the member");
        b[at + 7] ^= 0xff;
        std::fs::write(p, b).unwrap();
    }
    let out = dir.join("out");
    let o = out.to_string_lossy().into_owned();
    let (code, err) = run(&["-q", "extract", "tank/fs", &m[0], &m[1], "-o", &o]);
    assert_eq!(code, 4, "{err}");
    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(out.join("manifest.json")).unwrap()).unwrap();
    let files = manifest["files"].as_array().unwrap();
    let deep_rec = files.iter().find(|f| f["path"] == "sub/deep.txt").unwrap();
    assert_eq!(deep_rec["errors"], 1, "{deep_rec}");
    let z = &deep_rec["zeroed"][0];
    assert_eq!(
        (z["block"].as_u64(), z["offset"].as_u64()),
        (Some(0), Some(0))
    );
    assert_eq!(z["length"], 4096);
    assert!(!z["reason"].as_str().unwrap().is_empty());

    let strict = dir.join("strict");
    let s = strict.to_string_lossy().into_owned();
    let (code, err) = run(&[
        "-q", "extract", "tank/fs", &m[0], &m[1], "-o", &s, "--strict",
    ]);
    assert_eq!(code, 4, "{err}");
    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(strict.join("manifest.json")).unwrap()).unwrap();
    assert!(
        manifest["stopped"]
            .as_str()
            .unwrap()
            .starts_with("sub/deep.txt: block 0"),
        "{manifest}"
    );
    let last = manifest["files"].as_array().unwrap().last().unwrap();
    assert_eq!(last["path"], "sub/deep.txt", "nothing after it: {manifest}");
    assert!(last["error"].as_str().unwrap().contains("--strict"));
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The second name of a file with bytes written as zeros has them too:
/// it is the same file, and its record said `errors 0`. `-v` names each
/// entry the summary counts.
#[test]
fn a_hard_link_to_a_damaged_file_is_as_damaged() {
    let dir = scratch("link-zeros");
    let m = members(&dir, ["member0.img", "member1.img"]);
    let hello = zfs_read::fixture::zpl_hello();
    for p in &m {
        let mut b = std::fs::read(p).unwrap();
        let at = b
            .windows(hello.len())
            .position(|w| w == hello.as_slice())
            .expect("hello.txt is on the member");
        b[at + 3] ^= 0xff;
        std::fs::write(p, b).unwrap();
    }
    let out = dir.join("out");
    let o = out.to_string_lossy().into_owned();
    let made = Command::new(env!("CARGO_BIN_EXE_zvolfiles"))
        .args(["-v", "extract", "tank/fs", &m[0], &m[1], "-o", &o])
        .output()
        .unwrap();
    assert_eq!(made.status.code(), Some(4));
    let first = manifest_record(&out, "hardlink.txt");
    let second = manifest_record(&out, "hello.txt");
    assert_eq!(second["hardlink_to"], "hardlink.txt", "{second}");
    assert_eq!(first["errors"], 1, "{first}");
    assert_eq!(second["errors"], 1, "{second}");
    assert_eq!(second["zeroed"], first["zeroed"]);
    let text = String::from_utf8_lossy(&made.stdout);
    assert!(
        text.contains("    hardlink.txt: 1 block(s) written as zeros")
            && text.contains("    hello.txt: 1 block(s) written as zeros"),
        "{text}"
    );
}

/// `--strict` stops at a directory whose metadata does not decode, as at
/// a file's block: it went on past it, to exit 4 at the end.
#[test]
fn strict_stops_at_what_is_not_a_files_block() {
    let dir = scratch("strict-dir");
    let m = damaged(&dir, ZplDamage::SubLayout);
    let out = dir.join("out");
    let (code, err) = run(&[
        "-q",
        "extract",
        "tank/fs",
        &m[0],
        &m[1],
        "-o",
        out.to_str().unwrap(),
        "--strict",
    ]);
    assert_eq!(code, 4, "{err}");
    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(out.join("manifest.json")).unwrap()).unwrap();
    assert!(
        manifest["stopped"]
            .as_str()
            .is_some_and(|s| s.starts_with("sub: ")),
        "{manifest}"
    );
    assert_eq!(
        manifest["files"].as_array().unwrap().last().unwrap()["path"],
        "sub",
        "nothing after it: {manifest}"
    );
}

/// Every file written is among the record's outputs, with the hash it
/// was written under, beside the manifest: the manifest alone was, and
/// `zvolreport verify` passed a tree whose files had been changed.
#[test]
fn the_evidence_record_lists_every_file_written() {
    let dir = scratch("record-files");
    let m = members(&dir, ["member0.img", "member1.img"]);
    let out = dir.join("out");
    let log = dir.join("ev.jsonl");
    let (code, err) = run(&[
        "-q",
        "--evidence-log",
        log.to_str().unwrap(),
        "extract",
        "tank/fs",
        &m[0],
        &m[1],
        "-o",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "{err}");
    let rec: serde_json::Value = serde_json::from_str(
        std::fs::read_to_string(&log)
            .unwrap()
            .lines()
            .next()
            .unwrap(),
    )
    .unwrap();
    let outputs: Vec<(String, String)> = rec["outputs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| {
            (
                o["path"].as_str().unwrap().to_string(),
                o["sha256"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    let hello = out.join("hello.txt").to_string_lossy().into_owned();
    let want = zvol_common::evidence::sha256_hex(&zfs_read::fixture::zpl_hello());
    assert!(outputs.contains(&(hello, want)), "{outputs:?}");
    // A link is written as a file holding its target, and listed so.
    let link = out.join("link").to_string_lossy().into_owned();
    assert!(outputs.iter().any(|(p, _)| *p == link), "{outputs:?}");
    assert!(
        outputs.iter().any(|(p, _)| p.ends_with("manifest.json")),
        "{outputs:?}"
    );
}

/// What a run read besides the members is on its record: an imager's
/// map, which `extract`, `list` and `objects` named nowhere (SPEC F-72).
/// A member and a copy of it are one disk given twice, and refused.
#[test]
fn a_map_is_on_the_record_and_a_disk_is_given_once() {
    let dir = scratch("record-map");
    let m = members(&dir, ["member0.img", "member1.img"]);
    let map = dir.join("m0.map");
    std::fs::write(&map, format!("0x0 +\n0x0 {:#x} +\n", 64u64 << 20)).unwrap();
    let map_arg = format!("{}={}", m[0], map.display());
    let log = dir.join("ev.jsonl");
    let out = dir.join("out").to_string_lossy().into_owned();
    let objs = dir.join("objs").to_string_lossy().into_owned();
    for args in [
        vec![
            "extract", "tank/fs", &m[0], &m[1], "--map", &map_arg, "-o", &out,
        ],
        vec!["list", "tank/fs", &m[0], &m[1], "--map", &map_arg],
        vec![
            "objects", "tank/fs", &m[0], &m[1], "--map", &map_arg, "-o", &objs,
        ],
    ] {
        let mut all = vec!["-q", "--evidence-log", log.to_str().unwrap()];
        all.extend_from_slice(&args);
        let (code, err) = run(&all);
        assert_eq!(code, 0, "{args:?}: {err}");
        let text = std::fs::read_to_string(&log).unwrap();
        let rec: serde_json::Value = serde_json::from_str(text.lines().last().unwrap()).unwrap();
        let inputs: Vec<&str> = rec["inputs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| i["path"].as_str().unwrap())
            .collect();
        assert!(
            inputs.contains(&map.to_str().unwrap()),
            "{}: {inputs:?}",
            args[0]
        );
    }

    let copy = dir.join("member0-copy.img");
    std::fs::copy(&m[0], &copy).unwrap();
    let (code, err) = run(&[
        "-q",
        "list",
        "tank/fs",
        &m[0],
        copy.to_str().unwrap(),
        &m[1],
    ]);
    assert_eq!(code, 1, "{err}");
    assert!(err.contains("are the same disk of pool tank"), "{err}");
}

/// The fixture with one thing wrong with it, written to `dir`.
fn damaged(dir: &Path, damage: ZplDamage) -> Vec<String> {
    let mut pool = Pool::mirror("tank", 0x5eed_0000_0000_0004, 12)
        .txgs(&[(4816228, 1757100000), (4816229, 1757100005)]);
    zpl_members_damaged(&mut pool, 64 * 1024 * 1024, damage)
        .iter()
        .enumerate()
        .map(|(i, m)| {
            let p = dir.join(format!("member{i}.img"));
            std::fs::write(&p, m).expect("write member");
            p.to_string_lossy().into_owned()
        })
        .collect()
}

/// The pool [`damaged`] makes, with the damage or as it is, in a
/// directory of its own.
fn damaged_or_not(dir: &Path, damage: Option<ZplDamage>) -> Vec<String> {
    std::fs::create_dir_all(dir).expect("a directory");
    let mut pool = Pool::mirror("tank", 0x5eed_0000_0000_0004, 12)
        .txgs(&[(4816228, 1757100000), (4816229, 1757100005)]);
    let members = match damage {
        Some(damage) => zpl_members_damaged(&mut pool, 64 * 1024 * 1024, damage),
        None => zpl_members(&mut pool, 64 * 1024 * 1024),
    };
    members
        .iter()
        .enumerate()
        .map(|(i, m)| {
            let p = dir.join(format!("member{i}.img"));
            std::fs::write(&p, m).expect("write member");
            p.to_string_lossy().into_owned()
        })
        .collect()
}

fn manifest_record(out: &Path, path: &str) -> serde_json::Value {
    let m: serde_json::Value =
        serde_json::from_slice(&std::fs::read(out.join("manifest.json")).unwrap()).unwrap();
    m["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["path"] == path)
        .unwrap_or_else(|| panic!("no {path} in {m}"))
        .clone()
}

/// A directory whose own metadata does not decode is still walked by
/// its entries, whole, when `--path` names it as when the whole dataset
/// is extracted: named on its own, it had nothing under it written, and
/// nothing said what was missing.
#[test]
fn a_directory_whose_metadata_does_not_decode_is_walked_by_its_entries() {
    let dir = scratch("dmg-sub");
    let m = damaged(&dir, ZplDamage::SubLayout);
    for (name, extra) in [("whole", vec![]), ("path", vec!["--path", "sub"])] {
        let out = dir.join(name);
        let mut args = vec![
            "-q",
            "extract",
            "tank/fs",
            &m[0],
            &m[1],
            "-o",
            out.to_str().unwrap(),
        ];
        args.extend(extra.iter().copied());
        let (code, err) = run(&args);
        assert_eq!(code, 4, "{name}: {err}");
        assert_eq!(
            std::fs::read(out.join("sub/deep.txt")).unwrap(),
            zfs_read::fixture::zpl_deep(),
            "{name}"
        );
        let sub = manifest_record(&out, "sub");
        assert!(sub["error"].is_string(), "{name}: {sub}");
    }
}

/// A block of another size than its file's is no block of the file:
/// it was padded with zeros the file never had, or cut short, and the
/// file recorded whole, exit 0. It is zeroed and said now, exit 4.
#[test]
fn a_block_of_another_size_than_its_files_is_said() {
    let dir = scratch("dmg-bsz");
    for (damage, blocks) in [(ZplDamage::DeepShort, 8192), (ZplDamage::DeepLong, 1024)] {
        let m = damaged(&dir, damage);
        let out = dir.join(format!("out-{blocks}"));
        let (code, err) = run(&[
            "-q",
            "extract",
            "tank/fs",
            &m[0],
            &m[1],
            "-o",
            out.to_str().unwrap(),
        ]);
        assert_eq!(code, 4, "{damage:?}: {err}");
        let rec = manifest_record(&out, "sub/deep.txt");
        let said = rec.to_string();
        assert!(
            said.contains(&format!(
                "block 0 is 4096 bytes, and the object's blocks are {blocks}"
            )),
            "{damage:?}: {rec}"
        );
    }
}

/// A tree of 8 levels claiming 2^40 blocks over a pointer that is a
/// hole: its blocks could not be counted, and `objects` looked for all
/// of them, 56 days, without a word. Then it knew that none hold data,
/// said so, and hashed 2^49 bytes of zeros instead, days still, with the
/// objects after it never come to unless someone stopped the run — which
/// ended it. A hole that long is not hashed, and a file longer than the
/// output's filesystem takes is refused before a byte of it is: either
/// way the run goes on to the next object, and ends.
/// A dataset's array of objects ends at its last block, whatever its
/// meta-dnode says of how many it has. One that says 2^37 blocks over an
/// array of one — a few bytes wrong in one dnode — had `objects` read
/// free slots one at a time to the end of them: days, with every object
/// the dataset has long since written.
#[test]
fn an_array_of_objects_ends_where_its_blocks_do() {
    let dir = scratch("dmg-array");
    let sound = damaged_or_not(&dir.join("sound"), None);
    let tall = damaged_or_not(&dir.join("tall"), Some(ZplDamage::ArrayTall));
    let listed = |m: &[String], out: &Path| -> Vec<serde_json::Value> {
        let mut child = Command::new(env!("CARGO_BIN_EXE_zvolfiles"))
            .args(["-q", "objects", "tank/fs", &m[0], &m[1]])
            .arg("-o")
            .arg(out)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("run zvolfiles");
        let started = std::time::Instant::now();
        let status = loop {
            if let Some(s) = child.try_wait().expect("wait") {
                break s;
            }
            if started.elapsed().as_secs() > 60 {
                child.kill().ok();
                panic!("still at it after a minute");
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        assert_eq!(status.code(), Some(0));
        let index: serde_json::Value =
            serde_json::from_slice(&std::fs::read(out.join("objects.json")).unwrap()).unwrap();
        index["objects"]
            .as_array()
            .unwrap()
            .iter()
            .map(|o| serde_json::json!([o["object"], o["type"], o["sha256"]]))
            .collect()
    };
    let want = listed(&sound, &dir.join("sound-out"));
    assert!(want.len() > 5, "{want:?}");
    assert_eq!(listed(&tall, &dir.join("tall-out")), want);
}

#[test]
fn an_object_of_petabytes_does_not_hold_up_the_rest() {
    let dir = scratch("dmg-tall");
    let m = damaged(&dir, ZplDamage::LinkTall);
    let out = dir.join("objs");
    let log = dir.join("log.jsonl");
    let mut child = Command::new(env!("CARGO_BIN_EXE_zvolfiles"))
        .args(["objects", "tank/fs", &m[0], &m[1]])
        .arg("-o")
        .arg(&out)
        .arg("--evidence-log")
        .arg(&log)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("run zvolfiles");
    let started = std::time::Instant::now();
    let status = loop {
        if let Some(s) = child.try_wait().expect("wait") {
            break s;
        }
        if started.elapsed().as_secs() > 60 {
            child.kill().ok();
            panic!("still at it after a minute");
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    let index: serde_json::Value =
        serde_json::from_slice(&std::fs::read(out.join("objects.json")).unwrap()).unwrap();
    let objects = index["objects"].as_array().unwrap();
    let tall = objects.iter().find(|o| o["object"] == 8).unwrap();
    let file = out.join("objects/000008.bin");
    let text = |v: &serde_json::Value| v.as_str().unwrap_or_default().to_string();
    // Whether a file of 2^49 bytes can be depends on where the test runs.
    if tall.get("error").is_some() {
        assert_eq!(status.code(), Some(4), "{tall}");
        assert!(
            text(&tall["error"]).contains(&format!("a file of {} bytes: ", tall["size"])),
            "{tall}"
        );
        assert!(!file.exists());
    } else {
        assert_eq!(status.code(), Some(0), "{tall}");
        assert!(
            text(&tall["not_hashed"]).starts_with("not hashed: the last "),
            "{tall}"
        );
        assert_eq!(
            std::fs::metadata(&file).unwrap().len(),
            tall["size"].as_u64().unwrap()
        );
        let rec: serde_json::Value =
            serde_json::from_str(std::fs::read_to_string(&log).unwrap().trim()).unwrap();
        assert!(
            rec["outputs"].as_array().unwrap().iter().any(|o| o["path"]
                .as_str()
                .is_some_and(|p| p.ends_with("000008.bin"))
                && o.get("sha256").is_none_or(|h| h.is_null())),
            "on the record, and not hashed: {}",
            rec["outputs"]
        );
    }
    assert!(tall.get("sha256").is_none(), "{tall}");
    // The ones after it are there.
    let after = objects
        .iter()
        .filter(|o| o["object"].as_u64() > Some(8) && o.get("sha256").is_some())
        .count();
    assert!(after > 0, "{index}");
}

/// A pool that went down with a write in the dataset's intent log:
/// every subcommand reads the dataset as its transaction group left it,
/// says what the log holds on standard error and in what it writes, and
/// ends 0 — nothing it read for failed to read. It was exit 4 for a
/// while, the status of a run that lost something.
#[test]
fn what_the_intent_log_holds_is_said_and_is_not_the_exit_status() {
    use zfs_read::fixture::{zpl_members_damaged, ZplDamage};

    let dir = scratch("intent-log");
    let mut pool = Pool::mirror("tank", 0x5eed_0000_0000_0004, 12)
        .txgs(&[(4816228, 1757100000), (4816229, 1757100005)]);
    let m: Vec<String> = zpl_members_damaged(&mut pool, 64 * 1024 * 1024, ZplDamage::LogLeft)
        .iter()
        .enumerate()
        .map(|(i, m)| {
            let p = dir.join(format!("m{i}.img"));
            std::fs::write(&p, m).expect("write member");
            p.to_string_lossy().into_owned()
        })
        .collect();
    let says = "tank/fs: the intent log holds 1 record(s) of txg 4816230, newer than the txg 4816229 that was read (1 TX_WRITE on object(s) 8, 4096 byte(s) written); an import replays such records, and they are NOT applied here";

    let (code, err) = run(&["-q", "list", "tank/fs", &m[0], &m[1]]);
    assert_eq!(code, 0, "{err}");
    assert!(err.contains(says) && !err.contains("exit 4"), "{err}");
    let (code, v) = json_of(&["-q", "-f", "json", "list", "tank/fs", &m[0], &m[1]]);
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["intent_log"]["unreplayed"], 1, "{v}");

    let tree = dir.join("tree");
    let (code, err) = run(&[
        "-q",
        "extract",
        "tank/fs",
        &m[0],
        &m[1],
        "-o",
        tree.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "{err}");
    assert!(err.contains(says), "{err}");
    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(tree.join("manifest.json")).unwrap()).unwrap();
    assert_eq!(manifest["intent_log"]["unreplayed"], 1, "{manifest}");

    let objects = dir.join("objects");
    let (code, err) = run(&[
        "-q",
        "objects",
        "tank/fs",
        &m[0],
        &m[1],
        "-o",
        objects.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "{err}");
    let index: serde_json::Value =
        serde_json::from_slice(&std::fs::read(objects.join("objects.json")).unwrap()).unwrap();
    assert_eq!(index["intent_log"]["unreplayed"], 1, "{index}");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A symbolic link's target is bytes, as a name is, and one that is not
/// UTF-8 is recorded with its bytes beside the text made of them: the
/// manifest and the list had the text alone, which names nothing. The
/// file written holds the bytes.
#[test]
fn a_target_that_is_not_text_has_its_bytes_beside_it() {
    use zfs_read::fixture::ZPL_LINK_NOT_TEXT;

    let dir = scratch("target-bytes");
    let m = damaged(&dir, ZplDamage::LinkNotText);
    let hex: String = ZPL_LINK_NOT_TEXT
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();

    let (code, v) = json_of(&["-q", "-f", "json", "list", "tank/fs", &m[0], &m[1]]);
    assert_eq!(code, 0, "{v}");
    let files = v["files"].as_array().unwrap();
    let link = files.iter().find(|f| f["path"] == "link").unwrap();
    assert_eq!(link["target"], "sub/d\u{fffd}\u{fffd}p.txt", "{link}");
    assert_eq!(link["target_hex"], hex.as_str(), "{link}");
    // What is text has no second spelling.
    assert!(
        files
            .iter()
            .all(|f| f["path"] == "link" || f.get("target_hex").is_none()),
        "{v}"
    );

    let out = dir.join("out");
    let (code, err) = run(&[
        "-q",
        "extract",
        "tank/fs",
        &m[0],
        &m[1],
        "-o",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "{err}");
    let link = manifest_record(&out, "link");
    assert_eq!(link["target_hex"], hex.as_str(), "{link}");
    assert_eq!(std::fs::read(out.join("link")).unwrap(), ZPL_LINK_NOT_TEXT);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A file's name is bytes, and they may be a newline and an escape
/// sequence. `list` shows such a name as text; `extract`, the run that
/// says what was lost, printed it as it was: a line of the name's own
/// choosing, and the erasing of the line above it. The file is still
/// written under the name it has.
#[cfg(unix)]
#[test]
fn a_name_of_codes_is_printed_as_text() {
    use std::os::unix::ffi::OsStrExt;
    use zfs_read::fixture::ZPL_NAME_OF_CODES;

    let dir = scratch("name-of-codes");
    let m = damaged(&dir, ZplDamage::NameOfCodes);
    let name = std::ffi::OsStr::from_bytes(ZPL_NAME_OF_CODES);
    let shown = "hello\\u{a}  STOPPED at nothing\\u{1b}[1A\\u{1b}[2K.txt";
    let clean =
        |text: &[u8]| !text.contains(&0x1b) && !text.windows(10).any(|w| w == b"\n  STOPPED");

    let out = Command::new(env!("CARGO_BIN_EXE_zvolfiles"))
        .args(["list", "tank/fs", &m[0], &m[1]])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert!(
        clean(&out.stdout) && String::from_utf8_lossy(&out.stdout).contains(shown),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    // The other name of the same file has a code written out in it,
    // the six characters: listed, it is not the name with the newline.
    // The JSON has the name itself.
    let listed = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(listed.contains("hello\\u{5c}u{a}.txt"), "{listed}");
    assert!(
        !listed.lines().any(|l| l.ends_with("hello\\u{a}.txt")),
        "{listed}"
    );
    let out = Command::new(env!("CARGO_BIN_EXE_zvolfiles"))
        .args(["-f", "json", "list", "tank/fs", &m[0], &m[1]])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let written = std::str::from_utf8(zfs_read::fixture::ZPL_NAME_OF_A_CODE_WRITTEN).unwrap();
    assert_eq!(written, "hello\\u{a}.txt");
    assert!(
        v.to_string()
            .contains(&serde_json::json!(written).to_string()),
        "{v}"
    );

    // The name given twice is written once, and said: with the name.
    let tree = dir.join("out");
    let out = Command::new(env!("CARGO_BIN_EXE_zvolfiles"))
        .args(["-v", "extract", "tank/fs", &m[0], &m[1], "-o"])
        .arg(&tree)
        .arg("--path")
        .arg(name)
        .arg("--path")
        .arg(name)
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{err}");
    assert!(
        clean(&out.stdout) && clean(&out.stderr) && err.contains(shown),
        "{err}"
    );
    assert_eq!(
        std::fs::read(tree.join(name)).unwrap(),
        zfs_read::fixture::zpl_hello()
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

/// On a dataset with `casesensitivity=mixed` a `--path` that is on disk
/// under no spelling of its own, and that two entries answer to once
/// case is folded, is neither of them: it was the first in byte order,
/// without a word. It is named with both (exit 3), and each is found as
/// it is spelled; a name only one entry answers to is still found.
#[test]
fn a_path_two_names_answer_to_is_neither() {
    let dir = scratch("mixed-case");
    let mut pool = Pool::mirror("tank", 0x5eed_0000_0000_0004, 12)
        .txgs(&[(4816228, 1757100000), (4816229, 1757100005)]);
    let m: Vec<String> = zpl_members_with(
        &mut pool,
        64 * 1024 * 1024,
        Matching::MixedCase,
        Spill::Attributes,
    )
    .iter()
    .enumerate()
    .map(|(i, m)| {
        let p = dir.join(format!("member{i}.img"));
        std::fs::write(&p, m).expect("write member");
        p.to_string_lossy().into_owned()
    })
    .collect();

    let (code, err) = run(&["list", "tank/fs", &m[0], &m[1], "--path", "Hello.txt"]);
    assert_eq!(code, 3, "{err}");
    assert!(
        err.contains(
            "--path Hello.txt: Hello.txt is not in the directory . as given, and 2 entries of it answer to it once letter case is folded: HELLO.TXT, hello.txt. Name the one meant as the dataset spells it (txg 4816229)"
        ) && !err.contains("older --txg"),
        "{err}"
    );
    for (path, object) in [("HELLO.TXT", 10), ("hello.txt", 6), ("SUB/Deep.TXT", 9)] {
        let (code, v) = json_of(&[
            "-q", "-f", "json", "list", "tank/fs", &m[0], &m[1], "--path", path,
        ]);
        assert_eq!(code, 0, "{path}: {v}");
        assert_eq!(v["files"][0]["object"], object, "{path}: {v}");
    }
    // The others given are written, and this one named (exit 3).
    let out = dir.join("out");
    let (code, err) = run(&[
        "-q",
        "extract",
        "tank/fs",
        &m[0],
        &m[1],
        "-o",
        out.to_str().unwrap(),
        "--path",
        "Hello.txt",
        "--path",
        "Sub",
    ]);
    assert_eq!(code, 3, "{err}");
    assert!(out.join("sub/deep.txt").is_file() && !out.join("hello.txt").exists());
    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(out.join("manifest.json")).unwrap()).unwrap();
    assert!(
        manifest["not_found"][0]
            .as_str()
            .unwrap()
            .contains("2 entries of it answer to it"),
        "{manifest}"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}
