//! `build` then `verify` on a hand-written evidence log: the legacy
//! digests travel from the record into the report and are checked back,
//! one row each (SPEC F-53).

use std::path::{Path, PathBuf};
use std::process::Command;

use zvol_common::evidence::{digests_of, Extra, FORMAT_VERSION};
use zvol_common::scratch::Scratch;

/// A directory for one test, removed when the test ends.
fn scratch(name: &str) -> Scratch {
    Scratch::new("zvolreport-cli", name)
}

fn run(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_zvolreport"))
        .args(args)
        .output()
        .expect("run zvolreport");
    (
        out.status.code().expect("exit code"),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// One record of a `dump --hash md5,sha1` run over `img`, as the tool
/// would have written it.
fn evidence_log(dir: &Path, img: &Path) -> PathBuf {
    let d = digests_of(
        img,
        Extra {
            md5: true,
            sha1: true,
        },
    )
    .expect("hash");
    let size = std::fs::metadata(img).expect("stat").len();
    let evidence = dir.join("evidence.img");
    std::fs::write(&evidence, b"the pool member").expect("write");
    let record = serde_json::json!({
        "v": FORMAT_VERSION,
        "ts": 1_757_100_000u64,
        "tool": "zvolrescue",
        "version": "0.7.5",
        "argv": ["zvolrescue", "dump", "tank/vm/disk0", "--hash", "md5,sha1"],
        "inputs": [{"path": evidence, "kind": "file", "size": 15}],
        "outputs": [{"path": img, "kind": "file", "size": size,
                     "sha256": d.sha256, "sha1": d.sha1, "md5": d.md5}],
        "result": {"volumes": [{"dataset": "tank/vm/disk0", "txg": 100, "output": img,
                                "volsize": size, "sha256": d.sha256, "sha1": d.sha1,
                                "md5": d.md5, "blocks_zeroed": 0, "aborted": false}]},
        "status": 0,
    });
    let log = dir.join("case.jsonl");
    std::fs::write(&log, format!("{record}\n")).expect("write log");
    log
}

#[test]
fn the_legacy_digests_reach_the_report_and_are_checked_back() {
    let dir = scratch("digests");
    let img = dir.join("vol.img");
    std::fs::write(&img, b"the bytes of a volume, such as they are").expect("write");
    let log = evidence_log(&dir, &img);
    let report = dir.join("report.json");

    let (code, _, err) = run(&[
        "-q",
        "build",
        &log.to_string_lossy(),
        "-o",
        &report.to_string_lossy(),
    ]);
    assert_eq!(code, 0, "{err}");
    let r: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&report).expect("report")).expect("json");
    assert!(
        r["outputs"][0]["sha1"].is_string() && r["outputs"][0]["md5"].is_string(),
        "{r}"
    );
    assert!(
        r["extractions"][0]["sha1"].is_string() && r["extractions"][0]["md5"].is_string(),
        "{r}"
    );

    let (code, out, err) = run(&["-q", "-f", "json", "verify", &report.to_string_lossy()]);
    assert_eq!(code, 0, "{err}\n{out}");
    let v: serde_json::Value = serde_json::from_str(&out).expect("json");
    // Three digests of the image, the log the report was built from,
    // and the report against that log.
    assert_eq!(v["passed"], 5, "{v}");
    assert_eq!(v["failed"], 0);
    let rows: Vec<(String, String)> = v["checked"]
        .as_array()
        .expect("rows")
        .iter()
        .filter(|c| c["kind"] == "output")
        .map(|c| {
            (
                c["algorithm"].as_str().unwrap().into(),
                c["status"].as_str().unwrap().into(),
            )
        })
        .collect();
    assert_eq!(
        rows,
        vec![
            ("sha256".to_string(), "pass".to_string()),
            ("sha1".to_string(), "pass".to_string()),
            ("md5".to_string(), "pass".to_string()),
        ],
        "{v}"
    );

    // One byte changed, and every digest says so, with the run's status.
    let mut bytes = std::fs::read(&img).expect("read");
    bytes[7] ^= 0x01;
    std::fs::write(&img, bytes).expect("tamper");
    let (code, out, _) = run(&["-q", "-f", "json", "verify", &report.to_string_lossy()]);
    assert_eq!(code, 4, "{out}");
    let v: serde_json::Value = serde_json::from_str(&out).expect("json");
    assert_eq!(v["failed"], 3, "{v}");
    // The log is as it was, and so is what the report says of it.
    assert_eq!(v["passed"], 2);

    // An unsigned report edited to match: the image's new hash written
    // over the recorded one. Every file hashes to what the report says
    // now, and the log still holds the old hash — which is what says so.
    let found = v["checked"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["kind"] == "output" && c["algorithm"] == "sha256")
        .unwrap()["found"]
        .as_str()
        .unwrap()
        .to_string();
    let text = std::fs::read_to_string(&report).unwrap();
    let mut edited: serde_json::Value = serde_json::from_str(&text).unwrap();
    for section in ["outputs", "extractions"] {
        for o in edited[section].as_array_mut().unwrap() {
            o["sha256"] = serde_json::Value::from(found.clone());
            o.as_object_mut().unwrap().remove("sha1");
            o.as_object_mut().unwrap().remove("md5");
        }
    }
    std::fs::write(&report, serde_json::to_string_pretty(&edited).unwrap()).unwrap();
    let (code, out, _) = run(&["-q", "-f", "json", "verify", &report.to_string_lossy()]);
    assert_eq!(code, 4, "{out}");
    let v: serde_json::Value = serde_json::from_str(&out).expect("json");
    let row = v["checked"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["kind"] == "report")
        .expect("a row for the report against its logs");
    assert_eq!(row["status"], "fail", "{v}");
}

/// `verify` reads and hashes every file the report names, and a log may
/// not be written over one: `--debug-log member.img verify report.json`
/// truncated the member to a trace, and then reported it tampered with.
#[test]
fn a_log_is_never_written_over_a_file_the_report_names() {
    let dir = scratch("verify-log");
    let img = dir.join("vol.img");
    std::fs::write(&img, b"the bytes of a volume, such as they are").expect("write");
    let log = evidence_log(&dir, &img);
    let report = dir.join("report.json").to_string_lossy().into_owned();
    let (code, _, err) = run(&["-q", "build", &log.to_string_lossy(), "-o", &report]);
    assert_eq!(code, 0, "{err}");
    for named in [dir.join("evidence.img"), img.clone(), log.clone()] {
        let before = std::fs::read(&named).unwrap();
        let (code, _, err) = run(&[
            "--debug-log",
            &named.to_string_lossy(),
            "-q",
            "verify",
            &report,
        ]);
        assert_eq!(code, 5, "{}: {err}", named.display());
        assert!(err.contains("refusing --debug-log"), "{err}");
        assert_eq!(
            std::fs::read(&named).unwrap(),
            before,
            "{}",
            named.display()
        );
    }
    let trace = dir.join("trace.log").to_string_lossy().into_owned();
    let (code, _, err) = run(&["--debug-log", &trace, "-q", "verify", &report]);
    assert_eq!(code, 0, "{err}");

    // Nor over what verify reads without the report naming it there: a
    // log recorded under a path that is not where it is now is looked for
    // beside the report, and the signature lies beside it too.
    let moved = scratch("verify-log-moved");
    let rel = PathBuf::from("case.jsonl");
    let rec = std::fs::read_to_string(&log).unwrap();
    std::fs::write(moved.join(&rel), &rec).unwrap();
    let elsewhere = scratch("verify-log-cwd");
    let run_in = |cwd: &Path, args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_zvolreport"))
            .current_dir(cwd)
            .args(args)
            .output()
            .expect("run zvolreport");
        (
            out.status.code().expect("exit code"),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };
    let (code, err) = run_in(&moved, &["-q", "build", "case.jsonl", "-o", "report.json"]);
    assert_eq!(code, 0, "{err}");
    let moved_report = moved.join("report.json").to_string_lossy().into_owned();
    for target in [moved.join("case.jsonl"), moved.join("report.json.sig")] {
        let before = std::fs::read(&target).ok();
        let (code, err) = run_in(
            &elsewhere,
            &[
                "--debug-log",
                &target.to_string_lossy(),
                "-q",
                "verify",
                &moved_report,
            ],
        );
        assert_eq!(code, 5, "{}: {err}", target.display());
        assert_eq!(std::fs::read(&target).ok(), before, "{}", target.display());
    }
}

/// The report's own logs are checked back: one edited since the report
/// was built breaks the chain, and verify says so (exit 4) instead of
/// passing everything else.
#[test]
fn an_edited_log_breaks_the_report() {
    let dir = scratch("edited-log");
    let img = dir.join("vol.img");
    std::fs::write(&img, b"the bytes of a volume, such as they are").expect("write");
    let log = evidence_log(&dir, &img);
    let report = dir.join("report.json").to_string_lossy().into_owned();
    let (code, _, err) = run(&["-q", "build", &log.to_string_lossy(), "-o", &report]);
    assert_eq!(code, 0, "{err}");
    // Edited inside what the report was built from (appending is not
    // editing: a log is appended to).
    let text = std::fs::read_to_string(&log).unwrap();
    std::fs::write(&log, text.replace("\"status\":0", "\"status\":9")).unwrap();
    let (code, out, err) = run(&["-q", "-f", "json", "verify", &report]);
    assert_eq!(code, 4, "{err}\n{out}");
    let v: serde_json::Value = serde_json::from_str(&out).expect("json");
    assert!(
        v["checked"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["kind"] == "log" && c["status"] == "fail"),
        "{v}"
    );
    // A report edited since it was built fails against its logs, which
    // have no one hash to show: its reason, and no "recorded —" and
    // "found —" under it.
    let log = evidence_log(&dir, &img);
    let (code, _, err) = run(&["-q", "build", &log.to_string_lossy(), "-o", &report]);
    assert_eq!(code, 0, "{err}");
    let mut r: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&report).unwrap()).unwrap();
    r["commands"][0]["status"] = 4.into();
    std::fs::write(&report, serde_json::to_vec(&r).unwrap()).unwrap();
    let (code, out, err) = run(&["-q", "verify", &report]);
    assert_eq!(code, 4, "{err}\n{out}");
    assert!(out.contains("commands[0]: the report says"), "{out}");
    assert!(!out.contains("—\n"), "{out}");
}

/// `--evidence-log` and `--hash-inputs` do what they say for this tool
/// too: a build records the logs it read and the hashes of what it
/// wrote, and a verify what it checked. Both flags were accepted and did
/// nothing.
#[test]
fn a_report_run_is_on_the_evidence_record() {
    let dir = scratch("own-record");
    let img = dir.join("vol.img");
    std::fs::write(&img, b"the bytes of a volume, such as they are").expect("write");
    let log = evidence_log(&dir, &img);
    let report = dir.join("report.json").to_string_lossy().into_owned();
    let ev = dir.join("runs.jsonl").to_string_lossy().into_owned();
    let (code, _, err) = run(&[
        "--evidence-log",
        &ev,
        "--hash-inputs",
        "-q",
        "build",
        &log.to_string_lossy(),
        "-o",
        &report,
    ]);
    assert_eq!(code, 0, "{err}");
    let (code, _, err) = run(&["--evidence-log", &ev, "-q", "verify", &report]);
    assert_eq!(code, 0, "{err}");
    let records: Vec<serde_json::Value> = std::fs::read_to_string(&ev)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(records.len(), 2, "{records:?}");
    assert!(records.iter().all(|r| r["tool"] == "zvolreport"));
    let build = &records[0];
    assert!(build["inputs"][0]["sha256"].is_string(), "{build}");
    assert!(
        build["outputs"]
            .as_array()
            .unwrap()
            .iter()
            .any(
                |o| o["path"].as_str().unwrap().ends_with("report.json") && o["sha256"].is_string()
            ),
        "{build}"
    );
    assert!(
        records[1]["inputs"].as_array().unwrap().len() >= 3,
        "{}",
        records[1]
    );
}

/// One byte of a signed report that is not UTF-8 is a report somebody
/// changed, and the signature says so (exit 4, COMPANIONS §4.4): it was
/// refused as unreadable before the signature was asked (exit 2).
#[test]
fn a_signed_report_with_a_byte_that_is_not_text_breaks_its_signature() {
    let dir = scratch("not-text");
    let img = dir.join("vol.img");
    std::fs::write(&img, b"the bytes of a volume, such as they are").expect("write");
    let log = evidence_log(&dir, &img);
    let key = dir.join("k").to_string_lossy().into_owned();
    let (code, _, err) = run(&["-q", "keygen", "-o", &key]);
    assert_eq!(code, 0, "{err}");
    let report = dir.join("report.json");
    let r = report.to_string_lossy().into_owned();
    let (code, _, err) = run(&[
        "-q",
        "build",
        &log.to_string_lossy(),
        "-o",
        &r,
        "--sign",
        &key,
    ]);
    assert_eq!(code, 0, "{err}");
    let mut bytes = std::fs::read(&report).unwrap();
    let at = bytes.iter().position(|&b| b == b'"').unwrap() + 1;
    bytes[at] = 0xff;
    std::fs::write(&report, bytes).unwrap();
    let (code, _, err) = run(&["-q", "verify", &r, "--key", &format!("{key}.pub")]);
    assert_eq!(code, 4, "{err}");
    assert!(err.contains("signature"), "{err}");
}

/// `keygen` makes a pair or nothing, and makes it at the names given:
/// a link there that leads nowhere is something there, not a way to
/// put the key somewhere else.
#[test]
fn keygen_writes_a_whole_pair_and_never_through_a_link() {
    let dir = scratch("keygen");
    let key = dir.join("k");
    let far = dir.join("far.key");
    std::os::unix::fs::symlink(&far, &key).unwrap();
    let k = key.to_string_lossy().into_owned();
    let (code, _, err) = run(&["-q", "keygen", "-o", &k]);
    assert_eq!(code, 1, "{err}");
    assert!(err.contains("already exists"), "{err}");
    assert!(!far.exists());
    let (code, _, err) = run(&["-q", "keygen", "-o", &k, "--force"]);
    assert_eq!(code, 0, "{err}");
    assert!(!far.exists());
    assert!(std::fs::symlink_metadata(&key)
        .unwrap()
        .file_type()
        .is_file());
    // The public half cannot be written: no private half is left either.
    let lone = dir.join("lone");
    let (code, _, err) = run(&[
        "-q",
        "keygen",
        "-o",
        &lone.to_string_lossy(),
        "--public",
        &dir.join("no/such/dir/lone.pub").to_string_lossy(),
    ]);
    assert_ne!(code, 0, "{err}");
    assert!(!lone.exists());
}

/// `keygen --force` whose private half cannot be written keeps the
/// pair that was there: the public half it had written over was taken
/// back, which left no public key at all.
#[test]
fn a_keygen_that_fails_keeps_the_keys_that_were_there() {
    let dir = scratch("keygen-keep");
    let keep = dir.join("keep.pub");
    std::fs::write(&keep, "the key everyone has").unwrap();
    let (code, _, err) = run(&[
        "-q",
        "keygen",
        "-o",
        &dir.join("no/such/dir/new.key").to_string_lossy(),
        "--public",
        &keep.to_string_lossy(),
        "--force",
    ]);
    assert_eq!(code, 1, "{err}");
    assert_eq!(
        std::fs::read_to_string(&keep).unwrap(),
        "the key everyone has"
    );
    let left: Vec<_> = std::fs::read_dir(&*dir)
        .unwrap()
        .flatten()
        .map(|e| e.file_name())
        .collect();
    assert_eq!(left, [std::ffi::OsString::from("keep.pub")], "{left:?}");
}

/// A key that cannot be read stops `build --sign` before it writes
/// anything: it used to write the report and its Markdown first, beside
/// a signature of the report they replaced.
#[test]
fn a_build_whose_key_cannot_be_read_writes_nothing() {
    let dir = scratch("sign-bad-key");
    let img = dir.join("vol.img");
    std::fs::write(&img, b"the bytes of a volume, such as they are").unwrap();
    let log = evidence_log(&dir, &img);
    let report = dir.join("report.json");
    let md = dir.join("report.md");
    std::fs::write(&report, "the report there was").unwrap();
    std::fs::write(&md, "its rendering").unwrap();
    let bad = dir.join("bad.key");
    std::fs::write(&bad, "not a key").unwrap();
    let (code, _, err) = run(&[
        "-q",
        "build",
        &log.to_string_lossy(),
        "-o",
        &report.to_string_lossy(),
        "--md",
        &md.to_string_lossy(),
        "--sign",
        &bad.to_string_lossy(),
    ]);
    assert_eq!(code, 1, "{err}");
    assert_eq!(
        std::fs::read_to_string(&report).unwrap(),
        "the report there was"
    );
    assert_eq!(std::fs::read_to_string(&md).unwrap(), "its rendering");
}

/// A signed report whose format version was changed is a signature that
/// does not hold (exit 4), and says so; it was "format version 9", exit
/// 2, with not a word of the signature.
#[test]
fn a_signed_report_of_another_version_is_a_broken_signature() {
    let dir = scratch("sign-version");
    let img = dir.join("vol.img");
    std::fs::write(&img, b"the bytes of a volume, such as they are").unwrap();
    let log = evidence_log(&dir, &img);
    let key = dir.join("k").to_string_lossy().into_owned();
    let (code, _, err) = run(&["-q", "keygen", "-o", &key]);
    assert_eq!(code, 0, "{err}");
    let r = dir.join("report.json").to_string_lossy().into_owned();
    let (code, _, err) = run(&[
        "-q",
        "build",
        &log.to_string_lossy(),
        "-o",
        &r,
        "--sign",
        &key,
    ]);
    assert_eq!(code, 0, "{err}");
    let text = std::fs::read_to_string(&r).unwrap();
    let mut v: serde_json::Value = serde_json::from_str(&text).unwrap();
    v["report_version"] = 9.into();
    std::fs::write(&r, serde_json::to_string_pretty(&v).unwrap()).unwrap();
    let (code, _, err) = run(&["-q", "verify", &r, "--key", &format!("{key}.pub")]);
    assert_eq!(code, 4, "{err}");
    assert!(err.contains("signature FAIL"), "{err}");
    // Unsigned, it is a version this build does not read.
    let (code, _, err) = run(&["-q", "verify", &r]);
    assert_eq!(code, 2, "{err}");
    assert!(
        err.contains("report format version 9; this build reads versions 1 to 2"),
        "{err}"
    );
}

/// A carved volume is in the report under what the pool called it,
/// where the run that carved it knew (`zvolcarve dump` beside what
/// `roots` found): its `dataset` is a place in a scan, `c0005`, and the
/// reader of a report was left to find out which volume that was. And
/// every extraction says which of the commands it is of. These are
/// fields report format 1 had no place for, and `verify` builds a
/// report again from its logs and compares all of it: a report of
/// format 1 is built again as format 1, and is not thereby one that
/// was edited; with a field of a format it is not of, it is.
#[test]
fn a_carved_volume_is_named_and_an_older_report_still_verifies() {
    let dir = scratch("carved-name");
    let img = dir.join("c0005.img");
    std::fs::write(&img, b"the bytes of a volume that was carved").unwrap();
    let d = digests_of(
        &img,
        Extra {
            md5: false,
            sha1: false,
        },
    )
    .expect("hash");
    let size = std::fs::metadata(&img).unwrap().len();
    let member = dir.join("member.img");
    std::fs::write(&member, b"the pool member").unwrap();
    let record = serde_json::json!({
        "v": FORMAT_VERSION,
        "ts": 1_757_100_000u64,
        "tool": "zvolcarve",
        "version": "0.9.17",
        "argv": ["zvolcarve", "dump", "ws", "c0005"],
        "inputs": [{"path": member, "kind": "file", "size": 15}],
        "outputs": [{"path": img, "kind": "file", "size": size, "sha256": d.sha256}],
        "result": {"candidate": "c0005", "volumes": [{
            "dataset": "c0005", "carved": true, "txg": 28, "output": img, "volsize": size,
            "sha256": d.sha256, "blocks_zeroed": 0, "aborted": false,
            "dataset_guid": "0x8d7a777f20c673c9", "dataset_name": "e1/v1",
        }]},
        "status": 0,
    });
    let log = dir.join("case.jsonl");
    std::fs::write(&log, format!("{record}\n")).unwrap();
    let r = dir.join("report.json").to_string_lossy().into_owned();
    let md = dir.join("report.md").to_string_lossy().into_owned();
    let (code, _, err) = run(&["-q", "build", &log.to_string_lossy(), "-o", &r, "--md", &md]);
    assert_eq!(code, 0, "{err}");
    let built: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&r).unwrap()).unwrap();
    assert_eq!(built["report_version"], 2, "{built}");
    let e = &built["extractions"][0];
    assert_eq!(e["dataset"], "c0005", "{e}");
    assert_eq!(e["dataset_name"], "e1/v1", "{e}");
    assert_eq!(e["dataset_guid"], "0x8d7a777f20c673c9", "{e}");
    // And the run it is of: the first of the commands.
    assert_eq!(e["command"], 0, "{e}");
    let table = std::fs::read_to_string(&md).unwrap();
    assert!(table.contains("| c0005 (e1/v1) | 28 |"), "{table}");
    assert!(
        table.contains("| # | Time (UTC) |")
            && table.contains("| 1 | 2025-09-05T19:20:00Z | zvolcarve 0.9.17 |")
            && table.contains("| yes | #1 |"),
        "{table}"
    );
    let (code, out, err) = run(&["verify", &r]);
    assert_eq!(code, 0, "{out}{err}");
    assert!(!out.contains("report format version"), "{out}");

    // The same report as format 1 had it: without the two fields.
    let write = |version: u32, named: bool| {
        let mut v = built.clone();
        v["report_version"] = version.into();
        if !named {
            let e = v["extractions"][0].as_object_mut().unwrap();
            e.remove("dataset_name");
            e.remove("dataset_guid");
            e.remove("command");
        }
        std::fs::write(&r, serde_json::to_string_pretty(&v).unwrap()).unwrap();
    };
    write(1, false);
    let (code, out, err) = run(&["verify", &r]);
    assert_eq!(code, 0, "{out}{err}");
    assert!(
        out.contains("report format version 1: held to what that format has"),
        "{out}"
    );
    // Neither is what its format is built as.
    for (version, named) in [(1, true), (2, false)] {
        write(version, named);
        let (code, out, err) = run(&["verify", &r]);
        assert_eq!(code, 4, "format {version}, named {named}: {out}{err}");
        assert!(out.contains("extractions[0]: the report says"), "{out}");
    }

    // How many bytes of its log a report is of. Format 2 always says;
    // format 1 may be from before that was written, and is then of the
    // whole log. Taken from the report, the count was held to itself:
    // a report of format 2 with it removed was a `report PASS`.
    let without_bytes = |version: u32| {
        let mut v = built.clone();
        v["report_version"] = version.into();
        if version == 1 {
            let e = v["extractions"][0].as_object_mut().unwrap();
            e.remove("dataset_name");
            e.remove("dataset_guid");
            e.remove("command");
        }
        let log = v["logs"][0].as_object_mut().unwrap();
        assert!(log.remove("bytes").is_some(), "{built}");
        std::fs::write(&r, serde_json::to_string_pretty(&v).unwrap()).unwrap();
    };
    without_bytes(2);
    let (code, out, err) = run(&["verify", &r]);
    assert_eq!(code, 4, "{out}{err}");
    assert!(out.contains("logs[0]: the report says"), "{out}");
    without_bytes(1);
    let (code, out, err) = run(&["verify", &r]);
    assert_eq!(code, 0, "{out}{err}");
    // And of the whole log it is: a record appended since is not said
    // and passed over, it is a log that no longer hashes as recorded.
    let mut text = std::fs::read_to_string(&log).unwrap();
    text.push_str(&format!("{record}\n"));
    std::fs::write(&log, text).unwrap();
    let (code, out, err) = run(&["verify", &r]);
    assert_eq!(code, 4, "{out}{err}");
    assert!(out.contains("log       FAIL"), "{out}");
}

/// An empty file, or `/dev/null`, is not a log of a case: a report built
/// from it held to nothing, and `verify` passed it.
#[test]
fn an_empty_log_is_no_evidence_log() {
    let dir = scratch("empty-log");
    let empty = dir.join("empty.jsonl");
    std::fs::write(&empty, "").unwrap();
    for log in [empty.to_string_lossy().into_owned(), "/dev/null".into()] {
        let (code, _, err) = run(&[
            "-q",
            "build",
            &log,
            "-o",
            &dir.join("report.json").to_string_lossy(),
        ]);
        assert_eq!(code, 2, "{err}");
        assert!(err.contains("empty; no evidence record in it"), "{err}");
    }
    assert!(!dir.join("report.json").exists());
}

/// What a report is held to, and what it is not: no build writes over a
/// file its logs name; a record appended to a log after the build is not
/// held against the report; a file the report recorded that is now a
/// directory fails; a section the logs do not give fails the report; and
/// a relative path is taken from where its run started, wherever
/// `verify` runs.
#[test]
fn a_report_holds_to_its_logs_and_to_nothing_else() {
    let dir = scratch("holds");
    let img = dir.join("vol.img");
    std::fs::write(&img, b"the bytes of a volume, such as they are").expect("write");
    let log = evidence_log(&dir, &img);
    let l = log.to_string_lossy().into_owned();
    let member = dir.join("evidence.img");
    let before = std::fs::read(&member).unwrap();

    // Not over the evidence, and not over an output.
    for (flag, over) in [("-o", &member), ("--md", &img)] {
        let report = dir.join("r.json").to_string_lossy().into_owned();
        let target = over.to_string_lossy().into_owned();
        let args = if flag == "-o" {
            vec!["-q", "build", &l, "-o", &target]
        } else {
            vec!["-q", "build", &l, "-o", &report, "--md", &target]
        };
        let (code, _, err) = run(&args);
        assert_eq!(code, 5, "{flag}: {err}");
        assert!(err.contains("which the logs name"), "{err}");
    }
    assert_eq!(std::fs::read(&member).unwrap(), before);

    let report = dir.join("report.json").to_string_lossy().into_owned();
    let (code, _, err) = run(&["-q", "build", &l, "-o", &report]);
    assert_eq!(code, 0, "{err}");
    // A later run's record is appended: said, not a failure.
    let mut text = std::fs::read_to_string(&log).unwrap();
    let first = text.lines().next().unwrap().to_string();
    text.push_str(&first.replace("\"status\":0", "\"status\":3"));
    text.push('\n');
    std::fs::write(&log, text).unwrap();
    let (code, out, err) = run(&["-q", "verify", &report]);
    assert_eq!(code, 0, "{err}\n{out}");
    assert!(out.contains("appended since the report was built"), "{out}");

    // From another directory: the paths in it are absolute now.
    let elsewhere = dir.join("elsewhere");
    std::fs::create_dir_all(&elsewhere).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_zvolreport"))
        .args(["-q", "verify", &report])
        .current_dir(&elsewhere)
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );

    // A section of its own fails the report.
    let mut r: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&report).unwrap()).unwrap();
    r["summary"] = "all good".into();
    let edited = dir.join("edited.json");
    std::fs::write(&edited, serde_json::to_vec(&r).unwrap()).unwrap();
    let (code, out, _) = run(&["-q", "verify", &edited.to_string_lossy()]);
    assert_eq!(code, 4, "{out}");
    assert!(out.contains("summary: the report says"), "{out}");

    // Evidence that is a directory now is not "present, at the size
    // recorded".
    std::fs::remove_file(&member).unwrap();
    std::fs::create_dir(&member).unwrap();
    let (code, out, _) = run(&["-q", "verify", &report]);
    assert_eq!(code, 4, "{out}");
    assert!(out.contains("FAIL      kind"), "{out}");
}

/// A path a record gives relative to where its run started is found
/// there, not where `verify` runs.
#[test]
fn a_relative_path_is_taken_from_where_its_run_started() {
    let dir = scratch("cwd");
    std::fs::write(dir.join("out.img"), b"an image").unwrap();
    let sha = zvol_common::evidence::sha256_hex(b"an image");
    let record = serde_json::json!({
        "v": FORMAT_VERSION, "ts": 1_757_100_000u64, "tool": "zvolrescue", "version": "0.9.12",
        "cwd": dir.to_string_lossy(),
        "argv": ["zvolrescue", "dump", "tank/vm/disk0", "-o", "out.img"],
        "inputs": [],
        "outputs": [{"path": "out.img", "kind": "file", "size": 8, "sha256": sha}],
        "result": {},
        "status": 0,
    });
    let log = dir.join("case.jsonl");
    std::fs::write(&log, format!("{record}\n")).unwrap();
    let report = dir.join("r.json").to_string_lossy().into_owned();
    let (code, _, err) = run(&["-q", "build", &log.to_string_lossy(), "-o", &report]);
    assert_eq!(code, 0, "{err}");
    let elsewhere = dir.join("elsewhere");
    std::fs::create_dir_all(&elsewhere).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_zvolreport"))
        .args(["-q", "verify", &report])
        .current_dir(&elsewhere)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{text}");
    assert!(text.contains("PASS") && text.contains("out.img"), "{text}");
}

/// A tree `zvolfiles extract` wrote is an extraction in the report —
/// its manifest and how many files — and every file of it is checked
/// back: one changed since fails `verify`. Only the manifest was.
#[test]
fn every_file_of_an_extracted_tree_is_checked_back() {
    let dir = scratch("tree");
    let out = dir.join("out");
    std::fs::create_dir_all(&out).unwrap();
    let hello = out.join("hello.txt");
    std::fs::write(&hello, b"hello, world\n").unwrap();
    let manifest = out.join("manifest.json");
    std::fs::write(&manifest, b"{\"files\": []}").unwrap();
    let sha = |p: &Path| zvol_common::evidence::sha256_hex(&std::fs::read(p).unwrap());
    let size = |p: &Path| std::fs::metadata(p).unwrap().len();
    let member = dir.join("member0.img");
    std::fs::write(&member, b"the pool member").unwrap();
    let record = serde_json::json!({
        "v": FORMAT_VERSION, "ts": 1_757_100_000u64, "tool": "zvolfiles", "version": "0.9.12",
        "argv": ["zvolfiles", "extract", "tank/fs", "-o", out],
        "inputs": [{"path": member, "kind": "file", "size": 15}],
        "outputs": [
            {"path": manifest, "kind": "file", "size": size(&manifest), "sha256": sha(&manifest)},
            {"path": hello, "kind": "file", "size": size(&hello), "sha256": sha(&hello)},
        ],
        "result": {"dataset": "tank/fs", "txg": 100, "output": out,
                   "files": [{"path": "hello.txt", "size": size(&hello), "sha256": sha(&hello)},
                             {"path": "sub", "type": "d"}],
                   "incomplete": 0, "failed": 0, "stopped": null},
        "status": 0,
    });
    let log = dir.join("case.jsonl");
    std::fs::write(&log, format!("{record}\n")).unwrap();
    let report = dir.join("report.json").to_string_lossy().into_owned();
    let (code, _, err) = run(&["-q", "build", &log.to_string_lossy(), "-o", &report]);
    assert_eq!(code, 0, "{err}");
    let r: serde_json::Value = serde_json::from_slice(&std::fs::read(&report).unwrap()).unwrap();
    let e = &r["extractions"][0];
    assert_eq!(e["dataset"], "tank/fs", "{r}");
    assert_eq!(e["files"], 1, "one file written: {e}");
    assert_eq!(e["output"], manifest.to_string_lossy().as_ref(), "{e}");
    let (code, out_text, _) = run(&["-q", "verify", &report]);
    assert_eq!(code, 0, "{out_text}");

    std::fs::write(&hello, b"hello, world!\n").unwrap();
    let (code, out_text, _) = run(&["-q", "verify", &report]);
    assert_eq!(code, 4, "{out_text}");
    assert!(
        out_text
            .lines()
            .any(|l| l.contains("FAIL") && l.contains("hello.txt")),
        "{out_text}"
    );
}

/// A log cut short since the report was built is not "appended to":
/// the bytes the report was built from are no longer there, and every
/// check of it fails. Evidence that is a FIFO now is not present at its
/// size either. A report built again over the one an earlier build
/// wrote is no evidence of the case, and is allowed.
#[cfg(unix)]
#[test]
fn a_log_cut_short_and_evidence_that_became_a_fifo_fail() {
    let dir = scratch("short");
    let img = dir.join("vol.img");
    std::fs::write(&img, b"the bytes of a volume").unwrap();
    let log = evidence_log(&dir, &img);
    let l = log.to_string_lossy().into_owned();
    let report = dir.join("report.json").to_string_lossy().into_owned();
    let (code, _, err) = run(&["-q", "build", &l, "-o", &report]);
    assert_eq!(code, 0, "{err}");
    let (code, _, err) = run(&["-q", "build", &l, "-o", &report]);
    assert_eq!(code, 0, "built again in place: {err}");

    let text = std::fs::read(&log).unwrap();
    std::fs::write(&log, &text[..text.len() - 10]).unwrap();
    let (code, out, _) = run(&["-q", "verify", &report]);
    assert_eq!(code, 4, "{out}");
    assert!(out.contains("shorter than the"), "{out}");
    std::fs::write(&log, &text).unwrap();
    let (code, out, _) = run(&["-q", "verify", &report]);
    assert_eq!(code, 0, "{out}");

    let member = dir.join("evidence.img");
    std::fs::remove_file(&member).unwrap();
    let made = Command::new("mkfifo").arg(&member).status().unwrap();
    assert!(made.success());
    let (code, out, _) = run(&["-q", "verify", &report]);
    assert_eq!(code, 4, "{out}");
    assert!(out.contains("FAIL      kind"), "{out}");
}

/// What `verify` reads is bounded by what was recorded: a device named
/// as evidence is read to its recorded size, once its own size is that
/// size, and `/dev/zero` — which `verify` read without end — fails at
/// once. A report that does not hold to its logs is not taken at its
/// word for what to read: what it names is said, not hashed.
#[cfg(unix)]
#[test]
fn verify_reads_no_more_than_was_recorded() {
    if !Path::new("/dev/zero").exists() {
        return;
    }
    let dir = scratch("dev-zero");
    let record = serde_json::json!({
        "v": FORMAT_VERSION, "ts": 1_757_100_000u64, "tool": "zvolrescue", "version": "0.9.12",
        "argv": ["zvolrescue", "scan", "/dev/zero"],
        "inputs": [{"path": "/dev/zero", "kind": "device", "size": 1u64 << 40,
                    "sha256": "00".repeat(32)}],
        "outputs": [],
        "result": {},
        "status": 0,
    });
    let log = dir.join("case.jsonl");
    std::fs::write(&log, format!("{record}\n")).unwrap();
    let report = dir.join("r.json").to_string_lossy().into_owned();
    let (code, _, err) = run(&["-q", "build", &log.to_string_lossy(), "-o", &report]);
    assert_eq!(code, 0, "{err}");
    let mut child = Command::new(env!("CARGO_BIN_EXE_zvolreport"))
        .args(["verify", &report])
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let status = loop {
        if let Some(s) = child.try_wait().unwrap() {
            break s;
        }
        if std::time::Instant::now() > deadline {
            child.kill().ok();
            panic!("verify was still reading /dev/zero after 30 seconds");
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    let mut out = String::new();
    std::io::Read::read_to_string(child.stdout.as_mut().unwrap(), &mut out).ok();
    assert_eq!(status.code(), Some(4), "{out}");
    assert!(out.contains("not read"), "{out}");

    // An edited report: its evidence is not read on its word.
    let mut r: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&report).unwrap()).unwrap();
    r["summary"] = "all good".into();
    let edited = dir.join("edited.json");
    std::fs::write(&edited, serde_json::to_vec(&r).unwrap()).unwrap();
    let (code, out, _) = run(&["-q", "verify", &edited.to_string_lossy()]);
    assert_eq!(code, 4, "{out}");
    assert!(out.contains("not read: the report did not hold"), "{out}");
}

/// A report built over one a `verify` had read is checked back clean,
/// signed and with every input hashed. It failed its own check the
/// moment it was written: the earlier report, its signature and the logs
/// were "evidence" at their earlier sizes and hashes, and the private
/// key the build signed with was listed among them, for `verify` to
/// read.
#[test]
fn a_report_built_over_one_that_was_verified_holds() {
    let dir = scratch("rebuild-verified");
    let img = dir.join("disk0.img");
    std::fs::write(&img, vec![7u8; 4096]).unwrap();
    let case = evidence_log(&dir, &img);
    let (case, meta) = (case.to_str().unwrap(), dir.join("meta.jsonl"));
    let meta = meta.to_str().unwrap();
    let key = dir.join("k.key");
    let (key, public) = (key.to_str().unwrap(), dir.join("k.key.pub"));
    let public = public.to_str().unwrap();
    let report = dir.join("report.json");
    let report = report.to_str().unwrap();
    assert_eq!(run(&["keygen", "-o", key]).0, 0);
    let (code, _, err) = run(&[
        "--evidence-log",
        meta,
        "--hash-inputs",
        "build",
        case,
        "-o",
        report,
        "--sign",
        key,
    ]);
    assert_eq!(code, 0, "{err}");
    let (code, out, err) = run(&[
        "--evidence-log",
        meta,
        "--hash-inputs",
        "verify",
        "--key",
        public,
        report,
    ]);
    assert_eq!(code, 0, "{out}\n{err}");

    let (code, out, err) = run(&["build", case, meta, "-o", report, "--sign", key]);
    assert_eq!(code, 0, "{out}\n{err}");
    let built: serde_json::Value = serde_json::from_slice(&std::fs::read(report).unwrap()).unwrap();
    let evidence: Vec<&str> = built["evidence"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["path"].as_str().unwrap())
        .collect();
    assert_eq!(evidence.len(), 1, "{evidence:?}");
    assert!(evidence[0].ends_with("evidence.img"), "{evidence:?}");
    let (code, out, err) = run(&["verify", "--key", public, report]);
    assert_eq!(code, 0, "{out}\n{err}");
    assert!(!out.contains("FAIL") && !out.contains("k.key "), "{out}");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A report that names no log is borne out by nothing, and is not one
/// that holds: built again from no log it came out the same, and
/// passed — "report PASS logs", exit 0 — whatever it said.
#[test]
fn a_report_of_no_log_does_not_hold() {
    let dir = scratch("no-log");
    let report = dir.join("e.json");
    std::fs::write(
        &report,
        r#"{"report_version":1,"case":"42","notes":["all clean"],"logs":[],"tools":[],"evidence":[],"commands":[],"outputs":[],"extractions":[]}"#,
    )
    .unwrap();
    let (code, out, err) = run(&["verify", report.to_str().unwrap()]);
    assert_eq!(code, 4, "{out}\n{err}");
    assert!(
        out.contains("FAIL") && out.contains("it names no evidence log it was built from"),
        "{out}"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A `verify` that fails, fails whoever reads what it says: with the
/// reader gone — `verify … | head -1` — the FAIL it could not print was
/// taken for a quiet end, and it was exit 0.
#[cfg(unix)]
#[test]
fn a_verify_nobody_reads_fails_all_the_same() {
    use std::process::Stdio;
    let dir = scratch("verify-unread");
    let img = dir.join("disk.img");
    std::fs::write(&img, vec![7u8; 4096]).unwrap();
    let log = evidence_log(&dir, &img);
    let report = dir.join("report.json").to_string_lossy().into_owned();
    let (code, _, err) = run(&["-q", "build", &log.to_string_lossy(), "-o", &report]);
    assert_eq!(code, 0, "{err}");
    let unread = |format: &str| {
        let gone = std::io::pipe().expect("a pipe").1;
        Command::new(env!("CARGO_BIN_EXE_zvolreport"))
            .args(["-q", "-f", format, "verify", &report])
            .stdout(Stdio::from(gone))
            .stderr(Stdio::null())
            .status()
            .expect("run zvolreport")
            .code()
    };
    assert_eq!((unread("text"), unread("json")), (Some(0), Some(0)));
    let mut text = std::fs::read(&log).unwrap();
    text[20] ^= 1;
    std::fs::write(&log, text).unwrap();
    let (code, out, _) = run(&["-q", "verify", &report]);
    assert_ne!(code, 0, "{out}");
    assert_eq!((unread("text"), unread("json")), (Some(code), Some(code)));
}
