//! Write the member images of a pool the fuzz target `pool` read: the
//! same input, the same damage under checksums that pass
//! (`zfs_read::damaged`), as files — for `zvolrescue` and its companions
//! to be run over what the fuzzer found, or over its whole corpus.
//!
//! `cargo run -p zfs-read --example mkdamaged -- DIR INPUT` writes
//! `DIR/member0.img`, … and prints the pool and each change.

use std::path::PathBuf;

use zfs_read::damaged;

const USAGE: &str = "usage: mkdamaged DIR INPUT";

fn main() {
    let mut args = std::env::args_os().skip(1);
    let (Some(dir), Some(input), None) = (args.next(), args.next(), args.next()) else {
        eprintln!("{USAGE}");
        std::process::exit(1);
    };
    let dir = PathBuf::from(dir);
    if dir.to_string_lossy().starts_with('-') {
        eprintln!("{USAGE}");
        std::process::exit(1);
    }
    let bytes = match std::fs::read(&input) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("mkdamaged: {}: {e}", PathBuf::from(&input).display());
            std::process::exit(1);
        }
    };
    let Some((n, changes)) = damaged::changes(&bytes) else {
        eprintln!("mkdamaged: an input of no bytes names no pool");
        std::process::exit(1);
    };
    println!("pool {n}, {} change(s)", changes.len());
    for c in &changes {
        println!(
            "  {:?} + {:#x}: how {} with {:02x?}",
            c.site,
            c.offset,
            c.how % 5,
            c.bytes
        );
    }
    let members = damaged::members(&bytes).expect("an input with a first byte");
    std::fs::create_dir_all(&dir).expect("mkdir");
    for (i, img) in members.iter().enumerate() {
        let p = dir.join(format!("member{i}.img"));
        std::fs::write(&p, img).expect("write");
        println!("{}", p.display());
    }
}
