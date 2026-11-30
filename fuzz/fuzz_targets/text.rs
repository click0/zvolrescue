//! The text a run is given by hand, and the text it prints: a ddrescue
//! map, a layout in `--hints`, a time for `--before`, a list of digests,
//! a name from a pool.
//!
//! The first byte says which; the rest is the text. A layout that is
//! accepted is then read through — a block asked for at addresses that
//! are anywhere — since what it describes is whatever the file said: a
//! raidz of one, a dRAID of groups that do not divide, an `ashift` no
//! disk has.
#![no_main]

use std::path::PathBuf;
use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use zfs_ondisk::blkptr::Dva;
use zfs_read::zio::PoolReader;
use zvolrescue_io::{ddrescue, BlockSource, MemSource};

/// How many members a layout may name, and how long each is.
const MEMBERS: usize = 6;
const MEMBER_SIZE: usize = 1 << 20;

/// A directory in memory with the members a layout may name, and the
/// place the layout itself is written for `hints::load` to read: it
/// takes a file, and asks the members their lengths. One directory for
/// every run and every process — the members are the same sparse files
/// — and one layout file a process, so that runs side by side do not
/// read each other's.
fn scratch() -> &'static (PathBuf, Vec<PathBuf>) {
    static DIR: OnceLock<(PathBuf, Vec<PathBuf>)> = OnceLock::new();
    DIR.get_or_init(|| {
        let base = if std::path::Path::new("/dev/shm").is_dir() {
            PathBuf::from("/dev/shm")
        } else {
            std::env::temp_dir()
        };
        let dir = base.join("zvolrescue-fuzz-text");
        std::fs::create_dir_all(&dir).expect("a scratch directory");
        let members = (0..MEMBERS)
            .map(|i| {
                let p = dir.join(format!("m{i}"));
                let f = std::fs::OpenOptions::new()
                    .create(true)
                    .truncate(false)
                    .write(true)
                    .open(&p)
                    .expect("a member");
                f.set_len(MEMBER_SIZE as u64).expect("its length");
                p
            })
            .collect();
        (
            dir.join(format!("hints-{}.json", std::process::id())),
            members,
        )
    })
}

fn word(bytes: &[u8], at: usize) -> u64 {
    bytes
        .get(at..at + 8)
        .map_or(0, |b| u64::from_le_bytes(b.try_into().unwrap_or([0; 8])))
}

fuzz_target!(|data: &[u8]| {
    let Some((&which, rest)) = data.split_first() else {
        return;
    };
    let text = String::from_utf8_lossy(rest);
    match which % 6 {
        // A ddrescue map, for an image of any length.
        0 => {
            let Ok(map) = ddrescue::Map::parse(&text) else {
                return;
            };
            let _ = (map.said(), map.unreadable_bytes(), map.misfit());
            for size in [
                0,
                4096,
                map.extent,
                map.extent.saturating_add(1),
                1 << 40,
                u64::MAX,
            ] {
                let fitted = map.clone().for_size(size);
                let _ = (fitted.said(), fitted.misfit(), fitted.unreadable_bytes());
                let mut end = 0;
                for (start, len) in fitted.unreadable() {
                    assert!(*len > 0 && *start >= end, "{:?}", fitted.unreadable());
                    end = start.saturating_add(*len);
                    assert!(fitted.touches(*start, 1));
                }
                for (at, len) in [
                    (0, 512),
                    (size / 2, 1 << 16),
                    (size.saturating_sub(512), 4096),
                    (u64::MAX - 8, 512),
                ] {
                    let within = fitted.within(at, len);
                    assert_eq!(
                        !within.is_empty(),
                        fitted.touches(at, len),
                        "({at}, {len}) of {:?}",
                        fitted.unreadable()
                    );
                }
            }
        }
        // A layout by hand.
        1 => {
            let (file, members) = scratch();
            // The members are named `mN` in the text; here they are files.
            let mut named = text.into_owned();
            for (i, m) in members.iter().enumerate() {
                named = named.replace(
                    &format!("\"m{i}\""),
                    &format!("{:?}", m.display().to_string()),
                );
            }
            if std::fs::write(file, named).is_err() {
                return;
            }
            let Ok(hints) = zvol_common::hints::load(file, members) else {
                return;
            };
            let layout = &hints.layout;
            let assembly = layout.assemble();
            let _ = (layout.devices(), zfs_read::hints::ordered_groups(layout));
            for (i, top) in layout.tops.iter().enumerate() {
                let _ = (layout.ashift_of(i), top.leaves());
                for leaf in 0..top.leaves().len().min(4) {
                    let nv = zfs_read::hints::label_nvlist(layout, i, leaf, 100, Some(1 << 30));
                    let _ = zfs_read::hints::label_image(&nv, 0, 1 << 30);
                }
            }
            let sources: Vec<MemSource> = (0..MEMBERS)
                .map(|_| MemSource::new(vec![0u8; MEMBER_SIZE]))
                .collect();
            let devices: Vec<Option<&dyn BlockSource>> = sources
                .iter()
                .map(|s| Some(s as &dyn BlockSource))
                .collect();
            let reader = PoolReader::new(&assembly, devices).with_base_offsets(&hints.bases);
            for vdev in 0..layout.tops.len().min(4) as u32 {
                for (offset, asize, psize) in [
                    (0, 4096, 4096),
                    (0x1_0000, 0x3000, 0x2000),
                    (512, 512, 512),
                    (MEMBER_SIZE as u64 - 4096, 8192, 8192),
                    (u64::MAX - 511, 1 << 20, 1 << 17),
                    (1 << 62, 0, 0),
                ] {
                    let dva = Dva {
                        vdev,
                        offset,
                        asize,
                        gang: false,
                    };
                    let _ = reader.read_dva(&dva, psize);
                    let _ = reader.salvage_dva(&dva, psize);
                }
            }
        }
        // A time, and a time printed and read back.
        2 => {
            if let Some(t) = zvol_common::timefmt::parse_timestamp(&text) {
                // What a calendar of four-digit years can print is read
                // back as what it was.
                if t < 253_402_300_800 {
                    let printed = zvol_common::timefmt::iso8601(t);
                    assert_eq!(
                        zvol_common::timefmt::parse_timestamp(&printed),
                        Some(t),
                        "{printed}"
                    );
                }
            }
            let _ = zvol_common::timefmt::iso8601(word(rest, 0));
            let _ = zvol_common::timefmt::iso8601_ns(word(rest, 0) as i64, word(rest, 8) as u32);
            let _ = zvolrescue_io::medium::iso8601(word(rest, 0));
        }
        // Lists and names an option takes.
        3 => {
            let _ = zfs_read::hash::Extra::parse(&text);
            let _ = zfs_read::carve::Found::named(&text);
            let _ = zfs_read::carve::Codec::named(&text);
            let _ = zfs_ondisk::draid::spare_id_from_name(&text);
            let _ = zfs_ondisk::features::support(&text);
            let _ = zfs_ondisk::features::unaccounted(
                &text.split(',').map(str::to_string).collect::<Vec<_>>(),
            );
            let _ = zfs_ondisk::props::describe(&text, word(rest, 0));
            let _ = zfs_read::zpl::is_component(rest);
            // A key given as text; one given as a file is not opened here.
            if let Some(hex) = text.strip_prefix("hex:").filter(|h| !h.starts_with('@')) {
                let _ = zfs_read::crypt::KeyMaterial::from_spec(&format!("hex:{hex}"));
            }
        }
        // A name from a pool, printed: nothing unseen is left in it, a
        // name that is all seen and has no code written out in it is
        // printed as it is, and the line that carries it shows it no
        // further. A line is the same shown twice.
        4 => {
            let hidden = |c: char| c.is_control() || zvol_common::text::unseen(c);
            let shown = zvol_common::text::shown(&text);
            assert!(!shown.chars().any(hidden), "{shown:?}");
            if !text.chars().any(hidden) && !text.contains("\\u{") {
                assert_eq!(shown, text);
            }
            assert_eq!(zvol_common::text::line(&shown), shown);
            let line = zvol_common::text::line(&text);
            assert!(!line.chars().any(hidden), "{line:?}");
            assert_eq!(zvol_common::text::line(&line), line);
            let _ = zvol_common::text::shown_path(std::path::Path::new(&*text));
            let _ = zvol_common::shell_quote(&text);
        }
        // Normalisation of a file name, as a dataset asks for it.
        _ => {
            for form in 0..8u64 {
                if let Some(n) =
                    zfs_read::zpl::Normalization::from_property(form << 1 | u64::from(which >> 7))
                {
                    let _ = n.apply(&text);
                }
            }
        }
    }
});
