//! The carve workspace: what a scan leaves behind for `list` and `dump`.
//!
//! `DIR` is the only thing `scan` writes. It holds the candidate index,
//! the rejection counters that make an empty index readable, the profile
//! that produced it, and the state a `--resume` picks up from.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use zfs_ondisk::carve::Profile;
use zfs_ondisk::dmu::DnodePhys;
use zfs_ondisk::Endian;

/// Index format this build writes and understands.
pub const INDEX_VERSION: u32 = 1;

/// The candidate index, `candidates.json`.
pub const INDEX: &str = "candidates.json";
/// The resume state, `state.json`.
pub const STATE: &str = "state.json";

/// The search profile as it was applied, copied into the index and into
/// the evidence record: a candidate list means nothing without the
/// filter that produced it (C-16).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProfileOut {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dnode_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volblocksize: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub levels: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub txg: Option<[u64; 2]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<[u64; 2]>,
    /// Profile fields were hard filters rather than hints.
    pub strict: bool,
}

/// What walking a candidate's tree found.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AssessmentOut {
    pub blocks_total: u64,
    pub blocks_verified: u64,
    pub blocks_holes: u64,
    pub blocks_failed: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub birth: Option<[u64; 2]>,
    /// Only a sample of the tree was walked.
    pub sampled: bool,
    /// Blocks whose space the allocator still has given out (C-06).
    #[serde(default)]
    pub blocks_allocated: u64,
    /// Blocks whose space has been released — still there, and racing
    /// whatever gets written next.
    #[serde(default)]
    pub blocks_free: u64,
    /// Blocks the space maps say nothing about.
    #[serde(default)]
    pub blocks_unknown: u64,
    /// Share of blocks that verified or are honest holes.
    pub agreement: f64,
}

/// One candidate volume.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Candidate {
    /// Short identifier, as `list` prints it and `dump` takes it.
    pub id: String,
    /// Member it was found on.
    pub device: usize,
    pub path: PathBuf,
    /// Offset of the dnode, or of the compressed block holding it.
    pub offset: u64,
    /// Slot inside that block, for a compressed hit.
    pub slot: u64,
    /// `plaintext` or `lz4`.
    pub found: String,
    pub dnode_type: String,
    pub dnode_type_code: u8,
    /// Data block size: `volblocksize` for a volume.
    pub volblocksize: u64,
    /// Tree depth.
    pub levels: u8,
    pub maxblkid: u64,
    /// Size the dnode implies: one more block than the largest block id.
    pub implied_size: u64,
    /// Newest birth transaction group among the dnode's own pointers.
    pub birth: u64,
    /// Rank in 0.0..=1.0. Not a probability, and never a licence: every
    /// block an extraction reads is still verified by its checksum.
    pub score: f64,
    /// Profile fields this candidate failed, when the profile was soft.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub profile_misses: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assessment: Option<AssessmentOut>,
    /// The dataset whose objset still points at this object, when one of
    /// them survived the scan (C-11). Not a name — the DSL directory
    /// chain that holds names lives in the MOS, which is exactly what a
    /// carve cannot reach — but a GUID that `zvoltimeline` can match.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dataset_guid: Option<String>,
    /// Creation transaction group of that dataset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dataset_creation_txg: Option<u64>,
    /// What that dataset was called, where a `roots` run in the same
    /// workspace found a MOS header that names its GUID. Joined by
    /// `list` when it shows the index; `scan` does not write it, and
    /// the index is what the scan found whatever `roots` has said since.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dataset_name: Option<String>,
    /// The size that dataset was made, if it is a volume — what the
    /// dnode cannot say, and `dump --size` takes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dataset_volsize: Option<u64>,
    /// The transaction group of the newest header that names it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dataset_last_txg: Option<u64>,
    /// What the volume's own contents say it is (C-12). A carved dnode
    /// says how many blocks it has, which is not how large the volume
    /// was made; a filesystem superblock inside it usually says that.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub contents: Vec<ContentsOut>,
    /// The dnode's own bytes, hex, so `list` and `dump` need not scan
    /// again. What they say is still only a claim: the extraction reads
    /// through the pool and checks every block against its checksum.
    pub dnode_hex: String,
    /// The other places the same dnode was found at, byte for byte: a
    /// block of dnodes is metadata, and the pool writes it twice or
    /// three times (ditto copies), apart from the copies a mirror's
    /// sides hold at one place. One dnode, one candidate: walked and
    /// extracted once, with where else it is.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub copies: Vec<CopyOut>,
}

/// Another place a candidate's dnode is at.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CopyOut {
    pub device: usize,
    pub path: PathBuf,
    pub offset: u64,
    pub slot: u64,
    /// `plaintext`, or the compression of the block it is in.
    pub found: String,
}

/// One thing recognised inside a candidate.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContentsOut {
    /// `ext2/3/4`, `swap`, `ntfs`, …
    pub kind: String,
    /// Where the signature was, in bytes from the start of the volume.
    pub at: u64,
    /// The size that signature says the volume was made for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    /// The volume label, where the format keeps one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// The candidate index.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Index {
    pub index_version: u32,
    pub pool: String,
    pub pool_guid: String,
    pub members: Vec<PathBuf>,
    pub profile: ProfileOut,
    /// The compressions the scan tried, in the order it tried them
    /// (`--compressed`); empty for the plaintext pass alone. They decide
    /// what is found as much as the profile does, and a resume goes on
    /// with the same. Absent from an index written before they were
    /// recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compressed: Option<Vec<String>>,
    /// Rejections by reason, most first.
    pub rejected: Vec<Rejection>,
    /// Rejections that came from the profile rather than from the bytes:
    /// what tells "the filter is too tight" from "there is nothing here".
    pub rejected_by_profile: u64,
    pub bytes_read: u64,
    /// Bytes of the members that could not be read and were not searched.
    #[serde(default)]
    pub unreadable_bytes: u64,
    /// Hits on one leaf of a mirror that were the same dnode, at the
    /// same place, as one already found on another (C-09), and so not
    /// listed again.
    #[serde(default)]
    pub mirror_duplicates: u64,
    /// Hits that were the same dnode, byte for byte, as a candidate met
    /// elsewhere: another copy of the block of dnodes it is in. Listed
    /// with that candidate (`copies`), not as one of their own.
    #[serde(default)]
    pub ditto_copies: u64,
    pub slots_examined: u64,
    /// Dataset dnodes the scan met, which is what can name a candidate.
    #[serde(default)]
    pub datasets_met: usize,
    /// What the pool's space maps said, when they could be read (C-06).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub space: Option<SpaceOut>,
    /// What the disk actually holds, when `--sample` asked (C-19).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub histograms: Option<Histograms>,
    /// Where a member's vdev starts, by its block pointers, when no
    /// label, uberblock or `--hints` said: the compressed pass steps
    /// from there (SPEC F-63).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub starts_by_pointers: Vec<StartByPointers>,
    /// How far the scan got: a list of candidates from a scan that
    /// stopped a twentieth of the way in reads, handed on, as the answer
    /// about the whole disk. Absent from an index written before it was
    /// recorded; `list` takes it from the state beside such an index.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress: Option<Progress>,
    pub candidates: Vec<Candidate>,
}

/// How far a scan got on each member.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Progress {
    /// Every member was read to the end of the range.
    pub complete: bool,
    /// The `--range` the scan was given, if one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub range: Option<[u64; 2]>,
    /// The offset reached on each member, in the order of `members`.
    pub reached: Vec<u64>,
    /// The size of each member in bytes; 0 for one that did not open.
    /// Empty where the index did not record it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub member_bytes: Vec<u64>,
}

/// A member's vdev start found from its block pointers.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StartByPointers {
    pub member: PathBuf,
    pub base: u64,
    /// Probes whose checksum agreed at this base, of those read.
    pub confirmed: usize,
    pub tried: usize,
}

/// What a sample of the hits looks like, so a profile can be picked from
/// the disk rather than from memory (C-19).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Histograms {
    /// Hits the histograms were built from.
    pub sampled: usize,
    /// Object types, most common first.
    pub dnode_type: Vec<Bucket>,
    /// Data block sizes.
    pub volblocksize: Vec<Bucket>,
    /// Tree depths.
    pub levels: Vec<Bucket>,
    /// Birth transaction groups, in ranges of a thousand.
    pub txg: Vec<Bucket>,
}

/// One bar of a histogram.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Bucket {
    /// What the bar is: a type name, a size, a depth, a TXG range.
    pub value: String,
    /// How many hits fell in it.
    pub count: u64,
}

/// What the space maps said about the pool.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpaceOut {
    /// Top-level vdevs whose metaslab logs were read whole and agree
    /// with what the maps declare they have given out.
    pub vdevs_read: usize,
    /// Bytes the allocator has given out across those vdevs.
    pub allocated_bytes: u64,
    /// Vdevs that could not be read, and why.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped: Vec<String>,
    /// Whether recent allocations may not be in these maps yet.
    pub may_lag: bool,
}

/// One reason, and how much it accounted for.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Rejection {
    pub reason: String,
    pub count: u64,
    /// The reason came from the search profile.
    pub profile: bool,
}

/// Where a scan got to, per member (C-08).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct State {
    pub index_version: u32,
    /// Offset reached on each member.
    pub reached: Vec<u64>,
    /// The scan finished the range it was given.
    pub complete: bool,
    /// The `--range` the scan was started with, so that a resume goes on
    /// with the same one: a resume with no range, after a scan of the
    /// second half of the members, skipped the first half unread.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub range: Option<[u64; 2]>,
    /// Offset up to which each member's slots, rejections and bytes are
    /// counted already. A walk cut short by a signal moves `reached`
    /// back to the first candidate not walked; what lies between was
    /// counted, and is not counted again.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub counted: Vec<u64>,
    /// The first candidate not walked, as `[offset, slot]`, per member:
    /// what a resume met before it on that member was listed already.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cut: Vec<Option<[u64; 2]>>,
    /// What each dataset dnode met so far leads to, per member: what a
    /// candidate is named by (C-11). A resume takes up past where these
    /// were met, and the candidates it lists are theirs as much as those
    /// listed before it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub owners: Vec<Vec<Owner>>,
}

/// The data object of a dataset, by where its first block is, with the
/// dataset's GUID and creation TXG.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Owner {
    pub vdev: u32,
    pub offset: u64,
    pub asize: u64,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub gang: bool,
    pub guid: u64,
    pub creation_txg: u64,
}

/// Read the index of a workspace.
pub fn load_index(dir: &Path) -> Result<Index, String> {
    let path = dir.join(INDEX);
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut index: Index = serde_json::from_str(&text)
        .map_err(|e| format!("{}: not a carve index: {e}", path.display()))?;
    if index.index_version != INDEX_VERSION {
        return Err(format!(
            "{}: index version {}; this build reads version {INDEX_VERSION}",
            path.display(),
            index.index_version
        ));
    }
    for c in &mut index.candidates {
        let d = c
            .dnode()
            .and_then(|d| c.against(&d).map(|()| d))
            .map_err(|e| format!("{}: {}: {e}", path.display(), c.id))?;
        // An index of a build that sized a dnode by its largest block
        // id alone is read as this one writes it.
        c.implied_size = Profile::implied_size(&d);
    }
    Ok(index)
}

impl Candidate {
    /// The dnode's own bytes, as the record carries them.
    pub fn dnode_bytes(&self) -> Result<Vec<u8>, String> {
        from_hex(&self.dnode_hex).map_err(|e| format!("dnode: {e}"))
    }

    /// The dnode the record carries.
    pub fn dnode(&self) -> Result<DnodePhys, String> {
        DnodePhys::parse(&self.dnode_bytes()?, Endian::Little).map_err(|e| format!("dnode: {e}"))
    }

    /// What the record says of its dnode, held to the dnode it carries.
    ///
    /// The type, the block size, the depth, the last block and the size
    /// they imply are read off the dnode when the scan writes the
    /// record, and `list` and `dump` took them from the record: with
    /// one of them changed — a file edited, or damaged — `dump` wrote an
    /// image of the size the record gave and said it was "implied by
    /// the dnode", and `list` showed a volume the dnode is not. A record
    /// that says of its dnode what the dnode does not is not one a scan
    /// wrote.
    fn against(&self, d: &DnodePhys) -> Result<(), String> {
        // The size as it is written now, held to the blocks the dnode's
        // tree addresses, or as it was before that: the largest block
        // id alone. The two differ for a damaged dnode only, and an
        // index holding one is still an index a scan wrote.
        let implied = if self.implied_size == Profile::claimed_size(d) {
            self.implied_size
        } else {
            Profile::implied_size(d)
        };
        let said = [
            (
                "dnode_type_code",
                u64::from(self.dnode_type_code),
                u64::from(d.object_type),
            ),
            ("volblocksize", self.volblocksize, d.datablksz()),
            ("levels", u64::from(self.levels), u64::from(d.nlevels)),
            ("maxblkid", self.maxblkid, d.maxblkid),
            ("implied_size", self.implied_size, implied),
            ("birth", self.birth, Profile::birth(d)),
        ];
        match said.iter().find(|(_, record, dnode)| record != dnode) {
            Some((field, record, dnode)) => Err(format!(
                "{field} is {record}, and the dnode in the same record says {dnode}: not an index as a scan writes it"
            )),
            None => Ok(()),
        }
    }
}

/// Hex, as the index stores a dnode.
pub fn to_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut hex = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        hex.push(char::from(DIGITS[usize::from(b >> 4)]));
        hex.push(char::from(DIGITS[usize::from(b & 15)]));
    }
    hex
}

/// Back from hex, refusing anything that is not a whole number of bytes
/// in hex digits and nothing else.
///
/// Taken two bytes of the string at a time: sliced as text, a string
/// with a character of three or four bytes in it — an index edited, or
/// damaged — was cut inside that character, and the run ended in a
/// panic. And a pair such as `+f`, which is a number to a parser of
/// numbers, is not two hex digits.
pub fn from_hex(s: &str) -> Result<Vec<u8>, String> {
    if !s.len().is_multiple_of(2) {
        return Err("odd number of hex digits".into());
    }
    let digit = |b: u8| {
        char::from(b)
            .to_digit(16)
            .map(|d| d as u8)
            .ok_or_else(|| "not hex digits".to_string())
    };
    s.as_bytes()
        .chunks_exact(2)
        .map(|pair| Ok(digit(pair[0])? << 4 | digit(pair[1])?))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_is_hex_digits_in_pairs_and_nothing_else() {
        assert_eq!(from_hex("00ff7Fa0").unwrap(), [0x00, 0xff, 0x7f, 0xa0]);
        assert_eq!(from_hex("").unwrap(), [0u8; 0]);
        assert_eq!(
            to_hex(&from_hex("0123456789abcdef").unwrap()),
            "0123456789abcdef"
        );
        assert!(from_hex("abc").is_err());
        // A number to `from_str_radix`, which takes a sign.
        assert!(from_hex("+f").is_err());
        assert!(from_hex("0x").is_err());
        // Four bytes that are one character, three and one, two and
        // two: cut as text, the first two were cut inside a character.
        for s in ["\u{1f600}", "\u{20ac}a", "\u{e9}\u{e9}", "a\u{20ac}"] {
            assert_eq!(s.len() % 2, 0, "{s}");
            assert!(from_hex(s).is_err(), "{s}");
        }
    }
}
