# Companion tools — Technical Specification

**Status:** Draft v0.1 · **Date:** 2026-09-06 · **Parent:** [SPEC.md](SPEC.md) §3.0, §7.1

**Ukrainian version:** [COMPANIONS.uk.md](COMPANIONS.uk.md)

The main binary `zvolrescue` does one job (SPEC §3.0). Everything marked ◇
in SPEC §5 is done by one of four companion binaries specified here. All
of them live in this repository and workspace (decision D-3 in SPEC §13):
one version number, one release tarball, one CI, one FreeBSD port that
installs all binaries.

Each companion tool is as atomic as the main one: one job, one static
binary, no configuration, no daemon, read-only on evidence, pure runs.
They never call each other; they exchange data only through files the
user names on the command line.

---

## 1. Common contract

Everything in this section is implemented once in the `zvol-common`
library crate and inherited by all five binaries.

### 1.1 Arguments

| Convention | Meaning |
|---|---|
| `POOLSPEC` | as in SPEC §7: devices, `--image FILE` (repeatable), `--pool-guid GUID`. A required `DATASET` always precedes it, because the member list is variable-length. |
| `-f, --format text\|json` | text for humans (default), one JSON document on stdout for machines |
| `-v` / `-q` | verbosity up / down, repeatable |
| `--evidence-log FILE` | append one JSON Lines record per run (§1.3) |
| `--no-color` | no ANSI colour; also implied when stdout is not a terminal |
| `--txg N` / `--before TS` | TXG selection, same semantics as `zvolrescue list` |
| `--key KEYSPEC` | dataset encryption key, same forms as `zvolrescue dump` |
| `-o PATH` | output file or directory; refused with exit 5 if it resolves onto evidence |

### 1.2 Exit codes

Identical to SPEC §7: `0` ok, `1` usage, `2` evidence unreadable, `3` pool
unrecoverable at TXG, `4` completed with errors, `5` refused (would write
to evidence). Tools that scan for a long time add `6` = interrupted with a
resumable state file written: a SIGINT or SIGTERM ends `zvolcarve scan` at
the next chunk and `zvolcarve dump` at the next block with the state
written, and `zvolfiles extract` at the next entry or block with the
manifest saying what was written; a second signal is the default action.

### 1.3 Evidence log record (format version 1)

One JSON object per line, appended, never rewritten:

```json
{"v":1,"ts":1757100010,"tool":"zvolcarve","version":"0.3.0","host":"rescue1",
 "argv":["zvolcarve","scan","--image","disk0.img","-o","/case42/carve"],
 "inputs":[{"path":"disk0.img","size":68719476736,"sha256":"…"}],
 "outputs":[{"path":"/case42/carve/cand-0007.img","size":10737418240,"sha256":"…"}],
 "result":{…tool-specific, identical to the -f json document…},
 "status":0}
```

* `inputs[].sha256` is present only when `--hash-inputs` was given (hashing
  multi-TB evidence is slow; the user chooses).
* `outputs[].sha256` is always present: every tool hashes what it writes,
  and lists every file it writes — `zvolfiles extract` each file of the
  tree beside its manifest, `objects` each object beside its index.
* `cwd` is the directory the run started in, which a relative path in
  `argv`, `inputs` and `outputs` is relative to; absent from records
  written before it existed.
* A device among the inputs is not hashed even with `--hash-inputs`: that
  is a read of every sector outside the run's own (N-10). Its `size` is
  the device's own.
* `inputs` lists everything the run read beside the members: each
  imager's map (`--map`, SPEC F-72) and the `--hints` file (F-65).
* `layout` is the layout a run read the pool through when `--hints` gave
  it — the hints file, whether `--search-order` was asked, the `ashift`
  and each top-level vdev with its members by name in the order read, the
  order the search settled on included, which no argument says; a vdev
  whose `ashift` is its own and not the pool's carries it. Absent when
  the labels gave the layout.
* `zvolreport` consumes these records; nothing else reads them.

### 1.4 Read-only invariants

SPEC §8.3 applies unchanged: the only path from an input name to a file
descriptor is `zvolrescue-io`, which opens `O_RDONLY`; no
`std::process::Command`, no network; `#![forbid(unsafe_code)]` outside
`zvolrescue-io`.

---

## 2. `zvoltimeline` — what happened to this pool, and when

### 2.1 Job

Turn the TXGs that still exist on disk into a human-readable history of
the pool: which datasets, zvols and snapshots existed at each TXG, when
they appeared, were renamed or disappeared, which hosts imported the pool,
and — for anything destroyed — the last TXG that still had it, as a
ready-to-run `zvolrescue dump` command.

Answers UC-3 and the first question of UC-1 ("when did it disappear?").

### 2.2 CLI

```
zvoltimeline POOLSPEC [--from TXG] [--to TXG] [--dataset NAME|GUID]
                      [--pending] [--hash-inputs] [-f text|json] [-o FILE]
```

Text output is one line per event, oldest first:

```
TXG       TIME                  EVENT      OBJECT                     DETAILS
4816201   2025-09-05T19:17:40Z  created    pool/vm/disk0              zvol 32G lz4 sha256
4816229   2025-09-05T19:20:05Z  snapshot   pool/vm/disk0@before-upgrade
4816230   2025-09-05T19:20:10Z  host       —                          hostid 0x1a2b3c4d "vmhost2"
4816231   2025-09-05T19:20:15Z  destroyed  pool/vm/disk0              last seen txg 4816230 → zvolrescue dump … --txg 4816230
4816232   —                     unreadable —                          MOS blocks overwritten
```

### 2.3 Requirements

| ID | Pri | Requirement |
|---|---|---|
| T-01 | M | Enumerate every TXG that has a valid uberblock in any label of any member (SPEC F-04), plus the checkpoint TXG if present — and, with `--roots`, the TXGs of the object-set headers `zvolcarve roots` found (SPEC F-64), which reach back past the rings and are the whole history where no uberblock is left. Such a TXG says no time, and its events carry none (`carved_txgs`). |
| T-02 | M | For each TXG, list datasets with GUID, type, name, creation TXG (reusing `zfs-read` dsl; SPEC F-11/F-12). |
| T-03 | M | Diff consecutive TXGs into events: `created`, `destroyed`, `renamed` (same GUID, new name), `snapshot`, `snapshot-destroyed`, `clone`, `promoted`. |
| T-04 | M | A TXG whose MOS can no longer be read (blocks reused) is reported as `unreadable`, with the first failing block, and never aborts the run. A TXG where only part of the dataset tree reads is `unreadable` too, naming what did not; what was there at the TXG before, in that part, is taken as unchanged — never `destroyed` there and `created` again at the next. |
| T-05 | M | For every `destroyed` event, print the last TXG that still referenced the object and the exact `zvolrescue dump` command line. |
| T-06 | S | `host` events from label nvlists: `hostid`, `hostname`, label TXG — detects imports on another machine. |
| T-07 | S | `--pending` (SPEC F-15): per TXG, size of the free bpobj / deadlists that still hold blocks of destroyed datasets, so the user can judge whether data is still physically present. |
| T-08 | S | `--dataset` filters events to one object (by name at any TXG, or GUID). |
| T-09 | S | Property changes (`compression`, `volsize`, `encryption` …) as `property` events at `-v`. |
| T-10 | M | Deterministic output ordering: TXG, then event kind, then object GUID. |
| T-11 | S | Memory bound: only two TXG snapshots of the dataset list are held at a time. |

### 2.4 Acceptance

Fixture pool with a scripted history (create, snapshot, rename, destroy at
recorded TXGs, imported on two hostids): the event list equals the script,
and the `dump` command printed for the destroyed zvol recovers it
bit-exact.

*Status: T-01…T-11 are implemented and run in CI on
the mirror fixture (three transaction groups, the volume destroyed at the
newest): the event list is the scripted one, and the `dump` command the
tool prints recovers the volume with the SHA-256 the end-to-end step
already pins. The pool checkpoint (T-01) is read from the MOS object
directory of the newest transaction group that reads and is a
`checkpoint` event; a fixture whose checkpoint has left the ring has the
volume destroyed since last seen at it. `--pending` (T-07) reports how much space ZFS has finished with but has
not freed: the pool's `free_bpobj` and every dataset's deadlist, read
from their bonus buffers so the answer costs no walk. While a block is
still accounted for there it has not been reallocated, which is the
difference between a destroyed dataset that can still be recovered and
one that cannot. The number is cross-checked against `zdb`'s own bpobj
accounting on every `ztest` pool in CI. Property events (T-09) are
reported for the properties this reader knows — `volsize`,
`volblocksize` and the encryption suite — rather than for every dataset
property. A `ztest` pool exercises the
same code on real on-disk bytes, including transaction groups whose MOS
can no longer be walked, but scripts no history of its own.*

---

## 3. `zvolcarve` — find zvols that no uberblock points to any more

### 3.1 Job

When the uberblock ring has already rolled past the last TXG that
referenced a dataset, `zvolrescue list` cannot see it. `zvolcarve` scans
raw vdev space for surviving ZFS metadata — dnodes of type `DMU_OT_ZVOL`
and the indirect-block trees under them — rebuilds candidate zvols,
scores them, and extracts the ones the user picks with exactly the same
semantics as `zvolrescue dump` (same library code, same output format,
same evidence record).

### 3.2 CLI

```
zvolcarve scan    POOLSPEC -o DIR [--range VDEV:START-END]
                                  [--volblocksize BYTES] [--levels N]
                                  [--txg FROM..TO] [--size MIN..MAX]
                                  [--dnode-type TYPE...] [--profile FILE]
                                  [--like DATASET] [--strict-profile]
                                  [--resume] [--hash-inputs] [-f text|json]
zvolcarve list    DIR                      show candidates found by a previous scan
zvolcarve dump    DIR CANDIDATE -o OUT.img [--strict] [--key KEYSPEC] [--resume]
```

`DIR` is the carve workspace: a candidate index (`candidates.json`), the
raw hit log, and the resumable scan state. It is the only thing `scan`
writes.

### 3.3 Requirements

| ID | Pri | Requirement |
|---|---|---|
| C-01 | M | Scan every member (or `--range`) at `ashift` granularity — at every 512-byte sector where no label or hint says the ashift — streaming, bounded memory; progress on stderr. A block device is refused (exit 5) without `--surface-scan-on-device`: a surface scan is what a failing disk survives least (SPEC N-10). |
| C-02 | M | Recognise dnode blocks by structural validation: `dn_type` in the known set, `dn_indblkshift` 9–17, `dn_nlevels` 1–7, `dn_nblkptr` 1–3, known checksum/compression codes, DVAs inside the vdev; every field range from OpenZFS `dnode.h`. |
| C-03 | M | Recognise indirect blocks: arrays of block pointers whose DVAs lie inside member vdevs and whose birth TXGs are mutually consistent. |
| C-04 | M | From each `DMU_OT_ZVOL` dnode, walk its tree, verify checksums, and build a candidate: estimated `volsize`, birth-TXG range, share of blocks that verified, share of blocks already overwritten by newer data. |
| C-05 | M | Score candidates (checksum agreement, contiguity, birth consistency, overwrite share) and sort by score; explain the score in `-v`. |
| C-06 | S | Detect overwritten blocks by checking each DVA against the space map of the newest importable TXG when available. |
| C-07 | M | `dump` is byte-for-byte the `zvolrescue dump` pipeline (sparse output, `--strict`, `--resume` from the same state file — the candidate id where the dataset name goes — a SIGINT ending the run at the next block with the state written and exit 6, evidence record); unreadable blocks become zeros and are logged. |
| C-08 | M | `scan --resume` continues from the state file; interruption exits 6, whether the cap on candidates stopped the scan or a SIGINT did (at the next chunk; members not reached keep what an earlier run reached). The index says how far the scan got (`progress`) and which compressions it tried (`compressed`): `list` says when it is the list of part of a scan, and a resume with other compressions, or from a state that is not this scan's, is refused. |
| C-09 | S | Mirror members are scanned once (identical copies), RAIDZ/dRAID members are scanned with parity reconstruction (phase 3+). A dnode found again elsewhere, byte for byte — another of the two or three copies the pool writes of a block of dnodes — is the same candidate, listed once with where else it is (`copies`, counted as `ditto_copies`). |
| C-10 | S | Compressed metadata: try lz4/zstd/gzip/lzjb on candidate blocks whose plaintext validation fails. |
| C-11 | S | Also record `DMU_OT_OBJSET`/dataset dnodes found, so a candidate can be named when its DSL metadata survived. |
| C-12 | C | Signature carving inside candidate data (UFS/ext4/NTFS superblocks, SPEC F-43) to bound `volsize` when metadata is gone. |

#### The search profile

A pool that has lived through a hundred thousand transaction groups holds
far more recognisable metadata than belongs to the object being looked
for: dnodes of every dataset that ever existed, indirect blocks of every
generation of every tree. Structural validation (C-02) only says "this is
a dnode"; it does not say "this could be the 300 GB volume that was lost".
The operator usually knows the second thing — the volume's block size, how
deep its tree had to be, roughly when it was written, roughly how big it
was — and that knowledge is what turns a scan of millions of hits into a
handful of candidates.

The profile is a **filter, never an assumption**: it decides what is worth
following, and nothing that is extracted is trusted because it matched a
profile. Every block handed to `dump` is still verified by its own
checksum, exactly as in the main binary.

| ID | Pri | Requirement |
|---|---|---|
| C-13 | M | A **search profile** narrows what counts as a candidate *at recognition time*, before any tree is walked or scored: `--volblocksize` (data block size), `--levels` (`dn_nlevels`, i.e. tree depth L0…Ln), `--txg FROM..TO` (birth-TXG window), `--size MIN..MAX` (estimated `volsize`), `--dnode-type` (default `zvol`). Applying it during recognition rather than after is the point: a search for one 300 GB volume must not pay to walk the trees of everything else in the pool. |
| C-14 | M | Every profile field is optional and independent; an absent field filters nothing. A profile that matches nothing must be visibly a *rejection*, not an absence: the run reports how many hits each field rejected, so "0 candidates, 4.2 M dnodes rejected by volblocksize" is distinguishable from "there is nothing on this disk". |
| C-15 | M | Rejection counters per reason — dnode type, `indblkshift`, `nlevels`, `nblkptr`, DVA outside any member, birth TXG outside the window, size outside the range, checksum/compression code unknown — on stderr as progress and in the JSON result, so the operator can see which single field is too tight and loosen exactly that one. |
| C-16 | S | `--profile FILE`: the same fields as a JSON document, so a case can be re-run, reviewed and shared; the profile as applied is copied verbatim into the evidence record (§1.3), because a candidate list means nothing without the filter that produced it. |
| C-17 | S | `--like DATASET`: read `volblocksize` and `volsize` from a volume that *still* exists in the pool and use them as the profile: the block size as it is, the size as the most a candidate's can be. In most incidents the lost volume was created like its neighbours, and a surviving sibling is a better source for these numbers than the operator's memory. What a sibling cannot say is how much of the lost volume was written, and that is what a dnode is measured by — its size is one block past the highest written, its `nlevels` what that block needed — so neither is taken as the sibling's own. |
| C-18 | S | Profile fields are *hints* by default: a hit that fails a soft field is still recorded, with the failing field named, and ranked below the ones that matched, so a wrong guess costs ranking rather than the whole recovery. `--strict-profile` turns them into hard filters for the cases where the operator is certain and the scan would otherwise be too slow. |
| C-19 | C | Auto-profile: with no profile given, `scan --sample N` reads the first N hits and reports the histograms of `volblocksize`, `nlevels` and birth TXG it saw, so the operator can pick a profile from what is actually on the disk instead of guessing. |
| C-20 | S | `roots`: find the MOS when no uberblock survives (SPEC F-64). Scan for `objset_phys_t` of type `DMU_OST_META`, walk the DSL from each one found, and rank by how much of the pool came out with the birth of its pointers to separate the ones that walked equally well. A header that yields nothing is still reported, with the reason it gave: "found but unreadable" and "not found" are different answers. One header is listed once, with where its copies are — the other sides of a mirror, the three places the MOS is written to, the parity of a one-sector block on a raidz. The newest header a pool walks out of is named whatever its rank (`newest`): once a dataset has been destroyed the roots before it yield more, and the pool's last state ranks last. A list cut by `--max-roots` says so (`truncated`, `found`). The file it writes is what the other programs read the pool by when no uberblock is left: `zvolrescue list` and `dump`, `zvolfiles` and `zvoltimeline` take it with `--roots` and read at each header a pool walked out of as at a transaction group, and `scan --like` reads a sibling there; the command that lists the pool so is printed after the list. A header found with no layout to walk it by — no label, no `--hints` — is taken by them too and walked through the layout they are given, and `--search-order` finds a raidz's member order from such headers; the command printed then gives the layout with `--hints`. |
| C-21 | C | `zeropoint`: where the vdev begins, from the pointers alone (SPEC F-63). Collect the block pointers a scan meets, then test a candidate base by reading where each pointer says its block is and checking that the bytes hash to what the pointer carries. Salted checksums are left out: their salt lives in the MOS, which cannot be read until the base is known. Reported as agreements out of probes read, because a shifted base can still line a pointer up with a different block of identical content — above all with the pointer's own second copy: metadata is written two or three times, the copies often one metaslab apart, and a base wrong by that distance agrees with every pointer that has one. Those agreements are said to be the first base's (`copies_of_first`), and `scan`, which takes a start only when it has twice the agreements of any other, does not hold them against it. |

### 3.4 Acceptance

Fixture: create a zvol with known content, destroy it, write enough
unrelated data to rotate all 128 uberblocks past it without reusing its
blocks. `zvolrescue list` no longer shows it; `zvolcarve scan` finds one
candidate scoring ≥ 0.95; `zvolcarve dump` produces an image whose SHA-256
equals the original.

For the profile: the same fixture with three more zvols of other block
sizes and sizes present in the pool. A scan with no profile finds all
four candidates; a scan with the destroyed volume's `--volblocksize` and
`--size` finds it and reports the other three as rejected, naming the
field that rejected each; a profile that matches none of them reports
zero candidates *and* a non-zero rejection count for the field at fault.
The extracted image is bit-identical in every case, because the profile
never touches what `dump` verifies.

*Status: C-01…C-21 are implemented — C-06, C-09, C-11, C-12 and C-19
each have a CI step of their own, and C-20 and C-21 are `roots` and
`zeropoint` — and the acceptance run is a CI step on a fixture where the
volume is on the members and no uberblock mentions it at any
transaction group: `zvolrescue list` shows only `tank` and `tank/vm`,
`zvolcarve scan` ranks the volume's dnode first, and `zvolcarve dump`
produces the SHA-256 the walked extraction already pins. Also checked
there: every candidate that failed the profile ranks below every one
that matched it, an empty result names the field that emptied it, a
profile taken off a surviving sibling carries its numbers, and an
interrupted scan resumed equals one pass.

Two details of the fixture rather than of the tool: its volume's dnode
has one level and more blocks than its pointers cover, which is not a
shape OpenZFS writes, so it loses part of its structural score and lands
at 0.94 rather than the ≥ 0.95 this section asks for — the shape test
that costs it is the correct one, and it still ranks first by a wide
margin. And the size a carved volume is extracted at is the one its
dnode implies, since the `zvol_prop` ZAP that knew `volsize` is not
reachable from a carved dnode; `--size` gives the real one when it is
known.

C-09 holds for RAIDZ and dRAID with one exception, and CI covers it on a
raidz2 fixture: a dnode is 512 bytes and lies whole inside one
allocation sector on one column, so recognising one on a member works
there exactly as on a mirror, and the extraction goes through the pool,
so it reconstructs from parity with members missing — the same image
came out of a raidz2 carve with two of four members left out. The
exception is the compressed pass: a compressed block is split across
columns, so no member holds one contiguously and only mirrors and single
disks find compressed metadata by scanning raw bytes. Reading logical
space instead would fix that, and needs a per-block-size mapping to be
worth its cost.

C-11 and C-19 are implemented and covered in CI. A carved dnode carries
no name — names live in the DSL directory chain in the MOS, which is what
a carve cannot reach — so the scan keeps every dataset dnode it meets,
whatever the profile asked for, and a candidate is named by the GUID and
creation transaction group of the dataset whose objset still points at
it. That is enough to match against a `zvoltimeline` line, and against
what `roots` found: every MOS header it walks says what each dataset
GUID was called and how large a volume was made, `roots.json` keeps
that table over all the headers, and `list` and `dump` name a
candidate by it when both are in the workspace — a volume destroyed
since by the roots from before it was. `--sample N`
reports what the first N hits actually look like — object types, block
sizes, tree depths and birth transaction groups — so a profile can be
picked from the disk rather than from memory.

C-06 is implemented. Every metaslab's space map is replayed into a set
of ranges, and each block a candidate claims is asked about: the space is
either still given out or released. Neither is a verdict on the data —
the checksum is, and ranking already reads every block — so it does not
move a candidate's score. What it adds is the difference between
*rewritten* and *freed but not yet rewritten*: data that verifies today
and may not tomorrow, which is the difference between a recovery worth
starting now and one that is already too late.

Two things to know about the answer. It lags: the pool keeps recent
allocations in log space maps that have not been flushed into the
metaslabs, so space given out in the last few transaction groups can
still read as free — the error is one-directional and the report says so
(`may_lag`). And a vdev whose configuration does not say where its
metaslabs are — a layout given by hand — is skipped by name, with its
blocks reported as unaccounted for rather than as free.

The decoder is checked in CI against the one number ZFS maintains
independently of the log it keeps: `smp_alloc` in each map's header.
Replaying every metaslab of every `ztest` pool comes to the byte that
zdb reads out of those headers.

C-12 is implemented, and it answers the question a carve otherwise
cannot. A dnode says how many blocks an object has, which is not how
large the volume was made: a volume whose tail was never written has
fewer. What is *inside* it usually does say — nearly every filesystem
writes a superblock at a fixed offset near the front, carrying the size
it was made for. ext2/3/4, swap, XFS, btrfs, NTFS, FAT32 give a size;
UFS2, LUKS, a GPT and a nested ZFS label are recognised without one,
because a guess with no number is honest and an invented number is not.

`dump` takes its size from `--size` first, then from what the volume
holds, then from what the dnode implies — and says which. On the
fixture, whose volume carries an ext4 superblock made for 32 MiB while
its dnode has three 8 KiB blocks, a carve with no size given produces
the same image as the walked extraction, byte for byte.

What a dnode implies is one block past its largest block id, and no more
blocks than its tree addresses: ZFS adds a level before it writes a
block the tree could not reach, so an id past them is a damaged dnode's.
It sizes nothing — not the candidate in `list`, not the walk that
assesses it, not the image — and `dump` says that it was passed over.
Taken at its word, an id changed in two bytes made the fixture's volume
an image of 24576 TiB, written a hole at a time.

The signatures are checked in CI against filesystems the runner really
makes with `mkfs.ext4` and `mkswap`, which is the one place this can be
checked against something other than our own opinion.

C-10 is implemented for all four codecs, and the reason it is not
lz4 alone is that the failure of an lz4-only scan is silent. A pool made
before the `lz4_compress` feature stores its metadata in lzjb; a scan
that tries lz4 and nothing else finds no dnodes on it at all — which
looks exactly like a member that never held any. So `scan` tries lz4,
lzjb, gzip and zstd by default, and `--compressed` names which of them
to try: a subset when the pool's history is known, `none` for the
plaintext pass alone. An unrecognised name is refused with exit 1 rather
than quietly dropped, because a typo that silently disables a codec is
the same silent failure again.

Each codec is first asked whether the bytes could be its own — lz4's
four-byte big-endian length, with zeros after its frame to the end of
the sector as OpenZFS fills one out, gzip's method-and-check byte pair,
zstd's length and library version — and what passes is read out once, to
the largest size looked for. The size it comes out at is the block's,
if it is one of a dnode block's (16, 32, 128 KiB) or of an object-set
header's (1, 2, 4 KiB): on a pool of 512-byte sectors the MOS header is
stored compressed, and `roots` finds it by this pass or not at all.
lzjb has neither a header nor an end, so every offset is tried — but
for one that starts with nine zeros, which its compressor never writes
and a disk's unwritten part is made of — and its stream is a block of
the largest size it reaches on fewer bytes than that. Over 100 MB of a
`ztest` member with 4 KiB sectors the plaintext pass alone takes 0.02 s
and lz4 adds 0.45 s; lzjb, gzip and zstd add 0.01 s between them. With
512-byte sectors there are eight times the offsets to try: lz4 adds
1.6 s and zstd 0.15 s. That is the price of not having to know in
advance what wrote the pool.*

---

## 4. `zvolreport` — one document that a third party can check

### 4.1 Job

Consolidate the evidence logs written by the other tools into a single
report with a verifiable hash chain: what evidence was examined, by which
tool versions, with which commands, what was extracted, and whether every
file still matches its recorded hash.

### 4.2 CLI

```
zvolreport build   LOG... -o report.json [--md report.md] [--case ID] [--examiner NAME]
                          [--note TEXT]... [--sign KEYFILE] [--signature report.json.sig]
zvolreport verify  report.json [--evidence-root DIR] [--outputs-root DIR]
                          [--key KEYFILE] [--signature report.json.sig]
zvolreport keygen  -o KEY [--public KEY.pub]
```

### 4.3 Requirements

| ID | Pri | Requirement |
|---|---|---|
| R-01 | M | Parse evidence records of format version 1 (§1.3) from any number of logs; reject unknown versions with a clear message. |
| R-02 | M | Report sections: case metadata; evidence list (path, size, hash if known); tool versions; every command in chronological order with status; pool summary and TXG window (from `scan` records); extractions (dataset, TXG, output, size, hash, error count, and the command each is of — a volume dumped, interrupted and resumed is three rows that read alike; a carved volume also by what the pool called it, where the run that carved it knew); warnings. The report says which format it is of (`report_version`, 2), and `verify` builds one of an older format again as that format had it. |
| R-03 | M | `build` is pure: the same logs and flags produce the same `report.json` byte for byte (timestamps only from the records). |
| R-04 | M | `verify` recomputes SHA-256 of every output listed and of every input that has a recorded hash; prints a per-file PASS/FAIL table; exit 4 on any FAIL. |
| R-05 | S | Markdown rendering (`--md`) suitable for attaching to a ticket or a forensic case file. |
| R-06 | S | Detect gaps: extractions whose TXG is outside the recorded TXG window, outputs never hashed, records from mismatched tool versions. |
| R-07 | C | Sign `report.json` with an ed25519 key (`--sign KEYFILE`) and verify the signature. |

### 4.4 Acceptance

Run UC-1 end-to-end with `--evidence-log`; `zvolreport build` lists every
command and hash; modifying one byte of the extracted image makes
`zvolreport verify` fail with exit 4 naming that file.

*Status: R-01…R-07 are implemented and that acceptance run is a CI step
on the mirror fixture — `scan`, `zvoltimeline` and `dump` into one log,
then `build`, then `verify` before and after a byte is changed, and
again with the image removed. `build` is checked to be byte-identical on
a second run (R-03); a record whose format version is not 1 fails the
build rather than being skipped (R-01). A line that is not JSON at all
— what a run killed while it wrote leaves behind — is left out by
number, named in the warnings and in the report's `logs[].left_out`,
and the build exits 4; refusing the whole log for it lost every record
around it. The log's hash is taken of the bytes the records were read
from, in the same read. `verify` does not stop at the logs' hashes: when
every log is as recorded it builds the report from them again (R-03) and
compares every section — logs, tools, hosts, evidence, commands, pools,
outputs, extractions, warnings, and no section besides — with the
report it was given, so an unsigned report edited to match a changed
image fails on the row `report`; the Markdown escapes everything that
comes from a log or a pool, so a forged dataset name cannot write a
section of its own into it.

R-07 is implemented, and the point of it is that the signature outlives
this tool. `build --sign KEY` signs the exact bytes of `report.json` with
Ed25519 and leaves the raw 64 bytes beside it; `verify --key KEY.pub`
checks them. The keys are in the form OpenSSL writes and reads —
unencrypted PKCS#8 for the private half, SubjectPublicKeyInfo for the
public one, both PEM or bare DER — so a third party with no copy of
`zvolrescue` can check the report with

```
openssl pkeyutl -verify -pubin -inkey key.pub -rawin \
    -in report.json -sigfile report.json.sig
```

and `keygen` writes a pair OpenSSL reads back as its own. That is what
CI checks, in both directions: OpenSSL verifies a signature this tool
wrote, this tool verifies one OpenSSL wrote, and the public key each
derives from the other's private key is byte-identical. A signature only
its author's tool can check is not a chain of custody, it is a habit.

The signature is checked before the document is parsed, because it is
over bytes and needs no parse — and because a report somebody edited
often stops being JSON at all, where "not a report" would be a poor way
to say "this was changed". A wrong key, an edited value, an appended
byte and a missing signature file each exit 4, the same code a broken
hash gets, since all four are the same failure: what is here cannot be
shown to be what was written. The Markdown rendering is not signed; it
is a rendering, and R-03 is what lets a doubter make it again.*

---

## 5. `zvolfiles` — files out of filesystem datasets

### 5.1 Job

The main binary treats a filesystem dataset as an object dump at most.
`zvolfiles` understands the ZFS POSIX layer: directories, files, symlinks,
extended attributes, ownership and timestamps — and extracts a directory
tree, or a raw object dump when the ZPL metadata is too damaged.

### 5.2 CLI

```
zvolfiles list     DATASET POOLSPEC [--txg N] [--key KEYSPEC] [PATH] [-R]
zvolfiles extract  DATASET POOLSPEC [--txg N] [--key KEYSPEC] [PATH...] -o DIR
                                    [--strict] [--preserve owner,times,xattr]
zvolfiles objects  DATASET POOLSPEC [--txg N] [--key KEYSPEC] -o DIR
```

### 5.3 Requirements

| ID | Pri | Requirement |
|---|---|---|
| Z-01 | M | Read the ZPL master node, root directory, and both micro-ZAP and fat-ZAP directories. |
| Z-02 | M | Decode system attributes (SA layout) for size, mode, uid/gid, times, link count; fall back to legacy `znode_phys` bonus. |
| Z-03 | M | Regular files including sparse regions; symlinks (SA-embedded and object-based). |
| Z-04 | S | Extended attributes: directory-based (`xattr=on`) and SA-based (`xattr=sa`). |
| Z-05 | M | Manifest `manifest.json` in the output directory: every extracted path with size, mode, owner, times, SHA-256, and the error count for that file. A file or object whose last hole is longer than 1 TiB — a damaged size, almost surely — is written with the data it has and made as long as it is said to be, and is not hashed: `not_hashed` says why. One longer than the output's filesystem takes in a file is refused before anything of it is read, and the run goes on to the next. |
| Z-06 | M | Unreadable blocks become zeros with the range logged (SPEC F-33); `--strict` aborts instead. |
| Z-07 | S | Hard links restored as hard links inside the output directory when both paths were extracted. |
| Z-08 | S | `objects` (SPEC F-29): one file per object plus `objects.json` with dnode metadata — the fallback when Z-01 fails. |
| Z-09 | S | `casesensitivity`, `normalization` and `utf8only` dataset properties honoured when matching `PATH`. |
| Z-10 | C | Large dnodes, the spill block a layout overflows into, and project ids; other feature-flag extensions to the SA layout. |
| Z-11 | M | A SIGINT or SIGTERM ends `extract` at the next entry, or the next block of the file being written: that file is recorded as failed with how much of it was written, nothing after it is looked at, the manifest says `interrupted`, and the exit code is 6. There is no state file to resume from — the manifest lists what was written whole, and `--path` asks for the rest. |

### 5.4 Acceptance

Fixture filesystem dataset with a nested tree, sparse files, symlinks,
xattrs and hard links, destroyed after a snapshot of its hashes:
`zvolfiles extract` at the last good TXG reproduces the tree with matching
hashes and metadata; `objects` produces the same file contents when the
root directory ZAP is deliberately zeroed.

*Status: Z-01…Z-10 are implemented — Z-04, Z-07, Z-09 and Z-10 each
have a CI step of their own — and that second half of the acceptance is
a CI step: the fixture's tree is listed with
its modes, sizes, times and symlink target out of the system attributes,
extracted with a manifest that hashes every file, and — with the root
directory ZAP zeroed on every member — `list` fails while `objects`
still produces `sub/deep.txt` byte for byte.

Two deviations from the CLI above, both deliberate. `PATH` is `--path`,
because the member list is variable-length and a bare path after it
cannot be told from another member. And a symbolic link is written as a
file holding its target rather than as a link: a link out of a recovered
tree would point at whatever is at that path on the machine doing the
recovery.

The fixture is synthetic, which is a real limit here and worth stating:
unlike the volume path, no `ztest` pool exercises this code, because
ztest makes no populated ZPL datasets. The decoding is written and read
by the same workspace, so a byte-order mistake in both would not show.
`objects` and the manifest are what a recovery would lean on until a
real filesystem has been tried, which
[REALWORLD-TESTS.md](REALWORLD-TESTS.md) is where that will be recorded.

Z-04, Z-07 and Z-09 are implemented and covered in the same step.
Extended attributes are read from both places they live — packed into
the system attributes as an nvlist (`xattr=sa`) and in an object's own
hidden directory (`xattr=on`) — and *recorded in the manifest with their
values rather than applied*, because setting one needs the platform's
own call and this workspace links no system libraries. An object met
under a second name is written as a hard link to the first rather than
copied, so the tree keeps the shape it had.

A name is bytes, not text. A dataset with `utf8only=off` is allowed to
hold a name that is not UTF-8 — on Linux a file name is any byte string
without `/` or NUL — and decoding one into replacement characters would
silently rename a file, which is the one thing a forensic extraction
must not do. So the bytes are carried from the directory ZAP through the
walk to the output, and a file comes out called what it was called. What
is printed and what goes in the JSON is still text, because a terminal
needs one; alongside it, `path_hex` gives the exact bytes, and it is
present only where printing lost something. The same goes for every
other path the manifest holds and for a symbolic link's target, which
is bytes as much as a name is: `target_hex`, `written_as_hex`,
`hardlink_to_hex`, `copy_of_hex`. The fixture holds
`caf\xe9.txt` — `café.txt` as a Latin-1 machine wrote it — and CI checks
that it is extracted under those bytes, found under those bytes, and
*not* found under the text it prints as, which is a name no file has.

A path is matched on the bytes first, and case-folded only where the
dataset's `casesensitivity` says so.

`normalization` is applied in path matching, and only as the last thing
tried. A path is matched on its bytes first — the only comparison that
assumes nothing about what the bytes mean — then case-folded where
`casesensitivity` says so, then normalized where `normalization` says so,
and each step runs only when the one before it found nothing. The order
is the whole design: folding and normalizing read a name as text and
compare it with *this build's* Unicode tables, while ZFS matched with
tables of its own, frozen long ago. Ahead of an exact match that
disagreement could pick the wrong file; behind one it cannot — the worst
it can do is leave a file unfound, which is what would have happened
anyway.

A name that is on disk under no spelling of its own may answer to more
than one entry once it is folded or normalized: `casesensitivity=mixed`
keeps `Readme` beside `README`, and `readme` is either. Such a path is
neither. It is refused with the names that answer to it (exit 3), and
the one meant is asked for as the dataset spells it; the first in byte
order used to be taken, without a word.

The property is a bit set (`U8_CANON_DECOMP` 0x10, `U8_COMPAT_DECOMP`
0x20, `U8_CANON_COMP` 0x40) and is read by its bits; a value whose bits
name none of the four forms is treated as no normalization rather than
guessed at. **None of this has been seen on a real pool**: `ztest`
creates no dataset with `normalization` set, so the decoding is pinned to
the header's constants in a unit test and nothing more. The fixture that
exercises the matching is a second one, because a real dataset cannot be
both — `normalization` requires `utf8only`, and a dataset with
`utf8only` on cannot hold the `caf\xe9.txt` the first fixture does.

An extended attribute's value is recorded in the manifest as `value`
when every byte of it is text, and as `value_hex` when it is not —
never both, and never the one under the other's name. A single field
holding text sometimes and hex the rest of the time cannot be read
back: `deadbeef` is a four-byte value and an eight-character value, and
nothing in the record says which was on disk. A reader that asks for
`value` and finds it missing knows it is missing something; a reader
handed hex it takes for text does not. The name has no such pair,
because an attribute name that is not UTF-8 has already lost its exact
bytes by then — `xattr=sa` packs names into an nvlist, and nvlist
strings are decoded lossily throughout this workspace — and no platform
this runs on produces one.

Large dnodes and spill blocks are read (Z-10). A dnode that owns more
than one slot is read across all of them, and an enumeration steps over
the slots it owns instead of parsing a bonus buffer as the next object's
header — which usually fails loudly, but is not guaranteed to, since
those bytes are whatever the file's attributes happen to be. A layout
too large for the bonus buffer is split, the rest going to the spill
block under a header and a layout of its own; both halves are placed and
merged. An unreadable spill block is an error rather than a warning,
because the bonus half on its own is a plausible-looking object: a file
with no extended attributes, instead of a file that was only half read.
It is the file's attributes' error, not the file's: where the mode and
the size read, the contents are written and the spill block's error is
on the record with its extended attributes, the file counted as not
read whole. Where they did not, the object is an error, as before.

A project id (`ZPL_PROJID`) is reported where the dataset keeps one, in
the listing and in the manifest, and nowhere else. Absent and zero are
kept apart: a dataset made before the `project_quota` feature has no
such attribute at all, while one made after it puts every file in
project 0 unless told otherwise, and printing the first as zero would
invent a project nobody set. An attribute this reader has no name for is
still simply not asked for, and the rest of the layout is placed around
it, so a feature flag it does not know costs nothing but that attribute.
Sparse regions come out as the holes they are, since a hole is a hole in
the tree; a file whose tail was never written is extracted to the length
the attributes give.*

---

## 6. Delivery

Companion tools follow the phases of SPEC §10; none ships before the main
binary's phase 1 is accepted, because they all depend on `zfs-read`'s
dsl/zvol layers.

| Phase | Tool | Scope |
|---|---|---|
| 3 | `zvoltimeline` | T-01…T-05, T-10 |
| 3 | `zvolcarve` | single/mirror scan, C-01…C-05, C-07, C-08 |
| 3 | `zvolreport` | R-01…R-04 |
| 4 | `zvolfiles` | Z-01…Z-03, Z-05, Z-06 |
| later | all | remaining S/C rows; `zvolcarve` on RAIDZ/dRAID |

Each tool is a workspace member `crates/<tool>/` with its own
`README.md`, man page (`<tool>.1`) and integration tests under
`tests/<tool>/`. The release tarball and the FreeBSD port install all
binaries and man pages together.
