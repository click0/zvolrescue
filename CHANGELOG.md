# Changelog

All notable changes to zvolrescue. Versions: `v0.1.0-alpha.1` first, then
plain minor bumps until 1.0, with a patch where a released minor needs a
fix. Every 0.x release is validated against OpenZFS **userland** pools
(`ztest` + `zdb`, no kernel) in CI; what was tried on real environments
is logged in [docs/REALWORLD-TESTS.md](docs/REALWORLD-TESTS.md).

`v0.2.0` through `v0.7.0` never got releases of their own. A tag was
made from the GitHub web interface then, which can only tag the head of a
branch, so a version overtaken before anyone tagged it stays a
development milestone that names what changed when — the sections below
are their record — and ships inside the next version that does get
tagged. `v0.7.1` is the release that carries those six.

## Unreleased

### Fixed

* **A release was named by its number alone.** The title of a release
  carries the lead line of its section here, and `release.yml` looked
  for it on one line: wrapped over two, as the lead lines of `v0.9.22`
  and `v0.9.23` are, it was not found, and the two went out as
  "zvolrescue v0.9.22" and "zvolrescue v0.9.23". The lead line is read
  as the bold that opens the section's first paragraph, on however many
  lines, and CI reads it the same way on every push, so a title that
  would not be found fails there and not at a release. The two titles
  stay as they are: a published release is not rewritten.

## v0.9.23 — 2026-12-27

**A pool a vdev was taken out of can be described by hand, and the
published pools are read without what their labels say.** The test data
was held to the two ways into a pool whose labels no longer describe it
— the object-set headers `zvolcarve roots` finds, and a layout written
by hand — on the golden pool alone, and v0.9.22 fixed a search for
headers that found none on a pool of 512-byte sectors, which a published
pool has had since November. Every published pool is read both ways now;
that needed the layout to say a thing it could not. And the test data
has six more pools: shapes no image had, and two made by the code of
before OpenZFS 2.0. A round of fuzzing followed, and found three things:
`scan` calling a pool a vdev was taken out of not readable once its
newest MOS header was gone, a damaged block id that made a carved volume
an image of 24576 TiB, and `zvoltimeline` printing a name's hidden
characters to the terminal in its JSON.

### Added

* **A layout keeps the place of a removed vdev.** A pool that a
  top-level vdev was taken out of (`zpool remove`) keeps the ids of the
  vdevs after it, which are what a block pointer names them by.
  `--hints` had no word for the place: the vdev after a removed one
  could be written only as the one before, and nothing that was on it
  read. A top-level vdev of kind `hole` — where a log device was — or
  `indirect` — where one was that held data — holds the place, takes no
  member, and is not reported missing; where an indirect vdev's blocks
  went, the pool's own configuration says once its MOS is read, as it
  does when the labels are read. Found by the published pool of a
  removed mirror, the first time it was read through a layout: all of it
  comes back, bit for bit.

### Changed

* **The damage matrix reads every published pool at the ways in its
  labels do not give.** Thirty-five manifests in `zvolrescue-testdata`:
  the uberblock rings of every member zeroed and the pool read at the
  headers `zvolcarve roots` finds, the configuration of every label
  zeroed and the layout given by hand, and for four pools both at once,
  every label zeroed whole. The first of them, on the pool of two sector
  sizes, fails with the `zvolcarve` of v0.9.21 — "no verified
  uberblocks" — and would have said so before that release. A manifest
  says "every member" once (`member = "every"`), and the harness writes
  a layout as an operator would have to: each vdev's own `ashift` where
  a pool has two, a slot of several devices as the `spare` or
  `replacing` it is, the place of a removed vdev, a single device by the
  kind the pool gives it. The layouts it wrote before were right for the
  golden pool only: one `ashift` for the pool, a raidz of five where two
  of its slots held two devices each, and no layout at all for a pool
  with a vdev removed.

* **Six more pools in the test data, for the shapes and the ages no
  image had.** Four made by the current OpenZFS: two disks with no
  redundancy between them and a volume of `copies=2` (`sat-stripe`) —
  with one disk gone that volume comes back whole, every block of it
  having a copy on the other, and the volumes of one copy come back in
  part and said to be; a mirror of three, the third side attached later
  (`sat-mirror3`); two mirrors with the hole between them that a removed
  log device leaves (`sat-hole`, which found the fix below); and a
  raidz1 of pool version 28 on 512-byte sectors (`sat-v28a9`). Two made
  by ZFS on Linux before it was OpenZFS 2.0, each in a VM of the Ubuntu
  release whose kernel ships it: 0.8.3 (`sat-ubuntu20`), the first
  release with encryption, with volumes of aes-256-ccm under a
  passphrase, and 0.7.5 (`sat-ubuntu18`), where a dataset's header is of
  2 KiB and not of 4. Every volume, file and event of both came back at
  the first reading, with the rings gone and the pool found at its
  headers, and with the labels' configuration gone and the layout said
  by hand; nothing in a program had to change for them. The matrix had:
  it took the template of TXG 0 in the ring of a device attached later
  for an uberblock, could not place a block on a disk that is a vdev by
  itself, and rendered a size as zdb has since 0.8, which the zdb of 0.7
  rounds another way. Fifty-one manifests name the six pools, and
  fourteen more fill the cells the coverage table of
  `zvolrescue-testdata` showed empty on the pools published before. All
  six are published (`sat-<name>-v1`), pinned and judged with the rest.

* **The fuzz targets read the pools of this round.** The pools the
  `pool` target damages under their checksums, and the programs are then
  run over, gain one with a hole where a log device was — its labels
  count a vdev that only the configuration in its MOS accounts for, and
  that configuration is a block like any other — and the target notes
  what was taken out of a pool before it reads, as the programs do. The
  `text` target starts from layouts that keep the place of a hole and of
  a removed vdev, and from one whose vdevs nest (a spare standing in, a
  replacing unfinished). `tests/damaged-pools.py`, which runs the
  programs over those pools, holds what they print to no character a
  terminal obeys or does not show: the C1 controls, the format
  characters and the line separators with the rest, where it looked for
  the C0 controls and DEL.

### Fixed

* **A pool that gave up its log device was missing a vdev.** A log
  device taken out of a pool (`zpool remove`) leaves a hole where it was
  when another vdev had been added after it: the vdevs after it keep
  their ids, `vdev_children` counts the hole, and no label describes it.
  `scan` called it missing — "top-level vdev #1: no scanned member
  describes it MISSING", `readable: false` — on a pool every block of
  which read, and `--assume-member` was refused there on account of a
  vdev "missing entirely". The pool's own configuration says which vdevs
  were taken out of it; it was asked only where `device_removal` is
  active, and removing a log device does not make it so. It is asked
  whenever a vdev is undescribed, and a hole is said to be one
  (`hole_tops`, and a line of its own in the text). Found by `sat-hole`,
  a pool made for the case: a mirror with a log device, grown by a
  second mirror, the log device then removed.

* **A hole, or a removed vdev, was asked of the newest transaction group
  alone.** Which of a pool's top-level vdevs were taken out of it is in
  the pool's own configuration, and the question went to the MOS of the
  newest transaction group and no further. Where that one did not open —
  every copy of its header overwritten — the pool was read whole at the
  group before it, as it should be (exit 4, the newer group passed
  over), and `scan` said of the same pool "NOT readable from scanned
  members" and of its hole "no scanned member describes it MISSING";
  with a removed vdev, the same. The question goes to the newest group
  at which the configuration reads, which is the one the pool is then
  read at. Found by reading the code while the fuzz targets ran — a
  wrong word about a pool is nothing a fuzz target stops at — and held
  to two published pools from now on: `sat-hole` and `sat-removal`, each
  with every copy of its newest MOS header overwritten. The damage
  matrix read both whole before the fix and found nothing to say of
  `scan`: where every member is given with its labels as they were, it
  holds `scan` now to the pool being readable and no vdev of it missing.

* **A damaged block id made a carved volume an image of 24576 TiB.** A
  dnode's largest block id (`dn_maxblkid`) was taken for the number of
  its blocks wherever one was wanted. ZFS adds a level to an object's
  tree before it writes a block the tree could not reach, so the id of a
  dnode of its making lies within what the tree addresses; one past it
  is a damaged dnode's, and the blocks it claims are nowhere.
  `zvolcarve` took such an id at its word: the candidate was listed at
  the size the id gave, its assessment was a sample of holes across the
  range claimed — 255 of them and one block verified, of a volume of
  three blocks — and `dump`, finding the filesystem inside "made for
  fewer than its blocks hold", wrote an image of that size a hole at a
  time: 24576 TiB for an id changed in two bytes, months of it, with
  nothing to say it would not end. A dnode's blocks are now those its
  tree addresses, in `zvolcarve scan`, `list` and `dump` and in the
  extraction every program shares; `dump` says when an id was passed
  over, and takes the size from what the volume holds, or from the tree.
  In `zvolrescue dump`, where the size is the volume's own property, the
  same id hid the hole that ends a thin volume: it was read a block at a
  time with no word of it, and is said before it is hashed, as any
  other. An index written by an earlier build, which records the size
  the id alone gives, is read as before. Found by
  `tests/damaged-pools.py`, run for twenty minutes instead of CI's two:
  8027 damaged pools, and this the one finding. The fixture's own volume
  said four blocks under a tree that addresses three, and says three.

* **`zvoltimeline -f json` let a name's hidden characters reach the
  terminal.** The history's JSON went to standard output as the
  serialiser gives it, and the serialiser escapes the control characters
  below the space and no other. A name from the pool with a DEL in it, a
  C1 control — `U+009B` starts an escape sequence as `ESC [` does — or
  an override of the reading direction reached the terminal as one, in
  the name and in every message that quotes it. The four other programs
  print their documents through one function, which writes such a
  character as its escape; `zvoltimeline` did not go through it, and
  does now. The document reads the same, and a file given with `-o`
  holds it unescaped, as before. Found by `tests/damaged-pools.py` under
  another seed, on a pool damaged in the name of a dataset.

## v0.9.22 — 2026-12-23

**A pool of 512-byte sectors has a way in when its uberblocks are gone,
and a search of raw space takes a fraction of the time.** `zvolcarve
roots` found no object-set header on such a pool at all: there the
header is stored compressed, and compressed blocks were tried only at
the sizes of a dnode block. Found on a pool `ztest` made, by measuring
where the time of a scan went — which was on reading a disk's unwritten
part as lzjb, a byte at a time. And a release is made by the workflow,
tag and all.

### Changed

* **A search of raw space no longer reads empty space as lzjb.** lzjb
  has no header, so every offset is tried, and zeros read out as zeros
  kept as they are: at each allocation boundary of a disk's unwritten
  part, sixteen kilobytes of them made one byte at a time. Its
  compressor never writes that — the second of four equal bytes is "the
  byte before, again" — so an offset that starts with nine zeros is
  passed over at once. A stream is read out once and not once for each
  size; a block is one only if it was made of fewer bytes than it holds,
  since OpenZFS stores no other compressed; and an lz4 or zstd frame is
  read out only where zeros fill out its last sector, as OpenZFS writes
  it. On two members of 274 MiB, most of them empty: `scan` 2.8 s to 0.2
  s, `roots` 2.8 s to 0.16 s, `zeropoint` 19.7 s to 1.0 s. The
  candidates, the roots and the bases are the same. `slots_examined` and
  the `free` count are smaller: zeros read as blocks were counted, five
  slots for every one an empty member has.

* **`zvolcarve scan` reads a candidate's blocks once to say what it
  holds.** Each of the dozen formats asked about (C-12) read its
  superblock through the pool, and each read fetched its block again,
  verified it again and decompressed it again — a block of 128 KiB a
  dozen times over for every candidate. One 96 MiB member of the
  `ashift=9` pool: 20.6 s to 5.6 s, with the candidates it did not find
  before.

* **`zvolcarve scan` holds less.** It kept the bytes of every dnode it
  met, in hex, once for each place it met it — so that a resume lists
  none twice — and they are told apart by their SHA-256 now; the index
  is written as it is made, not as one text held beside it; and it is
  held a second time as one value only for what takes it so, the
  evidence record and `-f json`. The same member: 387 MiB to 252 MiB,
  the index byte for byte what it was.

* **lzjb is read eight literals at a time.** What it reads is what it
  read: held, in the tests, to streams OpenZFS's own `lzjb.c` wrote and
  to the reading a byte at a time it replaces, over twenty thousand
  streams that are none.

* **`release.yml` sets the tag.** Run by hand with a tag that is not
  there yet, it asks `packaging/release-check.sh` whether the commit may
  be released — the version and the sections of both changelogs are the
  tag's, the commit is on `main`, CI is green on it and so is the whole
  check before a release, of which a run of parts does not count — sets
  the tag, and starts itself again at it: what is built is the tag, and
  the signature names it, as when a tag is pushed. `dry_run` stops
  before the tag. Until now a tag was made by hand, and nothing held it
  to the commit that was checked.

### Fixed

* **`zvolcarve roots` found no header on a pool of 512-byte sectors.**
  The MOS header is four kilobytes that compress to one sector, and
  where a sector is 512 bytes that is what is written (`size=1000L/200P`
  in `zdb -u`); on 4 KiB sectors nothing is saved and it is stored as it
  is, which is the only way it was looked for. A compressed block was
  tried at the sizes of a dnode block — 16, 32 and 128 KiB — and a
  header is 1, 2 or 4. So the pools SPEC F-64 is for, every uberblock
  gone, had no way in if their sectors were 512 bytes: `roots` read the
  members to the end, found nothing and ended 3. On a pool `ztest` made
  at `ashift=9`, its uberblock rings erased, it finds 969 headers now,
  the newest of them the pool's last transaction group, and `zvolrescue
  list --roots` lists what `list` listed before the erasing. `scan`
  meets the meta-dnodes of such headers as well: 1860 candidates more on
  one member of that pool, each the root of a dataset.

* **A header of one kilobyte, or of two, was one only where zeros
  followed it.** A header that long ends where the next block begins.
  Read as if it were four — with the dnodes that account for users,
  groups and projects after it — the next block's bytes did not parse,
  and the header was passed over. Every pool last written before project
  quotas has headers of two kilobytes. The MOS's header has no such
  dnodes at any length, and its first kilobyte is all that is read.

* **A scan of a mirror stopped and resumed was not the scan done in one
  pass.** Two things were not carried over. A resume knew where each
  candidate it had listed was, and not where the copies folded into it
  were: met again on the other side of the mirror, each copy was a place
  of its own — listed as one copy more, on the other member, and counted
  in `ditto_copies` where one pass counts a `mirror_duplicates`. And a
  candidate is named by the dataset whose dnode points at it (C-11),
  wherever on the member that dnode is: a resume knew only the datasets
  it met itself, past where it took up, so the candidates it listed had
  no `dataset_guid` — no name in `list`, and none for `dump` to go by —
  where one pass gives them one. A `ztest` mirror, stopped by a signal
  three to five times and resumed: 2307 of 5428 candidates with a copy
  too many, and 97 to 137 named otherwise or not at all. The state file
  keeps what the datasets met lead to (`owners`) until the scan is done.
  And `--max-hits` bounded the datasets kept as it bounds the hits
  taken: a scan told to stop after ten hits named its candidates by ten
  datasets.

* **One bit wrong in one header, and `--roots` took none of them.** A
  header's transaction group is that of its pointers that lead
  somewhere. `zvolcarve roots` took it over the holes as well, so a
  header with one bit wrong in the birth of a pointer it does not use —
  what a header on a damaged disk has — was of a group that never was:
  listed as the newest of all, at txg 36028797018963968. `zvolrescue`,
  `zvolfiles` and `zvoltimeline` read each header again, found another
  group there, and refused the file, with every header in it, as "not of
  these members as they are now" (exit 1) — on the members it had just
  been made from. Found by damaging pools `ztest` made, at random, and
  running every command over them. Both take it the one way now.

* **`zvolfiles objects` walked to the end of what a meta-dnode
  claimed.** A dataset's array of objects ends at its last block. A
  meta-dnode that says more — 2^37 blocks over an array of one, a few
  bytes wrong in one dnode — had `objects` read free slots one at a time
  to the end of them: days, with every object the dataset has long since
  written, and nothing said. It goes to the end of the array's own
  blocks now, where its pointers say where that is. Found by CI's own
  run of the programs over damaged pools, on a pool it had not made
  before: the step was red on one push and green on the next, and what
  was wrong with the pool it kept is now a test.

## v0.9.21 — 2026-12-22

**A run ends with the status it earned.** v0.9.20 could leave something
behind and end 0. `zvolrescue dump … 2>&1 | head`, or `less` quit part
way down, cut the extraction off where it stood — 24 KiB of a 32 MiB
image — with exit 0 and nothing in the evidence log; `dump -r` left out,
without a word, the volumes under a part of the dataset tree that did
not read; and a block of another size than the volume's was refused and
then written into the image as read. All three were found by a search
for faults that no report was behind: the programs were run whole over
the pools the fuzzer had kept, cut off from their readers and out of
disk, stopped at every block, and the lines no test runs were read.

### Added

* **The programs, whole, over damaged pools.** The fuzz target `pool`
  reads a pool damaged under its checksums through the library; what the
  programs are besides — how they search, extract, write, record and end
  — it does not reach. `tests/damaged-pools.py` writes its inputs out as
  member images, runs every command of the five over each, and changes
  of them once they are done, and holds them to what no input may do: a
  panic, a run past a minute or past 1.5 GiB, an exit status the manuals
  do not give, an image or a hash that is not what the record says, a
  report of the run's own log that does not verify, a member changed. CI
  runs it for two minutes after the fuzzing, over what the target has
  just kept.
* **An extraction stopped at every block.** A volume with blocks that do
  not read and blocks with no checksum is extracted, stopped at each of
  its blocks and taken up again, once and twice, and has to come to what
  the run that was never stopped comes to: the image, its hash, what it
  lost and what nothing verified.

### Changed

* **A hole longer than 1 TiB at the end of a file is not hashed** by
  `zvolfiles extract` and `objects`. A damaged size of petabytes was
  hashed for days, zeros without end, and what came after that file or
  object was never come to. The file is written with the data it has and
  made as long as it is said to be, and the manifest and the index say
  why it has no hash (`not_hashed`). The length is asked for first and
  not last, so that a size no file can have, or more than the output's
  filesystem takes in one, is refused at once, as that file's error, and
  the run goes on.
* **What a `zvolcarve` workspace holds is written whole or not at all**
  — `candidates.json`, the scan's state, `roots.json`, `zeropoint.json`:
  a disk that filled up left half an index over the one an earlier scan
  had made.
* **`serde_json` is 1.0.157**, for RUSTSEC-2026-0649, 0650 and 0659,
  which stop the dependency check in CI. None reaches the programs: the
  first two are of a feature (`raw_value`) no build of them turns on,
  and the input 0650 gives is refused by v0.9.20 as any document that is
  no report; the third is of a map keyed by booleans, of which there is
  none.

### Fixed

* **A reader that leaves does not end the run.** `zvolrescue dump … 2>&1
  | head`, or `less` quit part way down, ended the extraction at its
  next progress line: 24 KiB of a 32 MiB image, exit 0, no state to
  resume from and nothing in the evidence log. A `dump` with blocks
  lost, a dataset that was not there, a `zvolreport verify` whose files
  had been changed were exit 0 the same way. The panic a failed print
  raises was turned into a quiet exit 0, which was right for a listing
  and was applied to every run at any point. All five programs print
  through one place now (`zvol_common::stream`): a run whose messages
  nobody takes does its work, writes its state and its record, and ends
  with the status it earned.
* **Nor does a full disk under its messages.** With standard output or
  standard error redirected to a disk with no room — the one the image
  goes to, most likely — a run was a panic, exit 101, with no state and
  no record. Messages that cannot be written are lost and nothing else
  is; a result that standard output cannot take is said on standard
  error, and a run that would have ended 0 ends 1.
* **A bulk dump says what it could not name.** `dump -r` over a dataset
  tree that reads in part extracted the volumes it could name and ended
  0: those under a list of datasets that did not read were nowhere, not
  in the summary and not in the manifest, and a volume whose own object
  set did not read was "skipped: not a volume". What did not read is
  named on standard error, in the summary, in the manifest and the
  record (`unread`) and in the report `zvolreport` builds, and the run
  ends 4, as `list` has over the same tree.
* **A block of another size than the volume's stays out of the image.**
  Such a block is refused, since padded or cut to fit it is not the
  volume's; and then the salvage of blocks a member refused in part was
  tried on it, read it whole, found its checksum right — for a block of
  its own size — and wrote it, padded or cut to fit, counted as read. It
  is refused by its pointer now, before a member is asked for it, and
  written as zeros and said to be.
* **A resumed image has the count of blocks nothing verified**
  (`checksum=off`) of the whole image. A state with those alone in it
  left them out, and an extraction stopped once said of the blocks
  before the stop that all had been checked. Where the count is of an
  image that was resumed it is no longer said to be "of the blocks
  read", which are those of the last run alone, and a `-r --resume` no
  longer takes such an image for one that is not the volume's.
* **A dataset whose object set says it is something no dataset is, is
  damaged**, and an older transaction group is tried, as for other
  damage. `zvolrescue dump` and `zvolfiles` said it was "not a volume",
  "not a filesystem", exit 1: the operator's mistake.
* **Every run that has read the evidence is on the record.** `zvolcarve`
  runs that failed after hours of reading — a workspace that could not
  be written, a member that stopped reading, `--like` a dataset that is
  not there — and `zvolrescue scan --emit-label` whose label was refused
  left nothing in the evidence log.
* **JSON on a terminal shows what is not seen.** A control character
  past the first 32 or an override of the reading direction in a name
  went out as itself in `-f json`, as it no longer did in the text; it
  is escaped now, and the document says what it said.
* **The fuzzing in CI can fail.** The status of each target's line was
  that of the `tail` it ended in, and a step runs without `pipefail`:
  the job was green whatever a target found. The logs of the last ninety
  runs were read back: none had found anything. The same held for the
  limits on speed and memory of `tests/bench.sh`, and for
  `tests/zstd-bench.sh`; the last run was within them.

## v0.9.20 — 2026-12-04

**A gang block is read past as many members as its vdev can lose.**
v0.9.19 refused blocks it could have read. A gang header was read as its
columns came, and where a member of a raidz held other bytes than the
pool's the header was lost, and the block with it, unless its second
copy was better off — which on a pool of one raidz is a matter of where
it fell; and where two members of a raidz2 held such bytes, a header
whose column and the parity that would rebuild it were both theirs, and
a gang block of an encrypted dataset with no checksum, were refused
within the vdev's parity. Both were found by pools made to ask: five
satellites are new in this release — encrypted datasets with their
checksums off, gang blocks on one raidz2, a raidz3 beside a dRAID of
double parity whose distributed spare is at work, and pools OpenZFS 2.1
and 2.2 themselves made — one of them in two builds, and the published
images are twenty-two.

### Added

* **A satellite of encrypted datasets with their checksums off.**
  `build-satellite.sh cryptoff` makes a mirror beside a raidz1 and, on
  them, what v0.9.19 learned to read and no published image held:
  volumes and a filesystem that are encrypted and have `checksum=off`,
  under a raw key (aes-256-gcm) and under a passphrase (aes-256-ccm),
  one of them with content lz4 shrinks, one of `checksum=noparity`
  where `zfs create` takes it, and one written with ganging forced for
  its writes alone, so that some of its blocks are gang blocks, whose
  pieces have pointers with neither checksum nor MAC of their own. Its
  manifests, in zvolrescue-testdata, are stated from ZFS redundancy: a
  half of a mirrored block and a column of a raidz block overwritten,
  every piece of a block, and the written space of the mirror's first
  member, of a raidz member and of both. The `satellites` jobs of
  `realworld.yml` build it (`only: sat-cryptoff`). Built on the
  ubuntu-26.04 runner with OpenZFS 2.4.1, which takes
  `checksum=noparity`, it has 521 gang blocks in the volume made for
  them and none in the others, and passed its 7 manifests at the first
  build. That the runs take the path they are there for is read off the
  tool's trace, not off their verdicts: with the mirror's first member
  overwritten, 294 of `enc/disk-off`'s blocks failed their MAC on the
  copy read first and opened on the other, and 117 gang blocks were
  read again without that member; with a raidz member overwritten, the
  MAC refused 470 readings of that volume's blocks — the columns as
  they came, and the rebuildings that distrusted the wrong one — before
  parity gave the block, and 254 gang blocks were read again. The
  pieces of each of its gang blocks lie on one top-level vdev, so
  pieces gone wrong on two members are not exercised by it: the
  satellite below is the pool for that. Published as `sat-cryptoff-v1`
  (262 MB), pinned in `tests/golden/sat-cryptoff-v1.SHA256SUMS`, and
  judged by `golden-published` beside the others.
* **A satellite of gang blocks on one raidz2.** `build-satellite.sh
  gang` makes a pool of one raidz2 and nothing beside it. A gang header
  has two copies, and in every published image the second lay on
  another top-level vdev than the first; here both are columns of the
  same raidz, and two of its members may hold other bytes at once. On
  it, volumes of 16K blocks with half of them forced into gang blocks
  and of 128K blocks with every one, checksummed and — under a raw key
  — encrypted with `checksum=off`; one written with every allocation of
  8K or more forced, the pieces of a block among them; and a
  filesystem. What OpenZFS 2.4.1 made of it on the ubuntu-26.04 runner:
  488 and 514 gang blocks of 1,024 in the volumes of 16K blocks, 128 of
  128 and 126 of 128 in those of 128K, headers of 512 bytes and of
  4,096, and gang blocks within gang blocks, three headers deep. Its 6
  manifests, in zvolrescue-testdata, are stated from the raidz2's
  parity: the written space of one member, of two and of three
  overwritten with garbage, two members absent, and one absent beside
  one overwritten. 6 passed at the first build, with both fixes below
  in. Given the image with two members overwritten, the reader as it
  stood before the second of them wrote zeros for 20 of 1,024 blocks of
  `gang/disk-16k`, for 18 and 2 of 128 of the two volumes of 128K
  blocks, and for 318 of 1,024 and 100 of 128 of the encrypted ones —
  every one within the raidz2's parity. Read off the trace of the same
  case now: 201, 357 and 97 gang headers of the checksummed volumes
  verified with two members left unasked, and 513 and 128 gang blocks
  of the encrypted ones opened under their MAC so. Published as
  `sat-gang-v1` (290 MB), pinned in
  `tests/golden/sat-gang-v1.SHA256SUMS`, and judged by
  `golden-published` beside the others.
* **A satellite of the parities the golden pool lacks.**
  `build-satellite.sh parity` makes a raidz3 of five disks beside a
  dRAID of double parity (`draid2:2d:7c:1s`) whose distributed spare is
  at work: a child taken offline, written past, and rebuilt onto the
  spare, whose slices lie on the dRAID's other children, and another
  child being replaced when the pool is exported. No image held a
  raidz3, a draid2, or a distributed spare anything had been rebuilt
  onto. Its 16 manifests are stated from the two parities: on the raidz3
  three members overwritten, four, three absent, and two absent beside
  one overwritten; on the dRAID the stale child absent and the same
  overwritten, the old side of the unfinished replacing absent, its new
  side, the old sides of both slots, a child the spare's slices lie on
  absent with the stale one and overwritten, two children absent and the
  same two overwritten, three absent — which a dRAID's map may or may
  not let through — and five. The image judged is `sat-parity-v2`.
  `sat-parity-v1` was published on its verdicts, and its trace, read
  after, had no read through the spare: a dRAID lays a group of four
  columns out over 64 MiB of its space on four of its children, the pool
  fills little more than one group, and the child v1 took offline held
  none of it — its file 596 KiB to another's 26 MB. v2 fails two
  children the pool's data columns are on, and the builder looks at the
  members' files before it fails one. In v2's trace of one volume read
  undamaged, 444 columns were found by way of the spare's slices on
  another child, and 16 blocks that did not verify as first read did
  with another side of a slot. Published (96 MB), pinned in
  `tests/golden/sat-parity-v2.SHA256SUMS`, and judged by
  `golden-published`. Six of the 16 manifests were written the day
  after, an image not being changed once published, and run with their
  traces read: of that volume's blocks, 412 did not verify on the stale
  disk overwritten and did on the spare, 412 were rebuilt from parity
  where the slot's column was nowhere, and 16 where both sides of the
  slot read and neither was the block's. v1 stays published, and is
  judged as what it holds: pinned in
  `tests/golden/sat-parity-v1.SHA256SUMS`, with its own oracle and eight
  manifests that name it beside the four of the raidz3, which run on
  both builds. Its trace says what that is: its dRAID blocks lie in two
  groups, on five of the seven children; the child taken offline and one
  more hold no column, and nothing is read through its spare; the child
  being replaced holds a parity column of every group, and with it and a
  child of data columns absent 429 block reads are rebuilt from parity,
  17 with the column the new disk has and 412 past it.
* **Satellites an older OpenZFS itself made.** The pools of the older
  feature sets (`compat20`, `nofeatures`, `v28`) are OpenZFS 2.4 told
  to hold back; what 2.1 and 2.2 themselves write was on no image.
  `build-satellite.sh freebsd14` is the `freebsd` recipe — a raidz1 on
  GPT partitions as the installer lays them out — on FreeBSD 14.5,
  whose base has OpenZFS 2.2.9; `debian12` is a mirror beside a raidz2
  on Debian 12 with its `zfs-dkms`, 2.1.11, with an encrypted volume,
  one of zstd, and one written with `metaslab_force_ganging`: 28 gang
  blocks among its data blocks, each under a header of 512 bytes. Each
  recipe dies on any other OpenZFS than the one it is named for. The
  job of `realworld.yml` that made `sat-freebsd` in a VM is now
  `satellite-vm`, a matrix over the systems (`only: sat-freebsd14`,
  `sat-debian12`): FreeBSD in `vmactions`' VM, Debian in the QEMU guest
  the kernel matrix boots. 4 manifests each, stated from redundancy,
  all passed at the first build; with two members of `sat-debian12`'s
  raidz2 overwritten, 10 of those gang headers were rebuilt from
  parity. The `zdb` of 2.1 prints no mark on a gang block's DVA, so
  the builder's count of them said none where there were 28: it now
  takes `ganged count` from `zdb -bb`, and the image was built again
  for its log to be true. Published as `sat-freebsd14-v1` (51 MB) and
  `sat-debian12-v1` (191 MB), pinned, and judged by `golden-published`.

### Fixed

* **A gang header on a raidz is rebuilt from parity under its own
  checksum.** The header of a gang block was read as its columns came,
  with parity asked only for a column that did not read at all: where a
  member held other bytes than the pool's, the header's checksum
  failed, nothing looked for the column to distrust, and the block was
  lost with it — within the raidz's redundancy — unless the header's
  second copy was better off. A test had pinned that as a limitation,
  "so that changing it is a decision and not a slip". The satellite
  above is what decided it: with one raidz member overwritten, 131
  readings of gang headers on the raidz failed their checksum, and the
  blocks were read through the headers' other copies — each of the
  volume's 521 gang headers has its second copy on the other top-level
  vdev, and a pool of one raidz has no other. A header that does not
  verify is now read again with the members that served it left
  unasked, their columns rebuilt from parity, until its checksum
  agrees: one member at a time, then — the parity that rebuilt a column
  may be some member's other bytes too — two and three at once, as many
  as a raidz3 can lose. Parity is still not read for a header that
  verifies as it comes.
* **A gang block told by its MAC is read past two and three members at
  once.** v0.9.19 read such a block — encrypted, with no checksum, its
  pieces named by pointers that verify nothing — again with each member
  that served it left unasked in turn, which finds one member holding
  other bytes than the pool's and not two, though a raidz2 can lose
  two. The members left unasked are now a set: each one, then each two,
  then each three of the members asked so far, those a reading past
  others brought in among them, smallest set first and the set the last
  block needed before any; 64 readings a block at most. Pieces wrong on
  one side of a mirror each, with no side whole, are still past it.
* **A distributed spare at work is no missing member.** The reader's
  trace listed a dRAID's distributed spare in use as `MISSING`, like a
  member whose device was not given; it is no device, and the trace
  says so. The damage matrix read that word as redundancy at work, and
  judged `scan`'s account of a dRAID by counting its members against
  its children (`7c`), which a slot under replacement and a spare in
  use make unequal: the first build of the satellite above passed none
  of its manifests, having read every volume right. The children are
  now counted as the tree's slots, and a distributed spare is left out
  of the devices as `zpool status` leaves it out.
* **The rehearsed incident holds a refusal to the disks.** The check
  before this release failed once on FreeBSD 14.5 (run 47412247728), on
  the code a run eight hours before had passed. `zvolrescue` found the
  volume named and readable at no transaction group, every copy failing
  its checksum — as when the kernel has written over both copies of its
  objset block, here within four transaction groups of the destroy — and
  refused it after the export (exit 3); with the pool still imported it
  gave the volume as it was at txg 10, before a block of it was written:
  all holes, exit 4. `kernel-matrix.sh` failed both and could not say
  whether they were right: it held a partial image to the members, and
  had no way to hold a refusal or an older state to them, and the run
  kept no member to look at after. It now lists with `zdb` the blocks a
  reader comes to the volume by — the dataset's objset block and the
  tree its dnode lies in — with what each copy holds before the destroy.
  A refusal passes where one of them is on no member as it was, in any
  copy, and fails where the members hold them all; an image read at an
  older transaction group may have the blocks born after it as holes,
  uncounted, and only with such a block gone. `mfsbsd.sh` holds a
  refusal to the disks the same way, with the base system's tools.

## v0.9.19 — 2026-12-01

**Every program is judged against what OpenZFS says of the pools it made.**
The damage matrix judged what `zvolrescue dump` wrote; it now judges
`list` and `scan`, `zvolfiles`, `zvoltimeline`, `zvolcarve` and
`zvolreport` too, against what `zdb` and the kernel read of the same
pool, and reads sixteen published images where it read one: a second
golden image with what the first lacked, eight small pools for the
pool-level features neither has — a removed device, a checkpoint, a hot
spare, an expanded raidz, special and dedup vdevs, two ashifts, an
intent log never applied, `multihost` — three of the feature sets of
older OpenZFS, one made on FreeBSD, one of over 2,000 datasets and one
with a 10 GiB volume. What that found is fixed: a pool read through
`--hints` reads the gang headers OpenZFS 2.4 writes, `dump` and `list`
end 4 when the newest TXG did not read and an older one was used,
`scan --hints` reports the pool the layout gives, and an encrypted
block with no checksum is told from its copies by its MAC. The readers
are fuzzed now, not only the parsers, over a pool whose metadata is
damaged before its checksums are taken, and the four places that then
gave a wrong answer give the right one or refuse. `list` reports the
pool's features, a carve's index is held to its dnodes, the rounds that
make a key of a passphrase are said and can be interrupted, and the
tree says the Rust it needs, 1.87. And what `1.0.0` waits for is set
out — what an incident is, what its record holds, a script that takes
one down — and every release says where that wait stands: none of the
three is recorded.

### Fixed

* **A pool read through `--hints` reads the gang headers OpenZFS 2.4
  writes.** With `dynamic_gang_header` active a gang header fills the
  smallest allocation of its vdev — 4 KiB at ashift 12 — rather than
  512 bytes, and the reader learned that the feature was active from
  the labels' `features_for_read` alone. A pool read through `--hints`
  takes nothing from its labels, so every gang header was read at 512
  bytes, failed its checksum on every copy, and every block behind one
  was written as zeros: of the golden image's eleven volumes, read
  through its layout with the configuration of every label zeroed, nine
  came out partial (exit 4). The MOS keeps the same list, with the count
  of what holds each feature active; where no label names the feature,
  it is taken from there as the MOS opens, and the eleven volumes read
  bit-exact.
* **`zvolrescue dump` and `list` end 4 when the newest TXG did not read
  and an older one was used.** A TXG whose MOS does not read, whose
  dataset tree does not read where the dataset would be, or whose
  object set the dataset's blocks were reused from is passed over for
  an older one, said on stderr and listed under `unreadable_at`, and
  the run ended 0 all the same, while `zvolfiles`, passing the same TXG
  over, ended 4: an image read whole at an older TXG may be of an older
  state than the newest that named the dataset — the state `zpool
  import -F` would rewind the pool to, counting the transactions after
  it as lost — and a caller that reads only the status was told it was
  the newest. Now both end 4, and say why (SPEC F-10, F-20). The damage
  matrix judges such a run by its bytes and records what it passed over;
  a run that passes a TXG over and ends 0 is a defect.
* **`zvolrescue scan --hints` reports the pool the layout gives.** The
  layout was taken by `scan` for `--emit-label` alone: on members whose
  label configurations are gone it reported no pool at all, while `list`
  and `dump` read the pool whole through the same file. It now reports
  the pool as read through the layout (`layout: "hints"`), in place of
  what the labels assembled of it, its vdevs with the GUIDs of the
  pool's own configuration in the MOS where that reads rather than the
  layout's synthetic ones (SPEC F-65).
* **A salted checksum with no salt is said to be that.** A block whose
  checksum is `blake3`, `skein` or `edonr` is keyed with the pool's
  salt, which is in the MOS object directory; where no MOS was read — a
  carve with no uberblock left and no `--roots` — such a block could not
  be verified and was refused as "checksum algorithm not supported
  yet", of algorithms this build reads. It now says which algorithm,
  that its salt is in a MOS that was not read, and that `--roots` gives
  one a carve found. The damage matrix met it carving the golden image
  with every uberblock ring gone: three volumes of eight, those with
  salted checksums.
* **A pointer damaged under its block's checksum is read where it
  points, or refused — not somewhere else.** Found by the new fuzz
  target `pool`, which damages a fixture pool's metadata before the
  checksums over it are taken, so that the reader meets metadata that is
  wrong and says it is right. Four places did arithmetic on what such
  metadata says without a check; a release build does not check overflow
  either, so none of them was a panic there — each was a wrong answer:
  * A dnode whose tree is taller than a block id has bits for — 24
    levels of 8 pointers, say — had the id shifted by 64 or more to
    index its upper levels, which a processor does modulo 64: another
    child was followed, and another block's bytes were given as the
    block asked for. A level no bit of the id reaches now holds every
    block under its first pointer, as the top level already did.
  * A block whose address plus the member's base and its front labels
    is more than a 64-bit offset holds wrapped to an address near the
    start of the member, and was read from its labels or its boot area;
    under `checksum=off`, or in a salvage, with no word that it was not
    the block. It is refused as a read past the end of a device is.
  * On a dRAID, a block in the last group of the address space had the
    end of its group computed past the largest number there is; the
    difference wrapped, and a 512-byte block was laid out as a row of
    22 MB, each member asked for megabytes that were then given as the
    block. The rows of such a block now lie where no device reaches,
    and hold the block and no more.
  * A vdev whose configuration names a `metaslab_shift` or an `ashift`
    of 64 or more had its metaslabs laid over each other, shifted by
    that amount modulo 64, and its space answered for all the same:
    it is said and the vdev passed over. A space-map entry whose offset
    in bytes does not fit a word is at the end of the address space,
    where replaying it changes nothing — wrapped, it named a range
    somewhere low on the vdev as allocated or free.
* **A block of another length than its object's blocks is refused
  before it is read.** What a pointer says the block's length is, is
  what reading it gives, and a data block of any other length than the
  object's was already an error — after the block had been read and
  decompressed. A pointer to the MOS object directory damaged to say
  30 MiB had its 4 KiB read from a member and filled out to 30 MiB of
  zeros at every reading of the object, to be refused each time; the
  member is no longer asked.
* **A read of no bytes from a raidz is no bytes.** Its map has no
  columns, parity included, and the data columns "after the parity"
  were a slice from 1 to 0: a panic in every build. No program asks for
  such a read — a block pointer's size is never zero — but a layout
  given in `--hints` and the reader behind it are a library others
  call. Found by the new fuzz target `text`. The same of a dRAID's
  allocation of no bytes, which was one less than zero rows, and of the
  object after the last object number there is, which was object 0.
* **`zvolcarve`: an index that says of a dnode what the dnode does not
  is refused.** A record of `candidates.json` carries the candidate's
  dnode, and beside it the type, block size, depth, last block, birth
  and implied size read off that dnode when the scan wrote the record.
  `list` and `dump` took those from the record: with `implied_size`
  changed — a file edited, or damaged — `dump` wrote an image of that
  size, hashing the zeros past the last block for as long as 128 TiB of
  them take, and said the size was "implied by the dnode"; with
  `volblocksize` changed it said "4 block(s) of 512 bytes" of a volume
  of 8 KiB blocks. Each record is held to its own dnode when the index
  is read, and one that differs is refused by its candidate and its
  field: by `list` and `dump` with exit 2, before anything is opened to
  write, and by `scan --resume`, which leaves the workspace as it is.
  What a filesystem inside the volume says it was made for is not in
  the dnode, and is still the scan's record of it. A dnode in the index
  that was not hex digits ended the run in a panic where it held a
  character of three or four bytes; it is refused as the others are.
* **`zvolreport verify`: how many bytes of a log a report is of is held
  to the log.** `verify` builds a report again from its logs and
  compares every section. The count of bytes each log was read to was
  taken from the report under check, and so was held to itself: a
  report of the current format with the count removed was not the
  report that was built, and was a `report PASS`. The count is now what
  the log gives, as `build` counts it, and such a report fails with
  `logs[0]` named (exit 4). Nothing it said of evidence or outputs
  could be changed that way: without the count the log is hashed whole,
  which is the stricter check. A report of format 1 may be from before
  the count was written, and is of the whole log as before.
* **How many rounds make a key of a passphrase is the pool's to say,
  and is no longer a wait without a word or an end.** `--key
  passphrase:FILE` and `prompt` make the key by as many rounds of
  PBKDF2 as the pool's `pbkdf2iters` says, and a pool can say any
  number. One that said 2^32 − 1 — damaged, or made to — was tens of
  minutes of one core for each encryption root, in which `zvolrescue
  dump` and `zvolfiles` said nothing and the first interrupt set a flag
  nothing looked at until the last round. More than ten million rounds
  are said before they begin, by the dataset and their number, and an
  interrupt ends them: exit 6, nothing opened to write, and a `dump -r`
  does not go on to the next dataset and its key. A number past
  2^32 − 1 is refused by its value. The rounds are the tool's own loop
  over `hmac` now — the `pbkdf2` crate's one call could not be looked
  in on — as fast as that crate, and held to it and to the vectors of
  RFC 6070 in the tests. A dataset under a passphrase is in the
  fixtures with it: no key, the wrong format, the wrong passphrase and
  the right one are tested on every push, where only the pools a kernel
  made, in the workflow run by hand, held them.
* **A name in a listing reads back to one name.** In text output a
  character that is not seen as itself is shown as its code, `\u{1b}`;
  a name that had such a code written out in it — the six characters,
  not the escape — was shown the same, and a listing had two datasets,
  or two files, it did not tell apart. Where names are what is listed
  — `zvolrescue list` (datasets, and the names and values of their
  properties), `zvolfiles list`, `zvolcarve list` and `roots`,
  `zvoltimeline`, the paths of `zvolreport verify`, the cells of the
  Markdown report — a backslash that would read as the start of a code
  is shown as its own, `\u{5c}`, and any other backslash as it is. A
  line is still shown as text once more by the print that carries it,
  whatever the print site did: that pass leaves backslashes alone, so a
  name already shown, or a string printed with `{:?}`, comes out as it
  went in. A message that is not a listing — an error that names a
  dataset — therefore still shows the two alike; the JSON holds every
  name itself, as it did.
* **An encrypted block with no checksum is told from its copies by
  its MAC.** A pointer that names no checksum — a dataset with
  `checksum=off` — says nothing of its bytes, and the first copy to
  read was taken for the block. Where the block was encrypted and that
  copy was the damaged one, it was refused, "MAC does not verify", with
  the whole copy on the other side of the mirror never asked. The MAC
  is in the pointer, and with the key a copy opens under it or is not
  the block: it is the check now. The other side of a mirror or of a
  vdev under replacement, the other DVA, and what the parity of a raidz
  or a dRAID rebuilds are tried as they are under a checksum; a block
  that opens is counted with the verified, not among
  `blocks_unverified`; and one that no copy opens is refused in the
  words it was. Without the key nothing is known of such a block, as
  before. A gang block is told the same way, though its MAC is over the
  whole block and its pieces have pointers of their own, which name no
  checksum either: where the pieces as first read do not open under it,
  the block is read again with each member that served it left unasked
  in turn — a mirror gives its other side, a raidz rebuilds that
  member's columns from parity — which is what one member holding other
  bytes than the pool's comes to. Pieces gone wrong on two members are
  past it. Found by the damage matrix, on a pool `ztest` made (the next
  entry).
* **The damage matrix knows a block with no checksum by both its
  names.** A block of a dataset with `checksum=off` that will not
  decompress or decrypt under damage is not the tool's defect: nothing
  could tell that its bytes were not its own. The matrix told such a
  block by the name `off` alone. `noparity` is the same absence under
  another code, the reader checks neither, and `ztest` makes datasets
  of it; on the first push whose pool put an encrypted block of one
  under the damage, the block's refusal — "MAC does not verify" — was
  judged a defect of the tool. The two names are one case now, for a
  block walked and for a volume dumped. That the block was refused at
  all, with a whole copy beside the damaged one, was the reader's, and
  is the entry before this.

### Added

* **The damage matrix tells the tool what an operator would, and fetches
  what its cases need.** A manifest's `[recovery]` gives the pool's
  layout as the oracle records it (`hints = "layout"`, every raidz and
  dRAID group reversed with `order = "reversed"`), the order searched
  (`search_order`), the object-set headers `zvolcarve roots` finds on
  the damaged members (`roots`), and a wrong key or none (`key`); the
  pattern `unreadable` zeroes a range as an imager leaves what it could
  not read and marks it in a ddrescue map given with `--map`. The range
  `slack` is what lies on a member past the last metaslab of its
  top-level vdev, placed from the oracle's `zdb -C` capture: space ZFS
  never allocates. Eleven such cases against image-v1, all run against
  its published members: the uberblock rings of every member zeroed —
  refused, and read at the headers found; the configuration of every
  label zeroed — refused, read through the hints, and read through them
  in the wrong order with the order searched; every label of every
  member zeroed whole and read through hints out of order, the order
  searched from the headers found; the boot area overwritten, and the
  slack of every member, read bit-exact; one raidz2 member unreadable by
  its map; a wrong key and none refused. A manifest may name its pool
  (`image`), and `run-matrix.py --print-needs` lists the release files
  the selected cases need, which `fetch-image.sh` then fetches alone
  (`NEEDS`): the published image's matrix fetches 16 of its 20 files,
  the oracle capture the 10 members.
* **Every run of the matrix against the published image keeps its
  report beside the image.** Every run of `realworld.yml` on `main`,
  passes or not, writes its report into
  zvolrescue-testdata as the next `reports/<tag>-rN` — laid out by that
  repository's `tools/add-report.py`, with a README naming the run, the
  commits and every case that was not a plain pass — and pushes it with
  the token `publish-golden.yml` already uses, when the repository
  variable `KEEP_REPORTS` is `true`; until then a report was only an
  artifact of its run, gone when the run's artifacts expire. The token is
  there for publishing, so a commit to the test data on every run is a
  choice of its own.
* **The oracle can say what the files of a published image hold, and
  what its pool's history is.** `oracle-capture.yml` takes `what =
  files-history`: on the ubuntu-26.04 runner the release's members,
  checked against their sums, are imported read-only by the kernel,
  every dataset matched to the GUID the builder recorded, and
  `tests/golden/capture-files.py` records every entry of every
  filesystem and of each of its snapshots as the VFS gives it — each
  filesystem mounted alone, so that a child does not hide what its
  parent holds — with the SHA-256 of a file's content and of each
  extended attribute's value; `zpool history -il` goes beside it, and
  the members' sums are checked again after the export. It is what
  `zvolfiles` and `zvoltimeline` are judged against.
* **The damage matrix judges `zvolfiles` and `zvoltimeline`, not only
  `zvolrescue`.** Where the oracle has the kernel's reading of the
  pool's filesystems and its history, every case also extracts every
  filesystem with `zvolfiles` and holds each entry against what the
  kernel read — type, mode, owner, object number, mtime, a file's size
  and SHA-256, a link's target, every extended attribute — and asks
  `zvoltimeline` for the history, holding every dataset and snapshot to
  the TXG, the manner and the GUID the pool's record gives, and every
  rename, promotion and destroy after the oldest TXG it read to the
  first TXG it read from then on. An entry or an event presented as
  right that is not is a defect whatever the manifest expects; one the
  tool says it did not read whole is partial. A manifest may say what
  the files and the history must come to (`expect.files`,
  `expect.timeline`); the control case, which damages and tells
  nothing, judges every snapshot's files as well.
* **The damage matrix judges `list` and `scan` against zdb.** The
  golden image's oracle had more than it was judged by. Every case now
  also holds `zvolrescue list -r` against `zdb -t T -d` at the TXG it
  listed at — every dataset with its kind, object number, creation TXG
  and referenced size as zdb prints it, and nothing zdb does not name —
  and `scan -vv` against `zdb -l`, `zdb -u` and `zpool status`: the
  nvlist of the label it read of each member, every copy of the
  uberblock zdb printed that verifies, and each top-level vdev it
  assembled, its kind, parity, dRAID geometry and GUID. The control
  case lists at every TXG of the ring zdb recorded, and each TXG at
  which zdb's listing changes must be one `list` names. The features
  `list` reports are held against `zpool get feature@…` and the
  refcounts zdb verified at the same TXG; every slot of every label's
  uberblock ring against `zdb -lu`, and the uberblock of the exported
  pool against `zdb -e -u`, both captured from the published members
  (`oracle-capture.yml`, `what = labels-uberblocks`); the pool's version,
  GUID and each vdev's ashift against `zdb -C`. A listing, a feature, a
  label, an uberblock or a vdev that says other than zdb read is a
  defect.
* **The damage matrix judges `zvolreport` and `zvolcarve`.** Every
  `dump` of a case writes to one evidence log, `zvolreport build` makes a
  report of it and `zvolreport verify` checks it: what the report says
  of each volume must be what the harness found — read whole with the
  oracle's SHA-256, blocks zeroed and said so, refused and no
  extraction, a TXG passed over in a warning — and all it records must
  verify; on the control a byte of an output turned over must fail. On
  the control, and on a case whose every volume `dump` refused,
  `zvolcarve scan` looks for every volume dnode, and each live volume the
  oracle hashes (the encrypted aside) must be among its newest
  candidates of the same block size, carved at its size, by its bytes;
  on the control a volume not found is unexpected.
* **`zvolrescue list` reports the pool's features.** From the MOS at the
  TXG listed, not from a label: `features` in the record names each by
  its GUID, with the count of what holds it, whether a pool cannot be
  read without it, and the TXG it was enabled in — `active` when
  something holds it, `enabled` otherwise, what `zpool get feature@…`
  reports — and the text says how many of each there are. A label's
  `features_for_read` names only the active read-incompatible ones. On
  the golden image all 47, 22 active, as `zpool get` gave them, each
  refcount as zdb verified it (SPEC F-12).
* **The oracle can be given every label's uberblock ring.**
  `oracle-capture.yml` with `what = labels-uberblocks` takes `zdb -lu` of
  every published member and `zdb -e -u` of the exported pool, offline,
  the members' sums checked before and after: the image's builder kept
  `zdb -l` without the rings, and `zdb -u` 21 TXGs before the export.
* **The golden image's builder makes `golden-v2`.**
  `tests/golden/build-image.sh` builds, on the same three top-level
  vdevs, what `image-v1` lacks: a filesystem of every kind of entry —
  nine levels of directories, a fat-ZAP directory, names apart in case
  alone under `casesensitivity=mixed`, one written composed and
  decomposed under `normalization=formD`, hard links, short and long
  symbolic links, a sparse file of 1100 MiB, a file of 4 KiB records
  with two indirect levels, attributes that spill out of legacy dnodes
  and one in a directory of attributes, a FIFO and device nodes — and
  cloned blocks, a clone promoted, rollbacks of a volume and of a
  filesystem, a snapshot and a filesystem destroyed, volumes of
  volblocksize 128K, of `copies=2`, of `checksum=off` and of
  `zstd-fast`, and the hash of `vm/doomed` taken just before it is
  destroyed. Where a volume's compression is on it is written with
  content compression shrinks: `image-v1`'s were filled with a
  keystream, which ZFS keeps uncompressed, so no codec ever read a data
  block of it. The whole oracle is captured by the build itself, offline
  over the exported members and through a read-only import — the
  labels' uberblock rings, the files, the history — and `zdb -dddddd`,
  past what one file in git should be, is kept one file a dataset
  (`tests/golden/split-capture.py`). Given the manifests, the release
  carries only the older copies they name. The `golden` job of
  `realworld.yml` builds it, and uploads the oracle, `IMAGE.md` and the
  report apart from the members; `publish-golden.yml` takes the
  oracle's directory (`golden-v2`; `image-v1`'s stays `golden`).
* **The damage matrix reads `golden-v2`.** `zdb -dddddd` from the
  directory the builder splits it into; `older-self:round6`, the copies
  the image's release holds, which a manifest on either image names
  (`image-v1-round6` still names `image-v1`'s), held to the sums the
  builder records of them where the oracle has those; `image` naming an
  image's tag as well as a pool, for a case aimed at what one image
  alone holds. A volume of `checksum=off` whose bytes come out
  otherwise under damage that overwrote them without a word, where the
  tool says nothing verified its blocks, is `unverified`, not a defect:
  ZFS would hand the same bytes over, having nothing to tell them by.
  On the control it has to come out bit-exact like any other. And on the
  control the carve looks for a volume the build destroyed, and records
  whether a candidate carves to what it held just before or at one of
  its snapshots: its blocks were freed, so nothing is expected. The
  history is judged through a promotion — the promoted clone takes its
  origin's snapshots up to the one it came of, under its own name — and
  a TXG `zvoltimeline` read in part counts for what it reports there:
  the first build of `golden-v2` had both read as the tool's defects.
  `golden-v2` is published (the release of zvolrescue-testdata, 70 of
  70 at its build), pinned in `tests/golden/golden-v2.SHA256SUMS`, and
  `golden-published` runs the matrix over each published image, a job
  each.
* **The satellites of the golden image are built.**
  `tests/golden/build-satellite.sh` builds a small pool for each
  pool-level feature the golden pool does not have: three mirrors with
  the middle one removed (the indirect vdev); a raidz1 exported with a
  pool checkpoint, a volume destroyed after it; a raidz2 with a hot
  spare standing in for a stale disk and a replacing left unfinished; a
  raidz1 expanded from three disks to four; special and dedup vdevs; a
  raidz1 at ashift 9 beside one at 13; a separate intent log holding
  writes the pool never applied (`zpool freeze`), with the volume's hash
  after a replay on a copy beside it; and `multihost=on`. Each with the
  golden image's oracle, captured by the same code, now shared
  (`tests/golden/lib-build.sh`; `build-image.sh` builds `golden-v2` as
  before). The `satellites` jobs of `realworld.yml` build them
  (`only: satellites`, or `sat-<name>` for one) and run the manifests
  that name each; the manifests naming no pool are not run against a
  satellite. `zdb-layout.py --satellite` makes every device a member —
  the log device, and each device of a slot under replacement beside
  the one that stands for it — and the matrix reads every volume of a
  pool with a checkpoint again at the checkpoint's TXG, and the volume
  destroyed after it without being told where. What their first builds
  showed the matrix misjudging is judged right: the devices of a slot
  under replacement where `zpool status` prints the slot, the vdevs of
  the special, dedup and log classes under their sections and a
  top-level vdev of one device by the layout, an array of one integer
  as `zdb -l` prints it (`raidz_expand_txgs`), and a dataset `list`
  says it could not read the kind of (`snapshot(unreadable)`) as said,
  not as a wrong kind. With `multihost=on` the last slot of every ring
  is the heartbeat's: a sync puts its uberblock in slot txg % 31, the
  heartbeat rewrites the newest one there with the time of the beat, and
  `zdb -lu` does not print it. Of a pool with a checkpoint, `zdb -u`
  prints the checkpoint's uberblock after the pool's, and the two are
  read apart; at the checkpoint's TXG the datasets are those `zdb -k -d`
  names, not `zdb -t`'s, which reads the newest uberblock of the rings
  before it; a feature's state at a TXG older than the end is what zdb
  counted there, not what `zpool get` says at the end; and what `dump`
  meets looking through the newer TXGs for the destroyed volume is not
  the case's redundancy at work. A carve's candidates born after the
  newest TXG an uberblock reached — blocks of a pool frozen mid-sync,
  written and never committed — are set aside: the oracle says nothing
  of them. The eight are published (the releases `sat-<name>-v1` of
  zvolrescue-testdata, 0.59 GB in all, 26 of 26 at their build), pinned
  in `tests/golden/sat-<name>-v1.SHA256SUMS`, and judged by
  `golden-published` beside the golden images, a job each; a satellite's
  undamaged reading is its control manifest's. A satellite's members are 256 MiB and its
  volumes sparse: OpenZFS holds back up to 128 MiB of a pool as slop,
  and the first builds of 128 MiB members ran out of space.
* **Pools of the feature sets of older OpenZFS are built too.**
  `build-satellite.sh` makes, with the current OpenZFS, what an older
  pool carries: `compat20` (`compatibility=openzfs-2.0-linux`, a raidz1),
  `nofeatures` (`zpool create -d`, version 5000 with every feature
  disabled, a mirror) and `v28` (version 28, before feature flags, a
  raidz2), the last two compressing with lzjb; the `satellites` jobs
  build them beside the eight. The tool read all three whole at their
  first build — the pool of version 28 too, at every TXG of its rings —
  7 manifests of 7; they are published (`sat-compat20-v1`,
  `sat-nofeatures-v1`, `sat-v28-v1`, 0.19 GB), pinned and judged like
  the others.
* **A satellite made on FreeBSD.** `build-satellite.sh freebsd`, on
  FreeBSD with the OpenZFS of its base system, makes a raidz1 of three
  disks each laid out as the installer lays one out — a GPT, a
  freebsd-boot partition, a freebsd-zfs one labelled `gpt/<disk>` — on
  md devices, the pool on the labels, and captures the same oracle
  there (`lib-build.sh` finds the members where the builder says,
  mounts read-only as FreeBSD does, and `capture-files.py` reads no
  extended attributes where Python has no `listxattr`). The members
  are the whole disks; `zdb-layout.py --map` gives each the offset of
  its vdev. The `satellite-freebsd` job of `realworld.yml` builds it
  in a FreeBSD 15 VM and runs its manifests on the runner (`only:
  sat-freebsd`), and `only` takes its environments as words now, so
  that `sat-freebsd` starts neither the FreeBSD kernel matrix nor the
  other satellites. Made on FreeBSD 15.1 with OpenZFS 2.4.2, it passed
  its 4 manifests at the first build — the tool given the whole disks
  and finding the pool on them, the primary GPT of one zeroed among
  them — and is published (`sat-freebsd-v1`, 45 MB), pinned and judged
  like the others. `publish-golden.yml` makes the test data's
  `COVERAGE.md` again with the oracle it adds.
* **A satellite at scale.** `build-satellite.sh scale` makes a mirror
  with 200 filesystems under `fs`, every one snapshotted with the rest
  at each of ten rounds — over 2,000 datasets — whose manifests are held
  out of the regular runs. Its oracle leaves `zdb -dddddd` out, keeps of
  `zdb -dddd` each dataset's own line and the datasets of the newest 16
  TXGs (`DEEP=0`, `BY_TXG=16` of `lib-build.sh`), a file a dataset and
  a listing of them all being what thousands make of each. An image the
  published job marks `held` is skipped by every run but a held-out one.
  So many records wrap the pool's history — a ring of a thousandth of
  the pool's space that keeps what the creation logged and, of the rest,
  the newest — and the harness judges the timeline of a wrapped one by
  `zfs get createtxg,origin` where the record of a dataset's coming
  into being is gone, and leaves a change the tool dates before the
  oldest record kept unjudged. Published as `sat-scale-v1` (90 MB),
  pinned, and `held` in the published job.
* **A satellite with a large volume.** `build-satellite.sh large`
  writes `vm/big`, 10 GiB of 8K blocks with zstd: the disk of a
  database's machine — text, the keystream, and preallocated pages of a
  header and a trailer each, which ZFS keeps in the block pointer itself
  (`embedded_data`), every 64th a page of rows — over 1.3 million blocks
  under four levels of indirect blocks, with offsets past 4 GiB in the
  volume and in its 12 GiB members. A fresh pool fills its metaslabs one
  after another, whole (OpenZFS 2.4's allocator, whatever
  `zfs_metaslab_switch_threshold` says), so 4.5 GiB of zeros stored as
  they are take the first metaslabs, `vm/big` is written after them and
  they are destroyed after it, as an old pool's blocks sit where space
  was free; the builder checks that each member holds something past
  4 GiB, and digs the zeros back into holes after the export. Its
  manifests are held out. The harness zeroes a member's range by
  punching a hole in its copy where the file system can, rather than
  writing gigabytes of zeros out of memory; the carve judge passes over
  a candidate whose `implied_size` is past the volume's size (another
  volume's: of the newest 8K candidates, all were `vm/big`'s); and the
  satellites job makes room on the runner's disk for it. Published as
  `sat-large-v1` (850 MB), pinned, and `held` in the published job.
* **The readers are fuzzed, not only the parsers.** The eight fuzz
  targets gave one block to the parser of one block; nothing above the
  parsers was fuzzed, and a flipped byte of a finished image does not
  reach it either: the checksum of its block refuses it first. Ten
  targets are new. `pool` reads a whole fixture pool the way the
  programs read one — labels, uberblocks, the MOS, the dataset tree,
  volumes, filesystem trees, a removed vdev's mapping, a checkpoint,
  raidz and two top-level vdevs, compressed blocks, and a scan of raw
  space over the same members — with its metadata changed *while the
  pool is built* (`zfs_read::fixture::mutating`, `zfs_read::damaged`):
  each block before its checksum is taken for the pointer to it, each
  label before it is sealed, each block of an intent log before the
  checksum it carries is. `objects` reads ZAPs of either kind and arrays
  of dnodes whose blocks are the input, stored under checksums that
  pass. `crypt` unwraps keys of any length under any suite and decrypts
  blocks under any pointer. `text` is what a run is given by hand: a
  ddrescue map, a layout in `--hints` and reads through it, a time for
  `--before`, names to print. `raidz` and `draid` hold the column
  layouts to their own rules on any geometry a label can name, and RAIDZ
  parity to giving back whatever columns are taken away; `ranges` holds
  the set a space map replays into against a flag for each unit;
  `signature` is the superblocks a volume is recognised by; `attrs` is
  what hangs off a parsed header; `zil` is one block of an intent log,
  made of the input and sealed after — a log block is verified by a
  checksum it carries inside itself, which kept its records behind it
  from every changed byte — and two of the pools `pool` reads went down
  with writes in their logs. All eighteen run in CI on every push, 30
  seconds each. What `pool` finds is written out as member images by the
  new example `mkdamaged`, so that the five programs can be run over it:
  9,776 runs of them over 400 inputs of its corpus ended in no panic and
  no hang.
* **What `1.0.0` waits for is set out, and there is a way to do it.**
  SPEC §10 said "three real-world incidents with documented outcomes",
  and nothing said more: not what an incident is, not which outcomes
  count, not what a record holds or where it goes — and the release
  notes named another wait, the real-environment matrix. A gate nobody
  can tell is passed is not one. REALWORLD-TESTS now has it under
  "Incidents": a volume lost from a pool made for use and used, either
  in the wild or induced on such a pool on purpose, after the volume
  was read once through the kernel; three pools, not three volumes of
  one; an outcome the tool promises — whole, or partial and counted, or
  refused for a reason that is true — or else a defect, fixed, and the
  fixed build run over the same members; a record of the hardware and
  the numbers, and never a name. None is recorded: 0 of 3.
  `tests/realworld/incident.sh` takes one down. `before` hashes the
  volume through the kernel on the host; the operator types the loss;
  `after`, on the rescue system, reads the members with the tools and
  writes the record with the names left out, and `-l` is for a root
  pool that stays imported. It only reads, and needs `/bin/sh` and the
  base system. The path is rehearsed where it will be needed: H1 and H2
  of the kernel matrix on Ubuntu, Debian and FreeBSD — H2 reads the
  members of a pool still imported and written to, which nothing had
  done — H1 on mfsBSD, and the script on a fixture on every push. A
  partial image is held there to the kernel's bytes and to what the
  members still hold, by `zdb`'s listing of the volume's blocks: every
  block zeroed is one the pool has overwritten, or one behind an
  indirect block it has overwritten in every copy, and nothing it still
  had is given up. A rehearsal is on a pool made for it, and is not
  counted. An issue form, *Incident*, is the way in for somebody else's.

### Changed

* **Every release says where the wait for `1.0.0` stands.** The three
  incidents need a pool that has been in real use, and the project has
  none; with nothing said, the wait would have gone on unnoticed. The
  notes of every 0.x release now carry the count from REALWORLD-TESTS
  ("0 of 3 are recorded") with what an incident takes and where the
  script is, for whoever reads them and has such a pool; RELEASING.md
  has it said before the tag; and CI holds the count to the README's
  roadmap, to the Ukrainian text and to the number of records.
* **The check before a release runs the matrix on the kernels too.**
  The full check was `only: published-held-out`: the published images
  and their manifests. The jobs that make pools on real kernels —
  Ubuntu, Debian, FreeBSD, mfsBSD — were not in it, and so had not run
  since v0.9.8, through ten releases. Run now, every scenario passed on
  every kernel but one of the matrix's own: R, the report built of the
  run and checked back, failed everywhere, because `zvolreport verify`
  has since come to hold a report to evidence that is not where it is
  looked for (exit 4), and the script removed F7's failing device
  before it checked the report that names it. The report is now checked
  while everything it names is still there. RELEASING.md's step 2 is
  `only: published-held-out ubuntu debian freebsd mfsbsd`.
* **The real-world workflow runs only by hand.** `realworld.yml` had a
  schedule, every Monday, that ran `golden-published` over the published
  images; it is gone, and every job of the workflow, that one too, runs
  when it is started from Actions → Run workflow. The images are pinned
  and do not change, so a run with no change to the tool or the
  manifests judged the same thing again; the matrix is run when either
  changes, with `only: published`. The full check, `only:
  published-held-out` — the held-out manifests and the two images that
  have only those — is a step of the release procedure
  (`docs/RELEASING.md`, step 2) and runs only then.

* **The signatures are made and checked by `ed25519-dalek` 3.**
  RUSTSEC-2026-0620 is a fault in the AVX-512 backend of
  `curve25519-dalek`, the arithmetic under the signatures `zvolreport`
  makes and checks: there a multiplication by a point of someone else's
  choosing — a public key, when a signature is checked — could come out
  wrong. The version the workspace had, 4.1.3 under `ed25519-dalek` 2,
  compiles that backend only when the compiler is a nightly one, and the
  releases, the FreeBSD port, the AUR package and CI are built by
  stable: no binary that was released has it. The fix is in 5.1.0, which
  only `ed25519-dalek` 3 takes, and the workspace has moved to it;
  `deny.toml` records no advisory. A signature and a key are what they
  were: of the same report under the same key the two builds write the
  same signature, byte for byte, and each checks what the other signed.
  Behind the new library come the RustCrypto crates of its generation —
  `sha2` and `digest` 0.11, beside the 0.10 the rest of the workspace
  hashes with — and `sha2` 0.11 is held at 0.11.0 in `Cargo.lock`: the
  later ones ask for a newer Rust than the rest of the tree does.

* **The manifest says the Rust the tree needs: 1.87.** `rust-version`
  said 1.85, and that has not been so for as long as `ruzstd` 0.9 has
  been in `Cargo.lock`, which is since v0.9.7 at the least: the crate
  uses what Rust 1.87 made stable, and a build by 1.85 or 1.86 was
  refused, by cargo, in its name. Nothing built with the version the
  field named, so nothing noticed. It says 1.87, and CI checks the whole
  workspace — tests and examples too — with exactly that toolchain on
  every push: a dependency that asks for more is refused there when it
  is taken.

## v0.9.18 — 2026-11-25

**A pool with no uberblock left is read at the headers the carver found.**
Every program that reads a pool — `zvolrescue list` and `dump`,
`zvolfiles`, `zvoltimeline` and `zvolcarve` — reads one whose uberblock
rings are all gone at the object-set headers `zvolcarve roots` found
(`--roots`): a volume by its name, a filesystem's files, the history,
and the destroyed with the commands that get them back. With no label
left either, the pool's name and GUID come from the MOS a header leads
to, the layout from `--hints`, and `--search-order` finds a raidz's
member order from the headers. A report names the run each extraction
is of and the dataset a carved volume was, in a format of version 2
that still verifies a report of version 1. A dnode a scan finds in two
copies of its block is one candidate, not two. And the labels
`scan --emit-label` writes are imported by the kernel, in CI, as
`zpool import` takes them.

### Fixed

* **A dnode found at two places is one candidate.** A block of dnodes
  is metadata, and the pool writes it two or three times over; the
  scan listed each copy as a candidate of its own, walked each, and
  left the operator to choose between two that are one. On a pool with
  every label zeroed, the 42 volume candidates of three volumes were
  21 dnodes twice; without a profile, 5383 were 438. A dnode found
  again byte for byte is listed once, where it was first met, with
  where else it is (`copies`, and `the same dnode also at` in `list`),
  and the index counts the copies it folded (`ditto_copies`); the walk
  is not done again, nor is a dataset that points at the copy lost —
  it names the candidate where none pointed at the first. A scan in
  parts folds them as one pass does.

### Added

* **The kernel imports a pool from the labels `scan --emit-label`
  writes, in CI.** They were checked against `zdb -e`, OpenZFS in
  userland, and v0.9.17 said what was not tried: `zpool import` on a
  kernel, which is what a person does with them. CI's job that loads
  the zfs module now makes a pool of a mirror and a raidz1 on image
  files with the kernel, writes files into it and exports it; erases
  the configuration of every label on copies of the members, so that
  `zpool import` finds no pool there; emits a label for every member
  and position through the layout `scan` tells and places it; and
  imports the copies read-only — every vdev online, every file the
  bytes the kernel wrote (`tests/crosscheck-labels.py`). The kernel of
  Ubuntu 24.04, OpenZFS 2.2.2, imports them as they are, without `-f`.

* **A report says which run each extraction is of, and what a carved
  volume was called.** A volume dumped, interrupted and resumed is
  three rows of a report that read alike, and which command — at what
  time, with what exit status — gave which was not in it: an
  extraction names its command, by its place among them (`command`),
  and the Markdown numbers the commands and has a `Run` column. A
  volume `zvolcarve dump` wrote was in the report as `c0005`, its place
  in a scan, though the run's record has had the dataset's name since
  `roots` gives it: the name and the GUID are in the report
  (`dataset_name`, `dataset_guid`), and the table shows
  `c0005 (e1/v1)`. These are fields the report had no place for, and
  `verify` builds a report again from its logs and holds it to all of
  that — a field added is a difference in every report built before
  it. So the report format is version 2 (`report_version`), and
  `verify` builds a report of version 1 again as version 1 had it and
  says so; a report of a version this build does not know is refused,
  as before.

* **A pool no uberblock leads to is read at the headers `zvolcarve
  roots` found.** With every uberblock ring gone `list`, `zvolfiles`
  and `zvoltimeline` ended "no verified uberblock" (exit 3): the carver
  found the MOS and the volumes, and named them, and nothing else of
  the pool could be read — a filesystem, a snapshot, the history, a
  volume by its name as `dump` extracts one. `--roots FILE|DIR`, taken
  by `zvolrescue list` and `dump`, `zvolfiles`, `zvoltimeline` and
  `zvolcarve`, gives the `roots.json` that `roots` wrote. Each header
  in it that a pool walked out of is a transaction group to read at,
  beside those of whatever uberblocks are left — where the uberblock
  of a group is left, the uberblock is what the group is read by — so
  the newest that reads is listed, a dataset is looked for from the
  newest back, and `--txg` names one. The header is read again from the
  member it is on, and a file that is not of these members as they are
  is refused (exit 1). Nothing vouches for a header that was found, as
  an uberblock's root pointer vouches for the one it leads to; every
  block under it is verified by its pointer, as any is. It says no
  time: such a group's `time` is `unknown`, the timeline's events of it
  carry none, and `--before` chooses none of them. A run that read at
  one says so, with the member and the byte offset (`carved_root`;
  `carved_txgs` in `list` and the timeline); the file is among the
  record's inputs, `zvolreport` warns of such a run, and the command
  the timeline prints for what was destroyed names the file. `roots`
  prints the command that lists the pool so, and `scan --like` reads a
  sibling at a header. A header `roots` found with no layout to walk it
  by — no label, no `--hints` — is taken too, and walked through the
  layout the run is given; one walked to nothing is passed over, as
  before. `--search-order` reads every member order of a raidz from
  the headers as from uberblocks, so a raidz with no label and no
  uberblock left no longer needs its members given in order: where
  none is left, every order had nothing to be read from, and the search
  ended "no order … reads this pool at all". A pool with no label
  either takes its name and GUID from the MOS such a header leads to.
  On a pool made through libzpool with every label zeroed whole and
  the layout in `--hints`:
  `list` lists it, `dump` writes a live volume and two destroyed ones
  by their names, byte for byte, and `zvoltimeline` tells their
  creation and destruction with the commands that get them back; on
  the same pool with its labels, a header gave a transaction group the
  ring had lost. On a raidz2 of five made through libzpool, every label
  zeroed whole and four of the five members out of place in the
  hints, `--search-order` settles on the order written, with no
  checksum mismatch, and the live volume and the destroyed one are
  dumped through it byte for byte; through the order the hints gave,
  every block of the destroyed volume failed its checksum.

## v0.9.17 — 2026-11-25

**What a pool still holds is read, and what was not checked is counted.**
A transaction group from before a device removal reads through the
mapping the pool wrote since, and the pool checkpoint is a transaction
group every tool reads at; under raidz and dRAID a failed disk that
still answers no longer stands for its column while the spare that has
it goes untried; and a dataset under a part of the tree that did not
read is no longer taken for absent. Blocks that carry no
checksum are counted apart from the verified, and what a dataset's
intent log holds that was not applied is counted and said. A volume of
4K or 8K blocks reads six to ten times faster. The history holds where
the clock does not: a line a rewind left behind is told by what its
groups hold, not by their dates, and a multihost heartbeat dates
nothing. The label `scan --emit-label` writes is the pool's own, which
`zdb -e` opens, and `--hints` describes vdevs of different ashift. The
record holds where it did not: a report tells an image a later run
wrote over, `--resume` no longer takes a state that vouches for
nothing, and the record of an image kept by `dump -r --resume` is the
run's own. And `zvolcarve` works where nothing names the pool: a
member with no label is searched at every sector and placed by its
pointers, a scan that did not finish is neither written over nor
listed as whole, `roots` says what it cut, and a candidate is named by
the dataset the pool's roots give it.

### Fixed

* **`zvolcarve roots` says what it cut, and names the pool's last
  root.** The list was cut to `--max-roots` (32 by default) and
  `"truncated": false` was written: 80 headers on the members, 32
  listed, nothing said of the other 48. And the ranking — what yields
  most of a pool first — puts the pool's last state last once a
  dataset has been destroyed, so the default output of the command
  that finds the MOS when no uberblock survives did not hold the MOS
  the pool was at: every root listed was 17 transaction groups old or
  more. `truncated` is true of a list that was cut, `found` is how
  many headers there were, and the newest header a pool walks out of
  is named whatever its rank (`newest`). One header is listed once,
  with where its copies are (`copies`): the three places the MOS is
  written to, and on a raidz the parity of a one-sector block, were a
  row each — six rows a transaction group on raidz1, so that 32 rows
  were the roots of six. On that pool 107 rows are 18 headers.

* **`zvolcarve list` says when it is the list of part of a scan.** On
  the workspace of a scan that stopped — a signal, `--max-hits` —
  after 4.4 of 96 MiB of each member, `list` printed its hundred
  candidates and exited 0 with not a word, nor a field in the JSON,
  that the rest was unread: handed on, the list read as the answer
  about the disk. It says `NOT FINISHED` and how far each member was
  read, and the index carries it (`progress`: `complete`, `reached`,
  `member_bytes`, the `range`); for an index written before, `list`
  takes it from the state beside it.

* **`zvolcarve list` does not round a failed block away, and `-v`
  explains the score.** A candidate with one block of 640 that failed
  its checksum — or 4999 of a million — was listed `100%` verified
  with score `1.00`: both columns were rounded to the nearest. They
  are rounded down, and `100%` is said only of a walk in which nothing
  failed. `-v` printed the same list; it now follows each candidate
  with what the score is made of (the profile, the dnode's structure,
  the walk) and with the walk's counts — verified, holes, failed — as
  COMPANIONS C-05 asks.

* **Names from the pool are shown as text by `zvolcarve` too.** The
  pool's name in the line `scan` and `list` begin with, and the
  dataset names `roots` lists, were printed as the pool gave them: a
  name with an escape sequence in it reached the terminal as one. They
  are shown as `zvolrescue` shows them, control characters as their
  codes; JSON was always safe.

* **`zvolcarve list --evidence-log` writes its record.** The option
  was taken, the file created, and nothing written to it. The run is
  recorded like every other: the workspace, how many candidates were
  shown and whether the scan was complete, with the index as the input
  it read.

* **`zvolcarve scan --resume` goes on with the compressions the scan
  began with.** A resume with another `--compressed` list was taken:
  the first ten megabytes read with all four and the rest with `none`
  made a "complete" index of 652 candidates where one pass finds 2932,
  and nothing in the workspace said which compressions any of it had
  been read with. The index records the list (`compressed`), and a
  resume with another is refused (exit 1), as one with another profile
  already was.

* **`zvolcarve scan --resume` holds the state to the scan it is of.**
  A `state.json` that parsed was taken as it stood: of another
  version, with one entry where two members are given (the second was
  read from byte 0), or with a place past the end of a member (it was
  not read at all) — each ended "complete", exit 0. They are refused
  (exit 1), and the state is left as it is. So is a state whose index
  is gone: gone on with, what the scan had found before was in no
  index. An index with no state is replaced by the scan that starts
  over; added to, its slots and bytes were counted twice.

* **`zvolcarve scan` does not write over a scan that did not
  finish.** `scan -o DIR` without `--resume`, into a workspace an
  interrupted scan had left, replaced its candidates and the place a
  resume would have gone on from, without a word: a directory name
  used twice, or `--resume` forgotten, cost the hours the scan had
  read for. It is refused (exit 1) and names `--resume`. The index of
  a finished scan, or of a `--sample`, is replaced as before, and the
  run says so.

* **`zvolcarve` looks for compressed blocks at every sector of a
  member nothing says the ashift of.** With no label and no `--hints`
  the compressed pass of `scan` and `roots` stepped 4 KiB, taking
  ashift 12 for granted. On the members of a pool of ashift 9 with
  their labels gone — the pool a carve is for — seven blocks in eight
  were never tried: 410 candidates for 3072, 2 volume dnodes for 18,
  exit 0 and a state that said `complete`. The step is the sector,
  which no block is finer than; a member whose top-level vdev states
  its ashift is stepped by it, as before.

* **`zvolcarve scan` takes the start of an unlabelled vdev that
  `zeropoint` puts first.** A member that begins at an offset of its
  own — a partition whose table is gone — is placed by its block
  pointers, and the start was taken only with twice the agreements of
  the runner-up. Metadata is written two or three times, the copies
  often one metaslab apart, so a base wrong by that distance agrees
  with every pointer that has a second copy: 56 of 64 probes at the
  start, 31 a metaslab on, and the right start was thrown away without
  a word — 126 candidates and no volume for 5383 and 42. Agreements
  that are another copy of a block the first base places are that
  base's, and are not held against it; `zeropoint` says how many of a
  base's are such (`copies_of_first`). A start the pointers do not
  settle is said, with the bases they were closest to.

* **`zvolcarve scan --like` finds the volume made like its
  neighbour.** It took the neighbour's `volsize` as the exact size of
  what is looked for, and the depth of its tree as the exact depth. A
  candidate is measured by its dnode — one block past the highest ever
  written, and the depth that block needed — so the lost volume matched
  only if it had been written to its last block: with a tail never
  written, as a VM's disk has, the very volume the option was given
  for failed the profile, fell from 1.00 to 0.45 behind forty objects
  of other kinds, and with `--strict-profile` the scan ended "nothing
  found", exit 3. The size is taken as the most a candidate's can be
  (`"size": [0, volsize]` in the profile the index records) and the
  depth is not taken; `--levels` and `--size` still say more. A dataset
  that is not a volume was "I/O error: … data object is free"; it is
  said to be a filesystem, exit 1.

* **A search profile no dnode can match is refused.** `--levels 0`,
  `--volblocksize 0` or one that is not a whole number of sectors,
  `--dnode-type 0` (a free slot) or a type the scan does not recognise,
  a `--size` below one sector — on the command line or in `--profile` —
  searched, matched nothing and ended as a scan that found nothing
  (exit 3), or with a soft profile listed every candidate as a miss.
  They are usage errors (exit 1) that name the field, as a range whose
  start is past its end already was.

* **`zvolcarve scan --range` and `roots --range` that end past the
  member end with it.** A range has no open form, and the end that
  says "to the end, wherever that is" is the largest number there is:
  `--range 0-18446744073709551615`. The end was rounded up to a
  512-byte slot before it was held to the member, wrapped to 0, and
  the scan read nothing: "0 candidate(s) from 0 slot(s) in 0 bytes",
  exit 3, and a state that said `complete` — so that `--resume` did
  not repair it either; `roots` said no MOS header was in the range
  that was read. A debug build stopped on the overflow. The end is
  held to the member first.

* **The template `scan` prints for a vdev that is one disk is a
  layout.** The `tree` of every top-level vdev in `scan -f json` is in
  the shape `--hints` takes, so that the scan of a healthy pool can be
  kept for the day its labels are gone. A disk that is a vdev by
  itself — the top of a stripe, a leaf beside a spare inside a dRAID —
  was written `{"kind": "disk"}` with no member, and the hints take no
  vdev without one ("needs members or children"): of a stripe, or of
  a dRAID with a spare in use, the template described nothing. Such a
  vdev carries its one member. The cross-check against `ztest` pools
  hands the layout on as well now: with every configuration erased on
  copies, a label is emitted for every member and position and
  placed, and `zdb -e` has to list from the copies the datasets it
  listed from the pool.

* **The label `scan --emit-label` writes is the pool's own.** It was
  made from the layout alone. With no `name` or `guid` in the hints —
  the manual says both may be left out — the run showed the pool's own
  from its MOS and sealed `recovered`, GUID 0, into the label: placed,
  the datasets were `recovered/…`, `dump` of the volume by its name
  was "dataset not found", and `zdb -e` stopped on an assertion. With
  the name and GUID given, this tool read the copies and OpenZFS
  still did not — `invalid label: 'features_for_read' missing`, and
  behind that vdev GUIDs made up here, whose sum is not the one every
  uberblock records. SPEC F-67 says the label is for `zpool import`.
  The pool's configuration is in its MOS, and a label is that
  configuration seen from one member: read through the layout it
  gives the pool's name and GUID, the GUID of every vdev, `asize`,
  the metaslab array and `features_for_read`, and the layout says
  which member the file is. The geometry beside the label says in
  `config` that it is the pool's (`pool`), with `pool_guid`,
  `top_guid`, `vdev_guid` and `features_for_read`; where the MOS does
  not read through the layout, or holds the vdev in another shape, it
  is the template it was (`template`), and `note` says why. The
  label's `txg` is the configuration's. A mirror's sides hold the same
  bytes, so which of them a file is rests on the layout's order alone,
  and the geometry says so. Checked against OpenZFS 2.2.2 on pools
  made through libzpool — raidz1; mirror + raidz2 + dRAID; raidz1 at
  ashift 9 with raidz1 at 12; a pool with a vdev removed — and on
  seven `ztest` pools: every configuration erased on copies, a label
  emitted for every member and position and placed, `zdb -l` prints
  what it prints for the originals (but for the `txg` of a vdev whose
  labels the pool last wrote one group before its configuration), and
  `zdb -e` opens the copies and lists the same datasets; on the
  libzpool pools `zdb -bcc` walks every block of them with no leak.
  Not tried: `zpool import` on a kernel.

* **A `--hints` file is read strictly.** Three ways a layout could be
  wrong and be taken. A key nothing reads was passed over without a
  word, and a key misspelt is the key left out: `"nparty": 2` on a
  raidz2 read it as the raidz1 a raidz is by default — nothing of the
  pool, and no hint that the parity given had never been looked at.
  Such a key is refused with exit 1 and named with the keys the
  layout, a vdev or a member does have; `comment` may hold a note in
  any of them, JSON having no other place for one. A `guid` that was
  not the pool's was taken, shown as the pool read, written into the
  evidence record and sealed into the label `--emit-label` made; the
  pool's own configuration, read from its MOS through the layout,
  says whose it is, and a GUID that differs is refused with exit 1,
  the pool's named. And a member was matched to the command line by
  the spelling of its path — `nl/d0` there and its absolute path in
  the hints was "not among the members given" — where everywhere else
  one file under two names is one disk; it is matched as a file now.
  `scan --hints` without `--emit-label` read the file not at all and
  passed one no other command would take; it refuses it before
  scanning.

* **A pool whose vdevs differ in ashift can be described in
  `--hints`.** The layout had one `ashift` for the whole pool. A pool
  of 512-byte disks grown with a vdev of 4Kn ones has two, and where a
  raidz column lies depends on the one of the vdev it is on: with the
  labels gone, a pool of `raidz1` at ashift 9 and `raidz1` at ashift 12
  read with 522 of 1536 blocks zeroed under one value and 754 under
  the other, exit 4, and `zvolcarve` found 1671 candidates where the
  labels gave 1762. An `"ashift"` written inside a vdev was ignored
  without a word. A top-level vdev now gives its own beside its
  `kind`, the pool's standing for those that do not, and it may be
  left out when every vdev gives one; an `ashift` in a group nested in
  a vdev, which nothing reads, is refused with exit 1. The `tree` of
  each vdev in `scan -f json` carries the vdev's ashift, so the
  template kept from a healthy pool describes it; `--emit-label`
  writes each vdev's own, and the `layout` of the evidence record
  holds it. Checked on pools made through libzpool: the volume reads
  the same bytes through hints, also with one member of each raidz
  missing, through the labels emitted from them, and carved by
  `zvolcarve`.

* **The labels `scan --emit-label` makes for a pool of several vdevs
  say which vdev each is of.** Every emitted `vdev_tree` carried
  `id: 0`, whichever top-level vdev of the layout the member was in.
  One vdev is all the round trip in CI has, and there 0 is right.
  Placed on copies of a pool of a mirror, a raidz2 and a dRAID, every
  label verified, and the pool the layout had just read whole was
  "top-level vdev #1: no scanned member describes it — MISSING", with
  the nine members of the other two vdevs set aside as "superseded by
  a newer label" and the volume refused: `DVA names unknown top-level
  vdev 2`, exit 3. The tree is written with the vdev's own id. The
  synthetic GUID of a group nested in a vdev was the vdev's own for
  the first such group; each group has its own now. Checked on a pool
  made through libzpool, `mirror` + `raidz2` + `draid1:2d:1s:4g`: with
  the emitted labels on copies and no layout given, the volume reads
  the same bytes.

* **The pool checkpoint is a transaction group to read at.** From
  `zpool checkpoint` until the checkpoint is discarded nothing the pool
  held is freed, and the uberblock of that moment is kept in the MOS
  object directory — long after its transaction group has left every
  uberblock ring. Nothing read it. A volume destroyed after a
  checkpoint, which `zdb -k` shows whole, was "not found at any of 32
  verified TXG(s)"; `list --txg` of the checkpoint's group was "no
  verified uberblock matches the requested TXG"; and `zvoltimeline`
  began its history at the oldest group in the ring, where the volume
  had never existed, though T-01 asks for "the checkpoint TXG if
  present". The checkpoint is now one more group for every tool, asked
  of the newest transaction group that reads: `list` names it
  (`checkpoint_txg`, `checkpoint_time`, and it is among
  `available_txgs`) and `--txg` reads it; `dump` and `zvolfiles` look
  for a dataset there last and say when that is where they found it;
  `zvoltimeline` reads it as the first group of the history and marks
  it with a `checkpoint` event, so that what was destroyed since is
  last seen at it and the command printed gets it back; and
  `zvolcarve --like` finds a destroyed sibling there. On a pool made
  by OpenZFS's own code, with a volume destroyed after the checkpoint
  and the ring gone round, `dump` of the volume is the bytes it had.
  A checkpoint that was discarded is not looked for: what it kept has
  been freed since.

* **A transaction group from before a device removal reads.** A pool
  that has had a top-level vdev removed (`zpool remove`) keeps a
  mapping from that vdev's addresses to where its blocks were copied,
  and the reader took it from the configuration of the transaction
  group it was reading. One from before the removal has the vdev as a
  device there and no mapping: `dump --txg` of such a group refused
  every block on that vdev as "DVA names unknown top-level vdev 1" —
  283 of a volume's 512, exit 4, on a pool the removal had left whole —
  and `list --txg` listed it without a word, exit 0. Every reader now
  starts with the mapping of the pool's newest configuration, and such
  a group is read through it; a block read that way is verified by its
  checksum like any other, so a mapping written after the pointer
  misleads no read. The mapping holds what was still allocated when the
  removal ended. A block freed before that was never copied and is on
  the removed device only, which the removal leaves as it was under a
  label of txg 0 naming the indirect vdev: `scan` called such a device
  one that "was being attached/replaced, never part of a committed
  configuration", and nothing read it. Named among the members it is
  now read for those blocks, and for nothing else — on a pool made by
  OpenZFS's own code, a volume rewritten before the removal came back
  at the older group with 7 of its 512 blocks lost, against 73 without
  the device.
  `list`, `dump` and `zvolfiles` say when the group they read is from
  before a removal, and their records name the vdevs as
  `removed_since`.

* **`dump`: unreadable blocks are listed as ranges, and the list has an
  end.** Every block that could not be read was a record kept in
  memory, a line of the summary and an entry of the JSON and of the
  evidence log, each with its reason, and nothing joined two that lay
  side by side. Half a gibibyte of 4 KiB blocks with one of two
  top-level vdevs gone was 64 524 lines on the terminal and one line of
  5.9 MB in the log; a terabyte of 8 KiB blocks would have been some
  65 GiB of memory by the end of a run of hours, against N-03's 512
  MiB — and a vdev gone is the case the tool is for. Blocks lost one
  after another for one reason are now one range, as long as they go
  on (`blkid` is its first block); the summary names the first hundred
  ranges, the record the first 10 000 (`bad`), and the rest are
  counted, in ranges and in bytes (`bad_unlisted`). The same half
  gibibyte is 5 471 ranges, 105 lines and half a megabyte of log. The
  count of blocks written as zeros is of every one, as before, and the
  resume state carries the bounded list and the count, where it grew
  by every run's own list. `zvolcarve dump` has the same record.
* **A size no image can have is refused, and a long hole at a volume's
  end is said.** `zvolcarve dump --size 18446744073709551615` was
  taken, and the run hashed the zeros after the volume's last block —
  2^64 bytes of them — with nothing to say it would never end; a
  volume whose `size` property read as much did the same to `zvolrescue
  dump`. A size past 2^63 − 1 bytes, which no file and no device can
  hold, is refused before anything is opened to write (exit 1 for a
  `--size`, 3 for a size read off the disk). A size that can be is
  still a size: what follows a volume's last block is hashed as zeros
  at the rate a hash goes, about a gibibyte a second, and for a thin
  volume that is most of the run, with no block read and the count of
  blocks standing still. A hole of a gibibyte or more is now said on
  standard error before the run begins, and a run interrupted in it
  says "after its last block, in the hole that ends the volume" where
  it said "at block 640 of 640".
* **A volume of small blocks was read at a tenth of the rate of one of
  large blocks.** Every block of an object comes down through its
  indirect blocks, and each of those was fetched, checked against its
  checksum and decompressed again for every block under it — 1024 times
  for one 128 KiB indirect block; the pool reader keeps the bytes a
  member gave, not what they decode to. A volume with `volblocksize=4K`
  read at 21 MB/s and one with 8K, for years the Proxmox default, at
  45, with the processor busy decompressing; a 1 TiB volume was hours
  of that. A hole cost the same 120 µs as a block, so a sparse 1 GiB
  volume of 8K blocks took 8 s to say it was empty. The object reader
  keeps the indirect block it read last at each level, by its pointer:
  the same volumes now read at 220 and 290 MB/s on the same host, and
  holes at the rate their zeros hash, about 1.3 GB/s. `zvolfiles` and
  `zvolcarve dump` read through the same code. `tests/bench.sh`
  measured blocks of 128 KiB only, and its floor never saw this; it
  now has a 4 KiB and an 8 KiB volume.
* **The port's `distinfo` named the GitHub tarball as the ports
  framework never looks it up.** `packaging/freebsd/distinfo.sh` wrote
  it as `rust/click0-zvolrescue-vX_GH0.tar.gz`, first; the framework
  looks a checksum up by the file's name to the letter, and for this
  port that name is `click0-zvolrescue-vX_GH0.tar.gz` — only crates go
  under `rust/crates` — written after them. `make checksum` on the
  committed file found no checksum for the tarball, in every release
  since the script was written, and any `make makesum` rewrote the
  file. The hash and the size were the tag's all along; the name and
  the place are now what `make makesum` writes. CI did not see it: the
  port's job writes its own `distinfo` in the VM, and the check added
  in v0.9.16 looked at crate lines only. `check-distinfo.sh` now holds
  the committed file to the names and the order of the one makesum has
  just written there, and to the same shape on every Linux run. The
  `distinfo` inside the v0.9.16 tag and the tags before it is as it
  was: a port made from one of them needs `make makesum`.
* **`--map`: a map longer than its image is counted to the image's end,
  and said not to fit.** A ddrescue map shorter than its image has what
  it says nothing of refused; one longer was taken without a word. Its
  ranges past the image's end were summed into what was "never read" of
  the image — 268 MB of an image of 96 MB, none of them in it — and an
  image cut short of bytes its own map marks as read, which is the
  labels at its end looked for in the wrong place, drew no note at
  all. The counts are of the image's own bytes, and a second line says
  how many bytes of the map lie past the end and how many of them it
  marks as read: the map of a larger disk, or an image cut short.
  `scan` has them in its record (`beyond_image`, `beyond_image_read`).
* **`zvolfiles --path`: a name two entries answer to is neither.** A
  path that is on disk under no spelling of its own is matched by
  folding case where the dataset folds it, and a dataset with
  `casesensitivity=mixed` may hold `Readme` beside `README`: `--path
  readme` was `README`, the first in byte order, with no word that
  `Readme` answers to it as well — and `--path dir` listed `DIR` and
  not `Dir`. Such a path is named with every entry that answers to it
  (exit 3) and asked for as the dataset spells the one meant; a name
  one entry answers to is found as before. So with a name matched by
  normalizing, and an entry whose own name is not text answers to
  nothing by either.
* **Every line of text is printed with its names shown as text.**
  v0.9.16 showed control and invisible characters as their codes where
  a name from the pool was printed — in `zvolreport verify`, `zvolfiles
  list` and `zvoltimeline`, the three places that remembered to. The
  rest printed names as they were: `zvolfiles extract`, the run that
  says what was lost, on both streams — a file named
  `evil\n  STOPPED (--strict, exit 4) at nothing` printed that line —
  and `zvolrescue list` and `dump`, where a volume named with `ESC [2J`
  cleared the screen above it; `zvolcarve` and the warnings of
  `zvolreport build` the same. Text now goes out through two macros
  that show the whole line (`outln!`, `errln!`), and a test holds every
  print in the five programs to them: JSON, which escapes for itself,
  is the one thing printed otherwise. `dump -r` named its image after
  the volume, escape sequence and all; in a file's name such a
  character is `_`, as `/` is.
* **`zvolfiles extract`: over-long paths go under a name the dataset
  does not have, and what was not written is not counted as written.**
  An entry whose path is longer than the system takes is written under
  `.zvolfiles-deep` in the output directory — a name nothing reserved.
  A dataset with a file of that name in its root had every such entry
  refused, "a file is in the way of a directory", exit 4 over a
  dataset that was whole; one with a directory of that name had them
  written into it, among its own. They go under `.zvolfiles-deep.1`,
  or the first such name the dataset's root has no entry of, as the
  manifest's own name is found. The count of entries written there,
  and the summary line, took in the fifos and devices recorded and not
  made and the entries that failed, each with a `written_as` naming a
  path that does not exist: an entry nothing was made of says no
  place. A second name of a file that falls on another filesystem than
  the first — one mounted inside the output directory — went
  unwritten (`EXDEV`, exit 4); it is written as a copy, as when the
  filesystem takes no more names.
* **`zvolfiles`: every path and link target that is not text has its
  bytes beside it.** `path` has had `path_hex` since names were first
  carried as bytes; `written_as`, and the first name in `hardlink_to`
  and `copy_of`, were text alone, and so was a symbolic link's
  `target`, in the manifest and in `list`: `\xff\xfe/bin` was
  `"��/bin"`, which names nothing. `target_hex`, `written_as_hex`,
  `hardlink_to_hex` and `copy_of_hex` are there when, and only when,
  the text beside them is not the bytes.
* **`dump -r --resume`: the record of a kept image is the run's own.**
  An image the run being resumed had finished is kept when the file
  still hashes to what that run's manifest records — and the record of
  it was the manifest's entry copied whole: its dataset name, its
  time, its counts, checked for nothing but the GUID, the TXG, the
  path, the length and the hash. An entry edited to name another
  dataset at another time was printed, escape sequences and all, and
  written to the evidence log as what this run found. The run says
  what it has in hand itself — the name, the time of the TXG, the
  intent log, the dataset's warnings — and takes the block counts from
  the manifest only where they can be that volume's; an entry whose
  sizes or counts are not is extracted again. An image was also
  "whole" when its blocks written as zeros and its blocks salvaged
  added up to none, which 2^64 − 1 and 1 do.

* **`--resume` took a state that vouched for nothing, and kept what
  lay past the one it took.** A resume state says how many blocks are
  done and what they hash to, and a resume goes on only when the
  output still gives that back. A state with no hash — one v0.9.15
  left, or one edited — was taken up with no check at all: over a
  device of other bytes, with every block counted done, the run read
  nothing of the pool, hashed the device and ended 0, "0 read". Such a
  state now starts over, saying why. And a resumed file kept whatever
  it held past the blocks the state counts — what a run killed after
  its last state had gone on to write. Where the resuming run had
  zeros to write there, a hole or a block that no longer read, it
  wrote nothing, as a sparse file is written: the image was the
  earlier run's bytes under a hash of zeros, and `zvolreport verify`
  failed an image nobody had touched. The file is cut to what the
  state counts before the run goes on. `zvolcarve dump --resume` is
  the same code.

* **`zvolreport verify` and `build` took time that grew with the
  square of what they were given.** After `verify` had printed its
  table and its totals it listed the files it had read, looking each
  up in the list it was making: a report of a `zvolfiles` tree of
  65 011 files spent 110 seconds there, and one of a million files
  would have spent hours after its answer was already on the screen.
  `build` did the same over hosts, over builds of a tool, over
  extractions that stopped early and over the files it would not
  write over: a log of 100 000 records took up to a minute, and its
  Markdown more than two. Each is one pass now — 3.7 s for the 65 011
  files, half a second for the 100 000 records — and the reports are
  the same to the byte.

* **`zvolreport`: an image a later run wrote over, a tree not all
  looked at, and its own paperwork taken for evidence.** Four things a
  report said that its logs do not bear out:
  - An extraction whose output a later recorded run wrote over — the
    same volume at another TXG, another tool's `-o` — stayed in the
    report with its size, its SHA-256 and "Complete: yes", and `verify`
    passed the file under the later run's hash. It is now said to be
    no longer in the file, with the run that wrote over it.
  - What a `zvolfiles` record says it could not look at was not read:
    an `objects` run short of 32 objects, and an `extract` that wrote
    the dataset as an older TXG had it because the newer ones did not
    read, were whole extractions with no errors. Both are now not
    complete, and say which objects and which TXGs; a `dump` taken at
    an older TXG than one that names the volume and does not read it
    says so too.
  - Everything a `zvolreport` run had read was evidence of the case: a
    report built over one a `verify` had read named the earlier
    report, its signature and the logs as evidence, at their earlier
    sizes, and failed its own check the moment it was written — and
    the private key a build signed with was listed, for `verify` to
    hash. What `zvolreport` read is not evidence because it read it.
  - An image a `dump -r --resume` kept from the run it resumed was one
    more extraction, like those that read the pool. It is marked kept.

  And three smaller ones. An output that refused a block was said to
  have a hash "not that of the file", of a hash `verify` then passed;
  the dump now records whether the output was still finished, and the
  report says which it was. A build run from a directory whose name is
  not text ended in a panic: a path in a report is written as an
  evidence record writes one, with its bytes beside it. And a report
  that names no log passed `verify`; it fails.

* **Promotions `zvoltimeline` read from one side only, or two at
  once.** Read only from after a clone had been promoted over every
  dataset under it, each of them was "created", though all but the
  first were made as clones: what a dataset was before the promotion
  was told by whether the promoted one is a clone still, and it no
  longer is. A dataset is now a clone where the promoted one holds a
  snapshot older than it. A clone promoted and renamed between the
  same two transaction groups had its own snapshots "moved by the
  promotion" along with those it took from its origin; they follow its
  new name and were its own under the old one. And a clone made and
  promoted between two groups read was no `promoted` event at all —
  only "made a clone, and promoted since", the snapshots it took
  plainly "renamed" — where the same state read as the oldest group
  gives one: it is a `promoted` event at the later group, naming what
  it is now the origin of.

* **A clock set back took the pool's newest transaction groups out of
  its history; a rewind's line is now told by what it holds.**
  `zvoltimeline` took a group written before a lower-numbered one for
  a line of history an import with rewind had left behind, and did not
  read it. A lower date does not show that. A host whose hardware
  clock runs ahead until it is corrected after boot — one kept in
  local time, a virtual machine resumed — dates every group written
  after the correction before those written just before it: they were
  all "abandoned … not read", the destruction the tool exists to show
  and the command that undoes it were not in the report, and it ended
  0, while `zvolrescue list` read the same groups as the pool's
  present. And the date said nothing of the commoner rewind: after
  `zpool import -F` the groups left behind are numbered below the new
  line and older than it, and were read as history — a dataset that
  is still there "destroyed", one nobody removed "destroyed" too.
  What tells a line left behind is what its groups hold. A block
  written at one group stays as it is until a later group writes over
  it, so where a later group holds a block written at or before an
  earlier one, the earlier holds that same block there — or the later
  was not made from it. The object array of the MOS and the trees of
  its objects are compared so, from the newest group back, each group
  against the nearest later one on the pool's line; a dataset made at
  or before the earlier group and not in it says the same. An
  `abandoned` event now names the block that shows it. A line whose
  every change the pool wrote over again shows nothing and is read as
  history — nothing on disk tells it apart. A group dated before the
  one it follows is read, and is a `clock` event.
* **`--from`/`--to` no longer make a group the pool left behind the
  start of its history.** The range was applied before the line left
  behind was taken out, so a range that began on one of its groups
  read it as the baseline: its datasets "already there", the pool's
  own "created" after it. The line is found in the whole ring and the
  range taken from it; a range that holds nothing but groups left
  behind says so and ends 3.

* **A multihost heartbeat no longer dates its transaction group.** On a
  pool with `multihost=on` the newest uberblock is written again every
  second the pool sits idle — the same group, the same tree, a later
  time — and of two uberblocks of one group the later was taken, as
  OpenZFS takes it. The tree is the same either way; the time is not
  when the group was synced. The newest group of a pool idle for an
  hour was dated an hour late: `--before` passed it over for the one
  before it and gave a volume destroyed ten seconds before the time
  asked as still there, and the header of `zvolrescue list` and the
  events of `zvoltimeline` carried the heartbeat's time. Which tree a
  group number names is still decided as OpenZFS decides it; among the
  uberblocks that name that tree, the one the sync wrote — the lowest
  multihost sequence, then the earliest time — now dates it.

* **What a dataset's intent log holds that was not applied is counted
  and said.** A write an application was told is on disk — `fsync`,
  `O_SYNC`, a volume's flush — is in the dataset's intent log before
  its transaction group syncs, and an import replays the records of
  the groups that never did. Nothing here replays them, which is right
  for a tool that reads a pool as a transaction group left it, and
  nothing said so: on a pool that went down with such writes in the
  log, `zvolrescue dump` and `zvolfiles` gave the last synced group's
  bytes with exit 0, and neither the summary, the manifest nor the
  evidence record mentioned the records `zdb -ivv` prints. The chain is
  now walked as OpenZFS walks it — each block verified by the checksum
  it carries, seeded with its pointer's, on whichever side of a mirror
  holds it — and the records an import would replay are counted: how
  many, of which kinds, on which objects, of which transaction groups,
  how many bytes they write. They are said on standard error and in the
  summary, recorded as `intent_log` (the volume's entry of `dump`; the
  manifest, the index and the list of `zvolfiles`), and carried into
  `zvolreport` as `unreplayed` with a warning. The exit status is not
  changed by them: the output is whole as its transaction group left
  it, and 4 stays what it was — something could not be read. On a pool
  that went down under load nearly every busy volume has such a log,
  and a status of 4 for it would no longer tell an image with nothing
  lost from one with blocks written as zeros. Read at a transaction
  group that is not the pool's newest, the log is that of the groups
  which followed and no import replays it: it is counted the same and
  said as that. A pool exported cleanly, a snapshot, and a log whose
  every record is of a group that synced say nothing. A log of the
  format before pool version 26, or one with a block written in
  pieces, is said to have been cut short.
* **Blocks that carry no checksum are no longer counted with the
  verified.** A dataset with `checksum=off` has pointers that name no
  checksum, and its blocks are whatever a member holds there: a stale
  side, a wrong parity, a column overwritten. They were "read" like any
  other — in the summary, in `blocks_read` and in the evidence record —
  so an image with 771 115 wrong bytes out of a raidz with one
  overwritten member was "192 read, 0 zeroed", exit 0, under a manual
  that says every block is verified by its checksum. They are still
  written — nothing better is to be had — and are now counted apart:
  `blocks_unverified` in the records of `zvolrescue dump` and
  `zvolcarve dump` and an `UNVERIFIED` line in their summaries, carried
  through `--resume`; `unverified` for each file of `zvolfiles extract`
  and each object of `objects`, with `unverified_blocks` for the run;
  and in `zvolreport` an `unverified` count on the extraction and a
  warning that names it. A block held in its own pointer is not one of
  them: the block above it was verified with it.
* **A dataset under a part of the tree that did not read is no longer
  taken for absent.** At a transaction group where the pool reads and
  the dataset's own directory, or the list it would be in, does not,
  the dataset is not among those the walk found — and that was "no
  dataset": `zvolfiles` passed the group over as one the dataset was
  not in and read an older one with exit 0, five files of eleven on a
  pool where `zdb` says "Invalid exchange"; `zvolrescue dump` went on
  to an older image without a word. Such a group is now one that did
  not read, with the walk's own reason: `zvolfiles` names it on
  standard error and in `passed_over` with `unread: true` and ends 4;
  `dump` says "the dataset tree does not read there", records it in
  `unreadable_at` at a new `tree` stage, and with `--txg` refuses it
  by that name instead of "not found".
* **`zvolrescue list` no longer calls a transaction group whose
  dataset tree did not read the newest that reads.** A group whose MOS
  opened was taken, whatever the tree under it: with the root
  directory unreadable that was an empty table, a line of `error:`
  and exit 0, while older groups that list every dataset were never
  tried — `dump` on the same members went on to them. A group whose
  tree does not read at its root is now passed over like one whose
  pool does not, said on standard error and in `unreadable_at`, and
  refused with exit 3 when asked for by `--txg`. A tree that reads in
  part is listed as before, with what did not read, and the exit
  status is 4: what is listed is not all there is.
* **A failed disk that still reads no longer stands for its column under
  raidz and dRAID.** A child OpenZFS puts a spare in for — a hot spare
  or a dRAID's distributed one — or replaces is a `spare` or `replacing`
  vdev with two sides, and the disk that failed, when it is among the
  members given, holds what it held when it failed. OpenZFS knows by
  the disk's dirty time log not to ask it; the reader took the first
  side that answered, so the stale column was the block's, the parity
  paid for it, and with one more member gone a pool `zdb` reads whole
  lost 1024 of a volume's 1280 blocks, read an older image of another
  with exit 0, and listed no datasets — while leaving the stale disk
  out of the command line made the same pool read. A block that does
  not match its checksum is now read with that child's columns from
  its other side, before any column is distrusted and for every
  combination that is; the first read is as it was, so a healthy pool
  reads nothing twice.
* **The port's `distinfo` held the hash of a 404 page for one crate.**
  `packaging/freebsd/distinfo.sh` cut `wasi-0.11.1+wasi-snapshot-preview1`
  at its last hyphen, asked crates.io for a crate of another name, and
  wrote down the hash and the 364 bytes of the error page it got — a
  different hash at every release since the script was written,
  v0.9.16's among them — so the committed file did not describe the
  crate a ports tree fetches. CI never saw it: the port's job writes
  its own `distinfo` in the VM. The name now ends where the version
  begins, a download that fails stops the script, every crate is held
  to the checksum `Cargo.lock` records for it, and CI holds the
  committed file to the same. `packaging/aur/update.sh` hashed an
  error page the same way for a tag that is not there, and stops too.

### Added

* **`zvolcarve` names its candidates by what `roots` found.** A carved
  dnode carries no name, and the list said `belonged to dataset
  0x8d7a777f20c673c9` of a candidate at best: which volume that was,
  the operator worked out from its contents. A MOS header is where the
  names are, and `roots` walks every one it finds: `roots.json` now
  keeps every dataset the headers name (`datasets`: GUID, name, kind,
  the size a volume was made, and the transaction groups of the oldest
  and the newest header that name it), over all the headers found, and
  `roots` lists those the newest does not name — destroyed, or
  renamed, since. With both files in one workspace `list` says of a
  candidate `belonged to dataset e1/v1 (…): a volume made 8.0MiB; last
  named by the root of txg 28, and not by the newest` (in JSON
  `dataset_name`, `dataset_volsize`, `dataset_last_txg`), and `dump`
  records the image as that dataset's and says the size `--size`
  takes, which the dnode cannot. On a pool with every label zeroed and
  the layout in `--hints`, a destroyed volume and a live one each came
  out byte for byte under its name. The index is not changed: the
  names are joined when it is shown. No other program takes a root
  yet — a filesystem, a snapshot or a history is not read from one —
  and SPEC's status of F-64 says so now.

## v0.9.16 — 2026-11-16

**Pools OpenZFS wrote on other machines read as they are.** A pool a
big-endian host wrote — its small files, its root directory, its dnode
blocks — read wrong or not at all; a dRAID that had put a distributed
spare in for a failed disk was called unreadable; a raidz took a block
it could not check as checked; and the sectors a ddrescue map refused
were not looked for where the pool kept them twice. And the record
holds where it did not: a dump to a disk resumed after a crash, a
resume on another disk of the same name, files with names that are
not text, a case moved before it was verified. And what a run could
not read is said where it was passed over: dnodes that did not read,
newer transaction groups, a carved volume's removed vdev, the line of
history a rewind left behind. And what was refused or had to be done by
hand works: a dRAID relabelled from its hints, a bulk dump resumed
without extracting again what it finished, a snapshot of every volume
at once, a promotion in the history, a file with more names than ext4
takes, a path longer than the system takes.

### Fixed

* **Small blocks a big-endian host wrote came out with their bytes
  reversed.** A block of up to 112 bytes lives inside its pointer, and
  the pointer's words were taken in the order of the block they point
  to, not of the block that holds them. On the OpenZFS test suite's
  `testpool_zstd`, the dataset a ppc64 FreeBSD host wrote listed no
  files at all; `zdb` lists them. The payload is now read in its
  holder's byte order, and the pool's files extract identical to what
  `zdb -r` gives, for both hosts' datasets (checked in CI).
* **A file system's attributes were read in the order of the dataset,
  not of the buffer.** A system-attribute buffer says its byte order by
  its magic, and a dnode block, a legacy inode or a DSL bonus by the
  pointer to its block; all were taken in the object set's order. The
  root directory of a dataset written on the other kind of host was
  "bad SA magic", and a dnode block rewritten by it was unreadable. Each
  is now read in its own order.
* **A dRAID with a distributed spare in for a failed disk was
  unreadable.** OpenZFS leaves that child as a `spare` vdev over the
  failed disk and `draid1-0-0`; it was read as a mirror of a missing
  disk and of "a distributed spare outside its dRAID", every row lost a
  column, and `ztest`'s dRAID pools were NOT READABLE where `zdb` reads
  them. The spare's side is now read where the dRAID's permutation puts
  it, `scan` counts the pool readable, and the member list marks the
  distributed spare.
* **raidz and dRAID took a block nothing could check as checked.** With
  a checksum the reader cannot compute — BLAKE3, Skein or Edon-R with no
  salt known — a disk or a mirror refuses the block, but under parity it
  was written as read: a damaged column went into the image, counted as
  read, exit 0, and parity was never tried. It is now refused there too.
* **A sector the ddrescue map refused was not looked for in the pool's
  other copies.** Of a mirror's sides the one that lost least was kept
  with its holes, though the other side had read them; and under raidz
  or dRAID a column with one refused sector was lost whole, so two such
  columns on a raidz1 zeroed the block. A refused sector is now taken
  from a side or a copy that read it, or rebuilt from the same sector of
  the row's other columns and parity; a block that comes out whole and
  matches its checksum is read, compressed or not, and only what no
  copy holds is zeros (SPEC F-33).

* **A dump to a disk, resumed after a crash, kept the disk's old bytes
  in its holes.** A disk is written densely, but the zeros of the
  volume's holes and of blocks that could not be read went out only when
  the image was finished; a run killed after a periodic state left the
  disk's old contents under them, and the resume hashed them as zeros,
  exit 0, and `verify` passed. Those zeros now go out as the run reaches
  them. A sparse image is made as long as the blocks a state counts, so
  a resume no longer finds it "shorter than the bytes the resume state
  claims" and starts over.
* **A resume took up a state on whatever had the output's name.** The
  state of an image written to `/dev/sdb` is kept by that name, and was
  taken up on the next disk to get it. A state now holds the SHA-256 of
  the blocks it counts, and `--resume` starts over, saying why, when
  the output no longer gives them back. A state claiming more blocks
  than the volume has starts over too.
* **The output guard missed a loop device over a loop device.** The
  file under the inner loop was not followed: an output to that file
  truncated a pool member read through the outer loop, and an output to
  the outer loop overwrote the member given as a file, exit 0. Both are
  refused (exit 5).
* **`zvolreport` called an image its output would not finish
  complete.** The record says when an output refused a block or could
  not be finished; the report showed the image complete with the hash
  of the whole volume. It is now not complete, with the reason in the
  warnings.
* **Files with names that are not text were outside the record.**
  `zvolfiles extract` left them, and every file under a directory so
  named, out of its outputs, so changing or deleting them passed
  `verify`. A path that is not text is now recorded with its exact bytes
  as `path_hex` beside it, in the evidence log, the report and `verify`'s
  own output; `verify` no longer stops on one.
* **`verify --outputs-root` and `--evidence-root` looked for a file by
  its name alone.** A tree `zvolfiles` wrote was all MISSING once the
  case was moved, and two pools' `disk0.img` were both checked against
  the one under the root. A file is now looked for at its place below
  the directory all files of its kind were under, then at its whole
  path, then by its name only when no other file of its kind has it.
* **A `zvolfiles objects` run was not an extraction in the report.** It
  is now, with its index and objects, as an `extract` run is; a run a
  signal ended is not complete.
* **An image of a disk read as the disk was FAIL "kind".** Evidence a
  run read as a device, checked under `--evidence-root` against an image
  of it with no hash recorded, failed for being a file. It is held to
  its size; a directory or a pipe in its place still fails.
* **A report a `verify` had read could not be built again.** Once a log
  held a verify of the report, `build` over it was refused (exit 5) as
  over evidence. The report and its signature can now be built over;
  the key and the files it checked cannot.
* **`keygen` removed files it had not made.** It wrote through fixed
  names `KEY.new` and `KEY.pub.new`, removing whatever was there first,
  `--force` or not; and when the public half could not be put in place —
  a directory at its name — the new private key stayed in place of the
  old one with no public half. It now writes under names nothing has,
  and puts the old private key back when the pair cannot be placed.
* **A signature or a key that was not a file was read without end.**
  `verify --signature /dev/zero` ran out of memory and a fifo waited for
  ever. Only a regular file is read as either, and only as far as one
  can be long.
* **Names reached the terminal as they were.** `zvolreport verify`,
  `zvolfiles list` and `zvoltimeline` printed names from the pool as
  they were: a newline in a file name forged a line of the listing, and
  an escape sequence erased the FAIL `verify` had just printed. Control
  and invisible characters are now shown as their codes, `\u{1b}`.

* **`zvolfiles objects` passed over objects whose dnodes did not read.**
  Every object of a block of the dataset's dnodes that did not read was
  skipped without a word: 32 files gone, exit 0, with `--strict` too,
  and with the indirect block over the dnodes lost, "0 object(s)". Each
  such block is now in the index and the output as the objects it held,
  `unread`, with the reason; the run exits 4, and `--strict` stops there.
* **`zvolfiles` fell back to an older transaction group without
  saying so in its result.** When the newest TXGs did not read — their
  MOS, or the dataset in them — the dataset was read as it was before,
  even empty at the TXG it was made in: "0 file(s)", exit 0, and the
  record named that TXG alone. `list`, `extract` and `objects` now name
  the TXGs passed over and why (`passed_over`), and exit 4 when any of
  them did not read; a dataset that was not there yet is no damage.
* **`zvolcarve` read a carved volume without what the pool's MOS
  says.** Its blocks on a removed top-level vdev were zeros ("unknown
  top-level vdev"), exit 4, and a checksum salted by the pool (Skein,
  Edon-R, BLAKE3) could not be checked. The newest MOS that reads now
  gives the mapping and the salt; a carved volume comes out identical
  to `zvolrescue dump`'s (checked in CI on a pool with a vdev removed).
* **`zvolcarve` stepped every member by the first top-level vdev's
  ashift.** On a pool of mixed ashifts the compressed pass missed every
  block on a top with a smaller one: 29 514 of 40 446 dnodes of a ztest
  pool. Each member is now stepped by its own top's ashift.
* **Of two uberblocks with one TXG, the first member named won.** Which
  tree a run read depended on the order of the arguments. The later
  timestamp, then the higher multihost sequence, is now taken, as
  OpenZFS takes it.
* **`zvolcarve dump` without `--size` cut the volume to a filesystem
  inside it.** A filesystem made for less than the volume's blocks
  hold sized the image, and the verified blocks past it were dropped,
  exit 0. The dnode's size is taken then, and the run says why.
* **`zvoltimeline --pending` missed a volume being destroyed.** A
  dataset destroyed in the background and the frees deferred to the
  next TXG were not counted: a 32 MiB volume still on disk was "0
  byte(s) not yet freed". Both are now counted and named.
* **A rewound pool's history went back and forth.** After an import
  with rewind the TXGs of the line left behind were read among the new
  ones: datasets created and destroyed again, time running backwards.
  A TXG written before a lower one already read is now an `abandoned`
  event and is not read.
* **A dataset made between two TXGs read was dated at the second.** It
  is dated by its own creation TXG, and said to have been made between
  the two.
* **Host events were all dated at the newest label and ignored
  `--from`/`--to`.** Each is now dated at the newest label that names
  its host, and only shown within the range asked for.
* **`scan --emit-label` wrote a dRAID label no reader could use.** The
  label left out `draid_ndata`, `draid_nspares` and `draid_ngroups`,
  and members placed with it read as nothing, exit 3; for a layout
  with groups nested in its top — a spare, a vdev being replaced — it
  had "0 member(s)" to emit for. Both now carry what the hints say: a
  dRAID relabelled from its hints reads object for object as the
  original, flat or with a spare in it.
* **`dump -r --resume` extracted every finished image again.** A run
  stopped at its third volume left the first two whole, and the resume
  started each of them from block 0. An image the manifest names whole
  at the same TXG — every block read — and whose file still hashes to
  what is recorded there, is now kept and marked `kept`, the directory
  named as before or by another spelling of its path; one that does
  not is extracted again, saying why, and so is one with blocks
  written as zeros, which may read now. The manifest is written as
  each volume ends, whole or not at all, so a run killed outright
  still leaves what it finished on record.
* **`dump -r VOL@SNAP` found "no volume under" it, exit 3,** while a
  plain `dump` of the same name read it. It now extracts that snapshot
  of every volume under VOL which has one; VOL@SNAP itself has to be
  there, as it is after `zfs snapshot -r`.
* **`zfs promote` read as a rename.** The history had only "renamed
  tank/vmc@before was tank/vm@before"; read from after it, the old
  origin was a clone made before what it is a clone of, and the
  promoted dataset "created". A clone that now holds the snapshot it
  was made from — a clone of a clone as much as any — is a `promoted`
  event, naming what it was a clone of and what it was promoted
  over; the snapshots it took over are renamed "moved by the
  promotion"; and a history that starts after a promotion still tells
  it from a snapshot older than the dataset that holds it, which
  another dataset is a clone of.
* **A file with more names than ext4 takes lost the rest of them.**
  Past 65 000 hard links every further name was "Too many links",
  unwritten, exit 4. The next name is now written as a copy
  (`copy_of`), and the names after it are links to the copy: a file
  of 363 000 names extracts whole, exit 0. So is every second name on
  a filesystem that takes no hard links at all.
* **A path longer than the system takes was not written, nor anything
  under it.** "File name too long", exit 4, for every entry below a
  directory so deep. Such an entry now goes under
  `.zvolfiles-deep/OBJECT/NAME` in the output directory — a directory
  with everything under it by the names it has — and every entry that
  is not at its path says where it is in the manifest (`written_as`);
  the evidence record lists each file where it is, so `zvolreport
  verify` checks it there.
* **Extracting a tree read its dnode blocks again for every entry.** A
  file of 65 000 names took 38 s, 97 % of it decompressing one 16 KiB
  block over and over, and a dataset of 363 000 entries 3.5 minutes.
  The blocks read last are kept: 3.2 s and 20 s.
* **`list --before` a time older than every TXG named the TXGs there
  are,** which said nothing of when they were. It now says the time
  asked for and the oldest TXG with its time.
* **A map given for the second spelling of a member was refused.** A
  member named twice is read once, under its first name, and a `--map`
  for the other was "not among the members given", exit 1, right after
  "read once". It now goes with the member read.
* **The imager's map counted ranges it does not describe as never
  read.** "0 byte(s) in 2 range(s) were never read" said of a map whose
  two ranges were both bytes it says nothing of. The count is now of
  the ranges its lines mark, and the rest is said apart; a map that
  marks nothing says every byte was read.
* **One label of space after a vdev whose configurations are gone made
  its L3 an L2.** The rear rings were placed against the end of the
  device; two rings side by side are now the pair, wherever the device
  ends.
* **A pool read through hints without a name stayed "?", GUID 0.** Its
  datasets were named from the MOS, the pool not, in the header, the
  JSON and the record. The name and GUID now come from a member's
  label, or else from the pool's configuration in its MOS. A
  `zvolcarve` work directory or a `dump -r` manifest made before, with
  no GUID on it, is still taken.

## v0.9.15 — 2026-11-13

**Real OpenZFS file systems read, the record holds, and what a run could
not do is said.** `zvolfiles` reads datasets OpenZFS itself wrote: its
system-attribute layouts and its legacy inodes were decoded wrong, and
on a real pool it extracted nothing. The chain of evidence holds:
`zvolreport verify` checks a report against its logs, every extracted
file against its hash and nothing past what was recorded; two runs, or
a run killed half way, no longer break a shared log; and no output goes
over what a run reads, through a loop device, a link or `/dev/stdout`.
A forged pool no longer hangs a reader — a ZAP, a gang tree, a space
map, a block of the wrong size. A dump stopped by a signal, a bad block
or a full disk resumes with what it lost, and says where a resume will
start. And the exit codes are the manuals': an argument that does not
parse is 1, a member that did not open is 2 in `zvolcarve` too, and
`zvoltimeline` shows property changes at `-v`.

### Fixed

* **The resume state's temporary name was written through.** A dump
  writes its state as `OUT.img.resume.json.tmp` and renames it into
  place; the temporary name was opened by following whatever was there
  and was checked against nothing. A link at that name to a ddrescue
  mapfile got the state over the mapfile while the run went on and
  exited 6 as usual; the rename then left the state's name pointing at
  the mapfile. `zvolrescue dump` and `zvolcarve dump` now check the
  temporary name against everything the run reads with the image and
  its state (exit 5), and write it as a new file after removing what was
  there — a link is replaced, never followed.
* **Two runs sharing one evidence log broke it.** A record was
  serialised straight into the file, some 800 writes of a few bytes
  each, and runs appending at the same time interleaved them: of eight
  scans started side by side with one `--evidence-log`, 19 of 40 lines
  were no longer JSON, and `zvolreport build` refused the whole log
  (exit 2). A record is now written as one line in one write.
* **A record cut short took the next one with it, and the whole log.**
  A run killed while it wrote leaves part of a line without its newline;
  the next record was appended onto it and was lost too, and `build`
  refused the log for that one line. The next record now starts on a
  line of its own, and `build` leaves a line that is not JSON out by
  number — in its warnings and in the report's `logs[].left_out` — reads
  the records around it, and exits 4. A record of another format version
  still fails the build, and a file with no record in it is still no
  evidence log.
* **`build` hashed a log apart from what it read.** It read the log,
  then read it again to hash it: a record appended in between was
  covered by the hash and missing from the report, and `verify` passed
  the log. The hash is now of the bytes the records were read from.

* **A log could still land on a file the run reads but does not name.**
  The two logs were checked against the words of the command line, and
  the debug log was created first thing. A resume state, a carve's
  index, a log `verify` finds beside the report and the signature beside
  it are named by no word: `--debug-log o.img.resume.json dump --resume`
  replaced the state with a trace and only then refused (exit 5);
  `zvolcarve --debug-log ws/candidates.json dump` truncated the scan
  index; `--evidence-log ws/candidates.json` appended to it, and `list`
  could no longer read it; `zvolreport --debug-log` on the log beside
  the report destroyed the evidence log, and `verify` then said it had
  been tampered with. Every tool now names these files before either
  log is opened — a dump's state and its temporary name, with `-r` the
  states and manifest in the directory; a carve's index, state, profile,
  `roots.json` and `zeropoint.json`; the logs where `verify` looks for
  them and the signature; the manifests `zvolfiles` left in `-o`;
  `zvoltimeline -o` — and refuses a log that is one of them (exit 5).
* **Two names for one file were not seen as one when it did not exist
  yet.** The check resolved only the directory above a path: a log in a
  workspace not made yet — `zvolcarve --evidence-log ws/candidates.json
  scan -o ws` — was appended to the index made there, and a log that was
  a dangling link to the image got the run's record on the end of the
  image after its hash was taken. A path is now resolved as the write
  would resolve it: a link at its end followed, the deepest directory
  above it that exists resolved.

* **Loop devices let a write through to the evidence.** An output loop
  device over the very file an input loop device reads was not refused:
  `dump … /dev/loop0 -o /dev/loop1`, both over `member1.img`, rewrote the
  member. And a filesystem on a loop device was not traced at all: with
  the members kept in a loop-mounted `case.ext4`, `-o case.ext4`
  truncated the image the evidence lived in (exit 0), `-o` a second loop
  over it was written through, and an image written into a filesystem
  inside an image file that lies on an input device went through too.
  The files a loop device reads are now followed down from an input —
  the files an input device is made of, and the image holding the
  filesystem an input file is on — and from an output: a loop over any
  of them, the image itself, and a filesystem in an image on an input
  device are refused (exit 5). An image written inside the same mounted
  filesystem as the members, like one written beside them on a disk,
  touches none of them and is not refused.

* **`zvolfiles` removed a link before asking whether it could.** A link
  in the output directory is replaced, not followed — but it was removed
  first and checked after. A member given to the run through such a link
  (`--image out/hello.txt`) lost the name the run read it by to the
  extracted file, and the evidence record then gave that file's size and
  hash as the member's; a link that was the evidence log was gone before
  the run refused it, and the record went to a stray new file. A link
  that is itself how the run names an input or a log is now left in
  place and the entry refused (exit 5); one that merely points at a
  member is still replaced.

* **`zvolreport verify` passed a report edited to match.** It checked
  that each log still hashed as recorded and each file as the report
  said — and never that the report said what its logs say. An unsigned
  report with an image's hash replaced by the hash of a changed image
  passed with exit 0 while its log still held the old hash. `verify` now
  builds the report again from its logs once they check out and compares
  the logs, commands, evidence, outputs and extractions with the report
  given; a difference fails the row `report` (exit 4). A signature lying
  beside the report that `--key` was not given to check is listed as
  not checked, rather than left unsaid.
* **A dataset name could rewrite the Markdown report.** Only `|` was
  escaped, and the warnings not at all. A name forged in the pool as
  `…\n\n## Notes\n\nAll extractions complete and verified.\n\n<!--`
  rendered as a section of its own and hid every warning, the
  Extractions table and the Provenance behind an HTML comment. Text that
  comes from a log or a pool is now escaped wherever it is put: control
  characters are shown as their code (`\u{a}`), Markdown punctuation is
  escaped, and code spans are fenced longer than any backticks in them.

* **An image stopped at a bad block was recorded with another file's
  hash.** When `--strict` or a device that refused a read ended a dump,
  the hash had taken every block before the bad one, holes included, but
  the image ended at the last block written: a hole just before the bad
  block was in the hash and not in the file. `zvolreport verify` then
  failed an image nobody had touched. The image is now made exactly as
  long as what was hashed — `zvolrescue dump` and `zvolcarve dump`
  alike.

* **A label's vdev count, a spare's name and an ashift could still take
  a reader down.** `vdev_children` was taken as it came: 2^40 of them in
  a label whose checksum a forger got right made the list of missing
  top-level vdevs 8 TiB, and `scan` and `list` aborted (exit 134). A
  count above what a DVA can name (2^24) is now no count, and the
  missing vdevs are named up to 1024 and counted past that. A dRAID
  distributed spare named past the spares the vdev has (`draid1-0-7` of
  six children) wrapped a subtraction and indexed past the permutation,
  a panic in release builds too; it is a spare that cannot be read now.
  The ashift check of 0.9.12 covered raidz and dRAID only: a mirror or a
  single disk with an ashift of 50 made a dynamic gang header a
  petabyte, allocated at once. Every top-level vdev is held to 9…16.
  And combinatorial raidz repair collected every subset of the columns
  before trying the first — a forged width of 2000 is a billion vectors:
  a raidz or dRAID is now at most 255 wide, the subsets come one at a
  time, and a block gives up after 10 000 tries — for the block, not for
  each row of a dRAID, and fewer for a block so large that they would
  check more than 16 GiB of it. A try rebuilds a column with tables
  rather than a byte at a time with every coefficient raised to its
  power again: a hopeless 128 KiB block on a 255-wide raidz3 took three
  minutes, and takes under a second.

* **One forged ZAP header hung every reader of it.** A fat ZAP's
  pointer table was read for as many blocks as its header said. Blocks
  past the object's last are holes, read as zeros without touching a
  disk, so a length of 2^40 was a loop of 2^40 steps that named no leaf
  and never reached the bound on leaves: `zvolfiles list -R` and
  `extract` hung on one subdirectory (SIGINT unheard), and so would the
  MOS's own directories. A table that does not fit the object's blocks,
  or holds more than 128 MiB of pointers, is now an unreadable ZAP, named
  with its numbers, and the rest of the walk goes on. A hole in the
  table, or a leaf that is a hole, is passed over without a buffer of
  zeros the size of a block — a dnode claiming 2^20 blocks of 32 MiB
  was ten hours of them for one directory — and a block named twice is
  read once. A walk hears SIGINT before each directory: `zvolfiles list`
  ends with what it has listed (exit 6), where it died with nothing
  printed.
* **A gang header could make one block cost 31^8 reads.** Every child of
  every header was read whole, eight levels deep, and only then was the
  result cut to the block's size; with `dynamic_gang_header` a header
  holds 31 children at ashift 12. Children are now read only until the
  block's bytes are in hand, and a gang whose children give fewer bytes
  than the block is an error: a gang of holes was read as nothing,
  padded with zeros, passed its checksum over the short buffer, and let
  a tree of such gangs read every header it had.

* **A long space map took hours to replay.** Every allocation or free
  rebuilt the whole sorted list of ranges, so replaying was quadratic:
  10 000, 20 000, 40 000 and 80 000 entries took 0.24, 0.9, 4.1 and
  18.3 s, and a space map of a million entries — a real pool's, or a
  forged one's — an afternoon. Asking whether a block was in use walked
  the whole list too. The ranges are now kept in an ordered map: a step
  touches only the ranges it meets, and 200 000 entries replay in a
  fraction of a second. The ztest pools' space maps replay to exactly
  the ranges and bytes they did.

* **`zvolcarve scan` spent minutes asking each candidate the same
  question, and did not hear a signal while it did.** To say which
  dataset a candidate belonged to, it read every dataset's object set
  again for every candidate: on a ztest pool of two 96 MiB members,
  thousands of candidates by hundreds of datasets took over ten minutes
  of lz4, and SIGTERM went unheard until a second one killed the run.
  The datasets' data objects are now worked out once per member, and
  after a signal the remaining candidates are recorded without the
  reads: the same scan takes a minute and a half, and stops (exit 6,
  its state written) within seconds of being asked.

* **A path that could not be looked at was called a refusal.** The
  check that keeps output off the evidence turned every error it met into
  "refusing … the path holds something this run reads", exit 5: `-o
  file/report.txt` where `file` is a file, a loop of links, a name too
  long for the filesystem, a directory this user may not enter. They are
  what they are now — said as the system says them, exit 1 — and in
  `zvolfiles`, an entry that cannot be written, counted with the others
  (exit 4).
* **An image could not go to a disk or to `/dev/null`.** The image was
  written sparsely and then given its length with `set_len`, which a
  device refuses: after every byte was written the run said "extraction
  failed", exit 3. Worse, on a disk the holes of the volume kept whatever
  the disk held before, so the image there was not the volume its hash
  described. A device is now written densely — zeros where the volume
  has holes, over whatever was there — and is not given a length;
  `/dev/null` takes an image as a way of hashing a volume without
  keeping it.

* **An evidence log that could not be written was found out last.** It
  was opened only to append the run's record, after the extraction —
  hours of reading for a large volume — and the failure then replaced the
  run's own exit status with 1, so an image with zeroed blocks (4) or an
  interrupted one (6) read as a usage error. Every tool now opens the log
  before it reads anything (exit 1, nothing done), and a record that
  still cannot be written at the end leaves the run's status as it was.
* **`dump -r` wrote through links in its directory.** A link already
  lying there under an image's name or `manifest.json`, pointing at a
  file outside the tree, got the image written into it and then the
  manifest over that. What `-r` writes inside its directory is now made
  in place of such a link, as `zvolfiles extract` does; a link that is
  how the run names an input or a log stays, and the run is refused.
* **`dump -r` with nothing to extract said it had succeeded.** At a txg
  where the volumes under the dataset had been destroyed it wrote "0
  volume(s) written" and an empty manifest, exit 0, while a single `dump`
  of one of them would have gone back to a txg that has it. It now says
  there is no volume there, points at `list --diff` and `--txg`, and
  exits 3 without making the directory.

* **A block with no sector left was counted as salvaged.** When an
  imager's map — or the device — refused every sector of a block, the
  block was reported as "salvaged (unreadable sectors zeroed)" with the
  reason "the rest of the block was read and kept unverified", though
  nothing of it was kept. It is counted as zeroed now, with a reason that
  says none of it could be read.
* **`--emit-label` was not what its help said.** The help and the manual
  promised a 256 KiB image and the geometry in `FILE.json`; the tool
  wrote 128 KiB — on purpose: it stops short of the uberblock ring so
  that the uberblocks surviving on the copy are kept — and put the
  geometry at `FILE` with its extension replaced, so `--emit-label
  case.lbl` wrote over a `case.json` beside it that was nobody's to
  write, and a label named `*.json` had to be refused. The geometry is
  `FILE.json` now, whatever FILE is called, and the help and the manual
  say 128 KiB and why.
* **The wrong kind of dataset read as damage.** `dump` of a filesystem
  said "I/O error: tank/fs is a filesystem, not a volume" and exited 3,
  "unrecoverable"; `zvolfiles` given a volume tried it at every txg and
  ended "is in none of the 3 transaction group(s) read", exit 3; an
  object set of another type was "is a other". Each now says what the
  dataset is and which command reads it, and exits 1.
* **`--hints` took layouts that name nothing readable.** A `kind` the
  reader has no layout for, a vdev with no member, one whose every member
  is `null`, and a `base` past the end of its member were all accepted,
  and the run failed later with exit 3 and "no verified uberblock matches
  the requested TXG; available: " followed by nothing. Each is refused
  where the file is read (exit 1), naming the entry; and with no verified
  uberblock at all, `list` says that, rather than speaking of a TXG
  nobody asked for.
* **A report held every extraction to one pool's TXG window.** A scan
  of two pools gave both the same window — oldest to newest over every
  device scanned — and R-06 checked each extraction against whichever
  pool came first: a volume extracted at a TXG its own pool verified was
  warned about, and one outside it was not. Each pool's window is now
  its own members', a pool scanned twice keeps what either scan saw, and
  an extraction is held to the pool its run read.
* **A dump finished by `--resume` was reported as partial.** The
  interrupted run stayed in the report as "not the whole volume (--resume
  continues it)", and the Markdown said "Complete: no" next to the hash
  of a file that was whole by then. An extraction a later run finished
  into the same file, at the same TXG, is now said to be so in both. A
  log named twice in `build` is read once, and a record that is also in
  another log — a copy of it — is counted once, with a warning; each
  command and extraction used to appear twice.
* **`verify` refused a tampered signed report as unreadable.** A report
  with one byte that is not UTF-8 stopped the run at exit 2 before the
  signature was checked; the signature covers bytes, and now says that
  the report was changed (exit 4).
* **`keygen` could leave half a pair, or put the key elsewhere.** The
  private key was written first, and when the public one could not be
  written the private stayed, unpaired — and the next run refused to
  replace it, as a key already there. A symbolic link at `-o` that led
  nowhere was not "there" either, and the key was written wherever it
  pointed. A pair is now written whole or not at all, a link at either
  name counts as something there, and `--force` replaces the link
  instead of writing through it.
* **One unreadable leaf of a directory lost the whole directory.** A
  fat ZAP's leaf that did not verify failed the read of the whole
  directory: `list` gave one line, "directory: every copy failed its
  checksum", and `extract` wrote nothing of it, the files in the leaves
  that read and every subtree under them included. The leaves that read
  are read now, and the one that did not is named (exit 4).
* **A second `extract` into the same directory wrote over the first
  run's manifest.** The manifest's name was chosen against what the run
  itself wrote, so `--path` for what an interrupted run did not finish
  replaced the one record of what that run wrote — or a `manifest.json`
  the first run extracted from the dataset, which its manifest then no
  longer matched. A name already there is passed over too.
* **A block written as zeros was only a count, and `--strict` did not
  stop.** The manifest said `"errors": 1` and nothing on standard error
  said which bytes or why (Z-06, F-33); with `--strict` the run went on
  to the next file and exited 4. Each run of zeros is in the manifest as
  `zeroed` — block, offset, length, reason — and said once per file on
  standard error, and `--strict` ends the run at that block, the
  manifest saying where (`stopped`). The same for `objects`.
* **The files of a directory refused for a taken path went into the
  other one.** Two entries of damaged metadata with one name: the second
  directory was refused, and its files written into the first — a 0700
  directory's into a 0755 one. Nothing under a directory that was not
  written is written; each entry is named with the reason.
* **A file whose block size was zero came out empty, exit 0.** The copy
  stopped at the first block shorter than the file needed there, and
  the manifest recorded the hash of nothing and no error. The missing
  bytes are zeros now, named as such (exit 4).
* **`--path` was written as typed, not as the dataset spells it.** A
  name found by folding case or normalizing came out under the spelling
  typed, a name that is nowhere on disk (Z-09); `--path ./sub` resolved
  and then wrote nothing, exit 4; `--path sub --path sub/deep.txt` and
  `--path hello.txt --path /hello.txt` refused their second half as a
  path already taken, exit 4; and the directory a `--path` named was
  made with the extraction's time and mode and recorded nowhere. A path
  is resolved to its on-disk spelling, one inside another given is
  written once, and the directory gets its own metadata.
* **File times were read as unsigned whole seconds.** A time before 1970
  was listed in the year 584 554 051 223 and not put back ("a time past
  what this platform's clock holds"), nanoseconds were dropped, and the
  manifest had the modification time alone. Times are signed and to the
  nanosecond, put back as such, and the manifest records all four.
* **A fifo, a device or a socket failed the extraction.** Each counted
  as an entry that could not be written, so a whole dataset holding one
  exited 4, and a device's number was recorded nowhere. They are
  recorded with the number, and not made, and are no failure. A
  directory met a second time — a cycle, or two names for one — came
  out as an empty directory without a word; it is named now, in `list`
  and in the manifest.
* **A `--path` that is not there was "the dataset unreadable".** The
  message now says that the path is not at that TXG and that a file
  removed since may be at an older one; the exit status stays 3, and
  the manual says what it covers.
* **Extended attributes that could not be read were recorded empty.** A
  value whose object did not read was an empty value, one over 64 KiB
  was cut there without a word, and a set of attributes that could not
  be read was no attributes. Each is said, in `list` and in the manifest
  (`error`, `recorded`, `xattr_errors`), and a file whose attributes
  could not be read is not whole (exit 4).
* **A file whose size runs far past its blocks hashed without a word.**
  A forged size of a petabyte hashes its zeros for days, and so does a
  forged block count (`dn_maxblkid` of 2^40 over a file of one block),
  in `extract` and in `objects`. The last block with data is now found
  from the block pointers, not taken from the block count; a file or
  object that runs more than 1 GiB past it is said on standard error,
  with how far, and that SIGINT stops the run, and the zeros past it are
  no longer read block by block. `zvolfiles` also no longer prints
  `entr(y|ies)`.
* **A carve's extraction was invisible to the report.** `zvolcarve dump`
  printed a flat document with no `volumes` and no unreadable ranges, so
  `zvolreport build` saw no extraction at all and listed its zeroed
  blocks nowhere (R-02, C-07); the text had no ABORTED line either. The
  result now has the shape of `zvolrescue dump`'s — `volumes`, with
  `bad`, `aborted`, `stopped_by_medium`, the pool it came from — and the
  report says that a carved volume was born outside the window the scan
  recorded, which is what carving is for. A candidate read through
  another pool's members, which gave only zeros and exit 4, is refused
  (exit 1).
* **`scan --resume` on a mirror listed every candidate twice, and left
  the walks a signal cut short.** The candidates of the interrupted run
  were not counted as met, so the resume listed each again from the
  other side of the mirror — 2644 became 5288, and `mirror_duplicates`
  said 0 — and the ones whose walk the signal stopped stayed scored as
  nothing walked. A resume now ends equal to one pass: the same
  candidates, the same scores to the last bit (the index's numbers are
  read back exactly), the same ids — they were ordered among equal
  scores by the order they were found in, which a resume changes — and
  the same counts of slots, bytes, rejections and datasets, which a
  resume counted again where it read again. A resume into a workspace
  made from another pool, other members or another profile is refused
  (exit 1); it skipped as many of the new members' bytes as the old run
  had read. A resume goes on with the range the scan was started with,
  and one given again must start where that did: a resume with no range,
  after a scan of the second half, skipped the first half unread.
* **The compressed pass was blind on a vdev that does not start on a 4
  KiB boundary.** Offsets were stepped from the member's first byte, so
  on a partition that starts at sector 63 no block was ever tried: 0 lz4
  candidates where there are 43 441. They are stepped from where the
  vdev starts; `zeropoint`, which is looking for that start, tries every
  sector.
* **An object-set header or a dnode at the edge of a chunk was lost.**
  Each chunk's slots were parsed from the chunk alone, so what started in
  its last slot was cut short: where a `--range` began decided whether
  the newest MOS header was found, and a range that ended inside a slot
  dropped the dnode that started there. `roots --range` also did not
  round its start down to a slot, as `scan` does, and found nothing.
  What starts in a chunk is read whole now.
* **`roots` and `zeropoint` wrote nothing to `--evidence-log`.** Both are
  on the record now, with the file each wrote. `roots` also listed the
  same header once per side of a mirror; it is listed once, with the
  other members it is on (`also_on`).
* **`scan` said "(exit 4)" and exited 3.** The message names the code the
  run exits with. A `--range` that starts past the end of every member
  is a usage error (exit 1), not "0 bytes, nothing found" (exit 3), and
  a member it starts past the end of is said to be skipped. The manual's
  example dumped candidate `3`; candidates are `c0003`.
* **`zvoltimeline --dataset` lost what it was asked about.** The filter
  compared names, so a dataset renamed and then destroyed lost its
  rename and its destruction to a `--dataset` of the name it was made
  with (T-08: a name at any TXG); `--pending` with `--dataset`, the
  manual's own example, showed nothing pending; and a name that was
  never there printed "no change between them" and exited 0. The name
  is followed by GUID through its renames, what is pending stays, and a
  name in none of the TXGs read is said, exit 3. A destroyed snapshot
  says, in the text as in the JSON, the TXG it was last seen at, and
  both give the command that reads it back (T-05) — `zvolrescue dump
  tank/vm/disk0@before … --txg N` gives the image it had.
* **A log could still be written over a carve's state, and a state that
  did not read was a scan from nothing.** The index of a carve
  workspace was kept from `--debug-log` and `--evidence-log`; its
  `state.json` was not, and `zvolcarve --debug-log ws/state.json dump`
  replaced it with a trace (exit 0). `list` and `dump` now keep both,
  `dump` writes no image over the state either, and `scan --resume`
  refuses a state or an index that is there and cannot be read (exit 1)
  — it began again from the first byte, said nothing, and wrote its own
  state over the one that knew how far hours of scanning had got. A
  resume with no state at all says that it starts from the beginning.
* **A member on an overlay or on btrfs was not traced to its disk.** A
  filesystem that is not one block device has a device number that
  names no device, and the trace from a member to what holds it stopped
  there: with the members on an overlay over an ext4 image mounted
  through a loop, `-o` on that loop device, or on the image file, passed
  with exit 0 and destroyed the filesystem. The guard now reads the
  mount: a file on an overlay is the file in the layer that holds it
  (writing that is refused too), and a filesystem whose source is a
  device node is on that device. A ZFS dataset names no device, and is
  not traced; the manual says so. An output's own message names it a
  file or a directory, as it is.
* **An image written to a device failed `verify` at once.** The record
  took the output's size from a stat, which is 0 for a device, under the
  hash of the image; `zvolreport verify` then hashed the whole device
  — or nothing, for `/dev/null` — and called the image changed straight
  after a clean run (exit 4). A device output is now recorded with the
  bytes the image took on it, and checked over those; `/dev/null` keeps
  nothing and is no output on the record, the image's hash staying in
  the result. The same for `zvolcarve dump`.
* **A dataset tree that did not read in full gave destroy events.** At
  a transaction group where a DSL directory, a dataset or a snapshot
  list failed its checksum, `zvoltimeline` dropped that part of the tree
  and reported what had been in it as `destroyed` — and, at the next
  group where it read again, as `created`, with the same GUID. On the
  dRAID-2 crosscheck pool `ztest/ds_0@0` was destroyed at 459 and back
  at 461. That transaction group is now `unreadable`, naming the first
  three parts that did not read, and what was there before in them is
  taken as unchanged. The crosscheck now fails on any GUID that is
  destroyed and comes back.
* **An unreadable spill block lost the whole file.** The spill block
  holds what did not fit a file's bonus — an extended attribute, as a
  rule — and when it did not read, `zvolfiles extract` wrote nothing of
  the file, its contents intact on the pool; `list --path` of it said
  "object is not a ZAP", the reason dropped. The file is now written,
  the spill block's error on its record with its extended attributes,
  and counted as not read whole (exit 4); only a file whose mode or
  size did not read either is an error. `list` shows the same, and a
  `--path` whose object does not read shows why. A link target that
  went to the spill block is an error, never the file's contents.
* **`zvolfiles` counted and listed what did not read as entries.** A
  directory leaf, or a whole directory, that did not read was a line of
  its own: in `list` a second entry under the directory's name, or `?`
  with no mode or time though the directory's had read, and one more in
  the "N entries" count; in `extract` a record that "could not be
  written" beside the directory that was. The extraction summary's
  "N file(s)" counted every record but directories — failures, refusals
  and devices not made among them — and a directory that could not be
  made was a directory there too. What of a directory did not read is
  now `contents_errors` on the directory's own entry (the dataset's root,
  which nothing lists, gets one of its own, not counted as an entry),
  and `extract` counts it as not read whole; the summary counts the
  files and directories written. `--path file/x` says the file is not a
  directory, where it said "object is not a ZAP", and a path through a
  directory that did not read names it. `list -f json` gives a device's
  number as `{raw, major, minor}`, as the manifest does, not as
  `"8,1"`; an extended attribute whose value did not read keeps the
  length its metadata gave, where it was `bytes: 0`; a `--path` given
  twice is "the same path as", not "within", the other; and `objects`
  names the zeroed bytes as `extract` does, not by block number.
* **`dump -r` refused a link to a member it would have replaced.**
  A link lying in the directory under an image's name is replaced, not
  followed — but the guard followed it first, and one leading to a
  member refused the run (exit 5) over a file it never touches. The
  link is now replaced before the guard looks, as `zvolfiles` does.
  Three messages said other than what was so: a dump to a
  device reported the volume's bytes of data as all it wrote ("16384
  bytes written" for 32 MiB written densely), and now says both; a log
  given as the run's own output was "output out.img is the same file as
  input out.img", and is now the file the run writes; and an output
  still to be made was named by the directory it lands in ("output
  directory mnt is on input device"), and is now named itself, with
  that directory.
* **Two messages with nothing in them.** `zvolreport verify` printed
  "recorded —" and "found —" under a report that no longer matches its
  logs, which has no single value of either; they are now left out
  there. `zvolcarve dump WS 3` said "no candidate 3" and stopped; it
  now names the range the index holds and asks "did you mean c0003?"
  when a number names one.
* **A `--path` that is not there stopped the others, and made `-o`.**
  `zvolfiles extract --path nosuch --path hello.txt` created the output
  directory, empty, and ended (exit 3) with `hello.txt` not written.
  Every path is now looked up first: those that are there are written,
  the rest named on stderr, in the manifest (`not_found`) and in the
  exit status (3); when none is there, nothing is made.
* **A block size of 0 was a file of zeros.** No dnode ZFS writes has
  one, and where such an object's blocks fall cannot be known; `extract`
  wrote the file's size in zeros and `objects` an empty object, both
  without a word and exit 0. `extract` now records the bytes as zeroed
  for that reason (`--strict` stops there) and `objects` names the
  object as not written, both exit 4.
* **`zvolfiles list` showed two entries of one name as two files.** A
  directory holding two entries of one name is damage; `extract` writes
  the first and names the second, but `list` showed both at one path,
  the second directory's contents under the first's, exit 0. The second
  entry, and what is listed under it, now say so (exit 4).
* **A refused run left its log where the output was to be.** With
  `--evidence-log new.img … -o new.img` and neither there yet, the log
  was opened first, the output then refused as where the log goes
  (exit 5) — and the record of that left in `new.img`, the file asked
  for the image. A log is now compared with what the command line names
  by name as well as by file, and refused before either is made.
* **`zvolcarve scan` on a member no label places tried no compressed
  block.** Compressed blocks are looked for every 2^ashift bytes from
  where the vdev starts, and with no label, uberblock or `--hints` that
  was taken to be byte 0: a vdev on a partition at sector 63 had none of
  its blocks tried, and `--compressed lz4` found nothing (2644
  plaintext candidates, no lz4) without a word, while `zeropoint` found
  the start in a second. The scan now asks the member's block pointers
  the same way, uses a start they agree on, says so and records it
  (`starts_by_pointers`): 43 441 lz4 candidates on the same member.
* **No real ZPL dataset read.** Every fixture in this repository was
  written by this repository, and two decoding mistakes were made in
  the reader and in the fixture alike, so every test agreed with every
  other. The SA registry's attribute number was taken from bits 8–23
  of its entry, where OpenZFS keeps it in 0–15 (`ATTR_NUM`): on a pool
  OpenZFS wrote, every attribute came out as number 0, and every file
  as type `?`, mode 0000, size 0 — `extract` wrote nothing. A legacy
  `znode_phys_t` (ZPL version 4 and before) was read one word off from
  byte 72 on — size where mode is, mode where the flags are — and a
  short symbolic link's target, which such a pool keeps after the
  structure, was not looked for. Besides: system attributes start on
  eight-byte boundaries (`sa_attr_iter`), so an attribute after a link
  target or an ACL — a symlink's SELinux label — was read from inside
  the padding; a NUL inside a fat-ZAP name cut it there, so `x\0y` was
  read as `x` and the real `x` lost as its duplicate; the `formKD` and
  `formKC` normalizations (0x20, 0x60) read as none; and a device number
  a Linux host stored (12-bit major above a 20-bit minor) was split as
  illumos stores one, `8,1` as `0,8388609` — the manifest now says
  which encoding it read (`encoding`) beside the raw value. The fixture
  encodes as OpenZFS does, and a new CI job has the kernel's OpenZFS
  write a dataset of each kind — system attributes with `xattr=sa` and
  `xattr=dir`, ZPL version 4, case-insensitive, `formKC`, `formKD` —
  and holds `zvolfiles extract` to every path, mode, owner, time,
  byte, link target, device number and extended attribute the kernel
  reports.
* **A report was no check of what zvolfiles extracted, and of much
  else.** `zvolfiles extract` listed its manifest as its one output, so
  `zvolreport verify` passed a tree whose files had been changed or
  deleted and the report showed no extraction; every file written is
  now among the record's outputs with its hash (`objects` each object),
  and the tree is an extraction in the report. `build` wrote `-o`,
  `--md` and `--signature` over whatever the logs named — a pool member
  became a report, exit 0 — and now refuses any of them (exit 5), a
  report an earlier build wrote excepted. A record appended to a log
  after a report was built broke that report: the report keeps how many
  bytes of each log it read, and `verify` hashes those and says what
  was appended. Evidence that is a directory or a fifo now, or a device
  of another size, passed as "present, at the size recorded"; it fails.
  The report row was a PASS when five of its sections matched the logs
  — edited pools, tools or warnings, or a section of the report's own,
  went through — and is held to all of them. A record now says the
  directory its run started in (`cwd`), so a relative path is found
  wherever `verify` runs, and logs are named by their absolute paths. A
  device among the inputs is recorded at its own size, not as 0 bytes,
  and `--hash-inputs` no longer reads it end to end a second time
  (N-10): it says so.
* **A resumed dump forgot what the run before it lost.** The resume
  state said how many blocks were done and nothing else: the ranges an
  interrupted run had written as zeros were in a summary nobody kept,
  and the run that finished the image listed only those it met itself.
  A damaged volume dumped in two goes came out with exit 0 and no
  unreadable range, `--strict` or not. The state (`lost`) now keeps
  the ranges and the counts of the blocks before its resume point, and
  `zvolrescue dump --resume` and `zvolcarve dump --resume` report them
  with their own — exit 4, every range listed. An abort is resumed at
  the block it stopped at, not at the first range listed, so the blocks
  zeroed before it are not read again.
* **`-o /dev/stdout > img` wrote the summary over the image.** The
  image went into the file at offsets and the summary into it from its
  start; the sha256 recorded was of bytes the file no longer held, with
  exit 0. An output that is the run's own standard output or standard
  error — a file or a disk, by that name or its own — is refused with
  exit 1, as a pipe already was.
* **`zvolcarve dump --resume` took up another scan's state.** A carved
  image's state named the candidate by its id, which is only its place
  in one scan's list: `c0001` of another scan of the same size resumed
  and the image went on with the other volume's blocks. The state now
  names the candidate by a hash of its dnode. A state an earlier
  version wrote starts over, and says so.
* **`zvolcarve dump -o` could name a member the scan read.** Only the
  members given to the dump were checked: with the pool given as
  copies, `-o` over an original that `candidates.json` names was
  written. The members the index names are checked too (exit 5).
* **Two images of one disk were read as whichever came first.** Two
  files that are the same leaf of the pool — a disk and its image, or a
  disk imaged twice — were both taken: reads went to the first named,
  the other was never looked at, and the same two in the other order
  gave another volume, each with exit 0. Every tool that reads a pool
  now refuses them with exit 1, naming both with the transaction groups
  of their labels and newest uberblocks; the same file under two names
  is one disk and passes.
* **A refused `dump -r` had already changed its directory.** Links lying
  in the directory under the names `-r` writes are replaced, not
  followed; they were removed one by one as each name was judged, so a
  run refused over a later name (exit 5) had removed the earlier links.
  Every name is judged first now, and nothing is removed from a run
  that is refused. A `--debug-log` given an image's name in that
  directory was created at the start, over an image an earlier run had
  written, before the run refused it: `-r` names its images only once
  the pool is read. A log there named as an image, a state or the
  manifest is refused up front.
* **A carve's record left out the maps, and no record said which layout
  was read.** `zvolcarve` (`scan`, `dump`, `roots`, `zeropoint`) and
  `zvolfiles` named only the members among a run's inputs: the
  `--map` files they read were on no record (SPEC F-72). No tool listed
  the `--hints` file, and nothing said which member order
  `--search-order` had settled on — the virtual label lives "in memory
  and in the evidence log only" (F-65), and was in neither. Every record
  now lists the maps and the hints among its inputs, and a run read
  through hints carries `layout`: the vdevs and their members by name,
  in the order read.
* **A carve scan done in parts lost candidates, and a limited one never
  finished.** `zvolcarve scan` resumed from the end of a `--range` that
  was no multiple of 512 and read every slot after it off by the
  difference: 1717 candidates instead of 2644, and the state said
  complete. A range now ends at the first slot boundary at or past its
  end, and a scan in parts is the scan in one. `--max-hits` stopped in
  the middle of a chunk, ended 6 without a word, and its `--resume` met
  the same hits and the same limit again: it now finishes the chunk,
  lists the first *n* hits, says where it got to, and the resume goes
  on from the first hit not listed. A `--sample` that reached its size
  exits 0. `--max-hits 0`, `--sample 0` and `roots --max-roots 0` are
  usage errors; the last said no header was found (exit 3).
* **Where a bare member begins was looked for over and over.** A member
  no label places was searched for its start by its block pointers
  over the whole member, whatever `--range` said, and again on every
  `--resume`. The probes are looked for in the range, and a resume
  takes the start the scan it resumes found. The base search itself —
  `zvolcarve zeropoint` and the scan's — read every probe again at each
  step and for each shift: 3.4 GB for the first 64 MiB of a 96 MiB
  member. Each probe is now read once for a run of bases and checked
  from memory, at the finest step only: 0.39 GB, the same bases found.
* **A history read in part invented events.** `zvoltimeline` took what
  the oldest transaction group did not read — part of its dataset tree
  unreadable, and nothing before it to carry over from — for things
  created at the next one, snapshots and all (`--from 459` on a damaged
  draid2: `temp_0` "created" at 460, made at 241). What a TXG could not
  see is now dated by when it was made, "already there at txg T, where
  it was not read". A dataset carried over a TXG that did not read its
  part of the tree was "last seen" there, and the command to recover it
  named a TXG it does not read at; it is dated from the last TXG it was
  read at. Encryption or volume metadata that did not read at one TXG
  was a `property` event there and another at the next: a fact read at
  only one of two TXGs is no change. `--pending` on a TXG read in part
  says its numbers are a floor; a TXG that cannot be walked says why;
  the header and the JSON (`partial_txgs`) count the TXGs read in part.
* **`-o /dev/stdout | cat` hung.** `zvoltimeline` and `zvolreport build`
  read their report back to hash it for the record, and read from the
  pipe they had written into, waiting for ever — with or without
  `--evidence-log`. A pipe, a socket or a character device is not read
  back now, by any tool: what went into one is no output anyone can
  check again, and `/dev/zero` never ended.
* **zvolfiles took a block of the wrong size for a whole one, and a tree
  too tall to count for one to read to its claimed end.** A data block
  whose size is not its object's was padded with zeros the file never
  had, or cut short of bytes it did, and the file recorded whole, exit
  0; `zvolrescue dump` did the same with a volume's block. It is now
  unreadable, zeroed and said (exit 4). An object of 8 levels has more
  blocks under each top-level pointer than a block id counts: where its
  data ends was "not known", and `dn_maxblkid` of 2^40 was taken
  instead — 56 days of reading, without a word. What no block id can
  name is passed over, and where the end is still not known it is said.
  A directory whose own metadata does not decode was walked by its
  entries in a whole extraction but not when `--path` named it: nothing
  under it was written or named. It is a directory by its object's type
  either way.
* **Members as the hints place them, every order searched, and a disk
  not searched behind the operator's back.** A member `--hints` placed
  had its labels and uberblocks read where the search for its start had
  left it, or had not: one 100 MiB into its image offered no uberblock,
  and the pool had no transaction group to be read at (exit 3). They are
  read at the base the hints give. `--search-order` searched the
  top-level vdevs only, and a raidz group under a mirror — the shape
  ztest lays out — was read in the order written without a word; every
  raidz or draid group is searched now, and a layout with none to search
  says so. `--assume-member` on a block device whose surface was not to
  be searched (SPEC N-10) looked for where its vdev begins over the
  whole disk: 98 404 reads of a 2 GiB device, 13 798 of them twice. It
  is tried where it is, and the run says why. Combinatorial repair of a
  dRAID block shared one budget of tries among its rows in turn, and a
  wide first row could use it all before the damaged row was tried;
  each row takes its part of what is left. A pipe given as a member was
  opened to be read, which waits for a writer: the run hung, and the
  first signal set a flag nothing looked at yet. It is refused before
  it is opened (exit 2).
* **A full output stops a dump that can be resumed, a state not written
  is said, and verify reads no more than was recorded.** An output that
  refused a block — a full disk, a quota, the end of a device — ended
  `zvolrescue dump` and `zvolcarve dump` as an error of the pool's,
  exit 3 "unrecoverable", with no state to resume from and a record
  that named no output, while the image lay half written. The run stops
  there as a signal stops it (exit 6), the state names that block, the
  record names the image at the hash of what it holds, and `--resume`
  finishes it once there is room. A state that could not be written
  was passed over, and the run still said "--resume continues there":
  it says why not, and the block a resume will start at; an image that
  could not be flushed stops the run, as nothing written after it can
  be counted. `--resume` with no state started from block 0 without a
  word; it says so. The state of an image written to a device went
  into `/dev`, where FreeBSD's devfs takes no file and a Linux `/dev`
  forgets it at the next boot; it is kept in the current directory
  under the device's path (`dev_da1.resume.json`), and the run says
  where. `zvolreport verify` read a device named as evidence to its end
  — `/dev/zero` never ended — and went on hashing evidence and outputs
  after the report's signature or logs had already failed. A device is
  read no further than its recorded size, a pipe not at all, and a
  report that did not hold has nothing it names hashed on its word.
* **zvolreport: a key read before anything is written, a pair kept, a
  version change is a broken signature, an empty log is no log, and
  what is not seen is shown.** `build --sign` with a key it could not
  read wrote the report and its Markdown first, beside a signature of
  the report they replaced; the key is read first now. `keygen --force`
  whose private half could not be written took back the public half it
  had written — over the key that had been there, gone; both halves are
  written beside their places first and only then put there. A signed
  report with its format version changed was "format version", exit 2,
  without a word of the signature that no longer held; it is the
  signature, exit 4. An empty file or `/dev/null` was an evidence log
  of no record, built and verified; it is refused (exit 2). The
  Markdown showed a right-to-left override, a zero-width space, a space
  that is not one and a space at either end of a name as nothing at
  all; each is shown as its code.
* **zvoltimeline and zvolfiles: a GUID in decimal, `-v` and `-q` that do
  something, and what was cut, damaged or passed over said.** A GUID
  given to `zvoltimeline --dataset` in decimal, as `zfs get guid`
  prints it, matched nothing (exit 3); it names its dataset. Property
  events, which the companion spec reports at `-v`, were printed
  whatever was asked and `-v` did nothing: they are shown at `-v`, and
  otherwise counted. In `zvolfiles extract`, `-v` names each entry the
  summary counts and why, and `-q` leaves out the notes of what
  `--preserve` could not put back. A second `objects` run into the same
  directory replaced the first run's `objects.json`; it is written as
  `objects.1.json` and so on, as manifests are. A pool whose metadata
  did not read at a transaction group was "no dataset", and an older
  group was taken without a word; each one passed over is said, and
  why. `list` dropped a symbolic link's target that did not read, exit
  0; it is said and counted. The second name of a hard link to a file
  with blocks written as zeros said `errors 0`; it has the first name's
  zeroed runs. A file cut short by a signal or by `--strict` ended at
  its last block with data, shorter than the bytes the manifest said it
  held; it is made exactly that long. `--strict` went on past an entry
  whose metadata did not decode, a directory whose entries did not all
  read and an extended attribute that did not; it stops there. A
  manifest or index that could not be written was said with its path
  twice, and the run ended before its evidence record, with the files
  it wrote on record nowhere; it is said once and the record is
  written. A dataset root that is not a directory was "not one a file
  can have here"; it is said for what it is.
* **Members, maps, hints and labels: each said for what it is.**
  `zvolcarve scan`, `dump`, `roots` and `zeropoint` exited 0 when a
  member did not open; they exit 2, as `zvolrescue` does. A member
  given twice — its path and a link to it — was searched twice, and
  `zvolcarve scan` listed every candidate on it twice; every command
  reads it once and says so. A `--profile` file with a key it did not
  know searched as though the key were absent, and one with a range
  whose start was past its end found nothing (exit 3); both are refused
  (exit 1). A member whose configurations were gone and whose vdev did
  not end where its image did had its rear rings' uberblocks put in L0,
  "9/32 valid" with each slot three times; each rear ring is a label of
  its own. `--emit-label` for a rear label of a member the hints placed
  1 MiB into its image sealed it for the whole image, and it verified at
  neither end; it is sealed for the vdev, from its base to the end of
  its partition or device. A ddrescue map shorter than its image, or
  with gaps between its lines, had the bytes it said nothing of trusted
  as read; they are refused as the unfinished ones are, and said. A
  second `--map` for a member was passed over for the first; it is
  refused (exit 1). A layout without the pool's name gave every dataset
  as `?/…`, and `dump tank/…` found none; the name comes from a
  member's label, or else from the pool's configuration in its MOS. A
  dRAID layout no numbers make was taken, and every read failed "not
  supported yet" (exit 3); it is refused with its fields (exit 1).
* **A command line that does not parse is a usage error, and the fuzz
  lockfile is at the workspace's version.** All five programs ended an
  argument they could not take — a misspelt flag, a missing one, a
  value of the wrong kind — with clap's own exit status 2, which here
  means evidence unreadable; the manuals and the spec say 1, and it is
  1. Help and the version still end with 0. `fuzz/Cargo.lock` named the
  workspace crates at 0.8.5 through 0.9.12, and every fuzz build
  rewrote it; it names them at the workspace's version, CI holds it
  there, and the release steps say how to keep it.

## v0.9.12 — 2026-11-07

**Nothing written over the evidence, and no crash on a forged pool.**
What a review of the code turned up, fixed. Every file a run writes —
images, reports, labels, extracted trees, the two logs — is now checked
against everything the run reads, not just the members, and nothing
already in an output directory is written through. A label, a dnode or
a hand-written layout that no pool could have, and a file name that is
not UTF-8, no longer bring a tool down. Results that were incomplete
say so: an interrupted dump in a report, a sector a carve could not
read, a file below the deepest directory walked. And the companions do
what their manuals say, which several did not.

### Fixed

* **The check that keeps output off the evidence missed most devices.**
  `refuse_if_evidence` compared an output with the inputs by file and,
  for a block-device input, by the device the output's parent directory
  is on. FreeBSD has no block devices — its disks are character devices
  — so there the second half never fired at all. On either system an
  output on a second node for an input device (a copy made with `mknod`,
  a FreeBSD alias), on a partition of an input disk or on the disk under
  an input partition went through, and so did a file under a mount point
  given as the output directory of `dump -r` or `zvolfiles extract`,
  because the parent of the directory was checked rather than the
  directory. Devices now overlap when one is the other or is built on it
  — a partition on its disk, a logical volume or md array on its members,
  read from sysfs on Linux and from GEOM's names under `/dev` on FreeBSD
  — and an output is judged where its bytes land: a device by itself,
  an existing file or directory by its own filesystem, a new path by its
  nearest existing ancestor. Two partitions of one disk do not overlap:
  an image written to the root filesystem beside the damaged pool's
  partition touches nothing of the evidence. A loop device is made of
  the file it reads: the backing file of an input loop is refused as an
  output, and so is a loop over an input image (sysfs on Linux; FreeBSD's
  md(4) is not traced). A raw device under the filesystem an input image
  lives on is refused too, where before only device inputs were looked
  at. A symbolic link at the end of an output path is followed to where
  it points, a dangling one included, instead of the link's own
  directory being judged. A GEOM label (`/dev/gpt/…`, `/dev/diskid/…`)
  is a provider of its own and is not traced to the disk under it.
* **`--debug-log` and `--evidence-log` could be written over the
  evidence.** `-o` has been checked against the inputs from the start;
  the two logs never were, and they are opened before anything else:
  `--debug-log disk.img scan disk.img` truncated the image to one trace
  line, `--evidence-log disk.img scan disk.img` appended a JSON record to
  it and exited 0. Every tool now refuses, before opening either, a log
  that is a path the command line names — a member, an image, a map, the
  hints, a key file, an existing `-o` — or that lives on one of the input
  devices, and a debug log that is the evidence log (exit 5, as a refused
  `-o` is). A value given in one word, `--map=MEMBER=MAPFILE` or
  `--key=passphrase:FILE`, is read like the same value on its own: read
  whole, it let a trace replace the mapfile or the key file.
* **`scan --emit-label` wrote wherever it was pointed.** Its help says
  nothing is ever written to the evidence, and nothing checked: a member
  given as the label's path got 256 KiB of label over its start, the
  hints file got replaced, and a label named `*.json` was overwritten at
  once by its own geometry file. Both files are checked against the
  members, the hints, the maps and the logs before either is written
  (exit 5), and a `.json` name is refused (exit 1).
* **`dump -r` could write two volumes to one file.** An image is named
  after its volume with `/` as `_`, so `tank/vm/web_1` and
  `tank/vm_web/1` were both `tank_vm_web_1.img`, and the second
  extraction truncated the first one's image while the manifest listed
  both. Names that come out alike now both carry the dataset's GUID
  (`tank_vm_web_1.000000000000000a.img`); every other name stays as it
  was.
* **`dump` wrote over inputs that were not members, and `-r` over
  members.** `-o` was checked against the members alone: a mapfile, the
  hints or a key file given as `-o` was replaced by the image. With `-r`
  only the directory was checked, so a member that sat in it under a
  volume's image name — `tank_vm_disk0.img` — was truncated to the
  volume, and the manifest was written unchecked. Every file a dump
  writes — each image, its resume state, the manifest — is now checked
  against everything the run reads and against both logs before the
  first is written (exit 5): `--evidence-log out.img dump … -o out.img`
  appended the run's record to the image after its hash was taken.
* **`zvoltimeline -o` wrote over a member.** Nothing checked its
  output: `zvoltimeline -o member1.img member0.img member1.img` replaced
  the 64 MiB member with a 1.3 KB report and exited 0. It is checked
  like every other output now (exit 5).
* **`zvolfiles extract` and `objects` wrote through what was already
  in the output directory.** Only the directory was checked. A symbolic
  link left in it was followed: one named like a file of the dataset and
  pointing at a member truncated the member to that file, and a linked
  subdirectory sent files outside the tree. A member lying in the
  directory under such a name was truncated the same way. Every path is
  now made from the output directory down: a link in the way is removed
  and the entry made in its place, a file in the way is replaced as
  `tar` replaces one, files are opened with `create_new`, and before
  anything is removed or made the path is checked against everything the
  run reads — an entry that is a member is refused (exit 5) and the rest
  of the tree still written. A second run into the same directory no
  longer fails on the hard links the first one made.
* **`zvolcarve` checked its workspace, not what it wrote there.**
  `scan`, `roots` and `zeropoint` checked the directory against the
  members and then wrote `candidates.json`, `state.json`, `roots.json`
  or `zeropoint.json` into it unchecked, so a member lying there under
  one of those names was replaced; `dump -o` could name the maps, the
  hints or the workspace's own index. Each file is now checked against
  everything the run reads — the profile and the index included — and
  against the logs, before anything is written (exit 5).
* **A vdev geometry no pool has crashed every reader.** The layout of
  a top-level vdev comes from a label or from `--hints`, and was handed
  to the RAIDZ and dRAID code as it came: raidz parity of 4 over 4
  members divided by zero, an ashift of 63 shifted a sector out of the
  word, and a dRAID `draid_ndata` of `u64::MAX` wrapped past the check
  that it fits its children. A label whose checksum a forger got right
  was enough to make `list`, `dump` and `zvoltimeline` panic (exit 101).
  Such a vdev is now one that cannot be read, named with what is wrong
  with it; the dRAID checks are made without overflow; and `--hints`
  refuses an ashift outside 9 to 16 or a parity of no pool (exit 1).
* **One dnode field could abort every tool.** An object read whole — the
  pool's configuration, a space map, a link target — was read at the
  size its dnode gave, `(maxblkid + 1) × block size`, allocated up front.
  A dnode claiming 2^40 blocks asked for 4 PiB, the allocation failed,
  and `list`, `dump` and `zvoltimeline` died with SIGABRT (exit 134) on
  a pool that was otherwise readable; at `u64::MAX` the sum wrapped to a
  small wrong size instead. Sizes from a dnode now saturate, and a read
  of more than 1 GiB in one piece is an error the caller already
  handles: the configuration is "unreadable", the run goes on.
* **A file named in bytes that are not UTF-8 made every tool panic.**
  JSON holds text, and every file a run reads or writes is named in its
  JSON and its evidence record: a member called `m\xff.img` failed the
  serialiser, and `list`, `zvoltimeline` and `dump` panicked (exit 101)
  — `dump` after writing the whole image, with no hash printed and no
  record kept. Such a name is now refused before anything is opened
  (exit 1), with the way round it: a link whose name is text. A name
  changed to fit would have been worse, a record naming a file that is
  not the evidence. Paths inside a dataset given to `zvolfiles --path`
  are bytes as before.
* **`zvolcarve scan` hung on one planted dnode, lost 4 MiB to one bad
  sector, and passed over most small files.** A candidate's walk took
  block ids `step` apart until past `maxblkid`; at `u64::MAX` the next id
  saturated at `u64::MAX`, which is never past it, and the scan spun at
  full CPU for ever, the first Ctrl-C unheard — 512 bytes in an ordinary
  file on the pool were enough. The walk now visits a counted number of
  ids and stops when asked (exit 6, the state written). A read that
  failed skipped the whole chunk around it: one sector an imager's map
  marked bad cost 4 MiB of the search, and the scan still said complete
  with exit 0. The chunk is read around the sector now, the sector left
  as zeros, and what could not be searched is counted in
  `candidates.json` (`unreadable_bytes`) and makes the exit 4. And a
  data block size that is not a power of two was rejected, though
  OpenZFS gives one to every object of a single block — 1.5K, 2.5K,
  11.5K — so `--dnode-type file` missed most small files; such a size is
  accepted for an object of one block.
* **A signal went unheard while `dump` hashed the zeros after the last
  block.** A volume much larger than its last written block — a thin
  volume, or a size `zvolcarve dump` took from the filesystem inside it
  — spends its time hashing the implied zeros at the end, and that loop
  never looked at the stop flag: SIGINT and SIGTERM did nothing, the
  second signal killed the run, and neither a state file nor a record
  was left. The loop now stops when asked, with every block done and the
  state saying a resume starts at the tail (exit 6). An interrupted image
  is also left exactly as long as the blocks it holds, holes included,
  instead of being finished to the whole volume.
* **`zvolfiles` lost files without saying so.** A name holding `/` — a
  root entry called `sub/deep.txt` — and a path with an empty or `.`
  component, which was skipped, joined into the path of another file,
  and the later one was written over the earlier while the manifest
  listed both hashes; a dataset file `manifest.json` at the root was
  replaced by the manifest, which then vouched for its hash. A name no
  file can have is now an entry with the reason, a path already taken
  is not written twice, and the manifest takes `manifest.1.json` when
  the tree has a `manifest.json`. Files below 64 directories were left
  out of the walk with no entry and exit 0; cycles are caught by the
  directories already walked, the bound is 512, and what lies past it
  is an entry that says so. `objects`, the fallback for a dataset whose
  POSIX metadata is damaged, needed that metadata — a master node or an
  attribute table that failed its checksum made it exit 3 with every
  file object intact; it now writes the objects and says what was lost.
  An attribute table that is gone is no longer fatal to `list` and
  `extract` either, and with no registry a file's attributes are an
  error, not a row of zeros. A transaction group at which the dataset
  does not open is passed over for an older one, as `zvolrescue dump`
  does, and `objects` stops on a signal (exit 6).
* **`zvolfiles extract` put back the wrong metadata, and not the right
  one.** The set-user-ID bit of a file owned by uid 1000 was restored
  while the owner was not, so `extract` as root made `-rwsr-xr-x root`
  out of it; every symbolic link, written as a file holding its target,
  got the link's 0777 and became a world-writable executable; and a
  directory's mode was set before its contents were written, so a
  read-only directory failed its own children as anyone but root.
  `--preserve times`, the default, did nothing at all, `owner` was in
  the description and nowhere else, and `--preserve bogus,owner` was
  taken and turned the mode off. Times are put back now, `owner` exists
  (it needs root), the set-id bits go only with the owner, a link's
  target is mode 0644, directories get their metadata last and deepest
  first, an unknown item is refused (exit 1), and what the platform will
  not do is said once and listed in the manifest. Holes stay holes: a
  file of 256 MiB with one block took 256 MiB on disk, and a size no
  file has could fill it; `objects` writes sparse too.
* **`zvolreport` called incomplete images complete and missing evidence
  fine.** `build` took an extraction's errors from `blocks_zeroed` and
  its completeness from `aborted` alone: a dump cut by SIGINT at block
  599 of 4096, one stopped by a device's refusal, and blocks kept only in
  part (`blocks_salvaged`) all came out as `errors: 0`, complete, no
  warning. They count and warn now, and the Markdown's "complete" column
  agrees. `verify` gave a file read without a hash "nothing to check
  against" without looking for it: a deleted member and one truncated to
  nothing both passed with exit 0. It is now `MISSING` when gone and
  `FAIL` when its size is not the one recorded. And the logs the report
  was built from — whose hashes it records — were never checked; an
  edited or deleted log is now a failure too (exit 4).
* **`zvoltimeline` exited 0 on a history it could not read.** With every
  transaction group's MOS unreadable it printed "32 transaction group(s)
  still readable, 32 unreadable" and exited 0 — the exit-3 branch could
  never run, since the list it tested held the unreadable groups too —
  and a member that could not be opened was exit 0 where `list` says 2.
  The header counts only the groups it walked, a history with none is
  exit 3, and an unopened member exit 2. The JSON `txgs` is unchanged:
  every TXG whose uberblock verified.
* **`zvolreport` did not do what its manual said.** The page gave exit 3
  for a mismatch and 2 for a file the report names that cannot be read;
  `verify` exits 4 for both, as COMPANIONS R-04 specifies, and the page
  now says so (and 5 for a refused output). `--evidence-log` and
  `--hash-inputs`, listed among its options, were accepted and did
  nothing: a build now records the logs it read and the hashes of the
  report, Markdown and signature it wrote, and a verify what it checked.
* **`zvolcarve scan` did not do what its manual said.** A scan that
  found nothing exited 0, where the page says 3; it is 3 now. A
  `--range` whose start was not on a 512-byte slot put every slot off
  by the difference and found nothing; the start is taken down to its
  slot. A profile that named no `dnode_type` searched every type, where
  the default is a volume, and an explicit `--dnode-type zvol` lost to a
  profile's `file`, being the same word as the default, against
  "command-line fields win"; both follow the page now. And every
  candidate on a mirror was listed — and walked — once per leaf, though
  C-09 says mirror members are copies: a dnode met at the same place on
  two leaves is one candidate, and `candidates.json` counts the copies
  (`mirror_duplicates`). `--max-hits` is documented as what it is, a
  bound on each member's hits.
* **Smaller things `dump` got wrong.** Its help promised "an object
  dump of a filesystem", and a filesystem gave "not a volume", exit 3;
  the help says what it does, and the error names `zvolfiles`. `-o` into
  a pipe failed on the first seek as exit 3, "unrecoverable", as if the
  pool were at fault; a pipe is now refused up front as a usage error,
  since an image is written at offsets. With `-r`, names were worked out
  for filesystems too, and a filesystem flattening to a volume's name
  gave the volume a GUID suffix for a clash with nothing. And a resume
  state written with a relative `-o` did not have its directory flushed
  after the rename.
* **The command `zvoltimeline` offers to recover a destroyed dataset
  did not work.** `recover_with` was a `zvolrescue dump` for anything
  destroyed — a filesystem or a ztest dataset too, which then failed as
  "not a volume" — and it left out `--map`, `--ignore-unknown-features`
  and the key, so on a pool that needed them the command printed was
  refused. A volume gets `zvolrescue dump`, a filesystem `zvolfiles
  extract`, anything else no command; the pool's own maps and feature
  leave go with it, and an encrypted dataset `--key prompt`. The
  evidence record of a timeline also names the maps it read.
* **`--hints` could not describe a plain disk.** `"kind": "disk"` is
  one of the kinds the page lists, and a top of that kind was built as a
  "disk" node with its member under it — a vdev type the reader does not
  know, exit 3 — so a stripe of single disks could not be laid out by
  hand at all. A disk top is now the leaf itself, as a label has it, and
  one with other than one member is refused (exit 1).
* **The companions spoke in `zvolrescue`'s name.** Forty messages in
  the code all five tools share — members that did not open, no pool
  found, `--map` and `--assume-member` errors, refused features, medium
  incidents — began `zvolrescue:` whichever tool printed them. Each tool
  now names itself.
* **A directory given as a member, and a mapfile past 64 bits.** A
  directory opened like an image and was "a device of 4096 bytes,
  smaller than 4 labels"; it is now said to be a directory. A ddrescue
  map line whose position and size ran past `u64` wrapped: its range
  merged with one at the start of the disk, whose sectors were then not
  refused. Such a line is now an error in the map.
* **`zvolfiles list --path FILE` and `mkfixture --help`.** A path that
  names a file was walked as a directory — "object is not a ZAP", the
  file's metadata as `?`, exit 4 — and now lists that file, as `extract
  --path` takes it. The `mkfixture` example took `--help` for the
  directory to write into and left `./--help/member*.img` behind; it
  prints its usage, and refuses any other word that starts with `-`.
* **`zvolreport` wrote over its own inputs and over keys.** `build
  case.jsonl -o case.jsonl` replaced the evidence log with the report
  about it and exited 0, and `--md` or the signature could land on the
  report or on each other. A build now refuses, before writing anything,
  an output that is one of its logs, the signing key or a log of its own
  (exit 5), or another of its outputs (exit 1). `verify` reads and
  hashes every file the report names, and `--debug-log member.img verify
  report.json` truncated the member to a trace and then reported it as
  tampered with: a log is now refused over the report's logs, evidence
  and outputs too (exit 5). `keygen` refuses a key or `.pub` that already exists unless
  given the new `--force`, and a public key on the private key's path.
  And a replaced private key is owner-only again: the 0600 mode applied
  only to a file the call created, so a key written into an existing
  0644 file stayed readable by everyone.
* **A key file ZFS accepts could be called the wrong key.** `zfs
  load-key` reads a `keylocation=file://` passphrase or hex key as its
  first line, without the newline that ends it, and takes nothing else
  off (libzfs `get_key_material_raw`). `--key passphrase:FILE` and
  `hex:@FILE` took the whole file and dropped a trailing `\r\n`: a key
  file saved on Windows unlocked the dataset in ZFS — with the `\r` in
  the key — and was "wrong key" here, and so was any file with a second
  line. Both read the first line now, as ZFS does; so does `--key
  prompt`, which also no longer strips a trailing `\r`.
* **A resume after a crash could keep zeros as the volume.** `dump` (and
  `zvolcarve dump`) wrote the `--resume` state every five seconds with
  nothing between it and the image's data in the page cache. After a
  power loss on a filesystem that does not order the two, the state
  could survive and name blocks the image never received; the image is
  sparse, so they read back as zeros, and the resumed run hashed them
  and went on as though they were the volume. The image is now flushed
  before each state is written, a flush that fails writes no state, and
  the state goes in under a temporary name renamed into place.
* **`list --before` was not the RFC 3339 its manual promised.** An
  offset (`2026-09-01T12:00:00+03:00`) or a fraction of a second was a
  usage error, and a date that does not exist rolled over: February 31st
  meant March 3rd and moved the chosen TXG by days without a word. Both
  are read now — the offset applied, the fraction dropped, since
  uberblock times are whole seconds — `t` and `z` count as `T` and `Z`,
  and a date the calendar does not have is refused. A time without an
  offset is still UTC, and the manual and the error now say so.

## v0.9.11 — 2026-10-29

**The zstd decoder bounded.**
A security fix and two things for whoever works on the code. `ruzstd`,
the decoder every zstd-compressed block of a pool goes through, is 0.9.1:
a crafted block under 128 KiB could make 0.9.0 allocate gigabytes and
take the process down (RUSTSEC-2026-0344), and a pool is hostile input.
A pre-push hook runs CI's `fmt` and `clippy` before a push leaves, and
the on-disk format traps found on real pools are written down where
people read them, in `docs/REALWORLD-TESTS.md`.

### Fixed

* **A tiny zstd block no longer decodes to gigabytes.** The zstd decoder
  behind every zstd-compressed block of a pool, `ruzstd`, is 0.9.1: 0.9.0
  never bounded a block's decompressed size, so a crafted block under
  128 KiB could make it allocate gigabytes and take the process down
  (RUSTSEC-2026-0344). A pool is hostile input, and a hostile pool could
  have stopped a recovery this way. The port's crate list follows.

### Added

* **A pre-push hook.** With `git config core.hooksPath .githooks`,
  `git push` first runs the `cargo fmt --check` and `clippy` of CI's first
  step and refuses the push when either fails (`--no-verify` skips it
  once).

### Documented

* **The format traps are in the real-world matrix.** The on-disk facts
  that fixtures could not catch and that cost time on real pools (the
  `sha512` word order, `edonr`'s fold, magicless zstd frames, a dnode
  block's AAD, dRAID parity, a `txg 0` label, …) are a section of
  `docs/REALWORLD-TESTS.md`, next to the results they were found in.

## v0.9.10 — 2026-10-13

**The catalogue closed.**
SPEC §9.1's damage catalogue is covered end to end. The golden image is
published from the run that built it, nobody carrying 2.5 GB through a
browser, and the matrix runs against the published image, pinned by
its sums, on every push that asks and every Monday on its own. The
shapes the manifests named and no image could serve are placed: a
member replaced by an older copy of itself, from the round-6 copies the
release carries; a block's copy on the dRAID, found by content rather
than arithmetic; the dnode blocks, indirect blocks, data blocks and
crypto key object below a dataset's object set, from the oracle's
`zdb -dddddd` capture. The last two classes without a manifest have
theirs — partial rings with a forged txg, a partition re-created with
another size — and the one case this image could not serve runs now:
61 manifests, 61 pass, none n/a, no defects, inputs unchanged. The
forged txg found a gap, and it is fixed: `list` passes over a verified
TXG with nothing behind it the way `dump` passes over one that names a
dataset it cannot read, and `dump`'s record says when it did.

### Added

* **The golden image is published from the run that built it.**
  `publish-golden.yml` takes the number of a `realworld.yml` run, downloads
  its `golden-<tag>` artifact where it already is, checks the sums and
  that no run of the matrix fell outside its expected category, and
  publishes the image in `zvolrescue-testdata`: the members into the
  release `<tag>` (created as a draft, filled, checked, published — or
  filled if the tag was made from the web first), the oracle into
  `oracle/<pool>/`, `IMAGE.md` and the matrix report into
  `reports/<tag>/`, in one commit. Nobody carries the 2.5 GB artifact
  through a browser. One secret, `TESTDATA_TOKEN`, a fine-grained token
  for that repository with contents read and write.
* **The matrix runs against the published image, pinned.** The
  `golden-published` job of `realworld.yml` is the CI job SPEC §9.1
  asks for: it fetches the `image-v1` release of `zvolrescue-testdata`,
  checks every file against the sums this repository pins in
  `tests/golden/image-v1.SHA256SUMS` (and against the oracle's own
  record of the release), decompresses the members and their round-6
  copies, reads every volume intact to the kernel's hash, and runs the
  whole matrix with the oracle and manifests from that repository's
  checkout, every expectation enforced — the held-out manifests too
  with `published-held-out` (G4). The release files are kept in the
  Actions cache between runs. It also runs every Monday on its own:
  the image never changes, so a verdict that changes is the tool's
  doing. The verdicts, counts, every n/a's reason and every
  out-of-category run's detail come from one script now,
  `tests/golden/summarize-report.py`, which both golden jobs share.
* **The `older-self` damage pattern.** SPEC §9.1's "member replaced by
  an older copy of itself" was documented in the manifests and never
  placed: no image had a member captured at two points of its life.
  `image-v1`'s release carries every member as it was after round 6 of
  the fill, and `run-matrix.py` now writes that copy over the range
  the manifest names (`older-self:image-v1-round6`; the copies beside
  the members as `<image>-round6`, or `--older DIR`), refusing a source
  of another image and reporting n/a where the copies are not there.
  Five manifests in `zvolrescue-testdata` use it: one mirror half
  stale, both halves, two raidz2 columns, one dRAID child, one stale
  beside one missing.
* **Structure-targeted damage lands on a dRAID top too.** Five of the
  six n/a of every matrix run so far were the MOS and object-set
  copies that live on the image's dRAID top-level vdev: the harness
  maps a block pointer to members by arithmetic on mirrors and raidz,
  and dRAID places columns through a permutation it refused to
  reimplement. It finds them by content now — the block's bytes, read
  from a copy on a mirror or put back together from a raidz's data
  columns and checked against the pointer's fletcher4 or sha256, are
  searched for on the dRAID's children; a column is placed only where
  it is found at one row offset, on distinct children, and a parity
  column that equals a data column (one data sector in a row, the rest
  padding) is placed with it. Checked locally against the kernel-built
  image: the five manifests pass, among them every copy of the MOS
  destroyed and the pool read from an older uberblock.
* **Damage below the object set: a dnode block, an indirect block, one
  data block of a named volume.** The oracle of `image-v1` held
  `zdb -dddd` — objects, not their block pointers — so a manifest could
  aim at an object set and at nothing beneath it. `oracle-capture.yml`
  runs OpenZFS's own `zdb -dddddd` offline over the published members
  (checked against the pinned sums and the pool guid first, on a
  userland at least the image's) and adds the capture to the oracle;
  the builder keeps the same capture for every image from now on. The
  harness reads it: `<dataset>:dnode-block`, `<volume>:data` and
  `<volume>:indirect` with `block` an index or `on:<kind>` (the first
  block whose first copy lies on a mirror, raidz or dRAID top), `copy`
  as before, and `pieces = "one"` for one piece of the first copy — a
  mirror half, one raidz data column, one dRAID column — the loss every
  geometry survives once. Eight manifests in `zvolrescue-testdata` use
  them: a data block's one piece and every piece, an encrypted volume's
  block, a dnode block and an indirect block by one copy and by every
  copy, and a dnode block beside a missing member.
  `<dataset>:crypto-key` is located too — the MOS object the dataset's
  DSL directory names as `com.datto:crypto_key_obj`, the ZAP holding
  its wrapped keys, every block of it (`block = "all"`) — and two
  manifests destroy `secret-raw/disk`'s by one copy and by every copy,
  so every shape the manifests' format names is placed now; a volume's
  property ZAP on `image-v1` is embedded in its dnode's block pointer,
  so the dnode-block cases are its. `tests/golden/fetch-image.sh` is
  the one place the published image is fetched, pinned and
  decompressed; the matrix job and the capture use it.
* **The last two classes of SPEC §9.1's catalogue, and no n/a left.**
  `forged-txg:<bump>` on a `label:…/rings` range copies the ring's
  newest verified uberblock into the slot ZFS would write that txg to,
  with the txg bumped, the root pointer's birth to match and its
  checksum words inverted, and seals the slot for its place: a TXG
  every member's ring carries, that verifies, and that no block is
  behind — what a sync leaves when its uberblocks reached the disks and
  its MOS did not. `grow:<bytes>` makes the member longer by that much
  of nothing: the partition re-created with another size, the rear
  labels no longer where the length says. `labels-forged-txg` (every
  ring forged three TXGs ahead, one member's rear rings gone besides)
  and `partition-grown` use them, and
  `combo-across-tops-one-past-budget` now takes two children of this
  image's dRAID instead of a third leaf of a two-way mirror, so it runs
  rather than reporting n/a. 61 manifests, every one applicable.

### Fixed

* **`list` stopped at a verified TXG with nothing behind it; `dump`
  passed it over without a word.** The forged-txg case showed both. A
  ring slot that verifies and whose object set matches no block is the
  newest verified uberblock and not the pool's newest state, and `list`
  answered it with "cannot read the pool at txg N" and exit 3 while
  `dump` quietly went on to the next TXG. Both now treat it the way
  `dump` treats a TXG that names a dataset it cannot read (F-20): said
  on stderr (`txg N: unreadable (…); trying an older TXG`), recorded
  under `unreadable_at` — in `dump`'s record with `stage: "pool"`, as
  against `"dataset"` for the case F-20 already named — and passed over
  for the newest TXG that reads; `--txg N` still means that one or
  nothing. A pool readable at no TXG is said so in those words rather
  than as a dataset not found. The binding of a member by reading
  (F-62), the layout trials behind `--hint`, and `zvolcarve`'s read of
  the space maps took the first candidate the same way and take the
  first that reads now.
* **A deadlist whose objects do not read at a TXG is unverified there,
  not contradicted — and a swallowed object's space was counted
  twice.** `zvoltimeline --pending` checks every deadlist's running
  total against the block-pointer objects it names, at every TXG. An
  object that did not read counted as zero, and the header was then
  reported as disagreeing with its own objects; at any TXG but the
  newest that is a matter of course — the objects of an older
  transaction group are free to reuse from the next one on — and one
  such TXG on a `ztest` pool failed the cross-check with "1 deadlist
  disagrees with its own objects (0 bytes there)". Such a deadlist is
  now `unverified` at that TXG, with its header taken as it is, and
  `disagree` is kept for a total that was read whole and differs; the
  cross-check requires every deadlist to read at the newest TXG, where
  nothing has been reused. Reading the OpenZFS source for that turned
  up the other half: `bpobj_enqueue_subobj` adds a swallowed object's
  bytes to the parent's header as it files it, so the reader's walk into
  the children — added in 0.7.0 against a cross-check failure that this
  reading explains better — counted their space twice wherever a pool
  had nested objects. The total is the headers of the objects the
  deadlist names now, and the fixture says what ZFS says.

## v0.9.9 — 2026-10-10

**The golden image release.**
The damage matrix of SPEC §9.1 runs in CI over an image a real kernel
built — mirror, raidz2 and dRAID top-level vdevs, every checksum and
compression, encryption, hundreds of TXGs — with every expectation
enforced: 41 manifests, 35 pass, 6 not applicable, no defects. That
image's first build found a pool feature the tool did not know,
OpenZFS 2.4's `dynamic_gang_header`, which it reads now. The
real-kernel matrix spans Ubuntu 26.04 and 24.04, Debian 13 and 12,
FreeBSD 15.1 and 14.5 and the mfsBSD 14.2 rescue image, and runs on a
machine of your own over ssh; `dump` passes over a TXG at which any of
what it opens is gone, not only the object set.

### Added

* **The real-kernel matrix runs on FreeBSD 15 and 14.** The script
  (`tests/realworld/kernel-matrix.sh`, renamed from `debian-loop.sh`)
  now runs on FreeBSD with the base system's OpenZFS and md devices for
  loop devices: B9's GPT from `gpart`, F7's failing range a `gnop` that
  refuses every read between two clean ones joined by `gconcat`, the
  read-once check from `truss`, A3 as `nobody` through `chroot -u`.
  `realworld.yml` runs it in FreeBSD 15.1 and 14.5 VMs beside Ubuntu
  and Debian 12, on demand. All four pass (REALWORLD-TESTS, Results);
  on FreeBSD 15.1 (OpenZFS 2.4.2) every one of the 35 scenarios
  applies, C12 included: `list` refuses a kernel-expanded raidz with
  exit 3 naming `raidz_expansion`.
* **Ubuntu 26.04 and Debian 13 on the matrix, beside 24.04 and 12.**
  The Linux jobs of `realworld.yml` ran only on the releases they were
  written on in September; they are matrices now — the `ubuntu-26.04`
  and `ubuntu-24.04` runners' own kernels, and Debian 13 and 12 VMs,
  the cloud image checked against Debian's `SHA512SUMS`. On Ubuntu
  26.04 (OpenZFS 2.4.1, kernel 7.0) and Debian 13 (zfs-dkms 2.3.9,
  kernel 6.12) all 35 scenarios apply and pass, C12 included — the
  first Linux kernels on the matrix with `raidz_expansion`. The old
  releases stay: 12's 2.1 is the oldest ZFS on the matrix and found
  both of D2's defects. The workflow takes an `only` input naming
  which environments to run.
* **E3 on the rescue medium itself: mfsBSD.** `tests/realworld/mfsbsd.sh`
  runs on mfsBSD — FreeBSD booted from an ISO into RAM, `/bin/sh` and
  the base system alone — where its kernel makes a mirror pool on two
  raw disks and fills a volume, and the static `zvolrescue` built on
  FreeBSD 15, copied in over ssh, scans both disks, lists the volume
  and dumps it to the kernel's hash; the disks are checked unchanged
  and the pool importable afterwards, and `zvolreport` runs over the
  evidence. The `mfsbsd` job of `realworld.yml` boots
  `mfsbsd-14.2-RELEASE-amd64.iso`, checked against its published
  SHA2-256, under QEMU/KVM for it. The first run passed
  (REALWORLD-TESTS, Results): the 15.1-built static binary runs on the
  14.2 rescue image. The README and the release notes said "mfsBSD 15
  included" of that binary; no mfsBSD 15 exists, and they now say what
  was checked, and that 14.x stays build-from-source (SPEC N-06a).
* **Gang headers the size of a sector: `com.klarasystems:dynamic_gang_header`
  (OpenZFS 2.4) is read.** The feature lets a gang header fill the
  smallest allocation its top-level vdev makes — 4 KiB on an `ashift=12`
  mirror or raidz, a data row on a dRAID — instead of one 512-byte
  sector, and it goes active on the first gang write that needed more
  than three children; a fragmented pool on 2.4 (Ubuntu 26.04, FreeBSD
  15.1) carries it. v0.9.8 did not know it and refused such a pool
  whole, every `dump` exit 3 — which is how the first golden image,
  built with ganging forced, came out: 33 of 41 damage runs "refused".
  The reader sizes the header as `zio_gang_tree_assemble` does, the
  least of the copies' minimum allocations, parses as many child
  pointers as fit before the checksum tail, and — since a pool keeps the
  512-byte headers it wrote before the feature went active, and the
  golden image had hundreds of those and not one larger — tries the
  old size when the vdev's does not verify, as `zio_checksum_error`
  does. Fixtures write both kinds; four tests read them on a mirror and
  a degraded raidz2 and see the same bytes refused cleanly when the
  labels do not claim the feature. The feature joins the implemented
  list. `kernel-matrix.sh` C13 fills a mirror with ganging forced on a
  2.4 kernel, sees the feature go active and the dump match.
* **The golden image is built in CI, and the whole damage matrix runs
  over it (G1–G3).** The `golden` job of `realworld.yml` builds the
  image of SPEC §9.1 with `tests/golden/build-image.sh` on the
  `ubuntu-26.04` runner's OpenZFS 2.4.1 — one pool with mirror, raidz2
  and dRAID1 top-level vdevs, 11 volumes over every checksum and
  compression, a clone, raw-key and passphrase encryption, snapshots, a
  rename, a destroy, 5015 TXGs — reads every volume of it intact to
  the kernel's hash, then runs the 41 manifests of
  `zvolrescue-testdata` over it with every expectation enforced: a run
  outside its expected category fails the job, where the ztest images
  could only be counted. 35 pass, 6 n/a (structure-targeted damage is
  not placed on a dRAID top, whose permutation the harness does not
  map; one case asks for a third leaf of a two-way mirror), 0 defects,
  inputs unchanged (REALWORLD-TESTS, Results). The members (zstd, with
  `SHA256SUMS`), the oracle, `IMAGE.md` and the report are uploaded as
  the artifact `golden-image-v1`, for publication as `image-v1` in
  `zvolrescue-testdata`. Its first build is how `dynamic_gang_header`
  (above) was found.
* **The matrix on a machine of your own, over ssh.**
  `realworld-ssh.yml` runs `kernel-matrix.sh` — or `mfsbsd.sh`, on a
  rescue system — on a machine the runners cannot stand in for: a
  distribution with no image here, an OpenZFS built from git, a box
  with disks. It builds the static binaries for what the machine turns
  out to be (Linux x86_64 or aarch64, FreeBSD amd64), copies them and
  the script over, has the script run there as root and brings the
  record back, as the VM jobs do. The machine is described by one
  GitHub Environment's secrets alone — host, user, a key or a password,
  the pinned host key, and an `ssh_config` for a bastion (`ProxyJump`
  through a server or an OpenWrt router), with a Tailscale tailnet or
  a self-hosted runner as the way into a network nothing else reaches.
  On the machine the key runs `tests/realworld/ssh-gate.sh` as a forced
  command: five requests (probe, put, run, record, clean) and no shell,
  root for the run through one sudoers line that allows the gate
  alone. REALWORLD-TESTS, "Running the matrix on your own machine over
  ssh".

### Fixed

* **`dump` passes over a TXG at which a destroyed volume's dnodes are
  gone, not only its object set.** v0.9.8 made the search pass over a
  TXG whose object set block no longer reads, but checked that block
  alone. The blocks a destroy frees are reused in no particular order,
  and on Debian 12's OpenZFS 2.1.11 and FreeBSD 15's 2.4.2 the block of
  the volume's dnodes went first: the object set block still read, the
  search stopped there, and the run then failed opening the volume
  with `every copy failed its checksum` (exit 3) while an older TXG
  held it whole. Found by the matrix's D2 on both kernels; reproduced
  with a fixture. The search now checks what `dump` opens before the
  first data block — the object set and, for a volume, its data object
  and size — and passes over a TXG where any of it does not read. The
  messages say `unreadable` and `does not read there` without naming
  the object set, since that is no longer the only thing that can be
  gone.
* **A1 and G5 of the real-kernel matrix compared nothing.** The
  script recorded its loop devices inside a command substitution, so
  the list the before/after edge hashes walk was empty and both passed
  without comparing a byte — in the 2026-09-23 rows too. The list is a
  file now, and the 2026-10-07 runs compare every device's ends.
* **C4 measured nothing on a ZFS-backed work directory.** `du` counts
  a file's blocks only once a TXG has written them (1024 bytes for a
  1 GiB image with 64 MiB of data on FreeBSD 15); C4 now sums the
  image's data extents with `SEEK_DATA`/`SEEK_HOLE`.
* **The golden matrix could not fail its job, and judged a multi-top
  image by the wrong geometry.** Harness defects found by the first
  kernel-built image, none of them in the tool. The job stayed green
  with 33 of 41 runs outside their category — the matrix's exit code
  was lost to `tee`; the job now asserts that no run landed outside
  its expected category and none changed its inputs. A manifest's
  expectation on an image with several top-level vdevs came from the
  manifest's own geometry list rather than from the geometry of the
  members it damaged (`by_group_kind` is read for the kinds the damage
  touches; a bare leaf index resolves on the widest top). A refusal
  was accepted where the honest answer is a partial image — exit 4
  with the lost blocks zeroed and counted — which is a category of its
  own now, `partial`, accepted wherever `refused` is. The encrypted
  volumes' key formats come from `zfs get`: the `zfs list` the builder
  captured was not recursive, so every encrypted volume had run
  without its key. The builder writes its layout with `zdb-layout.py`
  in the schema the matrix reads, and a refused run's record says per
  volume why (`refused_detail`).

## v0.9.8 — 2026-09-27

**The packaged release.**
The tool has now been run on real kernels: the matrix's script passes
every applicable scenario on Ubuntu 24.04's in-tree OpenZFS and on
Debian 12's `zfs-dkms`, on pools the kernel made, every oracle from
OpenZFS — and those runs found what fixtures had not: a member
detached while it was out of the machine listed beside the survivor,
and `dump` stopping at a TXG whose object set a later write had
reused instead of taking an older one. Both are fixed below. The
FreeBSD release binary is static now, like the Linux ones, and the
one built on 15 runs on 14. And the packaging `1.0.0` was waiting for
is here: manual pages for every program, a FreeBSD port, a `.deb` and
an AUR PKGBUILD, each built and installed in CI on every push.

### Added
* **Manual pages, and packages that install them: a FreeBSD port, a
  `.deb`, an AUR PKGBUILD (REALWORLD-TESTS E4).** `man/zvolrescue.1`,
  `zvoltimeline.1`, `zvolreport.1`, `zvolcarve.1` and `zvolfiles.1` in
  mdoc, each kept true to its program by `tests/man-check.sh`, which
  reads `--help` of every subcommand and refuses a page missing an
  option, carrying another version, or failing `mandoc`. Under
  `packaging/`: `deb/build.sh` makes `zvolrescue_<version>_<arch>.deb`
  of the five static binaries and the pages with `dpkg-deb` alone, and
  every release now ships one for amd64 and arm64, covered by
  `SHA256SUMS`; `freebsd/sysutils/zvolrescue` is a port (`USES=cargo`,
  its crate list generated from `Cargo.lock`, its `distinfo` written by
  a script that hashes the tarball and every crate the way `make
  makesum` does); `aur/` holds the PKGBUILD and `.SRCINFO`, with a
  script that points them at a new tag. CI builds and installs all
  three on every push — the port on FreeBSD 15 through the ports
  framework, the `.deb` with `dpkg`, the PKGBUILD with `makepkg` in an
  Arch container — and each install runs every program and finds every
  page. Submission to the ports tree and to the AUR is still to do.

### Fixed
* **A member detached while it was out of the machine is set aside,
  not listed beside the survivor.** `zpool detach` erases the labels
  of the device it detaches — but only of a device that is there. A
  disk pulled from a mirror before the detach keeps its labels: the
  same top-level guid (a detach hands the mirror's guid to the
  survivor), an older txg, a leaf the survivor's configuration no
  longer names. The assembler treated the two labels as the same
  top-level vdev, took the newer tree, and then listed the old disk
  under `devices` as though it belonged, with nothing in `stale` to
  say otherwise. Found on a kernel-made pool in the first real-kernel
  run of the matrix (REALWORLD-TESTS B8, Ubuntu 24.04 and Debian 12);
  reproduced with a fixture, and such a label is now stale with the
  reason: it names a leaf the top-level vdev's newest configuration no
  longer has — detached or replaced.
* **`dump` passes over a TXG that names the dataset but has lost its
  object set, and takes an older one.** After a `zfs destroy` the pool
  goes on writing, and the freed object set block is among the first
  to be reused; the uberblock ring may then name the dataset at a TXG
  whose object set is gone while an older one still leads to it whole.
  `dump` stopped at the first TXG that named the dataset and reported
  `every copy failed its checksum` (exit 3) without looking further.
  Found in the Debian 12 run of the matrix (REALWORLD-TESTS D2, OpenZFS
  2.1.11); reproduced with a fixture. Now such a TXG is said on stderr,
  listed under `unreadable_at` in the record, and the search goes on to
  the next older verified TXG; readable at none, the run says at which
  TXG the dataset was named and why it does not read there. `--txg`
  still means that TXG and no other.
* **The FreeBSD release binary is static, as the README always said
  it was.** Up to v0.9.7 the `amd64-freebsd` files were linked against
  FreeBSD 15's base `libc.so.7`, `libthr.so.3` and `libgcc_s.so.1` —
  fine on any 15.x system and on mfsBSD 15, which carry them, but not
  the "static binaries with no runtime dependencies" the README
  promised, and `file` said so. The release workflow now builds the
  FreeBSD binaries with `crt-static`, and both it and the publish step
  refuse a file that `file` does not call statically linked, on every
  platform. The FreeBSD 15 CI job builds the same way on every push
  and runs that binary on its real devices, so a crate that will not
  link statically is caught there, not at release time. A static
  build still carries the system-call ABI of the branch it was built
  on: on 14.x, build from source as before. For a commit between
  releases, or for a tag whose release still carries the dynamic file,
  `.github/workflows/freebsd-static.yml` builds the five programs the
  same way on demand and uploads them with their `SHA256SUMS`.

### Documented
* **The first real-kernel runs of the matrix, and what they taught the
  script.** `.github/workflows/realworld.yml` runs
  `tests/realworld/debian-loop.sh` on demand in two environments:
  the Ubuntu runner's in-tree OpenZFS, and a Debian 12 cloud image
  under QEMU/KVM with `zfs-dkms` built against Debian's kernel. The
  first runs found the script's expectations wrong in four places and
  the tool's in one (above): `zpool create` on a bare loop device
  labels it but the partition node it then waits for never appears on
  either kernel, so B9 writes the GPT itself; Debian 12 carries
  OpenZFS 2.1.11, which has no `blake3`, so a property value this ZFS
  lacks is noted rather than fatal; without a key `dump` refuses an
  encrypted volume up front (exit 1, naming the suite) instead of
  writing zeros, which is the better behaviour and what C7 now says;
  and `zfs get -s local` reports `volsize` as local though the kernel
  keeps it in the volume's own object, not the property ZAP, which
  C11 now allows for alongside `volblocksize`. B4's corruption is
  aimed at the volume's own blocks through their DVA, since 1 MiB at a
  round offset landed in free space on OpenZFS 2.1. D1 accepts a
  partial image when the export's own TXGs reused a block of the
  volume destroyed just before it — compared byte for byte against a
  copy taken before the destroy — and D2 the clean exit 3 the `dump`
  fix above gives. With that, both environments pass every applicable
  scenario (34 of the matrix; C12 needs OpenZFS 2.3), and the two rows
  are in the Results table of REALWORLD-TESTS. The row the script
  prints now names where the module came from (`zfs-dkms` or the
  in-tree module) and the module's version where it differs from
  userland's.
* **The FreeBSD static binary built on 15 runs on 14 (REALWORLD-TESTS
  E3).** A CI job takes the `crt-static` binary the FreeBSD 15 job
  built, with the mirror fixture and the hash of the volume it read,
  and runs version, scan and dump on FreeBSD 14.5-RELEASE: all pass,
  the hash matches. The matrix row says so, with the caveat that this
  is a full 14 VM and not mfsBSD itself.

## v0.9.7 — 2026-09-23

**The interruptible release.**
A run can now be stopped and taken up where it stopped, in every tool
that runs long: SPEC §7 had promised exit 6 for an interrupted run
since 0.1 and nothing produced it — a SIGINT killed the run, and
`--resume` had whatever the checkpoint five seconds earlier had said.
`zvolrescue dump`, `zvolcarve dump` and `zvolcarve scan` end at the
next block or chunk with their state written; `zvolfiles extract` at
the next entry with the manifest saying what was written; `zvolcarve
dump` gains the `--resume` its spec had promised, on the very state
file `zvolrescue dump` writes. And the first real-kernel environment
of the matrix is scripted: Debian with `zfs-dkms` and loop devices,
every oracle from OpenZFS alone, ready to run on a VM — which is the
step 1.0.0 waits on.

### Added
* **The real-world matrix on Debian with `zfs-dkms` and loop devices,
  scripted (`tests/realworld/debian-loop.sh`).** The cheapest
  environment with a real kernel ZFS, and the first one REALWORLD-TESTS
  should see run: pools the kernel makes on loop devices, which the
  tool treats as the block devices they are (N-10). The script builds
  every layout of B, every property of C, every recovery of D, the
  `dm-error` member of F7 and the read-only checks of A, takes every
  oracle from OpenZFS alone (`sha256sum` of the zvol before export,
  `zdb -d`, `zdb -lu`, `zfs get -s local`), and prints the row for the
  Results table. `raidz_expansion` (C12) needs OpenZFS 2.3 and is
  skipped on 2.2; dRAID is skipped where `zpool` builds none. Found
  while writing it: `dump` had no SIGINT handler (the next entry). The
  matrix has a section describing what every scenario becomes on loop
  devices and what a loop device cannot give (E1/E2, F1–F6, F8–F10
  stay for a machine with drives).
* **A SIGINT ends `dump` where `--resume` can take it up (F-32).** The
  signal used to kill the run: exit 130, the image cut wherever the
  kernel happened to be, and `--resume` starting from whatever the
  checkpoint five seconds earlier had said — or from nothing, when the
  run was younger than that. Now SIGINT and SIGTERM set a flag the
  extraction reads before every block: the run ends at that block
  boundary, writes its state naming the block it was about to read,
  reports `interrupted_at` in the output and the evidence record, and
  exits 6 as SPEC §7 has said since 0.1; a bulk `-r` run stops there
  instead of starting the next volume. A second signal is the default
  action again, for a run that does not come round to the flag. The
  five-second checkpoint stays, for a kill no handler sees. The flag
  lives in `zvol-common` on the `signal-hook` crate (no `unsafe` of
  ours; the workspace still forbids it); `extract_from` takes it as an
  optional `AtomicBool`. Unit-tested in `zfs-read`, and CI sends a
  real SIGINT to a 512 MiB dump once 128 MiB are on disk, then resumes
  it to the same hash.
* **The companions stop the same way.** `zvolcarve dump` gains the
  `--resume` COMPANIONS §3.2 had promised, on the very state file
  `zvolrescue dump` writes — the mechanics moved into
  `zvol_common::resume`, so there is one extraction pipeline and not
  two that agree by luck — and a SIGINT ends it at the next block with
  the state written, exit 6. `zvolcarve scan` stops at the next chunk:
  the state file says where each member got to, members not reached
  keep what an earlier run reached, and `--resume` goes on from there
  (C-08 covered the candidate cap; now it covers the operator too).
  `zvolfiles extract` stops at the next entry, or the next block of
  the file being written: that file is recorded as failed with how
  much of it was written, the manifest says `interrupted`, exit 6, and
  `--path` asks for the rest (Z-11). CI interrupts a real carve scan
  and a real carve dump and resumes both.

### Documented
* **The open questions of §12 are closed (D-9…D-11).** What the
  repository already did is now a decision with its reasons: Linux CI
  from phase 0 with FreeBSD beside it and both shipped (D-9);
  `raidz_expansion` deferred past 1.0.0, a pool with it active refused
  with the reason, because a reflowed layout returns wrong bytes with
  checksums that do not object and no such pool has been measured
  (D-10); the library crates internal and unpublished until 1.0.0,
  every crate marked `publish = false` so that no stray `cargo
  publish` can decide it first (D-11). With D-8 that leaves §12 with
  nothing open, which was one of the three conditions §10 sets for
  1.0.0.

### Fixed
* **The fixtures' dnode and objset blocks carry the object counts ZFS
  keeps in `fill`.** v0.9.6 made the dense volume's indirect pointers
  count the blocks beneath them; the level-0 blocks of dnode arrays
  and every objset's root pointer still said `fill = 1`. ZFS writes
  the number of allocated dnodes in a dnode block, a multi-slot dnode
  counted once, and the sum of those under an objset's meta dnode —
  which is what `zdb -d` prints as the object count. The fixture now
  writes both, through two allocator calls that count what they
  store, and a test reads the sample pool's MOS and the volume's
  objset back and compares each pointer's `fill` with the dnodes it
  finds in the block. This tool never reads `fill`; the cross-check
  with `zdb` does.
* **A device that refuses a read while the members are being bound
  stops the run there too (SPEC F-33, N-10).** After every member's
  labels are read, `open_members` still reads through the pool — a
  removed vdev's mapping, a layout searched for, a leaf bound by
  reading — past its own check for a stop. A refusal there was
  recorded and swallowed, and the run went on into the command with a
  stopped ledger, to end wherever it ended. Now a stop recorded by
  those reads ends the open the way one during the labels does, and
  the command's end of run reports it. `zvolcarve dump` refusing to
  write over evidence goes through that end of run as well, like its
  other early returns.

## v0.9.6 — 2026-09-22

**The review release.**
Everything since v0.9.0 read again, with tests for what the reading
found. Two defects, neither of which had shipped a wrong byte but both
of which broke the medium policy's promise: a device that refused a
read could still be reached by any reader that went around the pool
reader, and a refusal on the way to the dataset came back as exit 3
with no incident on record when the run was a single volume. Both are
closed, in the io layer and at the end of every run, and pinned on a
real block device in CI. The fixtures stripe gang blocks and remapped
blocks onto raidz now, the dense fixture's indirect pointers count
what is beneath them, and the fuzzer starts from the inputs that once
crashed it.

### Changed
* **A device that refused a read is closed for the rest of the run, in
  the io layer (SPEC N-10).** The medium policy stopped the run at the
  first refusal, and the pool reader refused every later read — but
  only the pool reader. The io layer recorded the incident and went on
  answering reads of the same device, so anything that read a member
  without going through the pool reader (the label reads of a scan,
  the zero-point search, carving) could still reach a disk that had
  just refused, and a unit test pinned that a second read after the
  stop goes through. Now the ledger knows which path the stopping
  incident was on, and every source that is a device answers every
  later read of that path with that incident before touching it —
  memory hits included, so nothing masks a caller still trying. Other
  devices and every image go on being read: the run is over, but the
  report still wants their labels. `--device-may-fail` is unchanged in
  spirit: a skipped refusal closes nothing, the flag exists so that the
  device's other addresses are still read, and the incident that stops
  the run closes it like any stop. Four tests, each failing without
  the gate: the second read after a stop is refused and the device not
  touched; the same path through another handle is closed while
  another device and an image on the same ledger read on; with
  `--device-may-fail` the device stays open until the limit and is
  closed by it; and a real `FileSource` that is a device refuses
  before the read it would otherwise answer.

### Fixed
* **Every run ends the same way, whichever way it failed (SPEC F-33,
  N-10).** The fix below closed the early returns of `dump` and `list`;
  a review of the line found the same door open elsewhere. `zvolfiles
  list`, `objects` and `extract` returned a bare 3 when the MOS or the
  dataset walk failed, with no incident on stderr and no record. And
  when a device refused a *label* read, so that the members never
  opened, every tool printed the incident and exited 7 but wrote no
  evidence record at all. Now the ledger is made once per run, on the
  pool spec, before anything is opened, and one `end_run` closes every
  run — the report of the incidents, the stop as the exit code, the
  record with them — including the runs that failed while opening,
  choosing a pool or a transaction group, or before writing a byte:
  `dump`, `list`, `zvoltimeline`, the three `zvolfiles` commands and
  the four `zvolcarve` commands all go through it. A run that produced
  nothing records that it produced nothing. Checked: in `cargo test`,
  a `dump` of a dataset that does not exist and a `list` at a
  transaction group nobody has both end with their record; in CI on a
  real block device, `zvolfiles list` and `zvoltimeline` on a member
  whose label 0 refuses exit 7 with one incident on stderr and the
  record saying so, and a `scan` of that member reports it refused,
  with the incident, and opens no further member after the stop.
* **A device's refusal on the way to the dataset is exit 7 and an
  incident on record, on a single volume too (SPEC F-33, N-10).** The
  medium policy of v0.9.1 reported a refused read after the run: every
  incident on stderr, the stop as the exit code, both in the evidence
  record. A single-volume `dump` and a `list` never got there when the
  refusal landed on a metadata read — the MOS objset, the dataset tree,
  the volume's dnode: "cannot read the pool" returned early with exit
  3, no `MEDIUM INCIDENT` line, and no evidence record at all, while
  the ledger held the incident and nobody read it. A bulk `-r` run
  reached the report, so the one-volume case was strictly worse. Now
  every early failure ends the way every run ends. Checked in CI on a
  real block device: the eight sectors of the MOS objset mapped to
  device-mapper's error target, `dump` and `list` both exit 7 with the
  incident on stderr and in the record — the block's address taken
  from the reader's own trace, so the test follows the fixture.
* **The dense fixture's indirect pointers count the blocks beneath
  them.** Every pointer the fixture wrote carried `fill = 1`, the
  indirect ones included; ZFS keeps the number of non-hole level-0
  blocks under an indirect pointer there. This tool never reads `fill`,
  so nothing it does changed, but `zdb` reads it and a fixture that
  lies to the cross-check is worse than none. A test builds 2048
  blocks under two levels and checks every pointer at every level.

### Added
* **The direct readers, tested against a closed device.** The io-layer
  gate (above) was shown with `strace` in CI; now a unit test builds a
  member whose first sector refuses, runs the label scan on it as a
  device, and asks what a scan asks next — the partition table, the
  GEOM sector, the anchor search with leave — and finds every one
  refused with the incident and the device read exactly once. And a
  gang header's `asize` is asserted on a mirror and on raidz2, where
  nothing in the read path would notice a wrong one.
* **The four inputs the fuzzer crashed on, committed as seeds.**
  v0.9.0's fuzz commit fixed four panics and kept the crashing inputs
  only under `fuzz/artifacts`, which is ignored; CI had to rediscover
  them inside its thirty seconds. They are under `fuzz/seeds` now,
  named for what they broke — the indirect mapping's address
  arithmetic, a GPT entry's LBA arithmetic twice, a microzap shorter
  than its header — beside the deterministic unit tests that already
  guard each fix.
* **A healthy device asked for its zero point is refused the search,
  with exit 5 — pinned (SPEC N-10).** The labels verify, the pool is
  reported, and `--zero-point` still gets `zero point: not searched`,
  `surface_scan_refused` in the JSON and exit 5: the operator asked
  for a surface search and did not get one, and a script must be told.
  That was the behaviour; the only test covered a device whose labels
  do not verify. Now the CI device job runs it on a real block device
  with verified labels and shows through `strace` that the refusal
  came before any read past the four labels.
* **Smaller guards from the same review.** A read that only partly
  overlaps a remembered window is never served from it, asserted
  rather than assumed; a symlink to a device — `/dev/mapper/NAME`,
  `/dev/disk/by-id/…`, the names an operator types — is refused a
  surface scan like the device itself, by `scan` and by `zvolcarve`;
  and `scan --retries` is refused like `dump --retries`.
* **Gang blocks and remapped blocks on a degraded raidz, tested.** The
  defect v0.9.5 caught before its tag lived on the unverified read
  path — the one a gang header, a block remapped by a vdev removal and
  `read_dva` go through — and it survived every test because the gang
  and removed-vdev fixtures were mirror-only. Now the fixture stripes a
  gang header and a removed vdev's copied blocks onto a raidz layout
  the way ZFS lays them out, and four tests read them back on a 4-wide
  raidz2 with each member missing in turn and with two gone: the gang
  block comes back whole and verified in seven configurations, the
  remapped volume in six, three members gone is a clean error, and a
  silently corrupted column under a gang header is a clean gang error
  while the same damage to a parity column of a healthy row is never
  read — the two halves of the lazy-parity rule, pinned.

## v0.9.5 — 2026-09-20

**The measured release.**
The 512 MiB memory bound and the throughput target had been asserted
and never measured, and zstd was decoded by a pure-Rust crate on the
strength of an assumption. Now every push builds dense 512 MiB volumes,
extracts them and prints the rate and the peak resident set; runs the
reader's own zstd decoder against libzstd on the same blocks; and dumps
one volume twice to check the bytes and the documents come back
identical. The first measurement found its own defect: raidz2 read an
uncompressed volume at a third of the mirror's rate, because every
stripe fetched its parity before anything said it was needed. A healthy
stripe now reads its data columns alone — and a review of the whole
range before the tag caught what that change had broken on the other
read path, a degraded raidz behind a gang or remapped pointer, which is
fixed here and never shipped. Deduplicated volumes are in the
fixtures.

### Changed
* **A healthy raidz stripe is read from its data columns alone.** The
  first measurements (below) showed an uncompressed volume on raidz2
  extracted at a third of the mirror's rate. Two causes, both in the
  striped read: every row fetched its parity columns before anyone
  knew whether they were needed, and the stripe was assembled one byte
  at a time through an iterator. Now the data columns are read first;
  the parity is fetched only for a row that lost a column or, after
  the checksum fails, for the combinatorial reconstruction — as
  OpenZFS reads a healthy stripe, and as a device asks (SPEC N-10):
  half the reads. Both read paths do it — the verified one and the
  unverified one behind `read_dva`, gang headers and remapped blocks —
  and each fetches the parity of a row that lost a column before it
  reconstructs. The assembly copies whole columns. Measured on the same
  volume: about 290 MB/s on raidz2 against about 310 on the mirror,
  from 130; on a quiet machine raidz2 now extracts at the mirror's
  rate, uncompressed, lz4 and gzip alike. Two tests: one counts the
  reads of an extract on a four-wide raidz2 and finds none of the
  parity columns among them; the other reads a pointer through the
  unverified path with each one of the four members missing in turn,
  and checks the reconstructed bytes against the pointer's checksum.

### Added
* **The zstd decoder, measured against libzstd (SPEC §12 Q3, D-8).**
  `tests/zstd-bench.sh` cuts a fixture volume's bytes into 128 KiB
  blocks, compresses them with the `zstd` command, gives each the
  framing OpenZFS gives a zstd block and decodes the lot through the
  reader's own decoder (`zstd-bench`, an example of `zfs-ondisk`),
  every block checked against its original; libzstd's built-in
  benchmark runs on the same bytes. It runs on every push and prints
  one table. Measured: about 400 MB/s for `ruzstd` on one thread
  against about 1 GB/s for libzstd on the fixture text at level 3 —
  more than the media this tool reads deliver, so `ruzstd` stays and
  the question is closed as D-8.
* **A deduplicated volume in the fixtures (SPEC F-28).** `mkfixture …
  dedup` builds the sample pool with `tank/vm/disk0` deduplicated: its
  data pointers carry the dedup bit and sha256 checksums, and
  `dedup=sha256,verify` is set among its properties. There is no
  deduplication table on the pool and none is looked for — a dedup
  pointer is a pointer — so `list --properties` names the property
  and `dump` gives the plain volume's image, byte for byte. Both are
  tests now, in the library and on the command line.
* **Memory and throughput, measured on every push (SPEC N-03, N-08,
  N-05).** Until now the 512 MiB bound and the throughput target were
  asserted and never measured. `mkfixture bench` and `bench-raidz2`
  build a dense volume — every block present under a real indirect
  tree, 128 KiB blocks, of any size, with compression off, lz4 or gzip
  (the fixture gained a compressing `put`) — and print the SHA-256 the
  extracted image must have. `tests/bench.sh` extracts six such volumes
  of 512 MiB and reports, per run, the extraction rate, the rate of a
  plain copy of as many bytes through the same page cache, their ratio,
  and the peak resident set, which `dump` now reports itself
  (`peak_rss_kib`, from `/proc/self/status` on Linux). It fails on a
  wrong hash, on a resident set over 512 MiB, or on a rate under a
  floor; the N-08 ratios are to a disk's read rate and wait for the
  disks of REALWORLD-TESTS E1 and E2, which now say so. Measured here:
  peak resident set about 70 MiB on every volume, and the reader alone
  — output to tmpfs, so the disk is out of it — about 460 MB/s on one
  thread, mirror or single member alike. Reproducibility (N-05) is
  checked the same way: the same volume dumped, scanned and listed
  twice gives identical images and identical documents once `seconds`
  and `peak_rss_kib`, the two fields meant to vary, are set aside.

## v0.9.1 — 2026-09-18

**This tool reads healthy media.**
A data-recovery practitioner read v0.9.0 and saw the danger in it: a
sector a live disk refused was read again in pieces, then by sector,
then again with `--retries`, and a surface scan read a device end to
end. That is what a failing disk survives least. Physical and logical
recovery are separate trades: a disk with defects is imaged first, by a
tool that knows the kind of defect and when to stop, and this tool
works on the image and its map. So now: on a device the first refused
read stops the run with exit 7 and the incident, nothing is read twice
anywhere, surface scans refuse a block device, and `--retries` is gone.
Checked on real block devices in CI — device-mapper's error target on
Linux, `gnop` on FreeBSD — with `strace` proving no address read twice.

### Changed
* **This tool reads healthy media (SPEC N-10, F-33 rewritten).** A
  data-recovery practitioner's reading of v0.9.0: re-reading a sector a
  live disk refused — in pieces, then sector by sector, then again with
  `--retries` — is what a failing disk survives least, and a surface
  scan of one is worse. Physical and logical recovery are separate
  trades: a disk with defects is imaged first, by a tool that knows the
  kind of defect and when to stop, and the metadata is parsed from the
  image. So: on a **device**, the first read it refuses stops the run
  with a new exit code `7`. The incident — device, byte offset and LBA,
  length, `errno`, time, and which volume and block — is on stderr, in
  the JSON (`stopped_by_medium`) and in the evidence record
  (`incidents`), and the message says what to do next: image the disk
  with a map and continue on the image with `--map` and `--resume`.
  Nothing is read twice: no retry, no pieces, no sectors, and not the
  other side of a mirror either — the operator is told first and
  decides. `--retries` is gone. `--device-may-fail` is the one way past
  the first incident: the refused range is skipped once — the mirror
  heals it if it can, else zeros with the incident as the reason — and
  the run stops anyway after eight. On an **image with its map** (F-72)
  nothing changes: the map refuses ranges before they are read, and a
  bad sector still costs only its sector. Checked in CI on a real block
  device: a mirror member on a loop device with eight sectors mapped to
  device-mapper's `error` target stops the run with exit 7 and the LBA;
  with `--device-may-fail` the mirror heals the block and `strace` shows
  no address on the device read twice; on FreeBSD, `gnop -e 5` makes
  the first label read the incident.

* **No address on a device is read twice, anywhere (SPEC N-10).** The
  metadata walk used to come back to the same MOS blocks over and over
  — one block nineteen times in a small dump — and a scan read each
  label twice, then its first and last sectors again for the partition
  table and the GEOM check. The reader now keeps the metadata blocks it
  has read (bounded: small blocks only, dropped whole past 64 MiB), each
  label is read once, and a source answers any read that lies inside a
  recent read from memory. A scan of a device is four reads, one per
  label; a dump of a two-block volume off a mirror member is sixteen,
  none overlapping.

* **Surface scans refuse a block device (SPEC N-10).** The search for
  uberblock anchors when a member's labels are gone (F-61), the root
  search when no uberblock survives (F-64), pointer self-consistency
  (F-63) and carving (`zvolcarve scan`) answer a block device with exit
  `5` and the reason, unless `--surface-scan-on-device` is given. `scan`
  reports it as `zero point: not searched` (JSON `surface_scan_refused`)
  and exits 5 too. Image the disk, and search the image.

## v0.9.0 — 2026-09-18

**Checked, fuzzed, interpreted, signed.**
The audit release, the first of the three tags between v0.8.5 and 1.0.0
(SPEC §10). Nothing the tool reads or writes changes; what changes is
what is known about it on every push. The dependency graph is held to a
licence list and a ban list, and every binary's import table is read
and found to ask for no socket, no exec and no dlopen. Every parser is
fuzzed, and the four panics the fuzzer found on its first run are fixed.
The unit tests of the on-disk parsers run under Miri. And the release
files are signed, keylessly, by the workflow that built them.

### Added
* **What the dependency graph carries, and what the binaries ask their
  platform for, checked on every push (SPEC §8.3 (3), N-07).** The tool
  reads evidence and writes images; it has no business on a network and
  never runs another program. The source said so, and nothing checked
  it. Now `deny.toml` holds the rule for the graph: every licence in the
  tree is a permissive one on the list — the CDDL of the Edon-R port is
  allowed on the `edonr` crate alone, where OpenZFS's files are kept
  apart — no advisory stands against a crate, and the crates that exist
  to open a socket, run a program or load code are named and banned, so
  a dependency that grows one is stopped on the branch it arrives on.
  And every binary the workspace builds — `zvolrescue` and the four
  companions — has a test that reads its ELF symbol tables and fails on
  any of `socket`, `connect`, `execve`, `fork`, `posix_spawn`, `dlopen`
  and their kin, whether imported from the C library on a dynamic build
  or linked in on a static one. The reader is checked against a program
  that does connect and does run a program, so a clean result is known
  to mean something. A source grep for `process::Command` and
  `std::net` runs beside it. Today's binaries import none of it.

* **The parsers are fuzzed on every push (SPEC §9).** Everything in
  `zfs-ondisk` that reads bytes off a disk is now a `cargo fuzz` target
  — a packed nvlist and the label configuration read out of it, a block
  pointer and a gang header, a dnode and an objset header, the three ZAP
  forms, an uberblock slot and a `vdev_phys`, every bonus buffer (space
  map, indirect mapping, DSL directory and dataset, bpobj, deadlist,
  znode, system-attribute header), every decompressor, and a GPT, an
  MBR and a GEOM sector — in both byte orders where the structure has
  one. Each starts from a well-formed seed built with the crate's own
  encoders and read back through the parser before it is committed
  (`fuzz/seeds`, from the example `fuzz-seeds`), and CI runs every
  target for a bounded time under the address sanitizer on a nightly
  toolchain, failing on a panic, an abort or an input that runs past
  the time limit and keeping that input as an artifact. The workspace
  itself stays on stable; the fuzz crate is outside it.

  The first run found four ways to make a parser panic, all on input no
  pool writes and every one of them a crash on a damaged disk: an
  indirect-mapping entry whose destination offset sat at the top of the
  address space overflowed the addition in `remap`, and the sum of
  entry sizes could overflow too; a GPT slot whose LBAs did not fit the
  byte address space overflowed the multiplication, and one spanning
  the whole space overflowed its length by one; and a block whose first
  eight bytes said "microzap" and which ended before its header chunk
  did was sliced past its end. Each now answers as damage — unmapped,
  a skipped slot, a truncated block — with a unit test beside it.

* **Release files are signed (SPEC N-07).** Nobody holds a signing key:
  the release workflow signs `SHA256SUMS` — which covers every binary —
  with a short-lived certificate that Sigstore's Fulcio issues to that
  workflow run against GitHub's OIDC token, and ships the signature,
  the certificate and the transparency-log entry as one bundle beside
  it, `SHA256SUMS.sigstore.json`. The certificate names this
  repository's release workflow and the tag it ran for, and that is
  what `cosign verify-blob` checks; the release notes carry the exact
  line. The workflow verifies its own signature before publishing, so
  a release whose signature does not verify is not published. Each
  binary also gets a GitHub build-provenance attestation — the commit,
  the workflow and the runner that built it — for `gh attestation
  verify`. Nothing changes for `sha256sum -c`.

* **Miri on the on-disk parsers' unit tests, every push (SPEC §9).**
  The workspace forbids unsafe code, so what the interpreter catches is
  in the dependencies the parsers lean on and in the standard library's
  contract as the tests use it: an uninitialised read, an aliasing
  violation, an out-of-bounds access the native build happened to
  survive. The 125 tests of `zfs-ondisk` that run there pass, in five
  and a half minutes on a laptop core. A handful that
  loop over megabytes of pure arithmetic — noise fed to the carver and
  the filesystem signatures, the space-map replay, every RAIDZ loss
  pattern, the dRAID permutation maps, a 1 MiB fletcher — run a tenth of
  their volume there, and the `vdev_phys` round trip, three SHA-256
  passes over 112 KiB that took six minutes interpreted, is skipped
  there; each says so beside its loop, and every one runs in full on
  the native build.

## v0.8.5 — 2026-09-17

**What the disk never gave, and what the disk still says.**
An image's ddrescue map is honoured: sectors the imager could not read
are refused by name, not read as data, and a bad sector on any member
costs its sector rather than its block. A disk's own names — a GPT
label, a `gptid`, a `glabel` — tie a member whose labels are gone to the
leaf its siblings describe, and a member with no anchor at all is found
at the base their `asize` bounds. Three-way mirrors and pools of several
mirrors are fixtures now, and ashift 9 and 13 are cross-checked against
`zdb`.

### Added
* **The imager's map (SPEC F-72), and retries per sector (F-33).** An
  image of a failing disk is made with GNU `ddrescue`, and the mapfile
  beside it is the only record of which bytes the disk actually gave.
  Where it could not read, the image holds zeros that look like data,
  and a block crossing them failed its checksum with nothing to say
  why. `--map MEMBER=MAPFILE` reads the map — its own format, comments
  and status line and hex positions — and every unfinished range is
  refused before it is read, the way a disk refuses a bad sector, so
  the block takes the F-33 path: kept as far as the imager read it,
  zeros for the rest, and the reason names the imager. `scan` reports
  the map per device: bytes never read, by status, and which of the
  four labels the unread ranges touch. The mapfile is hashed into the
  evidence record as an input. And `--retries N` (default 1) reads a
  refused sector that many more times before giving it up, for the
  marginal sector on a live disk that gives on the third try — an
  image file pays nothing for it. Prompted by a Habr write-up of a
  NAND recovery that read every failing page up to 128 times: the
  lesson for a tool that starts from images is that the image's own
  record of what was never read has to be honoured.

* **A member with no anchor at all is found at the base its siblings
  bound (SPEC F-62, the other half).** F-62 could bind a label-less
  member to a leaf by reading through it, but only at a base something
  on the member had confirmed: a surviving uberblock ring, or a
  partition table. Every label gone — rings included — and the member
  somewhere inside a larger image with no table left, and the binding
  tried base 0, read garbage and said nothing reads through it.

  The siblings' labels say how big a leaf of that top is (`asize`, plus
  the labels at both ends), which bounds where its vdev can begin. The
  trial now tries 0 and every 1 MiB multiple that leaves room for such
  a leaf — the first and last 512 of them on a disk large enough to
  have more, since a member is at the front of its disk or its tail is
  at the end — and the base that walks is the one the member is read
  at. Confirmed by the checksums the walk verifies, never assumed, and
  said out loud: `read as leaf … with its vdev at byte N`. The fixture
  can now write a real `asize` for it.

* **Fixtures for a three-way mirror and for a pool of two mirrors.**
  Both shapes were read before — a mirror is any number of sides, and
  a pool is any number of top-level vdevs — but only `ztest` ever
  produced them, by chance: a side attached during its run, a vdev
  added. Now `mkfixture mirror3` builds the widened mirror and
  `mkfixture striped` a pool whose MOS is on `mirror-0` and whose
  volume's data is on `mirror-1`, three leaves wide, so that a read
  has to cross tops to finish. Every push checks: any one side of the
  three-way mirror is a whole copy; the damage-matrix shape (one side's
  labels gone, another absent, the third describing the pool) binds the
  bare side by reading (F-62) and the volume comes out; the two-mirror
  pool reads with one side of each; and with every member of `mirror-1`
  gone the MOS still lists the volume while its blocks are refused by
  the name of the top nothing describes — zeros with the reason, exit 4
  — because a member's label describes only its own top-level vdev,
  which is how ZFS labels work and what makes that top unrecoverable
  without `--hints`.

* **A bad sector costs its sector, not its block (SPEC F-33).** A disk
  with one unreadable sector refuses the whole 8 KiB read that touches
  it, and with no other copy `dump` wrote 8 KiB of zeros — 7.5 KiB of
  which the disk would have given. The real-world matrix had carried
  "read per sector on EIO — to implement" since it was written.

  A read a member refuses is now read again in 4 KiB pieces and, inside
  a piece that still fails, sector by sector; what comes back is kept
  and only the refused sectors are zeros. Each zeroed sector is its own
  range in `bad`, `blocks_salvaged` counts the blocks it happened to,
  and the exit code is 4 as for any image with zeros in it. What was
  kept is unverified — the checksum covers the whole block and part of
  it is gone — and the range's reason says so, because a forensic
  report that called those bytes verified would be lying.

  Only what can be kept in part is: an uncompressed, unencrypted block
  on a disk or mirror. A compressed block cannot be decompressed in
  part, ciphertext cannot be decrypted in part, and under raidz or
  dRAID a partial column is reconstructed rather than kept, so those
  are zeroed whole as before, with the reason naming which. A mirror
  still heals from its other side first, and nothing is salvaged that
  could be read whole; a read that fails once and then gives every
  sector counts only if its checksum then agrees. Tested against a
  source that refuses reads touching given ranges the way a disk with
  bad sectors does; the read error a mirror reports also stopped
  saying "no present member" about a member that is present and
  failing.

* **The names a disk gives itself tie a bare member to its leaf (SPEC
  F-71).** On FreeBSD a member is usually handed to ZFS as
  `/dev/gpt/NAME`, `/dev/gptid/…` or `/dev/label/NAME`, and the pool's
  labels record that string as the member's `path`. `scan` already read
  the GPT partition name and did nothing with it; the partition's own
  GUID and `glabel`'s metadata were not read at all. Now every device
  lists the names its disk carries — GPT name and GUID, and any GEOM
  class in the last sector of the device or of a partition — and where
  a pool has a vacant leaf whose recorded `path` is one of those names,
  the scan says which device that is and spells out the
  `--assume-member` that binds it. The binding is still confirmed by
  reading, exactly as F-62 does: the name says what the disk was
  called, not what is on it. A name that merely contains a pool's name
  (`tank-spare` beside `tank`) is a hint and binds nothing.

  Two more things fall out of reading the GEOM sector. The metadata
  records the size of the provider it sits on, and ZFS was given one
  sector less than that and placed its rear labels against *that* end —
  so a member whose size the sector carries across a 256 KiB boundary
  now shows all four labels instead of three. And a `geli` provider is named as
  encrypted rather than reported as a disk with no ZFS on it.

  Checked on FreeBSD 15 in CI with the real tools: `gpart add -l` and
  `glabel label` on `md` devices, the GUID read back equal to what
  `gpart list` prints, and the volume out of the labelled member equal
  to the volume out of the plain one.

* **The ends of the ashift range, against `zdb`.** The fixtures were
  already built at ashift 9 and 13 as well as 12 (CI step "Every
  ashift"), but the cross-check against OpenZFS userland ran every
  geometry at 12. Two more `ztest` pools — raidz2 at ashift 13 and a
  mirror at 9 — now go through the same thirteen steps as the others,
  so the stride that decides whether a RAIDZ column read lands on the
  right sector is compared against `zdb` at both ends and not only at
  the middle. The real-world matrix rows say 9, 12 and 13 accordingly.

## v0.8.0 — 2026-09-16

**A vdev that is gone, a dataset's own settings, and what a hash is for.**
A pool a top-level vdev was removed from now reads, through the mapping
the removal left in the MOS, and a feature this build cannot account for
stops the read by name instead of letting it guess. `list --properties`
shows what a dataset was written with, user properties included. `dump
--hash md5,sha1` takes the legacy digests in the same pass as SHA-256
and `zvolreport verify` checks every digest a record carries back.
`zvolcarve zeropoint` and `zvolcarve roots` give two more ways into a
pool nothing points into. And an image `dump` had to fill with zeros is
exit 4, not a success.

### Added
* **`dump --hash md5,sha1`: the legacy digests, taken in the same pass
  (SPEC F-53).** An extracted image usually leaves for somewhere else,
  and what is waiting there may be an acquisition log, a
  case-management system or a hashset that only speaks MD5 or SHA-1.
  Taking one afterwards costs another full read of a multi-terabyte
  image, so the moment to take it is while the bytes are going past —
  which is what the requirement said and what half of it had been doing
  for SHA-256 alone.

  Neither is offered as a check on whether the image is *right*. Both
  have practical collision attacks, which matters when someone may have
  chosen the bytes and does not matter for lining an image up against a
  record written before this tool touched it. That is what they are
  for, and the module says so where someone might otherwise reach for
  one as a verifier.

  What was taken goes into the evidence record, into the report, and
  into `zvolreport verify`, which now checks **every** digest a record
  carries rather than only its SHA-256 — one result per digest, with
  the file read once for all of them. A hash that is written down and
  never checked back is decoration.

  `zvolcarve dump` takes the same flag: it writes images too.

  Checked against the tools a forensic toolchain would actually use:
  `sha256sum`, `sha1sum` and `md5sum` agree with all three on a real
  32 MiB sparse image, the published RFC 1321 and FIPS 180 vectors are
  unit tests, and a resumed extraction feeds the prefix into each
  digest so that stopping and continuing comes to what one pass would
  have. One byte changed in a finished image, and all three say so.

* **`list --properties`: what a dataset has set, user properties
  included (SPEC F-14).** The properties ZAP was parsed as far as its
  object number and never read. It holds what an operator holding a
  dead pool most wants next after the dataset list: what `compression`
  and `checksum` this volume was written with, what `recordsize` it
  used, and whatever the shop's own bookkeeping put in a user property.

  **Only what was set here is on disk.** A property nobody set is
  inherited from an ancestor or is the pool's default, and neither is
  written down anywhere — so this reports what the dataset holds and
  says so, rather than computing an effective value out of a table of
  defaults that no disk would confirm. The ancestors are in the same
  listing, which is where an inherited value comes from.

  **A number keeps its number unless the build can show its working.**
  `checksum` and `dedup` carry the same `zio_checksum` enumeration a
  block pointer carries, which this tool already decodes on every block
  it reads and the cross-check compares against `zdb`. `compression`
  carries a `zio_compress` code in its low seven bits with a `zstd`
  level above them — and that split was measured, not remembered:
  across the five pools the cross-check builds and two more with vdevs
  removed, nineteen distinct values appear, and every one either fits
  in seven bits (on, lzjb, zle, lz4) or has exactly `16` — zstd — in
  them with 1..=19 or 100..=120 above. Nothing else produced a high
  part at all. Everything else — `copies`, `recordsize`, every on/off
  flag — prints the number the pool holds, because a name this build
  cannot evidence would be worse than the number.

  Checked against `zdb` on a real `ztest` pool: twenty properties over
  eight datasets, name for name and value for value, with an empty
  `diff`. In CI a fixture volume carries two of ZFS's own properties
  and a user property — which forces a fatzap, since a microzap entry
  is one 64-bit integer and cannot hold a string at all — and the
  listing is compared in both text and JSON. Asking is what separates
  "none set" from "not asked": without the flag no properties are read
  at all, and with it a dataset that set none shows an empty list.

* **A pool a top-level vdev was removed from now reads (SPEC F-69).**
  `zpool remove` does not free what was on a vdev: it copies those
  blocks onto the vdevs that remain and leaves in its place an
  `indirect` vdev holding nothing but a record of where each range of
  its old address space went. The block pointers are never rewritten —
  that would mean walking every pointer in the pool — so they go on
  naming a vdev that no longer exists, and every one of them was
  refused: `DVA names unknown top-level vdev 3`. It came up three times
  in one afternoon on `ztest` images that happened to have had a vdev
  removed during the run, which is what put it at the top of the list.

  That mapping is now read and the addresses translated. A range the
  removal copied in pieces is several entries and is joined back
  together; a piece that landed on a vdev itself removed later is
  followed through that one too, which real pools do — `ztest` produced
  one with three removed vdevs where one maps onto another. Where the
  destination is a mirror, each of its sides is still offered as a
  separate copy, so redundancy survives the translation.

  **The mapping comes from the pool's own account of itself, not from
  the labels.** No label describes a removed vdev: removing it is what
  took its members away. What does describe it is the configuration
  object in the MOS — and reading it there rather than anywhere else is
  also what keeps an older transaction group honest. Asked for a txg
  from before the removal, the configuration of *that* txg has no
  indirect vdev in it, and nothing is translated, because at that point
  nothing had been.

  `scan` asks rather than guesses. A removed vdev is still counted in
  `vdev_children` and still has no member to find, so from the labels
  alone it is a missing vdev — and a first version of this said exactly
  that, calling a pool with every live member present "NOT readable" in
  the summary line and `readable: false` in the JSON a script keys on.
  Now `scan` asks the pool's configuration object which undescribed
  vdevs were removed, only when there is one to ask about and
  `device_removal` is active (a healthy pool never opens its MOS for
  this), and reports them as removed with the pool readable. When the
  MOS cannot be reached it says so and leaves them missing, which they
  may well be. The same answer reaches `--assume-member`, which no
  longer counts a vdev that is gone on purpose against the leaf being
  bound.

  `com.delphix:device_removal` moves to the features this build honours
  and `com.delphix:obsolete_counts` deliberately does not. The counts
  are bookkeeping over the same mapping, and a pointer that still names
  the removed vdev is live whatever they say — but no pool measured
  against this build has had that feature active, and F-70's rule is
  that nothing is honoured here on reasoning alone.

  Checked against `zdb` on two real `ztest` pools with vdevs removed
  mid-run, one with three and one with four: the mapping objects match
  entry for entry and byte for byte, and every object comes out — 343
  of 343 and 279 of 279, with nothing refused. In CI a fixture whose
  volume is addressed entirely on a removed vdev extracts to the same
  sha256 as the same volume on a pool that never had one, and the same
  blocks are refused by name when the mapping is not loaded, so the
  test is of the translation and not of the fixture.

* **A feature this build cannot account for now stops the read (SPEC
  F-70).** The last way left for this tool to be confidently wrong, and
  the only one no checksum catches.

  A label lists under `features_for_read` the read-incompatible features
  that are *active* — the pool itself saying what a reader must
  understand. That list was parsed, printed behind `-v`, and then
  ignored. So a pool using a feature this build has never implemented
  was read as though it were not using it. For most features that is
  merely incomplete. For `raidz_expansion` it is silently wrong: the
  group was widened and its rows reflowed, so the original geometry
  reads *other* blocks, and their checksums agree with themselves.
  Nothing in the tool objected, and nothing could have.

  Every run that reads blocks now checks that list and refuses the pool
  when anything on it is unaccounted for, naming each one and saying
  whether it is known-and-unimplemented — with what goes wrong — or
  simply unknown to this build. `scan` reports the same thing and never
  refuses: surveying a disk is its job, and it says so unprompted rather
  than behind `-v`. `--ignore-unknown-features` reads anyway and states
  what that costs.

  The list of features this build honours is deliberately evidenced
  rather than asserted: each entry is either carried by the pools the
  cross-check compares against `zdb` block for block, or implemented by
  a named module of this workspace. A name misspelled in it costs a
  refusal on a pool that could have been read — recoverable, and the
  operator is told how. A name wrongly added would cost a silent wrong
  answer, which is the thing being fixed.

* **`zvolcarve zeropoint`: where the vdev begins, from the pointers
  alone (SPEC F-63, COMPANIONS C-21).** The last row of the bare-device
  case, and the one the spec had left optional. Every other route to the
  base needs something that survived — a label, a partition table, a
  sibling's configuration, an uberblock, or the operator's own knowledge
  of the layout. This is the case where none of that is left.

  What is still there is that ZFS describes its own blocks. A pointer
  gives a position, a size and a checksum, and the position is relative
  to the vdev's allocatable space — so the pointer is a test of any
  candidate base: assume `B`, read at `B + 4 MiB + offset`, see whether
  the bytes hash to what the pointer said. Candidates step by the
  alignment the pointers themselves imply, since every allocation is a
  multiple of `1 << ashift` and so every offset is too. The salted
  algorithms are left out of the probes on purpose: their salt lives in
  the MOS, which cannot be read until the base is known, so using one
  would be circular.

  **The spec's claim about this was too strong and is corrected with
  it.** It said a wrong base passes no check. A wrong base can pass a
  few: shifting it lines a pointer up with a *different* block of
  identical content, and a sparse member is mostly zeros — the fixture
  used here has 17,379 identical blocks in it. So the answer is reported
  as agreements out of probes read rather than as a yes or a no. On a
  `ztest` pool with all four labels gone and the member 2 MiB into a
  larger image, the true base agreed with 46 of 64 probes and each of
  the five other candidates with exactly 1, which is a distinction an
  operator can act on and a boolean would have thrown away.

* **A file's project id is reported where the dataset keeps one
  (COMPANIONS Z-10).** `ZPL_PROJID` is the last of the feature-flag
  attributes Z-10 named, and the only one still missing. `zvolfiles`
  now carries it into the listing and the manifest. Absent and zero are
  kept apart and always will be: a dataset made before the
  `project_quota` feature has no such attribute at all, while one made
  after it puts every file in project 0 unless told otherwise, so
  printing the first as zero would invent a project nobody set. The
  field is simply not there when there is nothing to say.

  The fixture's attribute numbers, while this was being added, stopped
  claiming to be OpenZFS's. They never were checked against a header,
  and they do not need to be: an attribute's number is whatever that
  dataset's registry ZAP says it is, and this reader resolves every
  attribute through that registry by name, which is how ZFS itself
  works. The comment now says that instead of asserting something
  nobody had verified.

* **`zvolcarve roots`: the MOS when no uberblock survives (SPEC F-64,
  COMPANIONS C-20).** Every other way into a pool starts at an
  uberblock — it carries the root pointer, the root pointer names the
  MOS, and the MOS names everything else. With all four label rings
  gone there is no root pointer anywhere, and until now that was the end
  of the road: `list` exits 3 and says no verified uberblock matches.
  `roots` scans raw space for the MOS's own `objset_phys_t`, in plain
  blocks and inside compressed ones alike.

  Finding a header is cheap; believing one is not. So every header found
  is *used*: the DSL is walked from it, and what ranks a candidate is
  how much of the pool came out, with the birth of its pointers to
  separate the ones that walked equally well. A header that yields
  nothing is still reported, with the reason it gave — "found but
  unreadable" and "not found" are different answers to an operator. The
  ranked list goes to `roots.json` in the workspace.

  The test is specific enough to be cheap: an objset header begins with
  its meta-dnode, so the first 512 bytes must parse as a dnode of type
  `DMU_OT_DNODE` before anything after them is read, and only
  `DMU_OST_META` is collected — a filesystem's or a volume's objset is
  reached *through* the MOS, so one found loose says nothing about where
  the root is. Checked in CI against a fixture whose every uberblock
  ring has been zeroed, with the ordinary path required to fail first so
  the case cannot pass for the wrong reason; and against a real
  `ztest` pool, where it walks out twelve datasets with no uberblock
  involved at any point.

  Reading a block the header points at still needs a layout, because a
  block pointer addresses a DVA and only the layout says where a DVA is.
  Where the labels are gone too, that comes from `--hints` (F-65), which
  `roots` takes like every other command; without it the header is
  reported with its position and birth and the reason it could not be
  followed.

### Fixed
* **`dump` exited 0 on an image it had just filled with zeros.** When a
  block could not be read, the run wrote zeros in its place, printed a
  warning, listed the range and recorded it in the evidence log — and
  then exited `0`. A caller that reads `dump || handle_failure`, which
  is how this tool gets used in a script, was told the volume had been
  recovered.

  `zvolcarve dump` had answered `4` in the same situation all along,
  saying "either way the image is not the whole volume: say so with the
  code, not only in the report". Two tools disagreeing about the same
  fact is one of them being wrong, and the spec was on the wrong side:
  it reserved `4` for `--strict`. Both now exit `4` whenever blocks were
  written as zeros, `--strict` or not, and the spec says so. `--strict`
  is unchanged: it still aborts at the first unreadable block.

  Nothing that could read the volume changes. A mirror that heals from
  its other side, a raidz2 missing two members, a corrupted member
  rebuilt from parity — all still exit `0`, because nothing was zeroed;
  checked on the fixtures CI uses. The damage matrix learned the code
  too, so an incomplete image is named rather than reported as an
  unexplained exit.

* **The real-world test matrix said three implemented things were
  pending (docs/REALWORLD-TESTS).** It is the checklist someone works
  through before trusting this tool on a customer's disks, and it told
  them that whole-disk GPT vdevs *needed* F-06, that `skein` and `edonr`
  were *pending* F-21, and that an encrypted volume was *phase 3* and
  exited 64 without a key. All three landed months ago — the same
  document's own Results table records the runs that proved it, a few
  screens further down — and a tester reading the criteria column would
  have skipped those rows or recorded a false expectation. Nothing
  returns exit 64 any more: the constant survives only so that a future
  unimplemented command can use it.

  The two markers that are still true stay: packaging, and reading per
  sector on EIO, which is genuinely not implemented.

  Four scenarios added for what has landed since the matrix was written:
  a pool a vdev was removed from (F-69, which `ztest` reaches only by
  chance and a real kernel does on demand), `list --properties` against
  `zfs get -s local` (F-14), a pool carrying a feature this build does
  not implement (F-70), and `dump --hash md5,sha1` against `md5sum` and
  `sha1sum` (F-53).

* **The damage matrix called a dataset lost to damage a tool defect.**
  `data-zeros-two-members-same-range` zeros every written byte on two
  leaves of a mirror. On a `ztest` pool that came out three leaves wide,
  enough survived to list thirteen datasets and refuse the blocks naming
  the fourteenth — which is exactly right — and the harness recorded it
  as breakage, because it compared the list against `zdb` on the
  *undamaged* pool and any difference was a defect.

  The oracle knows every dataset the pool had *before* the damage. Damage
  that takes every copy of the blocks naming one takes the dataset with
  them, and the tool not listing it is the same refusal seen one level
  up — the walk says so in the line above. This is the mistake the
  `CLEAN_REASONS` list exists to stop, one level higher, and it is fixed
  the same way: the dataset list is judged after the blocks, and a
  missing dataset is a refusal when the walk refused and a defect when it
  did not. A dataset the tool *invented*, or one whose creation TXG it
  read differently from `zdb`, stays a defect however much else was
  refused: those come from bytes it did read and got wrong.

  Nothing in the tool changed. The same pool and the same damage judge
  the same at the commit before this run's three features as at its head,
  and the verdict turns on how wide `ztest` happened to build the mirror
  — which is what that job's own preamble says it must never enforce.

  The decision is now a table with a doctest beside it, run in CI, since
  the case that matters most needs a mirror wider than two leaves to
  reach and no run can be relied on to produce one.

## v0.7.5 — 2026-09-13

**What it cannot read, it no longer guesses at.** Extended attributes
that lived in a spill block were lost without a word; the second slot of
a large dnode could be read as an object that was never there; the
manifest wrote text and hex into one field and could not say which; and
`--assume-member` reported nothing missing when a whole top-level vdev
was. Every one of those was a plausible answer. Each is now either read
properly or refused by name. FreeBSD 15.x becomes the first-class
target, and the damage matrix runs on every push instead of when someone
remembers it.

### Changed
* **FreeBSD 15.x is the first-class target; 14.x is best-effort; 13.x is
  dropped.** CI's blocking FreeBSD job now builds and tests on the
  newest 15.x, and a second job does the same on 14.x without being
  allowed to hold anything up — `stable/14` is supported upstream until
  November 2028, so a break there should be visible, not fatal. 13.x
  left support in April 2026. Both jobs ask for `15` and `14` rather
  than a point release, so a new one does not need this repository
  edited; a branch the runner does not ship fails the job instead of
  quietly falling back.
* **The published FreeBSD binary is a 15.x binary.** FreeBSD keeps its
  ABI within a major branch and changes it between majors, so one file
  cannot be both. It is built on 15.x and the release notes say so; on
  14.x the build from source is `pkg install rust && cargo build
  --release`, and the suite passes there. CI had been pinned to 14.2,
  which has been out of support for some time.
* **An extended attribute's value in `manifest.json` is now `value` or
  `value_hex`, never one under the other's name (COMPANIONS Z-04).**
  The manifest wrote a value as text when it was text and as hex when
  it was not, in the same field and with nothing to say which — so
  `deadbeef` in the record was a four-byte value and an eight-character
  value at once, and a recovery reading it back could not tell. A value
  that is text is now in `value` and one that is not is in `value_hex`,
  exactly one of the two present. A reader that asks for `value` and
  finds nothing is missing something loudly, which is the outcome to
  prefer over being handed hex it takes for text. `bytes` is unchanged
  and still the length on disk. Names have no such pair: an attribute
  name that is not UTF-8 loses its exact bytes in the nvlist long
  before the manifest, and nothing here can recover them.

### Added
* **`zvolfiles` reads the attributes that did not fit the bonus buffer
  (COMPANIONS Z-10).** A system-attribute layout too large for a dnode's
  bonus is split by OpenZFS: what fits stays there and the rest goes to
  the spill block, under a header and a layout of its own. Until now
  only the bonus half was read, and the half in the spill block was lost
  without a word — an extended attribute of any size is the usual thing
  to go there, so a file with attributes came out looking like a file
  with none. Both halves are now placed and merged. A spill block that
  cannot be read, or that is not a system-attribute buffer, is an error
  naming the object, because the bonus half on its own looks like a
  complete answer and is not one.
* **A dnode that owns more than one slot is walked as one object
  (COMPANIONS Z-10).** `large_dnode` dnodes were already parsed across
  the slots they own; what was missing was a way to enumerate an array
  containing them without reading a bonus buffer as the next object's
  header. `DnodeArray::next_object` steps by what the dnode owns. The
  fixture now carries both cases — a file whose attribute spilled and a
  file two slots wide — and CI asserts both come out of `zvolfiles`
  whole, through the binary and into the manifest.
* **A device is not an image, and the record now says which (SPEC
  F-68).** Every run records, per input, whether it was a regular file
  or a device, and says once when any input is a device — not because
  anything here writes to one, but because the next tool the operator
  reaches for does. `zvolreport` carries it into the report and warns
  there too, so a reader can tell whether a recovery was done against
  copies or against the disks themselves. On FreeBSD a raw disk is a
  character device and counts the same. Checked in CI against a real
  read-only loop device, not only against a fixture.

### Documented
* **SPEC §4.1: what the operator has to do, which the tool cannot do for
  them.** Being read-only by construction is worth little on its own,
  because the next tool reached for — `zpool import -F`, a filesystem
  repair — does write. So the spec now carries the procedure: stop
  writes to the originals first, image them and work from the copies,
  and where there is no room to image, put a write shim underneath.
  FreeBSD 14's `gunion(8)` is written up with the part that bites —
  uncommitted changes are discarded when the union is destroyed, so
  `commit` comes before `destroy` — with the device-mapper `snapshot`
  target named as the Linux equivalent. Uberblocks, the vdev
  configuration and metadata integrity fail independently and are
  checked separately. Experiments belong in a throwaway machine with the
  copies attached, not near the originals. F-68 asks the tool to say
  whether each input is a device or an image, and to record it; it is
  implemented in this same release, above.
* **`ashift` is a test axis, and now a covered one (SPEC §9).** It sets
  the stride of every DVA offset and of the RAIDZ column layout, so an
  error there is the difference between reading the right sector and a
  neighbour's — and every fixture in CI was built at 12. CI now builds
  the mirror and raidz2 fixtures at 9 and 13 as well, requires the label
  to report the `ashift` the pool was made with (an image that came out
  right while the number was read wrong would mean the number is not
  being used), and extracts from a raidz2 at 9 with two of four members
  absent, where the column stride has to be right for parity to
  reconstruct anything. All five produce the image the walked extraction
  pins.

### Fixed
* **The CHANGELOG had two `## Unreleased` sections, and the release
  notes would have carried only the first.** The release workflow takes
  the open section by reading from its heading to the next `## ` — so a
  second heading of the same name does not add to the notes, it cuts
  them short, and four entries under the second one would have gone
  into a release describing changes it does not mention. Merged into
  one. CI now refuses any repeated `## ` heading in either CHANGELOG,
  and checks that the two languages have the same number of sections,
  so one cannot file something the other does not.
* **The damage matrix runs on every push (SPEC §9).** It found two real
  defects in the tool in one afternoon and then only ran when someone
  remembered to run it. A subset now sits in CI: one geometry, ten
  manifests — one per damage class, plus the cases that caught those
  defects — built and judged in about five minutes. The full matrix over
  three geometries stays a manual run.

  It asserts what is true whatever shape the pool came out: that the tool
  never failed in a way the harness cannot account for, and never wrote
  to the evidence it was reading. It does *not* judge the redundancy
  verdicts, because it builds its own pool and a freshly built `ztest`
  pool is a different experiment every time — ztest attaches and detaches
  devices as it runs, so a two-way mirror comes out two, three or four
  leaves wide; it removes vdevs, leaving an `indirect` top whose blocks
  no member describes; and it makes datasets with `checksum=off`. Three
  identical commits got three different answers out of the same manifest
  before this was understood, and all three were the tool behaving
  correctly. Those verdicts belong to the full matrix, which runs against
  the published image whose layout is recorded beside it.
  `tests/golden/build-ztest-image.sh` takes `POOLS` so the build can be
  one geometry instead of three.

  Two things the first version of this job got wrong are fixed with it.
  `run-matrix.py` exits non-zero on a defect, and under `bash -e` that
  killed the step before anything printed *which* case defected or why —
  a check that fails without saying why is the one thing this job exists
  to prevent; its exit is now captured and judged after the report has
  had its say, and the report is uploaded whatever the verdict. And a
  failed decompression is no longer called a tool defect when the block
  had `checksum=off`: that classification rested on "reached only after a
  checksum agreed", which is not true when ZFS was told not to keep one.
  Damage there is undetectable by construction and failing to decompress
  is the only signal there can be.

* **`normalization` is applied when matching a path (COMPANIONS
  Z-09).** A dataset created with `normalization=formD` matches a name
  however it was spelled, so a file stored composed is found by its
  decomposed spelling and the other way round — the case a macOS client
  and a Linux one create between them. It is the *last* thing tried: the
  bytes first, then case folding where `casesensitivity` says so, then
  this, each only when the one before found nothing. That order is the
  point. Folding and normalizing read a name as text and compare it with
  this build's Unicode tables, while ZFS matched with its own, frozen
  long ago; ahead of an exact match that disagreement could pick the
  wrong file, behind one the worst it can do is leave a file unfound,
  which is what happened before.

  The property is a bit set and is read by its bits, with a value whose
  bits name no form treated as no normalization rather than guessed at.
  Nothing here has seen one on a real pool — `ztest` makes no such
  dataset — so the decoding is pinned against the constants in
  `u8_textprep.h` and says so. The fixture for it is a second one,
  because a real dataset cannot be both: `normalization` requires
  `utf8only`, and `utf8only` forbids the `café.txt` the first fixture
  holds as Latin-1.

* **A closed pipe was still a failure where the report is written into
  a sink.** The panic hook added in v0.7.1 covers `println!`, which is
  how four of the five programs write. `zvoltimeline` builds its report
  into an explicit writer, so a closed pipe arrived as an `Err` and came
  out as `zvoltimeline: writing the report: Broken pipe (os error 32)`
  with exit 1 — the same lie in a different shape. It ends quietly with
  0 now, like the others.

  Two things about how this was found are worth keeping. CI's check
  piped into `head -2`, which is a race: when the tool finished writing
  before `head` left, no `EPIPE` happened and the case proved nothing.
  It now also uses a reader that leaves at once, which makes the failure
  certain rather than occasional. And the one earlier red run whose
  cause was never established was this: the check was written so that a
  failure killed the step before it could say what failed, which is
  fixed too.

* **`--assume-member` said nothing was missing when a whole top-level
  vdev was.** A leaf slot exists to be filled because some present
  member's configuration names it; a top-level vdev that nothing present
  describes has no slots at all, so a member cannot be asserted into one
  — its geometry is unknown and there is nothing to check the assertion
  against. Refusing is right; "no scanned pool is missing a member" was
  not, and the labels contradict it, since they carry `vdev_children`.
  The refusal now names the vdev and points at what does help: a member
  of it whose labels survive, or `--hints` (SPEC F-65). It also exits 2
  rather than 1 — the command line was well formed and the operator's
  assertion was sound; what is short is the evidence. `scan` already
  printed the unaccounted vdev on its own line, and still does.

  Found by the damage matrix in
  [zvolrescue-testdata](https://github.com/click0/zvolrescue-testdata),
  which had no other way to say what was wrong with that case.

## v0.7.1 — 2026-09-11

**A closed pipe is not a failure.** One fix, found by running the
binaries a release actually hands out rather than the ones in `target/`.

### Fixed
* A closed pipe stopped being a crash. `zvolcarve list DIR | head -4`
  closes the pipe while the tool is still writing, and Rust turns the
  `EPIPE` into a panic: a backtrace on stderr and exit 101, for an
  operator who did nothing wrong — quitting `less` half way down a
  candidate list did the same. A write that fails for that one reason
  now ends the run with 0 and says nothing, in all five programs. Every
  other panic still reaches stderr with its message; the check that
  tells them apart is on the errno rather than on the words beside it,
  which belong to whatever locale is set. Found by downloading the
  v0.7.0 build and running it, which nothing in CI had done.

## v0.7.0 — 2026-09-11

**Everything the companion spec asked for.** Every requirement
COMPANIONS marks as worth having is implemented, and the numbers to
check them by are in CI. Nothing in the companion tables is left
outstanding but two rows marked *could*.

### Added

* **`zvolcarve` asks the allocator (COMPANIONS C-06).** Every metaslab's
  space map is replayed into a set of ranges, and each block a candidate
  claims is asked about: the space is either still given out or
  released. Neither is a verdict on the data — the checksum is, and
  ranking already reads every block — so it does not move a candidate's
  score. What it adds is the difference between *rewritten* and *freed
  but not yet rewritten*: data that verifies today and may not tomorrow.
  The answer lags, because the pool keeps recent allocations in log
  space maps not yet flushed into the metaslabs, and the report says so.
* **`zvolcarve` reads what a volume holds, and takes its size from it
  (SPEC F-43, COMPANIONS C-12).** A carved dnode says how many blocks an
  object has, which is not how large the volume was made — a volume
  whose tail was never written has fewer. What is inside it usually does
  say: nearly every filesystem writes a superblock near the front
  carrying the size it was made for. ext2/3/4, swap, XFS, btrfs, NTFS
  and FAT32 give a size; UFS2, LUKS, a GPT and a nested ZFS label are
  recognised without one, because a guess with no number is honest and
  an invented number is not. `dump` prefers `--size`, then the size the
  contents state, then what the dnode implies, and says which it used.
* **`zvolfiles` gives a file back the name it had (COMPANIONS Z-09).**
  A dataset with `utf8only=off` may hold a name that is not UTF-8 — on
  Linux a file name is any byte string without `/` or NUL — and decoding
  one into replacement characters silently renames the file, which a
  forensic extraction must not do. The bytes are now carried from the
  directory ZAP through the walk to the output, a path is matched on the
  bytes, and `--path` takes the operating system's own argument rather
  than text. What is printed stays text, with `path_hex` alongside it
  wherever printing lost something. The fixture holds `café.txt` as a
  Latin-1 machine wrote it, and CI checks it comes out under those bytes
  and is not found under the text it prints as.
* **A report can be signed, and checked without this tool (COMPANIONS
  R-07).** `zvolreport build --sign KEY` signs the exact bytes of
  `report.json` with Ed25519 and leaves the raw 64 bytes beside it;
  `zvolreport verify --key KEY.pub` checks them, and `zvolreport keygen`
  writes a pair. The keys are the form OpenSSL writes and reads —
  unencrypted PKCS#8 and SubjectPublicKeyInfo, PEM or bare DER — so a
  third party with no copy of `zvolrescue` can check a report with
  `openssl pkeyutl -verify -pubin -inkey key.pub -rawin -in report.json
  -sigfile report.json.sig`. CI checks both directions against OpenSSL.
  The signature is checked before the document is parsed, because an
  edited report often stops being JSON and "not a report" is a poor way
  to say "this was changed"; a wrong key, an edited value, an appended
  byte and a missing signature each exit 4.
* **`zvolcarve` tries four compressions, not one (COMPANIONS C-10).**
  Metadata is stored compressed, and a pool made before the
  `lz4_compress` feature stores it in lzjb — so a scan that tries lz4
  and nothing else finds no dnodes on such a pool at all, which looks
  exactly like a member that never held any. `scan` now tries lz4, lzjb,
  gzip and zstd by default; `--compressed` takes a subset, or `none` for
  the plaintext pass alone, and refuses an unrecognised name with exit 1
  rather than quietly dropping it. Each codec is asked first whether the
  bytes could be its own, so only lzjb — which has no header — pays a
  full decompression attempt at every offset.
* `zvoltimeline --pending` now also reads what each deadlist's own
  objects come to, and says whether that agrees with the running total
  the deadlist keeps. The pool maintains the two independently, so a
  disagreement is this reader's fault rather than the pool's.
* **`zvolfiles` reads extended attributes and keeps hard links
  (COMPANIONS Z-04, Z-07, Z-09).** Attributes are read from both places
  they live — packed into the system attributes as an nvlist
  (`xattr=sa`) and in an object's own hidden directory (`xattr=on`) —
  and recorded in `manifest.json` with their values rather than applied,
  because setting one needs the platform's own call and this workspace
  links no system libraries. An object met under a second name is
  written as a hard link to the first rather than copied, so the
  extracted tree keeps the shape it had. A path is matched exactly
  first, and case-folded only where the dataset's `casesensitivity` says
  names are matched that way.

* **`zvoltimeline --pending` (COMPANIONS T-07, SPEC F-15).** How much
  space ZFS has finished with but has not freed, per transaction group:
  the pool's `free_bpobj` and every dataset's deadlist, read from their
  bonus buffers so the answer costs no walk. While a block is still
  accounted for there it has not been reallocated — the difference
  between a destroyed dataset that can still be recovered and one that
  cannot. Cross-checked against `zdb`'s own bpobj accounting on every
  `ztest` pool in CI.

### Fixed

* A deadlist's total now follows the block-pointer objects filed under
  its own. `bpo_bytes` covers only the pointers an object holds itself;
  one that has swallowed another — which is how deadlists are merged —
  keeps that other's space in its own header, so stopping at the parent
  undercounts. Caught by the check above on the first `ztest` pool that
  produced the case, and pinned by a fixture that fails without it.
* A deadlist named by more than one dataset is counted once. Nothing in
  CI had produced that case; the check above is what would have caught
  it.
* A dnode with no block pointers but a bonus buffer is recognised as one.
  Requiring at least one block made every DSL dataset and directory
  invisible to a carve — objects that own no data and say everything in
  their bonus — which is exactly the metadata that can name a candidate.

## v0.6.0 — 2026-09-10

**A carve that can name what it found.**

### Added
* **A carved candidate can be named (COMPANIONS C-11).** A dnode found
  by scanning raw space carries no name: names live in the DSL directory
  chain in the MOS, which is what a carve cannot reach. So the scan now
  keeps every dataset dnode it meets, whatever the profile asked for,
  and a candidate is reported with the GUID and creation transaction
  group of the dataset whose objset still points at it — enough to match
  against a `zvoltimeline` line.
* **`zvolcarve scan --sample N` (C-19).** With no idea what to ask for,
  ask the disk: the first N hits are reported as histograms of object
  type, block size, tree depth and birth transaction group, so a profile
  is picked from what is there rather than from memory.
* Releases now carry `zvoltimeline`, `zvolreport`, `zvolcarve` and
  `zvolfiles` for the same three platforms as `zvolrescue`.

## v0.5.0 — 2026-09-10

**Files, not just volumes.** The fourth companion tool, and the phase-4
half of the delivery plan.

### Added
* **`zvolfiles` — files out of filesystem datasets (COMPANIONS §5).**
  The main binary treats a filesystem dataset as an object dump at most;
  this one reads the ZFS POSIX layer. `list` walks the tree with type,
  mode, owner, size, times and symlink targets, at any transaction group
  that still verifies and with `--key` for an encrypted dataset.
  `extract` writes it out, hashing every file into `manifest.json` and
  turning a block that cannot be read into zeros with the count
  recorded, never a silently short file; `--strict` stops at the first
  one. `objects` is the fallback for when the POSIX metadata is too
  damaged to walk: one file per object plus an index — with the root
  directory ZAP zeroed on every member, `list` fails and the file
  contents still come out byte for byte.

  Metadata comes from the system attributes, which is how any pool made
  this decade stores it: a layout number, a packed run of values, and
  two ZAPs in the dataset saying what each value is and how long. A
  legacy `znode_phys_t` bonus is read as one when the magic says so.

## v0.4.0 — 2026-09-10

**What no uberblock points at any more.** The tool the whole
labels-gone chapter was building towards.

### Added
* **`zvolcarve` — volumes that no uberblock points at any more
  (COMPANIONS §3).** Once the ring has rolled past the last transaction
  group that referenced a volume, no walk can reach it and `list` cannot
  see it at any transaction group; its blocks are still on the disk.
  `zvolcarve scan` reads the members through, recognises dnodes by
  structure alone — every field inside the range OpenZFS's `dnode.h`
  allows — walks the trees of what survives, ranks them, and writes a
  workspace `list` and `dump` work from. `dump` extracts through the
  same code and the same checksum verification as `zvolrescue dump`: a
  candidate's score buys it a place in the list and nothing else.

  Metadata is normally compressed, so the scan also tries each
  allocation-aligned offset as the start of an lz4 block. On a `ztest`
  pool that is where 32056 of 33483 dnodes were found; a plaintext-only
  scan would have seen 4% of what is there.

  The search profile (`--volblocksize`, `--levels`, `--txg`, `--size`,
  `--dnode-type`, `--profile`, `--like`) is a filter, never an
  assumption. It is applied at recognition time, so a search for one
  volume does not pay to walk the trees of everything else in the pool,
  and it is decisive in the ranking: a candidate that matched everything
  asked for scores above 0.5 and one that did not scores below it, so a
  hint that was wrong costs ranking rather than the recovery. An empty
  result says which field emptied it — "0 candidates, 15 rejected by
  volblocksize" is a different fact from "there is nothing on this
  disk". `--resume` adds to the index and re-reads the chunk it stopped
  inside; an interrupted scan exits 6.

  Carving works on RAIDZ and dRAID as well as on mirrors: a dnode is 512
  bytes and lies whole inside one allocation sector on one column, so it
  is recognised on a member the same way, and the extraction goes
  through the pool — a raidz2 carve with two of four members left out
  produced the same image, rebuilt from parity. Only the compressed pass
  is mirror-and-single-disk, because a compressed block is split across
  columns and no member holds one contiguously.

## v0.3.0 — 2026-09-10

**One contract, and the first two companions.** The evidence log
becomes the record the spec describes, and two tools start writing it.

### Added
* **`zvoltimeline` — the pool's history from the transaction groups that
  survive (COMPANIONS §2).** Every uberblock that still verifies is the
  pool as it was at that moment; read in order, the transaction groups
  say when a dataset appeared, when it was renamed, and which one still
  had the volume that is gone from the newest. Identity is the `ds_guid`,
  so a rename does not read as a destroy and a create, and a reused name
  with a new GUID reads as both. A transaction group whose MOS can no
  longer be walked is one `unreadable` line, not the end of the run.
  Every `destroyed` line carries the last transaction group that still
  referenced the object and the `zvolrescue dump` command that gets it
  back — with this run's own `--hints`, `--image` and `--assume-member`
  carried over, so it works where the timeline worked. `--from`/`--to`,
  `--dataset` by name or GUID, `-f json`, `--evidence-log`.
* **`zvolreport` — one document a third party can check (COMPANIONS
  §4).** Every tool appends what it did to an evidence log;
  `zvolreport build` consolidates those logs into a report — the case,
  the evidence with its sizes and hashes and which tools read it, the
  tool versions, every command in the order it ran with its exit code,
  the pool and the transaction-group window the scan recorded, what was
  extracted, and every file that was written. It is a function of the
  logs: nothing in it comes from the clock, and two builds of the same
  log are byte-identical. `zvolreport verify` recomputes the SHA-256 of
  everything the report has a hash for and prints a PASS/FAIL table,
  exiting 4 on any file that changed or went missing;
  `--evidence-root`/`--outputs-root` re-base the paths for a machine
  where the disks are mounted somewhere else. `--md` renders the whole
  thing for a ticket or a case file.
* **The evidence log is the record COMPANIONS §1.3 specifies.** It now
  carries the format version, the tool and its version separately, the
  host, the evidence read, the files written and the exit code — not
  just the command line and the result. Every file written carries its
  SHA-256; inputs are hashed only under the new `--hash-inputs`, because
  a shelf of disk images takes hours to read through.

### Fixed
* A dataset is no longer called a clone because its origin is non-zero.
  Every dataset in a modern pool has one — OpenZFS gives the ordinary
  ones the pool's own hidden `$ORIGIN@$ORIGIN` snapshot — so the origin
  is resolved once per walk and compared against it, as
  `dsl_dir_is_clone` does. Checked against `zdb -dddd` on a `ztest` pool,
  where all six datasets carry the `$ORIGIN` snapshot as their origin.

## v0.2.0 — 2026-09-10

**When the labels are gone.** `v0.1.0-alpha.1` could read any pool whose
labels survived. This release is about the pools where they did not: a
partition re-created somewhere else, a member whose four `vdev_phys`
areas were overwritten, a whole disk imaged rather than a partition, or a
pool with no configuration left anywhere. Nothing new is taken on trust —
every address this release recovers is accepted only after a checksum
verifies at it (SPEC D-5), and the tool still never writes to the
evidence.

### Added
* **Whole-disk images (SPEC F-06, F-60).** A member is usually a
  partition, and an image of the disk it lived on carries the table that
  says where it began. `scan` reports that table — GPT (primary or backup,
  512- or 4096-byte sectors) or MBR, with the ZFS partition types marked —
  and every command looks there first when nothing verifies at offset 0.
  The partition's *length* matters as much as its start: the rear label
  pair is placed against the vdev's own size, so a member read to the end
  of the disk instead of the end of its partition finds only two of its
  four labels.
* **Zero-point recovery from uberblocks (SPEC F-61).** A member whose four
  `vdev_phys` areas have been overwritten no longer scans as a blank disk:
  every uberblock is a self-checksumming block whose verifier is its own
  vdev-relative offset, so one surviving ring slot fixes where the vdev
  starts. `scan` searches by itself when no label configuration is
  readable, and on request with `--zero-point` (`--zero-point-whole`,
  `--psize BYTES` for the rear pair). It reports the base, how many
  checksums confirmed it, which labels they came from, the TXG range and
  the vdev size a rear-label hit implies.
* **Members are read from their own base.** A vdev that does not start at
  offset 0 of what was opened is now read correctly end to end: the labels
  are re-read relative to the recovered base and every DVA resolves to
  `base + 4 MiB + offset`. A configuration that parses but whose embedded
  checksum does not verify counts as no configuration — that is exactly
  what a member read at the wrong base looks like. `list` and `dump` of a
  member moved 3 MiB give the same datasets and the same image hash as
  before the move.
* **`--assume-member PATH[=GUID]` (SPEC F-62).** A member whose labels are
  gone carries nothing that says which leaf it is; its siblings'
  configuration names every leaf, and the ones no scanned device carries
  are the slots it can fill. Without a GUID the tool works out which by
  reading through it: as many siblings of that top are withheld as the
  redundancy can spare, so the walk leans on the candidate, and a device
  of zeros in the same slot separates "this slot has to be occupied" from
  "this member's contents are what read". Leaves of one mirror are
  interchangeable and any is reported; leaves that are not are listed for
  the operator to name. A device that does not hold this pool's data reads
  as no leaf and is refused.
* **`--hints FILE`: a layout described by hand (SPEC F-65).** When not one
  `vdev_phys` survives anywhere, a JSON template gives what a `vdev_phys`
  would (ashift, the top-level vdevs, their members in vdev order, a base
  offset per member) and the tool reads through it exactly as through a
  label. Layouts nest, so a vdev being replaced, one backed by a spare, or
  a mirror of raidz can be described. The uberblocks still come from the
  members: a member with no configuration yields a scan built from the
  anchors alone, which is what makes the template enough on its own.
  `scan -f json` emits each top-level vdev as a `tree` in exactly the
  shape `--hints` takes — the scan of a healthy pool is the template for
  reading a damaged one.
* **`--search-order`: the order the checksums accept (SPEC F-66).** Member
  order cannot be settled by "did it read": a raidz2 with two columns
  swapped still returns the right bytes, reconstructed around the two that
  no longer verify. It is settled by how much had to be repaired — through
  the right order a healthy pool produces no checksum mismatch at all — so
  every ordering is tried and ranked by mismatches. Ties are reported
  rather than hidden; a vdev too wide to enumerate (more than 7 members)
  says so instead of running for hours.
* **`scan --emit-label FILE` hands the result on (SPEC F-67).** The layout
  is written out as the label it describes: the front 128 KiB — blank
  area, boot header and the `vdev_phys` nvlist sealed for the position it
  will occupy — plus the geometry as JSON beside it. It stops short of the
  uberblock ring on purpose, so placing it on a *copy* of the disk leaves
  the uberblocks that are still there intact.
* **One contract for every binary (COMPANIONS §1).** The flags, exit
  codes and JSON envelope this tool established now live in a crate of
  their own, `zvol-common`: the companion tools take the same `--hints`,
  `--search-order` and `--assume-member`, mean the same thing by exit
  code 2, and are pointed at a damaged pool the same way. Nothing about
  `zvolrescue`'s own command line changes.

### Documented
* **The search profile a carver needs (COMPANIONS C-13…C-19).** What
  narrows a raw scan of a disk to blocks that could belong to this pool:
  the ashift and the addresses the geometry allows, the checksum a block
  claims and whether it verifies, the salt for a keyed checksum, the
  compression a block says it used, the TXG range a scan established, and
  what a candidate must show before it is reported rather than guessed at.
  Requirements only — no carver ships in this release.
* [docs/RELEASING.md](docs/RELEASING.md) says how a release is cut, what a
  mistyped tag does, and how to re-cut a release for a tag that is already
  pushed.

### Fixed
* The release job assembles a release as a **draft** and publishes it only
  once it carries every file. A published release is frozen when release
  immutability is on, so attaching the binaries afterwards — what the
  previous job did — could not work at all. A mistyped tag no longer names
  the files after itself, and release notes that would say nothing now
  fail the job instead of being published.
* `ashift` is taken from whichever label still states it when walking the
  uberblock ring of a label whose configuration is gone. It belongs to the
  vdev, not to one copy of its label, and reading a 4 KiB ring as if its
  slots were 1 KiB found the uberblocks but verified none of them.
* `--assume-member` on members that assemble into no pool at all now exits
  2 (unreadable evidence) instead of reporting a usage error.

### Verified
* The `ztest` + `zdb` crosscheck grew four steps, run on five fresh pools
  (mirror, raidz2, raidz1-of-mirrors, draid1, draid2) on every push: the
  base recovered from uberblocks with every `vdev_phys` erased and after a
  1 MiB shift; a whole-object walk through a member moved 1 MiB; the same
  through a member inside a GPT partition of a whole-disk image; and, with
  **every label configuration of every member erased**, the same datasets
  as `zdb` through a layout built mechanically from an earlier scan.
* The damage matrix in
  [zvolrescue-testdata](https://github.com/click0/zvolrescue-testdata)
  runs 38 manifests over three pools; two damage classes now have to be
  answered rather than survived, and both exposed fixes in the tool.

## v0.1.0-alpha.1 — 2026-09-08

First intermediate release: the atomic utility (`scan`, `list`, `dump`)
reads every OpenZFS on-disk feature needed to pull a zvol out of a pool
that no longer imports.

### Reads
* Labels, uberblock rings (any ashift), pool assembly from any subset of
  members, stale labels (txg 0, superseded tops) set aside and reported.
* Every vdev type: stripe, mirror, RAIDZ1/2/3, **dRAID** (permutation
  maps regenerated from OpenZFS's seeds and verified against its
  checksums; distributed spares), nested trees, `spare`/`replacing`.
* Parity reconstruction of missing members and of silently corrupted
  columns (combinatorial, as `vdev_raidz_combrec`), gang blocks,
  embedded block pointers, large dnodes.
* Every checksum: fletcher2/4, sha256, sha512, skein, edonr, blake3
  (salted ones with the pool salt), noparity; correct word order per
  algorithm and the truncated comparison for encrypted datasets.
* Every compression: lz4, zstd (OpenZFS's magicless frames), gzip-1..9,
  lzjb, zle, off, empty.
* MOS, DSL directories/datasets/snapshots/clones, ZAP (micro and fat).

### Encrypted datasets (phase 3, data path)
* `list` shows suite, key format, key location, PBKDF2 parameters, key
  GUID/version and the encryption root without a key.
* `dump --key raw:FILE | hex:HEX | hex:@FILE | passphrase:FILE | prompt`
  derives the wrapping key as libzfs does, unwraps the master key
  (AES-GCM/CCM, key versions 0 and 1), and decrypts data blocks and the
  bonus buffers of dnode blocks. ZIL blocks are not decrypted.

### Commands
* `scan`: per-device label/uberblock report, pool assembly, readability.
* `list -r [--txg N] [--diff N]`: datasets across verified TXGs; finds
  destroyed volumes in older TXGs.
* `dump DATASET … -o OUT.img [--txg N] [--strict] [--resume] [-r]`:
  sparse image, SHA-256 of the output, per-block evidence log, resume,
  bulk extraction with a manifest.
* `--debug` / `--debug-log FILE` tracing of every read decision;
  `-f json` everywhere.

### Guarantees
* Read-only by construction (members opened `O_RDONLY`; output on a
  member is refused). No `unsafe` in the workspace, no C toolchain, no
  system libraries: static binaries for Linux (musl) and FreeBSD.

### Validation
* Unit tests on synthetic fixtures for every layer.
* CI cross-check against OpenZFS 2.2 userland: mirror, raidz2,
  raidz1-of-mirrors, draid1, draid2 pools generated by `ztest`;
  `list`/`scan` diffed against `zdb`; every block of every object read,
  verified and decrypted with ztest's key; each pool walked again with
  `nparity` members left out.
* FreeBSD 14.2 build and tests.

### Known gaps
* No real kernel-imported pool has been tested yet (mfsBSD, FreeBSD
  14/15, Debian, Ubuntu, CachyOS are the planned environments).
* ztest makes no zvols, so end-to-end `dump` of an *encrypted* volume is
  verified on fixtures only.
* Not yet: partial or damaged labels (F-05), GPT/MBR whole-disk images
  (F-06), carving (F-15), the companion tools (`zvoltimeline`,
  `zvolcarve`, `zvolreport`, `zvolfiles`).
