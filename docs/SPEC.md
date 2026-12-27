# zvolrescue — Technical Specification (ТЗ)

**Status:** living document, revised 2026-12-27 (tool at v0.9.23) · **Owner:** Vladyslav V. Prodan

**Ukrainian version:** [SPEC.uk.md](SPEC.uk.md) · **Companion tools:** [COMPANIONS.md](COMPANIONS.md)

This document is the founding requirements specification for `zvolrescue`,
an open-source ZFS forensic and recovery utility. It defines the problem,
the scope, functional and non-functional requirements, the CLI surface,
the architecture, the delivery phases and the acceptance criteria.
Everything here is a proposal until the first tagged release; edit freely.

---

## 1. Purpose

ZFS has no `undelete`. Once a dataset or zvol is destroyed, or a pool refuses
to import after a hardware fault, the only options today are:

| Option | Problem |
|---|---|
| `zpool import -F` / `-T <txg>` | Requires a *whole-pool* rollback, touches the pool, works only while the old uberblocks still exist (a few TXGs / minutes). |
| `zdb` | Debugging tool, not a recovery tool: no data extraction workflow, panics on damaged metadata, writes nothing usable. |
| `zfs_revert`-style scripts | Overwrite uberblocks **in place** on the live devices — destructive, single-disk only, no checksums. |
| Commercial tools (Klennet ZFS Recovery, UFS Explorer, ReclaiMe) | Closed source, Windows-only, expensive, cannot be audited for a forensic chain of custody. |

`zvolrescue` fills the gap: a **read-only, userland, auditable** tool that
reads ZFS on-disk structures directly, reconstructs datasets — with a
first-class focus on **zvols** (bhyve/VM disks, iSCSI targets, container
volumes) — at any TXG still present on disk, and extracts them to
plain images with verifiable checksums.

## 2. Terms

| Term | Meaning |
|---|---|
| **zvol** | ZFS volume: a dataset exposed as a block device (`/dev/zvol/<pool>/<name>`). |
| **TXG** | Transaction group; every on-disk change is tagged with the TXG in which it was born. |
| **Uberblock** | Root pointer of the pool for a given TXG; 128 kept per label in a ring. |
| **Label** | 256 KiB structure, 4 copies per vdev (2 front, 2 back), holds the nvlist config and the uberblock ring. |
| **MOS** | Meta Object Set: the pool-wide object set that describes all datasets. |
| **Block pointer (blkptr)** | 128-byte structure addressing up to 3 DVA copies of a block plus checksum/compression metadata. |
| **Carving** | Recovering data by scanning raw space for recognisable structures rather than following live pointers. |
| **Evidence** | Any input device or image; must never be modified by the tool. |

## 3. Scope

### 3.0 Design principle: one atomic utility

`zvolrescue` is a single-purpose tool, not a platform. The principle is
binding for every later decision in this document:

* **One job.** Take ZFS on-disk structures from a set of devices or images
  and produce a plain image of one dataset (a zvol first of all). Discovery
  (`scan`) and selection (`list`) exist only because that job needs them.
* **One static binary.** No configuration files, no daemon, no plugins, no
  environment lookups, no network, no shelling out. Everything the run needs
  is on the command line and on the evidence.
* **Pure runs.** The same arguments over the same evidence produce
  byte-identical output and identical JSON. Nothing is cached between runs.
* **Composable, not comprehensive.** Text for humans, JSON for machines,
  images to files. Anything that is not required to get a dataset out —
  forensic timelines, carving of unlinked data, consolidated reports,
  file-level recovery — is a *companion tool* (§7.1) that reuses the same
  libraries, never a new mode of the main binary.

### 3.1 In scope

* Reading ZFS pools **without importing them** into the kernel.
* Pools in any state: healthy, degraded, faulted, destroyed (`zpool destroy`), with damaged labels/uberblocks, or with missing vdevs where redundancy still allows reconstruction.
* Recovering **zvols** (primary) and **filesystem datasets** (secondary, as raw object dumps first, file-level later).
* Operating on physical devices, partitions, and raw image files (`dd`, `.img`, sparse), including images of *individual* vdev members assembled into a virtual pool.
* Forensic inspection: TXG timeline, label/uberblock history, dataset creation/destruction history, block-level checksum verification.

### 3.2 Out of scope (v1)

* Writing to or repairing the pool in place. `zvolrescue` **never writes to evidence.**
* Mounting recovered filesystems (use `mdconfig(8)`/`losetup(8)` on the extracted image).
* Recovery of pools whose encryption keys are unavailable (encrypted data is extracted as ciphertext with metadata only).
* Reading failing media. Physical and logical recovery are separate
  trades (N-10): a disk with defects is imaged first, by a tool made for
  that — `ddrescue` or HDDSuperClone for the simple cases, PC-3000 with
  Data Extractor where the defect has to be understood first — and this
  tool works on the image and its map (F-72). It reads no SMART, patches
  no firmware, knows nothing of zones or heads, and stops at the first
  read a device refuses (F-33). A separate imaging tool is a possible
  later project, outside this repository (§10).
* A GUI. A TUI is a possible later addition (see §10).
* Generating `zfs send` streams (possible later phase).
* Honouring `com.delphix:obsolete_counts`. The mapping a removed
  top-level vdev leaves behind *is* read and translated through (F-69);
  the precise count of how much of it is no longer referenced is not,
  and a pool with that feature active is refused rather than read (F-70).

## 4. Users and use cases

| ID | Actor | Scenario |
|---|---|---|
| UC-1 | Sysadmin | Ran `zfs destroy pool/vm/disk0` on the wrong host. Needs the zvol back as an image within hours, before free blocks are reused. |
| UC-2 | Sysadmin | Pool does not import after a controller failure (`zpool import` → "I/O error" / "corrupted data"). Needs to salvage the VM disks from the surviving vdevs. |
| UC-3 | Forensic analyst | Received a set of disk images from a ZFS server. Must list all datasets that ever existed in the retained TXG window, when they were created/destroyed, and extract specific zvols with a hash-verified chain of custody. |
| UC-4 | Sysadmin | A VM guest filesystem inside a zvol got corrupted at time T. Needs the zvol *as it was* at an earlier TXG, even though no snapshot exists. |
| UC-5 | Operator of bhyve / container hosts | Bulk-export all zvols under a dataset tree from an offline pool to another storage for migration or audit. |
| UC-6 | Developer / QA | Verify that a test pool's on-disk structures are consistent (every blkptr checksum matches) after a fault-injection run. |

### 4.1 Before the tool runs: what it cannot do for the operator

This tool never writes to the evidence (N-01). That guarantee is worth
very little on its own, because the operator will reach for other tools —
`zpool import -F`, a filesystem repair, another recovery program — and
those do write. What decides whether a recovery is possible is what
happens before and around this tool, so it belongs here rather than in a
wiki nobody reads at 3 a.m.

**1. Stop writing to the originals, first, before anything else.** A
destroyed dataset's blocks are free space, and every write to the pool
can land on them. Unmount, export, stop the virtual machines and the
iSCSI targets, take the pool out of service. The clock that matters is
measured in writes, not in hours: an idle pool loses nothing overnight,
a busy one can lose the data in a minute.

**2. Take bit-for-bit images and work from the copies.** One image per
member (`dd`, or `ddrescue` where the disk is failing), verified by
hash, and then every experiment happens against the images. Reading the
originals through this tool is safe; leaving them in reach of the next
tool is not.

**3. When there is no room to image: a write shim.** On FreeBSD 14 and
later, `gunion(8)` places a writable device over a read-only one: writes
are intercepted and stored on the upper device, reads that were not
written fall through to the lower. `zpool import -F` can then be
attempted against the real disk with every write landing somewhere else.

* `gunion create upper lower` gives `/dev/<upper>-<lower>.union`;
  `gunion revert` throws the attempt away and `gunion commit` writes it
  down to the real disk.
* **Uncommitted changes are discarded when the union is destroyed** —
  the union metadata lives only while the union does, so commit before
  destroying or the work is gone.
* The upper device must be at least the size of the lower. An `md(4)`
  in vnode mode backs it with a plain file whose size follows what is
  actually written; swap mode keeps it in memory.
* Naming a whole labelled disk (`da0`) creates a union for the disk and
  one for each partition, but only the whole-disk union can commit them
  all.

On Linux the same shape is a device-mapper `snapshot` target over the
device with a COW file, or a qcow2 overlay.

**4. Check the three things separately, and believe none of them until
checked.** Uberblocks, the vdev configuration, and metadata integrity
fail independently, and a pool that refuses to import rarely tells you
which. `scan` reports the first two and verifies the third; where it
recovers a vdev base without a label it names the evidence that
confirmed it (§5.6, D-5) rather than asserting it.

**5. Experiment in a throwaway environment.** A virtual machine with the
copies attached as block devices, on whatever infrastructure is to hand:
an experiment that goes wrong is recreated rather than repaired, and the
originals were never in the room. This matters most for an alpha tool —
a reconstruction bug that writes in the wrong place would finish off
what is left, which is why the copies exist.

| ID | Pri | Requirement |
|---|---|---|
| F-68 | S | **Say what the evidence is.** Every run records, per input, whether it is a device or a regular file, and warns once when any input is a device: not because this tool will write to it, but because the next one might. The distinction goes into the evidence record, and `zvolreport` carries it into the report and warns there too, so a reader can tell whether the work was done against copies or against the disks. On FreeBSD a raw disk is a character device and counts the same. |

## 5. Functional requirements

Priority: **M** = must (v1), **S** = should (v1 if time permits), **C** = could (later).
◇ = belongs to a companion tool (§7.1), never to the main binary.

### 5.1 Device and pool discovery

| ID | Pri | Requirement |
|---|---|---|
| F-01 | M | Scan a list of devices/partitions/image files and detect ZFS vdev labels at any of the 4 label positions. |
| F-02 | M | Parse the label nvlist: pool name, pool GUID, vdev GUID, vdev tree, `txg`, `state`, `hostid`, `hostname`, feature flags. |
| F-03 | M | Reassemble a pool from an arbitrary set of vdev members by GUID; report missing members and whether the topology is still readable. |
| F-04 | M | Decode the uberblock ring of every label: TXG, timestamp, checksum validity, root blkptr, MMP fields. |
| F-05 | S | Detect partially overwritten labels and fall back to the best surviving copy, per vdev. |
| F-06 | S | Support GPT/MBR partition tables inside whole-disk images (locate ZFS partitions automatically). |
| F-70 | M | **Refuse what cannot be accounted for.** A label lists under `features_for_read` the read-incompatible features that are *active*. Every run that reads blocks checks that list against the features this build implements, and refuses the pool when any is unaccounted for, naming each and saying whether it is known-and-unimplemented or simply unknown. This is not a warning, because the failure it prevents is silent: `raidz_expansion` reflows a raidz group's rows, so the original geometry reads the wrong blocks and their checksums agree with themselves. `scan` reports the same list and never refuses — surveying a disk is its job. `--ignore-unknown-features` reads anyway and says what that costs. |

### 5.2 Reading pool metadata at a chosen TXG

| ID | Pri | Requirement |
|---|---|---|
| F-10 | M | Select a TXG explicitly (`--txg N`), by timestamp (`--before "2026-09-01 12:00"`), or "latest valid" (default). Latest valid is the newest verified uberblock whose object set *reads*: a slot every ring carries, that verifies, and that no block is behind — what a sync leaves when its uberblocks reached the members and its MOS did not, or a slot forged outright — is passed over for the next older one, said on stderr and listed under `unreadable_at` (`stage: "pool"` in `dump`'s record), by `list` and `dump` alike. So is one whose pool reads and whose dataset tree does not, at its root for `list` or where the dataset would be for `dump` (`stage: "tree"`): a dataset under a part that did not read is not thereby absent. Either way the run ends `4`: what it read may be older than the pool's newest state — the state `zpool import -F` would rewind the pool to, counting the transactions after it as lost — and a caller that reads only the status is told so. `--txg N` means that one or nothing. The TXGs to choose among are those of the uberblock rings and the pool checkpoint (`zpool checkpoint`), where the pool has one: the uberblock of that moment is kept in the MOS object directory when its TXG has long left every ring, and until the checkpoint is discarded nothing the pool held then is freed, so the pool reads there as it was. It is asked of the newest TXG that reads, named by `list` (`checkpoint_txg`), read by `--txg`, and the last place `dump` looks for a dataset. With `--roots` the object-set headers `zvolcarve roots` found are TXGs to choose among as well (F-64), and where no uberblock is left they are the only ones: such a header says no time — the time of its TXG is `unknown`, and `--before` chooses none of them — and a run that read at one says where the header is (`carved_root`). |
| F-11 | M | Walk the MOS from the chosen uberblock: object directory, DSL directories, DSL datasets, snapshots, bookmarks, clones. |
| F-12 | M | List datasets with type (filesystem / zvol / snapshot), GUID, creation TXG and time, referenced size, `volsize`/`volblocksize` for zvols, compression, checksum, encryption, dedup properties. And the pool's features at that TXG from its MOS (`features`: `features_for_read` and `features_for_write`, each feature with the count of what holds it and the TXG it was enabled in where the pool keeps that) — `active` when something holds it, `enabled` otherwise, what `zpool get feature@…` reports, read from the pool rather than from a label, whose `features_for_read` names only the active read-incompatible ones; one that does not read is said (`features_error`) and does not stop the listing. |
| F-13 | M | Diff dataset lists between two TXGs to show what was created or destroyed in between. |
| F-14 | S | **Read dataset properties (ZAP), including user properties.** `list --properties` reports what each dataset has *set*: the ZAP of its DSL directory, or a snapshot's own. Only that is on disk — a property nobody set is inherited from an ancestor or is the pool's default, and neither is written down anywhere, so the answer is what the dataset holds and the ancestors are in the same listing. Values keep their numbers unless this build can show its working for a name: `checksum` and `dedup` carry the block pointer's own `zio_checksum` enumeration, and `compression` its `zio_compress` code with a `zstd` level above it. Everything else — `copies`, `recordsize`, every on/off flag — prints the number the pool holds rather than a name that might be the wrong one. User properties are text and are reported as stored, names and suffixes unchanged. |
| F-15 | S ◇ | List pending deletions (`dp_free_bpobj`, deadlists) so the user can judge whether destroyed data is still on disk. |
| F-69 | C | **A pool a vdev was removed from.** `device_removal` copies a top-level vdev's blocks elsewhere and leaves an `indirect` vdev holding a mapping from the old DVAs to the new ones. The pointers are never rewritten — that would mean walking every pointer in the pool — so they go on naming a vdev that is gone. Read that mapping (`vdev_indirect_mapping`) and translate through it: a range the removal copied in pieces is several entries and is joined back together, and a piece that landed on a vdev itself removed later is followed through that one too. The mapping comes from the pool's configuration object in the MOS being read, never from the labels: no label describes a removed vdev, because removal is what took its members away. A transaction group from before the removal has the vdev as a device in its own configuration, and no mapping: its pointers there are read through the mapping of the pool's newest configuration, which every reader starts with. That mapping holds whatever was still allocated when the removal ended, and a block read through it is verified by its checksum like any other, so a mapping written later than the pointer misleads no read. A block freed before the removal ended was never copied and is on the removed device only — which `zpool remove` leaves as it was, under a label of txg 0 that names the indirect vdev: named among the members, that device is read for such blocks and for nothing else. A run that reads such a group says so, and records the vdevs as `removed_since`. A removed vdev is still counted in `vdev_children` and still has no member to find; from the labels alone it is a missing vdev. `scan` asks the pool's configuration object which undescribed vdevs were taken out of it — whenever one is undescribed, so a healthy pool never opens its MOS for this — and reports them as removed, or as a hole where a log device was (it held nothing, leaves no mapping, and its removal does not make `device_removal` active), not missing, with the pool readable. The question goes to the newest transaction group at which the configuration reads, which is the one the pool is then read at (F-10). When no MOS can be reached it says so and leaves them missing, which they may be. A range the mapping does not cover is refused by name, per block, and the rest of the pool reads normally. |

### 5.3 Data extraction

| ID | Pri | Requirement |
|---|---|---|
| F-20 | M | Extract a zvol object at a chosen TXG to a raw image file, preserving holes as sparse regions. Without `--txg` the TXG is the newest verified one that names the dataset *and* still reads it as far as the first data block — its object set and, for a volume, its data object and size: after a `zfs destroy` the pool goes on writing, the freed blocks are among the first reused, in no particular order, and the ring may name the dataset at a TXG where they are gone while an older one's read. Such a TXG is passed over — said on stderr and listed under `unreadable_at` in the record — and the older one is used, the run ending `4` (F-10): the image may be of an older state than the newest that named the dataset; readable at none, the run says at which TXG it was named and why it does not read there (exit 3). The dataset's intent log is not replayed: what is extracted is the dataset as its TXG left it, and the records an import would replay — writes acknowledged as safe that had reached no transaction group — are counted (`intent_log`: how many, of which kinds, objects and TXGs) and said; the exit status is not changed by them, `4` being for what could not be read. `zvolfiles` does the same. |
| F-21 | M | Support all standard checksums: `fletcher2`, `fletcher4`, `sha256`, `sha512`, `skein`, `edonr`, `blake3`; verify every block and record mismatches. A block whose pointer names no checksum (`checksum=off`) has none to verify it by: it is written as read and counted apart (`blocks_unverified`; `unverified` per file), never among the verified. An encrypted block of such a dataset is verified by its MAC, with the key: the copy that opens under it is the block, another copy or what parity rebuilds is tried for one that does not, and it is counted with the verified. |
| F-22 | M | Support all standard compression algorithms: `lzjb`, `lz4`, `gzip-1..9`, `zle`, `zstd` (all levels), `off`. |
| F-23 | M | Read from stripe and mirror vdevs, trying all DVA copies on checksum failure. |
| F-24 | M | Read from RAIDZ1/2/3 with parity reconstruction of a missing or corrupted column. |
| F-25 | S | Read from dRAID with reconstruction. *Status: done — permutation maps regenerated from OpenZFS's seeds and verified against its checksums; rows, group wrap, two-row blocks, empty columns and distributed spares implemented; validated on `ztest` draid1 (4d:6c:1s) and draid2 (5d:9c:2s) pools, including reads with every combination of up to `nparity` members missing.* |
| F-26 | S | Embedded block pointers (`embedded_data`), gang blocks, `large_blocks`, `large_dnode`. A gang header is 512 bytes on every pool before `com.klarasystems:dynamic_gang_header` (OpenZFS 2.4); with the feature active it is the smallest allocation of its top-level vdev — one sector, a data row on dRAID — least across the pointer's copies, holding as many children as fit before its checksum tail, and a pool keeps the 512-byte headers it wrote before the feature went active, so a header that does not verify at the vdev's size is tried at the old one, as OpenZFS tries it (REALWORLD-TESTS C13, G1). A gang header is read as its columns come and verified by its own checksum; one that does not verify, and a gang block told by its MAC alone whose pieces name no checksum (F-21), are read again with the members that served them left unasked — one, then two, then three at once, as many as a raidz3 can lose — a mirror giving its other side and a raidz or a dRAID rebuilding those columns from parity, until the header's checksum or the block's MAC agrees (REALWORLD-TESTS, `sat-gang`). |
| F-27 | S | Encrypted datasets: decrypt with a user-supplied raw/hex/passphrase key (`aes-128/192/256-ccm/gcm`); without a key, extract ciphertext and metadata only. *Status: done for data and dnode blocks — metadata (cross-checked against `zdb`), wrapping-key derivation (raw/hex/PBKDF2 passphrase/prompt), master-key unwrap (AES-GCM/CCM, key versions 0 and 1), per-block HKDF-SHA512 key, AES-GCM/CCM decryption of data blocks and of the bonus buffers of dnode blocks with the dnode/blkptr associated data; every encrypted block of `ztest` pools decrypts and every object is accounted for. Not decrypted: ZIL blocks (not needed for extraction). Objset MACs are not re-verified (the block checksum already is).* |
| F-28 | S | Dedup: resolve DDT-referenced blocks transparently (they are just blkptrs) — no special handling required beyond checksum handling. Checked on a fixture volume whose data pointers carry the dedup bit and sha256 checksums, with `dedup=sha256,verify` set on it (`mkfixture … dedup`): `list --properties` names the property, and the image is the plain volume's, byte for byte. |
| F-29 | S ◇ | Extract a filesystem dataset as a raw dump of all objects (per-object files + metadata JSON) as a stepping stone before file-level recovery. |
| F-30 | C ◇ | File-level extraction from filesystem datasets (ZPL: directories, files, symlinks, xattrs). |
| F-31 | S | Bulk extraction: `--recursive pool/vm` dumps every zvol under a tree with a manifest. Where part of the dataset tree does not read, or a dataset's own object set does not, there may be volumes the run cannot name: it extracts the ones it can, names what did not read on stderr, in the summary, the manifest and the record (`unread`), and ends with exit `4`. |
| F-32 | S | Resume interrupted extractions (block-level progress file). A SIGINT or SIGTERM ends `dump` at the next block boundary with the state written — the block it was about to read — and exit `6`; a bulk run (`-r`) does not go on to the next volume. A second signal is the default action. The state is also checkpointed every 5 seconds against a kill that no handler sees. The companions do the same: `zvolcarve dump` shares this state file and `--resume`, `zvolcarve scan` stops at the next chunk with its own state, `zvolfiles extract` at the next entry or block with the manifest saying what was written (COMPANIONS §1.2). |
| F-33 | M | **Partial-result policy, and where a bad sector may cost only its sector.** On unreadable blocks write zeros (default) or abort (`--strict`), always logging the range and the reason. What happens at a refused read depends on what refused it (N-10). **On an image with its map (F-72)** the map refuses the range before anything is read, and the block is kept as far as the imager read it: a sector one copy, mirror side or raidz/dRAID column refused is taken from another that read it, or rebuilt from the same sector of the row's other columns and parity, and a block that comes out whole and matches its checksum is read, compressed or not; of what is still missing, on an uncompressed, unencrypted block every sector the map allows is kept, only the refused ones are zeros, each logged as its own range with the note that what was kept is unverified, since the checksum covers the whole block; a compressed or encrypted block cannot be kept in part and is zeroed whole, with the reason. **On a device** the first read the medium refuses stops the run: the incident — byte offset and LBA, length, `errno`, time, which member, which volume and block — goes to stderr and into the evidence record, the exit code is `7`, and the message says what to do next: image the disk with a tool made for failing media, with a map, and continue on the image with `--map` and `--resume`. Nothing is read twice: no retry, no re-read in pieces, no sector-by-sector pass — those cost a failing disk what it has left and gain nothing a user-space program can control. `--device-may-fail` is the one way past the first incident, for the operator who has weighed it and needs one small object off a disk that cannot be imaged: the refused range is skipped once, zeroed, logged, and after 8 incidents the run stops anyway. **On an image without a map** a read error is the operator's filesystem, not the medium: zeros, the reason, exit `4`. **What is logged is ranges**: blocks lost one after another for one reason are one range, as long as they go on, and the record lists the first 10 000 ranges of an image and counts the rest (`bad_unlisted`), so that a volume with a vdev gone stays within N-03; the count of blocks written as zeros is of every one. |
| F-72 | S | **The imager's map.** An image of a failing disk is made with GNU `ddrescue`, and the mapfile beside it is the only record of which bytes the disk actually gave; where it could not read, the image holds zeros that look like data, and a block crossing them fails its checksum for no reason a reader can name. `--map MEMBER=MAPFILE` reads that map: every unfinished range (`-`, `/`, `*`, `?`) is refused before it is read, exactly as a disk refuses a bad sector, so the block takes the F-33 path — kept as far as the imager read it, zeros for the rest, the imager named as the reason. `scan` reports the map: bytes never read, by status, and which of the four labels the unread ranges touch. The mapfile is an input in the evidence record, hashed like the members. This is the one path on which a bad sector costs only its sector: the map decides, and the medium is never asked twice. |

### 5.4 Carving (destroyed and unlinked data)

| ID | Pri | Requirement |
|---|---|---|
| F-40 | M | Locate a destroyed dataset by walking **older** uberblocks/TXGs that still reference it (fast path, exact). |
| F-41 | S ◇ | Scan raw vdev space for dnode blocks and indirect blocks that reference zvol data (`DMU_OT_ZVOL`), reconstruct candidate zvols when no uberblock still points to them. |
| F-42 | S ◇ | Score carved candidates by checksum agreement, contiguity and birth-TXG consistency; present them for the user to choose. |
| F-43 | C ◇ | Signature-based carving of guest filesystems inside zvol data (UFS/ext4/NTFS superblocks) to bound an extraction when metadata is gone. |

### 5.5 Forensic reporting

| ID | Pri | Requirement |
|---|---|---|
| F-50 | M | Every command supports `-f text` (default) and `-f json` output. |
| F-51 | M ◇ | `zvolreport` produces a single document: evidence list with SHA-256 of every input, labels, uberblock ring, dataset history, extraction log with output hashes, tool version and command line. |
| F-52 | M ◇ | TXG timeline: TXG → uberblock timestamp → datasets born/destroyed → hostname/hostid seen. |
| F-53 | S | **Hash outputs on the fly.** SHA-256 always; `dump --hash md5,sha1` takes those in the same pass over the bytes, because an extracted image usually leaves for an acquisition log, a case-management system or a hashset that may speak only one of them, and taking a digest afterwards costs another full read of a multi-terabyte image. Neither is offered as a check on whether the image is *right* — both have practical collision attacks, which matters when someone may have chosen the bytes and does not when lining an image up against a record written before this tool touched it. Whatever was taken goes into the evidence record and the report, and `zvolreport verify` checks every digest a record carries, one result per digest, reading the file once for all of them. A digest name that is not one of these is refused, not ignored. |
| F-54 | S | Machine-readable evidence log (`--evidence-log FILE`) in JSON Lines, append-only. |

### 5.6 Recovering the vdev zero point when the labels are gone

Every DVA in a pool is relative: *physical = vdev start + 4 MiB (two front
labels and the boot area) + offset*. When all four labels of a member are
overwritten — `vdev_phys` and the uberblock rings alike — three things go
with them: the base (the "zero point"), the geometry (`ashift`, children and
their order, top-level id) and the root pointer. The tool must treat these
as three separate recoveries, and the base must never be *assumed*: it is
accepted only after a cryptographic check against on-disk content.

Anchors for the base, cheapest first; each later one is only needed when
the earlier ones are unavailable:

| ID | Pri | Requirement |
|---|---|---|
| F-60 | S | **Partition tables** (F-06): primary and backup GPT, MBR, plus layout conventions (1 MiB alignment; Linux whole-disk `-part9` 8 MiB tail; FreeBSD `freebsd-boot`/swap/`freebsd-zfs` order) yield base *candidates*, never a base. |
| F-61 | S | **Any surviving uberblock** (F-05): each uberblock carries a `ZIO_CHECKSUM_LABEL` embedded checksum whose verifier is its own vdev-relative offset. An uberblock found by magic at physical `P` confirms base `B` iff the checksum verifies with verifier `P − B`; one hit fixes the base exactly, tells which of L0–L3 the slot belonged to and so recovers the old vdev size even after the partition was re-created with another size. Works with all four `vdev_phys` gone as long as one ring slot survives. A block device is not scanned for this without `--surface-scan-on-device` (N-10). |
| F-62 | S | **Sibling labels**: in a mirror or RAIDZ the other members' configs give the lost member's `guid`, `asize` and `ashift`; `asize` plus alignment leaves a handful of base candidates to confirm with F-61/F-63. |
| F-71 | S | **The disk's own names.** A member is often given to ZFS by a name the disk itself carries: a GPT partition label (`gpart -l`, `/dev/gpt/NAME`; Linux `by-partlabel`), the partition's unique GUID (`/dev/gptid/…`; Linux `by-partuuid`), or a `glabel` written into the provider's last sector (`/dev/label/NAME`), and the pool's labels record that name as the member's `path`. When the member's own labels are gone that name is what still ties it to the leaf its siblings describe (F-62). `scan` reads the names off every device — GPT name and GUID, GEOM metadata at the end of the device and of each partition — lists them, and where a vacant leaf's `path` is one of them says so and spells out the `--assume-member` that binds it; the read then confirms or refuses the binding as F-62 does, never the name alone. A name that merely contains a pool's name is reported as a hint and binds nothing. GEOM metadata also records the size of the provider it sits on, and ZFS saw one sector less, which is where its rear labels are; `geli` is named for what it is. |
| F-63 | C ◇ | **Pointer self-consistency, fully automatic** (the worst case, all rings gone and no hints): scan for structures recognisable without a base (dnode arrays — type ≤ 54, `indblkshift` 9..17, small `nlevels`/`nblkptr`, 512-byte period; indirect blocks; objset headers), collect their block pointers, and confirm a candidate base `B` by checking that the block at `B + 4 MiB + offset` has the pointer's checksum. Candidates step by `1 << ashift` (`ashift` itself follows from the smallest DVA offset step and `asize` granularity) inside the alignment window. A wrong base is expected to pass no check — but it can pass a few, because a shifted base lines a pointer up with a *different* block of identical content, and a sparse member is mostly zeros. So what is reported is how many independent pointers agreed out of how many were read, not a yes or a no: on a `ztest` pool with every label gone the true base agreed with 46 of 64 probes and every other candidate with exactly 1. Gang headers (verifier `[vdev, offset, birth]`) and ZIL chains (`zc_next_blk` vs. the physical position of the next block) are extra anchors. A block device is not scanned for this without `--surface-scan-on-device` (N-10). |
| F-64 | S ◇ | **Root without uberblocks**: once the base is known and no uberblock survives, find the MOS by scanning for `objset_phys` candidates of type META, rank them by how complete a MOS walk they yield and, where two walk equally well, by the highest `birth` in their pointers — naming the newest that walks whatever its rank, since it is the state the pool was last in — then continue through the DSL as usual. This is `zvolcarve` territory (F-41/F-42), not the atomic binary's. A block device is not scanned for this without `--surface-scan-on-device` (N-10). |

**Implemented so far.** F-60's cheapest anchor is in: given an image of a
whole disk, the GPT (primary or backup, 512- or 4096-byte sectors) or MBR
is read, its ZFS partition types are marked, and every partition start is
a base candidate — accepted only where a label checksum verifies, since a
rewritten table is one of the ways a pool stops importing. The
partition's *length* is used as well: the rear label pair sits against
the vdev's own size, so a member read to the end of the disk rather than
the end of its partition finds two of its four labels. That is F-06 as
far as the atomic binary needs it. F-61 is in the tool: `scan` searches a member for
uberblock magic, confirms each hit against its own embedded checksum and
reports every base that verified, with the number of confirmations, the
labels they came from, the TXG range and the vdev size a rear-label hit
implies. It runs by itself on a member with no readable label
configuration, and on request with `--zero-point` (`--zero-point-whole`,
`--psize BYTES`). The front label pair needs no hypothesis; the rear pair
is placed against the vdev's size, so it confirms a base only together
with one. The base is also used for reading: a member whose labels
verify only at that base is scanned there, and every DVA on it resolves
to `base + 4 MiB + offset`, so `list` and `dump` work on a partition that
was re-created with a different start. F-62 is in: a member whose own
labels are gone can be bound to a leaf its siblings' configuration names
but no scanned device carries, through `--assume-member PATH[=GUID]`. Which leaf a bare member is, its own disk can say (F-71): `scan` matches the GPT label, `gptid` or `glabel` it carries against the `path` each vacant leaf was recorded under, and spells out that binding for `--assume-member` to confirm. And when nothing on the member confirms a base at all — every label gone, rings included, and no partition table — the siblings' `asize` bounds where its vdev can begin: 0 and every 1 MiB multiple that leaves room for a leaf that size (the first and last few hundred on a large disk), each tried by the same walk, and the one that reads is the base — confirmed by checksums on the way, never assumed.
The assertion buys nothing but a slot — every block read through it is
still checksum-verified, so a wrong binding is refused rather than
believed. Without a GUID the binding is worked out
automatically: each vacant leaf is tried, siblings of that top are
withheld as far as redundancy allows so the walk has to lean on the
candidate, and a device of zeros in the same slot separates "this slot
must be occupied" from "this member's contents are what read". Where the
evidence does not choose — several leaves of one mirror hold the same
bytes, and a wide enough vdev can reconstruct around a wrong slot — the
tool says so and asks for a GUID instead of guessing.

There is one shape `--assume-member` cannot answer, and it now says which
one. A leaf slot exists to be filled because some present member's
configuration names it; a *top-level vdev* that nothing present describes
has no slots at all, and a member cannot be asserted into it — its
geometry is unknown, so there is nothing to check the assertion against.
The refusal names the vdev and points at the two things that do help: a
member of that vdev whose labels survive, or `--hints` (F-65). It used to
answer "no scanned pool is missing a member", which the labels themselves
contradict: they carry `vdev_children`, so the count is known, and
`scan` has always printed the unaccounted vdev on its own line. Found by
the damage matrix, which had no other way to say what was wrong.

F-65, F-66 and F-67 are in the tool as well: `--hints FILE`
describes the layout the way a `vdev_phys` template would and is used
exactly as a label is; `--search-order` enumerates the member orders the
template leaves open and keeps the one no block has to be repaired
around; `scan --emit-label` writes that layout back out as the front
128 KiB of a label, sealed for its position and stopping short of the
uberblock ring, so it can be placed on a copy of the disk and read by
anything else. The label is the pool's own: its configuration is in
the MOS, and read through the layout it gives the pool's name and
GUID, every vdev's GUID, `asize` and metaslab array, and
`features_for_read` — what OpenZFS will not take a label without.
Only where the MOS does not read, or holds the vdev in another shape
than the layout, is the label a template with made-up vdev GUIDs,
which this tool reads and OpenZFS does not; the geometry says which. F-64 is in `zvolcarve` as `roots`: it scans for the MOS's
own `objset_phys_t`, walks the DSL from each one it finds, and ranks
them by how much of the pool came out — so a pool whose uberblock rings
are all gone still has a way in: its datasets are named, with their GUIDs
and the sizes its volumes were made, and the volumes `scan` carves are
listed and extracted under those names. The header is looked for as it
is and as a compressed block, at each of the three lengths it has had —
one kilobyte, two with user accounting, four with project quotas: where
a sector is 512 bytes it compresses to one and is stored so, and only
on larger sectors, where that saves nothing, is it there in plain. And what F-64 words as
"continue through the DSL as usual" is done by the programs that do it
for an uberblock: `zvolrescue list` and `dump`, `zvolfiles` and
`zvoltimeline` take the file `roots` wrote (`--roots`) and read at each
header a pool walked out of as at a transaction group — a volume by its
name, a filesystem's files, the history — beside those of whatever
uberblocks are left. A header `roots` found with no layout to walk it
by — no label, no `--hints` — is taken too, and walked through the
layout the run is given; `--search-order` reads every member order of
a raidz from such headers as from uberblocks, so a raidz with no label
and no uberblock left is read with its order not known. No checksum vouches for a header that was found,
as an uberblock's root pointer vouches for the one it leads to, and it
says no time; every block under it is verified by the pointer that
names it, and a run that read at one says so in its output and its
record. What
is left of the bare-device case is
F-63, which is in `zvolcarve` as `zeropoint`: it collects the block
pointers a scan meets, and tests a candidate base by reading where each
pointer says its block is and checking that the bytes hash to what the
pointer carries. F-64's and F-63's answers are both evidence to weigh rather than
verdicts: each is reported with the count of pointers that agreed.

Two regimes follow:

* **Damage inside known bounds** (first N MiB zeroed, partition table
  rewritten, tail cut off): not a hard case. Everything outside the bounds
  reads normally; L2/L3 or their slots are found by magic and confirmed by
  F-61; the root comes from the newest surviving uberblock. F-60–F-62
  cover it.
* **Bounds unknown and all four labels gone**: the base comes from F-63,
  which needs a full pass over the device — the same pass carving needs
  anyway — and the root from F-64.

`scan` reports where the base came from (label, partition table, sibling,
uberblock verifier, pointer consistency, user hints) and how many
independent checks confirmed it, so the evidence log records the provenance
of every address the extraction used.

**The practitioner's route: a label template, not an algorithm.** People who
do this by hand in a hex editor report that the bare-device case was rarely
hard in practice: they *know* the layout (disk count, RAIDZ level, ashift,
roughly where the partition sat) from the other members or from the case
file, edit a `vdev_phys` template accordingly, and from then on ordinary
import or the professional recovery suites walk the metadata with their
usual means. What resists reliable automation is the topology *guess*;
everything after it is mechanical. The tool therefore keeps the human where
the human is better and automates what is mechanical and verifiable:

| ID | Pri | Requirement |
|---|---|---|
| F-65 | S | **Layout hints = a virtual label.** The user can supply what a `vdev_phys` template would carry — top-level type, member list and order, `nparity`, `ashift`, base-offset candidates, pool/vdev GUIDs if known — and `scan`/`list`/`dump` use it exactly as they would use a real label. A pool a vdev was taken out of (`zpool remove`) keeps the ids of the vdevs after it, and the layout keeps the place — a top-level vdev of kind `hole` (where a log device was) or `indirect` (where one that held data was), with no member — so that the vdevs after it are the ones a block pointer names; what an indirect vdev's blocks were moved to, the pool's configuration in the MOS says (F-69). `scan --hints` reports the pool as read through the layout (`layout: "hints"`), in place of what the labels assembled of it, its vdevs with the GUIDs of the pool's own configuration in the MOS where that reads: on members whose label configurations are gone it reported no pool at all, while `list` and `dump` read it whole through the same file. The template lives in memory and in the evidence log only; nothing is written to the device (N-01). |
| F-66 | S | **Search inside the hint space, confirm by checksum.** Whatever the hint leaves open is enumerated and verified rather than guessed: member order (6 members of a RAIDZ2 = 720 permutations, each settled by the checksum of one block), `ashift` (a handful of values), base (the alignment window), `nparity`. A candidate is accepted only when block checksums agree (D-5); the search stops at the first fully consistent template and reports every alternative that also passed. |
| F-67 | S | **Export the confirmed label.** `scan --emit-label FILE` writes the reconstructed `vdev_phys` nvlist (and the geometry as JSON) to a file, so it can be placed on a *copy* of the disk for `zpool import` or loaded into another recovery tool. The tool itself never places it on the evidence. |

Reading order for the bare case is thus: F-65 hints → F-66 search →
F-61/F-62 confirmation where any label material survives → F-64 for the
root → F-67 to hand the result on. F-63 (no hints at all) stays optional.

## 6. Non-functional requirements

| ID | Requirement |
|---|---|
| N-01 | **Read-only by construction.** Evidence is opened `O_RDONLY`; there is no code path that opens an input for writing. Output paths are refused if they resolve onto an input device. |
| N-02 | **No kernel ZFS dependency.** Runs on a host with no ZFS module loaded and never calls `zpool`/`zfs`. |
| N-03 | **Scales to multi-TB pools.** Streaming extraction with bounded memory (target: ≤ 512 MiB RSS regardless of pool size, excluding optional caches). Measured on every push: `dump` reports its peak resident set (`peak_rss_kib`, Linux) and `tests/bench.sh` fails a run over the limit on 512 MiB dense volumes, mirror and raidz2, every compression the fixture encodes. |
| N-04 | **Fail soft.** Corrupted metadata produces warnings and partial results, never a crash; every abort has a clear reason and an exit code. |
| N-05 | **Reproducible.** Same inputs + same arguments → byte-identical outputs and reports (timestamps only in designated fields: the evidence record's `ts`, and `seconds` and `peak_rss_kib` on a `dump`). Checked on every push: the same volume dumped, scanned and listed twice, images and documents compared. |
| N-06 | **Portable.** FreeBSD **15.x is the first-class target**: CI builds and runs the suite there on every push, and the published FreeBSD binary is built there. **14.x is kept on a best-effort footing** — a CI job builds and tests it, and a failure is reported without blocking a release; `stable/14` is supported by the project until November 2028, so it stays reachable. 13.x is dropped: it left support in April 2026. Linux (glibc/musl) builds and passes the test suite; macOS is best-effort. |
| N-06a | **A FreeBSD binary is a major-branch binary.** FreeBSD keeps its ABI within a major branch and changes it between majors, so the published `amd64-freebsd` file is built on 15.x and is the 15.x file. On 14.x, build from source — `pkg install rust && cargo build --release` is the whole procedure, and the test suite passes there. Shipping a second 14.x-built binary is the alternative if downloads matter more than one file per platform. *What the matrix found (REALWORLD-TESTS E3): the 15.x-built static file runs on FreeBSD 14.5 and on mfsBSD 14.2 — version, scan, list and dump, the hash the kernel's. An observation about these binaries, not a promise: 14.x stays build-from-source.* |
| N-07 | **Auditable.** Small dependency footprint, no network access, deterministic builds, signed release tarballs. |
| N-08 | **Performance target.** Sequential zvol extraction ≥ 70 % of raw device read throughput on a mirror; ≥ 40 % on RAIDZ2 (single thread), with an optional worker pool for parallel checksum/decompression. The ratio is to a *disk's* read rate and is settled on real disks (REALWORLD-TESTS E1, E2); `tests/bench.sh` measures the absolute rate on every push against a plain copy through the same page cache, prints it, and fails only under a floor. |
| N-09 | **Localisation.** UI strings are English; documentation is maintained in English and Ukrainian. |
| N-10 | **The medium policy: this tool reads healthy media.** An input is an image (a regular file) or a device (a block or character device; F-68 tells them apart). Metadata is parsed and volumes are extracted from images, clones, or devices that read cleanly. A device is read sequentially and in large blocks where the work allows, no address is ever read twice, a device that refused a read and stopped the run is not read again for the rest of it — the io layer refuses every later read of that device, whatever asks, before touching it; other devices and every image go on being read — and the surfaces are never scanned: the zero-point search (F-61), the root search (F-64), pointer self-consistency (F-63) and carving (COMPANIONS C-01) refuse a device with exit `5` unless `--surface-scan-on-device` is given, and the help text says why that flag is dangerous on a disk with defects. The first read a device refuses stops the run with exit `7` (F-33). Physical and logical recovery are separate trades: a failing disk is imaged first, by a tool built for that — one that knows the defect's kind, the zones and the heads, when to stop — and this tool works on the image and its map (F-72). It reads no SMART, patches no firmware, builds no zone map and has no read strategy, and says so rather than pretend. |

## 7. CLI surface (proposal)

The main binary has exactly three commands. Label and uberblock detail,
pool assembly and topology are verbosity levels of `scan`, not commands.

```
zvolrescue [global options] <command> [options] [args]

Global:
  -f, --format text|json      output format (default: text)
  -v, --verbose               repeatable: -v adds uberblock rings, -vv adds label nvlists
  -q, --quiet
      --evidence-log FILE     append JSON Lines evidence log
      --no-color
      --debug                 trace every read decision to stderr (docs/DEBUGGING.md)
      --debug-log FILE        the same trace to FILE

Commands:
  scan  DEV...                          what is on these devices/images: labels, pool
                                        name/GUID, vdev GUIDs, TXG window, assembled
                                        topology, missing members
  list  POOLSPEC [--txg N|--before TS] [--diff TXG2] [-r]
                                        datasets/zvols/snapshots at a TXG; for each
                                        destroyed one, the last TXG that still had it
  dump  DATASET POOLSPEC -o OUT.img [--txg N] [--strict] [--key KEYSPEC] [--resume] [-r]
                                        extract a zvol (or object dump of a fs) to a raw
                                        sparse image, verifying every block; prints the
                                        SHA-256 of the output

POOLSPEC:  one or more vdev members, e.g.
           /dev/ada0p3 /dev/ada1p3
           --image disk0.img --image disk1.img
           --pool-guid 0x1234…  (pick among several pools found)
KEYSPEC:   raw:FILE | hex:HEX | hex:@FILE | passphrase:FILE | prompt   (prompt reads stdin; echo is not disabled)
```

Exit codes: `0` success, `1` usage error, `2` evidence unreadable, `3` pool
unrecoverable at requested TXG, `4` the image is not the whole volume —
blocks that could not be read were written as zeros, or `--strict`
aborted at the first one — or `list` or a bulk `dump -r` could not read
part of the dataset tree, or a newer TXG did not read and was passed over
for an older one (F-10, F-20, F-31), `5` refused (would write to evidence, or would
scan a device), `6` interrupted by a signal, the state written (`--resume` continues), `7` the medium refused
a read: a device, not an image, returned an I/O error and the run stopped
there (F-33, N-10).

A run ends with the status it earned whoever reads what it prints. A
reader that leaves — `| head`, `less` quit part way down — and a disk full
under a redirected stream end no run: it does its work, writes its state
and its record, and only a result that standard output could not take,
other than for want of a reader, turns a `0` into `1`.

`4` is not reserved for `--strict`. An image with zero-filled holes is
not the volume, and a caller that reads only the status must not be told
otherwise; the run also says so in its warning, its JSON and its
evidence record. `zvolcarve dump` has always answered this way, and the
two now agree.

Example (UC-1):

```sh
# 1. What is on these disks, and which TXGs are still available?
zvolrescue scan -v /dev/ada0p3 /dev/ada1p3

# 2. When did pool/vm/disk0 disappear, and which TXG still had it?
zvolrescue list /dev/ada0p3 /dev/ada1p3 -r | grep disk0

# 3. Extract it from that TXG, verifying checksums.
zvolrescue dump pool/vm/disk0 /dev/ada0p3 /dev/ada1p3 --txg 4816230 \
    --strict -o /mnt/rescue/disk0.img --evidence-log case42.jsonl
```

### 7.1 Companion tools

Everything marked ◇ in §5 ships as a separate binary that links the same
workspace libraries. Names are provisional; each one is as atomic as the
main tool:

| Tool | Job | Requirements |
|---|---|---|
| `zvoltimeline` | TXG ↔ time ↔ dataset created/destroyed ↔ hostname/hostid; pending-deletion analysis | F-15, F-52 |
| `zvolcarve` | scan raw vdev space for unlinked zvols, score candidates, hand them to `dump` | F-41…F-43 |
| `zvolreport` | consolidated forensic report over the evidence logs of the other tools | F-51 |
| `zvolfiles` | object dump and ZPL file-level recovery from filesystem datasets | F-29, F-30 |

The main binary never gains these as modes. Shared behaviour (evidence
log, JSON output, exit codes, read-only invariants) lives in the
`zvol-common` library so the companions inherit it for free. Each tool is
specified in [COMPANIONS.md](COMPANIONS.md); all of them live in this
repository and workspace (decision D-3, §13).

## 8. Architecture

### 8.1 Language and dependencies

* **Rust** (stable, edition 2021; MSRV = the stable release current at the start of phase 0, bumped deliberately). Rationale: the input is hostile by definition — corrupted metadata must never crash the tool or read out of bounds (N-04), and bounds-checked slice parsing with `Result`-based error propagation gives that by default. `cargo fuzz` covers the §9 fuzzing requirement with one target per parser. A single static binary (`-C target-feature=+crt-static`, or a musl target on Linux) is trivial to drop onto a rescue medium. `rayon` gives data-race-free parallel checksum/decompression (N-08).
* **Pure-Rust decode stack**, so building needs no C toolchain or system libraries: `lz4_flex` (lz4), `ruzstd` (zstd, decode-only), `flate2` with the `miniz_oxide` backend (gzip); `lzjb` and `zle` are reimplemented (trivial).
* Checksums: `fletcher2/4` reimplemented; `sha2`, `blake3` from the RustCrypto family; `skein` (Skein-512-256 MAC keyed with the pool salt) reimplemented in `zfs-ondisk::skein` (~200 lines) because the RustCrypto crate has no keyed mode; `edonr` has no Rust implementation and is ported from OpenZFS (`crates/edonr`, ~250 lines, CDDL, isolated crate); validated against an edonr block of a real `ztest` pool.
* Encryption: `aes-gcm`, `ccm`, `hmac`, `sha1` (RustCrypto); OpenZFS key-wrapping and IV/MAC layout reimplemented. PBKDF2 is the tool's own loop over `hmac`, a round at a time, so that the rounds a pool asks for can be interrupted; the tests hold it to the `pbkdf2` crate and to RFC 6070.
* On-disk structures: `zerocopy` views over `#[repr(C)]` definitions of `blkptr_t`, `dnode_phys_t`, `uberblock_t` etc. — no copying and no `unsafe` in project code; the nvlist (XDR) parser is hand-written.
* CLI: `clap` (derive); JSON: `serde` / `serde_json`; diagnostics: `tracing`.
* Toolchain: `lang/rust` from ports on FreeBSD, `rustup` elsewhere. `#![forbid(unsafe_code)]` in every crate except `zvolrescue-io`, where the few `libc` calls needed for device access are individually reviewed and commented.
* Cross-checking against OpenZFS userland (`zdb`) is done by the integration-test harness running the `zdb` binary and diffing output. There is no FFI to `libzpool`.

### 8.2 Layers (cargo workspace)

```
Cargo.toml              workspace
crates/
  zvolrescue/           the main binary: scan / list / dump
  zvoltimeline/         companion binaries (COMPANIONS.md), one crate each,
  zvolcarve/            added in phases 3–4
  zvolreport/
  zvolfiles/
  zvol-common/          shared CLI plumbing: POOLSPEC parsing, -f/-v/-q, evidence-log
                        records, exit codes, output-path-vs-evidence check
  zvolrescue-io/        read-only device & image access (`BlockSource` trait), partition
                        tables, sparse output writer — the only crate allowed `unsafe`
  zfs-ondisk/           pure parsers: labels, nvlist, uberblocks, blkptr, dnode, ZAP —
                        no I/O, fuzzable in isolation
  zfs-read/             everything that walks a pool through a `BlockSource`:
                          vdev/   vdev tree, mirror/RAIDZ/dRAID reconstruction
                          zio/    DVA resolution, checksums, decompression, decryption
                          dmu/    object sets, dnodes, indirect block walking
                          dsl/    MOS, DSL dirs/datasets, snapshots, TXG selection, diff
                          zvol/   zvol extraction, hole detection, resume
                          zpl/    (later) ZPL file-level recovery
                          carve/  raw scanning and candidate scoring
  edonr/                Edon-R port from OpenZFS (CDDL), isolated with its own LICENSE
fuzz/                   cargo-fuzz targets for every parser in zfs-ondisk and the readers above them
tests/                  fixture-pool integration tests (shell + Rust), one subdirectory per binary
docs/                   SPEC.md, SPEC.uk.md, COMPANIONS.md, COMPANIONS.uk.md, research/
```

Phase 0 creates `zvolrescue`, `zvolrescue-io`, `zfs-ondisk` and an empty
`zfs-read`; `zvol-common` is split out of the main binary when the first
companion tool arrives; modules split into further crates only when
compile times or ownership make it worthwhile.

Every crate above `zvolrescue-io` is pure: it takes a `BlockSource` trait
object and never touches the OS, which makes the reader trivially testable
on in-memory fixtures and portable.

### 8.3 Safety invariants

1. The `BlockSource` trait has read methods only. Its single on-disk implementation lives in `zvolrescue-io`, opens with `O_RDONLY` (plus `O_EXCL` on platforms that honour it for block devices), and is the only place where an input path becomes a file descriptor.
2. Output paths are canonicalised and compared against every input's `st_dev/st_ino`; a match aborts with exit code 5.
3. No `std::process::Command`, no shelling out, no network: `cargo deny` bans networking crates, and a test inspects the release binary's imports for `socket`/`connect`/`execve`.
4. `#![forbid(unsafe_code)]` in every crate except `zvolrescue-io`; each `unsafe` block there carries a `// SAFETY:` comment and is covered by a test.
5. The vdev base (zero point) is never taken on trust from a partition table, a sibling's label or a heuristic: it is used only after at least one on-disk checksum confirmed it (§5.6), and `scan` names the confirming evidence.

## 9. Testing strategy

* **Unit tests** for every on-disk structure parser using golden byte arrays taken from real pools.
* **Fixture pools**, generated in CI on a FreeBSD runner (GitHub Actions `vmactions/freebsd-vm`, or a self-hosted FreeBSD host) and on Linux with OpenZFS:
  * topologies: single, mirror-2, mirror-3 (what `zpool attach` leaves), raidz1-3, raidz2-4, raidz3-5, draid1, and a pool of two mirrors with the MOS on one and the data on the other, since a member's label describes only its own top-level vdev and a read that has to cross tops is a different read;
  * `ashift` 9, 12 and 13 across those topologies: it sets the stride of
    every DVA offset and of the RAIDZ column layout, so a mistake in it
    is not a small mistake — it is the difference between reading the
    right sector and reading a neighbour's. A tool that is only ever
    tried at `ashift=12` has not been tried;
  * datasets: zvols with known pseudo-random content and every compression/checksum combination, sparse zvols, encrypted zvols, deduplicated zvols, snapshots and clones;
  * scenarios: `zfs destroy` then recover at older TXG; `zpool destroy` then recover; one member missing; one member zeroed at the labels; random 1 MiB corruption in data; random corruption in metadata.
  * assertion: SHA-256 of extracted image equals the SHA-256 recorded before destruction.
  * CI builds the mirror and raidz2 fixtures at 9 and at 13 as well as
    at 12, checks that the label reports the `ashift` the pool was made
    with — an image that came out right while the number was read wrong
    would mean the number is not being used — and extracts the volume
    from a raidz2 at 9 with two of four members absent, where the column
    stride has to be right for parity to reconstruct anything.
* **Cross-check**: on hosts with OpenZFS userland, compare `zvolrescue scan -v`/`list` output with `zdb -l`/`zdb -u`/`zdb -d`.
* **The damage matrix, on every push.** One geometry and ten manifests —
  one per damage class, plus the cases that have caught defects — built
  and run in CI in about five minutes; the full matrix over three
  geometries stays a manual run. Every one of the ten must *pass*: the
  script itself fails only on a defect, while `unexpected` means the tool
  no longer does what the redundancy guarantees and `n/a` means a case
  quietly stopped applying and took its coverage with it. Both are the
  silent loss the subset exists to prevent, and both were checked by
  causing them.
* **Fuzzing**: `cargo fuzz` targets (`fuzz/`) for the parsers of `zfs-ondisk` on hostile input — the nvlist, the block pointer, the dnode, the ZAP, the uberblock, every bonus buffer, every decompressor, the partition tables, the superblocks a volume is recognised by — for its arithmetic held to its own rules (the columns of a block on RAIDZ and dRAID and their parity, a set of ranges against a model), and for the readers of `zfs-read` above them: `pool` reads a whole fixture pool the way the programs read one, with its metadata damaged *under* checksums that pass (`zfs_read::damaged`: each block changed before its checksum is taken for the pointer to it, each label before it is sealed, each block of an intent log before the checksum it carries is — what a flipped byte of a finished image never reaches, since the checksum refuses it first); `objects` reads ZAPs and dnode arrays whose blocks are the input; `crypt` an encrypted dataset's keys and blocks; `text` what a run is given by hand (a ddrescue map, a layout in `--hints`, a time, a name); `zil` one block of an intent log, made of the input and sealed after, since a log block is verified by a checksum it carries inside itself. Each starts from well-formed instances (`fuzz/seeds`, written by the example `fuzz-seeds`) and runs for 30 seconds under the address sanitizer in CI on every push; a fuzz build checks arithmetic overflow, which a release build does not, so an offset that wraps is found as a panic there. What `pool` finds is written out as member images by the example `mkdamaged`, and the programs themselves are run over it: `tests/damaged-pools.py` takes the seeds and the corpus, and changes of them once those are done, runs every command of the five over each pool, and holds them to what no input may do — a panic, a hang, memory without bound, an exit status the manuals do not give, a record that is not what is on the disk, a member changed. CI does so after the fuzzing, over what it kept.
* **Static analysis**: `cargo clippy -D warnings`, `cargo fmt --check`, `cargo deny` (licences, advisories, banned crates); Miri on the `zfs-ondisk` unit tests.

### 9.1 The golden image and the damage matrix

The tests above prove that the reader understands the on-disk format. They
do not prove that recovery is *right*, and nothing does unless the correct
answer is known in advance. The recovery test that counts is therefore
built on one principle: **a known-good reference first, damage second, and
the tool's output compared against the reference — never against the
tool's own earlier output.** This also guards against the failure mode of
an implementation developed largely by an AI: without an independent
ground truth, an algorithm is easily tuned to the one case at hand and
mistaken for general.

**Quality over quantity.** One golden image, not many. What must vary is
the *kind of damage and its combinations*, not the data: more images with
different content add build time and no new failure modes. The one image
is made rich enough that every failure mode has something to hit:

* **One pool, several geometries.** A single pool may carry top-level vdevs
  of different kinds (mirror, RAIDZ2, dRAID1 side by side, `zpool create
  -f`); ZFS stripes every dataset across all of them, so one image
  exercises every reconstruction path without three pools.
* **Metadata worth damaging**: zvols of several `volblocksize`s, sparse
  and dense, snapshots, clones, a renamed volume, a destroyed volume and a
  destroyed snapshot, an encrypted dataset with a raw key and one with a
  passphrase, every checksum and compression, gang blocks (low threshold),
  large dnodes, pending deletions.
* **Many versions**: hundreds of TXGs with writes to the volumes between
  snapshots, so the uberblock rings are full, older TXGs point at data
  that has since changed, and `--txg`, `--diff` and carving have history
  to work on.
* **The oracle**, recorded next to the image at build time: SHA-256 of
  every volume at every snapshot and at export, `zdb -d` of every TXG,
  `zdb -l` of every member, `zpool status`, the keys. This is the
  "how it should be" that every comparison is made against.

The image is built by a script in a real kernel environment (one of the
VMs in [REALWORLD-TESTS.md](REALWORLD-TESTS.md)) and is then immutable:
it is an artifact identified by its SHA-256, regenerable from the script,
and never edited by hand.

**Damage is applied, not stored.** Every damage case is a declarative
manifest — member, byte range, pattern (zeros, random bytes, a shift by N
sectors, an older copy of the same structure written over the newer one,
single bit flips), possibly several ranges on several members — applied to
a temporary copy at test time. What a practitioner would do in a hex
editor is thereby written down once and reproduced exactly. The catalogue
of damage classes (labels: one, the front pair, the rear pair, all four,
only `vdev_phys`, only the rings, partial rings with a forged txg;
partition: rewritten GPT, shifted start, truncated tail, re-created with
another size; metadata: MOS, dnode blocks, indirect blocks, property ZAPs,
the crypto key object; data: a RAIDZ column, both mirror halves in
different places, a gang header, an encrypted block; whole member missing;
a member replaced by an *older copy of itself*) is authored from ZFS's
redundancy semantics, independently of the tool's current code.

**Combinatorics.** Classes are run singly, then in pairs and triples across
members and geometries; hundreds of runs at seconds each. Each run lands
in exactly one of four outcomes, and the expected outcome is derived from
the redundancy that ZFS itself guarantees for that combination, not from
what the tool happens to do:

1. recovered bit-exact (hash equals the oracle);
2. recovered through reconstruction, with the reconstruction visible in the
   evidence log;
3. refused cleanly (exit 3) with no partial output presented as good;
4. anything else — a tool defect.

The read-only invariant is asserted on every run: the hashes of the damaged
input copies are unchanged afterwards. A held-out subset of combinations is
kept out of development and run only at release time.

**Separate repository.** The image, its oracle and the damage manifests
live in their own repository (`zvolrescue-testdata`), so that multi-GiB
artifacts never enter this one. This repository holds the build script,
the expected SHA-256 of the image, and the CI job that fetches the image
and runs the matrix.

## 10. Delivery phases

| Phase | Deliverable | Requirements | Acceptance |
|---|---|---|---|
| **0 — Bootstrap** | Repo skeleton, this spec, CI on FreeBSD + Linux, fixture-pool generator, `scan` (labels, uberblocks, pool assembly) | F-01…F-04, N-01, N-02 | Correct label/uberblock/topology output for all fixture topologies; matches `zdb -l/-u`. |
| **1 — MVP** | `list`, `dump` for single/mirror pools; lz4/zstd/gzip/lzjb/zle/off; fletcher/sha256; JSON output; evidence log; output hashes | F-10…F-13, F-20…F-23, F-33, F-40, F-50, F-53, F-54 | UC-1 and UC-4 pass on mirror fixtures: destroyed zvol recovered bit-exact from an older TXG. |
| **2 — Redundancy & integrity** | RAIDZ1/2/3 reconstruction, dRAID, all checksums, gang/embedded blocks, `--strict`, `--resume`, bulk `-r` | F-24…F-26, F-31, F-32, F-05, F-06 | UC-2 passes: zvols recovered from a raidz2 fixture with one member missing and another corrupted. |
| **3 — Forensics** | Encrypted datasets with key (main binary); first companion tools: `zvoltimeline`, `zvolcarve`, `zvolreport` | F-27; ◇ F-15, F-41, F-42, F-51, F-52 | UC-3 passes: full report with hash chain; carved zvol recovered after uberblocks were rolled past it. |
| **4 — Filesystems** | Companion tool `zvolfiles`: object dump of fs datasets, then ZPL file-level recovery | ◇ F-29, F-30, F-43 | Files from a destroyed filesystem dataset recovered with correct names, sizes and hashes. |
| **Later** | TUI, `zfs send` stream output, plugins for guest-fs carving, submission of the port to the FreeBSD ports tree and of the PKGBUILD to the AUR; a separate imaging tool for failing media, outside this repository — map-driven, in `ddrescue`'s map format so this tool reads it unchanged, with read strategies by zone and surface and rules for when to stop (§3.2, N-10) | — | — |

Version numbering: phases 0–4 shipped as `0.N.x`, and the tag that
closed the functional rows was `v0.8.5`. What remains is measured in
three more tags. `v0.9.0` is the audit release: `cargo deny` and the
binaries' import tables checked on every push, the parsers fuzzed, Miri
on the unit tests, signed release files (§8.3, §9, N-07); `v0.9.1` drew
the line between physical and logical recovery — this tool reads healthy
media, a device's first refused read stops the run, nothing is read
twice (N-10, F-33). `v0.9.5` is the measured release: memory and
throughput on dense fixture volumes in CI, every push (N-03, N-08), the
zstd decoder against libzstd (§12 Q3, D-8), reproducibility checked byte
for byte (N-05), deduplicated volumes in the fixtures (F-28), and a
healthy raidz stripe read from its data columns alone. `v0.9.6` closed
the two doors a review of that line found still open: a device that
refused a read is closed for the rest of the run in the io layer itself,
so no reader around the pool reader can reach it again, and a refusal on
the way to the dataset is exit 7 with the incident on record on a single
volume too, not only in a bulk run. `v0.9.7` is the interruptible
release: a SIGINT ends `dump`, the carver's scan and dump, and the file
extractor at the next block, chunk or entry with the state written and
exit 6, as §7 had promised since 0.1 (F-32, COMPANIONS §1.2); and the
first real-kernel environment of the matrix — Debian with `zfs-dkms` and
loop devices — is a script whose every oracle comes from OpenZFS alone.
`v0.9.8` is the packaged release: that script passes on Ubuntu's
in-tree module and on Debian's `zfs-dkms`, the two defects it found are
fixed, the FreeBSD binary is static and runs on 14 as well as 15, and
every program has a manual page and a port, a `.deb` and a PKGBUILD
that CI builds and installs on every push. `v0.9.9` is the golden
image release: the damage matrix of §9.1 runs in CI over an image a
real kernel built, every expectation enforced, the tool reads OpenZFS
2.4's dynamic gang headers that image found it did not know, and the
real-kernel matrix spans Ubuntu 26.04 and 24.04, Debian 13 and 12,
FreeBSD 15.1 and 14.5, the mfsBSD 14.2 rescue image, and any machine
of your own over ssh. `v0.9.10` closes the catalogue: the golden image
is published from the run that built it and the matrix runs against it
pinned, every Monday on its own; every shape the manifests name is
placed — a member replaced by an older copy of itself, blocks below the
object set, copies on the dRAID found by content — the last two classes
of §9.1 have manifests, every one of the 61 applies, and `list` passes
over a verified TXG with nothing behind it the way `dump` does (F-10).
`v0.9.11` bounds the zstd decoder: `ruzstd` 0.9.1, after an advisory
(RUSTSEC-2026-0344) showed that a crafted block under 128 KiB could make
0.9.0 allocate gigabytes — a pool is hostile input (N-03, N-04).
`v0.9.12` closes what a review of the code found: every file a run
writes is checked against everything it reads, a forged geometry, dnode
or file name no longer takes a tool down, and what a run could not do
is said rather than left out (§8.3, N-03).
`v0.9.15` reads the file systems OpenZFS itself writes (Z-02), holds a
report to its logs and every extracted file to its hash (R-02, R-04),
resumes a dump stopped by a full disk with what it lost (F-32), and
exits with the codes §7 names, an argument that does not parse among
them.
`v0.9.16` reads pools as other machines wrote them — a big-endian
host's small blocks and directories, a dRAID with a distributed spare
in for a failed disk (F-25) — looks where the pool kept twice what a
ddrescue map refused (F-72), writes a dRAID's label from its hints
(F-67), keeps on a bulk resume the images already finished (F-31,
F-32), and tells a `zfs promote` in the history (T-03).
`v0.9.17` reads a transaction group from before a device removal
(F-69) and the pool checkpoint (F-10), counts apart the blocks that
carry no checksum and says what an intent log holds unapplied (F-20),
writes with `scan --emit-label` the pool's own label (F-67) from hints
that give each top-level vdev its ashift (F-65), tells the line a
rewind left behind by what its groups hold and not by their dates, and
names carved candidates by the datasets the object-set headers of
`zvolcarve roots` give (F-64).
`v0.9.18` reads a pool no uberblock is left of at those headers, in
every program that reads a pool (F-64), and searches a raidz's member
order from them (F-66), so that a pool with neither label nor
uberblock is read through a layout given by hand (F-65) with its
order not known; it lists a dnode found in two copies of its block
once, and a report names the run of each extraction (R-02).
`v0.9.19` is judged, every program of it, against what OpenZFS says of
sixteen published pools ([REALWORLD-TESTS.md](REALWORLD-TESTS.md)), and
is fuzzed in its readers as well as its parsers; it reads through
`--hints` the gang headers OpenZFS 2.4 writes and reports from `scan`
the pool a layout gives (F-65), ends 4 where the newest transaction
group did not read and an older one was used (F-10, F-20), tells an
encrypted block with no checksum from its copies by its MAC (F-21),
and reports the pool's features in `list` (F-12).
`v0.9.20` reads a gang block and its header past as many members as
their vdev can lose (F-26), which `v0.9.19` did not where two members
of a raidz2 held other bytes than the pool's, and is judged against
twenty-two published pools: one of gang blocks on a single raidz2
found that, and with it came a raidz3 beside a dRAID of double parity
in two builds, the second with its distributed spare at work, and
pools OpenZFS 2.1 and 2.2 themselves made.
`v0.9.21` ends every run with the status it earned, whoever reads what
it prints (§7); a bulk `dump -r` names what of the dataset tree did not
read, and ends 4 over it (F-31); and the programs themselves are run
over the damaged pools the fuzzer keeps (§9).
`v0.9.22` finds the MOS's header where it is stored compressed, as a
pool of 512-byte sectors stores it, and where it is one kilobyte or two
long (F-64); a header is of the transaction group its pointers lead
to, for `zvolcarve roots` as for the programs `--roots` is given to
(F-10); and a scan of raw space stopped and resumed is the scan done
in one pass, on a mirror as well (COMPANIONS C-08).
`v0.9.23` gives a layout written by hand a place for a vdev that was
taken out of the pool, `hole` or `indirect` (F-65), and asks which vdevs
were taken out of the newest transaction group at which the pool's
configuration reads, the one the pool is then read at (F-69); a dnode
has the blocks its tree addresses, whatever its largest block id says
(COMPANIONS C-12).
`1.0.0` is the full release, and waits for what no CI can supply: three real-world incidents with
documented outcomes ([REALWORLD-TESTS.md](REALWORLD-TESTS.md#incidents)
says what counts as one, what its record holds and how one is taken
down; none is recorded yet). The
packaging it also waited for — a FreeBSD port, a `.deb`, an AUR
PKGBUILD, a manual page for every program — is built and installed in
CI on every push (E4), with the submission of the port to the ports tree
and of the PKGBUILD to the AUR still to do; the open questions of §12
are settled (D-8 to D-11).

## 11. Risks and mitigations

| Risk | Mitigation |
|---|---|
| On-disk format details are under-documented; only source of truth is OpenZFS source. | Keep a `docs/research/ondisk-notes.md` with references to OpenZFS source lines per structure; cross-check with `zdb` in CI. |
| Feature flags evolve (e.g. new compression, `raidz_expansion`, `blake3`). | Feature-flag matrix in `scan`/`list` output; refuse gracefully on unknown *read-incompatible* features, warn on unknown read-compatible ones. |
| Edon-R has no Rust implementation; porting it brings CDDL code into a BSD-3 repository. | Isolate the port in `crates/edonr/` with its own LICENSE file, expose it behind a cargo feature, document it in `LICENSE.third_party`. |
| Recovery window is short (freed blocks get reused). | Documentation front-page instruction: *stop writing to the pool now, export it, image the disks*. `scan` prints the age of the oldest usable uberblock immediately. |
| Feature pressure turns the main binary into a Swiss-army knife. | §3.0 is binding: a new capability that is not needed to get a dataset out becomes a companion binary, reviewed against the ◇ list in §5. |
| Users expect in-place repair. | The tool name, README and `--help` state clearly that it never writes to the pool; point to `zpool import -F/-T` for that use case. |

## 12. Open questions

1. Should phase 1 target FreeBSD *only* to move faster, with Linux CI added in phase 2? (Proposal: Linux CI from phase 0 — fixture generation is easier there and it keeps the code portable from day one.) — *Settled by D-9: as proposed; both platforms from the start, both shipped.*
2. RAIDZ expansion (`raidz_expansion` feature) reflowed layouts — support in phase 2 or defer? — *Settled by D-10: deferred past 1.0.0; refused with the reason (F-70).*
3. `ruzstd` (pure Rust, decode-only) vs. `zstd` (bindings to libzstd): pure Rust keeps the static build trivial but is slower. Benchmark on phase 1 fixtures; a cargo feature can offer both. — *Settled by D-8: measured, `ruzstd` stays.*
4. Crate naming and publication: keep `zfs-ondisk` / `zfs-read` as internal workspace members, or publish them to crates.io as reusable libraries once the API settles? — *Settled by D-11: internal, `publish = false`, asked again after 1.0.0.*

## 13. Decision log

Decisions taken during the draft phase, so the open questions in §12 do
not have to be re-argued.

| ID | Date | Decision | Why |
|---|---|---|---|
| D-1 | 2026-09-06 | Implementation language is **Rust**. | Hostile input (N-04), fuzzing, static single binary, pure-Rust decode stack; see §8.1. |
| D-2 | 2026-09-06 | The main binary is **atomic**: `scan` / `list` / `dump` only (§3.0). | One job, composable; everything else is a companion tool. |
| D-3 | 2026-09-06 | Companion tools live in the **same repository and cargo workspace**, one crate per binary. | One version, one release, one CI, one port; shared `zvol-common`; specified in [COMPANIONS.md](COMPANIONS.md). |
| D-4 | 2026-09-07 | The binary does **not link OpenZFS** (`libzpool`, `libzfs`, `libzfs_core`); on-disk primitives are reimplemented, and OpenZFS userland (`ztest`, `zdb`) is used only as an **oracle in tests**. | `libzpool` is the kernel SPA built for userland: no stable ABI (soname bumps, private headers), it drags in the whole pool machinery instead of raw reads, needs a C toolchain and a matching OpenZFS version on every target (mfsBSD, FreeBSD 14/15, Debian, Ubuntu ship different ones), and a forensic reader should not depend on the code whose failure it is investigating. `libzfs_core` only speaks to a running kernel. The duplicated code is small (skein ≈200 lines, edonr ≈250, lzjb/zle ≈100) and each piece is validated against real `ztest` pools in CI. |
| D-5 | 2026-09-08 | The vdev base is a **verified** quantity, not a configured one: labels, partition tables and sibling configs only propose it; an on-disk checksum (uberblock label verifier, pointer→block checksum, gang verifier) must confirm it before any address is resolved (§5.6, F-60–F-67). | A wrong base silently produces plausible garbage; a checksum makes it impossible. Only the truly bare case (all rings gone) needs a full scan, and that scan is shared with carving. |
| D-6 | 2026-09-08 | The bare-device case is solved as a **semi-automatic** workflow — user-supplied layout hints (a virtual `vdev_phys`), enumeration of what the hints leave open, checksum confirmation, export of the confirmed label (F-65–F-67) — and fully automatic topology inference (F-63) is only a "could". | Practitioner feedback: by hand the case reduces to editing a label template, after which standard tooling walks the metadata; the topology guess is what resists reliable automation. Keeping the human there and automating the enumeration (hundreds of permutations settled by checksums in seconds) is where a tool beats a hex editor. |
| D-7 | 2026-09-08 | Recovery correctness is tested against **one golden image with a recorded oracle and a catalogue of damage manifests** applied combinatorially (§9.1); test data lives in a separate repository (`zvolrescue-testdata`). | A recovery test is only meaningful when the right answer is known beforehand; comparing against the tool's own output tunes the algorithm to the case at hand. Diversity must come from the kinds and combinations of damage, not from more images with different content, which add time and no failure modes. Multi-GiB artifacts do not belong in the source repository. |
| D-8 | 2026-09-18 | zstd is decoded by **`ruzstd`, pure Rust**, and no libzstd binding is offered (§12 Q3). | Measured, not assumed: `tests/zstd-bench.sh` (run on every push) cuts a fixture volume's bytes into 128 KiB blocks, compresses them with the `zstd` command and decodes them through the reader's own decoder against the originals; libzstd's own benchmark runs on the same bytes. On the fixture text at level 3, `ruzstd` decodes about 400 MB/s on one thread and libzstd about 1 GB/s — a third of the speed. A third of libzstd is still more than a spinning disk or a SATA SSD delivers, and this tool reads media (N-08 is a ratio to the *disk's* rate); decode is not where a run's time goes. The binding would cost the static, toolchain-free build (§8.1, D-1) on every target for a gain only an NVMe source could show. If such a source ever makes the decoder the bottleneck, a cargo feature can add the binding then, with this benchmark to show the difference. |
| D-9 | 2026-09-22 | **Linux CI from phase 0, FreeBSD beside it from the start, both shipped** (§12 Q1). No FreeBSD-only phase existed. | The proposal in the question is what happened: fixture generation and the userland cross-check against `ztest`/`zdb` live in Linux CI, where they are easiest, and the code stayed portable from the first commit because it was built on both every push — a Linux job, a FreeBSD 15 job on the ports `rust`, a FreeBSD 14 job as best effort. FreeBSD remains the primary target (N-06) and the rescue medium the tool is for (mfsBSD); every release carries static Linux binaries and FreeBSD binaries, signed the same way (N-07). Nothing was gained by narrowing, and a Linux-only start would have had to be undone. |
| D-10 | 2026-09-22 | **`raidz_expansion` is deferred past 1.0.0; a pool with it active is refused, and the refusal says why** (§12 Q2, F-70). | A widened raidz has its rows reflowed: a block's columns are no longer where the original geometry puts them, so reading it with that geometry returns the wrong bytes while the checksums do not object, being the checksums of other blocks. That is the worst failure this tool can have, a silent one, and the feature list of §F-70 names it as known and not implemented for exactly that reason. Support would need the reflow's offset and the two geometries side by side, a fixture that reproduces a real expansion, and a real expanded pool (OpenZFS 2.3, FreeBSD 15) in the real-world matrix to cross-check against `zdb` — none of which exists, and no pool measured against this build has had the feature active. Until that pool is on the matrix, an honest refusal with the reason is worth more than code trusted on reasoning alone. *2026-10-07: that pool is on the matrix now — FreeBSD 15.1's kernel expands a raidz1 in REALWORLD-TESTS C12, and since 2026-10-10 Ubuntu 26.04's and Debian 13's kernels do the same; the refusal is checked against all three. Reading it is still to build, against those pools.* |
| D-11 | 2026-09-22 | **The library crates stay internal workspace members; nothing is published to crates.io before 1.0.0, and every crate says `publish = false`** (§12 Q4). Names are kept. | The API is not settled: v0.9.6 alone changed the pool spec, the open options and the ledger that every crate shares, and 1.0.0 waits on real-world incidents that may change more. Publishing freezes names and signatures and opens a release channel nobody has asked for, beside the one that exists — signed binaries for every platform (N-07). Anyone who needs the libraries today can depend on the workspace by `git`. The question is asked again after 1.0.0, with a settled API and users of it to ask. |

## 14. References

* OpenZFS source: `module/zfs/`, `include/sys/{spa,vdev,zio,dmu,dsl_*,zap}*.h`
* *ZFS On-Disk Specification* (Sun, 2006) — outdated but still the only prose description of labels, uberblocks, DMU and DSL.
* `zdb(8)`, `zpool-import(8)` (`-F`, `-T`, `-X` semantics)
* Related tools to compare against in `docs/research/`: `zfs_revert`, Klennet ZFS Recovery, UFS Explorer, ReclaiMe, `zfs-fuse`.
