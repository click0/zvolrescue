#!/usr/bin/env bash
# The real-world matrix on a real kernel ZFS, with file-backed devices
# (docs/REALWORLD-TESTS.md, "Running the matrix on a kernel ZFS").
#
# The cheapest environment with a real kernel ZFS: pools the kernel
# itself made, on loop devices (Linux) or md devices (FreeBSD), which
# are devices as far as the tool is concerned (SPEC N-10: a device, not
# an image). Every oracle comes from OpenZFS — the zvol as the kernel
# reads it before export, `zdb -d`, `zdb -lu` and `zfs get` — never from
# zvolrescue.
#
#   Debian/Ubuntu: apt install zfsutils-linux zfs-dkms dmsetup strace python3
#   FreeBSD:       pkg install bash python3        (ZFS, gpart, gnop, gconcat
#                                                   and truss are in base)
#   sudo bash tests/realworld/kernel-matrix.sh /var/tmp/rw [./target/release/zvolrescue]
#
# Runs as root in a scratch directory (sparse member files and the
# images the tool writes: about 6 GiB of disk), creates only pools whose
# names begin with `zrw`, refuses to start if any such pool exists, and
# tears down its own devices on exit. Nothing it does touches another
# pool.
#
# Output: WORKDIR/results.txt (one line per scenario), WORKDIR/env.txt,
# WORKDIR/evidence.jsonl (every run of the tool), WORKDIR/row.md (the
# Results row for the matrix), WORKDIR/out/*.log for failures. Exit 0
# when every attempted scenario passed, 1 otherwise.
#
# What it covers: A1 A2 A3 B1 B2 B3 B4 B5 B6 B7 B8 B9 C1 C2 C3 C4 C5 C6
# C7 C8 C9 C10 C11 C12 C13 D1 D2 D3 D4 D5 D6 D7 D8 F7 G5 H1 H2. C12 needs
# OpenZFS 2.3 (`raidz_expansion`) and C13 OpenZFS 2.4
# (`dynamic_gang_header`); each is skipped with a note where its feature
# does not exist. B7 is skipped when this zpool does not build dRAID. H1
# and H2 rehearse the path an incident takes (incident.sh, beside this
# script; skipped when it is not there). What a file-backed
# device cannot give — E1, E2 (a disk's read rate), F1–F6 and F8–F10 (sector
# sizes, controllers, bridges) — is not attempted and stays ☐.
set -u

WORK=${1:?work directory}
ZR=${2:-./target/release/zvolrescue}
ZR=$(readlink -f "$ZR")
REPORT=$(dirname "$ZR")/zvolreport
# The script an incident on a real pool is taken down with; H1 and H2
# rehearse it here, and are skipped when it did not travel with this one.
INCIDENT=$(dirname "$(readlink -f "$0")")/incident.sh
SEED=zvolrescue-realworld-2026
P=zrw   # pool name prefix
mkdir -p "$WORK/img" "$WORK/out"
WORK=$(cd "$WORK" && pwd)
EV=$WORK/evidence.jsonl
: > "$WORK/results.txt"
: > "$EV"

say() { printf '\n== %s\n' "$*"; }
die() { printf 'kernel-matrix: %s\n' "$*" >&2; exit 1; }

# ---------------------------------------------------------------- platform
# Everything that differs between Linux and FreeBSD, and nothing else.
# The scenarios below speak only through these.
OS=$(uname -s)
case $OS in
Linux)
    DEVKIND="loop devices"
    NEED="zpool zfs zdb losetup sfdisk dmsetup sha256sum sha1sum md5sum python3 openssl blockdev runuser"
    TRACER=strace
    # Ganging forced for C13: every allocation above SIZE bytes is ganged,
    # PCT percent of the time (OpenZFS 2.2 added the percentage; older
    # modules gang every one and have no knob to say otherwise).
    gang_force() { echo "$1" > /sys/module/zfs/parameters/metaslab_force_ganging; echo "$2" > /sys/module/zfs/parameters/metaslab_force_ganging_pct 2>/dev/null || true; }
    gang_default() { cat /sys/module/zfs/parameters/metaslab_force_ganging; cat /sys/module/zfs/parameters/metaslab_force_ganging_pct 2>/dev/null || echo 3; }
    load_zfs() { [ -e /dev/zfs ] || modprobe zfs 2>/dev/null; [ -e /dev/zfs ]; }
    module_from() { if dkms status 2>/dev/null | grep -q '^zfs'; then echo zfs-dkms; else echo "in-tree module"; fi; }
    attach_file() { losetup --find --show "${@:2}" "$1"; }     # attach_file FILE [losetup options]
    detach_dev() { losetup -d "$1" 2>/dev/null; }
    devsize() { blockdev --getsize64 "$1"; }
    fsize() { stat -c %s "$1"; }
    as_nobody() { runuser -u nobody -- "$@"; }
    DIGESTS="sha256sum sha1sum md5sum"
    # make_gpt DEV: a GPT with one partition of the type ZFS uses, the
    # partition's device on stdout (when it appears).
    make_gpt() {
        echo 'type=6A898CC3-1DD2-11B2-99A6-080020736631' | sfdisk --quiet --label gpt "$1" >/dev/null
        partprobe "$1" 2>/dev/null || partx -a "$1" 2>/dev/null || true
        echo "${1}p1"
    }
    GPT_TOOL=sfdisk
    # bad_dev_create MEMBER FILE SECTOR: MEMBER with 8 sectors from SECTOR
    # refusing every read (EIO); the device in $BAD_DEV.
    bad_dev_create() {
        size=$(( $(devsize "$1") / 512 ))
        printf '0 %s linear %s 0\n%s 8 error\n%s %s linear %s %s\n' "$3" "$1" "$3" "$(( $3 + 8 ))" "$(( size - $3 - 8 ))" "$1" "$(( $3 + 8 ))" | dmsetup create zr-bad || return 1
        BAD_DEV=/dev/mapper/zr-bad
    }
    bad_dev_remove() { dmsetup info zr-bad >/dev/null 2>&1 && dmsetup remove zr-bad; }
    trace() { out=$1; shift; strace -f -y -e trace=pread64 -o "$out" "$@"; }
    ;;
FreeBSD)
    DEVKIND="md devices"
    NEED="zpool zfs zdb mdconfig gpart gnop gconcat diskinfo sha256 sha1 md5 python3 openssl truss chroot"
    TRACER=truss
    gang_force() { sysctl "vfs.zfs.metaslab.force_ganging=$1" >/dev/null; sysctl "vfs.zfs.metaslab.force_ganging_pct=$2" >/dev/null 2>&1 || true; }
    gang_default() { sysctl -n vfs.zfs.metaslab.force_ganging; sysctl -n vfs.zfs.metaslab.force_ganging_pct 2>/dev/null || echo 3; }
    load_zfs() { [ -e /dev/zfs ] || kldload zfs 2>/dev/null; [ -e /dev/zfs ]; }
    module_from() { echo "base system"; }
    attach_file() { md=$(mdconfig -a -t vnode -f "$1") || return 1; echo "/dev/$md"; }
    detach_dev() { mdconfig -d -u "${1#/dev/}" 2>/dev/null; }
    devsize() { diskinfo "$1" | awk '{print $3}'; }
    fsize() { stat -f %z "$1"; }
    as_nobody() { chroot -u nobody / "$@"; }
    DIGESTS="sha256 -q|sha1 -q|md5 -q"
    make_gpt() {
        gpart create -s gpt "${1#/dev/}" >/dev/null && gpart add -a 1m -t freebsd-zfs "${1#/dev/}" >/dev/null
        echo "${1}p1"
    }
    GPT_TOOL=gpart
    # Three md devices over the member's file, a gnop window over each
    # (the middle one failing every read), and gconcat joining them back
    # into one device the size of the member.
    BAD_MDS=""
    bad_dev_create() {
        size=$(devsize "$1"); at=$(( $3 * 512 ))
        for _ in 1 2 3; do m=$(mdconfig -a -t vnode -f "$2") || return 1; BAD_MDS="$BAD_MDS $m"; done
        set -- $BAD_MDS
        gnop create -o 0 -s "$at" "$1" || return 1
        gnop create -e 5 -r 100 -o "$at" -s 4096 "$2" || return 1
        gnop create -o $(( at + 4096 )) -s $(( size - at - 4096 )) "$3" || return 1
        gconcat create zrbad "$1.nop" "$2.nop" "$3.nop" || return 1
        BAD_DEV=/dev/concat/zrbad
    }
    bad_dev_remove() {
        [ -e /dev/concat/zrbad ] && gconcat destroy zrbad
        for m in $BAD_MDS; do [ -e "/dev/$m.nop" ] && gnop destroy "$m.nop"; mdconfig -d -u "$m"; done
        BAD_MDS=""
    }
    trace() { out=$1; shift; truss -f -o "$out" "$@"; }
    ;;
*) die "$OS: this script knows Linux and FreeBSD" ;;
esac
os_pretty() { if [ -r /etc/os-release ]; then (. /etc/os-release && echo "$PRETTY_NAME"); else uname -sr; fi; }
nbytes() { # 24M → 25165824
    case $1 in *K) echo $(( ${1%K} * 1024 )) ;; *M) echo $(( ${1%M} * 1048576 )) ;; *G) echo $(( ${1%G} * 1073741824 )) ;; *) echo "$1" ;; esac
}
sha_stdin() { openssl dgst -sha256 -r | cut -d' ' -f1; }
words() { echo $#; }
lines() { wc -l < "$1" | tr -d ' '; }

# ---------------------------------------------------------------- checks
[ "$(id -u)" = 0 ] || die "run as root (zpool and the device tools need it)"
[ -x "$ZR" ] || die "$ZR is not executable (build with cargo build --release)"
for c in $NEED; do
    command -v "$c" >/dev/null || die "$c not found"
done
load_zfs || die "the zfs kernel module is not loaded and would not load"
if zpool list -H -o name 2>/dev/null | grep -q "^$P"; then
    die "a pool named $P* is already imported; this script only ever creates and destroys those, so export or destroy it first"
fi
HAVE_TRACE=1; command -v "$TRACER" >/dev/null || HAVE_TRACE=0

{
    echo "date: $(date -u +%Y-%m-%d)"
    echo "os: $(os_pretty)"
    echo "kernel: $(uname -r)"
    echo "zfs: $(zfs version 2>/dev/null | tr '\n' ' ')"
    echo "tool: $("$ZR" --version)"
    echo "tracer: $TRACER $HAVE_TRACE"
} | tee "$WORK/env.txt"
ZFS_VER=$(zfs version 2>/dev/null | sed -n 's/^zfs-\([0-9][0-9.]*\).*/\1/p' | head -n 1)
# The module's version where it differs from userland's (Ubuntu ships a
# newer in-tree module than its tools), and where the module came from.
KMOD_VER=$(zfs version 2>/dev/null | sed -n 's/^zfs-kmod-\([0-9][0-9.]*\).*/\1/p' | head -n 1)
[ -z "$KMOD_VER" ] || [ "$KMOD_VER" = "$ZFS_VER" ] || ZFS_VER="$ZFS_VER (kmod $KMOD_VER)"
MODULE_FROM=$(module_from)
TOOL_VER=$("$ZR" --version | awk '{print $2}')

# ---------------------------------------------------------------- teardown
# Every device mkloop made, one per line. A file and not a variable:
# mkloop runs in a command substitution, and a variable set there is
# gone when it returns.
DEVLIST=$WORK/devices.list
: > "$DEVLIST"
POOLS=""
cleanup() {
    set +e
    for p in $POOLS; do
        zpool list -H -o name "$p" >/dev/null 2>&1 && zpool export "$p" >/dev/null 2>&1
    done
    bad_dev_remove
    while read -r l; do detach_dev "$l"; done < "$DEVLIST"
}
trap cleanup EXIT

# ---------------------------------------------------------------- helpers
# A device over a sparse file. Prints the device.
mkloop() { # mkloop NAME SIZE [losetup options, Linux only]
    truncate -s "$2" "$WORK/img/$1.img"
    dev=$(attach_file "$WORK/img/$1.img" "${@:3}") || die "could not attach $1"
    echo "$dev" >> "$DEVLIST"
    echo "$dev"
}
# Deterministic bytes: AES-CTR keystream keyed by SEED and a label.
stream() { # stream LABEL BYTES
    key=$(printf '%s:%s' "$SEED" "$1" | openssl dgst -sha256 | awk '{print $NF}')
    head -c "$(nbytes "$2")" /dev/zero | openssl enc -aes-256-ctr -K "$key" -iv 00000000000000000000000000000000 2>/dev/null
}
zdev() { echo "/dev/zvol/$1"; }
wait_dev() {
    i=0; while [ ! -e "$1" ] && [ $i -lt 100 ]; do sleep 0.1; i=$((i+1)); done
    [ -e "$1" ] || die "device $1 did not appear"
}
wait_dev_soft() { # the same, as a verdict rather than an exit
    i=0; while [ ! -e "$1" ] && [ $i -lt 100 ]; do sleep 0.1; i=$((i+1)); done
    [ -e "$1" ]
}
# A property value this ZFS does not have (blake3 needs OpenZFS 2.2)
# skips its volume with a note instead of ending the run.
NOT_HERE_C1=""; NOT_HERE_C2=""; NOT_HERE_C3=""
fill() { # fill POOL/VOL BYTES [SEEK_MIB]  — deterministic content
    wait_dev "$(zdev "$1")"
    stream "$1@${3:-0}" "$2" | dd of="$(zdev "$1")" bs=1M seek="${3:-0}" conv=notrunc,fsync status=none
}
oracle() { # oracle POOL/VOL → sha256 of the whole volume as the kernel reads it
    wait_dev "$(zdev "$1")"
    dd if="$(zdev "$1")" bs=1M status=none | sha_stdin
}
declare -A DEVS   # pool → its devices, for the import check at the end
newpool() { # newpool NAME "DEVICES" [-o|-O prop=value]... VDEV-SPEC... — records it for teardown
    name=$1; POOLS="$POOLS $name"; DEVS[$name]=$2; shift 2
    opts=()
    while [ $# -gt 0 ]; do case $1 in -o|-O) opts+=("$1" "$2"); shift 2 ;; *) break ;; esac; done
    zpool create -f "${opts[@]}" "$name" "$@" || die "zpool create $name failed"
}
import_args() { for d in ${DEVS[$1]}; do printf -- '-d %s ' "$d"; done; }
export_pool() { # a zvol just tasted by the OS can hold the pool busy for a moment
    zpool sync "$1"
    zpool export "$1" 2>/dev/null || { sleep 2; zpool export "$1"; } || die "zpool export $1 failed"
    sync
}
run() { # run LOG ARGS... — the tool with the evidence log; exit code in $code
    log=$WORK/out/$1.log; shift
    "$ZR" --evidence-log "$EV" "$@" >"$log" 2>"$log.err"; code=$?
}
sha_of() { sha_stdin < "$1"; }
jsonq() { python3 -c "import json,sys; d=json.load(sys.stdin); $1"; }

PASSED=""; FAILED=""; SKIPPED=""
result() { # result ID PASS|FAIL|SKIP note
    printf '%s %s %s\n' "$1" "$2" "$3" | tee -a "$WORK/results.txt"
    case $2 in
        PASS) PASSED="$PASSED $1" ;;
        FAIL) FAILED="$FAILED $1" ;;
        SKIP) SKIPPED="$SKIPPED $1" ;;
    esac
}
# dump_matches ID POOL/VOL EXPECTED_SHA DEVS... [-- more options]: the
# image's hash equals the kernel's, from the devices given (members may
# be left out).
dump_matches() {
    id=$1; vol=$2; want=$3; shift 3
    out=$WORK/out/$id.img; rm -f "$out"
    run "$id-dump" -f json dump "$vol" "$@" -o "$out"
    got=$(jsonq 'print(d["volumes"][0]["sha256"])' < "$WORK/out/$id-dump.log" 2>/dev/null)
    file=$(sha_of "$out" 2>/dev/null)
    if [ "$code" = 0 ] && [ "$got" = "$want" ] && [ "$file" = "$want" ]; then
        return 0
    fi
    echo "   $id: dump exit $code, reported $got, file $file, kernel $want" >&2
    return 1
}
# partial_matches IMG REF LOG: an exit-4 image tells the truth about what
# it lost — it is REF (the volume as the kernel read it) with exactly the
# blocks LOG lists under "bad" zeroed, and its hash is the one reported.
partial_matches() {
    python3 - "$1" "$2" "$3" <<'PY'
import hashlib, json, sys
img, ref, log = sys.argv[1:]
v = json.load(open(log))["volumes"][0]
data = bytearray(open(ref, "rb").read())
for b in v["bad"]:
    data[b["offset"]:b["offset"] + b["len"]] = bytes(b["len"])
want = hashlib.sha256(data).hexdigest()
got = hashlib.sha256(open(img, "rb").read()).hexdigest()
if got == want == v["sha256"]:
    print("%d of %d blocks lost" % (v["blocks_zeroed"], v["blocks_total"]))
    sys.exit(0)
print("image %s, reference with the bad blocks zeroed %s, reported %s" % (got, want, v["sha256"]), file=sys.stderr)
sys.exit(1)
PY
}
# datasets_match ID POOL DEVS...: `list -r` names and creation TXGs equal
# `zdb -e -d` over the backing files (a loop device and its file are the
# same bytes; zdb reads the files, the tool reads the devices).
datasets_match() {
    id=$1; pool=$2; shift 2
    zdb -e -p "$WORK/img" -d "$pool" 2>/dev/null | python3 -c '
import re,sys
for l in sys.stdin:
    m = re.match(r"Dataset (\S+) \[(\w+)\], ID \d+, cr_txg (\d+)", l)
    if m and m.group(1) != "mos":
        print(m.group(1), m.group(3))' | sort > "$WORK/out/$id-zdb.txt"
    run "$id-list" -f json list -r "$@"
    jsonq 'print("\n".join(x["name"] + " " + str(x["creation_txg"]) for x in d["datasets"]))' < "$WORK/out/$id-list.log" 2>/dev/null | sort > "$WORK/out/$id-zr.txt"
    if [ "$code" = 0 ] && [ -s "$WORK/out/$id-zdb.txt" ] && diff -u "$WORK/out/$id-zdb.txt" "$WORK/out/$id-zr.txt" > "$WORK/out/$id-diff.txt"; then
        return 0
    fi
    echo "   $id: list exit $code; see $WORK/out/$id-diff.txt" >&2
    return 1
}
# The rehearsed incident's volume as the members hold it (H1, H2). A
# block of it is on a mirror at its DVA's offset past the 4 MiB of
# labels, on both members.
#   h_tree before LISTING [HEAD]: every block `zdb -dddddd` lists, each
#     copy with the hash of what lies there now, into $H_TREE; and the
#     blocks above the volume's own, which a reader comes to it by — the
#     dataset's objset block (the listing's `rootbp`) and, from HEAD,
#     zdb's listing of object 0, the tree its dnode lies in.
#   h_tree IMG COUNTED exact|subset [TXG]: IMG against the volume as the
#     kernel read it and against the members as they are now. Every
#     block that differs is zeroed, and there are COUNTED of them; every
#     one of them is a block the members no longer hold — overwritten
#     where it lay, or behind an indirect block overwritten in every
#     copy — so nothing the pool still had was given up; and with
#     `exact`, every block the members no longer hold is among them.
#     (`subset` is for an image read while the pool was written to: more
#     is gone by now.) An image read at TXG, an older state than the
#     kernel read, has besides the blocks born after it as the holes
#     they then were, uncounted — and that is right only where the
#     volume as it was later is reachable no more: see `head`.
#   h_tree head: whether a block above the volume's own is overwritten
#     in every copy, so that no transaction group that names the volume
#     reaches its blocks. Exit 0 and what is gone when one is; 3 when
#     the members hold them all (a volume refused then was refused
#     wrongly); 4 when zdb's listing gave none to look for.
h_tree() {
    python3 - "$H_TREE" "$WORK/img/inc0.img" "$WORK/img/inc1.img" "$WORK/h-disk0.raw" "$@" <<'PY'
import hashlib, json, os, re, sys
store, m0, m1, ref, mode, *rest = sys.argv[1:]
LABELS = 4 << 20
LINE = re.compile(r"\s*([0-9a-f]+)\s+L(\d+)\s+((?:\d+:[0-9a-f]+:[0-9a-f]+\s+)+)([0-9a-f]+)L/([0-9a-f]+)P")
def held(at, size):
    out = []
    for m in (m0, m1):
        with open(m, "rb") as f:
            f.seek(LABELS + at)
            out.append(hashlib.sha256(f.read(size)).hexdigest())
    return out
def copies(dvas, psize):
    return [{"at": int(o, 16), "size": psize, "was": held(int(o, 16), psize)[0]}
            for _, o, _ in re.findall(r"(\d+):([0-9a-f]+):([0-9a-f]+)", dvas)]
def there(block):
    return any(c["was"] in held(c["at"], c["size"]) for c in block["copies"])
if mode == "before":
    blocks, head = [], []
    for l in open(rest[0], errors="replace"):
        m = re.search(r"rootbp ((?:DVA\[\d+\]=<[0-9a-f:]+>\s*)+).*\bsize=[0-9a-f]+L/([0-9a-f]+)P", l)
        if m and not head:
            head.append({"what": "objset block of the volume", "copies": copies(m.group(1), int(m.group(2), 16))})
        m = LINE.match(l)
        if not m:
            continue
        born = re.search(r"\bB=(\d+)/", l)
        blocks.append({"offset": int(m.group(1), 16), "level": int(m.group(2)), "lsize": int(m.group(4), 16),
                       "birth": int(born.group(1)) if born else 0, "copies": copies(m.group(3), int(m.group(5), 16))})
    assert any(b["level"] == 0 for b in blocks), "zdb listed no data block of the volume"
    # Object 0 of the dataset: its dnodes, the volume's among them, in
    # the first block of every level. Only what zdb lists under object
    # 0 — the row after each table heading says whose blocks follow.
    if len(rest) > 1 and os.path.exists(rest[1]):
        whose, heading = None, False
        for l in open(rest[1], errors="replace"):
            if re.match(r"\s*Object\s+lvl\s", l):
                heading = True
                continue
            if heading:
                row = re.match(r"\s*(\d+)\s+\d+\s", l)
                whose, heading = (int(row.group(1)) if row else None), False
                continue
            m = LINE.match(l)
            if m and whose == 0 and int(m.group(1), 16) == 0:
                head.append({"what": f"level-{int(m.group(2))} block of the tree the volume's dnode lies in", "copies": copies(m.group(3), int(m.group(5), 16))})
    json.dump({"blocks": blocks, "head": head}, open(store, "w"))
    print(f"{len(blocks)} blocks listed, {max(b['level'] for b in blocks) + 1} level(s); {len(head)} block(s) above them")
    sys.exit(0)
tree = json.load(open(store)) if store else {"blocks": [], "head": []}
def head_gone():
    """The first block above the volume's own that no member holds a
    copy of, as a phrase; None when the members hold them all."""
    for h in tree["head"]:
        if not there(h):
            return f"the {h['what']} is overwritten in every copy ({len(h['copies'])} of {len(h['copies'])})"
    return None
if mode == "head":
    if not tree["head"]:
        print("zdb's listing gave no block above the volume's own: a volume that does not read is not held to the members")
        sys.exit(4)
    gone = head_gone()
    if gone is None:
        print(f"the members still hold every block the volume is come to by ({len(tree['head'])} of them)")
        sys.exit(3)
    left = sum(1 for k in tree["blocks"] if there(k))
    print(f"{gone}, and no transaction group that names it reaches its blocks; {left} of the {len(tree['blocks'])} blocks of zdb's listing are still on the members, for carving")
    sys.exit(0)
img, said, how = mode, int(rest[0]), rest[1]
at_txg = int(rest[2]) if len(rest) > 2 and rest[2] else None
a = open(img, "rb").read(); b = open(ref, "rb").read()
assert len(a) == len(b), f"the image is {len(a)} bytes, the volume {len(b)}"
bs = 16384
blocks = tree["blocks"]
born = {k["offset"]: k["birth"] for k in blocks if k["level"] == 0}
zeroed, unborn = set(), set()
for off in range(0, len(b), bs):
    x, y = a[off:off + bs], b[off:off + bs]
    if x == y:
        continue
    assert not any(x), f"the block at {off} is neither the kernel's nor zeroed"
    # A block born after the transaction group the image was read at
    # was a hole then: zero, and nothing the tool lost or counts.
    if at_txg is not None and born.get(off, 0) > at_txg:
        unborn.add(off)
    else:
        zeroed.add(off)
assert len(zeroed) == said, f"{len(zeroed)} block(s) differ, {said} counted"
older = ""
if unborn:
    gone = head_gone()
    assert gone is not None, (f"{len(unborn)} block(s) are holes in the image, read at txg {at_txg}, and were written after it — "
                              "and the members still hold every block the volume is come to by: a newer state that reads was passed over"
                              if tree["head"] else
                              f"{len(unborn)} block(s) differ, {said} counted (read at txg {at_txg}, before they were written; zdb's listing gave no block above the volume's own to hold that to)")
    older = f"the volume as it was at txg {at_txg}, {len(unborn)} of its {len(b) // bs} blocks not yet written then and holes in the image — what it became is reachable no more: {gone}; "
if not store:
    print(f"{len(zeroed)} of {len(b) // bs} blocks zeroed and counted, the rest the kernel's bytes (zdb's listing of the volume was not read: not held to the members)")
    sys.exit(0)
held_now = {(k["level"], k["offset"]): there(k) for k in blocks}
bs = next(k["lsize"] for k in blocks if k["level"] == 0)
fan = next((k["lsize"] for k in blocks if k["level"] > 0), 131072) // 128
top = max(k["level"] for k in blocks)
gone = {}
for off in sorted(k["offset"] for k in blocks if k["level"] == 0):
    for level in range(top, -1, -1):
        span = bs * fan ** level
        if not held_now.get((level, off // span * span), False):
            gone[off] = level
            break
kept = sorted(zeroed - set(gone))
assert not kept, f"{len(kept)} block(s) zeroed that the members still hold whole, pointers and all: the first at {kept[0]}"
missed = sorted(set(gone) - zeroed - unborn)
if how == "exact":
    assert not missed, f"{len(missed)} block(s) read that the members no longer hold by this check: the first at {missed[0]} — the check is wrong, or the image is"
if not zeroed and not gone:
    print(f"{older}every block the kernel's, and all {len(held_now)} blocks of zdb's listing still on the members" if not older else
          f"{older}every other block the kernel's, and all {len(held_now)} blocks of zdb's listing still on the members")
elif not zeroed:
    print(f"{older}every {'other ' if older else ''}block the kernel's ({len(gone)} of zdb's listing gone from the members since)")
else:
    own = sum(1 for o in zeroed if gone[o] == 0)
    print(f"{older}{len(zeroed)} of {len(b) // bs} blocks lost, zeroed and counted — {own} overwritten where they lay, {len(zeroed) - own} behind an indirect block overwritten in every copy — and no block the members still hold given up; the rest the kernel's bytes")
PY
}
# Hash of the first and last 4 MiB of a device (A1, G5).
edges() { { dd if="$1" bs=1M count=4 status=none; dd if="$1" bs=1M skip=$(( $(devsize "$1") / 1048576 - 4 )) status=none; } | sha_stdin; }

# ================================================================ pools
# Every pool is built, filled, its oracles taken, and exported before the
# tool sees it. Member paths are the loop devices.
declare -A SHA

# ---- B1: single disk at three ashifts
say "pools: single disk, ashift 9 / 12 / 13 (B1)"
for a in 9 12 13; do
    d=$(mkloop "single$a" 512M)
    newpool "${P}s$a" "$d" -o ashift=$a "$d"
    zfs create -V 32M -b 16K "${P}s$a/vol"
    fill "${P}s$a/vol" 24M
    SHA[s$a]=$(oracle "${P}s$a/vol")
    export_pool "${P}s$a"
    eval "S$a=$d"
done

# ---- the mirror: most of C and D live here
say "pool: mirror-2 (B2, C, D)"
M0=$(mkloop mirror0 3G); M1=$(mkloop mirror1 3G)
newpool "${P}m" "$M0 $M1" -o ashift=12 -O compression=off -O snapdev=visible -O mountpoint=none mirror "$M0" "$M1"
zfs create "${P}m/vm"
# C1 compression, under vm (D7 dumps them all)
C1_KEYS=""
for c in off lz4 zstd zstd-19 gzip-1 gzip-9 lzjb zle; do
    if zfs create -V 16M -b 16K -o compression=$c "${P}m/vm/c-$c" 2>"$WORK/out/c1-create-$c.err"; then
        C1_KEYS="$C1_KEYS $c"
        wait_dev "$(zdev "${P}m/vm/c-$c")"
        # compressible and incompressible halves
        { stream "c-$c" 6M; head -c "$(nbytes 6M)" /dev/zero; stream "c-$c-2" 4M; } | dd of="$(zdev "${P}m/vm/c-$c")" bs=1M conv=notrunc,fsync status=none
    else NOT_HERE_C1="${NOT_HERE_C1:-} compression=$c"; fi
done
# C2 checksums
C2_KEYS=""
for k in fletcher2 fletcher4 sha256 sha512 skein edonr blake3; do
    if zfs create -V 16M -b 16K -o checksum=$k "${P}m/k-$k" 2>"$WORK/out/c2-create-$k.err"; then
        C2_KEYS="$C2_KEYS $k"; fill "${P}m/k-$k" 12M
    else NOT_HERE_C2="${NOT_HERE_C2:-} checksum=$k"; fi
done
# C3 volblocksize
C3_KEYS=""
for b in 4K 8K 16K 64K 128K 1M; do
    if zfs create -V 32M -b $b "${P}m/b-$b" 2>"$WORK/out/c3-create-$b.err"; then
        C3_KEYS="$C3_KEYS $b"; fill "${P}m/b-$b" 24M
    else NOT_HERE_C3="${NOT_HERE_C3:-} volblocksize=$b"; fi
done
# C4 sparse, C5 dedup, C6 snapshots and a clone, C8 large dnodes, C11 properties
zfs create -s -V 1G -b 16K "${P}m/sparse"; fill "${P}m/sparse" 64M 300
zfs create -V 32M -b 16K -o dedup=on "${P}m/dedup"
wait_dev "$(zdev "${P}m/dedup")"
{ for i in 1 2 3 4; do stream dedup 4M; done; } | dd of="$(zdev "${P}m/dedup")" bs=1M conv=notrunc,fsync status=none
zfs create -V 32M -b 16K "${P}m/snapped"; fill "${P}m/snapped" 16M
zpool sync "${P}m"; zfs snapshot "${P}m/snapped@one"
fill "${P}m/snapped" 8M 8
zpool sync "${P}m"; zfs snapshot "${P}m/snapped@two"
zfs clone "${P}m/snapped@one" "${P}m/cloned"; fill "${P}m/cloned" 4M 20
zfs create -o dnodesize=auto "${P}m/bigdnode"
zfs create -V 16M -b 16K "${P}m/bigdnode/vol"; fill "${P}m/bigdnode/vol" 8M
zfs set org.example:ticket=RW-1 compression=lz4 "${P}m/bigdnode"
zfs set org.example:ticket=RW-2 "${P}m/bigdnode/vol"
# C7 encrypted, raw key
head -c 32 /dev/urandom > "$WORK/raw.key"
zfs create -o encryption=aes-256-gcm -o keyformat=raw -o keylocation="file://$WORK/raw.key" "${P}m/secret"
zfs create -V 16M -b 16K "${P}m/secret/vol"; fill "${P}m/secret/vol" 12M
# C9 many datasets, deep nesting, a long name
zfs create "${P}m/many"
for i in $(seq 1 100); do zfs create "${P}m/many/d$i"; done
deep=${P}m/many
for i in $(seq 1 12); do deep=$deep/lvl$i; zfs create "$deep"; done
zfs create "${P}m/many/$(printf 'a-name-of-eighty-characters-%050d' 0)"
# D6 a dense volume big enough to interrupt; F7 a volume to put a hole under
zfs create -V 512M -b 16K "${P}m/big"; fill "${P}m/big" 512M
zfs create -V 16M -b 16K "${P}m/f7"; fill "${P}m/f7" 16M
# D1, D2: volumes that will be destroyed
zfs create -V 16M -b 16K "${P}m/doomed1"; fill "${P}m/doomed1" 12M
# D1 compares block by block when a block was reused: the bytes as the
# kernel read them, not only their hash.
dd if="$(zdev "${P}m/doomed1")" of="$WORK/doomed1.raw" bs=1M status=none
zfs create -V 16M -b 16K "${P}m/doomed2"; fill "${P}m/doomed2" 12M
zpool sync "${P}m"
for v in $(zfs list -H -o name -t volume -r "${P}m"); do SHA[$v]=$(oracle "$v"); done
SHA["${P}m/snapped@one"]=$(oracle "${P}m/snapped@one")
SHA["${P}m/snapped@two"]=$(oracle "${P}m/snapped@two")
# volsize is answered from the zvol's own object, not the property ZAP,
# though `zfs get` calls it local; volblocksize the other way round.
zfs get -H -s local -o name,property,value all "${P}m/bigdnode" "${P}m/bigdnode/vol" | awk -F'\t' '$2 != "volsize"' | sort > "$WORK/out/c11-zfs.txt"
zfs list -H -o name -r "${P}m" | wc -l | tr -d ' ' > "$WORK/out/c9-count.txt"
# The TXG before the destroys, from the kernel's own uberblock.
TXG_BEFORE=$(zdb -u "${P}m" 2>/dev/null | sed -n 's/^[[:space:]]*txg = //p' | head -n 1)
[ -n "$TXG_BEFORE" ] || die "zdb -u ${P}m gave no txg"
zfs destroy "${P}m/doomed1"
export_pool "${P}m"
# D1 is checked now, before D2 writes 500 MiB into the same pool: the
# blocks of the MOS at TXG_BEFORE are free after the destroy and may be
# reused by those writes, which is D2's point and would rob D1 of its
# older TXG for no reason the scenario names.
say "D1: destroyed and exported at once"
# D1: destroyed and exported at once. The export still writes a few
# TXGs of its own, and a block the destroy freed may be reused by them
# — Debian 12's OpenZFS 2.1 did that to one block of 768 — so a partial
# image passes too, if it is the kernel's bytes with exactly the lost
# blocks zeroed and counted (exit 4).
run d1-diff -f json list -r --diff "$TXG_BEFORE" "$M0" "$M1"
if [ "$code" = 0 ] && jsonq 'names=[x["name"] for x in d["diff"]["destroyed_since"]]; assert "'"${P}m/doomed1"'" in names, names' < "$WORK/out/d1-diff.log" 2>"$WORK/out/d1-assert.err"; then
    if dump_matches d1 "${P}m/doomed1" "${SHA[${P}m/doomed1]}" "$M0" "$M1" --txg "$TXG_BEFORE"; then
        result D1 PASS "--diff $TXG_BEFORE shows it destroyed; dump --txg $TXG_BEFORE matches"
    elif [ "$code" = 4 ] && lost=$(partial_matches "$WORK/out/d1.img" "$WORK/doomed1.raw" "$WORK/out/d1-dump.log" 2>"$WORK/out/d1-partial.err"); then
        result D1 PASS "--diff $TXG_BEFORE shows it destroyed; dump --txg $TXG_BEFORE is partial: $lost to the export's own TXGs, zeroed and counted, the rest the kernel's bytes (exit 4)"
    else result D1 FAIL "dump exit $code; $(tail -n 1 "$WORK/out/d1-partial.err" 2>/dev/null)"; fi
else result D1 FAIL "list exit $code; $(tail -n 1 "$WORK/out/d1-assert.err" 2>/dev/null)"; fi

# D2: destroy, then keep writing elsewhere before exporting
# shellcheck disable=SC2046
zpool import $(import_args "${P}m") "${P}m" || die "re-import of ${P}m failed"
zfs destroy "${P}m/doomed2"
zfs create -V 600M -b 16K "${P}m/filler"; fill "${P}m/filler" 500M
zpool sync "${P}m"
for i in 1 2 3 4 5; do fill "${P}m/filler" 1M $((i * 40)); zpool sync "${P}m"; done
export_pool "${P}m"

# ---- B3: raidz1 (3), raidz2 (4), raidz3 (7); B4 corrupts a raidz2 member
say "pools: raidz1 3, raidz2 4, raidz3 7 (B3, B4)"
RZ1=""; for i in 0 1 2; do RZ1="$RZ1 $(mkloop rz1-$i 512M)"; done
RZ2=""; for i in 0 1 2 3; do RZ2="$RZ2 $(mkloop rz2-$i 512M)"; done
RZ3=""; for i in 0 1 2 3 4 5 6; do RZ3="$RZ3 $(mkloop rz3-$i 512M)"; done
# shellcheck disable=SC2086
newpool "${P}z1" "$RZ1" -o ashift=12 raidz1 $RZ1
# shellcheck disable=SC2086
newpool "${P}z2" "$RZ2" -o ashift=12 raidz2 $RZ2
# shellcheck disable=SC2086
newpool "${P}z3" "$RZ3" -o ashift=12 raidz3 $RZ3
for z in z1 z2 z3; do
    zfs create -V 64M -b 16K -o compression=lz4 "${P}$z/vol"; fill "${P}$z/vol" 48M
    SHA[$z]=$(oracle "${P}$z/vol")
    export_pool "${P}$z"
done

# ---- B5: mirror + raidz1 in one pool; B6: log and cache
say "pools: mixed tops (B5), log and cache (B6)"
X0=$(mkloop mixed0 512M); X1=$(mkloop mixed1 512M); X2=$(mkloop mixed2 512M); X3=$(mkloop mixed3 512M); X4=$(mkloop mixed4 512M)
newpool "${P}x" "$X0 $X1 $X2 $X3 $X4" -o ashift=12 mirror "$X0" "$X1" raidz1 "$X2" "$X3" "$X4"
zfs create -V 96M -b 16K "${P}x/vol"; fill "${P}x/vol" 90M
SHA[x]=$(oracle "${P}x/vol"); export_pool "${P}x"
L0=$(mkloop log0 512M); L1=$(mkloop log1 512M); LL=$(mkloop logdev 256M); LC=$(mkloop cachedev 256M)
newpool "${P}l" "$L0 $L1 $LL $LC" -o ashift=12 mirror "$L0" "$L1" log "$LL" cache "$LC"
zfs create -V 32M -b 16K -o sync=always "${P}l/vol"; fill "${P}l/vol" 24M
SHA[l]=$(oracle "${P}l/vol"); export_pool "${P}l"

# ---- B7: dRAID, when this ZFS builds one
say "pool: draid (B7)"
DR=""; for i in 0 1 2 3 4; do DR="$DR $(mkloop draid-$i 512M)"; done
# shellcheck disable=SC2086
if zpool create -f -o ashift=12 "${P}d" draid1:2d:5c:1s $DR 2>"$WORK/out/b7-create.err"; then
    HAVE_DRAID=1; POOLS="$POOLS ${P}d"; DEVS[${P}d]=$DR
    zfs create -V 64M -b 16K "${P}d/vol"; fill "${P}d/vol" 48M
    SHA[d]=$(oracle "${P}d/vol"); export_pool "${P}d"
else
    HAVE_DRAID=0
fi

# ---- B8: attach a mirror, keep a copy of the original, detach it. The
# copy carries the labels the original had as a mirror member: an older
# txg for the same top-level vdev, which `zpool detach` erases from the
# real device (vdev_label_init VDEV_LABEL_REMOVE) but not from a disk
# that was pulled before the detach.
say "pool: attach, copy, detach (B8)"
A0=$(mkloop attach0 512M); A1=$(mkloop attach1 512M)
newpool "${P}a" "$A0 $A1" -o ashift=12 "$A0"
zfs create -V 32M -b 16K "${P}a/vol"; fill "${P}a/vol" 16M
zpool attach "${P}a" "$A0" "$A1"
zpool wait -t resilver "${P}a"
export_pool "${P}a"
AOLD=$(mkloop attach-old 512M)
dd if="$A0" of="$AOLD" bs=1M conv=fsync status=none
# shellcheck disable=SC2046
zpool import $(import_args "${P}a") "${P}a" || die "re-import of ${P}a failed"
zpool detach "${P}a" "$A0"
DEVS[${P}a]=$A1
fill "${P}a/vol" 8M 16
SHA[a]=$(oracle "${P}a/vol"); export_pool "${P}a"

# ---- B9: a whole disk with a GPT, the pool in its ZFS partition. The
# GPT is written by the system's own tool with the partition type ZFS
# uses there — on Linux `zpool create` on the bare loop device labels it
# the same way, but the partition node it then expects did not appear
# on either kernel tried, and a scenario's setup must not end the run.
say "pool: whole-disk vdev with a GPT (B9)"
W=$(mkloop whole 512M -P)
WP=$(make_gpt "$W")
HAVE_B9=0
if wait_dev_soft "$WP"; then
    HAVE_B9=1
    newpool "${P}w" "$WP" -o ashift=12 "$WP"
    zfs create -V 32M -b 16K "${P}w/vol"; fill "${P}w/vol" 24M
    SHA[w]=$(oracle "${P}w/vol"); export_pool "${P}w"
fi

# ---- C10: a top-level vdev removed
say "pool: top-level vdev removed (C10)"
R0=$(mkloop remove0 512M); R1=$(mkloop remove1 512M)
newpool "${P}r" "$R0 $R1" -o ashift=12 "$R0" "$R1"
zfs create -V 96M -b 16K "${P}r/vol"; fill "${P}r/vol" 90M
zpool remove "${P}r" "$R1"
zpool wait -t remove "${P}r"
fill "${P}r/vol" 4M 90
SHA[r]=$(oracle "${P}r/vol"); export_pool "${P}r"

# ---- C12: raidz expansion (OpenZFS 2.3)
say "pool: raidz expansion (C12)"
E0=$(mkloop expand0 512M); E1=$(mkloop expand1 512M); E2=$(mkloop expand2 512M); E3=$(mkloop expand3 512M)
newpool "${P}e" "$E0 $E1 $E2" -o ashift=12 raidz1 "$E0" "$E1" "$E2"
zfs create -V 32M -b 16K "${P}e/vol"; fill "${P}e/vol" 24M
if [ "$(zpool get -H -o value feature@raidz_expansion "${P}e" 2>/dev/null)" = enabled ] \
    && zpool attach "${P}e" raidz1-0 "$E3" 2>"$WORK/out/c12-attach.err"; then
    zpool wait -t raidz_expand "${P}e"
    DEVS[${P}e]="$E0 $E1 $E2 $E3"
    fill "${P}e/vol" 4M 24
    HAVE_EXPAND=1
else
    HAVE_EXPAND=0
fi
SHA[e]=$(oracle "${P}e/vol"); export_pool "${P}e"

# ---- C13: gang headers the size of a sector (OpenZFS 2.4)
# `dynamic_gang_header` lets a gang header fill the vdev's smallest
# allocation — 4 KiB on this mirror — instead of one 512-byte sector,
# and becomes active the first time such a header is written. Ganging is
# forced for every allocation over 16 KiB while the volume is filled, so
# the pool has hundreds of them; the tunables go back afterwards.
say "pool: ganging forced, dynamic gang headers (C13)"
if zpool upgrade -v 2>/dev/null | grep -q '^dynamic_gang_header'; then
    HAVE_DGH=1
    G0=$(mkloop gang0 512M); G1=$(mkloop gang1 512M)
    newpool "${P}g" "$G0 $G1" -o ashift=12 -O compression=off mirror "$G0" "$G1"
    GANG_WAS=$(gang_default)
    gang_force 16384 100
    zfs create -V 64M -b 128K "${P}g/vol"; fill "${P}g/vol" 48M
    zpool sync "${P}g"
    # shellcheck disable=SC2086
    gang_force $GANG_WAS
    DGH_STATE=$(zpool get -H -o value feature@dynamic_gang_header "${P}g")
    SHA[g]=$(oracle "${P}g/vol"); export_pool "${P}g"
else
    HAVE_DGH=0
fi

# ---- D3: a destroyed pool; D4, D5: labels and uberblocks damaged after export
say "pools: destroyed (D3), labels zeroed (D4), newest uberblock zeroed (D5)"
D3=$(mkloop destroyed 512M)
newpool "${P}k" "$D3" -o ashift=12 "$D3"
zfs create -V 32M -b 16K "${P}k/vol"; fill "${P}k/vol" 24M
SHA[k]=$(oracle "${P}k/vol"); zpool sync "${P}k"; zpool destroy "${P}k"; sync
D4=$(mkloop labels 512M)
newpool "${P}4" "$D4" -o ashift=12 "$D4"
zfs create -V 32M -b 16K "${P}4/vol"; fill "${P}4/vol" 24M
SHA[4]=$(oracle "${P}4/vol"); export_pool "${P}4"
dd if=/dev/zero of="$D4" bs=256K count=2 conv=notrunc,fsync status=none   # L0 and L1
D5=$(mkloop uber 512M)
newpool "${P}5" "$D5" -o ashift=12 "$D5"
zfs create -V 32M -b 16K "${P}5/vol"; fill "${P}5/vol" 24M
for i in 1 2 3; do fill "${P}5/vol" 1M $((24 + i)); zpool sync "${P}5"; done
SHA[5]=$(oracle "${P}5/vol"); export_pool "${P}5"
# The newest slot, from zdb; slots are 4 KiB at ashift 12, the ring is at
# 128 KiB into each of the four labels.
D5_SLOT=$(zdb -lu "$D5" 2>/dev/null | python3 -c '
import re,sys
best=(-1,None); slot=None
for l in sys.stdin:
    m = re.match(r"\s*Uberblock\[(\d+)\]", l)
    if m: slot=int(m.group(1)); continue
    m = re.match(r"\s*txg = (\d+)", l)
    if m and slot is not None and int(m.group(1)) > best[0]: best=(int(m.group(1)), slot)
print(best[1] if best[1] is not None else "")')
D5_TXG=$(zdb -lu "$D5" 2>/dev/null | sed -n 's/^[[:space:]]*txg = //p' | sort -n | tail -n 1)
D5_SIZE=$(devsize "$D5")
if [ -n "$D5_SLOT" ]; then
    for base in 0 262144 $(( (D5_SIZE / 262144) * 262144 - 524288 )) $(( (D5_SIZE / 262144) * 262144 - 262144 )); do
        dd if=/dev/zero of="$D5" bs=4096 count=1 seek=$(( (base + 131072) / 4096 + D5_SLOT )) conv=notrunc,fsync status=none
    done
fi
sync

# ---- H1, H2: an incident rehearsed (docs/REALWORLD-TESTS.md, "Incidents").
# What an operator does on a host: `incident.sh before` reads the volume
# through the kernel, the destroy is typed, and the members are read
# twice — at once, with the pool still imported and written to (H2: a
# root pool cannot be exported), and after the export (H1). A rehearsal
# and not an incident: this pool was made for it.
say "pool: an incident rehearsed (H1, H2)"
HM0=$(mkloop inc0 512M); HM1=$(mkloop inc1 512M)
newpool "${P}h" "$HM0 $HM1" -o ashift=12 -O compression=lz4 mirror "$HM0" "$HM1"
zfs create -p -V 64M -b 16K "${P}h/vm/disk0"; fill "${P}h/vm/disk0" 40M
zfs create -V 64M -b 16K "${P}h/vm/disk1"; fill "${P}h/vm/disk1" 8M
zpool sync "${P}h"
# The bytes as the kernel read them, not only their hash: a partial
# image is held to them block by block, as D1's is.
dd if="$(zdev "${P}h/vm/disk0")" of="$WORK/h-disk0.raw" bs=1M status=none
# And where every block of it lies, from zdb, with what each copy holds
# now: what a partial image lost is held to what the members still have.
H_TREE=$WORK/h-tree.json
zdb -dddddd "${P}h/vm/disk0" 1 > "$WORK/out/h-blocks.txt" 2>/dev/null
# And the blocks it is come to by — the dataset's objset block, which
# that listing names, and the tree its dnode lies in, object 0. Where
# the kernel has written over one of those in every copy, no
# transaction group reaches the volume, and a tool that says so is
# right: FreeBSD 14.5 did it within four transaction groups of the
# destroy (run 47412247728).
zdb -dddddd "${P}h/vm/disk0" 0 > "$WORK/out/h-head.txt" 2>/dev/null || true
h_tree before "$WORK/out/h-blocks.txt" "$WORK/out/h-head.txt" > "$WORK/out/h-tree.txt" 2>&1 || H_TREE=""
H_BEFORE=""; H2_CODE=""
if [ -r "$INCIDENT" ]; then
    if sh "$INCIDENT" before -o "$WORK/incident-before" "${P}h/vm/disk0" > "$WORK/out/h-before.log" 2>&1; then H_BEFORE=ok; else H_BEFORE=failed; fi
fi
zfs destroy "${P}h/vm/disk0"
zpool sync "${P}h"
if [ "$H_BEFORE" = ok ]; then
    # The pool goes on living under the read, as a host's does.
    ( for i in 1 2 3 4 5 6; do fill "${P}h/vm/disk1" 1M $((8 + i)); zpool sync "${P}h"; sleep 1; done ) &
    writer=$!
    sh "$INCIDENT" after -l -o "$WORK/incident-live" -b "$WORK/incident-before" -B "$(dirname "$ZR")" -c rehearsal-live "${P}h/vm/disk0" "$HM0" "$HM1" > "$WORK/out/h2-after.log" 2>&1; H2_CODE=$?
    wait "$writer"
fi
export_pool "${P}h"

# Every device the tool will read: hashes of both ends, before (A1, G5).
ALL_DEVS=$(cat "$DEVLIST")
declare -A EDGE
for d in $ALL_DEVS; do EDGE[$d]=$(edges "$d"); done

# ================================================================ scenarios
say "scenarios"

# A2: output on an input device
run a2 dump "${P}m/vm/c-off" "$M0" "$M1" -o "$M0"
if [ "$code" = 5 ]; then result A2 PASS "exit 5"; else result A2 FAIL "exit $code, wanted 5"; fi

# B1
b1fail=""
for a in 9 12 13; do
    eval "d=\$S$a"
    datasets_match "b1-$a" "${P}s$a" "$d" && dump_matches "b1-$a" "${P}s$a/vol" "${SHA[s$a]}" "$d" || b1fail="$b1fail $a"
done
if [ -z "$b1fail" ]; then result B1 PASS "ashift 9, 12, 13 match zdb and the kernel's hash"; else result B1 FAIL "ashift$b1fail; see out/b1-*"; fi

# B2: mirror, one member absent
if datasets_match b2 "${P}m" "$M1" && dump_matches b2 "${P}m/vm/c-lz4" "${SHA[${P}m/vm/c-lz4]}" "$M1"; then result B2 PASS "from $M1 alone"; else result B2 FAIL "see out/b2-*"; fi

# B3: raidz with nparity members absent
b3fail=""
for z in z1:1 z2:2 z3:3; do
    n=${z#*:}; z=${z%:*}
    eval "devs=\$RZ${z#z}"
    # shellcheck disable=SC2086
    keep=$(echo $devs | tr ' ' '\n' | awk -v n="$n" '{a[NR]=$0} END {for (i = 1; i <= NR - n; i++) print a[i]}' | tr '\n' ' ')
    # shellcheck disable=SC2086
    datasets_match "b3-$z" "${P}$z" $keep && dump_matches "b3-$z" "${P}$z/vol" "${SHA[$z]}" $keep || b3fail="$b3fail $z"
done
if [ -z "$b3fail" ]; then result B3 PASS "raidz1/2/3 with nparity members absent"; else result B3 FAIL "$b3fail"; fi

# B4: a raidz2 member silently corrupted over 1 MiB of the volume's own
# blocks: the first L0 block's DVA from zdb, spread over the four columns
# (a member holds a quarter of the vdev's address space, after the 4 MiB
# of labels), and 1 MiB from there on member 0.
# shellcheck disable=SC2086
set -- $RZ2
b4_dva=$(zdb -e -p "$WORK/img" -dddddd "${P}z2/vol" 1 2>/dev/null | python3 -c '
import re,sys
for l in sys.stdin:
    m = re.search(r"\bL0 (\d+):([0-9a-f]+):([0-9a-f]+)\b", l)
    if m and m.group(1) == "0":
        print(int(m.group(2), 16)); break')
b4_at=$(( ${b4_dva:-33554432} / 4 + 4194304 ))
dd if=/dev/urandom of="$1" bs=1M count=1 seek=$(( b4_at / 1048576 )) conv=notrunc,fsync status=none
EDGE[$1]=$(edges "$1")
rm -f "$WORK/out/b4.img"
"$ZR" --evidence-log "$EV" -f json dump "${P}z2/vol" "$@" -o "$WORK/out/b4.img" --debug-log "$WORK/out/b4-debug.log" > "$WORK/out/b4-dump.log" 2>"$WORK/out/b4-dump.err"; code=$?
got=$(jsonq 'print(d["volumes"][0]["sha256"])' < "$WORK/out/b4-dump.log" 2>/dev/null)
rebuilt=$(grep -Ec "rebuilt|reconstruct" "$WORK/out/b4-debug.log" 2>/dev/null)
if [ "$code" = 0 ] && [ "$got" = "${SHA[z2]}" ] && [ "${rebuilt:-0}" -gt 0 ]; then
    result B4 PASS "healed; $rebuilt reconstruction notes in the trace"
else
    result B4 FAIL "exit $code, hash $got, wanted ${SHA[z2]}; $rebuilt reconstruction notes in the trace"
fi

# B5, B6
if datasets_match b5 "${P}x" "$X0" "$X1" "$X2" "$X3" "$X4" && dump_matches b5 "${P}x/vol" "${SHA[x]}" "$X0" "$X1" "$X2" "$X3" "$X4" \
    && dump_matches b5-degraded "${P}x/vol" "${SHA[x]}" "$X1" "$X2" "$X3"; then result B5 PASS "mirror + raidz1, also with one member of each absent"; else result B5 FAIL "see out/b5-*"; fi
run b6-scan -f json scan "$L0" "$L1" "$LL" "$LC"
if [ "$code" = 0 ] && dump_matches b6 "${P}l/vol" "${SHA[l]}" "$L0" "$L1"; then result B6 PASS "scan of log and cache exit 0; dump without them matches"; else result B6 FAIL "scan exit $code; see out/b6-*"; fi

# B7
if [ "$HAVE_DRAID" = 1 ]; then
    # shellcheck disable=SC2086
    set -- $DR
    if datasets_match b7 "${P}d" "$@" && dump_matches b7 "${P}d/vol" "${SHA[d]}" "$@" && dump_matches b7-degraded "${P}d/vol" "${SHA[d]}" "$2" "$3" "$4" "$5"; then
        result B7 PASS "draid1:2d:5c:1s, also with one member absent"
    else result B7 FAIL "see out/b7-*"; fi
else result B7 SKIP "this zpool does not create draid ($(head -c 120 "$WORK/out/b7-create.err" | tr '\n' ' '))"; fi

# B8: the copy of the detached original is set aside, not mixed in
run b8-scan -f json scan "$AOLD" "$A1"
if [ "$code" = 0 ] && jsonq '
p=d["pools"][0]; assert p["stale"] and p["stale"][0]["device"]=="'"$AOLD"'", p["stale"]
assert [m["present"] for t in p["tops"] for m in t["members"]] == ["'"$A1"'"], p["tops"]' < "$WORK/out/b8-scan.log" 2>"$WORK/out/b8-assert.err" \
    && dump_matches b8 "${P}a/vol" "${SHA[a]}" "$AOLD" "$A1"; then
    result B8 PASS "the older copy is stale; dump from both matches the pool after the detach"
else result B8 FAIL "scan exit $code; $(tail -n 1 "$WORK/out/b8-assert.err" 2>/dev/null)"; fi

# B9: the whole disk, and its partition
run b9-scan -f json scan "$W"
if [ "$HAVE_B9" = 0 ]; then result B9 FAIL "the partition node $WP never appeared after $GPT_TOOL wrote the GPT"
elif [ "$code" = 0 ] && jsonq '
x=d["devices"][0]; t=x["partitions"]; assert t["scheme"]=="gpt", t
assert any(p["zfs"] for p in t["partitions"]), t; assert x["vdev_base"]>0, x' < "$WORK/out/b9-scan.log" 2>"$WORK/out/b9-assert.err" \
    && dump_matches b9 "${P}w/vol" "${SHA[w]}" "$W" && dump_matches b9-part "${P}w/vol" "${SHA[w]}" "$WP"; then
    result B9 PASS "GPT found on the whole disk; dump from the disk and from p1 match"
else result B9 FAIL "scan exit $code; $(tail -n 1 "$WORK/out/b9-assert.err" 2>/dev/null)"; fi

# C1, C2, C3: one dump per property value
# What this ZFS does not have is said, not counted either way.
here() { [ -z "$1" ] || printf '; not in this ZFS:%s' "$1"; }
cfail=""
for c in $C1_KEYS; do dump_matches "c1-$c" "${P}m/vm/c-$c" "${SHA[${P}m/vm/c-$c]}" "$M0" "$M1" || cfail="$cfail $c"; done
if [ -z "$cfail" ]; then result C1 PASS "$(words $C1_KEYS) compressions$(here "$NOT_HERE_C1")"; else result C1 FAIL "$cfail"; fi
cfail=""
for k in $C2_KEYS; do dump_matches "c2-$k" "${P}m/k-$k" "${SHA[${P}m/k-$k]}" "$M0" "$M1" || cfail="$cfail $k"; done
if [ -z "$cfail" ]; then result C2 PASS "$(words $C2_KEYS) checksums$(here "$NOT_HERE_C2")"; else result C2 FAIL "$cfail"; fi
cfail=""
for b in $C3_KEYS; do dump_matches "c3-$b" "${P}m/b-$b" "${SHA[${P}m/b-$b]}" "$M0" "$M1" || cfail="$cfail $b"; done
if [ -z "$cfail" ]; then result C3 PASS "$(words $C3_KEYS) block sizes$(here "$NOT_HERE_C3")"; else result C3 FAIL "$cfail"; fi

# C4: sparse image
if dump_matches c4 "${P}m/sparse" "${SHA[${P}m/sparse]}" "$M0" "$M1"; then
    # The bytes in the image's data extents, by SEEK_DATA/SEEK_HOLE: du
    # on a ZFS-backed work directory counts blocks only once a TXG has
    # written them (1024 bytes for this image on FreeBSD 15, before and
    # after a sync), and ZFS answers SEEK_HOLE exactly.
    used=$(python3 - "$WORK/out/c4.img" <<'PY'
import os, sys
fd = os.open(sys.argv[1], os.O_RDONLY); end = os.fstat(fd).st_size; at = data = 0
try:
    while at < end:
        try: at = os.lseek(fd, at, os.SEEK_DATA)
        except OSError: break
        hole = os.lseek(fd, at, os.SEEK_HOLE); data += hole - at; at = hole
except (AttributeError, OSError):
    data = os.fstat(fd).st_blocks * 512
print(data)
PY
)
    if [ -n "$used" ] && [ "$used" -lt $((200 * 1048576)) ]; then result C4 PASS "1 GiB image holds $used bytes of data extents"; else result C4 FAIL "image not sparse: ${used:-?} bytes of data extents"; fi
else result C4 FAIL "see out/c4-*"; fi

# C5, C6, C7, C8
if dump_matches c5 "${P}m/dedup" "${SHA[${P}m/dedup]}" "$M0" "$M1"; then result C5 PASS "dedup=on"; else result C5 FAIL "see out/c5-*"; fi
if dump_matches c6-one "${P}m/snapped@one" "${SHA[${P}m/snapped@one]}" "$M0" "$M1" && dump_matches c6-two "${P}m/snapped@two" "${SHA[${P}m/snapped@two]}" "$M0" "$M1" \
    && dump_matches c6-head "${P}m/snapped" "${SHA[${P}m/snapped]}" "$M0" "$M1" && dump_matches c6-clone "${P}m/cloned" "${SHA[${P}m/cloned]}" "$M0" "$M1"; then
    result C6 PASS "two snapshots, the head and a clone each match"
else result C6 FAIL "see out/c6-*"; fi
rm -f "$WORK/out/c7.img"
run c7-dump -f json dump "${P}m/secret/vol" "$M0" "$M1" -o "$WORK/out/c7.img" --key "raw:$WORK/raw.key"
got=$(jsonq 'print(d["volumes"][0]["sha256"])' < "$WORK/out/c7-dump.log" 2>/dev/null)
run c7-nokey -f json dump "${P}m/secret/vol" "$M0" "$M1" -o "$WORK/out/c7-nokey.img"; nokey=$code
if [ "$got" = "${SHA[${P}m/secret/vol]}" ] && [ "$nokey" = 1 ] && grep -q "is encrypted (aes-256-gcm" "$WORK/out/c7-nokey.log.err" && grep -q "supply --key" "$WORK/out/c7-nokey.log.err" && [ ! -s "$WORK/out/c7-nokey.img" ]; then
    result C7 PASS "aes-256-gcm with the raw key; without one a refusal naming the suite (exit 1), nothing written"
else result C7 FAIL "with key: $got (wanted ${SHA[${P}m/secret/vol]}); without: exit $nokey"; fi
if dump_matches c8 "${P}m/bigdnode/vol" "${SHA[${P}m/bigdnode/vol]}" "$M0" "$M1"; then result C8 PASS "dnodesize=auto parent"; else result C8 FAIL "see out/c8-*"; fi

# C9: every dataset, and at least the count the kernel gave
if datasets_match c9 "${P}m" "$M0" "$M1" && [ "$(lines "$WORK/out/c9-zr.txt")" -ge "$(cat "$WORK/out/c9-count.txt")" ]; then
    result C9 PASS "$(lines "$WORK/out/c9-zr.txt") datasets match zdb -d"
else result C9 FAIL "see out/c9-*"; fi

# C10: the removed vdev
run c10-scan -f json scan "$R0" "$R1"
if [ "$code" = 0 ] && jsonq 'p=d["pools"][0]; assert p["readable"] and p["removed_tops"]==[1] and p["missing_tops"]==[], p' < "$WORK/out/c10-scan.log" 2>"$WORK/out/c10-assert.err" \
    && dump_matches c10 "${P}r/vol" "${SHA[r]}" "$R0" "$R1" && datasets_match c10 "${P}r" "$R0" "$R1"; then
    result C10 PASS "vdev 1 removed, blocks read through the mapping"
else result C10 FAIL "scan exit $code; $(tail -n 1 "$WORK/out/c10-assert.err" 2>/dev/null)"; fi

# C11: exactly the local properties. `volblocksize` is in the volume's
# property ZAP (set once at creation) but `zfs get` shows its source as
# `-`, not `local`, so it is left out of the comparison on the tool's side.
run c11 -f json list -r --properties "$M0" "$M1"
jsonq '
for x in d["datasets"]:
    if x["name"] in ("'"${P}m/bigdnode"'", "'"${P}m/bigdnode/vol"'"):
        for p in x.get("properties") or []:
            if p["name"] != "volblocksize": print(x["name"], p["name"], p["value"])' < "$WORK/out/c11.log" 2>/dev/null | sort > "$WORK/out/c11-zr.txt"
awk '{print $1, $2}' "$WORK/out/c11-zfs.txt" > "$WORK/out/c11-zfs-keys.txt"
awk '{print $1, $2}' "$WORK/out/c11-zr.txt" > "$WORK/out/c11-zr-keys.txt"
if [ "$code" = 0 ] && diff "$WORK/out/c11-zfs-keys.txt" "$WORK/out/c11-zr-keys.txt" > "$WORK/out/c11-diff.txt" \
    && grep -q "org.example:ticket RW-2" "$WORK/out/c11-zr.txt"; then
    result C11 PASS "$(lines "$WORK/out/c11-zr.txt") local properties, the same set as zfs get -s local"
else result C11 FAIL "see out/c11-diff.txt"; fi

# C12: the expanded raidz is refused by name
if [ "$HAVE_EXPAND" = 1 ]; then
    run c12-list list -r "$E0" "$E1" "$E2" "$E3"; l=$code
    run c12-scan scan "$E0" "$E1" "$E2" "$E3"; s=$code
    run c12-ignore -f json list -r --ignore-unknown-features "$E0" "$E1" "$E2" "$E3"; g=$code
    if [ "$l" = 3 ] && grep -q "raidz_expansion" "$WORK/out/c12-list.log.err" && [ "$s" = 0 ] && grep -q "raidz_expansion" "$WORK/out/c12-scan.log" && [ "$g" = 0 ]; then
        result C12 PASS "list exit 3 naming raidz_expansion; scan exit 0; --ignore-unknown-features reads"
    else result C12 FAIL "list $l, scan $s, ignore $g"; fi
else result C12 SKIP "raidz_expansion not available in this ZFS (needs OpenZFS 2.3)"; fi

# C13: a pool whose gang headers are the vdev's smallest allocation
if [ "$HAVE_DGH" = 1 ]; then
    if [ "$DGH_STATE" != active ]; then
        result C13 SKIP "ganging was forced, but dynamic_gang_header stayed '$DGH_STATE' on this ZFS"
    else
        run c13-scan -f json scan "$G0" "$G1"; s=$code
        jsonq 'import sys; sys.exit(0 if any("dynamic_gang_header" in f for v in d["devices"] for f in ((v.get("config") or {}).get("features_for_read") or [])) else 1)' < "$WORK/out/c13-scan.log" 2>/dev/null && named=1 || named=0
        rm -f "$WORK/out/c13t.img"
        "$ZR" -q --debug-log "$WORK/out/c13.trace" dump "${P}g/vol" "$G0" "$G1" -o "$WORK/out/c13t.img" >/dev/null 2>&1
        headers=$(grep -c '4096 bytes, checksum ok' "$WORK/out/c13.trace" 2>/dev/null); headers=${headers:-0}
        if [ "$s" = 0 ] && [ "$named" = 1 ] && [ "$headers" -gt 0 ] \
            && dump_matches c13 "${P}g/vol" "${SHA[g]}" "$G0" "$G1"; then
            result C13 PASS "dynamic_gang_header active; $headers gang headers of 4096 bytes read; dump matches the kernel"
        else result C13 FAIL "scan $s (names the feature: $named), $headers 4 KiB gang headers in the trace, dump $(test -f "$WORK/out/c13.img" && echo written || echo missing)"; fi
    fi
else result C13 SKIP "dynamic_gang_header not in this ZFS (needs OpenZFS 2.4)"; fi

# D2: destroyed, then 500 MiB written elsewhere over several TXGs. Five
# honest answers: whole from an older TXG, with no newer one that names
# it (exit 0) or past one that names it and does not read, said (exit 4);
# named at no TXG left in the ring; named at one whose object set or
# volume dnodes the writes reused, readable at none (exit 3 either way);
# or an older MOS intact but data blocks reused, zeroed and counted
# (exit 4).
rm -f "$WORK/out/d2.img"
run d2 -f json dump "${P}m/doomed2" "$M0" "$M1" -o "$WORK/out/d2.img"
got=$(jsonq 'print(d["volumes"][0]["sha256"])' < "$WORK/out/d2.log" 2>/dev/null)
zeroed=$(jsonq 'v=d["volumes"][0]; print(v["blocks_zeroed"], "of", v["blocks_total"])' < "$WORK/out/d2.log" 2>/dev/null)
unreadable=$(jsonq 'print(" ".join(str(u["txg"]) for u in d.get("unreadable_at", [])))' < "$WORK/out/d2.log" 2>/dev/null)
nzeroed=$(jsonq 'print(d["volumes"][0]["blocks_zeroed"])' < "$WORK/out/d2.log" 2>/dev/null)
if [ "$code" = 0 ] && [ "$got" = "${SHA[${P}m/doomed2]}" ] && [ -z "$unreadable" ]; then result D2 PASS "recovered whole from an older TXG"
elif [ "$code" = 4 ] && [ "$got" = "${SHA[${P}m/doomed2]}" ] && [ -n "$unreadable" ] && [ "$nzeroed" = 0 ]; then result D2 PASS "recovered whole from an older TXG; txg $unreadable named it and did not read, passed over and said (exit 4)"
elif [ "$code" = 3 ] && grep -q "not found at any of" "$WORK/out/d2.log.err"; then result D2 PASS "a clean 'not found at any of N verified TXGs' (exit 3)"
elif [ "$code" = 3 ] && [ -n "$unreadable" ] && grep -q "does not read there" "$WORK/out/d2.log.err"; then result D2 PASS "named at txg $unreadable, its blocks reused by the later writes, readable at no older TXG: a clean exit 3 naming it"
elif [ "$code" = 4 ] && [ -n "$nzeroed" ] && [ "$nzeroed" != 0 ]; then result D2 PASS "the MOS of an older TXG survived but the data was reused: partial image, $zeroed blocks zeroed and counted (exit 4)"
else result D2 FAIL "exit $code, hash $got, zeroed $zeroed, passed over: ${unreadable:-none}"; fi

# D3: destroyed pool
run d3-scan -f json scan "$D3"
if [ "$code" = 0 ] && jsonq 'assert d["devices"][0]["config"]["state"]=="DESTROYED", d["devices"][0]["config"]' < "$WORK/out/d3-scan.log" 2>"$WORK/out/d3-assert.err" \
    && dump_matches d3 "${P}k/vol" "${SHA[k]}" "$D3"; then result D3 PASS "state DESTROYED; dump matches"
else result D3 FAIL "scan exit $code; $(tail -n 1 "$WORK/out/d3-assert.err" 2>/dev/null)"; fi

# D4: L0 and L1 zeroed (whether the kernel still imports it is checked
# after A1, since an import writes)
run d4-scan -f json scan "$D4"
if [ "$code" = 0 ] && jsonq 'ls=d["devices"][0]["labels"]; ok=[l["config_checksum"]=="ok" for l in ls]; assert ok[:2]==[False,False] and ok[2:]==[True,True], ls' < "$WORK/out/d4-scan.log" 2>"$WORK/out/d4-assert.err" \
    && dump_matches d4 "${P}4/vol" "${SHA[4]}" "$D4"; then d4=PASS
else d4=FAIL; fi

# D5: the newest uberblock slot zeroed in all four labels
if [ -n "$D5_SLOT" ]; then
    run d5 -f json list -r "$D5"
    used=$(jsonq 'print(d["txg"])' < "$WORK/out/d5.log" 2>/dev/null)
    if [ "$code" = 0 ] && [ -n "$used" ] && [ "$used" -lt "$D5_TXG" ] && dump_matches d5 "${P}5/vol" "${SHA[5]}" "$D5"; then
        result D5 PASS "txg $used used instead of the zeroed $D5_TXG (slot $D5_SLOT); dump matches the last state"
    else result D5 FAIL "list exit $code, txg ${used:-?}, newest was $D5_TXG"; fi
else result D5 FAIL "could not find the newest uberblock slot with zdb -lu"; fi

# D6: SIGINT part-way, then --resume. The signal ends the run at the
# next block with its state written (F-32, exit 6). Job control is
# turned on for the launch so the background job does not inherit
# SIGINT ignored, as a non-interactive shell's background jobs do.
rm -f "$WORK/out/d6.img" "$WORK/out/d6.img.resume.json"
set -m
"$ZR" --evidence-log "$EV" -f json dump "${P}m/big" "$M0" "$M1" -o "$WORK/out/d6.img" > "$WORK/out/d6-first.log" 2>"$WORK/out/d6-first.err" &
pid=$!
set +m
for _ in $(seq 1 6000); do
    sz=$(fsize "$WORK/out/d6.img" 2>/dev/null || echo 0)
    [ "$sz" -ge $((128 * 1048576)) ] && break
    kill -0 $pid 2>/dev/null || break
    sleep 0.005
done
if kill -0 $pid 2>/dev/null; then
    kill -INT $pid; wait $pid; first=$?
    at=$(jsonq 'print(d["volumes"][0]["interrupted_at"])' < "$WORK/out/d6-first.log" 2>/dev/null)
    state=$(python3 -c 'import json; print(json.load(open("'"$WORK/out/d6.img.resume.json"'"))["blocks_done"])' 2>/dev/null)
    run d6 -f json dump "${P}m/big" "$M0" "$M1" -o "$WORK/out/d6.img" --resume
    from=$(jsonq 'print(d["volumes"][0]["resumed_from_block"])' < "$WORK/out/d6.log" 2>/dev/null)
    got=$(jsonq 'print(d["volumes"][0]["sha256"])' < "$WORK/out/d6.log" 2>/dev/null)
    if [ "$first" = 6 ] && [ -n "$at" ] && [ "$state" = "$at" ] && [ "$code" = 0 ] && [ "${from:-0}" = "$at" ] && [ "$got" = "${SHA[${P}m/big]}" ] && [ "$(sha_of "$WORK/out/d6.img")" = "${SHA[${P}m/big]}" ]; then
        result D6 PASS "SIGINT after $((sz / 1048576)) MiB: exit 6, interrupted at block $at, state file agrees, resumed there, hash matches"
    else result D6 FAIL "first exit $first, interrupted_at ${at:-?}, state ${state:-?}, resume exit $code from ${from:-?}, hash $got"; fi
else
    wait $pid; first=$?
    result D6 FAIL "the 512 MiB dump finished (exit $first) before 128 MiB were seen on disk; nothing was interrupted"
fi

# D7: recursive dump of vm/ (images are named after the dataset, / as _)
rm -rf "$WORK/out/d7"
run d7 -f json dump -r "${P}m/vm" "$M0" "$M1" -o "$WORK/out/d7"
d7fail=""
for c in $C1_KEYS; do
    f=$WORK/out/d7/${P}m_vm_c-$c.img
    [ -f "$f" ] && [ "$(sha_of "$f")" = "${SHA[${P}m/vm/c-$c]}" ] || d7fail="$d7fail $c"
done
if [ "$code" = 0 ] && [ -f "$WORK/out/d7/manifest.json" ] && [ -z "$d7fail" ]; then result D7 PASS "$(words $C1_KEYS) images + manifest, every hash matches"
else result D7 FAIL "exit $code; mismatched:$d7fail"; fi

# D8: md5 and sha1 alongside
rm -f "$WORK/out/d8.img"
run d8 -f json dump "${P}m/k-sha256" "$M0" "$M1" -o "$WORK/out/d8.img" --hash md5,sha1
if [ "$code" = 0 ] && DIGESTS="$DIGESTS" jsonq '
v=d["volumes"][0]; import os, subprocess
sep = "|" if "|" in os.environ["DIGESTS"] else " "
tools = [t.split() for t in os.environ["DIGESTS"].split(sep)]
def h(t): return subprocess.run(t + ["'"$WORK/out/d8.img"'"], capture_output=True, text=True).stdout.split()[0]
assert [v["sha256"], v["sha1"], v["md5"]] == [h(t) for t in tools], v' < "$WORK/out/d8.log" 2>"$WORK/out/d8-assert.err"; then
    result D8 PASS "sha256, sha1 and md5 equal the system's own digests"
else result D8 FAIL "exit $code; $(tail -n 1 "$WORK/out/d8-assert.err" 2>/dev/null)"; fi

# F7: 8 sectors under one member of the mirror refusing every read, over
# the first data block of f7 (its DVA from zdb; a mirror child's byte
# offset is the DVA offset plus the 4 MiB the labels take): dm-error on
# Linux, a failing gnop between two clean ones joined by gconcat on
# FreeBSD.
# H1, H2: the incident rehearsed. The script's own exit says whether the
# run ended as the tool promises it may; what is checked here besides is
# the record — every row the script fills is filled, and nothing in it
# names the pool, a member or this directory.
h_check() { # h_check ID DIR EXIT
    hid=$1; hdir=$2; hcode=$3
    rec=$hdir/record.md
    lower=$(echo "$hid" | tr 'H' 'h')
    # Into out/, which is what a run's record is collected from.
    cp "$rec" "$WORK/out/$lower-record.txt" 2>/dev/null; cp "$hdir/after.txt" "$WORK/out/$lower-result.txt" 2>/dev/null
    verdict=$(sed -n 's/^verdict: //p' "$hdir/after.txt" 2>/dev/null)
    leak=""
    for w in "${P}h" "$HM0" "$HM1" "$WORK"; do grep -qF -- "$w" "$rec" 2>/dev/null && leak="$leak $w"; done
    yours=$(grep -c 'yours to write' "$rec" 2>/dev/null)
    found=yes
    [ ! -x "$(dirname "$ZR")/zvoltimeline" ] || grep -q '^| Volume as found | destroyed at txg [0-9]' "$rec" 2>/dev/null || found=no
    how=$(echo "$verdict" | cut -d: -f1)
    case "$hcode:$verdict" in
        0:bit-exact*|0:partial*)
            # The image held to the kernel's bytes and to what the members
            # still have: exactly for H1, read with the pool at rest; for
            # H2 only that nothing still there was given up. And to the
            # transaction group it was read at, where that is an older
            # state of the volume than the kernel read.
            counted=$(sed -n 's/^blocks: .* \([0-9][0-9]*\) zeroed (unreadable).*/\1/p' "$hdir/after.txt")
            at=$(sed -n 's/^dump-says: .* at txg \([0-9][0-9]*\).*/\1/p' "$hdir/after.txt")
            if [ "$hid" = H1 ]; then exact=exact; else exact=subset; fi
            if held=$(h_tree "$hdir/volume.img" "${counted:-0}" "$exact" "$at" 2>"$WORK/out/$lower-image.err"); then how="$how: $held"
            else result "$hid" FAIL "$how, and the image is not what it says: $(tail -n 1 "$WORK/out/$lower-image.err")"; return; fi ;;
        0:refused*)
            # No image: the tool found the volume named and reached it
            # from no transaction group. Right where a block it is come
            # to by is gone from the members in every copy, and a
            # failure where they hold them all. (For H2 the members are
            # looked at after the read, as for its image.)
            if gone=$(h_tree head 2>"$WORK/out/$lower-image.err"); then how="refused, and rightly: $gone"
            else result "$hid" FAIL "refused, and not held to the members as right: ${gone:-$(tail -n 1 "$WORK/out/$lower-image.err")}"; return; fi ;;
    esac
    case "$hcode:$verdict" in
        0:bit-exact*|0:partial*|0:refused*)
            if [ -z "$leak" ] && [ "$yours" = 5 ] && [ "$found" = yes ] && ! grep -q '[?]' "$rec"; then
                result "$hid" PASS "$how; $(sed -n 's/^inputs: //p' "$hdir/after.txt"); the record names nothing and is filled but for the operator's five lines"
            else result "$hid" FAIL "the record: names in it:${leak:- none}; lines left to the operator: $yours, wanted 5; the destroy found: $found"; fi ;;
        *) result "$hid" FAIL "incident.sh exit $hcode: ${verdict:-$(tail -n 1 "$WORK/out/$lower-after.log" 2>/dev/null)}" ;;
    esac
}
if [ ! -r "$INCIDENT" ]; then
    result H1 SKIP "incident.sh is not beside this script"; result H2 SKIP "incident.sh is not beside this script"
elif [ "$H_BEFORE" != ok ]; then
    result H1 FAIL "incident.sh before: $(tail -n 1 "$WORK/out/h-before.log" 2>/dev/null)"; result H2 FAIL "incident.sh before failed"
else
    say "H1: an incident rehearsed, the pool exported"
    sh "$INCIDENT" after -o "$WORK/incident" -b "$WORK/incident-before" -B "$(dirname "$ZR")" -c rehearsal "${P}h/vm/disk0" "$HM0" "$HM1" > "$WORK/out/h1-after.log" 2>&1
    h_check H1 "$WORK/incident" $?
    h_check H2 "$WORK/incident-live" "$H2_CODE"
fi

say "F7: a range under $M0 that refuses every read"
f7_dva=$(zdb -e -p "$WORK/img" -dddddd "${P}m/f7" 1 2>/dev/null | python3 -c '
import re,sys
for l in sys.stdin:
    m = re.search(r"\bL0 (\d+):([0-9a-f]+):([0-9a-f]+)\b", l)
    if m and m.group(1) == "0":
        print(int(m.group(2), 16)); break')
if [ -n "$f7_dva" ]; then
    bad=$(( (f7_dva + 4194304) / 512 ))
    bad_dev_create "$M0" "$WORK/img/mirror0.img" "$bad" || die "could not build the failing device for F7"
    dev=$BAD_DEV; real=$(readlink -f "$dev")
    run f7-stop dump "${P}m/f7" "$dev" "$M1" -o "$WORK/out/f7-stop.img"; stop=$code
    if [ "$HAVE_TRACE" = 1 ]; then
        trace "$WORK/out/f7-trace.txt" "$ZR" --evidence-log "$EV" -f json dump "${P}m/f7" "$dev" "$M1" -o "$WORK/out/f7-heal.img" --device-may-fail > "$WORK/out/f7-heal.log" 2>"$WORK/out/f7-heal.err"; heal=$?
    else
        run f7-heal -f json dump "${P}m/f7" "$dev" "$M1" -o "$WORK/out/f7-heal.img" --device-may-fail; heal=$code
    fi
    f7ok=1
    { [ "$stop" = 7 ] && grep -q "MEDIUM INCIDENT: $dev refused .* (LBA $bad, " "$WORK/out/f7-stop.log.err"; } || f7ok=0
    { [ "$heal" = 0 ] && [ "$(sha_of "$WORK/out/f7-heal.img")" = "${SHA[${P}m/f7]}" ]; } || f7ok=0
    REAL="$real" DEV="$dev" EV="$EV" TRACE="$WORK/out/f7-trace.txt" BAD="$bad" HAVE_TRACE="$HAVE_TRACE" TRACER="$TRACER" python3 - > "$WORK/out/f7-check.txt" 2>&1 <<'EOF' || f7ok=0
import json, os, re
recs = [json.loads(l) for l in open(os.environ["EV"]) if l.strip()]
stop, heal = recs[-2], recs[-1]
si, hi = stop.get("incidents", []), heal.get("incidents", [])
assert stop["status"] == 7 and len(si) == 1 and si[0]["stopped"], (stop["status"], si)
assert si[0]["lba"] == int(os.environ["BAD"]), si[0]
assert heal["status"] == 0 and len(hi) == 1 and not hi[0]["stopped"], (heal["status"], hi)
names = {os.environ["DEV"], os.environ["REAL"]}
if os.environ["HAVE_TRACE"] == "1" and os.environ["TRACER"] == "strace":
    pat = re.compile(r'pread64\(\d+<(?:' + "|".join(map(re.escape, names)) + r')>, .*, (\d+), (\d+)\) = ')
    reads = sorted((int(m.group(2)), int(m.group(1))) for m in map(pat.search, open(os.environ["TRACE"])) if m)
elif os.environ["HAVE_TRACE"] == "1":
    # truss names no path at a read: follow which descriptor the device
    # was opened on, and count the preads on it while it is.
    opened = re.compile(r'\bopen(?:at)?\((?:AT_FDCWD,)?"([^"]+)"[^)]*\)\s+=\s+(\d+)')
    closed = re.compile(r'\bclose\((\d+)\)')
    # The buffer is printed as the bytes read ("\0\0..."...), commas and
    # all; the size and offset are the last two arguments.
    pread = re.compile(r'\bpread\((\d+),.*,(\d+),(0x[0-9a-f]+|\d+)\)\s+=')
    fds, reads = {}, []
    for line in open(os.environ["TRACE"]):
        m = opened.search(line)
        if m:
            fds[int(m.group(2))] = m.group(1); continue
        m = closed.search(line)
        if m:
            fds.pop(int(m.group(1)), None); continue
        m = pread.search(line)
        if m and fds.get(int(m.group(1))) in names:
            reads.append((int(m.group(3), 0), int(m.group(2))))
    reads.sort()
if os.environ["HAVE_TRACE"] == "1":
    assert reads, "no read of the device seen in the trace"
    twice = [(a, b) for a, b in zip(reads, reads[1:]) if b[0] < a[0] + a[1]]
    assert not twice, f"an address on the device was read twice: {twice}"
    print(f"{len(reads)} reads of the device, none overlapping")
print("ok")
EOF
    if [ "$f7ok" = 1 ]; then result F7 PASS "stop exit 7 at LBA $bad; --device-may-fail heals from $M1; $(grep -v '^ok$' "$WORK/out/f7-check.txt" | tail -n 1)"
    else result F7 FAIL "stop exit $stop, heal exit $heal; $(tail -n 1 "$WORK/out/f7-check.txt")"; fi
else result F7 FAIL "could not find the volume's first L0 block with zdb"; fi

# The case file, checked back (D8's second half; COMPANIONS R-01…R-07).
# Here and not at the end: no run after this one writes to the evidence
# log, and the report is held to everything it names — F7's failing
# device among it, which is this script's to remove. A report checked
# after the device was gone had evidence that was not where it was
# looked for, and `verify` says so with exit 4.
if [ -x "$REPORT" ]; then
    if "$REPORT" build "$EV" -o "$WORK/report.md" >/dev/null 2>"$WORK/out/report.err" && "$REPORT" verify "$WORK/report.md" >"$WORK/out/verify.txt" 2>&1; then
        result R PASS "zvolreport build + verify over $(lines "$EV") records"
    else result R FAIL "$(cat "$WORK/out/report.err" 2>/dev/null | tail -n 1) $(grep -E ' (FAIL|MISSING) ' "$WORK/out/verify.txt" 2>/dev/null | head -n 1) $(tail -n 1 "$WORK/out/verify.txt" 2>/dev/null)"; fi
fi
bad_dev_remove

# A3: an unprivileged user with read access to the devices (a copy of the
# binary it can reach, no evidence log it could not write)
if ! id nobody >/dev/null 2>&1; then result A3 SKIP "no user nobody"
else
    cp "$ZR" "$WORK/zvolrescue-for-nobody"; chmod 755 "$WORK/zvolrescue-for-nobody"; chmod o+rx "$WORK"
    if ! as_nobody test -x "$WORK/zvolrescue-for-nobody"; then
        result A3 SKIP "$WORK is not reachable by nobody (a parent directory is not world-traversable); use a directory under /var/tmp"
    else
        chmod o+r "$M0" "$M1"
        if (cd / && as_nobody "$WORK/zvolrescue-for-nobody" -q -f json list -r "$M0" "$M1") > "$WORK/out/a3.log" 2>"$WORK/out/a3.err"; then
            result A3 PASS "list as nobody, with read access to the two devices and nothing else"
        else result A3 FAIL "exit $?: $(tail -n 1 "$WORK/out/a3.err")"; fi
        chmod o-r "$M0" "$M1"
    fi
fi

# A1, G5: nothing on any device changed; then the kernel still imports
# every pool (an import writes, so it comes after the comparison).
changed=""
for d in $ALL_DEVS; do [ "$(edges "$d")" = "${EDGE[$d]}" ] || changed="$changed $d"; done
imports=""
for p in $POOLS; do
    case $p in "${P}k"|"${P}4"|"${P}5") continue ;; esac
    # shellcheck disable=SC2046
    if zpool import $(import_args "$p") -N "$p" >/dev/null 2>"$WORK/out/import-$p.err"; then zpool export "$p" 2>/dev/null || { sleep 2; zpool export "$p"; }; else imports="$imports $p"; fi
done
if [ -z "$changed" ] && [ -z "$imports" ]; then result A1 PASS "every device's ends unchanged; every pool still imports"
else result A1 FAIL "changed:$changed; do not import:$imports"; fi
if [ -z "$changed" ]; then result G5 PASS "inputs unchanged"; else result G5 FAIL "changed:$changed"; fi
if zpool import -d "$D4" -N "${P}4" >/dev/null 2>&1; then zpool export "${P}4"; d4import="zpool import still works (L2/L3)"; else d4import="zpool import fails"; fi
if [ "$d4" = PASS ]; then result D4 PASS "L2/L3 used; dump matches; $d4import"
else result D4 FAIL "scan or dump; $(tail -n 1 "$WORK/out/d4-assert.err" 2>/dev/null); $d4import"; fi

# ================================================================ the row
say "summary"
os=$(os_pretty)
mark="☑"; [ -z "$FAILED" ] || mark="✗"
note="tests/realworld/kernel-matrix.sh, kernel $(uname -r)"
[ -z "$FAILED" ] || note="$note; failed:$FAILED"
[ -z "$SKIPPED" ] || note="$note; skipped:$SKIPPED"
# shellcheck disable=SC2086
printf '| %s | %s (%s, %s) | %s | `%s` | %s | %s | %s |\n' "$(date -u +%Y-%m-%d)" "$os" "$MODULE_FROM" "$DEVKIND" "$ZFS_VER" "$TOOL_VER" "$(echo $PASSED)" "$mark" "$note" | tee "$WORK/row.md"
echo "passed:$PASSED"
echo "failed:$FAILED"
echo "skipped:$SKIPPED"
[ -z "$FAILED" ]
