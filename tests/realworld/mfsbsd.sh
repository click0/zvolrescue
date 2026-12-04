#!/bin/sh
# E3 on the rescue medium itself (docs/REALWORLD-TESTS.md): mfsBSD, a
# FreeBSD that lives in RAM, two raw disks its own kernel made a pool
# on, and the static binary built on FreeBSD 15 copied in — the way the
# tool reaches a machine with no system left to install anything on.
#
#   sh tests/realworld/mfsbsd.sh WORKDIR ZVOLRESCUE DISK0 DISK1
#
# Runs as root on mfsBSD (or any FreeBSD with a kernel ZFS) with /bin/sh
# and the base system alone: no bash, python or packages, which the
# rescue image does not have. WORKDIR is created on a tmpfs when it does
# not exist yet — mfsBSD's root is a memory disk with little room, and a
# rescue system has no disk of its own to write to. DISK0 and DISK1 are
# overwritten: a mirror pool is made on them, a volume filled, the pool
# exported, and the tool reads them as the devices they are. Nothing
# else on the machine is touched; the pool's name begins with zrw, like
# the matrix's pools, and the script refuses to start if one does.
#
# Output as kernel-matrix.sh gives it: WORKDIR/results.txt (one line per
# check), env.txt, evidence.jsonl, row.md (the Results row), out/*.log.
# Exit 0 when every check passed.
#
# What it covers: E3 (the binary built on 15 runs here: version, scan,
# list, and a dump whose hash is the kernel's), A1 and G5 (the disks
# unchanged to the byte at both ends, the pool importable afterwards),
# R (zvolreport over the run's evidence, when it is beside the binary)
# and H1 (the path an incident takes, rehearsed where a rescue happens:
# incident.sh, when it is beside this script).
set -u

WORK=${1:?work directory}
ZR=${2:?path to zvolrescue}
D0=${3:?first disk}
D1=${4:?second disk}
P=zrw   # pool name prefix, shared with kernel-matrix.sh
POOL=${P}e
VOL=$POOL/vol
VOLSIZE=128M
FILL=96   # MiB of data written at the volume's start; the rest stays a hole

say() { printf '\n== %s\n' "$*"; }
die() { printf 'mfsbsd: %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || die "run as root"
[ "$(uname -s)" = FreeBSD ] || die "this is for FreeBSD (mfsBSD); the matrix is kernel-matrix.sh"
for c in zpool zfs sha256 diskinfo openssl; do command -v "$c" >/dev/null || die "$c not found"; done
for d in "$D0" "$D1"; do [ -c "$d" ] || die "$d is not a character device"; done
[ "$D0" != "$D1" ] || die "the two disks are the same device"
if zpool list -H -o name 2>/dev/null | grep -q "^$P"; then
    die "a pool named $P* is already imported; this script only ever creates and destroys those, so export or destroy it first"
fi

# A rescue system's root is a memory disk with little free room; the
# image and the logs go to a tmpfs of their own unless a directory is
# already there to take them.
if [ ! -d "$WORK" ]; then
    mkdir -p "$WORK"
    mount -t tmpfs tmpfs "$WORK" || die "cannot mount a tmpfs at $WORK"
fi
WORK=$(cd "$WORK" && pwd)
mkdir -p "$WORK/out"
EV=$WORK/evidence.jsonl
: > "$WORK/results.txt"
: > "$EV"
ZR=$(cd "$(dirname "$ZR")" && pwd)/$(basename "$ZR")
REPORT=$(dirname "$ZR")/zvolreport
chmod +x "$ZR" 2>/dev/null
[ -x "$ZR" ] || die "$ZR is not executable"

# ---------------------------------------------------------------- environment
# mfsBSD is FreeBSD booted from a memory disk: its root is /dev/ufs/mfsroot
# (or an md), and the loader carries its mfsbsd.* variables.
ROOTFS=$(df / | awk 'NR == 2 { print $1 }')
if kenv -q mfsbsd.autodhcp >/dev/null 2>&1 || [ "$(hostname)" = mfsbsd ]; then FLAVOR=mfsBSD; else FLAVOR=FreeBSD; fi
REL=$(freebsd-version -k 2>/dev/null || uname -r)
FILE_SAYS=$(file -b "$ZR" 2>/dev/null || echo "file not available")
{
    echo "date: $(date -u +%Y-%m-%d)"
    echo "os: $FLAVOR $REL ($(uname -sr), root on $ROOTFS)"
    echo "kernel: $(uname -r)"
    echo "zfs: $(zfs version 2>/dev/null | tr '\n' ' ')"
    echo "tool: $("$ZR" --version)"
    echo "binary: $FILE_SAYS"
    echo "disks: $D0 $(diskinfo "$D0" | awk '{print $3}') bytes, $D1 $(diskinfo "$D1" | awk '{print $3}') bytes"
} | tee "$WORK/env.txt"
ZFS_VER=$(zfs version 2>/dev/null | sed -n 's/^zfs-\([0-9][0-9.]*\).*/\1/p' | head -n 1)
TOOL_VER=$("$ZR" --version | awk '{print $2}')
# The branch the binary was built for, as its ELF header says it.
BUILT_FOR=$(echo "$FILE_SAYS" | sed -n 's/.*for \(FreeBSD [0-9][0-9.]*\).*/\1/p')

# ---------------------------------------------------------------- helpers
PASSED=""; FAILED=""
result() { # result ID PASS|FAIL note
    printf '%s %s %s\n' "$1" "$2" "$3" | tee -a "$WORK/results.txt"
    case $2 in
        PASS) PASSED="$PASSED $1" ;;
        FAIL) FAILED="$FAILED $1" ;;
    esac
}
run() { # run LOG ARGS... — the tool with the evidence log; exit code in $code
    log=$WORK/out/$1.log; shift
    "$ZR" --evidence-log "$EV" "$@" >"$log" 2>"$log.err"; code=$?
}
# Hash of the first and last 4 MiB of a disk (A1, G5).
edges() { { dd if="$1" bs=1M count=4 status=none; dd if="$1" bs=1M skip=$(( $(diskinfo "$1" | awk '{print $3}') / 1048576 - 4 )) status=none; } | sha256 -q; }
cleanup() {
    set +e
    zpool list -H -o name "$POOL" >/dev/null 2>&1 && zpool destroy "$POOL"
}
# What the disks still hold of a volume (H1), with the base system: no
# python here. A block is on a mirror at its DVA's offset past the 4 MiB
# of labels, on both disks.
# h_copies LISTING DISK: of `zdb -dddddd`'s listing of the volume, a line
# for each copy of each indirect block — its level, the byte it covers
# from, where the copy lies, how long it is, and the SHA-256 of what
# lies there now.
h_copies() {
    awk '$2 ~ /^L[1-9][0-9]*$/ {
        size = ""
        for (i = 3; i <= NF; i++) if ($i ~ /^[0-9a-f]+L\/[0-9a-f]+P$/) { size = $i; sub(/^.*\//, "", size); sub(/P$/, "", size) }
        for (i = 3; i <= NF; i++) if ($i ~ /^[0-9]+:[0-9a-f]+:[0-9a-f]+$/) { split($i, d, ":"); print substr($2, 2), $1, d[2], size }
    }' "$1" | while read -r level off at size; do
        echo "$level $((0x$off)) $((0x$at)) $((0x$size)) $(dd if="$2" bs=512 skip=$(( (4194304 + 0x$at) / 512 )) count=$(( 0x$size / 512 )) 2>/dev/null | sha256 -q)"
    done
}
# h_head LISTING HEAD DISK: of the blocks a reader comes to the volume
# by — the dataset's objset block, which LISTING's first line names as
# its rootbp, and from HEAD, zdb's listing of object 0, the first block
# of every level of the tree its dnode lies in — a line for each copy:
# which block, where the copy lies, how long it is, and the SHA-256 of
# what lies there now.
h_head() {
    {
        sed -n 's/.*rootbp \(.*\)\[L0 DMU objset\].*/\1/p' "$1" | head -n 1 | tr ' ' '\n' | sed -n 's/^DVA\[[0-9]*\]=<[0-9]*:\([0-9a-f]*\):\([0-9a-f]*\)>$/objset \1 \2/p'
        [ ! -r "$2" ] || awk '
            /^ *Object +lvl / { heading = 1; next }
            heading { whose = $1; heading = 0; next }
            whose == "0" && $1 == "0" && $2 ~ /^L[0-9]+$/ {
                size = ""
                for (i = 3; i <= NF; i++) if ($i ~ /^[0-9a-f]+L\/[0-9a-f]+P$/) { size = $i; sub(/^.*\//, "", size); sub(/P$/, "", size) }
                for (i = 3; i <= NF; i++) if ($i ~ /^[0-9]+:[0-9a-f]+:[0-9a-f]+$/) { split($i, d, ":"); print "dnodes-" $2, d[2], size }
            }' "$2"
    } | while read -r what at size; do
        echo "$what $((0x$at)) $((0x$size)) $(dd if="$3" bs=512 skip=$(( (4194304 + 0x$at) / 512 )) count=$(( 0x$size / 512 )) 2>/dev/null | sha256 -q)"
    done
}
# h_head_gone COPIES DISK...: the first of those blocks no copy of which
# is on any of the disks as it was, named; nothing when they hold them
# all. With one gone, no transaction group that names the volume
# reaches its blocks, and a tool that refuses it is right.
h_head_gone() {
    hc=$1; shift
    for hw in $(awk '!seen[$1]++ { print $1 }' "$hc"); do
        alive=no
        while read -r w at size was; do
            [ "$w" = "$hw" ] || continue
            for d in "$@"; do
                [ "$(dd if="$d" bs=512 skip=$(( (4194304 + at) / 512 )) count=$(( size / 512 )) 2>/dev/null | sha256 -q)" != "$was" ] || alive=yes
            done
        done < "$hc"
        if [ "$alive" = no ]; then
            case $hw in
                objset) echo "objset block of the volume" ;;
                *) echo "level-${hw#dnodes-L} block of the tree the volume's dnode lies in" ;;
            esac
            return 0
        fi
    done
}
# h_lost COPIES LISTING DISK RAW IMG: of the 16 KiB blocks IMG has zeroed,
# how many lie behind an indirect block no copy of which holds what it
# held, how many were overwritten where they lay, how many are neither —
# still on the disk, pointers and all — and how many zdb did not list.
h_lost() {
    t=$WORK/h-lost; rm -rf "$t"; mkdir -p "$t"
    : > "$t/alive"; : > "$t/all"; : > "$t/own"
    while read -r level off at size was; do
        echo "$level $off" >> "$t/all"
        now=$(dd if="$3" bs=512 skip=$(( (4194304 + at) / 512 )) count=$(( size / 512 )) 2>/dev/null | sha256 -q)
        [ "$now" != "$was" ] || echo "$level $off" >> "$t/alive"
    done < "$1"
    sort -u "$t/all" > "$t/all.s"; sort -u "$t/alive" > "$t/alive.s"
    comm -23 "$t/all.s" "$t/alive.s" > "$t/dead"
    cmp -l "$4" "$5" 2>/dev/null | awk 'BEGIN { last = -1 } { b = int(($1 - 1) / 16384); if (b != last) { print b; last = b } }' > "$t/zeroed"
    awk -v dead="$t/dead" -v own="$t/own" '
        BEGIN { n = 0; while ((getline l < dead) > 0) { split(l, f, " "); span = 16384; for (k = 0; k < f[1]; k++) span *= 1024; n++; from[n] = f[2]; to[n] = f[2] + span } }
        { at = $1 * 16384; hit = 0; for (i = 1; i <= n; i++) if (at >= from[i] && at < to[i]) hit = 1; if (hit) b++; else print $1 > own }
        END { print b + 0 }' "$t/zeroed" > "$t/behind"
    awk '$2 == "L0" { for (i = 3; i <= NF; i++) if ($i ~ /^[0-9]+:[0-9a-f]+:[0-9a-f]+$/) { split($i, d, ":"); print $1, d[2]; break } }' "$2" > "$t/l0"
    over=0; still=0; unlisted=0
    while read -r b; do
        at=$(awk -v o="$(printf '%x' $(( b * 16384 )))" '$1 == o { print $2; exit }' "$t/l0")
        if [ -z "$at" ]; then unlisted=$((unlisted + 1)); continue; fi
        dd if="$4" bs=16384 skip="$b" count=1 2>/dev/null > "$t/blk"
        if dd if="$3" bs=512 skip=$(( (4194304 + 0x$at) / 512 )) count=32 2>/dev/null | cmp -s - "$t/blk"; then still=$((still + 1)); else over=$((over + 1)); fi
    done < "$t/own"
    echo "$(cat "$t/behind") $over $still $unlisted"
}
trap cleanup EXIT

# ---------------------------------------------------------------- the pool
say "pool: $POOL, a mirror of $D0 and $D1, made by this kernel"
zpool create -f -o ashift=12 -O compression=off "$POOL" mirror "$D0" "$D1" || die "zpool create failed"
zfs create -V "$VOLSIZE" -o volblocksize=16k "$VOL" || die "zfs create -V failed"
dev=/dev/zvol/$VOL
i=0; while [ ! -e "$dev" ] && [ $i -lt 50 ]; do sleep 0.2; i=$((i+1)); done
[ -e "$dev" ] || die "$dev did not appear"
# Deterministic bytes (an AES-CTR keystream), incompressible either way;
# the volume's tail stays a hole.
key=$(printf 'zvolrescue-mfsbsd-2026' | openssl dgst -sha256 | awk '{print $NF}')
head -c $(( FILL * 1048576 )) /dev/zero | openssl enc -aes-256-ctr -K "$key" -iv 00000000000000000000000000000000 2>/dev/null | dd of="$dev" bs=1M status=none || die "writing the volume failed"
zpool sync "$POOL"
# The oracle: the volume as the kernel reads it back, holes as zeros.
KERNEL_SHA=$(dd if="$dev" bs=1M status=none | sha256 -q)
echo "kernel's hash of $VOL: $KERNEL_SHA"
zpool export "$POOL" || die "zpool export failed"
sync

# Both ends of both disks, before the tool reads them (A1, G5).
E0=$(edges "$D0"); E1=$(edges "$D1")

# ---------------------------------------------------------------- E3
say "E3: the binary built on ${BUILT_FOR:-FreeBSD 15} on this $FLAVOR"
e3=PASS; why=""
case $FILE_SAYS in
    *"statically linked"*|*"static-pie linked"*) ;;
    "file not available") why="$why; file(1) is not here to confirm the binary is static" ;;
    *) e3=FAIL; why="$why; not static: $FILE_SAYS" ;;
esac
run version --version
[ "$code" = 0 ] && grep -q '^zvolrescue [0-9]' "$WORK/out/version.log" || { e3=FAIL; why="$why; --version exit $code"; }
run scan scan "$D0" "$D1"
if [ "$code" != 0 ] || ! grep -q "^pool \"$POOL\" guid 0x[0-9a-f]*: state EXPORTED.*READABLE from scanned members" "$WORK/out/scan.log" \
    || ! grep -q "present: $D0\$" "$WORK/out/scan.log" || ! grep -q "present: $D1\$" "$WORK/out/scan.log"; then
    e3=FAIL; why="$why; scan exit $code: $(grep '^pool ' "$WORK/out/scan.log" | head -n 1)$(head -n 1 "$WORK/out/scan.err")"
fi
run list list -r "$D0" "$D1"
if [ "$code" != 0 ] || ! grep -q "^$VOL  *volume " "$WORK/out/list.log"; then
    e3=FAIL; why="$why; list exit $code: $(head -n 1 "$WORK/out/list.err")"
fi
run dump dump "$VOL" "$D0" "$D1" -o "$WORK/vol.img"
if [ "$code" = 0 ] && [ -f "$WORK/vol.img" ]; then
    got=$(sha256 -q "$WORK/vol.img")
    said=$(sed -n 's/^  sha256: \([0-9a-f]*\)$/\1/p' "$WORK/out/dump.log")
    if [ "$got" != "$KERNEL_SHA" ]; then e3=FAIL; why="$why; dump's image hashes $got, the kernel's volume $KERNEL_SHA"
    elif [ "$said" != "$got" ]; then e3=FAIL; why="$why; dump said sha256 $said, the image hashes $got"
    fi
else e3=FAIL; why="$why; dump exit $code: $(tail -n 1 "$WORK/out/dump.err")"; fi
if [ "$e3" = PASS ]; then
    result E3 PASS "the binary built on ${BUILT_FOR:-FreeBSD 15} runs on $FLAVOR $REL: version, scan (pool EXPORTED, READABLE from both disks), list (the volume), dump of $VOLSIZE with the kernel's hash${why}"
else result E3 FAIL "${why#; }"; fi

# ---------------------------------------------------------------- A1, G5
say "A1, G5: the disks after the run"
changed=""
[ "$(edges "$D0")" = "$E0" ] || changed="$changed $D0"
[ "$(edges "$D1")" = "$E1" ] || changed="$changed $D1"
if zpool import -N "$POOL" >/dev/null 2>"$WORK/out/import.err"; then imports=yes; zpool export "$POOL"; else imports=no; fi
if [ -z "$changed" ] && [ "$imports" = yes ]; then result A1 PASS "both disks' ends unchanged; the pool still imports"
else result A1 FAIL "changed:$changed; imports: $imports $(head -n 1 "$WORK/out/import.err" 2>/dev/null)"; fi
if [ -z "$changed" ]; then result G5 PASS "inputs unchanged"; else result G5 FAIL "changed:$changed"; fi

# ---------------------------------------------------------------- R
if [ -x "$REPORT" ]; then
    if "$REPORT" build "$EV" -o "$WORK/report.md" >/dev/null 2>"$WORK/out/report.err" && "$REPORT" verify "$WORK/report.md" >"$WORK/out/verify.txt" 2>&1; then
        result R PASS "zvolreport build + verify over $(wc -l < "$EV" | tr -d ' ') records"
    else result R FAIL "$(tail -n 1 "$WORK/out/verify.txt" "$WORK/out/report.err" 2>/dev/null | tail -n 1)"; fi
fi

# ---------------------------------------------------------------- H1
# An incident rehearsed on the rescue medium, with what it has and no
# more: the volume read through the kernel, destroyed, the pool
# exported, and incident.sh taking it from there (docs/REALWORLD-TESTS.md,
# "Incidents"). A rehearsal: this pool was made for it.
INCIDENT=$(dirname "$0")/incident.sh
if [ -r "$INCIDENT" ]; then
    say "H1: an incident rehearsed with /bin/sh and the base system"
    rm -f "$WORK/vol.img"   # the tmpfs has room for one image at a time
    hcode=""; verdict=""
    if ! zpool import "$POOL" >/dev/null 2>"$WORK/out/h-import.err"; then verdict="the pool did not import: $(head -n 1 "$WORK/out/h-import.err")"
    else
        i=0; while [ ! -e "$dev" ] && [ $i -lt 50 ]; do sleep 0.2; i=$((i+1)); done
        # The bytes as the kernel reads them, for a partial image to be
        # held to: no python here, so cmp and awk do it.
        dd if="$dev" of="$WORK/h-vol.raw" bs=1M 2>/dev/null
        # And where zdb says every block of it lies, with what the copies
        # of its indirect blocks hold now.
        zpool sync "$POOL"
        zdb -dddddd "$VOL" 1 > "$WORK/out/h-blocks.txt" 2>/dev/null
        h_copies "$WORK/out/h-blocks.txt" "$D0" > "$WORK/h-copies.txt"
        # And the blocks it is come to by, for a refusal to be held to.
        zdb -dddddd "$VOL" 0 > "$WORK/out/h-head.txt" 2>/dev/null || true
        h_head "$WORK/out/h-blocks.txt" "$WORK/out/h-head.txt" "$D0" > "$WORK/h-head-copies.txt"
        if ! sh "$INCIDENT" before -o "$WORK/incident-before" "$VOL" > "$WORK/out/h-before.log" 2>&1; then
            verdict="incident.sh before: $(tail -n 1 "$WORK/out/h-before.log")"; zpool export "$POOL"
        elif ! zfs destroy "$VOL" || ! zpool export "$POOL"; then verdict="the destroy or the export failed"
        else
            sync
            # The tools as a release names them, which is how they
            # reach a rescue system.
            mkdir -p "$WORK/bin"
            for b in zvolrescue zvoltimeline zvolreport; do
                [ ! -x "$(dirname "$ZR")/$b" ] || cp "$(dirname "$ZR")/$b" "$WORK/bin/$b-0.0.0-amd64-freebsd"
            done
            sh "$INCIDENT" after -o "$WORK/incident" -b "$WORK/incident-before" -B "$WORK/bin" -c rehearsal "$VOL" "$D0" "$D1" > "$WORK/out/h1-after.log" 2>&1; hcode=$?
            verdict=$(sed -n 's/^verdict: //p' "$WORK/incident/after.txt" 2>/dev/null)
        fi
    fi
    rec=$WORK/incident/record.md
    cp "$rec" "$WORK/out/h1-record.txt" 2>/dev/null; cp "$WORK/incident/after.txt" "$WORK/out/h1-result.txt" 2>/dev/null
    leak=""
    for w in "$POOL" "$D0" "$D1" "$WORK"; do grep -qF -- "$w" "$rec" 2>/dev/null && leak="$leak $w"; done
    yours=$(grep -c 'yours to write' "$rec" 2>/dev/null)
    how=$(echo "$verdict" | cut -d: -f1)
    case "$hcode:$verdict" in
        0:partial*)
            # Every byte that differs from the kernel's reading is a zero,
            # and the 16 KiB blocks that differ are as many as were counted.
            counted=$(sed -n 's/^blocks: .* \([0-9][0-9]*\) zeroed (unreadable).*/\1/p' "$WORK/incident/after.txt")
            # shellcheck disable=SC2046
            set -- $(cmp -l "$WORK/h-vol.raw" "$WORK/incident/volume.img" 2>/dev/null | awk 'BEGIN { last = -1 } { if ($3 != 0) bad++; b = int(($1 - 1) / 16384); if (b != last) { n++; last = b } } END { print n + 0, bad + 0 }')
            if [ "$1" = "${counted:-none}" ] && [ "$2" = 0 ]; then
                how="$how: $1 blocks zeroed and counted, the rest the kernel's bytes"
                # And every one of them a block the disks no longer hold.
                if [ -s "$WORK/h-copies.txt" ]; then
                    # shellcheck disable=SC2046
                    set -- $(h_lost "$WORK/h-copies.txt" "$WORK/out/h-blocks.txt" "$D0" "$WORK/h-vol.raw" "$WORK/incident/volume.img")
                    if [ "$3" = 0 ] && [ "$4" = 0 ]; then how="$how — $2 overwritten where they lay, $1 behind an indirect block overwritten in every copy — and no block the disks still hold given up"
                    else hcode=wrong; verdict="$3 block(s) zeroed that the disks still hold whole, pointers and all; $4 that zdb did not list"; fi
                else how="$how (zdb's listing of the volume was not read: not held to the disks)"
                fi
            else hcode=wrong; verdict="a partial image that is not the volume with its $counted counted blocks zeroed: $1 block(s) differ, $2 byte(s) of them not zero"; fi ;;
        0:refused*)
            # No image: the volume is named, and reached from no
            # transaction group. Right where a block it is come to by
            # is gone from both disks in every copy — the export's own
            # transaction groups can write over the objset block of a
            # volume just destroyed — and a failure where the disks
            # hold them all. (An image read at an older transaction
            # group than the kernel's reading is not told from a wrong
            # one here; kernel-matrix.sh, which has python, does that.)
            if [ -s "$WORK/h-head-copies.txt" ]; then
                gone=$(h_head_gone "$WORK/h-head-copies.txt" "$D0" "$D1")
                if [ -n "$gone" ]; then how="refused, and rightly: the $gone is overwritten in every copy on both disks, and no transaction group that names it reaches its blocks"
                else hcode=wrong; verdict="refused, and the disks still hold every block the volume is come to by"; fi
            else hcode=wrong; verdict="refused, and zdb's listing gave no block above the volume's own to hold that to"; fi ;;
    esac
    case "$hcode:$verdict" in
        0:bit-exact*|0:partial*|0:refused*)
            if [ -z "$leak" ] && [ "$yours" = 5 ] && ! grep -q '[?]' "$rec"; then
                result H1 PASS "$how; $(sed -n 's/^inputs: //p' "$WORK/incident/after.txt"); the record names nothing and is filled but for the operator's five lines"
            else result H1 FAIL "the record: names in it:${leak:- none}; lines left to the operator: $yours, wanted 5"; fi ;;
        *) result H1 FAIL "incident.sh exit ${hcode:-none}: ${verdict:-$(tail -n 1 "$WORK/out/h1-after.log" 2>/dev/null)}" ;;
    esac
fi

# The pool is this script's to remove: import it back and destroy it, so
# the disks do not carry a zrw pool after the run.
zpool import -N "$POOL" >/dev/null 2>&1 && zpool destroy "$POOL"

# ================================================================ the row
say "summary"
mark="☑"; [ -z "$FAILED" ] || mark="✗"
note="tests/realworld/mfsbsd.sh; the static binary built on ${BUILT_FOR:-FreeBSD 15}, root on $ROOTFS"
[ -z "$FAILED" ] || note="$note; failed:$FAILED"
# shellcheck disable=SC2086
printf '| %s | %s %s (FreeBSD in RAM, raw disks) | %s | `%s` | %s | %s | %s |\n' "$(date -u +%Y-%m-%d)" "$FLAVOR" "$REL" "$ZFS_VER" "$TOOL_VER" "$(echo $PASSED)" "$mark" "$note" | tee "$WORK/row.md"
echo "passed:$PASSED"
echo "failed:$FAILED"
[ -z "$FAILED" ]
