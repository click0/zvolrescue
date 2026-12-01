#!/bin/sh
# An incident on a real pool, taken down while it happens
# (docs/REALWORLD-TESTS.md, "Incidents").
#
#   sh incident.sh facts  [DEV...]
#   sh incident.sh before -o DIR POOL/VOLUME
#   sh incident.sh after  -o DIR [-b DIR] [-s SHA256] [-t TXG] [-B BINDIR] [-c CASE] [-l] VOLUME DEV...
#   sh incident.sh record DIR
#
# It reads, and that is all it does to a pool: nothing here creates,
# destroys, exports, imports or writes to one. What makes the incident —
# the `zfs destroy`, the pulled disk, the power cut — is the operator's
# act or the world's, never this script's.
#
#   facts   the machine and the disks as a record may say them: the
#           system, the kernel, the ZFS, and of each device its size,
#           sector sizes, kind and model. No host name, no serial number,
#           no device path.
#   before  on the host, while the volume can still be read: its
#           properties, the pool's age and features, the disks under it,
#           and the SHA-256 of the whole volume as the kernel reads it —
#           the only oracle an incident has. Needs the kernel ZFS. Skip
#           it and the record says the image was not compared; what
#           vouches for it then is the operator's to write.
#   after   on the rescue system, or on the host once the pool is out of
#           service: scan, the volume's history, the dump, both ends of
#           every member hashed before and after, the report built and
#           checked, and the record written. Needs zvolrescue; with
#           zvoltimeline and zvolreport beside it the record has their
#           lines too — in BINDIR under their plain names or as a
#           release names them. /bin/sh and the base system are enough —
#           mfsBSD has no more. -l says the pool is imported and in use while
#           it is read (a root pool on a host that has to stay up): the
#           members then change under the read, which the record says
#           instead of the run failing for it, and blocks the pool
#           reuses meanwhile come out zeroed and counted.
#   record  the record again, from what DIR holds: after more runs made
#           by hand with `--evidence-log DIR/evidence.jsonl`.
#
# DIR/record.md is what is meant to leave the machine. It holds no name
# of a pool, a dataset, a host or a device; everything else in DIR does
# and stays with the operator. Read the record before it goes anywhere.
#
# Exit 0: the run ended as the tool promises it may — the image is the
# kernel's to the bit, or was not compared, or is partial with the loss
# counted, or the tool refused and said why. Exit 2: it did not — the
# image differs from the kernel's reading with nothing said, the tool
# crashed, a member changed under the read, or the report does not
# check. Exit 1: the script could not do its work.
set -u

say() { printf '\n== %s\n' "$*"; }
die() { printf 'incident: %s\n' "$*" >&2; exit 1; }
usage() { sed -n '2,8p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 1; }

OS=$(uname -s)

# ---------------------------------------------------------------- platform
if command -v sha256sum >/dev/null 2>&1; then sha_stdin() { sha256sum | cut -d' ' -f1; }
elif command -v sha256 >/dev/null 2>&1; then sha_stdin() { sha256 -q; }
else sha_stdin() { openssl dgst -sha256 -r | cut -d' ' -f1; }
fi
# The size of a device or a file, in bytes.
size_of() {
    if [ -f "$1" ]; then wc -c < "$1" | tr -d ' '
    elif [ "$OS" = FreeBSD ]; then diskinfo "$1" | awk '{print $3}'
    else blockdev --getsize64 "$1"
    fi
}
os_pretty() {
    if [ "$OS" = FreeBSD ]; then
        rel=$(freebsd-version -k 2>/dev/null || uname -r)
        if kenv -q mfsbsd.autodhcp >/dev/null 2>&1; then echo "mfsBSD $rel (FreeBSD in RAM)"; else echo "FreeBSD $rel"; fi
    elif [ -r /etc/os-release ]; then (. /etc/os-release && echo "${PRETTY_NAME:-$NAME}")
    else uname -s
    fi
}
memory() {
    if [ -r /proc/meminfo ]; then awk '/^MemTotal:/ { printf "%.1f GiB\n", $2 / 1048576 }' /proc/meminfo
    elif [ "$OS" = FreeBSD ]; then sysctl -n hw.physmem | awk '{ printf "%.1f GiB\n", $1 / 1073741824 }'
    else echo unknown
    fi
}
# What a free-text field from the hardware may hold in a record: the
# characters a model name is made of, and no more of them than one has.
plain() { tr -cd 'A-Za-z0-9 ._+/-' | sed 's/  */ /g; s/^ //; s/ $//' | cut -c1-60; }

# disk_facts DEV: one line, with nothing that names the machine or the
# drive itself — a model, never a serial number.
disk_facts() {
    d=$1
    if [ -f "$d" ]; then echo "disk: image file, $(size_of "$d") bytes"; return; fi
    [ -e "$d" ] || { echo "disk: not here"; return; }
    if [ "$OS" = FreeBSD ]; then
        name=${d#/dev/}
        v=$(diskinfo -v "$d" 2>/dev/null)
        field() { printf '%s\n' "$v" | awk -F'\t' -v k="$1" '{ key = $3; sub(/^# /, "", key); if (index(key, k) == 1) { gsub(/^ +| +$/, "", $2); print $2; exit } }'; }
        bytes=$(field "mediasize in bytes"); logical=$(field "sectorsize"); stripe=$(field "stripesize")
        model=$(field "Disk descr." | plain); rpm=$(field "Rotation rate in RPM")
        case $rpm in ""|Unknown*) turns="" ;; 0|"Not_Rotating"*) turns=", not rotating" ;; *) turns=", rotating (${rpm} RPM)" ;; esac
        case $name in
            nda*|nvd*) kind="NVMe" ;;
            ada*) kind="SATA (ada)" ;;
            da*) kind="SCSI, SAS or USB (da)" ;;
            vtbd*) kind="virtio" ;;
            md*) kind="md device" ;;
            zvol/*) kind="zvol" ;;
            mirror/*|concat/*|stripe/*|raid*/*) kind="GEOM $(echo "$name" | cut -d/ -f1)" ;;
            *) kind="GEOM provider" ;;
        esac
        physical=$logical; [ -z "$stripe" ] || [ "$stripe" = 0 ] || physical=$stripe
        echo "disk: ${bytes:-?} bytes, sectors ${logical:-?} logical / ${physical:-?} physical, $kind$turns${model:+, $model}"
        return
    fi
    real=$(readlink -f "$d")
    name=${real##*/}
    sys=/sys/class/block/$name
    [ -d "$sys" ] || { echo "disk: $(size_of "$d" 2>/dev/null || echo '?') bytes, not a block device this kernel describes"; return; }
    whole=$name
    [ ! -e "$sys/partition" ] || whole=$(basename "$(readlink -f "$sys/..")")
    q=/sys/class/block/$whole/queue
    bytes=$(( $(cat "$sys/size") * 512 ))
    logical=$(cat "$q/logical_block_size" 2>/dev/null); physical=$(cat "$q/physical_block_size" 2>/dev/null)
    case $(cat "$q/rotational" 2>/dev/null) in 1) turns=", rotating" ;; 0) turns=", not rotating" ;; *) turns="" ;; esac
    model=""; [ ! -r "/sys/class/block/$whole/device/model" ] || model=$(plain < "/sys/class/block/$whole/device/model")
    host=$(readlink -f "/sys/class/block/$whole/device" 2>/dev/null | grep -o 'host[0-9]*' | head -n 1)
    via=""
    [ -z "$host" ] || [ ! -r "/sys/class/scsi_host/$host/proc_name" ] || via=$(plain < "/sys/class/scsi_host/$host/proc_name")
    case $whole in
        nvme*) kind="NVMe" ;;
        loop*) kind="loop device"; turns="" ;;
        dm-*) kind="device-mapper"; turns="" ;;
        md*) kind="md RAID" ;;
        vd*) kind="virtio" ;;
        zd*) kind="zvol"; turns="" ;;
        sd*) kind="SCSI disk${via:+ on $via}" ;;
        *) kind="block device" ;;
    esac
    part=""; [ "$whole" = "$name" ] || part=", a partition of a $(( $(cat "/sys/class/block/$whole/size") * 512 ))-byte disk"
    echo "disk: $bytes bytes$part, sectors ${logical:-?} logical / ${physical:-?} physical, $kind$turns${model:+, $model}"
}

facts() {
    echo "date: $(date -u +%Y-%m-%d)"
    echo "os: $(os_pretty)"
    echo "kernel: $(uname -srm)"
    if command -v zfs >/dev/null 2>&1 && zfs version >/dev/null 2>&1; then
        echo "zfs: $(zfs version 2>/dev/null | tr '\n' ' ' | sed 's/ $//')"
    else echo "zfs: no kernel ZFS on this system"
    fi
    echo "memory: $(memory)"
    for dev in "$@"; do disk_facts "$dev"; done
}

# ---------------------------------------------------------------- before
before() {
    vol=$1
    for c in zfs zpool dd; do command -v "$c" >/dev/null 2>&1 || die "$c not found: 'before' is for the host, with the kernel ZFS that has the pool"; done
    pool=${vol%%/*}
    [ "$(zfs get -H -o value type "$vol" 2>/dev/null)" = volume ] || die "$vol is not a volume this ZFS has"
    dev=/dev/zvol/$vol
    [ -e "$dev" ] || die "$dev is not there to read (volmode=none, or the device has not appeared): the kernel's reading of the volume is what 'before' is for"
    mkdir -p "$DIR" || die "cannot make $DIR"
    out=$DIR/before.txt
    [ ! -e "$out" ] || die "$out is there already: one volume to a directory"
    prop() { v=$(zfs get -Hp -o value "$1" "$vol" 2>/dev/null) && [ -n "$v" ] && echo "$v" || echo "-"; }
    pprop() { v=$(zpool get -Hp -o value "$1" "$pool" 2>/dev/null) && [ -n "$v" ] && echo "$v" || echo "-"; }

    say "the volume as the kernel reads it: SHA-256 of $(prop volsize) bytes"
    t0=$(date +%s)
    sum=$(dd if="$dev" bs=1M 2>/dev/null | sha_stdin)
    t1=$(date +%s)
    [ -n "$sum" ] || die "could not read $dev"

    # The members, for what the record says of the disks: every token of
    # the pool's status that is a device here.
    members=""
    for tok in $( { zpool status -LP "$pool" 2>/dev/null || zpool status "$pool"; } | awk '/^config:/ { on = 1; next } /^errors:/ { on = 0 } on && NF && $1 != "NAME" { print $1 }'); do
        [ "$tok" != "$pool" ] || continue
        case $tok in /dev/*) cand=$tok ;; *) cand=/dev/$tok ;; esac
        if [ -b "$cand" ] || [ -c "$cand" ]; then members="$members $cand"; fi
    done
    {
        echo "name: $vol"
        echo "taken: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
        echo "sha256: $sum"
        echo "hashed-in: $(( t1 - t0 )) s"
        echo "volume: $(prop volsize) bytes, volblocksize $(prop volblocksize), compression $(prop compression), checksum $(prop checksum), encryption $(prop encryption), dedup $(prop dedup), copies $(prop copies); $(prop referenced) bytes referenced; $(zfs list -H -t snapshot -o name -r -d 1 "$vol" 2>/dev/null | wc -l | tr -d ' ') snapshot(s)"
        made=$(zpool history "$pool" 2>/dev/null | sed -n '2p' | cut -c1-10)
        case $made in [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]) ;; *) made="" ;; esac
        wrote=$(zpool history -i "$pool" 2>/dev/null | sed -n 's/.*software version \([A-Za-z0-9._/-]*\).*/\1/p' | awk '!seen[$0]++' | tr '\n' ' ' | sed 's/ $//')
        echo "pool: made ${made:-at a date its history does not give}${wrote:+; written by: $wrote}"
        echo "pool-space: $(pprop size) bytes, $(pprop capacity) % full, $(pprop fragmentation) % fragmented"
        echo "features-active: $(zpool get -H -o property,value all "$pool" 2>/dev/null | awk '$1 ~ /^feature@/ && $2 == "active" { sub(/^feature@/, "", $1); printf "%s ", $1 }' | sed 's/ $//')"
    } > "$out"
    # shellcheck disable=SC2086
    facts $members > "$DIR/facts-host.txt"
    echo "the kernel's SHA-256 of the volume: $sum"
    echo "wrote $out and $DIR/facts-host.txt"
    echo "they go with you to the rescue system: sh incident.sh after -o NEWDIR -b $DIR ..."
}

# ---------------------------------------------------------------- after
# tool NAME: the program in $BIN, under its plain name or the one a
# release gives it (zvolrescue-0.9.18-amd64-freebsd): the first that is
# executable and runs on this machine.
tool() {
    if [ -x "$BIN/$1" ]; then echo "$BIN/$1"; return; fi
    for f in "$BIN/$1"-*; do
        if [ -f "$f" ] && [ -x "$f" ] && elf_for_here "$f" && "$f" --version >/dev/null 2>&1; then echo "$f"; return; fi
    done
    echo "$BIN/$1"
}
# An ELF for this system and this machine, by its header: a release has
# a file for every platform, and one for another is not to be tried —
# a shell handed a binary it cannot execute reads it as a script.
elf_for_here() {
    # shellcheck disable=SC2046
    set -- $(dd if="$1" bs=1 count=20 2>/dev/null | od -An -tu1)
    [ $# -ge 20 ] && [ "$1 $2 $3 $4" = "127 69 76 70" ] || return 1
    abi=$8; shift 18; machine=$(( $1 + $2 * 256 ))
    case $OS in FreeBSD) [ "$abi" = 9 ] || return 1 ;; *) [ "$abi" != 9 ] || return 1 ;; esac
    case $(uname -m) in
        x86_64|amd64) [ "$machine" = 62 ] ;;
        aarch64|arm64) [ "$machine" = 183 ] ;;
        *) true ;;
    esac
}
# Hash of the first and last 4 MiB of a member: it was not written to.
edges() {
    mib=$(( $(size_of "$1") / 1048576 ))
    if [ "$mib" -le 8 ]; then dd if="$1" bs=1M 2>/dev/null | sha_stdin
    else { dd if="$1" bs=1M count=4 2>/dev/null; dd if="$1" bs=1M skip=$(( mib - 4 )) 2>/dev/null; } | sha_stdin
    fi
}
# A line of the tool's as a record may carry it: the volume's name, the
# pool's and the members' paths taken out.
unnamed() {
    sed -e "s|\"$VOLUME\"|the volume|g" -e "s|$VOLUME|the volume|g" -e "s|\"$POOL\"|the pool|g" -e "s|$POOL/[^ ]*|a dataset|g" | {
        if [ -s "$DIR/members.txt" ]; then
            n=0; script=""
            while IFS= read -r m; do n=$((n + 1)); script="$script -e s|$m|member-$n|g"; done < "$DIR/members.txt"
            # shellcheck disable=SC2086
            sed $script
        else cat
        fi
    }
}

after() {
    VOLUME=$1; shift
    POOL=${VOLUME%%/*}
    [ $# -gt 0 ] || die "after: name the members to read"
    ZR=$(tool zvolrescue); ZT=$(tool zvoltimeline); ZP=$(tool zvolreport)
    [ -x "$ZR" ] || die "no zvolrescue in $BIN that runs here (-B DIR names where the tools are; a release's file wants chmod +x)"
    mkdir -p "$DIR/out" || die "cannot make $DIR"
    [ ! -e "$DIR/after.txt" ] || die "$DIR/after.txt is there already: one volume to a directory"
    if [ -n "$FROM" ]; then
        [ -r "$FROM/before.txt" ] || die "$FROM/before.txt: nothing 'before' wrote is there"
        [ "$FROM" -ef "$DIR" ] || cp "$FROM/before.txt" "$FROM/facts-host.txt" "$DIR/" || die "cannot copy the record of before"
    fi
    if [ -r "$DIR/before.txt" ]; then
        was=$(sed -n 's/^name: //p' "$DIR/before.txt")
        [ "$was" = "$VOLUME" ] || die "$DIR/before.txt is of $was, not of $VOLUME"
        [ -n "$KNOWN" ] || KNOWN=$(sed -n 's/^sha256: //p' "$DIR/before.txt")
    fi
    EV=$DIR/evidence.jsonl
    IMG=$DIR/volume.img
    : > "$DIR/members.txt"
    for m in "$@"; do printf '%s\n' "$m" >> "$DIR/members.txt"; done
    run() { # run LOG PROGRAM ARGS...: exit code in $code
        log=$DIR/out/$1.log; prog=$2; shift 2
        "$prog" --evidence-log "$EV" "$@" > "$log" 2> "$log.err"; code=$?
    }

    say "the system and the members"
    facts "$@" | tee "$DIR/facts.txt"
    ends=""
    for m in "$@"; do ends="$ends $(edges "$m")"; done

    say "scan"
    run scan "$ZR" scan "$@"
    scan=$code
    grep '^pool ' "$DIR/out/scan.log" || cat "$DIR/out/scan.log.err"

    history="zvoltimeline was not beside zvolrescue"
    if [ -x "$ZT" ]; then
        say "what the pool's history says of the volume"
        run timeline "$ZT" "$@" --dataset "$VOLUME"
        cat "$DIR/out/timeline.log"
        gone=$(awk '$3 == "destroyed" { line = $1 " (" $2 ")" } END { print line }' "$DIR/out/timeline.log")
        last=$(grep ' destroyed ' "$DIR/out/timeline.log" | sed -n 's/.*last seen at txg \([0-9][0-9]*\).*/\1/p' | tail -n 1)
        if [ -n "$gone" ]; then history="destroyed at txg $gone${last:+, last seen at txg $last}"
        elif [ "$code" = 0 ]; then history="no destroy of it in the transaction groups still readable"
        else history="nothing about it in the transaction groups still readable (zvoltimeline exit $code)"
        fi
    fi

    say "dump"
    t0=$(date +%s)
    if [ -n "$TXG" ]; then run dump "$ZR" dump "$VOLUME" "$@" --txg "$TXG" -o "$IMG"
    else run dump "$ZR" dump "$VOLUME" "$@" -o "$IMG"
    fi
    dump=$code
    t1=$(date +%s)
    cat "$DIR/out/dump.log"; cat "$DIR/out/dump.log.err" >&2
    said=$(sed -n 's/^  sha256: \([0-9a-f]*\)$/\1/p' "$DIR/out/dump.log" | tail -n 1)
    got=""; [ ! -f "$IMG" ] || got=$(sha_stdin < "$IMG")
    zeroed=$(sed -n 's/^  blocks: .* \([0-9][0-9]*\) zeroed (unreadable).*/\1/p' "$DIR/out/dump.log" | tail -n 1)

    bad=0
    case $dump in
        0)
            if [ -z "$got" ] || [ "$said" != "$got" ]; then verdict="DEFECT: exit 0, and the image hashes ${got:-nothing} where the tool said ${said:-nothing}"; bad=1
            elif [ -z "$KNOWN" ]; then verdict="recovered whole by the tool's account; not compared here with a reading of the kernel's"
            elif [ "$got" = "$KNOWN" ]; then verdict="bit-exact: the image's SHA-256 is the kernel's reading of the volume before the loss"
            else verdict="MISMATCH: exit 0, and the image's SHA-256 is not the one taken before the loss — a defect of the tool, unless the volume was written to after it was hashed"; bad=1
            fi ;;
        4)
            if [ -n "$KNOWN" ] && [ "$got" = "$KNOWN" ]; then verdict="bit-exact, with a warning (exit 4): the image's SHA-256 is the kernel's reading of the volume before the loss"
            else verdict="partial (exit 4): ${zeroed:-an unknown number of} block(s) zeroed and counted; the rest not compared here"
            fi ;;
        3) verdict="refused (exit 3): $(tail -n 1 "$DIR/out/dump.log.err" | unnamed)" ;;
        5|6|7) verdict="stopped (exit $dump): $(tail -n 1 "$DIR/out/dump.log.err" | unnamed)" ;;
        1) verdict="not run (exit 1): $(tail -n 1 "$DIR/out/dump.log.err" | unnamed)" ;;
        *) verdict="DEFECT: the tool ended with status $dump: $(tail -n 1 "$DIR/out/dump.log.err" | unnamed)"; bad=1 ;;
    esac

    n=0; changed=""
    for m in "$@"; do
        n=$((n + 1))
        # shellcheck disable=SC2086
        was=$(set -- $ends; eval "echo \${$n}")
        [ "$(edges "$m")" = "$was" ] || changed="$changed member-$n"
    done

    report="zvolreport was not beside zvolrescue"
    if [ -x "$ZP" ]; then
        say "the report, built and checked"
        if "$ZP" build "$EV" -o "$DIR/report.json" --md "$DIR/report.md" ${CASE:+--case "$CASE"} > "$DIR/out/report.log" 2>&1 \
            && "$ZP" verify "$DIR/report.json" > "$DIR/out/verify.log" 2>&1; then
            report="SHA-256 $(sha_stdin < "$DIR/report.json"); verify: $(tail -n 1 "$DIR/out/verify.log")"
        else
            report="DEFECT: does not build or does not check: $(cat "$DIR/out/report.log" "$DIR/out/verify.log" 2>/dev/null | tail -n 1 | unnamed)"; bad=1
        fi
        tail -n 1 "$DIR/out/verify.log" 2>/dev/null
    fi

    {
        echo "case: ${CASE:-}"
        echo "tools: $("$ZR" --version)$( [ ! -x "$ZT" ] || printf ', %s' "$("$ZT" --version)")$( [ ! -x "$ZP" ] || printf ', %s' "$("$ZP" --version)")"
        echo "binary: $(file -b "$ZR" 2>/dev/null | awk -F', ' '{ out = $1; for (i = 2; i <= NF; i++) if ($i ~ /linked$/ || $i ~ /^for /) out = out ", " $i; print out }' | tr -cd 'A-Za-z0-9 ._,/-')"
        echo "pool: $(sed -n 's/^pool "[^"]*" guid 0x[0-9a-f]*: //p' "$DIR/out/scan.log" | head -n 1) (scan exit $scan)"
        echo "layout: $(awk '
            /^  [^ ]+ \(guid 0x[0-9a-f]+, ashift [0-9]+\)$/ { flush(); top = $1; sub(/-[0-9]+$/, "", top); gsub(/[^a-z0-9:]/, "", top); a = $NF; sub(/\)$/, "", a); have = 1; next }
            have && /^    0x[0-9a-f]+ / { all++; if ($0 !~ / MISSING$/) here++; next }
            { flush() }
            function flush() { if (have) printf "%s(%d of %d member(s) read, ashift %s) ", top, here, all, a; have = 0; all = 0; here = 0 }
            END { flush() }' "$DIR/out/scan.log" | sed 's/ $//')"
        lo=$(sed -n 's/^  verified txg window: \([0-9]*\)\.\.=\([0-9]*\)$/\1/p' "$DIR/out/scan.log" | sort -n | head -n 1)
        hi=$(sed -n 's/^  verified txg window: \([0-9]*\)\.\.=\([0-9]*\)$/\2/p' "$DIR/out/scan.log" | sort -n | tail -n 1)
        echo "txg-window: ${lo:-?}..${hi:-?}"
        echo "history: $history"
        echo "dump: exit $dump${TXG:+, at --txg $TXG as the operator asked}"
        echo "dump-says: $(sed -n 's/^.*: \([0-9][0-9]* bytes\) from .* at txg \([0-9][0-9]*\) (\([^)]*\)) -> .*$/\1 at txg \2 (\3)/p' "$DIR/out/dump.log" | tail -n 1)"
        echo "blocks: $(sed -n 's/^  blocks: //p' "$DIR/out/dump.log" | tail -n 1)"
        echo "sha256: $got"
        echo "kernel-sha256: $KNOWN"
        echo "elapsed: $(( t1 - t0 )) s"
        echo "verdict: $verdict"
        if [ -n "$LIVE" ]; then echo "inputs: read while the pool was imported and in use${changed:+; changed under the read:$changed}"
        elif [ -z "$changed" ]; then echo "inputs: unchanged at both ends"
        else echo "inputs: CHANGED under the read:$changed"
        fi
        echo "report: $report"
    } > "$DIR/after.txt"
    [ -z "$changed" ] || [ -n "$LIVE" ] || bad=1

    record
    say "outcome"
    echo "$verdict"
    [ -z "$changed" ] || [ -n "$LIVE" ] || echo "a member changed while it was read:$changed — the pool is in use (say so with -l), or something wrote to the evidence"
    echo "the record: $DIR/record.md — no names in it; read it before it leaves this machine"
    case $dump in
        3) echo "what is left when no transaction group has the volume is carving: zvolcarve, with --evidence-log $EV, then: sh $0 record $DIR" ;;
    esac
    [ "$bad" = 0 ] || return 2
    return 0
}

# ---------------------------------------------------------------- record
record() {
    [ -r "$DIR/after.txt" ] || die "$DIR/after.txt: nothing 'after' wrote is there"
    a() { sed -n "s/^$1: //p" "$DIR/after.txt" | head -n 1; }
    b() { [ ! -r "$DIR/before.txt" ] || sed -n "s/^$1: //p" "$DIR/before.txt" | head -n 1; }
    f() { [ ! -r "$1" ] || sed -n "s/^$2: //p" "$1" | head -n 1; }
    # The disks of a facts file, like ones counted together.
    disks() { [ ! -r "$1" ] || sed -n 's/^disk: //p' "$1" | sort | uniq -c | awk '{ n = $1; $1 = ""; sub(/^ /, ""); printf "%s%d × %s", (NR > 1 ? "; " : ""), n, $0 }'; }
    yours() { printf '_yours to write: %s_' "$1"; }
    row() { printf '| %s | %s |\n' "$1" "$2"; }
    {
        echo "### I-N. $(yours "one line — what was lost, and how it ended")"
        echo
        echo "| | |"
        echo "|---|---|"
        row "Date" "$(f "$DIR/facts.txt" date)"
        row "Kind" "$(yours "in the wild, or induced on a pool in real use")"
        row "Use case" "$(yours "UC-1 … UC-4 of SPEC §4, or what it was instead")"
        row "What happened" "$(yours "the cause; what the pool went on doing between the loss and the last write; who ran the rescue")"
        if [ -r "$DIR/before.txt" ]; then
            row "Host" "$(f "$DIR/facts-host.txt" os); kernel $(f "$DIR/facts-host.txt" kernel); $(f "$DIR/facts-host.txt" zfs); memory $(f "$DIR/facts-host.txt" memory)"
            row "Disks" "$(disks "$DIR/facts-host.txt")"
            row "Pool" "$(b pool); $(b pool-space); features active: $(b features-active)"
            row "Volume" "$(b volume)"
        else
            row "Host" "$(yours "the system that wrote the pool: OS, kernel, OpenZFS")"
            row "Pool" "$(yours "when it was made and by what, how full, what it has been through")"
            row "Volume" "$(yours "size, volblocksize, compression, what was on it")"
        fi
        row "Rescue system" "$(f "$DIR/facts.txt" os); kernel $(f "$DIR/facts.txt" kernel); $(f "$DIR/facts.txt" zfs); memory $(f "$DIR/facts.txt" memory)"
        row "Read from" "$(disks "$DIR/facts.txt")"
        row "Tool" "$(a tools); $(a binary)"
        row "Pool as found" "$(a pool); $(a layout); verified TXGs $(a txg-window)"
        row "Volume as found" "$(a history)"
        row "Dump" "$(a dump); $(a dump-says); blocks: $(a blocks); $(a elapsed) for the whole run"
        row "Outcome" "$(a verdict)"
        if [ -n "$(b sha256)" ]; then row "Verified by" "SHA-256 of the volume taken through the kernel before the loss ($(b taken), $(b hashed-in) to hash)"
        elif [ -n "$(a kernel-sha256)" ]; then row "Verified by" "a SHA-256 the operator gave (-s): $(yours "where it is from")"
        else row "Verified by" "$(yours "what vouches for the image besides this tool — the guest's fsck and boot, files against a backup, an application's own check")"
        fi
        row "Members" "$(a inputs)"
        row "Report" "$(a report)"
        if [ -r "$DIR/evidence.jsonl" ]; then row "Evidence log" "$(wc -l < "$DIR/evidence.jsonl" | tr -d ' ') record(s), with the operator"; fi
        row "What it changed" "$(yours "what the tool or its documents got wrong or made hard, and the commits that answered it; or nothing")"
    } > "$DIR/record.md"
}

# ---------------------------------------------------------------- main
[ $# -gt 0 ] || usage
cmd=$1; shift
DIR=""; FROM=""; KNOWN=""; TXG=""; CASE=""; LIVE=""
BIN=$(dirname "$(command -v zvolrescue 2>/dev/null || echo ./zvolrescue)")
case $cmd in
    facts) facts "$@"; exit 0 ;;
    record)
        [ $# -eq 1 ] || usage
        DIR=$1; record; echo "wrote $DIR/record.md"; exit 0 ;;
    before|after) ;;
    *) usage ;;
esac
while getopts o:b:s:t:B:c:l opt; do
    case $opt in
        o) DIR=$OPTARG ;;
        b) FROM=$OPTARG ;;
        s) KNOWN=$OPTARG ;;
        t) TXG=$OPTARG ;;
        B) BIN=$OPTARG ;;
        c) CASE=$OPTARG ;;
        l) LIVE=1 ;;
        *) usage ;;
    esac
done
shift $((OPTIND - 1))
[ -n "$DIR" ] || die "$cmd: -o DIR, where what is taken down goes"
[ $# -gt 0 ] || usage
case $KNOWN in *[!0-9a-f]*) die "-s takes a SHA-256 in lower-case hex" ;; esac
BIN=$(cd "$BIN" 2>/dev/null && pwd) || die "-B: no such directory"
case $cmd in
    before) [ $# -eq 1 ] || die "before: one volume"; before "$1" ;;
    after) after "$@" ;;
esac
