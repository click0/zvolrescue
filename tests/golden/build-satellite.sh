#!/bin/sh
# Build a satellite of the golden image (zvolrescue-testdata ROADMAP,
# stage 2): a small pool on file-backed members made for one pool-level
# feature that the golden pool does not have, with the same oracle the
# golden image's builder records — every capture from OpenZFS, nothing
# from zvolrescue.
#
#   sh tests/golden/build-satellite.sh OUT NAME [TAG]
#
# NAME is one of the recipes below; the pool is `sat-NAME`, the tag
# `sat-NAME-v1` unless TAG says otherwise. Runs where build-image.sh
# runs (Linux with the OpenZFS kernel module, as root). Output as
# build-image.sh's: OUT/release/ (zstd-compressed members + SHA256SUMS),
# OUT/oracle/ and OUT/IMAGE.md; no older copies — no manifest of a
# satellite uses one.
#
#   removal     three mirrors, the middle one removed: the indirect vdev
#   checkpoint  a pool checkpoint, a volume destroyed after it
#   spare       raidz2 with a hot spare at work and a replacing that did not finish
#   expand      raidz1 expanded from three disks to four
#   special     special and dedup vdevs
#   ashift      raidz1 at ashift 9 beside raidz1 at ashift 13
#   slog        a separate intent log, with records the pool never applied
#   mmp         multihost=on: the uberblocks of its heartbeat
#   compat20    the feature set of OpenZFS 2.0 (compatibility=openzfs-2.0-linux)
#   nofeatures  a pool of version 5000 with every feature disabled (-d)
#   v28         a pool of version 28, before feature flags
#   freebsd     made on FreeBSD with its base OpenZFS, on GPT partitions
#               as its installer lays them out (run on FreeBSD)
#   freebsd14   the same made by OpenZFS 2.2 (run on FreeBSD 14)
#   debian12    a mirror beside a raidz2 made by OpenZFS 2.1, with an
#               encrypted volume, one of zstd and one of gang blocks
#               (run on Debian 12, its zfs-dkms)
#   ubuntu20    a mirror beside a raidz2 made by ZFS on Linux 0.8, the
#               first with encryption: volumes of aes-256-ccm under a
#               passphrase (run on Ubuntu 20.04, its kernel's own)
#   ubuntu18    a mirror beside a raidz1 made by ZFS on Linux 0.7: before
#               encryption, device removal and project quotas, a
#               dataset's header of 2 KiB (run on Ubuntu 18.04)
#   scale       a pool of thousands of datasets, held out of regular runs
#   large       a volume of 10 GiB of content ZFS compresses, held out
#   cryptoff    encrypted datasets with their checksums off, on a mirror
#               beside a raidz1, one volume written with ganging forced
#   gang        one raidz2 and nothing beside it, with volumes and a
#               filesystem of gang blocks: of one piece and of many,
#               checksummed and encrypted with no checksum
#   parity      a raidz3 beside a dRAID of double parity whose distributed
#               spare is at work, a replacing on it that did not finish
#   stripe      two disks with no redundancy between them: a block of
#               data in one place, and a volume of copies=2 on both
#   mirror3     a mirror of three disks, the third attached to it later
#   hole        two mirrors with the place between them where a log
#               device was, and was removed from
#   v28a9       a raidz1 of pool version 28 on disks of 512-byte sectors
#
# Every satellite holds the same few datasets — a volume of 8K blocks
# with content lz4 shrinks, one of 16K blocks of the keystream, a
# filesystem of small files — written over four rounds of TXGs with a
# recursive snapshot after each, and the recipe's feature put in between.
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
OUT=${1:?output directory}
NAME=${2:?satellite name}
TAG=${3:-sat-$NAME-v1}
POOL=sat-$NAME
SEED=zvolrescue-$POOL-2026
ASHIFT=12
CREATE_OPTS=""
# The pool trims nothing of its members on its own: a property of 0.8
# and later, which a recipe for an older one empties.
AUTOTRIM="-o autotrim=off"
# lz4 is a feature (org.illumos:lz4_compress): a pool without features
# compresses with lzjb.
COMPRESSION=lz4
HISTORY_NOTE=""
# shellcheck source=tests/golden/lib-build.sh
. "$HERE/lib-build.sh"

# Members of 256 MiB and sparse volumes: OpenZFS holds back up to 128 MiB
# of a pool's space (its slop), which of a mirror of 128 MiB is half, and
# a volume that is not sparse reserves the whole of its size besides.
make_members() { # make_members SIZE NAME...
    size=$1; shift
    for m in "$@"; do truncate -s "$size" "$OUT/members/$m.img"; done
}
create() { # create VDEV-SPEC...: the pool, every satellite alike
    # shellcheck disable=SC2086
    zpool create -f -o ashift=$ASHIFT $AUTOTRIM $CREATE_OPTS -O compression=$COMPRESSION -O snapdev=visible \
        "$POOL" "$@"
}

common_datasets() {
    zfs create "$POOL/vm"
    zfs create -s -V 24M -b 8K  -o checksum=fletcher4 -o compression=$COMPRESSION "$POOL/vm/disk-8k"
    zfs create -s -V 24M -b 16K -o checksum=sha256    -o compression=off "$POOL/vm/disk-16k"
    zfs create "$POOL/fs"
    VOLS="vm/disk-8k vm/disk-16k"
}
wait_vols() { for v in $VOLS; do wait_dev "$(zvol_dev "$POOL/$v")"; done; }

kind_of() {
    case $1 in
        vm/disk-8k|vm/disk-small|vm/disk-sync|vm/disk-zstd|vm/disk-gzip|vm/disk-4k|enc/disk-lz4|enc/disk-off-lz4) echo text ;;
        *) echo stream ;;
    esac
}
# fill VOL BYTES OFFSET_MIB: a dedup volume is written the same bytes at
# every offset, so that its blocks are the same blocks.
fill() {
    case $1 in
        vm/disk-dedup) stream dedup "$2" ;;
        *) "$(kind_of "$1")" "$1@$3" "$2" ;;
    esac | dd of="$(zvol_dev "$POOL/$1")" bs=1M seek="$3" conv=notrunc status=none
}
initial_fill() {
    say "initial fill"
    wait_vols
    for v in $VOLS; do fill "$v" 16777216 0; done
    mkdir -p "/$POOL/fs/dir/sub"
    i=0; while [ $i -lt 20 ]; do
        text "file$i" $((100 + i * i * 401)) > "/$POOL/fs/f$i.txt"
        stream "bin$i" $((512 + i * 2048)) > "/$POOL/fs/dir/b$i"
        i=$((i+1))
    done
    ln -s ../f1.txt "/$POOL/fs/dir/sub/link"
    ln "/$POOL/fs/f2.txt" "/$POOL/fs/dir/hard"
    txg_sync
}
at_round() { :; }    # a recipe's feature, after round N's snapshot
# rounds FROM TO: 4 TXGs of 256 KiB writes to every volume and a file
# each, then a recursive snapshot `s<round>` and its volumes' hashes.
rounds() {
    r=$1
    while [ "$r" -le "$2" ]; do
        step=0
        while [ $step -lt 4 ]; do
            for v in $VOLS; do fill "$v" 262144 $(( (r * 4 + step) * 3 % 16 )); done
            text "round$r-$step" $((3000 + step * 1500)) > "/$POOL/fs/r$r-$step.txt"
            txg_sync
            step=$((step+1))
        done
        zfs snapshot -r "$POOL@s$r"
        txg_sync
        record_snapshot_hashes "s$r"
        at_round "$r"
        txg_sync
        r=$((r+1))
    done
}
feature_active() { # feature_active NAME: or the build is not the satellite it says
    [ "$(zpool get -H -o value "feature@$1" "$POOL")" = active ] || die "feature@$1 is not active"
}

# ---------------------------------------------------------------- recipes
recipe_removal() {
    DESCRIPTION="Three two-way mirrors, the middle one removed after round 1: what it held copied onto the other two and found through the mapping the removal leaves (\`com.delphix:device_removal\`, the indirect vdev \`indirect-1\`), the snapshots of rounds 0 and 1 read through it. The removed disks are no members of the pool any more, and not in the release."
    ALL="mirror-0a mirror-0b mirror-1a mirror-1b mirror-2a mirror-2b"
    make_members 256M $ALL
    create mirror $(paths mirror-0a mirror-0b) mirror $(paths mirror-1a mirror-1b) mirror $(paths mirror-2a mirror-2b)
    common_datasets; initial_fill
    at_round() {
        [ "$1" = 1 ] || return 0
        say "mirror-1 removed"
        zpool remove "$POOL" mirror-1
        zpool wait -t remove "$POOL"
        zpool status "$POOL" | grep -q 'mirror-1' && die "mirror-1 is still in the pool"
        feature_active device_removal
        rm -f "$OUT/members/mirror-1a.img" "$OUT/members/mirror-1b.img"
        ALL="mirror-0a mirror-0b mirror-2a mirror-2b"
    }
    HISTORY_NOTE="After round 1, \`mirror-1\` removed (\`zpool remove\`, waited for)."
    rounds 0 3
}

recipe_checkpoint() {
    DESCRIPTION="One raidz1, checkpointed after round 1 (\`zpool checkpoint\`) and exported with the checkpoint in place: the volume \`vm/precious\` destroyed right after it, and rounds 2 and 3 written over the others. What the pool held at the checkpoint is every volume's \`@checkpoint\` hash in \`volumes.sha256\`, \`vm/precious\`'s among them; its TXG is \`checkpoint_txg\` in \`zdb-u-export.txt\`."
    ALL="raidz1-0 raidz1-1 raidz1-2"
    make_members 256M $ALL
    create raidz1 $(paths $ALL)
    common_datasets
    zfs create -s -V 16M -b 16K -o checksum=sha256 -o compression=lz4 "$POOL/vm/precious"
    VOLS="$VOLS vm/precious"
    initial_fill
    at_round() {
        [ "$1" = 1 ] || return 0
        say "checkpoint"
        record_volume_hashes checkpoint
        zpool checkpoint "$POOL"
        before_destroy vm/precious
        zfs destroy -r "$POOL/vm/precious"
        VOLS="vm/disk-8k vm/disk-16k"
        rm "/$POOL/fs/f3.txt" "/$POOL/fs/dir/b4"
        feature_active zpool_checkpoint
    }
    after_export() {
        zdbe -k -d "$POOL" > "$OUT/oracle/datasets-checkpoint.txt" 2>&1 || true
    }
    HISTORY_NOTE="After round 1, every volume hashed (\`@checkpoint\`), the pool checkpointed, \`vm/precious\` hashed again (\`@destroyed\`) and destroyed with its snapshots, two files of \`fs\` removed. \`datasets-checkpoint.txt\` is \`zdb -e -k -d\`, the datasets of the checkpointed state."
    rounds 0 3
}

recipe_spare() {
    DESCRIPTION="One raidz2 of five disks with a hot spare: the third disk taken offline after round 0, written past for a round, and replaced by the spare after round 1 (\`spare-2\`, the spare resilvered whole, the disk left offline and stale); after round 2 the fifth disk replaced by a new one with the resilver held still (\`zfs_scan_suspend_progress\`), so that the pool is exported with \`replacing-4\` unfinished — the new disk holding only what was written after. Every device of both slots is a member (\`t0-raidz2-2.1\`, \`t0-raidz2-4.1\`)."
    ALL="raidz2-0 raidz2-1 raidz2-2 raidz2-3 raidz2-4 spare-0 new-0"
    make_members 256M $ALL
    create raidz2 $(paths raidz2-0 raidz2-1 raidz2-2 raidz2-3 raidz2-4) spare $(paths spare-0)
    common_datasets; initial_fill
    at_round() {
        case $1 in
            0) zpool offline "$POOL" "$OUT/members/raidz2-2.img" ;;
            1) zpool replace "$POOL" "$OUT/members/raidz2-2.img" "$OUT/members/spare-0.img"
               zpool wait -t resilver "$POOL" ;;
            2) tunable zfs_scan_suspend_progress 1 scan_suspend_progress
               zpool replace "$POOL" "$OUT/members/raidz2-4.img" "$OUT/members/new-0.img" ;;
        esac
    }
    HISTORY_NOTE="After round 0, \`raidz2-2\` taken offline; after round 1, replaced by \`spare-0\` and the resilver waited for; after round 2, \`raidz2-4\` replaced by \`new-0\` with the scan suspended."
    rounds 0 3
    zpool status "$POOL" | grep -q 'spare-2' || die "no spare-2 in the pool"
    zpool status "$POOL" | grep -q 'replacing-4' || die "no replacing-4 in the pool: the resilver finished"
}

recipe_expand() {
    DESCRIPTION="One raidz1 of three disks expanded to four after round 1 (\`zpool attach\`, \`org.openzfs:raidz_expansion\`), the reflow waited for: the blocks born before it keep three disks' worth of columns laid over four, those after are four wide. zvolrescue does not read such a raidz and says so (SPEC F-70): the satellite is the case that holds it to that, and the pool a reader of it would be built against."
    ALL="raidz1-0 raidz1-1 raidz1-2 raidz1-3"
    make_members 256M $ALL
    create raidz1 $(paths raidz1-0 raidz1-1 raidz1-2)
    common_datasets; initial_fill
    at_round() {
        [ "$1" = 1 ] || return 0
        say "raidz1-0 expanded"
        zpool attach "$POOL" raidz1-0 "$OUT/members/raidz1-3.img"
        zpool wait -t raidz_expand "$POOL"
        feature_active raidz_expansion
    }
    HISTORY_NOTE="After round 1, \`raidz1-3\` attached to \`raidz1-0\` and the expansion waited for."
    rounds 0 3
}

recipe_special() {
    ALL="raidz1-0 raidz1-1 raidz1-2 special-0a special-0b dedup-0a dedup-0b"
    make_members 256M raidz1-0 raidz1-1 raidz1-2
    make_members 128M special-0a special-0b dedup-0a dedup-0b
    create raidz1 $(paths raidz1-0 raidz1-1 raidz1-2) special mirror $(paths special-0a special-0b) \
        dedup mirror $(paths dedup-0a dedup-0b)
    common_datasets
    zfs set special_small_blocks=16K "$POOL/fs"
    # A volume's blocks follow special_small_blocks where this OpenZFS
    # lets a volume have it.
    if zfs create -s -V 16M -b 8K -o checksum=sha256 -o compression=lz4 -o special_small_blocks=8K "$POOL/vm/disk-small"; then
        small="\`vm/disk-small\`, all of whose 8K blocks go there too"
    else
        zfs create -s -V 16M -b 8K -o checksum=sha256 -o compression=lz4 "$POOL/vm/disk-small"
        small="\`vm/disk-small\`, of 8K blocks, which stay on the raidz: a volume takes no \`special_small_blocks\` on this OpenZFS"
    fi
    DESCRIPTION="One raidz1 with a special mirror and a dedup mirror beside it (\`org.zfsonlinux:allocation_classes\`): the metadata on the special vdev, and \`fs\`'s blocks up to 16K (\`special_small_blocks\`); $small; \`vm/disk-dedup\`, written the same 256 KiB at every offset with \`dedup=on\`, its table on the dedup vdev."
    zfs create -s -V 24M -b 16K -o checksum=sha256 -o compression=off -o dedup=on "$POOL/vm/disk-dedup"
    VOLS="$VOLS vm/disk-small vm/disk-dedup"
    initial_fill
    feature_active allocation_classes
    rounds 0 3
}

recipe_ashift() {
    DESCRIPTION="Two raidz1 of three disks side by side, the first at ashift 9 and the second at 13 — the two sector sizes the golden image does not have, and two of them in one pool, where every top-level vdev has its own."
    ALL="raidz1a9-0 raidz1a9-1 raidz1a9-2 raidz1a13-0 raidz1a13-1 raidz1a13-2"
    make_members 192M $ALL
    ASHIFT=9
    create raidz1 $(paths raidz1a9-0 raidz1a9-1 raidz1a9-2)
    zpool add -f -o ashift=13 "$POOL" raidz1 $(paths raidz1a13-0 raidz1a13-1 raidz1a13-2)
    zdb -C "$POOL" | grep -E '^\s*ashift:' | tr -d ' ' | tr '\n' ' ' | grep -q 'ashift:9 ashift:13' ||
        die "the two raidz1 are not at ashift 9 and 13: $(zdb -C "$POOL" | grep -E '^\s*ashift:' | tr '\n' ' ')"
    common_datasets; initial_fill
    rounds 0 3
}

recipe_slog() {
    DESCRIPTION="A mirror with a separate intent log (\`log-0\`): after round 2 the pool frozen (\`zpool freeze\`, what the OpenZFS test suite does to the same end) and written to synchronously — 4 MiB of \`vm/disk-sync\` and files of \`fs\`, both \`sync=always\` — so that those writes are in the intent log alone, and exported so. What the members hold is the pool at the freeze: the volumes' \`@export\` hashes are taken right before it, and the oracle's readings of the exported pool are of it. \`vm/disk-sync@replayed\` is the same volume after an import that replays the log, on a copy of the members: what a reader that applies the log would give."
    ALL="mirror-0a mirror-0b log-0"
    make_members 256M mirror-0a mirror-0b
    make_members 128M log-0
    create mirror $(paths mirror-0a mirror-0b) log $(paths log-0)
    common_datasets
    zfs create -s -V 24M -b 8K -o checksum=fletcher4 -o compression=lz4 -o sync=always "$POOL/vm/disk-sync"
    zfs set sync=always "$POOL/fs"
    VOLS="$VOLS vm/disk-sync"
    initial_fill
    rounds 0 2
    say "frozen, and written to"
    record_volume_hashes export
    EXPORT_HASHED=1
    zpool freeze "$POOL"
    text after-freeze 4194304 | dd of="$(zvol_dev "$POOL/vm/disk-sync")" bs=64K seek=64 conv=notrunc,fsync status=none
    i=0; while [ $i -lt 5 ]; do text "after-freeze$i" 5000 > "/$POOL/fs/after-freeze-$i.txt"; i=$((i+1)); done
    sync
    HISTORY_NOTE="After round 2, the volumes hashed (\`@export\`), the pool frozen, 4 MiB of \`vm/disk-sync\` from offset 4 MiB and five files of \`fs\` written with every write synchronous."
}
slog_replayed() {
    say "the intent log replayed, on a copy of the members"
    mkdir -p "$OUT/replay"
    for m in $ALL; do cp "$OUT/members/$m.img" "$OUT/replay/$m.img"; done
    zpool import -d "$OUT/replay" -o cachefile=none -N "$POOL"
    wait_dev "$(zvol_dev "$POOL/vm/disk-sync")"
    printf '%s  %s@replayed\n' "$(sha "$(zvol_dev "$POOL/vm/disk-sync")")" "$POOL/vm/disk-sync" >> "$OUT/oracle/volumes.sha256"
    zpool export "$POOL"
    for m in $ALL; do rm -f "$OUT/replay/$m.img"; done
    rmdir "$OUT/replay"
    grep -q "$(grep "$POOL/vm/disk-sync@export" "$OUT/oracle/volumes.sha256" | cut -c1-64)  $POOL/vm/disk-sync@replayed" "$OUT/oracle/volumes.sha256" &&
        die "the replayed volume is the frozen one: the intent log held nothing"
    return 0
}

recipe_mmp() {
    DESCRIPTION="One mirror with \`multihost=on\`: between the rounds the pool left imported for seconds at a time, so that the heartbeat of multi-modifier protection writes its uberblocks — the TXG of the last sync, a newer timestamp, the MMP fields — into the rings."
    ALL="mirror-0a mirror-0b"
    make_members 256M $ALL
    [ -s /etc/hostid ] || zgenhostid
    CREATE_OPTS="-o multihost=on"
    create mirror $(paths $ALL)
    common_datasets; initial_fill
    at_round() { sleep 5; }
    HISTORY_NOTE="Five seconds of heartbeat after every round, and as many before the export."
    rounds 0 3
    sleep 5
}

# The feature sets of older pools, made by this OpenZFS (stage 3): what a
# pool created by an older one, or made to be imported by one, carries.
recipe_compat20() {
    DESCRIPTION="One raidz1 of three disks created with \`compatibility=openzfs-2.0-linux\`: the features OpenZFS 2.0 on Linux knows and no later one — no block cloning, no RAIDZ expansion, no \`zilsaxattr\`, \`head_errlog\` or \`vdev_zaps_v2\` — as a pool made to be imported by 2.0, or made by it, has."
    ALL="raidz1-0 raidz1-1 raidz1-2"
    make_members 256M $ALL
    CREATE_OPTS="-o compatibility=openzfs-2.0-linux"
    create raidz1 $(paths $ALL)
    [ "$(zpool get -H -o value feature@block_cloning "$POOL")" = disabled ] || die "block_cloning is not disabled"
    common_datasets; initial_fill
    rounds 0 3
}
recipe_nofeatures() {
    DESCRIPTION="One mirror created with \`zpool create -d\`: pool version 5000 with every feature disabled — no hole birth, no embedded data, no lz4 (its volume compressed with lzjb), no large dnodes, no spacemap histogram — what a pool upgraded from a legacy version and never given a feature looks like."
    ALL="mirror-0a mirror-0b"
    make_members 256M $ALL
    CREATE_OPTS="-d"
    COMPRESSION=lzjb
    create mirror $(paths $ALL)
    zpool get -H -o property,value all "$POOL" | awk -F'\t' '$1 ~ /^feature@/ && $2 != "disabled" { bad = 1 } END { exit bad }' ||
        die "a feature is enabled"
    common_datasets; initial_fill
    rounds 0 3
}
recipe_v28() {
    DESCRIPTION="One raidz2 of four disks created with \`-o version=28\`: the last pool version before feature flags, with the ZPL of version 5 — its labels say version 28 and list no features, its MOS has no feature objects, and its volume is compressed with lzjb."
    ALL="raidz2-0 raidz2-1 raidz2-2 raidz2-3"
    make_members 256M $ALL
    CREATE_OPTS="-o version=28"
    COMPRESSION=lzjb
    create raidz2 $(paths $ALL)
    [ "$(zpool get -H -o value version "$POOL")" = 28 ] || die "the pool is not of version 28"
    common_datasets; initial_fill
    rounds 0 3
}

# Made on another system (stage 3): FreeBSD, its base OpenZFS, its disks
# laid out as its installer lays them out.
recipe_freebsd() {
    [ "$os" = FreeBSD ] || die "the freebsd satellite is made on FreeBSD (md devices, gpart, its base OpenZFS)"
    DESCRIPTION="One raidz1 of three disks made on FreeBSD $(freebsd-version) with the OpenZFS of its base system ($(zfs version 2>/dev/null | head -1)), each disk laid out as FreeBSD's installer lays one out — a GPT with a freebsd-boot partition of 512 KiB and a freebsd-zfs one aligned to 1 MiB, labelled \`gpt/<disk>\` — and the pool made on the labels. The members are the whole disks, partition table and all, and \`layout.json\` gives each the offset of its vdev."
    ALL="fbsd0 fbsd1 fbsd2"
    make_members 320M $ALL
    : > "$OUT/members.map"
    : > "$OUT/mds.txt"
    for m in $ALL; do
        md=$(mdconfig -a -t vnode -f "$OUT/members/$m.img")
        echo "$m $md" >> "$OUT/mds.txt"
        gpart create -s gpt "$md" >/dev/null
        gpart add -t freebsd-boot -s 512k "$md" >/dev/null
        gpart add -a 1m -t freebsd-zfs -l "$m" "$md" >/dev/null
        start=$(gpart show "$md" | awk '$4 == "freebsd-zfs" { print $1 }')
        sector=$(diskinfo "$md" | awk '{ print $2 }')
        echo "$m $m.img $((start * sector))" >> "$OUT/members.map"
    done
    cat "$OUT/members.map"
    SEARCH=/dev/gpt
    member_dev() { echo "/dev/gpt/$1"; }
    MAP=$OUT/members.map
    create raidz1 gpt/fbsd0 gpt/fbsd1 gpt/fbsd2
    common_datasets; initial_fill
    rounds 0 3
}
# Made by an older OpenZFS (stage 3): the pools of the older feature
# sets above were made by the newest one, told to hold back. These are
# made by the old code itself, on the systems that still ship it.
openzfs_is() { # openzfs_is MAJOR.MINOR: or the build is not the satellite it says
    v=$(zfs_version)
    case $v in zfs-"$1".*) ;; *) die "$NAME is made by OpenZFS $1, and this is $v" ;; esac
}
recipe_freebsd14() {
    openzfs_is 2.2
    recipe_freebsd
}
recipe_debian12() {
    [ "$os" = Linux ] || die "the debian12 satellite is made on Debian 12 (its zfs-dkms)"
    openzfs_is 2.1
    DESCRIPTION="A mirror beside a raidz2 made on $(. /etc/os-release && echo "$PRETTY_NAME") with the OpenZFS it ships as \`zfs-dkms\` ($(zfs version 2>/dev/null | head -1)): the pool, its features and every block of it as that code writes them. Beside every satellite's datasets, \`vm/disk-zstd\` (8K blocks, zstd), \`vm/disk-gang\` (16K blocks written with \`metaslab_force_ganging\` at 16K, so that some are gang blocks as this OpenZFS lays them out: a header of 512 bytes and up to three pieces), and under \`enc\` (aes-256-gcm, a raw key) \`enc/disk\` (16K blocks, sha256). The key is in \`keys/\`."
    ALL="mirror-0a mirror-0b raidz2-0 raidz2-1 raidz2-2 raidz2-3"
    make_members 256M $ALL
    create mirror $(paths mirror-0a mirror-0b) raidz2 $(paths raidz2-0 raidz2-1 raidz2-2 raidz2-3)
    common_datasets
    stream rawkey 32 > "$OUT/oracle/keys/raw.key"
    zfs create -o encryption=aes-256-gcm -o keyformat=raw -o keylocation="file://$OUT/oracle/keys/raw.key" "$POOL/enc"
    zfs create -s -V 24M -b 16K -o checksum=sha256 -o compression=off "$POOL/enc/disk"
    zfs create -s -V 24M -b 8K  -o checksum=fletcher4 -o compression=zstd "$POOL/vm/disk-zstd"
    zfs create -s -V 24M -b 16K -o checksum=fletcher4 -o compression=off "$POOL/vm/disk-gang"
    VOLS="$VOLS enc/disk vm/disk-zstd vm/disk-gang"
    # Ganging is forced for the writes of one volume and no other.
    fill() {
        case $1 in vm/disk-gang) force_ganging 16384 100 ;; esac
        "$(kind_of "$1")" "$1@$3" "$2" | dd of="$(zvol_dev "$POOL/$1")" bs=1M seek="$3" conv=notrunc status=none
        case $1 in vm/disk-gang) force_ganging 16777217 3 ;; esac
    }
    initial_fill
    HISTORY_NOTE="\`enc/disk\`, \`vm/disk-zstd\` and \`vm/disk-gang\` filled and written to with the others, the last with \`metaslab_force_ganging\` at 16K for its writes alone."
    rounds 0 3
    feature_active encryption
    feature_active zstd_compress
    # Or the build is not the satellite it says. This zdb prints no mark
    # on a gang block's DVA, so a volume's cannot be counted as
    # gang_blocks counts them: what it does count is every gang block
    # pointer of the pool, and ganging was forced for one volume.
    after_export() {
        n=$(zdbe -bb "$POOL" 2>/dev/null | awk '/ganged count:/ { print $3; exit }')
        say "gang block pointers in the pool, as zdb -bb counts them: ${n:-not counted}"
        [ "${n:-0}" -gt 0 ] || die "no gang block in the pool: ganging was not forced"
    }
}
# Made by the ZFS on Linux of before OpenZFS 2.0 (stage 5), in the
# kernels of the Ubuntu releases that shipped it. 0.8 is the first with
# encryption.
recipe_ubuntu20() {
    [ "$os" = Linux ] || die "the ubuntu20 satellite is made on Ubuntu 20.04 (the ZFS in its kernel)"
    openzfs_is 0.8
    DESCRIPTION="A mirror beside a raidz2 made on $(. /etc/os-release && echo "$PRETTY_NAME") with the ZFS on Linux in its kernel ($(zfs_version)): the pool, its features and every block of it as the code of 2020 wrote them — the first release with encryption, device removal, allocation classes and project quotas, and the last before OpenZFS 2.0. Beside every satellite's datasets, \`vm/disk-gzip\` (8K blocks, gzip), and under \`enc\` (aes-256-ccm, under a passphrase) \`enc/disk\` (16K blocks, sha256) and \`enc/disk-lz4\` (8K blocks, lz4). The passphrase is in \`keys/\`."
    ALL="mirror-0a mirror-0b raidz2-0 raidz2-1 raidz2-2 raidz2-3"
    make_members 256M $ALL
    create mirror $(paths mirror-0a mirror-0b) raidz2 $(paths raidz2-0 raidz2-1 raidz2-2 raidz2-3)
    common_datasets
    printf '%s\n' "satellite passphrase for tests" > "$OUT/oracle/keys/passphrase.txt"
    zfs create -o encryption=aes-256-ccm -o keyformat=passphrase -o keylocation="file://$OUT/oracle/keys/passphrase.txt" "$POOL/enc"
    zfs create -s -V 24M -b 16K -o checksum=sha256 -o compression=off "$POOL/enc/disk"
    zfs create -s -V 24M -b 8K  -o checksum=fletcher4 -o compression=lz4 "$POOL/enc/disk-lz4"
    zfs create -s -V 24M -b 8K  -o checksum=fletcher4 -o compression=gzip "$POOL/vm/disk-gzip"
    VOLS="$VOLS enc/disk enc/disk-lz4 vm/disk-gzip"
    initial_fill
    HISTORY_NOTE="\`enc/disk\`, \`enc/disk-lz4\` and \`vm/disk-gzip\` filled and written to with the others."
    rounds 0 3
    feature_active encryption
}
recipe_ubuntu18() {
    [ "$os" = Linux ] || die "the ubuntu18 satellite is made on Ubuntu 18.04 (the ZFS in its kernel)"
    openzfs_is 0.7
    DESCRIPTION="A mirror beside a raidz1 made on $(. /etc/os-release && echo "$PRETTY_NAME") with the ZFS on Linux in its kernel ($(zfs_version)): the pool, its features and every block of it as the code of 2017 wrote them, before encryption, device removal, allocation classes and project quotas. A dataset's header is of 2 KiB here, where every later release writes 4, and the pool's space maps are of the first version. Beside every satellite's datasets, \`vm/disk-gzip\` (8K blocks, gzip) and \`vm/disk-4k\` (4K blocks, lz4)."
    AUTOTRIM=""
    # This release leaves the pool in the system's cache file when it is
    # the last one exported, and its zdb, which reads that file before
    # it imports anything, then finds the pool's name taken ("can't
    # open: File exists"). No cache file for the zdb of an exported pool.
    zdbe() { zdb -e -U /dev/null -p "$SEARCH" "$@"; }
    ALL="mirror-0a mirror-0b raidz1-0 raidz1-1 raidz1-2"
    make_members 256M $ALL
    create mirror $(paths mirror-0a mirror-0b) raidz1 $(paths raidz1-0 raidz1-1 raidz1-2)
    common_datasets
    zfs create -s -V 24M -b 8K -o checksum=fletcher4 -o compression=gzip "$POOL/vm/disk-gzip"
    zfs create -s -V 24M -b 4K -o checksum=fletcher4 -o compression=lz4 "$POOL/vm/disk-4k"
    VOLS="$VOLS vm/disk-gzip vm/disk-4k"
    initial_fill
    HISTORY_NOTE="\`vm/disk-gzip\` and \`vm/disk-4k\` filled and written to with the others."
    rounds 0 3
    # Or the build is not the satellite it says: every dataset's header,
    # the MOS's among them, as zdb printed its block pointer.
    after_export() {
        n=$(grep -c '^Dataset .* size=800L/' "$OUT/oracle/zdb-dddd.txt" || true)
        big=$(grep -c '^Dataset .* size=1000L/' "$OUT/oracle/zdb-dddd.txt" || true)
        say "dataset headers of 2 KiB: $n, of 4 KiB: $big"
        [ "$n" -gt 0 ] && [ "$big" = 0 ] || die "the datasets' headers are not of 2 KiB"
    }
}
# At scale (stage 3): thousands of datasets, for what reading them takes.
recipe_scale() {
    DESCRIPTION="A pool at scale: one mirror with 200 filesystems under \`fs\`, every one of them snapshotted with the rest at each of ten rounds — over 2,000 datasets, 200 filesystems written to a few at a time between the snapshots — for what listing, reading and dating thousands of datasets takes. So many records fill the pool's history, a ring of a thousandth of its space, and it wraps: \`zpool history\` keeps what the creation logged and, of the rest, the newest alone, and the oldest datasets' coming into being is \`zfs get createtxg\`'s to say. Its manifests are held out of the regular runs, and its oracle has no \`zdb -dddddd\` (a file a dataset would be thousands), of \`zdb -dddd\` each dataset's own line alone, and the datasets of the newest 16 TXGs alone."
    ALL="mirror-0a mirror-0b"
    make_members 512M $ALL
    create mirror $(paths $ALL)
    common_datasets
    i=0; while [ $i -lt 200 ]; do zfs create "$POOL/fs/c$(printf %03d $i)"; i=$((i+1)); done
    initial_fill
    at_round() {
        # a file in twenty of the children, a different twenty each round
        j=0; while [ $j -lt 20 ]; do
            c=$(printf %03d $(( ($1 * 20 + j) % 200 )))
            text "scale$1-$j" $((500 + j * 97)) > "/$POOL/fs/c$c/r$1.txt"
            j=$((j+1))
        done
    }
    HISTORY_NOTE="200 filesystems created under \`fs\` before the fill; after every round, a file written to twenty of them."
    DEEP=0
    BY_TXG=16
    rounds 0 9
    [ "$(zfs list -H -t all -r -o name "$POOL" | wc -l)" -ge 2000 ] || die "fewer than 2,000 datasets"
}

# A database's preallocated pages, 8 KiB each as a volume of 8K blocks
# holds them: a header and a trailer as InnoDB writes them (a checksum,
# the page's number and its neighbours', an LSN) with nothing between,
# which every codec shrinks to tens of bytes and ZFS keeps in the block
# pointer itself (embedded_data); every 64th a page of rows, text from
# POOL_FILE.
pages() { # pages LABEL BYTES POOL_FILE > data
    python3 -c '
import struct, sys, zlib
label, n, pool = sys.argv[1], int(sys.argv[2]), open(sys.argv[3], "rb").read()
P, out, batch = 8192, sys.stdout.buffer, []
empty = bytes(P - 46)
for i in range(n // P):
    crc = zlib.crc32(f"{label}:{i}".encode())
    lsn = 1000000 + i * 512
    rows = i % 64 == 63
    head = struct.pack(">IIIIQHQI", crc, i, max(i - 1, 0), i + 1, lsn, 0x45BF if rows else 0, lsn, 7)
    if rows:
        at = (i * 7 * P) % (len(pool) - P)
        body = pool[at:at + P - 46]
    else:
        body = empty
    batch.append(head + body + struct.pack(">II", crc, lsn & 0xFFFFFFFF))
    if len(batch) == 256:
        out.write(b"".join(batch)); batch = []
out.write(b"".join(batch))' "$1" "$2" "$3"
}
# Whether FILE holds something past its first 4 GiB, its rear labels
# aside: a block whose offset in its member is no 32-bit number.
past_4gib() { # past_4gib FILE
    python3 -c '
import os, sys
fd = os.open(sys.argv[1], os.O_RDONLY)
end, pos = os.fstat(fd).st_size - (512 << 10), 4 << 30
while pos < end:
    try:
        pos = os.lseek(fd, pos, os.SEEK_DATA)
    except OSError:
        break
    if pos >= end:
        break
    chunk = os.pread(fd, min(1 << 20, end - pos), pos)
    if chunk.strip(b"\0"):
        sys.exit(0)
    pos += len(chunk)
sys.exit(1)' "$1"
}
recipe_large() {
    DESCRIPTION="A large volume of content ZFS compresses: \`vm/big\`, 10 GiB of 8K blocks with zstd — the disk of a database's machine, 256 MiB of its system (text), 128 MiB of media (the keystream) and the rest the database's preallocated pages, each a header and a trailer with nothing between, which ZFS keeps in the block pointer itself (\`embedded_data\`), every 64th a page of rows; then three runs of 4 MiB written over it, one across the volume's 4 GiB. Over 1.3 million blocks under four levels of indirect blocks (8K blocks: a level-2 block spans 8 GiB), offsets past 4 GiB in the volume and in its members, on a mirror of two 12 GiB members of which the pool fills a twentieth, its blocks past the 4.5 GiB of zeros a filesystem took before it and gave back after (\`ballast\`, compression off, destroyed), as an old pool's sit where space was free when they were written. Its manifests are held out of the regular runs, and its oracle has no \`zdb -dddddd\` (a line a block would be over a million) and of \`zdb -dddd\` each dataset's own line alone."
    ALL="mirror-0a mirror-0b"
    make_members 12G $ALL
    create mirror $(paths $ALL)
    common_datasets
    initial_fill
    DEEP=0
    rounds 0 1
    # A fresh pool fills its metaslabs one after another (metaslab.c fills
    # an unfragmented one before it moves on), and what this pool holds
    # would sit in the first 4 GiB of each member. An old pool's blocks
    # sit where space was free when they were written: 4.5 GiB of zeros
    # stored as they are (compression off) take the first metaslabs,
    # vm/big is written after them, and they are destroyed after it.
    say "ballast"
    zfs create -o compression=off -o sync=disabled "$POOL/ballast"
    dd if=/dev/zero of="/$POOL/ballast/zeros" bs=1M count=4608 status=none
    txg_sync
    say "vm/big"
    zfs create -s -V 10G -b 8K -o compression=zstd "$POOL/vm/big"
    dev=$(zvol_dev "$POOL/vm/big"); wait_dev "$dev"
    text big-system 268435456 | dd of="$dev" bs=1M conv=notrunc status=none
    txg_sync
    stream big-media 134217728 | dd of="$dev" bs=1M seek=256 conv=notrunc status=none
    txg_sync
    text big-rows 33554432 > "$OUT/rows.txt"
    pages big-pages $(( (10240 - 384) * 1048576 )) "$OUT/rows.txt" | dd of="$dev" bs=1M seek=384 conv=notrunc status=none
    rm -f "$OUT/rows.txt"
    txg_sync
    for at in 4094 6144 10236; do
        stream "big-late@$at" 4194304 | dd of="$dev" bs=1M seek=$at conv=notrunc status=none
        txg_sync
    done
    before_destroy ballast
    zfs destroy "$POOL/ballast"
    zpool wait -t free "$POOL"
    txg_sync
    VOLS="$VOLS vm/big"
    feature_active zstd_compress
    feature_active embedded_data
    [ "$(zfs get -Hp -o value logicalused "$POOL/vm/big")" -gt $((9 << 30)) ] || die "vm/big holds less than 9 GiB"
    for m in $ALL; do past_4gib "$OUT/members/$m.img" || die "$m: nothing written past its first 4 GiB"; done
    HISTORY_NOTE="After the rounds, \`ballast\` created with 4.5 GiB of zeros in a file, then \`vm/big\` created and written whole, then three runs of 4 MiB of the keystream over it at 4094 MiB, 6 GiB and its last 4 MiB, a TXG each, then \`ballast\` destroyed; \`vm/big\` has no snapshot."
}

# Encrypted, and no checksum: a block's pointer says nothing of its
# bytes, and the MAC in it is all that tells one copy of the block from
# another. What `checksum=off` gives a reader to go by where the dataset
# is encrypted, on the two kinds of redundancy that have a choice to
# make: the sides of a mirror, and what a raidz's parity rebuilds.
gang_blocks() { # gang_blocks VOLUME: its level-0 pointers that are gang blocks, the pool exported
    zdbe -dddddd "$POOL/$1" 1 2>/dev/null | grep -cE '^ +[0-9a-f]+ +L0 +([0-9]+:[0-9a-f]+:[0-9a-f]+G? +)*[0-9]+:[0-9a-f]+:[0-9a-f]+G ' || true
}
recipe_cryptoff() {
    ALL="mirror-0a mirror-0b raidz1-0 raidz1-1 raidz1-2"
    make_members 256M $ALL
    create mirror $(paths mirror-0a mirror-0b) raidz1 $(paths raidz1-0 raidz1-1 raidz1-2)
    common_datasets
    # Keys of the encrypted datasets (they protect nothing).
    stream rawkey 32 > "$OUT/oracle/keys/raw.key"
    printf '%s\n' "satellite passphrase for tests" > "$OUT/oracle/keys/passphrase.txt"
    zfs create -o encryption=aes-256-gcm -o keyformat=raw -o keylocation="file://$OUT/oracle/keys/raw.key" "$POOL/enc"
    zfs create -o encryption=aes-256-ccm -o keyformat=passphrase -o keylocation="file://$OUT/oracle/keys/passphrase.txt" "$POOL/encpw"
    zfs create -s -V 24M -b 16K -o checksum=off -o compression=off "$POOL/enc/disk-off"
    zfs create -s -V 24M -b 8K  -o checksum=off -o compression=lz4 "$POOL/enc/disk-off-lz4"
    zfs create -s -V 24M -b 16K -o checksum=off -o compression=off "$POOL/enc/disk-gang"
    zfs create -s -V 24M -b 16K -o checksum=off -o compression=off "$POOL/encpw/disk-off"
    zfs create -o checksum=off "$POOL/enc/fs-off"
    VOLS="$VOLS enc/disk-off enc/disk-off-lz4 enc/disk-gang encpw/disk-off"
    # `noparity` is `off` under another code, and the property's table
    # holds it; whether `zfs create` takes it is this OpenZFS's to say.
    if zfs create -s -V 24M -b 16K -o checksum=noparity -o compression=off "$POOL/enc/disk-noparity" 2>/dev/null; then
        VOLS="$VOLS enc/disk-noparity"
        noparity="\`enc/disk-noparity\`, the same under \`checksum=noparity\`, which is \`off\` under another code"
    else
        noparity="no volume of \`checksum=noparity\`, which \`zfs create\` of this OpenZFS does not take"
    fi
    DESCRIPTION="A mirror beside a raidz1, and on them datasets that are encrypted and have no checksum, where the MAC in a block's pointer is all that tells one copy of the block from another: under \`enc\` (aes-256-gcm, a raw key) \`enc/disk-off\` (16K blocks of the keystream), \`enc/disk-off-lz4\` (8K blocks of content lz4 shrinks), \`enc/disk-gang\` (16K blocks written with ganging forced, so that some are gang blocks, whose pieces have pointers of their own with no checksum and no MAC), $noparity, and the filesystem \`enc/fs-off\`; under \`encpw\` (aes-256-ccm, a passphrase) \`encpw/disk-off\`. \`vm/disk-8k\`, \`vm/disk-16k\` and \`fs\` are as in every satellite, checksummed and not encrypted. The keys are in \`keys/\`."
    # Ganging is forced for the writes of one volume and no other: what
    # was written before is synced first, and the volume's own writes
    # before the force is lifted.
    fill() {
        case $1 in
            enc/disk-gang)
                txg_sync
                tunable metaslab_force_ganging 16384 metaslab.force_ganging
                tunable metaslab_force_ganging_pct 50 metaslab.force_ganging_pct ;;
        esac
        "$(kind_of "$1")" "$1@$3" "$2" | dd of="$(zvol_dev "$POOL/$1")" bs=1M seek="$3" conv=notrunc status=none
        case $1 in
            enc/disk-gang)
                txg_sync
                tunable metaslab_force_ganging 16777217 metaslab.force_ganging
                tunable metaslab_force_ganging_pct 3 metaslab.force_ganging_pct ;;
        esac
    }
    initial_fill
    mkdir -p "/$POOL/enc/fs-off/dir"
    i=0; while [ $i -lt 8 ]; do
        text "encfile$i" $((2000 + i * i * 9001)) > "/$POOL/enc/fs-off/t$i.txt"
        stream "encbin$i" $((4096 + i * 150000)) > "/$POOL/enc/fs-off/dir/b$i"
        i=$((i+1))
    done
    txg_sync
    at_round() {
        stream "encround$1" 300000 > "/$POOL/enc/fs-off/r$1.bin"
    }
    HISTORY_NOTE="The encrypted volumes filled and written to with the others, \`enc/disk-gang\` with \`metaslab_force_ganging\` at 16K for its writes alone; \`enc/fs-off\` given eight text files and eight of the keystream, up to 1 MiB, and a file of 300 KB after every round."
    rounds 0 3
    feature_active encryption
    for v in enc/disk-off enc/disk-off-lz4 enc/disk-gang encpw/disk-off enc/fs-off; do
        [ "$(zfs get -H -o value checksum "$POOL/$v")" = off ] || die "$v has a checksum"
        [ "$(zfs get -H -o value encryption "$POOL/$v")" != off ] || die "$v is not encrypted"
    done
    # Or the build is not the satellite it says: read off the exported
    # members, as the oracle is.
    after_export() {
        n=$(gang_blocks enc/disk-gang)
        say "enc/disk-gang: $n gang block(s) among its data blocks, enc/disk-off: $(gang_blocks enc/disk-off)"
        [ "$n" -gt 0 ] || die "no gang block in enc/disk-gang: ganging was not forced"
    }
}

# Gang blocks, on a pool that is one raidz2. A gang header has two
# copies, and where the pool has another top-level vdev the second lies
# there: on this one both are columns of the same raidz, and nothing
# but its parity stands behind a header whose column some member holds
# other bytes for. A raidz2 can have two such members at once — the
# column and the parity that would rebuild it — and the pieces of a
# gang block of a dataset with no checksum say nothing of themselves.
#
# `metaslab_force_ganging` makes a gang block of an allocation of that
# size or more, `metaslab_force_ganging_pct` of every hundred of them;
# what the pieces come to is this OpenZFS's to decide, and the build
# says what it made rather than asking for a shape.
force_ganging() { # force_ganging BYTES PCT: for the writes from here on
    txg_sync
    tunable metaslab_force_ganging "$1" metaslab.force_ganging
    tunable metaslab_force_ganging_pct "$2" metaslab.force_ganging_pct
}
recipe_gang() {
    ALL="raidz2-0 raidz2-1 raidz2-2 raidz2-3 raidz2-4"
    make_members 256M $ALL
    create raidz2 $(paths $ALL)
    common_datasets
    # The key of the encrypted dataset (it protects nothing).
    stream rawkey 32 > "$OUT/oracle/keys/raw.key"
    zfs create -o encryption=aes-256-gcm -o keyformat=raw -o keylocation="file://$OUT/oracle/keys/raw.key" "$POOL/enc"
    zfs create -o compression=off "$POOL/gang"
    zfs create -s -V 24M -b 16K  -o checksum=fletcher4 "$POOL/gang/disk-16k"
    zfs create -s -V 24M -b 128K -o checksum=sha256    "$POOL/gang/disk-128k"
    zfs create -s -V 24M -b 128K -o checksum=fletcher4 "$POOL/gang/disk-deep"
    zfs create "$POOL/gang/fs"
    zfs create -s -V 24M -b 16K  -o checksum=off -o compression=off "$POOL/enc/disk-gang"
    zfs create -s -V 24M -b 128K -o checksum=off -o compression=off "$POOL/enc/disk-gang-128k"
    GANGED="gang/disk-16k gang/disk-128k gang/disk-deep enc/disk-gang enc/disk-gang-128k"
    VOLS="$VOLS $GANGED"
    # What each volume's writes are forced into: half the blocks of 16K
    # left as they are; every block of 128K; and every allocation of 8K
    # or more, which the pieces of a block of 128K are themselves.
    forced() {
        case $1 in
            gang/disk-16k|enc/disk-gang) echo "16384 50" ;;
            gang/disk-128k|enc/disk-gang-128k) echo "16384 100" ;;
            gang/disk-deep) echo "8192 100" ;;
        esac
    }
    # Ganging is forced for the writes of these volumes and no others:
    # what was written before is synced first, and a volume's own writes
    # before the force is lifted.
    fill() {
        f=$(forced "$1")
        # shellcheck disable=SC2086
        [ -z "$f" ] || force_ganging $f
        "$(kind_of "$1")" "$1@$3" "$2" | dd of="$(zvol_dev "$POOL/$1")" bs=1M seek="$3" conv=notrunc status=none
        [ -z "$f" ] || force_ganging 16777217 3
    }
    DESCRIPTION="One raidz2 of five members and nothing beside it, with gang blocks, whose headers have both their copies on that raidz. Under \`gang\` (compression off): \`gang/disk-16k\` (16K blocks, fletcher4, half of them forced into gang blocks), \`gang/disk-128k\` (128K blocks, sha256, every one a gang block), \`gang/disk-deep\` (128K blocks written with every allocation of 8K or more forced into a gang block, the pieces of a block among them) and the filesystem \`gang/fs\`, its files written as \`gang/disk-128k\` is. Under \`enc\` (aes-256-gcm, a raw key) \`enc/disk-gang\` and \`enc/disk-gang-128k\`, the same as the first two with \`checksum=off\`: the pieces of their gang blocks have pointers with no checksum and no MAC, and the MAC of the whole block is all that says a piece is wrong. \`vm/disk-8k\`, \`vm/disk-16k\` and \`fs\` are as in every satellite, with no gang block forced. The key is in \`keys/\`."
    initial_fill
    force_ganging 16384 100
    i=0; while [ $i -lt 6 ]; do
        stream "gangfile$i" $((20000 + i * i * 60000)) > "/$POOL/gang/fs/g$i.bin"
        i=$((i+1))
    done
    force_ganging 16777217 3
    at_round() {
        force_ganging 16384 100
        stream "ganground$1" 400000 > "/$POOL/gang/fs/r$1.bin"
        force_ganging 16777217 3
    }
    HISTORY_NOTE="The volumes under \`gang\` and \`enc\` filled and written to with the others, each with \`metaslab_force_ganging\` set for its writes alone — 16K and half of such allocations for the volumes of 16K blocks, 16K and all of them for those of 128K, 8K and all of them for \`gang/disk-deep\`; \`gang/fs\` given six files of the keystream, up to 1.5 MiB, and one of 400 KB after every round, written with 16K and all."
    rounds 0 3
    feature_active encryption
    for v in enc/disk-gang enc/disk-gang-128k; do
        [ "$(zfs get -H -o value checksum "$POOL/$v")" = off ] || die "$v has a checksum"
        [ "$(zfs get -H -o value encryption "$POOL/$v")" != off ] || die "$v is not encrypted"
    done
    say "feature@dynamic_gang_header: $(zpool get -H -o value feature@dynamic_gang_header "$POOL" 2>/dev/null || echo 'not one this OpenZFS has')"
    # Or the build is not the satellite it says: read off the exported
    # members, as the oracle is.
    after_export() {
        for v in $GANGED vm/disk-16k; do
            n=$(gang_blocks "$v")
            say "$v: $n gang block(s) among its data blocks"
            case $v in vm/*) continue ;; esac
            [ "$n" -gt 0 ] || die "no gang block in $v: ganging was not forced"
        done
    }
}

# The parities the golden pool does not have, side by side: a raidz3,
# and a dRAID of double parity with a distributed spare. The spare is
# put to work — a child taken offline, written past, and rebuilt onto
# the spare's slices, which lie on the dRAID's other children — and
# another child is being replaced when the pool is exported.
#
# Which children: a dRAID lays a group of four columns out over 64 MiB
# of its space, on four of its children, and a pool this small fills
# little more than one group. The first build took the third child
# offline, which held no block of the pool: its spare stood in for a
# disk nothing was read from, and the image (sat-parity-v1) said less
# than its name. The two that fail here are two the pool's data is on,
# and the build looks at the members' files to see that it is so.
holds_data() { # holds_data MEMBER: or its failure would be read by no block
    txg_sync; sync
    most=0
    for m in $D2; do
        k=$(du -k "$OUT/members/$m.img" | awk '{ print $1 }')
        [ "$k" -le "$most" ] || most=$k
    done
    k=$(du -k "$OUT/members/$1.img" | awk '{ print $1 }')
    say "$1 holds $k KiB, the fullest child of the dRAID $most KiB"
    [ $((k * 4)) -ge "$most" ] || die "$1 holds next to nothing of the pool: no block would be read through its slot"
}
recipe_parity() {
    DESCRIPTION="A raidz3 of five disks beside a dRAID of double parity (\`draid2:2d:7c:1s\`: seven children, groups of two data and two parity, one distributed spare). On the dRAID, the seventh child taken offline after round 0, written past for a round, and replaced by the distributed spare after round 1 (\`spare-6\`: a sequential rebuild onto \`draid2-1-0\`, whose slices lie on the other children, waited for with the scrub that follows it; the disk left offline and stale); after round 2 the second child replaced by a new disk with the resilver held still (\`zfs_scan_suspend_progress\`), so that the pool is exported with \`replacing-1\` unfinished — the new disk holding only what was written after. Both are children the pool's blocks have data columns on. Every device of both slots is a member (\`t1-draid2-1.1\` is the new disk); the distributed spare is no device."
    R3="raidz3-0 raidz3-1 raidz3-2 raidz3-3 raidz3-4"
    D2="draid2-0 draid2-1 draid2-2 draid2-3 draid2-4 draid2-5 draid2-6"
    ALL="$R3 $D2 new-0"
    make_members 256M $ALL
    create raidz3 $(paths $R3) draid2:2d:7c:1s $(paths $D2)
    common_datasets; initial_fill
    at_round() {
        case $1 in
            0) holds_data draid2-6
               zpool offline "$POOL" "$OUT/members/draid2-6.img" ;;
            1) say "draid2-6 rebuilt onto the distributed spare"
               zpool replace -s "$POOL" "$OUT/members/draid2-6.img" draid2-1-0
               zpool wait -t resilver "$POOL"
               while zpool status "$POOL" | grep -Eq '(rebuild|resilver) in progress'; do sleep 1; done
               # The scrub a rebuild is followed by: it checks what the
               # rebuild, which reads no checksum, wrote.
               sleep 2; zpool wait -t scrub "$POOL" ;;
            2) holds_data draid2-1
               tunable zfs_scan_suspend_progress 1 scan_suspend_progress
               zpool replace "$POOL" "$OUT/members/draid2-1.img" "$OUT/members/new-0.img" ;;
        esac
    }
    HISTORY_NOTE="After round 0, \`draid2-6\` taken offline; after round 1, replaced by the distributed spare \`draid2-1-0\` (\`zpool replace -s\`), the rebuild and its scrub waited for; after round 2, \`draid2-1\` replaced by \`new-0\` with the scan suspended."
    rounds 0 3
    feature_active draid
    zpool status "$POOL" | grep -q 'spare-6' || die "no spare-6 in the pool"
    zpool status "$POOL" | grep -Eq 'draid2-1-0 +INUSE' || die "the distributed spare is not in use"
    zpool status "$POOL" | grep -q 'replacing-1' || die "no replacing-1 in the pool: the resilver finished"
    after_export() {
        for m in $D2 new-0; do say "$m: $(du -k "$OUT/members/$m.img" | awk '{ print $1 }') KiB written"; done
    }
}

# The shapes of pool the others do not have (zvolrescue-testdata
# ROADMAP, stage 5).
#
# No redundancy at all: what a pool of one disk is, and a pool that was
# grown by adding another. What ZFS keeps more than once it keeps on
# both — the copies of its own metadata, and of a dataset of copies=2 —
# so that with a whole disk lost, those still read and nothing else does.
recipe_stripe() {
    DESCRIPTION="Two disks side by side with no redundancy between them — a pool grown by adding a disk, and in what it has to spare a pool of one: every block of data in one place, and the pool's own metadata in two or three, on both disks (ditto blocks). Beside every satellite's datasets, \`vm/disk-copies2\` (16K blocks, \`copies=2\`), each block of which is on both disks: with one of them lost it reads whole, and the other volumes in part."
    ALL="disk-0 disk-1"
    make_members 256M $ALL
    create $(paths $ALL)
    common_datasets
    zfs create -s -V 24M -b 16K -o checksum=sha256 -o compression=off -o copies=2 "$POOL/vm/disk-copies2"
    VOLS="$VOLS vm/disk-copies2"
    initial_fill
    rounds 0 3
    # Or the build is not the satellite it says: a block of the volume
    # of two copies with both on one disk is lost with that disk.
    after_export() {
        # A data block's line, as zdb -dddddd prints one: its offset, its
        # level, a `vdev:offset:asize` for each copy, and its sizes.
        dva='[0-9a-f]+:[0-9a-f]+:[0-9a-f]+'
        zdbe -dddddd "$POOL/vm/disk-copies2" > "$OUT/copies2.txt" 2>/dev/null || die "zdb -e -dddddd of vm/disk-copies2"
        n=$(grep -Ec " L0 $dva $dva [0-9a-f]+L/" "$OUT/copies2.txt" || true)
        same=$(grep -Ec " L0 ([0-9a-f]+):[0-9a-f]+:[0-9a-f]+ \\1:[0-9a-f]+:[0-9a-f]+ [0-9a-f]+L/" "$OUT/copies2.txt" || true)
        rm -f "$OUT/copies2.txt"
        say "vm/disk-copies2: $n data blocks of two copies, $same with both on one disk"
        [ "$n" -gt 0 ] || die "vm/disk-copies2 has no block of two copies"
        [ "$same" = 0 ] || die "$same block(s) of vm/disk-copies2 have both copies on one disk"
    }
}

# A mirror has as much to spare as it has sides beyond one: of three,
# two can be lost at the same place. The third side comes to it as a
# third disk does in life, attached to a mirror of two and resilvered.
recipe_mirror3() {
    DESCRIPTION="One mirror of three disks: made of two, the third attached after round 1 (\`zpool attach\`) and resilvered, as a disk is added to a mirror before another is taken out of it. Two of its sides can be lost at the same place, and the third still reads."
    ALL="mirror-0a mirror-0b mirror-0c"
    make_members 256M $ALL
    create mirror $(paths mirror-0a mirror-0b)
    common_datasets; initial_fill
    at_round() {
        [ "$1" = 1 ] || return 0
        say "mirror-0c attached"
        zpool attach "$POOL" "$OUT/members/mirror-0a.img" "$OUT/members/mirror-0c.img"
        zpool wait -t resilver "$POOL"
    }
    HISTORY_NOTE="After round 1, \`mirror-0c\` attached to the mirror and the resilver waited for."
    rounds 0 3
    [ "$(zpool status "$POOL" | grep -c 'mirror-0[abc]\.img  *ONLINE')" = 3 ] || die "the mirror has not three sides online"
}

# A top-level vdev taken out of a pool leaves its id behind, so that
# the vdevs after it keep theirs: an indirect vdev where it held data
# (the removal satellite), and a hole where it was a log device, which
# holds none. No label says a hole: `vdev_children` counts it, and the
# pool's configuration in the MOS names it.
recipe_hole() {
    DESCRIPTION="A mirror with a separate log device, a second mirror added to it after round 0, and the log device removed after round 1 (\`zpool remove\`): top-level vdevs 0 and 2 with a hole between them (\`type: 'hole'\` in the pool's configuration), as a pool has that was grown and then gave up its log. The removed device is no member of the pool any more, and not in the release."
    ALL="mirror-0a mirror-0b log-0 mirror-2a mirror-2b"
    make_members 256M mirror-0a mirror-0b mirror-2a mirror-2b
    make_members 128M log-0
    create mirror $(paths mirror-0a mirror-0b) log $(paths log-0)
    common_datasets; initial_fill
    at_round() {
        case $1 in
            0) say "a second mirror added"
               zpool add "$POOL" mirror $(paths mirror-2a mirror-2b) ;;
            1) say "the log device removed"
               zpool remove "$POOL" "$OUT/members/log-0.img"
               zpool wait -t remove "$POOL" 2>/dev/null || true
               zpool status "$POOL" | grep -q 'log-0' && die "log-0 is still in the pool"
               rm -f "$OUT/members/log-0.img"
               ALL="mirror-0a mirror-0b mirror-2a mirror-2b" ;;
        esac
    }
    HISTORY_NOTE="After round 0, a second mirror added (\`zpool add\`); after round 1, the log device removed (\`zpool remove\`)."
    rounds 0 3
    zdb -C "$POOL" | grep -q "type: 'hole'" || die "no hole in the pool's configuration: $(zdb -C "$POOL" | grep -E '^ +type:' | tr -s ' \n' ' ')"
    zpool status "$POOL" | grep -q 'mirror-2' || die "the second mirror is not vdev 2"
}

# An old pool as old disks had it: sectors of 512 bytes, and the last
# pool version before feature flags. On such sectors the MOS's header
# is stored compressed — and by lzjb, lz4 being a feature.
recipe_v28a9() {
    DESCRIPTION="One raidz1 of three disks of 512-byte sectors (ashift 9) created with \`-o version=28\`: the pool version and the sector size of the pools of ten and more years ago. Its labels say version 28 and list no features, its volume is compressed with lzjb — and so is the header of its MOS, which on sectors of 512 bytes is stored compressed into one of them."
    ALL="raidz1-0 raidz1-1 raidz1-2"
    make_members 256M $ALL
    ASHIFT=9
    CREATE_OPTS="-o version=28"
    COMPRESSION=lzjb
    create raidz1 $(paths $ALL)
    [ "$(zpool get -H -o value version "$POOL")" = 28 ] || die "the pool is not of version 28"
    zdb -C "$POOL" | grep -Eq '^\s*ashift: 9$' || die "the raidz1 is not at ashift 9"
    common_datasets; initial_fill
    rounds 0 3
    # Or the build is not the satellite it says.
    after_export() {
        bp=$(grep -m1 'bp = DVA' "$OUT/oracle/zdb-u-export.txt" || true)
        say "the MOS's header: $(echo "$bp" | grep -Eo '(lzjb|lz4|uncompressed|size=[0-9a-f]+L/[0-9a-f]+P)' | tr '\n' ' ')"
        echo "$bp" | grep -q ' lzjb ' || die "the MOS's header is not compressed with lzjb: $bp"
        echo "$bp" | grep -q 'L/200P' || die "the MOS's header is not stored in one sector of 512 bytes: $bp"
    }
}

freebsd_detach() {
    while read -r m md; do mdconfig -d -u "$md"; done < "$OUT/mds.txt"
}

# ---------------------------------------------------------------- build
case $NAME in
    removal|checkpoint|spare|expand|special|ashift|slog|mmp|compat20|nofeatures|v28|freebsd|scale|large|cryptoff|gang|parity|freebsd14|debian12|stripe|mirror3|hole|v28a9|ubuntu20|ubuntu18) ;;
    *) die "no satellite $NAME (removal checkpoint spare expand special ashift slog mmp compat20 nofeatures v28 freebsd scale large cryptoff gang parity freebsd14 debian12 stripe mirror3 hole v28a9 ubuntu20 ubuntu18)" ;;
esac
MAP=""
say "$POOL ($TAG)"
EXPORT_HASHED=""
"recipe_$NAME"

say "oracle"
[ -n "$EXPORT_HASHED" ] || record_volume_hashes export
oracle_imported
oracle_exported
[ "$NAME" != slog ] || slog_replayed
case $NAME in spare|parity) tunable zfs_scan_suspend_progress 0 scan_suspend_progress ;; esac
case $NAME in freebsd|freebsd14) freebsd_detach ;; esac
# The ballast's zeros, written out to the members, made holes again: the
# same bytes, and the room on the runner's disk back.
[ "$NAME" != large ] || for m in $ALL; do fallocate --dig-holes "$OUT/members/$m.img"; done

python3 "$HERE/zdb-layout.py" --pool "$POOL" --tag "$TAG" --source kernel --volumes --satellite \
    ${MAP:+--map "$MAP"} < "$OUT/oracle/zdb-C.txt" > "$OUT/oracle/layout.json"

say "release files"
release_members
release_sums

{
    echo "# Satellite \`$POOL\` ($TAG)"
    echo
    echo "Built $(date -u +%Y-%m-%dT%H:%M:%SZ) on $(uname -srm) with $(zfs_version)."
    echo
    echo "$DESCRIPTION"
    echo
    echo "## Layout"
    echo
    echo "Ashift $(grep -E '^\s*ashift:' "$OUT/oracle/pool-facts.txt" | awk '{print $2}' | tr '\n' ' ' | sed 's/ $//; s/ /, /g'), as \`zpool status\` printed it at the end:"
    echo
    echo '```'; sed -n '/^config:/,/^errors:/p' "$OUT/oracle/zpool-status.txt" | sed '/^errors:/d'; echo '```'
    echo
    echo "## Datasets"
    echo; echo '```'; cat "$OUT/oracle/zfs-list.txt"; echo '```'
    echo
    echo "## History"
    echo
    echo "\`vm/disk-8k\` (8K blocks, $COMPRESSION, written with content it shrinks) and \`vm/disk-16k\` (16K blocks, sha256, the keystream), 16 MiB of each, and \`fs\`, twenty text files, twenty of the keystream in a directory, a symbolic and a hard link. Then rounds of four TXGs with 256 KiB written to every volume and a file to \`fs\` in each, a recursive snapshot \`s<round>\` after each round. ${HISTORY_NOTE} Deterministic content from seed \`$SEED\`."
    echo
    echo "## Oracle"
    echo
    echo "As the golden image's, without older copies: \`volumes.sha256\`, \`zfs-get-destroyed.txt\` where something was destroyed, \`datasets*.txt\`, \`datasets-by-txg/\`, \`labels/\`, \`labels-uberblocks/\`, \`zdb-u-export.txt\`, \`zdb-*.txt\` and \`zdb-dddddd/\`, \`files.json\`, \`zpool-history-il.txt\`, \`files-capture.txt\`, \`zpool-status.txt\`, \`layout.json\` (\`satellite\`: the manifests that name no pool are not run against it), \`members.sha256\`."
    echo
    echo "## Release files"
    echo; echo '```'; cat "$OUT/release/SHA256SUMS"; echo '```'
} > "$OUT/IMAGE.md"

say "done: $OUT/release, $OUT/oracle, $OUT/IMAGE.md"
