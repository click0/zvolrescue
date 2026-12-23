#!/bin/sh
# Cross-check zvolrescue against OpenZFS userland: create a pool with
# ztest (no kernel module needed), then compare `zvolrescue list -r` with
# `zdb -d`, and `zvolrescue -vv scan` with `zdb -l`.
#
#   tests/crosscheck-ztest.sh [ZVOLRESCUE] [WORKDIR] [WALK-OBJECTS] [UNWRAP-KEY] [ZVOLTIMELINE] [SPACE]
#
# Pools: mirror, raidz2, raidz1-of-mirrors, draid1 (4d:6c:1s), draid2
# (5d:9c:2s). Steps 4-8 need the walk-objects and unwrap-key examples,
# and step 15 zvolcarve, taken from beside ZVOLRESCUE.
#
# Third, every block of every object of every dataset is read with the
# walk-objects example (cargo build --release -p zfs-read --examples):
# checksums of all algorithms, decompression, embedded/gang pointers, and
# the per-dataset object count against the objset pointer's fill.
#
# Needs: ztest and zdb (Debian/Ubuntu: zfsutils-linux zfs-test), python3.
# -K pins the vdev class (ztest otherwise picks raidz or draid at random).
# Exit status is non-zero when any comparison differs.
set -eu
ZR=${1:-./target/release/zvolrescue}
WORK=${2:-/tmp/zvolrescue-crosscheck}
WALK=${3:-./target/release/examples/walk-objects}
UNWRAP=${4:-$(dirname "$WALK")/unwrap-key}
TIMELINE=${5:-$(dirname "$ZR")/zvoltimeline}
CARVE=$(dirname "$ZR")/zvolcarve
SPACE=${6:-$(dirname "$WALK")/space}
rm -rf "$WORK"; mkdir -p "$WORK"
fail=0

# wipe_copy SRC OUT PAD: copy SRC to OUT after PAD bytes of filler, with
# every vdev_phys area of the copy erased — a member whose four label
# configurations are gone, optionally moved along.
wipe_copy() {
    python3 - "$1" "$2" "$3" <<'EOF'
import os, shutil, sys
LABEL, PHYS_OFF, PHYS = 256*1024, 16*1024, 112*1024
src, out, pad = sys.argv[1], sys.argv[2], int(sys.argv[3])
with open(src, "rb") as f, open(out, "wb") as g:
    if pad:
        g.write(b"\x5a" * pad)
    shutil.copyfileobj(f, g)
aligned = os.path.getsize(src) & ~(LABEL - 1)
with open(out, "r+b") as f:
    for off in (0, LABEL, aligned - 2*LABEL, aligned - LABEL):
        f.seek(pad + off + PHYS_OFF); f.write(b"\0" * PHYS)
EOF
}

# zdb_datasets DIR: every dataset of the pool whose members are in DIR,
# name and creation txg, as zdb finds them.
zdb_datasets() {
    zdb -e -p "$1" -d ztest 2>/dev/null | python3 -c '
import re,sys
for l in sys.stdin:
    m = re.match(r"Dataset (\S+) \[(\w+)\], ID \d+, cr_txg (\d+)", l)
    if m and m.group(1) != "mos":
        print(m.group(1), m.group(3))' | sort
}

# run_pool NAME REDUNDANCY ZTEST-ARGS...: REDUNDANCY is how many members
# the walk in step 8 leaves out (parity level, or 1 for a mirror).
# ASHIFT (default 12) is the pool's ashift: it sets the stride of every
# DVA offset and of the RAIDZ column layout, so a pool built at another
# value is a different pool to read, not the same one with a different
# number in its label.
run_pool() {
    name=$1; redundancy=$2; shift 2
    dir="$WORK/$name"; mkdir -p "$dir"
    echo "== $name: ztest $* -a ${ASHIFT:-12}"
    # ztest ends by checking its own pool with zdb, and now and then that
    # check aborts: a failure of ztest or zdb on the pool ztest has just
    # made, before anything here has run. Another run is another pool;
    # three failed in a row are not chance.
    tries=1
    until ( cd "$dir" && ztest -f "$dir" -v 1 "$@" -s 96m -a "${ASHIFT:-12}" -d 3 -t 2 -k 0 -T 15 -P 8 > "$dir/ztest.log" 2>&1 ); do
        echo "ztest failed (run $tries of 3):"
        grep -m5 -iE 'assert|verify|panic|failed' "$dir/ztest.log" || true
        tail -5 "$dir/ztest.log"
        [ "$tries" -lt 3 ] || { fail=1; return; }
        tries=$((tries + 1)); rm -rf "$dir"; mkdir -p "$dir"
    done
    members=$(ls "$dir"/ztest.*a)

    # 1. datasets: name + creation txg, from zdb and from zvolrescue.
    zdb_datasets "$dir" > "$dir/zdb.txt"
    # Every object zdb can see, taken now: later steps leave doctored
    # copies of the members in this directory, and `zdb -e -p DIR` reads
    # the directory, not the pool. Step 13 compares against this.
    zdb -e -p "$dir" -dddd ztest 2>/dev/null > "$dir/objects.txt" || :
    $ZR -f json list -r $members | python3 -c '
import json,sys
d = json.load(sys.stdin)
for x in d["datasets"]:
    print(x["name"], x["creation_txg"])' | sort > "$dir/zr.txt"
    if diff -u "$dir/zdb.txt" "$dir/zr.txt"; then
        echo "   datasets: $(wc -l < "$dir/zr.txt") match zdb"
    else
        echo "   datasets: MISMATCH"; fail=1
    fi

    # 2. label facts of the first member.
    first=$(echo "$members" | head -1)
    zdb -l "$first" 2>/dev/null | python3 -c '
import re,sys
want = {}
for l in sys.stdin:
    m = re.match(r"\s+(name|pool_guid|txg|top_guid|guid|hostname|vdev_children): (.+)", l)
    if m and m.group(1) not in want:
        want[m.group(1)] = m.group(2).strip("\x27")
for k in sorted(want): print(k, want[k])' > "$dir/zdb-label.txt"
    $ZR -f json scan "$first" | python3 -c '
import json,sys
c = json.load(sys.stdin)["devices"][0]["config"]
out = {"name": c["name"], "pool_guid": str(int(c["pool_guid"],16)), "txg": str(c["txg"]), "top_guid": str(int(c["top_guid"],16)), "guid": str(int(c["vdev_guid"],16)), "hostname": c["hostname"], "vdev_children": str(c["vdev_children"])}
for k in sorted(out): print(k, out[k])' > "$dir/zr-label.txt"
    if diff -u "$dir/zdb-label.txt" "$dir/zr-label.txt"; then
        echo "   label: matches zdb -l"
    else
        echo "   label: MISMATCH"; fail=1
    fi

    # 3. every block of every object, all member files including any
    #    leftover of an attach/replace and the spares.
    if [ -x "$WALK" ]; then
        if "$WALK" "$dir"/ztest.* > "$dir/walk.txt" 2> "$dir/walk.err"; then
            echo "   walk: $(head -1 "$dir/walk.txt"), no checksum or decode error"
        else
            echo "   walk: FAILED"; cat "$dir/walk.txt"; tail -20 "$dir/walk.err"; fail=1
        fi
    else
        echo "   walk: skipped ($WALK not built)"
    fi

    # 4. encryption metadata of every encrypted dataset against zdb's dump
    #    of the DSL crypto key object (suite, key guid, root dir, keyformat,
    #    version).
    $ZR -f json list -r $members > "$dir/list.json"
    python3 -c '
import json,sys
d = json.load(open(sys.argv[1]))
seen = set()
for x in d["datasets"]:
    e = x.get("encryption")
    if e and e["crypto_key_object"] not in seen:
        seen.add(e["crypto_key_object"])
        fmt = {"raw": 1, "hex": 2, "passphrase": 3}[e["keyformat"]]
        print(e["crypto_key_object"], e["suite"], int(e["key_guid"], 16), e["encryption_root_dir_object"], fmt, e["key_version"])' "$dir/list.json" > "$dir/zr-crypto.txt"
    : > "$dir/zdb-crypto.txt"
    while read -r obj suite guid root fmt ver; do
        zdb -e -p "$dir" -dddd ztest "$obj" 2>/dev/null | python3 -c '
import re,sys
obj = sys.argv[1]
names = {3:"aes-128-ccm",4:"aes-192-ccm",5:"aes-256-ccm",6:"aes-128-gcm",7:"aes-192-gcm",8:"aes-256-gcm"}
v = {}
for l in sys.stdin:
    # zdb prints the GUID as a signed 64-bit number.
    m = re.match(r"\s+(DSL_CRYPTO_SUITE|DSL_CRYPTO_GUID|DSL_CRYPTO_ROOT_DDOBJ|keyformat|DSL_CRYPTO_VERSION) = (-?\d+)", l)
    if m: v[m.group(1)] = int(m.group(2)) & 0xffffffffffffffff
print(obj, names.get(v.get("DSL_CRYPTO_SUITE"), "?"), v.get("DSL_CRYPTO_GUID"), v.get("DSL_CRYPTO_ROOT_DDOBJ"), v.get("keyformat"), v.get("DSL_CRYPTO_VERSION", 0))' "$obj" >> "$dir/zdb-crypto.txt"
    done < "$dir/zr-crypto.txt"
    if diff -u "$dir/zdb-crypto.txt" "$dir/zr-crypto.txt"; then
        echo "   encryption: $(wc -l < "$dir/zr-crypto.txt") crypto key object(s) match zdb"
    else
        echo "   encryption: MISMATCH"; fail=1
    fi

    # 5. unwrap the master keys with ztest's fixed raw wrapping key
    #    (ztest_wkeydata); a wrong key must be refused.
    if [ -x "$UNWRAP" ] && [ -s "$dir/zr-crypto.txt" ]; then
        printf 'abcdefghijklmnopqrstuvwxyz012345' > "$dir/ztest.key"
        printf 'abcdefghijklmnopqrstuvwxyz012346' > "$dir/wrong.key"
        if "$UNWRAP" "raw:$dir/ztest.key" "$dir"/ztest.* > "$dir/unwrap.txt" 2>/dev/null; then
            echo "   unwrap: $(wc -l < "$dir/unwrap.txt") encryption root(s) opened with ztest's key"
        else
            echo "   unwrap: FAILED"; cat "$dir/unwrap.txt"; fail=1
        fi
        if "$UNWRAP" "raw:$dir/wrong.key" "$dir"/ztest.* > "$dir/unwrap-wrong.txt" 2>/dev/null; then
            echo "   unwrap: a WRONG key was accepted"; cat "$dir/unwrap-wrong.txt"; fail=1
        else
            echo "   unwrap: wrong key refused"
        fi

        # 6. every block of the encrypted datasets decrypted and verified:
        #    the walk with the key must be clean and every dataset's object
        #    count must equal its objset fill (no dnode block skipped).
        if [ -x "$WALK" ]; then
            if ZR_KEY="raw:$dir/ztest.key" "$WALK" "$dir"/ztest.* > "$dir/walk-key.txt" 2> "$dir/walk-key.err" \
                && ! grep -q "no key\|decrypt" "$dir/walk-key.txt" \
                && [ "$(grep -c 'object count == objset fill' "$dir/walk-key.txt")" = 1 ]; then
                enc=$(grep -c "encrypted: Ok" "$dir/walk-key.txt")
                echo "   walk with key: $(head -1 "$dir/walk-key.txt"), all encrypted blocks decrypted ($enc outcome lines), every object counted"
            else
                echo "   walk with key: FAILED"; cat "$dir/walk-key.txt"; tail -20 "$dir/walk-key.err"; fail=1
            fi
        fi

        # 7. dump --key wiring on an encrypted dataset (ztest makes no
        #    volumes, so the right key must get as far as "not a volume").
        encds=$(python3 -c '
import json,sys
d = json.load(open(sys.argv[1]))
print(next(x["name"] for x in d["datasets"] if x.get("encryption") and not x["name"].count("@")))' "$dir/list.json" 2>/dev/null || true)
        if [ -n "$encds" ]; then
            if $ZR -q dump "$encds" $members -o "$dir/enc.img" --key "raw:$dir/ztest.key" 2> "$dir/dump-key.err"; rc=$?; [ $rc = 1 ] && grep -q "not a volume" "$dir/dump-key.err"; then
                echo "   dump --key: $encds unlocked with the right key (then refused as not a volume)"
            else
                echo "   dump --key: unexpected result (exit $rc)"; cat "$dir/dump-key.err"; fail=1
            fi
            if $ZR -q dump "$encds" $members -o "$dir/enc.img" --key "raw:$dir/wrong.key" 2> "$dir/dump-wrong.err"; rc=$?; [ $rc = 1 ] && grep -q "MAC does not verify" "$dir/dump-wrong.err"; then
                echo "   dump --key: wrong key refused (exit 1)"
            else
                echo "   dump --key: wrong key NOT refused properly (exit $rc)"; cat "$dir/dump-wrong.err"; fail=1
            fi
            if $ZR -q dump "$encds" $members -o "$dir/enc.img" 2> "$dir/dump-nokey.err"; rc=$?; [ $rc = 1 ] && grep -q "supply --key" "$dir/dump-nokey.err"; then
                echo "   dump: without a key it says which key is needed (exit 1)"
            else
                echo "   dump: no-key message wrong (exit $rc)"; cat "$dir/dump-nokey.err"; fail=1
            fi
        fi
    fi

    # 8. redundancy: the walk (with the key, when the pool has one) must
    #    stay clean with the first REDUNDANCY member files left out —
    #    parity reconstruction on raidz/draid, the surviving side of a
    #    mirror. ztest does not always create an encrypted dataset, so a
    #    pool may have no key file and no keyed walk to compare against.
    if [ -x "$WALK" ] && [ "$redundancy" -gt 0 ]; then
        left="$(ls "$dir"/ztest.*a | tail -n +$((redundancy + 1))) $(ls "$dir"/ztest.*b 2>/dev/null || true)"
        omitted=$(ls "$dir"/ztest.*a | head -n "$redundancy" | xargs -n1 basename | tr '\n' ' ')
        if [ -f "$dir/ztest.key" ]; then
            key="raw:$dir/ztest.key"; reference="$dir/walk-key.txt"
        else
            key=""; reference="$dir/walk.txt"
        fi
        if ZR_KEY="$key" "$WALK" $left > "$dir/walk-missing.txt" 2> "$dir/walk-missing.err" \
            && ! grep -q "ERROR\|dnode:\|no key\|decrypt" "$dir/walk-missing.txt" \
            && [ "$(head -1 "$dir/walk-missing.txt")" = "$(head -1 "$reference")" ]; then
            echo "   redundancy: without $omitted the walk is identical ($(head -1 "$dir/walk-missing.txt"))"
        else
            echo "   redundancy: FAILED without $omitted"; head -12 "$dir/walk-missing.txt"; tail -5 "$dir/walk-missing.err"; fail=1
        fi
    fi

    # 9. zero point: with every vdev_phys erased, the base must still be
    #    recovered from an uberblock checksum, and it must survive the
    #    member being moved (a rewritten partition table). One temporary
    #    copy at a time: these are whole members.
    # Pick a member that is really part of the committed pool: ztest
    # leaves behind devices it was attaching, whose labels carry txg 0 and
    # an uberblock template with no embedded checksum at all — nothing for
    # an anchor to verify, and the tool must not invent one.
    anchored=$(for m in $members; do
        if [ "$($ZR -f json scan "$m" | python3 -c 'import json,sys; print(json.load(sys.stdin)["devices"][0]["newest_txg"])')" != "None" ]; then
            echo "$m"; break
        fi
    done)
    [ -n "$anchored" ] || anchored=$(echo "$members" | head -1)
    # The rear labels sit at align_down(size, 256 KiB), so that is the
    # size an anchor there implies.
    want_size=$(( $(stat -c %s "$anchored") / 262144 * 262144 ))
    zero_point() {  # zero_point FILE -> "base anchors psize"
        $ZR -f json scan "$1" | python3 -c '
import json,sys
z = (json.load(sys.stdin)["devices"][0].get("zero_point") or [{}])[0]
print(z.get("base"), z.get("anchors"), z.get("psize"))'
    }
    wipe_copy "$anchored" "$dir/tmp.img" 0
    plain=$(zero_point "$dir/tmp.img"); rm -f "$dir/tmp.img"
    wipe_copy "$anchored" "$dir/tmp.img" 1048576
    shifted=$(zero_point "$dir/tmp.img"); rm -f "$dir/tmp.img"
    if [ "$(echo "$plain" | awk '{print $1}')" = "0" ] \
        && [ "$(echo "$shifted" | awk '{print $1}')" = "1048576" ] \
        && [ "$(echo "$shifted" | awk '{print $3}')" = "$want_size" ]; then
        echo "   zero point: base recovered from uberblocks without any vdev_phys ($(echo "$plain" | awk '{print $2}') anchors), and after a 1 MiB shift"
    else
        echo "   zero point: FAILED"; echo "plain: $plain"; echo "shifted: $shifted"; fail=1
    fi

    # 10. a member whose labels are intact but which starts 1 MiB in (a
    #     partition re-created with another start): every block of every
    #     object must still read, through the recovered base.
    if [ -x "$WALK" ] && [ -s "$dir/walk.txt" ]; then
        : "${key:=}"; : "${reference:=$dir/walk.txt}"
        { head -c 1048576 /dev/zero | tr '\0' 'Z'; cat "$anchored"; } > "$dir/moved-intact.img"
        others="$(echo "$members" | grep -v "^$anchored$" | tr '\n' ' ') $(ls "$dir"/ztest.*b 2>/dev/null | tr '\n' ' ')"
        if ZR_KEY="$key" "$WALK" "$dir/moved-intact.img" $others > "$dir/walk-moved.txt" 2> "$dir/walk-moved.err" \
            && ! grep -q "ERROR\|dnode:\|no key\|decrypt" "$dir/walk-moved.txt" \
            && [ "$(head -1 "$dir/walk-moved.txt")" = "$(head -1 "$reference")" ]; then
            echo "   moved member: the walk through a member shifted by 1 MiB is identical ($(head -1 "$dir/walk-moved.txt"))"
        else
            echo "   moved member: FAILED"; head -12 "$dir/walk-moved.txt"; tail -5 "$dir/walk-moved.err"; fail=1
        fi
        rm -f "$dir/moved-intact.img"
    fi

    # 11. a member inside a whole-disk image: a GPT says where its
    #     partition began and how long it was, and the walk must be
    #     identical to reading the bare member.
    if [ -x "$WALK" ] && [ -s "$dir/walk.txt" ]; then
        python3 - "$anchored" "$dir/wholedisk.img" <<'EOF'
import os, struct, sys
src, out = sys.argv[1], sys.argv[2]
sector, start_lba = 512, 4096
member = open(src, "rb").read()
disk = bytearray(sector * (start_lba + len(member) // sector + 4096))
disk[510], disk[511] = 0x55, 0xAA
disk[446 + 4] = 0xee
struct.pack_into("<I", disk, 446 + 8, 1)
struct.pack_into("<I", disk, 446 + 12, 0xffffffff)
disk[sector:sector + 8] = b"EFI PART"
struct.pack_into("<I", disk, sector + 80, 1)
struct.pack_into("<I", disk, sector + 84, 128)
hx = bytes.fromhex("6a898cc31dd211b299a6080020736631")
e = bytearray(128)
e[0:16] = struct.pack("<IHH", int.from_bytes(hx[0:4], "big"),
                      int.from_bytes(hx[4:6], "big"),
                      int.from_bytes(hx[6:8], "big")) + hx[8:16]
e[16:32] = b"\x22" * 16
struct.pack_into("<Q", e, 32, start_lba)
struct.pack_into("<Q", e, 40, start_lba + len(member) // sector - 1)
e[56:62] = "zfs0".encode("utf-16-le")
disk[sector * 2:sector * 2 + 128] = e
disk[start_lba * sector:start_lba * sector + len(member)] = member
open(out, "wb").write(bytes(disk))
EOF
        others="$(echo "$members" | grep -v "^$anchored$" | tr '\n' ' ') $(ls "$dir"/ztest.*b 2>/dev/null | tr '\n' ' ')"
        if ZR_KEY="$key" "$WALK" "$dir/wholedisk.img" $others > "$dir/walk-disk.txt" 2> "$dir/walk-disk.err" \
            && ! grep -q "ERROR\|dnode:\|no key\|decrypt" "$dir/walk-disk.txt" \
            && [ "$(head -1 "$dir/walk-disk.txt")" = "$(head -1 "$reference")" ] \
            && $ZR -f json scan "$dir/wholedisk.img" | python3 -c '
import json,sys
d = json.load(sys.stdin)["devices"][0]
assert d["partitions"]["scheme"] == "gpt", d["partitions"]
assert d["vdev_base"] == 2097152, d
assert d["vdev_base_from"] == "partition table", d
assert all(l["config_checksum"] == "ok" for l in d["labels"]), d["labels"]'; then
            echo "   whole disk: the member inside a GPT partition walks identically ($(head -1 "$dir/walk-disk.txt"))"
        else
            echo "   whole disk: FAILED"; head -12 "$dir/walk-disk.txt"; tail -5 "$dir/walk-disk.err"; fail=1
        fi
        rm -f "$dir/wholedisk.img"
    fi

    # 12. every label configuration of every member erased: only a layout
    #     given by hand can say what the pool was, and the uberblocks the
    #     zero-point search confirms carry the rest.
    if [ -x "$WALK" ] && [ -s "$dir/walk.txt" ]; then
        $ZR -f json scan $members > "$dir/scan.json"
        if python3 - "$dir/scan.json" "$dir/hints.json" "$dir" <<'EOF'
import json, os, sys
scan = json.load(open(sys.argv[1]))
out, work = sys.argv[2], sys.argv[3]
pool = scan["pools"][0]
tops = sorted(pool["tops"], key=lambda t: t["id"])
# Only a topology that was scanned whole can be described by hand.
if [t["id"] for t in tops] != list(range(len(tops))):
    sys.exit(1)
def blank(node):
    """The scanned tree is already the shape --hints takes; point it at
    the copies whose label configurations are erased."""
    n = dict(node)
    if n.get("members") is not None:
        if any(m is None for m in n["members"]):
            sys.exit(1)
        n["members"] = [os.path.join(work, "blank-" + os.path.basename(m))
                        for m in n["members"]]
    if n.get("children") is not None:
        n["children"] = [blank(c) for c in n["children"]]
    return n
ashift = next((d["config"]["ashift"] for d in scan["devices"]
               if d.get("config") and d["config"].get("ashift")), None)
if ashift is None:
    sys.exit(1)
json.dump({"name": pool["name"], "ashift": ashift,
           "tops": [blank(t["tree"]) for t in tops]},
          open(out, "w"), indent=1)
EOF
        then
            copies=""
            for m in $members; do
                c="$dir/blank-$(basename "$m")"
                wipe_copy "$m" "$c" 0
                copies="$copies $c"
            done
            if $ZR -f json list -r $copies > "$dir/list-blank.json" 2>/dev/null; then
                echo "   layout: a pool with no configuration left read without one"; fail=1
            elif $ZR -f json list -r $copies --hints "$dir/hints.json" > "$dir/list-hints.json" 2> "$dir/hints.err" \
                && python3 -c '
import json, sys
listed = sorted(d["name"] for d in json.load(open(sys.argv[1]))["datasets"])
oracle = sorted(l.split()[0] for l in open(sys.argv[2]) if l.strip())
if listed != oracle:
    print("listed", listed[:4], "oracle", oracle[:4])
    sys.exit(1)
' "$dir/list-hints.json" "$dir/zdb.txt"; then
                echo "   layout: with every configuration erased, the hand-written layout lists the same $(wc -l < "$dir/zdb.txt") dataset(s) as zdb"
                # The layout handed on (SPEC F-67): a label emitted for
                # every member and position, and placed on these copies,
                # is the pool's own configuration read from its MOS — so
                # OpenZFS opens the copies, and finds the pool zdb found
                # before anything was erased.
                mkdir -p "$dir/relabel"
                if python3 - "$ZR" "$dir/hints.json" "$dir/relabel" > "$dir/relabel.txt" 2>&1 <<'EOF'
import json, os, subprocess, sys
zr, hints_file, out = sys.argv[1:4]
LABEL = 256 * 1024
hints = json.load(open(hints_file))
def leaves(n):
    if n.get("children") is not None:
        return [m for c in n["children"] for m in leaves(c)]
    return n["members"]
tops = [leaves(t) for t in hints["tops"]]
members = [m for top in tops for m in top]
label = os.path.join(out, "label.bin")
for ti, top in enumerate(tops):
    for li, member in enumerate(top):
        aligned = os.path.getsize(member) & ~(LABEL - 1)
        for index, at in enumerate((0, LABEL, aligned - 2 * LABEL, aligned - LABEL)):
            subprocess.run([zr, "-q", "scan", *members, "--hints", hints_file,
                            "--emit-label", label, "--emit-for", f"{ti}:{li}",
                            "--emit-label-index", str(index)],
                           check=True, stdout=subprocess.DEVNULL)
            geometry = json.load(open(label + ".json"))
            if geometry["config"] != "pool":
                sys.exit(f"{ti}:{li} L{index}: {geometry['note']}")
            with open(member, "r+b") as f:
                f.seek(at)
                f.write(open(label, "rb").read())
os.remove(label)
os.remove(label + ".json")
# Under the names ztest gave them, in a directory of their own:
# `zdb -e -p DIR` reads the directory.
for member in members:
    os.rename(member, os.path.join(out, os.path.basename(member)[len("blank-"):]))
EOF
                then
                    zdb_datasets "$dir/relabel" > "$dir/zdb-relabel.txt"
                    if diff -u "$dir/zdb.txt" "$dir/zdb-relabel.txt"; then
                        echo "   labels: emitted for every member and placed, they are the pool's own — zdb opens the copies and lists the same $(wc -l < "$dir/zdb.txt") dataset(s)"
                    else
                        echo "   labels: FAILED: zdb does not find the pool in the relabelled copies"; fail=1
                    fi
                else
                    echo "   labels: FAILED"; tail -5 "$dir/relabel.txt"; fail=1
                fi
                rm -rf "$dir/relabel"
            else
                echo "   layout: FAILED"; tail -3 "$dir/hints.err"; fail=1
            fi
            rm -f $copies
        else
            echo "   layout: skipped (this pool's topology was not scanned whole)"
        fi
    fi

    # 13. the space maps: replaying every metaslab's log must come to
    #     the same allocated total that zdb reads out of the same maps'
    #     headers. This is the one number in the carve path that ZFS
    #     itself maintains independently of the log we replay, so it is
    #     the only way to find out whether the entry decoder is right.
    if [ -x "$SPACE" ]; then
        if $SPACE $members > "$dir/space.txt" 2>"$dir/space.err"; then
            zdb -e -p "$dir" -mm ztest 2>/dev/null > "$dir/metaslabs.txt" || :
            if python3 - "$dir/space.txt" "$dir/metaslabs.txt" <<'EOF'
import re, sys
ours = {}
for line in open(sys.argv[1]):
    m = re.match(r"vdev (\d+): .* replayed (\d+) byte\(s\), declared (\d+) byte\(s\)(.*)", line)
    if m:
        ours[int(m.group(1))] = (int(m.group(2)), int(m.group(3)), "agree" in m.group(4))
    elif line.startswith("skipped"):
        print(line.rstrip())
if not ours:
    print("no vdev read")
    sys.exit(1)
for vdev, (replayed, declared, agree) in sorted(ours.items()):
    if not agree:
        print(f"vdev {vdev}: replaying the logs gives {replayed}, the maps declare {declared}")
        sys.exit(1)

# zdb prints one smp_alloc per space map, and more of them than there
# are metaslabs: the pool's unflushed log space maps have headers too,
# and they come after the metaslabs. Only a header that follows a
# `metaslab N ... spacemap M` line with a non-zero M is a metaslab's — a
# metaslab with no space map prints no header at all, and taking the
# next one would read a log's total as a metaslab's.
theirs = {}
vdev = None
expect = False
for line in open(sys.argv[2]):
    if line.startswith("Log Space Maps in Pool"):
        break
    m = re.match(r"\s+vdev\s+(\d+)", line)
    if m:
        vdev = int(m.group(1))
        expect = False
        continue
    m = re.match(r"\s+metaslab\s+\d+\s+offset\s+\S+\s+spacemap\s+(\d+)", line)
    if m:
        expect = m.group(1) != "0"
        continue
    m = re.match(r"\s+smp_alloc = (0x[0-9a-f]+)", line)
    if m and expect and vdev is not None:
        # smp_alloc is signed: a map condensed before its frees were
        # flushed reads negative, and zdb prints the two's complement.
        v = int(m.group(1), 16)
        if v >= 1 << 63:
            v -= 1 << 64
        theirs[vdev] = theirs.get(vdev, 0) + v
        expect = False
for vdev, total in sorted(theirs.items()):
    if vdev not in ours:
        continue
    if ours[vdev][0] != total:
        print(f"vdev {vdev}: we replay {ours[vdev][0]} byte(s), zdb's metaslabs add up to {total}")
        sys.exit(1)
checked = sorted(set(theirs) & set(ours))
if not checked:
    print("no vdev could be compared with zdb")
    sys.exit(1)
print(f"   space maps: vdev(s) {checked} replay to the byte that zdb reads from their headers")
EOF
            then :; else echo "   space maps: FAILED"; fail=1; fi
        else
            echo "   space maps: FAILED"; tail -3 "$dir/space.err"; fail=1
        fi
    fi

    # 14. space ZFS has finished with but has not freed. There is no
    #     oracle for this in zdb — it never prints a deadlist's header —
    #     but the pool keeps the number twice: once as each deadlist's
    #     running total, and once in the block-pointer objects the
    #     deadlist names. `--pending` reads both and says whether they
    #     agree, which is a stronger check than reading zdb's text: it
    #     covers every deadlist rather than the ones a dump happened to
    #     print, and it cannot be fooled by a parse.
    if [ -x "$TIMELINE" ]; then
        if $TIMELINE -f json --pending $members > "$dir/pending.json" 2>"$dir/pending.err"; then
            if python3 - "$dir/pending.json" <<'EOF'
import json, re, sys
report = json.load(open(sys.argv[1]))
pending = [e for e in report["events"] if e["event"] == "pending"]
if not pending:
    print("no pending event")
    sys.exit(1)
bad = [e for e in pending if "disagree" in e["details"]]
if bad:
    print(bad[0]["details"])
    sys.exit(1)
# At the newest TXG nothing has been reused yet: every deadlist's own
# objects must read there. Older TXGs may have lost some to reuse, and
# a header that could not be checked is reported as that, not as wrong.
newest = max(pending, key=lambda e: e["txg"])
if "unverified" in newest["details"] or "unreadable" in newest["details"]:
    print("newest txg", newest["txg"] + ":", newest["details"])
    sys.exit(1)
held = int(re.match(r"(\d+) byte", newest["details"]).group(1))
lists = int(re.search(r"in (\d+) deadlist", newest["details"]).group(1))
print(f"   pending: {held} byte(s) still held in {lists} deadlist(s), "
      f"and their own objects come to the same")
# A GUID is never destroyed and then made again: one that comes back
# was not destroyed — the part of the tree it is in did not read at
# that transaction group.
gone = {}
for e in sorted(report["events"], key=lambda e: e["txg"]):
    g = e.get("guid")
    if e["event"] in ("destroyed", "snapshot-destroyed"):
        gone[g] = e["txg"]
    elif g in gone and e["event"] in ("created", "snapshot", "clone"):
        print(f"{e['object']} ({g}) destroyed at txg {gone[g]} and back at txg {e['txg']}")
        sys.exit(1)
EOF
            then :; else echo "   pending: FAILED"; fail=1; fi
        else
            echo "   pending: FAILED"; tail -3 "$dir/pending.err"; fail=1
        fi
    fi

    # 15. no uberblock left (SPEC F-64): with every ring erased nothing
    #     leads to the MOS but its own header, found in raw space — as
    #     it is where the sectors are large, and compressed where they
    #     are 512 bytes, since there compressing it saves sectors. The
    #     datasets read from the newest header found must be zdb's.
    mkdir -p "$dir/noub"
    for m in $members; do
        python3 - "$m" "$dir/noub/$(basename "$m")" <<'EOF'
import os, shutil, sys
LABEL = 256*1024
src, out = sys.argv[1], sys.argv[2]
shutil.copyfile(src, out)
aligned = os.path.getsize(out) & ~(LABEL - 1)
with open(out, "r+b") as f:
    for off in (0, LABEL, aligned - 2*LABEL, aligned - LABEL):
        f.seek(off + LABEL // 2); f.write(b"\0" * (LABEL // 2))
EOF
    done
    noub=$(ls "$dir"/noub/ztest.*a)
    if $ZR -q list -r $noub > /dev/null 2>&1; then
        echo "   roots: FAILED (a pool with no uberblock left was listed)"; fail=1
    elif "$CARVE" -q roots $noub -o "$dir/roots" > "$dir/roots.txt" 2> "$dir/roots.err" \
        && $ZR -f json list -r $noub --roots "$dir/roots" 2> "$dir/roots-list.err" | python3 -c '
import json,sys
for d in json.load(sys.stdin)["datasets"]:
    print(d["name"], d["creation_txg"])' | sort > "$dir/roots-ours.txt" \
        && cmp -s "$dir/zdb.txt" "$dir/roots-ours.txt"; then
        echo "   roots: with every uberblock erased, $(head -n 1 "$dir/roots.txt" | sed 's/ in .*//') found in raw space, and the datasets of the newest are zdb's"
    else
        echo "   roots: FAILED"; tail -n 3 "$dir/roots.err" "$dir/roots-list.err"
        diff "$dir/zdb.txt" "$dir/roots-ours.txt" | head; fail=1
    fi
    rm -rf "$dir/noub"

}

run_pool mirror 1 -K raidz -m 2 -r 1 -R 0
run_pool raidz2 2 -K raidz -m 1 -r 4 -R 2
# -g lowers the gang-block threshold so gang blocks (also of encrypted
# datasets) are always present on these two.
run_pool raidz1-of-mirrors 1 -K raidz -m 2 -r 3 -R 1 -g 8192
run_pool draid1 1 -K draid -m 1 -r 6 -R 1 -D 4 -S 1
run_pool draid2 2 -K draid -m 1 -r 9 -R 2 -D 5 -S 2 -g 8192
# The ends of the ashift range, against zdb rather than against this
# tool's own fixtures: 9 is a 512-byte disk, 13 an 8 KiB one. RAIDZ at
# 13 is where a wrong stride would show first; the mirror at 9 is the
# other end.
ASHIFT=13 run_pool raidz2-ashift13 2 -K raidz -m 1 -r 4 -R 2
ASHIFT=9 run_pool mirror-ashift9 1 -K raidz -m 2 -r 1 -R 0

exit $fail
