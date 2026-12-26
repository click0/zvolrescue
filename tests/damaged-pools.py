#!/usr/bin/env python3
"""The five programs, whole, over pools damaged under their checksums.

    tests/damaged-pools.py BINDIR [--seconds N] [--jobs N] [--seed N] INPUTS...

The fuzz target `pool` reads such pools through the library, the way the
programs do. What the programs are besides — how they search, extract,
write, print, record and end — it does not reach, and the unit tests reach
with the damage somebody thought of. This takes the inputs the target has
kept (`fuzz/seeds/pool`, `fuzz/corpus/pool`), writes each out as member
images (`examples/mkdamaged`), and runs every command over them; when they
are done and there is time, it changes bytes of them and goes on.

What is held to:

* no panic, no signal, no run past a minute or past 1.5 GiB of memory;
* an exit status the manuals give, and never 1 — the operator's mistake —
  for a command line with nothing wrong with it;
* what `dump` records is what is on the disk: the length, the SHA-256; and
  an image with blocks lost does not end 0;
* a report built from the run's evidence log verifies, with nothing changed
  since;
* the members are as they were, nothing is written beside the outputs asked
  for, and no character a terminal obeys or does not show reaches it
  (`hidden`).

BINDIR holds the programs and `examples/mkdamaged`. Built with
`CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true` and
`CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS=true`, an offset that wraps is a
panic here, as it is in a fuzz build. Exit 1 when anything is found; the
input of each finding is kept in the directory printed.
"""

import argparse
import hashlib
import json
import multiprocessing
import os
import random
import re
import resource
import shutil
import subprocess
import sys
import tempfile
import time
import unicodedata

LIMIT_SECONDS = 60
LIMIT_KIB = 1536 * 1024
# What is said by a run that ends 1 with nothing wrong in its arguments but
# what the damage made of them: two pools where there was one, a dataset of
# another kind than its name was given for.
ASKED_FOR = re.compile(
    rb"choose one with --pool-guid|is a filesystem, not a volume|is a volume, not a filesystem"
)
# A hole this long is hashed to its end, and the run says so and can be
# stopped: a damaged size, and not a hang.
LONG_HOLE = re.compile(rb"hashed as zeros|is looked for \(SIGINT")


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def each(value):
    """Every object of a JSON document."""
    if isinstance(value, dict):
        yield value
        for v in value.values():
            yield from each(v)
    elif isinstance(value, list):
        for v in value:
            yield from each(v)


def hidden(text):
    r"""The characters of what a program printed that a terminal obeys or
    does not show: the controls (C0 but tab, newline and return; DEL;
    C1, where U+009B starts an escape sequence as ESC [ does) and the
    format characters and separators that reorder or break a line. The
    programs print each of them as its code, in text and in JSON.

    >>> hidden("tank/vm — 3 block(s)\n\tdone\r\n".encode())
    []
    >>> hidden(b"a\x7fb\x1b[2J")
    ['U+001B', 'U+007F']
    >>> hidden("a\u009b2J\u202ec\u2028d\u200be".encode())
    ['U+009B', 'U+200B', 'U+2028', 'U+202E']
    >>> hidden(b"not UTF-8: \xff\xfe")
    []
    """
    return sorted({
        f"U+{ord(c):04X}"
        for c in text.decode(errors="replace")
        if c not in "\t\n\r" and unicodedata.category(c) in ("Cc", "Cf", "Zl", "Zp")
    })

class Case:
    def __init__(self, bindir, work):
        self.bin, self.work, self.found = bindir, work, []
        self.log = os.path.join(work, "log.jsonl")

    def at(self, name):
        return os.path.join(self.work, name)

    def say(self, what, cmd, detail=""):
        cmd = " ".join(cmd).replace(self.work + "/", "").replace(self.bin + "/", "")
        self.found.append((what, cmd, detail))

    def run(self, prog, *args, log=True):
        """Run a program; its status and output, or `None` for a hang."""
        cmd = [os.path.join(self.bin, prog), *args]
        if log:
            cmd += ["--evidence-log", self.log]
        with open(self.at("stdout"), "wb+") as out, open(self.at("stderr"), "wb+") as err:
            started = time.monotonic()
            p = subprocess.Popen(
                cmd, stdin=subprocess.DEVNULL, stdout=out, stderr=err, cwd=self.work
            )
            while True:
                pid, status, used = os.wait4(p.pid, os.WNOHANG)
                late = time.monotonic() - started > LIMIT_SECONDS
                if pid or late:
                    break
                time.sleep(0.004)
            if not pid:
                p.kill()
                os.wait4(p.pid, 0)
            p.returncode = 0
            out.seek(0)
            err.seek(0)
            o, e = out.read(), err.read()
        said = e.decode(errors="replace")[-600:]
        if not pid:
            if not LONG_HOLE.search(e):
                self.say("still at it after a minute", cmd, said)
            return None, b""
        code = os.waitstatus_to_exitcode(status)
        if code == 101 or b"panicked at" in e:
            self.say("panic", cmd, said)
        elif code < 0:
            self.say(f"signal {-code}", cmd, said)
        elif code not in range(0, 8) or (code == 1 and not ASKED_FOR.search(e)):
            self.say(f"exit {code}", cmd, said)
        if used.ru_maxrss > LIMIT_KIB:
            self.say(f"{used.ru_maxrss} KiB of memory", cmd)
        for name, text in (("output", o), ("error", e)):
            bad = hidden(text)
            if bad:
                self.say(f"control characters on standard {name}: {bad}", cmd)
        return code, o

    def document(self, prog, *args):
        """Run with `-f json`; the status and the document, if there is one."""
        code, o = self.run(prog, "-f", "json", *args)
        if not o.strip():
            return code, None
        try:
            return code, json.loads(o)
        except ValueError as e:
            self.say(f"not JSON: {e}", [prog, *args])
            return code, None

    def dump(self, prog, *args):
        code, doc = self.document(prog, "dump", *args)
        for v in (doc or {}).get("volumes", []):
            image = v["output"]
            if not os.path.isfile(image):
                continue
            stopped = v.get("aborted") or "interrupted_at" in v or "output_failed" in v
            if not stopped and os.path.getsize(image) != v["volsize"]:
                self.say(f"an image of {os.path.getsize(image)} bytes, not volsize", [prog, *args])
            if sha256(image) != v["sha256"]:
                self.say("the hash recorded is not the image's", [prog, *args])
            if v["blocks_zeroed"] + v["blocks_salvaged"] and code == 0:
                self.say("exit 0 with blocks lost", [prog, *args])
        if doc and doc.get("unread") and code == 0:
            self.say("exit 0 with part of the dataset tree unread", [prog, *args])

    def whole(self, members):
        """Every command over one pool."""
        before = {m: sha256(m) for m in members}
        self.document("zvolrescue", "scan", *members)
        self.run("zvolrescue", "scan", "-v", *members, log=False)
        self.run("zvolrescue", "scan", "--zero-point", members[0], log=False)
        _, listed = self.document("zvolrescue", "list", "-r", "-p", *members)
        self.run("zvolrescue", "list", "-r", "-p", "-v", *members, log=False)
        self.run("zvolrescue", "list", "-r", "--txg", "100", "--diff", "102", *members, log=False)
        self.dump("zvolrescue", "-r", "-o", self.at("bulk"), "tank", *members)
        self.dump("zvolrescue", "-o", self.at("one.img"), "tank/vm/disk0", *members)
        kinds = [
            d["name"]
            for d in each(listed)
            if d.get("type") == "filesystem" and "name" in d and "@" not in d["name"]
        ]
        for i, name in enumerate(list(dict.fromkeys(kinds))[:3] or ["tank/fs"]):
            self.run("zvolfiles", "list", "-R", name, *members)
            self.document("zvolfiles", "extract", "-o", self.at(f"files{i}"), name, *members)
            self.document("zvolfiles", "objects", "-o", self.at(f"objects{i}"), name, *members)
        self.document("zvoltimeline", *members)
        self.run("zvoltimeline", "--pending", *members, log=False)
        carve = self.at("carve")
        self.document("zvolcarve", "scan", "-o", carve, *members)
        if os.path.exists(os.path.join(carve, "candidates.json")):
            _, held = self.document("zvolcarve", "list", carve)
            ids = [c["id"] for c in (held or {}).get("candidates", [])]
            for i, c in enumerate(ids[:2]):
                self.dump("zvolcarve", "-o", self.at(f"carved{i}.img"), carve, c, *members)
        self.document("zvolcarve", "roots", "-o", self.at("roots"), *members)
        self.report()
        for m, was in before.items():
            if sha256(m) != was:
                self.say("a member was changed", [m])
        known = re.compile(
            r"members|bulk|one\.img|files\d|objects\d|carve|carved\d\.img|roots"
            r"|report\.(json|md)|log\.jsonl|stdout|stderr"
        )
        for name in os.listdir(self.work):
            if not known.fullmatch(name):
                self.say("a file nobody asked for", [name])

    def report(self):
        report = self.at("report.json")
        build = ["build", "-o", report, "--md", self.at("report.md"), self.log]
        code, _ = self.run("zvolreport", *build, log=False)
        if code != 0:
            self.say(f"no report of the run's own log (exit {code})", ["zvolreport", *build])
            return
        code, o = self.run("zvolreport", "verify", report, log=False)
        if code != 0:
            tail = o.decode(errors="replace")[-800:]
            self.say(f"nothing was changed, and verify ends {code}", ["zvolreport", "verify"], tail)


def one(task):
    bindir, keep, name, data = task
    work = tempfile.mkdtemp(prefix="damaged-pools-")
    try:
        case = Case(bindir, work)
        with open(case.at("input"), "wb") as f:
            f.write(data)
        made = subprocess.run(
            [os.path.join(bindir, "examples", "mkdamaged"), case.at("members"), case.at("input")],
            capture_output=True,
            text=True,
        )
        os.remove(case.at("input"))
        if made.returncode != 0:
            case.say("mkdamaged", [name], made.stderr[-400:])
        else:
            case.whole(sorted(l for l in made.stdout.splitlines() if l.endswith(".img")))
        if case.found:
            with open(os.path.join(keep, name), "wb") as f:
                f.write(data)
        return name, case.found
    finally:
        shutil.rmtree(work, ignore_errors=True)


def changed(data, rng):
    """An input with a few of its bytes other ones; the pool stays."""
    out = bytearray(data)
    for _ in range(rng.randint(1, 3)):
        if len(out) < 6 or rng.random() < 0.4:
            # Another change: where, how, and a byte of it.
            out += bytes([rng.randrange(256), 0, rng.randrange(256), rng.randrange(17)])
            out += bytes([rng.randrange(8), rng.randrange(256)])
        else:
            out[rng.randrange(1, len(out))] = rng.randrange(256)
    return bytes(out)


def tasks(args, keep, until):
    rng = random.Random(args.seed)
    inputs = []
    for d in args.inputs:
        for name in sorted(os.listdir(d)):
            with open(os.path.join(d, name), "rb") as f:
                inputs.append((name, f.read()))
    rng.shuffle(inputs)
    for name, data in inputs:
        if time.monotonic() > until:
            return
        yield args.bindir, keep, name, data
    n = 0
    while inputs and time.monotonic() < until:
        n += 1
        yield args.bindir, keep, f"changed-{args.seed}-{n}", changed(rng.choice(inputs)[1], rng)


def main():
    p = argparse.ArgumentParser(usage="%(prog)s BINDIR [options] INPUTS...")
    p.add_argument("bindir", type=os.path.abspath)
    p.add_argument("inputs", nargs="+")
    p.add_argument("--seconds", type=float, default=60)
    p.add_argument("--jobs", type=int, default=os.cpu_count())
    p.add_argument("--seed", type=int, default=1)
    args = p.parse_args()
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    keep = tempfile.mkdtemp(prefix="damaged-pools-found-")
    until = time.monotonic() + args.seconds
    ran = found = 0
    with multiprocessing.Pool(args.jobs) as pool:
        # A task is taken when there is a worker for it, so that the clock
        # is looked at as the work goes and not when it is handed out.
        waiting = []
        source = tasks(args, keep, until)
        while True:
            while len(waiting) < args.jobs and (t := next(source, None)):
                waiting.append(pool.apply_async(one, (t,)))
            if not waiting:
                break
            done = [w for w in waiting if w.ready()]
            waiting = [w for w in waiting if not w.ready()]
            for w in done:
                name, wrong = w.get()
                ran += 1
                for what, cmd, detail in wrong:
                    found += 1
                    print(f"FOUND {what}\n  input {name}\n  {cmd}")
                    for line in detail.strip().splitlines()[-8:]:
                        print(f"  | {line}")
            time.sleep(0.01)
    print(f"{ran} pool(s), {found} finding(s)")
    if found:
        print(f"the inputs are in {keep}")
        sys.exit(1)
    os.rmdir(keep)


if __name__ == "__main__":
    main()
