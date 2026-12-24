#!/usr/bin/env python3
"""
patch_hotd0g_testc.py - re-embed a Test C database in an already patched hotd0g
source tree (lab/tests/patch_hotd0g.py) and keep the in-app VACUUM runner.

Prerequisite: hotd0g source already patched with lab/tests/patch_hotd0g.py
(marker "// BEGIN benign-smuggle test" present), or already carrying a Test C
database from a previous run (benign_smuggle.db, testc_leak.db or
testc_crash_rtree.db in ContentView.swift). Re-running the script swaps the
embedded database, the file name and the sha256 comment.

The VACUUM runner ("Run VACUUM test (Documents)" -> runVacuumTest() ->
hd_vacuum_test()) and the "Copy log" button live in lab/tests/patch_hotd0g.py. This
script imports it and calls ensure_runner(src, filename) + ensure_copy_button(src):
a tree patched with an older version (Test B v2, or the first v3 runner of commit
7140606) gets the missing pieces or the fixed runner (idempotent), with the right
DB file name. See agents/test-c/protocole.md section 10.

Usage:
    python3 patch_hotd0g_testc.py <path-to-hotd0g-source> [--db testc_leak.db]

The default --db is agents/test-c/testc_leak.db next to this script. You can
pass testc_crash_rtree.db for the crash oracle (test C2) or any other crafted DB.
Originals are saved once as *.pre-testc.bak (ContentView.swift).
It only edits ContentView.swift, Hotd0gShim.h and Hotd0gShim.m; it does not
touch lab/tests/ or the hotd0g upstream repo.
"""
import argparse
import base64
import hashlib
import importlib.util
import os
import re
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
MARKER = "// BEGIN benign-smuggle test"
ORIG_SHA256 = "d6b00a42790af5ebd65910669d36f43e343b44e22793db575043a99a3f7e16ce"


def find_src(arg):
    a = os.path.abspath(arg)
    for c in (a, os.path.join(a, "poc", "hotd0g"), os.path.join(a, "hotd0g")):
        if os.path.isfile(os.path.join(c, "ContentView.swift")) and \
           os.path.isfile(os.path.join(c, "Hotd0gShim.m")):
            return c
    sys.exit("ERROR: hotd0g source folder not found (need ContentView.swift and Hotd0gShim.m)")


def wrap96(s, width=96):
    return "\n".join(s[i:i + width] for i in range(0, len(s), width))


def load_base():
    """Load lab/tests/patch_hotd0g.py (same repo) for ensure_runner()."""
    base = os.path.normpath(os.path.join(HERE, "..", "..", "lab", "tests", "patch_hotd0g.py"))
    if not os.path.isfile(base):
        sys.exit("ERROR: %s not found — run this script from the Nobreak repo (git pull)" % base)
    spec = importlib.util.spec_from_file_location("nb_patch_hotd0g", base)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def main():
    ap = argparse.ArgumentParser(description="Embed a Test C DB in patched hotd0g (runner + rename).")
    ap.add_argument("hotd0g_src", help="hotd0g source folder (root, poc/ or poc/hotd0g/)")
    ap.add_argument("--db", default=os.path.join(HERE, "testc_leak.db"),
                    help="database to embed (default: agents/test-c/testc_leak.db)")
    args = ap.parse_args()

    src = find_src(args.hotd0g_src)
    db = os.path.abspath(args.db)
    if not os.path.isfile(db):
        sys.exit("ERROR: database not found: %s" % db)
    filename = os.path.basename(db)
    with open(db, "rb") as f:
        data = f.read()
    b64 = base64.b64encode(data).decode("ascii")

    p = os.path.join(src, "ContentView.swift")
    s = open(p, "r", encoding="utf-8").read()
    if MARKER not in s:
        sys.exit("ERROR: ContentView.swift is not patched with lab/tests/patch_hotd0g.py first "
                 "(marker %r absent)." % MARKER)
    bak = p + ".pre-testc.bak"
    if not os.path.exists(bak):
        shutil.copy2(p, bak)

    pat = re.compile(r'(private let BENIGN_SMUGGLE_B64 = """\n)(.*?)(\n""")', re.S)
    if not pat.search(s):
        sys.exit("ERROR: BENIGN_SMUGGLE_B64 literal not found in ContentView.swift")
    s = pat.sub(lambda m: m.group(1) + wrap96(b64) + m.group(3), s, count=1)

    # File name used by the Write/Delete buttons, the VACUUM runner and the
    # Swift functions. The source may be at Test B (benign_smuggle.db) or
    # already at Test C (testc_leak.db / testc_crash_rtree.db): replace
    # whichever name is present.
    sha = hashlib.sha256(data).hexdigest()
    n = 0
    for old_name in ("benign_smuggle.db", "testc_leak.db", "testc_crash_rtree.db"):
        if old_name == filename:
            continue
        c = s.count(old_name)
        if c:
            s = s.replace(old_name, filename)
            n += c

    # Keep the generated header comment true: sha256 and description.
    s, nsha = re.subn(r"\(sha256 [0-9a-f]{64}\)", "(sha256 " + sha + ")", s, count=1)
    if nsha == 0:
        s = s.replace("(sha256 " + ORIG_SHA256 + ")", "(sha256 " + sha + ")")
    s = s.replace("// Test-only, benign: VACUUM of this DB only executes SELECT 42.",
                  "// Test-only (Test C): see agents/test-c/protocole.md.")
    s = s.replace("// The DB is benign: during backup VACUUM it only runs SELECT 42.",
                  "// The DB is the Test C database (see agents/test-c/protocole.md).")

    open(p, "w", encoding="utf-8").write(s)

    base = load_base()
    vac = base.ensure_runner(src, filename)
    cp = base.ensure_copy_button(src)

    print("hotd0g source :", src)
    print("embedded DB   : %s (%d bytes, sha256 %s)" % (filename, len(data), sha))
    print("renamed       : %d occurrence(s) -> %r" % (n, filename))
    print("vacuum runner : %s" % (("added/upgraded in " + ", ".join(vac)) if vac else "already present (fixed version)"))
    print("copy button   : %s" % (("added to " + ", ".join(cp)) if cp else "already present"))
    print("patched       :", p)
    print("backup        :", bak)
    print("Next: rebuild/reinstall hotd0g (e.g. `xtool-beta dev run --scheme hotd0g`),")
    print("open the app, press 'Write %s to Documents', then 'Run VACUUM test (Documents)'." % filename)


if __name__ == "__main__":
    main()
