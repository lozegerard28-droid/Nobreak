#!/usr/bin/env python3
"""Enumerate the reusable signed pointers of libsqlite3.dylib (iOS 27.3, 24C69).

A pointer registered with fts3_tokenizer('name', blob) points to a fake
sqlite3_tokenizer_module.  sqlite3Fts3InitTokenizer calls m->xCreate(iArg, aArg,
ppTok) through `blraaz` (PAC key IA, modifier 0), so the target must be a
pointer that dyld already signed with auth=1, bind=0, key=IA, addrDiv=0,
diversity=0.  Every 8-byte slot holding such a value can be used as
xCreate: R = slot - 8.

Outputs (under data/ next to this script):
  candidates.tsv       all 881 slots (slot, R, section, target, function bounds)
  unique_targets.tsv   the 539 distinct targets and where they are referenced

Usage:
  LIBSQLITE=/tmp/ios-sqlite/out/libsqlite3.dylib \\
  /tmp/ios-sqlite-venv/bin/python scan_candidates.py

Needs lief + capstone (venv of agents/ios-sqlite).  The dylib is not
versioned; extract it with agents/ios-sqlite/extract_libsqlite3.sh.
"""
import collections
import os
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "ios-sqlite" / "tools"))
os.environ.setdefault("LIBSQLITE", "/tmp/ios-sqlite/out/libsqlite3.dylib")
import disasm_libsqlite as D  # noqa: E402

CACHE_BASE = 0x180000000
SECTIONS = ("__AUTH_CONST", "__DATA_CONST", "__AUTH", "__DATA", "__DATA_DIRTY")
# tokenizer modules (from agents/sqlite-leak/logs/apple_auth_scan.txt)
TOKENIZER_MODULES = {
    "simple": 0x1E41546B8,
    "porter": 0x1E41546F0,
    "unicode61": 0x1E41545B8,
}
FTS3TOK_MODULE = 0x1E4154830  # registered as "fts3tokenize" (see 0x19e8bdb98)
IO_METHODS_TABLE = 0x1E41540B0  # sqlite3_io_methods, iVersion=3
IO_METHODS_TABLE2 = 0x1E4153A38  # another sqlite3_io_methods, iVersion=3


def decode_fixup(q):
    return dict(auth=(q >> 63) & 1, bind=(q >> 62) & 1, next=(q >> 51) & 0x7FF,
                key=(q >> 49) & 3, addr_div=(q >> 48) & 1,
                diversity=(q >> 32) & 0xFFFF, target=CACHE_BASE + (q & 0xFFFFFFFF))


def main():
    img = D.Image()
    data = img.data
    ts, te = img.text_va, img.text_va + img.text_size
    (HERE / "data").mkdir(exist_ok=True)

    hits = []
    for s in img.macho.sections:
        if s.segment_name not in SECTIONS or not s.offset or s.size < 8:
            continue
        blob = data[s.offset:s.offset + s.size]
        for i in range(0, len(blob) - 7, 8):
            q = struct.unpack_from("<Q", blob, i)[0]
            f = decode_fixup(q)
            if f["auth"] and not f["bind"] and f["key"] == 0 and not f["addr_div"] and f["diversity"] == 0:
                slot = s.virtual_address + i
                hits.append(dict(slot=slot, R=slot - 8, section=s.segment_name + "." + s.name,
                                 target=f["target"], q=q))

    by_target = collections.defaultdict(list)
    for h in hits:
        by_target[h["target"]].append(h["slot"])

    print("total compatible signed pointers (slots): %d" % len(hits))
    print("by section:", dict(collections.Counter(h["section"] for h in hits)))
    print("distinct targets: %d (in libsqlite3 __text: %d, outside: %d)" % (
        len(by_target), sum(1 for t in by_target if ts <= t < te),
        sum(1 for t in by_target if not (ts <= t < te))))
    print("targets that are exported symbols: %d" % sum(1 for t in by_target if t in img.exports))

    out = HERE / "data" / "candidates.tsv"
    with out.open("w") as fh:
        fh.write("slot\tR\tsection\ttarget\tfunc_start\tfunc_end\tfunc_size\toccurrences\n")
        for h in sorted(hits, key=lambda x: x["slot"]):
            t = h["target"]
            fs = img.func_start(t) if ts <= t < te else None
            fe = img.func_end(t) if ts <= t < te else None
            fh.write("%#x\t%#x\t%s\t%#x\t%s\t%s\t%s\t%d\n" % (
                h["slot"], h["R"], h["section"], t,
                hex(fs) if fs else "-", hex(fe) if fe else "-",
                hex(fe - fs) if fs else "-", len(by_target[t])))
    print("wrote", out)

    out = HERE / "data" / "unique_targets.tsv"
    with out.open("w") as fh:
        fh.write("target\toccurrences\tslots\n")
        for t in sorted(by_target):
            fh.write("%#x\t%d\t%s\n" % (t, len(by_target[t]),
                                         ",".join("%#x" % s for s in sorted(by_target[t]))))
    print("wrote", out)

    print("\nTargets outside libsqlite3 __text (unresolved):")
    for h in hits:
        if not (ts <= h["target"] < te):
            print("  slot=%#x R=%#x target=%#x section=%s" % (
                h["slot"], h["R"], h["target"], h["section"]))

    def dump_table(title, base, count=6):
        print("\n== %s @ %#x ==" % (title, base))
        for i in range(count):
            va = base + i * 8
            q = struct.unpack("<Q", img.read(va, 8))[0]
            d = decode_fixup(q)
            print("  +%#04x: %#018x auth=%d bind=%d key=%d div=%#x -> %#x" % (
                i * 8, q, d["auth"], d["bind"], d["key"], d["diversity"], d["target"]))

    for name, va in TOKENIZER_MODULES.items():
        dump_table("tokenizer_module %s" % name, va, 7)
    dump_table("fts3tokenize sqlite3_module", FTS3TOK_MODULE, 13)

    print("\n== call site xCreate: sqlite3Fts3InitTokenizer (0x19e8cc7c8) @ 0x19e8ccd28 ==")
    for a, m, o in img.dis_stream(0x19E8CCD14, 0x19E8CCD58):
        mark = "   <-- blraaz x8 (xCreate)" if a == 0x19E8CCD28 else ""
        print("  %#x: %-8s %s%s" % (a, m, o, mark))


if __name__ == "__main__":
    main()
