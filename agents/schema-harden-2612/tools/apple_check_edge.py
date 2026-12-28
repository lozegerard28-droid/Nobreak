#!/usr/bin/env python3
"""apple_check_edge.py - static check, in the iOS 27.3 libsqlite3.dylib
(sha256 9e269802...), of the 2026-12-22 corrupt-schema hardening fixes:

  item 4  5f020403f0 (499b11e315f1) : fts3ContentColumns() -> SQLITE_PREPARE_FROM_DDL
  item 2  b44d57ea37 (b4d805719945) : rtree getIntFromStmt() -> NO_VTAB ;
           rtreeQueryStat1() -> FROM_DDL ; rtreeCheckPrepare(bVtab) -> NO_VTAB.
  (item 1/3 7e4e637d65 is covered by agents/rank-directonly.)

Method: all three internal prepare wrappers end in the static function
sqlite3LockAndPrepare(db, zSql, nBytes, prepFlags, pOld, ppStmt, pzTail) at
0x19e79847c (found by following the `b` of the exported _sqlite3_prepare).
prepFlags: 0 = sqlite3_prepare, 0x80 = SAVESQL = sqlite3_prepare_v2,
0x80|flags = sqlite3_prepare_v3(flags) (flags: 0x04 NO_VTAB, 0x20 FROM_DDL).
So a site whose flags stay 0 or 0x80 does NOT have the fix.

Static only (no device).  Run:  /tmp/nb-ios-venv/bin/python tools/apple_check_edge.py
"""
import hashlib
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, os.path.join(REPO, "agents", "ios-sqlite", "tools"))
from disasm_libsqlite import Image  # noqa: E402

LIB = os.environ.get("LIBSQLITE", "/tmp/nb/ios/libsqlite3.dylib")
LOCKPREP = 0x19e79847c
EXPORTS = {"_sqlite3_prepare": 0x19e8169d8, "_sqlite3_prepare_v2": 0x19e7e1dc8,
           "_sqlite3_prepare_v3": 0x19e8169ec}


def main():
    print("dylib:", LIB)
    print("sha256:", hashlib.sha256(open(LIB, "rb").read()).hexdigest())
    img = Image(LIB)
    byva = {va: s for s, va in img.strings.items()}

    # sanity: exported wrappers branch to the internal LockAndPrepare
    for name, va in EXPORTS.items():
        tgt = None
        for a, mn, op in img.dis_stream(va, va + 0x40):
            if mn == "b":
                tgt = int(op.lstrip("#"), 16)
                break
        print("wrapper %-20s 0x%x -> b 0x%x %s" % (name, va, tgt or 0,
              "(= sqlite3LockAndPrepare)" if tgt == LOCKPREP else "(unexpected)"))

    def strings_of(fn):
        out = []
        for iva, t, txt in img.refs_in_func(fn):
            if t in byva:
                out.append(byva[t][:70])
        return out

    def flag_name(f):
        if f == 0:
            return "prepFlags=0 -> sqlite3_prepare (NO fix flag)"
        if f == 0x80:
            return "prepFlags=0x80 (SAVESQL) -> sqlite3_prepare_v2 (NO fix flag)"
        return "prepFlags=0x%02x -> sqlite3_prepare_v3(flags=0x%02x)%s" % (
            f, f & 0x3F,
            " NO_VTAB" if f & 0x04 else "" + (" FROM_DDL" if f & 0x20 else ""))

    for label, strva in (("SELECT * FROM %Q.%Q", 0x19e9428eb),
                         ("SELECT length(data) FROM ... %_node (getNodeSize)",
                          0x19e944889),
                         ("SELECT stat FROM %Q.sqlite_stat1 ... (rtreeQueryStat1)",
                          0x19e944c44)):
        print("\n== string 0x%x %r" % (strva, byva.get(strva, "?")[:70]))
        hitfuncs = []
        for st, iva, txt in img.xrefs(strva, max_hits=10):
            if st not in hitfuncs:
                hitfuncs.append(st)
            print("   xref in func 0x%x at 0x%x" % (st, iva))
        for fn in hitfuncs:
            print("   -- func 0x%x..0x%x, strings: %s" % (
                fn, img.func_end(fn), "; ".join(strings_of(fn)[:6])))
            ins = img.dis_func(fn)
            for i, (va, mn, op) in enumerate(ins):
                if mn != "bl":
                    continue
                try:
                    t = int(op.lstrip("#"), 16)
                except ValueError:
                    continue
                if t != LOCKPREP:
                    continue
                fl = None
                for pv, pm, po in reversed(ins[max(0, i - 12):i]):
                    if pm in ("mov", "movz") and po.startswith("w3, #"):
                        fl = int(po.split("#")[1], 16)
                        break
                print("      prepare call at 0x%x : w3=%s  %s" % (
                    va, ("0x%x" % fl) if fl is not None else "?",
                    flag_name(fl) if fl is not None else ""))

    # rtreeCheckPrepare: the rtreeCheck helper called by rtreeCheckTable
    # (0x19e918868 bl 0x19e918afc) -- it receives the format string as an
    # argument, so the string xrefs above do not point into it.
    print("\n== rtreeCheckPrepare (callee of rtreeCheckTable 0x19e918868) = 0x19e918afc")
    ins = img.dis_func(0x19e918afc)
    for i, (va, mn, op) in enumerate(ins):
        if mn != "bl":
            continue
        try:
            t = int(op.lstrip("#"), 16)
        except ValueError:
            continue
        if t != LOCKPREP:
            continue
        fl = None
        for pv, pm, po in reversed(ins[max(0, i - 12):i]):
            if pm in ("mov", "movz") and po.startswith("w3, #"):
                fl = int(po.split("#")[1], 16)
                break
        print("      prepare call at 0x%x : w3=%s  %s" % (
            va, ("0x%x" % fl) if fl is not None else "?",
            flag_name(fl) if fl is not None else ""))

    print("""
VERDICT (iOS 27.3, source-id 2026-04-09, fork of 3.53.0):
  * fts3ContentColumns (inside 0x19e8ca2d8): prepare with prepFlags=0
    -> 5f020403f0 (FROM_DDL) ABSENT.
  * rtreeCheckPrepare 0x19e918afc: prepare with prepFlags=0x80 (v2)
    -> b44d57ea37 (NO_VTAB per-statement bVtab) ABSENT.
  * getIntFromStmt (inlined in 0x19e91b7d0, call 0x19e91bcfc): 0x80 (v2)
    -> NO_VTAB ABSENT.
  * rtreeQueryStat1 (inlined in 0x19e91b7d0, call 0x19e91c0c8): 0x80 (v2)
    -> FROM_DDL ABSENT.
  * control: rtree aux read/write statements use 0x85 = SAVESQL|NO_VTAB|PERSISTENT
    (as in 3.53.0, call sites 0x19e91c230 / 0x19e91c43c).
  * 7e4e637d65 absent: see agents/rank-directonly (fts5CursorFirstSorted called
    unchecked from fts5FilterMethod 0x19e8e44e8).
""")


if __name__ == "__main__":
    main()
