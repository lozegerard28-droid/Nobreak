#!/usr/bin/env python3
"""static_check.py - static facts in Apple's iOS 27.3 libsqlite3.dylib
(sha256 9e269802171110a4d554559400ee7df90cd1ad849618186e6a157e88b2d4123e).

Checks (all facts printed as "ok ..."; exit 0 iff every check passes):
  1. sqlite3Config defaults: szLookaside=1200, nLookaside=40 (two-size lookaside
     enabled -> 30 big slots of 1200 o + 93 small slots of 128 o).
  2. sqlite3DbMallocRawNN (0x19e83226c): lookaside at db+0x1b0, sz at +0x1b4,
     small-slot path for n<=0x80, big slots pFree/pInit, isLookaside pStart/pTrueEnd.
  3. sqlite3_str_new (0x19e80b1b0): StrAccum init zeroes db and zText; mxAlloc
     from db->aLimit[LENGTH] (db+0x88) -> global allocator, not lookaside.
  4. concat thunk (0x19e8a6cf0) -> core (0x19e8abc80): sqlite3Malloc +
     sqlite3_result_text64 (global allocation, outside lookaside).
  5. upper/lower/hex/replace call sqlite3Malloc (0x19e807130).
  6. fts5InitVtab (0x19e8e797c): Fts5Config allocated 0x100 via sqlite3Malloc;
     Fts5FullTable allocated 0x48 via sqlite3Malloc; pConfig stored at +0x18.
  7. db->pVdbe at db+0x08: sqlite3VdbeClearObject caller 0x19e805f94 iterates
     [db+8] -> [Vdbe+0x10].
  8. sqlite3VdbeMemGrow (0x19e7bde10) calls sqlite3DbMallocRawNN (0x19e83226c).
Usage: PY=/tmp/nb-ios-venv/bin/python LIBSQLITE=/tmp/nb/ios/libsqlite3.dylib static_check.py
"""
import os, sys, struct

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "ios-sqlite", "tools"))
import disasm_libsqlite as D

LIB = os.environ.get("LIBSQLITE", "/tmp/nb/ios/libsqlite3.dylib")
im = D.Image(LIB)
ok = 0
fail = 0

def check(cond, msg):
    global ok, fail
    if cond:
        ok += 1
        print("ok   " + msg)
    else:
        fail += 1
        print("FAIL " + msg)

def insns(st, en):
    return list(im.dis_stream(st, en))

def ops(st, en):
    return [mn + " " + op for va, mn, op in insns(st, en)]

def has(seq, needle):
    return any(needle in x for x in seq)

# ---- 1. sqlite3Config defaults (0x1edec21e8) ----
cfg = 0x1edec21e8
raw = im.read(cfg, 0x20)
sz = struct.unpack_from("<I", raw, 0x14)[0]
n = struct.unpack_from("<I", raw, 0x18)[0]
check(sz == 1200 and n == 40, "sqlite3Config@%#x: szLookaside=%d nLookaside=%d" % (cfg, sz, n))
# setupLookaside arithmetic (3.54.0): szAlloc=1200*40=48000, LOOKASIDE_SMALL=128
szAlloc = sz * n
nBig = szAlloc // (3 * 128 + sz)
nSm = (szAlloc - sz * nBig) // 128
check(nBig == 30 and nSm == 93 and nBig + nSm == 123,
      "two-size lookaside: nBig=%d (1200 o) nSm=%d (128 o) nSlot=%d" % (nBig, nSm, nBig + nSm))

# ---- 2. sqlite3DbMallocRawNN 0x19e83226c ----
seq = ops(0x19e83226c, 0x19e832390)
check(has(seq, "ldrh w8, [x0, #0x1b4]") and has(seq, "cmp x1, x8"),
      "DbMallocRawNN: lookaside.sz read at db+0x1b4 (lookaside base db+0x1b0)")
check(has(seq, "cmp x1, #0x80") and has(seq, "ldr x8, [x0, #0x1e8]") and has(seq, "ldr x8, [x0, #0x1e0]"),
      "DbMallocRawNN: two-size path (n<=0x80 -> pSmallFree@+0x1e8 / pSmallInit@+0x1e0)")
check(has(seq, "ldr x8, [x0, #0x1d8]") and has(seq, "ldr x8, [x0, #0x1d0]"),
      "DbMallocRawNN: big slots pFree@+0x1d8 / pInit@+0x1d0; fallback = global malloc")
check(has(seq, "ldr x8, [x0, #0x1f8]") and has(seq, "ldr x8, [x0, #0x208]") and has(seq, "ldr x9, [x19, #0x1f0]"),
      "isLookaside @0x19e83233c: pStart@+0x1f8, pTrueEnd@+0x208, pMiddle@+0x1f0 (szTrue read at +0x1b6)")

# ---- 3. sqlite3_str_new 0x19e80b1b0 ----
seq = ops(0x19e80b1b0, 0x19e80b224)
check(has(seq, "stp xzr, xzr, [x0]") and has(seq, "ldr w8, [x19, #0x88]"),
      "sqlite3_str_new: StrAccum.db=0 and zText=0 zeroed; mxAlloc = db->aLimit[LENGTH] (db+0x88)")

# ---- 4. concat thunk 0x19e8a6cf0 -> core 0x19e8abc80 ----
seq = insns(0x19e8a6cf0, 0x19e8a6d00)
check(any(mn == "b" and op == "#0x19e8abc80" for va, mn, op in seq),
      "concat thunk 0x19e8a6cf0 tail-calls 0x19e8abc80")
core_end = im.func_end(0x19e8abc80)
seq = insns(0x19e8abc80, core_end)
check(any(mn == "bl" and op == "#0x19e807130" for va, mn, op in seq) and
      any(mn == "b" and op == "#0x19e80ff94" for va, mn, op in seq),
      "concat core 0x19e8abc80: bl sqlite3Malloc (0x19e807130) + b sqlite3_result_text64")

# ---- 5. upper/lower/hex/replace call sqlite3Malloc ----
for nm, a in (("upper", 0x19e8a5fd4), ("lower", 0x19e8a62ac), ("hex", 0x19e8a6578), ("replace", 0x19e8a833c)):
    seq = insns(a, im.func_end(a))
    check(any(mn == "bl" and op == "#0x19e807130" for va, mn, op in seq),
          "%s (%#x) calls sqlite3Malloc (0x19e807130)" % (nm, a))

# ---- 6. fts5InitVtab 0x19e8e797c : 0x100 / 0x48 via sqlite3Malloc; pConfig +0x18 ----
seq = insns(0x19e8e797c, im.func_end(0x19e8e797c))
found100 = found48 = False
for i in range(len(seq)):
    va, mn, op = seq[i]
    nxt = seq[i + 1:i + 5]
    if mn == "mov" and op == "w0, #0x100" and any(m == "bl" and o == "#0x19e807130" for _, m, o in nxt):
        found100 = (va == 0x19e8e7a28)
    if mn == "mov" and op == "w0, #0x48" and any(m == "bl" and o == "#0x19e807130" for _, m, o in nxt):
        found48 = (va == 0x19e8e79d0)
check(found100, "fts5InitVtab 0x19e8e7a28: mov w0,#0x100 ; bl sqlite3Malloc (Fts5Config via sqlite3Malloc)")
check(found48, "fts5InitVtab: mov w0,#0x48 ; bl sqlite3Malloc (Fts5FullTable via sqlite3Malloc)")
check(any(mn == "str" and "x21, [x20, #0x18]" in op for va, mn, op in seq),
      "fts5InitVtab: pConfig stored at Fts5Table+0x18")

# ---- 7. db->pVdbe at +0x08 (VdbeClearObject caller 0x19e805f94) ----
seq = ops(0x19e805f94, 0x19e806300)
check(has(seq, "ldr x22, [x19, #8]") and has(seq, "ldr x22, [x22, #0x10]") and has(seq, "bl #0x19e806648"),
      "0x19e805f94: Vdbe list head at db+0x08, pVNext at Vdbe+0x10 (sqlite3VdbeClearObject loop)")

# ---- 8. sqlite3VdbeMemGrow calls sqlite3DbMallocRawNN ----
seq = insns(0x19e7bde10, im.func_end(0x19e7bde10))
check(any(mn == "bl" and op == "#0x19e83226c" for va, mn, op in seq),
      "sqlite3VdbeMemGrow 0x19e7bde10 calls sqlite3DbMallocRawNN (0x19e83226c)")

print("checks: %d ok, %d FAIL" % (ok, fail))
sys.exit(1 if fail else 0)
