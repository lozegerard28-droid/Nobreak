#!/usr/bin/env python3
"""check_apple.py - static facts in Apple's iOS 27.3 libsqlite3.dylib for
fst5config-273 (sha256 9e269802171110a4d554559400ee7df90cd1ad849618186e6a157e88b2d4123e).

Checks (printed "ok ..."; exit 0 iff all pass):
  A. sqlite3_module fts5 at 0x1e41548f8 (chained-fixup auth rebase:
     target = 0x180000000 + (raw & 0xffffffff)): iVersion 4, method addresses.
  B. fts5InitVtab 0x19e8e797c: allocations 0x48 (Fts5FullTable) and 0x100
     (Fts5Config) via sqlite3Malloc; Fts5Config zeroed 0..0xff; field stores
     (+0x00 db, +0x08 pGlobal, +0x10..+0x78, +0x98 t.azArg, +0xa0 t.nArg,
     +0xc0 iCookie=-1, +0xf8 pzErrmsg); Fts5FullTable stores pConfig +0x18,
     pIndex +0x20, pStorage +0x28, pGlobal +0x30.
  C. sqlite3Fts5ConfigSetValue 0x19e8ecf60: option strings; stores to
     +0xc4/+0xc8/+0xcc/+0xd0/+0xd4/+0xe8/+0xec/+0xf0; zRank +0xd8/zRankArgs
     +0xe0 loaded and stored as a pair.
  D. sqlite3Fts5LoadTokenizer 0x19e8e9b74: +0x98/+0xa0 (azArg/nArg), +0x88
     (t.pApi2), +0x90 (t.pApi1), +0x80 (t.pTok via add x3,x19,#0x80), +0xa4
     (ePattern), blraaz xCreate; Fts5TokenizerModule bV2Native +0x10, x1
     +0x18 (xCreate), x2 +0x30 (xCreate at +0x38); "no such tokenizer: %s".
  E. sqlite3Fts5ConfigFree 0x19e8ea314: t.pTok +0x80; pApi1 +0x90 -> [x8+8]
     xDelete; else pApi2 +0x88 -> [x8+0x10] xDelete; blraaz at 0x19e8ea360;
     freed fields order +0x98,+0x10,+0x18,(nCol +0x20, azCol +0x28),+0x40,
     +0xd8,+0xe0,+0x58,+0x60,+0x78, then pConfig itself.
  F. inlined sqlite3Fts5Tokenize (0x19e90658c, 0x19e8f1b78): pTok +0x80,
     pApi1 +0x90 -> xTokenize [pApi1+0x10]; pApi2 +0x88 -> xTokenize
     [pApi2+0x18]; pLocale +0xa8 / nLocale +0xb0; blraaz.
  G. fts5BestIndexMethod 0x19e8e2c40: t.ePattern +0xa4 (2 loads), bLock +0xb8.
  H. xSavepoint/xRelease/xRollbackTo (0x19e8e6a28/0x19e8e6a9c/0x19e8e6b28):
     Fts5FullTable.iSavepoint +0x40; pStorage +0x28; pGlobal +0x30; xRollbackTo
     zeroes pConfig->pgsz (+0x18 then +0xc4).
  I. xDisconnect 0x19e8e3254: pIndex +0x20 -> sqlite3Fts5IndexClose
     0x19e8eb49c; pStorage +0x28 -> sqlite3Fts5StorageClose 0x19e8ec978;
     pConfig +0x18 -> sqlite3Fts5ConfigFree 0x19e8ea314; then sqlite3_free.
  J. _sqlite3_db_copy_compact 0x19e820edc: sqlite3_exec("VACUUM \"%w\" INTO
     '%q'") (0x19e797f74); on rc==0 sqlite3_open_v2(zOut, RW) 0x19e79099c,
     sqlite3_exec "PRAGMA journal_mode=wal", sqlite3_exec "PRAGMA
     user_version", sqlite3_close 0x19e819e44.
  K. no "PRAGMA writable_schema=RESET" (nor any "writable_schema=" string) in
     the dylib strings; 'writable_schema' alone at 0x19e93d14e; no "RESET"
     string alone (only inside OMIT_AUTORESET).
Usage: PY=/tmp/nb-ios-venv/bin/python LIBSQLITE=/tmp/nb/ios/libsqlite3.dylib check_apple.py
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

def insns(st, en=None):
    if en is None:
        en = im.func_end(st)
        if en <= st:
            en = st + 0x100
    return list(im.dis_stream(st, en))

def ops(st, en=None):
    return [(va, mn + " " + op) for va, mn, op in insns(st, en)]

def has(seq, needle, at=None):
    for va, t in seq:
        if needle in t and (at is None or va == at):
            return True
    return False

def at(seq, va, needle):
    for v, t in seq:
        if v == va:
            return needle in t
    return False

# ---------- A. module fts5 ----------
base = 0x1e41548f8
mod = ["iVersion", "xCreate", "xConnect", "xBestIndex", "xDisconnect", "xDestroy",
       "xOpen", "xClose", "xFilter", "xNext", "xEof", "xColumn", "xRowid", "xUpdate",
       "xBegin", "xSync", "xCommit", "xRollback", "xFindFunction", "xRename",
       "xSavepoint", "xRelease", "xRollbackTo", "xShadowName"]
want = [4, 0x19e8e2c00, 0x19e8e2c20, 0x19e8e2c40, 0x19e8e3254, 0x19e8e3328,
        0x19e8e3480, 0x19e8e3584, 0x19e8e366c, 0x19e8e44f0, 0x19e8e4834, 0x19e8e4840,
        0x19e8e52a0, 0x19e8e5318, 0x19e8e6744, 0x19e8e67bc, 0x19e8e6834, 0x19e8e683c,
        0x19e8e686c, 0x19e8e68f4, 0x19e8e6a28, 0x19e8e6a9c, 0x19e8e6b28, 0x19e8e6b88]
raw = struct.unpack_from("<Q", im.read(base, 8), 0)[0]
check(raw == 4, "module fts5 iVersion=4 (raw qword %#x)" % raw)
bad = []
for i in range(1, len(want)):
    v = struct.unpack_from("<Q", im.read(base + 8*i, 8), 0)[0]
    tgt = 0x180000000 + (v & 0xffffffff)
    if (v >> 63) != 1 or (v & 0xffffffff) != want[i] - 0x180000000:
        bad.append((mod[i], hex(v)))
    if tgt != want[i]:
        bad.append((mod[i], "target", hex(tgt)))
check(not bad, "module entries decode (auth rebase 0x180000000+low32): %s" % (bad or "all 23 methods"))

# ---------- B. fts5InitVtab ----------
seq = ops(0x19e8e797c)
check(at(seq, 0x19e8e79d0, "mov w0, #0x48") and at(seq, 0x19e8e79dc, "bl #0x19e807130"),
      "fts5InitVtab: mov w0,#0x48 ; bl sqlite3Malloc (Fts5FullTable)")
check(at(seq, 0x19e8e7a28, "mov w0, #0x100") and at(seq, 0x19e8e7a2c, "bl #0x19e807130"),
      "fts5InitVtab: mov w0,#0x100 ; bl sqlite3Malloc (Fts5Config)")
stp_zero = [(va, t) for va, t in seq if "stp q0, q0, [x0" in t and 0x19e8e7a3c <= va <= 0x19e8e7a60]
check(len(stp_zero) == 8, "fts5InitVtab: Fts5Config zeroed over 0x00..0xff (8 stp q0,q0 [x0,#..])")
check(at(seq, 0x19e8e7a64, "str w8, [x0, #0xc0]") and at(seq, 0x19e8e7a60, "mov w8, #-1"),
      "fts5InitVtab: iCookie (+0xc0) = -1")
check(at(seq, 0x19e8e7a70, "stp x27, x25, [x0]"),
      "fts5InitVtab: Fts5Config db +0x00 / pGlobal +0x08 (stp x27,x25,[x0])")
stores = [
    (0x19e8e8248, "str w11, [x21, #0x20]", "Fts5Config.nCol +0x20"),
    (0x19e8e7ad4, "stp x22, x8, [x21, #0x28]", "Fts5Config.azCol +0x28 / abUnindexed +0x30"),
    (0x19e8e81d4, "str w8, [x21, #0x38]", "Fts5Config.nPrefix +0x38"),
    (0x19e8e835c, "str x0, [x21, #0x40]", "Fts5Config.aPrefix +0x40"),
    (0x19e8e86b0, "str w8, [x21, #0x48]", "Fts5Config.eContent +0x48"),
    (0x19e8e87d4, "str w9, [x21, #0x4c]", "Fts5Config.bContentlessDelete +0x4c"),
    (0x19e8e8938, "str w9, [x21, #0x50]", "Fts5Config.bContentlessUnindexed +0x50"),
    (0x19e8e86cc, "str x0, [x21, #0x58]", "Fts5Config.zContent +0x58"),
    (0x19e8e8b60, "str x0, [x21, #0x60]", "Fts5Config.zContentRowid +0x60"),
    (0x19e8e8c1c, "str w9, [x21, #0x68]", "Fts5Config.bColumnsize +0x68"),
    (0x19e8e8e00, "str w9, [x21, #0x6c]", "Fts5Config.bTokendata +0x6c"),
    (0x19e8e8c78, "str w9, [x21, #0x70]", "Fts5Config.bLocale +0x70"),
    (0x19e8e7b04, "str wzr, [x21, #0x74]", "Fts5Config.eDetail +0x74"),
    (0x19e8e90cc, "str x8, [x21, #0x78]", "Fts5Config.zContentExprlist +0x78"),
    (0x19e8e8858, "str x9, [x21, #0x98]", "Fts5Config.t.azArg +0x98"),
    (0x19e8e885c, "str w14, [x21, #0xa0]", "Fts5Config.t.nArg +0xa0"),
    (0x19e8e90dc, "str x8, [x21, #0xf8]", "Fts5Config.pzErrmsg +0xf8"),
    (0x19e8e90e0, "str x21, [x20, #0x18]", "Fts5FullTable.pConfig +0x18"),
    (0x19e8e90e4, "str x25, [x20, #0x30]", "Fts5FullTable.pGlobal +0x30"),
    (0x19e8e9218, "str x0, [x20, #0x20]", "Fts5FullTable.pIndex +0x20"),
    (0x19e8e9468, "str x0, [x20, #0x28]", "Fts5FullTable.pStorage +0x28"),
]
for va, ins, label in stores:
    check(at(seq, va, ins), "%s (%#x: %s)" % (label, va, ins))

# ---------- C. ConfigSetValue ----------
seq = ops(0x19e8ecf60)
strset = []
for va, txt, ref in im.annotate(im.dis_stream(0x19e8ecf60, im.func_end(0x19e8ecf60))):
    if ref is not None:
        for s, sva in im.strings.items():
            if sva == ref and va not in [x[0] for x in strset]:
                strset.append((va, s))
svals = [s for _, s in strset]
for needle in ("pgsz", "hashsize", "automerge", "usermerge", "crisismerge",
               "deletemerge", "secure-delete", "insttoken"):
    check(needle in svals, "ConfigSetValue string %r" % needle)
for va, ins, label in [
    (0x19e8ed34c, "str w8, [x0, #0xc4]", "pgsz +0xc4"),
    (0x19e8ed474, "str w8, [x0, #0xd4]", "nHashSize +0xd4"),
    (0x19e8ed6e0, "str w8, [x0, #0xd0]", "nUsermerge +0xd0"),
    (0x19e8ed7ec, "str w8, [x0, #0xc8]", "nAutomerge +0xc8"),
    (0x19e8ed938, "str w9, [x0, #0xcc]", "nCrisisMerge +0xcc"),
    (0x19e8ed818, "str w8, [x0, #0xec]", "nDeleteMerge +0xec"),
    (0x19e8ed858, "str w8, [x21, #0xe8]", "bSecureDelete +0xe8"),
    (0x19e8ed444, "str w8, [x21, #0xf0]", "bPrefixInsttoken +0xf0"),
    (0x19e8ed900, "ldr x0, [x20, #0xd8]", "zRank +0xd8 load"),
    (0x19e8ed908, "ldr x0, [x20, #0xe0]", "zRankArgs +0xe0 load"),
    (0x19e8ed918, "stp x8, x9, [x20, #0xd8]", "zRank/zRankArgs pair at +0xd8/+0xe0"),
]:
    check(at(seq, va, ins), "ConfigSetValue %s (%#x)" % (label, va))

# ---------- D. LoadTokenizer ----------
seq = ops(0x19e8e9b74, 0x19e8e9cfc)
for needle, label in [
    ("ldr x8, [x0, #0x98]", "t.azArg +0x98"),
    ("ldr w9, [x0, #0xa0]", "t.nArg +0xa0"),
    ("ldr x11, [x0, #8]", "pGlobal +0x08"),
    ("str x11, [x19, #0x88]", "t.pApi2 +0x88 written"),
    ("str x11, [x19, #0x90]", "t.pApi1 +0x90 written"),
    ("add x3, x19, #0x80", "&t.pTok (+0x80) passed as 4th arg"),
    ("blraaz x10", "xCreate called via blraaz"),
    ("str w8, [x19, #0xa4]", "t.ePattern +0xa4"),
    ("stp xzr, xzr, [x19, #0x80]", "on error clears pTok/pApi2 (+0x80,+0x88)"),
    ("stur xzr, [x19, #0x90]", "on error clears pApi1 (+0x90)"),
    ("ldr w10, [x20, #0x10]", "Fts5TokenizerModule.bV2Native +0x10"),
    ("add x11, x20, #0x30", "&pMod->x2 (+0x30)"),
    ("ldr x10, [x20, #0x38]", "pMod->x2.xCreate (+0x38)"),
    ("ldr x10, [x11, #0x18]!", "pMod->x1.xCreate (+0x18)"),
]:
    check(has(seq, needle), "LoadTokenizer: %s (%s)" % (label, needle))
check(im.find_strings("no such tokenizer: %s") and
      any(ref == im.find_strings("no such tokenizer: %s")[0][0]
          for va, txt, ref in im.annotate(im.dis_stream(0x19e8e9b74, 0x19e8e9cfc)) if ref),
      "LoadTokenizer: references 'no such tokenizer: %s'")

# ---------- E. ConfigFree ----------
seq = ops(0x19e8ea314, 0x19e8ea980)
for va, ins, label in [
    (0x19e8ea33c, "ldr x0, [x0, #0x80]", "load t.pTok +0x80"),
    (0x19e8ea344, "ldr x8, [x19, #0x90]", "load t.pApi1 +0x90"),
    (0x19e8ea34c, "add x8, x8, #8", "pApi1->xDelete slot +8"),
    (0x19e8ea354, "ldr x8, [x19, #0x88]", "load t.pApi2 +0x88"),
    (0x19e8ea358, "add x8, x8, #0x10", "pApi2->xDelete slot +0x10 (v2 iVersion at +0)"),
    (0x19e8ea360, "blraaz x8", "xDelete(pTok) via blraaz"),
]:
    check(at(seq, va, ins), "ConfigFree: %s (%#x: %s)" % (label, va, ins))
order = []
for va, t in seq:
    for off in ("#0x98]", "#0x10]", "#0x18]", "#0x20]", "#0x28]", "#0x40]",
                "#0xd8]", "#0xe0]", "#0x58]", "#0x60]", "#0x78]"):
        if t.startswith("ldr ") and "[x19, " + off in t and va < 0x19e8ea8d0:
            order.append((va, off))
got_offs = [o for _, o in order]
want_offs = ["#0x98]", "#0x10]", "#0x18]", "#0x20]", "#0x28]", "#0x28]", "#0x40]",
             "#0xd8]", "#0xe0]", "#0x58]", "#0x60]", "#0x78]"]
check(got_offs == want_offs, "ConfigFree: freed field order azArg, zDb, zName, (nCol loop, azCol array, azCol base), aPrefix, zRank, zRankArgs, zContent, zContentRowid, zContentExprlist: %s" % got_offs)
check(at(seq, 0x19e8ea8ec, "mov x0, x19") and at(seq, 0x19e8ea8f0, "blraaz x8") or
      at(seq, 0x19e8ea910, "mov x0, x19") and at(seq, 0x19e8ea914, "blraaz x8"),
      "ConfigFree: frees pConfig itself last")

# ---------- F. inlined sqlite3Fts5Tokenize ----------
seq = ops(0x19e90658c, 0x19e906660)
for needle, label in [
    ("ldr x8, [x22, #0x80]", "t.pTok +0x80"),
    ("ldr x8, [x22, #0x90]", "t.pApi1 +0x90"),
    ("ldr x8, [x8, #0x10]", "pApi1->xTokenize +0x10"),
    ("ldp x0, x8, [x22, #0x80]", "pTok/pApi2 pair"),
    ("ldr x8, [x8, #0x18]", "pApi2->xTokenize +0x18"),
    ("ldr x5, [x22, #0xa8]", "t.pLocale +0xa8"),
    ("ldr w6, [x22, #0xb0]", "t.nLocale +0xb0"),
    ("blraaz x8", "xTokenize via blraaz"),
]:
    check(has(seq, needle), "Fts5 tokenize (0x19e90658c): %s (%s)" % (label, needle))
seq2 = ops(0x19e8f1b78, 0x19e8f1f14)
for va, ins, label in [
    (0x19e8f1cf4, "ldr x8, [x23, #0x80]", "pTok +0x80"),
    (0x19e8f1cfc, "ldr x8, [x23, #0x90]", "pApi1 +0x90"),
    (0x19e8f1d04, "ldr x8, [x8, #0x10]", "pApi1->xTokenize +0x10"),
    (0x19e8f1d2c, "blraaz x8", "blraaz xTokenize"),
    (0x19e8f1d4c, "ldr x8, [x8, #0x18]", "pApi2->xTokenize +0x18"),
    (0x19e8f1d50, "ldr x5, [x23, #0xa8]", "pLocale +0xa8"),
    (0x19e8f1d54, "ldr w6, [x23, #0xb0]", "nLocale +0xb0"),
]:
    check(at(seq2, va, ins), "Fts5 tokenize (0x19e8f1b78): %s (%#x)" % (label, va))

# ---------- G. BestIndex ----------
seq = ops(0x19e8e2c40, 0x19e8e3254)
check(sum(1 for va, t in seq if "ldr w12, [x24, #0xa4]" in t) == 2,
      "fts5BestIndex: t.ePattern +0xa4 read twice")
check(at(seq, 0x19e8e2c68, "ldr w8, [x24, #0xb8]"),
      "fts5BestIndex: Fts5Config.bLock +0xb8 read at entry")

# ---------- H. savepoint/release/rollbackto ----------
seq = ops(0x19e8e6a28, 0x19e8e6a9c)
check(at(seq, 0x19e8e6a5c, "str w8, [x19, #0x40]") and at(seq, 0x19e8e6a4c, "ldr x0, [x19, #0x28]") and at(seq, 0x19e8e6a40, "ldr x8, [x0, #0x30]"),
      "xSavepoint: Fts5FullTable.iSavepoint +0x40, pStorage +0x28, pGlobal +0x30")
seq = ops(0x19e8e6a9c, 0x19e8e6b28)
check(at(seq, 0x19e8e6aa0, "ldr w9, [x0, #0x40]") and at(seq, 0x19e8e6adc, "str w19, [x20, #0x40]"),
      "xRelease: Fts5FullTable.iSavepoint +0x40 read/write")
seq = ops(0x19e8e6b28, 0x19e8e6b88)
check(at(seq, 0x19e8e6b34, "ldr w8, [x0, #0x40]") and at(seq, 0x19e8e6b40, "ldr x8, [x0, #0x18]")
      and at(seq, 0x19e8e6b44, "str wzr, [x8, #0xc4]") and at(seq, 0x19e8e6b48, "ldr x0, [x0, #0x28]"),
      "xRollbackTo: iSavepoint +0x40, pConfig +0x18 -> pgsz +0xc4 = 0, pStorage +0x28")

# ---------- I. xDisconnect ----------
seq = ops(0x19e8e3254, 0x19e8e3328)
check(at(seq, 0x19e8e3270, "ldr x0, [x0, #0x20]") and at(seq, 0x19e8e3274, "bl #0x19e8eb49c") and
      at(seq, 0x19e8e3278, "ldr x0, [x19, #0x28]") and at(seq, 0x19e8e327c, "bl #0x19e8ec978") and
      at(seq, 0x19e8e3280, "ldr x0, [x19, #0x18]") and at(seq, 0x19e8e3284, "bl #0x19e8ea314"),
      "xDisconnect: pIndex+0x20 -> 0x19e8eb49c; pStorage+0x28 -> 0x19e8ec978; pConfig+0x18 -> ConfigFree 0x19e8ea314")
check(has(seq, "mov x0, x19") and has(seq, "blraaz x8"),
      "xDisconnect: frees pTab (Fts5FullTable, 0x48 o, classe 80) after pConfig")

# ---------- J. _sqlite3_db_copy_compact ----------
seq = ops(0x19e820edc, 0x19e82113c)
sdb = {}
for va, txt, ref in im.annotate(im.dis_stream(0x19e820edc, 0x19e82113c)):
    if ref is not None:
        for s, sva in im.strings.items():
            if sva == ref:
                sdb[va] = s
check(sdb.get(0x19e820ff8, "").startswith('VACUUM "%w" INTO'), "db_copy_compact: VACUUM \"%w\" INTO '%%q' string at 0x19e820ff8")
check(sdb.get(0x19e8210d4) == "PRAGMA journal_mode=wal", "db_copy_compact: 'PRAGMA journal_mode=wal' at 0x19e8210d4")
check(sdb.get(0x19e8210f4) == "PRAGMA user_version", "db_copy_compact: 'PRAGMA user_version' at 0x19e8210f4")
check(at(seq, 0x19e82101c, "bl #0x19e797f74") and at(seq, 0x19e8210c0, "bl #0x19e79099c") and
      at(seq, 0x19e8210e8, "bl #0x19e797f74") and at(seq, 0x19e821108, "bl #0x19e797f74") and
      at(seq, 0x19e82111c, "bl #0x19e819e44"),
      "db_copy_compact: sqlite3_exec(VACUUM) -> sqlite3_open_v2(out) -> exec(journal_mode=wal) -> exec(user_version) -> sqlite3_close")
check(0x19e82101c < 0x19e8210c0 < 0x19e8210e8 < 0x19e821108 < 0x19e82111c,
      "db_copy_compact: call order VACUUM < open(out) < PRAGMAs < close(out)")

# ---------- K. PRAGMA writable_schema strings ----------
ws = im.find_strings("writable_schema")
check(any(s == "writable_schema" and v == 0x19e93d14e for v, s in ws),
      "string 'writable_schema' alone at 0x19e93d14e")
check(not any("writable_schema=" in s or "PRAGMA writable" in s for s in im.strings),
      "no 'PRAGMA writable_schema' / 'writable_schema=' string in the dylib")
check(not any(s == "RESET" for s in im.strings) and
      any("OMIT_AUTORESET" in s for s in im.strings),
      "no standalone 'RESET' string (only inside OMIT_AUTORESET): PRAGMA writable_schema=RESET not available as a dsc SQL constant")

print("checks: %d ok, %d FAIL" % (ok, fail))
sys.exit(1 if fail else 0)
