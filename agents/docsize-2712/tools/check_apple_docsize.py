#!/usr/bin/env python3
"""check_apple_docsize.py - static check of SQLite bug 251a6ce62e (FTS5 docsize
truncated-varint over-read, fix 7386ba0af6949 / git 624cd843d5, 2026-12-27) in the
iOS 27.3 libsqlite3.dylib (sha256 9e269802...).  Static only, no device.

Path followed without symbols:
  1. the SQL template "SELECT sz%s FROM %Q.'%q_docsize' WHERE id=?" in __cstring
  2. its pointer in the azStmt[] table (__DATA_CONST.__const, chained-fixup words
     arm64e: low 43 bits = target - 0x180000000; entry 9 = FTS5_STMT_LOOKUP_DOCSIZE)
  3. xrefs of the table -> fts5StorageGetStmt (0x19e8ecaa8)
  4. bl callers -> the one that calls fts5StorageGetStmt with w1=#9 and then
     _sqlite3_step / _sqlite3_column_blob / _sqlite3_column_bytes / _sqlite3_reset
     -> sqlite3Fts5StorageDocsize (0x19e9090d8, with fts5StorageDecodeSizeArray inlined)
  5. read the inlined decode loop and look for the fix check
     "if( nBlob>0 && (aBlob[nBlob-1] & 0x80) ) return 1;" (load of aBlob[nBlob-1]
     with a sign/bit-7 test before the loop).

Run: LIBSQLITE=/tmp/nb/ios/libsqlite3.dylib /tmp/nb-ios-venv/bin/python check_apple_docsize.py
"""
import hashlib
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, os.path.join(REPO, "agents", "ios-sqlite", "tools"))
from disasm_libsqlite import Image  # noqa: E402

LIB = os.environ.get("LIBSQLITE", "/tmp/nb/ios/libsqlite3.dylib")
CACHE_BASE = 0x180000000
MASK43 = 0x7FFFFFFFFFF


def fmt(va, mn, op, img):
    extra = ""
    if mn == "bl":
        t = int(op[1:], 16)
        extra = "   ; " + img.exports.get(t, hex(t))
    return "  0x%x: %-9s %s%s" % (va, mn, op, extra)


def main():
    img = Image(LIB)
    sha = hashlib.sha256(open(LIB, "rb").read()).hexdigest()
    print("dylib:", LIB)
    print("sha256:", sha)
    for va, s in img.find_strings("2026-04-09"):
        if s.startswith("2026") or "fts5:" in s:
            print("source-id at 0x%x: %r" % (va, s[:90]))

    # 1. the docsize SQL template
    hits = img.find_strings("q_docsize' WHERE id=?")
    hits = [(va, s) for va, s in hits if s.startswith("SELECT sz")]
    assert len(hits) == 1, hits
    sva, sstr = hits[0]
    print("\n[1] LOOKUP_DOCSIZE template: 0x%x %r" % (sva, sstr))

    # 2. pointer table (chained-fixup words) : find slot whose target == sva
    want = sva - CACHE_BASE
    slot = None
    for s in img.macho.sections:
        if not s.size:
            continue
        raw = img.data[s.offset:s.offset + s.size]
        for i in range(0, len(raw) - 8 + 1, 8):
            v = struct.unpack_from("<Q", raw, i)[0]
            if (v & MASK43) == want:
                slot = s.virtual_address + i
                sec = s.segment_name + "." + s.name
                break
        if slot:
            break
    assert slot is not None, "azStmt slot not found"
    arr = slot - 9 * 8   # FTS5_STMT_LOOKUP_DOCSIZE == 9
    print("[2] azStmt[] slot 0x%x in %s -> array base 0x%x" % (slot, sec, arr))
    for i in range(12):
        v = struct.unpack("<Q", img.read(arr + 8 * i, 8))[0]
        tgt = CACHE_BASE + (v & MASK43)
        txt = img.read(tgt, 64).split(b"\0")[0].decode("latin1", "replace")
        print("      azStmt[%2d] 0x%x -> 0x%x %r" % (i, arr + 8 * i, tgt, txt[:56]))

    # 3. xrefs of the array -> fts5StorageGetStmt
    xr = img.xrefs(arr)
    assert xr, "no xref to azStmt"
    fs = img.func_start(xr[0][0])
    print("[3] fts5StorageGetStmt = 0x%x (xrefs: %d)" % (fs, len(xr)))

    # 4. callers with w1=#9 + column_blob/bytes
    exports = {name: va for va, name in img.exports.items()}
    need = ["_sqlite3_step", "_sqlite3_column_blob", "_sqlite3_column_bytes", "_sqlite3_reset"]
    cands = []
    for st, cva in img.callers(fs):
        ins = img.dis_func(st)
        calls = set()
        for va, mn, op in ins:
            if mn == "bl":
                calls.add(img.exports.get(int(op[1:], 16), ""))
        if not all(n in calls for n in need):
            continue
        # the call site whose preceding instruction sets w1 = #9
        w9 = False
        for idx, (va, mn, op) in enumerate(ins):
            if mn == "bl" and op == "#0x%x" % fs:
                for v2, m2, o2 in ins[max(0, idx - 6):idx]:
                    if m2 == "mov" and o2.replace(" ", "") == "w1,#9":
                        w9 = True
        if w9:
            cands.append(st)
    assert len(cands) == 1, [hex(x) for x in cands]
    fd = cands[0]
    print("[4] sqlite3Fts5StorageDocsize = 0x%x..0x%x (%d instructions)" %
          (fd, img.func_end(fd), len(img.dis_func(fd))))

    # 4b. confirm via the static Fts5ExtensionApi table sFts5Api (iVersion=4):
    #     entry [12] (xColumnSize) == fts5ApiColumnSize, whose caller of docsize is fd
    api_base = None
    for s in img.macho.sections:
        if not s.size or s.segment_name in ("__TEXT", "__LINKEDIT"):
            continue
        raw = img.data[s.offset:s.offset + s.size]
        for i in range(0, len(raw) - 8 + 1, 8):
            v = struct.unpack_from("<Q", raw, i)[0]
            if not v:
                continue
            tgt = CACHE_BASE + ((v & 0xffffffff) if (v >> 63) & 1 else (v & MASK43))
            if tgt == 0x19e906860:   # xColumnSize implementation found by caller scan
                b = s.virtual_address + i - 12 * 8
                if img.read(b, 8) == b"\x04\x00\x00\x00\x00\x00\x00\x00":
                    api_base = b
                break
        if api_base:
            break
    if api_base:
        ok = True
        for k in range(1, 23):
            w = struct.unpack("<Q", img.read(api_base + 8 * k, 8))[0]
            t = CACHE_BASE + ((w & 0xffffffff) if (w >> 63) & 1 else (w & MASK43))
            if t != 0x19e906860 and t not in img.starts:
                ok = False
        print("[4b] sFts5Api table 0x%x: iVersion=4, xColumnSize = 0x19e906860 (fts5ApiColumnSize,"
              " %d instructions) -> calls sqlite3Fts5StorageDocsize at 0x19e906a94 (%s)"
              % (api_base, len(img.dis_func(0x19e906860)), "all entries are function starts" if ok else "?)"))


    # 5. disassemble and look for the fix check
    ins = img.dis_func(fd)
    colbytes_va = None
    for va, mn, op in ins:
        if mn == "bl" and img.exports.get(int(op[1:], 16)) == "_sqlite3_column_bytes":
            colbytes_va = va
            break
    print("\n[5] %s" % (fmt(colbytes_va, "bl", "#0x%x" % int([op for v, m, op in ins if v == colbytes_va][0][1:], 16), img)))
    idx = [i for i, (v, m, o) in enumerate(ins) if v == colbytes_va][0]
    print("    window after _sqlite3_column_bytes (nBlob load -> loop head):")
    guard = 0
    loop_head = None
    for k in range(idx, min(len(ins), idx + 22)):
        va, mn, op = ins[k]
        print("    " + fmt(va, mn, op, img))
        if mn == "bl" and img.exports.get(int(op[1:], 16)) == "_sqlite3_column_bytes":
            continue
        # candidate fix: a byte load/test of aBlob[nBlob-1] -> needs a sub #1 or #-1 on nBlob and ldrsb/ldrb + tbz/tbnz
        if mn in ("sub", "subs") and ("#1" in op or "#0x1" in op):
            nxt = ins[k + 1] if k + 1 < len(ins) else ("", "", "")
            if nxt[1] in ("ldrsb", "ldrb", "ldr"):
                guard += 1
        if mn == "cmp" and loop_head is None and k > idx + 2:
            loop_head = va
    # internal calls inside the function (not exported): fts5StorageGetStmt and the
    # 64-bit varint slow path helper called by the inlined decoder
    internal = [(va, int(op[1:], 16)) for va, mn, op in ins
                if mn == "bl" and img.exports.get(int(op[1:], 16)) is None]
    print("\n    internal bl calls:", [(hex(a), hex(b), "func" if b in img.starts else "?") for a, b in internal])
    print("    guard check (aBlob[nBlob-1] & 0x80) before the loop: %s" %
          ("PRESENT" if guard else "ABSENT"))
    verdict = "ABSENT" if guard == 0 else "PRESENT"
    print("\nVERDICT: fix 7386ba0af6949 (docsize truncated-varint check) %s in iOS 27.3 libsqlite3" % verdict)
    return 0 if verdict == "ABSENT" else 1


if __name__ == "__main__":
    sys.exit(main())
