#!/usr/bin/env python3
"""check_27_3.py - static checks for the public CVE-2026-145459 reproduction
against the iOS 27.3 libsqlite3.dylib (sha256 9e269802...).

Checks (all static; no device, no execution of Apple code):
  A. The 17ca6256 (1 Dec 2026) fix "nTail<0 ||" is ABSENT from
     fts5MergePrefixLists (0x19e90345c..0x19e904204): at 0x19e903e30 the code
     computes nTail = nPoslist - iOff (w25), then adds it to tmp.n (w26) and
     compares tmp.n+nTail with nTmp-8 (w20-8) with NO sign test of w25.
  B. Mem release path in 27.3: vdbeMemClearExternAndSetNull
     (0x19e845974..0x19e845a64) loads xDel=[x19+0x30], tests byte [x19+0x38],
     and on the 0-byte path calls x0=[x19+8] (Mem.z) via `blraaz x8`
     (key IA, modifier 0 = paci0), at 0x19e845a48 (return 0x19e845a4c).
  C. The portable signed slots of agents/universe2 (auth=1, IA, addrDiv=0)
     include C (0x18f3b81c8), A _Launch (0x187e00ca8) and R (0x1d5351ecc),
     and exclude dlopen/execve/open/write.
  D. Optional: source diff 3.54.0 vs 3.55.0 for the nTail check (if the
     amalgamations are in /tmp/nb-sq).

Run:  /tmp/nb-ios-venv/bin/python tools/check_27_3.py
      LIBSQLITE=/tmp/nb/ios/libsqlite3.dylib (default)
"""
import hashlib
import os
import re
import sys

import lief
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

LIB = os.environ.get("LIBSQLITE", "/tmp/nb/ios/libsqlite3.dylib")
EXPECT_SHA = "9e269802171110a4d554559400ee7df90cd1ad849618186e6a157e88b2d4123e"
REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
UNIV = os.path.join(REPO, "agents", "universe2", "out", "auth_div0.tsv")

RESULTS = []


def check(name, ok, detail=""):
    RESULTS.append((name, ok, detail))
    print(("ok   " if ok else "FAIL ") + name + ((" - " + detail) if detail else ""))


class Lib:
    def __init__(self, path):
        self.data = open(path, "rb").read()
        img = lief.parse(path)
        self.segs = [(s.virtual_address, s.virtual_address + s.virtual_size, s.file_offset)
                     for s in img.segments]
        self.md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)

    def read(self, va, n):
        for a, b, off in self.segs:
            if a <= va < b:
                fo = off + (va - a)
                return self.data[fo:fo + n]
        raise ValueError("VA hors segments: %#x" % va)

    def dis(self, va, n):
        out = []
        for i in self.md.disasm(self.read(va, n), va):
            out.append((i.address, i.mnemonic, i.op_str))
        return out

    def at(self, va):
        d = self.dis(va, 4)
        return d[0] if d else None


def norm_op(s):
    return s.replace("#", "").replace(" ", "")


def main():
    if not os.path.isfile(LIB):
        print("libsqlite3 introuvable:", LIB)
        return 2
    sha = hashlib.sha256(open(LIB, "rb").read()).hexdigest()
    check("A0 libsqlite3 27.3 sha256", sha == EXPECT_SHA, sha)
    lib = Lib(LIB)

    # ---- A. fts5MergePrefixLists: 17ca6256 absent -------------------------
    # Function range established in this work (head 0x19e90345c pacibsp,
    # end before 0x19e904204; FTS5_CORRUPT sites at 0x19e90402c / 0x19e9041dc).
    head = lib.at(0x19e90345c)
    check("A1 fts5MergePrefixLists head 0x19e90345c = pacibsp",
          head is not None and head[1] == "pacibsp", str(head))

    start = 0x19e903e28
    exp = [
        (0x19e903e28, "ldr", "w8, [x22, #0x18]"),
        (0x19e903e2c, "ldr", "w9, [x22, #0x28]"),
        (0x19e903e30, "sub", "w25, w8, w9"),
        (0x19e903e34, "add", "w8, w26, w25"),
        (0x19e903e38, "sub", "w9, w20, #8"),
        (0x19e903e3c, "cmp", "w8, w9"),
        (0x19e903e40, "b.gt", "#0x19e9041d0"),
    ]
    got = lib.dis(start, 0x1c)[:len(exp)]
    ok = True
    for (ea, em, eo), (ga, gm, go) in zip(exp, got):
        if ea != ga or em != gm or norm_op(eo) != norm_op(go):
            ok = False
            print("   attendu %#x %s %s / vu %#x %s %s" % (ea, em, eo, ga, gm, go))
    check("A2 sequence nTail/tmp.n/nTmp-8 sans test de signe (0x19e903e28..0x19e903e40)", ok)

    # No sign test of w25 (nTail) between the sub and the add/cmp (the later
    # `cmp w25, #1` at 0x19e903eb0 is the legitimate `if( nTail>0 )` append).
    win = lib.dis(0x19e903e28, 0x19e903e44 - 0x19e903e28)
    sign_tests = [(a, m, o) for (a, m, o) in win
                  if ("w25" in o and m in ("tbnz", "tbz", "cmp", "ccmp", "cmn"))
                  or (m in ("tbnz", "tbz") and o.startswith("w25,"))]
    check("A3 aucun test de signe de w25 (nTail) entre 0x19e903e28 et 0x19e903e44",
          len(sign_tests) == 0, str(sign_tests[:3]))

    # Corrupt site reached by b.gt: mov w8,#0x10b (267 = FTS5 corrupt)
    c1 = lib.at(0x19e9041d0)
    c2 = lib.at(0x19e9041dc)
    check("A4 cible 0x19e9041d0 = site de corruption FTS5 (mov w8,#0x10b a 0x19e9041dc)",
          c1 is not None and c1[1] == "ldr" and "w8, [x28, #0x3c]" in c1[2]
          and c2 is not None and c2[1] == "mov" and c2[2].replace(" ", "") == "w8,#0x10b",
          "0x19e9041d0: %s %s ; 0x19e9041dc: %s %s" % (c1[1:] + c2[1:]))

    # memcpy sites of the *other* FTS5 bug (CVE-2026-154740) for the record
    whole = lib.dis(0x19e90345c, 0x19e904204 - 0x19e90345c)
    vals = {a: (m, o) for (a, m, o) in whole}
    check("A5 note: bl 0x1a00cf690 (memcpy) present a 0x19e90390c/0x19e903ea8/0x19e903ed0",
          all(a in vals and vals[a][0] == "bl" and "0x1a00cf690" in vals[a][1]
              for a in (0x19e90390c, 0x19e903ea8, 0x19e903ed0)))

    # ---- B. Mem release: vdbeMemClearExternAndSetNull ---------------------
    b_head = lib.at(0x19e845974)
    check("B0 vdbeMemClearExternAndSetNull 0x19e845974 = pacibsp",
          b_head is not None and b_head[1] == "pacibsp", str(b_head))
    i998 = lib.at(0x19e845998)
    ia14 = lib.at(0x19e845a14)
    ia18 = lib.at(0x19e845a18)
    ia1c = lib.at(0x19e845a1c)
    ia44 = lib.at(0x19e845a44)
    ia48 = lib.at(0x19e845a48)
    okB = (
        i998 is not None and i998[1] == "tbnz" and norm_op(i998[2]) == norm_op("w8, #0xc, #0x19e845a14")
        and ia14 is not None and ia14[1] == "ldrb" and norm_op(ia14[2]) == norm_op("w9, [x19, #0x38]")
        and ia18 is not None and ia18[1] == "ldr" and norm_op(ia18[2]) == norm_op("x8, [x19, #0x30]")
        and ia1c is not None and ia1c[1] == "cbz" and norm_op(ia1c[2]) == norm_op("w9, #0x19e845a44")
        and ia44 is not None and ia44[1] == "ldr" and norm_op(ia44[2]) == norm_op("x0, [x19, #8]")
        and ia48 is not None and ia48[1] == "blraaz" and ia48[2].strip() == "x8"
    )
    check("B1 MEM_Dyn (bit 0xc) -> xDel=[x19+0x30], byte [x19+0x38]=0 -> x0=[x19+8], blraaz x8 @0x19e845a48", okB,
          "998=%s a14=%s a18=%s a1c=%s a44=%s a48=%s" % (i998, ia14, ia18, ia1c, ia44, ia48))
    ret = lib.at(0x19e845a4c)
    check("B2 retour apres blraaz = 0x19e845a4c (27.2.1: 0x19e4b9a50, offset 0xb5a50 vs 0xb5a4c)",
          ret is not None and ret[1] == "mov", str(ret))
    # the non-zero byte [x19+0x38] branch: address-diversified call via [xDel+0x10]
    ia20 = lib.at(0x19e845a20)
    ia28 = lib.at(0x19e845a28)
    ia30 = lib.at(0x19e845a30)
    check("B3 branche byte!=0: ldr x10,[x9,#0x10]! ; blraa x10,x9 (disp. adresse) @0x19e845a30",
          ia20 is not None and ia28 is not None and ia30 is not None
          and norm_op(ia28[2]) == norm_op("x10, [x9, #0x10]!") and ia30[1] == "blraa"
          and norm_op(ia30[2]) == norm_op("x10, x9"),
          "a28=%s a30=%s" % (ia28, ia30))

    # ---- C. universe2 portable slots --------------------------------------
    if os.path.isfile(UNIV):
        rows = [l.rstrip("\n").split("\t") for l in open(UNIV, encoding="utf-8") if l.strip()]
        hdr, rows = rows[0], rows[1:]
        targets = {}
        for r in rows:
            if len(r) >= 6:
                targets.setdefault(r[3], []).append((r[0], r[5]))
        check("C1 universe2 auth_div0.tsv: 5440 slots", len(rows) == 5440, str(len(rows)))
        for name, tgt in (("C (IOKit)", "0x18f3b81c8"), ("A _Launch", "0x187e00ca8"),
                          ("R _ccrng", "0x1d5351ecc")):
            check("C2 slot portable paci0 pour %s = %s" % (name, tgt),
                  tgt in targets, str(targets.get(tgt, [])[:2]))
        bad = [t for t in targets if re.search(
            r"(^|_)(dlopen|execve|posix_spawn|popen|mprotect|mmap|open|write)$", t)]
        check("C3 aucun dlopen/execve/open/write/dlopen dans les cibles portables", len(bad) == 0,
              str(bad[:5]))
    else:
        print("note: %s absent (verif C sautee)" % UNIV)

    # ---- D. source diff 3.54.0 vs 3.55.0 (optionnel) ----------------------
    a354 = "/tmp/nb-sq/sqlite-amalgamation-3540000/sqlite3.c"
    a355 = "/tmp/nb-sq/sqlite-amalgamation-3550000/sqlite3.c"
    if os.path.isfile(a354) and os.path.isfile(a355):
        s354 = open(a354, encoding="utf-8", errors="ignore").read()
        s355 = open(a355, encoding="utf-8", errors="ignore").read()
        check("D1 source 3.54.0: check sans nTail<0",
              "if( tmp.n+nTail>nTmp-FTS5_DATA_ZERO_PADDING ){" in s354)
        check("D2 source 3.55.0: check avec nTail<0 (fix 17ca6256)",
              "if( nTail<0 || tmp.n+nTail>nTmp-FTS5_DATA_ZERO_PADDING ){" in s355)
    else:
        print("note: amalgames 3.54/3.55 absents (verif D sautee)")

    nfail = sum(1 for _, ok, _ in RESULTS if not ok)
    print("----")
    print("checks: %d ok, %d FAIL" % (len(RESULTS) - nfail, nfail))
    return 0 if nfail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
