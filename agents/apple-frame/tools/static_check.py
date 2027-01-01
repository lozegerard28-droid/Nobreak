#!/usr/bin/env python3
"""static_check.py - static checks on the real iOS 27.3 libsqlite3.dylib
(sha256 9e269802...) for the apple-frame port.

Checks (capstone + LIEF, venv /tmp/nb-ios-venv):
  1. dylib sha256, version string "3.54.0", source-id date 2026-04-09
     ("...73aapl").
  2. sqlite3_bind_int64 (0x19e7e6448): calls vdbeUnbind (0x19e7e3854) BEFORE
     looking at the old Mem; then aVar = Vdbe+0x80, index << 6 (Mem 64),
     flags at Mem+0x14, sets u.i and MEM_Int=4.  No comparison with the old
     value.
  3. vdbeUnbind (0x19e7e3854): expmask = Vdbe+0x174; when the parameter bit
     is set it sets bit 0 (expired) of the u16 at Vdbe+0x10c via
     and #0xfffc / orr #1 / strh -- unconditionally, with no smimask and no
     old-value comparison (3.53-era behaviour; the 3.54.0 October release
     added smimask).
  4. Vdbe layout: ClearObject (0x19e806648) reads pProgram at +0x178 right
     after expmask +0x174 (no smimask field in Apple 27.3) and reads
     Mem.db +0x18 then db+0x338 in the releaseMemArray loop.
Exit 0 if all checks pass.  No iPhone test.
"""
import hashlib
import os
import sys

DYLIB = os.environ.get("NB_DYLIB", "/tmp/nb/ios/libsqlite3.dylib")
EXPECT_SHA = "9e269802171110a4d554559400ee7df90cd1ad849618186e6a157e88b2d4123e"
fails = 0


def ok(cond, msg):
    global fails
    print(("ok   " + msg) if cond else ("FAIL " + msg))
    if not cond:
        fails += 1


def main():
    try:
        import lief
        import capstone
    except Exception as e:
        print("FAIL imports:", e)
        return 1
    data = open(DYLIB, "rb").read()
    sha = hashlib.sha256(data).hexdigest()
    ok(sha == EXPECT_SHA, "sha256 libsqlite3.dylib = %s" % sha)
    ok(data.find(b"3.54.0") >= 0, "chaine version '3.54.0' presente")
    src = b"2026-04-09 12:25:13 8fa8248e303219400c646a885e36dfc52eae33d83f4412e3f369b2be5373aapl"
    ok(data.find(src) >= 0,
       "source id 2026-04-09 12:25:13 ...73aapl present (meme jour que 3.53.0, avant smimask)")

    b = lief.MachO.parse(DYLIB).at(0)
    syms = {s.name: s.value for s in b.exported_symbols}
    secs = {s.name: (s.virtual_address, s.offset, s.size) for s in b.sections}
    tv, to, ts = secs["__text"]
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)

    def dis(va, n):
        off = to + (va - tv)
        return [(i.address, i.mnemonic, i.op_str) for i in md.disasm(data[off:off + n * 4], va)]

    def find(ins, mnem, text):
        return [x for x in ins if x[1] == mnem and text in x[2]]

    bind = syms.get("_sqlite3_bind_int64")
    ok(bind == 0x19e7e6448, "sqlite3_bind_int64 exporte a %#x" % (bind or 0))

    ins = dis(bind, 120)
    texts = [(a, m, o) for (a, m, o) in ins]
    bl_unbind = [x for x in texts if x[1] == "bl" and "0x19e7e3854" in x[2]]
    ok(len(bl_unbind) == 1, "bind_int64 appelle vdbeUnbind 0x19e7e3854 (bl unique)")
    bl_addr = bl_unbind[0][0] if bl_unbind else 0
    before = [(a, m, o) for (a, m, o) in texts if a < bl_addr]
    loads_before = [x for x in before if x[1].startswith("ldr") and ("[x19]" in x[2] or "[x19," in x[2])]
    ok(len(loads_before) == 0,
       "aucune lecture de l'ancien Mem avant vdbeUnbind (pas de comparaison de valeur)")
    ok(any(m == "ldr" and o == "x8, [x19, #0x80]" for (a, m, o) in texts),
       "aVar = Vdbe+0x80 (ldr x8,[x19,#0x80])")
    ok(any(m == "add" and "lsl #6" in o for (a, m, o) in texts),
       "acces Mem index<<6 = 64 octets (add x0,x8,x21,lsl #6)")
    ok(any(m == "ldrh" and o == "w8, [x0, #0x14]" for (a, m, o) in texts),
       "Mem.flags a +0x14 (ldrh w8,[x0,#0x14])")
    ok(any(m == "str" and o == "x20, [x0]" for (a, m, o) in texts)
       and any(m == "mov" and o == "w8, #4" for (a, m, o) in texts)
       and any(m == "strh" and o == "w8, [x0, #0x14]" for (a, m, o) in texts),
       "ecriture u.i [x0] + flags MEM_Int=4 a [x0,#0x14]")

    # ---- vdbeUnbind ------------------------------------------------------
    un = dis(0x19e7e3854, 140)
    ut = [(a, m, o) for (a, m, o) in un]
    ok(any(m == "ldr" and o == "w9, [x19, #0x174]" for (a, m, o) in ut),
       "vdbeUnbind lit expmask a Vdbe+0x174")
    ok(any(m == "ldrh" and o == "w8, [x19, #0x10c]" for (a, m, o) in ut)
       and any(m == "and" and o == "w8, w8, #0xfffc" for (a, m, o) in ut)
       and any(m == "orr" and o == "w8, w8, #1" for (a, m, o) in ut)
       and any(m == "strh" and o == "w8, [x19, #0x10c]" for (a, m, o) in ut),
       "expire (bit 0 de Vdbe+0x10c) mis a 1 quand le bit expmask est pose")
    # between expmask load and the expire store: no load from the Mem (x20)
    try:
        i_exp = next(a for (a, m, o) in ut if m == "ldr" and o == "w9, [x19, #0x174]")
        i_set = next(a for (a, m, o) in ut if m == "strh" and o == "w8, [x19, #0x10c]")
        between = [(a, m, o) for (a, m, o) in ut if i_exp < a < i_set]
        memloads = [x for x in between if x[1].startswith("ldr") and "x20" in x[2]]
        ok(len(memloads) == 0,
           "aucune lecture de l'ancien Mem entre expmask et l'expiration (pas de smimask)")
    except StopIteration:
        ok(False, "sequence expmask -> expiration introuvable")
    # ---- ClearObject: pProgram +0x178 (pas de smimask), Mem.db +0x18 / db+0x338
    co = dis(0x19e806648, 120)
    ct = [(a, m, o) for (a, m, o) in co]
    ok(any(m == "ldr" and o == "x21, [x19, #0x178]" for (a, m, o) in ct),
       "ClearObject lit pProgram a Vdbe+0x178 (donc pas de smimask entre +0x174 et +0x178)")
    ok(any(m == "ldr" and o == "x8, [x22, #0x338]" for (a, m, o) in ct),
       "releaseMemArray lit db+0x338 (pnBytesFreed) apres Mem.db +0x18")
    # expmask clear/copy: le seul site d'ecriture de +0x174 hors copies
    # n'est pas necessaire ici (vdbeUnbind suffit au constat).

    print()
    if fails:
        print("== %d FAIL" % fails)
        return 1
    print("== ALL OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
