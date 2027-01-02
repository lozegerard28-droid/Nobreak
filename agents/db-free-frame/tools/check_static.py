#!/usr/bin/env python3
"""check_static.py - static checks of Mem.db dereferences on Apple 27.3
(libsqlite3.dylib sha256 9e269802..., identical 27.3.1; arm64e, base
0x19e790000).  Complements agents/dbaddr-273 (which established the 3 read
sites) with the exact instruction pattern of each branch used by the
db-free-frame sub-agent:

  sqlite3VdbeMemSetStr (0x19e793110)
    0x19e793134  ldr   x22, [x19, #0x18]   ; db = pMem->db
    0x19e793138  cbz   x22, #0x19e7931b8   ; db==NULL -> use constant limit
    0x19e79313c  ldrsw x24, [x22, #0x88]   ; READ db->aLimit[LENGTH]
    0x19e793164  cmp   x21, x24
    0x19e793168  b.le  #0x19e7931f8        ; nByte<=limit -> store, no pParse
    0x19e7931b8  mov   w24, #0xfffd        ; db==NULL: 0x7ffffffd, no deref
    0x19e7931bc  movk  w24, #0x7fff, lsl #16
  TOOBIG branch (nByte > limit, sqlite3ErrorToParser inlined)
    0x19e793428  ldr   x8, [x19, #0x18]    ; pMem->db again
    0x19e79342c  cbz   x8, #0x19e793460    ; db==0 -> return 18, no pParse
    0x19e793430  ldr   x8, [x8, #0x158]    ; READ db->pParse
    0x19e793438  cbz   x8, #0x19e7934b4    ; pParse==0 -> return 18 (no write)
    0x19e79343c  str   w0, [x8, #0x18]     ; WRITE pParse->rc = 18
    0x19e793448  str   w9, [x8, #0x34]     ; WRITE pParse->nErr++
  releaseMemArray (inlined in sqlite3VdbeClearObject, 0x19e806648)
    0x19e80678c  ldr   x21, [x19, #0x80]   ; p->aVar
    0x19e806790  cbz   x21, #0x19e806820   ; aVar==NULL -> skip
    0x19e806794  ldr   w8, [x19, #0x20]    ; p->nVar
    0x19e806798  cbz   w8, #0x19e806820    ; N==0 -> skip (no db read)
    0x19e8067a4  ldr   x22, [x21, #0x18]   ; db = aVar[0].db
    0x19e8067a8  ldr   x8, [x22, #0x338]   ; READ db->pnBytesFreed
    0x19e8067ac  cbnz  x8, #0x19e8067c4    ; !=0 -> szMalloc-only loop
    0x19e8067b8  add   x21, x21, #0x40     ; Mem stride 64 (Apple)
    0x19e8067c4  ldr   w8, [x21, #0x20]    ; p->szMalloc
    0x19e8067c8  cbz   w8, #0x19e8067b8    ; szMalloc==0 -> no db use
    0x19e8067cc  ldr   x1, [x21, #0x28]    ; p->zMalloc (free needs db only
                                           ; when szMalloc!=0)
Exit 0 if every instruction matches and the sha256 is the 27.3 one.
"""
import hashlib
import sys

PATH = "/tmp/nb/ios/libsqlite3.dylib"
SHA = "9e269802171110a4d554559400ee7df90cd1ad849618186e6a157e88b2d4123e"
fails = 0


def ok(cond, msg):
    global fails
    print(("ok   " + msg) if cond else ("FAIL " + msg))
    if not cond:
        fails += 1


def main():
    import capstone
    import lief
    blob = open(PATH, "rb").read()
    ok(hashlib.sha256(blob).hexdigest() == SHA,
       "27.3 libsqlite3 sha256 9e269802... (identique 27.3.1)")
    b = lief.MachO.parse(PATH).at(0)
    code = b.get_section("__text")
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    md.skipdata = True
    ins = {}
    for x in md.disasm(bytes(code.content), code.virtual_address):
        ins[x.address] = (x.mnemonic, x.op_str)

    def at(addr, exp):
        got = ins.get(addr)
        s = ("%s %s" % got).strip() if got else "(none)"
        ok(got is not None and s == exp, "%#x : %s" % (addr, exp))

    # sqlite3VdbeMemSetStr
    at(0x19e793134, "ldr x22, [x19, #0x18]")
    at(0x19e793138, "cbz x22, #0x19e7931b8")
    at(0x19e79313c, "ldrsw x24, [x22, #0x88]")
    at(0x19e793164, "cmp x21, x24")
    at(0x19e793168, "b.le #0x19e7931f8")
    at(0x19e7931b8, "mov w24, #0xfffd")
    at(0x19e7931bc, "movk w24, #0x7fff, lsl #16")
    # TOOBIG -> sqlite3ErrorToParser inlined
    at(0x19e793428, "ldr x8, [x19, #0x18]")
    at(0x19e79342c, "cbz x8, #0x19e793460")
    at(0x19e793430, "ldr x8, [x8, #0x158]")
    at(0x19e793438, "cbz x8, #0x19e7934b4")
    at(0x19e79343c, "str w0, [x8, #0x18]")
    at(0x19e793448, "str w9, [x8, #0x34]")
    # releaseMemArray inlined in sqlite3VdbeClearObject
    at(0x19e80678c, "ldr x21, [x19, #0x80]")
    at(0x19e806790, "cbz x21, #0x19e806820")
    at(0x19e806794, "ldr w8, [x19, #0x20]")
    at(0x19e806798, "cbz w8, #0x19e806820")
    at(0x19e8067a4, "ldr x22, [x21, #0x18]")
    at(0x19e8067a8, "ldr x8, [x22, #0x338]")
    at(0x19e8067ac, "cbnz x8, #0x19e8067c4")
    at(0x19e8067b8, "add x21, x21, #0x40")
    at(0x19e8067c4, "ldr w8, [x21, #0x20]")
    at(0x19e8067c8, "cbz w8, #0x19e8067b8")
    at(0x19e8067cc, "ldr x1, [x21, #0x28]")
    print()
    if fails:
        print("== %d FAIL" % fails)
        return 1
    print("== STATIC ALL OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
