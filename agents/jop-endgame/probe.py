#!/usr/bin/env python3
"""Static probes for jop-endgame on iOS 27.3 libsqlite3.dylib (arm64e)."""
import struct, sys
import lief
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

PATH = "/tmp/nb-ios-sqlite/out/libsqlite3.dylib"
data = open(PATH, "rb").read()
img = lief.MachO.parse(PATH)[0]
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
md.skipdata = True

secs = []
for s in img.sections:
    if s.size:
        secs.append((s.virtual_address, s.virtual_address + s.size, s.offset, s.segment_name, s.name))

def va2off(va):
    for a, b, o, seg, nm in secs:
        if a <= va < b:
            return o + (va - a)
    return None

def read(va, n):
    o = va2off(va)
    return data[o:o + n] if o is not None else b""

text = [s for s in img.sections if s.name == "__text" and s.segment_name == "__TEXT"][0]
tva, tsz, toff = text.virtual_address, text.size, text.offset

print("== 1. imports / symbols of interest")
imp = sorted(set(str(getattr(s,"name",s)) for s in img.imported_symbols))
print("total imported symbols:", len(imp))
keys = ("exec", "system", "popen", "spawn", "mprotect", "mmap", "pthread", "dlopen", "dlsym", "fork", "posix", "ptrace", "syscall", "thread_create", "longjmp", "setjmp", "vm_")
for s in imp:
    n = s.lower()
    if any(k in n for k in keys):
        print("  IMP", s)
exps = sorted(list(img.exported_functions), key=lambda f: f.address)
print("total exported functions:", len(exps))
for f in exps:
    n = f.name.lower()
    if any(k in n for k in ("free", "malloc", "random", "vfs", "open", "exec", "randomness")):
        print("  EXP 0x%x %s" % (f.address, f.name))

print("\n== 2. SVC in __text (raw sweep on 4-byte aligned words)")
svc = []
for off in range(toff, toff + tsz - 3, 4):
    w = struct.unpack_from("<I", data, off)[0]
    if (w & 0xFFE0001F) == 0xD4000001:
        svc.append(tva + (off - toff))
print("svc count:", len(svc), ["0x%x" % a for a in svc[:10]])

print("\n== 3. BR instructions in __text")
brs = []
for ins in md.disasm(data[toff:toff + tsz], tva):
    if ins.mnemonic in ("br",):
        brs.append((ins.address, ins.op_str))
print("br count:", len(brs))
for a, op in brs[:60]:
    o = va2off(a)
    ctx = list(md.disasm(data[max(0, o - 28):o], a - 28))
    ctxs = " ; ".join("%s %s" % (i.mnemonic, i.op_str) for i in ctx[-6:])
    print("  0x%x br %s   <- %s" % (a, op, ctxs))

print("\n== 4. key addresses")
def dis(va, n=30):
    o = va2off(va)
    print("--- disasm @0x%x" % va)
    for i in md.disasm(data[o:o + 4 * n], va):
        print("  0x%x: %-8s %s" % (i.address, i.mnemonic, i.op_str))
for va in (0x19e792424, 0x19e913078, 0x19e803e18, 0x19e8e67bc, 0x19e8bb180):
    try:
        dis(va, 22)
    except Exception as e:
        print("err", hex(va), e)

print("\n== 5. slots check (file bytes at VA)")
for va in (0x1edec2210, 0x1edec2218, 0x1edec2220, 0x1e4154af8, 0x1edec1bc0, 0x1edec1bc4):
    o = va2off(va)
    print("  VA 0x%x off=%s bytes=%s" % (va, hex(o) if o is not None else None, read(va, 8).hex() if o is not None else None))
