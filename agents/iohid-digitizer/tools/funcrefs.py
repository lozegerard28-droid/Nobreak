#!/usr/bin/env python3
"""funcrefs.py <macho> <va> <n_insns> — réfère les cibles ADRP+ADD/LDR (chaîne lisible ou qword)."""
import sys, struct
sys.path.insert(0, "/workspace/chats/1649b7e087be247c5252312a/Nobreak/agents/kernel-nday")
from kexttool import MachO
M64 = 0xFFFFFFFFFFFFFFFF
m = MachO(sys.argv[1]); va = int(sys.argv[2], 0); n = int(sys.argv[3])
b = m.read_va(va, n * 4)
W = struct.unpack('<%dI' % (len(b)//4), b[:len(b)//4*4])
def sx(v, bits): return v - (1 << bits) if v & (1 << (bits-1)) else v
def cstr(a):
    x = m.read_va(a, 120)
    if x is None: return None
    o = []
    for c in x:
        if 0x20 <= c < 0x7f: o.append(chr(c))
        elif c == 0: break
        else: return None
    s = "".join(o)
    return s if len(s) >= 3 else None
seen = {}
for i, w in enumerate(W):
    if (w & 0x9F000000) == 0x90000000:
        rd = w & 31
        imm = (((w >> 5) & 0x7FFFF) << 2) | ((w >> 29) & 3)
        page = (((va + i*4) & ~0xFFF) + (sx(imm, 21) << 12)) & M64
        for j in range(i+1, min(i+8, len(W))):
            v = W[j]
            p = None
            if (v & 0xFF800000) == 0x91000000 and ((v >> 5) & 31) == rd:
                p = (page + ((v >> 10) & 0xFFF)) & M64
            elif (v & 0xFFC00000) == 0xF9400000 and ((v >> 5) & 31) == rd:
                p = (page + ((v >> 10) & 0xFFF) * 8) & M64
            if p is not None and p not in seen:
                s = cstr(p)
                q = m.read_va(p, 8)
                qv = struct.unpack('<Q', q)[0] if q and len(q) == 8 else None
                seen[p] = (s, qv, va + i*4)
for p, (s, q, at) in sorted(seen.items()):
    print("%#x  (insn %#x)  %s  q=%s" % (p, at, ("STR %r" % s[:70]) if s else "data", ("%#x" % q) if q is not None else "?"))
