#!/usr/bin/env python3
"""findstrref_raw.py <macho> <va1> [va2 ...] — scan brut ADRP + ADD/LDR (sans désassemblage complet) vers ces VA."""
import sys, struct
sys.path.insert(0, "/workspace/chats/1649b7e087be247c5252312a/Nobreak/agents/kernel-nday")
from kexttool import MachO
M64 = 0xFFFFFFFFFFFFFFFF
m = MachO(sys.argv[1]); targets = [int(x, 0) for x in sys.argv[2:]]
sec = m.sec('__TEXT_EXEC', '__text') or m.sec('__TEXT', '__text')
_, _, addr, size, _ = sec
b = m.read_va(addr, size)
W = struct.unpack('<%dI' % (len(b)//4), b[:len(b)//4*4])
def sx(v, bits):
    return v - (1 << bits) if v & (1 << (bits-1)) else v
hits = []
for i, w in enumerate(W):
    if (w & 0x9F000000) == 0x90000000:
        rd = w & 31
        imm = (((w >> 5) & 0x7FFFF) << 2) | ((w >> 29) & 3)
        page = ((addr + i*4) & ~0xFFF) + (sx(imm, 21) << 12)
        page &= M64
        for j in range(i+1, min(i+9, len(W))):
            v = W[j]
            # ADD Xd, Rn, #imm12 (sh bit22)
            if (v & 0xFF800000) == 0x91000000:
                rn = (v >> 5) & 31; imm12 = (v >> 10) & 0xFFF; sh = (v >> 22) & 1
                if rn == rd:
                    p = (page + (imm12 << (12 if sh else 0))) & M64
                    for t in targets:
                        if t - 0x80 <= p < t + 0x40:
                            hits.append((addr + i*4, p, t))
            # LDR Xt, [Xn, #imm12*8]
            if (v & 0xFFC00000) == 0xF9400000:
                rn = (v >> 5) & 31; off = ((v >> 10) & 0xFFF) * 8
                if rn == rd:
                    p = (page + off) & M64
                    for t in targets:
                        if t - 0x80 <= p < t + 0x40:
                            hits.append((addr + i*4, p, t))
for a, p, t in hits:
    print("adrp@%#x -> %#x (cible %#x, delta %+#x)" % (a, p, t, p - t))
if not hits: print("aucun hit")
