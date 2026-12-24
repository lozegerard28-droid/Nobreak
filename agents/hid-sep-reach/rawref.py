import struct, sys
sys.path.insert(0, "/workspace/chats/1649b7e087be247c5252312a/Nobreak/agents/kernel-nday")
from kexttool import MachO
m = MachO(sys.argv[1])
targets = {int(a,0): n for a,n in (x.split('=') for x in sys.argv[2:])}
# scan every section that contains code or data, word-aligned
for (seg, sname, addr, size, off) in m.sects:
    if not size: continue
    b = m.read_va(addr, size)
    if b is None: continue
    for i in range(0, len(b)-3, 4):
        w = struct.unpack_from('<I', b, i)[0]
        if (w & 0x9F000000) == 0x90000000:  # ADRP
            immlo = (w >> 29) & 3; immhi = (w >> 5) & 0x7FFFF
            imm = ((immhi << 2) | immlo) << 12
            if imm & (1 << 32): imm -= 1 << 33
            page = ((addr + i) & ~0xfff) + imm
            for t, n in targets.items():
                if page == (t & ~0xfff):
                    # look ahead up to 6 insns for add/ldr with disp matching
                    for j in range(i, min(i+28, len(b)-3), 4):
                        w2 = struct.unpack_from('<I', b, j)[0]
                        if (w2 & 0xFFC00000) == 0x91000000:  # ADD imm 64-bit
                            imm12 = (w2 >> 10) & 0xFFF
                            sh = (w2 >> 22) & 1
                            if sh: imm12 <<= 12
                            if page + imm12 == t:
                                print("ADRP+ADD %#x -> %#x (%s)" % (addr+i, t, n))
                        if (w2 & 0xFFC00000) == 0xF9400000:  # LDR x, [x, #imm]
                            imm12 = ((w2 >> 10) & 0xFFF) << 3
                            if page + imm12 == t:
                                print("ADRP+LDR %#x -> %#x (%s)" % (addr+i, t, n))
    # also raw pointer values (8-byte aligned) equal to target
    for i in range(0, len(b)-7, 8):
        v = struct.unpack_from('<Q', b, i)[0]
        if v in targets:
            print("RAWPTR %#x (section %s.%s) -> %#x (%s)" % (addr+i, seg, sname, v, targets[v]))
