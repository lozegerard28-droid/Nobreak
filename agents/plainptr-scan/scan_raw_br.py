#!/usr/bin/env python3
"""scan_raw_br.py - raw (aligned 4-byte) opcode-word scan of __text in a Mach-O
for non-authenticated indirect branches: BLR (0xD63F0000|Rn<<5) and BR (0xD61F0000|Rn<<5),
and context of BR sites (to confirm bounded switch tables). No capstone alignment reliance."""
import sys, struct
import lief
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

def text_of(m):
    for seg in m.segments:
        for s in seg.sections:
            if seg.name == "__TEXT" and s.name == "__text":
                return s.virtual_address, bytes(s.content) if s.content else b""
    return None, b""

def main():
    for path in sys.argv[1:]:
        m = lief.MachO.parse(path).at(0)
        va, code = text_of(m)
        blr, br = [], []
        for i in range(0, len(code) - 3, 4):
            w = struct.unpack_from("<I", code, i)[0]
            if (w & 0xFFFFFC1F) == 0xD63F0000:
                blr.append((va + i, (w >> 5) & 31))
            elif (w & 0xFFFFFC1F) == 0xD61F0000:
                br.append((va + i, (w >> 5) & 31))
        print("%s: __text=%d bytes, raw BLR=%d, raw BR=%d" % (path.split('/')[-1], len(code), len(blr), len(br)))
        md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
        for a, rn in br[:12]:
            print("  BR x%d @%#x context:" % (rn, a))
            start = a - 28
            for ins in md.disasm(code[start - va:start - va + 44], start):
                print("      %#x  %-8s %s" % (ins.address, ins.mnemonic, ins.op_str))
        for a, rn in blr[:10]:
            print("  BLR x%d @%#x context:" % (rn, a))
            start = a - 20
            for ins in md.disasm(code[start - va:start - va + 36], start):
                print("      %#x  %-8s %s" % (ins.address, ins.mnemonic, ins.op_str))

if __name__ == "__main__":
    main()
