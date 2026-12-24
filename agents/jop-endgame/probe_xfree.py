#!/usr/bin/env python3
"""Who writes xMalloc/xFree/xRealloc slots (sqlite3Config.m, 0x1edec2210..2240) at runtime?
Find adrp/add(x) or adrp+ldr+str references in __text, disassemble around them.
Also search for pacia/paciza+store patterns that could act as signing oracles."""
import struct, sys
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

PATH = "/tmp/nb-ios-sqlite/out/libsqlite3.dylib"
data = open(PATH, "rb").read()
ncmds = struct.unpack_from("<I", data, 16)[0]
pos = 32
segs = []
for _ in range(ncmds):
    cmd, sz = struct.unpack_from("<II", data, pos)
    if cmd == 0x19:
        segname = data[pos + 8:pos + 24].split(b"\0")[0].decode()
        vm, vs, fo, fs = struct.unpack_from("<QQQQ", data, pos + 24)
        nsects = struct.unpack_from("<I", data, pos + 64)[0]
        sp = pos + 72
        secs = []
        for _ in range(nsects):
            sn = data[sp:sp + 16].split(b"\0")[0].decode()
            sa, ss = struct.unpack_from("<QQ", data, sp + 32)
            so = struct.unpack_from("<I", data, sp + 48)[0]
            secs.append((sn, sa, ss, so))
            sp += 80
        segs.append((segname, vm, vs, fo, fs, secs))
    pos += sz

def va2off(va):
    for n, vm, vs, fo, fs, secs in segs:
        if vm <= va < vm + vs:
            return fo + (va - vm)
    return None

text = [s for n, vm, vs, fo, fs, secs in segs if n == "__TEXT" for s in secs if s[0] == "__text"][0]
tva, tsz, toff = text[1], text[2], text[3]
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
md.skipdata = True

TARGETS = {0x1edec2210: "xMalloc", 0x1edec2218: "xFree", 0x1edec2220: "xRealloc", 0x1edec2228: "xSize", 0x1edec2230: "xRoundup", 0x1edec2238: "xInit", 0x1edec2240: "xShutdown", 0x1edec21e8: "bMemstat"}

insns = list(md.disasm(data[toff:toff + tsz], tva))
print("insns decoded:", len(insns))
hits = {}
for idx, ins in enumerate(insns):
    if ins.mnemonic == "adrp":
        try:
            reg, imm = ins.op_str.split(", #")
            reg = reg.strip()
            page = int(imm, 0)
        except Exception:
            continue
        for j in range(idx + 1, min(idx + 8, len(insns))):
            n = insns[j]
            if n.mnemonic == "add" and n.op_str.startswith(reg + ", " + reg + ", #"):
                try:
                    va = page + int(n.op_str.split("#")[1], 0)
                except Exception:
                    continue
                if va in TARGETS:
                    hits.setdefault(va, []).append(n.address)
            if n.mnemonic in ("ldr", "str") and "[" + reg in n.op_str:
                try:
                    offp = n.op_str.split("[" + reg)[1].split("]")[0]
                    if offp.strip().startswith(", #"):
                        va = page + int(offp.split("#")[1], 0)
                        if va in TARGETS:
                            hits.setdefault(va, []).append(n.address)
                except Exception:
                    pass

for va in sorted(hits):
    print("\n=== 0x%x %s : %d refs" % (va, TARGETS[va], len(hits[va])))
    for at in sorted(set(hits[va]))[:8]:
        o = va2off(at)
        print("  -- ref @0x%x" % at)
        for ins in md.disasm(data[max(0, o - 48):o + 28], at - (o - max(0, o - 48))):
            mark = ">>" if ins.address == at else "  "
            print("   %s 0x%x: %-7s %s" % (mark, ins.address, ins.mnemonic, ins.op_str))

# pacia/paciza histogram and instances followed by str within 6 insns
print("\n== pac* instructions histogram")
import collections
c = collections.Counter(i.mnemonic for i in insns if i.mnemonic.startswith(("pac", "aut")))
print(dict(c))
print("\n== pacia/paciza ... str [xN+...] sequences (possible signing-then-store)")
cnt = 0
for idx, ins in enumerate(insns):
    if ins.mnemonic in ("paciza", "pacia", "pacibsp"):
        if ins.mnemonic == "pacibsp":
            continue
        for j in range(idx + 1, min(idx + 7, len(insns))):
            n = insns[j]
            if n.mnemonic in ("bl", "blraaz", "blraa", "braaz", "retab", "ret"):
                break
            if n.mnemonic == "str":
                print("  0x%x %s %s ... 0x%x %s %s" % (ins.address, ins.mnemonic, ins.op_str, n.address, n.mnemonic, n.op_str))
                cnt += 1
                break
print("count:", cnt)
