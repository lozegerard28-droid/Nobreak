#!/usr/bin/env python3
"""Look for 'signing oracle' patterns in libsqlite3 27.3:
  paciza/pacia/pacda where the source register is NOT an adr/adrp+add constant
  (i.e., loaded from memory or coming from an argument). Prints backward slice hints."""
import struct, re, sys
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
insns = list(md.disasm(data[toff:toff + tsz], tva))
byaddr = {i.address: k for k, i in enumerate(insns)}

def regs(op):
    return [r.strip() for r in op.split(",")]

def classify(idx, reg, depth=0):
    """walk back to find definition of reg; return (kind, detail, idx)"""
    for j in range(idx - 1, max(-1, idx - 14), -1):
        ins = insns[j]
        m, op = ins.mnemonic, ins.op_str
        # stop at control flow that might define via call (only if reg is caller-saved)
        if m in ("bl", "blraaz", "blraa", "braaz", "braa"):
            if depth == 0:
                return ("clobbered-by-call?", "after %s %s @0x%x" % (m, op, ins.address), j)
            continue
        rr = regs(op)
        if not rr or rr[0] != reg:
            continue
        if m in ("adr",):
            return ("const", "adr", j)
        if m == "adrp":
            return ("const-page", "adrp", j)
        if m in ("ldr", "ldur", "ldrb", "ldrh", "ldp", "ldrsw", "ldrsh", "ldurb"):
            return ("LOAD", "%s %s" % (m, op), j)
        if m in ("mov", "add", "sub", "orr", "ands", "and", "lsl", "lsr", "uxtw", "sxtw", "movk", "movz", "movn"):
            src = rr[1] if len(rr) > 1 else ""
            if m in ("mov",) and src in ("sp", "xzr", "wzr", "fp", "lr") or src.startswith("#"):
                return ("mov-const", "%s %s" % (m, op), j)
            if m == "add" and len(rr) > 2 and rr[1] == reg:
                # reg+reg or reg+imm
                return ("add-self", "%s %s" % (m, op), j)
            # follow src
            if len(rr) > 1 and re.match(r"^[xw]\d+$", src):
                k, d, jj = classify(j, src, depth + 1)
                return ("via-%s(%s)" % (m, k), d, j)
            return ("alu", "%s %s" % (m, op), j)
        if m in ("ldp",):
            return ("LOAD", "%s %s" % (m, op), j)
        if m == "dup" or m.startswith("f"):
            return ("?", "%s %s" % (m, op), j)
        return ("other:" + m, "%s %s" % (m, op), j)
    return ("NOT-FOUND", "", -1)

print("== pacia / pacda (all)")
for idx, ins in enumerate(insns):
    if ins.mnemonic in ("pacia", "pacda"):
        o = va2off(ins.address)
        print("--- 0x%x %s %s" % (ins.address, ins.mnemonic, ins.op_str))
        for j in range(max(0, idx - 8), min(len(insns), idx + 6)):
            print("    0x%x: %-8s %s" % (insns[j].address, insns[j].mnemonic, insns[j].op_str))

print("\n== paciza: non-constant sources")
cnt = 0
rows = []
for idx, ins in enumerate(insns):
    if ins.mnemonic != "paciza":
        continue
    rr = regs(ins.op_str)
    if len(rr) != 1:
        continue
    dst = rr[0]
    kind, detail, j = classify(idx, dst)
    if kind in ("const", "const-page", "mov-const", "NOT-FOUND"):
        continue
    # judge interesting
    rows.append((ins.address, ins.op_str, kind, detail, insns[j].address if j >= 0 else 0))
from collections import Counter
c = Counter(r[2] for r in rows)
print("total paciza with non-const source:", len(rows), dict(c))
for addr, op, kind, detail, src in rows:
    print("  0x%x paciza %s   <- %s | %s @0x%x" % (addr, op, kind, detail, src))
