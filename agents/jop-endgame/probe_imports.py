#!/usr/bin/env python3
"""Find where libsqlite3 27.3 uses dlopen/dlsym/mmap/vm_allocate/mac_syscall."""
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

def off2va(off):
    for a, b, o, seg, nm in secs:
        if o <= off < o + (b - a):
            return a + (off - o)
    return None

text = [s for s in img.sections if s.name == "__text" and s.segment_name == "__TEXT"][0]
tva, tsz, toff = text.virtual_address, text.size, text.offset

# 1. bindings (imports) with address + symbol name
want = ("dlopen", "dlsym", "mmap", "vm_allocate", "vm_deallocate", "mac_syscall", "vm_purgable")
gots = []
for b in img.bindings:
    try:
        nm = b.symbol.name if b.has_symbol else ""
    except Exception:
        nm = ""
    if any(w in nm for w in want):
        gots.append((b.address, nm))
        print("BIND 0x%x %s type=%s" % (b.address, nm, getattr(b, "binding_type", "?")))

# 2. linear disasm: find adrp/add pairs referencing each GOT address
targets = {}
for a, nm in gots:
    targets[a] = nm

# collect adrp results: adrp xN, page ; add xN, xN, #lo  OR ldr xM,[xN,#imm]
hits = []
insns = list(md.disasm(data[toff:toff + tsz], tva))
# index by address
adrp_pages = {}
for i, ins in enumerate(insns):
    if ins.mnemonic == "adrp":
        try:
            reg, imm = ins.op_str.split(", #")
            reg = reg.strip()
            page = int(imm, 0)
        except Exception:
            continue
        # look ahead up to 5 insns for add/ldr using same reg
        for j in range(i + 1, min(i + 6, len(insns))):
            n = insns[j]
            if n.mnemonic == "add" and n.op_str.startswith(reg + ", " + reg + ", #"):
                try:
                    lo = int(n.op_str.split("#")[1], 0)
                except Exception:
                    continue
                va = page + lo
                if va in targets:
                    hits.append((va, targets[va], n.address))
            if n.mnemonic == "ldr" and (n.op_str.startswith("x") and "[" + reg in n.op_str):
                # could be GOT load with offset; parse [reg, #imm]
                op = n.op_str
                try:
                    left, right = op.split("[")
                    offpart = right.split("]")[0]
                    parts = offpart.split(",")
                    if len(parts) >= 2 and parts[1].strip().startswith("#"):
                        va = page + int(parts[1].strip()[1:], 0)
                        if va in targets:
                            hits.append((va, targets[va], n.address))
                except Exception:
                    pass
print("\nXREFS to GOT:")
seen = set()
for va, nm, at in hits:
    key = (va, nm, at)
    if key in seen:
        continue
    seen.add(key)
    print("  0x%x %s <- insn @0x%x" % (va, nm, at))

# 3. disasm around each xref hit to identify the function (nearest pacibsp/function start) and call.
print("\nCONTEXT:")
for va, nm, at in sorted(set(hits), key=lambda x: x[2]):
    off = va2off(at)
    # print 10 insns before and 8 after
    start = max(0, off - 40)
    print("=== %s ref @0x%x (GOT 0x%x)" % (nm, at, va))
    for ins in md.disasm(data[start:off + 32], at - (off - start)):
        print("   0x%x: %-7s %s" % (ins.address, ins.mnemonic, ins.op_str))
