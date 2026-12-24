#!/usr/bin/env python3
"""Verifie statiquement dans libsqlite3.dylib (iOS 27.3, arm64e) la presence
du canal de fuite `bytecode()` -> p4 `vtab:%p` (sqlite3VdbeDisplayP4).

- localise les chaines "vtab:%p", "bytecode", "tables_used",
  "argument to %s() is not a valid SQL statement", "CREATE TABLE x(addr INT,"
- cherche les references ADRP+ADD dans __TEXT.__text
- desassemble autour des hits

Usage : /tmp/nb-ios-venv/bin/python apple_vtab_scan.py [libsqlite3.dylib]
"""
import sys
import lief
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from capstone.arm64 import ARM64_OP_REG, ARM64_OP_IMM, ARM64_OP_MEM

PATH = sys.argv[1] if len(sys.argv) > 1 else "/tmp/nb-ios-sqlite/out/libsqlite3.dylib"
STRINGS = [
    b"vtab:%p",
    b"bytecode",
    b"tables_used",
    b"argument to %s() is not a valid SQL statement",
    b"CREATE TABLE x(addr INT",
    b"vtab:",
]

bi = lief.parse(PATH)
data = open(PATH, "rb").read()

secs = [(s.virtual_address, s.offset, s.size, s.name) for s in bi.sections if s.offset and s.size]
def off2va(off):
    for va, o, sz, nm in secs:
        if o <= off < o + sz:
            return va + (off - o), nm
    return None, None
def va2off(va):
    for v, o, sz, nm in secs:
        if v <= va < v + sz:
            return o + (va - v)
    return None
def read_va(va, n):
    o = va2off(va)
    return data[o:o+n] if o is not None else None

# 1) localiser les chaines (C-string avec NUL)
targets = {}
for s in STRINGS:
    pat = s + b"\x00"
    start = 0
    while True:
        i = data.find(pat, start)
        if i < 0:
            break
        va, nm = off2va(i)
        if va is not None:
            targets.setdefault(s.decode(), []).append((va, nm, i))
        start = i + 1
print("== chaines ==")
for k, v in targets.items():
    for va, nm, i in v[:4]:
        print("  %-52r va=%#x (%s) file=%#x" % (k, va, nm, i))
str_va = {}
for k, v in targets.items():
    for va, nm, i in v:
        if k in ("vtab:%p", "argument to %s() is not a valid SQL statement",
                 "CREATE TABLE x(addr INT,", "bytecode", "tables_used"):
            str_va.setdefault(va, []).append(k)

# 2) scanner __text
text = next(s for s in bi.sections if s.name == "__text")
tva = text.virtual_address
code = data[text.offset:text.offset + text.size]
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
md.detail = True
md.skipdata = True
insns = list(md.disasm(code, tva))
print("== __text: %#x..%#x, %d instructions ==" % (tva, tva + len(code), len(insns)))

# registre -> page (adrp)
adrp = {}
hits = []
for idx, ins in enumerate(insns):
    m = ins.mnemonic
    if m == "adrp":
        try:
            rd = ins.operands[0].reg
            imm = ins.operands[1].imm
            adrp[rd] = imm
        except Exception:
            pass
    elif m == "add" and len(ins.operands) == 3 and ins.operands[0].type == ARM64_OP_REG \
            and ins.operands[1].type == ARM64_OP_REG and ins.operands[2].type == ARM64_OP_IMM:
        rn = ins.operands[1].reg
        if rn in adrp and ins.operands[0].reg == rn:
            tgt = (adrp[rn] + ins.operands[2].imm) & 0xffffffffffffffff
            if tgt in str_va:
                hits.append((idx, tgt, str_va[tgt]))
print("== references ADRP+ADD aux chaines ==")
for idx, tgt, names in hits:
    ins = insns[idx]
    print("  insn#%d  %#x  %s %s  -> %#x %s" % (idx, ins.address, ins.mnemonic, ins.op_str, tgt, names))

def show(idx, before=18, after=10, tag=""):
    print("---- %s (insn#%d @ %#x) ----" % (tag, idx, insns[idx].address))
    for j in range(max(0, idx - before), min(len(insns), idx + after + 1)):
        mark = ">>" if j == idx else "  "
        print("%s %#x: %-8s %s" % (mark, insns[j].address, insns[j].mnemonic, insns[j].op_str))

seen = set()
for idx, tgt, names in hits:
    key = (idx, tuple(names))
    if key in seen:
        continue
    seen.add(key)
    if "vtab:%p" in names:
        show(idx, 40, 14, "vtab:%p (sqlite3VdbeDisplayP4 ?)")
    elif "argument to %s() is not a valid SQL statement" in names:
        show(idx, 30, 25, "bytecodevtabFilter ?")
    elif "CREATE TABLE x(addr INT," in names:
        show(idx, 8, 30, "bytecodevtabConnect schema ?")
    else:
        show(idx, 12, 12, str(names))
