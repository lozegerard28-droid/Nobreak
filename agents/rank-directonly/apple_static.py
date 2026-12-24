#!/usr/bin/env python3
"""rank-directonly: static check in Apple libsqlite3 27.3 (arm64e dylib).
Is the 2026-12-22 FTS5 ORDER BY rank hardening (fts5FindRankFunction called from
fts5FilterMethod before fts5CursorFirstSorted) absent from 27.3?
Raw-word decoding (no linear sweep) -> ADRP/ADD xrefs -> functions -> BL callers."""
import sys, struct
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

PATH = sys.argv[1] if len(sys.argv) > 1 else "/tmp/nb-ios-sqlite/out/libsqlite3.dylib"
data = open(PATH, "rb").read()
ncmds = struct.unpack_from("<I", data, 16)[0]
off = 32
sections = {}
for _ in range(ncmds):
    cmd, cmdsize = struct.unpack_from("<II", data, off)
    if cmd == 0x19:
        nsects = struct.unpack_from("<I", data, off+64)[0]
        so = off + 72
        for _ in range(nsects):
            sect = data[so:so+16].rstrip(b"\0").decode()
            sseg = data[so+16:so+32].rstrip(b"\0").decode()
            addr, size, foff = struct.unpack_from("<QQI", data, so+32)
            sections[f"{sseg},{sect}"] = (addr, size, foff)
            so += 80
    off += cmdsize
text_va, text_sz, text_off = sections["__TEXT,__text"]
base = text_va - text_off
print(f"libsqlite3 base={base:#x} __text va={text_va:#x} off={text_off:#x} size={text_sz:#x}")
nwords = text_sz // 4
W = list(struct.unpack_from(f"<{nwords}I", data, text_off))

def find_str(s):
    b = s.encode(); out=[]; st=0
    while True:
        i = data.find(b, st)
        if i < 0: break
        out.append(base + i); st = i+1
    return out

TARGETS = {
 "rank_order_sql": "SELECT rowid, rank FROM %Q.%Q ORDER BY %s",
 "no_such_fn": "no such function: %s",
 "unsafe_use": "unsafe use of %#T()",
 "fts5rank_hdr": "parse error in rank function: %s",
}
want = {}
for name, s in TARGETS.items():
    hits = find_str(s)
    print(f"str {name}: {[hex(h) for h in hits]}")
    for h in hits: want[h] = name

# ADRP/ADD tracking over all words
regs = {}
xrefs = {n: [] for n in TARGETS}
for i, w in enumerate(W):
    pc = text_va + 4*i
    if (w & 0x9F000000) == 0x90000000:  # ADRP
        immlo = (w >> 29) & 3; immhi = (w >> 5) & 0x7ffff
        imm = (immhi << 2) | immlo
        if imm & (1 << 20): imm -= (1 << 21)
        reg = w & 31
        regs[reg] = ((pc & ~0xfff) + (imm << 12), i)
    elif (w & 0x7F800000) == 0x11000000:  # ADD (imm), 32/64-bit
        is64 = (w >> 31) & 1
        rd = w & 31; rn = (w >> 5) & 31
        imm12 = (w >> 10) & 0xfff; sh = (w >> 22) & 1
        if sh: imm12 <<= 12
        if rn in regs and i - regs[rn][1] <= 12:
            tgt = (regs[rn][0] + imm12) & 0xffffffffffffffff
            if tgt in want:
                xrefs[want[tgt]].append(pc)
for name in TARGETS:
    print(f"xrefs {name}: {len(xrefs[name])} {[hex(a) for a in xrefs[name][:10]]}")

def func_start(idx):
    # scan backwards for pacibsp (0xd503237f) or paciasp (0xd503233f) within 0x600 bytes
    for j in range(idx, max(0, idx-384), -1):
        if W[j] in (0xD503237F, 0xD503233F):
            return j
    return None

def bl_targets(idx):
    w = W[idx]
    if (w & 0xFC000000) != 0x94000000: return None
    imm = w & 0x3ffffff
    if imm & (1 << 25): imm -= (1 << 26)
    return (text_va + 4*idx) + imm*4

def callers_of(addr):
    res = []
    for i, w in enumerate(W):
        if (w & 0xFC000000) == 0x94000000:
            imm = w & 0x3ffffff
            if imm & (1 << 25): imm -= (1 << 26)
            if (text_va + 4*i) + imm*4 == addr:
                res.append(text_va + 4*i)
    return res

def nearest_fn(addr):
    """nearest preceding function start (pacibsp/paciasp) for a VA"""
    idx = (addr - text_va)//4
    for j in range(idx, max(0, idx-512), -1):
        if W[j] in (0xD503237F, 0xD503233F):
            return text_va + 4*j
    return None

for key, label in (("rank_order_sql", "fts5CursorFirstSorted (rank SQL)"), ("no_such_fn", "fts5FindRankFunction (no such function)")):
    for a in xrefs[key]:
        idx = (a - text_va)//4
        fs = func_start(idx)
        if fs is None:
            print(f"{label}: xref@{a:#x} no prologue found")
            continue
        fva = text_va + 4*fs
        print(f"{label}: xref@{a:#x} -> function start~{fva:#x}")
        c = callers_of(fva)
        print(f"   BL callers of {fva:#x}: {len(c)}")
        for ca in c:
            print(f"      {ca:#x}   in func~{nearest_fn(ca):#x}")
        break
