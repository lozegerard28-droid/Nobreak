#!/usr/bin/env python3
"""Verification statique complete, dans libsqlite3.dylib 27.3 (arm64e), du canal
`bytecode()` -> colonne p4 -> "vtab:%p" (fuite d'un sqlite3_vtab* = pointeur tas).

Chaine verifiee :
  openDatabase/sqlite3_open  --bl-->  sqlite3VdbeBytecodeVtabInit (0x19e8be3a4)
      -> sqlite3_create_module(db, "bytecode",  &module 0x1ef3ab0a0, 0)
      -> sqlite3_create_module(db, "tables_used", ...)
  module.xColumn (0x19e923ce8) --bl--> sqlite3VdbeDisplayP4 (0x19e846a44)
      -> case P4_VTAB : pVtab = pOp->p4.pVtab->pVtab ; format "vtab:%p" (0x19e846bd0)

Usage : /tmp/nb-ios-venv/bin/python apple_vtab_verify.py [libsqlite3.dylib]
Sortie : texte (rediriger vers logs/apple_vtab_verify.txt).
"""
import sys
import struct
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from capstone.arm64 import ARM64_OP_REG, ARM64_OP_IMM

PATH = sys.argv[1] if len(sys.argv) > 1 else "/tmp/nb-ios-sqlite/out/libsqlite3.dylib"
data = open(PATH, "rb").read()
BASE = 0x19E790000

# (nom, va, taille, offset fichier) d'apres lief (voir logs/sections.txt)
SECS = [
    ("__TEXT.__text", 0x19e790998, 0x1a0010, 0x998),
    ("__TEXT.__const", 0x19e9309b0, 0x876c, 0x1a09b0),
    ("__TEXT.__cstring", 0x19e93911c, 0xcf72, 0x1a911c),
    ("__DATA_CONST.__const", 0x1e0d43ae0, 0x1e70, 0x1bc000),
    ("__AUTH_CONST.__const", 0x1e41539d8, 0x1230, 0x1c0000),
    ("__AUTH.__data", 0x1ef3aaa80, 0x878, 0x1c4000),
    ("__DATA.__data", 0x1eba97e00, 0x190, 0x1c8000),
    ("__DATA_DIRTY.__data", 0x1edec1b00, 0x3f50, 0x1cc000),
]

def va2off(va):
    for nm, v, sz, o in SECS:
        if v <= va < v + sz:
            return o + (va - v)
    return None

def rd(va, n):
    o = va2off(va)
    return data[o:o + n]

def cstr(va):
    o = va2off(va)
    e = data.index(b"\x00", o)
    return data[o:e]

md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
md.detail = True
md.skipdata = True

print("== 1. chaines ==")
for s in [b"vtab:%p", b"bytecode", b"tables_used",
          b"argument to %s() is not a valid SQL statement",
          b"CREATE TABLE x(addr INT,opcode TEXT"]:
    i = data.find(s if s.startswith(b"CREATE TABLE") else s + b"\x00")
    if i < 0:
        print("  %-52r ABSENT" % s.decode()); continue
    va = BASE + i
    print("  %-52r va=%#x file=%#x" % (s.decode(), va, i))

# --- scan __text : adrp+add -> chaines ; bl -> cibles ---
text = data[0x998:0x998 + 0x1a0010]
tva = 0x19e790998
TARGETS = {}
for s in [b"vtab:%p", b"bytecode", b"tables_used",
          b"argument to %s() is not a valid SQL statement",
          b"CREATE TABLE x(addr INT,opcode TEXT"]:
    i = data.find(s if s.startswith(b"CREATE TABLE") else s + b"\x00")
    if i >= 0:
        TARGETS[BASE + i] = s.decode()

adrp = {}
str_refs = []
insns = []
for ins in md.disasm(text, tva):
    insns.append(ins)
    m = ins.mnemonic
    if m == "adrp":
        try:
            adrp[ins.operands[0].reg] = ins.operands[1].imm
        except Exception:
            pass
    elif m == "add" and len(ins.operands) == 3 and ins.operands[0].type == ARM64_OP_REG \
            and ins.operands[1].type == ARM64_OP_REG and ins.operands[2].type == ARM64_OP_IMM:
        rn = ins.operands[1].reg
        if rn in adrp:
            tgt = (adrp[rn] + ins.operands[2].imm) & 0xffffffffffffffff
            if tgt in TARGETS:
                str_refs.append((ins.address, tgt, TARGETS[tgt]))
print("== 2. references ADRP+ADD aux chaines ==")
for a, t, s in str_refs:
    print("  %#x -> %#x %r" % (a, t, s))

def show(center, before=0x60, after=0x60):
    lo = center - before
    for ins in md.disasm(rd(lo, before + after), lo):
        mark = ">>" if ins.address == center else "  "
        print("  %s %#x: %-8s %s" % (mark, ins.address, ins.mnemonic, ins.op_str))

# --- init bytecode vtab ---
vtabp = next(a for a, t, s in str_refs if s == "vtab:%p")
print("\n== 3. sqlite3VdbeDisplayP4 : case P4_VTAB (format \"vtab:%p\") ==")
print("  contexte autour de %#x :" % vtabp)
show(vtabp, 0x24, 0x20)

# trouver le debut de la fonction qui contient vtabp
start = None
for i in range(len(insns) - 1, -1, -1):
    if insns[i].address == vtabp:
        for j in range(i, -1, -1):
            if insns[j].mnemonic == "pacibsp":
                start = insns[j].address
                break
        break
print("  debut de fonction (pacibsp) = %#x" % start)

# --- appels bl vers cette fonction ---
callers = [ins.address for ins in insns if ins.mnemonic == "bl"
           and len(ins.operands) == 1 and ins.operands[0].type == ARM64_OP_IMM
           and ins.operands[0].imm == start]
print("  appelants directs (bl) :", [hex(a) for a in callers])

# --- module struct referencee par le code d'init ("bytecode", 0x1ef3ab0a0) ---
print("\n== 4. sqlite3VdbeBytecodeVtabInit ==")
bc = next(a for a, t, s in str_refs if s == "bytecode")
lo = bc - 0x60
cand = None
for ins in md.disasm(rd(lo, 0xd0), lo):
    if ins.mnemonic == "add" and "x2" in ins.op_str and "#0xa0" in ins.op_str:
        cand = ins
memory = None
if cand:
    # retrouver l'adrp x2 precedent
    for ins in md.disasm(rd(cand.address - 8, 8), cand.address - 8):
        if ins.mnemonic == "adrp":
            memory = ins.operands[1].imm + 0xa0
print("  adresse du sqlite3_module 'bytecode' =", hex(memory) if memory else None)
show(bc, 0x50, 0x60)

m = rd(memory, 0x98)
names = ["iVersion", "xCreate", "xConnect", "xBestIndex", "xDisconnect", "xDestroy",
         "xOpen", "xClose", "xFilter", "xNext", "xEof", "xColumn", "xRowid", "xUpdate"]
print("  module :")
for i, n in enumerate(names):
    q = struct.unpack_from("<Q", m, i * 8)[0]
    if i == 0:
        print("    +%#04x %-12s %d" % (0, n, q & 0xffffffff))
    else:
        auth = (q >> 63) & 1
        tgt = 0x180000000 + (q & 0xffffffff) if q else 0
        print("    +%#04x %-12s %#018x auth=%d -> %#x" % (i * 8, n, q, auth, tgt))

qcol = struct.unpack_from("<Q", m, 0x58)[0]
col = 0x180000000 + (qcol & 0xffffffff)
print("  xColumn = %#x ; extrait :" % col)
for ins in md.disasm(rd(col, 0x150), col):
    mark = ">>" if ins.mnemonic == "bl" and ins.op_str.endswith(hex(start)[2:]) else "  "
    if mark == ">>" or ins.address < col + 0x20 or (ins.address > 0x19e923df0 and ins.address < 0x19e923e30):
        print("  %s %#x: %-8s %s" % (mark, ins.address, ins.mnemonic, ins.op_str))

# --- appelants de l'init (directs) ---
print("\n== 5. appelants de sqlite3VdbeBytecodeVtabInit (0x19e8be3a4) ==")
init = 0x19e8be3a4
for ins in insns:
    if ins.mnemonic in ("bl", "b") and len(ins.operands) == 1 \
            and ins.operands[0].type == ARM64_OP_IMM and ins.operands[0].imm == init:
        print("  %#x: %s %s" % (ins.address, ins.mnemonic, ins.op_str))
print("  (openDatabase/sqlite3_open : sequence d'inits integres, voir contexte ci-dessus)")
