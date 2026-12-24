#!/usr/bin/env python3
"""Outils d'analyse statique (lecture seule) pour hid-sep-reach.

Sous-commandes :
  strings  <macho> [motif...]         chaînes de __TEXT.__cstring (VA + texte)
  strrefs  <macho> <motif...>         xréfs ADRP+ADD vers les chaînes contenant un motif
  xrefs    <macho> <va>               BL/B directs vers une VA
  dis      <macho> <va> <n_insns>     désassemblage
  funcs    <macho>                    nombre de fonctions LC_FUNCTION_STARTS
  owner    <macho> <va>               fonction contenant une VA

Importe la classe MachO de agents/kernel-nday/kexttool.py (non modifié).
"""
import bisect
import re
import struct
import sys

sys.path.insert(0, "/workspace/chats/1649b7e087be247c5252312a/Nobreak/agents/kernel-nday")
from kexttool import MachO  # noqa: E402
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM, CS_OP_IMM, CS_OP_REG  # noqa: E402


def cstrings(m):
    """Liste (va, texte) des chaînes imprimables de __TEXT.__cstring."""
    sec = None
    for s in m.sects:
        if s[1] == "__cstring":
            sec = s
            break
    if sec is None:
        return []
    _, _, addr, size, off = sec
    b = m.data[off:off + size]
    out = []
    for mt in re.finditer(rb"[\x20-\x7e\t\n\r]{4,}", b):
        out.append((addr + mt.start(), mt.group().decode("ascii", "replace")))
    return out


def scan_strrefs(m, func_va):
    """Dans une fonction, associe chaque chaîne référencée (adrp+add) à l'instruction d'appel.

    Heuristique : suivi des registres adrp/add dans le flot linéaire de la fonction
    (suffisant pour le code kext sans obfuscation). Retourne (str_va -> [insn_vas]).
    """
    fs = m.funcs()
    i = bisect.bisect_right(fs, func_va) - 1
    if i < 0:
        return {}
    end = fs[i + 1] if i + 1 < len(fs) else func_va + 0x1000
    b = m.read_va(func_va, end - func_va)
    if b is None:
        return {}
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    md.detail = True
    regs = {}
    refs = {}
    for ins in md.disasm(b, func_va):
        if ins.mnemonic == "adrp":
            ops = ins.operands
            if len(ops) == 2 and ops[0].type == CS_OP_REG and ops[1].type == CS_OP_IMM:
                regs[ops[0].reg] = (ins.address, ops[1].imm)
        elif ins.mnemonic in ("add", "ldr") and len(ins.operands) >= 2:
            ops = ins.operands
            dst = ops[0].reg if ops[0].type == CS_OP_REG else None
            if ins.mnemonic == "add" and len(ops) == 3 and ops[1].type == CS_OP_REG and ops[2].type == CS_OP_IMM:
                base = regs.get(ops[1].reg)
                if base is not None:
                    p = base[1] + ops[2].imm
                    if base[0] + 0x40 >= ins.address or True:
                        refs.setdefault(p, []).append(ins.address)
                    if dst is not None:
                        regs[dst] = (ins.address, p)
            elif ins.mnemonic == "ldr" and len(ops) == 2 and ops[1].type == 3:  # MEM
                mem = ops[1].mem
                if mem.base in regs and mem.index == 0:
                    p = regs[mem.base][1] + mem.disp
                    refs.setdefault(p, []).append(ins.address)
        elif ins.mnemonic.startswith(("b", "ret", "br", "cb", "tb")):
            # un saut peut changer de bloc : on garde les adrp (portée locale suffit)
            pass
    return refs


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        return
    cmd = sys.argv[1]
    path = sys.argv[2]
    m = MachO(path)
    if cmd == "strings":
        pats = [p.lower() for p in sys.argv[3:]]
        for va, t in cstrings(m):
            if not pats or any(p in t.lower() for p in pats):
                print("%#015x %r" % (va, t))
    elif cmd == "funcs":
        fs = m.funcs()
        print(len(fs), "fonctions")
        for s in m.sects:
            if s[0] == "__TEXT_EXEC":
                print("section", s[1], hex(s[2]), hex(s[3]))
    elif cmd == "xdis":
        pass
    elif cmd == "strrefs":
        pats = [p.lower() for p in sys.argv[3:]]
        targets = {va: t for va, t in cstrings(m) if any(p in t.lower() for p in pats)}
        fs = m.funcs()
        hits = {}
        for f in fs:
            refs = scan_strrefs(m, f)
            for va, t in targets.items():
                if va in refs:
                    for ia in refs[va]:
                        hits.setdefault(va, []).append((ia, f))
        for va, t in sorted(targets.items()):
            hs = hits.get(va, [])
            if hs:
                print("CHAÎNE %#x %r" % (va, t[:110]))
                for ia, f in hs:
                    print("   insn %#x  (fonction %#x)" % (ia, f))
            else:
                print("(pas de xref) %#x %r" % (va, t[:100]))
    elif cmd == "xrefs":
        t = int(sys.argv[3], 0)
        for va, mn in m.calls_to(t):
            print("%#x: %s" % (va, mn))
        fs = m.funcs()
        for va, mn in m.calls_to(t):
            i = bisect.bisect_right(fs, va) - 1
            print("   -> dans fonction %#x" % fs[i])
    elif cmd == "owner":
        va = int(sys.argv[3], 0)
        fs = m.funcs()
        i = bisect.bisect_right(fs, va) - 1
        print("func %#x size %#x" % (fs[i], (fs[i + 1] if i + 1 < len(fs) else va) - fs[i]))
    elif cmd == "dis":
        va = int(sys.argv[3], 0)
        n = int(sys.argv[4]) if len(sys.argv) > 4 else 60
        b = m.read_va(va, n * 4)
        for ins in m.md.disasm(b, va):
            print("%#x: %-8s %s" % (ins.address, ins.mnemonic, ins.op_str))
    elif cmd == "findfunc":
        # fonctions contenant une référence à une chaîne (recherche par motif)
        pats = [p.lower() for p in sys.argv[3:]]
        targets = {va: t for va, t in cstrings(m) if any(p in t.lower() for p in pats)}
        for f in m.funcs():
            refs = scan_strrefs(m, f)
            for va, t in targets.items():
                if va in refs:
                    print("%#x  -> %#x %r" % (f, va, t[:100]))
                    break
    else:
        print(__doc__)


if __name__ == "__main__":
    main()
