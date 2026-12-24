#!/usr/bin/env python3
"""Diff normalisé de deux fonctions IOHIDFamily (27.3 -> 27.4b1), avec annotations.

Usage :
  hid_diff.py <old.macho> <new.macho> <old_va> [old_size] [new_va] [new_size]
  hid_diff.py --map <old.macho> <new.macho> <tsv>     # table de correspondance des fonctions

Sortie : séquence d'instructions normalisée (cibles de branchement relatives à la fonction,
chaînes résolues, appels annotés par la fonction mappée de l'autre version), puis diff unifié.
"""
import bisect
import difflib
import re
import struct
import sys

sys.path.insert(0, "/workspace/chats/1649b7e087be247c5252312a/Nobreak/agents/kernel-nday")
from kexttool import MachO  # noqa: E402
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM, CS_OP_IMM, CS_OP_REG, CS_OP_MEM  # noqa: E402

TSV = "/workspace/chats/1649b7e087be247c5252312a/Nobreak/agents/kernel-274-diff/core/core_com.apple.iokit.IOHIDFamily.tsv"


def load_map(tsv=TSV):
    """old_va -> new_va pour les fonctions 'modified' du diff 27.3 -> 27.4b1."""
    m = {}
    for line in open(tsv):
        p = line.rstrip("\n").split("\t")
        if len(p) >= 3 and p[0] == "modified":
            m[int(p[1], 16)] = int(p[2], 16)
    return m


def read_cstr(m, va):
    b = m.read_va(va, 160)
    if b is None:
        return None
    out = []
    for x in b:
        if 0x20 <= x < 0x7F or x in (9, 10, 13):
            out.append(chr(x))
        elif x == 0 and out:
            break
        elif x == 0:
            return ""
        else:
            return None
    s = "".join(out)
    return s if len(s) >= 3 else None


def sym_target(m, tgt):
    """Décrit une cible de branchement : chaîne, ou fonction (start) de la kext."""
    s = read_cstr(m, tgt)
    if s:
        return "STR %r" % (s[:70],)
    fs = m.funcs()
    i = bisect.bisect_right(fs, tgt) - 1
    if i >= 0 and fs[i] == tgt:
        return "FUNC"
    return ""


def normalize(m, func_va, size, fmap, other_m=None):
    """Retourne (lignes, notes) : lignes normalisées prêtes pour diff."""
    b = m.read_va(func_va, size)
    if b is None:
        return [], []
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    md.detail = True
    lines = []
    notes = {}
    adrp_reg = {}
    for ins in md.disasm(b, func_va):
        mn, op = ins.mnemonic, ins.op_str
        note = ""
        # résolution adrp/add/ldr pour les chaînes
        if mn == "adrp" and len(ins.operands) == 2 and ins.operands[0].type == CS_OP_REG \
                and ins.operands[1].type == CS_OP_IMM:
            adrp_reg[ins.operands[0].reg] = ins.operands[1].imm
        elif mn in ("add", "ldr") and ins.operands:
            ops = ins.operands
            if mn == "add" and len(ops) == 3 and ops[0].type == CS_OP_REG and ops[1].type == CS_OP_REG \
                    and ops[2].type == CS_OP_IMM:
                base = adrp_reg.get(ops[1].reg)
                if base is not None:
                    p = base + ops[2].imm
                    s = read_cstr(m, p)
                    if s:
                        note = " ; STR %r" % (s[:70],)
                    else:
                        note = " ; DATA %#x" % (p,)
                    adrp_reg[ops[0].reg] = p
            elif mn == "ldr" and len(ops) == 2 and ops[1].type == CS_OP_MEM:
                base = adrp_reg.get(ops[1].mem.base)
                if base is not None:
                    p = base + ops[1].mem.disp
                    s = read_cstr(m, p)
                    if s:
                        note = " ; STR %r" % (s[:70],)
                    else:
                        note = " ; DATA %#x" % (p,)
        # normalisation des cibles de branchement
        tgt = None
        if mn in ("b", "bl", "cbz", "cbnz", "tbz", "tbnz", "b.eq", "b.ne", "b.hs", "b.lo", "b.hi", "b.ls",
                  "b.mi", "b.pl", "b.ge", "b.lt", "b.gt", "b.le", "b.cs", "b.cc", "b.vs", "b.vc") or mn.startswith(("b.", "cb", "tb")):
            for o in ins.operands:
                if o.type == CS_OP_IMM:
                    tgt = o.imm
        if tgt is not None:
            if func_va <= tgt < func_va + size:
                # cible interne : offset relatif
                new_op = re.sub(r"#?0x[0-9a-f]+", "L%+#x" % (tgt - func_va), op, count=1)
                op_n = "L%+#x" % (tgt - func_va)
                # remplace la dernière occurrence numérique par le label relatif
                parts = op.rsplit("#", 1)
                op_n = parts[0] + op_n if len(parts) == 2 else op
                line = "%s %s" % (mn, op_n)
                s = ""
            else:
                # cible externe : fonction mappée / chaîne
                tagged = None
                mn2 = fmap.get(tgt)
                if mn2 is not None:
                    tagged = "FN_OLD" if other_m is not None and other_m is m else "FN_NEW"
                elif other_m is not None:
                    # la cible est peut-être une nouvelle fonction : chercher l'inverse
                    inv = {v: k for k, v in fmap.items()}
                    if tgt in inv:
                        tagged = "FN_OLD" if other_m is m else "FN_NEW"
                s = sym_target(m, tgt)
                if tagged is None:
                    tagged = "EXT"
                # remplace l'adresse absolue par une étiquette stable
                parts = op.rsplit("#", 1)
                op_n = parts[0] + "<%s>" % tagged if len(parts) == 2 else op
                line = "%s %s" % (mn, op_n)
                if tagged == "EXT" and s and not s.startswith("FUNC"):
                    note = (note + " ; " if note else " ; ") + "TGT %s" % s
        else:
            # opérandes avec adresses immédiates : neutraliser les adresses de données
            op_n = re.sub(r"0xfffffff[0-9a-f]+", "<K>", op)
            line = "%s %s" % (mn, op_n)
        lines.append(line.rstrip())
        if note:
            notes[len(lines) - 1] = note
    return lines, notes


def annotate(old_va):
    paths = None
    return paths


def main():
    if len(sys.argv) < 4:
        print(__doc__)
        return
    if sys.argv[1] == "--map":
        old, new, tsv = MachO(sys.argv[2]), MachO(sys.argv[3]), sys.argv[4]
        fmap = load_map(tsv)
        inv = {v: k for k, v in fmap.items()}
        fs_o, fs_n = old.funcs(), new.funcs()
        print("fonctions mappées:", len(fmap))
        return
    op, np_ = sys.argv[1], sys.argv[2]
    ova = int(sys.argv[3], 0)
    fmap = load_map()
    om, nm = MachO(op), MachO(np_)
    # retrouver la nouvelle adresse via la table
    nva = fmap.get(ova, 0)
    ofs = om.funcs()
    nfs = nm.funcs()
    i = bisect.bisect_right(ofs, ova) - 1
    osize = int(sys.argv[4], 0) if len(sys.argv) > 4 and not sys.argv[4].startswith("0xfffffff") else (ofs[i + 1] - ova)
    if len(sys.argv) > 4 and sys.argv[4].startswith("0xfffffff"):
        nva = int(sys.argv[4], 0)
        osize = ofs[i + 1] - ova
    if len(sys.argv) > 5:
        osize = int(sys.argv[5], 0)
    j = bisect.bisect_right(nfs, nva) - 1
    nsize = (nfs[j + 1] - nva) if j >= 0 and nfs[j] == nva else 0
    if len(sys.argv) > 6:
        nsize = int(sys.argv[6], 0)
    print("== OLD %#x size %#x -> NEW %#x size %#x (map %#x)" % (ova, osize, nva, nsize, fmap.get(ova, 0)))
    ol, on = normalize(om, ova, osize, fmap, other_m=nm)
    nl, nn = normalize(nm, nva, nsize, fmap, other_m=om)
    # diff sur les lignes normalisées ; imprimer avec adresses et notes
    sm = difflib.SequenceMatcher(None, ol, nl, autojunk=False)
    def show(lines, notes, lo, hi, tag):
        out = []
        for k in range(lo, hi):
            out.append("  %s %3d %-46s%s" % (tag, k, lines[k], notes.get(k, "")))
        return out
    ndiff = 0
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag == "equal":
            continue
        ndiff += max(i2 - i1, j2 - j1)
        print("@@ %s old[%d:%d] new[%d:%d]" % (tag, i1, i2, j1, j2))
        for l in show(ol, on, i1, i2, "-"):
            print(l)
        for l in show(nl, nn, j1, j2, "+"):
            print(l)
    print("== %d lignes normalisées old, %d new, %d changées (approx)" % (len(ol), len(nl), ndiff))


if __name__ == "__main__":
    main()
