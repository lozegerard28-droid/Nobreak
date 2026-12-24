#!/usr/bin/env python3
"""Outils d'analyse IOHIDFamily 27.3 -> 27.4b1 (lecture seule).

Sous-commandes :
  info   <macho> <va>                 chaînes/data/cibles d'appel d'une fonction
  diff   <old.macho> <new.macho> <old_va>   diff normalisé old -> new (via table core)
  calls  <old.macho> <new.macho> <old_va>   comparaison des appelants/appelés
  strings <macho> <motif...>          chaînes de __TEXT.__cstring

La table de correspondance vient de agents/kernel-274-diff/core/core_com.apple.iokit.IOHIDFamily.tsv.
"""
import bisect
import difflib
import hashlib
import re
import struct
import sys

sys.path.insert(0, "/workspace/chats/1649b7e087be247c5252312a/Nobreak/agents/kernel-nday")
from kexttool import MachO  # noqa: E402
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM, CS_OP_IMM, CS_OP_REG, CS_OP_MEM  # noqa: E402

TSV = "/workspace/chats/1649b7e087be247c5252312a/Nobreak/agents/kernel-274-diff/core/core_com.apple.iokit.IOHIDFamily.tsv"
M64 = 0xFFFFFFFFFFFFFFFF


def load_map(tsv=TSV):
    m = {}
    for line in open(tsv):
        p = line.rstrip("\n").split("\t")
        if len(p) >= 3 and p[0] == "modified":
            m[int(p[1], 16)] = int(p[2], 16)
    return m


def read_cstr(m, va):
    b = m.read_va(va, 200)
    if b is None:
        return None
    out = []
    for x in b:
        if 0x20 <= x < 0x7F or x in (9, 10, 13):
            out.append(chr(x))
        elif x == 0:
            break
        else:
            return None
    s = "".join(out)
    return s if len(s) >= 3 else None


def read_qword(m, va):
    b = m.read_va(va, 8)
    if b is None or len(b) < 8:
        return None
    return struct.unpack("<Q", b)[0]


def fsize(m, va):
    fs = m.funcs()
    i = bisect.bisect_right(fs, va) - 1
    if i < 0:
        return 0
    return (fs[i + 1] if i + 1 < len(fs) else va + 0x100) - fs[i]


_MD = Cs(CS_ARCH_ARM64, CS_MODE_ARM)


def _mnh(m, va):
    """Empreinte de la séquence de mnémoniques d'une fonction (indépendante des adresses)."""
    sz = fsize(m, va)
    b = m.read_va(va, sz)
    h = hashlib.sha1()
    for ins in _MD.disasm(b, va):
        h.update(ins.mnemonic.encode() + b";")
    return h.hexdigest()[:10]


def label_target(m, tgt, fmap, is_old):
    fs = m.funcs()
    i = bisect.bisect_right(fs, tgt) - 1
    if i < 0 or fs[i] != tgt:
        return "EXT:%#x" % tgt
    if is_old:
        if tgt in fmap:
            return "MOD:%#x" % tgt
    else:
        inv = {v: k for k, v in fmap.items()}
        if tgt in inv:
            return "MOD:%#x" % inv[tgt]
    return "H:%s" % _mnh(m, tgt)


def analyze(m, func_va, fmap=None, is_old=True):
    """Balaye une fonction : renvoie (instructions, infos)."""
    size = fsize(m, func_va)
    b = m.read_va(func_va, size)
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    md.detail = True
    reg = {}
    infos = []  # (idx, kind, detail, insn)
    lines = []
    for k, ins in enumerate(md.disasm(b, func_va)):
        mn, op = ins.mnemonic, ins.op_str
        ops = ins.operands
        kind = None
        detail = ""
        if mn == "adrp" and len(ops) == 2 and ops[0].type == CS_OP_REG and ops[1].type == CS_OP_IMM:
            reg[ops[0].reg] = ops[1].imm & M64
        elif mn in ("add", "ldr") and ops:
            if mn == "add" and len(ops) == 3 and ops[0].type == CS_OP_REG and ops[1].type == CS_OP_REG and ops[2].type == CS_OP_IMM:
                base = reg.get(ops[1].reg)
                if base is not None:
                    p = (base + ops[2].imm) & M64
                    reg[ops[0].reg] = p
                    s = read_cstr(m, p)
                    kind, detail = ("STR", s[:80]) if s else ("DATA", "%#x" % p)
            elif mn == "ldr" and len(ops) == 2 and ops[1].type == CS_OP_MEM:
                base = reg.get(ops[1].mem.base)
                if base is not None and ops[1].mem.index == 0:
                    p = (base + ops[1].mem.disp) & M64
                    s = read_cstr(m, p)
                    if s:
                        kind, detail = "STR", s[:80]
                    else:
                        # peut-être un pointeur data (vtable/const)
                        q = read_qword(m, p)
                        kind, detail = "DATA", "%#x (q=%s)" % (p, ("%#x" % q) if q is not None else "?")
        tgt = None
        if mn in ("b", "bl") or mn.startswith(("b.", "cbz", "cbnz", "tbz", "tbnz")):
            for o in ops:
                if o.type == CS_OP_IMM:
                    tgt = o.imm & M64
        if tgt is not None:
            if func_va <= tgt < func_va + size:
                detail = "L%+#x" % (tgt - func_va); kind = "LOC"
            else:
                fs = m.funcs()
                i = bisect.bisect_right(fs, tgt) - 1
                if i >= 0 and fs[i] == tgt:
                    kind, detail = "CALL", "%#x" % tgt
                else:
                    kind, detail = "EXT", "%#x" % tgt
        # ligne normalisée : neutralise cibles internes/externes
        if tgt is not None and kind in ("CALL", "EXT"):
            canon = label_target(m, tgt, fmap, is_old) if fmap is not None else detail
            lines.append("%-7s %s <%s>" % (mn, op.rsplit("#", 1)[0] if "#" in op else op, canon))
        elif tgt is not None and kind == "LOC":
            lines.append("%-7s L%+#x" % (mn, tgt - func_va))
        else:
            op_n = re.sub(r"0xfffffff[0-9a-f]+", "<K>", op)
            lines.append("%-7s %s" % (mn, op_n))
        if kind:
            infos.append((k, kind, detail, "%#x: %s %s" % (ins.address, mn, op)))
    return lines, infos


def cmd_info(m, va, fmap=None):
    lines, infos = analyze(m, va, fmap)
    print("== fonction %#x (%d instructions, %d o)" % (va, len(lines), len(lines) * 4))
    seen = set()
    for k, kind, detail, ins in infos:
        key = (kind, detail)
        if kind in ("STR", "DATA", "EXT") and key not in seen:
            seen.add(key)
            print("   [%3d] %-4s %s" % (k, kind, detail))
    calls = {}
    for k, kind, detail, ins in infos:
        if kind == "CALL":
            calls[detail] = calls.get(detail, 0) + 1
    print("   appels directs:", ", ".join("%s x%d" % (c, n) for c, n in sorted(calls.items())))


def cmd_diff(om, nm, ova):
    fmap = load_map()
    nva = fmap.get(ova, 0)
    print("== DIFF old %#x -> new %#x (map %#x)" % (ova, nva, nva))
    ol, oi = analyze(om, ova, fmap, is_old=True)
    nl, ni = analyze(nm, nva, fmap, is_old=False)
    sm = difflib.SequenceMatcher(None, ol, nl, autojunk=False)
    nd = 0
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag == "equal":
            continue
        nd += max(i2 - i1, j2 - j1)
        print("@@ %s old[%d:%d] new[%d:%d]" % (tag, i1, i2, j1, j2))
        for k in range(i1, i2):
            print("  - %3d %s" % (k, ol[k]))
        for k in range(j1, j2):
            print("  + %3d %s" % (k, nl[k]))
    print("== old %d insns, new %d insns, ~%d changées (ratio %.3f)" % (
        len(ol), len(nl), nd, 1 - nd / max(len(ol), len(nl), 1)))


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        return
    cmd = sys.argv[1]
    if cmd == "info":
        m = MachO(sys.argv[2])
        cmd_info(m, int(sys.argv[3], 0), load_map())
    elif cmd == "diff":
        om, nm = MachO(sys.argv[2]), MachO(sys.argv[3])
        cmd_diff(om, nm, int(sys.argv[4], 0))
    elif cmd == "strings":
        m = MachO(sys.argv[2])
        pats = [p.lower() for p in sys.argv[3:]]
        sec = None
        for s in m.sects:
            if s[1] == "__cstring":
                sec = s
        _, _, addr, size, off = sec
        b = m.data[off:off + size]
        for mt in re.finditer(rb"[\x20-\x7e\t\n\r]{4,}", b):
            t = mt.group().decode("ascii", "replace")
            if not pats or any(p in t.lower() for p in pats):
                print("%#015x %r" % (addr + mt.start(), t))


if __name__ == "__main__":
    main()
