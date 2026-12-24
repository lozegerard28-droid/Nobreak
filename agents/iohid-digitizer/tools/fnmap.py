#!/usr/bin/env python3
"""Correspondance complète des fonctions IOHIDFamily 27.3 -> 27.4b1.

- fonctions 'modified' : table core (agents/kernel-274-diff/core/...tsv)
- fonctions inchangées : empreinte des mots 32 bits avec immédiats PC-relatifs neutralisés
- retourne dict old_va -> new_va et dict new_va -> old_va
"""
import bisect, hashlib, struct, sys
sys.path.insert(0, "/workspace/chats/1649b7e087be247c5252312a/Nobreak/agents/kernel-nday")
from kexttool import MachO  # noqa: E402

TSV = "/workspace/chats/1649b7e087be247c5252312a/Nobreak/agents/kernel-274-diff/core/core_com.apple.iokit.IOHIDFamily.tsv"


def _mask(w):
    op = w >> 26
    if op in (0b100101, 0b000101):          # BL / B
        return w & 0xFC000000
    if (w & 0x9F000000) in (0x90000000, 0x10000000):  # ADRP / ADR
        return w & 0x9F00001F
    if (w & 0xFF000000) in (0x18000000, 0x58000000):  # LDR literal (32/64)
        return w & 0xFF00001F
    if (w & 0xFF000000) in (0x98000000, 0xD8000000):  # PRFM literal
        return w & 0xFF00001F
    if (w & 0x7F000000) == 0x14000000 and (w & 0x1F000000) == 0x14000000:  # B/BL with op bits
        return w & 0xFC000000
    return w


def fingerprint(m, va, size):
    b = m.read_va(va, size)
    if b is None:
        return None
    out = []
    for i in range(0, len(b) - 3, 4):
        w = struct.unpack_from("<I", b, i)[0]
        out.append(_mask(w))
    return hashlib.sha1(struct.pack("<%dI" % len(out), *out)).hexdigest()


def ranges(m):
    fs = m.funcs()
    return [(fs[i], (fs[i + 1] if i + 1 < len(fs) else fs[i] + 0x40) - fs[i]) for i in range(len(fs))]


def build(om, nm, tsv=TSV):
    omap = {}
    n2o = {}
    for line in open(tsv):
        p = line.rstrip("\n").split("\t")
        if len(p) >= 3 and p[0] == "modified":
            o, n = int(p[1], 16), int(p[2], 16)
            omap[o] = n; n2o[n] = o
    oh = {}
    for va, sz in ranges(om):
        h = fingerprint(om, va, sz)
        oh.setdefault(h, []).append((va, sz))
    matched = 0
    for va, sz in ranges(nm):
        if va in n2o:
            continue
        h = fingerprint(nm, va, sz)
        cand = [x for x in oh.get(h, []) if x[0] not in omap and x[1] == sz]
        if len(cand) == 1:
            omap[cand[0][0]] = va; n2o[va] = cand[0][0]; matched += 1
    return omap, n2o, matched


if __name__ == "__main__":
    om, nm = MachO(sys.argv[1]), MachO(sys.argv[2])
    omap, n2o, matched = build(om, nm)
    print("old funcs %d, new funcs %d, mappées %d (hash %d)" % (len(ranges(om)), len(ranges(nm)), len(omap), matched))
    print("non mappées old:", len([1 for v, _ in ranges(om) if v not in omap]), "new:", len([1 for v, _ in ranges(nm) if v not in n2o]))
