#!/usr/bin/env python3
"""Key facts for the CoreTrust / AMFI 27.3 -> 27.4b1 diff (Nobreak, IA 'coretrust-diff').

Print:
  - sha256 of the extracted kexts (27.3 vs 27.3.1 identity)
  - CoreTrust function count + changed pairs (27.3 -> 27.4b1)
  - the 7-pointer coretrust_t interface table decoded from __DATA_CONST.__const
  - AMFI's 9 imports that resolve into CoreTrust text (27.3 and 27.4b1)

Run from the workspace root with a Python that has capstone:
  /tmp/coretrust-venv/bin/python Nobreak/agents/coretrust-274b1/tools/facts.py
"""
import hashlib
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import kext_diff as kd  # noqa: E402

ROOT = os.path.abspath(os.path.join(HERE, "..", "..", "..", ".."))
KEXTS = os.path.join(ROOT, "lab", "13pro", "kexts")
BASE = 0xFFFFFFF007004000
VERS = ["27.3-24C69", "27.3.1-24C101", "27.4b1-24D5036h"]


def sha(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def dec_ptr(v, dst):
    """Decode the two chained-pointer forms seen in the kext files."""
    if v == 0:
        return None
    if (v >> 63) & 1:  # arm64e auth rebase: 32-bit target
        return BASE + (v & 0xFFFFFFFF)
    t = v & ((1 << 43) - 1)  # arm64e rebase: 43-bit target
    return BASE + t if t else None


def main():
    print("== sha256")
    for name in ("CoreTrust", "AMFI"):
        for v in VERS:
            p = os.path.join(KEXTS, "%s.%s.macho" % (v, name))
            print("  %-6s %-20s %s" % (name, v, sha(p)))

    print("\n== CoreTrust 27.3 -> 27.4b1 changed functions")
    old = kd.Kext(os.path.join(KEXTS, "27.3-24C69.CoreTrust.macho"))
    new = kd.Kext(os.path.join(KEXTS, "27.4b1-24D5036h.CoreTrust.macho"))
    print("  funcs: %d -> %d ; text end: %#x -> %#x" % (
        len(old.funcs), len(new.funcs), old.text_end, new.text_end))
    for tag, oi, ni in kd.pair_functions(old, new):
        if tag == "equal":
            continue
        oa = old.funcs[oi] if oi is not None else None
        na = new.funcs[ni] if ni is not None else None
        print("  %-7s F%-3s %#x (%d B) -> F%-3s %#x (%d B)" % (
            tag,
            oi if oi is not None else "-", oa or 0, old.size.get(oa, 0) if oa else 0,
            ni if ni is not None else "-", na or 0, new.size.get(na, 0) if na else 0))

    print("\n== coretrust_t interface table (CoreTrust __DATA_CONST.__const, 7 pointers)")
    # The table sits just after the OID arrays; find the first run of 7 consecutive
    # encoded pointers that all resolve to CoreTrust function starts.
    const = [s for s in old.sects if s[0] == "__DATA_CONST" and s[1] == "__const"][0]
    _, _, caddr, csize, coff, _ = const
    for i in range(0, csize - 7 * 8, 8):
        vals = struct.unpack_from("<7Q", old.data, coff + i)
        tg = [dec_ptr(v, 0) for v in vals]
        if all(t is not None and t in old.func_idx for t in tg):
            print("  at __const+0x%x:" % i)
            for j, t in enumerate(tg):
                print("    [%d] F%-3d %#x" % (j, old.func_idx[t], t))
            break

    print("\n== AMFI imports resolving into CoreTrust text")
    for ver in ("27.3-24C69", "27.4b1-24D5036h"):
        ct = kd.Kext(os.path.join(KEXTS, "%s.CoreTrust.macho" % ver))
        lo = ct.funcs[0]
        hi = ct.text_end
        amfi = kd.Kext(os.path.join(KEXTS, "%s.AMFI.macho" % ver))
        hits = []
        for addr, st in sorted(amfi.stub_map.items(), key=lambda kv: kv[1]["idx"]):
            raw = st["raw"]
            if raw is None:
                continue
            tgt = BASE + (raw & 0xFFFFFFFF)
            if lo <= tgt < hi:
                fi = ct.func_idx.get(tgt)
                hits.append((st["idx"], "F%s" % fi if fi is not None else "?", tgt))
        print("  %s: %s" % (ver, ", ".join("stub#%d->%s" % (i, f) for i, f, _ in hits)))
        print("    full: %s" % ", ".join("%s@%#x" % (f, t) for _, f, t in hits))


if __name__ == "__main__":
    main()
