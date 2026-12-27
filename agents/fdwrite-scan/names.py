#!/usr/bin/env python3
"""names.py - list the portable signed targets whose symbol looks write-like and
show whether the function dereferences x0 (pointer required) before using it.

Output: out/write_named.txt
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lib

PAT = re.compile(r"(write|putbytes|put_bytes|append|emit|dump|flush|fput|puts|send|store)", re.I)
X0_DEREF = re.compile(r"\[x0[,\]]|\[x0,")


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    out = os.path.join(out_dir := os.path.join(here, "out"), "write_named.txt")
    w = lib.World().preload()
    seen = set()
    lines = []
    with open(lib.AUTH_TSV) as f:
        f.readline()
        for line in f:
            q = line.rstrip("\n").split("\t")
            if len(q) < 6:
                continue
            tva = int(q[3], 16)
            owner, sym = q[4], q[5]
            if tva in seen:
                continue
            seen.add(tva)
            if not PAT.search(sym):
                continue
            im = w.img(owner)
            if im is None or not im.text:
                continue
            fs = im.func_start(tva) or tva
            fe = im.func_end(fs) or fs + 0x40
            insns = lib.disasm_range(im, fs, fe, cap=0x200)
            # find the first instruction that dereferences x0 (pointer use)
            deref = None
            for a, m, o in insns[1:]:
                if X0_DEREF.search(o) and m in ("ldr", "ldrb", "ldrh", "ldrsh", "ldrsw", "ldur", "str", "strb", "strh", "stp", "ldp", "ldrsh", "ldrsb"):
                    deref = (a, m, o)
                    break
            nd = len(insns)
            lines.append("%s\t%s\t%s\tfunc=0x%x\tinsns=%d\tx0_first_use=%s" % (
                "0x%x" % tva, owner, sym, fs, nd,
                ("0x%x %s %s" % deref) if deref else "none-in-first-%d" % nd))
    with open(out, "w") as f:
        f.write("target\tlib\tsymbol\tfunc\tinsns\tx0_first_use\n")
        for l in lines:
            f.write(l + "\n")
    print("named write-like targets:", len(lines))
    for l in lines:
        print(l)


if __name__ == "__main__":
    main()
