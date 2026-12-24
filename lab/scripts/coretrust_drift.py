#!/usr/bin/env python3
"""coretrust_drift.py - compare two CoreTrust __text extractions without needing
LC_FUNCTION_STARTS (absent on iOS <= 17 kexts).

Method: linear ARM64 disassembly of __TEXT_EXEC.__text, immediate-normalized
instruction stream, SequenceMatcher over the two streams. Matched blocks align;
'replace'/'delete'/'insert' blocks are drift candidates. For builds that DO
carry function starts (meta.json), changed offsets are labelled with the
enclosing function.

Pipeline based on jaycetheog081-ux/coretrust-extraction (fetch/diff tooling);
this is an additive cross-version drift tool for Nobreak (IA 3).

Usage:
  coretrust_drift.py EXTRACT_A EXTRACT_B [--min-block 6] [--context 4]
"""
import argparse
import difflib
import json
import os
import re
import sys

import capstone

NUM = re.compile(r"0x[0-9a-fA-F]+|-?\b\d+\b")


def load(path):
    meta = json.load(open(os.path.join(path, "meta.json")))
    ent = meta["sections"].get("__TEXT_EXEC.__text")
    if not ent:
        sys.exit(f"no __TEXT_EXEC.__text in {path}")
    data = open(os.path.join(path, ent["file"]), "rb").read()
    return meta, data


def disasm(data, addr):
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    out = []
    for ins in md.disasm(data, addr):
        txt = f"{ins.mnemonic} {ins.op_str}"
        out.append((ins.address, NUM.sub("#", txt), txt))
    return out


def norm_stream(stream):
    return [s[1] for s in stream]


def func_label(meta, off):
    funcs = meta.get("functions") or []
    if not funcs:
        return None
    best = None
    for f in funcs:
        if f <= off:
            best = f
        else:
            break
    return f"text+{best:#x}" if best is not None else "before-first"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("a")
    ap.add_argument("b")
    ap.add_argument("--min-block", type=int, default=6)
    ap.add_argument("--context", type=int, default=4)
    args = ap.parse_args()

    ma, da = load(args.a)
    mb, db = load(args.b)
    aa = int(ma["text_addr"], 16)
    ab = int(mb["text_addr"], 16)
    print(f"A: {ma['version']} {ma['build']}  __text={len(da):#x} @ {aa:#x}  funcs={len(ma.get('functions') or [])}")
    print(f"B: {mb['version']} {mb['build']}  __text={len(db):#x} @ {ab:#x}  funcs={len(mb.get('functions') or [])}")

    sa = disasm(da, aa)
    sb = disasm(db, ab)
    na, nb = norm_stream(sa), norm_stream(sb)
    print(f"instructions: A={len(na)} B={len(nb)}")

    sm = difflib.SequenceMatcher(None, na, nb, autojunk=False)
    ops = sm.get_opcodes()
    # coalesce change runs separated by short equal gaps (fragmentation)
    merged = []
    gap = 0
    for tag, i1, i2, j1, j2 in ops:
        if tag == "equal":
            if merged and (i2 - i1) <= 24 and merged[-1][0] != "equal":
                # absorb small equal gap into the pending change region
                pt, pi1, pi2, pj1, pj2 = merged[-1]
                merged[-1] = (pt, pi1, i2, pj1, j2)
                gap = 0
                continue
            merged.append((tag, i1, i2, j1, j2))
        else:
            if merged and merged[-1][0] != "equal":
                pt, pi1, pi2, pj1, pj2 = merged[-1]
                merged[-1] = (pt, pi1, i2, pj1, j2)
            else:
                merged.append((tag, i1, i2, j1, j2))
    ops = merged
    n_change = sum(1 for t, *_ in ops if t != "equal")
    print(f"blocks: {len(ops)}  changed: {n_change}  ratio={sm.ratio():.4f}\n")

    for tag, i1, i2, j1, j2 in ops:
        if tag == "equal":
            continue
        if (i2 - i1) < args.min_block and (j2 - j1) < args.min_block:
            continue  # likely mis-decode noise
        a_off = sa[i1][0] - aa if i1 < len(sa) else None
        b_off = sb[j1][0] - ab if j1 < len(sb) else None
        la = func_label(ma, sa[i1][0] - aa) if i1 < len(sa) else "-"
        lb = func_label(mb, sb[j1][0] - ab) if j1 < len(sb) else "-"
        print(f"=== {tag.upper()}  A[{i1}:{i2}] ({i2 - i1} ins)  B[{j1}:{j2}] ({j2 - j1} ins)")
        if a_off is not None:
            print(f"    A {la} @{a_off:#x}:")
            for k in range(max(0, i1 - args.context), min(len(sa), i2 + args.context)):
                mark = "  " if i1 <= k < i2 else "· "
                print(f"      {mark}{sa[k][0] - aa:#08x}  {sa[k][2]}")
        if b_off is not None:
            print(f"    B {lb} @{b_off:#x}:")
            for k in range(max(0, j1 - args.context), min(len(sb), j2 + args.context)):
                mark = "  " if j1 <= k < j2 else "· "
                print(f"      {mark}{sb[k][0] - ab:#08x}  {sb[k][2]}")
        # second-level: only the lines that actually differ inside the block
        sub = difflib.SequenceMatcher(None, [x[1] for x in sa[i1:i2]],
                                      [x[1] for x in sb[j1:j2]], autojunk=False)
        deltas = [(t, a1, a2, b1, b2) for t, a1, a2, b1, b2 in sub.get_opcodes()
                  if t != "equal"]
        if deltas:
            print("    -- delta --")
            for t, a1, a2, b1, b2 in deltas:
                for k in range(a1, a2):
                    print(f"      - {sa[i1 + k][0] - aa:#08x}  {sa[i1 + k][2]}")
                for k in range(b1, b2):
                    print(f"      + {sb[j1 + k][0] - ab:#08x}  {sb[j1 + k][2]}")
        print()


if __name__ == "__main__":
    main()
