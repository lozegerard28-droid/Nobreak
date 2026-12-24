#!/usr/bin/env python3
"""cfg_dump.py - disassemble a CoreTrust function with RESOLVED branch targets.

Avoids manual address arithmetic: every b/b.cond/cbz/cbnz/tbz/tbnz/bl target is
resolved to a text-relative offset (text+0x...) and annotated in-line.

Usage:
  cfg_dump.py FUNC_START [FUNC_END] [--text sections/textexec___text.bin]
  cfg_dump.py 0x4668 0x47b0
Requires meta.json next to the sections dir (for text_addr).
"""
import argparse
import json
import os

import capstone

BRANCHES = {"b", "bl", "cbz", "cbnz", "tbz", "tbnz", "b.eq", "b.ne", "b.hs", "b.lo",
            "b.hi", "b.ls", "b.ge", "b.lt", "b.gt", "b.le", "b.cc", "b.cs", "b.mi",
            "b.pl", "b.vs", "b.vc", "b.al", "b.nv"}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("start")
    ap.add_argument("end", nargs="?")
    ap.add_argument("--dir", default="/tmp/ct/extracted/27.3_24C69")
    args = ap.parse_args()

    meta = json.load(open(os.path.join(args.dir, "meta.json")))
    ta = int(meta["text_addr"], 16)
    ent = meta["sections"]["__TEXT_EXEC.__text"]
    data = open(os.path.join(args.dir, ent["file"]), "rb").read()
    funcs = meta["functions"]

    start = int(args.start, 16)
    if args.end:
        end = int(args.end, 16)
    else:
        import bisect
        i = bisect.bisect_right(funcs, start)
        end = funcs[i] if i < len(funcs) else start + 0x400

    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    insns = list(md.disasm(data[start:end], ta + start))
    addrs = {i.address - ta for i in insns}
    # also map any text offset for out-of-function targets
    def fmt(t):
        off = t - ta
        tag = ""
        if not (start <= off < end):
            import bisect
            i = bisect.bisect_right(funcs, off) - 1
            tag = f"  ; → text+{off:#x} (fonct {funcs[i]:#x})" if i >= 0 else f"  ; → text+{off:#x}"
        else:
            tag = f"  ; → +{off - start:#x}"
        return tag

    print(f"== func [{start:#x}, {end:#x})  size={end - start:#x} ==")
    for i in insns:
        off = i.address - ta
        line = f"{off:#08x}  {i.mnemonic:8s} {i.op_str}"
        if i.mnemonic in BRANCHES:
            # target = last operand for cbz/cbnz/tbz/tbnz, only operand otherwise
            ops = [o.strip() for o in i.op_str.split(",")]
            if ops and ops[-1].startswith("#"):
                try:
                    t = int(ops[-1][1:], 16)
                    line += fmt(t)
                except ValueError:
                    pass
        print(line)


if __name__ == "__main__":
    main()
