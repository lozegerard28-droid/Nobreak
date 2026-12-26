#!/usr/bin/env python3
"""form_c.py - list the indirect-call sites in the 4-arg target universe shaped like the IOKit
dispatcher ___IOUSBDeviceDataRelease (0x18f3b81c8): fn(A, B, PTR, 1) where x3 = ONE and x2 is a
pointer/function-pointer-like value (loaded from [A0+..], from the stack, = A0, or unknown).
Reads agents/sqllog-static/out/scan_sqllog.tsv (read-only) -> out/x2_formc.tsv + out/x2_formc.txt."""
import os, sys, collections
HERE = os.path.dirname(os.path.abspath(__file__))
AGENT = os.path.dirname(HERE)
REPO = os.path.abspath(os.path.join(AGENT, "..", ".."))
sys.path.insert(0, os.path.join(REPO, "agents", "step3-scan", "scripts"))
from lookup import Lookup
OUT = os.path.join(AGENT, "out")
SQ = os.path.join(REPO, "agents", "sqllog-static", "out", "scan_sqllog.tsv")

def main():
    L = Lookup()
    rows = [l.rstrip("\n").split("\t") for l in open(SQ)][1:]
    out = []; seen = set()
    for r in rows:
        if r[0] != "CALL": continue
        tc = r[6]; a = r[7].split("|")
        if tc.startswith("bl#"): continue
        if len(a) < 4 or a[3] != "ONE": continue
        x2 = a[2]
        if x2 in ("STR", "DB", "ONE", "C"): continue
        if not (x2.startswith(("VQ", "SQ", "GQ", "AQ", "AW", "VV")) or x2 in ("A0", "U", "SP") or x2.startswith("L(")):
            continue
        key = (r[1], r[4], tc, r[7])
        if key in seen: continue
        seen.add(key)
        sym = L.sym(int(r[1])) if False else r[3]
        target_sym = L.sym(int(tc.split("+")[0])) if False else tc
        out.append((r[1], r[2], r[3], r[4], r[5], tc, target_sym, r[7]))
    with open(os.path.join(OUT, "x2_formc.tsv"), "w") as f:
        f.write("T\timg\tsym\tsite\tmn\ttc\tx3\targs\n")
        for o in out: f.write("0x%x\t%s\t%s\t0x%x\t%s\t%s\t%s\t%s\n" % (int(o[0]), o[1], o[2], int(o[3]), o[4], o[5], "ONE", o[7]))
    with open(os.path.join(OUT, "x2_formc.txt"), "w") as f:
        for o in out:
            f.write("T=0x%x %s %s | site=0x%x %s tc=%s | args=%s\n" % (int(o[0]), o[1], o[2], int(o[3]), o[4], o[5], o[7]))
    print("form_c rows=%d" % len(out))

if __name__ == "__main__":
    main()
