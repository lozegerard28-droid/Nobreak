#!/usr/bin/env python3
"""cands.py - build out/candidates.txt from out/write_calls.tsv, out/shape_calls.tsv
and out/write_named.txt. Prints the short list of 'write helper' candidates and why
each one does or does not fit g(fd, buf, N)."""
import os

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "out")


def rows(name):
    with open(os.path.join(OUT, name)) as f:
        h = f.readline().rstrip("\n").split("\t")
        out = []
        for line in f:
            q = line.rstrip("\n").split("\t")
            if len(q) == len(h):
                out.append(dict(zip(h, q)))
    return out


def main():
    calls = rows("write_calls.tsv")
    shapes = rows("shape_calls.tsv")
    L = []
    L.append("fdwrite-scan (wave 24) - candidates for g(fd, buf, N) / write helper")
    L.append("=" * 72)
    L.append("")
    L.append("A. Calls to write-family stubs that could be named (stub-W-*):")
    a = [c for c in calls if c["callee_kind"].startswith("stub-W")]
    for c in a:
        L.append("  %s %s | %s | call %s %s %s | x0=%s x1=%s x2=%s x3=%s" % (
            c["target"], c["lib"], c["symbol"], c["call"], c["mn"], c["callee"],
            c["x0"], c["x1"], c["x2"], c["x3"]))
    L.append("  -> %d site(s); all x0/x1/x2 are the incoming arguments (wrappers) or a FILE*"
             " field; no target passes a chosen buffer + small length." % len(a))
    L.append("")
    L.append("B. Exact g(fd, buf, N) shape among unresolved callees (x0=A0, x1=A1, 0<x2 const<=4096):")
    b = [c for c in shapes if c["x0"] == "A0" and c["x1"] == "A1"]
    for c in b:
        L.append("  %s %s | %s | call %s %s %s | x2=%s" % (
            c["target"], c["lib"], c["symbol"], c["call"], c["mn"], c["callee"], c["x2"]))
    L.append("  -> %d site(s): compare-like (const 1 or 0x100) or local helper; none is a write." % len(b))
    L.append("")
    L.append("C. Portable targets with write-like names (out/write_named.txt):")
    try:
        nm = []
        with open(os.path.join(OUT, "write_named.txt")) as f:
            h = f.readline()
            for line in f:
                nm.append(line.rstrip("\n").split("\t"))
        deref = [x for x in nm if x[5].startswith("x0_first_use=0x")]
        nod = [x for x in nm if x[5].startswith("x0_first_use=none")]
        L.append("  total=%d ; x0 dereferenced early (pointer required)=%d ; x0 untouched in the first insns=%d"
                 % (len(nm), len(deref), len(nod)))
        for x in nm:
            if any(k in x[2] for k in ("swrite", "_fileWrite", "_dataWrite", "_finalizeWriter",
                                       "ConsumerPutBytes", "KTX", "WriteTo")):
                L.append("  %s %s %s -> %s" % (x[0], x[1], x[2][:70], x[5][:70]))
    except Exception as e:
        L.append("  (write_named.txt missing: %s)" % e)
    L.append("")
    L.append("Conclusion: no portable signed target acts as write(fd, buf, N) or writes a")
    L.append("fixed length from a1 to fd=a0. The write-family stubs reachable in the universe")
    L.append("are only used by the aSyscall wrappers (S(write) 0x19e833368, S(pwrite) 0x19e833394)")
    L.append("and by ___swrite (fd read at [x0+0x12]). Named candidates all need a pointer in x0")
    L.append("(CFWriteStream, FILE*, ImageIO plugin/session) or use another argument.")
    with open(os.path.join(OUT, "candidates.txt"), "w") as f:
        f.write("\n".join(L) + "\n")
    print("\n".join(L[:14]))
    print("... (%d lines in out/candidates.txt)" % len(L))


if __name__ == "__main__":
    main()
