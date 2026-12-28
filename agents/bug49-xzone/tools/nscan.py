#!/usr/bin/env python3
"""nscan.py - sweep N (doclist fill) for the VACUUM-smuggled bug 49 PoC in
the XZone sim and report the NBWRITE owner / neighbour layout.

usage: nscan.py <out.txt> <n1> [<n2> ...]     (or a range a:b:step)
For each N: builds the DB with gen_vac (default query), runs sim49 with
NB_TRACE=1, parses the first NBWRITE colcopy + chunk_live + after_blocks.
Lines: N req block zone chunk bidx off len end beyond_block after live
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
AG = os.path.dirname(HERE)
sys.path.insert(0, AG)
import exp  # noqa: E402


def parse(err):
    lines = err.splitlines()
    col = live = after = None
    for i, l in enumerate(lines):
        if l.startswith("NBWRITE tag=colcopy") and col is None:
            col = dict(re.findall(r"(\w+)=([^\s]+)", l))
            for l2 in lines[i + 1:i + 3]:
                if l2.startswith("NBWRITE chunk_live"):
                    live = l2.split(":", 1)[1].strip() if ":" in l2 else ""
                if l2.startswith("NBWRITE after_blocks"):
                    after = l2.split(":", 1)[1].strip() if ":" in l2 else ""
            break
    return col, live, after


def main():
    a = sys.argv[1:]
    out = a[0]
    ns = []
    for x in a[1:]:
        if ":" in x:
            p = [int(v) for v in x.split(":")]
            ns.extend(range(p[0], p[1] + 1, p[2] if len(p) > 2 else 1))
        else:
            ns.append(int(x))
    f = open(out, "w")
    for n in ns:
        db = exp.build_case("scan_%d" % n, n)
        p = exp.run_case(db, name="scan_%d" % n)
        col, live, after = parse(p.stderr)
        # keep the logs dir small: the summary line is in <out.txt>
        for ext in (".err", ".out"):
            try:
                os.remove(os.path.join(exp.LOGS, "scan_%d%s" % (n, ext)))
            except OSError:
                pass
        if col:
            row = ("N=%-5d req=%-5s block=%-5s %-5s chunk=%-3s bidx=%-3s off=%-5s len=%-5s "
                   "end=%-6s beyond=%-5s | after: %s | live: %s") % (
                n, col.get("req"), col.get("block"), col.get("zone"), col.get("chunk"),
                col.get("bidx"), col.get("off"), col.get("len"), col.get("end"),
                col.get("beyond_block"), after, live)
        else:
            row = "N=%-5d NO NBWRITE (rc=%d lines=%d)" % (n, p.returncode, len(p.stderr.splitlines()))
        print(row)
        f.write(row + "\n")
        f.flush()
    f.close()


if __name__ == "__main__":
    main()
