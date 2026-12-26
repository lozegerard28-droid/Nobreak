#!/usr/bin/env python3
"""scan_sqllog.py — scan the 4 339 portable signed targets under the xSqllog call shape:
   fn(x0 = A0 chosen 64-bit, x1 = db (sqlite3*), x2 = STR (zExpanded heap string, attacker SQL text),
      x3 = ONE = 1), x4..x7 unknown.
Reuses the linear symbolic tracer of agents/step3-scan/scripts/lib3.py (read-only import).
Writes out/scan_sqllog.tsv (all calls/stores), out/sqllog_interesting.txt, out/sqllog_summary.txt.
"""
import os, sys, time, collections
HERE = os.path.dirname(os.path.abspath(__file__))
AGENT = os.path.dirname(HERE)
REPO = os.path.abspath(os.path.join(AGENT, "..", ".."))
sys.path.insert(0, os.path.join(REPO, "agents", "step3-scan", "scripts"))
import lib3
lib3.DSC_DIR = os.environ.get("SQLLOG_DSC", "/tmp/sqllog-static/dsc")
OUT = os.path.join(AGENT, "out")

def cat(e, depth=0):
    """Classify an expression under the xSqllog shape."""
    if depth > 8 or e is None:
        return "U"
    k = e[0]
    if k == "A":
        return {0: "A0", 1: "DB", 2: "STR", 3: "ONE"}.get(e[1], "U")
    if k == "C":
        return "C"
    if k == "ADD":
        return cat(e[1], depth + 1)
    if k == "SP":
        return "SP"
    if k == "L":
        base = cat(e[1], depth + 1)
        w = "W" if e[3] else "Q"
        if base == "A0":
            return "V" + w + "+0x%x" % e[2]
        if base == "DB":
            return "D" + w + "+0x%x" % e[2]
        if base == "STR":
            return "S" + w + "+0x%x" % e[2]
        if base == "C":
            return "G" + w + "+0x%x" % e[2]
        if base in ("V64+0x0",):
            return "VV" + w
        return "L(" + base + ")" + w
    if k == "UNK":
        return "U"
    return "?"

def target_cat(t):
    if t[0] == "C":
        return "bl#0x%x" % t[1]
    return cat(t)

def main():
    t0 = time.time()
    os.makedirs(OUT, exist_ok=True)
    imgs = lib3.load_images()
    tgts = lib3.load_targets()
    ranges = []
    for name, im in imgs.items():
        for start, end, off, seg, sec in im.sections:
            ranges.append((start, end, im))
    ranges.sort(key=lambda x: x[0])
    def find_img(va):
        lo, hi = 0, len(ranges)
        while lo < hi:
            mid = (lo + hi) // 2
            if ranges[mid][0] <= va:
                lo = mid + 1
            else:
                hi = mid
        for i in (lo - 1, lo - 2):
            if 0 <= i < len(ranges) and ranges[i][0] <= va < ranges[i][1]:
                return ranges[i][2]
        return None
    rows = []
    nfun = 0; missing = collections.Counter()
    for t in sorted(tgts):
        d = tgts[t]
        im = find_img(t)
        if im is None:
            missing[d["owner"]] += 1; continue
        if im.text_va is None or not (im.text_va <= t < im.text_hi):
            missing[d["owner"] + ":nottext"] += 1; continue
        end = im.func_end(t)
        if end <= t:
            end = t + 4 * 420
        calls, stores = lib3.trace_func(im, t, end, max_insn=420)
        nfun += 1
        sym = d["symbol"]
        for (va, mn, tgt, args) in calls:
            a = [cat(x) for x in args]
            tc = target_cat(tgt)
            rows.append(("CALL", t, im.name, sym, va, mn, tc, "|".join(a)))
        for (va, mn, base, off, srcs) in stores:
            bc = cat(base)
            sc = ",".join(cat(x) for x in srcs)
            rows.append(("STORE", t, im.name, sym, va, mn, "%s+0x%x" % (bc, off), sc))
    # write all rows
    with open(os.path.join(OUT, "scan_sqllog.tsv"), "w") as f:
        f.write("kind\tT\timg\tsym\tsite\tmn\ttarget_or_base\tsrc_or_args\n")
        for r in rows:
            f.write("\t".join(str(x) for x in r) + "\n")
    # selection helpers
    def is_mem(e):
        return e.startswith(("VQ", "VW", "VV", "AQ", "AW")) or e in ("A0",)
    interesting = collections.defaultdict(list)
    for r in rows:
        kind = r[0]
        if kind == "STORE":
            base = r[6]; src = r[7]
            if base.startswith("A0") or base.startswith("G"):
                for s in src.split(","):
                    if s in ("STR", "DB", "ONE"):
                        interesting["STORE_%s_at_%s" % (s, "A0" if base.startswith("A0") else "G")].append(r)
                    elif s.startswith("V"):
                        interesting["STORE_A0LOAD"].append(r)
            if base.startswith("DB"):
                interesting["STORE_TO_DB_FIELD"].append(r)
            if base.startswith("G"):
                interesting["STORE_TO_GLOBAL"].append(r)
        else:
            tc = r[6]; a = r[7].split("|")
            if tc.startswith(("V", "AQ", "AW", "VV")) or tc in ("A0", "U", "?"):
                # indirect call: target from A0 memory or unknown
                if tc.startswith(("V", "VV")) or tc in ("AQ", "AW"):
                    interesting["DISPATCH_FROM_A0"].append(r)
            if "STR" in a[:6] or "ONE" in a[:4]:
                interesting["CALL_WITH_STR_OR_ONE"].append(r)
            if a[0] in ("STR", "DB", "ONE") or a[0].startswith(("V", "S")):
                interesting["CALL_X0_SPECIAL"].append(r)
    with open(os.path.join(OUT, "sqllog_interesting.txt"), "w") as f:
        for k in sorted(interesting):
            lst = interesting[k]
            f.write("#### %s (%d)\n" % (k, len(lst)))
            seen = set()
            for r in lst:
                key = (r[1], r[5], r[6], r[7])
                if key in seen:
                    continue
                seen.add(key)
                f.write("  %s T=0x%x %s [%s] site=0x%x %s %s\n" % (r[2], r[1], r[3], r[4], r[4], r[6], r[7]))
            f.write("\n")
    with open(os.path.join(OUT, "sqllog_summary.txt"), "w") as f:
        f.write("images=%d functions_scanned=%d targets=%d rows=%d\n" % (len(imgs), nfun, len(tgts), len(rows)))
        f.write("missing=%s\n" % dict(missing))
        for k in sorted(interesting):
            f.write("%s: %d\n" % (k, len(interesting[k])))
        f.write("elapsed=%.1fs\n" % (time.time() - t0))
    print(open(os.path.join(OUT, "sqllog_summary.txt")).read())

if __name__ == "__main__":
    main()
