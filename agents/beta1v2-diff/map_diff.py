#!/usr/bin/env python3
"""Mappe les octets qui diffèrent entre deux kernelcaches (fileset) vers les entrées/sections.

Usage : python3 map_diff.py <old.bin> <new.bin> [agent_kernel_274_diff_dir]
Affiche : nb d'octets/runs différents, entrée + segment.section + vmaddr de chaque run,
et le diff par entrée (changed / text_changed / tailles / nfonctions) via parse_fileset.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def load_pf():
    cand = sys.argv[3] if len(sys.argv) > 3 else os.path.normpath(
        os.path.join(HERE, "..", "kernel-274-diff"))
    sys.path.insert(0, cand)
    import parse_fileset as pf
    return pf


def runs_of(a, b):
    d = [i for i in range(min(len(a), len(b))) if a[i] != b[i]]
    out = []
    if not d:
        return out
    s = p = d[0]
    for i in d[1:]:
        if i == p + 1:
            p = i
            continue
        out.append((s, p))
        s = p = i
    out.append((s, p))
    return out


def main():
    oldp, newp = sys.argv[1], sys.argv[2]
    pf = load_pf()
    a = open(oldp, "rb").read()
    b = open(newp, "rb").read()
    print("tailles fichier : old=%d new=%d" % (len(a), len(b)))
    runs = runs_of(a, b)
    print("runs=%d octets=%d" % (len(runs), sum(e - s + 1 for s, e in runs)))

    top_a = pf.parse_macho(a, 0)
    top_b = pf.parse_macho(b, 0)
    print("UUID top old=%s new=%s" % (top_a["uuid"], top_b["uuid"]))
    print("entrées old=%d new=%d" % (len(top_a["entries"]), len(top_b["entries"])))
    names_a = [e[0] for e in top_a["entries"]]
    names_b = [e[0] for e in top_b["entries"]]
    print("only old:", sorted(set(names_a) - set(names_b)))
    print("only new:", sorted(set(names_b) - set(names_a)))

    # map: (start,end) -> label for top-level segments and every entry's segments/sections
    regions = []

    def add_info(base, prefix):
        info = pf.parse_macho(a, base)
        for seg in info["segs"]:
            fo, fs = seg["fileoff"], seg["filesize"]
            if fs and fo:
                regions.append((fo, fo + fs, "%s:%s" % (prefix, seg["name"])))
            for (sname, addr, size, off) in seg["sects"]:
                if size and off:
                    regions.append((off, off + size,
                                    "%s:%s.%s" % (prefix, seg["name"], sname)))
    if all(0 <= s["fileoff"] and s["fileoff"] + s["filesize"] <= len(a) for s in top_a["segs"]):
        for seg in top_a["segs"]:
            fo, fs = seg["fileoff"], seg["filesize"]
            regions.append((fo, fo + fs, "KERNEL:%s" % seg["name"]))
            for (sname, addr, size, off) in seg["sects"]:
                regions.append((off, off + size, "KERNEL:%s.%s" % (seg["name"], sname)))
    for (name, vmaddr, fileoff) in top_a["entries"]:
        try:
            add_info(fileoff, name)
        except Exception as exc:  # noqa
            print("  (parse entry fail %s: %s)" % (name, exc))

    def label(off):
        best = None
        for (s, e, lab) in regions:
            if s <= off < e:
                if best is None or (e - s) < (best[1] - best[0]):
                    best = (s, e, lab)
        return best[2] if best else "?"

    agg = {}
    for (s, e) in runs:
        lab = label(s)
        agg.setdefault(lab, [0, s, e])
        agg[lab][0] += e - s + 1
        agg[lab][1] = min(agg[lab][1], s)
        agg[lab][2] = max(agg[lab][2], e)
    print("\nRuns par région :")
    for lab, (n, s, e) in sorted(agg.items(), key=lambda kv: kv[1][1]):
        print("  %-70s octets=%-4d runs_zone=0x%x..0x%x" % (lab, n, s, e))

    # per-entry diff
    old_map = {n: fo for n, _, fo in top_a["entries"]}
    new_map = {n: fo for n, _, fo in top_b["entries"]}
    changed = []
    text_changed = []
    for name in names_a:
        if name not in new_map:
            continue
        ia = pf.parse_macho(a, old_map[name])
        ib = pf.parse_macho(b, new_map[name])
        if ia["uuid"] != ib["uuid"]:
            changed.append((name, "uuid"))
        # compare sections by name
        def secmap(data, info):
            m = {}
            for seg in info["segs"]:
                for (sn, addr, size, off) in seg["sects"]:
                    m["%s.%s" % (seg["name"], sn)] = (addr, size, data[off:off + size] if off else b"")
            return m
        sa, sb = secmap(a, ia), secmap(b, ib)
        if set(sa) != set(sb):
            changed.append((name, "sections"))
        for k in set(sa) & set(sb):
            if sa[k][2] != sb[k][2]:
                tag = "TEXT" if ("__TEXT_EXEC" in k or k.endswith(".__text")) else "data"
                changed.append((name, "%s:%s" % (tag, k)))
                if tag == "TEXT":
                    text_changed.append(name)
    print("\nEntrées avec section changée : %d" % len(set(c[0] for c in changed)))
    for name, what in sorted(set(changed), key=lambda x: x[0]):
        print("  %-55s %s" % (name, what))
    print("\nTEXT changé : %s" % (sorted(set(text_changed)) or "aucune"))


if __name__ == "__main__":
    main()
