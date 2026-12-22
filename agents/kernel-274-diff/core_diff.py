#!/usr/bin/env python3
"""Second-pass triage: ignore assert line-number/constant-only changes.

core normalisation = loose normalisation + mask MOVZ/MOVK/MOVN imm16.
For each modified pair from funcdiff_*.json:
- if core-normalised instruction lists are identical -> CONST_ONLY (not a logic change)
- else -> LOGIC_CHANGED, with core diff count, similarity, referenced strings.
Writes core_<entry>.tsv / .json.

Usage: python3 core_diff.py <old.bin> <new.bin> <entry_id> <funcdiff_dir> <triage_dir> <outdir>
"""
import difflib
import json
import os
import re
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import parse_fileset as pf  # noqa: E402
import funcdiff as fd  # noqa: E402
import triage as tri  # noqa: E402

SAFE_NAME = re.compile(r"[^A-Za-z0-9_.-]+")


def norm_core(w):
    w = fd.norm_insn_loose(w)
    if (w & 0x7F800000) in (0x52800000, 0x72800000, 0x12800000):
        return w & 0xFFE0001F  # MOVZ / MOVK / MOVN : zero imm16
    return w


def load_core(data, segs, f):
    o = fd.addr_to_off(segs, f["addr"])
    if o is None or f["size"] <= 0:
        return []
    raw = data[o : o + (f["size"] // 4) * 4]
    return [norm_core(x) for x in struct.unpack(f"<{len(raw)//4}I", raw)]


def main():
    old_path, new_path, entry, fdir, tdir, outdir = sys.argv[1:7]
    os.makedirs(outdir, exist_ok=True)
    data_old = open(old_path, "rb").read()
    data_new = open(new_path, "rb").read()
    top_old = pf.parse_macho(data_old, 0)
    top_new = pf.parse_macho(data_new, 0)
    old_map = {n: fo for n, _, fo in top_old["entries"]}
    new_map = {n: fo for n, _, fo in top_new["entries"]}
    info_o = pf.parse_macho(data_old, old_map[entry])
    info_n = pf.parse_macho(data_new, new_map[entry])
    segs_o, segs_n = fd.exec_segments(info_o), fd.exec_segments(info_n)
    secs_o, secs_n = tri.text_sections(info_o, data_old), tri.text_sections(info_n, data_new)

    funcs = {}
    for side, info in (("old", info_o), ("new", info_n)):
        fl = info["func_starts"]
        end_of_code = max((vm + size for vm, size, _fo, _n in fd.exec_segments(info)), default=0)
        out = []
        for i, a in enumerate(fl):
            nxt = fl[i + 1] if i + 1 < len(fl) else end_of_code
            size = nxt - a
            if size <= 0 or size > 0x40000:
                size = 0
            out.append({"i": i, "addr": a, "size": size, "n": size // 4})
        funcs[side] = out

    j = json.load(open(os.path.join(fdir, "funcdiff_" + SAFE_NAME.sub("_", entry) + ".json")))
    rows = []
    for b in j["blocks"]:
        olds = [funcs["old"][x["i"]] for x in b["old"]]
        news = [funcs["new"][x["i"]] for x in b["new"]]
        if len(olds) == len(news):
            pairs = list(zip(olds, news))
        else:
            m = min(len(olds), len(news))
            pairs = list(zip(olds[:m], news[:m]))
            for x in news[m:]:
                pairs.append((None, x))
            for x in olds[m:]:
                pairs.append((x, None))
        for o, n in pairs:
            kind = "modified" if o and n else ("new" if n else "removed")
            wo = load_core(data_old, segs_o, o) if o else []
            wn = load_core(data_new, segs_n, n) if n else []
            core_changed = None
            ratio = None
            if o and n:
                sm = difflib.SequenceMatcher(None, wo, wn, autojunk=False)
                if wo == wn:
                    core_changed = 0
                    ratio = 1.0
                else:
                    ratio = round(sm.ratio(), 4)
                    core_changed = sum(max(i2 - i1, j2 - j1) for tag, i1, i2, j1, j2 in sm.get_opcodes() if tag != "equal")
            if o and n and core_changed == 0:
                continue  # const/line-number only
            ro = tri.function_refs(data_old, segs_o, secs_o, o) if o else set()
            rn = tri.function_refs(data_new, segs_n, secs_n, n) if n else set()
            new_refs = sorted(rn - ro)
            gone_refs = sorted(ro - rn)
            rows.append({
                "kind": kind,
                "old_addr": o["addr"] if o else None,
                "new_addr": n["addr"] if n else None,
                "size_old": o["size"] if o else 0,
                "size_new": n["size"] if n else 0,
                "n_old": o["n"] if o else 0,
                "n_new": n["n"] if n else 0,
                "core_changed": core_changed,
                "ratio": ratio,
                "new_refs": new_refs,
                "gone_refs": gone_refs,
                "kw_new": [s for s in new_refs if tri.KEYWORDS.search(s)],
            })

    base = "core_" + SAFE_NAME.sub("_", entry)
    json.dump(rows, open(os.path.join(outdir, base + ".json"), "w"), indent=1, ensure_ascii=False)
    cols = ["kind", "old_addr", "new_addr", "size_old", "size_new", "n_old", "n_new", "core_changed", "ratio", "new_refs", "kw_new", "gone_refs"]
    with open(os.path.join(outdir, base + ".tsv"), "w") as f:
        f.write("\t".join(cols) + "\n")
        for r in rows:
            vals = []
            for c in cols:
                v = r[c]
                if c in ("old_addr", "new_addr") and v is not None:
                    v = hex(v)
                if isinstance(v, list):
                    v = " || ".join(v).replace("\t", " ").replace("\n", " ")
                vals.append(str(v))
            f.write("\t".join(vals) + "\n")

    from collections import Counter
    cnt = Counter(r["kind"] for r in rows)
    print(f"### {entry}: logic-changed rows={len(rows)} {dict(cnt)}; with new_refs={sum(1 for r in rows if r['new_refs'])}; const-only skipped")
    logic = [r for r in rows if r["kind"] == "modified"]
    logic.sort(key=lambda r: (r["core_changed"] or 0))
    for r in logic[:30]:
        if (r["core_changed"] or 0) <= 60:
            print(f"  mod {hex(r['old_addr'])}->{hex(r['new_addr'])} sz {r['size_old']}->{r['size_new']} chg={r['core_changed']} :: {' | '.join(r['new_refs'] or r['kw_new'])[:170]}")


if __name__ == "__main__":
    main()
