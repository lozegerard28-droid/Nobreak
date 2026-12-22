#!/usr/bin/env python3
"""Section-level diff of two kernelcache filesets (27.3 -> 27.4b1).

- compares each kext's own sections (name, size, sha256 of raw content)
- extracts C strings only from __cstring sections and diffs them
Usage: python3 sections_diff.py <kernel_old.bin> <kernel_new.bin> <outdir>
"""
import hashlib
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import parse_fileset as pf  # noqa: E402

STR_RE = re.compile(rb"[\x20-\x7e]{4,}")


def sections_of(data, base):
    info = pf.parse_macho(data, base)
    secs = {}
    for s in info["segs"]:
        for (sname, addr, size, offset) in s["sects"]:
            key = f"{s['name']}.{sname}"
            # section offsets are absolute file offsets in the kernelcache
            try:
                raw = data[offset : offset + size]
            except Exception:
                raw = b""
            secs[key] = {
                "size": size,
                "addr": addr,
                "offset": offset,
                "sha256": hashlib.sha256(raw).hexdigest(),
                "raw": raw,
            }
    return info, secs


def strings_from(secs, names=("__TEXT.__cstring",)):
    out = set()
    for k in names:
        if k in secs:
            for m in STR_RE.finditer(secs[k]["raw"]):
                out.add(m.group().decode("ascii"))
    return out


def main():
    old_path, new_path, outdir = sys.argv[1], sys.argv[2], sys.argv[3]
    os.makedirs(outdir, exist_ok=True)
    data_old = open(old_path, "rb").read()
    data_new = open(new_path, "rb").read()
    top_old = pf.parse_macho(data_old, 0)
    top_new = pf.parse_macho(data_new, 0)
    old_map = {n: fo for n, _, fo in top_old["entries"]}
    new_map = {n: fo for n, _, fo in top_new["entries"]}
    only_new = sorted(set(new_map) - set(old_map))
    only_old = sorted(set(old_map) - set(new_map))
    common = sorted(set(old_map) & set(new_map), key=lambda n: list(old_map).index(n))

    report = {"only_new": only_new, "only_old": only_old, "entries": {}}
    cstring_diff = {}
    print(f"common entries: {len(common)}; only new: {only_new}; only old: {only_old}")
    for name in common:
        i_old, secs_old = sections_of(data_old, old_map[name])
        i_new, secs_new = sections_of(data_new, new_map[name])
        keys = sorted(set(secs_old) | set(secs_new))
        changed = []
        for k in keys:
            a = secs_old.get(k)
            b = secs_new.get(k)
            if a is None:
                changed.append({"section": k, "status": "added", "size_new": b["size"], "addr_new": b["addr"]})
            elif b is None:
                changed.append({"section": k, "status": "removed", "size_old": a["size"], "addr_old": a["addr"]})
            elif a["size"] != b["size"]:
                changed.append({"section": k, "status": "size", "size_old": a["size"], "size_new": b["size"],
                                "addr_old": a["addr"], "addr_new": b["addr"]})
            elif a["sha256"] != b["sha256"]:
                changed.append({"section": k, "status": "content", "size_old": a["size"], "addr_old": a["addr"],
                                "addr_new": b["addr"]})
        sa = strings_from(secs_old)
        sb = strings_from(secs_new)
        added = sorted(sb - sa)
        removed = sorted(sa - sb)
        if added or removed:
            cstring_diff[name] = {"added": added, "removed": removed}
        # text exec section sizes / function counts
        report["entries"][name] = {
            "nfuncs_old": len(i_old["func_starts"]),
            "nfuncs_new": len(i_new["func_starts"]),
            "changed_sections": changed,
            "cstring_added": len(added),
            "cstring_removed": len(removed),
        }

    json.dump(report, open(os.path.join(outdir, "sections_diff.json"), "w"), indent=1)
    json.dump(cstring_diff, open(os.path.join(outdir, "cstring_diff.json"), "w"), indent=1, ensure_ascii=False)

    # console summary: entries with real section changes (size/add/remove or non-code content)
    interesting = []
    for name, r in report["entries"].items():
        size_changes = [c for c in r["changed_sections"] if c["status"] in ("size", "added", "removed")]
        noncode_content = [c for c in r["changed_sections"] if c["status"] == "content"
                           and not c["section"].startswith(("__TEXT_EXEC.", "__TEXT.__text", "__TEXT.__stubs", "__TEXT.__auth_stubs", "__TEXT.__gcc_except_tab"))]
        if size_changes or noncode_content or r["nfuncs_old"] != r["nfuncs_new"] or r["cstring_added"] or r["cstring_removed"]:
            score = sum(abs(c.get("size_new", 0) - c.get("size_old", 0)) for c in size_changes) + 20 * (r["cstring_added"] + r["cstring_removed"])
            interesting.append((score, name, r, size_changes, noncode_content))
    interesting.sort(reverse=True, key=lambda x: x[0])
    print(f"entries with section/string/func-count changes: {len(interesting)}")
    for score, name, r, sc, nc in interesting[:80]:
        print(f"\n## {name}  funcs {r['nfuncs_old']}->{r['nfuncs_new']} cstring +{r['cstring_added']} -{r['cstring_removed']}")
        for c in sc:
            print(f"   {c['status']:8s} {c['section']:42s} {c.get('size_old','-')} -> {c.get('size_new','-')}")
        for c in nc[:12]:
            print(f"   content  {c['section']}")


if __name__ == "__main__":
    main()
