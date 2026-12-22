#!/usr/bin/env python3
"""Triage changed functions between two kernelcache filesets.

For each changed function pair (from funcdiff_*.json blocks), compute:
- size / instruction delta and instruction-level similarity (loose-normalised)
- C strings (cstring / os_log sections) referenced through ADRP+ADD / ADR
- new strings referenced by the new version, removed strings, interesting keywords
Writes triage_<entry>.tsv and triage_<entry>.json.

Usage: python3 triage.py <old.bin> <new.bin> <entry_id> <funcdiff_dir> <outdir>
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

SAFE_NAME = re.compile(r"[^A-Za-z0-9_.-]+")
KEYWORDS = re.compile(
    r"not permitted|denied|deny|invalid|violation|overflow|underflow|corrupt|out of bound|bounds|"
    r"too (small|large|long|many|much|short)|exceed|unexpected|not allowed|unsupported|refus|reject|"
    r"entitlement|not signed|unauthori[sz]ed|check failed|can't|cannot|limit|panic|fatal|"
    r"less than|greater than|out of range|misaligned|truncat|double free|use.after",
    re.I,
)


def text_sections(info, data):
    out = []
    for s in info["segs"]:
        for (sname, addr, size, offset) in s["sects"]:
            full = f"{s['name']}.{sname}"
            if ("cstring" in sname or "os_log" in sname) and size:
                out.append((addr, size, offset, full))
    return out


def read_string(data, off, maxlen=400):
    end = data.find(b"\0", off, off + maxlen)
    if end < 0:
        return None
    raw = data[off:end]
    if len(raw) < 3:
        return None
    try:
        s = raw.decode("ascii")
    except UnicodeDecodeError:
        return None
    if not all((0x20 <= ord(c) < 0x7F) or c in "\n\r\t" for c in s):
        return None
    return s.rstrip("\r\n\t ")


def addr_to_string(data, secs, addr):
    for (a, size, off, name) in secs:
        if a <= addr < a + size:
            s = read_string(data, off + (addr - a))
            if s:
                return s
    return None


def adrp_page(pc, w):
    immlo = (w >> 29) & 3
    immhi = (w >> 5) & 0x7FFFF
    imm = (immhi << 2) | immlo
    if imm & 0x100000:
        imm -= 0x200000
    return (pc & ~0xFFF) + (imm << 12)


def function_refs(data, segs, secs, f):
    """Return set of cstring/os_log strings referenced by ADRP+ADD or ADR in function."""
    o = fd.addr_to_off(segs, f["addr"])
    refs = set()
    if o is None or f["size"] <= 0:
        return refs
    n = f["size"] // 4
    raw = data[o : o + n * 4]
    regs = {}
    for k in range(n):
        w = struct.unpack_from("<I", raw, k * 4)[0]
        pc = f["addr"] + k * 4
        # expire old ADRP regs
        for r in list(regs):
            if k - regs[r][1] > 6:
                del regs[r]
        # ADRP
        if (w & 0x9F000000) == 0x90000000:
            rd = w & 0x1F
            regs[rd] = (adrp_page(pc, w), k)
            continue
        # ADR
        if (w & 0x9F000000) == 0x10000000:
            imm = ((w >> 5) & 0x7FFFF) << 2 | ((w >> 29) & 3)
            if imm & 0x100000:
                imm -= 0x200000
            s = addr_to_string(data, secs, pc + imm)
            if s:
                refs.add(s)
            continue
        # ADD (immediate) 32/64-bit, op=0 S=0 (bit 31 = sf is ignored)
        if (w & 0x7F000000) == 0x11000000:
            sf = (w >> 31) & 1
            sh = (w >> 22) & 1
            imm12 = (w >> 10) & 0xFFF
            rn = (w >> 5) & 0x1F
            rd = w & 0x1F
            if rn in regs:
                addr = regs[rn][0] + (imm12 << (12 if sh else 0))
                s = addr_to_string(data, secs, addr)
                if s:
                    refs.add(s)
            if rd in regs:
                del regs[rd]
            continue
        # any other instruction writing Rd (rough): if lower 5 bits match a reg with most opcodes, drop it
        # (conservative: leave regs unless it's clearly a non-ADRP writer)
    return refs


def words_of(data, segs, f):
    o = fd.addr_to_off(segs, f["addr"])
    if o is None or f["size"] <= 0:
        return []
    raw = data[o : o + (f["size"] // 4) * 4]
    return [fd.norm_insn_loose(x) for x in struct.unpack(f"<{len(raw)//4}I", raw)]


def load_entry(data, top_map, entry, old_or_new):
    base = top_map[entry]
    info = pf.parse_macho(data, base)
    funcs = info["func_starts"]
    segs = fd.exec_segments(info)
    end_of_code = max((vm + size for vm, size, _fo, _n in segs), default=0)
    out = []
    for i, a in enumerate(funcs):
        nxt = funcs[i + 1] if i + 1 < len(funcs) else end_of_code
        size = nxt - a
        if size <= 0 or size > 0x40000:
            size = 0
        out.append({"i": i, "addr": a, "size": size, "n": size // 4})
    return info, segs, out


def main():
    old_path, new_path, entry, fdir, outdir = sys.argv[1:6]
    os.makedirs(outdir, exist_ok=True)
    data_old = open(old_path, "rb").read()
    data_new = open(new_path, "rb").read()
    top_old = pf.parse_macho(data_old, 0)
    top_new = pf.parse_macho(data_new, 0)
    old_map = {n: fo for n, _, fo in top_old["entries"]}
    new_map = {n: fo for n, _, fo in top_new["entries"]}
    info_o, segs_o, fo = load_entry(data_old, old_map, entry, "old")
    info_n, segs_n, fn = load_entry(data_new, new_map, entry, "new")
    secs_o = text_sections(info_o, data_old)
    secs_n = text_sections(info_n, data_new)
    refcache = {}
    def refs(data, segs, secs, f, side):
        key = (side, f["addr"])
        if key not in refcache:
            refcache[key] = function_refs(data, segs, secs, f)
        return refcache[key]

    j = json.load(open(os.path.join(fdir, "funcdiff_" + SAFE_NAME.sub("_", entry) + ".json")))
    rows = []
    for b in j["blocks"]:
        olds = [fo[x["i"]] for x in b["old"]]
        news = [fn[x["i"]] for x in b["new"]]
        if b["tag"] == "replace" and len(olds) == len(news):
            pairs = list(zip(olds, news, ["replace"] * len(olds)))
        else:
            # pair by order, extra ones as added/deleted
            pairs = []
            m = min(len(olds), len(news))
            for k in range(m):
                pairs.append((olds[k], news[k], b["tag"]))
            for k in range(m, len(olds)):
                pairs.append((olds[k], None, "delete"))
            for k in range(m, len(news)):
                pairs.append((None, news[k], "insert"))
        for o, n, kind in pairs:
            kind2 = "modified" if (kind == "replace" and o and n) else ("new" if n and not o else ("removed" if o and not n else kind))
            ro = refs(data_old, segs_o, secs_o, o, "old") if o else set()
            rn = refs(data_new, segs_n, secs_n, n, "new") if n else set()
            wo = words_of(data_old, segs_o, o) if o else []
            wn = words_of(data_new, segs_n, n) if n else []
            changed = None
            ratio = None
            if o and n:
                sm = difflib.SequenceMatcher(None, wo, wn, autojunk=False)
                ratio = round(sm.ratio(), 4)
                changed = sum(max(i2 - i1, j2 - j1) for tag, i1, i2, j1, j2 in sm.get_opcodes() if tag != "equal")
            new_refs = sorted(rn - ro)
            gone_refs = sorted(ro - rn)
            kw_new = [s for s in new_refs if KEYWORDS.search(s)]
            rows.append({
                "kind": kind2,
                "old_addr": o["addr"] if o else None,
                "new_addr": n["addr"] if n else None,
                "size_old": o["size"] if o else 0,
                "size_new": n["size"] if n else 0,
                "n_old": o["n"] if o else 0,
                "n_new": n["n"] if n else 0,
                "insn_changed": changed,
                "ratio": ratio,
                "new_refs": new_refs,
                "gone_refs": gone_refs,
                "kw_new": kw_new,
            })

    base = "triage_" + SAFE_NAME.sub("_", entry)
    json.dump(rows, open(os.path.join(outdir, base + ".json"), "w"), indent=1, ensure_ascii=False)
    cols = ["kind", "old_addr", "new_addr", "size_old", "size_new", "n_old", "n_new", "insn_changed", "ratio", "kw_new", "new_refs", "gone_refs"]
    with open(os.path.join(outdir, base + ".tsv"), "w") as f:
        f.write("\t".join(cols) + "\n")
        for r in rows:
            line = []
            for c in cols:
                v = r[c]
                if c in ("old_addr", "new_addr") and v is not None:
                    v = hex(v)
                if isinstance(v, list):
                    v = " || ".join(v).replace("\t", " ").replace("\n", " ")
                line.append(str(v))
            f.write("\t".join(line) + "\n")
    # console summary
    from collections import Counter
    print(f"### {entry}: pairs={len(rows)} kinds={dict(Counter(r['kind'] for r in rows))}")
    print("  with kw_new:", sum(1 for r in rows if r["kw_new"]), " with new_refs:", sum(1 for r in rows if r["new_refs"]))
    top = [r for r in rows if r["kw_new"]]
    top.sort(key=lambda r: (-len(r["kw_new"]), r["insn_changed"] if r["insn_changed"] is not None else 10**9))
    for r in top[:25]:
        print(f"  [{r['kind']}] {hex(r['old_addr']) if r['old_addr'] else '-'} -> {hex(r['new_addr']) if r['new_addr'] else '-'} "
              f"size {r['size_old']}->{r['size_new']} chg={r['insn_changed']} :: {' | '.join(r['kw_new'][:4])[:230]}")


if __name__ == "__main__":
    main()
