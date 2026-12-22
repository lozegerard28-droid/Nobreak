#!/usr/bin/env python3
"""Function-level diff of one fileset entry between two kernelcaches (27.3 -> 27.4b1).

- function starts come from LC_FUNCTION_STARTS (base = entry __TEXT vmaddr)
- each 32-bit instruction is normalised: PC-relative immediates are zeroed
  (B/BL, B.cond, CBZ/CBNZ, TBZ/TBNZ, ADR/ADRP, LDR literal) so only opcode/register
  structure remains. Identical normalised functions = unchanged code.
- sequences are aligned with difflib.SequenceMatcher on normalised hashes.

Usage:
  python3 funcdiff.py <old.bin> <new.bin> <entry_id> <outdir> [--only-changed]
Writes <outdir>/funcdiff_<entry>.json and prints a summary.
"""
import difflib
import hashlib
import json
import os
import re
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import parse_fileset as pf  # noqa: E402

SAFE_NAME = re.compile(r"[^A-Za-z0-9_.-]+")


def exec_segments(info):
    segs = []
    for s in info["segs"]:
        if s["initprot"] & 4 and s["filesize"] > 0:
            segs.append((s["vmaddr"], s["filesize"], s["fileoff"], s["name"]))
    segs.sort()
    return segs


def addr_to_off(segs, a):
    for vm, size, fo, _name in segs:
        if vm <= a < vm + size:
            return fo + (a - vm)
    return None


def norm_insn(w):
    if (w & 0x7C000000) == 0x14000000 or (w & 0x7C000000) == 0x94000000:
        return w & 0xFC000000  # B / BL
    if (w & 0xFF000010) == 0x54000000:
        return w & 0xFF00001F  # B.cond
    if (w & 0x7E000000) == 0x34000000:
        return w & 0xFF00001F  # CBZ / CBNZ
    if (w & 0x7E000000) == 0x36000000:
        return w & 0xFFF8001F  # TBZ / TBNZ
    if (w & 0x9F000000) == 0x10000000:
        return w & 0x9F00001F  # ADR
    if (w & 0x9F000000) == 0x90000000:
        return w & 0x9F00001F  # ADRP
    if (w & 0x3B000000) == 0x18000000:
        return w & 0xFF00001F  # LDR (literal) / PRFM
    return w


def norm_insn_loose(w):
    """Strict normalisation + mask layout-dependent data offsets (LDR/STR imm, ADD/SUB imm)."""
    w = norm_insn(w)
    if (w & 0x3B000000) == 0x39000000:
        return w & 0xFFC003FF  # LDR/STR (unsigned offset): zero imm12
    if (w & 0x3B000000) == 0x38000000:
        return w & 0xFFE00FFF  # LDUR/STUR (unscaled / pre / post index): zero imm9
    if (w & 0x1F000000) == 0x11000000:
        return w & 0xFFC003FF  # ADD/SUB (immediate): zero imm12
    return w


def load_functions(data, base):
    info = pf.parse_macho(data, base)
    funcs = info["func_starts"]
    segs = exec_segments(info)
    end_of_code = max((vm + size for vm, size, _fo, _n in segs), default=0)
    out = []
    for i, a in enumerate(funcs):
        nxt = funcs[i + 1] if i + 1 < len(funcs) else end_of_code
        size = nxt - a
        if size <= 0 or size > 0x40000:
            size = 0
        words = []
        words_loose = []
        o = addr_to_off(segs, a)
        if o is not None and size:
            n = min(size // 4, 0x10000)
            raw = data[o : o + n * 4]
            for j in range(0, len(raw) - (len(raw) % 4), 4):
                w = struct.unpack_from("<I", raw, j)[0]
                words.append(norm_insn(w))
                words_loose.append(norm_insn_loose(w))
        def hsh(ws):
            return hashlib.blake2b(struct.pack(f"<{len(ws)}I", *ws), digest_size=12).hexdigest() if ws else "empty"
        out.append({"i": i, "addr": a, "size": size, "n": len(words), "hash": hsh(words_loose), "hash_strict": hsh(words)})
    return out, info


def main():
    old_path, new_path, entry, outdir = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
    os.makedirs(outdir, exist_ok=True)
    data_old = open(old_path, "rb").read()
    data_new = open(new_path, "rb").read()
    top_old = pf.parse_macho(data_old, 0)
    top_new = pf.parse_macho(data_new, 0)
    old_map = {n: fo for n, _, fo in top_old["entries"]}
    new_map = {n: fo for n, _, fo in top_new["entries"]}
    if entry not in old_map or entry not in new_map:
        raise SystemExit(f"entry {entry} absent in one image")
    f_old, _ = load_functions(data_old, old_map[entry])
    f_new, _ = load_functions(data_new, new_map[entry])
    # sequence alignment on hashes
    sm = difflib.SequenceMatcher(None, [f["hash"] for f in f_old], [f["hash"] for f in f_new], autojunk=False)
    opcodes = sm.get_opcodes()
    blocks = []
    changed_old = []
    changed_new = []
    for tag, i1, i2, j1, j2 in opcodes:
        if tag == "equal":
            continue
        blk = {
            "tag": tag,
            "old": [{"addr": f_old[k]["addr"], "size": f_old[k]["size"], "n": f_old[k]["n"], "i": k} for k in range(i1, i2)],
            "new": [{"addr": f_new[k]["addr"], "size": f_new[k]["size"], "n": f_new[k]["n"], "i": k} for k in range(j1, j2)],
        }
        blocks.append(blk)
        changed_old.extend(blk["old"])
        changed_new.extend(blk["new"])
    strict_only = 0
    for tag, i1, i2, j1, j2 in opcodes:
        if tag == "equal":
            for k in range(i2 - i1):
                if f_old[i1 + k]["hash_strict"] != f_new[j1 + k]["hash_strict"]:
                    strict_only += 1
    res = {
        "entry": entry,
        "nfuncs_old": len(f_old),
        "nfuncs_new": len(f_new),
        "loose_equal_strict_changed": strict_only,
        "unchanged": sum(1 for o in opcodes if o[0] == "equal" for _ in [0]) and sum(o[2] - o[1] for o in opcodes if o[0] == "equal"),
        "changed_old": changed_old,
        "changed_new": changed_new,
        "blocks": blocks,
    }
    fn = os.path.join(outdir, "funcdiff_" + SAFE_NAME.sub("_", entry) + ".json")
    json.dump(res, open(fn, "w"), indent=1)
    mod_old = [b for b in blocks if b["tag"] == "replace"]
    ins = [b for b in blocks if b["tag"] == "insert"]
    dele = [b for b in blocks if b["tag"] == "delete"]
    print(f"### {entry}: funcs {len(f_old)} -> {len(f_new)}; unchanged(loose) {res['unchanged']} (strict-only changes hidden: {strict_only}); "
          f"replace blocks {len(mod_old)} (old {sum(len(b['old']) for b in mod_old)} / new {sum(len(b['new']) for b in mod_old)}), "
          f"insert {sum(len(b['new']) for b in ins)}, delete {sum(len(b['old']) for b in dele)}")
    # print top blocks by size (instructions changed) limited
    pretty = []
    for b in blocks:
        pretty.append({
            "tag": b["tag"],
            "old": [(hex(f["addr"]), f["size"]) for f in b["old"]],
            "new": [(hex(f["addr"]), f["size"]) for f in b["new"]],
        })
    with open(os.path.join(outdir, "funcdiff_" + SAFE_NAME.sub("_", entry) + ".txt"), "w") as f:
        for b in blocks:
            f.write(f"[{b['tag']}] old={len(b['old'])} new={len(b['new'])}\n")
            for x in b["old"]:
                f.write(f"  - old {x['addr']:#x} size={x['size']} insns={x['n']}\n")
            for x in b["new"]:
                f.write(f"  + new {x['addr']:#x} size={x['size']} insns={x['n']}\n")


if __name__ == "__main__":
    main()
