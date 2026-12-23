#!/usr/bin/env python3
"""Triage the 539 signed-pointer targets for call-compatibility with
xCreate(int iArg, char **aArg, sqlite3_tokenizer **ppTok).

Method: linear taint scan of each target function (capstone).  Arguments:
  x0 = iArg = integer (number of tokenizer args; NOT a valid pointer)
  x1 = aArg = pointer to a heap array of iArg char* values (valid)
  x2 = ppTok = pointer to the zero-initialised local pTokenizer (valid, writable)
  x3..x7 = leftovers of the caller (not controlled)
A register derived from x0/x1/x2 by mov/add keeps its tag; a load through a
tagged base produces L_<tag>.  The scan is linear (no path sensitivity) and a
`bl` clobbers x0..x18, so "no x0 deref" is an UNDER-estimate: a function that
spills x0 to the stack and reloads it later is still classified as "no x0
deref".  The candidates listed in the report were checked by hand.

Outputs:
  data/classification.tsv   one line per unique in-text target
  logs/classify_output.txt  this program's stdout (tee it yourself)
"""
import collections
import os
import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "ios-sqlite" / "tools"))
os.environ.setdefault("LIBSQLITE", "/tmp/ios-sqlite/out/libsqlite3.dylib")
import disasm_libsqlite as D  # noqa: E402

CACHE_BASE = 0x180000000
SECTIONS = ("__AUTH_CONST", "__DATA_CONST", "__AUTH", "__DATA", "__DATA_DIRTY")
REG_RE = re.compile(r"\b(x\d+|w\d+)\b")


def canon(r):
    r = r.strip()
    if len(r) > 1 and r[0] == "w" and r[1:].isdigit():
        return "x" + (r[1:])
    return r


def analyse(img, fs, fe):
    md = D.Cs(D.CS_ARCH_ARM64, D.CS_MODE_ARM)
    md.skipdata = True
    tag = {("x%d" % i): ("ARG%d" % i if i < 8 else "U") for i in range(0, 30)}
    tag["sp"] = "SP"
    tag["x29"] = "FP"
    tag["x30"] = "LR"
    mem, calls, ind, rets = [], [], [], []
    first_bl = None
    for ins in md.disasm(img.read(fs, fe - fs), fs):
        mn, op = ins.mnemonic, ins.op_str
        if "[" in op and mn not in ("adrp", "adr"):
            left, right = op.split("[", 1)
            inside = right.split("]", 1)[0]
            bm = re.match(r"\s*(x\d+|w\d+|sp)", inside)
            offm = re.search(r"#(0x[0-9a-f]+|\d+)", inside)
            off = int(offm.group(1), 0) if offm else 0
            breg = canon(bm.group(1)) if bm else "?"
            btag = tag.get(breg, "?")
            is_store = mn.startswith("st")
            kind = "st" if is_store else "ld"
            ent = dict(kind=kind, addr=ins.address, base=breg, btag=btag, off=off,
                       ins="%s %s" % (mn, op))
            if is_store:
                vregs = REG_RE.findall(left)
                ent["vregs"] = vregs
                ent["vtags"] = [tag.get(canon(v), "CONST") for v in vregs]
            else:
                dregs = REG_RE.findall(left)
                ent["dregs"] = dregs
                for d in dregs[:2]:
                    dd = canon(d)
                    if btag in ("ARG0", "ARG1", "ARG2"):
                        tag[dd] = "L_" + btag + ("+%d" % off if off else "")
                    elif btag.startswith("L_"):
                        tag[dd] = "L2_" + btag[2:] + ("+%d" % off if off else "")
                    else:
                        tag[dd] = "L_" + btag
            mem.append(ent)
            continue
        regs = REG_RE.findall(op)
        if mn in ("mov", "movz", "movk", "movn") and len(regs) >= 2:
            d, s = canon(regs[0]), canon(regs[1])
            tag[d] = tag.get(s, "CONST")
        elif mn in ("mov", "movi", "movz") and len(regs) == 1:
            tag[canon(regs[0])] = "CONST"
        elif mn in ("add", "sub") and len(regs) >= 2:
            d, s = canon(regs[0]), canon(regs[1])
            tag[d] = tag.get(s, "CONST")
        elif mn in ("adrp", "adr"):
            if regs:
                tag[canon(regs[0])] = "PAGE"
        elif mn.startswith("bl"):
            if first_bl is None:
                first_bl = ins.address
            m = re.match(r"(#0x[0-9a-f]+|x\d+)", op)
            tgt = m.group(1) if m else "?"
            calls.append((ins.address, tgt, tag.get("x0"), tag.get("x1"),
                          tag.get("x2"), tag.get("x3")))
            if re.match(r"x\d+", tgt):
                ind.append((ins.address, tgt, tag.get(canon(tgt), "?")))
            for r in list(tag):
                if r not in ("x19", "x20", "x21", "x22", "x23", "x24", "x25",
                             "x26", "x27", "x28", "x29", "x30", "sp"):
                    tag[r] = "U"
            tag["x0"] = "RET"
        elif mn in ("ret", "retab"):
            rets.append((ins.address, tag.get("x0")))
            break
    return dict(mem=mem, calls=calls, ind=ind, rets=rets, first_bl=first_bl)


def main():
    img = D.Image()
    data = img.data
    ts, te = img.text_va, img.text_va + img.text_size
    hits = []
    for s in img.macho.sections:
        if s.segment_name not in SECTIONS or not s.offset or s.size < 8:
            continue
        blob = data[s.offset:s.offset + s.size]
        for i in range(0, len(blob) - 7, 8):
            q = struct.unpack_from("<Q", blob, i)[0]
            if ((q >> 63) & 1 and not (q >> 62) & 1 and ((q >> 49) & 3) == 0
                    and ((q >> 48) & 1) == 0 and ((q >> 32) & 0xFFFF) == 0):
                hits.append((s.virtual_address + i, s.segment_name + "." + s.name,
                             CACHE_BASE + (q & 0xFFFFFFFF)))
    by_target = collections.defaultdict(list)
    for slot, sec, t in hits:
        by_target[t].append((slot, sec))

    (HERE / "data").mkdir(exist_ok=True)
    rows = []
    stats = collections.Counter()
    nox0 = []
    for t in sorted(by_target):
        if not (ts <= t < te):
            stats["target_outside_text"] += 1
            continue
        fs, fe = img.func_start(t), img.func_end(t)
        r = analyse(img, fs, fe)
        def x0_used(mem_list):
            return any(m["btag"] in ("ARG0", "L_ARG0") for m in mem_list)
        prefix = []
        for m in r["mem"]:
            if r["first_bl"] and m["addr"] > r["first_bl"]:
                break
            prefix.append(m)
        prefix_x0 = x0_used(prefix)
        linear_x0 = x0_used(r["mem"])
        stores_arg1 = [m for m in r["mem"] if m["kind"] == "st" and m["btag"] in ("ARG1", "L_ARG1")]
        stores_arg2 = [m for m in r["mem"] if m["kind"] == "st" and m["btag"] in ("ARG2", "L_ARG2")]
        first_mem = r["mem"][0] if r["mem"] else None
        if prefix_x0:
            stats["prefix_derefs_x0"] += 1
        else:
            stats["prefix_no_x0"] += 1
        if linear_x0:
            stats["linear_derefs_x0"] += 1
        else:
            stats["linear_no_x0"] += 1
            nox0.append((t, r, stores_arg1, stores_arg2, first_mem))
        if stores_arg1:
            stats["stores_via_x1"] += 1
        if stores_arg2:
            stats["stores_via_x2"] += 1
        rows.append((t, len(by_target[t]), fs, fe, prefix_x0, linear_x0,
                     ";".join("%#x" % s for s, _ in sorted(by_target[t])),
                     first_mem["btag"] if first_mem else "-",
                     ";".join("%s@%#x/%#x" % (m["ins"], m["off"], m["addr"]) for m in stores_arg1[:3]),
                     ";".join("%s@%#x/%#x" % (m["ins"], m["off"], m["addr"]) for m in stores_arg2[:3])))

    print("unique targets in __text: %d, outside: %d" % (
        len(by_target) - stats["target_outside_text"], stats["target_outside_text"]))
    print("prefix scan (before first bl): deref x0=%d, no x0=%d" % (
        stats["prefix_derefs_x0"], stats["prefix_no_x0"]))
    print("linear scan: deref x0=%d, never deref x0=%d" % (
        stats["linear_derefs_x0"], stats["linear_no_x0"]))
    print("targets with store via x1 (direct/derived): %d ; via x2: %d" % (
        stats["stores_via_x1"], stats["stores_via_x2"]))

    out = HERE / "data" / "classification.tsv"
    with out.open("w") as fh:
        fh.write("target\toccurrences\tfunc_start\tfunc_end\tprefix_derefs_x0\tlinear_derefs_x0"
                 "\tslots\tfirst_mem_base\tstores_via_x1\tstores_via_x2\n")
        for row in rows:
            fh.write("%#x\t%d\t%#x\t%#x\t%d\t%d\t%s\t%s\t%s\t%s\n" % row)
    print("wrote", out)

    print("\n== functions that never dereference x0 in the linear scan (~no crash on iArg) ==")
    print("count: %d" % len(nox0))
    for t, r, s1, s2, fm in nox0:
        if s1 or s2:
            print("-- %#x size=%#x slots=%s" % (t, img.func_end(t) - img.func_start(t),
                                                 ",".join("%#x" % s for s, _ in by_target[t][:4])))
            for m in (s1 + s2)[:6]:
                print("   %s  base=%s(%s) off=%#x vals=%s" % (
                    m["ins"], m["base"], m["btag"], m["off"], m.get("vtags")))

    print("\n== same set, sorted by first memory access base ==")
    for t, r, s1, s2, fm in nox0:
        if fm and fm["btag"] in ("ARG1", "ARG2"):
            print("  %#x size=%#x first=%s base=%s(%s) off=%#x slots=%s" % (
                t, img.func_end(t) - img.func_start(t), fm["ins"], fm["base"],
                fm["btag"], fm["off"], ",".join("%#x" % s for s, _ in by_target[t][:3])))


if __name__ == "__main__":
    main()
