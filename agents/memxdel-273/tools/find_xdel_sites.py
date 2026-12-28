#!/usr/bin/env python3
"""find_xdel_sites.py - precise scan of libsqlite3.dylib (iOS 27.3, 3.54.0 aapl) for
indirect calls of the shape  fn = [p + 0x30] ; fn([p + 0x08], ...)  (Mem.xDel(Mem.z)).

Apple 27.3 Mem layout (see RAPPORT.md): vanilla fields up to xDel=+0x30 and an
Apple-specific 8-byte tail (byte at +0x38 tested by the release path); sizeof 64.

Method: linear scan of every function of LC_FUNCTION_STARTS; for each indirect
call/jump (blraaz/blraa/braaz/braa/blrab/blrab/... also plain blr/br) look back at
most 16 instructions for the def of the target register (must be ldr Rt,[Rb,#0x30])
and for the def of x0 (ldr x0,[Rb,#8] or mov x0,Rs with Rs ldr Rs,[Rb,#8]).
Report: function start, site, call mnemonic, target reg, base reg, x0 provenance,
flags-test hint (0x1000 MEM_Dyn) in the previous 24 instructions.

Run: /tmp/nb-ios-venv/bin/python tools/find_xdel_sites.py [out.tsv]
Static only; no device.
"""
import os
import re
import sys

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(REPO, "ios-sqlite", "tools"))
from disasm_libsqlite import Image  # noqa: E402

LIB = os.environ.get("LIBSQLITE", "/tmp/nb/ios/libsqlite3.dylib")
IND = {"br", "blr", "braaz", "blraaz", "braa", "blraa", "brab", "blrab", "braab", "blraab",
       "braaz", "blraaz"}
WRITE = re.compile(r"^(x|w)\d+$|^(xzr|wzr)$")


def norm(r):
    r = r.strip()
    if r in ("xzr", "wzr", ""):
        return "wzr"
    if r in ("sp", "wsp"):
        return "sp"
    if r == "fp":
        return "x29"
    if r == "lr":
        return "x30"
    m = re.match(r"^[xw](\d+)$", r)
    if m:
        return "x" + m.group(1)
    return None


def split_ops(s):
    out, cur, depth = [], "", 0
    for ch in s:
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur.strip())
            cur = ""
        else:
            cur += ch
    if cur.strip():
        out.append(cur.strip())
    return out


def mem_ea(tok):
    tok = tok.strip()
    m = re.match(r"^\[(.+)\]!?$", tok)
    if not m:
        return None
    parts = split_ops(m.group(1))
    if not parts:
        return None
    base = norm(parts[0])
    off = 0
    if len(parts) > 1:
        t = parts[1].strip().lstrip("#")
        try:
            off = int(t, 0)
        except Exception:
            return None
    return base, off


def written(ins):
    """Registers written by ins (approximate but conservative: uses regs_access)."""
    try:
        _, rw = ins.regs_access()
        return {norm(ins.reg_name(x)) for x in rw} - {None}
    except Exception:
        return set()


def scan_function(img, md, st, fend):
    insns = list(md.disasm(img.read(st, fend - st), st))
    hits = []
    for i, ins in enumerate(insns):
        mn = ins.mnemonic
        if mn not in IND:
            continue
        ops = split_ops(ins.op_str)
        if not ops:
            continue
        rt = norm(ops[0])
        if not rt or rt.startswith("x") is False:
            continue
        # 1) def of target register: walk back until a write to rt
        load_va = None
        base = None
        for j in range(i - 1, max(-1, i - 17), -1):
            pj = insns[j]
            if rt in written(pj):
                pjs = pj.mnemonic + " " + pj.op_str
                if pj.mnemonic in ("ldr", "ldur"):
                    po = split_ops(pj.op_str)
                    if len(po) == 2 and norm(po[0]) == rt:
                        ea = mem_ea(po[1])
                        if ea and ea[1] == 0x30:
                            load_va = pj.address
                            base = ea[0]
                break
        if load_va is None or base is None:
            continue
        # 2) def of x0: walk back until a write to x0
        x0desc = "unk"
        for j in range(i - 1, max(-1, i - 25), -1):
            pj = insns[j]
            if "x0" not in written(pj):
                continue
            po = split_ops(pj.op_str)
            if pj.mnemonic in ("ldr", "ldur") and len(po) == 2 and norm(po[0]) == "x0":
                ea = mem_ea(po[1])
                if ea and ea[0] == base and ea[1] == 0x08:
                    x0desc = "Mem.z([%s+8])" % base
                elif ea:
                    x0desc = "[%s+%#x]" % (ea[0], ea[1])
            elif pj.mnemonic in ("mov", "add") and len(po) == 2 and norm(po[0]) == "x0":
                x0desc = "%s %s" % (pj.mnemonic, pj.op_str)
            break
        # 3) flags hint: MEM_Dyn test 0x1000 in the last 24 insns
        hint = ""
        for j in range(i - 1, max(-1, i - 25), -1):
            s = insns[j].mnemonic + " " + insns[j].op_str
            if "#0x1000" in s or "#0xc" in s and insns[j].mnemonic in ("tbnz", "tbz"):
                hint = "%#x:%s" % (insns[j].address, s)
                break
        # 4) any byte at +0x38 load near the call (Apple Mem tail flag)
        tail = ""
        for j in range(i - 1, max(-1, i - 14), -1):
            s = insns[j].mnemonic + " " + insns[j].op_str
            if "#0x38" in s and insns[j].mnemonic in ("ldrb", "ldr"):
                tail = "%#x:%s" % (insns[j].address, s)
                break
        hits.append({
            "func": st, "sym": img.exports.get(st, ""), "site": ins.address,
            "mnem": mn, "target": rt, "load": load_va, "base": base,
            "x0": x0desc, "dyn": hint, "tail38": tail,
            "ctx": " | ".join("%#x: %s %s" % (insns[k].address, insns[k].mnemonic, insns[k].op_str)
                              for k in range(max(0, i - 8), min(len(insns), i + 1))),
        })
    return hits


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "..", "logs", "xdel_exact.tsv")
    img = Image(LIB)
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    md.skipdata = True
    md.detail = True
    hits = []
    n = len(img.starts)
    for i, st in enumerate(img.starts):
        fend = img.starts[i + 1] if i + 1 < n else img.text_va + img.text_size
        try:
            hits.extend(scan_function(img, md, st, fend))
        except Exception as ex:
            print("# error func %#x: %s" % (st, ex), file=sys.stderr)
    os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
    with open(out, "w") as f:
        f.write("func\tsymbol\tsite\tmnem\ttarget\tload_va\tbase\tx0\tdyn_test\ttail38\n")
        for h in hits:
            f.write("%#x\t%s\t%#x\t%s\t%s\t%#x\t%s\t%s\t%s\t%s\n" % (
                h["func"], h["sym"], h["site"], h["mnem"], h["target"], h["load"],
                h["base"], h["x0"], h["dyn"], h["tail38"]))
    print("hits: %d -> %s" % (len(hits), out))
    for h in hits:
        print("%#x %#x %s %s->[%s+0x30] x0=%s dyn=%s tail38=%s %s" % (
            h["func"], h["site"], h["mnem"], h["target"], h["base"], h["x0"],
            h["dyn"], h["tail38"], h["sym"]))


if __name__ == "__main__":
    main()
