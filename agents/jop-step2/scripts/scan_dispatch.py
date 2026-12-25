#!/usr/bin/env python3
"""Symbolic linear scan of the 521 signed-slot targets (libsqlite3 27.3, arm64e).

Question (jop-step2): from the step-1 capability
    G (0x19e913078, slot 0x1e4154af8): fn(x0 = chosen 64-bit value, x1 = &glue-stack,
                                          x2.. = residues)
which callable signed targets T (the 521 in-text targets of the 882 copyable slots)
turn T(A0) into a stronger call: indirect call whose target AND several argument
registers are loaded values from the structure pointed by A0 (or from a chain
rooted at A0), instead of only A0 itself / pointers A0+off?

The scan is a linear over-approximation (no path sensitivity): a register that
could not be tracked precisely becomes UNK and stays UNK until rewritten.  On a
direct `bl` x0..x18 are clobbered (UNK), x19..x28 kept.  Every indirect call site
(blraaz/braaz/blraa/braa/br) is recorded with per-argument expressions.

Outputs (stdout, tee to out/scan_dispatch.txt):
  * all indirect call sites with target loaded from A0-chain: one line each
  * ranking of targets: count of loaded-value args (64-bit) and pointer args
  * stores with address and/or value loaded from A0-chain
"""
import re
import sys
import os

sys.path.insert(0, os.path.dirname(__file__))
from lib import Image, universe_targets  # noqa: E402

REG64 = ["x%d" % i for i in range(31)]
REGS = set(REG64) | {"w%d" % i for i in range(31)} | {"sp", "wsp", "xzr", "wzr", "x29", "w29", "x30", "w30"}


def reg_base(r):
    if r in ("xzr", "wzr"):
        return "zr"
    if r.startswith("w"):
        return "x" + r[1:]
    return r


def is_w(r):
    return r.startswith("w")


# expression kinds
# ('A', i)            argument register i at entry
# ('L', base, off, w) load; base is an expression, w=32bit?
# ('ADD', base, imm)
# ('C', val)
# ('UNK',)
UNK = ("UNK",)
A0 = ("A", 0)


def s_add(e, imm):
    if e[0] == "ADD":
        return ("ADD", e[1], e[2] + imm)
    return ("ADD", e, imm)


def show(e, depth=0):
    if depth > 6:
        return "..."
    k = e[0]
    if k == "A":
        return "A%d" % e[1]
    if k == "L":
        return "L%s[%s+0x%x]" % ("w" if e[3] else "", show(e[1], depth + 1), e[2])
    if k == "ADD":
        if e[2] == 0:
            return show(e[1], depth + 1)
        return "(%s+0x%x)" % (show(e[1], depth + 1), e[2])
    if k == "C":
        return "0x%x" % e[1]
    return "U"


def a0_rooted(e):
    while True:
        k = e[0]
        if k == "A":
            return e[1] == 0
        if k in ("L", "ADD"):
            e = e[1] if k == "L" else e[1]
            continue
        return False


def load_value(e):
    """True if e is a plain load chain rooted at A0 with no pointer arithmetic except +off."""
    return e[0] == "L" and a0_rooted(e)


MEM_RE = re.compile(r"\[(x\d+|sp)(?:,\s*#(-?0x[0-9a-f]+|-?\d+))?\]$")
MEM_POST_RE = re.compile(r"\[(x\d+)\],\s*#(-?0x[0-9a-f]+|-?\d+)$")


def parse_imm(s):
    s = s.strip()
    return int(s, 0)


def trace_func(img, start, end):
    """Return (calls, stores) for the function [start, end)."""
    insns = img.dis_stream(start, end)
    env = {"x%d" % i: ("A", i) for i in range(8)}
    # x8..x18 unknown at entry
    for i in range(8, 19):
        env["x%d" % i] = UNK
    for r in ("x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28"):
        env[r] = UNK
    env["sp"] = ("C", 0xdead0000)  # marker: stack-derived, not A0
    env["x29"] = UNK
    env["x30"] = UNK
    calls = []
    stores = []

    def get(r):
        r = reg_base(r)
        if r == "xzr":
            return ("C", 0)
        if r == "x29":
            return UNK
        return env.get(r, UNK)

    def set64(r, e):
        r = reg_base(r)
        if r in ("sp", "xzr", "x29", "x30"):
            return
        env[r] = e

    def setw(r, e):
        # 32-bit write: zero extends; keep as truncation marker if it was 64-bit
        r = reg_base(r)
        if r in ("sp", "xzr", "x29", "x30"):
            return
        env[r] = ("L", e, 0, True) if e[0] != "C" else e

    for va, mn, op in insns:
        parts = [p.strip() for p in op.split(",")] if op else []
        try:
            if mn in ("blraaz", "braaz"):
                tgt = get(parts[0])
                args = [get("x%d" % i) for i in range(8)]
                calls.append((va, mn, tgt, args))
                if mn == "blraaz":
                    for i in range(19):
                        env["x%d" % i] = UNK
                continue
            if mn in ("blraa", "braa", "blr", "br", "blrab", "brab"):
                calls.append((va, mn, UNK, [get("x%d" % i) for i in range(8)]))
                if mn.startswith("bl"):
                    for i in range(19):
                        env["x%d" % i] = UNK
                continue
            if mn in ("bl",):
                # direct call: clobber x0..x18
                for i in range(19):
                    env["x%d" % i] = UNK
                continue
            if mn in ("pacibsp", "paciasp", "autibsp", "autiasp", "retab", "ret", "bti", "nop", "hint",
                      "cmp", "cmn", "tst", "cbz", "cbnz", "tbz", "tbnz", "b", "b.eq", "b.ne", "b.ls",
                      "b.lo", "b.hs", "b.hi", "b.cc", "b.cs", "b.ge", "b.le", "b.gt", "b.lt", "b.mi",
                      "b.pl", "b.vs", "b.vc", "ccmp", "csel", "csinc", "csinv", "csneg", "cset", "csetm"):
                continue
            if mn == "mov":
                dst, src = parts[0], parts[1]
                if src.startswith("#"):
                    (setw if is_w(dst) else set64)(dst, ("C", parse_imm(src[1:])))
                elif src in REGS:
                    e = get(src)
                    if is_w(dst):
                        setw(dst, e)
                    else:
                        set64(dst, e)
                else:
                    (setw if is_w(dst) else set64)(dst, UNK)
                continue
            if mn == "movz" or mn == "movn":
                dst = parts[0]
                v = parse_imm(parts[1][1:]) if len(parts) > 1 and parts[1].startswith("#") else 0
                (setw if is_w(dst) else set64)(dst, ("C", v))
                continue
            if mn == "movk":
                dst = parts[0]
                e = get(dst)
                if e[0] == "C" and len(parts) >= 2 and parts[1].startswith("#"):
                    shift = 0
                    if len(parts) > 2 and parts[2].startswith("lsl"):
                        shift = int(parts[2].split()[1].lstrip("#"), 0)
                    set64(dst, ("C", (e[1] & ~(0xFFFF << shift)) | (parse_imm(parts[1][1:]) << shift)))
                continue
            if mn in ("adrp",):
                dst = parts[0]
                set64(dst, ("C", parse_imm(parts[1][1:])))
                continue
            if mn == "adr":
                set64(parts[0], ("C", 0))
                continue
            if mn in ("add", "sub") and len(parts) >= 3:
                dst = parts[0]
                a = get(parts[1]) if parts[1] in REGS else UNK
                b = parts[2]
                if b.startswith("#"):
                    imm = parse_imm(b[1:])
                    e = s_add(a, imm if mn == "add" else -imm)
                elif b in REGS:
                    eb = get(b)
                    if a[0] == "C" and eb[0] == "C":
                        e = ("C", a[1] + eb[1] if mn == "add" else a[1] - eb[1])
                    else:
                        e = UNK
                else:
                    e = UNK
                if a[0] == "C" and e[0] == "ADD":
                    e = ("C", 0) if False else e
                (setw if is_w(dst) else set64)(dst, e)
                continue
            if mn in ("adds", "subs", "and", "ands", "orr", "eor", "lsl", "lsr", "asr", "mul", "madd",
                      "msub", "sxtw", "uxtw", "sxth", "uxth", "sxtb", "uxtb", "sbfx", "ubfx", "bfi", "bfxil",
                      "extr", "ubfm", "sbfm", "rev", "rev16", "rev32", "rbit", "clz", "neg", "negs", "mvn",
                      "adrp", "adcs", "sbcs", "ngc", "cinc", "lslv", "lsrv", "asrv", "udiv", "sdiv", "smaddl",
                      "umaddl", "smull", "umull", "fcvt", "scvtf", "ucvtf", "fmov"):
                dst = parts[0] if parts else None
                if dst and dst in REGS and mn not in ("cinc",):
                    (setw if is_w(dst) else set64)(dst, UNK)
                elif dst and dst in REGS:
                    (setw if is_w(dst) else set64)(dst, UNK)
                continue
            if mn in ("ldr", "ldur", "ldrsw", "ldrb", "ldrh", "ldrsb", "ldrsh"):
                dst = parts[0]
                rest = op[len(dst):].strip().lstrip(",").strip()
                m = MEM_RE.match(rest)
                if m:
                    base = get(m.group(1))
                    off = parse_imm(m.group(2)) if m.group(2) else 0
                    wide = is_w(dst) or mn in ("ldrb", "ldrh", "ldrsb", "ldrsh", "ldrsw")
                    e = ("L", base, off, wide)
                    if mn == "ldrb" or mn == "ldrh":
                        e = ("L", base, off, True)
                    (setw if wide else set64)(dst, e)
                else:
                    m = MEM_POST_RE.match(rest)
                    if m:
                        base = get(m.group(1))
                        (setw if is_w(dst) else set64)(dst, ("L", base, 0, is_w(dst) or mn != "ldr"))
                        env[reg_base(m.group(1))] = s_add(base, parse_imm(m.group(2)))
                    else:
                        (setw if is_w(dst) else set64)(dst, UNK)
                continue
            if mn == "ldp" or mn == "ldpsw":
                d1, d2 = parts[0], parts[1]
                rest = ",".join(parts[2:])
                m = MEM_RE.match(rest.strip())
                if m:
                    base = get(m.group(1))
                    off = parse_imm(m.group(2)) if m.group(2) else 0
                    set64(d1, ("L", base, off, False))
                    set64(d2, ("L", base, off + 8, False))
                else:
                    set64(d1, UNK)
                    set64(d2, UNK)
                continue
            if mn in ("str", "stur", "strb", "strh", "stp"):
                if mn == "stp":
                    srcs = [get(parts[0]), get(parts[1])]
                    rest = ",".join(parts[2:])
                else:
                    srcs = [get(parts[0])]
                    rest = op[len(parts[0]):].strip().lstrip(",").strip()
                m = MEM_RE.match(rest.strip())
                if m:
                    base = get(m.group(1))
                    off = parse_imm(m.group(2)) if m.group(2) else 0
                    stores.append((va, mn, base, off, srcs))
                else:
                    m = MEM_POST_RE.match(rest.strip())
                    if m:
                        base = get(m.group(1))
                        stores.append((va, mn, base, 0, srcs))
                continue
            if mn in ("ldrsh", "ldxr", "ldaxr", "stxr", "stlxr", "cas", "casp", "swp", "ldadd", "ldset",
                      "ldclr", "ldarb", "ldar", "stlr", "stlrb", "ldapr", "ldraa", "ldrab", "braa", "braaz",
                      "ldraaz"):
                dst = parts[0] if parts else None
                if dst and dst in REGS and mn.startswith("ld"):
                    (setw if is_w(dst) else set64)(dst, UNK)
                continue
            # default: try to clobber first operand if it looks like a register
            if parts and parts[0] in REGS and mn not in ("stp",):
                dst = parts[0]
                if not mn.startswith("st") and mn not in ("cmp", "bic", "tst"):
                    (setw if is_w(dst) else set64)(dst, UNK)
        except Exception as ex:  # pragma: no cover - robustness
            pass
    return calls, stores


def classify_arg(e):
    if e[0] == "A":
        return "A%d" % e[1]
    if load_value(e):
        if not e[3]:
            return "V64(" + show(e) + ")"
        return "V32(" + show(e) + ")"
    if e[0] in ("ADD", "L") and a0_rooted(e):
        return "P(" + show(e) + ")"
    if e[0] == "C":
        return "C"
    return "U"


def main():
    img = Image()
    tgt = universe_targets()
    rows = []
    allcalls = []
    allstores = []
    for t in sorted(tgt):
        fstart, fend = tgt[t]
        if not (img.text_va <= t < img.text_va + img.text_size):
            continue
        # disassemble from func start to end (bounded)
        end = min(fend, t + 0xc00) if fend - t > 0xc00 else fend
        calls, stores = trace_func(img, fstart, end)
        for (va, mn, target, args) in calls:
            if target is not UNK and a0_rooted(target) and target[0] == "L":
                cls = [classify_arg(a) for a in args[:6]]
                nv = sum(1 for c in cls if c.startswith("V"))
                np_ = sum(1 for c in cls if c.startswith("P("))
                allcalls.append((nv, np_, t, va, mn, show(target), cls))
        for (va, mn, base, off, srcs) in stores:
            if a0_rooted(base) and base[0] in ("L", "ADD"):
                allstores.append((t, va, mn, show(base), off, [show(s) for s in srcs]))

    allcalls.sort(key=lambda x: (-(x[0] * 2 + x[1]), x[2], x[3]))
    print("== indirect calls with target loaded through A0 chain (linear over-approx) ==")
    for nv, np_, t, va, mn, tgt_s, cls in allcalls:
        print("T=0x%x site=0x%x %-7s tgt=%-28s V=%d P=%d  args=[%s]" % (t, va, mn, tgt_s, nv, np_, ", ".join(cls)))
    print()
    print("== summary by args ==")
    for nv, np_, t, va, mn, tgt_s, cls in allcalls:
        if nv >= 1:
            print("T=0x%x site=0x%x tgt=%-28s args=[%s]" % (t, va, tgt_s, ", ".join(cls)))
    print()
    print("== stores through A0-chain pointers (base loaded) ==")
    for t, va, mn, b, off, srcs in allstores:
        print("T=0x%x site=0x%x %-4s base=%s +0x%x srcs=%s" % (t, va, mn, b, off, srcs))


if __name__ == "__main__":
    main()
