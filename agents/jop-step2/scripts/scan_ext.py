#!/usr/bin/env python3
"""Direct calls to code outside the dylib (shared-cache auth stubs, 0x1a00xxxxx) made
by the 521 signed-slot targets: which argument registers are loaded from the A0 struct?

Question jop-step2: a target T(A0) that directly calls a libc/syscall stub (memcpy,
memmove, memset, write, pwrite, pread, read, mmap, open, close, dlopen, ...) with
arguments taken from the A0 structure would give a stronger step-2 primitive without
any further dispatch.  Linear over-approximation, same engine as scan_dispatch.py.

Usage: python scan_ext.py > out/scan_ext.txt
"""
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))
from lib import Image, universe_targets  # noqa: E402
import scan_dispatch as sd  # noqa: E402

TEXT_LO = 0x19e790000
TEXT_HI = 0x19e9309a8


def main():
    img = Image()
    tgt = universe_targets()
    out = []
    for t in sorted(tgt):
        fstart, fend = tgt[t]
        if not (TEXT_LO <= t < TEXT_HI):
            continue
        end = min(fend, t + 0xc00) if fend - t > 0xc00 else fend
        insns = img.dis_stream(fstart, end)
        # replay a simplified trace: reuse trace_func but it ignores direct bl targets;
        # do a second pass keeping the env behaviour by re-implementing only 'bl'.
        # Easiest: modify: trace with monkeypatch isn't needed, we just re-run trace_func
        # logic inline via a tiny wrapper that also records bl.
        env = sd_env_reset()
        for va, mn, op in insns:
            if mn in ("bl", "b"):
                parts = [p.strip() for p in op.split(",")] if op else []
                if parts and parts[0].startswith("#"):
                    dst = int(parts[0][1:], 16)
                    if not (TEXT_LO <= dst < TEXT_HI):
                        args = [env.get("x%d" % i, sd.UNK) for i in range(6)]
                        cls = [sd.classify_arg(a) for a in args]
                        nv = sum(1 for c in cls if c.startswith("V"))
                        out.append((nv, t, va, mn, dst, cls))
                    if mn == "bl":
                        for i in range(19):
                            env["x%d" % i] = sd.UNK
                continue
            # let trace_func-style single-instruction step run: hack - call trace_func on
            # a 1-insn fake? Simpler: maintain env by replaying through a mini-stepper below.
            step(env, mn, op, va)
    out.sort(key=lambda x: (-x[0], x[1], x[2]))
    print("== direct calls from the 521 signed targets to external stubs (outside dylib) ==")
    for nv, t, va, mn, dst, cls in out:
        print("T=0x%x site=0x%x %s 0x%x V=%d args=[%s]" % (t, va, mn, dst, nv, ", ".join(cls)))


def sd_env_reset():
    env = {"x%d" % i: ("A", i) for i in range(8)}
    for i in range(8, 19):
        env["x%d" % i] = sd.UNK
    for r in ("x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28"):
        env[r] = sd.UNK
    env["sp"] = ("C", 0xdead0000)
    env["x29"] = sd.UNK
    env["x30"] = sd.UNK
    return env


def step(env, mn, op, va):
    """One-instruction env update (subset of scan_dispatch.trace_func)."""
    parts = [p.strip() for p in op.split(",")] if op else []
    get = lambda r: sd.UNK if sd.reg_base(r) in ("xzr",) else (("C", 0) if sd.reg_base(r) == "zr" else env.get(sd.reg_base(r), sd.UNK))

    def set64(r, e):
        r = sd.reg_base(r)
        if r not in ("sp", "xzr", "x29", "x30"):
            env[r] = e

    def setw(r, e):
        r = sd.reg_base(r)
        if r not in ("sp", "xzr", "x29", "x30"):
            env[r] = ("L", e, 0, True) if e[0] != "C" else e

    try:
        if mn in ("blraaz", "braaz", "blraa", "braa", "blr", "br", "blrab", "brab"):
            if mn.startswith("bl"):
                for i in range(19):
                    env["x%d" % i] = sd.UNK
            return
        if mn in ("mov",):
            d, s = parts[0], parts[1]
            e = ("C", sd.parse_imm(s[1:])) if s.startswith("#") else (get(s) if s in sd.REGS else sd.UNK)
            (setw if sd.is_w(d) else set64)(d, e)
        elif mn in ("movz", "movn"):
            v = sd.parse_imm(parts[1][1:]) if len(parts) > 1 and parts[1].startswith("#") else 0
            (setw if sd.is_w(parts[0]) else set64)(parts[0], ("C", v))
        elif mn == "movk":
            e = get(parts[0])
            if e[0] == "C" and parts[1].startswith("#"):
                shift = 0
                if len(parts) > 2 and parts[2].startswith("lsl"):
                    shift = int(parts[2].split()[1].lstrip("#"), 0)
                set64(parts[0], ("C", (e[1] & ~(0xFFFF << shift)) | (sd.parse_imm(parts[1][1:]) << shift)))
        elif mn == "adrp":
            set64(parts[0], ("C", sd.parse_imm(parts[1][1:])))
        elif mn == "adr":
            set64(parts[0], ("C", 0))
        elif mn in ("add", "sub") and len(parts) >= 3:
            d = parts[0]
            a = get(parts[1]) if parts[1] in sd.REGS else sd.UNK
            b = parts[2]
            if b.startswith("#"):
                imm = sd.parse_imm(b[1:])
                e = sd.s_add(a, imm if mn == "add" else -imm)
            elif b in sd.REGS:
                eb = get(b)
                e = ("C", a[1] + eb[1] if mn == "add" else a[1] - eb[1]) if (a[0] == "C" and eb[0] == "C") else sd.UNK
            else:
                e = sd.UNK
            (setw if sd.is_w(d) else set64)(d, e)
        elif mn in ("ldr", "ldur", "ldrsw", "ldrb", "ldrh", "ldrsb", "ldrsh"):
            d = parts[0]
            rest = op[len(d):].strip().lstrip(",").strip()
            m = sd.MEM_RE.match(rest)
            if m:
                base = get(m.group(1))
                off = sd.parse_imm(m.group(2)) if m.group(2) else 0
                wide = sd.is_w(d) or mn in ("ldrb", "ldrh", "ldrsb", "ldrsh", "ldrsw")
                (setw if wide else set64)(d, ("L", base, off, wide))
            else:
                m = sd.MEM_POST_RE.match(rest)
                if m:
                    base = get(m.group(1))
                    (setw if sd.is_w(d) else set64)(d, ("L", base, 0, sd.is_w(d) or mn != "ldr"))
                    env[sd.reg_base(m.group(1))] = sd.s_add(base, sd.parse_imm(m.group(2)))
                else:
                    (setw if sd.is_w(d) else set64)(d, sd.UNK)
        elif mn in ("ldp", "ldpsw"):
            d1, d2 = parts[0], parts[1]
            rest = ",".join(parts[2:])
            m = sd.MEM_RE.match(rest.strip())
            if m:
                base = get(m.group(1))
                off = sd.parse_imm(m.group(2)) if m.group(2) else 0
                set64(d1, ("L", base, off, False))
                set64(d2, ("L", base, off + 8, False))
            else:
                set64(d1, sd.UNK)
                set64(d2, sd.UNK)
        elif mn in ("str", "stur", "strb", "strh", "stp"):
            return
        elif mn in ("adrp", "pacibsp", "paciasp", "autibsp", "autiasp", "retab", "ret", "bti", "nop",
                    "hint", "cmp", "cmn", "tst", "cbz", "cbnz", "tbz", "tbnz", "b", "b.eq", "b.ne",
                    "b.ls", "b.lo", "b.hs", "b.hi", "b.cc", "b.cs", "b.ge", "b.le", "b.gt", "b.lt",
                    "b.mi", "b.pl", "b.vs", "b.vc", "ccmp", "csel", "csinc", "csinv", "csneg", "cset",
                    "csetm"):
            return
        elif parts and parts[0] in sd.REGS and not mn.startswith("st"):
            (setw if sd.is_w(parts[0]) else set64)(parts[0], sd.UNK)
    except Exception:
        pass


if __name__ == "__main__":
    main()
