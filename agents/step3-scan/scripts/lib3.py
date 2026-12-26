#!/usr/bin/env python3
"""lib3.py - generic Mach-O image helper + symbolic trace for the step3-scan pass.

Works on any arm64e dsc image extracted by `ipsw dyld extract` (iOS 27.3).
Run with /tmp/nb-ios-venv/bin/python (capstone 5.0.7 + LIEF).
"""
import bisect
import glob
import os
import re
import struct

import lief
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM, CS_OPT_SKIPDATA

HERE = os.path.dirname(os.path.abspath(__file__))
AGENT = os.path.dirname(HERE)
REPO = os.path.abspath(os.path.join(AGENT, "..", ".."))
DSC_DIR = os.environ.get("STEP3_DSC", "/tmp/step3-scan/dsc")
AUTH_TSV = os.path.join(REPO, "agents", "universe2", "out", "auth_div0.tsv")


def uleb(data, pos):
    result = 0
    shift = 0
    while True:
        b = data[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, pos
        shift += 7


class Img:
    def __init__(self, path):
        self.path = path
        self.name = os.path.basename(path)
        self.data = open(path, "rb").read()
        mo = lief.MachO.parse(path)
        m = mo.at(0) if hasattr(mo, "at") else mo
        self.sections = []
        for s in m.sections:
            if s.size == 0:
                continue
            self.sections.append((s.virtual_address, s.virtual_address + s.size,
                                  s.offset, s.segment_name, s.name))
        self.sections.sort()
        self.text_va = self.text_hi = None
        for s in m.sections:
            if s.name == "__text" and s.segment_name == "__TEXT" and s.size:
                self.text_va = s.virtual_address
                self.text_hi = s.virtual_address + s.size
        self.starts = []
        self.exports = {}
        # LC_FUNCTION_STARTS decoded from the raw file: deltas start at the __TEXT
        # segment vmaddr (NOT the __text section va, which is 0x998 higher for dsc images).
        try:
            raw = self.data
            ncmds = struct.unpack_from("<I", raw, 16)[0]
            off = 32
            text_seg = None
            fs = None
            for _ in range(ncmds):
                cmd, cmdsize = struct.unpack_from("<II", raw, off)
                if cmd == 0x19:  # LC_SEGMENT_64
                    nm = raw[off + 8:off + 24].split(b"\0")[0]
                    if nm == b"__TEXT":
                        text_seg = struct.unpack_from("<Q", raw, off + 24)[0]
                elif cmd == 0x26:  # LC_FUNCTION_STARTS
                    fs = struct.unpack_from("<II", raw, off + 8)
                off += cmdsize
            if text_seg is not None and fs:
                data = raw[fs[0]:fs[0] + fs[1]]
                pos = 0
                cur = text_seg
                while pos < len(data):
                    d, pos = uleb(data, pos)
                    if d == 0:
                        break
                    cur += d
                    self.starts.append(cur)
        except Exception:
            pass
        try:
            for f in m.exported_functions:
                self.exports[f.address] = f.name
        except Exception:
            pass
        try:
            for f in m.exported_functions:
                self.exports.setdefault(f.address, f.name)
        except Exception:
            pass
        self.syms = {}
        try:
            for sy in m.symbols:
                if sy.name:
                    self.syms.setdefault(sy.value, sy.name)
        except Exception:
            pass
        del m, mo

    def va_to_off(self, va):
        for start, end, off, seg, name in self.sections:
            if start <= va < end:
                return off + (va - start)
        return None

    def read(self, va, n):
        off = self.va_to_off(va)
        if off is None or off < 0:
            return b""
        return self.data[off:off + n]

    def section_of(self, va):
        for start, end, off, seg, name in self.sections:
            if start <= va < end:
                return "%s.%s" % (seg, name)
        return None

    def u64(self, va):
        b = self.read(va, 8)
        return int.from_bytes(b, "little") if len(b) == 8 else None

    def func_start(self, va):
        i = bisect.bisect_right(self.starts, va) - 1
        return self.starts[i] if i >= 0 else None

    def func_end(self, va):
        i = bisect.bisect_right(self.starts, va)
        if i >= len(self.starts):
            return self.text_hi
        return self.starts[i]

    def dis_stream(self, start_va, end_va):
        data = self.read(start_va, end_va - start_va)
        md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
        md.skipdata = True
        return [(ins.address, ins.mnemonic, ins.op_str) for ins in md.disasm(data, start_va)]

    def sym_at(self, va):
        if va in self.exports:
            return self.exports[va]
        if va in self.syms:
            return self.syms[va]
        i = bisect.bisect_right(self.starts, va) - 1
        if i >= 0 and self.starts[i] == va:
            return None
        return None


def load_images():
    imgs = {}
    for p in sorted(glob.glob(os.path.join(DSC_DIR, "*"))):
        if not os.path.isfile(p) or os.path.getsize(p) < 4096:
            continue
        try:
            imgs[os.path.basename(p)] = Img(p)
        except Exception as ex:
            print("# cannot load %s: %s" % (p, ex))
    return imgs


def load_targets():
    """target VA -> dict(owner, symbol, slots). From universe2 auth_div0.tsv."""
    out = {}
    with open(AUTH_TSV) as f:
        head = f.readline().rstrip("\n").split("\t")
        ix = {k: i for i, k in enumerate(head)}
        for line in f:
            p = line.rstrip("\n").split("\t")
            if len(p) < len(head):
                continue
            t = int(p[ix["target"]], 16)
            d = out.setdefault(t, {"owner": p[ix["owner"]], "symbol": p[ix["symbol"]],
                                   "slots": [], "libs": set()})
            d["slots"].append(p[ix["slot"]])
            d["libs"].add(p[ix["lib"]])
    return out


# ---------------- symbolic trace (adapted from agents/jop-step2/scripts/scan_dispatch.py) --------------

REG64 = ["x%d" % i for i in range(31)]
REGS = set(REG64) | {"w%d" % i for i in range(31)} | {"sp", "wsp", "xzr", "wzr", "x29", "w29", "x30", "w30"}
UNK = ("UNK",)
SP = ("SP",)


def reg_base(r):
    if r in ("xzr", "wzr"):
        return "zr"
    if r.startswith("w"):
        return "x" + r[1:]
    return r


def is_w(r):
    return r.startswith("w")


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
    if k == "SP":
        return "SP"
    return "U"


def rooted(e, i=0):
    while True:
        k = e[0]
        if k == "A":
            return e[1] == i
        if k in ("L", "ADD"):
            e = e[1]
            continue
        return False


def a0_rooted(e):
    return rooted(e, 0)


def load_value(e, i=0):
    return e[0] == "L" and rooted(e, i)


def is_const(e):
    """Resolve constant expressions (ADD chains of C)."""
    if e[0] == "C":
        return e[1]
    if e[0] == "ADD" and e[1][0] in ("C", "ADD"):
        b = is_const(e[1])
        return None if b is None else b + e[2]
    return None


def classify_arg(e):
    if e[0] == "A":
        return "A%d" % e[1]
    if load_value(e, 0):
        return ("V64(" if not e[3] else "V32(") + show(e) + ")"
    if load_value(e, 1):
        return ("D64(" if not e[3] else "D32(") + show(e) + ")"
    if e[0] in ("ADD", "L") and a0_rooted(e):
        return "P(" + show(e) + ")"
    if e[0] in ("ADD", "L") and rooted(e, 1):
        return "Q(" + show(e) + ")"
    if e[0] == "C":
        return "C"
    return "U"


MEM_RE = re.compile(r"\[(x\d+|sp)(?:,\s*#(-?0x[0-9a-f]+|-?\d+))?\]$")
MEM_POST_RE = re.compile(r"\[(x\d+)\],\s*#(-?0x[0-9a-f]+|-?\d+)$")


def parse_imm(s):
    return int(s.strip(), 0)


def trace_func(img, start, end, max_insn=420):
    insns = img.dis_stream(start, end)
    env = {"x%d" % i: ("A", i) for i in range(8)}
    for i in range(8, 19):
        env["x%d" % i] = UNK
    for r in ("x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28"):
        env[r] = UNK
    env["sp"] = SP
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
        r = reg_base(r)
        if r in ("sp", "xzr", "x29", "x30"):
            return
        env[r] = ("L", e, 0, True) if e[0] != "C" else e

    for va, mn, op in insns[:max_insn]:
        parts = [p.strip() for p in op.split(",")] if op else []
        try:
            if mn in ("blraaz", "braaz", "blraa", "braa", "blrab", "brab", "blr", "braaz"):
                tgt = get(parts[0]) if parts and parts[0] in REGS else UNK
                args = [get("x%d" % i) for i in range(8)]
                calls.append((va, mn, tgt, args))
                if mn.startswith("bl"):
                    for i in range(19):
                        env["x%d" % i] = UNK
                continue
            if mn == "bl":
                tgt = ("C", parse_imm(parts[0][1:])) if parts and parts[0].startswith("#") else UNK
                args = [get("x%d" % i) for i in range(8)]
                calls.append((va, mn, tgt, args))
                for i in range(19):
                    env["x%d" % i] = UNK
                continue
            if mn == "b":
                if parts and parts[0].startswith("#"):
                    t = parse_imm(parts[0][1:])
                    if not (start <= t < start + max_insn * 4 + 16) or t >= end:
                        args = [get("x%d" % i) for i in range(8)]
                        calls.append((va, "tailb", ("C", t), args))
                continue
            if mn in ("br",):
                tgt = get(parts[0]) if parts and parts[0] in REGS else UNK
                if tgt[0] != "UNK":
                    calls.append((va, "br", tgt, [get("x%d" % i) for i in range(8)]))
                continue
            if mn in ("ret", "retab", "retaa"):
                continue
            if mn == "mov":
                dst, src = parts[0], parts[1]
                if src.startswith("#"):
                    (setw if is_w(dst) else set64)(dst, ("C", parse_imm(src[1:])))
                elif src in REGS:
                    e = get(src)
                    (setw if is_w(dst) else set64)(dst, e)
                else:
                    (setw if is_w(dst) else set64)(dst, UNK)
                continue
            if mn in ("movz", "movn"):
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
                else:
                    set64(dst, UNK)
                continue
            if mn == "adrp":
                dst = parts[0]
                if len(parts) > 1 and parts[1].startswith("#"):
                    set64(dst, ("C", parse_imm(parts[1][1:])))
                else:
                    set64(dst, UNK)
                continue
            if mn == "adr":
                set64(parts[0], UNK)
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
                    if is_const(a) is not None and is_const(eb) is not None:
                        e = ("C", is_const(a) + is_const(eb) if mn == "add" else is_const(a) - is_const(eb))
                    elif a[0] == "ADD" and eb[0] == "A":
                        e = UNK
                    else:
                        e = UNK
                else:
                    e = UNK
                (setw if is_w(dst) else set64)(dst, e)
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
            if mn in ("ldp", "ldpsw"):
                d1, d2 = parts[0], parts[1]
                rest = ",".join(parts[2:])
                m = MEM_RE.match(rest.strip())
                if m:
                    base = get(m.group(1))
                    off = parse_imm(m.group(2)) if m.group(2) else 0
                    set64(d1, ("L", base, off, False))
                    set64(d2, ("L", base, off + 8, False))
                else:
                    m = MEM_POST_RE.match(rest.strip())
                    if m:
                        base = get(m.group(1))
                        off0 = parse_imm(m.group(2))
                        set64(d1, ("L", base, 0, False))
                        set64(d2, ("L", base, 8, False))
                        env[reg_base(m.group(1))] = s_add(base, off0)
                    else:
                        set64(d1, UNK)
                        set64(d2, UNK)
                continue
            if mn in ("str", "stur", "strb", "strh", "stp", "sturb"):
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
                        env[reg_base(m.group(1))] = s_add(base, parse_imm(m.group(2)))
                continue
            if mn in ("cmp", "cmn", "tst", "ccmp", "pacibsp", "paciasp", "autibsp", "autiasp",
                      "bti", "nop", "hint", "csel", "csinc", "csinv", "csneg", "cset", "csetm"):
                continue
            # everything else: clobber dst register
            if parts and parts[0] in REGS and not mn.startswith("st") and mn.startswith(("l", "s", "a", "o", "e", "m", "f", "u", "b", "c", "r")):
                dst = parts[0]
                if dst.startswith(("x", "w")) and not mn.startswith(("cb", "tb", "b.")):
                    (setw if is_w(dst) else set64)(dst, UNK)
        except Exception:
            pass
    return calls, stores
