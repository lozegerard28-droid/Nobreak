#!/usr/bin/env python3
"""scan.py - fdwrite-scan (wave 24): for each portable signed target of the universe,
disassemble its function and report every call to a write-family function, with a
simple symbolic provenance of x0 (fd), x1 (buffer) and x2 (length) at the call site.

Outputs: out/write_stubs.tsv, out/write_calls.tsv, out/shape_calls.tsv, out/summary.txt
Run: /tmp/nb-ios-venv/bin/python scan.py
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lib

FAM_BASE = {
    "write", "pwrite", "writev", "pwritev",
    "write_nocancel", "pwrite_nocancel", "writev_nocancel", "pwritev_nocancel",
    "write$NOCANCEL", "pwrite$NOCANCEL", "writev$NOCANCEL", "pwritev$NOCANCEL",
    "fwrite", "fwrite_unlocked", "fputs", "fputs_unlocked", "fputc", "putc", "putchar",
    "puts", "printf", "fprintf", "dprintf", "send", "sendto", "sendmsg", "syslog",
    "guarded_write_np", "guarded_pwrite_np", "guarded_writev_np",
}
FD_KIND = {"write", "pwrite", "writev", "pwritev", "write_nocancel", "pwrite_nocancel",
           "writev_nocancel", "pwritev_nocancel", "send", "sendto", "sendmsg"}

# Island stubs of the 0x1a00c8000+ region resolved by agents/stubs-resolve (169 entries).
STUBS_TSV = os.path.join(lib.REPO, "agents", "stubs-resolve", "out", "stub_symbols_all.tsv")
# Extra island anchors found by disassembling known code of this wave:
#   ___swrite (libsystem_c 0x189533c0c): ldrsh w0,[x0,#0x12] ; sxtw x2,w2 ; bl 0x1900ce6b0
#   -> 0x1900ce6b0 is the write-family stub of the 0x1900c... island region (fd, buf, n).
EXTRA_STUBS = {0x1900ce6b0: ("libsystem_c.dylib", "_write", "anchor __swrite [x0+0x12]")}


def load_stubs():
    d = {}
    try:
        with open(STUBS_TSV) as f:
            f.readline()
            for line in f:
                q = line.rstrip("\n").split("\t")
                if len(q) >= 5:
                    d[int(q[0], 16)] = q[4].replace(" (déduit)", "")
    except Exception:
        pass
    for k, (im, nm, why) in EXTRA_STUBS.items():
        d[k] = nm
    return d


REGS = ["x%d" % i for i in range(29)]
CLOBBER = ["x%d" % i for i in range(19)]
SHORT = 46


def short(s):
    s = str(s)
    return s if len(s) <= SHORT else s[:SHORT - 3] + "..."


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


def rn(r):
    r = r.strip()
    if len(r) >= 2 and r[0] in "xw" and r[1:].isdigit():
        return "x" + r[1:]
    if r in ("wzr", "xzr"):
        return "ZR"
    if r in ("wsp", "sp"):
        return "SP"
    if r in ("w29", "x29"):
        return "FP"
    if r in ("w30", "x30"):
        return "LR"
    return r


def is_reg(r):
    r = r.strip()
    return bool(re.match(r"^[wxbhsdqWXBHSDQ][0-9]+$", r)) or r in (
        "wzr", "xzr", "wsp", "sp", "w29", "x29", "w30", "x30", "wzr", "lr", "fp")


def imm(t):
    t = t.strip()
    if not t.startswith("#"):
        return None
    try:
        return int(t[1:], 0)
    except Exception:
        return None


def mem_parse(t):
    """'[x0, #0x20]' / '[x0]' / '[x0, x1]' / '[x0, #8]!' -> (base, index, off, wb)"""
    wb = False
    t = t.strip()
    if t.endswith("!"):
        wb = True
        t = t[:-1]
    if not t.startswith("["):
        return None
    b = t.find("]")
    inner = t[1:b]
    post = t[b + 1:].strip()
    parts = [p.strip() for p in inner.split(",")]
    base = parts[0]
    idx = None
    off = 0
    for p in parts[1:]:
        v = imm(p)
        if v is not None:
            off = v
        elif is_reg(p):
            idx = rn(p)
    if post:
        v = imm(post)
        if v is not None:
            wb = True
            off = v
    return (rn(base), idx, off, wb)


def simplify_add(a, b):
    """a + b, both already strings."""
    if a.startswith("pg(") and b.startswith("const("):
        try:
            pg = int(a[3:-1], 16)
            off = int(b[6:-1], 0)
            return "abs(0x%x)" % (pg + off)
        except Exception:
            return "?"
    if a.startswith("const(") and b.startswith("const("):
        try:
            return "const(%#x)" % (int(a[6:-1], 0) + int(b[6:-1], 0))
        except Exception:
            return "?"
    if b == "const(0)":
        return a
    if a == "const(0)":
        return b
    return "%s+%s" % (short(a), short(b))


def fmt_expr(e):
    return short(e or "?")


class Tracer:
    def __init__(self, w, im, start, end):
        self.w = w
        self.im = im
        self.start = start
        self.end = end
        self.reg = {}
        self.calls = []
        self.svcs = []

    def reset(self):
        self.reg = {"x0": "A0", "x1": "A1", "x2": "A2", "x3": "A3", "x4": "A4",
                    "x5": "A5", "x6": "A6", "x7": "A7", "x8": "X8", "SP": "SP",
                    "FP": "FP", "LR": "LR"}

    def get(self, r):
        return self.reg.get(rn(r), "?")

    def set(self, r, e):
        self.reg[rn(r)] = e

    def call_clobber(self):
        for r in CLOBBER:
            self.reg[r] = "ret"

    def run(self, insns):
        self.reset()
        for addr, mn, ops in insns:
            o = split_ops(ops)
            if mn in ("mov", "movz", "movn"):
                self.op_mov(o, mn)
            elif mn == "movk":
                if len(o) >= 2 and is_reg(o[0]):
                    v = imm(o[1])
                    self.set(o[0], "%s|k%#x" % (fmt_expr(self.get(o[0])), v or 0))
            elif mn in ("adrp",):
                if len(o) >= 2:
                    v = imm(o[1])
                    self.set(o[0], "pg(0x%x)" % v if v is not None else "?")
            elif mn in ("adr",):
                v = imm(o[1]) if len(o) >= 2 else None
                self.set(o[0], "abs(0x%x)" % v if v is not None else "?")
            elif mn in ("add", "sub", "adds", "subs"):
                self.op_add(o, mn)
            elif mn in ("ldr", "ldrb", "ldrh", "ldrsb", "ldrsh", "ldrsw", "ldur", "ldurb",
                        "ldurh", "ldursb", "ldursh", "ldursw"):
                self.op_ldr(o, mn)
            elif mn in ("ldp", "ldpsw", "ldnp"):
                self.op_ldp(o, mn)
            elif mn in ("str", "strb", "strh", "stur", "sturb", "stp", "stnp"):
                self.op_str(o)
            elif mn in ("lsl", "lsr", "asr", "ror"):
                if len(o) >= 2 and is_reg(o[0]):
                    v = imm(o[1])
                    self.set(o[0], "%s<<%s" % (fmt_expr(self.get(o[0])), v if v is not None else "?"))
            elif mn in ("sxtw", "uxtw", "sxth", "uxth", "sxtb", "uxtb"):
                if len(o) >= 2 and is_reg(o[0]) and is_reg(o[1]):
                    self.set(o[0], self.get(o[1]))
            elif mn in ("cmp", "cmn", "tst", "ccmp", "ccmn", "cbz", "cbnz", "tbz", "tbnz", "nop",
                        "bti", "dmb", "isb", "dsb", "pacibsp", "autibsp", "xpaclri", "ret", "autia1716"):
                pass
            elif mn == "svc":
                self.svcs.append((addr, fmt_expr(self.get("x16")), fmt_expr(self.get("x0")),
                                  fmt_expr(self.get("x1")), fmt_expr(self.get("x2")),
                                  fmt_expr(self.get("x3"))))
                self.call_clobber()
            elif mn in ("bl", "b", "blraaz", "braaz", "blr", "br", "blraa", "braa", "blrab", "brab"):
                self.op_branch(addr, mn, o)
            elif mn.startswith("b.") or mn in ("b.al", "b.eq", "b.ne"):
                pass
            elif mn == "csel":
                if len(o) >= 3:
                    self.set(o[0], "sel(%s,%s)" % (fmt_expr(self.get(o[1])), fmt_expr(self.get(o[2]))))
            elif mn == "cset":
                self.set(o[0], "cset")
            elif mn in ("mul", "madd", "msub", "smull", "umull", "udiv", "sdiv", "lslv", "lsrv",
                        "and", "orr", "eor", "bic", "orn", "ands", "neg", "mvn", "mvnk", "rev",
                        "rev16", "rev32", "clz", "rbit", "extr", "ubfm", "sbfm", "bfm", "bfi",
                        "ubfx", "sbfx", "fmov", "fadd", "fsub", "fmul", "fdiv", "scvtf", "ucvtf",
                        "fcvtzs", "fcvtzu", "ldadd", "cas", "swp", "ldxr", "ldaxr", "stxr", "stlxr",
                        "clrex", "umulh", "smulh", "adc", "sbc", "cinc", "csinv", "csinc", "csneg"):
                if len(o) >= 3 and mn in ("orr", "and", "eor") and o[1].strip() in ("wzr", "xzr"):
                    v = imm(o[2])
                    if v is not None:
                        self.set(o[0], "const(%#x)" % v)
                    else:
                        self.set(o[0], "op:" + mn)
                elif len(o) >= 2 and is_reg(o[0]):
                    self.set(o[0], "op:" + mn)
            else:
                if o and is_reg(o[0]):
                    self.set(o[0], "?" + mn)

    def op_mov(self, o, mn):
        if len(o) < 2:
            return
        dst, src = o[0], o[1]
        v = imm(src)
        if v is not None:
            sh = 0
            for p in o[2:]:
                if p.startswith("lsl"):
                    q = imm(p.split()[-1]) if "#" in p else None
                    if q is None:
                        m = re.search(r"#(\S+)", p)
                        q = int(m.group(1), 0) if m else 0
                    sh = q or 0
            self.set(dst, "const(%#x)" % ((v << sh) & 0xffffffffffffffff))
            return
        if is_reg(src):
            e = self.get(src)
            if len(o) >= 3 and o[2].startswith("lsl"):
                m = re.search(r"#(\S+)", o[2])
                k = int(m.group(1), 0) if m else 0
                e = e if e.startswith("const(") else "%s<<%#x" % (fmt_expr(e), k)
            self.set(dst, e)
            return
        self.set(dst, "?")

    def op_add(self, o, mn):
        if len(o) < 3:
            return
        dst, a, b = o[0], o[1], o[2]
        if a.startswith("sp") or a.startswith("wsp"):
            ea = "SP"
        else:
            ea = self.get(a)
        if b.startswith("sp") or b.startswith("wsp"):
            eb = "SP"
        else:
            v = imm(b)
            if v is not None:
                eb = "const(%#x)" % (v & 0xffffffffffffffff)
            elif is_reg(b):
                eb = self.get(b)
            else:
                eb = "?"
        if mn in ("sub", "subs") and eb.startswith("const("):
            try:
                eb = "const(-%#x)" % int(eb[6:-1], 0)
            except Exception:
                pass
        if len(o) >= 4 and o[3].startswith("lsl"):
            pass
        self.set(dst, simplify_add(ea, eb))

    def op_ldr(self, o, mn):
        if len(o) < 2:
            return
        dst = o[0]
        mp = mem_parse(o[1])
        if mp is None:
            self.set(dst, "?ldr")
            return
        base, idx, off, wb = mp
        eb = self.get(base)
        if idx is not None:
            e = "[%s+%s]" % (fmt_expr(eb), fmt_expr(self.get(idx)))
        elif eb.startswith("pg("):
            try:
                e = "abs(0x%x)" % (int(eb[3:-1], 16) + off)
            except Exception:
                e = "?"
        elif eb.startswith("const(") and eb != "const(0)":
            try:
                e = "abs(0x%x)" % (int(eb[6:-1], 0) + off)
            except Exception:
                e = "?"
        else:
            e = "[%s+%#x]" % (short(eb), off)
        w = "b" if mn in ("ldrb", "ldurb") else ""
        self.set(dst, e + w)
        if wb:
            self.set(base, simplify_add(eb, "const(%#x)" % off))

    def op_ldp(self, o, mn):
        if len(o) < 3:
            return
        mp = mem_parse(o[2])
        if mp is None:
            return
        base, idx, off, wb = mp
        eb = self.get(base)
        if eb.startswith("pg("):
            try:
                a0 = int(eb[3:-1], 16) + off
                self.set(o[0], "abs(0x%x)" % a0)
                self.set(o[1], "abs(0x%x)" % (a0 + 8))
                return
            except Exception:
                pass
        self.set(o[0], "[%s+%#x]" % (short(eb), off))
        self.set(o[1], "[%s+%#x]" % (short(eb), off + 8))
        if wb:
            self.set(base, simplify_add(eb, "const(%#x)" % off))

    def op_str(self, o):
        if len(o) < 2:
            return
        mp = mem_parse(o[1])
        if mp is None:
            return
        base, idx, off, wb = mp
        if wb:
            self.set(base, simplify_add(self.get(base), "const(%#x)" % off))

    def op_branch(self, addr, mn, o):
        x0, x1, x2, x3 = (fmt_expr(self.get("x%d" % i)) for i in range(4))
        if mn in ("b", "bl") and o and o[0].startswith("#"):
            tgt = imm(o[0])
        elif mn in ("bl", "b") and o:
            mp = None
            tgt = None
        elif o and is_reg(o[0]):
            tgt = None
            target_expr = self.get(o[0])
        else:
            tgt = None
            target_expr = "?"
        rec = {"addr": addr, "mn": mn, "tgt": tgt, "reg": target_expr if tgt is None else "",
               "x0": x0, "x1": x1, "x2": x2, "x3": x3}
        if tgt is not None:
            if mn == "b" and self.start <= tgt < self.end:
                # internal branch: keep register state? conservative: keep
                return
            if mn == "b" and self.start <= tgt < self.end:
                return
            if not (self.start <= tgt < self.end):
                self.calls.append(rec)
                # tail call / call leaves the function
                if mn == "b":
                    # tail call: stop tracking (function ends)
                    return
                self.call_clobber()
                return
            # local bl inside function: clobber args, continue
            self.call_clobber()
            return
        # indirect
        self.calls.append(rec)
        if mn in ("blraaz", "blr", "blraa", "blrab"):
            self.call_clobber()
        elif mn in ("braaz", "br", "braa", "brab"):
            return


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    out = os.path.join(here, "out")
    os.makedirs(out, exist_ok=True)
    w = lib.World().preload()
    # write-family table
    fam = {}
    rows = []
    for va, (im, nm) in sorted(w.exp.items()):
        base = nm.lstrip("_").replace("$NOCANCEL", "")
        if base in FAM_BASE:
            fam.setdefault(va, []).append((im, nm))
            kind = "fd-write" if base in FD_KIND else ("stdio" if base.startswith(("fwrite", "fputs", "fput", "putc", "putc", "puts")) else "format")
            rows.append((va, im, nm, kind))
    rows.sort()
    with open(os.path.join(out, "write_stubs.tsv"), "w") as f:
        f.write("va\timage\tsymbol\tkind\n")
        for va, im, nm, kind in rows:
            f.write("0x%x\t%s\t%s\t%s\n" % (va, im, nm, kind))
    fam_va = {r[0] for r in rows}
    stubs = load_stubs()
    print("write-family exports:", len(rows), "| island stubs named:", len(stubs))

    # targets
    targets = {}
    with open(lib.AUTH_TSV) as f:
        hdr = f.readline()
        for line in f:
            q = line.rstrip("\n").split("\t")
            if len(q) < 6:
                continue
            slot, libn, sec, tgt, owner, sym = q[0], q[1], q[2], q[3], q[4], q[5]
            tva = int(tgt, 16)
            e = targets.setdefault(tva, {"owner": owner, "symbol": sym, "slots": []})
            e["slots"].append(slot)
    print("unique targets:", len(targets))

    calls_out = []
    shapes = []
    st = {"img_missing": 0, "mid": 0, "notext": 0, "short": 0, "cap": 0, "trunc": 0, "fails": 0}
    for tva in sorted(targets):
        t = targets[tva]
        im = w.img(t["owner"])
        if im is None:
            st["img_missing"] += 1
            continue
        if not im.text:
            st["notext"] += 1
            continue
        fs = im.func_start(tva)
        if fs is None:
            st["short"] += 1
            continue
        if fs != tva:
            st["mid"] += 1
        fe = im.func_end(fs)
        if fe is None or fe <= fs:
            st["short"] += 1
            continue
        if fe - fs > 0x4000:
            st["cap"] += 1
        try:
            insns = lib.disasm_range(im, fs, fe, cap=0x4000)
        except Exception:
            st["fails"] += 1
            continue
        tr = Tracer(w, im, fs, fe)
        try:
            tr.run(insns)
        except Exception as e:
            st["fails"] += 1
            continue
        for c in tr.calls:
            if c["tgt"] is not None:
                cv = c["tgt"]
                if cv in fam_va:
                    in_im = t["owner"]
                    sym = None
                    for im2, nm2 in fam[cv]:
                        sym = nm2
                    base = sym.lstrip("_").replace("$NOCANCEL", "")
                    kind = "W-fd" if base in FD_KIND else ("W-stdio" if base.startswith(("fwrite", "fputs", "fput", "putc", "puts")) else "W-fmt")
                    callee = sym
                    ck = kind
                elif w.resolve(cv) is not None:
                    ck = "ext"
                    callee = w.resolve(cv)[1]
                elif im.text[0] <= cv < im.text[1]:
                    ck = "local"
                    callee = im.sym_at(cv) or "0x%x" % cv
                elif cv in stubs:
                    nm2 = stubs[cv]
                    base2 = nm2.lstrip("_").replace("$NOCANCEL", "")
                    callee = "%s@0x%x" % (nm2, cv)
                    if base2 in FD_KIND:
                        ck = "stub-W-fd"
                    elif base2 in ("fwrite", "fwrite_unlocked", "fputs", "fputs_unlocked", "fputc", "putc", "putchar", "puts"):
                        ck = "stub-W-stdio"
                    elif base2 in ("printf", "fprintf", "dprintf", "asprintf", "snprintf"):
                        ck = "stub-W-fmt"
                    else:
                        ck = "stub-named"
                else:
                    ck = "island"
                    callee = "0x%x" % cv
            else:
                r = c["reg"]
                m = re.match(r"^abs\((0x[0-9a-f]+)\)", r)
                if m and w.got_owner(int(m.group(1), 16)) is not None:
                    ck = "got"
                    callee = "got@%s" % m.group(1)
                elif r.startswith("["):
                    ck = "field"
                    callee = r
                else:
                    ck = "indirect"
                    callee = r
            rec = (tva, t["owner"], t["symbol"], fs, c["addr"], c["mn"], ck, callee,
                   c["x0"], c["x1"], c["x2"], c["x3"])
            calls_out.append(rec)
            # shape candidate: callee unresolved (got / island / indirect) and x2 is a small constant
            m2 = re.match(r"^const\((0x[0-9a-f]+)\)$", c["x2"])
            if ck in ("island", "got", "indirect", "local", "stub-named") and m2:
                n = int(m2.group(1), 16)
                if 0 < n <= 4096:
                    shapes.append((tva, t["owner"], t["symbol"], fs, c["addr"], c["mn"], ck, callee,
                                   c["x0"], c["x1"], c["x2"], c["x3"]))

    with open(os.path.join(out, "write_calls.tsv"), "w") as f:
        f.write("target\tlib\tsymbol\tfunc\tcall\tmn\tcallee_kind\tcallee\tx0\tx1\tx2\tx3\n")
        for r in calls_out:
            f.write("0x%x\t%s\t%s\t0x%x\t0x%x\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n" % r)
    with open(os.path.join(out, "shape_calls.tsv"), "w") as f:
        f.write("target\tlib\tsymbol\tfunc\tcall\tmn\tcallee_kind\tcallee\tx0\tx1\tx2\tx3\n")
        for r in shapes:
            f.write("0x%x\t%s\t%s\t0x%x\t0x%x\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n" % r)
    from collections import Counter
    cc = Counter(r[6] for r in calls_out)
    with open(os.path.join(out, "summary.txt"), "w") as f:
        f.write("targets unique: %d\n" % len(targets))
        f.write("img_missing: %d  mid-not-start: %d  notext: %d  short: %d  cap>16k: %d  fails: %d\n" % (
            st["img_missing"], st["mid"], st["notext"], st["short"], st["cap"], st["fails"]))
        f.write("calls total: %d\n" % len(calls_out))
        for k, v in cc.most_common():
            f.write("  %-8s %d\n" % (k, v))
        f.write("shape candidates (unresolved callee, 0 < x2 const <= 4096): %d\n" % len(shapes))
    print(open(os.path.join(out, "summary.txt")).read())


if __name__ == "__main__":
    main()
