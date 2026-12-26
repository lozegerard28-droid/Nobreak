#!/usr/bin/env python3
"""scan_x2.py - entry-taint scan of the 4-arg callable signed targets.

For every target T reachable as fn(x0=A0, x1=DB, x2=STR, x3=ONE) (same target list as
agents/sqllog-static: agents/universe2/out/auth_div0.tsv), walk the first instructions of T
with a simple register-taint forward simulation (no memory model beyond "load from tainted
base gives L(taint)"), and report:
  * every direct/tail/indirect call whose arguments still carry STR (x2, zExpanded = attacker
    SQL text "-- ...") or a value derived from it;
  * every memory access through x2 (deref: ldr/ldrb/ldrh/cbz on x2 => target treats zExpanded
    as C string / struct / buffer);
  * stores of STR-derived values.
Output: out/x2_entry.tsv (CALL/DEREF rows), out/x2_calls_str.txt (grouped by callee),
out/x2_summary.txt.
"""
import os, sys, collections
HERE = os.path.dirname(os.path.abspath(__file__))
AGENT = os.path.dirname(HERE)
REPO = os.path.abspath(os.path.join(AGENT, "..", ".."))
sys.path.insert(0, os.path.join(REPO, "agents", "step3-scan", "scripts"))
import lib3
from lookup import Lookup
lib3.DSC_DIR = os.environ.get("X2_DSC", "/tmp/sqllog-static/dsc")
OUT = os.path.join(AGENT, "out")
MAX_INSN = 160

# taints: None / 'A0' / 'DB' / 'STR' / 'ONE' / ('L', base, off) / ('B', base) / 'C' / 'U'
def is_str(t):
    if t is None: return False
    if isinstance(t, tuple): return is_str(t[1])
    return t == "STR"

def fmt(t):
    if t is None: return "U"
    if isinstance(t, tuple):
        if t[0] == "L": return "L(%s+0x%x)" % (fmt(t[1]), t[2])
        if t[0] == "B": return "B(%s)" % fmt(t[1])
        if t[0] == "P": return "P(%s)" % fmt(t[1])
    return t

def split_ops(ops):
    return [x.strip() for x in ops.split(",")] if ops.strip() else []

def regnum(r):
    r = r.strip()
    if r.startswith("x") or r.startswith("w"):
        try: return int(r[1:])
        except: return None
    if r == "sp" or r == "wsp": return 31
    if r == "xzr" or r == "wzr": return 32
    return None

def is_reg(r):
    return regnum(r) is not None

MEM_PREFIX = ("[",)

def parse_mem(op):
    """'[x0, #0x18]' or '[x0], #8' -> (base, off) or None"""
    s = op.strip()
    if not s.startswith("["): return None
    body = s.split("]")[0][1:]
    parts = [p.strip() for p in body.split(",")]
    base = parts[0]
    rn = regnum(base)
    if rn is None: return None
    off = 0
    if len(parts) > 1:
        p1 = parts[1]
        if p1.startswith("#"):
            try: off = int(p1[1:], 0)
            except: off = None
        else:
            off = None  # register index
    return (rn, off)

def trace(im, end, t0=("A0","DB","STR","ONE")):
    regs = [None]*32
    regs[0], regs[1], regs[2], regs[3] = t0
    calls = []   # (va, mn, target, taints[8])
    derefs = []  # (va, mn, kind)
    stores = []  # (va, mn, base, src)
    insns = im.dis_stream(t0_va[0], min(end, t0_va[0] + 4*MAX_INSN))
    skip_to[0] = None
    for i, (va, mn, ops) in enumerate(insns):
        if skip_to[0] is not None:
            if va < skip_to[0]:
                continue
            skip_to[0] = None
        op = split_ops(ops)
        if mn in ("pacibsp","autibsp","paciasp","autiasp","bti","nop","hint","dmb","dsb","isb","yield","sev","wfe","wfi","clrex","retaa","retab"):
            continue
        if mn in ("ret",):
            break
        if mn in ("b","b.al") and op and op[0].startswith("#"):
            t = int(op[0][1:], 16)
            if t < va or not (t0_va[0] <= t < end):
                calls.append((va, "tailb", "bl#0x%x" % t, [fmt(regs[k]) for k in range(8)]))
                break
            continue
        if mn in ("bl","tailb") and op and op[0].startswith("#"):
            t = int(op[0][1:], 16)
            calls.append((va, mn, "bl#0x%x" % t, [fmt(regs[k]) for k in range(8)]))
            for k in range(0, 19): regs[k] = None
            regs[19] = None
            continue
        if mn in ("blraaz","blraa","blr","braaz","braa","blrAA"):
            r = regnum(op[0]) if op else None
            tt = regs[r] if r is not None else None
            calls.append((va, mn, "reg:" + fmt(tt), [fmt(regs[k]) for k in range(8)]))
            if not mn.startswith("br"):
                for k in range(0, 19): regs[k] = None
            else:
                break
            continue
        if mn.startswith("b.") or mn in ("cbz","cbnz","tbz","tbnz"):
            if mn in ("cbz","cbnz") and op:
                rn = regnum(op[0])
                if rn is not None and rn < 31 and is_str(regs[rn]):
                    # STR is a non-null heap pointer: cbz never taken, cbnz always taken
                    tgt = op[1] if len(op) > 1 else ""
                    if tgt.startswith("#"):
                        t = int(tgt[1:], 16)
                        if mn == "cbnz":
                            if t0_va[0] <= t < end:
                                # jump: skip instructions until t
                                skip_to[0] = t
                            else:
                                calls.append((va, "cbz_tail", "bl#0x%x" % t, [fmt(regs[k]) for k in range(8)]))
                                break
                    continue
            continue
        if mn in ("ldr","ldrb","ldrh","ldrsb","ldrsh","ldrsw","ldurb","ldurh","ldur","ldursw","ldar","ldxr","ldaxr"):
            if len(op) >= 2:
                mem = parse_mem(op[1])
                rd = regnum(op[0])
                if mem:
                    rb, off = mem
                    bt = regs[rb] if rb < 31 else None
                    if is_str(bt):
                        derefs.append((va, mn, "ld from %s" % (fmt(bt) if off is None else "L(%s+0x%x)" % (fmt(bt), off))))
                    if rd is not None and rd < 31:
                        if bt is not None and bt not in ("C","U") and off is not None and not mn.endswith("b") and mn not in ("ldrb","ldrb","ldrsb","ldurb"):
                            regs[rd] = ("L", bt, off)
                        elif bt is not None and bt not in ("C","U") and off is not None:
                            regs[rd] = ("L", bt, off)
                        else:
                            regs[rd] = None
            continue
        if mn in ("ldp","ldnp","ldpsw"):
            if len(op) >= 3:
                mem = parse_mem(op[2])
                r1 = regnum(op[0]); r2 = regnum(op[1])
                if mem and mem[1] is not None:
                    rb, off = mem
                    bt = regs[rb] if rb < 31 else None
                    if is_str(bt): derefs.append((va, mn, "ldp from %s" % fmt(bt)))
                    for rr, o in ((r1, 0), (r2, 8)):
                        if rr is not None and rr < 31:
                            regs[rr] = ("L", bt, off + o) if (bt is not None and bt not in ("C","U")) else None
                else:
                    for rr in (r1, r2):
                        if rr is not None and rr < 31: regs[rr] = None
            continue
        if mn in ("str","strb","strh","stur","sturb","sturh","stp","stnp","stlr","stxr","stlxr"):
            # find mem operand
            for j, o in enumerate(op):
                if o.startswith("["):
                    mem = parse_mem(o)
                    if mem and mem[0] < 31:
                        rb, off = mem
                        bt = regs[rb]
                        if is_str(bt):
                            derefs.append((va, mn, "st to %s" % fmt(bt)))
                    break
            # stores of tainted source
            if mn in ("str","strb","strh","stur"):
                rs = regnum(op[0]) if op else None
                mem = parse_mem(op[1]) if len(op) > 1 else None
                if rs is not None and rs < 31 and is_str(regs[rs]) and mem:
                    stores.append((va, mn, "x%d" % mem[0], fmt(regs[rs])))
            elif mn in ("stp",):
                for k in (0, 1):
                    rs = regnum(op[k]) if len(op) > k else None
                    if rs is not None and rs < 31 and is_str(regs[rs]):
                        stores.append((va, mn, op[2] if len(op) > 2 else "?", fmt(regs[rs])))
            continue
        if mn in ("mov","movz","movn","movk","orr","and","bic","eon","eor","add","adds","sub","subs","neg","cmp","cmn","tst","lsl","lsr","asr","ubfx","sbfx","uxtb","uxth","uxtw","sxtb","sxth","sxtw","extr","mul","madd","csel","csinc","csinv","csneg","cset","csetm","ccmp","ccmn","adr","adrp","dup","movi","fmov","ldrsw"):
            if mn in ("cmp","cmn","tst","ccmp","ccmn"):
                continue
            if mn in ("adr","adrp"):
                rd = regnum(op[0]) if op else None
                if rd is not None and rd < 31: regs[rd] = "C"
                continue
            if mn == "add" and len(op) >= 2 and (op[1] in ("sp",)):
                continue
            if len(op) >= 2:
                rd = regnum(op[0])
                if rd is None or rd >= 31: continue
                if mn in ("mov","orr","and","add","sub","adds","subs","neg","lsl","lsr","asr","uxtw","sxtw","uxtb","uxth","sxtb","sxth","extr") and is_reg(op[1]):
                    rs = regnum(op[1])
                    st = regs[rs] if rs is not None and rs < 31 else None
                    if st in ("A0","DB","STR","ONE") or isinstance(st, tuple):
                        if mn in ("add",) and len(op) >= 3 and op[2].startswith("#"):
                            try: off = int(op[2][1:], 0)
                            except: off = None
                            if off is not None and isinstance(st, tuple) and st[0] == "L":
                                regs[rd] = ("L", st[1], st[2] + off)
                            elif off is not None:
                                regs[rd] = ("L", st, off) if False else st
                            else: regs[rd] = st
                        else:
                            regs[rd] = st
                    else:
                        # mov with xzr / untainted
                        if mn == "mov" and op[1] in ("xzr","wzr"):
                            regs[rd] = "C"
                        else:
                            regs[rd] = None
                elif mn in ("movz","movn","movk","adrp","dup","movi","fmov","cset","csetm","csel","csinc","csinv","csneg"):
                    regs[rd] = "C" if mn in ("movz","movn","movk","adrp","cset","csetm") else None
                else:
                    regs[rd] = None
            continue
        # default: clobber first operand if register
        if op and is_reg(op[0]):
            rd = regnum(op[0])
            if rd is not None and rd < 31:
                regs[rd] = None
        # ignore
    return calls, derefs, stores

def main():
    t0 = time.time()
    L = Lookup()
    tgts = lib3.load_targets()
    rows = []
    missing = collections.Counter()
    def find_img(va):
        for nm, im in L.imgs.items():
            if im.text_va is not None and im.text_va <= va < im.text_hi: return im
        return None
    for T in sorted(tgts):
        d = tgts[T]
        im = find_img(T)
        if im is None:
            missing[d["owner"] + ":nottext"] += 1; continue
        end = im.func_end(T)
        if end <= T: end = T + 4*MAX_INSN
        t0_va[0] = T
        try:
            calls, derefs, stores = trace(im, end)
        except Exception as ex:
            missing["err"] += 1
            continue
        sym = d["symbol"]
        for (va, mn, target, args) in calls:
            if any(is_str_arg(a) for a in args):
                if target.startswith("bl#"):
                    cva = int(target[3:], 16); cal = L.sym(cva) or "?"; cimg = L.img_of(cva) or "?"
                else:
                    cal = target; cimg = "indirect"
                rows.append(("CALL", T, im.name, sym, va, mn, target, cal, cimg, "|".join(args)))
        for (va, mn, kind) in derefs:
            rows.append(("DEREF", T, im.name, sym, va, mn, kind, "", "", ""))
        for (va, mn, base, src) in stores:
            rows.append(("STORE", T, im.name, sym, va, mn, base, src, "", ""))
    with open(os.path.join(OUT, "x2_entry.tsv"), "w") as f:
        f.write("kind\tT\timg\tsym\tsite\tmn\ttarget_or_kind\tcallee\tcallee_img\targs\n")
        for r in rows:
            f.write("\t".join(str(x) for x in r) + "\n")
    # grouped output
    calls = [r for r in rows if r[0] == "CALL"]
    grp = collections.defaultdict(list)
    for r in calls:
        key = (r[7], tuple(r[9].split("|")[:4]))
        grp[key].append(r)
    with open(os.path.join(OUT, "x2_calls_str.txt"), "w") as f:
        for (cal, a), lst in sorted(grp.items(), key=lambda kv: (-len(kv[1]), kv[0][0])):
            f.write("== %s  args=%s  (%d)\n" % (cal, "|".join(a), len(lst)))
            seen = set()
            for r in lst:
                k = (r[1], r[4])
                if k in seen: continue
                seen.add(k)
                f.write("   T=0x%x %s %s site=0x%x %s %s [%s]\n" % (int(r[1]), r[2], r[3], int(r[4]), r[5], r[6], r[9]))
    with open(os.path.join(OUT, "x2_summary.txt"), "w") as f:
        f.write("targets=%d rows=%d calls=%d derefs=%d stores=%d missing=%s\n" % (
            len(tgts), len(rows), len(calls), len([r for r in rows if r[0]=="DEREF"]),
            len([r for r in rows if r[0]=="STORE"]), dict(missing)))
        f.write("elapsed=%.1fs\n" % (time.time()-t0))
    print(open(os.path.join(OUT, "x2_summary.txt")).read())

def is_str_arg(a):
    return a == "STR" or a.startswith("L(STR")

t0_va = [0]
skip_to = [None]
if __name__ == "__main__":
    import time
    main()
