#!/usr/bin/env python3
"""scan_retstore.py - look for "dispatchers that store the return value".

For every signed target T of the portable universe (agents/universe2/out/auth_div0.tsv,
4 361 targets), linear entry trace (first ~220 instructions) with a small taint model:

  initial: x0=A0 (attacker struct), x1=DB (sqlite3*), x2=STR (zExpanded), x3=ONE (1)
  tags: A0 DB STR ONE C U RET  ('P', base, off) computed pointer  ('L', base, off) loaded value

Reports:
  * indirect calls (blraaz/blraa/braaz/braa/ibr...) with the callee tag (e.g. ('L','A0',0x10)
    = function pointer read from [A0+0x10]) and argument tags;
  * every store of the CALL RETURN VALUE (tag RET, 32-bit w0 or 64-bit x0) to memory, with the
    store base tag / offset / width, and whether it follows an indirect call;
  * direct-call-return stores too (case (a) of the brief).

Second pass: functions containing the 38 "form C" sites (agents/x2-sites-scan/out/x2_formc.tsv)
that are not already in the target list.

Outputs: out/retstore.tsv (stores of return values), out/indirect_calls.tsv (all indirect calls
with callee tag), out/summary.txt.
"""
import os, sys, collections

HERE = os.path.dirname(os.path.abspath(__file__))
AGENT = os.path.dirname(HERE)
REPO = os.path.abspath(os.path.join(AGENT, "..", ".."))
sys.path.insert(0, os.path.join(REPO, "agents", "step3-scan", "scripts"))
sys.path.insert(0, os.path.join(REPO, "agents", "x2-sites-scan", "scripts"))
import lib3
from lookup import Lookup
lib3.DSC_DIR = os.environ.get("RS_DSC", "/tmp/sqllog-static/dsc")

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

OUT = os.path.join(AGENT, "out")
MAX_INSN = 220
KNOWN_NONZERO = ("A0", "DB", "STR", "ONE")
CALL_MN = ("blraaz", "blraa", "blr", "braaz", "braa", "blrAA", "blrabz", "blrab")
IND_MN = ("braaz", "braa", "br")


def split_ops(ops):
    out = []
    depth = 0
    cur = ""
    for ch in ops:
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


def ridx(r):
    r = r.strip()
    if len(r) >= 2 and r[0] in ("x", "w") and r[1:].isdigit():
        v = int(r[1:])
        return v if v < 31 else 32
    if r in ("sp", "wsp"):
        return 31
    if r in ("xzr", "wzr"):
        return 32
    return None


def is_wreg(r):
    return r.strip().startswith("w")


def parse_mem(op):
    s = op.strip().rstrip("!")
    if not s.startswith("["):
        return None
    e = s.index("]")
    body = s[1:e]
    parts = [p.strip() for p in body.split(",")]
    base = ridx(parts[0])
    if base is None:
        return None
    if len(parts) == 1:
        return (base, 0, False)
    p1 = parts[1]
    if p1.startswith("#"):
        try:
            return (base, int(p1[1:], 0), False)
        except Exception:
            return (base, None, False)
    return (base, None, True)  # register index (scale)


def fmt(t):
    if t is None:
        return "U"
    if isinstance(t, tuple):
        if t[0] == "L":
            return "L(%s+%s)" % (fmt(t[1]), hex(t[2]) if t[2] is not None else "?")
        if t[0] == "P":
            return "P(%s+%s)" % (fmt(t[1]), hex(t[2]) if t[2] is not None else "?")
    return str(t)


def is_addr_of(t, root):
    """True when t denotes an address computed from root (A0 ...)."""
    return t == root or (isinstance(t, tuple) and t[0] == "P" and t[1] == root)


def addr_tag(t):
    """turn a base tag into an address tag ('P', base, off) or None"""
    if t is None or t == "C" or t == "U":
        return None
    if isinstance(t, tuple) and t[0] == "P":
        return t
    if isinstance(t, tuple) and t[0] == "L":
        # pointer loaded from memory: address = loaded pointer + off
        return ("P", t, 0)
    return ("P", t, 0)


def add_off(at, off):
    if at is None:
        return None
    if isinstance(at, tuple) and at[0] == "P":
        if at[2] is None or off is None:
            return ("P", at[1], None)
        return ("P", at[1], at[2] + off)
    return at


def trace(im, end, T, t0=("A0", "DB", "STR", "ONE")):
    regs = ["U"] * 32
    regs[0], regs[1], regs[2], regs[3] = t0
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    md.skipdata = True
    raw = im.read(T, min(end, T + 4 * MAX_INSN) - T)
    insns = [(i.address, i.mnemonic, i.op_str) for i in md.disasm(raw, T)]
    ind_calls = []     # (site, mn, callee, args)
    dir_calls = []     # (site, mn, target, args)
    ret_stores = []    # (site, mn, base_addr, off, width, after_call, call_idx)
    skip_to = None
    last_call = None   # ('ind'|'dir', idx)
    last_ind_idx = -1
    for (va, mn, ops) in insns:
        if skip_to is not None:
            if va < skip_to:
                continue
            skip_to = None
        op = split_ops(ops)
        if mn in ("pacibsp", "autibsp", "paciasp", "autiasp", "bti", "nop", "hint", "dmb", "dsb",
                  "isb", "yield", "sev", "wfe", "wfi", "clrex", "retaa", "retab", "paciza", "autiza",
                  "xpaclri", "ldrAA", "ldrAB", "ldraa", "ldrab"):
            # ldraa/ldrab is a load: treat as unknown
            if mn in ("ldraa", "ldrab", "ldrAA", "ldrAB") and op and ridx(op[0]) is not None and ridx(op[0]) < 31:
                regs[ridx(op[0])] = "U"
            continue
        if mn in ("ret", "retab", "retaa"):
            break
        if mn in ("blraaz", "blraa", "blr", "blrabz", "blrab", "blrAA"):
            r = ridx(op[0]) if op else None
            cal = regs[r] if r is not None and r < 31 else "U"
            args = [fmt(regs[k]) for k in range(8)]
            ind_calls.append((va, mn, fmt(cal), "|".join(args)))
            last_call = ("ind", len(ind_calls) - 1)
            last_ind_idx = len(ind_calls) - 1
            keep = regs[19:29]
            regs = ["U"] * 32
            regs[19:29] = keep
            regs[0] = "RET"
            continue
        if mn in ("braaz", "braa", "br"):
            r = ridx(op[0]) if op else None
            cal = regs[r] if r is not None and r < 31 else "U"
            args = [fmt(regs[k]) for k in range(8)]
            ind_calls.append((va, mn, fmt(cal), "|".join(args)))
            break
        if mn == "bl" and op and op[0].startswith("#"):
            try:
                t = int(op[0][1:], 16)
            except Exception:
                t = None
            args = [fmt(regs[k]) for k in range(8)]
            dir_calls.append((va, mn, "0x%x" % t if t else "?", "|".join(args)))
            last_call = ("dir", len(dir_calls) - 1)
            keep = regs[19:29]
            regs = ["U"] * 32
            regs[19:29] = keep
            regs[0] = "RET"
            continue
        if mn in ("b", "b.al") and op and op[0].startswith("#"):
            try:
                t = int(op[0][1:], 16)
            except Exception:
                break
            if T <= t < end and t > va:
                skip_to = t
                continue
            break
        if mn in ("cbz", "cbnz") and len(op) >= 2:
            r = ridx(op[0])
            tg = regs[r] if r is not None and r < 31 else "U"
            if tg in KNOWN_NONZERO:
                if mn == "cbnz" and op[1].startswith("#"):
                    try:
                        t = int(op[1][1:], 16)
                    except Exception:
                        t = None
                    if t is not None and T <= t < end and t > va:
                        skip_to = t
                continue
            continue
        if mn in ("tbz", "tbnz"):
            continue
        if mn.startswith("b."):
            continue
        if mn == "ldr" and len(op) >= 2 and op[1].startswith("#"):
            rd = ridx(op[0])
            if rd is not None and rd < 31:
                regs[rd] = "C"
            continue
        if mn in ("ldr", "ldrb", "ldrh", "ldrsb", "ldrsh", "ldrsw", "ldur", "ldurb", "ldurh",
                  "ldursw", "ldar", "ldxr", "ldaxr", "ldlar"):
            if len(op) >= 2:
                mem = parse_mem(op[1])
                rd = ridx(op[0])
                val = "U"
                if mem:
                    rb, off, indexed = mem
                    bt = regs[rb] if rb < 31 else "SP"
                    at = addr_tag(bt)
                    if at is not None:
                        if indexed or off is None:
                            at2 = ("P", at[1], None)
                            val = ("L", at[1], None) if at[2] is None else ("L", at[1], None)
                        else:
                            at2 = add_off(at, off)
                            val = ("L", at[1], at2[2])
                if rd is not None and rd < 31:
                    regs[rd] = val
            continue
        if mn in ("ldp", "ldnp", "ldpsw"):
            if len(op) >= 3:
                mem = parse_mem(op[2])
                r1, r2 = ridx(op[0]), ridx(op[1])
                v1 = v2 = "U"
                if mem and mem[1] is not None and not mem[2]:
                    rb, off, _ = mem
                    bt = regs[rb] if rb < 31 else "SP"
                    at = addr_tag(bt)
                    if at is not None:
                        a1 = add_off(at, off)
                        a2 = add_off(at, off + 8)
                        v1 = ("L", a1[1], a1[2]) if a1 else "U"
                        v2 = ("L", a2[1], a2[2]) if a2 else "U"
                for rr, vv in ((r1, v1), (r2, v2)):
                    if rr is not None and rr < 31:
                        regs[rr] = vv
            continue
        if mn in ("str", "strb", "strh", "stur", "sturb", "sturh", "stlr", "stxr", "stlxr", "strw"):
            if len(op) >= 2:
                rs = ridx(op[0])
                tg = regs[rs] if rs is not None and rs < 31 else "U"
                mem = parse_mem(op[1]) if mn != "stxr" and mn != "stlxr" else parse_mem(op[2]) if len(op) >= 3 else None
                if mn in ("stxr", "stlxr"):
                    # stxr wS, xT, [xN]
                    rs = ridx(op[1])
                    tg = regs[rs] if rs is not None and rs < 31 else "U"
                if mem:
                    rb, off, indexed = mem
                    bt = regs[rb] if rb < 31 else "SP"
                    at = addr_tag(bt)
                    if tg == "RET" and at is not None:
                        width = 8 if mn.endswith("b") else 16 if mn.endswith("h") else (32 if (op[0].strip().startswith("w")) else 64)
                        ao = None if (indexed or off is None) else (None if at[2] is None else at[2] + off)
                        ret_stores.append((va, mn, fmt(at[1]), ao, width, last_call, last_ind_idx))
            continue
        if mn in ("stp", "stnp"):
            if len(op) >= 3:
                mem = parse_mem(op[2])
                for k in (0, 1):
                    rs = ridx(op[k])
                    tg = regs[rs] if rs is not None and rs < 31 else "U"
                    if tg == "RET" and mem:
                        rb, off, indexed = mem
                        bt = regs[rb] if rb < 31 else "SP"
                        at = addr_tag(bt)
                        if at is not None:
                            o = None if (indexed or off is None or at[2] is None) else at[2] + off + 8 * k
                            width = 32 if op[k].strip().startswith("w") else 64
                            ret_stores.append((va, mn, fmt(at[1]), o, width, last_call, last_ind_idx))
            continue
        if mn in ("adr", "adrp"):
            rd = ridx(op[0]) if op else None
            if rd is not None and rd < 31:
                regs[rd] = "P"  # static address marker -> treated as base 'P'
                regs[rd] = ("P", "STATIC", 0)
            continue
        if mn in ("mov", "movz", "movn", "movk"):
            rd = ridx(op[0]) if op else None
            if rd is not None and rd < 31:
                if mn == "mov" and len(op) >= 2 and ridx(op[1]) is not None:
                    rs = ridx(op[1])
                    regs[rd] = regs[rs] if rs < 31 else ("C" if rs == 32 else "U")
                    if rs == 32:
                        regs[rd] = "C"
                elif mn == "mov" and len(op) >= 2 and op[1].startswith("#"):
                    regs[rd] = "C"
                elif mn == "movk" and len(op) >= 2 and ridx(op[1]) is not None and regs[rd] != "C":
                    # movk xD, xS-style? keep taint
                    rs = ridx(op[1])
                    regs[rd] = regs[rs] if (rs is not None and rs < 31) else "C"
                else:
                    regs[rd] = "C"
            continue
        if mn in ("add", "adds", "sub", "subs", "orr", "and", "bic", "eor", "eon", "lsl", "lsr", "asr",
                  "uxtb", "uxth", "uxtw", "sxtb", "sxth", "sxtw", "extr", "neg", "mul", "madd", "mneg",
                  "cmp", "cmn", "tst", "csel", "csinc", "csinv", "csneg", "cset", "csetm", "ccmp", "ccmn"):
            if mn in ("cmp", "cmn", "tst", "ccmp", "ccmn"):
                continue
            rd = ridx(op[0]) if op else None
            if rd is None or rd >= 31:
                continue
            if mn == "cset" or mn == "csetm":
                regs[rd] = "C"
                continue
            if mn in ("csel", "csinc", "csinv", "csneg"):
                regs[rd] = "U"
                continue
            a = ridx(op[1]) if len(op) >= 2 else None
            ta = regs[a] if (a is not None and a < 31) else ("C" if a == 32 else None)
            if mn in ("add", "sub", "adds", "subs") and len(op) >= 3:
                if op[2].startswith("#"):
                    try:
                        imm = int(op[2][1:], 0)
                    except Exception:
                        imm = None
                    at = addr_tag(ta) if ta not in (None, "C", "U") else None
                    if at is not None:
                        regs[rd] = add_off(at, imm) if mn in ("add", "adds") else add_off(at, -imm if imm is not None else None)
                    else:
                        regs[rd] = ta if ta not in (None, "C") else "C"
                elif len(op) >= 3 and ridx(op[2]) is not None:
                    tb = regs[ridx(op[2])] if ridx(op[2]) < 31 else "C"
                    if ta in KNOWN_NONZERO or isinstance(ta, tuple):
                        regs[rd] = ("P", ta, None) if isinstance(ta, tuple) else "U"
                    elif tb == "C" or ta == "C":
                        regs[rd] = "U"
                    else:
                        regs[rd] = "U"
                else:
                    regs[rd] = "U"
                continue
            if len(op) >= 3 and op[1] == op[2] and ridx(op[1]) is not None:
                rs = ridx(op[1])
                regs[rd] = regs[rs] if rs < 31 else "C"
                continue
            if len(op) >= 3 and ridx(op[2]) is not None and ridx(op[2]) == 32:
                # op with zero reg
                regs[rd] = ta if ta not in (None,) else "C"
                continue
            if len(op) >= 3 and ridx(op[1]) is not None and ridx(op[1]) == 32:
                rs = ridx(op[2])
                regs[rd] = regs[rs] if (rs is not None and rs < 31) else "C"
                continue
            if len(op) >= 3 and (op[2].startswith("#") or (ridx(op[2]) is not None and ridx(op[2]) == 32)):
                regs[rd] = ta if ta in KNOWN_NONZERO else ("C" if ta == "C" else "U")
                continue
            regs[rd] = "U"
            continue
        # default: clobber first operand if register
        if op and ridx(op[0]) is not None and ridx(op[0]) < 31:
            regs[ridx(op[0])] = "U"
    return ind_calls, dir_calls, ret_stores


def main():
    import time
    t0 = time.time()
    os.makedirs(OUT, exist_ok=True)
    L = Lookup()
    tgts = lib3.load_targets()
    # add libsqlite3 targets (if not loaded in dsc)
    sq = None
    try:
        sq = lib3.Img("/tmp/nb-ios-sqlite/out/libsqlite3.dylib")
        L.imgs[sq.name] = sq
    except Exception as ex:
        print("# libsqlite3:", ex)

    def find_img(va):
        for nm, im in L.imgs.items():
            if im.text_va is not None and im.text_va <= va < im.text_hi:
                return im
        return None

    syms = {}
    for T, d in tgts.items():
        syms[T] = d["symbol"]
    # second pass: functions containing form-C sites
    formc = os.path.join(REPO, "agents", "x2-sites-scan", "out", "x2_formc.tsv")
    extra = {}
    if os.path.exists(formc):
        with open(formc) as f:
            head = f.readline().rstrip("\n").split("\t")
            ix = {k: i for i, k in enumerate(head)}
            for line in f:
                p = line.rstrip("\n").split("\t")
                if len(p) < len(head):
                    continue
                Tv = int(p[ix["T"]], 16)
                extra.setdefault(Tv, (p[ix["img"]], p[ix["sym"]]))
    allT = dict((T, ("universe", s)) for T, s in syms.items())
    n_new = 0
    for Tv, (imgn, sy) in extra.items():
        if Tv not in allT:
            allT[Tv] = ("formc", sy)
            n_new += 1
    rows = []      # store rows
    ind_rows = []  # indirect call rows
    stats = collections.Counter()
    for T in sorted(allT):
        src, sy = allT[T]
        im = find_img(T)
        if im is None:
            stats["no_img"] += 1
            continue
        end = im.func_end(T)
        if end <= T or end - T > 0x4000:
            end = min(T + 4 * MAX_INSN, im.text_hi)
        try:
            ind_calls, dir_calls, ret_stores = trace(im, end, T)
        except Exception as ex:
            stats["err"] += 1
            continue
        stats["targets"] += 1
        stats["ind_calls"] += len(ind_calls)
        for (va, mn, cal, args) in ind_calls:
            ind_rows.append((T, im.name, sy, "0x%x" % va, mn, cal, args))
        for (va, mn, base, off, width, last_call, ind_idx) in ret_stores:
            if last_call is None:
                kind = "STORE_NO_CALL"
            elif last_call[0] == "ind":
                kind = "STORE_AFTER_IND_CALL"
            else:
                kind = "STORE_AFTER_DIR_CALL"
            rows.append((kind, T, im.name, sy, "0x%x" % va, mn, base, hex(off) if off is not None else "?", width, ind_idx))
    hdr = ["kind", "T", "img", "sym", "store_site", "mn", "base", "off", "width", "ind_call_idx"]
    with open(os.path.join(OUT, "retstore.tsv"), "w") as f:
        f.write("\t".join(hdr) + "\n")
        for r in rows:
            f.write("\t".join(str(x) for x in r) + "\n")
    with open(os.path.join(OUT, "indirect_calls.tsv"), "w") as f:
        f.write("T\timg\tsym\tsite\tmn\tcallee\targs\n")
        for r in ind_rows:
            f.write("\t".join(str(x) for x in r) + "\n")
    with open(os.path.join(OUT, "summary.txt"), "w") as f:
        f.write("targets_traced=%d (universe=%d, formc_extra=%d) ind_calls=%d store_rows=%d err=%d no_img=%d elapsed=%.1fs\n" % (
            stats["targets"], len(syms), n_new, len(ind_rows), len(rows), stats["err"], stats["no_img"], time.time() - t0))
        c = collections.Counter(r[0] for r in rows)
        f.write("kinds=%s\n" % dict(c))
        # indirect callee tag histogram
        cc = collections.Counter(r[5].split("(")[0] + ("(" + r[5].split("(")[1].split("+")[0] if "(" in r[5] else "") for r in ind_rows)
        f.write("callee_tag_hist=%s\n" % dict(cc.most_common(12)))
    print(open(os.path.join(OUT, "summary.txt")).read())


if __name__ == "__main__":
    main()
