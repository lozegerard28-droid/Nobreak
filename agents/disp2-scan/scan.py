#!/usr/bin/env python3
"""disp2-scan: indirect call sites and dispatchers inside the portable signed universe.

Universe: agents/universe2/out/auth_div0.tsv (5 440 slots, 4 361 unique targets, 30 libs).
Images: 43 arm64e dsc images of iOS 27.3 (24C69), extracted with `ipsw dyld extract`.
Run with /tmp/nb-ios-venv/bin/python (capstone 5.0.7 + LIEF). Static only (no device).

For each unique target: find the enclosing function (LC_FUNCTION_STARTS), build its CFG
over the first 400 instructions, run a forward dataflow (registers -> provenance
descriptors, merged at join points), and dump every indirect call (blraaz/braaz/braz/
blr/br...) and tail call (`b` outside the function) with the origin of the function
pointer and of x0..x4 at that point. Linear-scan store list is kept for context only.
"""
import bisect
import glob
import os
import re
import struct
import sys

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
DSC_DIR = os.environ.get("DISP2_DSC", "/tmp/nb-wave24/dsc")
AUTH_TSV = os.environ.get("DISP2_AUTH", os.path.join(REPO, "agents", "universe2", "out", "auth_div0.tsv"))
OUT_DIR = os.path.join(HERE, "out")
CAP_INSNS = 400

IND = {"br", "blr", "braaz", "blraaz", "braa", "blraa", "brab", "blrab", "braab", "blraab"}
IND_RET = {"blr", "blraaz", "blraa", "blrab", "blraab"}          # returns to next insn
IND_NORET = {"br", "braaz", "braa", "brab", "braab"}            # no fall-through
PAC_KEEP = {"paciza", "autiza", "xpaci", "xpacd", "pacibz", "paciaz", "autizb", "autiaz",
            "autibz", "paciza", "xpaclri", "pacibsp", "paciasp", "autibsp", "autiasp",
            "pacia", "autia", "pacib", "autib"}

# Known gadgets / dispatchers of the earlier waves (address -> name).
KNOWN = {
    0x18f3b81c8: "C IOKit ___IOUSBDeviceDataRelease",
    0x18f39a10c: "D2 IOKit ___IOHIDNotificationExtFinalize",
    0x187e00ca8: "A ImageIO _Launch",
    0x187e00cf4: "A ImageIO _Execute (same code)",
    0x1d5351ecc: "R libcorecrypto _ccrng_schedule_timer_notify_reseed",
    0x19e7eb618: "T libsqlite3 unixClose",
    0x19e913078: "G libsqlite3 0x19e913078",
    0x19e803ff8: "F libsqlite3 write-8 0x19e803ff8",
    0x1895f4acc: "D1+write Security _tls_handshake_set_protocol_version_callback",
    0x18072d8e0: "D1-cond CoreFoundation ___CFAllocatorCustomFree",
    0x1895e40c4: "2-level Security _SSLRecordServiceWriteQueueInternal",
    0x19e803e18: "vtab stub A +0x48", 0x19e803e24: "vtab stub A +0x50",
    0x19e803e30: "vtab stub A +0x58", 0x19e803e3c: "vtab stub A +0x60",
    0x19e803e48: "vtab stub A +0x68", 0x19e803e54: "vtab stub A +0x70",
    0x19e803e60: "vtab stub A +0x78", 0x19e803e6c: "vtab stub A +0x80",
    0x19e803e78: "vtab stub A +0x88",
    0x19e83ec4c: "vtab stub B +0x48", 0x19e83ec58: "vtab stub B +0x50",
    0x19e83ec64: "vtab stub B +0x58", 0x19e83ec70: "vtab stub B +0x60",
    0x19e83ec7c: "vtab stub B +0x68", 0x19e83ec88: "vtab stub B +0x70",
    0x19e83ec94: "vtab stub B +0x80", 0x19e83eca0: "vtab stub B +0x88",
}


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
        try:
            import lief
        except Exception:
            lief = None
        self.sections = []
        self.text_va = self.text_hi = None
        self.starts = []
        self.syms = {}
        if lief is not None:
            mo = lief.MachO.parse(path)
            m = mo.at(0) if hasattr(mo, "at") else mo
            for s in m.sections:
                if s.size == 0:
                    continue
                self.sections.append((s.virtual_address, s.virtual_address + s.size,
                                      s.offset, s.segment_name, s.name))
                if s.name == "__text" and s.segment_name == "__TEXT":
                    self.text_va = s.virtual_address
                    self.text_hi = s.virtual_address + s.size
            try:
                for sy in m.symbols:
                    if sy.name:
                        self.syms.setdefault(sy.value, sy.name)
            except Exception:
                pass
            del m, mo
        self.sections.sort()
        try:
            raw = self.data
            ncmds = struct.unpack_from("<I", raw, 16)[0]
            off = 32
            text_seg = None
            fs = None
            for _ in range(ncmds):
                cmd, cmdsize = struct.unpack_from("<II", raw, off)
                if cmd == 0x19:
                    nm = raw[off + 8:off + 24].split(b"\0")[0]
                    if nm == b"__TEXT":
                        text_seg = struct.unpack_from("<Q", raw, off + 24)[0]
                elif cmd == 0x26:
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
        self.starts.sort()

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

    def in_text(self, va):
        return self.text_va is not None and self.text_va <= va < self.text_hi

    def func_start(self, va):
        i = bisect.bisect_right(self.starts, va) - 1
        return self.starts[i] if i >= 0 else None

    def func_end(self, va):
        i = bisect.bisect_right(self.starts, va)
        if i < len(self.starts):
            return self.starts[i]
        return self.text_hi


# ---------------- provenance descriptors ----------------
# ('arg', i) | ('adrp', page) | ('addr', va) | ('ptr', base, imm) | ('mem', base, off, width)
# ('memx', base) | ('const', v) | ('sp',) | ('lo32', d) | ('unk',)

UNK = ("unk",)
SP = ("sp",)


def ds(d):
    k = d[0]
    if k == "arg":
        return "x%d" % d[1]
    if k == "mem":
        base = d[1]
        off = d[2]
        w = ".w" if len(d) > 3 and d[3] == "w" else ""
        if base[0] == "sp":
            return "stk(%+#x)%s" % (off, w)
        if off == 0:
            return "[%s]%s" % (ds(base), w)
        return "[%s%+#x]%s" % (ds(base), off, w)
    if k == "memx":
        return "[%s+reg]" % ds(d[1])
    if k == "ptr":
        return "(%s%+#x)" % (ds(d[1]), d[2])
    if k == "addr":
        return "0x%x" % d[1]
    if k == "adrp":
        return "adrp(0x%x)" % d[1]
    if k == "const":
        return "#0x%x" % d[1]
    if k == "sp":
        return "SP"
    if k == "lo32":
        return "w:" + ds(d[1])
    return "unk"


def root(d):
    seen = 0
    while d[0] in ("mem", "memx", "ptr", "lo32") and seen < 8:
        d = d[1]
        seen += 1
    if d[0] == "arg":
        return "arg%d" % d[1]
    if d[0] in ("addr", "adrp"):
        return "glob"
    if d[0] == "sp":
        return "stack"
    if d[0] == "const":
        return "const"
    return "unk"


def field_of_arg(d, i=0):
    """If d is [x_i + off] return ('off', off); if [[x_i+o1]+o2] return ('2lvl', o1, o2)."""
    if d[0] in ("mem", "memx") and d[1][0] == "mem" and d[1][1] == ("arg", i):
        if d[0] == "mem":
            return ("2lvl", d[1][2], d[2])
        return ("2lvl", d[1][2], None)
    if d[0] == "mem" and d[1] == ("arg", i):
        return ("off", d[2])
    if d[0] == "lo32" and d[1][0] == "mem" and d[1][1] == ("arg", i):
        return ("off32", d[1][2])
    return None


XRE = re.compile(r"^[xw](\d+)$")


def norm_reg(r):
    r = r.strip()
    if r in ("xzr", "wzr"):
        return None, False
    if r in ("sp", "wsp"):
        return "sp", False
    if r == "fp":
        return "x29", False
    if r == "lr":
        return "x30", False
    m = XRE.match(r)
    if m:
        return "x" + m.group(1), r[0] == "w"
    return None, False


def parse_imm(tok):
    tok = tok.strip().lstrip("#").strip()
    neg = False
    if tok.startswith("-"):
        neg = True
        tok = tok[1:]
    try:
        v = int(tok, 0)
    except Exception:
        return None
    return -v if neg else v


def is_imm(tok):
    return tok.strip().startswith("#")


def split_ops(s):
    out = []
    cur = ""
    depth = 0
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


MEM_RE = re.compile(r"^\[(.+)\]!?$")


def parse_mem(tok):
    m = MEM_RE.match(tok.strip())
    if not m:
        return None, None
    parts = split_ops(m.group(1))
    if not parts:
        return None, None
    return parts[0], (parts[1] if len(parts) > 1 else None)


def mget(r, tok):
    tok = tok.strip()
    if is_imm(tok):
        v = parse_imm(tok)
        return ("const", v) if v is not None else UNK
    n, w = norm_reg(tok)
    if n is None:
        return UNK
    d = r.get(n, UNK)
    if w and d[0] not in ("const", "unk", "mem", "lo32"):
        return ("lo32", d)
    return d


def mset(r, tok, d):
    n, w = norm_reg(tok)
    if n is None or n == "sp" or n == "x31":
        return
    if w and d[0] not in ("const", "unk"):
        if d[0] == "lo32":
            pass
        elif d[0] in ("mem",):
            d = ("lo32", d)
        elif d[0] in ("ptr", "addr", "arg", "adrp"):
            d = ("lo32", d)
    r[n] = d


def mem_desc(r, base_tok, idx_tok, width):
    base = mget(r, base_tok)
    if base[0] == "sp":
        base = SP
    if idx_tok is None:
        return ("mem", base, 0, width)
    if is_imm(idx_tok):
        off = parse_imm(idx_tok)
        if off is None:
            return ("memx", base)
        return ("mem", base, off, width)
    return ("memx", base)


IGNORE_MN = {"nop", "dmb", "dsb", "isb", "yield", "wfe", "wfi", "sev", "hint", "bti", "brk",
             "svc", "smc", "msr", "mrs", "sys", "dc", "ic", "clrex", "prfm", "prfum", "cbnz",
             "cbz", "tbz", "tbnz", "cmp", "cmn", "tst", "ccmp", "ccmn", "setf8", "setf16"}


def clobber_written(r, ins):
    try:
        _, rw = ins.regs_access()
        names = [ins.reg_name(x) for x in rw]
    except Exception:
        names = []
    for nm in names:
        n, _ = norm_reg(nm)
        if n is None or n == "sp":
            continue
        if n in r:
            r[n] = UNK


def transfer(r, ins, stores=None):
    """Apply ins to state dict r (modified in place). Returns control info or None.

    Control info: ('ind', mnem, fn_tok) | ('b', dst) | ('bl', dst) | ('ret',)
    """
    mn = ins.mnemonic
    ops = split_ops(ins.op_str) if ins.op_str else []

    if mn in IND:
        if mn in IND_RET:
            for i in range(19):
                r["x%d" % i] = UNK
            r["x30"] = UNK
        return ("ind", mn, ops[0] if ops else "")

    if mn == "b" and len(ops) == 1 and is_imm(ops[0]):
        return ("b", parse_imm(ops[0]))

    if mn == "bl" and len(ops) == 1 and is_imm(ops[0]):
        for i in range(19):
            r["x%d" % i] = UNK
        r["x30"] = UNK
        return ("bl", parse_imm(ops[0]))

    if mn in ("ret", "retab", "retaa"):
        for i in range(19):
            r["x%d" % i] = UNK
        return ("ret",)

    if mn in PAC_KEEP:
        return None

    if mn in ("mov",):
        if len(ops) == 2:
            mset(r, ops[0], mget(r, ops[1]))
        return None

    if mn == "adrp":
        if len(ops) == 2 and is_imm(ops[1]):
            mset(r, ops[0], ("adrp", parse_imm(ops[1])))
        return None

    if mn == "adr":
        if len(ops) == 2 and is_imm(ops[1]):
            mset(r, ops[0], ("addr", parse_imm(ops[1])))
        return None

    if mn in ("add", "adds", "sub", "subs"):
        if len(ops) == 3:
            b = mget(r, ops[1])
            if is_imm(ops[2]):
                imm = parse_imm(ops[2])
                if imm is None:
                    mset(r, ops[0], UNK)
                elif mn.startswith("sub"):
                    if b[0] == "sp":
                        mset(r, ops[0], SP)
                    elif b[0] == "adrp":
                        mset(r, ops[0], ("addr", b[1] - imm))
                    else:
                        mset(r, ops[0], ("ptr", b, -imm))
                else:
                    if b[0] == "sp":
                        mset(r, ops[0], SP)
                    elif b[0] == "adrp":
                        mset(r, ops[0], ("addr", b[1] + imm))
                    else:
                        mset(r, ops[0], ("ptr", b, imm) if imm else b)
            else:
                mset(r, ops[0], UNK)
        return None

    if mn in ("ldr", "ldur", "ldrb", "ldrh", "ldrsb", "ldrsh"):
        if len(ops) == 2:
            dst = ops[0]
            base_tok, idx_tok = parse_mem(ops[1])
            if base_tok is None:
                mset(r, dst, UNK)
                return None
            width = "w" if dst.strip().startswith("w") else "x"
            mset(r, dst, mem_desc(r, base_tok, idx_tok, width))
        return None

    if mn in ("ldp", "ldpsw", "ldnp"):
        if len(ops) == 3:
            base_tok, idx_tok = parse_mem(ops[2])
            if base_tok is None:
                mset(r, ops[0], UNK)
                mset(r, ops[1], UNK)
                return None
            base = mget(r, base_tok)
            if base[0] == "sp":
                base = SP
            off = 0
            if idx_tok is not None and is_imm(idx_tok):
                off = parse_imm(idx_tok) or 0
            elif idx_tok is not None:
                mset(r, ops[0], ("memx", base))
                mset(r, ops[1], ("memx", base))
                return None
            step_w = 4 if mn == "ldpsw" else 8
            w0 = "w" if ops[0].strip().startswith("w") else "x"
            w1 = "w" if ops[1].strip().startswith("w") else "x"
            mset(r, ops[0], ("mem", base, off, w0))
            mset(r, ops[1], ("mem", base, off + step_w, w1))
        return None

    if mn in ("str", "stur", "strb", "strh", "stlr"):
        if len(ops) == 2 and stores is not None:
            val = mget(r, ops[0])
            base_tok, idx_tok = parse_mem(ops[1])
            if base_tok is not None:
                base = mget(r, base_tok)
                if base[0] == "sp":
                    base = SP
                if idx_tok is not None and not is_imm(idx_tok):
                    stores.append(("memx", base, 0, val))
                else:
                    off = parse_imm(idx_tok) if idx_tok is not None else 0
                    stores.append(("mem", base, off or 0, val))
        return None

    if mn in ("stp", "stnp"):
        if len(ops) == 3 and stores is not None:
            base_tok, idx_tok = parse_mem(ops[2])
            if base_tok is not None:
                base = mget(r, base_tok)
                if base[0] == "sp":
                    base = SP
                off = 0
                if idx_tok is not None and is_imm(idx_tok):
                    off = parse_imm(idx_tok) or 0
                elif idx_tok is not None:
                    stores.append(("memx", base, 0, mget(r, ops[0])))
                    stores.append(("memx", base, 0, mget(r, ops[1])))
                    return None
                stores.append(("mem", base, off, mget(r, ops[0])))
                stores.append(("mem", base, off + 8, mget(r, ops[1])))
        return None

    # default: clobber written registers
    clobber_written(r, ins)
    if stores is not None and mn.startswith("st") and len(ops) >= 2:
        base_tok, idx_tok = parse_mem(ops[-1])
        if base_tok is not None:
            stores.append(("memx", mget(r, base_tok), 0, UNK))
    return None


REGS = ["x%d" % i for i in range(31) if i not in (29, 30)] + ["x29", "x30"]


def join(a, b):
    return {k: (a[k] if a[k] == b[k] else UNK) for k in REGS}


def analyze(im, fs, fend, md, cap=CAP_INSNS):
    code = im.read(fs, min(fend - fs, 4 * cap))
    insns = list(md.disasm(code, fs))
    truncated = (fend - fs) > 4 * cap
    idx = {x.address: i for i, x in enumerate(insns)}
    n = len(insns)
    succ = [[] for _ in range(n)]
    kind = [None] * n
    for i, ins in enumerate(insns):
        mn = ins.mnemonic
        ops = split_ops(ins.op_str) if ins.op_str else []
        nxt = [i + 1] if i + 1 < n else []
        if mn in IND:
            s = nxt if mn in IND_RET else []
            succ[i] = s
        elif mn == "b" and len(ops) == 1 and is_imm(ops[0]):
            d = parse_imm(ops[0])
            if d in idx:
                succ[i] = [idx[d]]
            else:
                kind[i] = ("tail", d)
                succ[i] = []
        elif mn == "bl":
            succ[i] = nxt
        elif mn in ("ret", "retab", "retaa"):
            succ[i] = []
        elif mn.startswith("b.") or mn in ("cbz", "cbnz", "tbz", "tbnz"):
            tgt = None
            for o in reversed(ops):
                if is_imm(o):
                    v = parse_imm(o)
                    if v in idx:
                        tgt = idx[v]
                    break
            succ[i] = ([tgt] if tgt is not None else []) + nxt
        else:
            succ[i] = nxt

    init = {}
    for k in REGS:
        init[k] = UNK
    for i in range(8):
        init["x%d" % i] = ("arg", i)
    instate = [None] * n
    stores_lin = [None] * n
    work = [0]
    instate[0] = init
    it = 0
    while work:
        i = work.pop()
        r = dict(instate[i])
        tr_st = []
        info = transfer(r, insns[i], tr_st)
        if i == 0:
            stores_lin[0] = tr_st
        else:
            stores_lin[i] = tr_st
        for j in succ[i]:
            if instate[j] is None:
                instate[j] = dict(r)
                work.append(j)
            else:
                m = join(instate[j], r)
                if m != instate[j]:
                    instate[j] = m
                    work.append(j)
        it += 1
        if it > 200000:
            break
    # collect sites with linear store context (approx; stores from all visited insns up to i)
    cum = []
    store_at = [None] * n
    for i in range(n):
        if stores_lin[i]:
            cum = cum + stores_lin[i]
        store_at[i] = list(cum)
    sites = []
    tails = []
    for i, ins in enumerate(insns):
        if instate[i] is None:
            continue
        r = instate[i]
        mn = ins.mnemonic
        ops = split_ops(ins.op_str) if ins.op_str else []
        if mn in IND:
            fn_tok = ops[0] if ops else ""
            fn = mget(r, fn_tok) if fn_tok else UNK
            sites.append({
                "site": ins.address, "mnem": mn, "fn": fn,
                "args": [mget(r, "x%d" % k) for k in range(5)],
                "n_ins": i + 1, "stores": store_at[i], "trunc": truncated,
            })
        elif kind[i] and kind[i][0] == "tail":
            tails.append({
                "site": ins.address, "dst": kind[i][1],
                "args": [mget(r, "x%d" % k) for k in range(5)],
                "n_ins": i + 1, "trunc": truncated,
            })
    return sites, tails, n, truncated, it


def stores_str(stores, limit=6):
    out = []
    for s in stores:
        base = s[1]
        if base[0] == "sp":
            continue
        if s[0] == "mem":
            out.append(("[%s%+#x]<- %s" % (ds(base), s[2], ds(s[3]))) if s[2] else ("[%s]<- %s" % (ds(base), ds(s[3]))))
        else:
            out.append("[%s+reg]<- %s" % (ds(base), ds(s[3]) if len(s) > 3 else "?"))
    if len(out) > limit:
        return "; ".join(out[:limit]) + " ; ...(%d)" % len(out)
    return "; ".join(out)


def load_targets():
    targets = {}
    with open(AUTH_TSV) as f:
        head = f.readline().rstrip("\n").split("\t")
        ix = {k: i for i, k in enumerate(head)}
        for line in f:
            p = line.rstrip("\n").split("\t")
            if len(p) < len(head):
                continue
            t = int(p[ix["target"]], 16)
            d = targets.setdefault(t, {"owner": p[ix["owner"]], "symbol": p[ix["symbol"]],
                                       "slots": [], "libs": set()})
            d["slots"].append(p[ix["slot"]])
            d["libs"].add(p[ix["lib"]])
    return targets


def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    imgs = {}
    for p in sorted(glob.glob(os.path.join(DSC_DIR, "*"))):
        if not os.path.isfile(p) or os.path.getsize(p) < 4096:
            continue
        try:
            imgs[os.path.basename(p)] = Img(p)
        except Exception as ex:
            print("# cannot load %s: %s" % (p, ex), file=sys.stderr)
    ivals = []
    for name, im in imgs.items():
        if im.text_va is not None:
            ivals.append((im.text_va, im.text_hi, name))
    ivals.sort()
    lo = [x[0] for x in ivals]

    def find_img(va):
        i = bisect.bisect_right(lo, va) - 1
        if i >= 0 and ivals[i][0] <= va < ivals[i][1]:
            return imgs[ivals[i][2]]
        return None

    targets = load_targets()
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    md.detail = True
    site_rows = []
    disp_rows = []
    tail_rows = []
    noimg = 0
    nan = 0
    trunc = 0
    for tva in sorted(targets):
        info = targets[tva]
        im = find_img(tva)
        if im is None:
            noimg += 1
            continue
        fs = im.func_start(tva)
        if fs is None:
            nan += 1
            continue
        fend = im.func_end(fs) or im.text_hi
        fend = min(fend, im.text_hi or fend)
        sites, tails, n, tr, it = analyze(im, fs, fend, md)
        if tr:
            trunc += 1
        sym = info["symbol"] or im.syms.get(tva, "")
        known = KNOWN.get(tva, "")
        if tva != fs:
            known = (known + " " if known else "") + "MID-FUNC(0x%x)" % fs
        for s in sites:
            fn = s["fn"]
            rk = root(fn)
            args = s["args"]
            row = {
                "target": tva, "img": im.name, "sym": sym, "fs": fs, "site": s["site"],
                "mnem": s["mnem"], "fn": ds(fn), "fn_root": rk,
                "x0": ds(args[0]), "x1": ds(args[1]), "x2": ds(args[2]),
                "x3": ds(args[3]), "x4": ds(args[4]),
                "n_ins": s["n_ins"], "stores": stores_str(s["stores"]),
                "known": known,
            }
            site_rows.append(row)
            if rk.startswith("arg"):
                is_new = "known" if KNOWN.get(tva) else "NEW"
                disp_rows.append(dict(row,
                                      a0f=str(field_of_arg(args[0])) if field_of_arg(args[0]) else "",
                                      a1f=str(field_of_arg(args[1])) if field_of_arg(args[1]) else "",
                                      a2f=str(field_of_arg(args[2])) if field_of_arg(args[2]) else "",
                                      a3f=str(field_of_arg(args[3])) if field_of_arg(args[3]) else "",
                                      new=is_new))
        for tl in tails:
            dst = tl["dst"]
            im2 = find_img(dst)
            dsym = ""
            if im2 is not None:
                dsym = im2.syms.get(dst, "")
            tail_rows.append({
                "target": tva, "img": im.name, "sym": sym, "fs": fs, "site": tl["site"],
                "dst": dst, "dst_sym": dsym,
                "x0": ds(tl["args"][0]), "x1": ds(tl["args"][1]), "x2": ds(tl["args"][2]),
                "x3": ds(tl["args"][3]), "x4": ds(tl["args"][4]),
                "n_ins": tl["n_ins"], "known": known,
            })

    def write_tsv(path, rows, cols):
        with open(path, "w") as f:
            f.write("\t".join(cols) + "\n")
            for r in rows:
                f.write("\t".join(str(r.get(c, "")) for c in cols) + "\n")

    site_cols = ["target", "img", "sym", "fs", "site", "mnem", "fn", "fn_root", "x0", "x1", "x2",
                 "x3", "x4", "n_ins", "stores", "known"]
    disp_cols = site_cols + ["a0f", "a1f", "a2f", "a3f", "new"]
    tail_cols = ["target", "img", "sym", "fs", "site", "dst", "dst_sym", "x0", "x1", "x2", "x3",
                 "x4", "n_ins", "known"]
    for coll in (site_rows, disp_rows, tail_rows):
        for r in coll:
            for c in ("target", "fs", "site", "dst"):
                if c in r and isinstance(r[c], int):
                    r[c] = "0x%x" % r[c]
    write_tsv(os.path.join(OUT_DIR, "indirect_sites.tsv"), site_rows, site_cols)
    write_tsv(os.path.join(OUT_DIR, "dispatchers.tsv"), disp_rows, disp_cols)
    write_tsv(os.path.join(OUT_DIR, "tail_sites.tsv"), tail_rows, tail_cols)

    from collections import Counter
    print("images=%d targets=%d no_image=%d no_funcstart=%d truncated=%d" %
          (len(imgs), len(targets), noimg, nan, trunc))
    print("indirect_sites=%d dispatchers=%d tail_sites=%d" %
          (len(site_rows), len(disp_rows), len(tail_rows)))
    print("fn_root:", dict(Counter(r["fn_root"] for r in site_rows)))
    print("dispatchers by img:", dict(Counter(r["img"] for r in disp_rows).most_common(20)))


if __name__ == "__main__":
    main()
