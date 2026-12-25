#!/usr/bin/env python3
"""jop-callsite — balayage de TOUS les appels indirects de libsqlite3 27.3 (arm64e).

Trace symbolique lineaire par fonction :
  entrees x0..x7 = A0..A7 ; adrp/add -> ADDR:va ; ldr depuis ADDR -> G[va] (slot global) ;
  ldr [base,#imm] -> L[base+imm] ; SP/FP -> SP/FP ;
  bl / blraaz : x0..x18 = U (x19..x28 conserves) ; mov/aliases conserves.
Evenements :
  - 'ind'  : appel indirect (blraaz/braaz/blraa/braa/blr/br) avec provenance de la cible
             (A0..A4, G[va], ...) et provenance des args x0..x5.
  - 'ind_a1_4' : sous-ensemble ou la cible depend de A1..A4.
  - 'bl_a1_4'  : bl direct dont un arg x0..x5 depend de A1..A4.
Sortie : lignes TSV filtrees + resumes.
Usage : /tmp/nb-ios-venv/bin/python scan_all.py > out/scan_all.txt
"""
import os
import re
import sys
import collections

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(REPO, "agents", "ios-sqlite", "tools"))
os.environ.setdefault("LIBSQLITE", "/tmp/nb-ios-sqlite/out/libsqlite3.dylib")
import disasm_libsqlite as D  # noqa: E402
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM, CS_OPT_DETAIL  # noqa: E402

img = D.Image()
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
md.skipdata = True

ts, te = img.text_va, img.text_va + img.text_size
CREGS = ["x%d" % i for i in range(31)] + ["w%d" % i for i in range(31)] + ["sp", "wsp", "xzr", "wzr",
                                                                "lr", "fp", "x29", "x30"]


def canon(r):
    r = r.strip()
    if r in ("wzr", "xzr"):
        return "zr"
    if r == "lr" or r == "x30":
        return "x30"
    if r == "fp" or r == "x29":
        return "x29"
    if r == "wsp":
        return "sp"
    if r and r[0] == "w" and r[1:].isdigit():
        return "x" + r[1:]
    return r


def isreg(r):
    return canon(r) in CREGS


def addr_add(e, off):
    if off == 0:
        return e
    if e.startswith("ADDR:"):
        v = int(e[5:], 16) + off
        return "ADDR:0x%x" % v
    m = re.match(r"^(.+)([+-])0x[0-9a-f]+$", e)
    base = e
    if m:
        base = m.group(1)
    return "%s%+#x" % (base, off)


def memop(op):
    if "[" not in op:
        return None
    right = op.split("[", 1)[1]
    inside = right.split("]", 1)[0].rstrip("!").strip()
    parts = [p.strip() for p in inside.split(",")]
    base = canon(parts[0]) if parts else ""
    if len(parts) == 1:
        return (base, 0, None)
    m = re.match(r"#(-?(?:0x[0-9a-f]+|\d+))$", parts[1])
    if m:
        return (base, int(m.group(1), 0), None)
    return (base, 0, canon(parts[1]))


def has_a(tag, nums):
    if not tag:
        return []
    out = []
    for n in nums:
        if re.search(r"(?<![A-Za-z0-9])A%d(?![0-9])" % n, tag):
            out.append(n)
    return out


def trace(fs, fe):
    insns = list(md.disasm(img.read(fs, fe - fs), fs))
    tag = {"x%d" % i: "A%d" % i for i in range(8)}
    tag["sp"] = "SP"
    tag["x29"] = "FP"
    tag["x30"] = "LR"
    tag["zr"] = "Z"
    events = []
    first_bl = None
    for idx, ins in enumerate(insns):
        va, mn, op = ins.address, ins.mnemonic, ins.op_str
        ops = [o.strip() for o in op.split(",")] if op else []
        if mn in ("blraaz", "braaz", "blraa", "braa", "blr", "br", "bra", "blrab", "blrabz"):
            tr = canon(ops[0]) if ops else ""
            tt = tag.get(tr, "U")
            args = [tag.get("x%d" % i, "U") for i in range(6)]
            events.append(dict(kind="ind", va=va, tgt=tt, reg=tr, args=args,
                               a=has_a(tt, range(8)), bl=first_bl is not None, idx=idx))
            if mn != "braaz" and mn not in ("braa", "br", "bra"):
                for i in range(19):
                    tag["x%d" % i] = "U"
                tag["x30"] = "U"
            continue
        if mn == "bl":
            args = [tag.get("x%d" % i, "U") for i in range(6)]
            ev = [n for i, a in enumerate(args) for n in has_a(a, (1, 2, 3, 4))]
            if ev:
                events.append(dict(kind="bl_a1_4", va=va, call=op, args=args,
                                   a=sorted(set(ev)), bl=first_bl != va, idx=idx))
            if first_bl is None:
                first_bl = va
            for i in range(19):
                tag["x%d" % i] = "U"
            tag["x30"] = "U"
            continue
        if mn in ("ret", "retab", "retaa", "retab"):
            break
        if mn in ("b",) or mn.startswith("b.") or mn in ("brk", "nop", "hint", "bti", "dmb", "isb", "dsb", "yield",
                                                        "pacibsp", "paciasp", "autibsp", "autiasp", "xpacd", "xpaci",
                                                        "cmp", "cmn", "tst", "ccmp", "ccmn", "fcmp", "fcmpe",
                                                        "cbz", "cbnz", "tbz", "tbnz", "svc"):
            continue
        if mn == "mov" and len(ops) == 2:
            d = canon(ops[0])
            s = canon(ops[1])
            tag[d] = tag.get(s, "U") if isreg(s) else "U"
            continue
        if mn in ("movz", "movn"):
            tag[canon(ops[0])] = "C"
            continue
        if mn == "movk":
            d = canon(ops[0])
            if not tag.get(d, "U").startswith("ADDR:"):
                tag[d] = "C"
            continue
        if mn == "adrp":
            m = re.match(r"(x\d+), #(0x[0-9a-f]+)", op)
            if m:
                tag[canon(m.group(1))] = "ADDR:0x%x" % int(m.group(2), 16)
            continue
        if mn == "adr":
            m = re.match(r"(x\d+), #(0x[0-9a-f]+)", op)
            if m:
                tag[canon(m.group(1))] = "ADDR:0x%x" % int(m.group(2), 16)
            continue
        if mn in ("add", "sub") and len(ops) >= 3:
            d = canon(ops[0])
            s = canon(ops[1])
            ts_ = tag.get(s, "U")
            if isreg(ops[2]):
                tag[d] = "U"
                continue
            m = re.match(r"#(-?(?:0x[0-9a-f]+|\d+))", ops[2])
            if not m:
                tag[d] = "U"
                continue
            off = int(m.group(1), 0) * (1 if mn == "add" else -1)
            if ts_.startswith("ADDR:"):
                tag[d] = "ADDR:0x%x" % (int(ts_[5:], 16) + off)
            elif ts_ in ("SP", "FP", "U", "C", "Z"):
                tag[d] = ts_
            else:
                tag[d] = addr_add(ts_, off)
            continue
        if mn in ("and", "orr", "eor", "lsl", "lsr", "asr", "ubfm", "sbfm", "bfm", "extr", "mul", "madd", "msub",
                  "smull", "umull", "sdiv", "udiv", "csel", "csinc", "csinv", "csneg", "cset", "csetm", "clz",
                  "rbit", "rev", "rev16", "rev32", "sxtw", "sxtb", "sxth", "uxtw", "uxtb", "uxth", "neg", "mvn",
                  "ngc", "adc", "sbc", "cinc", "cinv", "cneg", "mneg", "smaddl", "umaddl", "smulh", "umulh",
                  "sbfx", "ubfx", "bfi", "bfxil", "ext", "ins", "dup", "ldr", "ldur", "ldrb", "ldurb", "ldrh",
                  "ldurh", "ldrsb", "ldursb", "ldrsh", "ldursh", "ldrsw", "ldursw"):
            if mn.startswith("ld"):
                pass  # handled below
            else:
                if ops and isreg(ops[0]) and not mn.startswith(("f", "c", "t")):
                    tag[canon(ops[0])] = "U"
                continue
        if mn.startswith("ld"):
            d = canon(ops[0]) if ops else "U"
            if ops and ops[0].startswith(("q", "d", "s", "v", "h", "b")) and ops[0] not in ("x",):
                # vector/scalar fp loads
                if mn in ("ldp", "ldnp", "ldpsw"):
                    pass
                else:
                    continue
            if mn in ("ldp", "ldnp", "ldpsw", "ldxp", "ldaxp"):
                mo = memop(op)
                if not mo:
                    continue
                base, off, ridx = mo
                bt = tag.get(base, "U")
                d1, d2 = canon(ops[0]), canon(ops[1])
                if bt in ("SP", "FP", "U", "C", "Z"):
                    tag[d1] = "U"; tag[d2] = "U"; continue
                a1 = addr_add(bt, off)
                tag[d1] = "L[%s]" % a1
                tag[d2] = "L[%s]" % addr_add(bt, off + 8)
                continue
            mo = memop(op)
            if not mo:
                tag[d] = "U"; continue
            base, off, ridx = mo
            bt = tag.get(base, "U")
            if bt == "SP":
                tag[d] = "SPVAL"; continue
            if bt == "FP":
                tag[d] = "FPVAL"; continue
            if bt.startswith("ADDR:"):
                va2 = int(bt[5:], 16) + off
                tag[d] = "G[0x%x]" % va2
                continue
            if bt in ("U", "C", "Z"):
                tag[d] = "U"; continue
            a1 = addr_add(bt, off)
            if ridx:
                a1 = "DYN(%s,%s)" % (a1, tag.get(ridx, "U"))
            tag[d] = "L[%s]" % a1
            continue
        if mn.startswith("st"):
            if ops and ops[0].startswith(("q", "d", "s", "v")):
                continue
            if mn in ("stp", "stnp"):
                mo = memop(op)
                if not mo:
                    continue
                base, off, ridx = mo
                bt = tag.get(base, "U")
                if bt in ("SP", "FP", "U", "C", "Z"):
                    continue
                for k, r in enumerate(ops[:2]):
                    val = tag.get(canon(r), "U")
                    ev = [n for n in (1, 2, 3, 4) if has_a(val, (n,)) or has_a(bt, (n,))]
                    if ev:
                        events.append(dict(kind="store", va=va, addr=addr_add(bt, off + 8 * k), val=val,
                                           a=sorted(set(ev)), bl=first_bl is not None, idx=idx))
                continue
            mo = memop(op)
            if not mo:
                continue
            base, off, ridx = mo
            bt = tag.get(base, "U")
            if bt in ("SP", "FP", "U", "C", "Z"):
                continue
            val = tag.get(canon(ops[0]), "U") if ops else "U"
            a1 = addr_add(bt, off)
            ev = [n for n in (1, 2, 3, 4) if has_a(a1, (n,)) or has_a(val, (n,))]
            if ev:
                events.append(dict(kind="store", va=va, addr=a1, val=val,
                                   a=sorted(set(ev)), bl=first_bl is not None, idx=idx))
            continue
        if mn.startswith("f") or mn.startswith("c_") or mn in ("mrs", "msr"):
            continue
        # default: clobber dest
        if ops and isreg(ops[0]) and not mn.startswith(("t",)):
            d = canon(ops[0])
            if d.startswith("x"):
                tag[d] = "U"
    return events, len(insns)


def dump_text(path):
    """Ecrit la desassemblage complet de __text (va, mnemonic, op_str) en TSV."""
    with open(path, "w") as f:
        for k in md.disasm(img.read(ts, te - ts), ts):
            f.write("%x\t%s\t%s\n" % (k.address, k.mnemonic, k.op_str))


def main():
    if "--dump-text" in sys.argv:
        dump_text(sys.argv[sys.argv.index("--dump-text") + 1])
        print("text dump ->", sys.argv[sys.argv.index("--dump-text") + 1])
        return
    ind = []
    bls = []
    for st in img.starts:
        fe = img.func_end(st)
        try:
            ev, n = trace(st, fe)
        except Exception as e:  # noqa
            continue
        for e in ev:
            e["func"] = st
            if e["kind"] == "ind":
                ind.append(e)
            elif e["kind"] == "bl_a1_4":
                bls.append(e)

    print("# indirect calls total: %d ; bl with A1..A4 args: %d" % (len(ind), len(bls)))

    # 1) indirect targets derived from A1..A4
    a14 = [e for e in ind if any(n in (1, 2, 3, 4) for n in e["a"])]
    print("\n## 1. appels indirects dont la CIBLE derive de A1..A4 : %d" % len(a14))
    for e in sorted(a14, key=lambda e: (e["func"], e["va"])):
        print("  0x%x in func 0x%x%s | tgt=%s | args=%s" % (
            e["va"], e["func"], " " + img.exports[e["func"]] if e["func"] in img.exports else "",
            e["tgt"], e["args"][:4]))

    # 2) indirect calls with global slot target G[...]
    gg = [e for e in ind if e["tgt"].startswith("G[")]
    byg = collections.defaultdict(list)
    for e in gg:
        byg[e["tgt"]].append(e)
    print("\n## 2. appels indirects via un slot global G[va] : %d slots, %d sites" % (len(byg), len(gg)))
    for g in sorted(byg, key=lambda s: int(s[2:-1], 16)):
        es = byg[g]
        print("  %s  x%d" % (g, len(es)))
        for e in es[:14]:
            print("      0x%x func 0x%x%s args=%s" % (e["va"], e["func"],
                  " " + img.exports[e["func"]] if e["func"] in img.exports else "", e["args"][:4]))
        if len(es) > 14:
            print("      ... (%d de plus)" % (len(es) - 14))

    # 3) indirect calls with target L[A0+off] (dispatch via structure in x0)
    a0 = [e for e in ind if e["a"] == [0] or (0 in e["a"] and not any(n in (1, 2, 3, 4) for n in e["a"]))]
    byoff = collections.defaultdict(list)
    for e in a0:
        m = re.match(r"^L\[A0(?:\+0x([0-9a-f]+))?\]$", e["tgt"])
        key = ("+0x" + m.group(1)) if (m and m.group(1)) else ("other:" + e["tgt"][:28])
        byoff[key].append(e)
    print("\n## 3. appels indirects cible = L[A0+off] (dispatch via x0) : %d sites" % len(a0))
    for k in sorted(byoff, key=lambda k: (-len(byoff[k]), k)):
        es = byoff[k]
        print("  %-22s x%d  ex: 0x%x func 0x%x%s args=%s" % (k, len(es), es[0]["va"], es[0]["func"],
              " " + img.exports[es[0]["func"]] if es[0]["func"] in img.exports else "", es[0]["args"][:4]))
        if len(es) <= 6:
            for e in es[1:]:
                print("       0x%x func 0x%x%s args=%s" % (e["va"], e["func"],
                      " " + img.exports[e["func"]] if e["func"] in img.exports else "", e["args"][:4]))

    # 4) target = L[base+off] where base is other than A0 : show offsets histogram
    other = [e for e in ind if e["tgt"].startswith("L[") and not any(n in (1, 2, 3, 4) for n in e["a"])
             and 0 not in e["a"]]
    offs = collections.Counter()
    for e in other:
        m = re.search(r"\+0x([0-9a-f]+)\]$", e["tgt"])
        offs["+0x" + m.group(1) if m else e["tgt"][:30]] += 1
    print("\n## 4. autres cibles L[...] (base ni A0 ni A1..A4) : %d sites ; offsets freq:" % len(other))
    print("   " + " ".join("%s:%d" % (k, v) for k, v in offs.most_common(30)))

    # 5) bl with A1..A4 args
    print("\n## 5. bl directs avec argument A1..A4 : %d" % len(bls))
    byf = collections.Counter(e["func"] for e in bls)
    for f, c in byf.most_common(25):
        print("  func 0x%x%s : %d bl" % (f, " " + img.exports[f] if f in img.exports else "", c))


if __name__ == "__main__":
    main()
