#!/usr/bin/env python3
"""jop-x1 — sites d'appel xParseCell (MemPage+0x80) et xCellSize (MemPage+0x78) :
classification des arguments (x0=pPage, x1=pCell ou 0, x2=&info ou 0) et contexte."""
import os, re, sys, collections
HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(REPO, "agents", "ios-sqlite", "tools"))
os.environ.setdefault("LIBSQLITE", "/tmp/nb-ios-sqlite/out/libsqlite3.dylib")
import disasm_libsqlite as D
img = D.Image(); md = img.cs()
ts, te = img.text_va, img.text_va + img.text_size
words = img.read(ts, te - ts)

def canon(r):
    r = r.strip()
    if r in ("wzr", "xzr"): return "zr"
    if r == "lr": return "x30"
    if r and r[0] == "w" and r[1:].isdigit(): return "x" + r[1:]
    return r

def classify_field(off):
    sites = []
    insns = list(md.disasm(words, ts))
    for i, ins in enumerate(insns):
        if ins.mnemonic != "ldr":
            continue
        m = re.match(r"(x\d+), \[(x\d+), #0x%x\]$" % off, ins.op_str)
        if not m:
            continue
        reg, base = m.group(1), m.group(2)
        # look ahead up to 8 instructions for blraaz reg / braaz reg
        win = insns[i + 1:i + 9]
        call = None; call_i = None
        for j, w in enumerate(win):
            if w.mnemonic in ("blraaz", "braaz") and canon(w.op_str.split(",")[0]) == reg:
                call = w; call_i = j; break
            if w.mnemonic in ("ret", "retab"): break
            if w.mnemonic in ("bl", "blraaz", "braaz") and w is not call: break
        if call is None:
            continue
        # collect preceding 10 instructions for arg setup
        pre = insns[max(0, i - 12):i + 1]
        # symbolic mini-eval for x0,x1,x2 from pre (simple: last mov/ldr/add)
        def last_writer(regtargets):
            res = {}
            for x in insns[max(0, i - 14):i + 1]:
                if x.mnemonic in ("mov", "add", "sub", "ldr", "ldrb", "ldrh", "ldp", "adrp", "adr", "movz", "movk", "movn", "orr", "and", "csel"):
                    ops = [o.strip() for o in x.op_str.split(",")]
                    if not ops: continue
                    d = canon(ops[0])
                    if d in regtargets:
                        res[d] = "%s %s" % (x.mnemonic, x.op_str)
            return res
        regs = {}
        for w in insns[max(0, i - 14):i + 1]:
            ops = [o.strip() for o in w.op_str.split(",")] if w.op_str else []
            if not ops: continue
            d = canon(ops[0])
            if w.mnemonic in ("mov", "add", "sub", "ldr", "ldrb", "ldrh", "ldp", "adrp", "adr", "movz", "movk", "movn", "orr", "and", "csel", "fmov"):
                if d in ("x0", "x1", "x2", "w0", "w1", "w2", "x3", "x4", "x5"):
                    regs[d] = "%s %s" % (w.mnemonic, w.op_str)
            elif w.mnemonic in ("bl", "blraaz"):
                for k in list(regs):
                    if k not in ("x0",):
                        regs.pop(k, None)
                    else:
                        regs.pop(k, None)
        sites.append(dict(site=call.address, ldr=ins.address, field=reg, base=base,
                          pre=[("%x: %s %s" % (p.address, p.mnemonic, p.op_str)) for p in insns[max(0, i - 7):i + 1]],
                          x0=regs.get("x0"), x1=regs.get("x1") or regs.get("w1"),
                          x2=regs.get("x2") or regs.get("w2")))
    return sites

for off, name in ((0x80, "xParseCell"), (0x78, "xCellSize")):
    s = classify_field(off)
    print("== %s (+0x%x): %d sites (ldr+blraaz/braaz)" % (name, off, len(s)))
    for x in s:
        x1 = x["x1"] or "?"
        x2 = x["x2"] or "?"
        tag = ""
        if re.search(r"#0$", x1) or x1 == "?":
            tag += " [x1=0/?" + "]"
        if x2 in ("?",):
            tag += " [x2=?]"
        print("  site 0x%x  base=%s  x0=(%s)  x1=(%s)  x2=(%s)%s" % (x["site"], x["base"], x["x0"], x1, x2, tag))
        for p in x["pre"][-6:]:
            print("      " + p)
