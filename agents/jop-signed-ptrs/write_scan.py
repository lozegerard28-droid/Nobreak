#!/usr/bin/env python3
"""Third pass: find signed targets F that, called with x0 = pointer to an
attacker-controlled buffer (fake struct), WRITE through a pointer loaded
from that buffer (store base tag = L(A0+off)) -- i.e. a write-what-where
gadget -- or call a callback with attacker-chosen args.  Linear tag scan."""
import collections, re, sys, os
sys.path.insert(0, "/workspace/chats/1649b7e087be247c5252312a/Nobreak/agents/ios-sqlite/tools")
os.environ.setdefault("LIBSQLITE", "/tmp/nb-ios-sqlite/out/libsqlite3.dylib")
import disasm_libsqlite as D
img = D.Image(); md = img.cs()
CAND = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "jop-tokenizer", "data", "candidates.tsv")
by_target = collections.defaultdict(list)
for line in open(CAND).read().splitlines()[1:]:
    p = line.split("\t")
    if len(p) < 6: continue
    by_target[int(p[3],16)].append(dict(slot=int(p[0],16), sec=p[2]))
ts, te = img.text_va, img.text_va + img.text_size
targets = sorted(t for t in by_target if ts <= t < te)

def canon(r):
    r = r.strip()
    if r in ("wzr","xzr"): return "zr"
    if r == "lr": return "x30"
    if r and r[0] == "w" and r[1:].isdigit(): return "x" + r[1:]
    return r

def memop(op):
    if "[" not in op: return None
    right = op.split("[",1)[1]; inside = right.split("]",1)[0].rstrip("!").strip()
    parts = [p.strip() for p in inside.split(",")]
    base = canon(parts[0]) if parts else ""
    off = 0
    if len(parts) > 1:
        m = re.match(r"#(-?(?:0x[0-9a-f]+|\d+))$", parts[1])
        if not m: return (base, None)
        off = int(m.group(1),0)
    return (base, off)

def plus(tag, off):
    if off == 0: return tag
    m = re.match(r"([DL])\((.*),(-?\d+)\)$", tag)
    if m: return "%s(%s,%d)" % (m.group(1), m.group(2), int(m.group(3))+off)
    return "D(%s,%d)" % (tag, off)

def scan(fs, fe):
    insns = list(md.disasm(img.read(fs, fe-fs), fs))
    tag = {"x%d"%i: "A%d"%i for i in range(8)}
    tag["sp"] = "SP"
    writes = []; calls = []; unsafe = []; blc = 0
    for k, ins in enumerate(insns):
        mn, op = ins.mnemonic, ins.op_str
        ops = [o.strip() for o in op.split(",")] if op else []
        if mn in ("blraaz","braaz","blraa","braa","blr","br"):
            tr = canon(ops[0]) if ops else ""
            if tr and tag.get(tr,"U").startswith("L("):
                calls.append((hex(ins.address), mn, tag[tr], [tag.get("x%d"%i,"U") for i in range(4)], blc, len(unsafe)))
            if mn in ("blraaz","blraa"):
                for i in range(19): tag.pop("x%d"%i,None)
            continue
        if mn == "bl":
            blc += 1
            for i in range(19): tag.pop("x%d"%i,None)
            continue
        if mn in ("ret","retab"): break
        if mn.startswith("b") and (mn.startswith("b.") or mn in ("b","brk","cbz","cbnz","tbz","tbnz")): continue
        if mn in ("pacibsp","paciasp","autibsp","nop","dmb","isb","dsb","yield","bti"): continue
        if mn == "mov" and len(ops) == 2:
            tag[canon(ops[0])] = tag.get(canon(ops[1]),"U"); continue
        if mn in ("add","sub") and len(ops) == 3:
            d = canon(ops[0]); s = canon(ops[1])
            m = re.match(r"#(-?(?:0x[0-9a-f]+|\d+))$", ops[2])
            if m and tag.get(s,"U") not in ("U","SP"):
                tag[d] = plus(tag[s], int(m.group(1),0)*(1 if mn=="add" else -1))
            else: tag[d] = "U"
            continue
        if mn in ("add","sub") and len(ops) == 4: tag[canon(ops[0])] = "U"; continue
        if mn.startswith("ld"):
            d = canon(ops[0]); mo = memop(op)
            if mo and mo[1] is not None:
                base, off = mo; bt = tag.get(base,"U")
                if bt == "SP": tag[d] = "SP"
                elif bt != "U":
                    tag[d] = "L(%s,%d)" % (bt, off)
                else:
                    tag[d] = "U"
                    if base != "x30": unsafe.append("%s [%s%s]@0x%x" % (mn, base, "+%d"%off if off else "", ins.address))
            else: tag[d] = "U"
            continue
        if mn.startswith("st"):
            mo = memop(op)
            if mo and mo[1] is not None:
                base, off = mo; bt = tag.get(base,"U")
                if mn in ("stp","stnp") and len(ops) >= 3:
                    srcs = [tag.get(canon(ops[0]),"U"), tag.get(canon(ops[1]),"U")]
                else:
                    srcs = [tag.get(canon(ops[0]),"U")]
                if bt.startswith("L(") or (bt.startswith("D(") and "L(" in bt):
                    writes.append(dict(va=hex(ins.address), kind=mn, base=bt, off=off, srcs=srcs, bl=blc, unsafe=len(unsafe)))
                elif bt == "U" and base != "sp":
                    unsafe.append("%s [%s+%d]@0x%x" % (mn, base, off or 0, ins.address))
            continue
        if mn in ("cmp","cmn","tst","ccmp","fcmp"): continue
        if ops: tag[canon(ops[0])] = "U"
        continue
    return writes, calls, unsafe, blc

rows = []
for t in targets:
    fs = img.func_start(t) or t; fe = img.func_end(t)
    try:
        wr, ca, un, bl = scan(fs, fe)
    except Exception:
        continue
    if wr:
        rows.append(dict(t=t, fs=fs, fe=fe, n=len(list(md.disasm(img.read(fs, fe-fs), fs))), wr=wr, ca=ca, un=un, bl=bl, slots=by_target[t]))

print("targets with store through loaded pointer: %d" % len(rows))
clean = [r for r in rows if any(w["unsafe"] == 0 for w in r["wr"])]
print("\n=== with store through field pointer and 0 unsafe before it ===")
for r in sorted(clean, key=lambda r: r["n"]):
    print("\nTarget 0x%x (%d insns; slots %s)" % (r["t"], r["n"], ",".join("0x%x"%s["slot"] for s in r["slots"][:3])))
    for w in r["wr"][:4]:
        print("   WRITE @%s %s base=%s+%s srcs=%s bl=%d unsafe=%d" % (w["va"], w["kind"], w["base"], w["off"], w["srcs"], w["bl"], w["unsafe"]))
    for c in r["ca"][:3]:
        print("   call @%s %s tgt=%s args=%s bl=%d unsafe=%d" % c)
print("\n=== all (compact) ===")
for r in sorted(rows, key=lambda r: r["n"]):
    w = r["wr"][0]
    print("0x%x n=%d bl=%d unsafe_first=%d | WRITE %s base=%s+%s srcs=%s | slots=%s" % (r["t"], r["n"], r["bl"], w["unsafe"], w["kind"], w["base"], w["off"], w["srcs"], ",".join("0x%x"%s["slot"] for s in r["slots"][:2])))
