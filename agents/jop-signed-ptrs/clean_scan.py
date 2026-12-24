#!/usr/bin/env python3
"""Second pass: for each signed target, find indirect calls whose target is
loaded from x0-derived memory, and classify how 'clean' the path is:
  - no `bl` (direct call) before the dispatch
  - no memory access through an unknown (non-x0/SP-derived) base before it
  - x0 reads happen only at non-negative offsets <= 0x200
Also record the dispatch arguments and whether the function writes to x0.
"""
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

def comb(tag, off):
    m = re.match(r"(D|L)\((.*)\)$", tag)
    return tag
def plus(tag, off):
    if off == 0: return tag
    # tag: A0 | D(inner,off) | L(inner,off)
    m = re.match(r"([DL])\((.*),(-?\d+)\)$", tag)
    if m: return "%s(%s,%d)" % (m.group(1), m.group(2), int(m.group(3))+off)
    return "D(%s,%d)" % (tag, off)

def scan(fs, fe):
    insns = list(md.disasm(img.read(fs, fe-fs), fs))
    tag = {"x%d"%i: "A%d"%i for i in range(8)}
    tag["sp"] = "SP"
    res = []
    bl_before = 0
    unsafe_before = []
    for ins in insns:
        mn, op = ins.mnemonic, ins.op_str
        ops = [o.strip() for o in op.split(",")] if op else []
        if mn in ("blraaz","braaz","blraa","braa","blr","br"):
            tr = canon(ops[0]) if ops else ""
            mod = canon(ops[1]) if len(ops) > 1 else None
            if tr and tag.get(tr,"U").startswith("L("):
                res.append(dict(va=ins.address, mn=mn, tgt=tag[tr], mod=(tag.get(mod, mod) if mod else None),
                                args=[tag.get("x%d"%i,"U") for i in range(4)],
                                clean_bl=bl_before==0, unsafe=list(unsafe_before), writes=[]))
                wl = []
            if mn in ("blraaz","blraa"):
                for i in range(19): tag.pop("x%d"%i,None)
            continue
        if mn == "bl":
            bl_before += 1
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
        if mn in ("add","sub") and len(ops) == 4:
            tag[canon(ops[0])] = "U"; continue
        if mn.startswith("ld"):
            d = canon(ops[0]); mo = memop(op)
            if mo and mo[1] is not None:
                base, off = mo; bt = tag.get(base,"U")
                if bt == "SP": tag[d] = "SP"
                elif bt != "U":
                    tag[d] = "L(%s,%d)" % (plus(bt,off), 0) if False else "L(%s,%d)" % (bt, off)
                else:
                    tag[d] = "U"
                    if base not in ("x30",): unsafe_before.append("%s [%s%s] @0x%x" % (mn, base, "" if off is None else "+%d"%off, ins.address))
            else: tag[d] = "U"
            continue
        if mn.startswith("st"):
            mo = memop(op)
            if mo and mo[1] is not None:
                base, off = mo; bt = tag.get(base,"U")
                if bt == "U" and base != "sp":
                    unsafe_before.append("%s [%s+%d] @0x%x" % (mn, base, mo[1] or 0, ins.address))
                elif bt.startswith("D(A0") or bt == "A0":
                    pass
            continue
        # default: unknown writes to dest regs (e.g. adrp/ldr already handled; madd etc.)
        if mn in ("cmp","cmn","tst","ccmp","fcmp"): continue
        # clobber dest
        if ops: tag[canon(ops[0])] = tag.get(canon(ops[0]),"U") if mn in ("and","orr","eor","movk","movz","movn","lsl","lsr","asr","ubfm","sbfm","bfm") else "U"
        if mn in ("and","orr","eor","movk","movz","movn") and ops:
            tag[canon(ops[0])] = "U"
            if ops[0].startswith("x") and len(ops) > 1 and mn in ("and",):
                tag[canon(ops[0])] = "U"
        continue
    return res, bl_before, unsafe_before

rows = []
for t in targets:
    fs = img.func_start(t) or t; fe = img.func_end(t)
    try:
        res, blb, unsafe = scan(fs, fe)
    except Exception:
        continue
    if res:
        rows.append(dict(target=t, fs=fs, fe=fe, ninsns=len(list(md.disasm(img.read(fs, fe-fs), fs))), res=res, bl=blb, unsafe=unsafe, slots=by_target[t]))

print("targets with x0-loaded indirect call: %d" % len(rows))
print("\n=== CLEAN candidates: first dispatch with no direct bl before and no unsafe mem access before ===")
clean = []
for r in rows:
    for d in r["res"]:
        if d["clean_bl"] and not d["unsafe"]:
            clean.append((r, d))
            break
for r, d in sorted(clean, key=lambda x: (len(x[1]["args"]) , x[0]["ninsns"])):
    slots = ",".join("0x%x" % s["slot"] for s in r["slots"][:3])
    print("\nTarget 0x%x  (%d insns, slots %s)" % (r["target"], r["ninsns"], slots))
    print("   dispatch @0x%x %s tgt=%s mod=%s args=%s" % (d["va"], d["mn"], d["tgt"], d["mod"], d["args"]))
    for d2 in r["res"][1:4]:
        print("      next: @0x%x %s tgt=%s args=%s clean_bl=%s unsafe=%d" % (d2["va"], d2["mn"], d2["tgt"], d2["args"], d2["clean_bl"], len(d2["unsafe"])))
print("\n=== other dispatchers (need bl or unsafe access first), first dispatch only ===")
for r in rows:
    d = r["res"][0]
    if d["clean_bl"] and not d["unsafe"]: continue
    slots = ",".join("0x%x" % s["slot"] for s in r["slots"][:2])
    print("0x%x n=%d slots=%s | @0x%x %s tgt=%s args=%s bl=%d unsafe=%d %s" % (r["target"], r["ninsns"], slots, d["va"], d["mn"], d["tgt"], d["args"], r["bl"], len(d["unsafe"]), (d["unsafe"][:1] or [""])[0]))
