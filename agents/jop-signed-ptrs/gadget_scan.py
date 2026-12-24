#!/usr/bin/env python3
"""Triage the ~521 signed-pointer targets of libsqlite3 27.3 (arm64e dsc)
for behaviour when called with x0 = pointer to attacker-controlled bytes
(e.g. after swapping sqlite3Config.m.xFree 0x1edec2218 with a signed slot).

Linear tag scan of each target function (capstone). Tags track simple dataflow:
  A0..A7 = entry argument registers (x0..x7)
  L(tag,+off) = value loaded from [tag + off]
  D(tag,+off) = address computed from tag + off (add/sub/mov)
At `bl` caller-saved regs x0..x18 are reset to U (unknown).
A "dispatch" is an indirect call (blraaz/braaz/blraa) whose target register
is loaded from x0-derived memory (L(...)): the attacker's buffer then chooses
a signed pointer that gets called with the current argument tags.
Writes to [x0...] with tag sources are recorded too.
"""
import collections, re, sys, os
sys.path.insert(0, "/workspace/chats/1649b7e087be247c5252312a/Nobreak/agents/ios-sqlite/tools")
os.environ.setdefault("LIBSQLITE", "/tmp/nb-ios-sqlite/out/libsqlite3.dylib")
import disasm_libsqlite as D
import capstone

img = D.Image()
md = img.cs()
HERE = os.path.dirname(os.path.abspath(__file__))
CAND = os.path.join(HERE, "..", "jop-tokenizer", "data", "candidates.tsv")

slots = []
with open(CAND) as f:
    hdr = f.readline().rstrip("\n").split("\t")
    for line in f:
        p = line.rstrip("\n").split("\t")
        if len(p) < 6: continue
        slot, R, sec, target = int(p[0],16), int(p[1],16), p[2], int(p[3],16)
        slots.append(dict(slot=slot, R=R, sec=sec, target=target))

by_target = collections.defaultdict(list)
for s in slots:
    by_target[s["target"]].append(s)

ts, te = img.text_va, img.text_va + img.text_size
targets = sorted(t for t in by_target if ts <= t < te)
print("targets total=%d in-text=%d" % (len(by_target), len(targets)))

REG = re.compile(r"\b(x\d+|w\d+|sp|lr)\b")
def canon(r):
    r = r.strip()
    if r in ("wzr","xzr"): return "zr"
    if r == "lr": return "x30"
    if r[0] == "w" and r[1:].isdigit(): return "x" + r[1:]
    return r

def memop(op):
    """Return (base, offset) for op_str like 'x8, [x0, #0x10]!' or 'q0, q0, [x19]'."""
    if "[" not in op: return None
    left, right = op.split("[", 1)
    inside = right.split("]", 1)[0]
    pre = inside.rstrip("!").strip()
    parts = [p.strip() for p in pre.split(",")]
    base = canon(parts[0]) if parts else ""
    off = 0
    if len(parts) > 1:
        m = re.match(r"#(-?(?:0x[0-9a-f]+|\d+))$", parts[1])
        if not m: return (base, None)
        off = int(m.group(1), 0)
    return (base, off)

def add_off(tag, off):
    if tag.startswith("D("):
        m = re.match(r"D\((.*),(-?\d+)\)$", tag)
        if m: return "D(%s,%d)" % (m.group(1), int(m.group(2)) + off)
    return "D(%s,%d)" % (tag, off)

def analyse(fs, fe):
    code = img.read(fs, fe - fs)
    insns = list(md.disasm(code, fs))
    tag = {"x%d"%i: "A%d"%i for i in range(8)}
    out = dict(dispatches=[], writes=[], first_mem="", early_ret=False, insns=len(insns))
    for k, ins in enumerate(insns):
        mn, op = ins.mnemonic, ins.op_str
        ops = [o.strip() for o in op.split(",")] if op else []
        if mn in ("blraaz", "braaz", "blraa", "braa", "blr", "br"):
            tr = canon(ops[0]) if ops else ""
            mod = canon(ops[1]) if len(ops) > 1 else None
            if tr and tag.get(tr, "U") != "U":
                args = [tag.get("x%d"%i, "U") for i in range(4)]
                out["dispatches"].append((hex(ins.address), mn, tr, repr(tag.get(tr)), mod and tag.get(mod, mod), args))
            if mn in ("blraaz", "blraa"):
                for i in range(19): tag.pop("x%d"%i, None)
            continue
        if mn in ("ret", "retab"):
            out["early_ret"] = True
            break
        if mn == "bl" or mn == "b" and len(ops)==1 and ops[0].startswith("#") and not op.startswith("#0x"):
            if mn == "bl":
                for i in range(19): tag.pop("x%d"%i, None)
            continue
        if mn.startswith("b.") or mn in ("cbz","cbnz","tbz","tbnz","brk") or mn in ("pacibsp","paciasp","autibsp","retab"):
            # conditional: keep tags (linear scan; may over-approx)
            if mn in ("cbz","cbnz"):
                pass
            continue
        if mn in ("mov",) and len(ops) == 2:
            d = canon(ops[0]); s = canon(ops[1])
            tag[d] = tag.get(s, "U")
            continue
        if mn == "orr" and len(ops) == 3 and ops[1] == "xzr":
            d = canon(ops[0]); s = canon(ops[2]); tag[d] = tag.get(s, "U"); continue
        if mn in ("add", "sub") and len(ops) == 3:
            d = canon(ops[0]); s = canon(ops[1])
            m = re.match(r"#(-?(?:0x[0-9a-f]+|\d+))$", ops[2])
            if m and tag.get(s, "U") != "U":
                off = int(m.group(1), 0) * (1 if mn == "add" else -1)
                tag[d] = add_off(tag[s], off)
            else:
                tag[d] = "U"
            continue
        if mn in ("add","sub") and len(ops) == 4 and ops[3].startswith("#"):
            tag[canon(ops[0])] = "U"; continue
        if mn.startswith("ld") and len(ops) >= 2:
            d = canon(ops[0])
            mo = memop(op)
            if mo and mo[1] is not None:
                base, off = mo
                bt = tag.get(base, "U")
                if bt != "U":
                    tag[d] = "L(%s,%d)" % (add_off(bt, off), 0) if False else "L(%s+%d)" % (bt, off)
                    if not out["first_mem"]:
                        out["first_mem"] = "load %s <- [%s+%d] at 0x%x (tag %s)" % (d, base, off, ins.address, bt)
                else:
                    tag[d] = "U"
            else:
                tag[d] = "U"
            continue
        if mn.startswith("st") and len(ops) >= 2:
            mo = memop(op)
            src = ops[0] if len(ops) >= 2 else ""
            if mn in ("stp","stnp") and len(ops) >= 3:
                srcs = [canon(ops[0]), canon(ops[1])]
            else:
                srcs = [canon(ops[0])]
            if mo and mo[1] is not None:
                base, off = mo
                bt = tag.get(base, "U")
                if bt != "U":
                    out["writes"].append((hex(ins.address), mn, bt, off, [tag.get(s, "U") for s in srcs]))
                    if not out["first_mem"]:
                        out["first_mem"] = "store [%s+%d] at 0x%x (tag %s)" % (base, off, ins.address, bt)
            continue
        # other instructions: dest regs unknown
        if ops and mn not in ("cmp","cmn","tst","nop","dmb","isb","dsb","yield","bti"):
            # conservatively unknown dest for unknown mnemonics with reg operands
            pass
    return out

rows = []
for t in targets:
    fs = img.func_start(t) or t
    fe = img.func_end(t)
    try:
        a = analyse(fs, fe)
    except Exception as e:
        continue
    rows.append((t, fs, fe, a, [s["slot"] for s in by_target[t]]))

disp = [r for r in rows if r[3]["dispatches"]]
print("\n== targets with an indirect call on a register loaded from x0-derived memory: %d ==" % len(disp))
for t, fs, fe, a, sl in sorted(disp, key=lambda r: -len(r[3]["dispatches"])):
    print("\nTarget 0x%x (func 0x%x, %d insns; %d slots e.g. %s)" % (t, fs, a["insns"], len(sl), ",".join(hex(x) for x in sl[:3])))
    for d in a["dispatches"][:6]:
        print("   dispatch @%s %s %s=[%s] mod=%s args(x0..x3)=%s" % d)
    if a["first_mem"]: print("   first mem:", a["first_mem"])

# summary counts
early_ret = [r for r in rows if r[3]["early_ret"] and not r[3]["dispatches"]]
wr = [r for r in rows if r[3]["writes"]]
print("\nsummary: targets=%d  with_x0_dispatch=%d  with_x0_write=%d  early_ret=%d" % (len(rows), len(disp), len(wr), len(early_ret)))

# dump full TSV
with open("/tmp/jop-signed-ptrs/gadget_scan.tsv", "w") as f:
    f.write("target\tfunc_start\tfunc_end\tinsns\tslots\tndisp\tfirst_mem\tdispatches\twrites\n")
    for t, fs, fe, a, sl in rows:
        f.write("%x\t%x\t%x\t%d\t%s\t%d\t%s\t%s\t%s\n" % (
            t, fs, fe, a["insns"], ",".join("%x"%x for x in sl[:4]), len(a["dispatches"]),
            (a["first_mem"] or "").replace("\t"," "),
            ";".join("%s %s %s" % (d[0], d[1], d[3]) for d in a["dispatches"]).replace("\t"," "),
            ";".join("%s %s %s+%s %s" % (w[0], w[1], w[2], w[3], w[4]) for w in a["writes"][:4]).replace("\t"," ")))
