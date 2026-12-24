#!/usr/bin/env python3
"""jop-x1 — balayage des 539 cibles signees (521 libsqlite3 + 18 hors-texte) pour
usages de x1/x2 (et x0) comme pointeurs de donnees/structures :
  - lectures via adresse derivee de A1/A2 (L[A1+..])
  - ecritures via adresse derivee de A1/A2
  - appels indirects dont la cible vient de A1/A2
  - appels directs (bl) dont un argument derive de A1/A2
Trace symbolique lineaire (surdimensionne les chemins, sous-estime apres les bl).
Usage : /tmp/nb-ios-venv/bin/python xscan.py [--json out.json]
"""
import collections, json, os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(REPO, "agents", "ios-sqlite", "tools"))
os.environ.setdefault("LIBSQLITE", "/tmp/nb-ios-sqlite/out/libsqlite3.dylib")
import disasm_libsqlite as D  # noqa: E402

img = D.Image()
md = img.cs()
ts, te = img.text_va, img.text_va + img.text_size
CAND = os.path.join(REPO, "agents", "jop-tokenizer", "data", "candidates.tsv")

by_target = collections.defaultdict(list)
for line in open(CAND).read().splitlines()[1:]:
    p = line.split("\t")
    if len(p) < 6:
        continue
    slot, target = int(p[0], 16), int(p[3], 16)
    by_target[target].append(dict(slot=slot, sec=p[2]))

in_text = sorted(t for t in by_target if ts <= t < te)
out_text = sorted(t for t in by_target if not (ts <= t < te))


def canon(r):
    r = r.strip()
    if r in ("wzr", "xzr"):
        return "zr"
    if r == "lr":
        return "x30"
    if r in ("fp",):
        return "x29"
    if r and r[0] == "w" and r[1:].isdigit():
        return "x" + r[1:]
    return r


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
    # register offset, e.g. x23, w24, sxtw #3  or x21, x20
    return (base, 0, canon(parts[1]))


def addr_add(e, off):
    if off == 0:
        return e
    m = re.match(r"(.+)\+(-?0x[0-9a-f]+|-?\d+)$", e)
    if m and not e.startswith("A"):
        try:
            base_off = int(m.group(2), 0)
            return "%s+%s" % (m.group(1), ("%+#x" % (base_off + off)))
        except Exception:
            pass
    return "%s%+#x" % (e, off)


def has_a(tag, n):
    return re.search(r"(?<![A-Za-z0-9])A%d(?![0-9])" % n, tag or "") is not None


def load(addr):
    return "L[%s]" % addr


def scan(fs, fe):
    insns = list(md.disasm(img.read(fs, fe - fs), fs))
    tag = {"x%d" % i: "A%d" % i for i in range(8)}
    tag["sp"] = "SP"
    tag["x29"] = "FP"
    tag["x30"] = "LR"
    tag["zr"] = "U"
    events = []
    first_bl = None
    unsafe = []
    for idx, ins in enumerate(insns):
        va, mn, op = ins.address, ins.mnemonic, ins.op_str
        ops = [o.strip() for o in op.split(",")] if op else []
        if mn in ("blraaz", "braaz", "blraa", "braa", "blr", "br"):
            tr = canon(ops[0]) if ops else ""
            mod = canon(ops[1]) if len(ops) > 1 else None
            tt = tag.get(tr, "U")
            if tt.startswith("L[") or "A" in tt:
                # indirect call; record if target derived from any A_i or L[Ai]
                if any(has_a(tt, i) for i in range(8)):
                    numbers = re.findall(r"(?<![A-Za-z0-9])A(\d)(?![0-9])", tt)
                    events.append(dict(kind="indirect", va=va, tgt=tt,
                                       from_a=sorted(set(numbers)),
                                       args=[tag.get("x%d" % i, "U") for i in range(6)],
                                       bl=(first_bl is not None), idx=idx))
            if mn in ("blraaz", "blraa"):
                for i in range(19):
                    tag["x%d" % i] = "U"
                tag["x30"] = "U"
            continue
        if mn == "bl":
            if first_bl is None:
                first_bl = va
            args = [tag.get("x%d" % i, "U") for i in range(8)]
            if any(has_a(a, 1) or has_a(a, 2) for a in args):
                events.append(dict(kind="bl_arg", va=va, call="%s" % op,
                                   args=args, bl=(first_bl != va), idx=idx))
            for i in range(19):
                tag["x%d" % i] = "U"
            tag["x30"] = "U"
            continue
        if mn in ("ret", "retab"):
            break
        if mn in ("pacibsp", "paciasp", "autibsp", "autiasp", "nop", "dmb", "isb", "dsb", "yield", "bti", "hint"):
            continue
        if mn in ("b", "brk") or mn.startswith("b.") or mn in ("cbz", "cbnz", "tbz", "tbnz", "cmp", "cmn", "tst", "ccmp", "ccmn", "fcmp"):
            continue
        if mn in ("mov",) and len(ops) == 2:
            tag[canon(ops[0])] = tag.get(canon(ops[1]), "U")
            continue
        if mn in ("movz", "movn", "movk"):
            tag[canon(ops[0])] = "C"
            continue
        if mn in ("adrp", "adr"):
            tag[canon(ops[0])] = "C"
            continue
        if mn in ("add", "sub") and len(ops) == 3:
            d = canon(ops[0]); s = canon(ops[1])
            m = re.match(r"#(-?(?:0x[0-9a-f]+|\d+))$", ops[2])
            if m:
                base = tag.get(s, "U")
                off = int(m.group(1), 0) * (1 if mn == "add" else -1)
                if base == "SP":
                    tag[d] = "SP"
                elif base == "U":
                    tag[d] = "U"
                else:
                    tag[d] = addr_add(base, off)
            else:
                r = canon(ops[2])
                tb, tr_ = tag.get(s, "U"), tag.get(r, "U")
                if "U" in (tb, tr_) or tb == "SP" or tr_ == "SP":
                    tag[d] = "SP" if (tb == "SP" or tr_ == "SP") else "U"
                else:
                    tag[d] = "DYN(%s+%s)" % (tb, tr_)
            continue
        if mn in ("add", "sub") and len(ops) == 4:
            tag[canon(ops[0])] = "U"
            continue
        if mn in ("movk", "movz", "movn") or mn in ("and", "orr", "eor", "lsl", "lsr", "asr", "ubfm", "sbfm", "bfm", "extr", "mul", "madd", "msub", "smull", "umull", "sdiv", "udiv", "csel", "csinc", "csinv", "csneg", "cset", "csetm", "clz", "rbit", "rev", "rev16", "rev32", "sxtw", "sxtb", "sxth", "uxtw", "uxtb", "uxth", "neg", "mvn"):
            if ops:
                tag[canon(ops[0])] = "U"
            continue
        if mn.startswith("ld"):
            d = canon(ops[0]) if ops else "U"
            if len(ops) > 1 and ops[0].startswith("q"):
                tag["v"] = "U"; continue
            if len(ops) >= 3 and ops[1].startswith("x") and ops[2].startswith("x") and "[" not in ops[1]:
                tag[canon(ops[0])] = "U"; tag[canon(ops[1])] = "U"; continue
            mo = memop(op)
            if mo and mo[0] == "x" and "," in op and "[" in op:
                # ldp xD1, xD2 / ldpsw / q pair
                pass
            if not mo:
                tag[d] = "U"; continue
            base, off, ridx = mo
            bt = tag.get(base, "U")
            if bt == "SP":
                tag[d] = "SPVAL"
                continue
            if bt == "FP":
                tag[d] = "FPVAL"
                continue
            if bt == "U":
                tag[d] = "U"
                if base not in ("x30", "x29"):
                    unsafe.append("%s @0x%x" % (mn, va))
                continue
            addr = addr_add(bt, off)
            if ridx:
                rt = tag.get(ridx, "U")
                addr = "DYN(%s+%s)" % (addr, rt)
            tag[d] = load(addr)
            if has_a(addr, 1) or has_a(addr, 2):
                events.append(dict(kind="load", va=va, addr=addr, dst=d,
                                   a=[n for n in (1, 2) if has_a(addr, n)],
                                   bl=(first_bl is not None), idx=idx))
            continue
        if mn.startswith("st"):
            if ops and ops[0].startswith(("q", "d", "s")):
                val = "VEC"; rest = ops[1:]
            else:
                val = tag.get(canon(ops[0]), "U") if ops else "U"
                rest = ops[1:]
            if len(rest) >= 2 and rest[0].startswith("x") and "[" not in rest[0] and rest[1].startswith("x") and "[" not in rest[1]:
                # stp xA, xB, [..]
                mo = memop(",".join(rest[1:]) if len(rest) == 2 else op.split(",", 2)[2])
                pairs = [(canon(rest[0]), 0), (canon(rest[1]), 8)]
            else:
                mo = memop(op)
                pairs = [(None, 0)]
            if not mo:
                continue
            base, off, ridx = mo
            for regval, extra in pairs:
                bt = tag.get(base, "U")
                if bt in ("SP", "FP", "U"):
                    if bt == "U" and base not in ("x30", "x29"):
                        unsafe.append("%s @0x%x" % (mn, va))
                    continue
                addr = addr_add(bt, off + extra)
                if ridx:
                    addr = "DYN(%s+%s)" % (addr, tag.get(ridx, "U"))
                v = tag.get(regval, "U") if regval else val
                if has_a(addr, 1) or has_a(addr, 2):
                    events.append(dict(kind="store", va=va, addr=addr, val=v,
                                       a=[n for n in (1, 2) if has_a(addr, n)],
                                       bl=(first_bl is not None), idx=idx))
            continue
        # default: clobber dest
        if ops and not mn.startswith(("f", "c", "t")):
            d = canon(ops[0])
            if d.startswith("x") or d in ("zr",):
                try:
                    tag[d] = "U"
                except Exception:
                    pass
    return events, first_bl, unsafe, len(insns)


rows = []
for t in in_text:
    fs = img.func_start(t) or t
    fe = img.func_end(t)
    try:
        ev, first_bl, unsafe, nins = scan(fs, fe)
    except Exception as e:
        rows.append(dict(target=t, error=str(e), events=[], slots=by_target[t]))
        continue
    a1 = [e for e in ev if 1 in e.get("a", e.get("from_a", []))]
    a2 = [e for e in ev if 2 in e.get("a", e.get("from_a", []))]
    rows.append(dict(target=t, fs=fs, fe=fe, ninsns=nins, first_bl=first_bl,
                     events=ev, unsafe=unsafe[:4], slots=by_target[t],
                     n_a1=len(a1), n_a2=len(a2)))

if "--json" in sys.argv:
    out = sys.argv[sys.argv.index("--json") + 1]
    json.dump(rows, open(out, "w"), indent=1)
    print("json ->", out)

print("targets:", len(in_text), "in-text;", len(out_text), "out-of-text")
print("targets with A1 events:", sum(1 for r in rows if r.get("n_a1")))
print("targets with A2 events:", sum(1 for r in rows if r.get("n_a2")))
print("targets with A1/A2 events before first bl ('clean'):",
      sum(1 for r in rows if r.get("events") and any((1 in e.get("a", e.get("from_a", [])) or 2 in e.get("a", e.get("from_a", []))) and not e["bl"] for e in r["events"])))

kinds = collections.Counter()
for r in rows:
    for e in r.get("events", []):
        if 1 in e.get("a", e.get("from_a", [])) or 2 in e.get("a", e.get("from_a", [])):
            kinds[(e["kind"], "x1" if 1 in e.get("a", e.get("from_a", [])) else "x2")] += 1
print("event counts (kind,arg):", dict(kinds))

print("\n=== A1 events clean (before first bl) ===")
for r in sorted(rows, key=lambda r: -(r.get("n_a1") or 0)):
    ev = [e for e in r.get("events", []) if 1 in e.get("a", e.get("from_a", [])) and not e["bl"]]
    if not ev:
        continue
    print("\nTarget 0x%x  nins=%d  nA1=%d slots=%s" % (r["target"], r["ninsns"], r["n_a1"],
          ",".join("0x%x" % s["slot"] for s in r["slots"][:3])))
    for e in ev[:5]:
        if e["kind"] == "store":
            print("   @0x%x STORE [%s] = %s" % (e["va"], e["addr"], e["val"]))
        elif e["kind"] == "load":
            print("   @0x%x load  %s <- [%s]" % (e["va"], e["dst"], e["addr"]))
        elif e["kind"] == "indirect":
            print("   @0x%x INDIRECT %s tgt=%s args=%s" % (e["va"], "", e["tgt"], e["args"]))
        else:
            print("   @0x%x bl %s args=%s" % (e["va"], e["call"], e["args"]))
