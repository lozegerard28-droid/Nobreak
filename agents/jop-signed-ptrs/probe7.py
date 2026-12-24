#!/usr/bin/env python3
import sys, os, re
sys.path.insert(0, "/workspace/chats/1649b7e087be247c5252312a/Nobreak/agents/ios-sqlite/tools")
os.environ.setdefault("LIBSQLITE", "/tmp/nb-ios-sqlite/out/libsqlite3.dylib")
import disasm_libsqlite as D
img = D.Image()
# 1. candidates near slot ranges of interest
import collections
slots = collections.defaultdict(list)
for line in open("../jop-tokenizer/data/candidates.tsv").read().splitlines()[1:]:
    p = line.split("\t"); slots[int(p[2+1],16) if False else int(p[3],16)].append((int(p[0],16), p[2]))
def region(lo, hi, title):
    print("\n== slots in [0x%x,0x%x] %s ==" % (lo, hi, title))
    for t in sorted(slots):
        for s, sec in slots[t]:
            if lo <= s < hi:
                print("  slot 0x%x -> 0x%x  (%s)" % (s, t, sec))
region(0x1e4154ac0, 0x1e4154b60, "module zone for 0x1e4154af8")
region(0x1e41548e0, 0x1e4154a10, "zone 0x1e4154970..")
# 2. _sqlite3_free / xFree call site
print("\n== _sqlite3_free / xFree site ==")
for a in (0x19e792450, 0x19e7924a8):
    st = img.func_start(a); en = img.func_end(a)
    if st is None or st > a: st = a
    print("\n-- around 0x%x (func 0x%x..0x%x)" % (a, st, en))
    for va, mn, op in img.dis_stream(st, min(en, st+0x120)):
        print("   0x%x: %s %s" % (va, mn, op))
# 3. what is at 0x19e9135e8 and strings near 0x19e913078?
print("\n== func 0x19e9135e8 ==")
st = img.func_start(0x19e9135e8); en = img.func_end(0x19e9135e8)
print("bounds 0x%x..0x%x" % (st, en))
for va, mn, op in img.dis_stream(st, min(en, st+0x80)):
    print("   0x%x: %s %s" % (va, mn, op))
print("\n== xrefs to slot 0x1e4154af8? (callers context) ==")
# find references to 0x1e4154af8 via adrp/add (quick single pass)
md = img.cs(); ts, te = img.text_va, img.text_va+img.text_size
insns = list(md.disasm(img.read(ts, te-ts), ts))
page = {}; hits = []
for ins in insns:
    if ins.mnemonic == "adrp":
        m = re.match(r"(x\d+), #(0x[0-9a-f]+)$", ins.op_str)
        if m: page[m.group(1)] = int(m.group(2),16)
    elif ins.mnemonic in ("ldr","add") and "[" in ins.op_str:
        # ldr xN, [xM, #imm]
        m = re.match(r"(x\d+), \[(x\d+), #(0x[0-9a-f]+)\]$", ins.op_str)
        if m and m.group(2) in page:
            va = page[m.group(2)] + int(m.group(3),16)
            if 0x1e4154830 <= va <= 0x1e4154c00:
                hits.append((ins.address, va))
print("refs to 0x1e4154830..0x1e4154c00:", [(hex(a), hex(v)) for a,v in hits[:20]])
