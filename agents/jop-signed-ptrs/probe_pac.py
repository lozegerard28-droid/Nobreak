#!/usr/bin/env python3
import sys, os, re
sys.path.insert(0, "/workspace/chats/1649b7e087be247c5252312a/Nobreak/agents/ios-sqlite/tools")
os.environ.setdefault("LIBSQLITE", "/tmp/nb-ios-sqlite/out/libsqlite3.dylib")
import disasm_libsqlite as D
img = D.Image()
ts, te = img.text_va, img.text_va + img.text_size
md = img.cs()
insns = list(md.disasm(img.read(ts, te - ts), ts))
by = {i.address: k for k, i in enumerate(insns)}

print("== 1. blraa sites (context) ==")
for k, ins in enumerate(insns):
    if ins.mnemonic == "blraa":
        print("\n--- 0x%x: %s %s" % (ins.address, ins.mnemonic, ins.op_str))
        for j in range(max(0, k-8), min(len(insns), k+2)):
            print("   0x%x: %s %s" % (insns[j].address, insns[j].mnemonic, insns[j].op_str))

print("\n== 2. key=2 (DA?) auth slots: find references ==")
KEY2 = [0x1e41539e8,0x1e4153a08,0x1e4153a28,0x1e4153bf8,0x1e4153c18,0x1e4153c38,0x1e4153fe8,0x1e4154008,0x1e41541f0,0x1e4154210,0x1e4154230,0x1e4154250,0x1e4154bd8,0x1e4154bf8]
# find adrp/add referencing those slots
adrp = {}
refs = {}
for ins in insns:
    if ins.mnemonic == "adrp":
        m = re.match(r"(x\d+), #(0x[0-9a-f]+)$", ins.op_str)
        if m: adrp[m.group(1)] = int(m.group(2), 16)
    elif ins.mnemonic == "add":
        m = re.match(r"(x\d+), (x\d+), #(0x[0-9a-f]+)$", ins.op_str)
        if m and m.group(2) in adrp:
            va = adrp[m.group(2)] + int(m.group(3), 16)
            if va in KEY2: refs.setdefault(va, []).append(ins.address)
for va in KEY2:
    print("slot 0x%x refs: %s" % (va, [hex(x) for x in refs.get(va, [])]))
# print disassembly around first refs
for va in KEY2[:4]:
    for r in refs.get(va, [])[:1]:
        k = by.get(r)
        if k is not None:
            print("\n-- around ref to 0x%x at 0x%x" % (va, r))
            for j in range(max(0,k-3), min(len(insns), k+9)):
                print("   0x%x: %s %s" % (insns[j].address, insns[j].mnemonic, insns[j].op_str))
