#!/usr/bin/env python3
"""Find how aSyscall[].pCurrent entries are invoked (call sites + arg regs)."""
import sys, os, re
sys.path.insert(0, "/workspace/chats/1649b7e087be247c5252312a/Nobreak/agents/ios-sqlite/tools")
os.environ.setdefault("LIBSQLITE", "/tmp/nb-ios-sqlite/out/libsqlite3.dylib")
import disasm_libsqlite as D
img = D.Image()
ts, te = img.text_va, img.text_va + img.text_size
md = img.cs()
insns = list(md.disasm(img.read(ts, te - ts), ts))
# compute adrp pages and ldr references to the aSyscall table slot addresses (pCurrent fields)
entries = {}
for va in range(0x1ef3aaaa0, 0x1ef3aad50, 0x18):
    entries[va + 8] = va
pages = {}
hits = []
for k, ins in enumerate(insns):
    if ins.mnemonic == "adrp":
        m = re.match(r"(x\d+), #(0x[0-9a-f]+)$", ins.op_str)
        if m: pages[m.group(1)] = int(m.group(2), 16)
    elif ins.mnemonic in ("ldr", "add") and "[" in ins.op_str:
        m = re.match(r"(x\d+), \[(x\d+), #(0x[0-9a-f]+)\]$", ins.op_str)
        if m and m.group(2) in pages:
            va = pages[m.group(2)] + int(m.group(3), 16)
            if va in entries:
                hits.append((k, ins.address, va, m.group(1)))
print("refs to aSyscall pCurrent fields: %d" % len(hits))
seen = set()
for k, addr, va, reg in hits:
    key = va
    if key in seen: continue
    seen.add(key)
    # find name zName
    zq = int.from_bytes(img.read(va-8, 8), "little")
    name = "(?)"
    off = img.va_to_off(0x180000000 + (zq & 0xffffffff)) if (zq>>63)==0 else None
    if off:
        e = img.data.find(b"\0", off); name = img.data[off:e].decode("latin1")
    print("\n-- %s  pCurrent slot 0x%x  ref@0x%x --" % (name, va, addr))
    for j in range(max(0,k-10), min(len(insns), k+12)):
        ins = insns[j]
        mark = ">>" if j == k else "  "
        print(" %s 0x%x: %s %s" % (mark, ins.address, ins.mnemonic, ins.op_str))
        if ins.mnemonic in ("blraaz","braaz") and j > k: break
