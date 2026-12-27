#!/usr/bin/env python3
"""Find paciza function pointers set by fts5SegIterSetNext in the iOS 27.3 libsqlite3.dylib.

fts5SegIterSetNext() (ext/fts5/fts5_index.c, 3.53.0) sets pIter->xNext to one of
fts5SegIterNext_Reverse / fts5SegIterNext_None / fts5SegIterNext (three signed
pointers: adrp/add + paciza + str). We scan __text for paciza, resolve the target
address through the preceding adrp/add of the same register, and keep clusters of
3 paciza in the FTS5 range. Static only (no device).
"""
import os, re, sys
HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, os.path.join(REPO, "agents", "ios-sqlite", "tools"))
from disasm_libsqlite import Image  # noqa: E402

LIB = os.environ.get("LIBSQLITE", "/tmp/nb/ios/libsqlite3.dylib")

def main():
    img = Image(LIB)
    print("dylib", img.path, "text 0x%x..0x%x" % (img.text_va, img.text_va + img.text_size))
    md = img.cs()
    start, end = img.text_va, img.text_va + img.text_size
    data = img.read(start, end - start)
    page = {}   # reg -> page address (adrp)
    regaddr = {}  # reg -> resolved address (add xD, xN, #imm / adr)
    hits = []
    for ins in md.disasm(data, start):
        mn, op = ins.mnemonic, ins.op_str
        if mn == "adrp":
            m = re.match(r"(x\d+), #(0x[0-9a-f]+)$", op)
            if m:
                page[m.group(1)] = int(m.group(2), 16)
                regaddr.pop(m.group(1), None)
        elif mn == "add":
            m = re.match(r"(x\d+), (x\d+), #(0x[0-9a-f]+)$", op)
            if m and m.group(2) in page:
                regaddr[m.group(1)] = page[m.group(2)] + int(m.group(3), 16)
        elif mn == "adr":
            m = re.match(r"(x\d+), #(0x[0-9a-f]+)$", op)
            if m:
                regaddr[m.group(1)] = int(m.group(2), 16)
        elif mn == "paciza":
            m = re.match(r"(x\d+)$", op)
            if m:
                reg = m.group(1)
                tgt = regaddr.get(reg)
                hits.append((ins.address, reg, tgt))
    print("paciza instructions:", len(hits))
    fts = [h for h in hits if h[2] is not None and 0x19e8e0000 <= h[2] < 0x19e920000]
    print("paciza with target in FTS5 range:", len(fts))
    # cluster: consecutive paciza hits within 200 bytes of each other
    clusters = []
    cur = []
    for h in fts:
        if cur and h[0] - cur[-1][0] > 200:
            if len(cur) >= 2: clusters.append(cur)
            cur = []
        cur.append(h)
    if len(cur) >= 2: clusters.append(cur)
    print("clusters (>=2 paciza within 200 o):", len(clusters))
    for c in clusters:
        print("---")
        for va, reg, tgt in c:
            print("  0x%x: paciza %s -> 0x%x  (func size guess 0x%x)" % (va, reg, tgt, img.func_end(tgt) - img.func_start(tgt)))
if __name__ == "__main__":
    main()
