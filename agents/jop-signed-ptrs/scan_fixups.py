#!/usr/bin/env python3
"""Scan all chained-fixup words of libsqlite3 27.3 (dsc-extracted Mach-O)
and classify signed slots: key, addrDiv, diversity, bind, target range.
Also histogram indirect branch mnemonics across __text."""
import struct, sys, collections
sys.path.insert(0, "/workspace/chats/1649b7e087be247c5252312a/Nobreak/agents/ios-sqlite/tools")
import os
os.environ.setdefault("LIBSQLITE", "/tmp/nb-ios-sqlite/out/libsqlite3.dylib")
import disasm_libsqlite as D

img = D.Image()
data = img.data
ts, te = img.text_va, img.text_va + img.text_size
print("text 0x%x..0x%x  base 0x%x" % (ts, te, img.macho.imagebase if hasattr(img.macho,'imagebase') else 0))
CACHE_BASE = 0x180000000

def decode(q):
    return dict(auth=(q >> 63) & 1, bind=(q >> 62) & 1, next=(q >> 51) & 0x7FF,
                key=(q >> 49) & 3, addr_div=(q >> 48) & 1,
                diversity=(q >> 32) & 0xFFFF, target=CACHE_BASE + (q & 0xFFFFFFFF))

stats = collections.Counter()
rows = []
for s in img.macho.sections:
    if not s.offset or s.size < 8:
        continue
    if not s.segment_name.startswith("__") or s.segment_name == "__TEXT":
        continue
    blob = data[s.offset:s.offset + s.size]
    for i in range(0, len(blob) - 7, 8):
        q = struct.unpack_from("<Q", blob, i)[0]
        if q == 0:
            continue
        f = decode(q)
        kind = "auth" if f["auth"] else "rebase"
        # only report plausible fixups: next in {0, 1..0x7ff} any; classify target region
        tgt = f["target"]
        region = "text" if ts <= tgt < te else ("dsc" if CACHE_BASE <= tgt < CACHE_BASE + 0x80000000 else "other")
        key = (kind, f["bind"], f["key"], f["addr_div"], f["diversity"] != 0, region)
        stats[key] += 1
        if f["auth"] and not f["bind"] and region == "text":
            rows.append((s.virtual_address + i, s.segment_name + "." + s.name, f["key"], f["addr_div"], f["diversity"], tgt))
print("\n== fixup classification (all non-text sections, 8-byte aligned, nonzero) ==")
for k, v in sorted(stats.items()):
    print("%-38s %6d" % (str(k), v))

auth_text = [r for r in rows if r[2] == 0 and r[3] == 0 and r[4] == 0]
auth_text_other = [r for r in rows if not (r[2] == 0 and r[3] == 0 and r[4] == 0)]
print("\ncompatible IA/mod0/div0 signed->text slots: %d ; other key/div signed->text slots: %d" % (len(auth_text), len(auth_text_other)))
for r in auth_text_other[:40]:
    print("  OTHER slot=0x%x sec=%s key=%d addrdiv=%d div=0x%x target=0x%x" % r)

# also any rebase (non-auth) pointing into text?
reb_text = []
for s in img.macho.sections:
    if not s.offset or s.size < 8 or s.segment_name in ("__TEXT",) or s.segment_name.startswith("__TEXT_"):
        continue
    blob = data[s.offset:s.offset + s.size]
    for i in range(0, len(blob) - 7, 8):
        q = struct.unpack_from("<Q", blob, i)[0]
        if q == 0 or (q >> 63) & 1:
            continue
        f = decode(q)
        if ts <= f["target"] < te:
            reb_text.append((s.virtual_address + i, s.segment_name + "." + s.name, f["target"]))
print("unsigned (rebase) slots pointing into __text: %d" % len(reb_text))
for r in reb_text[:20]:
    print("  0x%x %s -> 0x%x" % r)

# histogram of indirect branches
print("\n== branch mnemonics in __text ==")
cnt = collections.Counter()
md = img.cs()
for ins in md.disasm(img.read(ts, te - ts), ts):
    m = ins.mnemonic
    if m.startswith(("bl", "br", "b.")) or m in ("br","blr","ret","retab","braaz","blraaz","braa","blraa"):
        cnt[m] += 1
for m, c in cnt.most_common(30):
    print("%-10s %6d" % (m, c))
# list blraa (register-modifier) sites
print("\n== blraa / braa (register modifier) sites ==")
for ins in md.disasm(img.read(ts, te - ts), ts):
    if ins.mnemonic in ("blraa", "braa", "blraab", "braab", "blrab", "brab"):
        print("  0x%x: %s %s" % (ins.address, ins.mnemonic, ins.op_str))
