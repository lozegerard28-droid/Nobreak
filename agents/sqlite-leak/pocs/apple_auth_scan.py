#!/usr/bin/env python3
"""Verifie dans libsqlite3.dylib (iOS 27.3) les modules tokenizer et compte les
pointeurs signes compatibles blraaz (auth=1, bind=0, key=IA, addrDiv=0, diversity=0)
qui pourraient servir de slot [R+8] pour le JOP fts3_tokenizer.

Usage : python apple_auth_scan.py /chemin/libsqlite3.dylib
Necessite lief (+ capstone pour le desassemblage). Le binaire n'est pas fourni ;
il s'extrait avec agents/ios-sqlite/extract_libsqlite3.sh (meme chemin que ce rapport).
"""
import struct
import sys

try:
    import lief
except ImportError:
    sys.exit("lief absent (utiliser le venv de agents/ios-sqlite)")

PATH = sys.argv[1] if len(sys.argv) > 1 else "/tmp/ios-sqlite/out/libsqlite3.dylib"
IMAGE_BASE = 0x19E790000            # base de l'image extraite (rapport ios-sqlite)
TEXT_START = 0x19E790998            # __TEXT.__text
TEXT_END = 0x19E9309A8
CACHE_BASE = 0x180000000
SIMPLE = 0x1E41546B8
PORTER = 0x1E41546F0
UNICODE61 = 0x1E41545B8

bin_ = lief.parse(PATH)
data = open(PATH, "rb").read()


def read_va(va, n):
    for s in bin_.sections:
        if s.offset and s.virtual_address <= va < s.virtual_address + s.size:
            off = s.offset + (va - s.virtual_address)
            return data[off:off + n]
    return None


def dec(q):
    return ("auth=%d bind=%d next=%#x key=%d addrDiv=%d div=%#x target=%#x"
            % ((q >> 63) & 1, (q >> 62) & 1, (q >> 51) & 0x7FF, (q >> 49) & 3,
               (q >> 48) & 1, (q >> 32) & 0xFFFF, q & 0xFFFFFFFF))


print("== modules tokenizer (chained fixups) ==")
for name, va in (("simple", SIMPLE), ("porter", PORTER), ("unicode61", UNICODE61)):
    d = read_va(va, 0x38)
    print("%s @ %#x (offset image %#x)" % (name, va, va - IMAGE_BASE))
    for i in range(0, 0x38, 8):
        q = struct.unpack_from("<Q", d, i)[0]
        print("  +%#04x: %#018x  %s" % (i, q, dec(q)))

print()
print("== pointeurs auth=1 bind=0 key=IA addrDiv=0 diversity=0 (candidats [R+8]) ==")
hits = []
for s in bin_.sections:
    if s.segment_name not in ("__AUTH_CONST", "__DATA_CONST", "__AUTH", "__DATA",
                              "__DATA_DIRTY"):
        continue
    if not s.offset or s.size < 8:
        continue
    blob = data[s.offset:s.offset + s.size]
    for i in range(0, len(blob) - 7, 8):
        q = struct.unpack_from("<Q", blob, i)[0]
        if ((q >> 63) & 1 and not (q >> 62) & 1 and ((q >> 49) & 3) == 0
                and ((q >> 48) & 1) == 0 and ((q >> 32) & 0xFFFF) == 0):
            target = CACHE_BASE + (q & 0xFFFFFFFF)
            slot = s.virtual_address + i
            hits.append((s.segment_name + "." + s.name, slot, q, target))

in_text = [h for h in hits if TEXT_START <= h[3] < TEXT_END]
print("total (toutes sections): %d" % len(hits))
from collections import Counter  # noqa: E402
print("par section:", dict(Counter(h[0] for h in hits)))
print("dont cible dans __text de libsqlite3: %d" % len(in_text))
print("exemples (slot -> cible) :")
for sec, slot, q, target in in_text[:12]:
    print("  %s slot=%#x  R=slot-8=%#x  target=%#x  next=%#x"
          % (sec, slot, slot - 8, target, (q >> 51) & 0x7FF))
print("modules tokenizer dans le lot :")
for sec, slot, q, target in in_text:
    if 0x1E41545B8 <= slot < 0x1E4154740:
        print("  slot=%#x R=%#x -> target=%#x" % (slot, slot - 8, target))

try:
    import capstone
except ImportError:
    print("capstone absent : pas de desassemblage du call site")
    raise SystemExit(0)
print()
print("== call site xCreate (sqlite3Fts3InitTokenizer) ==")
md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
md.detail = False
code = read_va(0x19E8CCD00, 0x40)
for ins in md.disasm(code, 0x19E8CCD00):
    mark = "   <-- blraaz" if ins.mnemonic.startswith("blraaz") else ""
    print("  %#x: %-8s %s%s" % (ins.address, ins.mnemonic, ins.op_str, mark))
