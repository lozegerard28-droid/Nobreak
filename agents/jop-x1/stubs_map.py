#!/usr/bin/env python3
"""jop-x1 — resolution des cibles hors-libsqlite3 des aSyscall (stubs libsystem)
et des pUserData signes des fonctions mathematiques (libsystem_m).
Prerequis : dylibs extraites du dsc 27.3 dans /tmp/jop-x1/dsc :
  /tmp/ios-sqlite/bin/ipsw dyld extract <IPSW 27.3> /usr/lib/system/libsystem_kernel.dylib --arch arm64e
  /tmp/ios-sqlite/bin/ipsw dyld extract <IPSW 27.3> /usr/lib/system/libsystem_c.dylib --arch arm64e
  /tmp/ios-sqlite/bin/ipsw dyld extract <IPSW 27.3> /usr/lib/system/libsystem_m.dylib --arch arm64e
"""
import os, sys, struct, glob
import lief
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

DSC = "/tmp/jop-x1/dsc"
D = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "ios-sqlite", "tools")
sys.path.insert(0, D)
os.environ.setdefault("LIBSQLITE", "/tmp/nb-ios-sqlite/out/libsqlite3.dylib")
import disasm_libsqlite as imgmod  # noqa: E402

img = imgmod.Image()
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)


def syms(path):
    m = lief.MachO.parse(path)[0]
    d = {}
    for kind in ("exported_functions", "functions", "symbols"):
        try:
            arr = getattr(m, kind)
        except Exception:
            continue
        for f in arr:
            try:
                if f.name and f.address:
                    d.setdefault(f.address, f.name)
            except Exception:
                pass
    return m, d


def resolve(target, libs):
    for path, (m, d) in libs.items():
        if m.imagebase <= target < m.imagebase + 0x10000000:
            ks = sorted(d)
            import bisect
            i = bisect.bisect_right(ks, target) - 1
            if i >= 0:
                near = ks[i]
                if d[near].startswith("_"):
                    return "%s %s %s+0x%x" % (os.path.basename(path), d[near], hex(near), target - near)
            return "%s (pas de symbole proche)" % os.path.basename(path)
    return "?"


def u64(va):
    return struct.unpack("<Q", img.read(va, 8))[0]


libs = {}
for p in glob.glob(os.path.join(DSC, "*.dylib")):
    libs[p] = syms(p)
# libsqlite3 comme cible "in-lib"
sqlite_m = lief.MachO.parse(os.environ["LIBSQLITE"])[0]

print("== aSyscall (__AUTH.__data, 24 entrees, stride 0x18) ==")
for i in range(24):
    e = 0x1ef3aaaa0 + i * 0x18
    z = u64(e) & 0xffffffff
    name = "?"
    try:
        sva = 0x180000000 + z if z > 0x1000000 and z < 0x20000000 else z
        raw = img.read(sva if sva else 0, 24)
        name = raw.split(b"\0")[0].decode("latin1", "replace")
    except Exception:
        pass
    pc = u64(e + 8)
    if pc == 0:
        print("  %-14s slot=0x%x  (pCurrent NULL)" % (name, e + 8))
        continue
    tgt = 0x180000000 + (pc & 0xffffffff)
    # hors dsc libsqlite3 : les cibles libsystem sont encodees avec un offset different
    low = pc & 0xffffffff
    cand = None
    for bump in (0x180000000, 0x280000000):
        t = bump + low
        for path, (m, d) in libs.items():
            if m.imagebase <= t < m.imagebase + 0x10000000:
                cand = t
    if cand is None:
        t = 0x180000000 + low
        if sqlite_m.imagebase <= t < sqlite_m.imagebase + 0x4000000:
            cand = t
    print("  %-14s slot=0x%x word=0x%x -> %s %s" % (name, e + 8, pc, hex(cand) if cand else "?",
          resolve(cand, libs) if cand else "in-libsqlite3 ou non resolu"))

print("\n== pUserData signes des maths (__DATA_DIRTY, entries FuncDef) ==")
rows = [l.split("\t") for l in open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "dsc-target", "out", "funcdefs.tsv")).read().splitlines()[1:]]
for r in rows:
    e = int(r[0], 16)
    w = u64(e + 8)
    if (w >> 63) & 1:
        low = w & 0xffffffff
        cand = None
        for bump in (0x180000000, 0x280000000):
            t = bump + low
            for path, (m, d) in libs.items():
                if m.imagebase <= t < m.imagebase + 0x10000000:
                    cand = t
        div = (w >> 32) & 0xffff
        print("  %-12s slot=0x%x div=%d key=%d -> %s" % (r[5], e + 8, div, (w >> 49) & 3,
              resolve(cand, libs) if cand else "?"))
