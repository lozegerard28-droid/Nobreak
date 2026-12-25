#!/usr/bin/env python3
"""post-root-273 : sonde statique « rootless » dans le kernelcache 27.3 (24C69, iPhone14,2).

Lit Nobreak/../lab/13pro/27.3-24C69/kernelcache.bin (non versionné) et imprime :
  1. les chaînes rootless / storage du kext sandbox (com.apple.security.sandbox) ;
  2. le désassemblage annoté de la fonction AMFI qui lit les entitles *install* ;
  3. le désassemblage annoté du contrôle xattr `com.apple.rootless` (sandbox rootless.c) ;
  4. les listes des classes de stockage (entitlements legacy et rootless).
Aucune exécution appareil. Outil : capstone 5.x (venv /tmp/nb-ios-venv/bin/python).
Usage : /tmp/nb-ios-venv/bin/python tools/probe_rootless_kernel.py > sources/probe_rootless_kernel.out
"""
import bisect
import os
import re
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
NOBREAK = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
CHAT = os.path.abspath(os.path.join(NOBREAK, ".."))
sys.path.insert(0, os.path.join(NOBREAK, "agents", "kernel-274-diff"))
import parse_fileset as pf  # noqa: E402
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM  # noqa: E402

BIN = os.path.join(CHAT, "lab", "13pro", "27.3-24C69", "kernelcache.bin")
data = open(BIN, "rb").read()
top = pf.parse_macho(data, 0)
ent = {n: (va, fo) for n, va, fo in top["entries"]}


def sections(entry):
    va, fo = ent[entry]
    info = pf.parse_macho(data, fo)
    out = []
    for s in info["segs"]:
        for (sn, a, sz, off) in s["sects"]:
            if sz:
                out.append((s["name"], sn, a, sz, off, s["initprot"]))
    return info, out


def find_sec(secs, va):
    for (g, sn, a, sz, off, prot) in secs:
        if a <= va < a + sz:
            return g, sn, a, sz, off
    return None


def cstr_at(secs, va):
    r = find_sec(secs, va)
    if not r:
        return None
    g, sn, a, sz, off = r
    o = off + (va - a)
    e = data.find(b"\0", o, o + 300)
    raw = data[o:e]
    try:
        s = raw.decode("ascii")
    except UnicodeDecodeError:
        return None
    return s if all(32 <= ord(c) < 127 or c in "\n\t" for c in s) else None


def disasm_annotated(entry, start, end):
    info, secs = sections(entry)
    r = find_sec(secs, start)
    if not r:
        print("  (adresse hors section)")
        return
    g, sn, a, sz, off = r
    o = off + (start - a)
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    pages = {}
    for ins in md.disasm(data[o:o + (end - start)], start):
        extra = ""
        if ins.mnemonic == "adrp":
            try:
                rr, imm = ins.op_str.split(", ")
                pages[rr] = int(imm.lstrip("#"), 16)
            except Exception:
                pass
        elif ins.mnemonic == "add":
            parts = ins.op_str.split(", ")
            if len(parts) == 3 and parts[1] in pages and parts[2].startswith("#"):
                t = pages[parts[1]] + int(parts[2][1:], 16)
                s = cstr_at(secs, t)
                if s:
                    extra = '  ; "' + s + '"'
        print(f"  {ins.address:#x}: {ins.mnemonic} {ins.op_str}{extra}")


print("== 1. AMFI (com.apple.driver.AppleMobileFileIntegrity) : entitles *install* ==")
_, amfi_secs = sections("com.apple.driver.AppleMobileFileIntegrity")
for va in [0xfffffff0076458d1, 0xfffffff0076458f4, 0xfffffff00764590f,
           0xfffffff00764593c, 0xfffffff007645961, 0xfffffff0076459a1,
           0xfffffff0076459d9, 0xfffffff007645a09]:
    print(f"  {va:#x} -> {cstr_at(amfi_secs, va)!r}")
print("  -- fonction (0xfffffff008efdef0..0xfffffff008efe040) --")
disasm_annotated("com.apple.driver.AppleMobileFileIntegrity",
                 0xfffffff008efdef0, 0xfffffff008efe040)

print("\n== 2. Sandbox : controle xattr com.apple.rootless (rootless.c) ==")
_, sbx_secs = sections("com.apple.security.sandbox")
for m in re.finditer(rb"com\.apple\.rootless[^\0]*|forbidden-rootless-xattr|rootless\.c|"
                     rb"failed to derive storage class|path not configured as static storage class|"
                     rb"POSIX permissions prevent removal of xattr|failed to remove xattr", data):
    s = m.group().decode("latin1")
    r = find_sec(sbx_secs, 0)
    print(f"  off {m.start():#x}  {s}")
print("  -- fonction 0xfffffff009ff82d8..0xfffffff009ff836c --")
disasm_annotated("com.apple.security.sandbox",
                 0xfffffff009ff82d8, 0xfffffff009ff836c)
print("  -- fonction 0xfffffff009ff8520..0xfffffff009ff8560 (lecture xattr) --")
disasm_annotated("com.apple.security.sandbox",
                 0xfffffff009ff8520, 0xfffffff009ff8560)
print("  -- os_log :", cstr_at(sbx_secs, 0xfffffff007954be2))

print("\n== 3. Classes de stockage (noms dans le kernelcache) ==")
legacy = sorted(set(m.group().decode() for m in
                    re.finditer(rb"com\.apple\.private\.security\.storage\.[A-Za-z0-9_.\-]+", data)))
rootless = sorted(set(m.group().decode() for m in
                      re.finditer(rb"com\.apple\.rootless\.storage\.[A-Za-z0-9_.\-]+", data)))
print(f"legacy ({len(legacy)}):")
for x in legacy:
    print("  " + x)
print(f"rootless ({len(rootless)}):")
for x in rootless:
    print("  " + x)
print("\nMobileBackup présent en legacy :", any(x.endswith("storage.MobileBackup") for x in legacy),
      "| en rootless :", any(x.endswith("storage.MobileBackup") for x in rootless))
for extra in ["com.apple.rootless.volume.Preboot"]:
    print(extra, "dans le kernelcache :", extra.encode() in data)
