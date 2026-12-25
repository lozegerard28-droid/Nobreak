#!/usr/bin/env python3
"""scan_libs.py - scan Apple 27.3 dsc dylibs for NON-authenticated indirect-call
surfaces (plain `blr`/`br`) and raw (non-PAC) code pointers in WRITABLE sections.

Usage: python scan_libs.py <dylib> [<dylib> ...]  > out/scan_libs.txt

For each dylib (arm64e, extracted with `ipsw dyld extract`):
  * sections (segment/name, perms, sizes)
  * instruction histogram over executable sections: blraaz / blraa / blr / br / ret ...  (capstone)
  * plain `blr` sites (non-authenticated indirect calls) with enclosing function/symbol
  * writable sections (__DATA, __DATA_DIRTY, __AUTH, __BSS, __OBJC_DATA, ...) holding
    8-byte words that look like RAW code pointers (inside __TEXT) or PAC'd code pointers,
    with target symbol when resolvable.
"""
import os
import struct
import sys

import lief
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

import json


def symtab(macho):
    """exported + local symbols: list of (addr, name)."""
    out = []
    try:
        for s in macho.symbols:
            if s.value:
                out.append((s.value, s.name))
    except Exception:
        pass
    try:
        for f in macho.exported_functions:
            out.append((f.address, f.name))
    except Exception:
        pass
    out.sort()
    return out


def nearest(syms, addr):
    lo, hi = 0, len(syms)
    while lo < hi:
        mid = (lo + hi) // 2
        if syms[mid][0] <= addr:
            lo = mid + 1
        else:
            hi = mid
    if lo == 0:
        return None
    a, n = syms[lo - 1]
    return n if a <= addr else None


RAW_RANGES = (
    (0x0000000000000000, 0x0001000000000000),   # low canonical address, no PAC
)


def is_raw_code_ptr(v, text_lo, text_hi):
    return text_lo <= v < text_hi


def is_pac_like(v):
    top = v >> 48
    return top not in (0x0000, 0x0001) and (v & 0xffffffff) != 0


def main():
    for path in sys.argv[1:]:
        name = os.path.basename(path)
        print("=" * 90)
        print("LIB:", name, os.path.getsize(path))
        try:
            macho = lief.MachO.parse(path).at(0)
        except Exception as e:
            print("  parse error:", e)
            continue
        print("  UUID:", macho.uuid if hasattr(macho, "uuid") else "?")
        syms = symtab(macho)
        print("  symbols:", len(syms))

        # ---- sections
        execs = []
        writables = []
        for seg in macho.segments:
            for sec in seg.sections:
                sname = sec.name
                flags = int(sec.flags) if sec.flags is not None else 0
                perm = ""
                try:
                    perm = str(sec.segment.permissions) if hasattr(sec, "segment") else ""
                except Exception:
                    pass
                va = sec.virtual_address
                size = sec.size
                typ = int(sec.type) if sec.type is not None else 0
                # S_ATTR_PURE_INSTRUCTIONS 0x80000000, S_ATTR_SOME_INSTRUCTIONS 0x400
                is_exec = bool(flags & 0x80000000) or seg.name == "__TEXT" and sname == "__text"
                print("  sec %-16s %-18s va=%#x size=%#x off=%#x flags=%#x type=%#x perm=%s"
                      % (seg.name, sname, va, size, sec.offset, flags, typ, perm))
                if is_exec and size:
                    execs.append((seg.name, sname, va, sec))
                # writable data (not __TEXT)
                if seg.name != "__TEXT" and seg.name != "__TEXT_EXEC" and size:
                    if seg.name in ("__DATA", "__DATA_DIRTY", "__AUTH", "__DATA_CONST",
                                    "__AUTH_CONST", "__OBJC_DATA", "__OBJC_CONST"):
                        writables.append((seg.name, sname, va, size, sec))

        # ---- instruction histogram
        md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
        md.detail = False
        hist = {}
        blr_sites = []
        br_sites = []
        text_lo, text_hi = None, None
        for segname, sname, va, sec in execs:
            if sname == "__text":
                text_lo, text_hi = va, va + sec.size
        for segname, sname, va, sec in execs:
            if sname != "__text":
                continue
            code = bytes(sec.content) if sec.content else b""
            if not code:
                continue
            for ins in md.disasm(code, va):
                m = ins.mnemonic
                if m in ("blraaz", "blraa", "blrab", "blrabz", "braaz", "braa", "brab",
                         "brabz", "blr", "br", "bl", "b", "ret", "retab", "svc", "autia",
                         "autiaz", "autib", "autibz", "paciza", "pacibsp"):
                    hist[m] = hist.get(m, 0) + 1
                if m == "blr":
                    blr_sites.append((ins.address, ins.op_str, nearest(syms, ins.address)))
                if m == "br":
                    br_sites.append((ins.address, ins.op_str, nearest(syms, ins.address)))
        print("  hist:", " ".join("%s=%d" % kv for kv in sorted(hist.items())))
        print("  text range: %#x - %#x" % (text_lo or 0, text_hi or 0))
        print("  plain blr sites: %d" % len(blr_sites))
        for a, o, fn in blr_sites[:80]:
            print("    blr %#x %-8s in %s" % (a, o, fn))
        print("  plain br sites: %d" % len(br_sites))
        for a, o, fn in br_sites[:40]:
            print("    br  %#x %-8s in %s" % (a, o, fn))

        # ---- raw code pointers in data sections
        if text_lo is None:
            print("  no __text; skip pointer scan")
            continue
        for segname, sname, va, size, sec in writables:
            data = bytes(sec.content) if sec.content else b""
            n = len(data) // 8
            raw = []
            pac = 0
            for i in range(n):
                v = struct.unpack_from("<Q", data, i * 8)[0]
                if is_raw_code_ptr(v, text_lo, text_hi):
                    raw.append((va + i * 8, v, nearest(syms, v)))
                elif is_pac_like(v):
                    pac += 1
            print("  DATA %-14s %-22s size=%#-7x qwords=%-6d raw_code_ptrs=%-4d pac_like=%d"
                  % (segname, sname, size, n, len(raw), pac))
            for off, v, fn in raw[:40]:
                print("      raw @%#x -> %#x %s" % (off, v, fn))
        print()


if __name__ == "__main__":
    main()
