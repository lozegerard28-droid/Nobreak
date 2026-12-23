#!/usr/bin/env python3
"""XZone size classes of libsystem_malloc 886.60.6 (iOS 27.3, 24C69), read from the binary.

Reproduces `_xzm_good_size` (0x1805495ec) of /usr/lib/system/libsystem_malloc.dylib:
  * request <= 0x8000 (32768): lookup in __xzm_bin_sizes_step2 (0x18058c0d0, 40 u64 entries)
  * request >  0x8000: round up to a multiple of 0x4000 (16 KiB page)

Usage: xzm_sizes.py [/path/to/libsystem_malloc.dylib]
Needs lief (the venv /tmp/ios-sqlite-venv has it).
"""
import hashlib
import os
import stat
import struct
import sys

try:
    import lief
except ImportError:
    sys.exit("lief is required (use /tmp/ios-sqlite-venv/bin/python)")

BIN = sys.argv[1] if len(sys.argv) > 1 else "/tmp/allocator-273/out/libsystem_malloc.dylib"
EXPECTED_SHA = "94db2418889c9f7f81bc31d0f9d7af590caf4ccf840d95c36392529a732c91fd"
BIN_TABLE_VA = 0x18058C0D0
NBINS = 40
EXPECTED_BINS = [
    0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80,
    0xA0, 0xC0, 0xE0, 0x100, 0x140, 0x180, 0x1C0, 0x200,
    0x280, 0x300, 0x380, 0x400, 0x500, 0x600, 0x700, 0x800,
    0xA00, 0xC00, 0xE00, 0x1000, 0x1400, 0x1800, 0x1C00, 0x2000,
    0x2800, 0x3000, 0x3800, 0x4000, 0x5000, 0x6000, 0x7000, 0x8000,
]

sha = hashlib.sha256(open(BIN, "rb").read()).hexdigest()
print(f"binary: {BIN}")
print(f"sha256: {sha}  ({'OK 27.3/24C69' if sha == EXPECTED_SHA else 'NOT the 27.3/24C69 build'})")

bin_obj = lief.MachO.parse(BIN).at(0)


def read(addr, n):
    for sec in bin_obj.sections:
        if sec.virtual_address <= addr < sec.virtual_address + sec.size:
            off = addr - sec.virtual_address
            return bytes(sec.content)[off:off + n]
    raise ValueError(f"unmapped address {addr:#x}")


raw = read(BIN_TABLE_VA, NBINS * 8)
bins = list(struct.unpack("<40Q", raw))
if bins != EXPECTED_BINS:
    sys.exit(f"unexpected bin table at {BIN_TABLE_VA:#x}: {[hex(x) for x in bins]}")
print(f"__xzm_bin_sizes_step2 @ {BIN_TABLE_VA:#x}: {NBINS} bins, 16..32768")
print("bins:", " ".join(hex(x) for x in bins))


def xzm_good_size(size):
    """Mirror of _xzm_good_size(zone, size) at 0x1805495ec (step=2 on iOS)."""
    if size > 0x8000:
        if (size & 0x3FFF) == 0:
            return size
        return (size & ~0x3FFF) + 0x4000
    if size == 0:
        return bins[0]  # binary quirk: size 0 -> bins[0] (0x10)
    if size <= 0x80:
        idx = (size >> 4) - (1 if (size & 0xF) == 0 else 0)
    else:
        e = (size - 1).bit_length() - 1          # floor(log2(size-1))
        idx = -20 + 4 * e + (((size - 1) >> (e - 2)) & 3)
    return bins[idx]


# Self-check the reimplementation against "smallest bin >= size" over the small range.
for s in range(1, 0x8001):
    ref = next(b for b in bins if b >= s)
    if xzm_good_size(s) != ref:
        sys.exit(f"good_size mismatch at {s}: {xzm_good_size(s):#x} vs {ref:#x}")


def describe(req):
    blk = xzm_good_size(req)
    if blk <= 4096:
        kind, chunk, cap = "tiny", 16384, 16384 // blk
    elif blk <= 32768:
        kind, chunk, cap = "small", 65536, 65536 // blk
    else:
        kind, chunk, cap = "large", "4 MiB segment", None
    return blk, kind, chunk, cap


print()
print("FTS5 `out` buffer sizes (request = nSpace, no SQLite header):")
print("  nSpace   block    class   chunk               cap.   slack   next bytes are at")
for req in (64, 128, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65536, 131072):
    blk, kind, chunk, cap = describe(req)
    slack = blk - req
    if kind == "large":
        nxt = f"+{req} -> next 16 KiB slice in the segment"
        cap_s = "-"
    else:
        nxt = f"+{blk} -> next block of the same {chunk // 1024} KiB chunk"
        cap_s = str(cap)
    print(f"  {req:7d}  {blk:6d}   {kind:5s}   {str(chunk):18s}  {cap_s:>4s}   {slack:5d}   {nxt}")
