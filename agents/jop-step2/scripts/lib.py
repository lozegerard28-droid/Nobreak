#!/usr/bin/env python3
"""Minimal Mach-O helper for the iOS 27.3 libsqlite3.dylib (arm64e).

Used by the jop-step2 scripts (scan_dispatch.py, ...). Run with the venv that has
capstone + lief: /tmp/nb-ios-venv/bin/python.

Byte source: LIBSQLITE env or /tmp/nb-ios-sqlite/out/libsqlite3.dylib
(sha256 9e269802171110a4d554559400ee7df90cd1ad849618186e6a157e88b2d4123e).
"""
import os
import re
import bisect

import lief
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM, CS_OPT_SKIPDATA

DYLIB = os.environ.get("LIBSQLITE", "/tmp/nb-ios-sqlite/out/libsqlite3.dylib")
REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
CAND = os.path.join(REPO, "agents", "jop-tokenizer", "data", "candidates.tsv")


def uleb(data, pos):
    result = 0
    shift = 0
    while True:
        b = data[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, pos
        shift += 7


class Image:
    def __init__(self, path=None):
        self.path = path or DYLIB
        self.data = open(self.path, "rb").read()
        self.macho = lief.MachO.parse(self.path)[0]
        self.sections = []
        for s in self.macho.sections:
            if s.size == 0:
                continue
            self.sections.append((s.virtual_address, s.virtual_address + s.size,
                                  s.offset, s.segment_name, s.name))
        self.sections.sort()
        t = [s for s in self.macho.sections if s.name == "__text" and s.segment_name == "__TEXT"][0]
        self.text_va = t.virtual_address
        self.text_size = t.size
        self.exports = {f.address: f.name for f in self.macho.exported_functions}
        self.starts = self._decode_function_starts()

    def _decode_function_starts(self):
        cmd = None
        for c in self.macho.commands:
            if type(c).__name__ == "FunctionStarts":
                cmd = c
        if cmd is None:
            return []
        seg_vmaddr = 0x19e790000
        data = self.data[cmd.data_offset:cmd.data_offset + cmd.data_size]
        pos = 0
        cur = seg_vmaddr
        out = []
        while pos < len(data):
            delta, pos = uleb(data, pos)
            if delta == 0:
                break
            cur += delta
            out.append(cur)
        return out

    def va_to_off(self, va):
        for start, end, off, seg, name in self.sections:
            if start <= va < end:
                return off + (va - start)
        return None

    def read(self, va, n):
        off = self.va_to_off(va)
        if off is None:
            return b""
        return self.data[off:off + n]

    def section_of(self, va):
        for start, end, off, seg, name in self.sections:
            if start <= va < end:
                return "%s.%s" % (seg, name)
        return None

    def u64(self, va):
        b = self.read(va, 8)
        return int.from_bytes(b, "little") if len(b) == 8 else None

    def u32(self, va):
        b = self.read(va, 4)
        return int.from_bytes(b, "little") if len(b) == 4 else None

    def func_start(self, va):
        i = bisect.bisect_right(self.starts, va) - 1
        if i < 0:
            return None
        return self.starts[i]

    def func_end(self, va):
        i = bisect.bisect_right(self.starts, va)
        if i >= len(self.starts):
            return self.text_va + self.text_size
        return self.starts[i]

    def dis_stream(self, start_va, end_va):
        data = self.read(start_va, end_va - start_va)
        md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
        md.skipdata = True
        return [(ins.address, ins.mnemonic, ins.op_str) for ins in md.disasm(data, start_va)]

    def dis_func(self, va):
        st = self.func_start(va)
        if st is None:
            return []
        return self.dis_stream(st, self.func_end(va))


def load_candidates():
    """candidates.tsv: slot, R, section, target, func_start, func_end, func_size, occurrences."""
    rows = []
    with open(CAND) as f:
        head = f.readline().rstrip("\n").split("\t")
        for line in f:
            p = line.rstrip("\n").split("\t")
            if len(p) < len(head):
                continue
            d = dict(zip(head, p))
            for k in ("slot", "target"):
                d[k] = int(d[k], 16)
            for k in ("func_start", "func_end"):
                d[k] = int(d[k], 16) if d[k] not in ("-", "") else 0
            rows.append(d)
    return rows


def universe_targets():
    """Unique (target, func_start, func_end) of the 882 copyable signed slots."""
    seen = {}
    for r in load_candidates():
        seen.setdefault(r["target"], (r["func_start"], r["func_end"]))
    return seen
