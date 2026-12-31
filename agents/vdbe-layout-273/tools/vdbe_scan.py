#!/usr/bin/env python3
"""Scan Apple libsqlite3 27.3 (arm64e) for VDBE layout evidence.

Helper library: loads the dylib, linear-disassembles __TEXT, indexes
instructions, function starts (pacibsp), BL callers, and provides small
pattern searches.  Used by check_layout.py.
"""
import os
import re
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, os.path.join(REPO, "agents", "ios-sqlite", "tools"))
import disasm_libsqlite as D  # noqa: E402
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM, CS_OPT_SKIPDATA  # noqa: E402

DYLIB = os.environ.get("LIBSQLITE", "/tmp/nb/ios/libsqlite3.dylib")


class Scan:
    def __init__(self, path=DYLIB):
        self.img = D.Image(path)
        self.text_va = self.img.text_va
        self.text_size = self.img.text_size
        self.text = self.img.read(self.text_va, self.text_size)
        md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
        md.skipdata = True
        self.insns = {}          # va -> (mnemonic, op_str, size)
        for i in md.disasm(self.text, self.text_va):
            self.insns[i.address] = (i.mnemonic, i.op_str, i.size)
        self.addrs = sorted(self.insns)
        self.starts = []
        for a in self.addrs:
            m, o, _ = self.insns[a]
            if m == "pacibsp":
                self.starts.append(a)
        # branch-target xrefs
        self.bl_callers = {}
        self.bl_targets = {}
        for a in self.addrs:
            m, o, _ = self.insns[a]
            if m in ("bl", "b") and o.startswith("#0x"):
                try:
                    t = int(o[1:], 16)
                except ValueError:
                    continue
                if m == "bl":
                    self.bl_callers.setdefault(t, []).append(a)
                    self.bl_targets.setdefault(a, []).append(t)

    def func_of(self, va):
        import bisect
        i = bisect.bisect_right(self.starts, va) - 1
        if i < 0:
            return None
        return self.starts[i]

    def dis(self, va, n=40):
        out = []
        cnt = 0
        cur = va
        while cnt < n and cur in self.insns:
            m, o, sz = self.insns[cur]
            out.append((cur, m, o))
            cur += sz
            cnt += 1
        return out

    def func_insns(self, va):
        """All instructions from function start va to next function start."""
        import bisect
        i = bisect.bisect_right(self.starts, va)
        end = self.starts[i] if i < len(self.starts) else self.text_va + self.text_size
        return [(a, self.insns[a][0], self.insns[a][1]) for a in self.addrs if va <= a < end]

    def u64(self, va):
        b = self.img.read(va, 8)
        return struct.unpack("<Q", b)[0] if len(b) == 8 else None


if __name__ == "__main__":
    s = Scan()
    print("text", hex(s.text_va), hex(s.text_size), "insns", len(s.insns), "starts", len(s.starts))
