#!/usr/bin/env python3
"""lib.py - minimal arm64e Mach-O / disassembly helper for fdwrite-scan (wave 24).

Inputs (read-only):
  /tmp/nb-wave24/dsc/*     42 iOS 27.3 (24C69) dsc images extracted by ipsw dyld extract
  agents/universe2/out/auth_div0.tsv   signed-pointer universe (auth=1, key=IA, addrDiv=0)
Run with /tmp/nb-ios-venv/bin/python (capstone 5.0.7 + LIEF).
"""
import bisect
import os
import struct

import lief
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM, CS_OPT_SKIPDATA

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
DSC_DIR = os.environ.get("FDW_DSC", "/tmp/nb-wave24/dsc")
AUTH_TSV = os.path.join(REPO, "agents", "universe2", "out", "auth_div0.tsv")

GOT_NAMES = {"__got", "__auth_got", "__lazy_load_got", "__weak_auth_got", "__auth_ptr"}


def uleb(data, pos):
    r = 0
    s = 0
    while True:
        b = data[pos]
        pos += 1
        r |= (b & 0x7F) << s
        if not (b & 0x80):
            return r, pos
        s += 7


class Img:
    def __init__(self, path):
        self.path = path
        self.name = os.path.basename(path)
        self.raw = open(path, "rb").read()
        mo = lief.MachO.parse(path)
        m = mo.at(0) if hasattr(mo, "at") else mo
        self.sections = []  # (va_lo, va_hi, file_off, seg, name)
        self.got = {}       # slot va -> (seg.name, off_in_slot)
        self.text = None
        for s in m.sections:
            if s.size == 0:
                continue
            self.sections.append((s.virtual_address, s.virtual_address + s.size,
                                  s.offset, s.segment_name, s.name))
            if s.name in GOT_NAMES:
                self.got[s.virtual_address] = (s.name, s.size)
        self.sections.sort()
        for lo, hi, off, seg, name in self.sections:
            if name == "__text" and seg == "__TEXT":
                self.text = (lo, hi)
        # LC_FUNCTION_STARTS (same method as agents/step3-scan/scripts/lib3.py)
        self.starts = []
        try:
            raw = self.raw
            ncmds = struct.unpack_from("<I", raw, 16)[0]
            off = 32
            tseg = None
            fs = None
            for _ in range(ncmds):
                cmd, cmdsize = struct.unpack_from("<II", raw, off)
                if cmd == 0x19:
                    nm = raw[off + 8:off + 24].split(b"\0")[0]
                    if nm == b"__TEXT":
                        tseg = struct.unpack_from("<Q", raw, off + 24)[0]
                elif cmd == 0x26:
                    fs = struct.unpack_from("<II", raw, off + 8)
                off += cmdsize
            if tseg is not None and fs:
                data = raw[fs[0]:fs[0] + fs[1]]
                pos = 0
                cur = tseg
                while pos < len(data):
                    d, pos = uleb(data, pos)
                    if d == 0:
                        break
                    cur += d
                    self.starts.append(cur)
        except Exception:
            pass
        self.exports = {}
        try:
            for f in m.exported_functions:
                self.exports.setdefault(f.address, f.name)
        except Exception:
            pass
        self.syms = {}
        try:
            for sy in m.symbols:
                if sy.value and sy.name:
                    self.syms.setdefault(sy.value, sy.name)
        except Exception:
            pass
        del m, mo

    def va_to_off(self, va):
        i = bisect.bisect_right(self.sections, (va, 1 << 62, 0, "", "")) - 1
        while i >= 0:
            lo, hi, off, seg, name = self.sections[i]
            if lo <= va < hi:
                return off + (va - lo)
            i -= 1
        return None

    def read(self, va, n):
        off = self.va_to_off(va)
        if off is None:
            return b""
        return self.raw[off:off + n]

    def section_of(self, va):
        for lo, hi, off, seg, name in self.sections:
            if lo <= va < hi:
                return "%s.%s" % (seg, name)
        return None

    def func_start(self, va):
        i = bisect.bisect_right(self.starts, va) - 1
        return self.starts[i] if i >= 0 else None

    def func_end(self, va):
        i = bisect.bisect_right(self.starts, va)
        if i >= len(self.starts):
            return self.text[1] if self.text else None
        return self.starts[i]

    def sym_at(self, va):
        if va in self.exports:
            return self.exports[va]
        if va in self.syms:
            return self.syms[va]
        return None

    def is_got(self, va):
        return va in self.got


class World:
    """All extracted images + global exported-symbol map."""

    def __init__(self, dsc_dir=DSC_DIR):
        self.dsc_dir = dsc_dir
        self.files = {}
        for n in sorted(os.listdir(dsc_dir)):
            p = os.path.join(dsc_dir, n)
            if os.path.isfile(p):
                self.files[n] = p
        self._imgs = {}
        self.exp = {}   # va -> (image, symbol)
        self.got_world = []
        self.missing = []

    def img(self, name):
        if name not in self._imgs:
            p = self.files.get(name)
            if p is None:
                self.missing.append(name)
                self._imgs[name] = None
            else:
                self._imgs[name] = Img(p)
        return self._imgs[name]

    def preload(self):
        for n in self.files:
            im = self.img(n)
            if im is None:
                continue
            for va, nm in im.exports.items():
                self.exp.setdefault(va, (n, nm))
            for va, nm in im.syms.items():
                self.exp.setdefault(va, (n, nm))
            for slot, (sec, sz) in im.got.items():
                self.got_world.append((slot, slot + sz, n, sec))
        self.got_world.sort()
        return self

    def got_owner(self, slot):
        i = bisect.bisect_right(self.got_world, (slot, 1 << 62, "", "", "")) - 1
        if i >= 0:
            lo, hi, n, sec = self.got_world[i]
            if lo <= slot < hi:
                return (n, sec)
        return None

    def resolve(self, va):
        return self.exp.get(va)

    def text_owner(self, va):
        for n, im in self._imgs.items():
            if im and im.text and im.text[0] <= va < im.text[1]:
                return n
        return None


def md64():
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    md.skipdata = True
    return md


def disasm_range(im, start, end, cap=0x4000):
    end = min(end, start + cap)
    data = im.read(start, end - start)
    return [(i.address, i.mnemonic, i.op_str) for i in md64().disasm(data, start)]
