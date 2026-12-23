#!/usr/bin/env python3
"""Minimal arm64e disassembly / xref toolkit for the iOS 27.3 libsqlite3.dylib.

Target: /tmp/ios-sqlite/out/libsqlite3.dylib (sha256 9e269802...), extracted from
the 27.3 (24C69) IPSW with `ipsw dyld extract <URL> /usr/lib/libsqlite3.dylib --arch arm64e`.
Run with the venv that has capstone + lief: /tmp/ios-sqlite-venv/bin/python.

Commands:
  funcs                       list function starts (count, first/last)
  str <substring>             find cstring VA(s)
  xrefs <va|str:substring>    find adrp/add|ldr references to a VA
  dis <hexaddr> [ninsn]       disassemble at address (default 80 instructions)
  fundis <hexaddr|va>         disassemble the whole function containing the address
  callers <hexaddr>           list direct `bl` callers of a function VA
  info                        header summary
"""
import os
import re
import sys
import bisect
import struct

import lief
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM, CS_OPT_SKIPDATA

DYLIB = os.environ.get("LIBSQLITE", "/tmp/ios-sqlite/out/libsqlite3.dylib")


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
    def __init__(self, path=DYLIB):
        self.path = path
        self.data = open(path, "rb").read()
        self.macho = lief.MachO.parse(path)[0]
        self.sections = []
        for s in self.macho.sections:
            if s.size == 0:
                continue
            self.sections.append((s.virtual_address, s.virtual_address + s.size, s.offset, s.segment_name, s.name))
        self.sections.sort()
        self.text = [s for s in self.macho.sections if s.name == "__text" and s.segment_name == "__TEXT"][0]
        self.text_va = self.text.virtual_address
        self.text_size = self.text.size
        self.text_off = self.text.offset
        self.exports = {}
        for f in self.macho.exported_functions:
            self.exports[f.address] = f.name
        # segments for string/reference mapping
        self.strings = {}
        self._find_strings()
        self.starts = self._decode_function_starts()

    # ---- address helpers -------------------------------------------------
    def va_to_off(self, va):
        for start, end, off, seg, name in self.sections:
            if start <= va < end:
                return off + (va - start)
        return None

    def off_to_va(self, off):
        for start, end, soff, seg, name in self.sections:
            if soff <= off < soff + (end - start):
                return start + (off - soff)
        return None

    def read(self, va, n):
        off = self.va_to_off(va)
        if off is None:
            return b""
        return self.data[off:off + n]

    def _find_strings(self):
        # index printable NUL-terminated runs from sections with C strings
        for s in self.macho.sections:
            if s.name not in ("__cstring", "__oslogstring"):
                continue
            raw = self.data[s.offset:s.offset + s.size]
            base = s.virtual_address
            for m in re.finditer(rb"[ -~]{4,}\x00", raw):
                self.strings[m.group(0)[:-1].decode("latin1")] = base + m.start()

    def find_strings(self, sub):
        return [(va, s) for s, va in self.strings.items() if sub in s]

    def _decode_function_starts(self):
        cmd = None
        for c in self.macho.commands:
            if type(c).__name__ == "FunctionStarts":
                cmd = c
        if cmd is None:
            return []
        seg_vmaddr = 0x19e790000  # __TEXT vmaddr (verified from macho info)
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

    def cs(self):
        md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
        md.skipdata = True
        return md

    # ---- instruction stream ----------------------------------------------
    def dis_stream(self, start_va, end_va):
        """Return list of (va, mnemonic, op_str)."""
        data = self.read(start_va, end_va - start_va)
        md = self.cs()
        out = []
        for ins in md.disasm(data, start_va):
            out.append((ins.address, ins.mnemonic, ins.op_str))
        return out

    def dis_func(self, va):
        st = self.func_start(va)
        if st is None:
            return []
        return self.dis_stream(st, self.func_end(va))

    def annotate(self, insns):
        """Yield (va, text, ref) where ref is a resolved target if any."""
        page = {}
        for va, mn, op in insns:
            ref = None
            if mn == "adrp":
                m = re.match(r"(x\d+), #(0x[0-9a-f]+)$", op)
                if m:
                    page[m.group(1)] = int(m.group(2), 16)
                yield va, ("%s %s" % (mn, op)), None
                continue
            if mn in ("add", "ldr") and "[" not in op or (mn == "add" and "[" not in op and "," in op):
                # add xD, xN, #imm
                m = re.match(r"(x\d+), (x\d+), #(0x[0-9a-f]+)$", op)
                if m and m.group(2) in page:
                    ref = page[m.group(2)] + int(m.group(3), 16)
            if mn == "ldr":
                m = re.match(r"(x\d+), \[(x\d+), #(0x[0-9a-f]+)\]$", op)
                if m and m.group(2) in page:
                    ref = page[m.group(2)] + int(m.group(3), 16)
            if mn in ("bl", "b"):
                m = re.match(r"#(0x[0-9a-f]+)$", op)
                if m:
                    ref = int(m.group(1), 16)
            if mn in ("adr",):
                m = re.match(r"(x\d+), #(0x[0-9a-f]+)$", op)
                if m:
                    ref = int(m.group(2), 16)
            yield va, ("%s %s" % (mn, op)), ref

    def refs_in_func(self, va):
        """Return list of (insn_va, target) for PC-relative refs in the function."""
        insns = self.dis_func(va)
        out = []
        for iva, txt, ref in self.annotate(insns):
            if ref is not None:
                out.append((iva, ref, txt))
        return out

    def xrefs(self, target, max_hits=50):
        hits = []
        for i, st in enumerate(self.starts):
            end = self.starts[i + 1] if i + 1 < len(self.starts) else self.text_va + self.text_size
            for iva, ref, txt in self.refs_in_func(st):
                if ref == target:
                    hits.append((st, iva, txt))
                    if len(hits) >= max_hits:
                        return hits
        return hits

    def callers(self, target, max_hits=100):
        hits = []
        for i, st in enumerate(self.starts):
            end = self.starts[i + 1] if i + 1 < len(self.starts) else self.text_va + self.text_size
            for va, mn, op in self.dis_stream(st, end):
                if mn == "bl" and op == "#%#x" % target:
                    hits.append((st, va))
                    if len(hits) >= max_hits:
                        return hits
        return hits


def label(img, ref):
    if ref in img.exports:
        return "  ; %s" % img.exports[ref]
    for s, sva in img.strings.items():
        if sva == ref:
            return "  ; string %r" % s
    if ref in img.starts:
        return "  ; func 0x%x" % ref
    return ""


def main():
    img = Image()
    if len(sys.argv) < 2:
        print(__doc__)
        return
    cmd = sys.argv[1]
    if cmd == "info":
        print("path", img.path)
        print("size", len(img.data))
        print("__text va=%#x size=%#x off=%#x" % (img.text_va, img.text_size, img.text_off))
        print("functions (LC_FUNCTION_STARTS):", len(img.starts), "first", hex(img.starts[0]), "last", hex(img.starts[-1]))
        print("exports:", len(img.exports))
        for s in ["Sqlite_Heap", "hw.ncpu", "failed to allocate %u bytes", "fts5: corruption in table \"%s\""]:
            print("string %r ->" % s, [(hex(v), t) for v, t in img.find_strings(s)][:4])
    elif cmd == "funcs":
        for st in img.starts[:20]:
            print(hex(st), img.exports.get(st, ""))
        print("...", len(img.starts), "functions")
    elif cmd == "str":
        sub = sys.argv[2]
        for va, s in img.find_strings(sub):
            print(hex(va), repr(s))
    elif cmd == "xrefs":
        arg = sys.argv[2]
        if arg.startswith("str:"):
            sub = arg[4:]
            hits = img.find_strings(sub)
            if not hits:
                print("string not found:", sub)
                return
            for va, s in hits[:3]:
                print("== string %r at %#x" % (s, va))
                for st, iva, txt in img.xrefs(va):
                    print("  func %#x  at %#x: %s%s" % (st, iva, txt, "  ; " + img.exports[st] if st in img.exports else ""))
        else:
            target = int(arg, 16)
            for st, iva, txt in img.xrefs(target):
                print("  func %#x  at %#x: %s%s" % (st, iva, txt, "  ; " + img.exports[st] if st in img.exports else ""))
    elif cmd in ("dis", "fundis"):
        va = int(sys.argv[2], 16)
        if cmd == "fundis":
            st = img.func_start(va)
            print("; function %#x..%#x%s" % (st, img.func_end(va), " " + img.exports[st] if st in img.exports else ""))
            insns = img.dis_func(va)
        else:
            n = int(sys.argv[3]) if len(sys.argv) > 3 else 80
            insns = img.dis_stream(va, va + n * 4)
        for iva, txt, ref in img.annotate(insns):
            print("%#x: %-42s%s" % (iva, txt, label(img, ref) if ref is not None else ""))
    elif cmd == "callers":
        target = int(sys.argv[2], 16)
        for st, iva in img.callers(target):
            print("caller func %#x at %#x%s" % (st, iva, "  " + img.exports[st] if st in img.exports else ""))
    else:
        print(__doc__)


if __name__ == "__main__":
    main()
