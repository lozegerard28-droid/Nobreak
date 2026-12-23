#!/usr/bin/env python3
"""Toolkit for BackupAgent2 (iOS 27.3 / 24C69, arm64e, local-backup agent).

Inputs:
  - BackupAgent2: /workspace/chats/1649b7e087be247c5252312a/lab/plists/24C69__iPhone14,2/usr/libexec/BackupAgent2
  - fixup map : /tmp/ios-sqlite/fixups_backupagent2.txt
      produced by: ipsw macho info <BackupAgent2> --fixups > fixups_backupagent2.txt
    (used only to resolve ObjC selref rebases to selector strings)

Run with /tmp/ios-sqlite-venv/bin/python (lief + capstone).

Commands:
  methods [substr]        list ObjC methods (IMP, selector) parsed from __objc_methlist
  stubs                   list a few resolved __auth_stubs / __objc_stubs
  dis <hexaddr> [n]       disassemble n instructions with annotations
  fun <hexaddr>           disassemble the function containing addr
  callers <hexaddr>       direct bl callers of a function/stub address
"""
import os
import re
import sys
import bisect
import struct

import lief
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from capstone.arm64 import ARM64_OP_REG, ARM64_OP_IMM, ARM64_OP_MEM

BIN = os.environ.get(
    "BACKUPAGENT2",
    "/workspace/chats/1649b7e087be247c5252312a/lab/plists/24C69__iPhone14,2/usr/libexec/BackupAgent2",
)
FIXUPS = os.environ.get("BA2_FIXUPS", "/tmp/ios-sqlite/fixups_backupagent2.txt")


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


class BA:
    def __init__(self, path=BIN, fixups=FIXUPS):
        self.path = path
        self.data = open(path, "rb").read()
        self.macho = lief.MachO.parse(path)[0]
        self.sections = []
        for s in self.macho.sections:
            if s.size:
                self.sections.append((s.virtual_address, s.virtual_address + s.size, s.offset, s.segment_name, s.name))
        self.sections.sort()
        self.sec = {}
        for s in self.macho.sections:
            if s.size:
                self.sec[(s.segment_name, s.name)] = s
        self.text = self.sec[("__TEXT", "__text")]
        self.text_va = self.text.virtual_address
        self.text_size = self.text.size
        # __TEXT segment vmaddr
        self.text_seg_vmaddr = None
        for seg in self.macho.segments:
            if seg.name == "__TEXT":
                self.text_seg_vmaddr = seg.virtual_address
        # fixup (rebase) map: addr -> target VA
        self.fix = {}
        if fixups and os.path.isfile(fixups):
            for line in open(fixups):
                m = re.match(r"^(0x[0-9a-f]+):.*target: (0x[0-9a-f]+)", line)
                if m:
                    self.fix[int(m.group(1), 16)] = int(m.group(2), 16)
        # bindings: GOT slot addr -> symbol name
        self.binds = {}
        for x in self.macho.bindings:
            n = x.symbol.name if hasattr(x.symbol, "name") else str(x.symbol)
            self.binds[x.address] = n
        # C strings cache
        self._strs = {}
        self.functions = self._decode_function_starts()
        self.methods = self._parse_methods()
        self.imp2sel = {}
        for sel, imp, entry in self.methods:
            self.imp2sel.setdefault(imp, set()).add(sel)
        self.auth_stubs = self._parse_auth_stubs()
        self.objc_stubs = self._parse_objc_stubs()

    # ------------------------------------------------------------------
    def va_to_off(self, va):
        for start, end, off, seg, name in self.sections:
            if start <= va < end:
                return off + (va - start)
        return None

    def read(self, va, n):
        off = self.va_to_off(va)
        return self.data[off:off + n] if off is not None else b""

    def cstr(self, va):
        if va in self._strs:
            return self._strs[va]
        off = self.va_to_off(va)
        if off is None:
            return None
        e = self.data.find(b"\0", off)
        try:
            s = self.data[off:e].decode("utf-8", "replace")
        except Exception:
            s = None
        self._strs[va] = s
        return s

    def _decode_function_starts(self):
        cmd = None
        for c in self.macho.commands:
            if type(c).__name__ == "FunctionStarts":
                cmd = c
        if cmd is None:
            return []
        d = self.data[cmd.data_offset:cmd.data_offset + cmd.data_size]
        pos, cur, out = 0, self.text_seg_vmaddr, []
        while pos < len(d):
            delta, pos = uleb(d, pos)
            if delta == 0:
                break
            cur += delta
            out.append(cur)
        return out

    def func_start(self, va):
        i = bisect.bisect_right(self.functions, va) - 1
        return self.functions[i] if i >= 0 else None

    def func_end(self, va):
        i = bisect.bisect_right(self.functions, va)
        if i >= len(self.functions):
            return self.text_va + self.text_size
        return self.functions[i]

    # ------------------------------------------------------------------
    def _parse_methods(self):
        """Return list (selector, imp, entry_va) from relative method lists."""
        out = []
        if ("__TEXT", "__objc_methlist") not in self.sec:
            return out
        ml = self.sec[("__TEXT", "__objc_methlist")]
        # selref -> selector string
        selstr = {}
        sr = self.sec.get(("__DATA", "__objc_selrefs"))
        if sr is not None:
            for a in range(sr.virtual_address, sr.virtual_address + sr.size, 8):
                t = self.fix.get(a)
                if t:
                    s = self.cstr(t)
                    if s:
                        selstr[a] = s
        for off in range(ml.offset, ml.offset + ml.size - 11, 4):
            va = ml.virtual_address + (off - ml.offset)
            n = struct.unpack_from("<i", self.data, off)[0]
            if abs(n) > 0x100000:
                continue
            nva = va + n
            sel = selstr.get(nva)
            if sel is None and abs(nva - self.text_va) < self.text_size:
                sel = self.cstr(nva)
            if not sel or not re.match(r"^[A-Za-z_][A-Za-z0-9_:]*$", sel):
                continue
            i = struct.unpack_from("<i", self.data, off + 8)[0]
            imp = va + 8 + i
            if self.text_va <= imp < self.text_va + self.text_size:
                out.append((sel, imp, va))
        return out

    def _parse_auth_stubs(self):
        """stub_va -> (got_va, symbol)."""
        res = {}
        s = self.sec.get(("__TEXT", "__auth_stubs"))
        if s is None:
            return res
        md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
        raw = self.data[s.offset:s.offset + s.size]
        for ins in md.disasm(raw, s.virtual_address):
            pass
        # simple pattern scan: each stub is 16 bytes: adrp x17; add x17; ldr x16,[x17]; braa
        for off in range(0, s.size, 16):
            va = s.virtual_address + off
            ins = list(md.disasm(raw[off:off + 16], va))
            if len(ins) < 4:
                continue
            if ins[0].mnemonic != "adrp" or ins[1].mnemonic != "add" or ins[2].mnemonic != "ldr":
                continue
            # parse adrp page and add imm
            m0 = re.match(r"x17, #(0x[0-9a-f]+)", ins[0].op_str)
            m1 = re.match(r"x17, x17, #(0x[0-9a-f]+)", ins[1].op_str)
            if not (m0 and m1):
                continue
            got = int(m0.group(1), 16) + int(m1.group(1), 16)
            res[va] = (got, self.binds.get(got))
        return res

    def _parse_objc_stubs(self):
        """stub_va -> (selref_va, selector). Stubs are 32 bytes (24 code + 8 brk)."""
        res = {}
        s = self.sec.get(("__TEXT", "__objc_stubs"))
        if s is None:
            return res
        md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
        raw = self.data[s.offset:s.offset + s.size]
        for off in range(0, s.size, 32):
            va = s.virtual_address + off
            ins = list(md.disasm(raw[off:off + 24], va))
            if len(ins) < 2:
                continue
            # adrp x1, page; ldr x1, [x1, #imm]
            if ins[0].mnemonic == "adrp" and ins[1].mnemonic == "ldr":
                m0 = re.match(r"x1, #(0x[0-9a-f]+)", ins[0].op_str)
                m1 = re.match(r"x1, \[x1, #(0x[0-9a-f]+)\]", ins[1].op_str)
                if m0 and m1:
                    selref = int(m0.group(1), 16) + int(m1.group(1), 16)
                    t = self.fix.get(selref)
                    res[va] = (selref, self.cstr(t) if t else None)
        return res

    # ------------------------------------------------------------------
    def cs(self):
        return Cs(CS_ARCH_ARM64, CS_MODE_ARM)

    def dis(self, start, end):
        md = self.cs()
        out = []
        for ins in md.disasm(self.read(start, end - start), start):
            out.append(ins)
        return out

    def dis_func(self, va):
        st = self.func_start(va)
        return self.dis(st, self.func_end(va))

    def label_target(self, va):
        if va in self.objc_stubs:
            return "objc:%s" % self.objc_stubs[va][1]
        if va in self.auth_stubs:
            return self.auth_stubs[va][1] or ("got@%#x" % self.auth_stubs[va][0])
        if va in self.imp2sel:
            return "IMP " + "/".join(sorted(self.imp2sel[va])[:2])
        return None

    def annotate(self, insns):
        md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
        page, gotreg = {}, {}
        for ins in insns:
            text = "%s %s" % (ins.mnemonic, ins.op_str)
            notes = []
            if ins.mnemonic == "adrp":
                m = re.match(r"(x\d+), #(0x[0-9a-f]+)", ins.op_str)
                if m:
                    page[m.group(1)] = int(m.group(2), 16)
            elif ins.mnemonic == "add":
                m = re.match(r"(x\d+), (x\d+), #(0x[0-9a-f]+)", ins.op_str)
                if m and m.group(2) in page:
                    val = page[m.group(2)] + int(m.group(3), 16)
                    if val in self.binds:
                        gotreg[m.group(1)] = val
                    if val in self.objc_stubs:
                        notes.append(self.objc_stubs[val][1] or "")
                    elif val in self.binds:
                        notes.append("&" + self.binds[val])
                    elif (s := self.cstr(val)):
                        notes.append("str %r" % s[:60])
            elif ins.mnemonic == "ldr":
                m = re.match(r"(x\d+), \[(x\d+)(?:, #(0x[0-9a-f]+))?\]", ins.op_str)
                if m and m.group(2) in page:
                    addr = page[m.group(2)] + (int(m.group(3), 16) if m.group(3) else 0)
                    if addr in self.fix:
                        tgt = self.fix[addr]
                        s = self.cstr(tgt)
                        if s:
                            notes.append("sel %r" % s)
                        else:
                            notes.append("ptr %#x" % tgt)
                    elif addr in self.binds:
                        gotreg[m.group(1)] = addr
                        notes.append("&" + self.binds[addr])
            elif ins.mnemonic == "blraaz":
                reg = ins.op_str.strip()
                if reg in gotreg:
                    notes.append(self.binds.get(gotreg[reg], ""))
            elif ins.mnemonic in ("bl", "b"):
                m = re.match(r"#(0x[0-9a-f]+)", ins.op_str)
                if m:
                    t = int(m.group(1), 16)
                    lab = self.label_target(t)
                    if lab:
                        notes.append(lab)
            yield ins.address, text, notes

    def print_dis(self, insns, out=sys.stdout):
        for va, text, notes in self.annotate(insns):
            line = "%#x: %-44s" % (va, text)
            if notes:
                line += "  ; " + " | ".join(n for n in notes if n)
            print(line, file=out)


def main():
    a = BA()
    if len(sys.argv) < 2:
        print(__doc__)
        return
    cmd = sys.argv[1]
    if cmd == "methods":
        sub = sys.argv[2] if len(sys.argv) > 2 else ""
        for sel, imp, entry in sorted(a.methods, key=lambda x: x[1]):
            if sub in sel:
                print("%#x  %s" % (imp, sel))
    elif cmd == "stubs":
        for va in list(a.auth_stubs)[:10]:
            print(hex(va), a.auth_stubs[va])
        for va in list(a.objc_stubs)[:10]:
            print(hex(va), a.objc_stubs[va])
    elif cmd == "fun":
        va = int(sys.argv[2], 16)
        st = a.func_start(va)
        print("; function %#x..%#x  methods: %s" % (st, a.func_end(va), a.imp2sel.get(st, "")))
        a.print_dis(a.dis_func(va))
    elif cmd == "dis":
        va = int(sys.argv[2], 16)
        n = int(sys.argv[3]) if len(sys.argv) > 3 else 60
        a.print_dis(a.dis(va, va + 4 * n))
    elif cmd == "callers":
        target = int(sys.argv[2], 16)
        for st in a.functions:
            for ins in a.dis(st, a.func_end(st)):
                if ins.mnemonic == "bl" and ins.op_str == "#%#x" % target:
                    print("caller %#x (%s) at %#x" % (st, a.imp2sel.get(st, ""), ins.address))
    else:
        print(__doc__)


if __name__ == "__main__":
    main()
