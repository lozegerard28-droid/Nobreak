#!/usr/bin/env python3
"""Helpers for sql-surface-static: libsqlite3.dylib iOS 27.3 (dsc image, base 0x19e790000).
Pointer encoding in dsc images: chained fixup arm64e rebase/auth-rebase words carry
target = 0x180000000 + (w & 0xffffffff); bind words (bit62=1) are imports (not decoded).
"""
import struct, lief
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM, CS_OPT_SKIPDATA

DYLIB = '/tmp/nb-ios-sqlite/out/libsqlite3.dylib'
DSC_BASE = 0x180000000

class Img:
    def __init__(self, path=DYLIB):
        self.path = path
        self.data = open(path, 'rb').read()
        self.m = lief.MachO.parse(path).at(0)
        self.base = self.m.imagebase
        self.segs = [(s.virtual_address, s.virtual_address + s.virtual_size, s.file_offset, s.file_size, s.name) for s in self.m.segments]
        self.secs = []
        for s in self.m.sections:
            if s.size:
                self.secs.append(dict(name=s.name, seg=s.segment_name, va=s.virtual_address, size=s.size, off=s.offset, flags=int(s.flags)))
        self.text = [s for s in self.secs if s['name'] == '__text' and s['seg'] == '__TEXT'][0]
        self.syms = sorted([(s.value, s.name) for s in self.m.symbols if s.value])
        self.md = Cs(CS_ARCH_ARM64, CS_MODE_ARM); self.md.skipdata = True

    def off(self, va):
        for v0, v1, fo, fs, n in self.segs:
            if v0 <= va < v1: return fo + (va - v0)
        return None

    def u32(self, va):
        return struct.unpack_from('<I', self.data, self.off(va))[0]

    def u64(self, va):
        return struct.unpack_from('<Q', self.data, self.off(va))[0]

    def cstr(self, va, n=300):
        o = self.off(va)
        if o is None: return None
        e = self.data.find(b'\0', o, o + n)
        if e < 0: return None
        return self.data[o:e].decode('latin1')

    def sym_at(self, a):
        r = None
        for v, nm in self.syms:
            if v <= a: r = (v, nm)
            else: break
        return (r[1] + '+%d' % (a - r[0])) if r else '?'

    def dis(self, va, n=40, stop_at_ret=False):
        o = self.off(va); out = []
        for i in self.md.disasm(self.data[o:o + n * 4], va):
            out.append((i.address, i.mnemonic, i.op_str))
            if stop_at_ret and i.mnemonic in ('ret', 'retab'): break
        return out

    def ptr_target(self, w):
        """Decode one chained-fixup word -> (kind, target_va_or_None)."""
        if w == 0: return ('zero', None)
        auth = (w >> 63) & 1; bind = (w >> 62) & 1
        if auth and not bind:
            t = w & 0xffffffff
            return ('auth_rebase', DSC_BASE + t if t else None)
        if bind:
            return ('bind', None)
        t = w & 0xfffffffff  # 36-bit runtimeOffset (DYLD_CHAINED_PTR_64)
        return ('rebase', DSC_BASE + t if t else None)

    def scan_ptr(self, targets):
        """Find data words (any non-__text section) whose decoded target is in `targets` (set of VA)."""
        res = []
        for s in self.secs:
            if s['seg'] == '__TEXT' and s['name'] != '__const': continue
            if not s['off']: continue
            raw = self.data[s['off']:s['off'] + s['size']]
            for i in range(0, len(raw) - 7, 8):
                w = struct.unpack_from('<Q', raw, i)[0]
                k, t = self.ptr_target(w)
                if t in targets:
                    res.append((s['va'] + i, k, t, s['name'], s['seg']))
        return res

    def calls_to(self, target, maxn=50):
        """Direct bl/b instructions in __text targeting `target`."""
        out = []
        raw = self.data[self.text['off']:self.text['off'] + self.text['size']]
        for i in self.md.disasm(raw, self.text['va']):
            if i.mnemonic in ('bl', 'b') and i.op_str.startswith('#0x'):
                if int(i.op_str[1:], 16) == target:
                    out.append(i.address)
                    if len(out) >= maxn: break
        return out

def text_refs(im, targets, window=8):
    """Find adrp/add (or adrp/ldr with small offset) in __text that materialise a VA in `targets`.
    Returns list of (insn_addr, target_va, n_more)."""
    import re
    out = []
    raw = im.data[im.text['off']:im.text['off'] + im.text['size']]
    ins = list(im.md.disasm(raw, im.text['va']))
    def imm(s):
        s = s.strip().lstrip('#')
        try: return int(s, 0)
        except Exception: return None
    for i, x in enumerate(ins):
        if x.mnemonic != 'adrp': continue
        ps = [p.strip() for p in x.op_str.split(',')]
        if len(ps) != 2: continue
        page = imm(ps[1])
        if page is None: continue
        regs = {ps[0]: page}
        for j in range(i + 1, min(len(ins), i + window)):
            t = ins[j]; op = t.op_str
            if t.mnemonic in ('add', 'sub'):
                q = [p.strip() for p in op.split(',')]
                if len(q) == 3 and q[1] in regs:
                    v = imm(q[2])
                    if v is not None:
                        regs[q[0]] = regs[q[1]] + (v if t.mnemonic == 'add' else -v)
                        if regs[q[0]] in targets:
                            out.append((x.address, regs[q[0]]))
                        continue
            if t.mnemonic in ('ldr', 'ldp', 'ldrb', 'ldrh', 'ldrsw', 'ldur', 'str', 'stp', 'strb', 'strh'):
                m = re.match(r'(\S+),\s*\[(\w+)(?:,\s*#(-?0x[0-9a-f]+|-?\d+))?\]', op)
                if m and m.group(2) in regs:
                    off = imm(m.group(3)) if m.group(3) else 0
                    if regs[m.group(2)] + (off or 0) in targets:
                        out.append((x.address, targets if False else regs[m.group(2)] + (off or 0)))
                    break
            if t.mnemonic in ('bl', 'br', 'ret', 'retab', 'b'): break
    return out
