#!/usr/bin/env python3
"""Minimal Mach-O kext helper (capstone). Read-only analysis."""
import struct, sys
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

MH_MAGIC_64 = 0xFEEDFACF
LC_SEGMENT_64 = 0x19
LC_FUNCTION_STARTS = 0x26

class MachO:
    def __init__(self, path):
        self.path = path
        self.data = open(path, 'rb').read()
        magic, cputype, cpusub, filetype, ncmds, sizeofcmds, flags, res = struct.unpack_from('<IIIIIIII', self.data, 0)
        assert magic == MH_MAGIC_64, hex(magic)
        self.base = 0
        self.segs = []
        self.sects = []
        self.fstarts = None
        off = 32
        for _ in range(ncmds):
            cmd, cmdsize = struct.unpack_from('<II', self.data, off)
            if cmd == LC_SEGMENT_64:
                name = self.data[off+8:off+24].split(b'\0')[0].decode()
                vmaddr, vmsize, fileoff, filesize = struct.unpack_from('<QQQQ', self.data, off+24)
                nsects = struct.unpack_from('<I', self.data, off+64)[0]
                self.segs.append((name, vmaddr, vmsize, fileoff, filesize))
                for i in range(nsects):
                    so = off + 72 + i*80
                    sname = self.data[so:so+16].split(b'\0')[0].decode()
                    addr, size, offset = struct.unpack_from('<QQI', self.data, so+32)
                    self.sects.append((name, sname, addr, size, offset))
            elif cmd == LC_FUNCTION_STARTS:
                dataoff, datasize = struct.unpack_from('<II', self.data, off+8)
                self.fstarts = (dataoff, datasize)
            off += cmdsize
        self.md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
        self.md.detail = True

    def sec(self, name, sname=None):
        for s in self.sects:
            if s[0] == name and (sname is None or s[1] == sname):
                return s
        return None

    def read_va(self, va, n):
        for (seg, vmaddr, vmsize, fileoff, filesize) in self.segs:
            if vmaddr <= va < vmaddr + filesize:
                o = fileoff + (va - vmaddr)
                return self.data[o:o+n]
        return None

    def dis(self, va, nbytes=None, count=0):
        b = self.read_va(va, nbytes or 0x1000)
        if b is None:
            return []
        out = []
        for i, ins in enumerate(self.md.disasm(b, va)):
            out.append(ins)
            if count and len(out) >= count:
                break
        return out

    def funcs(self):
        """Return sorted list of function start VAs from LC_FUNCTION_STARTS (if present)."""
        if not self.fstarts:
            return []
        dataoff, datasize = self.fstarts
        text = None
        for (seg, vmaddr, vmsize, fileoff, filesize) in self.segs:
            if seg == '__TEXT':
                text = vmaddr
                break
        if text is None:
            text = self.segs[0][1]
        b = self.data[dataoff:dataoff+datasize]
        res = []
        cur = text
        i = 0
        while i < len(b):
            v = 0; shift = 0
            while i < len(b):
                x = b[i]; i += 1
                v |= (x & 0x7f) << shift
                if not (x & 0x80): break
                shift += 7
            if v == 0: break
            cur += v
            res.append(cur)
        return res

    def calls_to(self, target):
        """Scan __TEXT_EXEC for BL/B targets to `target` (raw 32-bit decode).

        Returns list of (va, mnemonic). A raw word scan avoids capstone's linear
        disassembly stopping on data / jump tables.
        """
        sec = self.sec('__TEXT_EXEC', '__text')
        if sec is None:
            sec = self.sec('__TEXT', '__text')
        _, _, addr, size, _ = sec
        b = self.read_va(addr, size)
        res = []
        for i in range(0, len(b) - 3, 4):
            w = struct.unpack_from('<I', b, i)[0]
            op = w >> 26
            if op in (0b100101, 0b000101):          # BL / B
                imm = w & 0x03FFFFFF
                if imm & 0x02000000:
                    imm -= 0x04000000
                tgt = (addr + i + (imm << 2)) & 0xFFFFFFFFFFFFFFFF
                if tgt == target:
                    res.append((addr + i, 'bl' if op == 0b100101 else 'b'))
        return res


def fmt(ins):
    return "%#x: %-8s %s" % (ins.address, ins.mnemonic, ins.op_str)

def show_func(m, va, maxbytes=0x400, title=""):
    if title: print("=== %s ===" % title)
    b = m.read_va(va, maxbytes)
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    count = 0
    for ins in md.disasm(b, va):
        print(fmt(ins)); count += 1
        if count > 300: break

if __name__ == '__main__':
    path = sys.argv[1]; cmd = sys.argv[2]
    m = MachO(path)
    if cmd == 'secs':
        for s in m.sects: print("%-20s %-18s addr=%#x size=%#x off=%#x" % s)
        print("segs:", [(s[0], hex(s[1]), hex(s[3])) for s in m.segs])
        print("nfuncs:", len(m.funcs()))
    elif cmd == 'dis':
        va = int(sys.argv[3], 0); n = int(sys.argv[4], 0) if len(sys.argv) > 4 else 0x300
        show_func(m, va, n)
    elif cmd == 'disn':
        va = int(sys.argv[3], 0); n = int(sys.argv[4]) if len(sys.argv) > 4 else 60
        b = m.read_va(va, n*4)
        for ins in m.md.disasm(b, va): print(fmt(ins))
    elif cmd == 'xrefs':
        t = int(sys.argv[3], 0)
        for va, mn in m.calls_to(t): print("%#x: %s" % (va, mn))
    elif cmd == 'owner':
        import bisect
        va = int(sys.argv[3], 0)
        fs = m.funcs()
        i = bisect.bisect_right(fs, va) - 1
        print("func %#x size %#x" % (fs[i], (fs[i+1] if i+1 < len(fs) else va) - fs[i]))
    elif cmd == 'funcs':
        fs = m.funcs()
        print(len(fs), "functions; first", hex(fs[0]) if fs else None)
    elif cmd == 'strrefs':
        va = int(sys.argv[3], 0); n = int(sys.argv[4], 0)
        b = m.read_va(va, n)
        md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
        md.detail = True
        regs = {}
        for ins in md.disasm(b, va):
            if ins.mnemonic == 'adrp':
                regs[ins.operands[0].reg] = ins.operands[1].imm
            elif ins.mnemonic == 'add' and len(ins.operands) == 3 and ins.operands[2].type == 2:
                base = regs.get(ins.operands[1].reg)
                if base is not None:
                    p = base + ins.operands[2].imm
                    s = m.read_va(p, 160)
                    if s:
                        z = s.find(b'\0'); t = s[:z if z >= 0 else len(s)]
                        if len(t) >= 4 and all(32 <= c < 127 or c in (9,10,13) for c in t[:min(len(t),20)]):
                            print("%#x -> %#x %r" % (ins.address, p, t[:120]))
