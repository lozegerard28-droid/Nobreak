#!/usr/bin/env python3
"""Tiny Mach-O arm64e disassembler helper (capstone)."""
import struct, sys
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

def load_macho(path):
    with open(path, 'rb') as f:
        data = f.read()
    magic = struct.unpack_from('<I', data, 0)[0]
    assert magic == 0xfeedfacf, hex(magic)
    ncmds = struct.unpack_from('<I', data, 16)[0]
    off = 32
    segs = []
    sects = []
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from('<II', data, off)
        if cmd == 0x19:  # LC_SEGMENT_64
            name = data[off+8:off+24].split(b'\0')[0].decode()
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from('<QQQQ', data, off+24)
            nsects = struct.unpack_from('<I', data, off+64)[0]
            segs.append(dict(name=name, vmaddr=vmaddr, vmsize=vmsize, fileoff=fileoff, filesize=filesize))
            so = off + 72
            for _ in range(nsects):
                sn = data[so:so+16].split(b'\0')[0].decode()
                addr, size = struct.unpack_from('<QQ', data, so+32)
                soff = struct.unpack_from('<I', data, so+48)[0]
                flags = struct.unpack_from('<I', data, so+64)[0]
                sects.append(dict(seg=name, name=sn, addr=addr, size=size, offset=soff, flags=flags))
                so += 80
        elif cmd == 0x80000035:  # LC_FILESET_ENTRY
            vmaddr, fileoff = struct.unpack_from('<QQ', data, off+8)
            eid = data[off+24:off+88].split(b'\0')[0].decode()
            # store separately if needed
        off += cmdsize
    return data, segs, sects

def sect_for_va(sects, va):
    for s in sects:
        if s['addr'] <= va < s['addr'] + s['size']:
            return s
    return None

def read_va(data, sects, va, n):
    s = sect_for_va(sects, va)
    if s and s['offset']:
        o = s['offset'] + (va - s['addr'])
        return data[o:o+n]
    for s in sects:  # zerofill etc
        if s['addr'] <= va < s['addr'] + s['size']:
            return b'\0'*n
    raise ValueError('no section for VA %#x' % va)

def dis(data, sects, va, count=200, stop_at_pacibsp_ret=True):
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    md.detail = False
    md.skipdata = True
    start = va
    raw = read_va(data, sects, va, 4*count + 16)
    out = []
    for i, ins in enumerate(md.disasm(raw, va)):
        out.append(ins)
        if len(out) >= count:
            break
        if stop_at_pacibsp_ret and i >= 3 and ins.mnemonic == 'ret':
            break
    return out

def fmt(ins):
    return '0x%016x:  %-8s %s' % (ins.address, ins.mnemonic, ins.op_str)

def find_functions(data, sects, text_sect, pattern=b'\x7f\x23\x03\xd5'):
    pass

if __name__ == '__main__':
    path = sys.argv[1]; va = int(sys.argv[2], 0); n = int(sys.argv[3]) if len(sys.argv) > 3 else 40
    data, segs, sects = load_macho(path)
    for ins in dis(data, sects, va, n, False):
        print(fmt(ins))
