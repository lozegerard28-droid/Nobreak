#!/usr/bin/env python3
"""Liste les sections d'un Mach-O 64 et dump une section. Usage :
  macho_secs.py <macho> [--dump <sect> <out>]"""
import struct, sys

def sections(path):
    d = open(path, "rb").read()
    magic, cpu, sub, ft, ncmds, szcmds, flags, _ = struct.unpack_from("<IIIIIIII", d, 0)
    assert magic == 0xFEEDFACF, hex(magic)
    off = 32; out = []
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", d, off)
        if cmd == 0x19:  # LC_SEGMENT_64
            seg = d[off+8:off+24].split(b"\0")[0].decode()
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<QQQQ", d, off+24)
            nsects = struct.unpack_from("<I", d, off+64)[0]
            for i in range(nsects):
                s = off + 72 + i*80
                sn = d[s:s+16].split(b"\0")[0].decode()
                addr, size = struct.unpack_from("<QQ", d, s+32)
                soff = struct.unpack_from("<I", d, s+48)[0]
                flags2 = struct.unpack_from("<I", d, s+64)[0]
                out.append(dict(seg=seg, sect=sn, addr=addr, size=size, off=soff, flags=flags2))
        off += cmdsize
    return d, out

if __name__ == "__main__":
    path = sys.argv[1]
    d, secs = sections(path)
    if len(sys.argv) >= 5 and sys.argv[2] == "--dump":
        want, dest = sys.argv[3], sys.argv[4]
        for s in secs:
            if s["seg"] == "__TEXT" and s["sect"] == want:
                open(dest, "wb").write(d[s["off"]:s["off"]+s["size"]])
                print("dump", dest, s["size"], "addr", hex(s["addr"]), "off", hex(s["off"]))
                sys.exit(0)
        raise SystemExit("section introuvable")
    for s in secs:
        print(f'{s["seg"]:14s} {s["sect"]:20s} addr={s["addr"]:#012x} size={s["size"]:8d} off={s["off"]:#010x} flags={s["flags"]:#x}')
