#!/usr/bin/env python3
"""Extrait une entrée (kext) d'un kernelcache Mach-O « fileset » (MH_FILESET).

Dans un fileset, les segments d'un kext sont dispersés dans le fichier et
leurs champs fileoff sont relatifs au kernelcache entier. Ce script recopie
chaque segment dans un Mach-O autonome et corrige les fileoffs.

Usage :
  python3 lab/scripts/fileset_extract.py <kernelcache.bin> --list
  python3 lab/scripts/fileset_extract.py <kernelcache.bin> <entry_id> <sortie>

Exemple : python3 lab/scripts/fileset_extract.py lab/13pro/27.3-24C69/kernelcache.bin \
              com.apple.kext.CoreTrust /tmp/CoreTrust.macho
"""
import struct
import sys

MH_MAGIC_64 = 0xFEEDFACF
MH_FILESET = 12
LC_FILESET_ENTRY = 0x80000035
LC_SEGMENT_64 = 0x19
LC_SYMTAB = 0x2
LC_DYSYMTAB = 0xB
ZEROFILL = 0x1
ALIGN = 0x4000

# commandes dont les champs sont des offsets de fichier (absolus dans le kernelcache)
# (cmdid, offset du 1er champ, nb de champs de 4 octets à corriger)
LINKEDIT_DATA_CMDS = {0x1E, 0x26, 0x29, 0x2B, 0x2E, 0x36, 0x80000033, 0x80000034}


def entries(data: bytes):
    magic, cputype, cpusub, filetype, ncmds, sizeofcmds, flags, _ = struct.unpack_from("<IIIIIIII", data, 0)
    if magic != MH_MAGIC_64:
        raise SystemExit(f"magic inattendu : 0x{magic:08x} (pas un Mach-O 64 bits)")
    if filetype != MH_FILESET:
        raise SystemExit(f"filetype {filetype} : pas un fileset (12 attendu)")
    off = 32
    out = []
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", data, off)
        if cmd == LC_FILESET_ENTRY:
            vmaddr, fileoff, entry_id, _res = struct.unpack_from("<QQII", data, off + 8)
            end = data.find(b"\0", off + entry_id)
            name = data[off + entry_id:end].decode("utf-8", "replace")
            out.append((name, vmaddr, fileoff))
        off += cmdsize
    return out


def rebuild(data: bytes, base: int, out_path: str):
    magic, cputype, cpusub, filetype, ncmds, sizeofcmds, flags, _ = struct.unpack_from("<IIIIIIII", data, base)
    if magic != MH_MAGIC_64:
        raise SystemExit("l'entrée n'est pas un Mach-O 64 bits")
    header = bytearray(data[base:base + 32 + sizeofcmds])
    segs = []  # (cmd_off, name, vmaddr, vmsize, old_fileoff, filesize)
    off = 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", header, off)
        if cmd == LC_SEGMENT_64:
            name = bytes(header[off + 8:off + 24]).split(b"\0")[0].decode()
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<QQQQ", header, off + 24)
            segs.append((off, name, vmaddr, vmsize, fileoff, filesize))
        off += cmdsize

    # placer chaque segment (avec contenu) dans le nouveau fichier
    body = bytearray()
    new_off = {}
    for (cmd_off, name, vmaddr, vmsize, old_off, filesize) in segs:
        if filesize == 0:
            new_off[(old_off, filesize)] = 0
            continue
        pad = (-(len(body) + 32 + sizeofcmds)) % ALIGN
        body += b"\0" * pad
        dest = 32 + sizeofcmds + len(body)
        new_off[(old_off, filesize)] = dest
        chunk = data[old_off:old_off + filesize]
        if len(chunk) != filesize:
            raise SystemExit(f"segment {name} tronqué dans le kernelcache")
        body += chunk
        struct.pack_into("<Q", header, cmd_off + 40, dest)  # fileoff
        # corriger aussi l'offset de chaque section du segment
        nsects = struct.unpack_from("<I", header, cmd_off + 64)[0]
        for i in range(nsects):
            sec = cmd_off + 72 + i * 80
            for field in (48, 56):  # offset, reloff
                val = struct.unpack_from("<I", header, sec + field)[0]
                if val and old_off <= val < old_off + filesize:
                    struct.pack_into("<I", header, sec + field, dest + (val - old_off))

    def remap(old: int) -> int:
        for (o, size), d in new_off.items():
            if size and o <= old < o + size:
                return d + (old - o)
        return old  # ex. offset nul

    off = 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", header, off)
        if cmd == LC_SYMTAB:
            for f in (off + 8, off + 16):
                struct.pack_into("<I", header, f, remap(struct.unpack_from("<I", header, f)[0]))
        elif cmd == LC_DYSYMTAB:
            for k in range(6, 18):
                f = off + k * 4
                struct.pack_into("<I", header, f, remap(struct.unpack_from("<I", header, f)[0]))
        elif cmd in LINKEDIT_DATA_CMDS:
            f = off + 8
            struct.pack_into("<I", header, f, remap(struct.unpack_from("<I", header, f)[0]))
        elif cmd == 0x80000022:  # LC_DYLD_INFO(_ONLY)
            for k in range(2, 12, 2):
                f = off + k * 4
                struct.pack_into("<I", header, f, remap(struct.unpack_from("<I", header, f)[0]))
        off += cmdsize

    with open(out_path, "wb") as f:
        f.write(header)
        f.write(body)
    return len(header) + len(body)


def main():
    if len(sys.argv) < 2:
        raise SystemExit(__doc__)
    path = sys.argv[1]
    with open(path, "rb") as f:
        data = f.read()
    ents = entries(data)
    if "--list" in sys.argv:
        for name, vmaddr, fileoff in ents:
            print(f"{fileoff:#012x} {vmaddr:#012x} {name}")
        print(f"{len(ents)} entrées", file=sys.stderr)
        return
    if len(sys.argv) < 4:
        raise SystemExit(__doc__)
    want, dest = sys.argv[2], sys.argv[3]
    for name, vmaddr, fileoff in ents:
        if name == want:
            size = rebuild(data, fileoff, dest)
            print(f"{want} : {size} octets -> {dest}")
            return
    raise SystemExit(f"entrée introuvable : {want}")


if __name__ == "__main__":
    main()
