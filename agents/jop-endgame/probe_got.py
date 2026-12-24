#!/usr/bin/env python3
"""Decode LC_DYLD_CHAINED_FIXUPS imports + __auth_got binds of libsqlite3 27.3,
then find code references to interesting imports (_dlopen, _dlsym, _mmap, _vm_allocate...)."""
import struct, sys
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

PATH = "/tmp/nb-ios-sqlite/out/libsqlite3.dylib"
data = open(PATH, "rb").read()

# --- Mach-O load commands ---
magic, cputype, cpusub, filetype, ncmds, sizeofcmds, flags, res = struct.unpack_from("<IIIIIIII", data, 0)
assert magic == 0xFEEDFACF
pos = 32
cmds = []
for _ in range(ncmds):
    cmd, cmdsize = struct.unpack_from("<II", data, pos)
    cmds.append((cmd, pos, cmdsize))
    pos += cmdsize

def find_cmd(c):
    for cmd, p, sz in cmds:
        if cmd == c:
            return p
    return None

def cstr(off):
    e = data.index(b"\0", off)
    return data[off:e].decode("ascii", "replace")

# segments + sections via LC_SEGMENT_64
segs = []
for cmd, p, sz in cmds:
    if cmd == 0x19:
        segname = data[p + 8:p + 24].split(b"\0")[0].decode()
        vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<QQQQ", data, p + 24)
        nsects = struct.unpack_from("<I", data, p + 64)[0]
        sp = p + 72
        secs = []
        for _ in range(nsects):
            sname = data[sp:sp + 16].split(b"\0")[0].decode()
            saddr, ssize = struct.unpack_from("<QQ", data, sp + 32)
            soff = struct.unpack_from("<I", data, sp + 48)[0]
            secs.append((sname, saddr, ssize, soff))
            sp += 80
        segs.append((segname, vmaddr, vmsize, fileoff, filesize, secs))

def va2off(va):
    for segname, vm, vms, fo, fs, secs in segs:
        if vm <= va < vm + vms:
            return fo + (va - vm)
    return None

def off2va(off):
    for segname, vm, vms, fo, fs, secs in segs:
        if fo <= off < fo + fs:
            return vm + (off - fo)
    return None

def read_va(va, n):
    o = va2off(va)
    return data[o:o + n] if o is not None else b""

# --- LC_DYLD_CHAINED_FIXUPS (0x80000034) ---
p = find_cmd(0x80000034)
print("chained fixups cmd at", hex(p) if p else None)
dataoff, datasize = struct.unpack_from("<II", data, p + 8)
cf = data[dataoff:dataoff + datasize]
ver, starts_off, imports_off, symbols_off, imports_count, imports_format, symbols_format = struct.unpack_from("<IIIIIII", cf, 0)
print("fixups ver=%d imports_count=%d format=%d symbols_format=%d" % (ver, imports_count, imports_format, symbols_format))
imports = []
for i in range(imports_count):
    if imports_format == 1:
        v = struct.unpack_from("<I", cf, imports_off + 4 * i)[0]
        lib_ord, weak, name_off = v & 0xFF, (v >> 8) & 1, v >> 9
        addend = 0
    elif imports_format == 2:
        v = struct.unpack_from("<Q", cf, imports_off + 8 * i)[0]
        lib_ord, weak, name_off, addend = v & 0xFF, (v >> 8) & 1, (v >> 9) & 0x7FFFFF, (v >> 32)
    else:
        v = struct.unpack_from("<Q", cf, imports_off + 8 * i)[0]
        lib_ord, weak, name_off = v & 0xFF, (v >> 8) & 1, v >> 32
        addend = 0
    nm = cstr(dataoff + symbols_off + name_off)
    imports.append((nm, lib_ord, weak, addend))
for nm, lib, w, a in imports:
    if any(k in nm for k in ("dlopen", "dlsym", "mmap", "vm_allocate", "vm_dealloc", "mac_syscall", "vm_purgable", "mprotect", "execve", "system", "popen", "pthread_create", "posix_spawn", "dladdr")):
        print("  IMP#%d %s lib=%d addend=%d" % (imports.index((nm, lib, w, a)), nm, lib, a))

# --- decode __auth_got entries ---
AUTH_GOT = 0x1e4154c08
AG_SIZE = 0x588
found = {}
for i in range(0, AG_SIZE, 8):
    q = struct.unpack_from("<Q", data, va2off(AUTH_GOT + i))[0]
    if q == 0:
        continue
    auth = (q >> 63) & 1
    bind = (q >> 62) & 1
    if auth and bind:
        # try arm64e bind24 layout: ordinal bits? test both 16 and 24 layouts
        # DYLD_CHAINED_PTR_ARM64E_BIND24: ordinal:24 at bit 32? Let's check dyld headers:
        #   struct dyld_chained_ptr_arm64e_bind24 { uint64_t ordinal:24, zero:3, addend:19, next:11, bind:1, auth:1; }
        #   => ordinal = q & 0xFFFFFF ; addend = (q>>27)&0x7FFFF ; next=(q>>46)&0x7FF
        ord24 = q & 0xFFFFFF
        name = imports[ord24][0] if ord24 < len(imports) else "?"
    else:
        name = "auth-rebase target=0x%x" % (0x180000000 + (q & 0xFFFFFFFF))
    found[AUTH_GOT + i] = (q, name)

print("\n__auth_got entries:", len(found))
for va, (q, name) in sorted(found.items()):
    print("  0x%x: %s  (%s)" % (va, name, hex(q)))

# --- code xrefs to those VAs (adrp/add or adrp/ldr) ---
text = [s for segname, vm, vms, fo, fs, secs in segs if segname == "__TEXT" for s in secs if s[0] == "__text"][0]
tname, tva, tsz, toff = text
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
md.skipdata = True
insns = list(md.disasm(data[toff:toff + tsz], tva))
pages = {}
for idx, ins in enumerate(insns):
    if ins.mnemonic == "adrp":
        try:
            reg, imm = ins.op_str.split(", #")
            reg = reg.strip()
            page = int(imm, 0)
        except Exception:
            continue
        for j in range(idx + 1, min(idx + 7, len(insns))):
            n = insns[j]
            if n.mnemonic == "add" and n.op_str.startswith(reg + ", " + reg + ", #"):
                try:
                    va = page + int(n.op_str.split("#")[1], 0)
                except Exception:
                    continue
                if va in found:
                    pages.setdefault(va, []).append(n.address)
            if n.mnemonic == "ldr" and reg in n.op_str and "[" + reg in n.op_str:
                try:
                    offp = n.op_str.split("[" + reg)[1].split("]")[0]
                    if offp.strip().startswith(", #"):
                        va = page + int(offp.split("#")[1], 0)
                        if va in found:
                            pages.setdefault(va, []).append(n.address)
                except Exception:
                    pass
print("\nXREFS to __auth_got entries:")
for va, sites in sorted(pages.items()):
    print("  0x%x %-24s <- %s" % (va, found[va][1], ", ".join("0x%x" % s for s in sites[:6])))
