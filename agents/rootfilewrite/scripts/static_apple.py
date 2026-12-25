#!/usr/bin/env python3
"""static_apple.py - static facts in Apple libsqlite3.dylib 27.3 (24C69)
for the root file-write question.  Run with /tmp/nb-ios-venv/bin/python.
"""
import os, re, struct, sys
HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, '..', '..', '..'))
sys.path.insert(0, os.path.join(REPO, 'agents', 'ios-sqlite', 'tools'))
import disasm_libsqlite as D
import lief

DYLIB = os.environ.get('LIBSQLITE', '/tmp/nb-ios-sqlite/out/libsqlite3.dylib')
img = D.Image(DYLIB)
print('dylib', DYLIB, 'size', len(img.data))

# --- 1) sections (writable?) ---
b = lief.MachO.parse(DYLIB).at(0)
for sec in b.sections:
    if sec.name in ('__common', '__bss', '__data', '__auth_ptr', '__const', '__auth_got'):
        print('SEC %-9s %-14s va=%#x size=%#x' % (sec.segment_name, sec.name, sec.virtual_address, sec.size))
for s in b.symbols:
    if s.name in ('_sqlite3_temp_directory', '_sqlite3_data_directory'):
        print('SYM %s = %#x' % (s.name, s.value))

# --- 2) strings / compile options ---
for s in ('etilqs_', 'SQLITE_TMPDIR', 'temp_store_directory', 'TMPDIR'):
    for h in img.find_strings(s)[:3]:
        va = h[0] if isinstance(h, tuple) else h
        print('STR %-20r @ %#x' % (s, va))
data = img.read(0x19e9451e0, 0x5e0)
opts = [x.decode() for x in data.split(b'\0') if len(x) > 2 and all(32 <= c < 127 for c in x)]
for k in ('TEMP_STORE=', 'STMTJRNL_SPILL=', 'DEFAULT_LOOKASIDE', 'MAX_ATTACHED'):
    print('OPT', [o for o in opts if o.startswith(k)])

# --- 3) xrefs to the globals / pragma setter-getter ---
text_start, text_end = 0x19e790998, 0x19e790998 + 0x1a0010
targets = {0x1eba9a7d8: 'sqlite3_temp_directory', 0x1eba9a7e0: 'sqlite3_data_directory',
           0x19e93aa48: '"etilqs_"', 0x19e93b57e: '"SQLITE_TMPDIR"'}
res = {k: [] for k in targets}
adrp = {}
insns = list(img.dis_stream(text_start, text_end))
for (va, m, o) in insns:
    if m == 'adrp':
        mm = re.match(r'\s*(\w+),\s*#(-?0x[0-9a-fA-F]+)', o)
        if mm:
            adrp[mm.group(1)] = int(mm.group(2), 16)
    elif m in ('add', 'ldr'):
        mm = re.match(r'\s*(\w+),\s*\[(\w+)(?:,\s*#(-?0x[0-9a-fA-F]+))?\]', o)
        if mm and mm.group(2) in adrp and mm.group(3):
            v = adrp[mm.group(2)] + int(mm.group(3), 16)
            if v in targets:
                res[v].append((va, m, o, img.func_start(va)))
        mm2 = re.match(r'\s*(\w+),\s*(\w+),\s*#(-?0x[0-9a-fA-F]+)', o)
        if mm2 and mm2.group(2) in adrp:
            v = adrp[mm2.group(2)] + int(mm2.group(3), 16)
            if v in targets:
                res[v].append((va, m, o, img.func_start(va)))
for k, name in targets.items():
    print('XREF %s (%#x): %d' % (name, k, len(res[k])))
    for va, m, o, fs in res[k]:
        print('   %#x  %-4s %-28s  in func %#x' % (va, m, o, fs))

# --- 4) key functions ---
def show(lo, hi, title):
    print('==== %s' % title)
    for (va, m, o) in img.dis_stream(lo, hi):
        print('%x: %-8s %s' % (va, m, o))

print('FUNCS unixGetTempname=%#x unixTempFileDir=%#x unixOpen=%#x sqlite3_os_init=%#x' % (
    img.func_start(0x19e8343f0), img.func_start(0x19e834c28), img.func_start(0x19e794e74), img.func_start(0x19e80b3a8)))
# unixTempFileDir head (reads sqlite3_temp_directory first)
show(0x19e834c50, 0x19e834c90, 'unixTempFileDir head (sqlite3_temp_directory read at 0x19e834c7c)')
# unixGetTempname: random name format + xAccess loop
show(0x19e834444, 0x19e8344cc, 'unixGetTempname: "%s/etilqs_%llx" + xAccess loop')
# unixOpen: temp-name call + delete-on-close osUnlink
show(0x19e794e64, 0x19e794e80, 'unixOpen: unixGetTempname call (zName==0)')
show(0x19e795160, 0x19e795190, 'unixOpen: isDelete -> aSyscall[unlink](zName) right after open')
# pragma temp_store_directory setter (frees and replaces the global)
show(0x19e79e4f0, 0x19e79e518, 'PRAGMA temp_store_directory setter (0x19e79e4f4/0x19e79e514)')

# --- 5) aSyscall table (struct unix_syscall = 24 bytes: zName, pCurrent, pDefault) ---
print('==== aSyscall table (base 0x1ef3aaaa0 = aSyscall[0] "open")')
for i in range(29):
    off = 0x1ef3aaaa0 + i * 24
    z, cur, dflt = struct.unpack('<QQQ', img.read(off, 24))
    try:
        name = img.read(0x180000000 + (z & 0xffffffff), 20).split(b'\0')[0].decode('latin1')
    except Exception:
        name = '?'
    print('aSyscall[%2d] @%#x name=%-14r pCurrent=%#x' % (i, off, name, cur))
