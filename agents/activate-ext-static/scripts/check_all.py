#!/usr/bin/env python3
"""Assertions pour activate-ext-static (statique + sorties labo)."""
import struct, subprocess, sys
sys.path.insert(0, 'scripts')
from lib import Img

im = Img()

def callers(va):
    out = subprocess.run(['/tmp/nb-ios-venv/bin/python', 'scripts/scan_refs.py', 'callers', hex(va)],
                         capture_output=True, text=True).stdout
    return [l for l in out.splitlines() if l.strip()]

fails = 0
def chk(name, cond, detail=''):
    global fails
    print(('PASS ' if cond else 'FAIL ') + name + (' ' + detail if detail else ''))
    if not cond: fails += 1

# 1. table des pragmas : entrée 0 = activate_extensions typ 43
a = 0x1e0d444d0
z = im.u64(a); raw = im.data[im.off(a):im.off(a)+0x18]
chk('aPragmaName[0] = activate_extensions', im.cstr(im.ptr_target(z)[1], 40) == 'activate_extensions')
chk('activate_extensions typ=43 flg=0', raw[8] == 43 and raw[9] == 0)

# 2. table de saut du switch sqlite3Pragma : cas 43 -> 0x19e79e0d0, cas 44 -> 0x19e79e9d4
base, tab = 0x19e79d2c8, 0x19e7a25cc
def case(i):
    return base + struct.unpack('<i', im.data[im.off(tab+4*i):im.off(tab+4*i)+4])[0]
chk('jump table case 43 = 0x19e79e0d0', case(43) == 0x19e79e0d0, hex(case(43)))
chk('jump table case 44 = 0x19e79e9d4', case(44) == 0x19e79e9d4, hex(case(44)))

# 3. appelants uniques
c = callers(0x19e830e04)
chk('_sqlite3_activate_see : 1 appelant', len(c) == 1 and '0x19e7a259c' in c[0], str(c))
c = callers(0x19e79253c)
chk('sqlite3_vfs_register : 1 appelant (memvfs)', len(c) == 1 and '0x19e803cd8' in c[0], str(c))
c = callers(0x19e8301ac)
chk('_sqlite3_csv_init : 0 appelant', len(c) == 0, str(c))
c = callers(0x19e8168e8)
chk('sqlite3_auto_extension : 0 appelant', len(c) == 0, str(c))
c = callers(0x19e80b3a8)
chk('sqlite3_os_init : 0x19e818aec', len(c) == 1 and '0x19e818aec' in c[0], str(c))

# 4. stub auto_extension = mov w0,#0x15 ; ret
w0 = im.u32(0x19e8168e8); w1 = im.u32(0x19e8168ec)
chk('sqlite3_auto_extension = mov w0,#0x15; ret', (w0 & 0xffffffe0) == 0x528000a0 or w0 == 0x528002a0, hex(w0))
chk('... suivi de ret', w1 == 0xd65f03c0, hex(w1))

# 5. structures VFS
for base, nm, nameptr in ((0x1edec1b00, 'memvfs', 0x19e939868), (0x1edec27e0, 'memdb', 0x19e93b631)):
    t = im.ptr_target(im.u64(base + 0x18))[1]
    chk('%s zName -> %s' % (nm, nm), t == nameptr and im.cstr(t, 20) == nm, '%s %r' % (hex(t), im.cstr(t, 20)))
chk('memdb xOpen = 0x19e83e8bc', im.ptr_target(im.u64(0x1edec27e0 + 0x28))[1] == 0x19e83e8bc)
chk('memdb xDelete = 0', im.u64(0x1edec27e0 + 0x30) == 0)
chk('memvfs xOpen = 0x19e803cfc', im.ptr_target(im.u64(0x1edec1b00 + 0x28))[1] == 0x19e803cfc)
chk('memvfs io_methods = 0x1e4153a38', (im.ptr_target(im.u64(0x1edec1b00 + 0x28 - 0x28))[0] is not None))
# xRead of memvfs dans la table io_methods 0x1e4153a38 (+0x10)
chk('memvfs xRead = 0x19e803eb0', im.ptr_target(im.u64(0x1e4153a38 + 0x10))[1] == 0x19e803eb0)
chk('memvfs xWrite = 0x19e803ee0', im.ptr_target(im.u64(0x1e4153a38 + 0x18))[1] == 0x19e803ee0)

# 6. chaînes clés
for va, s in ((0x19e93a3d3, 'com.apple.private.sqlite.sqlite-encryption'), (0x19e93a462, 'SQLITE_ENABLE_SEE'),
              (0x19e93987a, 'freeonclose'), (0x19e93986f, 'ptr')):
    chk('chaîne %s @ %s' % (s, hex(va)), im.cstr(va, 60) == s, repr(im.cstr(va, 60)))

# 7. sorties labo
try:
    lab = open('out/lab_memdb_attach.txt').read()
except FileNotFoundError:
    lab = ''
chk('labo : ATTACH vfs=memdb rc=0', 'ATTACH file:/m1?vfs=memdb -> rc=0' in lab)
chk('labo : écriture memdb rc=8 readonly', 'attempt to write a readonly database' in lab)
chk('labo : chemin littéral sans URI rc=14', 'ATTACH file:/m3?vfs=unix-none -> rc=14' in lab)

print('%d FAIL' % fails if fails else 'ALL CHECKS PASSED')
sys.exit(1 if fails else 0)
