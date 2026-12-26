#!/usr/bin/env python3
"""Structured static analysis of the resolved-stub consequences (libsqlite3 27.3, sha256 9e269802…).

Produces out/analysis_chain.txt:
  A. io_methods tables of the unix VFS (which ones share xFileControl 0x19e7f6b4c)
  B. xFileControl switch (ops -> case targets) and Apple ops 101..108
  C. the only _rename site: chain xFileControl -> 0x19e834db0 -> 0x19e836148 -> _rename
  D. the three 2-value-argument stub sites of the signed universe (jop-step2)
  E. the dlopen/dlsym loader (compression_stream) and the unreachable archive code
"""
import collections
import os
import re
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', '..', 'jop-step2', 'scripts'))
from lib import Image

REPO = os.path.abspath(os.path.join(HERE, '..', '..', '..'))
OUT = os.path.join(HERE, '..', 'out')
XFC = 0x19e7f6b4c


def main():
    img = Image()
    L = []
    P = L.append

    # ---------- A. io_methods tables ----------
    P('A. Tables sqlite3_io_methods (__AUTH_CONST.__const) qui partagent xFileControl 0x%x' % XFC)
    tabs = []
    va = 0x1e41539d8
    end = 0x1e4154c08
    while va + 0x98 <= end:
        w0 = img.u64(va)
        w1 = img.u64(va + 8)
        if w0 in (1, 2, 3) and w1 is not None and (w1 >> 63) == 1:
            tbl = [img.u64(va + i) for i in range(0, 0x98, 8)]
            if tbl[10] is not None and (tbl[10] & 0xffffffff) == (XFC - 0x180000000):
                tabs.append(va)
        va += 8
    for t in tabs:
        xclose = 0x180000000 + (img.u64(t + 8) & 0xffffffff)
        xctrl = 0x180000000 + (img.u64(t + 0x50) & 0xffffffff)
        P('  table 0x%x  iVersion=%d  xClose=0x%x  xFileControl=0x%x' % (t, img.u64(t), xclose, xctrl))
    P('  -> %d tables ; toutes ont xFileControl = 0x%x (une seule fonction, copiable : 7 slots signes)' % (len(tabs), XFC))
    P('')

    # ---------- B. switch ----------
    tab = 0x19e7f8f38
    adr = 0x19e7f6bd4
    cases = collections.defaultdict(list)
    for op in range(1, 0xcc):
        w = img.u32(tab + 4 * (op - 1))
        t = (adr + w) & 0xffffffffffffffff
        if w & 0x80000000:
            t = adr + w - (1 << 32)
        cases[t].append(op)
    P('B. xFileControl (0x%x) : table de saut a 0x%x (204 entrees, ops 1..203) -> %d cibles uniques' % (XFC, tab, len(cases)))
    default = 0x19e7f7dbc
    std = {1: 'LOCKSTATE', 2: 'GET_LOCKPROXYFILE', 3: 'SET_LOCKPROXYFILE', 4: 'LAST_ERRNO', 5: 'SIZE_HINT',
           6: 'CHUNK_SIZE', 10: 'PERSIST_WAL', 12: 'VFSNAME', 13: 'POWERSAFE_OVERWRITE', 16: 'TEMPFILENAME',
           18: 'MMAP_SIZE', 20: 'HAS_MOVED', 34: 'LOCK_TIMEOUT', 40: 'EXTERNAL_READER', 43: 'NULL_IO',
           44: 'BLOCK_ON_CONNECT'}
    for t, ops in sorted(cases.items(), key=lambda kv: min(kv[1])):
        names = '/'.join(std.get(o, 'Apple(%d)' % o) for o in ops)
        P('  ops %-24s -> 0x%x  %s' % (','.join(map(str, ops)), t, names))
    P('  (toutes les autres ops 1..203 -> 0x%x, retour SQLITE_NOTFOUND)' % default)
    P('  7 ops Apple : 101 -> 0x19e7f70e0 ; 102 -> 0x19e7f70a0 ; 103 -> 0x19e7f6c54 ; 104 -> 0x19e7f6e6c ;')
    P('                106 -> 0x19e7f70f0 ; 107 -> 0x19e7f6ca8 ; 108 -> 0x19e7f6e3c')
    P('')

    # ---------- C. rename chain ----------
    P('C. Chaine _rename : xFileControl -> 0x19e834db0 -> 0x19e836148 -> bl 0x1a00d9490 (_rename)')
    for a, m, o in img.dis_func(XFC):
        if m == 'bl' and o == '#0x19e834db0':
            P('  site d\'appel de 0x19e834db0 : 0x%x (cas op=2/3 a 0x19e7f6be0, pMethods == table 0x1e4153ce0)' % a)
    P('  0x19e834db0 (1824 o) : helper de "lock proxy" (chaines "sqliteplocks", ":auto:") ;')
    P('     ldr x24,[x0,#0x28] ; ldr w8,[x24,#0x28] ; cbz w8 ; ... bl 0x19e836148(x0, &tag16_zero, 1)')
    P('  0x19e836148 (0x4ec o) : "break stale lock" :')
    P('     - x21 = [[x0+0x28]] (sqlite3_file interne) ; xLock (blraaz [x21]+0x38) en boucle (w0==5 SQLITE_BUSY)')
    P('     - aSyscall.fstat(fd=[x21+0x18], buf=sp+0x60) : compare st_ctimespec (buf+0x30/+0x38) entre iterations')
    P('     - aSyscall.pread(fd=[x21+0x18], buf=sp+0x130, 0x411, 0) : exige octet 0 == 2 et 16 octets a +1 == tag (x26)')
    P('     - chemin = [[x0+0x28]+8] (pointeur de chaine interne) ; strlcpy 0x400 (refus si len hors [6,0x400] : "path error") ; 5 derniers octets remplaces par "break"')
    P('     - guarded open (0x2000a02 = O_RDWR|O_CREAT|O_EXCL|O_CLOEXEC) ; aSyscall.pwrite(fd, buf, 0x411, 0) ; close')
    P('     - bl 0x1a00d9490 (_rename) a 0x19e8363ec : rename(<chemin...break>, <chemin>)')
    P('     - echecs journalises : "path error (len %d)", "read error (len %d)", "create failed (%d)", "write failed (%d)",')
    P('       "rename failed (%d)", "broke stale lock on %s", "failed to break stale lock on %s, %s"')
    P('  -> rename(ancien, nouveau) est reserve a "<chemin>-lock" -> "<chemin>-break" (inversion du suffixe) ;')
    P('     les 2 chemins viennent du champ interne [[pFile+0x28]+8], PAS de pArg (x2) ;')
    P('     conditions : op=2, pMethods == 0x1e4153ce0, xLock OK, fstat/pre read coherents, open O_CREAT|O_EXCL OK.')
    P('')

    # ---------- D. 3 two-arg sites ----------
    P('D. Sites a 2 arguments-valeur derives de A0 dans l\'univers signe (scan_ext, jop-step2)')
    for l in open(os.path.join(REPO, 'agents', 'jop-step2', 'out', 'scan_ext.txt')):
        if ' V=2 ' in l:
            P('  ' + l.strip())
    P('  (les 3 seuls sites V=2 ; 0 site V>=3 ; 428 sites bl 0x1a00... dont 3 seulement V=2)')
    P('')

    # ---------- E. loader / archive ----------
    P('E. Autres stubs sensibles')
    P('  dlopen/dlsym 0x1a00d5170/0x1a00d3240 : unique fonction 0x19e8032e4 (120 o, NON cible signee, hors closure) ;')
    P('    dlopen("/usr/lib/libcompression.dylib", 8=RTLD_GLOBAL) puis dlsym compression_stream_init/process/destroy.')
    P('  archive : __sqlite3_apple_archive 0x19e800b18 (6632 o), __sqlite3_apple_unarchive 0x19e8025d8 (3340 o),')
    P('    __sqlite3_apple_archive_type 0x19e800730 (568 o) : exportes, AUCUN slot signe ne les vise, hors closure bl.')
    P('  _write 0x1a00d1370 : 11 sites ; dans la closure : uniquement le wrapper aSyscall.write 0x19e833368 (cible signee).')
    P('    Les autres (0x19e800b18, 0x19e8025d8, 0x19e803550/594/980) sont dans les fonctions archive (hors closure).')
    P('  _pwrite 0x1a00d9440 : 2 sites : wrapper 0x19e833394 (cible signee) et 0x19e83780c (closure, pwrite de 4 o interne).')
    P('  _open 0x1a00d04f0 : 7 fonctions ; closure/targets : wrapper 0x19e8332ec, 0x19e8334c0, 0x19e834784 ;')
    P('    non closure : archive 0x19e800b18/0x19e8025d8/0x19e800730/0x19e803980.')
    P('  ___mac_syscall 0x1a00f8430 : site 0x19e795804 dans unixOpen 0x19e794bdc (cible signee) :')
    P('    __mac_syscall("vnguard", 1, &args) = controle MAC du noyau (vnode guard), argv fixe.')
    P('  _sandbox_check 0x1a00d08f0 : site 0x19e83a568 dans 0x19e83a3b8 (closure via 0x19e7949d4) : sandbox_check(...,"file-read-metadata").')
    P('  _csops 0x1a00f84a0 : 0x19e856194 dans 0x19e856158 (hors closure) : verification de signature interne (os_variant).')
    P('  _vm_deallocate 0x1a00db260 : sites 0x19e7e8378 et 0x19e7e861c dans 0x19e7e80e0 (cible signee, slot 0x1e41545a8) :')
    P('    vm_deallocate(*mach_task_self, [x20+0x18], [x19+8]) = liberateur memoire interne (tas VDBE).')
    P('  _vm_allocate 0x1a00f86a0 : 0x19e7ab5b4 dans 0x19e7ab330 (cible signee, slot 0x1e4154588) : allocateur interne.')
    P('  _fseek 0x1a00d9120 : site 0x19e92e8c8 dans 0x19e92e860 (cible signee, slot 0x1ef3ab270, table CSV) :')
    P('    fseek(FILE*=[x19+8], off=[x20+0x28], 0) ; module CSV (0x19e92d15c, 0x19e92e44c...) : fopen("rb") en 0x19e92ed08.')
    P('  _fopen 0x1a00cf4c0 : 3 fonctions (CSV 0x19e92ec68 [closure] ; sqllog 0x19e92fb90/0x19e930058 [hors closure]).')
    P('  _copyfile 0x1a00d8f80 : 0x19e820568 (hors closure). _fcopyfile 0x1a00f8500 : 0x19e7f87d8 (xFileControl, op 101 "replace database").')
    P('  _mkstemp 0x1a00f85d0 : xFileControl 0x19e7f7614/0x19e7f871c (truncate/replace database) + archive 0x19e800b18.')
    P('')

    # ---------- F. counts ----------
    tgt = set()
    for l in open(os.path.join(REPO, 'agents', 'jop-step2', 'out', 'scan_ext.txt')):
        m = re.match(r'T=(0x[0-9a-f]+)', l)
        if m:
            tgt.add(int(m.group(1), 16))
    P('F. Comptes : %d cibles signees libsqlite3 (auth_div0.tsv, owner libsqlite3) ; %d T avec appels de stubs (scan_ext).' % (
        521, len(tgt)))
    txt = '\n'.join(L) + '\n'
    open(os.path.join(OUT, 'analysis_chain.txt'), 'w').write(txt)
    print(txt)


if __name__ == '__main__':
    main()
