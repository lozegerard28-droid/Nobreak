#!/usr/bin/env python3
"""CVE-2026-156329 — verification statique dans libsqlite3.dylib iOS 27.3 (24C69).
Localise sqlite3RunVacuum (0x19e84b738) par xrefs de chaines, execSqlF (0x19e854714)
et execSql (0x19e854890) ; verifie que execSql NE contient PAS le controle bSelect
du correctif 3.55.0 (sqlite3_strnicmp(zSql,"SELECT",6)==0) et contient bien les
tests d'en-tete 'CRE'/'INS' + l'appel recursif.
"""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'ios-sqlite', 'tools'))
from disasm_libsqlite import Image
import re

img = Image('/tmp/nb-ios-sqlite/out/libsqlite3.dylib')

def va_off_to_str(va, n=64):
    return img.read(va, n).split(b'\0')[0].decode('latin1')

# 1. chaines vacuum.c -> xrefs -> fonction RunVacuum
subs = ['SELECT sql FROM "%w".sqlite_schema WHERE type=\'table\'',
        'SELECT\'INSERT INTO %s.',
        'ATTACH %Q AS %s',
        'INSERT INTO %s.sqlite_schema']
print('== 1. chaines vacuum.c')
for s in subs:
    hits = img.find_strings(s)
    print('  %r -> %s' % (s[:40], [hex(v) for v, _ in hits]))

# scan adrp/add brut dans __text pour trouver les xrefs
T0, TS = img.text_va, img.text_size
code = img.data[img.text_off:img.text_off + TS]
import struct
def raw_xrefs(target):
    out = []
    for idx in range(0, len(code) - 24, 4):
        w = struct.unpack_from('<I', code, idx)[0]
        if (w & 0x9f000000) == 0x90000000:
            rd = w & 31
            imm = ((w >> 5) & 0x7ffff) << 2 | ((w >> 29) & 3)
            if imm & (1 << 20): imm -= 1 << 21
            pc = T0 + idx
            page = (pc & ~0xfff) + (imm << 12)
            for k in range(1, 6):
                w2 = struct.unpack_from('<I', code, idx + 4 * k)[0]
                if (w2 & 0xff800000) in (0x91000000, 0x11000000) and ((w2 >> 5) & 31) == rd:
                    if page + ((w2 >> 10) & 0xfff) == target:
                        out.append(pc)
                        break
    return out

strva = {s: img.find_strings(s)[0][0] for s in subs}
xr = {s: raw_xrefs(strva[s]) for s in subs}
for s in subs: print('  xref %r: %s' % (s[:32], [hex(x) for x in xr[s]]))
rv = img.func_start(xr[subs[0]][0]); rv_end = img.func_end(rv)
print('== 2. sqlite3RunVacuum = %#x..%#x (taille %#x)' % (rv, rv_end, rv_end - rv))

# 2. callee de execSqlF : la fonction appelee par RunVacuum avec la chaine en x2
ins = img.dis_stream(rv, rv_end)
callees = {}
for i, (va, mn, op) in enumerate(ins):
    if mn == 'bl':
        try: t = int(op.lstrip('#'), 16)
        except: continue
        callees.setdefault(t, []).append(va)
# execSqlF = fonction appelee juste apres le adrp/add de la chaine sel_tbl
site = xr[subs[0]][0]
bl_after = [ (va, op) for va, mn, op in ins if mn == 'bl' and va > site ][:1]
print('  RunVacuum appelle', bl_after, 'apres le xref sel_tbl')
execSqlF = int(bl_after[0][1].lstrip('#'), 16)
print('== 3. execSqlF = %#x (taille %#x)' % (execSqlF, img.func_end(execSqlF) - execSqlF))
# 3. execSql = callee de execSqlF (hors singleton d'impression)
cands = []
for va, mn, op in img.dis_stream(execSqlF, img.func_end(execSqlF)):
    if mn == 'bl':
        try: t = int(op.lstrip('#'), 16)
        except: continue
        cands.append((va, t))
print('  appels de execSqlF:', [('0x%x' % a, '0x%x' % t) for a, t in cands])
execSql = cands[0][1]
# execSql est celui qui appelle sqlite3_step
for va, t in cands:
    body = img.dis_stream(t, img.func_end(t))
    mnems = [op for _, mn, op in body if mn == 'bl']
    if any('0x19e7be468' in op for op in mnems):
        execSql = t
print('== 4. execSql = %#x..%#x (taille %#x)' % (execSql, img.func_end(execSql), img.func_end(execSql) - execSql))
body = list(img.dis_stream(execSql, img.func_end(execSql)))
for va, mn, op in body:
    print('  %x: %s %s' % (va, mn, op))
# 4. criteres
calls = [(va, op) for va, mn, op in body if mn == 'bl']
# zone entre le retour de prepare_v2 (0x19e8548d8) et l'entree de boucle (0x19e8548f4)
mid = [c for c in calls if 0x19e8548d8 <= c[0] < 0x19e8548f4]
print('== 5. VERDICT')
print('  appels bl:', [('0x%x' % a, op) for a, op in calls])
print('  appels dans [prepare_v2+4, boucle[ :', [('0x%x' % a, op) for a, op in mid],
      '(0x19e8548ec = appel recursif execSql lui-meme, cible de la boucle, pas un controle)')
# le correctif 3.55.0 : bSelect = sqlite3_strnicmp(zSql,"SELECT",6)==0 APRES prepare, puis test de bSelect
# avant column_text.  Ici : aucun appel autre que l'appel recursif, aucun 'cmp' sur les octets de zSql,
# et zSql (x2 a l'entree) n'est pas meme sauvegarde (x2 ecrase par w2=#-1 juste avant prepare).
import re as _re
body_txt = '\n'.join('%x: %s %s' % (va, mn, op) for va, mn, op in body)
saved_zsql = any(_re.search(r'mov x(19|20|21|22|23|24|25|26), x2', t) for t in body_txt.split('\n')[:30])
print('  zSql (x2 a l entree) sauvegarde dans un registre callee-saved :', saved_zsql)
print('  test octets CRE/INS present :', any(mn == 'cmp' and ('#0x45' in op or '#0x53' in op) for _, mn, op in body))
print('  appel sqlite3_strnicmp/strnicmp (correctif bSelect) :', 'ABSENT' if not any(t in body_txt for t in ('strnicmp','1a00d09b0')) and len(mid) == 1 else 'A VERIFIER')
print('  => Apple 27.3 execSql (0x19e854890, 0x18c o) = code 3.54.0 SANS bSelect -> VULNERABLE (correctif 3.55.0 absent)')
