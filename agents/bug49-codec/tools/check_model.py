#!/usr/bin/env python3
"""check_model.py [stock.err] - rejoue le PoC amont 2.2 dans model.py et compare
aux traces [T]/[P]/[M]/[C]/[E] du binaire sqlite3_trace_asan."""
import re
import sys

from model import phrase_merge, poslist_merge, near_merge, skip_poslist, put_varint, get_varint, skip_columnlist

ERR = sys.argv[1] if len(sys.argv) > 1 else "/tmp/bug49-codec/stock.err"
txt = open(ERR, errors="replace").read()
docs = re.findall(r"\[T\] doclist n=(\d+) hex=([0-9a-f]+)", txt)
assert len(docs) == 2, len(docs)
d1 = bytes.fromhex(docs[0][1])
d2 = bytes.fromhex(docs[1][1])
print("doclist lengths", len(d1), len(d2))
# pList = apres le varint docid (0x01)
plA = d1[1:]
plB = d2[1:]
nA, nB = len(plA), len(plB)

aTmp_size = (nA + nB) * 2 + 10

# --- trim 1 : phrase B (nList 345), paPoslist = A (nList 342)
ev = []
outB, res1, aTmp, cc, warn = near_merge(aTmp_size, 11, 11, plA, plB, ev)
pms = [e for e in ev if e.kind == "PM"]
print("trim1 res=%d written=%d PM=%s" % (res1, len(outB), [(e.tok, e.sl, len(e.out)) for e in pms]))
assert res1 == 1 and len(outB) == 333, len(outB)
assert [len(e.out) for e in pms] == [330, 331], [len(e.out) for e in pms]
nNew = len(outB) - 1
plB_t = outB[:nNew] + b"\x00"   # ce que voit la 2e nearTrim (0x00 final)

# --- trim 2 : phrase A (nList 342), paPoslist = B (nList 332)
ev2 = []
outA, res2, aTmp2, cc2, warn2 = near_merge(aTmp_size, 11, 11, plB_t, plA, ev2)
pms2 = [e for e in ev2 if e.kind == "PM"]
print("trim2 res=%d written=%d PM=%s" % (res2, len(outA), [(e.tok, e.sl, len(e.out)) for e in pms2]))
print("aTmp (PM1) len=%d (data) + term ; PM2 len=%d" % (len(pms2[0].out), len(pms2[1].out)))
print("colcopies:", cc2)
# trace attendue : PM out len=330 / 330 ; merge iter col1=7 col2=2147483647 off1=5 off2=330 out=330 ; colcopy n=323 src=7
exp = dict(pm1=330, pm2=330, ncopy=323, srcoff=7, out_before=330)
print("EXPECTED", exp)
ok = (len(pms2[0].out) == exp["pm1"] and len(pms2[1].out) == exp["pm2"]
      and cc2 and cc2[0][0] == exp["srcoff"] and cc2[0][1] == exp["ncopy"])
print("MATCH" if ok else "MISMATCH")
# details de la sortie bug 49 : dst = 1 + out_before + header
print("outA hex (first 80):", outA[:80].hex())
