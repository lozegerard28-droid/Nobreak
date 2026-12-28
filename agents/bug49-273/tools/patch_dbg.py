#!/usr/bin/env python3
"""patch_dbg.py <sqlite3.c 3.54.0> <out sqlite3.c>

Instrumentation [T] de SQLite 3.54.0 pour le bug 49 (d829805113, FTS3 NEAR) :
  - fts3TermSelectMerge : taille et adresse du tampon aaOutput[0]
  - fts3EvalNearTrim    : pList/nList/paPoslist/nToken avant et longueur ecrite apres
  - fts3PoslistNearMerge: longueurs produites dans aTmp
  - fts3ColumnlistCopy  : n, dst, src et 24 premiers octets copies (le debordement)
Usage : python3 tools/patch_dbg.py sqlite-amalgamation-3540000/sqlite3.c $W/sqlite3_354_dbg.c
"""
import sys

s = open(sys.argv[1]).read()


def rep(old, new):
    global s
    assert s.count(old) == 1, (s.count(old), old[:70])
    s = s.replace(old, new)


# 1. fts3ColumnlistCopy (uniquement la copie avec pp != NULL)
i = s.index("static void fts3ColumnlistCopy(char **pp, char **ppPoslist){")
j = s.index("memcpy(p, *ppPoslist, n);", i)
trace = (
    'fprintf(stderr, "[T] colcopy n=%d dst=%p src=%p hex=", n, (void*)p, (void*)*ppPoslist); '
    '{int _k; for(_k=0;_k<24&&_k<n;_k++) fprintf(stderr, "%02x", (unsigned char)(*ppPoslist)[_k]);} '
    'fprintf(stderr, "\\n"); '
)
s = s[:j] + trace + s[j:]

# 2. fts3EvalNearTrim : entree + sortie
rep(
    "  p2 = pOut = pPhrase->doclist.pList;\n  res = fts3PoslistNearMerge(\n",
    "  p2 = pOut = pPhrase->doclist.pList;\n"
    '  fprintf(stderr, "[T] nearTrim IN nNear=%d nParam1=%d nParam2=%d pList=%p nList=%d paPoslist=%p pnToken=%d nt=%d\\n",\n'
    "          nNear, nParam1, nParam2, (void*)pPhrase->doclist.pList, pPhrase->doclist.nList, (void*)*paPoslist, *pnToken, pPhrase->nToken);\n"
    "  res = fts3PoslistNearMerge(\n",
)
rep(
    "  );\n  if( res ){\n    nNew = (int)(pOut - pPhrase->doclist.pList) - 1;",
    "  );\n"
    '  fprintf(stderr, "[T] nearTrim OUT res=%d written=%ld\\n", res, (long)(pOut - pPhrase->doclist.pList));\n'
    "  if( res ){\n    nNew = (int)(pOut - pPhrase->doclist.pList) - 1;",
)

# 3. fts3PoslistNearMerge : longueurs dans aTmp
rep(
    "  fts3PoslistPhraseMerge(&pTmp2, nLeft, 1, 0, pp2, pp1);\n  if( pTmp1!=aTmp && pTmp2!=aTmp2 ){",
    "  fts3PoslistPhraseMerge(&pTmp2, nLeft, 1, 0, pp2, pp1);\n"
    '  fprintf(stderr, "[T] nearMerge aTmp=%p len1=%ld len2=%ld\\n", (void*)aTmp, (long)(pTmp1-aTmp), (long)(pTmp2-aTmp2));\n'
    "  if( pTmp1!=aTmp && pTmp2!=aTmp2 ){",
)

# 4. fts3TermSelectMerge : allocation aaOutput[0]
rep(
    "    pTS->aaOutput[0] = sqlite3_malloc64((i64)nDoclist + FTS3_VARINT_MAX + 1);\n    pTS->anOutput[0] = nDoclist;",
    "    pTS->aaOutput[0] = sqlite3_malloc64((i64)nDoclist + FTS3_VARINT_MAX + 1);\n"
    '    fprintf(stderr, "[T] TermSelectMerge alloc nDoclist=%d size=%d ptr=%p\\n", nDoclist, nDoclist + FTS3_VARINT_MAX + 1, (void*)pTS->aaOutput[0]);\n'
    "    pTS->anOutput[0] = nDoclist;",
)

open(sys.argv[2], "w").write(s)
print("patched")
