#!/usr/bin/env python3
"""patch_trace.py <sqlite3.c 3.54.0> <out sqlite3.c>

Instrumentation [T] de SQLite 3.54.0 pour le bug 49 (d829805113, FTS3 NEAR),
sous-agent bug49-codec (vague 27). Traces sur stderr :
  [T] doclist   : nDoclist + hex (fts3TermSelectMerge)
  [P] PM       : sortie de fts3PoslistPhraseMerge (nToken, isSaveLeft, isExact,
                 longueur produite, hex du tampon produit)
  [N] nearMerge: aiguillage de fts3PoslistNearMerge (2 sorties non vides ?)
  [M] iter/end : boucle de fts3PoslistMerge (col1, col2, offsets dans aTmp/aTmp2,
                 offset de sortie)
  [C] colcopy  : fts3ColumnlistCopy (n, src, dst, hex)
  [E] nearTrim : entree/sortie de fts3EvalNearTrim (pList, nList, etc.)

Usage : python3 tools/patch_trace.py sqlite-amalgamation-3540000/sqlite3.c $W/sqlite3_trace.c
"""
import sys

s = open(sys.argv[1]).read()


def rep(old, new, count=1):
    global s
    n = s.count(old)
    assert n == count, (n, count, old[:80])
    s = s.replace(old, new)


# 1. fts3ColumnlistCopy : trace de la copie avec pp != NULL
rep(
    "  if( pp ){\n"
    "    int n = (int)(pEnd - *ppPoslist);\n"
    "    char *p = *pp;\n"
    "    memcpy(p, *ppPoslist, n);\n"
    "    p += n;\n"
    "    *pp = p;\n"
    "  }\n"
    "  *ppPoslist = pEnd;\n"
    "}\n"
    "\n"
    "/*\n"
    "** When this function is called, *ppPoslist is assumed to point to the\n"
    "** start of a column-list.",
    "  if( pp ){\n"
    "    int n = (int)(pEnd - *ppPoslist);\n"
    "    char *p = *pp;\n"
    "    fprintf(stderr, \"[C] colcopy n=%d src=%p dst=%p hex=\", n, (void*)*ppPoslist, (void*)p);\n"
    "    {int _k; for(_k=0;_k<n&&_k<128;_k++) fprintf(stderr, \"%02x\", (unsigned char)(*ppPoslist)[_k]);}\n"
    "    fprintf(stderr, \"\\n\");\n"
    "    memcpy(p, *ppPoslist, n);\n"
    "    p += n;\n"
    "    *pp = p;\n"
    "  }\n"
    "  *ppPoslist = pEnd;\n"
    "}\n"
    "\n"
    "/*\n"
    "** When this function is called, *ppPoslist is assumed to point to the\n"
    "** start of a column-list.",
)

# 1b. fts3ColumnlistCopy (la VRAIE fonction, ancre sur "while( 0xFE")
rep(
    "  while( 0xFE & (*pEnd | c) ){\n"
    "    c = *pEnd++ & 0x80;\n"
    "    testcase( c!=0 && ((*pEnd)&0xfe)==0 );\n"
    "  }\n"
    "  if( pp ){\n"
    "    int n = (int)(pEnd - *ppPoslist);\n"
    "    char *p = *pp;\n"
    "    memcpy(p, *ppPoslist, n);\n",
    "  while( 0xFE & (*pEnd | c) ){\n"
    "    c = *pEnd++ & 0x80;\n"
    "    testcase( c!=0 && ((*pEnd)&0xfe)==0 );\n"
    "  }\n"
    "  if( pp ){\n"
    "    int n = (int)(pEnd - *ppPoslist);\n"
    "    char *p = *pp;\n"
    "    fprintf(stderr, \"[C] colcopy n=%d src=%p dst=%p hex=\", n, (void*)*ppPoslist, (void*)p);\n"
    "    {int _k; for(_k=0;_k<n&&_k<128;_k++) fprintf(stderr, \"%02x\", (unsigned char)(*ppPoslist)[_k]);}\n"
    "    fprintf(stderr, \"\\n\");\n"
    "    memcpy(p, *ppPoslist, n);\n",
)

# 2. fts3PoslistPhraseMerge : pStart + trace de sortie
rep(
    "  char **pp1,                     /* IN/OUT: Left input list */\n"
    "  char **pp2                      /* IN/OUT: Right input list */\n"
    "){\n"
    "  char *p = *pp;\n"
    "  char *p1 = *pp1;\n"
    "  char *p2 = *pp2;\n"
    "  int iCol1 = 0;\n"
    "  int iCol2 = 0;\n"
    "\n"
    "  /* Never set both isSaveLeft and isExact for the same invocation. */\n"
    "  assert( isSaveLeft==0 || isExact==0 );\n"
    "\n"
    "  assert_fts3_nc( p!=0 && *p1!=0 && *p2!=0 );\n",
    "  char **pp1,                     /* IN/OUT: Left input list */\n"
    "  char **pp2                      /* IN/OUT: Right input list */\n"
    "){\n"
    "  char *p = *pp;\n"
    "  char *pStart = p;\n"
    "  char *p1 = *pp1;\n"
    "  char *p2 = *pp2;\n"
    "  int iCol1 = 0;\n"
    "  int iCol2 = 0;\n"
    "\n"
    "  /* Never set both isSaveLeft and isExact for the same invocation. */\n"
    "  assert( isSaveLeft==0 || isExact==0 );\n"
    "\n"
    "  fprintf(stderr, \"[P] PM in tok=%d sl=%d ex=%d pStart=%p p1=%p p2=%p\\n\", nToken, isSaveLeft, isExact, (void*)pStart, (void*)p1, (void*)p2);\n"
    "  assert_fts3_nc( p!=0 && *p1!=0 && *p2!=0 );\n",
)

rep(
    "  if( *pp==p ){\n"
    "    return 0;\n"
    "  }\n"
    "  *p++ = 0x00;\n"
    "  *pp = p;\n"
    "  return 1;\n"
    "}\n"
    "\n"
    "/*\n"
    "** Merge two position-lists as required by the NEAR operator. The argument",
    "  if( *pp==p ){\n"
    "    fprintf(stderr, \"[P] PM out tok=%d sl=%d ex=%d len=0\\n\", nToken, isSaveLeft, isExact);\n"
    "    return 0;\n"
    "  }\n"
    "  fprintf(stderr, \"[P] PM out tok=%d sl=%d ex=%d len=%ld hex=\", nToken, isSaveLeft, isExact, (long)(p - pStart));\n"
    "  {long _k; for(_k=0;_k<(p-pStart)&&_k<512;_k++) fprintf(stderr, \"%02x\", (unsigned char)pStart[_k]);}\n"
    "  fprintf(stderr, \"\\n\");\n"
    "  *p++ = 0x00;\n"
    "  *pp = p;\n"
    "  return 1;\n"
    "}\n"
    "\n"
    "/*\n"
    "** Merge two position-lists as required by the NEAR operator. The argument",
)

# 3. fts3PoslistMerge : bases + trace par iteration + fin
rep(
    "  char *p = *pp;\n"
    "  char *p1 = *pp1;\n"
    "  char *p2 = *pp2;\n"
    "\n"
    "  while( *p1 || *p2 ){\n"
    "    int iCol1;         /* The current column index in pp1 */\n"
    "    int iCol2;         /* The current column index in pp2 */\n",
    "  char *p = *pp;\n"
    "  char *p0 = p;\n"
    "  char *s1 = *pp1;\n"
    "  char *s2 = *pp2;\n"
    "  char *p1 = *pp1;\n"
    "  char *p2 = *pp2;\n"
    "\n"
    "  fprintf(stderr, \"[M] merge in p=%p s1=%p s2=%p\\n\", (void*)p0, (void*)s1, (void*)s2);\n"
    "  while( *p1 || *p2 ){\n"
    "    int iCol1;         /* The current column index in pp1 */\n"
    "    int iCol2;         /* The current column index in pp2 */\n",
)

rep(
    "    if( iCol1==iCol2 ){\n"
    "      sqlite3_int64 i1 = 0;       /* Last position from pp1 */\n",
    "    fprintf(stderr, \"[M] iter col1=%d col2=%d off1=%ld off2=%ld out=%ld\\n\", iCol1, iCol2, (long)(p1-s1), (long)(p2-s2), (long)(p-p0));\n"
    "    if( iCol1==iCol2 ){\n"
    "      sqlite3_int64 i1 = 0;       /* Last position from pp1 */\n",
)

rep(
    "  *p++ = POS_END;\n"
    "  *pp = p;\n"
    "  *pp1 = p1 + 1;\n"
    "  *pp2 = p2 + 1;\n"
    "  return SQLITE_OK;\n"
    "}\n"
    "\n"
    "/*\n"
    "** This function is used to merge two position lists into one.",
    "  fprintf(stderr, \"[M] merge end out=%ld off1=%ld off2=%ld (p1=%02x p2=%02x)\\n\", (long)(p-p0), (long)(p1-s1), (long)(p2-s2), (unsigned char)*p1, (unsigned char)*p2);\n"
    "  *p++ = POS_END;\n"
    "  *pp = p;\n"
    "  *pp1 = p1 + 1;\n"
    "  *pp2 = p2 + 1;\n"
    "  return SQLITE_OK;\n"
    "}\n"
    "\n"
    "/*\n"
    "** This function is used to merge two position lists into one.",
)

# 4. fts3PoslistNearMerge : aiguillage
rep(
    "  if( pTmp1!=aTmp && pTmp2!=aTmp2 ){\n"
    "    fts3PoslistMerge(pp, &aTmp, &aTmp2);\n"
    "  }else if( pTmp1!=aTmp ){\n",
    "  fprintf(stderr, \"[N] nearMerge aTmp=%p len1=%ld len2=%ld branch=(%d,%d)\\n\", (void*)aTmp, (long)(pTmp1-aTmp), (long)(pTmp2-aTmp2), pTmp1!=aTmp, pTmp2!=aTmp2);\n"
    "  if( pTmp1!=aTmp && pTmp2!=aTmp2 ){\n"
    "    fts3PoslistMerge(pp, &aTmp, &aTmp2);\n"
    "  }else if( pTmp1!=aTmp ){\n",
)

# 5. fts3EvalNearTrim : entree / sortie (comme bug49-273, prefixe [E])
rep(
    "  p2 = pOut = pPhrase->doclist.pList;\n"
    "  res = fts3PoslistNearMerge(\n",
    "  p2 = pOut = pPhrase->doclist.pList;\n"
    "  fprintf(stderr, \"[E] nearTrim IN nNear=%d nParam1=%d nParam2=%d pList=%p nList=%d paPoslist=%p pnToken=%d nt=%d\\n\",\n"
    "          nNear, nParam1, nParam2, (void*)pPhrase->doclist.pList, pPhrase->doclist.nList, (void*)*paPoslist, *pnToken, pPhrase->nToken);\n"
    "  res = fts3PoslistNearMerge(\n",
)
rep(
    "  );\n"
    "  if( res ){\n"
    "    nNew = (int)(pOut - pPhrase->doclist.pList) - 1;",
    "  );\n"
    "  fprintf(stderr, \"[E] nearTrim OUT res=%d written=%ld\\n\", res, (long)(pOut - pPhrase->doclist.pList));\n"
    "  if( res ){\n"
    "    nNew = (int)(pOut - pPhrase->doclist.pList) - 1;",
)

# 6. fts3TermSelectMerge : hex du doclist copie
rep(
    "    pTS->aaOutput[0] = sqlite3_malloc64((i64)nDoclist + FTS3_VARINT_MAX + 1);\n"
    "    pTS->anOutput[0] = nDoclist;\n"
    "    if( pTS->aaOutput[0] ){\n"
    "      memcpy(pTS->aaOutput[0], aDoclist, nDoclist);\n",
    "    pTS->aaOutput[0] = sqlite3_malloc64((i64)nDoclist + FTS3_VARINT_MAX + 1);\n"
    "    pTS->anOutput[0] = nDoclist;\n"
    "    fprintf(stderr, \"[T] doclist n=%d hex=\", nDoclist);\n"
    "    {int _k; for(_k=0;_k<nDoclist&&_k<512;_k++) fprintf(stderr, \"%02x\", (unsigned char)aDoclist[_k]);}\n"
    "    fprintf(stderr, \"\\n\");\n"
    "    if( pTS->aaOutput[0] ){\n"
    "      memcpy(pTS->aaOutput[0], aDoclist, nDoclist);\n",
)

open(sys.argv[2], "w").write(s)
print("patched trace ok")
