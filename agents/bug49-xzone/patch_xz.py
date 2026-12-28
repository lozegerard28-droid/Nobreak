#!/usr/bin/env python3
"""patch_xz.py <sqlite3.c 3.54.0> <out.c>

Bug49-xzone lab: XZone allocator routing + bug 49 instrumentation.

Derived from agents/fts5-filter/patch_sim_xz.py (same idea: SQLITE_MALLOC ->
nb_malloc, exact-size requests, SQLITE_MALLOCSIZE defined like the Apple 27.3
libsqlite3 build).  FTS5 markers were dropped; bug 49 markers are added:

  - fts3TermSelectMerge : NB49 alloc aaOutput0 (req = nDoclist + 11) + nb_tag
  - fts3EvalNearTest    : NB49 alloc aTmp (req = nTmp*2 + 10) + nb_tag
  - fts3EvalNearTrim    : NB49 nearTrim IN/OUT (pList, nList, paPoslist)
  - fts3PoslistNearMerge: NB49 nearMerge (len1, len2 in aTmp)
  - fts3ColumnlistCopy  : nb_report_write("colcopy", dst, n, src) before memcpy
  - growOpArray         : NB49 aOp (ptr, nOpAlloc) + nb_tag("aOp")

Usage: patch_xz.py <sqlite3.c> <out.c>
"""
import pathlib
import sys

src = pathlib.Path(sys.argv[1])
dst = pathlib.Path(sys.argv[2])
s = src.read_text()


def rep(old, new):
    global s
    n = s.count(old)
    assert n == 1, (n, old[:120])
    s = s.replace(old, new)


# --- allocator routing (same two replacements as fts5-filter/patch_sim_xz.py)
rep(
    "#ifdef SQLITE_SYSTEM_MALLOC\n#if defined(__APPLE__) && !defined(SQLITE_WITHOUT_ZONEMALLOC)\n",
    "#include \"xz_sim.h\"\n\n#ifdef SQLITE_SYSTEM_MALLOC\n#if defined(__APPLE__) && !defined(SQLITE_WITHOUT_ZONEMALLOC)\n",
)

rep(
    """#define SQLITE_MALLOC(x)             malloc(x)
#define SQLITE_FREE(x)               free(x)
#define SQLITE_REALLOC(x,y)          realloc((x),(y))
""",
    """#define SQLITE_MALLOC(x)             nb_malloc(x)
#define SQLITE_FREE(x)               nb_free(x)
#define SQLITE_REALLOC(x,y)          nb_realloc((x),(y))
#define SQLITE_MALLOCSIZE(x)         nb_size(x)
""",
)

# --- fts3TermSelectMerge : aaOutput[0] allocation
rep(
    """    pTS->aaOutput[0] = sqlite3_malloc64((i64)nDoclist + FTS3_VARINT_MAX + 1);
    pTS->anOutput[0] = nDoclist;
""",
    """    pTS->aaOutput[0] = sqlite3_malloc64((i64)nDoclist + FTS3_VARINT_MAX + 1);
    NB_TR("NB49 alloc aaOutput0 ptr=%p req=%lld nDoclist=%d\\n",
          (void*)pTS->aaOutput[0], (long long)(nDoclist + FTS3_VARINT_MAX + 1), nDoclist);
    nb_tag(pTS->aaOutput[0], "aaOut");
    pTS->anOutput[0] = nDoclist;
""",
)

# --- fts3EvalNearTest : aTmp allocation
rep(
    """    aTmp = sqlite3_malloc64(nTmp*2 + FTS3_VARINT_MAX);
    if( !aTmp ){
""",
    """    aTmp = sqlite3_malloc64(nTmp*2 + FTS3_VARINT_MAX);
    NB_TR("NB49 alloc aTmp ptr=%p req=%lld\\n", (void*)aTmp,
          (long long)(nTmp*2 + FTS3_VARINT_MAX));
    nb_tag(aTmp, "aTmp");
    if( !aTmp ){
""",
)

# --- fts3EvalNearTrim : IN / OUT trace
rep(
    """  p2 = pOut = pPhrase->doclist.pList;
  res = fts3PoslistNearMerge(
    &pOut, aTmp, nParam1, nParam2, paPoslist, &p2
  );
  if( res ){
""",
    """  p2 = pOut = pPhrase->doclist.pList;
  NB_TR("NB49 nearTrim IN nNear=%d nParam1=%d nParam2=%d pList=%p nList=%d paPoslist=%p pnToken=%d\\n",
        nNear, nParam1, nParam2, (void*)pPhrase->doclist.pList,
        pPhrase->doclist.nList, (void*)*paPoslist, *pnToken);
  res = fts3PoslistNearMerge(
    &pOut, aTmp, nParam1, nParam2, paPoslist, &p2
  );
  NB_TR("NB49 nearTrim OUT res=%d written=%ld\\n", res,
        (long)(pOut - pPhrase->doclist.pList));
  if( res ){
""",
)

# --- fts3PoslistNearMerge : lengths produced in aTmp
rep(
    """  fts3PoslistPhraseMerge(&pTmp2, nLeft, 1, 0, pp2, pp1);
  if( pTmp1!=aTmp && pTmp2!=aTmp2 ){
""",
    """  fts3PoslistPhraseMerge(&pTmp2, nLeft, 1, 0, pp2, pp1);
  NB_TR("NB49 nearMerge aTmp=%p len1=%ld len2=%ld\\n", (void*)aTmp,
        (long)(pTmp1-aTmp), (long)(pTmp2-aTmp2));
  if( pTmp1!=aTmp && pTmp2!=aTmp2 ){
""",
)

# --- fts3ColumnlistCopy : report the copy (the overflowing write)
# (the same four lines also exist in fts3PoslistCopy just above: anchor on
# the function name first)
i = s.index("static void fts3ColumnlistCopy(char **pp, char **ppPoslist){")
j = s.index("    memcpy(p, *ppPoslist, n);\n", i)
s = s[:j] + '    nb_report_write("colcopy", p, (size_t)n, *ppPoslist);\n' + s[j:]

# --- growOpArray : tag the Vdbe aOp array (1000 bytes = 25 * 40 on first grow)
rep(
    """  if( pNew ){
    v->nOpAlloc = sqlite3DbMallocSize(p->db, pNew)/sizeof(Op);
    v->aOp = pNew;
  }
""",
    """  if( pNew ){
    v->nOpAlloc = sqlite3DbMallocSize(p->db, pNew)/sizeof(Op);
    v->aOp = pNew;
    NB_TR("NB49 aOp ptr=%p nOpAlloc=%d\\n", (void*)v->aOp, (int)v->nOpAlloc);
    nb_tag(v->aOp, "aOp");
  }
""",
)

dst.write_text(s)
print("wrote", dst, len(s))
