#!/usr/bin/env python3
"""Patch a copy of the SQLite 3.53.0 amalgamation with stderr traces for the
CVE-2026-119372 lab study (Fts3SegReader alloc/free, snippet advance, poslist cache).

Usage: patch_dbg.py <in sqlite3.c> <out sqlite3.c>
The patched copy is built by build_dbg.sh (sim_353_dbg / sim_353_dbg_asan).
"""
import sys

src, dst = sys.argv[1], sys.argv[2]
s = open(src, encoding="latin1").read()


def sub(old, new):
    global s
    assert s.count(old) == 1, "anchor count %d: %r" % (s.count(old), old[:60])
    s = s.replace(old, new, 1)


# 0. stdio + helper macro
sub("#include <stdarg.h>     /* Needed for the definition of va_list */\n",
    "#include <stdarg.h>     /* Needed for the definition of va_list */\n"
    "#include <stdio.h>\n"
    "#define NBDBG(...) fprintf(stderr, \"[dbg] \" __VA_ARGS__)\n")

# 1. sqlite3Fts3SegReaderNew: log the allocation (address, requested size, nRoot)
sub("""  pReader = (Fts3SegReader *)sqlite3_malloc64(sizeof(Fts3SegReader) + nExtra);
  if( !pReader ){
    return SQLITE_NOMEM;
  }
  memset(pReader, 0, sizeof(Fts3SegReader));
""",
"""  pReader = (Fts3SegReader *)sqlite3_malloc64(sizeof(Fts3SegReader) + nExtra);
  if( !pReader ){
    return SQLITE_NOMEM;
  }
  memset(pReader, 0, sizeof(Fts3SegReader));
  NBDBG("SEGNEW p=%p alloc=%zu nRoot=%d iStart=%lld iEnd=%lld\\n",
        (void*)pReader, sizeof(Fts3SegReader)+(size_t)nExtra, nRoot,
        (long long)iStartLeaf, (long long)iEndLeaf);
""")

# 2. sqlite3Fts3SegReaderFree: log the reader before freeing it
sub("""SQLITE_PRIVATE void sqlite3Fts3SegReaderFree(Fts3SegReader *pReader){
  if( pReader ){
    sqlite3_free(pReader->zTerm);
""",
"""SQLITE_PRIVATE void sqlite3Fts3SegReaderFree(Fts3SegReader *pReader){
  if( pReader ){
    NBDBG("SEGFREE p=%p rootOnly=%d aNode=%p nNode=%d\\n",
          (void*)pReader, (int)pReader->rootOnly, (void*)pReader->aNode, pReader->nNode);
    sqlite3_free(pReader->zTerm);
""")

# 3. fts3SnippetAdvance: entry log + per-iteration byte value (single byte only)
sub("""static void fts3SnippetAdvance(char **ppIter, i64 *piIter, int iNext){
  char *pIter = *ppIter;
  if( pIter ){
    i64 iIter = *piIter;

    while( iIter<iNext ){
      if( 0==(*pIter & 0xFE) ){
""",
"""static void fts3SnippetAdvance(char **ppIter, i64 *piIter, int iNext){
  char *pIter = *ppIter;
  if( pIter ){
    i64 iIter = *piIter;
    NBDBG("ADV pIter=%p iIter=%lld iNext=%d byte0=%02x\\n",
          (void*)pIter, (long long)iIter, iNext, (unsigned char)pIter[0]);

    while( iIter<iNext ){
      NBDBG("ADVLOOP pIter=%p iIter=%lld byte=%02x\\n",
            (void*)pIter, (long long)iIter, (unsigned char)*pIter);
      if( 0==(*pIter & 0xFE) ){
""")

# 4. fts3SnippetFindPositions: log the cached pList / pHead / iHead
sub("""  if( pCsr ){
    i64 iFirst = 0;
    pPhrase->pList = pCsr;
""",
"""  NBDBG("FINDPOS iPhrase=%d pCsr=%p\\n", iPhrase, (void*)pCsr);
  if( pCsr ){
    i64 iFirst = 0;
    pPhrase->pList = pCsr;
""")
sub("""      pPhrase->iHead = iFirst;
      pPhrase->iTail = iFirst;
    }""",
"""      pPhrase->iHead = iFirst;
      pPhrase->iTail = iFirst;
      NBDBG("FINDPOS iPhrase=%d pHead=%p iHead=%lld\\n",
            iPhrase, (void*)pPhrase->pHead, (long long)iFirst);
    }""")

# 5. fts3EvalInvalidatePoslist: log the freed pList (when bFreeList is set)
sub("""static void fts3EvalInvalidatePoslist(Fts3Phrase *pPhrase){
  if( pPhrase->doclist.bFreeList ){
    sqlite3_free(pPhrase->doclist.pList);
  }""",
"""static void fts3EvalInvalidatePoslist(Fts3Phrase *pPhrase){
  if( pPhrase->doclist.bFreeList ){
    NBDBG("INVALIDATE pList=%p\\n", (void*)pPhrase->doclist.pList);
    sqlite3_free(pPhrase->doclist.pList);
  }""")

open(dst, "w", encoding="latin1").write(s)
print("patched ->", dst)
