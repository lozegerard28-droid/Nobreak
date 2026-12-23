#!/usr/bin/env python3
"""Build sqlite3_trace.c from the 3.54.0 amalgamation with allocation/FTS5 tracing.

Log lines (stderr, enabled when NB_TRACE=1):
  NBALLOC seq=<n> op=M|F|R ...     every sqlite3MemMalloc/Free/Realloc
  NBFTSDATA ...                    fts5DataRead allocations
  NBMERGE start/end/OVERFLOW ...   fts5MergePrefixLists
"""
import pathlib

SRC = pathlib.Path("/tmp/heap-prim/sqlite-amalgamation-3540000/sqlite3.c")
DST = pathlib.Path("/tmp/heap-prim/sqlite3_trace.c")
s = SRC.read_text()


def rep(old, new):
    global s
    assert s.count(old) == 1, (s.count(old), old[:80])
    s = s.replace(old, new)


rep(
    """static void *sqlite3MemMalloc(int nByte){
#ifdef SQLITE_MALLOCSIZE
  void *p;
  testcase( ROUND8(nByte)==nByte );
""",
    """/* NB instrumentation (heap-prim subagent) */
static int nb_trace = -1;
static int nb_seq = 0;
#define NB_TR(...) do { \\
  if( nb_trace<0 ){ const char *e_ = getenv("NB_TRACE"); nb_trace = (e_ && e_[0] && e_[0]!='0'); } \\
  if( nb_trace ) fprintf(stderr, __VA_ARGS__); \\
} while(0)

static void *sqlite3MemMalloc(int nByte){
#ifdef SQLITE_MALLOCSIZE
  void *p;
  testcase( ROUND8(nByte)==nByte );
""")

rep(
    """  testcase( ROUND8(nByte)!=nByte );
  p = SQLITE_MALLOC( nByte+8 );
  if( p ){
    p[0] = nByte;
    p++;
  }else{
""",
    """  testcase( ROUND8(nByte)!=nByte );
  p = SQLITE_MALLOC( nByte+8 );
  if( p ){
    p[0] = nByte;
    p++;
    NB_TR("NBALLOC seq=%d op=M ptr=%p size=%d raw=%p\\n", ++nb_seq, (void*)p, nByte, (void*)(p-1));
  }else{
""")

rep(
    """  sqlite3_int64 *p = (sqlite3_int64*)pPrior;
  assert( pPrior!=0 );
  p--;
  SQLITE_FREE(p);
""",
    """  sqlite3_int64 *p = (sqlite3_int64*)pPrior;
  assert( pPrior!=0 );
  p--;
  NB_TR("NBALLOC seq=%d op=F ptr=%p size=%lld raw=%p\\n", ++nb_seq, pPrior, (long long)p[0], (void*)p);
  SQLITE_FREE(p);
""")

rep(
    """  p--;
  p = SQLITE_REALLOC(p, nByte+8 );
  if( p ){
    p[0] = nByte;
    p++;
  }else{
""",
    """  p--;
  p = SQLITE_REALLOC(p, nByte+8 );
  if( p ){
    p[0] = nByte;
    p++;
    NB_TR("NBALLOC seq=%d op=R new=%p size=%d raw=%p old=%p\\n", ++nb_seq, (void*)p, nByte, (void*)(p-1), pPrior);
  }else{
""")

rep(
    """  if( sqlite3Fts5BufferSize(&p->rc, &out, nOut) ) return;

  while( pHead ){
""",
    """  if( sqlite3Fts5BufferSize(&p->rc, &out, nOut) ) return;
  NB_TR("NBMERGE start nBuf=%d nOut=%d out=%p nSpace=%d p1=%p p1n=%d\\n", nBuf, nOut, (void*)out.p, out.nSpace, (void*)p1->p, p1->n);
  { int nb_i; for(nb_i=0; nb_i<nBuf; nb_i++) NB_TR("NBMERGE input aBuf[%d].n=%d\\n", nb_i, aBuf[nb_i].n); }

  while( pHead ){
""")

rep(
    """      PrefixMerger *pThis = pHead;
      Fts5DoclistIter *pI = &pThis->iter;
      fts5BufferSafeAppendBlob(&out, pI->aPoslist, pI->nPoslist+pI->nSize);
""",
    """      PrefixMerger *pThis = pHead;
      Fts5DoclistIter *pI = &pThis->iter;
      {
        int nb_len = pI->nPoslist + pI->nSize;
        NB_TR("NBMERGE copy rowid=%lld out.n=%d nSpace=%d len=%d nPoslist=%d nSize=%d aPoslist=%p%s\\n",
              (long long)iLastRowid, out.n, out.nSpace, nb_len, pI->nPoslist, pI->nSize,
              (void*)pI->aPoslist, (out.n + nb_len > out.nSpace ? " OVERFLOW" : ""));
        if( out.n + nb_len > out.nSpace ){
          int nb_j;
          NB_TR("NBMERGE OVERFLOW rowid=%lld out.n=%d nSpace=%d len=%d bytes:",
                (long long)iLastRowid, out.n, out.nSpace, nb_len);
          for(nb_j=0; nb_j<nb_len && nb_j<1024; nb_j++) NB_TR(" %02x", pI->aPoslist[nb_j]);
          NB_TR("\\n");
        }
      }
      fts5BufferSafeAppendBlob(&out, pI->aPoslist, pI->nPoslist+pI->nSize);
""")

rep(
    """      int iFree;
      if( p->rc==SQLITE_OK ){
        s.xMerge(p, &s.doclist, s.nMerge, &s.aBuf[i]);
      }
""",
    """      int iFree;
      if( p->rc==SQLITE_OK ){
        int nb_j;
        NB_TR("NBFORMERGE i=%d doclist.n=%d nSpace=%d p=%p aBuf:", i, s.doclist.n, s.doclist.nSpace, (void*)s.doclist.p);
        for(nb_j=i; nb_j<i+s.nMerge; nb_j++) NB_TR(" %d", s.aBuf[nb_j].n);
        NB_TR("\\n");
        s.xMerge(p, &s.doclist, s.nMerge, &s.aBuf[i]);
        NB_TR("NBFORMERGE done i=%d doclist.n=%d nSpace=%d p=%p\\n", i, s.doclist.n, s.doclist.nSpace, (void*)s.doclist.p);
      }
""")

rep(
    """      pHead = pSave;
      for(i=0; i<nBuf+1; i++){
""",
    """      NB_TR("NBMERGE mergedrow rowid=%lld out.n=%d tmp.n=%d nTail=%d nMerge=%d\\n", (long long)iLastRowid, out.n, tmp.n, nTail, nMerge);
      pHead = pSave;
      for(i=0; i<nBuf+1; i++){
""")

rep(
    """  fts5BufferFree(p1);
  fts5BufferFree(&tmp);
  memset(&out.p[out.n], 0, FTS5_DATA_ZERO_PADDING);
  *p1 = out;
}
""",
    """  NB_TR("NBMERGE end out.n=%d nSpace=%d out.p=%p\\n", out.n, out.nSpace, (void*)out.p);
  fts5BufferFree(p1);
  fts5BufferFree(&tmp);
  memset(&out.p[out.n], 0, FTS5_DATA_ZERO_PADDING);
  *p1 = out;
}
""")

rep(
    """      pRet = (Fts5Data*)sqlite3_malloc64(nAlloc);
      if( pRet ){
        pRet->nn = nByte;
        pRet->szLeaf = 0;
        aOut = pRet->p = (u8*)pRet + szData;
""",
    """      pRet = (Fts5Data*)sqlite3_malloc64(nAlloc);
      if( pRet ){
        pRet->nn = nByte;
        pRet->szLeaf = 0;
        aOut = pRet->p = (u8*)pRet + szData;
        NB_TR("NBFTSDATA rowid=%lld pRet=%p nByte=%lld nAlloc=%lld data=%p\\n", (long long)iRowid, (void*)pRet, (long long)nByte, (long long)nAlloc, (void*)aOut);
""")

DST.write_text(s)
print("wrote", DST, len(s))
