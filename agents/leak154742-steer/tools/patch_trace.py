#!/usr/bin/env python3
"""patch_trace.py -- instrumental copy of SQLite 3.55.0 for the CVE-2026-154742 leak study.

Adds stderr traces (only when env NB_TRACE is set) in:
  - sqlite3Fts5HashWrite(): new hash entry allocation and realloc of an entry
    -> "[HASH] new p=.. nAlloc=.. tok=.. key=.." / "[HASH] realloc old -> new sz=.."
  - fts5FlushOneHash(): the bDel && bSecureDelete branch (size field says "delete"):
    -> "[FLUSH] entry=.. nAlloc=.. nData=.. doff=.. nDoclist=.. iOff=.. nPos=.. end=.."
    (doff = pDoclist - entry, end = entry + nAlloc; the copy is
     fts5BufferSafeAppendBlob(pBuf, &pDoclist[iOff], nCopy=nPos) so the source
     range is [entry+doff+iOff, entry+doff+iOff+nPos)).
  - fts5BufferSafeAppendBlob() is NOT patched; the range is recomputed from the log.

Usage: patch_trace.py <sqlite3.c> <out.c>
"""
import sys

src = open(sys.argv[1]).read()

# 1. new hash entry
old = """    p = (Fts5HashEntry*)sqlite3_malloc64(nByte);
    if( !p ) return SQLITE_NOMEM;
    memset(p, 0, sizeof(Fts5HashEntry));
"""
new = """    p = (Fts5HashEntry*)sqlite3_malloc64(nByte);
    if( !p ) return SQLITE_NOMEM;
    if( getenv("NB_TRACE") ){
      fprintf(stderr, "[HASH] new p=%p nAlloc=%lld tok=%d key=%d\\n",
              (void*)p, (long long)nByte, nToken, (int)bByte);
    }
    memset(p, 0, sizeof(Fts5HashEntry));
"""
assert src.count(old) == 1
src = src.replace(old, new)

# 2. realloc of a hash entry
old = """      pNew = (Fts5HashEntry*)sqlite3_realloc64(p, nNewSz);
      if( pNew==0 ) return SQLITE_NOMEM;
      assert( nNewSz<=0x7fffffff ); /* Otherwise realloc() would have failed */
"""
new = """      pNew = (Fts5HashEntry*)sqlite3_realloc64(p, nNewSz);
      if( pNew==0 ) return SQLITE_NOMEM;
      if( getenv("NB_TRACE") ){
        fprintf(stderr, "[HASH] realloc %p -> %p sz=%lld\\n",
                (void*)p, (void*)pNew, (long long)nNewSz);
      }
      assert( nNewSz<=0x7fffffff ); /* Otherwise realloc() would have failed */
"""
assert src.count(old) == 1
src = src.replace(old, new)

# 3. bDel branch of fts5FlushOneHash
old = """              int nCopy = fts5GetPoslistSize(&pDoclist[iOff], &nPos, &bDel);
              if( bDel && bSecureDelete ){
                fts5BufferAppendVarint(&p->rc, pBuf, nPos*2);
                iOff += nCopy;
                nCopy = nPos;
              }else{
"""
new = """              int nCopy = fts5GetPoslistSize(&pDoclist[iOff], &nPos, &bDel);
              if( bDel && bSecureDelete ){
                if( getenv("NB_TRACE") ){
                  Fts5HashEntry *pE = (Fts5HashEntry*)((u8*)zTerm - sizeof(Fts5HashEntry));
                  fprintf(stderr,
                    "[FLUSH] entry=%p term=%p nAlloc=%d nData=%d doff=%d nDoclist=%d iOff=%d nPos=%d end=%p src=%p\\n",
                    (void*)pE, (void*)zTerm, pE->nAlloc, pE->nData,
                    (int)(pDoclist - (u8*)pE), nDoclist, iOff, nPos,
                    (void*)((u8*)pE + pE->nAlloc), (void*)(&pDoclist[iOff + nCopy]));
                }
                fts5BufferAppendVarint(&p->rc, pBuf, nPos*2);
                iOff += nCopy;
                nCopy = nPos;
              }else{
"""
assert src.count(old) == 1
src = src.replace(old, new)

# 4. over-read detector: just before the copy after the bDel if/else
old = """              if( (pBuf->n + pPgidx->n + nCopy) <= pgsz ){
                /* The entire poslist will fit on the current leaf. So copy
                ** it in one go. */
                fts5BufferSafeAppendBlob(pBuf, &pDoclist[iOff], nCopy);
"""
new = """              if( getenv("NB_TRACE") ){
                Fts5HashEntry *pE = (Fts5HashEntry*)((u8*)zTerm - sizeof(Fts5HashEntry));
                const u8 *src = &pDoclist[iOff];
                const u8 *end = (const u8*)pE + pE->nAlloc;
                if( src + nCopy > end || src >= end ){
                  fprintf(stderr,
                    "[OOB] entry=%p nAlloc=%d nData=%d doff=%d nDoclist=%d iOff=%d nPos=%d bDel=%d nCopy=%d src=%p end=%p over=%ld\\n",
                    (void*)pE, pE->nAlloc, pE->nData, (int)(pDoclist - (u8*)pE), nDoclist,
                    iOff, nPos, bDel, nCopy, (const void*)src, (const void*)end,
                    (long)((src + nCopy) - end));
                }
              }
              if( (pBuf->n + pPgidx->n + nCopy) <= pgsz ){
                /* The entire poslist will fit on the current leaf. So copy
                ** it in one go. */
                fts5BufferSafeAppendBlob(pBuf, &pDoclist[iOff], nCopy);
"""
assert src.count(old) == 1
src = src.replace(old, new)


# 5. log each sqlite3Fts5HashWrite call (end of function) and each seal.
old = """  nIncr += p->nData;
  nNew = (i64)*pHash->pnByte + nIncr;
  *pHash->pnByte = (int)(nNew>0x7FFFFFFF ? 0x7FFFFFFF : nNew);
  return SQLITE_OK;
}
"""
new = """  nIncr += p->nData;
  nNew = (i64)*pHash->pnByte + nIncr;
  *pHash->pnByte = (int)(nNew>0x7FFFFFFF ? 0x7FFFFFFF : nNew);
  if( getenv("NB_TRACE") ){
    fprintf(stderr, "[W] p=%p rowid=%lld iCol=%d iPos=%d tok=%.*s nData=%d iRow=%lld iSz=%d bDel=%d nKey=%d nAlloc=%d\\n",
            (void*)p, (long long)iRowid, iCol, iPos, nToken, pToken, p->nData,
            (long long)p->iRowid, p->iSzPoslist, (int)p->bDel, p->nKey, p->nAlloc);
  }
  return SQLITE_OK;
}
"""
assert src.count(old) == 1
src = src.replace(old, new)

old = """static int fts5HashAddPoslistSize(
  Fts5Hash *pHash,
  Fts5HashEntry *p,
  Fts5HashEntry *p2
){
  int nRet = 0;
  if( p->iSzPoslist ){
"""
new = """static int fts5HashAddPoslistSize(
  Fts5Hash *pHash,
  Fts5HashEntry *p,
  Fts5HashEntry *p2
){
  int nRet = 0;
  if( getenv("NB_TRACE") && p->iSzPoslist ){
    fprintf(stderr, "[SEAL] p=%p nData=%d iSz=%d bDel=%d nAlloc=%d p2=%p\\n",
            (void*)p, p->nData, p->iSzPoslist, (int)p->bDel, p->nAlloc, (void*)p2);
  }
  if( p->iSzPoslist ){
"""
assert src.count(old) == 1
src = src.replace(old, new)

# extend the OOB dump with the entry hex (first 128 bytes)
old = """                if( src + nCopy > end || src >= end ){
                  fprintf(stderr,"""
new = """                if( src + nCopy > end || src >= end ){
                  int _i; const u8 *_q;
                  fprintf(stderr, "[DUMP] entry[0..nAlloc]=");
                  _q = (const u8*)pE;
                  for(_i=0; _i<pE->nAlloc; _i++) fprintf(stderr, "%02x", _q[_i]);
                  fprintf(stderr, "\\n");
                  fprintf(stderr,"""
assert src.count(old) == 1
src = src.replace(old, new)

open(sys.argv[2], "w").write(src)
print("patched ->", sys.argv[2])
