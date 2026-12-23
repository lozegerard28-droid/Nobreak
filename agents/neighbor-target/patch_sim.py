#!/usr/bin/env python3
"""Create sqlite3_nb.c from the 3.54.0 amalgamation for the neighbour-object lab.

Changes:
  - routes SQLITE_MALLOC/REALLOC/FREE/MALLOCSIZE to nb_* (exact-size requests,
    like Apple's SQLITE_MALLOCSIZE build: no 8-byte header, no rounding);
  - adds NB_TR / nb_report_overflow / nb_report_neighbors markers in
    fts5MergePrefixLists and fts5SetupPrefixIter.

Usage: patch_sim.py <sqlite3.c> <out.c>
"""
import pathlib
import sys

src = pathlib.Path(sys.argv[1])
dst = pathlib.Path(sys.argv[2])
s = src.read_text()


def rep(old, new):
    global s
    n = s.count(old)
    assert n == 1, (n, old[:100])
    s = s.replace(old, new)


rep(
    "#ifdef SQLITE_SYSTEM_MALLOC\n#if defined(__APPLE__) && !defined(SQLITE_WITHOUT_ZONEMALLOC)\n",
    "#include \"nb_sim.h\"\n\n#ifdef SQLITE_SYSTEM_MALLOC\n#if defined(__APPLE__) && !defined(SQLITE_WITHOUT_ZONEMALLOC)\n",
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

# --- fts5MergePrefixLists -------------------------------------------------
rep(
    """  if( sqlite3Fts5BufferSize(&p->rc, &out, nOut) ) return;

  while( pHead ){
""",
    """  if( sqlite3Fts5BufferSize(&p->rc, &out, nOut) ) return;
  NB_TR("NBMERGE start nBuf=%d nOut=%d out=%p nSpace=%d p1=%p p1n=%d\\n",
        nBuf, nOut, (void*)out.p, out.nSpace, (void*)p1->p, p1->n);

  while( pHead ){
""",
)

rep(
    """      fts5BufferSafeAppendVarint(&out, (tmp.n+nTail) * 2);
      fts5BufferSafeAppendBlob(&out, tmp.p, tmp.n);
""",
    """      if( out.n + 10 + tmp.n + (nTail>0 ? nTail : 0) > out.nSpace ){
        NB_TR("NBMERGE merge OVERFLOW rowid=%lld out.n=%d nSpace=%d tmp.n=%d nTail=%d\\n",
              (long long)iLastRowid, out.n, out.nSpace, tmp.n, nTail);
        nb_report_overflow(out.p, (size_t)out.n, (size_t)out.nSpace,
                           tmp.p, (size_t)tmp.n, (long long)iLastRowid);
      }
      fts5BufferSafeAppendVarint(&out, (tmp.n+nTail) * 2);
      fts5BufferSafeAppendBlob(&out, tmp.p, tmp.n);
""",
)

rep(
    """      PrefixMerger *pThis = pHead;
      Fts5DoclistIter *pI = &pThis->iter;
      fts5BufferSafeAppendBlob(&out, pI->aPoslist, pI->nPoslist+pI->nSize);
""",
    """      PrefixMerger *pThis = pHead;
      Fts5DoclistIter *pI = &pThis->iter;
      {
        int nb_len = pI->nPoslist + pI->nSize;
        if( out.n + nb_len > out.nSpace ){
          NB_TR("NBMERGE copy OVERFLOW rowid=%lld out.n=%d nSpace=%d len=%d\\n",
                (long long)iLastRowid, out.n, out.nSpace, nb_len);
          nb_report_overflow(out.p, (size_t)out.n, (size_t)out.nSpace,
                             pI->aPoslist, (size_t)nb_len, (long long)iLastRowid);
        }
      }
      fts5BufferSafeAppendBlob(&out, pI->aPoslist, pI->nPoslist+pI->nSize);
""",
)

rep(
    """  fts5BufferFree(p1);
  fts5BufferFree(&tmp);
  memset(&out.p[out.n], 0, FTS5_DATA_ZERO_PADDING);
  *p1 = out;
}
""",
    """  fts5BufferFree(p1);
  fts5BufferFree(&tmp);
  memset(&out.p[out.n], 0, FTS5_DATA_ZERO_PADDING);
  NB_TR("NBMERGE end out.n=%d nSpace=%d out.p=%p\\n", out.n, out.nSpace, (void*)out.p);
  /* Lab-only: emulate an overflow write at out+nSpace on the N-th merge call
  ** (NB_SIM_POKE_MERGE=<n>) to observe what the adjacent object does when
  ** corrupted. Not part of the bug reproduction. */
  {
    static int nb_mcount = 0;
    const char *nbp = getenv("NB_SIM_POKE_MERGE");
    nb_mcount++;
    if( nbp && atoi(nbp)==nb_mcount && out.p ){
      unsigned char *nbq = (unsigned char*)out.p + out.nSpace;
      const char *nbpat = getenv("NB_SIM_POKE_PAT");
      if( nbpat && !strcmp(nbpat, "ptr") ){
        memset(nbq, 0x41, 8);
      }else if( nbpat && !strcmp(nbpat, "len") ){
        unsigned nbv = 0x7ffffff0u;
        memcpy(nbq+8, &nbv, 4);
        memcpy(nbq+12, &nbv, 4);
      }else if( nbpat && !strcmp(nbpat, "zero") ){
        memset(nbq, 0x00, 16);
      }
      NB_TR("NBSPOIL merge=%d at=%p pat=%s\\n", nb_mcount, (void*)nbq, nbpat?nbpat:"?");
    }
  }
  nb_report_neighbors("merge_end", out.p, (size_t)out.nSpace, (size_t)out.n);
  *p1 = out;
}
""",
)

# --- fts5SetupPrefixIter --------------------------------------------------
rep(
    "  s.aBuf = (Fts5Buffer*)fts5IdxMalloc(p, sizeof(Fts5Buffer)*s.nBuf);\n",
    "  s.aBuf = (Fts5Buffer*)fts5IdxMalloc(p, sizeof(Fts5Buffer)*s.nBuf);\n"
    "  NB_TR(\"NBITER start nBuf=%d aBuf=%p s.doclist.p=%p n=%d nSpace=%d\\n\",\n"
    "        s.nBuf, (void*)s.aBuf, (void*)s.doclist.p, s.doclist.n, s.doclist.nSpace);\n",
)

rep(
    "        s.xMerge(p, &s.doclist, s.nMerge, &s.aBuf[i]);\n",
    "        NB_TR(\"NBITER merge i=%d doclist.p=%p n=%d nSpace=%d\\n\",\n"
    "              i, (void*)s.doclist.p, s.doclist.n, s.doclist.nSpace);\n"
    "        s.xMerge(p, &s.doclist, s.nMerge, &s.aBuf[i]);\n",
)

rep(
    "      if( s.doclist.n ) memcpy(pData->p, s.doclist.p, s.doclist.n);\n",
    "      NB_TR(\"NBITER pData=%p p=%p nn=%d\\n\", (void*)pData, (void*)pData->p, pData->nn);\n"
    "      if( s.doclist.n ) memcpy(pData->p, s.doclist.p, s.doclist.n);\n",
)

dst.write_text(s)
print("wrote", dst, len(s))
