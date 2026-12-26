#!/usr/bin/env python3
"""Lab-only instrumentation of the SQLite 3.54.0 amalgamation for CVE-2026-154739.

  * every Fts5Buffer allocation is over-allocated by 64 traceable bytes
    (pBuf->nSpace unchanged): the hook nb_trace_alloc() may fill the 64 bytes
    after the buffer with a chosen pattern read from env NB_PAD (hex bytes,
    repeated).  With NB_PAD unset the bytes are left as the allocator gives them.
  * sqlite3Fts5PoslistSafeAppend() calls nb_trace_append() when pBuf->n exceeds
    pBuf->nSpace: prints nSpace, n before/after, iPos and the bytes written
    beyond nSpace (NB_OOB ...).
  * fts5LookaheadReaderNext() calls nb_trace_read() when the reader index went
    past the declared list length n (NB_READ ...).

The hooks live in src/trace_hook.c (not part of upstream SQLite).
Usage: patch_trace.py <copy_of_sqlite3.c>
"""
import sys

p = sys.argv[1]
s = open(p).read()


def rep(old, new):
    global s
    assert s.count(old) == 1, (old[:60], s.count(old))
    s = s.replace(old, new)


rep("    pNew = sqlite3_realloc64(pBuf->p, nNew);",
    "    pNew = sqlite3_realloc64(pBuf->p, nNew + 64); /* NB lab: 64 extra bytes for tracing */")
rep("      pBuf->nSpace = (int)nNew;\n      pBuf->p = pNew;",
    "      pBuf->nSpace = (int)nNew;\n      pBuf->p = pNew;\n"
    "      { extern void nb_trace_alloc(unsigned char*, unsigned long long); nb_trace_alloc(pNew, nNew); }")
rep("""static void sqlite3Fts5PoslistSafeAppend(
  Fts5Buffer *pBuf,
  i64 *piPrev,
  i64 iPos
){
  if( iPos>=*piPrev ){""",
    """extern void nb_trace_append(const unsigned char*, int, int, int, long long);
static void sqlite3Fts5PoslistSafeAppend(
  Fts5Buffer *pBuf,
  i64 *piPrev,
  i64 iPos
){
  int nb_n0 = pBuf->n;
  if( iPos>=*piPrev ){""")
rep("""    pBuf->n += sqlite3Fts5PutVarint(&pBuf->p[pBuf->n], (iPos-*piPrev)+2);
    *piPrev = iPos;
  }
}""",
    """    pBuf->n += sqlite3Fts5PutVarint(&pBuf->p[pBuf->n], (iPos-*piPrev)+2);
    *piPrev = iPos;
  }
  if( pBuf->n > pBuf->nSpace ){
    nb_trace_append(pBuf->p, pBuf->nSpace, nb_n0, pBuf->n, iPos);
  }
}""")
rep("""static int fts5LookaheadReaderNext(Fts5LookaheadReader *p){
  p->iPos = p->iLookahead;
  if( sqlite3Fts5PoslistNext64(p->a, p->n, &p->i, &p->iLookahead) ){
    p->iLookahead = FTS5_LOOKAHEAD_EOF;
  }
  return (p->iPos==FTS5_LOOKAHEAD_EOF);
}""",
    """extern void nb_trace_read(const u8*, int, int, i64, i64);
static int fts5LookaheadReaderNext(Fts5LookaheadReader *p){
  p->iPos = p->iLookahead;
  if( sqlite3Fts5PoslistNext64(p->a, p->n, &p->i, &p->iLookahead) ){
    p->iLookahead = FTS5_LOOKAHEAD_EOF;
  }
  if( p->i > p->n ){
    nb_trace_read(p->a, p->n, p->i, p->iLookahead, p->iPos);
  }
  return (p->iPos==FTS5_LOOKAHEAD_EOF);
}""")

open(p, "w").write(s)
print("patch_trace: ok")
