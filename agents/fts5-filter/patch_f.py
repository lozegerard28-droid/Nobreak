#!/usr/bin/env python3
"""Extra lab instrumentation on top of the XZone-patched sqlite3_xz.c:
logs fts5PoslistFilterCallback skips/append overflow and reports the target
block (via nb_report_overflow / nb_report_neighbors from xz_sim.c)."""
import pathlib, sys
src = pathlib.Path(sys.argv[1]); dst = pathlib.Path(sys.argv[2])
s = src.read_text()
def rep(old, new):
    global s
    n = s.count(old)
    assert n == 1, (n, old[:100])
    s = s.replace(old, new)

rep(
"""    int i = 0;
    int iStart = 0;

    if( pCtx->eState==2 ){
      int iCol;
      fts5FastGetVarint32(pChunk, i, iCol);
""",
"""    int i = 0;
    int iStart = 0;
    NB_TR("NBFILT entry pBuf=%p p=%p n=%d nSpace=%d pChunk=%p nChunk=%d eState=%d\\\\n",
          (void*)pCtx->pBuf, (void*)pCtx->pBuf->p, pCtx->pBuf->n, pCtx->pBuf->nSpace,
          (void*)pChunk, nChunk, pCtx->eState);

    if( pCtx->eState==2 ){
      int iCol;
      fts5FastGetVarint32(pChunk, i, iCol);
""")

rep(
"""      if( pCtx->eState ){
        fts5BufferSafeAppendBlob(pCtx->pBuf, &pChunk[iStart], i-iStart);
      }
      if( i<nChunk ){
""",
"""      if( pCtx->eState ){
        if( i>nChunk || i-iStart<0 || pCtx->pBuf->n + (i-iStart) > pCtx->pBuf->nSpace ){
          NB_TR("NBFILT1 over pBuf=%p p=%p n=%d nSpace=%d pChunk=%p nChunk=%d i=%d iStart=%d len=%d eState=%d -> write_end=%d over_nSpace=%d over_block=%d\\\\n",
                (void*)pCtx->pBuf, (void*)pCtx->pBuf->p, pCtx->pBuf->n, pCtx->pBuf->nSpace,
                (void*)pChunk, nChunk, i, iStart, i-iStart, pCtx->eState,
                pCtx->pBuf->n + (i-iStart), pCtx->pBuf->n + (i-iStart) - pCtx->pBuf->nSpace,
                pCtx->pBuf->n + (i-iStart) - (int)pCtx->pBuf->nSpace);
          nb_report_overflow(pCtx->pBuf->p, (size_t)pCtx->pBuf->n, (size_t)pCtx->pBuf->nSpace,
                             &pChunk[iStart], (size_t)(i-iStart), 0);
        }
        fts5BufferSafeAppendBlob(pCtx->pBuf, &pChunk[iStart], i-iStart);
      }
      if( i<nChunk ){
""")

rep(
"""    }while( i<nChunk );
  }
}

static void fts5ChunkIterate(
""",
"""    }while( i<nChunk );
    NB_TR("NBFILT exit pBuf=%p p=%p n=%d nSpace=%d eState=%d\\\\n",
          (void*)pCtx->pBuf, (void*)pCtx->pBuf->p, pCtx->pBuf->n, pCtx->pBuf->nSpace,
          pCtx->eState);
  }
}

static void fts5ChunkIterate(
""")
dst.write_text(s)
print("wrote", dst)
