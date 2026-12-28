#!/usr/bin/env python3
"""patch_trace.py <sqlite3.c> <out.c>

Instrumentation de mesure pour la vague 29 (sous-agent nday-0112-prims).
Ajoute des traces stderr [T2]..[T6] sur les chemins des Issues 2-6 du
rapport SQLite du 01/12/2026 (3.54.0) :
  [T2] fts5IndexExtractColset / fts5IterSetOutputs_Full  (Issue 2)
  [T3] fts5PoslistFilterCallback / fts5SegiterPoslist    (Issue 3)
  [T4] fts5PoslistOffsetsCallback / fts5SegiterPoslist   (Issue 4)
  [T5] fts3EvalDeferredPhrase + fin de fts3PoslistPhraseMerge (Issue 5)
  [T6] fts3EvalNearTest / fts3EvalNearTrim / fin de fts3PoslistMerge (Issue 6A)
But : connaitre les longueurs REELLES demandees (out, n, nSpace, cap) meme
quand ASan s'arrete au premier octet hors bornes.

Usage : patch_trace.py <sqlite3.c> <out.c>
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

# ---- Issue 2 : fts5IndexExtractColset / fts5IterSetOutputs_Full -----------
rep(
"""      aCopy = p++;
      iCurrent = *p++;
      if( iCurrent & 0x80 ){
        p--;
        p += fts5GetVarint32(p, iCurrent);
      }
""",
"""      aCopy = p++;
      iCurrent = *p++;
      if( iCurrent & 0x80 ){
        p--;
        p += fts5GetVarint32(p, iCurrent);
      }
      fprintf(stderr, "[T2] col iCurrent=%d overshoot=%lld colptr_off=%lld\\n",
              iCurrent, (long long)(p-pEnd), (long long)((p-1)-pEnd));
""")

rep(
"""    fts5BufferZero(&pIter->poslist);
    fts5IndexExtractColset(pRc, pColset, a, pSeg->nPos, pIter);
""",
"""    fts5BufferZero(&pIter->poslist);
    fts5IndexExtractColset(pRc, pColset, a, pSeg->nPos, pIter);
    fprintf(stderr, "[T2] out nPos=%d nData=%d cap=%d\\n",
            pSeg->nPos, pIter->base.nData, pIter->poslist.nSpace);
""")

# ---- Issues 3/4 : fts5SegiterPoslist + callbacks --------------------------
rep(
"""      if( pCtx->eState ){
        fts5BufferSafeAppendBlob(pCtx->pBuf, &pChunk[iStart], i-iStart);
      }
""",
"""      if( pCtx->eState ){
        fprintf(stderr, "[T3] appA iStart=%d i=%d len=%d nChunk=%d n=%d cap=%d\\n",
                iStart, i, i-iStart, nChunk, pCtx->pBuf->n, pCtx->pBuf->nSpace);
        fts5BufferSafeAppendBlob(pCtx->pBuf, &pChunk[iStart], i-iStart);
      }
""")

rep(
"""          if( pCtx->eState ){
            fts5BufferSafeAppendBlob(pCtx->pBuf, &pChunk[iStart], i-iStart);
            iStart = i;
          }
""",
"""          if( pCtx->eState ){
            fprintf(stderr, "[T3] appB iStart=%d i=%d len=%d nChunk=%d n=%d cap=%d\\n",
                    iStart, i, i-iStart, nChunk, pCtx->pBuf->n, pCtx->pBuf->nSpace);
            fts5BufferSafeAppendBlob(pCtx->pBuf, &pChunk[iStart], i-iStart);
            iStart = i;
          }
""")

rep(
"""      if( fts5IndexColsetTest(pCtx->pColset, iVal) ){
        fts5BufferSafeAppendVarint(pCtx->pBuf, iVal + 2 - pCtx->iWrite);
        pCtx->iWrite = iVal;
      }
""",
"""      if( fts5IndexColsetTest(pCtx->pColset, iVal) ){
        fprintf(stderr, "[T4] cb iVal=%d iRead=%d iWrite=%d n=%d cap=%d\\n",
                iVal, pCtx->iRead, pCtx->iWrite, pCtx->pBuf->n, pCtx->pBuf->nSpace);
        fts5BufferSafeAppendVarint(pCtx->pBuf, iVal + 2 - pCtx->iWrite);
        pCtx->iWrite = iVal;
      }
""")

rep(
"""        fts5ChunkIterate(p, pSeg, (void*)&sCtx, fts5PoslistOffsetsCallback);
      }
    }
  }
}
""",
"""        fts5ChunkIterate(p, pSeg, (void*)&sCtx, fts5PoslistOffsetsCallback);
      }
    }
    fprintf(stderr, "[T34] segiter detail=%d nPos=%d n=%d cap=%d\\n",
            p->pConfig->eDetail, pSeg->nPos, pBuf->n, pBuf->nSpace);
  }
}
""")

# ---- Issue 5 : fts3EvalDeferredPhrase -------------------------------------
rep(
"""      aOut = (char *)sqlite3Fts3MallocZero(nAlloc);
      if( !aOut ){
        sqlite3_free(aPoslist);
        return SQLITE_NOMEM;
      }

      pPhrase->doclist.pList = aOut;
      assert( p1 && p2 );
      if( fts3PoslistPhraseMerge(&aOut, nDistance, 0, 1, &p1, &p2) ){
        pPhrase->doclist.bFreeList = 1;
        pPhrase->doclist.nList = (int)(aOut - pPhrase->doclist.pList);
""",
"""      aOut = (char *)sqlite3Fts3MallocZero(nAlloc);
      if( !aOut ){
        sqlite3_free(aPoslist);
        return SQLITE_NOMEM;
      }
      fprintf(stderr, "[T5] deferred nPoslist=%d nAlloc=%lld nList=%d nDistance=%d\\n",
              nPoslist, (long long)nAlloc, pPhrase->doclist.nList, nDistance);

      pPhrase->doclist.pList = aOut;
      assert( p1 && p2 );
      if( fts3PoslistPhraseMerge(&aOut, nDistance, 0, 1, &p1, &p2) ){
        fprintf(stderr, "[T5] out=%lld cap=%lld\\n",
                (long long)(aOut - pPhrase->doclist.pList), (long long)nAlloc);
        pPhrase->doclist.bFreeList = 1;
        pPhrase->doclist.nList = (int)(aOut - pPhrase->doclist.pList);
""")

# fin de fts3PoslistPhraseMerge (garde la valeur 1) : trace de la longueur
rep(
"""  *p++ = POS_END;
  *pp = p;
  *pp1 = p1 + 1;
  *pp2 = p2 + 1;
  return SQLITE_OK;
}
""",
"""  *p++ = POS_END;
  fprintf(stderr, "[TM] phrase out=%lld\\n", (long long)(p - *pp));
  *pp = p;
  *pp1 = p1 + 1;
  *pp2 = p2 + 1;
  return SQLITE_OK;
}
""")

# ---- Issue 6A : fts3EvalNearTest / fts3EvalNearTrim / fts3PoslistMerge ----
rep(
"""    aTmp = sqlite3_malloc64(nTmp*2 + FTS3_VARINT_MAX);
""",
"""    aTmp = sqlite3_malloc64(nTmp*2 + FTS3_VARINT_MAX);
    fprintf(stderr, "[T6] aTmp nTmp=%lld cap=%lld\\n",
            (long long)nTmp, (long long)(nTmp*2 + FTS3_VARINT_MAX));
""")

rep(
"""  res = fts3PoslistNearMerge(
    &pOut, aTmp, nParam1, nParam2, paPoslist, &p2
  );
""",
"""  res = fts3PoslistNearMerge(
    &pOut, aTmp, nParam1, nParam2, paPoslist, &p2
  );
  fprintf(stderr, "[T6] nearTrim res=%d out=%lld nList=%d nNear=%d\\n",
          res, (long long)(pOut - pPhrase->doclist.pList), pPhrase->doclist.nList, nNear);
""")

rep(
"""  *pp1 = p1;
  *pp2 = p2;
  if( *pp==p ){
    return 0;
  }
  *p++ = 0x00;
  *pp = p;
  return 1;
}
""",
"""  *pp1 = p1;
  *pp2 = p2;
  if( *pp==p ){
    return 0;
  }
  *p++ = 0x00;
  fprintf(stderr, "[T6M] merge out=%lld\\n", (long long)(p - *pp));
  *pp = p;
  return 1;
}
""")

dst.write_text(s)
print("patched", dst)
