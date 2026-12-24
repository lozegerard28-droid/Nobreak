#!/usr/bin/env python3
"""patch_sim_353.py - build sqlite3_xz353.c from the SQLite 3.53.0 amalgamation
for the XZone lab (same allocator routing as agents/xzone-exploit/patch_sim_xz.py)
with instrumentation of fts5DataRead/fts5DataRelease and the footer loop of
fts5DoSecureDelete (CVE-2026-119374, vulnerable 3.53.0 form).

Usage: patch_sim_353.py <sqlite3.c 3.53.0> <out.c>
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

rep(
    '#ifdef SQLITE_SYSTEM_MALLOC\n#if defined(__APPLE__) && !defined(SQLITE_WITHOUT_ZONEMALLOC)\n',
    '#include "xz_sim.h"\n\n#ifdef SQLITE_SYSTEM_MALLOC\n#if defined(__APPLE__) && !defined(SQLITE_WITHOUT_ZONEMALLOC)\n',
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

# --- fts5DataRead: log leaf allocations (size >= 480 only) -------------------
rep(
    """        pRet->nn = nByte;
        aOut = pRet->p = (u8*)pRet + szData;
""",
    """        pRet->nn = nByte;
        aOut = pRet->p = (u8*)pRet + szData;
        if( nByte>=480 ){
          fprintf(stderr, "[F5READ] rowid=%lld nByte=%lld nAlloc=%lld pRet=%p aPg=%p\\n",
                  (long long)iRowid, (long long)nByte, (long long)nAlloc,
                  (void*)pRet, (void*)pRet->p);
        }
""",
)

rep(
    """static void fts5DataRelease(Fts5Data *pData){
  sqlite3_free(pData);
}""",
    """static void fts5DataRelease(Fts5Data *pData){
  if( pData && pData->nn>=480 ){
    fprintf(stderr, "[F5FREE] pRet=%p nn=%d\\n", (void*)pData, pData->nn);
  }
  sqlite3_free(pData);
}""",
)

# --- fts5DoSecureDelete: footer loop (vulnerable form) -----------------------
rep(
    """    iPgIdx -= nShift;
    nPg = iPgIdx;
    fts5PutU16(&aPg[2], iPgIdx);

    for(iIdx=0; iIdx<nIdx; /* no-op */){
      u32 iVal = 0;
      iIdx += fts5GetVarint32(&aIdx[iIdx], iVal);
      iKeyIn += iVal;
      if( iKeyIn!=iDelKeyOff ){
        int iKeyOut = (iKeyIn - (iKeyIn>iOff ? nShift : 0));
        nPg += sqlite3Fts5PutVarint(&aPg[nPg], iKeyOut - iPrevKeyOut);
        iPrevKeyOut = iKeyOut;
      }
    }
""",
    """    iPgIdx -= nShift;
    nPg = iPgIdx;
    fts5PutU16(&aPg[2], iPgIdx);
    {
      static int nb_sec_no = 0;
      nb_sec_no++;
      fprintf(stderr, "[SEC] #%d p=%p pLeaf=%p aPg=%p nn=%d szLeaf=%d nPg_in=%d iPgIdx_in=%d nIdx=%d iOff=%d iNextOff=%d nShift=%d iDelKeyOff=%d bDel=%d\\n",
              nb_sec_no, (void*)p, (void*)pSeg->pLeaf, (void*)aPg,
              pSeg->pLeaf->nn, pSeg->pLeaf->szLeaf, nPg, iPgIdx, nIdx,
              iOff, iNextOff, nShift, iDelKeyOff, pSeg->bDel);
      fflush(stderr);
    }

    {
      static u8 nb_save[8192];
      static int nb_cross_done = 0;
      int nb_nsave = nIdx < (int)sizeof(nb_save) ? nIdx : (int)sizeof(nb_save)-1;
      int nb_i, nb_lim, nb_mut = 0, nb_first = -1;
      memcpy(nb_save, aIdx, nb_nsave);
      nb_cross_done = 0;
      for(iIdx=0; iIdx<nIdx; /* no-op */){
        u32 iVal = 0;
        iIdx += fts5GetVarint32(&aIdx[iIdx], iVal);
        iKeyIn += iVal;
        if( iKeyIn!=iDelKeyOff ){
          int iKeyOut = (iKeyIn - (iKeyIn>iOff ? nShift : 0));
          nPg += sqlite3Fts5PutVarint(&aPg[nPg], iKeyOut - iPrevKeyOut);
          iPrevKeyOut = iKeyOut;
          if( !nb_cross_done && nPg>624 ){
            nb_cross_done = 1;
            fprintf(stderr, "[SEC] CROSS nPg=%d iIdx=%d iKeyIn=%u iPrevKeyOut=%d aIdxOff=%d\\n",
                    nPg, iIdx, (unsigned)iKeyIn, iPrevKeyOut, nPg-624);
          }
        }
      }
      for(nb_i=0; nb_i<nb_nsave; nb_i++){
        if( aIdx[nb_i]!=nb_save[nb_i] ){ if(nb_first<0) nb_first=nb_i; nb_mut++; }
      }
      fprintf(stderr, "[SEC] after nPg=%d over_block_end=%d iIdx=%d iKeyIn=%u aIdx_mutated=%d first_mut=%d nIdx=%d bytes_at_block_end=",
              nPg, nPg-624, iIdx, (unsigned)iKeyIn, nb_mut, nb_first, nIdx);
      nb_lim = nPg < 624+96 ? nPg : 624+96;
      for(nb_i=620; nb_i<nb_lim; nb_i++) fprintf(stderr, "%02x", aPg[nb_i]);
      fprintf(stderr, "\\n");
      {
        static int nb_dump_no = 0;
        const char *nb_dd = getenv("NB_DUMP_DIR");
        nb_dump_no++;
        if( nb_dd && nb_dd[0] && nPg>0 && nPg<65536 ){
          char nb_path[512];
          FILE *nb_fp;
          snprintf(nb_path, sizeof(nb_path), "%s/sec_%02d.bin", nb_dd, nb_dump_no);
          nb_fp = fopen(nb_path, "wb");
          if( nb_fp ){ fwrite(aPg, 1, nPg, nb_fp); fclose(nb_fp); }
        }
      }
      fflush(stderr);
    }
""",
)

dst.write_text(s)
print("wrote", dst, len(s))
