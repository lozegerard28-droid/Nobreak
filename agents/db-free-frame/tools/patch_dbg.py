#!/usr/bin/env python3
"""patch_dbg.py <sqlite3_ap.c patched 3.53.0> <out.c>

Adds NB_DBTRACE instrumentation (stderr, enabled by env NB_DBTRACE=1) around
every place where a Mem.db pointer is *dereferenced* on the forged-aVar path
of the db-free-frame sub-agent:

  NBSETSTR / NBSETSTR_ILIMIT : sqlite3VdbeMemSetStr entry (Mem, Mem.db, n,
                               enc, xDel, flags) and the aLimit read
  NBERRTOPARSER              : sqlite3ErrorToParser(db, ...) entry (db only,
                               no deref; reads db->pParse at +0x158)
  NBRELMEM                   : releaseMemArray entry (array, N, p->db = db)
  NBRELMEM_PN                : the db->pnBytesFreed read (+0x338): value log
  NBRELMEM_SET / _ZERO       : branch taken (pnBytesFreed != 0 / == 0)
  NBVMREL / NBVMCLEAR        : sqlite3VdbeMemRelease scan and vdbeMemClear
                               (only when dynamic or szMalloc != 0)
  NBSETINT                   : sqlite3VdbeMemSetInt64 (bind_int on aVar[0])
  NBTOOBIG                   : sqlite3VdbeMemTooBig

All prints read only the Mem fields (pMem->db pointer value); the only
dereference of the forged db is the existing code being traced.
Usage: patch_dbg.py <in.c> <out.c>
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


# ---- sqlite3VdbeMemSetStr entry + aLimit read ------------------------------
rep(
    """  i64 nByte = n;      /* New value for pMem->n */
  int iLimit;         /* Maximum allowed string or blob size */
  u16 flags;          /* New value for pMem->flags */

  assert( pMem!=0 );
""",
    """  i64 nByte = n;      /* New value for pMem->n */
  int iLimit;         /* Maximum allowed string or blob size */
  u16 flags;          /* New value for pMem->flags */

  if( getenv("NB_DBTRACE") ){
    fprintf(stderr, "NBSETSTR pMem=%p db=%p n=%lld enc=%d xDel=%p flags=%x\\n",
      (void*)pMem, pMem?(void*)pMem->db:0, (long long)n, (int)enc,
      (void*)xDel, (unsigned)(pMem?pMem->flags:0));
  }
  assert( pMem!=0 );
""",
)
rep(
    """  if( pMem->db ){
    iLimit = pMem->db->aLimit[SQLITE_LIMIT_LENGTH];
  }else{
    iLimit = SQLITE_MAX_LENGTH;
  }
""",
    """  if( pMem->db ){
    iLimit = pMem->db->aLimit[SQLITE_LIMIT_LENGTH];
  }else{
    iLimit = SQLITE_MAX_LENGTH;
  }
  if( getenv("NB_DBTRACE") ){
    fprintf(stderr, "NBSETSTR_ILIMIT pMem=%p db=%p iLimit=%d\\n",
      (void*)pMem, (void*)pMem->db, iLimit);
  }
""",
)

# ---- sqlite3ErrorToParser ---------------------------------------------------
rep(
    """SQLITE_PRIVATE int sqlite3ErrorToParser(sqlite3 *db, int errCode){
  Parse *pParse;
  if( db==0 || (pParse = db->pParse)==0 ) return errCode;
""",
    """SQLITE_PRIVATE int sqlite3ErrorToParser(sqlite3 *db, int errCode){
  Parse *pParse;
  if( getenv("NB_DBTRACE") ){
    fprintf(stderr, "NBERRTOPARSER db=%p errCode=%d\\n", (void*)db, errCode);
  }
  if( db==0 || (pParse = db->pParse)==0 ) return errCode;
""",
)

# ---- releaseMemArray --------------------------------------------------------
rep(
    """    Mem *pEnd = &p[N];
    sqlite3 *db = p->db;
    assert( db!=0 );
    if( db->pnBytesFreed ){
      do{
        if( p->szMalloc ) sqlite3DbFree(db, p->zMalloc);
      }while( (++p)<pEnd );
      return;
    }
""",
    """    Mem *pEnd = &p[N];
    sqlite3 *db = p->db;
    assert( db!=0 );
    if( getenv("NB_DBTRACE") ){
      fprintf(stderr, "NBRELMEM p=%p N=%d db=%p\\n", (void*)p, N, (void*)db);
    }
    if( getenv("NB_DBTRACE") ){
      fprintf(stderr, "NBRELMEM_PN db=%p pnBytesFreed=%p\\n",
        (void*)db, (void*)(db->pnBytesFreed));
    }
    if( db->pnBytesFreed ){
      if( getenv("NB_DBTRACE") ){
        fprintf(stderr, "NBRELMEM_SET db=%p\\n", (void*)db);
      }
      do{
        if( p->szMalloc ) sqlite3DbFree(db, p->zMalloc);
      }while( (++p)<pEnd );
      return;
    }
    if( getenv("NB_DBTRACE") ){
      fprintf(stderr, "NBRELMEM_ZERO db=%p\\n", (void*)db);
    }
""",
)

# ---- sqlite3VdbeMemRelease / vdbeMemClear / SetInt64 ------------------------
rep(
    """SQLITE_PRIVATE void sqlite3VdbeMemRelease(Mem *p){
  assert( sqlite3VdbeCheckMemInvariants(p) );
  if( VdbeMemDynamic(p) || p->szMalloc ){
    vdbeMemClear(p);
  }
}
""",
    """SQLITE_PRIVATE void sqlite3VdbeMemRelease(Mem *p){
  assert( sqlite3VdbeCheckMemInvariants(p) );
  if( getenv("NB_DBTRACE") ){
    fprintf(stderr, "NBVMREL p=%p db=%p flags=%x sz=%d\\n",
      (void*)p, (void*)p->db, (unsigned)p->flags, p->szMalloc);
  }
  if( VdbeMemDynamic(p) || p->szMalloc ){
    vdbeMemClear(p);
  }
}
""",
)
rep(
    """static SQLITE_NOINLINE void vdbeMemClear(Mem *p){
  if( VdbeMemDynamic(p) ){
""",
    """static SQLITE_NOINLINE void vdbeMemClear(Mem *p){
  if( getenv("NB_DBTRACE") ){
    fprintf(stderr, "NBVMCLEAR p=%p db=%p flags=%x sz=%d zMalloc=%p\\n",
      (void*)p, (void*)p->db, (unsigned)p->flags, p->szMalloc,
      (void*)p->zMalloc);
  }
  if( VdbeMemDynamic(p) ){
""",
)
rep(
    """SQLITE_PRIVATE void sqlite3VdbeMemSetInt64(Mem *pMem, i64 val){
  if( VdbeMemDynamic(pMem) ){
""",
    """SQLITE_PRIVATE void sqlite3VdbeMemSetInt64(Mem *pMem, i64 val){
  if( getenv("NB_DBTRACE") ){
    fprintf(stderr, "NBSETINT pMem=%p db=%p flags=%x sz=%d val=%lld\\n",
      (void*)pMem, (void*)pMem->db, (unsigned)pMem->flags, pMem->szMalloc,
      (long long)val);
  }
  if( VdbeMemDynamic(pMem) ){
""",
)

# ---- sqlite3VdbeMemTooBig ---------------------------------------------------
rep(
    """SQLITE_PRIVATE int sqlite3VdbeMemTooBig(Mem *p){
  assert( p->db!=0 );
""",
    """SQLITE_PRIVATE int sqlite3VdbeMemTooBig(Mem *p){
  assert( p->db!=0 );
  if( getenv("NB_DBTRACE") ){
    fprintf(stderr, "NBTOOBIG p=%p db=%p flags=%x n=%d\\n",
      (void*)p, (void*)p->db, (unsigned)p->flags, p->n);
  }
""",
)

dst.write_text(s)
print("patched", dst, len(s))
