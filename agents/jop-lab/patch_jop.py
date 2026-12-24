#!/usr/bin/env python3
"""patch_jop.py - lab-only hook to simulate the xFree -> JOP gadget swap
(arm64e gadget 0x19e913078 mimics: fn=[p+0x18], x0=[p+0x20], call fn(x0)).

Applied after patch_sim_xz.py + patch_f.py + dbg_patch.py + patch_arb.py
(sqlite3_arb.c -> sqlite3_jop.c):

  - in sqlite3BtreeUpdateMeta: arm the hook when idx==0 is written after a
    pivot idx==301 (page_size 1024 montage), if NB_JOP_ARM=1 (driver sets
    nb_jop_want_arm);
  - in sqlite3_free: before the normal free, if nb_jop_armed, call
    nb_jop_free_hook(p) (driver: trace or invoke the lab target).

Usage: python3 patch_jop.py <in.c> <out.c>
"""
import pathlib, sys

src = pathlib.Path(sys.argv[1]); dst = pathlib.Path(sys.argv[2])
s = src.read_text()


def rep(old, new):
    global s
    n = s.count(old)
    assert n == 1, (n, old[:100])
    s = s.replace(old, new)


# A. globals + prototype before sqlite3_free
rep(
"""SQLITE_API void sqlite3_free(void *p){
  if( p==0 ) return;  /* IMP: R-49053-54554 */
""",
"""int nb_jop_armed = 0;
int nb_jop_want_arm = 0;
int nb_jop_saw_pivot = 0;
long nb_jop_free_count = 0;
extern int nb_jop_free_hook(void *p);

SQLITE_API void sqlite3_free(void *p){
  if( p==0 ) return;  /* IMP: R-49053-54554 */
  if( nb_jop_armed ){
    nb_jop_free_count++;
    if( nb_jop_free_hook(p) ) return;
  }
""")

# B. arm in sqlite3BtreeUpdateMeta (after a idx==301 pivot, on idx==0 write)
rep(
"""  pP1 = pBt->pPage1->aData;
  rc = sqlite3PagerWrite(pBt->pPage1->pDbPage);
  if( rc==SQLITE_OK ){
    put4byte(&pP1[36 + idx*4], iMeta);
""",
"""  pP1 = pBt->pPage1->aData;
  if( nb_jop_want_arm && idx==301 ) nb_jop_saw_pivot = 1;
  rc = sqlite3PagerWrite(pBt->pPage1->pDbPage);
  if( rc==SQLITE_OK ){
    put4byte(&pP1[36 + idx*4], iMeta);
    if( nb_jop_want_arm && nb_jop_saw_pivot && idx==0 && !nb_jop_armed ){
      nb_jop_armed = 1;
      fprintf(stderr, "NBJOP_ARMED after write idx=0 val=%08x\\n", (unsigned)iMeta);
    }
""")

# B2. allocation backtrace hook (NB_JOP_ALLOCBT=<n>)
rep(
"""SQLITE_PRIVATE SQLITE_NOINLINE int sqlite3VdbeMemGrow(Mem *pMem, int n, int bPreserve){
  assert( sqlite3VdbeCheckMemInvariants(pMem) );
""",
"""SQLITE_PRIVATE SQLITE_NOINLINE int sqlite3VdbeMemGrow(Mem *pMem, int n, int bPreserve){
  {
    const char *_e = getenv("NB_JOP_ALLOCBT");
    if( _e && _e[0] && n >= atoi(_e) && n <= atoi(_e)+20 ){
      void *_bt[16]; int _nb = backtrace(_bt, 16); int _i;
      fprintf(stderr, "NBJOP_VMGROW n=%d mem=%p flags=%04x\\n", n, (void*)pMem, (unsigned)pMem->flags);
      for(_i=1; _i<_nb; _i++) fprintf(stderr, "  NBJOP_ABT[%d]=%p\\n", _i, _bt[_i]);
    }
  }
  assert( sqlite3VdbeCheckMemInvariants(pMem) );
""")

# B3. allocateCursor trace
rep(
"""  Mem *pMem = iCur>0 ? &p->aMem[p->nMem-iCur] : p->aMem;

  i64 nByte;
""",
"""  Mem *pMem = iCur>0 ? &p->aMem[p->nMem-iCur] : p->aMem;
  if( nb_jop_armed && nb_jop_memtrace ) fprintf(stderr, "NBJOP_ALLOCCUR iCur=%d nField=%d eCurType=%d pMem=%p flags=%04x szMalloc=%d zMalloc=%p z=%p nMem=%d nCursor=%d\\n", iCur, nField, (int)eCurType, (void*)pMem, (unsigned)pMem->flags, (int)pMem->szMalloc, (void*)pMem->zMalloc, (void*)pMem->z, p->nMem, p->nCursor);

  i64 nByte;
""")

# C. Mem release trace + Vdbe finalize trace after arming
rep(
"""static void releaseMemArray(Mem *p, int N){
  if( p && N ){
""",
"""extern int nb_jop_memtrace;
static void releaseMemArray(Mem *p, int N){
  if( p && N ){
    if( nb_jop_armed && nb_jop_memtrace ){
      int _i; Mem *_q = p;
      for(_i=0; _i<N; _i++, _q++){
        if( _q->flags || _q->szMalloc ){
          fprintf(stderr, "NBJOP_MEMREL db=%p mem=%p i=%d flags=%04x n=%d szMalloc=%d zMalloc=%p z=%p\\n",
                  (void*)_q->db, (void*)_q, _i, (unsigned)_q->flags, (int)_q->n, (int)_q->szMalloc,
                  (void*)_q->zMalloc, (void*)_q->z);
        }
      }
    }
""")

rep(
"""SQLITE_PRIVATE int sqlite3VdbeFinalize(Vdbe *p){
  int rc = SQLITE_OK;
""",
"""SQLITE_PRIVATE int sqlite3VdbeFinalize(Vdbe *p){
  int rc = SQLITE_OK;
  if( nb_jop_armed && nb_jop_memtrace ) fprintf(stderr, "NBJOP_VDBEFIN p=%p zSql=%s nOp=%d nMem=%d\\n", (void*)p, p->zSql?p->zSql:"(null)", p->nOp, p->nMem);
""")

rep(
"""SQLITE_API int sqlite3_finalize(sqlite3_stmt *pStmt){
  int rc;
  if( pStmt==0 ){
""",
"""SQLITE_API int sqlite3_finalize(sqlite3_stmt *pStmt){
  int rc;
  if( pStmt && nb_jop_armed && nb_jop_memtrace ){
    Vdbe *_v = (Vdbe*)pStmt;
    int _i;
    fprintf(stderr, "NBJOP_FINALIZE p=%p zSql=%s nOp=%d nMem=%d\\n", (void*)_v, _v->zSql?_v->zSql:"(null)", _v->nOp, _v->nMem);
    for(_i=0; _i<_v->nOp && _i<12; _i++){ Op *_o=&_v->aOp[_i]; fprintf(stderr, "  NBJOP_FOP[%d] op=%d p1=%d p2=%d p3=%d p4t=%d\\n", _i, _o->opcode, _o->p1, _o->p2, _o->p3, _o->p4type); }
    { int _m; for(_m=0; _m<=_v->nMem && _m<8; _m++){ Mem *_mm=&_v->aMem[_m]; fprintf(stderr, "  NBJOP_FMEM[%d] flags=%04x n=%d szMalloc=%d zMalloc=%p z=%p ui=%lld\\n", _m, (unsigned)_mm->flags, (int)_mm->n, (int)_mm->szMalloc, (void*)_mm->zMalloc, (void*)_mm->z, (long long)_mm->u.i); } }
    { void *_bt[16]; int _nb = backtrace(_bt, 16); int _i2; for(_i2=1; _i2<_nb && _i2<9; _i2++) fprintf(stderr, "  NBJOP_FBT[%d]=%p\\n", _i2, _bt[_i2]); }
  }
  if( pStmt==0 ){
""")

dst.write_text(s)
print("wrote", dst)
