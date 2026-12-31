#!/usr/bin/env python3
"""dbg_patch.py - add NB_DBG instrumentation to a SQLite 3.54.0 amalgamation
already patched by patch_trace.py + patch_sim_xz.py + patch_xz_extra.py.

Derived from agents/aop-0112/dbg_patch.py (copy, extended here):
  - NBREADY at the end of sqlite3VdbeMakeReady;
  - NBEXEC  at sqlite3VdbeExec entry (one line per exec call);
  - NBWATCH per-opcode trace when aOp == (void*)strtoull(getenv("NB_WATCH"));
  - NBCLEAR at sqlite3VdbeClearObject entry (finalisation of a Vdbe);
  - NBSEEK  in fts5SegIterSeekInit: result of sqlite3_step / column_int on the
            cached internal statement pIdxSelect (new in issue4-gen).

Usage: dbg_patch.py <in.c> <out.c>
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


# ---- NBREADY : end of sqlite3VdbeMakeReady ---------------------------------
rep(
    """  sqlite3VdbeRewind(p);
}

/*
** Close a VDBE cursor and release all the resources that cursor
""",
    """  if( getenv("NB_DBG") ){
    fprintf(stderr, "NBREADY p=%p aOp=%p aVar=%p aMem=%p pFree=%p nOp=%d nOpAlloc=%d nMem=%d nVar=%d nCursor=%d zSql=%s\\n",
      (void*)p, (void*)p->aOp, (void*)p->aVar, (void*)p->aMem, (void*)p->pFree,
      p->nOp, p->nOpAlloc, p->nMem, (int)p->nVar, p->nCursor,
      p->zSql ? p->zSql : "(null)");
  }
  sqlite3VdbeRewind(p);
}

/*
** Close a VDBE cursor and release all the resources that cursor
""",
)

# ---- NBEXEC : entry of sqlite3VdbeExec --------------------------------------
rep(
    """SQLITE_PRIVATE int sqlite3VdbeExec(
  Vdbe *p                    /* The VDBE */
){
  Op *aOp = p->aOp;          /* Copy of p->aOp */
  Op *pOp = aOp;             /* Current operation */
""",
    """SQLITE_PRIVATE int sqlite3VdbeExec(
  Vdbe *p                    /* The VDBE */
){
  Op *aOp = p->aOp;          /* Copy of p->aOp */
  Op *pOp = aOp;             /* Current operation */
  if( getenv("NB_DBG") ){
    static int nb_exec_no = 0;
    nb_exec_no++;
    fprintf(stderr, "NBEXEC no=%d p=%p aOp=%p nOp=%d nOpAlloc=%d pc=%d nMem=%d nVar=%d nCursor=%d zSql=%s\\n",
      nb_exec_no, (void*)p, (void*)aOp, p->nOp, p->nOpAlloc, p->pc, p->nMem, (int)p->nVar, p->nCursor,
      p->zSql ? p->zSql : "(null)");
  }
""",
)

# ---- NBWATCH : per-opcode trace of the watched aOp -------------------------
rep(
    """  for(pOp=&aOp[p->pc]; 1; pOp++){
    /* Errors are detected by individual opcodes, with an immediate
    ** jumps to abort_due_to_error. */
""",
    """  { static void *nb_watch = 0; static int nb_watch_init = 0, nb_wcnt = 0;
    if( !nb_watch_init ){
      const char *e = getenv("NB_WATCH");
      nb_watch = e ? (void*)strtoull(e, 0, 0) : 0;
      nb_watch_init = 1;
    }
    if( nb_watch && ((void*)aOp==nb_watch || (nb_watch==(void*)1 && ((aOp[0].opcode==72 && aOp[1].opcode==85) || (aOp[0].opcode==71 && aOp[1].opcode==5)))) && nb_wcnt<128 ){
      nb_wcnt++;
      fprintf(stderr, "NBWATCH n=%d aOp=%p slot=%ld op=%d p4t=%d p5=%d p1=%d p2=%d p3=%d p4=%llx\\n",
        nb_wcnt, (void*)aOp, (long)(&aOp[p->pc]-aOp),
        (int)aOp[p->pc].opcode, (int)aOp[p->pc].p4type, (int)aOp[p->pc].p5,
        (int)aOp[p->pc].p1, (int)aOp[p->pc].p2, (int)aOp[p->pc].p3,
        (unsigned long long)(aOp[p->pc].p4.p ? (void*)aOp[p->pc].p4.p : 0));
    }
  }
  for(pOp=&aOp[p->pc]; 1; pOp++){
    /* Errors are detected by individual opcodes, with an immediate
    ** jumps to abort_due_to_error. */
""",
)

# ---- NBOP : per-opcode trace of the watched (or forged-signature) aOp ------
rep(
    """  for(pOp=&aOp[p->pc]; 1; pOp++){
    /* Errors are detected by individual opcodes, with an immediate
    ** jumps to abort_due_to_error. */
""",
    """  for(pOp=&aOp[p->pc]; 1; pOp++){
    { static void *nb_w2 = 0; static int nb_w2_init = 0, nb_op_cnt = 0;
      if( !nb_w2_init ){
        const char *e = getenv("NB_WATCH");
        nb_w2 = e ? (void*)strtoull(e, 0, 0) : 0;
        nb_w2_init = 1;
      }
      if( nb_w2 && ((void*)aOp==nb_w2 || (nb_w2==(void*)1 && ((aOp[0].opcode==72 && aOp[1].opcode==85) || (aOp[0].opcode==71 && aOp[1].opcode==5))))
       && nb_op_cnt<64 ){
        nb_op_cnt++;
        fprintf(stderr, "NBOP n=%d aOp=%p slot=%ld op=%d p4t=%d p5=%d p1=%d p2=%d p3=%d\\n",
          nb_op_cnt, (void*)aOp, (long)(pOp-aOp), (int)pOp->opcode, (int)pOp->p4type,
          (int)pOp->p5, (int)pOp->p1, (int)pOp->p2, (int)pOp->p3);
      }
    }
    /* Errors are detected by individual opcodes, with an immediate
    ** jumps to abort_due_to_error. */
""",
)

# ---- NBCLEAR : sqlite3VdbeClearObject (finalisation) ------------------------
rep(
    """static void sqlite3VdbeClearObject(sqlite3 *db, Vdbe *p){
  SubProgram *pSub, *pNext;
  assert( db!=0 );
""",
    """static void sqlite3VdbeClearObject(sqlite3 *db, Vdbe *p){
  SubProgram *pSub, *pNext;
  assert( db!=0 );
  if( getenv("NB_DBG") ){
    fprintf(stderr, "NBCLEAR p=%p aOp=%p aVar=%p aVar0db=%p aMem=%p aColName=%p nOp=%d nOpAlloc=%d nVar=%d nMem=%d nRes=%d eVdbeState=%d zSql=%s\\n",
      (void*)p, (void*)p->aOp, (void*)p->aVar, p->aVar ? (void*)p->aVar->db : 0,
      (void*)p->aMem, (void*)p->aColName, p->nOp, p->nOpAlloc, (int)p->nVar, p->nMem, p->nResColumn, (int)p->eVdbeState,
      p->zSql ? p->zSql : "(null)");
  }
""",
)

# ---- NBSEEK : result of the cached pIdxSelect step in fts5SegIterSeekInit ---
rep(
    """  sqlite3_bind_int(pIdxSelect, 1, pSeg->iSegid);
  sqlite3_bind_blob(pIdxSelect, 2, pTerm, nTerm, SQLITE_STATIC);
  if( SQLITE_ROW==sqlite3_step(pIdxSelect) ){
    i64 val = sqlite3_column_int(pIdxSelect, 0);
    iPg = (int)(val>>1);
    bDlidx = (val & 0x0001);
  }
""",
    """  sqlite3_bind_int(pIdxSelect, 1, pSeg->iSegid);
  sqlite3_bind_blob(pIdxSelect, 2, pTerm, nTerm, SQLITE_STATIC);
  {
    Vdbe *nb_pv = (Vdbe*)pIdxSelect;
    int nb_rc;
    i64 nb_val = -1;
    if( getenv("NB_DBG") ){
      fprintf(stderr, "NBSEEK pre p=%p vdbe=%p aOp=%p aVar=%p nOp=%d nOpAlloc=%d nVar=%d nMem=%d eVdbeState=%d pc=%d expmask=%x smimask=%x expired=%d\\n",
        (void*)p, (void*)nb_pv, (void*)nb_pv->aOp, (void*)nb_pv->aVar, nb_pv->nOp, nb_pv->nOpAlloc,
        (int)nb_pv->nVar, nb_pv->nMem, (int)nb_pv->eVdbeState, nb_pv->pc,
        (unsigned)nb_pv->expmask, (unsigned)nb_pv->smimask, (int)nb_pv->expired);
    }
    nb_rc = sqlite3_step(pIdxSelect);
    if( nb_rc==SQLITE_ROW ){
      nb_val = sqlite3_column_int(pIdxSelect, 0);
      iPg = (int)(nb_val>>1);
      bDlidx = (nb_val & 0x0001);
    }
    if( getenv("NB_DBG") ){
      fprintf(stderr, "NBSEEK post p=%p vdbe=%p rc=%d val=%lld iPg=%d bDlidx=%d\\n",
        (void*)p, (void*)nb_pv, nb_rc, (long long)nb_val, iPg, bDlidx);
    }
  }
""",
)


# ---- NBBIND : vdbeUnbind (expired flag) ------------------------------------
rep(
    """  if( p->expmask!=0 && (p->expmask & (i>=31 ? 0x80000000 : (u32)1<<i))!=0 ){
    /* We might avoid a reprepare here if p->smimask is set and the old
    ** value is an integer other than (0,1).  But that is such a corner
    ** case that it does not seem worth the extra code to implement. */
    p->expired = 1;
  }
""",
    """  if( getenv("NB_DBG") ){
    fprintf(stderr, "NBBIND p=%p i=%u expmask=%x smimask=%x expired_before=%d zSql=%s\\n",
      (void*)p, i, (unsigned)p->expmask, (unsigned)p->smimask, (int)p->expired,
      p->zSql ? p->zSql : "(null)");
  }
  if( p->expmask!=0 && (p->expmask & (i>=31 ? 0x80000000 : (u32)1<<i))!=0 ){
    /* We might avoid a reprepare here if p->smimask is set and the old
    ** value is an integer other than (0,1).  But that is such a corner
    ** case that it does not seem worth the extra code to implement. */
    p->expired = 1;
  }
""",
)

# ---- NBVAR : sqlite3VdbeReprepareOnBind (who sets expmask) -----------------
rep(
    """  m = (iVar>=32) ? 0x80000000 : ((u32)1 << (iVar-1));
  v->expmask |= m;
""",
    """  m = (iVar>=32) ? 0x80000000 : ((u32)1 << (iVar-1));
  v->expmask |= m;
  if( getenv("NB_DBG") ){
    void *nb_bt[10];
    int nb_i, nb_n = backtrace(nb_bt, 10);
    fprintf(stderr, "NBVAR iVar=%d small=%d zSql=%s bt=", iVar, bSmallint,
      v->zSql ? v->zSql : "(null)");
    for(nb_i=0; nb_i<nb_n; nb_i++) fprintf(stderr, "%p,", nb_bt[nb_i]);
    fprintf(stderr, "\\n");
  }
""",
)

# ---- NBEXP : sqlite3Step expired branch ------------------------------------
rep(
    """      if( p->expired ){
        p->rc = SQLITE_SCHEMA;
        rc = SQLITE_ERROR;
""",
    """      if( p->expired ){
        if( getenv("NB_DBG") ){
          fprintf(stderr, "NBEXP p=%p aOp=%p zSql=%s\\n", (void*)p, (void*)p->aOp,
            p->zSql ? p->zSql : "(null)");
        }
        p->rc = SQLITE_SCHEMA;
        rc = SQLITE_ERROR;
""",
)

dst.write_text(s)
print("wrote", dst)
