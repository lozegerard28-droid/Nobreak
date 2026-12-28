#!/usr/bin/env python3
"""dbg_patch.py - add NB_DBG instrumentation to a SQLite 3.54.0 amalgamation
already patched by patch_trace.py + patch_sim_xz.py + patch_xz_extra.py.

Adds (lab only):
  - NBREADY <p> <aOp> <aVar> <aMem> <pFree> ... <zSql> at the end of
    sqlite3VdbeMakeReady;
  - NBEXEC  at sqlite3VdbeExec entry (one line per exec call);
  - NBWATCH per-opcode trace when aOp == (void*)strtoull(getenv("NB_WATCH"));
  - NBCLEAR at sqlite3VdbeClearObject entry (finalisation d'un Vdbe).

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


# ---- NBREADY : fin de sqlite3VdbeMakeReady --------------------------------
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

# ---- NBEXEC : entree de sqlite3VdbeExec ------------------------------------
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

# ---- NBWATCH : trace opcode par opcode du aOp surveille --------------------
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
    if( nb_watch && (void*)aOp==nb_watch && nb_wcnt<64 ){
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

# ---- NBCLEAR : sqlite3VdbeClearObject (finalisation) ----------------------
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

dst.write_text(s)
print("wrote", dst)
