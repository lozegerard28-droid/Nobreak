#!/usr/bin/env python3
"""patch_sqllog.py - lab-only instrumentation for the xSqllog experiment
(agents/sqllog-lab).  Applied to sqlite3.c already patched by
patch_sim_xz + patch_f + dbg_patch + patch_arb + patch_jop.

Compile with -DSQLITE_ENABLE_SQLLOG so that sqlite3Config has xSqllog /
pSqllogArg (same layout as the Apple binary: xLog, pLogArg, xSqllog,
pSqllogArg).

Additions (trace-only + address accessors; no behaviour change):
  - nb_sqllog_cfg_xlog(), nb_sqllog_cfg_plogarg(),
    nb_sqllog_cfg_xsqllog(), nb_sqllog_cfg_psqllogarg(): addresses of the
    real fields of sqlite3GlobalConfig in this binary (non-PIE, fixed);
  - NBSQL_TRACE line in vdbeInvokeSqllog (enabled by env NB_SQLLOG_TRACE=1,
    variable nb_sqllog_trace defined in sim_sqllog.c).

Usage: python3 patch_sqllog.py <in.c> <out.c>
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


# 1) accessors + trace in vdbeInvokeSqllog
rep(
    """static void vdbeInvokeSqllog(Vdbe *v){
  if( sqlite3GlobalConfig.xSqllog && v->rc==SQLITE_OK && v->zSql && v->pc>=0 ){
    char *zExpanded = sqlite3VdbeExpandSql(v, v->zSql);
    assert( v->db->init.busy==0 );
    if( zExpanded ){
      sqlite3GlobalConfig.xSqllog(
          sqlite3GlobalConfig.pSqllogArg, v->db, zExpanded, 1
      );
      sqlite3DbFree(v->db, zExpanded);
    }
  }
}""",
    """/* ---- sqllog-lab accessors (lab only) ---- */
void *nb_xlog_cfg_xlog(void){ return (void *)&sqlite3GlobalConfig.xLog; }
void *nb_xlog_cfg_plogarg(void){ return (void *)&sqlite3GlobalConfig.pLogArg; }
void *nb_xlog_cfg_xtest(void){ return (void *)&sqlite3GlobalConfig.xTestCallback; }
void *nb_xlog_cfg_blocal(void){ return (void *)&sqlite3GlobalConfig.bLocaltimeFault; }
void *nb_sqllog_cfg_xsqllog(void){ return (void *)&sqlite3GlobalConfig.xSqllog; }
void *nb_sqllog_cfg_psqllogarg(void){ return (void *)&sqlite3GlobalConfig.pSqllogArg; }

static void vdbeInvokeSqllog(Vdbe *v){
  if( sqlite3GlobalConfig.xSqllog && v->rc==SQLITE_OK && v->zSql && v->pc>=0 ){
    char *zExpanded = sqlite3VdbeExpandSql(v, v->zSql);
    assert( v->db->init.busy==0 );
    if( zExpanded ){
      extern int nb_sqllog_trace;
      if( nb_sqllog_trace ){
        int n = 0; while( zExpanded[n] && n < 1000000 ) n++;
        fprintf(stderr, "NBSQL_TRACE v=%p db=%p xSqllog=%p pArg=%p zExpanded=%p len=%d zSql=%p raw=%.120s\\n",
                (void *)v, (void *)v->db, (void *)sqlite3GlobalConfig.xSqllog,
                sqlite3GlobalConfig.pSqllogArg, (void *)zExpanded, n,
                (void *)v->zSql, v->zSql);
      }
      sqlite3GlobalConfig.xSqllog(
          sqlite3GlobalConfig.pSqllogArg, v->db, zExpanded, 1
      );
      sqlite3DbFree(v->db, zExpanded);
    }
  }
}""",
)


# 2) layout trace (NB_VDBE_LAYOUT=1) in sqlite3VdbeMakeReady
rep(
    """    p->nCursor = nCursor;
    p->nVar = (ynVar)nVar;
    initMemArray(p->aVar, nVar, db, MEM_Null);
    p->nMem = nMem;""",
    """    p->nCursor = nCursor;
    p->nVar = (ynVar)nVar;
    initMemArray(p->aVar, nVar, db, MEM_Null);
    p->nMem = nMem;
    if( getenv("NB_VDBE_LAYOUT") ){
      fprintf(stderr, "NBLAYOUT v=%p aOp=%p nOp=%d nOpAlloc=%d pFree=%p aMem=%p(+%ld) aVar=%p(+%ld) apArg=%p apCsr=%p(+%ld) nMem=%d nVar=%d nCursor=%d\\n",
        (void*)p, (void*)p->aOp, p->nOp, p->nOpAlloc, (void*)p->pFree,
        (void*)p->aMem, p->aMem ? (long)((char*)p->aMem-(char*)p->aOp) : -1L,
        (void*)p->aVar, p->aVar ? (long)((char*)p->aVar-(char*)p->aOp) : -1L,
        (void*)p->apArg, (void*)p->apCsr,
        p->apCsr ? (long)((char*)p->apCsr-(char*)p->aOp) : -1L,
        p->nMem, (int)p->nVar, p->nCursor);
    }""",
)

# 3) cursor trace in saveCursorPosition (NB_CUR_TRACE=1)
rep(
    """  if( pCur->curFlags & BTCF_Pinned ){
    return SQLITE_CONSTRAINT_PINNED;
  }
  if( pCur->eState==CURSOR_SKIPNEXT ){""",
    """  if( getenv("NB_CUR_TRACE") ){
    fprintf(stderr, "NBCUR pCur=%p pBtree=%p pPage=%p eState=%d curIntKey=%d ix=%d nKey=%lld pKey=%p curFlags=%x\\n",
      (void*)pCur, (void*)pCur->pBtree, (void*)pCur->pPage, (int)pCur->eState,
      (int)pCur->curIntKey, (int)pCur->ix, (long long)pCur->nKey, (void*)pCur->pKey, (unsigned)pCur->curFlags);
  }
  if( pCur->curFlags & BTCF_Pinned ){
    return SQLITE_CONSTRAINT_PINNED;
  }
  if( pCur->eState==CURSOR_SKIPNEXT ){""",
)


# 4) cursor open/close/list trace (NB_CUR_TRACE=1)
rep(
    """  pCur->eState = CURSOR_INVALID;
  pCur->pNext = pBt->pCursor;
  pBt->pCursor = pCur;""",
    """  pCur->eState = CURSOR_INVALID;
  pCur->pNext = pBt->pCursor;
  pBt->pCursor = pCur;
  if( getenv("NB_CUR_TRACE") ) fprintf(stderr, "NBCUR_OPEN pCur=%p pBt=%p pBtree=%p iTable=%u wr=%d sizeof=%ld\\n", (void*)pCur, (void*)pBt, (void*)p, (unsigned)iTable, wrFlag, (long)sizeof(BtCursor));""",
)
rep(
    """SQLITE_PRIVATE int sqlite3BtreeCloseCursor(BtCursor *pCur){
  Btree *pBtree = pCur->pBtree;""",
    """SQLITE_PRIVATE int sqlite3BtreeCloseCursor(BtCursor *pCur){
  Btree *pBtree = pCur->pBtree;
  if( getenv("NB_CUR_TRACE") ) fprintf(stderr, "NBCUR_CLOSE pCur=%p pBtree=%p pBt=%p eState=%d\\n", (void*)pCur, (void*)pBtree, (void*)pCur->pBt, (int)pCur->eState);""",
)
rep(
    """  do{
    if( p!=pExcept && (0==iRoot || p->pgnoRoot==iRoot) ){
      if( p->eState==CURSOR_VALID || p->eState==CURSOR_SKIPNEXT ){""",
    """  do{
    if( getenv("NB_CUR_TRACE") ){
      fprintf(stderr, "NBCUR_LIST p=%p pNext=%p pBt=%p pBtree=%p pgnoRoot=%u eState=%d ix=%d pPage=%p nKey=%lld\\n",
        (void*)p, (void*)p->pNext, (void*)p->pBt, (void*)p->pBtree, (unsigned)p->pgnoRoot,
        (int)p->eState, (int)p->ix, (void*)p->pPage, (long long)p->nKey);
    }
    if( p!=pExcept && (0==iRoot || p->pgnoRoot==iRoot) ){
      if( p->eState==CURSOR_VALID || p->eState==CURSOR_SKIPNEXT ){""",
)


# 5) VdbeHalt trace (NB_HALT_TRACE=1)
rep(
    """    if( eStatementOp ){
      rc = sqlite3VdbeCloseStatement(p, eStatementOp);""",
    """    if( getenv("NB_HALT_TRACE") ){
      fprintf(stderr, "NBHALT v=%p rc=%d eAct=%d iStmt=%d nStmt=%d autoCommit=%d eStmtOp=%d readOnly=%d bIsReader=%d\\n",
        (void*)p, p->rc, (int)p->errorAction, p->iStatement, db->nStatement, db->autoCommit, eStatementOp, (int)p->readOnly, (int)p->bIsReader);
    }
    if( eStatementOp ){
      rc = sqlite3VdbeCloseStatement(p, eStatementOp);""",
)

dst.write_text(s)
print("wrote", dst)
