#!/usr/bin/env python3
"""trig_patch.py - lab-only instrumentation for the trig2-lab experiments.

Applied to sqlite3_dbg.c = agents/fts5-filter/build.sh output (patch_sim_xz +
patch_f) + dbg_patch.py.  Compiled with -DSQLITE_ENABLE_SQLLOG (same field
layout as the Apple 27.3 binary: xLog, pLogArg, xSqllog, pSqllogArg).

Additions (trace-only, no behaviour change):
  - NB_SETCOOKIE : OP_SetCookie trace (iDb, idx, val, pPage1, aData,
                   rel_aData, P2_aData) + rc after sqlite3BtreeUpdateMeta.
                   For an out-of-range P1 (>= db->nDb) prints only the raw
                   pDb->pBt value WITHOUT dereferencing it (the real call then
                   proceeds and may crash, as on the device).
  - NB_SQLEXEC   : OP_SqlExec trace after sqlite3_exec (rc, err, SQL text).
  - NB_SQLLOG    : vdbeInvokeSqllog trace (xSqllog, pSqllogArg, expanded SQL).
  - nb_cfg_xlog(), nb_cfg_plogarg(), nb_cfg_xsqllog(), nb_cfg_psqllogarg():
    addresses of the real sqlite3GlobalConfig fields in this binary (so the
    driver can install a lab hook without a SetCookie write).
Usage: python3 trig_patch.py <in.c> <out.c>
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


# 1) OP_SetCookie trace
rep(
    """  /* See note about index shifting on OP_ReadCookie */
  rc = sqlite3BtreeUpdateMeta(pDb->pBt, pOp->p2, pOp->p3);
  if( pOp->p2==BTREE_SCHEMA_VERSION ){""",
    """  /* See note about index shifting on OP_ReadCookie */
  if( getenv("NB_SETCOOKIE") ){
    if( pOp->p1>=0 && pOp->p1<db->nDb ){
      BtShared *_pb = pDb->pBt ? pDb->pBt->pBt : 0;
      MemPage *_pg = _pb ? _pb->pPage1 : 0;
      fprintf(stderr, "NBSETCOOKIE iDb=%d idx=%d val=%08x nDb=%d pBt=%p pPage1=%p aData=%p",
        pOp->p1, pOp->p2, (unsigned)pOp->p3, db->nDb, (void*)pDb->pBt,
        (void*)_pg, (void*)(_pg ? _pg->aData : 0));
      if( _pg ){
        long _rel = (long)((char*)&_pg->aData - (char*)_pg->aData);
        fprintf(stderr, " rel_aData=%ld P2_aData=%ld P2_aDataHi=%ld", _rel, (_rel - 36) / 4, (_rel + 4 - 36) / 4);
      }
      fprintf(stderr, "\\n");
    }else{
      fprintf(stderr, "NBSETCOOKIE iDb=%d idx=%d val=%08x nDb=%d OUT_OF_RANGE pBt_raw=%p\\n",
        pOp->p1, pOp->p2, (unsigned)pOp->p3, db->nDb, (void*)pDb->pBt);
    }
  }
  rc = sqlite3BtreeUpdateMeta(pDb->pBt, pOp->p2, pOp->p3);
  if( getenv("NB_SETCOOKIE") ){
    fprintf(stderr, "NBSETCOOKIE_RC iDb=%d idx=%d rc=%d\\n", pOp->p1, pOp->p2, rc);
  }
  if( pOp->p2==BTREE_SCHEMA_VERSION ){""",
)

# 2) OP_SqlExec trace
rep(
    """  rc = sqlite3_exec(db, pOp->p4.z, 0, 0, &zErr);
  db->nSqlExec--;""",
    """  rc = sqlite3_exec(db, pOp->p4.z, 0, 0, &zErr);
  if( getenv("NB_SQLEXEC") ){
    fprintf(stderr, "NBSQLEXEC depth=%d rc=%d ext=%d err=%s sql=%.200s\\n",
      db->nSqlExec, rc, sqlite3_extended_errcode(db), zErr ? zErr : "(none)",
      pOp->p4.z ? pOp->p4.z : "(null)");
  }
  db->nSqlExec--;""",
)

# 3) accessors + trace in vdbeInvokeSqllog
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
    """/* ---- trig2-lab accessors (lab only) ---- */
void *nb_cfg_xlog(void){ return (void *)&sqlite3GlobalConfig.xLog; }
void *nb_cfg_plogarg(void){ return (void *)&sqlite3GlobalConfig.pLogArg; }
void *nb_cfg_xsqllog(void){ return (void *)&sqlite3GlobalConfig.xSqllog; }
void *nb_cfg_psqllogarg(void){ return (void *)&sqlite3GlobalConfig.pSqllogArg; }

static void vdbeInvokeSqllog(Vdbe *v){
  if( sqlite3GlobalConfig.xSqllog && v->rc==SQLITE_OK && v->zSql && v->pc>=0 ){
    char *zExpanded = sqlite3VdbeExpandSql(v, v->zSql);
    assert( v->db->init.busy==0 );
    if( zExpanded ){
      extern int nb_sqllog_trace;
      if( nb_sqllog_trace ){
        fprintf(stderr, "NBSQL_TRACE xSqllog=%p pArg=%p db=%p zSql=%p zExpanded=%p raw=%.120s\\n",
                (void *)sqlite3GlobalConfig.xSqllog, sqlite3GlobalConfig.pSqllogArg,
                (void *)v->db, (void *)v->zSql, (void *)zExpanded, v->zSql);
      }
      sqlite3GlobalConfig.xSqllog(
          sqlite3GlobalConfig.pSqllogArg, v->db, zExpanded, 1
      );
      sqlite3DbFree(v->db, zExpanded);
    }
  }
}""",
)

dst.write_text(s)
print("wrote", dst)
