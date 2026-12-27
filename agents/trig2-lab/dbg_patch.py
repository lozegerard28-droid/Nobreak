#!/usr/bin/env python3
"""dbg_patch.py - add NB_DBG instrumentation to the fts5-filter harness source
(sqlite3_f.c) : print each prepared Vdbe (NBREADY) and each sqlite3VdbeExec
entry (NBEXEC) with its opcode list.  Lab only.

NB_DBG=1      : full dump (NBREADY/NBEXEC + 40 vop/xop lines per Vdbe entry).
NB_DBG=count  : light mode used by trig2-lab: one line `NBX18 op=<xop0> p1=..`
                per sqlite3VdbeExec entry of a Vdbe with nOp==18 (the `ty_idx`
                statement whose aOp is overwritten by the fce5 overflow), and
                nothing else.  Keeps the trace files small (a few lines).
"""
import pathlib, sys

src = pathlib.Path(sys.argv[1]); dst = pathlib.Path(sys.argv[2])
s = src.read_text()


def rep(old, new):
    global s
    n = s.count(old)
    assert n == 1, (n, old[:80])
    s = s.replace(old, new)


rep("""  sqlite3VdbeRewind(p);
}

/*
** Close a VDBE cursor and release all the resources that cursor
""",
"""  if( getenv("NB_DBG") && getenv("NB_DBG")[0]!='c' ){
    int _i;
    fprintf(stderr, "NBREADY aOp=%p nOp=%d nOpAlloc=%d nMem=%d nVar=%d nCursor=%d zSql=%s\\n",
      (void*)p->aOp, p->nOp, p->nOpAlloc, p->nMem, p->nVar, p->nCursor, p->zSql?p->zSql:"(null)");
    for(_i=0; _i<p->nOp && _i<40; _i++){
      Op *_o = &p->aOp[_i];
      fprintf(stderr, "  vop%d op=%d p1=%d p2=%d p3=%d p4t=%d p4=%llx\\n", _i,
        _o->opcode, _o->p1, _o->p2, _o->p3, _o->p4type,
        (unsigned long long)(_o->p4.p ? (void*)_o->p4.p : 0));
    }
  }
  sqlite3VdbeRewind(p);
}

/*
** Close a VDBE cursor and release all the resources that cursor
""")

rep("""SQLITE_PRIVATE int sqlite3VdbeExec(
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
  {
    const char *_dbgm = getenv("NB_DBG");
    if( _dbgm ){
      if( _dbgm[0]=='c' ){
        if( p->nOp==18 ){
          fprintf(stderr, "NBX18 op=%d p1=%d zSql=%.40s\\n", (int)aOp[0].opcode,
            (int)aOp[0].p1, p->zSql ? p->zSql : "");
        }
      }else{
        int _i;
        fprintf(stderr, "NBEXEC aOp=%p nOp=%d nOpAlloc=%d nMem=%d nVar=%d nCursor=%d zSql=%s\\n",
          (void*)aOp, p->nOp, p->nOpAlloc, p->nMem, p->nVar, p->nCursor, p->zSql?p->zSql:"(null)");
        for(_i=0; _i<p->nOp && _i<40; _i++){
          Op *_o = &aOp[_i];
          fprintf(stderr, "  xop%d op=%d p1=%d p2=%d p3=%d p4t=%d p4=%llx\\n", _i,
            _o->opcode, _o->p1, _o->p2, _o->p3, _o->p4type,
            (unsigned long long)(_o->p4.p ? (void*)_o->p4.p : 0));
        }
      }
    }
  }
""")

dst.write_text(s)
print("wrote", dst)
