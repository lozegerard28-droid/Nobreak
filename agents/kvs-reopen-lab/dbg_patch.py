#!/usr/bin/env python3
"""dbg_patch.py - add NB_DBG instrumentation to the fts5-filter harness source
(sqlite3_f.c) : print each prepared Vdbe (NBREADY) and each sqlite3VdbeExec
entry (NBEXEC) with its opcode list.  Lab only."""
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
"""  if( getenv("NB_DBG") ){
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
  if( getenv("NB_DBG") ){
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
""")

dst.write_text(s)
print("wrote", dst)
