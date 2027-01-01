#!/usr/bin/env python3
"""patch_ap.py <sqlite3.c 3.53.0> <out.c>

Prepare the SQLite 3.53.0 amalgamation (same source generation as Apple
libsqlite3 27.3: dated 2026-04-09, Apple opcode numbers 73/86/72, no
smimask) for the apple-frame laboratory:

  1. SQLITE_MALLOC/REALLOC/FREE/MALLOCSIZE -> nb_malloc/nb_realloc/nb_free/
     nb_size (XZone lab model; SQLITE_MALLOCSIZE = requested size as in
     issue4-gen).  growOpArray is patched to set pParse->szOpAlloc from
     nb_blocksize(pNew) (the XZone class size = Apple zone->size), falling
     back to sqlite3DbMallocSize() for lookaside slots: this reproduces
     Apple 27.3 Parse+0x40 and MakeReady nFree = ROUNDDOWN8(1024 - 720) =
     304 (aVar = aOp+0x380, apCsr = aOp+0x368).  A global change of
     SQLITE_MALLOCSIZE to the block size breaks 3.53 schema parsing (lab
     observation, v1 crash), so it is kept scoped to growOpArray.
  2. struct sqlite3_value (Mem) gets an 8-byte tail -> sizeof(Mem)=64
     (Apple queue +0x38); all field offsets stay vanilla.
  3. traces [T4]/[T34] + nb_report_overflow() at the end of
     fts5SegiterPoslist (Issue 4 generalized overflow).
  4. NB_DBG instrumentation: NBREADY (MakeReady: offsets aVar/apCsr in the
     aOp block, sizeof Mem/Op), NBEXEC, NBOP (opcodes of the forged block
     nb_apple_aop), NBSEEK (pIdxSelect pre/post), NBBIND (vdbeUnbind
     expmask/expired), NBEXP (sqlite3Step expired branch), NBCLEAR.

Usage: patch_ap.py <in.c> <out.c>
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


# ---- 1. XZone allocator + block-size xSize --------------------------------
rep(
    "#ifdef SQLITE_SYSTEM_MALLOC\n#if defined(__APPLE__) && !defined(SQLITE_WITHOUT_ZONEMALLOC)\n",
    "#include \"xz_sim.h\"\n\n#ifdef SQLITE_SYSTEM_MALLOC\n#if defined(__APPLE__) && !defined(SQLITE_WITHOUT_ZONEMALLOC)\n",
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

# ---- 1b. Apple Parse+0x40: growOpArray szOpAlloc = real block size -------
rep(
    """  if( pNew ){
    p->szOpAlloc = sqlite3DbMallocSize(p->db, pNew);
    v->nOpAlloc = p->szOpAlloc/sizeof(Op);
""",
    """  if( pNew ){
    p->szOpAlloc = (int)nb_blocksize(pNew);
    if( p->szOpAlloc==0 ) p->szOpAlloc = sqlite3DbMallocSize(p->db, pNew);
    v->nOpAlloc = p->szOpAlloc/sizeof(Op);
""",
)

# ---- 2. Mem = 64 bytes (Apple queue) --------------------------------------
rep(
    """  void (*xDel)(void*);/* Destructor for Mem.z - only valid if MEM_Dyn */
#ifdef SQLITE_DEBUG
""",
    """  void (*xDel)(void*);/* Destructor for Mem.z - only valid if MEM_Dyn */
  u64 nbApplePad;     /* lab: emulate Apple 27.3 Mem size 64 (tail +0x38) */
#ifdef SQLITE_DEBUG
""",
)

# ---- 3. Issue 4 traces + overflow report ----------------------------------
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
""",
)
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
  }
  fprintf(stderr, "[T34] segiter detail=%d nPos=%d n=%d cap=%d\\n",
          p->pConfig->eDetail, pSeg->nPos, pBuf->n, pBuf->nSpace);
  if( pBuf->n>pBuf->nSpace ){
    nb_report_overflow(pBuf->p, (size_t)pBuf->nSpace, (size_t)pBuf->nSpace,
                       &pBuf->p[pBuf->nSpace], (size_t)(pBuf->n-pBuf->nSpace),
                       (long long)pSeg->iRowid);
  }
}
""",
)

# ---- 4a. NBREADY ----------------------------------------------------------
rep(
    """  sqlite3VdbeRewind(p);
}

/*
** Close a VDBE cursor and release all the resources that cursor
""",
    """  if( getenv("NB_DBG") ){
    fprintf(stderr, "NBREADY p=%p aOp=%p aVar=%p aMem=%p pFree=%p aVar_off=%#lx apCsr_off=%#lx nOp=%d nOpAlloc=%d nMem=%d nVar=%d nCursor=%d sizeofMem=%d sizeofOp=%d zSql=%s\\n",
      (void*)p, (void*)p->aOp, (void*)p->aVar, (void*)p->aMem, (void*)p->pFree,
      p->aVar ? (unsigned long)((char*)p->aVar-(char*)p->aOp) : 0UL,
      p->apCsr ? (unsigned long)((char*)p->apCsr-(char*)p->aOp) : 0UL,
      p->nOp, p->nOpAlloc, p->nMem, (int)p->nVar, p->nCursor,
      (int)sizeof(Mem), (int)sizeof(Op),
      p->zSql ? p->zSql : "(null)");
  }
  sqlite3VdbeRewind(p);
}

/*
** Close a VDBE cursor and release all the resources that cursor
""",
)

# ---- 4b. NBEXEC -----------------------------------------------------------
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
    fprintf(stderr, "NBEXEC no=%d p=%p aOp=%p nOp=%d nOpAlloc=%d pc=%d nMem=%d nVar=%d nCursor=%d ro=%d reader=%d nAct=%d nWr=%d zSql=%s\\n",
      nb_exec_no, (void*)p, (void*)aOp, p->nOp, p->nOpAlloc, p->pc, p->nMem, (int)p->nVar, p->nCursor,
      (int)p->readOnly, (int)p->bIsReader, p->db->nVdbeActive, p->db->nVdbeWrite,
      p->zSql ? p->zSql : "(null)");
    if( p->nOp==63 ){
      fprintf(stderr, "NBCTAS50 p=%p aOp50=%p op=%d p1=%d p2=%d p4t=%d p5=%d\\n",
        (void*)p, (void*)&aOp[50], (int)aOp[50].opcode, aOp[50].p1, aOp[50].p2,
        (int)aOp[50].p4type, (int)aOp[50].p5);
    }
  }
""",
)

# ---- 4c. NBOP (forged block only) -----------------------------------------
rep(
    """  for(pOp=&aOp[p->pc]; 1; pOp++){
    /* Errors are detected by individual opcodes, with an immediate
    ** jumps to abort_due_to_error. */
""",
    """  for(pOp=&aOp[p->pc]; 1; pOp++){
    { static int nb_op_cnt = 0;
      if( (void*)aOp==nb_apple_aop && nb_op_cnt<64 ){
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

# ---- 4d. NBBIND (vdbeUnbind expmask/expired) ------------------------------
rep(
    """  if( p->expmask!=0 && (p->expmask & (i>=31 ? 0x80000000 : (u32)1<<i))!=0 ){
    p->expired = 1;
  }
  return SQLITE_OK;
}
""",
    """  if( getenv("NB_DBG") ){
    fprintf(stderr, "NBBIND p=%p i=%u expmask=%x expired_before=%d zSql=%s\\n",
      (void*)p, i, (unsigned)p->expmask, (int)p->expired,
      p->zSql ? p->zSql : "(null)");
  }
  if( p->expmask!=0 && (p->expmask & (i>=31 ? 0x80000000 : (u32)1<<i))!=0 ){
    p->expired = 1;
  }
  return SQLITE_OK;
}
""",
)

# ---- 4e. NBEXP (sqlite3Step expired branch) -------------------------------
rep(
    """      if( p->expired ){
        p->rc = SQLITE_SCHEMA;
""",
    """      if( p->expired ){
        if( getenv("NB_DBG") ){
          fprintf(stderr, "NBEXP p=%p aOp=%p zSql=%s\\n", (void*)p, (void*)p->aOp,
            p->zSql ? p->zSql : "(null)");
        }
        p->rc = SQLITE_SCHEMA;
""",
)

# ---- 4f. NBSEEK (cached pIdxSelect step) ----------------------------------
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
      fprintf(stderr, "NBSEEK pre p=%p vdbe=%p aOp=%p aVar=%p nOp=%d nOpAlloc=%d nVar=%d nMem=%d eVdbeState=%d pc=%d expmask=%x expired=%d\\n",
        (void*)p, (void*)nb_pv, (void*)nb_pv->aOp, (void*)nb_pv->aVar, nb_pv->nOp, nb_pv->nOpAlloc,
        (int)nb_pv->nVar, nb_pv->nMem, (int)nb_pv->eVdbeState, nb_pv->pc,
        (unsigned)nb_pv->expmask, (int)nb_pv->expired);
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

# ---- 4f2. NBHALT (sqlite3VdbeHalt entry) ----------------------------------
rep(
    """SQLITE_PRIVATE int sqlite3VdbeHalt(Vdbe *p){
  int rc;                         /* Used to store transient return codes */
  sqlite3 *db = p->db;
""",
    """SQLITE_PRIVATE int sqlite3VdbeHalt(Vdbe *p){
  int rc;                         /* Used to store transient return codes */
  sqlite3 *db = p->db;
  if( getenv("NB_DBG") ){
    fprintf(stderr, "NBHALT p=%p pc=%d state=%d ro=%d reader=%d nAct=%d nWr=%d rc=%d errAction=%d zSql=%s\\n",
      (void*)p, p->pc, (int)p->eVdbeState, (int)p->readOnly, (int)p->bIsReader,
      db->nVdbeActive, db->nVdbeWrite, p->rc, p->errorAction,
      p->zSql ? p->zSql : "(null)");
  }
""",
)

# ---- 4h. NBSAVEPOINT (OP_Savepoint BEGIN refused: active writers) --------
rep(
    """    if( db->nVdbeWrite>0 ){
      /* A new savepoint cannot be created if there are active write
      ** statements (i.e. open read/write incremental blob handles).
      */
      sqlite3VdbeError(p, "cannot open savepoint - SQL statements in progress");
""",
    """    if( db->nVdbeWrite>0 ){
      if( getenv("NB_DBG") ){
        Vdbe *nbv; int nbk = 0;
        fprintf(stderr, "NBSAVEPOINT p=%p aOp=%p pOp=%p p_aOp=%p slot=%ld p1=%d zName=%s zSql=%s nWr=%d nAct=%d\\n", (void*)p,
          (void*)aOp, (void*)pOp, (void*)p->aOp, (long)(pOp-aOp), (int)pOp->p1,
          pOp->p4.z ? pOp->p4.z : "(null)",
          p->zSql ? p->zSql : "(null)", db->nVdbeWrite, db->nVdbeActive);
        { int nb_i; long nb_s0 = (long)(pOp-aOp);
          for(nb_i=-8; nb_i<=8; nb_i++){
            long nb_s = nb_s0 + nb_i;
            if( nb_s>=0 && nb_s<p->nOp ){
              fprintf(stderr, "    NBOPC %ld op=%d p1=%d p2=%d p3=%d p4t=%d p5=%d p4=%llx\\n",
                nb_s, (int)aOp[nb_s].opcode, aOp[nb_s].p1, aOp[nb_s].p2, aOp[nb_s].p3,
                (int)aOp[nb_s].p4type, (int)aOp[nb_s].p5,
                (unsigned long long)(aOp[nb_s].p4.p ? (void*)aOp[nb_s].p4.p : 0));
            }
          }
        }
        for(nbv=db->pVdbe; nbv && nbk<16; nbv=nbv->pVNext, nbk++){
          fprintf(stderr, "  NBSAV vdbe=%p ro=%d state=%d pc=%d nOp=%d zSql=%s\\n",
            (void*)nbv, (int)nbv->readOnly, (int)nbv->eVdbeState, nbv->pc, nbv->nOp,
            nbv->zSql ? nbv->zSql : "(null)");
        }
      }
      /* A new savepoint cannot be created if there are active write
      ** statements (i.e. open read/write incremental blob handles).
      */
      sqlite3VdbeError(p, "cannot open savepoint - SQL statements in progress");
""",
)

# ---- 4g. NBCLEAR ----------------------------------------------------------
rep(
    """static void sqlite3VdbeClearObject(sqlite3 *db, Vdbe *p){
  SubProgram *pSub, *pNext;
  assert( db!=0 );
  assert( p->db==0 || p->db==db );
""",
    """static void sqlite3VdbeClearObject(sqlite3 *db, Vdbe *p){
  SubProgram *pSub, *pNext;
  assert( db!=0 );
  assert( p->db==0 || p->db==db );
  if( getenv("NB_DBG") ){
    fprintf(stderr, "NBCLEAR p=%p aOp=%p aVar=%p aVar0db=%p aMem=%p nOp=%d nOpAlloc=%d nVar=%d nMem=%d eVdbeState=%d zSql=%s\\n",
      (void*)p, (void*)p->aOp, (void*)p->aVar, p->aVar ? (void*)p->aVar->db : 0,
      (void*)p->aMem, p->nOp, p->nOpAlloc, (int)p->nVar, p->nMem, (int)p->eVdbeState,
      p->zSql ? p->zSql : "(null)");
  }
""",
)

dst.write_text(s)
print("patched", dst, len(s))
