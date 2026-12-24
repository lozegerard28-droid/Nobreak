#!/usr/bin/env python3
"""patch_arb.py - lab-only instrumentation for the arb-write experiments.

Applied after patch_sim_xz.py + patch_f.py + dbg_patch.py to the SQLite 3.54.0
amalgamation (sqlite3_dbg.c -> sqlite3_arb.c):
  - NB_SETCOOKIE : print pPage1 / aData / aOp / aMem and the P2 that would hit
                   the MemPage.aData field (relative to the current aData);
  - NB_FTSTAB    : print Fts5FullTable pointers on init/free and the value of
                   iSavepoint at free time (to observe a runtime-addressed write).
Usage: python3 patch_arb.py <in.c> <out.c>
"""
import pathlib, sys

src = pathlib.Path(sys.argv[1]); dst = pathlib.Path(sys.argv[2])
s = src.read_text()

def rep(old, new):
    global s
    n = s.count(old)
    assert n == 1, (n, old[:90])
    s = s.replace(old, new)

# A. OP_SetCookie instrumentation
rep(
"""  /* See note about index shifting on OP_ReadCookie */
  rc = sqlite3BtreeUpdateMeta(pDb->pBt, pOp->p2, pOp->p3);
""",
"""  /* See note about index shifting on OP_ReadCookie */
  if( getenv("NB_SETCOOKIE") ){
    BtShared *_pb = pDb->pBt ? pDb->pBt->pBt : 0;
    MemPage *_pg = _pb ? _pb->pPage1 : 0;
    fprintf(stderr, "NBSETCOOKIE iDb=%d idx=%d val=%08x pPage1=%p aData=%p aOp=%p aMem=%p", pOp->p1, pOp->p2, (unsigned)pOp->p3,
      (void*)_pg, (void*)(_pg ? _pg->aData : 0), (void*)aOp, (void*)aMem);
    if( _pg ){
      long _rel = (long)((char*)&_pg->aData - (char*)_pg->aData);
      fprintf(stderr, " rel_aData=%ld P2_aData=%ld P2_aDataHi=%ld", _rel, (_rel - 36) / 4, (_rel + 4 - 36) / 4);
    }
    fprintf(stderr, "\\n");
  }
  rc = sqlite3BtreeUpdateMeta(pDb->pBt, pOp->p2, pOp->p3);
""")

# B. Fts5FullTable allocation trace
rep(
"""  pTab = (Fts5FullTable*)sqlite3Fts5MallocZero(&rc, sizeof(Fts5FullTable));
""",
"""  pTab = (Fts5FullTable*)sqlite3Fts5MallocZero(&rc, sizeof(Fts5FullTable));
  if( pTab && nb_nftstab < 32 ) nb_ftstabs[nb_nftstab++] = (void*)pTab;
  if( getenv("NB_FTSTAB") ) fprintf(stderr, "NBFTSTAB_INIT=%p sizeof=%zu\\n", (void*)pTab, sizeof(Fts5FullTable));
""")

# C. Fts5FullTable free trace (iSavepoint read back before release)
rep(
"""static void fts5FreeVtab(Fts5FullTable *pTab){
  if( pTab ){
    sqlite3Fts5IndexClose(pTab->p.pIndex);
""",
"""void *nb_ftstabs[32];
int nb_nftstab = 0;
static void fts5FreeVtab(Fts5FullTable *pTab){
  if( pTab ){
    if( getenv("NB_FTSTAB") ) fprintf(stderr, "NBFTSTAB_FREE=%p iSavepoint=%d pSortCsr=%p pConfig=%p pStorage=%p pGlobal=%p\\n",
      (void*)pTab, pTab->iSavepoint, (void*)pTab->pSortCsr, (void*)pTab->p.pConfig, (void*)pTab->pStorage, (void*)pTab->pGlobal);
    sqlite3Fts5IndexClose(pTab->p.pIndex);
""")

# D. per-opcode trace (NB_PCTRACE): pc + opcode of each executed opcode
rep(
"""    assert( pOp>=aOp && pOp<&aOp[p->nOp]);
    nVmStep++;
""",
"""    assert( pOp>=aOp && pOp<&aOp[p->nOp]);
    nVmStep++;
    if( getenv("NB_PCTRACE") ) fprintf(stderr, "NBPCTRACE pc=%d op=%d p1=%d p2=%d p3=%d nOp=%d aOp=%p\\n", (int)(pOp-aOp), pOp->opcode, pOp->p1, pOp->p2, pOp->p3, p->nOp, (void*)aOp);
""")

# E. abort_due_to_error trace (NB_PCTRACE): rc + zErrMsg
rep(
"""abort_due_to_error:
  if( db->mallocFailed ){
""",
"""abort_due_to_error:
  if( getenv("NB_PCTRACE") ) fprintf(stderr, "NBABORT rc=%d ext=%d zErr=%s pc=%d nOp=%d aOp=%p\\n", rc, db->errCode, p->zErrMsg ? p->zErrMsg : "(null)", (int)(pOp-aOp), p->nOp, (void*)aOp);
  if( db->mallocFailed ){
""")

dst.write_text(s)
print("wrote", dst)
