#!/usr/bin/env python3
"""patch_rop.py - add lab-only instrumentation to the xzone-exploit-patched
SQLite 3.54 amalgamation (sqlite3_xz.c) for the vdbe-rop experiments:
  - NB_OPTRACE : per-opcode trace of statements whose SQL contains "segid"
                 (+ NVAR/NMEM dump at pc 0..3 for the ft_idx SELECT)
  - NB_SQLERR  : error text returned by OP_SqlExec's sqlite3_exec
  - NB_SETCOOKIE / NB_MEMPAGE : pPage1/aData/aOp/aMem addresses and MemPage
                 field offsets when OP_SetCookie runs.
Usage: python3 patch_rop.py <sqlite3_xz.c in place>
"""
import sys
p = sys.argv[1]
s = open(p).read()

# A. per-opcode trace
n1 = "    assert( pOp>=aOp && pOp<&aOp[p->nOp]);\n    nVmStep++;\n"
a1 = n1 + r'''    if( getenv("NB_OPTRACE") && p->zSql && strstr(p->zSql,"segid") ){
      fprintf(stderr,"NBPC pc=%d op=%s(%d) p1=%d p2=%d p3=%d p4t=%d p4=%p p5=%u aMem=%p nMem=%d apCsr=%p nCursor=%d\n",
        (int)(pOp-aOp), sqlite3OpcodeName(pOp->opcode), pOp->opcode, pOp->p1,pOp->p2,pOp->p3,pOp->p4type,(void*)pOp->p4.p,pOp->p5,(void*)p->aMem,(int)p->nMem,(void*)p->apCsr,(int)p->nCursor);
    }
    if( getenv("NB_OPTRACE") && p->zSql && strstr(p->zSql,"ORDER BY term DESC") && (pOp-aOp)<4 ){
      int _j;
      for(_j=0;_j<2;_j++) fprintf(stderr,"  NVAR %d u.i=%lld z=%p n=%d fl=%x\n", _j, (long long)p->aVar[_j].u.i, (void*)p->aVar[_j].z, p->aVar[_j].n, p->aVar[_j].flags);
      for(_j=0;_j<7;_j++) fprintf(stderr,"  NMEM %d u.i=%lld z=%p n=%d fl=%x sz=%d zm=%p\n", _j, (long long)p->aMem[_j].u.i,(void*)p->aMem[_j].z,p->aMem[_j].n,p->aMem[_j].flags,p->aMem[_j].szMalloc,(void*)p->aMem[_j].zMalloc);
    }
'''
assert s.count(n1) == 1
s = s.replace(n1, a1)

# B. OP_SqlExec error text
n2 = '''  if( zErr || rc ){
    sqlite3VdbeError(p, "%s", zErr);
    sqlite3_free(zErr);
'''
a2 = '''  if( zErr || rc ){
    if( getenv("NB_SQLERR") ) fprintf(stderr, "NBSQLEXEC rc=%d ext=%d zErr=%s\\n", rc, db->errCode, zErr?zErr:"(null)");
    sqlite3VdbeError(p, "%s", zErr);
    sqlite3_free(zErr);
'''
assert s.count(n2) == 1
s = s.replace(n2, a2)

# C. OP_SetCookie instrumentation
n3 = '''  /* See note about index shifting on OP_ReadCookie */
  rc = sqlite3BtreeUpdateMeta(pDb->pBt, pOp->p2, pOp->p3);'''
a3 = r'''  /* See note about index shifting on OP_ReadCookie */
  if( getenv("NB_SETCOOKIE") ){
    BtShared *_pb = pDb->pBt ? pDb->pBt->pBt : 0;
    fprintf(stderr,"NBSETCOOKIE iDb=%d idx=%d val=%08x pPage1=%p aData=%p aOp=%p aMem=%p\n", pOp->p1, pOp->p2, (unsigned)pOp->p3,
      (void*)(_pb?_pb->pPage1:0), (void*)((_pb&&_pb->pPage1)?_pb->pPage1->aData:0), (void*)aOp, (void*)aMem);
    if( _pb && _pb->pPage1 && getenv("NB_MEMPAGE") ){
      fprintf(stderr,"NBMEMPAGE rel=%ld sizeof=%zu aData_off=%zu pDbPage_off=%zu nCell_off=%zu nFree_off=%zu leaf_off=%zu hdr_off=%zu mask_off=%zu apOvfl_off=%zu pBt_off=%zu aDataEnd_off=%zu xCellSize_off=%zu sizeofPgHdr=%zu\n",
        (long)((char*)_pb->pPage1 - (char*)_pb->pPage1->aData), sizeof(MemPage),
        offsetof(MemPage,aData), offsetof(MemPage,pDbPage), offsetof(MemPage,nCell), offsetof(MemPage,nFree),
        offsetof(MemPage,leaf), offsetof(MemPage,hdrOffset), offsetof(MemPage,maskPage), offsetof(MemPage,apOvfl),
        offsetof(MemPage,pBt), offsetof(MemPage,aDataEnd), offsetof(MemPage,xCellSize), sizeof(PgHdr));
      fprintf(stderr,"NBPGHDR pDbPage=%p rel=%ld\n",(void*)_pb->pPage1->pDbPage, (long)((char*)_pb->pPage1->pDbPage - (char*)_pb->pPage1->aData));
    }
  }
  rc = sqlite3BtreeUpdateMeta(pDb->pBt, pOp->p2, pOp->p3);'''
assert s.count(n3) == 1
s = s.replace(n3, a3)
open(p, 'w').write(s)
print("patched", p)
