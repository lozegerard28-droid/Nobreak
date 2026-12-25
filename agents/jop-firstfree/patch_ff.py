#!/usr/bin/env python3
"""patch_ff.py - trace-only additions on top of jop-lab/patch_jop.py (lab only).
Usage: python3 patch_ff.py <in.c> <out.c>
"""
import pathlib, sys
src = pathlib.Path(sys.argv[1]); dst = pathlib.Path(sys.argv[2])
s = src.read_text()
def rep(old, new):
    global s
    n = s.count(old)
    assert n == 1, (n, old[:120])
    s = s.replace(old, new)

# trace OP_Null/OP_Blob/OP_Concat/OP_MakeRecord/OP_Column execution when armed
rep(
'''case OP_Null: {           /* out2 */
  int cnt;
  u16 nullFlag;
  pOut = out2Prerelease(p, pOp);
''',
'''case OP_Null: {           /* out2 */
  int cnt;
  u16 nullFlag;
  extern int nb_ff_trace;
  pOut = out2Prerelease(p, pOp);
  if( nb_ff_trace ) fprintf(stderr, "NBFF_OP Null pc=%d p1=%d p2=%d p3=%d outreg=%d flags=%04x n=%d szMalloc=%d zMalloc=%p z=%p\\n", (int)(pOp-aOp), pOp->p1, pOp->p2, pOp->p3, (int)(pOut-aMem), (unsigned)aMem[pOp->p2].flags, (int)aMem[pOp->p2].n, (int)aMem[pOp->p2].szMalloc, (void*)aMem[pOp->p2].zMalloc, (void*)aMem[pOp->p2].z);
''')
rep(
'''  if( sqlite3VdbeMemGrow(pOut, (int)nByte+2, pOut==pIn2) ){
    goto no_mem;
  }
''',
'''  { extern int nb_ff_trace; if( nb_ff_trace ) fprintf(stderr, "NBFF_OP Concat pc=%d p1=%d p2=%d p3=%d n1=%d n2=%d nByte=%lld outflags=%04x outszMalloc=%d\\n", (int)(pOp-aOp), pOp->p1, pOp->p2, pOp->p3, (int)pIn1->n, (int)pIn2->n, (long long)nByte, (unsigned)pOut->flags, (int)pOut->szMalloc); }
  if( sqlite3VdbeMemGrow(pOut, (int)nByte+2, pOut==pIn2) ){
    goto no_mem;
  }
''')
rep(
'''  pOut = out2Prerelease(p, pOp);
  if( pOp->p4.z==0 ){
    sqlite3VdbeMemSetZeroBlob(pOut, pOp->p1);
''',
'''  pOut = out2Prerelease(p, pOp);
  { extern int nb_ff_trace; if( nb_ff_trace ) fprintf(stderr, "NBFF_OP Blob pc=%d p1=%d p2=%d p4=%p outreg=%d\\n", (int)(pOp-aOp), pOp->p1, pOp->p2, (void*)pOp->p4.z, (int)(pOut-aMem)); }
  if( pOp->p4.z==0 ){
    sqlite3VdbeMemSetZeroBlob(pOut, pOp->p1);
''')

# trace OP_Move
rep(
'''case OP_Move: {
  int n;           /* Number of registers left to copy */
  int p1;          /* Register to copy from */
  int p2;          /* Register to copy to */

  n = pOp->p3;
  p1 = pOp->p1;
  p2 = pOp->p2;
''',
'''case OP_Move: {
  int n;           /* Number of registers left to copy */
  int p1;          /* Register to copy from */
  int p2;          /* Register to copy to */
  extern int nb_ff_trace;
  n = pOp->p3;
  p1 = pOp->p1;
  p2 = pOp->p2;
  if( nb_ff_trace ) fprintf(stderr, "NBFF_OP Move pc=%d p1=%d p2=%d p3=%d nMem=%d nCursor=%d srcflags=%04x srcsz=%d srcz=%p dstflags=%04x dstsz=%d dstzMalloc=%p dstz=%p\\n", (int)(pOp-aOp), p1, p2, pOp->p3, (int)p->nMem, (int)p->nCursor, (unsigned)aMem[p1].flags, (int)aMem[p1].szMalloc, (void*)aMem[p1].z, (unsigned)aMem[p2].flags, (int)aMem[p2].szMalloc, (void*)aMem[p2].zMalloc, (void*)aMem[p2].z);
''')
# trace sqlite3VdbeMemRelease when armed
rep(
'''SQLITE_PRIVATE void sqlite3VdbeMemRelease(Mem *p){
  assert( sqlite3VdbeCheckMemInvariants(p) );
  if( VdbeMemDynamic(p) || p->szMalloc ){
    vdbeMemClear(p);
  }
}''',
'''SQLITE_PRIVATE void sqlite3VdbeMemRelease(Mem *p){
  extern int nb_ff_trace; extern int nb_jop_armed;
  assert( sqlite3VdbeCheckMemInvariants(p) );
  if( nb_ff_trace && nb_jop_armed ) fprintf(stderr, "NBFF_MEMRELEASE p=%p flags=%04x szMalloc=%d zMalloc=%p z=%p\\n", (void*)p, (unsigned)p->flags, (int)p->szMalloc, (void*)p->zMalloc, (void*)p->z);
  if( VdbeMemDynamic(p) || p->szMalloc ){
    vdbeMemClear(p);
  }
}''')

dst.write_text(s)
print("wrote", dst)
