#include "sqlite3_xz.c"
#include <stdio.h>
#include <stddef.h>
#define P(T) printf("%-22s size=%5zu\n", #T, sizeof(T))
#define O(T,F) printf("   %-18s +%zu\n", #F, offsetof(T,F))
int main(void){
  P(Fts5Buffer); P(Fts5Data); P(Fts5SegIter); P(Fts5CResult); P(Fts5StructureSegment); P(Fts5Structure); P(Fts5Config); P(Fts5Storage); P(Fts5Index); P(Fts5Table); P(Fts5Cursor); P(Fts5DlidxIter); P(Fts5DlidxLvl); P(Fts5IndexIter); P(Fts5Hash); P(Fts5TokenDataIter);
  printf("SZ_FTS5ITER(2)=%zu (4)=%zu (8)=%zu (16)=%zu (32)=%zu (64)=%zu\n", SZ_FTS5ITER(2), SZ_FTS5ITER(4), SZ_FTS5ITER(8), SZ_FTS5ITER(16), SZ_FTS5ITER(32), SZ_FTS5ITER(64));
  P(Vdbe); P(VdbeOp); P(VdbeCursor); P(BtCursor); P(Btree); P(MemPage); P(PgHdr); P(PgHdr1); P(Mem); P(sqlite3); P(Parse); P(KeyInfo); P(UnpackedRecord); P(Index); P(Table); P(WhereLoop); P(WhereInfo); P(SrcList); P(Expr); P(ExprList); P(SubProgram); P(Trigger); P(PCache); P(PCache1); P(Pager); P(Hash); P(HashElem); P(CollSeq); P(FuncDef); P(sqlite3_context); P(sqlite3_value); P(StrAccum); P(Fts5PoslistReader); P(Fts5DoclistIter); P(Fts5Buffer); P(Bitvec); P(RowSet); P(Column); P(Select); P(IdList); P(With); P(Window); P(AggInfo); P(NameContext); P(Returning); P(TableLock);
  printf("--- Fts5Iter\n"); O(Fts5Iter,base); O(Fts5Iter,pIndex); O(Fts5Iter,poslist); O(Fts5Iter,xSetOutputs); O(Fts5Iter,nSeg); O(Fts5Iter,aFirst); O(Fts5Iter,aSeg);
  printf("--- Fts5IndexIter\n"); O(Fts5IndexIter,iRowid); O(Fts5IndexIter,bEof); O(Fts5IndexIter,nData);
  printf("--- Fts5SegIter\n"); O(Fts5SegIter,pSeg); O(Fts5SegIter,pLeaf); O(Fts5SegIter,iLeafOffset); O(Fts5SegIter,xNext); O(Fts5SegIter,term); O(Fts5SegIter,iRowid); O(Fts5SegIter,nPos);
  printf("--- Fts5Data\n"); O(Fts5Data,p); O(Fts5Data,nn); O(Fts5Data,szLeaf);
  printf("--- Fts5Config\n"); O(Fts5Config,db); O(Fts5Config,zDb); O(Fts5Config,zName); O(Fts5Config,nCol); O(Fts5Config,azCol);
  printf("--- Fts5Storage\n"); O(Fts5Storage,pConfig); O(Fts5Storage,pIndex); O(Fts5Storage,aStmt);
  printf("--- Fts5Index\n"); O(Fts5Index,pConfig); O(Fts5Index,pHash); O(Fts5Index,pReader); O(Fts5Index,rc);
  printf("--- Fts5Table\n"); O(Fts5Table,base); O(Fts5Table,pConfig); O(Fts5Table,pIndex); 
  printf("--- Fts5Cursor\n"); O(Fts5Cursor,base); O(Fts5Cursor,pStmt); O(Fts5Cursor,pNext);  O(Fts5Cursor,ePlan); O(Fts5Cursor,iSpecial);
  printf("--- Vdbe\n"); O(Vdbe,db); O(Vdbe,aOp); O(Vdbe,nOp); O(Vdbe,nOpAlloc); O(Vdbe,aMem); O(Vdbe,nMem); O(Vdbe,nCursor); O(Vdbe,apCsr); O(Vdbe,aVar); O(Vdbe,nVar); O(Vdbe,rc);
  printf("--- VdbeOp\n"); O(VdbeOp,opcode); O(VdbeOp,p4type); O(VdbeOp,p1); O(VdbeOp,p2); O(VdbeOp,p3); O(VdbeOp,p4); O(VdbeOp,nExec);
  printf("--- VdbeCursor\n"); O(VdbeCursor,eCurType); O(VdbeCursor,iDb); O(VdbeCursor,nullRow); O(VdbeCursor,uc); O(VdbeCursor,pKeyInfo); O(VdbeCursor,pgnoRoot); O(VdbeCursor,aOffset); O(VdbeCursor,aRow);
  printf("--- Mem\n"); O(Mem,u); O(Mem,z); O(Mem,n); O(Mem,flags); O(Mem,enc); O(Mem,db); O(Mem,szMalloc); O(Mem,zMalloc);
  printf("--- Fts5Structure\n"); O(Fts5Structure,nRef); O(Fts5Structure,nSegment); O(Fts5Structure,nLevel); O(Fts5Structure,aLevel);
  printf("--- PgHdr1\n"); O(PgHdr1,page); O(PgHdr1,iKey); O(PgHdr1,pNext); O(PgHdr1,pLruNext);
  printf("--- MemPage\n"); O(MemPage,leaf); O(MemPage,hdrOffset); O(MemPage,nCell); O(MemPage,aData); O(MemPage,aCellIdx); O(MemPage,aDataOfst); O(MemPage,pDbPage); O(MemPage,xCellSize); O(MemPage,xParseCell);
  return 0;
}
