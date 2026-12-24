#define _GNU_SOURCE 1
#include <stdio.h>
#include <stddef.h>
#define SQLITE_ENABLE_FTS5 1
#define SQLITE_ENABLE_FTS3 1
#define SQLITE_ENABLE_FTS3_PARENTHESIS 1
#define SQLITE_ENABLE_FTS3_TOKENIZER 1
#define SQLITE_ENABLE_FTS4 1
#define SQLITE_ENABLE_RTREE 1
#define SQLITE_ENABLE_DBSTAT_VTAB 1
#define SQLITE_ENABLE_MATH_FUNCTIONS 1
#define SQLITE_ENABLE_COLUMN_METADATA 1
#define SQLITE_ENABLE_PERCENTILE 1
#define SQLITE_ENABLE_PREUPDATE_HOOK 1
#define SQLITE_ENABLE_STMT_SCANSTATUS 1
#define SQLITE_ENABLE_BYTECODE_VTAB 1
#define SQLITE_ENABLE_NORMALIZE 1
#define SQLITE_ENABLE_CARRAY 1
#define SQLITE_ENABLE_SESSION 1
#define SQLITE_ENABLE_SNAPSHOT 1
#define SQLITE_ENABLE_UNKNOWN_SQL_FUNCTION 1
#define SQLITE_ENABLE_UPDATE_DELETE_LIMIT 1
#define SQLITE_DQS 3
#define SQLITE_THREADSAFE 2
#define SQLITE_SYSTEM_MALLOC 1
#define SQLITE_MAX_PAGE_SIZE 65536
#include "sqlite3.c"
#define O(T,F) printf("  %-24s +%#04x\n", #F, (unsigned)offsetof(T,F))
int main(){
  printf("sizeof Fts5FullTable %#zx\n", sizeof(Fts5FullTable)); O(Fts5FullTable,p); O(Fts5FullTable,pStorage); O(Fts5FullTable,pGlobal); O(Fts5FullTable,pSortCsr); O(Fts5FullTable,iSavepoint);
  printf("sizeof Fts5Table %#zx\n", sizeof(Fts5Table)); O(Fts5Table,base); O(Fts5Table,pConfig); O(Fts5Table,pIndex);
  printf("sizeof Fts5Config %#zx\n", sizeof(Fts5Config)); O(Fts5Config,db); O(Fts5Config,pGlobal); O(Fts5Config,zDb); O(Fts5Config,zName); O(Fts5Config,nCol); O(Fts5Config,azCol); O(Fts5Config,abUnindexed); O(Fts5Config,nPrefix); O(Fts5Config,aPrefix); O(Fts5Config,eContent); O(Fts5Config,bContentlessDelete); O(Fts5Config,bContentlessUnindexed); O(Fts5Config,zContent); O(Fts5Config,zContentRowid); O(Fts5Config,bColumnsize); O(Fts5Config,bTokendata); O(Fts5Config,bLocale); O(Fts5Config,eDetail); O(Fts5Config,zContentExprlist); O(Fts5Config,t); O(Fts5Config,bLock); O(Fts5Config,iVersion); O(Fts5Config,pgsz); O(Fts5Config,nAutomerge); O(Fts5Config,bSecureDelete); O(Fts5Config,pzErrmsg);
  printf("sizeof sqlite3 %#zx\n", sizeof(sqlite3)); O(sqlite3,pVfs); O(sqlite3,pVdbe); O(sqlite3,pDfltColl); O(sqlite3,mutex); O(sqlite3,aDb); O(sqlite3,nDb); O(sqlite3,flags); O(sqlite3,aLimit); O(sqlite3,nChange);
  printf("sizeof Vdbe %#zx\n", sizeof(Vdbe)); O(Vdbe,aOp); O(Vdbe,nOp); O(Vdbe,nOpAlloc); O(Vdbe,aMem); O(Vdbe,nMem); O(Vdbe,apCsr); O(Vdbe,nCursor); O(Vdbe,aVar); O(Vdbe,nVar); O(Vdbe,db); O(Vdbe,pc);
  printf("sizeof Op %#zx\n", sizeof(Op)); O(Op,opcode); O(Op,p4type); O(Op,p5); O(Op,p1); O(Op,p2); O(Op,p3); O(Op,p4);
  printf("sizeof Mem %#zx\n", sizeof(Mem)); O(Mem,u); O(Mem,z); O(Mem,n); O(Mem,flags); O(Mem,db); O(Mem,szMalloc);
  printf("sizeof VTable %#zx\n", sizeof(VTable)); O(VTable,db); O(VTable,pMod); O(VTable,pVtab); O(VTable,nRef);
  printf("sizeof Fts5Data %#zx\n", sizeof(Fts5Data)); O(Fts5Data,p); O(Fts5Data,nn); O(Fts5Data,szLeaf);
  printf("sizeof Fts5SegIter %#zx\n", sizeof(Fts5SegIter)); O(Fts5SegIter,pSeg); O(Fts5SegIter,pLeaf); O(Fts5SegIter,iLeafOffset); O(Fts5SegIter,iEndofDoclist); O(Fts5SegIter,iRowid); O(Fts5SegIter,nPos); O(Fts5SegIter,bDel);
  printf("sizeof Fts5Iter %#zx\n", sizeof(Fts5Iter)); O(Fts5Iter,base); O(Fts5Iter,poslist); O(Fts5Iter,aFirst);
  printf("sizeof Fts5Cursor %#zx\n", sizeof(Fts5Cursor)); O(Fts5Cursor,base); O(Fts5Cursor,pStmt);
  printf("sizeof Fts5Index %#zx\n", sizeof(Fts5Index)); O(Fts5Index,pConfig); O(Fts5Index,pHash); O(Fts5Index,rc); O(Fts5Index,pStruct); O(Fts5Index,pReader); O(Fts5Index,nRead) ;
  printf("sizeof Fts5Storage %#zx\n", sizeof(Fts5Storage)); O(Fts5Storage,pConfig); O(Fts5Storage,pIndex); O(Fts5Storage,aStmt);
  printf("sizeof sqlite3_module %#zx\n", sizeof(sqlite3_module)); O(sqlite3_module,xCreate); O(sqlite3_module,xConnect); O(sqlite3_module,xFilter); O(sqlite3_module,xColumn); O(sqlite3_module,xRowid); O(sqlite3_module,xIntegrity);
  printf("sizeof sqlite3_vfs %#zx\n", sizeof(sqlite3_vfs)); O(sqlite3_vfs,pNext); O(sqlite3_vfs,zName); O(sqlite3_vfs,pAppData); O(sqlite3_vfs,xOpen); O(sqlite3_vfs,xNextSystemCall);
  printf("sizeof sqlite3_vtab %#zx\n", sizeof(sqlite3_vtab)); O(sqlite3_vtab,pModule); O(sqlite3_vtab,nRef); O(sqlite3_vtab,zErrMsg);
  return 0;
}
