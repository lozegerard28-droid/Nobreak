#include <stdio.h>
#include <stddef.h>
#include "src/sqlite3.c"
int main(void){
  printf("sizeof(sqlite3_vtab)=%zu\n", sizeof(sqlite3_vtab));
  printf("Fts5Table: base=%zu pConfig=%zu pIndex=%zu sizeof=%zu\n", offsetof(Fts5Table,base), offsetof(Fts5Table,pConfig), offsetof(Fts5Table,pIndex), sizeof(Fts5Table));
  printf("Fts5Config: db=%zu pGlobal=%zu zDb=%zu zName=%zu nCol=%zu azCol=%zu sizeof=%zu\n",
     offsetof(Fts5Config,db), offsetof(Fts5Config,pGlobal), offsetof(Fts5Config,zDb), offsetof(Fts5Config,zName),
     offsetof(Fts5Config,nCol), offsetof(Fts5Config,azCol), sizeof(Fts5Config));
  printf("sqlite3: pVfs=%zu pDfltColl=%zu aDb=%zu nDb=%zu sizeof=%zu\n",
     offsetof(sqlite3,pVfs), offsetof(sqlite3,pDfltColl), offsetof(sqlite3,aDb), offsetof(sqlite3,nDb), sizeof(sqlite3));
  printf("VTable: pVtab=%zu\n", offsetof(VTable,pVtab));
  printf("Op: p4=%zu p4type=%zu sizeof=%zu\n", offsetof(Op,p4), offsetof(Op,p4type), sizeof(Op));
  return 0;
}
