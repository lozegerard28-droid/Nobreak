#include <stdio.h>
#include <stdlib.h>
#include "src/sqlite3.c"

int main(void){
  sqlite3 *db = 0;
  sqlite3_open(":memory:", &db);
  sqlite3_exec(db, "CREATE VIRTUAL TABLE ft USING fts5(a); INSERT INTO ft VALUES('hello');", 0, 0, 0);
  sqlite3_stmt *st = 0;
  sqlite3_prepare_v2(db, "SELECT p4 FROM bytecode('SELECT * FROM ft') WHERE p4 LIKE 'vtab:%'", -1, &st, 0);
  sqlite3_step(st);
  const char *p4 = (const char*)sqlite3_column_text(st, 0);
  unsigned long long leaked = p4 ? strtoull(p4 + 5, 0, 16) : 0;
  sqlite3_finalize(st);
  Table *pTab = sqlite3HashFind(&db->aDb[0].pSchema->tblHash, "ft");
  VTable *pV = pTab ? pTab->u.vtab.p : 0;
  sqlite3_vtab *pv = pV ? pV->pVtab : 0;
  printf("leak SQL = %s (%#llx)\n", p4 ? p4 : "(null)", leaked);
  printf("VTable=%p pVtab=%p  egal=%d\n", (void*)pV, (void*)pv, (unsigned long long)(uintptr_t)pv == leaked);
  if (pv) {
    Fts5Table *pF = (Fts5Table*)pv;
    printf("Fts5Table: pConfig@+0x%zx=%p pIndex@+0x%zx=%p pModule@+0x%zx=%p\n",
      offsetof(Fts5Table, pConfig), (void*)pF->pConfig, offsetof(Fts5Table, pIndex), (void*)pF->pIndex,
      offsetof(sqlite3_vtab, pModule), (void*)pv->pModule);
    printf("pConfig->db=%p (db=%p egal=%d)  pConfig->pGlobal=%p  pConfig->zName=%s\n",
      (void*)pF->pConfig->db, (void*)db, (void*)(pF->pConfig->db)==(void*)db,
      (void*)pF->pConfig->pGlobal, pF->pConfig->zName);
    printf("db->pVfs=%p  db->pDfltColl=%p\n", (void*)db->pVfs, (void*)db->pDfltColl);
  }
  sqlite3_close(db);
  return 0;
}
