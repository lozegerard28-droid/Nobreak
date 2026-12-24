#include "sqlite3.c"
#include <stdio.h>
static void testfail(int err){
  sqlite3 *db=0; sqlite3_open(":memory:", &db);
  char *sql=sqlite3_mprintf("SELECT sqlite_fail('msg', %d)", err);
  sqlite3_stmt *st=0; int rc=sqlite3_prepare_v2(db, sql, -1, &st, 0);
  int steprc=-999; if(rc==0){ steprc=sqlite3_step(st); rc=sqlite3_finalize(st); }
  printf("err=%d prepare/final rc=%d ext=%d step=%d errmsg=%s\n", err, rc, sqlite3_extended_errcode(db), steprc, sqlite3_errmsg(db));
  sqlite3_free(sql); sqlite3_close(db);
}
int main(){ int i; int es[]={0,1,4,5,19,100,101,255,256,9999}; for(i=0;i<10;i++) testfail(es[i]); return 0; }
