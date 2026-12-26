#include "sqlite3.h"
#include <stdio.h>
#include <unistd.h>
int main(void){
  sqlite3_config(SQLITE_CONFIG_URI,1);
  sqlite3 *d; unlink("/tmp/activate-ext-static/src.db"); sqlite3_open("/tmp/activate-ext-static/src.db",&d);
  sqlite3_exec(d,"CREATE TABLE t(x); INSERT INTO t VALUES(42);",0,0,0); sqlite3_close(d);
  sqlite3 *db; char *err=0; int rc; sqlite3_stmt *st;
  rc=sqlite3_open_v2("/tmp/activate-ext-static/src.db",&db,SQLITE_OPEN_READONLY,0);
  sqlite3_db_config(db,1010,1,0);
  const char *uris[] = {"file:/m1?vfs=memdb","file:m2?vfs=memdb","file:/m3?vfs=unix-none","file:/m4?vfs=memdb&mode=ro","file:/m5?vfs=memvfs"};
  for(int i=0;i<5;i++){
    char q[512]; snprintf(q,sizeof q,"ATTACH '%s' AS z%d",uris[i],i);
    rc=sqlite3_exec(db,q,0,0,&err);
    printf("ATTACH %s -> rc=%d ext=%d %s\n",uris[i],rc,sqlite3_extended_errcode(db),err?err:""); sqlite3_free(err);
    if(rc==0){
      snprintf(q,sizeof q,"CREATE TABLE z%d.k(a); INSERT INTO z%d.k VALUES(7)",i,i);
      rc=sqlite3_exec(db,q,0,0,&err); printf("   create/insert -> rc=%d ext=%d %s\n",rc,sqlite3_extended_errcode(db),err?err:""); sqlite3_free(err);
      snprintf(q,sizeof q,"SELECT count(*) FROM z%d.k",i);
      rc=sqlite3_prepare_v2(db,q,-1,&st,0);
      if(rc==0){ int s=sqlite3_step(st); printf("   select -> step=%d",s); if(s==SQLITE_ROW) printf(" n=%d",sqlite3_column_int(st,0)); sqlite3_finalize(st); printf("\n");} else printf("   prep err=%s\n",sqlite3_errmsg(db));
    }
  }
  return 0;
}
