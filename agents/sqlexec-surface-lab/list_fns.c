#include "sqlite3.h"
#include <stdio.h>
void sqlite3_init_sqllog(void){}
static int cb(void *u, int n, char **v, char **c){ (void)u;(void)c; for(int i=0;i<n;i++) printf("%s%s", v[i]?v[i]:"(null)", i+1<n?"\t":"\n"); return 0; }
static void q(sqlite3 *db, const char *sql){ printf("### %s\n", sql); char *e=0; int rc=sqlite3_exec(db, sql, cb, 0, &e); printf("rc=%d %s\n", rc, e?e:""); sqlite3_free(e); }
int main(void){
  sqlite3 *db; char *e=0; int rc = sqlite3_open(":memory:", &db);
  q(db, "PRAGMA module_list");
  q(db, "PRAGMA function_list");
  q(db, "PRAGMA compile_options");
  q(db, "PRAGMA temp_store_directory");
  q(db, "PRAGMA temp_store_directory='/tmp'");
  q(db, "PRAGMA temp_store_directory");
  q(db, "PRAGMA temp_store_directory='/nonexistent_dir_xyz'");
  q(db, "PRAGMA temp_store_directory=''");
  printf("--- readonly conn tests\n");
  sqlite3_close(db);
  sqlite3_open_v2("/tmp/sqx1.db", &db, SQLITE_OPEN_READONLY, 0);
  q(db, "PRAGMA temp_store_directory='/tmp'");
  q(db, "PRAGMA writable_schema=ON");
  rc=sqlite3_exec(db,"ATTACH '/tmp/sqx1.db' AS w1",0,0,&e); printf("attach same rc=%d %s\n",rc,e?e:""); sqlite3_free(e);
  rc=sqlite3_exec(db,"ATTACH '/tmp/s1.db' AS z",0,0,&e); printf("attach s1 rc=%d %s\n",rc,e?e:""); sqlite3_free(e);
  q(db, "SELECT * FROM z.q");
  (void)e;
  sqlite3_close(db);
  return 0;
}
