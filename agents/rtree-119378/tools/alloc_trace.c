#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <malloc.h>
#include "sqlite3.h"

static int g_log=0;
static void *xm(int n){ void*p=malloc(n); if(g_log) fprintf(stderr,"[M] malloc(%d)=%p\n", n, p); return p; }
static void xf(void*p){ if(!p)return; if(g_log) fprintf(stderr,"[M] free(%p) usable=%zu\n", p, malloc_usable_size(p)); free(p);}
static void *xr(void*p,int n){ void*q=realloc(p,n); if(g_log) fprintf(stderr,"[M] realloc(%p,%d)=%p\n", p,n,q); return q;}
static int xs(void*p){ return (int)malloc_usable_size(p); }
static int xround(int n){ return (n+7)&~7; }
static int xi(void*p){ (void)p; return 0; }
static void xsd(void*p){ (void)p; }
static sqlite3_mem_methods mymem = { xm, xf, xr, xs, xround, xi, xsd, 0 };

static int ex(sqlite3 *db, const char *sql){
  char *err=0;
  int rc = sqlite3_exec(db, sql, 0, 0, &err);
  printf("SQL[%.60s%s] rc=%d err=%s\n", sql, strlen(sql)>60?"...":"", rc, err?err:"-");
  sqlite3_free(err);
  return rc;
}

int main(int argc, char **argv){
  if(argc<3){fprintf(stderr,"usage: %s mk <db> | run <db> [--def] [--nola] [--nolog] <sql>...\n", argv[0]); return 2;}
  sqlite3_config(SQLITE_CONFIG_MALLOC, &mymem);
  g_log = getenv("LAB_LOG")!=0;
  if(!strcmp(argv[1],"mk")){
    sqlite3 *db=0; remove(argv[2]);
    sqlite3_open(argv[2], &db);
    ex(db, "PRAGMA page_size=4096");
    ex(db, "CREATE TABLE zero(x INTEGER PRIMARY KEY)");
    ex(db, "CREATE VIRTUAL TABLE t1 USING rtree(id, x1, x2, y1, y2)");
    ex(db, "WITH RECURSIVE c(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM c WHERE i<51) INSERT INTO t1 SELECT i,i,i+1,i,i+1 FROM c");
    ex(db, ".dbconfig"); /* noop error tolerated */
    sqlite3_db_config(db, SQLITE_DBCONFIG_DEFENSIVE, 0, (void*)0);
    ex(db, "CREATE TRIGGER tr BEFORE INSERT ON t1_node BEGIN SELECT raise(IGNORE); END");
    sqlite3_close(db);
    return 0;
  }
  if(!strcmp(argv[1],"run")){
    sqlite3 *db=0; int i=3; int def=0, nola=0;
    for(; i<argc; i++){
      if(!strcmp(argv[i],"--def")) def=1;
      else if(!strcmp(argv[i],"--nola")) nola=1;
      else if(!strcmp(argv[i],"--nolog")) g_log=0;
      else break;
    }
    if(nola) sqlite3_config(SQLITE_CONFIG_LOOKASIDE, 0, 0);
    int rc = sqlite3_open_v2(argv[2], &db, SQLITE_OPEN_READWRITE, 0);
    printf("open rc=%d\n", rc);
    if(def) sqlite3_db_config(db, SQLITE_DBCONFIG_DEFENSIVE, 1, (void*)0);
    else sqlite3_db_config(db, SQLITE_DBCONFIG_DEFENSIVE, 0, (void*)0);
    if(nola) sqlite3_db_config(db, SQLITE_DBCONFIG_LOOKASIDE, 0, 0, 0);
    sqlite3_extended_result_codes(db, 1);
    for(; i<argc; i++){
      if(argv[i][0]=='q' && argv[i][1]==':'){
        sqlite3_stmt *st=0;
        rc = sqlite3_prepare_v2(db, argv[i]+2, -1, &st, 0);
        printf("PREP q[%.50s] rc=%d err=%s\n", argv[i]+2, rc, sqlite3_errmsg(db));
        if(rc==SQLITE_OK){
          int nr=0; while((rc=sqlite3_step(st))==SQLITE_ROW){ nr++; }
          printf("ROWS=%d last rc=%d err=%s\n", nr, rc, sqlite3_errmsg(db));
        }
        sqlite3_finalize(st);
      }else{
        ex(db, argv[i]);
      }
    }
    sqlite3_close(db);
    return 0;
  }
  return 2;
}
