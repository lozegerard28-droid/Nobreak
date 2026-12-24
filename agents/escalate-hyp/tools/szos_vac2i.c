#include "amal354i/sqlite3.c"
#include <stdio.h>
#include <stdlib.h>
static sqlite3_vfs *g_v; static int g_new=64; static int g_shrunk=0; static int g_action_hit=-1;
static int auth_cb(void *p, int act, const char *a, const char *b, const char *c, const char *d){
  (void)p;(void)a;(void)b;(void)c;(void)d;
  if( g_action_hit<0 && act==SQLITE_CREATE_INDEX ){
    g_action_hit = act;
    if( g_new>0 && g_new!=g_v->szOsFile ){
      g_v->szOsFile = g_new; g_shrunk=1;
      fprintf(stderr, "[auth] CREATE INDEX -> shrink szOsFile to %d (was 120)\n", g_new); fflush(stderr);
    }
  }
  return SQLITE_OK;
}
static void ex(sqlite3 *db, const char *z, const char *t){
  char *e=0; int rc=sqlite3_exec(db,z,0,0,&e); printf("[%s] rc=%d %s\n",t,rc,e?e:""); fflush(stdout); if(e) sqlite3_free(e);
}
int main(int argc,char**argv){
  int newsz=atoi(argv[1]); const char *zDb=argv[2]; const char *zOut=argv[3];
  sqlite3 *db=0; int rc;
  g_v=sqlite3_vfs_find(0); g_new=newsz;
  rc=sqlite3_open_v2(zDb,&db,SQLITE_OPEN_READONLY,0);
  printf("open ro rc=%d default szOsFile=%d new=%d\n", rc, g_v->szOsFile, newsz); fflush(stdout);
  if(rc) return 1;
  sqlite3_set_authorizer(db, auth_cb, 0);
  char sql[1024]; snprintf(sql,sizeof sql,"VACUUM main INTO '%s'",zOut);
  ex(db,sql,"vacuum");
  printf("shrunk=%d hit=%d szOsFile=%d\n", g_shrunk, g_action_hit, g_v->szOsFile);
  sqlite3_close(db);
  printf("done\n"); return 0;
}
