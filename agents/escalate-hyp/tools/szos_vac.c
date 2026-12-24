#include "amal354/sqlite3.c"
#include <stdio.h>
#include <stdlib.h>
static void ex(sqlite3 *db, const char *z, const char *t){
  char *e=0; int rc=sqlite3_exec(db,z,0,0,&e); printf("[%s] rc=%d %s\n",t,rc,e?e:""); fflush(stdout); if(e) sqlite3_free(e);
}
int main(int argc,char**argv){
  int newsz=atoi(argv[1]); const char *zDb=argv[2]; const char *zOut=argv[3];
  sqlite3 *db=0; sqlite3_vfs *v=sqlite3_vfs_find(0); int rc;
  rc=sqlite3_open_v2(zDb,&db,SQLITE_OPEN_READONLY,0);
  printf("open ro rc=%d default szOsFile=%d new=%d\n", rc, v->szOsFile, newsz); fflush(stdout);
  if(rc) return 1;
  if(newsz>0 && newsz!=v->szOsFile){ v->szOsFile=newsz; printf("szOsFile -> %d\n", v->szOsFile); }
  char sql[1024]; snprintf(sql,sizeof sql,"VACUUM main INTO '%s'",zOut);
  ex(db,sql,"vacuum");
  sqlite3_close(db);
  printf("done\n"); return 0;
}
