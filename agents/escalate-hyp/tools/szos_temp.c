#include "amal354/sqlite3.c"
#include <stdio.h>
#include <stdlib.h>
static void ex(sqlite3 *db, const char *z, const char *t){
  char *e=0; int rc=sqlite3_exec(db,z,0,0,&e); printf("[%s] rc=%d %s\n",t,rc,e?e:""); fflush(stdout); if(e) sqlite3_free(e);
}
int main(int argc,char**argv){
  sqlite3 *db=0; sqlite3_vfs *v=sqlite3_vfs_find(0); int newsz=atoi(argv[1]); int rc;
  const char *zDb=argv[2]; const char *mode=argc>3?argv[3]:"open";
  printf("default szOsFile=%d sizeof(unixFile)=%zu sizeof(MemJournal)=%zu new=%d mode=%s\n", v->szOsFile, sizeof(unixFile), sizeof(MemJournal), newsz, mode);
  if(newsz<0) newsz = v->szOsFile;
  rc=sqlite3_open_v2(zDb,&db,SQLITE_OPEN_READWRITE|SQLITE_OPEN_CREATE,0); printf("open rc=%d\n",rc); fflush(stdout);
  if(rc) return 1;
  if(!sqlite3_stricmp(mode,"fill")){
    ex(db,"DROP TABLE IF EXISTS big; CREATE TABLE big(a TEXT); WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c WHERE x<6000) INSERT INTO big SELECT printf('%01000d',x) FROM c;","fill");
    ex(db,"SELECT count(*) FROM big;","count");
  } else if(!sqlite3_stricmp(mode,"sort")){
    /* simulate mid-VACUUM write: shrink szOsFile now */
    printf("shrinking szOsFile %d -> %d\n", v->szOsFile, newsz); fflush(stdout);
    v->szOsFile = newsz;
    ex(db,"SELECT count(*) FROM (SELECT a FROM big ORDER BY a DESC);","bigsort");
  } else if(!sqlite3_stricmp(mode,"all")){
    printf("shrinking szOsFile %d -> %d\n", v->szOsFile, newsz); v->szOsFile = newsz;
    ex(db,"DROP TABLE IF EXISTS big; CREATE TABLE big(a TEXT); WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c WHERE x<6000) INSERT INTO big SELECT printf('%01000d',x) FROM c;","fill");
    ex(db,"SELECT count(*) FROM (SELECT a FROM big ORDER BY a DESC);","bigsort");
  }
  sqlite3_close(db);
  printf("done\n");
  return 0;
}
