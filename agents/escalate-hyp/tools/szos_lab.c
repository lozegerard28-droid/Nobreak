#include "amal354/sqlite3.c"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void run_sql(sqlite3 *db, const char *zSql, const char *tag){
  char *zErr=0; int rc = sqlite3_exec(db, zSql, 0, 0, &zErr);
  printf("[%s] exec rc=%d %s\n", tag, rc, zErr?zErr:"");
  if(zErr) sqlite3_free(zErr);
  fflush(stdout);
}

int main(int argc, char **argv){
  int newsz; const char *mode, *zDb, *zOut; sqlite3_vfs *v; sqlite3 *db=0; int rc;
  if(argc<4){ fprintf(stderr,"usage: %s newsz mode dbfile [outdb]\n",argv[0]); return 2; }
  newsz = atoi(argv[1]); mode=argv[2]; zDb=argv[3]; zOut=(argc>4?argv[4]:"/tmp/escalate-hyp/szos_out.db");
  v = sqlite3_vfs_find(0);
  printf("vfs=%s default_szOsFile=%d sizeof(unixFile)=%zu sizeof(MemJournal)=%zu -> new=%d\n",
         v->zName, v->szOsFile, sizeof(unixFile), sizeof(MemJournal), newsz);
  fflush(stdout);
  if(newsz>0) v->szOsFile = newsz;
  if(!strcmp(mode,"create")){
    rc = sqlite3_open_v2(zDb, &db, SQLITE_OPEN_READWRITE|SQLITE_OPEN_CREATE, 0);
    printf("open rc=%d\n", rc); fflush(stdout);
    if(rc==0){
      run_sql(db, "PRAGMA journal_mode=DELETE; CREATE TABLE IF NOT EXISTS t(a,b); INSERT INTO t VALUES(1,'x'); INSERT INTO t VALUES(2,'y');", "create");
      sqlite3_close(db);
    }
  }else if(!strcmp(mode,"vacuum")){
    rc = sqlite3_open_v2(zDb, &db, SQLITE_OPEN_READONLY, 0);
    printf("open ro rc=%d\n", rc); fflush(stdout);
    if(rc==0){
      char zSql[1024]; snprintf(zSql,sizeof zSql,"VACUUM main INTO '%s'", zOut);
      run_sql(db, zSql, "vacuum");
      sqlite3_close(db);
    }
  }else if(!strcmp(mode,"wal")){
    rc = sqlite3_open_v2(zDb, &db, SQLITE_OPEN_READWRITE|SQLITE_OPEN_CREATE, 0);
    printf("open rw rc=%d\n", rc); fflush(stdout);
    if(rc==0){
      run_sql(db, "PRAGMA journal_mode=WAL; CREATE TABLE IF NOT EXISTS t(a); INSERT INTO t VALUES(1); PRAGMA wal_checkpoint;", "wal");
      sqlite3_close(db);
    }
  }else if(!strcmp(mode,"sort")){
    rc = sqlite3_open_v2(zDb, &db, SQLITE_OPEN_READWRITE|SQLITE_OPEN_CREATE, 0);
    printf("open rw rc=%d\n", rc); fflush(stdout);
    if(rc==0){
      run_sql(db, "PRAGMA cache_size=1; PRAGMA temp_store=FILE; DROP TABLE IF EXISTS s; CREATE TABLE s(a TEXT); WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c WHERE x<5000) INSERT INTO s SELECT printf('%08d',x) FROM c;", "fill");
      run_sql(db, "SELECT count(*) FROM (SELECT a FROM s ORDER BY a DESC);", "sortq");
      sqlite3_close(db);
    }
  }
  printf("done\n");
  return 0;
}
