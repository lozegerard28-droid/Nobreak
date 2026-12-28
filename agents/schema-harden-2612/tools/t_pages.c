/*
** t_pages.c - lab driver for the 0xFFFFFFFE page-number tests of SQLite
** commit 029446353f (bug 17 of anthropic-20261216, 19 Dec 2026):
**   test/misc007.sql  : hot *-journal (512 bytes) / *-wal (568 bytes) claiming
**                       a database of 0xFFFFFFFF pages, then a commit during a scan
**   test/corruptN.test: database file truncated to 0xFFFFFFFE / 0xFFFFFFFF pages
**                       (2 TB sparse file, page_size 512), commit during a scan
** usage: t_pages <journal|wal|sparse|vac|count> <workdir> [nPg|dbfile out]
*/
#define _FILE_OFFSET_BITS 64
#include "sqlite3.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <stdint.h>

static const char *ZJOURNAL =
  "d9d505f920a163d7" "00000000" "00000000" "ffffffff" "00000200" "00000200";
static const char *ZWAL =
  "377f0683002de21800000200000000001111111122222222"
  "2715dbe8f010d7c3"
  "00000002ffffffff1111111122222222cf2b5d040343e228"
  "0d0000000101fc0001fc";
static const char *ZWAL_TAIL = "02010209";

static int hexval(int c){ return c<='9' ? c-'0' : (c|32)-'a'+10; }
static unsigned char *unhex(const char *h, size_t *pn){
  size_t n = strlen(h)/2, i;
  unsigned char *p = malloc(n);
  for(i=0;i<n;i++) p[i] = (hexval(h[2*i])<<4) | hexval(h[2*i+1]);
  *pn = n; return p;
}
static void writefile(const char *path, const unsigned char *a, size_t n, const unsigned char *b, size_t nb){
  FILE *f = fopen(path, "wb");
  if(!f){ perror(path); exit(1); }
  fwrite(a, 1, n, f); if(b) fwrite(b, 1, nb, f);
  fclose(f);
}
static void execsql(sqlite3 *db, const char *sql, const char *tag){
  char *err=0; int rc = sqlite3_exec(db, sql, 0, 0, &err);
  if(rc) fprintf(stderr, "[%s] rc=%d err=%s\n", tag, rc, err?err:"");
  sqlite3_free(err);
}
static void builddb(const char *path){
  sqlite3 *db=0; int rc; char sql[1024];
  remove(path); { char j[1100]; snprintf(j,sizeof j,"%s-journal",path); remove(j); snprintf(j,sizeof j,"%s-wal",path); remove(j); snprintf(j,sizeof j,"%s-shm",path); remove(j); }
  rc = sqlite3_open(path, &db);
  if(rc){ fprintf(stderr,"open: %s\n", sqlite3_errmsg(db)); exit(1); }
  execsql(db, "PRAGMA page_size=512", "b1");
  execsql(db, "PRAGMA auto_vacuum=0", "b2");
  execsql(db, "CREATE TABLE u(a); CREATE TABLE p(b); CREATE TABLE t(b);", "b3");
  execsql(db, "INSERT INTO u VALUES(1)", "b4");
  execsql(db, "WITH RECURSIVE s(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM s WHERE i<10) "
              "INSERT INTO p SELECT 'p' || hex(zeroblob(50)) FROM s", "b5");
  execsql(db, "WITH RECURSIVE s(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM s WHERE i<140) "
              "INSERT INTO t SELECT 't' || hex(zeroblob(50)) FROM s", "b6");
  (void)sql;
  sqlite3_close(db);
}
/* the upstream interleaved scan: SELECT substr(b,1,1) FROM p; at row 2 run
** UPDATE u SET a=a+1 then SELECT count(*) FROM t; keep scanning p. */
static void scan(sqlite3 *db, const char *label){
  sqlite3_stmt *pScan=0;
  int rc, steprc=SQLITE_DONE, nBad=0, nRow=0, r1=-1, r2=-1;
  char err1[256]="", err2[256]="";
  rc = sqlite3_prepare_v2(db, "SELECT substr(b,1,1) FROM p", -1, &pScan, 0);
  if(rc==SQLITE_OK){
    while((steprc = sqlite3_step(pScan))==SQLITE_ROW){
      const unsigned char *c = sqlite3_column_text(pScan, 0);
      if(c && c[0]!='p') nBad++;
      nRow++;
      if(nRow==2){
        char *e=0;
        r1 = sqlite3_exec(db, "UPDATE u SET a=a+1", 0, 0, &e);
        if(r1) snprintf(err1,sizeof err1,"%s", e?e:""); sqlite3_free(e); e=0;
        r2 = sqlite3_exec(db, "SELECT count(*) FROM t", 0, 0, &e);
        if(r2) snprintf(err2,sizeof err2,"%s", e?e:""); sqlite3_free(e);
      }
    }
    if(steprc!=SQLITE_DONE) snprintf(err2+strlen(err2), sizeof(err2)-strlen(err2), "%s%s", err2[0]?" | ":"", sqlite3_errmsg(db));
    { int f = sqlite3_finalize(pScan);
      printf("%s: scan rc=%d%s%s finalize=%d nBad=%d nRow=%d mid(update=%d%s%s, countt=%d%s%s)\n",
             label, rc, err2[0]?" ":"", err2, f, nBad, nRow, r1, err1[0]?" ":"", err1, r2, err2[0]?" ":"", err2);
    }
  }else{
    printf("%s: prepare rc=%d err=%s\n", label, rc, sqlite3_errmsg(db));
  }
}
int main(int argc, char **argv){
  char path[1024], aux[1100];
  sqlite3 *db=0; int rc;
  if(argc<3){ fprintf(stderr,"usage: %s <journal|wal|sparse|vac|count> <workdir> [nPg]\n", argv[0]); return 2; }
  if(strcmp(argv[1],"journal")==0){
    size_t n=0; unsigned char *j;
    snprintf(path,sizeof path,"%s/j.db",argv[2]);
    builddb(path);
    j = unhex(ZJOURNAL,&n);
    snprintf(aux,sizeof aux,"%s-journal",path);
    writefile(aux, j, n, 0, 0);
    /* hot journal header must be followed by zeros up to 512 bytes */
    { FILE *f=fopen(aux,"ab"); static unsigned char z[484]; fwrite(z,1,484,f); fclose(f); }
    rc = sqlite3_open(path,&db); if(rc) return 1;
    scan(db, "journal(0xFFFFFFFF)");
    sqlite3_close(db);
    return 0;
  }
  if(strcmp(argv[1],"wal")==0){
    size_t n=0, nt=0; unsigned char *w, *tail, *z;
    snprintf(path,sizeof path,"%s/w.db",argv[2]);
    builddb(path);
    rc = sqlite3_open(path,&db); if(rc) return 1;
    execsql(db, "PRAGMA journal_mode=wal", "wal");
    sqlite3_close(db);
    for(int i=0;;i++){ snprintf(aux,sizeof aux,"%s-wal",path); if(access(aux,F_OK)!=0) break; if(i>0) break; remove(aux); break; }
    w = unhex(ZWAL,&n); tail = unhex(ZWAL_TAIL,&nt); z = calloc(1,498);
    snprintf(aux,sizeof aux,"%s-wal",path);
    { FILE *f=fopen(aux,"wb"); fwrite(w,1,n,f); fwrite(z,1,498,f); fwrite(tail,1,nt,f); fclose(f); }
    rc = sqlite3_open(path,&db); if(rc) return 1;
    scan(db, "wal(0xFFFFFFFF)");
    sqlite3_close(db);
    return 0;
  }
  if(strcmp(argv[1],"sparse")==0){
    unsigned long long nPg = argc>3 ? strtoull(argv[3],0,0) : 0xFFFFFFFEULL;
    snprintf(path,sizeof path,"%s/s.db",argv[2]);
    builddb(path);
    if(truncate(path, (off_t)(nPg*512ULL))!=0){ perror("truncate"); return 3; }
    rc = sqlite3_open(path,&db); if(rc) return 1;
    { char lbl[64]; snprintf(lbl,sizeof lbl,"sparse(0x%llX)", nPg); scan(db, lbl); }
    sqlite3_close(db);
    return 0;
  }
  if(strcmp(argv[1],"count")==0){ /* read-only look at a sparse db (VACUUM path) */
    rc = sqlite3_open_v2(argv[2], &db, SQLITE_OPEN_READONLY, 0); if(rc) return 1;
    { sqlite3_stmt *p=0; rc = sqlite3_prepare_v2(db, "SELECT count(*) FROM p", -1, &p, 0);
      printf("count: prepare rc=%d", rc); if(rc==SQLITE_OK){ int s=sqlite3_step(p); printf(" step rc=%d n=%lld", s, (long long)sqlite3_column_int64(p,0)); sqlite3_finalize(p);} printf(" err=%s\n", sqlite3_errmsg(db)); }
    sqlite3_close(db);
    return 0;
  }
  if(strcmp(argv[1],"vac")==0){ /* READONLY + VACUUM main INTO (BackupAgent2 path) */
    char sql[1200];
    if(argc<4){ fprintf(stderr,"vac needs <dbfile> <out>\n"); return 2; }
    rc = sqlite3_open_v2(argv[2], &db, SQLITE_OPEN_READONLY, 0); if(rc) return 1;
    snprintf(sql,sizeof sql,"VACUUM main INTO '%s'", argv[3]);
    { char *e=0; rc = sqlite3_exec(db, "PRAGMA trusted_schema=ON", 0,0,0); (void)rc;
      rc = sqlite3_exec(db, sql, 0, 0, &e);
      printf("vac: rc=%d err=%s\n", rc, e?e:sqlite3_errmsg(db)); sqlite3_free(e); }
    sqlite3_close(db);
    return 0;
  }
  fprintf(stderr,"unknown mode\n");
  return 2;
}
