#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <malloc.h>
#include "sqlite3.h"

static FILE *lg;
static long seq = 0;
static void *xm(int n){ void*p=malloc(n?n:1); if(lg) fprintf(lg,"A %ld %d %p\n", ++seq, n, p); return p; }
static void xf(void*p){ if(lg) fprintf(lg,"F %ld %p\n", ++seq, p); free(p); }
static void *xr(void*p,int n){ void*q=realloc(p,n?n:1); if(lg) fprintf(lg,"R %ld %p %d %p\n", ++seq, p, n, q); return q; }
static int xs(void*p){ return (int)malloc_usable_size(p); }
static int xround(int n){ return (int)((n+7)&~7); }
static int xinit(void*p){ (void)p; return SQLITE_OK; }
static void xshut(void*p){ (void)p; }
static const sqlite3_mem_methods mem = { xm, xf, xr, xs, xround, xinit, xshut, 0 };

int main(int argc, char **argv){
  if(argc<3){ fprintf(stderr,"usage: %s db out.db [log]\n", argv[0]); return 2; }
  if(argc>3){ lg=fopen(argv[3],"w"); }
  sqlite3_config(SQLITE_CONFIG_MALLOC, &mem);
  sqlite3 *db=0;
  int rc = sqlite3_open_v2(argv[1], &db, SQLITE_OPEN_READONLY|SQLITE_OPEN_URI, 0);
  printf("open rc=%d\n", rc);
  sqlite3_stmt *st=0;
  rc = sqlite3_prepare_v2(db, "PRAGMA page_count", -1, &st, 0);
  if(rc==0) rc=sqlite3_step(st); printf("page_count step rc=%d\n", rc); sqlite3_finalize(st);
  st=0; rc = sqlite3_prepare_v2(db, "PRAGMA freelist_count", -1, &st, 0);
  if(rc==0) rc=sqlite3_step(st); printf("freelist step rc=%d\n", rc); sqlite3_finalize(st);
  char sql[1024]; snprintf(sql,sizeof sql,"VACUUM main INTO '%s'", argv[2]);
  if(lg){ fprintf(lg,"@@ BEFORE VACUUM %ld\n", seq); fflush(lg); }
  rc = sqlite3_exec(db, sql, 0, 0, 0);
  printf("VACUUM rc=%d err=%s\n", rc, sqlite3_errmsg(db));
  if(lg){ fprintf(lg,"@@ AFTER VACUUM %ld\n", seq); fflush(lg); }
  sqlite3_close(db);
  if(lg){ fprintf(lg,"@@ CLOSED %ld\n", seq); fclose(lg); }
  return 0;
}
