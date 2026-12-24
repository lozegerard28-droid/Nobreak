#include "amal354/sqlite3.c"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv){
  const char *zDb, *zFunc, *zSql; int nArg, ro=0, rc;
  sqlite3 *db=0; FuncDef *p; sqlite3_stmt *st=0;
  if(argc<5){ fprintf(stderr,"usage: %s db func narg sql [ro]\n",argv[0]); return 2; }
  zDb=argv[1]; zFunc=argv[2]; nArg=atoi(argv[3]); zSql=argv[4];
  if(argc>5 && !strcmp(argv[5],"ro")) ro=1;
  rc = sqlite3_open_v2(zDb, &db, (ro?SQLITE_OPEN_READONLY:(SQLITE_OPEN_READWRITE|SQLITE_OPEN_CREATE)), 0);
  if(rc){ fprintf(stderr,"open rc=%d\n",rc); return 3; }
  p = sqlite3FindFunction(db, zFunc, nArg, SQLITE_UTF8, 0);
  if(!p){ printf("NORW FuncDef %s(%d)\n", zFunc, nArg); return 4; }
  printf("FuncDef %s before: nArg=%d flags=0x%08x xSFunc=%p\n", zFunc, (int)p->nArg, p->funcFlags, (void*)p->xSFunc);
  p->nArg = -1;
  printf("patched nArg=-1; SQL: %s\n", zSql);
  fflush(stdout);
  rc = sqlite3_prepare_v2(db, zSql, -1, &st, 0);
  printf("prepare rc=%d msg=%s\n", rc, sqlite3_errmsg(db)); fflush(stdout);
  if(rc==SQLITE_OK){
    int n=0, i;
    while((rc=sqlite3_step(st))==SQLITE_ROW){
      int nc=sqlite3_column_count(st);
      printf("ROW");
      for(i=0;i<nc;i++){
        int t=sqlite3_column_type(st,i);
        printf(" c%d[t=%d]=",i,t);
        if(t==SQLITE_INTEGER) printf("%lld",(long long)sqlite3_column_int64(st,i));
        else if(t==SQLITE_FLOAT) printf("%.17g", sqlite3_column_double(st,i));
        else if(t==SQLITE_TEXT) printf("'%.60s'", sqlite3_column_text(st,i));
        else if(t==SQLITE_BLOB) printf("blob(%d)", sqlite3_column_bytes(st,i));
        else printf("NULL");
      }
      printf("\n"); fflush(stdout); n++;
    }
    printf("step rc=%d msg=%s rows=%d\n", rc, sqlite3_errmsg(db), n);
    sqlite3_finalize(st);
  }
  sqlite3_close(db);
  return 0;
}
