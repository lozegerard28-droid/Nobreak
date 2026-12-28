/*
** vtlog.c - minimal logging virtual table module for the schema-harden-2612 lab
** (replaces the TCL test 'vtablog' extension of the SQLite test suite).
**
** Arguments: schema='CREATE TABLE x(...)', rows=N (default 1), datalen=N
** xColumn: column 0 -> rowid integer (iRow+1); other columns -> text "v"
**          (or zeroblob(datalen) when datalen=N is given).
** Calls are appended to a global log readable with vtlog_log() (see t_edge.c).
*/
#include "sqlite3.h"
#include <string.h>
#include <stdlib.h>
#include <stdio.h>

static char g_log[65536];
static int g_nlog;
void vtlog_reset(void){ g_nlog = 0; g_log[0] = 0; }
const char *vtlog_log(void){ return g_log; }
static void logit(const char *api, const char *detail){
  int n = snprintf(g_log+g_nlog, sizeof(g_log)-g_nlog, "%s%s%s",
                   g_nlog ? " " : "", api, detail ? detail : "");
  if( n>0 ) g_nlog += n;
  if( g_nlog > (int)sizeof(g_log)-1 ) g_nlog = (int)sizeof(g_log)-1;
}

typedef struct VtlogVtab { sqlite3_vtab base; int nRow; int dataLen; } VtlogVtab;
typedef struct VtlogCursor { sqlite3_vtab_cursor base; int iRow; } VtlogCursor;

static int vtlog_init(sqlite3 *db, void *pAux, int argc, const char *const*argv,
                      sqlite3_vtab **ppVtab, char **pzErr, const char *api){
  char *zSchema = 0;
  int nRow = 1, dataLen = -1;
  int i, rc;
  (void)pAux;
  for(i=3; i<argc; i++){
    if( strncmp(argv[i], "schema=", 7)==0 ){
      const char *z = argv[i]+7;
      int n = (int)strlen(z), k, j = 0;
      char *out;
      sqlite3_free(zSchema);
      if( n>=2 && z[0]=='\'' && z[n-1]=='\'' ){ z++; n -= 2; }
      out = (char*)sqlite3_malloc(n+1);
      for(k=0; k<n; k++){
        out[j++] = z[k];
        if( z[k]=='\'' && k+1<n && z[k+1]=='\'' ) k++;
      }
      out[j] = 0;
      zSchema = out;
    }else if( strncmp(argv[i], "rows=", 5)==0 ){
      nRow = atoi(argv[i]+5);
    }else if( strncmp(argv[i], "datalen=", 8)==0 ){
      dataLen = atoi(argv[i]+8);
    }
  }
  if( zSchema==0 ) zSchema = sqlite3_mprintf("CREATE TABLE x(a,b)");
  rc = sqlite3_declare_vtab(db, zSchema);
  if( rc==SQLITE_OK ){
    VtlogVtab *p = (VtlogVtab*)sqlite3_malloc(sizeof(*p));
    if( p==0 ){ rc = SQLITE_NOMEM; }
    else{
      memset(p, 0, sizeof(*p));
      p->nRow = nRow; p->dataLen = dataLen;
      *ppVtab = &p->base;
    }
  }else{
    *pzErr = sqlite3_mprintf("vtlog: %s", sqlite3_errmsg(db));
  }
  sqlite3_free(zSchema);
  logit(api, argv[2]);
  return rc;
}
static int vtlogCreate(sqlite3 *db, void *pAux, int argc, const char *const*argv,
                       sqlite3_vtab **ppVtab, char **pzErr){
  return vtlog_init(db, pAux, argc, argv, ppVtab, pzErr, "xCreate");
}
static int vtlogConnect(sqlite3 *db, void *pAux, int argc, const char *const*argv,
                        sqlite3_vtab **ppVtab, char **pzErr){
  return vtlog_init(db, pAux, argc, argv, ppVtab, pzErr, "xConnect");
}
static int vtlogBestIndex(sqlite3_vtab *pVtab, sqlite3_index_info *pInfo){
  (void)pVtab; (void)pInfo;
  logit("xBestIndex", 0);
  pInfo->estimatedCost = 1.0;
  pInfo->estimatedRows = 1;
  return SQLITE_OK;
}
static int vtlogDisconnect(sqlite3_vtab *pVtab){
  logit("xDisconnect", 0);
  sqlite3_free(pVtab);
  return SQLITE_OK;
}
static int vtlogDestroy(sqlite3_vtab *pVtab){
  logit("xDestroy", 0);
  sqlite3_free(pVtab);
  return SQLITE_OK;
}
static int vtlogOpen(sqlite3_vtab *pVtab, sqlite3_vtab_cursor **ppCursor){
  VtlogCursor *p = (VtlogCursor*)sqlite3_malloc(sizeof(*p));
  (void)pVtab;
  if( p==0 ) return SQLITE_NOMEM;
  memset(p, 0, sizeof(*p));
  *ppCursor = &p->base;
  return SQLITE_OK;
}
static int vtlogClose(sqlite3_vtab_cursor *pCur){
  sqlite3_free(pCur);
  return SQLITE_OK;
}
static int vtlogFilter(sqlite3_vtab_cursor *pCur, int idxNum, const char *idxStr,
                       int argc, sqlite3_value **argv){
  VtlogCursor *p = (VtlogCursor*)pCur;
  (void)idxNum; (void)idxStr; (void)argc; (void)argv;
  p->iRow = 0;
  logit("xFilter", 0);
  return SQLITE_OK;
}
static int vtlogNext(sqlite3_vtab_cursor *pCur){
  ((VtlogCursor*)pCur)->iRow++;
  return SQLITE_OK;
}
static int vtlogEof(sqlite3_vtab_cursor *pCur){
  VtlogCursor *p = (VtlogCursor*)pCur;
  VtlogVtab *pTab = (VtlogVtab*)pCur->pVtab;
  return p->iRow >= pTab->nRow;
}
static int vtlogColumn(sqlite3_vtab_cursor *pCur, sqlite3_context *ctx, int iCol){
  VtlogCursor *p = (VtlogCursor*)pCur;
  VtlogVtab *pTab = (VtlogVtab*)pCur->pVtab;
  if( iCol==0 ){
    sqlite3_result_int64(ctx, p->iRow+1);
  }else if( pTab->dataLen>=0 ){
    sqlite3_result_zeroblob(ctx, pTab->dataLen);
  }else{
    sqlite3_result_text(ctx, "v", 1, SQLITE_STATIC);
  }
  logit("xColumn", 0);
  return SQLITE_OK;
}
static int vtlogRowid(sqlite3_vtab_cursor *pCur, sqlite3_int64 *pRowid){
  *pRowid = ((VtlogCursor*)pCur)->iRow + 1;
  return SQLITE_OK;
}
static sqlite3_module vtlogModule = {
  0,               /* iVersion */
  vtlogCreate,     /* xCreate */
  vtlogConnect,    /* xConnect */
  vtlogBestIndex,  /* xBestIndex */
  vtlogDisconnect, /* xDisconnect */
  vtlogDestroy,    /* xDestroy */
  vtlogOpen,       /* xOpen */
  vtlogClose,      /* xClose */
  vtlogFilter,     /* xFilter */
  vtlogNext,       /* xNext */
  vtlogEof,        /* xEof */
  vtlogColumn,     /* xColumn */
  vtlogRowid,      /* xRowid */
  0, 0, 0, 0, 0, 0, 0, 0, 0, 0
};
int vtlog_register(sqlite3 *db){
  return sqlite3_create_module(db, "vtlog", &vtlogModule, 0);
}
