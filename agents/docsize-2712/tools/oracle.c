/*
** oracle.c - lab harness for the FTS5 docsize truncated-varint over-read
** (SQLite bug 251a6ce62e, check-in 7386ba0af6949 / git 624cd843d5, 2026-12-27).
** Lab only (Linux x86_64); no device test (directive COM.md d367d03).
**
** Modes:
**   query  <db> <sql>
**       fresh READONLY connection, run <sql>, print rows and the step end rc.
**   vac    <db> <out>
**       fresh READONLY connection, "VACUUM main INTO <out>" (BackupAgent2 path).
**   retry  <db> <iCol> [match] [table]
**       register the auxiliary function 'colsize_retry' (calls xColumnSize twice
**       on the same row: colsize_retry(t, iCol) -> "rc1=.. n1=.. | rc2=.. n2=..")
**       through the fts5_api obtained with the documented "SELECT fts5(?1)" trick,
**       then run: SELECT rowid, colsize_retry(<table>, <iCol>) FROM <table>('<match>')
**   retry2 <db> <sql>
**       same registration, then run an arbitrary <sql>.
**   guard  <byte> <retry|retry2> ...
**       same as retry/retry2 but with a custom SQLite allocator that pads every
**       allocation with PAD bytes filled with <byte> (decimal) right after the
**       requested size.  The out-of-bounds read then lands in the padding, so it
**       is deterministic and the value can be observed without ASan.
**
** The Fts5ExtensionApi / fts5_api layouts below are the public fts5.h ones
** (only the fields up to xColumnSize are used).
*/
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "sqlite3.h"

/* Fts5ExtensionApi / fts5_api / fts5_extension_function are already declared
** in the amalgamation's sqlite3.h (SQLITE_ENABLE_FTS5).  Only the fields up
** to xColumnSize are used here. */

/* -------------------------------------------------------------------------- */
/* custom allocator: pad every allocation with PAD bytes of a chosen byte     */
/* -------------------------------------------------------------------------- */
#define PAD 64
#define HDR 64
static unsigned char g_pad_byte = 0x80;
static int g_use_guard = 0;
static long g_alloc_calls = 0;

static void *gxMalloc(int n) {
  unsigned char *raw;
  if (n <= 0) return 0;
  raw = malloc((size_t)n + HDR + PAD);
  if (!raw) return 0;
  memcpy(raw, &n, sizeof(int));
  memset(raw + HDR + n, g_pad_byte, PAD);
  g_alloc_calls++;
  return raw + HDR;
}
static void *gxRealloc(void *p, int n) {
  unsigned char *raw, *nr;
  int old = 0;
  if (p == 0) return gxMalloc(n);
  raw = (unsigned char*)p - HDR;
  memcpy(&old, raw, sizeof(int));
  nr = realloc(raw, (size_t)n + HDR + PAD);
  if (!nr) return 0;
  memcpy(nr, &n, sizeof(int));
  memset(nr + HDR + n, g_pad_byte, PAD);
  return nr + HDR;
}
static void gxFree(void *p) {
  if (p) free((unsigned char*)p - HDR);
}
static int gxSize(void *p) {
  int n = 0;
  if (p) memcpy(&n, (unsigned char*)p - HDR, sizeof(int));
  return n;
}
static int gxRoundup(int n) { return n; }
static int gxInit(void *p) { (void)p; return SQLITE_OK; }
static void gxShutdown(void *p) { (void)p; }

static void install_guard(void) {
  sqlite3_mem_methods m;
  memset(&m, 0, sizeof(m));
  m.xMalloc = gxMalloc;
  m.xRealloc = gxRealloc;
  m.xFree = gxFree;
  m.xSize = gxSize;
  m.xRoundup = gxRoundup;
  m.xInit = gxInit;
  m.xShutdown = gxShutdown;
  if (sqlite3_config(SQLITE_CONFIG_MALLOC, &m) != SQLITE_OK) {
    fprintf(stderr, "sqlite3_config(MALLOC) failed\n");
  }
  g_use_guard = 1;
}

/* -------------------------------------------------------------------------- */
/* auxiliary function: calls xColumnSize twice on the same row                */
/* -------------------------------------------------------------------------- */
static void colsize_retry(
  const Fts5ExtensionApi *pApi, Fts5Context *pFts,
  sqlite3_context *pCtx, int nVal, sqlite3_value **apVal
) {
  int iCol = 0;
  int n1 = 0, n2 = 0;
  int rc1, rc2;
  char buf[160];
  /* apVal[0] is the first SQL argument after the table name: the FTS5 core
  ** strips the table reference (passed as the cursor id) before the call. */
  if (nVal >= 1) iCol = sqlite3_value_int(apVal[0]);
  rc1 = pApi->xColumnSize(pFts, iCol, &n1);
  rc2 = pApi->xColumnSize(pFts, iCol, &n2);
  snprintf(buf, sizeof(buf), "rc1=%d n1=%d | rc2=%d n2=%d", rc1, n1, rc2, n2);
  sqlite3_result_text(pCtx, buf, -1, SQLITE_TRANSIENT);
}

/* single call variant: returns just the value returned by one xColumnSize call */
static void colsize_once(
  const Fts5ExtensionApi *pApi, Fts5Context *pFts,
  sqlite3_context *pCtx, int nVal, sqlite3_value **apVal
) {
  int iCol = 0, n1 = 0, rc1;
  char buf[128];
  if (nVal >= 1) iCol = sqlite3_value_int(apVal[0]);
  rc1 = pApi->xColumnSize(pFts, iCol, &n1);
  snprintf(buf, sizeof(buf), "[iCol=%d ncol=%d] rc=%d n=%d", iCol, pApi->xColumnCount(pFts), rc1, n1);
  sqlite3_result_text(pCtx, buf, -1, SQLITE_TRANSIENT);
}

static int register_aux(sqlite3 *db) {
  sqlite3_stmt *pStmt = 0;
  fts5_api *pApi = 0;
  int rc;
  if (SQLITE_OK != sqlite3_prepare_v2(db, "SELECT fts5(?1)", -1, &pStmt, 0)) {
    fprintf(stderr, "prepare fts5(): %s\n", sqlite3_errmsg(db));
    return 1;
  }
  sqlite3_bind_pointer(pStmt, 1, (void*)&pApi, "fts5_api_ptr", 0);
  sqlite3_step(pStmt);
  sqlite3_finalize(pStmt);
  if (!pApi) { fprintf(stderr, "no fts5_api\n"); return 1; }
  rc = pApi->xCreateFunction(pApi, "colsize_retry", 0, colsize_retry, 0);
  if (rc != SQLITE_OK) { fprintf(stderr, "xCreateFunction: rc=%d\n", rc); return 1; }
  rc = pApi->xCreateFunction(pApi, "colsize_once", 0, colsize_once, 0);
  if (rc != SQLITE_OK) { fprintf(stderr, "xCreateFunction: rc=%d\n", rc); return 1; }
  return 0;
}

static sqlite3 *open_ro(const char *path) {
  sqlite3 *db = 0;
  int rc = sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, 0);
  if (rc != SQLITE_OK) {
    fprintf(stderr, "open(%s) rc=%d: %s\n", path, rc, db ? sqlite3_errmsg(db) : "(no db)");
    if (db) sqlite3_close(db);
    return 0;
  }
  return db;
}

static int run_sql(sqlite3 *db, const char *sql, int maxrows) {
  sqlite3_stmt *st = 0;
  int rc;
  int n = 0;
  rc = sqlite3_prepare_v2(db, sql, -1, &st, 0);
  if (rc != SQLITE_OK) {
    printf("prepare rc=%d extended=%d err=%s\n", rc, sqlite3_extended_errcode(db), sqlite3_errmsg(db));
    return rc;
  }
  while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
    int i, nc = sqlite3_column_count(st);
    n++;
    for (i = 0; i < nc; i++) {
      const unsigned char *t = sqlite3_column_text(st, i);
      printf("%s%s", i ? " | " : "row: ", t ? (const char*)t : "(null)");
    }
    printf("\n");
    if (maxrows > 0 && n >= maxrows) break;
  }
  printf("step end rc=%d extended=%d err=%s rows=%d\n", rc,
         sqlite3_extended_errcode(db), sqlite3_errmsg(db), n);
  sqlite3_finalize(st);
  return rc;
}

int main(int argc, char **argv) {
  const char *mode;
  if (argc < 3) {
    fprintf(stderr, "usage: %s query <db> <sql> | vac <db> <out> | retry <db> <iCol> [match] [table] | retry2 <db> <sql> | guard <byte> <retry|retry2> ...\n", argv[0]);
    return 1;
  }
  mode = argv[1];
  if (!strcmp(mode, "guard")) {
    if (argc < 4) return 1;
    g_pad_byte = (unsigned char)atoi(argv[2]);
    install_guard();
    sqlite3_initialize();
    argv += 2; argc -= 2;
    mode = argv[1];
  }
  if (!strcmp(mode, "query")) {
    sqlite3 *db = open_ro(argv[2]);
    int rc;
    if (!db) return 2;
    rc = run_sql(db, argv[3], 20);
    sqlite3_close(db);
    return rc == SQLITE_DONE || rc == SQLITE_ROW ? 0 : 3;
  }
  if (!strcmp(mode, "vac")) {
    sqlite3 *db;
    char sql[1024];
    char *err = 0;
    int rc;
    if (argc < 4) return 1;
    db = open_ro(argv[2]);
    if (!db) return 2;
    remove(argv[3]);
    snprintf(sql, sizeof(sql), "VACUUM main INTO '%s'", argv[3]);
    rc = sqlite3_exec(db, sql, 0, 0, &err);
    printf("VACUUM main INTO '%s': rc=%d extended=%d err=%s\n", argv[3], rc,
           sqlite3_extended_errcode(db), err ? err : "(none)");
    sqlite3_free(err);
    sqlite3_close(db);
    return rc == SQLITE_OK ? 0 : 3;
  }
  if (!strcmp(mode, "retry") || !strcmp(mode, "retry2")) {
    sqlite3 *db = open_ro(argv[2]);
    char sql[1024];
    int rc;
    if (!db) return 2;
    if (register_aux(db)) { sqlite3_close(db); return 2; }
    if (!strcmp(mode, "retry")) {
      int iCol = argc > 3 ? atoi(argv[3]) : 0;
      const char *match = argc > 4 ? argv[4] : "abc";
      const char *tab = argc > 5 ? argv[5] : "t";
      snprintf(sql, sizeof(sql),
               "SELECT rowid, colsize_retry(%s, %d) FROM %s('%s')", tab, iCol, tab, match);
    } else {
      if (argc < 4) return 1;
      snprintf(sql, sizeof(sql), "%s", argv[3]);
    }
    printf("SQL: %s\n", sql);
    rc = run_sql(db, sql, 20);
    if (g_use_guard) printf("guard allocations=%ld pad_byte=0x%02x\n", g_alloc_calls, g_pad_byte);
    sqlite3_close(db);
    return rc == SQLITE_DONE || rc == SQLITE_ROW ? 0 : 3;
  }
  fprintf(stderr, "unknown mode %s\n", mode);
  return 1;
}
