/*
 * exptest.c - probe expmask/expired for the exact pIdxSelect SQL on SQLite
 * 3.53.0 and 3.54.0 (compiled together with the amalgamation, internal
 * structs visible).  Same table schema as FTS5's shadow table (WITHOUT
 * ROWID, PRIMARY KEY(segid,term)) and SQLITE_PREPARE_PERSISTENT, as in
 * fts5IndexPrepareStmt().
 *
 * Lab only (Linux x86_64).  No iPhone test.
 */
#include <stdio.h>
#include "sqlite3.c"

int main(void) {
  sqlite3 *db = 0;
  char *err = 0;
  sqlite3_stmt *st = 0;
  u32 fl = 0;
  int rc;
  printf("EXPTEST ver=%s\n", SQLITE_VERSION);
  sqlite3_open(":memory:", &db);
  sqlite3_exec(db,
      "CREATE TABLE idx(segid, term, pgno, PRIMARY KEY(segid, term)) WITHOUT ROWID;"
      "INSERT INTO idx VALUES(1,'apple',7);", 0, 0, &err);
#ifdef SQLITE_PREPARE_PERSISTENT
  fl |= SQLITE_PREPARE_PERSISTENT;
#endif
#ifdef SQLITE_PREPARE_NO_VTAB
  fl |= SQLITE_PREPARE_NO_VTAB;
#endif
  rc = sqlite3_prepare_v3(db,
      "SELECT pgno FROM idx WHERE segid=? AND term<=? ORDER BY term DESC LIMIT 1",
      -1, fl, &st, 0);
  {
    Vdbe *v = (Vdbe *)st;
    printf("EXPTEST prepare rc=%d flags=%#x expmask=%#x nOp=%d nVar=%d nMem=%d nCursor=%d\n",
           rc, (unsigned)fl, (unsigned)v->expmask, v->nOp, (int)v->nVar, v->nMem, v->nCursor);
    sqlite3_bind_int(st, 1, 1);
    sqlite3_bind_text(st, 2, "apple", 5, SQLITE_STATIC);
    printf("EXPTEST bind1 expired=%d\n", (int)v->expired);
    rc = sqlite3_step(st);
    printf("EXPTEST step1 rc=%d col=%d\n", rc, sqlite3_column_int(st, 0));
    sqlite3_reset(st);
    printf("EXPTEST reset expmask=%#x expired=%d\n", (unsigned)v->expmask, (int)v->expired);
    sqlite3_bind_int(st, 1, 1);
    sqlite3_bind_text(st, 2, "apple", 5, SQLITE_STATIC);
    printf("EXPTEST bind2same expired=%d\n", (int)v->expired);
    rc = sqlite3_step(st);
    printf("EXPTEST step2 rc=%d col=%d\n", rc, sqlite3_column_int(st, 0));
    sqlite3_finalize(st);
  }
  sqlite3_close(db);
  sqlite3_free(err);
  return 0;
}
