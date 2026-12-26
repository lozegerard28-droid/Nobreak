#include <stdio.h>
#include <string.h>
#include "sqlite3.h"
static const char *SETUP =
  "CREATE VIRTUAL TABLE ft USING fts5(body,tokenize=ascii);"
  "INSERT INTO ft(ft, rank) VALUES ('pgsz', 65536);"
  "INSERT INTO ft(rowid, body) VALUES"
  " (1, replace(hex(zeroblob(16350)), '00', 'a ')"
  "     || replace(hex(zeroblob(45)), '00', 'x ') || 'a '"
  "     || replace(hex(zeroblob(94)), '00', 'x ') || 'a '"
  "     || replace(hex(zeroblob(94)), '00', 'x ') || 'a '"
  "     || replace(hex(zeroblob(49171)), '00', 'a ')),"
  " (9223372036854775807, 'a ' || printf('%.62c','c')"
  "     || CAST(x'81' AS TEXT) || printf('%.64c','e'));";
int main(void){
  sqlite3 *db=0; char *err=0; int rc, nrow=0;
  rc = sqlite3_open(":memory:", &db);
  if( rc ){ printf("open rc=%d\n", rc); return 1; }
  rc = sqlite3_exec(db, SETUP, 0, 0, &err);
  printf("setup rc=%d err=%s\n", rc, err?err:"-"); sqlite3_free(err); err=0;
  const char *q = "SELECT rowid FROM ft('NEAR(aa aa, 2147483600)') LIMIT 1";
  sqlite3_stmt *st=0;
  rc = sqlite3_prepare_v2(db, q, -1, &st, 0);
  printf("prepare rc=%d err=%s\n", rc, sqlite3_errmsg(db));
  if( rc==SQLITE_OK ){
    while( (rc=sqlite3_step(st))==SQLITE_ROW ){
      nrow++; printf("ROW rowid=%lld\n", (long long)sqlite3_column_int64(st,0));
    }
    printf("step end rc=%d extended=%d err=%s rows=%d\n", rc, sqlite3_extended_errcode(db), sqlite3_errmsg(db), nrow);
  }
  sqlite3_finalize(st); sqlite3_close(db);
  return 0;
}
