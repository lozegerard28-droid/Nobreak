/*
 * ro_vac.c - minimal BackupAgent2-like compaction driver (pub145459-lab).
 *
 * sqlite3_open_v2(READONLY) then sqlite3_exec("VACUUM main INTO ..."),
 * with the library defaults only: no PRAGMA.  Like BackupAgent2's
 * MBSQLiteFileHandle -> _sqlite3_db_copy_compact, the database is opened
 * read-only and the schema is never read before VACUUM runs (VACUUM sets
 * SQLITE_WriteSchema itself, which is what lets the forged
 * type='index' / CREATE TRIGGER rows load).
 *
 * usage: ro_vac <in.db> <out.db>
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "sqlite3.h"

int main(int argc, char **argv) {
  sqlite3 *db = 0;
  char *err = 0;
  char sql[1024];
  int rc;
  if (argc < 3) {
    fprintf(stderr, "usage: %s <in.db> <out.db>\n", argv[0]);
    return 1;
  }
  rc = sqlite3_open_v2(argv[1], &db, SQLITE_OPEN_READONLY, NULL);
  printf("open rc=%d\n", rc);
  if (rc != SQLITE_OK) return 2;
  remove(argv[2]);
  snprintf(sql, sizeof(sql), "VACUUM main INTO '%s'", argv[2]);
  rc = sqlite3_exec(db, sql, 0, 0, &err);
  printf("vacuum rc=%d ext=%d err=[%s]\n", rc, sqlite3_extended_errcode(db),
         err ? err : "(none)");
  sqlite3_free(err);
  sqlite3_close(db);
  return rc ? 3 : 0;
}
