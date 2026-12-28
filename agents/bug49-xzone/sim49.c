/*
 * sim49.c - bug49-xzone lab driver (Linux x86_64, XZone sim, SQLite 3.54.0).
 *
 * Copied from agents/fts5-filter/sim_xz.c (same READONLY + VACUUM-INTO
 * semantics as backupd's sqlite3_open_v2(READONLY) + _sqlite3_db_copy_compact)
 * and extended with a second mode for a plain READONLY MATCH query.
 *
 * usage:
 *   sim49 run   <db> <out.db>   READONLY open + "VACUUM main INTO '<out.db>'"
 *   sim49 match <db> <SQL>      READONLY open + sqlite3_exec(<SQL>)
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "sqlite3.h"

/* Lab-only known-address buffer (kept for parity with the fts5-filter
 * harness; unused by bug 49). Contents can be loaded from $XZ_FAKE_FILE. */
unsigned char xz_fake_leaf[4096] __attribute__((used));

int main(int argc, char **argv) {
  sqlite3 *db = 0;
  char sql[2048];
  char *err = 0;
  int rc;
  const char *fakef;
  if (argc < 4 || (strcmp(argv[1], "run") != 0 && strcmp(argv[1], "match") != 0)) {
    fprintf(stderr, "usage: %s run <db> <out> | match <db> <SQL>\n", argv[0]);
    return 1;
  }
  fakef = getenv("XZ_FAKE_FILE");
  if (fakef && fakef[0]) {
    FILE *fp = fopen(fakef, "rb");
    if (fp) {
      size_t n = fread(xz_fake_leaf, 1, sizeof(xz_fake_leaf), fp);
      fclose(fp);
      fprintf(stderr, "XZ_FAKE_LEAF_ADDR=%p bytes=%zu\n", (void *)xz_fake_leaf, n);
    }
  }
  rc = sqlite3_open_v2(argv[2], &db, SQLITE_OPEN_READONLY, 0);
  if (rc != SQLITE_OK) {
    fprintf(stderr, "open(%s) rc=%d: %s\n", argv[2], rc,
            db ? sqlite3_errmsg(db) : "(no db)");
    return 2;
  }
  if (strcmp(argv[1], "run") == 0) {
    remove(argv[3]);
    snprintf(sql, sizeof(sql), "VACUUM main INTO '%s'", argv[3]);
  } else {
    snprintf(sql, sizeof(sql), "%s", argv[3]);
  }
  rc = sqlite3_exec(db, sql, 0, 0, &err);
  printf("%s: rc=%d extended=%d err=%s\n", sql, rc,
         sqlite3_extended_errcode(db), err ? err : "(none)");
  sqlite3_free(err);
  sqlite3_close(db);
  return rc == SQLITE_OK ? 0 : 3;
}
