/*
 * sim_kvs.c - kvs-reopen-lab driver (Linux x86_64, SQLite 3.54.0 base,
 * XZone sim + NB_DBG instrumentation, lab only).
 *
 * Same input as backupd's compaction of kvs.sqlitedb:
 *   run    <db> <out>       sqlite3_open_v2(READONLY) + VACUUM main INTO out
 *                           (identical to agents/fts5-filter/sim_xz.c)
 *   reopen <path> <sql>     sqlite3_open_v2(READWRITE) + sqlite3_exec(sql)
 *                           (same as MBiTunesStorePlugin's sqlite3_exec)
 *   each   <path> <sql>     READWRITE, split on ';', prepare+step each statement
 *                           separately and print rc/extended/err per statement
 *   ro     <path> <sql>     sqlite3_open_v2(READONLY) + sqlite3_exec(sql)
 *   schema <path>           dump sqlite_schema rows (writable_schema=ON)
 *
 * Env: NB_DBG=1 -> NBREADY / NBEXEC traces from dbg_patch.py
 *      XZ_FAKE_FILE=<file> (unused here, kept for parity with sim_fc)
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include "sqlite3.h"

unsigned char xz_fake_leaf[4096] __attribute__((used));

static int open_db(const char *path, int flags, sqlite3 **pdb) {
  int rc = sqlite3_open_v2(path, pdb, flags, 0);
  if (rc != SQLITE_OK) {
    fprintf(stderr, "open(%s) flags=%d rc=%d: %s\n", path, flags, rc,
            *pdb ? sqlite3_errmsg(*pdb) : "(no db)");
    return rc;
  }
  return SQLITE_OK;
}

static int mode_run(const char *dbpath, const char *out) {
  sqlite3 *db = 0;
  char sql[2048];
  char *err = 0;
  int rc = open_db(dbpath, SQLITE_OPEN_READONLY, &db);
  if (rc != SQLITE_OK) return 2;
  remove(out);
  snprintf(sql, sizeof(sql), "VACUUM main INTO '%s'", out);
  rc = sqlite3_exec(db, sql, 0, 0, &err);
  printf("VACUUM main INTO '%s': rc=%d extended=%d err=%s\n",
         out, rc, sqlite3_extended_errcode(db), err ? err : "(none)");
  sqlite3_free(err);
  sqlite3_close(db);
  return rc == SQLITE_OK ? 0 : 3;
}

static int mode_exec(const char *path, const char *sql, int flags, const char *label) {
  sqlite3 *db = 0;
  char *err = 0;
  int rc = open_db(path, flags, &db);
  if (rc != SQLITE_OK) return 2;
  rc = sqlite3_exec(db, sql, 0, 0, &err);
  printf("%s: sqlite3_exec(%.200s) rc=%d extended=%d err=%s\n",
         label, sql, rc, sqlite3_extended_errcode(db), err ? err : "(none)");
  sqlite3_free(err);
  sqlite3_close(db);
  return rc == SQLITE_OK ? 0 : 3;
}

/* Split on ';' (naive: our SQL has no ';' inside literals), run each stmt
 * separately on the SAME connection, report rc per statement, keep going. */
static int mode_each(const char *path, const char *sql) {
  sqlite3 *db = 0;
  char buf[2048];
  char *p, *semi;
  int rc, n = 0;
  rc = open_db(path, SQLITE_OPEN_READWRITE, &db);
  if (rc != SQLITE_OK) return 2;
  snprintf(buf, sizeof(buf), "%s", sql);
  p = buf;
  while (*p) {
    while (*p == ' ' || *p == '\t' || *p == '\n') p++;
    if (!*p) break;
    semi = strchr(p, ';');
    if (semi) *semi = 0;
    n++;
    rc = sqlite3_exec(db, p, 0, 0, 0);
    printf("EACH[%d] stmt=\"%s\" rc=%d extended=%d err=%s\n",
           n, p, rc, sqlite3_extended_errcode(db), sqlite3_errmsg(db));
    fflush(stdout);
    if (!semi) break;
    p = semi + 1;
  }
  printf("EACH_DONE n=%d\n", n);
  sqlite3_close(db);
  return 0;
}

static int mode_schema(const char *path) {
  sqlite3 *db = 0;
  sqlite3_stmt *st = 0;
  int rc = open_db(path, SQLITE_OPEN_READONLY, &db);
  if (rc != SQLITE_OK) return 2;
  sqlite3_exec(db, "PRAGMA writable_schema=ON", 0, 0, 0);
  rc = sqlite3_prepare_v2(db, "SELECT type,name,tbl_name,rootpage,length(sql),sql FROM sqlite_schema ORDER BY rowid", -1, &st, 0);
  if (rc != SQLITE_OK) {
    printf("SCHEMA prepare rc=%d: %s\n", rc, sqlite3_errmsg(db));
    sqlite3_close(db);
    return 3;
  }
  while (sqlite3_step(st) == SQLITE_ROW) {
    const char *sql = (const char *)sqlite3_column_text(st, 5);
    printf("SCHEMA rowid_row type=%s name=%s tbl=%s root=%d sqllen=%d sql=%.400s\n",
           sqlite3_column_text(st, 0), sqlite3_column_text(st, 1),
           sqlite3_column_text(st, 2), sqlite3_column_int(st, 3),
           sqlite3_column_int(st, 4), sql ? sql : "(null)");
  }
  sqlite3_finalize(st);
  sqlite3_close(db);
  return 0;
}

static void load_fake_leaf(void) {
  const char *fakef = getenv("XZ_FAKE_FILE");
  if (fakef && fakef[0]) {
    FILE *fp = fopen(fakef, "rb");
    if (fp) {
      size_t n = fread(xz_fake_leaf, 1, sizeof(xz_fake_leaf), fp);
      fclose(fp);
      fprintf(stderr, "XZ_FAKE_LEAF_ADDR=%p bytes=%zu\n", (void *)xz_fake_leaf, n);
    }
  } else {
    fprintf(stderr, "XZ_FAKE_LEAF_ADDR=%p\n", (void *)xz_fake_leaf);
  }
}

int main(int argc, char **argv) {
  if (argc < 3) {
    fprintf(stderr, "usage: %s run <db> <out> | reopen <path> <sql> | each <path> <sql> | ro <path> <sql> | schema <path>\n", argv[0]);
    return 1;
  }
  load_fake_leaf();
  if (strcmp(argv[1], "run") == 0 && argc >= 4) return mode_run(argv[2], argv[3]);
  if (strcmp(argv[1], "reopen") == 0 && argc >= 4) {
    printf("PLUGIN_SQL=%s\n", argv[3]);
    return mode_exec(argv[2], argv[3], SQLITE_OPEN_READWRITE, "reopen_rw");
  }
  if (strcmp(argv[1], "each") == 0 && argc >= 4) return mode_each(argv[2], argv[3]);
  if (strcmp(argv[1], "ro") == 0 && argc >= 4) return mode_exec(argv[2], argv[3], SQLITE_OPEN_READONLY, "ro");
  if (strcmp(argv[1], "schema") == 0) return mode_schema(argv[2]);
  fprintf(stderr, "bad args\n");
  return 1;
}
