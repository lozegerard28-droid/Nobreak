/*
 * sim_ios.c - SQLite VACUUM harness with an iOS-like libmalloc size rounding.
 *
 * Not a faithful allocator: it only models the rounding/slack of the scalable
 * zone on iOS (tiny <= 1008 -> 16-byte quantum, small <= 15 KiB -> 512-byte
 * quantum, large > 15 KiB -> round up to 16 KiB pages; medium is not engaged
 * below 32 GiB RAM). Each block is a plain malloc of the rounded size with an
 * 8-byte SQLite-style size header, so writes inside the rounding slack do not
 * touch another block or allocator metadata.
 *
 * Build: gcc -O1 -o sim_ios sim_ios.c sqlite3.c -I<amalgamation> <flags> ...
 * Usage: sim_ios run <db> <out>
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "sqlite3.h"

static size_t ios_round(size_t n)
{
  if (n == 0) n = 1;
  if (n <= 1008) return (n + 15) & ~(size_t)15;
  if (n <= 15360) return (n + 511) & ~(size_t)511;
  return (n + 16383) & ~(size_t)16383;
}

static void *ios_malloc(int n)
{
  size_t r = ios_round((size_t)n + 8);
  unsigned char *p = (unsigned char *)malloc(r);
  if (!p) return 0;
  *(int64_t *)p = n;
  return p + 8;
}

static void ios_free(void *p)
{
  if (p) free((unsigned char *)p - 8);
}

static void *ios_realloc(void *p, int n)
{
  size_t r = ios_round((size_t)n + 8);
  unsigned char *q;
  if (p == 0) return ios_malloc(n);
  q = (unsigned char *)realloc((unsigned char *)p - 8, r);
  if (!q) return 0;
  *(int64_t *)q = n;
  return q + 8;
}

static int ios_size(void *p)
{
  return p ? (int)(*(int64_t *)((unsigned char *)p - 8)) : 0;
}

static int ios_roundup(int n) { return (n + 7) & ~7; }
static int ios_init(void *p) { (void)p; return SQLITE_OK; }
static void ios_shutdown(void *p) { (void)p; }

int main(int argc, char **argv)
{
  sqlite3_mem_methods m;
  sqlite3 *db = 0;
  char sql[1024];
  char *err = 0;
  int rc, cur = -1;

  if (argc != 4 || strcmp(argv[1], "run") != 0) {
    fprintf(stderr, "usage: %s run <db> <out>\n", argv[0]);
    return 1;
  }
  memset(&m, 0, sizeof(m));
  m.xMalloc = ios_malloc;
  m.xFree = ios_free;
  m.xRealloc = ios_realloc;
  m.xSize = ios_size;
  m.xRoundup = ios_roundup;
  m.xInit = ios_init;
  m.xShutdown = ios_shutdown;
  rc = sqlite3_config(SQLITE_CONFIG_MALLOC, &m);
  if (rc != SQLITE_OK) { fprintf(stderr, "config rc=%d\n", rc); return 1; }
  sqlite3_initialize();
  rc = sqlite3_open_v2(argv[2], &db, SQLITE_OPEN_READONLY, 0);
  if (rc != SQLITE_OK) {
    fprintf(stderr, "open rc=%d: %s\n", rc, db ? sqlite3_errmsg(db) : "?");
    return 2;
  }
  /* Same defaults as backupd: no writable_schema, no defensive change.
   * (sqlite3RunVacuum clears SQLITE_Defensive itself.) */
  (void)cur;
  remove(argv[3]);
  snprintf(sql, sizeof(sql), "VACUUM main INTO '%s'", argv[3]);
  rc = sqlite3_exec(db, sql, 0, 0, &err);
  printf("VACUUM main INTO '%s': rc=%d extended=%d err=%s\n",
         argv[3], rc, sqlite3_extended_errcode(db), err ? err : "(none)");
  sqlite3_free(err);
  sqlite3_close(db);
  sqlite3_shutdown();
  return rc == SQLITE_OK ? 0 : 3;
}
