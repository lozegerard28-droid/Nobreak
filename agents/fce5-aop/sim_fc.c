/*
 * sim_xz.c - minimal VACUUM "run" driver (same semantics as backupd's
 * sqlite3_open_v2(READONLY) + _sqlite3_db_copy_compact -> VACUUM main INTO).
 *
 * usage: sim_xz run <malformed.db> <out.db>
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "sqlite3.h"

/* Lab-only known-address buffer: the exploit header can set Fts5Data.p to
 * this fixed address (binary is built -no-pie) to prove a read from an
 * attacker-known address. Contents are loaded from $XZ_FAKE_FILE. */
unsigned char xz_fake_leaf[4096] __attribute__((used));

/* lab-only native probe: target for the forged OP_Function xSFunc */
long nb_native_probe(void *a, long b, void *c);
long nb_native_probe(void *a, long b, void *c){
  long long v0=-1, v1=-1, v2=-1;
  if( c && b>=1 ) v0 = *(long long*)((void**)c)[0];
  if( c && b>=2 ) v1 = *(long long*)((void**)c)[1];
  if( c && b>=3 ) v2 = *(long long*)((void**)c)[2];
  fprintf(stderr, "NBPROBE called: a=%p b=%ld c=%p argv0=%p u={%lld,%lld,%lld}\n", a, b, c,
          c ? ((void**)c)[0] : 0, v0, v1, v2);
  return 0x1234;
}
unsigned char nb_probe_canary[64] __attribute__((used));


int main(int argc, char **argv) {
  sqlite3 *db = 0;
  char sql[2048];
  char *err = 0;
  int rc;
  const char *fakef;
  if (argc < 4 || strcmp(argv[1], "run") != 0) {
    fprintf(stderr, "usage: %s run <db> <out>\n", argv[0]);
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
  } else {
    fprintf(stderr, "XZ_FAKE_LEAF_ADDR=%p\n", (void *)xz_fake_leaf);
  }
  rc = sqlite3_open_v2(argv[2], &db, SQLITE_OPEN_READONLY, 0);
  if (rc != SQLITE_OK) {
    fprintf(stderr, "open(%s) rc=%d: %s\n", argv[2], rc,
            db ? sqlite3_errmsg(db) : "(no db)");
    return 2;
  }
  remove(argv[3]);
  snprintf(sql, sizeof(sql), "VACUUM main INTO '%s'", argv[3]);
  rc = sqlite3_exec(db, sql, 0, 0, &err);
  printf("VACUUM main INTO '%s': rc=%d extended=%d err=%s\n",
         argv[3], rc, sqlite3_extended_errcode(db), err ? err : "(none)");
  sqlite3_free(err);
  sqlite3_close(db);
  return rc == SQLITE_OK ? 0 : 3;
}
