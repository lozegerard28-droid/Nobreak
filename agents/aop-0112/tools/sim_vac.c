/*
 * sim_pub.c - lab driver for the public CVE-2026-145459 chain (pub145459-lab).
 *
 * Same input as BackupAgent2's compaction path: open the crafted database
 * READONLY, then run `VACUUM main INTO <out>` with the library defaults
 * (no PRAGMA: VACUUM itself sets SQLITE_WriteSchema, which lets the
 * schema rows type='index' / SQL 'CREATE TRIGGER' load and execute).
 *
 * usage: sim_pub run <malformed.db> <out.db>
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <ucontext.h>
#include <unistd.h>
#ifdef __x86_64__
#include <sys/ucontext.h>
#endif
#include <execinfo.h>
#include "sqlite3.h"

static void nb_crash(int sig, siginfo_t *si, void *uc) {
  void *bt[24];
  int n = backtrace(bt, 24);
  ucontext_t *u = (ucontext_t *)uc;
  unsigned long rip = 0;
#ifdef __x86_64__
  rip = (unsigned long)u->uc_mcontext.gregs[REG_RIP];
#endif
  fprintf(stderr, "SIMSEGV sig=%d addr=%p rip=0x%lx\n", sig, si ? si->si_addr : 0, rip);
  backtrace_symbols_fd(bt, n, 2);
  _exit(128 + sig);
}

static void nb_install_crash(void) {
  struct sigaction sa;
  memset(&sa, 0, sizeof(sa));
  sa.sa_sigaction = nb_crash;
  sa.sa_flags = SA_SIGINFO;
  sigaction(SIGSEGV, &sa, 0);
  sigaction(SIGBUS, &sa, 0);
  sigaction(SIGABRT, &sa, 0);
}

int main(int argc, char **argv) {
  nb_install_crash();
  sqlite3 *db = 0;
  char sql[2048];
  char *err = 0;
  int rc;
  if (argc >= 4 && strcmp(argv[1], "query") == 0) {
    /* run one SQL statement on a READONLY connection (e.g. the MATCH of
       the minimal upstream test) */
    rc = sqlite3_open_v2(argv[2], &db, SQLITE_OPEN_READONLY, 0);
    if (rc != SQLITE_OK) {
      fprintf(stderr, "open(%s) rc=%d: %s\n", argv[2], rc,
              db ? sqlite3_errmsg(db) : "(no db)");
      return 2;
    }
    rc = sqlite3_exec(db, argv[3], 0, 0, &err);
    printf("query rc=%d extended=%d err=%s\n", rc,
           sqlite3_extended_errcode(db), err ? err : "(none)");
    sqlite3_free(err);
    sqlite3_close(db);
    return rc == SQLITE_OK ? 0 : 3;
  }
  if (argc < 4 || strcmp(argv[1], "run") != 0) {
    fprintf(stderr, "usage: %s run <db> <out>   |   %s query <db> <sql>\n",
            argv[0], argv[0]);
    return 1;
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
