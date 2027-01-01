/*
 * sim_db.c - READONLY VACUUM INTO driver for the dbaddr-273 lab.
 *
 * Derived from agents/issue4-gen/tools/sim_i4.c.  The only change is the
 * fake `db` page (used as aVar[0].db in the forged Mem frame):
 *   mode rw    : page 0x600000000000 mapped PROT_READ|PROT_WRITE, zeroed
 *   mode ro    : same page mapped PROT_READ only (zero filled)
 *   mode robig : same page, aLimit[LENGTH] (vanilla +0x88) = 0x7fffffff,
 *                then mprotect(PROT_READ): bind_blob succeeds, page read-only
 *   mode none  : same page mapped PROT_NONE
 *   mode nz    : RW page, qword at +0x320 (vanilla pnBytesFreed offset) set
 *                to a non-NULL pointer (&nb_counter)
 *   mode zero  : no mapping; the database frame carries db = 0
 * Linux x86_64 lab only (vanilla SQLite 3.54.0 -> pnBytesFreed at +0x320).
 *
 * usage: sim_db <rw|ro|robig|none|nz|zero> run <malformed.db> <out.db>
 *        sim_db query <db> <sql>
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <signal.h>
#include <ucontext.h>
#include <unistd.h>
#include <sys/mman.h>
#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif
#ifdef __x86_64__
#include <sys/ucontext.h>
#endif
#include <execinfo.h>
#include "sqlite3.h"

#define NB_FAKE_BASE 0x600000000000ULL
#define NB_FAKE_LEN  0x20000UL
#define NB_VANILLA_PNBYTESFREED 0x320

static volatile int nb_counter = 0;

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

static int nb_setup_page(const char *mode) {
  void *fp;
  int prot;
  int flags = MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE;
  if (strcmp(mode, "zero") == 0) {
    fprintf(stderr, "NBD2 mode=zero fake_db=(nil)\n");
    return 0;
  }
  if (strcmp(mode, "rw") == 0 || strcmp(mode, "nz") == 0) prot = PROT_READ | PROT_WRITE;
  else if (strcmp(mode, "ro") == 0) prot = PROT_READ;
  else if (strcmp(mode, "robig") == 0) prot = PROT_READ | PROT_WRITE;
  else if (strcmp(mode, "none") == 0) prot = PROT_NONE;
  else { fprintf(stderr, "NBD2: bad mode %s\n", mode); return -1; }
  fp = mmap((void *)NB_FAKE_BASE, NB_FAKE_LEN, prot, flags, -1, 0);
  if (fp == MAP_FAILED || (uintptr_t)fp != NB_FAKE_BASE) {
    fprintf(stderr, "NBD2: mmap(%s) failed at %#llx: %p\n", mode,
            (unsigned long long)NB_FAKE_BASE, fp);
    return -1;
  }
  if (strcmp(mode, "nz") == 0) {
    /* non-NULL pnBytesFreed (vanilla +0x320): points to a writable int */
    *(uint64_t *)((unsigned char *)fp + NB_VANILLA_PNBYTESFREED) =
        (uint64_t)(uintptr_t)&nb_counter;
  }
  if (strcmp(mode, "robig") == 0) {
    /* vanilla 3.54 db->aLimit[SQLITE_LIMIT_LENGTH] is at +0x88: allow the
       8-byte blob bind to succeed, then make the page read-only */
    *(int *)((unsigned char *)fp + 0x88) = 0x7fffffff;
    if (mprotect(fp, NB_FAKE_LEN, PROT_READ) != 0) {
      fprintf(stderr, "NBD2: mprotect(robig) failed\n");
      return -1;
    }
    prot = PROT_READ;
  }
  fprintf(stderr, "NBD2 mode=%s fake_db=%p prot=%d nz=%d\n", mode, fp, prot,
          *(int *)&nb_counter);
  return 0;
}

static int nb_row_cb(void *pArg, int nCol, char **azVal, char **azName) {
  int i;
  (void)azName;
  for (i = 0; i < nCol; i++) {
    fprintf(stdout, "%s%s", i ? "|" : "ROW ", azVal[i] ? azVal[i] : "NULL");
  }
  fprintf(stdout, "\n");
  (*(int *)pArg)++;
  return 0;
}

int main(int argc, char **argv) {
  sqlite3 *db = 0;
  char sql[2048];
  char *err = 0;
  int rc;
  const char *mode;
  nb_install_crash();
  if (argc >= 4 && strcmp(argv[1], "query") == 0) {
    rc = sqlite3_open_v2(argv[2], &db, SQLITE_OPEN_READONLY, 0);
    if (rc != SQLITE_OK) {
      fprintf(stderr, "open(%s) rc=%d: %s\n", argv[2], rc,
              db ? sqlite3_errmsg(db) : "(no db)");
      return 2;
    }
    {
      int nb_rows = 0;
      rc = sqlite3_exec(db, argv[3], nb_row_cb, &nb_rows, &err);
      printf("query rc=%d extended=%d rows=%d err=%s\n", rc,
             sqlite3_extended_errcode(db), nb_rows, err ? err : "(none)");
    }
    sqlite3_free(err);
    sqlite3_close(db);
    return rc == SQLITE_OK ? 0 : 3;
  }
  if (argc < 5 || strcmp(argv[2], "run") != 0) {
    fprintf(stderr, "usage: %s <rw|ro|none|nz|zero> run <db> <out> | %s query <db> <sql>\n",
            argv[0], argv[0]);
    return 1;
  }
  mode = argv[1];
  if (nb_setup_page(mode) != 0) return 1;
  rc = sqlite3_open_v2(argv[3], &db, SQLITE_OPEN_READONLY, 0);
  if (rc != SQLITE_OK) {
    fprintf(stderr, "open(%s) rc=%d: %s\n", argv[3], rc,
            db ? sqlite3_errmsg(db) : "(no db)");
    return 2;
  }
  remove(argv[4]);
  snprintf(sql, sizeof(sql), "VACUUM main INTO '%s'", argv[4]);
  rc = sqlite3_exec(db, sql, 0, 0, &err);
  printf("VACUUM main INTO '%s': rc=%d extended=%d err=%s\n",
         argv[4], rc, sqlite3_extended_errcode(db), err ? err : "(none)");
  sqlite3_free(err);
  sqlite3_close(db);
  if (strcmp(mode, "nz") == 0) printf("NBD2 nz_counter=%d\n", nb_counter);
  return rc == SQLITE_OK ? 0 : 3;
}
