/*
 * sim_w80.c - lab driver for the write80-lab experiments (Linux x86_64, XZone sim).
 *
 * Derived from agents/arb-write/sim_arb.c (same VACUUM READONLY semantics and
 * READONLY + "VACUUM main INTO <out>" driver).  Additions:
 *   - canary page 1 (the simulated writable dsc zone): mapped at
 *     (mmap high32 | low32(XZ_PIVOT_LOW)), like sim_arb; prefilled with 0xEE so
 *     the written dwords are visible in the dump.
 *   - optional canary page 2 at a DIFFERENT high32 (env W80_CAN2_HI_DELTA=+1/-1
 *     relative to the mmap high32; low32 = same XZ_PIVOT_LOW), for the
 *     "high32(aData) != high32(target)" general path.
 *   - dump of 0x100 bytes of each canary page at the end (env W80_DUMP=1).
 *
 * env XZ_PIVOT_LOW      : low 32 bits of the canary pages (hex, e.g. 40000000)
 * env W80_CAN2_HI_DELTA : +1 or -1 -> map canary 2 at (high32+delta)|XZ_PIVOT_LOW
 * env W80_DUMP          : 1 -> dump 0x100 bytes at the end
 * env NB_SETCOOKIE      : SetCookie trace (patch_arb.py)
 * env NB_FTSTAB         : Fts5FullTable init/free trace (patch_arb.py)
 * env NB_DBG            : Vdbe NBREADY/NBEXEC trace (dbg_patch.py)
 * env NB_PCTRACE        : per-opcode trace (patch_arb.py)
 *
 * usage: sim_w80 run <malformed.db> <out.db>
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include <stdint.h>
#include <sys/mman.h>
#include <signal.h>
#include <ucontext.h>
#include <execinfo.h>
#include "sqlite3.h"

static volatile uint32_t *g_canary = 0;
static volatile uint32_t *g_canary2 = 0;
static unsigned char *g_canary_base = 0;
static unsigned char *g_canary2_base = 0;

extern void *nb_ftstabs[32];
extern int nb_nftstab;

static void nb_dump_ftstabs(const char *when){
  int i, j;
  for (i = 0; i < nb_nftstab && i < 32; i++) {
    unsigned char *p = (unsigned char *)nb_ftstabs[i];
    if (!p) continue;
    fprintf(stderr, "NBFTSTAB_DUMP(%s) i=%d ptr=%p iSavepoint=%08x pad=%08x pSortCsr=%p pConfig=%p pStorage=%p pGlobal=%p\n",
            when, i, (void *)p, (unsigned)*(int *)(p + 0x40), (unsigned)*(int *)(p + 0x44),
            *(void **)(p + 0x38), *(void **)(p + 0x18), *(void **)(p + 0x28), *(void **)(p + 0x30));
    if( getenv("W80_DUMP") && i == 0 ){
      fprintf(stderr, "W80FT0 %s +040:", when);
      for (j = 0x40; j < 0x60; j++) fprintf(stderr, " %02x", p[j]);
      fprintf(stderr, "\n");
    }
  }
}

static void nb_dump_page(const char *tag, const unsigned char *base){
  int i, j;
  if( !base ) return;
  for (i = 0; i < 0x600; i += 16) {
    fprintf(stderr, "W80DUMP %s +%03x:", tag, i);
    for (j = 0; j < 16; j++) fprintf(stderr, " %02x", base[i + j]);
    fprintf(stderr, "\n");
  }
}

static void nb_segv(int sig, siginfo_t *si, void *uc){
  void *bt[24];
  int n, i;
  fprintf(stderr, "NBSEGV sig=%d addr=%p rip=%p\n", sig, si ? si->si_addr : 0,
          (void *)((ucontext_t *)uc)->uc_mcontext.gregs[REG_RIP]);
  n = backtrace(bt, 24);
  for (i = 0; i < n; i++) fprintf(stderr, "  NBSEGV_BT[%d]=%p\n", i, bt[i]);
  if( g_canary ) fprintf(stderr, "XZ_PIVOT_AFTER_SEGV=%08x\n", *g_canary);
  nb_dump_ftstabs("segv");
  if( getenv("W80_DUMP") ){ nb_dump_page("canary1", (const unsigned char *)g_canary); nb_dump_page("canary2", (const unsigned char *)g_canary2); }
  _exit(139);
}
static void nb_install(void){
  struct sigaction sa; memset(&sa, 0, sizeof(sa));
  sa.sa_sigaction = nb_segv; sa.sa_flags = SA_SIGINFO;
  sigaction(SIGSEGV, &sa, 0); sigaction(SIGBUS, &sa, 0);
}

unsigned char xz_fake_leaf[4096] __attribute__((used));

int main(int argc, char **argv) {
  sqlite3 *db = 0;
  char sql[2048];
  char *err = 0;
  int rc;
  const char *low, *delta;
  void *probe;
  uintptr_t base;
  nb_install();
  if (argc < 4 || strcmp(argv[1], "run") != 0) {
    fprintf(stderr, "usage: %s run <db> <out>\n", argv[0]);
    return 1;
  }
  low = getenv("XZ_PIVOT_LOW");
  if (low && low[0]) {
    probe = mmap(NULL, 0x1000, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (probe == MAP_FAILED) { perror("probe mmap"); return 1; }
    base = (((uintptr_t)probe & ~(uintptr_t)0xffffffffULL)
            | (uintptr_t)(strtoull(low, 0, 16) - 0x1000));
    munmap(probe, 0x1000);
    void *m = mmap((void *)base, 0x4000, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    if (m == MAP_FAILED) { perror("canary mmap"); return 1; }
    g_canary_base = (unsigned char *)base;
    g_canary = (volatile uint32_t *)(base + 0x1000);
    memset((void *)base, 0xEE, 0x4000);
    fprintf(stderr, "XZ_PIVOT_CANARY=%p low=%08x\n", (void *)g_canary,
            (unsigned)(uintptr_t)g_canary);
    delta = getenv("W80_CAN2_HI_DELTA");
    if (delta && delta[0]) {
      long d = strtol(delta, 0, 0);
      const char *low2 = getenv("W80_CAN2_LOW");
      uintptr_t l2 = (uintptr_t)strtoull((low2 && low2[0]) ? low2 : low, 0, 16);
      uintptr_t hi2 = (((uintptr_t)probe & ~(uintptr_t)0xffffffffULL) + ((uintptr_t)d << 32));
      uintptr_t base2 = (hi2 | (l2 - 0x1000));
      void *m2 = mmap((void *)base2, 0x4000, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
      if (m2 == MAP_FAILED) { perror("canary2 mmap"); return 1; }
      g_canary2_base = (unsigned char *)base2;
      g_canary2 = (volatile uint32_t *)(base2 + 0x1000);
      memset((void *)base2, 0xEE, 0x4000);
      fprintf(stderr, "W80_CANARY2=%p low=%08x\n", (void *)g_canary2,
              (unsigned)(uintptr_t)g_canary2);
    }
  }
  fprintf(stderr, "XZ_FAKE_LEAF_ADDR=%p\n", (void *)xz_fake_leaf);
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
  if( g_canary ) fprintf(stderr, "XZ_PIVOT_VALUE=%08x qword=%08x%08x\n", *g_canary,
        ((volatile uint32_t *)g_canary)[1], ((volatile uint32_t *)g_canary)[0]);
  if( g_canary2 ) fprintf(stderr, "W80_CANARY2_VALUE=%08x qword=%08x%08x\n", *g_canary2,
        ((volatile uint32_t *)g_canary2)[1], ((volatile uint32_t *)g_canary2)[0]);
  if( getenv("W80_DUMP") ){ nb_dump_page("canary1", (const unsigned char *)g_canary); nb_dump_page("canary2", (const unsigned char *)g_canary2); }
  nb_dump_ftstabs("end");
  return rc == SQLITE_OK ? 0 : 3;
}
