/*
 * nb_sim.c - simulated libmalloc-like bucket allocator + neighbour reporting.
 * Lab only (Linux x86_64). See nb_sim.h for the model and its limits.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <execinfo.h>
#include "nb_sim.h"

#define TINY_LIMIT    1008UL
#define SMALL_LIMIT   15360UL
#define LARGE_QUANTUM 16384UL
#define ARENA_CAP     (16UL * 1024 * 1024)
#define HASH_SIZE     (1u << 17)
#define MAX_CLASSES   4096

typedef struct { unsigned char *base; size_t cap; size_t bump; } Arena;
typedef struct { size_t *offs; size_t *sizes; size_t n; size_t cap; } FreeStack;
typedef struct {
  void *ptr;
  size_t block;
  size_t req;
  int seq;
  int alive;
  unsigned cid;
} Rec;
typedef struct { void *ptr; int idx; } HEnt;

static Arena arenas[MAX_CLASSES];
static FreeStack frees[MAX_CLASSES];
static Rec *recs = NULL;
static size_t nrecs = 0, caprecs = 0;
static HEnt ht[HASH_SIZE];
static int ht_ready = 0;
static int seq_counter = 0;

static int env_done = 0;
static int opt_log = 0, opt_trace = 0, opt_all = 0, opt_bt = 0, opt_report = 0, opt_mixed = 0;
static long opt_log_min = 512;

static void init_env(void) {
  const char *e;
  if (env_done) return;
  env_done = 1;
  e = getenv("NB_LOG");     if (e && e[0] && strcmp(e, "0")) opt_log = 1;
  e = getenv("NB_TRACE");   if (e && e[0] && strcmp(e, "0")) opt_trace = 1;
  e = getenv("NB_LOG_ALL"); if (e && e[0] && strcmp(e, "0")) opt_all = 1;
  e = getenv("NB_BT");      if (e && e[0] && strcmp(e, "0")) opt_bt = 1;
  e = getenv("NB_REPORT");
  if (e) opt_report = (e[0] && strcmp(e, "0"));
  else   opt_report = (opt_log || opt_trace);
  e = getenv("NB_LOG_MIN");
  if (e && e[0]) opt_log_min = atol(e);
  e = getenv("NB_MODEL");
  if (e && !strcmp(e, "mixed")) opt_mixed = 1;
}

int nb_trace_enabled(void) { init_env(); return opt_trace || opt_log; }

static size_t block_for(size_t n) {
  if (n == 0) n = 1;
  if (n <= TINY_LIMIT)  return ((n + 15) / 16) * 16;
  if (n <= SMALL_LIMIT) return ((n + 511) / 512) * 512;
  return ((n + LARGE_QUANTUM - 1) / LARGE_QUANTUM) * LARGE_QUANTUM;
}

static unsigned class_for_block(size_t block) {
  if (block <= TINY_LIMIT)  return (unsigned)(block / 16);            /* 1..63   */
  if (block <= SMALL_LIMIT) {
    if (opt_mixed) return 1u;                                        /* one mixed small region */
    return 64u + (unsigned)(block / 512 - 1);                        /* 65..94  */
  }
  return 128u + (unsigned)(block / LARGE_QUANTUM);                    /* 129..   */
}

static const char *zone_of(size_t block) {
  if (block <= TINY_LIMIT)  return "tiny";
  if (block <= SMALL_LIMIT) return "small";
  return "large";
}

static uintptr_t hptr(void *p) {
  uintptr_t x = (uintptr_t)p;
  x ^= x >> 33; x *= 0xff51afd7ed558ccdULL; x ^= x >> 33;
  return (uintptr_t)(x & (HASH_SIZE - 1));
}

static Rec *lookup(void *p) {
  uintptr_t i;
  size_t k;
  if (!p) return NULL;
  if (!ht_ready) { memset(ht, 0, sizeof(ht)); ht_ready = 1; }
  i = hptr(p);
  for (k = 0; k < HASH_SIZE; k++) {
    HEnt *e = &ht[(i + k) & (HASH_SIZE - 1)];
    if (!e->ptr) return NULL;
    if (e->ptr == p) return &recs[e->idx];
  }
  return NULL;
}

static void ht_put(void *p, int idx) {
  uintptr_t i;
  size_t k;
  if (!ht_ready) { memset(ht, 0, sizeof(ht)); ht_ready = 1; }
  i = hptr(p);
  for (k = 0; k < HASH_SIZE; k++) {
    HEnt *e = &ht[(i + k) & (HASH_SIZE - 1)];
    if (!e->ptr || e->ptr == p) { e->ptr = p; e->idx = idx; return; }
  }
  fprintf(stderr, "NB_SIM hash full\n");
  abort();
}

static void arena_ensure(unsigned cid, size_t need) {
  Arena *a;
  void *p;
  size_t cap;
  if (cid >= MAX_CLASSES) { fprintf(stderr, "NB_SIM bad class %u\n", cid); abort(); }
  a = &arenas[cid];
  if (!a->base) {
    cap = (cid == 1u) ? (64UL * 1024 * 1024) : ARENA_CAP;
    if (need > cap) cap = need + 4096;
    p = mmap(NULL, cap, PROT_READ | PROT_WRITE,
             MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (p == MAP_FAILED) { perror("mmap"); abort(); }
    a->base = (unsigned char *)p;
    a->cap = cap;
    a->bump = 0;
  }
  if (a->bump + need > a->cap) {
    fprintf(stderr, "NB_SIM arena full cid=%u bump=%zu need=%zu cap=%zu\n",
            cid, a->bump, need, a->cap);
    abort();
  }
}

static void fstack_push(unsigned cid, size_t off, size_t size) {
  FreeStack *fs = &frees[cid];
  if (fs->n == fs->cap) {
    size_t nc = fs->cap ? fs->cap * 2 : 64;
    size_t *no = (size_t *)realloc(fs->offs, nc * sizeof(size_t));
    size_t *ns;
    if (!no) { perror("realloc"); abort(); }
    fs->offs = no;
    ns = (size_t *)realloc(fs->sizes, nc * sizeof(size_t));
    if (!ns) { perror("realloc"); abort(); }
    fs->sizes = ns;
    fs->cap = nc;
  }
  fs->offs[fs->n] = off;
  fs->sizes[fs->n] = size;
  fs->n++;
}

/* Pop an exact-size block (mixed small model) or the LIFO top (per-class model). */
static int fstack_pop(unsigned cid, size_t block, size_t *off) {
  FreeStack *fs = &frees[cid];
  if (opt_mixed && cid == 1u) {
    size_t k = fs->n;
    while (k > 0 && fs->sizes[k - 1] != block) k--;
    if (k == 0) return 0;
    *off = fs->offs[k - 1];
    fs->offs[k - 1] = fs->offs[fs->n - 1];
    fs->sizes[k - 1] = fs->sizes[fs->n - 1];
    fs->n--;
    return 1;
  }
  if (fs->n == 0) return 0;
  *off = fs->offs[--fs->n];
  return 1;
}

static int alloc_rec(void) {
  if (nrecs == caprecs) {
    size_t nc = caprecs ? caprecs * 2 : 8192;
    Rec *nr = (Rec *)realloc(recs, nc * sizeof(Rec));
    if (!nr) { perror("realloc"); abort(); }
    recs = nr;
    caprecs = nc;
  }
  return (int)(nrecs++);
}

static void log_alloc(const char *op, Rec *r) {
  Arena *a;
  if (!opt_log) return;
  if (!(opt_all || r->req >= (size_t)opt_log_min)) return;
  a = &arenas[r->cid];
  fprintf(stderr, "NBALLOC seq=%d op=%s ptr=%p arena=%p off=%zu req=%zu block=%zu zone=%s cid=%u",
          r->seq, op, r->ptr, (void *)a->base,
          (size_t)((unsigned char *)r->ptr - a->base),
          r->req, r->block, zone_of(r->block), r->cid);
  if (opt_bt) {
    void *bt[16];
    int nbt = backtrace(bt, 16);
    int i;
    fprintf(stderr, " bt=");
    for (i = 1; i < nbt && i < 10; i++) fprintf(stderr, "%p,", bt[i]);
  }
  fprintf(stderr, "\n");
}

void *nb_malloc(size_t n) {
  size_t block, off;
  unsigned cid;
  FreeStack *fs;
  Arena *a;
  void *ptr;
  int idx;
  Rec *r;

  init_env();
  block = block_for(n);
  cid = class_for_block(block);
  fs = &frees[cid];
  if (fstack_pop(cid, block, &off)) {
    ptr = arenas[cid].base + off;
  } else {
    arena_ensure(cid, block);
    a = &arenas[cid];
    off = a->bump;
    ptr = a->base + off;
    a->bump += block;
  }
  idx = alloc_rec();
  r = &recs[idx];
  r->ptr = ptr;
  r->block = block;
  r->req = n;
  r->seq = ++seq_counter;
  r->alive = 1;
  r->cid = cid;
  ht_put(ptr, idx);
  log_alloc("M", r);
  return ptr;
}

void nb_free(void *p) {
  Rec *r;
  size_t off;
  if (!p) return;
  r = lookup(p);
  if (!r || !r->alive) {
    fprintf(stderr, "NB_SIM bad free ptr=%p\n", p);
    return;
  }
  r->alive = 0;
  off = (size_t)((unsigned char *)p - arenas[r->cid].base);
  fstack_push(r->cid, off, r->block);
  log_alloc("F", r);
}

void *nb_realloc(void *p, size_t n) {
  Rec *r;
  size_t newblock;
  void *np;
  size_t cpy;
  if (!p) return nb_malloc(n);
  if (n == 0) { nb_free(p); return NULL; }
  r = lookup(p);
  if (!r || !r->alive) {
    fprintf(stderr, "NB_SIM bad realloc ptr=%p\n", p);
    return nb_malloc(n);
  }
  newblock = block_for(n);
  if (newblock == r->block) {
    r->req = n;
    r->seq = ++seq_counter;
    log_alloc("R", r);
    return p;
  }
  cpy = r->req < n ? r->req : n;
  np = nb_malloc(n);
  memcpy(np, p, cpy);
  nb_free(p);
  return np;
}

size_t nb_size(void *p) {
  Rec *r = lookup(p);
  if (!r) return 0;
  return r->req;
}

static void dump_bytes(const unsigned char *p, size_t n) {
  size_t i;
  for (i = 0; i < n; i++) fprintf(stderr, "%02x", p[i]);
}

static void rec_line(const char *prefix, Rec *r, void *ref) {
  long delta = (long)((unsigned char *)r->ptr - (unsigned char *)ref);
  fprintf(stderr, "%s seq=%d alive=%d ptr=%p req=%zu block=%zu zone=%s cid=%u delta=%ld",
          prefix, r->seq, r->alive, r->ptr, r->req, r->block,
          zone_of(r->block), r->cid, delta);
  if (r->alive && r->req > 0) {
    size_t nb = r->req < 24 ? r->req : 24;
    fprintf(stderr, " head=");
    dump_bytes((const unsigned char *)r->ptr, nb);
  }
  fprintf(stderr, "\n");
}

void nb_report_neighbors(const char *tag, void *ptr, size_t nspace, size_t used) {
  Rec *r;
  size_t block;
  void *next;
  Rec *nr;
  size_t i;
  int nlive = 0;

  init_env();
  if (!opt_report) return;
  r = lookup(ptr);
  if (!r) { fprintf(stderr, "NBREPORT tag=%s ptr=%p unknown\n", tag, ptr); return; }
  block = r->block;
  next = (void *)((unsigned char *)ptr + block);
  fprintf(stderr, "NBREPORT tag=%s ptr=%p req=%zu block=%zu zone=%s cid=%u out_n=%zu nSpace=%zu block_end=%p\n",
          tag, ptr, r->req, block, zone_of(block), r->cid, used, nspace, next);
  nr = lookup(next);
  if (nr) {
    rec_line("NBREPORT next", nr, ptr);
  } else {
    Arena *a = &arenas[r->cid];
    if ((unsigned char *)next >= a->base && (unsigned char *)next < a->base + a->bump) {
      fprintf(stderr, "NBREPORT next ptr=%p: no allocation starts there (freed or never used block in the same class arena)\n", next);
    } else {
      fprintf(stderr, "NBREPORT next ptr=%p: fresh arena memory (beyond bump)\n", next);
    }
  }
  for (i = 0; i < nrecs; i++) {
    if (recs[i].alive && recs[i].block == block) nlive++;
  }
  fprintf(stderr, "NBREPORT live_same_class block=%zu count=%d\n", block, nlive);
  for (i = 0; i < nrecs; i++) {
    if (recs[i].alive && recs[i].block == block) rec_line("  live", &recs[i], ptr);
  }
  if (opt_mixed && r->cid == 1u) {
    long best = -1;
    int besti = -1;
    for (i = 0; i < nrecs; i++) {
      long d;
      if (!recs[i].alive || &recs[i] == r) continue;
      d = (long)((unsigned char *)recs[i].ptr - (unsigned char *)ptr);
      if (d > 0 && (best < 0 || d < best)) { best = d; besti = (int)i; }
    }
    fprintf(stderr, "NBREPORT mixed_region_cid=1: nearest live block after out:");
    if (besti >= 0) { fprintf(stderr, "\n"); rec_line("  next_any", &recs[besti], ptr); }
    else fprintf(stderr, " none (fresh bump space after out)\n");
  }
}

void nb_report_overflow(void *ptr, size_t out_n, size_t nspace,
                        const unsigned char *src, size_t len, long long rowid) {
  Rec *r;
  long over;
  size_t nb;
  init_env();
  r = lookup(ptr);
  if (!r) { fprintf(stderr, "NBOVERFLOW ptr=%p unknown\n", ptr); return; }
  over = (long)(out_n + len) - (long)r->block;
  nb = len < 32 ? len : 32;
  fprintf(stderr, "NBOVERFLOW rowid=%lld out.p=%p out.n=%zu nSpace=%zu block=%zu zone=%s cid=%u write_len=%zu write_end_off=%zu beyond_block=%ld src_head=",
          rowid, ptr, out_n, nspace, r->block, zone_of(r->block), r->cid,
          len, out_n + len, over);
  dump_bytes(src, nb);
  fprintf(stderr, "\n");
  nb_report_neighbors("overflow", ptr, nspace, out_n);
}
