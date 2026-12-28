/*
 * xz_sim.c - XZone (iOS 27.3 libsystem_malloc) lab model + tracing.
 * See xz_sim.h. Lab only (Linux x86_64, single thread).
 *
 * Copied from agents/fts5-filter/xz_sim.c (wave 23, same model) for the
 * bug49-xzone lab (wave 27). Additions: Rec.tag + nb_tag(), nb_rec_seq(),
 * and nb_report_write() which reports an overflowing write (dst inside an
 * allocation) with its owner record, the whole live set of the same chunk
 * and the state of the following blocks.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <execinfo.h>
#include "xz_sim.h"

#define XZM_TINY_CHUNK   16384UL
#define XZM_SMALL_CHUNK  65536UL
#define XZM_SLICE        16384UL
#define MAX_BINS         56
#define MAX_CHUNKS       128
#define MAX_RECS         400000
#define HT_SIZE          (1u << 20)
#define FREELINK_MAGIC   0x5a5a5a5a5a5a5a5aULL
#define FREECOOKIE_BASE  0x1234abcd9876fedcULL

static const size_t bin_table[] = {
  16, 32, 48, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384, 448, 512,
  640, 768, 896, 1024, 1280, 1536, 1792, 2048, 2560, 3072, 3584, 4096,
  5120, 6144, 7168, 8192, 10240, 12288, 14336, 16384, 20480, 24576, 28672,
  32768
};
#define NBIN_TABLE (sizeof(bin_table) / sizeof(bin_table[0]))

typedef struct {
  int used;
  int kind;           /* 0=tiny, 1=small, 2=large */
  size_t block;
  /* chunk list (tiny/small) */
  int chunks[MAX_CHUNKS];
  int nchunks;
  /* large bump */
  unsigned char *large_base;
  size_t large_cap, large_bump;
  int large_freelist[1024];
  int nlarge_free;
} Bin;

typedef struct {
  int id;
  int bin;
  int kind;
  size_t block;
  size_t size;        /* chunk size (tiny/small) */
  size_t cap;         /* blocks per chunk */
  unsigned char *base;
  /* tiny */
  size_t fresh_next;
  int *fl;
  int nfl, capfl;
  /* small */
  uint32_t free_mask;
} Chunk;

typedef struct {
  void *ptr;
  size_t req;
  size_t block;
  int bin;
  int chunk;          /* chunk id, -1 for large */
  int bidx;           /* block index in chunk */
  int seq;
  int alive;
  void *bt[8];
  int nbt;
  char tag[24];
} Rec;

typedef struct { void *ptr; int idx; } HEnt;

static Bin bins[MAX_BINS];
static Chunk chunks[MAX_CHUNKS];
static int nchunks = 0;
static Rec *recs = NULL;
static size_t nrecs = 0;
static HEnt ht[HT_SIZE];
static int ht_ready = 0;
static int seq_counter = 0;

static int env_done = 0;
static int opt_log = 0, opt_trace = 0, opt_all = 0, opt_bt = 0, opt_report = 0;
static long opt_log_min = 1024;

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
}

int nb_trace_enabled(void) { init_env(); return opt_trace || opt_log; }

static int bin_of(size_t n) {
  int i;
  size_t block;
  if (n == 0) n = 1;
  if (n > 32768) {
    block = ((n + XZM_SLICE - 1) / XZM_SLICE) * XZM_SLICE;
  } else {
    block = bin_table[NBIN_TABLE - 1];
    for (i = 0; i < (int)NBIN_TABLE; i++) {
      if (bin_table[i] >= n) { block = bin_table[i]; break; }
    }
  }
  for (i = 0; i < MAX_BINS; i++) {
    if (bins[i].used && bins[i].block == block) return i;
  }
  for (i = 0; i < MAX_BINS; i++) {
    if (!bins[i].used) {
      bins[i].used = 1;
      bins[i].block = block;
      bins[i].kind = (block <= 4096) ? 0 : (block <= 32768 ? 1 : 2);
      bins[i].nchunks = 0;
      bins[i].large_base = NULL;
      bins[i].large_cap = 0;
      bins[i].large_bump = 0;
      bins[i].nlarge_free = 0;
      return i;
    }
  }
  fprintf(stderr, "XZSIM: too many bins\n");
  abort();
}

static const char *kind_name(int kind) {
  return kind == 0 ? "tiny" : (kind == 1 ? "small" : "large");
}

/* ---------------- hash table ---------------- */
static uintptr_t hptr(void *p) {
  uintptr_t x = (uintptr_t)p;
  x ^= x >> 33; x *= 0xff51afd7ed558ccdULL; x ^= x >> 33;
  return (uintptr_t)(x & (HT_SIZE - 1));
}
static Rec *lookup(void *p) {
  uintptr_t i;
  size_t k;
  if (!p) return NULL;
  if (!ht_ready) { memset(ht, 0, sizeof(ht)); ht_ready = 1; }
  i = hptr(p);
  for (k = 0; k < HT_SIZE; k++) {
    HEnt *e = &ht[(i + k) & (HT_SIZE - 1)];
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
  for (k = 0; k < HT_SIZE; k++) {
    HEnt *e = &ht[(i + k) & (HT_SIZE - 1)];
    if (!e->ptr || e->ptr == p) { e->ptr = p; e->idx = idx; return; }
  }
  fprintf(stderr, "XZSIM: hash full\n");
  abort();
}

/* ---------------- chunks ---------------- */
static int new_chunk(int bin, int kind) {
  Bin *b = &bins[bin];
  int id, prev;
  Chunk *c;
  unsigned char *mem;
  if (nchunks >= MAX_CHUNKS) { fprintf(stderr, "XZSIM: too many chunks\n"); abort(); }
  id = nchunks++;
  c = &chunks[id];
  memset(c, 0, sizeof(*c));
  c->id = id;
  c->bin = bin;
  c->kind = kind;
  c->block = b->block;
  c->size = (kind == 0) ? XZM_TINY_CHUNK : XZM_SMALL_CHUNK;
  c->cap = c->size / c->block;
  /* trailing 16 KiB so that an overflow beyond the last block does not
     fault the simulator; report_* says when it leaves the chunk. */
  mem = (unsigned char *)mmap(NULL, c->size + XZM_SLICE, PROT_READ | PROT_WRITE,
                              MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
  if (mem == MAP_FAILED) { perror("mmap"); abort(); }
  /* keep chunk addresses increasing inside a small pool: the mmap returned
     by Linux usually descends; copy to a growing arena would be costly, so
     we just use mmap as is (intra-chunk offsets are what matters). */
  c->base = mem;
  c->fresh_next = 0;
  c->free_mask = (c->cap >= 32) ? 0xffffffffu : ((1u << c->cap) - 1u);
  c->nfl = 0;
  (void)prev;
  b->chunks[b->nchunks++] = id;
  return id;
}

static Chunk *chunk_of_ptr(void *ptr, Rec *r) {
  if (r && r->chunk >= 0) return &chunks[r->chunk];
  return NULL;
}

static int find_chunk_block(void *ptr) {
  int id;
  for (id = 0; id < nchunks; id++) {
    Chunk *c = &chunks[id];
    if ((unsigned char *)ptr >= c->base && (unsigned char *)ptr < c->base + c->size)
      return id;
  }
  return -1;
}

static void fl_push(Chunk *c, int idx) {
  if (c->nfl == c->capfl) {
    int nc = c->capfl ? c->capfl * 2 : 16;
    int *nf = (int *)realloc(c->fl, nc * sizeof(int));
    if (!nf) { perror("realloc"); abort(); }
    c->fl = nf;
    c->capfl = nc;
  }
  c->fl[c->nfl++] = idx;
}

/* ---------------- records ---------------- */
static int alloc_rec(void) {
  static size_t caprecs = 0;
  if (nrecs >= MAX_RECS) { fprintf(stderr, "XZSIM: too many records\n"); abort(); }
  if (nrecs == caprecs) {
    size_t nc = caprecs ? caprecs * 2 : 8192;
    Rec *nr;
    if (nc > MAX_RECS) nc = MAX_RECS;
    nr = (Rec *)realloc(recs, nc * sizeof(Rec));
    if (!nr) { perror("realloc"); abort(); }
    recs = nr;
    caprecs = nc;
  }
  return (int)(nrecs++);
}

static void log_alloc(const char *op, Rec *r) {
  Chunk *c = (r->chunk >= 0) ? &chunks[r->chunk] : NULL;
  if (!opt_log) return;
  if (!(opt_all || r->req >= (size_t)opt_log_min)) return;
  fprintf(stderr, "XZALLOC seq=%d op=%s ptr=%p binblk=%zu zone=%s chunk=%d bidx=%d req=%zu block=%zu alive=%d",
          r->seq, op, r->ptr, r->block,
          kind_name(r->chunk >= 0 ? c->kind : bins[r->bin].kind),
          r->chunk, r->bidx, r->req, r->block, r->alive);
  if (opt_bt && r->nbt) {
    int i;
    fprintf(stderr, " bt=");
    for (i = 0; i < r->nbt; i++) fprintf(stderr, "%p,", r->bt[i]);
  }
  fprintf(stderr, "\n");
}

/* ---------------- allocator ---------------- */
static void *xz_alloc_block(int bin) {
  Bin *b = &bins[bin];
  size_t block = b->block;
  int kind = b->kind;
  int k;

  if (kind == 2) {
    /* large: slab of 4 MiB per bin, simple bump; exact block reuse LIFO */
    if (b->nlarge_free > 0) {
      int idx = b->large_freelist[--b->nlarge_free];
      return b->large_base + (size_t)idx * block;
    }
    if (!b->large_base) {
      size_t cap = 4UL * 1024 * 1024;
      if (block > cap) cap = block * 4;
      b->large_base = (unsigned char *)mmap(NULL, cap, PROT_READ | PROT_WRITE,
                                            MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
      if (b->large_base == MAP_FAILED) { perror("mmap"); abort(); }
      b->large_cap = cap;
      b->large_bump = 0;
    }
    if (b->large_bump + block > b->large_cap) {
      fprintf(stderr, "XZSIM: large slab full\n"); abort();
    }
    {
      void *p = b->large_base + b->large_bump;
      b->large_bump += block;
      return p;
    }
  }

  /* tiny / small: scan chunks in creation order */
  for (k = 0; k < b->nchunks; k++) {
    Chunk *c = &chunks[b->chunks[k]];
    if (kind == 0) {
      int idx;
      unsigned char *p;
      if (c->nfl > 0) {
        uint64_t cookie, link;
        idx = c->fl[--c->nfl];
        p = c->base + (size_t)idx * block;
        memcpy(&cookie, p, 8);
        memcpy(&link, p + 8, 8);
        if (cookie != (FREECOOKIE_BASE ^ (uint64_t)(uintptr_t)p) || link != FREELINK_MAGIC) {
          fprintf(stderr, "XZSIM ABORT: corrupt tiny freelist (cookie/linkage) ptr=%p block=%zu chunk=%d idx=%d cookie=%016llx link=%016llx\n",
                  (void *)p, block, c->id, idx,
                  (unsigned long long)cookie, (unsigned long long)link);
          abort();
        }
        memset(p, 0, 16);
        return p;
      }
      if (c->fresh_next < c->cap) {
        idx = (int)c->fresh_next++;
        p = c->base + (size_t)idx * block;
        memset(p, 0, 16);
        return p;
      }
    } else {
      if (c->free_mask) {
        int idx = __builtin_ctz(c->free_mask);
        c->free_mask &= ~(1u << idx);
        return c->base + (size_t)idx * block;
      }
    }
  }
  /* no space: new chunk */
  {
    int cid = new_chunk(bin, kind);
    Chunk *c = &chunks[cid];
    if (kind == 0) {
      c->fresh_next = 1;
      memset(c->base, 0, 16);
      return c->base;
    } else {
      c->free_mask &= ~1u;
      return c->base;
    }
  }
}

void *nb_malloc(size_t n) {
  int bin, idx, cid, bidx;
  size_t block;
  void *ptr;
  Rec *r;
  init_env();
  bin = bin_of(n);
  block = bins[bin].block;
  ptr = xz_alloc_block(bin);
  cid = find_chunk_block(ptr);
  bidx = (cid >= 0) ? (int)(((unsigned char *)ptr - chunks[cid].base) / block) : -1;
  idx = alloc_rec();
  r = &recs[idx];
  memset(r, 0, sizeof(*r));
  r->ptr = ptr;
  r->req = n;
  r->block = block;
  r->bin = bin;
  r->chunk = cid;
  r->bidx = bidx;
  r->seq = ++seq_counter;
  r->alive = 1;
  if (opt_bt) {
    void *bt[12];
    int nbt = backtrace(bt, 12), i;
    for (i = 1; i < nbt && i <= 8; i++) r->bt[r->nbt++] = bt[i];
  }
  ht_put(ptr, idx);
  log_alloc("M", r);
  return ptr;
}

void nb_free(void *p) {
  Rec *r;
  Chunk *c;
  size_t idx, fs;
  if (!p) return;
  r = lookup(p);
  if (!r || !r->alive) {
    fprintf(stderr, "XZSIM: bad free ptr=%p\n", p);
    return;
  }
  r->alive = 0;
  r->seq = ++seq_counter;
  c = (r->chunk >= 0) ? &chunks[r->chunk] : NULL;
  if (c && c->kind == 0) {
    unsigned char *bp = (unsigned char *)p;
    uint64_t cookie = FREECOOKIE_BASE ^ (uint64_t)(uintptr_t)p;
    uint64_t link = FREELINK_MAGIC;
    idx = (size_t)((bp - c->base) / c->block);
    if (c->block <= 1024) memset(bp, 0, c->block);
    memcpy(bp, &cookie, 8);
    memcpy(bp + 8, &link, 8);
    fl_push(c, (int)idx);
  } else if (c && c->kind == 1) {
    idx = (size_t)(((unsigned char *)p - c->base) / c->block);
    c->free_mask |= (1u << idx);
  } else if (r->chunk < 0) {
    Bin *b = &bins[r->bin];
    fs = (size_t)(((unsigned char *)p - b->large_base) / r->block);
    if (b->nlarge_free < 1024) b->large_freelist[b->nlarge_free++] = (int)fs;
  }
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
    fprintf(stderr, "XZSIM: bad realloc ptr=%p\n", p);
    return nb_malloc(n);
  }
  {
    int nb = bin_of(n);
    newblock = bins[nb].block;
  }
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

/* ---------------- reports ---------------- */
static void dump_bytes(const unsigned char *p, size_t n) {
  size_t i;
  for (i = 0; i < n; i++) fprintf(stderr, "%02x", p[i]);
}

static void rec_line(const char *prefix, Rec *r, void *ref) {
  long delta = (long)((unsigned char *)r->ptr - (unsigned char *)ref);
  Chunk *c = (r->chunk >= 0) ? &chunks[r->chunk] : NULL;
  fprintf(stderr, "%s seq=%d alive=%d ptr=%p req=%zu block=%zu zone=%s chunk=%d bidx=%d delta=%ld tag=%s",
          prefix, r->seq, r->alive, r->ptr, r->req, r->block,
          kind_name(c ? c->kind : bins[r->bin].kind), r->chunk, r->bidx, delta,
          r->tag[0] ? r->tag : "-");
  if (r->alive && r->req > 0) {
    size_t nb = r->req < 32 ? r->req : 32;
    fprintf(stderr, " head=");
    dump_bytes((const unsigned char *)r->ptr, nb);
  }
  fprintf(stderr, "\n");
}

void nb_report_neighbors(const char *tag, void *ptr, size_t nspace, size_t used) {
  Rec *r, *nr;
  size_t block;
  void *next;
  size_t i;
  int nlive = 0;
  init_env();
  if (!opt_report) return;
  r = lookup(ptr);
  if (!r) { fprintf(stderr, "XZREPORT tag=%s ptr=%p unknown\n", tag, ptr); return; }
  block = r->block;
  next = (void *)((unsigned char *)ptr + block);
  fprintf(stderr, "XZREPORT tag=%s ptr=%p req=%zu block=%zu zone=%s chunk=%d bidx=%d out_n=%zu nSpace=%zu block_end=%p\n",
          tag, ptr, r->req, block, kind_name(r->chunk >= 0 ? chunks[r->chunk].kind : bins[r->bin].kind),
          r->chunk, r->bidx, used, nspace, next);
  nr = lookup(next);
  if (nr) {
    rec_line("XZREPORT next", nr, ptr);
  } else if (r->chunk >= 0) {
    Chunk *c = &chunks[r->chunk];
    if ((unsigned char *)next < c->base + c->size) {
      size_t nidx = (size_t)((unsigned char *)next - c->base) / block;
      if (c->kind == 0) {
        int freed = 0, j;
        for (j = 0; j < c->nfl; j++) if (c->fl[j] == (int)nidx) freed = 1;
        fprintf(stderr, "XZREPORT next=%p chunk=%d bidx=%zu state=%s (tiny, no allocation starts here)\n",
                next, c->id, nidx, freed ? "free(tiny freelist)" :
                (nidx >= c->fresh_next ? "fresh (never used)" : "used-but-freed/unknown"));
      } else {
        int freeb = (c->free_mask >> nidx) & 1;
        fprintf(stderr, "XZREPORT next=%p chunk=%d bidx=%zu state=%s (small, no allocation starts here)\n",
                next, c->id, nidx, freeb ? "free (bitmap)" : "used/unknown");
      }
    } else {
      fprintf(stderr, "XZREPORT next=%p beyond chunk (chunk=%d size=%zu)\n", next, r->chunk, c->size);
    }
  } else {
    fprintf(stderr, "XZREPORT next=%p (large, same bin=%d)\n", next, r->bin);
  }
  for (i = 0; i < nrecs; i++) {
    if (recs[i].alive && recs[i].block == block && recs[i].bin == r->bin) nlive++;
  }
  fprintf(stderr, "XZREPORT live_same_bin block=%zu count=%d\n", block, nlive);
  for (i = 0; i < nrecs; i++) {
    if (recs[i].alive && recs[i].block == block && recs[i].bin == r->bin) rec_line("  live", &recs[i], ptr);
  }
}

void nb_report_overflow(void *ptr, size_t out_n, size_t nspace,
                        const unsigned char *src, size_t len, long long rowid) {
  Rec *r;
  long over;
  size_t nb;
  init_env();
  r = lookup(ptr);
  if (!r) { fprintf(stderr, "XZOVERFLOW ptr=%p unknown\n", ptr); return; }
  over = (long)(out_n + len) - (long)r->block;
  nb = len < 32 ? len : 32;
  fprintf(stderr, "XZOVERFLOW rowid=%lld out.p=%p out.n=%zu nSpace=%zu block=%zu zone=%s chunk=%d bidx=%d len=%zu write_end=%zu beyond_block=%ld src_head=",
          rowid, ptr, out_n, nspace, r->block,
          kind_name(r->chunk >= 0 ? chunks[r->chunk].kind : bins[r->bin].kind),
          r->chunk, r->bidx, len, out_n + len, over);
  dump_bytes(src, nb);
  fprintf(stderr, "\n");
  nb_report_neighbors("overflow", ptr, nspace, out_n);
}

/* Print the bytes actually written past out+nSpace after a merge finishes,
 * and what object sits at out+block. */
void nb_report_after_merge(void *ptr, size_t out_n, size_t nspace, int merge_no) {
  Rec *r, *nr;
  size_t block, nhex;
  unsigned char *next;
  init_env();
  if (!opt_report) return;
  if (!ptr || out_n <= nspace || out_n > 8 * 1024 * 1024) return;
  r = lookup(ptr);
  if (!r) return;
  block = r->block;
  next = (unsigned char *)ptr + block;
  nhex = out_n - nspace;
  if (nhex > 96) nhex = 96;
  fprintf(stderr, "XZAFTER merge=%d out.p=%p out.n=%zu nSpace=%zu block=%zu over=%zu zone=%s chunk=%d bidx=%d overflow_bytes(%zu)=",
          merge_no, ptr, out_n, nspace, block, out_n - nspace,
          kind_name(r->chunk >= 0 ? chunks[r->chunk].kind : bins[r->bin].kind),
          r->chunk, r->bidx, out_n - nspace);
  dump_bytes((unsigned char *)ptr + nspace, nhex);
  fprintf(stderr, "\n");
  nr = lookup(next);
  if (nr) {
    size_t nh = nr->req < 64 ? nr->req : 64;
    fprintf(stderr, "XZAFTER next_object seq=%d alive=%d ptr=%p req=%zu block=%zu chunk=%d bidx=%d bytes_now=",
            nr->seq, nr->alive, nr->ptr, nr->req, nr->block, nr->chunk, nr->bidx);
    dump_bytes(next, nh);
    fprintf(stderr, "\n");
  } else {
    fprintf(stderr, "XZAFTER next_block=%p has no live allocation record; bytes_now=", (void *)next);
    dump_bytes(next, 32);
    fprintf(stderr, "\n");
  }
}

/* ---------------- bug49-xzone additions ---------------- */

void nb_tag(void *p, const char *tag) {
  Rec *r;
  if (!p || !ht_ready) return;
  r = lookup(p);
  if (!r) return;
  strncpy(r->tag, tag ? tag : "", sizeof(r->tag) - 1);
  r->tag[sizeof(r->tag) - 1] = 0;
}

long nb_rec_seq(void *p) {
  Rec *r;
  if (!p || !ht_ready) return -1;
  r = lookup(p);
  return r ? r->seq : -1;
}

/* Report a write [dst, dst+len) that lies (partly) inside an allocation
 * block.  Prints the owner record, the offset / end relative to the request
 * and to the block, the source head, every live allocation of the same
 * chunk (sorted by block index, delta relative to the owner) and the state
 * of the next 8 blocks of the chunk. */
void nb_report_write(const char *tag, void *dst, size_t len, const void *src) {
  Rec *owner = NULL;
  Rec *lv[512];
  int i, j, k, nlive = 0;
  Chunk *c;
  size_t off, end;
  unsigned char *bp;
  init_env();
  if (!opt_report) return;
  bp = (unsigned char *)dst;
  for (i = 0; i < (int)nrecs; i++) {
    Rec *r = &recs[i];
    if (!r->ptr) continue;
    if (bp >= (unsigned char *)r->ptr && bp < (unsigned char *)r->ptr + r->block) {
      if (!owner || (r->alive && !owner->alive) ||
          (r->alive == owner->alive && r->block < owner->block)) owner = r;
    }
  }
  if (!owner) {
    fprintf(stderr, "NBWRITE tag=%s dst=%p len=%zu src=%p owner=NONE\n",
            tag, dst, len, src);
    return;
  }
  c = owner->chunk >= 0 ? &chunks[owner->chunk] : NULL;
  off = (size_t)(bp - (unsigned char *)owner->ptr);
  end = off + len;
  fprintf(stderr, "NBWRITE tag=%s dst=%p len=%zu src=%p owner_seq=%d owner_tag=%s owner_alive=%d owner_ptr=%p req=%zu block=%zu zone=%s chunk=%d bidx=%d off=%zu end=%zu end_minus_req=%ld beyond_block=%ld src_head=",
          tag, dst, len, src, owner->seq, owner->tag[0] ? owner->tag : "-",
          owner->alive, owner->ptr, owner->req, owner->block,
          kind_name(c ? c->kind : bins[owner->bin].kind),
          owner->chunk, owner->bidx, off, end,
          (long)(end - owner->req), (long)(end - owner->block));
  dump_bytes((const unsigned char *)src, len < 32 ? len : 32);
  fprintf(stderr, "\n");
  if (!c) return;
  for (i = 0; i < (int)nrecs && nlive < 512; i++) {
    if (recs[i].alive && recs[i].chunk == owner->chunk) lv[nlive++] = &recs[i];
  }
  for (i = 1; i < nlive; i++) {
    Rec *key = lv[i];
    j = i - 1;
    while (j >= 0 && lv[j]->bidx > key->bidx) { lv[j + 1] = lv[j]; j--; }
    lv[j + 1] = key;
  }
  fprintf(stderr, "NBWRITE chunk_live chunk=%d cap=%zu size=%zu kind=%s count=%d:",
          c->id, c->cap, c->size, kind_name(c->kind), nlive);
  for (i = 0; i < nlive; i++) {
    Rec *r = lv[i];
    long d = (long)((unsigned char *)r->ptr - (unsigned char *)owner->ptr);
    fprintf(stderr, " [bidx=%d seq=%d tag=%s req=%zu delta=%ld]",
            r->bidx, r->seq, r->tag[0] ? r->tag : "-", r->req, d);
  }
  fprintf(stderr, "\n");
  {
    int b0 = owner->bidx, b1 = b0 + 8;
    if (b1 > (int)c->cap) b1 = (int)c->cap;
    fprintf(stderr, "NBWRITE after_blocks owner_bidx=%d:", b0);
    for (k = b0 + 1; k < b1; k++) {
      Rec *fr = NULL;
      for (i = 0; i < nlive; i++) if (lv[i]->bidx == k) { fr = lv[i]; break; }
      if (fr) {
        fprintf(stderr, " [%d=live seq=%d tag=%s req=%zu]",
                k, fr->seq, fr->tag[0] ? fr->tag : "-", fr->req);
      } else if (c->kind == 0) {
        int freed = 0;
        for (j = 0; j < c->nfl; j++) if (c->fl[j] == k) freed = 1;
        fprintf(stderr, " [%d=%s]", k, freed ? "free" : (k >= (int)c->fresh_next ? "fresh" : "stale?"));
      } else {
        int freeb = (c->free_mask >> k) & 1;
        fprintf(stderr, " [%d=%s]", k, freeb ? "free" : "used?");
      }
    }
    fprintf(stderr, "\n");
  }
  /* all live records of the same bin (any chunk), sorted by chunk/bidx */
  {
    int nbin = 0, shown = 0;
    Rec *bv[128];
    for (i = 0; i < (int)nrecs && nbin < 128; i++) {
      if (recs[i].alive && recs[i].bin == owner->bin) bv[nbin++] = &recs[i];
    }
    for (i = 1; i < nbin; i++) {
      Rec *key = bv[i];
      j = i - 1;
      while (j >= 0 && (bv[j]->chunk > key->chunk ||
             (bv[j]->chunk == key->chunk && bv[j]->bidx > key->bidx))) {
        bv[j + 1] = bv[j]; j--;
      }
      bv[j + 1] = key;
    }
    fprintf(stderr, "NBWRITE bin_live block=%zu bin=%d count=%d:", owner->block, owner->bin, nbin);
    for (i = 0; i < nbin && shown < 96; i++, shown++) {
      Rec *r = bv[i];
      long d = (long)((unsigned char *)r->ptr - (unsigned char *)owner->ptr);
      fprintf(stderr, " [chunk=%d bidx=%d seq=%d tag=%s req=%zu delta=%ld]",
              r->chunk, r->bidx, r->seq, r->tag[0] ? r->tag : "-", r->req, d);
    }
    fprintf(stderr, "\n");
  }
}
