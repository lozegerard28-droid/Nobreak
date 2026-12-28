/* memtest.c - lab harness (SQLite 3.54.0 vanilla, Linux x86_64, internals visible)
 *
 * Mission (agent memxdel-lab, wave 29): what does a corrupted `Mem` of a Vdbe's
 * `aColName` array give beyond `xDel(Mem.z)`?
 *   (a) read      : flags=MEM_Str|MEM_Term, z=chosen address -> sqlite3_column_name()
 *   (b) xdel      : flags=MEM_Dyn, z=arg, xDel=probe -> fn(arg) at finalize only
 *   (c) zmalloc   : flags=MEM_Null, szMalloc=64, zMalloc=chosen -> free(zMalloc)
 *                   at finalize; next same-size allocation reuses it (C and SQL)
 *   (c2) fakedb   : same with db = zeroed 2 KiB buffer (fake sqlite3 struct)
 *   (c3) pnbytes  : fake db with pnBytesFreed -> *pnBytesFreed += size (add primitive)
 *   (d) agg       : flags=MEM_Agg, u.pDef=fake FuncDef -> xFinalize(&ctx) shape
 *
 * Compiled with -DNDEBUG (release-like, assertions off as in Apple's build) and
 * Apple-like SQLite options (see build.sh). No device, lab only.
 *
 * Usage: memtest <layout|read|xdel|zmalloc|zmalloc_sql|zmalloc_fakedb|pnbytes|agg>
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stddef.h>
#include <stdint.h>

#include "sqlite3.c"

static const char g_secret[] = "SECRET-0123456789-ABCDEF";
static const char g_arg[] = "ARG-0x1122334455667788";

static int g_calls = 0;
static void *g_arg_seen = NULL;
static void *g_ctx_seen = NULL;
static void *g_ctx_pmem = NULL;
static void *g_ctx_pfunc = NULL;

static void probe_xdel(void *p){
  g_calls++;
  g_arg_seen = p;
}
static void probe_fin(sqlite3_context *ctx){
  g_calls++;
  g_ctx_seen = (void *)ctx;
  g_ctx_pmem = (void *)ctx->pMem;
  g_ctx_pfunc = (void *)ctx->pFunc;
}

static Vdbe *prep(sqlite3 *db, const char *sql, sqlite3_stmt **out){
  int rc = sqlite3_prepare_v2(db, sql, -1, out, 0);
  if( rc!=SQLITE_OK ){
    fprintf(stderr, "prepare rc=%d %s\n", rc, sqlite3_errmsg(db));
    exit(2);
  }
  return (Vdbe *)(void *)(*out);
}

/* zero a Mem (vanilla 3.54.0: 56 bytes) and give it a valid db */
static void fake_mem(Mem *m, sqlite3 *db){
  memset((void *)m, 0, sizeof(Mem));
  m->db = db;
}

/* zero every aColName Mem (flags MEM_Undefined, szMalloc 0) with dbval */
static void wipe_all_colnames(Vdbe *p, sqlite3 *dbval){
  int i, n = p->nResAlloc * COLNAME_N;
  for(i=0; i<n; i++) fake_mem(&p->aColName[i], dbval);
}

static sqlite3 *open_db(void){
  sqlite3 *db = 0;
  if( sqlite3_open(":memory:", &db)!=SQLITE_OK ){
    fprintf(stderr, "open failed\n");
    exit(2);
  }
  return db;
}

/* ---------------------------------------------------------------- layout */
static int mode_layout(void){
  sqlite3 *db = open_db();
  sqlite3_stmt *st = 0;
  Vdbe *p = prep(db, "SELECT 1, 2", &st);
  int i;
  printf("sizeof(Mem)=%zu\n", sizeof(Mem));
  printf("off z=%zu n=%zu flags=%zu enc=%zu eSubtype=%zu db=%zu szMalloc=%zu uTemp=%zu zMalloc=%zu xDel=%zu\n",
         offsetof(Mem, z), offsetof(Mem, n), offsetof(Mem, flags), offsetof(Mem, enc),
         offsetof(Mem, eSubtype), offsetof(Mem, db), offsetof(Mem, szMalloc),
         offsetof(Mem, uTemp), offsetof(Mem, zMalloc), offsetof(Mem, xDel));
  printf("MEM_Null=0x%x MEM_Str=0x%x MEM_Term=0x%x MEM_Dyn=0x%x MEM_Agg=0x%x\n",
         MEM_Null, MEM_Str, MEM_Term, MEM_Dyn, MEM_Agg);
  printf("COLNAME_N=%d\n", COLNAME_N);
  printf("nResColumn=%d nResAlloc=%d\n", (int)p->nResColumn, (int)p->nResAlloc);
  printf("aColName=%p db0_ok=%d\n", (void *)p->aColName,
         p->aColName && p->aColName[0].db==db);
  for(i=0; i<p->nResAlloc*COLNAME_N; i++){
    Mem *m = &p->aColName[i];
    printf("colname[%d] flags=0x%x n=%d db_ok=%d szMalloc=%d z=%s\n", i,
           (unsigned)m->flags, m->n, m->db==db, m->szMalloc,
           (m->flags & MEM_Str) ? m->z : "(non-str)");
  }
  sqlite3_finalize(st);
  sqlite3_close(db);
  return 0;
}

/* ---------------------------------------------------------------- (a) read */
static int mode_read(void){
  sqlite3 *db = open_db();
  sqlite3_stmt *st = 0;
  Vdbe *p = prep(db, "SELECT 1, 2", &st);
  Mem *m = &p->aColName[0];
  const char *nm;
  int rc;
  fake_mem(m, db);
  m->flags = MEM_Str | MEM_Term;
  m->enc = SQLITE_UTF8;
  m->n = (int)strlen(g_secret);
  m->z = (char *)g_secret;
  nm = sqlite3_column_name(st, 0);
  printf("colname0_ptr=%p secret_ptr=%p eq=%d str=%s\n", (void *)nm,
         (void *)g_secret, nm==g_secret, nm ? nm : "(null)");
  printf("colname1_untouched=%s\n", sqlite3_column_name(st, 1));
  rc = sqlite3_step(st);
  printf("step_rc=%d\n", rc);
  printf("name_after_step_eq=%d\n", sqlite3_column_name(st, 0)==nm);
  /* decltype slot (index 0 + 1*nResAlloc) also C-API visible */
  {
    Mem *d = &p->aColName[1*p->nResAlloc];
    fake_mem(d, db);
    d->flags = MEM_Str | MEM_Term;
    d->enc = SQLITE_UTF8;
    d->n = 5;
    d->z = (char *)"DECLT";
    printf("decltype0=%s\n", sqlite3_column_decltype(st, 0) ? sqlite3_column_decltype(st, 0) : "(null)");
  }
  sqlite3_finalize(st);
  sqlite3_close(db);
  return 0;
}

/* ---------------------------------------------------------------- (b) xDel */
static int mode_xdel(void){
  sqlite3 *db = open_db();
  sqlite3_stmt *st = 0;
  Vdbe *p = prep(db, "SELECT 1, 2", &st);
  Mem *m = &p->aColName[0];
  int rc;
  fake_mem(m, db);
  m->flags = MEM_Dyn;
  m->z = (char *)g_arg;
  m->xDel = probe_xdel;
  m->szMalloc = 0;
  g_calls = 0;
  rc = sqlite3_step(st);
  printf("step_rc=%d calls_after_step=%d\n", rc, g_calls);
  rc = sqlite3_reset(st);
  printf("reset_rc=%d calls_after_reset=%d\n", rc, g_calls);
  sqlite3_finalize(st);
  printf("calls_after_finalize=%d arg_ok=%d\n", g_calls, g_arg_seen==(void *)g_arg);
  sqlite3_close(db);
  return 0;
}

/* ------------------------------------------------------------- (c) zMalloc */
static int mode_zmalloc(void){
  sqlite3 *db = open_db();
  sqlite3_stmt *st = 0;
  Vdbe *p;
  Mem *m;
  void *victim, *probe, *again;
  victim = sqlite3_malloc(64);
  if( !victim ){ fprintf(stderr, "oom\n"); return 2; }
  memset(victim, 'V', 64);
  printf("victim=%p\n", victim);
  p = prep(db, "SELECT 1, 2", &st);
  m = &p->aColName[1];
  fake_mem(m, db);
  m->flags = MEM_Null;      /* not MEM_Agg|MEM_Dyn: xDel path skipped */
  m->szMalloc = 64;
  m->zMalloc = (char *)victim;
  probe = sqlite3_malloc(64);
  printf("alloc_before_finalize_same=%d\n", probe==victim);
  sqlite3_free(probe);
  sqlite3_finalize(st);
  again = sqlite3_malloc(64);
  printf("same_after_finalize=%d\n", again==victim);
  memset(again, 'P', 64);
  printf("victim_byte0=0x%02x\n", ((unsigned char *)victim)[0]);
  sqlite3_free(again);
  sqlite3_close(db);
  return 0;
}

/* zMalloc free on a Mem that is NOT the first of aColName: its own db field is
   never read (the release loop uses aColName[0].db), so db=0 is fine */
static int mode_zmalloc_db0(void){
  sqlite3 *db = open_db();
  sqlite3_stmt *st = 0;
  Vdbe *p;
  Mem *m;
  void *victim, *again;
  victim = sqlite3_malloc(64);
  if( !victim ){ fprintf(stderr, "oom\n"); return 2; }
  memset(victim, 'V', 64);
  printf("victim=%p\n", victim);
  p = prep(db, "SELECT 1, 2", &st);
  m = &p->aColName[1];
  fake_mem(m, NULL);          /* db = 0 */
  m->flags = MEM_Null;
  m->szMalloc = 64;
  m->zMalloc = (char *)victim;
  sqlite3_finalize(st);
  again = sqlite3_malloc(64);
  printf("same_after_finalize=%d\n", again==victim);
  memset(again, 'P', 64);
  printf("victim_byte0=0x%02x\n", ((unsigned char *)victim)[0]);
  sqlite3_free(again);
  sqlite3_close(db);
  return 0;
}

/* zMalloc free then a *SQL* allocation (randomblob) reuses the chunk */
static int mode_zmalloc_sql(void){
  sqlite3 *db = open_db();
  sqlite3_stmt *st = 0;
  Vdbe *p;
  Mem *m;
  void *victim;
  sqlite3_stmt *st2 = 0;
  unsigned char before;
  int rc;
  victim = sqlite3_malloc(64);
  if( !victim ){ fprintf(stderr, "oom\n"); return 2; }
  memset(victim, 'V', 64);
  printf("victim=%p\n", victim);
  p = prep(db, "SELECT 1, 2", &st);
  m = &p->aColName[1];
  fake_mem(m, db);
  m->flags = MEM_Null;
  m->szMalloc = 64;
  m->zMalloc = (char *)victim;
  sqlite3_finalize(st);
  before = ((unsigned char *)victim)[32];
  rc = sqlite3_prepare_v2(db, "SELECT randomblob(62)", -1, &st2, 0);
  printf("prepare2_rc=%d\n", rc);
  rc = sqlite3_step(st2);
  printf("step2_rc=%d victim32_before=0x%02x victim32_after=0x%02x\n", rc,
         before, ((unsigned char *)victim)[32]);
  sqlite3_finalize(st2);
  sqlite3_close(db);
  return 0;
}

/* (c2) zMalloc free with a *fake* db = zeroed buffer (lookaside empty, no accounting) */
static int mode_zmalloc_fakedb(void){
  sqlite3 *db = open_db();
  sqlite3_stmt *st = 0;
  Vdbe *p;
  Mem *m;
  void *victim, *again;
  unsigned char fake[2048];
  memset(fake, 0, sizeof(fake));
  victim = sqlite3_malloc(64);
  if( !victim ){ fprintf(stderr, "oom\n"); return 2; }
  memset(victim, 'V', 64);
  printf("victim=%p fake_db=%p\n", victim, (void *)fake);
  p = prep(db, "SELECT 1, 2", &st);
  /* entry 0's db is the db used by releaseMemArray for every free; all other
     entries are wiped so no lookaside-backed zMalloc is freed through the fakedb */
  wipe_all_colnames(p, (sqlite3 *)fake);
  m = &p->aColName[0];
  m->flags = MEM_Null;
  m->szMalloc = 64;
  m->zMalloc = (char *)victim;
  sqlite3_finalize(st);
  again = sqlite3_malloc(64);
  printf("same_after_finalize=%d\n", again==victim);
  memset(again, 'P', 64);
  printf("victim_byte0=0x%02x\n", ((unsigned char *)victim)[0]);
  sqlite3_free(again);
  sqlite3_close(db);
  return 0;
}

/* (c4) faux db + lookaside (pStart<=p<pEnd) -> *(u64*)p = pFree (ecriture 8 o)
   Variante de la meme branche sqlite3DbNNFreeNN : pBuf->pNext = lookaside.pFree
   ecrit 8 octets choisis a l'adresse zMalloc (puis pFree = p dans le faux db). */
static int mode_lookaside_write(void){
  sqlite3 *db = open_db();
  sqlite3_stmt *st = 0;
  Vdbe *p;
  Mem *m;
  unsigned char fake[2048];
  unsigned long long target[8];
  unsigned long long value = 0x1122334455667788ULL;
  memset(fake, 0, sizeof(fake));
  memset(target, 0xAA, sizeof(target));
  p = prep(db, "SELECT 1, 2", &st);
  wipe_all_colnames(p, (sqlite3 *)fake);
  *(uptr *)(fake + offsetof(sqlite3, lookaside.pEnd)) = ~(uptr)0;
  *(uptr *)(fake + offsetof(sqlite3, lookaside.pMiddle)) = ~(uptr)0;
  *(uptr *)(fake + offsetof(sqlite3, lookaside.pStart)) = 0;
  *(void **)(fake + offsetof(sqlite3, lookaside.pFree)) = (void *)value;
  m = &p->aColName[0];
  m->flags = MEM_Null;
  m->szMalloc = 64;
  m->zMalloc = (char *)target;
  printf("target_before=0x%llx\n", target[0]);
  sqlite3_finalize(st);
  printf("target_after=0x%llx expected=0x%llx match=%d\n", target[0], value,
         target[0]==value);
  sqlite3_close(db);
  return 0;
}

/* (c3) fake db with pnBytesFreed -> *pnBytesFreed += size (add primitive) */
static int mode_pnbytes(void){
  sqlite3 *db = open_db();
  sqlite3_stmt *st = 0;
  Vdbe *p;
  Mem *m;
  void *victim;
  unsigned char fake[2048];
  int counter = 0;
  memset(fake, 0, sizeof(fake));
  *(int **)(fake + offsetof(sqlite3, pnBytesFreed)) = &counter;
  victim = sqlite3_malloc(64);
  if( !victim ){ fprintf(stderr, "oom\n"); return 2; }
  memset(victim, 'V', 64);
  p = prep(db, "SELECT 1, 2", &st);
  wipe_all_colnames(p, (sqlite3 *)fake);
  m = &p->aColName[0];
  m->flags = MEM_Null;
  m->szMalloc = 64;
  m->zMalloc = (char *)victim;
  printf("counter_before=%d victim=%p\n", counter, victim);
  sqlite3_finalize(st);
  printf("counter_after=%d\n", counter);
  sqlite3_close(db);
  return 0;
}

/* (d) MEM_Agg: u.pDef = fake FuncDef -> xFinalize(&ctx) */
static int mode_agg(void){
  sqlite3 *db = open_db();
  sqlite3_stmt *st = 0;
  Vdbe *p;
  Mem *m;
  FuncDef def;
  memset(&def, 0, sizeof(def));
  def.nArg = 0;
  def.xFinalize = probe_fin;
  p = prep(db, "SELECT 1, 2", &st);
  m = &p->aColName[0];
  fake_mem(m, db);
  m->flags = MEM_Agg;
  m->u.pDef = &def;
  m->z = (char *)g_arg;
  g_calls = 0;
  sqlite3_finalize(st);
  printf("calls=%d ctx=%p ctx_eq_mem=%d ctx_pmem_eq_mem=%d ctx_pfunc_eq_def=%d\n",
         g_calls, g_ctx_seen, g_ctx_seen==(void *)0, g_ctx_pmem==(void *)m,
         g_ctx_pfunc==(void *)&def);
  sqlite3_close(db);
  return 0;
}

/* debug helper: call sqlite3DbNNFreeNN(fake_db, victim) directly */
static int mode_dbg(void){
  unsigned char fake[2048];
  void *victim, *again;
  memset(fake, 0, sizeof(fake));
  victim = sqlite3_malloc(64);
  memset(victim, 'V', 64);
  printf("victim=%p fake=%p lookaside.pEnd@%zu pnBytesFreed@%zu\n", victim,
         (void *)fake, offsetof(sqlite3, lookaside.pEnd), offsetof(sqlite3, pnBytesFreed));
  fflush(stdout);
  sqlite3DbNNFreeNN((sqlite3 *)fake, victim);
  printf("after sqlite3DbNNFreeNN(fake, victim)\n");
  again = sqlite3_malloc(64);
  printf("same_after=%d\n", again==victim);
  return 0;
}

int main(int argc, char **argv){
  const char *mode = argc>1 ? argv[1] : "layout";
  setvbuf(stdout, NULL, _IONBF, 0);
  if( strcmp(mode, "dbg")==0 ) return mode_dbg();
  if( strcmp(mode, "layout")==0 ) return mode_layout();
  if( strcmp(mode, "read")==0 ) return mode_read();
  if( strcmp(mode, "xdel")==0 ) return mode_xdel();
  if( strcmp(mode, "zmalloc")==0 ) return mode_zmalloc();
  if( strcmp(mode, "zmalloc_db0")==0 ) return mode_zmalloc_db0();
  if( strcmp(mode, "zmalloc_sql")==0 ) return mode_zmalloc_sql();
  if( strcmp(mode, "zmalloc_fakedb")==0 ) return mode_zmalloc_fakedb();
  if( strcmp(mode, "pnbytes")==0 ) return mode_pnbytes();
  if( strcmp(mode, "lookaside_write")==0 ) return mode_lookaside_write();
  if( strcmp(mode, "agg")==0 ) return mode_agg();
  fprintf(stderr, "unknown mode %s\n", mode);
  return 2;
}
