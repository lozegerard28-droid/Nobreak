/*
 * harness.c -- leak154742-steer (vague 26). Harnais SQLite 3.55.0 (patche
 * par tools/patch_trace.py) pour etudier la fuite CVE-2026-154742 :
 *   harness vac <alloc> <db> <out.db>      (PRAGMA page_count puis VACUUM main INTO,
 *                                           connexion READONLY, comme BackupAgent2)
 *   harness sel <alloc> <db> <sql>
 *   <alloc> = none | log | xz | xzk
 *     log : malloc/free/realloc libc journalises (A/F/R + numero de sequence)
 *     xz  : simulateur XZone (bacs exacts 16..32768, LIFO ; free : bzero si
 *           bac <= 1024 + lien/cookie dans les 16 premiers octets ; alloc :
 *           16 premiers octets a zero)
 *     xzk : memes bacs, contenu conserve a la liberation (controle)
 * Journal (stderr ou fichier [log]) : "A seq taille ptr", "F seq ptr",
 * "R seq old taille new".  Les traces [HASH]/[FLUSH] du patch vont sur stderr.
 * Limite : x86_64, pas de PAC ; le cookie XZone est un simple motif.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdarg.h>
#include <malloc.h>
#include "sqlite3.h"

static FILE *LG = 0;
static long SEQ = 0;
static int ARMED = 1;
static int MODE = 0;          /* 0 log, 1 xz, 2 xzk */
static int LOGALL = 1;

static const int XBINS[] = {
  16, 32, 48, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384, 448, 512,
  640, 768, 896, 1024, 1280, 1536, 1792, 2048, 2560, 3072, 3584, 4096, 5120,
  6144, 7168, 8192, 10240, 12288, 14336, 16384, 20480, 24576, 28672, 32768
};
#define NBIN ((int)(sizeof(XBINS)/sizeof(XBINS[0])))
static void *XHEAD[NBIN];          /* listes libres LIFO par bac (tiny) */
static long XFRESH = 0;

/* Modeles XZone (allocator-273) :
 *  - bacs <= 1024 (tiny) : chunks de 16 Kio, blocs contigus de block_size ;
 *    un bloc libre = bzero(bloc) puis cookie + lien (16 premiers octets) ;
 *    a l'allocation : 16 premiers octets remis a zero ; LIFO par bac.
 *  - bacs > 1024 : un malloc libc par bloc (hors modele ; suffit pour le labo).
 */
#define XTINY_SLAB 16384
#define XSLAB_MAX 128
static struct { char *base; int bin; int used; } XSL[XSLAB_MAX];
static int NSL = 0;

static int binof(int n){ int i; for(i=0;i<NBIN;i++) if( n<=XBINS[i] ) return i; return -1; }
static int slabof(void *p){
  int i; for(i=0;i<NSL;i++){ char *b=XSL[i].base; if( (char*)p>=b && (char*)p<b+XTINY_SLAB ) return i; }
  return -1;
}
static void *xz_alloc(int n){
  int b = binof(n), B;
  void *mem;
  if( b<0 || n<=0 ){
    char *base = (char*)malloc((size_t)(n>0?n:1) + 32);
    if( !base ) return 0;
    mem = base + 32;
    *(int*)((char*)mem - 8) = -1;
    *(int*)((char*)mem - 16) = n;
    return mem;
  }
  B = XBINS[b];
  if( B<=1024 ){
    if( XHEAD[b] ){
      mem = XHEAD[b];
      XHEAD[b] = *(void**)mem;
      memset(mem, 0, 16);
      return mem;
    }
    {
      int i, cap = XTINY_SLAB / B, si = -1;
      for(i=0;i<NSL;i++) if( XSL[i].bin==b && XSL[i].used<cap ){ si=i; break; }
      if( si<0 ){
        char *sl = (char*)malloc(XTINY_SLAB);
        if( !sl ) return 0;
        XFRESH++;
        if( NSL>=XSLAB_MAX ) return 0;
        si = NSL++;
        XSL[si].base = sl; XSL[si].bin = b; XSL[si].used = 0;
      }
      mem = XSL[si].base + (size_t)XSL[si].used * B;
      XSL[si].used++;
      memset(mem, 0, 16);
      return mem;
    }
  }
  {
    char *base = (char*)malloc((size_t)B + 32);
    if( !base ) return 0;
    XFRESH++;
    mem = base + 32;
    *(int*)((char*)mem - 8) = b;
    *(int*)((char*)mem - 16) = B;
    memset(mem, 0, 16);
    return mem;
  }
}

static void xz_free(void *p){
  int si, b, B;
  if( !p ) return;
  si = slabof(p);
  if( si<0 ){
    b = *(int*)((char*)p - 8);
    if( b<0 || b>=NBIN ){ free((char*)p - 32); return; }
    if( MODE==1 ) memset(p, 0, (size_t)XBINS[b]);
    *(void**)p = XHEAD[b];
    *((uint64_t*)p + 1) = 0xC0DE000000000000ULL ^ (uint64_t)(uintptr_t)p;
    XHEAD[b] = p;
    return;
  }
  b = XSL[si].bin; B = XBINS[b];
  if( MODE==1 && B<=1024 ) memset(p, 0, (size_t)B);   /* bzero XZone */
  *(void**)p = XHEAD[b];
  *((uint64_t*)p + 1) = 0xC0DE000000000000ULL ^ (uint64_t)(uintptr_t)p;
  XHEAD[b] = p;
}

static int xz_size(void *p){
  int si, b;
  if( !p ) return 0;
  si = slabof(p);
  if( si>=0 ) return XBINS[XSL[si].bin];
  b = *(int*)((char*)p - 8);
  if( b<0 || b>=NBIN ) return *(int*)((char*)p - 16);
  return XBINS[b];
}

static void xlog(const char *fmt, ...){
  va_list ap;
  if( !LG ) return;
  va_start(ap, fmt);
  vfprintf(LG, fmt, ap);
  va_end(ap);
}

static void *xm(int n){
  void *p;
  if( MODE==0 ) p = malloc(n ? (size_t)n : 1);
  else p = xz_alloc(n);
  if( LG && (ARMED || LOGALL) ){ SEQ++; xlog("A %ld %d %p\n", SEQ, n, p); }
  return p;
}
static void xf(void *p){
  if( LG && (ARMED || LOGALL) ){ SEQ++; xlog("F %ld %p\n", SEQ, p); }
  if( MODE==0 ) free(p); else xz_free(p);
}
static void *xr(void *p, int n){
  void *q;
  if( MODE==0 ){
    q = realloc(p, n ? (size_t)n : 1);
  }else{
    int old = p ? xz_size(p) : 0;
    q = xz_alloc(n);
    if( q && p ) memcpy(q, p, (size_t)(old < n ? old : n));
    if( p ) xz_free(p);
  }
  if( LG && (ARMED || LOGALL) ){ SEQ++; xlog("R %ld %p %d %p\n", SEQ, p, n, q); }
  return q;
}
static int xs(void *p){
  if( !p ) return 0;
  if( MODE==0 ) return (int)malloc_usable_size(p);
  return xz_size(p);
}
static int xround(int n){ return (n+7) & ~7; }
static int xinit(void *p){ (void)p; return SQLITE_OK; }
static void xshut(void *p){ (void)p; }

static const sqlite3_mem_methods mem = { xm, xf, xr, xs, xround, xinit, xshut, 0 };

int main(int argc, char **argv){
  const char *mode, *alloc;
  sqlite3 *db = 0;
  int rc;
  if( argc<4 ){
    fprintf(stderr, "usage: %s vac|sel none|log|xz|xzk <db> <out|sql> [log]\n", argv[0]);
    return 2;
  }
  mode = argv[1]; alloc = argv[2];
  if( strcmp(alloc, "none")==0 ) MODE = 0;
  else if( strcmp(alloc, "log")==0 ) MODE = 0;
  else if( strcmp(alloc, "xz")==0 ) MODE = 1;
  else if( strcmp(alloc, "xzk")==0 ) MODE = 2;
  else { fprintf(stderr, "unknown alloc %s\n", alloc); return 2; }
  if( getenv("NB_LOGALL") ) LOGALL = atoi(getenv("NB_LOGALL"));
  if( argc>=6 && argv[5][0] ){
    LG = fopen(argv[5], "w");
    if( !LG ){ perror("log"); return 2; }
  }else{
    LG = stderr;
  }
  if( strcmp(alloc, "none")!=0 ){
    sqlite3_config(SQLITE_CONFIG_MALLOC, &mem);
  }
  rc = sqlite3_open_v2(argv[3], &db, SQLITE_OPEN_READONLY, 0);
  printf("open rc=%d\n", rc);
  if( rc!=SQLITE_OK ){
    printf("open err=%s\n", db ? sqlite3_errmsg(db) : "(no db)");
    return 1;
  }
  if( strcmp(mode, "vac")==0 ){
    sqlite3_stmt *st = 0;
    char sql[1024];
    rc = sqlite3_prepare_v2(db, "PRAGMA page_count", -1, &st, 0);
    if( rc==0 ) rc = sqlite3_step(st);
    printf("page_count step rc=%d err=%s\n", rc, sqlite3_errmsg(db));
    sqlite3_finalize(st);
    snprintf(sql, sizeof sql, "VACUUM main INTO '%s'", argv[4]);
    rc = sqlite3_exec(db, sql, 0, 0, 0);
    printf("VACUUM rc=%d err=%s\n", rc, sqlite3_errmsg(db));
  }else if( strcmp(mode, "sel")==0 ){
    sqlite3_stmt *st = 0;
    rc = sqlite3_prepare_v2(db, argv[4], -1, &st, 0);
    printf("prepare rc=%d err=%s\n", rc, sqlite3_errmsg(db));
    if( rc==SQLITE_OK ){
      int n = 0, r2;
      while( (r2 = sqlite3_step(st))==SQLITE_ROW ) n++;
      printf("step rc=%d rows=%d err=%s\n", r2, n, sqlite3_errmsg(db));
      rc = sqlite3_finalize(st);
    }
  }else{
    fprintf(stderr, "unknown mode %s\n", mode);
    return 2;
  }
  sqlite3_close(db);
  if( LG && LG!=stderr ) fclose(LG);
  if( MODE!=0 && getenv("NB_XZSTATS") ) printf("xz_fresh=%ld\n", XFRESH);
  return 0;
}
