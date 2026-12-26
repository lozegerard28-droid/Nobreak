/* ---------------- fdcap-lab additions ---------------- */
/* Spare writable cells around the fake structs (BSS). */
unsigned char nb_pad_before[0x400] __attribute__((used));
unsigned char nb_pad_between[0x400] __attribute__((used));
unsigned char nb_cells[0x400] __attribute__((aligned(16), used));

volatile int nb_dispR_hits=0, nb_open_hits=0, nb_open1_hits=0, nb_write_hits=0,
             nb_trunc_hits=0, nb_chmod_hits=0, nb_close_hits=0, nb_mkdir_hits=0, nb_unlink_hits=0;
volatile long nb_last_fd = -1;
volatile long nb_w_rc = -777, nb_t_rc = -777, nb_c_rc = -777, nb_cl_rc = -777, nb_mk_rc = -777, nb_un_rc = -777;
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
  fprintf(stderr, "NBFC_SUMMARY(%s) dispR=%d open=%d open1=%d write=%d ftrunc=%d fchmod=%d close=%d mkdir=%d unlink=%d"
          " last_fd=%ld open_flags=0x%lx path=\"%s\" w_rc=%ld t_rc=%ld c_rc=%ld cl_rc=%ld mk_rc=%ld un_rc=%ld\n",
          when, nb_dispR_hits, nb_open_hits, nb_open1_hits, nb_write_hits, nb_trunc_hits, nb_chmod_hits,
          nb_close_hits, nb_mkdir_hits, nb_unlink_hits, nb_last_fd, nb_open_flags, nb_open_path,
          nb_w_rc, nb_t_rc, nb_c_rc, nb_cl_rc, nb_mk_rc, nb_un_rc);
}
