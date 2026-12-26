/* preload_trace.c - LD_PRELOAD file-call tracer for agents/temp-hijack-lab.
   Logs open/open64/openat/unlink/unlinkat/close(fd>2)/access calls to
   $TH_LOG (default /tmp/temp-hijack-lab/trace.log). */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <dlfcn.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/syscall.h>
#include <stddef.h>

static int logfd = -1;
static int inited = 0;

static void lg(const char *fmt, ...) {
  char buf[1200];
  va_list ap;
  if (!inited) {
    inited = 1;
    const char *p = getenv("TH_LOG");
    if (!p) p = "/tmp/temp-hijack-lab/trace.log";
    logfd = (int)syscall(SYS_openat, AT_FDCWD, p, O_WRONLY | O_CREAT | O_APPEND, 0644);
  }
  if (logfd < 0) return;
  va_start(ap, fmt);
  int n = vsnprintf(buf, sizeof(buf) - 2, fmt, ap);
  va_end(ap);
  if (n < 0) return;
  if (n > (int)sizeof(buf) - 2) n = sizeof(buf) - 2;
  buf[n++] = '\n';
  syscall(SYS_write, logfd, buf, n);
}

#define REAL(sym) static typeof(sym) *real_##sym; if (!real_##sym) real_##sym = dlsym(RTLD_NEXT, #sym)

int open(const char *path, int flags, ...) {
  mode_t m = 0; va_list ap;
  if (flags & O_CREAT) { va_start(ap, flags); m = va_arg(ap, mode_t); va_end(ap); }
  REAL(open);
  int r = real_open(path, flags, m);
  lg("open(%s, %#x, %#o) = %d", path ? path : "(null)", flags, m, r);
  return r;
}
int open64(const char *path, int flags, ...) {
  mode_t m = 0; va_list ap;
  if (flags & O_CREAT) { va_start(ap, flags); m = va_arg(ap, mode_t); va_end(ap); }
  REAL(open64);
  int r = real_open64(path, flags, m);
  lg("open64(%s, %#x, %#o) = %d", path ? path : "(null)", flags, m, r);
  return r;
}
int openat(int dirfd, const char *path, int flags, ...) {
  mode_t m = 0; va_list ap;
  if (flags & O_CREAT) { va_start(ap, flags); m = va_arg(ap, mode_t); va_end(ap); }
  REAL(openat);
  int r = real_openat(dirfd, path, flags, m);
  lg("openat(%d, %s, %#x, %#o) = %d", dirfd, path ? path : "(null)", flags, m, r);
  return r;
}
int close(int fd) { REAL(close); int r = real_close(fd); if (fd > 2 && fd != logfd) lg("close(%d) = %d", fd, r); return r; }
int unlink(const char *p) { REAL(unlink); int r = real_unlink(p); lg("unlink(%s) = %d", p ? p : "(null)", r); return r; }
int unlinkat(int dirfd, const char *p, int flags) { REAL(unlinkat); int r = real_unlinkat(dirfd, p, flags); lg("unlinkat(%d, %s, %d) = %d", dirfd, p ? p : "(null)", flags, r); return r; }
int access(const char *p, int m) { REAL(access); int r = real_access(p, m); lg("access(%s, %d) = %d", p ? p : "(null)", m, r); return r; }
int mkdir(const char *p, mode_t m) { REAL(mkdir); int r = real_mkdir(p, m); lg("mkdir(%s, %#o) = %d", p ? p : "(null)", m, r); return r; }
