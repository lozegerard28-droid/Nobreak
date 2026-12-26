/* preload_block_unlink.c - LD_PRELOAD stand-in for the aSyscall[UNLINK]
   hijack (lab only): unlink()/unlinkat() on paths containing "etilqs_" return
   -1/errno=EACCES without deleting the file (modelled after the static
   analysis: replacing aSyscall[16].pCurrent by a target returning != 0 in
   unixOpen's `osUnlink(zName)` -> the immediate unlink of the temp file
   fails and the file keeps its name).  All other calls pass through. */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <sys/syscall.h>

static int logfd = -1;
static void lg(const char *fmt, ...) {
  char buf[1024];
  va_list ap;
  if (logfd == -1) {
    const char *p = getenv("TH_LOG");
    if (!p) p = "/tmp/temp-hijack-lab/block.log";
    logfd = (int)syscall(SYS_openat, AT_FDCWD, p, O_WRONLY | O_CREAT | O_APPEND, 0644);
  }
  if (logfd < 0) return;
  va_start(ap, fmt);
  int n = vsnprintf(buf, sizeof(buf) - 2, fmt, ap);
  va_end(ap);
  if (n > 0) { buf[n++] = '\n'; syscall(SYS_write, logfd, buf, n); }
}

#define REAL(sym) static typeof(sym) *real_##sym; if (!real_##sym) real_##sym = dlsym(RTLD_NEXT, #sym)

int unlink(const char *p) {
  if (p && strstr(p, "etilqs_")) {
    lg("unlink(%s) BLOCKED -> -1 EACCES", p);
    errno = EACCES;
    return -1;
  }
  REAL(unlink);
  int r = real_unlink(p);
  lg("unlink(%s) passthrough = %d", p ? p : "(null)", r);
  return r;
}
int unlinkat(int dirfd, const char *p, int flags) {
  if (p && strstr(p, "etilqs_")) {
    lg("unlinkat(%d, %s, %d) BLOCKED -> -1 EACCES", dirfd, p, flags);
    errno = EACCES;
    return -1;
  }
  REAL(unlinkat);
  int r = real_unlinkat(dirfd, p, flags);
  lg("unlinkat(%d, %s, %d) passthrough = %d", dirfd, p ? p : "(null)", flags, r);
  return r;
}
