/* LD_PRELOAD traceur d'appels libc (Linux x86_64) pour le labo syscall-hijack-static. */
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
#include <sys/mman.h>

static int logfd = -1;
static int inited = 0;

static void lg(const char *fmt, ...) {
  char buf[1024];
  va_list ap;
  if (!inited) {
    inited = 1;
    const char *p = getenv("HIJ_LOG");
    if (!p) p = "/tmp/syscall-hijack-static/lab/calls.log";
    logfd = syscall(SYS_openat, AT_FDCWD, p, O_WRONLY | O_CREAT | O_APPEND, 0644);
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
  if (!(path && strstr(path, "calls.log"))) lg("open64(%s, %#x, %#o) = %d", path ? path : "(null)", flags, m, r);
  return r;
}
int close(int fd) { REAL(close); int r = real_close(fd); if (fd > 2 && fd != logfd) lg("close(%d) = %d", fd, r); return r; }
int fstat64(int fd, struct stat64 *b) { REAL(fstat64); int r = real_fstat64(fd, b); lg("fstat64(%d, %p) = %d", fd, (void *)b, r); return r; }
int lstat64(const char *p, struct stat64 *b) { REAL(lstat64); int r = real_lstat64(p, b); lg("lstat64(%s, %p) = %d", p, (void *)b, r); return r; }
int access(const char *p, int m) { REAL(access); int r = real_access(p, m); lg("access(%s, %d) = %d", p, m, r); return r; }
int unlink(const char *p) { REAL(unlink); int r = real_unlink(p); lg("unlink(%s) = %d", p, r); return r; }
int mkdir(const char *p, mode_t m) { REAL(mkdir); int r = real_mkdir(p, m); lg("mkdir(%s, %#o) = %d", p, m, r); return r; }
int rmdir(const char *p) { REAL(rmdir); int r = real_rmdir(p); lg("rmdir(%s) = %d", p, r); return r; }
int ftruncate(int fd, off_t l) { REAL(ftruncate); int r = real_ftruncate(fd, l); lg("ftruncate(%d, %lld) = %d", fd, (long long)l, r); return r; }
int fchmod(int fd, mode_t m) { REAL(fchmod); int r = real_fchmod(fd, m); lg("fchmod(%d, %#o) = %d", fd, m, r); return r; }
ssize_t read(int fd, void *b, size_t n) { REAL(read); ssize_t r = real_read(fd, b, n); if (fd > 2 && fd != logfd) lg("read(%d, %p, %zu) = %zd", fd, b, n, r); return r; }
ssize_t write(int fd, const void *b, size_t n) { REAL(write); ssize_t r = real_write(fd, b, n); if (fd > 2 && fd != logfd) lg("write(%d, %p, %zu) = %zd", fd, b, n, r); return r; }
int fcntl64(int fd, int cmd, ...) {
  va_list ap; va_start(ap, cmd); void *arg = va_arg(ap, void *); va_end(ap);
  REAL(fcntl64);
  int r = real_fcntl64(fd, cmd, arg);
  lg("fcntl64(%d, %d, %p) = %d", fd, cmd, arg, r);
  return r;
}
ssize_t x_pread64(int fd, void *b, size_t n, off64_t off) __asm__("pread64");
ssize_t x_pread64(int fd, void *b, size_t n, off64_t off) { REAL(pread64); ssize_t r = real_pread64(fd, b, n, off); lg("pread64(%d, %p, %zu, %lld) = %zd", fd, b, n, (long long)off, r); return r; }
ssize_t x_pwrite64(int fd, const void *b, size_t n, off64_t off) __asm__("pwrite64");
ssize_t x_pwrite64(int fd, const void *b, size_t n, off64_t off) { REAL(pwrite64); ssize_t r = real_pwrite64(fd, b, n, off); lg("pwrite64(%d, %p, %zu, %lld) = %zd", fd, b, n, (long long)off, r); return r; }
int x_stat64(const char *p, struct stat64 *b) __asm__("stat64");
int x_stat64(const char *p, struct stat64 *b) { REAL(stat64); int r = real_stat64(p, b); lg("stat64(%s, %p) = %d", p, (void *)b, r); return r; }
void *x_mmap64(void *a, size_t l, int p, int f, int fd, off64_t o) __asm__("mmap64");
void *x_mmap64(void *a, size_t l, int p, int f, int fd, off64_t o) { REAL(mmap64); void *r = real_mmap64(a, l, p, f, fd, o); lg("mmap64(%p, %#zx, %d, %d, %d, %lld) = %p", a, l, p, f, fd, (long long)o, r); return r; }
off64_t x_lseek64(int fd, off64_t o, int w) __asm__("lseek64");
off64_t x_lseek64(int fd, off64_t o, int w) { REAL(lseek64); off64_t r = real_lseek64(fd, o, w); if (fd > 2) lg("lseek64(%d, %lld, %d) = %lld", fd, (long long)o, w, (long long)r); return r; }
ssize_t x_readlink(const char *p, char *b, size_t n) { REAL(readlink); ssize_t r = real_readlink(p, b, n); lg("readlink(%s, %p, %zu) = %zd", p, b, n, r); return r; }
