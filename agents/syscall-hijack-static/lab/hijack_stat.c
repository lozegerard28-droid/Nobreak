#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <dlfcn.h>
#include <sys/syscall.h>
#include <fcntl.h>
static void lg(const char *s){ int fd=syscall(SYS_openat,AT_FDCWD,"/tmp/syscall-hijack-static/lab/hijack.log",O_WRONLY|O_CREAT|O_APPEND,0644); if(fd>=0){syscall(SYS_write,fd,s,strlen(s));syscall(SYS_close,fd);} }
int stat64(const char *p, void *b) {
  static int (*real)(const char*, void*);
  if (!real) real = dlsym(RTLD_NEXT, "stat64");
  size_t n = p ? strlen(p) : 0;
  if (n >= 5 && strcmp(p + n - 5, "/z.db") == 0) {
    char msg[512]; int r = unlink(p); int e = errno;
    snprintf(msg, sizeof msg, "HIJACK stat64(%s) -> unlink = %d (errno=%d)\n", p, r, e); lg(msg);
    if (r == 0) { memset(b, 0, 128); return 0; }
  }
  return real(p, b);
}
