/* trace_fs.c - LD_PRELOAD logger for file syscalls (lab: rootfilewrite). */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/types.h>

static FILE *lg(void){
  static FILE *f = NULL; static int init = 0;
  if(!init){ init = 1; const char *p = getenv("NBRFW_LOG"); if(p) f = fopen(p, "a"); if(f) setvbuf(f, NULL, _IOLBF, 0); }
  return f;
}
static int interesting(const char *p){
  if(!p) return 0;
  if(!strncmp(p,"/lib",4)||!strncmp(p,"/usr/lib",8)||!strncmp(p,"/proc",5)||!strncmp(p,"/sys",4)||!strncmp(p,"/etc/ld",7)||!strncmp(p,"/dev/urandom",12)) return 0;
  return 1;
}
int open(const char *path, int flags, ...){
  static int (*real)(const char*,int,...) = NULL; if(!real) real = dlsym(RTLD_NEXT, "open");
  va_list ap; va_start(ap, flags); mode_t m = va_arg(ap, mode_t); va_end(ap);
  int fd = real(path, flags, m);
  if(interesting(path)){ FILE *f=lg(); if(f) fprintf(f, "OPEN %s flags=0x%x mode=0%o -> fd=%d\n", path, flags, (unsigned)m, fd); }
  return fd;
}
int open64(const char *path, int flags, ...){
  static int (*real)(const char*,int,...) = NULL; if(!real) real = dlsym(RTLD_NEXT, "open64");
  va_list ap; va_start(ap, flags); mode_t m = va_arg(ap, mode_t); va_end(ap);
  int fd = real(path, flags, m);
  if(interesting(path)){ FILE *f=lg(); if(f) fprintf(f, "OPEN64 %s flags=0x%x mode=0%o -> fd=%d\n", path, flags, (unsigned)m, fd); }
  return fd;
}
int openat(int dirfd, const char *path, int flags, ...){
  static int (*real)(int,const char*,int,...) = NULL; if(!real) real = dlsym(RTLD_NEXT, "openat");
  va_list ap; va_start(ap, flags); mode_t m = va_arg(ap, mode_t); va_end(ap);
  int fd = real(dirfd, path, flags, m);
  if(interesting(path)){ FILE *f=lg(); if(f) fprintf(f, "OPENAT %s flags=0x%x mode=0%o -> fd=%d\n", path, flags, (unsigned)m, fd); }
  return fd;
}
int unlink(const char *path){ static int (*real)(const char*)=NULL; if(!real) real=dlsym(RTLD_NEXT,"unlink"); int r=real(path); FILE *f=lg(); if(f) fprintf(f, "UNLINK %s -> %d\n", path, r); return r; }
int unlinkat(int d, const char *path, int fl){ static int (*real)(int,const char*,int)=NULL; if(!real) real=dlsym(RTLD_NEXT,"unlinkat"); int r=real(d,path,fl); FILE *f=lg(); if(f) fprintf(f, "UNLINKAT %s -> %d\n", path, r); return r; }
int access(const char *path, int mode){ static int (*real)(const char*,int)=NULL; if(!real) real=dlsym(RTLD_NEXT,"access"); int r=real(path,mode); if(interesting(path)){ FILE *f=lg(); if(f) fprintf(f, "ACCESS %s mode=%d -> %d\n", path, mode, r); } return r; }
int stat(const char *path, struct stat *st){ static int (*real)(const char*,struct stat*)=NULL; if(!real) real=dlsym(RTLD_NEXT,"stat"); int r=real(path,st); if(interesting(path)){ FILE *f=lg(); if(f) fprintf(f, "STAT %s -> %d\n", path, r); } return r; }
int rename(const char *a, const char *b){ static int (*real)(const char*,const char*)=NULL; if(!real) real=dlsym(RTLD_NEXT,"rename"); int r=real(a,b); FILE *f=lg(); if(f) fprintf(f, "RENAME %s -> %s = %d\n", a, b, r); return r; }
