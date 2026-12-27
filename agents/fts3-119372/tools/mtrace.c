/* mtrace.c - LD_PRELOAD malloc/free logger for the CVE-2026-119372 lab study.
 * Logs every malloc/calloc/realloc/free (address, size) on stderr:
 *   M <addr> <size>   /   F <addr>
 * Usage: LD_PRELOAD=./mtrace.so sim_353_dbg run db out
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void *(*real_malloc)(size_t);
static void *(*real_calloc)(size_t, size_t);
static void *(*real_realloc)(void *, size_t);
static void (*real_free)(void *);
static __thread int busy;

static char buf[256];
static void out(const char *s, size_t n) { ssize_t r = write(2, s, n); (void)r; }

static void init(void) {
  if (!real_malloc) {
    real_malloc = dlsym(RTLD_NEXT, "malloc");
    real_calloc = dlsym(RTLD_NEXT, "calloc");
    real_realloc = dlsym(RTLD_NEXT, "realloc");
    real_free = dlsym(RTLD_NEXT, "free");
  }
}

void *malloc(size_t n) {
  init();
  void *p = real_malloc(n);
  if (!busy && real_malloc) {
    busy = 1;
    int l = snprintf(buf, sizeof buf, "M %p %zu\n", p, n);
    out(buf, l);
    busy = 0;
  }
  return p;
}

void *calloc(size_t a, size_t b) {
  init();
  void *p = real_calloc(a, b);
  if (!busy && real_calloc) {
    busy = 1;
    int l = snprintf(buf, sizeof buf, "C %p %zu\n", p, a * b);
    out(buf, l);
    busy = 0;
  }
  return p;
}

void *realloc(void *q, size_t n) {
  init();
  void *p = real_realloc(q, n);
  if (!busy && real_realloc) {
    busy = 1;
    int l = snprintf(buf, sizeof buf, "R %p %p %zu\n", q, p, n);
    out(buf, l);
    busy = 0;
  }
  return p;
}

void free(void *p) {
  init();
  if (!busy && real_free) {
    busy = 1;
    int l = snprintf(buf, sizeof buf, "F %p\n", p);
    out(buf, l);
    busy = 0;
  }
  real_free(p);
}
