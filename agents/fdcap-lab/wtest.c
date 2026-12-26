/* wtest.c - Linux microbenchmark for the fdcap-lab questions:
 *   1. write(fd, buf, count=huge) where buf is valid for N bytes then hits an
 *      unmapped/PROT_NONE page: partial write or EFAULT with nothing written?
 *   2. ftruncate(fd, chosen_len) / fchmod(fd, chosen_mode).
 * Build: gcc -O1 -o wtest wtest.c
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/mman.h>
#include <sys/stat.h>

static void one(const char *tag, const char *path, size_t valid, unsigned long long count){
  int fd; unsigned char *m; ssize_t r; struct stat st;
  unlink(path);
  fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0600);
  m = mmap(NULL, 0x2000, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if( m == MAP_FAILED ){ perror("mmap"); exit(1); }
  memset(m, 0x41, 0x1000);                      /* first page: 'A' x 4096 */
  mprotect(m + 0x1000, 0x1000, PROT_NONE);      /* guard page */
  if( valid > 0x1000 ) valid = 0x1000;
  errno = 0;
  r = write(fd, m + (0x1000 - valid), (size_t)count);
  int e = errno;
  fstat(fd, &st);
  printf("%-28s valid=%4zu count=0x%llx -> write r=%zd errno=%d file_size=%lld\n",
         tag, valid, count, r, e, (long long)st.st_size);
  close(fd);
  munmap(m, 0x2000);
}

int main(void){
  const char *p = "/tmp/fdcap-lab/wtest.bin";
  const char *p2 = "/tmp/fdcap-lab/wtest2.bin";
  int fd; struct stat st;

  one("huge (1<<40)", p, 4096, 1ULL << 40);
  one("huge (0x7ffd00000000)", p, 4096, 0x7ffd00000000ULL);
  one("valid=96 huge", p, 96, 1ULL << 40);
  one("valid=1 huge", p, 1, 1ULL << 40);
  one("count=4097 valid=4096", p, 4096, 4097);
  one("count=4096 valid=4096", p, 4096, 4096);

  /* buffer at a low fixed address (mimics the lab BSS pointer 0x53b2b9):
   * count 0x7ffd00000000 + 0x60000000 does NOT overflow TASK_SIZE. */
  {
    unsigned char *low = mmap((void *)0x60000000, 0x2000, PROT_READ | PROT_WRITE,
                              MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    if( low != MAP_FAILED ){
      int fd2; ssize_t r; struct stat st2; size_t k;
      for(k = 0; k < 0x1000; k++) low[k] = (unsigned char)(k & 0xff);
      mprotect(low + 0x1000, 0x1000, PROT_NONE);
      unlink(p2);
      fd2 = open(p2, O_RDWR | O_CREAT | O_TRUNC, 0600);
      errno = 0; r = write(fd2, low + 0x1000 - 64, 0x7ffd00000000ULL);
      fstat(fd2, &st2);
      printf("low 0x60000000 valid=64 count=0x7ffd00000000 -> write r=%zd errno=%d file_size=%lld first=%02x\n",
             r, errno, (long long)st2.st_size, (unsigned char)low[0x1000-64]);
      close(fd2);
      munmap(low, 0x2000);
    }
  }

  /* ftruncate with chosen len, fchmod with chosen mode */
  unlink(p2);
  fd = open(p2, O_RDWR | O_CREAT | O_TRUNC, 0600);
  write(fd, "0123456789ABCDEF", 16);
  printf("ftruncate(7) -> r=%d errno=%d\n", ftruncate(fd, 7), errno);
  fstat(fd, &st); printf("  size=%lld\n", (long long)st.st_size);
  printf("fchmod(0200) -> r=%d errno=%d\n", fchmod(fd, 0200), errno);
  fstat(fd, &st); printf("  mode=0%o\n", (unsigned)(st.st_mode & 07777));
  close(fd);
  unlink(p);
  unlink(p2);
  return 0;
}
