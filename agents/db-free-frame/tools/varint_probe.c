/*
 * varint_probe.c - exact FTS5 varint facts from the real SQLite 3.53.0
 * amalgamation (same source generation as Apple libsqlite3 27.3).
 *
 * Includes sqlite3.c in the same translation unit so the static fts5
 * helpers (sqlite3Fts5GetVarint32, sqlite3Fts5PutVarint) can be called
 * directly.  Prints:
 *   GETVARINT32 e4 01 -> n v
 *   GETVARINT64 e4 01 -> n v
 *   PUTVARINT 228     -> n hex
 *   PUTVARINT 12801   -> n hex
 *   GETVARINT32 81 64 -> n v (228 = putvarint(228), NOT e4 01)
 */
#include <stdio.h>
#include <stdint.h>

#include "sqlite3.c"

static void puthex(const unsigned char *p, int n) {
  int i;
  for (i = 0; i < n; i++) printf("%02x", p[i]);
}

int main(void) {
  unsigned char p2[2] = { 0xE4, 0x01 };
  unsigned char p3[2] = { 0x81, 0x64 };
  unsigned char buf[16];
  u32 v32 = 0;
  u64 v64 = 0;
  int n;
  n = sqlite3Fts5GetVarint32(p2, &v32);
  printf("GETVARINT32 e4 01 -> n=%d v=%u\n", n, v32);
  n = sqlite3Fts5GetVarint(p2, &v64);
  printf("GETVARINT64 e4 01 -> n=%d v=%llu\n", n, (unsigned long long)v64);
  n = sqlite3Fts5PutVarint(buf, 228);
  printf("PUTVARINT 228 -> n=%d hex=", n);
  puthex(buf, n);
  printf("\n");
  n = sqlite3Fts5PutVarint(buf, 12801);
  printf("PUTVARINT 12801 -> n=%d hex=", n);
  puthex(buf, n);
  printf("\n");
  n = sqlite3Fts5GetVarint32(p3, &v32);
  printf("GETVARINT32 81 64 -> n=%d v=%u\n", n, v32);
  return 0;
}
