#!/usr/bin/env python3
"""Lab-only patch of the SQLite 3.54.0 amalgamation: disable ASan checks on the
READ side of the FTS5 NEAR position-list decoder so that execution reaches the
overflow WRITE (same idea as the upstream reporter's clang option
`-mllvm -asan-instrument-reads=false`, done here per-function with GCC's
`no_sanitize_address`, because clang is not installed in the lab VM).

The read-side functions (sqlite3Fts5GetVarint32, sqlite3Fts5PoslistNext64,
fts5LookaheadReaderNext) are compiled without ASan instrumentation and not
inlined; sqlite3Fts5PoslistSafeAppend stays instrumented (noinline) so ASan
reports the out-of-bounds WRITE in sqlite3Fts5PutVarint.

Usage: patch_write_asan.py <copy_of_sqlite3.c>
"""
import sys

p = sys.argv[1]
s = open(p).read()


def rep(old, new):
    global s
    assert s.count(old) == 1, (old[:60], s.count(old))
    s = s.replace(old, new)


rep("static int sqlite3Fts5GetVarint32(const unsigned char *p, u32 *v){\n  u32 a,b;",
    "__attribute__((no_sanitize_address,noinline))\n"
    "static int sqlite3Fts5GetVarint32(const unsigned char *p, u32 *v){\n  u32 a,b;")
rep("static int sqlite3Fts5PoslistNext64(\n  const u8 *a, int n,             /* Buffer containing poslist */\n  int *pi,                        /* IN/OUT: Offset within a[] */\n  i64 *piOff                      /* IN/OUT: Current offset */\n){",
    "__attribute__((no_sanitize_address,noinline))\n"
    "static int sqlite3Fts5PoslistNext64(\n  const u8 *a, int n,             /* Buffer containing poslist */\n  int *pi,                        /* IN/OUT: Offset within a[] */\n  i64 *piOff                      /* IN/OUT: Current offset */\n){")
rep("static int fts5LookaheadReaderNext(Fts5LookaheadReader *p){",
    "__attribute__((no_sanitize_address,noinline))\n"
    "static int fts5LookaheadReaderNext(Fts5LookaheadReader *p){")
rep("static void sqlite3Fts5PoslistSafeAppend(\n  Fts5Buffer *pBuf,\n  i64 *piPrev,\n  i64 iPos\n){",
    "__attribute__((noinline))\n"
    "static void sqlite3Fts5PoslistSafeAppend(\n  Fts5Buffer *pBuf,\n  i64 *piPrev,\n  i64 iPos\n){")

open(p, "w").write(s)
print("patch_write_asan: ok")
