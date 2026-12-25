#!/usr/bin/env python3
"""patch_rfw.py - lab-only instrumentation for the rootfilewrite experiments.

Applied to the sqlite3.c already patched by patch_sim_xz + patch_f + dbg_patch
+ patch_arb + patch_jop + patch_xlog (agents/xlog-lab chain).

Changes (lab-only, no behaviour change on the core path):
  1. Disable the Linux O_TMPFILE branch of unixOpen, so that the lab build
     names temp files through unixGetTempname() like iOS/Darwin does
     (Darwin has no O_TMPFILE; Apple libsqlite3 27.3 has unixGetTempname
     0x19e8343f0 + unlink right after open in unixOpen 0x19e794bdc).
  2. Trace every unixOpen() call on stderr:  NBRFW_XOPEN name=... flags=0x...
  3. Trace every unixGetTempname() result:   NBRFW_TEMPNAME /path/etilqs_...
     (only when env NBRFW_TRACE=1).

Usage: python3 patch_rfw.py <in.c> <out.c>
"""
import pathlib, sys

src = pathlib.Path(sys.argv[1]); dst = pathlib.Path(sys.argv[2])
s = src.read_text()

def rep(old, new, n=1):
    global s
    c = s.count(old)
    assert c == n, (c, old[:100])
    s = s.replace(old, new)

# 1) no O_TMPFILE in the lab (iOS parity)
rep("#if defined(__linux__) && defined(O_TMPFILE)\n    /* On systems that support O_TMPFILE, use that flag to create a more",
    "#if 0 /* rfw lab: iOS has no O_TMPFILE; use unixGetTempname() like Darwin */\n    /* On systems that support O_TMPFILE, use that flag to create a more")

# 2) unixOpen entry trace
rep("""  int ctrlFlags = 0;             /* UNIXFILE_* flags */

  int isExclusive  = (flags & SQLITE_OPEN_EXCLUSIVE);""",
    """  int ctrlFlags = 0;             /* UNIXFILE_* flags */
  if( getenv("NBRFW_TRACE") ){
    fprintf(stderr, "NBRFW_XOPEN name=%s flags=0x%x pid=%d\\n",
            zPath ? zPath : "(tmp)", flags, (int)getpid());
  }

  int isExclusive  = (flags & SQLITE_OPEN_EXCLUSIVE);""")

# 3) unixGetTempname result trace
rep("""      sqlite3_snprintf(nBuf, zBuf, "%s/"SQLITE_TEMP_FILE_PREFIX"%llx%c",
                       zDir, r, 0);""",
    """      sqlite3_snprintf(nBuf, zBuf, "%s/"SQLITE_TEMP_FILE_PREFIX"%llx%c",
                       zDir, r, 0);
      if( getenv("NBRFW_TRACE") ){
        fprintf(stderr, "NBRFW_TEMPNAME %s (dir=%s)\\n", zBuf, zDir);
      }""")

dst.write_text(s)
print("wrote", dst, "(rfw patch applied: O_TMPFILE off, XOPEN/TEMPNAME traces)")
