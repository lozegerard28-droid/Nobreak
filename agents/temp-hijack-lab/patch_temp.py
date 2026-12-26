#!/usr/bin/env python3
"""patch_temp.py - lab-only instrumentation for the temp-hijack experiment
(agents/temp-hijack-lab).  Applied to sqlite3.c already patched by
patch_sim_xz + patch_f + dbg_patch + patch_arb + patch_jop + patch_sqllog
(i.e. the agents/sqllog-lab chain).

Additions (trace-only + address accessors; no behaviour change except the
O_TMPFILE branch, which is disabled when compiled with -DNB_NO_TMPFILE so
that the Linux lab reproduces the Darwin/iOS code path: a NAMED temp file
"<dir>/etilqs_<hex>" opened then unlinked immediately):

  - nb_cfg_asys_unlink(), nb_cfg_asys_open(): addresses of the aSyscall[]
    slots pCurrent in this binary (non-PIE, fixed);
  - NBTEMP_TEMPNAME <path> in unixGetTempname (env NB_TEMP_TRACE=1);
  - NBTEMP_OPEN_UNLINK <path> / _RC <rc> around osUnlink(zName) for
    SQLITE_OPEN_DELETEONCLOSE files in unixOpen.

Usage: python3 patch_temp.py <in.c> <out.c>
"""
import pathlib
import sys

src = pathlib.Path(sys.argv[1])
dst = pathlib.Path(sys.argv[2])
s = src.read_text()


def rep(old, new):
    global s
    n = s.count(old)
    assert n == 1, (n, old[:120])
    s = s.replace(old, new)


# 1) O_TMPFILE branch -> optional (NB_NO_TMPFILE)
rep(
    "#if defined(__linux__) && defined(O_TMPFILE)\n"
    "    /* On systems that support O_TMPFILE, use that flag to create a more",
    "#if defined(__linux__) && defined(O_TMPFILE) && !defined(NB_NO_TMPFILE)\n"
    "    /* On systems that support O_TMPFILE, use that flag to create a more",
)

# 2) tempname trace
rep(
    '      sqlite3_snprintf(nBuf, zBuf, "%s/"SQLITE_TEMP_FILE_PREFIX"%llx%c",\n'
    "                       zDir, r, 0);\n"
    "      if( zBuf[nBuf-2]!=0 || (iLimit++)>10 ){",
    '      sqlite3_snprintf(nBuf, zBuf, "%s/"SQLITE_TEMP_FILE_PREFIX"%llx%c",\n'
    "                       zDir, r, 0);\n"
    '      if( getenv("NB_TEMP_TRACE") ) fprintf(stderr, "NBTEMP_TEMPNAME %s (dir=%s)\\n", zBuf, zDir);\n'
    "      if( zBuf[nBuf-2]!=0 || (iLimit++)>10 ){",
)

# 3) unlink-at-open trace (delete-on-close temp files)
rep(
    "#else\n"
    "    osUnlink(zName);\n"
    "#endif\n"
    "  }\n"
    "#if SQLITE_ENABLE_LOCKING_STYLE",
    "#else\n"
    "    {\n"
    "      int _nbt_rc;\n"
    '      if( getenv("NB_TEMP_TRACE") ) fprintf(stderr, "NBTEMP_OPEN_UNLINK %s\\n", zName);\n'
    "      _nbt_rc = osUnlink(zName);\n"
    '      if( getenv("NB_TEMP_TRACE") ) fprintf(stderr, "NBTEMP_OPEN_UNLINK_RC %d\\n", _nbt_rc);\n'
    "    }\n"
    "#endif\n"
    "  }\n"
    "#if SQLITE_ENABLE_LOCKING_STYLE",
)

# 4) aSyscall accessors (lab-only)
rep(
    "static void vdbeInvokeSqllog(Vdbe *v){\n",
    "/* ---- temp-hijack-lab accessors (lab only) ---- */\n"
    "void *nb_cfg_asys_open(void){ return (void *)&aSyscall[0].pCurrent; }\n"
    "void *nb_cfg_asys_unlink(void){ return (void *)&aSyscall[16].pCurrent; }\n"
    "void *nb_cfg_asys_munmap(void){ return (void *)&aSyscall[23].pCurrent; }\n"
    "\n"
    "static void vdbeInvokeSqllog(Vdbe *v){\n",
)

dst.write_text(s)
print("wrote", dst)
