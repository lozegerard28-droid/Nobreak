#!/usr/bin/env python3
"""patch_sqlx_trace.py - trace only (env NB_SQLEXEC=1) around the sqlite3_exec()
call of OP_SqlExec in the 3.54.0 amalgamation (after the sqllog-lab patches).

Prints, before the nested sqlite3_exec:
  NB_SQLEXEC enter nVdbeActive=.. nVdbeRead=.. nVdbeWrite=.. nSqlExec=.. openFlags=.. flags=.. attachCreate/Write
and after it:
  NB_SQLEXEC rc=.. err=[..] sql=[..] nVdbeActive=.. nSqlExec=..
No functional change: the trace is inactive unless getenv("NB_SQLEXEC") is set.
"""
import sys

src, dst = sys.argv[1], sys.argv[2]
s = open(src).read()

anchor = "  rc = sqlite3_exec(db, pOp->p4.z, 0, 0, &zErr);\n  db->nSqlExec--;\n"
assert s.count(anchor) == 1, s.count(anchor)

before = (
    "  if( getenv(\"NB_SQLEXEC\") ){\n"
    "    fprintf(stderr, \"NB_SQLEXEC enter nVdbeActive=%d nVdbeRead=%d nVdbeWrite=%d\"\n"
    "      \" nSqlExec=%d openFlags=%#x flags=%#llx attachCreate=%d attachWrite=%d defensive=%d\"\n"
    "      \" autoCommit=%d\\n\", db->nVdbeActive, db->nVdbeRead, db->nVdbeWrite,\n"
    "      (int)db->nSqlExec, (unsigned)db->openFlags, (unsigned long long)db->flags,\n"
    "      (int)((db->flags & SQLITE_AttachCreate)!=0), (int)((db->flags & SQLITE_AttachWrite)!=0),\n"
    "      (int)((db->flags & SQLITE_Defensive)!=0), (int)db->autoCommit);\n"
    "  }\n"
)
after = (
    "  if( getenv(\"NB_SQLEXEC\") ){\n"
    "    fprintf(stderr, \"NB_SQLEXEC rc=%d err=[%s] sql=[%s] nVdbeActive=%d nSqlExec=%d\\n\",\n"
    "      rc, zErr?zErr:\"(none)\", pOp->p4.z, db->nVdbeActive, (int)db->nSqlExec);\n"
    "  }\n"
)

new = before + anchor + after
s = s.replace(anchor, new)
open(dst, 'w').write(s)
print("patched (trace) ->", dst)
