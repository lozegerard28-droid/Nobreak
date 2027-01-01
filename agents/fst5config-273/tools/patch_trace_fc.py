#!/usr/bin/env python3
"""patch_trace_fc.py - add lab traces to sqlite3_xz.c (3.54.0 already patched by
patch_sim_xz.py) for fst5config-273.

Traces (stderr, prefix "FC "):
  FC FREEVTAB pTab=%p pConfig=%p      fts5FreeVtab entry
  FC CONFIGFREE pConfig=%p            sqlite3Fts5ConfigFree entry
  FC INITVTAB pTab=%p pConfig=%p      fts5InitVtab exit (rc=OK)
  FC CONCAT80 z=%p n=79               concatFuncCore allocation of 79+1 bytes
  FC XDISCONNECT p=%p                 sqlite3VtabUnlock -> xDisconnect
  FC RESETALL db=%p                   sqlite3ResetAllSchemasOfConnection
  FC VACUUM begin / FC VACUUM end rc  sqlite3RunVacuum
Lab only; Linux x86_64; no iPhone test (directive COM.md d367d03).
Usage: patch_trace_fc.py <sqlite3_xz.c> <out.c>
"""
import pathlib
import sys

src = pathlib.Path(sys.argv[1])
dst = pathlib.Path(sys.argv[2])
s = src.read_text()

def rep(old, new):
    global s
    n = s.count(old)
    assert n == 1, (n, old[:100])
    s = s.replace(old, new)

rep(
    "static void fts5FreeVtab(Fts5FullTable *pTab){\n  if( pTab ){\n",
    "static void fts5FreeVtab(Fts5FullTable *pTab){\n  if( pTab ){\n"
    "    fprintf(stderr, \"FC FREEVTAB pTab=%p pConfig=%p\\n\", (void*)pTab, (void*)pTab->p.pConfig);\n",
)

rep(
    "static void sqlite3Fts5ConfigFree(Fts5Config *pConfig){\n  if( pConfig ){\n    int i;\n",
    "static void sqlite3Fts5ConfigFree(Fts5Config *pConfig){\n  if( pConfig ){\n    int i;\n"
    "    fprintf(stderr, \"FC CONFIGFREE pConfig=%p\\n\", (void*)pConfig);\n",
)

rep(
    "  }else if( bCreate ){\n    fts5CheckTransactionState(pTab, FTS5_BEGIN, 0);\n  }\n  *ppVTab = (sqlite3_vtab*)pTab;\n",
    "  }else if( bCreate ){\n    fts5CheckTransactionState(pTab, FTS5_BEGIN, 0);\n  }\n"
    "  if( rc==SQLITE_OK ) fprintf(stderr, \"FC INITVTAB pTab=%p pConfig=%p\\n\", (void*)pTab, (void*)(pTab?pTab->p.pConfig:0));\n"
    "  *ppVTab = (sqlite3_vtab*)pTab;\n",
)

rep(
    "  z = sqlite3_malloc64(n+1);\n  if( z==0 ){\n",
    "  z = sqlite3_malloc64(n+1);\n"
    "  if( n==79 ) fprintf(stderr, \"FC CONCAT80 z=%p n=%lld\\n\", (void*)z, (long long)n);\n"
    "  if( z==0 ){\n",
)

rep(
    "  pVTab->nRef--;\n  if( pVTab->nRef==0 ){\n    sqlite3_vtab *p = pVTab->pVtab;\n    if( p ){\n      p->pModule->xDisconnect(p);\n",
    "  pVTab->nRef--;\n  if( pVTab->nRef==0 ){\n    sqlite3_vtab *p = pVTab->pVtab;\n    if( p ){\n"
    "      fprintf(stderr, \"FC XDISCONNECT p=%p\\n\", (void*)p);\n"
    "      p->pModule->xDisconnect(p);\n",
)

rep(
    "#include \"xz_sim.h\"\n",
    "#include \"xz_sim.h\"\nint fc_reset_seen = 0;\n",
)

rep(
    "SQLITE_PRIVATE void sqlite3ResetAllSchemasOfConnection(sqlite3 *db){\n  int i;\n",
    "SQLITE_PRIVATE void sqlite3ResetAllSchemasOfConnection(sqlite3 *db){\n  int i;\n"
    "  fprintf(stderr, \"FC RESETALL db=%p\\n\", (void*)db); fc_reset_seen = 1;\n",
)

rep(
    "  p = SQLITE_MALLOC( nByte );\n  if( p==0 ){\n    testcase( sqlite3GlobalConfig.xLog!=0 );\n",
    "  p = SQLITE_MALLOC( nByte );\n"
    "  if( fc_reset_seen && nByte>=64 && nByte<=96 ) fprintf(stderr, \"FC POSTMALLOC n=%d p=%p\\n\", nByte, p);\n"
    "  if( p==0 ){\n    testcase( sqlite3GlobalConfig.xLog!=0 );\n",
)

rep(
    "  if( !db->autoCommit ){\n    sqlite3SetString(pzErrMsg, db, \"cannot VACUUM from within a transaction\");\n",
    "  fprintf(stderr, \"FC VACUUM begin db=%p iDb=%d\\n\", (void*)db, iDb);\n"
    "  if( !db->autoCommit ){\n    sqlite3SetString(pzErrMsg, db, \"cannot VACUUM from within a transaction\");\n",
)

rep(
    "  sqlite3ResetAllSchemasOfConnection(db);\n\n  return rc;\n}\n",
    "  sqlite3ResetAllSchemasOfConnection(db);\n"
    "  fprintf(stderr, \"FC VACUUM end rc=%d\\n\", rc);\n\n  return rc;\n}\n",
)

dst.write_text(s)
print("wrote", dst, len(s))
