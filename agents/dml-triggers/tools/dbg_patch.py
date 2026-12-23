#!/usr/bin/env python3
"""Instrument SQLite 3.53.0 for the CVE-2026-119374 secure-delete trace.
Apply to a copy of sqlite-amalgamation-3530000/sqlite3.c, then compile with the
COMMON flags of agents/apple-353/build.sh (THREADSAFE=0, -O1 -g).
Prints [F5READ] (rowid, nByte, nAlloc) in fts5DataRead and [SEC] (nPg before/after)
around the footer rewrite in fts5DoSecureDelete.
Usage: dbg_patch.py path/to/copy/of/sqlite3.c"""
import sys
p = sys.argv[1]
s = open(p).read()
a = '      i64 nAlloc = szData + nByte + FTS5_DATA_PADDING;\n      pRet = (Fts5Data*)sqlite3_malloc64(nAlloc);'
assert a in s
s = s.replace(a, '      i64 nAlloc = szData + nByte + FTS5_DATA_PADDING;\n      fprintf(stderr, "[F5READ] rowid=%lld nByte=%lld nAlloc=%lld\\n", (long long)iRowid, (long long)nByte, (long long)nAlloc);\n      pRet = (Fts5Data*)sqlite3_malloc64(nAlloc);', 1)
b = '    iPgIdx -= nShift;\n    nPg = iPgIdx;\n    fts5PutU16(&aPg[2], iPgIdx);\n\n    for(iIdx=0; iIdx<nIdx; /* no-op */){'
assert b in s
s = s.replace(b, '    fprintf(stderr, "[SEC] before: nPg=%d iPgIdx=%d nIdx=%d iOff=%d iNextOff=%d nShift=%d iDelKeyOff=%d bDel=%d\\n", nPg, iPgIdx, nIdx, iOff, iNextOff, nShift, iDelKeyOff, pSeg->bDel);\n    iPgIdx -= nShift;\n    nPg = iPgIdx;\n    fts5PutU16(&aPg[2], iPgIdx);\n\n    for(iIdx=0; iIdx<nIdx; /* no-op */){', 1)
c = '    if( iPgIdx==nPg && nIdx>0 && pSeg->iLeafPgno!=1 ){'
assert c in s
s = s.replace(c, '    fprintf(stderr, "[SEC] after: nPg=%d iPgIdx=%d nIdx=%d\\n", nPg, iPgIdx, nIdx);\n    if( iPgIdx==nPg && nIdx>0 && pSeg->iLeafPgno!=1 ){', 1)
open(p, 'w').write(s)
print("patched", p)
