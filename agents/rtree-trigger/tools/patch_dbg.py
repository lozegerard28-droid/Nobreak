#!/usr/bin/env python3
"""Patche une copie de sqlite3.c (3.53.0) pour tracer le deroulement du VACUUM.

Usage : python3 patch_dbg.py sqlite3.c sqlite3_dbg.c
Ajoute des fprintf(stderr, "@@ ...") sur end_of_vacuum, sqlite3BtreeClose(pDb->pBt),
sqlite3ResetAllSchemasOfConnection, sqlite3BtreeCloseCursor, sqlite3RollbackAll,
sqlite3VtabRollback, rtreeInit, sqlite3_blob_open.
"""
import sys

src, dst = sys.argv[1], sys.argv[2]
s = open(src).read()

def rep(old, new):
    global s
    assert old in s, old[:60]
    s = s.replace(old, new, 1)

rep('end_of_vacuum:\n  /* Restore the original value of db->flags */',
    'end_of_vacuum:\n  fprintf(stderr, "@@ end_of_vacuum rc=%d pDb=%p pBt=%p\\n", rc, (void*)pDb, pDb?(void*)pDb->pBt:0);\n  /* Restore the original value of db->flags */')
rep('  if( pDb ){\n    sqlite3BtreeClose(pDb->pBt);\n    pDb->pBt = 0;\n    pDb->pSchema = 0;\n  }',
    '  if( pDb ){\n    fprintf(stderr, "@@ closing vacuum btree Btree=%p\\n", (void*)pDb->pBt);\n    sqlite3BtreeClose(pDb->pBt);\n    fprintf(stderr, "@@ vacuum btree closed\\n");\n    pDb->pBt = 0;\n    pDb->pSchema = 0;\n  }')
rep('  sqlite3ResetAllSchemasOfConnection(db);\n\n  return rc;\n}\n\n#endif  /* SQLITE_OMIT_VACUUM',
    '  fprintf(stderr, "@@ before ResetAllSchemas\\n");\n  sqlite3ResetAllSchemasOfConnection(db);\n  fprintf(stderr, "@@ after ResetAllSchemas, returning rc=%d\\n", rc);\n\n  return rc;\n}\n\n#endif  /* SQLITE_OMIT_VACUUM')
rep('SQLITE_PRIVATE int sqlite3BtreeCloseCursor(BtCursor *pCur){\n  Btree *pBtree = pCur->pBtree;\n  if( pBtree ){\n    BtShared *pBt = pCur->pBt;\n    sqlite3BtreeEnter(pBtree);',
    'SQLITE_PRIVATE int sqlite3BtreeCloseCursor(BtCursor *pCur){\n  Btree *pBtree = pCur->pBtree;\n  if( pBtree ){\n    BtShared *pBt = pCur->pBt;\n    fprintf(stderr, "@@ BtreeCloseCursor pCur=%p pBtree=%p pBt=%p\\n", (void*)pCur, (void*)pBtree, (void*)pBt);\n    sqlite3BtreeEnter(pBtree);\n    fprintf(stderr, "@@ BtreeEnter done\\n");')
rep('SQLITE_PRIVATE void sqlite3RollbackAll(sqlite3 *db, int tripCode){\n  int i;\n  int inTrans = 0;\n  int schemaChange;',
    'SQLITE_PRIVATE void sqlite3RollbackAll(sqlite3 *db, int tripCode){\n  int i;\n  int inTrans = 0;\n  int schemaChange;\n  fprintf(stderr, "@@ RollbackAll enter tripCode=%d nVTrans=%d\\n", tripCode, db->nVTrans);')
rep('SQLITE_PRIVATE int sqlite3VtabRollback(sqlite3 *db){\n  callFinaliser(db, offsetof(sqlite3_module,xRollback));',
    'SQLITE_PRIVATE int sqlite3VtabRollback(sqlite3 *db){\n  fprintf(stderr, "@@ VtabRollback nVTrans=%d\\n", db->nVTrans);\n  callFinaliser(db, offsetof(sqlite3_module,xRollback));')
rep('  nDb = (int)strlen(argv[1]);\n  nName = (int)strlen(argv[2]);\n  pRtree = (Rtree *)sqlite3_malloc64',
    '  fprintf(stderr, "@@ rtreeInit isCreate=%d argv1=%s argv2=%s\\n", isCreate, argv[1], argv[2]);\n  nDb = (int)strlen(argv[1]);\n  nName = (int)strlen(argv[2]);\n  pRtree = (Rtree *)sqlite3_malloc64')

open(dst, 'w').write(s)
print("wrote", dst)
