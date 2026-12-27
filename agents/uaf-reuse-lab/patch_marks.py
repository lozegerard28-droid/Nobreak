#!/usr/bin/env python3
"""patch_marks.py -- copie de sqlite3.c 3.53.0 instrumentee pour uaf-reuse-lab.

Usage : patch_marks.py <sqlite3.c 3.53.0> <sqlite3_marks.c>

Ajoute :
  - la declaration `extern void nb_mark(const char *tag, void *p);` en tete ;
  - des appels nb_mark("...", pointeur) aux points cles :
      * sqlite3RunVacuum (entree, avant/apres sqlite3BtreeClose(pDb->pBt),
        avant/apres sqlite3ResetAllSchemasOfConnection) ;
      * sqlite3BtreeClose (entree, free BtShared, free Btree) ;
      * sqlite3BtreeEnter, sqlite3BtreeCloseCursor (avant/apres enter) ;
      * nodeBlobReset, rtreeEndTransaction, sqlite3_blob_close, sqlite3_finalize ;
      * callFinaliser (avant/apres x(p)), sqlite3VtabRollback/Commit/Sync ;
      * fts3RollbackMethod, fts5RollbackMethod ;
      * sqlite3RollbackAll, sqlite3VdbeHalt, sqlite3VdbeError, sqlite3BtreeRollback ;
      * sqlite3FreeIndex (entree, free), deleteTable (entree, lookup idxHash) ;
      * sqlite3CreateIndex (exit_create_index, insertion idxHash, collision) ;
      * sqlite3OomFault, sqlite3InitOne (apres exec, check, reset OOM) ;
      * sqlite3RunParser (avant sqlite3DeleteTable(pNewTable)) ;
      * sqlite3ResetAllSchemasOfConnection (entree, sortie).

Le harnais (harness.c) implemente nb_mark() et journalise, une fois "arme", chaque
allocation/liberation SQLite (A/F/R) avec un numero de sequence.
"""
import sys

src, dst = sys.argv[1], sys.argv[2]
s = open(src, encoding="utf-8", errors="surrogateescape").read()


def rep(old, new, count=1):
    global s
    n = s.count(old)
    assert n == count, (n, count, old[:90])
    s = s.replace(old, new, count)


# en-tete : insertion avant le premier commentaire (unique)
head = "** This file is an amalgamation of many separate C source files from SQLite"
assert s.count(head) == 1
s = "extern void nb_mark(const char *tag, void *p);\n" + s

# --- sqlite3RunVacuum -----------------------------------------------------
rep('  if( !db->autoCommit ){\n    sqlite3SetString(pzErrMsg, db, "cannot VACUUM from within a transaction");',
    '  nb_mark("vac:enter", 0);\n  if( !db->autoCommit ){\n    sqlite3SetString(pzErrMsg, db, "cannot VACUUM from within a transaction");')

rep('''  if( pDb ){
    sqlite3BtreeClose(pDb->pBt);
    pDb->pBt = 0;
    pDb->pSchema = 0;
  }''',
    '''  if( pDb ){
    nb_mark("vac:before_BtreeClose", pDb->pBt);
    sqlite3BtreeClose(pDb->pBt);
    nb_mark("vac:after_BtreeClose", 0);
    pDb->pBt = 0;
    pDb->pSchema = 0;
  }''')

rep('''  sqlite3ResetAllSchemasOfConnection(db);

  return rc;
}

#endif  /* SQLITE_OMIT_VACUUM && SQLITE_OMIT_ATTACH */''',
    '''  nb_mark("vac:before_ResetSchemas", 0);
  sqlite3ResetAllSchemasOfConnection(db);
  nb_mark("vac:after_ResetSchemas", 0);

  return rc;
}

#endif  /* SQLITE_OMIT_VACUUM && SQLITE_OMIT_ATTACH */''')

# --- Btree / BtShared -----------------------------------------------------
rep('SQLITE_PRIVATE int sqlite3BtreeClose(Btree *p){\n  BtShared *pBt = p->pBt;',
    'SQLITE_PRIVATE int sqlite3BtreeClose(Btree *p){\n  BtShared *pBt = p->pBt;\n  nb_mark("btree:close:enter", p); nb_mark("btree:close:enter_pBt", pBt);')

rep('    freeTempSpace(pBt);\n    sqlite3_free(pBt);\n  }',
    '    freeTempSpace(pBt);\n    nb_mark("btree:close:free_BtShared", pBt);\n    sqlite3_free(pBt);\n    nb_mark("btree:close:freed_BtShared", pBt);\n  }')

rep('''  sqlite3_free(p);
  return SQLITE_OK;
}

/*
** Change the "soft" limit on the number of pages in the cache.''',
    '''  nb_mark("btree:close:free_Btree", p);
  sqlite3_free(p);
  nb_mark("btree:close:freed_Btree", p);
  return SQLITE_OK;
}

/*
** Change the "soft" limit on the number of pages in the cache.''')

rep('SQLITE_PRIVATE void sqlite3BtreeEnter(Btree *p){\n  /* Some basic sanity checking on the Btree.',
    'SQLITE_PRIVATE void sqlite3BtreeEnter(Btree *p){\n  nb_mark("btree:enter", p);\n  /* Some basic sanity checking on the Btree.')

rep('''SQLITE_PRIVATE int sqlite3BtreeCloseCursor(BtCursor *pCur){
  Btree *pBtree = pCur->pBtree;
  if( pBtree ){
    BtShared *pBt = pCur->pBt;
    sqlite3BtreeEnter(pBtree);''',
    '''SQLITE_PRIVATE int sqlite3BtreeCloseCursor(BtCursor *pCur){
  Btree *pBtree = pCur->pBtree;
  if( pBtree ){
    BtShared *pBt = pCur->pBt;
    nb_mark("closecursor:enter", pCur);
    nb_mark("closecursor:pBtree", pBtree);
    nb_mark("closecursor:pBt", pBt);
    sqlite3BtreeEnter(pBtree);
    nb_mark("closecursor:after_enter", pBt);''')

rep('''SQLITE_PRIVATE int sqlite3BtreeRollback(Btree *p, int tripCode, int writeOnly){
  int rc;
  BtShared *pBt = p->pBt;
  MemPage *pPage1;''',
    '''SQLITE_PRIVATE int sqlite3BtreeRollback(Btree *p, int tripCode, int writeOnly){
  int rc;
  BtShared *pBt = p->pBt;
  MemPage *pPage1;
  nb_mark("btree:rollback", p);''')

# --- vtabs ----------------------------------------------------------------
rep('''      if( p ){
        int (*x)(sqlite3_vtab *);
        x = *(int (**)(sqlite3_vtab *))((char *)p->pModule + offset);
        if( x ) x(p);
      }''',
    '''      if( p ){
        int (*x)(sqlite3_vtab *);
        x = *(int (**)(sqlite3_vtab *))((char *)p->pModule + offset);
        nb_mark("finaliser:call", p);
        if( x ) x(p);
        nb_mark("finaliser:done", p);
      }''')

rep('SQLITE_PRIVATE int sqlite3VtabRollback(sqlite3 *db){\n  callFinaliser(db, offsetof(sqlite3_module,xRollback));',
    'SQLITE_PRIVATE int sqlite3VtabRollback(sqlite3 *db){\n  nb_mark("vtab:rollback", db);\n  callFinaliser(db, offsetof(sqlite3_module,xRollback));')

rep('SQLITE_PRIVATE int sqlite3VtabCommit(sqlite3 *db){\n  callFinaliser(db, offsetof(sqlite3_module,xCommit));',
    'SQLITE_PRIVATE int sqlite3VtabCommit(sqlite3 *db){\n  nb_mark("vtab:commit", db);\n  callFinaliser(db, offsetof(sqlite3_module,xCommit));')

rep('''SQLITE_PRIVATE int sqlite3VtabSync(sqlite3 *db, Vdbe *p){
  int i;
  int rc = SQLITE_OK;
  VTable **aVTrans = db->aVTrans;''',
    '''SQLITE_PRIVATE int sqlite3VtabSync(sqlite3 *db, Vdbe *p){
  int i;
  int rc = SQLITE_OK;
  VTable **aVTrans = db->aVTrans;
  nb_mark("vtab:sync", db);''')

rep('''static int rtreeEndTransaction(sqlite3_vtab *pVtab){
  Rtree *pRtree = (Rtree *)pVtab;
  pRtree->inWrTrans = 0;''',
    '''static int rtreeEndTransaction(sqlite3_vtab *pVtab){
  Rtree *pRtree = (Rtree *)pVtab;
  nb_mark("rtree:endtx", pVtab);
  pRtree->inWrTrans = 0;''')

rep('''static void nodeBlobReset(Rtree *pRtree){
  sqlite3_blob *pBlob = pRtree->pNodeBlob;
  pRtree->pNodeBlob = 0;''',
    '''static void nodeBlobReset(Rtree *pRtree){
  sqlite3_blob *pBlob = pRtree->pNodeBlob;
  nb_mark("rtree:nodeBlobReset", pBlob);
  pRtree->pNodeBlob = 0;''')

rep('''SQLITE_API int sqlite3_blob_close(sqlite3_blob *pBlob){
  Incrblob *p = (Incrblob *)pBlob;
  int rc;
  sqlite3 *db;''',
    '''SQLITE_API int sqlite3_blob_close(sqlite3_blob *pBlob){
  Incrblob *p = (Incrblob *)pBlob;
  int rc;
  sqlite3 *db;
  nb_mark("blob:close", pBlob);''')

rep('''SQLITE_API int sqlite3_finalize(sqlite3_stmt *pStmt){
  int rc;
  if( pStmt==0 ){''',
    '''SQLITE_API int sqlite3_finalize(sqlite3_stmt *pStmt){
  int rc;
  nb_mark("finalize", pStmt);
  if( pStmt==0 ){''')

rep('''static int fts3RollbackMethod(sqlite3_vtab *pVtab){
  Fts3Table *p = (Fts3Table*)pVtab;''',
    '''static int fts3RollbackMethod(sqlite3_vtab *pVtab){
  Fts3Table *p = (Fts3Table*)pVtab;
  nb_mark("fts3:rollback", pVtab);''')

rep('''static int fts5RollbackMethod(sqlite3_vtab *pVtab){
  int rc;
  Fts5FullTable *pTab = (Fts5FullTable*)pVtab;''',
    '''static int fts5RollbackMethod(sqlite3_vtab *pVtab){
  int rc;
  Fts5FullTable *pTab = (Fts5FullTable*)pVtab;
  nb_mark("fts5:rollback", pVtab);''')

# --- rollback / halt / erreurs -------------------------------------------
rep('''SQLITE_PRIVATE void sqlite3RollbackAll(sqlite3 *db, int tripCode){
  int i;
  int inTrans = 0;
  int schemaChange;''',
    '''SQLITE_PRIVATE void sqlite3RollbackAll(sqlite3 *db, int tripCode){
  int i;
  int inTrans = 0;
  int schemaChange;
  nb_mark("rollbackall", db);''')

rep('''SQLITE_PRIVATE int sqlite3VdbeHalt(Vdbe *p){
  int rc;                         /* Used to store transient return codes */
  sqlite3 *db = p->db;''',
    '''SQLITE_PRIVATE int sqlite3VdbeHalt(Vdbe *p){
  int rc;                         /* Used to store transient return codes */
  sqlite3 *db = p->db;
  nb_mark("vdbehalt", p);''')

rep('''SQLITE_PRIVATE void sqlite3VdbeError(Vdbe *p, const char *zFormat, ...){
  va_list ap;''',
    '''SQLITE_PRIVATE void sqlite3VdbeError(Vdbe *p, const char *zFormat, ...){
  va_list ap;
  nb_mark("vdbeerror", p);''')

# --- Index / schema -------------------------------------------------------
rep('''SQLITE_PRIVATE void sqlite3FreeIndex(sqlite3 *db, Index *p){
#ifndef SQLITE_OMIT_ANALYZE''',
    '''SQLITE_PRIVATE void sqlite3FreeIndex(sqlite3 *db, Index *p){
  nb_mark("freeindex:enter", p);
#ifndef SQLITE_OMIT_ANALYZE''')

rep('''  sqlite3DbFree(db, p);
}

/*
** For the index called zIdxName which is found in the database iDb,''',
    '''  nb_mark("freeindex:free", p);
  sqlite3DbFree(db, p);
  nb_mark("freeindex:freed", p);
}

/*
** For the index called zIdxName which is found in the database iDb,''')

rep('''static void SQLITE_NOINLINE deleteTable(sqlite3 *db, Table *pTable){
  Index *pIndex, *pNext;''',
    '''static void SQLITE_NOINLINE deleteTable(sqlite3 *db, Table *pTable){
  Index *pIndex, *pNext;
  nb_mark("deletetable:enter", pTable);''')

rep('''      char *zName = pIndex->zName;
      TESTONLY ( Index *pOld = ) sqlite3HashInsert(
         &pIndex->pSchema->idxHash, zName, 0
      );''',
    '''      char *zName = pIndex->zName;
      nb_mark("deletetable:idx_lookup", pIndex);
      TESTONLY ( Index *pOld = ) sqlite3HashInsert(
         &pIndex->pSchema->idxHash, zName, 0
      );
      nb_mark("deletetable:idx_lookup_done", pIndex);''')

rep('''SQLITE_PRIVATE void *sqlite3OomFault(sqlite3 *db){
  if( db->mallocFailed==0 && db->bBenignMalloc==0 ){''',
    '''SQLITE_PRIVATE void *sqlite3OomFault(sqlite3 *db){
  nb_mark("oomfault", db);
  if( db->mallocFailed==0 && db->bBenignMalloc==0 ){''')

rep('''/* Clean up before exiting */
exit_create_index:
  if( pIndex ) sqlite3FreeIndex(db, pIndex);''',
    '''/* Clean up before exiting */
exit_create_index:
  nb_mark("createindex:exit", pIndex);
  if( pIndex ) sqlite3FreeIndex(db, pIndex);''')

rep('''      p = sqlite3HashInsert(&pIndex->pSchema->idxHash,
          pIndex->zName, pIndex);
      if( p ){''',
    '''      nb_mark("createindex:hashinsert", pIndex);
      p = sqlite3HashInsert(&pIndex->pSchema->idxHash,
          pIndex->zName, pIndex);
      nb_mark(p ? "createindex:collision" : "createindex:no_collision", p);
      if( p ){''')

rep('''      db->xAuth = 0;
#endif
      rc = sqlite3_exec(db, zSql, sqlite3InitCallback, &initData, 0);
#ifndef SQLITE_OMIT_AUTHORIZATION
      db->xAuth = xAuth;''',
    '''      db->xAuth = 0;
#endif
      rc = sqlite3_exec(db, zSql, sqlite3InitCallback, &initData, 0);
      nb_mark("initone:after_exec", 0);
#ifndef SQLITE_OMIT_AUTHORIZATION
      db->xAuth = xAuth;''')

rep('''  if( db->mallocFailed ){
    rc = SQLITE_NOMEM_BKPT;
    sqlite3ResetAllSchemasOfConnection(db);
    pDb = &db->aDb[iDb];
  }else''',
    '''  nb_mark("initone:check", 0);
  if( db->mallocFailed ){
    rc = SQLITE_NOMEM_BKPT;
    nb_mark("initone:oom_reset", 0);
    sqlite3ResetAllSchemasOfConnection(db);
    pDb = &db->aDb[iDb];
  }else''')

rep('''  if( pParse->pNewTable && !IN_SPECIAL_PARSE ){
    /* If the pParse->declareVtab flag is set, do not delete any table''',
    '''  nb_mark("parser:before_deleteNewTable", pParse->pNewTable);
  if( pParse->pNewTable && !IN_SPECIAL_PARSE ){
    /* If the pParse->declareVtab flag is set, do not delete any table''')

rep('''SQLITE_PRIVATE void sqlite3ResetAllSchemasOfConnection(sqlite3 *db){
  int i;
  sqlite3BtreeEnterAll(db);''',
    '''SQLITE_PRIVATE void sqlite3ResetAllSchemasOfConnection(sqlite3 *db){
  int i;
  nb_mark("resetallschemas:enter", db);
  sqlite3BtreeEnterAll(db);''')

rep('''  if( db->nSchemaLock==0 ){
    sqlite3CollapseDatabaseArray(db);
  }
}

/*
** This routine is called when a commit occurs.
*/''',
    '''  if( db->nSchemaLock==0 ){
    sqlite3CollapseDatabaseArray(db);
  }
  nb_mark("resetallschemas:exit", db);
}

/*
** This routine is called when a commit occurs.
*/''')

open(dst, "w", encoding="utf-8", errors="surrogateescape").write(s)
print("wrote", dst, len(s))
