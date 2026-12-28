#!/usr/bin/env python3
"""patch_edge.py SRC DST

Apply to a copy of the SQLite 3.53.0 amalgamation (sqlite3.c) the two
corrupt-schema hardening fixes of 2026-12-22 (bugs/forumpost/4627439da5,
items 4 and 2; control build only):

  - 5f020403f0 / fossil 499b11e315f1bf (item 4): FTS4 content= column names
      read with SQLITE_PREPARE_FROM_DDL in fts3ContentColumns().
  - b44d57ea37 / fossil b4d8057199453f (item 2): R-Tree
      getIntFromStmt() -> SQLITE_PREPARE_NO_VTAB;
      rtreeQueryStat1() -> SQLITE_PREPARE_FROM_DDL;
      rtreeCheckPrepare() gains a bVtab argument: NO_VTAB for every
      shadow-table statement, bVtab only for the rtree table itself.
  (geopoly.c is not compiled in this amalgamation build.)

Item 1/3 (7e4e637d65, ORDER BY rank / fts5vocab) is not patched here: it is
already covered by agents/rank-directonly/fix.patch.
Item 75f378385c concerns the 3.55.0 schema-reset deferral (bPendingSchemaReset
does not exist in 3.53.0) -> not applicable, nothing to patch.
"""
import sys

def main():
    src, dst = sys.argv[1], sys.argv[2]
    s = open(src, encoding="utf-8", errors="surrogateescape").read()

    def rep(old, new, n=1):
        nonlocal s
        c = s.count(old)
        assert c == n, (c, n, old[:90])
        s = s.replace(old, new)

    # --- item 4: FTS4 content= (fts3ContentColumns) ---
    rep("""  zSql = sqlite3_mprintf("SELECT * FROM %Q.%Q", zDb, zTbl);
  if( !zSql ){
    rc = SQLITE_NOMEM;
  }else{
    rc = sqlite3_prepare(db, zSql, -1, &pStmt, 0);
    if( rc!=SQLITE_OK ){
      sqlite3Fts3ErrMsg(pzErr, "%s", sqlite3_errmsg(db));
    }
  }
""",
        """  zSql = sqlite3_mprintf("SELECT * FROM %Q.%Q", zDb, zTbl);
  if( !zSql ){
    rc = SQLITE_NOMEM;
  }else{
    rc = sqlite3_prepare_v3(db, zSql, -1, SQLITE_PREPARE_FROM_DDL, &pStmt, 0);
    if( rc!=SQLITE_OK ){
      sqlite3Fts3ErrMsg(pzErr, "%s", sqlite3_errmsg(db));
    }
  }
""")

    # --- item 2a: rtreeQueryStat1 -> FROM_DDL ---
    rep("""  zSql = sqlite3_mprintf(zFmt, pRtree->zDb, pRtree->zName);
  if( zSql==0 ){
    rc = SQLITE_NOMEM;
  }else{
    rc = sqlite3_prepare_v2(db, zSql, -1, &p, 0);
""",
        """  zSql = sqlite3_mprintf(zFmt, pRtree->zDb, pRtree->zName);
  if( zSql==0 ){
    rc = SQLITE_NOMEM;
  }else{
    /* The schema might make sqlite_stat1 a view or virtual table, so
    ** prepare the statement as if it came from the schema */
    rc = sqlite3_prepare_v3(db, zSql, -1, SQLITE_PREPARE_FROM_DDL, &p, 0);
""")

    # --- item 2b: getIntFromStmt -> NO_VTAB ---
    rep("""  int rc = SQLITE_NOMEM;
  if( zSql ){
    sqlite3_stmt *pStmt = 0;
    rc = sqlite3_prepare_v2(db, zSql, -1, &pStmt, 0);
""",
        """  int rc = SQLITE_NOMEM;
  if( zSql ){
    sqlite3_stmt *pStmt = 0;
    /* The shadow tables must not be virtual tables */
    rc = sqlite3_prepare_v3(db, zSql, -1, SQLITE_PREPARE_NO_VTAB, &pStmt, 0);
""")

    # --- item 2c: rtreeCheckPrepare -> bVtab argument ---
    rep("""static sqlite3_stmt *rtreeCheckPrepare(
  RtreeCheck *pCheck,             /* RtreeCheck object */
  const char *zFmt, ...           /* Format string and trailing args */
){""",
        """static sqlite3_stmt *rtreeCheckPrepare(
  RtreeCheck *pCheck,             /* RtreeCheck object */
  int bVtab,                      /* True to allow virtual tables */
  const char *zFmt, ...           /* Format string and trailing args */
){""")
    rep("""      pCheck->rc = sqlite3_prepare_v2(pCheck->db, z, -1, &pRet, 0);
""",
        """      pCheck->rc = sqlite3_prepare_v3(pCheck->db, z, -1,
          bVtab ? 0 : SQLITE_PREPARE_NO_VTAB, &pRet, 0
      );
""")
    rep("""    pCheck->pGetNode = rtreeCheckPrepare(pCheck,
        "SELECT data FROM %Q.'%q_node' WHERE nodeno=?",
""",
        """    pCheck->pGetNode = rtreeCheckPrepare(pCheck, 0,
        "SELECT data FROM %Q.'%q_node' WHERE nodeno=?",
""")
    rep("""    pCheck->aCheckMapping[bLeaf] = rtreeCheckPrepare(pCheck,
        azSql[bLeaf], """,
        """    pCheck->aCheckMapping[bLeaf] = rtreeCheckPrepare(pCheck, 0,
        azSql[bLeaf], """)
    rep("""    pCount = rtreeCheckPrepare(pCheck, "SELECT count(*) FROM %Q.'%q%s'",""",
        """    pCount = rtreeCheckPrepare(pCheck, 0, "SELECT count(*) FROM %Q.'%q%s'",""")
    rep("""  pStmt = rtreeCheckPrepare(&check, "SELECT * FROM %Q.'%q_rowid'", zDb, zTab);""",
        """  pStmt = rtreeCheckPrepare(&check, 0, "SELECT * FROM %Q.'%q_rowid'",
                            zDb, zTab);""")
    rep("""  pStmt = rtreeCheckPrepare(&check, "SELECT * FROM %Q.%Q", zDb, zTab);""",
        """  pStmt = rtreeCheckPrepare(&check, 1, "SELECT * FROM %Q.%Q", zDb, zTab);""")

    open(dst, "w", encoding="utf-8", errors="surrogateescape").write(s)
    print("patched", dst)

if __name__ == "__main__":
    main()
