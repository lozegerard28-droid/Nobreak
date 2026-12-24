/* rank-directonly lab harness: FTS5 ORDER BY rank function invocation
** SQLite 3.53.0 / 3.54.0, Apple-like options, lab only (no device).
** Usage: rd353|rd354 <tok:on|off> <ts:ts1|ts0> <def:def1|def0>
*/
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "sqlite3.h"

static int nDfunc = 0;
static void dfunc(sqlite3_context *ctx, int n, sqlite3_value **argv){
  (void)n; (void)argv;
  nDfunc++;
  sqlite3_result_int(ctx, 1);
}

static sqlite3 *db;
static void run(const char *label, const char *sql){
  int rc; sqlite3_stmt *st = 0;
  printf("\n== %s ==\nSQL: %s\n", label, sql);
  rc = sqlite3_prepare_v2(db, sql, -1, &st, 0);
  if( rc!=SQLITE_OK ){
    printf("prepare rc=%d (%s) err=[%s]\n", rc, sqlite3_errstr(rc), sqlite3_errmsg(db));
    return;
  }
  while( (rc = sqlite3_step(st))==SQLITE_ROW ){
    int i, nc = sqlite3_column_count(st);
    printf("row:");
    for(i=0;i<nc;i++){
      const unsigned char *t = sqlite3_column_text(st, i);
      printf(" [%s]", t ? (const char*)t : "NULL");
    }
    printf("\n");
  }
  if( rc!=SQLITE_DONE ){
    printf("step rc=%d ext=%d (%s) err=[%s]\n", rc, sqlite3_extended_errcode(db),
           sqlite3_errstr(rc), sqlite3_errmsg(db));
  } else {
    printf("done rc=0\n");
  }
  sqlite3_finalize(st);
}

int main(int argc, char **argv){
  int flag = (argc>1 && strcmp(argv[1],"on")==0) ? 1 : 0;
  int ts   = (argc>2 && strcmp(argv[2],"ts0")==0) ? 0 : 1;
  int def  = (argc>3 && strcmp(argv[3],"def0")==0) ? 0 : 1;
  int cur = 0;
  sqlite3_open(":memory:", &db);
  sqlite3_db_config(db, SQLITE_DBCONFIG_ENABLE_FTS3_TOKENIZER, flag, &cur);
  sqlite3_db_config(db, SQLITE_DBCONFIG_TRUSTED_SCHEMA, ts, &cur);
  sqlite3_db_config(db, SQLITE_DBCONFIG_DEFENSIVE, def, &cur);
  printf("version=%s\n", sqlite3_libversion());
  printf("config: fts3_tokenizer=%d trusted_schema=%d defensive=%d\n", flag, ts, def);
  sqlite3_create_function_v2(db, "dfunc", -1,
      SQLITE_UTF8|SQLITE_DIRECTONLY, 0, dfunc, 0, 0, 0);

  /* A. top-level DIRECTONLY dfunc: allowed */
  nDfunc = 0;
  run("A top-level DIRECTONLY dfunc(1)", "SELECT dfunc(1)");
  printf(">>> dfunc call count = %d\n", nDfunc);

  /* B. FTS5 table + rank = dfunc(): ORDER BY rank invokes it */
  run("B1 setup ft", "CREATE VIRTUAL TABLE ft USING fts5(x)");
  run("B2 insert", "INSERT INTO ft VALUES('a b'),('a c'),('a d')");
  run("B3 set rank dfunc()", "INSERT INTO ft(ft, rank) VALUES('rank', 'dfunc()')");
  run("B4 dump ft_config", "SELECT * FROM ft_config");
  nDfunc = 0;
  run("B5 ORDER BY rank with rank=dfunc()", "SELECT rowid FROM ft WHERE ft MATCH 'a' ORDER BY rank");
  printf(">>> dfunc call count = %d\n", nDfunc);

  /* C. control: rank column path rejects non-aux function */
  nDfunc = 0;
  run("C SELECT rowid, rank (control)", "SELECT rowid, rank FROM ft WHERE ft MATCH 'a'");
  printf(">>> dfunc call count = %d\n", nDfunc);

  /* D. trigger: direct call of DIRECTONLY function -> expected unsafe use */
  run("D1 sink", "CREATE TABLE sink(v)");
  run("D2 go", "CREATE TABLE go(x)");
  run("D3 trigger direct dfunc()", "CREATE TRIGGER tr_direct AFTER INSERT ON go BEGIN INSERT INTO sink VALUES(dfunc()); END");
  run("D4 fire trigger direct", "INSERT INTO go VALUES(1)");

  /* E. trigger: ORDER BY rank -> internal prepare bypasses FROM_DDL ? */
  run("E1 drop tr_direct", "DROP TRIGGER tr_direct");
  run("E2 delete sink", "DELETE FROM sink");
  run("E3 trigger rank", "CREATE TRIGGER tr_rank AFTER INSERT ON go BEGIN INSERT INTO sink SELECT rowid FROM ft WHERE ft MATCH 'a' ORDER BY rank; END");
  nDfunc = 0;
  run("E4 fire trigger rank", "INSERT INTO go VALUES(1)");
  printf(">>> dfunc call count = %d\n", nDfunc);
  run("E5 sink rows", "SELECT v FROM sink");

  /* F. rank = fts3_tokenizer on FTS5 table named 'simple' */
  run("F1 create simple", "CREATE VIRTUAL TABLE simple USING fts5(x)");
  run("F2 insert", "INSERT INTO simple VALUES('a b'),('a c')");
  run("F3 set rank fts3_tokenizer()", "INSERT INTO simple(simple, rank) VALUES('rank', 'fts3_tokenizer()')");
  run("F4 direct hex(fts3_tokenizer('simple'))", "SELECT hex(fts3_tokenizer('simple'))");
  run("F5 ORDER BY rank -> fts3_tokenizer(hidden col)", "SELECT rowid FROM simple WHERE simple MATCH 'a' ORDER BY rank");

#define SETRANK(v) do { \
    char zq[512]; sqlite3_stmt *sq = 0; \
    snprintf(zq, sizeof(zq), "INSERT INTO simple(simple, rank) VALUES('rank', ?)"); \
    sqlite3_prepare_v2(db, zq, -1, &sq, 0); \
    sqlite3_bind_text(sq, 1, v, -1, SQLITE_TRANSIENT); \
    { int rcx = sqlite3_step(sq); if( rcx!=SQLITE_DONE ) printf("SETRANK(%s) rc=%d err=[%s]\n", v, rcx, sqlite3_errmsg(db)); } \
    sqlite3_finalize(sq); \
  } while(0)
#define QR(label) run(label, "SELECT rowid FROM simple WHERE simple MATCH 'a' ORDER BY rank")

  SETRANK("fts3_tokenizer(X'4142')");
  QR("F6 rank args fts3_tokenizer(X'4142') 2 args");
  run("F6b cfg", "SELECT * FROM simple_config");
  SETRANK("json_extract('x')");
  QR("F7 rank args json_extract('x')");
  SETRANK("printf('%d', 77)");
  QR("F8 rank args printf('%d', 77)");
  SETRANK("fts3_tokenizer(?)");
  QR("F9 rank args '?'");
  SETRANK("json_extract('x') -- ");
  QR("F10 injection attempt in rank args");
  SETRANK("fts3_tokenizer('simple')");
  QR("F11 rank args fts3_tokenizer('simple') text arg");
  SETRANK("bm25(10.0)");
  QR("F12 control bm25(10.0)");

  sqlite3_close(db);
  return 0;
}
