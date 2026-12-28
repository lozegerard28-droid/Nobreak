/*
** t_edge.c - lab reproductions of the two "corrupt schema" hardening items of
** 2026-12-22 (bugs/forumpost/4627439da5 items 4 and 2):
**   edge4 : FTS4 with content=<virtual table>  (fix 5f020403f0 / 499b11e315f1)
**   edge2 : R-Tree shadow tables as virtual tables, sqlite_stat1 as vtable
**           (fix b44d57ea37 / b4d805719945)
** Uses the local test module vtlog (tools/vtlog.c) in place of the TCL
** 'vtablog' extension.  Expected on a build WITHOUT the fix (3.53.0/3.54.0/
** 3.55.0) and WITH the fix (sqlite3_353_edge.c).
**
** usage: t_edge <edge4|edge2|inode> <workdir>
*/
#include "sqlite3.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

int vtlog_register(sqlite3 *db);
void vtlog_reset(void);
const char *vtlog_log(void);

static void execsql(sqlite3 *db, const char *sql, const char *tag){
  char *err = 0;
  int rc = sqlite3_exec(db, sql, 0, 0, &err);
  if( rc ) fprintf(stderr, "[%s] exec rc=%d err=%s\n", tag, rc, err ? err : "(null)");
  sqlite3_free(err);
}
static void say(const char *label, int rc, const char *msg, int nrow, const char *log){
  printf("Q %-24s rc=%d msg=%s rows=%d log=[%s]\n", label, rc, (rc && msg) ? msg : "", nrow, log);
  fflush(stdout);
}
static void tryq(sqlite3 *db, const char *label, const char *sql){
  sqlite3_stmt *p = 0;
  int nrow = 0, rc, steprc = SQLITE_DONE, frc;
  vtlog_reset();
  rc = sqlite3_prepare_v2(db, sql, -1, &p, 0);
  if( rc==SQLITE_OK ){
    while( (steprc = sqlite3_step(p))==SQLITE_ROW ) nrow++;
  }
  frc = p ? sqlite3_finalize(p) : 0;
  if( rc==SQLITE_OK && steprc!=SQLITE_DONE && steprc!=SQLITE_ROW ) rc = steprc;
  if( rc==SQLITE_OK && frc!=SQLITE_OK ) rc = frc;
  say(label, rc, sqlite3_errmsg(db), nrow, vtlog_log());
}
static void tryexec(sqlite3 *db, const char *label, const char *sql){
  char *err = 0;
  vtlog_reset();
  int rc = sqlite3_exec(db, sql, 0, 0, &err);
  say(label, rc, err ? err : sqlite3_errmsg(db), 0, vtlog_log());
  sqlite3_free(err);
}
static void cfg(sqlite3 *db, int trusted){
  sqlite3_db_config(db, SQLITE_DBCONFIG_DEFENSIVE, 1, 0);
  sqlite3_db_config(db, SQLITE_DBCONFIG_TRUSTED_SCHEMA, trusted, 0);
}

/* ---------- item 4: FTS4 content=<virtual table> ---------- */
static int edge4(const char *dir){
  char path[1024];
  sqlite3 *db = 0;
  int t, rc;
  snprintf(path, sizeof(path), "%s/edge4.db", dir);
  remove(path);
  rc = sqlite3_open(path, &db);
  if( rc ){ fprintf(stderr, "open: %s\n", sqlite3_errmsg(db)); return 1; }
  vtlog_register(db);
  sqlite3_db_config(db, SQLITE_DBCONFIG_TRUSTED_SCHEMA, 1, 0);
  execsql(db, "CREATE VIRTUAL TABLE lg USING vtlog(schema='CREATE TABLE x(a,b)', rows=1)", "b1");
  execsql(db, "CREATE VIRTUAL TABLE f1 USING fts4(content=lg)", "b2");
  execsql(db, "CREATE VIRTUAL TABLE f2 USING fts4(content=lg)", "b3");
  execsql(db, "CREATE VIEW v1 AS SELECT * FROM f1", "b4");
  execsql(db, "CREATE VIEW v2 AS SELECT * FROM f2", "b5");
  execsql(db, "PRAGMA writable_schema=1", "b6");
  execsql(db, "UPDATE sqlite_schema SET sql=replace(sql,'content=lg','content=dbstat') WHERE name='f2'", "b7");
  sqlite3_close(db);

  for(t=0; t<=1; t++){
    fprintf(stderr, "== edge4 trusted_schema=%d\n", t);
    rc = sqlite3_open(path, &db);
    if( rc ){ fprintf(stderr, "open: %s\n", sqlite3_errmsg(db)); return 1; }
    vtlog_register(db);
    cfg(db, t);
    tryq(db, "t4.v1 WHERE 0", "SELECT * FROM v1 WHERE 0");
    tryq(db, "t4.v2 WHERE 0", "SELECT * FROM v2 WHERE 0");
    tryq(db, "t4.table_info(f2)", "PRAGMA table_info(f2)");
    sqlite3_close(db);
  }
  return 0;
}

/* ---------- item 2: R-Tree shadow tables / sqlite_stat1 as vtabs ---------- */
static int edge2(const char *dir){
  char path[1024];
  sqlite3 *db = 0;
  int t, rc;
  snprintf(path, sizeof(path), "%s/edge2.db", dir);
  remove(path);
  rc = sqlite3_open(path, &db);
  if( rc ){ fprintf(stderr, "open: %s\n", sqlite3_errmsg(db)); return 1; }
  vtlog_register(db);
  sqlite3_db_config(db, SQLITE_DBCONFIG_TRUSTED_SCHEMA, 1, 0);
  execsql(db, "CREATE VIRTUAL TABLE r1 USING rtree(id, x0, x1)", "b1");
  execsql(db, "INSERT INTO r1 VALUES(1, 0, 1)", "b2");
  execsql(db, "CREATE VIEW v1r AS SELECT id FROM r1", "b3");
  execsql(db, "CREATE VIRTUAL TABLE r2 USING rtree(id, x0, x1)", "b4");
  execsql(db, "INSERT INTO r2 VALUES(2, 0, 1)", "b5");
  execsql(db, "CREATE VIEW v2r AS SELECT id FROM r2", "b6");
  execsql(db, "CREATE TABLE stat(tbl, idx, stat)", "b7");
  execsql(db, "PRAGMA writable_schema=ON", "b8");
  execsql(db, "UPDATE sqlite_schema SET rootpage=0, sql="
              "'CREATE VIRTUAL TABLE r1_node USING vtlog(schema=''CREATE TABLE x(nodeno,data)'', rows=1)'"
              " WHERE name='r1_node'", "b9");
  execsql(db, "UPDATE sqlite_schema SET rootpage=0, name='sqlite_stat1', tbl_name='sqlite_stat1', sql="
              "'CREATE VIRTUAL TABLE sqlite_stat1 USING vtlog(schema=''CREATE TABLE x(tbl,idx,stat)'', rows=1)'"
              " WHERE name='stat'", "b10");
  sqlite3_close(db);

  for(t=0; t<=1; t++){
    fprintf(stderr, "== edge2 trusted_schema=%d\n", t);
    rc = sqlite3_open(path, &db);
    if( rc ){ fprintf(stderr, "open: %s\n", sqlite3_errmsg(db)); return 1; }
    vtlog_register(db);
    cfg(db, t);
    tryq(db, "t2.1 SELECT * FROM v1r", "SELECT * FROM v1r");
    tryq(db, "t2.2 rtreecheck('r1')", "SELECT rtreecheck('r1')");
    tryexec(db, "t2.3 integrity_check", "PRAGMA integrity_check");
    sqlite3_close(db);

    rc = sqlite3_open(path, &db);
    if( rc ){ fprintf(stderr, "open: %s\n", sqlite3_errmsg(db)); return 1; }
    vtlog_register(db);
    cfg(db, t);
    tryq(db, "t2.4 SELECT * FROM v2r", "SELECT * FROM v2r");
    sqlite3_close(db);
  }
  return 0;
}

/* ---------- extra: R-Tree iNodeSize fed by a fake %_node vtab ---------- */
static int inode(const char *dir, int datalen){
  char path[1024], sql[1024];
  sqlite3 *db = 0;
  int rc;
  snprintf(path, sizeof(path), "%s/inode.db", dir);
  remove(path);
  rc = sqlite3_open(path, &db);
  if( rc ){ fprintf(stderr, "open: %s\n", sqlite3_errmsg(db)); return 1; }
  vtlog_register(db);
  sqlite3_db_config(db, SQLITE_DBCONFIG_TRUSTED_SCHEMA, 1, 0);
  execsql(db, "CREATE VIRTUAL TABLE r1 USING rtree(id, x0, x1)", "b1");
  execsql(db, "INSERT INTO r1 VALUES(1, 0, 1)", "b2");
  execsql(db, "CREATE VIEW v1r AS SELECT id FROM r1", "b3");
  execsql(db, "PRAGMA writable_schema=ON", "b4");
  snprintf(sql, sizeof(sql),
      "UPDATE sqlite_schema SET rootpage=0, sql="
      "'CREATE VIRTUAL TABLE r1_node USING vtlog(schema=''CREATE TABLE x(nodeno,data)'', rows=1, datalen=%d)'"
      " WHERE name='r1_node'", datalen);
  execsql(db, sql, "b5");
  sqlite3_close(db);
  rc = sqlite3_open(path, &db);
  if( rc ){ fprintf(stderr, "open: %s\n", sqlite3_errmsg(db)); return 1; }
  vtlog_register(db);
  cfg(db, 1);
  fprintf(stderr, "== inode datalen=%d trusted_schema=1\n", datalen);
  tryq(db, "inode SELECT * FROM v1r", "SELECT * FROM v1r");
  tryq(db, "inode count(*)", "SELECT count(*) FROM r1");
  tryexec(db, "inode integrity_check", "PRAGMA integrity_check");
  sqlite3_close(db);
  return 0;
}

int main(int argc, char **argv){
  if( argc<3 ){ fprintf(stderr, "usage: %s <edge4|edge2|inode> <dir> [datalen]\n", argv[0]); return 2; }
  if( strcmp(argv[1], "edge4")==0 ) return edge4(argv[2]);
  if( strcmp(argv[1], "edge2")==0 ) return edge2(argv[2]);
  if( strcmp(argv[1], "inode")==0 ) return inode(argv[2], argc>3 ? atoi(argv[3]) : 1000);
  fprintf(stderr, "unknown mode %s\n", argv[1]);
  return 2;
}
