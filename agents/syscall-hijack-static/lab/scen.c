/* scenarios SQLite 3.54.0 : connexion main READONLY, etat proche du VACUUM.
   usage: scen <mode>
     attach   : ATTACH (SELECT v FROM d) AS z  (base existante, main READONLY)
     select   : SELECT*FROM z.q  (base z deja attachee ? non : attach+select dans le meme exec)
     temp     : CREATE TEMP TABLE t(x); INSERT INTO t VALUES(zeroblob(20000))
     attachnew: ATTACH '/tmp/syscall-hijack-static/lab/new.db' AS z */
#include "sqlite3.h"
#include <stdio.h>
#include <string.h>
#include <unistd.h>
int main(int argc, char **argv) {
  sqlite3 *db; char *err = 0; int rc;
  const char *mode = argc > 1 ? argv[1] : "attach";
  rc = sqlite3_open_v2("/tmp/syscall-hijack-static/lab/src.db", &db, SQLITE_OPEN_READONLY, 0);
  if (rc) { fprintf(stderr, "open %d\n", rc); return 1; }
  int o;
  sqlite3_db_config(db, 1010, 0, &o);   /* defensive off */
  sqlite3_db_config(db, 1021, 1, &o);   /* attach write on */
  sqlite3_db_config(db, 1020, 1, &o);   /* attach create on */
  const char *sql = 0;
  if (!strcmp(mode, "attach")) sql = "ATTACH (SELECT v FROM d) AS z";
  else if (!strcmp(mode, "select")) sql = "ATTACH (SELECT v FROM d) AS z; SELECT*FROM z.q";
  else if (!strcmp(mode, "temp")) sql = "CREATE TEMP TABLE t(x); INSERT INTO t VALUES(zeroblob(20000))";
  else if (!strcmp(mode, "attachnew")) sql = "ATTACH '/tmp/syscall-hijack-static/lab/new.db' AS z";
  else if (!strcmp(mode, "selectmain")) sql = "SELECT*FROM d";
  else if (!strcmp(mode, "temp3")) sql = "CREATE TEMP TABLE t(x); INSERT INTO t VALUES(zeroblob(3000000))";
  else if (!strcmp(mode, "attach27")) sql = "ATTACH(SELECT v FROM d)AS z";
  else if (!strcmp(mode, "attach25")) sql = "ATTACH(SELECT*FROM d)AS z";
  else if (!strcmp(mode, "vacuum")) sql = "VACUUM main INTO '/tmp/syscall-hijack-static/lab/out.db'";
  else if (!strcmp(mode, "temp2")) sql = "PRAGMA temp_store=FILE; CREATE TEMP TABLE t(x); WITH RECURSIVE c(i)AS(SELECT 1 UNION ALL SELECT i+1 FROM c WHERE i<3000)INSERT INTO t SELECT zeroblob(100)FROM c; SELECT count(*),sum(length(x))FROM t";
  rc = sqlite3_exec(db, sql, 0, 0, &err);
  fprintf(stderr, "SQL[%s] rc=%d %s\n", mode, rc, err ? err : "");
  sqlite3_close(db);
  return 0;
}
