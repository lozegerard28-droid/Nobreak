/* tprobe.c - plain (non-harness) probe for agents/temp-hijack-lab.
   Opens a database READONLY, runs the SQL given in argv[2] via sqlite3_exec,
   prints rc + error, then behaves like the lab crash path:
     env TP_CRASH=1 : _exit(139) WITHOUT sqlite3_close (models the SIGSEGV in
                      VdbeHalt: no close, no unlink-at-close of temp files)
     otherwise      : sqlite3_close(db) (graceful close).
   Built twice: against a pristine amalgamation copy with the O_TMPFILE
   branch disabled (Darwin/iOS parity: named etilqs_ temp files) and with it
   enabled (stock Linux).  Source: tprobe.c */
#include "sqlite3.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv) {
  sqlite3 *db = 0;
  char *err = 0;
  int rc;
  if (argc < 3) { fprintf(stderr, "usage: %s <db> <sql> [defensive]\n", argv[0]); return 2; }
  rc = sqlite3_open_v2(argv[1], &db, SQLITE_OPEN_READONLY, 0);
  if (rc != SQLITE_OK) { fprintf(stderr, "open rc=%d\n", rc); return 1; }
  if (argc > 3 && atoi(argv[3])) {
    int o = 0;
    sqlite3_db_config(db, 1010, 1, &o);
  }
  rc = sqlite3_exec(db, argv[2], 0, 0, &err);
  fprintf(stderr, "TPROBE rc=%d err=%s\n", rc, err ? err : "(none)");
  fflush(stderr);
  sqlite3_free(err);
  if (getenv("TP_CRASH") && getenv("TP_CRASH")[0] == '1') {
    fprintf(stderr, "TPROBE _exit(139) without sqlite3_close\n");
    fflush(stderr);
    _exit(139);
  }
  sqlite3_close(db);
  return rc == SQLITE_OK ? 0 : 3;
}
