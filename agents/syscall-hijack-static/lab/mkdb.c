#include "sqlite3.h"
#include <stdio.h>
#include <unistd.h>
int main(){
  sqlite3 *d; char *e=0; unlink("src.db"); unlink("z.db"); unlink("new.db");
  sqlite3_open("src.db",&d);
  sqlite3_exec(d,"CREATE TABLE d(v); INSERT INTO d VALUES('/tmp/syscall-hijack-static/lab/z.db'); CREATE TABLE big(x); INSERT INTO big VALUES(42);",0,0,&e);
  sqlite3_close(d);
  sqlite3_open("z.db",&d);
  sqlite3_exec(d,"CREATE TABLE q(w); INSERT INTO q VALUES('hello');",0,0,&e);
  sqlite3_close(d);
  return 0;
}
