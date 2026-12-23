#!/usr/bin/env python3
import sqlite3, sys, os
# usage: mkdb.py out.db "trigger body SQL" [extra-create-sql...]
out = sys.argv[1]; trig = sys.argv[2]; extra = sys.argv[3:]
if os.path.exists(out): os.remove(out)
c = sqlite3.connect(out)
c.execute("PRAGMA writable_schema=ON")
c.executescript("CREATE TABLE t(a); INSERT INTO t VALUES(1); CREATE TABLE x(b); INSERT INTO x VALUES(0);")
for e in extra: c.executescript(e)
c.execute("INSERT INTO sqlite_schema VALUES('index','tr','t',0,?)", ("CREATE TRIGGER tr AFTER INSERT ON t BEGIN "+trig+" END",))
c.commit(); c.close()
