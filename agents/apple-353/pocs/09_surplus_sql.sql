-- Surplus SQL text after CREATE in sqlite_schema.sql (fix 61978d90eb, 2026-10-02,
-- absent from Apple's April 2026 fork; present in upstream 3.54.0/3.55.0).
-- Build with 3.53.0, then reopen read-only with 3.53.0 / 3.54.0 / 3.55.0:
--   sqlite3_353 sur.db "CREATE TABLE t1(a,b,c); INSERT INTO t1 VALUES(1,2,3);"
--   sqlite3_353 sur.db < pocs/09_surplus_sql.sql
--   sqlite3_353 "file:sur.db?mode=ro" "SELECT * FROM t1;"   -> 1|2|3 (accepted)
--   sqlite3_354 "file:sur.db?mode=ro" "SELECT * FROM t1;"   -> malformed database schema (t1)
--   sqlite3_355 "file:sur.db?mode=ro" "SELECT * FROM t1;"   -> malformed database schema (t1)
-- In VACUUM's execSql the trailing statement is not executed (sqlite3_prepare_v2 prepares
-- only the first statement); this matters for the archive/unarchive SQL execution path.
.dbconfig defensive off
PRAGMA writable_schema=ON;
UPDATE sqlite_schema SET sql='CREATE TABLE t1(a,b,c); SELECT ''hi!''' WHERE name='t1';
PRAGMA writable_schema=OFF;
