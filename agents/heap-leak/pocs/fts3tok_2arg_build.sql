-- Controle negatif : forme 2 arguments (ecrasement du module 'simple').
-- Flag OFF + argument litteral -> "fts3tokenize disabled", VACUUM rc=1.
.dbconfig defensive off
CREATE VIEW pwn AS SELECT 1 AS z;
CREATE TABLE victim(x); INSERT INTO victim VALUES(5);
PRAGMA writable_schema=ON;
INSERT INTO sqlite_schema(type,name,tbl_name,rootpage,sql) VALUES('table','pwn','pwn',2,'CREATE TABLE IF NOT EXISTS pwn AS SELECT hex(fts3_tokenizer(''simple'', x''4141414141414141'')) AS v');
