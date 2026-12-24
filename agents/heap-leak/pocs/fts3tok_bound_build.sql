-- Controle negatif : argument lie (?) a la 1re forme, flag OFF.
-- execSql ne lie aucun parametre -> valeur NULL, "unknown tokenizer: ", VACUUM rc=1.
.dbconfig defensive off
CREATE VIEW pwn AS SELECT 1 AS z;
CREATE TABLE victim(x); INSERT INTO victim VALUES(5);
PRAGMA writable_schema=ON;
INSERT INTO sqlite_schema(type,name,tbl_name,rootpage,sql) VALUES('table','pwn','pwn',2,'CREATE TABLE IF NOT EXISTS pwn AS SELECT hex(fts3_tokenizer(?)) AS v');
