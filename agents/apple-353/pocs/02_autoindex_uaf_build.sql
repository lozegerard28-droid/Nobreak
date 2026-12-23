-- OSS-Fuzz/forum bug 3651acbe9a (fix e6289517ea, 2026-12-08): corrupt schema with an
-- explicit index named like the implicit autoindex of a later table.
-- Build (3.53.0, shell):
--   sqlite3_353_pg ai.db < pocs/02_autoindex_uaf_build.sql
--   sqlite3_353_pg_asan "file:ai.db?mode=ro" "SELECT * FROM comtax;"
-- Expected on 3.53.0: ASan heap-use-after-free READ of size 1 in sqlite3StrICmp,
--   152 bytes inside a 184-byte Index freed by sqlite3FreeIndex (schema parsing).
-- Non-ASan: "out of memory (7)" (no crash on Linux).
.dbconfig defensive off
CREATE TABLE t0(x);
CREATE INDEX i0 ON t0(x);
CREATE TABLE comtax(c1 UNIQUE, c2 UNIQUE, c3 UNIQUE, c4 UNIQUE, c5 UNIQUE,
                    c6 UNIQUE, c7 UNIQUE, c8 UNIQUE, c9 UNIQUE, c10 UNIQUE);
PRAGMA writable_schema=ON;
UPDATE sqlite_schema SET name='sqlite_autoindex_comtax_10',
   sql='CREATE INDEX sqlite_autoindex_comtax_10 ON t0(x)' WHERE name='i0';
PRAGMA writable_schema=RESET;
