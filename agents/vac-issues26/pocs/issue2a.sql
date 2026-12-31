.bail off
.dbconfig defensive on
PRAGMA trusted_schema=ON;
CREATE TABLE t_src(id INTEGER PRIMARY KEY, a TEXT);
INSERT INTO t_src VALUES(1, 'hello'), (2, 'world');
CREATE VIRTUAL TABLE ft USING fts5(a, content='t_src', content_rowid='id');
INSERT INTO ft(rowid, a) VALUES(1, 'hello'), (2, 'world');
DELETE FROM ft WHERE rowid = 999;
CREATE VIEW blob_rowid AS SELECT 1 AS rowid, 1 AS nodeno;
CREATE VIEW blob_parent AS SELECT 1 AS nodeno, 1 AS parentnode WHERE 0;
CREATE VIEW blob_node AS
 SELECT 1 AS nodeno, substr(X'0000000100000000000000010000000000000000',
1, 20 + length(b.a)*0) AS data
 FROM ft b WHERE b.rowid = 2;
CREATE VIEW blob AS SELECT 1 AS id, 0.0 AS x1, 0.0 AS x2;
CREATE VIEW text_rowid AS SELECT 1 AS rowid, 1 AS nodeno;
CREATE VIEW text_parent AS SELECT 1 AS nodeno, 1 AS parentnode WHERE 0;
CREATE VIEW text_node AS
 SELECT 1 AS nodeno, substr(X'0000000100000000000000010000000000000000',
1, 20 + length(rtreecheck(typeof(zeroblob(length(a.a)))))*0) AS data
 FROM ft a WHERE a.rowid = 2;
CREATE VIEW text AS SELECT 1 AS id, 0.0 AS x1, 0.0 AS x2;
CREATE TABLE t_rows(id INT, v ANY);
INSERT INTO t_rows VALUES(1, 'a'), (2, 1);
DROP TABLE t_src;
CREATE VIEW t_src AS
 SELECT id, CASE WHEN id = 1 THEN rtreecheck(typeof(v)) ELSE 'world' END
AS a
 FROM t_rows;
DELETE FROM ft WHERE ft MATCH 'hello';
