.bail off
.dbconfig defensive on
.dbconfig trusted_schema off
CREATE TABLE t_src(id INTEGER PRIMARY KEY, a TEXT);
INSERT INTO t_src VALUES(1, 'hello'), (2, 'world');
CREATE VIRTUAL TABLE ft USING fts5(a, content='t_src', content_rowid='id');
INSERT INTO ft(rowid, a) VALUES(1, 'hello'), (2, 'world');
DELETE FROM ft WHERE rowid = 999;
CREATE TABLE t_rows(id INT);
INSERT INTO t_rows VALUES(1), (2);
DROP TABLE t_src;
CREATE VIEW t_src AS
 SELECT id,
 CASE WHEN id = 1 THEN
 (SELECT a.a || (SELECT b.a FROM ft b WHERE b.rowid = 2)
 FROM ft a WHERE a.rowid = 2)
 ELSE 'world' END AS a
 FROM t_rows;
DELETE FROM ft WHERE ft MATCH 'hello';
