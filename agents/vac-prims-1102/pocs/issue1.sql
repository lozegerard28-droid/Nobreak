.bail off
.dbconfig defensive on
.dbconfig trusted_schema off
CREATE VIRTUAL TABLE ft USING fts5(c0, c1);
INSERT INTO ft(rowid, c0, c1) VALUES(1, 'hello', 'world'), (2, 'hello', 'world');
INSERT INTO ft(ft, rank) VALUES('rank', 'bm25(1.0, 2.0)');
CREATE TABLE t_parent(id INT PRIMARY KEY, val REAL);
INSERT INTO t_parent VALUES(1, 0.0), (2, 0.0);
CREATE TRIGGER tr_upd AFTER UPDATE ON t_parent BEGIN
 INSERT INTO ft(ft, rank) VALUES('rank', 'bm25(10.0, 20.0)');
END;
INSERT INTO t_parent(id, val)
SELECT ft.rowid, CASE WHEN ft.rowid=1 THEN 1.0 ELSE ft.rank END
FROM ft
WHERE ft MATCH 'hello'
ON CONFLICT(id) DO UPDATE SET val = excluded.val;
