.dbconfig defensive off
PRAGMA page_size=4096;
PRAGMA writable_schema=ON;
CREATE TABLE t(id INTEGER PRIMARY KEY, a);
INSERT INTO t(rowid,a) VALUES(0,1);
CREATE VIRTUAL TABLE x USING rtree(id,x0,x1);
DELETE FROM sqlite_schema WHERE name GLOB 'x_*';
UPDATE sqlite_schema SET rootpage=2 WHERE name='x';
INSERT INTO sqlite_schema VALUES('index','tr','t',0,'CREATE TRIGGER tr AFTER INSERT ON t BEGIN INSERT INTO x VALUES(1,1,2); END');
PRAGMA writable_schema=RESET;
