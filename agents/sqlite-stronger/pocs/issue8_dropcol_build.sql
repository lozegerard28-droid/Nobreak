.bail off
.open i8.db
.dbconfig defensive off
CREATE TABLE t_drop(a INT);
CREATE TABLE fake_stat1(tbl, idx, stat);
INSERT INTO fake_stat1 VALUES('t_drop', 'idx', '1');
CREATE INDEX idx_stat1 ON fake_stat1(tbl);
PRAGMA writable_schema = ON;
UPDATE sqlite_schema
    SET name = 'sqlite_stat1',
        tbl_name = 'sqlite_stat1',
        sql = 'CREATE TABLE sqlite_stat1(tbl, idx, stat)'
  WHERE name = 'fake_stat1';
UPDATE sqlite_schema
    SET tbl_name = 'sqlite_stat1',
        sql = 'CREATE INDEX idx_stat1 ON sqlite_stat1(sqlite_drop_column(100, ''CREATE TABLE x(a, b)'', 0))'
  WHERE name = 'idx_stat1';
PRAGMA writable_schema = RESET;
