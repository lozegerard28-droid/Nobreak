-- Bug dc362e6e710c2993 (fix 7379e92434, 2026-12-04): VACUUM replays rows returned by a
-- corrupt INSERT..RETURNING schema string as more SQL.
-- Run with 3.53.0: hangs (infinite recursion; timeout kills it).
-- 3.55.0: completes, SELECT count(*) FROM t -> 1.
.dbconfig defensive off
CREATE TABLE t(x);
CREATE TABLE r(s);
INSERT INTO r VALUES('INSERT INTO t SELECT s FROM r RETURNING x');
PRAGMA writable_schema=ON;
INSERT INTO sqlite_schema(type,name,tbl_name,rootpage,sql)
  VALUES('table','evil','evil',1,(SELECT s FROM r));
VACUUM;
SELECT count(*) FROM t;
