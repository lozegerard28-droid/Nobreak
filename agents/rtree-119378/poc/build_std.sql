-- Upstream rtreeI.test 2.0-2.2 sequence (CVE-2026-119378, fix d21bd37c): fill 51 cells, plant BEFORE INSERT
-- RAISE(IGNORE) on %_node, reopen (last_insert_rowid()==0), INSERT the 52nd row (split), then walk the tree.
-- Needs ".dbconfig defensive off" (trigger on a shadow table).
PRAGMA page_size=4096;
CREATE TABLE zero(x INTEGER PRIMARY KEY);
CREATE VIRTUAL TABLE t1 USING rtree(id, x1, x2, y1, y2);
WITH RECURSIVE c(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM c WHERE i<51)
  INSERT INTO t1 SELECT i,i,i+1,i,i+1 FROM c;
CREATE TRIGGER tr BEFORE INSERT ON t1_node BEGIN SELECT raise(IGNORE); END;
