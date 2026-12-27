.dbconfig defensive off
PRAGMA page_size=4096;
CREATE TABLE kvs_value(domain TEXT, key TEXT, value BLOB);
INSERT INTO kvs_value VALUES('com.apple.itunesstored','k1',x'00'),('com.apple.mobile.iTunes.store','k2',x'01'),('other1','k3',x'02'),('other2','k4',x'03');
CREATE VIRTUAL TABLE x USING rtree(id, x0, x1);
WITH RECURSIVE c(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM c WHERE i<51) INSERT INTO x SELECT i,i,i+1 FROM c;
CREATE TRIGGER tr2 BEFORE INSERT ON x_node BEGIN SELECT raise(IGNORE); END;
CREATE TRIGGER trg_del AFTER DELETE ON kvs_value BEGIN INSERT INTO x VALUES(1000,0,1); SELECT zeroblob(864); SELECT count(*) FROM x WHERE id=25; END;
