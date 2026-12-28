# Source: SQLite forum 2026-12-01T10:50:37Z, issue 6A (upstream misc005.sql)
.bail off
.open c6a.db
.dbconfig defensive off
CREATE VIRTUAL TABLE ft USING fts4(c0, c1, c2);
INSERT INTO ft(rowid, c0, c1, c2) VALUES(1, 'a', 'b', 'c');
DELETE FROM ft_segdir;
INSERT INTO ft_segdir(level, idx, start_block, leaves_end_block, end_block, root)
VALUES(0, 0, 0, 0, 0,
  X'0001615601' ||
  unhex(replace(hex(zeroblob(12)), '00', '01020201010204')) || X'00' ||
  X'0001624A01' ||
  unhex(replace(hex(zeroblob(12)), '00', '010203010103')) || X'00'
);
SELECT rowid FROM ft WHERE ft MATCH 'a NEAR/5 b';
