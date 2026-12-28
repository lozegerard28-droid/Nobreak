# Source: SQLite forum 2026-12-01T10:50:37Z (public domain), issue 5 reproducer
.bail off
.open corrupt_b2_06.db
.dbconfig defensive off
CREATE VIRTUAL TABLE ft USING fts4(a, b);
INSERT INTO ft(docid, a, b) VALUES(1, 'tok1 tok2', 'x');
DELETE FROM ft_segdir;
DELETE FROM ft_segments;
INSERT INTO ft_segdir(level, idx, start_block, leaves_end_block, end_block,
root)
VALUES(0, 0, 1, 2, 2, X'010104746F6B32');
INSERT INTO ft_segments(blockid, block)
VALUES(1, X'0004746F6B3103010200' || zeroblob(10000));
INSERT INTO ft_segments(blockid, block)
VALUES(2, X'0004746F6B32420103' ||
unhex(replace(hex(zeroblob(63)), '00', '02')) || X'00');

-- Reopen corrupt_b2_06.db in a fresh hardened connection:
.open corrupt_b2_06.db
.dbconfig defensive on
.dbconfig trusted_schema off
SELECT docid FROM ft WHERE ft MATCH '"tok1 tok2"';
