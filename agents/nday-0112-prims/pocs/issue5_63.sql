.bail off
.open :memory:
.dbconfig defensive off
CREATE VIRTUAL TABLE ft USING fts4(a, b);
INSERT INTO ft(docid, a, b) VALUES(1, 'tok1 tok2', 'x');
DELETE FROM ft_segdir;
DELETE FROM ft_segments;
INSERT INTO ft_segdir(level, idx, start_block, leaves_end_block, end_block, root)
  VALUES(0, 0, 1, 2, 2, X'010104746F6B32');
INSERT INTO ft_segments(blockid, block) VALUES(1, X'0004746f6b3103010200' || zeroblob(10000));
INSERT INTO ft_segments(blockid, block) VALUES(2, X'0004746f6b3242010302020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020200');
SELECT docid FROM ft WHERE ft MATCH '"tok1 tok2"';
