-- min10.sql - minimal reproduction of the 1 Dec 2026 SQLite bug 17ca6256
-- (issue 1 of report 2026-12-01T10:50:37Z): fts5MergePrefixLists() with a
-- negative nTail (doclist whose poslist ends with a varint continuation
-- byte) overflows the merged output buffer.
--
-- Taken verbatim from the upstream test added by commit 17ca6256
-- (ext/fts5/test/fts5corruptC.test, test 10.0); run with a 3.54.x shell
-- (`.dbconfig defensive off` lets us UPDATE the shadow table).
-- Then run:  SELECT rowid FROM ft_prefix WHERE ft_prefix MATCH 'tok*';
.dbconfig defensive off
CREATE VIRTUAL TABLE ft_prefix USING fts5(a, b, c, d, e, f, g, detail=full);
INSERT INTO ft_prefix(rowid, a, b, c, d, e, f, g) VALUES
  (1, 'tok1', 'tok2', 'tok1', 'tok2', 'tok1', 'tok2', 'tok1');
WITH RECURSIVE
 pairs1(r, entry) AS (
   SELECT 1, X'0102800106808002'
   UNION ALL
   SELECT r + 1, entry || X'0102800106808002' FROM pairs1 WHERE r < 75
 ),
 pairs2(r, entry) AS (
   SELECT 1, X'010202'
   UNION ALL
   SELECT r + 1, entry || X'020202' FROM pairs2 WHERE r < 75
 ),
 leaf(hdr_and_body) AS (
   SELECT
     X'00000346' ||
     X'0530746f6b31' || (SELECT entry FROM pairs1 WHERE r = 75) ||
     X'040132' || (SELECT entry FROM pairs2 WHERE r = 75) ||
     X'04845e'
 )
UPDATE ft_prefix_data SET block = (SELECT hdr_and_body FROM leaf)
 WHERE id = 137438953473;
