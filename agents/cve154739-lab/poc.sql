CREATE VIRTUAL TABLE ft USING fts5(body,tokenize=ascii);
INSERT INTO ft(ft, rank) VALUES ('pgsz', 65536);
INSERT INTO ft(rowid, body)
VALUES
  (1, replace(hex(zeroblob(16350)), '00', 'a ')
      || replace(hex(zeroblob(45)), '00', 'x ') || 'a '
      || replace(hex(zeroblob(94)), '00', 'x ') || 'a '
      || replace(hex(zeroblob(94)), '00', 'x ') || 'a '
      || replace(hex(zeroblob(49171)), '00', 'a ')),
  (9223372036854775807, 'a ' || printf('%.62c','c')
      || CAST(x'81' AS TEXT) || printf('%.64c','e'));
SELECT 'QUERY_START';
SELECT rowid FROM ft('NEAR(aa aa, 2147483600)') LIMIT 1;
SELECT 'QUERY_END';
