# Source: SQLite forum 2026-12-01T10:50:37Z (public domain), issue 2 reproducer
.bail off
.open corrupt_b2_03.db
.dbconfig defensive off
CREATE VIRTUAL TABLE ft USING fts5(c0, c1, c2);
INSERT INTO ft(rowid, c0, c1, c2) VALUES(1, 'a a a a a a a a a a a a a a a
a a a a a a a a a a a a a a a a a a a a a a a a a a a a a a a a a a a a a a
a a a a a a a a a a a', 'b', 'c');
UPDATE ft_data SET block =
X'0000005A0230610181000203030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030101016201060101020101630106010202044608'
WHERE id = 137438953473;

-- Reopen corrupt_b2_03.db in a fresh hardened connection:
.open corrupt_b2_03.db
.dbconfig defensive on
.dbconfig trusted_schema off
SELECT highlight(ft, 0, '[', ']') FROM ft WHERE ft MATCH '{c0 c1}: ^a';
